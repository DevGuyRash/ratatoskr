//! A person's first recovery code in their identity journal (§4.6).
//!
//! The first device makes the first code while it is alone. Whoever met the person before that has to
//! learn the code, and must not take it on the word of one device: whoever steals the first device
//! later could name a code of their own. So the device journals the binding, and a reader goes by its
//! place there. It counts where it is the first one in the journal that the first device signed, and
//! stands before every further device of the person. Whoever holds a person's only device can link
//! one of their own anyway. Once a second device is journaled, no device introduces a first code any
//! more, whatever date it gives it.
//!
//! A code that somebody was told together with the person, as with an enrollment ticket, stays what it
//! is while the journal names no other. A later code needs the one it replaces.

use rtk_crypto::VerifyingKey;
use rtk_identity::{
    DeviceSetChange, IdentityEvent, IdentityRecord, JournaledIdentity, RecoveryBinding,
};
use rtk_kt::MonitorAlert;
use rtk_proto::Signed;
use rtk_types::{DeviceId, PrincipalId};

use crate::endpoint::Ctx;
use crate::facts::{PrincipalFacts, check_binding};
use crate::store::kind;
use crate::{BrokerClient, Endpoint, Result};

/// Why a recovery was last ignored here, by `principal ‖ device`: said once, not in every round.
const IGNORED: &str = "recovery-ignored";
/// First codes this device did not make and its owner accepted, by key.
const ACCEPTED: &str = "recovery-code-accepted";

/// What a principal's journal, as this endpoint read it, says about the first recovery code.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FirstCode {
    /// It names none.
    Unnamed,
    /// It names one further on than this endpoint has read it in order, so what stands before is not
    /// known yet.
    Unread,
    /// It names one, but a further device was let in before, or is not journaled.
    Late,
    /// This one counts, for every reader.
    Counts(Signed<RecoveryBinding>),
}

impl FirstCode {
    /// Why a principal of whom no code is held has none.
    pub(crate) fn why_none(&self) -> &'static str {
        match self {
            Self::Unnamed => {
                "this device was told of no recovery code of it, and its journal names none"
            }
            Self::Unread | Self::Counts(_) => {
                "its journal is not read as far as its recovery code yet"
            }
            Self::Late => {
                "its first recovery code was journaled after a further device, so it does not count"
            }
        }
    }
}

/// The journal entries this endpoint holds of the principal of `facts`, in order.
fn journal(ctx: &Ctx<'_>, facts: &PrincipalFacts) -> Result<Vec<JournaledIdentity>> {
    let principal = facts.principal();
    crate::identity_journal::entries(ctx.tx, principal, principal == ctx.principal()?)
}

/// Every first code in `journal` that the first device in `facts` signed, with its position.
fn named<'a>(
    journal: &'a [JournaledIdentity],
    facts: &'a PrincipalFacts,
) -> impl Iterator<Item = (u64, &'a Signed<RecoveryBinding>)> {
    journal.iter().filter_map(|entry| {
        let IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::RecoveryBound {
            binding,
        })) = &entry.event
        else {
            return None;
        };
        let first = &facts.chain.first()?.certificate.statement;
        check_binding(binding, facts.principal(), first).ok()?;
        Some((entry.position, binding))
    })
}

/// What the journal says about the first recovery code of the principal of `facts`.
pub(crate) fn journaled(ctx: &Ctx<'_>, facts: &PrincipalFacts) -> Result<FirstCode> {
    let journal = journal(ctx, facts)?;
    let Some((position, binding)) = named(&journal, facts).next() else {
        return Ok(FirstCode::Unnamed);
    };
    if position > crate::identity_journal::read_through(ctx, facts.principal())? {
        return Ok(FirstCode::Unread);
    }
    let mut admitted = Vec::new();
    for entry in &journal {
        let (IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::Admitted {
            certificate,
            ..
        }))
        | IdentityEvent::Record(IdentityRecord::Recovery {
            certificate: Some(certificate),
            ..
        })) = &entry.event
        else {
            continue;
        };
        // Whether that admission counted is no question: a doubt here is no reason to take a code on.
        if entry.position < position {
            return Ok(FirstCode::Late);
        }
        admitted.push(certificate);
    }
    let mut further = facts.chain.iter().skip(1);
    Ok(
        if further.all(|entry| admitted.contains(&&entry.certificate)) {
            FirstCode::Counts(binding.clone())
        } else {
            FirstCode::Late
        },
    )
}

/// Whether the journal names another first code than the one `facts` hold: then neither brings the
/// principal back.
pub(crate) fn contradicted(ctx: &Ctx<'_>, facts: &PrincipalFacts) -> Result<bool> {
    Ok(match journaled(ctx, facts)? {
        FirstCode::Counts(binding) => facts
            .recovery_binding
            .as_ref()
            .is_some_and(|held| *held != binding),
        _ => false,
    })
}

/// Take on the first code that `principal`'s journal names, where none is held here.
pub(crate) fn take_on(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<()> {
    let Some(mut facts) = crate::facts::load(ctx.tx, principal)? else {
        return Ok(());
    };
    let journaled = journaled(ctx, &facts)?;
    if principal == ctx.principal()? {
        report_foreign(ctx, &facts, &journaled)?;
    }
    let FirstCode::Counts(binding) = journaled else {
        return Ok(());
    };
    if facts.recovery_binding.is_some() {
        return Ok(());
    }
    facts.recovery_key = Some(binding.statement.key);
    facts.recovery_binding = Some(binding);
    let set = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust);
    if let Err(outcome) = crate::receive::verdict(set)? {
        tracing::warn!(target: "rtk_sdk", %principal, %outcome, "a journaled first recovery code did not check");
        return Ok(());
    }
    ctx.tx.put(kind::PEER, principal.as_bytes(), &facts)
}

/// Show the owner of this device every first code in their own journal that it neither made nor was
/// told of when it was linked: somebody else may have the first device's key (§7.6).
fn report_foreign(ctx: &Ctx<'_>, facts: &PrincipalFacts, journaled: &FirstCode) -> Result<()> {
    if *journaled == FirstCode::Unread {
        return Ok(());
    }
    let made = crate::recovery_handoff::made_here(ctx, facts.principal())?;
    for (_, binding) in named(&journal(ctx, facts)?, facts) {
        let key = binding.statement.key;
        if [made, facts.recovery_key].contains(&Some(key)) || is_accepted(ctx, key)? {
            continue;
        }
        crate::transparency::raise(
            ctx,
            MonitorAlert::UnexpectedRecoveryKey {
                key,
                counts: *journaled == FirstCode::Counts(binding.clone()),
            },
        )?;
    }
    Ok(())
}

/// The owner said that the first code `key` is theirs.
pub(crate) fn accept(ctx: &Ctx<'_>, key: VerifyingKey) -> Result<()> {
    ctx.tx.put(ACCEPTED, &key.to_bytes(), &())
}

pub(crate) fn is_accepted(ctx: &Ctx<'_>, key: VerifyingKey) -> Result<bool> {
    ctx.tx.exists(ACCEPTED, &key.to_bytes())
}

/// Queue the first code of this principal for its journal, where this device made it and nobody
/// else was let in yet. After that it would count for nobody.
fn queue(ctx: &Ctx<'_>) -> Result<()> {
    let principal = ctx.principal()?;
    let Some(facts) = crate::facts::load(ctx.tx, principal)? else {
        return Ok(());
    };
    let (Some(binding), Some(first)) = (&facts.recovery_binding, facts.chain.first()) else {
        return Ok(());
    };
    let change = DeviceSetChange::RecoveryBound {
        binding: binding.clone(),
    };
    if first.certificate.statement.device != ctx.inner.device
        || named(&journal(ctx, &facts)?, &facts).any(|(_, held)| held == binding)
        || ctx
            .tx
            .scan::<DeviceSetChange>(kind::DEVICE_SET_PENDING, &[])?
            .iter()
            .any(|(_, pending)| *pending == change)
    {
        return Ok(());
    }
    if facts.chain.len() == 1 {
        return crate::identity_journal::journal_device_set(ctx, change);
    }
    say_once(
        ctx,
        principal,
        ctx.inner.device,
        || {
            tracing::warn!(target: "rtk_sdk", %principal, "the first recovery code of this identity was never journaled, and it has a further device since: whoever met it before the code was made will ignore a recovery with it");
        },
        "never journaled",
    )
}

/// A recovery of `principal` on `device` counts for nothing here: say why, once for each reason.
pub(crate) fn ignored(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    device: DeviceId,
    why: &str,
) -> Result<()> {
    say_once(
        ctx,
        principal,
        device,
        || {
            tracing::warn!(target: "rtk_sdk", %principal, %device, why, "a recovery of an identity is ignored");
        },
        why,
    )
}

fn say_once(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    device: DeviceId,
    say: impl FnOnce(),
    what: &str,
) -> Result<()> {
    let key = [principal.as_bytes().as_slice(), device.as_bytes()].concat();
    if ctx.tx.get::<String>(IGNORED, &key)?.as_deref() == Some(what) {
        return Ok(());
    }
    say();
    ctx.tx.put(IGNORED, &key, &what.to_owned())
}

impl Endpoint {
    /// Queue what this device owes its principal's journal about the first recovery code.
    pub(crate) async fn queue_first_code(&self) -> Result<()> {
        self.run(|ctx| queue(ctx)).await
    }

    /// Have this principal's first recovery code in its journal, as has to be before a further device
    /// is let in. `false` where the journal names another one first, so this one never counts. Nothing
    /// is left to do where the principal has a further device, or no code.
    pub async fn journal_first_code(&self, client: &BrokerClient) -> Result<bool> {
        let settled = |ctx: &mut Ctx<'_>| {
            let facts = crate::facts::load(ctx.tx, ctx.principal()?)?;
            Ok(match facts {
                Some(facts) if facts.chain.len() == 1 => match &facts.recovery_binding {
                    Some(binding) => journaled(ctx, &facts)? == FirstCode::Counts(binding.clone()),
                    None => true,
                },
                _ => true,
            })
        };
        if self.run(settled).await? {
            return Ok(true);
        }
        self.submit_device_set_changes(client).await?;
        self.sync_identity(client).await?;
        self.run(settled).await
    }
}
