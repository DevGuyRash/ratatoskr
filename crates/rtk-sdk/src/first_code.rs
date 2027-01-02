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
//!
//! So nobody can say whether a recovery counts before they read the journal up to it. One that a space
//! announces earlier waits until then, and its window to object is open meanwhile
//! ([`crate::identity_recovery::with_waiting`]).

use rtk_crypto::VerifyingKey;
use rtk_env::log::{Step, note};
use rtk_identity::{
    DeviceSetChange, IdentityEvent, IdentityRecord, JournaledIdentity, RecoveryBinding,
    history::IgnoredRecovery,
};
use rtk_kt::MonitorAlert;
use rtk_proto::Signed;
use rtk_types::{DeviceId, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::endpoint::Ctx;
use crate::facts::{PrincipalFacts, check_binding};
use crate::store::kind;
use crate::{BrokerClient, Endpoint, Result};

/// Why a recovery was ignored here, by `principal ‖ device ‖ reason`: said once, not in every round.
const IGNORED: &str = "recovery-ignored";
/// First codes this device did not make and its owner accepted, by key: an [`Acceptance`]. None is
/// ever removed, because an agent that linked a device of its own could have accepted it (§20.1).
const ACCEPTED: &str = "recovery-code-accepted";

#[derive(Serialize, Deserialize)]
struct Acceptance {
    at: Timestamp,
    /// The device that confirmed it.
    device: DeviceId,
}

/// A first recovery code that this device did not make and that was accepted for its principal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedCode {
    pub key: VerifyingKey,
    pub at: Timestamp,
    /// The device it was confirmed on.
    pub device: DeviceId,
}

impl AcceptedCode {
    /// What the person reads about it from then on.
    pub fn describe(&self) -> String {
        format!(
            "The recovery code with the key {}, which this device did not make, was accepted at {} on device {}. If that was not you, somebody else decides for this identity: ask whoever runs your organization to issue it anew.",
            data_encoding::HEXLOWER.encode(&self.key.to_bytes()),
            self.at.rfc3339(),
            self.device
        )
    }
}

/// What a principal's journal, as this endpoint read it, says about the first recovery code.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FirstCode {
    /// It names none.
    Unnamed,
    /// It names one further on than this endpoint has read it in order, so what stands before is not
    /// known yet.
    Unread,
    /// It names one, but a further device was let in before.
    Late,
    /// This one counts, for every reader.
    Counts(Box<Signed<RecoveryBinding>>),
}

/// Whether some of the journal of the principal of `facts` arrived ahead of what was read of it in
/// order, so that entries may be missing in between.
pub(crate) fn ahead(ctx: &Ctx<'_>, facts: &PrincipalFacts) -> Result<bool> {
    let through = crate::identity_journal::read_through(ctx, facts.principal())?;
    let journal = journal(ctx, facts)?;
    Ok(journal.last().is_some_and(|last| last.position > through))
}

/// The journal entries this endpoint holds of the principal of `facts`, in order.
fn journal(ctx: &Ctx<'_>, facts: &PrincipalFacts) -> Result<Vec<JournaledIdentity>> {
    let principal = facts.principal();
    let own = crate::identity_journal::is_own(ctx, principal)?;
    crate::identity_journal::entries(ctx.tx, principal, own)
}

/// Every first code in `journal` that the first device in `facts` signed, with its entry.
fn named<'a>(
    journal: &'a [JournaledIdentity],
    facts: &'a PrincipalFacts,
) -> impl Iterator<Item = (&'a JournaledIdentity, &'a Signed<RecoveryBinding>)> {
    let mut seen = std::collections::HashSet::new();
    journal.iter().filter_map(move |entry| {
        let IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::RecoveryBound {
            binding,
        })) = &entry.event
        else {
            return None;
        };
        let first = &facts.chain.first()?.certificate.statement;
        check_binding(binding, facts.principal(), first).ok()?;
        seen.insert(binding.statement.key)
            .then_some((entry, binding))
    })
}

/// What the journal says about the first recovery code of the principal of `facts`.
pub(crate) fn journaled(ctx: &Ctx<'_>, facts: &PrincipalFacts) -> Result<FirstCode> {
    let through = crate::identity_journal::read_through(ctx, facts.principal())?;
    Ok(first_code(&journal(ctx, facts)?, facts, through))
}

/// What `journal`, read in order `through` that position, says about it. Nothing but the entries up to
/// there and the first device decides, so everybody who read as far comes to the same.
fn first_code(journal: &[JournaledIdentity], facts: &PrincipalFacts, through: u64) -> FirstCode {
    let Some((position, binding, alone)) = facts.chain.first().and_then(|first| {
        rtk_identity::history::first_binding(journal, &first.certificate.statement)
    }) else {
        return FirstCode::Unnamed;
    };
    if position > through {
        FirstCode::Unread
    } else if alone {
        FirstCode::Counts(Box::new(binding.clone()))
    } else {
        FirstCode::Late
    }
}

/// Whether the journal names another first code than the one `facts` hold: then neither brings the
/// principal back. The journal alone decides that, not which other devices this endpoint was shown.
pub(crate) fn contradicted(ctx: &Ctx<'_>, facts: &PrincipalFacts) -> Result<bool> {
    Ok(match journaled(ctx, facts)? {
        FirstCode::Counts(binding) => facts
            .recovery_binding
            .as_ref()
            .is_some_and(|held| held.statement.key != binding.statement.key),
        _ => false,
    })
}

/// Whether `principal` is this device's own, and its journal goes by a first code that nobody
/// accepted here although this device made another. Then somebody else has had this device's key, and
/// this device lets nobody in with that code.
pub(crate) fn displaced(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<bool> {
    Ok(principal == ctx.principal()?
        && foreign(ctx)?.is_some()
        && crate::recovery_handoff::made_here(ctx, principal)?.is_some())
}

/// The first code that the history of a principal goes by.
pub(crate) struct InForce {
    pub binding: Option<Signed<RecoveryBinding>>,
    /// Whether the journal names another one ([`contradicted`]).
    pub contradicted: bool,
    /// Why every recovery in this derivation is ignored where there is no code.
    pub why_none: Why,
}

/// The first code that counts for the principal of `held`, by `journal` as far as it was read in
/// order: the one it names, where none is held here. A device of the principal goes by the journal
/// also where it made another code or was told of one: it sees what the others accept, and its owner
/// can object to a recovery with a code that is not theirs. The alert about that code stays until they
/// accept it. Unpublished changes stay in the submission queue.
pub(crate) fn in_force(
    ctx: &Ctx<'_>,
    held: &PrincipalFacts,
    journal: &[JournaledIdentity],
) -> Result<InForce> {
    let through = crate::identity_journal::read_through(ctx, held.principal())?;
    let journaled = first_code(journal, held, through);
    let own = crate::identity_journal::is_own(ctx, held.principal())?;
    if own {
        report_foreign(ctx, held, journal, &journaled)?;
    }
    let why_none = if journal.last().is_some_and(|last| last.position > through) {
        Why::Unread
    } else {
        match journaled {
            FirstCode::Unnamed => Why::NoCode,
            FirstCode::Unread => Why::CodeUnread,
            FirstCode::Late => Why::CodeLate,
            FirstCode::Counts(_) => Why::CodeAfter,
        }
    };
    let contradicted = journaled == FirstCode::Unread;
    let binding = match journaled {
        FirstCode::Counts(named) => Some(*named),
        FirstCode::Late => None,
        FirstCode::Unread | FirstCode::Unnamed => held.recovery_binding.clone(),
    };
    Ok(InForce {
        binding,
        contradicted,
        why_none,
    })
}

/// Show the owner of this device every first code in their own journal that it neither made nor was
/// told of when it was linked: somebody else may have the first device's key (§7.6).
fn report_foreign(
    ctx: &Ctx<'_>,
    facts: &PrincipalFacts,
    journal: &[JournaledIdentity],
    journaled: &FirstCode,
) -> Result<()> {
    if *journaled == FirstCode::Unread {
        return Ok(());
    }
    let made = crate::recovery_handoff::made_here(ctx, facts.principal())?;
    for (entry, binding) in named(journal, facts) {
        let key = binding.statement.key;
        if [made, facts.recovery_key].contains(&Some(key)) || is_accepted(ctx, key)? {
            continue;
        }
        crate::transparency::raise(
            ctx,
            MonitorAlert::UnexpectedRecoveryKey {
                key,
                counts: matches!(journaled, FirstCode::Counts(counts) if counts.statement.key == key),
                recorded_at: entry.sequenced_at,
            },
        )?;
    }
    Ok(())
}

/// The owner said on `device` that the first code `key` is theirs.
pub(crate) fn accept(ctx: &Ctx<'_>, key: VerifyingKey, device: DeviceId) -> Result<()> {
    let accepted = Acceptance {
        at: ctx.now,
        device,
    };
    ctx.tx.put(ACCEPTED, &key.to_bytes(), &accepted)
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
        || named(&journal(ctx, &facts)?, &facts)
            .any(|(_, held)| held.statement.key == binding.statement.key)
        || ctx
            .tx
            .scan::<DeviceSetChange>(kind::DEVICE_SET_PENDING, &[])?
            .iter()
            .any(|(_, pending)| {
                matches!(pending, DeviceSetChange::RecoveryBound { binding: other }
                if other.statement.key == binding.statement.key &&
                check_binding(other, principal, &first.certificate.statement).is_ok())
            })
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
            note!(
                Warn,
                Step::Admission,
                "the first recovery code of this identity was never journaled, and it has a further device since: whoever met it before the code was made will ignore a recovery with it",
                principal
            );
        },
        "never journaled",
    )
}

/// The alert about a first code that the journal goes by, that this device did not make and that its
/// owner did not accept.
pub(crate) fn foreign(ctx: &Ctx<'_>) -> Result<Option<MonitorAlert>> {
    let mut alerts = crate::transparency::raised(ctx.tx)?.into_iter();
    Ok(alerts.find(|alert| {
        matches!(
            alert,
            MonitorAlert::UnexpectedRecoveryKey { counts: true, .. }
        )
    }))
}

/// Why a journaled recovery counts for nothing here.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Why {
    /// The journal is not read as far as the recovery.
    Unread,
    /// The journal is not read as far as the first code.
    CodeUnread,
    NoCode,
    CodeLate,
    CodeAfter,
    Checked(IgnoredRecovery),
}

/// A recovery of `principal` on `device` counts for nothing here: say why, once for each reason.
pub(crate) fn ignored(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    device: DeviceId,
    why: Why,
) -> Result<()> {
    macro_rules! say {
        ($why:literal) => {
            note!(Refused, Step::Admission, $why, principal, device)
        };
    }
    let say = || match why {
        Why::Unread => {
            say!("a recovery of an identity is ignored: its journal is not read as far as this yet")
        }
        Why::CodeUnread => say!(
            "a recovery of an identity is ignored: its journal is not read as far as its recovery code yet"
        ),
        Why::NoCode => say!(
            "a recovery of an identity is ignored: this device was told of no recovery code of it, and its journal names none"
        ),
        Why::CodeLate => say!(
            "a recovery of an identity is ignored: its first recovery code was journaled after a further device, so it does not count"
        ),
        Why::CodeAfter => say!(
            "a recovery of an identity is ignored: its first recovery code was read after this"
        ),
        Why::Checked(IgnoredRecovery::NoCode) => {
            say!("a recovery of an identity is ignored: it has no recovery code")
        }
        Why::Checked(IgnoredRecovery::Unfitting) => {
            say!("a recovery of an identity is ignored: what it announces does not fit together")
        }
        Why::Checked(IgnoredRecovery::KnownDevice) => {
            say!("a recovery of an identity is ignored: the identity has that device already")
        }
        Why::Checked(IgnoredRecovery::UsedKey) => say!(
            "a recovery of an identity is ignored: the identity has used that device key already"
        ),
        Why::Checked(IgnoredRecovery::OtherCode) => say!(
            "a recovery of an identity is ignored: its journal names another first recovery code than this device was told"
        ),
        Why::Checked(IgnoredRecovery::CodeEnded) => say!(
            "a recovery of an identity is ignored: the device that decides ended the recovery code"
        ),
        Why::Checked(IgnoredRecovery::Unchecked) => say!(
            "a recovery of an identity is ignored: it does not check against the recovery code in force"
        ),
        Why::Checked(IgnoredRecovery::TooOften) => {
            say!("a recovery of an identity is ignored: the identity was recovered too often")
        }
    };
    say_once(ctx, principal, device, say, &format!("{why:?}"))
}

fn say_once(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    device: DeviceId,
    say: impl FnOnce(),
    what: &str,
) -> Result<()> {
    let key = [
        principal.as_bytes().as_slice(),
        device.as_bytes(),
        what.as_bytes(),
    ]
    .concat();
    if ctx.tx.exists(IGNORED, &key)? {
        return Ok(());
    }
    say();
    ctx.tx.put(IGNORED, &key, &())
}

impl Endpoint {
    /// Queue what this device owes its principal's journal about the first recovery code.
    pub(crate) async fn queue_first_code(&self) -> Result<()> {
        self.run(|ctx| queue(ctx)).await
    }

    /// The alert about a first recovery code that the journal of this principal goes by, that this
    /// device did not make and nobody accepted here: somebody else may have the first device's key.
    pub async fn foreign_first_code(&self) -> Result<Option<MonitorAlert>> {
        self.run(|ctx| foreign(ctx)).await
    }

    /// Every first recovery code that this device did not make and that was accepted here.
    pub async fn accepted_first_codes(&self) -> Result<Vec<AcceptedCode>> {
        self.run(|ctx| {
            let accepted = ctx.tx.scan::<Acceptance>(ACCEPTED, &[])?.into_iter();
            accepted
                .map(|(key, Acceptance { at, device })| {
                    let key = <[u8; 32]>::try_from(key.as_slice())
                        .ok()
                        .and_then(|key| VerifyingKey::from_bytes(&key).ok())
                        .ok_or_else(|| crate::store::corrupt("accepted recovery code"))?;
                    Ok(AcceptedCode { key, at, device })
                })
                .collect()
        })
        .await
    }

    /// When the server recorded the recovery code that is in force for this principal, with its key.
    pub async fn recovery_code_recorded(&self) -> Result<Option<(VerifyingKey, Timestamp)>> {
        self.run(|ctx| {
            let principal = ctx.principal()?;
            let Some(key) = crate::recovery_handoff::in_force(ctx, principal)? else {
                return Ok(None);
            };
            let journal = crate::identity_journal::entries(ctx.tx, principal, true)?;
            if let Some(facts) = crate::facts::load(ctx.tx, principal)?
                && facts.recovery_key == Some(key)
            {
                return Ok(named(&journal, &facts)
                    .find(|(_, binding)| binding.statement.key == key)
                    .map(|(entry, _)| (key, entry.sequenced_at)));
            }
            let recorded = journal.iter().find(|entry| {
                let IdentityEvent::Record(record) = &entry.event else {
                    return false;
                };
                let put_in_force = match record {
                    IdentityRecord::DeviceSet(DeviceSetChange::RecoveryRotated {
                        rotation,
                        ..
                    }) => rotation.statement.new_key,
                    IdentityRecord::Recovery {
                        code: Some(code), ..
                    } => code.rotation.statement.new_key,
                    _ => return false,
                };
                put_in_force == key
            });
            Ok(recorded.map(|entry| (key, entry.sequenced_at)))
        })
        .await
    }

    /// Have this principal's first recovery code in its journal, as has to be before a further device
    /// is let in. `false` where the journal goes by a foreign one
    /// ([`Self::foreign_first_code`]), which no further device changes. Nothing is left to do where the principal has a further
    /// device, or no code. A server that took the code and does not show it in the journal has not
    /// recorded it (`policy-input-stale`).
    pub async fn journal_first_code(&self, client: &BrokerClient) -> Result<bool> {
        let settled = |ctx: &mut Ctx<'_>| {
            let facts = crate::facts::load(ctx.tx, ctx.principal()?)?;
            Ok(match facts {
                Some(facts) if facts.chain.len() == 1 => match &facts.recovery_binding {
                    Some(binding) => {
                        matches!(journaled(ctx, &facts)?, FirstCode::Counts(counts) if counts.statement.key == binding.statement.key)
                    }
                    None => true,
                },
                _ => true,
            })
        };
        if !self.run(settled).await? {
            self.submit_device_set_changes(client).await?;
            self.sync_identity(client).await?;
        }
        if self.foreign_first_code().await?.is_some() {
            return Ok(false);
        }
        if self.run(settled).await? {
            return Ok(true);
        }
        Err(Outcome::PolicyInputStale.into())
    }
}
