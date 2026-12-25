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
use rtk_identity::{
    DeviceSetChange, IdentityEvent, IdentityRecord, JournaledIdentity, RecoveryBinding,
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
    /// It names this one before every further device it has, but not every device known here. Another
    /// reader may know of none beside, so this one stands against any other code, and is not taken on.
    Doubtful(Box<Signed<RecoveryBinding>>),
    /// This one counts, for every reader.
    Counts(Box<Signed<RecoveryBinding>>),
}

/// Why no code is held of the principal of `facts`.
pub(crate) fn why_none(ctx: &Ctx<'_>, facts: &PrincipalFacts) -> Result<&'static str> {
    if ahead(ctx, facts)? {
        return Ok("its journal is not read as far as this yet");
    }
    Ok(match journaled(ctx, facts)? {
        FirstCode::Unnamed => {
            "this device was told of no recovery code of it, and its journal names none"
        }
        FirstCode::Unread => "its journal is not read as far as its recovery code yet",
        FirstCode::Late | FirstCode::Doubtful(_) => {
            "its first recovery code was journaled after a further device, so it does not count"
        }
        FirstCode::Counts(_) => {
            "its first recovery code waits until its journal has every change of its devices that is known here"
        }
    })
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
    crate::identity_journal::entries(ctx.tx, principal, principal == ctx.principal()?)
}

/// Every first code in `journal` that the first device in `facts` signed, with its entry.
fn named<'a>(
    journal: &'a [JournaledIdentity],
    facts: &'a PrincipalFacts,
) -> impl Iterator<Item = (&'a JournaledIdentity, &'a Signed<RecoveryBinding>)> {
    journal.iter().filter_map(|entry| {
        let IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::RecoveryBound {
            binding,
        })) = &entry.event
        else {
            return None;
        };
        let first = &facts.chain.first()?.certificate.statement;
        check_binding(binding, facts.principal(), first).ok()?;
        Some((entry, binding))
    })
}

/// What the journal says about the first recovery code of the principal of `facts`.
pub(crate) fn journaled(ctx: &Ctx<'_>, facts: &PrincipalFacts) -> Result<FirstCode> {
    let journal = journal(ctx, facts)?;
    let Some((entry, binding)) = named(&journal, facts).next() else {
        return Ok(FirstCode::Unnamed);
    };
    let position = entry.position;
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
    let binding = Box::new(binding.clone());
    Ok(
        if further.all(|entry| admitted.contains(&&entry.certificate)) {
            FirstCode::Counts(binding)
        } else {
            FirstCode::Doubtful(binding)
        },
    )
}

/// Whether the journal names another first code than the one `facts` hold: then neither brings the
/// principal back. The journal alone decides that, not which other devices this endpoint was shown.
pub(crate) fn contradicted(ctx: &Ctx<'_>, facts: &PrincipalFacts) -> Result<bool> {
    Ok(match journaled(ctx, facts)? {
        FirstCode::Counts(binding) | FirstCode::Doubtful(binding) => facts
            .recovery_binding
            .as_ref()
            .is_some_and(|held| *held != *binding),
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

/// Take on the first code that `principal`'s journal names, where none is held here. A device of the
/// principal goes by the journal also where it made another code or was told of one: it sees what the
/// others accept, and its owner can object to a recovery with a code that is not theirs. The alert
/// about that code stays until they accept it. One case is left out: a device that made a code and
/// already changed it when it first reads another one before it keeps its own, because what it changed
/// may not be journaled yet. Members accept a recovery with the other code then, and this device does
/// not show it.
///
/// What followed the code in the journal rests on it: a later code did not check without it, and a
/// change after that one is held in its place already. So the changes are taken again in the order of
/// the journal, as everybody has them who read it from the start. Until the journal has all that is
/// held here, the code waits: no device and no removal is lost over it. A change of a device's key is
/// journaled only once every space has it, so one that the journal lacks is kept beside.
pub(crate) fn take_on(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<()> {
    let Some(held) = crate::facts::load(ctx.tx, principal)? else {
        return Ok(());
    };
    let journaled = journaled(ctx, &held)?;
    let own = principal == ctx.principal()?;
    if own {
        report_foreign(ctx, &held, &journaled)?;
    }
    let FirstCode::Counts(binding) = journaled else {
        return Ok(());
    };
    let binding = *binding;
    let replaces =
        own && held.recovery_changes.is_empty() && held.recovery_binding.as_ref() != Some(&binding);
    if (held.recovery_binding.is_some() && !replaces) || ahead(ctx, &held)? {
        return Ok(());
    }
    let first = PrincipalFacts {
        chain: held.chain.iter().take(1).cloned().collect(),
        recovery_key: Some(binding.statement.key),
        recovery_binding: Some(binding),
        recovery_changes: Vec::new(),
        removals: Vec::new(),
        rotations: Vec::new(),
        ..held.clone()
    };
    let set = first.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust);
    if let Err(outcome) = crate::receive::verdict(set)? {
        tracing::warn!(target: "rtk_sdk", %principal, %outcome, "a journaled first recovery code did not check");
        return Ok(());
    }
    ctx.tx.put(kind::PEER, principal.as_bytes(), &first)?;
    let through = crate::identity_journal::read_through(ctx, principal)?;
    for notice in crate::identity_journal::entries_of(ctx.tx, principal, own)? {
        crate::identity_journal::learn_device_set(ctx, &notice, through)?;
    }
    let replayed = crate::facts::load(ctx.tx, principal)?.unwrap_or(first);
    let complete = held
        .chain
        .iter()
        .all(|entry| replayed.chain.contains(entry))
        && held.removals.iter().all(|held| {
            let device = held.removal.statement.device;
            let mut removed = replayed.removals.iter();
            removed.any(|removal| removal.removal.statement.device == device)
        });
    if !complete {
        return ctx.tx.put(kind::PEER, principal.as_bytes(), &held);
    }
    for change in &held.rotations {
        keep_rotation(ctx, principal, change)?;
    }
    Ok(())
}

/// Keep the change of a device's key that was held here, where the journal has not brought it. It
/// stays in its place, which the later cards of the principal name too.
fn keep_rotation(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    change: &crate::facts::KeyRotationRecord,
) -> Result<()> {
    let Some(mut facts) = crate::facts::load(ctx.tx, principal)? else {
        return Ok(());
    };
    let mut known = facts.rotations.iter();
    if known.any(|known| known.rotation == change.rotation) {
        return Ok(());
    }
    facts.rotations.push(change.clone());
    let kept = crate::facts::record(ctx.tx, &ctx.inner.trust, ctx.now, facts);
    if let Err(outcome) = crate::receive::verdict(kept)? {
        tracing::warn!(target: "rtk_sdk", %principal, device = %change.rotation.device, %outcome, "a change of a device's key does not fit the journal of its identity and is dropped");
    }
    Ok(())
}

/// Show the owner of this device every first code in their own journal that it neither made nor was
/// told of when it was linked: somebody else may have the first device's key (§7.6).
fn report_foreign(ctx: &Ctx<'_>, facts: &PrincipalFacts, journaled: &FirstCode) -> Result<()> {
    if *journaled == FirstCode::Unread {
        return Ok(());
    }
    let made = crate::recovery_handoff::made_here(ctx, facts.principal())?;
    for (entry, binding) in named(&journal(ctx, facts)?, facts) {
        let key = binding.statement.key;
        if [made, facts.recovery_key].contains(&Some(key)) || is_accepted(ctx, key)? {
            continue;
        }
        crate::transparency::raise(
            ctx,
            MonitorAlert::UnexpectedRecoveryKey {
                key,
                counts: matches!(journaled, FirstCode::Counts(counts) if **counts == *binding),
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
            let recorded = journal.iter().find(|entry| {
                let IdentityEvent::Record(record) = &entry.event else {
                    return false;
                };
                let put_in_force = match record {
                    IdentityRecord::DeviceSet(DeviceSetChange::RecoveryBound { binding }) => {
                        binding.statement.key
                    }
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
                        matches!(journaled(ctx, &facts)?, FirstCode::Counts(counts) if *counts == *binding)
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
