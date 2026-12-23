//! Members that a revocation takes out of a space (PRD §4.7): it "triggers MLS Remove commits in
//! every affected space, and the broker denies sends from the revoked party until those commits
//! land".
//!
//! Every member reads the identity journals of the others ([`Endpoint::sync_member_identities`])
//! and finds the signed word there: a device's removal from its principal's set, signed by another
//! device of the principal or its recovery signer, or the principal's expulsion, signed by the
//! identity authority of its org. Nothing else takes anybody out, least of all the broker's word.
//!
//! Any member that may remove the device does it by itself. They take turns in the order of the
//! roster, which is the same for all, so that usually one commits. Where two do, the sequencer
//! takes one commit and the other finds nobody left to remove. Where nobody with the right is
//! online the device stays, [`Endpoint::departures`] says so, and the first that comes back
//! removes it.

use crate::endpoint::{Ctx, TrustAnchors};
use crate::space::{self, SpaceRecord};
use crate::store::Tx;
use crate::{BrokerClient, Endpoint, Result};
use rtk_identity::{IdentityEvent, IdentityRecord};
use rtk_proto::DeviceCertificate;
use rtk_types::{DeviceId, DurationMs, HasOutcome, PrincipalId, SpaceId, Timestamp};
use std::time::Duration;

/// When this device first knew that a device has to leave a space, by `space ‖ device`.
const KNOWN: &str = "departure-known";
/// How much longer each member waits than the one before it: a round of a daemon's maintenance, in
/// which the one before has read the same journal.
const TURN: DurationMs = DurationMs::from_mins(1);
/// The longest wait in turns, for a space where many may remove and few are online.
const LAST_TURN: u64 = 10;
const COMMIT_TIMEOUT: Duration = Duration::from_secs(20);

/// Why a device has to leave a space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepartureReason {
    /// Its principal removed it from its own devices.
    DeviceRemoved,
    /// The org of its principal expelled that principal.
    Expelled,
}

/// A device that is still in a space and has to leave it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Departure {
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub reason: DepartureReason,
}

/// Whether the journal of `principal` held here carries its expulsion, signed by an identity
/// authority its org's root certified when it was journaled. It is final. While the root is
/// declared compromised it counts for nothing: whoever holds the root can make an authority.
pub(crate) fn expelled(tx: &Tx<'_>, trust: &TrustAnchors, principal: PrincipalId) -> Result<bool> {
    let mut entries = crate::identity_journal::journal_entries(tx, principal, true)?;
    if entries.is_empty() {
        entries = crate::identity_journal::journal_entries(tx, principal, false)?;
    }
    for entry in entries {
        let IdentityEvent::Record(IdentityRecord::Expulsion {
            expulsion,
            authority,
        }) = entry.event
        else {
            continue;
        };
        let Some(facts) = crate::facts::load(tx, principal)? else {
            return Ok(false);
        };
        let org = facts.credential.statement.org;
        if crate::trust::root_in(tx, trust, org)?.is_compromised() {
            return Ok(false);
        }
        let root = crate::trust::root_behind(tx, trust, org, &authority)?;
        if rtk_identity::Expulsion::verify(&expulsion, &authority, &root, entry.sequenced_at)
            .is_ok()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Why `member` has to leave the spaces it is in, if it has to.
fn reason(ctx: &Ctx<'_>, member: &DeviceCertificate) -> Result<Option<DepartureReason>> {
    let (tx, trust) = (ctx.tx, &ctx.inner.trust);
    if expelled(tx, trust, member.principal)? {
        return Ok(Some(DepartureReason::Expelled));
    }
    let Some(facts) = crate::facts::load(tx, member.principal)? else {
        return Ok(None);
    };
    // Rebuilding the set checks every signature in it, so only where it can matter.
    let named = facts
        .removals
        .iter()
        .any(|removal| removal.removal.statement.device == member.device);
    let removed = named
        && facts
            .device_set_with_trust(tx, ctx.now, trust)?
            .device(member.device)
            .is_some_and(|device| !device.is_active());
    Ok(removed.then_some(DepartureReason::DeviceRemoved))
}

fn departures(ctx: &Ctx<'_>, roster: &[DeviceCertificate]) -> Result<Vec<Departure>> {
    let mut departures = Vec::new();
    for member in roster {
        // What cannot be judged now, such as an org whose root is not known here, stays.
        if let Ok(Some(reason)) = crate::receive::verdict(reason(ctx, member))? {
            departures.push(Departure {
                principal: member.principal,
                device: member.device,
                reason,
            });
        }
    }
    Ok(departures)
}

/// The place of this device among the members of `roster` that may remove `target`, if it is one.
/// Whoever has to leave itself takes no turn.
fn turn(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    roster: &[DeviceCertificate],
    leaving: &[Departure],
    target: &Departure,
) -> Result<Option<u64>> {
    let mut before = 0u64;
    for member in roster {
        if leaving.iter().any(|other| other.device == member.device) {
            continue;
        }
        let target = (target.principal, target.device);
        let right = space::removal_right(ctx, record, member.principal, target);
        if crate::receive::verdict(right)?.is_err() {
            continue;
        }
        if member.device == ctx.inner.device {
            return Ok(Some(before.min(LAST_TURN)));
        }
        before = before.saturating_add(1);
    }
    Ok(None)
}

/// The next member of `space` to remove whose removal is this device's turn, if there is one.
fn next(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Option<DeviceId>> {
    let Some(record) = space::find(ctx.tx, space)? else {
        return Ok(None);
    };
    // One commit at a time: what is on its way now changes the roster.
    if !record.is_operational() || record.pending_commit.is_some() {
        return Ok(None);
    }
    let roster = space::roster(ctx, space)?;
    let leaving = departures(ctx, &roster)?;
    // Whoever is out or stays after all is forgotten, so that a later departure waits anew.
    for (key, _) in ctx.tx.scan::<Timestamp>(KNOWN, space.as_bytes())? {
        let device = &key[space.as_bytes().len()..];
        if !leaving.iter().any(|gone| gone.device.as_bytes() == device) {
            ctx.tx.delete(KNOWN, &key)?;
        }
    }
    let mut due = None;
    for departure in &leaving {
        let Some(turn) = turn(ctx, &record, &roster, &leaving, departure)? else {
            continue;
        };
        let key = [
            space.as_bytes().as_slice(),
            departure.device.as_bytes().as_slice(),
        ]
        .concat();
        let known = match ctx.tx.get::<Timestamp>(KNOWN, &key)? {
            Some(known) => known,
            None => {
                ctx.tx.put(KNOWN, &key, &ctx.now)?;
                ctx.now
            }
        };
        let wait = TURN.as_millis().saturating_mul(turn);
        if due.is_none() && ctx.now.saturating_since(known).as_millis() >= wait {
            due = Some(departure.device);
        }
    }
    Ok(due)
}

impl Endpoint {
    /// Who is still in `space` though a signed revocation takes it out (§4.7).
    pub async fn departures(&self, space: SpaceId) -> Result<Vec<Departure>> {
        self.run(move |ctx| {
            if !space::load(ctx.tx, space)?.is_operational() {
                return Ok(Vec::new());
            }
            let roster = space::roster(ctx, space)?;
            departures(ctx, &roster)
        })
        .await
    }

    /// Remove from every space of this device whoever has to leave it, where this device may and it
    /// is its turn. A removal that another member's commit overtook is looked at again in the next
    /// round; so is one the broker did not take in time.
    pub async fn remove_departed(&self, client: &BrokerClient) -> Result<()> {
        for space in self.spaces().await? {
            while let Some(device) = self.run(move |ctx| next(ctx, space)).await? {
                let removed = async {
                    let commit = self.remove_device(space, device).await?;
                    client.wait_accepted(commit, COMMIT_TIMEOUT).await
                };
                match removed.await {
                    Ok(_) => {
                        tracing::info!(target: "rtk_sdk", %space, %device, "removed a revoked member");
                    }
                    Err(error) => {
                        tracing::debug!(target: "rtk_sdk", %space, %device, outcome = %error.outcome(), "a revoked member was not removed now");
                        break;
                    }
                }
            }
        }
        Ok(())
    }
}
