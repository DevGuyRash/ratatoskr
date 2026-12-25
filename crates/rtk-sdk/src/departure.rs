//! Members that have to leave a space: whom a revocation takes out (PRD §4.7: it "triggers MLS
//! Remove commits in every affected space, and the broker denies sends from the revoked party until
//! those commits land"), and a bridge whose attachment ended (§17.6), which was let in for that
//! attachment alone and holds the space's keys until it is out.
//!
//! Every member reads the identity journals of the others ([`Endpoint::sync_member_identities`])
//! and finds the signed word there: a device's removal from its principal's set, signed by another
//! device of the principal or its recovery signer, or the principal's expulsion, signed by the
//! identity authority of its org. That an attachment ended says the state of the space itself, or such
//! a word about whoever made it. Nothing else takes anybody out, least of all the broker's word.
//!
//! Any member that may remove the device does it by itself. They take turns in the order of the
//! roster, which is the same for all, so that usually one commits. Where two do, the sequencer
//! takes one commit and the other finds nobody left to remove. Where nobody with the right is
//! online the device stays, [`Endpoint::departures`] says so, and the first that comes back
//! removes it.

use crate::endpoint::{Ctx, TrustAnchors};
use crate::space::{self, SpaceRecord};
use crate::store::{Tx, kind};
use crate::{BrokerClient, Endpoint, Result};
use rtk_crypto::VerifyingKey;
use rtk_identity::{Expulsion, IdentityAuthorityKeyCertificate, IdentityEvent, IdentityRecord};
use rtk_proto::{DeviceCertificate, Signed};
use rtk_types::{DeviceId, DurationMs, HasOutcome, PrincipalId, SpaceId, Timestamp};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// When this device first knew that a device has to leave a space, by `space ‖ device`.
const KNOWN: &str = "departure-known";
/// The expulsions an org signed again when its root was replaced, by principal.
const REISSUED: &str = "expulsion-reissued";
/// How much longer each member waits than the one before it: a round of a daemon's maintenance, in
/// which the one before has read the same journal.
const TURN: DurationMs = DurationMs::from_mins(1);
/// The longest wait in turns, for a space where many may remove and few are online.
const LAST_TURN: u64 = 10;
/// How long one round looks for such members and waits for the broker to take their removals, in
/// all spaces together. What was committed stays queued, and the next round goes on.
const ROUND: Duration = Duration::from_secs(20);

/// Why a device has to leave a space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepartureReason {
    /// Its principal removed it from its own devices.
    DeviceRemoved,
    /// The org of its principal expelled that principal.
    Expelled,
    /// It is a bridge, and no attachment to the space stands for it any more.
    AttachmentEnded,
}

/// A device that is still in a space and has to leave it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Departure {
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub reason: DepartureReason,
}

/// An expulsion with the certificate of the authority key that signed it.
type Word = (Signed<Expulsion>, IdentityAuthorityKeyCertificate);

/// The expulsions of `principal` held here, none of them verified: the one its org signed again when
/// its root was replaced, and those in its journal.
fn words(tx: &Tx<'_>, principal: PrincipalId) -> Result<Vec<Word>> {
    let mut words: Vec<Word> = tx
        .get(REISSUED, principal.as_bytes())?
        .into_iter()
        .collect();
    for own in [true, false] {
        for entry in crate::identity_journal::journal_entries(tx, principal, own)? {
            if let IdentityEvent::Record(IdentityRecord::Expulsion {
                expulsion,
                authority,
            }) = entry.event
            {
                words.push((expulsion, authority));
            }
        }
    }
    words.retain(|(expulsion, _)| expulsion.statement.principal == principal);
    Ok(words)
}

/// Whether the org of `principal` expelled it, signed with an authority key that the org's root
/// certifies at `now`. When the broker journaled it is the broker's word, and no member can take a
/// Remove back, so a key the org gave up since expels nobody. Nor does any while the root is
/// declared compromised.
pub(crate) fn expelled(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    now: Timestamp,
    principal: PrincipalId,
) -> Result<bool> {
    let words = words(tx, principal)?;
    if words.is_empty() {
        return Ok(false);
    }
    let Some(facts) = crate::facts::load(tx, principal)? else {
        return Ok(false);
    };
    let org = facts.credential.statement.org;
    let Ok(root) = crate::receive::verdict(crate::trust::root_in(tx, trust, org))? else {
        return Ok(false);
    };
    for (expulsion, held) in words {
        let counts = |certificate: &IdentityAuthorityKeyCertificate| {
            certificate.key == held.key
                && Expulsion::verify(&expulsion, certificate, &root, now).is_ok()
        };
        if counts(&held) || root.authority(&held.key).is_some_and(counts) {
            return Ok(true);
        }
        // The certificate it came with ran out. The org renews it for as long as it uses the key,
        // and its members' credentials bring the renewed one.
        let peers = tx.scan::<crate::PrincipalFacts>(kind::PEER, &[])?;
        if peers.iter().any(|(_, facts)| counts(&facts.authority)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Every expulsion held here that `authority`, this endpoint's own authority key, signed: what has
/// to be signed again when the key is replaced.
pub(crate) fn signed_with(
    tx: &Tx<'_>,
    authority: &VerifyingKey,
) -> Result<BTreeMap<PrincipalId, Expulsion>> {
    let peers = tx.scan::<crate::PrincipalFacts>(kind::PEER, &[])?;
    let again = tx.scan::<Word>(REISSUED, &[])?;
    let principals: BTreeSet<_> = peers
        .iter()
        .map(|(_, facts)| facts.principal())
        .chain(again.iter().map(|(_, word)| word.0.statement.principal))
        .collect();
    let mut signed = BTreeMap::new();
    for principal in principals {
        let word = words(tx, principal)?
            .into_iter()
            .find(|(expulsion, _)| expulsion.verify(authority).is_ok());
        if let Some((expulsion, _)) = word {
            signed.insert(principal, expulsion.statement);
        }
    }
    Ok(signed)
}

/// Take on `expulsion`, which the org signed again with the key `authority` certifies under the root
/// now pinned here (§18.6).
pub(crate) fn take_on_reissued(
    ctx: &Ctx<'_>,
    authority: &IdentityAuthorityKeyCertificate,
    expulsion: Signed<Expulsion>,
) -> Result<()> {
    let root = crate::trust::root(ctx, expulsion.statement.org)?;
    // The certificate may have run out before this device came to pin it. Whether the word counts is
    // asked again whenever it is read.
    let last = crate::trust::last_valid(authority);
    Expulsion::verify(&expulsion, authority, &root, last)?;
    let principal = expulsion.statement.principal;
    ctx.tx.put(
        REISSUED,
        principal.as_bytes(),
        &(expulsion, authority.clone()),
    )
}

/// Why `member` of `space` has to leave it, if it has to.
pub(crate) fn reason(
    ctx: &Ctx<'_>,
    space: SpaceId,
    member: &DeviceCertificate,
) -> Result<Option<DepartureReason>> {
    let (tx, trust) = (ctx.tx, &ctx.inner.trust);
    if expelled(tx, trust, ctx.now, member.principal)? {
        return Ok(Some(DepartureReason::Expelled));
    }
    if let Some(facts) = crate::facts::load(tx, member.principal)?
        && removal_of(ctx, &facts, member.device)?.is_some()
    {
        return Ok(Some(DepartureReason::DeviceRemoved));
    }
    let ended = crate::bridge_approval::ended_for(ctx, space, member)?;
    Ok(ended.then_some(DepartureReason::AttachmentEnded))
}

/// When the statement that removed `device` from its principal's set says it did, if one counts.
fn removal_of(
    ctx: &Ctx<'_>,
    facts: &crate::PrincipalFacts,
    device: DeviceId,
) -> Result<Option<Timestamp>> {
    let named = facts
        .removals
        .iter()
        .map(|removal| &removal.removal.statement)
        .find(|removal| removal.device == device);
    // Rebuilding the set checks every signature in it, so only where it can matter.
    let Some(removal) = named else {
        return Ok(None);
    };
    let removed = facts
        .device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?
        .device(device)
        .is_some_and(|device| !device.is_active());
    Ok(removed.then_some(removal.removed_at))
}

/// When what descends from `device` of `principal` ended with it (§4.7): where the identity journal
/// holds the first signed word, read here, that takes the device or the principal away. The journal
/// says it before any commit takes them out of a space, and some spaces have nobody who may commit.
/// About a principal this endpoint holds nothing of it cannot tell, which is a refusal.
pub(crate) fn revoked_at(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    device: DeviceId,
) -> Result<Option<Timestamp>> {
    let (tx, trust) = (ctx.tx, &ctx.inner.trust);
    let facts = crate::facts::load(tx, principal)?.ok_or(rtk_types::Outcome::NotAdmitted)?;
    let mut journal = crate::identity_journal::journal_entries(tx, principal, true)?;
    journal.extend(crate::identity_journal::journal_entries(
        tx, principal, false,
    )?);
    let first = |is: &dyn Fn(&IdentityRecord) -> bool| {
        let entries = journal.iter();
        let named =
            entries.filter(|entry| matches!(&entry.event, IdentityEvent::Record(r) if is(r)));
        named.map(|entry| entry.sequenced_at).min()
    };
    let mut ends = Vec::new();
    if let Some(stated) = removal_of(ctx, &facts, device)? {
        let journaled = first(&|record| {
            matches!(
                record,
                IdentityRecord::DeviceSet(rtk_identity::DeviceSetChange::Removed { removal, .. })
                    if removal.statement.device == device
            )
        });
        ends.push(journaled.unwrap_or(stated));
    }
    if expelled(tx, trust, ctx.now, principal)? {
        let journaled = first(&|record| matches!(record, IdentityRecord::Expulsion { .. }));
        let stated = words(tx, principal)?;
        let stated = stated.iter().map(|(word, _)| word.statement.at).min();
        ends.extend(journaled.or(stated));
    }
    // A principal that its org issued anew stands no more once nobody can object to that (§4.6).
    if first(&|record| matches!(record, IdentityRecord::Recovery { .. })).is_some() {
        ends.extend(crate::identity_journal::reissued_at(
            tx, trust, ctx.now, principal,
        )?);
    }
    Ok(ends.into_iter().min())
}

fn departures(
    ctx: &Ctx<'_>,
    space: SpaceId,
    roster: &[DeviceCertificate],
) -> Result<Vec<Departure>> {
    let mut departures = Vec::new();
    for member in roster {
        // What cannot be judged now, such as an org whose root is not known here, stays.
        if let Ok(Some(reason)) = crate::receive::verdict(reason(ctx, space, member))? {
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
    let leaving = departures(ctx, space, &roster)?;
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
    /// Who is still in `space` and has to leave it (§4.7, §17.6).
    pub async fn departures(&self, space: SpaceId) -> Result<Vec<Departure>> {
        self.run(move |ctx| {
            if !space::load(ctx.tx, space)?.is_operational() {
                return Ok(Vec::new());
            }
            let roster = space::shown_roster(ctx, space)?;
            departures(ctx, space, &roster)
        })
        .await
    }

    /// Whether `member` is on its way out of `space`: it asked to leave, or one of its devices has to.
    pub async fn is_departing(&self, space: SpaceId, member: PrincipalId) -> Result<bool> {
        let asked = self
            .run(move |ctx| {
                Ok(crate::space_management::leaving(ctx.tx, space)?.contains_key(&member))
            })
            .await?;
        let departures = self.departures(space).await?;
        Ok(asked || departures.iter().any(|gone| gone.principal == member))
    }

    /// How much `member` has said in `space` as far as this device knows, in any stay there. It only
    /// grows, and only a device that joined can make it grow.
    pub async fn heard_from(&self, space: SpaceId, member: PrincipalId) -> Result<u64> {
        self.run(move |ctx| {
            let roster = space::roster(ctx, space)?;
            let heads = crate::chain::heads(ctx.tx, space)?;
            Ok(heads
                .iter()
                .filter(|head| {
                    let of =
                        |of: &DeviceCertificate| of.principal == member && of.device == head.sender;
                    roster.iter().any(of)
                })
                .fold(0u64, |sum, head| sum.saturating_add(head.position)))
        })
        .await
    }

    /// Remove from every space of this device whoever has to leave it, where this device may and it
    /// is its turn. A removal that another member's commit overtook is looked at again in the next
    /// round. So is what is left after [`ROUND`], so that a slow broker holds up nothing else.
    pub async fn remove_departed(&self, client: &BrokerClient) -> Result<()> {
        tokio::time::timeout(ROUND, self.remove_all_departed(client))
            .await
            .unwrap_or(Ok(()))
    }

    async fn remove_all_departed(&self, client: &BrokerClient) -> Result<()> {
        for space in self.spaces().await? {
            while let Some(device) = self.run(move |ctx| next(ctx, space)).await? {
                let removed = async {
                    let commit = self.remove_device(space, device).await?;
                    client.wait_accepted(commit, ROUND).await
                };
                match removed.await {
                    Ok(_) => {
                        tracing::info!(target: "rtk_sdk", %space, %device, "removed a member that had to leave");
                    }
                    Err(error) => {
                        tracing::debug!(target: "rtk_sdk", %space, %device, outcome = %error.outcome(), "a member that has to leave was not removed now");
                        break;
                    }
                }
            }
        }
        Ok(())
    }
}
