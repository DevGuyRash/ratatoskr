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
use crate::{BrokerClient, Endpoint, OutboxId, OutboxStatus, Result};
use rtk_crypto::VerifyingKey;
use rtk_env::log::{Step, note};
use rtk_identity::{Expulsion, IdentityAuthorityKeyCertificate, IdentityEvent, IdentityRecord};
use rtk_proto::{DeviceCertificate, Signed};
use rtk_types::{DeviceId, DurationMs, HasOutcome, PrincipalId, SpaceId, Timestamp};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use tokio::sync::mpsc;

/// A journal advance concerns all spaces shared with that principal. A
/// settled native order concerns just its own space.
pub(crate) type Affected = std::sync::Arc<[SpaceId]>;

/// When this device first knew that a device has to leave a space, by space and scoped device slot.
const KNOWN: &str = "departure-known";
/// The expulsions an org signed again when its root was replaced, by principal.
const REISSUED: &str = "expulsion-reissued";
/// How much longer each member waits than the one before it: a round of a daemon's maintenance, in
/// which the one before has read the same journal.
const TURN: DurationMs = DurationMs::from_mins(1);
/// The longest wait in turns, for a space where many may remove and few are online.
const LAST_TURN: u64 = 10;
/// Final acceptance wait shared by all spaces. Outstanding commits remain durable.
const ROUND: Duration = Duration::from_secs(20);

/// Why a device has to leave a space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepartureReason {
    /// Its principal or the organization removed this particular device.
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
        .scan::<Word>(REISSUED, principal.as_bytes())?
        .into_iter()
        .map(|(_, word)| word)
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
    Ok(expulsion(tx, trust, now, principal, None)?.is_some())
}

fn expulsion(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    now: Timestamp,
    principal: PrincipalId,
    device: Option<DeviceId>,
) -> Result<Option<Word>> {
    let words = words(tx, principal)?;
    if words.is_empty() {
        return Ok(None);
    }
    let Some(facts) = crate::facts::load(tx, principal)? else {
        return Ok(None);
    };
    let org = facts.credential.statement.org;
    let Ok(root) = crate::receive::verdict(crate::trust::root_in(tx, trust, org))? else {
        return Ok(None);
    };
    for (expulsion, held) in words {
        if expulsion.statement.device != device {
            continue;
        }
        let counts = |certificate: &IdentityAuthorityKeyCertificate| {
            certificate.key == held.key
                && Expulsion::verify(&expulsion, certificate, &root, now).is_ok()
        };
        if counts(&held) {
            return Ok(Some((expulsion, held)));
        }
        if let Some(cert) = root.authority(&held.key).filter(|cert| counts(cert)) {
            return Ok(Some((expulsion, cert.clone())));
        }
        // The certificate it came with ran out. The org renews it for as long as it uses the key,
        // and its members' credentials bring the renewed one.
        let peers = tx.scan::<crate::PrincipalFacts>(kind::PEER, &[])?;
        if let Some((_, facts)) = peers
            .into_iter()
            .find(|(_, facts)| counts(&facts.authority))
        {
            return Ok(Some((expulsion, facts.authority)));
        }
    }
    Ok(None)
}

/// Decisions carried through a previous replacement. Keep them even for
/// principals whose cards this machine no longer has.
pub(crate) fn signed_with(
    tx: &Tx<'_>,
    authority: &VerifyingKey,
) -> Result<BTreeMap<(PrincipalId, Option<DeviceId>), Expulsion>> {
    let mut signed = BTreeMap::new();
    for (_, (expulsion, _)) in tx.scan::<Word>(REISSUED, &[])? {
        if expulsion.verify(authority).is_ok() {
            let word = expulsion.statement;
            signed.insert((word.principal, word.device), word);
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
    let mut key = expulsion.statement.principal.as_bytes().to_vec();
    if let Some(device) = expulsion.statement.device {
        key.extend_from_slice(device.as_bytes());
    }
    ctx.tx.put(REISSUED, &key, &(expulsion, authority.clone()))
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
    if expulsion(tx, trust, ctx.now, member.principal, Some(member.device))?.is_some() {
        return Ok(Some(DepartureReason::DeviceRemoved));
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
        .find(|held| held.removal.statement.device == device);
    // Rebuilding the set checks every signature in it, so only where it can matter.
    let Some(removal) = named else {
        return Ok(None);
    };
    let set = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
    let removed = set.device(device).is_some_and(|device| !device.is_active());
    // A recovered signer or its descendant may already have lost its
    // authority. This also guards evidence supplied outside the turn loop.
    if removed
        && facts.chain.iter().any(|entry| {
            let id = entry.certificate.statement.device;
            set.had(id, &removal.signer) && set.recovered_through(id).is_some()
        })
        && !read_removal(ctx, &removal.removal)?
    {
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Journal,
            "waiting for the journal through a recovered device's removal",
            device
        );
        return Ok(None);
    }
    if removed && !decision_read(ctx, facts, &removal.removal)? {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Admission,
            "deciding device removal lacks journaled authorization",
            device
        );
        return Ok(None);
    }
    Ok(removed.then_some(removal.removal.statement.removed_at))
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
    for scope in [None, Some(device)] {
        if let Some((word, _)) = expulsion(tx, trust, ctx.now, principal, scope)? {
            let journaled = first(
                &|record| matches!(record, IdentityRecord::Expulsion { expulsion, .. } if *expulsion == word),
            );
            ends.push(journaled.unwrap_or(word.statement.at));
        }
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

/// A peer can read a principal's journal only while they still share a space. Send
/// the evidence before taking the last device out, including for peers currently offline.
pub(crate) const CONTROL: &str = "rtk-sdk.departure";
const PROVED: &str = "departure-proved";

#[derive(serde::Serialize, serde::Deserialize)]
enum Evidence {
    Expelled(Box<Word>),
    Removed(Box<crate::facts::DeviceHistory>),
}

pub(crate) fn announce(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    principal: PrincipalId,
    device: DeviceId,
) -> Result<()> {
    let word = match expulsion(ctx.tx, &ctx.inner.trust, ctx.now, principal, None)? {
        Some(word) => Some(word),
        None => expulsion(ctx.tx, &ctx.inner.trust, ctx.now, principal, Some(device))?,
    };
    let evidence = if let Some(word) = word {
        Evidence::Expelled(Box::new(word))
    } else {
        let facts =
            crate::facts::load(ctx.tx, principal)?.ok_or(rtk_types::Outcome::PolicyDenied)?;
        if removal_of(ctx, &facts, device)?.is_none() {
            return Err(rtk_types::Outcome::PolicyDenied.into());
        }
        Evidence::Removed(Box::new(facts.device_history()))
    };
    let control = rtk_proto::ControlPayload::Domain {
        name: CONTROL.into(),
        body: rtk_codec::to_vec(&(principal, device, evidence))?,
    };
    crate::outbox::queue(
        ctx,
        crate::Compose::new(
            record.space,
            record.main_thread,
            rtk_proto::Payload::Control(control),
        ),
    )?;
    if !crate::outbox::prepare_queued(ctx, record.space)? {
        return Err(rtk_types::Outcome::PolicyInputStale.into());
    }
    Ok(())
}

fn device_key(space: SpaceId, sender: DeviceId) -> Vec<u8> {
    [space.as_bytes().as_slice(), sender.as_bytes().as_slice()].concat()
}

pub(crate) fn receive(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    sender: DeviceId,
    at: Timestamp,
    bytes: &[u8],
) -> Result<()> {
    let (principal, device, evidence): (PrincipalId, DeviceId, Evidence) =
        rtk_codec::from_slice_with_limits(
            bytes,
            rtk_codec::Limits {
                max_size: 4 * 1024 * 1024,
                max_depth: 24,
                max_seq_len: 4096,
            },
        )?;
    let held = crate::facts::load(ctx.tx, principal)?.ok_or(rtk_types::Outcome::NotAdmitted)?;
    let valid = match evidence {
        Evidence::Expelled(word) => {
            let (signed, certificate) = *word;
            let root = crate::trust::root(ctx, held.credential.statement.org)?;
            signed.statement.principal == principal
                && signed
                    .statement
                    .device
                    .is_none_or(|target| target == device)
                && Expulsion::verify(&signed, &certificate, &root, at).is_ok()
        }
        Evidence::Removed(history) => {
            let facts = history.with_identity(&held, principal)?;
            removal_of(ctx, &held, device)?.is_some()
                || (facts.chain.starts_with(&held.chain)
                    && facts.removals.starts_with(&held.removals)
                    && facts.rotations.starts_with(&held.rotations)
                    && facts.recovery_changes.starts_with(&held.recovery_changes)
                    && removal_of(ctx, &facts, device)?.is_some())
        }
    };
    if !valid {
        return Err(rtk_types::Outcome::PolicyDenied.into());
    }
    ctx.tx.put(
        PROVED,
        &device_key(record.space, sender),
        &(
            record.joined_at,
            record.membership_generation,
            principal,
            device,
        ),
    )
}

pub(crate) fn proved(
    tx: &Tx<'_>,
    record: &SpaceRecord,
    summary: &rtk_mls::CommitSummary,
) -> Result<bool> {
    let [member] = summary.removes.as_slice() else {
        return Ok(false);
    };
    if !summary.adds.is_empty() || summary.policy != summary.previous_policy {
        return Ok(false);
    }
    let expected = (
        record.joined_at,
        record.membership_generation,
        member.principal,
        member.device,
    );
    Ok(tx.get(
        PROVED,
        &device_key(
            record.space,
            crate::chain::slot(
                tx,
                record.space,
                summary.committer.principal,
                summary.committer.device,
            )?,
        ),
    )? == Some(expected))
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
        if leaving
            .iter()
            .any(|other| other.principal == member.principal && other.device == member.device)
        {
            continue;
        }
        if target.reason == DepartureReason::AttachmentEnded
            && crate::receive::verdict(space::removal_right(
                ctx,
                record,
                member.principal,
                (target.principal, target.device),
            ))?
            .is_err()
        {
            continue;
        }
        if member.principal == ctx.principal()? && member.device == ctx.inner.device {
            // A bridge still reads new messages until it is out. Do not wait minutes for
            // an earlier administrator that may be offline.
            return Ok(Some(if target.reason == DepartureReason::AttachmentEnded {
                0
            } else {
                before.min(LAST_TURN)
            }));
        }
        before = before.saturating_add(1);
    }
    Ok(None)
}

/// A notice can outrun earlier objections. Wait for the ordered journal to
/// cover the removal that the identity layer accepted before acting on it.
/// Bridge attachments and expulsions, also of a single device, have independent sources.
fn covered(ctx: &Ctx<'_>, departure: &Departure) -> Result<bool> {
    if departure.reason != DepartureReason::DeviceRemoved {
        return Ok(true);
    }
    let principal = departure.principal;
    // The org's own word about this one device needs no removal in the journal: the authority says it
    // where there is none.
    let word = expulsion(
        ctx.tx,
        &ctx.inner.trust,
        ctx.now,
        principal,
        Some(departure.device),
    )?;
    if word.is_some() {
        return Ok(true);
    }
    let Some(facts) = crate::facts::load(ctx.tx, principal)? else {
        return Ok(false);
    };
    let Some(held) = facts
        .removals
        .iter()
        .find(|held| held.removal.statement.device == departure.device)
    else {
        return Ok(false);
    };
    read_removal(ctx, &held.removal)
}

/// A history carried as evidence can contain a device signature which the journal rejected.
/// Require the precise decision in the replayed prefix whenever the target has claimed custody.
pub(crate) fn decision_read(
    ctx: &Ctx<'_>,
    facts: &crate::PrincipalFacts,
    removal: &Signed<rtk_identity::DeviceSetRemoval>,
) -> Result<bool> {
    let Some(initial) = facts.credential.statement.controller_set.as_ref() else {
        return Ok(true);
    };
    let principal = removal.statement.principal;
    let device = removal.statement.device;
    let mut entries =
        crate::identity_journal::journal_entries(ctx.tx, principal, principal == ctx.principal()?)?;
    if removal.statement.ground.is_none()
        && !entries.iter().any(|entry| match &entry.event {
            IdentityEvent::Record(IdentityRecord::Posture {
                status: Some(status),
                ..
            }) => status.statement.deciding == Some(device),
            IdentityEvent::Record(IdentityRecord::DeviceStanding(s)) => {
                s.statement.device == device && !s.statement.controllers.is_empty()
            }
            IdentityEvent::Record(IdentityRecord::Recovery {
                controllers: Some(c),
                ..
            }) => c.standing.statement.device == device,
            _ => false,
        })
    {
        return Ok(true);
    }
    let through = crate::identity_journal::read_through(ctx, principal)?;
    entries.retain(|entry| entry.position <= through);
    let first = facts.chain.first().ok_or(rtk_types::Outcome::NotAdmitted)?;
    let root = crate::trust::root(ctx, facts.credential.statement.org)?;
    let index = rtk_identity::JournalIndex::of(&entries);
    let history = rtk_identity::history::History::listed(
        &first.certificate,
        facts.recovery_key,
        facts.credential.statement.objection_windows.clone(),
        ctx.now,
        &index,
    )?
    .with_credential(&facts.credential.statement)?
    .follow(
        &entries,
        &mut rtk_identity::ContestedDevices::default(),
        Some(initial),
        Some(&root),
    )?;
    Ok(history
        .facts
        .removals
        .iter()
        .any(|held| &held.removal == removal))
}

fn read_removal(ctx: &Ctx<'_>, expected: &Signed<rtk_identity::DeviceSetRemoval>) -> Result<bool> {
    let principal = expected.statement.principal;
    let through = crate::identity_journal::read_through(ctx, principal)?;
    let journal =
        crate::identity_journal::journal_entries(ctx.tx, principal, principal == ctx.principal()?)?;
    for entry in journal {
        if entry.position > through {
            break;
        }
        let removal = match entry.event {
            IdentityEvent::Record(IdentityRecord::DeviceSet(
                rtk_identity::DeviceSetChange::Removed { removal, .. },
            )) => removal,
            IdentityEvent::Record(IdentityRecord::Settlement(settlement)) => settlement.removal,
            _ => continue,
        };
        if &removal == expected {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The next member of `space` to remove whose removal is this device's turn, if there is one, and how
/// long the first turn of this device that is still to come takes.
fn turns(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<(Option<Departure>, Option<DurationMs>)> {
    let Some(record) = space::find(ctx.tx, space)? else {
        return Ok((None, None));
    };
    // One commit at a time: what is on its way now changes the roster.
    if !record.is_operational() || record.pending_commit.is_some() {
        return Ok((None, None));
    }
    let roster = space::roster(ctx, space)?;
    let leaving = departures(ctx, space, &roster)?;
    // Whoever is out or stays after all is forgotten, so that a later departure waits anew.
    let keys = leaving
        .iter()
        .map(|gone| {
            let slot = crate::chain::slot(ctx.tx, space, gone.principal, gone.device)?;
            Ok(device_key(space, slot))
        })
        .collect::<Result<Vec<_>>>()?;
    for (key, _) in ctx.tx.scan::<Timestamp>(KNOWN, space.as_bytes())? {
        if !keys.contains(&key) {
            ctx.tx.delete(KNOWN, &key)?;
        }
    }
    let (mut due, mut soonest) = (None, None);
    for (departure, key) in leaving.iter().zip(keys) {
        let Some(turn) = turn(ctx, &record, &roster, &leaving, departure)? else {
            continue;
        };
        let known = match ctx.tx.get::<Timestamp>(KNOWN, &key)? {
            Some(known) => known,
            None => {
                ctx.tx.put(KNOWN, &key, &ctx.now)?;
                ctx.now
            }
        };
        let turn = known.saturating_add(DurationMs::from_millis(
            TURN.as_millis().saturating_mul(turn),
        ));
        if ctx.now < turn {
            let left = turn.saturating_since(ctx.now);
            soonest = Some(soonest.map_or(left, |other: DurationMs| other.min(left)));
        } else if due.is_none() && covered(ctx, departure)? {
            due = Some(*departure);
        }
    }
    Ok((due, soonest))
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

    /// Queue the native Remove only while this admission still has to end. Another commit
    /// or a second attachment may have arrived since the caller read the departures.
    pub async fn queue_bridge_removal(
        &self,
        space: SpaceId,
        device: DeviceId,
    ) -> Result<Option<crate::OutboxId>> {
        self.run_changed(move |ctx| {
            let members = space::roster(ctx, space)?;
            let Some(owner) = space::unique_owner(ctx, space, device)? else {
                return Ok(None);
            };
            let Some(member) = members
                .iter()
                .find(|member| member.device == device && member.principal == owner)
            else {
                return Ok(None);
            };
            if reason(ctx, space, member)? != Some(DepartureReason::AttachmentEnded) {
                return Ok(None);
            }
            // A single inviter cannot cause a later administrator to evict an arbitrary agent
            // through an unchecked Welcome. The departure remains visible while the anchor waits.
            if crate::newcomer::confirmation(ctx, space)? != crate::StateConfirmation::Confirmed {
                return Err(rtk_types::Outcome::PolicyInputStale.into());
            }
            crate::space_management::queue_removal(ctx, space, member.principal, device).map(Some)
        })
        .await
    }

    /// Check every space once, then follow accepted removals for up to one round.
    /// Neither a queued commit nor a timeout means the member has left.
    pub async fn remove_departed(&self, client: &BrokerClient) -> Result<()> {
        let (_, changes) = mpsc::channel(1);
        self.drive_departures(client, changes).await
    }

    /// How long until the next turn of this device comes to take somebody out who has to leave.
    pub async fn next_departure_turn(&self) -> Result<Option<Duration>> {
        let mut soonest = None;
        for space in self.spaces().await? {
            let (_, turn) = self.run(move |ctx| turns(ctx, space)).await?;
            soonest = soonest.into_iter().chain(turn).min();
        }
        Ok(soonest.map(|left| Duration::from_millis(left.as_millis())))
    }

    /// After a maintenance pass, recheck each removal due before the next pass (§4.7).
    pub async fn take_departure_turns(&self, client: &BrokerClient, interval: Duration) {
        let until = tokio::time::Instant::now() + interval;
        loop {
            let left = match self.next_departure_turn().await {
                Ok(Some(left)) => left,
                Ok(None) => return,
                Err(error) => {
                    note!(
                        Warn,
                        Step::Enrollment,
                        "could not determine the next removal turn",
                        outcome = error.outcome()
                    );
                    return;
                }
            };
            let began = tokio::time::Instant::now();
            if left > until.saturating_duration_since(began) || left.is_zero() {
                return;
            }
            tokio::time::sleep_until(began + left).await;
            note!(
                Wait,
                Step::Enrollment,
                "next eligible member removal",
                limit = left,
                elapsed = began.elapsed()
            );
            if let Err(error) = self.remove_departed(client).await {
                note!(
                    Warn,
                    Step::Enrollment,
                    "member removal pass failed",
                    outcome = error.outcome()
                );
            }
            // This pass can change both the roster and our place in another removal.
            // Recompute through the end of this interval, even after a refusal.
        }
    }

    /// One daemon pass (§4.7). A second trigger shares the ongoing work. The
    /// endpoint is also the owner of the single ordered SDK reader.
    pub async fn maintain_members(&self, client: &BrokerClient) -> Result<()> {
        let Ok(_pass) = self.inner.member_maintenance.try_lock() else {
            return Ok(());
        };
        // Every writer can finish even while the initial sweep is underway.
        let (news, changes) = mpsc::channel(
            crate::identity_journal::MEMBER_READ_PAGES + crate::space_management::NATIVE_RETRIES,
        );
        let writers = async move {
            let (read, retried) = tokio::join!(
                self.maintain_journals(client, &news),
                self.finish_pending(client, Some(&news))
            );
            drop(news);
            read.and(retried)
        };
        let (written, removed) = tokio::join!(writers, self.drive_departures(client, changes));
        written.and(removed)
    }

    /// Only this space's pending commit excludes its next departure. Recheck
    /// rights, roster, evidence and turn in the same transaction as queueing.
    async fn queue_departure(
        &self,
        space: SpaceId,
        only: Option<SpaceId>,
    ) -> Result<Option<OutboxId>> {
        let queued = self
            .run(move |ctx| {
                if !crate::succession::maintains(ctx.tx, only, space)? {
                    return Ok(None);
                }
                let (Some(departure), _) = turns(ctx, space)? else {
                    return Ok(None);
                };
                if departure.reason == DepartureReason::AttachmentEnded
                    && crate::newcomer::confirmation(ctx, space)?
                        != crate::StateConfirmation::Confirmed
                {
                    return Err(rtk_types::Outcome::PolicyInputStale.into());
                }
                space::remove_device(ctx, space, departure.principal, departure.device).map(Some)
            })
            .await?;
        if queued.is_some() {
            self.notify();
        }
        Ok(queued)
    }

    async fn drive_departures(
        &self,
        client: &BrokerClient,
        mut news: mpsc::Receiver<Affected>,
    ) -> Result<()> {
        let mut active = BTreeMap::new();
        let mut check = self.spaces().await?;
        let turn_wait = Duration::from_millis(TURN.as_millis());
        let mut due = tokio::time::interval_at(tokio::time::Instant::now() + turn_wait, turn_wait);
        due.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut end =
            (news.is_closed() && news.is_empty()).then(|| tokio::time::Instant::now() + ROUND);
        loop {
            for space in check.drain(..) {
                if active.contains_key(&space) {
                    continue;
                }
                match self.queue_departure(space, client.successor_space).await {
                    Ok(Some(id)) => {
                        active.insert(space, id);
                        client.flush();
                    }
                    Ok(None) => {}
                    Err(error) => {
                        note!(
                            Warn,
                            Step::Policy,
                            "could not queue a departure; tried again when the space changes or the next sweep comes",
                            space,
                            sweep = turn_wait,
                            outcome = error.outcome()
                        )
                    }
                }
            }
            if let Some(deadline) = end
                && (active.is_empty() || tokio::time::Instant::now() >= deadline)
            {
                return Ok(());
            }
            tokio::select! {
                // Drain the marks already waiting before checking. A mark
                // arriving during the check remains queued, even on close.
                changed = news.recv(), if end.is_none() => {
                    if let Some(spaces) = changed {
                        let mut dirty: BTreeSet<_> = spaces.iter().copied().collect();
                        while let Ok(more) = news.try_recv() {
                            dirty.extend(more.iter().copied());
                        }
                        check.extend(dirty);
                    } else {
                        end = Some(tokio::time::Instant::now() + ROUND);
                        check = self.spaces().await?;
                    }
                }
                _ = due.tick(), if end.is_none() => check = self.spaces().await?,
                () = tokio::time::sleep(Duration::from_millis(200)), if !active.is_empty() => {
                    // Only inspect outstanding orders. One transaction at a time
                    // even if hundreds of spaces are awaiting the same server.
                    let mut waiting = BTreeMap::new();
                    for (space, id) in active {
                        match self.outbox_status(id).await {
                            Ok(OutboxStatus::Accepted { .. }) => check.push(space),
                            Ok(OutboxStatus::Queued | OutboxStatus::Held(_)) => { waiting.insert(space, id); }
                            Ok(OutboxStatus::Failed(outcome)) => note!(Refused, Step::Policy, "departure refused; the next sweep looks again", space, outcome),
                            Err(error) => note!(Warn, Step::Policy, "departure status unavailable; the next sweep looks again", space, outcome = error.outcome()),
                        }
                    }
                    active = waiting;
                    if !active.is_empty() { client.flush(); }
                }
            }
        }
    }
}
