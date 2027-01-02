//! Authenticated peer comparisons and preserved fork evidence (§7.7, §9.1, §18.5), and the rule
//! `verified-within T`: in a space that requires it, content leaves only within `T` of the last
//! comparison that agreed.
//!
//! * **What is compared.** The epoch authenticator, every sender chain at one position of the
//!   space's sequence, and the KT head. A peer's view names a position and an epoch this device
//!   has passed by the time it reads it, so each device can still say what it held there. A peer's
//!   KT head counts when it is one this device accepted, or was proved a prefix of one. It is a head
//!   of the peer's own org's log, and is held against what this device saw of that log: members of
//!   two orgs keep two logs, whose heads say nothing about each other (§18.1).
//! * **What is held.** A message is queued as always (§5.1: an endpoint whose marks are stale may
//!   queue sends), stays unsealed, and says `verification-stale`. What decides who is in the space
//!   and what they may do, what stops work, and the comparison itself still leave: otherwise
//!   nothing could lift the block, and an administrator could not withdraw the requirement.
//! * **What lifts it.** One peer's view that agrees. A device that needs one asks, and its question
//!   carries its own view, which serves everyone who reads it.
//! * **What it is not.** A newcomer's unconfirmed state ([`crate::newcomer`]) keeps the space
//!   `unchecked` in what is shown and holds nothing by itself: §7.7 lets work go on, and the
//!   members' agreement on epoch, chains and KT is what `verified-within` asks for.
use crate::endpoint::{Ctx, Endpoint};
use crate::outbox::EntryState;
use crate::partner::{OrgLog, log_of, log_of_principal};
use crate::space::SpaceRecord;
use crate::store::{Tx, kind, seq_key};
use crate::{OutboxId, Result, SdkError};
use rtk_kt::{ComparisonArtifacts, VerificationState};
use rtk_proto::{Checkpoint, DeviceCertificate, Signed};
use rtk_types::{
    DeviceId, DurationMs, HasOutcome, OrgId, Outcome, PrincipalId, Seq, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};

pub(crate) const CONTROL: &str = "rtk-sdk.comparison/2";
pub(crate) const PEER: &str = "peer-checkpoint";
/// How many of each device's claims are kept to compare its next one with.
const CLAIMS: usize = 16;
const VIEW: &str = "verification-view";
pub(crate) const KT_NOTE: &[u8] = b"known-kt-checkpoint";
const VERIFIED_NOTE: &[u8] = b"verified-kt-checkpoint";
/// KT checkpoints this device accepted, or proved a prefix of one it accepted, by tree size.
const KT_NOTES: &str = "known-kt-checkpoints";
/// The same of the partners' logs, by org and tree size.
const PARTNER_NOTES: &str = "partner-kt-checkpoints";
/// The most witnesses this device ever counted on a KT head.
const WITNESSED: &[u8] = b"kt-witnesses-seen";
/// Where the comparisons of a space stand here.
const EXCHANGE: &str = "comparison-exchange";
/// A peer's view that could not be judged yet, because its KT head is unknown here.
const UNJUDGED: &str = "comparison-unjudged";
/// This device's epoch authenticators, by space and epoch.
const AUTHENTICATORS: &str = "epoch-authenticators";

/// How many KT heads, and how many epochs, a device can still compare.
const KEPT: usize = 64;
/// The least time between two questions; it grows fourfold while nobody answers, to at most
/// [`LONGEST_GAP`].
const GAP: DurationMs = DurationMs::from_mins(1);
const LONGEST_GAP: DurationMs = DurationMs::from_mins(30);
/// How many principals answer a first question. Each repetition reaches four times as many.
const ANSWERING: usize = 3;

/// How recently a member must have verified the space with another before it sends content
/// (§7.7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VerifiedWithin {
    /// Within the space's `kt-max-staleness` in a host-confidential space, and no requirement in
    /// any other. A space is host-confidential here when its policy aims at that label and this
    /// device has seen a KT head its witnesses signed: without independent witnesses no space
    /// earns the label (§7.6), and no comparison could ever succeed.
    #[default]
    ByLabel,
    /// No requirement.
    Off,
    /// Within this time, whatever the label.
    Within(DurationMs),
}
impl VerifiedWithin {
    pub(crate) fn is_default(&self) -> bool {
        *self == Self::default()
    }
    /// A shorter time than one question and its answer take could never be met.
    pub(crate) fn check(self) -> Result<()> {
        match self {
            Self::Within(within) if within < GAP => Err(Outcome::Malformed.into()),
            _ => Ok(()),
        }
    }
}

/// What a comparison control carries.
#[derive(Serialize, Deserialize)]
struct Comparison {
    view: ComparisonArtifacts,
    /// Set when the sender needs a peer's view too: how often it asked before.
    asks: Option<u32>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Exchange {
    /// Whether another principal is in the group: nobody else, nothing to compare.
    others: bool,
    /// When the last comparison that agreed was sequenced.
    verified: Option<Timestamp>,
    asked: u32,
    asked_at: Option<Timestamp>,
    /// This device's latest comparison control.
    sent: Option<OutboxId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    before: Option<Before>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    answer: bool,
}

/// One exchange for one named send. Only a signed view covering our
/// sequenced question can release it, even if the clock has not advanced.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Before {
    entry: OutboxId,
    generation: rtk_types::Generation,
    question: OutboxId,
    agreed: Option<Timestamp>,
}

fn exchange(tx: &Tx<'_>, space: SpaceId) -> Result<Exchange> {
    Ok(tx.get(EXCHANGE, space.as_bytes())?.unwrap_or_default())
}
fn put_exchange(tx: &Tx<'_>, space: SpaceId, exchange: &Exchange) -> Result<()> {
    tx.put(EXCHANGE, space.as_bytes(), exchange)
}

/// Where the checkpoints of `log` are kept.
fn notes(log: &OrgLog) -> (&'static str, Vec<u8>) {
    match log.partner() {
        None => (KT_NOTES, Vec::new()),
        Some(org) => (PARTNER_NOTES, org.as_bytes().to_vec()),
    }
}
fn note_key(prefix: &[u8], size: u64) -> Vec<u8> {
    [prefix, &size.to_be_bytes()].concat()
}
/// A checkpoint of `log` this device accepted.
pub(crate) fn keep_note(tx: &Tx<'_>, log: &OrgLog, note: &rtk_kt::CheckpointNote) -> Result<()> {
    tx.put(kind::SINGLETON, &log.key(KT_NOTE), note)?;
    keep_prefix(tx, log, note)
}
fn keep_prefix(tx: &Tx<'_>, log: &OrgLog, note: &rtk_kt::CheckpointNote) -> Result<()> {
    let (table, prefix) = notes(log);
    tx.put(table, &note_key(&prefix, note.head().size), note)?;
    let kept = tx.scan::<rtk_kt::CheckpointNote>(table, &prefix)?;
    for (key, _) in kept.iter().take(kept.len().saturating_sub(KEPT)) {
        tx.delete(table, key)?;
    }
    Ok(())
}
/// The checkpoint of `log` at `size` that this device accepted, or proved a prefix of one.
fn note_at(tx: &Tx<'_>, log: &OrgLog, size: u64) -> Result<Option<rtk_kt::CheckpointNote>> {
    let (table, prefix) = notes(log);
    tx.get(table, &note_key(&prefix, size))
}
/// A checkpoint of `log` its witnesses signed in time.
pub(crate) fn keep_verified(
    tx: &Tx<'_>,
    log: &OrgLog,
    note: &rtk_kt::CheckpointNote,
) -> Result<()> {
    tx.put(kind::SINGLETON, &log.key(VERIFIED_NOTE), note)?;
    keep_note(tx, log, note)
}
/// A KT head was found signed by `counted` independent witnesses.
pub(crate) fn witnessed(tx: &Tx<'_>, counted: u64) -> Result<()> {
    if counted > witnesses_seen(tx)? {
        tx.put(kind::SINGLETON, WITNESSED, &counted)?;
    }
    Ok(())
}
fn witnesses_seen(tx: &Tx<'_>) -> Result<u64> {
    Ok(tx.get(kind::SINGLETON, WITNESSED)?.unwrap_or(0))
}

/// A commit was applied, or this device joined: remember what it can be asked about this epoch.
pub(crate) fn epoch_started(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    epoch: u64,
    members: &[DeviceCertificate],
) -> Result<()> {
    crate::rejoin::checkpoint(ctx, space)?;
    crate::security_answers::note_readers(ctx, space, epoch, members)?;
    let authenticator = crate::chain::authenticator(ctx, space)?;
    ctx.tx
        .put(AUTHENTICATORS, &seq_key(space, Seq(epoch)), &authenticator)?;
    if let Some(old) = epoch.checked_sub(KEPT as u64) {
        ctx.tx.delete(AUTHENTICATORS, &seq_key(space, Seq(old)))?;
    }
    let me = ctx.principal()?;
    let mut exchange = exchange(ctx.tx, space)?;
    // A guest cannot verify a member's view. Its independently provable
    // contradictions are still processed by observe.
    let policy = crate::space::load(ctx.tx, space)?.policy;
    exchange.before = None;
    exchange.others = members
        .iter()
        .any(|member| member.principal != me && !policy.is_guest(member.principal));
    put_exchange(ctx.tx, space, &exchange)
}

/// This device joined `space`: what it compared in an earlier stay says nothing about this group.
pub(crate) fn joined(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    tx.delete(EXCHANGE, space.as_bytes())?;
    tx.delete_prefix(CONFLICTS, space.as_bytes())?;
    tx.delete_prefix(UNJUDGED, space.as_bytes())?;
    tx.delete_prefix(VIEW, space.as_bytes())
}

/// The time within which this device must have verified `record`'s space to send content there.
pub(crate) fn required(tx: &Tx<'_>, record: &SpaceRecord) -> Result<Option<DurationMs>> {
    if !exchange(tx, record.space)?.others {
        return Ok(None);
    }
    let bounds = crate::operational::bounds(tx)?;
    Ok(match record.policy.verified_within {
        VerifiedWithin::Off => None,
        VerifiedWithin::Within(within) => Some(within),
        VerifiedWithin::ByLabel => (record.policy.policy.min_label
            == rtk_types::ConfidentialityLabel::HostConfidential
            && witnesses_seen(tx)? >= bounds.kt_witnesses_in(record.policy.witness_k))
        .then_some(bounds.kt_staleness_in(record.policy.kt_max_staleness)),
    })
}

/// Why content must wait in the space, if it must. The age of the last comparison decides, not
/// the epoch it was made in: a commit asks for a new comparison and does not silence the space
/// until there is one.
pub(crate) fn hold(ctx: &Ctx<'_>, record: &SpaceRecord) -> Result<Option<Outcome>> {
    let Some(within) = required(ctx.tx, record)? else {
        return Ok(None);
    };
    let state = match exchange(ctx.tx, record.space)?.verified {
        Some(at) => VerificationState::Verified { at },
        None => VerificationState::Unchecked,
    };
    Ok(rtk_kt::gate_send(&state, ctx.now, Some(within))
        .err()
        .map(|error| error.outcome()))
}

/// Admission proofs and explicit checkpoint refreshes share one monotonic anchor of each log
/// (§7.6).
pub(crate) fn known_kt_head(tx: &Tx<'_>, log: &OrgLog) -> Result<Option<rtk_kt::CheckpointNote>> {
    let verified: Option<rtk_kt::CheckpointNote> =
        tx.get(kind::SINGLETON, &log.key(VERIFIED_NOTE))?;
    let known: Option<rtk_kt::CheckpointNote> = tx.get(kind::SINGLETON, &log.key(KT_NOTE))?;
    Ok([verified, known]
        .into_iter()
        .flatten()
        .max_by_key(|note| note.head().size))
}

/// Authenticate any same-position disagreement across the two retained sources and input.
/// The owning KT evaluator verifies both log signatures before constructing fork evidence.
pub(crate) fn kt_conflict(
    tx: &Tx<'_>,
    log: &OrgLog,
    input: &rtk_kt::CheckpointNote,
    now: Timestamp,
) -> Result<Option<(rtk_kt::CheckpointNote, rtk_kt::CheckpointNote)>> {
    let mut notes = vec![input.clone()];
    let trust = &log.kt;
    for key in [KT_NOTE, VERIFIED_NOTE] {
        if let Some(note) = tx.get::<rtk_kt::CheckpointNote>(kind::SINGLETON, &log.key(key))? {
            for previous in &notes {
                if note.head().size == previous.head().size
                    && note.head().root != previous.head().root
                    && let rtk_kt::KtFreshness::Contradicted { left, right } =
                        rtk_kt::evaluate_freshness(
                            &note,
                            Some(previous),
                            &[],
                            &trust.witnesses,
                            now,
                            crate::operational::bounds(tx)?.kt_max_staleness(),
                            &trust.origin,
                            &trust.log_key,
                        )?
                {
                    return Ok(Some((left, right)));
                }
            }
            notes.push(note);
        }
    }
    Ok(None)
}

#[derive(Clone, Serialize, Deserialize)]
struct Compared {
    at: Timestamp,
    left: ComparisonArtifacts,
    right: ComparisonArtifacts,
    left_device: DeviceCertificate,
    right_device: DeviceCertificate,
}
/// The rows of one member device. Two members' devices can have one number, and each has its own.
fn key(tx: &Tx<'_>, space: SpaceId, member: (PrincipalId, DeviceId)) -> Result<Vec<u8>> {
    crate::chain::member_key(tx, space, member.0, member.1)
}
/// The key of the server that let the signer of `checkpoint` in again, which the space may have moved
/// away from since. The present one's where it names no readmission.
fn readmitted_by(ctx: &Ctx<'_>, checkpoint: &Checkpoint) -> Result<rtk_crypto::VerifyingKey> {
    match &checkpoint.readmission {
        Some(proof) => crate::sequencer::key_of(ctx, proof),
        None => crate::sequencer::key(ctx, checkpoint.space),
    }
}
/// Compare the two sides of `pair`. The right one is a peer's, or a device's later claim. Its KT
/// head and what is held against it are heads of the log of its own org.
fn compare(ctx: &Ctx<'_>, pair: &Compared, now: Timestamp) -> Result<VerificationState> {
    let log = log_of_principal(ctx.tx, &ctx.inner.trust, pair.right_device.principal)?;
    let record = crate::space::load(ctx.tx, pair.left.checkpoint.statement.space)?;
    let founder = log_of_principal(ctx.tx, &ctx.inner.trust, record.policy.creator)?;
    let same_log = log.partner() == founder.partner();
    let bounds = ctx.bounds()?;
    let max_staleness = bounds.kt_staleness_in(record.policy.kt_max_staleness);
    let trust = log.kt;
    let state = rtk_kt::compare_views(
        &VerificationState::Unchecked,
        &pair.left,
        &pair.left_device,
        &pair.right,
        &pair.right_device,
        (
            &readmitted_by(ctx, &pair.left.checkpoint.statement)?,
            &readmitted_by(ctx, &pair.right.checkpoint.statement)?,
        ),
        &trust.witnesses,
        &trust.log_key,
        &trust.origin,
        now,
        max_staleness,
    )?;
    // A broker-relayed agreement cannot restore contact with the witnesses (§7.6).
    if matches!(state, VerificationState::Verified { .. }) {
        let mut pins = trust.witnesses;
        if same_log {
            crate::partner::select_pins(&mut pins, &record.group);
        }
        if crate::transparency::isolated(ctx, &record)?
            || (!record.group.witness_keys.is_empty()
                && [&pair.left, &pair.right].iter().any(|view| {
                    (pins.count_independent(&view.kt_checkpoint, now, max_staleness) as u64)
                        < bounds.kt_witnesses_in(record.policy.witness_k)
                }))
        {
            return Ok(VerificationState::Stale {
                last_verified: None,
            });
        }
    }
    Ok(state)
}
/// Keep the first attributed contradiction as the fork report, but retain a proof for each
/// conflicting principal for recovery. A later comparison must not erase an earlier exclusion.
const CONFLICTS: &str = "member-conflicts";
pub(crate) type Claims = (ComparisonArtifacts, ComparisonArtifacts);
pub(crate) fn keep_conflict(
    tx: &Tx<'_>,
    space: SpaceId,
    principal: PrincipalId,
    left: &ComparisonArtifacts,
    right: &ComparisonArtifacts,
) -> Result<()> {
    let key = [space.as_bytes().as_slice(), principal.as_bytes().as_slice()].concat();
    tx.put(CONFLICTS, &key, &(principal, (left, right)))
}

pub(crate) fn conflicts(
    tx: &Tx<'_>,
    space: SpaceId,
    named: Option<PrincipalId>,
) -> Result<std::collections::BTreeMap<PrincipalId, Claims>> {
    let mut held = std::collections::BTreeMap::new();
    for (_, (principal, pair)) in tx.scan::<(PrincipalId, Claims)>(CONFLICTS, space.as_bytes())? {
        held.insert(principal, pair);
    }
    // A space that stopped before per-member storage still has its original evidence.
    if let Some(principal) = named
        && let Some(pair) = tx.get::<Compared>(VIEW, space.as_bytes())?
        && pair.left_device.device == pair.right_device.device
        && pair.left_device.principal == principal
    {
        held.entry(principal).or_insert((pair.left, pair.right));
    }
    Ok(held)
}
/// `member` with the key it signed `claim` with: its present one, or one from before a rotation
/// (§4.5), which its statements from then keep. None where no key of this device signed it.
fn signed_by(
    ctx: &Ctx<'_>,
    member: &DeviceCertificate,
    claim: &Signed<Checkpoint>,
) -> Result<Option<DeviceCertificate>> {
    if claim.verify(&member.device_key).is_ok() {
        return Ok(Some(member.clone()));
    }
    // Only this member's own keys: another person's device can have the same number.
    let Some(facts) = crate::facts::load(ctx.tx, member.principal)? else {
        return Ok(None);
    };
    let earlier = crate::receive::verdict(crate::evidence::historical_signer_in(
        &facts,
        member.device,
        claim,
    ))?;
    Ok(earlier
        .ok()
        .filter(|key| claim.verify(key).is_ok())
        .map(|device_key| DeviceCertificate {
            device_key,
            ..member.clone()
        }))
}
/// Whose claims `left` and `right` are, if one member of `space` signed both and they cannot both
/// be true.
pub(crate) fn convicts(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    (left, right): &(ComparisonArtifacts, ComparisonArtifacts),
) -> Result<Option<PrincipalId>> {
    let claim = &left.checkpoint.statement;
    if claim.space != space || right.checkpoint.statement.signer != claim.signer {
        return Ok(None);
    }
    let mut both = None;
    for member in crate::space::roster(ctx, space)? {
        if member.device == claim.signer
            && let Some(left) = signed_by(ctx, &member, &left.checkpoint)?
            && let Some(right) = signed_by(ctx, &member, &right.checkpoint)?
        {
            both = Some((left, right));
            break;
        }
    }
    let Some((left_device, right_device)) = both else {
        return Ok(None);
    };
    let pair = Compared {
        at: ctx.now,
        left: left.clone(),
        right: right.clone(),
        left_device,
        right_device,
    };
    Ok(match compare(ctx, &pair, ctx.now)? {
        VerificationState::Contradicted { evidence } => match evidence.attributed_party() {
            Some(rtk_kt::Attribution::Device { principal, .. }) => Some(principal),
            _ => None,
        },
        _ => None,
    })
}
pub(crate) fn state(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<VerificationState> {
    let compared = compared_state(ctx, space)?;
    // A comparison agrees on epochs, chains and KT. What a newcomer was told of the space's own
    // state is not among them: until another holder confirms it, the space is unchecked here.
    if !matches!(compared, VerificationState::Contradicted { .. })
        && crate::newcomer::confirmation(ctx, space)? != crate::StateConfirmation::Confirmed
    {
        return Ok(VerificationState::Unchecked);
    }
    Ok(compared)
}
fn compared_state(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<VerificationState> {
    // A later view that could not be judged takes nothing from the last one that agreed.
    let last = exchange(ctx.tx, space)?.verified;
    Ok(match (judged_state(ctx, space)?, last) {
        (VerificationState::Stale { .. }, Some(at)) => VerificationState::Stale {
            last_verified: Some(at),
        },
        (state, _) => state,
    })
}
fn judged_state(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<VerificationState> {
    read_view(ctx, space, space.as_bytes(), None)
}

/// Each other device has its own last judged comparison. A response from
/// another member cannot refresh or displace it.
pub(crate) fn member_view(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    epoch: u64,
    member: (PrincipalId, DeviceId),
) -> Result<Option<VerificationState>> {
    if member == (ctx.principal()?, ctx.inner.device) {
        return Ok(None);
    }
    let at = key(ctx.tx, space, member)?;
    read_view(ctx, space, &at, Some(epoch)).map(Some)
}

fn read_view(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    at: &[u8],
    epoch: Option<u64>,
) -> Result<VerificationState> {
    match ctx.tx.get::<Compared>(VIEW, at)? {
        Some(pair) => {
            // A withdrawn or contradictory log cannot renew a saved comparison.
            // The space keeps its separate stop and the signed evidence.
            let state = match compare(ctx, &pair, pair.at) {
                Err(
                    SdkError::Outcome(Outcome::NotAdmitted)
                    | SdkError::Kt(rtk_kt::KtError::Contradicted),
                ) => VerificationState::Stale {
                    last_verified: None,
                },
                other => other?,
            };
            if matches!(state, VerificationState::Verified { .. }) {
                let epoch = match epoch {
                    Some(epoch) => epoch,
                    None => crate::endpoint::with_mls_read(ctx, |p, v| {
                        Ok(rtk_mls::Group::from_space(space).info(p, v)?.epoch)
                    })?,
                };
                if epoch != pair.left.checkpoint.statement.epoch {
                    return Ok(VerificationState::Stale {
                        last_verified: Some(pair.at),
                    });
                }
            }
            Ok(rtk_kt::refresh_state(
                &state,
                ctx.now,
                ctx.bounds()?
                    .kt_staleness_in(crate::space::load(ctx.tx, space)?.policy.kt_max_staleness),
            ))
        }
        None => Ok(VerificationState::Unchecked),
    }
}
/// The latest checkpoint this device accepted of the log that names `principal`.
pub(crate) fn note_for(
    ctx: &Ctx<'_>,
    principal: Option<PrincipalId>,
) -> Result<rtk_kt::CheckpointNote> {
    let log = match principal {
        Some(principal) => log_of_principal(ctx.tx, &ctx.inner.trust, principal)?,
        None => OrgLog::own(&ctx.inner.trust),
    };
    note(ctx.tx, &log)?.ok_or(SdkError::Outcome(Outcome::PolicyInputStale))
}
fn note(tx: &Tx<'_>, log: &OrgLog) -> Result<Option<rtk_kt::CheckpointNote>> {
    tx.get(kind::SINGLETON, &log.key(KT_NOTE))
}
pub(crate) fn own_checkpoint(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Signed<Checkpoint>> {
    let position = crate::space::load(ctx.tx, space)?.cursor;
    let epoch = crate::endpoint::with_mls_read(ctx, |p, v| {
        Ok(rtk_mls::Group::from_space(space).info(p, v)?.epoch)
    })?;
    let authenticator = crate::chain::authenticator(ctx, space)?;
    sign_checkpoint(ctx, space, position, (epoch, authenticator), None)?
        .ok_or_else(|| crate::store::corrupt("sender chains at the cursor"))
}
/// The authenticator of `epoch` of `space`, while this device remembers it.
pub(crate) fn authenticator_at(
    tx: &Tx<'_>,
    space: SpaceId,
    epoch: u64,
) -> Result<Option<[u8; 32]>> {
    tx.get(AUTHENTICATORS, &seq_key(space, Seq(epoch)))
}
/// The last epoch this device was in, in any stay in `space`, and its authenticator there.
pub(crate) fn last_epoch(tx: &Tx<'_>, space: SpaceId) -> Result<Option<(u64, [u8; 32])>> {
    tx.last::<[u8; 32]>(AUTHENTICATORS, space.as_bytes())?
        .map(|(key, authenticator)| {
            let epoch = crate::store::exact(&key[16..], "epoch authenticator key")?;
            Ok((u64::from_be_bytes(epoch), authenticator))
        })
        .transpose()
}
/// What this device held after everything up to `position`, whatever it applied since: the state
/// members who go on without another compare (§7.7). At the position a member was found at fault it
/// is the state kept then. `None` when it no longer knows, or was not there.
pub(crate) fn held_at(
    ctx: &Ctx<'_>,
    space: SpaceId,
    position: Seq,
) -> Result<Option<Signed<Checkpoint>>> {
    if let Some(state) = crate::contradiction::kept(ctx.tx, space, position)? {
        return Ok(Some(Signed::sign(state, ctx.inner.keys().signing())?));
    }
    // The broker sequences an item only in the epoch it is framed in, so the next one names the
    // epoch this position ended in. After the last one it is the epoch this device is in.
    let cursor = crate::space::load(ctx.tx, space)?.cursor;
    let mut epoch = None;
    for next in position.0.saturating_add(1)..=cursor.0 {
        if let Some(item) = crate::receive::message(ctx.tx, space, Seq(next))? {
            epoch = Some(item.annotation.statement.epoch);
            break;
        }
    }
    let known = match epoch {
        Some(epoch) => ctx
            .tx
            .get::<[u8; 32]>(AUTHENTICATORS, &seq_key(space, Seq(epoch)))?
            .map(|authenticator| (epoch, authenticator)),
        None => last_epoch(ctx.tx, space)?,
    };
    match known {
        Some(state) => sign_checkpoint(ctx, space, position, state, None),
        None => Ok(None),
    }
}
/// What this device held at `position`, as every device that applied the same log would sign it.
/// `None` when it no longer knows, or was not there.
fn sign_checkpoint(
    ctx: &Ctx<'_>,
    space: SpaceId,
    position: Seq,
    (epoch, epoch_authenticator): (u64, [u8; 32]),
    burn_position: Option<u64>,
) -> Result<Option<Signed<Checkpoint>>> {
    let Some(chain_heads) = crate::chain::heads_at(ctx.tx, space, position)? else {
        return Ok(None);
    };
    let burns = ctx
        .tx
        .get::<rtk_retention::feed::BurnFeed>(kind::BURN_FEED, space.as_bytes())?
        .and_then(|feed| {
            feed.burn_checkpoint(burn_position.unwrap_or(feed.journal_head().position))
        });
    let readmission = crate::chain::readmission(ctx, space)?;
    if readmission
        .as_ref()
        .is_some_and(|item| item.statement.epoch >= epoch)
    {
        // A peer may ask about an earlier stay. Its epoch and the current
        // stay's sender chains never described a single state.
        return Ok(None);
    }
    Ok(Some(Signed::sign(
        Checkpoint {
            space,
            position,
            chain_heads,
            epoch,
            epoch_authenticator,
            signer: ctx.inner.device,
            readmission,
            burns,
            later_holders: Vec::new(),
        },
        ctx.inner.keys().signing(),
    )?))
}
fn own(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<ComparisonArtifacts> {
    Ok(ComparisonArtifacts {
        checkpoint: own_checkpoint(ctx, space)?,
        kt_checkpoint: note_for(ctx, Some(ctx.principal()?))?,
    })
}
/// This device's side of a comparison with `remote`, a view of `peer`'s: its view at the position and
/// epoch that view names, and the head it holds of the peer's log at that head's size. Equal heads are one statement, so the
/// peer's copy, whose witness signatures are checked like any other's, may stand for both.
fn own_against(
    ctx: &Ctx<'_>,
    remote: &ComparisonArtifacts,
    peer: PrincipalId,
) -> Result<Option<ComparisonArtifacts>> {
    let theirs = &remote.checkpoint.statement;
    let space = theirs.space;
    let Some(authenticator) = ctx
        .tx
        .get::<[u8; 32]>(AUTHENTICATORS, &seq_key(space, Seq(theirs.epoch)))?
    else {
        return Ok(None);
    };
    let head = remote.kt_checkpoint.head();
    let log = log_of_principal(ctx.tx, &ctx.inner.trust, peer)?;
    let Some(known) = note_at(ctx.tx, &log, head.size)? else {
        return Ok(None);
    };
    let checkpoint = sign_checkpoint(
        ctx,
        space,
        theirs.position,
        (theirs.epoch, authenticator),
        theirs.burns.map(|head| head.position),
    )?;
    Ok(checkpoint.map(|checkpoint| ComparisonArtifacts {
        checkpoint,
        kt_checkpoint: if known.head() == head {
            remote.kt_checkpoint.clone()
        } else {
            known
        },
    }))
}

/// A sequenced comparison from `device` of `sender`.
pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    (sender, device): (PrincipalId, DeviceId),
    (seq, at): (Seq, Timestamp),
    bytes: &[u8],
) -> Result<()> {
    if (sender, device) == (ctx.principal()?, ctx.inner.device) {
        return Ok(());
    }
    let Comparison { view, asks } = rtk_codec::from_slice(bytes)?;
    let statement = &view.checkpoint.statement;
    if statement.signer != device {
        return Err(Outcome::HeaderMismatch.into());
    }
    let carrier = space;
    let space = statement.space;
    if space != carrier {
        let direct = crate::space::load(ctx.tx, carrier)?;
        if crate::space::direct_peer(&direct, ctx.principal()?) != Some(sender) {
            return Err(Outcome::HeaderMismatch.into());
        }
        // The two logs progress independently. A delayed copy for a space we or
        // the sender have left says nothing about the direct conversation.
        if !crate::space::find(ctx.tx, space)?.is_some_and(|record| record.is_operational())
            || !crate::space::roster(ctx, space)?
                .iter()
                .any(|m| m.device == device && m.principal == sender)
        {
            return Ok(());
        }
    }
    observe(ctx, view, Some(at))?;
    if let Some(round) = asks
        && !asked_too_soon(ctx, carrier, (sender, device), at)?
        && answers(ctx, space, seq, sender, round)?
    {
        if carrier == space {
            // The sender chain and cursor advance after the body is applied. A
            // response signed here would omit the question it is answering.
            let mut state = exchange(ctx.tx, space)?;
            state.answer = true;
            put_exchange(ctx.tx, space, &state)?;
        } else {
            let direct = crate::space::load(ctx.tx, carrier)?;
            if !shared_direct(ctx, &direct, space)?
                || note(ctx.tx, &OrgLog::own(&ctx.inner.trust))?.is_none()
            {
                return Ok(());
            }
            let view = own(ctx, space)?;
            let reply = rtk_codec::to_vec(&Comparison { view, asks: None })?;
            queue_view(ctx, &direct, reply)?;
        }
    }
    Ok(())
}

/// Whether `result` is a contradiction that stands whoever brought it: two statements the
/// sequencer signed for one position, or two heads the transparency log signed that cannot both
/// be. A mismatch of what members say they hold is the word of one against another.
fn proves_itself(result: &VerificationState) -> bool {
    use rtk_kt::ContradictionKind;
    matches!(
        result,
        VerificationState::Contradicted { evidence } if matches!(
            evidence.kind(),
            ContradictionKind::BrokerSequence | ContradictionKind::KtInconsistency
        )
    )
}

/// Keep `claim` after the `earlier` ones under `prefix`, in the order they came. The oldest go.
fn keep_claim(
    tx: &Tx<'_>,
    prefix: &[u8],
    earlier: &[(Vec<u8>, ComparisonArtifacts)],
    claim: &ComparisonArtifacts,
) -> Result<()> {
    let last = earlier.last().and_then(|(at, _)| at.get(prefix.len()..));
    let next = match last {
        Some(number) if !number.is_empty() => {
            let number: [u8; 8] = crate::store::exact(number, "peer checkpoint key")?;
            u64::from_be_bytes(number).saturating_add(1)
        }
        _ => 0,
    };
    tx.put(PEER, &[prefix, &next.to_be_bytes()].concat(), claim)?;
    for (at, _) in earlier.iter().rev().skip(CLAIMS - 1) {
        tx.delete(PEER, at)?;
    }
    Ok(())
}

/// Judge a peer's view that was made at `at`. Without an authenticated time, as from a backup, it
/// can only contradict: that it agrees says nothing of now. A guest's own word settles nothing and
/// halts nothing: a link without approval lets anybody in who found its URL (§13.5). What it brings
/// counts where it proves itself.
pub(crate) fn observe(
    ctx: &mut Ctx<'_>,
    remote: ComparisonArtifacts,
    at: Option<Timestamp>,
) -> Result<VerificationState> {
    let space = remote.checkpoint.statement.space;
    let previous = state(ctx, space)?;
    let device = remote.checkpoint.statement.signer;
    let mut signer = Err(Outcome::NotAdmitted);
    for member in crate::space::roster(ctx, space)? {
        if member.device == device {
            signer = signed_by(ctx, &member, &remote.checkpoint)?
                .map(|certificate| (member, certificate))
                .ok_or(Outcome::SignatureInvalid);
            if signer.is_ok() {
                break;
            }
        }
    }
    // A device's agreement with itself says nothing.
    let me = ctx.principal()?;
    if device == ctx.inner.device && !signer.as_ref().is_ok_and(|(by, _)| by.principal != me) {
        return Ok(previous);
    }
    let (member, certificate) = signer?;
    crate::compaction::signed(ctx, &certificate, &remote.checkpoint)?;
    // Even a claim whose epoch we cannot compare yet must be safe to retain.
    remote
        .checkpoint
        .statement
        .verify_readmission(&readmitted_by(ctx, &remote.checkpoint.statement)?)?;
    let guest = crate::space::load(ctx.tx, space)?
        .policy
        .is_guest(certificate.principal);
    // Compare two claims from the same signer first: this can attribute equivocation, unlike
    // a mere mismatch between independent peers. An earlier claim counts as well as the last one,
    // or a true statement between two false ones would hide them.
    let own_claims = key(ctx.tx, space, (member.principal, device))?;
    let earlier = ctx.tx.scan::<ComparisonArtifacts>(PEER, &own_claims)?;
    let mut repeated = None;
    for (_, left) in earlier.iter().rev() {
        // One that can't be checked any more convicts nobody, and hides nothing either.
        let Some(left_device) = signed_by(ctx, &member, &left.checkpoint)? else {
            continue;
        };
        let pair = Compared {
            at: ctx.now,
            left: left.clone(),
            right: remote.clone(),
            left_device,
            right_device: certificate.clone(),
        };
        let result = compare(ctx, &pair, ctx.now)?;
        if let VerificationState::Contradicted { evidence } = &result
            && (!guest || proves_itself(&result))
        {
            // Look past a disputed return for a conflict within one stay.
            if let Some(party) = evidence.attributed_party() {
                repeated = Some((pair, result, Some(party)));
                break;
            }
            repeated.get_or_insert((pair, result, None));
        }
    }
    // One that waited to be judged comes again.
    if !earlier.iter().any(|(_, claim)| *claim == remote) {
        keep_claim(ctx.tx, &own_claims, &earlier, &remote)?;
    }
    if let Some((pair, result, party)) = repeated {
        if let Some(rtk_kt::Attribution::Device { principal, .. }) = &party {
            keep_conflict(ctx.tx, space, *principal, &pair.left, &pair.right)?;
        }
        if let VerificationState::Contradicted { evidence } = &previous
            && evidence.attributed_party().is_some()
        {
            return Ok(previous);
        }
        if party.is_none() {
            crate::contradiction::concerns(ctx, space, certificate.principal)?;
        }
        ctx.tx.put(VIEW, &own_claims, &pair)?;
        ctx.tx.put(VIEW, space.as_bytes(), &pair)?;
        crate::contradiction::mark(ctx, space, party.is_some())?;
        crate::space::contradict_with(ctx, space, "authenticated-peer-comparison")?;
        return Ok(result);
    }
    if matches!(previous, VerificationState::Contradicted { .. }) {
        return Ok(previous);
    }
    let Some(left) = own_against(ctx, &remote, certificate.principal)? else {
        if guest {
            return state(ctx, space);
        }
        // Perhaps once this device learns more of the KT log.
        ctx.tx.put(UNJUDGED, &own_claims, &(remote, at))?;
        return state(ctx, space);
    };
    let waiting_for_burns =
        remote.checkpoint.statement.burns.is_some() && left.checkpoint.statement.burns.is_none();
    if waiting_for_burns && !guest {
        ctx.tx.put(UNJUDGED, &own_claims, &(&remote, at))?;
    } else {
        ctx.tx.delete(UNJUDGED, &own_claims)?;
    }
    let pair = Compared {
        at: ctx.now,
        left,
        right: remote,
        left_device: ctx.identity()?.certificate.statement,
        right_device: certificate,
    };
    let result = compare(ctx, &pair, ctx.now)?;
    let contradicts = matches!(result, VerificationState::Contradicted { .. });
    if guest && !proves_itself(&result) || (at.is_none() || waiting_for_burns) && !contradicts {
        return state(ctx, space);
    }
    ctx.tx.put(VIEW, &own_claims, &pair)?;
    ctx.tx.put(VIEW, space.as_bytes(), &pair)?;
    match result {
        VerificationState::Contradicted { .. } => {
            crate::contradiction::concerns(ctx, space, pair.right_device.principal)?;
            crate::space::contradict_with(ctx, space, "authenticated-peer-comparison")?;
        }
        VerificationState::Verified { .. } => {
            let mut exchange = exchange(ctx.tx, space)?;
            exchange.verified = exchange.verified.max(at.map(|at| at.min(ctx.now)));
            if let Some(before) = &mut exchange.before
                && let Some(question) = crate::outbox::load(ctx.tx, before.question)?
                && let EntryState::Accepted { seq, .. } = question.state
                && pair.right.checkpoint.statement.position >= seq
                && last_epoch(ctx.tx, space)?
                    .is_some_and(|(epoch, _)| epoch == pair.right.checkpoint.statement.epoch)
            {
                before.agreed = at.map(|at| at.min(ctx.now));
            }
            exchange.asked = 0;
            put_exchange(ctx.tx, space, &exchange)?;
        }
        _ => {}
    }
    Ok(result)
}

/// The log of `partner`, or of this endpoint's own org.
fn chosen(ctx: &Ctx<'_>, partner: Option<OrgId>) -> Result<OrgLog> {
    match partner {
        Some(org) => log_of(ctx.tx, &ctx.inner.trust, org),
        None => Ok(OrgLog::own(&ctx.inner.trust)),
    }
}
/// Whether `view` was made by somebody whom `log` names.
fn speaks_of(ctx: &Ctx<'_>, log: &OrgLog, view: &ComparisonArtifacts) -> Result<bool> {
    let signer =
        crate::facts::signed_by(ctx.tx, view.checkpoint.statement.signer, &view.checkpoint)?;
    let signer = match signer {
        Some(signer) => log_of_principal(ctx.tx, &ctx.inner.trust, signer),
        None => return Ok(log.partner().is_none()),
    };
    Ok(crate::receive::verdict(signer)?.is_ok_and(|found| found.partner() == log.partner()))
}

/// The KT log or burn feed advanced. Judge views waiting for that prefix.
pub(crate) fn judge_waiting(ctx: &mut Ctx<'_>) -> Result<()> {
    for (_, (view, at)) in ctx
        .tx
        .scan::<(ComparisonArtifacts, Option<Timestamp>)>(UNJUDGED, &[])?
    {
        crate::receive::verdict(observe(ctx, view, at))?.ok();
    }
    Ok(())
}

/// When each member device last asked for a comparison, by space and device.
const ASKED: &str = "comparison-asked";
/// Whether `device` asks again much sooner than an honest one does, since its last question that
/// counted. It names the round itself, so without this one member could keep everybody answering.
fn asked_too_soon(
    ctx: &Ctx<'_>,
    space: SpaceId,
    member: (PrincipalId, DeviceId),
    at: Timestamp,
) -> Result<bool> {
    let key = key(ctx.tx, space, member)?;
    let last: Option<Timestamp> = ctx.tx.get(ASKED, &key)?;
    if last.is_some_and(|last| at.saturating_since(last).as_millis() < GAP.as_millis() / 2) {
        return Ok(true);
    }
    ctx.tx.put(ASKED, &key, &at)?;
    Ok(false)
}

/// Whether this device is among those that answer the question sequenced at `seq`: the principals
/// that rank first by a digest everyone computes alike, more of them each time it is repeated.
/// One that has a view of its own on the way has answered already.
fn answers(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    seq: Seq,
    asker: PrincipalId,
    round: u32,
) -> Result<bool> {
    let me = ctx.principal()?;
    if me == asker || on_its_way(ctx.tx, &exchange(ctx.tx, space)?)? {
        return Ok(false);
    }
    let rank = |principal: PrincipalId| {
        rtk_proto::tagged_digest(
            "ratatoskr.sdk.comparison-answering",
            &(space, seq, principal),
        )
    };
    let own = rank(me)?;
    let mut before = 0usize;
    let others: std::collections::BTreeSet<_> = crate::space::roster(ctx, space)?
        .into_iter()
        .map(|member| member.principal)
        .filter(|principal| *principal != asker && *principal != me)
        .collect();
    for other in others {
        before += usize::from(rank(other)? < own);
    }
    Ok(before < ANSWERING.saturating_mul(4usize.saturating_pow(round)))
}

fn on_its_way(tx: &Tx<'_>, exchange: &Exchange) -> Result<bool> {
    let Some(id) = exchange.sent else {
        return Ok(false);
    };
    Ok(crate::outbox::load(tx, id)?.is_some_and(|entry| {
        matches!(
            entry.state,
            EntryState::Queued | EntryState::Prepared { .. }
        )
    }))
}

/// A copy of a group checkpoint may travel only to devices that can
/// already read it. Check the current rosters again immediately before sealing.
fn shared_direct(ctx: &mut Ctx<'_>, carrier: &SpaceRecord, space: SpaceId) -> Result<bool> {
    let Some(peer) = crate::space::direct_peer(carrier, ctx.principal()?) else {
        return Ok(false);
    };
    let Some(record) = crate::space::find(ctx.tx, space)? else {
        return Ok(false);
    };
    if !record.is_operational()
        || record.policy.is_guest(peer)
        || !matches!(record.policy.kind, crate::SpaceKind::Group)
    {
        return Ok(false);
    }
    let group = crate::space::roster(ctx, space)?;
    let direct = crate::space::roster(ctx, carrier.space)?;
    Ok(direct.iter().any(|m| m.principal == peer)
        && direct.iter().all(|m| {
            group
                .iter()
                .any(|g| g.device == m.device && g.principal == m.principal)
        }))
}

pub(crate) fn can_seal(ctx: &mut Ctx<'_>, carrier: &SpaceRecord, body: &[u8]) -> Result<bool> {
    let comparison: Comparison = rtk_codec::from_slice(body)?;
    let space = comparison.view.checkpoint.statement.space;
    Ok(space == carrier.space || shared_direct(ctx, carrier, space)?)
}

fn queue_view(ctx: &mut Ctx<'_>, record: &SpaceRecord, body: Vec<u8>) -> Result<OutboxId> {
    crate::outbox::queue(
        ctx,
        crate::Compose::new(
            record.space,
            record.main_thread,
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                name: CONTROL.into(),
                body,
            }),
        ),
    )
}

/// Queue this device's view. Without a KT checkpoint it has none to give.
fn send(ctx: &mut Ctx<'_>, space: SpaceId, asks: Option<u32>) -> Result<Option<OutboxId>> {
    let record = crate::space::load(ctx.tx, space)?;
    if !record.is_operational() || note(ctx.tx, &OrgLog::own(&ctx.inner.trust))?.is_none() {
        return Ok(None);
    }
    let view = own(ctx, space)?;
    let body = rtk_codec::to_vec(&Comparison { view, asks })?;
    let id = queue_view(ctx, &record, body.clone())?;
    if matches!(record.policy.kind, crate::SpaceKind::Group) {
        let me = ctx.principal()?;
        let mut sent = std::collections::BTreeSet::new();
        let mut routes = crate::space::all(ctx.tx)?;
        routes.retain(|route| {
            route.is_operational() && crate::space::direct_peer(route, me).is_some()
        });
        routes.sort_by_key(SpaceRecord::direct_order);
        for route in routes.into_iter().rev() {
            if let Some(peer) = crate::space::direct_peer(&route, me)
                && !sent.contains(&peer)
                && shared_direct(ctx, &route, space)?
                && crate::receive::verdict(queue_view(ctx, &route, body.clone()))?.is_ok()
            {
                sent.insert(peer);
            }
        }
    }
    let mut exchange = exchange(ctx.tx, space)?;
    exchange.sent = Some(id);
    if asks.is_some() {
        exchange.asked = exchange.asked.saturating_add(1);
        exchange.asked_at = Some(ctx.now);
    }
    put_exchange(ctx.tx, space, &exchange)?;
    Ok(Some(id))
}

/// Ask the members for a view, unless a question is on its way or was asked too recently.
fn ask(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Option<OutboxId>> {
    let exchange = exchange(ctx.tx, space)?;
    let gap = DurationMs::from_millis(
        GAP.as_millis()
            .saturating_mul(4u64.saturating_pow(exchange.asked.saturating_sub(1))),
    )
    .min(LONGEST_GAP);
    if on_its_way(ctx.tx, &exchange)?
        || exchange
            .asked_at
            .is_some_and(|last| ctx.now < last.saturating_add(gap))
    {
        return Ok(None);
    }
    send(ctx, space, Some(exchange.asked))
}

/// Whether the exchange specifically required for this send is still missing.
pub(crate) fn waiting_for_peer(ctx: &Ctx<'_>, record: &SpaceRecord, id: OutboxId) -> Result<bool> {
    let state = exchange(ctx.tx, record.space)?;
    let bound = ctx
        .bounds()?
        .kt_staleness_in(record.policy.kt_max_staleness);
    Ok(!state.before.is_some_and(|before| {
        before.entry == id
            && before.generation == record.policy.generation
            && before.agreed.is_some_and(|at| at.is_fresh(ctx.now, bound))
    }) || crate::transparency::isolated(ctx, record)?)
}

pub(crate) fn start_exchange(ctx: &mut Ctx<'_>, record: &SpaceRecord, id: OutboxId) -> Result<()> {
    let space = record.space;
    let state = exchange(ctx.tx, space)?;
    if !state.others || !record.is_operational() {
        return Ok(());
    }
    let generation = record.policy.generation;
    let pending = state
        .before
        .is_some_and(|gate| gate.entry == id && gate.generation == generation);
    let question = if pending {
        ask(ctx, space)?
    } else {
        send(ctx, space, Some(0))?
    };
    if let Some(question) = question {
        let mut state = exchange(ctx.tx, space)?;
        state.before = Some(Before {
            entry: id,
            generation,
            question,
            agreed: None,
        });
        put_exchange(ctx.tx, space, &state)?;
    }
    Ok(())
}

/// After an item of `space` was applied: a device whose content waits asks at once.
pub(crate) fn after_item(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let mut state = exchange(ctx.tx, space)?;
    if state.answer {
        state.answer = false;
        put_exchange(ctx.tx, space, &state)?;
        send(ctx, space, None)?;
    }
    if let Some(record) = crate::space::find(ctx.tx, space)?
        && record.is_operational()
        && hold(ctx, &record)?.is_some()
    {
        ask(ctx, space)?;
    }
    Ok(())
}

impl Endpoint {
    /// Snapshot the accepted sender chains and current epoch, excluding unsent prepared
    /// headers. The signed checkpoint is retained for agreement on pre-fork recovery state.
    pub async fn checkpoint(&self, space: SpaceId) -> Result<Signed<Checkpoint>> {
        self.run(move |ctx| Ok(own(ctx, space)?.checkpoint)).await
    }
    /// Sign the local sender-chain checkpoint (§9.1). This artifact does not claim a
    /// witnessed KT view; callers needing peer-comparison evidence use `comparison`.
    pub async fn chain_checkpoint(&self, space: SpaceId) -> Result<Signed<Checkpoint>> {
        self.run(move |ctx| own_checkpoint(ctx, space)).await
    }

    /// The peer-comparison artifacts a different member can verify through `rtk-kt`.
    pub async fn comparison(&self, space: SpaceId) -> Result<ComparisonArtifacts> {
        self.run(move |ctx| own(ctx, space)).await
    }
    /// Compare a peer's signed view. Cryptographic contradictions are retained and stop the
    /// space; a later matching view never clears them.
    pub async fn compare_peer(&self, remote: ComparisonArtifacts) -> Result<VerificationState> {
        self.run_changed(move |ctx| {
            let now = ctx.now;
            observe(ctx, remote, Some(now))
        })
        .await
    }
    /// Sign a local snapshot even offline. If there are peers and a KT view,
    /// request a response without waiting for the periodic exchange.
    pub async fn request_checkpoint(&self, space: SpaceId) -> Result<Signed<Checkpoint>> {
        self.run_changed(move |ctx| {
            let checkpoint = own_checkpoint(ctx, space)?;
            if exchange(ctx.tx, space)?.others {
                send(ctx, space, Some(0))?;
            }
            Ok(checkpoint)
        })
        .await
    }

    /// Ask for a comparison as a sealed protocol control, never model input.
    pub async fn send_checkpoint(&self, space: SpaceId) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            send(ctx, space, Some(0))?.ok_or(SdkError::Outcome(Outcome::PolicyInputStale))
        })
        .await
    }
    /// Keep every space's comparisons fresh (§7.7): ask wherever the last one is older than half
    /// the time the space allows. A driver calls this periodically. In a deployment without
    /// witnessed KT no comparison can succeed, so only a space that demands one asks there, or one that
    /// reduces its tombstones under the members' checkpoints (§8.6).
    pub async fn exchange_comparisons(&self) -> Result<Vec<OutboxId>> {
        self.run_changed(|ctx| {
            let mut asked = Vec::new();
            for record in crate::space::all(ctx.tx)? {
                if !record.is_operational() || !exchange(ctx.tx, record.space)?.others {
                    continue;
                }
                let bounds = ctx.bounds()?;
                let within = match required(ctx.tx, &record)? {
                    Some(within) => within,
                    None if witnesses_seen(ctx.tx)?
                        >= bounds.kt_witnesses_in(record.policy.witness_k)
                        || crate::compaction::chosen(&record) =>
                    {
                        bounds.kt_staleness_in(record.policy.kt_max_staleness)
                    }
                    None => continue,
                };
                let half = DurationMs::from_millis(within.as_millis() / 2);
                let due = exchange(ctx.tx, record.space)?
                    .verified
                    .is_none_or(|at| ctx.now >= at.saturating_add(half));
                if due {
                    asked.extend(ask(ctx, record.space)?);
                }
            }
            Ok(asked)
        })
        .await
    }
    /// The heads of the log of `partner`, or of this endpoint's own org, in peers' views that wait
    /// to be judged and lie behind the head this device knows: a driver fetches the proof that each
    /// is a prefix of it.
    pub(crate) async fn unproved_kt_heads(
        &self,
        partner: Option<OrgId>,
    ) -> Result<Vec<rtk_kt::LogHead>> {
        self.run(move |ctx| {
            let log = chosen(ctx, partner)?;
            let Some(known) = known_kt_head(ctx.tx, &log)? else {
                return Ok(Vec::new());
            };
            let mut heads = Vec::new();
            for (_, (view, _)) in ctx
                .tx
                .scan::<(ComparisonArtifacts, Option<Timestamp>)>(UNJUDGED, &[])?
            {
                let head = view.kt_checkpoint.head();
                if head.size < known.head().size
                    && speaks_of(ctx, &log, &view)?
                    && note_at(ctx.tx, &log, head.size)?.is_none()
                    && !heads.contains(head)
                {
                    heads.push(head.clone());
                }
            }
            heads.truncate(8);
            Ok(heads)
        })
        .await
    }
    /// Record that a waiting peer's KT head is a prefix of this device's, by `proof`, and judge
    /// that view.
    pub(crate) async fn prove_kt_head(
        &self,
        partner: Option<OrgId>,
        head: rtk_kt::LogHead,
        proof: Vec<u8>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let log = chosen(ctx, partner)?;
            let known =
                known_kt_head(ctx.tx, &log)?.ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
            rtk_kt::verify_consistency(&head, known.head(), &proof)?;
            for (_, (view, _)) in ctx
                .tx
                .scan::<(ComparisonArtifacts, Option<Timestamp>)>(UNJUDGED, &[])?
            {
                if view.kt_checkpoint.head() == &head && speaks_of(ctx, &log, &view)? {
                    view.kt_checkpoint.verify_log_signature(&log.kt.log_key)?;
                    keep_prefix(ctx.tx, &log, &view.kt_checkpoint)?;
                }
            }
            judge_waiting(ctx)
        })
        .await
    }
    /// Whether this device must have verified `space` recently to send content there, and whether
    /// content waits for that now.
    pub async fn verified_within(&self, space: SpaceId) -> Result<(Option<DurationMs>, bool)> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            Ok((required(ctx.tx, &record)?, hold(ctx, &record)?.is_some()))
        })
        .await
    }
    /// Current comparison status, including preserved authenticated evidence when contradicted.
    pub async fn peer_verification(&self, space: SpaceId) -> Result<VerificationState> {
        self.run(move |ctx| state(ctx, space)).await
    }
}
