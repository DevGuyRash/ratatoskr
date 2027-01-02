//! Recovery and safe rejoin (§4.6, §19): the startup check compares the database's monotonic
//! state generation with the key store's counter (the hardware counter where one exists); a
//! restored database discards and zeroizes all MLS state, rejoins every space with a fresh
//! leaf (by an inviter or an opted-in external commit), and starts no E2/E3 attempt until its
//! journals and feeds are resynchronized. The decision is `rtk-identity`'s
//! [`safe_rejoin_decision`](rtk_identity::safe_rejoin_decision).

use rtk_crypto::KeyStore;
use rtk_env::log::{Step, note};
use rtk_identity::{KeyAdmissionStatus, SafeRejoinDecision, SafeRejoinInput};
use rtk_mls::KeyPackage;
use rtk_proto::{DeviceCertificate, JoinConsent, Signed};
use rtk_types::{DurationMs, HasOutcome, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::endpoint::{Endpoint, IDENTITY, Identity, LOCAL, LocalDevice, TrustAnchors, with_mls};
use crate::error::{Result, SdkError};
use crate::facts;
use crate::outbox::{self, EntryState};
use crate::sequencer::Partner;
use crate::space::{self, PendingAdmission, SpaceState};
use crate::store::{Tx, kind};

/// What the startup check found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StartupState {
    /// No identity is installed yet.
    NotEnrolled,
    /// Normal operation.
    Normal,
    /// A reopened database awaits authenticated broker and peer generation evidence.
    Synchronizing,
    /// The database was restored: MLS state was discarded, every space is rejoining, and no
    /// E2/E3 attempt or secret use starts until resynchronization completes.
    Restored,
    /// The device key is revoked or suspect: device admission must run again first.
    ReadmissionRequired,
}

/// The persisted progress of a safe rejoin.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejoinState {
    /// When the restore was detected.
    pub detected_at: Option<Timestamp>,
    /// Whether journals and feeds still need resynchronizing before E2/E3 work.
    pub resync_pending: bool,
}

const REJOIN: &[u8] = b"rejoin";
/// Present once the attempt logs were brought up to the journal after the last restore: each
/// restore clears it.
const LOGS_RESTORED: &[u8] = b"attempt-logs-restored";
pub(crate) fn rejoin_state(tx: &Tx<'_>) -> Result<RejoinState> {
    Ok(tx.get(kind::SINGLETON, REJOIN)?.unwrap_or_default())
}

/// Present from the return of a space of the own broker until the feeds are read again: what was read
/// before it says nothing of that space, so it does not end the hold on E2/E3 work (§4.6 step 5).
const FEEDS_OWED: &[u8] = b"rejoin-feeds-owed";
/// The same for one space that a partner's broker sequences and that is held ([`PARTNER_HELD`]).
const PARTNER_FEEDS_OWED: &str = "partner-space-feeds-owed";

// The same space IDs and feed cursors can survive replacement of a leaf.
// Count both Welcome and external readmissions in the accepting transaction.
const READMISSIONS: &str = "feed-readmissions";

fn feed_key(tx: &Tx<'_>, partner: Option<&Partner>) -> Result<Vec<u8>> {
    partner.map_or_else(
        || Ok(Vec::new()),
        |partner| crate::sequencer::kept_under(tx, partner),
    )
}

pub(crate) fn readmissions(tx: &Tx<'_>, partner: Option<&Partner>) -> Result<u64> {
    Ok(tx
        .get(READMISSIONS, &feed_key(tx, partner)?)?
        .unwrap_or_default())
}

/// Record, with the Welcome's acceptance, that a rejoining space was readmitted. Its request is
/// spent: a later restore asks again with a fresh KeyPackage. Under a hold, the feeds and every
/// journal are read again from here. No date decides that, so no wrong clock ends the hold early or
/// keeps it up.
pub(crate) fn readmitted(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    tx.delete(FLOW, space.as_bytes())?;
    tx.delete(READMITTERS, space.as_bytes())?;
    let partner = crate::sequencer::partner(tx, space)?;
    let next = readmissions(tx, partner.as_ref())?
        .checked_add(1)
        .ok_or(Outcome::PolicyInputStale)?;
    tx.put(READMISSIONS, &feed_key(tx, partner.as_ref())?, &next)?;
    if partner.is_some() {
        if tx.exists(PARTNER_HELD, space.as_bytes())? {
            tx.put(PARTNER_FEEDS_OWED, space.as_bytes(), &())?;
        }
        return Ok(());
    }
    if !rejoin_state(tx)?.resync_pending {
        return Ok(());
    }
    for space in resynced(tx)? {
        crate::evidence::resume_in(tx, space)?;
    }
    tx.put(kind::SINGLETON, FEEDS_OWED, &())
}

/// A broker, the own one or a `partner`'s, answered for both its feeds in `spaces`, which are all it
/// sequences now. Heads that come without the question, as over the local API, do not say which
/// spaces they cover, and settle nothing.
pub(crate) fn feeds_read(tx: &Tx<'_>, partner: Option<&Partner>, spaces: &[SpaceId]) -> Result<()> {
    if partner.is_none() {
        return tx.delete(kind::SINGLETON, FEEDS_OWED);
    }
    for space in spaces {
        tx.delete(PARTNER_FEEDS_OWED, space.as_bytes())?;
    }
    Ok(())
}

/// Whether nobody is left to commit this device's fresh leaf: the restored state knows no other
/// member (a note-to-self space of a principal with one device), and the sequencer names none
/// either. The device keeps what it holds of the space readable and sends nothing there until the
/// user leaves it. The space's feeds and execution evidence need no leaf, and are resynchronized
/// without one (§4.6 step 5), so it holds up no work elsewhere.
fn stranded(ctx: &crate::endpoint::Ctx<'_>, record: &space::SpaceRecord) -> Result<bool> {
    let me = ctx.inner.device;
    Ok(record.state == SpaceState::Rejoining
        && record.membership_generation <= record.acknowledged_generation
        && record
            .acknowledged_devices
            .iter()
            .all(|device| *device == me)
        && ctx
            .tx
            .get::<Readmitters>(READMITTERS, record.space.as_bytes())?
            .is_some_and(|named| named.principals.is_empty()))
}

/// The spaces that still wait for their readmission with a fresh leaf.
fn awaited(ctx: &crate::endpoint::Ctx<'_>) -> Result<Vec<SpaceId>> {
    let mut spaces = Vec::new();
    for record in space::all(ctx.tx)? {
        if record.state == SpaceState::Rejoining && !stranded(ctx, &record)? {
            spaces.push(record.space);
        }
    }
    Ok(spaces)
}
/// Whether a space the own broker sequences still waits. One of a partner's holds up only itself
/// ([`PARTNER_HELD`]).
pub(crate) fn rejoining(ctx: &crate::endpoint::Ctx<'_>) -> Result<bool> {
    for space in awaited(ctx)? {
        if crate::sequencer::partner(ctx.tx, space)?.is_none() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The spaces of partners' brokers whose resynchronization is not done, each with whether an older
/// copy of the state came back there. What a resynchronization is for a space of the own broker
/// ends with [`Endpoint::complete_resync`] for all of them at once. A partner's broker may be away
/// or hostile, so each of its spaces waits by itself (§18.1), and nothing at home for any of them.
const PARTNER_HELD: &str = "partner-space-resync";

/// Whether effects in `space` wait for a resynchronization (§4.6 step 5).
pub(crate) fn resync_held(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    Ok(rejoin_state(tx)?.resync_pending || tx.exists(PARTNER_HELD, space.as_bytes())?)
}

/// A normal restart also marks device-wide work pending. Distinguish
/// actual lost state for scoped recovery that starts no E2/E3 action.
pub(crate) fn restore_unresolved(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    let state = rejoin_state(tx)?;
    Ok(tx.exists(PARTNER_HELD, space.as_bytes())?
        || (state.resync_pending
            && state.detected_at.is_some()
            && !tx.exists(kind::SINGLETON, LOGS_RESTORED)?))
}

/// The spaces that `partner` sequences which are held, or to which this device has to be admitted
/// again.
pub(crate) fn held_with(ctx: &crate::endpoint::Ctx<'_>, partner: &Partner) -> Result<Vec<SpaceId>> {
    let mut held = Vec::new();
    for record in space::all(ctx.tx)? {
        if record.state != SpaceState::Removed
            && (ctx.tx.exists(PARTNER_HELD, record.space.as_bytes())?
                || crate::missed::evidence_owed(ctx.tx, record.space)?
                || asks(ctx, &record)?)
            && crate::sequencer::partner(ctx.tx, record.space)?.as_ref() == Some(partner)
        {
            held.push(record.space);
        }
    }
    Ok(held)
}

/// Whether this device asks to be let into `record`'s space with a fresh leaf: it stopped until then, or
/// it goes on there and is behind.
fn asks(ctx: &crate::endpoint::Ctx<'_>, record: &space::SpaceRecord) -> Result<bool> {
    Ok(space::returns(ctx.tx, record)? || crate::missed::asks_to_return(ctx.tx, record, ctx.now)?)
}

/// Hold every space of a partner's broker until its resynchronization, after a start or a restore.
fn hold_partners(tx: &Tx<'_>, restored: bool) -> Result<()> {
    for record in space::all(tx)? {
        let space = record.space.as_bytes();
        if crate::sequencer::partner(tx, record.space)?.is_some() {
            let before = tx.get::<bool>(PARTNER_HELD, space)?.unwrap_or(false);
            tx.put(PARTNER_HELD, space, &(restored || before))?;
        }
    }
    Ok(())
}

/// Whether this endpoint reads `record`'s authority feeds: a space it is a member of, closed or not, or
/// one it can no longer rejoin but whose burns it still owes its own copies. The broker has none of a
/// space it does not know yet.
pub(crate) fn reads_feeds(
    ctx: &crate::endpoint::Ctx<'_>,
    record: &space::SpaceRecord,
) -> Result<bool> {
    Ok((record.is_followed() || stranded(ctx, record)?)
        && !crate::native_broker::is_unpublished(ctx.tx, record.space)?)
}

/// The spaces of the own broker whose execution evidence a resynchronization needs: all this device
/// still belongs to. A space it was removed from, or gave up rejoining, answers it nothing.
pub(crate) fn resynced(tx: &Tx<'_>) -> Result<Vec<SpaceId>> {
    let mut spaces = Vec::new();
    for record in space::all(tx)? {
        if record.state != SpaceState::Removed
            && crate::succession::current(tx, record.space)?.is_none()
            && crate::sequencer::partner(tx, record.space)?.is_none()
            && !crate::native_broker::is_unpublished(tx, record.space)?
        {
            spaces.push(record.space);
        }
    }
    Ok(spaces)
}

/// Whether the hold on E2/E3 work may end now: it is held, and no space still waits for its
/// fresh leaf (none of a rejoining space's feeds has been replayed yet).
pub(crate) fn resync_due(ctx: &crate::endpoint::Ctx<'_>) -> Result<bool> {
    Ok(rejoin_state(ctx.tx)?.resync_pending && !rejoining(ctx)?)
}

const SUSPECT: &[u8] = b"suspect-device-key";

impl Endpoint {
    /// Report a suspected device key offline (§4.6). Stop this installation first.
    /// Retire this copy before it can present the certificate, even if both counters
    /// were rolled back together. Revoke other copies separately from a trusted device.
    pub fn suspect_device(store: rtk_store::EndpointStore, keystore: &dyn KeyStore) -> Result<()> {
        let key = keystore
            .signing_key(crate::keys::DEVICE_KEY)?
            .ok_or(Outcome::NotFound)?;
        let db = crate::store::Db::new(store, key.verifying_key().to_bytes())?;
        db.txn(|tx| {
            if !tx.exists(kind::SINGLETON, IDENTITY)? {
                return Err(Outcome::NotAdmitted.into());
            }
            if !tx.exists(kind::SINGLETON, SUSPECT)? {
                discard_restored_state(tx)?;
                tx.put(kind::SINGLETON, SUSPECT, &true)?;
            }
            Ok(())
        })
    }
}

pub(crate) fn require_unsuspected(tx: &Tx<'_>) -> Result<()> {
    if tx.exists(kind::SINGLETON, SUSPECT)? {
        return Err(Outcome::NotAdmitted.into());
    }
    Ok(())
}

/// The startup check (spec 02 §4.5).
pub(crate) fn startup(
    tx: &Tx<'_>,
    keystore: &dyn KeyStore,
    trust: &TrustAnchors,
    now: Timestamp,
) -> Result<StartupState> {
    require_unsuspected(tx)?;
    if tx.get::<bool>(kind::SINGLETON, crate::endpoint::DUPLICATE)? == Some(true) {
        return Err(Outcome::DeviceDuplicate.into());
    }
    let mut local: LocalDevice = tx.require(kind::SINGLETON, LOCAL, "device record")?;
    let Some(identity) = tx.get::<Identity>(kind::SINGLETON, IDENTITY)? else {
        return Ok(StartupState::NotEnrolled);
    };
    let key_status = match facts::load(tx, identity.certificate.statement.principal)? {
        Some(facts) => match facts.device_set_with_trust(tx, now, trust) {
            Ok(set)
                if set
                    .device(local.device)
                    .is_some_and(|device| device.is_active()) =>
            {
                KeyAdmissionStatus::Active
            }
            _ => KeyAdmissionStatus::Revoked,
        },
        None => KeyAdmissionStatus::Active,
    };
    let _ = trust;
    let decision = rtk_identity::safe_rejoin_decision(SafeRejoinInput {
        local_generation: local.generation,
        // Without a session there is no broker record yet; the broker's view is checked on
        // resume (`broker-record-regressed`).
        broker_generation: local.generation,
        hardware_counter: Some(keystore.state_counter()),
        local_epoch: 0,
        broker_epoch: 0,
        queued_handshakes: 0,
        checkpoint_generation: None,
        key_status,
    })?;
    match decision {
        SafeRejoinDecision::Normal | SafeRejoinDecision::BrokerRegressed => {
            facts::resume_burn_feeds(tx)?;
            crate::evidence::resume(tx)?;
            hold_partners(tx, false)?;
            let mut state = rejoin_state(tx)?;
            state.resync_pending = true;
            tx.put(kind::SINGLETON, REJOIN, &state)?;
            Ok(StartupState::Synchronizing)
        }
        SafeRejoinDecision::Restored | SafeRejoinDecision::ReadmissionRequired => {
            note!(
                Warn,
                Step::Readmission,
                "restored endpoint detected; discarding MLS state"
            );
            discard_restored_state(tx)?;
            // Continue the generation above anything this device registered before.
            local.generation = local.generation.max(keystore.state_counter());
            tx.put(kind::SINGLETON, LOCAL, &local)?;
            tx.put(
                kind::SINGLETON,
                REJOIN,
                &RejoinState {
                    detected_at: Some(now),
                    resync_pending: true,
                },
            )?;
            Ok(if decision == SafeRejoinDecision::Restored {
                StartupState::Restored
            } else {
                StartupState::ReadmissionRequired
            })
        }
    }
}

/// The broker showed this endpoint a message its own device signed that its state does not
/// know: its database is older than what it already sent (restored from a snapshot together
/// with its key store, or copied). Whatever the key store's counter says, this is a restore
/// (§4.6 rule 91): discard MLS state, rejoin every space, and start no E2/E3 work until resync.
pub(crate) fn restored_by_evidence(ctx: &mut crate::endpoint::Ctx<'_>) -> Result<()> {
    let state = rejoin_state(ctx.tx)?;
    if state.resync_pending && state.detected_at.is_some() {
        return Ok(());
    }
    discard_restored_state(ctx.tx)?;
    let mut local: LocalDevice = ctx.tx.require(kind::SINGLETON, LOCAL, "device record")?;
    local.generation = local
        .generation
        .max(ctx.inner.keystore.state_counter())
        .saturating_add(1);
    ctx.tx.put(kind::SINGLETON, LOCAL, &local)?;
    ctx.tx.put(
        kind::SINGLETON,
        REJOIN,
        &RejoinState {
            detected_at: Some(ctx.now),
            resync_pending: true,
        },
    )?;
    ctx.startup_change.set(Some(StartupState::Restored));
    Ok(())
}

/// Zeroize restored MLS state (never decrypt with, send from, or merge it), mark every space
/// rejoining, and return prepared outbox entries to the queue so nothing sealed under the old
/// ratchet is ever sent.
fn discard_restored_state(tx: &Tx<'_>) -> Result<()> {
    crate::evidence::resume(tx)?;
    tx.delete(kind::SINGLETON, LOGS_RESTORED)?;
    tx.discard_mls_state()?;
    views_unknown(tx, None)?;
    crate::link_enroll::restored(tx, None)?;
    // A restored device has no high-water marks: it resynchronizes every feed (§4.6, §5.1).
    facts::put_marks(tx, &facts::Marks::default())?;
    facts::forget_partner_marks(tx, None)?;
    hold_partners(tx, true)?;
    tx.delete_prefix(kind::SEQ_GENERATION, &[])?;
    facts::resume_burn_feeds(tx)?;
    // A request from before the snapshot names a KeyPackage whose key was just erased.
    tx.delete_prefix(FLOW, &[])?;
    tx.delete_prefix(READMITTERS, &[])?;
    // What this device permitted may have ended since.
    crate::permission::forget(tx)?;
    for record in space::all(tx)? {
        rejoin_anew(tx, record)?;
    }
    Ok(())
}

/// The broker of `partner` saw a later state of this device than the one it has: the database is an
/// older copy. That is the word of one partner. So it ends this device's part in the spaces that
/// partner sequences, where a readmission brings it back, and in no other (§4.6, §18.1).
pub(crate) fn give_up_with(ctx: &mut crate::endpoint::Ctx<'_>, partner: &Partner) -> Result<()> {
    for record in space::all(ctx.tx)? {
        let space = record.space;
        if record.state != SpaceState::Active
            || crate::sequencer::partner(ctx.tx, space)?.as_ref() != Some(partner)
        {
            continue;
        }
        note!(
            Warn,
            Step::Readmission,
            "a partner's server saw a later state of this device; rejoining",
            space,
            org = partner.org
        );
        crate::endpoint::with_mls(ctx, |p, _| Ok(rtk_mls::Group::from_space(space).retire(p)?))?;
        crate::evidence::resume_in(ctx.tx, space)?;
        views_unknown(ctx.tx, Some(space))?;
        crate::link_enroll::restored(ctx.tx, Some(space))?;
        ctx.tx.delete(FLOW, space.as_bytes())?;
        ctx.tx.delete(READMITTERS, space.as_bytes())?;
        crate::permission::forget_in(ctx.tx, space)?;
        ctx.tx.put(PARTNER_HELD, space.as_bytes(), &true)?;
        rejoin_anew(ctx.tx, record)?;
    }
    facts::forget_partner_marks(ctx.tx, Some(partner))
}

/// A restored copy cannot know whether a per-principal (view-once, after-n-reads) message was
/// viewed after the snapshot: none of them is ever dispatched again (§8.4).
fn views_unknown(tx: &Tx<'_>, only: Option<SpaceId>) -> Result<()> {
    let entries: Vec<(Vec<u8>, crate::dispatch::InboxEntry)> = tx.scan(kind::INBOX, &[])?;
    for (key, mut entry) in entries {
        if only.is_some_and(|only| only != entry.message.space) {
            continue;
        }
        let per_principal = crate::receive::message(tx, entry.message.space, entry.message.seq)?
            .is_some_and(|held| held.header.statement.burn_class.is_per_principal());
        if per_principal
            && !matches!(
                entry.state,
                crate::dispatch::InboxState::BurnedBeforeDelivery
            )
        {
            entry.state = crate::dispatch::InboxState::ViewConsumedUnconfirmed;
            crate::dispatch::store_entry(tx, &entry)?;
            tx.clear_secret(kind::MESSAGE, &key)?;
        }
    }
    Ok(())
}

const PUBLISH_GROUP: &str = "publish-rejoin-point";
const PUBLIC_GROUP: &str = "external-rejoin-group-info";

/// Only a public signed checkpoint survives a restore. Save it atomically with the epoch.
pub(crate) fn checkpoint(ctx: &mut crate::endpoint::Ctx<'_>, space: SpaceId) -> Result<()> {
    if !space::load(ctx.tx, space)?.group.external_rejoin {
        ctx.tx.delete(PUBLISH_GROUP, space.as_bytes())?;
        return ctx.tx.delete(PUBLIC_GROUP, space.as_bytes());
    }
    let keys = ctx.inner.keys();
    let point = crate::endpoint::with_space_mls(ctx, space, |p, v| {
        Ok(rtk_mls::Group::from_space(space).rejoin_point(p, keys.mls(), v)?)
    })?;
    ctx.tx.put(
        PUBLISH_GROUP,
        space.as_bytes(),
        &(space, point.statement.epoch),
    )?;
    ctx.tx.put(PUBLIC_GROUP, space.as_bytes(), &point)
}

pub(crate) fn external_pending(record: &space::SpaceRecord) -> bool {
    record.state == SpaceState::Rejoining
        && record.group.external_rejoin
        && record.pending_commit.is_some()
}

/// The next point to publish. One that is not in `tried` goes first, so that a point which the
/// server keeps refusing holds up no other space.
pub(crate) fn publication(
    ctx: &mut crate::endpoint::Ctx<'_>,
    route: &crate::succession::Route,
    tried: &std::collections::BTreeSet<(SpaceId, u64)>,
) -> Result<Option<(SpaceId, u64, rtk_proto::Frame)>> {
    use rtk_broker::endpoint_state::{REJOIN_POINT, RejoinQuery};
    let mut waiting = ctx.tx.scan::<(SpaceId, u64)>(PUBLISH_GROUP, &[])?;
    waiting.sort_by_key(|(_, point)| tried.contains(point));
    for (_, (space, epoch)) in waiting {
        if !route.serves(space) || space::load(ctx.tx, space)?.state != SpaceState::Active {
            continue;
        }
        let point = ctx
            .tx
            .require(PUBLIC_GROUP, space.as_bytes(), "public rejoin checkpoint")?;
        let cap = rtk_proto::caps::SIGNATURE_BINDING
            .parse()
            .map_err(|_| SdkError::Invalid("capability"))?;
        let frame = crate::client::domain_frame(
            ctx,
            cap,
            REJOIN_POINT.into(),
            RejoinQuery {
                space,
                point: Some(point),
            },
        )?;
        return Ok(Some((space, epoch, frame)));
    }
    Ok(None)
}

pub(crate) fn published(tx: &Tx<'_>, space: SpaceId, epoch: u64) -> Result<()> {
    if tx.get(PUBLISH_GROUP, space.as_bytes())? == Some((space, epoch)) {
        tx.delete(PUBLISH_GROUP, space.as_bytes())?;
    }
    Ok(())
}

type LatestPoint = (u64, Option<Signed<rtk_proto::RejoinPoint>>);

fn try_external(
    ctx: &mut crate::endpoint::Ctx<'_>,
    space: SpaceId,
    latest: LatestPoint,
) -> Result<bool> {
    let mut record = space::load(ctx.tx, space)?;
    if external_pending(&record) {
        return Ok(true);
    }
    if record.state != SpaceState::Rejoining || !record.group.external_rejoin {
        return Ok(false);
    }
    let local = ctx
        .tx
        .get::<Signed<rtk_mls::RejoinPoint>>(PUBLIC_GROUP, space.as_bytes())?;
    let (epoch, peer) = latest;
    if crate::verification::last_epoch(ctx.tx, space)?.is_some_and(|(held, _)| epoch < held) {
        return Err(Outcome::PolicyInputStale.into());
    }
    let Some(current) = local
        .as_ref()
        .filter(|p| p.statement.epoch == epoch)
        .or_else(|| peer.as_ref().filter(|p| p.statement.epoch == epoch))
    else {
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Admission,
            "current signed rejoin checkpoint unavailable",
            space,
            epoch
        );
        return Err(Outcome::PolicyInputStale.into());
    };
    let reporter = &current.statement.certificate;
    let identity = ctx.identity()?;
    let witness = if let Some(local) = &local {
        let held = local.verify(&identity.certificate.statement.device_key)?;
        if held.space != space || held.epoch > epoch {
            return Err(Outcome::PolicyInputStale.into());
        }
        held.members
            .iter()
            .find(|m| m == &reporter)
            .ok_or(Outcome::NotAdmitted)?
    } else if record.acknowledged_devices.contains(&reporter.device)
        || reporter == &identity.certificate.statement
    {
        // A pre-checkpoint snapshot still has authenticated membership. MLS
        // checks the certificate against the local device history as well.
        reporter
    } else {
        return Err(Outcome::NotAdmitted.into());
    };
    if !current
        .statement
        .members
        .contains(&identity.certificate.statement)
    {
        return Err(Outcome::NotAdmitted.into());
    }
    require_unsuspected(ctx.tx)?;
    let header = outbox::commit_header(ctx, &mut record)?;
    let keys = ctx.inner.keys();
    let wire = crate::endpoint::with_space_mls(ctx, space, |p, v| {
        Ok(rtk_mls::Group::from_space(space).external_rejoin_from(
            p,
            keys.mls(),
            witness,
            current,
            &header,
            &record.group,
            v,
        )?)
    })?;
    let id = outbox::queue_commit(ctx, space, header, wire, space::CommitPurpose::Update)?;
    if current
        .statement
        .members
        .iter()
        .any(|m| !record.acknowledged_devices.contains(&m.device))
    {
        record.membership_generation = record.membership_generation.saturating_add(1);
    }
    record.pending_commit = Some(id);
    space::store(ctx.tx, &record)?;
    ctx.tx.delete(PUBLISH_GROUP, space.as_bytes())?;
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Admission,
        "queued external replacement of this device leaf",
        space
    );
    Ok(true)
}

/// The space waits for a fresh leaf, and nothing sealed under the old state is sent.
fn rejoin_anew(tx: &Tx<'_>, mut record: space::SpaceRecord) -> Result<()> {
    tx.delete(PUBLISH_GROUP, record.space.as_bytes())?;
    if record.state == SpaceState::Active {
        record.state = SpaceState::Rejoining;
    }
    record.pending_commit = None;
    space::store(tx, &record)?;
    for mut entry in outbox::entries(tx, record.space)? {
        match (&entry.kind, &entry.state) {
            (outbox::EntryKind::Commit(_), EntryState::Prepared { .. }) => {
                entry.state = EntryState::Failed(Outcome::EpochStale);
                outbox::store(tx, &entry)?;
            }
            (outbox::EntryKind::Message, EntryState::Prepared { .. }) => {
                entry.state = EntryState::Queued;
                outbox::store(tx, &entry)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// A restored device's request to be admitted again with a fresh leaf.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RejoinRequest {
    /// An incomplete original handoff is being replaced. This hint can
    /// defer a reply but confers no right to enter the space.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing: Option<rtk_types::Seq>,
    /// Proof for a named certifier requirement (§4.11).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certification: Option<String>,
    /// The space.
    pub space: SpaceId,
    /// The fresh KeyPackage.
    #[serde(with = "serde_bytes")]
    pub key_package: Vec<u8>,
    /// The join-consent bound to it, naming the readmitting principal.
    pub consent: Signed<JoinConsent>,
    /// The device certificate (reused: the key is neither revoked nor suspect).
    pub certificate: Signed<DeviceCertificate>,
    /// Permission for this re-admission's designated sequencer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission: Option<Signed<rtk_broker::identity_admission::JournalPermission>>,
}

impl<'de> Deserialize<'de> for RejoinRequest {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        use rtk_broker::wire::compat;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            #[serde(default)]
            missing: compat::Newer<Option<rtk_types::Seq>>,
            #[serde(default)]
            certification: compat::Newer<Option<String>>,
            space: SpaceId,
            #[serde(with = "serde_bytes")]
            key_package: Vec<u8>,
            consent: Signed<JoinConsent>,
            certificate: Signed<DeviceCertificate>,
            #[serde(default)]
            permission:
                compat::Newer<Option<Signed<rtk_broker::identity_admission::JournalPermission>>>,
        }
        let f: Fields = compat::fields(deserializer)?;
        Ok(Self {
            missing: f.missing.0,
            certification: f.certification.0,
            space: f.space,
            key_package: f.key_package,
            consent: f.consent,
            certificate: f.certificate,
            permission: f.permission.0,
        })
    }
}

impl Endpoint {
    /// Whether E2/E3 work and secret use are blocked until journals and feeds are resynced.
    pub async fn resync_pending(&self) -> Result<bool> {
        self.run(|ctx| Ok(rejoin_state(ctx.tx)?.resync_pending))
            .await
    }

    /// The spaces this restored device has not been readmitted to yet. While there is one that the own
    /// broker sequences, E2/E3 work and secret use stay held in every space (§4.6 step 5); one of a
    /// partner's holds up only itself. Nobody may be left to readmit it: it
    /// was removed there since its snapshot, or only members it never knew remain. Then
    /// [`abandon_rejoin`](Self::abandon_rejoin) gives that space up and ends its part of the hold.
    pub async fn awaited_readmissions(&self) -> Result<Vec<SpaceId>> {
        self.run(|ctx| awaited(ctx)).await
    }

    /// The safe-rejoin progress.
    pub async fn rejoin_state(&self) -> Result<RejoinState> {
        self.run(|ctx| rejoin_state(ctx.tx)).await
    }

    /// Complete resynchronization: every space rejoined with a fresh leaf, and the burn and
    /// revocation feeds and the execution evidence current since the restore and since the last
    /// space came back (applied through [`apply_feeds`](Self::apply_feeds) after them), before
    /// E2/E3 work and secret use resume (§4.6 rules 97–99). While a space still waits for its
    /// readmission, none of its feeds has been replayed, and the hold stays
    /// (`policy-input-stale`).
    pub async fn complete_resync(&self) -> Result<()> {
        self.run(|ctx| {
            let mut state = rejoin_state(ctx.tx)?;
            if rejoining(ctx)? {
                return Err(SdkError::Outcome(Outcome::PolicyInputStale));
            }
            let marks = facts::marks(ctx.tx)?;
            let fresh = |head: Option<(rtk_proto::FeedHead, Timestamp)>, bound: DurationMs| {
                head.is_some_and(|(_, at)| at.is_fresh(ctx.now, bound))
            };
            if ctx.tx.exists(kind::SINGLETON, FEEDS_OWED)?
                || !fresh(marks.revocation, ctx.bounds()?.revocation_feed_freshness())
                || !fresh(marks.burn, ctx.bounds()?.burn_sync_max_staleness())
            {
                return Err(SdkError::Outcome(Outcome::PolicyInputStale));
            }
            for space in space::all(ctx.tx)? {
                if crate::sequencer::partner(ctx.tx, space.space)?.is_none()
                    && reads_feeds(ctx, &space)?
                    && crate::burn_sync::unread(ctx.tx, space.space)?
                {
                    return Err(SdkError::Outcome(Outcome::PolicyInputStale));
                }
            }
            for space in resynced(ctx.tx)? {
                if !crate::evidence::complete(ctx, space)? {
                    return Err(SdkError::Outcome(Outcome::OutcomeUnknown {
                        reason: Some(rtk_types::UnknownReason::EvidenceGap),
                    }));
                }
            }
            // Every start synchronizes. Only a restore rolls the attempt logs back, so they take
            // over what the journal shows once for each restore and not after a mere crash.
            if state.detected_at.is_some() && !ctx.tx.exists(kind::SINGLETON, LOGS_RESTORED)? {
                crate::effect::adopt_journaled_attempts(ctx, None)?;
                ctx.tx.put(kind::SINGLETON, LOGS_RESTORED, &())?;
            }
            // Every effect this endpoint touched without a recorded outcome is an evidence gap,
            // unless the journal just replayed covers it (§4.6 rules 97–98, spec 02 §4.5 step 10).
            // E3 effects stay `outcome-unknown: evidence-gap` for the reconciler; E2 effects are
            // resolved by lookup only. Effects it never logged are gaps too when claimed again (a
            // claim above the first generation without evidence is never re-executed).
            crate::effect::mark_evidence_gaps(ctx, None)?;
            state.resync_pending = false;
            ctx.tx.put(kind::SINGLETON, REJOIN, &state)
        })
        .await
    }

    /// Ask to be admitted again to a space this device must rejoin, because it was restored or missed
    /// a change of the space for good, with a fresh
    /// KeyPackage and a join-consent naming the readmitting principal (an `invite` holder).
    pub async fn rejoin_request(
        &self,
        space: SpaceId,
        readmitter: PrincipalId,
    ) -> Result<RejoinRequest> {
        self.run(move |ctx| {
            let identity = ctx.identity()?;
            let record = space::load(ctx.tx, space)?;
            if !asks(ctx, &record)? {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            if !space::knew_member(ctx, &record, readmitter)?
                || crate::contradiction::concerned(ctx.tx, space)?.contains(&readmitter)
            {
                return Err(SdkError::Outcome(Outcome::NotAdmitted));
            }
            let keys = ctx.inner.keys();
            let signer = keys.mls();
            let cert = identity.certificate.statement.clone();
            let (key_package, reference) = with_mls(ctx, |p, v| {
                let kp = KeyPackage::generate(p, signer, &cert, rtk_mls::KEY_PACKAGE_LIFETIME, v)?;
                Ok((kp.encode()?, kp.reference()))
            })?;
            let consent = rtk_identity::sign_join_consent(
                JoinConsent {
                    space,
                    key_package_ref: reference,
                    inviter_principal: readmitter,
                    expiry: ctx.now.saturating_add(DurationMs::from_hours(1)),
                    redemption: None,
                },
                ctx.inner.keys().signing(),
            )?;
            ctx.tx.put(
                kind::JOIN,
                &reference.0,
                &crate::space::PendingJoin {
                    invitation: None,
                    consent: consent.clone(),
                    key_package: key_package.clone(),
                    accepted_in_ceremony: false,
                },
            )?;
            let permission = Signed::sign(
                rtk_broker::identity_admission::JournalPermission {
                    home: crate::secret_gate::directory(ctx)?.map(Box::new),
                    principal: cert.principal,
                    org: identity.credential.statement.org,
                    device: cert.device,
                    space,
                    sequencer: crate::sequencer::id(ctx, space)?,
                    expires: consent.statement.expiry,
                    consent: Some(consent.clone()),
                },
                ctx.inner.keys().signing(),
            )?;
            Ok(RejoinRequest {
                missing: crate::missed::inherited_gap(ctx.tx, space)?,
                certification: crate::identity_bindings::certification(ctx, &record.policy.policy)?,
                permission: Some(permission),
                space,
                key_package,
                consent,
                certificate: identity.certificate,
            })
        })
        .await
    }

    /// Readmit a restored device: replace its old leaf with the fresh one it asks for, in one
    /// commit (§4.6 step 4). The committer must hold `invite`.
    pub async fn readmit(&self, request: RejoinRequest) -> Result<PendingAdmission> {
        self.run_changed(move |ctx| space::readmit(ctx, request))
            .await
    }
}

/// A restored device's readmission in progress for one space (§4.6 step 4), kept so a restart
/// resumes the same request instead of making another KeyPackage.
const FLOW: &str = "rejoin-flow";
/// A readmission this device was asked to perform, keyed by space and request.
const READMIT: &str = "readmission-pending";
/// How long a restored device waits for one readmitter before it asks another. One that was let in
/// because it was behind waits as long before it asks again, and longer each further time
/// ([`crate::missed::asks_to_return`]).
pub(crate) const REJOIN_WAIT: DurationMs = DurationMs::from_hours(1);
/// How long each readmission commit is awaited in one pass.
const COMMIT_WAIT: std::time::Duration = std::time::Duration::from_secs(20);
/// How long a readmitter waits after its first refused or failed step before it tries again; each
/// further failure doubles the wait, up to [`RETRY_MAX`].
const RETRY_FIRST: DurationMs = DurationMs::from_secs(5);
/// The longest wait between two tries of one readmission.
const RETRY_MAX: DurationMs = DurationMs::from_mins(5);

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RejoinFlow {
    request: rtk_types::RequestId,
    /// The exact sealed submission, so a retry repeats it byte for byte.
    #[serde(with = "serde_bytes")]
    submission: Vec<u8>,
    expires: Timestamp,
    /// Whether the sequencer took it. A request that never left says nothing of its readmitter.
    sent: bool,
    /// How many readmitters let a request lapse before this one.
    lapsed: u32,
}

/// Whom the sequencer named to readmit this device to a space, and when it was asked.
const READMITTERS: &str = "rejoin-readmitters";
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Readmitters {
    principals: Vec<PrincipalId>,
    asked: Timestamp,
}

/// The payload of a readmission request in the broker's admission handoff. It is a distinct
/// shape from a join request, so neither decodes as the other.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RejoinSubmission {
    pub rejoin: RejoinRequest,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum ReadmitPhase {
    /// Commit the fresh leaf in place of the old one.
    Commit,
    /// Wait for that commit, then hand over its Welcome.
    Committing(PendingAdmission),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingReadmission {
    request: rtk_types::RequestId,
    requester: PrincipalId,
    rejoin: RejoinRequest,
    phase: ReadmitPhase,
    /// Failed or refused tries since the last step that succeeded.
    failures: u32,
    /// Not tried again before then.
    retry_at: Option<Timestamp>,
}

fn readmit_key(space: SpaceId, request: rtk_types::RequestId) -> Vec<u8> {
    [space.as_bytes().as_slice(), request.as_bytes().as_slice()].concat()
}

/// The principal a restored device asks to readmit it: one the sequencer named, the next one after
/// each that let a request lapse. Prefer those who already held `invite` at the snapshot.
/// One this device did not know as a member ([`space::knew_member`]), one whose act or statement it
/// disagreed with there, and one its controller has since denied (§12.9), are never asked:
/// `not-admitted` when that leaves nobody.
fn readmitter(
    ctx: &crate::endpoint::Ctx<'_>,
    space: SpaceId,
    named: &Readmitters,
    lapsed: u32,
) -> Result<PrincipalId> {
    let record = space::load(ctx.tx, space)?;
    let me = ctx.principal()?;
    let concerned = crate::contradiction::concerned(ctx.tx, space)?;
    let mut willing = Vec::new();
    for principal in &named.principals {
        if concerned.contains(principal) {
            continue;
        }
        if *principal == me
            || space::knew_member(ctx, &record, *principal)?
                && !space::consent_withdrawn(ctx, &record, *principal)?
        {
            willing.push(*principal);
        }
    }
    willing.sort_by_key(|p| *p != me && !record.policy.holds_at(*p, "invite", ctx.now));
    let turn = (lapsed as usize).checked_rem(willing.len());
    turn.map(|turn| willing[turn])
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))
}

/// Whether `of` is still a member of `space` in this endpoint's view, and one that may stay: whoever
/// has to leave gets no fresh leaf.
fn may_return(
    ctx: &mut crate::endpoint::Ctx<'_>,
    space: SpaceId,
    of: (PrincipalId, rtk_types::DeviceId),
) -> Result<bool> {
    let roster = space::roster(ctx, space)?;
    let Some(member) = roster
        .iter()
        .find(|member| (member.principal, member.device) == of)
    else {
        return Ok(false);
    };
    let leaves = crate::receive::verdict(crate::departure::reason(ctx, space, member))?;
    Ok(!matches!(leaves, Ok(Some(_))))
}

/// Record a restored device's request to be readmitted, when this endpoint is the readmitter it
/// names (§4.6 step 4). Returns false for a payload that is not a readmission request.
pub(crate) fn receive_rejoin_notice(
    ctx: &mut crate::endpoint::Ctx<'_>,
    space: SpaceId,
    requester: PrincipalId,
    request: rtk_types::RequestId,
    sealed: &[u8],
) -> Result<bool> {
    let Ok(submission) = rtk_codec::from_slice::<RejoinSubmission>(sealed) else {
        note!(
            Debug,
            Step::Readmission,
            "a notice is no request to be readmitted",
            space,
            principal = requester,
            request
        );
        return Ok(false);
    };
    let rejoin = submission.rejoin;
    let me = ctx.principal()?;
    let consent = &rejoin.consent.statement;
    let certificate = &rejoin.certificate.statement;
    if consent.inviter_principal != me {
        return Ok(true);
    }
    let record = space::load(ctx.tx, space)?;
    record.policy.invitation_right(me, false, ctx.now)?;
    if rejoin.space != space
        || consent.space != space
        || certificate.principal != requester
        || consent.expiry <= ctx.now
    {
        return Err(Outcome::PolicyDenied.into());
    }
    // The device's current certificate key signed the consent, and the device still holds its
    // old leaf: this is a restore of a member device, not an admission of a new one.
    let key = facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        requester,
        certificate.device,
    )?;
    if key != certificate.device_key {
        return Err(Outcome::PolicyDenied.into());
    }
    rejoin.consent.verify(&key)?;
    if !may_return(ctx, space, (requester, certificate.device))? {
        return Err(Outcome::NotAdmitted.into());
    }
    let at = readmit_key(space, request);
    if !ctx.tx.exists(READMIT, &at)? {
        ctx.tx.put(
            READMIT,
            &at,
            &PendingReadmission {
                request,
                requester,
                rejoin,
                phase: ReadmitPhase::Commit,
                failures: 0,
                retry_at: None,
            },
        )?;
    }
    Ok(true)
}

impl Endpoint {
    /// Drive safe rejoin (§4.6 steps 4–5) on the side of a restored device, or of one that missed a
    /// change of a space for good and stopped there: ask a member that may to
    /// readmit it to each rejoining space with a fresh leaf through the broker's admission handoff,
    /// join through the Welcome it returns, and once no space is still rejoining and the burn
    /// and revocation feeds are current, end the hold on E2/E3 work. One space's fault never
    /// stops the others; the first fault is returned after the pass.
    pub async fn drive_rejoin(&self, client: &crate::BrokerClient) -> Result<()> {
        let rejoining: Vec<SpaceId> = self
            .run(|ctx| {
                let mut spaces = Vec::new();
                for record in space::all(ctx.tx)? {
                    if asks(ctx, &record)? {
                        spaces.push(record.space);
                    }
                }
                Ok(spaces)
            })
            .await?;
        // Those a partner's broker sequences go with the rest of what it is asked for.
        let elsewhere = self.run(crate::sequencer::all_elsewhere).await?;
        let rejoining: Vec<_> = rejoining
            .into_iter()
            .filter(|space| !elsewhere.contains(space))
            .collect();
        let mut failure = None;
        for space in &rejoining {
            if let Err(error) = self.rejoin_space(client, *space).await {
                failure.get_or_insert(error);
            }
        }
        // Resynchronizing the feeds and the execution evidence ends the hold (step 5), once no
        // space still waits for its readmission.
        if self.run(|ctx| resync_due(ctx)).await? {
            client.refresh_authority().await?;
        }
        let owed = self
            .run(|ctx| {
                let mut owed = Vec::new();
                for record in space::all(ctx.tx)? {
                    if record.state != SpaceState::Removed
                        && crate::missed::evidence_owed(ctx.tx, record.space)?
                        && crate::sequencer::partner(ctx.tx, record.space)?.is_none()
                    {
                        owed.push(record.space);
                    }
                }
                Ok(owed)
            })
            .await?;
        for space in owed {
            if let Err(error) = client.synchronize_evidence(space).await {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    /// Whether this device waits to be admitted to `space` again: it was restored, or it stopped there
    /// because it missed a change for good.
    pub async fn awaits_return(&self, space: SpaceId) -> Result<bool> {
        self.run(move |ctx| space::returns(ctx.tx, &space::load(ctx.tx, space)?))
            .await
    }

    /// Whether effects in `space` wait for a resynchronization.
    pub(crate) async fn resync_held(&self, space: SpaceId) -> Result<bool> {
        self.run(move |ctx| resync_held(ctx.tx, space)).await
    }

    /// What [`drive_rejoin`](Self::drive_rejoin) and [`complete_resync`](Self::complete_resync) do
    /// for home, for one `space` that a partner sequences: a fresh leaf where the old state was
    /// given up, then the replay of the journal, which ends the hold on effects there.
    pub(crate) async fn return_to_partner(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
    ) -> Result<()> {
        // A device that stopped because it missed a control is not held, and comes back all the same.
        let (held, owed, away, unfed) = self
            .run(move |ctx| {
                Ok((
                    ctx.tx.exists(PARTNER_HELD, space.as_bytes())?,
                    crate::missed::evidence_owed(ctx.tx, space)?,
                    asks(ctx, &space::load(ctx.tx, space)?)?,
                    match ctx.tx.exists(PARTNER_FEEDS_OWED, space.as_bytes())? {
                        true => crate::sequencer::partner(ctx.tx, space)?,
                        false => None,
                    },
                ))
            })
            .await?;
        if away {
            return self.rejoin_space(client, space).await;
        }
        if !held && !owed {
            return Ok(());
        }
        // It came back after this round had read the partner's feeds.
        if unfed.is_some() {
            crate::secret_gate::read_feeds_of(self, client, unfed).await?;
        }
        client.synchronize_evidence(space).await?;
        if !held {
            return Ok(());
        }
        self.run(move |ctx| {
            if ctx.tx.exists(PARTNER_FEEDS_OWED, space.as_bytes())?
                || crate::burn_sync::unread(ctx.tx, space)?
            {
                return Err(SdkError::Outcome(Outcome::PolicyInputStale));
            }
            if ctx.tx.get::<bool>(PARTNER_HELD, space.as_bytes())? == Some(true) {
                crate::effect::adopt_journaled_attempts(ctx, Some(space))?;
            }
            crate::effect::mark_evidence_gaps(ctx, Some(space))?;
            ctx.tx.delete(PARTNER_HELD, space.as_bytes())
        })
        .await
    }

    /// Leave a space that still waits for its readmission (§12.4): this device has no leaf it could
    /// sign a leave with, so it gives up the readmission, and the space no longer holds E2/E3
    /// work in the others. It is the way out of a space that nobody is left to readmit it to, or
    /// that removed it meanwhile. An invitation from then on is one like any other.
    ///
    /// Returns whether it was alone there. Otherwise its old leaf stays until a member removes it,
    /// and so does what it gave there after the backup it was restored from, which it knows nothing
    /// of.
    pub async fn abandon_rejoin(&self, space: SpaceId) -> Result<bool> {
        self.run_changed(move |ctx| {
            let mut record = space::load(ctx.tx, space)?;
            if !space::returns(ctx.tx, &record)? {
                return Err(SdkError::Outcome(Outcome::CasConflict));
            }
            let alone = stranded(ctx, &record)?;
            crate::outbox::cancel_space_sends(ctx, space)?;
            if record.state == SpaceState::Contradicted {
                space::end_stay(ctx, space)?;
                crate::contradiction::settled(ctx.tx, space)?;
            }
            record.state = SpaceState::Removed;
            crate::contradiction::loss_over(ctx, space)?;
            crate::removal::forget(ctx.tx, space)?;
            crate::links::left(ctx, space)?;
            space::store(ctx.tx, &record)?;
            ctx.tx.delete(FLOW, space.as_bytes())?;
            ctx.tx.delete(READMITTERS, space.as_bytes())?;
            Ok(alone)
        })
        .await
    }

    async fn rejoin_space(&self, client: &crate::BrokerClient, space: SpaceId) -> Result<()> {
        let (pending, fetch) = self
            .run(move |ctx| {
                let record = space::load(ctx.tx, space)?;
                Ok((
                    external_pending(&record),
                    record.state == SpaceState::Rejoining && record.group.external_rejoin,
                ))
            })
            .await?;
        if pending {
            return Ok(());
        }
        if fetch {
            use rtk_broker::endpoint_state::{REJOIN_POINT, RejoinQuery};
            let cap = rtk_proto::caps::SIGNATURE_BINDING
                .parse()
                .map_err(|_| SdkError::Invalid("capability"))?;
            let reply = client
                .domain_request(cap, REJOIN_POINT.into(), RejoinQuery { space, point: None })
                .await?;
            let latest: LatestPoint = rtk_codec::from_slice(&reply.body)?;
            if self
                .run_changed(move |ctx| try_external(ctx, space, latest))
                .await?
            {
                return Ok(());
            }
        }
        // A request that lapsed unanswered counts against its readmitter: the next request asks
        // the next one.
        let (flow, lapsed, late) = self
            .run(move |ctx| {
                Ok(match ctx.tx.get::<RejoinFlow>(FLOW, space.as_bytes())? {
                    Some(flow) if flow.expires > ctx.now => (Some(flow), 0, None),
                    Some(flow) => {
                        let late = flow.sent.then_some(flow.request);
                        (None, flow.lapsed.wrapping_add(flow.sent.into()), late)
                    }
                    None => (None, 0, None),
                })
            })
            .await?;
        // It may have been answered in time all the same, while this device was away.
        if let Some(request) = late
            && self
                .answered(client, space, request)
                .await
                .is_ok_and(|answered| answered)
        {
            return Ok(());
        }
        // The request takes a position in the log. While the broker's record is short, other members
        // may hold something else there, and the space would stop at them (§4.6, §19).
        if !self.compared(client, space).await? {
            if let Some(flow) = flow.filter(|flow| flow.sent) {
                self.answered(client, space, flow.request).await?;
            }
            return Ok(());
        }
        let flow = match flow {
            Some(flow) => flow,
            None => {
                let named = self.readmitters(client, space).await?;
                if named.principals.is_empty() {
                    return Ok(()); // Nobody is left to ask ([`stranded`]).
                }
                let chosen = self
                    .run(move |ctx| {
                        let active = space::load(ctx.tx, space)?.state == SpaceState::Active;
                        match readmitter(ctx, space, &named, lapsed) {
                            // It goes on there, whether or not somebody can let it in.
                            Err(SdkError::Outcome(Outcome::NotAdmitted)) if active => Ok(None),
                            chosen => Ok(Some((
                                chosen?,
                                rtk_types::RequestId::from_bytes(ctx.random()),
                            ))),
                        }
                    })
                    .await?;
                let Some((readmitter, request)) = chosen else {
                    return Ok(());
                };
                let rejoin = self.rejoin_request(space, readmitter).await?;
                let submission = rtk_codec::to_vec(&RejoinSubmission { rejoin })?;
                self.run_changed(move |ctx| {
                    let flow = RejoinFlow {
                        request,
                        submission,
                        expires: ctx.now.saturating_add(REJOIN_WAIT),
                        sent: false,
                        lapsed,
                    };
                    ctx.tx.put(FLOW, space.as_bytes(), &flow)?;
                    Ok(flow)
                })
                .await?
            }
        };
        // Submitting again repeats the same request; the broker sequences it once.
        client
            .join_request(
                space,
                flow.request,
                flow.submission.clone(),
                None,
                None,
                COMMIT_WAIT,
            )
            .await?;
        if !flow.sent {
            let mut sent = flow.clone();
            sent.sent = true;
            self.run(move |ctx| ctx.tx.put(FLOW, space.as_bytes(), &sent))
                .await?;
        }
        self.answered(client, space, flow.request).await?;
        Ok(())
    }

    /// Whether the broker's record of `space` reaches as far as this device knows that it went. Asked
    /// each time, so that a device that waits also learns when the record is whole again.
    async fn compared(&self, client: &crate::BrokerClient, space: SpaceId) -> Result<bool> {
        let signed = match client.synchronize_space_burns(space).await {
            Ok(signed) => signed,
            // A member removed this device meanwhile, so the broker tells it nothing about the
            // space. It took that removal into the record it has now.
            Err(error)
                if matches!(
                    error.outcome(),
                    Outcome::NotFound | Outcome::NotAdmitted | Outcome::PolicyDenied
                ) =>
            {
                return Ok(true);
            }
            Err(error) => {
                // Only a loss that is known makes it wait for an answer.
                let lost = self
                    .run(move |ctx| crate::contradiction::lost(ctx.tx, space))
                    .await?;
                return if lost { Err(error) } else { Ok(true) };
            }
        };
        self.run_changed(move |ctx| crate::contradiction::compared(ctx, space, signed))
            .await
    }

    /// Join through the Welcome that answers `request`, if there is one. One that comes before this
    /// device read the commit it belongs to waits for that.
    async fn answered(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
        request: rtk_types::RequestId,
    ) -> Result<bool> {
        let Some(welcome) = client
            .join_request(space, request, Vec::new(), None, None, COMMIT_WAIT)
            .await?
        else {
            return Ok(false);
        };
        let stopped = self
            .run(move |ctx| space::returns(ctx.tx, &space::load(ctx.tx, space)?))
            .await?;
        if !stopped {
            return Ok(true);
        }
        let welcome: crate::space::Welcome = rtk_codec::from_slice(&welcome)?;
        self.meet_members(&welcome, client, None).await?;
        self.accept_welcome(welcome).await?;
        Ok(true)
    }

    /// Whom the sequencer names to readmit this device to `space`, asked at most once for each
    /// readmitter's turn.
    async fn readmitters(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
    ) -> Result<Readmitters> {
        let held = self
            .run(move |ctx| {
                Ok(ctx
                    .tx
                    .get::<Readmitters>(READMITTERS, space.as_bytes())?
                    .filter(|held| ctx.now.saturating_since(held.asked) < REJOIN_WAIT))
            })
            .await?;
        if let Some(held) = held {
            return Ok(held);
        }
        let named: rtk_broker::wire::Readmitters = client
            .request(&rtk_broker::wire::ReadmittersRead { space }, COMMIT_WAIT)
            .await?;
        self.run_changed(move |ctx| {
            let named = Readmitters {
                principals: named.principals,
                asked: ctx.now,
            };
            ctx.tx.put(READMITTERS, space.as_bytes(), &named)?;
            Ok(named)
        })
        .await
    }

    /// Perform the readmissions this device was asked for (§4.6 step 4): commit each restored
    /// device's fresh leaf in place of its old one through the consent-gated admission path, and
    /// hand it the Welcome. Progress is durable, and each commit is queued in the same
    /// transaction that records its step, so a restart resumes each one where it stood (failpoint
    /// `readmission.after_step` follows each such transaction). Each
    /// readmission takes each step at most once per pass; one that is refused or fails waits
    /// before it is tried again, longer after each failure, so no readmission holds up the
    /// others or the upkeep that calls this. The first fault is returned after the pass.
    pub async fn drive_readmissions(&self, client: &crate::BrokerClient) -> Result<()> {
        let pending = self
            .run(|ctx| ctx.tx.scan::<PendingReadmission>(READMIT, &[]))
            .await?;
        let mut failure = None;
        for (key, readmission) in pending {
            if readmission.retry_at.is_some_and(|at| at > self.now()) {
                continue;
            }
            if let Err(error) = self.advance_readmission(client, key, readmission).await {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    async fn advance_readmission(
        &self,
        client: &crate::BrokerClient,
        key: Vec<u8>,
        mut readmission: PendingReadmission,
    ) -> Result<()> {
        let space = readmission.rejoin.space;
        let device = readmission.rejoin.certificate.statement.device;
        let returning = (readmission.rejoin.certificate.statement.principal, device);
        let expiry = readmission.rejoin.consent.statement.expiry;
        // A commit the sequencer refused is retried from the step it belongs to, at a later
        // pass; one that is only slow to arrive is awaited again at the next pass.
        let settled = |error: &SdkError| {
            !matches!(
                error.outcome(),
                Outcome::TimedOut
                    | Outcome::TargetUnavailable
                    | Outcome::Overloaded
                    | Outcome::DurablyQueued
                    | Outcome::OutcomeUnknown { .. }
            )
        };
        // Every step moves the phase forward, or ends this pass: at most two steps.
        loop {
            match readmission.phase.clone() {
                // Its consent lapsed: it asks again with a fresh one. Or it was removed meanwhile, or
                // has to leave, and is no member to readmit.
                ReadmitPhase::Commit
                    if self.now() >= expiry
                        || !self
                            .run(move |ctx| may_return(ctx, space, returning))
                            .await? =>
                {
                    return self
                        .run_changed(move |ctx| ctx.tx.delete(READMIT, &key))
                        .await;
                }
                ReadmitPhase::Commit => {
                    let (at, mut value) = (key.clone(), readmission.clone());
                    // The device knew the members once, so one that cannot be introduced now is
                    // no reason to leave it out.
                    if let Err(error) = self
                        .prepare_introductions(client, None, space, value.requester)
                        .await
                    {
                        note!(
                            Debug,
                            Step::Readmission,
                            "members not introduced to a returning device",
                            space,
                            outcome = error.outcome()
                        );
                    }
                    let step = self
                        .run_changed(move |ctx| {
                            let pending = space::readmit(ctx, value.rejoin.clone())?;
                            value.phase = ReadmitPhase::Committing(pending);
                            ctx.tx.put(READMIT, &at, &value)?;
                            Ok(value)
                        })
                        .await;
                    match step {
                        Ok(value) => readmission = value,
                        Err(error) => return self.defer(&key, readmission, error).await,
                    }
                    rtk_env::failpoint!("readmission.after_step")?;
                }
                ReadmitPhase::Committing(pending) => {
                    match client.wait_accepted(pending.commit, COMMIT_WAIT).await {
                        Ok(_) => {}
                        Err(error) if !settled(&error) => return Err(error),
                        Err(error) => {
                            readmission.phase = ReadmitPhase::Commit;
                            return self.defer(&key, readmission, error).await;
                        }
                    }
                    // The commit replaced the device's leaf. Its Welcome is owed to it from then on,
                    // whether or not the consent still stands.
                    let welcome = self.welcome(pending).await?;
                    let handed = client
                        .join_request(
                            space,
                            readmission.request,
                            Vec::new(),
                            Some(rtk_codec::to_vec(&welcome)?),
                            Some(readmission.requester),
                            COMMIT_WAIT,
                        )
                        .await;
                    match handed {
                        // The broker keeps a request some time past its end, and refuses for good then.
                        Err(error) if self.now() >= expiry && settled(&error) => {
                            note!(
                                Warn,
                                Step::Readmission,
                                "a readmitted device never took its Welcome",
                                space,
                                outcome = error.outcome()
                            );
                        }
                        handed => drop(handed?),
                    }
                    return self
                        .run_changed(move |ctx| ctx.tx.delete(READMIT, &key))
                        .await;
                }
            }
        }
    }

    /// Record a refused or failed step: the readmission is tried again from its recorded phase
    /// after a wait that doubles with each failure in a row, and the error ends this pass.
    async fn defer(
        &self,
        key: &[u8],
        mut readmission: PendingReadmission,
        error: SdkError,
    ) -> Result<()> {
        readmission.failures = readmission.failures.saturating_add(1);
        let wait = RETRY_FIRST
            .as_millis()
            .saturating_mul(1u64 << readmission.failures.saturating_sub(1).min(16))
            .min(RETRY_MAX.as_millis());
        readmission.retry_at = Some(self.now().saturating_add(DurationMs::from_millis(wait)));
        let at = key.to_vec();
        self.run_changed(move |ctx| ctx.tx.put(READMIT, &at, &readmission))
            .await?;
        Err(error)
    }
}
