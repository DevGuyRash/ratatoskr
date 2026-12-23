//! Recovery and safe rejoin (§4.6, §19): the startup check compares the database's monotonic
//! state generation with the key store's counter (the hardware counter where one exists); a
//! restored database discards and zeroizes all MLS state, rejoins every space with a fresh
//! leaf (Remove(old) + Add(new) by an `invite` holder), and starts no E2/E3 attempt until its
//! journals and feeds are resynchronized. The decision is `rtk-identity`'s
//! [`safe_rejoin_decision`](rtk_identity::safe_rejoin_decision).

use rtk_crypto::KeyStore;
use rtk_identity::{KeyAdmissionStatus, SafeRejoinDecision, SafeRejoinInput};
use rtk_mls::KeyPackage;
use rtk_proto::{DeviceCertificate, JoinConsent, Signed};
use rtk_types::{DurationMs, HasOutcome, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::endpoint::{Endpoint, IDENTITY, Identity, LOCAL, LocalDevice, TrustAnchors, with_mls};
use crate::error::{Result, SdkError};
use crate::facts;
use crate::outbox::{self, EntryState, OutboxId};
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
pub(crate) const READMISSION_CONTROL: &str = "rtk-sdk.readmission";
const READMISSION: &str = "readmission-consent";
const READMISSION_USED: &str = "readmission-consumed";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ReadmissionConsent {
    pub target: rtk_types::DeviceId,
    pub consent: Signed<JoinConsent>,
}
fn readmission_key(
    space: SpaceId,
    committer: rtk_types::DeviceId,
    target: rtk_types::DeviceId,
) -> Vec<u8> {
    [
        space.as_bytes().as_slice(),
        committer.as_bytes(),
        target.as_bytes(),
    ]
    .concat()
}
pub(crate) fn check_readmission(
    ctx: &crate::endpoint::Ctx<'_>,
    space: SpaceId,
    sender: rtk_types::DeviceId,
    bytes: &[u8],
) -> Result<ReadmissionConsent> {
    let value: ReadmissionConsent = rtk_codec::from_slice(bytes)?;
    let principal =
        facts::principal_of(ctx.tx, sender)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let target = facts::principal_of(ctx.tx, value.target)?
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    value.consent.verify(&facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        target,
        value.target,
    )?)?;
    if value.consent.statement.space != space
        || value.consent.statement.inviter_principal != principal
        || value.consent.statement.expiry <= ctx.now
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(value)
}
pub(crate) fn record_readmission(
    ctx: &crate::endpoint::Ctx<'_>,
    space: SpaceId,
    sender: rtk_types::DeviceId,
    bytes: &[u8],
) -> Result<()> {
    let value = check_readmission(ctx, space, sender, bytes)?;
    let digest = rtk_proto::tagged_digest("ratatoskr.sdk.readmission", &value.consent)?;
    if ctx.tx.exists(READMISSION_USED, &digest)? {
        return Err(Outcome::PolicyDenied.into());
    }
    ctx.tx.put(
        READMISSION,
        &readmission_key(space, sender, value.target),
        &value,
    )
}
pub(crate) fn permits_readmission(
    tx: &Tx<'_>,
    now: Timestamp,
    space: SpaceId,
    sender: rtk_types::DeviceId,
    target: rtk_types::DeviceId,
) -> Result<bool> {
    let Some(value) =
        tx.get::<ReadmissionConsent>(READMISSION, &readmission_key(space, sender, target))?
    else {
        return Ok(false);
    };
    let digest = rtk_proto::tagged_digest("ratatoskr.sdk.readmission", &value.consent)?;
    Ok(value.consent.statement.expiry > now && !tx.exists(READMISSION_USED, &digest)?)
}
pub(crate) fn consume_readmission(
    tx: &Tx<'_>,
    space: SpaceId,
    sender: rtk_types::DeviceId,
    target: rtk_types::DeviceId,
) -> Result<()> {
    let key = readmission_key(space, sender, target);
    if let Some(value) = tx.get::<ReadmissionConsent>(READMISSION, &key)? {
        let digest = rtk_proto::tagged_digest("ratatoskr.sdk.readmission", &value.consent)?;
        tx.put(READMISSION_USED, &digest, &())?;
        tx.delete(READMISSION, &key)?;
    }
    Ok(())
}

pub(crate) fn rejoin_state(tx: &Tx<'_>) -> Result<RejoinState> {
    Ok(tx.get(kind::SINGLETON, REJOIN)?.unwrap_or_default())
}

/// When a space last came back from rejoining with a fresh leaf: the feeds and the execution
/// evidence must be resynchronized after that before the hold on E2/E3 work ends (§4.6 step 5).
const READMITTED: &[u8] = b"rejoin-readmitted-at";

/// Record, with the Welcome's acceptance, that a rejoining space was readmitted now. Its request
/// is spent: a later restore asks again with a fresh KeyPackage.
pub(crate) fn readmitted(tx: &Tx<'_>, space: SpaceId, now: Timestamp) -> Result<()> {
    tx.delete(FLOW, space.as_bytes())?;
    tx.put(kind::SINGLETON, READMITTED, &now)
}

/// Whether a rejoining space held no device but this one, as far as the restored state knows (a
/// note-to-self space of a principal with one device). Nobody is left to commit its fresh leaf,
/// so it stays readable and sends nothing until the user leaves it; its feeds and execution
/// evidence need no leaf, and are resynchronized without one (§4.6 step 5).
fn stranded(record: &space::SpaceRecord, me: rtk_types::DeviceId) -> bool {
    record.state == SpaceState::Rejoining
        && record.membership_generation <= record.acknowledged_generation
        && record
            .acknowledged_devices
            .iter()
            .all(|device| *device == me)
}

/// Whether any space still waits for its readmission with a fresh leaf.
pub(crate) fn rejoining(ctx: &crate::endpoint::Ctx<'_>) -> Result<bool> {
    let me = ctx.inner.device;
    Ok(space::all(ctx.tx)?
        .iter()
        .any(|record| record.state == SpaceState::Rejoining && !stranded(record, me)))
}

/// Whether this endpoint reads `record`'s authority feeds: a space it is an active member of, or
/// one it can no longer rejoin but whose burns it still owes its own copies.
pub(crate) fn reads_feeds(ctx: &crate::endpoint::Ctx<'_>, record: &space::SpaceRecord) -> bool {
    record.state == SpaceState::Active || stranded(record, ctx.inner.device)
}

/// The spaces whose execution evidence a resynchronization needs: all this device still belongs
/// to. A space it was removed from, or gave up rejoining, answers it nothing.
pub(crate) fn resynced(tx: &Tx<'_>) -> Result<Vec<SpaceId>> {
    Ok(space::all(tx)?
        .into_iter()
        .filter(|record| record.state != SpaceState::Removed)
        .map(|record| record.space)
        .collect())
}

/// Whether the hold on E2/E3 work may end now: it is held, and no space still waits for its
/// fresh leaf (none of a rejoining space's feeds has been replayed yet).
pub(crate) fn resync_due(ctx: &crate::endpoint::Ctx<'_>) -> Result<bool> {
    Ok(rejoin_state(ctx.tx)?.resync_pending && !rejoining(ctx)?)
}

/// The startup check (spec 02 §4.5).
pub(crate) fn startup(
    tx: &Tx<'_>,
    keystore: &dyn KeyStore,
    trust: &TrustAnchors,
    now: Timestamp,
) -> Result<StartupState> {
    if tx.get::<bool>(kind::SINGLETON, crate::endpoint::DUPLICATE)? == Some(true) {
        return Err(Outcome::DeviceDuplicate.into());
    }
    let mut local: LocalDevice = tx.require(kind::SINGLETON, LOCAL, "device record")?;
    let Some(identity) = tx.get::<Identity>(kind::SINGLETON, IDENTITY)? else {
        return Ok(StartupState::NotEnrolled);
    };
    let key_status = match facts::load(tx, identity.certificate.statement.principal)? {
        Some(facts) => match facts.device_set_with_trust(now, trust) {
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
            crate::dispatch::recover_claims(tx)?;
            facts::resume_burn_feeds(tx)?;
            crate::evidence::resume(tx)?;
            let mut state = rejoin_state(tx)?;
            state.resync_pending = true;
            tx.put(kind::SINGLETON, REJOIN, &state)?;
            Ok(StartupState::Synchronizing)
        }
        SafeRejoinDecision::Restored | SafeRejoinDecision::ReadmissionRequired => {
            tracing::warn!(target: "rtk_sdk", "restored endpoint detected; discarding MLS state");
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
    tx.discard_mls_state()?;
    // A restored copy cannot know whether a per-principal (view-once, after-n-reads) message was
    // viewed after the snapshot: none of them is ever dispatched again (§8.4).
    let entries: Vec<(Vec<u8>, crate::dispatch::InboxEntry)> = tx.scan(kind::INBOX, &[])?;
    for (key, mut entry) in entries {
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
    // A restored device has no high-water marks: it resynchronizes every feed (§4.6, §5.1).
    facts::put_marks(tx, &facts::Marks::default())?;
    tx.delete_prefix(kind::SEQ_GENERATION, &[])?;
    facts::resume_burn_feeds(tx)?;
    for mut record in space::all(tx)? {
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
    }
    Ok(())
}

/// A restored device's request to be admitted again with a fresh leaf.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RejoinRequest {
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
            let since = state
                .detected_at
                .unwrap_or(rtk_types::Timestamp::from_millis(0))
                .max(
                    ctx.tx
                        .get(kind::SINGLETON, READMITTED)?
                        .unwrap_or(rtk_types::Timestamp::from_millis(0)),
                );
            let fresh = |head: Option<(rtk_proto::FeedHead, Timestamp)>, bound: DurationMs| {
                head.is_some_and(|(_, at)| at >= since && ctx.now.saturating_since(at) <= bound)
            };
            if !fresh(
                marks.revocation,
                rtk_types::defaults::REVOCATION_FEED_FRESHNESS,
            ) || !fresh(marks.burn, rtk_types::defaults::BURN_SYNC_MAX_STALENESS)
            {
                return Err(SdkError::Outcome(Outcome::PolicyInputStale));
            }
            for space in space::all(ctx.tx)? {
                if reads_feeds(ctx, &space)
                    && ctx.tx.exists("burn-sync-error", space.space.as_bytes())?
                {
                    return Err(SdkError::Outcome(Outcome::PolicyInputStale));
                }
            }
            for space in resynced(ctx.tx)? {
                if !crate::evidence::complete(ctx, space, since)? {
                    return Err(SdkError::Outcome(Outcome::OutcomeUnknown {
                        reason: Some(rtk_types::UnknownReason::EvidenceGap),
                    }));
                }
            }
            // The execution-evidence journal cannot be read back from the broker by this
            // library, so it cannot be shown complete: every effect this endpoint touched without
            // a recorded outcome is an evidence gap (§4.6 rules 97–98, spec 02 §4.5 step 10). E3
            // effects stay `outcome-unknown: evidence-gap` for the reconciler; E2 effects are
            // resolved by lookup only. Effects it never logged are gaps too when claimed again
            // (a claim above the first generation without evidence is never re-executed).
            crate::effect::mark_evidence_gaps(ctx)?;
            state.resync_pending = false;
            ctx.tx.put(kind::SINGLETON, REJOIN, &state)
        })
        .await
    }

    /// Ask to be admitted again to a space this restored device must rejoin, with a fresh
    /// KeyPackage and a join-consent naming the readmitting principal (an `invite` holder).
    pub async fn rejoin_request(
        &self,
        space: SpaceId,
        readmitter: PrincipalId,
    ) -> Result<RejoinRequest> {
        self.run(move |ctx| {
            let identity = ctx.identity()?;
            let record = space::load(ctx.tx, space)?;
            if record.state != SpaceState::Rejoining {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            let keys = ctx.inner.keys();
            let signer = keys.mls();
            let cert = identity.certificate.statement.clone();
            let (key_package, reference) = with_mls(ctx, |p, v| {
                let kp = KeyPackage::generate(p, signer, &cert, DurationMs::from_days(1), v)?;
                Ok((kp.encode()?, kp.reference()))
            })?;
            let consent = rtk_identity::sign_join_consent(
                JoinConsent {
                    space,
                    key_package_ref: reference,
                    inviter_principal: readmitter,
                    expiry: ctx.now.saturating_add(DurationMs::from_hours(1)),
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
                    principal: cert.principal,
                    org: identity.credential.statement.org,
                    device: cert.device,
                    space,
                    sequencer: rtk_proto::BrokerId::from_key(&ctx.inner.trust.broker),
                    expires: consent.statement.expiry,
                    consent: Some(consent.clone()),
                },
                ctx.inner.keys().signing(),
            )?;
            Ok(RejoinRequest {
                permission: Some(permission),
                space,
                key_package,
                consent,
                certificate: identity.certificate,
            })
        })
        .await
    }

    /// First step of readmitting a restored device (an `invite` holder): commit the removal of
    /// its old leaf.
    pub async fn readmit_remove(&self, request: &RejoinRequest) -> Result<OutboxId> {
        let request = request.clone();
        self.run_changed(move |ctx| space::remove_for_readmission(ctx, request))
            .await
    }

    /// Second step, once the removal is merged: admit the device's fresh leaf through the
    /// ordinary consent-gated path.
    pub async fn readmit_add(&self, request: RejoinRequest) -> Result<PendingAdmission> {
        self.run_changed(move |ctx| readmit_add(ctx, request)).await
    }
}

/// Invite the restored device's principal and queue the Add of its fresh leaf through the
/// ordinary consent-gated admission (§4.3, §4.6 step 4).
fn readmit_add(
    ctx: &mut crate::endpoint::Ctx<'_>,
    request: RejoinRequest,
) -> Result<PendingAdmission> {
    let space = request.space;
    let device = request.certificate.statement.device;
    let invitation = space::invite(ctx, space, request.certificate.statement.principal)?;
    let egress = ctx.tx.get(
        "admission-egress",
        &[space.as_bytes().as_slice(), device.as_bytes()].concat(),
    )?;
    space::admit(
        ctx,
        space::JoinOffer {
            egress,
            permission: request.permission,
            invitation,
            key_package: request.key_package,
            consent: request.consent,
            certificate: request.certificate,
        },
    )
}

/// A restored device's readmission in progress for one space (§4.6 step 4), kept so a restart
/// resumes the same request instead of making another KeyPackage.
const FLOW: &str = "rejoin-flow";
/// A readmission this device was asked to perform, keyed by space and request.
const READMIT: &str = "readmission-pending";
/// How long a restored device waits for one readmitter before it asks another.
const REJOIN_WAIT: DurationMs = DurationMs::from_hours(1);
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
    readmitter: PrincipalId,
    /// The exact sealed submission, so a retry repeats it byte for byte.
    #[serde(with = "serde_bytes")]
    submission: Vec<u8>,
    expires: Timestamp,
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
    /// Commit the removal of the old leaf.
    Remove,
    /// Wait for that removal.
    Removing(OutboxId),
    /// Add the fresh leaf.
    Add,
    /// Wait for the addition, then hand over its Welcome.
    Adding(PendingAdmission),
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

/// The principal a restored device asks to readmit it: a holder of `invite`, preferring another
/// principal over this device's own (whose other devices may hold the space), and after one
/// that did not answer (`after`), the next holder in that order. The restored device has no
/// group state, so the space's policy is what it knows of the holders.
fn readmitter(
    ctx: &mut crate::endpoint::Ctx<'_>,
    space: SpaceId,
    after: Option<PrincipalId>,
) -> Result<PrincipalId> {
    let record = space::load(ctx.tx, space)?;
    let me = ctx.principal()?;
    let mut holders: Vec<PrincipalId> = record
        .policy
        .rights
        .keys()
        .copied()
        .filter(|principal| record.policy.holds(*principal, "invite"))
        .collect();
    holders.sort_by_key(|principal| (*principal == me, *principal));
    let next = after
        .and_then(|previous| holders.iter().position(|holder| *holder == previous))
        .map_or(0, |index| (index + 1) % holders.len());
    holders
        .get(next)
        .copied()
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))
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
    if !record.policy.holds(me, "invite")
        || rejoin.space != space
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
    if !space::roster(ctx, space)?
        .iter()
        .any(|member| member.device == certificate.device)
    {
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
                phase: ReadmitPhase::Remove,
                failures: 0,
                retry_at: None,
            },
        )?;
    }
    Ok(true)
}

impl Endpoint {
    /// Whether `device` still holds a leaf in this endpoint's view of `space`.
    async fn holds_leaf(&self, space: SpaceId, device: rtk_types::DeviceId) -> Result<bool> {
        self.run(move |ctx| {
            Ok(space::roster(ctx, space)?
                .iter()
                .any(|member| member.device == device))
        })
        .await
    }

    /// Drive safe rejoin (§4.6 steps 4–5) on the restored device's side: ask an `invite` holder
    /// to readmit each rejoining space with a fresh leaf through the broker's admission handoff,
    /// join through the Welcome it returns, and once no space is still rejoining and the burn
    /// and revocation feeds are current, end the hold on E2/E3 work. One space's fault never
    /// stops the others; the first fault is returned after the pass.
    pub async fn drive_rejoin(&self, client: &crate::BrokerClient) -> Result<()> {
        let rejoining: Vec<SpaceId> = self
            .run(|ctx| {
                Ok(space::all(ctx.tx)?
                    .into_iter()
                    .filter(|record| record.state == SpaceState::Rejoining)
                    .map(|record| record.space)
                    .collect())
            })
            .await?;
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
        failure.map_or(Ok(()), Err)
    }

    /// Leave a space that still waits for its readmission (§12.4): this device has no leaf to
    /// sign a leave with, so it gives up the readmission, and the space no longer holds E2/E3
    /// work in the others. It is the way out of a space that nobody is left to readmit it to.
    pub async fn abandon_rejoin(&self, space: SpaceId) -> Result<()> {
        self.run_changed(move |ctx| {
            let mut record = space::load(ctx.tx, space)?;
            if record.state != SpaceState::Rejoining {
                return Err(SdkError::Outcome(Outcome::CasConflict));
            }
            crate::outbox::cancel_space_sends(ctx, space)?;
            record.state = SpaceState::Removed;
            space::store(ctx.tx, &record)?;
            ctx.tx.delete(FLOW, space.as_bytes())
        })
        .await
    }

    async fn rejoin_space(&self, client: &crate::BrokerClient, space: SpaceId) -> Result<()> {
        // A request that lapsed unanswered names the readmitter that did not answer: the next
        // request asks the next holder.
        let (flow, unanswered) = self
            .run(move |ctx| {
                Ok(match ctx.tx.get::<RejoinFlow>(FLOW, space.as_bytes())? {
                    Some(flow) if flow.expires > ctx.now => (Some(flow), None),
                    Some(flow) => (None, Some(flow.readmitter)),
                    None => (None, None),
                })
            })
            .await?;
        let flow = match flow {
            Some(flow) => flow,
            None => {
                let (readmitter, request) = self
                    .run(move |ctx| {
                        Ok((
                            readmitter(ctx, space, unanswered)?,
                            rtk_types::RequestId::from_bytes(ctx.random()),
                        ))
                    })
                    .await?;
                let rejoin = self.rejoin_request(space, readmitter).await?;
                let submission = rtk_codec::to_vec(&RejoinSubmission { rejoin })?;
                self.run_changed(move |ctx| {
                    let flow = RejoinFlow {
                        request,
                        readmitter,
                        submission,
                        expires: ctx.now.saturating_add(REJOIN_WAIT),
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
        let Some(welcome) = client
            .join_request(space, flow.request, Vec::new(), None, None, COMMIT_WAIT)
            .await?
        else {
            return Ok(());
        };
        let welcome: crate::space::Welcome = rtk_codec::from_slice(&welcome)?;
        self.accept_welcome(welcome).await?;
        Ok(())
    }

    /// Perform the readmissions this device was asked for (§4.6 step 4): commit the removal of
    /// each restored device's old leaf, add its fresh leaf through the consent-gated admission
    /// path, and hand it the Welcome. Progress is durable, and each commit is queued in the same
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
            if let Err(error) = self.readmit(client, key, readmission).await {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    async fn readmit(
        &self,
        client: &crate::BrokerClient,
        key: Vec<u8>,
        mut readmission: PendingReadmission,
    ) -> Result<()> {
        let space = readmission.rejoin.space;
        let device = readmission.rejoin.certificate.statement.device;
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
        // Every step moves the phase forward, or ends this pass: at most four steps.
        loop {
            if self.now() >= expiry {
                // The device's consent lapsed: it asks again with a fresh one.
                return self
                    .run_changed(move |ctx| ctx.tx.delete(READMIT, &key))
                    .await;
            }
            match readmission.phase.clone() {
                // A removal another commit made is not repeated.
                ReadmitPhase::Remove if !self.holds_leaf(space, device).await? => {
                    readmission.phase = ReadmitPhase::Add;
                    self.keep_readmission(&key, &readmission).await?;
                }
                ReadmitPhase::Remove => {
                    let (at, mut value) = (key.clone(), readmission.clone());
                    let step = self
                        .run_changed(move |ctx| {
                            let removal = space::remove_for_readmission(ctx, value.rejoin.clone())?;
                            value.phase = ReadmitPhase::Removing(removal);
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
                ReadmitPhase::Removing(removal) => {
                    match client.wait_accepted(removal, COMMIT_WAIT).await {
                        Ok(_) => readmission.phase = ReadmitPhase::Add,
                        Err(error) if !settled(&error) => return Err(error),
                        Err(error) if self.holds_leaf(space, device).await? => {
                            readmission.phase = ReadmitPhase::Remove;
                            return self.defer(&key, readmission, error).await;
                        }
                        Err(_) => readmission.phase = ReadmitPhase::Add,
                    }
                    self.keep_readmission(&key, &readmission).await?;
                }
                ReadmitPhase::Add => {
                    let (at, mut value) = (key.clone(), readmission.clone());
                    let step = self
                        .run_changed(move |ctx| {
                            let pending = readmit_add(ctx, value.rejoin.clone())?;
                            value.phase = ReadmitPhase::Adding(pending);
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
                ReadmitPhase::Adding(pending) => {
                    match client.wait_accepted(pending.commit, COMMIT_WAIT).await {
                        Ok(_) => {}
                        Err(error) if !settled(&error) => return Err(error),
                        Err(error) => {
                            readmission.phase = ReadmitPhase::Add;
                            return self.defer(&key, readmission, error).await;
                        }
                    }
                    let welcome = self.welcome(pending).await?;
                    client
                        .join_request(
                            space,
                            readmission.request,
                            Vec::new(),
                            Some(rtk_codec::to_vec(&welcome)?),
                            Some(readmission.requester),
                            COMMIT_WAIT,
                        )
                        .await?;
                    return self
                        .run_changed(move |ctx| ctx.tx.delete(READMIT, &key))
                        .await;
                }
            }
        }
    }

    /// Record a readmission's progress after a step that succeeded.
    async fn keep_readmission(&self, key: &[u8], readmission: &PendingReadmission) -> Result<()> {
        let (at, mut value) = (key.to_vec(), readmission.clone());
        value.failures = 0;
        value.retry_at = None;
        self.run_changed(move |ctx| ctx.tx.put(READMIT, &at, &value))
            .await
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
