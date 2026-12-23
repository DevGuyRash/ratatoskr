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
use rtk_types::{DeviceId, DurationMs, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::endpoint::{
    Ctx, Endpoint, IDENTITY, Identity, LOCAL, LocalDevice, TrustAnchors, with_mls,
};
use crate::error::{Result, SdkError};
use crate::facts;
use crate::outbox::{self, EntryState, OutboxId};
use crate::space::{self, PendingAdmission, SpaceState};
use crate::state_control::Author;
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
const READMISSION: &str = "readmission";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ReadmissionConsent {
    pub target: DeviceId,
    pub consent: Signed<JoinConsent>,
}

/// A sequenced consent of `target` to be removed and admitted again by `committer` (§4.6). It is
/// part of the state members agree on, because it decides whether a Remove is valid. It is kept
/// until it expires, so that a used one is not used again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Readmission {
    pub principal: PrincipalId,
    target: DeviceId,
    committer: DeviceId,
    consent: Signed<JoinConsent>,
    used: bool,
}

fn readmission_key(space: SpaceId, consent: &Signed<JoinConsent>) -> Result<Vec<u8>> {
    let digest = rtk_proto::tagged_digest("ratatoskr.sdk.readmission", consent)?;
    Ok([space.as_bytes().as_slice(), &digest].concat())
}

/// Check a readmission as every member does: the device it names is in the group, and consented to
/// this committer's principal.
fn check_readmission(
    ctx: &Ctx<'_>,
    space: SpaceId,
    roster: &[DeviceCertificate],
    author: &Author,
    bytes: &[u8],
) -> Result<Readmission> {
    let value: ReadmissionConsent = rtk_codec::from_slice(bytes)?;
    let target = roster
        .iter()
        .find(|member| member.device == value.target)
        .ok_or(Outcome::NotAdmitted)?;
    value.consent.verify(&target.device_key)?;
    let consent = &value.consent.statement;
    if consent.space != space
        || consent.inviter_principal != author.principal
        || consent.expiry <= ctx.now
        || ctx
            .tx
            .exists(READMISSION, &readmission_key(space, &value.consent)?)?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(Readmission {
        principal: target.principal,
        target: value.target,
        committer: author.device,
        consent: value.consent,
        used: false,
    })
}

/// [`check_readmission`] of what this device is about to send.
pub(crate) fn check_own_readmission(ctx: &mut Ctx<'_>, space: SpaceId, bytes: &[u8]) -> Result<()> {
    let roster = space::roster(ctx, space)?;
    let author = Author::of(&roster, ctx.inner.device)?;
    check_readmission(ctx, space, &roster, &author, bytes).map(|_| ())
}

pub(crate) fn record_readmission(
    ctx: &Ctx<'_>,
    space: SpaceId,
    roster: &[DeviceCertificate],
    author: &Author,
    bytes: &[u8],
) -> Result<()> {
    let value = check_readmission(ctx, space, roster, author, bytes)?;
    let key = readmission_key(space, &value.consent)?;
    ctx.tx.put(READMISSION, &key, &value)
}

/// The readmissions sequenced in `space` whose consent has not expired.
pub(crate) fn readmissions(tx: &Tx<'_>, space: SpaceId) -> Result<Vec<Readmission>> {
    Ok(tx
        .scan(READMISSION, space.as_bytes())?
        .into_iter()
        .map(|(_, value)| value)
        .collect())
}

/// Make `readmissions` the ones sequenced in `space`.
pub(crate) fn replace_readmissions(
    tx: &Tx<'_>,
    space: SpaceId,
    readmissions: &[Readmission],
) -> Result<()> {
    tx.delete_prefix(READMISSION, space.as_bytes())?;
    for value in readmissions {
        tx.put(READMISSION, &readmission_key(space, &value.consent)?, value)?;
    }
    Ok(())
}

/// Forget the readmissions whose consent expired at `at`.
pub(crate) fn drop_lapsed(tx: &Tx<'_>, space: SpaceId, at: Timestamp) -> Result<()> {
    for value in readmissions(tx, space)? {
        if value.consent.statement.expiry <= at {
            tx.delete(READMISSION, &readmission_key(space, &value.consent)?)?;
        }
    }
    Ok(())
}

/// Check a readmission in a handed state: its device signed the consent, for this space.
pub(crate) fn verify_held(ctx: &Ctx<'_>, space: SpaceId, held: &Readmission) -> Result<()> {
    let signed = crate::governance::signed_by(ctx, held.principal, |key| {
        Ok(held.consent.verify(key).map(|_| ())?)
    })?;
    if !signed || held.consent.statement.space != space {
        return Err(Outcome::HeaderMismatch.into());
    }
    Ok(())
}

fn open_readmission(
    tx: &Tx<'_>,
    space: SpaceId,
    committer: DeviceId,
    target: DeviceId,
) -> Result<Option<Readmission>> {
    Ok(readmissions(tx, space)?
        .into_iter()
        .find(|value| !value.used && value.committer == committer && value.target == target))
}

pub(crate) fn permits_readmission(
    tx: &Tx<'_>,
    at: Timestamp,
    space: SpaceId,
    committer: DeviceId,
    target: DeviceId,
) -> Result<bool> {
    Ok(open_readmission(tx, space, committer, target)?
        .is_some_and(|value| value.consent.statement.expiry > at))
}

/// `committer` removed `target`: the principal and the KeyPackage it returns with, if that was a
/// readmission.
pub(crate) fn consume_readmission(
    tx: &Tx<'_>,
    space: SpaceId,
    committer: DeviceId,
    target: DeviceId,
) -> Result<Option<(PrincipalId, rtk_proto::KeyPackageRef)>> {
    let Some(mut value) = open_readmission(tx, space, committer, target)? else {
        return Ok(None);
    };
    value.used = true;
    tx.put(
        READMISSION,
        &readmission_key(space, &value.consent)?,
        &value,
    )?;
    Ok(Some((
        value.principal,
        value.consent.statement.key_package_ref,
    )))
}

pub(crate) fn rejoin_state(tx: &Tx<'_>) -> Result<RejoinState> {
    Ok(tx.get(kind::SINGLETON, REJOIN)?.unwrap_or_default())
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

    /// Complete resynchronization: the burn and revocation feeds must be current (applied
    /// through [`apply_feeds`](Self::apply_feeds) after the restore) before E2/E3 work and secret
    /// use resume (§4.6 rules 97–99).
    pub async fn complete_resync(&self) -> Result<()> {
        self.run(|ctx| {
            let mut state = rejoin_state(ctx.tx)?;
            let marks = facts::marks(ctx.tx)?;
            let since = state
                .detected_at
                .unwrap_or(rtk_types::Timestamp::from_millis(0));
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
                if space.state == crate::SpaceState::Active
                    && ctx.tx.exists("burn-sync-error", space.space.as_bytes())?
                {
                    return Err(SdkError::Outcome(Outcome::PolicyInputStale));
                }
                if !crate::evidence::complete(ctx, space.space, since)? {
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
        self.remove_for_readmission(request.clone()).await
    }

    /// Second step, once the removal is merged: admit the device's fresh leaf through the
    /// ordinary consent-gated path.
    pub async fn readmit_add(&self, request: RejoinRequest) -> Result<PendingAdmission> {
        let invitation = self
            .invite(request.space, request.certificate.statement.principal)
            .await?;
        let space = request.space;
        let device = request.certificate.statement.device;
        let egress = self
            .run(move |ctx| {
                ctx.tx.get(
                    "admission-egress",
                    &[space.as_bytes().as_slice(), device.as_bytes()].concat(),
                )
            })
            .await?;
        self.admit(crate::space::JoinOffer {
            egress,
            permission: request.permission,
            invitation,
            key_package: request.key_package,
            consent: request.consent,
            certificate: request.certificate,
        })
        .await
    }
}
