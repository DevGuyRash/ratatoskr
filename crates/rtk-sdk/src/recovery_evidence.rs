//! Authenticated startup comparisons (§4.6): restored MLS state is unusable until the broker
//! answers a fresh challenge and the comparison includes available peer observations.
use crate::endpoint::{Ctx, Endpoint, with_mls_read};
use crate::sequencer::Partner;
use crate::store::kind;
use crate::{Result, SdkError, StartupState};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_mls::Group;
use rtk_proto::{Signed, Statement};
use rtk_types::{DeviceId, Outcome, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

/// Device-signed monotonic state registered with the broker at every send/commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceState {
    /// Register owner.
    pub device: DeviceId,
    /// Monotonic endpoint generation.
    pub generation: u64,
    /// Local MLS epochs; no keys or ratchets are included.
    pub epochs: Vec<(SpaceId, u64)>,
}
impl Statement for DeviceState {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.device-state", KeyClass::Device)
    }
}
/// A fresh request for the broker's device-generation record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupChallenge {
    /// Unpredictable challenge, renewed after every restart.
    pub nonce: [u8; 32],
    /// Device-signed local state for registration and comparison.
    pub local: Signed<DeviceState>,
}
impl Statement for StartupChallenge {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.startup-query", KeyClass::Device)
    }
}
/// A broker's explanation of an epoch gap, checked before using the local ratchet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochObservation {
    /// Space scope.
    pub space: SpaceId,
    /// Current sequenced epoch.
    pub epoch: u64,
    /// Pending handshake messages accounting for the gap.
    pub queued_handshakes: u64,
}
/// A peer's independently authenticated observation of this device's registered generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerGeneration {
    /// Common space in which the observation was made.
    pub space: SpaceId,
    /// Observing member device.
    pub observer: DeviceId,
    /// Device whose generation was observed.
    pub device: DeviceId,
    /// Highest signed generation the observer holds.
    pub generation: u64,
}
impl Statement for PeerGeneration {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.peer-generation", KeyClass::Device)
    }
}
/// Broker-authenticated startup response. Transport assembly supplies this before MLS resumes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupEvidence {
    /// Queried device.
    pub device: DeviceId,
    /// Fresh challenge it answers.
    pub nonce: [u8; 32],
    /// Broker's highest recorded device generation.
    pub generation: u64,
    /// Observation time, covered by the broker signature.
    pub at: Timestamp,
    /// Every locally held operational space must be covered.
    pub epochs: Vec<EpochObservation>,
}
impl Statement for StartupEvidence {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.startup-evidence", KeyClass::Broker)
    }
}
const CHALLENGE: &[u8] = b"startup-challenge";
/// The highest generation a partner's broker named that this device has answered by rejoining, by
/// org.
const ANSWERED: &[u8] = b"partner-named-generation/";

pub(crate) fn require_ready(ctx: &Ctx<'_>) -> Result<()> {
    if *ctx
        .inner
        .startup
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        == StartupState::Synchronizing
    {
        return Err(SdkError::Outcome(Outcome::PolicyInputStale));
    }
    Ok(())
}

/// Each pinned broker can only have lost what it confirmed itself (§4.6).
const CONFIRMED: &str = "broker-confirmed-generation";

pub(crate) fn confirmed(ctx: &Ctx<'_>, generation: u64) -> Result<()> {
    let broker = ctx.inner.trust.broker.to_bytes();
    let known: Option<u64> = ctx.tx.get(CONFIRMED, &broker)?;
    if known.is_none_or(|known| known < generation) {
        ctx.tx.put(CONFIRMED, &broker, &generation)?;
    }
    Ok(())
}

fn confirmed_before(ctx: &Ctx<'_>, no_home_spaces: bool) -> Result<Option<u64>> {
    if let Some(known) = ctx.tx.get(CONFIRMED, &ctx.inner.trust.broker.to_bytes())? {
        return Ok(Some(known));
    }
    // A legacy record cannot be attributed. Preserve the old comparison in that case.
    let legacy = ctx.tx.get(kind::SINGLETON, CONFIRMED.as_bytes())?;
    if legacy.is_none() && no_home_spaces && ctx.tx.any_with_prefix(CONFIRMED, &[])? {
        // First contact with a different pinned broker before joining any home spaces.
        return Ok(Some(0));
    }
    Ok(legacy)
}

/// Refuse what a server answered to this device's own nonce, dated `at`, where its clock and this
/// device's are too far apart. The nonce already keeps an old answer out, and which copy is older
/// is decided by generations and epochs.
fn require_current(ctx: &Ctx<'_>, at: Timestamp) -> Result<()> {
    if at.is_fresh(ctx.now, rtk_types::defaults::REVOCATION_FEED_FRESHNESS) {
        Ok(())
    } else {
        Err(SdkError::ClocksApart)
    }
}

/// Read generation and epochs under the same endpoint transaction as their comparison
/// (PRD §4.6). A concurrent normal write must not look like a database restore.
///
/// Only the epochs of the spaces `at` sequences are in it: a broker knows no others (§18.1).
fn local_state(ctx: &mut Ctx<'_>, at: Option<&Partner>) -> Result<DeviceState> {
    let mut epochs = Vec::new();
    for space in crate::space::all(ctx.tx)? {
        if space.state == crate::SpaceState::Active
            && crate::sequencer::partner(ctx.tx, space.space)?.as_ref() == at
        {
            let epoch = with_mls_read(ctx, |p, v| {
                Ok(Group::from_space(space.space).info(p, v)?.epoch)
            })?;
            epochs.push((space.space, epoch));
        }
    }
    Ok(DeviceState {
        device: ctx.inner.device,
        generation: ctx.local()?.generation,
        epochs,
    })
}

impl Endpoint {
    /// Signed state for the broker's monotonic register. Service assembly registers it with
    /// every accepted send and commit; it contains no secret material.
    pub async fn device_state(&self) -> Result<Signed<DeviceState>> {
        self.run(|ctx| {
            let state = local_state(ctx, None)?;
            Ok(Signed::sign(state, ctx.inner.keys().signing())?)
        })
        .await
    }

    /// Obtain a new challenge after opening a database. Until its signed response verifies,
    /// outbound encryption, inbound decryption, dispatch and external actions stay blocked.
    pub async fn startup_challenge(&self) -> Result<StartupChallenge> {
        let local = self.device_state().await?;
        self.run(move |ctx| {
            let nonce = ctx.random();
            ctx.tx.put(kind::SINGLETON, CHALLENGE, &nonce)?;
            Ok(StartupChallenge { nonce, local })
        })
        .await
    }

    /// Compare authenticated broker, hardware and peer evidence before using a reopened MLS
    /// database. A whole-machine rollback is detected even when its keystore rolled back too.
    ///
    /// The first row that applies decides (§4.6 step 1). *Record* is the generation the broker has
    /// of this device, *own* the one in this database, *confirmed* the highest the broker ever
    /// confirmed to it. *Behind* is by how many epochs the broker's group is ahead in a space, and
    /// *waiting* how many commits after the last acknowledged message it holds there.
    ///
    /// | Evidence | It means | The device |
    /// |---|---|---|
    /// | record > own | an older copy; the newer state sent something | gives its groups up and is readmitted |
    /// | hardware counter > own | an older copy beside the current key store | the same |
    /// | behind > waiting, in any space | an older copy; the newer state had read those commits | the same |
    /// | record < confirmed, or < what a peer saw | the broker lost what it had | holds its work until its human acknowledges the loss |
    /// | record < own, nothing confirmed on file | the same, as far as a database of an earlier build shows | the same |
    /// | record < own | it worked offline: an admission, a backup | goes on, and registers its generation |
    /// | record = own | it was off, whatever waits for it | goes on |
    pub async fn synchronize_startup(
        &self,
        evidence: Signed<StartupEvidence>,
        peers: Vec<Signed<PeerGeneration>>,
    ) -> Result<StartupState> {
        self.run_changed(move |ctx| {
            let local = local_state(ctx, None)?;
            let value = evidence.verify(&ctx.inner.trust.broker)?;
            let nonce: [u8; 32] = ctx
                .tx
                .get(kind::SINGLETON, CHALLENGE)?
                .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
            if value.device != ctx.inner.device || value.nonce != nonce {
                return Err(SdkError::Outcome(Outcome::PolicyInputStale));
            }
            ctx.inner.observe_clock(&ctx.inner.trust.broker, value.at);
            require_current(ctx, value.at)?;
            let mut peer_generation = None;
            for peer in peers {
                let p = &peer.statement;
                let principal = crate::facts::principal_of(ctx.tx, p.observer)?
                    .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
                let space = crate::space::load(ctx.tx, p.space)?;
                if p.device != ctx.inner.device
                    || p.observer == p.device
                    || !space.policy.holds_at(principal, "read", ctx.now)
                {
                    return Err(SdkError::Outcome(Outcome::NotAdmitted));
                }
                peer.verify(&crate::facts::device_key(
                    ctx.tx,
                    ctx.now,
                    &ctx.inner.trust,
                    principal,
                    p.observer,
                )?)?;
                peer_generation = Some(peer_generation.unwrap_or(0).max(p.generation));
            }
            let identity = ctx.identity()?;
            // A device the recorded chain does not certify is revoked. Facts that cannot be read
            // are no such answer: they would send a restored endpoint to readmission.
            let active = crate::receive::verdict(crate::facts::device_key(
                ctx.tx,
                ctx.now,
                &ctx.inner.trust,
                identity.credential.statement.principal_id,
                ctx.inner.device,
            ))?
            .is_ok();
            let mut decision = rtk_identity::SafeRejoinDecision::Normal;
            let epochs = if local.epochs.is_empty() {
                vec![(None, 0)]
            } else {
                local.epochs.iter().map(|(s, e)| (Some(*s), *e)).collect()
            };
            for (space, epoch) in epochs {
                let observation = space
                    .map(|space| {
                        value
                            .epochs
                            .iter()
                            .find(|e| e.space == space)
                            .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))
                    })
                    .transpose()?;
                let next = rtk_identity::safe_rejoin_decision(rtk_identity::SafeRejoinInput {
                    local_generation: local.generation,
                    broker_generation: value.generation,
                    hardware_counter: Some(ctx.inner.keystore.state_counter()),
                    local_epoch: epoch,
                    broker_epoch: observation.map_or(0, |e| e.epoch),
                    queued_handshakes: observation.map_or(0, |e| e.queued_handshakes),
                    checkpoint_generation: peer_generation,
                    key_status: if active {
                        rtk_identity::KeyAdmissionStatus::Active
                    } else {
                        rtk_identity::KeyAdmissionStatus::Revoked
                    },
                })?;
                match next {
                    rtk_identity::SafeRejoinDecision::Normal => {}
                    // The same in every space, unless one of them shows an older copy.
                    rtk_identity::SafeRejoinDecision::BrokerRegressed => decision = next,
                    rtk_identity::SafeRejoinDecision::Restored
                    | rtk_identity::SafeRejoinDecision::ReadmissionRequired => {
                        decision = next;
                        break;
                    }
                }
            }
            // The device's own counter also runs ahead of the broker's record by what it did since
            // the broker last heard of it: a commit made offline, a backup. That is no loss of the
            // broker's while it still has all it confirmed and all that others saw.
            let confirmed_before = confirmed_before(ctx, local.epochs.is_empty())?;
            if decision == rtk_identity::SafeRejoinDecision::BrokerRegressed
                && confirmed_before.is_some_and(|known| known <= value.generation)
                && peer_generation.is_none_or(|seen| seen <= value.generation)
            {
                decision = rtk_identity::SafeRejoinDecision::Normal;
            }
            // The broker's record of this device is older than its own state. Its human may have
            // taken that loss already.
            if decision == rtk_identity::SafeRejoinDecision::BrokerRegressed {
                let prior = ctx.tx.any_with_prefix(CONFIRMED,&[])?;
                let scoped = ctx.tx.exists(CONFIRMED,&ctx.inner.trust.broker.to_bytes())?;
                let spaces = local.epochs.iter().map(|(space,_)| crate::space::load(ctx.tx,*space).map(|s| (s.policy.kind,s.cursor.0,s.chain_position))).collect::<Result<Vec<_>>>()?;
                tracing::warn!(target:"rtk_service", prior, scoped, ?spaces, ?confirmed_before, local=local.generation, broker=value.generation, "startup comparison");
                let of = crate::Regression {
                    space: None,
                    held: local.generation,
                    broker: value.generation,
                };
                if !crate::contradiction::regressed(ctx, of)? {
                    decision = rtk_identity::SafeRejoinDecision::Normal;
                }
            } else if decision == rtk_identity::SafeRejoinDecision::Normal {
                crate::contradiction::caught_up(ctx, None)?;
                confirmed(ctx, value.generation)?;
            }
            ctx.inner.regressed.store(
                crate::contradiction::held(ctx.tx)?,
                std::sync::atomic::Ordering::Release,
            );
            let state = match decision {
                rtk_identity::SafeRejoinDecision::Normal => {
                    if crate::rejoin::rejoin_state(ctx.tx)?.detected_at.is_some() {
                        StartupState::Restored
                    } else {
                        StartupState::Normal
                    }
                }
                rtk_identity::SafeRejoinDecision::BrokerRegressed => StartupState::Synchronizing,
                rtk_identity::SafeRejoinDecision::Restored
                | rtk_identity::SafeRejoinDecision::ReadmissionRequired => {
                    crate::rejoin::restored_by_evidence(ctx)?;
                    if active {
                        StartupState::Restored
                    } else {
                        StartupState::ReadmissionRequired
                    }
                }
            };
            ctx.startup_change.set(Some(state));
            ctx.tx.delete(kind::SINGLETON, CHALLENGE)?;
            Ok(state)
        })
        .await
    }

    /// What the broker of `partner` is asked about this device (§18.1). The nonce goes back into
    /// [`Self::compare_with_partner`].
    pub(crate) async fn partner_challenge(&self, partner: Partner) -> Result<StartupChallenge> {
        self.run(move |ctx| {
            let local = local_state(ctx, Some(&partner))?;
            Ok(StartupChallenge {
                nonce: ctx.random(),
                local: Signed::sign(local, ctx.inner.keys().signing())?,
            })
        })
        .await
    }

    /// Compare this device with what the broker of `partner` has seen of it, before anything goes on
    /// in the spaces it sequences. The device registers with its home broker, which alone can tell
    /// that it lost something. This broker knows only what the device sent there: where its record
    /// is ahead, this database is an older copy (§4.6 step 1).
    ///
    /// It is another org's word, and nothing proves it. So it counts for the spaces of that broker
    /// and for nothing else. The number it names is kept beside the device's own, never in it: the
    /// device would run out of numbers above one that was made up, and each later start would find
    /// the same copy older once more.
    pub(crate) async fn compare_with_partner(
        &self,
        partner: Partner,
        nonce: [u8; 32],
        evidence: Signed<StartupEvidence>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            require_ready(ctx)?;
            let value = evidence.verify(&partner.key)?;
            if value.device != ctx.inner.device || value.nonce != nonce {
                return Err(Outcome::PolicyInputStale.into());
            }
            require_current(ctx, value.at)?;
            let local = local_state(ctx, Some(&partner))?;
            let seen = [ANSWERED, partner.org.as_bytes()].concat();
            let answered: u64 = ctx.tx.get(kind::SINGLETON, &seen)?.unwrap_or(0);
            let mut older = value.generation > local.generation.max(answered);
            for (space, epoch) in &local.epochs {
                let told = value
                    .epochs
                    .iter()
                    .find(|told| told.space == *space)
                    .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
                older |= told.epoch.saturating_sub(*epoch) > told.queued_handshakes;
            }
            if older {
                crate::rejoin::give_up_with(ctx, &partner)?;
                let told = value.generation.max(answered);
                ctx.tx.put(kind::SINGLETON, &seen, &told)?;
            }
            crate::sequencer::compared(ctx, &partner);
            Ok(())
        })
        .await
    }
}
