//! Authenticated startup comparisons (§4.6): restored MLS state is unusable until the broker
//! answers a fresh challenge and the comparison includes available peer observations.
use crate::endpoint::{Ctx, Endpoint, with_mls_read};
use crate::sequencer::Partner;
use crate::store::kind;
use crate::{Result, SdkError, StartupState};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_mls::Group;
use rtk_proto::{Signed, Statement};
use rtk_types::{DeviceId, Outcome, PrincipalId, SpaceId, Timestamp};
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
pub use rtk_proto::PeerGeneration;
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

/// Commit receipts are separate from message cursors. A later merge
/// subsumes earlier generations on the same route, including after restart.
const MERGED: &str = "received-commit-generation";

pub(crate) fn merged(ctx: &Ctx<'_>, space: SpaceId, epoch: u64) -> Result<()> {
    let generation = ctx.next_generation()?;
    ctx.tx
        .put(MERGED, space.as_bytes(), &(space, generation, epoch))?;
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Reception,
        "queued generation of a received MLS commit",
        space,
        generation,
        epoch
    );
    Ok(())
}

pub(crate) fn pending(
    ctx: &Ctx<'_>,
    route: &crate::succession::Route,
) -> Result<Option<DeviceState>> {
    let latest = ctx
        .tx
        .scan::<(SpaceId, u64, u64)>(MERGED, &[])?
        .into_iter()
        .map(|(_, state)| state)
        .filter(|(space, ..)| route.serves(*space))
        .max_by_key(|(_, generation, _)| *generation);
    Ok(latest.map(|(space, generation, epoch)| DeviceState {
        device: ctx.inner.device,
        generation,
        // A home registration covers the whole device, including partner
        // deliveries. Never disclose a partner space in this report.
        epochs: route.space.map(|_| (space, epoch)).into_iter().collect(),
    }))
}

pub(crate) fn registered(
    ctx: &Ctx<'_>,
    route: &crate::succession::Route,
    generation: u64,
) -> Result<()> {
    if route.space.is_none() {
        confirmed(ctx.tx, generation)?;
    }
    for (key, (space, merged, _)) in ctx.tx.scan::<(SpaceId, u64, u64)>(MERGED, &[])? {
        if merged <= generation && route.serves(space) {
            ctx.tx.delete(MERGED, &key)?;
        }
    }
    rtk_env::log::note!(
        Debug,
        rtk_env::log::Step::Reception,
        "broker recorded the received commit generation",
        generation
    );
    Ok(())
}

/// The highest state generation of this device the broker has confirmed.
const CONFIRMED: &[u8] = b"broker-confirmed-generation";
pub(crate) fn confirmed_generation(tx: &crate::store::Tx<'_>) -> Result<Option<u64>> {
    tx.get(kind::SINGLETON, CONFIRMED)
}

pub(crate) fn one_space(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<DeviceState> {
    let epoch = with_mls_read(ctx, |p, v| Ok(Group::from_space(space).info(p, v)?.epoch))?;
    Ok(DeviceState {
        device: ctx.inner.device,
        generation: ctx.local()?.generation,
        epochs: vec![(space, epoch)],
    })
}

fn named_by(tx: &crate::store::Tx<'_>, partner: &Partner) -> Result<Vec<u8>> {
    let partner = crate::sequencer::kept_under(tx, partner)?;
    Ok([ANSWERED, partner.as_slice()].concat())
}

/// The number above this device's own that the broker of `partner` named, after which the device
/// already began anew there.
pub(crate) fn partner_named(tx: &crate::store::Tx<'_>, partner: &Partner) -> Result<u64> {
    Ok(tx
        .get(kind::SINGLETON, &named_by(tx, partner)?)?
        .unwrap_or(0))
}

/// The broker has this device's state `generation` on record.
pub(crate) fn confirmed(tx: &crate::store::Tx<'_>, generation: u64) -> Result<()> {
    let known: Option<u64> = tx.get(kind::SINGLETON, CONFIRMED)?;
    if known.is_none_or(|known| known < generation) {
        tx.put(kind::SINGLETON, CONFIRMED, &generation)?;
    }
    Ok(())
}
/// Refuse what a server answered to this device's own nonce, dated `at`, where its clock and this
/// device's are too far apart. The nonce already keeps an old answer out, and which copy is older
/// is decided by generations and epochs.
fn require_current(ctx: &Ctx<'_>, at: Timestamp) -> Result<()> {
    if at.is_fresh(ctx.now, ctx.bounds()?.revocation_feed_freshness()) {
        Ok(())
    } else {
        Err(SdkError::ClocksApart)
    }
}

/// Read generation and epochs under the same endpoint transaction as their comparison
/// (PRD §4.6). A concurrent normal write must not look like a database restore.
///
/// Only the epochs of the spaces `at` sequences are in it, without those it was never told of: a
/// broker knows no others (§18.1).
fn local_state(ctx: &mut Ctx<'_>, at: Option<&Partner>) -> Result<DeviceState> {
    let mut epochs = Vec::new();
    for space in crate::space::all(ctx.tx)? {
        if space.state == crate::SpaceState::Active
            && crate::pair_service::space(ctx.tx)? != Some(space.space)
            && crate::sequencer::partner(ctx.tx, space.space)?.as_ref() == at
            && !crate::native_broker::is_unpublished(ctx.tx, space.space)?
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
                peer_generation = Some(peer_generation.unwrap_or(0).max(verify_peer(ctx, &peer)?));
            }
            ctx.tx.put(kind::SINGLETON, BROKER, &value.generation)?;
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
            let confirmed_before = confirmed_generation(ctx.tx)?;
            if decision == rtk_identity::SafeRejoinDecision::BrokerRegressed
                && confirmed_before.is_some_and(|known| known <= value.generation)
                && peer_generation.is_none_or(|seen| seen <= value.generation)
            {
                decision = rtk_identity::SafeRejoinDecision::Normal;
            }
            // The broker's record of this device is older than its own state. Its human may have
            // taken that loss already.
            if decision == rtk_identity::SafeRejoinDecision::BrokerRegressed {
                let of = crate::Regression {
                    space: None,
                    held: local.generation.max(peer_generation.unwrap_or(0)),
                    broker: value.generation,
                };
                if crate::contradiction::regressed(ctx, of)?.is_none() {
                    decision = rtk_identity::SafeRejoinDecision::Normal;
                }
            } else if decision == rtk_identity::SafeRejoinDecision::Normal {
                crate::contradiction::caught_up(ctx, None)?;
                confirmed(ctx.tx, value.generation)?;
            }
            ctx.regression_change
                .set(Some(crate::contradiction::held(ctx.tx)?));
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
            let answered = partner_named(ctx.tx, &partner)?;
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
                ctx.tx
                    .put(kind::SINGLETON, &named_by(ctx.tx, &partner)?, &told)?;
            }
            crate::sequencer::compared(ctx, &partner);
            Ok(())
        })
        .await
    }
}

const SEEN: &str = "generation-seen";
const RETURNED: &str = "generation-returned";
const BROKER: &[u8] = b"startup-broker-generation";

/// A member's device. Two members' devices can have one number.
type Reader = (PrincipalId, DeviceId);

fn reader(
    ctx: &Ctx<'_>,
    space: SpaceId,
    (principal, device): Reader,
) -> Result<rtk_crypto::VerifyingKey> {
    if (principal, device) == (ctx.principal()?, ctx.inner.device)
        || !crate::space::load(ctx.tx, space)?
            .policy
            .holds_at(principal, "read", ctx.now)
    {
        return Err(Outcome::NotAdmitted.into());
    }
    crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, principal, device)
}

fn verify_peer(ctx: &Ctx<'_>, peer: &Signed<PeerGeneration>) -> Result<u64> {
    let p = &peer.statement;
    if p.device != ctx.inner.device {
        return Err(Outcome::NotAdmitted.into());
    }
    let observer =
        crate::facts::signed_by(ctx.tx, p.observer, peer)?.ok_or(Outcome::NotAdmitted)?;
    peer.verify(&reader(ctx, p.space, (observer, p.observer))?)?;
    Ok(p.generation)
}

fn keep(ctx: &Ctx<'_>, kind: &str, key: &[u8], value: &Signed<PeerGeneration>) -> Result<()> {
    let prior: Option<Signed<PeerGeneration>> = ctx.tx.get(kind, key)?;
    if prior.is_none_or(|prior| {
        prior.statement.generation < value.statement.generation
            || prior.statement.generation == value.statement.generation && prior != *value
    }) {
        ctx.tx.put(kind, key, value)?;
    }
    Ok(())
}

/// Only the highest valid observation matters. Recheck the observer's admission on reuse.
fn highest(ctx: &Ctx<'_>) -> Result<Option<Signed<PeerGeneration>>> {
    Ok(ctx
        .tx
        .scan::<Signed<PeerGeneration>>(RETURNED, &[])?
        .into_iter()
        .map(|(_, peer)| peer)
        .filter(|peer| verify_peer(ctx, peer).is_ok())
        .max_by_key(|peer| peer.statement.generation))
}

impl Endpoint {
    /// Current local generation, the broker's compared count, highest member checkpoint
    /// and whether a device-wide regression awaits acknowledgment (§4.6).
    pub async fn device_checkpoint(&self) -> Result<(u64, Option<u64>, Option<u64>, bool)> {
        self.run(|ctx| {
            Ok((
                ctx.local()?.generation,
                ctx.tx.get(kind::SINGLETON, BROKER)?,
                highest(ctx)?.map(|peer| peer.statement.generation),
                crate::contradiction::device_lost(ctx.tx)?,
            ))
        })
        .await
    }

    async fn exchange_for(
        &self,
        space: SpaceId,
        recipient: Reader,
    ) -> Result<rtk_proto::GenerationExchange> {
        self.run(move |ctx| {
            let key = reader(ctx, space, recipient)?;
            let keys = ctx.inner.keys();
            let device = ctx.inner.device;
            let current = Signed::sign(
                PeerGeneration {
                    space,
                    observer: device,
                    device,
                    generation: ctx.tx.get(kind::SINGLETON, CONFIRMED)?.unwrap_or(0),
                },
                keys.signing(),
            )?;
            let seen: Option<Signed<PeerGeneration>> =
                ctx.tx.get(SEEN, &rtk_codec::to_vec(&(space, recipient))?)?;
            let witnessed = if let Some(proof) = seen.filter(|p| p.verify(&key).is_ok()) {
                let statement = PeerGeneration {
                    observer: device,
                    ..proof.statement.clone()
                };
                Some((proof, Signed::sign(statement, keys.signing())?))
            } else {
                None
            };
            Ok(rtk_proto::GenerationExchange {
                recipient: recipient.1,
                current,
                witnessed,
            })
        })
        .await
    }

    async fn receive_exchange(
        &self,
        space: SpaceId,
        other: Reader,
        answer: Signed<rtk_proto::GenerationExchange>,
    ) -> Result<()> {
        self.run(move |ctx| {
            let key = reader(ctx, space, other)?;
            let exchange = answer.verify(&key)?;
            let current = exchange.current.verify(&key)?;
            if exchange.recipient != ctx.inner.device
                || current.device != other.1
                || current.observer != other.1
                || current.space != space
            {
                return Err(Outcome::NotAdmitted.into());
            }
            let slot = rtk_codec::to_vec(&(space, other))?;
            keep(ctx, SEEN, &slot, &exchange.current)?;
            if let Some((proof, peer)) = &exchange.witnessed
                && proof.verify(&ctx.inner.keys().verifying_key()).is_ok()
                && proof.statement.device == ctx.inner.device
                && proof.statement.observer == ctx.inner.device
                && proof.statement.space == space
                && peer.statement.observer == other.1
                && peer.statement.space == space
                && verify_peer(ctx, peer)? == proof.statement.generation
            {
                keep(ctx, RETURNED, &slot, peer)?;
            }
            Ok(())
        })
        .await
    }
}

impl crate::BrokerClient {
    async fn exchange_with(&self, space: SpaceId, other: Reader) -> Result<()> {
        let request = self.endpoint.exchange_for(space, other).await?;
        let frame = self
            .domain_request(
                rtk_proto::caps::SIGNATURE_BINDING
                    .parse()
                    .map_err(|_| SdkError::Invalid("capability"))?,
                "endpoint.checkpoint".into(),
                request,
            )
            .await?;
        if !frame.body.is_empty() {
            self.endpoint
                .receive_exchange(space, other, rtk_codec::from_slice(&frame.body)?)
                .await?;
        }
        Ok(())
    }

    /// Only for the spaces whose server this connection reaches.
    pub(crate) async fn exchange_counts(&self) -> Result<()> {
        let only = self.successor_space;
        let pairs = self
            .endpoint
            .run(move |ctx| {
                let mut pairs = Vec::new();
                for space in crate::space::all(ctx.tx)? {
                    let here = match only {
                        Some(only) => space.space == only,
                        None => {
                            !crate::succession::retired(ctx.tx, space.space)?
                                && crate::succession::session_key(ctx.tx, space.space)?.is_none()
                        }
                    };
                    if here && space.state == crate::SpaceState::Active {
                        let own = (ctx.principal()?, ctx.inner.device);
                        for member in crate::space::shown_roster(ctx, space.space)? {
                            let member = (member.principal, member.device);
                            if member != own {
                                pairs.push((space.space, member));
                            }
                        }
                    }
                }
                Ok(pairs)
            })
            .await?;
        for (space, other) in pairs {
            // A missing or invalid response from one reader cannot veto another's evidence.
            let _ = self.exchange_with(space, other).await;
        }
        Ok(())
    }

    /// Return durable observations even after the server lost its cache. A higher count
    /// arriving after startup triggers a fresh nonce-bound comparison before acting. The home
    /// server makes that comparison. What another server returned is judged in its next round.
    pub async fn refresh_device_checkpoints(&self) -> Result<()> {
        self.exchange_counts().await?;
        if self.successor_space.is_some() {
            return Ok(());
        }
        let ahead = self
            .endpoint
            .run(|ctx| {
                let confirmed: u64 = ctx.tx.get(kind::SINGLETON, CONFIRMED)?.unwrap_or(0);
                Ok(!crate::contradiction::device_lost(ctx.tx)?
                    && highest(ctx)?.is_some_and(|peer| peer.statement.generation > confirmed))
            })
            .await?;
        if ahead && self.endpoint.startup_state() == StartupState::Normal {
            self.compare_counts().await?;
        }
        Ok(())
    }

    pub(crate) async fn member_counts(&self) -> Result<Vec<Signed<PeerGeneration>>> {
        self.endpoint
            .run(|ctx| Ok(highest(ctx)?.into_iter().collect()))
            .await
    }
}
