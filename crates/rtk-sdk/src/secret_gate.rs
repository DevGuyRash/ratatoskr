//! Value-free identity and authority facts for the daemon's §7.11 custodian driver.
use crate::endpoint::Ctx;
use crate::{Endpoint, Result, SdkError};
use rtk_broker::endpoint_feeds::FeedCursor;
use rtk_crypto::VerifyingKey;
use rtk_types::{DeviceId, Outcome, PrincipalId, Seq, SpaceId, Timestamp};
use zeroize::Zeroizing;

pub struct SecretGateState {
    pub caller_is_agent: bool,
    pub revoked: Vec<Vec<u8>>,
    pub revocation_as_of: Timestamp,
    /// The caller holds the right in the space's current policy.
    pub authority_allowed: bool,
    /// No andon pauses dispatch or stops execution for the caller in the space (§14.5).
    pub andon_clear: bool,
    /// No core operation the right authorizes needs a named approval (§6.9). The gate holds no
    /// approvals, so an operation whose registry entry needs one is never satisfied here.
    pub approvals_satisfied: bool,
}
impl SecretGateState {
    /// Refuse unless every gate fact holds, where a surface decides before asking the custodian.
    pub fn require(&self) -> Result<()> {
        if self.authority_allowed && self.andon_clear && self.approvals_satisfied {
            Ok(())
        } else {
            Err(Outcome::PolicyDenied.into())
        }
    }
}

/// Whether every core operation that `right` authorizes runs without a named approval.
fn approvals_satisfied(right: &str) -> bool {
    let Ok(right) = rtk_policy::Right::new(right) else {
        return false;
    };
    static CORE: std::sync::LazyLock<rtk_policy::OperationRegistry> =
        std::sync::LazyLock::new(rtk_policy::OperationRegistry::core);
    CORE.descriptors().all(|operation| {
        !operation.required_rights.contains(&right) || !operation.approval_required
    })
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct RevocationIntent {
    request: rtk_broker::wire::RevokeSubmit,
    position: Option<u64>,
}

impl crate::BrokerClient {
    /// Have the authority journal of `space`, where this principal created the secret `handle`,
    /// carry its end (§7.11 "Revoke", §3.9). Every device that holds it reads that in its feed and
    /// counts it from the creator alone. No right is needed: whoever created a secret takes it
    /// back, also after losing `secret:create`. Until the broker acknowledged it, each call asks
    /// anew, since the broker refuses a request that is no longer fresh; asking twice is harmless.
    pub async fn revoke_secret(
        &self,
        space: SpaceId,
        handle: rtk_types::SecretHandleId,
    ) -> Result<u64> {
        const INTENT: &str = "native-secret-revoke-intent";
        let key = [space.as_bytes().as_slice(), handle.as_bytes().as_slice()].concat();
        let stored = key.clone();
        let mut intent = self
            .endpoint
            .run(move |ctx| {
                if let Some(intent) = ctx
                    .tx
                    .get::<RevocationIntent>(INTENT, &stored)?
                    .filter(|intent| intent.position.is_some())
                {
                    return Ok(intent);
                }
                let intent = RevocationIntent {
                    request: rtk_broker::wire::RevokeSubmit {
                        id: rtk_proto::RevocationId::from_bytes(ctx.random()),
                        target: rtk_proto::RevocationTarget::Secret { space, handle },
                        compromised_since: None,
                        requested_at: ctx.now,
                    },
                    position: None,
                };
                ctx.tx.put(INTENT, &stored, &intent)?;
                Ok(intent)
            })
            .await?;
        if let Some(position) = intent.position {
            return Ok(position);
        }
        let ack: rtk_broker::wire::AuthorityAck = self
            .request(&intent.request, std::time::Duration::from_secs(30))
            .await?;
        if ack.position == 0 {
            return Err(Outcome::Malformed.into());
        }
        intent.position = Some(ack.position);
        self.endpoint
            .run(move |ctx| {
                ctx.tx.put(INTENT, &key, &intent)?;
                let me = ctx.principal()?;
                ctx.tx
                    .put(REVOKED, &revocation_key(space, handle, me), &true)
            })
            .await?;
        Ok(ack.position)
    }
}

/// Revocations of secrets the feeds of this device's spaces carried, by who asked for each.
const REVOKED: &str = "secret-revoked-by";
fn revocation_key(
    space: SpaceId,
    handle: rtk_types::SecretHandleId,
    issuer: PrincipalId,
) -> Vec<u8> {
    [
        space.as_bytes().as_slice(),
        handle.as_bytes(),
        issuer.as_bytes(),
    ]
    .concat()
}

/// Whether a secret may be used here now, as far as its creator and its space say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretStanding {
    Stands,
    /// The space's feed is not being read now (contradicted, or waiting to be readmitted), so a
    /// revocation could have been missed: the secret waits.
    Unknown,
    /// It is over: its creator revoked it or is no longer there to, or this device is not.
    Ended,
}

/// The standing of the secret `handle` that `creator` made in `space` (§7.11, §3.9). A
/// revocation is only the creator's to give: the broker journals whoever asked, and any other
/// member's request ends nothing.
fn standing(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    handle: rtk_types::SecretHandleId,
    creator: PrincipalId,
) -> Result<SecretStanding> {
    let Some(record) = crate::space::find(ctx.tx, space)?.filter(|record| {
        !matches!(
            record.state,
            crate::space::SpaceState::Removed | crate::space::SpaceState::Leaving
        )
    }) else {
        return Ok(SecretStanding::Ended);
    };
    let revoked = ctx
        .tx
        .get::<bool>(REVOKED, &revocation_key(space, handle, creator))?
        .unwrap_or(false);
    if revoked {
        return Ok(SecretStanding::Ended);
    }
    if !crate::rejoin::reads_feeds(ctx, &record)? {
        return Ok(SecretStanding::Unknown);
    }
    // Nobody outside the space can have a revocation journaled in it: once its creator is gone,
    // nothing could end the secret any more.
    let roster = crate::space::roster(ctx, space)?;
    Ok(if roster.is_empty() {
        // The group could not be read; that says nothing of the creator.
        SecretStanding::Unknown
    } else if roster.iter().any(|member| member.principal == creator) {
        SecretStanding::Stands
    } else {
        SecretStanding::Ended
    })
}

/// Refuse unless the secret stands: `secret-use-denied` once it is over, `policy-input-stale`
/// while that cannot be told.
fn require_standing(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    handle: rtk_types::SecretHandleId,
    creator: PrincipalId,
) -> Result<()> {
    match standing(ctx, space, handle, creator)? {
        SecretStanding::Stands => Ok(()),
        SecretStanding::Unknown => Err(Outcome::PolicyInputStale.into()),
        SecretStanding::Ended => Err(Outcome::SecretUseDenied { reason: None }.into()),
    }
}

/// The gate facts for `right` in `space`, read in the caller's transaction: the endpoint's
/// current authenticated rights, feed freshness, restore and andon gates.
pub(crate) fn gate_state(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    right: &str,
) -> Result<SecretGateState> {
    crate::recovery_evidence::require_ready(ctx)?;
    let marks = crate::facts::fresh_authority_marks(ctx.tx, ctx.now)?;
    let identity = ctx.identity()?;
    let principal = identity.certificate.statement.principal;
    let record = crate::space::load(ctx.tx, space)?;
    // A closed space starts nothing, a use of its secrets included (§8.4).
    let authority_allowed = record.state != crate::SpaceState::Closed
        && record.policy.holds_at(principal, right, ctx.now);
    let andon_clear = !crate::andon::in_force(ctx.tx, space, principal)?.engaged();
    let authority_allowed = authority_allowed
        && crate::receive::verdict(crate::identity_journal::require_right(ctx, right))?.is_ok();
    let (_, revocation_as_of) = marks
        .revocation
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
    Ok(SecretGateState {
        caller_is_agent: identity.credential.statement.kind == rtk_proto::PrincipalKind::Agent,
        revoked: marks.revoked.into_iter().collect(),
        revocation_as_of,
        authority_allowed,
        andon_clear,
        approvals_satisfied: approvals_satisfied(right),
    })
}

impl Endpoint {
    /// Authenticated public identity facts for this principal, including the recovery binding
    /// and device-set chain that a second enrolled confirming device must preserve.
    pub async fn secret_identity_facts(&self) -> Result<crate::PrincipalFacts> {
        self.run(|ctx| {
            crate::facts::load(ctx.tx, ctx.principal()?)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))
        })
        .await
    }
    /// Reuse the endpoint's current authenticated rights, feed freshness, restore and andon
    /// gates; a surface may never substitute a fresh timestamp or an asserted allow boolean.
    /// The rights, andon and approval facts are returned as found: the custodian decides on
    /// them, and a surface that decides first calls [`SecretGateState::require`].
    pub async fn secret_gate_state(
        &self,
        space: SpaceId,
        right: String,
    ) -> Result<SecretGateState> {
        self.run(move |ctx| gate_state(ctx, space, &right)).await
    }

    /// Read the handle and gate facts in one transaction for a single mounted use.
    /// The custodian still verifies the request and enforces the creator's policy.
    pub async fn secret_use_state(
        &self,
        space: SpaceId,
        handle: rtk_types::SecretHandleId,
        creator: PrincipalId,
    ) -> Result<SecretGateState> {
        self.run(move |ctx| {
            require_standing(ctx, space, handle, creator)?;
            let state = gate_state(ctx, space, "secret:use")?;
            state.require()?;
            Ok(state)
        })
        .await
    }

    /// Activation accepts only an active, separately enrolled device of this principal, which its
    /// org declares out of its agents' reach (§12.9, §20.1): one on the agent's own machine is
    /// `separation-required`. Its current key comes from the authenticated device-set chain already held by the SDK.
    pub async fn secret_confirming_device(&self, device: DeviceId) -> Result<VerifyingKey> {
        self.run(move |ctx| {
            if device == ctx.inner.device {
                return Err(Outcome::SeparationRequired.into());
            }
            crate::ceremony::separated_device(ctx, ctx.principal()?, device)?;
            let facts = crate::facts::load(ctx.tx, ctx.principal()?)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            let devices = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
            let device = devices
                .device(device)
                .filter(|device| device.is_active())
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            Ok(device.current_key())
        })
        .await
    }
    /// The identifiers revoked among those a received secret descends from: a creator or relayer
    /// whose identity ended, and a creating device that is no longer its principal's (§4.7). What
    /// this endpoint's identity journals say decides; of a principal it holds nothing about, KT
    /// does, and without a fresh proof this fails closed.
    pub async fn revoked_among(
        &self,
        sources: Vec<(PrincipalId, Option<DeviceId>)>,
        source: Option<&crate::KtSource>,
    ) -> Result<Vec<Vec<u8>>> {
        let mut revoked = Vec::new();
        for (principal, device) in sources {
            // Whether the principal and the device still stand, where this endpoint knows.
            let known = self
                .run(move |ctx| {
                    let Some(facts) = crate::facts::load(ctx.tx, principal)? else {
                        return Ok(None);
                    };
                    let ended = crate::identity_journal::ended(
                        ctx.tx,
                        &ctx.inner.trust,
                        ctx.now,
                        principal,
                    )?;
                    let Some(device) = device else {
                        return Ok(Some((!ended, true)));
                    };
                    if !ended && facts.entry(device).is_none() {
                        return Ok(None);
                    }
                    let active = crate::receive::verdict(crate::facts::device_key(
                        ctx.tx,
                        ctx.now,
                        &ctx.inner.trust,
                        principal,
                        device,
                    ))?
                    .is_ok();
                    Ok(Some((!ended, active)))
                })
                .await?;
            let (stands, active) = match known {
                Some(known) => known,
                None => {
                    let entry = self.proven_kt_entry(principal, source).await?;
                    let listed =
                        |device| entry.devices.iter().any(|listed| listed.device == device);
                    (!entry.devices.is_empty(), device.is_none_or(listed))
                }
            };
            if !stands {
                revoked.push(principal.as_bytes().to_vec());
            }
            if let Some(device) = device.filter(|_| !active) {
                revoked.push(device.as_bytes().to_vec());
            }
        }
        Ok(revoked)
    }
    /// Check a creator's confirmation that came with a secret (§7.11 CI-3′, §25 D4, §20.1): signed
    /// by a device its KT entry lists, on a separate-device channel, where the creator's org
    /// declares that device out of its agents' reach. Returns that device's key and the
    /// controller set in force for the creator; the caller compares what was confirmed.
    pub async fn check_creator_ceremony(
        &self,
        creator: PrincipalId,
        confirmation: &rtk_proto::Signed<rtk_proto::CeremonyConfirmation>,
        source: Option<&crate::KtSource>,
    ) -> Result<(VerifyingKey, rtk_proto::ControllerSet)> {
        let entry = self.proven_kt_entry(creator, source).await?;
        let device = confirmation.statement.device;
        let key = entry
            .devices
            .iter()
            .find(|listed| listed.device == device)
            .map(|listed| listed.device_key)
            .ok_or(SdkError::Outcome(Outcome::CeremonyRequired))?;
        let confirmed = confirmation.verify(&key)?;
        if confirmed.decision != rtk_proto::CeremonyDecision::Confirm
            || confirmed.channel != rtk_proto::CeremonyChannel::SeparateDevice
            || confirmed.class != rtk_proto::CeremonyClass::SecretActivation
        {
            return Err(Outcome::CeremonyRequired.into());
        }
        self.run(move |ctx| crate::ceremony::separated_device(ctx, creator, device))
            .await?;
        let controllers = entry
            .controller_set
            .ok_or(SdkError::Outcome(Outcome::CeremonyRequired))?;
        Ok((key, controllers))
    }
    /// How many secrets of `creator`'s went to somebody else in `space` and were not revoked, by the
    /// messages this device holds: what ends for everybody when its creator is no longer there.
    pub async fn shared_secrets(&self, space: SpaceId, creator: PrincipalId) -> Result<u32> {
        self.run(move |ctx| {
            let mut handles = std::collections::BTreeSet::new();
            let messages: Vec<(Vec<u8>, crate::receive::MessageRecord)> =
                ctx.tx.scan(crate::store::kind::MESSAGE, space.as_bytes())?;
            for (_, held) in messages {
                if held.sender != creator || !held.has_content() {
                    continue;
                }
                let body = crate::receive::held_body(ctx.tx, &held)?;
                let rtk_proto::Payload::Secret(secret) = body.payload else {
                    continue;
                };
                let handle = secret.handle.id();
                let mut to_others = false;
                for envelope in &secret.envelopes {
                    to_others |= crate::facts::principal_of(ctx.tx, envelope.device)?
                        .is_some_and(|recipient| recipient != creator);
                }
                // A share this principal only relayed is its creator's.
                if to_others
                    && secret.handle.expiry() > ctx.now
                    && crate::secret_consent::offered_by(ctx, space, handle)?
                        .is_none_or(|known| known == creator)
                {
                    handles.insert(handle);
                }
            }
            let mut shared = 0;
            for handle in handles {
                // Asked again while the departure is on its way, the answer is the same.
                let revoked = ctx
                    .tx
                    .get::<bool>(REVOKED, &revocation_key(space, handle, creator))?
                    .unwrap_or(false);
                shared += u32::from(!revoked);
            }
            Ok(shared)
        })
        .await
    }
    /// Whether the secret `handle` that `creator` made in `space` still stands, by the feeds this
    /// device applied.
    pub async fn secret_standing(
        &self,
        space: SpaceId,
        handle: rtk_types::SecretHandleId,
        creator: PrincipalId,
    ) -> Result<SecretStanding> {
        self.run(move |ctx| standing(ctx, space, handle, creator))
            .await
    }
    /// Refuse unless that secret stands (see [`SecretStanding`]).
    pub async fn require_secret_standing(
        &self,
        space: SpaceId,
        handle: rtk_types::SecretHandleId,
        creator: PrincipalId,
    ) -> Result<()> {
        self.run(move |ctx| require_standing(ctx, space, handle, creator))
            .await
    }
    /// The pinned key the space sequencer signs delivery annotations with: what a custodian
    /// verifies a sequenced budget's spend-register prefix under (§6.13, §7.11).
    pub fn secret_sequencer_key(&self) -> VerifyingKey {
        self.inner.trust.broker
    }
    /// One bounded page of the space's sequenced positions after `after`, through at most
    /// `terminal`, gap-free, for a custodian's private spend-register proof: each annotation with
    /// its message's signed header, including messages not addressed here, and every `state`
    /// message's padded opening, or with the broker notice it sequenced. A position this endpoint
    /// does not hold, or a `state` message it cannot open, is `secret-budget-unreachable`:
    /// nothing unavailable proves an empty register.
    pub async fn secret_spend_prefix(
        &self,
        space: SpaceId,
        after: Seq,
        terminal: Seq,
    ) -> Result<Vec<SpendPrefixItem>> {
        self.run(move |ctx| {
            let unreachable = || SdkError::Outcome(Outcome::SecretBudgetUnreachable);
            let mut items = Vec::new();
            let mut bytes = 0usize;
            for seq in after.0.saturating_add(1)..=terminal.0 {
                if items.len() == SPEND_PREFIX_ITEMS {
                    break;
                }
                let Some(held) = crate::receive::message(ctx.tx, space, Seq(seq))? else {
                    let notice = ctx
                        .tx
                        .get::<rtk_broker::wire::NoticeDeliver>(
                            "native-broker-notice",
                            &crate::store::seq_key(space, Seq(seq)),
                        )?
                        .ok_or_else(unreachable)?;
                    let encoded = rtk_codec::to_vec(&notice.notice)?;
                    let size = encoded.len().saturating_add(512);
                    if !items.is_empty() && bytes.saturating_add(size) > SPEND_PREFIX_BYTES {
                        break;
                    }
                    bytes = bytes.saturating_add(size);
                    items.push(SpendPrefixItem {
                        annotation: notice.annotation,
                        body: SpendPrefixBody::Notice(encoded),
                    });
                    continue;
                };
                let mut size = rtk_codec::to_vec(&(&held.header, &held.annotation))?.len();
                let opening = if held.header.statement.kind == rtk_types::Kind::State {
                    let body = crate::receive::message_body(ctx.tx, space, Seq(seq))?
                        .ok_or_else(unreachable)?;
                    // A sent message keeps its unpadded body; the signed bucket restores the
                    // zero padding its commitment and size were taken over.
                    let bucket = usize::try_from(held.header.statement.size_bucket.0)
                        .map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
                    if body.len() > bucket {
                        return Err(Outcome::Malformed.into());
                    }
                    let mut padded = Zeroizing::new(Vec::with_capacity(bucket));
                    padded.extend_from_slice(&body);
                    padded.resize(bucket, 0);
                    size = size.saturating_add(bucket);
                    Some(padded)
                } else {
                    None
                };
                if !items.is_empty() && bytes.saturating_add(size) > SPEND_PREFIX_BYTES {
                    break;
                }
                bytes = bytes.saturating_add(size);
                items.push(SpendPrefixItem {
                    annotation: held.annotation,
                    body: SpendPrefixBody::Message {
                        header: Box::new(held.header),
                        opening,
                    },
                });
            }
            Ok(items)
        })
        .await
    }
}

/// Messages one spend-prefix page carries: the custodian verifies at most this many at once.
const SPEND_PREFIX_ITEMS: usize = 256;
/// Encoded bytes one spend-prefix page aims to stay within, so its gate call fits one frame.
const SPEND_PREFIX_BYTES: usize = 640 * 1024;

/// One sequenced position of a space, as [`Endpoint::secret_spend_prefix`] returns it. Debug
/// shows presence only; an opening is zeroized when dropped.
pub struct SpendPrefixItem {
    pub annotation: rtk_proto::SignedAnnotation,
    pub body: SpendPrefixBody,
}
/// A member message, with a `state` message's padded opening, or a broker notice's canonical
/// encoding.
pub enum SpendPrefixBody {
    Message {
        header: Box<rtk_proto::SignedHeader>,
        opening: Option<Zeroizing<Vec<u8>>>,
    },
    Notice(Vec<u8>),
}
impl std::fmt::Debug for SpendPrefixItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("SpendPrefixItem");
        debug.field("seq", &self.annotation.statement.seq);
        match &self.body {
            SpendPrefixBody::Message { opening, .. } => debug.field("opened", &opening.is_some()),
            SpendPrefixBody::Notice(_) => debug.field("notice", &true),
        };
        debug.finish_non_exhaustive()
    }
}

/// The native authority feed's durable cursors, one per journal scope, applied through.
const FEED_CURSORS: &str = "native-authority-feed-cursors";
/// Feed rounds one refresh may take: partial snapshots and refreshes racing this one each
/// cost a round, and running out claims no freshness.
const FEED_ROUNDS: usize = 64;

enum FeedRound {
    Complete,
    Partial,
    Raced,
}

/// The stored cursors a query for `spaces` continues from: the principal, org and deployment
/// scopes, and the queried spaces. Cursors of spaces left behind are kept for a rejoin.
fn queried(cursor: &FeedCursor, spaces: &[SpaceId]) -> bool {
    match cursor.scope {
        rtk_proto::Scope::Space(space) => spaces.contains(&space),
        _ => true,
    }
}

/// Apply the broker's current authority heads. `burns_replayed` says whether the caller replayed
/// the burn feed just before, which a resynchronization needs. Returns whether a burn the heads
/// named still waits for that replay.
pub(crate) async fn refresh_authority(
    endpoint: &Endpoint,
    client: &crate::BrokerClient,
    burns_replayed: bool,
) -> Result<bool> {
    let mut complete = None;
    for _ in 0..FEED_ROUNDS {
        let query = endpoint
            .run(|ctx| {
                let mut spaces: Vec<SpaceId> = Vec::new();
                for record in crate::space::all(ctx.tx)? {
                    if crate::rejoin::reads_feeds(ctx, &record)? {
                        spaces.push(record.space);
                    }
                }
                let cursors = ctx
                    .tx
                    .get::<Vec<FeedCursor>>(FEED_CURSORS, b"")?
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|cursor| queried(cursor, &spaces))
                    .collect();
                Ok(rtk_broker::endpoint_feeds::FeedQuery {
                    nonce: ctx.random(),
                    device: ctx.inner.device,
                    spaces,
                    cursors,
                })
            })
            .await?;
        let frame = client
            .domain_request(
                rtk_proto::caps::SIGNATURE_BINDING
                    .parse()
                    .map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
                "endpoint.feeds".into(),
                query.clone(),
            )
            .await?;
        let snapshot: rtk_proto::Signed<rtk_broker::endpoint_feeds::FeedSnapshot> =
            rtk_codec::from_slice(&frame.body)?;
        let round = endpoint
            .run(move |ctx| {
                let round = apply_feed_snapshot(ctx, &query, &snapshot)?;
                let mut waiting = false;
                for space in &query.spaces {
                    waiting |= ctx.tx.exists("burn-sync-error", space.as_bytes())?
                        || ctx
                            .tx
                            .any_with_prefix("native-burn-pending", space.as_bytes())?;
                }
                Ok((round, waiting))
            })
            .await?;
        match round {
            (FeedRound::Complete, waiting) => {
                complete = Some(waiting);
                break;
            }
            (FeedRound::Partial | FeedRound::Raced, _) => {}
        }
    }
    let Some(waiting) = complete else {
        return Err(Outcome::PolicyInputStale.into());
    };
    // The query above leaves out a space still waiting for its readmission: it has had none of
    // its feeds replayed, so the hold on E2/E3 work stays until the refresh after
    // its fresh leaf (§4.6 step 5).
    if endpoint.run(|ctx| crate::rejoin::resync_due(ctx)).await? {
        if !burns_replayed {
            client.synchronize_burns().await?;
        }
        for space in endpoint.run(|ctx| crate::rejoin::resynced(ctx.tx)).await? {
            client.synchronize_evidence(space).await?;
        }
        endpoint.complete_resync().await?;
    }
    Ok(waiting)
}

/// Apply one broker-signed feed snapshot and persist its cursors in the same transaction.
/// Revocations and burns journaled after the cursors are recorded; heads (and with them the
/// freshness gate) advance only when the snapshot read every scope through its head.
fn apply_feed_snapshot(
    ctx: &mut crate::endpoint::Ctx<'_>,
    query: &rtk_broker::endpoint_feeds::FeedQuery,
    snapshot: &rtk_proto::Signed<rtk_broker::endpoint_feeds::FeedSnapshot>,
) -> Result<FeedRound> {
    let snapshot = snapshot.verify(&ctx.inner.trust.broker)?;
    if snapshot.device != query.device
        || snapshot.nonce != query.nonce
        || snapshot.spaces != query.spaces
        || snapshot.after != query.cursors
    {
        return Err(Outcome::SignatureInvalid.into());
    }
    let mut stored = ctx
        .tx
        .get::<Vec<FeedCursor>>(FEED_CURSORS, b"")?
        .unwrap_or_default();
    // Another refresh applied newer cursors since this query was built; ask again from them.
    if stored
        .iter()
        .filter(|cursor| queried(cursor, &query.spaces))
        .ne(query.cursors.iter())
    {
        return Ok(FeedRound::Raced);
    }
    let mut scopes = std::collections::BTreeSet::new();
    for cursor in &snapshot.cursors {
        if !queried(cursor, &query.spaces) || cursor.position == 0 || !scopes.insert(cursor.scope) {
            return Err(Outcome::SignatureInvalid.into());
        }
    }
    // Each scope's journal only grows, and what was applied of it stays (§19). This is judged for
    // each scope: the signed head covers whichever spaces were asked about, so it is lower after
    // this device left one, and another one at the same position after it joined one instead.
    for old in &query.cursors {
        let new = snapshot.cursors.iter().find(|new| new.scope == old.scope);
        if new.is_none_or(|new| new.position < old.position) {
            return Err(Outcome::PolicyInputStale.into());
        }
        if new.is_some_and(|new| new.position == old.position && new.hash != old.hash) {
            tracing::warn!(target: "rtk_sdk", scope = ?old.scope, "authority feed forked; refused");
            return Err(Outcome::PolicyDenied.into());
        }
    }
    if let Some(feeds) = &snapshot.feeds {
        let feeds: rtk_proto::Signed<crate::AuthorityFeeds> =
            rtk_codec::from_slice(&rtk_codec::to_vec(feeds)?)?;
        crate::facts::apply_scoped_feeds(ctx, feeds)?;
    }
    for revoked in &snapshot.revoked_secrets {
        if !query.spaces.contains(&revoked.space) {
            return Err(Outcome::SignatureInvalid.into());
        }
        ctx.tx.put(
            REVOKED,
            &revocation_key(revoked.space, revoked.handle, revoked.issuer),
            &true,
        )?;
    }
    for burn in &snapshot.burns {
        if !query.spaces.contains(&burn.space) {
            return Err(Outcome::SignatureInvalid.into());
        }
        // As for the broker's burn notice: further disclosures of the message are held at
        // once; erasure itself still needs the authenticated tombstone (§8.6).
        ctx.tx.put(
            "native-burn-pending",
            &crate::store::seq_key(burn.space, burn.seq),
            burn,
        )?;
    }
    stored.retain(|cursor| !scopes.contains(&cursor.scope));
    stored.extend(snapshot.cursors.iter().copied());
    stored.sort_by_key(|cursor| cursor.scope);
    ctx.tx.put(FEED_CURSORS, b"", &stored)?;
    if snapshot.feeds.is_some() {
        crate::receive::retry_waiting(ctx)?;
        Ok(FeedRound::Complete)
    } else {
        Ok(FeedRound::Partial)
    }
}
