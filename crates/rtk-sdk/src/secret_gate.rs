//! Value-free identity and authority facts for the daemon's §7.11 custodian driver.
use crate::endpoint::Ctx;
use crate::sequencer::Partner;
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

/// Whether every core operation that `right` authorizes runs without a named approval. Passing on
/// a secret, or adding many uses to it, needs one only where its own policy says so, and a request
/// that changes who may do what needs one of its own. There it is asked for.
fn approvals_satisfied(right: &str) -> bool {
    let Ok(right) = rtk_policy::Right::new(right) else {
        return false;
    };
    static CORE: std::sync::LazyLock<rtk_policy::OperationRegistry> =
        std::sync::LazyLock::new(rtk_policy::OperationRegistry::core);
    CORE.descriptors().all(|operation| {
        !operation.required_rights.contains(&right)
            || !operation.approval_required
            || operation.op_name == crate::bridge_approval::RELAY_OP
            || operation.op_name == crate::bridge_approval::TOP_UP_OP
            || operation.op_name == crate::bridge_approval::CHANGE_OP
    })
}

/// The gate facts for `right` in `space`, read in the caller's transaction: the endpoint's
/// current authenticated rights, feed freshness, restore and andon gates.
pub(crate) fn gate_state(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    right: &str,
) -> Result<SecretGateState> {
    crate::recovery_evidence::require_ready(ctx)?;
    crate::custodian_kt::require_current(ctx)?;
    let marks = crate::facts::fresh_marks_in(ctx, space)?;
    let identity = ctx.identity()?;
    let principal = identity.certificate.statement.principal;
    let record = crate::space::load(ctx.tx, space)?;
    // A closed space starts nothing, a use of its secrets included (§8.4).
    let authority_allowed = !matches!(
        record.state,
        crate::SpaceState::Closed | crate::SpaceState::Contradicted
    ) && record.policy.holds_at(principal, right, ctx.now);
    let andon_clear = !crate::andon::on_own_work(ctx, space)?.engaged();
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

    /// A reveal goes only to an active, separately enrolled device of this principal, which its
    /// org declares out of its agents' reach (§12.9, §20.1): one that is not enrolled is
    /// `not-admitted`, and one on the agent's own machine `separation-required`. Its current key comes from the authenticated device-set chain already held by the SDK.
    pub async fn secret_confirming_device(&self, device: DeviceId) -> Result<VerifyingKey> {
        self.secret_confirming(device, None).await
    }

    /// The key of the device that confirmed `confirmed`, an activation: one that
    /// [`Self::secret_confirming_device`] accepts, or this one where a security key that is a
    /// controller of its person was touched and no agent reaches them (§25 B3).
    pub async fn secret_activating_device(
        &self,
        confirmed: rtk_proto::CeremonyConfirmation,
    ) -> Result<VerifyingKey> {
        self.secret_confirming(confirmed.device, Some(confirmed))
            .await
    }

    async fn secret_confirming(
        &self,
        device: DeviceId,
        activation: Option<rtk_proto::CeremonyConfirmation>,
    ) -> Result<VerifyingKey> {
        self.run(move |ctx| {
            if device == ctx.inner.device
                && !activation.as_ref().is_some_and(|confirmed| {
                    matches!(
                        confirmed.channel,
                        rtk_proto::CeremonyChannel::HardwareAuthenticator(_)
                    )
                })
            {
                return Err(Outcome::SeparationRequired.into());
            }
            let facts = crate::facts::load(ctx.tx, ctx.principal()?)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            let devices = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
            let key = devices
                .device(device)
                .filter(|device| device.is_active())
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?
                .current_key();
            let principal = ctx.principal()?;
            match &activation {
                None => crate::ceremony::separated_device(ctx, principal, device)?,
                Some(confirmed) => {
                    crate::ceremony::separated_by(ctx, principal, confirmed, ctx.now)?;
                }
            }
            Ok(key)
        })
        .await
    }
    /// Each additional passkey signing a grant needs its own live role (§4.11).
    /// The confirming device and session are checked by secret_activating_device.
    pub async fn secret_grant_key(&self, key: rtk_proto::KeyMaterial) -> Result<()> {
        self.run(move |ctx| {
            let principal = ctx.principal()?;
            let mut bindings = crate::identity_bindings::live(ctx, principal)?;
            bindings.retain(|binding| binding.revocation().is_none());
            if !rtk_identity::external_binding_is_live(
                principal,
                &key,
                &bindings,
                ctx.now,
                ctx.now.into(),
                crate::facts::marks(ctx.tx)?
                    .kt_at
                    .unwrap_or(Timestamp::from_millis(0)),
                ctx.bounds()?.kt_max_staleness(),
            )? {
                return Err(Outcome::PolicyDenied.into());
            }
            Ok(())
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
    /// declares that device out of its agents' reach, or by a security key that the entry says
    /// separates a decision there. Returns that device's key and the controller set in force for
    /// the creator; the caller compares what was confirmed.
    pub async fn check_creator_ceremony(
        &self,
        creator: PrincipalId,
        confirmation: &rtk_proto::Signed<rtk_proto::CeremonyConfirmation>,
        source: Option<&crate::KtSource>,
    ) -> Result<(VerifyingKey, rtk_kt::KtEntry)> {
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
            || confirmed.class != rtk_proto::CeremonyClass::SecretActivation
        {
            return Err(Outcome::CeremonyRequired.into());
        }
        match &confirmed.channel {
            rtk_proto::CeremonyChannel::SeparateDevice => {
                self.run(move |ctx| crate::ceremony::separated_device(ctx, creator, device))
                    .await?;
            }
            // The creator's journal need not have reached this endpoint; their entry has.
            rtk_proto::CeremonyChannel::HardwareAuthenticator(_) => {
                let key = entry
                    .touch_key(confirmed, self.now())
                    .ok_or(SdkError::Outcome(Outcome::SeparationRequired))?;
                rtk_identity::verify_listed_presence(key, confirmed)?;
            }
            rtk_proto::CeremonyChannel::SharedShell => {
                return Err(Outcome::CeremonyRequired.into());
            }
        }
        Ok((key, entry))
    }
    /// The pinned key the space sequencer signs delivery annotations with: what a custodian
    /// verifies a sequenced budget's spend-register prefix under (§6.13, §7.11).
    pub fn secret_sequencer_key(&self) -> VerifyingKey {
        self.inner.trust.broker
    }
    /// [`Self::secret_sequencer_key`] for the space the secret is in, which a partner's broker may
    /// sequence (§18.1).
    pub async fn sequencer_key(&self, space: SpaceId) -> Result<VerifyingKey> {
        self.run(move |ctx| crate::sequencer::key(ctx, space)).await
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
            let (source, through) = crate::succession::read_prefix(ctx, space)?;
            if source != space || through.is_some_and(|end| terminal > end) {
                return Err(unreachable());
            }
            let mut items = Vec::new();
            let mut bytes = 0usize;
            // Of what a replaced key signed, the custodian wants to see that it had vouched for it.
            // While the server's answer is on its way, the page ends before the first such position.
            let mut asked = 0u64;
            for seq in after.0.saturating_add(1)..=terminal.0 {
                if items.len() == SPEND_PREFIX_ITEMS || asked == SPEND_PREFIX_ITEMS as u64 {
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
                    let paths = crate::server_keys::paths(ctx, &notice.annotation)?;
                    let Some(vouched) = paths.filter(|_| asked == 0) else {
                        asked += 1;
                        continue;
                    };
                    let encoded = rtk_codec::to_vec(&notice.notice)?;
                    let size = encoded
                        .len()
                        .saturating_add(512)
                        .saturating_add(rtk_codec::to_vec(&vouched)?.len());
                    if !items.is_empty() && bytes.saturating_add(size) > SPEND_PREFIX_BYTES {
                        break;
                    }
                    bytes = bytes.saturating_add(size);
                    items.push(SpendPrefixItem {
                        annotation: notice.annotation,
                        body: SpendPrefixBody::Notice(encoded),
                        vouched,
                    });
                    continue;
                };
                let paths = crate::server_keys::paths(ctx, &held.annotation)?;
                let Some(vouched) = paths.filter(|_| asked == 0) else {
                    asked += 1;
                    continue;
                };
                let mut size =
                    rtk_codec::to_vec(&(&held.header, &held.annotation, &vouched))?.len();
                let opening = if held.header.statement.kind == rtk_types::Kind::State {
                    let body = crate::receive::message_body(ctx.tx, space, Seq(seq))?
                        .ok_or_else(unreachable)?;
                    let padded = crate::receive::as_sent(&held.header.statement, &body)
                        .ok_or(SdkError::Outcome(Outcome::Malformed))?;
                    size = size.saturating_add(padded.len());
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
                    vouched,
                });
            }
            if asked > 0 {
                crate::server_keys::tell_asked(ctx, space);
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
    /// What a replaced key that signed the annotation had vouched for.
    pub vouched: Vec<rtk_broker::cut::CutProof>,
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

/// How long a custodian's question waits for grants that are being signed (§7.11 step 3).
const GRANTS_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// The native authority feed's durable cursors, one per journal scope, applied through. Each
/// broker that sequences spaces of this endpoint has its own ([`cursors_of`]).
const FEED_CURSORS: &str = "native-authority-feed-cursors";
/// Feed rounds one refresh may take: partial snapshots and refreshes racing this one each
/// cost a round, and running out claims no freshness.
pub(crate) const FEED_ROUNDS: usize = 64;

pub(crate) enum FeedRound {
    Complete,
    Partial,
    Raced,
}

/// The stored cursors a query for `spaces` continues from: the principal, org and deployment
/// scopes, and the queried spaces. Cursors of spaces left behind are kept for a rejoin.
fn queried(cursor: &FeedCursor, spaces: &[SpaceId], only: Option<SpaceId>) -> bool {
    match cursor.scope {
        rtk_proto::Scope::Space(space) => spaces.contains(&space),
        _ => only.is_none(),
    }
}

/// How far this device applied the journal of `space` itself, from the broker that sequences it.
/// `None` where it reads no feeds of that broker.
pub(crate) fn space_feed_head(
    ctx: &Ctx<'_>,
    space: SpaceId,
) -> Result<Option<rtk_proto::FeedHead>> {
    let at = crate::sequencer::partner(ctx.tx, space)?;
    let cursors = ctx
        .tx
        .get::<Vec<FeedCursor>>(FEED_CURSORS, &cursors_of(ctx.tx, at.as_ref())?)?;
    Ok(cursors.map(|cursors| {
        let scope = rtk_proto::Scope::Space(space);
        let read = cursors.iter().find(|cursor| cursor.scope == scope);
        read.map_or_else(crate::bundle::zero_head, |cursor| rtk_proto::FeedHead {
            position: cursor.position,
            hash: cursor.hash.0,
        })
    }))
}

/// Whether the feeds are read before the messages that waited for this device. A request is judged
/// against them as it comes in, and under feeds that are too old it is refused for good. A device
/// that never reads the feeds does not begin with it here.
pub(crate) fn read_before_messages(ctx: &mut Ctx<'_>) -> Result<bool> {
    Ok(ctx.tx.exists(FEED_CURSORS, b"")? && crate::facts::authority_due(ctx.tx, ctx.now)?)
}

/// Whether what waits in `space` waits for the feeds of the partner's broker that sequences it, as
/// [`read_before_messages`] says of the home broker's.
pub(crate) fn feeds_first(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    Ok(match crate::sequencer::partner(ctx.tx, space)? {
        Some(partner) => {
            ctx.tx.exists(FEED_CURSORS, b"")?
                && !crate::sequencer::is_unfed(ctx, &partner)
                && crate::facts::partner_due(ctx.tx, ctx.now, &partner)?
        }
        None => false,
    })
}

/// Where the cursors of the home broker's feeds are kept, or of a partner's.
fn cursors_of(tx: &crate::store::Tx<'_>, at: Option<&Partner>) -> Result<Vec<u8>> {
    at.map_or_else(
        || Ok(Vec::new()),
        |partner| crate::sequencer::kept_under(tx, partner),
    )
}

/// The spaces a broker is asked about: it answers for those it sequences (§18.1).
fn feed_spaces(ctx: &Ctx<'_>, at: Option<&Partner>, only: Option<SpaceId>) -> Result<Vec<SpaceId>> {
    if let Some(space) = only {
        if at.is_some()
            || crate::succession::session_key(ctx.tx, space)?.is_none()
            || !crate::rejoin::reads_feeds(ctx, &crate::space::load(ctx.tx, space)?)?
        {
            return Err(Outcome::Fenced.into());
        }
        return Ok(vec![space]);
    }
    let mut spaces = Vec::new();
    for record in crate::space::all(ctx.tx)? {
        if crate::succession::session_key(ctx.tx, record.space)?.is_none()
            && crate::sequencer::partner(ctx.tx, record.space)?.as_ref() == at
            // The server of the group that goes on keeps the record of the old one, not its feeds.
            && (at.is_none() || !crate::succession::retired(ctx.tx, record.space)?)
            && crate::rejoin::reads_feeds(ctx, &record)?
        {
            spaces.push(record.space);
        }
    }
    Ok(spaces)
}

fn feed_cursors(
    ctx: &Ctx<'_>,
    at: Option<&Partner>,
    only: Option<SpaceId>,
    spaces: &[SpaceId],
) -> Result<Vec<FeedCursor>> {
    let cursors = ctx
        .tx
        .get::<Vec<FeedCursor>>(FEED_CURSORS, &cursors_of(ctx.tx, at)?)?
        .unwrap_or_default()
        .into_iter()
        .filter(|cursor| queried(cursor, spaces, only))
        .collect();
    Ok(cursors)
}

/// What the next round of the feeds asks for: everything after what was applied of them.
fn feed_query(
    ctx: &mut Ctx<'_>,
    at: Option<&Partner>,
    only: Option<SpaceId>,
) -> Result<rtk_broker::endpoint_feeds::FeedQuery> {
    let spaces = feed_spaces(ctx, at, only)?;
    let cursors = feed_cursors(ctx, at, only, &spaces)?;
    Ok(rtk_broker::endpoint_feeds::FeedQuery {
        control_after: None,
        nonce: ctx.random(),
        device: ctx.inner.device,
        spaces,
        cursors,
    })
}

pub(crate) struct AskedFeeds {
    query: rtk_broker::endpoint_feeds::FeedQuery,
    readmissions: u64,
}

/// Ask for the next round of the feeds, and the query its answer is checked against.
pub(crate) async fn ask_feeds(
    endpoint: &Endpoint,
    at: Option<Partner>,
    only: Option<SpaceId>,
) -> Result<(AskedFeeds, rtk_proto::Frame)> {
    endpoint
        .run(move |ctx| {
            let query = feed_query(ctx, at.as_ref(), only)?;
            let cap = rtk_proto::caps::SIGNATURE_BINDING
                .parse()
                .map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
            let op = if only.is_some() {
                rtk_broker::endpoint_feeds::SPACE_FEEDS
            } else {
                "endpoint.feeds"
            };
            let frame = crate::client::domain_frame(ctx, cap, op.into(), query.clone())?;
            let readmissions = crate::rejoin::readmissions(ctx.tx, at.as_ref())?;
            Ok((
                AskedFeeds {
                    query,
                    readmissions,
                },
                frame,
            ))
        })
        .await
}

/// Apply the broker's answer to `query`. Says as well whether a burn it named still waits for the
/// burn feed's own replay.
pub(crate) async fn take_feeds(
    endpoint: &Endpoint,
    at: Option<Partner>,
    only: Option<SpaceId>,
    asked: AskedFeeds,
    answer: &rtk_proto::Frame,
) -> Result<(FeedRound, bool)> {
    let snapshot: rtk_proto::Signed<rtk_broker::endpoint_feeds::FeedSnapshot> =
        rtk_codec::from_slice(&answer.body)?;
    endpoint
        .run(move |ctx| {
            if crate::rejoin::readmissions(ctx.tx, at.as_ref())? != asked.readmissions {
                rtk_env::log::note!(
                    Debug,
                    rtk_env::log::Step::Admission,
                    "a leaf was readmitted after the feed request, asking again"
                );
                return Ok((FeedRound::Raced, false));
            }
            let query = asked.query;
            let round = apply_feed_snapshot(ctx, at.as_ref(), only, &query, &snapshot, None)?;
            let mut waiting = false;
            for space in &query.spaces {
                waiting |= crate::burn_sync::pending(ctx, *space)?;
            }
            Ok((round, waiting))
        })
        .await
}

/// The sequencer's exact response, accompanied (never rewritten) by the two
/// brokers' admission evidence for a foreign space.
pub struct CustodianPage {
    pub snapshot: Vec<u8>,
    /// What the page commits to and does not show (§7.11 step 3).
    pub openings: Option<Box<rtk_proto::custody::Openings>>,
    pub admission: Option<Box<rtk_proto::Signed<rtk_proto::admission::AdmissionReceipt>>>,
}

fn partner_error(error: SdkError) -> SdkError {
    use rtk_types::HasOutcome;
    match error.outcome() {
        Outcome::TargetUnavailable
        | Outcome::NotFound
        | Outcome::OutcomeUnknown { .. }
        | Outcome::TimedOut
        | Outcome::Overloaded
        | Outcome::Fenced => Outcome::PolicyInputStale.into(),
        _ => error,
    }
}

fn route(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<Partner>> {
    if let Some(reason) = crate::sequencer::held(ctx, space)? {
        return Err(partner_error(reason.into()));
    }
    crate::sequencer::partner(ctx.tx, space)
}

impl crate::BrokerClient {
    /// Refresh the endpoint's own authority before a decision in this space.
    /// No unrelated partner has to answer and this never refreshes the custodian.
    pub async fn refresh_secret_authority(&self, space: SpaceId) -> Result<()> {
        // The home connection also carries the partner's answers. A failed
        // first round leaves the partner list just as unconfirmed as a failed
        // second round. Check the route after the round, including on failure.
        let home = self.refresh_authority().await;
        let at = self.endpoint.run(move |ctx| route(ctx, space)).await?;
        if let Some(peer) = at {
            home.map_err(partner_error)?;
            read_feeds_of(&self.endpoint, self, Some(peer))
                .await
                .map_err(partner_error)?;
            self.synchronize_burns_in(vec![space])
                .await
                .map_err(partner_error)?;
        } else {
            home?;
        }
        Ok(())
    }

    /// Sign only the reader's own single-space question for this device.
    /// The home broker routes it by space. This response belongs exclusively
    /// to that reader and never advances the endpoint's cursors.
    pub async fn custodian_feed(
        &self,
        query: rtk_proto::endpoint_feeds::FeedQuery,
    ) -> Result<CustodianPage> {
        // A publisher that has yet to sign what just changed does so within moments, and what it
        // signed may still be on its way here. Ask the same question again until then.
        let until = tokio::time::Instant::now() + GRANTS_WAIT;
        let mut changes = self.endpoint.changes();
        loop {
            changes.borrow_and_update();
            // Where this device publishes the space's policy, its grants are signed before they
            // are asked for. Without them the custodian refuses, which answers a failure here.
            if let [space] = query.spaces.as_slice()
                && let Err(error) = self.endpoint.align_broker_rights(self, *space).await
            {
                rtk_env::log::note!(
                    Debug,
                    rtk_env::log::Step::Policy,
                    "grants not published anew",
                    space,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
            }
            let (page, known) = self.custodian_page(query.clone()).await?;
            // A reader that did not ask for the grants needs none.
            if known || query.control_after.is_none() || tokio::time::Instant::now() >= until {
                return Ok(page);
            }
            tokio::select! {
                _ = changes.changed() => {}
                () = tokio::time::sleep(std::time::Duration::from_millis(250)) => {}
            }
        }
    }

    /// One answer to the custodian's question, and whether this device could show all it names.
    pub(crate) async fn custodian_page(
        &self,
        query: rtk_proto::endpoint_feeds::FeedQuery,
    ) -> Result<(CustodianPage, bool)> {
        let (space, at, frame) = self
            .endpoint
            .run(move |ctx| {
                let [space] = query.spaces.as_slice() else {
                    return Err(Outcome::PolicyDenied.into());
                };
                let space = *space;
                if query.device != ctx.inner.device
                    || query
                        .cursors
                        .iter()
                        .any(|c| matches!(c.scope,rtk_proto::Scope::Space(s) if s!=space))
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                let at = route(ctx, space)?;
                let moved = crate::succession::session_key(ctx.tx, space)?.map(|_| space);
                if !feed_spaces(ctx, at.as_ref(), moved)?.contains(&space) {
                    return Err(Outcome::PolicyDenied.into());
                }
                let cap = rtk_proto::caps::SIGNATURE_BINDING
                    .parse()
                    .map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
                let frame = crate::client::domain_frame(ctx, cap, "endpoint.feeds".into(), query)?;
                Ok((space, at, frame))
            })
            .await?;
        let admission = if at.is_some() {
            Some(Box::new(
                self.endpoint
                    .custody_admission(self, space)
                    .await
                    .map_err(partner_error)?,
            ))
        } else {
            None
        };
        let reply = self.domain(frame).await.map_err(|error| {
            if at.is_some() {
                partner_error(error)
            } else {
                error
            }
        })?;
        let snapshot = reply.body.clone();
        let shown = self
            .endpoint
            .run(move |ctx| {
                let moved = crate::succession::session_key(ctx.tx, space)?.map(|_| space);
                if route(ctx, space)? != at
                    || !feed_spaces(ctx, at.as_ref(), moved)?.contains(&space)
                {
                    return Err(Outcome::NotAdmitted.into());
                }
                crate::custody_evidence::openings(ctx, space, &snapshot)
            })
            .await?;
        let known = shown.is_ok();
        if !known {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Policy,
                "what the custodian's page names cannot be shown to it",
                space
            );
        }
        let page = CustodianPage {
            snapshot: reply.body,
            openings: shown.ok().flatten(),
            admission,
        };
        Ok((page, known))
    }
}

/// Read the feeds of one broker to their end. Returns whether a burn they named still waits for the
/// burn feed's own replay.
pub(crate) async fn read_feeds_of(
    endpoint: &Endpoint,
    client: &crate::BrokerClient,
    at: Option<Partner>,
) -> Result<bool> {
    let only = client.successor_space;
    let stale = |error, reason| match error {
        SdkError::Outcome(outcome @ Outcome::PolicyInputStale) if only.is_some() => {
            SdkError::RecoveryStep { outcome, reason }
        }
        other => other,
    };
    for _ in 0..FEED_ROUNDS {
        let (query, frame) = ask_feeds(endpoint, at, only).await.map_err(|e| stale(e,
            "This device lacks current membership records. Let it finish the replacement session and repeat the refresh."))?;
        let answer = client.domain(frame).await.map_err(|e| stale(e,
            "The replacement could not read current authority. Ask its operator to check the original journal and the applied membership."))?;
        if at.is_some() {
            rtk_env::failpoints::rendezvous("partner.feeds_received").await;
        }
        if let (FeedRound::Complete, waiting) =
            take_feeds(endpoint, at, only, query, &answer).await.map_err(|e| stale(e,
                "The replacement’s signed answer is behind this device. Ask the operator to compare its journal and clock with the last saved answer."))?
        {
            return Ok(waiting);
        }
    }
    Err(stale(
        Outcome::PolicyInputStale.into(),
        "Authority catch-up is incomplete. Keep the replacement connected and repeat the refresh from the saved position.",
    ))
}

/// Apply the broker's current authority heads. Returns whether a burn they named still waits for the
/// burn feed's own replay.
pub(crate) async fn refresh_authority(
    endpoint: &Endpoint,
    client: &crate::BrokerClient,
) -> Result<bool> {
    let waiting = read_feeds_of(endpoint, client, None).await?;
    if client.successor_space.is_some() {
        // Device-wide resynchronization requires the home identity authority.
        return Ok(waiting);
    }
    // What was read a moment ago is not old: this device's clock is ahead. The news counts all the
    // same, but nothing that needs it current goes on by this clock.
    if endpoint.run(|ctx| crate::facts::read_too_old(ctx)).await? {
        return Err(SdkError::ClocksApart);
    }
    // The query above leaves out a space still waiting for its readmission: it has had none of
    // its feeds replayed, so the hold on E2/E3 work stays until the refresh after
    // its fresh leaf (§4.6 step 5).
    if endpoint.run(|ctx| crate::rejoin::resync_due(ctx)).await? {
        // Also where the caller just replayed them: a space may have come back since.
        client.synchronize_burns().await?;
        for space in endpoint.run(|ctx| crate::rejoin::resynced(ctx.tx)).await? {
            client.synchronize_evidence(space).await?;
        }
        endpoint.complete_resync().await?;
    }
    Ok(waiting)
}

/// A fresh group may need the original home while its source has no
/// writer. Ask only for non-space scopes. Never advance any space's
/// cursors, enable the outbox or mark device-wide resync complete.
pub(crate) async fn read_organizer_home(
    client: &crate::BrokerClient,
    dest: SpaceId,
    agreement: [u8; 32],
) -> Result<()> {
    use rtk_broker::endpoint_feeds::{FeedQuery, FeedSnapshot};
    if client.successor_space.is_some() {
        return Err(Outcome::Fenced.into());
    }
    for _ in 0..FEED_ROUNDS {
        let (query, frame) = client
            .endpoint
            .run(move |ctx| {
                let query = FeedQuery {
                    control_after: None,
                    device: ctx.inner.device,
                    nonce: agreement,
                    spaces: vec![],
                    cursors: feed_cursors(ctx, None, None, &[])?,
                };
                let cap = rtk_proto::caps::SIGNATURE_BINDING
                    .parse()
                    .map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
                let frame =
                    crate::client::domain_frame(ctx, cap, "endpoint.feeds".into(), query.clone())?;
                Ok((query, frame))
            })
            .await?;
        let answer = client.domain(frame).await?;
        let snapshot: rtk_proto::Signed<FeedSnapshot> = rtk_codec::from_slice(&answer.body)?;
        let round = client
            .endpoint
            .run(move |ctx| apply_feed_snapshot(ctx, None, None, &query, &snapshot, Some(dest)))
            .await?;
        if matches!(round, FeedRound::Complete) {
            return Ok(());
        }
    }
    Err(Outcome::PolicyInputStale.into())
}

const DIRECTORY: &str = "home-directory-device";
type DirectoryProof = rtk_proto::Signed<rtk_proto::endpoint_feeds::HomeCheck>;

/// The home's last word on this device, for a server appointed to a conversation. It judges for
/// itself what an old one still says.
pub(crate) fn last_directory(ctx: &Ctx<'_>) -> Result<Option<DirectoryProof>> {
    ctx.tx.get(DIRECTORY, ctx.inner.device.as_bytes())
}

pub(crate) fn directory(ctx: &Ctx<'_>) -> Result<Option<DirectoryProof>> {
    let Some(proof) = ctx
        .tx
        .get::<DirectoryProof>(DIRECTORY, ctx.inner.device.as_bytes())?
    else {
        return Ok(None);
    };
    let identity = ctx.identity()?;
    // One from before a change of the home's key proves nothing any more, until the next feed.
    let Ok(check) = proof.verify(&ctx.inner.trust.broker) else {
        return Ok(None);
    };
    Ok(check
        .listed(ctx.now)
        .is_some_and(|entry| {
            entry.org == identity.credential.statement.org
                && entry.certificate == identity.certificate.statement
        })
        .then_some(proof))
}

/// Apply one broker-signed feed snapshot and persist its cursors in the same transaction.
/// Revocations and burns journaled after the cursors are recorded; heads (and with them the
/// freshness gate) advance only when the snapshot read every scope through its head.
fn apply_feed_snapshot(
    ctx: &mut crate::endpoint::Ctx<'_>,
    at: Option<&Partner>,
    only: Option<SpaceId>,
    query: &rtk_broker::endpoint_feeds::FeedQuery,
    snapshot: &rtk_proto::Signed<rtk_broker::endpoint_feeds::FeedSnapshot>,
    organizer: Option<SpaceId>,
) -> Result<FeedRound> {
    let sequencer = match only {
        Some(space) => crate::succession::current(ctx.tx, space)?.ok_or(Outcome::Fenced)?,
        None => at.map_or(ctx.inner.trust.broker, |partner| partner.key),
    };
    let snapshot = rtk_proto::endpoint_feeds::verified(snapshot, query, &sequencer).inspect_err(
        |outcome| {
            if outcome == &Outcome::PolicyDenied {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Policy,
                    "authority feed forked; refused",
                    outcome
                );
            }
        },
    )?;
    if let Some((_, at)) = snapshot
        .feeds
        .as_ref()
        .and_then(|feeds| feeds.statement.revocation_head.as_ref())
    {
        ctx.inner.observe_clock(&sequencer, *at);
    }
    let mut stored = ctx
        .tx
        .get::<Vec<FeedCursor>>(FEED_CURSORS, &cursors_of(ctx.tx, at)?)?
        .unwrap_or_default();
    // A space came in since, or came back with a fresh leaf. The answer is dated after that and says
    // nothing of it (§4.6 step 5): ask again.
    if organizer.is_none() && feed_spaces(ctx, at, only)? != query.spaces {
        return Ok(FeedRound::Raced);
    }
    // Another refresh applied newer cursors since this query was built; ask again from them.
    if stored
        .iter()
        .filter(|cursor| queried(cursor, &query.spaces, only))
        .ne(query.cursors.iter())
    {
        return Ok(FeedRound::Raced);
    }
    if only.is_some()
        && snapshot
            .cursors
            .iter()
            .any(|cursor| !queried(cursor, &query.spaces, only))
    {
        return Err(Outcome::SignatureInvalid.into());
    }
    if let Some(feeds) = &snapshot.feeds {
        let feeds: rtk_proto::Signed<crate::AuthorityFeeds> =
            rtk_codec::from_slice(&rtk_codec::to_vec(feeds)?)?;
        // Two commands read at the same time, and the later answer was applied first. This one is no
        // step back of the broker's, and what it says is older than what is held: ask again.
        let read_at = feeds.statement.revocation_head.map(|(_, at)| at);
        if only.is_none() && at.is_none() {
            let key = ctx.inner.device.as_bytes();
            if let Some(home) = &snapshot.home
                && home
                    .verify(&sequencer)?
                    .current(query.nonce, ctx.inner.device, ctx.now)
                && home.statement.directory.is_some()
            {
                ctx.tx.put(DIRECTORY, key, home)?;
            } else {
                ctx.tx.delete(DIRECTORY, key)?;
            }
        }
        if let Some(dest) = organizer {
            let home = snapshot.home.as_ref().ok_or(Outcome::PolicyInputStale)?;
            crate::succession::record_home(
                ctx,
                dest,
                query.nonce,
                home,
                feeds.verify(&sequencer)?,
            )?;
        } else if let Some(space) = only {
            crate::facts::apply_appointed_feeds(ctx, space, feeds.verify(&sequencer)?)?;
        } else {
            if crate::facts::overtaken(ctx, &feeds.statement, at)? {
                return Ok(FeedRound::Raced);
            }
            let both = read_at.is_some() && feeds.statement.burn_head.is_some();
            crate::facts::apply_scoped_feeds(ctx, feeds, at)?;
            if both {
                crate::rejoin::feeds_read(ctx.tx, at, &query.spaces)?;
            }
        }
        if let Some(at) = read_at {
            for (space, head) in &snapshot.logs {
                crate::secret_standing::read_through(ctx, *space, at, *head)?;
            }
        }
    }
    for revoked in &snapshot.revoked_secrets {
        crate::secret_standing::revoked(
            ctx,
            revoked.space,
            revoked.handle,
            revoked.issuer,
            revoked.through,
        )?;
    }
    for burn in &snapshot.burns {
        // As for the broker's burn notice: further disclosures of the message are held at
        // once; erasure itself still needs the authenticated tombstone (§8.6).
        ctx.tx.put(
            "native-burn-pending",
            &crate::store::seq_key(burn.space, burn.seq),
            burn,
        )?;
    }
    stored.retain(|cursor| !queried(cursor, &query.spaces, only));
    stored.extend(snapshot.cursors.iter().copied());
    stored.sort_by_key(|cursor| cursor.scope);
    ctx.tx
        .put(FEED_CURSORS, &cursors_of(ctx.tx, at)?, &stored)?;
    if snapshot.feeds.is_some() {
        if organizer.is_none() {
            crate::receive::retry_waiting(ctx)?;
        }
        Ok(FeedRound::Complete)
    } else {
        Ok(FeedRound::Partial)
    }
}
