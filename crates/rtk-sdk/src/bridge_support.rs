//! Read facts for notify senders and bridge endpoints (PRD §17.6, §12.9, §8.4, §7.11).
//!
//! These accessors answer only what the outbound gates need: who authored a held message,
//! whether it is view-limited or burned, the author's sealed `derivative_policy`, and the
//! author's published consent projection. Sealed content is returned only to a caller that
//! already holds the message (`bridge_message`). Bridges read only `message_facts` for secrets.
use crate::{Endpoint, Result, SdkError};
use rtk_env::log::{Step, note};
use rtk_policy::ProjectionStore;
use rtk_proto::{DerivativePolicy, Payload, SealedBody};
use rtk_types::{Kind, MessageRef, Outcome, PrincipalId, RequestId, SpaceId, ThreadId, Timestamp};
use std::collections::BTreeSet;

impl crate::BrokerClient {
    /// Check one retained post after leaving its space (§17.6). Possession of
    /// the exact reference permits the same one-bit query as for projections.
    pub async fn mirrored_source_burned(&self, message: MessageRef) -> Result<bool> {
        let (salt, key) = self
            .endpoint
            .run(move |ctx| {
                Ok((
                    ctx.random::<16>(),
                    crate::sequencer::key(ctx, message.space)?,
                ))
            })
            .await?;
        let query = rtk_broker::wire::CheckProjection {
            sources: vec![message],
            salt,
        };
        let answer: rtk_broker::wire::ProjectionStatus = self
            .request(&query, std::time::Duration::from_secs(5))
            .await?;
        let proof = rtk_proto::ProjectionProof::following(
            answer.end,
            answer.handovers,
            Default::default(),
            &key,
            message.space,
        )?;
        let end = proof.answer.statement;
        if end.selection != rtk_proto::ProjectionEnd::selection(salt, &query.sources)? {
            return Err(Outcome::TargetMismatch.into());
        }
        Ok(end.burned)
    }
}

/// Non-content facts of one held message. Available for view-limited messages without
/// consuming their view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageFacts {
    pub message: MessageRef,
    pub author: PrincipalId,
    pub thread: ThreadId,
    pub kind: Kind,
    /// `view-once` or `after-n-reads`: such content is never mirrored or relay-sealed, and a
    /// notice about it carries only `new-message` (PRD §17.6).
    pub view_limited: bool,
    /// The sender's burn class with any subsequent time limits (§8.3).
    pub burn: rtk_types::BurnClass,
    /// An MLS membership commit: it has no content to export or burn, and reports only that
    /// the roster changed.
    pub commit: bool,
    /// Distinct principals who joined at this commit (§17.6).
    pub joined: u64,
    pub at: Timestamp,
}

impl MessageFacts {
    fn of(held: &crate::receive::MessageRecord, policy: &crate::SpacePolicy) -> Self {
        let message = held.reference();
        let header = &held.header.statement;
        let burn = rtk_retention::policy::timed_class(&policy.tightenings, message.seq, header);
        Self {
            message,
            author: held.sender,
            thread: header.thread,
            kind: header.kind.clone(),
            view_limited: burn.is_per_principal(),
            burn: burn.triggers,
            joined: held.joined,
            commit: held.status == crate::receive::MessageStatus::Commit,
            at: held.annotation.statement.delivered_at,
        }
    }
}

/// A held message prepared for an outbound bridge gate. The payload has already passed the
/// retention gate. Only native readers can see a secret handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeMessage {
    pub facts: MessageFacts,
    pub payload: Payload,
    pub attachments: Vec<(u32, crate::AttachmentInfo)>,
    /// The author's sealed per-message restriction (PRD §12.9).
    pub derivative_policy: DerivativePolicy,
}

/// Messages read per key-range page when scanning a space's log for control records.
const CONTROL_PAGE: usize = 256;

/// A burn ahead of the log hides the words, but only a final refusal ends queued work.
/// Keep the distinction in the same transaction as the retention check. Even if the log
/// disproves the burn, automation stays paused in a contradicted space (§7.7, §8.6).
fn outbound_gate(ctx: &crate::endpoint::Ctx<'_>, message: MessageRef) -> Result<()> {
    match crate::dispatch::retention_gate(ctx, message)? {
        Err(Outcome::NotVisible) if crate::burn_sync::hidden(ctx, message.space, message.seq)? => {
            Err(Outcome::PolicyInputStale.into())
        }
        Err(outcome) => Err(outcome.into()),
        Ok(())
            if crate::space::load(ctx.tx, message.space)?.state
                == crate::SpaceState::Contradicted =>
        {
            Err(Outcome::PolicyInputStale.into())
        }
        Ok(()) => crate::derivation::source_gate(ctx, &crate::receive::held(ctx.tx, message)?),
    }
}

fn message_facts(ctx: &crate::endpoint::Ctx<'_>, message: MessageRef) -> Result<MessageFacts> {
    let held = crate::receive::message(ctx.tx, message.space, message.seq)?
        .filter(|held| held.reference() == message)
        .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
    let commit = held.status == crate::receive::MessageStatus::Commit;
    if !commit {
        outbound_gate(ctx, message)?;
    }
    let record = crate::space::load(ctx.tx, message.space)?;
    Ok(MessageFacts::of(&held, &record.policy))
}

fn notice_source(
    ctx: &mut crate::endpoint::Ctx<'_>,
    message: MessageRef,
    summary: bool,
) -> Result<()> {
    let facts = message_facts(ctx, message)?;
    if summary && facts.kind == Kind::Request && !facts.view_limited {
        let held = crate::receive::held(ctx.tx, message)?;
        let id = held.header.statement.request_id;
        let me = ctx.principal()?;
        let Some(request) = crate::activation::open_request(ctx, message.space, id, me)? else {
            return Err(Outcome::NotVisible.into());
        };
        if request.message() != message {
            return Err(Outcome::NotVisible.into());
        }
    }
    Ok(())
}

impl Endpoint {
    /// Authorize every contribution against one snapshot, including the current
    /// standing of each request reported as open in a periodic summary (§17.6).
    pub async fn check_notice_sources(
        &self,
        messages: &BTreeSet<MessageRef>,
        summary: bool,
    ) -> Result<()> {
        let messages = messages.clone();
        self.run_changed(move |ctx| {
            for message in messages {
                notice_source(ctx, message, summary)?;
            }
            Ok(())
        })
        .await
    }

    /// Q's stay starts at the Add. Sequence a copy of the original broker
    /// policy after that commit, before delivering the Welcome over home. No
    /// rights change and neither a missing notice nor an invitation substitutes
    /// for the authenticated copy on Q's own device.
    pub async fn publish_pair_policy(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
    ) -> Result<()> {
        let change = self
            .run(move |ctx| {
                if crate::pair_service::space(ctx.tx)? != Some(space) {
                    return Ok(None);
                }
                let record = crate::space::load(ctx.tx, space)?;
                let mut policy: rtk_broker::SpacePolicy = ctx
                    .tx
                    .get(crate::join::BROKER_POLICY, space.as_bytes())?
                    .ok_or(Outcome::PolicyInputStale)?;
                if record.policy.creator != ctx.principal()?
                    || policy.succession != record.policy.succession
                    || policy.lock != crate::space::admission_lock(&record.group)
                {
                    return Err(Outcome::PolicyInputStale.into());
                }
                if policy.generation != rtk_types::Generation(1) {
                    return Ok(None);
                }
                policy.generation = rtk_types::Generation(2);
                Ok(Some(rtk_broker::wire::PolicyChange { space, policy }))
            })
            .await?;
        if let Some(change) = change {
            let _: rtk_broker::wire::AuthorityAck = client
                .request(&change, std::time::Duration::from_secs(10))
                .await?;
        }
        Ok(())
    }

    /// Check the creator's first invitation against its own device, both policy copies
    /// and the current membership (§6.11, §18.4). The linked principal need not have
    /// joined. Their account link and enrollment are separate evidence at the bridge.
    pub async fn check_bridged_origin(
        &self,
        invitation: rtk_proto::Signed<crate::Invitation>,
    ) -> Result<()> {
        self.run(move |ctx| {
            let me = ctx.principal()?;
            let key = ctx.inner.keys().signing().verifying_key();
            let original = invitation.verify(&key)?;
            let space = original.space;
            let crate::SpaceKind::BridgedPair {
                bridge,
                linked_principal,
                counterpart,
                ..
            } = &original.policy.kind
            else {
                return Err(Outcome::PolicyDenied.into());
            };
            if ctx.delegate.is_some()
                || *bridge != me
                || original.inviter != me
                || original.inviter_device != ctx.inner.device
                || original.policy.creator != me
                || original.policy_statement.statement.creator_device != ctx.inner.device
                || original.invitee != *counterpart
                || original.policy.generation != rtk_types::Generation(1)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            original.policy_statement.verify(&key)?;
            crate::space::check_policy(
                ctx,
                space,
                &original.policy,
                &original.policy_statement.statement,
            )?;
            original
                .policy
                .kind
                .verify_membership(me, &original.group)?;
            let record = crate::space::load(ctx.tx, space)?;
            let published: rtk_broker::SpacePolicy = ctx
                .tx
                .get(crate::join::BROKER_POLICY, space.as_bytes())?
                .ok_or(Outcome::PolicyInputStale)?;
            if !record.is_operational()
                || record.joined_at != rtk_types::Seq(0)
                || record.pending_commit.is_some()
                || record.policy.creator != me
                || record.policy.kind != original.policy.kind
                || record.main_thread != original.main_thread
                || record.policy.succession != original.policy.succession
                || record.policy.succession
                    != crate::pair_service::initial(ctx, space, &record.policy.kind)?
                || published.lock != crate::space::admission_lock(&record.group)
                || published.succession != record.policy.succession
            {
                return Err(Outcome::PolicyInputStale.into());
            }
            record.policy.kind.verify_membership(me, &record.group)?;
            // The intact-tip procedure requires a unique device per principal.
            let mut principals = BTreeSet::new();
            let mut devices = BTreeSet::new();
            let mut keys = std::collections::HashSet::new();
            for cert in crate::space::shown_roster(ctx, space)? {
                if !principals.insert(cert.principal)
                    || !devices.insert(cert.device)
                    || !keys.insert(cert.device_key)
                    || (cert.principal == me
                        && (cert.device != ctx.inner.device || cert.device_key != key))
                    || (cert.principal != me
                        && cert.principal != *counterpart
                        && Some(cert.principal) != *linked_principal)
                {
                    return Err(Outcome::PolicyDenied.into());
                }
            }
            if !principals.contains(&me) || !principals.contains(counterpart) {
                return Err(Outcome::NotAdmitted.into());
            }
            Ok(())
        })
        .await
    }

    /// Filter a pending digest. Only a final refusal removes a contribution.
    pub async fn eligible_notice_sources(
        &self,
        messages: Vec<MessageRef>,
        summary: bool,
    ) -> Result<BTreeSet<MessageRef>> {
        rtk_env::failpoint!("bridge.message_facts")?;
        self.run_changed(move |ctx| {
            let mut eligible = BTreeSet::new();
            for message in messages {
                match notice_source(ctx, message, summary) {
                    Ok(()) => {
                        eligible.insert(message);
                    }
                    Err(SdkError::Outcome(
                        Outcome::TargetBurned | Outcome::BurnedBeforeDelivery | Outcome::NotVisible,
                    )) => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(eligible)
        })
        .await
    }

    /// Open requests for the registrant at one endpoint snapshot (§17.6). Never identify a
    /// view-limited request by kind. The sender repeats this check before releasing a retry.
    pub async fn open_notice_requests(&self, space: SpaceId) -> Result<BTreeSet<MessageRef>> {
        self.run_changed(move |ctx| {
            let me = ctx.principal()?;
            let mut ids = BTreeSet::new();
            for (room, id) in crate::handling::unfinished(ctx)? {
                if room != space {
                    continue;
                }
                let Some(request) = crate::activation::open_request(ctx, space, id, me)? else {
                    continue;
                };
                if request.header.statement.burn_class.is_per_principal() {
                    continue;
                }
                let message = request.message();
                match outbound_gate(ctx, message) {
                    Ok(()) => {
                        ids.insert(message);
                    }
                    Err(SdkError::Outcome(
                        Outcome::NotVisible | Outcome::TargetBurned | Outcome::BurnedBeforeDelivery,
                    )) => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(ids)
        })
        .await
    }

    /// Facts about a message this endpoint holds, after the retention gate: a burned or hidden
    /// message returns the gate's typed outcome and no notice or post may follow it.
    pub async fn message_facts(&self, message: MessageRef) -> Result<MessageFacts> {
        self.run_changed(move |ctx| message_facts(ctx, message))
            .await
    }

    /// Apply the source space's current restrictions at a webhook delivery (§12.1, §17.3).
    pub async fn webhook_consent(&self, message: MessageRef) -> Result<()> {
        self.run_changed(move |ctx| {
            outbound_gate(ctx, message)?;
            let held = crate::receive::message(ctx.tx, message.space, message.seq)?
                .filter(|held| held.reference() == message && held.has_content())
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            let plaintext = crate::receive::message_body(ctx.tx, message.space, message.seq)?
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            let body = SealedBody::from_plaintext(&plaintext)?;
            // Their controller's exception for this message counts here as on every other path
            // (§12.9).
            let author = crate::reshare::decides(&body, held.sender)?;
            let exception = crate::derivation::relaxed(ctx, message, author, None)?;
            let policy = exception.as_ref().unwrap_or(&body.derivative_policy);
            if policy.webhook != rtk_proto::DerivativeValue::Allow {
                return Err(Outcome::PolicyDenied.into());
            }
            crate::derivation::author_consent(
                ctx,
                message,
                held.sender,
                &body,
                rtk_policy::DerivativeKind::Webhook,
            )
            .map_err(|error| match error {
                SdkError::Outcome(Outcome::DeclinedByRecipientPolicy) => {
                    SdkError::Outcome(Outcome::PolicyDenied)
                }
                other => other,
            })
        })
        .await
    }

    /// Evaluate the rights actually exercised in the source thread, including its andon.
    pub async fn webhook_authority(
        &self,
        space: SpaceId,
        thread: ThreadId,
        scope: rtk_webhooks::registration::EffectScope,
    ) -> Result<()> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            for right in [
                Some(rtk_webhooks::registration::Kind::Egress.right()),
                scope.required_right(),
            ]
            .into_iter()
            .flatten()
            {
                let mut operation = rtk_policy::OperationRequest::new(right, Vec::new());
                operation.space = Some(space);
                operation.thread = Some(thread);
                let principal = ctx.principal()?;
                let decision = crate::authority::DecisionFacts::read(
                    ctx,
                    &record,
                    principal,
                    &operation,
                    rtk_policy::Boundary::EgressDelivery,
                    Some(ctx.inner.device),
                    None,
                )?
                .evaluate(&ctx.inner.registry, &record, principal, &operation);
                if !decision.allowed {
                    return Err(decision.outcome.unwrap_or(Outcome::PolicyDenied).into());
                }
            }
            Ok(())
        })
        .await
    }

    /// The content a bridge may export, after the retention gate. A view-limited message is
    /// never readable here: its view belongs to the recipient, not to a platform.
    pub async fn bridge_message(&self, message: MessageRef) -> Result<BridgeMessage> {
        self.run_changed(move |ctx| {
            outbound_gate(ctx, message)?;
            let held = crate::receive::message(ctx.tx, message.space, message.seq)?
                .filter(|held| held.reference() == message && held.has_content())
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            let record = crate::space::load(ctx.tx, message.space)?;
            let facts = MessageFacts::of(&held, &record.policy);
            if facts.view_limited {
                return Err(SdkError::Outcome(Outcome::NotVisible));
            }
            let plaintext = crate::receive::message_body(ctx.tx, message.space, message.seq)?
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            let body = SealedBody::from_plaintext(&plaintext)?;
            let payload = crate::receive::visible_payload(ctx, message.space, &body.payload)?;
            Ok(BridgeMessage {
                facts,
                payload,
                attachments: body
                    .attachments
                    .iter()
                    .enumerate()
                    .map(|(index, attachment)| {
                        (index as u32, crate::AttachmentInfo::of(attachment))
                    })
                    .collect(),
                derivative_policy: crate::derivation::relaxed(ctx, message, held.sender, None)?
                    .unwrap_or(body.derivative_policy),
            })
        })
        .await
    }

    /// Every message and membership commit of `space` after `after`, in sequence order, as
    /// non-content facts. Rows this endpoint refused, burned or holds only as history are
    /// omitted: nothing is notified or posted about them.
    pub async fn deliverable_after(
        &self,
        space: SpaceId,
        after: rtk_types::Seq,
        limit: usize,
    ) -> Result<Vec<MessageFacts>> {
        self.run(move |ctx| {
            // Read from just after `after`, a page at a time, so the cost of a pass follows
            // new activity, not the length of the space's history.
            let policy = crate::space::load(ctx.tx, space)?.policy;
            let mut from = crate::store::seq_key(space, after);
            let mut facts = Vec::new();
            while facts.len() < limit {
                let rows: Vec<(Vec<u8>, crate::receive::MessageRecord)> = ctx.tx.scan_after(
                    crate::store::kind::MESSAGE,
                    space.as_bytes(),
                    Some(&from),
                    limit.max(1),
                )?;
                let Some((last, _)) = rows.last() else {
                    break;
                };
                from = last.clone();
                facts.extend(
                    rows.into_iter()
                        .map(|(_, record)| record)
                        .filter(|record| {
                            matches!(
                                record.status,
                                crate::receive::MessageStatus::Validated
                                    | crate::receive::MessageStatus::Own
                                    | crate::receive::MessageStatus::Commit
                            )
                        })
                        .map(|record| MessageFacts::of(&record, &policy)),
                );
            }
            facts.truncate(limit);
            Ok(facts)
        })
        .await
    }

    /// The message that carries `request` in `space`, as this endpoint holds it. A bridge
    /// burns its own carrier request, which holds a copy of the message it mirrored, when that
    /// message burns (PRD §8, §17.6).
    pub async fn request_message(&self, space: SpaceId, request: RequestId) -> Result<MessageRef> {
        self.run(move |ctx| Ok(crate::request::require(ctx.tx, space, request)?.message()))
            .await
    }

    /// The consent projections the named authors published in `space`, as this endpoint may use
    /// them. Staleness is judged by the policy evaluator, never here. A permission its author may
    /// have taken back without this endpoint having read it counts as one that ran out (§3.6): it
    /// is good again once that was read. A refusal stands.
    pub async fn consent_projections(
        &self,
        space: SpaceId,
        authors: BTreeSet<PrincipalId>,
    ) -> Result<ProjectionStore> {
        self.run(move |ctx| consent_projections(ctx, space, authors))
            .await
    }

    /// The same decision for the caller list and the outbound mixer (§17.6).
    pub async fn phone_speakers(
        &self,
        space: SpaceId,
        registration: rtk_types::RegistrationId,
        speakers: BTreeSet<PrincipalId>,
    ) -> Result<BTreeSet<PrincipalId>> {
        self.run(move |ctx| phone_speakers(ctx, space, registration, speakers))
            .await
    }
}

fn consent_projections(
    ctx: &crate::endpoint::Ctx<'_>,
    space: SpaceId,
    authors: BTreeSet<PrincipalId>,
) -> Result<ProjectionStore> {
    let mut store = ProjectionStore::default();
    for author in authors {
        if let Some(mut projection) = crate::derivation::projection(ctx, space, author)? {
            let permits = projection.value == rtk_proto::DerivativeValue::Allow
                || projection.names_a_bridge();
            if permits && crate::missed::may_have_forbidden_copies(ctx.tx, space, author, true)? {
                projection.published_at = Timestamp::UNIX_EPOCH;
            }
            store.accept(projection)?;
        }
    }
    Ok(store)
}

pub(crate) fn phone_speakers(
    ctx: &crate::endpoint::Ctx<'_>,
    space: SpaceId,
    registration: rtk_types::RegistrationId,
    speakers: BTreeSet<PrincipalId>,
) -> Result<BTreeSet<PrincipalId>> {
    use rtk_policy::{DerivativeExportDecision, DerivativeKind, evaluate_derivative_export_kind};
    let projections = consent_projections(ctx, space, speakers.clone())?;
    let freshness = ctx.bounds()?.consent_freshness();
    // A voice has no policy of its own as a message does, so nothing here narrows it: its
    // speaker's projection decides.
    let policy = DerivativePolicy {
        cross_post: rtk_proto::DerivativeValue::Allow,
        bridge_platforms: ["voice".to_owned()].into(),
        ..Default::default()
    };
    Ok(speakers
        .into_iter()
        .filter(|speaker| {
            matches!(
                evaluate_derivative_export_kind(
                    ctx.now,
                    *speaker,
                    space,
                    &policy,
                    &projections,
                    DerivativeKind::Bridge {
                        platform: "voice".into(),
                        thread: None,
                    },
                    Some(registration),
                    freshness,
                ),
                Ok(DerivativeExportDecision::Allowed)
            )
        })
        .collect())
}

impl Endpoint {
    /// Authorize a carrier's owner (§10.6, §17.6). Publish only rights that the
    /// broker checks. Endpoint-only operation names stay inside MLS (§3.3).
    pub async fn authorize_outbound_ops(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
        operations: Vec<rtk_policy::Right>,
    ) -> Result<()> {
        let operations = crate::local_broker::broker_rights(&operations);
        // Concurrent registrations must see the preceding policy acknowledgement
        // before deciding whether to extend the same carrier owner role.
        let lock = crate::endpoint::shared_lock(&self.inner.outbound_policy_locks, space);
        let _guard = lock.lock().await;
        let change = self
            .run(move |ctx| {
                let record = crate::space::load(ctx.tx, space)?;
                if record.policy.creator != ctx.principal()? {
                    return Err(SdkError::Outcome(Outcome::PolicyDenied));
                }
                let mut policy = match ctx
                    .tx
                    .get::<rtk_broker::SpacePolicy>("native-broker-policy", space.as_bytes())?
                {
                    Some(policy) => policy,
                    None => crate::local_broker::initial_policy(ctx, &record)?,
                };
                let owner = policy
                    .roles
                    .get_mut("owner")
                    .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
                if operations.iter().all(|right| owner.contains(right)) {
                    return Ok(None);
                }
                owner.extend(operations);
                policy.generation = rtk_types::Generation(
                    policy
                        .generation
                        .0
                        .checked_add(1)
                        .ok_or(SdkError::Outcome(Outcome::Malformed))?,
                );
                Ok(Some(rtk_broker::wire::PolicyChange { space, policy }))
            })
            .await?;
        let Some(change) = change else {
            return Ok(());
        };
        let _: rtk_broker::wire::AuthorityAck = client
            .request(&change, std::time::Duration::from_secs(10))
            .await?;
        self.run_changed(move |ctx| {
            ctx.tx
                .put("native-broker-policy", space.as_bytes(), &change.policy)
        })
        .await
    }
}

/// A sealed control message of a space, as its recipient sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlRecord {
    pub message: MessageRef,
    pub sender: PrincipalId,
    pub device: rtk_types::DeviceId,
    pub body: Vec<u8>,
    /// When the broker sequenced it.
    pub delivered_at: Timestamp,
}

/// One bridge authorized to carry a space's content to a platform, as the author's consent
/// must name it (PRD §12.9): the attachment itself, or the platform with the bridge's
/// declared operator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeCandidate {
    pub registration: rtk_types::RegistrationId,
    pub platform: String,
    pub operator: String,
}
impl BridgeCandidate {
    /// A bridge whose attacher named no operator counts as the host's (PRD §17.6).
    pub fn new(registration: rtk_types::RegistrationId, platform: String, operator: &str) -> Self {
        Self {
            registration,
            platform,
            operator: if operator.is_empty() {
                "host-operated".into()
            } else {
                operator.into()
            },
        }
    }
}

impl Endpoint {
    /// The verifying key of the device `principal` confirmed a decision on and how long the
    /// principal's credential holds, from the authenticated device-set chain this endpoint already
    /// has (PRD §20.1: a ceremony confirmation is checked against the principal's enrolled
    /// devices, never against a key the confirming party supplies). A device within reach of the
    /// principal's agents is `separation-required`.
    pub async fn confirming_device(
        &self,
        principal: PrincipalId,
        confirmation: &rtk_proto::CeremonyConfirmation,
    ) -> Result<(rtk_crypto::VerifyingKey, Timestamp)> {
        let confirmed = confirmation.clone();
        let device = confirmed.device;
        self.run(move |ctx| {
            let facts = crate::facts::load(ctx.tx, principal)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            let devices = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
            let held = devices
                .device(device)
                .filter(|held| held.is_active())
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            crate::ceremony::separated_by(ctx, principal, &confirmed, confirmed.confirmed_at)?;
            Ok((held.current_key(), facts.credential.statement.expiry))
        })
        .await
    }

    /// Whether `principal` has an active device that [`Self::confirming_device`] accepts.
    pub async fn has_confirming_device(&self, principal: PrincipalId) -> Result<bool> {
        self.run(move |ctx| {
            let Some(facts) = crate::facts::load(ctx.tx, principal)? else {
                return Ok(false);
            };
            for device in facts
                .device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?
                .active_devices()
            {
                let separated = crate::ceremony::separated_device(ctx, principal, device);
                if crate::receive::verdict(separated)?.is_ok() {
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .await
    }

    /// Domain control messages named `name` in one space after `after`, in sequence order.
    /// Only messages this endpoint validated or sent are returned.
    pub async fn control_records(
        &self,
        space: SpaceId,
        name: String,
        after: rtk_types::Seq,
        limit: usize,
    ) -> Result<Vec<ControlRecord>> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
                return Ok(Vec::new());
            }
            // Read the log in bounded key-range pages from `after`: no earlier message is
            // loaded, and a long conversation costs pages, not a lifetime limit.
            let mut out = Vec::new();
            let mut cursor = crate::store::seq_key(space, after);
            'pages: loop {
                let page = ctx.tx.scan_after::<crate::receive::MessageRecord>(
                    crate::store::kind::MESSAGE,
                    space.as_bytes(),
                    Some(&cursor),
                    CONTROL_PAGE,
                )?;
                let Some((last, _)) = page.last() else {
                    break;
                };
                cursor = last.clone();
                for (_, held) in page {
                    if out.len() >= limit {
                        break 'pages;
                    }
                    if held.header.statement.kind != Kind::Control
                        || held.annotation.statement.seq <= after
                        || !matches!(
                            held.status,
                            crate::receive::MessageStatus::Validated
                                | crate::receive::MessageStatus::Own
                        )
                    {
                        continue;
                    }
                    let Some(body) =
                        crate::receive::message_body(ctx.tx, space, held.annotation.statement.seq)?
                    else {
                        continue;
                    };
                    if let Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: observed,
                        body,
                    }) = SealedBody::from_plaintext(&body)?.payload
                        && observed == name
                    {
                        out.push(ControlRecord {
                            message: held.reference(),
                            sender: held.sender,
                            device: held
                                .sender_certificate
                                .as_ref()
                                .map(|certificate| certificate.device)
                                .ok_or(SdkError::Outcome(Outcome::NotVisible))?,
                            body,
                            delivered_at: held.annotation.statement.delivered_at,
                        });
                    }
                }
            }
            Ok(out)
        })
        .await
    }

    /// Where `space` holds a control message this endpoint can no longer read, or never could: one
    /// that burned, that was refused, or whose content did not come. What it said is unknown, and may have mattered.
    pub async fn unreadable_controls(&self, space: SpaceId) -> Result<Vec<rtk_types::Seq>> {
        self.run(move |ctx| {
            let mut out = Vec::new();
            let mut cursor = crate::store::seq_key(space, rtk_types::Seq(0));
            loop {
                let page = ctx.tx.scan_after::<crate::receive::MessageRecord>(
                    crate::store::kind::MESSAGE,
                    space.as_bytes(),
                    Some(&cursor),
                    CONTROL_PAGE,
                )?;
                let Some((last, _)) = page.last() else {
                    return Ok(out);
                };
                cursor = last.clone();
                out.extend(
                    page.iter()
                        .filter(|(_, held)| {
                            held.header.statement.kind == Kind::Control
                                && matches!(
                                    held.status,
                                    crate::receive::MessageStatus::Burned
                                        | crate::receive::MessageStatus::Denied(_)
                                        | crate::receive::MessageStatus::Withheld
                                )
                        })
                        .map(|(_, held)| held.annotation.statement.seq),
                );
            }
        })
        .await
    }

    /// Bind a bridge's own ingest signer to one attachment, so the data-only handoff of
    /// verified platform events can be sealed into the space (PRD §17.6 I1–I3). A bridge is a
    /// plain member with `send`; it holds no administrative right here, and a route cannot be
    /// changed once bound.
    pub async fn register_bridge_route(&self, route: crate::IngestRoute) -> Result<()> {
        self.run(move |ctx| {
            crate::facts::require_fresh_in(ctx, route.space)?;
            crate::recovery_evidence::require_ready(ctx)?;
            let record = crate::space::load(ctx.tx, route.space)?;
            crate::space::require_sendable(&record)?;
            // A bridge mirrors a general space it was attached to, or the bridged pair space it
            // is itself a party of (PRD §6.11); no other locked space admits one.
            let me = ctx.principal()?;
            let bridged = match &record.policy.kind {
                crate::SpaceKind::Group => true,
                crate::SpaceKind::BridgedPair { bridge, .. } => *bridge == me,
                _ => false,
            };
            if !bridged
                || !record.policy.holds_at(me, "send", ctx.now)
                || route.source.is_empty()
                || route.source.len() > 256
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if route.host_operated {
                crate::space::host_export_gate(ctx, &record)?;
            }
            match ctx
                .tx
                .get::<crate::IngestRoute>("ingest-route", route.registration.as_bytes())?
            {
                Some(existing) if existing == route => Ok(()),
                Some(_) => Err(Outcome::CasConflict.into()),
                None => ctx
                    .tx
                    .put("ingest-route", route.registration.as_bytes(), &route),
            }
        })
        .await
    }

    /// The devices in `space` now. One that joined after something was said there cannot read it.
    pub async fn member_devices(&self, space: SpaceId) -> Result<BTreeSet<rtk_types::DeviceId>> {
        self.run(move |ctx| {
            Ok(crate::space::roster(ctx, space)?
                .into_iter()
                .map(|certificate| certificate.device)
                .collect())
        })
        .await
    }

    /// The members whose build does not say that it knows `platform` (PRD §23.4): each of them
    /// would refuse the attachment that the others accept, and the space would stop for them.
    pub async fn members_without_platform(
        &self,
        space: SpaceId,
        platform: &str,
    ) -> Result<BTreeSet<PrincipalId>> {
        let capability = crate::bridge_approval::platform_capability(platform)?;
        self.run(move |ctx| {
            let without = crate::endpoint::with_mls_read(ctx, |p, v| {
                Ok(rtk_mls::Group::from_space(space).devices_without(p, v, &capability)?)
            })?;
            Ok(without.into_iter().map(|device| device.principal).collect())
        })
        .await
    }

    /// Whether the space's policy allows webhooks (PRD §17.3 "Who can register").
    pub async fn webhooks_allowed(&self, space: SpaceId) -> Result<bool> {
        self.run(move |ctx| {
            Ok(crate::space::load(ctx.tx, space)?
                .policy
                .policy
                .webhooks_allowed)
        })
        .await
    }

    /// Whether a service placed at `placement` is the host's as far as `space` knows (PRD §3.4). A
    /// host-run service is refused where the space lets its host read nothing, and to a member the
    /// space does not let disclose to it (§3.5).
    pub async fn host_disclosure(
        &self,
        space: SpaceId,
        placement: rtk_labels::inventory::Placement,
    ) -> Result<bool> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let host = crate::label_state::host_parties(ctx, space, &record.policy)?;
            let hosted = placement.host_operated(&host);
            if hosted {
                crate::space::host_export_gate(ctx, &record)?;
            }
            Ok(hosted)
        })
        .await
    }

    /// Declare or withdraw this member's bridge destination in the plaintext inventory
    /// (PRD §7.5, §17.6). The bridge is the declared plaintext recipient: its own device signs.
    pub async fn publish_bridge_destination(
        &self,
        space: SpaceId,
        destination: rtk_labels::inventory::Destination,
        removed: bool,
    ) -> Result<crate::OutboxId> {
        if !matches!(
            destination.kind,
            rtk_labels::inventory::DestinationKind::Bridge { .. }
                | rtk_labels::inventory::DestinationKind::EgressWebhook
        ) {
            return Err(Outcome::Malformed.into());
        }
        self.publish_destination(space, destination, removed).await
    }
}

impl Endpoint {
    /// Whether this author's current rules would name a proposed attachment (§12.9).
    /// A new proposal has no ID yet, so only a platform and operator can match.
    pub async fn preview_bridge_consent(
        &self,
        space: SpaceId,
        candidate: BridgeCandidate,
        existing: bool,
    ) -> Result<bool> {
        self.inspect(move |ctx| {
            let permits = bridge_permission(ctx, space)?;
            Ok(permits(
                None,
                existing.then_some(candidate.registration),
                Some(&candidate),
            ))
        })
        .await
    }

    /// Bring this author's published projection in line with their own consent manifest: name
    /// the bridge attachments the manifest opts into, and drop the ones it no longer does
    /// (PRD §12.9). The manifest is the controller-signed decision; this only materializes it
    /// where other members' endpoints can read it.
    ///
    /// The general derivative decision is the author's own and is carried through unchanged: a
    /// bridge opt-in is a separate, scoped grant and never widens it, and withdrawing the opt-in
    /// leaves exactly the decision that was there. An author who published no general decision has
    /// made none, which is the default, `within-space`. A projection older than half the consent
    /// freshness bound is published again with the same content and the next generation, so a
    /// stable opt-in does not lapse into withholding while its rule is live (PRD §17.6: each
    /// post uses the author's fresh projection). Returns `None` when there is nothing to
    /// publish, so it is cheap to call on every pass.
    pub async fn sync_bridge_consent(
        &self,
        space: SpaceId,
        mut candidates: Vec<BridgeCandidate>,
    ) -> Result<Option<crate::OutboxId>> {
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let me = ctx.principal()?;
            // The bridge of a bridged pair is its member from the start, and is announced nowhere.
            candidates.extend(pair_of(ctx, space)?.map(|pair| pair.candidate()));
            let old = crate::derivation::latest_to_follow(ctx, space, me)?;
            if !crate::consent::usable(ctx)? {
                return crate::derivation::publish_withdrawal(ctx, &record);
            }
            let mut projection = rtk_policy::ConsentProjection {
                principal: me,
                space,
                cg: crate::derivation::next_generation(ctx, space, me, old.as_ref())?,
                value: (old.as_ref())
                    .map_or(rtk_proto::DerivativeValue::WithinSpace, |old| old.value),
                bridge_attachments: BTreeSet::new(),
                published_at: ctx.now,
                bridge_threads: Default::default(),
            };
            {
                let permits = bridge_permission(ctx, space)?;
                projection.name_bridges(ruled_threads(ctx, space)?, |thread| {
                    let named = candidates
                        .iter()
                        .filter(|c| permits(thread, Some(c.registration), Some(c)));
                    named.map(|c| c.registration).collect()
                });
            }
            let same = old.as_ref().map_or(!projection.names_a_bridge(), |old| {
                old.names_no_bridge_beyond(&projection) && projection.names_no_bridge_beyond(old)
            });
            let waits = crate::derivation::renewable_projection(ctx, space, me)?.is_none();
            let half = ctx.bounds()?.consent_freshness().as_millis() / 2;
            let aged = old.as_ref().is_some_and(|old| {
                !waits
                    && ctx
                        .now
                        .as_millis()
                        .saturating_sub(old.published_at.as_millis())
                        >= half
            });
            if same && (!projection.names_a_bridge() || !aged) {
                return Ok(None);
            }
            crate::derivation::queue_bridges(ctx, record.main_thread, &projection, old.as_ref())
                .map(Some)
        })
        .await
    }

    /// What a message of this principal in `space`, in `thread` or else its main thread, says about
    /// derivatives when they say nothing (PRD §8.8: the consent manifest sets the default): what they
    /// decided for the space, and the platforms of the attached bridges their manifest opts in to now. Their projection is brought
    /// up to date first, so that the bridge reads of a new opt-in before it reads the message.
    pub async fn default_derivative_policy(
        &self,
        space: SpaceId,
        thread: Option<ThreadId>,
    ) -> Result<rtk_proto::DerivativePolicy> {
        let (candidates, preview) = self
            .run(move |ctx| Ok((bridge_candidates(ctx, space)?, ctx.preview.is_some())))
            .await?;
        let mut policy = self
            .run(move |ctx| crate::derivation::standing_policy(ctx, space))
            .await?;
        if candidates.is_empty() {
            return Ok(policy);
        }
        // A message is sent whether or not the projection can be; without it the bridge withholds.
        if !preview && let Err(error) = self.sync_bridge_consent(space, candidates.clone()).await {
            note!(
                Warn,
                Step::Bridge,
                "bridge consent not published before a message; the bridge withholds it",
                space,
                bridges = candidates.len(),
                outcome = rtk_types::HasOutcome::outcome(&error)
            );
        }
        policy.bridge_platforms = self
            .run(move |ctx| {
                let thread = match thread {
                    Some(thread) => thread,
                    None => crate::space::load(ctx.tx, space)?.main_thread,
                };
                let permits = bridge_permission(ctx, space)?;
                Ok(candidates
                    .into_iter()
                    .filter(|c| permits(Some(thread), Some(c.registration), Some(c)))
                    .collect::<Vec<_>>())
            })
            .await?
            .into_iter()
            .map(|candidate| candidate.platform)
            .collect();
        // A message that forbids cross-posts outright crosses no bridge, and their opt-in to this
        // one is a decision of its own (§12.9).
        if !policy.bridge_platforms.is_empty()
            && policy.cross_post == rtk_proto::DerivativeValue::Deny
        {
            policy.cross_post = rtk_proto::DerivativeValue::WithinSpace;
        }
        Ok(policy)
    }
}

/// A later link identifies whom to invite. It cannot change the pair's membership (§6.11).
pub(crate) const PAIR_LINK_STATE: &str = "rtk-sdk.pair-link-state";
pub(crate) const PAIR_LINK_CONTROL: &str = "rtk-sdk.bridged-pair-link";

pub(crate) fn receive_pair_link(
    ctx: &crate::endpoint::Ctx<'_>,
    record: &crate::space::SpaceRecord,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let crate::SpaceKind::BridgedPair {
        bridge,
        counterpart,
        ..
    } = &record.policy.kind
    else {
        return Err(Outcome::NotAdmitted.into());
    };
    // Positive announcements retain their original wire encoding.
    let linked: Option<PrincipalId> = if bytes.is_empty() {
        None
    } else {
        Some(rtk_codec::from_slice(bytes)?)
    };
    if *bridge != sender || linked == Some(*bridge) || linked == Some(*counterpart) {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Bridge,
            "pair link needs the locked bridge and a distinct peer",
            from_bridge = *bridge == sender
        );
        return Err(Outcome::PolicyDenied.into());
    }
    ctx.tx
        .put(PAIR_LINK_STATE, record.space.as_bytes(), &linked)?;
    ctx.tx.delete(PAIR_LINK_CONTROL, record.space.as_bytes())?;
    rtk_env::log::note!(
        Change,
        rtk_env::log::Step::Bridge,
        "bridge changed the direct invitation target",
        from = linked.is_none(),
        to = linked.is_some(),
        membership_changed = false
    );
    Ok(())
}

impl Endpoint {
    /// Enrollment suffices to open an ordinary conversation. Confirming a proposal
    /// separately requires a separated device (§17.6, §20.1).
    pub async fn has_enrolled_device(&self, principal: PrincipalId) -> Result<bool> {
        self.run(move |ctx| {
            let Some(facts) = crate::facts::load(ctx.tx, principal)? else {
                return Ok(false);
            };
            let set = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
            Ok(set.active_devices().next().is_some())
        })
        .await
    }

    /// Queue the bridge's observation after the counterpart joined the original pair.
    pub async fn announce_pair_link(
        &self,
        space: SpaceId,
        linked: PrincipalId,
    ) -> Result<crate::OutboxId> {
        self.update_pair_link(space, Some(linked)).await
    }
    /// A withdrawal supersedes even a target named by the original lock.
    pub async fn update_pair_link(
        &self,
        space: SpaceId,
        linked: Option<PrincipalId>,
    ) -> Result<crate::OutboxId> {
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let crate::SpaceKind::BridgedPair {
                bridge,
                counterpart,
                ..
            } = record.policy.kind
            else {
                return Err(Outcome::NotAdmitted.into());
            };
            if bridge != ctx.principal()? || linked == Some(bridge) || linked == Some(counterpart) {
                return Err(Outcome::PolicyDenied.into());
            }
            crate::outbox::queue(
                ctx,
                crate::Compose::new(
                    space,
                    record.main_thread,
                    Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: PAIR_LINK_CONTROL.into(),
                        body: linked
                            .map(|id| rtk_codec::to_vec(&id))
                            .transpose()?
                            .unwrap_or_default(),
                    }),
                ),
            )
        })
        .await
    }
}

/// The bridge of a bridged pair this principal is the counterpart of (PRD §6.11).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct PairBridge {
    registration: rtk_types::RegistrationId,
    platform: String,
    operator: String,
    /// The person accepted the conversation in a ceremony that said what they write goes to the
    /// platform: their opt-in, for this pair alone (PRD §12.9 "For a human, the endpoint offers the
    /// opt-in as a ceremony").
    accepted: bool,
}
impl PairBridge {
    fn candidate(&self) -> BridgeCandidate {
        BridgeCandidate::new(self.registration, self.platform.clone(), &self.operator)
    }
}
const PAIR_BRIDGE: &str = "bridged-pair-bridge";

fn pair_of(ctx: &crate::endpoint::Ctx<'_>, space: SpaceId) -> Result<Option<PairBridge>> {
    let me = ctx.principal()?;
    let Some(crate::SpaceKind::BridgedPair {
        platform,
        counterpart,
        ..
    }) = crate::space::find(ctx.tx, space)?.map(|record| record.policy.kind)
    else {
        return Ok(None);
    };
    Ok(ctx
        .tx
        .get::<PairBridge>(PAIR_BRIDGE, space.as_bytes())?
        .filter(|pair| counterpart == me && pair.platform == platform))
}

impl Endpoint {
    /// Keep which bridge carries the bridged pair `pair`, whose invitation `bridge`, attached to
    /// `via`, made under `registration`, and whether this principal accepted it in a ceremony. Call
    /// it while the acceptance waits for its Welcome: it is read from there.
    pub async fn keep_bridged_pair(
        &self,
        pair: SpaceId,
        registration: rtk_types::RegistrationId,
        via: SpaceId,
        bridge: PrincipalId,
    ) -> Result<()> {
        self.run(move |ctx| {
            let attachment = crate::bridge_approval::standing(ctx, via)?
                .into_iter()
                .find(|row| row.attachment.bridge == bridge)
                .ok_or(SdkError::Outcome(Outcome::NotFound))?
                .attachment;
            // An agent's opt-in is a rule its controller signed, and nothing else (PRD §25 F3).
            let human =
                ctx.identity()?.credential.statement.kind == rtk_proto::PrincipalKind::Human;
            let accepted = human && crate::space::accepted_in_ceremony(ctx.tx, pair)?;
            ctx.tx.put(
                PAIR_BRIDGE,
                pair.as_bytes(),
                &PairBridge {
                    registration,
                    platform: attachment.platform,
                    operator: attachment.operator,
                    accepted,
                },
            )
        })
        .await
    }
}

fn bridge_candidates(
    ctx: &crate::endpoint::Ctx<'_>,
    space: SpaceId,
) -> Result<Vec<BridgeCandidate>> {
    let attached = crate::bridge_approval::standing(ctx, space)?
        .into_iter()
        .map(|row| {
            let attachment = row.attachment;
            BridgeCandidate::new(
                attachment.registration,
                attachment.platform,
                &attachment.operator,
            )
        });
    let pair = pair_of(ctx, space)?.map(|pair| pair.candidate());
    Ok(attached.chain(pair).collect())
}

/// Renew the entire publication or leave it to another device. Omitting an attachment would
/// withdraw it even where the author still has a live opt-in.
pub(crate) fn can_renew(
    ctx: &crate::endpoint::Ctx<'_>,
    held: &rtk_policy::ConsentProjection,
) -> Result<bool> {
    if !held.names_a_bridge() {
        return Ok(true);
    }
    let space = held.space;
    let candidates = bridge_candidates(ctx, space)?;
    let permits = bridge_permission(ctx, space)?;
    // A thread that a rule names since may need less than its space.
    let ruled = ruled_threads(ctx, space)?.into_iter().map(Some);
    Ok(held.bridge_scopes().chain(ruled).all(|scope| {
        held.bridges_in(scope).iter().all(|id| {
            let candidate = candidates
                .iter()
                .find(|candidate| candidate.registration == *id);
            permits(scope, Some(*id), candidate)
        })
    }))
}

/// The threads of `space` for which this principal's manifest has a rule about bridges of its own.
fn ruled_threads(ctx: &crate::endpoint::Ctx<'_>, space: SpaceId) -> Result<BTreeSet<ThreadId>> {
    let manifest = crate::consent::for_decision(ctx)?.manifest;
    let rules = manifest.map_or_else(Vec::new, |manifest| manifest.rules);
    Ok(rules
        .iter()
        .filter(|rule| *rule.subject() == rtk_proto::ConsentSubject::ViaBridge)
        .filter_map(|rule| match rule.scope() {
            rtk_proto::ConsentScope::Thread(scoped, thread) if scoped == space => Some(thread),
            _ => None,
        })
        .collect())
}

/// Whether this principal opts in to a bridge, in one thread or, with none, in every thread that no
/// rule names: a live rule of their manifest names the bridge, or they accepted the bridged pair it
/// carries, and no rule withholds it. A withdrawal stands beside the opt-in it takes back, and it
/// wins (PRD §12.9 "deny over ask over allow").
#[allow(clippy::type_complexity)]
fn bridge_permission(
    ctx: &crate::endpoint::Ctx<'_>,
    space: SpaceId,
) -> Result<
    impl Fn(Option<ThreadId>, Option<rtk_types::RegistrationId>, Option<&BridgeCandidate>) -> bool,
> {
    let decision = crate::consent::for_decision(ctx)?;
    let ceiling = decision.policy;
    let rules = decision
        .manifest
        .map_or_else(Vec::new, |manifest| manifest.rules);
    let accepted = pair_of(ctx, space)?
        .filter(|pair| pair.accepted)
        .map(|pair| pair.registration);
    Ok(
        move |thread: Option<ThreadId>, id: Option<_>, candidate: Option<&BridgeCandidate>| {
            let platform = candidate.map(|candidate| candidate.platform.as_str());
            if decision.withdrawn || !ceiling.as_ref().is_none_or(|c| c.allows_bridge(platform)) {
                return false;
            }
            let mut allowed = id.is_some() && accepted == id;
            for rule in &rules {
                use rtk_proto::{
                    BridgeTarget, ConsentAction, ConsentDecision, ConsentScope, ConsentSubject,
                };
                if *rule.subject() != ConsentSubject::ViaBridge
                    || rule.action() != ConsentAction::Derivatives
                    || rule.expiry().is_some_and(|expiry| ctx.now >= expiry)
                {
                    continue;
                }
                let grant = rule.decision() == ConsentDecision::Allow;
                let applies = match rule.scope() {
                    ConsentScope::Global => true,
                    ConsentScope::Space(scoped) => scoped == space,
                    ConsentScope::Thread(scoped, named) => scoped == space && thread == Some(named),
                };
                if !applies {
                    continue;
                }
                // A projection alone gives the registration. Without platform metadata an exact
                // opt-in can still count, but a platform restriction cannot be ruled out.
                let matches = match rule.bridge() {
                    Some(BridgeTarget::Attachment(target)) => Some(*target) == id,
                    Some(BridgeTarget::Platform { platform, operator }) => candidate
                        .map_or(!grant, |c| {
                            *platform == c.platform && *operator == c.operator
                        }),
                    None => !grant,
                };
                if matches {
                    if !grant {
                        return false;
                    }
                    allowed |= rule.expiry().is_some();
                }
            }
            allowed
        },
    )
}
