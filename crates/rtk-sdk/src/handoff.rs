//! Boundary operations for webhook verifiers and the separate custodian process (§7.11,
//! §10.6). Ingest is data-only and atomically deduplicated with its outbox write.
use crate::endpoint::Ctx;
use crate::{Compose, Endpoint, OutboxId, Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey, X25519Public};
use rtk_proto::{ExternalPayload, Payload, SecretPayload, Signed, Statement};
use rtk_types::{DeviceId, MessageRef, Outcome, RegistrationId, SpaceId, ThreadId, Timestamp};
use serde::{Deserialize, Serialize};

const ROUTE: &str = "ingest-route";
// Bridge adapters share ROUTE, but only I-2 has the host terminate the webhook.
const HOST_WEBHOOK: &str = "host-ingest-webhook";
const EVENT: &str = "ingest-event";
const ACCEPTED: &str = "ingest-accepted";
/// The operator-configured verifier for one ingest registration. The verifier signs only after
/// provider authentication succeeds; content can never supply a typed request or wake grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestRoute {
    pub registration: RegistrationId,
    pub space: SpaceId,
    pub thread: ThreadId,
    pub verifier: VerifyingKey,
    pub source: String,
    pub host_operated: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestEvent {
    pub registration: RegistrationId,
    pub event_id: String,
    pub received_at: Timestamp,
    #[serde(with = "serde_bytes")]
    pub content: Vec<u8>,
    /// A thread of the route's space other than the route's own. The verifier signs it with the
    /// rest, and it exists already.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread: Option<ThreadId>,
}
impl Statement for IngestEvent {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.verified-ingest", KeyClass::Device)
    }
}
/// The verifier authenticates both the data event and the exact encrypted attachment
/// metadata. Keys stay in `PreparedAttachment` and enter only the sealed message body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestAttachments {
    pub event: IngestEvent,
    pub attachments: Vec<crate::AttachmentInfo>,
    /// Linked principal mentions; ranges refer to UTF-8 bytes in event.content.
    pub mentions: Vec<rtk_proto::Mention>,
}
impl Statement for IngestAttachments {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.sdk.verified-ingest-attachments",
            KeyClass::Device,
        )
    }
}
/// A verified secret message for the local custodian. This carries opaque HPKE ciphertext and
/// its creator policy, never a value or decryption key. The custodian independently verifies
/// its policy/envelope binding before installation.
pub struct VerifiedSecret {
    pub repair: Option<Box<rtk_proto::SecretRepair>>,
    message: MessageRef,
    sender: DeviceId,
    payload: SecretPayload,
    constraints: SecretDeliveryConstraints,
}
impl VerifiedSecret {
    pub fn message(&self) -> MessageRef {
        self.message
    }
    pub fn sender(&self) -> DeviceId {
        self.sender
    }
    pub fn payload(&self) -> &SecretPayload {
        &self.payload
    }
    pub fn constraints(&self) -> &SecretDeliveryConstraints {
        &self.constraints
    }
    pub fn into_payload(self) -> SecretPayload {
        self.payload
    }
}
impl Endpoint {
    /// Recent authenticated events accepted into this device's outbox (§21.1).
    pub async fn ingest_acceptances(
        &self,
        registration: RegistrationId,
        space: SpaceId,
    ) -> Result<Vec<Timestamp>> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
                return Err(Outcome::NotVisible.into());
            }
            Ok(ctx
                .tx
                .get(ACCEPTED, &rtk_codec::to_vec(&(space, registration))?)?
                .unwrap_or_default())
        })
        .await
    }

    /// Check a previously authenticated event's committed receipt before fetching its files
    /// again. The verifier must first reject conflicting provider bytes for this event ID.
    pub async fn ingest_receipt(
        &self,
        registration: RegistrationId,
        event_id: String,
    ) -> Result<Option<OutboxId>> {
        self.run(move |ctx| {
            let key = rtk_codec::to_vec(&(registration, event_id))?;
            Ok(ctx
                .tx
                .get::<([u8; 32], OutboxId)>(EVENT, &key)?
                .map(|(_, id)| id))
        })
        .await
    }

    /// Commit the deduplication record and a data-only message with native STREAM attachments
    /// atomically. Transfer must finish before this call; partial uploads cannot expose a key.
    pub async fn ingest_attachments(
        &self,
        signed: Signed<IngestAttachments>,
        attachments: Vec<crate::PreparedAttachment>,
    ) -> Result<OutboxId> {
        let attachments = std::sync::Arc::new(attachments);
        self.change_disclosing(move |ctx| {
            let value = &signed.statement.event;
            let route: IngestRoute = ctx
                .tx
                .get(ROUTE, value.registration.as_bytes())?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            signed.verify(&route.verifier)?;
            if attachments.len() > 16
                || attachments.iter().any(|a| a.space != route.space)
                || attachments
                    .iter()
                    .map(crate::PreparedAttachment::info)
                    .collect::<Vec<_>>()
                    != signed.statement.attachments
            {
                return Err(Outcome::TargetMismatch.into());
            }
            let digest =
                rtk_proto::tagged_digest("ratatoskr.sdk.ingest-attachments", &signed.statement)?;
            queue_ingest(
                ctx,
                route,
                value,
                digest,
                attachments
                    .iter()
                    .map(crate::attachment::copy_prepared)
                    .collect(),
                signed.statement.mentions.clone(),
            )
        })
        .await
    }
    /// Configure the narrow input seam from a provider-verifying service. Registration needs
    /// current authority and `webhook:register:ingest` (PRD §17.3) or space administration; a
    /// host-confidential space refuses a host-operated verifier.
    pub async fn register_ingest_route(&self, route: IngestRoute) -> Result<()> {
        self.change_disclosing(move |ctx| {
            crate::facts::require_fresh_in(ctx, route.space)?;
            crate::recovery_evidence::require_ready(ctx)?;
            let record = crate::space::load(ctx.tx, route.space)?;
            crate::space::require_sendable(&record)?;
            let me = ctx.principal()?;
            if !(record
                .policy
                .holds_at(me, "webhook:register:ingest", ctx.now)
                || record.policy.holds_at(me, "space:admin", ctx.now))
                || route.source.is_empty()
                || route.source.len() > 256
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if route.host_operated {
                crate::space::host_export_gate(ctx, &record)?;
            }
            if ctx.tx.exists(ROUTE, route.registration.as_bytes())? {
                return Err(Outcome::CasConflict.into());
            }
            if route.host_operated {
                disclose_ingest(
                    ctx,
                    &route,
                    rtk_proto::DisclosurePath::HostEnlistment(rtk_proto::HostService::Ingest),
                    &route.registration,
                )?;
                ctx.tx
                    .put(HOST_WEBHOOK, route.registration.as_bytes(), &())?;
            }
            ctx.tx.put(ROUTE, route.registration.as_bytes(), &route)
        })
        .await
    }
    /// Verify an event and commit its deduplication record and sealed-message draft together.
    /// Replays return the same outbox ID; conflicting bytes under an event ID are refused.
    pub async fn ingest_event(&self, event: Signed<IngestEvent>) -> Result<OutboxId> {
        self.change_disclosing(move |ctx| {
            let route: IngestRoute = ctx
                .tx
                .get(ROUTE, event.statement.registration.as_bytes())?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            event.verify(&route.verifier)?;
            let value = &event.statement;
            let digest = rtk_proto::tagged_digest("ratatoskr.sdk.ingest-event", value)?;
            queue_ingest(ctx, route, value, digest, Vec::new(), Vec::new())
        })
        .await
    }
    /// Verify the complete receive pipeline, freshness and current secret consent before
    /// handing this device's envelope to its pinned custodian. View limits are consumed first.
    pub async fn secret_for_custodian(
        &self,
        message: MessageRef,
        custodian: X25519Public,
    ) -> Result<VerifiedSecret> {
        let (secret, once) = self
            .run_changed(move |ctx| {
                crate::facts::require_fresh_in(ctx, message.space)?;
                crate::recovery_evidence::require_ready(ctx)?;
                if let Err(outcome) = crate::dispatch::retention_gate(ctx, message)? {
                    return Ok(Err(outcome));
                }
                secret(ctx, message, custodian).map(Ok)
            })
            .await?
            .map_err(SdkError::Outcome)?;
        if once {
            self.dispatch(message).await?;
        }
        Ok(secret)
    }
}
fn disclose_ingest(
    ctx: &mut Ctx<'_>,
    route: &IngestRoute,
    path: rtk_proto::DisclosurePath,
    args: &impl Serialize,
) -> Result<()> {
    crate::derivation::disclose_locally(
        ctx,
        crate::derivation::LocalDisclosure {
            space: route.space,
            path,
            recipient_class: rtk_proto::RecipientClass::NamedSink,
            host_operated: true,
            expiry: None,
            operation: "webhook.ingest",
        },
        args,
        &route.registration,
    )?;
    Ok(())
}

fn queue_ingest(
    ctx: &mut Ctx<'_>,
    route: IngestRoute,
    value: &IngestEvent,
    digest: [u8; 32],
    attachments: Vec<crate::PreparedAttachment>,
    mentions: Vec<rtk_proto::Mention>,
) -> Result<OutboxId> {
    if value.event_id.is_empty()
        || value.event_id.len() > 512
        || value.content.len() > rtk_proto::MAX_FRAME_LEN / 2
        || value.received_at > ctx.now
    {
        return Err(Outcome::Malformed.into());
    }
    let key = rtk_codec::to_vec(&(value.registration, &value.event_id))?;
    if let Some((prior, id)) = ctx.tx.get::<([u8; 32], OutboxId)>(EVENT, &key)? {
        return if prior == digest {
            Ok(id)
        } else {
            Err(Outcome::TargetMismatch.into())
        };
    }
    let thread = value.thread.unwrap_or(route.thread);
    if thread != route.thread
        && !ctx.tx.exists(
            crate::store::kind::THREAD,
            &crate::space::thread_key(route.space, thread),
        )?
    {
        return Err(Outcome::TargetUnavailable.into());
    }
    if mentions.len() > 32 {
        return Err(Outcome::Overloaded.into());
    }
    let mut resolved = Vec::new();
    for mention in mentions {
        let rtk_proto::MentionTarget::Principal(principal) = mention.target else {
            return Err(Outcome::PolicyDenied.into());
        };
        let content = std::str::from_utf8(&value.content)
            .map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
        if mention.start >= mention.end
            || !content.is_char_boundary(mention.start as usize)
            || !content.is_char_boundary(mention.end as usize)
        {
            return Err(Outcome::Malformed.into());
        }
        if crate::mention::scoped(ctx, route.space, &[route.thread, thread].into(), principal)?
            == crate::MentionResult::Valid
        {
            resolved.push(mention);
        }
    }
    if route.host_operated && ctx.tx.exists(HOST_WEBHOOK, route.registration.as_bytes())? {
        crate::space::host_export_gate(ctx, &crate::space::load(ctx.tx, route.space)?)?;
        disclose_ingest(ctx, &route, rtk_proto::DisclosurePath::HostIngest, &digest)?;
    }
    let mut compose = Compose::new(
        route.space,
        thread,
        Payload::External(ExternalPayload {
            source: route.source,
            event_id: value.event_id.clone(),
            content: value.content.clone(),
            received_at: value.received_at,
        }),
    );
    compose.attachments = attachments;
    compose.mentions = resolved;
    // Only what a linked account says wakes anybody, and only where the space allows it and both
    // the person and this bridge may wake here (§17.6). Every reader checks the first two again.
    let policy = &crate::space::load(ctx.tx, route.space)?.policy;
    if let Payload::External(payload) = &compose.payload
        && crate::external::names_bridge(payload)
        && crate::external::may_wake(policy, payload, ctx.now)
        && policy.holds_at(ctx.principal()?, "wake:normal", ctx.now)
    {
        compose.wake_targets = compose
            .mentions
            .iter()
            .filter_map(|mention| match mention.target {
                rtk_proto::MentionTarget::Principal(principal) => Some(principal),
                rtk_proto::MentionTarget::Role { .. } => None,
            })
            .collect();
        if !compose.wake_targets.is_empty() {
            compose.wake = rtk_types::WakeLevel::Normal;
        }
    }
    let id = crate::outbox::queue(ctx, compose)?;
    ctx.tx.put(EVENT, &key, &(digest, id))?;
    let history_key = rtk_codec::to_vec(&(route.space, value.registration))?;
    let mut history: Vec<Timestamp> = ctx.tx.get(ACCEPTED, &history_key)?.unwrap_or_default();
    history.push(ctx.now);
    history.drain(..history.len().saturating_sub(128));
    ctx.tx.put(ACCEPTED, &history_key, &history)?;
    Ok(id)
}
fn secret(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    custodian: X25519Public,
) -> Result<(VerifiedSecret, bool)> {
    crate::custodian_kt::require_current(ctx)?;
    crate::secret_audit::require_key(ctx, custodian)?;
    let record = crate::space::load(ctx.tx, message.space)?;
    let validated =
        crate::dispatch::revalidated(ctx, &record, message)?.map_err(SdkError::Outcome)?;
    let Payload::Secret(payload) = &validated.body().payload else {
        return Err(Outcome::PolicyDenied.into());
    };
    check_secret_constraints(ctx, &record, &crate::secret_consent::uses(payload))?;
    let limits = constraints(ctx, &record)?;
    let mut payload = payload.clone();
    let mut repair = None;
    for e in payload
        .envelopes
        .iter_mut()
        .filter(|e| e.device == ctx.inner.device)
    {
        repair = crate::secret_delivery::replace(ctx, e)?;
    }
    payload
        .envelopes
        .retain(|e| e.device == ctx.inner.device && e.custodian_key == custodian);
    if payload.envelopes.len() != 1 {
        return Err(Outcome::NotVisible.into());
    }
    Ok((
        VerifiedSecret {
            repair,
            message,
            sender: validated.header().statement.sender_device,
            payload,
            constraints: limits,
        },
        validated.header().statement.burn_class.is_per_principal(),
    ))
}

/// Floors the custodian adapter must intersect with the creator's independently verified
/// use policy. The value type and actual contained-use enforcement remain custodian-owned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretDeliveryConstraints {
    pub policy_generation: rtk_types::Generation,
    pub minimum_enforcement: Option<rtk_types::EnforcementClass>,
    pub contained_uses: Option<std::collections::BTreeSet<String>>,
}
impl SecretDeliveryConstraints {
    /// Whether the use `name` of `class` may happen on a path of the enforcement class `path`
    /// (§6.15, §12.6): `unsupported-for-recipient` below the space's minimum, `policy-denied` for
    /// a contained use that it does not name.
    pub fn admits(
        &self,
        path: rtk_types::EnforcementClass,
        name: &str,
        class: rtk_types::UseClass,
    ) -> std::result::Result<(), Outcome> {
        if self.minimum_enforcement.is_some_and(|least| path < least) {
            return Err(Outcome::UnsupportedForRecipient);
        }
        if self.names(name, class) {
            Ok(())
        } else {
            Err(Outcome::PolicyDenied)
        }
    }
    fn names(&self, name: &str, class: rtk_types::UseClass) -> bool {
        !crate::secret_consent::contained(class)
            || self
                .contained_uses
                .as_ref()
                .is_none_or(|named| named.contains(name))
    }
}
impl Endpoint {
    /// Refuse a space that takes S2 secrets only for members of an enforcement class above the one
    /// this device declares.
    pub async fn require_secret_enforcement(&self, space: rtk_types::SpaceId) -> Result<()> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            check_minimum(
                ctx,
                record.policy.policy.min_s2_enforcement,
                ctx.principal()?,
                ctx.inner.device,
            )
        })
        .await
    }
    pub async fn secret_delivery_constraints(
        &self,
        space: rtk_types::SpaceId,
    ) -> Result<SecretDeliveryConstraints> {
        self.run(move |ctx| {
            crate::facts::require_fresh_in(ctx, space)?;
            let record = crate::space::load(ctx.tx, space)?;
            constraints(ctx, &record)
        })
        .await
    }
}
fn constraints(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
) -> Result<SecretDeliveryConstraints> {
    let me = ctx.principal()?;
    let named = record
        .policy
        .rules(me)
        .map(|rules| rules.contained_secret_uses.clone())
        .unwrap_or_default();
    Ok(SecretDeliveryConstraints {
        policy_generation: record.policy.generation,
        minimum_enforcement: record.policy.policy.min_s2_enforcement,
        contained_uses: record
            .policy
            .policy
            .contained_secret_named_only
            .then_some(named),
    })
}
pub(crate) fn check_secret_constraints(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    uses: &[(String, rtk_types::UseClass)],
) -> Result<()> {
    let limits = constraints(ctx, record)?;
    check_minimum(
        ctx,
        limits.minimum_enforcement,
        ctx.principal()?,
        ctx.inner.device,
    )?;
    if uses.iter().any(|(name, class)| !limits.names(name, *class)) {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}
/// Whether `principal` may hold S2 secrets on `device` where the space asks for `minimum`: the class
/// the device declares now counts (§12.6), whatever single uses of it would reach.
pub(crate) fn check_minimum(
    ctx: &Ctx<'_>,
    minimum: Option<rtk_types::EnforcementClass>,
    principal: rtk_types::PrincipalId,
    device: rtk_types::DeviceId,
) -> Result<()> {
    let Some(minimum) = minimum else {
        return Ok(());
    };
    let posture = crate::posture::enforced(ctx, principal, device)?
        .ok_or(SdkError::Outcome(Outcome::UnsupportedForRecipient))?;
    if posture.declaration.enforcement < minimum
        || posture.declaration.custodian == rtk_types::CustodianClass::Sc3
    {
        return Err(Outcome::UnsupportedForRecipient.into());
    }
    Ok(())
}
