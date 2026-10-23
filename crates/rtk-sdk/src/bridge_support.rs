//! Read facts for notify senders and bridge endpoints (PRD §17.6, §12.9, §8.4, §7.11).
//!
//! These accessors answer only what the outbound gates need: who authored a held message,
//! whether it is view-limited or burned, the author's sealed `derivative_policy`, and the
//! author's published consent projection. Sealed content is returned only to a caller that
//! already holds the message (`bridge_message`); a secret payload is reduced to its handle
//! here, so no envelope or policy can reach a platform adapter.
use crate::{Endpoint, Result, SdkError};
use rtk_policy::ProjectionStore;
use rtk_proto::{DerivativePolicy, Payload, SealedBody};
use rtk_types::{Kind, MessageRef, Outcome, PrincipalId, SpaceId, ThreadId, Timestamp};
use std::collections::BTreeSet;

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
    /// An MLS membership commit: it has no content to export or burn, and reports only that
    /// the roster changed.
    pub commit: bool,
    pub at: Timestamp,
}

/// A held message prepared for an outbound bridge gate. The payload has already passed the
/// retention gate; a secret shows only its handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeMessage {
    pub facts: MessageFacts,
    pub payload: Payload,
    pub attachments: Vec<(u32, crate::AttachmentInfo)>,
    /// The author's sealed per-message restriction (PRD §12.9).
    pub derivative_policy: DerivativePolicy,
}

impl Endpoint {
    /// Facts about a message this endpoint holds, after the retention gate: a burned or hidden
    /// message returns the gate's typed outcome and no notice or post may follow it.
    pub async fn message_facts(&self, message: MessageRef) -> Result<MessageFacts> {
        self.run_changed(move |ctx| {
            let held = crate::receive::message(ctx.tx, message.space, message.seq)?
                .filter(|held| held.reference() == message)
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            let commit = held.status == crate::receive::MessageStatus::Commit;
            if !commit && let Err(outcome) = crate::dispatch::retention_gate(ctx, message)? {
                return Err(SdkError::Outcome(outcome));
            }
            Ok(MessageFacts {
                message,
                author: held.sender,
                thread: held.header.statement.thread,
                kind: held.header.statement.kind.clone(),
                view_limited: held.header.statement.burn_class.is_per_principal(),
                commit,
                at: held.annotation.statement.delivered_at,
            })
        })
        .await
    }

    /// The content a bridge may export, after the retention gate. A view-limited message is
    /// never readable here: its view belongs to the recipient, not to a platform.
    pub async fn bridge_message(&self, message: MessageRef) -> Result<BridgeMessage> {
        self.run_changed(move |ctx| {
            if let Err(outcome) = crate::dispatch::retention_gate(ctx, message)? {
                return Err(SdkError::Outcome(outcome));
            }
            let held = crate::receive::message(ctx.tx, message.space, message.seq)?
                .filter(|held| held.reference() == message && held.has_content())
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            let facts = MessageFacts {
                message,
                author: held.sender,
                thread: held.header.statement.thread,
                kind: held.header.statement.kind.clone(),
                view_limited: held.header.statement.burn_class.is_per_principal(),
                commit: false,
                at: held.annotation.statement.delivered_at,
            };
            if facts.view_limited {
                return Err(SdkError::Outcome(Outcome::NotVisible));
            }
            let plaintext = crate::receive::message_body(ctx.tx, message.space, message.seq)?
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            let body = SealedBody::from_plaintext(&plaintext)?;
            let payload = match &body.payload {
                Payload::Secret(secret) => Payload::Secret(rtk_proto::SecretPayload {
                    handle: secret.handle.clone(),
                    envelopes: Vec::new(),
                    policy: Vec::new(),
                }),
                other => other.clone(),
            };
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
                derivative_policy: body.derivative_policy.clone(),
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
            let rows: Vec<(Vec<u8>, crate::receive::MessageRecord)> =
                ctx.tx.scan(crate::store::kind::MESSAGE, space.as_bytes())?;
            Ok(rows
                .into_iter()
                .map(|(_, record)| record)
                .filter(|record| {
                    record.reference().seq > after
                        && matches!(
                            record.status,
                            crate::receive::MessageStatus::Validated
                                | crate::receive::MessageStatus::Own
                                | crate::receive::MessageStatus::Commit
                        )
                })
                .take(limit)
                .map(|record| MessageFacts {
                    message: record.reference(),
                    author: record.sender,
                    thread: record.header.statement.thread,
                    kind: record.header.statement.kind.clone(),
                    view_limited: record.header.statement.burn_class.is_per_principal(),
                    commit: record.status == crate::receive::MessageStatus::Commit,
                    at: record.annotation.statement.delivered_at,
                })
                .collect())
        })
        .await
    }

    /// The consent projections the named authors published in `space`, as this endpoint holds
    /// them. Staleness is judged by the policy evaluator, never here.
    pub async fn consent_projections(
        &self,
        space: SpaceId,
        authors: BTreeSet<PrincipalId>,
    ) -> Result<ProjectionStore> {
        self.run(move |ctx| {
            let mut store = ProjectionStore::default();
            for author in authors {
                if let Some(projection) = ctx.tx.get::<rtk_policy::ConsentProjection>(
                    "derivative-consent",
                    &rtk_codec::to_vec(&(space, author))?,
                )? {
                    store.accept(projection)?;
                }
            }
            Ok(store)
        })
        .await
    }
}

impl Endpoint {
    /// Let the owner of a space this endpoint created run the named outbound-effect
    /// operations there (PRD §10.6, §17.6). Bridge and notify operations are registered
    /// vocabulary, not default member rights; the broker's owner role must name them before
    /// the endpoint's own native-policy intersection admits a request for them. The change is
    /// a new broker policy generation and is a no-op when the rights are already held.
    pub async fn authorize_outbound_ops(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
        operations: Vec<rtk_policy::Right>,
    ) -> Result<()> {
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
                    None => crate::local_broker::initial_policy(&record)?,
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

impl Endpoint {
    /// The verifying key of an active device of `principal` and how long the principal's
    /// credential holds, from the authenticated device-set chain this endpoint already has
    /// (PRD §20.1: a ceremony confirmation is checked against the principal's enrolled
    /// devices, never against a key the confirming party supplies).
    pub async fn principal_device(
        &self,
        principal: PrincipalId,
        device: rtk_types::DeviceId,
    ) -> Result<(rtk_crypto::VerifyingKey, Timestamp)> {
        self.run(move |ctx| {
            let facts = crate::facts::load(ctx.tx, principal)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            let devices = facts.device_set_with_trust(ctx.now, &ctx.inner.trust)?;
            let held = devices
                .device(device)
                .filter(|held| held.is_active())
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            Ok((held.current_key(), facts.credential.statement.expiry))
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
            if !record.policy.holds(ctx.principal()?, "read") {
                return Ok(Vec::new());
            }
            let mut out = Vec::new();
            for (_, held) in ctx.tx.scan::<crate::receive::MessageRecord>(
                crate::store::kind::MESSAGE,
                space.as_bytes(),
            )? {
                if out.len() >= limit {
                    break;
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
                    });
                }
            }
            Ok(out)
        })
        .await
    }

    /// Bind a bridge's own ingest signer to one attachment, so the data-only handoff of
    /// verified platform events can be sealed into the space (PRD §17.6 I1–I3). A bridge is a
    /// plain member with `send`; it holds no administrative right here, and a route cannot be
    /// changed once bound.
    pub async fn register_bridge_route(&self, route: crate::IngestRoute) -> Result<()> {
        self.run(move |ctx| {
            crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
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
                || !record.policy.holds(me, "send")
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
        ) {
            return Err(Outcome::Malformed.into());
        }
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let old = crate::gateway_inventory::records(ctx, space)?
                .into_iter()
                .find(|inventory| {
                    inventory.statement.declaration.statement.device == ctx.inner.device
                });
            let previous = old.as_ref().map(|inventory| &inventory.statement);
            let mut destinations = previous
                .map(|inventory| inventory.declaration.statement.destinations.clone())
                .unwrap_or_default();
            destinations.retain(|current| current.id != destination.id);
            if !removed {
                destinations.push(destination);
            }
            let declaration = rtk_proto::Signed::sign(
                rtk_labels::inventory::EgressDeclaration {
                    space,
                    member: ctx.principal()?,
                    device: ctx.inner.device,
                    policy_generation: record.policy.generation,
                    issued_at: ctx.now,
                    refresh_interval: rtk_types::DurationMs::from_days(1),
                    destinations,
                    persists_plaintext_to_disk: true,
                    user_backup: previous
                        .is_some_and(|inventory| inventory.declaration.statement.user_backup),
                    backup_includes_custodian_keys: previous.is_some_and(|inventory| {
                        inventory
                            .declaration
                            .statement
                            .backup_includes_custodian_keys
                    }),
                    unmediated_paths: previous
                        .map(|inventory| inventory.declaration.statement.unmediated_paths.clone())
                        .unwrap_or_default(),
                    unknown_paths: previous
                        .map(|inventory| inventory.declaration.statement.unknown_paths.clone())
                        .unwrap_or_default(),
                },
                ctx.inner.keys.signing(),
            )?;
            crate::egress::check_publication(ctx, space, &declaration)?;
            let inventory = rtk_proto::Signed::sign(
                crate::GatewayInventory {
                    org_attestation: None,
                    declaration,
                    host_parties: previous
                        .map(|inventory| inventory.host_parties.clone())
                        .unwrap_or_default(),
                },
                ctx.inner.keys.signing(),
            )?;
            crate::outbox::queue(
                ctx,
                crate::Compose::new(
                    space,
                    record.main_thread,
                    Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: crate::gateway_inventory::CONTROL.into(),
                        body: rtk_codec::to_vec(&inventory)?,
                    }),
                ),
            )
        })
        .await
    }

    /// Publish this author's derivative decision together with the bridge attachments its
    /// own consent manifest names (PRD §12.9, §17.6). A candidate is included only when a
    /// live, unexpired `via-bridge` derivative rule of this author names that attachment, or
    /// names its platform together with its declared operator; silence withholds. The
    /// decision itself follows `publish_derivative_consent`'s narrowing rule.
    pub async fn publish_derivative_consent_for_bridges(
        &self,
        space: SpaceId,
        value: rtk_proto::DerivativeValue,
        candidates: Vec<BridgeCandidate>,
    ) -> Result<crate::OutboxId> {
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let me = ctx.principal()?;
            let manifest = ctx.tx.get::<rtk_proto::ConsentManifest>(
                crate::store::kind::SINGLETON,
                b"consent-manifest",
            )?;
            let named: BTreeSet<rtk_types::RegistrationId> = candidates
                .iter()
                .filter(|candidate| {
                    manifest.as_ref().is_some_and(|manifest| {
                        manifest
                            .rules
                            .iter()
                            .any(|rule| names_bridge(rule, space, ctx.now, candidate))
                    })
                })
                .map(|candidate| candidate.registration)
                .collect();
            let key = rtk_codec::to_vec(&(space, me))?;
            let old: Option<rtk_policy::ConsentProjection> =
                ctx.tx.get("derivative-consent", &key)?;
            let rank = |value| match value {
                rtk_proto::DerivativeValue::Deny => 0,
                rtk_proto::DerivativeValue::WithinSpace => 1,
                rtk_proto::DerivativeValue::Allow => 2,
            };
            if old
                .as_ref()
                .is_some_and(|old| rank(value) > rank(old.value))
            {
                return Err(SdkError::Outcome(Outcome::CeremonyRequired));
            }
            if !named.is_empty() && value != rtk_proto::DerivativeValue::Allow {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            let projection = rtk_policy::ConsentProjection {
                principal: me,
                space,
                cg: old
                    .map_or(0, |p| p.cg)
                    .checked_add(1)
                    .ok_or(SdkError::Outcome(Outcome::Malformed))?,
                value,
                bridge_attachments: named,
                published_at: ctx.now,
            };
            crate::outbox::queue(
                ctx,
                crate::Compose::new(
                    space,
                    record.main_thread,
                    Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: crate::derivation::CONSENT_CONTROL.into(),
                        body: rtk_codec::to_vec(&projection)?,
                    }),
                ),
            )
        })
        .await
    }
}

impl Endpoint {
    /// Bring this author's published projection in line with their own consent manifest: name
    /// the bridge attachments the manifest opts into, and drop the ones it no longer does
    /// (PRD §12.9). The manifest is the controller-signed decision; this only materializes it
    /// where other members' endpoints can read it. Returns `None` when nothing changed, so it
    /// is cheap to call on every pass.
    pub async fn sync_bridge_consent(
        &self,
        space: SpaceId,
        candidates: Vec<BridgeCandidate>,
    ) -> Result<Option<crate::OutboxId>> {
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let me = ctx.principal()?;
            let manifest = ctx.tx.get::<rtk_proto::ConsentManifest>(
                crate::store::kind::SINGLETON,
                b"consent-manifest",
            )?;
            let named: BTreeSet<rtk_types::RegistrationId> = candidates
                .iter()
                .filter(|candidate| {
                    manifest.as_ref().is_some_and(|manifest| {
                        manifest
                            .rules
                            .iter()
                            .any(|rule| names_bridge(rule, space, ctx.now, candidate))
                    })
                })
                .map(|candidate| candidate.registration)
                .collect();
            let key = rtk_codec::to_vec(&(space, me))?;
            let old: Option<rtk_policy::ConsentProjection> =
                ctx.tx.get("derivative-consent", &key)?;
            let held = old
                .as_ref()
                .map(|p| p.bridge_attachments.clone())
                .unwrap_or_default();
            if named == held {
                return Ok(None);
            }
            let value = if named.is_empty() {
                old.as_ref()
                    .map_or(rtk_proto::DerivativeValue::Deny, |p| p.value)
            } else {
                rtk_proto::DerivativeValue::Allow
            };
            let projection = rtk_policy::ConsentProjection {
                principal: me,
                space,
                cg: old
                    .map_or(0, |p| p.cg)
                    .checked_add(1)
                    .ok_or(SdkError::Outcome(Outcome::Malformed))?,
                value,
                bridge_attachments: named,
                published_at: ctx.now,
            };
            crate::outbox::queue(
                ctx,
                crate::Compose::new(
                    space,
                    record.main_thread,
                    Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: crate::derivation::CONSENT_CONTROL.into(),
                        body: rtk_codec::to_vec(&projection)?,
                    }),
                ),
            )
            .map(Some)
        })
        .await
    }
}

/// Whether a live manifest rule is this author's opt-in for the candidate bridge (PRD §12.9):
/// an `allow` of derivatives to `via-bridge` contact, in this space or everywhere, naming the
/// attachment or its platform together with the bridge's declared operator. A general
/// derivative `allow` names no bridge and never counts.
fn names_bridge(
    rule: &rtk_proto::ConsentRule,
    space: SpaceId,
    now: Timestamp,
    candidate: &BridgeCandidate,
) -> bool {
    use rtk_proto::{BridgeTarget, ConsentAction, ConsentDecision, ConsentScope, ConsentSubject};
    *rule.subject() == ConsentSubject::ViaBridge
        && rule.action() == ConsentAction::Derivatives
        && rule.decision() == ConsentDecision::Allow
        && rule.expiry().is_some_and(|expiry| now < expiry)
        && match rule.scope() {
            ConsentScope::Global => true,
            ConsentScope::Space(scoped) => scoped == space,
            ConsentScope::Thread(..) => false,
        }
        && match rule.bridge() {
            Some(BridgeTarget::Attachment(id)) => *id == candidate.registration,
            Some(BridgeTarget::Platform { platform, operator }) => {
                *platform == candidate.platform && *operator == candidate.operator
            }
            None => false,
        }
}
