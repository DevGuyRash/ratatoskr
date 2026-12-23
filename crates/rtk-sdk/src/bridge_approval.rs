//! The space's approval of a bridge attachment (PRD §17.6, §6.9).
//!
//! Attaching a mirror or relay-sealed bridge needs `bridge:attach` and whatever approval the space
//! requires. The registry makes it a human decision, so it is a ceremony on the approver's own
//! device, and because the bridge keeps carrying messages that do not exist yet, it is a
//! `standing-scope` approval: the approver sees "approves future deliveries matching S until E" with
//! the selector, an upper bound on its reach, and the expiry. Nothing here is a second approval
//! mechanism. The approvals are ordinary signed [`Approval`]s, judged by the same function as every
//! other operation's: each signature on its own, the policy generation, the arguments and scope
//! they were signed over, the window, the threshold of distinct named approvers
//! (`SpacePolicy.approval_threshold`), the approver's standing under a fresh revocation feed, and a
//! completed ceremony on a separated channel.
//!
//! The endpoint that attaches judges them at the commit point, before the attachment is declared.
//! The bridge joins the space afterwards and cannot read what was sealed before it joined, so the
//! attacher seals the approvals it relied on into the attachment's announcement, and the bridge
//! judges them again for itself before it carries anything.

use std::collections::BTreeSet;

use rtk_proto::{Approval, ApprovalRequestPayload, ApprovalScope, BridgeMode, Signed};
use rtk_types::{
    DeviceId, Generation, MessageRef, Outcome, PrincipalId, RegistrationId, RequestId, SpaceId,
    Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::approval::{self, CeremonyEvidence, Decision, Held, HeldApproval};
use crate::ceremony;
use crate::error::Result;
use crate::ops::ApprovalRequest;
use crate::space::{self, SpaceRecord};
use crate::store::{Tx, kind};
use crate::{Endpoint, SdkError};

/// The registry operation a bridge attachment is.
pub const OP: &str = "bridge:attach";

/// What the approvers are asked to approve, as typed arguments (§6.9: the approver's endpoint renders
/// the operation from these, never from the requester's prose).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeAttachment {
    pub registration: RegistrationId,
    pub bridge: PrincipalId,
    /// Who attaches it. Approval is a requirement on top of the right to attach (PRD §17.6,
    /// §6.9), so the attacher's own approval never counts toward it.
    pub attacher: PrincipalId,
    /// The platform the bridge keeps carrying the space to.
    pub platform: String,
    pub mode: BridgeMode,
    /// Who operates the bridge; empty counts as the host (PRD §17.6).
    pub operator: String,
    pub infrastructure: String,
    /// The effect stance the platform's declared class gives its posts.
    pub stance: String,
    /// What the platform does with what it receives, in the words the approver is shown.
    pub statement: String,
    /// The most messages the attachment may carry before it needs a new approval.
    pub reach_bound: u64,
    /// When the approval, and with it the attachment, ends.
    pub expires: Timestamp,
}

impl BridgeAttachment {
    /// The request every approval of this attachment names: one attachment, one request.
    pub fn request_id(&self) -> RequestId {
        RequestId::from_bytes(*self.registration.as_bytes())
    }

    /// The standing scope the approvers sign: the selector `S`, its reach bound and its expiry `E`.
    pub fn scope(&self, space: SpaceId) -> ApprovalScope {
        ApprovalScope::Standing {
            selector: format!(
                "messages in the main thread of space {space} carried by bridge {} (registration {}) to {}",
                self.bridge, self.registration, self.platform
            ),
            reach_bound: self.reach_bound,
            expiry: self.expires,
        }
    }

    /// The wording the ceremony shows for these arguments.
    pub(crate) fn render(&self, space: SpaceId) -> String {
        let mode = match self.mode {
            BridgeMode::RelaySealed => "relay-sealed",
            _ => "mirror",
        };
        let party = |value: &str| {
            if value.trim().is_empty() {
                "undeclared (counted as host-operated)".to_owned()
            } else {
                value.to_owned()
            }
        };
        format!(
            "Attach bridge {} to space {space} in {mode} mode. Platform: {}. Operator: {}. \
             Infrastructure: {}. Effect stance: {}. {} This attaches the bridge; it does not opt \
             any author in. Until the bridge's declaration is sequenced and acknowledged, nothing \
             crosses it.\n",
            self.bridge,
            self.platform,
            party(&self.operator),
            party(&self.infrastructure),
            self.stance,
            self.statement
        )
    }
}

/// A registration whose approval covers deliveries that do not exist yet: what the approvers
/// sign, and whose approval of it never counts.
pub(crate) trait Standing: Serialize + Clone + Send + Sync + 'static {
    const OP: &'static str;
    fn registration(&self) -> RegistrationId;
    fn scope(&self, space: SpaceId) -> ApprovalScope;
    /// The requester (PRD §6.9), and anyone the registration itself admits.
    fn excluded(&self) -> Vec<PrincipalId>;
    /// The request every approval of this registration names: one registration, one request.
    fn request_id(&self) -> RequestId {
        RequestId::from_bytes(*self.registration().as_bytes())
    }
    fn args(&self) -> Result<Vec<u8>> {
        Ok(rtk_codec::to_vec(self)?)
    }
}
impl Standing for BridgeAttachment {
    const OP: &'static str = OP;
    fn registration(&self) -> RegistrationId {
        self.registration
    }
    fn scope(&self, space: SpaceId) -> ApprovalScope {
        BridgeAttachment::scope(self, space)
    }
    fn excluded(&self) -> Vec<PrincipalId> {
        vec![self.bridge, self.attacher]
    }
}

/// A decision someone asked the space's approvers for, as one of them sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalAsk {
    /// Who asked.
    pub requester: PrincipalId,
    /// The message that asked.
    pub message: MessageRef,
    /// What they ask for, in this endpoint's words from the typed arguments: for a bridge, which
    /// one, on which platform, who operates it and what it keeps.
    pub rendered: String,
    /// What to hand to [`Endpoint::approve`].
    pub request: ApprovalRequest,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Ask {
    requester: PrincipalId,
    message: MessageRef,
}

/// The approvals an attachment relied on, as the attacher judged them at its commit point and as
/// the bridge judges them again. Opaque: it only travels in the attachment's announcement.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StandingApproval {
    generation: Generation,
    approvals: Vec<Carried>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Carried {
    approval: Signed<Approval>,
    device: DeviceId,
    ceremony: Option<CeremonyEvidence>,
}

impl StandingApproval {
    /// The policy generation the approvals were signed under.
    pub fn generation(&self) -> Generation {
        self.generation
    }
    /// How many approvals it carries.
    pub fn len(&self) -> usize {
        self.approvals.len()
    }
    pub fn is_empty(&self) -> bool {
        self.approvals.is_empty()
    }
}

/// The decision an attachment's approvals are judged against, as the attacher's own commit point
/// sees it. A bridge judging the same approvals later changes what it cannot know.
fn decision<'a, S: Standing>(
    ctx: &crate::endpoint::Ctx<'_>,
    record: &SpaceRecord,
    attachment: &'a S,
    args: &'a [u8],
    schema: &'a str,
) -> Result<Decision<'a>> {
    Ok(Decision {
        space: record.space,
        generation: record.policy.generation,
        op: S::OP,
        args,
        schema,
        scope: attachment.scope(record.space),
        request: attachment.request_id(),
        // The attacher is the requester, as for every other request, and the bridge being
        // attached approves nothing.
        named: approval::named_approvers(record, &attachment.excluded(), ctx.now),
        threshold: record.policy.approval_threshold.max(1),
        human_required: true,
        at: ctx.now,
        standing_fresh: approval::standing_fresh(ctx)?,
        posture: true,
    })
}

fn schema<S: Standing>(ctx: &crate::endpoint::Ctx<'_>) -> String {
    ctx.inner.registry.resolve(S::OP).args_schema_id
}

fn ask_key(space: SpaceId, request: RequestId) -> Vec<u8> {
    crate::request::key(space, request)
}

/// Whether `ask` is the one request `S`'s arguments name, with the scope they state, made by whom
/// they say, that `member` could decide at `now`.
fn decidable<S: Standing + serde::de::DeserializeOwned>(
    ask: &ApprovalRequest,
    requester: PrincipalId,
    member: PrincipalId,
    now: Timestamp,
) -> bool {
    rtk_codec::from_slice::<S>(&ask.args).is_ok_and(|standing| {
        let scope = standing.scope(ask.space);
        ask.request == standing.request_id()
            && ask.scope == scope
            && matches!(scope, ApprovalScope::Standing { expiry, .. } if now < expiry)
            && standing.excluded().contains(&requester)
            && !standing.excluded().contains(&member)
    })
}

/// Remember that a decision was asked for, so the space's approvers can find it.
pub(crate) fn record_ask(
    tx: &Tx<'_>,
    space: SpaceId,
    message: MessageRef,
    sender: PrincipalId,
    ask: &ApprovalRequestPayload,
) -> Result<()> {
    tx.put(
        kind::APPROVAL_ASK,
        &[
            ask_key(space, ask.request_id),
            message.seq.0.to_be_bytes().to_vec(),
        ]
        .concat(),
        &Ask {
            requester: sender,
            message,
        },
    )
}

/// The approval request `message` carries, if it asks for a human's decision.
fn read_ask(ctx: &crate::endpoint::Ctx<'_>, message: MessageRef) -> Result<ApprovalRequest> {
    crate::dispatch::retention_gate(ctx, message)?.map_err(SdkError::Outcome)?;
    let held = crate::receive::message(ctx.tx, message.space, message.seq)?
        .filter(|held| held.reference() == message && held.has_content())
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    let plaintext = crate::receive::message_body(ctx.tx, message.space, message.seq)?
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    let rtk_proto::Payload::ApprovalRequest(ask) =
        rtk_proto::SealedBody::from_plaintext(&plaintext)?.payload
    else {
        return Err(Outcome::Malformed.into());
    };
    // Only a decision a human confirms is prepared this way: nothing here may turn into a signed
    // approval on the asking caller's word.
    if !ctx.inner.registry.resolve(&ask.op).ceremony_required {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(ApprovalRequest {
        space: message.space,
        thread: held.header.statement.thread,
        request: ask.request_id,
        request_generation: ask.request_generation,
        op: ask.op,
        args: ask.args,
        scope: ask.scope,
    })
}

/// The registry operation registering an egress webhook is.
pub const EGRESS_OP: &str = "webhook:register";

/// An egress webhook the space is asked to approve (PRD §17.3 "Registration rights"): the member's
/// endpoint will send matching messages, as plaintext, to a sink outside Ratatoskr.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressWebhook {
    pub registration: RegistrationId,
    /// Whose endpoint sends. Its own approval never counts, as for a bridge.
    pub registrant: PrincipalId,
    pub selector: String,
    /// What the registration's own text says of the sink, its effect scope, its signing and what
    /// control is lost.
    pub statement: String,
    /// The digest of the whole registration, so nothing about it can change after approval.
    pub digest: [u8; 32],
    pub reach_bound: u64,
    pub expires: Timestamp,
}
impl EgressWebhook {
    pub(crate) fn render(&self, space: SpaceId) -> String {
        format!(
            "Register egress webhook {} of {} in space {space}. {}\n",
            self.registration, self.registrant, self.statement
        )
    }
}
impl Standing for EgressWebhook {
    const OP: &'static str = EGRESS_OP;
    fn registration(&self) -> RegistrationId {
        self.registration
    }
    fn scope(&self, space: SpaceId) -> ApprovalScope {
        ApprovalScope::Standing {
            selector: format!(
                "messages of space {space} matching {} sent by webhook {}",
                self.selector, self.registration
            ),
            reach_bound: self.reach_bound,
            expiry: self.expires,
        }
    }
    fn excluded(&self) -> Vec<PrincipalId> {
        vec![self.registrant]
    }
}

impl Endpoint {
    /// The request that asks the space to approve `webhook`, as for a bridge attachment.
    pub async fn egress_webhook_request(
        &self,
        space: SpaceId,
        webhook: &EgressWebhook,
    ) -> Result<ApprovalRequest> {
        self.standing_request(space, webhook).await
    }
    /// Judge the approvals held for `webhook` as its commit point does.
    pub async fn egress_webhook_approval(
        &self,
        space: SpaceId,
        webhook: &EgressWebhook,
    ) -> Result<StandingApproval> {
        self.standing_approval(space, webhook).await
    }
    /// Spend the approvals `webhook` relied on.
    pub async fn consume_egress_webhook_approval(
        &self,
        space: SpaceId,
        webhook: &EgressWebhook,
        standing: &StandingApproval,
    ) -> Result<()> {
        self.consume_standing(space, webhook, standing).await
    }

    /// The request that asks the space to approve `attachment`: send it with
    /// [`request_approval`](Self::request_approval) so the approvers see it, and approve it with
    /// [`approve`](Self::approve) and [`approve_with_ceremony`](Self::approve_with_ceremony).
    pub async fn bridge_attach_request(
        &self,
        space: SpaceId,
        attachment: &BridgeAttachment,
    ) -> Result<ApprovalRequest> {
        self.standing_request(space, attachment).await
    }

    /// The approval request someone sent in `message`, for this member to decide with
    /// [`approve`](Self::approve). Its typed arguments are what is rendered and signed; nothing
    /// the requester wrote beside them is.
    pub async fn approval_ask(&self, message: MessageRef) -> Result<ApprovalRequest> {
        self.run_changed(move |ctx| read_ask(ctx, message)).await
    }

    async fn standing_request<S: Standing>(
        &self,
        space: SpaceId,
        attachment: &S,
    ) -> Result<ApprovalRequest> {
        let attachment = attachment.clone();
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            Ok(ApprovalRequest {
                space,
                thread: record.main_thread,
                request: attachment.request_id(),
                request_generation: ceremony::REQUEST_GENERATION,
                op: S::OP.into(),
                args: attachment.args()?,
                scope: attachment.scope(space),
            })
        })
        .await
    }

    /// What members have asked this space's approvers to decide and this one has not: bridge
    /// attachments, egress webhooks and every other operation that needs a human's approval
    /// (§6.9). A member the space's policy does not name as an approver is asked nothing.
    pub async fn approval_asks(&self, space: SpaceId) -> Result<Vec<ApprovalAsk>> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let me = ctx.principal()?;
            if !approval::named_approvers(&record, &[], ctx.now).contains(&me) {
                return Ok(Vec::new());
            }
            let asks: Vec<(Vec<u8>, Ask)> = ctx.tx.scan(kind::APPROVAL_ASK, space.as_bytes())?;
            let mut open = Vec::new();
            for (_, ask) in asks {
                // One that burned, or that asks for no human's decision, asks for nothing now.
                let Ok(request) = read_ask(ctx, ask.message) else {
                    continue;
                };
                let askable = match request.op.as_str() {
                    OP => decidable::<BridgeAttachment>(&request, ask.requester, me, ctx.now),
                    EGRESS_OP => decidable::<EgressWebhook>(&request, ask.requester, me, ctx.now),
                    _ => true,
                } && ask.requester != me
                    && request.request_generation == ceremony::REQUEST_GENERATION;
                if !askable || approval::decided(ctx, &record, request.request, me)? {
                    continue;
                }
                let shown = crate::ops::human_approval(
                    ctx,
                    &request,
                    rtk_proto::ApprovalDecision::Approve,
                    ctx.now,
                )?;
                let Ok(rendered) = ceremony::render_arguments(&shown) else {
                    continue;
                };
                open.push(ApprovalAsk {
                    requester: ask.requester,
                    message: ask.message,
                    rendered,
                    request,
                });
            }
            Ok(open)
        })
        .await
    }

    /// Judge the approvals this endpoint holds for `attachment` as the commit point does, without
    /// consuming any. Fails with the typed refusal §6.9 gives: `ceremony-required` or
    /// `separation-required` when the human decision is missing or not on a separated channel,
    /// `policy-denied` when too few distinct named approvers, a stale policy generation, a revoked,
    /// expired or consumed approval, or a revocation feed that cannot vouch for them.
    pub async fn bridge_approval(
        &self,
        space: SpaceId,
        attachment: &BridgeAttachment,
    ) -> Result<StandingApproval> {
        self.standing_approval(space, attachment).await
    }

    async fn standing_approval<S: Standing>(
        &self,
        space: SpaceId,
        attachment: &S,
    ) -> Result<StandingApproval> {
        let attachment = attachment.clone();
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let args = attachment.args()?;
            let schema = schema::<S>(ctx);
            let request = attachment.request_id();
            let held =
                approval::held_for(ctx, space, request, None, |owner| owner == (space, request))?;
            if held.is_empty() {
                // Nobody has decided yet: the decision is a ceremony still to come.
                return Err(SdkError::Outcome(Outcome::CeremonyRequired));
            }
            let judged = decision(ctx, &record, &attachment, &args, &schema)?;
            let counted = approval::judge(ctx, &judged, held.clone())?;
            Ok(carry(judged.generation, held, &counted))
        })
        .await
    }

    /// Consume the approvals an attachment relied on, at the commit point: a consumed approval
    /// never counts for another attachment, and a retry of this one finds them consumed by it.
    pub async fn consume_bridge_approval(
        &self,
        space: SpaceId,
        attachment: &BridgeAttachment,
        standing: &StandingApproval,
    ) -> Result<()> {
        self.consume_standing(space, attachment, standing).await
    }

    async fn consume_standing<S: Standing>(
        &self,
        space: SpaceId,
        attachment: &S,
        standing: &StandingApproval,
    ) -> Result<()> {
        let request = attachment.request_id();
        // Only approvals of this very attachment are spent by it.
        if standing.approvals.iter().any(|carried| {
            carried.approval.statement.space_id != space
                || carried.approval.statement.request_id != request
        }) {
            return Err(SdkError::Outcome(Outcome::PolicyDenied));
        }
        let digests = standing
            .approvals
            .iter()
            .map(|carried| carried.approval.digest())
            .collect::<std::result::Result<BTreeSet<_>, _>>()?;
        self.run_changed(move |ctx| approval::restore_consumption(ctx.tx, &digests, space, request))
            .await
    }

    /// Judge the approvals an announcement carries, as the bridge does before it carries anything.
    /// `at` is when the attachment was sequenced: the approvals must have been in force then.
    pub async fn verify_bridge_approval(
        &self,
        space: SpaceId,
        attachment: &BridgeAttachment,
        standing: &StandingApproval,
        at: Timestamp,
    ) -> Result<()> {
        self.verify_standing(space, attachment, standing, at).await
    }

    async fn verify_standing<S: Standing>(
        &self,
        space: SpaceId,
        attachment: &S,
        standing: &StandingApproval,
        at: Timestamp,
    ) -> Result<()> {
        let attachment = attachment.clone();
        let standing = standing.clone();
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let args = attachment.args()?;
            let schema = schema::<S>(ctx);
            let held: Vec<Held> = standing
                .approvals
                .iter()
                .map(|carried| {
                    (
                        HeldApproval {
                            approval: carried.approval.clone(),
                            device: carried.device,
                            principal: carried.approval.statement.approver_principal,
                            // Where the approver sent it is not part of what it proves.
                            message: MessageRef {
                                space,
                                seq: rtk_types::Seq(0),
                                header_digest: rtk_types::HeaderDigest::from_bytes([0; 32]),
                            },
                        },
                        carried.ceremony.clone(),
                    )
                })
                .collect();
            let mut judged = decision(ctx, &record, &attachment, &args, &schema)?;
            // The approvals are judged where they were signed and when the attachment was
            // sequenced. The revocation feed cannot vouch for that past moment, and this member
            // never held the approvers' device postures: the attacher's commit point checked both.
            judged.generation = standing.generation;
            judged.at = at;
            judged.standing_fresh = true;
            judged.posture = false;
            let counted = approval::judge(ctx, &judged, held)?;
            if counted.len() != standing.approvals.len() {
                // Everything the announcement relies on must count: an approval that does not is
                // not evidence of anything.
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            Ok(())
        })
        .await
    }
}

fn carry(
    generation: Generation,
    held: Vec<Held>,
    counted: &BTreeSet<rtk_proto::ApprovalDigest>,
) -> StandingApproval {
    StandingApproval {
        generation,
        approvals: held
            .into_iter()
            .filter(|(approval, _)| {
                approval
                    .approval
                    .digest()
                    .is_ok_and(|digest| counted.contains(&digest))
            })
            .map(|(approval, ceremony)| Carried {
                approval: approval.approval,
                device: approval.device,
                ceremony,
            })
            .collect(),
    }
}
