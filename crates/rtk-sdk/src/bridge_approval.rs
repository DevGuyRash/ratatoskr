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
//! attacher seals the approvals it relied on into the attachment's announcement.
//!
//! **An attachment is part of the space's state** ([`crate::newcomer`]), beside roles and grants:
//! every member derives its begin and its end from the same sequenced items, and a later member is
//! handed it with the Welcome. The announcement is judged once, where it was sequenced
//! ([`apply_announced`]). It ends with a sequenced control ([`apply_detached`]), when its attacher,
//! the attaching device or the bridge is out of the group, when its attacher loses `bridge:attach`
//! ([`follow`]), and with its own expiry. Nothing asks later whether its approvers would still count.

use std::collections::{BTreeMap, BTreeSet};

use rtk_delivery::OutboundKind;
use rtk_labels::inventory::{Destination, DestinationKind, Placement};
use rtk_proto::{
    Approval, ApprovalRequestPayload, ApprovalScope, Audience, BridgeMode, DeviceCertificate,
    Signed,
};
use rtk_types::{
    DeviceId, E3Stance, Generation, MessageRef, Outcome, PrincipalId, RegistrationId, RequestId,
    Seq, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::approval::{self, CeremonyEvidence, Decision, Held, HeldApproval};
use crate::ceremony;
use crate::error::Result;
use crate::ops::ApprovalRequest;
use crate::receive::MessageRecord;
use crate::space::{self, SpaceRecord};
use crate::state_control::Author;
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
    /// The platform the bridge keeps carrying the space to, by its registered name.
    pub platform: String,
    pub mode: BridgeMode,
    /// Who operates the bridge; empty counts as the host (PRD §17.6).
    pub operator: String,
    pub infrastructure: String,
    /// The effect stance the platform's declared class gives its posts.
    pub stance: E3Stance,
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

    /// The wording the ceremony shows for these arguments. What the platform does with what it
    /// receives is this endpoint's own statement of the mode, and the parties are quoted as what
    /// the attacher declares: nothing here is prose the requester supplied (PRD §6.9).
    fn render(&self, space: SpaceId) -> Result<String> {
        let (platform, _) = platform(&self.platform)?;
        let (mode, statement) = match self.mode {
            BridgeMode::RelaySealed if self.platform == "matrix" => (
                "relay-sealed",
                rtk_labels::guarantees::MATRIX_RELAY_LABEL.to_owned(),
            ),
            BridgeMode::RelaySealed => (
                "relay-sealed",
                format!("{RELAY_LABEL} Visible to mail providers: {UNPROTECTED_FIELDS}."),
            ),
            BridgeMode::Mirror => {
                let mut kept = format!("{platform}: {MIRROR_APPROVAL}");
                if let Some(files) = rtk_policy::files_after_burn(&self.platform) {
                    kept.push(' ');
                    kept.push_str(files);
                }
                kept.push_str(COUNTS);
                ("mirror", kept)
            }
            // Notify attaches no bridge to a space.
            BridgeMode::Notify => return Err(Outcome::PolicyDenied.into()),
        };
        let party = |value: &str| {
            if value.trim().is_empty() {
                "undeclared (counted as host-operated)".to_owned()
            } else {
                format!("{value:?}, as the attacher declares")
            }
        };
        Ok(format!(
            "Attach bridge {} to space {space} in {mode} mode, for principal {}, whose attachment it \
             is. Platform: {platform}. Operator: {}. Infrastructure: {}. Effect stance: {}. \
             {statement} What comes in: {}. {ONCE} This attaches the bridge; it does not opt any author in. Until the \
             bridge's declaration is sequenced and acknowledged, nothing crosses it.\n",
            self.bridge,
            self.attacher,
            party(&self.operator),
            party(&self.infrastructure),
            self.stance,
            inbound(&self.platform),
        ))
    }
}
/// What whoever has only the platform can have the bridge add there (PRD §17.6 "See updates").
const COUNTS: &str =
    " People there can ask for summaries that count new people, new messages and open requests.";
/// How long an event counts once, and with it the oldest one a bridge takes (PRD §25 E4).
const ONCE: &str = "Each event is taken once, and a copy is known for 30 days; none says when its platform stops sending again.";
/// How a bridge judges what its platform sends: the verifier, who holds the secret, what identifies
/// an event and how old it may be (PRD §17.3 "Third-party ingest").
fn inbound(platform: &str) -> &'static str {
    match platform {
        "email" => {
            "mail the bridge reads from its own mailbox over TLS, with the password in the bridge's custody. Anyone can write to that address: a sender counts only by a signature with a key bound to them. Event ID: the mailbox's number for the mail. Mail from before the attachment is not taken"
        }
        "slack" => {
            "events over a connection the bridge opens with a token in its custody (Socket Mode) or, where its operator set up HTTP mode, requests with an HMAC-SHA256 signature. Slack and the bridge's custody hold that secret, and whoever holds it could forge. Event ID: `event_id`, or the digest of a signed command. A signature is valid for five minutes, an event over the connection for 30 days"
        }
        "discord" => {
            "events over a connection the bridge opens with a token in its custody (the Gateway) or, where its operator set up HTTP mode, commands and buttons alone with an Ed25519 signature whose key only Discord holds. Event ID: `id`. A signature is valid for five minutes, an event over the connection for 30 days"
        }
        "github" => {
            "webhook requests with an HMAC-SHA256 signature. GitHub and the bridge's custody hold that secret, and whoever holds it could forge. Event ID: the digest of the signed body. GitHub signs no time, so only that digest stops a replay"
        }
        "sms" => {
            "webhook requests with an Ed25519 signature whose key only Telnyx holds, valid for five minutes (event ID: `data.id`), or with an HMAC-SHA1 signature over Twilio's auth token, which Twilio and the bridge's custody hold. Twilio signs no time, so the bridge reads the message back from Twilio's API and takes none older than 30 days (event ID: `MessageSid`)"
        }
        "teams" => {
            "requests with a token that the Bot Framework signs and only it can, valid until the time it names. Event ID: the activity's `id`"
        }
        "voice" => {
            "webhook requests with an Ed25519 signature whose key only Telnyx holds, valid for five minutes. Event ID: `data.id`"
        }
        "matrix" => {
            "events the bridge fetches from its homeserver with a token in its custody. Event ID: `event_id`. None older than 30 days is taken"
        }
        "telegram" => {
            "events the bridge fetches from Telegram with a token in its custody. Event ID: `update_id`. None older than 30 days is taken"
        }
        // `platform` refuses every other name first.
        _ => "nothing this version knows",
    }
}

/// What approving a mirror accepts of its platform (PRD §17.6).
pub const MIRROR_APPROVAL: &str = "this platform keeps what it receives.";
/// What a relay-sealed bridge protects, and from whom it does not (PRD §17.6).
pub const RELAY_LABEL: &str =
    "encrypted from the bridge to your key; the bridge operator can read it,";
pub use rtk_labels::inventory::UNPROTECTED_FIELDS;

/// A platform a bridge can carry a space to, by its registered name: the name a person is shown,
/// and what kind of effect a post there is (PRD §10.6). An unknown one is refused, not repeated.
fn platform(name: &str) -> Result<(&'static str, OutboundKind)> {
    use OutboundKind::{BridgeChat, BridgeEmail, BridgePhone};
    Ok(match name {
        "email" => ("Email", BridgeEmail),
        "slack" => ("Slack", BridgeChat),
        "github" => ("GitHub", BridgeChat),
        "discord" => ("Discord", BridgeChat),
        "sms" => ("SMS", BridgePhone),
        "teams" => ("Microsoft Teams", BridgeChat),
        // A call is heard by whoever carries it, and the label names them (§6.14).
        "voice" => (
            "Phone calls through Telnyx and the telephone carriers, or Twilio and the telephone carriers",
            BridgePhone,
        ),
        "matrix" => ("Matrix", BridgeChat),
        "telegram" => ("Telegram", BridgeChat),
        _ => return Err(Outcome::CapabilityAbsent.into()),
    })
}
/// What a member's build has to support to know the platform registered as `name`. A platform added
/// later gets an identifier of its own.
pub(crate) fn platform_capability(name: &str) -> Result<rtk_types::CapabilityId> {
    platform(name)?;
    rtk_types::capabilities::BRIDGE_PLATFORMS
        .parse()
        .map_err(|_| crate::store::corrupt("platform capability"))
}
/// The name a person is shown for the platform registered as `name`.
pub fn platform_display(name: &str) -> Result<&'static str> {
    platform(name).map(|(display, _)| display)
}
/// What kind of effect a post to the platform registered as `name` is.
pub fn platform_effect(name: &str) -> Result<OutboundKind> {
    platform(name).map(|(_, kind)| kind)
}

/// The state control that attaches a bridge the space approved.
pub const ATTACHMENT_CONTROL: &str = "rtk-bridges.attachment";
/// The state control that ends an attachment before its expiry.
pub(crate) const DETACHED_CONTROL: &str = "rtk-bridges.detached";
/// Sequenced member-visible declaration. Local platform credential handles are deliberately
/// absent; they belong only to the endpoint/custodian configuration, never the space feed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BridgeDeclaration {
    pub registration: RegistrationId,
    pub generation: Generation,
    pub space: SpaceId,
    pub registrant: PrincipalId,
    pub device: DeviceId,
    pub destination: Destination,
    pub expires: Timestamp,
    pub approval_text: String,
}
/// A mirror or relay-sealed attachment as the space is told of it: the declaration, and the
/// bridge endpoint it admitted to the space. Notify has no member bridge (PRD §17.6).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BridgeAnnouncement {
    pub declaration: BridgeDeclaration,
    pub bridge: PrincipalId,
    /// The space's approval of the attachment, sealed here because the bridge joins after it was
    /// given and cannot read what came before. An attachment without it carries nothing.
    pub approved: Option<BridgeApproved>,
}
/// The approvals an attachment relied on and the reach they bound it to (PRD §6.9 standing scope).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BridgeApproved {
    pub reach_bound: u64,
    pub approval: StandingApproval,
    /// The attacher's armored certificate for relay-sealed mail (see `AttachPlan`).
    pub relay_certificate: Option<String>,
}
/// The typed arguments the space's approvers sign for `declaration` (PRD §17.6, §6.9): the
/// platform, who operates the bridge, and what the platform keeps. The attacher and the bridge
/// derive them from the same declaration, so the approvals they judge are over the same words.
pub fn attachment_of(
    declaration: &BridgeDeclaration,
    bridge: PrincipalId,
    reach_bound: u64,
) -> Result<BridgeAttachment> {
    let DestinationKind::Bridge { platform, mode } = &declaration.destination.kind else {
        return Err(Outcome::PolicyDenied.into());
    };
    let (_, outbound) = self::platform(platform)?;
    let (operator, infrastructure) = match &declaration.destination.placement {
        Placement::Service {
            operator,
            infrastructure,
        } => (
            operator
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default(),
            infrastructure
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default(),
        ),
        Placement::EndpointLocal => return Err(Outcome::PolicyDenied.into()),
    };
    Ok(BridgeAttachment {
        registration: declaration.registration,
        bridge,
        attacher: declaration.registrant,
        platform: platform.clone(),
        mode: *mode,
        operator,
        infrastructure,
        stance: outbound.default_stance(),
        reach_bound,
        expires: declaration.expires,
    })
}
/// What an approver of a standing registration is shown, from its typed arguments alone. `scope`
/// is what the approval would sign: a request whose scope is not the one its arguments state asks
/// for something else than it shows, and is not rendered (PRD §6.9).
pub(crate) fn render_standing(
    op: &str,
    args: &[u8],
    space: SpaceId,
    scope: &ApprovalScope,
) -> Result<String> {
    let (stated, text) = if op == OP {
        let attachment: BridgeAttachment = rtk_codec::from_slice(args)?;
        (attachment.scope(space), attachment.render(space)?)
    } else if op == RELAY_OP {
        let relay: SecretRelayAsk = rtk_codec::from_slice(args)?;
        (relay.scope(space), relay.render(space))
    } else if op == TOP_UP_OP {
        let top_up: SecretTopUpAsk = rtk_codec::from_slice(args)?;
        (top_up.scope(space), top_up.render(space))
    } else if op == CHANGE_OP {
        let change: SecretChangeAsk = rtk_codec::from_slice(args)?;
        (change.scope(space), change.render(space))
    } else {
        let webhook: EgressWebhook = rtk_codec::from_slice(args)?;
        (webhook.scope(space), webhook.render(space)?)
    };
    if stated != *scope {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(text)
}

/// A registration whose approval covers deliveries that do not exist yet: what the approvers
/// sign, and whose approval of it never counts.
pub(crate) trait Standing: Serialize + Clone + Send + Sync + 'static {
    const OP: &'static str;
    fn registration(&self) -> RegistrationId;
    fn scope(&self, space: SpaceId) -> ApprovalScope;
    /// The requester (PRD §6.9), and anyone the registration itself admits.
    fn excluded(&self) -> Vec<PrincipalId>;
    /// Whether `who` is the one who asks for this.
    fn asked_by(&self, who: PrincipalId) -> bool {
        self.excluded().contains(&who)
    }
    /// Whether one approver decides, and not as many as the space asks for.
    const ONE_DECIDES: bool = false;
    /// Whether the approval of `who`, whom the space names as an approver, counts for this.
    fn admits(&self, _record: &SpaceRecord, _who: PrincipalId, _now: Timestamp) -> bool {
        true
    }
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

/// Whether `asked` states itself: a registration that covers future messages, or the passing on of
/// a secret, which the space's approvers decide about with no request behind it (§6.9).
pub(crate) fn is_standing(asked: &ApprovalRequestPayload) -> bool {
    matches!(
        asked.op.as_str(),
        OP | EGRESS_OP | RELAY_OP | TOP_UP_OP | CHANGE_OP
    ) && matches!(asked.scope, ApprovalScope::Standing { .. })
}

/// Who hears the question `asked` and its answers, where that is not the whole space: this device's
/// principal and whoever can say yes.
pub(crate) fn told(
    ctx: &crate::endpoint::Ctx<'_>,
    space: SpaceId,
    asked: &ApprovalRequestPayload,
) -> Result<Option<BTreeSet<PrincipalId>>> {
    if asked.op != CHANGE_OP {
        return Ok(None);
    }
    let change: SecretChangeAsk = rtk_codec::from_slice(&asked.args)?;
    let record = space::load(ctx.tx, space)?;
    let mut told = approval::named_people(ctx, &record, &change.excluded())?;
    told.retain(|who| change.admits(&record, *who, ctx.now));
    if told.is_empty() {
        return Err(Outcome::PolicyDenied.into());
    }
    told.insert(ctx.principal()?);
    Ok(Some(told))
}

/// Whether `asked` is what its own arguments state, for a registration whose approval no request
/// message stands behind: they name the request, the scope and who asks. `None` for any other
/// operation.
#[cfg(feature = "surface")]
pub(crate) fn states_itself(
    space: SpaceId,
    requester: PrincipalId,
    asked: &ApprovalRequestPayload,
) -> Option<bool> {
    let named = match asked.op.as_str() {
        OP => named::<BridgeAttachment>(requester, asked),
        EGRESS_OP => named::<EgressWebhook>(requester, asked),
        RELAY_OP => named::<SecretRelayAsk>(requester, asked),
        TOP_UP_OP => named::<SecretTopUpAsk>(requester, asked),
        CHANGE_OP => named::<SecretChangeAsk>(requester, asked),
        _ => return None,
    };
    Some(
        named
            && asked.request_generation == ceremony::REQUEST_GENERATION
            && render_standing(&asked.op, &asked.args, space, &asked.scope).is_ok(),
    )
}

#[cfg(feature = "surface")]
fn named<S: Standing + serde::de::DeserializeOwned>(
    requester: PrincipalId,
    asked: &ApprovalRequestPayload,
) -> bool {
    rtk_codec::from_slice::<S>(&asked.args).is_ok_and(|standing| {
        standing.request_id() == asked.request_id && standing.asked_by(requester)
    })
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
pub(crate) struct Ask {
    requester: PrincipalId,
    pub message: MessageRef,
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
    /// How the approver came to the device that confirmed: a second device is often one that no
    /// other member has met.
    devices: crate::facts::DeviceHistory,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    posture: Option<Signed<crate::MemberPosture>>,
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
    fn digests(&self) -> Result<BTreeSet<rtk_proto::ApprovalDigest>> {
        let approvals = self.approvals.iter();
        Ok(approvals
            .map(|carried| carried.approval.digest())
            .collect::<std::result::Result<_, _>>()?)
    }
    pub(crate) fn approvers(&self) -> BTreeSet<PrincipalId> {
        self.approvals
            .iter()
            .map(|carried| carried.approval.statement.approver_principal)
            .collect()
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
    let mut named = approval::named_approvers(record, &attachment.excluded(), ctx.now);
    named.retain(|approver| attachment.admits(record, *approver, ctx.now));
    let threshold = if S::ONE_DECIDES {
        1
    } else {
        record.policy.approval_threshold.max(1)
    };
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
        named,
        threshold,
        human_required: true,
        at: ctx.now,
        standing_fresh: approval::standing_fresh(ctx, record.space)?,
        posture: true,
    })
}

fn schema<S: Standing>(ctx: &crate::endpoint::Ctx<'_>) -> String {
    ctx.inner.registry.resolve(S::OP).args_schema_id
}

fn ask_key(space: SpaceId, request: RequestId) -> Vec<u8> {
    crate::request::key(space, request)
}

/// Whether `ask` is the one request `S`'s arguments name, made by whom they say, that `member` could
/// decide at `now`. Whether its scope is the one they state, [`render_standing`] says.
fn decidable<S: Standing + serde::de::DeserializeOwned>(
    ask: &ApprovalRequest,
    requester: PrincipalId,
    member: PrincipalId,
    record: &SpaceRecord,
    now: Timestamp,
) -> bool {
    rtk_codec::from_slice::<S>(&ask.args).is_ok_and(|standing| {
        let excluded = standing.excluded();
        ask.request == standing.request_id()
            && matches!(ask.scope, ApprovalScope::Standing { expiry, .. } if now < expiry)
            && standing.asked_by(requester)
            && !excluded.contains(&member)
            && standing.admits(record, member, now)
    })
}

/// Whether the request closed after the question about it was put, as the signed headers tell a
/// device that does not hold the request. One that was taken up again asks anew.
fn closed_since(ctx: &crate::endpoint::Ctx<'_>, request: &ApprovalRequest) -> Result<bool> {
    let Some(question) = request.question else {
        return Ok(false);
    };
    let Some(asked) = crate::receive::message(ctx.tx, question.space, question.seq)? else {
        return Ok(false);
    };
    let asked_at = asked.annotation.statement.delivered_at;
    Ok(
        crate::request_close::closed_at(ctx.tx, request.space, request.request)?
            .is_some_and(|closed| asked_at <= closed),
    )
}

/// For an ordinary operation the executor excludes the original requester (§6.9).
/// A later member may have only the question. Until it knows the original sender
/// it excludes the asker, so other approvers can still answer the typed question.
/// This check never chooses the recipients of an answer.
pub(crate) fn can_answer(
    ctx: &crate::endpoint::Ctx<'_>,
    request: &ApprovalRequest,
    asker: PrincipalId,
    member: PrincipalId,
) -> Result<bool> {
    if request.request_generation != ceremony::REQUEST_GENERATION {
        return Ok(false);
    }
    let space = request.space;
    let record = space::load(ctx.tx, space)?;
    Ok(match request.op.as_str() {
        OP => {
            let made = RegistrationId::from_bytes(*request.request.as_bytes());
            decidable::<BridgeAttachment>(request, asker, member, &record, ctx.now)
                && !ctx.tx.exists(ANNOUNCED, &row_key(space, made))?
        }
        EGRESS_OP => {
            let made = RegistrationId::from_bytes(*request.request.as_bytes());
            decidable::<EgressWebhook>(request, asker, member, &record, ctx.now)
                && !crate::egress::webhook_declared(ctx, space, asker, made)?
        }
        RELAY_OP => decidable::<SecretRelayAsk>(request, asker, member, &record, ctx.now),
        TOP_UP_OP => decidable::<SecretTopUpAsk>(request, asker, member, &record, ctx.now),
        CHANGE_OP => decidable::<SecretChangeAsk>(request, asker, member, &record, ctx.now),
        _ => match crate::request::load(ctx.tx, space, request.request)? {
            Some(held) => {
                approval::excluded_requester(&record, &held) != Some(member)
                    && held.result.is_none()
                    && ctx.now < held.deadline
            }
            None => {
                crate::safety::header_record(ctx, space, request.request)?
                    .map_or(asker, |header| header.sender)
                    != member
                    && !closed_since(ctx, request)?
            }
        },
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

/// The approval request `message` carries, and the message. Whoever this device can tell is no party
/// to the request asks about it in vain: an answer would go where they want, and not to who waits.
pub(crate) fn read_question(
    ctx: &crate::endpoint::Ctx<'_>,
    message: MessageRef,
) -> Result<(MessageRecord, ApprovalRequest)> {
    crate::dispatch::retention_gate(ctx, message)?.map_err(SdkError::Outcome)?;
    let held = crate::receive::message(ctx.tx, message.space, message.seq)?
        .filter(|held| held.reference() == message && held.has_content())
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    // Only a read takes a counted view (§8.4).
    if crate::dispatch::views_limited(&held) {
        return Err(Outcome::NotVisible.into());
    }
    let plaintext = crate::receive::message_body(ctx.tx, message.space, message.seq)?
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    let rtk_proto::Payload::ApprovalRequest(ask) =
        rtk_proto::SealedBody::from_plaintext(&plaintext)?.payload
    else {
        return Err(Outcome::Malformed.into());
    };
    // The server decides which header stands under an ID, so it may refuse an asker and never says
    // who hears anything.
    if !is_standing(&ask)
        && let Some(request) = crate::safety::header_record(ctx, message.space, ask.request_id)?
        && let Audience::Principals(asked) = &request.header.statement.audience
        && held.sender != request.sender
        && !asked.contains(&held.sender)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let request = ApprovalRequest {
        question: Some(message),
        space: message.space,
        thread: held.header.statement.thread,
        request: ask.request_id,
        request_generation: ask.request_generation,
        op: ask.op,
        args: ask.args,
        scope: ask.scope,
    };
    Ok((held, request))
}

/// [`read_question`], if it asks for a human's decision.
fn read_ask(
    ctx: &crate::endpoint::Ctx<'_>,
    message: MessageRef,
) -> Result<(MessageRecord, ApprovalRequest)> {
    let asked = read_question(ctx, message)?;
    // Only a decision a human confirms is prepared this way: nothing here may turn into a signed
    // approval on the asking caller's word.
    if !ctx.inner.registry.resolve(&asked.1.op).ceremony_required {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(asked)
}

/// The registry operation registering an egress webhook is.
pub const EGRESS_OP: &str = "webhook:register";

/// An egress webhook the space is asked to approve (PRD §17.3 "Registration rights"): the member's
/// endpoint will send matching messages, as plaintext, to a sink outside Ratatoskr. It is the whole
/// registration, so nothing about it can change after approval, and an approver is shown its facts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressWebhook {
    /// The registrant in it is whose endpoint sends. Its own approval never counts, as for a
    /// bridge.
    pub config: rtk_webhooks::registration::Config,
    /// The key each payload is encrypted to, where the sink holds one.
    pub age_recipient: Option<String>,
    pub reach_bound: u64,
}
impl EgressWebhook {
    fn render(&self, space: SpaceId) -> Result<String> {
        if self.config.kind != rtk_webhooks::registration::Kind::Egress
            || self.config.space != space
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let refused =
            |error: rtk_webhooks::Error| SdkError::Outcome(rtk_types::HasOutcome::outcome(&error));
        let encryption = match &self.age_recipient {
            Some(recipient) => {
                // A key is a key: anything else in its place is not shown.
                rtk_webhooks::event::recipient(recipient).map_err(refused)?;
                format!("Each payload is encrypted to {recipient}.")
            }
            None => "Whoever carries it to the sink inside its TLS can read each payload.".into(),
        };
        Ok(format!(
            "Register egress webhook {} of {} in space {space}. It {} {encryption}\n",
            self.config.id,
            self.config.registrant,
            self.config.approval_text().map_err(refused)?
        ))
    }
}
impl Standing for EgressWebhook {
    const OP: &'static str = EGRESS_OP;
    fn registration(&self) -> RegistrationId {
        self.config.id
    }
    fn scope(&self, space: SpaceId) -> ApprovalScope {
        ApprovalScope::Standing {
            selector: format!(
                "messages of space {space} matching {} sent by webhook {}",
                self.config.selector, self.config.id
            ),
            reach_bound: self.reach_bound,
            expiry: self.config.expires,
        }
    }
    fn excluded(&self) -> Vec<PrincipalId> {
        vec![self.config.registrant]
    }
}

/// The registry operation that passing on a secret is where its policy names who approves that.
pub const RELAY_OP: &str = "secret:relay-approval";

/// A secret one of its holders wants to pass on (PRD §6.9 "secret relays where the policy names an
/// approver"). It is the whole relay, so an approval of it counts for no other one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRelayAsk {
    pub handle: rtk_types::SecretHandleId,
    pub generation: Generation,
    pub relayer: PrincipalId,
    pub to: PrincipalId,
    /// The device whose custodian gets it.
    pub device: DeviceId,
    pub uses: Option<u64>,
    /// Until when the recipient may use it.
    pub expires: Timestamp,
    /// Whom the secret's policy names.
    pub approvers: BTreeSet<PrincipalId>,
    /// SHA-256 of the relay as it was asked for, with what it narrows.
    pub relay: [u8; 32],
    pub request: RequestId,
}
impl SecretRelayAsk {
    fn render(&self, space: SpaceId) -> String {
        let uses = match self.uses {
            Some(uses) => format!("{uses} of the uses left to {}", self.relayer),
            None => "no count of uses".to_owned(),
        };
        format!(
            "Let {} pass secret {} (policy generation {}) of space {space} on to {}, device {}, with {uses}, until {}. Its value stays sealed to the custodian of that device. Taking the secret back later stops new uses there, and undoes none.\n",
            self.relayer,
            self.handle,
            self.generation.0,
            self.to,
            self.device,
            self.expires.rfc3339()
        )
    }
}
impl Standing for SecretRelayAsk {
    const OP: &'static str = RELAY_OP;
    fn registration(&self) -> RegistrationId {
        RegistrationId::from_bytes(*self.request.as_bytes())
    }
    fn scope(&self, _: SpaceId) -> ApprovalScope {
        ApprovalScope::Standing {
            selector: format!("the relay of secret {} to {}", self.handle, self.to),
            reach_bound: 1,
            expiry: self.expires,
        }
    }
    fn excluded(&self) -> Vec<PrincipalId> {
        vec![self.relayer, self.to]
    }
    const ONE_DECIDES: bool = true;
    fn admits(&self, _: &SpaceRecord, who: PrincipalId, _: Timestamp) -> bool {
        self.approvers.contains(&who)
    }
}

/// The registry operation that the second signature under a large top-up is.
pub const TOP_UP_OP: &str = "secret:top-up-approval";

/// Uses somebody wants to add to a secret of theirs, more than one signature is enough for (PRD
/// §7.11 "two-signer for large use-count top-ups").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretTopUpAsk {
    pub handle: rtk_types::SecretHandleId,
    /// The generation that brings them.
    pub generation: Generation,
    pub creator: PrincipalId,
    /// How many uses the secret was first given.
    pub first: u64,
    pub added: u64,
    /// The count with them.
    pub count: u64,
    /// The creator's proposal, which this is the second signature under.
    pub proposal: rtk_types::ProposalId,
    pub expires: Timestamp,
}
impl SecretTopUpAsk {
    fn render(&self, space: SpaceId) -> String {
        format!(
            "Let {} add {} uses to secret {} of space {space}, with policy generation {}. It was first given {} uses and may then be used {} times in all, less what is spent. The limit on what it may leak stays.\n",
            self.creator, self.added, self.handle, self.generation.0, self.first, self.count
        )
    }
}
impl Standing for SecretTopUpAsk {
    const OP: &'static str = TOP_UP_OP;
    const ONE_DECIDES: bool = true;
    fn registration(&self) -> RegistrationId {
        RegistrationId::from_bytes(*self.proposal.as_bytes())
    }
    fn scope(&self, _: SpaceId) -> ApprovalScope {
        ApprovalScope::Standing {
            selector: format!("generation {} of secret {}", self.generation.0, self.handle),
            reach_bound: 1,
            expiry: self.expires,
        }
    }
    fn excluded(&self) -> Vec<PrincipalId> {
        vec![self.creator]
    }
    fn admits(&self, record: &SpaceRecord, who: PrincipalId, now: Timestamp) -> bool {
        record.policy.holds_at(who, "secret:share", now)
    }
}

/// The registry operation that confirming one [`SecretChangeAsk`] is.
pub const CHANGE_OP: &str = "secret:change-approval";

/// One request that somebody's tool wants to make with a secret, and that changes who may do what at
/// its destination (PRD §7.11 ORP (b), AF1 to AF5). It is the whole request, so a yes to it counts for
/// no other one, and for this one once.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretChangeAsk {
    pub handle: rtk_types::SecretHandleId,
    pub generation: Generation,
    pub creator: PrincipalId,
    pub requester: PrincipalId,
    /// The agent whose tool asks through `requester`.
    pub on_behalf_of: Option<PrincipalId>,
    pub origin: String,
    pub change: rtk_custodian::protocol::AuthorityChange,
    /// The journaled request that makes it.
    pub request: RequestId,
    pub expires: Timestamp,
}
impl SecretChangeAsk {
    /// Everything of the tool's own is shown escaped, so none of it can pass for this text.
    fn render(&self, space: SpaceId) -> String {
        use std::fmt::Write as _;
        let mut text = format!(
            "Let {} make this one request to {} with secret {} (policy generation {}) of space {space}. It changes who may do what there, for longer than this request lasts, and nothing here takes it back.\n",
            self.requester, self.origin, self.handle, self.generation.0
        );
        if let Some(agent) = self.on_behalf_of {
            let _ = writeln!(text, "It is asked for by the agent {agent}.");
        }
        let change = &self.change;
        let _ = writeln!(
            text,
            "Operation: {}\nRequest: {} {}",
            change.operation.escape_debug(),
            change.method.escape_debug(),
            change.path.escape_debug()
        );
        for (name, value) in &change.headers {
            let _ = writeln!(
                text,
                "Header: {}: {}",
                name.escape_debug(),
                value.escape_debug()
            );
        }
        if change.body.is_empty() {
            text.push_str("It has no body.\n");
        } else {
            text.push_str("Body:\n");
            for line in change.body.split('\n') {
                let _ = writeln!(text, "  | {}", line.escape_debug());
            }
        }
        text
    }
}
impl Standing for SecretChangeAsk {
    const OP: &'static str = CHANGE_OP;
    const ONE_DECIDES: bool = true;
    fn registration(&self) -> RegistrationId {
        // Not the journaled request's own ID: an approval that the space wants of every use is
        // given under that one, and is no answer to this.
        let digest = rtk_crypto::sha256(
            &[
                &b"ratatoskr.secret.change-ask/1"[..],
                self.request.as_bytes(),
            ]
            .concat(),
        );
        let mut id = [0; 16];
        id.copy_from_slice(&digest[..16]);
        RegistrationId::from_bytes(id)
    }
    fn scope(&self, _: SpaceId) -> ApprovalScope {
        ApprovalScope::Standing {
            selector: format!("one request with secret {} to {}", self.handle, self.origin),
            reach_bound: 1,
            expiry: self.expires,
        }
    }
    /// Whoever's tool asks does not confirm it, unless the credential is their own: then it is the
    /// same person at a device that asks for them.
    fn excluded(&self) -> Vec<PrincipalId> {
        (self.requester != self.creator)
            .then_some(self.requester)
            .into_iter()
            .chain(self.on_behalf_of)
            .collect()
    }
    fn asked_by(&self, who: PrincipalId) -> bool {
        who == self.requester
    }
    fn admits(&self, record: &SpaceRecord, who: PrincipalId, now: Timestamp) -> bool {
        who == self.creator || record.policy.holds_at(who, "secret:share", now)
    }
}

/// Where something about a secret that needs an approval stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretApproval {
    /// By whom, spent on this.
    Approved(PrincipalId),
    /// The approvers were asked, now or before.
    Asked,
}

impl Endpoint {
    /// Ask those `relay` names to approve it, once, or spend their approval at its commit point. A
    /// retry finds the approval spent by the same relay.
    pub async fn secret_relay_approval(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
        relay: SecretRelayAsk,
        wait: std::time::Duration,
    ) -> Result<SecretApproval> {
        let relayer = relay.relayer;
        self.secret_approval(client, space, relayer, relay, wait)
            .await
    }

    /// As [`Self::secret_relay_approval`], of the people who may share secrets in `space`.
    pub async fn secret_top_up_approval(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
        top_up: SecretTopUpAsk,
        wait: std::time::Duration,
    ) -> Result<SecretApproval> {
        let creator = top_up.creator;
        self.secret_approval(client, space, creator, top_up, wait)
            .await
    }

    /// As [`Self::secret_relay_approval`], of the secret's creator and the people who may share
    /// secrets in `space`. `policy-denied` where there is nobody to ask.
    pub async fn secret_change_approval(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
        change: SecretChangeAsk,
        wait: std::time::Duration,
    ) -> Result<SecretApproval> {
        let requester = change.requester;
        self.secret_approval(client, space, requester, change, wait)
            .await
    }

    /// Whether somebody besides `creator` could sign a large top-up in `space`.
    pub async fn can_second_top_up(&self, space: SpaceId, creator: PrincipalId) -> Result<bool> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            Ok(approval::named_people(ctx, &record, &[creator])?
                .into_iter()
                .any(|who| record.policy.holds_at(who, "secret:share", ctx.now)))
        })
        .await
    }

    async fn secret_approval<S: Standing>(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
        me: PrincipalId,
        relay: S,
        wait: std::time::Duration,
    ) -> Result<SecretApproval> {
        match self.standing_approval(space, &relay).await {
            Ok(standing) => {
                let by = standing
                    .approvers()
                    .into_iter()
                    .next()
                    .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
                self.consume_standing(space, &relay, &standing).await?;
                Ok(SecretApproval::Approved(by))
            }
            Err(SdkError::Outcome(Outcome::CeremonyRequired)) => {
                let request = self.standing_request(space, &relay).await?;
                let this = request.payload();
                let asked = self
                    .run(move |ctx| {
                        let asks: Vec<(Vec<u8>, Ask)> = ctx
                            .tx
                            .scan(kind::APPROVAL_ASK, &ask_key(space, this.request_id))?;
                        for (_, ask) in asks.iter().filter(|(_, ask)| ask.requester == me) {
                            if read_question(ctx, ask.message)?.1.payload() == this {
                                return Ok(true);
                            }
                        }
                        Ok(false)
                    })
                    .await?;
                if !asked {
                    let ask = self.request_approval(request).await?;
                    client.wait_accepted(ask, wait).await?;
                }
                Ok(SecretApproval::Asked)
            }
            Err(error) => Err(error),
        }
    }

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
    /// the requester wrote beside them is. A person decides it, so an agent gets
    /// `separation-required`. The original requester cannot approve the work. If even its
    /// header is unknown, the sender of the question is excluded instead.
    pub async fn approval_ask(&self, message: MessageRef) -> Result<ApprovalRequest> {
        self.run_changed(move |ctx| {
            let (asked, ask) = read_ask(ctx, message)?;
            approval::may_decide(ctx, &space::load(ctx.tx, message.space)?)?;
            if !can_answer(ctx, &ask, asked.sender, ctx.principal()?)? {
                return Err(Outcome::PolicyDenied.into());
            }
            Ok(ask)
        })
        .await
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
                question: None,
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
    /// (§6.9). An agent, and a member the space's policy does not name as an approver, is asked nothing, and an
    /// attachment that was made, or a request that closed or lapsed, asks for nothing.
    pub async fn approval_asks(&self, space: SpaceId) -> Result<Vec<ApprovalAsk>> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let me = ctx.principal()?;
            if crate::receive::verdict(approval::may_decide(ctx, &record))?.is_err() {
                return Ok(Vec::new());
            }
            let asks: Vec<(Vec<u8>, Ask)> = ctx.tx.scan(kind::APPROVAL_ASK, space.as_bytes())?;
            let mut open = Vec::new();
            for (_, ask) in asks {
                // One that burned, or that asks for no human's decision, asks for nothing now.
                let Ok((asked, request)) = read_ask(ctx, ask.message) else {
                    continue;
                };
                let askable = can_answer(ctx, &request, asked.sender, me)?;
                let asked = &asked.header.statement.audience;
                if !askable || approval::decided(ctx, &record, &request, asked, me)? {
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
            carry(ctx, judged.generation, held, &counted)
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
        let digests = standing.digests()?;
        self.run_changed(move |ctx| approval::restore_consumption(ctx.tx, &digests, space, request))
            .await
    }

    /// The attachments that stand in `space` now, as every member derives them, without those whose
    /// attacher is revoked or cannot be judged here. They are the space's own state, no message in it,
    /// so they ask for no right to read.
    pub async fn bridge_attachments(&self, space: SpaceId) -> Result<Vec<HeldAttachment>> {
        self.run(move |ctx| {
            space::load(ctx.tx, space)?;
            standing(ctx, space)
        })
        .await
    }

    /// Attachments that could have carried this message, including those
    /// since detached. For burn disclosure only, never for authorization.
    pub async fn bridges_at_send(&self, message: MessageRef) -> Result<Vec<BridgeAttachment>> {
        self.run(move |ctx| {
            let held = crate::receive::message(ctx.tx, message.space, message.seq)?
                .filter(|held| held.reference() == message)
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let at = held.annotation.statement.delivered_at;
            let mut rows = ctx
                .tx
                .scan::<HeldAttachment>(ANNOUNCED, message.space.as_bytes())?;
            rows.extend(ctx.tx.scan(PAST, message.space.as_bytes())?);
            Ok(rows
                .into_iter()
                .filter(|(_, row)| row.covers(message, at))
                .map(|(_, row)| row.attachment)
                .collect())
        })
        .await
    }

    /// Whether the members of `space` would hold `attachment` as approved by `standing` if it were
    /// announced now. An approval counts for minutes, and only from who is still an approver.
    pub async fn approval_still_counts(
        &self,
        space: SpaceId,
        attachment: BridgeAttachment,
        standing: StandingApproval,
    ) -> Result<bool> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let roster = space::roster(ctx, space)?;
            let judged =
                judge_in_space(ctx, &record, &roster, &attachment, &standing, Judgment::Act);
            Ok(crate::receive::verdict(judged)?.is_ok())
        })
        .await
    }

    /// Whether this endpoint, the bridge of `registration`, is attached to `space` as far as it can
    /// tell: the space's state says so, and the device that attached it is still its attacher's
    /// (§4.7). `false` is a definite no. What cannot be decided now, such as under stale authority,
    /// is an error, and nothing may be carried on it.
    pub async fn attachment_stands(
        &self,
        space: SpaceId,
        registration: RegistrationId,
    ) -> Result<bool> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            match record.state {
                space::SpaceState::Active => {}
                space::SpaceState::Removed => return Ok(false),
                _ => return Err(Outcome::PolicyDenied.into()),
            }
            crate::facts::require_fresh_in(ctx, space)?;
            let me = ctx.principal()?;
            let row: Option<HeldAttachment> =
                ctx.tx.get(ANNOUNCED, &row_key(space, registration))?;
            let Some(row) = row.filter(|row| row.stands(ctx.now) && row.attachment.bridge == me)
            else {
                return Ok(false);
            };
            let attacher = row.attachment.attacher;
            let key =
                crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, attacher, row.device);
            match crate::receive::verdict(key)? {
                Ok(_) => Ok(true),
                Err(Outcome::NotAdmitted) => Ok(false),
                Err(outcome) => Err(outcome.into()),
            }
        })
        .await
    }

    /// End the attachment `registration` for the space: what its bridge seals from then on is that
    /// member's own. The message waits in the durable outbox where the broker cannot be reached,
    /// and not for a growth of the membership to be confirmed: it carries nobody's content.
    pub async fn announce_detached(
        &self,
        space: SpaceId,
        registration: RegistrationId,
    ) -> Result<crate::OutboxId> {
        let thread = self.space_position(space).await?.main_thread;
        self.send(crate::Compose::new(
            space,
            thread,
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                name: DETACHED_CONTROL.into(),
                body: rtk_codec::to_vec(&registration)?,
            }),
        ))
        .await
    }

    /// Judge what only an endpoint that knows the approvers' devices can of the approvals an
    /// announcement carries, as the bridge does before it carries anything: that a human of each
    /// approver confirmed it on an active device of theirs. Who may approve and how many it takes
    /// was decided for every member where the attachment was sequenced, at `at`.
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
        self.run(move |ctx| verify_standing(ctx, space, &attachment, &standing, at))
            .await
    }
}
/// Judge the approvals an announcement carried at `at`, when it was sequenced, as of whoever gave
/// them.
fn verify_standing<S: Standing>(
    ctx: &crate::endpoint::Ctx<'_>,
    space: SpaceId,
    attachment: &S,
    standing: &StandingApproval,
    at: Timestamp,
) -> Result<()> {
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
                        seq: Seq(0),
                        header_digest: rtk_types::HeaderDigest::from_bytes([0; 32]),
                    },
                },
                carried.ceremony.clone(),
            )
        })
        .collect();
    for carried in &standing.approvals {
        verify_posture(
            ctx,
            carried,
            carried.approval.statement.approver_principal,
            at,
            Judgment::Act,
        )?;
    }
    let mut judged = decision(ctx, &record, attachment, &args, &schema)?;
    // The approval carries its own signed posture as of sequencing.
    // The bridge can additionally check the current keys it holds.
    judged.named = standing.approvers();
    judged.threshold = judged.named.len().max(1);
    judged.generation = standing.generation;
    judged.at = at;
    judged.posture = false;
    let counted = approval::judge(ctx, &judged, held)?;
    if counted.len() != standing.approvals.len() {
        // Everything the announcement relies on must count: an approval that does not is
        // not evidence of anything.
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    Ok(())
}

/// The attachments of a space that have not expired, by registration: part of its state.
const ANNOUNCED: &str = "bridge-attachment";
/// Attachments that expired, and those of an earlier stay in a space. They say who spoke for a
/// platform when an old message was sequenced, and are no part of the state.
const PAST: &str = "bridge-attachment-past";

/// One attachment as the members of its space agree on it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldAttachment {
    pub attachment: BridgeAttachment,
    /// The attacher's device that declared it.
    pub device: DeviceId,
    /// Where its announcement was sequenced.
    pub begun: Seq,
    /// Where it ended: before its expiry, or at the first item sequenced after that. The row stays
    /// part of the state until the expiry, so that a second copy of the announcement does not bring
    /// the attachment back.
    pub ended: Option<Seq>,
}
impl HeldAttachment {
    fn stands(&self, now: Timestamp) -> bool {
        self.ended.is_none() && now < self.attachment.expires
    }
    /// Whether it stood for `message`, sequenced `at`.
    fn covers(&self, message: MessageRef, at: Timestamp) -> bool {
        self.begun < message.seq
            && self.ended.is_none_or(|ended| message.seq < ended)
            && at < self.attachment.expires
    }
    /// When a revocation of the attacher, or of the device it declared this on, ended it, or why this
    /// endpoint cannot tell. This is no part of the space's state, which ends it where a commit takes
    /// the attacher out: members read of a revocation at different times.
    fn revoked(
        &self,
        ctx: &crate::endpoint::Ctx<'_>,
    ) -> Result<std::result::Result<Option<Timestamp>, Outcome>> {
        let attacher = self.attachment.attacher;
        crate::receive::verdict(crate::departure::revoked_at(ctx, attacher, self.device))
    }
    /// Whether no revocation had ended it at `at`. What was sequenced after the last this endpoint
    /// heard of revocations counts only while that is recent enough to act on.
    fn unrevoked(
        &self,
        ctx: &crate::endpoint::Ctx<'_>,
        space: SpaceId,
        at: Timestamp,
    ) -> Result<bool> {
        let heard = crate::facts::marks_in(ctx, space)?.revocation;
        if heard.is_none_or(|(_, heard)| heard < at)
            && crate::receive::verdict(crate::facts::require_fresh_in(ctx, space))?.is_err()
        {
            return Ok(false);
        }
        let revoked = self.revoked(ctx)?;
        Ok(revoked.is_ok_and(|ended| ended.is_none_or(|ended| at < ended)))
    }
    /// Whether the attacher, on the device that declared it, and the bridge are in the group.
    fn has_its_parties(&self, roster: &[DeviceCertificate]) -> bool {
        let attachment = &self.attachment;
        let mut members = roster.iter();
        members.any(|m| (m.principal, m.device) == (attachment.attacher, self.device))
            && roster.iter().any(|m| m.principal == attachment.bridge)
    }
}

fn row_key(space: SpaceId, registration: RegistrationId) -> Vec<u8> {
    [space.as_bytes().as_slice(), registration.as_bytes()].concat()
}

/// The attachments that are part of the state of `space`.
pub(crate) fn held(
    tx: &Tx<'_>,
    space: SpaceId,
) -> Result<BTreeMap<RegistrationId, HeldAttachment>> {
    let rows = tx.scan::<HeldAttachment>(ANNOUNCED, space.as_bytes())?;
    Ok(rows
        .into_iter()
        .map(|(_, row)| (row.attachment.registration, row))
        .collect())
}

/// The attachments of `space` that stand now: the space's state holds them, and this endpoint can tell
/// that no revocation it has read ended them before the space is told (PRD §4.7). Consent rests on
/// this, so one it cannot judge is left out.
pub(crate) fn standing(
    ctx: &crate::endpoint::Ctx<'_>,
    space: SpaceId,
) -> Result<Vec<HeldAttachment>> {
    let mut standing = Vec::new();
    for row in held(ctx.tx, space)?.into_values() {
        if row.stands(ctx.now) && matches!(row.revoked(ctx)?, Ok(None)) {
            standing.push(row);
        }
    }
    Ok(standing)
}

/// A bridge keeps only the fact of a secret (§7.11), even when reading history
/// after its attachment ended. A pair names its bridge in the membership lock.
pub(crate) fn check_secret_reader(ctx: &crate::endpoint::Ctx<'_>, space: SpaceId) -> Result<()> {
    let me = ctx.principal()?;
    if matches!(space::load(ctx.tx, space)?.policy.kind,
        space::SpaceKind::BridgedPair { bridge, .. } if bridge == me)
    {
        return Err(Outcome::NotVisible.into());
    }
    for table in [ANNOUNCED, PAST] {
        if ctx
            .tx
            .scan::<HeldAttachment>(table, space.as_bytes())?
            .iter()
            .any(|(_, row)| row.attachment.bridge == me)
        {
            return Err(Outcome::NotVisible.into());
        }
    }
    Ok(())
}

/// Whether `principal` is attached as a bridge to any space this device knows.
pub(crate) fn is_attached(ctx: &crate::endpoint::Ctx<'_>, principal: PrincipalId) -> Result<bool> {
    let rows = ctx.tx.scan::<HeldAttachment>(ANNOUNCED, &[])?;
    Ok(rows
        .iter()
        .any(|(_, row)| row.attachment.bridge == principal && row.stands(ctx.now)))
}

/// Whether `member` was let into `space` for an attachment that ended, by whatever ended it, while no
/// other stands for it (PRD §17.6). One that this endpoint cannot judge now may stand.
/// A person is taken out for no attachment.
pub(crate) fn ended_for(
    ctx: &crate::endpoint::Ctx<'_>,
    space: SpaceId,
    member: &DeviceCertificate,
) -> Result<bool> {
    let let_in = crate::let_in::of(
        ctx.tx,
        space,
        crate::chain::slot_of(ctx.tx, space, member)?,
        ctx.now,
    )?;
    let Some((registration, mut over)) =
        let_in.and_then(|let_in| Some((let_in.attachment?, let_in.over)))
    else {
        return Ok(false);
    };
    if crate::let_in::is_person(ctx, member.principal)? != Some(false) {
        return Ok(false);
    }
    let mut rows = ctx.tx.scan::<HeldAttachment>(ANNOUNCED, space.as_bytes())?;
    rows.extend(ctx.tx.scan(PAST, space.as_bytes())?);
    for (_, row) in rows {
        if row.attachment.bridge != member.principal {
            continue;
        }
        if row.stands(ctx.now) && !matches!(row.revoked(ctx)?, Ok(Some(_))) {
            return Ok(false);
        }
        over |= row.attachment.registration == registration;
    }
    Ok(over)
}

/// Check the attachments a newcomer was handed at `commit` as far as it can: whether the space
/// approved them is what a second holder confirms.
pub(crate) fn check_held(
    policy: &space::SpacePolicy,
    rows: &BTreeMap<RegistrationId, HeldAttachment>,
    roster: &[DeviceCertificate],
    commit: Seq,
) -> Result<()> {
    let sound = |(registration, row): (&RegistrationId, &HeldAttachment)| {
        row.attachment.registration == *registration
            && platform(&row.attachment.platform).is_ok()
            && row.begun <= commit
            && row
                .ended
                .map_or_else(|| row.has_its_parties(roster), |ended| ended <= commit)
    };
    if !rows.is_empty() && !matches!(policy.kind, space::SpaceKind::Group)
        || !rows.iter().all(sound)
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    Ok(())
}

/// Make `rows` the attachments of `space`, for a device that joined it at `commit`. What it kept
/// from an earlier stay and was not handed ended while it was away.
pub(crate) fn replace(
    tx: &Tx<'_>,
    space: SpaceId,
    commit: Seq,
    rows: &BTreeMap<RegistrationId, HeldAttachment>,
) -> Result<()> {
    for (registration, mut row) in held(tx, space)? {
        if !rows.contains_key(&registration) {
            row.ended = row.ended.or(Some(commit));
            tx.put(PAST, &row_key(space, registration), &row)?;
        }
    }
    restore(tx, space, rows)
}

/// Go back to `rows`, the attachments this device held in `space` before it judges the controls since
/// once more.
pub(crate) fn restore(
    tx: &Tx<'_>,
    space: SpaceId,
    rows: &BTreeMap<RegistrationId, HeldAttachment>,
) -> Result<()> {
    tx.delete_prefix(ANNOUNCED, space.as_bytes())?;
    for (registration, row) in rows {
        tx.put(ANNOUNCED, &row_key(space, *registration), row)?;
    }
    Ok(())
}

/// End the attachments that lost what they stand on in the item at `seq`, sequenced `at`, and take
/// the expired ones out of the state. A device readmitted with a fresh leaf ends nothing.
pub(crate) fn follow(
    ctx: &crate::endpoint::Ctx<'_>,
    space: SpaceId,
    roster: &[DeviceCertificate],
    (seq, at): (Seq, Timestamp),
) -> Result<()> {
    let policy = space::load(ctx.tx, space)?.policy;
    for (registration, mut row) in held(ctx.tx, space)? {
        let key = row_key(space, registration);
        if row.ended.is_none()
            && !(row.has_its_parties(roster) && policy.holds_at(row.attachment.attacher, OP, at))
        {
            row.ended = Some(seq);
            ctx.tx.put(ANNOUNCED, &key, &row)?;
        }
        if at >= row.attachment.expires {
            row.ended = row.ended.or(Some(seq));
            ctx.tx.delete(ANNOUNCED, &key)?;
            ctx.tx.put(PAST, &key, &row)?;
        }
    }
    Ok(())
}

/// Apply an announcement at its sequenced position and time. Like every state control it is judged
/// by itself and by the state alone, so no device set, revocation feed or clock of this endpoint is
/// asked (`crate::state_control`).
pub(crate) fn apply_announced(
    ctx: &crate::endpoint::Ctx<'_>,
    space: SpaceId,
    roster: &[DeviceCertificate],
    author: &Author,
    seq: Seq,
    bytes: &[u8],
) -> Result<()> {
    let record = space::load(ctx.tx, space)?;
    let BridgeAnnouncement {
        declaration,
        bridge,
        approved,
    } = rtk_codec::from_slice(bytes)?;
    let key = row_key(space, declaration.registration);
    let row = HeldAttachment {
        attachment: attachment_of(
            &declaration,
            bridge,
            approved.as_ref().map_or(0, |approved| approved.reach_bound),
        )?,
        device: declaration.device,
        begun: seq,
        ended: None,
    };
    if !matches!(record.policy.kind, space::SpaceKind::Group)
        || declaration.space != space
        || (declaration.registrant, declaration.device) != (author.principal, author.device)
        || bridge == author.principal
        || !row.has_its_parties(roster)
        || !record.policy.holds_at(author.principal, OP, ctx.now)
        || ctx.now >= declaration.expires
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if ctx.tx.exists(ANNOUNCED, &key)? {
        return Err(Outcome::CasConflict.into());
    }
    let approved = approved.ok_or(Outcome::CeremonyRequired)?;
    judge_in_space(
        ctx,
        &record,
        roster,
        &row.attachment,
        &approved.approval,
        Judgment::Record,
    )?;
    crate::let_in::announced(ctx.tx, space, roster, declaration.registration, bridge)?;
    crate::egress::attached(ctx, space, &row)?;
    ctx.tx.put(ANNOUNCED, &key, &row)
}

/// Whether the space approved `attachment`, as every member decides it: enough of its named approvers,
/// each a human, by the key their device has in the group, under a policy the space had, and
/// confirmed on a device of their own. What the announcement cannot prove is left to the attacher and
/// to the bridge ([`Endpoint::verify_bridge_approval`]): that such a device was not removed since, that
/// no agent can use it, and that the person was shown the right words.
fn judge_in_space(
    ctx: &crate::endpoint::Ctx<'_>,
    record: &SpaceRecord,
    roster: &[DeviceCertificate],
    attachment: &BridgeAttachment,
    standing: &StandingApproval,
    judgment: Judgment,
) -> Result<()> {
    if standing.generation > record.policy.generation {
        return Err(Outcome::PolicyDenied.into());
    }
    let args = attachment.args()?;
    let schema = rtk_policy::OperationRegistry::core()
        .resolve(OP)
        .args_schema_id;
    let mut candidates = Vec::new();
    let mut asked = None;
    for carried in &standing.approvals {
        // An approver that is not in the group any more does not count, nor one that is no human.
        let Ok(signer) = Author::of(
            roster,
            carried.approval.statement.approver_principal,
            carried.device,
        ) else {
            continue;
        };
        let Some(devices) =
            crate::facts::human_devices_shown(ctx, signer.principal, &carried.devices, ctx.now)?
        else {
            continue;
        };
        verify_posture(ctx, carried, signer.principal, ctx.now, judgment)?;
        let confirmed = match &carried.ceremony {
            Some(evidence) => approval::confirmed_by(
                ctx,
                evidence,
                &carried.approval,
                &devices,
                &schema,
                &args,
                ctx.now,
            )?,
            None => None,
        };
        // The scope says in words what the arguments say already. Those words are the attacher's
        // build's, so only its bounds are compared.
        let separation = confirmed.map(|(separation, scope)| {
            if matches!(&scope, ApprovalScope::Standing { reach_bound, expiry, .. }
                if (*reach_bound, *expiry) == (attachment.reach_bound, attachment.expires))
            {
                asked.get_or_insert(scope);
            }
            separation
        });
        candidates.push(rtk_delivery::ApprovalCandidate {
            approval: carried.approval.clone(),
            key: *signer.key(),
            principal: signer.principal,
            bridge_asserted: false,
            standing_fresh: true,
            ceremony_confirmed: separation.is_some(),
            separation: separation.unwrap_or(rtk_types::ControllerSeparation::Cc3),
            human: true,
        });
    }
    let context = rtk_delivery::ApprovalContext {
        space: record.space,
        policy_generation: standing.generation,
        op: OP.into(),
        scope: asked.unwrap_or_else(|| attachment.scope(record.space)),
        args,
        request: attachment.request_id(),
        request_generation: ceremony::REQUEST_GENERATION,
        threshold: record.policy.approval_threshold.max(1),
        named_approvers: approval::named_approvers(record, &attachment.excluded(), ctx.now),
        authority: Ok(()),
        human_required: true,
    };
    rtk_delivery::ApprovalBook::default().evaluate(&context, &candidates, ctx.now)?;
    Ok(())
}

/// Apply the end of an attachment, by the word of the member that made it or of one who could have.
pub(crate) fn apply_detached(
    ctx: &crate::endpoint::Ctx<'_>,
    space: SpaceId,
    author: &Author,
    seq: Seq,
    bytes: &[u8],
) -> Result<()> {
    let registration: RegistrationId = rtk_codec::from_slice(bytes)?;
    let key = row_key(space, registration);
    let mut row: HeldAttachment = ctx.tx.get(ANNOUNCED, &key)?.ok_or(Outcome::NotFound)?;
    let policy = space::load(ctx.tx, space)?.policy;
    if row.attachment.attacher != author.principal
        && ![OP, "space:admin"]
            .iter()
            .any(|right| policy.holds_at(author.principal, right, ctx.now))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    // The first of what ended it counts, in whatever order they reach this member.
    if row.ended.is_none_or(|ended| seq < ended) {
        row.ended = Some(seq);
        ctx.tx.put(ANNOUNCED, &key, &row)?;
    }
    Ok(())
}

// The last position already received when both journals were checked. A later
// negative answer has no trustworthy timestamp and cannot rewrite that history.
const CHECKED: &str = "bridge-attribution-through";
const EXTERNAL: &str = "last-external-message";

pub(crate) fn note_external(tx: &Tx<'_>, message: MessageRef) -> Result<()> {
    tx.put(EXTERNAL, message.space.as_bytes(), &message.seq)
}

fn checked(tx: &Tx<'_>, space: SpaceId, row: &HeldAttachment) -> Result<Seq> {
    let key = row_key(space, row.attachment.registration);
    Ok(tx.get::<Seq>(CHECKED, &key)?.unwrap_or(row.begun))
}

impl crate::BrokerClient {
    /// Check the identity and registration journals for attribution (§4.7, §17.6).
    /// Until checked, a new external message carries only the sending member's word.
    /// A broker refusal never authorizes a membership change.
    pub async fn confirm_bridge_messages(&self, space: SpaceId) -> Result<()> {
        // One slow registration must not hold up a read or the daemon's consent pass indefinitely.
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.check_attributions(space),
        )
        .await
        .map_err(|_| SdkError::Outcome(Outcome::TimedOut))?
    }

    async fn check_attributions(&self, space: SpaceId) -> Result<()> {
        let (through, rows) = self
            .endpoint
            .run(move |ctx| {
                let mut due = Vec::new();
                let Some(through) = ctx.tx.get::<Seq>(EXTERNAL, space.as_bytes())? else {
                    return Ok((Seq(0), due));
                };
                if space::load(ctx.tx, space)?.is_operational() {
                    for row in standing(ctx, space)? {
                        if checked(ctx.tx, space, &row)? < through {
                            due.push(row);
                        }
                    }
                }
                Ok((through, due))
            })
            .await?;
        let mut failure = None;
        for row in rows {
            if let Err(error) = self.confirm_attachment(space, through, row).await {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    async fn confirm_attachment(
        &self,
        space: SpaceId,
        through: Seq,
        row: HeldAttachment,
    ) -> Result<()> {
        let attacher = row.attachment.attacher;
        let registration = row.attachment.registration;
        let status: rtk_broker::wire::BridgeStatus = self
            .request(
                &rtk_broker::wire::BridgeGet {
                    space,
                    registration,
                    device: row.device,
                },
                std::time::Duration::from_secs(5),
            )
            .await?;
        if status.removed
            || status.registrant != attacher
            || !self
                .endpoint
                .attacher_current(self, attacher, space)
                .await?
        {
            return Ok(());
        }
        self.endpoint
            .run(move |ctx| {
                let key = row_key(space, registration);
                if ctx.tx.get::<HeldAttachment>(ANNOUNCED, &key)?.as_ref() == Some(&row)
                    && checked(ctx.tx, space, &row)? < through
                {
                    ctx.tx.put(CHECKED, &key, &through)?;
                }
                Ok(())
            })
            .await
    }
}

/// Whether `principal` was, where `message` was sequenced `at`, a bridge attached to its space for
/// `platform` (PRD §17.6), or is the bridge its own membership lock names (§6.11). A member that is
/// neither speaks for no platform, whatever its messages look like, and a bridge before its
/// attachment and after it is a member like any other. The attachment ends with a revocation of its
/// attacher (§4.7), also before the space has taken the attacher out.
pub(crate) fn is_bridge(
    ctx: &crate::endpoint::Ctx<'_>,
    message: MessageRef,
    principal: PrincipalId,
    platform: &str,
    at: Timestamp,
) -> Result<bool> {
    let space = message.space;
    let record = space::load(ctx.tx, space)?;
    if let space::SpaceKind::BridgedPair { bridge, .. } = &record.policy.kind {
        return Ok(*bridge == principal);
    }
    let mut rows = ctx.tx.scan::<HeldAttachment>(ANNOUNCED, space.as_bytes())?;
    rows.extend(ctx.tx.scan(PAST, space.as_bytes())?);
    for (_, row) in &rows {
        if row.attachment.bridge == principal
            && row.attachment.platform == platform
            && row.covers(message, at)
            && message.seq <= checked(ctx.tx, space, row)?
            && row.unrevoked(ctx, record.space, at)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Clone, Copy)]
enum Judgment {
    /// Decide whether to attach or carry anything, with current journal standing.
    Act,
    /// Record the sequenced decision, including on a device still catching up.
    Record,
}

/// What the approver's org declared of the device that confirmed, as it came with the approval. Every
/// member judges it alike.
fn shown_posture(
    ctx: &crate::endpoint::Ctx<'_>,
    carried: &Carried,
    principal: PrincipalId,
    at: Timestamp,
) -> Result<crate::MemberPosture> {
    let evidence = carried.ceremony.as_ref().ok_or(Outcome::CeremonyRequired)?;
    let device = evidence.confirmation.statement.device;
    let signed = carried
        .posture
        .as_ref()
        .ok_or(Outcome::SeparationRequired)?;
    let posture = crate::posture::presented(ctx, signed, (principal, device), at)?;
    if posture.declaration.controller_separation == rtk_types::ControllerSeparation::Cc3 {
        return Err(Outcome::SeparationRequired.into());
    }
    Ok(posture)
}

/// The same, with what this endpoint itself knows of the approver's devices. Members know different
/// things of them, so this decides nothing that the space's state follows from.
fn verify_posture(
    ctx: &crate::endpoint::Ctx<'_>,
    carried: &Carried,
    principal: PrincipalId,
    at: Timestamp,
    judgment: Judgment,
) -> Result<()> {
    let evidence = carried.ceremony.as_ref().ok_or(Outcome::CeremonyRequired)?;
    let device = evidence.confirmation.statement.device;
    let posture = shown_posture(ctx, carried, principal, at)?;
    // A chain supplied by the attacher cannot override a removal or
    // rotation already known to whoever acts on it.
    if matches!(judgment, Judgment::Act)
        && let Some(facts) = crate::facts::load(ctx.tx, principal)?
    {
        let local = facts.device_set_with_trust(ctx.tx, at, &ctx.inner.trust)?;
        if let Some(known) = local.device(device)
            && (!known.is_active() || evidence.confirmation.verify(&known.current_key()).is_err())
        {
            return Err(Outcome::SeparationRequired.into());
        }
    }
    if matches!(judgment, Judgment::Record)
        && let Some(issued) = &posture.issued
    {
        // A newcomer can receive the announcement before its first journal page.
        // The authority names exactly the keys this device held apart from agents.
        // Bind that statement to the signer and the declaration it accompanied.
        let root = crate::trust::issuing_root(
            ctx.tx,
            &ctx.inner.trust,
            issued.authority.org,
            &issued.authority,
        )?;
        let named = rtk_identity::NamedDevice::verify(
            issued.named.as_ref().ok_or(Outcome::SeparationRequired)?,
            &issued.authority,
            &root,
            at,
        )?;
        if named.kind != Some(rtk_proto::PrincipalKind::Human)
            || (named.principal, named.device) != (principal, device)
            || (named.at, named.expires) != (posture.at, posture.expires)
            || named.controller_set.as_ref() != Some(&issued.controller_set)
            || !posture
                .controllers
                .iter()
                .zip(&issued.basis)
                .any(|(location, basis)| {
                    *basis == rtk_identity::CustodyBasis::OwnDevice
                        && issued.controller_set.keys().contains(&location.key)
                        && named.controllers.contains(&location.key)
                })
            || evidence.confirmation.verify(&named.key).is_err()
        {
            return Err(Outcome::SeparationRequired.into());
        }
        return Ok(());
    }
    crate::ceremony::check_separation(ctx, &posture)
}

fn carry(
    ctx: &crate::endpoint::Ctx<'_>,
    generation: Generation,
    held: Vec<Held>,
    counted: &BTreeSet<rtk_proto::ApprovalDigest>,
) -> Result<StandingApproval> {
    let mut approvals = Vec::new();
    for (approval, ceremony) in held {
        if !counted.contains(&approval.approval.digest()?) {
            continue;
        }
        let approver = crate::facts::load(ctx.tx, approval.principal)?
            .ok_or_else(|| crate::store::missing("approver"))?;
        approvals.push(Carried {
            approval: approval.approval,
            device: approval.device,
            posture: match &ceremony {
                Some(evidence) => crate::posture::signed(
                    ctx.tx,
                    &ctx.inner.trust,
                    (approval.principal, evidence.confirmation.statement.device),
                    ctx.now,
                )?,
                None => None,
            },
            ceremony,
            devices: approver.device_history(),
        });
    }
    Ok(StandingApproval {
        generation,
        approvals,
    })
}
