//! A closed frontend grammar. Domain decisions and secret projections belong to the SDK.
use rtk_identity::EnrollmentTicket;
use rtk_policy::TemplateDocument;
use rtk_proto::{DeviceCertificate, Signed};
use rtk_sdk::{
    DirectSpace, Endpoint, Identity, Invitation, JoinDecision, JoinOffer, OutboxId,
    PendingAdmission, SdkError, SpaceKind, Welcome,
};
use rtk_types::{MessageRef, Outcome, PrincipalId, ProposalId, SpaceId, ThreadId};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::handles::{self, Resource};

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) enum Request {
    Device {},
    EnrollmentProof {
        ticket: EnrollmentTicket,
        token: u64,
    },
    CertifyDevice {
        certificate: DeviceCertificate,
    },
    Enroll {
        identity: Box<Identity>,
    },
    Identity {},
    Spaces {},
    OpenSpace {
        space: SpaceId,
    },
    CreateSpace {
        template: TemplateDocument,
        kind: SpaceKind,
    },
    OpenDirect {
        template: TemplateDocument,
        peer: PrincipalId,
        new: bool,
        note: Option<String>,
    },
    CreateThread {
        space: SpaceId,
        title: String,
    },
    Invite {
        space: SpaceId,
        invitee: PrincipalId,
    },
    ConsiderInvitation {
        invitation: Box<Signed<Invitation>>,
    },
    Admit {
        offer: Box<JoinOffer>,
    },
    Welcome {
        space: SpaceId,
        admission_data: OutboxId,
        commit: OutboxId,
    },
    AcceptWelcome {
        welcome: Box<Welcome>,
    },
    Send {
        space: SpaceId,
        thread: ThreadId,
        text: String,
    },
    OutboxStatus {
        id: OutboxId,
    },
    SentRef {
        id: OutboxId,
    },
    Inbox {
        #[serde(default)]
        limit: Option<u32>,
        #[serde(default)]
        after: Option<MessageRef>,
    },
    Receive {
        message: MessageRef,
    },
    Acknowledge {
        message: MessageRef,
    },
    Proposal {
        id: ProposalId,
    },
    Pair {},
}

pub(crate) async fn execute(
    endpoint: &Endpoint,
    request: Request,
) -> Result<(Value, Option<Outcome>), SdkError> {
    let result = match request {
        Request::Device {} => {
            json!({"device":endpoint.device(), "public_key":endpoint.device_key()})
        }
        Request::EnrollmentProof { ticket, token } => {
            let resource = handles::get(token)?;
            let Resource::Token(token) = &*resource else {
                return Err(Outcome::Malformed.into());
            };
            json!(endpoint.enrollment_proof(&ticket, token)?)
        }
        Request::CertifyDevice { certificate } => {
            json!(endpoint.certify_device(certificate).await?)
        }
        Request::Enroll { identity } => {
            endpoint.install_identity(*identity).await?;
            Value::Null
        }
        Request::Identity {} => json!(endpoint.identity().await?),
        Request::Spaces {} => json!(endpoint.spaces().await?),
        Request::OpenSpace { space } => {
            let info = endpoint.space_info(space).await?;
            json!({"space":info.space, "kind":info.kind, "template":info.template, "label":info.label,
                "discoverability":info.discoverability, "confidentiality":info.confidentiality,
                "state":info.state, "epoch":info.epoch, "members":info.members, "devices":info.devices,
                "policy_generation":info.policy_generation, "main_thread":info.main_thread, "cursor":info.cursor})
        }
        Request::CreateSpace { template, kind } => {
            json!(endpoint.create_space(template, kind).await?)
        }
        Request::OpenDirect {
            template,
            peer,
            new,
            note,
        } => match endpoint.open_direct(template, peer, new, note).await? {
            DirectSpace::Existing(space) => json!({"state":"existing", "space":space}),
            DirectSpace::Proposed { space, invitation } => {
                json!({"state":"proposed", "space":space, "invitation":invitation})
            }
        },
        Request::CreateThread { space, title } => {
            json!(endpoint.create_thread(space, title).await?)
        }
        Request::Invite { space, invitee } => json!(endpoint.invite(space, invitee).await?),
        Request::ConsiderInvitation { invitation } => {
            match endpoint.consider_invitation(*invitation).await? {
                JoinDecision::Offer(offer) => json!({"state":"offer", "offer":offer}),
                JoinDecision::Held { until } => json!({"state":"held", "until":until}),
                JoinDecision::Declined => return Err(Outcome::DeclinedByRecipientPolicy.into()),
            }
        }
        Request::Admit { offer } => {
            let pending = endpoint.admit(*offer).await?;
            json!({"space":pending.space, "admission_data":pending.admission_data, "commit":pending.commit})
        }
        Request::Welcome {
            space,
            admission_data,
            commit,
        } => json!(
            endpoint
                .welcome(PendingAdmission {
                    space,
                    admission_data,
                    commit
                })
                .await?
        ),
        Request::AcceptWelcome { welcome } => json!(endpoint.accept_welcome(*welcome).await?),
        Request::Send {
            space,
            thread,
            text,
        } => {
            return Ok((
                json!(endpoint.send_text(space, thread, text).await?),
                Some(Outcome::DurablyQueued),
            ));
        }
        Request::OutboxStatus { id } => json!(endpoint.outbox_status(id).await?),
        Request::SentRef { id } => json!(endpoint.sent_ref(id).await?),
        Request::Inbox { limit, after } => {
            let limit = limit.unwrap_or(rtk_api::dto::MAX_PAGE_ITEMS);
            if !(1..=rtk_api::dto::MAX_PAGE_ITEMS).contains(&limit) {
                return Err(Outcome::Malformed.into());
            }
            let entries = endpoint
                .inbox()
                .await?
                .into_iter()
                .filter(|entry| {
                    after.is_none_or(|cursor| {
                        (entry.message.space, entry.message.seq) > (cursor.space, cursor.seq)
                    })
                })
                .take(limit as usize)
                .collect::<Vec<_>>();
            json!(entries)
        }
        Request::Receive { message } => {
            // body() enforces retention and removes secret envelopes, policy and attachment keys.
            let body = endpoint.body(message).await?;
            // Opaque domain controls can contain key-distribution artifacts. A frontend
            // sees their kind, never their internal bytes.
            let payload = match body.payload {
                rtk_proto::Payload::Control(control) => render_control(control)?,
                rtk_proto::Payload::Secret(secret) => json!({"secret":{"handle":secret.handle}}),
                other => json!(other),
            };
            let reply = body.reply.map(|reply| match reply {
                rtk_sdk::ReplyState::Resolved(quote) => {
                    json!({"state":"resolved", "quote":quote.map(render_quote)})
                }
                rtk_sdk::ReplyState::TargetUnavailable(quote) => {
                    json!({"state":"target-unavailable", "quote":quote.map(render_quote)})
                }
                rtk_sdk::ReplyState::TargetBurned => json!({"state":"target-burned"}),
                rtk_sdk::ReplyState::TargetMismatch => json!({"state":"target-mismatch"}),
            });
            let reply_meta = body.reply_meta.map(|meta| json!({"cross_thread":meta.cross_thread, "depth":meta.depth, "depth_verified":meta.depth_verified}));
            json!({"payload":payload, "attachments":body.attachments, "reply_to":body.reply_to,
                "reply":reply, "reply_meta":reply_meta, "reply_depth":body.reply_depth,
                "mentions":body.mentions, "refs":body.refs})
        }
        Request::Acknowledge { message } => {
            endpoint.acknowledge(message).await?;
            Value::Null
        }
        Request::Proposal { id } => {
            let rendered = endpoint.proposal(id).await?;
            json!({"proposal":rendered.proposal, "text":rendered.text, "digest":rendered.digest})
        }
        Request::Pair {} => {
            endpoint.pair()?;
            Value::Null
        }
    };
    Ok((result, None))
}

fn render_control(control: rtk_proto::ControlPayload) -> Result<Value, SdkError> {
    let value = match control {
        rtk_proto::ControlPayload::Cancel { request } => {
            json!({"control":{"kind":"cancel", "request":request}})
        }
        rtk_proto::ControlPayload::Andon {
            scope,
            control,
            raised,
        } => json!({
            "control": {
                "kind":"andon",
                "scope":scope,
                "control":control,
                "raised":raised
            }
        }),
        rtk_proto::ControlPayload::Attempt(record) => {
            json!({"control":{"kind":"attempt", "record":record}})
        }
        rtk_proto::ControlPayload::OutcomeDetails {
            attempt_id,
            details,
        } => json!({
            "control": {
                "kind":"outcome-details",
                "attempt_id":attempt_id,
                "details":details
            }
        }),
        rtk_proto::ControlPayload::Domain { name, .. } => {
            json!({"control":{"kind":"domain", "name":name}})
        }
    };
    Ok(value)
}

fn render_quote(quote: rtk_sdk::Quoted) -> Value {
    match quote {
        rtk_sdk::Quoted::Verified(text) => json!({"state":"verified", "text":text}),
        rtk_sdk::Quoted::Unverified(text) => json!({"state":"unverified-quote", "text":text}),
        rtk_sdk::Quoted::Hidden(outcome) => json!({"state":"hidden", "outcome":outcome}),
    }
}
