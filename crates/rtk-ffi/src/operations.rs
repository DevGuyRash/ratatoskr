//! A closed frontend grammar. Domain decisions and secret projections belong to the SDK.
use rtk_api::dto::MessageStateView;
use rtk_identity::EnrollmentTicket;
use rtk_policy::TemplateDocument;
use rtk_proto::{DeviceCertificate, Signed};
use rtk_sdk::{
    BrokerClient, DirectSpace, Endpoint, Identity, Invitation, JoinDecision, JoinOffer, OutboxId,
    PendingAdmission, PushPlatform, PushStatus, SdkError, SealedBodyView, SpaceKind, Welcome,
};
use rtk_types::{MessageRef, Outcome, PrincipalId, ProposalId, SpaceId, ThreadId};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::handles::{self, Resource};

macro_rules! object {
    ($($key:literal => $value:expr),* $(,)?) => {{
        let mut object = serde_json::Map::new();
        $(
            object.insert(
                $key.to_owned(),
                serde_json::to_value(&$value).map_err(|_| Outcome::Failed)?,
            );
        )*
        Value::Object(object)
    }};
}

fn encoded<T: Serialize>(value: T) -> Result<Value, SdkError> {
    serde_json::to_value(value).map_err(|_| Outcome::Failed.into())
}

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
    TakeView {
        message: MessageRef,
    },
    Acknowledge {
        message: MessageRef,
    },
    Proposal {
        id: ProposalId,
    },
    RegisterPush {
        platform: PushPlatform,
        token: String,
    },
    WithdrawPush {},
    PushStatus {},
    ReceivePushPing {},
    Pair {},
}

pub(crate) async fn execute(
    endpoint: &Endpoint,
    broker: Option<&BrokerClient>,
    request: Request,
) -> Result<(Value, Option<Outcome>), SdkError> {
    let result = match request {
        Request::Device {} => object! {
            "device" => endpoint.device(),
            "public_key" => endpoint.device_key(),
        },
        Request::EnrollmentProof { ticket, token } => {
            let resource = handles::get(token)?;
            let Resource::Token(token) = &*resource else {
                return Err(Outcome::Malformed.into());
            };
            encoded(endpoint.enrollment_proof(&ticket, token)?)?
        }
        Request::CertifyDevice { certificate } => {
            encoded(endpoint.certify_device(certificate).await?)?
        }
        Request::Enroll { identity } => {
            endpoint.install_identity(*identity).await?;
            Value::Null
        }
        Request::Identity {} => encoded(endpoint.identity().await?)?,
        Request::Spaces {} => encoded(endpoint.spaces().await?)?,
        Request::OpenSpace { space } => {
            let info = endpoint.space_info(space).await?;
            object! {
                "space" => info.space,
                "kind" => info.kind,
                "template" => info.template,
                "label" => info.label,
                "discoverability" => info.discoverability,
                "confidentiality" => info.confidentiality,
                "state" => info.state,
                "epoch" => info.epoch,
                "members" => info.members,
                "devices" => info.devices,
                "policy_generation" => info.policy_generation,
                "main_thread" => info.main_thread,
                "cursor" => info.cursor,
            }
        }
        Request::CreateSpace { template, kind } => {
            encoded(endpoint.create_space(template, kind).await?)?
        }
        Request::OpenDirect {
            template,
            peer,
            new,
            note,
        } => match endpoint.open_direct(template, peer, new, note).await? {
            DirectSpace::Existing(space) => object! {"state" => "existing", "space" => space},
            DirectSpace::Proposed { space, invitation } => object! {
                "state" => "proposed",
                "space" => space,
                "invitation" => invitation,
            },
        },
        Request::CreateThread { space, title } => {
            encoded(endpoint.create_thread(space, title).await?)?
        }
        Request::Invite { space, invitee } => encoded(endpoint.invite(space, invitee).await?)?,
        Request::ConsiderInvitation { invitation } => {
            match endpoint.consider_invitation(*invitation).await? {
                JoinDecision::Offer(offer) => object! {"state" => "offer", "offer" => offer},
                JoinDecision::Held { until } => object! {"state" => "held", "until" => until},
                JoinDecision::Declined => return Err(Outcome::DeclinedByRecipientPolicy.into()),
            }
        }
        Request::Admit { offer } => {
            if let Some(client) = broker {
                let invitation = &offer.invitation.statement;
                endpoint
                    .prepare_introductions(client, None, invitation.space, invitation.invitee)
                    .await?;
            }
            let pending = endpoint.admit(*offer).await?;
            object! {
                "space" => pending.space,
                "admission_data" => pending.admission_data,
                "commit" => pending.commit,
            }
        }
        Request::Welcome {
            space,
            admission_data,
            commit,
        } => encoded(
            endpoint
                .welcome(PendingAdmission {
                    space,
                    admission_data,
                    commit,
                })
                .await?,
        )?,
        Request::AcceptWelcome { welcome } => {
            if welcome.stored.is_some() {
                endpoint
                    .meet_members(&welcome, broker.ok_or(Outcome::TargetUnavailable)?, None)
                    .await?;
            }
            encoded(endpoint.accept_welcome(*welcome).await?)?
        }
        Request::Send {
            space,
            thread,
            text,
        } => {
            return Ok((
                encoded(endpoint.send_text(space, thread, text).await?)?,
                Some(Outcome::DurablyQueued),
            ));
        }
        Request::OutboxStatus { id } => encoded(endpoint.outbox_status(id).await?)?,
        Request::SentRef { id } => encoded(endpoint.sent_ref(id).await?)?,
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
            encoded(entries)?
        }
        Request::Receive { message } => {
            match endpoint.counted_view(message).await? {
                // body() enforces retention and removes secret envelopes, policy and attachment
                // keys.
                None => render_body(endpoint.body(message).await?)?,
                Some(MessageStateView::ViewConsumedUnconfirmed) => {
                    return Err(Outcome::ViewConsumedUnconfirmed.into());
                }
                // Reading ahead must not spend a view: only `take-view` does.
                Some(state) => object! {"state" => state},
            }
        }
        Request::TakeView { message } => match endpoint.counted_view(message).await? {
            None => render_body(endpoint.body(message).await?)?,
            Some(MessageStateView::ViewConsumedUnconfirmed) => {
                return Err(Outcome::ViewConsumedUnconfirmed.into());
            }
            Some(MessageStateView::OfflineStale) => return Err(Outcome::OfflineStale.into()),
            Some(_) => {
                // Another device of this person holds it too, or it has files: the broker counts.
                if endpoint.view_shared(message).await? {
                    broker
                        .ok_or(Outcome::TargetUnavailable)?
                        .claim_view(message)
                        .await?;
                }
                render_body(endpoint.take_body(message).await?)?
            }
        },
        Request::RegisterPush { platform, token } => {
            endpoint.register_push(platform, token.into_bytes()).await?;
            Value::Null
        }
        Request::WithdrawPush {} => {
            endpoint.withdraw_push().await?;
            Value::Null
        }
        Request::ReceivePushPing {} => {
            let decision = match broker {
                Some(client) => {
                    client
                        .receive_push_ping(std::time::Duration::from_secs(30))
                        .await?
                }
                None => endpoint.admit_push_ping().await?,
            };
            let state = match decision {
                rtk_sdk::PingDecision::RateLimited => "rate-limited",
                rtk_sdk::PingDecision::Fetch if broker.is_some() => "fetched",
                rtk_sdk::PingDecision::Fetch => "connect",
            };
            object! { "state" => state }
        }
        Request::PushStatus {} => match endpoint.push_status().await? {
            PushStatus::Absent => object! { "state" => "absent" },
            PushStatus::Pending(platform) => {
                object! { "state" => "pending", "platform" => platform }
            }
            PushStatus::Registered(platform) => {
                object! { "state" => "registered", "platform" => platform }
            }
            PushStatus::Refused(platform, outcome) => {
                object! { "state" => "refused", "platform" => platform, "outcome" => outcome }
            }
        },
        Request::Acknowledge { message } => {
            endpoint.acknowledge(message).await?;
            Value::Null
        }
        Request::Proposal { id } => {
            let rendered = endpoint.proposal(id).await?;
            object! {
                "proposal" => rendered.proposal,
                "text" => rendered.text,
                "digest" => rendered.digest,
            }
        }
        Request::Pair {} => {
            endpoint.pair()?;
            Value::Null
        }
    };
    Ok((result, None))
}

fn render_body(body: SealedBodyView) -> Result<Value, SdkError> {
    // Opaque domain controls can contain key-distribution artifacts. A frontend
    // sees their kind, never their internal bytes.
    let payload = match body.payload {
        rtk_proto::Payload::Control(control) => render_control(control)?,
        rtk_proto::Payload::Secret(secret) => {
            object! {"secret" => object! {"handle" => secret.handle}}
        }
        other => encoded(other)?,
    };
    let reply = body
        .reply
        .map(|reply| -> Result<Value, SdkError> {
            match reply {
                rtk_sdk::ReplyState::Resolved(quote) => Ok(object! {
                    "state" => "resolved",
                    "quote" => quote.map(render_quote).transpose()?,
                }),
                rtk_sdk::ReplyState::TargetUnavailable(quote) => Ok(object! {
                    "state" => "target-unavailable",
                    "quote" => quote.map(render_quote).transpose()?,
                }),
                rtk_sdk::ReplyState::TargetBurned => Ok(object! {"state" => "target-burned"}),
                rtk_sdk::ReplyState::TargetMismatch => Ok(object! {"state" => "target-mismatch"}),
            }
        })
        .transpose()?;
    let reply_meta = if let Some(meta) = body.reply_meta {
        Some(object! {
            "cross_thread" => meta.cross_thread,
            "depth" => meta.depth,
            "depth_verified" => meta.depth_verified,
        })
    } else {
        None
    };
    let mut value = object! {
        "payload" => payload,
        "shared" => body.shared.map(|shared| rtk_api::dto::SharedFrom {
            original: shared.original,
            author: shared.author,
            sent_at: shared.sent_at,
            author_verified: shared.author_verified,
        }),
        "lineage" => body.lineage,
        "burn_label" => body.burn_label,
        "attachments" => body.attachments,
        "reply_to" => body.reply_to,
        "reply" => reply,
        "reply_meta" => reply_meta,
        "reply_depth" => body.reply_depth,
        "mentions" => body.mentions,
        "refs" => body.refs,
    };
    if body.offline_stale {
        value["state"] = encoded(MessageStateView::OfflineStale)?;
    }
    Ok(value)
}

fn render_control(control: rtk_proto::ControlPayload) -> Result<Value, SdkError> {
    let value = match control {
        rtk_proto::ControlPayload::Cancel { request } => object! {
            "control" => object! {"kind" => "cancel", "request" => request}
        },
        rtk_proto::ControlPayload::Andon {
            scope,
            control,
            raised,
        } => object! {
            "control" => object! {
                "kind" => "andon",
                "scope" => scope,
                "control" => control,
                "raised" => raised,
            }
        },
        rtk_proto::ControlPayload::Attempt(record) => object! {
            "control" => object! {"kind" => "attempt", "record" => record}
        },
        rtk_proto::ControlPayload::OutcomeDetails {
            attempt_id,
            details,
        } => object! {
            "control" => object! {
                "kind" => "outcome-details",
                "attempt_id" => attempt_id,
                "details" => details,
            }
        },
        rtk_proto::ControlPayload::Domain { name, .. } => object! {
            "control" => object! {"kind" => "domain", "name" => name}
        },
    };
    Ok(value)
}

fn render_quote(quote: rtk_sdk::Quoted) -> Result<Value, SdkError> {
    match quote {
        rtk_sdk::Quoted::Verified(text) => Ok(object! {"state" => "verified", "text" => text}),
        rtk_sdk::Quoted::Unverified(text) => {
            Ok(object! {"state" => "unverified-quote", "text" => text})
        }
        rtk_sdk::Quoted::Hidden(outcome) => Ok(object! {"state" => "hidden", "outcome" => outcome}),
    }
}
