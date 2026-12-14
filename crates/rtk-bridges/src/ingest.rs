//! Authenticated provider bytes → data-only SDK handoff (I1–I3). No inbound command executes.
use crate::error::{malformed, mapped};
use crate::identity::{Account, Identities, Operation};
use crate::store::{BridgeStore, check_id};
use crate::{Error, Platform, Result};
use rtk_crypto::{ComputePool, SigningKey};
use rtk_proto::Signed;
#[cfg(feature = "slack")]
use rtk_types::SecretHandleId;
use rtk_types::{Outcome, PrincipalId, RegistrationId, Timestamp};
use rtk_webhooks::signing::MacAdapter;
#[cfg(feature = "slack")]
use rtk_webhooks::signing::MacInput;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use zeroize::Zeroizing;

pub const MAX_EVENT: usize = 256 * 1024;
pub enum Verifier {
    #[cfg(feature = "slack")]
    Slack {
        signing_secret: SecretHandleId,
    },
    #[cfg(feature = "github")]
    Github {
        registration: Box<rtk_webhooks::ingest::IngestRegistration>,
    },
    #[cfg(feature = "discord")]
    Discord {
        key: [u8; 32],
    },
    #[cfg(feature = "sms")]
    Telnyx {
        registration: Box<rtk_webhooks::ingest::IngestRegistration>,
    },
    #[cfg(feature = "teams")]
    Teams(TeamsKeys),
    Unavailable,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Trust {
    BridgeAsserted,
    Linked {
        principal: PrincipalId,
        via: String,
        on_behalf_of: PrincipalId,
    },
    MemberVerified {
        principal: PrincipalId,
    },
}
#[derive(Clone, Serialize, Deserialize)]
pub struct InboundMessage {
    pub account: Account,
    /// Provider conversation identifier. This is the bridged target, separate from the
    /// thread identifier so Slack replies remain scoped to their channel.
    #[serde(default)]
    pub channel: String,
    pub thread: String,
    pub text: String,
    pub operation: Option<Operation>,
    pub trust: Trust,
    /// URLs are untrusted data. The attachment assembler fetches through rtk-net and calls
    /// Endpoint::prepare_attachment; URLs are never directly injected into a native command.
    pub attachment_urls: Vec<String>,
    /// Per-attachment omissions; the human's text remains available.
    #[serde(default)]
    pub attachment_refusals: Vec<AttachmentRefusal>,
    /// Linked Slack accounts only; offsets refer to this message's text.
    #[serde(default)]
    pub mentions: Vec<rtk_proto::Mention>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct AttachmentRefusal {
    pub index: usize,
    pub reason: Outcome,
}
impl InboundMessage {
    fn encoded(&self) -> Result<(Vec<u8>, Vec<rtk_proto::Mention>)> {
        let content = serde_json::to_vec(self).map_err(malformed)?;
        let marker = b"\"text\":\"";
        let offset = content
            .windows(marker.len())
            .position(|part| part == marker)
            .ok_or(Error(Outcome::Malformed))?
            + marker.len();
        let mut mentions = self.mentions.clone();
        for mention in &mut mentions {
            let prefix = self
                .text
                .get(..mention.start as usize)
                .ok_or(Error(Outcome::Malformed))?;
            let through = self
                .text
                .get(..mention.end as usize)
                .ok_or(Error(Outcome::Malformed))?;
            mention.start =
                u32::try_from(offset + serde_json::to_string(prefix).map_err(malformed)?.len() - 2)
                    .map_err(malformed)?;
            mention.end = u32::try_from(
                offset + serde_json::to_string(through).map_err(malformed)?.len() - 2,
            )
            .map_err(malformed)?;
        }
        Ok((content, mentions))
    }
}
/// Construction is private: neither an HTTP route nor a test can mark unsigned bytes valid.
pub struct VerifiedEvent {
    platform: Platform,
    source: String,
    id: String,
    post: String,
    body: Zeroizing<Vec<u8>>,
}
impl VerifiedEvent {
    /// Authenticated file metadata. Binary content is fetched separately through custody
    /// and re-encrypted with the SDK; platform URLs never become native attachment keys.
    pub fn files(&self) -> Result<Vec<Result<IncomingFile>>> {
        let json = if self.platform == Platform::Slack {
            slack_json(&self.body)?
        } else {
            serde_json::from_slice(&self.body).map_err(malformed)?
        };
        #[cfg(feature = "github")]
        if self.platform == Platform::Github {
            return github_file_results(
                json.pointer("/comment/body")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
            );
        }
        let files = json
            .pointer("/event/files")
            .or_else(|| json.get("attachments"))
            .or_else(|| json.pointer("/data/payload/media"));
        let mut result = Vec::new();
        if let Some(files) = files.and_then(|v| v.as_array()) {
            for f in files.iter().take(16) {
                let content_type = f.get("contentType").and_then(|v| v.as_str()).unwrap_or("");
                if content_type == "text/html"
                    || content_type.starts_with("application/vnd.microsoft.card.")
                {
                    result.push(Err(Outcome::CapabilityAbsent.into()));
                    continue;
                }
                let Some(url) = f
                    .get("url_private_download")
                    .or_else(|| f.get("contentUrl"))
                    .or_else(|| f.get("url"))
                    .and_then(|v| v.as_str())
                else {
                    result.push(Err(Outcome::CapabilityAbsent.into()));
                    continue;
                };
                let destination = match rtk_net::Destination::parse(url) {
                    Ok(destination) => destination,
                    Err(error) => {
                        result.push(Err(mapped(error)));
                        continue;
                    }
                };
                if destination.protocol() != rtk_net::Protocol::Https {
                    result.push(Err(Outcome::PolicyDenied.into()));
                    continue;
                }
                let name = f
                    .get("name")
                    .or_else(|| f.get("filename"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("attachment");
                let media_type = f
                    .get("mimetype")
                    .or_else(|| f.get("contentType"))
                    .or_else(|| f.get("content_type"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("application/octet-stream");
                if name.len() > 255
                    || media_type.len() > 255
                    || name.chars().any(char::is_control)
                    || media_type.chars().any(char::is_control)
                {
                    result.push(Err(Outcome::Malformed.into()));
                    continue;
                }
                result.push(Ok(IncomingFile {
                    url: url.into(),
                    name: name.into(),
                    media_type: media_type.into(),
                }));
            }
            if files.len() > 16 {
                result.push(Err(Outcome::Overloaded.into()));
            }
        }
        Ok(result)
    }
    pub fn message(&self) -> Result<InboundMessage> {
        let json = if self.platform == Platform::Slack {
            slack_json(&self.body)?
        } else {
            serde_json::from_slice(&self.body).map_err(malformed)?
        };
        parse_message(self.platform, &json)
    }
    pub fn event_id(&self) -> &str {
        &self.id
    }
    pub fn platform(&self) -> Platform {
        self.platform
    }
}
pub struct IncomingFile {
    pub url: String,
    pub name: String,
    pub media_type: String,
}
/// The deployed custodian supplies the authenticated download, with its pinned origin and
/// quota. The bridge receives file bytes only, never the credential used to retrieve them.
pub trait AttachmentSource: Send + Sync {
    fn fetch(
        &self,
        file: &IncomingFile,
    ) -> impl std::future::Future<Output = Result<Zeroizing<Vec<u8>>>> + Send;
}
#[cfg(any(feature = "slack", feature = "discord", feature = "teams"))]
fn header<'a>(headers: &'a http::HeaderMap, name: &str) -> Result<&'a str> {
    if headers.get_all(name).iter().count() != 1 {
        return Err(Outcome::SignatureInvalid.into());
    }
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .ok_or(Error(Outcome::SignatureInvalid))
}
fn text_at<'a>(v: &'a serde_json::Value, pointer: &str) -> Result<&'a str> {
    v.pointer(pointer)
        .and_then(|v| v.as_str())
        .filter(|v| !v.is_empty() && v.len() <= 256)
        .ok_or(Error(Outcome::Malformed))
}
fn id_at(v: &serde_json::Value, pointer: &str) -> Result<String> {
    let v = v.pointer(pointer).ok_or(Error(Outcome::Malformed))?;
    let id = if let Some(s) = v.as_str() {
        s.to_owned()
    } else if let Some(n) = v.as_u64() {
        n.to_string()
    } else if let Some(n) = v.as_i64() {
        n.to_string()
    } else {
        return Err(Outcome::Malformed.into());
    };
    check_id(&id)?;
    Ok(id)
}
impl Verifier {
    // All real match arms are removed in a build without HTTP ingest features.
    #[allow(unreachable_code, unused_variables)]
    pub async fn verify(
        &self,
        source: &str,
        headers: &http::HeaderMap,
        body: Zeroizing<Vec<u8>>,
        now: Timestamp,
        mac: &impl MacAdapter,
        pool: &ComputePool,
    ) -> Result<VerifiedEvent> {
        if body.len() > MAX_EVENT {
            return Err(Outcome::Malformed.into());
        }
        check_id(source)?;
        #[allow(unused_variables)]
        let (platform, id, post) = match self {
            #[cfg(feature = "slack")]
            Self::Slack { signing_secret } => {
                let timestamp = header(headers, "x-slack-request-timestamp")?;
                let stamp = rtk_webhooks::signing::parse_timestamp(timestamp).map_err(mapped)?;
                if !rtk_webhooks::signing::fresh(stamp, now) {
                    return Err(Outcome::SignatureInvalid.into());
                }
                let sig = header(headers, "x-slack-signature")?
                    .strip_prefix("v0=")
                    .ok_or(Error(Outcome::SignatureInvalid))?;
                if sig.len() != 64 {
                    return Err(Outcome::SignatureInvalid.into());
                }
                let tag = data_encoding::HEXLOWER
                    .decode(sig.as_bytes())
                    .map_err(malformed)?;
                let mut signed = Zeroizing::new(format!("v0:{timestamp}:").into_bytes());
                signed.extend_from_slice(&body);
                if !mac
                    .verify(*signing_secret, MacInput::Github { body: &signed }, &tag)
                    .await
                    .map_err(mapped)?
                {
                    return Err(Outcome::SignatureInvalid.into());
                }
                let json = slack_json(&body)?;
                if json.pointer("/event/bot_id").is_some()
                    || json.pointer("/event/subtype").and_then(|v| v.as_str())
                        == Some("bot_message")
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                (
                    Platform::Slack,
                    id_at(&json, "/event_id")?,
                    id_at(&json, "/event/ts")?,
                )
            }
            #[cfg(feature = "github")]
            Self::Github { registration } => {
                let verified = registration
                    .verify(headers, body.clone(), now, mac, pool)
                    .await
                    .map_err(mapped)?;
                let json: serde_json::Value = serde_json::from_slice(&body).map_err(malformed)?;
                if json.get("action").and_then(|v| v.as_str()) != Some("created")
                    || json.pointer("/comment/user/type").and_then(|v| v.as_str()) == Some("Bot")
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                (
                    Platform::Github,
                    verified.payload().event_id.clone(),
                    id_at(&json, "/comment/id")?,
                )
            }
            #[cfg(feature = "discord")]
            Self::Discord { key } => {
                let timestamp = header(headers, "x-signature-timestamp")?;
                if !rtk_webhooks::signing::fresh(
                    rtk_webhooks::signing::parse_timestamp(timestamp).map_err(mapped)?,
                    now,
                ) {
                    return Err(Outcome::SignatureInvalid.into());
                }
                let tag = header(headers, "x-signature-ed25519")?;
                if tag.len() != 128 {
                    return Err(Outcome::SignatureInvalid.into());
                }
                let sig = ed25519_dalek::Signature::from_slice(
                    &data_encoding::HEXLOWER
                        .decode(tag.as_bytes())
                        .map_err(malformed)?,
                )
                .map_err(malformed)?;
                let key = ed25519_dalek::VerifyingKey::from_bytes(key).map_err(malformed)?;
                let mut bytes = Zeroizing::new(timestamp.as_bytes().to_vec());
                bytes.extend_from_slice(&body);
                pool.submit(move || key.verify_strict(&bytes, &sig))
                    .map_err(mapped)?
                    .await
                    .map_err(mapped)?
                    .map_err(|_| Error(Outcome::SignatureInvalid))?;
                let json: serde_json::Value = serde_json::from_slice(&body).map_err(malformed)?;
                let id = id_at(&json, "/id")?;
                (Platform::Discord, id.clone(), id)
            }
            #[cfg(feature = "sms")]
            Self::Telnyx { registration } => {
                let event = registration
                    .verify(headers, body.clone(), now, mac, pool)
                    .await
                    .map_err(mapped)?;
                let json: serde_json::Value = serde_json::from_slice(&body).map_err(malformed)?;
                if json.pointer("/data/event_type").and_then(|v| v.as_str())
                    != Some("message.received")
                    || json
                        .pointer("/data/payload/direction")
                        .and_then(|v| v.as_str())
                        != Some("inbound")
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                (
                    Platform::Sms,
                    event.payload().event_id.clone(),
                    id_at(&json, "/data/payload/id")?,
                )
            }
            #[cfg(feature = "teams")]
            Self::Teams(keys) => {
                let json: serde_json::Value = serde_json::from_slice(&body).map_err(malformed)?;
                keys.verify(header(headers, "authorization")?, &json, now, pool)
                    .await?;
                if json.pointer("/from/role").and_then(|v| v.as_str()) == Some("bot") {
                    return Err(Outcome::PolicyDenied.into());
                }
                let id = id_at(&json, "/id")?;
                (Platform::Teams, id.clone(), id)
            }
            Self::Unavailable => return Err(Outcome::CapabilityAbsent.into()),
        };
        Ok(VerifiedEvent {
            platform,
            source: source.into(),
            id,
            post,
            body,
        })
    }
}
/// The bridge's verifier key is bound to IngestRoute.verifier by the endpoint assembler.
pub struct Ingest {
    pub store: BridgeStore,
    pub identities: Identities,
    pub registration: RegistrationId,
    pub signer: Arc<SigningKey>,
}
impl Ingest {
    #[allow(clippy::too_many_arguments)]
    pub async fn accept_with_attachments<B: rtk_sdk::BlobTransport, F: AttachmentSource>(
        &self,
        endpoint: &rtk_sdk::Endpoint,
        event: VerifiedEvent,
        namespace: &str,
        now: Timestamp,
        space: rtk_types::SpaceId,
        files: &F,
        blobs: &B,
    ) -> Result<rtk_sdk::OutboxId> {
        let registration =
            crate::registration::Registration::open(self.store.clone(), self.registration).await?;
        let _admit = registration.admit_ingest(now).await?;
        if self
            .store
            .is_own_post(event.platform, namespace, &event.post)
            .await?
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let mut message = event.message()?;
        if event.platform != registration.config().platform
            || namespace != registration.config().namespace
            || message.account.workspace != registration.config().namespace
            || message.channel != registration.config().target
        {
            return Err(Outcome::TargetMismatch.into());
        }
        let at = self
            .store
            .receive_time(
                event.source.clone(),
                event.id.clone(),
                rtk_crypto::sha256(&event.body),
                now,
            )
            .await?;
        if let Some(receipt) = endpoint
            .ingest_receipt(self.registration, event.id.clone())
            .await
            .map_err(mapped)?
        {
            return Ok(receipt);
        }
        if message.account.platform == Platform::Slack {
            message.mentions = self
                .identities
                .slack_mentions(&message.account.workspace, &message.text)
                .await?;
        }
        if let Some(link) = self.identities.linked(&message.account).await? {
            message.trust = Trust::Linked {
                principal: link.principal,
                via: "bridge".into(),
                on_behalf_of: link.principal,
            };
        }
        let mut prepared = Vec::new();
        let mut total = 0usize;
        for (index, file) in event.files()?.into_iter().enumerate() {
            let file = match file {
                Ok(file) => file,
                Err(error) => {
                    message.attachment_refusals.push(AttachmentRefusal {
                        index,
                        reason: error.0,
                    });
                    continue;
                }
            };
            let bytes = match files.fetch(&file).await {
                Ok(bytes) if bytes.len() <= (512 * 1024usize).saturating_sub(total) => bytes,
                Ok(_) | Err(Error(Outcome::Overloaded)) => {
                    message.attachment_refusals.push(AttachmentRefusal {
                        index,
                        reason: Outcome::Overloaded,
                    });
                    continue;
                }
                Err(error) if error.0 == Outcome::JournalUnavailable => {
                    return Err(error);
                }
                Err(error) => {
                    message.attachment_refusals.push(AttachmentRefusal {
                        index,
                        reason: error.0,
                    });
                    continue;
                }
            };
            total += bytes.len();
            let attachment = match endpoint
                .prepare_attachment(
                    space,
                    std::io::Cursor::new(bytes),
                    file.name,
                    file.media_type,
                    512 * 1024,
                    blobs,
                )
                .await
            {
                Ok(attachment) => attachment,
                Err(error) => {
                    let error = mapped(error);
                    if error.0 == Outcome::JournalUnavailable {
                        return Err(error);
                    }
                    message.attachment_refusals.push(AttachmentRefusal {
                        index,
                        reason: error.0,
                    });
                    continue;
                }
            };
            prepared.push(attachment);
        }
        let (content, mentions) = message.encoded()?;
        let signed = Signed::sign(
            rtk_sdk::IngestAttachments {
                mentions,
                event: rtk_sdk::IngestEvent {
                    registration: self.registration,
                    event_id: event.id,
                    received_at: at,
                    content,
                },
                attachments: prepared
                    .iter()
                    .map(rtk_sdk::PreparedAttachment::info)
                    .collect(),
            },
            &self.signer,
        )
        .map_err(mapped)?;
        let _handoff = registration.admit(now).await?;
        endpoint
            .ingest_attachments(signed, prepared)
            .await
            .map_err(mapped)
    }
    pub async fn accept(
        &self,
        endpoint: &rtk_sdk::Endpoint,
        event: VerifiedEvent,
        namespace: &str,
        now: Timestamp,
    ) -> Result<rtk_sdk::OutboxId> {
        let registration =
            crate::registration::Registration::open(self.store.clone(), self.registration).await?;
        let _admit = registration.admit_ingest(now).await?;
        if self
            .store
            .is_own_post(event.platform, namespace, &event.post)
            .await?
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let mut message = event.message()?;
        if event.platform != registration.config().platform
            || namespace != registration.config().namespace
            || message.account.workspace != registration.config().namespace
            || message.channel != registration.config().target
        {
            return Err(Outcome::TargetMismatch.into());
        }
        if message.account.platform == Platform::Slack {
            message.mentions = self
                .identities
                .slack_mentions(&message.account.workspace, &message.text)
                .await?;
        }
        if let Some(link) = self.identities.linked(&message.account).await? {
            message.trust = Trust::Linked {
                principal: link.principal,
                via: "bridge".into(),
                on_behalf_of: link.principal,
            };
        }
        let at = self
            .store
            .receive_time(
                event.source,
                event.id.clone(),
                rtk_crypto::sha256(&event.body),
                now,
            )
            .await?;
        if let Some(receipt) = endpoint
            .ingest_receipt(self.registration, event.id.clone())
            .await
            .map_err(mapped)?
        {
            return Ok(receipt);
        }
        // JSON is data inside the authenticated envelope. In particular commands cannot
        // become Payload::Request or gain wake authority through this handoff.
        let (content, mentions) = message.encoded()?;
        let event = rtk_proto::Signed::sign(
            rtk_sdk::IngestAttachments {
                attachments: vec![],
                mentions,
                event: rtk_sdk::IngestEvent {
                    registration: self.registration,
                    event_id: event.id,
                    received_at: at,
                    content,
                },
            },
            &self.signer,
        )
        .map_err(mapped)?;
        let _handoff = registration.admit(now).await?;
        endpoint
            .ingest_attachments(event, vec![])
            .await
            .map_err(mapped)
    }
}
fn slack_json(body: &[u8]) -> Result<serde_json::Value> {
    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) {
        if json.get("bridge_command").is_some() {
            return Err(Outcome::Malformed.into());
        }
        return if json.get("type").and_then(|v| v.as_str()) == Some("block_actions") {
            slack_action(&json, body)
        } else {
            Ok(json)
        };
    }
    let mut fields = std::collections::BTreeMap::new();
    for (key, value) in url::form_urlencoded::parse(body) {
        if fields.len() >= 32
            || fields
                .insert(key.into_owned(), value.into_owned())
                .is_some()
        {
            return Err(Outcome::Malformed.into());
        }
    }
    let field = |name: &str| {
        fields
            .get(name)
            .filter(|v| !v.is_empty())
            .ok_or(Error(Outcome::Malformed))
    };
    if let Some(payload) = fields.get("payload") {
        let json = serde_json::from_str(payload).map_err(malformed)?;
        return slack_action(&json, body);
    }
    let command = field("command")?
        .strip_prefix('/')
        .ok_or(Error(Outcome::Malformed))?;
    let operation = Operation {
        name: command.into(),
        args: serde_json::json!({"text":fields.get("text").map(String::as_str).unwrap_or("")}),
    };
    operation.validate()?;
    let id = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(body));
    Ok(
        serde_json::json!({"team_id":field("team_id")?,"event_id":id,"event":{"user":field("user_id")?,"channel":field("channel_id")?,"ts":id,"text":""},"bridge_command":operation}),
    )
}
fn slack_action(json: &serde_json::Value, signed: &[u8]) -> Result<serde_json::Value> {
    if json.get("type").and_then(|v| v.as_str()) != Some("block_actions") {
        return Err(Outcome::Malformed.into());
    }
    let actions = json
        .get("actions")
        .and_then(|v| v.as_array())
        .ok_or(Error(Outcome::Malformed))?;
    let [action] = actions.as_slice() else {
        return Err(Outcome::Malformed.into());
    };
    let id = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(signed));
    let op = Operation {
        name: "slack.action".into(),
        args: serde_json::json!({"action_id":text_at(action,"/action_id")?,"value":action.get("value").cloned().unwrap_or(serde_json::Value::Null)}),
    };
    op.validate()?;
    Ok(
        serde_json::json!({"team_id":text_at(json,"/team/id")?,"event_id":id,"event":{"user":text_at(json,"/user/id")?,"channel":text_at(json,"/channel/id")?,"ts":id,"text":""},"bridge_command":op}),
    )
}
fn parse_message(platform: Platform, json: &serde_json::Value) -> Result<InboundMessage> {
    let (workspace, user, channel, thread, text, operation) = match platform {
        Platform::Slack => (
            id_at(json, "/team_id")?,
            id_at(json, "/event/user")?,
            id_at(json, "/event/channel")?,
            json.pointer("/event/thread_ts")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
                .unwrap_or(id_at(json, "/event/channel")?),
            json.pointer("/event/text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned(),
            json.get("bridge_command")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(malformed)?,
        ),
        Platform::Github => (
            text_at(json, "/repository/full_name")?.into(),
            id_at(json, "/comment/user/id")?,
            id_at(json, "/issue/number")?,
            id_at(json, "/issue/number")?,
            json.pointer("/comment/body")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .into(),
            None,
        ),
        Platform::Discord => {
            let user = json
                .pointer("/member/user/id")
                .or_else(|| json.pointer("/user/id"))
                .or_else(|| json.pointer("/author/id"))
                .and_then(|v| v.as_str())
                .ok_or(Error(Outcome::Malformed))?
                .to_owned();
            let op = json
                .pointer("/data/name")
                .and_then(|v| v.as_str())
                .map(|name| Operation {
                    name: name.into(),
                    args: json
                        .pointer("/data/options")
                        .cloned()
                        .unwrap_or(serde_json::Value::Null),
                });
            (
                id_at(json, "/guild_id")?,
                user,
                id_at(json, "/channel_id")?,
                id_at(json, "/channel_id")?,
                json.get("content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .into(),
                op,
            )
        }
        Platform::Sms => (
            id_at(json, "/data/payload/messaging_profile_id")?,
            id_at(json, "/data/payload/from/phone_number")?,
            id_at(json, "/data/payload/from/phone_number")?,
            id_at(json, "/data/payload/from/phone_number")?,
            json.pointer("/data/payload/text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .into(),
            None,
        ),
        Platform::Teams => {
            let conversation = id_at(json, "/conversation/id")?;
            let channel = match conversation.split_once(";messageid=") {
                Some((channel, message_id)) if !channel.is_empty() && !message_id.is_empty() => {
                    channel.to_owned()
                }
                Some(_) => return Err(Outcome::Malformed.into()),
                None => conversation.clone(),
            };
            (
                id_at(json, "/channelData/tenant/id")?,
                id_at(json, "/from/id")?,
                channel,
                conversation,
                json.get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .into(),
                json.get("value").map(|args| Operation {
                    name: "teams.action".into(),
                    args: args.clone(),
                }),
            )
        }
        Platform::Matrix => (
            id_at(json, "/bridge_workspace")?,
            id_at(json, "/sender")?,
            id_at(json, "/room_id")?,
            id_at(json, "/room_id")?,
            json.pointer("/content/body")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .into(),
            None,
        ),
        Platform::Telegram => {
            let message = json
                .get("message")
                .or_else(|| json.pointer("/callback_query/message"))
                .ok_or(Error(Outcome::Malformed))?;
            let user = json
                .pointer("/callback_query/from/id")
                .or_else(|| message.pointer("/from/id"))
                .ok_or(Error(Outcome::Malformed))?;
            let user = if let Some(s) = user.as_str() {
                s.to_owned()
            } else {
                user.as_u64().ok_or(Error(Outcome::Malformed))?.to_string()
            };
            (
                id_at(json, "/bridge_workspace")?,
                user,
                id_at(message, "/chat/id")?,
                id_at(message, "/chat/id")?,
                message
                    .get("text")
                    .or_else(|| message.get("caption"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .into(),
                json.pointer("/callback_query/data")
                    .and_then(|v| v.as_str())
                    .map(|s| Operation {
                        name: "telegram.action".into(),
                        args: serde_json::json!({"data":s}),
                    }),
            )
        }
        _ => return Err(Outcome::CapabilityAbsent.into()),
    };
    let account = Account {
        platform,
        workspace,
        user,
    };
    account.validate()?;
    check_id(&thread)?;
    if text.len() > 32 * 1024 {
        return Err(Outcome::Malformed.into());
    }
    if let Some(op) = &operation {
        op.validate()?;
    }
    let files = json
        .pointer("/event/files")
        .or_else(|| json.get("attachments"))
        .or_else(|| json.pointer("/data/payload/media"))
        .and_then(|v| v.as_array());
    let mut attachment_urls = Vec::new();
    if let Some(files) = files {
        for f in files.iter().take(16) {
            if let Some(url) = f
                .get("url_private_download")
                .or_else(|| f.get("contentUrl"))
                .or_else(|| f.get("url"))
                .and_then(|v| v.as_str())
            {
                attachment_urls.push(url.to_owned());
            }
        }
    }
    Ok(InboundMessage {
        account,
        channel,
        thread,
        text,
        operation,
        trust: Trust::BridgeAsserted,
        attachment_urls,
        attachment_refusals: vec![],
        mentions: vec![],
    })
}

#[cfg(feature = "teams")]
/// Bot Framework connector keys endorsed for Teams. Verified activities still
/// cannot select a reply endpoint. Outbound calls use the creator-fixed origin.
pub struct TeamsKeys {
    issuer: String,
    audience: String,
    keys: std::collections::BTreeMap<String, rsa::RsaPublicKey>,
}
#[cfg(feature = "teams")]
impl TeamsKeys {
    /// `jwks` must be fetched from the operator-pinned Bot Framework discovery origin via
    /// rtk-net. An arbitrary URL or a JWT's untrusted jku/x5u is never followed.
    pub fn from_published_keys(issuer: String, audience: String, jwks: &[u8]) -> Result<Self> {
        // The published multichannel key set exceeds 200 entries with certificate chains.
        if jwks.len() > 2 * 1024 * 1024 || issuer.is_empty() || audience.is_empty() {
            return Err(Outcome::Malformed.into());
        }
        let json: serde_json::Value = serde_json::from_slice(jwks).map_err(malformed)?;
        let items = json
            .get("keys")
            .and_then(|v| v.as_array())
            .ok_or(Error(Outcome::Malformed))?;
        if items.len() > 512 {
            return Err(Outcome::Malformed.into());
        }
        let mut keys = std::collections::BTreeMap::new();
        let mut seen = std::collections::BTreeSet::new();
        for k in items {
            let lists = |name: &str, value: &str| {
                k.get(name)
                    .and_then(|v| v.as_array())
                    .is_some_and(|values| values.iter().any(|v| v == value))
            };
            if k.get("kty").and_then(|v| v.as_str()) != Some("RSA")
                || k.get("use").is_some_and(|v| v != "sig")
                || k.get("alg").is_some_and(|v| v != "RS256")
                || (k.get("key_ops").is_some() && !lists("key_ops", "verify"))
                || !lists("endorsements", "msteams")
            {
                continue;
            }
            let Ok(kid) = text_at(k, "/kid") else {
                continue;
            };
            if !seen.insert(kid) {
                keys.remove(kid);
                continue;
            }
            let decode = |name: &str| {
                let encoded = k.get(name)?.as_str().filter(|s| s.len() <= 1400)?;
                data_encoding::BASE64URL_NOPAD
                    .decode(encoded.as_bytes())
                    .ok()
            };
            let (Some(n), Some(e)) = (decode("n"), decode("e")) else {
                continue;
            };
            if !(256..=1024).contains(&n.len()) || n[0] == 0 || e.len() > 8 {
                continue;
            }
            if let Ok(key) = rsa::RsaPublicKey::new(
                rsa::BigUint::from_bytes_be(&n),
                rsa::BigUint::from_bytes_be(&e),
            ) {
                keys.insert(kid.to_owned(), key);
            }
        }
        if keys.is_empty() {
            return Err(Outcome::SignatureInvalid.into());
        }
        Ok(Self {
            issuer,
            audience,
            keys,
        })
    }
    async fn verify(
        &self,
        authorization: &str,
        activity: &serde_json::Value,
        now: Timestamp,
        pool: &ComputePool,
    ) -> Result<()> {
        use rsa::signature::Verifier;
        let token = authorization
            .strip_prefix("Bearer ")
            .ok_or(Error(Outcome::SignatureInvalid))?;
        if token.len() > 16 * 1024 {
            return Err(Outcome::Malformed.into());
        }
        let pieces: Vec<_> = token.split('.').collect();
        if pieces.len() != 3 {
            return Err(Outcome::Malformed.into());
        }
        let decode = |v: &str| {
            data_encoding::BASE64URL_NOPAD
                .decode(v.as_bytes())
                .map_err(malformed)
        };
        let header: serde_json::Value =
            serde_json::from_slice(&decode(pieces[0])?).map_err(malformed)?;
        if header.get("alg").and_then(|v| v.as_str()) != Some("RS256") {
            return Err(Outcome::SignatureInvalid.into());
        }
        let key = self
            .keys
            .get(text_at(&header, "/kid")?)
            .ok_or(Error(Outcome::SignatureInvalid))?
            .clone();
        let signature =
            rsa::pkcs1v15::Signature::try_from(decode(pieces[2])?.as_slice()).map_err(malformed)?;
        let signed = format!("{}.{}", pieces[0], pieces[1]);
        pool.submit(move || {
            rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha256>::new(key)
                .verify(signed.as_bytes(), &signature)
        })
        .map_err(mapped)?
        .await
        .map_err(mapped)?
        .map_err(|_| Error(Outcome::SignatureInvalid))?;
        let claims: serde_json::Value =
            serde_json::from_slice(&decode(pieces[1])?).map_err(malformed)?;
        let sec = now.as_millis() / 1000;
        let skew = rtk_types::defaults::SIGNATURE_FRESHNESS.as_millis() / 1000;
        let service = activity
            .get("serviceUrl")
            .and_then(|v| v.as_str())
            .ok_or(Error(Outcome::SignatureInvalid))?;
        let url = url::Url::parse(service).map_err(|_| Error(Outcome::SignatureInvalid))?;
        let mut signed_urls = ["serviceurl", "serviceUrl"]
            .into_iter()
            .filter_map(|name| claims.get(name))
            .peekable();
        if claims.get("iss").and_then(|v| v.as_str()) != Some(&self.issuer)
            || claims.get("aud").and_then(|v| v.as_str()) != Some(&self.audience)
            || activity.get("channelId").and_then(|v| v.as_str()) != Some("msteams")
            || signed_urls.peek().is_none()
            || signed_urls.any(|value| value.as_str() != Some(service))
            || url.scheme() != "https"
            || !url.has_host()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || claims
                .get("exp")
                .and_then(|v| v.as_u64())
                .is_none_or(|t| t.saturating_add(skew) <= sec)
            || claims
                .get("nbf")
                .is_some_and(|value| value.as_u64().is_none_or(|t| t > sec.saturating_add(skew)))
        {
            return Err(Outcome::SignatureInvalid.into());
        }
        Ok(())
    }
}

/// Only the authenticated custodian IPC driver can construct a connection-authenticated
/// event. Its caller never supplies a boolean asserting that a session is authenticated.
#[cfg(all(any(unix, windows), feature = "custodian-http"))]
pub(crate) fn connection_event(
    platform: Platform,
    source: &str,
    mut json: serde_json::Value,
    envelope: Option<&str>,
    now: Timestamp,
) -> Result<VerifiedEvent> {
    check_id(source)?;
    let (id, post, body) = match platform {
        Platform::Slack => {
            if let Some(stamp) = json.get("event_time").and_then(|v| v.as_u64())
                && !connection_fresh(i64::try_from(stamp).map_err(malformed)?, now)
            {
                return Err(Outcome::SignatureInvalid.into());
            }
            if json.pointer("/event/bot_id").is_some()
                || json.pointer("/event/subtype").and_then(|v| v.as_str()) == Some("bot_message")
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if json.get("type").and_then(|v| v.as_str()) == Some("block_actions") {
                let bytes = serde_json::to_vec(&json).map_err(malformed)?;
                let action = slack_action(&json, &bytes)?;
                (
                    envelope.ok_or(Error(Outcome::Malformed))?.into(),
                    id_at(&action, "/event/ts")?,
                    bytes,
                )
            } else if json.get("command").is_some() {
                let mut form = url::form_urlencoded::Serializer::new(String::new());
                for field in ["team_id", "user_id", "channel_id", "command", "text"] {
                    form.append_pair(
                        field,
                        json.get(field)
                            .and_then(|v| v.as_str())
                            .ok_or(Error(Outcome::Malformed))?,
                    );
                }
                let bytes = form.finish().into_bytes();
                let id = envelope.ok_or(Error(Outcome::Malformed))?.to_owned();
                (id.clone(), id, bytes)
            } else {
                (
                    id_at(&json, "/event_id")?,
                    id_at(&json, "/event/ts")?,
                    serde_json::to_vec(&json).map_err(malformed)?,
                )
            }
        }
        Platform::Discord => {
            json = json.get("d").cloned().ok_or(Error(Outcome::Malformed))?;
            if json.pointer("/author/bot").and_then(|v| v.as_bool()) == Some(true)
                || json.get("webhook_id").is_some()
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let id = id_at(&json, "/id")?;
            let snowflake: u64 = id.parse().map_err(malformed)?;
            let at = Timestamp::from_millis((snowflake >> 22).saturating_add(1_420_070_400_000));
            if !connection_fresh(
                i64::try_from(at.as_millis() / 1000).map_err(malformed)?,
                now,
            ) {
                return Err(Outcome::SignatureInvalid.into());
            }
            (
                id.clone(),
                id,
                serde_json::to_vec(&json).map_err(malformed)?,
            )
        }
        Platform::Matrix => {
            if json.get("type").and_then(|v| v.as_str()) == Some("m.room.encrypted") {
                return Err(Outcome::CapabilityAbsent.into());
            }
            let id = id_at(&json, "/event_id")?;
            let at = json
                .get("origin_server_ts")
                .and_then(|v| v.as_u64())
                .ok_or(Error(Outcome::Malformed))?
                / 1000;
            if !connection_fresh(i64::try_from(at).map_err(malformed)?, now) {
                return Err(Outcome::SignatureInvalid.into());
            }
            (
                id.clone(),
                id,
                serde_json::to_vec(&json).map_err(malformed)?,
            )
        }
        Platform::Telegram => {
            let message = json
                .get("message")
                .or_else(|| json.pointer("/callback_query/message"))
                .ok_or(Error(Outcome::Malformed))?;
            if json
                .pointer("/callback_query/from/is_bot")
                .or_else(|| message.pointer("/from/is_bot"))
                .and_then(|v| v.as_bool())
                == Some(true)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let stamp = if json.get("callback_query").is_some() {
                i64::try_from(now.as_millis() / 1000).map_err(malformed)?
            } else {
                message
                    .get("date")
                    .and_then(|v| v.as_i64())
                    .ok_or(Error(Outcome::Malformed))?
            };
            if !connection_fresh(stamp, now) {
                return Err(Outcome::SignatureInvalid.into());
            }
            (
                id_at(&json, "/update_id")?,
                id_at(message, "/message_id")?,
                serde_json::to_vec(&json).map_err(malformed)?,
            )
        }
        _ => return Err(Outcome::CapabilityAbsent.into()),
    };
    if body.len() > MAX_EVENT {
        return Err(Outcome::Malformed.into());
    }
    let event = VerifiedEvent {
        platform,
        source: source.into(),
        id,
        post,
        body: Zeroizing::new(body),
    };
    event.message()?;
    Ok(event)
}

#[cfg(all(any(unix, windows), feature = "custodian-http"))]
pub(crate) fn connection_fresh(created_seconds: i64, now: Timestamp) -> bool {
    // The authenticated live connection supplies attempt freshness. Creation time instead
    // limits replay to the deployment's full E4 retention; delayed legitimate events are
    // not confused with a five-minute-old HTTP request signature.
    let Some(millis) = u64::try_from(created_seconds)
        .ok()
        .and_then(|v| v.checked_mul(1000))
    else {
        return false;
    };
    let created = Timestamp::from_millis(millis);
    created <= now.saturating_add(rtk_types::defaults::SIGNATURE_FRESHNESS)
        && now < created.saturating_add(rtk_types::defaults::DEDUP_RETENTION)
}

#[cfg(all(any(unix, windows), feature = "email"))]
impl Ingest {
    /// Native attachments from the authenticated mailbox, deduplicated by account/UIDVALIDITY/
    /// UID. From and DKIM alone remain bridge-asserted. Signature verification belongs on the
    /// injected compute pool; only a current external-key binding may supply `signer`.
    pub async fn accept_mail<B: rtk_sdk::BlobTransport>(
        &self,
        endpoint: &rtk_sdk::Endpoint,
        event: crate::transport::MailboxEvent,
        space: rtk_types::SpaceId,
        now: Timestamp,
        blobs: &B,
    ) -> Result<rtk_sdk::OutboxId> {
        let mail = crate::email::ReceivedMail::parse(&event.mime)?;
        self.accept_mail_inner(endpoint, event, space, now, blobs, mail)
            .await
    }
    #[cfg(feature = "openpgp")]
    #[allow(clippy::too_many_arguments)]
    pub async fn accept_signed_mail<B: rtk_sdk::BlobTransport>(
        &self,
        endpoint: &rtk_sdk::Endpoint,
        event: crate::transport::MailboxEvent,
        space: rtk_types::SpaceId,
        now: Timestamp,
        blobs: &B,
        signer: crate::email::BoundEmailSigner,
        pool: &ComputePool,
    ) -> Result<rtk_sdk::OutboxId> {
        let mime = event.mime.clone();
        let mail = pool
            .submit(move || crate::email::ReceivedMail::parse(&mime)?.verify(&mime, &signer, now))
            .map_err(mapped)?
            .await
            .map_err(mapped)??;
        self.accept_mail_inner(endpoint, event, space, now, blobs, mail)
            .await
    }
    async fn accept_mail_inner<B: rtk_sdk::BlobTransport>(
        &self,
        endpoint: &rtk_sdk::Endpoint,
        event: crate::transport::MailboxEvent,
        space: rtk_types::SpaceId,
        now: Timestamp,
        blobs: &B,
        mail: crate::email::ReceivedMail,
    ) -> Result<rtk_sdk::OutboxId> {
        if mail.bridge_origin {
            return Err(Outcome::PolicyDenied.into());
        }
        let registration =
            crate::registration::Registration::open(self.store.clone(), self.registration).await?;
        if event.namespace != registration.config().namespace {
            return Err(Outcome::TargetMismatch.into());
        }
        let _admit = registration.admit_ingest(now).await?;
        // The mailbox UID and outer headers are unsigned. Permanently deduplicate verified
        // mail by its signed entity; the UID remains only a mailbox progress cursor.
        let (event_id, digest) = match mail.signed_digest {
            Some(digest) => (data_encoding::HEXLOWER.encode(&digest), digest),
            None => (event.id, rtk_crypto::sha256(&event.mime)),
        };
        let at = self
            .store
            .receive_time(event.source, event_id.clone(), digest, now)
            .await?;
        if let Some(receipt) = endpoint
            .ingest_receipt(self.registration, event_id.clone())
            .await
            .map_err(mapped)?
        {
            return Ok(receipt);
        }
        let mut message = InboundMessage {
            account: Account {
                platform: Platform::Email,
                workspace: event.namespace,
                user: mail.from,
            },
            channel: "mailbox".into(),
            thread: "mailbox".into(),
            text: mail.text,
            operation: mail.operation,
            trust: mail.trust,
            attachment_urls: vec![],
            attachment_refusals: vec![],
            mentions: vec![],
        };
        message.account.validate()?;
        let mut files = vec![];
        let mut total = 0usize;
        for (index, file) in mail.files.into_iter().enumerate() {
            let fits = file.bytes.len() <= 512 * 1024
                && total
                    .checked_add(file.bytes.len())
                    .is_some_and(|size| size <= 512 * 1024);
            if !fits {
                message.attachment_refusals.push(AttachmentRefusal {
                    index,
                    reason: Outcome::Overloaded,
                });
                continue;
            }
            total += file.bytes.len();
            match endpoint
                .prepare_attachment(
                    space,
                    std::io::Cursor::new(file.bytes),
                    file.name,
                    file.media_type,
                    512 * 1024,
                    blobs,
                )
                .await
            {
                Ok(attachment) => files.push(attachment),
                Err(error) => {
                    let error = mapped(error);
                    if error.0 == Outcome::JournalUnavailable {
                        return Err(error);
                    }
                    message.attachment_refusals.push(AttachmentRefusal {
                        index,
                        reason: error.0,
                    });
                }
            }
        }
        let (content, mentions) = message.encoded()?;
        let signed = Signed::sign(
            rtk_sdk::IngestAttachments {
                mentions,
                event: rtk_sdk::IngestEvent {
                    registration: self.registration,
                    event_id,
                    received_at: at,
                    content,
                },
                attachments: files
                    .iter()
                    .map(rtk_sdk::PreparedAttachment::info)
                    .collect(),
            },
            &self.signer,
        )
        .map_err(mapped)?;
        let _handoff = registration.admit(now).await?;
        endpoint
            .ingest_attachments(signed, files)
            .await
            .map_err(mapped)
    }
}

#[cfg(all(any(unix, windows), feature = "sms"))]
pub(crate) fn twilio_event(source: &str, json: serde_json::Value) -> Result<VerifiedEvent> {
    check_id(source)?;
    let id = id_at(&json, "/data/payload/id")?;
    let event = VerifiedEvent {
        platform: Platform::Sms,
        source: source.into(),
        id: id.clone(),
        post: id,
        body: Zeroizing::new(serde_json::to_vec(&json).map_err(malformed)?),
    };
    event.message()?;
    Ok(event)
}

/// GitHub's uploaded attachments are Markdown links/images, rather than a webhook files
/// array. Only the forge's attachment paths qualify; ordinary prose links are not fetched.
#[cfg(feature = "github")]
pub fn github_files(markdown: &str) -> Result<Vec<IncomingFile>> {
    github_file_results(markdown)?.into_iter().collect()
}

#[cfg(feature = "github")]
fn github_file_results(markdown: &str) -> Result<Vec<Result<IncomingFile>>> {
    use pulldown_cmark::{Event, Parser, Tag};
    if markdown.len() > 32768 {
        return Ok(vec![Err(Outcome::Malformed.into())]);
    }
    let mut files = vec![];
    let mut seen = std::collections::BTreeSet::new();
    for event in Parser::new(markdown) {
        let dest = match event {
            Event::Start(Tag::Link { dest_url, .. } | Tag::Image { dest_url, .. }) => dest_url,
            _ => continue,
        };
        let Ok(url) = url::Url::parse(&dest) else {
            continue;
        };
        if url.scheme() != "https"
            || url.host_str() != Some("github.com")
            || !(url.path().starts_with("/user-attachments/") || url.path().starts_with("/files/"))
        {
            continue;
        }
        if !seen.insert(dest.to_string()) {
            continue;
        }
        if files.len() == 16 {
            files.push(Err(Outcome::Overloaded.into()));
            break;
        }
        let name = url
            .path_segments()
            .and_then(|mut s| s.next_back())
            .filter(|s| !s.is_empty() && s.len() <= 255)
            .unwrap_or("attachment");
        files.push(Ok(IncomingFile {
            url: dest.to_string(),
            name: name.into(),
            media_type: "application/octet-stream".into(),
        }));
    }
    Ok(files)
}
