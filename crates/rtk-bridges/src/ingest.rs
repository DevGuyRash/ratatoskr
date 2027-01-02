//! Authenticated provider bytes → data-only SDK handoff (I1–I3). No inbound command executes.
use crate::error::{malformed, mapped};
use crate::identity::{Account, Identities, Operation};
use crate::store::{BridgeStore, check_id};
use crate::{Error, Platform, Result};
use rtk_crypto::{ComputePool, SigningKey};
use rtk_proto::Signed;
#[cfg(feature = "slack")]
use rtk_types::SecretHandleId;
use rtk_types::{Outcome, RegistrationId, Timestamp};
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
// Every member's endpoint reads these, so they are the SDK's.
pub use rtk_sdk::external::{SignatureRefusal, Trust};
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
    /// Said to the bridge's own account in private rather than in a shared conversation. It
    /// decides where the message goes and is not part of what is sealed.
    #[serde(skip)]
    pub direct: bool,
    /// Where a Discord channel other than the attachment's first stands.
    #[serde(skip)]
    pub(crate) place: Option<Place>,
    /// The bridge's own mails that this one answers, which say in which thread it belongs.
    #[serde(skip)]
    pub answers: Vec<String>,
    /// Why a member's valid signature on a mail did not make it that member's words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused_signature: Option<SignatureRefusal>,
    /// The member's signature on a mail names no recipient.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recipients_unsigned: bool,
    /// Linked Slack accounts only; offsets refer to this message's text.
    #[serde(default)]
    pub mentions: Vec<rtk_proto::Mention>,
}

/// What Discord says of a channel: the one a thread was opened in or a category, and its name. A
/// message names its channel alone.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct Place {
    parent: Option<String>,
    pub(crate) name: Option<String>,
}
impl Place {
    /// From Discord's channel object. Who may read a private thread is decided there, one by one,
    /// so what is said in it belongs to no channel that a bridge serves.
    pub(crate) fn of(channel: &serde_json::Value) -> Self {
        let text = |name: &str| channel.get(name)?.as_str().map(str::to_owned);
        const PRIVATE_THREAD: u64 = 12;
        Self {
            parent: text("parent_id")
                .filter(|_| channel.get("type").and_then(|v| v.as_u64()) != Some(PRIVATE_THREAD)),
            name: text("name"),
        }
    }
}

/// Where a platform says a file is. Slack gives `url_private` for every file and
/// `url_private_download` for some; either takes the same token.
fn file_url(file: &serde_json::Value) -> Option<&str> {
    ["url_private_download", "url_private", "contentUrl", "url"]
        .into_iter()
        .find_map(|name| file.get(name)?.as_str())
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AttachmentRefusal {
    pub index: usize,
    pub reason: Outcome,
}
impl InboundMessage {
    /// Whether this message belongs to the conversation `config` serves: the platform
    /// conversation it mirrors, or, for a bridged pair, what its one user says to the bridge.
    pub(crate) fn addressed_to(&self, config: &crate::registration::Config) -> bool {
        self.account.platform == config.platform
            && self.account.workspace == config.namespace
            && (self.within(config)
                || (self.direct && self.account.direct_target() == config.target))
    }
    /// Whether it was said in a conversation `config` mirrors, or in a thread of one.
    pub(crate) fn within(&self, config: &crate::registration::Config) -> bool {
        let parent = self.place.as_ref().and_then(|place| place.parent.as_ref());
        config
            .channels()
            .any(|named| named == self.channel || parent.is_some_and(|parent| parent == named))
    }
    /// The words after the command this message carries.
    pub(crate) fn command_text(&self) -> String {
        let args = self.operation.as_ref().map(|operation| &operation.args);
        args.and_then(|args| args.get("text")?.as_str())
            .unwrap_or("")
            .to_owned()
    }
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
#[derive(Clone)]
pub struct VerifiedEvent {
    platform: Platform,
    source: String,
    id: String,
    post: String,
    body: Zeroizing<Vec<u8>>,
    /// What Discord answered about its channel. Never kept: it is no part of what was said.
    place: Option<Place>,
}
/// What an authenticated delivery is.
pub enum Delivered {
    /// Something a platform user said.
    Event(VerifiedEvent),
    /// Authentic, and nothing a bridge takes in: a delivery receipt, a bot's own message, an edit
    /// or a deletion on the platform. The sender is answered so that it does not retry, and
    /// nothing about it enters the space.
    Ignored(Outcome),
    /// Authentic, and a question to the address itself, which the platform is answered with these
    /// words.
    Answer(serde_json::Value),
}

/// A verified event as a bridge's own store holds it between acceptance and sealing. Only this
/// crate reads it back, so it never turns unauthenticated bytes into an event.
#[derive(Serialize, Deserialize)]
pub(crate) struct StoredEvent {
    platform: Platform,
    source: String,
    id: String,
    post: String,
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
}
impl From<VerifiedEvent> for StoredEvent {
    fn from(event: VerifiedEvent) -> Self {
        Self {
            platform: event.platform,
            source: event.source,
            id: event.id,
            post: event.post,
            body: event.body.to_vec(),
        }
    }
}
impl From<StoredEvent> for VerifiedEvent {
    fn from(event: StoredEvent) -> Self {
        Self {
            platform: event.platform,
            source: event.source,
            id: event.id,
            post: event.post,
            body: Zeroizing::new(event.body),
            place: None,
        }
    }
}

impl VerifiedEvent {
    /// The latest moment at which this was said, on a platform that also tells of what was said
    /// before anybody listened. A pressed button has no time of its own.
    pub(crate) fn said_by(&self) -> Option<Timestamp> {
        let json: serde_json::Value = serde_json::from_slice(&self.body).ok()?;
        match self.platform {
            Platform::Matrix => json.get("origin_server_ts")?.as_u64(),
            // Telegram counts whole seconds.
            Platform::Telegram if json.get("pressed").is_none() => json
                .pointer("/message/date")?
                .as_u64()?
                .checked_mul(1000)?
                .checked_add(999),
            _ => None,
        }
        .map(Timestamp::from_millis)
    }
    /// The pinned key of the device that said it, where an encrypted room showed it.
    fn pinned_key(&self) -> Option<String> {
        if self.platform != Platform::Matrix {
            return None;
        }
        let json: serde_json::Value = serde_json::from_slice(&self.body).ok()?;
        json.get("pinned_key")?.as_str().map(str::to_owned)
    }
    /// Whether the sender's client waits for an answer: a Teams `adaptiveCard/action`, a slash
    /// command of Slack's, and any Discord interaction. None is what a socket brought, which has
    /// been answered there.
    #[cfg(all(any(unix, windows), feature = "custodian-http"))]
    pub(crate) fn awaits_answer(&self) -> bool {
        match self.platform {
            Platform::Teams => {
                serde_json::from_slice::<serde_json::Value>(&self.body).is_ok_and(|event| {
                    event.get("type").and_then(|v| v.as_str()) == Some("invoke")
                        && event.get("name").and_then(|v| v.as_str()) == Some("adaptiveCard/action")
                })
            }
            Platform::Slack => url::form_urlencoded::parse(&self.body)
                .any(|(name, value)| name == "command" && value.starts_with('/')),
            Platform::Discord => true,
            _ => false,
        }
    }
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
                let Some(url) = file_url(f) else {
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
        let mut message = parse_message(self.platform, &json)?;
        if self.platform == Platform::Discord {
            // An interaction brings its channel along.
            message.place = self
                .place
                .clone()
                .or_else(|| json.get("channel").map(Place::of));
        }
        Ok(message)
    }
    /// The shared Discord channel it was said in, of which nothing else is known yet.
    #[cfg(all(any(unix, windows), feature = "custodian-http"))]
    pub(crate) fn unplaced(&self) -> Result<Option<String>> {
        if self.platform != Platform::Discord {
            return Ok(None);
        }
        let message = self.message()?;
        Ok((!message.direct && message.place.is_none()).then_some(message.channel))
    }
    #[cfg(all(any(unix, windows), feature = "custodian-http"))]
    pub(crate) fn placed(&mut self, place: Place) {
        self.place = Some(place);
    }
    pub(crate) fn post(&self) -> &str {
        &self.post
    }

    /// Provider message IDs, in the same form as the custodian's post receipts.
    /// A channel alone (including a Telegram chat) is never a reply ID.
    pub(crate) fn reply_posts(&self) -> Result<Vec<String>> {
        let json = if self.platform == Platform::Slack {
            slack_json(&self.body)?
        } else {
            serde_json::from_slice(&self.body).map_err(malformed)?
        };
        let mut parents = Vec::new();
        let mut add = |path: &str| -> Result<()> {
            if json.pointer(path).is_some_and(|value| !value.is_null()) {
                let id = id_at(&json, path)?;
                parents.push(if self.platform == Platform::Telegram {
                    format!("{}/{id}", id_at(&json, "/message/chat/here")?)
                } else {
                    id
                });
            }
            Ok(())
        };
        match self.platform {
            Platform::Slack => add("/event/thread_ts")?,
            Platform::Discord => add("/message_reference/message_id")?,
            Platform::Teams => {
                add("/replyToId")?;
                if let Some((_, root)) =
                    text_at(&json, "/conversation/id")?.split_once(";messageid=")
                {
                    parents.push(root.to_owned());
                }
            }
            Platform::Matrix => {
                add("/content/m.relates_to/m.in_reply_to/event_id")?;
                if json
                    .pointer("/content/m.relates_to/rel_type")
                    .and_then(|v| v.as_str())
                    == Some("m.thread")
                {
                    add("/content/m.relates_to/event_id")?;
                }
            }
            Platform::Telegram => {
                if json.get("pressed").is_some() {
                    add("/message/message_id")?;
                } else {
                    add("/message/reply_id")?;
                    add("/message/thread_id")?;
                }
            }
            _ => {}
        }
        Ok(parents)
    }

    pub(crate) async fn received_at(
        &self,
        store: &crate::store::BridgeStore,
        now: Timestamp,
    ) -> Result<Timestamp> {
        store
            .receive_time(
                self.source.clone(),
                self.id.clone(),
                rtk_crypto::sha256(&self.body),
                now,
            )
            .await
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
    /// Fetch Microsoft’s published signing keys over the supplied network policy.
    #[cfg(feature = "teams")]
    pub async fn microsoft_teams(
        audience: String,
        network: rtk_net::Network,
        now: Timestamp,
        pool: &ComputePool,
    ) -> Result<Self> {
        TeamsKeys::discover(
            audience,
            network,
            rtk_net::Origin::parse("https://login.botframework.com").map_err(mapped)?,
            now,
            pool,
        )
        .await
        .map(Self::Teams)
    }

    /// As [`Self::judge`], for a caller that takes only events: anything else is `policy-denied`.
    pub async fn verify(
        &self,
        source: &str,
        headers: &http::HeaderMap,
        body: Zeroizing<Vec<u8>>,
        now: Timestamp,
        mac: &impl MacAdapter,
        pool: &ComputePool,
    ) -> Result<VerifiedEvent> {
        match self.judge(source, headers, body, now, mac, pool).await? {
            Delivered::Event(event) => Ok(event),
            Delivered::Ignored(outcome) => Err(outcome.into()),
            Delivered::Answer(_) => Err(Outcome::PolicyDenied.into()),
        }
    }

    /// Whether the platform first asks the address to prove itself, before anything is bridged.
    #[cfg(all(any(unix, windows), feature = "custodian-http"))]
    pub(crate) fn proves_itself(&self) -> bool {
        match self {
            #[cfg(feature = "slack")]
            Self::Slack { .. } => true,
            #[cfg(feature = "discord")]
            Self::Discord { .. } => true,
            _ => false,
        }
    }

    /// Authenticate one delivery and say what it is. An error means it was not authenticated or
    /// is not in the platform's grammar.
    // All real match arms are removed in a build without HTTP ingest features.
    #[allow(unreachable_code, unused_variables)]
    pub async fn judge(
        &self,
        source: &str,
        headers: &http::HeaderMap,
        #[allow(unused_mut)] mut body: Zeroizing<Vec<u8>>,
        now: Timestamp,
        mac: &impl MacAdapter,
        pool: &ComputePool,
    ) -> Result<Delivered> {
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
                let signed = MacInput::Slack {
                    timestamp,
                    body: &body,
                };
                if !mac
                    .verify(*signing_secret, signed, &tag)
                    .await
                    .map_err(mapped)?
                {
                    return Err(Outcome::SignatureInvalid.into());
                }
                let json = slack_json(&body)?;
                match json.get("type").and_then(|v| v.as_str()) {
                    // Sent once, when the app's request URL is entered.
                    Some("url_verification") => {
                        let challenge = text_at(&json, "/challenge")?;
                        return Ok(Delivered::Answer(
                            serde_json::json!({ "challenge": challenge }),
                        ));
                    }
                    // `app_rate_limited` tells of events that Slack didn't send.
                    Some("app_rate_limited") => {
                        return Ok(Delivered::Ignored(Outcome::Overloaded));
                    }
                    _ => {}
                }
                if redundant_mention(&json)
                    || json.pointer("/event/bot_id").is_some()
                    || json.pointer("/event/subtype").and_then(|v| v.as_str())
                        == Some("bot_message")
                {
                    return Ok(Delivered::Ignored(Outcome::PolicyDenied));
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
                // Only a new comment on an issue or pull request is something said in the
                // bridged thread. Every other event the hook delivers, its first `ping`, edits and
                // deletions included, and anything this bridge or another bot posted, is not.
                let text = json.pointer("/comment/body").and_then(|v| v.as_str());
                if json.get("action").and_then(|v| v.as_str()) != Some("created")
                    || json.pointer("/issue/number").is_none()
                    || json.pointer("/comment/user/type").and_then(|v| v.as_str()) == Some("Bot")
                    || text.is_none_or(|text| {
                        text.trim_end()
                            .ends_with(rtk_custodian::adapter::platform::GITHUB_MARK)
                    })
                {
                    return Ok(Delivered::Ignored(Outcome::PolicyDenied));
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
                match json.get("type").and_then(|v| v.as_u64()) {
                    // Sent when the app's interactions address is entered, and now and then after.
                    Some(1) => return Ok(Delivered::Answer(serde_json::json!({ "type": 1 }))),
                    // Someone still typing has asked for nothing, and there is nothing to offer.
                    Some(4) => {
                        return Ok(Delivered::Answer(
                            serde_json::json!({"type": 8, "data": {"choices": []}}),
                        ));
                    }
                    _ => {}
                }
                let json = discord_event(json, source)?;
                body = Zeroizing::new(serde_json::to_vec(&json).map_err(malformed)?);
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
                    return Ok(Delivered::Ignored(Outcome::PolicyDenied));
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
                tokio::time::timeout(
                    std::time::Duration::from_millis(
                        rtk_types::defaults::INGEST_ACK_DEADLINE.as_millis(),
                    ),
                    keys.verify(header(headers, "authorization")?, &json, now, pool),
                )
                .await
                .map_err(|_| Error(Outcome::TargetUnavailable))??;
                let supported = match json.get("type").and_then(|v| v.as_str()) {
                    Some("message") => true,
                    Some("invoke") => json.get("value").is_some_and(|v| v.is_object()),
                    _ => false,
                };
                if !supported || json.pointer("/from/role").and_then(|v| v.as_str()) == Some("bot")
                {
                    return Ok(Delivered::Ignored(Outcome::PolicyDenied));
                }
                let id = id_at(&json, "/id")?;
                (Platform::Teams, id.clone(), id)
            }
            Self::Unavailable => return Err(Outcome::CapabilityAbsent.into()),
        };
        Ok(Delivered::Event(VerifiedEvent {
            platform,
            source: source.into(),
            id,
            post,
            body,
            place: None,
        }))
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
    /// Both SDK handoffs enforce the choice made by the bridge. Supplying a
    /// registration directly must not be enough to select a private pair.
    async fn addressed_message(
        &self,
        registration: &crate::registration::Registration,
        event: &VerifiedEvent,
        namespace: &str,
        now: Timestamp,
    ) -> Result<InboundMessage> {
        let own = self
            .store
            .is_own_post(event.platform, namespace, &event.post)
            .await?;
        let platform = event.platform == registration.config().platform;
        let namespace = namespace == registration.config().namespace;
        let parsed = (!own).then(|| event.message()).transpose()?;
        let addressed = parsed
            .as_ref()
            .is_some_and(|m| m.addressed_to(registration.config()));
        let pair = platform && namespace && addressed && registration.is_pair().await?;
        let selected = if let Some(message) = parsed.as_ref().filter(|_| pair) {
            let route = self
                .store
                .get(crate::routing::route_key(message, event)?)
                .await?;
            matches!(route, Some(crate::routing::Route::Deliver(id)) if id == self.registration)
        } else {
            false
        };
        crate::trace::Gate::Address {
            own,
            platform,
            namespace,
            addressed,
            pair,
            selected,
        }
        .check(&registration.store, now)?;
        let mut message = parsed.ok_or(Error(Outcome::PolicyDenied))?;
        if pair && let Some((_, body)) = crate::routing::selector(&message.text) {
            message.text = body.to_owned();
        }
        if message.account.platform == Platform::Discord && !message.direct {
            message.channel = registration.config().place().to_owned();
        }
        Ok(message)
    }

    async fn attribute(
        &self,
        endpoint: &rtk_sdk::Endpoint,
        registration: &crate::registration::Registration,
        event: &VerifiedEvent,
        message: &mut InboundMessage,
    ) -> Result<()> {
        let identities = self
            .identities
            .clone()
            .at(endpoint)
            .in_space(registration.config().space);
        if message.account.platform == Platform::Slack {
            message.mentions = identities
                .slack_mentions(&message.account.workspace, &message.text)
                .await?;
        }
        if let Some(link) = identities.linked(&message.account).await?
            && (!registration.config().matrix_relay() || link.holds(event.pinned_key()))
        {
            message.trust = Trust::Linked {
                principal: link.principal,
                via: "bridge".into(),
                on_behalf_of: link.principal,
            };
        }
        Ok(())
    }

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
            crate::registration::Registration::open(self.store.clone(), self.registration)
                .await?
                .for_endpoint(endpoint);
        let _admit = registration.admit_ingest(now).await?;
        let mut message = self
            .addressed_message(&registration, &event, namespace, now)
            .await?;
        let at = event.received_at(&self.store, now).await?;
        if let Some(receipt) = endpoint
            .ingest_receipt(self.registration, event.id.clone())
            .await
            .map_err(mapped)?
        {
            return Ok(receipt);
        }
        self.attribute(endpoint, &registration, &event, &mut message)
            .await?;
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
                Err(error)
                    if crate::bridge::transient(&error.0)
                        && (matches!(error.0, Outcome::JournalUnavailable | Outcome::Fenced)
                            || now < at.saturating_add(rtk_types::DurationMs::from_mins(5))) =>
                {
                    return Err(error);
                }
                Err(error) => {
                    if crate::bridge::transient(&error.0) {
                        message.text.push_str(
                            "\n[File missing: download still unavailable after five minutes.]",
                        );
                    }
                    rtk_env::log::note!(
                        Refused,
                        rtk_env::log::Step::Bridge,
                        "incoming file unavailable; retaining the message with a missing file notice",
                        index,
                        outcome = error.0
                    );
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
                    let error = crate::bridge::read_error(error);
                    if crate::bridge::transient(&error.0) {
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
        let thread = crate::threads::of(&self.store, self.registration, &message).await?;
        let (content, mentions) = message.encoded()?;
        let signed = Signed::sign(
            rtk_sdk::IngestAttachments {
                mentions,
                event: rtk_sdk::IngestEvent {
                    thread,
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
        crate::threads::open(
            &self.store,
            endpoint,
            self.registration,
            registration.config().space,
            &message,
        )
        .await?;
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
            crate::registration::Registration::open(self.store.clone(), self.registration)
                .await?
                .for_endpoint(endpoint);
        let _admit = registration.admit_ingest(now).await?;
        let mut message = self
            .addressed_message(&registration, &event, namespace, now)
            .await?;
        self.attribute(endpoint, &registration, &event, &mut message)
            .await?;
        let at = event.received_at(&self.store, now).await?;
        if let Some(receipt) = endpoint
            .ingest_receipt(self.registration, event.id.clone())
            .await
            .map_err(mapped)?
        {
            return Ok(receipt);
        }
        // JSON is data inside the authenticated envelope. In particular commands cannot
        // become Payload::Request or gain wake authority through this handoff.
        let thread = crate::threads::of(&self.store, self.registration, &message).await?;
        let (content, mentions) = message.encoded()?;
        let event = rtk_proto::Signed::sign(
            rtk_sdk::IngestAttachments {
                attachments: vec![],
                mentions,
                event: rtk_sdk::IngestEvent {
                    thread,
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
        crate::threads::open(
            &self.store,
            endpoint,
            self.registration,
            registration.config().space,
            &message,
        )
        .await?;
        endpoint
            .ingest_attachments(event, vec![])
            .await
            .map_err(mapped)
    }
}
// The configured message.* subscriptions carry the post itself. app_mention
// describes the same post under a separate delivery ID.
fn redundant_mention(json: &serde_json::Value) -> bool {
    let redundant = json.pointer("/event/type").and_then(|t| t.as_str()) == Some("app_mention");
    if redundant {
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Bridge,
            "ignoring Slack app_mention; subscribe to message.channels, message.groups and message.im to receive posts"
        );
    }
    redundant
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
/// The one-line command of a platform with no commands of its own: `rtk <operation> <arguments>`,
/// as an email's subject carries it. Everything else a user types is only text.
fn typed_command(text: &str) -> Option<Operation> {
    let command = text.trim().strip_prefix("rtk ")?;
    if command.contains('\n') {
        return None;
    }
    let (name, args) = command
        .trim()
        .split_once(char::is_whitespace)
        .unwrap_or((command.trim(), ""));
    Some(Operation {
        name: name.into(),
        args: serde_json::json!({"text": args.trim()}),
    })
}
/// A Telegram command: `/name words`, or `/name@bot words` in a group with more than one bot, where
/// one for another bot is only text. What Telegram itself sends when someone opens the bot is a
/// question about what to say.
fn telegram_command(text: &str, bot: &str, direct: bool) -> Option<Operation> {
    let (command, words) = text
        .strip_prefix('/')?
        .split_once(char::is_whitespace)
        .unwrap_or((&text[1..], ""));
    let name = match command.split_once('@') {
        Some((name, to)) if to.eq_ignore_ascii_case(bot) => name,
        Some(_) => return None,
        None => command,
    };
    let (name, words) = match name {
        "start" | "help" if direct => (crate::start::START, ""),
        "start" | "help" => return None,
        name => (name, words.trim()),
    };
    let operation = Operation {
        name: name.into(),
        args: serde_json::json!({"text": words}),
    };
    operation.validate().is_ok().then_some(operation)
}
/// `talk <handle>` or `updates <choice>`, said to the bridge itself (PRD §17.6 "Start talking",
/// "See updates").
pub(crate) fn start_request(text: &str) -> Option<Operation> {
    let text = text.trim();
    let (word, rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
    let word = word.to_ascii_lowercase();
    let asks = match word.as_str() {
        // Alone, either may be an ordinary word; what follows says that it is a command.
        crate::start::START => !rest.is_empty(),
        crate::updates::UPDATES => crate::updates::is_a_choice(rest),
        _ => false,
    };
    (asks && !rest.contains('\n')).then(|| Operation {
        name: word,
        args: serde_json::json!({"text": rest.trim()}),
    })
}
/// A Teams message without the mention of the bot that a channel message must carry to reach it.
fn without_own_mention(json: &serde_json::Value) -> String {
    let mut text = json
        .get("text")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    let own = json.pointer("/recipient/id").and_then(|v| v.as_str());
    for entity in json
        .get("entities")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .take(64)
    {
        if entity.get("type").and_then(|v| v.as_str()) == Some("mention")
            && own.is_some()
            && entity.pointer("/mentioned/id").and_then(|v| v.as_str()) == own
            && let Some(mention) = entity
                .get("text")
                .and_then(|v| v.as_str())
                .filter(|mention| !mention.is_empty())
        {
            text = text.replacen(mention, "", 1).trim().to_owned();
        }
    }
    text
}
fn parse_message(platform: Platform, json: &serde_json::Value) -> Result<InboundMessage> {
    // Whether it was said to the bridge alone. A phone has no shared conversation.
    let direct = match platform {
        Platform::Slack => {
            json.pointer("/event/channel_type").and_then(|v| v.as_str()) == Some("im")
        }
        Platform::Discord | Platform::Matrix => {
            json.get("bridge_direct") == Some(&serde_json::Value::Bool(true))
        }
        Platform::Telegram => {
            json.pointer("/message/chat/type").and_then(|v| v.as_str()) == Some("private")
        }
        Platform::Sms | Platform::Email => true,
        Platform::Teams => {
            json.pointer("/conversation/conversationType")
                .and_then(|v| v.as_str())
                == Some("personal")
        }
        _ => false,
    };
    let (workspace, user, channel, thread, text, operation) = match platform {
        Platform::Slack => (
            id_at(json, "/team_id")?,
            id_at(json, "/event/user")?,
            id_at(json, "/event/channel")?,
            // The first message of a thread carries its own time there and stands in the channel.
            json.pointer("/event/thread_ts")
                .filter(|thread| Some(*thread) != json.pointer("/event/ts"))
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
                    args: if crate::start::asks_the_bridge(name) {
                        let text = json
                            .pointer("/data/options")
                            .and_then(|options| options.as_array())
                            .and_then(|options| match options.as_slice() {
                                [option] => option.get("value")?.as_str(),
                                _ => None,
                            })
                            .unwrap_or("");
                        serde_json::json!({"text": text})
                    } else {
                        json.pointer("/data/options").cloned().unwrap_or_default()
                    },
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
                without_own_mention(json),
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
            let text = json
                .pointer("/message/text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            let operation = match json.get("pressed") {
                Some(pressed) => Some(Operation {
                    name: "telegram.action".into(),
                    args: pressed.clone(),
                }),
                None => telegram_command(&text, text_at(json, "/bridge_account")?, direct),
            };
            (
                id_at(json, "/bridge_workspace")?,
                id_at(json, "/message/from/id")?,
                id_at(json, "/message/chat/id")?,
                id_at(json, "/message/chat/id")?,
                text,
                operation,
            )
        }
        _ => return Err(Outcome::CapabilityAbsent.into()),
    };
    let operation = operation.or_else(|| {
        let typed = match platform {
            Platform::Github
            | Platform::Discord
            | Platform::Sms
            | Platform::Teams
            | Platform::Matrix
            | Platform::Telegram => typed_command(&text),
            _ => None,
        };
        let typed = typed.filter(|operation| operation.validate().is_ok());
        typed.or_else(|| direct.then(|| start_request(&text)).flatten())
    });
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
            if let Some(url) = file_url(f) {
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
        refused_signature: None,
        recipients_unsigned: false,
        attachment_urls,
        attachment_refusals: vec![],
        direct,
        place: None,
        answers: vec![],
        mentions: vec![],
    })
}

#[cfg(feature = "teams")]
mod teams;
#[cfg(feature = "teams")]
pub use teams::TeamsKeys;

/// Discord's event with the guild it belongs to. A direct one names none: the bridge serves one
/// guild, whose name its authenticated source carries, and accounts are the same everywhere on
/// Discord.
#[cfg(any(
    feature = "discord",
    all(any(unix, windows), feature = "custodian-http")
))]
fn discord_event(mut json: serde_json::Value, source: &str) -> Result<serde_json::Value> {
    if json.get("bridge_direct").is_some() {
        return Err(Outcome::Malformed.into());
    }
    if json.get("guild_id").is_none() {
        let (_, guild) = source.split_once('/').ok_or(Error(Outcome::Malformed))?;
        json["guild_id"] = guild.into();
        json["bridge_direct"] = true.into();
    }
    Ok(json)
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
            if redundant_mention(&json)
                || json.pointer("/event/bot_id").is_some()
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
            json = discord_event(json, source)?;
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
                envelope.map_or_else(|| id.clone(), str::to_owned),
                id,
                serde_json::to_vec(&json).map_err(malformed)?,
            )
        }
        Platform::Telegram => {
            // A press is as old as the read that brings it.
            let id = id_at(&json, "/update_id")?;
            let pressed = json.get("pressed").is_some();
            if !pressed {
                let stamp = json
                    .pointer("/message/date")
                    .and_then(|v| v.as_i64())
                    .ok_or(Error(Outcome::Malformed))?;
                if !connection_fresh(stamp, now) {
                    return Err(Outcome::SignatureInvalid.into());
                }
            }
            // The message a button is under is the bot's own, and pressing it is not. Telegram
            // numbers messages within a chat, and anew in one that goes on under another number.
            let post = if pressed {
                format!("pressed/{id}")
            } else {
                format!(
                    "{}/{}",
                    id_at(&json, "/message/chat/here")?,
                    id_at(&json, "/message/message_id")?
                )
            };
            (id, post, serde_json::to_vec(&json).map_err(malformed)?)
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
        place: None,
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

/// What taking one mail did.
#[cfg(all(any(unix, windows), feature = "email"))]
pub(crate) struct TakenMail {
    pub outbox: rtk_sdk::OutboxId,
    pub event_id: String,
    /// The SDK already held its receipt.
    pub replay: bool,
    /// The command in its subject, the address it says it is from, and the member whose own
    /// signature carried both, if one did.
    pub command: Option<(Option<rtk_types::PrincipalId>, Account, Operation)>,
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
            .map(|taken| taken.outbox)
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
        let (mime, bridge) = (event.mime.clone(), event.namespace.clone());
        let mail = pool
            .submit(move || {
                crate::email::ReceivedMail::parse(&mime)?.verify(&mime, &signer, &bridge, now)
            })
            .map_err(mapped)?
            .await
            .map_err(mapped)??;
        self.accept_mail_inner(endpoint, event, space, now, blobs, mail)
            .await
            .map(|taken| taken.outbox)
    }
    pub(crate) async fn accept_mail_inner<B: rtk_sdk::BlobTransport>(
        &self,
        endpoint: &rtk_sdk::Endpoint,
        event: crate::transport::MailboxEvent,
        space: rtk_types::SpaceId,
        now: Timestamp,
        blobs: &B,
        mail: crate::email::ReceivedMail,
    ) -> Result<TakenMail> {
        if mail.bridge_origin {
            return Err(Outcome::PolicyDenied.into());
        }
        let registration =
            crate::registration::Registration::open(self.store.clone(), self.registration)
                .await?
                .for_endpoint(endpoint);
        if event.namespace != registration.config().namespace {
            return Err(Outcome::TargetMismatch.into());
        }
        let _admit = registration.admit_ingest(now).await?;
        // The mailbox UID and outer headers are unsigned. Permanently deduplicate verified
        // mail by its signed entity; the UID remains only a mailbox progress cursor.
        let (event_id, digest) = match mail.signed_digest {
            Some(digest) => (data_encoding::HEXLOWER.encode(&digest), digest),
            None => {
                let digest = rtk_crypto::sha256(&event.mime);
                // A mailbox that its server numbered anew yields the same mail under another UID.
                let first = crate::store::key("mail-taken", &(&event.source, digest))?;
                let id = event.id;
                let id = self
                    .store
                    .transaction(move |tx| {
                        if let Some(first) = crate::store::get::<String>(tx, &first)? {
                            return Ok(first);
                        }
                        crate::store::put(tx, &first, &id)?;
                        Ok(id)
                    })
                    .await?;
                (id, digest)
            }
        };
        let at = self
            .store
            .receive_time(event.source, event_id.clone(), digest, now)
            .await?;
        // A command is its signer's own proposal; one nobody signed is anybody's words. One whose
        // signature does not say for whom is neither: anyone who received the mail could have sent
        // it here in its author's name, so nothing acts on it.
        let signed = matches!(mail.trust, Trust::MemberVerified { .. });
        let command = mail
            .operation
            .clone()
            .filter(|_| !(signed && mail.recipients_unsigned));
        let command = command.map(|operation| {
            let signer = match &mail.trust {
                Trust::MemberVerified { principal } => Some(*principal),
                _ => None,
            };
            let account = Account {
                platform: Platform::Email,
                workspace: event.namespace.clone(),
                user: mail.claimed_from.clone(),
            };
            (signer, account, operation)
        });
        if let Some(receipt) = endpoint
            .ingest_receipt(self.registration, event_id.clone())
            .await
            .map_err(mapped)?
        {
            return Ok(TakenMail {
                outbox: receipt,
                event_id,
                replay: true,
                command,
            });
        }
        let mut message = InboundMessage {
            account: Account {
                platform: Platform::Email,
                workspace: event.namespace,
                user: mail.from,
            },
            place: None,
            channel: "mailbox".into(),
            thread: "mailbox".into(),
            text: mail.text,
            operation: mail.operation,
            trust: mail.trust,
            refused_signature: mail.refused_signature,
            recipients_unsigned: mail.recipients_unsigned,
            attachment_urls: vec![],
            attachment_refusals: vec![],
            direct: true,
            answers: mail.answers,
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
                    thread: crate::threads::of(&self.store, self.registration, &message).await?,
                    registration: self.registration,
                    event_id: event_id.clone(),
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
        let outbox = endpoint
            .ingest_attachments(signed, files)
            .await
            .map_err(mapped)?;
        Ok(TakenMail {
            outbox,
            event_id,
            replay: false,
            command,
        })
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
        place: None,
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
