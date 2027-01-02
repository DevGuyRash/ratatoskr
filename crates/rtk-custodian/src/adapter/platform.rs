//! Credential-owned bridge sessions and native transfers (§17.6). Requests contain only
//! public routing, data and credential handles. The existing use path owns policy checks,
//! journal binding, custody, scrubbing and durable outcomes. Socket sessions own bounded
//! heartbeat/event tasks; session retirement cancels them.
pub(super) mod github;
mod mail;
mod matrix;
#[cfg(feature = "adapter-platform-matrix")]
mod sealed;

/// Responses for which the attachment server may succeed on a later request.
pub fn retry_download(status: u16) -> bool {
    matches!(status, 408 | 425 | 429 | 500..=599)
}

pub const MATRIX_REVIEW_REQUIRED: &str =
    "Encrypted Matrix requires a recorded independent security review (PRD §22.3, §25 E3).";

/// Part of the build. Credentials, runtime settings and generic adapter reviews
/// cannot promote this composition.
pub fn matrix_reviewed() -> bool {
    #[cfg(feature = "adapter-platform-matrix")]
    {
        sealed::reviewed(include_str!("platform/matrix-review.json"))
    }
    #[cfg(not(feature = "adapter-platform-matrix"))]
    {
        false
    }
}

pub(crate) mod minted;
mod socket;
pub mod staged;
mod telegram;
pub use telegram::telegram_text;
mod transfer;
pub use transfer::slack_text;

use super::schema::{bridge_platform, fixed_error, outside};
use super::{AdapterManifest, BoundAdapter, Finish, Plan, PlanInput, Projection, StepResult};
use crate::value::SecretValue;
use crate::{Custodian, Error, Result};
use rtk_secrets::policy::Destination;
use rtk_types::{Generation, Outcome, SecretHandleId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// Ends every comment this adapter posts to GitHub; an HTML comment is not rendered.
pub const GITHUB_MARK: &str = "<!-- posted by a ratatoskr bridge -->";
pub const MAX_FILE: usize = 512 * 1024;
pub const MAX_DOCUMENT: usize = 768 * 1024;
/// The name of a post: a room and up to 17 Matrix event IDs, with a space between two.
pub const MAX_POST: usize = 18 * 256;
/// Non-secret, creator-fixed routing facts for a platform use. `gateway` is the exact
/// allowed session/upload origin (or the exact callback URL for Twilio verification, and the
/// media origin of an SMS provider that serves received MMS files without authentication).
///
/// Teams: the credential is the bot's client secret, `gateway` its Microsoft Entra token
/// endpoint, and `account` the app ID followed by the path of the connector's service URL, for
/// example `<app id>/teams` for `https://smba.trafficmanager.net/teams/`.
///
/// GitHub: `account` is `owner/repo`, and the credential an access token. For a GitHub App it is
/// `owner/repo#<the App's client ID>`, and the credential the App's private key.
///
/// Matrix: `account` is the bridge account's full user ID. For a dedicated
/// encrypted login, `gateway` holds the device, room and approved public keys.
/// Telegram: `account` is the bot's username.
/// Voice: the credential is a Telnyx API key, `account` the Call Control application's ID followed
/// by the calling number (`<connection id>/+15550100`), and `gateway` the one `wss` origin a call's
/// audio may be streamed to.
///
/// Slack names the host of its socket anew each time, so the `gateway` of its `receive` use may be
/// [`SLACK_SOCKETS`](super::slack_sockets::SLACK_SOCKETS).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Profile {
    pub platform: String,
    pub account: String,
    pub gateway: String,
    pub gateway_pin: [u8; 32],
}
impl Profile {
    pub fn enabled(&self) -> bool {
        enabled(&self.platform)
    }
    pub fn parameters(&self, request: &Request) -> Result<super::ParamMap> {
        use rtk_secrets::policy::Parameter;
        let content = request.encode()?;
        Ok([
            ("platform".into(), Parameter::Text(self.platform.clone())),
            ("account".into(), Parameter::Text(self.account.clone())),
            ("gateway".into(), Parameter::Text(self.gateway.clone())),
            (
                "gateway_pin".into(),
                Parameter::Text(data_encoding::HEXLOWER.encode(&self.gateway_pin)),
            ),
            (
                "content_sha256".into(),
                Parameter::Text(data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&content))),
            ),
        ]
        .into())
    }
}
// All-features folds these arms to true, but isolated builds must keep their distinct gates.
#[allow(clippy::match_like_matches_macro)]
fn enabled(platform: &str) -> bool {
    match platform {
        "email" => cfg!(feature = "adapter-platform-email"),
        "slack" => cfg!(feature = "adapter-platform-slack"),
        "github" => cfg!(feature = "adapter-platform-github"),
        "discord" => cfg!(feature = "adapter-platform-discord"),
        "sms" => cfg!(feature = "adapter-platform-sms"),
        "teams" => cfg!(feature = "adapter-platform-teams"),
        "matrix" => cfg!(feature = "adapter-platform-matrix"),
        "telegram" => cfg!(feature = "adapter-platform-telegram"),
        "twilio" => cfg!(feature = "adapter-platform-twilio"),
        "voice" => cfg!(feature = "adapter-platform-voice"),
        _ => false,
    }
}

/// Plaintext file data, never credential material. Transfers have an aggregate quota.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub name: String,
    pub media_type: String,
    #[serde(with = "serde_bytes")]
    pub bytes: Vec<u8>,
}
impl File {
    fn validate(&self) -> Result<()> {
        if self.name.is_empty()
            || self.name.len() > 255
            || self.media_type.len() > 255
            || self.name.chars().any(char::is_control)
            || self.media_type.chars().any(char::is_control)
            || self.bytes.len() > MAX_FILE
        {
            return Err(outside());
        }
        Ok(())
    }
}
/// The closed grammar carried as the use's content, bound by `content_sha256`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Request {
    /// The bridge owns the closed notice schema. Custody accepts only its bounded encoded
    /// notice and supplies the transport wrapper; this is a separately granted use.
    Notify {
        target: String,
        #[serde(with = "serde_bytes")]
        notice: Vec<u8>,
    },
    Mail {
        from: String,
        to: String,
        #[serde(with = "serde_bytes")]
        mime: Vec<u8>,
    },
    Mailbox {
        mailbox: String,
        after_uid: u32,
        uid_validity: Option<u32>,
        idle: bool,
    },
    Socket {
        acknowledge: Option<String>,
        resume: Option<Cursor>,
    },
    Poll {
        cursor: Option<String>,
    },
    /// Read one Matrix room forward, optionally taking up a direct invitation first.
    Messages {
        invited: bool,
        room: String,
        from: String,
        to: String,
    },
    Post {
        target: String,
        text: String,
        files: Vec<File>,
        /// The thread of `target` it answers in, named by its first message. Slack alone.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thread: Option<String>,
    },
    /// MMS APIs also accept URLs from an operator-declared media host. Uploading that
    /// plaintext is a separate journaled bound use; no token or file-serving key belongs here.
    PostMedia {
        target: String,
        text: String,
        urls: Vec<String>,
    },
    Upload {
        target: String,
        file: File,
    },
    Delete {
        target: String,
        post: String,
    },
    Download {
        url: String,
    },
    TelegramFile {
        file_id: String,
    },
    VerifyTwilio {
        url: String,
        form: String,
        signature: String,
    },
    /// Verify a GitHub webhook delivery (PRD §17.3): the credential is the webhook's secret, a
    /// handle of its own, and only the verdict leaves custody.
    VerifyGithub {
        /// The `X-Hub-Signature-256` header, as received.
        signature: String,
        #[serde(with = "serde_bytes")]
        body: Vec<u8>,
    },
    /// The same for a delivery that was staged before ([`staged`]), named by its SHA-256.
    VerifyStagedGithub {
        signature: String,
        body: [u8; 32],
    },
    /// Verify a request of Slack's HTTP mode (PRD §25 E4): the credential is the app's signing
    /// secret, a handle of its own, and only the verdict leaves custody.
    VerifySlack {
        /// The `X-Slack-Request-Timestamp` header, as received.
        timestamp: String,
        /// The `X-Slack-Signature` header, as received.
        signature: String,
        #[serde(with = "serde_bytes")]
        body: Vec<u8>,
    },
    /// Read one Twilio message for authenticated inbound creation-time checks.
    TwilioMessage {
        sid: String,
    },
    /// Whether the GitHub repository the creator fixed is private now (PRD §25 E3).
    Repository,
    /// What Discord says of one channel: its name, its kind and the channel it belongs to.
    Channel {
        channel: String,
    },
    Phone(PhoneCommand),
    MatrixRelay {
        registration: rtk_types::RegistrationId,
        room: String,
        action: Relay,
    },
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Relay {
    Read {
        since: Option<String>,
        from: Option<String>,
        late: Vec<String>,
    },
    Post {
        text: String,
        files: Vec<File>,
        /// Refused unless this person is alone in the room with the bridge.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        only: Option<String>,
    },
    File {
        event: String,
    },
    /// The device keys pinned for this person, who has to be alone in the room with the bridge.
    Keys {
        user: String,
    },
    End,
}
/// What a voice bridge does with a telephone call (PRD §17.6 "Phone: voice"), in Telnyx's Call
/// Control API. Each command carries the attempt's key, so the provider ignores a repeat.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PhoneCommand {
    /// Ring `to` and stream the call's audio, both ways, over `stream_url`.
    Dial {
        to: String,
        stream_url: String,
    },
    /// Say `text` to the person on `call` with the provider's own voice.
    Speak {
        call: String,
        text: String,
        /// Twilio starts a new bidirectional stream after speaking.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resume: Option<String>,
    },
    /// Turn an incoming call away before it is answered.
    Reject {
        call: String,
    },
    Hangup {
        call: String,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub session: String,
    pub sequence: u64,
}
impl Request {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let bytes = rtk_codec::to_vec(self)?;
        if bytes.len() > MAX_DOCUMENT {
            return Err(outside());
        }
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_DOCUMENT {
            return Err(outside());
        }
        let request: Self = rtk_codec::from_slice(bytes)?;
        match &request {
            Self::MatrixRelay { room, action, .. } => {
                atom(room, 256)?;
                match action {
                    Relay::Post { text, files, only } => {
                        if let Some(user) = only {
                            atom(user, 256)?;
                        }
                        validate_post(text, files)?;
                    }
                    Relay::Keys { user } => atom(user, 256)?,
                    Relay::File { event } => atom(event, 256)?,
                    Relay::Read { since, from, late } => {
                        if late.len() > 128 {
                            return Err(outside());
                        }
                        for token in since.iter().chain(from) {
                            atom(token, 1024)?;
                        }
                        for id in late {
                            atom(id, 256)?;
                        }
                    }
                    Relay::End => {}
                }
            }
            Self::PostMedia { target, text, urls } => {
                atom(target, 256)?;
                if text.len() > 32768 || urls.is_empty() || urls.len() > 16 {
                    return Err(outside());
                }
                for url in urls {
                    if url.len() > 4096
                        || rtk_net::Destination::parse(url)?.protocol() != rtk_net::Protocol::Https
                    {
                        return Err(outside());
                    }
                }
            }
            Self::Notify { target, notice } => {
                atom(target, 256)?;
                rtk_links::notify::validate(notice).map_err(|_| outside())?;
            }
            Self::Post {
                target,
                text,
                files,
                thread,
            } => {
                atom(target, 256)?;
                if let Some(thread) = thread {
                    atom(thread, 64)?;
                }
                validate_post(text, files)?;
            }
            Self::Upload { target, file } => {
                atom(target, 256)?;
                file.validate()?;
            }
            Self::Delete { target, post } => {
                atom(target, 256)?;
                atom(post, MAX_POST)?;
            }
            Self::Mail { from, to, mime } => {
                mail::address(from)?;
                mail::address(to)?;
                if mime.len() > MAX_FILE || mime.contains(&0) {
                    return Err(outside());
                }
            }
            Self::Mailbox { mailbox, .. } => {
                atom(mailbox, 256)?;
            }
            Self::Socket {
                acknowledge,
                resume,
            } => {
                if let Some(id) = acknowledge {
                    atom(id, 256)?;
                }
                if let Some(cursor) = resume {
                    atom(&cursor.session, 256)?;
                }
            }
            Self::Messages { room, from, to, .. } => {
                atom(room, 256)?;
                atom(from, 1024)?;
                atom(to, 1024)?;
            }
            Self::Poll { cursor } => {
                if let Some(cursor) = cursor {
                    atom(cursor, 1024)?;
                }
            }
            Self::Download { url } => {
                if url.len() > 4096
                    || rtk_net::Destination::parse(url)?.protocol() != rtk_net::Protocol::Https
                {
                    return Err(outside());
                }
            }
            Self::TwilioMessage { sid } => {
                atom(sid, 128)?;
            }
            Self::Repository => {}
            Self::Channel { channel } => atom(channel, 32)?,
            Self::TelegramFile { file_id } => {
                atom(file_id, 256)?;
            }
            Self::VerifyGithub { signature, body } => {
                if signature.len() > 128 || body.len() > MAX_FILE {
                    return Err(outside());
                }
            }
            Self::VerifySlack {
                timestamp,
                signature,
                body,
            } => {
                if timestamp.len() > 20 || signature.len() > 128 || body.len() > MAX_FILE {
                    return Err(outside());
                }
            }
            Self::VerifyStagedGithub { signature, .. } => {
                if signature.len() > 128 {
                    return Err(outside());
                }
            }
            Self::VerifyTwilio {
                url,
                form,
                signature,
            } => {
                if url.len() > 4096 || form.len() > 256 * 1024 || signature.len() > 64 {
                    return Err(outside());
                }
            }
            Self::Phone(command) => match command {
                PhoneCommand::Dial { to, stream_url } => {
                    let digits = to.strip_prefix('+').ok_or_else(outside)?;
                    if !(7..=15).contains(&digits.len())
                        || !digits.bytes().all(|b| b.is_ascii_digit())
                        || stream_url.len() > 2048
                        || rtk_net::Destination::parse(stream_url)?.protocol()
                            != rtk_net::Protocol::Wss
                    {
                        return Err(outside());
                    }
                }
                PhoneCommand::Speak { call, text, resume } => {
                    if resume.as_ref().is_some_and(|url| url.len() > 2048) {
                        return Err(outside());
                    }
                    atom(call, 256)?;
                    if text.is_empty() || text.len() > 1024 || text.chars().any(char::is_control) {
                        return Err(outside());
                    }
                }
                PhoneCommand::Reject { call } | PhoneCommand::Hangup { call } => atom(call, 256)?,
            },
        }
        Ok(request)
    }
    pub fn operation(&self) -> &'static str {
        match self {
            Self::MatrixRelay { action, .. } => match action {
                Relay::Post { .. } => "send",
                Relay::File { .. } => "download",
                Relay::Read { .. } | Relay::Keys { .. } | Relay::End => "receive",
            },
            Self::Notify { .. } => "notify",
            Self::Mail { .. }
            | Self::Post { .. }
            | Self::PostMedia { .. }
            | Self::Delete { .. }
            | Self::Phone(_) => "send",
            Self::Mailbox { .. }
            | Self::Socket { .. }
            | Self::Poll { .. }
            | Self::Messages { .. }
            | Self::Channel { .. } => "receive",
            Self::Upload { .. } => "upload",
            Self::Download { .. }
            | Self::TelegramFile { .. }
            | Self::TwilioMessage { .. }
            | Self::Repository => "download",
            Self::VerifyTwilio { .. }
            | Self::VerifyGithub { .. }
            | Self::VerifySlack { .. }
            | Self::VerifyStagedGithub { .. } => "verify",
        }
    }
}
fn validate_post(text: &str, files: &[File]) -> Result<()> {
    if text.len() > 32768
        || files.len() > 16
        || files.iter().map(|f| f.bytes.len()).sum::<usize>() > MAX_FILE
    {
        return Err(outside());
    }
    for file in files {
        file.validate()?;
    }
    Ok(())
}
fn atom(value: &str, max: usize) -> Result<()> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(outside());
    }
    Ok(())
}
#[derive(Clone)]
pub struct PlatformPlan {
    platform: String,
    account: String,
    gateway: String,
    gateway_pin: [u8; 32],
    request: Request,
    effect: Option<rtk_proto::ExtKey>,
    /// The credential this serves, once its use is prepared.
    parent: Option<Box<minted::Parent>>,
}
impl PlatformPlan {
    pub(crate) fn serve(&mut self, parent: minted::Parent) {
        self.parent = Some(Box::new(parent));
    }
    pub(crate) fn duplicate_tolerant(&self) -> bool {
        let kind = match &self.request {
            Request::Notify { .. } => rtk_delivery::OutboundKind::NotifyNotice,
            Request::Delete { .. } => rtk_delivery::OutboundKind::BurnDeletion,
            // Ending a call twice ends it once.
            Request::Phone(PhoneCommand::Reject { .. } | PhoneCommand::Hangup { .. }) => {
                return true;
            }
            Request::Post { .. }
            | Request::Upload { .. }
            | Request::MatrixRelay {
                action: Relay::Post { .. },
                ..
            } if !matches!(self.platform.as_str(), "sms" | "twilio" | "email") => {
                rtk_delivery::OutboundKind::BridgeChat
            }
            _ => return false,
        };
        kind.default_stance() == rtk_types::E3Stance::AtLeastOnce
    }
    pub(crate) fn uses_network(&self) -> bool {
        !matches!(
            self.request,
            Request::VerifyTwilio { .. }
                | Request::VerifyGithub { .. }
                | Request::VerifySlack { .. }
                | Request::VerifyStagedGithub { .. }
        )
    }
}
/// What a person who used a command or a button on a platform is told, at once and alone. It is
/// true whatever becomes of the event: whoever answers knows neither the conversations a bridge
/// serves nor whose account it is.
pub const PROPOSED: &str = "If this conversation is bridged to a Ratatoskr space, this is now a proposal there. Nothing has run. It runs only if someone confirms it on a device of their own: the member your account is linked to or, if it is linked to nobody, someone the space names to approve such requests. If nobody confirms it, it lapses.";
pub(crate) struct Adapter;
impl BoundAdapter for Adapter {
    fn manifest(&self) -> &'static AdapterManifest {
        &bridge_platform::MANIFEST
    }
    fn plan(&self, input: &PlanInput<'_>) -> Result<Plan> {
        // Generated schema validation enforces the closed fields and creator-fixed routing.
        bridge_platform::Operation::parse(input.operation.name, input.params)?;
        let field = |name: &str| match input.params.get(name) {
            Some(rtk_secrets::policy::Parameter::Text(value)) => Ok(value.clone()),
            _ => Err(outside()),
        };
        let pin = data_encoding::HEXLOWER
            .decode(field("gateway_pin")?.as_bytes())
            .map_err(|_| outside())?;
        let request = Request::decode(input.content.ok_or_else(outside)?)?;
        if request.operation() != input.operation.name {
            return Err(outside());
        }
        let platform = field("platform")?;
        let account = field("account")?;
        if let Request::Mail { from, .. } = &request
            && !from.eq_ignore_ascii_case(&account)
        {
            return Err(outside());
        }
        if !enabled(&platform) {
            return Err(Outcome::CapabilityAbsent.into());
        }
        if platform == "twilio"
            && (matches!(&request,Request::Post {files,..} if !files.is_empty())
                || matches!(&request, Request::Upload { .. }))
        {
            return Err(Outcome::CapabilityAbsent.into());
        }
        let allowed = match request {
            Request::PostMedia { .. } => matches!(platform.as_str(), "sms" | "twilio"),
            Request::Notify { .. } => true,
            Request::Mail { .. } | Request::Mailbox { .. } => platform == "email",
            Request::Socket { .. } => matches!(platform.as_str(), "slack" | "discord"),
            Request::MatrixRelay { .. } if !matrix_reviewed() => {
                return Err(Error::new(
                    Outcome::CapabilityAbsent,
                    MATRIX_REVIEW_REQUIRED,
                ));
            }
            Request::MatrixRelay { .. } | Request::Messages { .. } => platform == "matrix",
            Request::Poll { .. } => matches!(platform.as_str(), "matrix" | "telegram"),
            Request::VerifyTwilio { .. } => {
                platform == "twilio" || (platform == "voice" && account.starts_with("AC"))
            }
            Request::TwilioMessage { .. } => platform == "twilio",
            Request::TelegramFile { .. } => platform == "telegram",
            Request::VerifySlack { .. } => platform == "slack",
            Request::VerifyGithub { .. }
            | Request::VerifyStagedGithub { .. }
            | Request::Repository => platform == "github",
            Request::Channel { .. } => platform == "discord",
            Request::Phone(_) => platform == "voice",
            _ => !matches!(platform.as_str(), "email" | "voice"),
        };
        if !allowed {
            return Err(outside());
        }
        let gateway = field("gateway")?;
        // A normal sync can acknowledge to-device messages. Reserve this
        // login for its own relay, including the redaction of its posts.
        if platform == "matrix"
            && gateway.trim_start().starts_with('{')
            && !matches!(
                request,
                Request::MatrixRelay { .. } | Request::Delete { .. }
            )
        {
            return Err(outside());
        }
        Ok(Plan::Platform(PlatformPlan {
            platform,
            account,
            gateway,
            gateway_pin: pin.try_into().map_err(|_| outside())?,
            request,
            effect: input.ext_key,
            parent: None,
        }))
    }
    fn finish(&self, _: &PlanInput<'_>, _: StepResult<'_>) -> Result<Finish> {
        Err(fixed_error())
    }
}

/// Base64 is a binary transport encoding, not a confidentiality boundary.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Output {
    pub status: u16,
    pub body: String,
}
impl Output {
    pub fn decode(bytes: &[u8]) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        if bytes.len() > 1024 * 1024 {
            return Err(fixed_error());
        }
        let output: Self = serde_json::from_slice(bytes).map_err(|_| fixed_error())?;
        let body = data_encoding::BASE64
            .decode(output.body.as_bytes())
            .map_err(|_| fixed_error())?;
        Ok((output.status, Zeroizing::new(body)))
    }
}

enum Session {
    Socket(socket::Session),
    Mailbox(mail::Session),
}
type SharedSession = Arc<tokio::sync::Mutex<Option<Session>>>;
struct Slot {
    handle: SecretHandleId,
    generation: Generation,
    stop: tokio::sync::watch::Sender<bool>,
    touched: Timestamp,
    session: SharedSession,
}
#[derive(Default)]
pub(crate) struct Sessions(
    Mutex<SessionRegistry>,
    tokio::sync::Mutex<minted::Tokens>,
    #[cfg(feature = "adapter-platform-matrix")] tokio::sync::Mutex<()>,
);
#[derive(Default)]
struct SessionRegistry {
    slots: BTreeMap<[u8; 32], Slot>,
    retired: BTreeMap<SecretHandleId, Generation>,
}
impl Sessions {
    fn slot(
        &self,
        key: [u8; 32],
        handle: SecretHandleId,
        generation: Generation,
        now: Timestamp,
    ) -> Result<(SharedSession, tokio::sync::watch::Receiver<bool>)> {
        let mut registry = self
            .0
            .lock()
            .map_err(|_| Error::failed("session registry"))?;
        if registry
            .retired
            .get(&handle)
            .is_some_and(|last| *last >= generation)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let slots = &mut registry.slots;
        slots.retain(|_, s| {
            Arc::strong_count(&s.session) > 1
                || now.saturating_since(s.touched) < rtk_types::DurationMs::from_mins(5)
        });
        if let Some(slot) = slots.get_mut(&key) {
            slot.touched = now;
            return Ok((slot.session.clone(), slot.stop.subscribe()));
        }
        if slots.len() >= 64 {
            return Err(Outcome::Overloaded.into());
        }
        let session = Arc::new(tokio::sync::Mutex::new(None));
        let (stop, stopped) = tokio::sync::watch::channel(false);
        slots.insert(
            key,
            Slot {
                handle,
                generation,
                stop,
                touched: now,
                session: session.clone(),
            },
        );
        Ok((session, stopped))
    }
    async fn retire(&self, handle: SecretHandleId, through: Generation) -> Result<()> {
        let sessions = {
            let mut registry = self
                .0
                .lock()
                .map_err(|_| Error::failed("session registry"))?;
            registry
                .retired
                .entry(handle)
                .and_modify(|last| *last = (*last).max(through))
                .or_insert(through);
            let keys: Vec<_> = registry
                .slots
                .iter()
                .filter(|(_, s)| s.handle == handle && s.generation <= through)
                .map(|(key, _)| *key)
                .collect();
            keys.into_iter()
                .filter_map(|key| registry.slots.remove(&key))
                .collect::<Vec<_>>()
        };
        for slot in &sessions {
            slot.stop.send_replace(true);
        }
        for slot in sessions {
            if let Some(session) = slot.session.lock().await.take() {
                match session {
                    Session::Socket(mut socket) => socket.shutdown().await,
                    Session::Mailbox(mailbox) => drop(mailbox),
                }
            }
        }
        Ok(())
    }
}
/// GitHub signs the raw body: `sha256=` and the lowercase hex HMAC-SHA-256.
fn hmac_verdict(
    value: &SecretValue,
    tag: Option<&str>,
    signed: &[u8],
) -> Result<(u16, Zeroizing<Vec<u8>>)> {
    let tag: Option<[u8; 32]> = tag
        .and_then(|hex| data_encoding::HEXLOWER.decode(hex.as_bytes()).ok())
        .and_then(|tag| tag.try_into().ok());
    let valid =
        tag.is_some_and(|tag| rtk_crypto::verify_hmac_sha256(value.expose(), signed, &tag).is_ok());
    let verdict =
        serde_json::to_vec(&serde_json::json!({"valid":valid})).map_err(|_| fixed_error())?;
    Ok((200, Zeroizing::new(verdict)))
}
impl Custodian {
    pub(crate) async fn execute_platform(
        &self,
        plan: &PlatformPlan,
        destination: &Destination,
        value: &SecretValue,
        handle: SecretHandleId,
        generation: Generation,
        received: &crate::usepath::Received,
    ) -> Result<Projection> {
        #[cfg(feature = "adapter-platform-github")]
        let minted = self
            .github_token(plan, destination, value, received)
            .await?;
        #[cfg(feature = "adapter-platform-github")]
        let value = minted.as_ref().unwrap_or(value);
        let (status, body) = match &plan.request {
            #[cfg(feature = "adapter-platform-matrix")]
            Request::MatrixRelay {
                registration,
                room,
                action,
            } => {
                // The use journals the typed outcome. The SDK records device keys on tracing
                // spans, and no program of ours installs a subscriber that would keep them.
                self.matrix_relay(
                    plan,
                    destination,
                    value,
                    handle,
                    generation,
                    received,
                    *registration,
                    room,
                    action,
                )
                .await?
            }
            Request::Notify { target, notice } if plan.platform == "email" => {
                mail::address(&plan.account)?;
                mail::address(target)?;
                let mut mime = format!(
                    "From: {}\r\nTo: {target}\r\nSubject: Ratatoskr activity\r\nMIME-Version: 1.0\r\nContent-Type: application/json; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n",
                    plan.account
                );
                // RFC 2045 §6.8. 57 bytes give one 76-character line.
                for chunk in notice.chunks(57) {
                    data_encoding::BASE64.encode_append(chunk, &mut mime);
                    mime.push_str("\r\n");
                }
                self.platform_mail(
                    plan,
                    destination,
                    value,
                    received,
                    &plan.account,
                    target,
                    mime.as_bytes(),
                )
                .await?
            }
            Request::Notify { target, notice } => {
                let mut post = plan.clone();
                post.request = Request::Post {
                    target: target.clone(),
                    text: std::str::from_utf8(notice).map_err(|_| outside())?.into(),
                    files: vec![],
                    thread: None,
                };
                self.platform_transfer(&post, destination, value, received)
                    .await?
            }
            Request::Mail { from, to, mime } => {
                self.platform_mail(plan, destination, value, received, from, to, mime)
                    .await?
            }
            Request::Mailbox { .. } | Request::Socket { .. } => {
                let key = rtk_crypto::sha256(&rtk_codec::to_vec(&(
                    handle,
                    generation,
                    destination,
                    &plan.platform,
                    &plan.account,
                    &plan.gateway,
                    plan.gateway_pin,
                ))?);
                let (slot, mut stopped) =
                    self.inner
                        .platform_sessions
                        .slot(key, handle, generation, self.now())?;
                let mut held = slot
                    .try_lock()
                    .map_err(|_| Error::from(Outcome::Overloaded))?;
                // On cancellation/error, the removed session drops, including its TLS socket.
                let session = held.take();
                let operation = async {
                    Ok::<_, Error>(match &plan.request {
                        Request::Mailbox { .. } => {
                            self.platform_mailbox(plan, destination, value, session, received)
                                .await?
                        }
                        _ => {
                            self.platform_socket(plan, destination, value, received, session)
                                .await?
                        }
                    })
                };
                let (session, body) = tokio::select! {
                    biased;
                    _ = stopped.wait_for(|stop| *stop) => return Err(Outcome::PolicyDenied.into()),
                    result = operation => result?,
                };
                *held = Some(session);
                (200, Zeroizing::new(body))
            }
            #[cfg(feature = "adapter-platform-twilio")]
            Request::VerifyTwilio {
                url,
                form,
                signature,
            } => {
                use hmac::{Hmac, KeyInit, Mac};
                let permitted = if plan.platform == "voice" {
                    let prefix = format!("{}/media/", plan.gateway.trim_end_matches('/'));
                    let token = url.strip_prefix(&prefix);
                    (!form.is_empty() && url == &plan.gateway)
                        || (form.is_empty()
                            && token.is_some_and(|s| {
                                s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
                            }))
                } else {
                    url == &plan.gateway
                };
                if !permitted {
                    return Err(outside());
                }
                let mut fields: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for (key, value) in url::form_urlencoded::parse(form.as_bytes()) {
                    fields.entry(key.into()).or_default().push(value.into());
                }
                if fields.len() > 128 {
                    return Err(outside());
                }
                let mut data = url.as_bytes().to_vec();
                for (key, mut values) in fields {
                    values.sort();
                    values.dedup();
                    for value in values {
                        data.extend(key.as_bytes());
                        data.extend(value.as_bytes());
                    }
                }
                let mut mac = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(value.expose())
                    .map_err(|_| outside())?;
                mac.update(&data);
                let tag = data_encoding::BASE64
                    .decode(signature.as_bytes())
                    .map_err(|_| outside())?;
                let valid = mac.verify_slice(&tag).is_ok();
                (
                    200,
                    Zeroizing::new(
                        serde_json::to_vec(&serde_json::json!({"valid":valid}))
                            .map_err(|_| fixed_error())?,
                    ),
                )
            }
            Request::VerifyGithub { signature, body } => {
                hmac_verdict(value, signature.strip_prefix("sha256="), body)?
            }
            Request::VerifyStagedGithub { signature, body } => hmac_verdict(
                value,
                signature.strip_prefix("sha256="),
                &self.staged(body)?,
            )?,
            Request::VerifySlack {
                timestamp,
                signature,
                body,
            } => {
                let mut signed = Zeroizing::new(format!("v0:{timestamp}:").into_bytes());
                signed.extend_from_slice(body);
                hmac_verdict(value, signature.strip_prefix("v0="), &signed)?
            }
            #[cfg(not(feature = "adapter-platform-twilio"))]
            Request::VerifyTwilio { .. } => return Err(Outcome::CapabilityAbsent.into()),
            _ => {
                self.platform_transfer(plan, destination, value, received)
                    .await?
            }
        };
        // Match the SDK HTTP boundary's ambiguous statuses. Do not cache a transient
        // refusal as a completed use: a later journaled chat/notify attempt must reach the
        // provider again; an at-most-once mail/phone use remains unknown for reconciliation.
        if matches!(plan.request.operation(), "send" | "notify" | "upload")
            && (matches!(status, 408 | 425 | 429) || status >= 500)
        {
            return Err(Error::unknown("transient platform outcome"));
        }
        // Scrub the raw response before its binary transport encoding (and the projection again
        // in usepath). Toward a Tier L release nothing is scrubbed: every reply was kept as it
        // arrived, before the transient-status check above, for the release's check.
        let body = received.scrub(
            &crate::scrub::Scrubber::new(value.expose()),
            &body,
            handle.to_string().as_bytes(),
        );
        bridge_platform::project(
            plan.request.operation(),
            &serde_json::json!({
                "status": status, "body": data_encoding::BASE64.encode(&body)
            }),
        )
    }
}
