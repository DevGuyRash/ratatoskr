//! Production native platform transport through the existing authenticated custodian use socket. The
//! endpoint supplies its passport signer; only the custodian injects a credential and dials.
use crate::outbound::{PlatformRequest, PlatformTransport};
use crate::{Platform, Result};
use rtk_custodian::protocol::{GateAnswer, GateCall, UseCall};
use rtk_sdk::{CallResult, EffectPermit, ExternalResponse};
use rtk_types::{Outcome, SecretHandleId};
use std::{future::Future, path::PathBuf, sync::Arc};

use rtk_custodian::adapter::platform::{Output, Profile, Request};
/// Builds the authenticated passport using current gate/cell/policy facts. The request
/// grammar, public routing and journal permit are independently checked before IPC.
pub trait BoundUseAuthorizer: Send + Sync {
    fn authorize_bound(
        &self,
        handle: SecretHandleId,
        profile: &Profile,
        request: &Request,
        effect: Option<&EffectPermit>,
    ) -> impl Future<Output = Result<UseCall>> + Send;
    /// Publish the custodian-signed use-ledger record of a finished use to the secret's
    /// space (PRD §7.11). The default has nowhere to publish.
    fn record_use(
        &self,
        ledger: rtk_proto::Signed<rtk_custodian::UseLedgerEntry>,
    ) -> impl Future<Output = Result<()>> + Send {
        let _ = ledger;
        async { Ok(()) }
    }
    /// Publish the record of a verification use that found no valid signature. Whoever knows a
    /// callback's URL can cause one, so an endpoint may gather them before it tells the space.
    fn record_rejection(
        &self,
        ledger: rtk_proto::Signed<rtk_custodian::UseLedgerEntry>,
    ) -> impl Future<Output = Result<()>> + Send {
        self.record_use(ledger)
    }
}
/// How an endpoint reaches its custodian's gate: the authenticated local socket of a
/// separately run custodian, or the supervisor's channel to the managed custodian child.
pub trait Gate: Send + Sync {
    fn call(&self, call: GateCall) -> impl Future<Output = Result<GateAnswer>> + Send;
}
impl<A: BoundUseAuthorizer + ?Sized> BoundUseAuthorizer for Arc<A> {
    fn authorize_bound(
        &self,
        handle: SecretHandleId,
        profile: &Profile,
        request: &Request,
        effect: Option<&EffectPermit>,
    ) -> impl Future<Output = Result<UseCall>> + Send {
        (**self).authorize_bound(handle, profile, request, effect)
    }
    fn record_use(
        &self,
        ledger: rtk_proto::Signed<rtk_custodian::UseLedgerEntry>,
    ) -> impl Future<Output = Result<()>> + Send {
        (**self).record_use(ledger)
    }
    fn record_rejection(
        &self,
        ledger: rtk_proto::Signed<rtk_custodian::UseLedgerEntry>,
    ) -> impl Future<Output = Result<()>> + Send {
        (**self).record_rejection(ledger)
    }
}
impl<G: Gate + ?Sized> Gate for Arc<G> {
    fn call(&self, call: GateCall) -> impl Future<Output = Result<GateAnswer>> + Send {
        (**self).call(call)
    }
}
/// The custodian's authenticated use socket. The token is for IPC only.
pub struct SocketGate {
    socket: PathBuf,
    token: Arc<rtk_ipc::ClientToken>,
}
impl SocketGate {
    pub fn new(socket: PathBuf, token: Arc<rtk_ipc::ClientToken>) -> Self {
        Self { socket, token }
    }
}
impl Gate for SocketGate {
    async fn call(&self, call: GateCall) -> Result<GateAnswer> {
        rtk_custodian::serve::gate(&self.socket, &self.token, &call)
            .await
            .map_err(crate::error::mapped)
    }
}
/// Native platform client over the custodian's gate. This object contains a gate and a
/// SecretHandleId at call time, never provider values.
pub struct CustodianPlatform<A, G = SocketGate> {
    gate: G,
    origin: rtk_net::Origin,
    profile: Profile,
    authorizer: A,
}
impl<A: BoundUseAuthorizer> CustodianPlatform<A, SocketGate> {
    pub fn new(
        socket: PathBuf,
        token: Arc<rtk_ipc::ClientToken>,
        origin: rtk_net::Origin,
        profile: Profile,
        authorizer: A,
    ) -> Self {
        Self::with_gate(SocketGate::new(socket, token), origin, profile, authorizer)
    }
}
impl<A: BoundUseAuthorizer, G: Gate> CustodianPlatform<A, G> {
    pub fn with_gate(gate: G, origin: rtk_net::Origin, profile: Profile, authorizer: A) -> Self {
        Self {
            gate,
            origin,
            profile,
            authorizer,
        }
    }
    pub async fn use_bound(
        &self,
        handle: SecretHandleId,
        request: Request,
        permit: Option<&EffectPermit>,
    ) -> Result<(u16, zeroize::Zeroizing<Vec<u8>>)> {
        if !self.profile.enabled() {
            return Err(Outcome::CapabilityAbsent.into());
        }
        let mutation = matches!(request.operation(), "send" | "upload" | "notify");
        if mutation && permit.is_none() {
            return Err(Outcome::JournalUnavailable.into());
        }
        let content = request.encode().map_err(crate::error::mapped)?;
        let params = self
            .profile
            .parameters(&request)
            .map_err(crate::error::mapped)?;
        let expected = rtk_codec::to_vec(&params).map_err(crate::error::malformed)?;
        let call = self
            .authorizer
            .authorize_bound(handle, &self.profile, &request, permit)
            .await?;
        let signed = &call.passport.statement;
        let effect = permit.map_or(
            rtk_proto::UseEffect::Internal,
            EffectPermit::custodian_effect,
        );
        if signed.handle != handle
            || signed.effect != effect
            || signed.use_name != format!("bound:bridge-platform:{}", request.operation())
            || signed.parameters != expected
            || call.content.as_ref().map(|c| c.as_slice()) != Some(content.as_slice())
            || permit.is_some_and(|p| signed.space != p.space || signed.request_id != p.request)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let answer = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            self.gate.call(GateCall::Use(Box::new(call))),
        )
        .await
        .map_err(|_| crate::Error(Outcome::OutcomeUnknown { reason: None }))??;
        match answer {
            GateAnswer::Use(answer) => {
                let result = match answer.result {
                    rtk_proto::UseResult::Done { output, .. } => {
                        Output::decode(&output).map_err(crate::error::mapped)
                    }
                    rtk_proto::UseResult::Refused(o) => Err(o.into()),
                };
                if let Some(ledger) = answer.ledger {
                    // The use happened or was refused on the record; if that record cannot be
                    // published the caller cannot know what the space was told.
                    let rejected = request.operation() == "verify"
                        && !result
                            .as_ref()
                            .is_ok_and(|(_, body)| valid(body) == Some(true));
                    let recorded = if rejected {
                        self.authorizer.record_rejection(ledger).await
                    } else {
                        self.authorizer.record_use(ledger).await
                    };
                    recorded.map_err(|_| crate::Error(Outcome::OutcomeUnknown { reason: None }))?;
                }
                result
            }
            GateAnswer::Refused(o) => Err(o.into()),
            _ => Err(Outcome::Malformed.into()),
        }
    }
}
/// What a verification use answered of the signature it was asked about.
fn valid(body: &[u8]) -> Option<bool> {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()?
        .get("valid")?
        .as_bool()
}
impl<A: BoundUseAuthorizer, G: Gate> CustodianPlatform<A, G> {
    /// Whether the custodian finds the signature in `request`, a verification use, valid.
    pub(crate) async fn verdict(&self, handle: SecretHandleId, request: Request) -> Result<bool> {
        let (status, bytes) = self.use_bound(handle, request, None).await?;
        match valid(&bytes) {
            Some(valid) if status == 200 => Ok(valid),
            _ => Err(Outcome::TargetUnavailable.into()),
        }
    }
}
impl<A: BoundUseAuthorizer, G: Gate> PlatformTransport for CustodianPlatform<A, G> {
    fn origin(&self) -> &str {
        self.origin.as_str()
    }
    fn request(
        &self,
        delivery: &crate::outbound::Delivery,
        registration: &crate::registration::Registration,
    ) -> Result<PlatformRequest> {
        let expected = registration.config().platform.name();
        if self.profile.platform != expected
            && !(expected == "sms" && self.profile.platform == "twilio")
        {
            return Err(Outcome::TargetMismatch.into());
        }
        if registration.config().platform == Platform::Github
            && self.profile.account != registration.config().namespace
        {
            return Err(Outcome::TargetMismatch.into());
        }
        delivery.bound_request(registration, &self.profile.account)
    }
    async fn send(
        &self,
        handle: SecretHandleId,
        request: PlatformRequest,
        permit: &EffectPermit,
    ) -> CallResult {
        let failure = |o: Outcome| match o {
            Outcome::OutcomeUnknown { .. } | Outcome::TargetUnavailable => {
                CallResult::Ambiguous(ExternalResponse {
                    status: None,
                    body: vec![],
                })
            }
            _ => CallResult::Refused(ExternalResponse {
                status: Some(403),
                body: o.to_string().into_bytes(),
            }),
        };
        if request.method != "BOUND" {
            return failure(Outcome::PolicyDenied);
        }
        let request = match Request::decode(&request.body) {
            Ok(r) => r,
            Err(e) => return failure(e.outcome),
        };
        match self.use_bound(handle, request, Some(permit)).await {
            Ok((status, body)) => {
                let response = ExternalResponse {
                    status: Some(status),
                    body: body.to_vec(),
                };
                match status {
                    200..=299 => CallResult::Done(response),
                    400 | 401 | 403 | 404 | 410 | 413 | 422 => CallResult::Refused(response),
                    _ => CallResult::Ambiguous(response),
                }
            }
            Err(e) => failure(e.0),
        }
    }
}

/// Non-secret session continuation. Persist it only after committing the event's SDK receipt.
/// Slack acknowledgments are sent by the next poll, after the caller has persisted that receipt.
pub enum Session {
    /// Nothing new.
    Quiet,
    /// The connection's own position moved with nothing to take in.
    Position(rtk_custodian::adapter::platform::Cursor),
    /// The platform ended the session for good: its position is forgotten and the next read
    /// starts a new one.
    Ended,
    Event(SessionEvent),
}
pub struct SessionEvent {
    /// A refused event still carries its acknowledgment/cursor and must be advanced.
    pub event: Result<crate::ingest::VerifiedEvent>,
    pub acknowledge: Option<String>,
    pub cursor: Option<rtk_custodian::adapter::platform::Cursor>,
}
impl<A: BoundUseAuthorizer, G: Gate> CustodianPlatform<A, G> {
    pub async fn receive(
        &self,
        handle: SecretHandleId,
        source: &str,
        acknowledge: Option<String>,
        resume: Option<rtk_custodian::adapter::platform::Cursor>,
        now: rtk_types::Timestamp,
    ) -> Result<Session> {
        let (status, bytes) = self
            .use_bound(
                handle,
                Request::Socket {
                    acknowledge,
                    resume,
                },
                None,
            )
            .await?;
        if status != 200 {
            return Err(Outcome::TargetUnavailable.into());
        }
        let json: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(crate::error::malformed)?;
        let platform = match self.profile.platform.as_str() {
            "slack" => Platform::Slack,
            "discord" => Platform::Discord,
            _ => return Err(Outcome::CapabilityAbsent.into()),
        };
        let cursor = json
            .get("cursor")
            .filter(|v| !v.is_null())
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(crate::error::malformed)?;
        if json.get("invalid_session") == Some(&serde_json::Value::Bool(true)) {
            return Ok(Session::Ended);
        }
        if json.get("event").is_none_or(serde_json::Value::is_null) {
            return Ok(cursor.map_or(Session::Quiet, Session::Position));
        }
        let event = crate::ingest::connection_event(
            platform,
            source,
            json.get("event")
                .cloned()
                .unwrap_or(serde_json::Value::Null),
            json.get("acknowledge").and_then(|v| v.as_str()),
            now,
        );
        let acknowledge = json
            .get("acknowledge")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        Ok(Session::Event(SessionEvent {
            event,
            acknowledge,
            cursor,
        }))
    }
}
pub struct AuthenticatedFiles<'a, A, G = SocketGate> {
    pub transport: &'a CustodianPlatform<A, G>,
    pub credential: SecretHandleId,
}
impl<A: BoundUseAuthorizer, G: Gate> crate::ingest::AttachmentSource
    for AuthenticatedFiles<'_, A, G>
{
    async fn fetch(
        &self,
        file: &crate::ingest::IncomingFile,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let request = if self.transport.profile.platform == "telegram" {
            let id = file
                .url
                .strip_prefix("https://telegram.invalid/file/")
                .ok_or(crate::Error(Outcome::PolicyDenied))?;
            let form = format!("id={id}");
            let decoded = url::form_urlencoded::parse(form.as_bytes())
                .next()
                .ok_or(crate::Error(Outcome::Malformed))?
                .1
                .into_owned();
            Request::TelegramFile { file_id: decoded }
        } else {
            Request::Download {
                url: file.url.clone(),
            }
        };
        let (status, bytes) = self
            .transport
            .use_bound(self.credential, request, None)
            .await?;
        if bytes.len() > rtk_custodian::adapter::platform::MAX_FILE {
            return Err(Outcome::Overloaded.into());
        }
        if status != 200 {
            return Err(Outcome::NotFound.into());
        }
        Ok(bytes)
    }
}

#[cfg(feature = "email")]
pub struct MailboxEvent {
    pub(crate) source: String,
    pub(crate) namespace: String,
    pub(crate) id: String,
    pub(crate) mime: zeroize::Zeroizing<Vec<u8>>,
    pub uid: u32,
    pub uid_validity: u32,
}
#[cfg(feature = "email")]
impl<A: BoundUseAuthorizer, G: Gate> CustodianPlatform<A, G> {
    pub async fn receive_mail(
        &self,
        handle: SecretHandleId,
        mailbox: String,
        after_uid: u32,
        uid_validity: Option<u32>,
        idle: bool,
    ) -> Result<Option<MailboxEvent>> {
        if self.profile.platform != "email" {
            return Err(Outcome::PolicyDenied.into());
        }
        let (status, bytes) = self
            .use_bound(
                handle,
                Request::Mailbox {
                    mailbox,
                    after_uid,
                    uid_validity,
                    idle,
                },
                None,
            )
            .await?;
        if status != 200 {
            return Err(Outcome::TargetUnavailable.into());
        }
        let json: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(crate::error::malformed)?;
        let Some(mail) = json.get("mail").and_then(|v| v.as_str()) else {
            return Ok(None);
        };
        let uid = u32::try_from(
            json.get("uid")
                .and_then(|v| v.as_u64())
                .ok_or(crate::Error(Outcome::Malformed))?,
        )
        .map_err(crate::error::malformed)?;
        let validity = u32::try_from(
            json.get("uid_validity")
                .and_then(|v| v.as_u64())
                .ok_or(crate::Error(Outcome::Malformed))?,
        )
        .map_err(crate::error::malformed)?;
        if uid <= after_uid || validity == 0 {
            return Err(Outcome::Malformed.into());
        }
        Ok(Some(MailboxEvent {
            source: format!("email/{}", self.profile.account),
            namespace: self.profile.account.clone(),
            id: format!("{validity}/{uid}"),
            mime: zeroize::Zeroizing::new(
                data_encoding::BASE64
                    .decode(mail.as_bytes())
                    .map_err(crate::error::malformed)?,
            ),
            uid,
            uid_validity: validity,
        }))
    }
}

/// Commit every event's SDK receipt before persisting `next_cursor` and polling again.
pub struct PollBatch {
    pub events: Vec<crate::ingest::VerifiedEvent>,
    pub next_cursor: String,
    /// Typed per-event refusals; they do not hold the batch cursor back.
    pub skipped: Vec<Outcome>,
}
impl<A: BoundUseAuthorizer, G: Gate> CustodianPlatform<A, G> {
    pub async fn poll(
        &self,
        handle: SecretHandleId,
        source: &str,
        namespace: &str,
        cursor: Option<String>,
        now: rtk_types::Timestamp,
    ) -> Result<PollBatch> {
        let platform = match self.profile.platform.as_str() {
            "matrix" => Platform::Matrix,
            "telegram" => Platform::Telegram,
            _ => return Err(Outcome::CapabilityAbsent.into()),
        };
        platform.require(Some(handle))?;
        let (status, bytes) = self
            .use_bound(
                handle,
                Request::Poll {
                    cursor: cursor.clone(),
                },
                None,
            )
            .await?;
        if status != 200 {
            return Err(Outcome::TargetUnavailable.into());
        }
        let json: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(crate::error::malformed)?;
        let mut events = vec![];
        let mut skipped = vec![];
        let next_cursor = if platform == Platform::Matrix {
            let next = json
                .get("next_batch")
                .and_then(|v| v.as_str())
                .ok_or(crate::Error(Outcome::Malformed))?
                .to_owned();
            if let Some(rooms) = json.pointer("/rooms/join").and_then(|v| v.as_object()) {
                for (room, state) in rooms {
                    if let Some(items) =
                        state.pointer("/timeline/events").and_then(|v| v.as_array())
                    {
                        for item in items {
                            let kind = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
                            if kind == "m.room.encrypted" {
                                skipped.push(Outcome::CapabilityAbsent);
                                continue;
                            }
                            if kind != "m.room.message"
                                || item
                                    .pointer("/content/org.ratatoskr.bridge")
                                    .and_then(|v| v.as_bool())
                                    == Some(true)
                                || item.get("sender").and_then(|v| v.as_str())
                                    == Some(&self.profile.account)
                            {
                                continue;
                            }
                            let parsed = (|| -> Result<crate::ingest::VerifiedEvent> {
                                let mut event = item.clone();
                                event["bridge_workspace"] = namespace.into();
                                event["room_id"] = room.as_str().into();
                                if let Some(uri) =
                                    item.pointer("/content/url").and_then(|v| v.as_str())
                                {
                                    let (server, id) = uri
                                        .strip_prefix("mxc://")
                                        .and_then(|s| s.split_once('/'))
                                        .ok_or(crate::Error(Outcome::Malformed))?;
                                    let enc = |s: &str| {
                                        url::form_urlencoded::byte_serialize(s.as_bytes())
                                            .collect::<String>()
                                    };
                                    event["attachments"] = serde_json::json!([{"url":format!("{}/_matrix/client/v1/media/download/{}/{}",self.origin.as_str(),enc(server),enc(id)),"name":item.pointer("/content/body"),"content_type":item.pointer("/content/info/mimetype")}]);
                                }
                                crate::ingest::connection_event(platform, source, event, None, now)
                            })();
                            match parsed {
                                Ok(event) => events.push(event),
                                Err(error) => skipped.push(error.0),
                            }
                            if events.len() > 128 {
                                return Err(Outcome::Overloaded.into());
                            }
                        }
                    }
                }
            }
            next
        } else {
            if json.get("ok") != Some(&serde_json::Value::Bool(true)) {
                return Err(Outcome::TargetUnavailable.into());
            }
            let items = json
                .get("result")
                .and_then(|v| v.as_array())
                .ok_or(crate::Error(Outcome::Malformed))?;
            if items.len() > 16 {
                return Err(Outcome::Overloaded.into());
            }
            let mut next = cursor
                .as_deref()
                .unwrap_or("0")
                .parse::<u64>()
                .map_err(crate::error::malformed)?;
            for item in items {
                let id = item
                    .get("update_id")
                    .and_then(|v| v.as_u64())
                    .ok_or(crate::Error(Outcome::Malformed))?;
                next = next.max(id.checked_add(1).ok_or(crate::Error(Outcome::Malformed))?);
                let message = item
                    .get("message")
                    .or_else(|| item.pointer("/callback_query/message"));
                let Some(message) = message else {
                    continue;
                };
                if item
                    .pointer("/callback_query/from/is_bot")
                    .or_else(|| message.pointer("/from/is_bot"))
                    .and_then(|v| v.as_bool())
                    == Some(true)
                {
                    continue;
                }
                let parsed = (|| -> Result<crate::ingest::VerifiedEvent> {
                    let mut event = item.clone();
                    event["bridge_workspace"] = namespace.into();
                    let document = message.get("document").or_else(|| {
                        message
                            .get("photo")
                            .and_then(|v| v.as_array())
                            .and_then(|v| v.last())
                    });
                    if let Some(file) = document {
                        let id = file
                            .get("file_id")
                            .and_then(|v| v.as_str())
                            .ok_or(crate::Error(Outcome::Malformed))?;
                        event["attachments"] = serde_json::json!([{"url":format!("https://telegram.invalid/file/{}",url::form_urlencoded::byte_serialize(id.as_bytes()).collect::<String>()),"name":file.get("file_name").and_then(|v|v.as_str()).unwrap_or("attachment"),"content_type":file.get("mime_type").and_then(|v|v.as_str()).unwrap_or("application/octet-stream")}]);
                    }
                    crate::ingest::connection_event(platform, source, event, None, now)
                })();
                match parsed {
                    Ok(event) => events.push(event),
                    Err(error) => skipped.push(error.0),
                }
            }
            next.to_string()
        };
        Ok(PollBatch {
            events,
            next_cursor,
            skipped,
        })
    }
}

#[cfg(feature = "sms")]
impl<A: BoundUseAuthorizer, G: Gate> CustodianPlatform<A, G> {
    /// Twilio does not timestamp its request signature. Verify the exact configured callback
    /// URL/form, then fetch the message over authenticated TLS to check its creation time and
    /// sender. An old signed request cannot become a new event after dedup retention expires.
    ///
    /// `self` reads the message and `verify` judges the signature: they are two uses of one
    /// credential whose creator fixes different routing for each (the sending number, and the
    /// callback URL the signature covers).
    #[allow(clippy::too_many_arguments)]
    pub async fn verify_twilio(
        &self,
        verify: &Self,
        handle: SecretHandleId,
        source: &str,
        url: String,
        form: String,
        signature: String,
        now: rtk_types::Timestamp,
    ) -> Result<crate::ingest::VerifiedEvent> {
        if self.profile.platform != "twilio" {
            return Err(Outcome::PolicyDenied.into());
        }
        let mut fields = std::collections::BTreeMap::new();
        for (k, v) in url::form_urlencoded::parse(form.as_bytes()) {
            if fields.insert(k.into_owned(), v.into_owned()).is_some() || fields.len() > 128 {
                return Err(Outcome::Malformed.into());
            }
        }
        let get = |k: &str| {
            fields
                .get(k)
                .cloned()
                .ok_or(crate::Error(Outcome::Malformed))
        };
        let sid = get("MessageSid")?;
        crate::store::check_id(&sid)?;
        if !verify
            .verdict(
                handle,
                Request::VerifyTwilio {
                    url,
                    form,
                    signature,
                },
            )
            .await?
        {
            return Err(Outcome::SignatureInvalid.into());
        }
        let (status, bytes) = self
            .use_bound(handle, Request::TwilioMessage { sid: sid.clone() }, None)
            .await?;
        match status {
            200 => {}
            // Signed by the account and unknown to it: not a message this account received.
            404 => return Err(Outcome::SignatureInvalid.into()),
            _ => return Err(Outcome::TargetUnavailable.into()),
        }
        let message: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(crate::error::malformed)?;
        let stamp = message
            .get("date_created")
            .and_then(|v| v.as_str())
            .ok_or(crate::Error(Outcome::Malformed))?;
        let stamp =
            time::OffsetDateTime::parse(stamp, &time::format_description::well_known::Rfc2822)
                .map_err(crate::error::malformed)?
                .unix_timestamp();
        if !crate::ingest::connection_fresh(stamp, now)
            || message.get("sid").and_then(|v| v.as_str()) != Some(&sid)
            || message.get("from").and_then(|v| v.as_str()) != Some(get("From")?.as_str())
            || message.get("body").and_then(|v| v.as_str()) != Some(get("Body")?.as_str())
            || message.get("direction").and_then(|v| v.as_str()) != Some("inbound")
        {
            return Err(Outcome::SignatureInvalid.into());
        }
        let n: usize = fields
            .get("NumMedia")
            .map(String::as_str)
            .unwrap_or("0")
            .parse()
            .map_err(crate::error::malformed)?;
        if n > 16 {
            return Err(Outcome::Malformed.into());
        }
        let mut media = vec![];
        for i in 0..n {
            media.push(serde_json::json!({"url":get(&format!("MediaUrl{i}"))?,"content_type":get(&format!("MediaContentType{i}"))?}));
        }
        let json = serde_json::json!({"data":{"payload":{"id":sid,"messaging_profile_id":self.profile.account,"from":{"phone_number":get("From")?},"text":get("Body")?,"media":media}}});
        crate::ingest::twilio_event(source, json)
    }
}

/// Where a bound connection last left off, per attachment: the acknowledgment the next socket
/// read sends, the mailbox position, or the poll cursor. Written only after the SDK holds the
/// receipts of everything before it.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct Position {
    acknowledge: Option<String>,
    resume: Option<rtk_custodian::adapter::platform::Cursor>,
    poll: Option<String>,
    mail: Option<(u32, u32)>,
}
pub enum Progress {
    None,
    Socket {
        acknowledge: Option<String>,
        resume: Option<rtk_custodian::adapter::platform::Cursor>,
    },
    /// The session cannot be resumed: its position is forgotten.
    Ended,
    Poll(String),
    Mail(u32, u32),
}

/// The outbound-connected inbound transports of a platform (PRD §17.6 platform table): Slack
/// Socket Mode and the Discord gateway, IMAP mailbox reads, and Matrix and Telegram polling,
/// each a bound use of the bridge's own credential through the custodian.
pub struct CustodianInbound<A, G = SocketGate> {
    pub transport: Arc<CustodianPlatform<A, G>>,
    pub credential: SecretHandleId,
    pub store: crate::store::BridgeStore,
    pub clock: Arc<dyn rtk_env::Clock>,
}
impl<A: BoundUseAuthorizer, G: Gate> CustodianInbound<A, G> {
    async fn position(&self, registration: &crate::registration::Registration) -> Result<Position> {
        Ok(self
            .store
            .get(crate::store::key(
                "inbound-position",
                &crate::inbound::source_of(registration),
            )?)
            .await?
            .unwrap_or_default())
    }
}
impl<A: BoundUseAuthorizer, G: Gate> crate::inbound::InboundSource for CustodianInbound<A, G> {
    type Ack = Progress;
    async fn next(
        &self,
        registration: &crate::registration::Registration,
    ) -> Result<Vec<(Result<crate::inbound::Inbound>, Progress)>> {
        use crate::inbound::Inbound;
        let config = registration.config();
        let position = self.position(registration).await?;
        let source = crate::inbound::source_of(registration);
        let now = self.clock.now();
        match self.transport.profile.platform.as_str() {
            "slack" | "discord" => {
                let mut position = position;
                loop {
                    let read = self
                        .transport
                        .receive(
                            self.credential,
                            &source,
                            position.acknowledge.clone(),
                            position.resume.clone(),
                            now,
                        )
                        .await?;
                    return match read {
                        Session::Quiet => Ok(Vec::new()),
                        // Nothing to receipt: the position is kept at once, and read on.
                        Session::Position(cursor) => {
                            if position.resume.as_ref() == Some(&cursor) {
                                return Ok(Vec::new());
                            }
                            position.resume = Some(cursor);
                            self.commit_position(
                                registration,
                                vec![Progress::Socket {
                                    acknowledge: position.acknowledge.clone(),
                                    resume: position.resume.clone(),
                                }],
                            )
                            .await?;
                            continue;
                        }
                        // Discord asks a bot to wait before it identifies again: the next round
                        // does.
                        Session::Ended => {
                            self.commit_position(registration, vec![Progress::Ended])
                                .await?;
                            Err(Outcome::TargetUnavailable.into())
                        }
                        Session::Event(session) => Ok(vec![(
                            session.event.map(Inbound::Event),
                            Progress::Socket {
                                acknowledge: session.acknowledge,
                                resume: session.cursor,
                            },
                        )]),
                    };
                }
            }
            "matrix" | "telegram" => {
                let batch = self
                    .transport
                    .poll(
                        self.credential,
                        &source,
                        &config.namespace,
                        position.poll.clone(),
                        now,
                    )
                    .await?;
                let mut items: Vec<_> = batch
                    .events
                    .into_iter()
                    .map(|event| (Ok(Inbound::Event(event)), Progress::None))
                    .chain(
                        batch
                            .skipped
                            .into_iter()
                            .map(|outcome| (Err(outcome.into()), Progress::None)),
                    )
                    .collect();
                match items.last_mut() {
                    Some(last) => last.1 = Progress::Poll(batch.next_cursor),
                    // Nothing to receipt: the cursor can move at once.
                    None if position.poll.as_deref() != Some(batch.next_cursor.as_str()) => {
                        self.commit_position(registration, vec![Progress::Poll(batch.next_cursor)])
                            .await?;
                    }
                    None => {}
                }
                Ok(items)
            }
            #[cfg(feature = "email")]
            "email" => {
                let (after, validity) = position.mail.map_or((0, None), |(uid, v)| (uid, Some(v)));
                Ok(self
                    .transport
                    .receive_mail(self.credential, "INBOX".into(), after, validity, false)
                    .await?
                    .into_iter()
                    .map(|mail| {
                        let progress = Progress::Mail(mail.uid, mail.uid_validity);
                        (Ok(Inbound::Mail(mail)), progress)
                    })
                    .collect())
            }
            _ => Err(Outcome::CapabilityAbsent.into()),
        }
    }
    async fn commit(
        &self,
        registration: &crate::registration::Registration,
        acks: Vec<Progress>,
    ) -> Result<()> {
        self.commit_position(registration, acks).await
    }
}
impl<A: BoundUseAuthorizer, G: Gate> CustodianInbound<A, G> {
    async fn commit_position(
        &self,
        registration: &crate::registration::Registration,
        acks: Vec<Progress>,
    ) -> Result<()> {
        let mut position = self.position(registration).await?;
        for ack in acks {
            match ack {
                Progress::None => {}
                Progress::Ended => {
                    position.acknowledge = None;
                    position.resume = None;
                }
                Progress::Socket {
                    acknowledge,
                    resume,
                } => {
                    position.acknowledge = acknowledge;
                    if resume.is_some() {
                        position.resume = resume;
                    }
                }
                Progress::Poll(cursor) => position.poll = Some(cursor),
                Progress::Mail(uid, validity) => position.mail = Some((uid, validity)),
            }
        }
        self.store
            .put(
                crate::store::key("inbound-position", &crate::inbound::source_of(registration))?,
                position,
            )
            .await
    }
}
