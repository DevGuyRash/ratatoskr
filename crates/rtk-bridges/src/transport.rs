//! Production HTTP transport through the existing authenticated custodian use socket. The
//! endpoint supplies its passport signer; only the custodian injects a credential and dials.
use crate::outbound::{PlatformRequest, PlatformTransport};
use crate::{Platform, Result};
use rtk_custodian::{
    protocol::{GateAnswer, GateCall, UseCall},
    sidecar::{HttpOutput, HttpUse},
};
use rtk_sdk::{CallResult, EffectPermit, ExternalResponse};
use rtk_types::{Outcome, SecretHandleId};
use std::{future::Future, path::PathBuf, sync::Arc};

/// The endpoint gate owns cell attestations, token and current GateFacts. The passport must
/// bind the content hash and permit; the custodian independently checks all these fields.
pub trait UseAuthorizer: Send + Sync {
    fn authorize(
        &self,
        handle: SecretHandleId,
        request: HttpUse,
        permit: &EffectPermit,
    ) -> impl Future<Output = Result<UseCall>> + Send;
}
pub struct CustodianHttp<A> {
    socket: PathBuf,
    token: Arc<rtk_ipc::ClientToken>,
    origin: rtk_net::Origin,
    platform: Platform,
    authorizer: A,
}
impl<A: UseAuthorizer> CustodianHttp<A> {
    pub fn new(
        socket: PathBuf,
        token: Arc<rtk_ipc::ClientToken>,
        origin: rtk_net::Origin,
        platform: Platform,
        authorizer: A,
    ) -> Result<Self> {
        if !origin.as_str().starts_with("https://") {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(Self {
            socket,
            token,
            origin,
            platform,
            authorizer,
        })
    }
}
impl<A: UseAuthorizer> PlatformTransport for CustodianHttp<A> {
    fn origin(&self) -> &str {
        self.origin.as_str()
    }
    async fn send(
        &self,
        handle: SecretHandleId,
        request: PlatformRequest,
        permit: &EffectPermit,
    ) -> CallResult {
        let refused = |o: Outcome| {
            CallResult::Refused(ExternalResponse {
                status: Some(403),
                body: o.to_string().into_bytes(),
            })
        };
        if matches!(request.method.as_str(), "SMTP" | "BOUND") {
            return refused(Outcome::CapabilityAbsent);
        }
        let placeholder = "rtk-bridge-credential-placeholder";
        let prefix = if self.platform == Platform::Discord {
            "Bot"
        } else {
            "Bearer"
        };
        let http = HttpUse {
            origin: self.origin.as_str().into(),
            method: request.method,
            path: request.path,
            headers: vec![
                ("authorization".into(), format!("{prefix} {placeholder}")),
                ("content-type".into(), request.content_type),
            ],
            body: request.body,
            placeholder: placeholder.into(),
        };
        let Ok(encoded) = http.encode() else {
            return refused(Outcome::Malformed);
        };
        let call = match self.authorizer.authorize(handle, http, permit).await {
            Ok(call) => call,
            Err(e) => return refused(e.0),
        };
        if call.passport.statement.handle != handle
            || call.passport.statement.space != permit.space
            || call.passport.statement.request_id != permit.request
            || call.passport.statement.effect != permit.custodian_effect()
            || call.content.as_ref().map(|content| content.as_slice()) != Some(encoded.as_slice())
        {
            return refused(Outcome::PolicyDenied);
        }
        let answer = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            rtk_custodian::serve::gate(&self.socket, &self.token, &GateCall::Use(Box::new(call))),
        )
        .await;
        let unknown = || {
            CallResult::Ambiguous(ExternalResponse {
                status: None,
                body: vec![],
            })
        };
        match answer {
            Ok(Ok(GateAnswer::Use(answer))) => match answer.result {
                rtk_proto::UseResult::Done { output, .. } => {
                    let Ok(output) = rtk_codec::from_slice::<HttpOutput>(&output) else {
                        return unknown();
                    };
                    let response = ExternalResponse {
                        status: Some(output.status),
                        body: output.body,
                    };
                    match output.status {
                        200..=299 => CallResult::Done(response),
                        400 | 401 | 403 | 404 | 410 | 413 | 422 => CallResult::Refused(response),
                        _ => CallResult::Ambiguous(response),
                    }
                }
                rtk_proto::UseResult::Refused(Outcome::OutcomeUnknown { .. }) => unknown(),
                rtk_proto::UseResult::Refused(outcome) => refused(outcome),
            },
            Ok(Ok(GateAnswer::Refused(outcome))) => refused(outcome),
            _ => unknown(),
        }
    }
}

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
}
/// Native platform client over the custodian's authenticated local socket. This object
/// contains a client token for IPC and a SecretHandleId at call time, never provider values.
pub struct CustodianPlatform<A> {
    socket: PathBuf,
    token: Arc<rtk_ipc::ClientToken>,
    origin: rtk_net::Origin,
    profile: Profile,
    authorizer: A,
}
impl<A: BoundUseAuthorizer> CustodianPlatform<A> {
    pub fn new(
        socket: PathBuf,
        token: Arc<rtk_ipc::ClientToken>,
        origin: rtk_net::Origin,
        profile: Profile,
        authorizer: A,
    ) -> Self {
        Self {
            socket,
            token,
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
            rtk_custodian::serve::gate(&self.socket, &self.token, &GateCall::Use(Box::new(call))),
        )
        .await
        .map_err(|_| crate::Error(Outcome::OutcomeUnknown { reason: None }))?
        .map_err(crate::error::mapped)?;
        match answer {
            GateAnswer::Use(answer) => match answer.result {
                rtk_proto::UseResult::Done { output, .. } => {
                    Output::decode(&output).map_err(crate::error::mapped)
                }
                rtk_proto::UseResult::Refused(o) => Err(o.into()),
            },
            GateAnswer::Refused(o) => Err(o.into()),
            _ => Err(Outcome::Malformed.into()),
        }
    }
}
impl<A: BoundUseAuthorizer> PlatformTransport for CustodianPlatform<A> {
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
pub struct SessionEvent {
    /// A refused event still carries its acknowledgment/cursor and must be advanced.
    pub event: Result<crate::ingest::VerifiedEvent>,
    pub acknowledge: Option<String>,
    pub cursor: Option<rtk_custodian::adapter::platform::Cursor>,
}
impl<A: BoundUseAuthorizer> CustodianPlatform<A> {
    pub async fn receive(
        &self,
        handle: SecretHandleId,
        source: &str,
        acknowledge: Option<String>,
        resume: Option<rtk_custodian::adapter::platform::Cursor>,
        now: rtk_types::Timestamp,
    ) -> Result<SessionEvent> {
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
        let cursor = json
            .get("cursor")
            .filter(|v| !v.is_null())
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(crate::error::malformed)?;
        Ok(SessionEvent {
            event,
            acknowledge,
            cursor,
        })
    }
}
pub struct AuthenticatedFiles<'a, A> {
    pub transport: &'a CustodianPlatform<A>,
    pub credential: SecretHandleId,
}
impl<A: BoundUseAuthorizer> crate::ingest::AttachmentSource for AuthenticatedFiles<'_, A> {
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
        if status != 200 || bytes.len() > rtk_custodian::adapter::platform::MAX_FILE {
            return Err(Outcome::TargetUnavailable.into());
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
impl<A: BoundUseAuthorizer> CustodianPlatform<A> {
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
impl<A: BoundUseAuthorizer> CustodianPlatform<A> {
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
impl<A: BoundUseAuthorizer> CustodianPlatform<A> {
    /// Twilio does not timestamp its request signature. Verify the exact configured callback
    /// URL/form, then fetch the message over authenticated TLS to check its creation time and
    /// sender. An old signed request cannot become a new event after dedup retention expires.
    pub async fn verify_twilio(
        &self,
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
        let (status, bytes) = self
            .use_bound(
                handle,
                Request::VerifyTwilio {
                    url,
                    form,
                    signature,
                },
                None,
            )
            .await?;
        let result: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(crate::error::malformed)?;
        if status != 200 || result.get("valid") != Some(&serde_json::Value::Bool(true)) {
            return Err(Outcome::SignatureInvalid.into());
        }
        let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        let url = format!(
            "{}/2010-04-01/Accounts/{}/Messages/{}.json",
            self.origin.as_str(),
            enc(&self.profile.account),
            enc(&sid)
        );
        let (status, bytes) = self
            .use_bound(handle, Request::Download { url }, None)
            .await?;
        if status != 200 {
            return Err(Outcome::SignatureInvalid.into());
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
