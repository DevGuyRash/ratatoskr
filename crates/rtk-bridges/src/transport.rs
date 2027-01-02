//! Production native platform transport through the existing authenticated custodian use socket. The
//! endpoint supplies its passport signer; only the custodian injects a credential and dials.
use crate::outbound::{PlatformRequest, PlatformTransport};
use crate::{Platform, Result};
use rtk_custodian::protocol::{GateAnswer, GateCall, UseCall};
#[cfg(feature = "email")]
use rtk_env::log::{Step, note};
use rtk_sdk::{CallResult, EffectPermit, ExternalResponse};
use rtk_types::{Outcome, SecretHandleId};
use std::{collections::BTreeSet, future::Future, path::PathBuf, sync::Arc};

use rtk_custodian::adapter::platform::{Output, Profile, Relay, Request};
const SEALED_FILE: &str = "https://matrix.invalid/encrypted/";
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
#[derive(Clone)]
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
    /// Give the custodian a body that no single call holds, and get the name a use has for it.
    pub(crate) async fn stage(&self, body: &[u8]) -> Result<[u8; 32]> {
        let digest = rtk_crypto::sha256(body);
        let size = u32::try_from(body.len()).map_err(crate::error::malformed)?;
        let mut offset = 0;
        for part in body.chunks(rtk_custodian::adapter::platform::staged::STAGED_PART) {
            let call = GateCall::StageBody {
                digest,
                size,
                offset,
                part: part.to_vec(),
            };
            match self.gate.call(call).await? {
                GateAnswer::Done => {}
                GateAnswer::Refused(outcome) => return Err(outcome.into()),
                _ => return Err(Outcome::Malformed.into()),
            }
            offset += u32::try_from(part.len()).map_err(crate::error::malformed)?;
        }
        Ok(digest)
    }
    /// Whether the custodian finds the signature in `request`, a verification use, valid.
    pub async fn verdict(&self, handle: SecretHandleId, request: Request) -> Result<bool> {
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
    async fn private(&self, credential: SecretHandleId) -> Result<bool> {
        if self.profile.platform != "github" {
            return Ok(true);
        }
        let (status, bytes) = self
            .use_bound(credential, Request::Repository, None)
            .await?;
        if status != 200 {
            return Err(Outcome::TargetUnavailable.into());
        }
        let answer: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(crate::error::malformed)?;
        Ok(answer.get("private").and_then(serde_json::Value::as_bool) == Some(true))
    }
    async fn keys_of(
        &self,
        registration: &crate::registration::Registration,
        user: &str,
    ) -> Result<BTreeSet<String>> {
        let config = registration.config();
        if !config.matrix_relay() {
            return Ok(BTreeSet::new());
        }
        let request = Request::MatrixRelay {
            registration: config.id,
            room: config.target.clone(),
            action: Relay::Keys { user: user.into() },
        };
        let credential = config.credential.ok_or(Outcome::CapabilityAbsent)?;
        let (status, bytes) = self.use_bound(credential, request, None).await?;
        if status != 200 {
            return Err(Outcome::TargetUnavailable.into());
        }
        let mut answer: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(crate::error::malformed)?;
        let keys: BTreeSet<String> =
            serde_json::from_value(answer["keys"].take()).map_err(crate::error::malformed)?;
        if keys.is_empty() {
            return Err(Outcome::Malformed.into());
        }
        Ok(keys)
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
    fn uses(&self, handle: SecretHandleId, request: &PlatformRequest) -> Option<[u8; 32]> {
        let request = Request::decode(&request.body).ok()?;
        rtk_sdk::secret_driver::bound::uses(
            handle,
            &format!("bound:bridge-platform:{}", request.operation()),
            &self.profile.parameters(&request).ok()?,
        )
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
        let room_post = matches!(
            &request,
            Request::MatrixRelay {
                action: Relay::Post { only: None, .. },
                ..
            }
        );
        match self.use_bound(handle, request, Some(permit)).await {
            // The custodian has not posted or uploaded anything. The next
            // plan must check membership, device pins and consent again.
            Ok((409, _)) if room_post => failure(Outcome::VerificationStale),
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
impl<A: BoundUseAuthorizer, G: Gate> CustodianPlatform<A, G> {
    /// What Discord says of `channel`. One the bot cannot see is nowhere.
    pub(crate) async fn channel(
        &self,
        handle: SecretHandleId,
        channel: String,
    ) -> Result<crate::ingest::Place> {
        let (status, bytes) = self
            .use_bound(handle, Request::Channel { channel }, None)
            .await?;
        match status {
            200 => serde_json::from_slice(&bytes)
                .map(|channel| crate::ingest::Place::of(&channel))
                .map_err(crate::error::malformed),
            403 | 404 => Ok(crate::ingest::Place::default()),
            _ => Err(Outcome::TargetUnavailable.into()),
        }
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
        let request = if self.transport.profile.platform == "matrix"
            && let Some(path) = file.url.strip_prefix(SEALED_FILE)
        {
            let encoded = format!("token={path}");
            let (_, token) = url::form_urlencoded::parse(encoded.as_bytes())
                .next()
                .ok_or(crate::Error(Outcome::Malformed))?;
            let (registration, room, event) =
                serde_json::from_str(&token).map_err(crate::error::malformed)?;
            Request::MatrixRelay {
                registration,
                room,
                action: Relay::File { event },
            }
        } else if self.transport.profile.platform == "telegram" {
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
        if rtk_custodian::adapter::platform::retry_download(status) {
            return Err(Outcome::TargetUnavailable.into());
        }
        if bytes.len() > rtk_custodian::adapter::platform::MAX_FILE {
            return Err(Outcome::Overloaded.into());
        }
        if status != 200 {
            return Err(Outcome::NotFound.into());
        }
        Ok(bytes)
    }
}
/// What a mailbox holds after a position in it.
#[cfg(feature = "email")]
pub enum MailboxRead {
    Mail(MailboxEvent),
    Quiet,
    /// The server numbered the mailbox anew (UIDVALIDITY), so the position names nothing in it.
    Renumbered,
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
    ) -> Result<MailboxRead> {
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
            let now = json.get("uid_validity").and_then(|v| v.as_u64());
            return Ok(match (uid_validity, now) {
                (Some(before), Some(now)) if now != u64::from(before) => MailboxRead::Renumbered,
                _ => MailboxRead::Quiet,
            });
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
        Ok(MailboxRead::Mail(MailboxEvent {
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

mod poll;
pub use poll::{Known, PollBatch};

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
    known: Known,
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
    /// Where the next poll starts, or nowhere in particular.
    Poll(Option<String>, Known),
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
    async fn retire(&self, registration: &crate::registration::Registration) -> Result<()> {
        let config = registration.config();
        let request = Request::MatrixRelay {
            registration: config.id,
            room: config.target.clone(),
            action: Relay::End,
        };
        let (status, _) = self
            .transport
            .use_bound(
                config
                    .credential
                    .ok_or(crate::Error(Outcome::CapabilityAbsent))?,
                request,
                None,
            )
            .await?;
        if status != 200 {
            return Err(Outcome::TargetUnavailable.into());
        }
        Ok(())
    }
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
                        Session::Event(mut session) => Ok(vec![(
                            {
                                if let Ok(event) = &mut session.event {
                                    self.place(event, now).await?;
                                }
                                session.event.map(Inbound::Event)
                            },
                            Progress::Socket {
                                acknowledge: session.acknowledge,
                                resume: session.cursor,
                            },
                        )]),
                    };
                }
            }
            "matrix" | "telegram" => {
                let mut known = position.known.clone();
                // One bot's updates are read on the turn of any of its attachments.
                let mut targets = std::collections::BTreeSet::new();
                for id in self.store.attachments().await? {
                    match crate::registration::Registration::open(self.store.clone(), id).await {
                        Ok(held) if held.is_live(now).await => {
                            targets.insert(held.config().target.clone());
                        }
                        Ok(_) | Err(crate::Error(Outcome::NotFound)) => {}
                        Err(error) => return Err(error),
                    }
                }
                let batch = if config.matrix_relay() {
                    if config.credential != Some(self.credential) {
                        return Err(Outcome::TargetMismatch.into());
                    }
                    self.transport
                        .relay_poll(
                            self.credential,
                            config,
                            &source,
                            position.poll.clone(),
                            &mut known,
                            now,
                        )
                        .await?
                } else {
                    self.transport
                        .poll(
                            self.credential,
                            &source,
                            &config.namespace,
                            &targets,
                            position.poll.clone(),
                            &mut known,
                            now,
                        )
                        .await?
                };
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
                    Some(last) => last.1 = Progress::Poll(batch.next_cursor, known),
                    // Nothing to receipt: the cursor can move at once.
                    None if position.poll != batch.next_cursor || known != position.known => {
                        self.commit_position(
                            registration,
                            vec![Progress::Poll(batch.next_cursor, known)],
                        )
                        .await?;
                    }
                    None => {}
                }
                Ok(items)
            }
            #[cfg(feature = "email")]
            "email" => {
                let (after, validity) = position
                    .mail
                    .map_or((0, None), |(uid, v)| (uid, (v != 0).then_some(v)));
                Ok(self
                    .mail_after(registration, after, validity)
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
#[cfg(feature = "email")]
impl<A: BoundUseAuthorizer, G: Gate> CustodianInbound<A, G> {
    /// The next mail after `after`. The server says when one arrives (IMAP IDLE, PRD §25 E3).
    async fn mail_after(
        &self,
        registration: &crate::registration::Registration,
        after: u32,
        validity: Option<u32>,
    ) -> Result<Option<MailboxEvent>> {
        let read = self
            .transport
            .receive_mail(self.credential, "INBOX".into(), after, validity, true)
            .await?;
        match read {
            MailboxRead::Mail(mail) => Ok(Some(mail)),
            MailboxRead::Quiet => Ok(None),
            // RFC 9051 §2.3.1.1. It is read from its start; what was taken before is known by its
            // content.
            MailboxRead::Renumbered => {
                note!(
                    Info,
                    Step::Bridge,
                    "the mailbox was numbered anew and is read from its start"
                );
                self.commit_position(registration, vec![Progress::Mail(0, 0)])
                    .await?;
                Ok(None)
            }
        }
    }
}
impl<A: BoundUseAuthorizer, G: Gate> CustodianInbound<A, G> {
    /// Say where a Discord message was said, if not in an attachment's first channel: a thread is
    /// a channel of its own, and the message does not say of which. A channel can be renamed or
    /// moved, so it is asked for again after an hour.
    async fn place(
        &self,
        event: &mut crate::ingest::VerifiedEvent,
        now: rtk_types::Timestamp,
    ) -> Result<()> {
        let Some(channel) = event.unplaced()? else {
            return Ok(());
        };
        for id in self.store.attachments().await? {
            match crate::registration::Registration::open(self.store.clone(), id).await {
                Ok(held) if held.config().place() == channel => return Ok(()),
                Ok(_) | Err(crate::Error(Outcome::NotFound)) => {}
                Err(error) => return Err(error),
            }
        }
        let kept = crate::store::key("discord-channel", &(self.credential, &channel))?;
        let known: Option<(rtk_types::Timestamp, crate::ingest::Place)> =
            self.store.get(kept.clone()).await?;
        let place = match known {
            Some((at, place)) if at.saturating_add(rtk_types::DurationMs::from_hours(1)) > now => {
                place
            }
            _ => {
                let place = self.transport.channel(self.credential, channel).await?;
                self.store.put(kept, (now, place.clone())).await?;
                place
            }
        };
        event.placed(place);
        Ok(())
    }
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
                Progress::Poll(cursor, known) => {
                    position.poll = cursor;
                    position.known = known;
                }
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
