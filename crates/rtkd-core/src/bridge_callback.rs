//! The endpoint a platform calls (PRD §17.3 I-1, §17.6, §25 E3): GitHub, an SMS provider and the
//! Bot Framework offer no connection the bridge could open itself, and an operator whose network
//! allows none to Slack or Discord has them call here too (§25 E4). TLS ends in the bridge process,
//! on a name the operator controls, and each delivery is authenticated there before it is stored.
use crate::{
    Error, Result,
    bridge_role::InboundConfig,
    inbound_https::{Caller, Callers, serve},
    notify_worker::{BoundUse, Custody, SecretUse, Used},
};
use axum::{
    Extension, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rtk_bridges::{
    Platform,
    callback::{Answer, Receiver, SignatureSecret},
    transport::{CustodianPlatform, Gate},
};
use rtk_custodian::adapter::platform::PROPOSED;
use rtk_env::log::{Step, note};
use rtk_types::{HasOutcome, Outcome};
use std::sync::{Arc, PoisonError, RwLock};
use tokio_util::sync::CancellationToken;

pub(crate) type Transport<G> = CustodianPlatform<Arc<SecretUse<G>>, Arc<G>>;
/// GitHub's and Slack's secrets are judged by the custodian; the other schemes need none.
pub(crate) type Taking<G> = Receiver<Arc<Transport<G>>, Arc<SecretUse<G>>, Arc<G>, Secrets<G>>;

/// The signing secret this bridge's platform shares with it, where it shares one.
pub(crate) enum Secrets<G> {
    Platform(SignatureSecret<Arc<SecretUse<G>>, Arc<G>>),
    /// The secret of a webhook's sender, judged by the `webhook-verify` adapter.
    Sender(Arc<SecretUse<G>>),
    None(rtk_webhooks::signing::NoMac),
}
impl<G: Gate> rtk_webhooks::signing::MacAdapter for Secrets<G> {
    async fn sign_webhook(
        &self,
        handle: rtk_types::SecretHandleId,
        id: &str,
        timestamp: &str,
        body: &[u8],
    ) -> rtk_webhooks::Result<[u8; 32]> {
        rtk_webhooks::signing::NoMac
            .sign_webhook(handle, id, timestamp, body)
            .await
    }
    async fn verify(
        &self,
        handle: rtk_types::SecretHandleId,
        input: rtk_webhooks::signing::MacInput<'_>,
        tag: &[u8],
    ) -> rtk_webhooks::Result<bool> {
        match self {
            Self::Platform(secret) => secret.verify(handle, input, tag).await,
            Self::Sender(uses) => of_sender(uses.as_ref(), handle, input, tag).await,
            Self::None(none) => none.verify(handle, input, tag).await,
        }
    }
}

/// The operation of `webhook-verify` that judges what `sender` signs. GitHub's is the bridge's own,
/// which takes its large events.
pub(crate) fn verdict_of(sender: rtk_webhooks::ingest::Sender) -> Option<&'static str> {
    use rtk_webhooks::ingest::Sender;
    match sender {
        Sender::StandardSymmetric | Sender::Gitlab => Some("verify"),
        Sender::Sentry | Sender::PagerDuty | Sender::Linear => Some("verify_body"),
        Sender::Stripe => Some("verify_stripe"),
        Sender::Github | Sender::Standard | Sender::Telnyx => None,
    }
}

/// The custodian's verdict on one signature of a webhook's sender (PRD §17.3, §7.11).
async fn of_sender(
    uses: &dyn Custody,
    handle: rtk_types::SecretHandleId,
    input: rtk_webhooks::signing::MacInput<'_>,
    tag: &[u8],
) -> rtk_webhooks::Result<bool> {
    use rtk_secrets::policy::Parameter;
    use rtk_webhooks::signing::MacInput;
    let failed = |outcome| rtk_webhooks::Error::new(outcome, "webhook secret verdict");
    let at = |timestamp| {
        rtk_webhooks::signing::parse_timestamp(timestamp)
            .map(|at| ("timestamp", Parameter::Integer(at)))
    };
    let hex = || {
        (
            "signature",
            Parameter::Text(data_encoding::HEXLOWER.encode(tag)),
        )
    };
    let (operation, parameters, body) = match input {
        MacInput::Standard {
            id,
            timestamp,
            body,
        } => (
            "verify",
            vec![
                ("msg_id", Parameter::Text(id.to_owned())),
                at(timestamp)?,
                (
                    "signature",
                    Parameter::Text(format!("v1,{}", data_encoding::BASE64.encode(tag))),
                ),
            ],
            body,
        ),
        MacInput::Body { body } => ("verify_body", vec![hex()], body),
        MacInput::Stripe { timestamp, body } => {
            ("verify_stripe", vec![at(timestamp)?, hex()], body)
        }
        MacInput::Slack { .. } => return Err(failed(Outcome::Malformed)),
    };
    let wanted = BoundUse::new("webhook-verify", operation, parameters, body.to_vec());
    match uses.run(handle, wanted, None).await {
        Used::Done(output) => output
            .get("valid")
            .and_then(serde_json::Value::as_bool)
            .ok_or_else(|| failed(Outcome::Malformed)),
        Used::Refused(outcome) => {
            note!(
                Warn,
                Step::Bridge,
                "custodian gave no signature verdict",
                outcome
            );
            Err(failed(Outcome::TargetUnavailable))
        }
        Used::Unknown => Err(failed(Outcome::TargetUnavailable)),
    }
}

/// The running listener. It answers `503` until the bridge has what it needs to judge a delivery.
pub(crate) struct Callback<G> {
    config: InboundConfig,
    tls: Arc<RwLock<Arc<tokio_rustls::rustls::ServerConfig>>>,
    receiver: Arc<RwLock<Option<Arc<Taking<G>>>>>,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<Result<()>>,
}
struct Shared<G> {
    receiver: Arc<RwLock<Option<Arc<Taking<G>>>>>,
    platform: Platform,
    callers: Arc<Callers>,
}
impl<G> Clone for Shared<G> {
    fn clone(&self) -> Self {
        Self {
            receiver: self.receiver.clone(),
            platform: self.platform,
            callers: self.callers.clone(),
        }
    }
}

impl<G: Gate + 'static> Callback<G> {
    pub(crate) async fn start(config: &InboundConfig, platform: Platform) -> Result<Self> {
        let path = config.path()?;
        let tls = Arc::new(RwLock::new(config.listener.tls()?));
        let receiver = Arc::new(RwLock::new(None));
        let listener = rtk_ipc::listen(config.listener.listen).await?;
        let router = Router::new()
            .route(&path, post(deliver::<G>))
            .route(
                &format!("{}/{{address}}", media_path(&path)),
                get(media::<G>),
            )
            .layer(DefaultBodyLimit::max(rtk_bridges::ingest::MAX_EVENT))
            .with_state(Shared {
                receiver: receiver.clone(),
                platform,
                callers: Default::default(),
            });
        let stop = CancellationToken::new();
        let current = tls.clone();
        let task = tokio::spawn(serve(
            listener,
            move || {
                current
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
            },
            router,
            stop.clone(),
        ));
        Ok(Self {
            config: config.clone(),
            tls,
            receiver,
            stop,
            task,
        })
    }
    pub(crate) fn running(&self) -> bool {
        !self.task.is_finished()
    }
    pub(crate) fn taking(&self) -> bool {
        self.receiver
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }
    pub(crate) fn take_with(&self, receiver: Taking<G>) {
        *self
            .receiver
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(receiver));
    }
    /// Present the certificate the operator's files hold now; one that cannot be read leaves the
    /// last one in place.
    pub(crate) fn renew(&self) -> Result<()> {
        let tls = self.config.listener.tls()?;
        *self.tls.write().unwrap_or_else(PoisonError::into_inner) = tls;
        Ok(())
    }
    pub(crate) async fn shutdown(self) {
        self.stop.cancel();
        let _ = self.task.await;
    }
}

/// Where a provider that takes no files fetches them, beside the path it calls.
fn media_path(callback: &str) -> String {
    format!("{}/media", callback.trim_end_matches('/'))
}
/// The base of the addresses a bridge serves files under, given the URL its provider calls.
pub(crate) fn media_base(config: &InboundConfig) -> Result<String> {
    Ok(format!(
        "{}{}",
        config.destination()?.origin().as_str(),
        media_path(&config.path()?)
    ))
}

/// One file of a mirrored message, to whoever holds its address: the provider the message went to.
async fn media<G: Gate + 'static>(
    State(shared): State<Shared<G>>,
    axum::extract::Path(address): axum::extract::Path<String>,
) -> Response {
    let receiver = shared
        .receiver
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let Some(receiver) = receiver else {
        return again();
    };
    let file = match receiver.bridge.media(&address).await {
        Ok(file) => file,
        // It may have burned, and the bridge cannot learn that yet.
        Err(error) if error.0 == Outcome::PolicyInputStale => return again(),
        Err(error) => {
            note!(
                Info,
                Step::Bridge,
                "file of a mirrored message not served",
                outcome = error.0
            );
            return StatusCode::NOT_FOUND.into_response();
        }
    };
    let name: String = file
        .name
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && !matches!(c, '"' | '\\') || c == ' ' {
                c
            } else {
                '_'
            }
        })
        .collect();
    (
        [
            (header::CONTENT_TYPE, file.media_type),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
            (header::CACHE_CONTROL, "no-store".into()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".into()),
        ],
        file.bytes,
    )
        .into_response()
}

async fn deliver<G: Gate + 'static>(
    State(shared): State<Shared<G>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    body: std::result::Result<Bytes, axum::extract::rejection::BytesRejection>,
) -> Response {
    let Ok(body) = body else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let receiver = shared
        .receiver
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let Some(receiver) = receiver else {
        return again();
    };
    if !shared.callers.judged(caller) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let answer = receiver
        .receive(&headers, zeroize::Zeroizing::new(body.to_vec()))
        .await;
    match &answer {
        Answer::Accepted | Answer::Proposed | Answer::Reply(_) => {
            shared.callers.found(caller, true)
        }
        Answer::Refused(Outcome::SignatureInvalid) => shared.callers.found(caller, false),
        _ => {}
    }
    let json = |value: serde_json::Value| {
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            value.to_string(),
        )
            .into_response()
    };
    match answer {
        // Twilio reads the answer as instructions; an empty document gives none.
        Answer::Accepted if shared.platform == Platform::Sms => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/xml")],
            "<Response/>",
        )
            .into_response(),
        Answer::Accepted => StatusCode::OK.into_response(),
        Answer::Reply(words) => json(words),
        // A message that only its sender sees.
        Answer::Proposed if shared.platform == Platform::Slack => {
            json(serde_json::json!({"response_type": "ephemeral", "text": PROPOSED}))
        }
        Answer::Proposed if shared.platform == Platform::Discord => {
            json(serde_json::json!({"type": 4, "data": {"content": PROPOSED, "flags": 64}}))
        }
        // The Bot Framework's answer to a card's button: a message its client shows the sender.
        Answer::Proposed => json(serde_json::json!({
                "statusCode": 200,
                "type": "application/vnd.microsoft.activity.message",
                "value": "This is now a proposal in the bridged space. Nothing has run. It runs only if someone confirms it on a device of their own: the member your account is linked to or, if it is linked to nobody, someone the space names to approve such requests. If nobody confirms it, it lapses.",
        })),
        Answer::Refused(outcome) => {
            note!(Refused, Step::Bridge, "platform delivery refused", outcome);
            match outcome {
                Outcome::SignatureInvalid => StatusCode::UNAUTHORIZED,
                Outcome::Malformed => StatusCode::BAD_REQUEST,
                Outcome::BoundViolated { .. } => StatusCode::PAYLOAD_TOO_LARGE,
                _ => StatusCode::FORBIDDEN,
            }
            .into_response()
        }
        Answer::Retry(outcome) => {
            note!(
                Warn,
                Step::Bridge,
                "platform delivery not stored; asked to be sent again",
                outcome
            );
            again()
        }
    }
}
fn again() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(header::RETRY_AFTER, "30")],
    )
        .into_response()
}

pub(crate) fn refused(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "bridge callback")
}
