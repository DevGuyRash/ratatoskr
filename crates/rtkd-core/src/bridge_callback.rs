//! The endpoint a platform calls (PRD §17.3 I-1, §17.6, §25 E3): GitHub, an SMS provider and the
//! Bot Framework offer no connection the bridge could open itself. TLS ends in the bridge process,
//! on a name the operator controls, and each delivery is authenticated there before it is stored.
use crate::{
    Error, Result, bridge_role::InboundConfig, inbound_https::serve, notify_worker::SecretUse,
};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use rtk_bridges::{
    Platform,
    callback::{Answer, GithubSecret, Receiver},
    transport::{CustodianPlatform, Gate},
};
use rtk_types::{HasOutcome, Outcome};
use std::sync::{Arc, PoisonError, RwLock};
use tokio_util::sync::CancellationToken;

pub(crate) type Transport<G> = CustodianPlatform<Arc<SecretUse<G>>, Arc<G>>;
/// GitHub's secret is judged by the custodian; the other schemes need no shared secret.
pub(crate) type Taking<G> = Receiver<Arc<Transport<G>>, Arc<SecretUse<G>>, Arc<G>, Secrets<G>>;

/// The signing secret this bridge's platform shares with it, where it shares one.
pub(crate) enum Secrets<G> {
    Github(GithubSecret<Arc<SecretUse<G>>, Arc<G>>),
    None(rtk_webhooks::signing::NoMac),
}
impl<G: Gate> rtk_webhooks::signing::MacAdapter for Secrets<G> {
    async fn sign_webhook(
        &self,
        handle: rtk_types::SecretHandleId,
        id: &str,
        timestamp: &str,
        body: &[u8],
        attempt: rtk_delivery::CallPermit,
    ) -> rtk_webhooks::Result<[u8; 32]> {
        rtk_webhooks::signing::NoMac
            .sign_webhook(handle, id, timestamp, body, attempt)
            .await
    }
    async fn verify(
        &self,
        handle: rtk_types::SecretHandleId,
        input: rtk_webhooks::signing::MacInput<'_>,
        tag: &[u8],
    ) -> rtk_webhooks::Result<bool> {
        match self {
            Self::Github(secret) => secret.verify(handle, input, tag).await,
            Self::None(none) => none.verify(handle, input, tag).await,
        }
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
}
impl<G> Clone for Shared<G> {
    fn clone(&self) -> Self {
        Self {
            receiver: self.receiver.clone(),
            platform: self.platform,
        }
    }
}

impl<G: Gate + 'static> Callback<G> {
    pub(crate) async fn start(config: &InboundConfig, platform: Platform) -> Result<Self> {
        let path = config.path()?;
        let tls = Arc::new(RwLock::new(config.listener.tls()?));
        let receiver = Arc::new(RwLock::new(None));
        let listener = tokio::net::TcpListener::bind(config.listener.listen).await?;
        let router = Router::new()
            .route(&path, post(deliver::<G>))
            .layer(DefaultBodyLimit::max(rtk_bridges::ingest::MAX_EVENT))
            .with_state(Shared {
                receiver: receiver.clone(),
                platform,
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

async fn deliver<G: Gate + 'static>(
    State(shared): State<Shared<G>>,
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
    match receiver
        .receive(&headers, zeroize::Zeroizing::new(body.to_vec()))
        .await
    {
        // Twilio reads the answer as instructions; an empty document gives none.
        Answer::Accepted if shared.platform == Platform::Sms => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/xml")],
            "<Response/>",
        )
            .into_response(),
        Answer::Accepted => StatusCode::OK.into_response(),
        Answer::Refused(outcome) => {
            tracing::info!(%outcome, "platform delivery refused");
            match outcome {
                Outcome::SignatureInvalid => StatusCode::UNAUTHORIZED,
                Outcome::Malformed => StatusCode::BAD_REQUEST,
                Outcome::BoundViolated { .. } => StatusCode::PAYLOAD_TOO_LARGE,
                _ => StatusCode::FORBIDDEN,
            }
            .into_response()
        }
        Answer::Retry(outcome) => {
            tracing::warn!(%outcome, "platform delivery not stored; asked to be sent again");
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
