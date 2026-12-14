//! A webhook sink fake that records deliveries and answers as told (PRD §17.3, §21.2).

use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use tokio::sync::watch;

use crate::https::HttpsServer;
use crate::tls::TestCa;

/// How the sink answers a delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// `200` at once.
    Ok,
    /// This status at once (a 5xx or 408/425/429 is an ambiguous failure, other 4xx a refusal).
    Fail(u16),
    /// `200` after this delay (the delivery is recorded on arrival).
    Delay(Duration),
    /// Busy upstreams may take time before refusing a request (§15.3 W6).
    DelayedFailure(Duration),
    /// `200` with headers at once, then a body of `chunks` bytes, one byte every `every`.
    Slow {
        /// Number of one-byte body chunks.
        chunks: usize,
        /// Pause before each chunk.
        every: Duration,
    },
}

/// One request the sink received.
#[derive(Clone, Debug)]
pub struct Delivery {
    /// Request method.
    pub method: Method,
    /// Request path and query.
    pub path: String,
    /// Request headers.
    pub headers: HeaderMap,
    /// Request body.
    pub body: Bytes,
}

/// A running webhook sink on an HTTPS loopback port; dropping it stops the server.
pub struct WebhookSink {
    server: HttpsServer,
    shared: Arc<Shared>,
    received: watch::Receiver<usize>,
}

impl WebhookSink {
    /// Starts a sink that answers [`Reply::Ok`] until told otherwise.
    pub async fn start(ca: &TestCa) -> Self {
        let (count, received) = watch::channel(0);
        let shared = Arc::new(Shared {
            inner: Mutex::new(Inner {
                deliveries: Vec::new(),
                default: Reply::Ok,
                challenge: None,
                queued: VecDeque::new(),
            }),
            count,
        });
        let router = Router::new()
            .fallback(receive)
            .with_state(Arc::clone(&shared));
        Self {
            server: HttpsServer::start(ca, router).await,
            shared,
            received,
        }
    }

    /// `https://127.0.0.1:<port>/hook` (the sink accepts any path and method).
    pub fn url(&self) -> String {
        format!("{}/hook", self.server.base_url())
    }

    /// Answers every later delivery with `reply` (after any queued replies are used up).
    pub fn set_reply(&self, reply: Reply) {
        self.shared.lock().default = reply;
    }

    /// Answers the next delivery with `reply`; queued replies are used in order, once each.
    pub fn queue_reply(&self, reply: Reply) {
        self.shared.lock().queued.push_back(reply);
    }

    /// Serve one explicitly installed origin challenge, never echo the request.
    pub fn install_challenge(&self, path: String, token: String) {
        self.shared.lock().challenge = Some((path, token));
    }

    /// Every delivery received so far, in arrival order.
    pub fn deliveries(&self) -> Vec<Delivery> {
        self.shared.lock().deliveries.clone()
    }

    /// Waits until at least `n` deliveries have arrived and returns all of them.
    ///
    /// # Panics
    ///
    /// Panics when fewer than `n` have arrived within `timeout`.
    pub async fn wait_for(&self, n: usize, timeout: Duration) -> Vec<Delivery> {
        let mut received = self.received.clone();
        let reached = tokio::time::timeout(timeout, received.wait_for(|count| *count >= n)).await;
        match reached {
            Ok(Ok(_)) => self.deliveries(),
            _ => panic!(
                "webhook sink expected {n} deliveries within {timeout:?}, got {}",
                self.deliveries().len()
            ),
        }
    }
}

struct Shared {
    inner: Mutex<Inner>,
    count: watch::Sender<usize>,
}

struct Inner {
    challenge: Option<(String, String)>,
    deliveries: Vec<Delivery>,
    default: Reply,
    queued: VecDeque<Reply>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

async fn receive(
    State(shared): State<Arc<Shared>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let reply = {
        let mut inner = shared.lock();
        if method == Method::GET
            && let Some((path, token)) = &inner.challenge
            && uri.path() == path
        {
            return token.clone().into_response();
        }
        inner.deliveries.push(Delivery {
            method,
            path: uri
                .path_and_query()
                .map_or(uri.path(), |pq| pq.as_str())
                .to_owned(),
            headers,
            body,
        });
        let count = inner.deliveries.len();
        shared.count.send_replace(count);
        inner.queued.pop_front().unwrap_or(inner.default)
    };
    match reply {
        Reply::Ok => StatusCode::OK.into_response(),
        Reply::Fail(status) => StatusCode::from_u16(status)
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
            .into_response(),
        Reply::Delay(delay) => {
            tokio::time::sleep(delay).await;
            StatusCode::OK.into_response()
        }
        Reply::DelayedFailure(delay) => {
            tokio::time::sleep(delay).await;
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
        Reply::Slow { chunks, every } => {
            let body = futures::stream::unfold(chunks, move |left| async move {
                if left == 0 {
                    return None;
                }
                tokio::time::sleep(every).await;
                Some((Ok::<_, Infallible>(Bytes::from_static(b".")), left - 1))
            });
            Response::new(Body::from_stream(body))
        }
    }
}
