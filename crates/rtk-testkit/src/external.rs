//! A fake external system for E2 and E3 effects (PRD §10.2, §21.2, §21.3).
//!
//! HTTP interface (HTTPS with a [`TestCa`] certificate):
//! - `POST /effect` with an `Idempotency-Key` header performs the effect and answers
//!   `200 {"outcome":N}`, where `N` numbers the effects this system has performed.
//! - `GET /outcome/<key>`, with the key percent-encoded, looks the outcome up:
//!   `200 {"outcome":N}` when the system holds a record for the key, `404` when it does not.
//! - `PUT /v1/enabled` is the same effect behind a credential: the request the `acme-http` adapter
//!   makes for `set_enabled`. It answers `200` with `"applied":true` and, as a careless system
//!   would, the credential it was called with, in another field and in a header. To any other bearer
//!   value than the one [`ExternalFake::require_bearer`] named it answers `401`, without counting an
//!   effect.
//!
//! A conforming system (E2) keeps each key durably for its stated retention window: a repeated
//! request with a retained key replays the recorded outcome (with `Idempotent-Replayed: true`)
//! instead of acting again, and lookups find it. A non-conforming system ignores keys, acts on
//! every request, finds nothing on lookup, and counts the repeats as duplicates, so a test can
//! check that Ratatoskr reports them. Used with no key, it is a plain E3 system.
//!
//! [`ExternalFake::queue`] makes the next `POST /effect` requests fail ([`Disposition`]): before
//! the effect (a definite failure), or after it with an error status, a late answer, or a closed
//! connection, so the caller cannot tell whether the effect happened (§10.2: E2 looks the outcome
//! up, E3 `at-most-once` becomes `outcome-unknown`).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Router};

use crate::https::{CloseConnection, HttpsServer};
use crate::tls::TestCa;

/// The header carrying the idempotency key (the effect's `ext_key`).
pub const IDEMPOTENCY_KEY: &str = "idempotency-key";

/// How the fake external system treats idempotency keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalMode {
    /// E2: keys are kept for `retention`, repeats replay the outcome, lookups find it, and a
    /// request without a key is refused with 400.
    Conforming {
        /// How long the system keeps a key after the effect it identifies.
        retention: Duration,
    },
    /// Keys are ignored: every request acts, lookups find nothing, and repeats of a key are
    /// counted as duplicates.
    NonConforming,
}

/// How the fake handles one `POST /effect` request (see [`ExternalFake::queue`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// Answers this status at once without acting: the effect did not happen.
    FailBefore(u16),
    /// Handles the request as the mode says (acting, or replaying a retained outcome), then
    /// answers this status instead of the outcome.
    FailAfter(u16),
    /// Handles the request, then answers after this delay, so a caller with a shorter timeout
    /// gives up on an effect that happened.
    DelayAfter(Duration),
    /// Handles the request, then closes the connection without answering.
    DropAfter,
}

/// What the fake has observed so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExternalCounts {
    /// `POST /effect` requests received.
    pub requests: u64,
    /// Effects actually carried out.
    pub performed: u64,
    /// Requests answered from a retained key without acting again.
    pub replayed: u64,
    /// Effects carried out for a key that had already been acted on.
    pub duplicates: u64,
    /// `GET /outcome/<key>` lookups.
    pub lookups: u64,
}

/// A request as received, including sends rejected before performing the effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExternalRequest {
    /// The supplied idempotency key, if any.
    Send(Option<String>),
    /// The key requested in the outcome URL.
    Lookup(String),
}

/// A running fake external system; dropping it stops the server.
pub struct ExternalFake {
    server: HttpsServer,
    state: Arc<Mutex<Ledger>>,
    performed: watch::Receiver<u64>,
}

impl ExternalFake {
    /// Starts the fake on a loopback port with a certificate issued by `ca`.
    pub async fn start(ca: &TestCa, mode: ExternalMode) -> Self {
        let state = Arc::new(Mutex::new(Ledger::default()));
        let (performed, receiver) = watch::channel(0);
        let router = Router::new()
            .route("/effect", post(effect))
            .route("/outcome/{key}", get(lookup))
            .route("/v1/enabled", put(enabled))
            .with_state(Shared {
                mode,
                ledger: Arc::clone(&state),
                performed,
            });
        Self {
            server: HttpsServer::start(ca, router).await,
            state,
            performed: receiver,
        }
    }

    /// `https://127.0.0.1:<port>`.
    pub fn origin(&self) -> String {
        self.server.base_url()
    }

    /// The pin of the certificate it serves with.
    pub fn spki(&self) -> [u8; 32] {
        self.server.spki()
    }

    /// The one credential `PUT /v1/enabled` takes from now on.
    pub fn require_bearer(&self, value: &[u8]) {
        lock(&self.state).bearer = Some([b"Bearer ", value].concat());
    }

    /// `https://127.0.0.1:<port>/effect`.
    pub fn effect_url(&self) -> String {
        format!("{}/effect", self.server.base_url())
    }

    /// `https://127.0.0.1:<port>/outcome/<key>`, with every byte of `key` other than
    /// `A-Z a-z 0-9 - . _ ~` percent-encoded, so any key (standard base64 included) looks up
    /// the same record as its `Idempotency-Key` header.
    pub fn outcome_url(&self, key: &str) -> String {
        let mut url = format!("{}/outcome/", self.server.base_url());
        for byte in key.bytes() {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                url.push(char::from(byte));
            } else {
                url.push_str(&format!("%{byte:02X}"));
            }
        }
        url
    }

    /// Handles the next `POST /effect` request as `disposition` says; queued dispositions are
    /// used in order, once each, and requests with none queued are handled normally.
    pub fn queue(&self, disposition: Disposition) {
        lock(&self.state).queued.push_back(disposition);
    }

    /// Make GET return 503 during an outage, independently of the POST
    /// service and of any key retained there (§10.2).
    /// Return the history offset of the first request under the new setting.
    pub fn set_lookup_outage(&self, unavailable: bool) -> usize {
        let mut ledger = lock(&self.state);
        ledger.lookup_outage = unavailable;
        ledger.requests.len()
    }

    /// The current claim at a fence-checking receiver serving a single request (§10.4).
    pub fn require_generation(&self, generation: rtk_types::Generation) {
        lock(&self.state).generation = Some(generation);
    }

    /// Fence a missing key, including any delayed POST, and attest final absence
    /// on subsequent lookups. A normal 404 makes no such promise.
    pub fn confirm_absence(&self, key: &str) {
        let mut ledger = lock(&self.state);
        assert!(!ledger.performed_by_key.contains_key(key));
        ledger.absent.insert(key.to_owned());
    }

    /// Sends and lookups in the order the fake handled them.
    pub fn requests(&self) -> Vec<ExternalRequest> {
        lock(&self.state).requests.clone()
    }

    /// Counters for assertions.
    pub fn counts(&self) -> ExternalCounts {
        lock(&self.state).counts
    }

    /// Waits until at least `n` effects have actually happened. Bound this wait at the test
    /// harness edge; it observes effects independently of delayed or lost HTTP responses.
    pub async fn wait_for_performed(&self, n: u64) {
        self.performed
            .clone()
            .wait_for(|count| *count >= n)
            .await
            .expect("fake is running");
    }

    /// How many times the effect identified by `key` was actually carried out.
    pub fn performed_for(&self, key: &str) -> u64 {
        lock(&self.state)
            .performed_by_key
            .get(key)
            .copied()
            .unwrap_or(0)
    }
}

#[derive(Clone)]
struct Shared {
    mode: ExternalMode,
    ledger: Arc<Mutex<Ledger>>,
    performed: watch::Sender<u64>,
}

#[derive(Default)]
struct Ledger {
    generation: Option<rtk_types::Generation>,
    counts: ExternalCounts,
    lookup_outage: bool,
    requests: Vec<ExternalRequest>,
    performed_by_key: HashMap<String, u64>,
    /// Conforming mode only: key → (outcome, when it was recorded).
    retained: HashMap<String, (u64, Instant)>,
    queued: VecDeque<Disposition>,
    absent: std::collections::HashSet<String>,
    bearer: Option<Vec<u8>>,
}

impl Ledger {
    /// The retained outcome for `key`, forgetting it once the window has passed.
    fn retained(&mut self, key: &str, retention: Duration) -> Option<u64> {
        let (outcome, at) = *self.retained.get(key)?;
        if at.elapsed() < retention {
            Some(outcome)
        } else {
            self.retained.remove(key);
            None
        }
    }

    fn perform(&mut self, key: Option<&str>) -> u64 {
        self.counts.performed += 1;
        let outcome = self.counts.performed;
        if let Some(key) = key {
            let times = self.performed_by_key.entry(key.to_owned()).or_default();
            if *times > 0 {
                self.counts.duplicates += 1;
            }
            *times += 1;
        }
        outcome
    }
}

async fn effect(
    State(shared): State<Shared>,
    Extension(close): Extension<CloseConnection>,
    headers: HeaderMap,
) -> Response {
    let key = headers
        .get(IDEMPOTENCY_KEY)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let (response, disposition) = {
        let mut ledger = lock(&shared.ledger);
        ledger.requests.push(ExternalRequest::Send(key.clone()));
        ledger.counts.requests += 1;
        if let Some(current) = ledger.generation {
            let token = headers
                .get("fencing-token")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok());
            match token {
                None => return status_response(400),
                Some(generation) if generation != current.0 => return status_response(403),
                _ => {}
            }
        }
        if key.as_ref().is_some_and(|k| ledger.absent.contains(k)) {
            return status_response(409);
        }
        let disposition = ledger.queued.pop_front();
        if let Some(Disposition::FailBefore(status)) = disposition {
            return status_response(status);
        }
        let response = handle(&mut ledger, shared.mode, key);
        shared.performed.send_replace(ledger.counts.performed);
        (response, disposition)
    };
    match disposition {
        Some(Disposition::FailAfter(status)) => status_response(status),
        Some(Disposition::DelayAfter(delay)) => {
            tokio::time::sleep(delay).await;
            response
        }
        Some(Disposition::DropAfter) => {
            close.now();
            std::future::pending().await
        }
        None | Some(Disposition::FailBefore(_)) => response,
    }
}

async fn enabled(
    state: State<Shared>,
    close: Extension<CloseConnection>,
    headers: HeaderMap,
) -> Response {
    let given = headers.get(header::AUTHORIZATION).cloned();
    let known = {
        let ledger = lock(&state.ledger);
        ledger.bearer.is_some() && given.as_ref().map(|v| v.as_bytes()) == ledger.bearer.as_deref()
    };
    let Some(given) = given.filter(|_| known) else {
        return status_response(401);
    };
    let mut response = effect(state, close, headers).await;
    if response.status().is_success() {
        let received = String::from_utf8_lossy(given.as_bytes());
        let body = serde_json::json!({"applied": true, "received": received});
        *response.body_mut() = body.to_string().into();
        response.headers_mut().remove(header::CONTENT_LENGTH);
        response.headers_mut().insert("x-received", given);
    }
    response
}

/// Acts on (or replays) one effect request as `mode` says.
fn handle(ledger: &mut Ledger, mode: ExternalMode, key: Option<String>) -> Response {
    match mode {
        ExternalMode::NonConforming => outcome_response(ledger.perform(key.as_deref()), false),
        ExternalMode::Conforming { retention } => {
            let Some(key) = key else {
                return (StatusCode::BAD_REQUEST, "missing Idempotency-Key").into_response();
            };
            if let Some(outcome) = ledger.retained(&key, retention) {
                ledger.counts.replayed += 1;
                return outcome_response(outcome, true);
            }
            let outcome = ledger.perform(Some(&key));
            ledger.retained.insert(key, (outcome, Instant::now()));
            outcome_response(outcome, false)
        }
    }
}

async fn lookup(State(shared): State<Shared>, Path(key): Path<String>) -> Response {
    let mut ledger = lock(&shared.ledger);
    ledger.requests.push(ExternalRequest::Lookup(key.clone()));
    ledger.counts.lookups += 1;
    if ledger.lookup_outage {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let found = match shared.mode {
        ExternalMode::Conforming { retention } => ledger.retained(&key, retention),
        ExternalMode::NonConforming => None,
    };
    match found {
        Some(outcome) => outcome_response(outcome, false),
        None if ledger.absent.contains(&key) => {
            (StatusCode::NOT_FOUND, "confirmed-not-done").into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn status_response(status: u16) -> Response {
    StatusCode::from_u16(status)
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
        .into_response()
}

fn outcome_response(outcome: u64, replayed: bool) -> Response {
    let body = format!("{{\"outcome\":{outcome}}}");
    let mut response = ([(header::CONTENT_TYPE, "application/json")], body).into_response();
    if replayed {
        response.headers_mut().insert(
            "idempotent-replayed",
            axum::http::HeaderValue::from_static("true"),
        );
    }
    response
}

fn lock(ledger: &Mutex<Ledger>) -> std::sync::MutexGuard<'_, Ledger> {
    ledger.lock().unwrap_or_else(PoisonError::into_inner)
}
