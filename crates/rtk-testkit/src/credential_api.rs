//! A pinned credential destination for the real §7.11 routing scenario. It records only
//! authorization counts, limits and opaque usage references, never request credentials, bodies or log captures.
use crate::{TestCa, https::HttpsServer};
use axum::{
    Router,
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode, Uri, header::CONTENT_TYPE},
    routing::{get, post, put},
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use zeroize::Zeroizing;

struct ApiState {
    expected: Zeroizing<Vec<u8>>,
    workload: Vec<(Zeroizing<Vec<u8>>, AtomicUsize)>,
    authorized: AtomicUsize,
    refused: AtomicUsize,
    redeemed: AtomicUsize,
    /// While set, the token endpoint answers 500, also where it issued the credential.
    loses_tokens: std::sync::atomic::AtomicBool,
    /// The idempotency key the credential was issued under.
    issued_under: std::sync::Mutex<Option<String>>,
    revoked: AtomicUsize,
    /// The `max_completion_tokens` of every chat completion asked for, in order.
    completions: std::sync::Mutex<Vec<u64>>,
    usage_reference: std::sync::Mutex<Option<[u8; 32]>>,
    /// While set, an accepted chat completion's answer waits until the test releases it.
    hold: std::sync::atomic::AtomicBool,
    accepted: tokio::sync::Notify,
    disconnected: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

/// The one authorization code the token endpoint redeems, once (RFC 6749 §4.1.3).
pub const AUTHORIZATION_CODE: &str = "e2e-authorization-code";
/// The client the code was issued to.
pub const OAUTH_CLIENT: &str = "ratatoskr-e2e";
/// The account whose signed assertions the token endpoint answers.
pub const ASSERTING_ACCOUNT: &str = "robot@e2e.example";
pub struct CredentialApi {
    server: HttpsServer,
    state: Arc<ApiState>,
}
impl CredentialApi {
    pub async fn start(ca: &TestCa, expected: &[u8]) -> Self {
        Self::with_bearers(ca, expected, &[]).await
    }

    /// The W8 handles carry independent values, one per policy and use form.
    pub async fn with_bearers(ca: &TestCa, expected: &[u8], additional: &[&[u8]]) -> Self {
        let state = Arc::new(ApiState {
            workload: additional
                .iter()
                .map(|value| (Zeroizing::new(value.to_vec()), AtomicUsize::new(0)))
                .collect(),
            expected: Zeroizing::new(expected.to_vec()),
            authorized: AtomicUsize::new(0),
            refused: AtomicUsize::new(0),
            redeemed: AtomicUsize::new(0),
            loses_tokens: std::sync::atomic::AtomicBool::new(false),
            issued_under: std::sync::Mutex::new(None),
            revoked: AtomicUsize::new(0),
            completions: std::sync::Mutex::new(Vec::new()),
            usage_reference: std::sync::Mutex::new(None),
            hold: std::sync::atomic::AtomicBool::new(false),
            accepted: tokio::sync::Notify::new(),
            disconnected: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        let router = Router::new()
            .route("/resource", get(resource))
            .route("/resource/workload/{sample}", get(measured_resource))
            .route("/resource/echo", get(echo))
            .route("/resource/login", get(login).post(form_login))
            .route("/resource/named", get(named))
            .route("/resource/reflect", get(reflect))
            .route("/examplebucket/{key}", get(s3_object))
            .route("/examplebucket", put(s3_object))
            .route("/v1/orders", post(create_order))
            .route("/v1/orders/{order}", get(get_order))
            .route("/v1/enabled", put(set_enabled))
            .route("/oauth/token", post(token))
            .route("/oauth/settle", post(settle))
            .route("/v1/chat/completions", post(chat_completion))
            .route(
                "/repos/acme/widgets/actions/runs/42/cancel",
                post(cancel_run),
            )
            .with_state(state.clone());
        Self {
            server: HttpsServer::start(ca, router).await,
            state,
        }
    }
    pub fn origin(&self) -> String {
        self.server.base_url()
    }
    pub fn spki(&self) -> [u8; 32] {
        self.server.spki()
    }
    pub fn additional_counts(&self) -> Vec<usize> {
        self.state
            .workload
            .iter()
            .map(|(_, n)| n.load(Ordering::SeqCst))
            .collect()
    }
    pub fn authorized(&self) -> usize {
        self.state.authorized.load(Ordering::SeqCst)
    }
    pub fn refused(&self) -> usize {
        self.state.refused.load(Ordering::SeqCst)
    }
    /// The output limit (`max_completion_tokens`) of every chat completion the provider was asked for.
    pub fn completions(&self) -> Vec<u64> {
        self.state
            .completions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    /// The opaque billing reference sent with the last completion.
    pub fn usage_reference(&self) -> Option<[u8; 32]> {
        *self
            .state
            .usage_reference
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    /// Hold the answer of the next accepted chat completion or workflow cancellation: the provider has done the work,
    /// and the caller hears of it only after [`Self::release_completion`].
    pub fn hold_completion(&self) {
        self.state.hold.store(true, Ordering::SeqCst);
    }
    /// Wait until a held request has been accepted.
    pub async fn completion_accepted(&self) {
        self.state.accepted.notified().await;
    }
    /// The client disconnected while the response was still held.
    pub async fn completion_disconnected(&self) {
        self.state.disconnected.notified().await;
    }
    /// Let the held request answer.
    pub fn release_completion(&self) {
        self.state.hold.store(false, Ordering::SeqCst);
        self.state.release.notify_waiters();
    }
    /// From now on the token endpoint's answers are lost: it issues, and answers 500.
    pub fn lose_tokens(&self) {
        self.state.loses_tokens.store(true, Ordering::SeqCst);
    }
    /// How many issued credentials were revoked because their exchange was closed.
    pub fn revoked(&self) -> usize {
        self.state.revoked.load(Ordering::SeqCst)
    }
    /// How many authorization-code redemptions issued a credential.
    pub fn redeemed(&self) -> usize {
        self.state.redeemed.load(Ordering::SeqCst)
    }
}

/// Prompt tokens every chat completion reports.
pub const PROMPT_TOKENS: u64 = 12;
/// Completion tokens a chat completion reports, at most its `max_completion_tokens`.
pub const COMPLETION_TOKENS: u64 = 5;

/// An OpenAI-style completion, optionally suspended between a delta and final usage.
async fn chat_completion(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    body: String,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    use futures::StreamExt;
    let request: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
    let answer = acme(&state, &headers, || {
        let Some(limit) = request["max_completion_tokens"].as_u64() else {
            return (StatusCode::BAD_REQUEST, "{}".into());
        };
        *state
            .usage_reference
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = headers
            .get("x-rtk-usage-reference")
            .and_then(|v| data_encoding::HEXLOWER.decode(v.as_bytes()).ok())
            .and_then(|v| v.try_into().ok());
        state
            .completions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(limit);
        let body = serde_json::json!({
            "choices": [{"message": {"role": "assistant", "content": "hello"}}],
            "usage": {"prompt_tokens": PROMPT_TOKENS, "completion_tokens": COMPLETION_TOKENS.min(limit)}
        });
        (StatusCode::OK, body.to_string())
    });
    if answer.0 == StatusCode::OK && request["stream"] == true {
        if request["stream_options"]["include_usage"] != true {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let output = request["max_completion_tokens"]
            .as_u64()
            .unwrap()
            .min(COMPLETION_TOKENS);
        let first = futures::stream::once(async {
            Ok::<_, std::convert::Infallible>(
                "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\n".to_owned(),
            )
        });
        let last = futures::stream::once(async move {
            wait_for_completion(&state).await;
            let counts = serde_json::json!({"choices":[], "usage":{"prompt_tokens":PROMPT_TOKENS,"completion_tokens":output}});
            Ok::<_, std::convert::Infallible>(format!("data: {counts}\n\ndata: [DONE]\n\n"))
        });
        return (
            [(CONTENT_TYPE, "text/event-stream")],
            axum::body::Body::from_stream(first.chain(last)),
        )
            .into_response();
    }
    if answer.0.is_success() {
        wait_for_completion(&state).await;
    }
    answer.into_response()
}

async fn cancel_run(State(state): State<Arc<ApiState>>, headers: HeaderMap) -> Json {
    let answer = acme(&state, &headers, || (StatusCode::ACCEPTED, "{}".into()));
    if answer.0.is_success() {
        wait_for_completion(&state).await;
    }
    answer
}

async fn wait_for_completion(state: &ApiState) {
    let release = state.release.notified();
    if state.hold.load(Ordering::SeqCst) {
        struct Waiting<'a>(Option<&'a tokio::sync::Notify>);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                if let Some(disconnected) = self.0 {
                    disconnected.notify_one();
                }
            }
        }
        let mut waiting = Waiting(Some(&state.disconnected));
        state.accepted.notify_one();
        release.await;
        waiting.0 = None;
    }
}

/// An OAuth 2.0 token endpoint: [`AUTHORIZATION_CODE`] for [`OAUTH_CLIENT`] is redeemed once,
/// for the expected value as a bearer access token. An assertion of [`ASSERTING_ACCOUNT`] (RFC 7523
/// §2.1) is answered with that value too, and further ones with the additional values in order.
/// Every other request is `invalid_grant`.
async fn token(State(state): State<Arc<ApiState>>, headers: HeaderMap, body: String) -> Json {
    let json = [(CONTENT_TYPE, "application/json")];
    let fields: std::collections::BTreeMap<&str, &str> = body
        .split('&')
        .filter_map(|field| field.split_once('='))
        .collect();
    if fields.get("grant_type") == Some(&"urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer") {
        let issued_for = fields
            .get("assertion")
            .and_then(|assertion| assertion.split('.').nth(1))
            .and_then(|claims| {
                data_encoding::BASE64URL_NOPAD
                    .decode(claims.as_bytes())
                    .ok()
            })
            .and_then(|claims| serde_json::from_slice::<serde_json::Value>(&claims).ok());
        if issued_for.is_some_and(|claims| claims["iss"] == ASSERTING_ACCOUNT)
            && let Some(value) = std::iter::once(&state.expected)
                .chain(state.workload.iter().map(|(value, _)| value))
                .nth(state.redeemed.fetch_add(1, Ordering::SeqCst))
                .and_then(|value| std::str::from_utf8(value).ok())
        {
            let body = serde_json::json!({
                "access_token": value, "token_type": "Bearer", "expires_in": 3599
            });
            return (StatusCode::OK, json, body.to_string());
        }
    }
    let valid = fields.get("grant_type") == Some(&"authorization_code")
        && fields.get("code") == Some(&AUTHORIZATION_CODE)
        && fields.get("client_id") == Some(&OAUTH_CLIENT);
    let (Ok(value), true) = (std::str::from_utf8(&state.expected), valid) else {
        return (
            StatusCode::BAD_REQUEST,
            json,
            "{\"error\":\"invalid_grant\"}".into(),
        );
    };
    if state
        .redeemed
        .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return (
            StatusCode::BAD_REQUEST,
            json,
            "{\"error\":\"invalid_grant\"}".into(),
        );
    }
    *state
        .issued_under
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = headers
        .get("idempotency-key")
        .and_then(|key| key.to_str().ok())
        .map(str::to_owned);
    if state.loses_tokens.load(Ordering::SeqCst) {
        return (StatusCode::INTERNAL_SERVER_ERROR, json, "{}".into());
    }
    let body = serde_json::json!({
        "access_token": value, "token_type": "Bearer", "expires_in": 3600
    });
    (StatusCode::OK, json, body.to_string())
}
/// The issuer's settlement endpoint (docs/operations.md, "When an exchange ends without an
/// answer"): it revokes what was issued under the key and says so.
async fn settle(State(state): State<Arc<ApiState>>, body: String) -> Json {
    let key = body
        .split('&')
        .find_map(|field| field.strip_prefix("idempotency_key="))
        .unwrap_or_default();
    let mut issued = state
        .issued_under
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let credential = if issued.as_deref() == Some(key) {
        *issued = None;
        state.revoked.fetch_add(1, Ordering::SeqCst);
        "revoked"
    } else {
        "never-issued"
    };
    let body = serde_json::json!({"idempotency_key": key, "credential": credential});
    (
        StatusCode::OK,
        [(CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
}
async fn resource(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> (StatusCode, &'static str) {
    if presented(&state, &headers) {
        (StatusCode::OK, "{\"authorized\":true}")
    } else {
        (StatusCode::UNAUTHORIZED, "credential-refused")
    }
}

/// The part of Appendix G's `acme` API that `bound:acme-http` reads and writes: an order and
/// an order creation, each answering only the expected value as its bearer credential.
type Json = (
    StatusCode,
    [(axum::http::HeaderName, &'static str); 1],
    String,
);
fn acme(
    state: &ApiState,
    headers: &HeaderMap,
    answer: impl FnOnce() -> (StatusCode, String),
) -> Json {
    let json = [(CONTENT_TYPE, "application/json")];
    if presented(state, headers) {
        let (status, body) = answer();
        (status, json, body)
    } else {
        (
            StatusCode::UNAUTHORIZED,
            json,
            "{\"error\":\"unauthorized\"}".into(),
        )
    }
}
async fn get_order(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Path(order): Path<String>,
) -> Json {
    acme(&state, &headers, || (StatusCode::OK, order_body(&order)))
}

// PRD §15.3 W8. Pad valid JSON with insignificant whitespace so the adapter's
// projected fields stay identical as the amount of input it must inspect grows.
fn sized(mut body: String, sample: &str) -> String {
    let bytes = match sample {
        "w8-256" => 256,
        "w8-4096" => 4096,
        "w8-16384" => 16_384,
        _ => return body,
    };
    body.extend(std::iter::repeat_n(' ', bytes - body.len()));
    body
}

fn order_body(order: &str) -> String {
    sized(
        serde_json::json!({
            "id": order, "status": "paid", "total_cents": 4200, "items": ["sku-1"], "request_id": "r1"
        })
        .to_string(),
        order,
    )
}

async fn measured_resource(
    state: State<Arc<ApiState>>,
    headers: HeaderMap,
    Path(sample): Path<String>,
) -> (StatusCode, String) {
    let (status, body) = resource(state, headers).await;
    (status, sized(body.to_owned(), &sample))
}

/// A separate HTTPS origin serving the same two public workload documents
/// without any credential checks. It has no access to the protected service.
pub struct PublicReference(HttpsServer);

impl PublicReference {
    pub async fn start(ca: &TestCa) -> Self {
        let router = Router::new()
            .route(
                "/resource/workload/{sample}",
                get(|Path(sample): Path<String>| async move {
                    sized(r#"{"authorized":true}"#.to_owned(), &sample)
                }),
            )
            .route(
                "/v1/orders/{order}",
                get(|Path(order): Path<String>| async move {
                    ([(CONTENT_TYPE, "application/json")], order_body(&order))
                }),
            );
        Self(HttpsServer::start(ca, router).await)
    }
    pub fn origin(&self) -> String {
        self.0.base_url()
    }
}
async fn set_enabled(State(state): State<Arc<ApiState>>, headers: HeaderMap) -> Json {
    acme(&state, &headers, || {
        (StatusCode::OK, r#"{"applied":true}"#.to_owned())
    })
}
async fn create_order(State(state): State<Arc<ApiState>>, headers: HeaderMap) -> Json {
    acme(&state, &headers, || {
        let body = serde_json::json!({"outcome": "created", "id": "ord-1"});
        (StatusCode::CREATED, body.to_string())
    })
}

/// The access-key ID the S3 route expects, signing with the expected value as the secret key.
pub const S3_ACCESS_KEY: &str = "RTKTESTACCESSKEY";

/// A path-style S3 object that answers only an AWS SigV4 request signed with the expected
/// value as the secret access key: it recomputes the signature over what it received. The
/// object `reflect` holds that secret key reversed, which no response scrubbing recognizes.
async fn s3_object(
    State(state): State<Arc<ApiState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> (StatusCode, Vec<u8>) {
    if sigv4_valid(&state.expected, &method, &uri, &headers) {
        state.authorized.fetch_add(1, Ordering::SeqCst);
        if uri.path() == "/examplebucket/reflect" {
            return (
                StatusCode::OK,
                state.expected.iter().rev().copied().collect(),
            );
        }
        (StatusCode::OK, b"{\"object\":\"signed\"}".to_vec())
    } else {
        state.refused.fetch_add(1, Ordering::SeqCst);
        (StatusCode::FORBIDDEN, b"signature-refused".to_vec())
    }
}
pub(crate) fn sigv4_valid(secret: &[u8], method: &Method, uri: &Uri, headers: &HeaderMap) -> bool {
    let header = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    let Some(authorization) = header("authorization") else {
        return false;
    };
    let Some(fields) = authorization.strip_prefix("AWS4-HMAC-SHA256 ") else {
        return false;
    };
    let field = |name: &str| {
        fields
            .split(", ")
            .find_map(|part| part.strip_prefix(name)?.strip_prefix('='))
    };
    let (Some(credential), Some(signed), Some(signature), Some(date)) = (
        field("Credential"),
        field("SignedHeaders"),
        field("Signature"),
        header("x-amz-date"),
    ) else {
        return false;
    };
    let Some((access, scope)) = credential.split_once('/') else {
        return false;
    };
    let parts: Vec<&str> = scope.split('/').collect();
    let [day, region, service, "aws4_request"] = parts[..] else {
        return false;
    };
    let mut canonical = format!("{method}\n{}\n{}\n", uri.path(), uri.query().unwrap_or(""));
    for name in signed.split(';') {
        let Some(value) = header(name) else {
            return false;
        };
        canonical.push_str(&format!("{name}:{}\n", value.trim()));
    }
    canonical.push_str(&format!(
        "\n{signed}\n{}",
        header("x-amz-content-sha256").unwrap_or("")
    ));
    let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",
        hex(&rtk_crypto::sha256(canonical.as_bytes()))
    );
    let mut key = Zeroizing::new(b"AWS4".to_vec());
    key.extend_from_slice(secret);
    let mut key = Zeroizing::new(rtk_crypto::hmac_sha256(&key, day.as_bytes()));
    for part in [region, service, "aws4_request"] {
        key = Zeroizing::new(rtk_crypto::hmac_sha256(&*key, part.as_bytes()));
    }
    access == S3_ACCESS_KEY
        && signed.split(';').any(|name| name == "host")
        && signature == hex(&rtk_crypto::hmac_sha256(&*key, to_sign.as_bytes()))
}

/// A destination that reflects the credential transformed (its bytes reversed), which no
/// response scrubbing can recognize; a tool that undoes the transformation holds the value.
async fn echo(State(state): State<Arc<ApiState>>, headers: HeaderMap) -> (StatusCode, Vec<u8>) {
    match headers
        .get("authorization")
        .and_then(|header| header.as_bytes().strip_prefix(b"Bearer "))
    {
        Some(value) if value == state.expected.as_slice() => {
            state.authorized.fetch_add(1, Ordering::SeqCst);
            (StatusCode::OK, value.iter().rev().copied().collect())
        }
        _ => {
            state.refused.fetch_add(1, Ordering::SeqCst);
            (StatusCode::UNAUTHORIZED, b"credential-refused".to_vec())
        }
    }
}

/// The expected value as the password of `me` under HTTP Basic (RFC 7617).
async fn login(State(state): State<Arc<ApiState>>, headers: HeaderMap) -> StatusCode {
    let password = headers
        .get("authorization")
        .and_then(|header| header.as_bytes().strip_prefix(b"Basic "))
        .and_then(|login| data_encoding::BASE64.decode(login).ok())
        .and_then(|login| login.strip_prefix(b"me:").map(<[u8]>::to_vec));
    logged_in(&state, password.as_deref())
}

/// The expected value as the field `password` of a form.
async fn form_login(State(state): State<Arc<ApiState>>, body: axum::body::Bytes) -> StatusCode {
    let password = url::form_urlencoded::parse(&body)
        .find(|(field, _)| field == "password")
        .map(|(_, password)| password.into_owned());
    logged_in(&state, password.as_deref().map(str::as_bytes))
}

fn logged_in(state: &ApiState, password: Option<&[u8]>) -> StatusCode {
    if password == Some(state.expected.as_slice()) {
        state.authorized.fetch_add(1, Ordering::SeqCst);
        StatusCode::OK
    } else {
        state.refused.fetch_add(1, Ordering::SeqCst);
        StatusCode::UNAUTHORIZED
    }
}

/// Whether the request presents the expected value as its bearer credential, counted.
fn presented(state: &ApiState, headers: &HeaderMap) -> bool {
    let value = headers
        .get("authorization")
        .and_then(|header| header.as_bytes().strip_prefix(b"Bearer "));
    let presented = value == Some(state.expected.as_slice())
        || state.workload.iter().any(|(expected, n)| {
            if value != Some(expected.as_slice()) {
                return false;
            }
            n.fetch_add(1, Ordering::SeqCst);
            true
        });
    let counter = if presented {
        &state.authorized
    } else {
        &state.refused
    };
    counter.fetch_add(1, Ordering::SeqCst);
    presented
}

/// A destination that returns the credential as the name of a response header, when it is a
/// valid header name.
async fn named(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> (StatusCode, HeaderMap, &'static str) {
    let mut named = HeaderMap::new();
    if !presented(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, named, "credential-refused");
    }
    if let Ok(name) = axum::http::HeaderName::from_bytes(&state.expected) {
        named.insert(name, axum::http::HeaderValue::from_static("1"));
    }
    (StatusCode::OK, named, "named")
}

/// A destination that reflects the request's `c` query verbatim and never reads the
/// credential beyond authorizing the request.
async fn reflect(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    uri: Uri,
) -> (StatusCode, String) {
    if !presented(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, "credential-refused".into());
    }
    let list = uri
        .query()
        .and_then(|query| query.strip_prefix("c="))
        .unwrap_or("");
    (StatusCode::OK, list.to_owned())
}
