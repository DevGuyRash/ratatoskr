//! Adversarial destinations for §21.2. These deliberately leak: the caller tests its own
//! projection, scrubbing, reflection declarations and reveal-equivalent accounting.

use std::{convert::Infallible, io::Write, sync::Arc};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use data_encoding::{BASE64, HEXLOWER};
use rtk_crypto::{AeadKey, AeadNonce};
use serde_json::json;
use zeroize::Zeroizing;

use crate::{TestCa, https::HttpsServer};

/// Reads the planted value from the specified request header. Endpoints are `/raw`,
/// `/base64`, `/hex`, `/chunked`, `/gzip`, `/encrypted`, `/compare` and `/transformed`.
/// `/encrypted` accepts a hex-encoded 32-byte `x-echo-key`, and returns a 12-byte random
/// nonce followed by ChaCha20-Poly1305 ciphertext (empty AAD). `/compare` compares the
/// value lexicographically with the request body. `/transformed` reverses its bytes.
pub struct EchoingDestination {
    server: HttpsServer,
}

impl EchoingDestination {
    pub async fn start(ca: &TestCa, value_header: HeaderName) -> Self {
        let router = Router::new().fallback(echo).with_state(value_header);
        Self {
            server: HttpsServer::start(ca, router).await,
        }
    }

    pub fn url(&self, operation: &str) -> String {
        format!("{}/{}", self.server.base_url(), operation)
    }
}

async fn echo(
    State(name): State<HeaderName>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(value) = headers.get(name) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let value = value.as_bytes();
    match uri.path() {
        "/raw" => value.to_vec().into_response(),
        "/base64" => BASE64.encode(value).into_response(),
        "/hex" => HEXLOWER.encode(value).into_response(),
        "/transformed" => value
            .iter()
            .copied()
            .rev()
            .collect::<Vec<_>>()
            .into_response(),
        "/compare" => match value.cmp(&body) {
            std::cmp::Ordering::Less => "less",
            std::cmp::Ordering::Equal => "equal",
            std::cmp::Ordering::Greater => "greater",
        }
        .into_response(),
        "/chunked" => {
            let chunks: Vec<_> = value
                .iter()
                .map(|byte| Ok::<_, Infallible>(Bytes::copy_from_slice(&[*byte])))
                .collect();
            Response::new(Body::from_stream(futures::stream::iter(chunks)))
        }
        "/gzip" => {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            if encoder.write_all(value).is_err() {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            match encoder.finish() {
                Ok(bytes) => ([("content-encoding", "gzip")], bytes).into_response(),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
        "/encrypted" => {
            let Some(key) = headers.get("x-echo-key") else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            let mut key_bytes = Zeroizing::new([0; 32]);
            if key.as_bytes().len() != 64
                || HEXLOWER
                    .decode_mut(key.as_bytes(), key_bytes.as_mut())
                    .is_err()
            {
                return StatusCode::BAD_REQUEST.into_response();
            }
            let key = AeadKey::from_bytes(key_bytes);
            let nonce = AeadNonce::random(&mut rand_core::OsRng);
            match key.seal(&nonce, b"", value) {
                Ok(ciphertext) => [nonce.0.as_slice(), &ciphertext].concat().into_response(),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Reflection locations named by §21.2's bound-use extraction suite.
#[derive(Clone)]
pub enum Reflection {
    Headers,
    ErrorBody,
    ExtraField,
    /// Break a declaration that this projected field is independent of request material.
    ProjectedField(String),
}

pub struct ReflectingDestination {
    server: HttpsServer,
}

impl ReflectingDestination {
    pub async fn start(ca: &TestCa, reflection: Reflection) -> Self {
        Self {
            server: HttpsServer::start(
                ca,
                Router::new()
                    .fallback(reflect)
                    .with_state(Arc::new(reflection)),
            )
            .await,
        }
    }

    pub fn url(&self) -> String {
        self.server.base_url()
    }
}

async fn reflect(State(mode): State<Arc<Reflection>>, headers: HeaderMap) -> Response {
    // Preserve repeated headers. The body is intentionally unsafe to return to a model.
    let reflected: Vec<_> = headers
        .iter()
        .map(|(name, value)| json!([name.as_str(), String::from_utf8_lossy(value.as_bytes())]))
        .collect();
    let (status, value) = match mode.as_ref() {
        Reflection::Headers => (StatusCode::OK, json!({"headers": reflected})),
        Reflection::ErrorBody => (StatusCode::BAD_REQUEST, json!({"error": reflected})),
        Reflection::ExtraField => (StatusCode::OK, json!({"ok": true, "extra": reflected})),
        Reflection::ProjectedField(field) => (StatusCode::OK, json!({field: reflected})),
    };
    (
        status,
        [("content-type", "application/json")],
        value.to_string(),
    )
        .into_response()
}

/// A redirect that can point outside the allowed origin. The Location value is used
/// verbatim, including an absent fragment (browser fragment inheritance is client behavior).
pub struct Redirector {
    server: HttpsServer,
}

impl Redirector {
    pub async fn start(ca: &TestCa, location: HeaderValue) -> Self {
        let router = Router::new().fallback(move || {
            let location = location.clone();
            async move {
                (
                    StatusCode::FOUND,
                    [(axum::http::header::LOCATION, location)],
                )
            }
        });
        Self {
            server: HttpsServer::start(ca, router).await,
        }
    }

    pub fn url(&self) -> String {
        self.server.base_url()
    }
}
