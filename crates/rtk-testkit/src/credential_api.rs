//! A pinned credential destination for the real §7.11 routing scenario. It records only
//! authorization counts, never request credentials, bodies, headers or log captures.
use crate::{TestCa, https::HttpsServer};
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::get,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use zeroize::Zeroizing;

struct ApiState {
    expected: Zeroizing<Vec<u8>>,
    authorized: AtomicUsize,
    refused: AtomicUsize,
}
pub struct CredentialApi {
    server: HttpsServer,
    state: Arc<ApiState>,
}
impl CredentialApi {
    pub async fn start(ca: &TestCa, expected: &[u8]) -> Self {
        let state = Arc::new(ApiState {
            expected: Zeroizing::new(expected.to_vec()),
            authorized: AtomicUsize::new(0),
            refused: AtomicUsize::new(0),
        });
        let router = Router::new()
            .route("/resource", get(resource))
            .route("/resource/echo", get(echo))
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
    pub fn authorized(&self) -> usize {
        self.state.authorized.load(Ordering::SeqCst)
    }
    pub fn refused(&self) -> usize {
        self.state.refused.load(Ordering::SeqCst)
    }
}
async fn resource(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> (StatusCode, &'static str) {
    if headers
        .get("authorization")
        .and_then(|header| header.as_bytes().strip_prefix(b"Bearer "))
        == Some(state.expected.as_slice())
    {
        state.authorized.fetch_add(1, Ordering::SeqCst);
        (StatusCode::OK, "{\"authorized\":true}")
    } else {
        state.refused.fetch_add(1, Ordering::SeqCst);
        (StatusCode::UNAUTHORIZED, "credential-refused")
    }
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
