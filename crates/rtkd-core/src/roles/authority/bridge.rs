//! Private HTTP bridge web sessions (PRD §4.11, spec 02 T-PW-3).
//! A native caller supplies its local API authorization on every request. Only the
//! finalization and the resulting session credential use the frame's private field.
use super::{AuthorityRefusal, AuthorityResponse, AuthoritySecret, OpaqueLoginId, protocol};
use crate::process::BridgePlatform;
use rtk_types::{Outcome, PrincipalId};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const ROUTE: &str = "/v1/bridge/session";
const LIMIT: usize = 8192;

#[derive(Serialize, Deserialize)]
pub enum SessionRequest {
    Start {
        principal: PrincipalId,
        #[serde(with = "serde_bytes")]
        request: Vec<u8>,
    },
    Finish(OpaqueLoginId),
    Current,
}

pub fn socket(state: &Path, platform: BridgePlatform) -> PathBuf {
    state
        .join("api")
        .join(format!("bridge-{}.sock", platform.as_str()))
}

pub async fn call(
    socket: &Path,
    token: &rtk_ipc::BearerToken,
    request: &SessionRequest,
    secret: Option<&[u8]>,
) -> Result<(AuthorityResponse, Option<AuthoritySecret>), AuthorityRefusal> {
    let body = protocol::frame(request, secret)?;
    if body.len() > LIMIT {
        return Err(AuthorityRefusal::of(Outcome::Malformed));
    }
    let (status, binary, reply) = crate::api::local_post(
        socket,
        nix::unistd::geteuid().as_raw(),
        token,
        ROUTE,
        "application/octet-stream",
        body,
        LIMIT,
    )
    .await?;
    if !status.is_success() || !binary {
        return Err(AuthorityRefusal::of(Outcome::PolicyDenied));
    }
    protocol::decode_reply(&reply)
}

#[cfg(feature = "opaque")]
pub use server::serve;

#[cfg(feature = "opaque")]
mod server {
    use super::super::{AuthorityRequest, OpaqueOperation, call_local_authority};
    use super::*;
    use axum::{
        Router,
        extract::{Request, State},
        response::{IntoResponse, Response},
        routing::post,
    };
    use http::{StatusCode, header};
    use hyper_util::{
        rt::{TokioIo, TokioTimer},
        service::TowerToHyperService,
    };
    use rtk_authority::OpaquePurpose::BridgeSession;
    use rtk_ipc::{BearerToken, UnixPeerListener};
    use std::{os::unix::fs::MetadataExt, time::Duration};
    use zeroize::Zeroizing;

    async fn dispatch(
        daemon: &Path,
        token: &BearerToken,
        frame: &[u8],
    ) -> Result<(AuthorityResponse, Option<AuthoritySecret>), AuthorityRefusal> {
        let (operation, secret) = protocol::unframe::<SessionRequest>(frame)?;
        let op = match operation {
            SessionRequest::Start { principal, request } if secret.is_none() => {
                OpaqueOperation::Login {
                    principal,
                    request,
                    purpose: BridgeSession,
                }
            }
            SessionRequest::Finish(id) if secret.is_some() => OpaqueOperation::FinishBridge(id),
            SessionRequest::Current if secret.as_ref().is_some_and(|s| s.len() == 32) => {
                OpaqueOperation::WebSession(BridgeSession)
            }
            _ => return Err(AuthorityRefusal::of(Outcome::Malformed)),
        };
        let reply = call_local_authority(
            daemon,
            nix::unistd::geteuid().as_raw(),
            token,
            &AuthorityRequest::Opaque(op),
            secret.as_ref().map(|s| s.as_slice()),
        )
        .await?;
        match &reply {
            (AuthorityResponse::OpaqueMessage { login: Some(_), .. }, None)
            | (
                AuthorityResponse::OpaqueAccess {
                    purpose: BridgeSession,
                    encrypted_backup: None,
                    ..
                },
                _,
            ) => Ok(reply),
            _ => Err(AuthorityRefusal::of(Outcome::NotAdmitted)),
        }
    }

    async fn session(State(daemon): State<PathBuf>, request: Request) -> Response {
        let headers = request.headers();
        if request.uri().query().is_some()
            || headers.contains_key(header::ORIGIN)
            || headers.get(header::HOST).is_none_or(|v| v != "localhost")
            || headers
                .get(header::CONTENT_TYPE)
                .is_none_or(|v| v != "application/octet-stream")
            || headers.get_all(header::AUTHORIZATION).iter().count() != 1
        {
            return StatusCode::FORBIDDEN.into_response();
        }
        let Some(token) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| BearerToken::from_authorization(Zeroizing::new(v.to_owned())).ok())
        else {
            return StatusCode::FORBIDDEN.into_response();
        };
        let Some(frame) = crate::api::read_private(request.into_body(), LIMIT, None).await else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let (reply, private) = match dispatch(&daemon, &token, &frame).await {
            Ok((value, secret)) => (protocol::Reply::Completed(value), secret),
            Err(err) => (protocol::Reply::Refused(err), None),
        };
        match protocol::reply_frame(&reply, private.as_ref().map(|s| s.as_slice())) {
            Ok(wire) => (
                [
                    (header::CONTENT_TYPE, "application/octet-stream"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                bytes::Bytes::from_owner(wire),
            )
                .into_response(),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }

    pub async fn serve(
        state: &Path,
        platform: BridgePlatform,
        shutdown: impl Future<Output = std::io::Result<()>>,
    ) -> crate::Result<()> {
        let path = socket(state, platform);
        let listener = UnixPeerListener::bind(&path, nix::unistd::geteuid().as_raw()).await?;
        let inode = std::fs::symlink_metadata(&path)?;
        let router = Router::new()
            .route(ROUTE, post(session))
            .with_state(state.join("api/rtkd.sock"));
        let mut tasks = tokio::task::JoinSet::new();
        tokio::pin!(shutdown);
        let result = loop {
            tokio::select! {
                biased;
                done = &mut shutdown => break done.map_err(crate::Error::from),
                Some(done) = tasks.join_next(), if !tasks.is_empty() => {
                    if done.is_err() {
                        break Err(crate::Error::refused(Outcome::Failed, "bridge HTTP connection"));
                    }
                }
                accepted = listener.accept(), if tasks.len() < 8 => {
                    let stream = match accepted {
                        Ok((stream,_)) => stream,
                        Err(rtk_ipc::IpcError::PeerUidMismatch { .. } | rtk_ipc::IpcError::PeerCredentials(_)) => continue,
                        Err(err) => break Err(err.into()),
                    };
                    let service = TowerToHyperService::new(router.clone());
                    tasks.spawn(async move {
                        let mut builder = hyper::server::conn::http1::Builder::new();
                        builder.timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(10))
                            .max_buf_size(32 * 1024).max_headers(64).keep_alive(false);
                        let connection = builder.serve_connection(TokioIo::new(stream), service);
                        // On cancellation discard the connection and its partial frame together.
                        let _ = tokio::time::timeout(Duration::from_secs(60), connection).await;
                    });
                }
            }
        };
        tasks.shutdown().await;
        if std::fs::symlink_metadata(&path)
            .is_ok_and(|m| (m.dev(), m.ino()) == (inode.dev(), inode.ino()))
        {
            let _ = std::fs::remove_file(path);
        }
        result
    }
}
