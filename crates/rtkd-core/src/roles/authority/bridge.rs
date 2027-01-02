//! Private HTTP bridge web sessions (PRD §4.11, spec 02 T-PW-3).
//! Only the daemon receives the local API authorization. The bridge receives a
//! one-use grant bound to one request body. Only the finalization and the resulting session credential use the frame's private field.
use super::{AuthorityRefusal, AuthorityResponse, AuthoritySecret, OpaqueLoginId, protocol};
use crate::process::BridgePlatform;
use rtk_types::{Outcome, PrincipalId};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const ROUTE: &str = "/v1/bridge/session";
pub(crate) const GRANT: &str = "/v1/bridge/grant";
#[cfg(feature = "opaque")]
pub(crate) const REDEEM: &str = "/v1/bridge/redeem";
pub(crate) const LIMIT: usize = 8192;

#[derive(Serialize, Deserialize)]
pub enum SessionRequest {
    Start {
        principal: PrincipalId,
        #[serde(with = "serde_bytes")]
        request: Vec<u8>,
    },
    Finish(OpaqueLoginId),
    Current,
    /// §17.6 local choices, without destinations or delivery status.
    NotificationPreferences {
        platform: BridgePlatform,
        registration: rtk_types::RegistrationId,
    },
    SignOut,
}

pub fn socket(state: &Path, platform: BridgePlatform) -> PathBuf {
    state
        .join("api")
        .join(format!("bridge-{}.sock", platform.as_str()))
}

pub async fn call(
    state: &Path,
    platform: BridgePlatform,
    token: &rtk_ipc::BearerToken,
    request: &SessionRequest,
    secret: Option<&[u8]>,
) -> Result<(AuthorityResponse, Option<AuthoritySecret>), AuthorityRefusal> {
    let body = protocol::frame(request, secret)?;
    if body.len() > LIMIT {
        return Err(AuthorityRefusal::of(Outcome::Malformed));
    }
    let uid = rtk_ipc::current_user_id();
    let (status, binary, grant) = crate::api::local_post(
        &state.join("api/rtkd.sock"),
        uid,
        token,
        GRANT,
        "application/octet-stream",
        zeroize::Zeroizing::new(rtk_crypto::sha256(&body).to_vec()),
        128,
    )
    .await?;
    if !status.is_success() || !binary {
        return Err(AuthorityRefusal::of(
            if status == http::StatusCode::TOO_MANY_REQUESTS {
                Outcome::Overloaded
            } else {
                Outcome::PolicyDenied
            },
        ));
    }
    let grant =
        std::str::from_utf8(&grant).map_err(|_| AuthorityRefusal::of(Outcome::Malformed))?;
    let permit =
        rtk_ipc::BearerToken::from_authorization(zeroize::Zeroizing::new(grant.to_owned()))
            .map_err(|_| AuthorityRefusal::of(Outcome::Malformed))?;
    let (status, binary, reply) = crate::api::local_post(
        &socket(state, platform),
        uid,
        &permit,
        ROUTE,
        "application/octet-stream",
        body,
        LIMIT,
    )
    .await?;
    if !status.is_success() || !binary {
        return Err(AuthorityRefusal::of(Outcome::PolicyDenied));
    }
    let result = protocol::decode_reply(&reply)?;
    use rtk_authority::OpaquePurpose::BridgeSession;
    match (request, &result) {
        (
            SessionRequest::Start { .. },
            (AuthorityResponse::OpaqueMessage { login: Some(_), .. }, None),
        )
        | (
            SessionRequest::Finish(_),
            (
                AuthorityResponse::OpaqueAccess {
                    purpose: BridgeSession,
                    encrypted_backup: None,
                    ..
                },
                Some(_),
            ),
        )
        | (
            SessionRequest::Current,
            (
                AuthorityResponse::OpaqueAccess {
                    purpose: BridgeSession,
                    encrypted_backup: None,
                    ..
                },
                None,
            ),
        )
        | (SessionRequest::SignOut, (AuthorityResponse::Done, None)) => Ok(result),
        (
            SessionRequest::NotificationPreferences {
                platform: expected,
                registration,
            },
            (
                AuthorityResponse::NotificationPreferences {
                    registration: returned,
                    ..
                },
                None,
            ),
        ) if expected == &platform && registration == returned => Ok(result),
        _ => Err(AuthorityRefusal::of(Outcome::Malformed)),
    }
}

#[cfg(feature = "opaque")]
pub use server::serve;
#[cfg(feature = "opaque")]
pub(crate) use server::{authority_frame, preferences_reply};

#[cfg(feature = "opaque")]
mod server {
    use super::super::{AuthorityRequest, OpaqueOperation};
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
    use rtk_ipc::{BearerToken, PeerListener};
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    use std::time::Duration;
    use zeroize::Zeroizing;

    pub(crate) struct BridgeCall {
        pub frame: AuthoritySecret,
        pub preferences: Option<(BridgePlatform, rtk_types::RegistrationId)>,
    }

    pub(crate) fn authority_frame(frame: &[u8]) -> Result<BridgeCall, AuthorityRefusal> {
        let (operation, secret) = protocol::unframe::<SessionRequest>(frame)?;
        let mut preferences = None;
        let op = match operation {
            SessionRequest::Start { principal, request } if secret.is_none() => {
                OpaqueOperation::Login {
                    principal,
                    request,
                    purpose: BridgeSession,
                }
            }
            SessionRequest::Finish(id) if secret.is_some() => OpaqueOperation::FinishBridge(id),
            SessionRequest::NotificationPreferences {
                platform,
                registration,
            } if secret.as_ref().is_some_and(|s| s.len() == 32) => {
                preferences = Some((platform, registration));
                OpaqueOperation::WebSession(BridgeSession)
            }
            SessionRequest::Current if secret.as_ref().is_some_and(|s| s.len() == 32) => {
                OpaqueOperation::WebSession(BridgeSession)
            }
            SessionRequest::SignOut if secret.as_ref().is_some_and(|s| s.len() == 32) => {
                OpaqueOperation::EndBridgeSession
            }
            _ => return Err(AuthorityRefusal::of(Outcome::Malformed)),
        };
        Ok(BridgeCall {
            frame: protocol::frame(
                &AuthorityRequest::Opaque(op),
                secret.as_ref().map(|s| s.as_slice()),
            )?,
            preferences,
        })
    }

    pub(crate) async fn preferences_reply(
        state: Option<&Path>,
        platform: BridgePlatform,
        registration: rtk_types::RegistrationId,
        wire: &[u8],
    ) -> crate::Result<AuthoritySecret> {
        let reply = match preferences(state, platform, registration, wire).await {
            Ok(view) => protocol::Reply::Completed(view),
            Err(error) => protocol::Reply::Refused(error),
        };
        protocol::reply_frame(&reply, None)
    }

    async fn preferences(
        state: Option<&Path>,
        platform: BridgePlatform,
        registration: rtk_types::RegistrationId,
        wire: &[u8],
    ) -> Result<AuthorityResponse, AuthorityRefusal> {
        let (
            AuthorityResponse::OpaqueAccess {
                principal,
                purpose: BridgeSession,
                encrypted_backup: None,
                ..
            },
            None,
        ) = protocol::decode_reply(wire)?
        else {
            return Err(AuthorityRefusal::of(Outcome::NotAdmitted));
        };
        #[cfg(feature = "notify")]
        {
            let root = state.ok_or_else(|| AuthorityRefusal::of(Outcome::CapabilityAbsent))?;
            Ok(crate::ops::saved_preferences(root, platform, principal, registration).await?)
        }
        #[cfg(not(feature = "notify"))]
        {
            let _ = (state, platform, registration, principal);
            Err(AuthorityRefusal::of(Outcome::CapabilityAbsent))
        }
    }

    async fn session(
        State((root, platform)): State<(PathBuf, BridgePlatform)>,
        request: Request,
    ) -> Response {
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
        match protocol::unframe::<SessionRequest>(&frame) {
            Ok((
                SessionRequest::NotificationPreferences {
                    platform: requested,
                    ..
                },
                _,
            )) if requested != platform => return StatusCode::FORBIDDEN.into_response(),
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
            _ => {}
        }
        // The daemon checks the permit and constructs the scoped authority operation.
        match crate::api::local_post(
            &root.join("api/rtkd.sock"),
            rtk_ipc::current_user_id(),
            &token,
            REDEEM,
            "application/octet-stream",
            frame,
            LIMIT,
        )
        .await
        {
            Ok((status, true, wire)) if status.is_success() => crate::api::private_response(wire),
            Ok((status, _, _)) if !status.is_success() => status.into_response(),
            _ => StatusCode::BAD_GATEWAY.into_response(),
        }
    }

    pub async fn serve(
        state: &Path,
        platform: BridgePlatform,
        shutdown: impl Future<Output = std::io::Result<()>>,
    ) -> crate::Result<()> {
        let path = socket(state, platform);
        let listener = PeerListener::bind(&path, rtk_ipc::current_user_id()).await?;
        #[cfg(unix)]
        let inode = std::fs::symlink_metadata(&path)?;
        let router = Router::new()
            .route(ROUTE, post(session))
            .with_state((state.to_owned(), platform));
        let mut tasks = tokio::task::JoinSet::new();
        tokio::pin!(shutdown);
        let result = loop {
            tokio::select! {
                biased;
                done = &mut shutdown => break done.map_err(crate::Error::from),
                Some(done) = tasks.join_next(), if !tasks.is_empty() => {
                    if done.is_err() {
                        rtk_env::log::note!(Error, rtk_env::log::Step::Bridge, "a bridge's connection to the authority failed");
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
        #[cfg(unix)]
        if std::fs::symlink_metadata(&path)
            .is_ok_and(|m| (m.dev(), m.ino()) == (inode.dev(), inode.ino()))
        {
            let _ = std::fs::remove_file(path);
        }
        result
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn session_frames_are_canonical(bytes in proptest::collection::vec(any::<u8>(),0..1024)) {
                if authority_frame(&bytes).is_ok() {
                    let (value, secret) = protocol::unframe::<SessionRequest>(&bytes).unwrap();
                    let encoded = protocol::frame(&value, secret.as_ref().map(|s| s.as_slice())).unwrap();
                    prop_assert!(encoded.as_slice() == bytes.as_slice());
                }
            }
        }

        #[cfg(not(feature = "notify"))]
        #[tokio::test]
        async fn preferences_need_notify_even_after_a_successful_session_check() {
            let wire = protocol::reply_frame(
                &protocol::Reply::Completed(AuthorityResponse::OpaqueAccess {
                    principal: PrincipalId::from_bytes([1; 16]),
                    purpose: BridgeSession,
                    expiry: rtk_types::Timestamp::from_millis(500),
                    encrypted_backup: None,
                    label: rtk_authority::OPAQUE_HOST_PATH.into(),
                }),
                None,
            )
            .unwrap();
            let reply = preferences_reply(
                Some(Path::new(".")),
                BridgePlatform::Email,
                rtk_types::RegistrationId::from_bytes([1; 16]),
                &wire,
            )
            .await
            .unwrap();
            assert_eq!(
                protocol::decode_reply(&reply).err().unwrap().outcome,
                Outcome::CapabilityAbsent
            );
        }

        #[tokio::test]
        async fn restricted_http_requests_stop_before_the_daemon() {
            let tokens = rtk_ipc::TokenRegistry::new();
            let token = tokens
                .mint(&mut rand_core::OsRng)
                .unwrap()
                .authorization_header();
            for index in 0..5 {
                let mut builder = Request::builder()
                    .uri(if index == 0 { "/?query" } else { "/" })
                    .header(header::AUTHORIZATION, token.as_str())
                    .header(
                        header::HOST,
                        if index == 1 {
                            "example.invalid"
                        } else {
                            "localhost"
                        },
                    )
                    .header(
                        header::CONTENT_TYPE,
                        if index == 2 {
                            "text/plain"
                        } else {
                            "application/octet-stream"
                        },
                    );
                if index == 3 {
                    builder = builder.header(header::ORIGIN, "https://example.invalid");
                }
                if index == 4 {
                    builder = builder.header(header::AUTHORIZATION, token.as_str());
                }
                let request = builder.body(axum::body::Body::empty()).unwrap();
                assert_eq!(
                    session(State((PathBuf::new(), BridgePlatform::Email)), request)
                        .await
                        .status(),
                    StatusCode::FORBIDDEN
                );
            }
        }
    }
}
