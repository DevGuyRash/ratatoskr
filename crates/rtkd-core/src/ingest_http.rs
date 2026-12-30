//! Direct creator-to-custodian HTTP ingestion (§17.5). This listener exists only in the
//! custodian child. The endpoint and its HTTP server never proxy or buffer this request body.
use crate::custody::{Restores, StagedCodes};
use crate::{Error, Result};
use axum::{
    Router,
    body::Body,
    extract::{Path, Request, State},
    response::{IntoResponse, Response},
    routing::{post, put},
};
use futures::StreamExt;
use http::{StatusCode, header};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
pub use rtk_custodian::protocol::IngestAnswer;
use rtk_custodian::{Custodian, protocol::CreatorContext};
use rtk_ipc::{PeerListener, TokenRegistry};
use rtk_types::{HasOutcome, Outcome, PrincipalId, RequestId};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path as FsPath, sync::Arc, time::Duration};
use tokio::{sync::Mutex, task::JoinSet};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const PLANS: usize = 32;
const CONNECTIONS: usize = 8;
const DEADLINE: Duration = Duration::from_secs(60);

/// Non-value-bearing import metadata, sent directly to the custodian with its creator token.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpImport {
    pub creator: CreatorContext,
    pub request: rtk_proto::IngestRequest,
}
#[derive(Serialize, Deserialize)]
pub struct HttpImportPlan {
    pub request: RequestId,
}
/// Who the listener admits: the gate, which plans an import, and the local creator, who streams
/// its value (§17.5). They are one user unless a system install separates them.
#[derive(Clone, Copy)]
pub(crate) struct Users {
    pub gate: u32,
    pub creator: u32,
}
struct Shared {
    users: Users,
    custodian: Custodian,
    tokens: TokenRegistry,
    principal: PrincipalId,
    plans: Mutex<BTreeMap<RequestId, HttpImport>>,
    codes: StagedCodes,
    restores: Restores,
    stop: CancellationToken,
}
pub(crate) struct HttpIngest {
    listener: PeerListener,
    shared: Arc<Shared>,
}
impl HttpIngest {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn bind(
        socket: &FsPath,
        users: Users,
        tokens: TokenRegistry,
        principal: PrincipalId,
        custodian: Custodian,
        codes: StagedCodes,
        restores: Restores,
        stop: CancellationToken,
    ) -> Result<Self> {
        Ok(Self {
            listener: PeerListener::bind_for(socket, &[users.gate, users.creator]).await?,
            shared: Arc::new(Shared {
                users,
                custodian,
                tokens,
                principal,
                plans: Mutex::new(BTreeMap::new()),
                codes,
                restores,
                stop,
            }),
        })
    }
    pub(crate) async fn run(self, lease: Duration) -> Result<()> {
        let mut tasks = JoinSet::new();
        let router = Router::new()
            .route("/v1/imports", post(prepare))
            .route("/v1/imports/{request}", put(upload))
            .route("/v1/restores", post(stage_restore))
            .route("/v1/restores/{request}", put(restore))
            .with_state(self.shared.clone());
        let expires = tokio::time::sleep(lease);
        tokio::pin!(expires);
        loop {
            tokio::select! {
                biased;
                _ = self.shared.stop.cancelled() => break,
                _ = &mut expires => break,
                Some(result) = tasks.join_next(), if !tasks.is_empty() => { if result.is_err() { tasks.shutdown().await; return Err(Error::refused(Outcome::Failed, "custodian HTTP connection")); } },
                accepted = self.listener.accept(), if tasks.len() < CONNECTIONS => {
                    if let Ok((stream, peer)) = accepted {
                        // The kernel's word on who sent each request of this connection.
                        let router = router.clone().layer(axum::Extension(Sender(peer.uid)));
                        let stop = self.shared.stop.clone();
                        tasks.spawn(async move {
                            let mut builder = hyper::server::conn::http1::Builder::new();
                            builder.timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(10)).max_buf_size(32 * 1024);
                            let connection = builder.serve_connection(TokioIo::new(stream), TowerToHyperService::new(router));
                            tokio::pin!(connection);
                            // Connection cancellation discards all partially consumed HTTP state.
                            tokio::select! { _ = stop.cancelled() => {}, _ = tokio::time::timeout(DEADLINE, &mut connection) => {} }
                        });
                    }
                }
            }
        }
        tasks.shutdown().await;
        Ok(())
    }
}
/// The user a request came from.
#[derive(Clone, Copy)]
struct Sender(u32);
/// Whether `request` carries the lease's credential and comes from `user`: a value is only the
/// creator's to stream, and only the gate plans one.
fn authorized(shared: &Shared, request: &Request, user: u32) -> bool {
    if request.extensions().get::<Sender>().map(|sender| sender.0) != Some(user) {
        return false;
    }
    let headers = request.headers();
    headers.get_all(header::AUTHORIZATION).iter().count() == 1
        && !headers.contains_key(header::ORIGIN)
        && headers
            .get(header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .is_some_and(|h| shared.tokens.verify_authorization(h).is_ok())
}
fn json(value: impl Serialize) -> Response {
    match serde_json::to_vec(&value) {
        Ok(bytes) => ([(header::CONTENT_TYPE, "application/json")], bytes).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
fn answer(answer: IngestAnswer) -> Response {
    json(answer)
}
fn refused(outcome: Outcome) -> Response {
    answer(IngestAnswer::Refused(outcome))
}
async fn prepare(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    if !authorized(&shared, &request, shared.users.gate) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let bytes =
        match axum::body::to_bytes(request.into_body(), rtk_custodian::protocol::MAX_CALL_BYTES)
            .await
        {
            Ok(bytes) => bytes,
            Err(_) => return refused(Outcome::Malformed),
        };
    let import: HttpImport = match serde_json::from_slice(&bytes) {
        Ok(import) => import,
        Err(_) => return refused(Outcome::Malformed),
    };
    if import.creator.principal != shared.principal {
        return refused(Outcome::PolicyDenied);
    }
    // An import uploads its value; an exchange, its authorization code (§7.11 "exchange").
    let limit = match import.request.origin {
        rtk_proto::IngestOrigin::Import | rtk_proto::IngestOrigin::ImportFromDevice => {
            rtk_custodian::serve::MAX_VALUE_BYTES
        }
        rtk_proto::IngestOrigin::Exchange => crate::custody::MAX_CODE_BYTES as u64,
        _ => return refused(Outcome::Malformed),
    };
    if import.request.value_len == 0 || import.request.value_len > limit {
        return refused(Outcome::Malformed);
    }
    let mut plans = shared.plans.lock().await;
    if plans.len() >= PLANS {
        return refused(Outcome::Overloaded);
    }
    let mut id = [0; 16];
    if rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut id).is_err() {
        return refused(Outcome::Failed);
    }
    let id = RequestId::from_bytes(id);
    if plans.contains_key(&id) {
        return refused(Outcome::Overloaded);
    }
    plans.insert(id, import);
    json(HttpImportPlan { request: id })
}
async fn upload(
    State(shared): State<Arc<Shared>>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    if !authorized(&shared, &request, shared.users.creator) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(id) = id.parse::<RequestId>() else {
        return refused(Outcome::Malformed);
    };
    let Some(import) = shared.plans.lock().await.remove(&id) else {
        return refused(Outcome::NotFound);
    };
    let expected = import.request.value_len as usize;
    let value = match value_body(request.into_body(), expected).await {
        Ok(value) => value,
        Err(error) => return refused(error.outcome()),
    };
    // Show the deadline in the put reply as well as on the confirming device.
    let Ok(bundle) = rtk_custodian::PolicyBundle::decode(&import.request.policy) else {
        return refused(Outcome::Malformed);
    };
    let mut result = if import.request.origin == rtk_proto::IngestOrigin::Exchange {
        shared.codes.stage(&import.request, value).await
    } else {
        shared
            .custodian
            .put(&import.creator, import.request, value)
            .await
    };
    if let IngestAnswer::PendingActivation { exposure } = &mut result {
        exposure.push(format!(
            "Expires by {} including the space's retention limit measured from proposal creation.",
            bundle.policy.expires.rfc3339()
        ));
    }
    answer(result)
}
/// Stage a custody backup for a restore (§7.9, §7.11 "Backups"): only ciphertext arrives here,
/// and only into a custodian that holds no secret.
async fn stage_restore(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    if !authorized(&shared, &request, shared.users.gate) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(bytes) =
        axum::body::to_bytes(request.into_body(), rtk_custodian::protocol::MAX_CALL_BYTES).await
    else {
        return refused(Outcome::Malformed);
    };
    let Ok(backup) = serde_json::from_slice::<rtk_proto::CustodyBackup>(&bytes) else {
        return refused(Outcome::Malformed);
    };
    match shared.restores.stage(backup).await {
        Ok(id) => json(HttpImportPlan { request: id }),
        Err(outcome) => refused(outcome),
    }
}
/// Open a staged custody backup with the recovery seed the CLI streams here, never through the
/// endpoint; the custodian then restarts and adopts it.
async fn restore(
    State(shared): State<Arc<Shared>>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    if !authorized(&shared, &request, shared.users.creator) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(id) = id.parse::<RequestId>() else {
        return refused(Outcome::Malformed);
    };
    let seed = match value_body(request.into_body(), 32).await {
        Ok(seed) => seed,
        Err(error) => return refused(error.outcome()),
    };
    answer(shared.restores.open(&shared.custodian, id, seed).await)
}
async fn value_body(body: Body, expected: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut value = Zeroizing::new(Vec::with_capacity(expected));
    let mut chunks = body.into_data_stream();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|_| Error::refused(Outcome::Malformed, "import body"))?;
        if chunk.len() > expected.saturating_sub(value.len()) {
            return Err(Error::refused(Outcome::Malformed, "import length"));
        }
        value.extend_from_slice(&chunk);
    }
    if value.len() != expected {
        return Err(Error::refused(Outcome::Malformed, "import length"));
    }
    Ok(value)
}
