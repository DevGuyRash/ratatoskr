//! I-1 ingest (PRD §17.3 "Ingest webhook", §25 E4): a provider calls an HTTPS name this member
//! controls, TLS ends in this process, and the member's own verifier judges the provider's
//! signature before anything is kept. What passes is sealed into the space as kind `external`,
//! with its provenance and who could forge it beside the words. It carries no operation and wakes
//! nobody.
//!
//! An I-2 registration is the labeled downgrade: the broker ends TLS and judges the signature, and
//! this endpoint seals what the broker hands it as the broker's word and nothing more.
use super::{Hook, authorized, directory, exclusive, load, registration_status, save, write};
use crate::{
    Error, Result,
    bridge_callback::Secrets,
    endpoint::EndpointRuntime,
    inbound_https::{Caller, Callers, serve},
    notify_worker::{SecretUse, profile},
    ops::{DispatchContext, domain},
};
use axum::{
    Extension, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use rtk_bridges::{
    callback::SignatureSecret,
    transport::{CustodianPlatform, Gate},
};
use rtk_broker::wire::{IngestHook, IngestHookAction, IngestHookStatus};
use rtk_env::log::{Step, note};
use rtk_types::{
    DeviceId, HasOutcome, Outcome, PrincipalId, RegistrationId, SecretHandleId, SpaceId, Timestamp,
    defaults,
};
use rtk_webhooks::{
    Ed25519VerifyingKey,
    ingest::{
        Acceptance, DurableAccept, IngestConfig, IngestRegistration, Placement, Published, Sender,
        VerifiedIngest,
    },
    registration::Kind,
    signing::{NoMac, TrustedKey},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};
use tokio_util::sync::CancellationToken;

/// The largest event that a message has in its own words. A larger one is its attachment: a broker
/// takes a sealed message of half its frame at most, by default 512 KiB with all its padding.
const MAX_WORDS: usize = 128 * 1024;
/// The largest event a sender posts without saying how long it is.
const USUAL: usize = defaults::INGEST_BODY_MAX_SIZE as usize;
/// The largest event any sender may declare (PRD §25 C1).
const MAX_EVENT: usize = defaults::INGEST_BODY_DECLARED_MAX as usize;
/// Events over [`USUAL`] that are held at once while they are judged.
const LARGE: usize = 4;
/// How often the listener's certificate is read again.
const RENEWAL: std::time::Duration = std::time::Duration::from_secs(3600);

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Ingest {
    pub id: RegistrationId,
    pub registrant: PrincipalId,
    pub device: rtk_types::DeviceId,
    pub space: SpaceId,
    pub provider: Sender,
    /// Terminated and verified by the broker (I-2), which then also keeps the keys.
    pub host: bool,
    pub generation: rtk_types::Generation,
    pub origin: String,
    /// The part of the callback's address that only the registrant and the provider know. Without
    /// it nothing is judged, so whoever merely knows of the registration, as each member does,
    /// cannot spend the rate of its secret. The broker, which serves an I-2 callback itself, judges
    /// with a key of its own.
    pub address: Option<String>,
    pub keys: Vec<ProviderKey>,
    /// What the sender, another Ratatoskr deployment, published of itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<Published>,
    pub expires: Timestamp,
    pub removed: bool,
    /// What the space was told of it once it was, and the devices that were members then.
    pub declared: Option<rtk_webhooks::records::Declared>,
    pub told: std::collections::BTreeSet<rtk_types::DeviceId>,
    /// Events taken in and then not sealed, by their deduplication identity: what each ended with
    /// and when. The newest are kept for the registrant to read.
    pub dropped: Vec<(String, Outcome, Timestamp)>,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct ProviderKey {
    pub key: ProviderKeyKind,
    /// A replaced key is accepted until what was signed under it has stopped being retried.
    pub retired: Option<Timestamp>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum ProviderKeyKind {
    Ed25519([u8; 32]),
    Secret(SecretHandleId),
    /// A secret the broker made and judges with (I-2), which this endpoint does not hold.
    Host,
}

impl Ingest {
    /// Where the provider posts. The registrant alone is shown it.
    pub(crate) fn callback(
        &self,
        bounds: &rtk_types::SecurityBounds,
        now: Timestamp,
    ) -> Result<String> {
        let url = self.registration(bounds, now)?.url();
        Ok(match &self.address {
            Some(address) => format!("{url}/{address}"),
            None => url,
        })
    }
    /// The source every event of this registration is recorded under.
    pub(crate) fn source(&self) -> String {
        self.provider.source(self.id)
    }
    /// The verifier as of `now`, with the keys still accepted.
    pub(crate) fn registration(
        &self,
        bounds: &rtk_types::SecurityBounds,
        now: Timestamp,
    ) -> Result<IngestRegistration> {
        let profile = self
            .provider
            .declared(self.source(), self.sender.as_ref())
            .map_err(domain)?;
        let keys = self
            .keys
            .iter()
            .filter(|key| {
                key.retired
                    .is_none_or(|retired| now < retired.saturating_add(defaults::RETRY_HORIZON))
            })
            .map(|key| match &key.key {
                ProviderKeyKind::Ed25519(key) => {
                    Ed25519VerifyingKey::from_bytes(key).map(TrustedKey::Ed25519)
                }
                ProviderKeyKind::Secret(handle) => Ok(TrustedKey::CompatHmac(*handle)),
                // Names nothing anyone here can use: only the broker judges with it.
                ProviderKeyKind::Host => {
                    Ok(TrustedKey::CompatHmac(SecretHandleId::from_bytes([0; 16])))
                }
            })
            .collect::<rtk_webhooks::Result<Vec<_>>>()
            .map_err(domain)?;
        IngestRegistration::new(
            IngestConfig {
                id: self.id,
                registrant: self.registrant,
                device: self.device,
                space: self.space,
                capability: rtk_proto::CapabilityRef(Vec::new()),
                origin: self.origin.clone(),
            },
            profile,
            if self.host {
                Placement::Host
            } else {
                Placement::Member {
                    member_controlled_domain: true,
                    tls_passthrough: true,
                    host_holds_secret: false,
                }
            },
            // A host-confidential space refused an I-2 registration before it was made.
            false,
            Ok(()),
            bounds.dedup_retention(),
            keys,
        )
        .map_err(domain)
    }
}

/// The listener, started when the operator configures one and kept for the daemon's life.
pub(super) struct Listener<G> {
    running: Option<Running>,
    agents: Agents<G>,
}
impl<G> Default for Listener<G> {
    fn default() -> Self {
        Self {
            running: None,
            agents: Arc::default(),
        }
    }
}
/// What each local agent's events are judged with, once one came for it.
type Agents<G> = Arc<std::sync::Mutex<BTreeMap<DeviceId, Arc<SecretUse<G>>>>>;
struct Running {
    config: crate::inbound_https::ListenerConfig,
    tls: Arc<RwLock<Arc<tokio_rustls::rustls::ServerConfig>>>,
    renewed: tokio::time::Instant,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<Result<()>>,
}
struct Serving<G> {
    context: Arc<DispatchContext>,
    gate: Arc<G>,
    uses: Arc<SecretUse<G>>,
    agents: Agents<G>,
    pool: Arc<rtk_crypto::ComputePool>,
    callers: Callers,
    large: tokio::sync::Semaphore,
}

impl<G: Gate + 'static> Listener<G> {
    pub(super) async fn keep(
        &mut self,
        context: &Arc<DispatchContext>,
        gate: &Arc<G>,
        uses: &Arc<SecretUse<G>>,
    ) {
        if self
            .running
            .as_ref()
            .is_some_and(|running| running.task.is_finished())
        {
            note!(
                Warn,
                Step::Listener,
                "webhook ingest listener stopped; starting it again"
            );
            self.running = None;
        }
        let result = match &mut self.running {
            Some(running) if running.renewed.elapsed() >= RENEWAL => {
                running.renewed = tokio::time::Instant::now();
                running.config.tls().map(|tls| {
                    *running.tls.write().unwrap_or_else(PoisonError::into_inner) = tls;
                })
            }
            Some(_) => Ok(()),
            None => match Self::start(context, gate, uses, &self.agents).await {
                Ok(running) => {
                    self.running = running;
                    Ok(())
                }
                Err(error) => Err(error),
            },
        };
        if let Err(error) = result {
            note!(
                Warn,
                Step::Listener,
                "the webhook ingest listener cannot take deliveries",
                outcome = error.outcome(),
                development_detail = rtk_env::log::causes(&error)
            );
        }
        self.tell_rejections(false).await;
    }
    /// Tell each agent's spaces of the signatures that were rejected for it.
    async fn tell_rejections(&self, all: bool) {
        let agents: Vec<_> = {
            let agents = self.agents.lock().unwrap_or_else(PoisonError::into_inner);
            agents.values().cloned().collect()
        };
        for uses in agents {
            if let Err(error) = uses.tell_rejections(all).await {
                note!(
                    Debug,
                    Step::Delivery,
                    "rejected signatures not yet on record",
                    outcome = error.outcome()
                );
            }
        }
    }
    async fn start(
        context: &Arc<DispatchContext>,
        gate: &Arc<G>,
        uses: &Arc<SecretUse<G>>,
        agents: &Agents<G>,
    ) -> Result<Option<Running>> {
        let Some(ingest) = context.config.webhooks()?.ingest else {
            return Ok(None);
        };
        let config = ingest.listener;
        let tls = Arc::new(RwLock::new(config.tls()?));
        let listener = rtk_ipc::listen(config.listen).await?;
        let serving = Arc::new(Serving {
            context: context.clone(),
            gate: gate.clone(),
            uses: uses.clone(),
            agents: agents.clone(),
            pool: Arc::new(
                rtk_crypto::ComputePool::new(
                    1.try_into()
                        .map_err(|_| Error::malformed("webhook ingest worker"))?,
                    32.try_into()
                        .map_err(|_| Error::malformed("webhook ingest queue"))?,
                )
                .map_err(domain)?,
            ),
            callers: Callers::default(),
            large: tokio::sync::Semaphore::new(LARGE),
        });
        let router = Router::new()
            .route(
                "/ratatoskr-ingest/{registration}/{address}",
                post(receive::<G>),
            )
            .layer(DefaultBodyLimit::disable())
            .with_state(serving);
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
        Ok(Some(Running {
            config,
            tls,
            renewed: tokio::time::Instant::now(),
            stop,
            task,
        }))
    }
    pub(super) async fn shutdown(self) {
        self.tell_rejections(true).await;
        if let Some(running) = self.running {
            running.stop.cancel();
            let _ = running.task.await;
        }
    }
}

async fn receive<G: Gate + 'static>(
    State(serving): State<Arc<Serving<G>>>,
    Extension(caller): Extension<Caller>,
    Path((registration, address)): Path<(String, String)>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let Ok(id) = registration.parse::<RegistrationId>() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !serving.callers.judged(caller) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    // Only who knows the whole address may have a large body read, and few of those at once.
    let known = addressed(&serving, id, &address).await;
    let length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|length| length.to_str().ok()?.parse().ok())
        .unwrap_or(USUAL);
    let large = length > USUAL && known.is_ok();
    let _held = if large {
        match serving.large.try_acquire() {
            Ok(held) => Some(held),
            Err(_) => return later(),
        }
    } else {
        None
    };
    let most = if large { MAX_EVENT } else { USUAL };
    let Ok(body) = axum::body::to_bytes(body, most).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    // The provider waits for all that follows, not for the verifier alone (PRD §25 C1).
    let deadline = std::time::Duration::from_millis(defaults::INGEST_ACK_DEADLINE.as_millis());
    let accepted = async {
        let (whose, ingest) = known.map_err(|error| error.outcome())?;
        accept(&serving, &whose, ingest, &headers, body).await
    };
    match tokio::time::timeout(deadline, accepted)
        .await
        .unwrap_or(Err(Outcome::TimedOut))
    {
        Ok(()) => {
            serving.callers.found(caller, true);
            StatusCode::OK.into_response()
        }
        Err(outcome) => {
            if outcome == Outcome::SignatureInvalid {
                serving.callers.found(caller, false);
            }
            note!(
                Refused,
                Step::Delivery,
                "webhook ingest not accepted",
                registration = id,
                outcome
            );
            match outcome {
                Outcome::NotFound => StatusCode::NOT_FOUND,
                Outcome::SignatureInvalid => StatusCode::UNAUTHORIZED,
                Outcome::Malformed => StatusCode::BAD_REQUEST,
                Outcome::BoundViolated { .. } => StatusCode::PAYLOAD_TOO_LARGE,
                Outcome::PolicyDenied => StatusCode::FORBIDDEN,
                // Authentic or undecided, and not stored: the provider should send it again.
                _ => return later(),
            }
            .into_response()
        }
    }
}

/// Not stored: the provider should send it again.
fn later() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(header::RETRY_AFTER, "30")],
    )
        .into_response()
}
/// The live registration that a callback's whole address names, and the context of the endpoint it
/// belongs to: the installation's, or a local agent's.
async fn addressed<G>(
    serving: &Serving<G>,
    id: RegistrationId,
    address: &str,
) -> Result<(Arc<DispatchContext>, Box<Ingest>)> {
    let unknown = || Error::refused(Outcome::NotFound, "webhook ingest address");
    let mut contexts = vec![serving.context.clone()];
    contexts.extend(serving.context.of_agents().await);
    let mut found = None;
    for context in contexts {
        if let Some(Hook::Ingest(ingest)) = load(&context.state_dir, id)? {
            found = Some((context, ingest));
            break;
        }
    }
    let (context, ingest) = found.ok_or_else(unknown)?;
    // Compared by digest, so that how long it takes says nothing of the address.
    let known = ingest.address.as_ref().is_some_and(|known| {
        rtk_crypto::sha256(address.as_bytes()) == rtk_crypto::sha256(known.as_bytes())
    });
    let now = context.endpoint()?.endpoint().now();
    if !known || ingest.removed || now >= ingest.expires {
        return Err(unknown());
    }
    Ok((context, ingest))
}

async fn accept<G: Gate + 'static>(
    serving: &Serving<G>,
    context: &Arc<DispatchContext>,
    ingest: Box<Ingest>,
    headers: &HeaderMap,
    body: Bytes,
) -> std::result::Result<(), Outcome> {
    let failed = |error: Error| error.outcome();
    let runtime = context.endpoint().map_err(failed)?;
    let uses = if Arc::ptr_eq(context, &serving.context) {
        serving.uses.clone()
    } else {
        let mut agents = serving
            .agents
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        agents
            .entry(runtime.device())
            .or_insert_with(|| Arc::new(SecretUse::new(context.clone(), serving.gate.clone())))
            .clone()
    };
    let now = runtime.endpoint().now();
    // Decided by what this endpoint knows, so that no provider waits for a broker: many do not send
    // again. What is known to be withdrawn is refused here, and the rest is judged again by what
    // the space says before it is sealed.
    match authorized(&runtime, ingest.space, [Kind::Ingest.right()]).await {
        Ok(()) | Err(Outcome::PolicyInputStale) => {}
        Err(outcome) => return Err(outcome),
    }
    let mac = match ingest.keys.first().map(|key| &key.key) {
        Some(ProviderKeyKind::Secret(_))
            if crate::bridge_callback::verdict_of(ingest.provider).is_some() =>
        {
            Secrets::Sender(uses)
        }
        Some(ProviderKeyKind::Secret(handle)) => {
            let record = crate::bound_use::usable(context, *handle)
                .await
                .map_err(failed)?;
            let (profile, origin) = profile(&record, "verify").map_err(failed)?;
            Secrets::Platform(SignatureSecret(CustodianPlatform::with_gate(
                serving.gate.clone(),
                origin,
                profile,
                uses,
            )))
        }
        _ => Secrets::None(NoMac),
    };
    rtk_webhooks::ingest::receive(
        &ingest
            .registration(
                &context
                    .endpoint()
                    .map_err(failed)?
                    .endpoint()
                    .security_bounds()
                    .await
                    .map_err(|e| failed(domain(e)))?,
                now,
            )
            .map_err(failed)?,
        headers,
        zeroize::Zeroizing::new(body.to_vec()),
        now,
        &mac,
        &Inbox {
            state: &context.state_dir,
            runtime: &runtime,
            ingest: &ingest,
        },
        &serving.pool,
    )
    .await
    .map(drop)
    .map_err(|error| match error.outcome() {
        // Its signed time says that it is older than its sender sends: later it is older still.
        Outcome::PolicyInputStale => Outcome::PolicyDenied,
        outcome => outcome,
    })
}

/// An authentic event on its way into the space, as the listener left it (§25 C1: durable accept
/// first, then processing).
#[derive(Serialize, Deserialize)]
struct Waiting {
    event_id: String,
    received_at: Timestamp,
    /// The words with who vouches for them, as they are sealed.
    #[serde(with = "serde_bytes")]
    content: Vec<u8>,
    /// The event itself, where it is too large to be in the words.
    #[serde(default, with = "serde_bytes", skip_serializing_if = "Option::is_none")]
    attached: Option<Vec<u8>>,
}
/// Dropped events kept for the registrant to read.
const REPORTED: usize = 64;
/// Events one registration may have waiting, which is only ever while its broker is away.
const WAITING: usize = 1024;

/// Keeps what the listener accepted until it can be sealed: one private file for each event.
struct Inbox<'a> {
    state: &'a std::path::Path,
    runtime: &'a EndpointRuntime,
    ingest: &'a Ingest,
}
/// The files that wait for `registration`, in the order they came.
fn waiting(
    state: &std::path::Path,
    registration: RegistrationId,
) -> Result<Vec<std::path::PathBuf>> {
    let prefix = format!("{}-", registration.to_bare_string());
    let mut found = Vec::new();
    for entry in std::fs::read_dir(directory(state)?)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(&prefix) && name.ends_with(".inbound"))
        {
            found.push((entry.metadata()?.modified()?, entry.path()));
        }
    }
    found.sort();
    Ok(found.into_iter().map(|(_, path)| path).collect())
}
impl DurableAccept for Inbox<'_> {
    async fn accept(&self, event: VerifiedIngest) -> rtk_webhooks::Result<Acceptance> {
        let refused =
            |outcome: Outcome| rtk_webhooks::Error::new(outcome, "ingest durable acceptance");
        let failed = |error: Error| refused(error.outcome());
        let key = event.dedup_key();
        let event_id = data_encoding::HEXLOWER.encode(&key.0);
        let _guard = exclusive(self.state, self.ingest.id).await;
        let path = directory(self.state).map_err(failed)?.join(format!(
            "{}-{event_id}.inbound",
            self.ingest.id.to_bare_string()
        ));
        let sealed = self
            .runtime
            .endpoint()
            .ingest_receipt(self.ingest.id, event_id.clone())
            .await
            .map_err(|error| refused(error.outcome()))?;
        if sealed.is_some() || path.exists() {
            return Ok(Acceptance {
                key,
                duplicate: true,
            });
        }
        if waiting(self.state, self.ingest.id).map_err(failed)?.len() >= WAITING {
            return Err(refused(Outcome::Overloaded));
        }
        let received_at = event.payload().received_at;
        let (payload, attached) = event.into_payload_within(MAX_WORDS)?;
        let rtk_proto::Payload::External(payload) = payload else {
            return Err(refused(Outcome::Malformed));
        };
        let bytes = rtk_codec::to_vec(&Waiting {
            event_id,
            received_at,
            content: payload.content,
            attached,
        })
        .map_err(|_| refused(Outcome::Malformed))?;
        write(&path, &bytes).map_err(failed)?;
        Ok(Acceptance {
            key,
            duplicate: false,
        })
    }
}

/// Seal what the listener accepted into the space, if its registrant may still bring it in by all
/// the space has said until now. What came in after the right was withdrawn is dropped, as is what
/// waits for a registration that ended.
pub(super) async fn seal(
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    client: &rtk_sdk::BrokerClient,
    ingest: &Ingest,
) -> Result<()> {
    if waiting(&context.state_dir, ingest.id)?.is_empty() {
        return Ok(());
    }
    let status = registration_status(runtime, client, ingest.space, ingest.id).await?;
    let ended = ingest.removed || status.removed;
    if !ended {
        let read = runtime
            .endpoint()
            .space_position(ingest.space)
            .await
            .map_err(domain)?;
        if read.cursor < status.through {
            // Something was said that may take the right away. The next round knows.
            return Ok(());
        }
    }
    let allowed = if ended {
        Err(Outcome::NotFound)
    } else {
        authorized(runtime, ingest.space, [Kind::Ingest.right()]).await
    };
    let refused = match allowed {
        Ok(()) => None,
        Err(outcome @ (Outcome::PolicyDenied | Outcome::NotFound)) => Some(outcome),
        Err(outcome) => return Err(Error::refused(outcome, "webhook ingest authority")),
    };
    for path in waiting(&context.state_dir, ingest.id)? {
        // One at a time, with the record free between them for what comes in meanwhile.
        let _guard = exclusive(&context.state_dir, ingest.id).await;
        let event: Waiting = rtk_codec::from_slice_with_limits(
            &std::fs::read(&path)?,
            rtk_codec::Limits {
                max_size: 2 * MAX_EVENT,
                max_depth: 8,
                max_seq_len: 2 * MAX_EVENT,
            },
        )
        .map_err(|_| Error::malformed("waiting ingest event"))?;
        let event_id = event.event_id.clone();
        let result = match &refused {
            Some(outcome) => Err(outcome.clone()),
            None => {
                // A clock set back since it came in would put it in the future.
                let received_at = event.received_at.min(runtime.endpoint().now());
                seal_event(
                    runtime,
                    client,
                    ingest,
                    Waiting {
                        received_at,
                        ..event
                    },
                )
                .await
            }
        };
        finish_event(context, ingest, event_id, runtime.endpoint().now(), result)?;
        std::fs::remove_file(path)?;
    }
    Ok(())
}
/// Both placements must report a permanent rejection before releasing the
/// event. The caller holds the registration lock. A lost acknowledgment can
/// repeat a report for the same event, so retain just one.
fn finish_event(
    context: &DispatchContext,
    ingest: &Ingest,
    event_id: String,
    now: Timestamp,
    result: std::result::Result<(), Outcome>,
) -> Result<()> {
    match result {
        Ok(()) => {}
        // Its registrant may no longer bring it in, or it can never be sealed, and then it
        // holds up nothing behind it. The provider was told that it was taken in, so its
        // registrant is told that it was not.
        Err(
            outcome @ (Outcome::PolicyDenied
            | Outcome::NotFound
            | Outcome::Malformed
            | Outcome::TargetMismatch),
        ) => {
            note!(
                Warn,
                Step::Delivery,
                "webhook ingest event dropped",
                registration = ingest.id,
                outcome
            );
            if let Some(Hook::Ingest(mut held)) = load(&context.state_dir, ingest.id)? {
                held.dropped.retain(|(id, _, _)| id != &event_id);
                held.dropped.push((event_id, outcome, now));
                let excess = held.dropped.len().saturating_sub(REPORTED);
                held.dropped.drain(..excess);
                save(&context.state_dir, ingest.id, &Hook::Ingest(held))?;
            }
        }
        Err(outcome) => return Err(Error::refused(outcome, "ingest event")),
    }
    Ok(())
}

/// Seal one event into the space. The deduplication record and the sealed message are one commit
/// of the endpoint's store, so an event is sealed once however often this is asked.
async fn seal_event(
    runtime: &EndpointRuntime,
    client: &rtk_sdk::BrokerClient,
    ingest: &Ingest,
    event: Waiting,
) -> std::result::Result<(), Outcome> {
    let failed = |error: rtk_sdk::SdkError| error.outcome();
    let endpoint = runtime.endpoint();
    let signer = runtime.bridge_signer().map_err(|error| error.outcome())?;
    let Waiting {
        event_id,
        received_at,
        content,
        attached,
    } = event;
    let known = endpoint.ingest_receipt(ingest.id, event_id.clone());
    // A file is encrypted under a new key each time, so one sealed before is not compared with.
    if attached.is_some() && known.await.map_err(failed)?.is_some() {
        return Ok(());
    }
    let event = rtk_sdk::IngestEvent {
        thread: None,
        registration: ingest.id,
        event_id,
        received_at,
        content,
    };
    let Some(attached) = attached else {
        let signed =
            rtk_proto::Signed::sign(event, signer.as_ref()).map_err(|_| Outcome::Failed)?;
        return endpoint
            .ingest_event(signed)
            .await
            .map(drop)
            .map_err(failed);
    };
    let json = serde_json::from_slice::<serde::de::IgnoredAny>(&attached).is_ok();
    let (name, media_type) = if json {
        ("event.json", "application/json")
    } else {
        ("event", "application/octet-stream")
    };
    let file = endpoint
        .prepare_attachment(
            ingest.space,
            std::io::Cursor::new(attached),
            name.into(),
            media_type.into(),
            MAX_EVENT as u64,
            client,
        )
        .await
        .map_err(failed)?;
    let signed = rtk_proto::Signed::sign(
        rtk_sdk::IngestAttachments {
            event,
            attachments: vec![file.info()],
            mentions: Vec::new(),
        },
        signer.as_ref(),
    )
    .map_err(|_| Outcome::Failed)?;
    endpoint
        .ingest_attachments(signed, vec![file])
        .await
        .map(drop)
        .map_err(failed)
}

/// Seal what the broker verified and holds for an I-2 registration, oldest first, and tell it which
/// it may delete. The event is sealed before it is let go, and sealed once however often it comes.
pub(super) async fn collect(
    context: &DispatchContext,
    ingest: &Ingest,
    stop: &CancellationToken,
) -> Result<()> {
    let runtime = context.endpoint()?;
    let client = runtime.sequencer().await?;
    let ask = async |action| {
        client
            .request::<_, IngestHookStatus>(
                &IngestHook {
                    space: ingest.space,
                    action,
                },
                std::time::Duration::from_secs(30),
            )
            .await
            .map_err(domain)
    };
    while !stop.is_cancelled() {
        let now = runtime.endpoint().now();
        let Some(mut event) = ask(IngestHookAction::Take(ingest.id)).await?.event else {
            return Ok(());
        };
        let key = event.key;
        // No answer holds a large event whole.
        while let Some(size) = event.size
            && event.body.len() < size as usize
        {
            let more = ask(IngestHookAction::TakeMore {
                registration: ingest.id,
                event: key,
                offset: u32::try_from(event.body.len())
                    .map_err(|_| Error::malformed("ingest event size"))?,
            });
            let more = more.await?.event;
            let more = more.filter(|more| more.size == Some(size) && !more.body.is_empty());
            let more = more.ok_or_else(|| Error::malformed("a part of an ingest event"))?;
            event.body.extend(more.body);
            if event.body.len() > MAX_EVENT {
                return Err(Error::malformed("ingest event size"));
            }
        }
        let asserted = ingest
            .registration(
                &runtime.endpoint().security_bounds().await.map_err(domain)?,
                now,
            )?
            .host_asserted(
                event.event_id,
                zeroize::Zeroizing::new(event.body),
                event.received_at.min(now),
            );
        let result = match asserted {
            Err(error) => Err(error.outcome()),
            Ok(asserted) => Sealing {
                context,
                runtime: &runtime,
                client: &client,
                ingest,
            }
            .accept(asserted)
            .await
            .map(|_| ())
            .map_err(|error| error.outcome()),
        };
        if result.is_err() {
            let _guard = exclusive(&context.state_dir, ingest.id).await;
            finish_event(
                context,
                ingest,
                data_encoding::HEXLOWER.encode(&key.0),
                now,
                result,
            )?;
        }
        ask(IngestHookAction::Sealed {
            registration: ingest.id,
            event: key,
        })
        .await?;
    }
    Ok(())
}

/// Seals an event the host vouches for into the space, once.
struct Sealing<'a> {
    context: &'a DispatchContext,
    runtime: &'a EndpointRuntime,
    client: &'a rtk_sdk::BrokerClient,
    ingest: &'a Ingest,
}
impl DurableAccept for Sealing<'_> {
    async fn accept(&self, event: VerifiedIngest) -> rtk_webhooks::Result<Acceptance> {
        let refused =
            |outcome: Outcome| rtk_webhooks::Error::new(outcome, "ingest durable acceptance");
        let endpoint = self.runtime.endpoint();
        let key = event.dedup_key();
        let event_id = data_encoding::HEXLOWER.encode(&key.0);
        rtk_env::failpoint!("webhook.host_unsealable").map_err(|_| refused(Outcome::Malformed))?;
        let _guard = exclusive(&self.context.state_dir, self.ingest.id).await;
        if endpoint
            .ingest_receipt(self.ingest.id, event_id.clone())
            .await
            .map_err(|error| refused(error.outcome()))?
            .is_some()
        {
            return Ok(Acceptance {
                key,
                duplicate: true,
            });
        }
        let received_at = event.payload().received_at;
        let (payload, attached) = event.into_payload_within(MAX_WORDS)?;
        let rtk_proto::Payload::External(payload) = payload else {
            return Err(refused(Outcome::Malformed));
        };
        let event = Waiting {
            event_id,
            received_at,
            content: payload.content,
            attached,
        };
        seal_event(self.runtime, self.client, self.ingest, event)
            .await
            .map_err(refused)?;
        Ok(Acceptance {
            key,
            duplicate: false,
        })
    }
}
