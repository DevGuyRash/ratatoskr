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
    callback::GithubSecret,
    transport::{CustodianPlatform, Gate},
};
use rtk_broker::wire::{IngestHook, IngestHookAction, IngestHookStatus};
use rtk_types::{
    HasOutcome, Outcome, PrincipalId, RegistrationId, SecretHandleId, SpaceId, Timestamp, defaults,
};
use rtk_webhooks::{
    Ed25519VerifyingKey,
    ingest::{
        Acceptance, DurableAccept, IngestConfig, IngestRegistration, Placement, Sender,
        VerifiedIngest,
    },
    registration::Kind,
    signing::{NoMac, TrustedKey},
};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, PoisonError, RwLock};
use tokio_util::sync::CancellationToken;

/// The largest event that still fits one sealed message, with who vouches for it beside the words.
const MAX_EVENT: usize = rtk_proto::MAX_FRAME_LEN / 2 - 1024;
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
        let profile = self.provider.profile(self.source()).map_err(domain)?;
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
#[derive(Default)]
pub(super) struct Listener {
    running: Option<Running>,
}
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
    pool: Arc<rtk_crypto::ComputePool>,
    callers: Callers,
}

impl Listener {
    pub(super) async fn keep<G: Gate + 'static>(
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
            tracing::warn!("webhook ingest listener stopped; starting it again");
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
            None => match Self::start(context, gate, uses).await {
                Ok(running) => {
                    self.running = running;
                    Ok(())
                }
                Err(error) => Err(error),
            },
        };
        if let Err(error) = result {
            tracing::warn!(outcome = %error.outcome(), %error, "webhook ingest listener");
        }
    }
    async fn start<G: Gate + 'static>(
        context: &Arc<DispatchContext>,
        gate: &Arc<G>,
        uses: &Arc<SecretUse<G>>,
    ) -> Result<Option<Running>> {
        let Some(ingest) = context.config.webhooks()?.ingest else {
            return Ok(None);
        };
        let config = ingest.listener;
        let tls = Arc::new(RwLock::new(config.tls()?));
        let listener = tokio::net::TcpListener::bind(config.listen).await?;
        let serving = Arc::new(Serving {
            context: context.clone(),
            gate: gate.clone(),
            uses: uses.clone(),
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
        });
        let router = Router::new()
            .route(
                "/ratatoskr-ingest/{registration}/{address}",
                post(receive::<G>),
            )
            .layer(DefaultBodyLimit::max(MAX_EVENT))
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
    body: std::result::Result<Bytes, axum::extract::rejection::BytesRejection>,
) -> Response {
    let Ok(body) = body else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let Ok(id) = registration.parse::<RegistrationId>() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !serving.callers.judged(caller) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    match accept(&serving, id, &address, &headers, body).await {
        Ok(()) => {
            serving.callers.found(caller, true);
            StatusCode::OK.into_response()
        }
        Err(outcome) => {
            if outcome == Outcome::SignatureInvalid {
                serving.callers.found(caller, false);
            }
            tracing::info!(registration = %id, %outcome, "webhook ingest not accepted");
            match outcome {
                Outcome::NotFound => StatusCode::NOT_FOUND,
                Outcome::SignatureInvalid => StatusCode::UNAUTHORIZED,
                Outcome::Malformed => StatusCode::BAD_REQUEST,
                Outcome::BoundViolated { .. } => StatusCode::PAYLOAD_TOO_LARGE,
                Outcome::PolicyDenied => StatusCode::FORBIDDEN,
                // Authentic or undecided, and not stored: the provider should send it again.
                _ => {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        [(header::RETRY_AFTER, "30")],
                    )
                        .into_response();
                }
            }
            .into_response()
        }
    }
}

async fn accept<G: Gate + 'static>(
    serving: &Serving<G>,
    id: RegistrationId,
    address: &str,
    headers: &HeaderMap,
    body: Bytes,
) -> std::result::Result<(), Outcome> {
    let failed = |error: Error| error.outcome();
    let context = &serving.context;
    let runtime = context.endpoint().map_err(failed)?;
    let Some(Hook::Ingest(ingest)) = load(&context.state_dir, id).map_err(failed)? else {
        return Err(Outcome::NotFound);
    };
    let now = runtime.endpoint().now();
    // Compared by digest, so that how long it takes says nothing of the address.
    let known = ingest.address.as_ref().is_some_and(|known| {
        rtk_crypto::sha256(address.as_bytes()) == rtk_crypto::sha256(known.as_bytes())
    });
    if !known || ingest.removed || now >= ingest.expires {
        return Err(Outcome::NotFound);
    }
    // Decided by what this endpoint knows, so that no provider waits for a broker: many do not send
    // again. What is known to be withdrawn is refused here, and the rest is judged again by what
    // the space says before it is sealed.
    match authorized(&runtime, ingest.space, [Kind::Ingest.right()]).await {
        Ok(()) | Err(Outcome::PolicyInputStale) => {}
        Err(outcome) => return Err(outcome),
    }
    let mac = match ingest.keys.first().map(|key| &key.key) {
        Some(ProviderKeyKind::Secret(_)) if ingest.provider == Sender::StandardSymmetric => {
            Secrets::Standard(serving.uses.clone())
        }
        Some(ProviderKeyKind::Secret(handle)) => {
            let record = crate::bound_use::usable(context, *handle)
                .await
                .map_err(failed)?;
            let (profile, origin) = profile(&record, "verify").map_err(failed)?;
            Secrets::Github(GithubSecret(CustodianPlatform::with_gate(
                serving.gate.clone(),
                origin,
                profile,
                serving.uses.clone(),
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
    .map_err(|error| error.outcome())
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
        let rtk_proto::Payload::External(payload) = event.into_payload()? else {
            return Err(refused(Outcome::Malformed));
        };
        let bytes = rtk_codec::to_vec(&Waiting {
            event_id,
            received_at,
            content: payload.content,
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
                max_size: rtk_proto::MAX_FRAME_LEN,
                max_depth: 8,
                max_seq_len: rtk_proto::MAX_FRAME_LEN,
            },
        )
        .map_err(|_| Error::malformed("waiting ingest event"))?;
        let event_id = event.event_id.clone();
        let result = match &refused {
            Some(outcome) => Err(outcome.clone()),
            None => {
                seal_event(
                    runtime,
                    ingest.id,
                    event.event_id,
                    // A clock set back since it came in would put it in the future.
                    event.received_at.min(runtime.endpoint().now()),
                    event.content,
                )
                .await
            }
        };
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
                tracing::warn!(registration = %ingest.id, %outcome, "webhook ingest event dropped");
                if let Some(Hook::Ingest(mut held)) = load(&context.state_dir, ingest.id)? {
                    held.dropped
                        .push((event_id, outcome, runtime.endpoint().now()));
                    let excess = held.dropped.len().saturating_sub(REPORTED);
                    held.dropped.drain(..excess);
                    save(&context.state_dir, ingest.id, &Hook::Ingest(held))?;
                }
            }
            Err(outcome) => return Err(Error::refused(outcome, "ingest event")),
        }
        std::fs::remove_file(path)?;
    }
    Ok(())
}
/// Seal one event into the space. The deduplication record and the sealed message are one commit
/// of the endpoint's store, so an event is sealed once however often this is asked.
async fn seal_event(
    runtime: &EndpointRuntime,
    registration: RegistrationId,
    event_id: String,
    received_at: Timestamp,
    content: Vec<u8>,
) -> std::result::Result<(), Outcome> {
    let signer = runtime.bridge_signer().map_err(|error| error.outcome())?;
    let signed = rtk_proto::Signed::sign(
        rtk_sdk::IngestEvent {
            registration,
            event_id,
            received_at,
            content,
        },
        signer.as_ref(),
    )
    .map_err(|_| Outcome::Failed)?;
    runtime
        .endpoint()
        .ingest_event(signed)
        .await
        .map(drop)
        .map_err(|error| error.outcome())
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
        let Some(event) = ask(IngestHookAction::Take(ingest.id)).await?.event else {
            return Ok(());
        };
        let key = event.key;
        let asserted = ingest
            .registration(
                &runtime.endpoint().security_bounds().await.map_err(domain)?,
                now,
            )?
            .host_asserted(
                event.event_id,
                zeroize::Zeroizing::new(event.body),
                event.received_at.min(now),
            )
            .map_err(domain)?;
        Sealing {
            context,
            runtime: &runtime,
            ingest,
        }
        .accept(asserted)
        .await
        .map_err(domain)?;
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
    ingest: &'a Ingest,
}
impl DurableAccept for Sealing<'_> {
    async fn accept(&self, event: VerifiedIngest) -> rtk_webhooks::Result<Acceptance> {
        let refused =
            |outcome: Outcome| rtk_webhooks::Error::new(outcome, "ingest durable acceptance");
        let endpoint = self.runtime.endpoint();
        let key = event.dedup_key();
        let event_id = data_encoding::HEXLOWER.encode(&key.0);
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
        let rtk_proto::Payload::External(payload) = event.into_payload()? else {
            return Err(refused(Outcome::Malformed));
        };
        seal_event(
            self.runtime,
            self.ingest.id,
            event_id,
            received_at,
            payload.content,
        )
        .await
        .map_err(refused)?;
        Ok(Acceptance {
            key,
            duplicate: false,
        })
    }
}
