//! I-1 ingest (PRD §17.3 "Ingest webhook", §25 E4): a provider calls an HTTPS name this member
//! controls, TLS ends in this process, and the member's own verifier judges the provider's
//! signature before anything is kept. What passes is sealed into the space as kind `external`,
//! with its provenance and who could forge it beside the words. It carries no operation and wakes
//! nobody.
//!
//! An I-2 registration is the labeled downgrade: the broker ends TLS and judges the signature, and
//! this endpoint seals what the broker hands it as the broker's word and nothing more.
use super::{Hook, authorized, exclusive, load, registration_removed};
use crate::{
    Error, Result,
    bridge_callback::Secrets,
    endpoint::EndpointRuntime,
    inbound_https::{Caller, Callers, serve},
    notify_worker::{SecretUse, profile},
    ops::{DispatchContext, domain},
    secret_state,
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
    pub keys: Vec<ProviderKey>,
    pub expires: Timestamp,
    pub removed: bool,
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
    /// The source every event of this registration is recorded under.
    pub(crate) fn source(&self) -> String {
        self.provider.source(self.id)
    }
    /// The verifier as of `now`, with the keys still accepted.
    pub(crate) fn registration(&self, now: Timestamp) -> Result<IngestRegistration> {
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
            defaults::DEDUP_RETENTION,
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
            .route("/ratatoskr-ingest/{registration}", post(receive::<G>))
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
    Path(registration): Path<String>,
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
    match accept(&serving, id, &headers, body).await {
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
    if ingest.host || ingest.removed || now >= ingest.expires {
        return Err(Outcome::NotFound);
    }
    let client = runtime.sequencer().await.map_err(failed)?;
    if registration_removed(&client, ingest.space, id)
        .await
        .map_err(failed)?
    {
        return Err(Outcome::NotFound);
    }
    // A registration descends from its registrant's right, and ends with it (§4.7).
    authorized(&runtime, ingest.space, [Kind::Ingest.right()]).await?;
    let mac = match ingest.keys.first().map(|key| &key.key) {
        Some(ProviderKeyKind::Secret(_)) if ingest.provider == Sender::StandardSymmetric => {
            Secrets::Standard(serving.uses.clone())
        }
        Some(ProviderKeyKind::Secret(handle)) => {
            let record = secret_state::load(&context.state_dir, *handle).map_err(failed)?;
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
        &ingest.registration(now).map_err(failed)?,
        headers,
        zeroize::Zeroizing::new(body.to_vec()),
        now,
        &mac,
        &Sealing {
            context,
            runtime: &runtime,
            ingest: &ingest,
        },
        &serving.pool,
    )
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
            .registration(now)?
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

/// Seals an authenticated event into the space, once. The deduplication record and the sealed
/// message are one commit of the endpoint's store.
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
        let signer = self
            .runtime
            .bridge_signer()
            .map_err(|error| refused(error.outcome()))?;
        let signed = rtk_proto::Signed::sign(
            rtk_sdk::IngestEvent {
                registration: self.ingest.id,
                event_id,
                received_at,
                content: payload.content,
            },
            signer.as_ref(),
        )
        .map_err(|_| refused(Outcome::Failed))?;
        endpoint
            .ingest_event(signed)
            .await
            .map_err(|error| refused(error.outcome()))?;
        Ok(Acceptance {
            key,
            duplicate: false,
        })
    }
}
