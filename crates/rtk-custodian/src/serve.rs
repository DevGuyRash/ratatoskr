//! The serve driver `rtkd custodian` runs (docs/ARCHITECTURE.md §6): the ingest socket for the
//! local creator and the use socket for the gate, each over rtk-ipc (peer credentials checked by
//! `SO_PEERCRED`/`getpeereid`, then a per-client token). One task per connection, owned by a
//! `JoinSet` that is cancelled on shutdown, with a bounded number of connections. The client
//! helpers below are what the CLI (`rtk secret put`) and the gate call.
use crate::custodian::Custodian;
use crate::error::{Error, Result};
use crate::protocol::{
    CreatorContext, GateAnswer, GateCall, IngestAnswer, IngestCall, MAX_CALL_BYTES,
};
use rtk_ipc::{
    AuthenticatedStream, ClientToken, IpcListener, PeerAuthorization, TokenId, TokenRegistry,
    UnauthenticatedStream,
};
use rtk_proto::IngestRequest;
use rtk_types::{Outcome, PrincipalId};
use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use tokio::{
    task::JoinSet,
    time::{Duration, Instant, timeout, timeout_at},
};
use zeroize::Zeroizing;

/// Largest secret value the ingest socket accepts.
pub const MAX_VALUE_BYTES: u64 = 1024 * 1024;
/// Maximum waiting local entry plans at a remote custodian.
pub const MAX_ENTRY_PLANS: usize = 32;
/// Maximum simultaneous connections on the creator's entry socket.
pub const MAX_ENTRY_CONNECTIONS: usize = 8;
/// One connection covers authentication, preview and upload.
pub const ENTRY_CONNECTION_MINUTES: u64 = 3;
/// Upper bound on the activation proposal and its local entry plan.
pub const IMPORT_PROPOSAL_LIFETIME: rtk_types::DurationMs = rtk_types::DurationMs::from_mins(15);
/// Value frames of `rtk secret put` carry at most this many bytes.
pub const VALUE_CHUNK: usize = 64 * 1024;
/// Connections served at once on both sockets together.
pub const MAX_CONNECTIONS: usize = 256;

// Bound idle reads, whole value uploads and slow writes independently of
// the custodian's decision, durable journal and upstream call deadlines.
const IO_DEADLINE: Duration = Duration::from_secs(30);
const CALL_LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: MAX_CALL_BYTES,
    max_depth: 48,
    max_seq_len: 65536,
};

/// Which creating principal each ingest client token belongs to. The supervisor binds a token
/// when it mints it; an ingest call naming another principal is refused.
#[derive(Clone, Default)]
pub struct CreatorTokens(Arc<RwLock<BTreeMap<TokenId, PrincipalId>>>);

impl CreatorTokens {
    /// Bind `token` to `principal`.
    pub fn bind(&self, token: TokenId, principal: PrincipalId) {
        self.0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(token, principal);
    }
    /// Remove a binding.
    pub fn unbind(&self, token: TokenId) {
        self.0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&token);
    }
    fn principal(&self, token: TokenId) -> Option<PrincipalId> {
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&token)
            .copied()
    }
}

/// What the serve driver listens on.
pub struct ServeConfig {
    /// The ingest socket (local creator only).
    pub ingest_socket: PathBuf,
    /// The use socket (the gate only).
    pub use_socket: PathBuf,
    /// The OS user allowed on the ingest socket (the creator's).
    pub ingest_uid: u32,
    /// The ingest clients' tokens; a revoked token's connection is dropped at its next call.
    pub ingest_tokens: TokenRegistry,
    /// The OS user allowed on the use socket (the endpoint's).
    pub gate_uid: u32,
    /// The gate's tokens.
    pub gate_tokens: TokenRegistry,
    /// Ingest token bindings.
    pub creators: CreatorTokens,
}

/// Serve both APIs until `shutdown` completes (`Custodian::open` already settled any release
/// a crash left open).
pub async fn serve(
    custodian: Custodian,
    config: ServeConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    let ingest = IpcListener::bind(
        &config.ingest_socket,
        PeerAuthorization::new(config.ingest_uid, config.ingest_tokens.clone()),
    )
    .await?;
    let gate = IpcListener::bind(
        &config.use_socket,
        PeerAuthorization::new(config.gate_uid, config.gate_tokens.clone()),
    )
    .await?;
    let mut tasks: JoinSet<()> = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        let room = tasks.len() < MAX_CONNECTIONS;
        // Every branch is cancellation-safe: accept and join_next lose nothing when another
        // branch wins.
        tokio::select! {
            () = &mut shutdown => break,
            accepted = ingest.accept(), if room => {
                if let Ok(connection) = accepted {
                    tasks.spawn(serve_ingest(
                        custodian.clone(),
                        connection,
                        config.ingest_tokens.clone(),
                        config.creators.clone(),
                    ));
                }
            }
            accepted = gate.accept(), if room => {
                if let Ok(connection) = accepted {
                    tasks.spawn(serve_gate(custodian.clone(), connection, config.gate_tokens.clone()));
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
    tasks.shutdown().await;
    Ok(())
}

fn decode<T: serde::de::DeserializeOwned + serde::Serialize>(frame: &[u8]) -> Result<T> {
    rtk_codec::from_slice_with_limits(frame, CALL_LIMITS)
        .map_err(|_| Error::malformed("call frame"))
}

async fn serve_ingest(
    custodian: Custodian,
    connection: UnauthenticatedStream,
    tokens: TokenRegistry,
    creators: CreatorTokens,
) {
    let Ok(mut stream) = connection.authenticate().await else {
        return;
    };
    while let Ok(Ok((diagnostics, frame))) = timeout(IO_DEADLINE, stream.recv_call()).await {
        if !tokens.is_active(stream.token_id()) {
            break;
        }
        let (answer, keep) = match decode::<IngestCall>(&frame) {
            Ok(call) => {
                diagnostics
                    .scope(ingest_call(
                        &custodian,
                        &mut stream,
                        &creators,
                        &tokens,
                        call,
                    ))
                    .await
            }
            Err(e) => (IngestAnswer::Refused(e.outcome), false),
        };
        let Ok(bytes) = rtk_codec::to_vec(&answer) else {
            break;
        };
        if !matches!(timeout(IO_DEADLINE, stream.send(&bytes)).await, Ok(Ok(()))) || !keep {
            break;
        }
    }
}

fn creator_of(call: &IngestCall) -> &CreatorContext {
    match call {
        IngestCall::Put { creator, .. }
        | IngestCall::Generate { creator, .. }
        | IngestCall::Exchange { creator, .. }
        | IngestCall::Activate { creator, .. } => creator,
    }
}

/// One ingest call and whether the connection stays usable: a refused `put` closes it, since
/// its value frames were not read.
async fn ingest_call(
    custodian: &Custodian,
    stream: &mut AuthenticatedStream,
    creators: &CreatorTokens,
    tokens: &TokenRegistry,
    call: IngestCall,
) -> (IngestAnswer, bool) {
    if creators.principal(stream.token_id()) != Some(creator_of(&call).principal) {
        return (IngestAnswer::Refused(Outcome::PolicyDenied), false);
    }
    let answer = match call {
        IngestCall::Put { creator, request } => {
            if request.value_len == 0 || request.value_len > MAX_VALUE_BYTES {
                return (IngestAnswer::Refused(Outcome::Malformed), false);
            }
            let len = request.value_len as usize;
            let mut value = Zeroizing::new(Vec::with_capacity(len));
            let deadline = Instant::now() + IO_DEADLINE;
            while value.len() < len {
                let chunk = match timeout_at(deadline, stream.recv_secret(len - value.len())).await
                {
                    Ok(Ok(chunk)) => chunk,
                    Ok(Err(_)) => return (IngestAnswer::Refused(Outcome::Malformed), false),
                    Err(_) => return (IngestAnswer::Refused(Outcome::TimedOut), false),
                };
                if chunk.is_empty() {
                    return (IngestAnswer::Refused(Outcome::Malformed), false);
                }
                value.extend_from_slice(&chunk);
            }
            if !tokens.is_active(stream.token_id())
                || creators.principal(stream.token_id()) != Some(creator.principal)
            {
                return (IngestAnswer::Refused(Outcome::PolicyDenied), false);
            }
            custodian.put(&creator, request, value).await
        }
        IngestCall::Generate {
            creator,
            request,
            spec,
        } => custodian.generate(&creator, request, spec).await,
        IngestCall::Exchange {
            creator,
            request,
            spec,
        } => custodian.exchange(&creator, request, spec).await,
        IngestCall::Activate {
            creator,
            handle,
            confirmation,
            device_key,
            grants,
        } => {
            custodian
                .activate(&creator, handle, &confirmation, &device_key, &grants)
                .await
        }
    };
    (answer, true)
}

async fn serve_gate(
    custodian: Custodian,
    connection: UnauthenticatedStream,
    tokens: TokenRegistry,
) {
    let Ok(mut stream) = connection.authenticate().await else {
        return;
    };
    while let Ok(Ok((diagnostics, frame))) = timeout(IO_DEADLINE, stream.recv_call()).await {
        if !tokens.is_active(stream.token_id()) {
            break;
        }
        let answer = match decode::<GateCall>(&frame) {
            Ok(call) => {
                diagnostics
                    .sealed()
                    .scope(answer_gate(&custodian, call))
                    .await
            }
            Err(e) => GateAnswer::Refused(e.outcome),
        };
        let Ok(bytes) = rtk_codec::to_vec(&answer) else {
            break;
        };
        if !matches!(timeout(IO_DEADLINE, stream.send(&bytes)).await, Ok(Ok(()))) {
            break;
        }
    }
}

/// One gate call, for a driver that authenticated its caller itself.
pub async fn answer_gate(custodian: &Custodian, call: GateCall) -> GateAnswer {
    let refused = |e: Error| GateAnswer::Refused(e.outcome);
    match call {
        // Local gate clients have a separate creator channel.
        GateCall::PlanEntry { .. } | GateCall::ActivateEntry { .. } => {
            GateAnswer::Refused(Outcome::CapabilityAbsent)
        }
        // Remote maintenance requires the separate transport's class and publication checks.
        GateCall::BackupCustody { .. } | GateCall::RotateCustodian { .. } => {
            GateAnswer::Refused(Outcome::CapabilityAbsent)
        }
        GateCall::CancelGeneration { attempt, ext_key } => {
            if custodian.inner.generations.interrupt(attempt, ext_key) {
                GateAnswer::Done
            } else {
                GateAnswer::Refused(Outcome::NotFound)
            }
        }
        GateCall::Feed { handle } => custodian
            .feed_query(handle, false)
            .await
            .unwrap_or_else(refused),
        GateCall::RefreshFeed { handle } => custodian
            .feed_query(handle, true)
            .await
            .unwrap_or_else(refused),
        GateCall::FollowKeys(news) => custodian.follow_keys(&news).await.unwrap_or_else(refused),
        GateCall::Follow { space, moves } => {
            custodian.follow(space, moves).await.unwrap_or_else(refused)
        }
        GateCall::EndpointRestored { at } => custodian
            .endpoint_restored(at)
            .await
            .map_or_else(refused, |()| GateAnswer::Done),
        GateCall::Standing(proof) => custodian.standing(&proof).await.unwrap_or_else(refused),
        GateCall::ApplyFeed {
            handle,
            snapshot,
            admission,
            openings,
        } => custodian
            .apply_feed(handle, snapshot, admission, openings)
            .await
            .unwrap_or_else(refused),
        GateCall::Redeliver { id, next, proof } => custodian
            .redeliver(id, next, proof.as_deref())
            .await
            .map_or_else(refused, GateAnswer::Redelivered),
        GateCall::Delivered { receipt, proof } => custodian
            .delivered(&receipt, proof.as_deref())
            .await
            .map_or_else(refused, |()| GateAnswer::Done),
        GateCall::PreflightReserve(call) => custodian
            .preflight_reserve(*call)
            .await
            .map_or_else(refused, |answer| {
                answer.map_or(GateAnswer::Done, GateAnswer::Use)
            }),
        GateCall::ReserveStatus { passport } => custodian
            .reserve_status(&passport)
            .await
            .map_or_else(refused, GateAnswer::ReserveProgress),
        GateCall::PrepareReserve { passport } => custodian
            .prepare_reserve(&passport)
            .await
            .map_or_else(refused, GateAnswer::ReserveProposal),
        GateCall::ReplayReserve {
            passport,
            terminal,
            items,
        } => custodian
            .replay_reserve(&passport, terminal, &items)
            .await
            .map_or_else(refused, GateAnswer::ReserveProgress),
        GateCall::RecoverSpend { cut, items } => custodian
            .recover_spend(&cut, &items)
            .await
            .map_or_else(refused, GateAnswer::SpendReview),
        GateCall::Inventory { principal, space } => custodian
            .inventory(principal, space)
            .await
            .map_or_else(refused, GateAnswer::Inventory),
        GateCall::UsedDestinations { principal, space } => custodian
            .used_destinations(principal, space)
            .await
            .map_or_else(refused, GateAnswer::UsedDestinations),
        GateCall::Accept { payload, facts } => custodian
            .accept(payload, facts)
            .await
            .map_or_else(refused, GateAnswer::Accepted),
        GateCall::RegisterCell {
            kind,
            principal,
            key,
            valid_until,
            need_bits,
        } => custodian
            .register_cell(kind, principal, key, valid_until, need_bits)
            .await
            .map_or_else(refused, |(cell, attestation)| GateAnswer::Cell {
                cell,
                attestation,
            }),
        #[cfg(feature = "adapter-platform")]
        GateCall::StageBody {
            digest,
            size,
            offset,
            part,
        } => custodian
            .stage(digest, size, offset, &part)
            .map_or_else(refused, |()| GateAnswer::Done),
        #[cfg(not(feature = "adapter-platform"))]
        GateCall::StageBody { .. } => GateAnswer::Refused(Outcome::CapabilityAbsent),
        GateCall::DestroyCell { cell } => custodian
            .destroy_cell(cell)
            .await
            .map_or_else(refused, |()| GateAnswer::Done),
        GateCall::ConnectWebhook {
            call,
            internal,
            source,
        } => custodian.connect_webhook(*call, internal, source).await,
        GateCall::ReleaseWebhook { nonce, allowed } => {
            custodian.release_webhook(nonce, allowed).await
        }
        GateCall::Use(call) => GateAnswer::Use(custodian.use_secret(*call).await),
        GateCall::RecordDenial(passport) => custodian
            .record_denial(&passport)
            .await
            .map_or_else(refused, |entry| GateAnswer::Ledger(vec![entry])),
        GateCall::ActivatedGrants {
            space,
            policy,
            grants,
        } => custodian
            .record_activation(space, &policy, &grants)
            .await
            .map_or_else(refused, |()| GateAnswer::Done),
        GateCall::RecordGrant(call) => custodian
            .record_controller_grant(*call)
            .await
            .map_or_else(refused, GateAnswer::Grant),
        GateCall::ReserveRelay(call) => custodian
            .reserve_relay(&call)
            .await
            .map_or_else(refused, |proposal| {
                proposal.map_or(GateAnswer::Done, GateAnswer::ReserveProposal)
            }),
        GateCall::ReplayRelay {
            handle,
            child,
            terminal,
            items,
        } => custodian
            .replay_relay(handle, child, terminal, &items)
            .await
            .map_or_else(refused, GateAnswer::ReserveProgress),
        GateCall::Relay(call) => {
            custodian
                .relay(*call)
                .await
                .map_or_else(refused, |(child, transferred, ledger)| {
                    GateAnswer::Relayed {
                        child: Box::new(child),
                        transferred,
                        ledger,
                    }
                })
        }
        GateCall::Reveal(call) => {
            custodian
                .reveal(*call)
                .await
                .map_or_else(refused, |(envelope, ledger)| GateAnswer::Revealed {
                    envelope,
                    ledger,
                })
        }
        GateCall::Revoke { handle } => custodian
            .revoke(handle)
            .await
            .map_or_else(refused, |()| GateAnswer::Done),
        GateCall::Burn { handle } => custodian
            .burn(handle)
            .await
            .map_or_else(refused, |()| GateAnswer::Done),
        GateCall::FinishImport { handle, generation } => custodian
            .finish_import(handle, generation)
            .await
            .map_or_else(refused, |()| GateAnswer::Done),
        GateCall::Retire { handle, generation } => custodian
            .retire(handle, generation)
            .await
            .map_or_else(refused, |()| GateAnswer::Done),
        GateCall::RetireReplaced {
            handle,
            generation,
            creator,
            client_id: None,
            propagation: Some(bound),
            tell: _,
        } => custodian
            .probe_replaced(
                creator,
                handle,
                crate::ingest::version_id(handle, generation),
                bound,
            )
            .await
            .map_or_else(refused, |()| GateAnswer::Done),
        GateCall::RetireReplaced {
            propagation: Some(_),
            ..
        } => GateAnswer::Refused(rtk_types::Outcome::Malformed),
        GateCall::RetireReplaced {
            handle,
            generation,
            creator,
            client_id,
            propagation: None,
            tell,
        } => custodian
            .retire_replaced(creator, handle, generation, client_id.as_deref(), tell)
            .await
            .map_or_else(refused, |()| GateAnswer::Done),
        GateCall::IssuerConfirmed { entry, key } => custodian
            .issuer_confirmed(&entry, &key)
            .await
            .map_or_else(refused, |()| GateAnswer::Done),
        GateCall::Recovery {
            handle,
            generation,
            creator,
        } => custodian
            .read(|state, _| {
                let registry = &state.registry;
                let version = registry
                    .version(crate::ingest::version_id(handle, generation))
                    .filter(|v| v.slot == handle && v.principal == creator)
                    .ok_or_else(|| Error::from(rtk_types::Outcome::NotFound))?;
                let ledger = registry
                    .ledgers()
                    .get(&version.lineage)
                    .ok_or_else(|| Error::failed("missing lineage"))?;
                let recovery = registry.recovery(handle, custodian.now());
                let labels = rtk_secrets::labels::recovery_labels(
                    &handle.to_string(),
                    generation.0,
                    Some(version),
                    ledger,
                    &recovery,
                );
                Ok(GateAnswer::Recovery(recovery.disclosure(), labels))
            })
            .await
            .unwrap_or_else(refused),
        GateCall::Explain { handle } => custodian
            .explain_page(handle, None)
            .await
            .map_or_else(refused, |held| GateAnswer::Explained(Box::new(held))),
        GateCall::ExplainPage { handle, after } => custodian
            .explain_page(handle, Some(after))
            .await
            .map_or_else(refused, |held| GateAnswer::Explained(Box::new(held))),
        GateCall::Classify { uses, mut evidence } => {
            crate::adapter::registry::observe_operations(&uses, &mut evidence);
            custodian.inner.designations.classify(&uses, &mut evidence);
            GateAnswer::Classified(evidence)
        }
        GateCall::AdmissibleClasses { uses } => {
            if uses.len() > 256 {
                return refused(crate::Error::new(
                    rtk_types::Outcome::Overloaded,
                    "proposed use count",
                ));
            }
            GateAnswer::AdmissibleClasses(
                uses.iter()
                    .map(|clause| custodian.inner.adapters.admissible_class(clause))
                    .collect(),
            )
        }
        GateCall::AdapterClasses { operations } => {
            if operations.len() > 256 {
                return refused(crate::Error::new(
                    rtk_types::Outcome::Overloaded,
                    "adapter metadata count",
                ));
            }
            GateAnswer::AdapterClasses(
                operations
                    .iter()
                    .map(|(adapter, operation)| {
                        let adapter = custodian.inner.adapters.get(adapter)?;
                        if !custodian.inner.adapters.reviewed(adapter.manifest()) {
                            return None;
                        }
                        adapter
                            .manifest()
                            .operations
                            .iter()
                            .find(|candidate| candidate.name == operation)
                            .map(|candidate| {
                                (
                                    rtk_types::UseClass::Mediated(candidate.class),
                                    candidate.effect,
                                )
                            })
                    })
                    .collect(),
            )
        }
        GateCall::RelayCopy { principal, lookup } => custodian
            .read(|state, _| {
                let saved = &state.issuance.relays;
                let copy = match lookup {
                    crate::protocol::RelayLookup::Request(id) => saved.get(&(principal, id)),
                    crate::protocol::RelayLookup::Entry(seq) => saved
                        .iter()
                        .find(|((owner, _), item)| *owner == principal && item.seq == seq)
                        .map(|(_, item)| item),
                };
                if let Some(payload) = copy.and_then(|copy| copy.payload.as_ref()) {
                    let bundle = crate::PolicyBundle::decode(&payload.policy)?;
                    custodian
                        .inner
                        .designations
                        .require_signed_version(state, &bundle.policy)?;
                }
                Ok(GateAnswer::RelayCopy(copy.cloned().map(Box::new)))
            })
            .await
            .unwrap_or_else(refused),
        GateCall::Unposted { principal, after } => {
            if after == 0
                && let Err(error) = custodian.prune_deliveries().await
            {
                return refused(error);
            }
            custodian
                .read(|state, _| {
                    crate::lifecycle::ledger_page(
                        state
                            .unposted
                            .range(after..)
                            .filter(|(_, owner)| **owner == principal)
                            .filter_map(|(seq, _)| state.ledger.get(seq)),
                    )
                })
                .await
                .map_or_else(refused, GateAnswer::Ledger)
        }
        GateCall::Queued {
            principal,
            sequences,
        } => custodian
            .transact(|txn, _| {
                for seq in &sequences {
                    if txn.unposted(seq) == Some(&principal) {
                        txn.remove_unposted(*seq);
                        // Ledger publication says nothing about delivery of
                        // the separate relay message. Keep its retry payload.
                    }
                }
                Ok(())
            })
            .await
            .map_or_else(refused, |()| GateAnswer::Done),
        GateCall::Ledger { handle, after } => custodian
            .ledger(handle, after)
            .await
            .map_or_else(refused, GateAnswer::Ledger),
        GateCall::RetireExchange {
            principal,
            handle,
            ext_key,
        } => custodian
            .retire_exchange(principal, handle, ext_key)
            .await
            .map_or_else(refused, |()| GateAnswer::Done),
        GateCall::Attempted { principal, ext_key } => custodian
            .attempt_report(principal, ext_key)
            .await
            .map_or_else(refused, GateAnswer::Attempted),
        GateCall::VQuorum => custodian
            .v_quorum()
            .await
            .map_or_else(refused, GateAnswer::VQuorum),
        GateCall::PartnerStatus => GateAnswer::PartnerStatus {
            listed: custodian
                .inner
                .partners
                .get()
                .is_some_and(|p| !p.listed.is_empty()),
            refused: custodian
                .inner
                .partner_refusal
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        },
        GateCall::Assurance { principal, space } => custodian
            .assurance(principal, space)
            .await
            .map_or_else(refused, GateAnswer::Assurance),
        GateCall::Conformance => custodian
            .statement()
            .map_or_else(refused, GateAnswer::Conformance),
    }
}

async fn call<T: serde::de::DeserializeOwned + serde::Serialize>(
    stream: &mut AuthenticatedStream,
    frame: &[u8],
) -> Result<T> {
    stream.send_call(frame).await?;
    let answer = stream.recv().await?;
    decode(&answer)
}

/// `rtk secret put`'s path: the metadata, then the value in chunks, straight to the ingest
/// socket. The value lives only in this zeroizing buffer on the client side.
pub async fn put_secret(
    socket: &Path,
    token: &ClientToken,
    creator: CreatorContext,
    request: IngestRequest,
    value: Zeroizing<Vec<u8>>,
) -> Result<IngestAnswer> {
    if request.value_len != value.len() as u64 {
        return Err(Error::malformed("value length"));
    }
    let mut stream = rtk_ipc::connect_local(socket, token).await?;
    stream
        .send(&rtk_codec::to_vec(&IngestCall::Put { creator, request })?)
        .await?;
    for chunk in value.chunks(VALUE_CHUNK) {
        // A refusal closes the connection early; its answer is still read below.
        if stream.send(chunk).await.is_err() {
            break;
        }
    }
    let answer = stream.recv().await?;
    decode(&answer)
}

/// One other call on the ingest socket.
pub async fn ingest(
    socket: &Path,
    token: &ClientToken,
    request: IngestCall,
) -> Result<IngestAnswer> {
    if matches!(request, IngestCall::Put { .. }) {
        return Err(Error::malformed("use put_secret for a value"));
    }
    let mut stream = rtk_ipc::connect_local(socket, token).await?;
    call(&mut stream, &rtk_codec::to_vec(&request)?).await
}

/// One call on the use socket.
pub async fn gate(socket: &Path, token: &ClientToken, request: &GateCall) -> Result<GateAnswer> {
    let mut stream = rtk_ipc::connect_local(socket, token).await?;
    call(&mut stream, &rtk_codec::to_vec(request)?).await
}

/// Listener resource pressure and aborted handshakes do not end the service.
/// The enclosing server selects this future against shutdown, including during backoff.
#[cfg(any(feature = "egress-proxy", feature = "remote-custodian"))]
pub(crate) async fn accept_tcp(
    listener: &tokio::net::TcpListener,
) -> (tokio::net::TcpStream, std::net::SocketAddr) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                // A TLS ticket and a small response are separate short writes: with Nagle's
                // algorithm the second waits for the tool's delayed acknowledgment, about 40 ms.
                let _ = stream.set_nodelay(true);
                return (stream, peer);
            }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
        }
    }
}

#[cfg(all(test, any(feature = "egress-proxy", feature = "remote-custodian")))]
mod tests {
    #[tokio::test]
    async fn an_accepted_connection_sends_short_writes_at_once() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let (client, (accepted, _)) = tokio::join!(
            tokio::net::TcpStream::connect(address),
            super::accept_tcp(&listener)
        );
        client.unwrap();
        assert!(accepted.nodelay().unwrap());
    }
}
