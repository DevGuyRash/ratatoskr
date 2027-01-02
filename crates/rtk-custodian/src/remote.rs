//! SC-1 remote custodian use API (§17.5). The transport is mutually authenticated TLS 1.3
//! using rtk-net's profile and outbound constructor, with pinned client and server SPKIs.
//! Only gate calls cross this channel; no ingest does. The client verifies the custodian's signed
//! conformance statement and HPKE identity against the identity it was configured with before
//! sending any call.
//!
//! Both peers compare machine marks for each exchange. Distinct marks alone do not establish
//! independent custody. The shipped service checks a signed physical control declaration before
//! claiming SC-1 and the client checks its pinned declaration against the live installation.
//! Each class-dependent call also needs the exact statement published in KT (§25 F2).
mod entry;
pub(crate) use entry::Entries;
pub use entry::serve_entries;

use crate::protocol::{CustodianIdentity, GateAnswer, GateCall, MAX_CALL_BYTES};
use crate::{Custodian, Error, NetworkConfig, Result};
use rtk_env::Clock;
use rtk_identity::HostMark;
use rtk_net::tls::{ClientTls, SpkiPin, SpkiPins, TlsIdentity, TrustRoots};
use rtk_net::{Destination, Limits, Network, SendProgress};
use rtk_proto::Signed;
use rtk_types::{CustodianClass, Outcome, PrincipalId, Timestamp, defaults};
use serde::{Deserialize, Serialize};
use std::{future::Future, sync::Arc};
use tokio::task::JoinSet;

const DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);
const MAX_HELLO_BYTES: usize = 1024;
const FRAME_LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: MAX_CALL_BYTES,
    max_depth: 48,
    max_seq_len: 65536,
};

/// Asks for the marks of the custodian's machine under this name, before anything else.
#[derive(Serialize, Deserialize)]
struct Hello {
    name: PrincipalId,
    host: HostMark,
}
#[derive(Serialize, Deserialize)]
struct Greeting {
    identity: CustodianIdentity,
    placement: Option<crate::Placement>,
    checks_keys: bool,
    /// The one bridge it serves, if its operator named one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bridge: Option<PrincipalId>,
    statement: Signed<crate::ConformanceStatement>,
    host: HostMark,
    now: Timestamp,
}
#[derive(Serialize, Deserialize)]
struct Call {
    /// The digest of the statement the client read in its principal's current KT entry.
    published: Option<[u8; 32]>,
    call: GateCall,
}

/// What an exchange showed about the custodian, whatever it answered.
#[derive(Clone, Debug)]
pub struct Seen {
    pub identity: CustodianIdentity,
    ownership_checked: bool,
    /// Whether the service has independent pins to check a named recipient.
    pub checks_keys: bool,
    /// The bridge principal whose credentials alone the service takes (§17.6).
    pub bridge: Option<PrincipalId>,
    pub statement: Signed<crate::ConformanceStatement>,
    /// Whether the custodian's machine is another one: marks that cannot be compared prove
    /// nothing.
    pub separate: bool,
    /// Whether its clock and this machine's differ by more than what is dated by the one may be
    /// ahead of the other.
    pub clocks_apart: bool,
}

impl Seen {
    /// Whether what an exchange showed earns SC-1 from here, once published.
    pub fn accepted_digest(&self) -> std::result::Result<[u8; 32], &'static str> {
        let statement = &self.statement.statement;
        if !self.separate {
            return Err(
                "the custodian runs on this machine, or the two cannot be told apart: that separates nothing from an agent here",
            );
        }
        if !self.ownership_checked {
            return Err("no matching signed declaration of independent physical control");
        }
        if statement.claimed != CustodianClass::Sc1
            || statement.earned_once_published != CustodianClass::Sc1
            || statement.constructions != [crate::REMOTE]
        {
            return Err(
                "the custodian does not state SC-1: it has no release-signed conformance record for its build",
            );
        }
        statement
            .digest()
            .map_err(|_| "the custodian's conformance statement")
    }
}

fn apart(one: Timestamp, other: Timestamp) -> bool {
    one.max(other).saturating_since(one.min(other)) > defaults::CLOCK_LEAD
}

/// A remote gate client. This object contains only its own TLS key and the custodian's public
/// identities. No provider credential or ingest operation exists on this interface.
#[derive(Clone)]
pub struct RemoteClient {
    network: Network,
    endpoint: Destination,
    expected: Arc<std::sync::Mutex<CustodianIdentity>>,
    pub(crate) ownership: Option<crate::Placement>,
    name: PrincipalId,
    host: HostMark,
    clock: Arc<dyn Clock>,
}
impl RemoteClient {
    /// `host` makes the marks of the machine this process runs on under a name.
    pub fn new(
        network: NetworkConfig,
        endpoint: &str,
        identity: &TlsIdentity,
        server_pins: SpkiPins,
        expected: CustodianIdentity,
        host: impl FnOnce(PrincipalId) -> HostMark,
    ) -> Result<Self> {
        let mut name = [0; 16];
        rtk_crypto::rand_core::RngCore::try_fill_bytes(&mut rtk_crypto::OsRng, &mut name)
            .map_err(|_| Error::failed("client name entropy"))?;
        let name = PrincipalId::from_bytes(name);
        let endpoint = Destination::parse(endpoint)?;
        if endpoint.protocol() != rtk_net::Protocol::Https {
            return Err(Outcome::CapabilityAbsent.into());
        }
        let tls = ClientTls::new(
            network.roots,
            Some(server_pins),
            Some(identity),
            network.clock.clone(),
        )?;
        Ok(Self {
            network: Network::new(network.policy, network.dns, tls),
            endpoint,
            expected: Arc::new(std::sync::Mutex::new(expected)),
            ownership: None,
            host: host(name),
            name,
            clock: network.clock,
        })
    }
    /// Pin a declaration verified under an independently selected infrastructure key.
    pub fn pin_ownership(
        &mut self,
        proof: &crate::Ownership,
        owner: &rtk_crypto::VerifyingKey,
    ) -> Result<()> {
        proof.check(owner, &proof.pair)?;
        self.ownership = Some(proof.pair.clone());
        Ok(())
    }
    /// One gate call. `published` is the digest of the custodian's statement in the principal's
    /// current KT entry, once it is there.
    pub async fn call(
        &self,
        call: GateCall,
        published: Option<[u8; 32]>,
    ) -> Result<(GateAnswer, Seen)> {
        let call_needs_class = call.needs_class();
        let bytes = rtk_codec::to_vec(&Call { published, call })?;
        let hello = rtk_codec::to_vec(&Hello {
            name: self.name,
            host: self.host,
        })?;
        if bytes.len() > MAX_CALL_BYTES {
            return Err(Outcome::Malformed.into());
        }
        let mut sending = false;
        tokio::time::timeout(DEADLINE, async {
            let mut connection = self
                .network
                .connect_https(
                    self.endpoint.clone(),
                    Limits {
                        absolute: rtk_types::DurationMs::from_secs(30),
                        request_bytes: MAX_CALL_BYTES + hello.len() + 8,
                        response_bytes: MAX_CALL_BYTES * 2 + 8,
                        ..Limits::default()
                    },
                    SendProgress::default(),
                )
                .await
                .map_err(|error| match error.kind {
                    // Whoever answers there has not the keys this custodian is known by.
                    rtk_net::ErrorKind::Tls => Outcome::SignatureInvalid.into(),
                    _ => Error::from(error),
                })?;
            // The greeting precedes the call. A lost connection here cannot be a
            // decision on it, even for a non-idempotent use.
            rtk_ipc::write_frame(&mut connection, &hello, MAX_HELLO_BYTES)
                .await
                .map_err(|_| Outcome::TargetUnavailable)?;
            let greeting = rtk_ipc::read_frame(&mut connection, MAX_CALL_BYTES)
                .await
                .map_err(|_| Outcome::TargetUnavailable)?;
            let Greeting {
                identity,
                placement,
                checks_keys,
                bridge,
                statement,
                host,
                now,
            } = rtk_codec::from_slice_with_limits(&greeting, FRAME_LIMITS)?;
            {
                let mut expected = self
                    .expected
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if identity.statement_key != expected.statement_key
                    || statement.verify(&expected.statement_key)?.custodian_key
                        != identity.custodian_key
                    || (identity.custodian_key != expected.custodian_key
                        && !identity.earlier.contains(&expected.custodian_key))
                {
                    return Err(Outcome::SignatureInvalid.into());
                }
                // mTLS authenticates the history. An older concurrent reply can no longer take us back.
                *expected = identity.clone();
            }
            let seen = Seen {
                identity,
                ownership_checked: placement.is_some() && placement == self.ownership,
                checks_keys,
                bridge,
                statement,
                separate: self.host.same_machine(&host) == Some(false),
                clocks_apart: apart(now, self.clock.now()),
            };
            if call_needs_class && (published.is_none() || seen.accepted_digest().ok() != published)
            {
                return Ok((GateAnswer::Refused(Outcome::UnsupportedForRecipient), seen));
            }
            sending = true;
            rtk_ipc::write_frame(&mut connection, &bytes, MAX_CALL_BYTES)
                .await
                .map_err(|_| Error::unknown("remote custodian call interrupted"))?;
            let answer = rtk_ipc::read_frame(&mut connection, MAX_CALL_BYTES)
                .await
                .map_err(|_| Error::unknown("remote custodian answer missing"))?;
            let answer = rtk_codec::from_slice_with_limits(&answer, FRAME_LIMITS)
                .map_err(|_| Error::malformed("remote custodian answer"))?;
            Ok((answer, seen))
        })
        .await
        .map_err(|_| {
            if sending {
                Error::unknown("remote custodian deadline")
            } else {
                Outcome::TargetUnavailable.into()
            }
        })?
    }
}

/// The use API as `rtkd remote-custodian serve` serves it. Every client must both chain to a selected
/// CA and match a pinned SPKI. The custodian stands apart from its endpoint from here on, whatever
/// class it can state: no client gets a value out of it. The listener is owned by this future; every
/// child is cancelled and joined on shutdown, including peers stalled before authentication or in a
/// frame.
pub async fn serve_remote(
    custodian: Custodian,
    listener: tokio::net::TcpListener,
    identity: TlsIdentity,
    client_roots: TrustRoots,
    client_pins: Vec<SpkiPin>,
    host: impl Fn(PrincipalId) -> HostMark + Clone + Send + Sync + 'static,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    serve_managed(
        custodian,
        listener,
        identity,
        (client_roots, client_pins),
        host,
        |_| Ok(()),
        shutdown,
    )
    .await
}

/// Keep a console's public pairing record synchronized with committed rotations.
/// The anchored custodian remains authoritative across any interruption of the cache write.
pub async fn serve_managed(
    custodian: Custodian,
    listener: tokio::net::TcpListener,
    identity: TlsIdentity,
    (client_roots, client_pins): (TrustRoots, Vec<SpkiPin>),
    host: impl Fn(PrincipalId) -> HostMark + Clone + Send + Sync + 'static,
    changed: impl Fn(CustodianIdentity) -> Result<()> + Clone + Send + Sync + 'static,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    changed(custodian.identity())?;
    if client_pins.is_empty() || client_pins.len() > 256 {
        return Err(Error::malformed("remote custodian clients"));
    }
    custodian.stand_apart();
    let changes = Arc::new(tokio::sync::RwLock::new(()));
    let config =
        rtk_net::tls::server_config(&identity, Some(client_roots), custodian.inner.clock.clone())?;
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let mut tasks = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = crate::serve::accept_tcp(&listener), if tasks.len() < crate::serve::MAX_CONNECTIONS => {
                let (stream, _) = accepted;
                let (acceptor, custodian, pins) = (acceptor.clone(), custodian.clone(), client_pins.clone());
                let changed=changed.clone();
                let (host, changes) = (host.clone(), changes.clone());
                tasks.spawn(async move {
                    let _ = tokio::time::timeout(DEADLINE, async {
                        let mut stream = acceptor.accept(stream).await.map_err(|_| Error::from(Outcome::PolicyDenied))?;
                        let cert = stream.get_ref().1.peer_certificates().and_then(|c| c.first()).ok_or_else(|| Error::from(Outcome::PolicyDenied))?;
                        let gate = SpkiPin::from_certificate(cert)?;
                        if !pins.contains(&gate) { return Err(Error::from(Outcome::PolicyDenied)); }
                        let frame = rtk_ipc::read_frame(&mut stream, MAX_HELLO_BYTES).await?;
                        rtk_env::failpoint!("remote.before_greeting")?;
                        let hello: Hello = rtk_codec::from_slice_with_limits(&frame, FRAME_LIMITS)?;
                        let own = host(hello.name);
                        let placement = crate::Placement::at(gate.0, custodian.identity().statement_key, &host).ok();
                        let checks_keys = custodian.can_check_named_keys().is_ok();
                        let separate = own.same_machine(&hello.host) == Some(false);
                        let statement = custodian.statement()?;
                        let digest = statement.statement.digest()?;
                        let identity=custodian.identity();
                        let greeting = rtk_codec::to_vec(&Greeting { identity, placement, checks_keys, bridge: custodian.served_bridge().map(|bridge| bridge.principal), statement, host: own, now: custodian.now() })?;
                        rtk_ipc::write_frame(&mut stream, &greeting, MAX_CALL_BYTES).await?;
                        let frame = rtk_ipc::read_frame(&mut stream, MAX_CALL_BYTES).await?;
                        let Call { published, call } = rtk_codec::from_slice_with_limits(&frame, FRAME_LIMITS)?;
                        let answer = if call.needs_class() {
                            let bound = separate && published == Some(digest);
                            if matches!(call,GateCall::RotateCustodian{..}) {
                                let _exclusive=changes.write().await;
                                let answer=authorized(&custodian,call,bound,digest).await;
                                if answer == GateAnswer::Done {changed(custodian.identity())?;}
                                answer
                            } else {
                                let _shared=changes.read().await;
                                authorized(&custodian,call,bound,digest).await
                            }
                        } else {
                            crate::serve::answer_gate(&custodian, call).await
                        };
                        rtk_ipc::write_frame(&mut stream, &rtk_codec::to_vec(&answer)?, MAX_CALL_BYTES).await?;
                        Ok::<_, Error>(())
                    }).await;
                });
            }
        }
    }
    tasks.shutdown().await;
    Ok(())
}

impl Custodian {
    /// A console-only pin. The client cannot substitute a key or install one over TLS.
    pub fn pin_remote_backup(&self, key: rtk_crypto::X25519Public) -> Result<()> {
        self.inner
            .remote_backup
            .set(key)
            .map_err(|_| Error::policy("recovery key already installed"))
    }
}

async fn authorized(
    custodian: &Custodian,
    call: GateCall,
    published: bool,
    digest: [u8; 32],
) -> GateAnswer {
    let Ok(current) = custodian.statement() else {
        return GateAnswer::Refused(Outcome::Failed);
    };
    if !published
        || current.statement.earned_once_published != CustodianClass::Sc1
        || current.statement.constructions != [crate::REMOTE]
        || current.statement.digest().ok() != Some(digest)
    {
        return GateAnswer::Refused(Outcome::UnsupportedForRecipient);
    }
    custodian.establish_conformance(true);
    if let GateCall::BackupCustody {
        recovery,
        declaration,
        standing,
    } = call
    {
        if custodian.inner.remote_backup.get() != Some(&recovery) {
            return GateAnswer::Refused(Outcome::CapabilityAbsent);
        }
        return match custodian
            .backup_custody(recovery, &declaration, &standing)
            .await
        {
            Ok(backup) => GateAnswer::CustodyBackup(Box::new(backup)),
            Err(error) => GateAnswer::Refused(error.outcome),
        };
    }
    if let GateCall::RotateCustodian {
        evidence,
        rotations,
        rotation,
    } = call
    {
        if let Err(e) = custodian
            .provision_named_device(&evidence, &rotations)
            .await
        {
            return GateAnswer::Refused(e.outcome);
        }
        let result = match rotation {
            None => custodian.next_key().await.map(GateAnswer::NextCustodianKey),
            Some(change) => custodian.rotate_key(&change).await.map(|_| {
                custodian.establish_conformance(false);
                GateAnswer::Done
            }),
        };
        return result.unwrap_or_else(|e| GateAnswer::Refused(e.outcome));
    }
    entry::answer(custodian, call).await
}
