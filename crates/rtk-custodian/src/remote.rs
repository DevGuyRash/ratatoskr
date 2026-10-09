//! SC-1 remote custodian use API (§17.5). The transport is mutually authenticated TLS 1.3
//! using rtk-net's profile and outbound constructor, with pinned client and server SPKIs.
//! Only gate calls cross this channel; ingest remains on the custodian's local creator socket.
//! The client verifies the custodian's signed SC-1 conformance statement and HPKE identity
//! against the identity selected from KT before sending any call.
use crate::protocol::{CustodianIdentity, GateAnswer, GateCall, MAX_CALL_BYTES};
use crate::{Custodian, Error, NetworkConfig, Result};
use rtk_net::tls::{ClientTls, SpkiPin, SpkiPins, TlsIdentity, TrustRoots};
use rtk_net::{Destination, Limits, Network, SendProgress};
use rtk_proto::Signed;
use rtk_types::{CustodianClass, Outcome};
use std::future::Future;
use tokio::task::JoinSet;

const DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);
const FRAME_LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: MAX_CALL_BYTES,
    max_depth: 48,
    max_seq_len: 65536,
};

/// A remote gate client. This object contains only its own TLS key and the custodian's public
/// identities. No provider credential or ingest operation exists on this interface.
#[derive(Clone)]
pub struct RemoteClient {
    network: Network,
    endpoint: Destination,
    expected: CustodianIdentity,
}
impl RemoteClient {
    pub fn new(
        network: NetworkConfig,
        endpoint: &str,
        identity: &TlsIdentity,
        server_pins: SpkiPins,
        expected: CustodianIdentity,
    ) -> Result<Self> {
        let endpoint = Destination::parse(endpoint)?;
        if endpoint.protocol() != rtk_net::Protocol::Https {
            return Err(Outcome::CapabilityAbsent.into());
        }
        let tls = ClientTls::new(
            network.roots,
            Some(server_pins),
            Some(identity),
            network.clock,
        )?;
        Ok(Self {
            network: Network::new(network.policy, network.dns, tls),
            endpoint,
            expected,
        })
    }
    pub async fn call(&self, call: &GateCall) -> Result<GateAnswer> {
        let bytes = rtk_codec::to_vec(call)?;
        if bytes.len() > MAX_CALL_BYTES {
            return Err(Outcome::Malformed.into());
        }
        tokio::time::timeout(DEADLINE, async {
            let mut connection = self
                .network
                .connect_https(
                    self.endpoint.clone(),
                    Limits {
                        absolute: rtk_types::DurationMs::from_secs(30),
                        request_bytes: MAX_CALL_BYTES + 4,
                        response_bytes: MAX_CALL_BYTES * 2 + 8,
                        ..Limits::default()
                    },
                    SendProgress::default(),
                )
                .await?;
            let greeting = rtk_ipc::read_frame(&mut connection, MAX_CALL_BYTES).await?;
            let statement: Signed<crate::ConformanceStatement> =
                rtk_codec::from_slice_with_limits(&greeting, FRAME_LIMITS)?;
            let statement = statement.verify(&self.expected.statement_key)?;
            if statement.custodian_key != self.expected.custodian_key
                || statement.earned != CustodianClass::Sc1
            {
                return Err(Outcome::UnsupportedForRecipient.into());
            }
            rtk_ipc::write_frame(&mut connection, &bytes, MAX_CALL_BYTES).await?;
            let answer = rtk_ipc::read_frame(&mut connection, MAX_CALL_BYTES)
                .await
                .map_err(|_| Error::unknown("remote custodian answer missing"))?;
            rtk_codec::from_slice_with_limits(&answer, FRAME_LIMITS)
                .map_err(|_| Error::malformed("remote custodian answer"))
        })
        .await
        .map_err(|_| Error::unknown("remote custodian deadline"))?
    }
    /// Report the class only after a verified conformance exchange.
    pub async fn conformance(&self) -> Result<Signed<crate::ConformanceStatement>> {
        let GateAnswer::Conformance(statement) = self.call(&GateCall::Conformance).await? else {
            return Err(Outcome::Malformed.into());
        };
        statement.verify(&self.expected.statement_key)?;
        Ok(statement)
    }
}

/// The remote driver called by `rtkd custodian`. Every client must both chain to the selected
/// CA and match a pinned SPKI. The listener is owned by this future; every child is cancelled
/// and joined on shutdown, including peers stalled before authentication or in a frame.
pub async fn serve_remote(
    custodian: Custodian,
    listener: tokio::net::TcpListener,
    identity: TlsIdentity,
    client_roots: TrustRoots,
    client_pins: Vec<SpkiPin>,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    if client_pins.is_empty()
        || client_pins.len() > 256
        || custodian.custody().class != CustodianClass::Sc1
    {
        return Err(Outcome::UnsupportedForRecipient.into());
    }
    let config =
        rtk_net::tls::server_config(&identity, Some(client_roots), custodian.inner.clock.clone())?;
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let mut tasks = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = listener.accept(), if tasks.len() < crate::serve::MAX_CONNECTIONS => {
                let (stream, _) = accepted.map_err(|_| Error::failed("remote custodian listener"))?;
                let (acceptor, custodian, pins) = (acceptor.clone(), custodian.clone(), client_pins.clone());
                tasks.spawn(async move {
                    let _ = tokio::time::timeout(DEADLINE, async {
                        let mut stream = acceptor.accept(stream).await.map_err(|_| Error::from(Outcome::PolicyDenied))?;
                        let cert = stream.get_ref().1.peer_certificates().and_then(|c| c.first()).ok_or_else(|| Error::from(Outcome::PolicyDenied))?;
                        if !pins.contains(&SpkiPin::from_certificate(cert)?) { return Err(Error::from(Outcome::PolicyDenied)); }
                        let greeting = rtk_codec::to_vec(&custodian.statement()?)?;
                        rtk_ipc::write_frame(&mut stream, &greeting, MAX_CALL_BYTES).await?;
                        let frame = rtk_ipc::read_frame(&mut stream, MAX_CALL_BYTES).await?;
                        let call: GateCall = rtk_codec::from_slice_with_limits(&frame, FRAME_LIMITS)?;
                        let answer = crate::serve::gate_call_answer(&custodian, call).await;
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
