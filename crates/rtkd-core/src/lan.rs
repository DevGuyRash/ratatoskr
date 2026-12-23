//! Optional mDNS sequencer discovery (§5.1). Discovery is untrusted routing information; the
//! Part B client must authenticate the sequencer with mutual TLS before using it.
use crate::{Error, Result};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use rand_core::CryptoRngCore;
use std::{net::IpAddr, time::Duration};
const SERVICE_TYPE: &str = "_ratatoskr._tcp.local.";
#[derive(Clone, Debug)]
pub struct LanAnnouncement {
    instance: String,
    host: String,
    port: u16,
}
impl LanAnnouncement {
    /// Fresh, opaque service/host names. No caller-supplied space, principal, credential,
    /// capability list or human hostname can be copied into announcement fields.
    pub fn new(port: u16, rng: &mut dyn CryptoRngCore) -> Result<Self> {
        if port == 0 {
            return Err(Error::malformed("LAN sequencer port"));
        }
        let mut bytes = [0; 16];
        rng.try_fill_bytes(&mut bytes)
            .map_err(|_| Error::refused(rtk_types::Outcome::Failed, "discovery randomness"))?;
        use std::fmt::Write;
        let mut instance = String::from("rtk-");
        for byte in bytes {
            let _ = write!(instance, "{byte:02x}");
        }
        let host = format!("{instance}.local.");
        Ok(Self {
            instance,
            host,
            port,
        })
    }
    pub fn fullname(&self) -> String {
        format!("{}.{}", self.instance, SERVICE_TYPE)
    }
    pub fn service_info(&self) -> Result<ServiceInfo> {
        ServiceInfo::new(
            SERVICE_TYPE,
            &self.instance,
            &self.host,
            "",
            self.port,
            &[("protocol", "rtk/1")][..],
        )
        .map(|info| info.enable_addr_auto())
        .map_err(|_| Error::malformed("mDNS service"))
    }
}
#[derive(Clone, Debug)]
pub struct LanService {
    pub fullname: String,
    pub addresses: Vec<IpAddr>,
    pub port: u16,
}
impl LanService {
    pub const fn authenticated(&self) -> bool {
        false
    }

    /// Connect discovery routing to the SDK's normal sequencer/delivery driver. The peer's
    /// name, trust roots, client identity and address grants are provisioned independently;
    /// no multicast field can supply or widen them. Authentication includes mutual TLS and
    /// the SDK's device-certified session proof with a TLS exporter binding.
    pub async fn connect(
        &self,
        endpoint: rtk_sdk::Endpoint,
        peer: LanPeer,
        clock: std::sync::Arc<dyn rtk_env::Clock>,
    ) -> Result<rtk_sdk::BrokerClient> {
        if self.port == 0
            || self.port != peer.destination.port()
            || self.addresses.is_empty()
            || self.addresses.len() > 32
            || peer.destination.protocol() != rtk_net::Protocol::Wss
        {
            return Err(Error::malformed("LAN sequencer route"));
        }
        // Validate every discovered address against the existing operator policy before
        // installing this bounded resolution result. Never auto-allow an mDNS address.
        peer.policy
            .validate(peer.destination.clone(), &self.addresses)
            .map_err(lan_error)?;
        let tls = rtk_net::tls::ClientTls::new(peer.roots, None, Some(&peer.identity), clock)
            .map_err(lan_error)?;
        let dns = std::sync::Arc::new(LanResolution {
            host: peer.destination.host().to_owned(),
            addresses: self.addresses.clone(),
        });
        let network = rtk_net::Network::new(peer.policy, dns, tls);
        let client = rtk_sdk::BrokerClient::start_bootstrap(
            endpoint.clone(),
            rtk_sdk::WssConnector::new(
                network,
                peer.destination,
                rtk_net::Limits {
                    request_bytes: rtk_proto::MAX_FRAME_LEN,
                    response_bytes: rtk_proto::MAX_FRAME_LEN,
                    ..Default::default()
                },
            ),
        );
        client
            .connected(Duration::from_secs(10))
            .await
            .map_err(lan_error)?;
        for space in endpoint.spaces().await.map_err(lan_error)? {
            endpoint
                .publish_space(&client, space)
                .await
                .map_err(lan_error)?;
        }
        client.flush();
        Ok(client)
    }
}

/// Authenticated configuration supplied by enrollment/operator policy, never by mDNS.
pub struct LanPeer {
    pub destination: rtk_net::Destination,
    pub roots: rtk_net::tls::TrustRoots,
    pub identity: rtk_net::tls::TlsIdentity,
    pub policy: rtk_net::NetworkPolicy,
}

struct LanResolution {
    host: String,
    addresses: Vec<IpAddr>,
}
impl rtk_net::Dns for LanResolution {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = std::result::Result<Vec<IpAddr>, rtk_net::Error>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if host != self.host {
                return Err(rtk_net::Error::new(rtk_net::ErrorKind::Dns));
            }
            Ok(self.addresses.clone())
        })
    }
}
fn lan_error(error: impl rtk_types::HasOutcome) -> Error {
    Error::refused(error.outcome(), "LAN authenticated sequencing")
}
pub struct LanDiscovery {
    daemon: ServiceDaemon,
    events: Option<mdns_sd::Receiver<ServiceEvent>>,
    stopped: bool,
    announced: Option<String>,
}
impl LanDiscovery {
    pub fn new() -> Result<Self> {
        let daemon = ServiceDaemon::new().map_err(|_| Error::absent("mDNS sockets"))?;
        let events = match daemon.browse(SERVICE_TYPE) {
            Ok(events) => events,
            Err(_) => {
                if let Ok(stopped) = daemon.shutdown() {
                    let _ = stopped.recv_timeout(Duration::from_secs(3));
                }
                return Err(Error::absent("mDNS browse"));
            }
        };
        Ok(Self {
            daemon,
            events: Some(events),
            stopped: false,
            announced: None,
        })
    }
    /// One local sequencer per owner. Shutdown withdraws it before stopping the daemon.
    pub fn announce(&mut self, announcement: &LanAnnouncement) -> Result<()> {
        if self.announced.is_some() {
            return Err(Error::refused(
                rtk_types::Outcome::Overloaded,
                "one local sequencer per discovery owner",
            ));
        }
        self.daemon
            .register(announcement.service_info()?)
            .map_err(|_| {
                Error::refused(rtk_types::Outcome::TargetUnavailable, "mDNS registration")
            })?;
        self.announced = Some(announcement.fullname());
        Ok(())
    }
    /// One bounded wait for one discovery event. Non-resolved/foreign records return None.
    /// Callers own cache bounds and expiry; no permanent discovery polling task is spawned here.
    pub fn next(&self, timeout: Duration) -> Result<Option<LanService>> {
        if timeout > Duration::from_secs(30) {
            return Err(Error::malformed("mDNS wait bound"));
        }
        let events = self.events.as_ref().ok_or_else(|| {
            Error::refused(rtk_types::Outcome::TargetUnavailable, "mDNS daemon stopped")
        })?;
        let event = match events.recv_timeout(timeout) {
            Ok(e) => e,
            Err(_) if events.is_disconnected() => {
                return Err(Error::refused(
                    rtk_types::Outcome::TargetUnavailable,
                    "mDNS daemon stopped",
                ));
            }
            Err(_) => return Ok(None),
        };
        let ServiceEvent::ServiceResolved(info) = event else {
            return Ok(None);
        };
        if info.get_type() != SERVICE_TYPE
            || info.get_property_val_str("protocol") != Some("rtk/1")
            || info.get_fullname().len() > 255
            || info.get_port() == 0
            || info.get_addresses().len() > 32
        {
            return Ok(None);
        }
        Ok(Some(LanService {
            fullname: info.get_fullname().into(),
            addresses: info.get_addresses().iter().copied().collect(),
            port: info.get_port(),
        }))
    }
    pub fn shutdown(mut self) -> Result<()> {
        self.stop()
    }
    fn stop(&mut self) -> Result<()> {
        if !self.stopped {
            // mdns-sd can block on its bounded browse sender. Disconnect the receiver before
            // waiting for shutdown so a caller that stopped consuming cannot strand its thread.
            drop(self.events.take());
            let withdraw = if let Some(name) = self.announced.take() {
                self.daemon
                    .unregister(&name)
                    .map_err(|_| Error::refused(rtk_types::Outcome::Failed, "mDNS withdrawal"))
                    .and_then(|ack| {
                        ack.recv_timeout(Duration::from_secs(3))
                            .map(|_| ())
                            .map_err(|_| {
                                Error::refused(rtk_types::Outcome::TimedOut, "mDNS withdrawal")
                            })
                    })
            } else {
                Ok(())
            };
            let browse = self
                .daemon
                .stop_browse(SERVICE_TYPE)
                .map_err(|_| Error::refused(rtk_types::Outcome::Failed, "stop mDNS browse"));
            let stopped = self
                .daemon
                .shutdown()
                .map_err(|_| Error::refused(rtk_types::Outcome::Failed, "mDNS shutdown"))
                .and_then(|ack| {
                    ack.recv_timeout(Duration::from_secs(3))
                        .map(|_| ())
                        .map_err(|_| Error::refused(rtk_types::Outcome::TimedOut, "mDNS shutdown"))
                });
            self.stopped = stopped.is_ok();
            stopped?;
            withdraw?;
            browse?;
        }
        Ok(())
    }
}
impl Drop for LanDiscovery {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
