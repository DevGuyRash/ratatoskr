//! mDNS announcement and discovery of sequencers (§5.1). What it finds is untrusted routing
//! information: [`super::Lan::find`] authenticates the sequencer behind it.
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
/// Where something that says it is a sequencer answers. Nothing here is authenticated.
#[derive(Clone, Debug)]
pub struct LanService {
    pub fullname: String,
    pub addresses: Vec<IpAddr>,
    pub port: u16,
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
    /// An owner that only announces. It must not browse: the mDNS thread waits for whoever
    /// browses to take each result, and answers nobody while it waits.
    pub fn announcer() -> Result<Self> {
        Ok(Self {
            daemon: ServiceDaemon::new().map_err(|_| Error::absent("mDNS sockets"))?,
            events: None,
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
            let browsing = self.events.take().is_some();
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
            let browse = if browsing {
                self.daemon
                    .stop_browse(SERVICE_TYPE)
                    .map_err(|_| Error::refused(rtk_types::Outcome::Failed, "stop mDNS browse"))
            } else {
                Ok(())
            };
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
