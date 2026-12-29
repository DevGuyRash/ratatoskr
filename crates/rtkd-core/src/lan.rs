//! LAN direct (PRD §5.1): reaching the sequencer of a remote-broker provision on the local
//! network, over mutually authenticated TLS, where mDNS says it is or where the operator said.
//!
//! `<state>/lan.json` is the operator's part. mDNS only supplies addresses to try: one is used
//! only inside a network the operator approved, and only once the sequencer there has proved the
//! name the provision pins under its CA. The broker's own key and the device's session proof
//! are then checked as on any other connection.
use crate::{Error, Result};
use rtk_net::tls::TlsIdentity;
use serde::Deserialize;
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg(feature = "lan")]
mod mdns;
#[cfg(feature = "lan")]
pub use mdns::{LanAnnouncement, LanDiscovery, LanService};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    /// The networks, as `address/prefix`, in which a discovered sequencer may be. Empty turns
    /// discovery off and leaves the addresses of the provision.
    #[serde(default)]
    networks: Vec<String>,
    /// This device's certificate chain and key (PEM), for a sequencer that admits only the
    /// clients of a CA. Relative paths are resolved against the state directory.
    #[serde(default)]
    client_certificate: Option<PathBuf>,
    #[serde(default)]
    client_key: Option<PathBuf>,
}

/// One approved network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Subnet {
    address: IpAddr,
    prefix: u32,
}

impl Subnet {
    fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = text.split_once('/')?;
        let address: IpAddr = address.parse().ok()?;
        let prefix: u32 = prefix.parse().ok()?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        (prefix > 0 && prefix <= width).then_some(Self { address, prefix })
    }

    #[cfg_attr(not(feature = "lan"), allow(dead_code))]
    fn contains(&self, candidate: IpAddr) -> bool {
        match (self.address, candidate) {
            (IpAddr::V4(network), IpAddr::V4(candidate)) => {
                (network.to_bits() ^ candidate.to_bits()) >> (32 - self.prefix) == 0
            }
            (IpAddr::V6(network), IpAddr::V6(candidate)) => {
                (network.to_bits() ^ candidate.to_bits()) >> (128 - self.prefix) == 0
            }
            _ => false,
        }
    }
}

/// The operator's LAN settings for the provisioned sequencer.
#[derive(Clone)]
pub(crate) struct Lan {
    networks: Vec<Subnet>,
    identity: Option<Arc<TlsIdentity>>,
}

impl Lan {
    pub(crate) fn discovers(&self) -> bool {
        !self.networks.is_empty()
    }

    /// `None` when the operator set nothing up for the LAN.
    pub(crate) fn load(state: &Path) -> Result<Option<Self>> {
        let bytes = match std::fs::read(state.join("lan.json")) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let configuration: Configuration =
            serde_json::from_slice(&bytes).map_err(|_| Error::malformed("LAN configuration"))?;
        let networks = configuration
            .networks
            .iter()
            .map(|text| Subnet::parse(text).ok_or_else(|| Error::malformed("LAN network")))
            .collect::<Result<Vec<_>>>()?;
        if !cfg!(feature = "lan") && !networks.is_empty() {
            return Err(Error::absent("LAN discovery"));
        }
        let identity = match (&configuration.client_certificate, &configuration.client_key) {
            (None, None) => None,
            (Some(certificate), Some(key)) => Some(Arc::new(
                TlsIdentity::from_files(&state.join(certificate), &state.join(key))
                    .map_err(|_| Error::malformed("LAN client certificate"))?,
            )),
            _ => {
                return Err(Error::malformed(
                    "a LAN client certificate and its key come together",
                ));
            }
        };
        Ok(Some(Self { networks, identity }))
    }

    pub(crate) fn identity(&self) -> Option<Arc<TlsIdentity>> {
        self.identity.clone()
    }

    #[cfg(feature = "lan")]
    fn approves(&self, address: IpAddr) -> bool {
        self.networks
            .iter()
            .any(|network| network.contains(address))
    }

    /// The addresses at which `destination`'s sequencer answers now and proves its name under
    /// `ca`: `None` when nothing announced does, within a bounded wait.
    #[cfg(feature = "lan")]
    pub(crate) async fn find(
        &self,
        destination: &rtk_net::Destination,
        ca: &[u8],
    ) -> Result<Option<Vec<IpAddr>>> {
        use std::time::{Duration, Instant};
        if self.networks.is_empty() {
            return Ok(None);
        }
        // Each announcement is tried once; the browse ends with the first that authenticates.
        const WAIT: Duration = Duration::from_secs(10);
        let port = destination.port();
        let (services, mut found) = tokio::sync::mpsc::channel(16);
        let browse = tokio::task::spawn_blocking(move || -> Result<()> {
            let discovery = LanDiscovery::new()?;
            let deadline = Instant::now() + WAIT;
            let mut seen = std::collections::BTreeSet::new();
            while Instant::now() < deadline && !services.is_closed() {
                if let Some(service) = discovery.next(Duration::from_millis(200))?
                    && service.port == port
                    && seen.len() < 64
                    && seen.insert((service.fullname, service.addresses.clone()))
                    && services.blocking_send(service.addresses).is_err()
                {
                    break;
                }
            }
            discovery.shutdown()
        });
        // One deadline for the browse and every probe: anybody on the network can announce.
        let deadline = tokio::time::Instant::now() + WAIT + Duration::from_secs(2);
        let mut route = None;
        while let Ok(Some(addresses)) = tokio::time::timeout_at(deadline, found.recv()).await {
            let approved: Vec<IpAddr> = addresses
                .into_iter()
                .filter(|address| self.approves(*address))
                .take(16)
                .collect();
            if !approved.is_empty()
                && tokio::time::timeout_at(deadline, self.answers(destination, ca, &approved))
                    .await
                    .unwrap_or(false)
            {
                route = Some(approved);
                break;
            }
        }
        drop(found);
        browse
            .await
            .map_err(|_| Error::refused(rtk_types::Outcome::Failed, "mDNS browse"))??;
        Ok(route)
    }

    #[cfg(not(feature = "lan"))]
    pub(crate) async fn find(
        &self,
        _: &rtk_net::Destination,
        _: &[u8],
    ) -> Result<Option<Vec<IpAddr>>> {
        Ok(None)
    }

    /// Whether the TLS peer at `addresses` holds the pinned name, and accepts this client.
    #[cfg(feature = "lan")]
    async fn answers(
        &self,
        destination: &rtk_net::Destination,
        ca: &[u8],
        addresses: &[IpAddr],
    ) -> bool {
        let probe = async {
            let https = destination.url().replacen("wss://", "https://", 1);
            let https = rtk_net::Destination::parse(&https).ok()?;
            let network = crate::endpoint::pinned_network(
                &https,
                ca.to_vec(),
                addresses.to_vec(),
                self.identity.as_deref(),
            )
            .ok()?;
            network
                .connect_https(
                    https,
                    rtk_net::Limits {
                        absolute: rtk_types::DurationMs::from_secs(3),
                        connect_tls: rtk_types::DurationMs::from_secs(3),
                        ..Default::default()
                    },
                    rtk_net::SendProgress::default(),
                )
                .await
                .ok()
        };
        probe.await.is_some()
    }
}

/// Announces one sequencer for as long as it lives. mDNS says only that a Ratatoskr sequencer
/// is present and how to reach it, never a space or a principal (P14).
#[cfg(feature = "lan")]
pub struct Announced(Option<LanDiscovery>);

#[cfg(feature = "lan")]
impl Announced {
    pub fn start(port: u16) -> Result<Self> {
        let mut discovery = LanDiscovery::announcer()?;
        discovery.announce(&LanAnnouncement::new(port, &mut rtk_crypto::OsRng)?)?;
        Ok(Self(Some(discovery)))
    }

    /// Say goodbye, so that no client tries a sequencer that is gone.
    pub async fn withdraw(mut self) -> Result<()> {
        let Some(discovery) = self.0.take() else {
            return Ok(());
        };
        tokio::task::spawn_blocking(move || discovery.shutdown())
            .await
            .map_err(|_| Error::refused(rtk_types::Outcome::Failed, "mDNS withdrawal"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_network_contains_exactly_its_own_addresses() {
        let home = Subnet::parse("192.168.10.0/23").unwrap();
        for (address, inside) in [
            ("192.168.10.1", true),
            ("192.168.11.254", true),
            ("192.168.12.1", false),
            ("10.0.0.1", false),
            ("::ffff:192.168.10.1", false),
        ] {
            assert_eq!(home.contains(address.parse().unwrap()), inside, "{address}");
        }
        let local = Subnet::parse("fd00:1::/64").unwrap();
        assert!(local.contains("fd00:1::5".parse().unwrap()));
        assert!(!local.contains("fd00:2::5".parse().unwrap()));
        assert!(
            Subnet::parse("10.0.0.7/32")
                .unwrap()
                .contains("10.0.0.7".parse().unwrap())
        );
        // Nobody approves every address by accident.
        for refused in ["0.0.0.0/0", "10.0.0.0/33", "10.0.0.0", "lan/24", "::/0"] {
            assert_eq!(Subnet::parse(refused), None, "{refused}");
        }
    }
}
