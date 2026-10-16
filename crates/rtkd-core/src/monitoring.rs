//! Continuous direct-witness and operator monitoring (PRD §3.8, §7.6–§7.7).
use crate::{Error, Result};
use rtk_types::HasOutcome;
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, path::Path, sync::Arc};
use tokio::{sync::watch, task::JoinSet};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MonitoringDestination {
    pub origin: String,
    pub addresses: Vec<IpAddr>,
}
/// Provisioned by the release channel or org, never by a broker response.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MonitoringConfiguration {
    pub kt: rtk_sdk::KtTrust,
    pub broker: String,
    pub release: Option<(rtk_kt::ReleaseTrust, String)>,
    pub ca: Vec<Vec<u8>>,
    pub internal_destinations: Vec<MonitoringDestination>,
}

pub(crate) fn load(directory: &Path) -> Result<Option<MonitoringConfiguration>> {
    let path = directory.join("monitoring.rce");
    match std::fs::metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(metadata) if metadata.len() > 256 * 1024 => {
            return Err(Error::malformed("monitoring configuration size"));
        }
        Ok(_) => {}
    }
    rtk_codec::from_slice_with_limits(
        &std::fs::read(path)?,
        rtk_codec::Limits {
            max_size: 256 * 1024,
            max_depth: 32,
            max_seq_len: 4096,
        },
    )
    .map(Some)
    .map_err(|_| Error::malformed("monitoring configuration"))
}

pub(crate) struct Monitor {
    stop: watch::Sender<bool>,
    tasks: JoinSet<()>,
}
impl Monitor {
    pub(crate) fn start(
        endpoint: rtk_sdk::Endpoint,
        config: MonitoringConfiguration,
    ) -> Result<Self> {
        config.kt.witnesses.validate().map_err(domain)?;
        let broker = rtk_net::Destination::parse(&config.broker).map_err(domain)?;
        if broker.protocol() != rtk_net::Protocol::Https
            || config.ca.len() > 8
            || config.internal_destinations.len() > 128
        {
            return Err(Error::malformed("monitoring destinations"));
        }
        let clock = Arc::new(rtk_env::SystemClock);
        let mut policy = rtk_net::NetworkPolicy::default();
        let mut endpoints = vec![config.broker.clone()];
        endpoints.extend(
            config
                .kt
                .witnesses
                .witnesses
                .iter()
                .map(|w| w.cosigning_endpoint.clone()),
        );
        if let Some((_, endpoint)) = &config.release {
            endpoints.push(endpoint.clone());
        }
        for endpoint in endpoints {
            let dest = rtk_net::Destination::parse(&endpoint).map_err(domain)?;
            if dest.protocol() != rtk_net::Protocol::Https {
                return Err(Error::malformed("monitoring HTTPS"));
            }
            policy
                .allowed_ports
                .insert((rtk_net::Protocol::Https, dest.port()));
        }
        for destination in config.internal_destinations {
            if destination.addresses.len() > 16 {
                return Err(Error::malformed("monitoring address allowlist"));
            }
            policy
                .internal_destinations
                .push(rtk_net::InternalDestination {
                    origin: rtk_net::Origin::parse(&destination.origin).map_err(domain)?,
                    addresses: destination.addresses.into_iter().collect(),
                });
        }
        let roots = if config.ca.is_empty() {
            rtk_net::tls::TrustRoots::Public
        } else {
            rtk_net::tls::TrustRoots::Private(config.ca.into_iter().map(Into::into).collect())
        };
        let network = rtk_net::Network::new(
            policy,
            Arc::new(rtk_net::SystemDns::new().map_err(domain)?),
            rtk_net::tls::ClientTls::new(roots, None, None, clock).map_err(domain)?,
        );
        let (stop, mut stopped) = watch::channel(false);
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    _ = stopped.changed() => break,
                    _ = interval.tick() => {},
                }
                // Finish each bounded cycle before stopping. Database jobs and HTTP requests
                // are owned by this future and observed before the task reports termination.
                let _ = endpoint
                    .refresh_transparency(
                        &network,
                        config.broker.trim_end_matches('/'),
                        config.release.clone(),
                    )
                    .await;
            }
        });
        Ok(Self { stop, tasks })
    }
    pub(crate) async fn shutdown(mut self) {
        self.stop.send_replace(true);
        while self.tasks.join_next().await.is_some() {}
    }
}
fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "transparency monitoring")
}
