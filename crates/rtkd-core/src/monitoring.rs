//! Continuous direct-witness and operator monitoring (PRD §3.8, §7.6–§7.7).
use crate::{Error, Result};
use rtk_types::HasOutcome;
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, path::Path};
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
    /// Whether the first cycle has ended.
    first: watch::Receiver<bool>,
    tasks: JoinSet<()>,
    /// The provisioned network and broker that the monitor reads key transparency through; other
    /// readers of a peer's lookup use the same (§7.6).
    kt: rtk_sdk::KtSource,
}
impl Monitor {
    pub(crate) fn start(
        endpoint: rtk_sdk::Endpoint,
        config: MonitoringConfiguration,
    ) -> Result<Self> {
        let roots = if config.ca.is_empty() {
            rtk_net::tls::TrustRoots::Public
        } else {
            rtk_net::tls::TrustRoots::Private(config.ca.iter().cloned().map(Into::into).collect())
        };
        Self::start_with(endpoint, config, roots)
    }

    /// [`Self::start`] with certificate roots other than the ones `config` lists.
    pub(crate) fn start_with(
        endpoint: rtk_sdk::Endpoint,
        config: MonitoringConfiguration,
        roots: rtk_net::tls::TrustRoots,
    ) -> Result<Self> {
        config.kt.witnesses.validate_log().map_err(domain)?;
        if config.ca.len() > 8 || config.internal_destinations.len() > 128 {
            return Err(Error::malformed("monitoring destinations"));
        }
        let mut endpoints = vec![config.broker.clone()];
        // A member-operated log has no witness to reach (§7.6).
        if !config.kt.witnesses.is_member_operated() {
            endpoints.extend(
                config
                    .kt
                    .witnesses
                    .witnesses
                    .iter()
                    .map(|w| w.cosigning_endpoint.clone()),
            );
        }
        if let Some((_, endpoint)) = &config.release {
            endpoints.push(endpoint.clone());
        }
        let destinations = endpoints
            .iter()
            .map(|endpoint| {
                let destination = rtk_net::Destination::parse(endpoint).map_err(domain)?;
                if destination.protocol() != rtk_net::Protocol::Https {
                    return Err(Error::malformed("monitoring destination"));
                }
                let addresses = config
                    .internal_destinations
                    .iter()
                    .find(|internal| {
                        internal.origin.trim_end_matches('/') == destination.origin().as_str()
                    })
                    .map(|internal| internal.addresses.clone())
                    .unwrap_or_default();
                Ok((destination, addresses))
            })
            .collect::<Result<Vec<_>>>()?;
        let network = crate::endpoint::provisioned_network(&destinations, roots, None)?;
        let kt = rtk_sdk::KtSource {
            network: network.clone(),
            broker: config.broker.trim_end_matches('/').to_owned(),
        };
        let (stop, mut stopped) = watch::channel(false);
        let (observed, first) = watch::channel(false);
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
                let cycle = endpoint
                    .refresh_transparency(
                        &network,
                        config.broker.trim_end_matches('/'),
                        config.release.clone(),
                    )
                    .await;
                if let Err(error) = cycle {
                    tracing::debug!(outcome = %error.outcome(), "key transparency not refreshed");
                }
                observed.send_replace(true);
            }
        });
        Ok(Self {
            stop,
            first,
            tasks,
            kt,
        })
    }
    /// Wait until the first look at the log is over, whatever it showed.
    pub(crate) async fn observed(&self) {
        let _ = self.first.clone().wait_for(|done| *done).await;
    }
    pub(crate) fn kt_source(&self) -> rtk_sdk::KtSource {
        self.kt.clone()
    }
    pub(crate) async fn shutdown(mut self) {
        self.stop.send_replace(true);
        while self.tasks.join_next().await.is_some() {}
    }
}
fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "transparency monitoring")
}
