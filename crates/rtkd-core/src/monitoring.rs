//! Continuous direct-witness and operator monitoring (PRD §3.8, §7.6–§7.7).
use crate::{Error, Result};
use rtk_env::log::{Step, note};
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

pub(crate) const FILE: &str = "monitoring.rce";

pub(crate) fn load(directory: &Path) -> Result<Option<MonitoringConfiguration>> {
    let path = directory.join(FILE);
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

impl MonitoringConfiguration {
    /// The network the monitor may use: the broker, the witnesses and the release log, with
    /// their provisioned certificates and addresses. Refuses a configuration it cannot run on.
    pub(crate) fn network(&self) -> Result<rtk_net::Network> {
        self.kt.witnesses.validate_log().map_err(domain)?;
        let mut endpoints = vec![self.broker.clone()];
        // A member-operated log has no witness to reach (§7.6).
        if !self.kt.witnesses.is_member_operated() {
            endpoints.extend(
                self.kt
                    .witnesses
                    .witnesses
                    .iter()
                    .map(|w| w.cosigning_endpoint.clone()),
            );
        }
        if let Some((_, endpoint)) = &self.release {
            endpoints.push(endpoint.clone());
        }
        let internal = self
            .internal_destinations
            .iter()
            .map(|destination| (destination.origin.clone(), destination.addresses.clone()))
            .collect::<Vec<_>>();
        rtk_net::Network::https(
            &endpoints,
            &self.ca,
            &internal,
            Arc::new(rtk_env::SystemClock),
        )
        .map_err(domain)
    }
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
        state: &Path,
    ) -> Result<Self> {
        let network = config.network()?;
        let channel = if config.release.is_some() {
            crate::service::monitor_channel(state)?
        } else {
            None
        };
        Ok(Self::start_with(endpoint, config, channel, network))
    }

    /// [`Self::start`] over a network that is already made.
    pub(crate) fn start_with(
        endpoint: rtk_sdk::Endpoint,
        config: MonitoringConfiguration,
        channel: Option<rtk_kt::channel::MonitorChannel>,
        network: rtk_net::Network,
    ) -> Self {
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
                    .refresh_transparency_with_channel(
                        &network,
                        config.broker.trim_end_matches('/'),
                        config.release.clone(),
                        channel.clone(),
                    )
                    .await;
                if let Err(error) = cycle {
                    note!(
                        Warn,
                        Step::Maintenance,
                        "key transparency not refreshed; tried again in a minute",
                        outcome = error.outcome()
                    );
                }
                observed.send_replace(true);
            }
        });
        Self {
            stop,
            first,
            tasks,
            kt,
        }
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
