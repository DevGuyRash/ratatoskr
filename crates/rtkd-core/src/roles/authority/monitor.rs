//! The external-key status monitor's polling owner (PRD §4.11; spec 02 §3.6).
//!
//! The authority polls the sources every registered binding names, at least as often as §3.9
//! requires, and records a signed high-water mark for each success. A fault in one binding — an
//! unreachable source, a malformed document, a damaged record — is logged, backs that binding off
//! and leaves every other binding polled on schedule. Nothing here is persisted: the library's
//! schedule is, and a restart only forgets which sources were failing.
use crate::{Error, Result};
use rtk_authority::{Authority, MonitorPage};
use rtk_crypto::FileKeyStore;
use rtk_env::Clock;
use rtk_env::log::{Step, note};
use rtk_proto::ControllerKeyId;
use rtk_store::{JournalApplier, JournalStore};
use rtk_types::{DurationMs, HasOutcome, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    net::IpAddr,
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// Polling intervals are hours; a coarse tick keeps an idle authority from rereading its index.
const TICK: Duration = Duration::from_secs(5);
const PAGE: usize = 128;
/// Concurrent polls. Each is bounded by `rtk-net`'s size and time caps.
const CONCURRENT_POLLS: usize = 4;
const FIRST_RETRY: DurationMs = DurationMs::from_secs(60);
const LAST_RETRY: DurationMs = DurationMs::from_hours(1);

type Target = (PrincipalId, ControllerKeyId);

/// Optional operator file `monitor-network.rce`. Without it status sources are fetched over TLS
/// against the public roots. An agent request never supplies a network policy.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityMonitorNetwork {
    /// DER certificate of the private CA that signs the sources' certificates.
    pub ca: Vec<u8>,
    /// Sources on internal addresses: the exact HTTPS origin and the addresses it may resolve to.
    pub internal: Vec<InternalSource>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InternalSource {
    pub origin: String,
    pub addresses: Vec<IpAddr>,
}

pub(crate) const FILE: &str = "monitor-network.rce";

pub(crate) fn network(directory: &Path) -> Result<rtk_net::Network> {
    let path = directory.join(FILE);
    let configuration = match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() && metadata.len() <= 64 * 1024 => Some(
            rtk_codec::from_slice_with_limits::<AuthorityMonitorNetwork>(
                &std::fs::read(path)?,
                rtk_codec::Limits {
                    max_size: 64 * 1024,
                    max_depth: 16,
                    max_seq_len: 4096,
                },
            )
            .map_err(domain)?,
        ),
        Ok(_) => return Err(Error::malformed("authority monitor network file")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let mut policy = rtk_net::NetworkPolicy::default();
    let roots = match configuration {
        None => rtk_net::tls::TrustRoots::Public,
        Some(configuration) => {
            if configuration.internal.is_empty() || configuration.internal.len() > 8 {
                return Err(Error::malformed("authority monitor internal sources"));
            }
            for source in configuration.internal {
                let destination = rtk_net::Destination::parse(&source.origin).map_err(domain)?;
                if destination.protocol() != rtk_net::Protocol::Https
                    || source.addresses.is_empty()
                    || source.addresses.len() > 16
                {
                    return Err(Error::malformed("authority monitor internal source"));
                }
                policy
                    .allowed_ports
                    .insert((destination.protocol(), destination.port()));
                policy
                    .internal_destinations
                    .push(rtk_net::InternalDestination {
                        origin: destination.origin().clone(),
                        addresses: source.addresses.into_iter().collect(),
                    });
            }
            rtk_net::tls::TrustRoots::Private(vec![configuration.ca.into()])
        }
    };
    Ok(rtk_net::Network::new(
        policy,
        Arc::new(rtk_net::SystemDns::new().map_err(domain)?),
        rtk_net::tls::ClientTls::new(roots, None, None, Arc::new(rtk_env::SystemClock))
            .map_err(domain)?,
    ))
}

fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "authority monitor")
}

struct Backoff {
    failures: u32,
    retry_at: Timestamp,
}
impl Backoff {
    fn after(previous: Option<&Self>, now: Timestamp) -> Self {
        let failures = previous.map_or(1, |previous| previous.failures.saturating_add(1));
        let delay = FIRST_RETRY
            .as_millis()
            .saturating_mul(1 << failures.saturating_sub(1).min(16))
            .min(LAST_RETRY.as_millis());
        Self {
            failures,
            retry_at: now.saturating_add(DurationMs::from_millis(delay)),
        }
    }
}

/// Poll due bindings until cancelled. Returns only on cancellation: no item's fault ends it.
pub(super) async fn drive<P, J>(
    service: Arc<Authority<P, J, FileKeyStore>>,
    network: Arc<rtk_net::Network>,
    cancellation: CancellationToken,
) where
    P: JournalApplier + 'static,
    J: JournalStore + 'static,
{
    let clock = rtk_env::SystemClock;
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut polls: JoinSet<rtk_authority::Result<()>> = JoinSet::new();
    let mut running: BTreeMap<tokio::task::Id, Target> = BTreeMap::new();
    let mut backoff: BTreeMap<Target, Backoff> = BTreeMap::new();
    let mut cursor = 0;
    let mut skipped = 0;
    let mut queue: VecDeque<Target> = VecDeque::new();
    loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            Some(done) = polls.join_next_with_id(), if !polls.is_empty() => {
                let (id, outcome) = match done {
                    Ok((id, result)) => (id, result.err().map(|error| error.outcome())),
                    Err(error) => (error.id(), Some(Outcome::Failed)),
                };
                let Some(target) = running.remove(&id) else { continue };
                match outcome {
                    None => { backoff.remove(&target); }
                    Some(outcome) => {
                        let next = Backoff::after(backoff.get(&target), clock.now());
                        note!(Warn, Step::Policy, "a status poll of the authority failed", failures = next.failures, retry_at = next.retry_at, outcome);
                        backoff.insert(target, next);
                    }
                }
            },
            _ = tick.tick(), if !service.is_fail_closed() => {
                // Read another page only while the queue has room, so a backlog applies
                // backpressure instead of growing.
                if queue.len() < PAGE {
                    let page = match service.monitor_page(cursor, PAGE).await {
                        Ok(page) => page,
                        Err(error) => {
                            note!(Warn, Step::Policy, "a page of the authority's monitored bindings was not read; tried again next tick", outcome = error.outcome());
                            continue;
                        }
                    };
                    let MonitorPage { next_cursor, due, skipped: now_skipped } = page;
                    cursor = next_cursor;
                    if now_skipped != skipped {
                        skipped = now_skipped;
                        note!(Warn, Step::Policy, "the authority's monitor skips registrations it cannot read", skipped);
                    }
                    for target in due {
                        if !queue.contains(&target) && !running.values().any(|active| *active == target) {
                            queue.push_back(target);
                        }
                    }
                }
                // Due bindings wait their turn in the order they became due, so a binding that
                // is polled often can never keep another from its slot.
                let now = clock.now();
                while polls.len() < CONCURRENT_POLLS {
                    let Some(target) = queue.pop_front() else { break };
                    if backoff.get(&target).is_some_and(|held| now < held.retry_at) {
                        continue;
                    }
                    let (service, network) = (service.clone(), network.clone());
                    let task = polls.spawn(async move {
                        service.poll_external_key(target.0, target.1, &network).await.map(drop)
                    });
                    running.insert(task.id(), target);
                }
            },
        }
    }
    polls.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failing_source_backs_off_from_a_minute_to_an_hour() {
        let now = Timestamp::from_millis(1_000);
        let mut held = Backoff::after(None, now);
        let mut delays = vec![held.retry_at.saturating_since(now).as_millis()];
        for _ in 0..8 {
            held = Backoff::after(Some(&held), now);
            delays.push(held.retry_at.saturating_since(now).as_millis());
        }
        assert_eq!(delays[..3], [60_000, 120_000, 240_000]);
        assert!(delays.iter().all(|delay| *delay <= 3_600_000));
        assert_eq!(delays.last(), Some(&3_600_000));
    }
}
