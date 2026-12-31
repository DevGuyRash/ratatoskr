//! The HTTPS listener of a process that takes requests from outside the host (PRD §17.3 I-1,
//! §7.6 witnesses): TLS 1.3 ends here, in the process that reads the request, so whatever carries
//! the connection to it sees only its server name, addresses and sizes.
use crate::{Error, Result};
use axum::Router;
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{net::TcpListener, task::JoinSet};
use tokio_rustls::rustls;
use tokio_util::sync::CancellationToken;

/// Connections served at once; more wait in the listener's own queue.
const CONNECTIONS: usize = 32;

/// Where an operator lets this process listen, and the certificate it presents. The certificate is
/// for a name the operator controls: the host of a broker could obtain one for a name of its own
/// (PRD §17.3 I-1).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerConfig {
    pub listen: SocketAddr,
    /// The certificate chain and its PKCS#8 key, in PEM. The key file must be the process's own.
    pub certificate: PathBuf,
    pub key: PathBuf,
}
impl ListenerConfig {
    /// Read the certificate as it is now. A renewed certificate is presented to the next
    /// connection once the caller installs it.
    pub(crate) fn tls(&self) -> Result<Arc<rustls::ServerConfig>> {
        let identity = rtk_net::tls::TlsIdentity::from_files(&self.certificate, &self.key)?;
        rtk_net::tls::server_config(&identity, None, Arc::new(rtk_env::SystemClock)).map_err(
            |error| {
                Error::refused(
                    rtk_types::HasOutcome::outcome(&error),
                    "listener certificate",
                )
            },
        )
    }
}
/// The address a request's connection came from.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(
    not(feature = "notify"),
    allow(
        dead_code,
        reason = "only the listeners that judge their callers read it, and those come with `notify`"
    )
)]
pub(crate) struct Caller(pub std::net::IpAddr);

/// The addresses that call one listener, by what a verifier found of their signatures (PRD §17.3).
/// An address that keeps presenting signatures nobody made is not judged for a while. One that has
/// delivered something authentic always is, and so is this machine's own: a tunnel ends there, and
/// it says nothing of who is behind it.
#[cfg(all(any(unix, windows), feature = "notify"))]
#[derive(Default)]
pub(crate) struct Callers(std::sync::Mutex<std::collections::BTreeMap<std::net::IpAddr, Known>>);
#[cfg(all(any(unix, windows), feature = "notify"))]
struct Known {
    authentic: bool,
    failures: u32,
    since: tokio::time::Instant,
}
#[cfg(all(any(unix, windows), feature = "notify"))]
impl Callers {
    const FAILURES: u32 = 10;
    const WINDOW: Duration = Duration::from_mins(10);
    /// Addresses remembered at once.
    const REMEMBERED: usize = 4096;

    /// The addresses one caller has at its disposal: an IPv6 host usually has a whole /64.
    fn network(address: std::net::IpAddr) -> std::net::IpAddr {
        match address {
            std::net::IpAddr::V6(address) if address.to_ipv4_mapped().is_none() => {
                std::net::Ipv6Addr::from_bits(address.to_bits() >> 64 << 64).into()
            }
            address => address,
        }
    }
    pub(crate) fn judged(&self, caller: Caller) -> bool {
        let known = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        caller.0.is_loopback()
            || known.get(&Self::network(caller.0)).is_none_or(|known| {
                known.authentic
                    || known.failures < Self::FAILURES
                    || known.since.elapsed() >= Self::WINDOW
            })
    }
    pub(crate) fn found(&self, caller: Caller, authentic: bool) {
        let mut known = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let address = Self::network(caller.0);
        if known.len() >= Self::REMEMBERED && !known.contains_key(&address) {
            // Whoever has gone quiet is forgotten first, and never one that proved itself.
            known.retain(|_, known| known.authentic || known.since.elapsed() < Self::WINDOW);
            if known.len() >= Self::REMEMBERED {
                return;
            }
        }
        let known = known.entry(address).or_insert_with(|| Known {
            authentic: false,
            failures: 0,
            since: tokio::time::Instant::now(),
        });
        if known.since.elapsed() >= Self::WINDOW {
            known.failures = 0;
            known.since = tokio::time::Instant::now();
        }
        known.authentic |= authentic;
        known.failures += u32::from(!authentic);
    }
}

/// Serve `router` until `cancel`. `tls` gives the configuration each connection is accepted with.
pub(crate) async fn serve(
    listener: TcpListener,
    tls: impl Fn() -> Arc<rustls::ServerConfig>,
    router: Router,
    cancel: CancellationToken,
) -> Result<()> {
    // Cover upgrades, framework rejections and unknown routes as well as successful replies.
    let router = router.layer(axum::middleware::map_response(
        |mut response: axum::response::Response| async move {
            rtk_net::tls::insert_hsts(response.headers_mut());
            response
        },
    ));
    rtk_env::log::note!(
        Debug,
        rtk_env::log::Step::Network,
        "HTTPS listener applies strict transport security to every route"
    );
    let mut tasks = JoinSet::new();
    let result = loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break Ok(()),
            Some(result) = tasks.join_next(), if !tasks.is_empty() => { if result.is_err() { break Err(Error::refused(Outcome::Failed, "HTTPS connection task")); } },
            accepted = listener.accept(), if tasks.len() < CONNECTIONS => {
                let (stream, peer) = match accepted { Ok(value) => value, Err(error) => break Err(error.into()) };
                let tls = tokio_rustls::TlsAcceptor::from(tls()); let router = router.clone().layer(axum::Extension(Caller(peer.ip()))); let cancel = cancel.clone();
                tasks.spawn(async move {
                    let connection = async {
                        let stream = match tokio::time::timeout(Duration::from_secs(5), tls.accept(stream)).await { Ok(Ok(stream)) => stream, _ => return };
                        let mut builder = hyper::server::conn::http1::Builder::new();
                        builder.timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(Duration::from_secs(10)).max_buf_size(32 * 1024);
                        let _ = builder.serve_connection(hyper_util::rt::TokioIo::new(stream), hyper_util::service::TowerToHyperService::new(router)).with_upgrades().await;
                    };
                    // HTTP state is discarded on cancellation/deadline, never resumed in place. A
                    // connection its handler upgraded is the handler's from then on.
                    tokio::select! { _ = cancel.cancelled() => {}, _ = tokio::time::timeout(Duration::from_secs(30), connection) => {} }
                });
            },
        }
    };
    cancel.cancel();
    tasks.shutdown().await;
    result
}

#[cfg(all(test, any(unix, windows), feature = "notify"))]
mod tests {
    use super::{Caller, Callers};
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn an_address_that_only_forges_is_not_judged_for_a_while_and_a_provider_always_is() {
        let callers = Callers::default();
        let at = |address: &str| Caller(address.parse().unwrap());
        let (provider, stranger) = (at("203.0.113.7"), at("2001:db8::1"));
        callers.found(provider, true);
        for _ in 0..Callers::FAILURES {
            assert!(callers.judged(stranger));
            for caller in [provider, stranger, at("127.0.0.1")] {
                callers.found(caller, false);
            }
        }
        assert!(!callers.judged(stranger));
        assert!(!callers.judged(at("2001:db8::ffff")), "the same network");
        assert!(callers.judged(at("2001:db8:0:1::1")), "another one");
        assert!(callers.judged(provider) && callers.judged(at("127.0.0.1")));
        tokio::time::advance(Duration::from_mins(11)).await;
        assert!(callers.judged(stranger));
        callers.found(stranger, false);
        assert!(callers.judged(stranger), "counted afresh");
    }
}
