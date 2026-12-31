//! Witnessed KT inputs for explicit peering (§18.1). The operator pins the log and witness
//! policy independently of the peer. A peer supplies only checkpoints and consistency proofs.
//!
//! A head counts for an hour ([`KT_MAX_STALENESS`]), or as long as `[bounds]` says, so a running broker reads each one again from
//! the org's own public log ([`LogSource`], [`watch`]). It does not ask over the peer link, which
//! carries nothing without a current head, and whose other end may keep another log.
//!
//! [`KT_MAX_STALENESS`]: rtk_types::defaults::KT_MAX_STALENESS

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rtk_proto::BrokerId;
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::{OrgId, Outcome, Timestamp};
use serde::{Deserialize, Serialize};

use crate::{BrokerError, BrokerResult};

/// An org's witnessed KT checkpoint and the operator-pinned trust used to verify it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerKt {
    /// Pinned transparency-log origin.
    pub origin: String,
    /// Pinned log signing key.
    pub log_key: rtk_kt::TransparencyPublicKey,
    /// Independently configured witnesses and quorum.
    pub witnesses: rtk_kt::WitnessPolicy,
    /// The most recently obtained checkpoint, including actual witness cosignatures.
    pub checkpoint: rtk_kt::CheckpointNote,
    /// Where the org serves its log. `None`: whoever runs this broker brings each new head
    /// ([`crate::Broker::peer_checkpoint`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<LogSource>,
}

/// The public surface of a broker, where an org's log is read or a single conversation asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogSource {
    /// `https://host:port`, without a trailing slash.
    pub origin: String,
    /// The DER certificate authority of that listener. Empty: the public web roots.
    #[serde(with = "serde_bytes")]
    pub ca: Vec<u8>,
    /// The addresses of the host. Empty: those its name resolves to.
    pub addresses: Vec<IpAddr>,
}

/// The largest checkpoint or proof taken from a log.
const MAX_ANSWER: usize = 256 * 1024;

impl LogSource {
    /// The network that reaches this log and nothing else.
    pub(crate) fn network(&self, clock: Arc<dyn rtk_env::Clock>) -> BrokerResult<rtk_net::Network> {
        let unusable = |_| BrokerError::Config("unusable address of another server".into());
        let destination = rtk_net::Destination::parse(&self.origin).map_err(unusable)?;
        if destination.protocol() != rtk_net::Protocol::Https {
            return Err(BrokerError::Config(
                "another server is asked over https".into(),
            ));
        }
        let mut policy = rtk_net::NetworkPolicy::default();
        policy.allowed_ports.clear();
        policy
            .allowed_ports
            .insert((destination.protocol(), destination.port()));
        policy.allowed_origins.insert(destination.origin().clone());
        if !self.addresses.is_empty() {
            policy
                .internal_destinations
                .push(rtk_net::InternalDestination {
                    origin: destination.origin().clone(),
                    addresses: self.addresses.iter().copied().collect(),
                });
        }
        let roots = match self.ca.is_empty() {
            true => rtk_net::tls::TrustRoots::Public,
            false => rtk_net::tls::TrustRoots::Private(vec![self.ca.clone().into()]),
        };
        let tls = rtk_net::tls::ClientTls::new(roots, None, None, clock).map_err(unusable)?;
        let dns = LogDns {
            host: destination.host().to_owned(),
            addresses: self.addresses.clone(),
            others: rtk_net::SystemDns::new().map_err(unusable)?,
        };
        Ok(rtk_net::Network::new(policy, Arc::new(dns), tls))
    }

    /// Send `body` to `path` of this server. `None`: it answered that it has nothing there.
    pub(crate) async fn post(
        &self,
        network: &rtk_net::Network,
        path: &str,
        body: zeroize::Zeroizing<Vec<u8>>,
        limits: rtk_net::Limits,
    ) -> BrokerResult<Option<Vec<u8>>> {
        let unavailable = || BrokerError::refused(Outcome::TargetUnavailable);
        let destination = rtk_net::Destination::parse(&format!("{}{path}", self.origin))
            .map_err(|_| unavailable())?;
        let request = rtk_net::HttpRequest::new(http::Method::POST, destination, body);
        let answer = network
            .send(request, limits, rtk_net::SendProgress::default())
            .await
            .map_err(|_| unavailable())?;
        match answer.status {
            http::StatusCode::OK => Ok(Some(answer.body.to_vec())),
            http::StatusCode::NOT_FOUND => Ok(None),
            _ => Err(unavailable()),
        }
    }

    /// What the server of this log shows of its key changes, if it made any.
    async fn key_changes(
        &self,
        network: &rtk_net::Network,
    ) -> BrokerResult<Option<crate::KeyNews>> {
        match self.get(network, KEY_CHANGES, MAX_KEY_CHANGES).await? {
            Some(bytes) => Ok(Some(crate::KeyNews::decode(&bytes)?)),
            None => Ok(None),
        }
    }

    async fn read(&self, network: &rtk_net::Network, path: &str) -> BrokerResult<Vec<u8>> {
        self.get(network, path, MAX_ANSWER)
            .await?
            .ok_or_else(|| BrokerError::refused(Outcome::TargetUnavailable))
    }

    /// `None`: it answered that it has nothing there.
    async fn get(
        &self,
        network: &rtk_net::Network,
        path: &str,
        limit: usize,
    ) -> BrokerResult<Option<Vec<u8>>> {
        let unavailable = || BrokerError::refused(Outcome::TargetUnavailable);
        let destination = rtk_net::Destination::parse(&format!("{}{path}", self.origin))
            .map_err(|_| unavailable())?;
        let answer = network
            .send(
                rtk_net::HttpRequest::new(
                    http::Method::GET,
                    destination,
                    zeroize::Zeroizing::new(Vec::new()),
                ),
                rtk_net::Limits {
                    response_bytes: limit,
                    ..Default::default()
                },
                rtk_net::SendProgress::default(),
            )
            .await
            .map_err(|_| unavailable())?;
        match answer.status {
            http::StatusCode::OK => Ok(Some(answer.body.to_vec())),
            http::StatusCode::NOT_FOUND => Ok(None),
            _ => Err(unavailable()),
        }
    }

    /// The log's present head, with the proof that it extends `from`.
    pub(crate) async fn head_after(
        &self,
        network: &rtk_net::Network,
        from: &rtk_kt::LogHead,
    ) -> BrokerResult<(rtk_kt::CheckpointNote, Vec<u8>)> {
        let note = rtk_kt::CheckpointNote::from_note(self.read(network, CHECKPOINT).await?)
            .map_err(|error| BrokerError::from_outcome(&error))?;
        let proof = if note.head() == from {
            Vec::new()
        } else {
            let root = data_encoding::HEXLOWER.encode(&from.root);
            let path = format!("{CONSISTENCY}?size={}&root={root}", from.size);
            self.read(network, &path).await?
        };
        Ok((note, proof))
    }
}

const CHECKPOINT: &str = "/v1/kt/checkpoint";
const CONSISTENCY: &str = "/v1/kt/consistency";
/// The signed changes of the server's keys ([`crate::KeyNews`]). Nothing there where it never
/// changed them.
pub const KEY_CHANGES: &str = "/v1/kt/key-changes";
/// The largest answer to that.
pub const MAX_KEY_CHANGES: usize = 1024 * 1024;

/// The addresses a source gives for its host; every other name resolves as usual.
struct LogDns {
    host: String,
    addresses: Vec<IpAddr>,
    others: rtk_net::SystemDns,
}

impl rtk_net::Dns for LogDns {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, rtk_net::Error>> + Send + 'a>>
    {
        if host == self.host && !self.addresses.is_empty() {
            return Box::pin(std::future::ready(Ok(self.addresses.clone())));
        }
        self.others.resolve(host)
    }
}

/// How often a peer org's head is read: several tries fit into the time one counts for.
fn refresh(max_staleness: rtk_types::DurationMs) -> Duration {
    Duration::from_millis(max_staleness.as_millis() / 6)
}
/// How often while there is none that counts, and the peer carries nothing for it.
const RETRY: Duration = Duration::from_secs(15);

/// Keep the head of `org`'s log at `peer` current for as long as this broker runs.
pub(crate) async fn watch<P, J>(
    shared: Arc<crate::context::Shared<P, J>>,
    peer: BrokerId,
    org: OrgId,
    source: LogSource,
    network: rtk_net::Network,
) where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    loop {
        let read = async {
            let federation = shared
                .federation
                .as_ref()
                .ok_or_else(|| BrokerError::refused(Outcome::CapabilityAbsent))?;
            let (pinned, held) = federation.checkpoint_input(peer, org)?;
            let (note, proof) = source.head_after(&network, held.head()).await?;
            if note.verify_log_signature(&pinned.log_key).is_err()
                && let Some(news) = source.key_changes(&network).await?
            {
                federation.follow(&shared, news).await?;
            }
            take(&shared, peer, org, note, proof).await
        };
        let wait = tokio::select! {
            read = read => {
                if let Err(error) = read {
                    tracing::warn!(?peer, %org, %error, "the log of a peer's org was not read");
                }
                let trusted = shared
                    .federation
                    .as_ref()
                    .is_some_and(|federation| federation.require_trust(peer).is_ok());
                if trusted {
                    refresh(shared.bounds.kt_max_staleness())
                } else {
                    RETRY
                }
            }
            () = shared.cancel.cancelled() => return,
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = shared.cancel.cancelled() => return,
        }
    }
}

/// Take `checkpoint` as the head of `org`'s log at `peer`. The log key and witness policy remain
/// operator-pinned; a changed head needs a valid consistency proof.
pub(crate) async fn take<P, J>(
    shared: &Arc<crate::context::Shared<P, J>>,
    peer: BrokerId,
    org: OrgId,
    checkpoint: rtk_kt::CheckpointNote,
    consistency: Vec<u8>,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let federation = shared
        .federation
        .as_ref()
        .ok_or_else(|| BrokerError::refused(Outcome::CapabilityAbsent))?;
    let (mut input, old) = federation.checkpoint_input(peer, org)?;
    input.checkpoint = checkpoint;
    let previous = old.clone();
    let now = shared.now();
    let max_staleness = shared.bounds.kt_max_staleness();
    let fresh = crate::space::run_compute(shared, move || {
        input.verify(Some(&previous), &consistency, now, max_staleness)
    })
    .await?;
    federation.update_checkpoint(peer, org, &old, fresh)
}

impl PeerKt {
    /// The head this broker starts from. One that counts no longer is no reason not to start where
    /// the log can be read: the peer carries nothing until it was. A head that another key signed is
    /// refused all the same.
    pub(crate) fn starting(
        &self,
        now: Timestamp,
        max_staleness: rtk_types::DurationMs,
    ) -> BrokerResult<Option<rtk_kt::FreshHead>> {
        match self.verify(None, &[], now, max_staleness) {
            Ok(head) => Ok(Some(head)),
            Err(error)
                if self.source.is_some()
                    && rtk_types::HasOutcome::outcome(&error) == Outcome::PolicyInputStale =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) fn verify(
        &self,
        previous: Option<&rtk_kt::CheckpointNote>,
        consistency: &[u8],
        now: Timestamp,
        max_staleness: rtk_types::DurationMs,
    ) -> BrokerResult<rtk_kt::FreshHead> {
        self.witnesses
            .validate()
            .map_err(|error| BrokerError::from_outcome(&error))?;
        // A head from before the log's change of keys was checked when it was taken in. What it
        // says still binds, and the new key cannot have signed it.
        let previous = match previous {
            Some(old) if old.verify_log_signature(&self.log_key).is_err() => {
                let (old, new) = (old.head(), self.checkpoint.head());
                let stale = || BrokerError::refused(Outcome::PolicyInputStale);
                if old.origin != new.origin || old.size > new.size {
                    return Err(stale());
                }
                if old.size == new.size && old.root != new.root {
                    return Err(BrokerError::from_outcome(&rtk_kt::KtError::Contradicted));
                }
                rtk_kt::verify_consistency(old, new, consistency).map_err(|_| stale())?;
                None
            }
            held => held,
        };
        match rtk_kt::evaluate_freshness(
            &self.checkpoint,
            previous,
            consistency,
            &self.witnesses,
            now,
            max_staleness,
            &self.origin,
            &self.log_key,
        )
        .map_err(|error| BrokerError::from_outcome(&error))?
        {
            rtk_kt::KtFreshness::Fresh(head) => Ok(head),
            rtk_kt::KtFreshness::Contradicted { .. } => {
                Err(BrokerError::from_outcome(&rtk_kt::KtError::Contradicted))
            }
            _ => Err(BrokerError::refused(Outcome::PolicyInputStale)),
        }
    }
}
