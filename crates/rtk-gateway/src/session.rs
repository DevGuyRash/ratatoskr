//! The gateway's endpoint and its broker session: the same trust, start-up comparison and
//! continuous revocation, burn and key-transparency reads as any other member (PRD §4.6, §7.6,
//! §8.5), owned by the gateway's own process.
use crate::{Error, Result};
use rtk_sdk::services::{
    codec,
    crypto::{self, ComputePool, KeyClass, KeyStore, SigningKey, VerifyingKey},
    env::Clock,
    identity::OrgRoot,
    mls, net, policy,
    proto::Signed,
    store::EndpointStore,
    types::{Generation, HasOutcome, Outcome},
};
use rtk_sdk::{
    BrokerClient, Endpoint, EndpointConfig, KtTrust, StartupState, TrustAnchors, WssConnector,
    local_broker::TrustAnchor,
};
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, path::Path, sync::Arc, time::Duration};

const RELEASE_KEY: &str = "gateway-release-signer";
/// How long the first session may take to come up.
const CONNECT: Duration = Duration::from_secs(30);

/// What a new machine is given to reach and trust its organization's broker (PRD §17.5): the
/// file a member's daemon reads as `remote-broker.rce`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerProvision {
    /// Exact WSS endpoint, including `/v1/ws`.
    pub endpoint: String,
    /// DER of the listener's private CA; empty means the public web roots.
    pub ca: Vec<u8>,
    pub broker: VerifyingKey,
    pub anchor: TrustAnchor,
    /// Addresses the operator approved for exactly this origin; empty means public DNS.
    pub addresses: Vec<IpAddr>,
}

/// Everything this gateway trusts, read from the operator's provisioning.
pub(crate) struct Trust {
    provision: BrokerProvision,
    kt: KtTrust,
}

fn artifact<T: serde::de::DeserializeOwned>(path: &Path, what: &'static str) -> Result<T> {
    let bytes = std::fs::read(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            Error::new(Outcome::NotFound, what)
        } else {
            Error::new(Outcome::PolicyDenied, what)
        }
    })?;
    codec::from_slice_with_limits(
        &bytes,
        codec::Limits {
            max_size: 256 * 1024,
            max_depth: 32,
            max_seq_len: 65536,
        },
    )
    .map_err(|_| Error::new(Outcome::Malformed, what))
}

impl Trust {
    pub fn load(broker: &Path, kt: &Path) -> Result<Self> {
        let provision: BrokerProvision = artifact(broker, "broker provisioning file")?;
        let url = url::Url::parse(&provision.endpoint)
            .map_err(|_| Error::new(Outcome::Malformed, "broker endpoint"))?;
        if url.scheme() != "wss"
            || url.path() != "/v1/ws"
            || url.query().is_some()
            || provision.endpoint.len() > 2048
            || provision.addresses.len() > 16
        {
            return Err(Error::new(Outcome::Malformed, "broker endpoint"));
        }
        Ok(Self {
            provision,
            kt: artifact(kt, "key-transparency trust file")?,
        })
    }

    pub fn broker_key(&self) -> VerifyingKey {
        self.provision.broker
    }

    fn roots(&self) -> net::tls::TrustRoots {
        if self.provision.ca.is_empty() {
            net::tls::TrustRoots::Public
        } else {
            net::tls::TrustRoots::Private(vec![self.provision.ca.clone().into()])
        }
    }

    /// A network that reaches these exact origins and nothing else.
    fn network(
        &self,
        destinations: &[net::Destination],
        clock: Arc<dyn Clock>,
    ) -> Result<net::Network> {
        let own = net::Destination::parse(&self.provision.endpoint)
            .map_err(|e| Error::new(e.outcome(), "broker endpoint"))?;
        let mut policy = net::NetworkPolicy::default();
        policy.allowed_ports.clear();
        for destination in destinations {
            policy
                .allowed_ports
                .insert((destination.protocol(), destination.port()));
            policy.allowed_origins.insert(destination.origin().clone());
            if destination.host() == own.host()
                && destination.port() == own.port()
                && !self.provision.addresses.is_empty()
            {
                policy.internal_destinations.push(net::InternalDestination {
                    origin: destination.origin().clone(),
                    addresses: self.provision.addresses.iter().copied().collect(),
                });
            }
        }
        let tls = net::tls::ClientTls::new(self.roots(), None, None, clock)
            .map_err(|e| Error::new(e.outcome(), "broker TLS trust"))?;
        let system = net::SystemDns::new()
            .map_err(|e| Error::new(e.outcome(), "system resolver unavailable"))?;
        let dns: Arc<dyn net::Dns> = if self.provision.addresses.is_empty() {
            Arc::new(system)
        } else {
            Arc::new(PinnedDns {
                host: own.host().to_owned(),
                addresses: self.provision.addresses.clone(),
                others: system,
            })
        };
        Ok(net::Network::new(policy, dns, tls))
    }

    pub fn connector(&self, clock: Arc<dyn Clock>) -> Result<WssConnector> {
        let destination = net::Destination::parse(&self.provision.endpoint)
            .map_err(|e| Error::new(e.outcome(), "broker endpoint"))?;
        let network = self.network(std::slice::from_ref(&destination), clock)?;
        Ok(WssConnector::new(
            network,
            destination,
            net::Limits {
                request_bytes: rtk_sdk::services::proto::MAX_FRAME_LEN,
                response_bytes: rtk_sdk::services::proto::MAX_FRAME_LEN,
                ..Default::default()
            },
        ))
    }

    /// Where the gateway reads the broker's public log and operator statement, and asks the
    /// log's witnesses directly.
    pub fn observer(&self, clock: Arc<dyn Clock>) -> Result<rtk_sdk::KtSource> {
        let broker = self
            .provision
            .endpoint
            .strip_suffix("/v1/ws")
            .and_then(|base| base.strip_prefix("wss://"))
            .map(|host| format!("https://{host}"))
            .ok_or_else(|| Error::new(Outcome::Malformed, "broker endpoint"))?;
        let mut destinations = vec![
            net::Destination::parse(&broker)
                .map_err(|e| Error::new(e.outcome(), "broker endpoint"))?,
        ];
        // A log that only its own broker watches has no witness to ask (§7.6).
        let witnesses = match self.kt.witnesses.is_member_operated() {
            true => &[],
            false => self.kt.witnesses.witnesses.as_slice(),
        };
        for witness in witnesses {
            destinations.push(
                net::Destination::parse(&witness.cosigning_endpoint)
                    .map_err(|e| Error::new(e.outcome(), "witness endpoint"))?,
            );
        }
        Ok(rtk_sdk::KtSource {
            network: self.network(&destinations, clock)?,
            broker,
        })
    }

    /// Open this gateway's endpoint, creating its device keys on first use.
    pub async fn endpoint(
        &self,
        state: &Path,
        keys: Arc<dyn KeyStore>,
        pool: Arc<ComputePool>,
        clock: Arc<dyn Clock>,
    ) -> Result<Endpoint> {
        let release = signing_key(keys.as_ref(), RELEASE_KEY, KeyClass::ReleaseSigner)?;
        let path = state.join("endpoint.db");
        let store = pool.submit(move || EndpointStore::open(path))?.await??;
        Ok(Endpoint::open_or_create(
            store,
            EndpointConfig {
                keystore: keys,
                clock,
                rng: Box::new(crypto::OsRng),
                pool,
                profiles: approved_profiles(&release)?,
                trust: TrustAnchors {
                    kt: self.kt.clone(),
                    org_roots: vec![OrgRoot::new(
                        self.provision.anchor.org,
                        self.provision.anchor.root,
                    )],
                    broker: self.provision.broker,
                    release_signers: vec![release.verifying_key()],
                },
                operations: policy::OperationRegistry::core(),
                wake: Default::default(),
            },
        )
        .await?)
    }
}

/// The operator's addresses for the broker's name; every other name resolves as usual.
struct PinnedDns {
    host: String,
    addresses: Vec<IpAddr>,
    others: net::SystemDns,
}
impl net::Dns for PinnedDns {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = std::result::Result<Vec<IpAddr>, net::Error>> + Send + 'a>,
    > {
        if host == self.host {
            Box::pin(std::future::ready(Ok(self.addresses.clone())))
        } else {
            self.others.resolve(host)
        }
    }
}

pub(crate) fn signing_key(keys: &dyn KeyStore, name: &str, class: KeyClass) -> Result<SigningKey> {
    let unavailable = |e: crypto::KeyStoreError| Error::new(e.outcome(), "gateway key store");
    if let Some(key) = keys.signing_key(name).map_err(unavailable)? {
        return Ok(key);
    }
    let key = SigningKey::generate(&mut crypto::OsRng, class);
    keys.put_signing_key(name, &key).map_err(unavailable)?;
    Ok(key)
}

/// This installation's own approval of the one MLS suite it runs, as every daemon makes it.
fn approved_profiles(release: &SigningKey) -> Result<mls::ApprovedProfiles> {
    let refused = |outcome: Outcome| Error::new(outcome, "MLS profile approval");
    let record = Signed::sign(
        mls::ProfileRegistry {
            generation: Generation(1),
            suites: vec![mls::SuiteApproval {
                suite: 1,
                published_specification: "RFC 9420".into(),
                independent_interop: "gateway bootstrap".into(),
                review_record: "gateway bootstrap".into(),
            }],
        },
        release,
    )
    .map_err(|_| refused(Outcome::Failed))?;
    mls::ApprovedProfiles::verify(&[record], &[release.verifying_key()], 1, None)
        .map_err(|e| refused(e.outcome()))
}

/// Connect, compare this device with what the broker last saw of it, and take up every
/// revocation, burn and log head it missed, before anything is served or sent (§4.6).
pub(crate) async fn attach(
    endpoint: &Endpoint,
    connector: WssConnector,
    observer: &rtk_sdk::KtSource,
) -> Result<Arc<BrokerClient>> {
    let client = Arc::new(BrokerClient::start_bootstrap(endpoint.clone(), connector));
    client
        .connected(CONNECT)
        .await
        .map_err(|e| Error::new(e.outcome(), "broker session unavailable"))?;
    if endpoint.startup_state() == StartupState::Synchronizing {
        // A device that never advanced a ratchet has nothing to compare: registering generation
        // zero cannot lower what the broker holds.
        if endpoint.device_state().await?.statement.generation == 0 {
            client.register_endpoint_state().await?;
        }
        if client.synchronize_endpoint().await? != StartupState::Normal {
            return Err(Error::new(
                Outcome::PolicyStaleSyncRequired,
                "this gateway's state is older than the broker's record of it",
            ));
        }
    }
    if let Err(error) = observe(endpoint, observer).await {
        // The gates below judge how old the log may be. Who operates the host has to be known
        // once, or nobody could say whether this gateway is independent of it (§3.4 path 4).
        if endpoint.broker_operating_parties().await?.is_empty() {
            return Err(Error::new(
                error.outcome,
                "the broker's operator statement is unavailable",
            ));
        }
        report("key transparency was not refreshed", &error.outcome);
    }
    client
        .refresh_authority()
        .await
        .map_err(|e| Error::new(e.outcome(), "revocation and burn feeds unavailable"))?;
    client.register_endpoint_state().await?;
    client.flush();
    Ok(client)
}

/// Tell the operator what upkeep could not do. It is tried again; the SDK's gates close every
/// operation whose inputs grew too old in the meantime.
pub(crate) fn report(what: &'static str, outcome: &Outcome) {
    eprintln!(
        "{}",
        serde_json::json!({"warning": what, "outcome": outcome})
    );
}

/// Read who operates the host, and the transparency log.
pub(crate) async fn observe(endpoint: &Endpoint, observer: &rtk_sdk::KtSource) -> Result<()> {
    endpoint
        .refresh_operator_statement(&observer.network, &observer.broker)
        .await?;
    endpoint
        .refresh_transparency(&observer.network, &observer.broker, None)
        .await?;
    Ok(())
}

/// Learn what changed about this gateway's own principal and the other members: devices linked,
/// removed or rotated, and principals recovered or replaced (§4.5–§4.7).
pub(crate) async fn identities(endpoint: &Endpoint, client: &BrokerClient) -> Result<()> {
    endpoint.submit_device_set_changes(client).await?;
    endpoint.sync_identity(client).await?;
    endpoint.sync_member_identities(client).await?;
    Ok(())
}
