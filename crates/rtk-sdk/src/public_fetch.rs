//! PRD §5 and §25 A4: native anonymous fetches selected from authenticated relay
//! lists and witnessed daily gateway statements. Trust is installed locally in
//! `public-fetch.rce`; the refreshable proof file cannot supply its own trust anchors.

use rtk_env::Clock;
use rtk_net::{
    HttpRequest, Limits, Network,
    fetch::{DirectFetchNotice, DirectFetchPermit, FetchResponse, UnauthenticatedClient},
};
use std::{path::PathBuf, sync::Arc};

fn file_error(_: std::io::Error) -> crate::SdkError {
    rtk_types::Outcome::TargetUnavailable.into()
}

#[cfg(feature = "ohttp")]
use std::path::Path;

/// The operator's file in the state directory.
pub const FILE: &str = "public-fetch.rce";

pub struct PublicFetcher {
    network: Network,
    state: PathBuf,
    clock: Arc<dyn Clock>,
    pool: Arc<rtk_crypto::ComputePool>,
    #[cfg_attr(not(feature = "ohttp"), allow(dead_code))]
    max_staleness: rtk_types::DurationMs,
}
impl PublicFetcher {
    pub fn new(network: Network, state: PathBuf, clock: Arc<dyn Clock>) -> crate::Result<Self> {
        let pool =
            rtk_crypto::ComputePool::new(std::num::NonZeroUsize::MIN, std::num::NonZeroUsize::MIN)?;
        Ok(Self {
            network,
            state,
            clock,
            pool: Arc::new(pool),
            max_staleness: rtk_types::defaults::KT_MAX_STALENESS,
        })
    }
    /// Hold the relay's proofs to the deployment's `kt-max-staleness` (§3.9).
    pub fn held_to(mut self, bounds: rtk_types::SecurityBounds) -> Self {
        self.max_staleness = bounds.kt_max_staleness();
        self
    }
    /// Reload and verify public proof artifacts before each request, committing any
    /// same-day suspension before using a route. A failed relay never retries directly.
    pub async fn send(
        &self,
        request: HttpRequest,
        limits: Limits,
        disclose: impl FnOnce(DirectFetchNotice) -> Result<DirectFetchPermit, rtk_net::Error>,
    ) -> crate::Result<FetchResponse> {
        let state = self.state.clone();
        #[cfg(feature = "ohttp")]
        let broker = request.destination.origin().clone();
        #[cfg(feature = "ohttp")]
        let now = self.clock.now();
        let client = UnauthenticatedClient::new(self.network.clone(), self.clock.clone());
        #[cfg(feature = "ohttp")]
        let client = {
            let max_staleness = self.max_staleness;
            let route = self
                .pool
                .submit(move || prepare(&state, &broker, now, max_staleness))?
                .await??;
            match route {
                Some(route) => {
                    let relay_network = route.network(self.clock.clone())?;
                    client.with_oblivious(
                        route.relay,
                        route.gateway,
                        relay_network,
                        self.pool.clone(),
                    )
                }
                None => client,
            }
        };
        #[cfg(not(feature = "ohttp"))]
        self.pool
            .submit(move || {
                if state.join(FILE).try_exists().map_err(file_error)? {
                    return Err(crate::SdkError::from(rtk_types::Outcome::CapabilityAbsent));
                }
                Ok(())
            })?
            .await??;
        let lookup = request.destination.url().ends_with(crate::KT_LOOKUP_PATH);
        let fetched = match client.send(request, limits, disclose).await {
            Err(error) if lookup && error.response_status == Some(429) => {
                return Err(crate::SdkError::LookupLimited(
                    "The relay path reached its envelope limit before a KT answer was received.",
                ));
            }
            result => result?,
        };
        if lookup {
            crate::transparency::check_lookup_limit(&fetched.response)?;
        }
        Ok(fetched)
    }
}

#[cfg(feature = "ohttp")]
use {
    rtk_crypto::VerifyingKey,
    rtk_kt::{self as kt, CheckpointNote, SignedOperatorStatement},
    rtk_net::{Destination, Origin, oblivious as o},
    rtk_proto::Signed,
    rtk_types::{Timestamp, defaults},
    serde::{Deserialize, Serialize},
};

/// Installed release/org trust and the fetcher's own relay preference. A broker response
/// cannot replace this file. With no file the named default is a disclosed direct fetch.
#[cfg(feature = "ohttp")]
#[derive(Clone, Serialize, Deserialize)]
pub struct PublicFetchConfig {
    pub broker: String,
    pub broker_id: rtk_proto::BrokerId,
    pub operator_key: VerifyingKey,
    pub release_origin: String,
    pub release_log_key: kt::TransparencyPublicKey,
    pub witnesses: kt::WitnessPolicy,
    pub relay_signers: kt::ReleaseSignerSet,
    pub org_relay_key: Option<VerifyingKey>,
    pub proof_file: PathBuf,
    pub preference: RelayPreference,
    /// Private relay deployments use the same explicit TLS/IP policy as other transports.
    pub relay_ca: Option<PathBuf>,
    pub relay_internal_addresses: Vec<std::net::IpAddr>,
}
#[cfg(feature = "ohttp")]
impl PublicFetchConfig {
    fn gateway(&self) -> crate::Result<kt::GatewayKeyConfigCache> {
        Ok(kt::GatewayKeyConfigCache::new(
            *self.broker_id.as_bytes(),
            self.operator_key,
            self.release_origin.clone(),
            self.release_log_key.clone(),
            self.witnesses.clone(),
        )?)
    }
}
/// Whether the configuration in `state` is one a fetch can use, whatever its proof says today.
#[cfg(feature = "ohttp")]
pub fn check(state: &Path) -> crate::Result<()> {
    let config: PublicFetchConfig = read(&state.join(FILE))?;
    Origin::parse(&config.broker)?;
    config.gateway().map(drop)
}
/// Whether `path` holds a proof; every fetch verifies it against the configured trust.
#[cfg(feature = "ohttp")]
pub fn check_proof(path: &Path) -> crate::Result<()> {
    read::<PublicFetchProof>(path).map(drop)
}
#[cfg(feature = "ohttp")]
#[derive(Clone, Serialize, Deserialize)]
pub enum RelayPreference {
    Automatic,
    Off,
    Endpoint(String),
    UserSet(String),
}
#[cfg(feature = "ohttp")]
#[derive(Clone, Serialize, Deserialize)]
pub struct PublicFetchProof {
    pub operator: SignedOperatorStatement,
    pub publication: CheckpointNote,
    pub log_index: u64,
    pub inclusion: Vec<u8>,
    pub current: CheckpointNote,
    pub consistency: Vec<u8>,
    pub gateway_key_config: Vec<u8>,
    pub release_relays: Vec<kt::RelayRecord>,
    pub release_signatures: Vec<kt::ReleaseSignature>,
    pub org_relays: Vec<kt::RelayRecord>,
    pub org_signature: Option<kt::ReleaseSignature>,
    pub registrations: Vec<Signed<kt::RelayRegistration>>,
}

#[cfg(feature = "ohttp")]
struct Route {
    relay: o::SelectedRelay,
    gateway: o::AcceptedGatewayConfig,
    destination: Destination,
    roots: rtk_net::tls::TrustRoots,
    addresses: Vec<std::net::IpAddr>,
}
#[cfg(feature = "ohttp")]
impl Route {
    fn network(&self, clock: Arc<dyn Clock>) -> crate::Result<Network> {
        let mut policy = rtk_net::NetworkPolicy::default();
        policy
            .allowed_ports
            .insert((rtk_net::Protocol::Https, self.destination.port()));
        policy
            .allowed_origins
            .insert(self.destination.origin().clone());
        if !self.addresses.is_empty() {
            policy
                .internal_destinations
                .push(rtk_net::InternalDestination {
                    origin: self.destination.origin().clone(),
                    addresses: self.addresses.iter().copied().collect(),
                });
        }
        Ok(Network::new(
            policy,
            Arc::new(rtk_net::SystemDns::new()?),
            rtk_net::tls::ClientTls::new(self.roots.clone(), None, None, clock)?,
        ))
    }
}
#[cfg(feature = "ohttp")]
fn read<T: serde::de::DeserializeOwned + serde::Serialize>(path: &Path) -> crate::Result<T> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(file_error)?
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(file_error)?;
    if bytes.len() > 1024 * 1024 {
        return Err(rtk_types::Outcome::Malformed.into());
    }
    Ok(rtk_codec::from_slice(&bytes)?)
}
#[cfg(feature = "ohttp")]
fn prepare(
    state: &Path,
    broker: &Origin,
    now: Timestamp,
    max_staleness: rtk_types::DurationMs,
) -> crate::Result<Option<Route>> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    use std::io::{Read, Write};
    let config_file = state.join(FILE);
    if !config_file.try_exists().map_err(file_error)? {
        return Ok(None);
    }
    let config: PublicFetchConfig = read(&config_file)?;
    if Origin::parse(&config.broker)? != *broker {
        return Err(rtk_types::Outcome::PolicyDenied.into());
    }
    if matches!(config.preference, RelayPreference::Off) {
        return Ok(None);
    }
    let proof: PublicFetchProof = read(&if config.proof_file.is_absolute() {
        config.proof_file.clone()
    } else {
        state.join(&config.proof_file)
    })?;
    if proof
        .release_relays
        .len()
        .saturating_add(proof.org_relays.len())
        > o::MAX_RELAYS
        || proof.registrations.len() > o::MAX_RELAYS
        || proof.release_signatures.len() > config.relay_signers.keys.len().min(o::MAX_RELAYS)
        || config.relay_internal_addresses.len() > o::MAX_RELAYS
    {
        return Err(rtk_net::Error::new(rtk_net::ErrorKind::RelayNotAllowed).into());
    }
    let mut gateway = config.gateway()?;
    let accepted = gateway.accept(
        &proof.operator,
        &proof.publication,
        proof.log_index,
        &proof.inclusion,
        &proof.current,
        &proof.consistency,
        now,
        max_staleness,
    );
    // The KT owner verifies signatures, actual prepublication co-signatures, inclusion,
    // consistency, revocation, and freshness; net owns the persisted daily suspension.
    let available = match accepted {
        Ok(()) => true,
        Err(_) if gateway.is_suspended(now) => false,
        Err(kt::KtError::GatewayKeyConfigInvalid | kt::KtError::Stale | kt::KtError::NoQuorum) => {
            // Config rejection permits disclosed direct I/O; forged proofs still refuse.
            proof
                .current
                .verify_log_signature(&config.release_log_key)?;
            kt::verify_consistency(
                proof.publication.head(),
                proof.current.head(),
                &proof.consistency,
            )?;
            false
        }
        Err(error) => return Err(error.into()),
    };
    if !gateway.is_suspended(now)
        && proof
            .operator
            .statement
            .gateway_configs
            .iter()
            .any(|current| {
                current.broker == *config.broker_id.as_bytes()
                    && current.utc_day == now.as_millis() / 86_400_000
                    && current.key_config_digest != rtk_crypto::sha256(&proof.gateway_key_config)
            })
    {
        return Err(rtk_types::Outcome::SignatureInvalid.into());
    }
    let digest = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(broker.as_str().as_bytes()));
    let path = state.join(format!("public-fetch-{digest}.checkpoint"));
    let lock_path = state.join(format!("public-fetch-{digest}.lock"));
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock = options.open(lock_path).map_err(file_error)?;
    lock.try_lock()
        .map_err(|_| crate::SdkError::from(rtk_types::Outcome::Overloaded))?;
    let mut key_state = match std::fs::File::open(&path) {
        Ok(file) => {
            let mut bytes = Vec::new();
            file.take(4097)
                .read_to_end(&mut bytes)
                .map_err(file_error)?;
            o::GatewayKeyState::restore(broker.clone(), &bytes)?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            o::GatewayKeyState::new(broker.clone())
        }
        Err(error) => return Err(file_error(error)),
    };
    // A cryptographically included revocation is sticky even if a supplied current
    // head is stale or invalid. The KT owner has already authenticated that revocation.
    let fresh = if !available {
        None
    } else {
        Some(kt::evaluate_freshness(
            &proof.current,
            None,
            &[],
            &config.witnesses,
            now,
            max_staleness,
            &config.release_origin,
            &config.release_log_key,
        )?)
    };
    let head_at = match &fresh {
        Some(fresh) => fresh
            .require_fresh(now)?
            .expires_at()
            .as_millis()
            .saturating_sub(max_staleness.as_millis()),
        None => now.as_millis(),
    };
    let day = o::UtcDay::at(now);
    let daily = proof
        .operator
        .statement
        .gateway_configs
        .iter()
        .filter(|c| {
            c.broker == *config.broker_id.as_bytes() && c.utc_day == now.as_millis() / 86_400_000
        })
        .collect::<Vec<_>>();
    let configurations = daily
        .iter()
        .filter(|_| available)
        .map(|c| {
            Ok((
                Destination::parse(&c.gateway)?,
                proof.gateway_key_config.clone(),
            ))
        })
        .collect::<Result<Vec<_>, rtk_net::Error>>()?;
    let config_result = key_state.observe(
        o::WitnessedGatewayStatement {
            broker: broker.clone(),
            day,
            published_at: Timestamp::from_millis(
                day.start().as_millis().saturating_sub(1).min(head_at),
            ),
            witnessed_head_at: Timestamp::from_millis(head_at),
            configurations,
            revoked: gateway.is_suspended(now),
        },
        now,
        max_staleness,
    );
    let mut file = tempfile::NamedTempFile::new_in(state).map_err(file_error)?;
    file.write_all(&key_state.checkpoint()?)
        .map_err(file_error)?;
    file.as_file().sync_all().map_err(file_error)?;
    file.persist(&path).map_err(|e| file_error(e.error))?;
    rtk_crypto::private_fs::sync_directory(state).map_err(file_error)?;
    let mut sources = Vec::new();
    if !proof.release_relays.is_empty() {
        sources.push(kt::RelaySource::ReleaseChannel {
            relays: &proof.release_relays,
            signatures: &proof.release_signatures,
            signers: &config.relay_signers,
        });
    }
    if !proof.org_relays.is_empty() {
        sources.push(kt::RelaySource::OrgConfiguration {
            relays: &proof.org_relays,
            signature: proof
                .org_signature
                .as_ref()
                .ok_or(rtk_types::Outcome::SignatureInvalid)?,
            org_key: config
                .org_relay_key
                .as_ref()
                .ok_or(rtk_types::Outcome::SignatureInvalid)?,
        });
    }
    let preference = match &config.preference {
        RelayPreference::Automatic => kt::RelayChoice::Automatic,
        RelayPreference::Off => kt::RelayChoice::Off,
        RelayPreference::Endpoint(s) => kt::RelayChoice::Endpoint(s.clone()),
        RelayPreference::UserSet(s) => kt::RelayChoice::UserSet(s.clone()),
    };
    let statement = &proof.operator.statement;
    let selection = kt::select_relay(
        &sources,
        preference,
        &proof.registrations,
        &gateway,
        Some(&statement.operator),
        Some(&statement.independence.hosting_account),
        now,
    )?;
    let accepted_config = match config_result {
        Ok(config) => config,
        Err(error)
            if matches!(
                error.kind,
                rtk_net::ErrorKind::GatewaySuspended | rtk_net::ErrorKind::GatewayConfigStale
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    };
    let fresh = fresh.ok_or(rtk_types::Outcome::PolicyInputStale)?;
    let current = gateway
        .current(now)
        .ok_or(rtk_types::Outcome::PolicyInputStale)?;
    if current.key_config_digest != rtk_crypto::sha256(&proof.gateway_key_config) {
        return Err(rtk_types::Outcome::SignatureInvalid.into());
    }
    let Some(endpoint) = selection.relay else {
        return Ok(None);
    };
    let destination = Destination::parse(&endpoint)?;
    let relay = if selection.label == kt::RelayLabel::UserSet
        || matches!(config.preference, RelayPreference::UserSet(_))
    {
        o::SelectedRelay::user_set(
            destination.clone(),
            accepted_config.gateway().origin().clone(),
        )?
    } else {
        let record = proof
            .release_relays
            .iter()
            .chain(&proof.org_relays)
            .find(|record| record.endpoint == endpoint)
            .ok_or(rtk_types::Outcome::PolicyDenied)?;
        let target_facts = [
            &statement.operator,
            &statement.independence.controlling_entity,
            &statement.independence.hosting_account,
        ]
        .into_iter()
        .chain(statement.independence.infrastructure.iter())
        .collect::<Vec<_>>();
        // The selected identity's assurance is a ceiling. Conflicting authenticated
        // declarations for one endpoint are conservatively treated as direct-equivalent.
        // In particular an unregistered release record cannot upgrade a registered org
        // record for that same endpoint.
        let shared = selection.label == kt::RelayLabel::DirectFetchEquivalent
            || proof
                .release_relays
                .iter()
                .chain(&proof.org_relays)
                .filter(|candidate| candidate.endpoint == endpoint)
                .any(|candidate| {
                    [&candidate.operator, &candidate.infrastructure]
                        .into_iter()
                        .any(|party| {
                            party.as_ref().is_none_or(|party| {
                                party.parse::<rtk_types::OperatingParty>().is_err()
                                    || target_facts.contains(&party)
                            })
                        })
                });
        let party =
            |s: Option<&String>| s.and_then(|s| s.parse::<rtk_types::OperatingParty>().ok());
        let host = o::OperatorIdentity {
            operator: party(Some(&statement.operator)),
            infrastructure: party(Some(&statement.independence.hosting_account)),
        };
        let identity = if shared {
            host.clone()
        } else {
            o::OperatorIdentity {
                operator: party(record.operator.as_ref()),
                infrastructure: party(record.infrastructure.as_ref()),
            }
        };
        let relays = o::VerifiedRelayList::from_verified_statement(
            if proof
                .release_relays
                .iter()
                .any(|record| record.endpoint == endpoint)
            {
                o::RelaySource::ReleaseChannel
            } else {
                o::RelaySource::Organization
            },
            fresh.require_fresh(now)?.expires_at(),
            vec![o::RelayRecord {
                destination: destination.clone(),
                identity,
                registered_gateway: accepted_config.gateway().origin().clone(),
            }],
        )?;
        relays.select(0, accepted_config.gateway().origin(), &host, now)?
    };
    let roots = match config.relay_ca {
        Some(path) => {
            let path = if path.is_absolute() {
                path
            } else {
                state.join(path)
            };
            rtk_net::tls::TrustRoots::Private(
                CertificateDer::pem_slice_iter(&std::fs::read(path).map_err(file_error)?)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| rtk_types::Outcome::Malformed)?,
            )
        }
        None => rtk_net::tls::TrustRoots::Public,
    };
    Ok(Some(Route {
        relay,
        gateway: accepted_config,
        destination,
        roots,
        addresses: config.relay_internal_addresses,
    }))
}
