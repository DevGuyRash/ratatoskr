//! What a machine is given to join somebody else's broker (PRD §4.1, §7.6, §18.1, §20.1).
//!
//! An operator hands out one public file, [`Connection`]: the organization's root, the broker's
//! address, key and certificate authority, and the key transparency log with its witnesses. Whoever
//! replaces that file decides whom its reader trusts, so a person compares its
//! [`Connection::fingerprint`] with the operator over a channel that did not carry the file.
use crate::local_broker::TrustAnchor;
use crate::{KtSource, KtTrust, Result, SdkError, WssConnector};
use data_encoding::{BASE32_NOPAD, BASE64, HEXLOWER};
use rtk_kt::{TransparencyPublicKey, VrfPublicKey, WitnessPolicy, WitnessRecord};
use rtk_types::{HasOutcome, Outcome};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{collections::BTreeMap, net::IpAddr, sync::Arc};

/// The largest connection file read.
pub const MAX_CONNECTION: usize = 128 * 1024;
const VERSION: u32 = 1;
const CERTIFICATE: (&str, &str) = ("-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----");

/// Operator-provisioned remote broker trust. It contains no private key or credential value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteBrokerProvision {
    /// Exact WSS endpoint, including `/v1/ws`.
    pub endpoint: String,
    /// DER-encoded private-CA certificate for the broker listener. Empty: the public web roots.
    pub ca: Vec<u8>,
    /// Signed transitions to the current broker and transparency log, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub server_rotations: Vec<rtk_broker::ServerKeyRotation>,
    /// Pinned broker signing key.
    pub broker: rtk_crypto::VerifyingKey,
    /// The org anchor that authenticates this endpoint.
    pub anchor: TrustAnchor,
    /// Operator-approved addresses for the exact origin. Empty: the public addresses its name
    /// resolves to.
    pub addresses: Vec<IpAddr>,
    /// A reverse proxy ends TLS in front of the broker (§4.9). `ca` and `addresses` are then the
    /// proxy's.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub behind_proxy: bool,
}

impl RemoteBrokerProvision {
    /// Check the form of the provision, before anything connects with it.
    pub fn validate(&self) -> Result<()> {
        let path = self.endpoint.strip_prefix("wss://").and_then(|rest| {
            let (_, path) = rest.split_once('/')?;
            (!path.contains(['?', '#'])).then_some(path)
        });
        if self.endpoint.len() > 2048
            || path != Some("v1/ws")
            || rtk_net::Destination::parse(&self.endpoint)?.protocol() != rtk_net::Protocol::Wss
            || self.ca.len() > 64 * 1024
            || self.addresses.len() > 16
        {
            return Err(Outcome::Malformed.into());
        }
        Ok(())
    }

    /// The `https` origin of the same listener.
    pub fn origin(&self) -> String {
        format!(
            "https://{}",
            self.endpoint
                .trim_start_matches("wss://")
                .trim_end_matches("/v1/ws")
        )
    }
}

/// Everything public that a machine needs to join an organization on a broker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    /// The organization and its broker.
    pub broker: RemoteBrokerProvision,
    /// The log that names the organization's devices, and who watches it.
    pub kt: KtTrust,
    /// How to reach witnesses that the public name service or web roots do not lead to, by the
    /// `https` origin they serve.
    pub witness_routes: BTreeMap<String, WitnessRoute>,
}

/// Where a witness is reached and what its certificate chains to. Empty parts: the public ones.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessRoute {
    pub addresses: Vec<IpAddr>,
    /// DER-encoded certificate authority.
    pub ca: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    version: u32,
    organization: Organization,
    broker: Broker,
    log: Log,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Organization {
    id: rtk_types::OrgId,
    /// The domain of its handles, `name@domain`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    domain: Option<String>,
    root: String,
    /// The same organization as programs read it, with the root's signatures over its domain and
    /// its online identity-authority keys.
    anchor: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Broker {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rotations: Option<String>,
    address: String,
    key: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    addresses: Vec<IpAddr>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    behind_proxy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    certificate_authority: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Log {
    origin: String,
    key_name: String,
    key: String,
    vrf: String,
    /// How many independent witnesses have to agree. 0: only the operator watches its own log, and
    /// no space on it can be host-confidential.
    required_witnesses: u8,
    /// The policy's facts about the operator itself, against which independence is judged.
    policy: String,
    witness: Vec<Witness>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness {
    name: String,
    operator: String,
    infrastructure: String,
    endpoint: String,
    key: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    addresses: Vec<IpAddr>,
    /// The witness's own signed declaration.
    record: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    certificate_authority: Option<String>,
}

fn malformed<E>(_: E) -> SdkError {
    Outcome::Malformed.into()
}

fn packed<T: Serialize>(value: &T) -> Result<String> {
    Ok(BASE64.encode(&rtk_codec::to_vec(value)?))
}

fn unpacked<T: Serialize + DeserializeOwned>(text: &str) -> Result<T> {
    let bytes = BASE64.decode(text.as_bytes()).map_err(malformed)?;
    rtk_codec::from_slice(&bytes).map_err(malformed)
}

fn key_bytes(text: &str) -> Result<[u8; 32]> {
    HEXLOWER
        .decode(text.as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(SdkError::Outcome(Outcome::Malformed))
}

fn verifying_key(text: &str) -> Result<rtk_crypto::VerifyingKey> {
    rtk_crypto::VerifyingKey::from_bytes(&key_bytes(text)?).map_err(malformed)
}

fn pem(der: &[u8]) -> String {
    let body = BASE64.encode(der);
    let mut text = format!("{}\n", CERTIFICATE.0);
    for line in body.as_bytes().chunks(64) {
        text.push_str(&String::from_utf8_lossy(line));
        text.push('\n');
    }
    text.push_str(CERTIFICATE.1);
    text.push('\n');
    text
}

fn authority_pem(der: &[u8]) -> Option<String> {
    (!der.is_empty()).then(|| pem(der))
}

fn authority_der(text: Option<&str>) -> Result<Vec<u8>> {
    Ok(text
        .map(certificate_from_pem)
        .transpose()?
        .unwrap_or_default())
}

/// The one certificate in `text`, as DER.
pub fn certificate_from_pem(text: &str) -> Result<Vec<u8>> {
    let body = text
        .trim()
        .strip_prefix(CERTIFICATE.0)
        .and_then(|rest| rest.strip_suffix(CERTIFICATE.1))
        .ok_or(SdkError::Outcome(Outcome::Malformed))?;
    let body: String = body.split_whitespace().collect();
    BASE64.decode(body.as_bytes()).map_err(malformed)
}

/// The `https` origin of a witness's co-signing endpoint.
pub fn witness_origin(record: &WitnessRecord) -> Result<String> {
    Ok(rtk_net::Destination::parse(&record.cosigning_endpoint)?
        .origin()
        .as_str()
        .to_owned())
}

impl Connection {
    /// Check that every part belongs to the others: the root signed the organization's authority
    /// keys and domain at some time, each witness signed its declaration, and the witnesses can
    /// form the required quorum or the file says that there is none.
    pub fn validate(&self) -> Result<()> {
        self.broker.validate()?;
        let anchor = &self.broker.anchor;
        let root = anchor.org_root()?;
        if anchor.authorities.is_empty() || anchor.authorities.len() > 32 {
            return Err(Outcome::Malformed.into());
        }
        for authority in &anchor.authorities {
            // An expired certificate still says whose file this is; the broker refuses it when used.
            authority.verify(&root, authority.issued_at)?;
        }
        let kt = &self.kt;
        rtk_broker::ServerKeyRotation::predecessors(
            self.broker.broker,
            Some((&kt.log_key, kt.vrf)),
            self.broker.server_rotations.iter(),
        )
        .map_err(|error| SdkError::Outcome(error.outcome()))?;
        rtk_kt::LogHead::empty(kt.origin.clone())?;
        VrfPublicKey::from_bytes(kt.vrf.to_bytes())?;
        if kt.witnesses.is_member_operated() {
            kt.witnesses.validate_log()?;
        } else {
            kt.witnesses.validate_pins()?;
        }
        if kt
            .witnesses
            .witnesses
            .iter()
            .any(|witness| witness.public_key.to_bytes() == kt.log_key.to_bytes())
        {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(())
    }

    /// What a person compares: 160 bits over everything this file makes its reader trust, however
    /// the file is laid out or commented.
    pub fn fingerprint(&self) -> Result<String> {
        let digest = rtk_proto::tagged_digest("ratatoskr.sdk.connection/1", self)?;
        let text = BASE32_NOPAD.encode(&digest[..20]);
        Ok(text
            .as_bytes()
            .chunks(4)
            .map(String::from_utf8_lossy)
            .collect::<Vec<_>>()
            .join("-"))
    }

    /// Whether `typed` is this file's fingerprint; spacing, dashes and case do not matter.
    pub fn matches(&self, typed: &str) -> Result<bool> {
        let plain = |text: &str| {
            text.chars()
                .filter(|c| !c.is_whitespace() && *c != '-')
                .flat_map(char::to_uppercase)
                .collect::<String>()
        };
        Ok(plain(typed) == plain(&self.fingerprint()?))
    }

    /// The organization's handle domain, when its root signed one.
    pub fn domain(&self) -> Option<&str> {
        self.broker
            .anchor
            .namespace
            .as_ref()
            .map(|namespace| namespace.statement.domain.as_str())
    }

    /// The file for people: readable, with the fingerprint left out so that nobody compares the
    /// file with itself.
    pub fn to_toml(&self) -> Result<String> {
        self.validate()?;
        let anchor = &self.broker.anchor;
        let policy = &self.kt.witnesses;
        let file = File {
            version: VERSION,
            organization: Organization {
                id: anchor.org,
                domain: self.domain().map(str::to_owned),
                root: HEXLOWER.encode(&anchor.root.to_bytes()),
                anchor: packed(anchor)?,
            },
            broker: Broker {
                rotations: (!self.broker.server_rotations.is_empty())
                    .then(|| packed(&self.broker.server_rotations))
                    .transpose()?,
                address: self.broker.endpoint.clone(),
                key: HEXLOWER.encode(&self.broker.broker.to_bytes()),
                addresses: self.broker.addresses.clone(),
                behind_proxy: self.broker.behind_proxy,
                certificate_authority: authority_pem(&self.broker.ca),
            },
            log: Log {
                origin: self.kt.origin.clone(),
                key_name: self.kt.log_key.name().to_owned(),
                key: HEXLOWER.encode(&self.kt.log_key.to_bytes()),
                vrf: HEXLOWER.encode(&self.kt.vrf.to_bytes()),
                required_witnesses: policy.k,
                policy: packed(&WitnessPolicy {
                    witnesses: Vec::new(),
                    ..policy.clone()
                })?,
                witness: policy
                    .witnesses
                    .iter()
                    .map(|record| {
                        let route = witness_origin(record)
                            .ok()
                            .and_then(|origin| self.witness_routes.get(&origin).cloned())
                            .unwrap_or_default();
                        Ok(Witness {
                            name: record.name.clone(),
                            operator: record.declared_operator.clone(),
                            infrastructure: record.declared_infrastructure.clone(),
                            endpoint: record.cosigning_endpoint.clone(),
                            key: HEXLOWER.encode(&record.public_key.to_bytes()),
                            addresses: route.addresses,
                            record: packed(record)?,
                            certificate_authority: authority_pem(&route.ca),
                        })
                    })
                    .collect::<Result<_>>()?,
            },
        };
        let body = toml::to_string(&file).map_err(malformed)?;
        let text = format!(
            "# Ratatoskr connection file. Everything in it is public.\n\
             # Whoever changes it decides whom your machine trusts, so compare its fingerprint with\n\
             # the operator over another channel (`rtk connect FILE` shows it).\n{body}"
        );
        if text.len() > MAX_CONNECTION {
            return Err(Outcome::Malformed.into());
        }
        Ok(text)
    }

    /// Read and check a connection file.
    pub fn from_toml(text: &str) -> Result<Self> {
        if text.len() > MAX_CONNECTION {
            return Err(Outcome::Malformed.into());
        }
        let file: File = toml::from_str(text).map_err(malformed)?;
        if file.version != VERSION {
            return Err(Outcome::Malformed.into());
        }
        let anchor: TrustAnchor = unpacked(&file.organization.anchor)?;
        if anchor.org != file.organization.id
            || anchor.root != verifying_key(&file.organization.root)?
        {
            return Err(Outcome::Malformed.into());
        }
        let mut witnesses: WitnessPolicy = unpacked(&file.log.policy)?;
        if witnesses.k != file.log.required_witnesses || !witnesses.witnesses.is_empty() {
            return Err(Outcome::Malformed.into());
        }
        let mut witness_routes = BTreeMap::new();
        for witness in file.log.witness {
            let record: WitnessRecord = unpacked(&witness.record)?;
            // What a person reads has to be what is trusted.
            if record.name != witness.name
                || record.declared_operator != witness.operator
                || record.declared_infrastructure != witness.infrastructure
                || record.cosigning_endpoint != witness.endpoint
                || record.public_key.to_bytes() != key_bytes(&witness.key)?
            {
                return Err(Outcome::Malformed.into());
            }
            let route = WitnessRoute {
                addresses: witness.addresses,
                ca: authority_der(witness.certificate_authority.as_deref())?,
            };
            if route != WitnessRoute::default() {
                witness_routes.insert(witness_origin(&record)?, route);
            }
            witnesses.witnesses.push(record);
        }
        let connection = Self {
            broker: RemoteBrokerProvision {
                server_rotations: file
                    .broker
                    .rotations
                    .as_deref()
                    .map(unpacked)
                    .transpose()?
                    .unwrap_or_default(),
                endpoint: file.broker.address,
                ca: authority_der(file.broker.certificate_authority.as_deref())?,
                broker: verifying_key(&file.broker.key)?,
                anchor,
                addresses: file.broker.addresses,
                behind_proxy: file.broker.behind_proxy,
            },
            kt: KtTrust {
                origin: file.log.origin,
                log_key: TransparencyPublicKey::new(file.log.key_name, key_bytes(&file.log.key)?)
                    .map_err(|error| SdkError::Outcome(error.outcome()))?,
                vrf: VrfPublicKey::from_bytes(key_bytes(&file.log.vrf)?)?,
                witnesses,
            },
            witness_routes,
        };
        if connection.domain() != file.organization.domain.as_deref() {
            return Err(Outcome::Malformed.into());
        }
        connection.validate()?;
        Ok(connection)
    }
}

/// How a program of this organization reaches its broker, its log and the log's witnesses.
impl Connection {
    /// The session of an endpoint with the broker.
    pub fn connector(&self, clock: Arc<dyn rtk_env::Clock>) -> Result<WssConnector> {
        let destination = rtk_net::Destination::parse(&self.broker.endpoint)?;
        let network = network(
            &[
                (
                    WssConnector::https_destination(&destination)?,
                    self.broker.addresses.clone(),
                    self.broker.ca.clone(),
                ),
                (
                    destination.clone(),
                    self.broker.addresses.clone(),
                    self.broker.ca.clone(),
                ),
            ],
            clock,
        )?;
        Ok(WssConnector::new(
            network,
            destination,
            rtk_net::Limits {
                request_bytes: rtk_proto::MAX_FRAME_LEN,
                response_bytes: rtk_proto::MAX_FRAME_LEN,
                ..Default::default()
            },
        )
        .behind_proxy(self.broker.behind_proxy))
    }

    /// Where the broker's log and operator statement are read, and the log's witnesses are asked
    /// directly. A log that only its own broker watches has no witness to ask (§7.6).
    pub fn kt_source(&self, clock: Arc<dyn rtk_env::Clock>) -> Result<KtSource> {
        let broker = self.broker.origin();
        let mut destinations = vec![(
            rtk_net::Destination::parse(&broker)?,
            self.broker.addresses.clone(),
            self.broker.ca.clone(),
        )];
        if !self.kt.witnesses.is_member_operated() {
            for witness in &self.kt.witnesses.witnesses {
                let route = self.witness_routes.get(&witness_origin(witness)?);
                let route = route.cloned().unwrap_or_default();
                destinations.push((
                    rtk_net::Destination::parse(&witness.cosigning_endpoint)?,
                    route.addresses,
                    route.ca,
                ));
            }
        }
        Ok(KtSource {
            network: network(&destinations, clock)?,
            broker,
        })
    }
}

/// A network that reaches these origins and nothing else: one with addresses at exactly those,
/// wherever they are, and one without at the public addresses its name resolves to. The public web
/// roots count only while some destination names no certificate authority of its own.
fn network(
    destinations: &[(rtk_net::Destination, Vec<IpAddr>, Vec<u8>)],
    clock: Arc<dyn rtk_env::Clock>,
) -> Result<rtk_net::Network> {
    let mut policy = rtk_net::NetworkPolicy::default();
    policy.allowed_ports.clear();
    let mut pinned = BTreeMap::new();
    let mut private: Vec<Vec<u8>> = Vec::new();
    let mut public = false;
    for (destination, addresses, ca) in destinations {
        policy
            .allowed_ports
            .insert((destination.protocol(), destination.port()));
        policy.allowed_origins.insert(destination.origin().clone());
        if ca.is_empty() {
            public = true;
        } else if !private.contains(ca) {
            private.push(ca.clone());
        }
        if !addresses.is_empty() {
            policy
                .internal_destinations
                .push(rtk_net::InternalDestination {
                    origin: destination.origin().clone(),
                    addresses: addresses.iter().copied().collect(),
                });
            pinned.insert(destination.host().to_owned(), addresses.clone());
        }
    }
    let private: Vec<_> = private.into_iter().map(Into::into).collect();
    let roots = match (public, private.is_empty()) {
        (true, true) => rtk_net::tls::TrustRoots::Public,
        (true, false) => rtk_net::tls::TrustRoots::PublicAnd(private),
        (false, _) => rtk_net::tls::TrustRoots::Private(private),
    };
    let tls = rtk_net::tls::ClientTls::new(roots, None, None, clock)?;
    let others = rtk_net::SystemDns::new()?;
    Ok(rtk_net::Network::new(
        policy,
        Arc::new(PinnedDns { pinned, others }),
        tls,
    ))
}

/// The addresses a connection file gives; every other name resolves as usual.
struct PinnedDns {
    pinned: BTreeMap<String, Vec<IpAddr>>,
    others: rtk_net::SystemDns,
}

impl rtk_net::Dns for PinnedDns {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = std::result::Result<Vec<IpAddr>, rtk_net::Error>> + Send + 'a>,
    > {
        match self.pinned.get(host) {
            Some(addresses) => Box::pin(std::future::ready(Ok(addresses.clone()))),
            None => self.others.resolve(host),
        }
    }
}
