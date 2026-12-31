//! Shared connection settings and host evidence for remote custody (PRD §17.5, B2).
use crate::{Error, Result};
use rtk_identity::HostMark;
use rtk_types::PrincipalId;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const REMOTE: &str = "remote-use-api";

pub fn host_mark(principal: PrincipalId) -> HostMark {
    let machine = rtk_crypto::MachineId::detect()
        .ok()
        .map(|machine| machine.binding());
    let boot = if cfg!(target_os = "linux") {
        std::fs::read("/proc/sys/kernel/random/boot_id").ok()
    } else {
        None
    };
    HostMark::new(
        principal,
        machine.as_ref().map(<[u8; 32]>::as_slice),
        boot.as_deref(),
    )
}

/// A remote custodian (§17.5 "Any platform, remote custodian": SC-1). When configured, the
/// daemon starts no custodian of its own and sends every gate call to this one's use API, over
/// mutually authenticated TLS 1.3, after its signed conformance statement verifies against the
/// identity named here. `rtkd remote-custodian connect` writes it. Only file paths and public keys
/// are configured, never a private key.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteConfig {
    /// The use API: an `https` URL.
    pub endpoint: String,
    /// The addresses its name resolves to, pinned (§17.3).
    pub addresses: Vec<std::net::IpAddr>,
    /// The CA its certificate chains to (DER file).
    pub ca: PathBuf,
    /// SHA-256 of its certificate's SPKI (hex): the active pin, then at least one backup.
    pub spki: Vec<String>,
    /// Its custodian HPKE key (hex), as its KT entry publishes it.
    pub custodian_key: String,
    /// The Ed25519 key its statements are signed with (hex).
    pub statement_key: String,
    /// This daemon's client certificate (DER file) and PKCS#8 key (DER file).
    pub client_certificate: PathBuf,
    pub client_key: PathBuf,
    /// Independently pinned infrastructure declaration (canonical base64), absent at SC-3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ownership: Option<String>,
    /// It was set up for a bridge and takes bound uses only (§17.5, §17.6).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bridge: bool,
}
impl RemoteConfig {
    pub fn validate(&self) -> Result<()> {
        if !self.endpoint.starts_with("https://")
            || self.endpoint.len() > 2048
            || self.addresses.is_empty()
            || self.addresses.len() > 8
            || !(2..=16).contains(&self.spki.len())
            || self
                .spki
                .iter()
                .any(|pin| pin.len() != 64 || !pin.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err(Error::malformed("remote custodian configuration"));
        }
        self.identity().map(|_| ())
    }
    /// The custodian identity the configured keys name.
    pub fn identity(&self) -> Result<crate::protocol::CustodianIdentity> {
        let key = |hex: &str| -> Result<[u8; 32]> {
            data_encoding::HEXLOWER_PERMISSIVE
                .decode(hex.as_bytes())
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| Error::malformed("remote custodian key"))
        };
        Ok(crate::protocol::CustodianIdentity {
            custodian_key: rtk_crypto::X25519Public::from_bytes(key(&self.custodian_key)?),
            statement_key: rtk_crypto::VerifyingKey::from_bytes(&key(&self.statement_key)?)
                .map_err(|_| Error::malformed("remote custodian statement key"))?,
            earlier: Vec::new(),
        })
    }
}

#[cfg(feature = "remote-custodian")]
impl RemoteConfig {
    /// Build a pinned client. The configuration identifies a peer but earns no class.
    pub fn open(
        &self,
    ) -> Result<(
        crate::remote::RemoteClient,
        crate::protocol::CustodianIdentity,
    )> {
        use rtk_env::{Clock, SystemClock};
        use std::sync::Arc;
        use zeroize::Zeroizing;
        self.validate()?;
        let config = self;
        let read = |path: &std::path::Path| {
            std::fs::read(path).map_err(|_| {
                Error::new(
                    rtk_types::Outcome::TargetUnavailable,
                    "remote custodian connection file",
                )
            })
        };
        let target = rtk_net::Destination::parse(&config.endpoint)?;
        let origin = rtk_net::Origin::parse(&config.endpoint)?;
        let mut policy = rtk_net::NetworkPolicy::default();
        policy
            .allowed_ports
            .insert((target.protocol(), target.port()));
        policy.allowed_origins.insert(origin.clone());
        policy
            .internal_destinations
            .push(rtk_net::InternalDestination {
                origin,
                addresses: config.addresses.iter().copied().collect(),
            });
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let network = crate::NetworkConfig {
            policy,
            dns: Arc::new(rtk_net::SystemDns::new()?),
            roots: rtk_net::tls::TrustRoots::Private(vec![read(&config.ca)?.into()]),
            clock,
        };
        let certificate = read(&config.client_certificate)?;
        let identity = rtk_net::tls::TlsIdentity::from_pkcs8(
            vec![certificate.clone().into()],
            Zeroizing::new(read(&config.client_key)?),
        )?;
        let pin = |hex: &str| -> Result<rtk_net::tls::SpkiPin> {
            let bytes: [u8; 32] = data_encoding::HEXLOWER_PERMISSIVE
                .decode(hex.as_bytes())
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| Error::malformed("remote custodian SPKI pin"))?;
            Ok(rtk_net::tls::SpkiPin(bytes))
        };
        let (active, backups) = config
            .spki
            .split_first()
            .ok_or_else(|| Error::malformed("remote custodian SPKI pins"))?;
        let pins = rtk_net::tls::SpkiPins::new(
            pin(active)?,
            backups.iter().map(|hex| pin(hex)).collect::<Result<_>>()?,
        )?;
        let expected = config.identity()?;
        let mut client = crate::remote::RemoteClient::new(
            network,
            &config.endpoint,
            &identity,
            pins,
            expected.clone(),
            host_mark,
        )?;
        if let Some(encoded) = &self.ownership {
            let bytes = data_encoding::BASE64
                .decode(encoded.as_bytes())
                .map_err(|_| Error::malformed("remote ownership"))?;
            let proof: Ownership = rtk_codec::from_slice(&bytes)?;
            let gate = rtk_net::tls::SpkiPin::from_certificate(&certificate)?.0;
            let pair = Placement {
                gate,
                statement_key: expected.statement_key,
                machine: proof.pair.machine,
            };
            proof.check(&proof.owner, &pair)?;
            client.pin_ownership(&proof, &proof.owner)?;
        }
        Ok((client, expected))
    }
}

/// Operator evidence for §17.5. The signer is compared out of band at both installations.
/// This binds the physical control declaration to this pair, not to the release in general.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Placement {
    pub gate: [u8; 32],
    pub statement_key: rtk_crypto::VerifyingKey,
    pub machine: [u8; 32],
}
impl Placement {
    pub fn here(gate: [u8; 32], statement_key: rtk_crypto::VerifyingKey) -> Result<Self> {
        Self::at(gate, statement_key, host_mark)
    }
    pub fn at(
        gate: [u8; 32],
        statement_key: rtk_crypto::VerifyingKey,
        mark: impl FnOnce(PrincipalId) -> HostMark,
    ) -> Result<Self> {
        let scope = rtk_proto::tagged_digest(
            "ratatoskr.custodian.placement-host/1",
            &(gate, statement_key),
        )?;
        let name = PrincipalId::from_bytes(
            scope[..16]
                .try_into()
                .map_err(|_| Error::malformed("host scope"))?,
        );
        let machine = mark(name)
            .machine
            .ok_or_else(|| Error::denied("no installation identity"))?;
        Ok(Self {
            gate,
            statement_key,
            machine,
        })
    }
}
const CONTROL: rtk_crypto::StatementClass = rtk_crypto::StatementClass::new(
    "ratatoskr.custodian.physical-control/1",
    rtk_crypto::KeyClass::OrgRoot,
);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Ownership {
    pub pair: Placement,
    pub controllers: [String; 2],
    pub owner: rtk_crypto::VerifyingKey,
    signature: rtk_crypto::Signature,
}
impl Ownership {
    pub fn sign(
        pair: Placement,
        controllers: [String; 2],
        key: &rtk_crypto::SigningKey,
    ) -> Result<Self> {
        let signature = key.sign(CONTROL, &(&pair, &controllers))?;
        let proof = Self {
            pair,
            controllers,
            owner: key.verifying_key(),
            signature,
        };
        proof.check(&proof.owner, &proof.pair)?;
        Ok(proof)
    }
    pub fn check(&self, owner: &rtk_crypto::VerifyingKey, pair: &Placement) -> Result<()> {
        if *owner != self.owner
            || *pair != self.pair
            || self.controllers[0] == self.controllers[1]
            || self.controllers.iter().any(|id| {
                id.is_empty()
                    || id.len() > 128
                    || !id.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b".-_".contains(&b)
                    })
            })
        {
            return Err(Error::denied("independent physical controllers"));
        }
        owner.verify(CONTROL, &(pair, &self.controllers), &self.signature)?;
        Ok(())
    }
    pub fn encode(&self) -> Result<String> {
        Ok(data_encoding::BASE64.encode(&rtk_codec::to_vec(self)?))
    }
}
