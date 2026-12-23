//! The broker's key material.
//!
//! One 32-byte seed, kept in `broker.seed` (mode `0600`, refused when group or others can read
//! it), derives every broker key by HKDF-SHA-256 under a distinct label: the broker-class
//! signing key (delivery annotations, `accepted-by-broker` receipts, session challenges, the
//! operator statement), the franking MAC key (§9.4), key-transparency VRF and checkpoint keys,
//! and private member-feed anchors (§8.5). The seed is created from the operating system's
//! generator the first time the broker starts. Derived keys live only in zeroizing containers
//! with no `Debug` or serialization.
//!
//! A signing key is derived by seeding [`SeededRng`] with its HKDF output and generating the key
//! from it: each derived seed is secret and used exactly once.

use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;

use rtk_crypto::{
    BrokerFrankingKey, KeyClass, OsRng, SeededRng, SigningKey, VerifyingKey, hkdf_sha256,
    hmac_sha256,
};
use rtk_kt::{NoteRole, TransparencySigningKey, VrfKey};
use rtk_proto::{BrokerId, EntryHash, Scope};
use zeroize::Zeroizing;

use crate::error::{BrokerError, BrokerResult};

const SEED_FILE: &str = "broker.seed";
const SALT: &[u8] = b"ratatoskr.broker.keys/1";

/// The broker's keys.
pub struct BrokerKeys {
    signing: Arc<SigningKey>,
    franking: BrokerFrankingKey,
    member_journal: Zeroizing<[u8; 32]>,
    kt_vrf: Zeroizing<[u8; 32]>,
    kt_log: TransparencySigningKey,
    kt_host: TransparencySigningKey,
    kt_host_declaration: SigningKey,
}

impl BrokerKeys {
    /// Load the seed in `dir` (creating it on first use) and derive the keys. `log_name` names
    /// the KT checkpoint signer (C2SP key name).
    pub fn load_or_create(dir: &Path, log_name: &str) -> BrokerResult<Self> {
        let seed = load_or_create_seed(&dir.join(SEED_FILE))?;
        Self::from_seed(&seed, log_name)
    }

    /// Derive the keys from a seed (in-process brokers and tests).
    pub fn from_seed(seed: &[u8; 32], log_name: &str) -> BrokerResult<Self> {
        let signing_seed = derive(seed, b"signing")?;
        let signing =
            SigningKey::generate(&mut SeededRng::from_seed(*signing_seed), KeyClass::Broker);
        let franking = BrokerFrankingKey::from_bytes(*derive(seed, b"franking")?);
        let kt_vrf = derive(seed, b"kt-vrf")?;
        let kt_log =
            TransparencySigningKey::from_seed(log_name, NoteRole::Log, &*derive(seed, b"kt-log")?)?;
        let kt_host = TransparencySigningKey::from_seed(
            format!("{log_name}.host"),
            NoteRole::Witness,
            &*derive(seed, b"kt-host")?,
        )?;
        let kt_host_declaration = SigningKey::generate(
            &mut SeededRng::from_seed(*derive(seed, b"kt-host-declaration")?),
            KeyClass::Witness,
        );
        Ok(Self {
            signing: Arc::new(signing),
            franking,
            member_journal: derive(seed, b"member-journal-anchor")?,
            kt_vrf,
            kt_log,
            kt_host,
            kt_host_declaration,
        })
    }

    /// The broker's identity: the digest of its signing key.
    pub fn broker_id(&self) -> BrokerId {
        BrokerId::from_key(&self.signing.verifying_key())
    }

    /// The broker's public signing key, which endpoints pin as the sequencer key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }
    /// Provision public witness log pins before starting the broker; exposes no signer.
    pub fn transparency_key(&self) -> rtk_kt::TransparencyPublicKey {
        self.kt_log.public_key()
    }

    /// The public VRF key of the hosted log, for pinning it before the broker starts.
    pub fn transparency_vrf(&self) -> rtk_kt::VrfPublicKey {
        self.kt_vrf().public_key()
    }

    /// The witness policy endpoints pin for this broker's log when its own members operate it
    /// and no independent witness observes it (§5.1, §7.6). The broker's own co-signer dates the
    /// heads and counts as no witness.
    pub fn member_operated_witnesses(&self) -> BrokerResult<rtk_kt::WitnessPolicy> {
        let own = |what: &str| format!("{}/{what}", self.kt_host.public_key().name());
        let record = rtk_kt::WitnessRecord {
            name: self.kt_host.public_key().name().to_owned(),
            public_key: self.kt_host.public_key(),
            declared_operator: own("operator"),
            declared_infrastructure: own("host"),
            cosigning_endpoint: "/v1/kt/checkpoint".to_owned(),
            independence: rtk_kt::IndependenceStatement {
                controlling_entity: own("operator"),
                administrators: vec![own("operator")],
                hosting_account: own("host"),
                state_backend: own("state"),
                infrastructure: vec![own("host")],
            },
            declaration_key: self.kt_host_declaration.verifying_key(),
            declaration_signature: None,
        }
        .sign_declaration(&self.kt_host_declaration)?;
        Ok(rtk_kt::WitnessPolicy::member_operated(record)?)
    }

    /// The co-signer of a member-operated log.
    pub(crate) fn kt_host(&self) -> &TransparencySigningKey {
        &self.kt_host
    }

    pub(crate) fn signing(&self) -> &Arc<SigningKey> {
        &self.signing
    }

    pub(crate) fn signer(&self) -> crate::wire::Signer<'_> {
        crate::wire::Signer {
            broker: self.broker_id(),
            key: self.signing(),
            franking: self.franking(),
        }
    }

    pub(crate) fn franking(&self) -> &BrokerFrankingKey {
        &self.franking
    }

    /// Hide guesses about private journal bodies from members (PRD §8.5). The real journal
    /// hash stays unchanged for restoration and witnessing; genesis remains the public zero.
    pub(crate) fn member_journal_hash(
        &self,
        scope: Scope,
        hash: EntryHash,
    ) -> BrokerResult<EntryHash> {
        if hash == EntryHash::GENESIS {
            return Ok(hash);
        }
        Ok(EntryHash(hmac_sha256(
            self.member_journal.as_slice(),
            &rtk_codec::to_vec(&(scope, hash))?,
        )))
    }

    /// The key-transparency VRF key (a fresh handle on the same secret).
    pub(crate) fn kt_vrf(&self) -> VrfKey {
        VrfKey::from_secret(&self.kt_vrf)
    }

    pub(crate) fn kt_log(&self) -> &TransparencySigningKey {
        &self.kt_log
    }
}

fn derive(seed: &[u8; 32], label: &[u8]) -> BrokerResult<Zeroizing<[u8; 32]>> {
    let mut info = b"ratatoskr.broker.".to_vec();
    info.extend_from_slice(label);
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf_sha256(SALT, seed, &info, out.as_mut()).map_err(|e| BrokerError::from_outcome(&e))?;
    Ok(out)
}

fn load_or_create_seed(path: &Path) -> BrokerResult<Zeroizing<[u8; 32]>> {
    let config = |what: &str| BrokerError::Config(format!("{what}: {}", path.display()));
    match read_seed(path) {
        Ok(seed) => Ok(seed),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut seed = Zeroizing::new([0u8; 32]);
            rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, seed.as_mut());
            let mut file = rtk_crypto::private_fs::create(path)
                .map_err(|_| config("cannot create broker seed"))?;
            file.write_all(seed.as_ref())
                .and_then(|()| file.sync_all())
                .map_err(|_| config("cannot write broker seed"))?;
            Ok(seed)
        }
        Err(_) => Err(config("cannot open broker seed")),
    }
}

pub(crate) fn read_seed(path: &Path) -> std::io::Result<Zeroizing<[u8; 32]>> {
    let mut file = rtk_crypto::private_fs::open(path)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    file.read_exact(seed.as_mut())?;
    let mut extra = Zeroizing::new([0u8; 1]);
    if file.read(extra.as_mut())? != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "expected a 32-byte seed",
        ));
    }
    Ok(seed)
}
