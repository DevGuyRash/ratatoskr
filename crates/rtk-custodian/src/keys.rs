//! Custodian keys (§7.11, §17.5) and the custodian key backup policy (§7.9, §7.11 "Backups").
//!
//! The custodian holds four independent 32-byte seeds: its HPKE recipient key (envelopes are
//! sealed to it), its device-class signing key (relay certificates, use-ledger entries,
//! conformance statements), the bootstrap V key, the deployment fingerprint key K_fp, and the
//! key that seals its state records. The seeds live only in the custodian's store, sealed under
//! a wrapping key derived from an X25519 key in the platform `KeyStore` (the §4.4 key file:
//! 0600, Argon2id-wrapped, machine-bound). Keys are rebuilt from the seeds through the
//! injected-RNG constructors of `rtk-crypto`, so no other component ever holds them.
//!
//! Custodian keys are excluded from every backup unless the user opts in with the exact
//! declaration below, and then only wrapped (HPKE) under the user's recovery key. A backup never
//! contains a partitioned slice or any other custodian state.
use crate::error::{Error, Result};
use rtk_crypto::{
    AeadKey, AeadNonce, HpkeEnvelope, KeyClass, KeyStore, Rng, SeededRng, SigningKey, VerifyingKey,
    X25519Public, X25519Secret,
};
use rtk_secrets::CustodianId;
use rtk_types::{Outcome, PrincipalId};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

const WRAP_KEY_NAME: &str = "rtk-custodian.wrap";
// Memory key stores may be shared by several members. Their get/put pair must
// not replace the wrapping key while a concurrent initial store commit uses it.
// File key stores already hold an exclusive process lock for their lifetime.
static KEY_CREATION: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The exact words a user signs to opt in to backing up custodian keys (§7.11 "Backups").
pub const BACKUP_DECLARATION: &str = "I opt in to backing up this custodian's keys under my recovery key. Anyone who holds the recovery key can open every secret sealed to this custodian. Budget slices are never backed up.";

#[derive(Serialize, Deserialize)]
pub(crate) struct Seeds {
    hpke: [u8; 32],
    device: [u8; 32],
    verifier: [u8; 32],
    fingerprint: [u8; 32],
    state: [u8; 32],
}
impl Drop for Seeds {
    fn drop(&mut self) {
        self.hpke.zeroize();
        self.device.zeroize();
        self.verifier.zeroize();
        self.fingerprint.zeroize();
        self.state.zeroize();
    }
}
impl Seeds {
    fn generate(rng: &mut dyn Rng) -> Self {
        let mut seeds = Self {
            hpke: [0; 32],
            device: [0; 32],
            verifier: [0; 32],
            fingerprint: [0; 32],
            state: [0; 32],
        };
        for seed in [
            &mut seeds.hpke,
            &mut seeds.device,
            &mut seeds.verifier,
            &mut seeds.fingerprint,
            &mut seeds.state,
        ] {
            rng.fill_bytes(seed);
        }
        seeds
    }
}

/// The custodian's key material. No accessor returns a private key or seed.
pub struct CustodianKeys {
    namespace: Option<String>,
    hpke: X25519Secret,
    hpke_public: X25519Public,
    device: SigningKey,
    verifier: SigningKey,
    fingerprint: Zeroizing<[u8; 32]>,
    state: AeadKey,
    /// The secret drop boxes' receiver identities are derived from this (§13.5).
    drop_box: Zeroizing<[u8; 32]>,
    seeds: Zeroizing<Vec<u8>>,
}

/// A sealed copy of the seeds, stored by the custodian under its key-store wrapping key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedSeeds {
    nonce: [u8; 12],
    #[serde(with = "serde_bytes")]
    ciphertext: Vec<u8>,
}

/// A custodian key backup: the seeds HPKE-sealed to the user's recovery key (§7.9). It exists
/// only after an explicit opt-in with [`BACKUP_DECLARATION`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyBackup {
    /// The custodian whose keys these are.
    pub custodian: X25519Public,
    /// The recovery key it is sealed to.
    pub recovery_key: X25519Public,
    /// The declaration the user signed.
    pub declaration: String,
    /// The sealed seeds.
    pub envelope: HpkeEnvelope,
}

fn derive(seed: &[u8; 32], label: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    rtk_crypto::hkdf_sha256(b"ratatoskr.custodian.seed", seed, label, out.as_mut())?;
    Ok(out)
}

fn wrap_key(store: &dyn KeyStore, rng: &mut dyn Rng) -> Result<AeadKey> {
    let _creation = KEY_CREATION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let wrap = match store.agreement_key(WRAP_KEY_NAME)? {
        Some(key) => key,
        None => {
            let key = X25519Secret::generate(rng);
            store.put_agreement_key(WRAP_KEY_NAME, &key)?;
            key
        }
    };
    // DH with its own public key: a value only the holder of the key-store key can compute.
    let shared = wrap.diffie_hellman(&wrap.public_key())?;
    let mut bytes = Zeroizing::new([0u8; 32]);
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.custodian.wrap",
        shared.as_ref(),
        b"seeds",
        bytes.as_mut(),
    )?;
    Ok(AeadKey::from_bytes(bytes))
}

impl CustodianKeys {
    /// Generate fresh seeds and wrap them for storage.
    pub(crate) fn generate(
        store: &dyn KeyStore,
        rng: &mut dyn Rng,
    ) -> Result<(Self, WrappedSeeds)> {
        let seeds = Seeds::generate(rng);
        let wrapped = Self::wrap(&seeds, store, rng)?;
        Ok((Self::from_seeds(seeds)?, wrapped))
    }

    /// Unwrap stored seeds with the key-store wrapping key.
    pub(crate) fn unwrap(
        wrapped: &WrappedSeeds,
        store: &dyn KeyStore,
        rng: &mut dyn Rng,
    ) -> Result<Self> {
        let key = wrap_key(store, rng)?;
        let plain = key
            .open(
                &AeadNonce(wrapped.nonce),
                b"ratatoskr.custodian.seeds",
                &wrapped.ciphertext,
            )
            .map_err(|_| Error::new(Outcome::DecryptFailed, "custodian seeds do not open"))?;
        let seeds: Seeds = rtk_codec::from_slice(&plain)?;
        Self::from_seeds(seeds)
    }

    fn wrap(seeds: &Seeds, store: &dyn KeyStore, rng: &mut dyn Rng) -> Result<WrappedSeeds> {
        let key = wrap_key(store, rng)?;
        let nonce = AeadNonce::random(rng);
        let plain = Zeroizing::new(rtk_codec::to_vec(seeds)?);
        Ok(WrappedSeeds {
            nonce: nonce.0,
            ciphertext: key.seal(&nonce, b"ratatoskr.custodian.seeds", &plain)?,
        })
    }

    fn from_seeds(seeds: Seeds) -> Result<Self> {
        let hpke =
            X25519Secret::generate(&mut SeededRng::from_seed(*derive(&seeds.hpke, b"hpke")?));
        let device = SigningKey::generate(
            &mut SeededRng::from_seed(*derive(&seeds.device, b"device")?),
            KeyClass::Device,
        );
        let verifier = SigningKey::generate(
            &mut SeededRng::from_seed(*derive(&seeds.verifier, b"verifier")?),
            KeyClass::Verifier,
        );
        Ok(Self {
            namespace: None,
            hpke_public: hpke.public_key(),
            hpke,
            device,
            verifier,
            fingerprint: derive(&seeds.fingerprint, b"fingerprint")?,
            state: AeadKey::from_bytes(derive(&seeds.state, b"state")?),
            drop_box: derive(&seeds.hpke, b"drop-box")?,
            seeds: Zeroizing::new(rtk_codec::to_vec(&seeds)?),
        })
    }

    /// A deployment shares only its register, fingerprint and anchoring material.
    /// Envelope and statement keys remain in each member's own platform key store.
    pub(crate) fn member(mut self, store: &dyn KeyStore, rng: &mut dyn Rng) -> Result<Self> {
        let _creation = KEY_CREATION
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = match store.agreement_key("rtk-custodian.identity")? {
            Some(key) => key,
            None => {
                let key = X25519Secret::generate(rng);
                store.put_agreement_key("rtk-custodian.identity", &key)?;
                key
            }
        };
        let shared = key.diffie_hellman(&key.public_key())?;
        let mut seeds: Seeds = rtk_codec::from_slice(&self.seeds)?;
        rtk_crypto::hkdf_sha256(
            b"ratatoskr.custodian.identity",
            shared.as_ref(),
            b"hpke",
            &mut seeds.hpke,
        )?;
        rtk_crypto::hkdf_sha256(
            b"ratatoskr.custodian.identity",
            shared.as_ref(),
            b"device",
            &mut seeds.device,
        )?;
        self = Self::from_seeds(seeds)?;
        self.namespace = Some(format!(
            "custodian/{}/",
            data_encoding::HEXLOWER.encode(&self.custodian_id().0)
        ));
        Ok(self)
    }

    pub(crate) fn shared_deployment(&self) -> bool {
        self.namespace.is_some()
    }
    fn global_record(name: &str) -> bool {
        matches!(name, "registry" | "reflection") || name.starts_with("issuer-scope/")
    }
    pub(crate) fn record_key(&self, name: &str) -> String {
        match &self.namespace {
            Some(prefix) if !Self::global_record(name) => format!("{prefix}{name}"),
            _ => name.to_owned(),
        }
    }
    pub(crate) fn local_record<'a>(&self, name: &'a str) -> Option<&'a str> {
        if Self::global_record(name) {
            return Some(name);
        }
        match &self.namespace {
            Some(prefix) => name.strip_prefix(prefix),
            None if !name.starts_with("custodian/") => Some(name),
            None => None,
        }
    }

    /// The custodian's HPKE public key: secret envelopes are sealed to it (published in KT
    /// through a device-signed `CustodianKeyCertificate`).
    pub fn custodian_key(&self) -> X25519Public {
        self.hpke_public
    }

    /// The custodian identity rtk-secrets decisions name: its exact recipient key.
    pub fn custodian_id(&self) -> CustodianId {
        CustodianId::from(self.hpke_public)
    }

    /// The custodian's device-class statement key (relay certificates, use-ledger entries,
    /// conformance statements).
    pub fn statement_key(&self) -> rtk_crypto::VerifyingKey {
        self.device.verifying_key()
    }

    /// The bootstrap V's verifying key.
    pub fn verifier_key(&self) -> VerifyingKey {
        self.verifier.verifying_key()
    }

    /// The bootstrap V's principal identity, derived from its key.
    pub fn verifier_principal(&self) -> PrincipalId {
        let digest = rtk_crypto::sha256(&self.verifier.verifying_key().to_bytes());
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        PrincipalId::from_bytes(id)
    }

    pub(crate) fn hpke(&self) -> &X25519Secret {
        &self.hpke
    }
    pub(crate) fn device(&self) -> &SigningKey {
        &self.device
    }
    pub(crate) fn state_key(&self) -> &AeadKey {
        &self.state
    }

    /// The receiver identity of one secret drop box.
    pub(crate) fn drop_box(
        &self,
        drop_box: &[u8; 32],
    ) -> Result<rtk_links::deposits::ReceiverIdentity> {
        let seed = derive(&self.drop_box, drop_box)?;
        rtk_links::deposits::ReceiverIdentity::from_secret(&seed)
            .map_err(|_| Error::new(Outcome::Failed, "drop box identity"))
    }

    /// The keyed fingerprint fp(v) = HMAC(K_fp, v) (CI-3′). K_fp never leaves the custodian.
    pub(crate) fn fingerprint(&self, value: &[u8]) -> [u8; 32] {
        rtk_crypto::hmac_sha256(self.fingerprint.as_ref(), value)
    }

    /// Back up the custodian keys, wrapped under the user's recovery key. Refused with
    /// `ceremony-required` unless the user's opt-in carries the exact declaration.
    pub fn backup(&self, recovery_key: X25519Public, declaration: &str) -> Result<KeyBackup> {
        if declaration != BACKUP_DECLARATION {
            return Err(Error::new(
                Outcome::CeremonyRequired,
                "custodian keys are backed up only on opt-in with the declaration",
            ));
        }
        let envelope = rtk_crypto::hpke_seal(
            &recovery_key,
            b"ratatoskr.custodian.key-backup",
            declaration.as_bytes(),
            &self.seeds,
        )?;
        Ok(KeyBackup {
            custodian: self.hpke_public,
            recovery_key,
            declaration: declaration.to_owned(),
            envelope,
        })
    }

    /// Restore keys from a backup opened with the recovery key on a new machine, and wrap them
    /// under this machine's key store.
    pub fn restore_backup(
        backup: &KeyBackup,
        recovery: &X25519Secret,
        store: &dyn KeyStore,
        rng: &mut dyn Rng,
    ) -> Result<(Self, WrappedSeeds)> {
        let plain = rtk_crypto::hpke_open(
            recovery,
            b"ratatoskr.custodian.key-backup",
            backup.declaration.as_bytes(),
            &backup.envelope,
        )?;
        let seeds: Seeds = rtk_codec::from_slice(&plain)?;
        let wrapped = Self::wrap(&seeds, store, rng)?;
        let keys = Self::from_seeds(seeds)?;
        if keys.custodian_key() != backup.custodian {
            return Err(Error::malformed("backup names another custodian"));
        }
        Ok((keys, wrapped))
    }
}
