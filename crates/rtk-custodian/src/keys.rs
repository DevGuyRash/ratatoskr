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
//! **Rotation (§4.5).** Only the recipient key is replaced; the others name this custodian's
//! records and statements, which outlive it. What was signed before names the replaced key for
//! good (a creator's policy and its slices, a relay certificate), so the custodian keeps the
//! *public* half of each and answers to it. The new seed is wrapped under a new key of the
//! platform key store, the store commits it together with every envelope sealed again to it, and
//! the replaced wrapping key is then destroyed: no copy of the store, its free pages or its log
//! opens the replaced recipient key afterwards.
//!
//! Custodian keys are excluded from every backup unless the user opts in with the exact
//! declaration below, and then only wrapped (HPKE) under a key of that backup's own, which the
//! user's recovery key wraps. A backup never
//! contains a partitioned slice or any other custodian state.
use crate::error::{Error, Result};
use rtk_crypto::{
    AeadKey, AeadNonce, HpkeEnvelope, KeyClass, KeyStore, Rng, SeededRng, SigningKey, VerifyingKey,
    X25519Public, X25519Secret,
};
use rtk_secrets::CustodianId;
use rtk_types::{Outcome, PrincipalId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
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
    /// The recipient keys rotated away from, newest first.
    #[serde(default)]
    earlier: Vec<X25519Public>,
    /// The first of them, once there was a rotation.
    #[serde(default)]
    first: Option<X25519Public>,
    /// What the drop boxes' identities are derived from, once a rotation replaced the seed it came
    /// from: open boxes keep their recipient (§13.5).
    #[serde(default)]
    drop_box: Option<[u8; 32]>,
}
impl Drop for Seeds {
    fn drop(&mut self) {
        self.hpke.zeroize();
        self.device.zeroize();
        self.verifier.zeroize();
        self.fingerprint.zeroize();
        self.state.zeroize();
        self.drop_box.zeroize();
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
            earlier: Vec::new(),
            first: None,
            drop_box: None,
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
    recipient: std::sync::RwLock<Arc<Recipient>>,
    device: SigningKey,
    verifier: SigningKey,
    fingerprint: Zeroizing<[u8; 32]>,
    state: AeadKey,
    /// The secret drop boxes' receiver identities are derived from this (§13.5).
    drop_box: Zeroizing<[u8; 32]>,
}

/// The key envelopes are sealed to, and what a rotation replaces with it.
pub(crate) struct Recipient {
    hpke: X25519Secret,
    public: X25519Public,
    earlier: Vec<X25519Public>,
    first: Option<X25519Public>,
    /// Every seed, as wrapped in the store.
    seeds: Zeroizing<Vec<u8>>,
    /// The platform key-store key they are wrapped under.
    wrap: u64,
}

impl Recipient {
    fn new(seeds: &Seeds, wrap: u64) -> Result<Self> {
        let hpke =
            X25519Secret::generate(&mut SeededRng::from_seed(*derive(&seeds.hpke, b"hpke")?));
        Ok(Self {
            public: hpke.public_key(),
            hpke,
            earlier: seeds.earlier.clone(),
            first: seeds.first,
            seeds: Zeroizing::new(rtk_codec::to_vec(seeds)?),
            wrap,
        })
    }
    pub(crate) fn public(&self) -> X25519Public {
        self.public
    }
    pub(crate) fn hpke(&self) -> &X25519Secret {
        &self.hpke
    }
}

/// How many replaced recipient keys a custodian still answers to. A policy older than that many
/// rotations has to be issued again.
const MAX_EARLIER: usize = 32;

/// A sealed copy of the seeds, stored by the custodian under its key-store wrapping key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedSeeds {
    /// Which of the platform key store's wrapping keys opens it: one more after each rotation.
    #[serde(default)]
    wrap: u64,
    nonce: [u8; 12],
    #[serde(with = "serde_bytes")]
    ciphertext: Vec<u8>,
}

/// A custodian key backup: the seeds HPKE-sealed to the backup's own key, which the user's recovery
/// key wraps (§7.9). It exists only after an explicit opt-in with [`BACKUP_DECLARATION`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyBackup {
    /// The custodian whose keys these are.
    pub custodian: X25519Public,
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

fn wrap_name(index: u64) -> String {
    match index {
        0 => WRAP_KEY_NAME.to_owned(),
        index => format!("{WRAP_KEY_NAME}.{index}"),
    }
}

fn wrap_key(store: &dyn KeyStore, index: u64, rng: &mut dyn Rng) -> Result<AeadKey> {
    let name = wrap_name(index);
    let _creation = KEY_CREATION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let wrap = match store.agreement_key(&name)? {
        Some(key) => key,
        None => {
            let key = X25519Secret::generate(rng);
            store.put_agreement_key(&name, &key)?;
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
        let wrapped = Self::wrap(&seeds, 0, store, rng)?;
        Ok((Self::from_seeds(seeds, 0)?, wrapped))
    }

    /// Unwrap stored seeds with the key-store wrapping key.
    pub(crate) fn unwrap(
        wrapped: &WrappedSeeds,
        store: &dyn KeyStore,
        rng: &mut dyn Rng,
    ) -> Result<Self> {
        let key = wrap_key(store, wrapped.wrap, rng)?;
        let plain = key
            .open(
                &AeadNonce(wrapped.nonce),
                b"ratatoskr.custodian.seeds",
                &wrapped.ciphertext,
            )
            .map_err(|_| Error::new(Outcome::DecryptFailed, "custodian seeds do not open"))?;
        let seeds: Seeds = rtk_codec::from_slice(&plain).map_err(Error::unreadable)?;
        let keys = Self::from_seeds(seeds, wrapped.wrap)?;
        // A rotation that stopped before or after its commit left one wrapping key too many.
        keys.destroy_replaced(store)?;
        Ok(keys)
    }

    fn wrap(
        seeds: &Seeds,
        index: u64,
        store: &dyn KeyStore,
        rng: &mut dyn Rng,
    ) -> Result<WrappedSeeds> {
        let key = wrap_key(store, index, rng)?;
        let nonce = AeadNonce::random(rng);
        let plain = Zeroizing::new(rtk_codec::to_vec(seeds)?);
        Ok(WrappedSeeds {
            wrap: index,
            nonce: nonce.0,
            ciphertext: key.seal(&nonce, b"ratatoskr.custodian.seeds", &plain)?,
        })
    }

    /// The next recipient key, wrapped for the store and in force nowhere yet. Its wrapping key
    /// is in the platform key store when this returns.
    pub(crate) fn next_recipient(
        &self,
        store: &dyn KeyStore,
        rng: &mut dyn Rng,
    ) -> Result<(Recipient, WrappedSeeds)> {
        if self.shared_deployment() {
            return Err(Error::new(
                Outcome::CapabilityAbsent,
                "a deployment member's key is not rotated in place",
            ));
        }
        let current = self.recipient();
        let index = current
            .wrap
            .checked_add(1)
            .ok_or_else(|| Error::failed("wrapping key index"))?;
        let mut seeds: Seeds = rtk_codec::from_slice(&current.seeds)?;
        seeds.drop_box.get_or_insert(*self.drop_box);
        rng.fill_bytes(&mut seeds.hpke);
        seeds.earlier.insert(0, current.public);
        seeds.first.get_or_insert(current.public);
        seeds.earlier.truncate(MAX_EARLIER);
        // Left by a rotation that never committed: nothing was ever sealed under it.
        store.remove(&wrap_name(index))?;
        let wrapped = Self::wrap(&seeds, index, store, rng)?;
        Ok((Recipient::new(&seeds, index)?, wrapped))
    }

    /// The recipient key in force.
    pub(crate) fn recipient(&self) -> Arc<Recipient> {
        self.recipient
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Put `next` in force. The store holds it, with every envelope sealed to it.
    pub(crate) fn adopt(&self, next: Recipient) {
        *self
            .recipient
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(next);
    }

    /// Destroy the wrapping keys beside the one in force: with the last of them goes every way
    /// to a replaced recipient key.
    pub(crate) fn destroy_replaced(&self, store: &dyn KeyStore) -> Result<()> {
        let index = self.recipient().wrap;
        if let Some(replaced) = index.checked_sub(1) {
            store.remove(&wrap_name(replaced))?;
        }
        if let Some(unused) = index.checked_add(1) {
            store.remove(&wrap_name(unused))?;
        }
        Ok(())
    }

    fn from_seeds(seeds: Seeds, wrap: u64) -> Result<Self> {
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
            recipient: std::sync::RwLock::new(Arc::new(Recipient::new(&seeds, wrap)?)),
            device,
            verifier,
            fingerprint: derive(&seeds.fingerprint, b"fingerprint")?,
            state: AeadKey::from_bytes(derive(&seeds.state, b"state")?),
            drop_box: match seeds.drop_box {
                Some(root) => Zeroizing::new(root),
                None => derive(&seeds.hpke, b"drop-box")?,
            },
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
        let mut seeds: Seeds = rtk_codec::from_slice(&self.recipient().seeds)?;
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
        self = Self::from_seeds(seeds, 0)?;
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
        self.recipient().public
    }

    /// The recipient keys this custodian rotated away from, newest first. Policies and relay
    /// certificates may still name them; nothing is sealed to one.
    pub fn earlier_keys(&self) -> Vec<X25519Public> {
        self.recipient().earlier.clone()
    }

    /// The custodian identity rtk-secrets decisions name: its exact recipient key.
    pub fn custodian_id(&self) -> CustodianId {
        CustodianId::from(self.custodian_key())
    }

    /// The single principal whose envelope belongs here (§7.11). A rotated key
    /// still names this custodian and cannot give it a second recipient.
    pub(crate) fn local_recipient<'a>(
        &self,
        policy: &'a rtk_secrets::policy::UsePolicy,
    ) -> Result<&'a rtk_secrets::policy::Recipient> {
        let keys = self.recipient();
        let mut rows = policy.recipients.iter().filter(|row| {
            let key = X25519Public::from_bytes(row.custodian.0);
            key == keys.public || keys.earlier.contains(&key)
        });
        let local = rows
            .next()
            .ok_or_else(|| Error::denied("this custodian is not a recipient of the policy"))?;
        if rows.next().is_some() {
            return Err(Error::policy(
                "one secret per principal on a shared custodian",
            ));
        }
        Ok(local)
    }

    /// The name `policy` has for this custodian: its recipient key, or the one it had when the
    /// policy was signed (§4.5). A custodian the policy does not name is its present key.
    pub(crate) fn named_in(&self, policy: &rtk_secrets::policy::UsePolicy) -> CustodianId {
        let recipient = self.recipient();
        std::iter::once(&recipient.public)
            .chain(&recipient.earlier)
            .map(|key| CustodianId::from(*key))
            .find(|id| policy.recipients.iter().any(|r| r.custodian == *id))
            .unwrap_or_else(|| CustodianId::from(recipient.public))
    }

    /// Whether the next rotation would make this custodian forget the name `policy` has for it,
    /// after which nothing could use the secret any more.
    pub(crate) fn would_forget(&self, policy: &rtk_secrets::policy::UsePolicy) -> bool {
        let recipient = self.recipient();
        recipient.earlier.len() >= MAX_EARLIER
            && recipient
                .earlier
                .last()
                .is_some_and(|key| CustodianId::from(*key) == self.named_in(policy))
    }

    /// The name this custodian's leakage slices are held under: its first recipient key. Slices
    /// belong to a lineage and not to a policy, so a rotation neither moves nor renews one
    /// (R-CONT).
    pub(crate) fn ledger_owner(&self) -> CustodianId {
        let recipient = self.recipient();
        CustodianId::from(recipient.first.unwrap_or(recipient.public))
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

    /// Back up the custodian keys, wrapped under `key`, the backup's own. Refused with
    /// `ceremony-required` unless the user's opt-in carries the exact declaration.
    pub fn backup(&self, key: X25519Public, declaration: &str) -> Result<KeyBackup> {
        if declaration != BACKUP_DECLARATION {
            return Err(Error::new(
                Outcome::CeremonyRequired,
                "custodian keys are backed up only on opt-in with the declaration",
            ));
        }
        let recipient = self.recipient();
        let envelope = rtk_crypto::hpke_seal(
            &key,
            b"ratatoskr.custodian.key-backup",
            declaration.as_bytes(),
            &recipient.seeds,
        )?;
        Ok(KeyBackup {
            custodian: recipient.public,
            declaration: declaration.to_owned(),
            envelope,
        })
    }

    /// Restore keys from a backup opened with its own key on a new machine, and wrap them
    /// under this machine's key store.
    pub fn restore_backup(
        backup: &KeyBackup,
        key: &X25519Secret,
        store: &dyn KeyStore,
        rng: &mut dyn Rng,
    ) -> Result<(Self, WrappedSeeds)> {
        let plain = rtk_crypto::hpke_open(
            key,
            b"ratatoskr.custodian.key-backup",
            backup.declaration.as_bytes(),
            &backup.envelope,
        )?;
        let seeds: Seeds = rtk_codec::from_slice(&plain).map_err(Error::unreadable)?;
        let wrapped = Self::wrap(&seeds, 0, store, rng)?;
        let keys = Self::from_seeds(seeds, 0)?;
        if keys.custodian_key() != backup.custodian {
            return Err(Error::malformed("backup names another custodian"));
        }
        Ok((keys, wrapped))
    }
}
