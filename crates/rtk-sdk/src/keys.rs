//! Device keys (§4.1, §4.4) held through `rtk-crypto`'s [`KeyStore`].
//!
//! The device key is generated on the device and lives in the key store (for the §4.4 key file:
//! `0600`, Argon2id-wrapped, machine-bound, with its monotonic state counter). OpenMLS needs the
//! same Ed25519 key as its leaf signer ([`DeviceSigner`]), which is built from the key's 32-byte
//! seed, while `KeyStore` returns `SigningKey`s that never expose a seed. The library therefore
//! keeps the seed in the endpoint store HPKE-sealed (RFC 9180, the MLS provider's HPKE) to an
//! X25519 wrap key that itself lives in the key store, and checks on every load that the
//! unwrapped seed yields exactly the key-store device key. Without the key store the sealed seed
//! opens nothing, so copying the endpoint database never yields a live clone (§4.4).
//!
//! The same sealing holds other local secrets the endpoint must persist, such as a space's
//! capability-issuer seed.

use rtk_crypto::rand_core::{CryptoRng, Error as RandError, RngCore};
use rtk_crypto::{
    HpkeEnvelope, KeyClass, KeyStore, Rng, SigningKey, VerifyingKey, X25519Secret, hpke_open,
    hpke_seal,
};
use rtk_mls::DeviceSigner;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Result, SdkError};

/// Key-store entry of the device signing key.
pub const DEVICE_KEY: &str = "rtk-sdk.device";
/// Key-store entry of the key a device-key rotation in progress replaces the device key with
/// (§4.5), until the endpoint takes it into use.
pub(crate) const NEXT_DEVICE_KEY: &str = "rtk-sdk.device.next";
/// Key-store entry of the local wrap key that seals persisted local secrets.
pub const WRAP_KEY: &str = "rtk-sdk.wrap";

const DEVICE_SEED_INFO: &[u8] = b"ratatoskr.sdk.device-seed";

/// A local secret sealed to the key store's wrap key. Ciphertext only; safe to persist.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedLocal {
    envelope: HpkeEnvelope,
}

/// Seal `secret` to the key store's wrap key, creating the wrap key on first use.
pub(crate) fn seal_local(
    keystore: &dyn KeyStore,
    rng: &mut dyn Rng,
    info: &[u8],
    aad: &[u8],
    secret: &[u8],
) -> Result<SealedLocal> {
    let wrap = match keystore.agreement_key(WRAP_KEY)? {
        Some(key) => key,
        None => {
            let key = X25519Secret::generate(rng);
            keystore.put_agreement_key(WRAP_KEY, &key)?;
            key
        }
    };
    Ok(SealedLocal {
        envelope: hpke_seal(&wrap.public_key(), info, aad, secret)?,
    })
}

/// Open a secret sealed by [`seal_local`] with the same `info` and `aad`.
pub(crate) fn open_local(
    keystore: &dyn KeyStore,
    sealed: &SealedLocal,
    info: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    // The key store and the sealed record are this endpoint's own: a wrap key it no longer has, or
    // a record it no longer opens, is a fault of its storage, never a verdict on anything
    // received.
    let wrap = keystore
        .agreement_key(WRAP_KEY)?
        .ok_or_else(|| crate::store::missing("wrap key"))?;
    hpke_open(&wrap, info, aad, &sealed.envelope)
        .map_err(|_| crate::store::corrupt("sealed local secret"))
}

/// The device's signing key and its MLS leaf signer: one Ed25519 key in two wrappers.
pub struct DeviceKeys {
    signing: SigningKey,
    mls: DeviceSigner,
}

impl DeviceKeys {
    /// Generate key material before opening the store, so every handle can select the same
    /// transaction gate before its first database transaction. No key is persisted here.
    pub(crate) fn generate(rng: &mut dyn Rng) -> Result<(Self, Zeroizing<[u8; 32]>)> {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(seed.as_mut());
        Ok((Self::from_seed(&seed)?, seed))
    }

    pub(crate) fn persist(
        &self,
        keystore: &dyn KeyStore,
        rng: &mut dyn Rng,
        seed: &Zeroizing<[u8; 32]>,
    ) -> Result<SealedLocal> {
        let sealed = self.seal(keystore, rng, seed)?;
        keystore.put_signing_key(DEVICE_KEY, &self.signing)?;
        Ok(sealed)
    }

    /// Seal these keys' seed to the key store's wrap key, bound to their public key.
    pub(crate) fn seal(
        &self,
        keystore: &dyn KeyStore,
        rng: &mut dyn Rng,
        seed: &Zeroizing<[u8; 32]>,
    ) -> Result<SealedLocal> {
        seal_local(
            keystore,
            rng,
            DEVICE_SEED_INFO,
            &self.signing.verifying_key().to_bytes(),
            seed.as_ref(),
        )
    }

    /// The keys whose seed `sealed` holds, which must be exactly `public`'s.
    pub(crate) fn open(
        keystore: &dyn KeyStore,
        sealed: &SealedLocal,
        public: VerifyingKey,
    ) -> Result<Self> {
        let seed = open_local(keystore, sealed, DEVICE_SEED_INFO, &public.to_bytes())?;
        let seed: [u8; 32] = crate::store::exact(&seed, "device seed")?;
        let keys = Self::from_seed(&Zeroizing::new(seed))?;
        if keys.signing.verifying_key() != public {
            return Err(crate::store::corrupt("device key"));
        }
        Ok(keys)
    }

    /// Load the device key from `keystore` and rebuild its MLS signer from `sealed`. Fails closed
    /// unless the unwrapped seed yields exactly the stored device key. An endpoint stopped while
    /// taking a rotated key into use (§4.5) holds the new key's seed with the new key still under
    /// [`NEXT_DEVICE_KEY`]: that key becomes the device key.
    pub(crate) fn load(keystore: &dyn KeyStore, sealed: &SealedLocal) -> Result<Self> {
        let stored = keystore
            .signing_key(DEVICE_KEY)?
            .ok_or_else(|| crate::store::missing("device key"))?;
        let keys = match Self::open(keystore, sealed, stored.verifying_key()) {
            Ok(keys) => keys,
            Err(error) => {
                let Some(next) = keystore.signing_key(NEXT_DEVICE_KEY)? else {
                    return Err(error);
                };
                let keys = Self::open(keystore, sealed, next.verifying_key())?;
                keystore.put_signing_key(DEVICE_KEY, &next)?;
                keystore.remove(NEXT_DEVICE_KEY)?;
                return Ok(DeviceKeys {
                    signing: next,
                    mls: keys.mls,
                });
            }
        };
        Ok(DeviceKeys {
            signing: stored,
            mls: keys.mls,
        })
    }

    fn from_seed(seed: &Zeroizing<[u8; 32]>) -> Result<Self> {
        let mls = DeviceSigner::from_seed(seed.clone());
        let signing = SigningKey::generate(&mut SeedRng::new(seed), KeyClass::Device);
        if signing.verifying_key() != mls.verifying_key()? {
            return Err(SdkError::Invalid(
                "device signer does not match the device key",
            ));
        }
        Ok(DeviceKeys { signing, mls })
    }

    /// The device signing key, for Ratatoskr device statements.
    pub(crate) fn signing(&self) -> &SigningKey {
        &self.signing
    }

    /// The MLS leaf signer.
    pub(crate) fn mls(&self) -> &DeviceSigner {
        &self.mls
    }

    /// The device's public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }
}

/// Hands a fixed seed to a key generator that draws its secret from an RNG. Bytes past the seed
/// are zero; [`DeviceKeys::from_seed`] rejects any result that is not exactly the seed's key.
struct SeedRng {
    seed: Zeroizing<[u8; 32]>,
    used: usize,
}

impl SeedRng {
    fn new(seed: &Zeroizing<[u8; 32]>) -> Self {
        SeedRng {
            seed: seed.clone(),
            used: 0,
        }
    }
}

impl RngCore for SeedRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest {
            *byte = self.seed.get(self.used).copied().unwrap_or(0);
            self.used = self.used.saturating_add(1);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), RandError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for SeedRng {}

/// Reconstruct one private IPC token on both ends of an inherited bootstrap pipe. The caller
/// supplies a fresh 32-byte CSPRNG draw for this token only; all retained copies are zeroizing.
#[cfg(feature = "gateway")]
pub fn bootstrap_ipc_token(
    entropy: &Zeroizing<[u8; 32]>,
) -> std::result::Result<(rtk_ipc::TokenRegistry, rtk_ipc::ClientToken), rtk_ipc::IpcError> {
    let registry = rtk_ipc::TokenRegistry::new();
    let token = registry.mint(&mut SeedRng::new(entropy))?;
    Ok((registry, token))
}

/// Reconstruct the admission HPKE key from its shared, zeroizing seed.
pub(crate) fn agreement_from_seed(seed: &Zeroizing<[u8; 32]>) -> X25519Secret {
    X25519Secret::generate(&mut SeedRng::new(seed))
}
