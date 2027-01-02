//! C2SP-only keys and the RFC 9381 exact-match VRF. Ratatoskr statements use rtk-crypto keys.

use crate::error::KtError;
use ed25519_dalek::Signer as _;
use rtk_crypto::Rng;
use serde::{Deserialize, Serialize};
use vrf_rfc9381::ec::edwards25519::tai::{
    EdVrfEdwards25519TaiPublicKey, EdVrfEdwards25519TaiSecretKey,
};
use vrf_rfc9381::{Proof as _, Prover as _, Verifier as _};
use zeroize::Zeroizing;

pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name
            .chars()
            .any(|c| c == '+' || c.is_control() || c.is_whitespace())
}

/// C2SP uses adopted raw formats, so its keys are confined to exactly one purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoteRole {
    Log,
    Witness,
}

/// A zeroizing, non-cloneable C2SP signing key. No public arbitrary-message signer is exposed.
pub struct TransparencySigningKey {
    name: String,
    key: ed25519_dalek::SigningKey,
    role: NoteRole,
}
impl TransparencySigningKey {
    pub fn generate(
        name: impl Into<String>,
        role: NoteRole,
        rng: &mut dyn Rng,
    ) -> Result<Self, KtError> {
        let mut seed = Zeroizing::new([0; 32]);
        rng.fill_bytes(seed.as_mut());
        Self::from_seed(name, role, &seed)
    }
    pub fn from_seed(
        name: impl Into<String>,
        role: NoteRole,
        seed: &[u8; 32],
    ) -> Result<Self, KtError> {
        let name = name.into();
        if !valid_name(&name) {
            return Err(KtError::Malformed("signer name"));
        }
        Ok(Self {
            name,
            key: ed25519_dalek::SigningKey::from_bytes(seed),
            role,
        })
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn public_key(&self) -> TransparencyPublicKey {
        TransparencyPublicKey {
            name: self.name.clone(),
            bytes: self.key.verifying_key().to_bytes(),
        }
    }
    pub(crate) fn sign_c2sp(&self, role: NoteRole, message: &[u8]) -> Result<[u8; 64], KtError> {
        if self.role != role {
            return Err(KtError::SignatureInvalid);
        }
        Ok(self.key.sign(message).to_bytes())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "(String, [u8;32])", into = "(String, [u8;32])")]
pub struct TransparencyPublicKey {
    name: String,
    bytes: [u8; 32],
}
impl TryFrom<(String, [u8; 32])> for TransparencyPublicKey {
    type Error = KtError;
    fn try_from((name, bytes): (String, [u8; 32])) -> Result<Self, Self::Error> {
        Self::new(name, bytes)
    }
}
impl From<TransparencyPublicKey> for (String, [u8; 32]) {
    fn from(key: TransparencyPublicKey) -> Self {
        (key.name, key.bytes)
    }
}
impl TransparencyPublicKey {
    pub fn new(name: impl Into<String>, bytes: [u8; 32]) -> Result<Self, KtError> {
        let name = name.into();
        if !valid_name(&name) {
            return Err(KtError::Malformed("signer name"));
        }
        let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            .map_err(|_| KtError::Malformed("Ed25519 public key"))?;
        if key.is_weak() {
            return Err(KtError::Malformed("weak Ed25519 public key"));
        }
        Ok(Self { name, bytes })
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn to_bytes(&self) -> [u8; 32] {
        self.bytes
    }
    pub fn key_id(&self) -> u32 {
        self.key_id_with_type(1)
    }
    pub fn key_id_with_type(&self, key_type: u8) -> u32 {
        let hash =
            rtk_crypto::sha256(&[self.name.as_bytes(), b"\n", &[key_type], &self.bytes].concat());
        u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]])
    }
    pub fn verifier_key(&self) -> Result<String, KtError> {
        let encoded = data_encoding::BASE64.encode(&[&[1][..], &self.bytes].concat());
        Ok(format!("{}+{:08x}+{encoded}", self.name, self.key_id()))
    }
    pub(crate) fn verify_message(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&self.bytes) else {
            return false;
        };
        let Ok(signature) = <[u8; 64]>::try_from(signature) else {
            return false;
        };
        key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&signature))
            .is_ok()
    }
}

/// An RFC 9381 ECVRF key pair for the exact-match index. It is intentionally separate from all
/// Ed25519 signing keys. The crate is unaudited, so callers should report evidence status
/// `unreviewed` for guarantees depending on this index.
pub struct VrfKey {
    secret: Zeroizing<[u8; 32]>,
    public: VrfPublicKey,
}

impl VrfKey {
    /// Generate an RFC 9381 Edwards25519-Tai key pair from injected randomness.
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut secret = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(secret.as_mut());
        Self::from_secret(&secret)
    }

    /// Build a key pair from a seed. The public half is the Ed25519-compatible compressed base
    /// point for this seed, as required by RFC 9381's Edwards25519 suite.
    pub fn from_secret(secret: &[u8; 32]) -> Self {
        let signing = ed25519_dalek::SigningKey::from_bytes(secret);
        let public = VrfPublicKey(signing.verifying_key().to_bytes());
        Self {
            secret: Zeroizing::new(*secret),
            public,
        }
    }

    /// The public key used to verify lookup proofs.
    pub fn public_key(&self) -> VrfPublicKey {
        self.public
    }

    /// Produce a proof and its 64-byte VRF output for `alpha`.
    pub fn prove(&self, alpha: &[u8]) -> Result<VrfProof, KtError> {
        let secret = EdVrfEdwards25519TaiSecretKey::from_slice(self.secret.as_slice())?;
        let proof = secret.prove(alpha)?;
        let pi = proof.encode_to_pi();
        // The upstream crate currently accepts scalar-malleated encodings. Enforce the RFC
        // canonical decode/re-encode rule before exposing a proof.
        let decoded = vrf_rfc9381::ec::edwards25519::EdVrfProof::decode_pi(&pi)?;
        if decoded.encode_to_pi() != pi {
            return Err(KtError::Malformed("non-canonical VRF proof"));
        }
        let output =
            decoded.proof_to_hash(vrf_rfc9381::Ciphersuite::ECVRF_EDWARDS25519_SHA512_TAI)?;
        Ok(VrfProof {
            pi,
            output: output.to_vec(),
        })
    }
}

/// A compressed RFC 9381 VRF public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VrfPublicKey([u8; 32]);

impl VrfPublicKey {
    /// Construct from a compressed Edwards25519 public point.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, KtError> {
        EdVrfEdwards25519TaiPublicKey::from_slice(&bytes)?;
        Ok(Self(bytes))
    }

    /// Raw compressed public point.
    pub fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Verify a proof and return its VRF output.
    pub fn verify(self, alpha: &[u8], proof: &VrfProof) -> Result<Vec<u8>, KtError> {
        let decoded = vrf_rfc9381::ec::edwards25519::EdVrfProof::decode_pi(&proof.pi)?;
        if decoded.encode_to_pi() != proof.pi {
            return Err(KtError::Malformed("non-canonical VRF proof"));
        }
        let key = EdVrfEdwards25519TaiPublicKey::from_slice(&self.0)?;
        let output = key.verify(alpha, decoded)?;
        let output = output.to_vec();
        if output != proof.output {
            return Err(KtError::SignatureInvalid);
        }
        Ok(output)
    }
}

/// A serialized RFC 9381 proof and its checked output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VrfProof {
    /// The 80-byte proof string.
    #[serde(with = "serde_bytes")]
    pub pi: Vec<u8>,
    /// The 64-byte proof-to-hash output used as the exact-match index.
    #[serde(with = "serde_bytes")]
    pub output: Vec<u8>,
}

impl VrfProof {
    /// The raw proof bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.pi
    }
}
