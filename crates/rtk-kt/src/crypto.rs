//! Key wrappers used by the adopted signed-note and RFC 9381 formats.

use crate::error::KtError;
use ed25519_dalek::Signer as _;
use rtk_crypto::Rng;
use serde::{Deserialize, Serialize};
use signature::Error as SignatureError;
use vrf_rfc9381::ec::edwards25519::tai::{
    EdVrfEdwards25519TaiPublicKey, EdVrfEdwards25519TaiSecretKey,
};
use vrf_rfc9381::{Proof as _, Prover as _, Verifier as _};
use zeroize::Zeroizing;

/// A named Ed25519 key used only for transparency notes, witness cosignatures, or release
/// signatures. The private key is zeroized and deliberately has no formatting or serialization.
pub struct TransparencySigningKey {
    name: String,
    key: ed25519_dalek::SigningKey,
}

impl TransparencySigningKey {
    /// Generate a named key from injected randomness.
    pub fn generate(name: impl Into<String>, rng: &mut dyn Rng) -> Result<Self, KtError> {
        let mut rng = rng;
        let name = name.into();
        if !signed_note::is_key_name_valid(&name) {
            return Err(KtError::Malformed("signer name"));
        }
        Ok(Self {
            name,
            key: ed25519_dalek::SigningKey::generate(&mut rng),
        })
    }

    /// Rebuild a key from a seed held by a key store.
    pub fn from_seed(name: impl Into<String>, seed: [u8; 32]) -> Result<Self, KtError> {
        let name = name.into();
        if !signed_note::is_key_name_valid(&name) {
            return Err(KtError::Malformed("signer name"));
        }
        Ok(Self {
            name,
            key: ed25519_dalek::SigningKey::from_bytes(&seed),
        })
    }

    /// The key name used in a signed-note signature line.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The public key and C2SP key identifier.
    pub fn public_key(&self) -> TransparencyPublicKey {
        TransparencyPublicKey::new(self.name.clone(), self.key.verifying_key().to_bytes())
    }

    /// Sign an arbitrary message for the caller's protocol domain. Callers must construct the
    /// domain-separated message; this method is private to the protocol wrappers below.
    pub(crate) fn sign_message(&self, message: &[u8]) -> [u8; 64] {
        self.key.sign(message).to_bytes()
    }
}

impl Clone for TransparencySigningKey {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            key: self.key.clone(),
        }
    }
}

impl signed_note::Signer for TransparencySigningKey {
    fn name(&self) -> &str {
        &self.name
    }

    fn key_id(&self) -> u32 {
        self.public_key().key_id()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignatureError> {
        Ok(self.key.sign(message).to_bytes().to_vec())
    }
}

/// A named Ed25519 public key used by the transparency and witness protocols.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransparencyPublicKey {
    name: String,
    bytes: [u8; 32],
}

impl TransparencyPublicKey {
    /// Construct a key after validating the name and curve point.
    pub fn new(name: impl Into<String>, bytes: [u8; 32]) -> Self {
        Self {
            name: name.into(),
            bytes,
        }
    }

    /// The C2SP key name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Raw Ed25519 public-key bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.bytes
    }

    /// The C2SP key ID, over `name || LF || type || public-key`.
    pub fn key_id(&self) -> u32 {
        self.key_id_with_type(1)
    }

    /// The C2SP key ID for an explicit statement type (`0x01` log, `0x04` cosignature).
    pub fn key_id_with_type(&self, key_type: u8) -> u32 {
        let mut encoded = vec![key_type];
        encoded.extend_from_slice(&self.bytes);
        signed_note::key_id(&self.name, &encoded)
    }

    /// A canonical C2SP verifier-key string.
    pub fn verifier_key(&self) -> Result<String, KtError> {
        if !signed_note::is_key_name_valid(&self.name) {
            return Err(KtError::Malformed("signer name"));
        }
        let key = ed25519_dalek::VerifyingKey::from_bytes(&self.bytes)
            .map_err(|_| KtError::Malformed("Ed25519 public key"))?;
        Ok(signed_note::new_ed25519_verifier_key(&self.name, &key))
    }

    /// Verify a raw Ed25519 message using strict verification.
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

    /// Verify a C2SP note using the adopted `signed_note` parser.
    pub(crate) fn verify_note_text(&self, text: &[u8], signature: &[u8]) -> bool {
        self.verify_message(text, signature)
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
        let mut secret = [0u8; 32];
        rng.fill_bytes(&mut secret);
        Self::from_secret(secret)
    }

    /// Build a key pair from a seed. The public half is the Ed25519-compatible compressed base
    /// point for this seed, as required by RFC 9381's Edwards25519 suite.
    pub fn from_secret(secret: [u8; 32]) -> Self {
        let signing = ed25519_dalek::SigningKey::from_bytes(&secret);
        let public = VrfPublicKey(signing.verifying_key().to_bytes());
        Self {
            secret: Zeroizing::new(secret),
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

impl Clone for VrfKey {
    fn clone(&self) -> Self {
        Self {
            secret: Zeroizing::new(*self.secret),
            public: self.public,
        }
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
