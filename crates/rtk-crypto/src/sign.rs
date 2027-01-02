//! Ed25519 signatures over domain-separated statements (§4.1, §6.9, §12.9).
//!
//! A signature never covers bare bytes. It covers `RCE(domain_tag) ‖ RCE(value)`: the statement
//! class's tag as a length-prefixed string, then the canonical encoding of the statement. The tag
//! is length-prefixed so no tag can be a prefix of another's signed bytes, and so a signature made
//! for one statement class never verifies as another (§6.9: "the signature cannot be replayed as
//! any other statement").
//!
//! Each signing key belongs to one [`KeyClass`], and each [`StatementClass`] names the one key
//! class allowed to sign it, so a device key cannot produce a controller statement (§4.1, §12.9).

use std::fmt;

use ed25519_dalek::Signer;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::{CryptoError, Rng};

/// The role a signing key plays (§4.1, §4.11 "roles a key can play", §7.6, §7.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[non_exhaustive]
pub enum KeyClass {
    /// A device key: signs MLS leaves, sessions, and the device's own statements.
    Device,
    /// An ephemeral session key, certified by a device key at session start.
    Session,
    /// A controller key: signs only the §12.9 controller statements.
    Controller,
    /// A recovery signer (§4.6).
    RecoverySigner,
    /// A broker or sequencer key: delivery annotations, receipts, audit-log heads.
    Broker,
    /// An identity-authority signing key: principal credentials and enrollment.
    IdentityAuthority,
    /// An org root key.
    OrgRoot,
    /// A release signer (§7.8).
    ReleaseSigner,
    /// A key-transparency witness (§7.6).
    Witness,
    /// A V verifier (§7.11).
    Verifier,
}

/// A class of signed statement: its domain-separation tag and the key class that may sign it.
///
/// Crates that own a statement type declare its class as a constant, for example
/// `StatementClass::new("ratatoskr.approval", KeyClass::Device)` (§6.9). Tags must be unique
/// across the protocol; the tag is part of the signed bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StatementClass {
    tag: &'static str,
    signer: KeyClass,
}

impl StatementClass {
    /// A statement class with domain tag `tag`, signable only by keys of class `signer`.
    pub const fn new(tag: &'static str, signer: KeyClass) -> Self {
        StatementClass { tag, signer }
    }

    /// The domain-separation tag.
    pub const fn tag(&self) -> &'static str {
        self.tag
    }

    /// The only key class allowed to sign this statement class.
    pub const fn signer(&self) -> KeyClass {
        self.signer
    }
}

/// The exact bytes a signature over `value` in `class` covers: `RCE(tag) ‖ RCE(value)`.
///
/// External signers (an SSH or OpenPGP controller key, a WebAuthn challenge digest) sign these
/// same bytes.
pub fn signed_bytes<T: Serialize + ?Sized>(
    class: StatementClass,
    value: &T,
) -> Result<Vec<u8>, CryptoError> {
    Ok(rtk_codec::to_vec(&(class.tag, value))?)
}

/// An Ed25519 signing key of one [`KeyClass`].
///
/// The secret half is zeroized on drop and has no `Debug`, `Display` or serialization.
pub struct SigningKey {
    inner: Box<SigningMaterial>,
    class: KeyClass,
}

type ExternalSign = dyn Fn(&[u8]) -> Result<Signature, CryptoError> + Send + Sync;
#[derive(Clone)]
enum SigningMaterial {
    Local(ed25519_dalek::SigningKey),
    Provider(VerifyingKey, std::sync::Arc<ExternalSign>),
}

impl SigningKey {
    /// §4.11. A non-exportable offline signing capability supplied by the signing
    /// desk. Never a device or MLS key. Check every answer against the pinned key.
    pub fn offline_provider(
        class: KeyClass,
        key: VerifyingKey,
        sign: impl Fn(&[u8]) -> Result<Signature, CryptoError> + Send + Sync + 'static,
    ) -> Result<Self, CryptoError> {
        if !matches!(
            class,
            KeyClass::OrgRoot | KeyClass::ReleaseSigner | KeyClass::RecoverySigner
        ) {
            return Err(CryptoError::UnsupportedAlgorithm);
        }
        Ok(Self {
            inner: Box::new(SigningMaterial::Provider(key, std::sync::Arc::new(sign))),
            class,
        })
    }
    /// A fresh key of class `class`.
    pub fn generate(rng: &mut dyn Rng, class: KeyClass) -> Self {
        let mut rng = rng;
        SigningKey {
            inner: Box::new(SigningMaterial::Local(ed25519_dalek::SigningKey::generate(
                &mut rng,
            ))),
            class,
        }
    }

    /// Rebuild a key from its 32-byte seed (used by key stores).
    pub(crate) fn from_seed(seed: &[u8; 32], class: KeyClass) -> Self {
        SigningKey {
            inner: Box::new(SigningMaterial::Local(
                ed25519_dalek::SigningKey::from_bytes(seed),
            )),
            class,
        }
    }

    /// The 32-byte seed, for key stores that wrap it.
    pub(crate) fn seed(&self) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        match self.inner.as_ref() {
            SigningMaterial::Local(key) => Ok(Zeroizing::new(key.to_bytes())),
            SigningMaterial::Provider(..) => Err(CryptoError::UnsupportedAlgorithm),
        }
    }

    /// This key's class.
    pub fn class(&self) -> KeyClass {
        self.class
    }

    /// The public half.
    pub fn verifying_key(&self) -> VerifyingKey {
        match self.inner.as_ref() {
            SigningMaterial::Local(key) => VerifyingKey(key.verifying_key()),
            SigningMaterial::Provider(key, _) => *key,
        }
    }

    /// Sign `value` as a statement of `class`.
    ///
    /// Refused with [`CryptoError::KeyClassMismatch`] unless this key's class is the one
    /// `class` names.
    pub fn sign<T: Serialize + ?Sized>(
        &self,
        class: StatementClass,
        value: &T,
    ) -> Result<Signature, CryptoError> {
        if class.signer != self.class {
            return Err(CryptoError::KeyClassMismatch {
                key: self.class,
                statement: class.tag,
            });
        }
        let message = signed_bytes(class, value)?;
        match self.inner.as_ref() {
            SigningMaterial::Local(key) => Ok(Signature(key.sign(&message))),
            SigningMaterial::Provider(key, sign) => {
                let signature = sign(&message)?;
                key.verify_message(&message, &signature)?;
                Ok(signature)
            }
        }
    }
}

impl Clone for SigningKey {
    fn clone(&self) -> Self {
        SigningKey {
            inner: self.inner.clone(),
            class: self.class,
        }
    }
}

/// An Ed25519 public key. Encodes as its 32 bytes; decoding rejects non-canonical points.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerifyingKey(ed25519_dalek::VerifyingKey);

impl rtk_types::BrokerKey for VerifyingKey {
    fn digest(&self) -> [u8; 32] {
        crate::sha256(&self.to_bytes())
    }
}

impl VerifyingKey {
    /// Parse a public key, refusing encodings that are not valid curve points.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        ed25519_dalek::VerifyingKey::from_bytes(bytes)
            .map(VerifyingKey)
            .map_err(|_| CryptoError::InvalidKey)
    }

    /// The 32-byte encoding.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// Verify `signature` over `value` as a statement of `class`.
    ///
    /// Uses strict verification (no small-order keys or `R` points, canonical `s`), so every
    /// verifier reaches the same answer for the same bytes.
    pub fn verify<T: Serialize + ?Sized>(
        &self,
        class: StatementClass,
        value: &T,
        signature: &Signature,
    ) -> Result<(), CryptoError> {
        let message = signed_bytes(class, value)?;
        self.verify_message(&message, signature)
    }

    pub(crate) fn verify_message(
        &self,
        message: &[u8],
        signature: &Signature,
    ) -> Result<(), CryptoError> {
        self.0
            .verify_strict(message, &signature.0)
            .map_err(|_| CryptoError::VerificationFailed)
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifyingKey(")?;
        for byte in self.to_bytes() {
            write!(f, "{byte:02x}")?;
        }
        write!(f, ")")
    }
}

impl Serialize for VerifyingKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_bytes().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for VerifyingKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = <[u8; 32]>::deserialize(deserializer)?;
        VerifyingKey::from_bytes(&bytes)
            .map_err(|_| serde::de::Error::custom("invalid Ed25519 public key"))
    }
}

/// An Ed25519 signature. Encodes as a 64-byte byte string.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature(ed25519_dalek::Signature);

impl Signature {
    /// Wrap 64 signature bytes. Malformed signatures are rejected at verification.
    pub fn from_bytes(bytes: &[u8; 64]) -> Self {
        Signature(ed25519_dalek::Signature::from_bytes(bytes))
    }

    /// The 64-byte encoding.
    pub fn to_bytes(&self) -> [u8; 64] {
        self.0.to_bytes()
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature(")?;
        for byte in self.to_bytes() {
            write!(f, "{byte:02x}")?;
        }
        write!(f, ")")
    }
}

impl Serialize for Signature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.to_bytes())
    }
}

impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SignatureVisitor;

        impl<'de> serde::de::Visitor<'de> for SignatureVisitor {
            type Value = Signature;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("64 signature bytes")
            }

            fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<Signature, E> {
                let bytes: &[u8; 64] = bytes
                    .try_into()
                    .map_err(|_| E::invalid_length(bytes.len(), &self))?;
                Ok(Signature::from_bytes(bytes))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Signature, A::Error> {
                let mut bytes = [0u8; 64];
                for (index, slot) in bytes.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(index, &self))?;
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(serde::de::Error::invalid_length(65, &self));
                }
                Ok(Signature::from_bytes(&bytes))
            }
        }

        deserializer.deserialize_bytes(SignatureVisitor)
    }
}
