//! The secret value type (§7.11, §22.8). This module is private and the type is
//! `pub(crate)`, so no other crate can name it: everything outside the custodian holds a
//! `SecretHandle`. It is zeroized on drop and implements neither `Debug`, `Display`, `Clone`
//! nor serialization, so it cannot be logged, copied out or encoded by accident.
use zeroize::Zeroizing;

pub(crate) struct SecretValue {
    bytes: Zeroizing<Vec<u8>>,
    entropy: Option<u32>,
    proof_key: Option<crate::dpop::ProofKey>,
    issuer_expires: Option<rtk_types::Timestamp>,
}

impl SecretValue {
    pub(crate) fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self {
            bytes,
            entropy: None,
            proof_key: None,
            issuer_expires: None,
        }
    }
    /// The bytes, for the custodian's own injection, signature, MAC, decryption or sealing.
    pub(crate) fn expose(&self) -> &[u8] {
        &self.bytes
    }
    pub(crate) fn entropy(&self) -> Option<u32> {
        self.entropy
    }
    pub(crate) fn with_entropy(mut self, bits: u32) -> Self {
        self.entropy = Some(self.entropy.map_or(bits, |old| old.min(bits)));
        self
    }
    /// The key an issuer bound this token to: no use sends the token without its proof.
    pub(crate) fn proof_key(&self) -> Option<&crate::dpop::ProofKey> {
        self.proof_key.as_ref()
    }
    pub(crate) fn with_proof_key(mut self, key: Option<crate::dpop::ProofKey>) -> Self {
        self.proof_key = key;
        self
    }
    /// When its issuer lets this value end by itself.
    pub(crate) fn issuer_expires(&self) -> Option<rtk_types::Timestamp> {
        self.issuer_expires
    }
    pub(crate) fn with_issuer_expires(mut self, at: Option<rtk_types::Timestamp>) -> Self {
        self.issuer_expires = at;
        self
    }
    /// A second copy for work that outlives this one, with all that belongs to the value.
    pub(crate) fn copy(&self) -> Self {
        let owned = |bytes: &[u8]| Zeroizing::new(bytes.to_vec());
        Self {
            bytes: owned(self.expose()),
            entropy: self.entropy,
            issuer_expires: self.issuer_expires,
            proof_key: self
                .proof_key()
                .map(|key| crate::dpop::ProofKey::from_pkcs8(owned(key.expose()))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SecretValue;
    use std::marker::PhantomData;

    // Inherent associated constants win over trait ones only when their bounds hold, so each
    // probe reads `true` exactly when the type implements the trait.
    trait Fallback {
        const IMPLEMENTS: bool = false;
    }
    impl<T> Fallback for T {}
    struct IsDebug<T>(PhantomData<T>);
    impl<T: std::fmt::Debug> IsDebug<T> {
        const IMPLEMENTS: bool = true;
    }
    struct IsDisplay<T>(PhantomData<T>);
    impl<T: std::fmt::Display> IsDisplay<T> {
        const IMPLEMENTS: bool = true;
    }
    struct IsSerialize<T>(PhantomData<T>);
    impl<T: serde::Serialize> IsSerialize<T> {
        const IMPLEMENTS: bool = true;
    }
    struct IsClone<T>(PhantomData<T>);
    impl<T: Clone> IsClone<T> {
        const IMPLEMENTS: bool = true;
    }

    // Checked at compile time: the value type implements none of these, and each probe does
    // detect an implementation.
    const _: () = {
        assert!(!IsDebug::<SecretValue>::IMPLEMENTS && IsDebug::<u8>::IMPLEMENTS);
        assert!(!IsDisplay::<SecretValue>::IMPLEMENTS && IsDisplay::<u8>::IMPLEMENTS);
        assert!(!IsSerialize::<SecretValue>::IMPLEMENTS && IsSerialize::<u8>::IMPLEMENTS);
        assert!(!IsClone::<SecretValue>::IMPLEMENTS && IsClone::<u8>::IMPLEMENTS);
    };
}
