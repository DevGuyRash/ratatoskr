//! The secret value type (§7.11, §22.8). This module is private and the type is
//! `pub(crate)`, so no other crate can name it: everything outside the custodian holds a
//! `SecretHandle`. It is zeroized on drop and implements neither `Debug`, `Display`, `Clone`
//! nor serialization, so it cannot be logged, copied out or encoded by accident.
use zeroize::Zeroizing;

pub(crate) struct SecretValue {
    bytes: Zeroizing<Vec<u8>>,
    entropy: Option<u32>,
}

impl SecretValue {
    pub(crate) fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self {
            bytes,
            entropy: None,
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
