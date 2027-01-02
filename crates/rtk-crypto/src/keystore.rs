//! Key stores: where a device keeps its private keys and its monotonic state counter (§4.4,
//! §4.6).
//!
//! [`KeyStore`] is the interface the endpoint uses. [`MemoryKeyStore`] holds keys in process
//! memory (tests, ephemeral agents); [`FileKeyStore`](crate::FileKeyStore) is the §4.4 key file
//! for machines without an OS keystore or TPM.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rtk_types::{HasOutcome, Outcome};

use crate::{CryptoError, SigningKey, X25519Secret};

/// Why a key store operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeyStoreError {
    #[error("{0}")]
    DeviceSource(&'static str),
    #[error("{0}")]
    ProviderUnavailable(&'static str),
    #[error("device unlock missing: supply the original passphrase file, keyring or machine key")]
    MissingUnlock,
    /// The key file was made on another machine. `rtk` refuses to run and offers
    /// `rtk enroll --new-device` (§4.4).
    #[error("machine binding does not match this machine")]
    MachineBindingMismatch,
    /// The passphrase or machine key is wrong, or the file was altered.
    #[error("key file could not be unlocked")]
    UnlockFailed,
    /// A key file or machine key readable by other users (mode must be 0600).
    #[error("key file permissions {mode:o} are too open; expected 600")]
    InsecurePermissions {
        /// The file's permission bits.
        mode: u32,
    },
    /// A key file already exists where one was to be created.
    #[error("key file already exists")]
    AlreadyExists,
    /// The key file, its parameters file or the machine key is malformed.
    #[error("key file is malformed")]
    Malformed,
    /// A key file format this build does not read.
    #[error("unsupported key file format {0}")]
    UnsupportedFormat(u32),
    /// A later key-file format or a field this reader cannot preserve.
    #[error("This key file {newer}", newer = rtk_codec::WRITTEN_BY_NEWER)]
    Newer,
    /// The named entry holds a different kind of key.
    #[error("key `{0}` is not of the requested kind")]
    WrongKeyKind(String),
    /// No machine identity is available on this platform.
    #[error("machine identity unavailable")]
    MachineIdUnavailable,
    /// This platform has no construction for a key file only its owner can access (only Unix
    /// has one in this build).
    #[error("capability-absent: no private key-file construction on this platform")]
    PlatformUnsupported,
    /// Another key store, in this process or another, holds the key file.
    #[error("key file is in use by another key store")]
    InUse,
    /// The change would make the key file larger than the 1 MiB it can be read back at.
    #[error("key file would exceed its 1 MiB size limit")]
    TooLarge,
    /// The stretching parameters were refused, or another cryptographic failure.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// Reading or writing the file failed before anything was changed: the previous file, if
    /// any, is as it was.
    #[error("key file I/O: {0}")]
    Io(#[from] std::io::Error),
    /// The new file was already renamed into place (or created) when making it durable failed:
    /// the directory could not be opened or synced. The change is visible and may or may not
    /// survive a crash, so it is neither a success nor a definite failure (P8).
    #[error("key file change is in place but not confirmed durable: {0}")]
    Unconfirmed(#[source] std::io::Error),
    /// The independent counter may already have advanced. Recheck before retrying.
    #[error("independent counter advance not confirmed: {0}")]
    CounterUnconfirmed(#[source] std::io::Error),
}

impl HasOutcome for KeyStoreError {
    /// The outcome a caller reports:
    ///
    /// - `policy-denied` when a security rule refuses the file: another machine's binding, or
    ///   permissions open to other users;
    /// - `decrypt-failed` when the key file does not unlock, with no more detail;
    /// - `capability-absent` where this platform has no machine identity or no private key-file
    ///   construction (§23.4);
    /// - `malformed` for a key file, parameters file or machine key that does not parse, or a
    ///   format version this build does not read;
    /// - `unknown` when the new file is already in place but could not be confirmed durable, so
    ///   the change may have taken effect (P8: never `failed`, which means nothing did);
    /// - `failed` for the rest: a file that exists, is in use or would grow too large, an entry of
    ///   the wrong kind, and I/O errors before the file was changed;
    /// - whatever the cryptographic error maps to, for a wrapped [`CryptoError`].
    fn outcome(&self) -> Outcome {
        match self {
            KeyStoreError::Io(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                Outcome::PolicyDenied
            }
            KeyStoreError::MachineBindingMismatch | KeyStoreError::InsecurePermissions { .. } => {
                Outcome::PolicyDenied
            }
            KeyStoreError::MissingUnlock => Outcome::NotFound,
            KeyStoreError::DeviceSource(_) => Outcome::PolicyDenied,
            KeyStoreError::Newer | KeyStoreError::ProviderUnavailable(_) => {
                Outcome::CapabilityAbsent
            }
            KeyStoreError::UnlockFailed => Outcome::DecryptFailed,
            KeyStoreError::MachineIdUnavailable | KeyStoreError::PlatformUnsupported => {
                Outcome::CapabilityAbsent
            }
            KeyStoreError::Malformed | KeyStoreError::UnsupportedFormat(_) => Outcome::Malformed,
            KeyStoreError::AlreadyExists
            | KeyStoreError::WrongKeyKind(_)
            | KeyStoreError::InUse
            | KeyStoreError::TooLarge
            | KeyStoreError::Io(_) => Outcome::Failed,
            KeyStoreError::Unconfirmed(_) | KeyStoreError::CounterUnconfirmed(_) => {
                Outcome::Unknown
            }
            KeyStoreError::Crypto(error) => error.outcome(),
        }
    }

    fn explanation(&self) -> Option<String> {
        matches!(self, Self::Newer).then(|| self.to_string())
    }
}

/// A device's private keys, by name, and its monotonic state counter.
///
/// A change that returns [`KeyStoreError::Unconfirmed`] has been made and is what the store now
/// holds, but was not confirmed durable; the caller treats it as `unknown`, not as a failure.
pub trait KeyStore: Send + Sync {
    /// The signing key stored under `name`, if any.
    fn signing_key(&self, name: &str) -> Result<Option<SigningKey>, KeyStoreError>;

    /// The X25519 (HPKE) secret stored under `name`, if any.
    fn agreement_key(&self, name: &str) -> Result<Option<X25519Secret>, KeyStoreError>;

    /// Store `key` under `name`, replacing any previous entry, durably before returning.
    fn put_signing_key(&self, name: &str, key: &SigningKey) -> Result<(), KeyStoreError>;

    /// Store `key` under `name`, replacing any previous entry, durably before returning.
    fn put_agreement_key(&self, name: &str, key: &X25519Secret) -> Result<(), KeyStoreError>;

    /// Destroy the entry under `name`; returns whether one existed.
    fn remove(&self, name: &str) -> Result<bool, KeyStoreError>;

    /// The current value of the monotonic state counter.
    fn state_counter(&self) -> u64;

    /// Increase the state counter by one, durably, and return the new value.
    fn advance_state_counter(&self) -> Result<u64, KeyStoreError>;
}

/// One stored key.
#[derive(Clone)]
pub(crate) enum Entry {
    Signing(SigningKey),
    Agreement(X25519Secret),
}

#[derive(Clone, Default)]
pub(crate) struct State {
    pub(crate) counter: u64,
    pub(crate) entries: BTreeMap<String, Entry>,
}

impl State {
    pub(crate) fn signing_key(&self, name: &str) -> Result<Option<SigningKey>, KeyStoreError> {
        match self.entries.get(name) {
            None => Ok(None),
            Some(Entry::Signing(key)) => Ok(Some(key.clone())),
            Some(Entry::Agreement(_)) => Err(KeyStoreError::WrongKeyKind(name.to_owned())),
        }
    }

    pub(crate) fn agreement_key(&self, name: &str) -> Result<Option<X25519Secret>, KeyStoreError> {
        match self.entries.get(name) {
            None => Ok(None),
            Some(Entry::Agreement(key)) => Ok(Some(key.clone())),
            Some(Entry::Signing(_)) => Err(KeyStoreError::WrongKeyKind(name.to_owned())),
        }
    }
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A key store in process memory. Keys are zeroized when removed or when the store is dropped.
#[derive(Default)]
pub struct MemoryKeyStore {
    state: Mutex<State>,
}

impl MemoryKeyStore {
    /// An empty store with the state counter at zero.
    pub fn new() -> Self {
        MemoryKeyStore::default()
    }
}

impl KeyStore for MemoryKeyStore {
    fn signing_key(&self, name: &str) -> Result<Option<SigningKey>, KeyStoreError> {
        lock(&self.state).signing_key(name)
    }

    fn agreement_key(&self, name: &str) -> Result<Option<X25519Secret>, KeyStoreError> {
        lock(&self.state).agreement_key(name)
    }

    fn put_signing_key(&self, name: &str, key: &SigningKey) -> Result<(), KeyStoreError> {
        lock(&self.state)
            .entries
            .insert(name.to_owned(), Entry::Signing(key.clone()));
        Ok(())
    }

    fn put_agreement_key(&self, name: &str, key: &X25519Secret) -> Result<(), KeyStoreError> {
        lock(&self.state)
            .entries
            .insert(name.to_owned(), Entry::Agreement(key.clone()));
        Ok(())
    }

    fn remove(&self, name: &str) -> Result<bool, KeyStoreError> {
        Ok(lock(&self.state).entries.remove(name).is_some())
    }

    fn state_counter(&self) -> u64 {
        lock(&self.state).counter
    }

    fn advance_state_counter(&self) -> Result<u64, KeyStoreError> {
        let mut state = lock(&self.state);
        state.counter = state
            .counter
            .checked_add(1)
            .ok_or(KeyStoreError::Malformed)?;
        Ok(state.counter)
    }
}
