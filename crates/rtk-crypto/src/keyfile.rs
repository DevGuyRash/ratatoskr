//! The §4.4 key file, including files wrapped with a platform-held key.
//!
//! - The key file is mode `0600` and is refused if group or others can read it.
//! - Its contents are wrapped with ChaCha20-Poly1305 under a key stretched by Argon2id from a
//!   passphrase or a machine-bound key; the Argon2id parameters and salt are recorded beside it
//!   in `<file>.params` and checked against the §3.9 bound before any stretching.
//! - It carries a machine-binding record (a hash of this machine's identity). On a mismatch the
//!   store refuses to open, so a copied workspace never yields a live clone (§4.4).
//! - It carries a monotonic state counter (§4.6), advanced durably on request.
//!
//! The binding record, counter, parameters and salt are all authenticated as associated data, so
//! editing any of them makes the file fail to unlock. A party with root on the machine can copy
//! the key file, its parameters and the machine identity together; that is endpoint compromise
//! and is not prevented (§4.4).
//!
//! Every write replaces the file atomically (write a fresh, exclusively created temporary file,
//! `fsync`, rename, `fsync` the directory) and is refused, leaving the file as it was, if the
//! result would exceed the 1 MiB the reader accepts. Once the rename has happened the change is
//! in place: if syncing the directory then fails, the write reports
//! [`KeyStoreError::Unconfirmed`] (`unknown`), never a definite failure, and the store holds the
//! new state, as a reader of the file would see it. Reads are bounded the same way, before any
//! parsing. One store owns a key file at a time: it holds an exclusive lock on `<file>.lock`
//! for its lifetime, so a second store for the same file, in this process or another, is
//! refused and cannot write back a stale counter. Salts, nonces and the machine key come from
//! the operating system's generator: this is an I/O adapter, not decision code.
//!
//! The `0600` construction exists on Unix only. Elsewhere every entry point reports
//! [`KeyStoreError::PlatformUnsupported`] (`capability-absent`) rather than write or accept a
//! key file whose access it cannot restrict or check.

use std::collections::BTreeMap;
#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::fs::{self, File, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::hash::sha256;
use crate::keystore::{Entry, KeyStore, KeyStoreError, State, lock};
use crate::passphrase::Passphrase;
use crate::private_fs::Directory;
use crate::{AeadKey, AeadNonce, Argon2Params, CryptoError, KeyClass, SigningKey, X25519Secret};

const FORMAT: u32 = 1;
const AAD_TAG: &str = "ratatoskr.key-file";
const BINDING_TAG: &[u8] = b"ratatoskr.machine-binding";
const PARAMS_SUFFIX: &str = ".params";
const LOCK_SUFFIX: &str = ".lock";
/// The key file and its parameters file are read, and written, only up to 1 MiB. The ciphertext
/// is a byte sequence, so the element limit is the size limit.
const SMALL_FILE: rtk_codec::Limits = rtk_codec::Limits {
    max_size: 1024 * 1024,
    max_depth: 8,
    max_seq_len: 1024 * 1024,
};

/// This machine's identity, from which the key file's machine-binding record is derived.
#[derive(Clone, PartialEq, Eq)]
pub struct MachineId(Vec<u8>);

impl MachineId {
    /// A machine identity from platform-specific bytes (tests, or platforms detected elsewhere).
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        MachineId(bytes)
    }

    /// Detect the systemd/D-Bus machine ID on Linux, the hardware UUID on macOS, the host UUID on FreeBSD or the Windows
    /// installation GUID.
    pub fn detect() -> Result<Self, KeyStoreError> {
        if cfg!(target_os = "linux") {
            for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
                if let Ok(text) = fs::read_to_string(path) {
                    let id = text.trim();
                    if !id.is_empty() {
                        return Ok(MachineId(id.as_bytes().to_vec()));
                    }
                }
            }
        }
        #[cfg(windows)]
        if let Ok(id) = windows_registry::LOCAL_MACHINE
            .open(r"SOFTWARE\Microsoft\Cryptography")
            .and_then(|key| key.get_string("MachineGuid"))
            && !id.trim().is_empty()
        {
            return Ok(MachineId(id.trim().as_bytes().to_vec()));
        }
        // `rc.d/hostid` keeps it from start to start.
        #[cfg(target_os = "freebsd")]
        if let Ok(text) = fs::read_to_string("/etc/hostid")
            && !text.trim().is_empty()
        {
            return Ok(MachineId(text.trim().as_bytes().to_vec()));
        }
        // The C interface to it is unsafe; Apple ships this tool with every system.
        #[cfg(target_os = "macos")]
        if let Ok(output) = std::process::Command::new("/usr/sbin/ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .output()
            && let Some(id) = platform_uuid(&String::from_utf8_lossy(&output.stdout))
        {
            return Ok(MachineId(id.as_bytes().to_vec()));
        }
        Err(KeyStoreError::MachineIdUnavailable)
    }

    /// The public machine-binding record derived from this identity: what a key file or a
    /// workspace identity (§4.4) records to recognize the machine it was bound on.
    pub fn binding(&self) -> [u8; 32] {
        let mut input = Vec::with_capacity(BINDING_TAG.len() + self.0.len() + 4);
        rtk_codec::write_bytes(&mut input, BINDING_TAG);
        rtk_codec::write_bytes(&mut input, &self.0);
        sha256(&input)
    }
}

/// The hardware UUID in what `ioreg` prints: `"IOPlatformUUID" = "<uuid>"`.
#[cfg(any(target_os = "macos", test))]
fn platform_uuid(registry: &str) -> Option<&str> {
    registry
        .lines()
        .find_map(|line| line.trim().strip_prefix("\"IOPlatformUUID\" = \""))
        .and_then(|value| value.strip_suffix('"'))
        .filter(|id| !id.is_empty())
}

/// A random machine-bound key kept outside the workspace (mode `0600`), used to wrap a key file
/// on a machine where nobody types a passphrase. Zeroized on drop; no `Debug`.
pub struct MachineKey(Zeroizing<[u8; 32]>);

impl MachineKey {
    /// Load the machine key at `path`, creating it with fresh randomness if it does not exist.
    /// The file must hold exactly 32 bytes; they are read straight into zeroizing storage.
    pub fn load_or_create(path: &Path) -> Result<Self, KeyStoreError> {
        private_files_supported(path)?;
        match open_private(path) {
            Ok(mut file) => {
                let mut key = Zeroizing::new([0u8; 32]);
                file.read_exact(key.as_mut()).map_err(|error| {
                    if error.kind() == std::io::ErrorKind::UnexpectedEof {
                        KeyStoreError::Malformed
                    } else {
                        error.into()
                    }
                })?;
                if file.read(&mut [0u8; 1])? != 0 {
                    return Err(KeyStoreError::Malformed);
                }
                Ok(MachineKey(key))
            }
            Err(KeyStoreError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut key = Zeroizing::new([0u8; 32]);
                OsRng.fill_bytes(key.as_mut());
                match crate::private_fs::create(path) {
                    Ok(mut file) => {
                        let written = file.write_all(key.as_ref()).and_then(|()| file.sync_all());
                        if let Err(error) = written {
                            drop(file);
                            let _ = fs::remove_file(path);
                            return Err(error.into());
                        }
                        placed(path)?.0.sync().map_err(KeyStoreError::Unconfirmed)?;
                        Ok(MachineKey(key))
                    }
                    // Another process created it first: use theirs.
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        MachineKey::load_or_create(path)
                    }
                    Err(error) => Err(error.into()),
                }
            }
            Err(error) => Err(error),
        }
    }

    /// As [`Self::load_or_create`], with the key in the file under this account's own data
    /// protection (`CryptProtectData`, §17.5): whoever gets the file without being able to act as
    /// the account cannot open it. For an account that has no password somebody could reset,
    /// because a reset takes the protection's keys with it.
    #[cfg(windows)]
    pub fn load_or_create_protected(path: &Path) -> Result<Self, KeyStoreError> {
        match Self::unprotected(path) {
            Ok(key) => Ok(MachineKey(key)),
            Err(KeyStoreError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut key = Zeroizing::new([0u8; 32]);
                OsRng.fill_bytes(key.as_mut());
                Self::protect(path, &key)?;
                Ok(MachineKey(key))
            }
            Err(error) => Err(error),
        }
    }

    /// The key in the protected file at `path`, out of this account's protection. Another account
    /// cannot open that file, so what hands a key store over to one gives it the key itself, and
    /// that account [protects](Self::protect) it as its own.
    #[cfg(windows)]
    pub fn unprotected(path: &Path) -> Result<Zeroizing<[u8; 32]>, KeyStoreError> {
        // More than any protected form of 32 bytes.
        const LIMIT: u64 = 4096;
        private_files_supported(path)?;
        let mut held = Vec::new();
        open_private(path)?.take(LIMIT).read_to_end(&mut held)?;
        let opened = windows_dpapi::decrypt_data(&held, windows_dpapi::Scope::User, PURPOSE)
            .map(Zeroizing::new)
            .map_err(protection_refused)?;
        let mut key = Zeroizing::new([0u8; 32]);
        if opened.len() != key.len() {
            return Err(KeyStoreError::Malformed);
        }
        key.copy_from_slice(&opened);
        Ok(key)
    }

    /// Write `key` to the file at `path` under this account's protection.
    #[cfg(windows)]
    pub fn protect(path: &Path, key: &[u8; 32]) -> Result<(), KeyStoreError> {
        private_files_supported(path)?;
        let held = windows_dpapi::encrypt_data(key, windows_dpapi::Scope::User, PURPOSE)
            .map_err(protection_refused)?;
        let (directory, name) = placed(path)?;
        write_atomically(&directory, &name, &held)
    }
}

/// What a protected machine key is for, which Windows checks when it opens one.
#[cfg(windows)]
const PURPOSE: Option<&[u8]> = Some(b"ratatoskr.machine-key");
#[cfg(windows)]
fn protection_refused(_: impl std::fmt::Display) -> KeyStoreError {
    KeyStoreError::Io(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "this account's data protection refused the machine key",
    ))
}

/// The secret a key file is wrapped under.
pub enum Unlock<'a> {
    /// A passphrase the owner types.
    Passphrase(&'a Passphrase),
    /// This machine's machine-bound key.
    MachineKey(&'a MachineKey),
}

impl Unlock<'_> {
    fn secret(&self) -> &[u8] {
        match self {
            Unlock::Passphrase(passphrase) => passphrase.as_bytes(),
            Unlock::MachineKey(key) => key.0.as_ref(),
        }
    }
}

/// `<file>.params`: the Argon2id parameters and salt, recorded beside the key file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct ParamsFile {
    argon2id: Argon2Params,
    salt: [u8; 16],
}

#[derive(Serialize, Deserialize)]
struct KeyFile {
    format: u32,
    machine_binding: [u8; 32],
    state_counter: u64,
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
}

/// A dedicated monotonic counter outside the endpoint snapshot (§4.6).
pub trait StateCounter: Send + Sync {
    /// Read the current value without advancing it.
    fn read(&self) -> std::io::Result<u64>;
    /// Advance from the predecessor of `next`, or confirm a previous uncertain advance.
    fn advance(&self, next: u64) -> std::io::Result<()>;
}

/// The §4.4 key file store. See the module documentation.
pub struct FileKeyStore {
    /// Open from the start, so a process that gives up every path afterwards keeps its keys.
    directory: Directory,
    name: PathBuf,
    params: ParamsFile,
    machine_binding: [u8; 32],
    wrap_key: AeadKey,
    state: Mutex<State>,
    independent: Option<Box<dyn StateCounter>>,
    _lock: StoreLock,
}

/// The exclusive lock on `<path>.lock`, released when the store is dropped. Closing the file alone
/// would not do: a program that another thread starts meanwhile has every open file of this
/// process until it execs, and would hold the lock for nobody.
struct StoreLock(File);

impl Drop for StoreLock {
    fn drop(&mut self) {
        // What fails here leaves the lock to the closing of the file.
        let _ = self.0.unlock();
    }
}

impl FileKeyStore {
    /// Attach an independent counter before the SDK compares generations. Never let
    /// an older file lower the reading, or a reset counter silently replace a newer one.
    pub fn with_counter(
        mut self,
        counter: impl StateCounter + 'static,
    ) -> Result<Self, KeyStoreError> {
        let reading = counter.read()?;
        if reading < self.state_counter() {
            return Err(KeyStoreError::MachineBindingMismatch);
        }
        lock(&self.state).counter = reading;
        self.independent = Some(Box::new(counter));
        Ok(self)
    }

    /// Create an empty key file at `path` (and `<path>.params`), bound to `machine` and wrapped
    /// under `unlock` with `params`. Refuses parameters outside the §3.9 bound, an existing key
    /// file, and a key file another store holds.
    pub fn create(
        path: &Path,
        unlock: Unlock<'_>,
        params: Argon2Params,
        machine: &MachineId,
    ) -> Result<Self, KeyStoreError> {
        private_files_supported(path)?;
        params.check()?;
        let lock = lock_file(path)?;
        if path.exists() {
            return Err(KeyStoreError::AlreadyExists);
        }
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let params = ParamsFile {
            argon2id: params,
            salt,
        };
        let wrap_key = params.argon2id.derive_key(unlock.secret(), &salt)?;
        let (directory, name) = placed(path)?;
        let store = FileKeyStore {
            directory,
            name,
            params,
            machine_binding: machine.binding(),
            wrap_key,
            state: Mutex::new(State::default()),
            independent: None,
            _lock: lock,
        };
        write_atomically(
            &store.directory,
            &params_path(&store.name),
            &rtk_codec::to_vec(&store.params).map_err(CryptoError::from)?,
        )?;
        store.persist(&State::default())?;
        Ok(store)
    }

    /// Open the key file at `path` on `machine` with `unlock`.
    ///
    /// Refuses, before any stretching, a file that another store holds, that is readable by
    /// others or larger than 1 MiB, that is bound to another machine, or whose recorded
    /// parameters are outside the §3.9 bound.
    pub fn open(
        path: &Path,
        unlock: Unlock<'_>,
        machine: &MachineId,
    ) -> Result<Self, KeyStoreError> {
        Self::unlock(path, unlock, Some(machine))
    }

    /// Atomically replace the unlock secret of this open file (§4.4), preserving the
    /// machine binding, parameters, entries and counter. Reopen after the change.
    pub fn rewrap(mut self, unlock: Unlock<'_>) -> Result<(), KeyStoreError> {
        self.wrap_key = self
            .params
            .argon2id
            .derive_key(unlock.secret(), &self.params.salt)?;
        self.persist(&lock(&self.state))
    }

    /// Bind the key file at `path`, wrapped under `unlock`, to `machine` in place of the machine it
    /// was made on. Only for moving a whole installation deliberately (§19): everywhere else a key
    /// file from another machine is refused (§4.4).
    pub fn rebind(
        path: &Path,
        unlock: Unlock<'_>,
        machine: &MachineId,
    ) -> Result<(), KeyStoreError> {
        let mut store = Self::unlock(path, unlock, None)?;
        store.machine_binding = machine.binding();
        let state = lock(&store.state).clone();
        store.persist(&state)
    }

    /// Open the key file at `path` as bound to `machine`, or as bound to whatever machine it names.
    fn unlock(
        path: &Path,
        unlock: Unlock<'_>,
        machine: Option<&MachineId>,
    ) -> Result<Self, KeyStoreError> {
        private_files_supported(path)?;
        let lock = lock_file(path)?;
        let params: ParamsFile = decode(&read_small(&params_path(path))?)?;
        params.argon2id.check()?;
        let file: KeyFile = decode(&read_small(path)?)?;
        if file.format > FORMAT {
            return Err(KeyStoreError::Newer);
        }
        if file.format != FORMAT {
            return Err(KeyStoreError::UnsupportedFormat(file.format));
        }
        let machine_binding = file.machine_binding;
        if machine.is_some_and(|machine| machine.binding() != machine_binding) {
            return Err(KeyStoreError::MachineBindingMismatch);
        }
        let wrap_key = params.argon2id.derive_key(unlock.secret(), &params.salt)?;
        let aad = associated_data(&params, &machine_binding, file.state_counter)?;
        let payload = wrap_key
            .open(&AeadNonce(file.nonce), &aad, &file.ciphertext)
            .map_err(|_| KeyStoreError::UnlockFailed)?;
        let entries = decode_entries(&payload).map_err(|_| KeyStoreError::Malformed)?;
        let (directory, name) = placed(path)?;
        Ok(FileKeyStore {
            directory,
            name,
            params,
            machine_binding,
            wrap_key,
            state: Mutex::new(State {
                counter: file.state_counter,
                entries,
            }),
            independent: None,
            _lock: lock,
        })
    }

    /// The Argon2id parameters this key file is wrapped with.
    pub fn params(&self) -> Argon2Params {
        self.params.argon2id
    }

    /// Seal `state` and atomically replace the key file with it, unless the result would be too
    /// large to read back.
    fn persist(&self, state: &State) -> Result<(), KeyStoreError> {
        let payload = encode_entries(state)?;
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let aad = associated_data(&self.params, &self.machine_binding, state.counter)?;
        let ciphertext = self.wrap_key.seal(&AeadNonce(nonce), &aad, &payload)?;
        let file = KeyFile {
            format: FORMAT,
            machine_binding: self.machine_binding,
            state_counter: state.counter,
            nonce,
            ciphertext,
        };
        let bytes = rtk_codec::to_vec(&file).map_err(CryptoError::from)?;
        if bytes.len() > SMALL_FILE.max_size {
            return Err(KeyStoreError::TooLarge);
        }
        write_atomically(&self.directory, &self.name, &bytes)
    }

    /// Apply `change` to a copy of the state, persist it, and only then make it current.
    fn update<T>(
        &self,
        change: impl FnOnce(&mut State) -> Result<T, KeyStoreError>,
    ) -> Result<T, KeyStoreError> {
        let mut current = lock(&self.state);
        let mut next = current.clone();
        let result = change(&mut next)?;
        let persisted = self.persist(&next);
        // An unconfirmed write has already replaced the file, so the store follows the file.
        if matches!(persisted, Ok(()) | Err(KeyStoreError::Unconfirmed(_))) {
            *current = next;
        }
        persisted?;
        Ok(result)
    }
}

impl KeyStore for FileKeyStore {
    fn signing_key(&self, name: &str) -> Result<Option<SigningKey>, KeyStoreError> {
        lock(&self.state).signing_key(name)
    }

    fn agreement_key(&self, name: &str) -> Result<Option<X25519Secret>, KeyStoreError> {
        lock(&self.state).agreement_key(name)
    }

    fn put_signing_key(&self, name: &str, key: &SigningKey) -> Result<(), KeyStoreError> {
        self.update(|state| {
            state
                .entries
                .insert(name.to_owned(), Entry::Signing(key.clone()));
            Ok(())
        })
    }

    fn put_agreement_key(&self, name: &str, key: &X25519Secret) -> Result<(), KeyStoreError> {
        self.update(|state| {
            state
                .entries
                .insert(name.to_owned(), Entry::Agreement(key.clone()));
            Ok(())
        })
    }

    fn remove(&self, name: &str) -> Result<bool, KeyStoreError> {
        if !lock(&self.state).entries.contains_key(name) {
            return Ok(false);
        }
        self.update(|state| Ok(state.entries.remove(name).is_some()))
    }

    fn state_counter(&self) -> u64 {
        lock(&self.state).counter
    }

    fn advance_state_counter(&self) -> Result<u64, KeyStoreError> {
        self.update(|state| {
            state.counter = state
                .counter
                .checked_add(1)
                .ok_or(KeyStoreError::Malformed)?;
            if let Some(counter) = &self.independent {
                counter
                    .advance(state.counter)
                    .map_err(KeyStoreError::CounterUnconfirmed)?;
            }
            Ok(state.counter)
        })
    }
}

fn params_path(path: &Path) -> PathBuf {
    sibling(path, PARAMS_SUFFIX)
}

/// `path` with `suffix` appended to its file name.
fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Take the exclusive lock on `<path>.lock` for one store's lifetime.
fn lock_file(path: &Path) -> Result<StoreLock, KeyStoreError> {
    #[cfg(windows)]
    let file = crate::private_fs::lock_file(sibling(path, LOCK_SUFFIX))?;
    #[cfg(not(windows))]
    let file = private_options()
        .read(true)
        .create(true)
        .truncate(false)
        .open(sibling(path, LOCK_SUFFIX))?;
    #[cfg(unix)]
    crate::private_fs::check_key(&file)?;
    match file.try_lock() {
        Ok(()) => Ok(StoreLock(file)),
        Err(TryLockError::WouldBlock) => Err(KeyStoreError::InUse),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

fn associated_data(
    params: &ParamsFile,
    binding: &[u8; 32],
    counter: u64,
) -> Result<Vec<u8>, KeyStoreError> {
    rtk_codec::to_vec(&(AAD_TAG, FORMAT, params, binding, counter))
        .map_err(|error| KeyStoreError::Crypto(error.into()))
}

fn decode<'de, T: Deserialize<'de> + Serialize>(bytes: &'de [u8]) -> Result<T, KeyStoreError> {
    rtk_codec::from_slice_with_limits(bytes, SMALL_FILE).map_err(|error| {
        if error.is_from_newer() {
            KeyStoreError::Newer
        } else {
            KeyStoreError::Malformed
        }
    })
}

/// The wrapped contents, in RCE as `Vec<(String, StoredKey)>` with
/// `enum StoredKey { Signing(KeyClass, [u8; 32]), Agreement([u8; 32]) }`. Written and read by hand
/// into and out of zeroizing buffers, so no key bytes are left behind in reallocated or
/// intermediate buffers, and no secret type implements serialization.
fn encode_entries(state: &State) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
    let capacity = 10
        + state
            .entries
            .keys()
            .map(|name| name.len() + 10 + 16 + 24 + 32)
            .sum::<usize>();
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    rtk_codec::write_uvarint(&mut out, state.entries.len() as u64);
    for (name, entry) in &state.entries {
        rtk_codec::write_bytes(&mut out, name.as_bytes());
        match entry {
            Entry::Signing(key) => {
                rtk_codec::write_bytes(&mut out, b"Signing");
                let class = rtk_codec::to_vec(&key.class()).map_err(CryptoError::from)?;
                out.extend_from_slice(&class);
                out.extend_from_slice(key.seed()?.as_ref());
            }
            Entry::Agreement(secret) => {
                rtk_codec::write_bytes(&mut out, b"Agreement");
                out.extend_from_slice(secret.bytes());
            }
        }
    }
    Ok(out)
}

fn decode_entries(payload: &[u8]) -> Result<BTreeMap<String, Entry>, rtk_codec::Error> {
    fn key<'a>(input: &mut &'a [u8]) -> Result<&'a [u8; 32], rtk_codec::Error> {
        let (key, rest) = input
            .split_first_chunk()
            .ok_or(rtk_codec::Error::UnexpectedEnd)?;
        *input = rest;
        Ok(key)
    }

    let mut input = payload;
    let count = rtk_codec::read_uvarint(&mut input)?;
    let mut entries = BTreeMap::new();
    for _ in 0..count {
        let name = std::str::from_utf8(rtk_codec::read_bytes(&mut input)?)
            .map_err(|_| rtk_codec::Error::InvalidUtf8)?;
        let entry = match rtk_codec::read_bytes(&mut input)? {
            b"Signing" => {
                let class_start = input;
                rtk_codec::read_bytes(&mut input)?;
                let class: KeyClass =
                    rtk_codec::from_slice(&class_start[..class_start.len() - input.len()])?;
                Entry::Signing(SigningKey::from_seed(key(&mut input)?, class))
            }
            b"Agreement" => Entry::Agreement(X25519Secret::from_bytes(key(&mut input)?)),
            other => {
                return Err(rtk_codec::Error::UnknownVariant(
                    String::from_utf8_lossy(other).into_owned(),
                ));
            }
        };
        if entries.insert(name.to_owned(), entry).is_some() {
            return Err(rtk_codec::Error::DuplicateKey);
        }
    }
    match input.len() {
        0 => Ok(entries),
        trailing => Err(rtk_codec::Error::TrailingBytes(trailing)),
    }
}

#[cfg(unix)]
fn private_files_supported(_path: &Path) -> Result<(), KeyStoreError> {
    Ok(())
}

#[cfg(windows)]
fn private_files_supported(path: &Path) -> Result<(), KeyStoreError> {
    crate::private_fs::check_parent(path).map_err(KeyStoreError::Io)
}
#[cfg(not(any(unix, windows)))]
fn private_files_supported(_path: &Path) -> Result<(), KeyStoreError> {
    Err(KeyStoreError::PlatformUnsupported)
}

/// Options for writing a file only its owner can read: mode `0600` from creation.
#[cfg(not(windows))]
fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    options
}

fn open_private(path: &Path) -> Result<File, KeyStoreError> {
    #[cfg(unix)]
    return crate::private_fs::open_key(path);
    #[cfg(windows)]
    return Ok(crate::private_fs::open(path)?);
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(KeyStoreError::PlatformUnsupported)
    }
}

/// Read a key file or parameters file, refusing one over the size limit without reading past it.
fn read_small(path: &Path) -> Result<Vec<u8>, KeyStoreError> {
    let limit = SMALL_FILE.max_size;
    let mut bytes = Vec::new();
    open_private(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(KeyStoreError::Malformed);
    }
    Ok(bytes)
}

/// The directory that holds `path`, open, and the file's name in it.
fn placed(path: &Path) -> Result<(Directory, PathBuf), KeyStoreError> {
    let name = path
        .file_name()
        .ok_or(std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    Ok((Directory::open(parent)?, name.into()))
}

/// A failure once the file was replaced is [`KeyStoreError::Unconfirmed`]: the change has taken
/// effect, only its durability is unknown.
fn write_atomically(directory: &Directory, name: &Path, bytes: &[u8]) -> Result<(), KeyStoreError> {
    directory
        .replace(name, bytes)
        .map_err(|(error, replaced)| match replaced {
            true => KeyStoreError::Unconfirmed(error),
            false => error.into(),
        })
}

#[cfg(test)]
mod tests {
    use super::platform_uuid;

    /// The shape `ioreg -rd1 -c IOPlatformExpertDevice` prints.
    #[test]
    fn the_hardware_uuid_is_read_from_the_registry_listing() {
        let listing = "+-o MacBookPro18,3  <class IOPlatformExpertDevice>\n    {\n      \"IOPlatformSerialNumber\" = \"SERIAL\"\n      \"IOPlatformUUID\" = \"0A1B2C3D-0000-1111-2222-333344445555\"\n      \"compatible\" = <\"x\">\n    }\n";
        assert_eq!(
            platform_uuid(listing),
            Some("0A1B2C3D-0000-1111-2222-333344445555")
        );
        assert_eq!(platform_uuid("\"IOPlatformUUID\" = \"\""), None);
        assert_eq!(platform_uuid(""), None);
    }
}
