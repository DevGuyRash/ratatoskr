//! A key file change whose directory sync fails after the rename took effect is `unknown`, not
//! `failed` (P8; §4.4, §4.6).
//!
//! Failpoints are process-global, so these tests live in their own binary and take turns.

#![cfg(unix)]

use std::fs;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rtk_crypto::{
    Argon2Params, FileKeyStore, KeyClass, KeyStore, KeyStoreError, MachineId, MachineKey,
    Passphrase, SeededRng, SigningKey, Unlock, X25519Secret,
};
use rtk_env::failpoints::{self, Action};
use rtk_types::{HasOutcome, Outcome};

const SYNC_PARENT: &str = "keyfile.sync_parent";

/// The cheapest parameters the §3.9 bound allows, to keep tests quick.
const AT_BOUND: Argon2Params = Argon2Params {
    memory_kib: 64 * 1024,
    passes: 3,
    parallelism: 1,
};

static TURN: Mutex<()> = Mutex::new(());

/// Holds this test's turn, and clears the failpoint when dropped, even if the test panics.
struct SyncFails {
    _turn: MutexGuard<'static, ()>,
}

impl SyncFails {
    fn take_turn() -> Self {
        SyncFails {
            _turn: TURN.lock().unwrap_or_else(PoisonError::into_inner),
        }
    }

    /// From now on every directory sync after a rename or creation fails.
    fn start(&self) {
        failpoints::set(SYNC_PARENT, Action::Error);
    }

    fn stop(&self) {
        failpoints::remove(SYNC_PARENT);
    }
}

impl Drop for SyncFails {
    fn drop(&mut self) {
        self.stop();
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn unknown(error: KeyStoreError) {
    assert!(matches!(error, KeyStoreError::Unconfirmed(_)), "{error:?}");
    assert_eq!(error.outcome(), Outcome::Unknown);
    assert_eq!(error.outcome().to_string(), "unknown");
}

#[test]
fn a_write_that_replaced_the_file_but_could_not_sync_its_directory_is_unknown() {
    let fault = SyncFails::take_turn();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.key");
    let passphrase = Passphrase::new("a long and private passphrase for tests".into());
    let machine = MachineId::from_bytes(b"machine-a".to_vec());
    let mut rng = SeededRng::from_u64(90);
    let device = SigningKey::generate(&mut rng, KeyClass::Device);
    let custodian = X25519Secret::generate(&mut rng);
    let spare = X25519Secret::generate(&mut rng);

    {
        let store =
            FileKeyStore::create(&path, Unlock::Passphrase(&passphrase), AT_BOUND, &machine)
                .unwrap();
        store.put_signing_key("device", &device).unwrap();

        fault.start();
        // Storing a key: the file already holds it when the sync fails.
        unknown(
            store
                .put_agreement_key("custodian", &custodian)
                .unwrap_err(),
        );
        // Advancing the counter: the caller is told `unknown` and never sees the new value, and
        // the store counts on from what the file holds.
        unknown(store.advance_state_counter().unwrap_err());
        assert_eq!(store.state_counter(), 1);
        // Destroying a key.
        unknown(store.remove("device").unwrap_err());
        fault.stop();

        // The store follows the file: what the unknown writes changed is visible, and a later
        // write that succeeds builds on it instead of undoing it.
        assert!(store.agreement_key("custodian").unwrap().is_some());
        assert!(store.signing_key("device").unwrap().is_none());
        store.put_agreement_key("spare", &spare).unwrap();
        assert_eq!(store.advance_state_counter().unwrap(), 2);
    }

    // A fresh open reads the file the unknown writes left: they had taken effect.
    let store = FileKeyStore::open(&path, Unlock::Passphrase(&passphrase), &machine).unwrap();
    assert!(store.agreement_key("custodian").unwrap().is_some());
    assert!(store.agreement_key("spare").unwrap().is_some());
    assert!(store.signing_key("device").unwrap().is_none());
    assert_eq!(store.state_counter(), 2);
    // No temporary file was left behind.
    assert_eq!(
        names(dir.path()),
        ["identity.key", "identity.key.lock", "identity.key.params"]
    );
}

#[test]
fn a_creation_that_could_not_sync_its_directory_is_unknown() {
    let fault = SyncFails::take_turn();
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("machine.key");
    let file_path = dir.path().join("identity.key");
    let passphrase = Passphrase::new("a long and private passphrase for tests".into());
    let machine = MachineId::from_bytes(b"machine-a".to_vec());

    fault.start();
    // The machine key file exists once created, whether or not its directory could be synced.
    unknown(MachineKey::load_or_create(&key_path).err().unwrap());
    assert_eq!(fs::read(&key_path).unwrap().len(), 32);
    unknown(
        FileKeyStore::create(
            &file_path,
            Unlock::Passphrase(&passphrase),
            AT_BOUND,
            &machine,
        )
        .err()
        .unwrap(),
    );
    fault.stop();

    // Once the directory can be synced again, the same machine key loads.
    MachineKey::load_or_create(&key_path).unwrap();
}
