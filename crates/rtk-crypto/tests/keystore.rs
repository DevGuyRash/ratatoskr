//! Key stores and the §4.4 key file (T-WS-3; ID-4.4 workspace cloning).

use std::fs;
#[cfg(unix)]
use std::path::Path;

#[cfg(not(windows))]
use rtk_crypto::Passphrase;
use rtk_crypto::{
    Argon2Params, FileKeyStore, KeyClass, KeyStore, KeyStoreError, MachineId, MachineKey,
    MemoryKeyStore, SeededRng, SigningKey, Unlock,
};
#[cfg(unix)]
use rtk_crypto::{X25519Secret, rand_core::RngCore};
use rtk_types::HasOutcome;
#[cfg(unix)]
use serde::{Deserialize, Serialize};

/// The cheapest parameters the §3.9 bound allows, to keep tests quick.
const AT_BOUND: Argon2Params = Argon2Params {
    memory_kib: 64 * 1024,
    passes: 3,
    parallelism: 1,
};

#[cfg(unix)]
/// The documented shape of `<file>.params`.
#[derive(Debug, Serialize, Deserialize)]
struct RecordedParams {
    argon2id: Argon2Params,
    salt: [u8; 16],
}

fn machine(name: &str) -> MachineId {
    MachineId::from_bytes(name.as_bytes().to_vec())
}

#[cfg(unix)]
fn params_path(path: &Path) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".params");
    name.into()
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[cfg(unix)]
#[test]
fn a_passphrase_key_file_keeps_keys_and_counter_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.key");
    let passphrase = Passphrase::new("a long and private passphrase for tests".into());
    let here = machine("machine-a");
    let mut rng = SeededRng::from_u64(70);
    let device = SigningKey::generate(&mut rng, KeyClass::Device);
    let custodian = X25519Secret::generate(&mut rng);
    // The same generator replayed gives the private seed and secret those keys were made from.
    let mut replay = SeededRng::from_u64(70);
    let mut device_seed = [0u8; 32];
    replay.fill_bytes(&mut device_seed);
    let mut custodian_secret = [0u8; 32];
    replay.fill_bytes(&mut custodian_secret);
    assert_eq!(
        ed25519_dalek::SigningKey::from_bytes(&device_seed)
            .verifying_key()
            .to_bytes(),
        device.verifying_key().to_bytes()
    );

    {
        let store =
            FileKeyStore::create(&path, Unlock::Passphrase(&passphrase), AT_BOUND, &here).unwrap();
        assert_eq!(store.state_counter(), 0);
        store.put_signing_key("device", &device).unwrap();
        store.put_agreement_key("custodian", &custodian).unwrap();
        assert_eq!(store.advance_state_counter().unwrap(), 1);
        assert_eq!(store.advance_state_counter().unwrap(), 2);
    }

    #[cfg(unix)]
    {
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&params_path(&path)), 0o600);
    }
    // The parameters are recorded beside the file, within the bound.
    let recorded: RecordedParams =
        rtk_codec::from_slice(&fs::read(params_path(&path)).unwrap()).unwrap();
    assert_eq!(recorded.argon2id, AT_BOUND);
    // The key file itself never contains the private seed or secret in the clear.
    let raw = fs::read(&path).unwrap();
    for secret in [device_seed, custodian_secret] {
        assert!(!raw.windows(32).any(|window| window == secret));
    }

    let reopened = FileKeyStore::open(&path, Unlock::Passphrase(&passphrase), &here).unwrap();
    assert_eq!(reopened.state_counter(), 2);
    assert_eq!(reopened.params(), AT_BOUND);
    let loaded = reopened.signing_key("device").unwrap().unwrap();
    assert_eq!(loaded.verifying_key(), device.verifying_key());
    assert_eq!(loaded.class(), KeyClass::Device);
    let loaded_custodian = reopened.agreement_key("custodian").unwrap().unwrap();
    assert_eq!(loaded_custodian.public_key(), custodian.public_key());
    assert!(reopened.signing_key("missing").unwrap().is_none());
    assert!(matches!(
        reopened.signing_key("custodian"),
        Err(KeyStoreError::WrongKeyKind(_))
    ));

    assert!(reopened.remove("custodian").unwrap());
    assert!(!reopened.remove("custodian").unwrap());
    drop(reopened);
    let again = FileKeyStore::open(&path, Unlock::Passphrase(&passphrase), &here).unwrap();
    assert!(again.agreement_key("custodian").unwrap().is_none());
}

#[cfg(unix)]
#[test]
fn a_copied_key_file_refuses_to_run_on_another_machine() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.key");
    let machine_key = MachineKey::load_or_create(&dir.path().join("machine.key")).unwrap();
    FileKeyStore::create(
        &path,
        Unlock::MachineKey(&machine_key),
        AT_BOUND,
        &machine("a"),
    )
    .unwrap();

    // Copy the workspace, and even the machine key, to another machine.
    assert!(matches!(
        FileKeyStore::open(&path, Unlock::MachineKey(&machine_key), &machine("b")),
        Err(KeyStoreError::MachineBindingMismatch)
    ));
    assert!(FileKeyStore::open(&path, Unlock::MachineKey(&machine_key), &machine("a")).is_ok());
}

#[cfg(unix)]
#[test]
fn a_key_file_moved_on_purpose_keeps_its_keys_and_counter() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.key");
    let right = MachineKey::load_or_create(&dir.path().join("machine.key")).unwrap();
    let wrong = MachineKey::load_or_create(&dir.path().join("other.key")).unwrap();
    let device = SigningKey::generate(&mut SeededRng::from_u64(71), KeyClass::Device);
    let old =
        FileKeyStore::create(&path, Unlock::MachineKey(&right), AT_BOUND, &machine("a")).unwrap();
    old.put_signing_key("device", &device).unwrap();
    old.advance_state_counter().unwrap();
    drop(old);

    assert!(matches!(
        FileKeyStore::rebind(&path, Unlock::MachineKey(&wrong), &machine("b")),
        Err(KeyStoreError::UnlockFailed)
    ));
    FileKeyStore::rebind(&path, Unlock::MachineKey(&right), &machine("b")).unwrap();
    assert!(matches!(
        FileKeyStore::open(&path, Unlock::MachineKey(&right), &machine("a")),
        Err(KeyStoreError::MachineBindingMismatch)
    ));
    let new = FileKeyStore::open(&path, Unlock::MachineKey(&right), &machine("b")).unwrap();
    assert_eq!(new.state_counter(), 1);
    assert_eq!(
        new.signing_key("device")
            .unwrap()
            .unwrap()
            .verifying_key()
            .to_bytes(),
        device.verifying_key().to_bytes()
    );
}

#[cfg(unix)]
#[test]
fn rewrapping_retires_the_machine_key_and_preserves_the_bound_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.rce");
    let local = MachineKey::load_or_create(&dir.path().join("machine.key")).unwrap();
    let external = Passphrase::new("a different unlock for the restored store".into());
    let here = machine("here");
    let store = FileKeyStore::create(&path, Unlock::MachineKey(&local), AT_BOUND, &here).unwrap();
    let key = SigningKey::generate(&mut SeededRng::from_u64(72), KeyClass::Device);
    store.put_signing_key("device", &key).unwrap();
    let counter = store.advance_state_counter().unwrap();
    store.rewrap(Unlock::Passphrase(&external)).unwrap();
    assert!(matches!(
        FileKeyStore::open(&path, Unlock::MachineKey(&local), &here),
        Err(KeyStoreError::UnlockFailed)
    ));
    assert!(matches!(
        FileKeyStore::open(&path, Unlock::Passphrase(&external), &machine("elsewhere")),
        Err(KeyStoreError::MachineBindingMismatch)
    ));
    let reopened = FileKeyStore::open(&path, Unlock::Passphrase(&external), &here).unwrap();
    assert_eq!(reopened.state_counter(), counter);
    assert_eq!(
        reopened
            .signing_key("device")
            .unwrap()
            .unwrap()
            .verifying_key(),
        key.verifying_key()
    );
}

#[cfg(unix)]
#[test]
fn the_machine_key_is_private_and_stable() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("machine.key");
    let first = MachineKey::load_or_create(&key_path).unwrap();
    #[cfg(unix)]
    assert_eq!(mode(&key_path), 0o600);
    let path = dir.path().join("identity.key");
    FileKeyStore::create(&path, Unlock::MachineKey(&first), AT_BOUND, &machine("a")).unwrap();
    let second = MachineKey::load_or_create(&key_path).unwrap();
    assert!(FileKeyStore::open(&path, Unlock::MachineKey(&second), &machine("a")).is_ok());

    // A different machine key cannot unlock.
    let other = MachineKey::load_or_create(&dir.path().join("other.key")).unwrap();
    assert!(matches!(
        FileKeyStore::open(&path, Unlock::MachineKey(&other), &machine("a")),
        Err(KeyStoreError::UnlockFailed)
    ));
}

#[cfg(unix)]
#[test]
fn wrong_secrets_tampering_and_open_permissions_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.key");
    let passphrase = Passphrase::new("the right passphrase, long enough".into());
    let here = machine("a");
    let store =
        FileKeyStore::create(&path, Unlock::Passphrase(&passphrase), AT_BOUND, &here).unwrap();
    store.advance_state_counter().unwrap();
    drop(store);

    let wrong = Passphrase::new("the wrong passphrase, long enough".into());
    assert!(matches!(
        FileKeyStore::open(&path, Unlock::Passphrase(&wrong), &here),
        Err(KeyStoreError::UnlockFailed)
    ));
    assert!(matches!(
        FileKeyStore::create(&path, Unlock::Passphrase(&passphrase), AT_BOUND, &here),
        Err(KeyStoreError::AlreadyExists)
    ));

    // Any edit to the authenticated file fails to unlock or parse.
    let original = fs::read(&path).unwrap();
    let mut newer = original.clone();
    let tag = b"\x06format\x01";
    let at = newer.windows(tag.len()).position(|w| w == tag).unwrap();
    newer[at + tag.len() - 1] = 2;
    fs::write(&path, &newer).unwrap();
    let error = FileKeyStore::open(&path, Unlock::Passphrase(&passphrase), &here)
        .err()
        .unwrap();
    assert_eq!(error.outcome(), rtk_types::Outcome::CapabilityAbsent);
    assert!(error.to_string().contains("newer version"));
    assert_eq!(fs::read(&path).unwrap(), newer);
    for index in [0, original.len() / 2, original.len() - 1] {
        let mut edited = original.clone();
        edited[index] ^= 0x01;
        fs::write(&path, &edited).unwrap();
        assert!(matches!(
            FileKeyStore::open(&path, Unlock::Passphrase(&passphrase), &here),
            Err(KeyStoreError::UnlockFailed
                | KeyStoreError::Malformed
                | KeyStoreError::Newer
                | KeyStoreError::UnsupportedFormat(_)
                | KeyStoreError::MachineBindingMismatch)
        ));
    }
    fs::write(&path, &original).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            FileKeyStore::open(&path, Unlock::Passphrase(&passphrase), &here),
            Err(KeyStoreError::InsecurePermissions { mode: 0o644 })
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let original_path = path.with_extension("original");
        fs::rename(&path, &original_path).unwrap();
        std::os::unix::fs::symlink(&original_path, &path).unwrap();
        assert!(matches!(
            FileKeyStore::open(&path, Unlock::Passphrase(&passphrase), &here),
            Err(KeyStoreError::Io(_))
        ));
        fs::remove_file(&path).unwrap();
        fs::rename(original_path, &path).unwrap();
    }
    assert!(FileKeyStore::open(&path, Unlock::Passphrase(&passphrase), &here).is_ok());
}

#[cfg(unix)]
#[test]
fn recorded_parameters_outside_the_bound_are_refused_before_stretching() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.key");
    let passphrase = Passphrase::new("passphrase for the bound test".into());
    let weak = Argon2Params {
        memory_kib: 32 * 1024,
        ..AT_BOUND
    };
    assert!(matches!(
        FileKeyStore::create(&path, Unlock::Passphrase(&passphrase), weak, &machine("a")),
        Err(KeyStoreError::Crypto(
            rtk_crypto::CryptoError::BoundViolated { .. }
        ))
    ));
    assert!(!path.exists());

    FileKeyStore::create(
        &path,
        Unlock::Passphrase(&passphrase),
        AT_BOUND,
        &machine("a"),
    )
    .unwrap();
    let mut recorded: RecordedParams =
        rtk_codec::from_slice(&fs::read(params_path(&path)).unwrap()).unwrap();
    recorded.argon2id = weak;
    fs::write(params_path(&path), rtk_codec::to_vec(&recorded).unwrap()).unwrap();
    let error = FileKeyStore::open(&path, Unlock::Passphrase(&passphrase), &machine("a"))
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "bound-violated:argon2id-memory");
    assert_eq!(
        error.outcome().to_string(),
        "bound-violated:argon2id-memory"
    );
}

#[cfg(unix)]
#[test]
fn only_one_store_holds_a_key_file_at_a_time() {
    // A second store would carry its own copy of the counter and entries and could write back a
    // stale counter over a newer one (§4.6).
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.key");
    let passphrase = Passphrase::new("one owner at a time, please".into());
    let here = machine("a");
    let first =
        FileKeyStore::create(&path, Unlock::Passphrase(&passphrase), AT_BOUND, &here).unwrap();
    assert!(matches!(
        FileKeyStore::open(&path, Unlock::Passphrase(&passphrase), &here),
        Err(KeyStoreError::InUse)
    ));
    assert!(matches!(
        FileKeyStore::create(&path, Unlock::Passphrase(&passphrase), AT_BOUND, &here),
        Err(KeyStoreError::InUse)
    ));
    assert_eq!(first.advance_state_counter().unwrap(), 1);
    drop(first);

    let second = FileKeyStore::open(&path, Unlock::Passphrase(&passphrase), &here).unwrap();
    assert_eq!(second.state_counter(), 1);
}

#[cfg(unix)]
#[test]
fn a_key_file_is_free_as_soon_as_its_store_is_gone_whatever_programs_start_meanwhile() {
    // A program started by another thread holds every open file of this process until it execs.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.key");
    let passphrase = Passphrase::new("nobody else has this file".into());
    let here = machine("a");
    let done = std::sync::atomic::AtomicBool::new(false);
    let held = std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    std::process::Command::new("true").status().unwrap();
                }
            });
        }
        // Without a key file an open takes the lock, finds nothing and lets go of the lock.
        let held = (0..20_000)
            .filter(
                |_| match FileKeyStore::open(&path, Unlock::Passphrase(&passphrase), &here) {
                    Err(KeyStoreError::Io(error)) => {
                        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
                        false
                    }
                    Err(KeyStoreError::InUse) => true,
                    Err(error) => panic!("{error}"),
                    Ok(_) => panic!("opened a key file that is not there"),
                },
            )
            .count();
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        held
    });
    assert_eq!(held, 0, "times the key file was in use by nobody");
}

#[cfg(unix)]
#[test]
fn the_size_limit_holds_for_writes_as_well_as_reads() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.key");
    let passphrase = Passphrase::new("a passphrase for the size limit".into());
    let here = machine("a");
    let mut rng = SeededRng::from_u64(72);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let store =
        FileKeyStore::create(&path, Unlock::Passphrase(&passphrase), AT_BOUND, &here).unwrap();

    // Contents well past a few kilobytes are written and read back.
    let long_name = "n".repeat(64 * 1024);
    store.put_signing_key(&long_name, &key).unwrap();
    drop(store);
    let store = FileKeyStore::open(&path, Unlock::Passphrase(&passphrase), &here).unwrap();
    assert!(store.signing_key(&long_name).unwrap().is_some());

    // A change that the reader could not take back is refused, and the file is left as it was.
    let before = fs::read(&path).unwrap();
    assert!(matches!(
        store.put_signing_key(&"n".repeat(1024 * 1024), &key),
        Err(KeyStoreError::TooLarge)
    ));
    assert_eq!(fs::read(&path).unwrap(), before);
    drop(store);
    assert!(FileKeyStore::open(&path, Unlock::Passphrase(&passphrase), &here).is_ok());

    // An oversized key file is refused without being read into memory.
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(8 << 30)
        .unwrap();
    assert!(matches!(
        FileKeyStore::open(&path, Unlock::Passphrase(&passphrase), &here),
        Err(KeyStoreError::Malformed)
    ));
}

#[cfg(unix)]
#[test]
fn a_machine_key_of_the_wrong_length_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    for length in [0, 31, 33, 4096] {
        let path = dir.path().join(format!("machine-{length}.key"));
        fs::write(&path, vec![7u8; length]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            MachineKey::load_or_create(&path),
            Err(KeyStoreError::Malformed)
        ));
    }
}

#[cfg(unix)]
#[test]
fn a_planted_temporary_file_link_is_never_followed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.key");
    let victim = dir.path().join("victim");
    fs::write(&victim, b"not yours").unwrap();
    std::os::unix::fs::symlink(&victim, dir.path().join("identity.key.tmp")).unwrap();

    let passphrase = Passphrase::new("a passphrase for the link test".into());
    let store = FileKeyStore::create(
        &path,
        Unlock::Passphrase(&passphrase),
        AT_BOUND,
        &machine("a"),
    )
    .unwrap();
    store.advance_state_counter().unwrap();
    assert_eq!(fs::read(&victim).unwrap(), b"not yours");
    // Only the store's own files remain beside the planted link: no temporary files.
    let mut names: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "identity.key",
            "identity.key.lock",
            "identity.key.params",
            "identity.key.tmp",
            "victim"
        ]
    );
}

#[cfg(unix)]
#[test]
fn a_restored_snapshot_shows_its_older_counter() {
    // Safe rejoin (§4.6) compares this counter with the broker's record; a restored file must
    // report the counter it was saved with, not anything later.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.key");
    let passphrase = Passphrase::new("snapshot passphrase that is long".into());
    let here = machine("a");
    let store =
        FileKeyStore::create(&path, Unlock::Passphrase(&passphrase), AT_BOUND, &here).unwrap();
    store.advance_state_counter().unwrap();
    let snapshot = fs::read(&path).unwrap();
    store.advance_state_counter().unwrap();
    store.advance_state_counter().unwrap();
    drop(store);

    fs::write(&path, snapshot).unwrap();
    let restored = FileKeyStore::open(&path, Unlock::Passphrase(&passphrase), &here).unwrap();
    assert_eq!(restored.state_counter(), 1);
}

#[test]
fn the_memory_store_behaves_like_a_key_store() {
    let mut rng = SeededRng::from_u64(71);
    let store: Box<dyn KeyStore> = Box::new(MemoryKeyStore::new());
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    store.put_signing_key("session", &key).unwrap();
    assert_eq!(
        store
            .signing_key("session")
            .unwrap()
            .unwrap()
            .verifying_key(),
        key.verifying_key()
    );
    assert!(matches!(
        store.agreement_key("session"),
        Err(KeyStoreError::WrongKeyKind(_))
    ));
    assert_eq!(store.advance_state_counter().unwrap(), 1);
    assert_eq!(store.state_counter(), 1);
    assert!(store.remove("session").unwrap());
    assert!(store.signing_key("session").unwrap().is_none());
}

#[cfg(not(any(unix, windows)))]
#[test]
fn unsupported_private_files_refuse_before_creating_or_altering_any_files() {
    fn absent<T>(result: Result<T, KeyStoreError>) {
        let Err(error @ KeyStoreError::PlatformUnsupported) = result else {
            panic!("platform must refuse the Unix-only private key file")
        };
        assert_eq!(error.outcome(), rtk_types::Outcome::CapabilityAbsent);
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.key");
    let passphrase = Passphrase::new("key file support check".into());
    let here = machine("machine-a");
    for exists in [false, true] {
        if exists {
            fs::write(&path, b"existing file").unwrap();
        }
        absent(MachineKey::load_or_create(&path));
        absent(FileKeyStore::create(
            &path,
            Unlock::Passphrase(&passphrase),
            AT_BOUND,
            &here,
        ));
        absent(FileKeyStore::open(
            &path,
            Unlock::Passphrase(&passphrase),
            &here,
        ));
        assert_eq!(
            fs::read_dir(dir.path()).unwrap().count(),
            usize::from(exists)
        );
        if exists {
            assert_eq!(fs::read(&path).unwrap(), b"existing file");
        }
    }
}

/// A service's log is the first thing below its state directory, which is private from then on too.
#[cfg(windows)]
#[test]
fn a_private_directory_makes_the_missing_ones_above_it_private_and_refuses_one_that_others_reach() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("service").join("state");
    rtk_crypto::private_fs::directory(state.join("logs")).unwrap();
    rtk_crypto::private_fs::directory(&state).unwrap();
    rtk_crypto::private_fs::directory(temp.path().join("service")).unwrap();

    let inherited = temp.path().join("inherited");
    fs::create_dir(&inherited).unwrap();
    let error = rtk_crypto::private_fs::directory(&inherited).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(error.to_string().contains("inherited"), "{error}");
}

#[cfg(windows)]
#[test]
fn windows_owner_only_directory_keeps_encrypted_keys_bound_to_the_machine() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("private");
    rtk_crypto::private_fs::directory(&root).unwrap();
    rtk_crypto::private_fs::directory(&root).unwrap();
    let key_file = root.join("identity.key");
    let wrap_file = root.join("machine.key");
    let machine = machine("first");
    let wrap = MachineKey::load_or_create(&wrap_file).unwrap();
    let store =
        FileKeyStore::create(&key_file, Unlock::MachineKey(&wrap), AT_BOUND, &machine).unwrap();
    let mut rng = SeededRng::from_u64(91);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let expected = key.verifying_key();
    store.put_signing_key("device", &key).unwrap();
    drop(store);
    let wrap = MachineKey::load_or_create(&wrap_file).unwrap();
    let reopened = FileKeyStore::open(&key_file, Unlock::MachineKey(&wrap), &machine).unwrap();
    assert_eq!(
        reopened
            .signing_key("device")
            .unwrap()
            .unwrap()
            .verifying_key(),
        expected
    );
    drop(reopened);
    assert!(matches!(
        FileKeyStore::open(
            &key_file,
            Unlock::MachineKey(&wrap),
            &MachineId::from_bytes(b"second".to_vec())
        ),
        Err(KeyStoreError::MachineBindingMismatch)
    ));
}

#[cfg(windows)]
#[test]
fn windows_protected_machine_key_opens_again_and_is_never_in_its_file() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("private");
    rtk_crypto::private_fs::directory(&root).unwrap();
    let (wrap_file, key_file) = (root.join("machine.key"), root.join("identity.key"));
    let machine = machine("first");
    let wrap = MachineKey::load_or_create_protected(&wrap_file).unwrap();
    drop(FileKeyStore::create(&key_file, Unlock::MachineKey(&wrap), AT_BOUND, &machine).unwrap());
    let wrap = MachineKey::load_or_create_protected(&wrap_file).unwrap();
    drop(FileKeyStore::open(&key_file, Unlock::MachineKey(&wrap), &machine).unwrap());
    // Handed over, it opens the same store from a file under the other account's protection.
    let handed = root.join("handed.key");
    MachineKey::protect(&handed, &MachineKey::unprotected(&wrap_file).unwrap()).unwrap();
    assert!(fs::metadata(&handed).unwrap().len() > 32);
    let wrap = MachineKey::load_or_create_protected(&handed).unwrap();
    drop(FileKeyStore::open(&key_file, Unlock::MachineKey(&wrap), &machine).unwrap());
    // The plain form of the key is exactly 32 bytes, so nobody can take this file for one.
    let mut held = fs::read(&wrap_file).unwrap();
    assert!(held.len() > 32);
    assert!(matches!(
        MachineKey::load_or_create(&wrap_file),
        Err(KeyStoreError::Malformed)
    ));
    let last = held.len() - 1;
    held[last] ^= 1;
    fs::write(&wrap_file, held).unwrap();
    assert!(MachineKey::load_or_create_protected(&wrap_file).is_err());
}

#[cfg(windows)]
#[test]
fn windows_existing_directory_without_inheritable_owner_permissions_is_refused() {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_permissions::{
        LocalBox, SecurityDescriptor,
        constants::{SeObjectType, SecurityInformation},
        utilities::current_process_sid,
        wrappers::{ConvertSidToStringSid, SetSecurityInfo},
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, READ_CONTROL, WRITE_DAC,
    };
    let root = tempfile::tempdir().unwrap();
    rtk_crypto::private_fs::restrict_empty_directory(root.path()).unwrap();
    let mut directory = fs::OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(root.path())
        .unwrap();
    let sid = ConvertSidToStringSid(&current_process_sid().unwrap())
        .unwrap()
        .into_string()
        .unwrap();
    // This directory is private but deliberately does not pass the ACL to new files.
    let policy: LocalBox<SecurityDescriptor> = format!("D:P(A;;FA;;;{sid})").parse().unwrap();
    SetSecurityInfo(
        &mut directory,
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl | SecurityInformation::ProtectedDacl,
        None,
        None,
        policy.dacl(),
        None,
    )
    .unwrap();
    drop(directory);
    let file = root.path().join("machine.key");
    assert_eq!(
        rtk_crypto::private_fs::directory(root.path())
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::PermissionDenied
    );
    let Err(error) = MachineKey::load_or_create(&file) else {
        panic!("unprotected file created")
    };
    assert_eq!(error.outcome(), rtk_types::Outcome::PolicyDenied);
    assert!(!file.exists());
}
