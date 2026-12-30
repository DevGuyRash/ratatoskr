//! Every public error of rtk-crypto maps to a typed outcome (docs/ARCHITECTURE.md §3.1 rule 2).

use std::num::NonZeroUsize;
use std::sync::mpsc;

use rtk_codec::Error as CodecError;
use rtk_crypto::{
    AeadKey, AeadNonce, Argon2Params, ComputePool, CryptoError, KeyClass, KeyStoreError,
    Passphrase, PoolError, SeededRng,
};
use rtk_types::{HasOutcome, Outcome, Param};

fn text(error: &impl HasOutcome) -> String {
    error.outcome().to_string()
}

#[test]
fn authentication_failures_carry_no_more_detail_than_their_outcome() {
    let mut rng = SeededRng::from_u64(80);
    let key = AeadKey::generate(&mut rng);
    let other = AeadKey::generate(&mut rng);
    let sealed = key.seal(&AeadNonce::ZERO, b"aad", b"message").unwrap();

    let error = other.open(&AeadNonce::ZERO, b"aad", &sealed).unwrap_err();
    assert_eq!(text(&error), "decrypt-failed");
    let error = key.open(&AeadNonce::ZERO, b"other", &sealed).unwrap_err();
    assert_eq!(text(&error), "decrypt-failed");
}

#[test]
fn a_bound_violation_reports_the_registered_parameter() {
    let below = Argon2Params {
        memory_kib: 1024,
        ..Argon2Params::DEFAULT
    };
    assert_eq!(
        text(&below.check().unwrap_err()),
        "bound-violated:argon2id-memory"
    );
    let fewer = Argon2Params {
        passes: 1,
        ..Argon2Params::DEFAULT
    };
    assert_eq!(
        text(&fewer.check().unwrap_err()),
        "bound-violated:argon2id-passes"
    );
    let mut rng = SeededRng::from_u64(81);
    assert_eq!(
        Passphrase::generate(&mut rng, 79)
            .err()
            .map(|e| e.outcome()),
        Some(Outcome::BoundViolated {
            parameter: Param::PassphraseEntropy
        })
    );
}

#[test]
fn a_full_pool_reports_overload() {
    let pool = ComputePool::new(NonZeroUsize::MIN, NonZeroUsize::MIN).unwrap();
    let (release, gate) = mpsc::channel::<()>();
    let (started_tx, started) = mpsc::channel::<()>();
    let busy = pool
        .submit(move || {
            started_tx.send(()).unwrap();
            gate.recv().unwrap();
        })
        .unwrap();
    started.recv().unwrap();
    let queued = pool.submit(|| ()).unwrap();
    let error = pool.submit(|| ()).err().unwrap();
    assert_eq!(error, PoolError::Saturated);
    assert_eq!(text(&error), "overloaded");
    release.send(()).unwrap();
    busy.wait().unwrap();
    queued.wait().unwrap();
}

#[cfg(unix)]
#[test]
fn a_key_file_refusal_reports_why_it_stays_closed() {
    use std::os::unix::fs::PermissionsExt;

    use rtk_crypto::{FileKeyStore, MachineId, Unlock};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.key");
    let passphrase = Passphrase::new("the right passphrase, long enough".into());
    let wrong = Passphrase::new("the wrong passphrase, long enough".into());
    let machine = MachineId::from_bytes(b"machine-a".to_vec());
    let params = Argon2Params {
        memory_kib: Argon2Params::MIN_MEMORY_KIB,
        ..Argon2Params::DEFAULT
    };
    FileKeyStore::create(&path, Unlock::Passphrase(&passphrase), params, &machine).unwrap();

    let error = FileKeyStore::open(&path, Unlock::Passphrase(&wrong), &machine)
        .err()
        .unwrap();
    assert_eq!(text(&error), "decrypt-failed");
    let error = FileKeyStore::open(
        &path,
        Unlock::Passphrase(&passphrase),
        &MachineId::from_bytes(b"machine-b".to_vec()),
    )
    .err()
    .unwrap();
    assert_eq!(text(&error), "policy-denied");
    let error = FileKeyStore::create(&path, Unlock::Passphrase(&passphrase), params, &machine)
        .err()
        .unwrap();
    assert_eq!(text(&error), "failed");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let error = FileKeyStore::open(&path, Unlock::Passphrase(&passphrase), &machine)
        .err()
        .unwrap();
    assert_eq!(text(&error), "policy-denied");
}

#[test]
fn every_variant_has_its_outcome() {
    let crypto = [
        (CryptoError::VerificationFailed, Outcome::SignatureInvalid),
        (CryptoError::DecryptionFailed, Outcome::DecryptFailed),
        (
            CryptoError::KeyClassMismatch {
                key: KeyClass::Device,
                statement: "tag",
            },
            Outcome::PolicyDenied,
        ),
        (CryptoError::InvalidKey, Outcome::Malformed),
        (CryptoError::InvalidLength, Outcome::Malformed),
        (
            CryptoError::BoundViolated {
                parameter: Param::Argon2idPasses,
            },
            Outcome::BoundViolated {
                parameter: Param::Argon2idPasses,
            },
        ),
        (CryptoError::ExcessiveWorkFactor, Outcome::Failed),
        (CryptoError::SignerUnavailable, Outcome::TargetUnavailable),
        (CryptoError::Encoding(CodecError::NaN), Outcome::Malformed),
        (
            CryptoError::Encoding(CodecError::Unsupported("deserialize_any")),
            Outcome::Failed,
        ),
        (CryptoError::StreamExhausted, Outcome::Failed),
        (CryptoError::Hpke, Outcome::Failed),
        (CryptoError::Malformed, Outcome::Malformed),
        (CryptoError::UnsupportedAlgorithm, Outcome::PolicyDenied),
    ];
    for (error, outcome) in crypto {
        assert_eq!(error.outcome(), outcome, "{error:?}");
    }

    let key_store = [
        (KeyStoreError::MachineBindingMismatch, Outcome::PolicyDenied),
        (KeyStoreError::UnlockFailed, Outcome::DecryptFailed),
        (
            KeyStoreError::InsecurePermissions { mode: 0o644 },
            Outcome::PolicyDenied,
        ),
        (KeyStoreError::AlreadyExists, Outcome::Failed),
        (KeyStoreError::Malformed, Outcome::Malformed),
        (KeyStoreError::UnsupportedFormat(9), Outcome::Malformed),
        (KeyStoreError::WrongKeyKind("k".into()), Outcome::Failed),
        (
            KeyStoreError::MachineIdUnavailable,
            Outcome::CapabilityAbsent,
        ),
        (
            KeyStoreError::PlatformUnsupported,
            Outcome::CapabilityAbsent,
        ),
        (KeyStoreError::InUse, Outcome::Failed),
        (KeyStoreError::TooLarge, Outcome::Failed),
        (
            KeyStoreError::Crypto(CryptoError::DecryptionFailed),
            Outcome::DecryptFailed,
        ),
        (
            KeyStoreError::Io(std::io::ErrorKind::NotFound.into()),
            Outcome::Failed,
        ),
        (
            KeyStoreError::Unconfirmed(std::io::ErrorKind::PermissionDenied.into()),
            Outcome::Unknown,
        ),
    ];
    for (error, outcome) in key_store {
        assert_eq!(error.outcome(), outcome, "{error:?}");
    }

    let pool = [
        (PoolError::Saturated, Outcome::Overloaded),
        (PoolError::ShutDown, Outcome::Failed),
        (PoolError::JobPanicked, Outcome::Failed),
        (PoolError::Spawn, Outcome::Failed),
    ];
    for (error, outcome) in pool {
        assert_eq!(error.outcome(), outcome, "{error:?}");
    }
}
