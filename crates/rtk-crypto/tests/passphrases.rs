//! Passphrases and Argon2id wraps within the §3.9 bounds (§4.11; AT-42; ID-4.11-PASSPHRASE).

use rtk_crypto::{
    Argon2Params, CryptoError, DEFAULT_PASSPHRASE_BITS, Passphrase, PassphraseWrapped, SeededRng,
    WEAK_PASSPHRASE_WARNING, unwrap_with_passphrase, wrap_with_passphrase,
};
use rtk_types::{HasOutcome, Param};

/// Exactly at the §3.9 bound: accepted (AT-42).
const AT_BOUND: Argon2Params = Argon2Params {
    memory_kib: 64 * 1024,
    passes: 3,
    parallelism: 1,
};

#[test]
fn argon2id_cost_is_checked_against_the_bound() {
    assert_eq!(Argon2Params::DEFAULT.memory_kib, 256 * 1024);
    assert_eq!(Argon2Params::DEFAULT.passes, 3);
    assert_eq!(Argon2Params::DEFAULT.check(), Ok(()));
    assert_eq!(AT_BOUND.check(), Ok(()));

    let below_memory = Argon2Params {
        memory_kib: 63 * 1024,
        ..AT_BOUND
    };
    let below_passes = Argon2Params {
        passes: 2,
        ..AT_BOUND
    };
    for (params, outcome) in [
        (below_memory, "bound-violated:argon2id-memory"),
        (below_passes, "bound-violated:argon2id-passes"),
    ] {
        let error = params.check().unwrap_err();
        assert_eq!(error.to_string(), outcome);
        assert_eq!(error.outcome().to_string(), outcome);
    }
    // A recorded cost is unauthenticated until the object opens, so it is capped at 1 GiB and 8
    // passes: a forged object cannot demand gigabytes or minutes of work.
    let ceiling = Argon2Params {
        memory_kib: 1024 * 1024,
        passes: 8,
        parallelism: 16,
    };
    assert_eq!(ceiling.check(), Ok(()));
    for excessive in [
        Argon2Params {
            memory_kib: 1024 * 1024 + 1,
            ..AT_BOUND
        },
        Argon2Params {
            memory_kib: u32::MAX,
            ..AT_BOUND
        },
        Argon2Params {
            passes: 9,
            ..AT_BOUND
        },
        Argon2Params {
            parallelism: 17,
            ..AT_BOUND
        },
    ] {
        assert_eq!(excessive.check(), Err(CryptoError::ExcessiveWorkFactor));
    }
    let no_lanes = Argon2Params {
        parallelism: 0,
        ..AT_BOUND
    };
    assert_eq!(no_lanes.check(), Err(CryptoError::ExcessiveWorkFactor));
}

#[test]
fn passphrase_wraps_round_trip_and_bind_their_context() {
    let mut rng = SeededRng::from_u64(30);
    let passphrase = Passphrase::new("correct horse battery staple".into());
    let wrapped =
        wrap_with_passphrase(&mut rng, &passphrase, AT_BOUND, b"backup:v1", b"backup key").unwrap();
    assert_eq!(wrapped.params, AT_BOUND);

    // The wrapped object, parameters included, survives an RCE round trip.
    let stored: PassphraseWrapped =
        rtk_codec::from_slice(&rtk_codec::to_vec(&wrapped).unwrap()).unwrap();
    let opened = unwrap_with_passphrase(&stored, &passphrase, b"backup:v1").unwrap();
    assert_eq!(opened.as_slice(), b"backup key");

    let wrong = Passphrase::new("correct horse battery stapler".into());
    assert_eq!(
        unwrap_with_passphrase(&stored, &wrong, b"backup:v1").map(|_| ()),
        Err(CryptoError::DecryptionFailed)
    );
    assert_eq!(
        unwrap_with_passphrase(&stored, &passphrase, b"backup:v2").map(|_| ()),
        Err(CryptoError::DecryptionFailed)
    );
}

#[test]
fn weakened_or_excessive_recorded_parameters_are_refused_before_stretching() {
    let mut rng = SeededRng::from_u64(31);
    let passphrase = Passphrase::new("x".into());
    // Refused at wrap time.
    let weak = Argon2Params {
        memory_kib: 1024,
        ..AT_BOUND
    };
    assert_eq!(
        wrap_with_passphrase(&mut rng, &passphrase, weak, b"", b"v").unwrap_err(),
        CryptoError::BoundViolated {
            parameter: Param::Argon2idMemory
        }
    );
    // A forged object recording weak or absurd parameters is refused at unwrap time, at once.
    let forged = |params| PassphraseWrapped {
        params,
        salt: [0; 16],
        nonce: [0; 12],
        ciphertext: vec![0; 32],
    };
    let started = std::time::Instant::now();
    assert!(matches!(
        unwrap_with_passphrase(&forged(weak), &passphrase, b""),
        Err(CryptoError::BoundViolated { .. })
    ));
    let absurd = Argon2Params {
        passes: u32::MAX,
        ..AT_BOUND
    };
    assert!(matches!(
        unwrap_with_passphrase(&forged(absurd), &passphrase, b""),
        Err(CryptoError::ExcessiveWorkFactor)
    ));
    assert!(started.elapsed() < std::time::Duration::from_millis(500));
}

#[test]
fn generated_passphrases_meet_the_entropy_bound() {
    let mut rng = SeededRng::from_u64(32);
    let default = Passphrase::generate(&mut rng, DEFAULT_PASSPHRASE_BITS).unwrap();
    assert!(default.entropy_bits() >= Some(96));
    assert_eq!(default.weakness_warning(), None);
    let text = default.expose_secret();
    assert!(text.split('-').all(|group| {
        (1..=4).contains(&group.len())
            && group
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    }));

    let at_bound = Passphrase::generate(&mut rng, 80).unwrap();
    assert!(at_bound.entropy_bits() >= Some(80));
    assert_eq!(at_bound.weakness_warning(), None);
    assert_eq!(
        Passphrase::generate(&mut rng, 79).err(),
        Some(CryptoError::BoundViolated {
            parameter: Param::PassphraseEntropy
        })
    );
    let other = Passphrase::generate(&mut rng, DEFAULT_PASSPHRASE_BITS).unwrap();
    assert_ne!(default.expose_secret(), other.expose_secret());
}

#[test]
fn a_weak_chosen_passphrase_gets_the_warning_in_its_exact_words() {
    assert_eq!(
        WEAK_PASSPHRASE_WARNING,
        "Anyone who obtains the wrapped object can guess it offline."
    );
    // The entropy of chosen text cannot be measured: length and character classes do not make
    // a repeated letter, a generated-looking pattern or a famous sentence hard to guess. Every
    // chosen passphrase gets the warning; only a generated one is known to meet the bound.
    for chosen in [
        "hunter2".to_owned(),
        "a".repeat(64),
        "aaaa-aaaa-aaaa-aaaa-aaaa".to_owned(),
        "The quick brown fox jumps over the lazy dog, then naps by the warm river 42 times."
            .to_owned(),
    ] {
        let chosen = Passphrase::new(chosen);
        assert_eq!(chosen.entropy_bits(), None);
        assert_eq!(chosen.weakness_warning(), Some(WEAK_PASSPHRASE_WARNING));
    }
}
