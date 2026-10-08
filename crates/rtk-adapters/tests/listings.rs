use rtk_adapters::{AdapterError, pty::*};
use rtk_crypto::{KeyClass, SeededRng, SigningKey, sha256};
use rtk_types::{HasOutcome, Outcome, Timestamp, WakeLevel};
use std::fs;

fn listing(artifact: &[u8]) -> TierCListing {
    TierCListing {
        harness: "fake".to_owned(),
        version: "1".to_owned(),
        build_digest: sha256(artifact),
        envelope: TierCEnvelope::new("C", Vec::new()).unwrap(),
        idle_screen: ScreenPattern::literal("READY").unwrap(),
        signed_at: Timestamp::from_millis(1),
        signatures: Vec::new(),
    }
}
fn sign(listing: &mut TierCListing, key: &SigningKey) {
    let signature = key
        .sign(TIER_C_LISTING_STATEMENT, &listing.signing_payload())
        .unwrap();
    listing.signatures.push(ListingSignature {
        signer: key.verifying_key(),
        signature,
    });
}

#[test]
fn only_pinned_distinct_threshold_signatures_count() {
    let mut rng = SeededRng::from_u64(44);
    let a = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let b = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let attacker = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let pins = [a.verifying_key(), b.verifying_key()];
    let now = Timestamp::from_millis(2);
    let mut forged = listing(b"artifact");
    forged.idle_screen = ScreenPattern::from_template("{{anything}}", 256).unwrap();
    sign(&mut forged, &attacker);
    assert_eq!(
        forged.verify(&pins, 1, now).unwrap_err().outcome(),
        Outcome::SignatureInvalid
    );
    let mut genuine = listing(b"artifact");
    sign(&mut genuine, &a);
    sign(&mut genuine, &a);
    assert!(genuine.verify(&pins, 2, now).is_err());
    sign(&mut genuine, &b);
    assert!(genuine.verify(&pins, 2, now).is_ok());
    assert!(genuine.verify(&pins, 0, now).is_err());
    genuine.signed_at = Timestamp::from_millis(3);
    genuine.signatures.clear();
    sign(&mut genuine, &a);
    sign(&mut genuine, &b);
    assert!(genuine.verify(&pins, 2, now).is_err());
}

#[test]
fn unlogged_listings_never_enable_the_public_wrapper() {
    let artifact = tempfile::NamedTempFile::new().unwrap();
    fs::write(artifact.path(), b"artifact").unwrap();
    let signer = SigningKey::generate(&mut SeededRng::from_u64(4), KeyClass::ReleaseSigner);
    let mut listing = listing(b"artifact");
    sign(&mut listing, &signer);
    let pins = [signer.verifying_key()];
    let now = Timestamp::from_millis(2);
    assert_eq!(
        TierCWrapper::new(
            listing.clone(),
            artifact.path(),
            &pins,
            1,
            now,
            WakeLevel::Normal
        )
        .unwrap_err()
        .outcome(),
        Outcome::CapabilityAbsent
    );
    let interrupt = TierCWrapper::new(
        listing.clone(),
        artifact.path(),
        &pins,
        1,
        now,
        WakeLevel::Interrupt,
    )
    .unwrap_err();
    assert!(matches!(interrupt, AdapterError::InterruptNotSupported));
    assert_eq!(interrupt.outcome(), Outcome::PolicyDenied);
    fs::write(artifact.path(), b"swapped").unwrap();
    assert!(matches!(
        TierCWrapper::new(
            listing.clone(),
            artifact.path(),
            &pins,
            1,
            now,
            WakeLevel::Normal
        ),
        Err(AdapterError::ArtifactDigestMismatch)
    ));
    assert!(listing.verify_artifact("relative-binary").is_err());
}

#[cfg(unix)]
#[test]
fn artifact_hashing_resolves_symlinks_and_rejects_nonfiles() {
    let dir = tempfile::tempdir().unwrap();
    let artifact = dir.path().join("binary");
    let link = dir.path().join("link");
    fs::write(&artifact, b"artifact").unwrap();
    std::os::unix::fs::symlink(&artifact, &link).unwrap();
    assert_eq!(
        listing(b"artifact").verify_artifact(link).unwrap(),
        artifact
    );
    assert!(listing(b"artifact").verify_artifact(dir.path()).is_err());
}
