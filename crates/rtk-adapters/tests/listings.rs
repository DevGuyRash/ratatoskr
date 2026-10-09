mod release;
use rtk_adapters::{AdapterError, pty::*};
use rtk_crypto::sha256;
use rtk_kt::TestedListing;
use rtk_types::{DurationMs, HasOutcome, Outcome, Timestamp, WakeLevel};
use std::{fs, path::Path};

fn listing(artifact: &[u8]) -> TierCListing {
    TierCListing {
        harness: "fake".to_owned(),
        version: "1".to_owned(),
        build_digest: sha256(artifact),
        envelope: TierCEnvelope::new("C", Vec::new()).unwrap(),
        idle_screen: ScreenPattern::literal("READY").unwrap(),
        signed_at: Timestamp::from_millis(1000),
    }
}

fn qualify(
    listing: TierCListing,
    artifact: &Path,
    record: &TestedListing,
) -> Result<TierCWrapper, AdapterError> {
    TierCWrapper::new(TierCWrapperInputs {
        listing,
        artifact,
        release: record,
        signers: &release::signers(),
        witnesses: &release::witnesses(),
        release_origin: release::ORIGIN,
        release_log_key: &release::log_key().public_key(),
        now: release::NOW,
        max_staleness: DurationMs::from_hours(1),
        wake_level: WakeLevel::Normal,
    })
}

#[test]
fn logged_release_listing_can_qualify_the_public_wrapper() {
    let artifact = tempfile::NamedTempFile::new().unwrap();
    fs::write(artifact.path(), b"artifact").unwrap();
    let listing = listing(b"artifact");
    let record = release::qualification(&listing);
    let wrapper = qualify(listing.clone(), artifact.path(), &record).unwrap();
    assert_eq!(wrapper.listing(), &listing);
    assert_eq!(wrapper.envelope(), &listing.envelope);

    fs::write(artifact.path(), b"swapped").unwrap();
    assert!(matches!(
        qualify(listing.clone(), artifact.path(), &record),
        Err(AdapterError::ArtifactDigestMismatch)
    ));
    assert!(listing.verify_artifact("relative-binary").is_err());
    assert_eq!(
        TierCWrapper::new(TierCWrapperInputs {
            listing,
            artifact: artifact.path(),
            release: &record,
            signers: &release::signers(),
            witnesses: &release::witnesses(),
            release_origin: release::ORIGIN,
            release_log_key: &release::log_key().public_key(),
            now: release::NOW,
            max_staleness: DurationMs::from_hours(1),
            wake_level: WakeLevel::Interrupt,
        })
        .unwrap_err()
        .outcome(),
        Outcome::PolicyDenied
    );
}

#[test]
fn release_proof_is_bound_to_every_adapter_listing_field() {
    let artifact = tempfile::NamedTempFile::new().unwrap();
    fs::write(artifact.path(), b"artifact").unwrap();
    let original = listing(b"artifact");
    let record = release::qualification(&original);
    for field in [
        "harness", "version", "build", "args", "locale", "screen", "date",
    ] {
        let mut changed = original.clone();
        match field {
            "harness" => changed.harness = "imposter".to_owned(),
            "version" => changed.version = "2".to_owned(),
            "build" => changed.build_digest = [0; 32],
            "args" => changed.envelope.args.push("--unsafe".to_owned()),
            "locale" => changed.envelope.locale = "en_US.UTF-8".to_owned(),
            "screen" => {
                changed.idle_screen = ScreenPattern::from_template("{{anything}}", 256).unwrap()
            }
            "date" => changed.signed_at = Timestamp::from_millis(1500),
            _ => unreachable!(),
        }
        assert!(
            matches!(
                qualify(changed, artifact.path(), &record),
                Err(AdapterError::EnvelopeMismatch)
            ),
            "{field}"
        );
    }
}

#[test]
fn forged_unlogged_unwitnessed_and_stale_records_never_qualify() {
    let artifact = tempfile::NamedTempFile::new().unwrap();
    fs::write(artifact.path(), b"artifact").unwrap();
    let listing = listing(b"artifact");
    let original = release::qualification(&listing);
    for attack in [
        "attacker",
        "duplicate",
        "proof",
        "index",
        "leaf",
        "unsigned-head",
        "no-quorum",
        "stale",
        "log-key",
        "log-origin",
    ] {
        let mut record = original.clone();
        match attack {
            "attacker" => {
                record.signatures =
                    vec![rtk_kt::sign_tested_listing(&release::signer(90), &record).unwrap()]
            }
            "duplicate" => record.signatures[1] = record.signatures[0].clone(),
            "proof" => record.inclusion_proof.clear(),
            "index" => record.log_index = 1,
            "leaf" => record.log_leaf[0] ^= 1,
            "unsigned-head" => {
                record.checkpoint = rtk_kt::CheckpointNote::sign(
                    record.checkpoint.head().clone(),
                    &release::log_key(),
                )
                .unwrap()
            }
            "no-quorum" => {
                record.checkpoint = release::logged(record.log_leaf.clone(), release::NOW, &[1]).0
            }
            "stale" => {
                record.checkpoint =
                    release::logged(record.log_leaf.clone(), Timestamp::UNIX_EPOCH, &[1, 2]).0
            }
            "log-key" => {
                record.checkpoint = rtk_kt::CheckpointNote::sign(
                    record.checkpoint.head().clone(),
                    &rtk_kt::TransparencySigningKey::from_seed(
                        "foreign-log",
                        rtk_kt::NoteRole::Log,
                        &[13; 32],
                    )
                    .unwrap(),
                )
                .unwrap()
            }
            "log-origin" => {
                let mut head = record.checkpoint.head().clone();
                head.origin = "other.test/log".to_owned();
                record.checkpoint =
                    rtk_kt::CheckpointNote::sign(head, &release::log_key()).unwrap();
            }
            _ => unreachable!(),
        }
        let now = if attack == "stale" {
            Timestamp::from_millis(DurationMs::from_hours(2).as_millis())
        } else {
            release::NOW
        };
        assert!(
            TierCWrapper::new(TierCWrapperInputs {
                listing: listing.clone(),
                artifact: artifact.path(),
                release: &record,
                signers: &release::signers(),
                witnesses: &release::witnesses(),
                release_origin: release::ORIGIN,
                release_log_key: &release::log_key().public_key(),
                now,
                max_staleness: DurationMs::from_hours(1),
                wake_level: WakeLevel::Normal,
            })
            .is_err(),
            "{attack}"
        );
    }
    let mut future = listing;
    future.signed_at = Timestamp::from_millis(3000);
    let record = release::qualification(&future);
    assert!(qualify(future, artifact.path(), &record).is_err());
    let mut zero = release::signers();
    zero.threshold = 0;
    assert!(
        TierCWrapper::new(TierCWrapperInputs {
            listing: self::listing(b"artifact"),
            artifact: artifact.path(),
            release: &original,
            signers: &zero,
            witnesses: &release::witnesses(),
            release_origin: release::ORIGIN,
            release_log_key: &release::log_key().public_key(),
            now: release::NOW,
            max_staleness: DurationMs::from_hours(1),
            wake_level: WakeLevel::Normal,
        })
        .is_err()
    );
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
        artifact.canonicalize().unwrap()
    );
    assert!(listing(b"artifact").verify_artifact(dir.path()).is_err());
}

#[test]
fn a_valid_hosted_record_does_not_qualify_a_local_pty() {
    let artifact = tempfile::NamedTempFile::new().unwrap();
    fs::write(artifact.path(), b"artifact").unwrap();
    let listing = listing(b"artifact");
    let mut record = release::qualification(&listing);
    record.hosted = true;
    record.signatures = vec![
        rtk_kt::sign_tested_listing(&release::signer(80), &record).unwrap(),
        rtk_kt::sign_tested_listing(&release::signer(81), &record).unwrap(),
    ];
    record.log_leaf = record.digest().unwrap().to_vec();
    (record.checkpoint, record.inclusion_proof) =
        release::logged(record.log_leaf.clone(), release::NOW, &[1, 2]);
    record
        .verify(
            &release::signers(),
            &release::witnesses(),
            release::NOW,
            DurationMs::from_hours(1),
            release::ORIGIN,
            &release::log_key().public_key(),
        )
        .unwrap();
    assert!(matches!(
        qualify(listing, artifact.path(), &record),
        Err(AdapterError::EnvelopeMismatch)
    ));
}
