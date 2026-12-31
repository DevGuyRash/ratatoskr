//! Owned signed wire records, pinned as RCE vectors (ARCHITECTURE §4.2).
//! The manifest vector intentionally includes the complete capability registry, security
//! bounds, parameter partitions, and pair/group coverage from `EvidenceManifest::new`.
//! Registry changes can change this vector without changing its wire format; review those
//! changes before regenerating it. A partial registry would fail manifest verification.
//! Its release signature covers the RCE body with `signature: None`, not a separate digest.
//! Regenerate deliberately with RTK_BLESS_GOLDEN=1 cargo test -p rtk-labels --test golden.
use rtk_crypto::{KeyClass, SeededRng, SigningKey, StatementClass};
use rtk_labels::{Epoch, EvidenceManifest, inventory::*};
use rtk_proto::Signed;
use rtk_types::{DeviceId, DurationMs, Generation, OrgId, PrincipalId, SpaceId, Timestamp};
use serde::{Serialize, de::DeserializeOwned};
use std::{fmt::Debug, fs, path::PathBuf};

fn vector<T: Serialize + DeserializeOwned + PartialEq + Debug>(name: &str, value: &T) {
    let encoded = rtk_codec::to_vec(value).unwrap();
    assert_eq!(&rtk_codec::from_slice::<T>(&encoded).unwrap(), value);
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(format!("{name}.rce"));
    if std::env::var_os("RTK_BLESS_GOLDEN").as_deref() == Some(std::ffi::OsStr::new("1")) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, &encoded).unwrap();
    }
    assert_eq!(
        encoded,
        fs::read(path).expect("committed golden vector"),
        "{name}"
    );
}

#[test]
fn owned_signed_wire_records_match_golden_vectors() {
    let mut rng = SeededRng::from_u64(800);
    let device_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let org_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let release_key = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let space = SpaceId::from_bytes([1; 16]);
    let device = DeviceId::from_bytes([2; 16]);
    let mut destination = Destination {
        id: DestinationId([0; 16]),
        name: "local-model".into(),
        kind: DestinationKind::ModelProvider {
            fallback: true,
            speech_or_realtime: false,
        },
        placement: Placement::EndpointLocal,
    };
    destination.id = destination.expected_id().unwrap();
    let declaration = EgressDeclaration {
        space,
        device,
        member: PrincipalId::from_bytes([3; 16]),
        policy_generation: Generation(7),
        issued_at: Timestamp::from_millis(42),
        refresh_interval: DurationMs::from_hours(1),
        destinations: vec![destination],
        persists_plaintext_to_disk: true,
        user_backup: true,
        backup_includes_custodian_keys: false,
        unmediated_paths: vec!["clipboard".into()],
        unknown_paths: vec!["extension".into()],
    };
    let attestation = Signed::sign(
        OrgEgressAttestation::sign_for(
            OrgId::from_bytes([4; 16]),
            &declaration,
            declaration.issued_at,
            DurationMs::from_days(30),
        )
        .unwrap(),
        &org_key,
    )
    .unwrap();
    let signed = Signed::sign(declaration, &device_key).unwrap();
    vector("egress-declaration", &signed);
    vector("org-egress-attestation", &attestation);
    let declaration = SequencedDeclaration::verify(
        signed,
        &device_key.verifying_key(),
        rtk_types::Seq(1),
        Some(OrgEvidence {
            attestation: &attestation,
            org: OrgId::from_bytes([4; 16]),
            key: &org_key.verifying_key(),
            class: Some(rtk_types::EnforcementClass::X2),
            now: Timestamp::from_millis(42),
        }),
    )
    .unwrap();
    assert_eq!(declaration.org_signature(), Some(OrgSignature::Counts));
    let reattestation = Signed::sign(
        Reattestation {
            space,
            device,
            inviter: DeviceId::from_bytes([5; 16]),
            epoch: Epoch(9),
            out_of_band_verified: true,
        },
        &device_key,
    )
    .unwrap();
    vector("reattestation", &reattestation);
    reattestation.verify(&device_key.verifying_key()).unwrap();
    let mut manifest = EvidenceManifest::new([6; 32], "golden");
    manifest.signature = Some(
        release_key
            .sign(
                StatementClass::new("ratatoskr.evidence-manifest", KeyClass::ReleaseSigner),
                &manifest,
            )
            .unwrap(),
    );
    vector("evidence-manifest", &manifest);
    manifest
        .verify(&release_key.verifying_key(), &[6; 32], "golden")
        .unwrap();
}

/// PRD §4.2/§22.8: the ca52d187 org signature layout cannot assert the new policy bit.
#[test]
fn old_org_attestations_are_refused_with_the_record_version_outcome() {
    use rtk_types::{HasOutcome, Outcome};
    let old = include_bytes!("golden/ca52d187-org-egress-attestation.rce");
    assert_eq!(
        rtk_codec::from_slice::<Signed<OrgEgressAttestation>>(old)
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityAbsent
    );
}

proptest::proptest! {
    /// PRD §22.8: unsupported record revisions are bounded typed refusals, never payload parses.
    #[test]
    fn unsupported_attestation_revisions_are_refused(version in proptest::num::u32::ANY) {
        use rtk_types::{HasOutcome, Outcome};
        proptest::prop_assume!(version != rtk_codec::RECORD_VERSION);
        let bytes = rtk_codec::to_vec(&(version, 0u8)).unwrap();
        let error = rtk_codec::from_slice::<OrgEgressAttestation>(&bytes).unwrap_err();
        proptest::prop_assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
    }
}
