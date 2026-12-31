use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_mls::*;
use rtk_proto::{Signed, Statement};
use rtk_types::*;
use std::collections::BTreeSet;

fn fixtures() -> (GroupPolicy, ProfileRegistry, ReplacementLink) {
    let signer = DeviceSigner::from_seed(zeroize::Zeroizing::new([7; 32]));
    (
        GroupPolicy {
            external_rejoin: false,
            profile: Profile::Standard,
            required_proven: BTreeSet::new(),
            membership: MembershipLock::Pair(
                PrincipalId::from_bytes([1; 16]),
                PrincipalId::from_bytes([2; 16]),
            ),
            required: ["register".parse().unwrap()].into(),
            history: HistoryPolicy::Archive {
                custodians: [PrincipalId::from_bytes([1; 16])].into(),
                retention: DurationMs::from_days(7),
            },
            witness_keys: vec![signer.verifying_key().unwrap()],
        },
        ProfileRegistry {
            generation: Generation(17),
            suites: vec![SuiteApproval {
                suite: 1,
                published_specification: "RFC 9420".into(),
                independent_interop: "test fixture".into(),
                review_record: "test fixture".into(),
            }],
        },
        ReplacementLink {
            old_space: SpaceId::from_bytes([3; 16]),
            old_epoch: 9,
            new_space: SpaceId::from_bytes([4; 16]),
            roster_digest: [5; 32],
        },
    )
}

#[test]
fn owned_wire_types_and_signature_domains_have_stable_vectors() {
    let (policy, registry, link) = fixtures();
    let signer = DeviceSigner::from_seed(zeroize::Zeroizing::new([7; 32]));
    let release = SigningKey::generate(&mut SeededRng::from_u64(3), KeyClass::ReleaseSigner);
    let registry = Signed::sign(registry, &release).unwrap();
    let link = signer.sign_statement(link).unwrap();
    registry.verify(&release.verifying_key()).unwrap();
    link.verify(&signer.verifying_key().unwrap()).unwrap();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    for (name, bytes) in [
        ("group-policy", policy.encode().unwrap()),
        ("profile-registry", rtk_codec::to_vec(&registry).unwrap()),
        ("replacement-link", rtk_codec::to_vec(&link).unwrap()),
    ] {
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let path = root.join(format!("{name}.hex"));
        if std::env::var_os("RTK_UPDATE_MLS_VECTORS").is_some() {
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(&path, format!("{hex}\n")).unwrap();
        }
        assert_eq!(std::fs::read_to_string(path).unwrap().trim(), hex);
    }
}

#[test]
fn mls_statement_tags_are_unique_among_core_and_owned_types() {
    let (_, registry, link) = fixtures();
    let mut tags: BTreeSet<_> = rtk_proto::sign::classes::ALL
        .iter()
        .map(|c| c.tag())
        .collect();
    assert!(tags.insert(registry.statement_class().tag()));
    assert!(tags.insert(link.statement_class().tag()));
    assert_eq!(registry.statement_class().signer(), KeyClass::ReleaseSigner);
    assert_eq!(link.statement_class().signer(), KeyClass::Device);
}

#[test]
fn mls_signer_does_not_sign_bare_bytes_or_ratatoskr_statements() {
    use openmls_traits::signatures::Signer;
    let signer = DeviceSigner::from_seed(zeroize::Zeroizing::new([7; 32]));
    let (_, _, link) = fixtures();
    let payload = rtk_crypto::signed_bytes(link.statement_class(), &link).unwrap();
    assert!(Signer::sign(&signer, &payload).is_err());
    assert!(Signer::sign(&signer, b"bare bytes").is_err());
    assert!(Signer::sign(&signer, &[]).is_err());
    assert!(signer.sign_statement(link).is_ok());
}
