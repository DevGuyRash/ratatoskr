use ct_merkle::mem_backed_tree::MemoryBackedTree;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_kt::*;
use rtk_types::{DurationMs, Timestamp};
use sha2::Sha256;

fn signer(seed: u8, class: KeyClass) -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_seed([seed; 32]), class)
}
fn log_key() -> TransparencySigningKey {
    TransparencySigningKey::from_seed("release-log", NoteRole::Log, &[100; 32]).unwrap()
}
fn witness_key(seed: u8) -> TransparencySigningKey {
    TransparencySigningKey::from_seed(format!("w{seed}"), NoteRole::Witness, &[seed; 32]).unwrap()
}
fn record(seed: u8) -> WitnessRecord {
    WitnessRecord {
        name: format!("w{seed}"),
        public_key: witness_key(seed).public_key(),
        declared_operator: format!("op{seed}"),
        declared_infrastructure: format!("infra{seed}"),
        cosigning_endpoint: format!("https://w{seed}.example"),
        independence: IndependenceStatement {
            controlling_entity: format!("op{seed}"),
            administrators: vec![format!("admin{seed}")],
            hosting_account: format!("host{seed}"),
            state_backend: format!("state{seed}"),
            infrastructure: vec![format!("infra{seed}")],
        },
        co_signing_since: Some(Timestamp::UNIX_EPOCH),
        durable_state: true,
    }
}
fn now() -> Timestamp {
    Timestamp::from_millis(DurationMs::from_days(31).as_millis())
}
fn logged(leaf: Vec<u8>, origin: &str, at: Timestamp, signers: &[u8]) -> (CheckpointNote, Vec<u8>) {
    let mut tree = MemoryBackedTree::<Sha256, Vec<u8>>::new();
    tree.push(leaf);
    let mut root = [0; 32];
    root.copy_from_slice(tree.root().as_bytes());
    let mut note = CheckpointNote::sign(
        LogHead {
            origin: origin.into(),
            size: 1,
            root,
        },
        &log_key(),
    )
    .unwrap();
    for seed in signers {
        let key = witness_key(*seed);
        let cosig = Cosignature::sign(&key, &note, at)
            .unwrap()
            .to_note_signature(&key.public_key());
        note = note.with_signature(cosig).unwrap();
    }
    (note, tree.prove_inclusion(0).as_bytes().to_vec())
}
fn witness_policy() -> WitnessPolicy {
    WitnessPolicy::new(2, vec![record(1), record(2), record(3)]).unwrap()
}
fn release_set() -> ReleaseSignerSet {
    ReleaseSignerSet::new(
        vec![
            signer(80, KeyClass::ReleaseSigner).verifying_key(),
            signer(81, KeyClass::ReleaseSigner).verifying_key(),
        ],
        2,
    )
    .unwrap()
}
fn update(version: u64, origin: &str) -> ReleaseUpdate {
    let artifact = ReleaseArtifact {
        version,
        digest: [version as u8; 32],
    };
    let leaf = ReleaseLogLeaf {
        artifact: artifact.clone(),
        logged_at: now(),
    }
    .encode()
    .unwrap();
    let (checkpoint, inclusion_proof) = logged(leaf.clone(), origin, now(), &[1, 2]);
    ReleaseUpdate {
        signatures: vec![
            sign_release(&signer(80, KeyClass::ReleaseSigner), &artifact).unwrap(),
            sign_release(&signer(81, KeyClass::ReleaseSigner), &artifact).unwrap(),
        ],
        artifact,
        log_leaf: leaf,
        log_index: 0,
        inclusion_proof,
        checkpoint,
        consistency_proof: vec![],
        downgrade: None,
    }
}
fn verify(update: &ReleaseUpdate, installed: u64) -> Result<(), KtError> {
    verify_release_update(
        update,
        installed,
        &release_set(),
        &witness_policy(),
        None,
        now(),
        DurationMs::from_hours(1),
        "release.test/log",
        &log_key().public_key(),
    )
}

#[test]
fn release_update_checks_threshold_exact_artifact_pinned_log_and_downgrade() {
    let mut offered = update(1, "release.test/log");
    verify(&offered, 0).unwrap();
    offered.signatures.pop();
    assert_eq!(verify(&offered, 0), Err(KtError::ReleaseSignatureInvalid));
    offered = update(1, "release.test/log");
    offered.log_leaf[0] ^= 1;
    assert!(verify(&offered, 0).is_err());
    offered = update(1, "release.test/log");
    assert_eq!(verify(&offered, 5), Err(KtError::ReleaseRollbackRefused));
    let target = ReleaseArtifact {
        version: 3,
        digest: [3; 32],
    };
    offered.downgrade = Some(DowngradeStatement {
        from_version: 5,
        to_version: 3,
        digest: target.digest,
        signatures: vec![
            sign_downgrade(&signer(80, KeyClass::ReleaseSigner), 5, &target).unwrap(),
            sign_downgrade(&signer(81, KeyClass::ReleaseSigner), 5, &target).unwrap(),
        ],
    });
    assert_eq!(verify(&offered, 5), Err(KtError::ReleaseRollbackRefused));
    let target = offered.artifact.clone();
    offered.downgrade = Some(DowngradeStatement {
        from_version: 5,
        to_version: 1,
        digest: target.digest,
        signatures: vec![
            sign_downgrade(&signer(80, KeyClass::ReleaseSigner), 5, &target).unwrap(),
            sign_downgrade(&signer(81, KeyClass::ReleaseSigner), 5, &target).unwrap(),
        ],
    });
    verify(&offered, 5).unwrap();
    assert!(verify(&offered, 6).is_err());
    assert!(verify(&update(6, "attacker.example/log"), 5).is_err());
    let mut forged = update(6, "release.test/log");
    forged.checkpoint = CheckpointNote::sign(
        forged.checkpoint.head().clone(),
        &TransparencySigningKey::from_seed("release-log", NoteRole::Log, &[99; 32]).unwrap(),
    )
    .unwrap();
    assert!(verify(&forged, 5).is_err());
    assert!(sign_release(&signer(80, KeyClass::Witness), &target).is_err());
    assert!(ReleaseSignerSet::new(release_set().keys, 0).is_err());
}

#[test]
fn release_signer_rotation_needs_the_remaining_threshold_and_next_generation() {
    let keys = [
        signer(80, KeyClass::ReleaseSigner),
        signer(81, KeyClass::ReleaseSigner),
        signer(82, KeyClass::ReleaseSigner),
    ];
    let current =
        ReleaseSignerSet::new(keys.iter().map(SigningKey::verifying_key).collect(), 2).unwrap();
    let mut next = ReleaseSignerSet::new(
        vec![
            keys[1].verifying_key(),
            keys[2].verifying_key(),
            signer(83, KeyClass::ReleaseSigner).verifying_key(),
        ],
        2,
    )
    .unwrap();
    next.generation = 1;
    let signatures = vec![
        sign_release_signer_rotation(&keys[1], &current, &next).unwrap(),
        sign_release_signer_rotation(&keys[2], &current, &next).unwrap(),
    ];
    current.accept_rotation(&next, &signatures).unwrap();
    assert!(
        current
            .accept_rotation(
                &next,
                &[
                    sign_release_signer_rotation(&keys[0], &current, &next).unwrap(),
                    signatures[0].clone()
                ]
            )
            .is_err()
    );
    next.generation = 2;
    assert!(current.accept_rotation(&next, &signatures).is_err());
}

fn listing(last_pass: Timestamp, at: Timestamp) -> TestedListing {
    let (checkpoint, _) = logged(vec![0], "release.test/log", at, &[1, 2]);
    let mut listing = TestedListing {
        component: "adapter".into(),
        build_digest: [8; 32],
        envelope_digest: [9; 32],
        hosted: true,
        last_pass,
        signatures: vec![],
        log_leaf: vec![],
        log_index: 0,
        inclusion_proof: vec![],
        checkpoint,
    };
    listing.log_leaf = listing.digest().unwrap().to_vec();
    (listing.checkpoint, listing.inclusion_proof) =
        logged(listing.log_leaf.clone(), "release.test/log", at, &[1, 2]);
    listing.signatures = vec![
        sign_tested_listing(&signer(80, KeyClass::ReleaseSigner), &listing).unwrap(),
        sign_tested_listing(&signer(81, KeyClass::ReleaseSigner), &listing).unwrap(),
    ];
    listing
}
#[test]
fn listings_use_a_distinct_domain_and_lapse_even_at_a_fresh_head() {
    let verify = |listing: &TestedListing, at| {
        listing.verify(
            &release_set(),
            &witness_policy(),
            at,
            DurationMs::from_hours(1),
            "release.test/log",
            &log_key().public_key(),
        )
    };
    let listing = listing(now(), now());
    verify(&listing, now()).unwrap();
    assert!(
        release_set()
            .verify_release(
                &ReleaseArtifact {
                    version: 0,
                    digest: listing.digest().unwrap()
                },
                &listing.signatures
            )
            .is_err()
    );
    let late = now().saturating_add(DurationMs::from_days(30));
    assert_eq!(
        verify(&self::listing(now(), late), late),
        Err(KtError::ListingLapsed)
    );
    assert_eq!(
        verify(&self::listing(late, now()), now()),
        Err(KtError::ListingLapsed)
    );
    let mut wrong = listing.clone();
    wrong.log_leaf[0] ^= 1;
    assert!(verify(&wrong, now()).is_err());
    let mut unsigned = listing.clone();
    unsigned.signatures.pop();
    assert!(verify(&unsigned, now()).is_err());
}

#[test]
fn witness_list_migration_requires_logged_old_cosignatures_and_keeps_old_heads_valid() {
    let mut genesis = WitnessList::new(0, 2, vec![record(1), record(2), record(3)], None);
    genesis.signatures = vec![
        sign_witness_list(&signer(80, KeyClass::ReleaseSigner), &genesis).unwrap(),
        sign_witness_list(&signer(81, KeyClass::ReleaseSigner), &genesis).unwrap(),
    ];
    genesis.validate_genesis(now(), &release_set()).unwrap();
    let mut bad = genesis.clone();
    bad.signatures.clear();
    assert!(bad.validate_genesis(now(), &release_set()).is_err());
    bad = genesis.clone();
    bad.k = 4;
    assert!(bad.validate_genesis(now(), &release_set()).is_err());
    bad = genesis.clone();
    bad.witnesses[1].independence = bad.witnesses[0].independence.clone();
    assert!(bad.validate_genesis(now(), &release_set()).is_err());
    let next = WitnessList::new(
        1,
        2,
        vec![record(4), record(5), record(6)],
        Some(genesis.digest().unwrap()),
    );
    let (note, proof) = logged(
        next.digest().unwrap().to_vec(),
        "release.test/log",
        now(),
        &[1, 2],
    );
    accept_witness_list_rotation(
        &genesis,
        &next,
        &note,
        0,
        &proof,
        &log_key().public_key(),
        "release.test/log",
        now(),
        DurationMs::from_hours(1),
    )
    .unwrap();
    let (missing, _) = logged(
        next.digest().unwrap().to_vec(),
        "release.test/log",
        now(),
        &[1],
    );
    assert!(
        accept_witness_list_rotation(
            &genesis,
            &next,
            &missing,
            0,
            &proof,
            &log_key().public_key(),
            "release.test/log",
            now(),
            DurationMs::from_hours(1)
        )
        .is_err()
    );
    let (wrong, _) = logged(vec![0], "release.test/log", now(), &[1, 2]);
    assert!(
        accept_witness_list_rotation(
            &genesis,
            &next,
            &wrong,
            0,
            &proof,
            &log_key().public_key(),
            "release.test/log",
            now(),
            DurationMs::from_hours(1)
        )
        .is_err()
    );
    genesis
        .verify_head(
            &note,
            &log_key().public_key(),
            "release.test/log",
            now(),
            DurationMs::from_hours(1),
        )
        .unwrap();
    assert!(
        next.verify_head(
            &note,
            &log_key().public_key(),
            "release.test/log",
            now(),
            DurationMs::from_hours(1)
        )
        .is_err()
    );
}

#[test]
fn c2sp_keys_are_confined_to_their_purpose() {
    let log = log_key();
    let witness = witness_key(1);
    let head = LogHead::empty("separation.test/log").unwrap();
    assert!(CheckpointNote::sign(head.clone(), &witness).is_err());
    let note = CheckpointNote::sign(head, &log).unwrap();
    assert!(Cosignature::sign(&log, &note, now()).is_err());
    assert!(TransparencyPublicKey::new("bad name", [1; 32]).is_err());
    assert!(TransparencyPublicKey::new("weak", [0; 32]).is_err());
}
