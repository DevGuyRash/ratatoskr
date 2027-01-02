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
    let declaration_key = signer(seed, KeyClass::Witness);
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
        declaration_key: declaration_key.verifying_key(),
        declaration_signature: None,
    }
    .sign_declaration(&declaration_key)
    .unwrap()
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
    WitnessPolicy::new(
        2,
        vec![record(1), record(2), record(3)],
        record(90).independence,
    )
    .unwrap()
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
            sign_release(&signer(80, KeyClass::ReleaseSigner), origin, 0, &artifact).unwrap(),
            sign_release(&signer(81, KeyClass::ReleaseSigner), origin, 0, &artifact).unwrap(),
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
    // The same signed package logged in another line, by an operator who holds both logs.
    offered.signatures = update(1, "gateway.test/log").signatures;
    assert_eq!(verify(&offered, 0), Err(KtError::ReleaseSignatureInvalid));
    offered = update(1, "release.test/log");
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
            sign_downgrade(
                &signer(80, KeyClass::ReleaseSigner),
                "release.test/log",
                0,
                5,
                &target,
            )
            .unwrap(),
            sign_downgrade(
                &signer(81, KeyClass::ReleaseSigner),
                "release.test/log",
                0,
                5,
                &target,
            )
            .unwrap(),
        ],
    });
    assert_eq!(verify(&offered, 5), Err(KtError::ReleaseRollbackRefused));
    let target = offered.artifact.clone();
    offered.downgrade = Some(DowngradeStatement {
        from_version: 5,
        to_version: 1,
        digest: target.digest,
        signatures: vec![
            sign_downgrade(
                &signer(80, KeyClass::ReleaseSigner),
                "release.test/log",
                0,
                5,
                &target,
            )
            .unwrap(),
            sign_downgrade(
                &signer(81, KeyClass::ReleaseSigner),
                "release.test/log",
                0,
                5,
                &target,
            )
            .unwrap(),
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
    assert!(
        sign_release(
            &signer(80, KeyClass::Witness),
            "release.test/log",
            0,
            &target
        )
        .is_err()
    );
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
                "release.test/log",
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
    genesis.validate_genesis(now(), &pool()).unwrap();
    let mut bad = genesis.clone();
    bad.signatures.clear();
    assert!(bad.validate_genesis(now(), &pool()).is_err());
    bad = genesis.clone();
    bad.k = 4;
    assert!(bad.validate_genesis(now(), &pool()).is_err());
    bad = genesis.clone();
    bad.witnesses[1].independence = bad.witnesses[0].independence.clone();
    assert!(bad.validate_genesis(now(), &pool()).is_err());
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
        &pool(),
        &record(90).independence,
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
            DurationMs::from_hours(1),
            &pool(),
            &record(90).independence,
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
            DurationMs::from_hours(1),
            &pool(),
            &record(90).independence,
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
            &record(90).independence,
        )
        .unwrap();
    assert!(
        genesis
            .verify_head(
                &note,
                &log_key().public_key(),
                "release.test/log",
                now(),
                DurationMs::from_hours(1),
                &record(1).independence,
            )
            .is_err()
    );
    assert!(
        next.verify_head(
            &note,
            &log_key().public_key(),
            "release.test/log",
            now(),
            DurationMs::from_hours(1),
            &record(90).independence,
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

#[test]
fn policy_cannot_bypass_the_witness_floor_at_use_time() {
    let (note, _) = logged(vec![1], "release.test/log", now(), &[]);
    let mut policy = witness_policy();
    policy.k = 0;
    assert_eq!(
        evaluate_freshness(
            &note,
            None,
            &[],
            &policy,
            now(),
            DurationMs::from_hours(1),
            "release.test/log",
            &log_key().public_key()
        ),
        Err(KtError::Bound(rtk_types::Param::KtWitnessK))
    );
}

/// A head kept from before the log changed its key still binds what the new key signs.
#[test]
fn a_kept_head_binds_the_log_across_a_change_of_its_key() {
    let origin = "release.test/log";
    let new = TransparencySigningKey::from_seed("release-log", NoteRole::Log, &[101; 32]).unwrap();
    let mut tree = MemoryBackedTree::<Sha256, Vec<u8>>::new();
    let mut head = |leaf: u8| {
        tree.push(vec![leaf]);
        let mut root = [0; 32];
        root.copy_from_slice(tree.root().as_bytes());
        let size = tree.len();
        let proof = match size {
            1 => Vec::new(),
            _ => tree.prove_consistency(1).as_bytes().to_vec(),
        };
        let origin = origin.into();
        (LogHead { origin, size, root }, proof)
    };
    let (first, _) = head(1);
    let (second, proof) = head(2);
    let witnessed = |head: LogHead, key: &TransparencySigningKey| {
        let mut note = CheckpointNote::sign(head, key).unwrap();
        for seed in 1..=2 {
            let witness = witness_key(seed);
            let signature = Cosignature::sign(&witness, &note, now())
                .unwrap()
                .to_note_signature(&witness.public_key());
            note = note.with_signature(signature).unwrap();
        }
        note
    };
    let held = witnessed(first.clone(), &log_key());
    let judge = |note: &CheckpointNote, proof: &[u8]| {
        evaluate_from_held(
            note,
            Some(&held),
            proof,
            &witness_policy(),
            None,
            now(),
            DurationMs::from_hours(1),
            origin,
            &new.public_key(),
        )
    };
    let fresh = |judged| matches!(judged, Ok(KtFreshness::Fresh(_)));
    assert!(fresh(judge(&witnessed(first.clone(), &new), &[])));
    assert!(fresh(judge(&witnessed(second.clone(), &new), &proof)));
    assert_eq!(
        judge(&witnessed(second, &new), &[]),
        Ok(KtFreshness::Stale {
            reason: StaleReason::InvalidConsistencyProof
        })
    );
    let other = LogHead {
        root: [7; 32],
        ..first.clone()
    };
    assert!(matches!(
        judge(&witnessed(other, &new), &[]),
        Ok(KtFreshness::Contradicted { .. })
    ));
    let empty = LogHead::empty(origin).unwrap();
    assert_eq!(
        judge(&witnessed(empty, &new), &[]),
        Ok(KtFreshness::Stale {
            reason: StaleReason::ReplayedHead
        })
    );
    // The replaced key signs no new head.
    assert!(judge(&witnessed(first, &log_key()), &[]).is_err());
}

/// §7.6: a log its own members operate has no independent witness. Its operator's cosignature dates
/// a head, so an old one shown again goes stale, and counts for nothing else.
#[test]
fn a_member_operated_log_is_dated_by_its_operator_and_never_counts_as_witnessed() {
    let policy = WitnessPolicy::member_operated(record(90)).unwrap();
    let hour = DurationMs::from_hours(1);
    let eval = |signers: &[u8], at| {
        let (note, _) = logged(vec![1], "release.test/log", now(), signers);
        let count = policy.count_independent(&note, at, hour);
        assert_eq!(count, 0, "an operator is no independent witness");
        evaluate_freshness(
            &note,
            None,
            &[],
            &policy,
            at,
            hour,
            "release.test/log",
            &log_key().public_key(),
        )
    };
    let fresh = |result: Result<KtFreshness, KtError>| matches!(result, Ok(KtFreshness::Fresh(_)));
    assert!(fresh(eval(&[90], now())));
    let replayed = now().saturating_add(DurationMs::from_mins(61));
    assert!(!fresh(eval(&[90], replayed)));
    // Without the operator's signature nothing dates it, whoever else signed.
    assert!(!fresh(eval(&[], now())));
    assert!(!fresh(eval(&[1, 2, 3], now())));

    // What needs a quorum never takes such a policy.
    assert!(policy.validate_log().is_ok());
    let quorum = Err(KtError::Bound(rtk_types::Param::KtWitnessK));
    assert_eq!(policy.validate(), quorum);
    let release = verify_release_update(
        &update(2, "release.test/log"),
        1,
        &release_set(),
        &policy,
        None,
        now(),
        hour,
        "release.test/log",
        &log_key().public_key(),
    );
    assert_eq!(release, quorum);
}

#[test]
fn witness_policy_rejects_incomplete_host_facts_at_use_time() {
    let (note, _) = logged(vec![1], "release.test/log", now(), &[1, 2, 3]);
    let mut policy = witness_policy();
    policy.host_operator = IndependenceStatement::default();
    assert!(
        WitnessPolicy::new(
            policy.k,
            policy.witnesses.clone(),
            policy.host_operator.clone()
        )
        .is_err()
    );
    assert_eq!(
        evaluate_freshness(
            &note,
            None,
            &[],
            &policy,
            now(),
            DurationMs::from_hours(1),
            "release.test/log",
            &log_key().public_key(),
        ),
        Err(KtError::Malformed("host independence statement"))
    );
    let host_excluded = WitnessPolicy::new(
        2,
        vec![record(1), record(2), record(3)],
        record(1).independence,
    )
    .unwrap();
    assert_eq!(
        host_excluded.count_independent(&note, now(), DurationMs::from_hours(1)),
        2
    );
}

#[test]
fn freshness_pins_the_log_enforces_bounds_and_expires_with_actual_signatures() {
    use rtk_types::HasOutcome;
    let (note, _) = logged(vec![1], "release.test/log", now(), &[1, 2, 3]);
    let later = now().saturating_add(DurationMs::from_mins(50));
    let eval = |note: &CheckpointNote, policy: &WitnessPolicy, at, age| {
        evaluate_freshness(
            note,
            None,
            &[],
            policy,
            at,
            age,
            "release.test/log",
            &log_key().public_key(),
        )
    };
    // The witnesses' clocks may be a minute ahead of the reader's (§3.9).
    let behind = |seconds| {
        let at = now().checked_sub(DurationMs::from_secs(seconds)).unwrap();
        eval(&note, &witness_policy(), at, DurationMs::from_hours(1))
            .is_ok_and(|answer| matches!(answer, KtFreshness::Fresh(_)))
    };
    assert!(behind(60) && !behind(61));
    let fresh = eval(&note, &witness_policy(), later, DurationMs::from_hours(1)).unwrap();
    assert_eq!(
        fresh.require_fresh(later).unwrap().expires_at(),
        now().saturating_add(DurationMs::from_hours(1))
    );
    assert_eq!(
        fresh.require_fresh(now().saturating_add(DurationMs::from_mins(61))),
        Err(KtError::Stale)
    );
    assert_eq!(
        fresh
            .require_fresh(now().saturating_add(DurationMs::from_mins(61)))
            .unwrap_err()
            .outcome()
            .to_string(),
        "policy-input-stale"
    );
    assert_eq!(KtError::Stale.outcome().to_string(), "policy-input-stale");
    assert_eq!(KtError::Stale.to_string(), "policy-input-stale");
    assert_eq!(
        KtError::NoQuorum.outcome().to_string(),
        "policy-input-stale"
    );
    assert_eq!(KtError::VerificationStale.to_string(), "verification-stale");
    assert_eq!(
        KtError::VerificationStale.outcome().to_string(),
        "verification-stale"
    );
    assert!(matches!(
        eval(
            &note,
            &witness_policy(),
            now().saturating_add(DurationMs::from_mins(61)),
            DurationMs::from_hours(1)
        )
        .unwrap(),
        KtFreshness::Stale { .. }
    ));
    assert_eq!(
        eval(&note, &witness_policy(), later, DurationMs::from_hours(25))
            .unwrap_err()
            .outcome()
            .to_string(),
        "bound-violated:kt-max-staleness"
    );
    let mut policy = witness_policy();
    policy.k = 1;
    assert_eq!(
        eval(&note, &policy, later, DurationMs::from_hours(1))
            .unwrap_err()
            .outcome()
            .to_string(),
        "bound-violated:kt-witness-k"
    );
    let (foreign, _) = logged(vec![1], "foreign.test/log", now(), &[1, 2, 3]);
    assert!(
        eval(
            &foreign,
            &witness_policy(),
            later,
            DurationMs::from_hours(1)
        )
        .is_err()
    );
    let forged = CheckpointNote::sign(
        note.head().clone(),
        &TransparencySigningKey::from_seed("release-log", NoteRole::Log, &[99; 32]).unwrap(),
    )
    .unwrap();
    assert!(eval(&forged, &witness_policy(), later, DurationMs::from_hours(1)).is_err());
    let advanced = CheckpointNote::sign(
        LogHead {
            size: 2,
            root: [2; 32],
            ..note.head().clone()
        },
        &log_key(),
    )
    .unwrap();
    assert!(matches!(
        evaluate_freshness(
            &note,
            Some(&advanced),
            &[],
            &witness_policy(),
            now(),
            DurationMs::from_hours(1),
            "release.test/log",
            &log_key().public_key()
        )
        .unwrap(),
        KtFreshness::Stale {
            reason: StaleReason::ReplayedHead
        }
    ));
    let conflict = CheckpointNote::sign(
        LogHead {
            root: [9; 32],
            ..note.head().clone()
        },
        &log_key(),
    )
    .unwrap();
    assert!(matches!(
        evaluate_freshness(
            &conflict,
            Some(&note),
            &[],
            &witness_policy(),
            now(),
            DurationMs::from_hours(1),
            "release.test/log",
            &log_key().public_key()
        )
        .unwrap(),
        KtFreshness::Contradicted { .. }
    ));
    // A witness that shows a second history is heard, whatever line somebody spoiled beside it.
    let mut spoiled = note
        .signatures()
        .iter()
        .find(|line| line.name != log_key().public_key().name())
        .unwrap()
        .clone();
    spoiled.payload[20] ^= 1;
    let conflict = conflict.with_signature(spoiled).unwrap();
    assert!(matches!(
        rtk_kt::evaluate_observed_freshness(
            &note,
            None,
            &[],
            &witness_policy(),
            Some(&[("first".into(), conflict, Vec::new())]),
            now(),
            DurationMs::from_hours(1),
            "release.test/log",
            &log_key().public_key()
        )
        .unwrap(),
        KtFreshness::Contradicted { .. }
    ));
}

#[test]
fn admission_sealing_and_self_monitor_use_the_exact_current_certificates() {
    use rtk_proto::{
        Admitter, ControllerSet, CustodianKeyCertificate, DeviceCertificate, KeyMaterial,
    };
    use rtk_types::{ClientClass, CustodianClass, DeviceId, KeyCustody, PrincipalId};
    let principal = PrincipalId::from_bytes([1; 16]);
    let device_id = DeviceId::from_bytes([2; 16]);
    let device = DeviceCertificate {
        device: device_id,
        principal,
        device_key: signer(1, KeyClass::Device).verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::Device(device_id),
        issued_at: now(),
    };
    let expected = KtEntry {
        principal,
        devices: vec![device.clone()],
        custodian_keys: vec![],
        credentials: vec![],
        controller_set: None,
        attributes: vec![],
    };
    let mut observed = expected.clone();
    observed.devices[0].device_key = signer(2, KeyClass::Device).verifying_key();
    let custodian = CustodianKeyCertificate {
        device: device_id,
        custodian_key: rtk_crypto::X25519Secret::generate(&mut SeededRng::from_seed([3; 32]))
            .public_key(),
        custodian_class: CustodianClass::Sc1,
        issued_at: now(),
    };
    observed.custodian_keys.push(custodian.clone());
    observed.controller_set = Some(
        ControllerSet::new(
            1,
            vec![KeyMaterial::Ed25519(
                signer(3, KeyClass::Controller).verifying_key(),
            )],
            1,
            1,
        )
        .unwrap(),
    );
    observed.attributes.push(KtAttribute::IdentityAttestation {
        peer: PrincipalId::from_bytes([3; 16]),
        digest: [3; 32],
    });
    let handle = "alice@example.test".to_owned();
    observed.attributes.push(KtAttribute::Handle(HandleBinding {
        handle: handle.clone(),
        principal,
        status: HandleStatus::Active,
        kt_position: 1,
        forward_until: None,
    }));
    let vrf = VrfKey::from_secret(&[5; 32]);
    let public = vrf.public_key();
    let mut log = TransparencyLog::open("admission.test/kt", vrf, MemoryStore::new()).unwrap();
    log.append(
        LookupIdentifier::Principal(principal),
        observed.clone(),
        now(),
    )
    .unwrap();
    log.append(
        LookupIdentifier::Handle(handle.clone()),
        observed.clone(),
        now(),
    )
    .unwrap();
    let LookupResult::Found(alias) = log.lookup(LookupIdentifier::Handle(handle)).unwrap() else {
        panic!("handle entry")
    };
    let LookupResult::Found(response) = log.lookup(LookupIdentifier::Principal(principal)).unwrap()
    else {
        panic!("entry")
    };
    let mut note = CheckpointNote::sign(log.head(), &log_key()).unwrap();
    for seed in [1, 2, 3] {
        let mut witness = Witness::new(
            record(seed),
            witness_key(seed),
            log_key().public_key(),
            log.origin(),
            MemoryStore::new(),
            UniformWitnessPolicy::default(),
        )
        .unwrap();
        let result = witness.add_checkpoint(
            &AddCheckpointRequest {
                old_size: 0,
                consistency_proof: vec![],
                checkpoint: note.as_bytes().to_vec(),
            },
            now(),
        );
        assert_eq!(result.status, WitnessHttpStatus::Ok);
        note = note.with_signature(result.cosignature.unwrap()).unwrap();
    }
    let fresh = evaluate_freshness(
        &note,
        None,
        &[],
        &witness_policy(),
        now(),
        DurationMs::from_hours(1),
        log.origin(),
        &log_key().public_key(),
    )
    .unwrap();
    assert!(verify_lookup(&alias, public).is_ok());
    assert!(
        require_inclusion_at_fresh_head(&fresh, &alias, public, &observed.devices[0], now())
            .is_err()
    );
    assert!(
        require_custodian_inclusion_at_fresh_head(&fresh, &alias, public, &custodian, now())
            .is_err()
    );
    assert!(monitor_principal(&expected, &alias, public, &fresh, now()).is_err());
    require_inclusion_at_fresh_head(&fresh, &response, public, &observed.devices[0], now())
        .unwrap();
    assert!(require_inclusion_at_fresh_head(&fresh, &response, public, &device, now()).is_err());
    require_custodian_inclusion_at_fresh_head(&fresh, &response, public, &custodian, now())
        .unwrap();
    let mut substituted = custodian.clone();
    substituted.custodian_class = CustodianClass::Sc2;
    assert!(
        require_custodian_inclusion_at_fresh_head(&fresh, &response, public, &substituted, now())
            .is_err()
    );
    assert!(
        require_inclusion_at_fresh_head(
            &fresh,
            &response,
            public,
            &observed.devices[0],
            now().saturating_add(DurationMs::from_hours(2))
        )
        .is_err()
    );
    assert!(
        require_inclusion_at_fresh_head(&KtFreshness::Unchecked, &response, public, &device, now())
            .is_err()
    );
    let alerts = monitor_principal(&expected, &response, public, &fresh, now()).unwrap();
    assert!(alerts.contains(&MonitorAlert::UnexpectedDevice(observed.devices[0].clone())));
    assert!(alerts.contains(&MonitorAlert::UnexpectedCustodianKey(custodian)));
    assert!(alerts.contains(&MonitorAlert::UnexpectedControllerSet {
        principal,
        controller_set: observed.controller_set.clone()
    }));
    assert!(alerts.contains(&MonitorAlert::UnexpectedAttribute(
        observed.attributes[0].clone()
    )));
}

fn operator_statement(configs: Vec<GatewayKeyConfig>) -> SignedOperatorStatement {
    sign_operator_statement(
        OperatorStatement {
            operator: "operator".into(),
            jurisdiction: "US".into(),
            independence: record(20).independence,
            client_ip_retention: "none".into(),
            session_log_retention: "7d".into(),
            audit_log_retention: "90d".into(),
            delivery_record_retention: "7d".into(),
            link_webhook_log_retention: "none".into(),
            join_request_retention: "1d".into(),
            call_metadata_retention: "none".into(),
            roles: [OperatorRole::Gateway, OperatorRole::ObliviousRelay]
                .into_iter()
                .collect(),
            encryption_layer: None,
            at_rest_encryption: "volume encryption".into(),
            backup_retention_ms: Some(DurationMs::from_days(7).as_millis()),
            legal_demand_policy: "publish permitted requests".into(),
            transparency_report_cadence: "quarterly".into(),
            gateway_configs: configs,
        },
        &signer(70, KeyClass::Broker),
    )
    .unwrap()
}
fn gateway_config(day: u64, digest: u8) -> GatewayKeyConfig {
    GatewayKeyConfig {
        broker: [7; 32],
        utc_day: day,
        gateway: "gateway.example".into(),
        key_config_digest: [digest; 32],
        revoked: false,
    }
}
fn gateway_cache() -> GatewayKeyConfigCache {
    GatewayKeyConfigCache::new(
        [7; 32],
        signer(70, KeyClass::Broker).verifying_key(),
        "release.test/log",
        log_key().public_key(),
        witness_policy(),
    )
    .unwrap()
}
#[test]
fn operator_statement_is_exactly_included_at_a_fresh_authenticated_head() {
    let statement = operator_statement(vec![]);
    let (note, proof) = logged(
        statement.statement.digest().unwrap().to_vec(),
        "release.test/log",
        now(),
        &[1, 2],
    );
    let fresh = evaluate_freshness(
        &note,
        None,
        &[],
        &witness_policy(),
        now(),
        DurationMs::from_hours(1),
        "release.test/log",
        &log_key().public_key(),
    )
    .unwrap();
    let key = signer(70, KeyClass::Broker).verifying_key();
    verify_operator_statement(
        &statement,
        &key,
        &fresh,
        0,
        &proof,
        "release.test/log",
        now(),
    )
    .unwrap();
    let (foreign, foreign_proof) = logged(
        statement.statement.digest().unwrap().to_vec(),
        "other.test/log",
        now(),
        &[1, 2],
    );
    let foreign_fresh = evaluate_freshness(
        &foreign,
        None,
        &[],
        &witness_policy(),
        now(),
        DurationMs::from_hours(1),
        "other.test/log",
        &log_key().public_key(),
    )
    .unwrap();
    assert_eq!(
        verify_operator_statement(
            &statement,
            &key,
            &foreign_fresh,
            0,
            &foreign_proof,
            "release.test/log",
            now(),
        ),
        Err(KtError::ReleaseNotLogged)
    );
    let mut changed = statement.clone();
    changed.statement.audit_log_retention = "forever".into();
    assert!(
        verify_operator_statement(&changed, &key, &fresh, 0, &proof, "release.test/log", now())
            .is_err()
    );
    let changed =
        sign_operator_statement(changed.statement, &signer(70, KeyClass::Broker)).unwrap();
    assert!(
        verify_operator_statement(&changed, &key, &fresh, 0, &proof, "release.test/log", now())
            .is_err()
    );
    assert!(
        verify_operator_statement(
            &statement,
            &key,
            &KtFreshness::Unchecked,
            0,
            &proof,
            "release.test/log",
            now()
        )
        .is_err()
    );
    assert!(
        verify_operator_statement(
            &statement,
            &key,
            &fresh,
            0,
            &proof,
            "release.test/log",
            now().saturating_add(DurationMs::from_hours(2))
        )
        .is_err()
    );
    assert!(
        sign_operator_statement(statement.statement, &signer(70, KeyClass::ReleaseSigner)).is_err()
    );
}

#[test]
fn daily_config_uses_witnessed_publication_and_suspends_even_for_late_or_stale_changes() {
    let at = now().saturating_add(DurationMs::from_mins(10));
    let before = now().checked_sub(DurationMs::from_mins(10)).unwrap();
    let first = operator_statement(vec![gateway_config(31, 1)]);
    let (published, proof) = logged(
        first.statement.digest().unwrap().to_vec(),
        "release.test/log",
        before,
        &[1, 2],
    );
    let (current, _) = logged(
        first.statement.digest().unwrap().to_vec(),
        "release.test/log",
        at,
        &[1, 2],
    );
    let accept = |cache: &mut GatewayKeyConfigCache,
                  statement: &SignedOperatorStatement,
                  publication: &CheckpointNote,
                  proof: &[u8],
                  current: &CheckpointNote| {
        cache.accept(
            statement,
            publication,
            0,
            proof,
            current,
            &[],
            at,
            DurationMs::from_hours(1),
        )
    };
    let mut cache = gateway_cache();
    accept(&mut cache, &first, &published, &proof, &current).unwrap();
    assert_eq!(cache.current(at), Some(&gateway_config(31, 1)));
    // A replay of the same configuration is still one configuration.
    accept(&mut cache, &first, &published, &proof, &current).unwrap();
    for (day, pub_time, read_time) in [
        (30, before, at),
        (31, at, at),
        (
            31,
            before,
            before.checked_sub(DurationMs::from_hours(2)).unwrap(),
        ),
    ] {
        let candidate = operator_statement(vec![gateway_config(day, 2)]);
        let (publication, proof) = logged(
            candidate.statement.digest().unwrap().to_vec(),
            "release.test/log",
            pub_time,
            &[1, 2],
        );
        let (read, _) = logged(
            candidate.statement.digest().unwrap().to_vec(),
            "release.test/log",
            read_time,
            &[1, 2],
        );
        assert!(
            accept(
                &mut gateway_cache(),
                &candidate,
                &publication,
                &proof,
                &read
            )
            .is_err()
        );
    }
    for (pub_time, read_time) in [
        (at, at),
        (
            before,
            before.checked_sub(DurationMs::from_hours(2)).unwrap(),
        ),
    ] {
        let mut cache = gateway_cache();
        accept(&mut cache, &first, &published, &proof, &current).unwrap();
        let second = operator_statement(vec![gateway_config(31, 2)]);
        let (publication, proof) = logged(
            second.statement.digest().unwrap().to_vec(),
            "release.test/log",
            pub_time,
            &[1, 2],
        );
        let (read, _) = logged(
            second.statement.digest().unwrap().to_vec(),
            "release.test/log",
            read_time,
            &[1, 2],
        );
        assert_eq!(
            accept(&mut cache, &second, &publication, &proof, &read),
            Err(KtError::ObliviousFetchSuspended)
        );
        assert!(cache.current(at).is_none());
        assert!(cache.is_suspended(at));
        assert!(!cache.is_suspended(at.saturating_add(DurationMs::from_days(1))));
    }
    let mut revoked = gateway_config(31, 1);
    revoked.revoked = true;
    let statement = operator_statement(vec![revoked]);
    let (publication, proof) = logged(
        statement.statement.digest().unwrap().to_vec(),
        "release.test/log",
        at,
        &[1, 2],
    );
    assert_eq!(
        accept(&mut cache, &statement, &publication, &proof, &publication),
        Err(KtError::ObliviousFetchSuspended)
    );
    assert!(cache.current(at).is_none());
}

#[test]
fn gateway_accepts_early_publication_but_requires_pre_day_quorum_and_a_fresh_read() {
    let at = now().saturating_add(DurationMs::from_mins(10));
    let early = now().checked_sub(DurationMs::from_days(3)).unwrap();
    let statement = operator_statement(vec![gateway_config(31, 1)]);
    let leaf = statement.statement.digest().unwrap().to_vec();
    let (publication, proof) = logged(leaf.clone(), "release.test/log", early, &[1, 2]);
    let (current, _) = logged(leaf.clone(), "release.test/log", at, &[1, 2]);
    let accept = |cache: &mut GatewayKeyConfigCache,
                  publication: &CheckpointNote,
                  current: &CheckpointNote| {
        cache.accept(
            &statement,
            publication,
            0,
            &proof,
            current,
            &[],
            at,
            DurationMs::from_hours(1),
        )
    };
    let mut cache = gateway_cache();
    accept(&mut cache, &publication, &current).unwrap();
    assert_eq!(cache.current(at), Some(&gateway_config(31, 1)));
    assert_eq!(
        accept(&mut gateway_cache(), &publication, &publication),
        Err(KtError::GatewayKeyConfigInvalid)
    );

    let (one_before, _) = logged(leaf, "release.test/log", early, &[1]);
    // The second witness first cosigns at midnight: the configuration was not witnessed before the day.
    let key = witness_key(2);
    let midnight = one_before
        .with_signature(
            Cosignature::sign(&key, &one_before, now())
                .unwrap()
                .to_note_signature(&key.public_key()),
        )
        .unwrap();
    assert_eq!(
        accept(&mut gateway_cache(), &midnight, &current),
        Err(KtError::GatewayKeyConfigInvalid)
    );
}

#[test]
fn relays_require_signed_lists_registration_and_a_usable_gateway() {
    use rtk_proto::Signed;
    let before = now().checked_sub(DurationMs::from_mins(10)).unwrap();
    let operator = operator_statement(vec![gateway_config(31, 1)]);
    let (published, proof) = logged(
        operator.statement.digest().unwrap().to_vec(),
        "release.test/log",
        before,
        &[1, 2],
    );
    let (current, _) = logged(
        operator.statement.digest().unwrap().to_vec(),
        "release.test/log",
        now(),
        &[1, 2],
    );
    let mut gateway = gateway_cache();
    gateway
        .accept(
            &operator,
            &published,
            0,
            &proof,
            &current,
            &[],
            now(),
            DurationMs::from_hours(1),
        )
        .unwrap();
    let relay_key = signer(90, KeyClass::Broker);
    let record = RelayRecord {
        id: "r1".into(),
        endpoint: "https://relay.example".into(),
        operator: Some("independent".into()),
        infrastructure: Some("independent-host".into()),
        registration_key: relay_key.verifying_key(),
    };
    let relays = vec![record.clone()];
    let signatures = vec![
        sign_relay_list(&signer(80, KeyClass::ReleaseSigner), &relays).unwrap(),
        sign_relay_list(&signer(81, KeyClass::ReleaseSigner), &relays).unwrap(),
    ];
    let set = release_set();
    let source = RelaySource::ReleaseChannel {
        relays: &relays,
        signatures: &signatures,
        signers: &set,
    };
    let registration = Signed::sign(
        RelayRegistration {
            broker: [7; 32],
            relay_endpoint: record.endpoint.clone(),
            gateway: "gateway.example".into(),
        },
        &relay_key,
    )
    .unwrap();
    let choose = |sources: &[RelaySource],
                  choice,
                  records: &[Signed<RelayRegistration>],
                  gateway: &GatewayKeyConfigCache| {
        select_relay(
            sources,
            choice,
            records,
            gateway,
            Some("host"),
            Some("host-infra"),
            now(),
        )
    };
    let sources = [source];
    for choice in [
        RelayChoice::Automatic,
        RelayChoice::Endpoint(record.endpoint.clone()),
        RelayChoice::UserSet(record.endpoint.clone()),
    ] {
        assert_eq!(
            choose(
                &sources,
                choice,
                std::slice::from_ref(&registration),
                &gateway
            )
            .unwrap()
            .label,
            RelayLabel::Oblivious
        );
    }
    for (choice, records, config) in [
        (RelayChoice::Off, vec![registration.clone()], &gateway),
        (RelayChoice::Automatic, vec![], &gateway),
        (
            RelayChoice::Automatic,
            vec![registration.clone()],
            &gateway_cache(),
        ),
    ] {
        let selected = choose(&sources, choice, &records, config).unwrap();
        assert_eq!(selected.relay, None);
        assert_eq!(selected.disclosure, Some(FetchDisclosure::HostSeesIp));
    }
    let selected = choose(
        &[],
        RelayChoice::UserSet("https://manual.example".into()),
        &[],
        &gateway,
    )
    .unwrap();
    assert_eq!(selected.label, RelayLabel::UserSet);
    assert!(selected.disclosure.is_some());
    let mut wrong = registration.clone();
    wrong.statement.broker = [8; 32];
    assert_eq!(
        choose(&sources, RelayChoice::Automatic, &[wrong], &gateway)
            .unwrap()
            .relay,
        None
    );
    let mut forged = signatures.clone();
    forged.pop();
    assert!(
        choose(
            &[RelaySource::ReleaseChannel {
                relays: &relays,
                signatures: &forged,
                signers: &set
            }],
            RelayChoice::Automatic,
            std::slice::from_ref(&registration),
            &gateway
        )
        .is_err()
    );
    for operator in [Some("".to_owned()), None, Some("host".to_owned())] {
        let candidate = vec![RelayRecord {
            operator,
            ..record.clone()
        }];
        let org = signer(91, KeyClass::OrgRoot);
        let signature = sign_relay_list(&org, &candidate).unwrap();
        let key = org.verifying_key();
        let sources = [RelaySource::OrgConfiguration {
            relays: &candidate,
            signature: &signature,
            org_key: &key,
        }];
        let selected = choose(
            &sources,
            RelayChoice::Endpoint(record.endpoint.clone()),
            std::slice::from_ref(&registration),
            &gateway,
        )
        .unwrap();
        assert_eq!(selected.label, RelayLabel::DirectFetchEquivalent);
        assert!(selected.disclosure.is_some());
    }
    let mut revoked = gateway_config(31, 1);
    revoked.revoked = true;
    let operator = operator_statement(vec![revoked]);
    let (publication, proof) = logged(
        operator.statement.digest().unwrap().to_vec(),
        "release.test/log",
        now(),
        &[1, 2],
    );
    assert!(
        gateway
            .accept(
                &operator,
                &publication,
                0,
                &proof,
                &publication,
                &[],
                now(),
                DurationMs::from_hours(1)
            )
            .is_err()
    );
    assert_eq!(
        choose(&sources, RelayChoice::Automatic, &[registration], &gateway)
            .unwrap()
            .relay,
        None
    );
}

fn curated(seed: u8) -> CuratedPoolMember {
    let witness = record(seed);
    let mut operator = operator_statement(vec![]).statement;
    operator.operator.clone_from(&witness.declared_operator);
    operator.independence.clone_from(&witness.independence);
    operator.roles = [OperatorRole::KtWitness].into_iter().collect();
    let key = signer(seed + 120, KeyClass::Broker);
    let (first, _) = logged(vec![77], "release.test/log", Timestamp::UNIX_EPOCH, &[seed]);
    let (last, _) = logged(
        vec![77],
        "release.test/log",
        Timestamp::from_millis(DurationMs::from_days(30).as_millis()),
        &[seed],
    );
    let mut member = CuratedPoolMember {
        verifier_key: None,
        witness,
        operator_statement: sign_operator_statement(operator, &key).unwrap(),
        operator_key: key.verifying_key(),
        identity_review_record: format!("identity-review-{seed}"),
        durable_state_review_record: format!("sqlite-rollback-review-{seed}"),
        release_history: [first, last],
        consistency_proof: vec![],
        signatures: vec![],
    };
    member.signatures = vec![
        sign_pool_curation(&signer(80, KeyClass::ReleaseSigner), &member).unwrap(),
        sign_pool_curation(&signer(81, KeyClass::ReleaseSigner), &member).unwrap(),
    ];
    member
}
fn pool() -> WitnessPool {
    WitnessPool::new(
        (1..=6).map(curated).collect(),
        release_set(),
        "release.test/log",
        log_key().public_key(),
    )
    .unwrap()
}

#[test]
fn curation_preserves_witness_only_signatures_and_binds_a_verifier_key() {
    let mut member = curated(1);
    // The original seven-field curation statement.
    let original = rtk_codec::to_vec(&(
        &member.witness,
        &member.operator_statement,
        member.operator_key,
        &member.identity_review_record,
        &member.durable_state_review_record,
        &member.release_history,
        &member.consistency_proof,
    ))
    .unwrap();
    let digest = rtk_crypto::sha256(&original);
    assert_eq!(member.digest().unwrap(), digest);
    member.verifier_key = Some(signer(90, KeyClass::Broker).verifying_key());
    let with_key = member.digest().unwrap();
    assert_ne!(with_key, digest);
    member.verifier_key = Some(signer(91, KeyClass::Broker).verifying_key());
    assert_ne!(member.digest().unwrap(), with_key);
}

#[test]
fn pool_counts_only_signed_qualified_history() {
    let pool = pool();
    assert_eq!(pool.eligible(now()).len(), 6);
    assert_eq!(
        pool.eligible(Timestamp::from_millis(
            DurationMs::from_days(29).as_millis()
        ))
        .len(),
        0
    );
    let (note, _) = logged(vec![1], "release.test/log", now(), &[1, 2]);
    let policy = pool.policy(2, now(), record(90).independence).unwrap();
    assert_eq!(
        policy.count_independent(&note, now(), DurationMs::from_hours(1)),
        2
    );
    assert_eq!(
        pool.policy(2, now(), record(1).independence)
            .unwrap()
            .count_independent(&note, now(), DurationMs::from_hours(1)),
        1
    );
    let mut member = curated(1);
    member.identity_review_record.clear();
    let broken = WitnessPool::new(
        vec![member],
        release_set(),
        "release.test/log",
        log_key().public_key(),
    )
    .unwrap();
    assert!(broken.eligible(now()).is_empty());
    let mut member = curated(1);
    member.witness.independence.hosting_account = "forged".into();
    member.signatures = vec![
        sign_pool_curation(&signer(80, KeyClass::ReleaseSigner), &member).unwrap(),
        sign_pool_curation(&signer(81, KeyClass::ReleaseSigner), &member).unwrap(),
    ];
    let broken = WitnessPool::new(
        vec![member],
        release_set(),
        "release.test/log",
        log_key().public_key(),
    )
    .unwrap();
    assert!(broken.eligible(now()).is_empty());
}

#[test]
fn registered_log_keys_are_used_with_a_uniform_enforced_refusal_policy() {
    let limits = UniformWitnessPolicy {
        registrations_per_day: 2,
        checkpoints_per_log_per_minute: 1,
    };
    let mut service = Witness::new(
        record(1),
        witness_key(1),
        log_key().public_key(),
        "release.test/log",
        MemoryStore::new(),
        limits,
    )
    .unwrap();
    assert_eq!(service.published_policy(), limits);
    let deployment =
        TransparencySigningKey::from_seed("deployment", NoteRole::Log, &[9; 32]).unwrap();
    for origin in ["one.test/log", "two.test/log"] {
        let note = CheckpointNote::sign(LogHead::empty(origin).unwrap(), &deployment).unwrap();
        let request = AddCheckpointRequest {
            old_size: 0,
            consistency_proof: vec![],
            checkpoint: note.as_bytes().to_vec(),
        };
        assert_eq!(
            service.add_checkpoint(&request, now()).status,
            WitnessHttpStatus::NotFound
        );
        service
            .register_deployment(origin, deployment.public_key(), now())
            .unwrap();
        assert_eq!(
            service.add_checkpoint(&request, now()).status,
            WitnessHttpStatus::Ok
        );
        let refusal = service.add_checkpoint(&request, now());
        assert_eq!(refusal.status, WitnessHttpStatus::TooManyRequests);
        assert_eq!(
            refusal.wire_body().unwrap().1,
            b"witness-refused:checkpoint-rate-limit\n"
        );
        assert!(service.latest_cosigned(origin).unwrap().is_some());
    }
    assert_eq!(
        service.register_deployment("three.test/log", deployment.public_key(), now()),
        Err(KtError::WitnessRefused(
            WitnessRefusalClause::RegistrationRateLimit
        ))
    );
    assert_eq!(
        service.register_deployment("one.test/log", log_key().public_key(), now()),
        Err(KtError::WitnessRefused(WitnessRefusalClause::LogKeyChange))
    );
}

fn device(seed: u8) -> rtk_proto::DeviceCertificate {
    let id = rtk_types::DeviceId::from_bytes([seed; 16]);
    rtk_proto::DeviceCertificate {
        device: id,
        principal: rtk_types::PrincipalId::from_bytes([seed; 16]),
        device_key: signer(seed, KeyClass::Device).verifying_key(),
        client_class: rtk_types::ClientClass::Native,
        key_custody: rtk_types::KeyCustody::PrincipalHeld,
        admitted_by: rtk_proto::Admitter::Device(id),
        issued_at: Timestamp::UNIX_EPOCH,
    }
}
fn view(seed: u8, epoch: u64, position: u64, authenticator: u8) -> ComparisonArtifacts {
    let (kt_checkpoint, _) = logged(vec![1], "release.test/log", now(), &[1, 2]);
    ComparisonArtifacts {
        checkpoint: rtk_proto::Signed::sign(
            rtk_proto::Checkpoint {
                readmission: None,
                burns: None,
                later_holders: Vec::new(),
                space: rtk_types::SpaceId::from_bytes([1; 16]),
                position: rtk_types::Seq(position),
                chain_heads: vec![],
                epoch,
                epoch_authenticator: [authenticator; 32],
                signer: device(seed).device,
            },
            &signer(seed, KeyClass::Device),
        )
        .unwrap(),
        kt_checkpoint,
    }
}
#[test]
fn authenticated_comparisons_are_epoch_aligned_sticky_and_attributed_only_by_evidence() {
    let left = view(10, 1, 5, 1);
    let right = view(11, 1, 5, 1);
    let compare = |state: &VerificationState, a: &ComparisonArtifacts, b: &ComparisonArtifacts| {
        compare_views(
            state,
            a,
            &device(10),
            b,
            &device(11),
            (
                &signer(60, KeyClass::Broker).verifying_key(),
                &signer(60, KeyClass::Broker).verifying_key(),
            ),
            &witness_policy(),
            &log_key().public_key(),
            "release.test/log",
            now(),
            DurationMs::from_hours(1),
        )
    };
    let fresh = compare(&VerificationState::Unchecked, &left, &right).unwrap();
    assert!(matches!(fresh, VerificationState::Verified { .. }));
    assert!(gate_send(&fresh, now(), Some(DurationMs::from_mins(1))).is_ok());
    let later = now().saturating_add(DurationMs::from_mins(2));
    assert!(matches!(
        refresh_state(&fresh, later, DurationMs::from_mins(1)),
        VerificationState::Stale { .. }
    ));
    assert_eq!(
        gate_send(&fresh, later, Some(DurationMs::from_mins(1))),
        Err(KtError::VerificationStale)
    );
    assert!(gate_send(&VerificationState::Unchecked, now(), None).is_ok());
    assert!(
        gate_send(
            &VerificationState::Unchecked,
            now(),
            Some(DurationMs::from_mins(1))
        )
        .is_err()
    );
    assert!(matches!(
        compare(&fresh, &left, &view(11, 2, 6, 2)).unwrap(),
        VerificationState::Stale { .. }
    ));
    let conflict = view(11, 1, 5, 2);
    assert_eq!(
        compare_epoch_authenticators(
            &left.checkpoint,
            &device(10),
            &conflict.checkpoint,
            &device(11)
        ),
        Err(KtError::Contradicted)
    );
    assert_eq!(
        compare_epoch_authenticators(
            &left.checkpoint,
            &device(10),
            &view(11, 2, 6, 2).checkpoint,
            &device(11)
        ),
        Err(KtError::Stale)
    );
    let contradicted = compare(&fresh, &left, &conflict).unwrap();
    let VerificationState::Contradicted { evidence } = &contradicted else {
        panic!("authenticated conflict")
    };
    assert_eq!(evidence.kind(), ContradictionKind::EpochAuthenticator);
    assert_eq!(evidence.attributed_party(), None);
    assert_eq!(evidence.response(), Err(KtError::Contradicted));
    assert_eq!(compare(&contradicted, &left, &right).unwrap(), contradicted);
    assert_eq!(
        gate_send(&contradicted, now(), None),
        Err(KtError::Contradicted)
    );
    let mut forged = conflict.clone();
    forged.checkpoint.statement.epoch = 2;
    assert!(compare(&fresh, &left, &forged).is_err());
    let mut log_fork = right.clone();
    (log_fork.kt_checkpoint, _) = logged(vec![2], "release.test/log", now(), &[1, 2]);
    let state = compare(&fresh, &left, &log_fork).unwrap();
    let VerificationState::Contradicted { evidence } = state else {
        panic!("log fork")
    };
    assert_eq!(evidence.kind(), ContradictionKind::KtInconsistency);
    assert!(matches!(
        evidence.attributed_party(),
        Some(Attribution::TransparencyLog { .. })
    ));
    assert_eq!(evidence.response(), Err(KtError::Contradicted));
}

#[test]
fn a_disputed_return_needs_the_sequencers_evidence_for_this_device_space_and_time() {
    use rtk_proto::{DeliveryAnnotation, Signed};
    use rtk_types::{Generation, HeaderDigest, Seq, SpaceId, WakeLevel};
    let broker = signer(60, KeyClass::Broker);
    let annotation = DeliveryAnnotation {
        wake_window: None,
        readmitted: None,
        proven_parent: None,
        request_hop_limit: None,
        claim_exhausted: false,
        space: SpaceId::from_bytes([1; 16]),
        seq: Seq(5),
        generation: Generation(3),
        delivered_at: now(),
        wake_granted: WakeLevel::None,
        header_digest: HeaderDigest::from_bytes([1; 32]),
        epoch: 1,
        franking_tag: rtk_crypto::FrankingTag([0; 32]),
    };
    // A device cannot obtain a dispute by naming a different device's return,
    // a different space, a later admission or a different sequencer.
    let member = device(10);
    let first = view(10, 2, 5, 1);
    let check = |receipt| {
        let mut second = view(10, 2, 5, 2);
        second.checkpoint.statement.readmission = Some(Box::new(receipt));
        second.checkpoint =
            Signed::sign(second.checkpoint.statement, &signer(10, KeyClass::Device)).unwrap();
        compare_views(
            &VerificationState::Unchecked,
            &first,
            &member,
            &second,
            &member,
            (&broker.verifying_key(), &broker.verifying_key()),
            &witness_policy(),
            &log_key().public_key(),
            "release.test/log",
            now(),
            DurationMs::from_hours(1),
        )
    };
    let admitted = DeliveryAnnotation {
        readmitted: Some(member.device),
        ..annotation
    };
    let valid = Signed::sign(admitted.clone(), &broker).unwrap();
    let VerificationState::Contradicted { evidence } = check(valid).unwrap() else {
        panic!("conflict across admissions");
    };
    assert_eq!(evidence.attributed_party(), None);
    for change in 0..5 {
        let mut wrong = admitted.clone();
        match change {
            0 => wrong.readmitted = None,
            1 => wrong.readmitted = Some(device(11).device),
            2 => wrong.space = SpaceId::from_bytes([2; 16]),
            3 => wrong.seq = Seq(6),
            _ => wrong.epoch = 2,
        }
        assert!(check(Signed::sign(wrong, &broker).unwrap()).is_err());
    }
    assert!(check(Signed::sign(admitted, &signer(61, KeyClass::Broker)).unwrap()).is_err());
}

#[test]
fn broker_evidence_binds_generation_signature_and_the_ceremony_decision() {
    use rtk_proto::{
        CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, DeliveryAnnotation,
        Proposal, Signed,
    };
    use rtk_types::{Generation, HeaderDigest, ProposalId, Seq, SpaceId, WakeLevel};
    let broker = signer(60, KeyClass::Broker);
    let annotation = DeliveryAnnotation {
        wake_window: None,
        readmitted: None,
        proven_parent: None,
        request_hop_limit: None,
        claim_exhausted: false,
        space: SpaceId::from_bytes([1; 16]),
        seq: Seq(5),
        generation: Generation(3),
        delivered_at: now(),
        wake_granted: WakeLevel::None,
        header_digest: HeaderDigest::from_bytes([1; 32]),
        epoch: 1,
        franking_tag: rtk_crypto::FrankingTag([0; 32]),
    };
    let left = Signed::sign(annotation.clone(), &broker).unwrap();
    let mut other = annotation;
    other.header_digest = HeaderDigest::from_bytes([2; 32]);
    let right = Signed::sign(other.clone(), &broker).unwrap();
    let evidence =
        ContradictionEvidence::broker_sequences(&left, &right, &broker.verifying_key()).unwrap();
    assert_eq!(evidence.fork_point(), Some(Seq(5)));
    assert_eq!(
        evidence.attributed_party(),
        Some(Attribution::Broker {
            key: broker.verifying_key()
        })
    );
    other.generation = Generation(4);
    let reassigned = Signed::sign(other, &broker).unwrap();
    assert!(
        ContradictionEvidence::broker_sequences(&left, &reassigned, &broker.verifying_key())
            .is_ok(),
        "a restored broker that gives a position out again conflicts as well"
    );
    let mut again = left.statement.clone();
    again.wake_granted = WakeLevel::Normal;
    again.wake_window = Some((now(), DurationMs::from_secs(60)));
    again.generation = Generation(4);
    let mut redated = again.clone();
    redated.delivered_at = now().saturating_add(DurationMs::from_mins(1));
    let [again, redated] = [again, redated].map(|item| Signed::sign(item, &broker).unwrap());
    assert!(
        ContradictionEvidence::broker_sequences(&left, &again, &broker.verifying_key()).is_err(),
        "one item delivered twice is no conflict"
    );
    assert!(
        ContradictionEvidence::broker_sequences(&left, &redated, &broker.verifying_key()).is_ok(),
        "another time for the same header is another history"
    );
    for (says, change) in [
        (
            "that this Add lets a device back in",
            (|item: &mut DeliveryAnnotation| item.readmitted = Some(device(11).device))
                as fn(&mut DeliveryAnnotation),
        ),
        ("that nobody is left to claim the request", |item| {
            item.claim_exhausted = true
        }),
    ] {
        let mut other = left.statement.clone();
        change(&mut other);
        let other = Signed::sign(other, &broker).unwrap();
        assert!(
            ContradictionEvidence::broker_sequences(&left, &other, &broker.verifying_key()).is_ok(),
            "only one of the two says {says}"
        );
    }
    let mut forged = right.clone();
    forged.statement.seq = Seq(4);
    assert!(
        ContradictionEvidence::broker_sequences(&left, &forged, &broker.verifying_key()).is_err()
    );
    let owner = device(10);
    let response = evidence.response().unwrap();
    assert!(matches!(
        response,
        ForkResponse::BrokerSuccession {
            checkpoint: Seq(4),
            ..
        }
    ));
    let proposal = Proposal {
        id: ProposalId::from_bytes([1; 16]),
        class: CeremonyClass::AcknowledgeContradiction,
        principal: owner.principal,
        decision: rtk_codec::to_vec(&(evidence.digest().unwrap(), &response)).unwrap(),
        created_at: now(),
        expiry: now().saturating_add(DurationMs::from_mins(5)),
    };
    let rendered =
        "Acknowledge this broker sequence conflict and reinitialize only agreed pre-fork state.";
    assert_eq!(
        respond_to_fork(&evidence, &proposal, None, &owner, rendered, now()),
        Err(KtError::CeremonyRequired)
    );
    let confirmation = CeremonyConfirmation {
        proposal: proposal.id,
        class: proposal.class,
        decision: CeremonyDecision::Confirm,
        rendered: rtk_proto::rendered_digest(&proposal, rendered).unwrap(),
        channel: CeremonyChannel::SeparateDevice,
        device: owner.device,
        confirmed_at: now(),
    };
    let signed = Signed::sign(confirmation.clone(), &signer(10, KeyClass::Device)).unwrap();
    assert_eq!(
        respond_to_fork(&evidence, &proposal, Some(&signed), &owner, rendered, now()).unwrap(),
        response
    );
    assert!(
        respond_to_fork(
            &evidence,
            &proposal,
            Some(&signed),
            &owner,
            "a different decision",
            now()
        )
        .is_err()
    );
    let mut other = proposal.clone();
    other.decision = vec![0];
    assert!(respond_to_fork(&evidence, &other, Some(&signed), &owner, rendered, now()).is_err());
    let mut denied = confirmation;
    denied.decision = CeremonyDecision::Decline;
    let denied = Signed::sign(denied, &signer(10, KeyClass::Device)).unwrap();
    assert!(respond_to_fork(&evidence, &proposal, Some(&denied), &owner, rendered, now()).is_err());
}

#[test]
fn same_device_checkpoint_equivocation_identifies_the_member_and_requires_ceremony() {
    use rtk_proto::{
        CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, ChainHead,
        ChainLink, Proposal, Signed,
    };
    use rtk_types::{ProposalId, Seq};
    let member = device(10);
    let left = view(10, 1, 5, 1);
    let mut right = left.clone();
    right.checkpoint.statement.chain_heads.push(ChainHead {
        sender: member.device,
        position: 1,
        link: ChainLink([2; 32]),
    });
    right.checkpoint =
        Signed::sign(right.checkpoint.statement, &signer(10, KeyClass::Device)).unwrap();
    let compare = |right: &ComparisonArtifacts, right_device: &rtk_proto::DeviceCertificate| {
        compare_views(
            &VerificationState::Unchecked,
            &left,
            &member,
            right,
            right_device,
            (
                &signer(60, KeyClass::Broker).verifying_key(),
                &signer(60, KeyClass::Broker).verifying_key(),
            ),
            &witness_policy(),
            &log_key().public_key(),
            "release.test/log",
            now(),
            DurationMs::from_hours(1),
        )
    };
    let VerificationState::Contradicted { evidence } = compare(&right, &member).unwrap() else {
        panic!("authenticated member conflict")
    };
    assert_eq!(evidence.kind(), ContradictionKind::SenderCheckpoint);
    assert_eq!(
        evidence.attributed_party(),
        Some(Attribution::Device {
            principal: member.principal,
            device: member.device,
        })
    );
    assert_eq!(evidence.fork_point(), Some(Seq(5)));
    let response = evidence.response().unwrap();
    assert_eq!(
        response,
        ForkResponse::MemberReinitialize {
            member: member.principal,
            checkpoint: Seq(4)
        }
    );
    let owner = device(11);
    let proposal = Proposal {
        id: ProposalId::from_bytes([2; 16]),
        class: CeremonyClass::AcknowledgeContradiction,
        principal: owner.principal,
        decision: rtk_codec::to_vec(&(evidence.digest().unwrap(), &response)).unwrap(),
        created_at: now(),
        expiry: now().saturating_add(DurationMs::from_mins(5)),
    };
    let rendered = "Reinitialize without the equivocating member, carrying only pre-fork state.";
    assert_eq!(
        respond_to_fork(&evidence, &proposal, None, &owner, rendered, now()),
        Err(KtError::CeremonyRequired)
    );
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: proposal.class,
            decision: CeremonyDecision::Confirm,
            rendered: rtk_proto::rendered_digest(&proposal, rendered).unwrap(),
            channel: CeremonyChannel::SeparateDevice,
            device: owner.device,
            confirmed_at: now(),
        },
        &signer(11, KeyClass::Device),
    )
    .unwrap();
    assert_eq!(
        respond_to_fork(
            &evidence,
            &proposal,
            Some(&confirmation),
            &owner,
            rendered,
            now()
        )
        .unwrap(),
        response
    );
    assert!(
        respond_to_fork(
            &evidence,
            &proposal,
            Some(&confirmation),
            &owner,
            "different response",
            now()
        )
        .is_err()
    );

    let VerificationState::Contradicted {
        evidence: epoch_evidence,
    } = compare(&view(10, 1, 5, 2), &member).unwrap()
    else {
        panic!("same-device epoch conflict")
    };
    assert_eq!(
        epoch_evidence.attributed_party(),
        evidence.attributed_party()
    );
    assert_eq!(epoch_evidence.response().unwrap(), response);

    let mut forged = right.clone();
    forged.checkpoint.statement.position = Seq(4);
    assert_eq!(compare(&forged, &member), Err(KtError::SignatureInvalid));
    // A disagreement between two distinct signers preserves evidence without guessing a culprit.
    let other = device(12);
    right.checkpoint.statement.signer = other.device;
    right.checkpoint =
        Signed::sign(right.checkpoint.statement, &signer(12, KeyClass::Device)).unwrap();
    let VerificationState::Contradicted { evidence } = compare(&right, &other).unwrap() else {
        panic!("unattributed conflict")
    };
    assert_eq!(evidence.attributed_party(), None);
    assert_eq!(evidence.response(), Err(KtError::Contradicted));
}

#[test]
fn journal_mirror_authenticates_recorded_inputs_and_compares_generations() {
    use rtk_proto::{EntryHash, JournalHead, Scope};
    use rtk_types::{Generation, HasOutcome};
    let head = JournalHead {
        scope: Scope::Deployment,
        position: 5,
        generation: Generation(2),
        hash: EntryHash([9; 32]),
    };
    let (checkpoint, proof) = logged(
        encode_journal_head(JournalKind::Authority, &head).unwrap(),
        "release.test/log",
        now(),
        &[1, 2],
    );
    let witnessed = WitnessedJournalHead {
        kind: JournalKind::Authority,
        journal_head: head,
        checkpoint,
        kt_index: 0,
        inclusion_proof: proof,
    };
    // A peer mirror stores the full authenticated object, then startup verifies it after a real
    // file close/reopen. The broker/store driver owns the transport and journal-chain replay.
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("peer-head.rce");
    std::fs::write(&file, rtk_codec::to_vec(&witnessed).unwrap()).unwrap();
    let read: WitnessedJournalHead = rtk_codec::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let check = |record: &WitnessedJournalHead, current: &JournalHead| {
        check_journal_mirror(
            JournalKind::Authority,
            record,
            current,
            &witness_policy(),
            "release.test/log",
            &log_key().public_key(),
            now().saturating_add(DurationMs::from_days(30)),
        )
    };
    check(&read, &head).unwrap();
    let mut relabelled = read.clone();
    relabelled.kind = JournalKind::Evidence;
    assert!(
        check_journal_mirror(
            JournalKind::Evidence,
            &relabelled,
            &head,
            &witness_policy(),
            "release.test/log",
            &log_key().public_key(),
            now(),
        )
        .is_err()
    );
    check(
        &read,
        &JournalHead {
            generation: Generation(3),
            ..head
        },
    )
    .unwrap();
    for current in [
        JournalHead {
            position: 4,
            ..head
        },
        JournalHead {
            position: 6,
            generation: Generation(1),
            ..head
        },
        JournalHead {
            hash: EntryHash([8; 32]),
            ..head
        },
        JournalHead {
            generation: Generation(3),
            hash: EntryHash([8; 32]),
            ..head
        },
        JournalHead {
            position: 4,
            generation: Generation(3),
            ..head
        },
    ] {
        assert_eq!(
            check(&read, &current).unwrap_err().outcome().to_string(),
            "outcome-unknown: evidence-gap"
        );
    }
    let mut substituted = read.clone();
    substituted.journal_head.generation = Generation(1);
    assert!(check(&substituted, &head).is_err());
    let mut unsigned = read;
    unsigned.checkpoint =
        CheckpointNote::sign(unsigned.checkpoint.head().clone(), &log_key()).unwrap();
    assert!(check(&unsigned, &head).is_err());
}

#[test]
fn rfc9381_b3_vectors_and_canonical_malleability_guard_hold() {
    let vectors = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "",
            "8657106690b5526245a92b003bb079ccd1a92130477671f6fc01ad16f26f723f26f8a57ccaed74ee1b190bed1f479d9727d2d0f9b005a6e456a35d4fb0daab1268a1b0db10836d9826a528ca76567805",
            "90cf1df3b703cce59e2a35b925d411164068269d7b2d29f3301c03dd757876ff66b71dda49d2de59d03450451af026798e8f81cd2e333de5cdf4f3e140fdd8ae",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "72",
            "f3141cd382dc42909d19ec5110469e4feae18300e94f304590abdced48aed5933bf0864a62558b3ed7f2fea45c92a465301b3bbf5e3e54ddf2d935be3b67926da3ef39226bbc355bdc9850112c8f4b02",
            "eb4440665d3891d668e7e0fcaf587f1b4bd7fbfe99d0eb2211ccec90496310eb5e33821bc613efb94db5e5b54c70a848a0bef4553a41befc57663b56373a5031",
        ),
    ];
    for (secret, alpha, pi, beta) in vectors {
        let secret = data_encoding::HEXLOWER.decode(secret.as_bytes()).unwrap();
        let mut seed = [0; 32];
        seed.copy_from_slice(&secret);
        let key = VrfKey::from_secret(&seed);
        let alpha = data_encoding::HEXLOWER.decode(alpha.as_bytes()).unwrap();
        let proof = VrfProof {
            pi: data_encoding::HEXLOWER.decode(pi.as_bytes()).unwrap(),
            output: data_encoding::HEXLOWER.decode(beta.as_bytes()).unwrap(),
        };
        assert_eq!(
            key.public_key().verify(&alpha, &proof).unwrap(),
            proof.output
        );
        let mut malleated = proof.clone();
        malleated.pi[32] ^= 1;
        assert!(key.public_key().verify(&alpha, &malleated).is_err());
    }
}
