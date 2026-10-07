use proptest::prelude::*;
use rtk_crypto::SeededRng;
use rtk_kt::*;
use rtk_types::{DurationMs, PrincipalId, Timestamp};

fn key(name: &str, seed: u8) -> TransparencySigningKey {
    TransparencySigningKey::from_seed(name, [seed; 32]).expect("test key")
}

fn entry(principal: PrincipalId) -> KtEntry {
    KtEntry {
        principal,
        devices: Vec::new(),
        custodian_keys: Vec::new(),
        credentials: Vec::new(),
        controller_set: None,
        attributes: Vec::new(),
    }
}

fn witness(name: &str, seed: u8, operator: &str, hosting: &str) -> WitnessRecord {
    WitnessRecord {
        name: name.to_owned(),
        public_key: key(name, seed).public_key(),
        declared_operator: operator.to_owned(),
        declared_infrastructure: hosting.to_owned(),
        cosigning_endpoint: format!("https://{name}.example/witness"),
        independence: IndependenceStatement {
            controlling_entity: operator.to_owned(),
            administrators: vec![format!("admin-{operator}")],
            hosting_account: hosting.to_owned(),
            state_backend: format!("state-{operator}"),
            infrastructure: vec![hosting.to_owned()],
        },
        co_signing_since: Some(Timestamp::UNIX_EPOCH),
        durable_state: true,
    }
}

#[test]
fn vrf_indexed_log_returns_proofs_and_consistency() {
    let principal = PrincipalId::from_bytes([7; 16]);
    let vrf = VrfKey::from_secret([9; 32]);
    let mut log = TransparencyLog::open("rtk.test/kt/1", vrf.clone(), MemoryStore::new()).unwrap();
    let first = log
        .append(
            LookupIdentifier::Principal(principal),
            entry(principal),
            Timestamp::from_millis(10),
        )
        .unwrap();
    assert_eq!(first.head.size, 1);
    verify_inclusion(
        &first.head,
        first.index,
        &first.leaf,
        &first.inclusion_proof,
    )
    .unwrap();
    let LookupResult::Found(response) = log.lookup(LookupIdentifier::Principal(principal)).unwrap()
    else {
        panic!("expected exact match")
    };
    verify_lookup(&response, vrf.public_key()).unwrap();
    let old = first.head.clone();
    log.append(
        LookupIdentifier::Handle("alice@example".to_owned()),
        entry(principal),
        Timestamp::from_millis(20),
    )
    .unwrap();
    let proof = log.consistency_proof(&old).unwrap();
    verify_consistency(&old, &log.head(), &proof).unwrap();
    assert!(matches!(
        log.lookup(LookupIdentifier::Handle("unknown@example".to_owned()))
            .unwrap(),
        LookupResult::NotFound
    ));
}

#[test]
fn signed_checkpoint_and_witness_count_only_independent_timely_cosigs() {
    let log_key = key("log", 1);
    let w1_key = key("w1", 2);
    let w2_key = key("w2", 3);
    let w3_key = key("w3", 4);
    let head = LogHead {
        origin: "rtk.test/kt/1".to_owned(),
        size: 1,
        root: [4; 32],
    };
    let mut note = CheckpointNote::sign(head, &log_key).unwrap();
    let now = Timestamp::from_hours_for_test();
    let text = note.head().checkpoint_text().unwrap();
    let c1 = Cosignature::sign("w1", &w1_key, text.as_bytes(), now);
    let c2 = Cosignature::sign("w2", &w2_key, text.as_bytes(), now);
    note = note
        .with_signature(c1.to_note_signature(&w1_key.public_key()))
        .unwrap()
        .with_signature(c2.to_note_signature(&w2_key.public_key()))
        .unwrap();
    let mut policy = WitnessPolicy::new(
        2,
        vec![
            witness("w1", 2, "op-a", "host-a"),
            witness("w2", 3, "op-b", "host-b"),
        ],
    )
    .unwrap();
    assert_eq!(
        policy.count_independent(&note, now, DurationMs::from_hours(1)),
        2
    );
    policy.witnesses[1].declared_operator = "op-a".to_owned();
    assert_eq!(
        policy.count_independent(&note, now, DurationMs::from_hours(1)),
        1
    );
    assert!(matches!(
        evaluate_freshness(&note, None, &[], &policy, now, DurationMs::from_hours(1)),
        KtFreshness::Stale { .. }
    ));
    let stale = Timestamp::from_millis(now.as_millis() - DurationMs::from_hours(2).as_millis());
    let old = Cosignature::sign("w3", &w3_key, text.as_bytes(), stale);
    assert!(!old.is_timely(now, DurationMs::from_hours(1)));
    assert!(note.verify_log_signature(&log_key.public_key()).is_ok());
}

#[test]
fn witness_persists_and_refuses_rollback() {
    let log_key = key("log", 1);
    let witness_key = key("w1", 2);
    let record = witness("w1", 2, "op-a", "host-a");
    let store = MemoryStore::new();
    let mut service = Witness::new(
        record,
        witness_key.clone(),
        log_key.public_key(),
        "rtk.test/kt/1",
        store,
    )
    .unwrap();
    let head = LogHead {
        origin: "rtk.test/kt/1".to_owned(),
        size: 1,
        root: [8; 32],
    };
    let note = CheckpointNote::sign(head, &log_key).unwrap();
    let request = AddCheckpointRequest {
        old_size: 0,
        consistency_proof: Vec::new(),
        checkpoint: note.as_bytes().to_vec(),
    };
    let response = service.add_checkpoint(&request, Timestamp::from_millis(1_000));
    assert_eq!(response.status, WitnessHttpStatus::Ok);
    assert!(response.cosignature.is_some());
    assert_eq!(service.last_head().unwrap().unwrap().size, 1);
    let rollback = service.add_checkpoint(&request, Timestamp::from_millis(2_000));
    assert_eq!(rollback.status, WitnessHttpStatus::Conflict);
    assert_eq!(witness_key.public_key().name(), "w1");
}

#[test]
fn verification_fork_and_send_gate_require_ceremony() {
    let head = LogHead {
        origin: "rtk.test/kt/1".to_owned(),
        size: 1,
        root: [1; 32],
    };
    let left = ComparisonArtifacts {
        epoch_authenticator: [1; 32],
        sender_chain_checkpoint: [2; 32],
        kt_head: head.clone(),
    };
    let mut right = left.clone();
    right.epoch_authenticator = [3; 32];
    let state = compare_views(&left, &right, Timestamp::from_millis(1));
    let VerificationState::Contradicted { evidence } = state else {
        panic!("expected contradiction")
    };
    assert!(matches!(
        gate_send(
            &VerificationState::Contradicted {
                evidence: evidence.clone()
            },
            Timestamp::from_millis(1),
            Some(DurationMs::from_hours(1))
        ),
        Err(KtError::Contradicted)
    ));
    assert!(matches!(
        respond_to_fork(&evidence, false, None, None),
        Err(KtError::CeremonyRequired)
    ));
    assert!(matches!(
        respond_to_fork(&evidence, true, Some("member".to_owned()), None),
        Ok(ForkResponse::MemberReinitialize { .. }) | Ok(ForkResponse::BrokerSuccession { .. })
    ));
}

#[test]
fn a4_relay_and_daily_config_rules_are_fail_closed() {
    let relay = RelayRecord {
        id: "r1".to_owned(),
        endpoint: "https://relay.example".to_owned(),
        operator: Some("relay-op".to_owned()),
        infrastructure: Some("relay-host".to_owned()),
        source: RelaySource::ReleaseChannel,
    };
    let selected = select_relay(&[relay], None, Some("broker-op"), Some("broker-host")).unwrap();
    assert_eq!(selected.label, RelayLabel::Oblivious);
    let direct = select_relay(&[], None, Some("broker-op"), Some("broker-host")).unwrap();
    assert_eq!(direct.disclosure, Some(FetchDisclosure::HostSeesIp));
    let mut cache = GatewayKeyConfigCache::new();
    let config = GatewayKeyConfig {
        broker: [1; 32],
        utc_day: 10,
        gateway: "gateway.example".to_owned(),
        key_config_digest: [2; 32],
        published_at: Timestamp::from_millis(9 * 86_400_000),
        revoked: false,
    };
    cache
        .accept(
            config.clone(),
            10,
            DurationMs::from_mins(30),
            DurationMs::from_hours(1),
        )
        .unwrap();
    assert!(cache.current(10).is_some());
    assert!(matches!(
        cache.accept(
            config,
            10,
            DurationMs::from_mins(30),
            DurationMs::from_hours(1)
        ),
        Err(KtError::ObliviousFetchSuspended)
    ));
    assert!(cache.current(10).is_none());
}

#[test]
fn monitor_admission_and_sqlite_state_cover_restart_paths() {
    let principal = PrincipalId::from_bytes([3; 16]);
    let expected = entry(principal);
    let mut observed = expected.clone();
    observed.attributes.push(KtAttribute::IdentityAttestation {
        peer: PrincipalId::from_bytes([4; 16]),
        digest: [1; 32],
    });
    assert_eq!(
        monitor_principal(&expected, &observed),
        vec![MonitorAlert::UnexpectedAttribute]
    );

    let mut store = SqliteStore::open(":memory:").unwrap();
    store.append_leaf("rtk.test/kt/1", 1, b"leaf").unwrap();
    let mut leaves = Vec::new();
    store
        .visit_leaves("rtk.test/kt/1", &mut |leaf| {
            leaves.push(leaf.to_vec());
            Ok(())
        })
        .unwrap();
    assert_eq!(leaves, vec![b"leaf".to_vec()]);
}

#[test]
fn pool_curation_and_role_binding_are_position_ordered() {
    let now = Timestamp::from_millis(DurationMs::from_days(31).as_millis());
    let member = CuratedPoolMember {
        witness: witness("pool", 8, "pool-op", "pool-host"),
        identity_verified: true,
        availability_commitment: true,
        signed_what_it_sees: true,
        release_role_separate: true,
    };
    let pool = WitnessPool::new(vec![member]);
    assert_eq!(pool.eligible(now).len(), 1);
    assert!(pool.register("pool", "deployment", now).is_ok());

    let binding = ExternalKeyRoleBinding {
        key_fingerprint: vec![1, 2],
        role: "approver".to_owned(),
        kt_position: 10,
        valid_from: Timestamp::UNIX_EPOCH,
        expires_at: None,
        revoked_at: Some(12),
        compromised_since: None,
    };
    assert!(verify_role_binding(&binding, 11, now).is_ok());
    assert!(matches!(
        verify_role_binding(&binding, 12, now),
        Err(KtError::RoleBindingRevoked)
    ));
}

#[test]
fn genesis_and_witness_list_rotation_require_threshold_signatures() {
    let now = Timestamp::from_millis(DurationMs::from_days(31).as_millis());
    let w1 = witness("w1", 2, "op-a", "host-a");
    let w2 = witness("w2", 3, "op-b", "host-b");
    let w3 = witness("w3", 4, "op-c", "host-c");
    let release = key("release", 20);
    let release_set = ReleaseSignerSet::new(vec![release.public_key()], 1).unwrap();
    let mut genesis = WitnessList::new(0, 2, vec![w1.clone(), w2.clone(), w3.clone()], None);
    genesis
        .signatures
        .push(sign_digest(&release, genesis.digest().unwrap()));
    genesis.validate_genesis(now, &release_set.keys, 1).unwrap();

    let mut next = WitnessList::new(
        1,
        2,
        vec![w1.clone(), w2.clone(), w3],
        Some(genesis.digest().unwrap()),
    );
    let next_digest = next.digest().unwrap();
    next.signatures
        .push(sign_digest(&key("w1", 2), next_digest));
    next.signatures
        .push(sign_digest(&key("w2", 3), next_digest));
    accept_witness_list_rotation(&genesis, &next, now, false).unwrap();
    next.signatures.truncate(1);
    assert!(matches!(
        accept_witness_list_rotation(&genesis, &next, now, false),
        Err(KtError::WitnessListInvalid)
    ));
}

#[test]
fn release_threshold_and_downgrade_protection_are_checked() {
    let s1 = key("release-1", 30);
    let s2 = key("release-2", 31);
    let set = ReleaseSignerSet::new(vec![s1.public_key(), s2.public_key()], 2).unwrap();
    let artifact = ReleaseArtifact {
        version: 2,
        digest: [6; 32],
    };
    let signatures = vec![sign_release(&s1, &artifact), sign_release(&s2, &artifact)];
    set.verify_release(&artifact, &signatures).unwrap();
    let old = ReleaseArtifact {
        version: 1,
        digest: [7; 32],
    };
    let downgrade = DowngradeStatement {
        from_version: 2,
        to_version: 1,
        digest: old.digest,
        signatures: vec![sign_downgrade(&s1, 2, &old), sign_downgrade(&s2, 2, &old)],
    };
    downgrade.verify(&set).unwrap();
    assert!(matches!(
        ReleaseSignerSet::new(vec![s1.public_key()], 0),
        Err(KtError::Bound(_))
    ));
}

#[test]
fn operator_statement_and_tested_listing_require_log_inclusion() {
    use ct_merkle::mem_backed_tree::MemoryBackedTree;
    use sha2::Sha256;

    let now = Timestamp::from_millis(DurationMs::from_days(31).as_millis());
    let operator_key = key("operator", 40);
    let config = GatewayKeyConfig {
        broker: [4; 32],
        utc_day: 10,
        gateway: "gateway.example".to_owned(),
        key_config_digest: [5; 32],
        published_at: Timestamp::from_millis(9 * 86_400_000),
        revoked: false,
    };
    let statement = OperatorStatement {
        operator: "operator".to_owned(),
        jurisdiction: "US".to_owned(),
        client_ip_retention: "none".to_owned(),
        roles: vec!["broker".to_owned()],
        at_rest_encryption: "volume".to_owned(),
        backup_retention_ms: Some(DurationMs::from_days(7).as_millis()),
        gateway_configs: vec![config],
        sequenced_at: now,
    };
    let signed = sign_operator_statement(statement, &operator_key).unwrap();
    let digest = signed.statement.digest().unwrap();
    let mut tree = MemoryBackedTree::<Sha256, Vec<u8>>::new();
    tree.push(digest.to_vec());
    let root = tree.root();
    let mut root_bytes = [0; 32];
    root_bytes.copy_from_slice(root.as_bytes());
    let head = LogHead {
        origin: "rtk.release/1".to_owned(),
        size: 1,
        root: root_bytes,
    };
    verify_operator_statement(
        &signed,
        &operator_key.public_key(),
        &head,
        0,
        &digest,
        tree.prove_inclusion(0).as_bytes(),
    )
    .unwrap();
    assert!(matches!(
        verify_operator_statement(
            &signed,
            &operator_key.public_key(),
            &head,
            0,
            &[0; 32],
            tree.prove_inclusion(0).as_bytes(),
        ),
        Err(KtError::SignatureInvalid)
    ));

    let s1 = key("release-1", 41);
    let s2 = key("release-2", 42);
    let signer_set = ReleaseSignerSet::new(vec![s1.public_key(), s2.public_key()], 2).unwrap();
    let w1 = key("w1", 43);
    let w2 = key("w2", 44);
    let witness_policy = WitnessPolicy::new(
        2,
        vec![
            witness("w1", 43, "wop1", "whost1"),
            witness("w2", 44, "wop2", "whost2"),
        ],
    )
    .unwrap();
    let listing_head = LogHead {
        origin: "rtk.release/1".to_owned(),
        size: 1,
        root: [0; 32],
    };
    let mut checkpoint = CheckpointNote::sign(listing_head.clone(), &operator_key).unwrap();
    let checkpoint_text = listing_head.checkpoint_text().unwrap();
    checkpoint = checkpoint
        .with_signature(
            Cosignature::sign("w1", &w1, checkpoint_text.as_bytes(), now)
                .to_note_signature(&w1.public_key()),
        )
        .unwrap()
        .with_signature(
            Cosignature::sign("w2", &w2, checkpoint_text.as_bytes(), now)
                .to_note_signature(&w2.public_key()),
        )
        .unwrap();
    let mut listing = TestedListing {
        component: "adapter".to_owned(),
        build_digest: [8; 32],
        envelope_digest: [9; 32],
        hosted: true,
        last_pass: now,
        signatures: Vec::new(),
        log_leaf: Vec::new(),
        log_index: 0,
        inclusion_proof: Vec::new(),
        head: listing_head,
        checkpoint,
    };
    let listing_digest = listing.digest().unwrap();
    listing.signatures = vec![
        sign_release(
            &s1,
            &ReleaseArtifact {
                version: 0,
                digest: listing_digest,
            },
        ),
        sign_release(
            &s2,
            &ReleaseArtifact {
                version: 0,
                digest: listing_digest,
            },
        ),
    ];
    let mut listing_tree = MemoryBackedTree::<Sha256, Vec<u8>>::new();
    listing_tree.push(listing_digest.to_vec());
    let listing_root = listing_tree.root();
    listing.head.root.copy_from_slice(listing_root.as_bytes());
    listing.log_leaf = listing_digest.to_vec();
    listing.inclusion_proof = listing_tree.prove_inclusion(0).as_bytes().to_vec();
    let mut final_checkpoint = CheckpointNote::sign(listing.head.clone(), &operator_key).unwrap();
    let final_text = listing.head.checkpoint_text().unwrap();
    final_checkpoint = final_checkpoint
        .with_signature(
            Cosignature::sign("w1", &w1, final_text.as_bytes(), now)
                .to_note_signature(&w1.public_key()),
        )
        .unwrap()
        .with_signature(
            Cosignature::sign("w2", &w2, final_text.as_bytes(), now)
                .to_note_signature(&w2.public_key()),
        )
        .unwrap();
    listing.checkpoint = final_checkpoint;
    listing
        .verify(&signer_set, &witness_policy, now, DurationMs::from_hours(1))
        .unwrap();
    assert!(matches!(
        listing.verify(
            &signer_set,
            &witness_policy,
            Timestamp::from_millis(DurationMs::from_days(62).as_millis()),
            DurationMs::from_hours(1)
        ),
        Err(KtError::ReleaseNotLogged)
    ));
}

#[test]
fn epoch_and_journal_mirror_detect_authenticated_regression() {
    assert!(compare_epoch_authenticators([1; 32], [1; 32]).is_ok());
    assert!(matches!(
        compare_epoch_authenticators([1; 32], [2; 32]),
        Err(KtError::Contradicted)
    ));
    let scope = rtk_proto::Scope::Deployment;
    let witnessed = WitnessedJournalHead {
        journal_head: rtk_proto::JournalHead {
            scope,
            position: 5,
            generation: rtk_types::Generation(1),
            hash: rtk_proto::EntryHash([9; 32]),
        },
        kt_head: LogHead {
            origin: "rtk.test/kt/1".to_owned(),
            size: 1,
            root: [1; 32],
        },
        kt_index: 0,
        leaf: vec![0],
        inclusion_proof: Vec::new(),
        observed_at: Timestamp::UNIX_EPOCH,
    };
    let behind = rtk_proto::JournalHead {
        scope,
        position: 4,
        generation: rtk_types::Generation(1),
        hash: rtk_proto::EntryHash([8; 32]),
    };
    assert!(matches!(
        check_journal_mirror(&witnessed, &behind),
        Err(KtError::Contradicted)
    ));
}

#[test]
fn seeded_vrf_generation_is_deterministic() {
    let mut rng = SeededRng::from_seed([5; 32]);
    let first = VrfKey::generate(&mut rng);
    let mut rng = SeededRng::from_seed([5; 32]);
    let second = VrfKey::generate(&mut rng);
    assert_eq!(first.public_key(), second.public_key());
}

trait TestTimestamp {
    fn from_hours_for_test() -> Timestamp;
}

impl TestTimestamp for Timestamp {
    fn from_hours_for_test() -> Timestamp {
        Timestamp::from_millis(DurationMs::from_hours(10).as_millis())
    }
}

proptest! {
    #[test]
    fn checkpoint_parser_rejects_or_accepts_without_panicking(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        let _ = LogHead::parse_checkpoint_text(&bytes);
        let _ = CheckpointNote::from_note(bytes);
    }
}

#[test]
fn role_binding_cannot_authorize_a_statement_before_issuance() {
    let binding = ExternalKeyRoleBinding {
        key_fingerprint: vec![1],
        role: "controller".into(),
        kt_position: 10,
        valid_from: Timestamp::UNIX_EPOCH,
        expires_at: None,
        revoked_at: Some(14),
        compromised_since: Some(12),
    };
    assert_eq!(
        classify_role_binding(&binding, 9, Timestamp::UNIX_EPOCH),
        Err(KtError::RoleBindingRevoked)
    );
    assert_eq!(
        classify_role_binding(&binding, 10, Timestamp::UNIX_EPOCH),
        Ok(RoleBindingState::Active)
    );
    assert_eq!(
        classify_role_binding(&binding, 12, Timestamp::UNIX_EPOCH),
        Ok(RoleBindingState::Suspect)
    );
    assert_eq!(
        classify_role_binding(&binding, 14, Timestamp::UNIX_EPOCH),
        Err(KtError::RoleBindingRevoked)
    );
}

#[test]
fn current_head_rejects_a_superseded_lookup() {
    use ct_merkle::mem_backed_tree::MemoryBackedTree;
    use sha2::Sha256;
    let principal = PrincipalId::from_bytes([17; 16]);
    let vrf = VrfKey::from_secret([12; 32]);
    let public = vrf.public_key();
    let mut log = TransparencyLog::open("currency.test/kt", vrf, MemoryStore::new()).unwrap();
    let first = log
        .append(
            LookupIdentifier::Principal(principal),
            entry(principal),
            Timestamp::UNIX_EPOCH,
        )
        .unwrap();
    let LookupResult::Found(mut old) = log.lookup(LookupIdentifier::Principal(principal)).unwrap()
    else {
        panic!("entry")
    };
    let mut changed = entry(principal);
    changed.attributes.push(KtAttribute::IdentityAttestation {
        peer: PrincipalId::from_bytes([18; 16]),
        digest: [5; 32],
    });
    let second = log
        .append(
            LookupIdentifier::Principal(principal),
            changed.clone(),
            Timestamp::from_millis(1),
        )
        .unwrap();
    let mut tree = MemoryBackedTree::<Sha256, Vec<u8>>::new();
    tree.push(first.leaf);
    tree.push(second.leaf);
    old.head = second.head;
    old.inclusion_proof = tree.prove_inclusion(old.index as usize).as_bytes().to_vec();
    assert!(
        verify_lookup(&old, public).is_err(),
        "an issuance proof is not a currency proof"
    );
    let LookupResult::Found(current) = log.lookup(LookupIdentifier::Principal(principal)).unwrap()
    else {
        panic!("entry")
    };
    assert_eq!(verify_lookup(&current, public).unwrap(), &changed);
}

#[test]
fn currency_proofs_survive_restart_and_bind_key_entry_and_latest_root() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("log.db");
    let principal = PrincipalId::from_bytes([21; 16]);
    let other = PrincipalId::from_bytes([22; 16]);
    let public = VrfKey::from_secret([13; 32]).public_key();
    let mut log = TransparencyLog::open(
        "currency.test/kt",
        VrfKey::from_secret([13; 32]),
        SqliteStore::open(&path).unwrap(),
    )
    .unwrap();
    log.append(
        LookupIdentifier::Principal(principal),
        entry(principal),
        Timestamp::UNIX_EPOCH,
    )
    .unwrap();
    let LookupResult::Found(mut old) = log.lookup(LookupIdentifier::Principal(principal)).unwrap()
    else {
        panic!("entry")
    };
    let mut changed = entry(principal);
    changed.attributes.push(KtAttribute::IdentityAttestation {
        peer: other,
        digest: [8; 32],
    });
    log.append(
        LookupIdentifier::Principal(principal),
        changed.clone(),
        Timestamp::from_millis(2),
    )
    .unwrap();
    log.append(
        LookupIdentifier::Principal(other),
        entry(other),
        Timestamp::from_millis(3),
    )
    .unwrap();
    let saved_head = log.head();
    drop(log);
    assert!(
        TransparencyLog::open(
            "currency.test/kt",
            VrfKey::from_secret([14; 32]),
            SqliteStore::open(&path).unwrap()
        )
        .is_err()
    );
    let log = TransparencyLog::open(
        "currency.test/kt",
        VrfKey::from_secret([13; 32]),
        SqliteStore::open(&path).unwrap(),
    )
    .unwrap();
    assert_eq!(log.head(), saved_head);
    let LookupResult::Found(current) = log.lookup(LookupIdentifier::Principal(principal)).unwrap()
    else {
        panic!("entry")
    };
    assert_eq!(verify_lookup(&current, public).unwrap(), &changed);
    old.head = current.head.clone();
    old.index = current.index;
    old.leaf.clone_from(&current.leaf);
    old.inclusion_proof.clone_from(&current.inclusion_proof);
    assert!(verify_lookup(&old, public).is_err());
    let mut tampered = *current.clone();
    tampered.entry.attributes.clear();
    assert!(verify_lookup(&tampered, public).is_err());
    assert!(verify_lookup(&current, VrfKey::from_secret([14; 32]).public_key()).is_err());
    assert_eq!(KT_EVIDENCE_STATUS, rtk_types::EvidenceStatus::Unreviewed);
    assert!(
        log.lookup(LookupIdentifier::Handle("x".repeat(513)))
            .is_err()
    );
}

#[test]
fn separate_witness_handles_must_read_the_durable_high_water_mark() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("witness.db");
    let log_key = key("log", 61);
    let make = || {
        Witness::new(
            witness("w", 62, "op", "host"),
            key("w", 62),
            log_key.public_key(),
            "cas.test/kt",
            SqliteStore::open(&path).unwrap(),
        )
        .unwrap()
    };
    let mut a = make();
    let mut b = make();
    let request = |size, root| AddCheckpointRequest {
        old_size: 0,
        consistency_proof: vec![],
        checkpoint: CheckpointNote::sign(
            LogHead {
                origin: "cas.test/kt".into(),
                size,
                root,
            },
            &log_key,
        )
        .unwrap()
        .as_bytes()
        .to_vec(),
    };
    assert_eq!(
        b.add_checkpoint(&request(1, [1; 32]), Timestamp::UNIX_EPOCH)
            .status,
        WitnessHttpStatus::Ok
    );
    assert_eq!(
        a.add_checkpoint(&request(2, [2; 32]), Timestamp::UNIX_EPOCH)
            .status,
        WitnessHttpStatus::Conflict
    );
    drop((a, b));
    assert_eq!(make().last_head().unwrap().unwrap().size, 1);
}

#[test]
fn checkpoint_size_is_canonical_unsigned_decimal() {
    let head = LogHead {
        origin: "parse.test/kt".into(),
        size: 5,
        root: [3; 32],
    };
    let text = head
        .checkpoint_text()
        .unwrap()
        .replacen("\n5\n", "\n+5\n", 1);
    assert!(LogHead::parse_checkpoint_text(text.as_bytes()).is_err());
}

#[test]
fn witness_wire_statuses_cas_and_direct_reads_survive_restart() {
    use ed25519_dalek::Signer as _;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("state.db");
    let log_key = key("log", 70);
    let mut service = Witness::new(
        witness("w", 71, "op", "host"),
        key("w", 71),
        log_key.public_key(),
        "wire.test/kt",
        SqliteStore::open(&path).unwrap(),
    )
    .unwrap();
    let head = LogHead {
        origin: "wire.test/kt".into(),
        size: 1,
        root: [1; 32],
    };
    let note = CheckpointNote::sign(head.clone(), &log_key).unwrap();
    let request = AddCheckpointRequest {
        old_size: 0,
        consistency_proof: vec![],
        checkpoint: note.as_bytes().to_vec(),
    };
    assert_eq!(
        AddCheckpointRequest::parse(&request.to_bytes().unwrap()).unwrap(),
        request
    );
    let accepted = service.add_checkpoint(&request, Timestamp::from_millis(1000));
    assert_eq!(accepted.status, WitnessHttpStatus::Ok);
    assert!(
        String::from_utf8(accepted.wire_body().unwrap().1)
            .unwrap()
            .starts_with("— w ")
    );
    let conflict = service.add_checkpoint(&request, Timestamp::from_millis(1000));
    assert_eq!(
        conflict.wire_body().unwrap(),
        ("text/x.tlog.size", b"1\n".to_vec())
    );
    let mut invalid = request.clone();
    invalid.old_size = 1;
    invalid.checkpoint = CheckpointNote::sign(
        LogHead {
            size: 2,
            root: [2; 32],
            ..head.clone()
        },
        &log_key,
    )
    .unwrap()
    .as_bytes()
    .to_vec();
    assert_eq!(
        service
            .add_checkpoint(&invalid, Timestamp::UNIX_EPOCH)
            .status,
        WitnessHttpStatus::UnprocessableEntity
    );
    invalid.checkpoint = CheckpointNote::sign(
        LogHead {
            root: [2; 32],
            ..head.clone()
        },
        &log_key,
    )
    .unwrap()
    .as_bytes()
    .to_vec();
    assert_eq!(
        service
            .add_checkpoint(&invalid, Timestamp::UNIX_EPOCH)
            .status,
        WitnessHttpStatus::Conflict
    );
    invalid.consistency_proof = vec![0; 64 * 32];
    assert_eq!(
        service
            .add_checkpoint(&invalid, Timestamp::UNIX_EPOCH)
            .status,
        WitnessHttpStatus::BadRequest
    );
    drop(service);
    let service = Witness::new(
        witness("w", 71, "op", "host"),
        key("w", 71),
        log_key.public_key(),
        "wire.test/kt",
        SqliteStore::open(&path).unwrap(),
    )
    .unwrap();
    let persisted = service.latest_cosigned().unwrap().unwrap();
    assert_eq!(persisted.head(), &head);
    let cosig = persisted
        .signatures()
        .iter()
        .find_map(|sig| Cosignature::from_note_signature(sig).ok())
        .unwrap();
    assert!(cosig.verify(persisted.text(), &key("w", 71).public_key()));
    // A second database handle cannot overwrite a head from an obsolete expected value.
    let mut store = SqliteStore::open(&path).unwrap();
    assert_eq!(
        store.save_witness_head(
            "w",
            "wire.test/kt",
            None,
            StoredHead {
                size: 1,
                root: [1; 32]
            },
            persisted.as_bytes()
        ),
        Err(KtError::StorageConflict)
    );
    // Grammar-valid, log-signed, mathematically invalid empty root is a 422, not a 400.
    let text = format!(
        "empty.test/kt\n0\n{}\n",
        data_encoding::BASE64.encode(&[1; 32])
    );
    let raw_key = ed25519_dalek::SigningKey::from_bytes(&[70; 32]);
    let signature = signed_note::Signature::new(
        "log".into(),
        log_key.public_key().key_id(),
        raw_key.sign(text.as_bytes()).to_bytes().to_vec(),
    )
    .unwrap();
    let note = signed_note::Note::new(text.as_bytes(), &[signature]).unwrap();
    let mut empty = Witness::new(
        witness("w", 71, "op", "host"),
        key("w", 71),
        log_key.public_key(),
        "empty.test/kt",
        MemoryStore::new(),
    )
    .unwrap();
    assert_eq!(
        empty
            .add_checkpoint(
                &AddCheckpointRequest {
                    old_size: 0,
                    consistency_proof: vec![],
                    checkpoint: note.to_bytes()
                },
                Timestamp::UNIX_EPOCH
            )
            .status,
        WitnessHttpStatus::UnprocessableEntity
    );
}

proptest! {
    #[test]
    fn bounded_witness_and_cosignature_parsers_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..18000)) {
        let _ = AddCheckpointRequest::parse(&bytes);
        let _ = Cosignature::from_note_signature(&NoteSignature { name: "w".into(), key_id: 0, payload: bytes });
    }
    #[test]
    fn merkle_verifiers_reject_hostile_sizes_without_panicking(old in any::<u64>(), new in any::<u64>(), index in any::<u64>(), proof in prop::collection::vec(any::<u8>(), 0..2200)) {
        let old_head = LogHead { origin: "size.test/kt".into(), size: old, root: [1;32] };
        let head = LogHead { origin: "size.test/kt".into(), size: new, root: [2;32] };
        let _ = verify_inclusion(&head, index, b"leaf", &proof);
        let _ = verify_consistency(&old_head, &head, &proof);
    }
}

#[test]
fn witness_independence_collapses_transitive_sharing_in_every_order() {
    let now = Timestamp::from_millis(1000);
    let log_key = key("log", 90);
    let mut note = CheckpointNote::sign(
        LogHead {
            origin: "ind.test/kt".into(),
            size: 1,
            root: [1; 32],
        },
        &log_key,
    )
    .unwrap();
    let mut records = vec![
        witness("x", 91, "x", "a"),
        witness("y", 92, "y", "a"),
        witness("z", 93, "z", "c"),
    ];
    records[1]
        .independence
        .administrators
        .push("shared-y-z".into());
    records[2]
        .independence
        .administrators
        .push("shared-y-z".into());
    for (name, seed) in [("x", 91), ("y", 92), ("z", 93)] {
        let signer = key(name, seed);
        note = note
            .with_signature(
                Cosignature::sign(name, &signer, note.text(), now)
                    .to_note_signature(&signer.public_key()),
            )
            .unwrap();
    }
    for order in [[0, 1, 2], [1, 0, 2], [2, 0, 1]] {
        let policy =
            WitnessPolicy::new(2, order.into_iter().map(|i| records[i].clone()).collect()).unwrap();
        assert_eq!(
            policy.count_independent(&note, now, DurationMs::from_hours(1)),
            1
        );
    }
}

#[test]
fn complete_independence_facts_exclude_hosts_authorities_and_custodians() {
    let now = Timestamp::from_millis(DurationMs::from_hours(3).as_millis());
    let log_key = key("log", 94);
    let mut note = CheckpointNote::sign(
        LogHead {
            origin: "ind.test/kt".into(),
            size: 1,
            root: [1; 32],
        },
        &log_key,
    )
    .unwrap();
    let records = vec![witness("a", 95, "a", "ah"), witness("b", 96, "b", "bh")];
    for (name, seed) in [("a", 95), ("b", 96)] {
        let signer = key(name, seed);
        note = note
            .with_signature(
                Cosignature::sign(name, &signer, note.text(), now)
                    .to_note_signature(&signer.public_key()),
            )
            .unwrap();
    }
    let original = WitnessPolicy::new(2, records.clone()).unwrap();
    assert_eq!(
        original.count_independent(&note, now, DurationMs::from_hours(1)),
        2
    );
    for fact in 0..5 {
        let mut host = witness("host", 97, "host", "hosth").independence;
        let target = &records[0].independence;
        match fact {
            0 => host
                .controlling_entity
                .clone_from(&target.controlling_entity),
            1 => host.administrators.clone_from(&target.administrators),
            2 => host.hosting_account.clone_from(&target.hosting_account),
            3 => host.state_backend.clone_from(&target.state_backend),
            _ => host.infrastructure.clone_from(&target.infrastructure),
        }
        for role in 0..4 {
            let mut policy = original.clone();
            match role {
                0 => policy.host_operator = Some(host.clone()),
                1 => policy.identity_authority_operator = Some(host.clone()),
                2 => policy.host_release_signer = Some(host.clone()),
                _ => policy.custodian_operator = Some(host.clone()),
            }
            assert_eq!(
                policy.count_independent(&note, now, DurationMs::from_hours(1)),
                1
            );
        }
    }
    let mut empty = original.clone();
    empty.witnesses[0].independence = IndependenceStatement::default();
    assert_eq!(
        empty.count_independent(&note, now, DurationMs::from_hours(1)),
        1
    );
    assert_eq!(
        count_independent(&[IndependenceStatement::default()], &[]),
        0
    );
    assert_eq!(
        count_independent(
            &records
                .iter()
                .map(|w| w.independence.clone())
                .collect::<Vec<_>>(),
            &[]
        ),
        2
    );
    let mut stale = CheckpointNote::sign(note.head().clone(), &log_key).unwrap();
    for (name, seed, time) in [("a", 95, now), ("b", 96, Timestamp::UNIX_EPOCH)] {
        let signer = key(name, seed);
        stale = stale
            .with_signature(
                Cosignature::sign(name, &signer, stale.text(), time)
                    .to_note_signature(&signer.public_key()),
            )
            .unwrap();
    }
    assert_eq!(
        original.count_independent(&stale, now, DurationMs::from_hours(1)),
        1
    );
    let forged = note
        .with_signature(NoteSignature {
            name: "a".into(),
            key_id: key("a", 95).public_key().key_id_with_type(4),
            payload: vec![0; 72],
        })
        .unwrap();
    assert_eq!(
        original.count_independent(&forged, now, DurationMs::from_hours(1)),
        2
    );
}
