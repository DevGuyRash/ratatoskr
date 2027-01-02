use proptest::prelude::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_kt::*;
use rtk_types::{DurationMs, PrincipalId, Timestamp};

fn key(name: &str, seed: u8) -> TransparencySigningKey {
    TransparencySigningKey::from_seed(name, NoteRole::Witness, &[seed; 32]).expect("test key")
}

fn log_key(seed: u8) -> TransparencySigningKey {
    TransparencySigningKey::from_seed("log", NoteRole::Log, &[seed; 32]).unwrap()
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
    let declaration_key =
        SigningKey::generate(&mut SeededRng::from_seed([seed; 32]), KeyClass::Witness);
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
        declaration_key: declaration_key.verifying_key(),
        declaration_signature: None,
    }
    .sign_declaration(&declaration_key)
    .unwrap()
}

fn host_statement() -> IndependenceStatement {
    witness("host", 97, "host", "hosth").independence
}

/// §20.1, §25 B3: whoever goes by the log takes a touch for a separate confirmation only from a
/// security key whose role as a controller stands, on a device that no agent reaches.
#[test]
fn a_touch_counts_while_the_key_decides_on_a_device_apart() {
    use rtk_proto::{BindingRole, ControllerSet, KeyMaterial};
    let device = rtk_types::DeviceId::from_bytes([3; 16]);
    let key = KeyMaterial::Passkey {
        credential_id: vec![4; 16],
        cose_key: vec![5; 77],
    };
    let id = key.id().unwrap();
    let now = Timestamp::from_millis(1_000);
    let confirmed = rtk_proto::PresenceStatement {
        proposal: rtk_types::ProposalId::from_bytes([6; 16]),
        class: rtk_proto::CeremonyClass::SecretActivation,
        decision: rtk_proto::CeremonyDecision::Confirm,
        rendered: rtk_proto::RenderedDigest([7; 32]),
        device,
        confirmed_at: now,
    }
    .confirmed_with(rtk_proto::Presence {
        key: id,
        signature: rtk_proto::ControllerSignature::WebAuthn {
            authenticator_data: Vec::new(),
            client_data_json: Vec::new(),
            signature: Vec::new(),
        },
    });
    let role = ExternalKeyRoleBinding {
        key_fingerprint: id.0.to_vec(),
        role: BindingRole::Controller.kt_name().into(),
        kt_position: 1,
        valid_from: Timestamp::from_millis(500),
        expires_at: Some(Timestamp::from_millis(2_000)),
        revoked_at: None,
        compromised_since: None,
    };
    let with = |change: &dyn Fn(&mut ExternalKeyRoleBinding)| {
        let mut role = role.clone();
        change(&mut role);
        let mut listed = entry(PrincipalId::from_bytes([7; 16]));
        listed.controller_set = Some(ControllerSet::new(1, vec![key.clone()], 1, 1).unwrap());
        listed.attributes = vec![
            KtAttribute::TouchDevice(device),
            KtAttribute::ExternalKeyRole(role),
        ];
        listed
    };
    let good = with(&|_| ());
    assert_eq!(good.touch_key(&confirmed, now), Some(&key));

    let ended: [(&str, KtEntry); 5] = [
        ("revoked", with(&|role| role.revoked_at = Some(2))),
        (
            "compromised",
            with(&|role| role.compromised_since = Some(2)),
        ),
        ("ended", with(&|role| role.expires_at = Some(now))),
        (
            "not begun",
            with(&|role| role.valid_from = Timestamp::from_millis(1_001)),
        ),
        (
            "another role",
            with(&|role| role.role = BindingRole::MailSigning.kt_name().into()),
        ),
    ];
    for (why, listed) in &ended {
        assert_eq!(listed.touch_key(&confirmed, now), None, "{why}");
    }
    let mut shared = good.clone();
    shared.attributes.remove(0);
    assert_eq!(shared.touch_key(&confirmed, now), None, "agents reach it");
    let mut replaced = good.clone();
    replaced.controller_set = None;
    assert_eq!(replaced.touch_key(&confirmed, now), None, "no controller");
    let mut separate = confirmed.clone();
    separate.channel = rtk_proto::CeremonyChannel::SeparateDevice;
    assert_eq!(good.touch_key(&separate, now), None, "no touch");
}

#[test]
fn vrf_indexed_log_returns_proofs_and_consistency() {
    let principal = PrincipalId::from_bytes([7; 16]);
    let vrf = VrfKey::from_secret(&[9; 32]);
    let mut log = TransparencyLog::open(
        "rtk.test/kt/1",
        VrfKey::from_secret(&[9; 32]),
        MemoryStore::new(),
    )
    .unwrap();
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

/// §7.6. A change of the server's keys is an entry of its own. It proves where it stands and nothing
/// else, and the directory goes on around it, also after a restart.
#[test]
fn a_key_change_stands_in_the_log_and_leaves_the_directory_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kt.db");
    let open = || {
        TransparencyLog::open(
            "rtk.test/kt/1",
            VrfKey::from_secret(&[9; 32]),
            SqliteStore::open(&path).unwrap(),
        )
        .unwrap()
    };
    let vrf = VrfKey::from_secret(&[9; 32]).public_key();
    let [principal, other] = [7, 8].map(|n| PrincipalId::from_bytes([n; 16]));
    let mut log = open();
    let change = [5; 32];
    assert_eq!(log.logged_key_change(&change).unwrap(), None);
    log.append(
        LookupIdentifier::Principal(principal),
        entry(principal),
        Timestamp::from_millis(10),
    )
    .unwrap();
    let old = log.head();
    log.append_key_change(change, Timestamp::from_millis(20))
        .unwrap();
    let proof = log.consistency_proof(&old).unwrap();
    verify_consistency(&old, &log.head(), &proof).unwrap();
    let listed = |log: &TransparencyLog<SqliteStore>, identifier| {
        let LookupResult::Found(found) = log.lookup(identifier).unwrap() else {
            panic!("listed")
        };
        verify_lookup(&found, vrf).unwrap();
    };
    listed(&log, LookupIdentifier::Principal(principal));
    let place = log.logged_key_change(&change).unwrap().unwrap();
    place.verify(&log.head(), &change).unwrap();
    assert!(place.verify(&log.head(), &[6; 32]).is_err());
    assert!(place.verify(&old, &change).is_err());
    log.append(
        LookupIdentifier::Principal(other),
        entry(other),
        Timestamp::from_millis(30),
    )
    .unwrap();
    let (head, place) = (log.head(), log.logged_key_change(&change).unwrap());
    drop(log);

    let log = open();
    assert_eq!(log.head(), head);
    assert_eq!(log.logged_key_change(&change).unwrap(), place);
    place.unwrap().verify(&head, &change).unwrap();
    listed(&log, LookupIdentifier::Principal(principal));
    listed(&log, LookupIdentifier::Principal(other));
}

#[test]
fn signed_checkpoint_and_witness_count_only_independent_timely_cosigs() {
    let log_key = log_key(1);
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
    let c1 = Cosignature::sign(&w1_key, &note, now).unwrap();
    let c2 = Cosignature::sign(&w2_key, &note, now).unwrap();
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
        host_statement(),
    )
    .unwrap();
    assert_eq!(
        policy.count_independent(&note, now, DurationMs::from_hours(1)),
        2
    );
    policy.witnesses[1].declared_operator = "op-a".to_owned();
    policy.witnesses[1] = policy.witnesses[1]
        .clone()
        .sign_declaration(&SigningKey::generate(
            &mut SeededRng::from_seed([3; 32]),
            KeyClass::Witness,
        ))
        .unwrap();
    policy.witnesses[1].verify_declaration().unwrap();
    assert_eq!(
        policy.count_independent(&note, now, DurationMs::from_hours(1)),
        1
    );
    assert!(matches!(
        evaluate_freshness(
            &note,
            None,
            &[],
            &policy,
            now,
            DurationMs::from_hours(1),
            "rtk.test/kt/1",
            &log_key.public_key()
        )
        .unwrap(),
        KtFreshness::Stale { .. }
    ));
    let stale = Timestamp::from_millis(now.as_millis() - DurationMs::from_hours(2).as_millis());
    let old = Cosignature::sign(&w3_key, &note, stale).unwrap();
    assert!(!old.is_timely(now, DurationMs::from_hours(1)));
    assert!(note.verify_log_signature(&log_key.public_key()).is_ok());
}

#[test]
fn witness_persists_and_refuses_rollback() {
    let log_key = log_key(1);
    let witness_key = key("w1", 2);
    let record = witness("w1", 2, "op-a", "host-a");
    let store = MemoryStore::new();
    let mut service = Witness::new(
        record,
        key("w1", 2),
        log_key.public_key(),
        "rtk.test/kt/1",
        store,
        UniformWitnessPolicy::default(),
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
    assert_eq!(service.last_head("rtk.test/kt/1").unwrap().unwrap().size, 1);
    let rollback = service.add_checkpoint(&request, Timestamp::from_millis(2_000));
    assert_eq!(rollback.status, WitnessHttpStatus::Conflict);
    assert_eq!(witness_key.public_key().name(), "w1");
}

#[test]
fn sqlite_log_store_streams_private_updates() {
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
    let vrf = VrfKey::from_secret(&[12; 32]);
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
fn handle_lookup_requires_an_authenticated_matching_live_binding() {
    use rtk_types::HasOutcome;
    let principal = PrincipalId::from_bytes([21; 16]);
    let identifier = LookupIdentifier::Handle("alice@example.test".into());
    let binding = HandleBinding {
        handle: "alice@example.test".into(),
        principal,
        status: HandleStatus::Active,
        kt_position: 1,
        forward_until: None,
    };
    let mut wrong_handle = binding.clone();
    wrong_handle.handle = "bob@example.test".into();
    let mut wrong_principal = binding.clone();
    wrong_principal.principal = PrincipalId::from_bytes([22; 16]);
    let mut retired = binding.clone();
    retired.status = HandleStatus::Retired;
    let vrf = VrfKey::from_secret(&[13; 32]);
    let public = vrf.public_key();
    let mut log = TransparencyLog::open("handles.test/kt", vrf, MemoryStore::new()).unwrap();
    for (binding, expected) in [
        (None, Some("signature-invalid")),
        (Some(wrong_handle), Some("signature-invalid")),
        (Some(wrong_principal), Some("signature-invalid")),
        (Some(retired), Some("handle-retired")),
        (Some(binding), None),
    ] {
        let mut value = entry(principal);
        value.attributes = binding.into_iter().map(KtAttribute::Handle).collect();
        log.append(identifier.clone(), value.clone(), Timestamp::UNIX_EPOCH)
            .unwrap();
        let LookupResult::Found(mut response) = log.lookup(identifier.clone()).unwrap() else {
            panic!("entry")
        };
        if let Some(expected) = expected {
            assert_eq!(
                verify_lookup(&response, public)
                    .unwrap_err()
                    .outcome()
                    .to_string(),
                expected
            );
        } else {
            assert_eq!(verify_lookup(&response, public).unwrap(), &value);
        }
        // Even a retired handle needs a valid proof before it can produce a trusted refusal.
        response.map_proof[0][0] ^= 1;
        assert_eq!(
            verify_lookup(&response, public),
            Err(KtError::SignatureInvalid)
        );
    }
}

#[test]
fn currency_proofs_survive_restart_and_bind_key_entry_and_latest_root() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("log.db");
    let principal = PrincipalId::from_bytes([21; 16]);
    let other = PrincipalId::from_bytes([22; 16]);
    let public = VrfKey::from_secret(&[13; 32]).public_key();
    let mut log = TransparencyLog::open(
        "currency.test/kt",
        VrfKey::from_secret(&[13; 32]),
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
            VrfKey::from_secret(&[14; 32]),
            SqliteStore::open(&path).unwrap()
        )
        .is_err()
    );
    let log = TransparencyLog::open(
        "currency.test/kt",
        VrfKey::from_secret(&[13; 32]),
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
    assert!(verify_lookup(&current, VrfKey::from_secret(&[14; 32]).public_key()).is_err());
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
    let log_key = log_key(61);
    let make = || {
        Witness::new(
            witness("w", 62, "op", "host"),
            key("w", 62),
            log_key.public_key(),
            "cas.test/kt",
            SqliteStore::open(&path).unwrap(),
            UniformWitnessPolicy::default(),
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
    assert_eq!(make().last_head("cas.test/kt").unwrap().unwrap().size, 1);
}

#[test]
fn failed_durable_appends_leave_the_current_map_unchanged() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("conflict.db");
    let principal = PrincipalId::from_bytes([21; 16]);
    let other = PrincipalId::from_bytes([22; 16]);
    let public = VrfKey::from_secret(&[13; 32]).public_key();
    let open = || {
        TransparencyLog::open(
            "currency.test/kt",
            VrfKey::from_secret(&[13; 32]),
            SqliteStore::open(&path).unwrap(),
        )
        .unwrap()
    };
    let mut log = open();
    log.append(
        LookupIdentifier::Principal(principal),
        entry(principal),
        Timestamp::UNIX_EPOCH,
    )
    .unwrap();
    let head = log.head();
    let LookupResult::Found(before) = log.lookup(LookupIdentifier::Principal(principal)).unwrap()
    else {
        panic!("entry")
    };
    // Another writer wins the next durable position, forcing both a new key and an update to fail.
    let mut writer = open();
    writer
        .append(
            LookupIdentifier::Principal(other),
            entry(other),
            Timestamp::from_millis(1),
        )
        .unwrap();
    for id in [other, principal] {
        let mut changed = entry(id);
        changed.attributes.push(KtAttribute::IdentityAttestation {
            peer: other,
            digest: [8; 32],
        });
        assert_eq!(
            log.append(
                LookupIdentifier::Principal(id),
                changed,
                Timestamp::from_millis(2)
            ),
            Err(KtError::StorageConflict)
        );
        assert_eq!(log.head(), head);
        let LookupResult::Found(after) =
            log.lookup(LookupIdentifier::Principal(principal)).unwrap()
        else {
            panic!("entry")
        };
        assert_eq!(before, after);
        assert_eq!(verify_lookup(&after, public).unwrap(), &entry(principal));
        assert_eq!(
            log.lookup(LookupIdentifier::Principal(other)).unwrap(),
            LookupResult::NotFound
        );
    }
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
    let log_key = log_key(70);
    let mut service = Witness::new(
        witness("w", 71, "op", "host"),
        key("w", 71),
        log_key.public_key(),
        "wire.test/kt",
        SqliteStore::open(&path).unwrap(),
        UniformWitnessPolicy::default(),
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
        UniformWitnessPolicy::default(),
    )
    .unwrap();
    let persisted = service.latest_cosigned("wire.test/kt").unwrap().unwrap();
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
    let mut payload = log_key.public_key().key_id().to_be_bytes().to_vec();
    payload.extend(raw_key.sign(text.as_bytes()).to_bytes());
    let note = format!("{text}\n— log {}\n", data_encoding::BASE64.encode(&payload));
    let mut empty = Witness::new(
        witness("w", 71, "op", "host"),
        key("w", 71),
        log_key.public_key(),
        "empty.test/kt",
        MemoryStore::new(),
        UniformWitnessPolicy::default(),
    )
    .unwrap();
    assert_eq!(
        empty
            .add_checkpoint(
                &AddCheckpointRequest {
                    old_size: 0,
                    consistency_proof: vec![],
                    checkpoint: note.into_bytes()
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
    let log_key = log_key(90);
    let mut note = CheckpointNote::sign(
        LogHead {
            origin: "ind.test/kt".into(),
            size: 1,
            root: [1; 32],
        },
        &log_key,
    )
    .unwrap();
    let mut records = [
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
                Cosignature::sign(&signer, &note, now)
                    .unwrap()
                    .to_note_signature(&signer.public_key()),
            )
            .unwrap();
    }
    for (index, seed) in [(1, 92), (2, 93)] {
        records[index] = records[index]
            .clone()
            .sign_declaration(&SigningKey::generate(
                &mut SeededRng::from_seed([seed; 32]),
                KeyClass::Witness,
            ))
            .unwrap();
    }
    for order in [[0, 1, 2], [1, 0, 2], [2, 0, 1]] {
        let policy = WitnessPolicy::new(
            2,
            order.into_iter().map(|i| records[i].clone()).collect(),
            host_statement(),
        )
        .unwrap();
        assert_eq!(
            policy.count_independent(&note, now, DurationMs::from_hours(1)),
            1
        );
    }
}

#[test]
fn complete_independence_facts_exclude_hosts_authorities_and_custodians() {
    let now = Timestamp::from_millis(DurationMs::from_hours(3).as_millis());
    let log_key = log_key(94);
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
                Cosignature::sign(&signer, &note, now)
                    .unwrap()
                    .to_note_signature(&signer.public_key()),
            )
            .unwrap();
    }
    let original = WitnessPolicy::new(2, records.clone(), host_statement()).unwrap();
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
                0 => policy.host_operator = host.clone(),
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
                Cosignature::sign(&signer, &stale, time)
                    .unwrap()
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
        0
    );
    assert_eq!(
        evaluate_freshness(
            &forged,
            None,
            &[],
            &original,
            now,
            DurationMs::from_hours(1),
            "ind.test/kt",
            &log_key.public_key()
        )
        .unwrap_err(),
        KtError::SignatureInvalid
    );
}

#[test]
fn installed_witness_pins_require_unique_keys_names_and_an_independent_quorum() {
    let policy = |other| {
        WitnessPolicy::new(
            2,
            vec![witness("first", 1, "one", "a"), other],
            host_statement(),
        )
        .unwrap()
    };
    policy(witness("second", 2, "two", "b"))
        .validate_pins()
        .unwrap();
    for other in [
        witness("first", 2, "two", "b"),
        witness("second", 1, "two", "b"),
        witness("second", 2, "one", "b"),
        witness("second", 2, "two", "a"),
        witness("second", 2, "host", "b"),
    ] {
        assert!(matches!(
            policy(other).validate_pins(),
            Err(KtError::WitnessListInvalid)
        ));
    }
}

#[test]
fn a_removed_device_keeps_its_listing_history_across_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("listings.db");
    let open = || {
        TransparencyLog::open(
            "listings.test/kt",
            VrfKey::from_secret(&[15; 32]),
            SqliteStore::open(&path).unwrap(),
        )
        .unwrap()
    };
    let mut log = open();
    let principal = PrincipalId::from_bytes([21; 16]);
    let device = rtk_types::DeviceId::from_bytes([1; 16]);
    let mut rng = SeededRng::from_u64(724);
    let certs = [(); 2].map(|()| rtk_proto::DeviceCertificate {
        principal,
        device,
        device_key: SigningKey::generate(&mut rng, KeyClass::Device).verifying_key(),
        client_class: rtk_types::ClientClass::Native,
        key_custody: rtk_types::KeyCustody::PrincipalHeld,
        admitted_by: rtk_proto::Admitter::Device(device),
        issued_at: Timestamp::UNIX_EPOCH,
    });
    for view in [Some(&certs[0]), Some(&certs[0]), Some(&certs[1]), None] {
        let mut update = entry(principal);
        update.devices.extend(view.cloned());
        log.append(
            LookupIdentifier::Principal(principal),
            update,
            Timestamp::UNIX_EPOCH,
        )
        .unwrap();
    }
    drop(log);
    assert_eq!(open().device_history(principal), &certs);
}

#[test]
fn checkpoint_preserves_foreign_lines_and_enforces_c2sp_framing() {
    let key = log_key(27);
    let note = CheckpointNote::sign(LogHead::empty("test/kt").unwrap(), &key).unwrap();
    let foreign = "— other AQIDBAU=\n";
    let bytes = [note.as_bytes(), foreign.as_bytes()].concat();
    let parsed = CheckpointNote::from_note(bytes.clone()).unwrap();
    assert_eq!(parsed.signatures()[1].key_id, 0x01020304);
    let appended = parsed
        .with_signature(parsed.signatures()[1].clone())
        .unwrap();
    assert!(appended.as_bytes().starts_with(&bytes));
    assert_eq!(appended.log_only(&key.public_key()).unwrap(), note);
    for bad in [
        "— a+b AQIDBAU=\n",
        "— name AQIDBA==\n",
        "— name AQIDBAU=",
        "— name AQIDBAV=\n",
        "\n",
    ] {
        assert!(CheckpointNote::from_note([note.as_bytes(), bad.as_bytes()].concat()).is_err());
    }
    assert!(
        CheckpointNote::from_note([note.as_bytes(), foreign.repeat(100).as_bytes()].concat())
            .is_err()
    );
}

#[test]
fn every_line_for_the_pinned_log_key_must_verify_in_either_order() {
    let signer = log_key(28);
    let key = signer.public_key();
    let note = CheckpointNote::sign(LogHead::empty("test/kt").unwrap(), &signer).unwrap();
    let good = note.signatures()[0].clone();
    let mut bad = good.clone();
    bad.payload[0] ^= 1;
    let mixed = note.with_signature(bad.clone()).unwrap();
    let mut lines = std::str::from_utf8(mixed.as_bytes()).unwrap().lines().rev();
    let last = lines.next().unwrap();
    let first = lines.next().unwrap();
    let reversed = CheckpointNote::from_note(
        [note.text(), format!("\n{last}\n{first}\n").as_bytes()].concat(),
    )
    .unwrap();
    for invalid in [mixed, reversed] {
        assert_eq!(
            invalid.verify_log_signature(&key),
            Err(KtError::SignatureInvalid)
        );
        assert_eq!(invalid.log_only(&key), Err(KtError::SignatureInvalid));
    }
    note.with_signature(good)
        .unwrap()
        .verify_log_signature(&key)
        .unwrap();
    bad.key_id ^= 1;
    note.with_signature(bad.clone())
        .unwrap()
        .verify_log_signature(&key)
        .unwrap();
    bad.key_id ^= 1;
    bad.name.push('x');
    note.with_signature(bad)
        .unwrap()
        .verify_log_signature(&key)
        .unwrap();
}
