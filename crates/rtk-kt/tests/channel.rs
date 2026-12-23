//! Native release acceptance and record-log persistence (PRD §7.8, §19).
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_kt::*;
use rtk_types::{DurationMs, Timestamp};
fn signer(seed: u8, class: KeyClass) -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_seed([seed; 32]), class)
}
fn note_key(seed: u8, role: NoteRole) -> TransparencySigningKey {
    TransparencySigningKey::from_seed(format!("party-{seed}"), role, &[seed; 32]).unwrap()
}
fn declaration(seed: u8) -> WitnessRecord {
    let key = signer(seed, KeyClass::Witness);
    WitnessRecord {
        name: format!("party-{seed}"),
        public_key: note_key(seed, NoteRole::Witness).public_key(),
        declared_operator: format!("operator-{seed}"),
        declared_infrastructure: format!("infra-{seed}"),
        cosigning_endpoint: format!("https://w{seed}.example"),
        independence: IndependenceStatement {
            controlling_entity: format!("operator-{seed}"),
            administrators: vec![format!("admin-{seed}")],
            hosting_account: format!("account-{seed}"),
            state_backend: format!("state-{seed}"),
            infrastructure: vec![format!("infra-{seed}")],
        },
        declaration_key: key.verifying_key(),
        declaration_signature: None,
    }
    .sign_declaration(&key)
    .unwrap()
}
fn trust() -> ReleaseTrust {
    ReleaseTrust {
        signers: ReleaseSignerSet::new(
            vec![
                signer(10, KeyClass::ReleaseSigner).verifying_key(),
                signer(11, KeyClass::ReleaseSigner).verifying_key(),
            ],
            2,
        )
        .unwrap(),
        witnesses: WitnessPolicy::new(
            2,
            vec![declaration(1), declaration(2)],
            declaration(3).independence,
        )
        .unwrap(),
        origin: "release.example/log".into(),
        log_key: note_key(20, NoteRole::Log).public_key(),
        max_staleness: DurationMs::from_hours(1),
    }
}
fn update(
    log: &mut RecordLog<MemoryStore>,
    version: u64,
    bytes: &[u8],
    previous: Option<&LogHead>,
    now: Timestamp,
) -> ReleaseUpdate {
    let artifact = ReleaseArtifact {
        version,
        digest: rtk_crypto::sha256(bytes),
    };
    let leaf = ReleaseLogLeaf {
        artifact: artifact.clone(),
        logged_at: now,
    }
    .encode()
    .unwrap();
    let index = log.append(leaf.clone()).unwrap();
    let mut checkpoint = log.checkpoint(&note_key(20, NoteRole::Log)).unwrap();
    for seed in [1, 2] {
        let key = note_key(seed, NoteRole::Witness);
        let sig = Cosignature::sign(&key, &checkpoint, now)
            .unwrap()
            .to_note_signature(&key.public_key());
        checkpoint = checkpoint.with_signature(sig).unwrap();
    }
    ReleaseUpdate {
        signatures: vec![
            sign_release(
                &signer(10, KeyClass::ReleaseSigner),
                "release.example/log",
                0,
                &artifact,
            )
            .unwrap(),
            sign_release(
                &signer(11, KeyClass::ReleaseSigner),
                "release.example/log",
                0,
                &artifact,
            )
            .unwrap(),
        ],
        artifact,
        log_leaf: leaf,
        log_index: index,
        inclusion_proof: log.inclusion(index).unwrap(),
        checkpoint,
        consistency_proof: previous.map_or_else(Vec::new, |old| log.consistency(old).unwrap()),
        downgrade: None,
    }
}
#[test]
fn release_acceptance_persists_exact_artifact_and_never_allows_an_unsigned_rollback() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("release.db");
    let now = Timestamp::from_millis(1_000_000);
    let mut log = RecordLog::open(trust().origin.clone(), MemoryStore::new()).unwrap();
    let mut channel = ReleaseChannel::open(&path, trust()).unwrap();
    let first = update(&mut log, 2, b"version two", None, now);
    assert_eq!(
        channel.accept(&first, b"substituted bytes", now),
        Err(KtError::ReleaseSignatureInvalid)
    );
    assert_eq!(channel.accepted().unwrap(), None);
    let mut lacking = first.clone();
    lacking.signatures.pop();
    assert_eq!(
        channel.accept(&lacking, b"version two", now),
        Err(KtError::ReleaseSignatureInvalid)
    );
    let evidence = channel.accept(&first, b"version two", now).unwrap();
    assert_eq!(evidence.signers.len(), 2);
    assert_eq!(evidence.witnesses.len(), 2);
    assert_eq!((evidence.witnessed_at, evidence.log_size), (now, 1));
    // Offered again it is fine, but only while the witnesses still vouch for the log.
    channel.accept(&first, b"version two", now).unwrap();
    let later = now.saturating_add(DurationMs::from_hours(2));
    assert_eq!(
        channel.accept(&first, b"version two", later),
        Err(KtError::ReleaseNotLogged)
    );
    drop(channel);
    let mut channel = ReleaseChannel::open(&path, trust()).unwrap();
    assert_eq!(channel.accepted().unwrap(), Some(first.artifact.clone()));
    let mut old = update(
        &mut log,
        1,
        b"version one",
        Some(first.checkpoint.head()),
        now,
    );
    assert_eq!(
        channel.accept(&old, b"version one", now),
        Err(KtError::ReleaseRollbackRefused)
    );
    assert_eq!(channel.accepted().unwrap(), Some(first.artifact.clone()));
    old.downgrade = Some(DowngradeStatement {
        from_version: 2,
        to_version: 1,
        digest: old.artifact.digest,
        signatures: vec![
            sign_downgrade(
                &signer(10, KeyClass::ReleaseSigner),
                "release.example/log",
                0,
                2,
                &old.artifact,
            )
            .unwrap(),
            sign_downgrade(
                &signer(11, KeyClass::ReleaseSigner),
                "release.example/log",
                0,
                2,
                &old.artifact,
            )
            .unwrap(),
        ],
    });
    channel.accept(&old, b"version one", now).unwrap();
    // Version two was withdrawn. Its entry is still in the log, and can be proven under today's
    // head, but it is not what the log releases now.
    let mut withdrawn = first.clone();
    withdrawn.checkpoint = old.checkpoint.clone();
    withdrawn.inclusion_proof = log.inclusion(first.log_index).unwrap();
    assert_eq!(
        channel.accept(&withdrawn, b"version two", now),
        Err(KtError::ReleaseRollbackRefused)
    );
    drop(channel);
    assert_eq!(
        ReleaseChannel::open(&path, trust())
            .unwrap()
            .accepted()
            .unwrap(),
        Some(old.artifact.clone())
    );
    // The log's operator logs it once more, as the newest entry. Its signatures still hold.
    let mut channel = ReleaseChannel::open(&path, trust()).unwrap();
    let head = old.checkpoint.head().clone();
    let again = update(&mut log, 2, b"version two", Some(&head), now);
    assert_eq!(
        channel.accept(&again, b"version two", now),
        Err(KtError::ReleaseRollbackRefused)
    );
    // What is installed is still accepted, and so is what comes after the withdrawn version.
    let mut held = update(&mut log, 1, b"version one", Some(&head), now);
    held.downgrade = old.downgrade.clone();
    channel.accept(&held, b"version one", now).unwrap();
    let head = held.checkpoint.head().clone();
    let next = update(&mut log, 3, b"version three", Some(&head), now);
    channel.accept(&next, b"version three", now).unwrap();
    let mut other = trust();
    other.origin = "untrusted.example/log".into();
    assert!(ReleaseChannel::open(&path, other).is_err());
}
#[test]
fn record_log_rebuilds_adopted_roots_and_cannot_overwrite_another_writer() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("records.db");
    let mut log = RecordLog::open(
        "records.example/log".into(),
        SqliteStore::open(&path).unwrap(),
    )
    .unwrap();
    let mut stale = RecordLog::open(
        "records.example/log".into(),
        SqliteStore::open(&path).unwrap(),
    )
    .unwrap();
    assert_eq!(log.append(b"a".to_vec()).unwrap(), 0);
    // RFC 6962's independently specified leaf domain is 0x00.
    assert_eq!(log.head().root, rtk_crypto::sha256(&[0, b'a']));
    assert_eq!(stale.append(b"x".to_vec()), Err(KtError::StorageConflict));
    let old = log.head();
    log.append(b"b".to_vec()).unwrap();
    let head = log.head();
    verify_consistency(&old, &head, &log.consistency(&old).unwrap()).unwrap();
    verify_inclusion(&head, 0, b"a", &log.inclusion(0).unwrap()).unwrap();
    assert!(verify_inclusion(&head, 0, b"x", &log.inclusion(0).unwrap()).is_err());
    drop(log);
    assert_eq!(
        RecordLog::open(
            "records.example/log".into(),
            SqliteStore::open(path).unwrap()
        )
        .unwrap()
        .head(),
        head
    );
}

#[test]
fn installer_version_is_an_immutable_floor_before_the_first_update() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("installer.db");
    let now = Timestamp::from_millis(1_000_000);
    let mut log = RecordLog::open(trust().origin.clone(), MemoryStore::new()).unwrap();
    let installer = ReleaseArtifact {
        version: 3,
        digest: rtk_crypto::sha256(b"installer release three"),
    };
    let mut channel = ReleaseChannel::open(&path, trust()).unwrap();
    channel.pin_installer_artifact(&installer).unwrap();
    drop(channel);
    let mut channel = ReleaseChannel::open(&path, trust()).unwrap();
    assert_eq!(
        channel.installed_artifact().unwrap(),
        Some(installer.clone())
    );
    let mut lower = installer;
    lower.version = 1;
    assert!(channel.pin_installer_artifact(&lower).is_err());
    let offered = update(&mut log, 2, b"release two", None, now);
    assert_eq!(
        channel.accept(&offered, b"release two", now),
        Err(KtError::ReleaseRollbackRefused)
    );
    assert_eq!(channel.accepted().unwrap(), None);
    let newer = update(&mut log, 4, b"release four", None, now);
    channel.accept(&newer, b"release four", now).unwrap();
    assert_eq!(channel.installed_artifact().unwrap(), Some(newer.artifact));
}

#[test]
fn channel_rotation_requires_remaining_threshold_and_persists_across_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("rotation.db");
    let keys = [10, 11, 12, 13].map(|seed| signer(seed, KeyClass::ReleaseSigner));
    let mut trust = trust();
    trust.signers =
        ReleaseSignerSet::new(keys[..3].iter().map(SigningKey::verifying_key).collect(), 2)
            .unwrap();
    let mut next =
        ReleaseSignerSet::new(keys[1..].iter().map(SigningKey::verifying_key).collect(), 2)
            .unwrap();
    next.generation = 1;
    let signatures = keys[1..3]
        .iter()
        .map(|key| sign_release_signer_rotation(key, &trust.signers, &next).unwrap())
        .collect::<Vec<_>>();
    let mut channel = ReleaseChannel::open(&path, trust.clone()).unwrap();
    assert_eq!(
        channel.rotate(&next, &signatures[..1]),
        Err(KtError::ReleaseSignatureInvalid)
    );
    let removed = sign_release_signer_rotation(&keys[0], &trust.signers, &next).unwrap();
    assert_eq!(
        channel.rotate(&next, &[removed, signatures[0].clone()]),
        Err(KtError::ReleaseSignatureInvalid)
    );
    let mut skipped = next.clone();
    skipped.generation = 2;
    let skipped_signatures = keys[1..3]
        .iter()
        .map(|key| sign_release_signer_rotation(key, &trust.signers, &skipped).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        channel.rotate(&skipped, &skipped_signatures),
        Err(KtError::ReleaseSignatureInvalid)
    );
    channel.rotate(&next, &signatures).unwrap();
    drop(channel);
    let mut channel = ReleaseChannel::open(&path, trust.clone()).unwrap();
    // Replaying an already authorized document requires no new authorization.
    channel.rotate(&next, &[]).unwrap();
    let mut substituted = next.clone();
    substituted.keys[2] = keys[0].verifying_key();
    assert_eq!(
        channel.rotate(&substituted, &[]),
        Err(KtError::ReleaseSignatureInvalid)
    );
    let now = Timestamp::from_millis(1_000_000);
    let mut log = RecordLog::open("release.example/log".into(), MemoryStore::new()).unwrap();
    let mut release = update(&mut log, 2, b"rotated release", None, now);
    // The former threshold (including the removed key) no longer authorizes an update.
    assert_eq!(
        channel.accept(&release, b"rotated release", now),
        Err(KtError::ReleaseSignatureInvalid)
    );
    let sign = |generation| {
        keys[1..3]
            .iter()
            .map(|key| sign_release(key, &trust.origin, generation, &release.artifact).unwrap())
            .collect::<Vec<_>>()
    };
    let (before, after) = (sign(0), sign(1));
    // The signers that stayed cannot have released it before the change took effect.
    release.signatures = before;
    assert_eq!(
        channel.accept(&release, b"rotated release", now),
        Err(KtError::ReleaseSignatureInvalid)
    );
    release.signatures = after;
    // An installation that a server never told of the change does not accept what follows it.
    let unaware = directory.path().join("unaware.db");
    assert_eq!(
        ReleaseChannel::open(&unaware, trust.clone())
            .unwrap()
            .accept(&release, b"rotated release", now),
        Err(KtError::ReleaseSignatureInvalid)
    );
    channel.accept(&release, b"rotated release", now).unwrap();
    drop(channel);
    assert_eq!(
        ReleaseChannel::open(&path, trust)
            .unwrap()
            .accepted()
            .unwrap(),
        Some(release.artifact)
    );
}

#[test]
fn unique_publications_survive_reopen_and_corrupt_record_positions_return_storage_errors() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("unique-records.db");
    let origin = "records.example/journals";
    let mut log = RecordLog::open(origin.into(), SqliteStore::open(&path).unwrap()).unwrap();
    assert_eq!(log.append_once(b"unchanged head".to_vec()).unwrap(), 0);
    assert_eq!(log.append_once(b"unchanged head".to_vec()).unwrap(), 0);
    assert_eq!(log.head().size, 1);
    drop(log);
    let mut log = RecordLog::open(origin.into(), SqliteStore::open(&path).unwrap()).unwrap();
    assert_eq!(log.append_once(b"unchanged head".to_vec()).unwrap(), 0);
    assert_eq!(log.append_once(b"changed head".to_vec()).unwrap(), 1);
    assert_eq!(log.head().size, 2);

    // Journal positions start at one. Storage changed after open must be refused without
    // arithmetic panic or a fabricated in-memory append (PRD §19; ARCHITECTURE §3.1.8).
    let corrupt = directory.path().join("corrupt-records.db");
    let mut log = RecordLog::open(origin.into(), SqliteStore::open(&corrupt).unwrap()).unwrap();
    let db = rusqlite::Connection::open(corrupt).unwrap();
    db.execute(
        "INSERT INTO kt_leaf(origin,position,leaf) VALUES(?1,?2,?3)",
        rusqlite::params![origin, i64::MIN, b"damaged metadata".as_slice()],
    )
    .unwrap();
    assert_eq!(
        log.append_once(b"damaged metadata".to_vec()),
        Err(KtError::Storage)
    );
    assert_eq!(log.head().size, 0);
}
