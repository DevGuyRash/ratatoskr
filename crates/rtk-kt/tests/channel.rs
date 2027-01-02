//! Native release acceptance and record-log persistence (PRD §7.8, §19).
#[path = "support/review.rs"]
mod review;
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
/// The head of `log` under its key and these witnesses.
fn witnessed(
    log: &RecordLog<MemoryStore>,
    log_key: u8,
    witnesses: &[u8],
    at: Timestamp,
) -> CheckpointNote {
    let mut checkpoint = log.checkpoint(&note_key(log_key, NoteRole::Log)).unwrap();
    for seed in witnesses {
        let key = note_key(*seed, NoteRole::Witness);
        let sig = Cosignature::sign(&key, &checkpoint, at)
            .unwrap()
            .to_note_signature(&key.public_key());
        checkpoint = checkpoint.with_signature(sig).unwrap();
    }
    checkpoint
}
fn update(
    log: &mut RecordLog<MemoryStore>,
    version: u64,
    bytes: &[u8],
    previous: Option<&LogHead>,
    now: Timestamp,
) -> ReleaseUpdate {
    update_in(log, (20, &[1, 2]), version, bytes, previous, now)
}
fn update_in(
    log: &mut RecordLog<MemoryStore>,
    (log_key, witnesses): (u8, &[u8]),
    version: u64,
    bytes: &[u8],
    previous: Option<&LogHead>,
    now: Timestamp,
) -> ReleaseUpdate {
    let origin = log.head().origin;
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
    let checkpoint = witnessed(log, log_key, witnesses, now);
    ReleaseUpdate {
        signatures: [10, 11]
            .map(|seed| {
                sign_release(
                    &signer(seed, KeyClass::ReleaseSigner),
                    &origin,
                    0,
                    &artifact,
                )
                .unwrap()
            })
            .to_vec(),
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
    drop(channel);
    let channel = ReleaseChannel::open(&path, trust()).unwrap();
    assert!(
        channel
            .wrote(&rtk_crypto::sha256(b"installer release three"))
            .unwrap()
    );
    assert!(!channel.wrote(&rtk_crypto::sha256(b"unrelated")).unwrap());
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
    // What the daemon asks its installation: whose word about this program counts now (§7.8).
    let installed = rtk_kt::channel::MonitorChannel::Database(path.clone());
    assert_eq!(installed.signers().unwrap(), Some(trust.signers.clone()));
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
    assert_eq!(installed.signers().unwrap(), Some(next.clone()));
    let unmanaged = rtk_kt::channel::MonitorChannel::Database(directory.path().join("absent.db"));
    assert_eq!(unmanaged.signers().unwrap(), None);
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

fn review_for(
    previous: &ReleaseTrust,
    seed: u8,
    signers: &[u8],
    at: Timestamp,
) -> CuratedPoolMember {
    let log_key = if previous.log_key == note_key(20, NoteRole::Log).public_key() {
        20
    } else {
        21
    };
    let log = RecordLog::open(previous.origin.clone(), MemoryStore::new()).unwrap();
    let history = [
        witnessed(
            &log,
            log_key,
            &[seed],
            at.checked_sub(DurationMs::from_days(30)).unwrap(),
        ),
        witnessed(&log, log_key, &[seed], at),
    ];
    review::reviewed(
        declaration(seed),
        &history,
        signer(seed + 100, KeyClass::Broker),
        signers
            .iter()
            .map(|seed| signer(*seed, KeyClass::ReleaseSigner)),
    )
}

/// A change of trust, logged as the last entry of `log`.
fn change(
    log: &mut RecordLog<MemoryStore>,
    (log_key, witnesses): (u8, &[u8]),
    signers: &[u8],
    (previous, next): (&ReleaseTrust, &ReleaseTrust),
    at: Timestamp,
) -> TrustChange {
    let log_index = log
        .append(TrustChange::leaf(previous, next).unwrap())
        .unwrap();
    TrustChange {
        reviews: [2, 4, 5]
            .into_iter()
            .filter(|seed| {
                let record = declaration(*seed);
                next.witnesses.witnesses.contains(&record)
                    && !previous.witnesses.witnesses.contains(&record)
            })
            .map(|seed| review_for(previous, seed, signers, at))
            .collect(),
        signatures: signers
            .iter()
            .map(|seed| {
                sign_trust_change(&signer(*seed, KeyClass::ReleaseSigner), previous, next).unwrap()
            })
            .collect(),
        previous: previous.clone(),
        next: next.clone(),
        log_index,
        inclusion_proof: log.inclusion(log_index).unwrap(),
        checkpoint: witnessed(log, log_key, witnesses, at),
    }
}

/// The trust after a theft of log key 20 and the retirement of witness 2.
fn after_theft() -> ReleaseTrust {
    ReleaseTrust {
        witnesses: WitnessPolicy::new(
            2,
            vec![declaration(1), declaration(4)],
            declaration(3).independence,
        )
        .unwrap(),
        origin: "release.example/second".into(),
        log_key: note_key(21, NoteRole::Log).public_key(),
        ..trust()
    }
}

/// §7.8 and §25 A2: another log and other witnesses need the threshold of the signers and `k` of
/// the witnesses that are replaced. No single stolen key brings a trust in.
#[test]
fn a_trust_is_replaced_by_its_signers_and_witnesses_and_by_no_single_key() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("release.db");
    let now = Timestamp::from_millis(DurationMs::from_days(31).as_millis());
    let (first, second) = (trust(), after_theft());
    let mut stolen = RecordLog::open(first.origin.clone(), MemoryStore::new()).unwrap();
    let mut channel = ReleaseChannel::open(&path, first.clone()).unwrap();
    let installed = update(&mut stolen, 2, b"version two", None, now);
    channel.accept(&installed, b"version two", now).unwrap();

    let new_log = || RecordLog::open(second.origin.clone(), MemoryStore::new()).unwrap();
    let steps = (&first, &second);
    let attempt = |signers: &[u8], witnesses: &[u8], at| {
        change(&mut new_log(), (21, witnesses), signers, steps, at)
    };
    for (signers, why) in [
        (&[10][..], "one signer"),
        (&[10, 10][..], "one signer twice"),
        (&[10, 12][..], "one signer and a stranger"),
        (&[][..], "whoever has the log key and the witnesses"),
    ] {
        assert_eq!(
            channel.change_trust(&attempt(signers, &[1, 2], now), now),
            Err(KtError::ReleaseSignatureInvalid),
            "{why}"
        );
    }
    for (witnesses, why) in [
        (&[1][..], "one of the two replaced witnesses"),
        (&[1, 4][..], "a witness of the next list does not count"),
        (&[][..], "no witness"),
    ] {
        assert_eq!(
            channel.change_trust(&attempt(&[10, 11], witnesses, now), now),
            Err(KtError::ReleaseNotLogged),
            "{why}"
        );
    }
    let later = now.saturating_add(DurationMs::from_hours(1));
    assert_eq!(
        channel.change_trust(&attempt(&[10, 11], &[1, 2], later), now),
        Err(KtError::ReleaseNotLogged),
        "a time to come"
    );
    // The signers' word is about exactly one next trust, and it has to stand in that one's log.
    let mut turned = attempt(&[10, 11], &[1, 2], now);
    turned.next.log_key = note_key(22, NoteRole::Log).public_key();
    assert_eq!(
        channel.change_trust(&turned, now),
        Err(KtError::ReleaseSignatureInvalid)
    );
    let in_the_stolen_log = change(&mut stolen, (20, &[1, 2]), &[10, 11], steps, now);
    assert!(channel.change_trust(&in_the_stolen_log, now).is_err());
    // Another key needs another name, and signers change by a rotation alone.
    let key = signer(10, KeyClass::ReleaseSigner);
    let renamed = ReleaseTrust {
        origin: first.origin.clone(),
        ..second.clone()
    };
    assert!(sign_trust_change(&key, &first, &renamed).is_err());
    let mut own_signers = second.clone();
    own_signers.signers = ReleaseSignerSet::new(vec![key.verifying_key()], 1).unwrap();
    assert!(sign_trust_change(&key, &first, &own_signers).is_err());
    assert_eq!(channel.trust(), &first);
    drop(channel);
    assert!(ReleaseChannel::open(&path, second.clone()).is_err());

    // An installation that was away for a year still follows, once, and stays there.
    let year = now.saturating_add(DurationMs::from_days(365));
    let mut log = new_log();
    let theft = change(&mut log, (21, &[1, 2]), &[10, 11], steps, now);
    let mut channel = ReleaseChannel::reopen(&path).unwrap().unwrap();
    let mut incomplete = theft.clone();
    incomplete.reviews.clear();
    assert_eq!(
        channel.change_trust(&incomplete, year),
        Err(KtError::WitnessListInvalid)
    );
    incomplete
        .reviews
        .push(review_for(&first, 4, &[10, 11], later));
    assert_eq!(
        channel.change_trust(&incomplete, year),
        Err(KtError::WitnessListInvalid),
        "30 days completed after the change cannot qualify a witness retroactively"
    );
    assert_eq!(channel.trust(), &first);
    assert!(channel.change_trust(&theft, year).unwrap());
    assert!(!channel.change_trust(&theft, year).unwrap());
    drop(channel);
    // The installer's file may name either of the two.
    ReleaseChannel::open(&path, second.clone()).unwrap();
    let mut channel = ReleaseChannel::open(&path, first.clone()).unwrap();
    assert_eq!(channel.trust(), &second);
    let mut unknown = second.clone();
    unknown.max_staleness = DurationMs::from_hours(2);
    assert!(!channel.has_trusted(&unknown).unwrap());

    // The thief's log counts for nothing, though both signers released this in it.
    let head = installed.checkpoint.head().clone();
    let old = update(&mut stolen, 3, b"version three", Some(&head), year);
    assert!(channel.accept(&old, b"version three", year).is_err());
    // The new log starts empty, and the installation still knows its version.
    let next_log: (u8, &[u8]) = (21, &[1, 4]);
    for (version, bytes) in [(1, &b"version one"[..]), (2, &b"another version two"[..])] {
        let mut scratch = new_log();
        let older = update_in(&mut scratch, next_log, version, bytes, None, year);
        assert_eq!(
            channel.accept(&older, bytes, year),
            Err(KtError::ReleaseRollbackRefused)
        );
    }
    // The replaced witness no longer confirms anything.
    let mut scratch = new_log();
    let retired = update_in(&mut scratch, (21, &[1, 2]), 3, b"version three", None, year);
    assert_eq!(
        channel.accept(&retired, b"version three", year),
        Err(KtError::ReleaseNotLogged)
    );
    assert_eq!(channel.log_size().unwrap(), None);
    let same = update_in(&mut log, next_log, 2, b"version two", None, year);
    channel.accept(&same, b"version two", year).unwrap();
    assert_eq!(channel.log_size().unwrap(), Some(2));

    // Nothing leads back to the log that was given up, whoever signs it.
    let mut reopened = RecordLog::open(first.origin.clone(), MemoryStore::new()).unwrap();
    let back = change(
        &mut reopened,
        (20, &[1, 4]),
        &[10, 11],
        (&second, &first),
        year,
    );
    assert_eq!(
        channel.change_trust(&back, year),
        Err(KtError::ReleaseRollbackRefused)
    );

    // A witness is replaced and the log goes on: what was seen of it still binds it.
    let mut third = second.clone();
    third.witnesses = WitnessPolicy::new(
        2,
        vec![declaration(4), declaration(5)],
        declaration(3).independence,
    )
    .unwrap();
    let replaced = change(&mut log, next_log, &[10, 11], (&second, &third), year);
    let mut missing = replaced.clone();
    missing.reviews.clear();
    assert_eq!(
        channel.change_trust(&missing, year),
        Err(KtError::WitnessListInvalid)
    );
    assert_eq!(channel.trust(), &second);
    assert!(channel.change_trust(&replaced, year).unwrap());
    let seen = same.checkpoint.head().clone();
    let last_list: (u8, &[u8]) = (21, &[4, 5]);
    let mut fork = new_log();
    let forked = update_in(&mut fork, last_list, 3, b"version three", None, year);
    assert!(channel.accept(&forked, b"version three", year).is_err());
    let next = update_in(&mut log, last_list, 3, b"version three", Some(&seen), year);
    channel.accept(&next, b"version three", year).unwrap();
}

/// §7.8: a signer that was rotated out no longer counts for a change of trust.
#[test]
fn a_removed_signer_does_not_change_the_trust() {
    let directory = tempfile::tempdir().unwrap();
    let keys = [10, 11, 12].map(|seed| signer(seed, KeyClass::ReleaseSigner));
    let mut first = trust();
    first.signers =
        ReleaseSignerSet::new(keys.iter().map(SigningKey::verifying_key).collect(), 2).unwrap();
    let second = ReleaseTrust {
        signers: first.signers.clone(),
        ..after_theft()
    };
    let mut remaining =
        ReleaseSignerSet::new(keys[1..].iter().map(SigningKey::verifying_key).collect(), 2)
            .unwrap();
    remaining.generation = 1;
    let rotation: Vec<_> = keys[1..]
        .iter()
        .map(|key| sign_release_signer_rotation(key, &first.signers, &remaining).unwrap())
        .collect();
    let mut channel =
        ReleaseChannel::open(directory.path().join("release.db"), first.clone()).unwrap();
    channel.rotate(&remaining, &rotation).unwrap();
    let now = Timestamp::from_millis(DurationMs::from_days(31).as_millis());
    let mut log = RecordLog::open(second.origin.clone(), MemoryStore::new()).unwrap();
    let mut stale_review = change(&mut log, (21, &[1, 2]), &[11, 12], (&first, &second), now);
    stale_review.reviews = vec![review_for(&first, 4, &[10, 11], now)];
    assert_eq!(
        channel.change_trust(&stale_review, now),
        Err(KtError::WitnessListInvalid)
    );
    let mut signed_by = |signers: &[u8]| {
        let mut log = RecordLog::open(second.origin.clone(), MemoryStore::new()).unwrap();
        let change = change(&mut log, (21, &[1, 2]), signers, (&first, &second), now);
        channel.change_trust(&change, now)
    };
    assert_eq!(signed_by(&[10, 11]), Err(KtError::ReleaseSignatureInvalid));
    assert_eq!(signed_by(&[11, 12]), Ok(true));
    assert_eq!(channel.signers().unwrap(), remaining);
}
