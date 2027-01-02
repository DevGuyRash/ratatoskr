//! Durable public audit stream, metadata bounds and source deduplication (PRD §9.3).
use rtk_broker::audit::AuditStore;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_proto::Scope;
use rtk_retention::audit::{AuditEvent, AuditKind, AuditLog, AuditSubject};
use rtk_types::{Generation, SpaceId, Timestamp};
#[test]
fn signed_audit_stream_restarts_without_repeating_or_rewriting_a_source_event() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    let key = SigningKey::generate(&mut SeededRng::from_seed([89; 32]), KeyClass::Broker);
    let scope = Scope::Space(SpaceId::from_bytes([88; 16]));
    let event = AuditEvent {
        kind: AuditKind::RoleChanged,
        subject: AuditSubject::Policy(Generation(2)),
        actor: None,
        at: Timestamp::from_millis(10_000),
        recorded_after_move: false,
    };
    let audit = AuditStore::open(&path).unwrap();
    audit
        .append(scope, [1; 32], event.clone(), Generation(1), &key)
        .unwrap();
    drop(audit);
    let audit = AuditStore::open(path).unwrap();
    audit
        .append(scope, [1; 32], event.clone(), Generation(1), &key)
        .unwrap();
    assert_eq!(audit.read(scope, 1, 10).unwrap().len(), 1);
    let mut chain = AuditLog::new(scope);
    let records = audit.read(scope, 1, 10).unwrap();
    assert_eq!(
        chain.apply(&records[0], &key.verifying_key()).unwrap(),
        event
    );
    assert_eq!(audit.heads().unwrap(), vec![chain.head()]);
    audit.verify(&key.verifying_key(), &[chain.head()]).unwrap();
    let mut altered = records[0].clone();
    altered.statement.entry = rtk_proto::JournalEntry::after(
        &rtk_proto::JournalHead::genesis(scope),
        Generation(1),
        rtk_proto::DedupKey([4; 32]),
        vec![0],
    )
    .unwrap();
    assert!(
        AuditLog::new(scope)
            .apply(&altered, &key.verifying_key())
            .is_err()
    );
}

#[test]
fn audit_append_rejects_another_spaces_valid_signed_head() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    let audit = AuditStore::open(&path).unwrap();
    let key = SigningKey::generate(&mut SeededRng::from_seed([14; 32]), KeyClass::Broker);
    let first = Scope::Space(SpaceId::from_bytes([1; 16]));
    let second = Scope::Space(SpaceId::from_bytes([2; 16]));
    let event = AuditEvent {
        kind: AuditKind::RoleChanged,
        subject: AuditSubject::Policy(Generation(2)),
        actor: None,
        at: Timestamp::from_millis(100),
        recorded_after_move: false,
    };
    for (scope, source) in [(first, [1; 32]), (second, [2; 32])] {
        audit
            .append(scope, source, event.clone(), Generation(1), &key)
            .unwrap();
    }
    let before = audit.read(first, 1, 10).unwrap();
    let db = rusqlite::Connection::open(path).unwrap();
    assert_eq!(db.execute(
        "UPDATE audit_heads SET value=(SELECT value FROM audit_heads WHERE scope=?2) WHERE scope=?1",
        [rtk_codec::to_vec(&first).unwrap(), rtk_codec::to_vec(&second).unwrap()],
    ).unwrap(), 1);
    assert!(
        audit
            .append(first, [3; 32], event, Generation(2), &key)
            .is_err()
    );
    assert_eq!(audit.read(first, 1, 10).unwrap(), before);
}

#[test]
fn audit_verification_requires_records_and_the_exact_witnessed_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let key = SigningKey::generate(&mut SeededRng::from_seed([91; 32]), KeyClass::Broker);
    let scope = Scope::Space(SpaceId::from_bytes([92; 16]));
    let event = |at| AuditEvent {
        kind: AuditKind::SpaceListed,
        subject: AuditSubject::Space(SpaceId::from_bytes([92; 16])),
        actor: None,
        at: Timestamp::from_millis(at),
        recorded_after_move: false,
    };
    let path = dir.path().join("audit.db");
    let audit = AuditStore::open(&path).unwrap();
    audit
        .append(scope, [1; 32], event(1), Generation(1), &key)
        .unwrap();
    let first = audit.heads().unwrap();
    audit
        .append(scope, [2; 32], event(2), Generation(1), &key)
        .unwrap();
    let second = audit.heads().unwrap();
    audit.verify(&key.verifying_key(), &first).unwrap();
    audit.verify(&key.verifying_key(), &second).unwrap();

    // A correctly signed replacement history still conflicts with the independent anchor.
    let fork = AuditStore::open(dir.path().join("fork.db")).unwrap();
    fork.append(scope, [1; 32], event(1), Generation(1), &key)
        .unwrap();
    fork.append(scope, [2; 32], event(3), Generation(1), &key)
        .unwrap();
    assert!(fork.verify(&key.verifying_key(), &second).is_err());
    let empty = AuditStore::open(dir.path().join("empty.db")).unwrap();
    assert!(empty.verify(&key.verifying_key(), &second).is_err());

    // Keeping the signed head while removing its records must also be detected.
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute("DELETE FROM audit_records WHERE position=1", [])
        .unwrap();
    assert!(audit.verify(&key.verifying_key(), &second).is_err());
    assert!(audit.verify(&key.verifying_key(), &[]).is_err());
}
