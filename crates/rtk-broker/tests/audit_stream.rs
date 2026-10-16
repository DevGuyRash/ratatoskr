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
