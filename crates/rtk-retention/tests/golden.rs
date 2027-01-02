mod common;
use common::*;
use rtk_proto::*;
use rtk_retention::{audit::*, feed::BurnFeedHead};
use rtk_types::{Generation, Seq};

#[test]
fn signed_retention_wire_records_have_stable_rce_encodings() {
    let f = Fixture::new([]);
    let feed = Signed::sign(
        BurnFeedHead {
            space: space(),
            journal: FeedHead {
                position: 0,
                hash: [0; 32],
            },
            through: Seq(2),
            at: time(3),
        },
        &f.broker,
    )
    .unwrap();
    let mut audit = AuditLog::new(Scope::Space(space()));
    let record = audit
        .prepare(
            AuditEvent {
                kind: AuditKind::Burned,
                subject: AuditSubject::Message(reference(1)),
                actor: Some(device(1)),
                at: time(3),
                recorded_after_move: false,
            },
            Generation(1),
            &f.broker,
        )
        .unwrap();
    audit.apply(&record, &f.broker_public).unwrap();
    let head = audit.signed_head(&f.broker).unwrap();
    let entry = include_bytes!("golden/entry.rce");
    assert_eq!(
        rtk_retention::feed::decode_entry(entry).unwrap(),
        record.statement.entry
    );
    assert_eq!(rtk_codec::to_vec(&record.statement.entry).unwrap(), entry);
    assert_eq!(
        rtk_codec::to_vec(&feed).unwrap(),
        include_bytes!("golden/feed-head.rce")
    );
    assert_eq!(
        rtk_codec::to_vec(&record).unwrap(),
        include_bytes!("golden/audit-record.rce")
    );
    assert_eq!(
        rtk_codec::to_vec(&head).unwrap(),
        include_bytes!("golden/audit-head.rce")
    );
    let decoded: Signed<BurnFeedHead> =
        rtk_codec::from_slice(include_bytes!("golden/feed-head.rce")).unwrap();
    decoded.verify(&f.broker_public).unwrap();
    assert_eq!(decoded, feed);
    assert_eq!(
        decode_record(include_bytes!("golden/audit-record.rce")).unwrap(),
        record
    );
}

#[test]
fn franked_report_disclosure_has_a_stable_bounded_encoding() {
    use rtk_crypto::{BrokerFrankingKey, FrankingContext, FrankingKey, broker_tag, commit};
    use rtk_retention::report::{FrankedReport, verify_report};
    use zeroize::Zeroizing;
    let f = Fixture::new([]);
    let key = FrankingKey::from_bytes([7; 32]);
    let broker_key = BrokerFrankingKey::from_bytes([9; 32]);
    let plaintext = b"golden reported content";
    let mut h = header([]);
    h.content_commitment = commit(&key, &h.commitment_input().unwrap(), plaintext);
    let h = Signed::sign(h, &f.sender).unwrap();
    let mut a = annotation(&h, Seq(1), time(0), &f.broker).statement;
    a.franking_tag = broker_tag(
        &broker_key,
        &h.statement.content_commitment,
        &FrankingContext {
            sender: device(1),
            space: space(),
            epoch: 1,
            seq: Seq(1),
        },
    );
    let report = FrankedReport::from_parts(
        Zeroizing::new(plaintext.to_vec()),
        key,
        h,
        Signed::sign(a, &f.broker).unwrap(),
    )
    .unwrap();
    verify_report(&report, &f.devices, &f.broker_public, &broker_key).unwrap();
    let encoded = report.encode().unwrap();
    assert!(FrankedReport::decode(include_bytes!("golden/report-v1.rce")).is_err());
    assert_eq!(encoded.as_slice(), include_bytes!("golden/report.rce"));
    assert_eq!(
        FrankedReport::decode(&encoded).unwrap().encode().unwrap(),
        encoded
    );
    let mut trailing = encoded.to_vec();
    trailing.push(0);
    assert!(FrankedReport::decode(&trailing).is_err());
    for n in 0..encoded.len() {
        assert!(FrankedReport::decode(&encoded[..n]).is_err());
    }
}
