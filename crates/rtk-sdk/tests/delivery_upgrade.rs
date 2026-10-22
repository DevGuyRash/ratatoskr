//! Upgrade of original request and register records (PRD §6.5, §6.13 and §19).
mod common;

use common::{Member, system_pki};
use rtk_types::{RequestId, Seq, SpaceId};

fn bytes(hex: &str) -> Vec<u8> {
    hex.trim()
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn original_requests_backfill_and_void_register_writes_stay_void() {
    let pki = system_pki();
    let mut member = Member::enroll(&pki, 7701, rtk_proto::PrincipalKind::Human).await;
    let space = SpaceId::from_bytes([1; 16]);
    let request = RequestId::from_bytes([7; 16]);
    let db = rusqlite::Connection::open(&member.db).unwrap();
    let key = [space.as_bytes().as_slice(), request.as_bytes().as_slice()].concat();
    db.execute(
        "INSERT INTO sdk_records(kind,key,value) VALUES('request',?1,?2)",
        rusqlite::params![key, bytes(include_str!("fixtures/request-ca52d187.hex"))],
    )
    .unwrap();
    let key = [space.as_bytes().as_slice(), b"plan"].concat();
    db.execute(
        "INSERT INTO sdk_records(kind,key,value) VALUES('register',?1,?2)",
        rusqlite::params![key, bytes(include_str!("fixtures/register-ca52d187.hex"))],
    )
    .unwrap();
    drop(db);
    let snapshot = member
        .endpoint
        .request_snapshot(space, request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.state, rtk_delivery::RequestState::Submitted);
    assert!(!snapshot.accepted);
    let value = member
        .endpoint
        .register(space, "plan".into())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (value.seq, value.value.as_slice()),
        (Seq(3), b"third".as_slice())
    );
    member.reopen(&pki).await;
    assert_eq!(
        member
            .endpoint
            .request_snapshot(space, request)
            .await
            .unwrap()
            .unwrap()
            .state,
        snapshot.state
    );
    assert_eq!(
        member
            .endpoint
            .register(space, "plan".into())
            .await
            .unwrap()
            .unwrap()
            .seq,
        Seq(3)
    );
    let db = rusqlite::Connection::open(&member.db).unwrap();
    let count: u32 = db.query_row("SELECT count(*) FROM sdk_records WHERE kind IN ('request-lifecycle','register-log-accepted-v1')", [], |row| row.get(0)).unwrap();
    assert_eq!(count, 2);
}

#[tokio::test]
async fn an_expired_legacy_request_backfills_timeout_uncertainty_without_becoming_failed() {
    let pki = system_pki();
    let member = Member::enroll(&pki, 7702, rtk_proto::PrincipalKind::Human).await;
    let space = SpaceId::from_bytes([1; 16]);
    let request = RequestId::from_bytes([7; 16]);
    let key = [space.as_bytes().as_slice(), request.as_bytes().as_slice()].concat();
    let db = rusqlite::Connection::open(&member.db).unwrap();
    db.execute(
        "INSERT INTO sdk_records(kind,key,value) VALUES('request',?1,?2)",
        rusqlite::params![
            key,
            bytes(include_str!("fixtures/expired-request-ca52d187.hex"))
        ],
    )
    .unwrap();
    drop(db);
    let snapshot = member
        .endpoint
        .request_snapshot(space, request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.state, rtk_delivery::RequestState::Submitted);
    assert_eq!(snapshot.outcome, Some(rtk_types::Outcome::TimedOut));
    assert!(!snapshot.accepted);
}
