mod support;
use rtk_authority::*;
use rtk_proto::*;
use rtk_store::{JournalApplier, JournalStore, SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;

async fn crash<P: JournalApplier, J: JournalStore>(p: Arc<P>, j: Arc<J>) {
    let mut f = Fixture::new();
    let a = f.open(p.clone(), j.clone()).await;
    let (user, dk) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let principal = user.credential.statement.principal_id;
    let command = f.command(Revoke {
        id: RevocationId::from_bytes([8; 16]),
        target: RevocationTarget::Device {
            principal,
            device: user.certificate.statement.device,
        },
        compromised_since: None,
    });
    let before = a.kt_checkpoint().await.unwrap().unwrap();
    rtk_env::failpoints::set("journal.before_append", rtk_env::failpoints::Action::Error);
    let failed = a.revoke(command.clone()).await;
    rtk_env::failpoints::remove("journal.before_append");
    assert!(failed.is_err());
    let rtk_kt::LookupResult::Found(found) = a
        .kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
        .await
        .unwrap()
    else {
        panic!("missing principal")
    };
    assert_eq!(&found.head, before.head());
    assert_eq!(
        rtk_kt::verify_lookup(&found, a.kt_verification_keys().0)
            .unwrap()
            .devices
            .len(),
        1
    );
    rtk_env::failpoints::set("journal.after_append", rtk_env::failpoints::Action::Error);
    let result = a.revoke(command).await;
    rtk_env::failpoints::remove("journal.after_append");
    assert_eq!(
        result.unwrap_err().outcome(),
        Outcome::OutcomeUnknown { reason: None }
    );
    drop(a);
    let a = f.open(p, j).await;
    let signature = dk
        .sign(DEVICE_AUTHENTICATION, &b"challenge".as_slice())
        .unwrap();
    assert_eq!(
        a.authenticate_device(user.certificate.statement.device, b"challenge", &signature)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    // Empty notification pages still carry a cursor, so a consumer can reach later revocations.
    let mut cursor = 1;
    let mut revoked = false;
    let mut enrolled = false;
    for _ in 0..12 {
        let page = a.authority_feed(f.feed_request(cursor, 1)).await.unwrap();
        revoked |= page
            .events
            .iter()
            .any(|(_, e)| matches!(e, AuthorityEvent::Revocation { .. }));
        enrolled |= page
            .notifications
            .iter()
            .any(|(_, n)| matches!(n, AuthorityNotification::Enrolled(_)));
        if page.next_cursor == cursor {
            break;
        }
        cursor = page.next_cursor;
    }
    assert!(revoked && enrolled);
}
#[tokio::test]
async fn journal_append_crash_replays_before_serving_both_backends() {
    crash(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
    )
    .await;
    let mut pg = rtk_testkit::PgCluster::start().await.unwrap();
    let db = pg.create_database().await;
    let tls = support::pg_tls::TlsPools::configure(&mut pg).await;
    let p = Arc::new(
        rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(pg.config(&db), 4))
            .await
            .unwrap(),
    );
    let j = Arc::new(
        rtk_store_pg::PostgresJournalStore::from_pool(tls.pool(pg.config(&db), 4), p.as_ref())
            .await
            .unwrap(),
    );
    crash(p, j).await;
}
