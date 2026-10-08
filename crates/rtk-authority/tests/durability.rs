mod support;
use rtk_authority::*;
use rtk_crypto::*;
use rtk_env::Clock;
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
    rtk_env::failpoints::set("journal.after_append", rtk_env::failpoints::Action::Error);
    let result = a.revoke(command).await;
    rtk_env::failpoints::remove("journal.after_append");
    assert_eq!(result.unwrap_err().outcome(), Outcome::JournalUnavailable);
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
        let page = a.authority_feed(cursor, 1).await.unwrap();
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
#[tokio::test]
async fn device_code_concurrent_proofs_have_one_winner() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let plan = f.plan(2, PrincipalKind::Agent);
    let mut first = SeededRng::from_u64(33);
    let mut copy = SeededRng::from_u64(33);
    let code = a.begin_device_code(plan.clone(), &mut first).await.unwrap();
    let (_, token) = rtk_identity::EnrollmentTicket::issue(
        rtk_identity::TicketIssuer::Org(f.config.statement.org),
        f.config.statement.org,
        Some(plan.principal),
        rtk_identity::EnrollmentMode::DeviceCode,
        f.clock.now(),
        DEVICE_CODE_LIFETIME,
        &mut copy,
    )
    .unwrap();
    let k1 = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let k2 = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let p1 = rtk_identity::EnrollmentProof::sign(
        &code.ticket,
        &code.token,
        DeviceId::from_bytes([1; 16]),
        &k1,
    )
    .unwrap();
    let p2 = rtk_identity::EnrollmentProof::sign(
        &code.ticket,
        &token,
        DeviceId::from_bytes([2; 16]),
        &k2,
    )
    .unwrap();
    let (r1, r2) = tokio::join!(
        a.prove_device_code(code.ticket.id, code.token, p1),
        a.prove_device_code(code.ticket.id, token, p2)
    );
    assert_ne!(r1.is_ok(), r2.is_ok());
}

#[tokio::test]
async fn added_device_can_veto_reidentification_and_blocks_new_ticket() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let second = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let device = DeviceId::from_bytes([3; 16]);
    let cert = Signed::sign(
        DeviceCertificate {
            device,
            principal,
            device_key: second.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::Device(human.certificate.statement.device),
            issued_at: f.clock.now(),
        },
        &key,
    )
    .unwrap();
    let proof = Signed::sign(
        DeviceAdmissionProof {
            certificate_digest: tagged_digest("ratatoskr.authority.device-certificate", &cert)
                .unwrap(),
        },
        &second,
    )
    .unwrap();
    a.add_device(cert, proof).await.unwrap();
    let plan = f.plan(4, PrincipalKind::Human);
    let (ticket, notice) = a
        .reidentify(
            f.command(Reidentification {
                old: principal,
                replacement: plan,
                procedure_evidence: [1; 32],
            }),
            &mut f.rng,
        )
        .await
        .unwrap();
    a.veto_reissue(
        Signed::sign(
            ReissueVeto {
                old: principal,
                new: notice.new,
                device,
            },
            &second,
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(a.reissue_notice(notice.new).await.unwrap().unwrap().vetoed);
    let newkey = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let proof = rtk_identity::EnrollmentProof::sign(
        &ticket.ticket,
        &ticket.token,
        DeviceId::from_bytes([4; 16]),
        &newkey,
    )
    .unwrap();
    assert!(
        a.enroll(ticket.ticket.id, ticket.token, proof, None)
            .await
            .is_err()
    );
}
