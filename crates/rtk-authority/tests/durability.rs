mod support;
use rtk_authority::*;
use rtk_crypto::*;
use rtk_env::Clock;
use rtk_proto::*;
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;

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
