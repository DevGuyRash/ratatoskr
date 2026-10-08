mod support;
use rtk_authority::*;
use rtk_crypto::{KeyClass, MemoryKeyStore, SigningKey};
use rtk_env::Clock;
use rtk_identity::{EnrollmentMode, EnrollmentProof};
use rtk_proto::*;
use rtk_store::{JournalApplier, JournalStore, SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;

async fn enrollment<P: JournalApplier, J: JournalStore>(p: Arc<P>, j: Arc<J>) {
    let mut f = Fixture::new();
    let a = f.open(p.clone(), j.clone()).await;
    let (human, human_key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let plan = f.plan(3, PrincipalKind::Agent);
    let code = a.begin_device_code(plan.clone(), &mut f.rng).await.unwrap();
    let agent = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let proof = EnrollmentProof::sign(
        &code.ticket,
        &code.token,
        DeviceId::from_bytes([3; 16]),
        &agent,
    )
    .unwrap();
    a.prove_device_code(code.ticket.id, code.token, proof)
        .await
        .unwrap();
    let proposal = a
        .device_code_proposal(
            Signed::sign(
                CodeSelection {
                    code: code.user_code,
                    approver: human.certificate.statement.device,
                    expiry: f
                        .clock
                        .now()
                        .saturating_add(DurationMs::from_millis(60_000)),
                },
                &human_key,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    let err = a
        .approve_device_code(code.ticket.id, None, None)
        .await
        .unwrap_err();
    assert_eq!(err.outcome(), Outcome::CeremonyRequired);
    let decision: DeviceCodeDecision = rtk_codec::from_slice(&proposal.decision).unwrap();
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: proposal.class,
            decision: CeremonyDecision::Confirm,
            rendered: rendered_digest(&proposal, &decision.render().unwrap()).unwrap(),
            channel: CeremonyChannel::SeparateDevice,
            device: human.certificate.statement.device,
            confirmed_at: f.clock.now(),
        },
        &human_key,
    )
    .unwrap();
    let signed = Signed::sign(decision.certificate.clone(), &human_key).unwrap();
    let result = a
        .approve_device_code(code.ticket.id, Some(confirmation), Some(signed))
        .await
        .unwrap();
    result
        .certificate
        .verify(&human_key.verifying_key())
        .unwrap();
    assert_eq!(result.credential.statement.principal_id, plan.principal);
    let polled = a
        .poll_device_code(
            Signed::sign(
                DeviceCodePoll {
                    ticket: code.ticket.id,
                },
                &agent,
            )
            .unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result, polled);
    assert!(matches!(
        a.kt_lookup(rtk_kt::LookupIdentifier::Principal(plan.principal))
            .await
            .unwrap(),
        rtk_kt::LookupResult::Found(_)
    ));
    let (managed, _) = f.enroll(&a, 4, PrincipalKind::Agent).await;
    assert_eq!(
        managed.admitted_by_label.as_deref(),
        Some("admitted by example.org enrollment")
    );
    drop(a);
    let restarted = f.open(p, j).await;
    assert_eq!(
        restarted
            .principal(plan.principal)
            .await
            .unwrap()
            .enrollment,
        result
    );
}
#[tokio::test]
async fn sqlite_ticket_device_code_org_enrollment_restart() {
    enrollment(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
    )
    .await;
}
#[tokio::test]
async fn postgres_ticket_device_code_org_enrollment_restart() {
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
    enrollment(p, j).await;
}
#[tokio::test]
async fn expired_ticket_wrong_proof_and_duplicate_device_are_refused() {
    let mut f = Fixture::new();
    let a: Authority<_, _, MemoryKeyStore> = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let plan = f.plan(9, PrincipalKind::Agent);
    let command = f.command(IssueTicket {
        plan,
        mode: EnrollmentMode::OrgManaged,
        lifetime: DurationMs::from_millis(1),
    });
    let issued = a.issue_ticket(command, &mut f.rng).await.unwrap();
    let key = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let proof = EnrollmentProof::sign(
        &issued.ticket,
        &issued.token,
        DeviceId::from_bytes([9; 16]),
        &key,
    )
    .unwrap();
    f.clock.advance(DurationMs::from_millis(1));
    assert_eq!(
        a.enroll(issued.ticket.id, issued.token, proof, None)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
}

#[tokio::test]
async fn root_authorized_rotation_fences_old_service_configuration() {
    let mut f=Fixture::new();let p=Arc::new(SqlitePrimaryStore::in_memory().unwrap());let j=Arc::new(SqliteJournalStore::in_memory().unwrap());
    let old=f.open(p.clone(),j.clone()).await;
    let next=SigningKey::generate(&mut f.rng,KeyClass::IdentityAuthority);
    rtk_crypto::KeyStore::put_signing_key(f.keys.as_ref(),"authority",&next).unwrap();
    let mut config=f.config.statement.clone();config.version+=1;
    config.authority=rtk_identity::IdentityAuthorityKeyCertificate::sign(config.org,next.verifying_key(),f.clock.now(),f.clock.now().saturating_add(DurationMs::from_days(365)),&f.root_signer).unwrap();
    f.config=Signed::sign(config,&f.root_signer).unwrap();
    let current=f.open(p,j).await;
    let plan=f.plan(6,PrincipalKind::Agent);let command=f.command(IssueTicket {plan,mode:EnrollmentMode::OrgManaged,lifetime:DurationMs::from_hours(1)});
    let error=old.issue_ticket(command.clone(),&mut f.rng).await.err().unwrap();assert_eq!(error.outcome(),Outcome::PolicyInputStale);
    current.issue_ticket(command,&mut f.rng).await.unwrap();
}
