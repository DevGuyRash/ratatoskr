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
    let (sponsor, _) = f.enroll(&a, 12, PrincipalKind::Human).await;
    let requester = sponsor.credential.statement.principal_id;
    let plan = f.plan(2, PrincipalKind::Agent);
    let mut first = SeededRng::from_u64(33);
    let mut copy = SeededRng::from_u64(33);
    let code = a
        .begin_device_code(
            crate::support::requester(requester),
            plan.principal,
            &mut first,
        )
        .await
        .unwrap();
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
    a.manage_handle(f.command(HandleAction::Issue {
        principal,
        handle: "survivor@example.org".into(),
    }))
    .await
    .unwrap();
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
    let attack_plan = f.plan(4, PrincipalKind::Agent);
    let stolen = a
        .issue_parent_ticket(
            Signed::sign(
                ParentTicketRequest {
                    parent: principal,
                    device: human.certificate.statement.device,
                    nonce: [50; 16],
                    expiry: f.clock.now().saturating_add(DurationMs::from_hours(1)),
                    request: IssueTicket {
                        admitting_device: None,
                        plan: attack_plan.clone(),
                        mode: rtk_identity::EnrollmentMode::AgentTicket,
                        lifetime: DurationMs::from_hours(1),
                    },
                },
                &key,
            )
            .unwrap(),
            &mut f.rng,
        )
        .await
        .unwrap();
    let (ticket, notice) = a
        .reidentify(f.command(f.reidentification(principal, plan)), &mut f.rng)
        .await
        .unwrap();
    assert_eq!(
        a.begin_device_code(
            crate::support::requester(principal),
            attack_plan.principal,
            &mut f.rng
        )
        .await
        .err()
        .unwrap()
        .outcome(),
        Outcome::PolicyDenied
    );
    let impostor = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let rogue = DeviceId::from_bytes([6; 16]);
    let proof =
        rtk_identity::EnrollmentProof::sign(&stolen.ticket, &stolen.token, rogue, &impostor)
            .unwrap();
    let cert = Signed::sign(
        DeviceCertificate {
            device: rogue,
            principal: notice.new,
            device_key: impostor.verifying_key(),
            client_class: attack_plan.client_class,
            key_custody: attack_plan.key_custody,
            admitted_by: Admitter::Device(human.certificate.statement.device),
            issued_at: f.clock.now(),
        },
        &key,
    )
    .unwrap();
    assert_eq!(
        a.enroll(stolen.ticket.id, stolen.token, proof, Some(cert))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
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
    let challenge = b"survived";
    let signature = second
        .sign(DEVICE_AUTHENTICATION, &challenge.as_slice())
        .unwrap();
    assert_eq!(
        a.authenticate_device(device, challenge, &signature)
            .await
            .unwrap(),
        principal
    );
    assert_eq!(
        a.resolve_handle(principal, "survivor@example.org")
            .await
            .unwrap(),
        rtk_authority::Resolution::Principal(principal)
    );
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

#[tokio::test]
async fn recovery_veto_preserves_identity_and_requires_procedure_attestations() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, _) = f.enroll(&a, 7, PrincipalKind::Human).await;
    let old = human.credential.statement.principal_id;
    let plan = f.plan(8, PrincipalKind::Human);
    let mut request = f.reidentification(old, plan);
    let evidence = std::mem::take(&mut request.procedure_evidence);
    assert_eq!(
        a.reidentify(f.command(request.clone()), &mut f.rng)
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    request.procedure_evidence = evidence;
    let (_, notice) = a.reidentify(f.command(request), &mut f.rng).await.unwrap();
    let value = RecoveryReissueVeto {
        old,
        new: notice.new,
    };
    let signature = f.recovery[&old].sign(&value).unwrap();
    a.veto_reissue_by_recovery(Signed {
        statement: value,
        signature,
    })
    .await
    .unwrap();
    assert!(!a.principal(old).await.unwrap().revoked);
    f.clock.advance(DurationMs::from_hours(72));
    assert_eq!(
        a.finalize_reissue(notice.new).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
}

#[tokio::test]
async fn read_quotas_do_not_contend_with_revocation_and_feed_is_private() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, _) = f.enroll(&a, 30, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let (sponsor, _) = f.enroll(&a, 32, PrincipalKind::Human).await;
    let requester = sponsor.credential.statement.principal_id;
    let start = a.journal_head().await.unwrap();
    let unknown = SigningKey::generate(&mut f.rng, KeyClass::Broker);
    let mut request = f.feed_request(1, 128).statement;
    request.reader = unknown.verifying_key();
    assert_eq!(
        a.authority_feed(Signed::sign(request, &unknown).unwrap())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let command = f.command(Revoke {
        id: RevocationId::from_bytes([31; 16]),
        target: RevocationTarget::Device {
            principal,
            device: human.certificate.statement.device,
        },
        compromised_since: None,
    });
    let (revoked, reads) = tokio::join!(a.revoke(command), async {
        for _ in 0..60 {
            a.resolve_handle(principal, "unknown@example.org")
                .await
                .unwrap();
        }
        a.resolve_handle(principal, "unknown@example.org")
            .await
            .unwrap_err()
            .outcome()
    });
    revoked.unwrap();
    assert_eq!(reads, Outcome::Overloaded);
    assert_eq!(a.journal_head().await.unwrap().position, start.position + 1);
    let before_codes = a.journal_head().await.unwrap();
    for i in 0..5 {
        a.begin_device_code(
            crate::support::requester(requester),
            PrincipalId::from_bytes([40 + i; 16]),
            &mut f.rng,
        )
        .await
        .unwrap();
    }
    assert_eq!(
        a.begin_device_code(
            crate::support::requester(requester),
            PrincipalId::from_bytes([49; 16]),
            &mut f.rng
        )
        .await
        .err()
        .unwrap()
        .outcome(),
        Outcome::Overloaded
    );
    assert_eq!(a.journal_head().await.unwrap(), before_codes);
}

#[tokio::test]
async fn device_removal_requires_the_principals_live_device() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, key) = f.enroll(&a, 70, PrincipalKind::Human).await;
    let (other, other_key) = f.enroll(&a, 71, PrincipalKind::Human).await;
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal: human.credential.statement.principal_id,
        device: human.certificate.statement.device,
        removed_at: f.clock.now(),
    };
    assert_eq!(
        a.remove_device(
            other.certificate.statement.device,
            Signed::sign(removal.clone(), &other_key).unwrap()
        )
        .await
        .unwrap_err()
        .outcome(),
        Outcome::PolicyDenied
    );
    a.remove_device(removal.device, Signed::sign(removal.clone(), &key).unwrap())
        .await
        .unwrap();
    let recovery_removal = rtk_identity::DeviceSetRecoveryRemoval {
        role: None,
        principal: other.credential.statement.principal_id,
        device: other.certificate.statement.device,
        removed_at: f.clock.now(),
    };
    let signature = f.recovery[&recovery_removal.principal]
        .sign(&recovery_removal)
        .unwrap();
    a.remove_device_by_recovery(Signed {
        statement: recovery_removal,
        signature,
    })
    .await
    .unwrap();
    let challenge = b"removed";
    let signature = key
        .sign(DEVICE_AUTHENTICATION, &challenge.as_slice())
        .unwrap();
    assert_eq!(
        a.authenticate_device(removal.device, challenge, &signature)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
}

#[tokio::test]
async fn restored_local_journal_and_missing_suffix_fail_closed_with_cursor_access() {
    let mut f = Fixture::new();
    let p = Arc::new(SqlitePrimaryStore::in_memory().unwrap());
    let j = Arc::new(SqliteJournalStore::in_memory().unwrap());
    let a = f.open(p.clone(), j.clone()).await;
    let (human, _) = f.enroll(&a, 72, PrincipalKind::Human).await;
    let head = a.journal_head().await.unwrap();
    assert!(!a.is_fail_closed());
    assert!(
        matches!(a.restore_status(), rtk_store::RestoreDecision::FailClosed { failures, .. } if failures.contains(&(rtk_store::JournalKind::Authority, rtk_store::RestoreFailure::LocalOnly)))
    );
    drop(a);
    let restored = f.open_mode(p.clone(), j, true, Some(head)).await;
    assert!(restored.is_fail_closed());
    assert_eq!(
        restored
            .principal(human.credential.statement.principal_id)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::JournalUnavailable
    );
    let plan = f.plan(73, PrincipalKind::Human);
    assert_eq!(
        restored
            .issue_ticket(
                f.command(IssueTicket {
                    admitting_device: None,
                    plan,
                    mode: rtk_identity::EnrollmentMode::HumanFirstDevice,
                    lifetime: DurationMs::from_hours(1)
                }),
                &mut f.rng
            )
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::JournalUnavailable
    );
    assert!(
        restored
            .authority_feed(f.feed_request(1, 128))
            .await
            .unwrap()
            .next_cursor
            > 1
    );
    drop(restored);
    let missing = f
        .open_mode(
            p,
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
            false,
            Some(head),
        )
        .await;
    assert!(missing.is_fail_closed());
    assert_eq!(
        missing.kt_checkpoint().await.unwrap_err().outcome(),
        Outcome::JournalUnavailable
    );
}
