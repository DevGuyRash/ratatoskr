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

#[tokio::test]
async fn human_ticket_refuses_operator_controller_and_recovery_keys() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let mut plan = f.plan(42, PrincipalKind::Human);
    plan.recovery_key =
        Some(SigningKey::generate(&mut f.rng, KeyClass::RecoverySigner).verifying_key());
    let result = a
        .issue_ticket(
            f.command(IssueTicket {
                admitting_device: None,
                plan,
                mode: EnrollmentMode::HumanFirstDevice,
                lifetime: DurationMs::from_hours(1),
            }),
            &mut f.rng,
        )
        .await;
    assert!(matches!(result, Err(Error::Refused(Outcome::PolicyDenied))));
}

#[tokio::test]
async fn org_managed_ticket_requires_the_provisioned_three_key_set() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let mut plan = f.plan(55, PrincipalKind::Agent);
    let (operator, _) = f.enroll(&a, 54, PrincipalKind::Human).await;
    assert_eq!(
        a.provision_approval_key(
            f.command(ProvisionApprovalKey {
                principal: plan.principal,
                accountable_operator: operator.credential.statement.principal_id,
                operator_separation: ControllerSeparation::Cc3,
                keys_on_agent_host: false,
            }),
            &mut f.rng
        )
        .await
        .unwrap_err()
        .outcome(),
        Outcome::SeparationRequired
    );
    plan.controllers = Some(
        ControllerSet::new(
            1,
            vec![KeyMaterial::Ed25519(
                SigningKey::generate(&mut f.rng, KeyClass::Controller).verifying_key(),
            )],
            1,
            1,
        )
        .unwrap(),
    );
    assert!(
        a.issue_ticket(
            f.command(IssueTicket {
                admitting_device: None,
                plan,
                mode: EnrollmentMode::OrgManaged,
                lifetime: DurationMs::from_hours(1)
            }),
            &mut f.rng
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn operator_ticket_is_bound_to_its_named_admitting_device() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (named, _) = f.enroll(&a, 60, PrincipalKind::Human).await;
    let (other, other_key) = f.enroll(&a, 61, PrincipalKind::Human).await;
    let plan = f.plan(62, PrincipalKind::Agent);
    let issued = a
        .issue_ticket(
            f.command(IssueTicket {
                admitting_device: Some(named.certificate.statement.device),
                plan: plan.clone(),
                mode: EnrollmentMode::AgentTicket,
                lifetime: DurationMs::from_hours(1),
            }),
            &mut f.rng,
        )
        .await
        .unwrap();
    let device = DeviceId::from_bytes([62; 16]);
    let key = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let proof = EnrollmentProof::sign(&issued.ticket, &issued.token, device, &key).unwrap();
    let cert = Signed::sign(
        DeviceCertificate {
            principal: plan.principal,
            device,
            device_key: key.verifying_key(),
            client_class: plan.client_class,
            key_custody: plan.key_custody,
            admitted_by: Admitter::Device(other.certificate.statement.device),
            issued_at: f.clock.now(),
        },
        &other_key,
    )
    .unwrap();
    assert_eq!(
        a.enroll(issued.ticket.id, issued.token, proof, Some(cert))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
}

#[tokio::test]
async fn human_keys_are_bound_to_device_proof_and_ceremony() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let plan = f.plan(43, PrincipalKind::Human);
    let issued = a
        .issue_ticket(
            f.command(IssueTicket {
                admitting_device: None,
                plan: plan.clone(),
                mode: EnrollmentMode::HumanFirstDevice,
                lifetime: DurationMs::from_hours(1),
            }),
            &mut rtk_crypto::SeededRng::from_u64(44),
        )
        .await
        .unwrap();
    let token = || {
        rtk_identity::EnrollmentTicket::issue(
            rtk_identity::TicketIssuer::Org(f.config.statement.org),
            f.config.statement.org,
            Some(plan.principal),
            EnrollmentMode::HumanFirstDevice,
            f.clock.now(),
            DurationMs::from_hours(1),
            &mut rtk_crypto::SeededRng::from_u64(44),
        )
        .unwrap()
        .1
    };
    let second_token = token();
    let third_token = token();
    let key = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let device = DeviceId::from_bytes([43; 16]);
    let proof = EnrollmentProof::sign(&issued.ticket, &issued.token, device, &key).unwrap();
    let cert = Signed::sign(
        DeviceCertificate {
            device,
            principal: plan.principal,
            device_key: key.verifying_key(),
            client_class: plan.client_class,
            key_custody: plan.key_custody,
            admitted_by: Admitter::Device(device),
            issued_at: f.clock.now(),
        },
        &key,
    )
    .unwrap();
    let (submission, confirmation) = f.human_submission(&issued.ticket, cert, &key, None);
    let rendered = submission.statement.render();
    assert!(rendered.contains("client native, custody principal-held"));
    let device_hex: String = key
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(rendered.contains(&format!("(key {device_hex})")));
    assert!(rendered.contains("Recovery codes are bearer secrets and can be phished."));
    let mut forged = submission.clone();
    forged.statement.recovery_key =
        SigningKey::generate(&mut f.rng, KeyClass::RecoverySigner).verifying_key();
    assert!(
        a.enroll_human(
            issued.token,
            proof.clone(),
            forged.clone(),
            confirmation.clone()
        )
        .await
        .is_err()
    );
    // Even a re-signed device submission must retain the user's exact confirmation.
    forged = Signed::sign(forged.statement, &key).unwrap();
    assert_eq!(
        a.enroll_human(second_token, proof.clone(), forged, confirmation.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CeremonyRequired
    );
    let result = a
        .enroll_human(third_token, proof, submission.clone(), confirmation)
        .await
        .unwrap();
    assert_eq!(
        a.principal(plan.principal).await.unwrap().recovery_key,
        Some(submission.statement.recovery_key)
    );
    let set = result.credential.statement.controller_set.unwrap();
    assert_eq!(
        set.keys(),
        &[
            KeyMaterial::Ed25519(submission.statement.working_controller),
            KeyMaterial::Ed25519(submission.statement.recovery_controller)
        ]
    );
    assert_eq!(set.change_threshold(), 2);
    let plan = f.plan(43, PrincipalKind::Human);
    let duplicate = a
        .issue_ticket(
            f.command(IssueTicket {
                admitting_device: None,
                plan,
                mode: EnrollmentMode::HumanFirstDevice,
                lifetime: DurationMs::from_hours(1),
            }),
            &mut f.rng,
        )
        .await
        .unwrap();
    let next = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let device = DeviceId::from_bytes([44; 16]);
    let proof = EnrollmentProof::sign(&duplicate.ticket, &duplicate.token, device, &next).unwrap();
    let mut cert = submission.statement.certificate.statement;
    cert.device = device;
    cert.device_key = next.verifying_key();
    cert.admitted_by = Admitter::Device(device);
    let cert = Signed::sign(cert, &next).unwrap();
    let (submission, confirmation) = f.human_submission(&duplicate.ticket, cert, &next, None);
    assert_eq!(
        a.enroll_human(duplicate.token, proof, submission, confirmation)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
}

async fn enrollment<P: JournalApplier, J: JournalStore>(p: Arc<P>, j: Arc<J>) {
    let mut f = Fixture::new();
    let a = f.open(p.clone(), j.clone()).await;
    let (human, human_key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let plan = f.plan(3, PrincipalKind::Agent);
    let before_code = a.journal_head().await.unwrap();
    let code = a
        .begin_device_code(
            crate::support::requester(human.credential.statement.principal_id),
            plan.principal,
            &mut f.rng,
        )
        .await
        .unwrap();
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
                    code_digest: rtk_crypto::sha256(code.user_code.as_bytes()),
                    plan: plan.clone(),
                    approver: human.certificate.statement.device,
                    expiry: f
                        .clock
                        .now()
                        .saturating_add(DEVICE_CODE_LIFETIME)
                        .saturating_add(DurationMs::from_millis(500)),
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
    assert_eq!(decision.plan, plan);
    assert!(decision.render().unwrap().contains("controllers"));
    assert!(decision.render().unwrap().contains("credential_expiry"));
    assert_eq!(a.journal_head().await.unwrap(), before_code);
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: proposal.class,
            decision: CeremonyDecision::Confirm,
            rendered: rendered_digest(&proposal, &decision.render().unwrap()).unwrap(),
            channel: CeremonyChannel::SeparateDevice,
            device: human.certificate.statement.device,
            // The person saw the proposal on a clock behind the authority.
            confirmed_at: proposal
                .created_at
                .checked_sub(DurationMs::from_millis(500))
                .unwrap(),
        },
        &human_key,
    )
    .unwrap();
    let signed = Signed::sign(decision.certificate.clone(), &human_key).unwrap();
    let future_confirmation = Signed::sign(
        CeremonyConfirmation {
            confirmed_at: f
                .clock
                .now()
                .saturating_add(DurationMs::from_millis(60_001)),
            ..confirmation.statement.clone()
        },
        &human_key,
    )
    .unwrap();
    assert_eq!(
        a.approve_device_code(
            code.ticket.id,
            Some(future_confirmation),
            Some(signed.clone())
        )
        .await
        .unwrap_err()
        .outcome(),
        Outcome::CeremonyRequired
    );
    assert_eq!(a.journal_head().await.unwrap(), before_code);

    let result = a
        .approve_device_code(code.ticket.id, Some(confirmation), Some(signed))
        .await
        .unwrap();
    result
        .certificate
        .verify(&human_key.verifying_key())
        .unwrap();
    assert_eq!(result.credential.statement.principal_id, plan.principal);
    assert_eq!(result.credential.statement.controller_set, plan.controllers);
    // Approval retains the live rendezvous slot until expiry, even though requester
    // quota metadata is not serialized into durable polling results.
    let requester = human.credential.statement.principal_id;
    for _ in 0..4 {
        a.begin_device_code(
            crate::support::requester(requester),
            plan.principal,
            &mut f.rng,
        )
        .await
        .unwrap();
    }
    f.clock.advance(DurationMs::from_millis(60_000));
    assert_eq!(
        a.begin_device_code(
            crate::support::requester(requester),
            plan.principal,
            &mut f.rng
        )
        .await
        .err()
        .unwrap()
        .outcome(),
        Outcome::Overloaded
    );
    f.clock.advance(DEVICE_CODE_LIFETIME);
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
    let rtk_kt::LookupResult::Found(found) = a
        .kt_lookup(rtk_kt::LookupIdentifier::Principal(plan.principal))
        .await
        .unwrap()
    else {
        panic!("missing principal")
    };
    let (vrf, log) = a.kt_verification_keys();
    assert_eq!(
        rtk_kt::verify_lookup(&found, vrf).unwrap().principal,
        plan.principal
    );
    a.kt_checkpoint()
        .await
        .unwrap()
        .unwrap()
        .verify_log_signature(&log)
        .unwrap();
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
async fn expired_enrollment_ticket_is_refused() {
    let mut f = Fixture::new();
    let a: Authority<_, _, MemoryKeyStore> = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let plan = f.org_plan(&a, 9).await;
    let command = f.command(IssueTicket {
        admitting_device: None,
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
async fn wrong_possession_proof_does_not_consume_ticket_and_replay_is_refused() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let plan = f.org_plan(&a, 7).await;
    let principal = plan.principal;
    let issued = a
        .issue_ticket(
            f.command(IssueTicket {
                admitting_device: None,
                plan,
                mode: EnrollmentMode::OrgManaged,
                lifetime: DurationMs::from_hours(1),
            }),
            &mut rtk_crypto::SeededRng::from_u64(441),
        )
        .await
        .unwrap();
    // Repeat the deterministic issuer RNG to model retransmission of the same bearer token.
    let token = || {
        rtk_identity::EnrollmentTicket::issue(
            rtk_identity::TicketIssuer::Org(f.config.statement.org),
            f.config.statement.org,
            Some(principal),
            EnrollmentMode::OrgManaged,
            f.clock.now(),
            DurationMs::from_hours(1),
            &mut rtk_crypto::SeededRng::from_u64(441),
        )
        .unwrap()
        .1
    };
    let key = SigningKey::generate(&mut rtk_crypto::SeededRng::from_u64(80), KeyClass::Device);
    let device = DeviceId::from_bytes([7; 16]);
    let proof = EnrollmentProof::sign(&issued.ticket, &issued.token, device, &key).unwrap();
    let mut forged = proof.clone();
    forged.device_key =
        SigningKey::generate(&mut rtk_crypto::SeededRng::from_u64(81), KeyClass::Device)
            .verifying_key();
    assert!(
        a.enroll(issued.ticket.id, issued.token, forged, None)
            .await
            .is_err()
    );
    a.enroll(issued.ticket.id, token(), proof.clone(), None)
        .await
        .unwrap();
    assert_eq!(
        a.enroll(issued.ticket.id, token(), proof, None)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
}

#[tokio::test]
async fn root_authorized_rotation_fences_old_service_configuration() {
    let mut f = Fixture::new();
    let p = Arc::new(SqlitePrimaryStore::in_memory().unwrap());
    let j = Arc::new(SqliteJournalStore::in_memory().unwrap());
    let old = f.open(p.clone(), j.clone()).await;
    let old_reader = f.feed_request(1, 128);
    let next = SigningKey::generate(&mut f.rng, KeyClass::IdentityAuthority);
    rtk_crypto::KeyStore::put_signing_key(f.keys.as_ref(), "authority", &next).unwrap();
    let mut config = f.config.statement.clone();
    config.version += 1;
    f.feed_reader = SigningKey::generate(&mut f.rng, KeyClass::Broker);
    config.feed_readers = vec![f.feed_reader.verifying_key()];
    config.authority = rtk_identity::IdentityAuthorityKeyCertificate::sign(
        config.org,
        next.verifying_key(),
        f.clock.now(),
        f.clock.now().saturating_add(DurationMs::from_days(365)),
        &f.root_signer,
    )
    .unwrap();
    f.config = Signed::sign(config, &f.root_signer).unwrap();
    let current = f.open(p, j).await;
    assert_eq!(
        old.authority_feed(old_reader.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    assert_eq!(
        current
            .authority_feed(old_reader)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    current
        .authority_feed(f.feed_request(1, 128))
        .await
        .unwrap();
    let plan = f.org_plan(&current, 6).await;
    let command = f.command(IssueTicket {
        admitting_device: None,
        plan,
        mode: EnrollmentMode::OrgManaged,
        lifetime: DurationMs::from_hours(1),
    });
    let error = old
        .issue_ticket(command.clone(), &mut f.rng)
        .await
        .err()
        .unwrap();
    assert_eq!(error.outcome(), Outcome::PolicyInputStale);
    current.issue_ticket(command, &mut f.rng).await.unwrap();
}

#[tokio::test]
async fn parent_ticket_requires_parent_admission_and_new_key_possession() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (parent, parent_key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let (other, _) = f.enroll(&a, 4, PrincipalKind::Human).await;
    let plan = f.plan(3, PrincipalKind::Agent);
    let request = Signed::sign(
        ParentTicketRequest {
            parent: parent.credential.statement.principal_id,
            device: parent.certificate.statement.device,
            nonce: [1; 16],
            expiry: f
                .clock
                .now()
                .saturating_add(DurationMs::from_millis(60_000)),
            request: IssueTicket {
                admitting_device: None,
                plan: plan.clone(),
                mode: EnrollmentMode::AgentTicket,
                lifetime: DurationMs::from_hours(1),
            },
        },
        &parent_key,
    )
    .unwrap();
    let ticket = a
        .issue_parent_ticket(request.clone(), &mut f.rng)
        .await
        .unwrap();
    let mut wrong_parent = request.statement.clone();
    wrong_parent.parent = other.credential.statement.principal_id;
    wrong_parent.nonce = [2; 16];
    let error = a
        .issue_parent_ticket(Signed::sign(wrong_parent, &parent_key).unwrap(), &mut f.rng)
        .await
        .err()
        .unwrap();
    assert_eq!(error.outcome(), Outcome::PolicyDenied);
    assert!(a.issue_parent_ticket(request, &mut f.rng).await.is_err());
    let device = DeviceId::from_bytes([3; 16]);
    let dk = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let proof = EnrollmentProof::sign(&ticket.ticket, &ticket.token, device, &dk).unwrap();
    let cert = Signed::sign(
        DeviceCertificate {
            device,
            principal: plan.principal,
            device_key: dk.verifying_key(),
            client_class: plan.client_class,
            key_custody: plan.key_custody,
            admitted_by: Admitter::Device(parent.certificate.statement.device),
            issued_at: f.clock.now(),
        },
        &parent_key,
    )
    .unwrap();
    let result = a
        .enroll(ticket.ticket.id, ticket.token, proof, Some(cert))
        .await
        .unwrap();
    result
        .certificate
        .verify(&parent_key.verifying_key())
        .unwrap();
}

/// §4.2, §4.7: a ticket for an agent ends with the device that asked for it. Until somebody uses it,
/// the member it is for and the operator read that it is open and withdraw it. Nobody else does.
#[tokio::test]
async fn an_open_ticket_for_an_agent_is_read_and_withdrawn_and_ends_with_its_device() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (parent, parent_key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let (other, other_key) = f.enroll(&a, 4, PrincipalKind::Human).await;
    let id = parent.credential.statement.principal_id;
    let mut tickets = Vec::new();
    for n in [31, 32, 33] {
        let plan = f.plan(n, PrincipalKind::Agent);
        let request = ParentTicketRequest {
            parent: id,
            device: parent.certificate.statement.device,
            nonce: [n; 16],
            expiry: f.clock.now().saturating_add(DurationMs::from_mins(1)),
            request: IssueTicket {
                admitting_device: None,
                plan,
                mode: EnrollmentMode::AgentTicket,
                lifetime: DurationMs::from_hours(1),
            },
        };
        let request = Signed::sign(request, &parent_key).unwrap();
        tickets.push(a.issue_parent_ticket(request, &mut f.rng).await.unwrap());
    }
    let [by_member, by_operator, by_device] = [0, 1, 2].map(|at: usize| tickets[at].ticket.id);
    let asks = |who: &EnrollmentResult, key: &SigningKey, withdraw| {
        let request = rtk_identity::OpenTicketsRequest {
            parent: who.credential.statement.principal_id,
            device: who.certificate.statement.device,
            withdraw,
            asked_at: f.clock.now(),
        };
        Signed::sign(request, key).unwrap()
    };
    let ids = |answer: &rtk_identity::OpenTickets| -> Vec<_> {
        answer.open.iter().map(|ticket| ticket.id).collect()
    };

    let answer = a.member_tickets(asks(&parent, &parent_key, None)).await;
    let answer = answer.unwrap();
    assert_eq!(ids(&answer), [by_member, by_operator, by_device]);
    assert!(answer.open.iter().all(|ticket| ticket.stands));
    let stranger = a.member_tickets(asks(&other, &other_key, None)).await;
    assert!(stranger.unwrap().open.is_empty());
    let refused = a
        .member_tickets(asks(&other, &other_key, Some(by_member)))
        .await;
    assert!(refused.is_err());
    let forged = a.member_tickets(asks(&parent, &other_key, None)).await;
    assert!(forged.is_err());
    let answer = a
        .member_tickets(asks(&parent, &parent_key, Some(by_member)))
        .await;
    assert_eq!(ids(&answer.unwrap()), [by_operator, by_device]);

    let withdraw = f.command(TicketAction::Withdraw(by_operator));
    let answer = a.operate_tickets(withdraw).await.unwrap();
    assert_eq!(ids(&answer), [by_device]);
    assert_eq!(answer.open[0].parent, Some(id));

    let revoke = f.command(Revoke {
        id: RevocationId::from_bytes([41; 16]),
        target: RevocationTarget::Device {
            principal: id,
            device: parent.certificate.statement.device,
        },
        compromised_since: None,
    });
    a.revoke(revoke).await.unwrap();
    let list = f.command(TicketAction::List);
    let answer = a.operate_tickets(list).await.unwrap();
    assert_eq!(ids(&answer), [by_device]);
    assert!(!answer.open[0].stands);

    for (n, issued) in (51_u8..).zip(tickets) {
        let device = DeviceId::from_bytes([n; 16]);
        let key = SigningKey::generate(&mut f.rng, KeyClass::Device);
        let proof = EnrollmentProof::sign(&issued.ticket, &issued.token, device, &key).unwrap();
        let certificate = DeviceCertificate {
            device,
            principal: issued.ticket.principal.unwrap(),
            device_key: key.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::Device(parent.certificate.statement.device),
            issued_at: f.clock.now(),
        };
        let certificate = Signed::sign(certificate, &parent_key).unwrap();
        let used = a
            .enroll(issued.ticket.id, issued.token, proof, Some(certificate))
            .await;
        assert!(used.is_err());
    }
}

#[tokio::test]
async fn device_code_pending_capacity_is_per_authenticated_requester() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (attacker, _) = f.enroll(&a, 10, PrincipalKind::Human).await;
    let attacker = attacker.credential.statement.principal_id;
    let (human, key) = f.enroll(&a, 11, PrincipalKind::Human).await;
    let challenge = b"broker session challenge".as_slice();
    let signature = key.sign(DEVICE_AUTHENTICATION, &challenge).unwrap();
    let requester = a
        .authenticate_device(human.certificate.statement.device, challenge, &signature)
        .await
        .unwrap();
    let before = a.journal_head().await.unwrap();
    for n in 0..256u16 {
        let mut target = [0xAB; 16];
        target[..2].copy_from_slice(&n.to_be_bytes());
        let result = a
            .begin_device_code(
                crate::support::requester(attacker),
                PrincipalId::from_bytes(target),
                &mut f.rng,
            )
            .await;
        if n < 5 {
            result.unwrap();
        } else {
            assert_eq!(result.err().unwrap().outcome(), Outcome::Overloaded);
        }
    }
    let target = PrincipalId::from_bytes([42; 16]);
    a.begin_device_code(crate::support::requester(requester), target, &mut f.rng)
        .await
        .unwrap();
    f.clock.advance(DurationMs::from_millis(540_000));
    // The attacker's five pending slots survive the rate window, but affect only it.
    assert_eq!(
        a.begin_device_code(crate::support::requester(attacker), target, &mut f.rng)
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::Overloaded
    );
    a.begin_device_code(crate::support::requester(requester), target, &mut f.rng)
        .await
        .unwrap();
    f.clock.advance(DurationMs::from_millis(60_000));
    a.begin_device_code(crate::support::requester(attacker), target, &mut f.rng)
        .await
        .unwrap();
    assert_eq!(a.journal_head().await.unwrap(), before);
}

#[tokio::test]
async fn a_proved_code_cannot_add_to_an_existing_principal_or_outlive_its_deadline() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, human_key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let (existing, _) = f.enroll(&a, 3, PrincipalKind::Agent).await;
    let requester = crate::support::requester(human.credential.statement.principal_id);
    let original = a.journal_head().await.unwrap();
    for (n, expected) in [(3, Outcome::PolicyDenied), (4, Outcome::NotAdmitted)] {
        let plan = f.plan(n, PrincipalKind::Agent);
        let code = a
            .begin_device_code(requester, plan.principal, &mut f.rng)
            .await
            .unwrap();
        let agent = SigningKey::generate(&mut f.rng, KeyClass::Device);
        let proof = EnrollmentProof::sign(
            &code.ticket,
            &code.token,
            DeviceId::from_bytes([n + 10; 16]),
            &agent,
        )
        .unwrap();
        a.prove_device_code(code.ticket.id, code.token, proof)
            .await
            .unwrap();
        if n == 4 {
            f.clock.advance(DEVICE_CODE_LIFETIME);
        }
        let selection = Signed::sign(
            CodeSelection {
                code_digest: rtk_crypto::sha256(code.user_code.as_bytes()),
                plan,
                approver: human.certificate.statement.device,
                expiry: f.clock.now().saturating_add(DurationMs::from_secs(60)),
            },
            &human_key,
        )
        .unwrap();
        assert_eq!(
            a.device_code_proposal(selection)
                .await
                .unwrap_err()
                .outcome(),
            expected
        );
    }
    assert_eq!(
        a.principal(existing.credential.statement.principal_id)
            .await
            .unwrap()
            .devices,
        vec![existing.certificate]
    );
    assert_eq!(a.journal_head().await.unwrap(), original);
}
