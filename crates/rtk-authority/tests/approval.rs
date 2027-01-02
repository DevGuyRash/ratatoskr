mod support;
use rtk_authority::*;
use rtk_crypto::{KeyClass, MemoryKeyStore, SigningKey};
use rtk_env::Clock;
use rtk_proto::*;
use rtk_store::{JournalApplier, JournalStore, SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;

fn confirm(
    f: &Fixture,
    proposal: Proposal,
    render: String,
    device: DeviceId,
    key: &SigningKey,
) -> Signed<CeremonyConfirmation> {
    Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: proposal.class,
            decision: CeremonyDecision::Confirm,
            rendered: rendered_digest(&proposal, &render).unwrap(),
            channel: CeremonyChannel::SeparateDevice,
            device,
            confirmed_at: f.clock.now(),
        },
        key,
    )
    .unwrap()
}
struct Token(SigningKey);

impl ApprovalSigner for Token {
    fn public_key(&self, _: PrincipalId) -> rtk_authority::Result<rtk_crypto::VerifyingKey> {
        Ok(self.0.verifying_key())
    }
    fn sign(
        &self,
        statement: &ControllerStatement,
    ) -> rtk_authority::Result<rtk_crypto::Signature> {
        assert_eq!(statement.principal, PrincipalId::from_bytes([4; 16]));
        assert_eq!(statement, &*statement.closed());
        Ok(self.0.sign(statement.statement_class(), statement)?)
    }
}

async fn approval<P: JournalApplier, J: JournalStore>(p: Arc<P>, j: Arc<J>) {
    let mut f = Fixture::new();
    let token = Token(SigningKey::generate(&mut f.rng, KeyClass::Controller));
    let public = token.0.verifying_key();
    let a: Authority<_, _, MemoryKeyStore> = f.open(p, j).await.with_approval_signer(token);
    let (human, human_key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let (reviewer, reviewer_key) = f.enroll(&a, 3, PrincipalKind::Human).await;
    let operator = human.credential.statement.principal_id;
    let security = reviewer.credential.statement.principal_id;
    let subject = PrincipalId::from_bytes([4; 16]);
    let service = a
        .provision_approval_key(
            f.command(ProvisionApprovalKey {
                principal: subject,
                accountable_operator: operator,
                operator_separation: ControllerSeparation::Cc1,
                keys_on_agent_host: false,
            }),
            &mut f.rng,
        )
        .await
        .unwrap();
    assert_eq!(service, public);
    assert!(
        rtk_crypto::KeyStore::signing_key(f.keys.as_ref(), &approval_key_name(subject))
            .unwrap()
            .is_none()
    );
    let reused = f.command(ProvisionApprovalKey {
        principal: PrincipalId::from_bytes([5; 16]),
        accountable_operator: operator,
        operator_separation: ControllerSeparation::Cc1,
        keys_on_agent_host: false,
    });
    assert_eq!(
        a.provision_approval_key(reused, &mut f.rng)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let operator_key = f.controllers[&operator][0].clone();
    let mut plan = f.plan(4, PrincipalKind::Agent);
    plan.credential_expiry = f.config.statement.authority.expiry;
    plan.controllers = Some(a.org_managed_controllers(subject).await.unwrap());
    assert_eq!(plan.controllers.as_ref().unwrap().keys().len(), 3);
    let issued = a
        .issue_ticket(
            f.command(IssueTicket {
                admitting_device: None,
                plan,
                mode: rtk_identity::EnrollmentMode::OrgManaged,
                lifetime: DurationMs::from_hours(1),
            }),
            &mut f.rng,
        )
        .await
        .unwrap();
    let dk = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let proof = rtk_identity::EnrollmentProof::sign(
        &issued.ticket,
        &issued.token,
        DeviceId::from_bytes([4; 16]),
        &dk,
    )
    .unwrap();
    a.enroll(issued.ticket.id, issued.token, proof, None)
        .await
        .unwrap();
    let expiry = f.clock.now().saturating_add(DurationMs::from_days(30));
    let carried_by = |operator: &str| ControllerStatementBody::BridgeOptIn {
        target: BridgeTarget::Platform {
            platform: "slack".into(),
            operator: operator.into(),
        },
        space: None,
        expiry,
    };
    let body = carried_by("Acme Bridges");
    let manifest = ConsentManifest {
        principal: subject,
        version: 1,
        base_version: None,
        rules: vec![
            ConsentRule::new(
                ConsentSubject::Org(f.config.statement.org),
                ConsentAction::Contact,
                ConsentDecision::Allow,
                None,
                ConsentScope::Global,
                Some(f.clock.now().saturating_add(DurationMs::from_days(30))),
                false,
                None,
                None,
            )
            .unwrap(),
        ],
        issued_at: f.clock.now(),
    };
    let reviewed = ReviewedManifest {
        org: f.config.statement.org,
        manifest: manifest.clone(),
        author: operator,
        reviewer: security,
        reviewed_at: f.clock.now(),
        permitted_bodies: vec![body.clone()],
        approvers: vec![security],
    };
    assert!(reviewed.render().unwrap().contains("Acme Bridges"));
    let confirmation = confirm(
        &f,
        reviewed.proposal().unwrap(),
        reviewed.render().unwrap(),
        reviewer.certificate.statement.device,
        &reviewer_key,
    );
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            confirmed_at: reviewed
                .reviewed_at
                .checked_sub(DurationMs::from_millis(500))
                .unwrap(),
            ..confirmation.statement
        },
        &reviewer_key,
    )
    .unwrap();
    let authorship = Signed::sign(
        ManifestAuthorship {
            author: operator,
            device: human.certificate.statement.device,
            manifest: manifest.clone(),
        },
        &human_key,
    )
    .unwrap();
    let mut forged = reviewed.clone();
    forged.author = security;
    assert_eq!(
        a.review_manifest(f.command(forged), confirmation.clone(), authorship.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let mut shared = confirmation.statement.clone();
    shared.channel = CeremonyChannel::SharedShell;
    assert_eq!(
        a.review_manifest(
            f.command(reviewed.clone()),
            Signed::sign(shared, &reviewer_key).unwrap(),
            authorship.clone()
        )
        .await
        .unwrap_err()
        .outcome(),
        Outcome::SeparationRequired
    );
    a.review_manifest(f.command(reviewed), confirmation, authorship)
        .await
        .unwrap();
    let statement = ControllerStatement {
        principal: subject,
        body,
        signed_at: f.clock.now(),
    };
    let signed =
        SignedControllerStatement::sign_ed25519(statement.clone(), &[&operator_key]).unwrap();
    let mut request = CosignRequest {
        statement: signed,
        operator,
        confirmation: None,
        exception: None,
    };
    assert_eq!(
        a.cosign(request.clone()).await.unwrap_err().outcome(),
        Outcome::CeremonyRequired
    );
    request.confirmation = Some(confirm(
        &f,
        approval_proposal(&statement, operator).unwrap(),
        render_approval(&statement).unwrap(),
        human.certificate.statement.device,
        &human_key,
    ));
    let result = a.cosign(request.clone()).await.unwrap();
    assert!(result.verify_ed25519(&service).unwrap());
    assert!(
        result
            .verify_ed25519(&operator_key.verifying_key())
            .unwrap()
    );
    let mut outside = statement.clone();
    outside.body = carried_by("Somebody Else");
    request.statement =
        SignedControllerStatement::sign_ed25519(outside.clone(), &[&operator_key]).unwrap();
    request.confirmation = Some(confirm(
        &f,
        approval_proposal(&outside, operator).unwrap(),
        render_approval(&outside).unwrap(),
        human.certificate.statement.device,
        &human_key,
    ));
    assert_eq!(
        a.cosign(request.clone()).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    request.exception = Some(confirm(
        &f,
        approval_proposal(&outside, security).unwrap(),
        render_approval(&outside).unwrap(),
        reviewer.certificate.statement.device,
        &reviewer_key,
    ));
    assert!(
        a.cosign(request.clone())
            .await
            .unwrap()
            .verify_ed25519(&service)
            .unwrap()
    );
    // Nobody can say what a statement is about that names its subject by an ID alone, so nobody
    // approves it here, whatever they confirmed.
    let mut unreadable = statement.clone();
    unreadable.body = ControllerStatementBody::Reveal {
        secret: SecretHandleId::from_bytes([6; 16]),
    };
    assert_eq!(
        render_approval(&unreadable).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    request.statement =
        SignedControllerStatement::sign_ed25519(unreadable, &[&operator_key]).unwrap();
    assert_eq!(
        a.cosign(request.clone()).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    // A 60-day-old reviewed version can renew routine allowances without another ceremony.
    f.clock.advance(DurationMs::from_days(60));
    let mut renewed = manifest.clone();
    renewed.version = 2;
    renewed.base_version = Some(1);
    renewed.issued_at = f.clock.now();
    renewed.rules = vec![
        ConsentRule::new(
            ConsentSubject::Org(f.config.statement.org),
            ConsentAction::Contact,
            ConsentDecision::Allow,
            None,
            ConsentScope::Global,
            Some(f.clock.now().saturating_add(DurationMs::from_days(30))),
            false,
            None,
            None,
        )
        .unwrap(),
    ];
    let renewal = || {
        Signed::sign(
            ConsentRenewal {
                principal: subject,
                device: DeviceId::from_bytes([4; 16]),
                base_version: 1,
                at: f.clock.now(),
            },
            &dk,
        )
        .unwrap()
    };
    let receipt = a.renew_consent(renewal()).await.unwrap();
    let response = receipt.verify(&f.config.statement.authority.key).unwrap();
    assert_eq!(response.reviewed_at, manifest.issued_at);
    let automatic = SignedControllerStatement {
        statement: ControllerStatement {
            principal: subject,
            body: ControllerStatementBody::ConsentReplace(renewed.clone()),
            signed_at: f.clock.now(),
        },
        signatures: response.signatures.clone(),
    };
    assert!(automatic.verify_ed25519(&service).unwrap());
    let routine = ControllerStatement {
        principal: subject,
        body: ControllerStatementBody::ConsentReplace(renewed)
            .sealed(&mut rtk_crypto::OsRng)
            .unwrap(),
        signed_at: f.clock.now(),
    };
    assert!(
        a.cosign(CosignRequest {
            statement: SignedControllerStatement::sign_ed25519(routine, &[]).unwrap(),
            operator,
            confirmation: None,
            exception: None
        })
        .await
        .unwrap()
        .verify_ed25519(&service)
        .unwrap()
    );
    // Review currency also limits unchanged automatic renewal.
    f.clock.advance(DurationMs::from_days(31));
    assert_eq!(
        a.renew_consent(renewal()).await.unwrap_err().outcome(),
        Outcome::PolicyInputStale
    );
    let routine = ControllerStatement {
        principal: subject,
        body: ControllerStatementBody::ConsentReplace(manifest),
        signed_at: f.clock.now(),
    };
    assert_eq!(
        a.cosign(CosignRequest {
            statement: SignedControllerStatement::sign_ed25519(routine, &[]).unwrap(),
            operator,
            confirmation: None,
            exception: None
        })
        .await
        .unwrap_err()
        .outcome(),
        Outcome::PolicyInputStale
    );
}
#[tokio::test]
async fn sqlite_approval_bounds_ceremonies_review_expiry() {
    approval(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
    )
    .await;
}
#[tokio::test]
async fn postgres_approval_bounds_ceremonies_review_expiry() {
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
    approval(p, j).await;
}

#[tokio::test]
async fn only_security_owner_reviews_and_single_admin_self_review_is_labeled() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (owner, owner_key) = f.enroll(&a, 3, PrincipalKind::Human).await;
    let (other, other_key) = f.enroll(&a, 4, PrincipalKind::Human).await;
    let author = owner.credential.statement.principal_id;
    let manifest = ConsentManifest {
        principal: PrincipalId::from_bytes([5; 16]),
        version: 1,
        base_version: None,
        rules: vec![],
        issued_at: f.clock.now(),
    };
    let authorship = Signed::sign(
        ManifestAuthorship {
            author,
            device: owner.certificate.statement.device,
            manifest: manifest.clone(),
        },
        &owner_key,
    )
    .unwrap();
    let mut reviewed = ReviewedManifest {
        org: f.config.statement.org,
        manifest,
        author,
        reviewer: other.credential.statement.principal_id,
        reviewed_at: f.clock.now(),
        permitted_bodies: vec![],
        approvers: vec![author],
    };
    let confirmation = confirm(
        &f,
        reviewed.proposal().unwrap(),
        reviewed.render().unwrap(),
        other.certificate.statement.device,
        &other_key,
    );
    assert_eq!(
        a.review_manifest(
            f.command(reviewed.clone()),
            confirmation,
            authorship.clone()
        )
        .await
        .unwrap_err()
        .outcome(),
        Outcome::PolicyDenied
    );
    reviewed.reviewer = author;
    let confirmation = confirm(
        &f,
        reviewed.proposal().unwrap(),
        reviewed.render().unwrap(),
        owner.certificate.statement.device,
        &owner_key,
    );
    let receipt = a
        .review_manifest(f.command(reviewed.clone()), confirmation, authorship)
        .await
        .unwrap();
    receipt.verify(&f.config.statement.authority.key).unwrap();
    assert!(receipt.statement.self_review);
    assert!(reviewed.render().unwrap().contains("Self-review: true"));
    assert_eq!(
        a.manifest_review(reviewed.manifest.principal)
            .await
            .unwrap(),
        receipt
    );
}
