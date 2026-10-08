mod support;
use rtk_authority::Resolution;
use rtk_authority::*;
use rtk_crypto::{KeyClass, SigningKey};
use rtk_env::Clock;
use rtk_proto::*;
use rtk_store::{JournalApplier, JournalStore, SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;

async fn namespace<P: JournalApplier, J: JournalStore>(p: Arc<P>, j: Arc<J>) {
    let mut f = Fixture::new();
    let a = f.open(p.clone(), j.clone()).await;
    let (user, device_key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let principal = user.credential.statement.principal_id;
    let custodian = rtk_crypto::X25519Secret::generate(&mut f.rng);
    let certificate = Signed::sign(
        CustodianKeyCertificate {
            device: user.certificate.statement.device,
            custodian_key: custodian.public_key(),
            custodian_class: CustodianClass::Sc2,
            issued_at: f.clock.now(),
        },
        &device_key,
    )
    .unwrap();
    a.publish_custodian(certificate).await.unwrap();
    let checkpoint = a.kt_checkpoint().await.unwrap();
    a.manage_handle(f.command(HandleAction::Reserve {
        handle: "root@example.org".into(),
    }))
    .await
    .unwrap();
    assert_eq!(checkpoint, a.kt_checkpoint().await.unwrap());
    assert_eq!(
        a.resolve_handle(principal, "root@example.org")
            .await
            .unwrap(),
        Resolution::NotFound
    );
    assert_eq!(
        a.resolve_handle(principal, "missing@example.org")
            .await
            .unwrap(),
        Resolution::NotFound
    );
    assert_eq!(
        a.manage_handle(f.command(HandleAction::Issue {
            principal,
            handle: "rооt@example.org".into()
        }))
        .await
        .unwrap_err()
        .outcome(),
        Outcome::HandleUnavailable
    );
    a.manage_handle(f.command(HandleAction::Issue {
        principal,
        handle: "Alice@example.org".into(),
    }))
    .await
    .unwrap();
    assert_eq!(
        a.resolve_handle(principal, "alice@example.org")
            .await
            .unwrap(),
        rtk_authority::Resolution::Principal(principal)
    );
    assert!(matches!(
        a.kt_lookup(rtk_kt::LookupIdentifier::Handle("alice@example.org".into()))
            .await
            .unwrap(),
        rtk_kt::LookupResult::Found(_)
    ));
    let event = a
        .manage_handle(f.command(HandleAction::Rename {
            principal,
            new_handle: "alice-new@example.org".into(),
        }))
        .await
        .unwrap()
        .unwrap();
    assert!(event.organization_initiated);
    assert_eq!(event.principal, principal);
    assert_eq!(
        a.resolve_handle(principal, "alice@example.org")
            .await
            .unwrap(),
        Resolution::Retired { forward: None }
    );
    let (second, _) = f.enroll(&a, 3, PrincipalKind::Human).await;
    assert_eq!(
        a.manage_handle(f.command(HandleAction::Issue {
            principal: second.credential.statement.principal_id,
            handle: "аlice@example.org".into()
        }))
        .await
        .unwrap_err()
        .outcome(),
        Outcome::HandleUnavailable
    );
    let challenge = b"authority authentication";
    let signature = device_key
        .sign(DEVICE_AUTHENTICATION, &challenge.as_slice())
        .unwrap();
    assert_eq!(
        a.authenticate_device(user.certificate.statement.device, challenge, &signature)
            .await
            .unwrap(),
        principal
    );
    let revoked = a
        .revoke(f.command(Revoke {
            id: RevocationId::from_bytes([4; 16]),
            target: RevocationTarget::Device {
                principal,
                device: user.certificate.statement.device,
            },
            compromised_since: None,
        }))
        .await
        .unwrap();
    assert_eq!(
        a.authenticate_device(user.certificate.statement.device, challenge, &signature)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    assert!(
        a.revocation_feed(1, 128)
            .await
            .unwrap()
            .iter()
            .any(|(_, event)| event == &revoked)
    );
    drop(a);
    let a = f.open(p, j).await;
    assert_eq!(
        a.authenticate_device(user.certificate.statement.device, challenge, &signature)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    let replacement = f.plan(5, PrincipalKind::Human);
    let (ticket, notice) = a
        .reidentify(
            f.command(f.reidentification(principal, replacement.clone())),
            &mut f.rng,
        )
        .await
        .unwrap();
    assert_eq!(notice.label(), "reissued — no continuity");
    assert!(!notice.inherits_membership());
    assert_eq!(
        a.resolve_handle(principal, "alice-new@example.org")
            .await
            .unwrap(),
        Resolution::Principal(principal)
    );
    let key = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let device = DeviceId::from_bytes([5; 16]);
    let proof =
        rtk_identity::EnrollmentProof::sign(&ticket.ticket, &ticket.token, device, &key).unwrap();
    let certificate = Signed::sign(
        DeviceCertificate {
            device,
            principal: replacement.principal,
            device_key: key.verifying_key(),
            client_class: replacement.client_class,
            key_custody: replacement.key_custody,
            admitted_by: Admitter::Device(device),
            issued_at: f.clock.now(),
        },
        &key,
    )
    .unwrap();
    let (submission, confirmation) = f.human_submission(&ticket.ticket, certificate, &key, None);
    a.enroll_human(ticket.token, proof, submission, confirmation)
        .await
        .unwrap();
    assert!(
        a.require_high_risk_identity(replacement.principal)
            .await
            .is_err()
    );
    f.clock.advance(DurationMs::from_hours(72));
    a.require_high_risk_identity(replacement.principal)
        .await
        .unwrap();
    assert_eq!(
        a.resolve_handle(replacement.principal, "alice-new@example.org")
            .await
            .unwrap(),
        Resolution::Retired { forward: None }
    );
    assert!(a.principal(principal).await.unwrap().revoked);
}
#[tokio::test]
async fn sqlite_namespace_confusables_retirement_and_revocation() {
    namespace(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
    )
    .await;
}
#[tokio::test]
async fn postgres_namespace_confusables_retirement_and_revocation() {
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
    namespace(p, j).await;
}
