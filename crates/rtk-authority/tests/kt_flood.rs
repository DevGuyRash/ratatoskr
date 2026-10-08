mod support;
use rtk_authority::*;
use rtk_crypto::*;
use rtk_env::Clock;
use rtk_proto::*;
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;

// Adapted from the reviewer's one/three-writer probes. Finite streams are joined with
// the security operation, and both the write bound and revocation outcome are asserted.
#[tokio::test]
async fn device_writes_are_bounded_and_replays_do_not_append() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let certificate = Signed::sign(
        CustodianKeyCertificate {
            device: human.certificate.statement.device,
            custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
            custodian_class: CustodianClass::Sc2,
            issued_at: f.clock.now(),
        },
        &key,
    )
    .unwrap();
    a.publish_custodian(certificate.clone()).await.unwrap();
    let head = a.journal_head().await.unwrap();
    for _ in 0..20 {
        a.publish_custodian(certificate.clone()).await.unwrap();
    }
    assert_eq!(a.journal_head().await.unwrap(), head);
    // Enrollment consumes no publication allowance; five publications fit this window.
    for _ in 0..4 {
        f.clock.advance(DurationMs::from_millis(1));
        let changed = Signed::sign(
            CustodianKeyCertificate {
                custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
                issued_at: f.clock.now(),
                ..certificate.statement.clone()
            },
            &key,
        )
        .unwrap();
        a.publish_custodian(changed).await.unwrap();
    }
    f.clock.advance(DurationMs::from_millis(1));
    let over_limit = Signed::sign(
        CustodianKeyCertificate {
            device: human.certificate.statement.device,
            custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
            custodian_class: CustodianClass::Sc2,
            issued_at: f.clock.now(),
        },
        &key,
    )
    .unwrap();
    assert_eq!(
        a.publish_custodian(over_limit).await.unwrap_err().outcome(),
        Outcome::Overloaded
    );
    f.clock.advance(DurationMs::from_millis(60_005));
    let fresh = Signed::sign(
        CustodianKeyCertificate {
            device: human.certificate.statement.device,
            custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
            custodian_class: CustodianClass::Sc2,
            issued_at: f.clock.now(),
        },
        &key,
    )
    .unwrap();
    a.publish_custodian(fresh).await.unwrap();
}

#[tokio::test]
async fn three_device_write_streams_cannot_block_self_or_other_revocation() {
    for self_revoke in [false, true] {
        let mut f = Fixture::new();
        let a = f
            .open(
                Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
                Arc::new(SqliteJournalStore::in_memory().unwrap()),
            )
            .await;
        let (attacker, key) = f.enroll(&a, 2, PrincipalKind::Human).await;
        let (victim, _) = f.enroll(&a, 3, PrincipalKind::Human).await;
        let mut certs = Vec::new();
        for _ in 0..60 {
            certs.push(
                Signed::sign(
                    CustodianKeyCertificate {
                        device: attacker.certificate.statement.device,
                        custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
                        custodian_class: CustodianClass::Sc2,
                        issued_at: f.clock.now(),
                    },
                    &key,
                )
                .unwrap(),
            );
            f.clock.advance(DurationMs::from_millis(1));
        }
        let target = if self_revoke { &attacker } else { &victim };
        let command = f.command(Revoke {
            id: RevocationId::from_bytes([23; 16]),
            target: RevocationTarget::Device {
                principal: target.credential.statement.principal_id,
                device: target.certificate.statement.device,
            },
            compromised_since: None,
        });
        let authority = &a;
        let certificates = &certs;
        let flood = |start| async move {
            let mut accepted = 0;
            for cert in &certificates[start..start + 20] {
                match authority.publish_custodian(cert.clone()).await {
                    Ok(()) => accepted += 1,
                    Err(error) => assert!(matches!(
                        error.outcome(),
                        Outcome::Overloaded | Outcome::NotAdmitted | Outcome::PolicyDenied
                    )),
                }
            }
            accepted
        };
        let (one, two, three, revoked) =
            tokio::time::timeout(std::time::Duration::from_secs(20), async {
                tokio::join!(flood(0), flood(20), flood(40), a.revoke(command))
            })
            .await
            .unwrap();
        revoked.unwrap();
        assert!(one + two + three <= 5);
        assert!(
            a.principal(target.credential.statement.principal_id)
                .await
                .unwrap()
                .revoked_devices
                .contains(&target.certificate.statement.device)
        );
    }
}
