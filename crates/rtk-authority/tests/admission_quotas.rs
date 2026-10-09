//! Admission quotas and custodian continuity through the public authority API.
mod support;
use rtk_authority::*;
use rtk_crypto::*;
use rtk_env::Clock;
use rtk_proto::*;
use rtk_store::*;
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;

type SA = Authority<SqlitePrimaryStore, SqliteJournalStore, MemoryKeyStore>;

async fn open(f: &Fixture) -> SA {
    f.open(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
    )
    .await
}

fn custodian(
    f: &mut Fixture,
    device: DeviceId,
    key: &SigningKey,
) -> Signed<CustodianKeyCertificate> {
    Signed::sign(
        CustodianKeyCertificate {
            device,
            custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
            custodian_class: CustodianClass::Sc2,
            issued_at: f.clock.now(),
        },
        key,
    )
    .unwrap()
}

fn admission(
    f: &mut Fixture,
    principal: PrincipalId,
    admitter: DeviceId,
    admitter_key: &SigningKey,
    id: DeviceId,
) -> (
    Signed<DeviceCertificate>,
    Signed<DeviceAdmissionProof>,
    SigningKey,
) {
    let k = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let cert = Signed::sign(
        DeviceCertificate {
            device: id,
            principal,
            device_key: k.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::Device(admitter),
            issued_at: f.clock.now(),
        },
        admitter_key,
    )
    .unwrap();
    let proof = Signed::sign(
        DeviceAdmissionProof {
            certificate_digest: tagged_digest("ratatoskr.authority.device-certificate", &cert)
                .unwrap(),
        },
        &k,
    )
    .unwrap();
    (cert, proof, k)
}

/// Honest bursts: a three-device link (first device publishes, admits B and C, B and C publish)
/// plus four more rotations on the first device in the same minute.
#[tokio::test]
async fn r5_honest_three_device_link_and_rotation_burst() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (human, key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let device = human.certificate.statement.device;
    let principal = human.credential.statement.principal_id;
    let c = custodian(&mut f, device, &key);
    a.publish_custodian(c).await.unwrap();
    for n in 0..2u8 {
        let id = DeviceId::from_bytes([80 + n; 16]);
        let (cert, proof, k) = admission(&mut f, principal, device, &key, id);
        a.add_device(cert, proof).await.unwrap();
        f.clock.advance(DurationMs::from_millis(1));
        let c = custodian(&mut f, id, &k);
        a.publish_custodian(c).await.unwrap();
    }
    for _ in 0..4 {
        f.clock.advance(DurationMs::from_millis(1));
        let c = custodian(&mut f, device, &key);
        a.publish_custodian(c).await.unwrap();
    }
    // The sixth publication from the same device in the minute is refused with a retry-after.
    f.clock.advance(DurationMs::from_millis(1));
    let c = custodian(&mut f, device, &key);
    let e = a.publish_custodian(c).await.unwrap_err();
    assert_eq!(e.outcome(), Outcome::Overloaded);
    assert_eq!(e.retry_after(), Some(DurationMs::from_millis(59_993)));
}

/// Replayed admissions leave the principal's remaining admission budget intact.
#[tokio::test]
async fn device_admission_replays_do_not_consume_principal_quota() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (human, key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let device = human.certificate.statement.device;
    let principal = human.credential.statement.principal_id;
    let before = a
        .kt_checkpoint()
        .await
        .unwrap()
        .map(|c| c.head().size)
        .unwrap_or(0);
    let (mut ok, mut over) = (0, 0);
    for n in 0..20u8 {
        let id = DeviceId::from_bytes([100 + n; 16]);
        let (cert, proof, _) = admission(&mut f, principal, device, &key, id);
        match a.add_device(cert.clone(), proof.clone()).await {
            Ok(()) => {
                ok += 1;
                for _ in 0..6 {
                    assert_eq!(
                        a.add_device(cert.clone(), proof.clone())
                            .await
                            .unwrap_err()
                            .outcome(),
                        Outcome::DeviceDuplicate
                    );
                }
            }
            Err(e) if e.outcome() == Outcome::Overloaded => over += 1,
            Err(e) => panic!("unexpected {:?}", e.outcome()),
        }
    }
    let after = a
        .kt_checkpoint()
        .await
        .unwrap()
        .map(|c| c.head().size)
        .unwrap_or(0);
    assert_eq!((ok, over), (5, 15));
    assert_eq!(after - before, 5);
    assert_eq!(a.principal(principal).await.unwrap().devices.len(), 6);
}

/// The round-6 fan-out probe: newly admitted devices cannot multiply their principal's quota.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_admissions_share_principal_quota_across_devices() {
    let mut f = Fixture::new();
    let a = Arc::new(open(&f).await);
    let (human, key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let device = human.certificate.statement.device;
    let mut devices = vec![(device, key)];
    for n in 0..5u8 {
        let id = DeviceId::from_bytes([80 + n; 16]);
        let (cert, proof, key) = admission(&mut f, principal, device, &devices[0].1, id);
        a.add_device(cert, proof).await.unwrap();
        devices.push((id, key));
    }

    for round in 0..2u8 {
        if round == 1 {
            f.clock.advance(DurationMs::from_millis(60_000));
        }
        let before = a.kt_checkpoint().await.unwrap().unwrap().head().size;
        let barrier = Arc::new(tokio::sync::Barrier::new(30));
        let mut tasks = tokio::task::JoinSet::new();
        for n in 0..30u8 {
            let (admitter, key) = &devices[usize::from(n) % devices.len()];
            let id = DeviceId::from_bytes([100 + round * 40 + n; 16]);
            let (cert, proof, _) = admission(&mut f, principal, *admitter, key, id);
            let (a, barrier) = (a.clone(), barrier.clone());
            tasks.spawn(async move {
                barrier.wait().await;
                a.add_device(cert, proof)
                    .await
                    .map_err(|e| (e.outcome(), e.retry_after()))
            });
        }
        let (mut ok, mut over) = (0, 0);
        while let Some(result) = tasks.join_next().await {
            match result.unwrap() {
                Ok(()) => ok += 1,
                Err((Outcome::Overloaded, Some(delay))) => {
                    assert_eq!(delay, DurationMs::from_millis(60_000));
                    over += 1;
                }
                Err(error) => panic!("unexpected admission outcome: {error:?}"),
            }
        }
        let expected = if round == 0 { 0 } else { 5 };
        assert_eq!((ok, over), (expected, 30 - expected));
        assert_eq!(
            a.kt_checkpoint().await.unwrap().unwrap().head().size - before,
            expected as u64
        );
        assert_eq!(
            a.principal(principal).await.unwrap().devices.len(),
            6 + expected
        );
    }
}

/// A saturated device budget cannot consume recovery's slots or another principal's slots.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_recovery_and_device_admissions_have_separate_principal_budgets() {
    let mut f = Fixture::new();
    let a = Arc::new(open(&f).await);
    let (human, key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let device = human.certificate.statement.device;
    let (other, other_key) = f.enroll(&a, 3, PrincipalKind::Human).await;
    let other_principal = other.credential.statement.principal_id;
    for n in 0..5u8 {
        let (cert, proof, _) = admission(
            &mut f,
            principal,
            device,
            &key,
            DeviceId::from_bytes([80 + n; 16]),
        );
        a.add_device(cert, proof).await.unwrap();
    }
    let before = a.kt_checkpoint().await.unwrap().unwrap().head().size;
    let barrier = Arc::new(tokio::sync::Barrier::new(36));
    let mut tasks = tokio::task::JoinSet::new();
    for n in 0..36u8 {
        let group = usize::from(n % 3);
        let id = DeviceId::from_bytes([100 + n; 16]);
        let (cert, proof) = if group == 1 {
            let new_key = SigningKey::generate(&mut f.rng, KeyClass::Device);
            let statement = DeviceCertificate {
                device: id,
                principal,
                device_key: new_key.verifying_key(),
                client_class: ClientClass::Native,
                key_custody: KeyCustody::PrincipalHeld,
                admitted_by: Admitter::RecoverySigner(principal),
                issued_at: f.clock.now(),
            };
            let cert = Signed {
                signature: f.recovery[&principal].sign(&statement).unwrap(),
                statement,
            };
            let proof = Signed::sign(
                DeviceAdmissionProof {
                    certificate_digest: tagged_digest(
                        "ratatoskr.authority.device-certificate",
                        &cert,
                    )
                    .unwrap(),
                },
                &new_key,
            )
            .unwrap();
            (cert, proof)
        } else {
            let (owner, admitter, signer) = if group == 0 {
                (principal, device, &key)
            } else {
                (
                    other_principal,
                    other.certificate.statement.device,
                    &other_key,
                )
            };
            let (cert, proof, _) = admission(&mut f, owner, admitter, signer, id);
            (cert, proof)
        };
        let (a, barrier) = (a.clone(), barrier.clone());
        tasks.spawn(async move {
            barrier.wait().await;
            (
                group,
                a.add_device(cert, proof)
                    .await
                    .map_err(|e| (e.outcome(), e.retry_after())),
            )
        });
    }
    let mut counts = [(0, 0); 3];
    while let Some(result) = tasks.join_next().await {
        let (group, outcome) = result.unwrap();
        match outcome {
            Ok(()) => counts[group].0 += 1,
            Err((Outcome::Overloaded, Some(delay))) => {
                assert_eq!(delay, DurationMs::from_millis(60_000));
                counts[group].1 += 1;
            }
            Err(error) => panic!("unexpected admission outcome: {error:?}"),
        }
    }
    assert_eq!(counts, [(0, 12), (5, 7), (5, 7)]);
    assert_eq!(a.principal(principal).await.unwrap().devices.len(), 11);
    assert_eq!(a.principal(other_principal).await.unwrap().devices.len(), 6);
    assert_eq!(
        a.kt_checkpoint().await.unwrap().unwrap().head().size - before,
        10
    );
}

/// C: an older (or same-time different) custodian certificate cannot replace the current one, and
/// refused replays do not burn the owner's quota.
#[tokio::test]
async fn r5_older_custodian_certificate_cannot_roll_back() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (human, key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let device = human.certificate.statement.device;
    let principal = human.credential.statement.principal_id;
    let old = custodian(&mut f, device, &key);
    a.publish_custodian(old.clone()).await.unwrap();
    f.clock.advance(DurationMs::from_millis(1_000));
    let new = custodian(&mut f, device, &key);
    a.publish_custodian(new.clone()).await.unwrap();
    let same_time = Signed::sign(
        CustodianKeyCertificate {
            custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
            ..new.statement.clone()
        },
        &key,
    )
    .unwrap();
    for _ in 0..10 {
        assert_eq!(
            a.publish_custodian(old.clone())
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
        assert_eq!(
            a.publish_custodian(same_time.clone())
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
    }
    a.publish_custodian(new.clone()).await.unwrap();
    // The refused and idempotent replays leave all three remaining publication slots intact.
    for _ in 0..3 {
        f.clock.advance(DurationMs::from_millis(1));
        let fresh = custodian(&mut f, device, &key);
        a.publish_custodian(fresh).await.unwrap();
    }
    f.clock.advance(DurationMs::from_millis(1));
    let excess = custodian(&mut f, device, &key);
    assert_eq!(
        a.publish_custodian(excess).await.unwrap_err().outcome(),
        Outcome::Overloaded
    );

    let id = DeviceId::from_bytes([90; 16]);
    let (cert, proof, _) = admission(&mut f, principal, device, &key, id);
    a.add_device(cert, proof).await.unwrap();
}

#[tokio::test]
async fn recovery_admissions_charge_the_principal_and_leave_other_admitters_available() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (human, device_key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    for n in 0..6u8 {
        let new_key = SigningKey::generate(&mut f.rng, KeyClass::Device);
        let statement = DeviceCertificate {
            device: DeviceId::from_bytes([100 + n; 16]),
            principal,
            device_key: new_key.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::RecoverySigner(principal),
            issued_at: f.clock.now(),
        };
        let certificate = Signed {
            signature: f.recovery[&principal].sign(&statement).unwrap(),
            statement,
        };
        let proof = Signed::sign(
            DeviceAdmissionProof {
                certificate_digest: tagged_digest(
                    "ratatoskr.authority.device-certificate",
                    &certificate,
                )
                .unwrap(),
            },
            &new_key,
        )
        .unwrap();
        let result = a.add_device(certificate, proof).await;
        if n < 5 {
            result.unwrap();
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.outcome(), Outcome::Overloaded);
            assert_eq!(error.retry_after(), Some(DurationMs::from_millis(60_000)));
        }
    }
    let (certificate, proof, _) = admission(
        &mut f,
        principal,
        human.certificate.statement.device,
        &device_key,
        DeviceId::from_bytes([120; 16]),
    );
    a.add_device(certificate, proof).await.unwrap();
    assert_eq!(a.principal(principal).await.unwrap().devices.len(), 7);
}
