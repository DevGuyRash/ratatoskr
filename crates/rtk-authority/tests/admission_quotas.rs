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

/// What a new device `id` carries to the authority once `code` authorized it and gave way to the
/// next code.
fn recovery(
    f: &mut Fixture,
    principal: PrincipalId,
    code: &rtk_identity::RecoveryCode,
    id: DeviceId,
) -> (
    rtk_identity::RecoveryAdmission,
    rtk_identity::RecoveryCode,
    SigningKey,
) {
    let key = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let next = rtk_identity::RecoveryCode::generate(&mut f.rng);
    let certificate = DeviceCertificate {
        device: id,
        principal,
        device_key: key.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::RecoverySigner(principal),
        issued_at: f.clock.now(),
    };
    let rotation = rtk_identity::RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal,
        new_key: next.verifying_key(),
        rotated_at: f.clock.now(),
        old_key: None,
    };
    let admission = rtk_identity::RecoveryAdmission {
        device_signature: key
            .sign(rtk_identity::DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
            .unwrap(),
        announcement: Signed::sign(
            rtk_identity::RecoveryAnnouncement::recovered(&certificate),
            &key,
        )
        .unwrap(),
        controllers: None,
        certificate: Signed {
            signature: code.sign(&certificate).unwrap(),
            statement: certificate,
        },
        rotation: Signed {
            signature: code.sign(&rotation).unwrap(),
            statement: rotation,
        },
    };
    (admission, next, key)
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

/// Twelve new devices with one recovery code race each other and the device admissions of two
/// principals: the code admits one of them, and a saturated budget of one kind or principal costs
/// the others nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_code_admits_one_of_many_devices_beside_separate_admission_budgets() {
    let mut f = Fixture::new();
    let a = Arc::new(open(&f).await);
    let (human, key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let device = human.certificate.statement.device;
    let (other, other_key) = f.enroll(&a, 3, PrincipalKind::Human).await;
    let other_principal = other.credential.statement.principal_id;
    let code = f.recovery.remove(&principal).unwrap();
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
        let (a, barrier) = (a.clone(), barrier.clone());
        let failed = |e: Error| (e.outcome(), e.retry_after());
        if group == 1 {
            let (admission, _, _) = recovery(&mut f, principal, &code, id);
            tasks.spawn(async move {
                barrier.wait().await;
                let result = a.recover_device(admission).await;
                (group, result.map(|_| ()).map_err(failed))
            });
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
            tasks.spawn(async move {
                barrier.wait().await;
                (group, a.add_device(cert, proof).await.map_err(failed))
            });
        }
    }
    let mut counts = [(0, 0); 3];
    while let Some(result) = tasks.join_next().await {
        let (group, outcome) = result.unwrap();
        match outcome {
            Ok(()) => counts[group].0 += 1,
            Err((Outcome::Overloaded, Some(delay))) if group != 1 => {
                assert_eq!(delay, DurationMs::from_millis(60_000));
                counts[group].1 += 1;
            }
            Err((Outcome::NotAdmitted, None)) if group == 1 => counts[group].1 += 1,
            Err(error) => panic!("unexpected admission outcome: {error:?}"),
        }
    }
    assert_eq!(counts, [(0, 12), (1, 11), (5, 7)]);
    assert_eq!(a.principal(principal).await.unwrap().devices.len(), 7);
    assert_eq!(a.principal(other_principal).await.unwrap().devices.len(), 6);
    assert_eq!(
        a.kt_checkpoint().await.unwrap().unwrap().head().size - before,
        6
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

/// §4.6: using a code replaces the recovery signer. The spent code admits nobody, also after a
/// restart; the same admission sent again gives the same record; and recoveries have a budget of
/// their own.
#[tokio::test]
async fn a_used_recovery_code_is_spent_and_its_successor_admits_the_next_device() {
    let mut f = Fixture::new();
    let primary = Arc::new(SqlitePrimaryStore::in_memory().unwrap());
    let journal = Arc::new(SqliteJournalStore::in_memory().unwrap());
    let a = f.open(primary.clone(), journal.clone()).await;
    let (human, device_key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let mut code = f.recovery.remove(&principal).unwrap();
    let mut spent = Vec::new();
    for n in 0..6u8 {
        f.clock.advance(DurationMs::from_millis(1));
        let (admission, next, _) = recovery(
            &mut f,
            principal,
            &code,
            DeviceId::from_bytes([100 + n; 16]),
        );
        if n == 0 {
            // Without the announcement that opens the objection window the code is not spent, nor
            // with one from the future, which would never open it (§4.6).
            let mut silent = admission.clone();
            silent.announcement.signature = silent.device_signature;
            a.recover_device(silent).await.unwrap_err();
            let later = f.clock.now();
            f.clock.advance(DurationMs::from_millis(1));
            let (mut late, _, late_key) =
                recovery(&mut f, principal, &code, DeviceId::from_bytes([99; 16]));
            late.announcement.statement.proposed_at =
                later.saturating_add(DurationMs::from_days(1));
            late.announcement =
                Signed::sign(late.announcement.statement.clone(), &late_key).unwrap();
            a.recover_device(late).await.unwrap_err();
        }
        let result = a.recover_device(admission.clone()).await;
        if n == 5 {
            let error = result.unwrap_err();
            assert_eq!(error.outcome(), Outcome::Overloaded);
            assert_eq!(error.retry_after(), Some(DurationMs::from_millis(59_995)));
            break;
        }
        let record = result.unwrap();
        assert_eq!(record.recovery_key, Some(next.verifying_key()));
        assert_eq!(a.recover_device(admission).await.unwrap(), record);
        spent.push(std::mem::replace(&mut code, next));
    }
    // The successor of a code cannot be one the principal had before.
    drop(a);
    let a = f.open(primary, journal).await;
    f.clock.advance(DurationMs::from_mins(2));
    for (n, code) in spent.iter().enumerate() {
        let id = DeviceId::from_bytes([110 + u8::try_from(n).unwrap(); 16]);
        let (admission, _, _) = recovery(&mut f, principal, code, id);
        assert_eq!(
            a.recover_device(admission).await.unwrap_err().outcome(),
            Outcome::NotAdmitted
        );
    }
    let id = DeviceId::from_bytes([119; 16]);
    let (mut back, _, key) = recovery(&mut f, principal, &code, id);
    back.rotation.statement.new_key = spent[0].verifying_key();
    back.rotation.signature = code.sign(&back.rotation.statement).unwrap();
    back.device_signature = key
        .sign(
            rtk_identity::DEVICE_SET_RECOVERY_KEY_ROTATION,
            &back.rotation.statement,
        )
        .unwrap();
    a.recover_device(back).await.unwrap_err();
    let (admission_, _, _) = recovery(&mut f, principal, &code, id);
    a.recover_device(admission_).await.unwrap();

    // A code never passes as a device that admits another.
    let (certificate, proof, _) = admission(
        &mut f,
        principal,
        human.certificate.statement.device,
        &device_key,
        DeviceId::from_bytes([120; 16]),
    );
    a.add_device(certificate, proof).await.unwrap();
    assert_eq!(a.principal(principal).await.unwrap().devices.len(), 8);
}

/// §4.6: an agent enrolled by device code names its recovery signer afterwards, from its first
/// device, once.
#[tokio::test]
async fn a_first_device_names_the_recovery_signer_once_and_it_recovers() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    let (agent, key) = f.enroll(&a, 2, PrincipalKind::Agent).await;
    let principal = agent.credential.statement.principal_id;
    assert_eq!(a.principal(principal).await.unwrap().recovery_key, None);
    let code = rtk_identity::RecoveryCode::generate(&mut f.rng);
    let bind = |f: &Fixture, code: &rtk_identity::RecoveryCode, key: &SigningKey| {
        Signed::sign(
            rtk_identity::RecoveryBinding {
                principal,
                key: code.verifying_key(),
                bound_at: f.clock.now(),
            },
            key,
        )
        .unwrap()
    };
    let id = DeviceId::from_bytes([100; 16]);
    let (early, _, _) = recovery(&mut f, principal, &code, id);
    assert_eq!(
        a.recover_device(early.clone()).await.unwrap_err().outcome(),
        Outcome::NotAdmitted
    );
    let stranger = SigningKey::generate(&mut f.rng, KeyClass::Device);
    a.bind_recovery_signer(bind(&f, &code, &stranger))
        .await
        .unwrap_err();
    let binding = bind(&f, &code, &key);
    a.bind_recovery_signer(binding.clone()).await.unwrap();
    a.bind_recovery_signer(binding.clone()).await.unwrap();
    f.clock.advance(DurationMs::from_millis(1));
    a.bind_recovery_signer(bind(&f, &code, &stranger))
        .await
        .unwrap_err();
    a.bind_recovery_signer(bind(&f, &code, &key)).await.unwrap();
    assert_eq!(
        a.principal(principal).await.unwrap().recovery_binding,
        Some(binding)
    );
    let thief = rtk_identity::RecoveryCode::generate(&mut f.rng);
    a.bind_recovery_signer(bind(&f, &thief, &key))
        .await
        .unwrap_err();
    let record = a.recover_device(early).await.unwrap();
    assert_eq!(record.first_recovery_key(), Some(code.verifying_key()));
    assert_eq!(record.devices.len(), 2);
}

/// The org keeps the controllers it manages (§25 F1): a recovery that brings others is refused
/// whole, and one for somebody whose controllers are their own is taken.
#[tokio::test]
async fn a_recovery_brings_no_controllers_to_a_principal_the_org_manages() {
    let mut f = Fixture::new();
    let a = open(&f).await;
    for (n, kind, taken) in [
        (7, PrincipalKind::Agent, false),
        (8, PrincipalKind::Human, true),
    ] {
        let (enrolled, first) = f.enroll(&a, n, kind).await;
        let principal = enrolled.credential.statement.principal_id;
        // A person enrolls with their code; an agent's first device names one afterwards.
        let code = match f.recovery.remove(&principal) {
            Some(code) => code,
            None => {
                let code = rtk_identity::RecoveryCode::generate(&mut f.rng);
                let binding = rtk_identity::RecoveryBinding {
                    principal,
                    key: code.verifying_key(),
                    bound_at: f.clock.now(),
                };
                a.bind_recovery_signer(Signed::sign(binding, &first).unwrap())
                    .await
                    .unwrap();
                code
            }
        };
        f.clock.advance(DurationMs::from_millis(1));
        let device = DeviceId::from_bytes([n + 100; 16]);
        let (mut admission, _, key) = recovery(&mut f, principal, &code, device);
        let controller = SigningKey::generate(&mut f.rng, KeyClass::Controller);
        let named = rtk_identity::ControllerRecovery {
            principal,
            device,
            set: ControllerSet::new(
                1,
                vec![KeyMaterial::Ed25519(controller.verifying_key())],
                1,
                1,
            )
            .unwrap(),
            at: f.clock.now(),
        };
        let holding = rtk_identity::ControllerHolding {
            principal,
            device,
            key: controller.verifying_key(),
        };
        let standing = rtk_identity::DeviceStanding {
            principal,
            device,
            host: rtk_identity::HostMark::new(principal, Some(b"machine"), None),
            serves_agents: false,
            controllers: vec![Signed::sign(holding, &controller).unwrap()],
            classes: None,
            at: f.clock.now(),
        };
        let announcement = rtk_identity::RecoveryAnnouncement::recovered_with(
            &admission.certificate.statement,
            named.set.clone(),
        );
        admission.announcement = Signed::sign(announcement, &key).unwrap();
        admission.controllers = Some(rtk_identity::RecoveredControllers {
            named: Signed {
                signature: code.sign(&named).unwrap(),
                statement: named,
            },
            standing: Signed::sign(standing, &key).unwrap(),
        });
        let answer = a.recover_device(admission).await;
        assert_eq!(answer.is_ok(), taken, "{kind:?}: {:?}", answer.err());
        let devices = a.principal(principal).await.unwrap().devices;
        assert_eq!(devices.len(), if taken { 2 } else { 1 });
    }
}
