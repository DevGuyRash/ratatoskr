mod support;
use rtk_crypto::*;
use rtk_env::Clock;
use rtk_proto::*;
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;

#[tokio::test]
async fn lookup_after_thirty_and_one_hundred_twenty_updates() {
    let mut f = Fixture::new();
    let p = Arc::new(SqlitePrimaryStore::in_memory().unwrap());
    let j = Arc::new(SqliteJournalStore::in_memory().unwrap());
    let a = f.open(p.clone(), j.clone()).await;
    let (human, device) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let certificate = Signed::sign(
        CustodianKeyCertificate {
            device: human.certificate.statement.device,
            custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
            custodian_class: CustodianClass::Sc2,
            issued_at: f.clock.now(),
        },
        &device,
    )
    .unwrap();
    let (vrf, log) = a.kt_verification_keys();
    assert_eq!(a.signed_configuration(), f.config);
    a.signed_configuration().verify(&f.root.key()).unwrap();
    assert_eq!(f.config.statement.kt_vrf, vrf);
    assert_eq!(f.config.statement.kt_log, log);
    let old = a.kt_checkpoint().await.unwrap().unwrap();
    old.verify_log_signature(&log).unwrap();
    for size in 2..=130 {
        a.publish_custodian(certificate.clone()).await.unwrap();
        if [30, 120].contains(&size) {
            let start = std::time::Instant::now();
            for _ in 0..10 {
                let rtk_kt::LookupResult::Found(found) = a
                    .kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
                    .await
                    .unwrap()
                else {
                    panic!("missing principal")
                };
                rtk_kt::verify_lookup(&found, vrf).unwrap();
                assert_eq!(found.head.size, size);
                assert_eq!(
                    found.entry.custodian_keys,
                    vec![certificate.statement.clone()]
                );
            }
            let checkpoint = a.kt_checkpoint().await.unwrap().unwrap();
            checkpoint.verify_log_signature(&log).unwrap();
            rtk_kt::verify_consistency(
                old.head(),
                checkpoint.head(),
                &a.kt_consistency(old.head().clone()).await.unwrap(),
            )
            .unwrap();
            eprintln!("KT {size} leaves: 10 lookups took {:?}", start.elapsed());
        }
    }
    drop(a);
    let a = f.open(p, j).await;
    let rtk_kt::LookupResult::Found(found) = a
        .kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
        .await
        .unwrap()
    else {
        panic!("missing principal")
    };
    assert_eq!(found.head.size, 130);
    rtk_kt::verify_lookup(&found, vrf).unwrap();
    rtk_kt::verify_consistency(
        old.head(),
        &found.head,
        &a.kt_consistency(old.head().clone()).await.unwrap(),
    )
    .unwrap();
}
