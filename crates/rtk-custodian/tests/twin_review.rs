//! PRD §7.11 MRA-2 and §22.4. Review evidence is checked even for a built read.
#![cfg(feature = "adapter-reference")]
use rtk_crypto::{KeyClass, SigningKey, rand_core::OsRng};
use rtk_custodian::adapter::{
    review_identity,
    twin_review::{Acceptance, Review, available},
};
use rtk_kt::{ReleaseSignerSet, sign_release};

#[test]
fn only_a_threshold_for_the_exact_reviewed_read_and_build_counts() {
    let keys = [0, 1].map(|_| SigningKey::generate(&mut OsRng, KeyClass::ReleaseSigner));
    let signers =
        ReleaseSignerSet::new(keys.iter().map(SigningKey::verifying_key).collect(), 2).unwrap();
    let review = Review {
        build: review_identity("acme-http"),
        operation: "get_order".into(),
        origin: "https://read.example".into(),
        token_url: "https://issuer.example/token".into(),
        reviewer: "test reviewer".into(),
        date: "2026-01-01".into(),
        open_findings: vec![],
        independent_issuance: true,
        identical_scope: true,
        identity_blind: true,
        projection_reviewed: true,
    };
    let artifact = review.artifact().unwrap();
    let signatures = keys
        .iter()
        .map(|k| sign_release(k, "fixture/log", 0, &artifact).unwrap())
        .collect();
    let mut record = Acceptance { review, signatures };
    let valid = |r: &Acceptance| {
        r.verifies(
            &signers,
            "fixture/log",
            "acme-http",
            "get_order",
            "https://read.example",
        )
    };
    assert!(valid(&record));
    assert!(!available("acme-http", "get_order", "https://read.example"));
    assert!(!record.verifies(
        &signers,
        "another/log",
        "acme-http",
        "get_order",
        "https://read.example"
    ));
    assert!(!record.verifies(
        &signers,
        "fixture/log",
        "acme-http",
        "get_order",
        "https://elsewhere.example"
    ));
    // Even a signed review cannot put a charged credential predicate
    // (which has a separate, single-request execution path) on this list.
    let mut predicate = record.review.clone();
    predicate.operation = "verify_key_prefix".into();
    let signatures = keys
        .iter()
        .map(|k| sign_release(k, "fixture/log", 0, &predicate.artifact().unwrap()).unwrap())
        .collect();
    assert!(
        !Acceptance {
            review: predicate,
            signatures
        }
        .verifies(
            &signers,
            "fixture/log",
            "acme-http",
            "verify_key_prefix",
            "https://read.example"
        )
    );
    record.review.build.push('0');
    assert!(!valid(&record));
    record.review.build.pop();
    record.review.identity_blind = false;
    record.signatures = keys
        .iter()
        .map(|k| sign_release(k, "fixture/log", 0, &record.review.artifact().unwrap()).unwrap())
        .collect();
    assert!(!valid(&record));
    record.review.identity_blind = true;
    let one = sign_release(
        &keys[0],
        "fixture/log",
        0,
        &record.review.artifact().unwrap(),
    )
    .unwrap();
    record.signatures = vec![one.clone(), one];
    assert!(!valid(&record));
}
