mod common;
use common::{Member, introduce};
use rtk_crypto::{KeyStore, Signature};
use rtk_proto::{Card, CardSubject, PrincipalKind, Signed};
use rtk_types::{ConfidentialityLabel, HasOutcome, Outcome};

#[tokio::test]
async fn listings_require_the_owners_signature_binding_and_monotone_version() {
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 8610, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 8611, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let key = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let other = bob
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let card = Card {
        subject: CardSubject::Principal(alice.principal),
        version: 1,
        name: "verified directory listing".into(),
        description: String::new(),
        capabilities: vec![],
        accepted_operations: vec![],
        join_mode: None,
        admission_key: None,
        label: Some(ConfidentialityLabel::Sealed),
        label_history: "sealed since publication".into(),
        owner: alice.principal,
        egress: Some(Default::default()),
        availability: None,
        gateway: None,
        handle: None,
        issued_at: pki.now(),
    };
    let signed = Signed::sign(card.clone(), &key).unwrap();
    let mut corrupt = signed.clone();
    let mut signature = corrupt.signature.to_bytes();
    signature[0] ^= 1;
    corrupt.signature = Signature::from_bytes(&signature);
    let non_owner = Signed::sign(card.clone(), &other).unwrap();
    assert!(
        bob.endpoint
            .verify_directory_cards(vec![corrupt, non_owner])
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        bob.endpoint
            .verify_directory_cards(vec![signed.clone()])
            .await
            .unwrap(),
        vec![card.clone()]
    );
    let mut mismatch = card.clone();
    mismatch.owner = bob.principal;
    assert!(
        bob.endpoint
            .verify_directory_cards(vec![Signed::sign(mismatch, &other).unwrap()])
            .await
            .unwrap()
            .is_empty()
    );
    let mut latest = card.clone();
    latest.version = 2;
    latest.name = "current listing".into();
    assert_eq!(
        bob.endpoint
            .verify_directory_cards(vec![Signed::sign(latest.clone(), &key).unwrap()])
            .await
            .unwrap(),
        vec![latest]
    );
    assert!(
        bob.endpoint
            .verify_directory_cards(vec![signed])
            .await
            .unwrap()
            .is_empty()
    );
    let mut unresolved = card.clone();
    unresolved.subject = CardSubject::Principal(rtk_types::PrincipalId::from_bytes([86; 16]));
    unresolved.owner = rtk_types::PrincipalId::from_bytes([86; 16]);
    let mut legacy = card.clone();
    legacy.version = 3;
    legacy.label_history.clear();
    let public = bob
        .endpoint
        .verify_directory_cards(vec![Signed::sign(legacy, &key).unwrap()])
        .await
        .unwrap();
    assert_eq!(public.len(), 1);
    assert!(public[0].label.is_none() && public[0].egress.is_none());
    let mut expected_for_batch = card;
    expected_for_batch.version = 4;
    let mixed = vec![
        Signed::sign(unresolved.clone(), &key).unwrap(),
        Signed::sign(expected_for_batch.clone(), &key).unwrap(),
    ];
    assert_eq!(
        bob.endpoint.verify_directory_cards(mixed).await.unwrap(),
        vec![expected_for_batch]
    );
    assert_eq!(
        bob.endpoint
            .verify_directory_cards(vec![Signed::sign(unresolved, &key).unwrap()])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetUnavailable
    );
}
