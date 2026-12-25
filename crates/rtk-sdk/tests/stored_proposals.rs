//! A recovery-setup proposal that names no native client keeps the shape it had before
//! proposals named one (architecture §4.2, §19): an endpoint written then stored the same bytes
//! under the same proposal ID, so its pending proposal decodes and proposing it again finds it.
//! The earlier shape is spelled out here independently of the current type.

mod common;

use common::{Member, system_pki};
use rtk_crypto::{SeededRng, X25519Secret};
use rtk_proto::PrincipalKind;
use rtk_sdk::{RecoverySetupDecision, TypedDecision};
use serde::Serialize;

#[derive(Serialize)]
enum EarlierDecision {
    RecoverySetup { key: rtk_crypto::VerifyingKey },
}

#[tokio::test]
async fn a_recovery_setup_naming_no_client_keeps_its_earlier_shape_and_id() {
    let pki = system_pki();
    let alice = Member::enroll(&pki, 7201, PrincipalKind::Human).await;
    let id = alice
        .endpoint
        .prepare_recovery_handoff()
        .await
        .unwrap()
        .unwrap();
    let shown = alice.endpoint.proposal(id).await.unwrap();
    let TypedDecision::RecoverySetup(decision) =
        rtk_codec::from_slice(&shown.proposal.decision).unwrap()
    else {
        panic!("a recovery setup");
    };
    assert_eq!(decision.recipient, None);
    let earlier = rtk_codec::to_vec(&EarlierDecision::RecoverySetup { key: decision.key }).unwrap();
    assert_eq!(shown.proposal.decision, earlier);
    let decoded: TypedDecision = rtk_codec::from_slice(&earlier).unwrap();
    assert_eq!(
        decoded,
        TypedDecision::RecoverySetup(RecoverySetupDecision {
            key: decision.key,
            recipient: None,
        })
    );
    assert_eq!(rtk_codec::to_vec(&decoded).unwrap(), earlier);
    // Proposing it again finds the stored proposal.
    assert_eq!(
        alice.endpoint.prepare_recovery_handoff().await.unwrap(),
        Some(id)
    );

    // A proposal naming a client is read back with it.
    let native = X25519Secret::generate(&mut SeededRng::from_u64(9)).public_key();
    let named = alice
        .endpoint
        .prepare_recovery_handoff_to(native)
        .await
        .unwrap();
    assert_ne!(named, id);
    let shown = alice.endpoint.proposal(named).await.unwrap();
    assert_eq!(
        rtk_codec::from_slice::<TypedDecision>(&shown.proposal.decision).unwrap(),
        TypedDecision::RecoverySetup(RecoverySetupDecision {
            key: decision.key,
            recipient: Some(native),
        })
    );
}
