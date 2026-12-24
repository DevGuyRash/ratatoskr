//! Capability negotiation (§23.4) bound to session proof of possession (§4.9).

mod common;

use std::collections::BTreeSet;

use common::*;
use rtk_crypto::CryptoError;
use rtk_proto::*;
use rtk_types::{CapabilityId, HasOutcome, Outcome};

fn id(text: &str) -> CapabilityId {
    text.parse().unwrap()
}

#[test]
fn a_missing_space_requirement_is_unsupported_requirement() {
    let supported: BTreeSet<_> = mandatory().map(|def| def.capability_id()).collect();
    let error = check_requirements(&supported, &[id("register")]).unwrap_err();
    assert_eq!(
        error.outcome().to_string(),
        "unsupported-requirement:register"
    );

    let mut with_register = supported.clone();
    with_register.insert(id("register"));
    assert!(check_requirements(&with_register, &[id("register")]).is_ok());

    let error = check_requirements(&with_register, &[id("secret.s2")]).unwrap_err();
    assert_eq!(
        error.outcome().to_string(),
        "capability-withdrawn:secret.s2"
    );
}

#[test]
fn a_missing_optional_capability_is_absent_at_the_point_of_use() {
    let selection = negotiate(
        &CapabilityOffer::local(offer_ids()).unwrap(),
        &CapabilityOffer::local(offer_ids()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        selection
            .require_optional(&id("link.l1"))
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityAbsent
    );
    assert!(selection.require_optional(&id("register")).is_ok());
    assert_eq!(
        selection
            .require_optional(&id("bridge.notify"))
            .unwrap_err()
            .outcome()
            .to_string(),
        "capability-withdrawn:bridge.notify"
    );
}

#[test]
fn a_peer_offering_a_withdrawn_identifier_is_refused() {
    let local = CapabilityOffer::local(offer_ids()).unwrap();
    let mut peer = CapabilityOffer::local(offer_ids()).unwrap();
    peer.ids.insert(id("secret.s2"));
    let error = negotiate(&local, &peer).unwrap_err();
    assert_eq!(
        error.outcome().to_string(),
        "capability-withdrawn:secret.s2"
    );
    // And an endpoint never offers one itself, nor anything unregistered such as pairing.
    assert!(CapabilityOffer::local([id("secret.s2")]).is_err());
    assert_eq!(
        CapabilityOffer::local([id("pairing.cpace")])
            .unwrap_err()
            .outcome()
            .to_string(),
        "unsupported-requirement:pairing.cpace"
    );
}

#[test]
fn a_withdrawn_identifier_is_refused_in_the_local_offer_too() {
    // An offer built without `CapabilityOffer::local`, whose fields are open, gets no pass.
    let mut local = CapabilityOffer::local(offer_ids()).unwrap();
    local.ids.insert(id("bridge.notify"));
    let peer = CapabilityOffer::local(offer_ids()).unwrap();
    assert_eq!(
        negotiate(&local, &peer).unwrap_err().outcome().to_string(),
        "capability-withdrawn:bridge.notify"
    );
    assert_eq!(
        negotiate(&peer, &local).unwrap_err().outcome().to_string(),
        "capability-withdrawn:bridge.notify"
    );
}

#[test]
fn an_identifier_outside_the_registry_is_never_usable_from_a_selection() {
    // A selection that was not produced by `negotiate` and names what this build does not know.
    let selection = CapabilitySelection {
        ids: BTreeSet::from([id("future.capability"), id("register")]),
    };
    assert!(selection.contains(&id("future.capability")));
    assert_eq!(
        selection
            .require_optional(&id("future.capability"))
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityAbsent
    );
    assert!(selection.require_optional(&id("register")).is_ok());

    // Nor is a withdrawn one, even when the selection names it.
    let selection = CapabilitySelection {
        ids: BTreeSet::from([id("secret.s2")]),
    };
    assert_eq!(
        selection
            .require_optional(&id("secret.s2"))
            .unwrap_err()
            .outcome()
            .to_string(),
        "capability-withdrawn:secret.s2"
    );
}

#[test]
fn mandatory_security_capabilities_cannot_be_negotiated_away() {
    let local = CapabilityOffer::local(offer_ids()).unwrap();
    let mut peer = local.clone();
    peer.ids.remove(&id("journal.authority.first"));
    let error = negotiate(&local, &peer).unwrap_err();
    assert_eq!(
        error.outcome().to_string(),
        "unsupported-requirement:journal.authority.first"
    );
    assert!(negotiate(&peer, &local).is_err());
}

#[test]
fn the_selection_is_what_both_offered_and_the_local_registry_knows() {
    let local = CapabilityOffer::local(offer_ids()).unwrap();
    let mut peer = local.clone();
    peer.ids.remove(&id("register"));
    peer.ids.insert(id("link.l1"));
    peer.ids.insert(id("future.capability"));
    let selection = negotiate(&local, &peer).unwrap();
    assert!(!selection.contains(&id("register")));
    assert!(!selection.contains(&id("link.l1")));
    assert!(!selection.contains(&id("future.capability")));
    for def in mandatory() {
        assert!(selection.contains(&def.capability_id()));
    }
}

#[test]
fn a_session_binds_offers_and_selection_to_proof_of_possession() {
    let keys = keys();
    let exporter = Some([64; 32]);
    let handshake = handshake(&keys, exporter);

    // The device checks the broker's signed challenge.
    let challenge = handshake
        .challenge
        .verify(&keys.broker.verifying_key())
        .unwrap();
    challenge.check(&handshake.hello).unwrap();

    // The broker checks the device's proof, certificate, and credential.
    let proof = handshake
        .prove
        .proof
        .verify(&keys.device.verifying_key())
        .unwrap();
    proof
        .check(&handshake.hello, &handshake.challenge, exporter)
        .unwrap();
    let certificate = handshake
        .prove
        .certificate
        .verify(&keys.other_device.verifying_key())
        .unwrap();
    assert_eq!(certificate.device_key, keys.device.verifying_key());

    // From then on, frame batches carry the session key's signature.
    let batch = FrameBatch {
        session: proof.session,
        batch: 1,
        frames: vec![Frame::wrap(1, &SessionResume::default()).unwrap()],
    };
    let signed = Signed::sign(batch.clone(), &keys.session).unwrap();
    assert!(signed.verify(&proof.session_key).is_ok());
    assert!(Signed::sign(batch, &keys.device).is_err());
}

#[test]
fn a_broker_that_alters_an_offer_breaks_the_session() {
    let keys = keys();
    let handshake = handshake(&keys, None);

    // Changing the signed challenge's offer fails its signature.
    let mut altered = handshake.challenge.clone();
    altered.statement.offer.ids.insert(id("link.l1"));
    assert_eq!(
        altered.verify(&keys.broker.verifying_key()).unwrap_err(),
        ProtoError::Crypto(CryptoError::VerificationFailed)
    );

    // A selection the offers do not produce is refused by the device.
    let mut stronger = handshake.challenge.statement.clone();
    stronger.selection.ids.insert(id("link.l1"));
    let resigned = Signed::sign(stronger, &keys.broker).unwrap();
    assert!(
        resigned
            .verify(&keys.broker.verifying_key())
            .unwrap()
            .check(&handshake.hello)
            .is_err()
    );

    // A challenge replayed from another hello does not match this device's proof.
    let mut other_hello = handshake.hello.clone();
    other_hello.nonce = [0; 32];
    assert!(handshake.challenge.statement.check(&other_hello).is_err());
    assert!(
        handshake
            .prove
            .proof
            .statement
            .check(&other_hello, &handshake.challenge, None)
            .is_err()
    );
}

#[test]
fn the_tls_exporter_must_match_the_connection() {
    let keys = keys();
    let handshake = handshake(&keys, Some([64; 32]));
    let proof = &handshake.prove.proof.statement;
    assert!(
        proof
            .check(&handshake.hello, &handshake.challenge, Some([65; 32]))
            .is_err()
    );
    assert!(
        proof
            .check(&handshake.hello, &handshake.challenge, None)
            .is_err()
    );
}

/// PRD §19: a client from before the proof could carry its authority's certificate leaves it out,
/// and is read as it always was.
#[test]
fn a_proof_reads_with_and_without_an_authority_certificate() {
    let mut prove = handshake(&keys(), None).prove;
    for authority in [None, Some(vec![1, 2, 3])] {
        prove.authority = authority;
        let bytes = rtk_codec::to_vec(&prove).unwrap();
        assert_eq!(
            rtk_codec::from_slice::<SessionProve>(&bytes).unwrap(),
            prove
        );
    }
}
