mod common;
use common::*;
use rtk_links::{machine::*, wire::CreateRequest, *};
use rtk_proto::{AttemptEvent, Signed};
use rtk_types::*;

#[test]
fn creation_frame_must_match_creator_ledger_and_canonical_row() {
    let plan = prepare(
        spec(232, LinkLevel::L0, LinkVerb::View),
        &authority(),
        NOW,
        &registry(),
    )
    .unwrap();
    let event = plan
        .disclosure_event(attempt(232), &effect_key(), &signer())
        .unwrap();
    let ledger = ledger_from_event(event.clone());
    let frame = NewLink::new(
        plan.activate(&ledger, &effect_key(), NOW).unwrap(),
        None,
        None,
    )
    .unwrap()
    .into_request(vec![1], event.clone(), &signer())
    .unwrap();
    CreateRequest::verify(frame.clone(), &certificate(), &ledger, NOW).unwrap();

    for cert in [
        rtk_proto::DeviceCertificate {
            principal: PrincipalId::from_bytes([77; 16]),
            ..certificate()
        },
        rtk_proto::DeviceCertificate {
            device: DeviceId::from_bytes([77; 16]),
            ..certificate()
        },
    ] {
        assert!(CreateRequest::verify(frame.clone(), &cert, &ledger, NOW).is_err());
    }
    // Individually valid signatures are insufficient: this attempt was not journaled.
    let mut record = event.record().statement.clone();
    let mut intent = event.disclosure().unwrap().statement.clone();
    record.attempt_id = AttemptId::from_bytes([233; 16]);
    intent.attempt_id = record.attempt_id;
    let mut different = frame.statement.clone();
    different.attempt = AttemptEvent::new(
        Signed::sign(record, &signer()).unwrap(),
        Some(Signed::sign(intent, &signer()).unwrap()),
        Default::default(),
    )
    .unwrap();
    assert!(
        CreateRequest::verify(
            Signed::sign(different, &signer()).unwrap(),
            &certificate(),
            &ledger,
            NOW
        )
        .is_err()
    );

    // Even a creator-signed frame cannot import a pre-mutated state as a fresh link.
    let mut noncanonical = serde_json::to_value(&frame.statement).unwrap();
    noncanonical["record"]["redemptions"] = 1.into();
    let noncanonical = serde_json::from_value(noncanonical).unwrap();
    assert!(
        CreateRequest::verify(
            Signed::sign(noncanonical, &signer()).unwrap(),
            &certificate(),
            &ledger,
            NOW
        )
        .is_err()
    );
}
