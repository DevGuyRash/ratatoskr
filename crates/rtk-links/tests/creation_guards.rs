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

#[test]
fn broker_refuses_dropbox_creation_without_the_holder_factor() {
    let plan = prepare(
        spec(240, LinkLevel::L1, LinkVerb::Post),
        &authority(),
        NOW,
        &registry(),
    )
    .unwrap();
    let event = plan
        .disclosure_event(attempt(240), &effect_key(), &signer())
        .unwrap();
    let ledger = ledger_from_event(event.clone());
    let fragment =
        urls::Fragment::generate(rtk_net::Origin::parse("https://broker.example").unwrap());
    let descriptor = dropbox::seal_box(
        plan.declaration(),
        &fragment,
        None,
        &signer(),
        &mut rtk_crypto::SeededRng::from_u64(240),
    )
    .unwrap();
    let frame = NewLink::dropbox(
        plan.activate(&ledger, &effect_key(), NOW).unwrap(),
        descriptor,
    )
    .unwrap()
    .into_request(vec![1], event, &signer())
    .unwrap();
    CreateRequest::verify(frame.clone(), &certificate(), &ledger, NOW).unwrap();
    let mut without_factor = serde_json::to_value(&frame.statement).unwrap();
    without_factor["record"]["credential_hash"] = serde_json::Value::Null;
    let without_factor = serde_json::from_value(without_factor).unwrap();
    assert!(
        CreateRequest::verify(
            Signed::sign(without_factor, &signer()).unwrap(),
            &certificate(),
            &ledger,
            NOW
        )
        .is_err()
    );
}

#[test]
fn configured_link_lifetimes_preserve_explicit_expiry_burn_caps_and_level_maxima() {
    let settings = OperationalDefaults {
        link_l0_lifetime: DurationMs::from_days(20),
        link_l1_lifetime: DurationMs::from_days(2),
        link_l2_lifetime: DurationMs::from_days(3),
        link_l3_lifetime: DurationMs::from_mins(10),
        ticket_lifetime: DurationMs::from_hours(4),
        ..Default::default()
    };
    for (level, verb, duration) in [
        (LinkLevel::L0, LinkVerb::View, DurationMs::from_days(20)),
        (LinkLevel::L1, LinkVerb::View, DurationMs::from_days(2)),
        (LinkLevel::L2, LinkVerb::View, DurationMs::from_days(3)),
        (LinkLevel::L3, LinkVerb::View, DurationMs::from_mins(10)),
        (
            LinkLevel::L1,
            LinkVerb::JoinGuest,
            DurationMs::from_hours(4),
        ),
        (LinkLevel::L2, LinkVerb::Enroll, DurationMs::from_hours(4)),
    ] {
        let plan = prepare_with_defaults(
            spec(99, level, verb),
            &authority(),
            NOW,
            &registry(),
            &settings,
        )
        .unwrap();
        assert_eq!(plan.declaration().expiry, NOW.saturating_add(duration));
    }
    let explicit = NOW.saturating_add(DurationMs::from_hours(12));
    let mut input = spec(99, LinkLevel::L1, LinkVerb::View);
    input.expiry = Some(explicit);
    assert_eq!(
        prepare_with_defaults(input, &authority(), NOW, &registry(), &settings)
            .unwrap()
            .declaration()
            .expiry,
        explicit
    );
    let mut auth = authority();
    let ceiling = NOW.saturating_add(DurationMs::from_hours(1));
    auth.ceiling_at = Some(ceiling);
    assert_eq!(
        prepare_with_defaults(
            spec(99, LinkLevel::L1, LinkVerb::View),
            &auth,
            NOW,
            &registry(),
            &settings
        )
        .unwrap()
        .declaration()
        .expiry,
        ceiling
    );
    let invalid = OperationalDefaults {
        link_l3_lifetime: DurationMs::from_hours(25),
        ..settings
    };
    assert_eq!(
        prepare_with_defaults(
            spec(99, LinkLevel::L3, LinkVerb::View),
            &authority(),
            NOW,
            &registry(),
            &invalid
        )
        .err()
        .unwrap()
        .outcome(),
        Outcome::BoundViolated {
            parameter: Param::LinkL3Lifetime
        }
    );
}
