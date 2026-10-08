use std::collections::BTreeSet;

use rtk_api::{Operation, OperationId, Request, dto::*, operation, operations, ops, outcomes};
use rtk_types::{HasOutcome, Outcome, ProposalId, SpaceId};
use serde_json::json;

#[test]
fn command_families_and_excluded_primitives() {
    // The actual §17.2 CLI list, independently of the registry macro.
    for command in "up install send inbox ack claim result accept approve confirm reconcile explain preflight rehearse space template dm pair join role grant consent controller link paste locate state secret webhook bridge notify gateway call bundle notice andon burn checkpoint enroll device key recover report daemon".split_whitespace() {
        assert!(operations().iter().any(|s| s.cli.split_whitespace().next() == Some(command)), "{command}");
    }
    let mut ids = BTreeSet::new();
    let mut schemas = BTreeSet::new();
    for spec in operations() {
        assert!(ids.insert(spec.id));
        assert!(schemas.insert(spec.schema_id()));
        assert_eq!(spec.id.to_string().parse::<OperationId>().unwrap(), spec.id);
        assert_eq!(operation(spec.id.as_str()).unwrap().id, spec.id);
    }
    assert_eq!(ids.len(), OperationId::ALL.len());
    for name in [
        "people.search",
        "contacts.discover",
        "presence",
        "typing",
        "document.crdt",
        "paste.anonymous",
        "message.sealed-sender",
        "secret.sign",
        "secret.mac",
        "secret.decrypt",
        "currency.transfer",
    ] {
        assert_eq!(
            operation(name).err().unwrap().outcome(),
            Outcome::CapabilityAbsent
        );
    }
}

#[test]
fn exit_table_is_total_unambiguous_and_round_trips() {
    let mut families = BTreeSet::new();
    let mut spellings = BTreeSet::new();
    let schema = serde_json::to_value(outcomes::schema(&outcomes::OutcomeFamily::ALL)).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    for (family, code, examples) in outcomes::exit_code_table() {
        assert!(families.insert(family));
        assert!(!examples.is_empty());
        for outcome in examples {
            assert_eq!(outcomes::family(&outcome), Some(family));
            assert_eq!(outcomes::exit_code(&outcome), code);
            assert!(spellings.insert(outcome.to_string()));
            assert_eq!(outcome.to_string().parse::<Outcome>().unwrap(), outcome);
            let value = serde_json::to_value(&outcome).unwrap();
            assert!(validator.is_valid(&value), "{outcome}");
            assert_eq!(serde_json::from_value::<Outcome>(value).unwrap(), outcome);
        }
    }
    assert_eq!(families.len(), outcomes::OutcomeFamily::ALL.len());
    for unknown in [
        Outcome::Unknown,
        Outcome::TimedOut,
        Outcome::OutcomeUnknown { reason: None },
        Outcome::ViewConsumedUnconfirmed,
    ] {
        assert_eq!(outcomes::exit_code(&unknown), 6);
    }
}

#[test]
fn dto_round_trip_preserves_native_ids_and_ceremony() {
    let request = SpaceRequest {
        space: SpaceId::from_bytes([17; 16]),
    };
    let bytes = serde_json::to_vec(&request).unwrap();
    let Request::SpaceGet(decoded) = ops::SpaceGet::spec().decode_request(&bytes).unwrap() else {
        panic!("wrong dispatch variant")
    };
    assert_eq!(decoded, request);
    let proposal = ProposalId::from_bytes([23; 16]);
    let response = ops::Confirm::response(Reply::ceremony(proposal)).unwrap();
    let encoded = serde_json::to_vec(&response).unwrap();
    assert_eq!(
        serde_json::from_slice::<Response<Committed>>(&encoded).unwrap(),
        response
    );
    ops::Confirm::spec().validate_response(&encoded).unwrap();
    assert_eq!(response.reply.exit_code(), 7);
    assert_eq!(response.reply.outcome(), Some(&Outcome::CeremonyRequired));
    assert!(Reply::<Empty>::refused(Outcome::CeremonyRequired).is_err());
}

#[test]
fn malformed_or_mismatched_contracts_are_rejected() {
    assert!(
        ops::SpaceGet::spec()
            .decode_request(br#"{"space":"not-an-id"}"#)
            .is_err()
    );
    let mut request = serde_json::to_value(SpaceRequest {
        space: SpaceId::from_bytes([0; 16]),
    })
    .unwrap();
    request["unexpected"] = json!(true);
    assert!(
        ops::SpaceGet::spec()
            .decode_request(&serde_json::to_vec(&request).unwrap())
            .is_err()
    );
    assert!(Request::from_json(br#"{"operation":"people.search","arguments":{}}"#).is_err());
    let mut response = serde_json::to_value(
        ops::DaemonStop::response(Reply::refused(Outcome::PolicyDenied).unwrap()).unwrap(),
    )
    .unwrap();
    response["schema"] = json!("cli.json.inbox");
    assert!(
        ops::DaemonStop::spec()
            .validate_response(&serde_json::to_vec(&response).unwrap())
            .is_err()
    );
    assert!(ops::Pair::response(Reply::Completed { result: Empty {} }).is_err());
    let refused = ops::Pair::response(Reply::refused(Outcome::CapabilityAbsent).unwrap()).unwrap();
    ops::Pair::spec()
        .validate_response(&serde_json::to_vec(&refused).unwrap())
        .unwrap();
}

#[test]
fn page_bounds_and_view_once_unknown_are_part_of_the_contract() {
    for limit in [0, MAX_PAGE_ITEMS + 1] {
        assert!(
            ops::SpaceList::spec()
                .decode_request(
                    &serde_json::to_vec(&PageRequest {
                        limit,
                        ..PageRequest::default()
                    })
                    .unwrap()
                )
                .is_err()
        );
    }
    assert!(ops::MessageRead::spec().allows(&Outcome::ViewConsumedUnconfirmed));
}

proptest::proptest! {
    #[test]
    fn untrusted_request_parser_is_total(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096)) {
        let _ = Request::from_json(&bytes);
        let _ = ops::SecretPut::spec().decode_request(&bytes);
    }
}
