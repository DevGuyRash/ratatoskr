use rtk_api::{Operation, Request, dto::*, ops};
use rtk_types::*;
use serde_json::json;

fn message_ref() -> MessageRef {
    MessageRef {
        space: SpaceId::from_bytes([1; 16]),
        seq: Seq(5),
        header_digest: HeaderDigest::from_bytes([2; 32]),
    }
}

fn assert_request(request: Request) {
    let arguments = request.arguments_json().unwrap();
    assert_eq!(
        request
            .operation()
            .spec()
            .decode_request(&arguments)
            .unwrap(),
        request
    );
    assert_eq!(
        Request::from_json(&serde_json::to_vec(&request).unwrap()).unwrap(),
        request
    );
    let schema = request.operation().spec().request_schema();
    assert!(
        jsonschema::validator_for(&schema)
            .unwrap()
            .is_valid(&serde_json::from_slice::<serde_json::Value>(&arguments).unwrap())
    );
}

#[test]
fn messaging_references_attachments_and_domain_requests_round_trip() {
    let message = message_ref();
    let base = MessageSendRequest {
        space: message.space,
        thread: Some(ThreadId::from_bytes([3; 16])),
        text: "hello @member".into(),
        idempotency_key: RequestId::from_bytes([4; 16]),
        reply_to: Some(message),
        quote: Some(
            Rce::new(&rtk_proto::Quote {
                excerpt: rtk_proto::Excerpt::Text("hello".into()),
                excerpt_digest: [5; 32],
            })
            .unwrap(),
        ),
        mentions: vec![
            Rce::new(&rtk_proto::Mention {
                target: rtk_proto::MentionTarget::Principal(PrincipalId::from_bytes([6; 16])),
                start: 6,
                end: 13,
            })
            .unwrap(),
        ],
        refs: vec![],
        attachments: vec![],
        wake: WakeLevel::Normal,
        wake_targets: vec![],
        retention: None,
        burn: None,
        derivative_policy: None,
    };
    for source in [
        AttachmentSource::Inline {
            data: vec![0, 1, 255],
        },
        AttachmentSource::LocalFile {
            path: "/tmp/large-attachment".into(),
        },
        AttachmentSource::Stored { message, index: 0 },
    ] {
        let mut request = base.clone();
        request.attachments.push(AttachmentInput {
            name: "report.txt".into(),
            media_type: "text/plain".into(),
            source,
        });
        assert_request(Request::MessageSend(request.clone()));
        assert_request(Request::Preflight(PreflightRequest {
            action: PreflightAction::Send(request),
            cached_only: true,
        }));
    }
    assert_request(Request::RequestSubmit(RequestSubmitRequest {
        space: message.space,
        thread: ThreadId::from_bytes([3; 16]),
        request: RequestId::from_bytes([4; 16]),
        operation: "example.build".into(),
        args: json!({"target":"release"}),
        capability_ref: None,
        parent_request: None,
        deadline: Timestamp::from_millis(5000),
        wake: WakeLevel::None,
        targets: vec![],
        idempotency_key: RequestId::from_bytes([4; 16]),
    }));
    assert_request(Request::BundleImport(BundleImportRequest {
        path: Some("/tmp/bundle.rtk".into()),
        qr_parts: vec![],
    }));
}

#[test]
fn secret_ingestion_transports_metadata_only_and_rejects_noncanonical_records() {
    let metadata = rtk_proto::IngestRequest {
        space: message_ref().space,
        display_name: "service credential".into(),
        kind: SecretKind::Token,
        origin: rtk_proto::IngestOrigin::Generate,
        declared_entropy_bits: None,
        policy: vec![],
        recipients: vec![],
        value_len: 32,
    };
    let record = Rce::new(&metadata).unwrap();
    assert_eq!(record.decode().unwrap(), metadata);
    assert_request(Request::SecretPut(SecretPutRequest {
        metadata: record.clone(),
    }));
    let mut value = json!({"metadata":record});
    value["value"] = json!("must never reach this endpoint");
    assert!(
        ops::SecretPut::spec()
            .decode_request(&serde_json::to_vec(&value).unwrap())
            .is_err()
    );
    let mut malformed = record.as_bytes().to_vec();
    malformed.push(0);
    assert!(Rce::<rtk_proto::IngestRequest>::from_bytes(malformed).is_err());
}

#[test]
fn all_seventeen_explain_targets_are_available_through_the_same_dto() {
    let principal = PrincipalId::from_bytes([1; 16]);
    let registration = RegistrationId::from_bytes([2; 16]);
    let request = RequestId::from_bytes([3; 16]);
    let targets = vec![
        ExplainTarget::Request(request),
        ExplainTarget::Message(message_ref()),
        ExplainTarget::Wake(message_ref()),
        ExplainTarget::Revocation(Rce::new(&rtk_proto::RevocationId::from_bytes([4; 16])).unwrap()),
        ExplainTarget::Device(DeviceId::from_bytes([5; 16])),
        ExplainTarget::Controller(principal),
        ExplainTarget::Key(Rce::new(&rtk_proto::ControllerKeyId::from_bytes([6; 32])).unwrap()),
        ExplainTarget::Link(LinkId::from_bytes([7; 16])),
        ExplainTarget::Webhook(registration),
        ExplainTarget::Bridge(registration),
        ExplainTarget::Notify(registration),
        ExplainTarget::Secret(SecretHandleId::from_bytes([8; 16])),
        ExplainTarget::Locator(
            Rce::new(&rtk_proto::Locator {
                key_id: rtk_proto::LocatorKeyId([9; 16]),
                sealed: vec![1, 2, 3],
            })
            .unwrap(),
        ),
        ExplainTarget::JoinRequest(request),
        ExplainTarget::Consent(principal),
        ExplainTarget::Disclosure(Rce::new(&rtk_proto::LedgerId::from_bytes([10; 16])).unwrap()),
        ExplainTarget::Bound(Param::QL),
    ];
    assert_eq!(targets.len(), 17);
    for target in targets {
        assert_request(Request::Explain(ExplainRequest {
            target,
            diagram: true,
        }));
    }
}

#[test]
fn preflight_reports_unknown_consent_and_full_template_policy() {
    let result = PreflightResult {
        snapshot: PolicySnapshotId([1; 32]),
        cached_only: true,
        advisory: true,
        label: ConfidentialityLabel::Sealed,
        open_paths: vec![],
        label_history: vec![],
        destinations: vec![],
        recipients: vec![RecipientPrediction {
            principal: PrincipalId::from_bytes([2; 16]),
            reached: Prediction::Unknown,
            flagged: Prediction::Unknown,
            wake: None,
            outcome: Some(Outcome::Unknown),
        }],
        burn_conflicts: vec![Outcome::BurnConflictsRetentionFloor],
        registration: None,
        secrets: vec![],
        aggregate_rate: None,
        effect: EffectClass::E1,
        approval_required: true,
        ceremony_required: true,
        unavailable: vec![],
        template_policy: Some(Rce::new(&rtk_policy::SpaceTemplate::Team.policy()).unwrap()),
    };
    let response = ops::Preflight::response(Reply::Completed { result }).unwrap();
    let bytes = serde_json::to_vec(&response).unwrap();
    ops::Preflight::spec().validate_response(&bytes).unwrap();
    assert_eq!(
        serde_json::from_slice::<Response<PreflightResult>>(&bytes).unwrap(),
        response
    );
    assert!(
        jsonschema::validator_for(&ops::Preflight::spec().response_schema())
            .unwrap()
            .is_valid(&json!(response))
    );
}

proptest::proptest! {
    #[test]
    fn foreign_record_parser_is_total(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096)) {
        let _ = Rce::<rtk_proto::IngestRequest>::from_bytes(bytes);
    }
}
