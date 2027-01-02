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
        automatic: None,
        quote: Some(QuoteInput {
            excerpt: rtk_proto::Excerpt::Text("hello".into()),
        }),
        mentions: vec![rtk_proto::Mention {
            target: rtk_proto::MentionTarget::Principal(PrincipalId::from_bytes([6; 16])),
            start: 6,
            end: 13,
        }],
        role_mentions: vec![],
        audience: vec![],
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
        AttachmentSource::Staged {
            upload: TransferId([9; 16]),
        },
        AttachmentSource::Stored { message, index: 0 },
    ] {
        let mut request = base.clone();
        request.attachments.push(AttachmentInput {
            expires_after: None,
            expires_at: Some(Timestamp::from_millis(12000)),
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
        budget_claim: Some(RequestBudget {
            ledger: "42".repeat(16),
            amount: 15,
        }),
        role: None,
        independently_reproducible_evidence: false,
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
        uploads: vec![TransferId([9; 16])],
    }));
}

#[test]
fn secret_ingestion_transports_metadata_only_and_rejects_noncanonical_records() {
    let metadata = SecretMetadataInput {
        recipient_devices: Default::default(),
        space: message_ref().space,
        display_name: "service credential".into(),
        kind: SecretKind::Token,
        origin: rtk_proto::IngestOrigin::Generate,
        declared_entropy_bits: None,
        production: false,
        creator_declares_minting: false,
        policy: SecretPolicyInput {
            bound_uses: vec![],
            contained_uses: vec![],
            veiled_uses: vec![],
            relay_to: vec![],
            max_relay_depth: 0,
            relay_approvers: vec![],
            budget: SecretBudgetInput::Partitioned {
                uses: 5,
                slices: vec![SecretBudgetSlice {
                    recipient: PrincipalId::from_bytes([2; 16]),
                    size: 5,
                }],
            },
            expiry: Timestamp::from_millis(5000),
            reveal: SecretRevealPolicy::Never,
            acknowledgments: vec![],
            adapter_domain: None,
            require_charged: true,
            high_value: false,
            require_attested: false,
            q_l: Some(16),
        },
        recipients: vec![PrincipalId::from_bytes([2; 16])],
        value_len: 32,
    };
    let record = metadata;
    assert_request(Request::SecretPut(SecretPutRequest {
        mint: None,
        source: Default::default(),
        metadata: record.clone(),
        generate: None,
        exchange: None,
        rotates: None,
    }));
    assert_request(Request::SecretPut(SecretPutRequest {
        mint: None,
        source: Default::default(),
        metadata: record.clone(),
        generate: Some(SecretGenerateInput::Token { bytes: 32 }),
        exchange: None,
        rotates: None,
    }));
    let mut value = json!({"metadata":record});
    value["value"] = json!("must never reach this endpoint");
    assert!(
        ops::SecretPut::spec()
            .decode_request(&serde_json::to_vec(&value).unwrap())
            .is_err()
    );
}

#[test]
fn all_explain_targets_are_available_through_the_same_dto() {
    let principal = PrincipalId::from_bytes([1; 16]);
    let registration = RegistrationId::from_bytes([2; 16]);
    let request = RequestId::from_bytes([3; 16]);
    let targets = vec![
        ExplainTarget::Budget(Rce::new(&rtk_delivery::BudgetId([11; 16])).unwrap()),
        ExplainTarget::Request(request),
        ExplainTarget::Message(message_ref()),
        ExplainTarget::Wake(message_ref()),
        ExplainTarget::Revocation(RevocationId([4; 16])),
        ExplainTarget::Device(DeviceId::from_bytes([5; 16])),
        ExplainTarget::Controller(principal),
        ExplainTarget::Key(ControllerKeyId([6; 32])),
        ExplainTarget::Link(LinkId::from_bytes([7; 16])),
        ExplainTarget::Webhook(registration),
        ExplainTarget::Bridge(registration),
        ExplainTarget::Notify(registration),
        ExplainTarget::Secret(SecretHandleId::from_bytes([8; 16])),
        ExplainTarget::SecretLedger {
            handle: SecretHandleId::from_bytes([8; 16]),
            after: 12,
        },
        ExplainTarget::Locator(
            Rce::new(&rtk_proto::Locator {
                key_id: rtk_proto::LocatorKeyId([9; 16]),
                sealed: vec![1, 2, 3],
            })
            .unwrap(),
        ),
        ExplainTarget::JoinRequest(request),
        ExplainTarget::Consent(principal),
        ExplainTarget::Disclosure(LedgerId([10; 16])),
        ExplainTarget::Bound(Param::QL),
    ];
    assert_eq!(targets.len(), 19);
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
        reservation_maximum: None,
        conditions: Default::default(),
        unknown: vec![],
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
        andons: vec![],
        absence_warning: None,
        space_creation: None,
        template_policy: Some(rtk_policy::SpaceTemplate::Team.policy()),
    };
    assert_eq!(
        serde_json::to_value(&result).unwrap()["template_policy"]["webhooks_allowed"],
        true
    );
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

/// What the broker client holds is a delivery it could not apply or a queued message it could
/// not prepare; the daemon status says which, and a send names the message and its space only
/// when the failure was tied to them. The DTO and the published response schema agree on every
/// form, and on what is not one.
#[test]
fn daemon_status_names_what_the_broker_client_holds() {
    let corpus: serde_json::Value =
        serde_json::from_str(include_str!("golden/responses.json")).unwrap();
    let spec = ops::DaemonStatus::spec();
    let space = SpaceId::from_bytes([7; 16]);
    let entry = "0123456789abcdef0123456789abcdef";
    let forms = [
        (
            json!({"kind":"delivery","space":space,"seq":Seq(17),"outcome":"failed"}),
            true,
        ),
        (
            json!({"kind":"send","space":space,"entry":entry,"outcome":"failed"}),
            true,
        ),
        (
            json!({"kind":"send","space":space,"outcome":"failed"}),
            true,
        ),
        (json!({"kind":"send","outcome":"failed"}), true),
        (
            json!({"kind":"send","entry":"not-hex","outcome":"failed"}),
            false,
        ),
        (json!({"kind":"send","space":space}), false),
        (
            json!({"kind":"delivery","space":space,"outcome":"failed"}),
            false,
        ),
        (json!({"kind":"queue","outcome":"failed"}), false),
        (
            json!({"kind":"session","step":"start","outcome":"failed"}),
            true,
        ),
        (
            json!({"kind":"session","step":"resume","outcome":"failed"}),
            true,
        ),
        (
            json!({"kind":"session","step":"reports","outcome":"failed"}),
            true,
        ),
        (json!({"kind":"session","outcome":"failed"}), false),
        (
            json!({"kind":"session","step":"flush","outcome":"failed"}),
            false,
        ),
        (json!({"kind":"session","step":"start"}), false),
    ];
    for (held, valid) in forms {
        let mut response = corpus["daemon.status"].clone();
        response["reply"]["result"]["held"] = held.clone();
        let bytes = serde_json::to_vec(&response).unwrap();
        assert_eq!(spec.validate_response(&bytes).is_ok(), valid, "{held}");
        let decoded = serde_json::from_value::<DaemonStatus>(response["reply"]["result"].clone());
        assert_eq!(decoded.is_ok(), valid, "{held}");
        if let Ok(status) = decoded {
            assert_eq!(json!(status.held), held);
        }
    }
    // A status that holds nothing says nothing.
    let status: DaemonStatus =
        serde_json::from_value(corpus["daemon.status"]["reply"]["result"].clone()).unwrap();
    assert_eq!(status.held, None);
    assert!(json!(status).get("held").is_none());
}

proptest::proptest! {
    #[test]
    fn foreign_record_parser_is_total(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096)) {
        let _ = Rce::<rtk_proto::IngestRequest>::from_bytes(bytes);
    }
}

/// The request bodies of `link.create`, `link.open`, `link.post` and `paste` before the private
/// handoffs and the drop box quota were added decode unchanged, and a reply without them
/// decodes as one that carries no handoff.
#[test]
fn link_requests_and_views_of_the_earlier_layout_still_decode() {
    let id =
        |byte: u8| serde_json::to_value(LinkId::from_bytes([byte; 16])).expect("an ID serializes");
    let space = serde_json::to_value(SpaceId::from_bytes([2; 16])).unwrap();
    let message = serde_json::to_value(message_ref()).unwrap();
    let create = json!({
        "shortener": null, "space": space, "level": "L1", "verb": "view", "mode": "repeatable",
        "messages": [message], "expiry": 1_791_000_000_000_u64, "rights": [],
        "gateway": null, "approval": null,
    });
    let create: LinkCreateRequest = serde_json::from_value(create).unwrap();
    assert!(create.passphrase_transfer.is_none() && create.uses.is_none());
    let open: LinkOpenRequest =
        serde_json::from_value(json!({"link": id(7), "capability_ref": null})).unwrap();
    assert!(open.credential_transfer.is_none() && open.passphrase_transfer.is_none());
    let post: LinkPostRequest = serde_json::from_value(json!({
        "link": id(7), "ciphertext": "AQID", "idempotency_key": serde_json::to_value(RequestId::from_bytes([9; 16])).unwrap(),
    }))
    .unwrap();
    assert!(post.credential_transfer.is_none() && post.passphrase_transfer.is_none());
    let view: LinkView = serde_json::from_value(json!({
        "link": id(7), "level": "L1", "verb": "view", "mode": "repeatable",
        "public_url": "https://broker.example/l/AB", "expiry": 1_791_000_000_000_u64,
        "credential_proposal": null, "revoked": false,
    }))
    .unwrap();
    assert!(view.credential_transfer.is_none() && view.credential_size.is_none());
    // A request that does not use the new fields serializes exactly as it did.
    assert!(
        !serde_json::to_string(&create)
            .unwrap()
            .contains("passphrase_transfer")
    );
}

#[test]
fn preflight_preserves_each_supported_operation_and_its_arguments() {
    let requests: serde_json::Value =
        serde_json::from_str(include_str!("golden/requests.json")).unwrap();
    for operation in [
        "message.send",
        "link.create",
        "webhook.register",
        "bridge.attach",
        "notify.add",
        "secret.put",
        "secret.use",
        "space.create",
        "template.apply",
        "request.submit",
    ] {
        let mut expected = json!({"operation": operation, "arguments": requests[operation]});
        let action: PreflightAction = serde_json::from_value(expected.clone()).unwrap();
        if operation == "request.submit" {
            // The legacy fixture omits the optional §8.4 evidence flag.
            expected["arguments"]["independently_reproducible_evidence"] = json!(false);
        }
        assert_eq!(json!(action), expected, "{operation}");
    }
    let unsupported = json!({"operation": "daemon.status", "arguments": requests["daemon.status"]});
    assert!(serde_json::from_value::<Request>(unsupported.clone()).is_ok());
    assert!(serde_json::from_value::<PreflightAction>(unsupported).is_err());
}

#[test]
fn listing_edits_preserve_explicit_withdrawals_through_typed_forwarding() {
    for operation in [ops::DirectoryList::spec(), ops::DirectoryEdit::spec()] {
        for field in [
            "wake_tier",
            "declared_reach",
            "declared_enforcement",
            "declared_disclosure",
        ] {
            let input = json!({"card": {(field): null, "name": "Worker"}});
            let request = operation
                .decode_request(&serde_json::to_vec(&input).unwrap())
                .unwrap();
            let forwarded: serde_json::Value =
                serde_json::from_slice(&request.arguments_json().unwrap()).unwrap();
            assert_eq!(forwarded, input);
            assert_request(request);
        }
    }
}

#[test]
fn a_burn_request_names_a_message_dependency_only() {
    let request = RequestId::from_bytes([31; 16]);
    let choice = json!({"request":request,"triggers":["on-dispute-close"]});
    let burn: MessageBurnChoice = serde_json::from_value(choice.clone()).unwrap();
    assert_eq!(burn.request, Some(request));
    assert!(serde_json::from_value::<BurnChoice>(choice).is_err());
}
