use rtk_api::{OperationId, operation};
use rtk_types::{
    DeviceId, HeaderDigest, MessageRef, PrincipalId, RequestId, Seq, SpaceId, ThreadId,
};
use serde_json::{Value, json};

fn check(id: &str, value: Value) {
    let spec = operation(id).unwrap();
    let bytes = serde_json::to_vec(&value).unwrap();
    let decoded = spec
        .decode_request(&bytes)
        .unwrap_or_else(|e| panic!("{id}: {e}"));
    assert_eq!(
        serde_json::from_slice::<Value>(&decoded.arguments_json().unwrap()).unwrap(),
        value
    );
    assert!(
        jsonschema::validator_for(&spec.request_schema())
            .unwrap()
            .is_valid(&value),
        "{id}"
    );
}

#[test]
fn authored_intent_uses_json_objects_instead_of_rce() {
    let space = SpaceId::from_bytes([1; 16]);
    let request = RequestId::from_bytes([2; 16]);
    check(
        "state.write",
        json!({"space":space,"write":{"register":"plan","value":{"step":"review"},"if_seq":null}}),
    );
    check(
        "notice.post",
        json!({"space":space,"notice":{"text":"maintenance","scope":"space","expiry":1000,"supersedes":null}}),
    );
    check(
        "progress.send",
        json!({"space":space,"progress":{"request":request,"note":"ready"}}),
    );
    check(
        "andon",
        json!({"space":space,"control":"pause-dispatch","scope":"space","raised":true}),
    );
    check(
        "locate",
        json!({"target":{"space":space,"kind":"message","seq":1,"header_digest":HeaderDigest::from_bytes([3;32])},"web":false}),
    );
    check(
        "explain",
        json!({"target":{"kind":"revocation","id":"01".repeat(16)},"diagram":false}),
    );
    let message = MessageRef {
        space,
        seq: Seq(1),
        header_digest: HeaderDigest::from_bytes([3; 32]),
    };
    check(
        "message.send",
        json!({"space":space,"thread":null,"text":"hello @member", "idempotency_key":request,"reply_to":message,
        "quote":{"excerpt":{"text":"hello"}}, "mentions":[{"target":{"principal":PrincipalId::from_bytes([4;16])},"start":6,"end":13}],
        "refs":[],"attachments":[],"wake":"none","wake_targets":[],"retention":{"floor":0,"ceiling":1000},"burn":{"triggers":["view-once"],"hide_until_floor":true},"derivative_policy":null,
        "automatic":null,"role_mentions":[]}),
    );
    assert_eq!(
        operation("state.write").unwrap().id,
        OperationId::StateWrite
    );
}

#[test]
fn endpoint_signed_operations_accept_unsigned_intent() {
    let space = SpaceId::from_bytes([1; 16]);
    check(
        "join",
        json!({"space":space,"note":"Please admit me","introduction":null}),
    );
    for resolution in ["confirmed-done", "confirmed-not-done", "abandoned"] {
        check(
            "reconcile",
            json!({"request":RequestId::from_bytes([3;16]),"attempt":rtk_types::AttemptId::from_bytes([2;16]),"resolution":resolution,"note":"Checked with the recipient"}),
        );
    }
    let changes = json!([
        {"kind":"add-deny","subject":"anyone","action":"wake","scope":{"space":space},"bridge":null},
        {"kind":"change-decision","rule":0,"decision":"ask"},
        {"kind":"lower-ceiling","rule":1,"ceiling":"none"},
        {"kind":"shorten-expiry","rule":2,"expiry":1000},
        {"kind":"restrict-allow","rule":3,"subject":{"principal":PrincipalId::from_bytes([3;16])},"scope":null}
    ]);
    check(
        "consent.narrow",
        json!({"base_version":7,"changes":changes}),
    );
    check(
        "consent.withdraw",
        json!({"base_version":7,"changes":[{"kind":"withdraw-bridge","target":{"attachment":rtk_types::RegistrationId::from_bytes([4;16])},"scope":"global"}]}),
    );
    for change in [
        json!({"kind":"change-decision","rule":0,"decision":"allow"}),
        json!({"kind":"remove-deny","rule":0}),
    ] {
        assert!(
            operation("consent.narrow")
                .unwrap()
                .decode_request(
                    &serde_json::to_vec(&json!({"base_version":7,"changes":[change]})).unwrap()
                )
                .is_err()
        );
    }
    let policy = json!({"bound_uses":[{"adapter":"http","operation":"get-record","parameters":{"id":{"kind":"enumeration","values":["123"]}},"charged":true,"twin":null}],
        "contained_uses":[{"form":{"kind":"http-header","name":"Authorization"},"destination":{"kind":"origin","origin":"https://api.example","method":"GET","path_prefix":"/records/"},"rate":{"uses":1,"per":60000}}],"veiled_uses":[{"form":{"kind":"stdin"},"executable_digest":"01".repeat(32),"arguments":["inspect"],"alphabet_bits":2}],"relay_to":[],"max_relay_depth":0,"budget":{"mode":"partitioned","uses":5,"slices":[{"recipient":PrincipalId::from_bytes([6;16]),"size":5}]},"expiry":1000,"reveal":"never","acknowledgments":[],"adapter_domain":null,"require_charged":true,"high_value":false,"require_attested":false,"q_l":16});
    check(
        "secret.put",
        json!({"metadata":{"space":space,"display_name":"service","kind":"token","origin":"import","declared_entropy_bits":128,"production":false,"creator_declares_minting":false,"policy":policy,"recipients":[PrincipalId::from_bytes([6;16])],"value_len":32}}),
    );
    check(
        "secret.relay",
        json!({"relay":{"handle":rtk_types::SecretHandleId::from_bytes([5;16]),"to":{"principal":PrincipalId::from_bytes([6;16])},"uses":2,"narrowing":policy,"request_id":RequestId::from_bytes([7;16])}}),
    );
}

#[test]
fn reconcile_accepts_the_visible_request_id_without_decoding_an_attempt_record() {
    use rtk_api::{Request, dto::ReconcileRequest};
    let corpus: Value = serde_json::from_str(include_str!("golden/responses.json")).unwrap();
    let request = corpus["request.get"]["reply"]["result"]["status"]["request"].clone();
    let spec = operation("reconcile").unwrap();
    let validator = jsonschema::validator_for(&spec.request_schema()).unwrap();
    for resolution in ["confirmed-done", "confirmed-not-done", "abandoned"] {
        let mut args =
            json!({"request":request,"resolution":resolution,"note":"Checked the recipient"});
        for attempt in [
            None,
            Some(Value::Null),
            Some(json!(rtk_types::AttemptId::from_bytes([2; 16]))),
        ] {
            if let Some(attempt) = attempt {
                args["attempt"] = attempt;
            }
            spec.decode_request(&serde_json::to_vec(&args).unwrap())
                .unwrap();
            assert!(validator.is_valid(&args));
            let decoded: ReconcileRequest = serde_json::from_value(args.clone()).unwrap();
            assert_eq!(json!(decoded)["request"], request);
            let envelope = json!({"operation":"reconcile","arguments":args});
            Request::from_json(&serde_json::to_vec(&envelope).unwrap()).unwrap();
        }
    }
    for args in [
        json!({"attempt":rtk_types::AttemptId::from_bytes([2;16]),"resolution":"abandoned","note":"missing request"}),
        json!({"request":rtk_types::AttemptId::from_bytes([2;16]),"resolution":"abandoned","note":"wrong ID type"}),
        json!({"request":request,"attempt":request,"resolution":"abandoned","note":"wrong attempt type"}),
    ] {
        assert!(
            spec.decode_request(&serde_json::to_vec(&args).unwrap())
                .is_err()
        );
        assert!(!validator.is_valid(&args));
    }
}

#[test]
fn signed_artifacts_remain_canonical_bounded_base64() {
    use rtk_api::dto::{MAX_BINARY_BYTES, Rce};
    let record = Rce::new(&rtk_proto::Locator {
        key_id: rtk_proto::LocatorKeyId([1; 16]),
        sealed: vec![2, 3],
    })
    .unwrap();
    let value = json!(record);
    assert!(value.is_string());
    assert_eq!(
        serde_json::from_value::<Rce<rtk_proto::Locator>>(value).unwrap(),
        record
    );
    assert!(serde_json::from_value::<Rce<rtk_proto::Locator>>(json!([1, 2, 3])).is_err());
    assert!(serde_json::from_value::<Rce<rtk_proto::Locator>>(json!("not base64")).is_err());
    let mut noncanonical = record.as_bytes().to_vec();
    noncanonical.push(0);
    assert!(Rce::<rtk_proto::Locator>::from_bytes(noncanonical).is_err());
    assert!(Rce::<rtk_proto::Locator>::from_bytes(vec![0; MAX_BINARY_BYTES + 1]).is_err());
    let doc = rtk_api::openapi().to_string();
    assert!(!doc.contains("rtk_proto::") && !doc.contains("rtk_delivery::"));
}

proptest::proptest! {
    #[test]
    fn hex_and_base64_inputs_never_panic(text in ".{0,2048}") {
        let _ = serde_json::from_value::<rtk_api::dto::ControllerKeyId>(json!(text));
        let _ = serde_json::from_value::<rtk_api::dto::Rce<rtk_proto::Locator>>(json!(text));
    }
}

#[test]
fn file_paths_are_never_daemon_arguments() {
    use rtk_api::dto::{AttachmentSource, BundleImportRequest};
    assert!(
        serde_json::from_value::<AttachmentSource>(
            json!({"kind":"local-file","path":"/private/keys"})
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<BundleImportRequest>(
            json!({"path":"/private/store","qr_parts":[]})
        )
        .is_err()
    );
    let spec = operation("bundle.export").unwrap();
    assert!(spec.decode_request(&serde_json::to_vec(&json!({"spaces":[],"after":null,"output_path":"/private/store","qr":false,"include_outbox":false})).unwrap()).is_err());
}

#[test]
fn staged_transfers_and_exports_are_bounded_and_path_free() {
    let id = rtk_api::dto::TransferId([9; 16]);
    check(
        "blob.write",
        json!({"upload":id,"offset":0,"data":"AAH/","complete":true}),
    );
    check("blob.read", json!({"upload":id,"offset":0,"length":3}));
    check("blob.remove", json!({"upload":id}));
    check(
        "paste",
        json!({"content":{"name":"report.txt","media_type":"text/plain","source":{"kind":"staged","upload":id}},"once":true,"expiry":1000,"passphrase_proposal":null}),
    );
    assert_ne!(
        operation("paste").unwrap().schema_id().as_str(),
        "cli.json.paste/2"
    );
    assert!(
        operation("blob.remove")
            .unwrap()
            .decode_request(
                &serde_json::to_vec(&json!({"upload":RequestId::from_bytes([9;16])})).unwrap()
            )
            .is_err()
    );
    check("bundle.import", json!({"uploads":[id]}));
    check(
        "bundle.export",
        json!({"spaces":[],"after":null,"include_outbox":false,"qr":false,"cursor":null}),
    );
    for length in [0, rtk_api::dto::MAX_BINARY_BYTES + 1] {
        assert!(
            operation("blob.read")
                .unwrap()
                .decode_request(
                    &serde_json::to_vec(&json!({"upload":id,"offset":0,"length":length})).unwrap()
                )
                .is_err()
        );
    }
}

#[test]
fn bundle_exports_preserve_numbering_and_qr_imports_are_bounded() {
    use rtk_types::{HasOutcome, Outcome, Param};
    let export = operation("bundle.export").unwrap();
    check(
        "bundle.export",
        json!({"spaces":[],"after":null,"include_outbox":false,"qr":true,"cursor":"next"}),
    );
    let response = json!({"operation":export.id,"schema":export.schema_id(),"reply":{"status":"completed","result":{"items":[
        {"upload":"01".repeat(16),"size":100,"complete":true},
        {"upload":"02".repeat(16),"size":100,"complete":true},
        {"upload":"03".repeat(16),"size":50,"complete":true}
    ],"next_cursor":"next"}}});
    export
        .validate_response(&serde_json::to_vec(&response).unwrap())
        .unwrap();
    assert!(
        jsonschema::validator_for(&export.response_schema())
            .unwrap()
            .is_valid(&response)
    );
    let import = operation("bundle.import").unwrap();
    for count in [1, 256] {
        let args = json!({"uploads":(0..count).map(|id| format!("{id:032x}")).collect::<Vec<_>>()});
        import
            .decode_request(&serde_json::to_vec(&args).unwrap())
            .unwrap();
        assert!(
            jsonschema::validator_for(&import.request_schema())
                .unwrap()
                .is_valid(&args)
        );
    }
    for count in [0, 257] {
        let args = json!({"uploads":vec!["01".repeat(16);count]});
        let bytes = serde_json::to_vec(&args).unwrap();
        assert_eq!(
            import.decode_request(&bytes).unwrap_err().outcome(),
            Outcome::BoundViolated {
                parameter: Param::BundleMaxQrParts
            }
        );
        assert!(
            !jsonschema::validator_for(&import.request_schema())
                .unwrap()
                .is_valid(&args)
        );
        let envelope = json!({"operation":"bundle.import","arguments":args});
        assert_eq!(
            rtk_api::Request::from_json(&serde_json::to_vec(&envelope).unwrap())
                .unwrap_err()
                .outcome(),
            Outcome::BoundViolated {
                parameter: Param::BundleMaxQrParts
            }
        );
    }
}

#[test]
fn bundle_import_dtos_enforce_bounds_and_unique_uploads() {
    use rtk_api::{Request, dto::BundleImportRequest};
    use rtk_types::{HasOutcome, Outcome, Param};
    let spec = operation("bundle.import").unwrap();
    let validator = jsonschema::validator_for(&spec.request_schema()).unwrap();
    for count in [0, 1, 256, 257, 1000] {
        let args = json!({"uploads":(0..count).map(|id| format!("{id:032x}")).collect::<Vec<_>>()});
        let valid = (1..=256).contains(&count);
        assert_eq!(
            serde_json::from_value::<BundleImportRequest>(args.clone()).is_ok(),
            valid,
            "{count}"
        );
        let envelope = json!({"operation":"bundle.import","arguments":args});
        assert_eq!(
            serde_json::from_value::<Request>(envelope.clone()).is_ok(),
            valid,
            "{count}"
        );
        assert_eq!(validator.is_valid(&args), valid, "{count}");
        if !valid {
            for error in [
                spec.decode_request(&serde_json::to_vec(&args).unwrap())
                    .unwrap_err(),
                Request::from_json(&serde_json::to_vec(&envelope).unwrap()).unwrap_err(),
            ] {
                assert_eq!(
                    error.outcome(),
                    Outcome::BoundViolated {
                        parameter: Param::BundleMaxQrParts
                    }
                );
                assert_eq!(rtk_api::outcomes::exit_code(&error.outcome()), 2);
            }
        }
    }
    let args = json!({"uploads":["01".repeat(16),"01".repeat(16)]});
    assert!(serde_json::from_value::<BundleImportRequest>(args.clone()).is_err());
    assert!(!validator.is_valid(&args));
    assert_eq!(
        spec.decode_request(&serde_json::to_vec(&args).unwrap())
            .unwrap_err()
            .outcome(),
        Outcome::Malformed
    );
    let envelope = json!({"operation":"bundle.import","arguments":args});
    assert!(serde_json::from_value::<Request>(envelope.clone()).is_err());
    assert_eq!(
        Request::from_json(&serde_json::to_vec(&envelope).unwrap())
            .unwrap_err()
            .outcome(),
        Outcome::Malformed
    );
}

#[test]
fn the_spec_operations_are_expressible_by_all_surfaces() {
    for id in [
        "evidence",
        "space.policy.set_envelope",
        "space.legal_hold.apply",
        "call.set_speaking_mode",
        "approval.revoke",
        "subscription.request",
        "reputation.inspect",
        "reputation.respond",
        "handle.issue",
        "handle.rename",
    ] {
        assert!(operation(id).is_ok(), "missing {id}");
    }
}

#[test]
fn policy_and_discovery_inputs_preserve_the_spec_choices() {
    let space = SpaceId::from_bytes([1; 16]);
    let principal = PrincipalId::from_bytes([2; 16]);
    check(
        "space.create",
        json!({"name":"team","template":"template.team","confidentiality":"sealed","discoverability":"private","required_capabilities":[],"retention":null,"policy":null,"profile":"standard","history_policy":"archive","archive_custodians":[principal],"witnesses":{"witnesses":["01".repeat(32),"02".repeat(32)],"threshold":2},"kt_max_staleness":3600000,"verified_within":{"within":600000}}),
    );
    check(
        "space.policy.set_envelope",
        json!({"space":space,"if_generation":1,"retention":{"floor":100,"ceiling":1000},"allowed_triggers":["at-time","after-duration"],"default_burn":{"after-duration":{"after":500}},"compact_tombstones":false,"force_mls_update":true,"reporting":true,"auditor":principal}),
    );
    check(
        "space.legal_hold.apply",
        json!({"space":space,"if_generation":1,"floor":1000,"ceiling":2000}),
    );
    check(
        "dm",
        json!({"target":{"kind":"id","principal":principal},"new":true}),
    );
    let source = SpaceId::from_bytes([7; 16]);
    check("dm", json!({"from_bridged":source}));
    let dm = operation("dm").unwrap();
    let schema = jsonschema::validator_for(&dm.request_schema()).unwrap();
    for invalid in [
        json!({}),
        json!({"from_bridged":source, "target":{"kind":"id","principal":principal}}),
        json!({"from_bridged":source, "new":true}),
    ] {
        assert!(
            dm.decode_request(&serde_json::to_vec(&invalid).unwrap())
                .is_err()
        );
        assert!(!schema.is_valid(&invalid));
    }
    check(
        "call.set_speaking_mode",
        json!({"space":space,"if_generation":1,"hidden_speaking":true}),
    );
    check(
        "link.create",
        json!({"space":space,"level":"L1","verb":"view","mode":"repeatable","messages":[],"expiry":1000,"rights":["read"],"gateway":null,"approval":null,"shortener":{"origin":"https://short.example","credential":rtk_types::SecretHandleId::from_bytes([4;16]),"max_visits":5,"tags":["report"]}}),
    );
    check(
        "handle.issue",
        json!({"principal":principal,"handle":"member@example.test"}),
    );
    check(
        "handle.rename",
        json!({"principal":principal,"from":"old@example.test","to":"new@example.test","forward_until":null}),
    );
    check(
        "subscription.request",
        json!({"space":space,"thread":rtk_types::ThreadId::from_bytes([3;16]),"principal":principal}),
    );
}

#[test]
fn explain_carries_attempt_stance_and_each_delegations_generations() {
    let attempt = rtk_proto::AttemptRecord {
        attempt_id: rtk_types::AttemptId::from_bytes([1; 16]),
        effect_id: rtk_types::EffectId::from_bytes([2; 32]),
        request_id: RequestId::from_bytes([3; 16]),
        claim_generation: rtk_types::Generation(4),
        effect_class: rtk_types::EffectClass::E3,
        executor: rtk_types::DeviceId::from_bytes([5; 16]),
        time: rtk_types::Timestamp::from_millis(100),
        disclosure_ref: None,
        args_commitment: rtk_proto::ArgsCommitment([6; 32]),
    };
    let result = json!({"target":{"kind":"request","id":attempt.request_id},"lifecycle":[],"wake":null,"receipts":[],"denials":[],"budgets":[],
        "attempts":[{"record":rtk_api::dto::Rce::new(&attempt).unwrap(),"stance":"at-most-once"}],"outcomes":[],"authority":[],"burns":[],
        "delegations":[{"request":RequestId::from_bytes([7;16]),"principal":PrincipalId::from_bytes([7;16]),"role_version":8,"generation":9},{"request":RequestId::from_bytes([8;16]),"principal":PrincipalId::from_bytes([8;16]),"role_version":10,"generation":11}],
        "generation":12,"role_version":13,"registration":null,"secret":null,"controller":null,"revocation":null,"key":null,"bounds":[],"mermaid":null});
    let decoded: rtk_api::dto::ExplainResult = serde_json::from_value(result.clone()).unwrap();
    assert_eq!(decoded.generation, Some(rtk_types::Generation(12)));
    assert_eq!(decoded.role_version, Some(rtk_types::Generation(13)));
    assert_eq!(json!(decoded), result);
    let spec = operation("explain").unwrap();
    let response = json!({"operation":spec.id,"schema":spec.schema_id(),"reply":{"status":"completed","result":result}});
    assert!(
        jsonschema::validator_for(&spec.response_schema())
            .unwrap()
            .is_valid(&response)
    );
    spec.validate_response(&serde_json::to_vec(&response).unwrap())
        .unwrap();
    let mut missing = result;
    missing["attempts"][0]["stance"] = Value::Null;
    assert!(serde_json::from_value::<rtk_api::dto::ExplainResult>(missing).is_err());
}

#[test]
fn finite_values_rights_and_recipient_aliases_are_checked() {
    let space = SpaceId::from_bytes([1; 16]);
    let principal = PrincipalId::from_bytes([2; 16]);
    assert!(operation("grant.issue").unwrap().decode_request(&serde_json::to_vec(&json!({"space":space,"principal":principal,"rights":["bad right"],"expiry":1000,"delegable":false,"thread":null})).unwrap()).is_err());
    assert!(
        serde_json::from_value::<rtk_api::dto::NotifySpace>(
            json!({"space":space,"space_alias":"a".repeat(33)})
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<rtk_api::dto::NotifySpace>(
            json!({"space":space,"space_alias":"日".repeat(32)})
        )
        .is_ok()
    );
}

#[test]
fn snapshot_ids_use_canonical_hex_text() {
    use rtk_api::dto::PolicySnapshotId;
    let id = PolicySnapshotId([0xab; 32]);
    assert_eq!(json!(id), json!("ab".repeat(32)));
    assert_eq!(
        serde_json::from_value::<PolicySnapshotId>(json!("ab".repeat(32))).unwrap(),
        id
    );
    for invalid in [json!(vec![0xab; 32]), json!("AB".repeat(32)), json!("ab")] {
        assert!(serde_json::from_value::<PolicySnapshotId>(invalid).is_err());
    }
}

#[test]
fn messaging_defaults_and_attachment_ranges_are_usable() {
    let space = SpaceId::from_bytes([1; 16]);
    let send = operation("message.send").unwrap();
    let args =
        json!({"space":space,"text":"hello","idempotency_key":RequestId::from_bytes([2;16])});
    let decoded = send
        .decode_request(&serde_json::to_vec(&args).unwrap())
        .unwrap();
    assert!(
        jsonschema::validator_for(&send.request_schema())
            .unwrap()
            .is_valid(&args)
    );
    let actual: Value = serde_json::from_slice(&decoded.arguments_json().unwrap()).unwrap();
    for field in ["mentions", "refs", "attachments", "wake_targets"] {
        assert_eq!(actual[field], json!([]));
    }
    assert_eq!(actual["wake"], "none");
    let read = operation("attachment.read").unwrap();
    let message = MessageRef {
        space,
        seq: Seq(1),
        header_digest: HeaderDigest::from_bytes([3; 32]),
    };
    for length in [0, 1, 4194304, 4194305] {
        let args = json!({"message":message,"index":0,"offset":0,"length":length});
        let valid = (1..=4194304).contains(&length);
        assert_eq!(
            read.decode_request(&serde_json::to_vec(&args).unwrap())
                .is_ok(),
            valid
        );
        assert_eq!(
            jsonschema::validator_for(&read.request_schema())
                .unwrap()
                .is_valid(&args),
            valid
        );
    }
}

#[test]
fn calls_carry_their_assurance_and_distinct_tool_descriptions() {
    let device = DeviceId::from_bytes([3; 16]);
    let view = json!({"announcement":{"space":SpaceId::from_bytes([1;16]),"seq":1,"header_digest":HeaderDigest::from_bytes([2;32])},"thread":ThreadId::from_bytes([4;16]),"starter":device,"forwarded_by":null,"participants":[device],"muted":[device],"recorders":[],"phones":[],"active":true,"hidden_speaking":false,"assurance":"unreviewed","awaiting":"durably-queued"});
    let decoded: rtk_api::dto::CallView = serde_json::from_value(view.clone()).unwrap();
    assert_eq!(json!(decoded), view);
    let descriptions: std::collections::BTreeSet<_> = rtk_api::mcp_tools()
        .into_iter()
        .filter(|t| t.name.starts_with("call_"))
        .map(|t| t.description)
        .collect();
    assert_eq!(descriptions.len(), 11);
}

#[test]
fn calls_cannot_claim_reviewed_media_in_this_build() {
    let corpus: Value = serde_json::from_str(include_str!("golden/responses.json")).unwrap();
    for id in [
        "call.start",
        "call.join",
        "call.leave",
        "call.end",
        "call.mute",
    ] {
        let spec = operation(id).unwrap();
        let validator = jsonschema::validator_for(&spec.response_schema()).unwrap();
        for (assurance, valid) in [
            ("reviewed", false),
            ("operationally-tested", false),
            ("unimplemented", true),
            ("implemented-unproven", true),
            ("unreviewed", true),
            ("rehearsed", true),
            ("implementation-tested", true),
            ("interop-tested", true),
        ] {
            let mut response = corpus[id].clone();
            response["schema"] = json!(spec.schema_id());
            // A start reports the call beside its wake result.
            let path = if id == "call.start" {
                "/reply/result/call"
            } else {
                "/reply/result"
            };
            response.pointer_mut(path).unwrap()["assurance"] = json!(assurance);
            assert_eq!(
                spec.validate_response(&serde_json::to_vec(&response).unwrap())
                    .is_ok(),
                valid,
                "{id}: {assurance}"
            );
            assert_eq!(validator.is_valid(&response), valid, "{id}: {assurance}");
            assert_eq!(
                serde_json::from_value::<rtk_api::dto::CallView>(
                    response.pointer(path).unwrap().clone()
                )
                .is_ok(),
                valid
            );
        }
    }
    let mut view: rtk_api::dto::CallView =
        serde_json::from_value(corpus["call.join"]["reply"]["result"].clone()).unwrap();
    view.assurance = rtk_types::EvidenceStatus::Reviewed;
    assert!(serde_json::to_value(view).is_err());
}

#[test]
fn exports_and_rehearsal_traces_require_completed_transfers() {
    let corpus: Value = serde_json::from_str(include_str!("golden/responses.json")).unwrap();
    for id in ["bundle.export", "rehearse"] {
        let spec = operation(id).unwrap();
        let validator = jsonschema::validator_for(&spec.response_schema()).unwrap();
        for complete in [false, true] {
            let mut response = corpus[id].clone();
            response["schema"] = json!(spec.schema_id());
            let transfer = if id == "bundle.export" {
                &mut response["reply"]["result"]["items"][0]
            } else {
                &mut response["reply"]["result"]["scenarios"][0]["trace"]
            };
            transfer["complete"] = json!(complete);
            assert_eq!(
                spec.validate_response(&serde_json::to_vec(&response).unwrap())
                    .is_ok(),
                complete,
                "{id}"
            );
            assert_eq!(validator.is_valid(&response), complete, "{id}");
        }
    }
    let transfer = rtk_api::dto::CompletedTransfer {
        upload: rtk_api::dto::TransferId([1; 16]),
        size: 3,
        complete: false,
    };
    assert!(serde_json::to_value(transfer).is_err());
    // A chunk upload can legitimately be incomplete until its last write.
    let mut response = corpus["blob.write"].clone();
    response["reply"]["result"]["complete"] = json!(false);
    let spec = operation("blob.write").unwrap();
    spec.validate_response(&serde_json::to_vec(&response).unwrap())
        .unwrap();
    assert!(
        jsonschema::validator_for(&spec.response_schema())
            .unwrap()
            .is_valid(&response)
    );
}

#[test]
fn unlisted_handles_return_the_principal_without_a_card() {
    let result = json!({"principal":PrincipalId::from_bytes([1;16]),"canonical_handle":"member@example.test","card":null});
    let decoded: rtk_api::dto::HandleResult = serde_json::from_value(result.clone()).unwrap();
    assert_eq!(json!(decoded), result);
    for id in ["handle.resolve", "handle.issue", "handle.rename"] {
        let spec = operation(id).unwrap();
        let response = json!({"operation":spec.id,"schema":spec.schema_id(),"reply":{"status":"completed","result":result}});
        spec.validate_response(&serde_json::to_vec(&response).unwrap())
            .unwrap();
        assert!(
            jsonschema::validator_for(&spec.response_schema())
                .unwrap()
                .is_valid(&response)
        );
    }
}

#[test]
fn webhook_rotation_accepts_a_json_public_key_or_only_a_handle() {
    let registration = rtk_types::RegistrationId::from_bytes([1; 16]);
    check(
        "webhook.rotate",
        json!({"registration":registration,"signing_handle":null,"key":{"algorithm":"ed25519","hex":"58".to_owned()+&"66".repeat(31)}}),
    );
    check(
        "webhook.rotate",
        json!({"registration":registration,"signing_handle":rtk_types::SecretHandleId::from_bytes([2;16]),"key":null}),
    );
    let spec = operation("webhook.rotate").unwrap();
    for key in [
        json!("AABB"),
        json!({"algorithm":"ed25519","hex":"aa"}),
        json!({"algorithm":"rsa","hex":"aa".repeat(32)}),
    ] {
        let args = json!({"registration":registration,"signing_handle":null,"key":key});
        assert!(
            spec.decode_request(&serde_json::to_vec(&args).unwrap())
                .is_err()
        );
        assert!(
            !jsonschema::validator_for(&spec.request_schema())
                .unwrap()
                .is_valid(&args)
        );
    }
}

#[test]
fn rehearsal_traces_are_downloads_and_gateway_inputs_are_addresses() {
    let result = json!({"scenario":"offline","seed":1,"passed":true,"trace":{"upload":"01".repeat(16),"size":12,"complete":true},"outcome":null});
    let decoded: rtk_api::dto::ScenarioResult = serde_json::from_value(result.clone()).unwrap();
    assert_eq!(json!(decoded), result);
    let args = json!({"operator":"example","infrastructure":"test","custodian":rtk_types::DeviceId::from_bytes([2;16]),"listen":"127.0.0.1:8080"});
    check("gateway.start", args.clone());
    for field in ["custodian", "listen"] {
        let mut invalid = args.clone();
        invalid[field] = json!("/private/daemon.sock");
        assert!(
            operation("gateway.start")
                .unwrap()
                .decode_request(&serde_json::to_vec(&invalid).unwrap())
                .is_err()
        );
    }
    let spec = operation("rehearse").unwrap();
    let reply = json!({"operation":spec.id,"schema":spec.schema_id(),"reply":{"status":"completed","result":{"passed":true,"scenarios":[result],"evidence":"rehearsed"}}});
    spec.validate_response(&serde_json::to_vec(&reply).unwrap())
        .unwrap();
    assert!(
        jsonschema::validator_for(&spec.response_schema())
            .unwrap()
            .is_valid(&reply)
    );
}
