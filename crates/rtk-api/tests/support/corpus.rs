use rtk_api::dto::Rce;
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub fn responses() -> BTreeMap<String, Value> {
    let mut rows: BTreeMap<String, Value> =
        serde_json::from_str(include_str!("../golden/responses.json")).unwrap();
    let committed = json!({"generation":1,"seq":7});
    for (name, result) in [
        ("summarize", committed.clone()),
        (
            "consent.publish-derivatives",
            json!({"generation":1,"seq":7,"explanation":"example"}),
        ),
        (
            "floor",
            json!(
                Rce::new(&rtk_delivery::FloorStatus {
                    floor: None,
                    generation: rtk_types::Generation(1)
                })
                .unwrap()
            ),
        ),
        ("coordination.apply", committed.clone()),
        (
            "coordination.get",
            json!(
                Rce::new(&rtk_delivery::CoordinationView::Round {
                    round: rtk_delivery::CommitRevealRound::new(
                        [rtk_types::PrincipalId::from_bytes([0; 16])].into(),
                        rtk_types::Timestamp::from_millis(1000),
                        rtk_types::Timestamp::from_millis(2000),
                    )
                    .unwrap(),
                    withheld: Default::default(),
                })
                .unwrap()
            ),
        ),
        ("wait-for", json!(true)),
        ("outbox.redrive", committed.clone()),
        ("handling.begin", committed),
        (
            "handling.report",
            json!(Rce::new(&example_delivery()).unwrap()),
        ),
        (
            "handling.get",
            json!(Rce::new(&example_delivery()).unwrap()),
        ),
    ] {
        let spec = rtk_api::operation(name).unwrap();
        rows.insert(name.into(), json!({"operation":name,"schema":spec.schema_id(),"reply":{"status":"completed","result":result}}));
    }
    let safety = rtk_delivery::SafetyView::Cancellation(rtk_delivery::Cancellation::new(
        rtk_types::RequestId::from_bytes([0; 16]),
        vec![],
    ));
    let force_close = rtk_delivery::ForceCloseRecord {
        request: rtk_types::RequestId::from_bytes([0; 16]),
        outstanding_cleanup: vec![],
        completed_late: Default::default(),
        unknown_attempts: Default::default(),
        at: rtk_types::Timestamp::from_millis(1),
    };
    let budget = rtk_delivery::BudgetView {
        ledger: rtk_delivery::BudgetId([1; 16]),
        reserved: 0,
        settled: 0,
        disputed: 0,
        headroom: 100,
        advisory: false,
        self_reported_unverified: 0,
        finite_overshoot_bound: Some(0),
        bound_requires_correct_prices_and_provider_output_limit: true,
        reservations: vec![],
        generation_ended: None,
    };
    let binding = rtk_delivery::ModelCostBinding {
        ledger: budget.ledger,
        space: example_message().space,
        request: rtk_types::RequestId::from_bytes([0; 16]),
        content: [0; 32],
        model: None,
        report_key: None,
        input: rtk_delivery::CostInput {
            max_input: None,
            max_output: None,
            provider_output_cap: false,
            tool_cost: None,
        },
        prices: None,
        reservation: None,
    };
    for (name, result) in [
        ("safety.apply", json!({"generation":1,"seq":7})),
        ("safety.get", json!(Rce::new(&safety).unwrap())),
        (
            "request.force-close",
            json!(Rce::new(&force_close).unwrap()),
        ),
        (
            "request.force-close-get",
            json!(Rce::new(&force_close).unwrap()),
        ),
        ("request.constraints-add", json!({"generation":1,"seq":7})),
        (
            "request.constraints-get",
            json!(Rce::new(&rtk_policy::InheritedConstraints::default()).unwrap()),
        ),
        (
            "message.lineage",
            json!(Rce::new(&rtk_proto::MessageLineage::default()).unwrap()),
        ),
        ("message.derived", json!({"generation":1,"seq":7})),
        ("budget.apply", json!(Rce::new(&budget).unwrap())),
        ("budget.get", json!(Rce::new(&budget).unwrap())),
        ("budget.binding", json!(Rce::new(&binding).unwrap())),
    ] {
        let spec = rtk_api::operation(name).unwrap();
        rows.insert(name.into(),json!({"operation":name,"schema":spec.schema_id(),"reply":{"status":"completed","result":result}}));
    }
    let module = data_encoding::BASE64.encode(&[7; 32]);
    let instance = rtk_types::RegistrationId::from_bytes([0; 16]);
    let spec = rtk_api::operation("consent.broker-filter").unwrap();
    rows.insert("consent.broker-filter".into(), json!({"operation":spec.id,"schema":spec.schema_id(),"reply":{"status":"completed","result":{"version":2,"manifest_version":3,"disclosed_to_host":[],"rate_limit":{"maximum":10,"window":60000}}}}));
    let spec = rtk_api::operation("capability.withdraw").unwrap();
    rows.insert("capability.withdraw".into(), json!({"operation":spec.id,"schema":spec.schema_id(),"reply":{"status":"completed","result":{"capability":"secret.adapter.jwt","newly_withdrawn":true}}}));
    for (name, result) in [
        ("ext.authorize", json!({"generation":1,"seq":7})),
        (
            "ext.install",
            json!({"instance":instance,"generation":2,"namespace":"example","module_hash":module,
                "plaintext_recipient":true,"destinations":["example"]}),
        ),
        (
            "ext.grant",
            json!({"accepted":false,"deadline":5000,"outcome":null,"request":rtk_types::RequestId::from_bytes([0;16]),
                "result":null,"space":example_message().space,"state":"submitted"}),
        ),
        (
            "ext.invoke",
            json!({"request":rtk_types::RequestId::from_bytes([0;16]),"completion":example_message(),"answer_unavailable":false,"value":0,
                "output":[{"provenance":{"instance":instance,"generation":2,"namespace":"example","module_hash":module},
                    "trust_floor":"external","kind":null,"bytes":"AQID"}]}),
        ),
        (
            "ext.swap",
            json!({"old_generation":2,"generation":3,"rolled_back":false,"cause":null,"outstanding_effects":[]}),
        ),
        (
            "secret.backup",
            json!({"backup": Rce::new(&example_backup()).unwrap(), "secrets": [],
                "included_principals": [], "omitted_principals": [],
                "omitted_secrets": [rtk_types::SecretHandleId::from_bytes([1; 16])]}),
        ),
        (
            "secret.restore",
            json!({"custodian_socket": "/run/ratatoskr/custodian-ingest.sock", "request": rtk_types::RequestId::from_bytes([0; 16]), "proposal": null}),
        ),
    ] {
        let spec = rtk_api::operation(name).unwrap();
        rows.insert(name.into(), json!({"operation":name,"schema":spec.schema_id(),"reply":{"status":"completed","result":result}}));
    }
    for (name, result) in [
        ("call.audio_write", json!({"voice":{"state":"muted"}})),
        ("call.audio_read", json!({"frames":[]})),
        ("call.video_write", json!({"voice":{"state":"muted"}})),
        ("call.video_read", json!({"frames":[]})),
        ("call.speech_read", json!({"frames":[]})),
        (
            "call.media_status",
            json!({"call":rows["call.join"]["reply"]["result"],"connected":false,"held":"ceremony-required",
                "voice":{"state":"held","outcome":"ceremony-required","proposal":rtk_types::ProposalId::from_bytes([0;16])},
                "participant_cap":3,"speaking_policy_generation":0,"recording_directory":null,"recording_frames":0}),
        ),
    ] {
        let spec = rtk_api::operation(name).unwrap();
        rows.insert(name.into(),json!({"operation":name,"schema":spec.schema_id(),"reply":{"status":"completed","result":result}}));
    }
    let spec = rtk_api::operation("interrupt.reports").unwrap();
    rows.insert("interrupt.reports".into(), json!({"operation":spec.id,"schema":spec.schema_id(),"reply":{"status":"completed","result":[]}}));
    rows
}

/// A recovery code's word for the key its principal's backups are sealed to.
fn example_backup_key() -> rtk_proto::Signed<rtk_identity::BackupKeyBinding> {
    rtk_identity::RecoveryCode::from_bytes(&[2; 16])
        .unwrap()
        .bind_backup_key(rtk_types::PrincipalId::from_bytes([1; 16]))
        .unwrap()
}

/// A custody backup: only ciphertext sealed to a recovery key.
fn example_backup() -> rtk_proto::CustodyBackup {
    serde_json::from_value(json!({
        "custodian": vec![1u8; 32],
        "recovery_key": vec![2u8; 32],
        "backup_key": {"enc": vec![7u8; 32], "ciphertext": vec![8u8; 48]},
        "declaration": "opted in",
        "keys": {"enc": vec![3u8; 32], "ciphertext": vec![4u8; 16]},
        "secrets": {"enc": vec![5u8; 32], "ciphertext": vec![6u8; 16]},
    }))
    .unwrap()
}

pub fn requests() -> BTreeMap<String, Value> {
    let mut requests: BTreeMap<String, Value> =
        serde_json::from_str(include_str!("../golden/requests.json")).unwrap();
    requests.insert(
        "call.audio_write".into(),
        json!({"announcement":example_message(),"samples":vec![0;960]}),
    );
    requests.insert(
        "call.video_write".into(),
        json!({"announcement":example_message(),"pixels":vec![0;5184]}),
    );
    requests.insert(
        "call.speech_read".into(),
        json!({"announcement":example_message(),"provider":"speech"}),
    );
    for name in ["call.audio_read", "call.video_read", "call.media_status"] {
        requests.insert(name.into(), json!({"announcement":example_message()}));
    }
    requests.get_mut("grant.revoke").unwrap()["capability_ref"] =
        json!(Rce::new(&rtk_proto::CapabilityRef(vec![1, 2, 3])).unwrap());
    requests.insert(
        "consent.broker-filter".into(),
        json!({"rules": [0], "rate_limit": null}),
    );
    requests.insert(
        "capability.withdraw".into(),
        json!({"statement": Rce::new(&rtk_proto::Signed {
            statement: rtk_policy::CapabilityWithdrawal {
                capability: "secret.adapter.jwt".parse().unwrap(),
                withdrawn_at: rtk_types::Timestamp::from_millis(1000),
                reason: "reflects its key".into(),
            },
            signature: rtk_crypto::Signature::from_bytes(&[0; 64]),
        })
        .unwrap()}),
    );
    requests.get_mut("locator.resolve").unwrap()["locator"] = json!(
        Rce::new(&rtk_proto::Locator {
            key_id: rtk_proto::LocatorKeyId([1; 16]),
            sealed: vec![2, 3]
        })
        .unwrap()
    );
    for (name, value) in [
        (
            "consent.publish-derivatives",
            json!({"space":example_message().space,"value":"within-space"}),
        ),
        (
            "summarize",
            json!({"space":example_message().space,"thread":rtk_types::ThreadId::from_bytes([0;16]),"sources":[example_message()],"text":"digest"}),
        ),
        (
            "floor",
            json!({"space":example_message().space,"action":Rce::new(&rtk_delivery::FloorAction::Enable).unwrap()}),
        ),
        (
            "coordination.apply",
            json!({"space":example_message().space,"command":Rce::new(&rtk_delivery::CoordinationCommand::RegisterHistory { register:"plan".into(), history:rtk_delivery::RegisterHistory::All }).unwrap()}),
        ),
        (
            "coordination.get",
            json!({"space":example_message().space,"id":rtk_types::RequestId::from_bytes([0;16])}),
        ),
        (
            "wait-for",
            json!({"message":example_message(),"dependencies":[example_message()],"deadline":5000}),
        ),
        (
            "handling.begin",
            json!({"space":example_message().space,"request":rtk_types::RequestId::from_bytes([0;16])}),
        ),
        (
            "handling.report",
            json!({"space":example_message().space,"request":rtk_types::RequestId::from_bytes([0;16]),"generation":1,"failure":"failed"}),
        ),
        (
            "handling.get",
            json!({"space":example_message().space,"request":rtk_types::RequestId::from_bytes([0;16])}),
        ),
        (
            "secret.backup",
            json!({"recovery_key": Rce::new(&example_backup_key()).unwrap(), "declaration": "opted in"}),
        ),
        (
            "secret.restore",
            json!({"backup": Rce::new(&example_backup()).unwrap()}),
        ),
        (
            "org-root.apply",
            json!({"statement": Rce::new(&example_compromise()).unwrap()}),
        ),
    ] {
        requests.insert(name.into(), value);
    }
    let reference =
        json!({"space":example_message().space,"request":rtk_types::RequestId::from_bytes([0;16])});
    let budget = Rce::new(&rtk_delivery::BudgetId([1; 16])).unwrap();
    for (name, value) in [
        (
            "safety.apply",
            json!({"space":example_message().space,"command":Rce::new(&rtk_delivery::SafetyCommand::Cancel {request:rtk_types::RequestId::from_bytes([0;16]),cleanup:vec![],reason:"stop".into()}).unwrap()}),
        ),
        (
            "safety.get",
            json!({"space":example_message().space,"request":rtk_types::RequestId::from_bytes([0;16]),"interrupt":null}),
        ),
        (
            "outbox.redrive",
            json!({"space":example_message().space,"idempotency_key":rtk_types::RequestId::from_bytes([0;16])}),
        ),
        ("request.force-close", reference.clone()),
        ("request.force-close-get", reference.clone()),
        (
            "request.constraints-add",
            json!({"space":example_message().space,"request":rtk_types::RequestId::from_bytes([0;16]),"additional":Rce::new(&rtk_policy::InheritedConstraints::default()).unwrap()}),
        ),
        ("request.constraints-get", reference),
        ("message.lineage", json!({"message":example_message()})),
        (
            "message.derived",
            json!({"space":example_message().space,"thread":rtk_types::ThreadId::from_bytes([0;16]),"sources":[example_message()],"text":"derived"}),
        ),
        (
            "budget.apply",
            json!({"command":Rce::new(&rtk_delivery::BudgetCommand::Create {ledger:rtk_delivery::BudgetId([1;16]),mode:rtk_delivery::BudgetMode::Strict,control:rtk_delivery::CredentialControl::Controlled,ceiling:100,concurrency:2}).unwrap()}),
        ),
        ("budget.get", json!({"ledger":budget})),
        (
            "budget.binding",
            json!({"ledger":budget,"request":rtk_types::RequestId::from_bytes([0;16])}),
        ),
    ] {
        requests.insert(name.into(), value);
    }
    requests.insert(
        "interrupt.reports".into(),
        json!({"message":example_message()}),
    );
    let space = example_message().space;
    let id = rtk_types::RequestId::from_bytes([0; 16]);
    for (name, value) in [
        (
            "ext.authorize",
            json!({"space":space,"principal":rtk_types::PrincipalId::from_bytes([0;16]),"rights":["ext:install"]}),
        ),
        ("ext.install", json!({"space":space,"namespace":"example"})),
        (
            "ext.grant",
            json!({"space":space,"thread":rtk_types::ThreadId::from_bytes([0;16]),"request":id,
                "instance":rtk_types::RegistrationId::from_bytes([0;16]),"generation":2,
                "principal":rtk_types::PrincipalId::from_bytes([0;16]),"operation":"example.run",
                "capability":{"capability":"network","origin":"https://api.example.com"},
                "invocation":null,"expires_at":5000,"capability_ref":null}),
        ),
        (
            "ext.invoke",
            json!({"space":space,"request":id,"grants":[id]}),
        ),
        (
            "ext.swap",
            json!({"space":space,"namespace":"example","module_hash":data_encoding::BASE64.encode(&[7; 32]),"grants":[id]}),
        ),
    ] {
        requests.insert(name.into(), value);
    }
    requests
}
fn example_compromise() -> rtk_identity::OrgRootStatement {
    let root = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_u64(1),
        rtk_crypto::KeyClass::OrgRoot,
    );
    rtk_identity::OrgRootStatement::Compromise(
        rtk_proto::Signed::sign(
            rtk_identity::RootCompromiseStatement {
                org: rtk_types::OrgId::from_bytes([0; 16]),
                root: root.verifying_key(),
                compromised_since: rtk_types::Timestamp::from_millis(1000),
            },
            &root,
        )
        .unwrap(),
    )
}
fn example_message() -> rtk_types::MessageRef {
    rtk_types::MessageRef {
        space: rtk_types::SpaceId::from_bytes([0; 16]),
        seq: rtk_types::Seq(7),
        header_digest: rtk_types::HeaderDigest::from_bytes([0; 32]),
    }
}
fn example_delivery() -> rtk_delivery::DeliveryEntry {
    let mut queue =
        rtk_delivery::DeliveryQueue::new(rtk_delivery::RetryPolicy::webhook(3, 2).unwrap(), 1)
            .unwrap();
    queue
        .enqueue(
            rtk_delivery::DeliveryItem {
                message: example_message(),
                request: Some(rtk_types::RequestId::from_bytes([0; 16])),
                effect: rtk_delivery::classify_operation(None).unwrap(),
                deadline: rtk_types::Timestamp::from_millis(5000),
            },
            rtk_types::Timestamp::from_millis(1),
        )
        .unwrap();
    queue.entry(example_message()).unwrap().clone()
}
