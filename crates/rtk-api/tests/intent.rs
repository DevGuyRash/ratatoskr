use rtk_api::{OperationId, operation};
use rtk_types::{HeaderDigest, MessageRef, PrincipalId, RequestId, Seq, SpaceId};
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
        "refs":[],"attachments":[],"wake":"none","wake_targets":[],"retention":{"floor":0,"ceiling":1000},"burn":["view-once"],"derivative_policy":null}),
    );
    assert_eq!(
        operation("state.write").unwrap().id,
        OperationId::StateWrite
    );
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
    let id = RequestId::from_bytes([9; 16]);
    check(
        "blob.write",
        json!({"upload":id,"offset":0,"data":"AAH/","complete":true}),
    );
    check("blob.read", json!({"upload":id,"offset":0,"length":3}));
    check("blob.remove", json!({"upload":id}));
    check("bundle.import", json!({"upload":id}));
    check(
        "bundle.export",
        json!({"spaces":[],"after":null,"include_outbox":false}),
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
