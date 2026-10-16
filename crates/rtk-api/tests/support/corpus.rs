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
                Rce::new(&rtk_delivery::CoordinationView::Waiting {
                    message: example_message(),
                    ready: true
                })
                .unwrap()
            ),
        ),
        ("wait-for", json!(true)),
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
    rows
}

pub fn requests() -> BTreeMap<String, Value> {
    let mut requests: BTreeMap<String, Value> =
        serde_json::from_str(include_str!("../golden/requests.json")).unwrap();
    requests.get_mut("grant.revoke").unwrap()["capability_ref"] =
        json!(Rce::new(&rtk_proto::CapabilityRef(vec![1, 2, 3])).unwrap());
    requests.get_mut("locator.resolve").unwrap()["locator"] = json!(
        Rce::new(&rtk_proto::Locator {
            key_id: rtk_proto::LocatorKeyId([1; 16]),
            sealed: vec![2, 3]
        })
        .unwrap()
    );
    for (name, value) in [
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
            json!({"space":example_message().space,"request":rtk_types::RequestId::from_bytes([0;16]),"failure":"failed"}),
        ),
        (
            "handling.get",
            json!({"space":example_message().space,"request":rtk_types::RequestId::from_bytes([0;16])}),
        ),
    ] {
        requests.insert(name.into(), value);
    }
    requests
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
