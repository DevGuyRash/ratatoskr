//! A secret box that imports only for its creator (§13.8, §7.11).
use crate::support::Daemon;
use rtk_api::dto::LinkCreateRequest;
use rtk_types::{DurationMs, PrincipalId};

pub async fn create(
    space: rtk_types::SpaceId,
    daemon: &Daemon,
    creator: PrincipalId,
    uses: u32,
) -> String {
    let golden: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../rtk-api/tests/golden/requests.json"
    ))
    .unwrap();
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let mut metadata = golden["secret.put"]["metadata"].clone();
    metadata["space"] = serde_json::json!(space);
    metadata["recipients"] = serde_json::json!([creator]);
    metadata["display_name"] = "deposited credential".into();
    metadata["origin"] = "import".into();
    metadata["value_len"] = 0.into();
    metadata["declared_entropy_bits"] = 256.into();
    metadata["policy"]["budget"] = serde_json::json!({
        "mode": "partitioned", "uses": 2, "slices": [{"recipient": creator, "size": 2}],
    });
    metadata["policy"]["expiry"] = serde_json::json!(now.saturating_add(DurationMs::from_hours(1)));
    metadata["policy"]["q_l"] = 16.into();
    metadata["policy"]["require_charged"] = false.into();
    metadata["policy"]["acknowledgments"] = serde_json::json!(["acknowledged: reveal-equivalent"]);
    metadata["policy"]["contained_uses"] = serde_json::json!([{
        "form": {"kind": "http-header", "name": "authorization"},
        "destination": {
            "kind": "origin", "origin": "https://api.example", "method": "GET", "path_prefix": "/",
        },
        "rate": {"uses": 10, "per": 60_000},
    }]);
    let request = LinkCreateRequest {
        receive_for: None,
        drop_offer: None,
        passphrase_transfer: None,
        uses: Some(uses),
        shortener: None,
        space,
        level: rtk_types::LinkLevel::L1,
        verb: rtk_policy::LinkVerb::Post,
        mode: Some(rtk_policy::RetrievalMode::Repeatable),
        messages: vec![],
        expiry: Some(now.saturating_add(DurationMs::from_hours(2))),
        rights: vec![],
        gateway: None,
        approval: None,
        gateway_endpoint: None,
        secret_intake: Some(Box::new(serde_json::from_value(metadata).unwrap())),
        join: None,
        enroll: None,
    };
    let arguments = serde_json::to_string(&request).unwrap();
    let (status, created) = daemon
        .cli(&["link", "create", "--args", &arguments], None)
        .await;
    assert!(status.success(), "{created}");
    let url = created["reply"]["result"]["share_url"].as_str().unwrap();
    url.to_owned()
}
