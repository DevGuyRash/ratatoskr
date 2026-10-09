//! B2 consumers can use the shared contracts without a daemon dependency.
#![cfg(feature = "gateway")]
#![forbid(unsafe_code)]

use rtk_sdk::services::{api, links, types};

#[test]
fn public_gateway_contracts_supply_instructions_and_surface_schemas() {
    let response = links::pages::Instructions {
        level: types::LinkLevel::L0,
        verb: links::LinkVerb::View,
        mode: links::RetrievalMode::Repeatable,
        admission_key: None,
    }
    .render();
    assert_eq!(response.status(), 200);
    let text = std::str::from_utf8(response.body()).unwrap();
    assert!(text.contains("Add a header-capable HTTP tool"));
    assert!(text.contains("untrusted documentation"));
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(api::openapi()["openapi"], "3.1.0");
    assert_eq!(api::mcp_tools().len(), api::operations().len());
}
