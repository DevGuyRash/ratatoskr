//! B2 consumers can use the shared contracts without a daemon dependency.
#![cfg(feature = "gateway")]
#![forbid(unsafe_code)]

use rtk_sdk::services::{api, links, types};

#[test]
fn private_ipc_bootstrap_replays_one_fresh_token_draw() {
    use crypto::rand_core::RngCore;
    use rtk_sdk::services::{bootstrap_ipc_token, crypto};
    let mut entropy = zeroize::Zeroizing::new([0; 32]);
    crypto::OsRng.fill_bytes(&mut *entropy);
    let (parent, parent_token) = bootstrap_ipc_token(&entropy).unwrap();
    let (child, child_token) = bootstrap_ipc_token(&entropy).unwrap();
    assert!(parent_token.as_bytes() == entropy.as_slice());
    assert!(child_token.as_bytes() == entropy.as_slice());
    parent
        .verify(child_token.id(), child_token.as_bytes())
        .unwrap();
    child
        .verify(parent_token.id(), parent_token.as_bytes())
        .unwrap();
    let mut other_entropy = zeroize::Zeroizing::new([0; 32]);
    crypto::OsRng.fill_bytes(&mut *other_entropy);
    let (_, other_token) = bootstrap_ipc_token(&other_entropy).unwrap();
    assert!(
        parent
            .verify(other_token.id(), other_token.as_bytes())
            .is_err()
    );
}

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
    assert_eq!(api::mcp_tools().len() + 1, api::operations().len());
}
