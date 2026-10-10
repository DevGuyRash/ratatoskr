use rtk_mcp::McpServer;
use serde_json::json;

#[tokio::test]
async fn stdio_protocol_lists_catalogue_and_preserves_gated_outcomes() {
    let server = McpServer::new(None);
    let initialize = server
        .handle(br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
        .await
        .expect("initialize response");
    assert_eq!(initialize["result"]["serverInfo"]["name"], "rtk-mcp");

    let tools = server
        .handle(br#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#)
        .await
        .expect("tools response");
    assert_eq!(
        tools["result"]["tools"].as_array().unwrap().len(),
        rtk_api::operations().len()
    );

    let message = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "pair", "arguments": {}}
    }))
    .unwrap();
    let pair = server
        .handle(message.as_bytes())
        .await
        .expect("pair response");
    let structured: serde_json::Value = serde_json::from_str(
        pair["result"]["content"][0]["text"]
            .as_str()
            .expect("tool text"),
    )
    .unwrap();
    assert_eq!(structured["reply"]["outcome"], "capability-absent");
    assert_eq!(structured["reply"]["reason"], "no-vetting-record:cpace");

    let status = server
        .handle(
            br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"daemon_status","arguments":{}}}"#,
        )
        .await
        .expect("status response");
    let structured: serde_json::Value = serde_json::from_str(
        status["result"]["content"][0]["text"]
            .as_str()
            .expect("tool text"),
    )
    .unwrap();
    assert_eq!(structured["reply"]["outcome"], "policy-denied");
}
