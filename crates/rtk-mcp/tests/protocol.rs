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
    assert!(
        initialize["result"]["serverInfo"]["evidence"]
            .as_str()
            .unwrap()
            .contains("sha256:")
    );

    let tools = server
        .handle(br#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#)
        .await
        .expect("tools response");
    assert_eq!(
        tools["result"]["tools"].as_array().unwrap().len() + 1,
        rtk_api::operations().len()
    );

    let names = tools["result"]["tools"].as_array().unwrap();
    assert!(!names.iter().any(|t| t["name"] == "rehearse"));
    for name in [
        "approval_status",
        "approval_ask",
        "approval_reject",
        "approval_decide",
        "space_policy_set_threshold",
    ] {
        assert!(names.iter().any(|t| t["name"] == name), "{name}");
    }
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

#[tokio::test]
async fn negotiate_legacy_and_per_request_protocol_versions() {
    let server = McpServer::new(None);
    for version in ["2024-11-05", "2025-06-18", "2025-11-25"] {
        let request = json!({"jsonrpc":"2.0","method":"initialize","id":1,"params":{"protocolVersion":version}});
        assert_eq!(
            server
                .handle(&serde_json::to_vec(&request).unwrap())
                .await
                .unwrap()["result"]["protocolVersion"],
            version
        );
    }
    let request = json!({"jsonrpc":"2.0","method":"server/discover","id":2,"params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"1900-01-01"}}});
    let error = server
        .handle(&serde_json::to_vec(&request).unwrap())
        .await
        .unwrap();
    assert_eq!(error["error"]["code"], -32022);
    assert_eq!(error["error"]["data"]["supported"][0], "2026-07-28");
}

#[tokio::test]
async fn incomplete_network_grants_are_rejected_at_startup() {
    for (args, expected) in [
        (vec!["--https"], "--tls-cert"),
        (
            vec!["--http", "--allow-tool", "daemon_status"],
            "requires --oauth-expires-at",
        ),
        (
            vec![
                "--http",
                "--allow-tool",
                "daemon_status",
                "--oauth-expires-at",
                "1",
            ],
            "has expired",
        ),
        (vec!["--http", "--https"], "cannot be used with"),
        (
            vec!["--http", "--oauth-issuer", "http://example.invalid"],
            "--oauth-introspection",
        ),
    ] {
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk-mcp"))
                .kill_on_drop(true)
                .env_clear()
                .env("RTK_MCP_OAUTH_TOKEN", "test")
                .args(["--listen", "127.0.0.1:0"])
                .args(args)
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            !result.status.success() && stderr.contains(expected),
            "{stderr}"
        );
    }
}
