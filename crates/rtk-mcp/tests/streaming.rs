#![cfg(unix)]

use serde_json::{Value, json};
use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixListener,
    process::Command,
};

#[tokio::test]
async fn stdio_watch_delivers_progress_before_the_daemon_ends_the_stream() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("api.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let response = rtk_cli::reported(
        rtk_api::OperationId::StateWatch,
        rtk_types::Outcome::NotFound,
        None,
    );
    let (end, finish) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        loop {
            let mut chunk = [0_u8; 4096];
            let n = socket.read(&mut chunk).await.unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&chunk[..n]);
            if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
            .await
            .unwrap();
        socket
            .write_all(format!("event: response\ndata: {response}\n\n").as_bytes())
            .await
            .unwrap();
        finish.await.unwrap();
        socket.write_all(b"event: end\ndata: {}\n\n").await.unwrap();
    });
    let mut process = Command::new(env!("CARGO_BIN_EXE_rtk-mcp"))
        .env_clear()
        .env("RTK_API_SOCKET", path)
        .env("RTK_API_TOKEN", "Bearer test")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = process.stdin.take().unwrap();
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "state_watch", "arguments": {"space":"space:aaaaaaaaaaaaaaaaaaaaaaaaaa", "register":"status", "after":null, "limit":1},
        "_meta": {"progressToken":"watch-progress"}
    }});
    input
        .write_all(format!("{call}\n").as_bytes())
        .await
        .unwrap();
    let mut output = BufReader::new(process.stdout.take().unwrap());
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(30), output.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    let progress: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(progress["method"], "notifications/progress");
    assert_eq!(progress["params"]["progressToken"], "watch-progress");
    assert_eq!(progress["params"]["progress"], 1);
    let event: Value =
        serde_json::from_str(progress["params"]["message"].as_str().unwrap()).unwrap();
    assert_eq!(event["operation"], "state.watch");
    assert!(process.try_wait().unwrap().is_none());
    end.send(()).unwrap();
    line.clear();
    tokio::time::timeout(Duration::from_secs(30), output.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    let result: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(result["id"], 1);
    assert_eq!(
        result["result"]["structuredContent"]["responses"][0]["reply"]["outcome"],
        "not-found"
    );
    drop(input);
    tokio::time::timeout(Duration::from_secs(30), process.wait())
        .await
        .unwrap()
        .unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn stdio_watch_keeps_received_responses_when_its_call_budget_expires() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("api.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let first = rtk_cli::reported(
        rtk_api::OperationId::StateWatch,
        rtk_types::Outcome::NotFound,
        None,
    );
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = [0_u8; 4096];
        assert!(socket.read(&mut bytes).await.unwrap() > 0);
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
            .await
            .unwrap();
        socket
            .write_all(format!("event: response\ndata: {first}\n\n").as_bytes())
            .await
            .unwrap();
        // The daemon keeps a live watch open. Its socket must be closed by the caller's budget.
        let mut remaining = Vec::new();
        socket.read_to_end(&mut remaining).await.unwrap();
    });
    let mut process = Command::new(env!("CARGO_BIN_EXE_rtk-mcp"))
        .env_clear()
        .env("RTK_API_SOCKET", path)
        .env("RTK_API_TOKEN", "Bearer test")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = process.stdin.take().unwrap();
    let call = json!({"jsonrpc":"2.0", "id":2, "method":"tools/call", "params": {
        "name":"state_watch", "arguments": {"space":"space:aaaaaaaaaaaaaaaaaaaaaaaaaa", "register":"status", "after":null, "limit":1}
    }});
    input
        .write_all(format!("{call}\n").as_bytes())
        .await
        .unwrap();
    let mut output = BufReader::new(process.stdout.take().unwrap());
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(90), output.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    let result: Value = serde_json::from_str(&line).unwrap();
    let responses = result["result"]["structuredContent"]["responses"]
        .as_array()
        .unwrap();
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["reply"]["outcome"], "not-found");
    assert_eq!(
        responses[1]["reply"]["outcome"],
        "timed-out (state unknown)"
    );
    assert_eq!(result["result"]["isError"], true);
    drop(input);
    process.wait().await.unwrap();
    server.await.unwrap();
}
