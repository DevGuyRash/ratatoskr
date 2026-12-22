#![cfg(any(unix, windows))]

use serde_json::{Value, json};
use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::Command,
};

#[tokio::test]
async fn stdio_watch_delivers_progress_before_the_daemon_ends_the_stream() {
    let dir = rtk_testkit::private_tempdir().unwrap();
    let path = dir.path().join("api.sock");
    let listener = rtk_ipc::PeerListener::bind(&path, rtk_ipc::current_user_id())
        .await
        .unwrap();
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
        .envs(rtkd_core::process::child_environment())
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
    let dir = rtk_testkit::private_tempdir().unwrap();
    let path = dir.path().join("api.sock");
    let listener = rtk_ipc::PeerListener::bind(&path, rtk_ipc::current_user_id())
        .await
        .unwrap();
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
        .envs(rtkd_core::process::child_environment())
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

#[tokio::test]
async fn streamable_http_progress_precedes_completion_and_disconnect_cancels_the_private_watch() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::TokioIo;
    use rtk_env::Clock;
    use rtk_mcp::{McpServer, Network};
    use tokio::net::{TcpListener, TcpStream};

    let dir = rtk_testkit::private_tempdir().unwrap();
    let path = dir.path().join("api.sock");
    let local = rtk_ipc::PeerListener::bind(&path, rtk_ipc::current_user_id())
        .await
        .unwrap();
    let server = McpServer::new(Some(rtk_cli::SurfaceClient::new(
        path,
        rtk_ipc::current_user_id(),
        "Bearer local",
    )));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expiry = rtk_env::SystemClock.now().as_millis() / 1000 + 120;
    let edge = Network::new(
        server,
        rtk_mcp::Access::local(
            zeroize::Zeroizing::new("Bearer edge".to_owned()),
            vec!["state_watch".to_owned()],
            Some(expiry),
        )
        .unwrap(),
    );
    let task = tokio::spawn(edge.serve(listener, None));
    let daemon = tokio::spawn(async move {
        let (mut socket, _) = local.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.windows(4).any(|s| s == b"\r\n\r\n") {
            assert!(socket.read_buf(&mut request).await.unwrap() > 0);
        }
        let headers = String::from_utf8_lossy(&request);
        assert!(headers.contains("Bearer local"));
        assert!(!headers.contains("Bearer edge"));
        assert!(headers.contains("POST /v1/mcp/grants/state.watch "));
        let len = request.windows(4).position(|s| s == b"\r\n\r\n").unwrap()
            + 4
            + rtkd_core::api::mcp::REQUEST_LEN;
        while request.len() < len {
            assert!(socket.read_buf(&mut request).await.unwrap() > 0);
        }
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nBiscuit scoped")
            .await
            .unwrap();
        request.clear();
        while !request.windows(4).any(|s| s == b"\r\n\r\n") {
            assert!(socket.read_buf(&mut request).await.unwrap() > 0);
        }
        let headers = String::from_utf8_lossy(&request);
        assert!(headers.contains("POST /v1/operations/state.watch "));
        assert!(headers.contains("Biscuit scoped."));
        assert!(!headers.contains("Bearer"));
        let value = rtk_cli::reported(
            rtk_api::OperationId::StateWatch,
            rtk_types::Outcome::NotFound,
            None,
        );
        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nevent: response\ndata: {value}\n\n").as_bytes()).await.unwrap();
        socket.read_to_end(&mut request).await.unwrap();
    });
    let socket = TcpStream::connect(addr).await.unwrap();
    let (mut sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(socket))
        .await
        .unwrap();
    let driver = tokio::spawn(driver);
    let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
        "name":"state_watch","arguments":{"space":"space:aaaaaaaaaaaaaaaaaaaaaaaaaa","register":"status","after":null,"limit":1},
        "_meta":{"progressToken":9}
    }});
    let request = http::Request::post("/mcp")
        .header("host", addr.to_string())
        .header("authorization", "Bearer edge")
        .header("accept", "text/event-stream")
        .body(Full::new(Bytes::from(call.to_string())))
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut body = sender.send_request(request).await.unwrap().into_body();
        let mut decoder = rtk_api::SseDecoder::new();
        let value: Value = loop {
            let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
            if let Some(event) = decoder.push(&data).unwrap().first() {
                break serde_json::from_str(&event.data).unwrap();
            }
        };
        assert_eq!(value["method"], "notifications/progress");
        assert_eq!(value["params"]["progressToken"], 9);
        assert!(!daemon.is_finished());
        drop(body);
        drop(sender);
        driver.abort();
        let _ = driver.await;
        daemon.await.unwrap();
    })
    .await
    .expect("a closed SSE response must cancel the watch");
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn cancelling_a_silent_stdio_watch_closes_ipc_and_does_not_block_ping() {
    let dir = rtk_testkit::private_tempdir().unwrap();
    let path = dir.path().join("api.sock");
    let listener = rtk_ipc::PeerListener::bind(&path, rtk_ipc::current_user_id())
        .await
        .unwrap();
    let mut process = Command::new(env!("CARGO_BIN_EXE_rtk-mcp"))
        .env_clear()
        .envs(rtkd_core::process::child_environment())
        .env("RTK_API_SOCKET", path)
        .env("RTK_API_TOKEN", "Bearer fixture")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = process.stdin.take().unwrap();
    let call = json!({"jsonrpc":"2.0","id":"live","method":"tools/call","params":{
        "name":"state_watch","arguments":{"space":"space:aaaaaaaaaaaaaaaaaaaaaaaaaa","register":"status","after":null,"limit":1}}});
    tokio::time::timeout(Duration::from_secs(10),async {
        input.write_all(format!("{call}\n").as_bytes()).await.unwrap();
        let (mut local,_) = listener.accept().await.unwrap();
        let mut received=Vec::new();
        while !received.windows(4).any(|w| w == b"\r\n\r\n") {
            assert!(local.read_buf(&mut received).await.unwrap() > 0);
        }
        assert!(received.starts_with(b"POST /v1/operations/state.watch "));
        local.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n: keepalive\n\n").await.unwrap();
        let cancel=json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"live"}});
        let ping=json!({"jsonrpc":"2.0","id":2,"method":"ping"});
        input.write_all(format!("{cancel}\n{ping}\n").as_bytes()).await.unwrap();
        let mut output=BufReader::new(process.stdout.take().unwrap());
        let mut line=String::new();
        output.read_line(&mut line).await.unwrap();
        let value:Value=serde_json::from_str(&line).unwrap();
        assert_eq!(value["id"],2);
        // Cancellation may close the socket before the peer reads the keepalive.
        // In that case the daemon observes a reset instead of EOF.
        if let Err(error) = local.read_to_end(&mut received).await {
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        }
        drop(input);
        assert!(process.wait().await.unwrap().success());
        assert_eq!(output.read_line(&mut line).await.unwrap(),0);
    }).await.unwrap();
}
