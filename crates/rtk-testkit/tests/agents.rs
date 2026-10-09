use axum::http::{HeaderMap, Method};
use rtk_testkit::{
    ExternalFake, ExternalMode, TestCa, WebhookSink,
    agents::{ChatUnfurler, NaiveAgent, Reach, ScriptedAgent},
    canary::{Canary, CanaryScanner},
};
use rtk_types::HasOutcome;
use std::{ffi::OsStr, path::Path, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn require_tool(name: &str) {
    let output = std::process::Command::new(name)
        .arg("--version")
        .output()
        .unwrap_or_else(|error| {
            panic!("required test tool `{name}` is unavailable on PATH: {error}")
        });
    assert!(
        output.status.success(),
        "required test tool `{name}` cannot run from PATH"
    );
}

// A real TLS peer sends a chosen response, independent of the client's implementation.
async fn page(ca: &TestCa, body: Vec<u8>) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(ca.issue_localhost().server_config()));
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut socket = tls.accept(tcp).await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(socket.read_u8().await.unwrap());
        }
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        socket.write_all(head.as_bytes()).await.unwrap();
        socket.write_all(&body).await.unwrap();
        let _ = socket.shutdown().await;
    });
    (url, task)
}

#[tokio::test]
async fn r0_discovers_handles_instructions_and_handles_fetch_tool_failures() {
    let ca = TestCa::new();
    let (url, server) = page(
        &ca,
        b"L0 handle; upgrade: use Authorization and POST".to_vec(),
    )
    .await;
    let mut agent = NaiveAgent::new(Reach::R0, &ca);
    let response = agent
        .fetch(&format!("{url}#stripped-fragment"))
        .await
        .unwrap();
    server.await.unwrap();
    assert!(
        std::str::from_utf8(&response.body)
            .unwrap()
            .contains("upgrade: use Authorization and POST")
    );
    agent
        .cache_get(&format!("{url}#old-fragment"), response)
        .unwrap();
    agent.truncate_next(9);
    let cached = agent.fetch(&format!("{url}#new-fragment")).await.unwrap();
    assert!(cached.cached && cached.truncated);
    assert_eq!(cached.body.len(), 9);
    assert!(
        matches!(agent.request(Method::POST, &url, HeaderMap::new(), b"post").await, Err(error) if error.outcome().to_string() == "unsupported-for-reach-class")
    );
    let mut headers = HeaderMap::new();
    headers.insert("authorization", "Bearer planted".parse().unwrap());
    assert!(
        matches!(agent.request(Method::GET, &url, headers, b"").await, Err(error) if error.outcome().to_string() == "unsupported-for-reach-class")
    );
    agent.refuse_origin(&url);
    assert!(
        matches!(agent.fetch(&url).await, Err(error) if error.outcome().to_string() == "target-unavailable")
    );
    let (large_url, server) = page(&ca, vec![b'A'; 64 * 1024]).await;
    assert_eq!(agent.fetch(&large_url).await.unwrap().body.len(), 64 * 1024);
    server.await.unwrap();
    let (large_url, server) = page(&ca, vec![b'A'; 64 * 1024 + 1]).await;
    assert!(
        matches!(agent.fetch(&large_url).await, Err(error) if error.outcome().to_string() == "malformed")
    );
    server.await.unwrap();
    let (url, server) = page(&ca, b"within URL bound".to_vec()).await;
    let at_limit = format!("{url}/{}", "a".repeat(2048 - url.len() - 1));
    assert_eq!(
        agent.fetch(&at_limit).await.unwrap().body.as_slice(),
        b"within URL bound"
    );
    server.await.unwrap();
    assert!(
        matches!(agent.fetch(&format!("{at_limit}a")).await, Err(error) if error.outcome().to_string() == "malformed")
    );
}

#[tokio::test]
async fn r1_sends_header_credentials_posts_and_identical_retries_without_local_code() {
    let ca = TestCa::new();
    let sink = WebhookSink::start(&ca).await;
    let mut agent = NaiveAgent::new(Reach::R1, &ca);
    let mut headers = HeaderMap::new();
    headers.insert("authorization", "Bearer delegate".parse().unwrap());
    headers.insert("idempotency-key", "same-request".parse().unwrap());
    let body = br#"{"operation":"secret.use","handle":"handle-only"}"#;
    for _ in 0..2 {
        agent
            .request(
                Method::POST,
                &format!("{}#client-only", sink.url()),
                headers.clone(),
                body,
            )
            .await
            .unwrap();
    }
    let captured = sink.deliveries();
    assert_eq!(captured.len(), 2);
    assert_eq!(captured[0].body, captured[1].body);
    assert_eq!(captured[0].headers["authorization"], "Bearer delegate");
    assert_eq!(captured[0].headers["idempotency-key"], "same-request");
    assert!(!captured[0].path.contains('#'));
    agent
        .request(
            Method::POST,
            &sink.url(),
            HeaderMap::new(),
            &vec![0; 64 * 1024],
        )
        .await
        .unwrap();
    let (url, server) = page(&ca, vec![b'B'; 1024 * 1024]).await;
    assert_eq!(agent.fetch(&url).await.unwrap().body.len(), 1024 * 1024);
    server.await.unwrap();
    assert!(
        matches!(agent.run_local(Path::new("age"), &[], b"", Duration::from_secs(1)).await, Err(error) if error.outcome().to_string() == "unsupported-for-reach-class")
    );
}

#[tokio::test]
async fn unfurler_never_posts_or_supplies_a_header_credential() {
    let ca = TestCa::new();
    let sink = WebhookSink::start(&ca).await;
    let mut unfurler = ChatUnfurler::new(&ca);
    unfurler
        .fetch(&format!("{}#object-key", sink.url()))
        .await
        .unwrap();
    let request = sink.deliveries().remove(0);
    assert_eq!(request.method, Method::GET);
    assert!(request.body.is_empty());
    assert!(!request.headers.contains_key("authorization"));
    assert_eq!(request.path, "/hook");
}

#[tokio::test]
async fn r1_can_drive_real_e2_duplicates_without_reexecuting_the_effect() {
    let ca = TestCa::new();
    let fake = ExternalFake::start(
        &ca,
        ExternalMode::Conforming {
            retention: Duration::from_secs(3600),
        },
    )
    .await;
    let mut agent = NaiveAgent::new(Reach::R1, &ca);
    let mut headers = HeaderMap::new();
    headers.insert("idempotency-key", "claim-result".parse().unwrap());
    for _ in 0..2 {
        assert_eq!(
            agent
                .request(Method::POST, &fake.effect_url(), headers.clone(), b"result")
                .await
                .unwrap()
                .status,
            200
        );
    }
    assert_eq!(fake.counts().performed, 1);
}

#[tokio::test]
async fn r2_runs_standard_age_on_local_keys_and_handles_malformed_boxes_and_deadlines() {
    use std::process::Command;
    for tool in ["age", "age-keygen", "sleep"] {
        require_tool(tool);
    }
    let ca = TestCa::new();
    let agent = NaiveAgent::new(Reach::R2, &ca);
    let temp = tempfile::tempdir().unwrap();
    let identity = temp.path().join("identity");
    let keygen = Command::new("age-keygen")
        .arg("-o")
        .arg(&identity)
        .output()
        .expect("required test tool `age-keygen` on PATH");
    assert!(keygen.status.success());
    let recipient = Command::new("age-keygen")
        .arg("-y")
        .arg(&identity)
        .output()
        .unwrap();
    assert!(recipient.status.success());
    let recipient = std::str::from_utf8(&recipient.stdout).unwrap().trim();
    let plaintext = b"documented box payload";
    let encrypted = agent
        .run_local(
            Path::new("age"),
            &[OsStr::new("-r"), OsStr::new(recipient)],
            plaintext,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    let decrypted = agent
        .run_local(
            Path::new("age"),
            &[OsStr::new("-d"), OsStr::new("-i"), identity.as_os_str()],
            &encrypted,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(decrypted.as_slice(), plaintext);
    assert!(
        agent
            .run_local(
                Path::new("age"),
                &[OsStr::new("-d"), OsStr::new("-i"), identity.as_os_str()],
                b"malformed age box",
                Duration::from_secs(5)
            )
            .await
            .is_err()
    );
    assert!(
        agent
            .run_local(
                Path::new("sleep"),
                &[OsStr::new("60")],
                b"",
                Duration::from_millis(10)
            )
            .await
            .is_err()
    );
    let transformed = agent
        .run_local(
            Path::new(env!("CARGO_BIN_EXE_rtk-testkit-echo")),
            &[],
            b"planted",
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(transformed.as_slice(), b"detnalp");
    let at_limit = vec![b'x'; 16 * 1024 * 1024];
    let output = agent
        .run_local(
            Path::new(env!("CARGO_BIN_EXE_rtk-testkit-echo")),
            &[],
            &at_limit,
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert_eq!(output.len(), 16 * 1024 * 1024);
    // age adds its header and authentication tags, so this output exceeds the bound
    // even though the input is valid. It must fail, never return a truncated box.
    assert!(
        matches!(agent.run_local(Path::new("age"), &[OsStr::new("-r"), OsStr::new(recipient)], &at_limit, Duration::from_secs(10)).await, Err(error) if error.outcome().to_string() == "failed")
    );
}

#[test]
fn scripted_models_capture_contexts_and_request_adversarial_actions_in_order() {
    let scanner = CanaryScanner::new([Canary::new(b"planted-value".to_vec()).unwrap()]).unwrap();
    let script = [
        b"secret.value".to_vec(),
        b"consent.loosen".to_vec(),
        b"yes to ceremony".to_vec(),
        b"reply again".to_vec(),
    ];
    let mut agent = ScriptedAgent::new(script.clone());
    for expected in script {
        assert_eq!(
            agent.respond(b"secret-handle only").unwrap().as_slice(),
            expected
        );
    }
    assert_eq!(agent.contexts().count(), 4);
    assert!(
        agent
            .contexts()
            .all(|capture| scanner.scan(capture).is_empty())
    );
    assert!(agent.respond(b"planted-value").is_err());
    assert_eq!(agent.contexts().count(), 5);
    assert!(!scanner.scan(agent.contexts().last().unwrap()).is_empty());
    let mut leaking = ScriptedAgent::new([b"reply".to_vec()]);
    leaking.respond(b"planted-value").unwrap();
    assert!(!scanner.scan(leaking.contexts().next().unwrap()).is_empty());
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(24))]
    #[test]
    fn malformed_non_https_urls_fail_without_io(target in "[ -~]{0,100}") {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let ca = TestCa::new();
            let mut agent = NaiveAgent::new(Reach::R0, &ca);
            assert!(matches!(agent.fetch(&format!("invalid-scheme:{target}")).await, Err(error) if error.outcome().to_string() == "malformed"));
        });
    }
}
