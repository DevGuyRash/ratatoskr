#![cfg(unix)]
//! Public transport behavior, independent of the assembled endpoint's domain operation tests.
use rtk_api::{LocalClient, Request, dto::*, ops};
use rtk_types::{DurationMs, HasOutcome, Outcome};
use rtkd_core::{
    Result,
    api::{ApiCaller, ApiExecutor, LocalApi, completed, reported},
    config::LoopbackConfig,
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::watch,
};
use tokio_util::sync::CancellationToken;

struct Inbox {
    changes: watch::Sender<u64>,
    callers: Mutex<Vec<ApiCaller>>,
}
impl ApiExecutor for Inbox {
    async fn execute(&self, caller: ApiCaller, request: Request) -> Result<serde_json::Value> {
        self.callers.lock().unwrap().push(caller);
        match request {
            Request::InboxWatch(_) | Request::Inbox(_) => completed(
                request.operation(),
                InboxPage {
                    admission_notice: None,
                    messages: Vec::new(),
                    next_cursor: Some(self.changes.borrow().to_string()),
                },
            ),
            Request::Enroll(ref input) => {
                // Pause only after the IPC request reaches the executor. The daemon's
                // deadline and this simulated authority wait then use virtual time.
                tokio::time::pause();
                let seconds = if input.new_device { 181 } else { 179 };
                tokio::time::sleep(Duration::from_secs(seconds)).await;
                reported(
                    request.operation(),
                    Outcome::PolicyInputStale,
                    None,
                    Some("authority answered"),
                )
            }
            Request::Preflight(_) => Err(rtkd_core::Error::refused(
                Outcome::CasConflict,
                "the proposed send conflicts with an earlier one",
            )),
            Request::Pair(_) => reported(
                request.operation(),
                Outcome::CapabilityAbsent,
                None,
                Some("no-vetting-record:cpace"),
            ),
            _ => reported(request.operation(), Outcome::PolicyDenied, None, None),
        }
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }
}
fn inbox_request() -> InboxRequest {
    InboxRequest {
        page: PageRequest::default(),
        wait: DurationMs::ZERO,
        mentioned: false,
        replied_to: false,
    }
}
async fn raw<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut stream: S,
    bytes: &[u8],
) -> Vec<u8> {
    stream.write_all(bytes).await.unwrap();
    let mut output = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), stream.read_to_end(&mut output))
        .await
        .unwrap()
        .unwrap();
    output
}

#[tokio::test]
async fn unix_http_checks_tokens_before_dispatch_and_curl_reads_openapi() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("api.sock");
    let tokens = rtk_ipc::TokenRegistry::new();
    let token = tokens.mint(&mut rand_core::OsRng).unwrap();
    let other = tokens.mint(&mut rand_core::OsRng).unwrap();
    let uid = nix::unistd::geteuid().as_raw();
    let (changes, _) = watch::channel(0);
    let inbox = Arc::new(Inbox {
        changes,
        callers: Mutex::new(Vec::new()),
    });
    let server = LocalApi::bind(
        &path,
        uid,
        tokens.clone(),
        inbox.clone(),
        &LoopbackConfig::default(),
    )
    .await
    .unwrap();
    assert_eq!(server.loopback_addr().unwrap(), None);
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let task = tokio::spawn(async move { server.run(stop.cancelled()).await });
    let mut client = LocalClient::new(&path, uid);
    assert_eq!(
        client
            .call::<ops::Inbox>(&inbox_request(), Duration::from_secs(15))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert!(inbox.callers.lock().unwrap().is_empty());
    client.set_token(token.authorization_header());
    let reply = client
        .call::<ops::Inbox>(&inbox_request(), Duration::from_secs(15))
        .await
        .unwrap();
    assert!(
        matches!(reply.reply, Reply::Completed { result: InboxPage { next_cursor: Some(ref c), .. } } if c == "0")
    );
    client.set_token(other.authorization_header());
    client
        .call::<ops::Inbox>(&inbox_request(), Duration::from_secs(15))
        .await
        .unwrap();
    {
        let callers = inbox.callers.lock().unwrap();
        assert_ne!(callers[0].token, callers[1].token);
    }
    // A refusal from the previewed action crosses the socket just like a refusal from send.
    let preview = PreflightRequest {
        action: PreflightAction::Send(
            serde_json::from_value(serde_json::json!({
                "space": rtk_types::SpaceId::from_bytes([1; 16]),
                "idempotency_key": rtk_types::RequestId::from_bytes([61; 16]),
                "text": "would you see this?!",
                "wake": "none"
            }))
            .unwrap(),
        ),
        cached_only: true,
    };
    let response = client
        .call::<ops::Preflight>(&preview, Duration::from_secs(15))
        .await
        .unwrap();
    assert!(matches!(
        response.reply,
        Reply::Reported {
            outcome: Outcome::CasConflict,
            ..
        }
    ));
    tokens.revoke(other.id());
    assert_eq!(
        client
            .call::<ops::Inbox>(&inbox_request(), Duration::from_secs(15))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    // curl's header comes from stdin, not argv/environment or a credential file.
    if std::path::Path::new("/usr/bin/curl").exists() {
        let mut curl = tokio::process::Command::new("/usr/bin/curl")
            .args(["--fail", "--silent", "--show-error", "--unix-socket"])
            .arg(&path)
            .args(["-H", "@-", "http://localhost/openapi.json"])
            .env_clear()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        curl.stdin
            .take()
            .unwrap()
            .write_all(
                format!("Authorization: {}\n", token.authorization_header().as_str()).as_bytes(),
            )
            .await
            .unwrap();
        let result = curl.wait_with_output().await.unwrap();
        assert!(result.status.success());
        let document: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        for operation in rtk_api::operations() {
            assert!(document["paths"].get(operation.path()).is_some());
        }
    }
    cancel.cancel();
    task.await.unwrap().unwrap();
    assert!(!path.exists(), "shutdown removes the owned socket");
}

#[tokio::test]
async fn enrollment_gets_three_minutes_and_reports_a_timeout_afterwards() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("api.sock");
    let tokens = rtk_ipc::TokenRegistry::new();
    let token = tokens.mint(&mut rand_core::OsRng).unwrap();
    let uid = nix::unistd::geteuid().as_raw();
    let inbox = Arc::new(Inbox {
        changes: watch::channel(0).0,
        callers: Mutex::new(Vec::new()),
    });
    let server = LocalApi::bind(&path, uid, tokens, inbox, &LoopbackConfig::default())
        .await
        .unwrap();
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let task = tokio::spawn(async move { server.run(stop.cancelled()).await });
    let mut client = LocalClient::new(&path, uid);
    client.set_token(token.authorization_header());
    for (new_device, expected) in [
        (false, Outcome::PolicyInputStale),
        (true, Outcome::TimedOut),
    ] {
        let input = EnrollRequest {
            new_device,
            principal: None,
            display_name: String::new(),
            org: None,
            link: None,
        };
        let reply = client
            .call::<ops::Enroll>(&input, Duration::from_secs(210))
            .await
            .unwrap();
        tokio::time::resume();
        let Reply::Reported { outcome, .. } = reply.reply else {
            panic!("missing enrollment answer")
        };
        assert_eq!(outcome, expected);
    }
    cancel.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn sse_delivers_updates_and_has_an_explicit_end_on_shutdown() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("api.sock");
    let tokens = rtk_ipc::TokenRegistry::new();
    let token = tokens.mint(&mut rand_core::OsRng).unwrap();
    let (changes, _) = watch::channel(0);
    let inbox = Arc::new(Inbox {
        changes,
        callers: Mutex::new(Vec::new()),
    });
    let uid = nix::unistd::geteuid().as_raw();
    let server = LocalApi::bind(
        &path,
        uid,
        tokens,
        inbox.clone(),
        &LoopbackConfig::default(),
    )
    .await
    .unwrap();
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let task = tokio::spawn(async move { server.run(stop.cancelled()).await });
    let mut client = LocalClient::new(&path, uid);
    client.set_token(token.authorization_header());
    let mut events = client
        .subscribe::<ops::InboxWatch>(&inbox_request(), Duration::from_secs(15))
        .await
        .unwrap();
    let first = events.next(Duration::from_secs(15)).await.unwrap().unwrap();
    assert!(
        matches!(first.reply, Reply::Completed { result: InboxPage { next_cursor: Some(ref c), .. } } if c == "0")
    );
    inbox.changes.send_replace(1);
    let next = events.next(Duration::from_secs(15)).await.unwrap().unwrap();
    assert!(
        matches!(next.reply, Reply::Completed { result: InboxPage { next_cursor: Some(ref c), .. } } if c == "1")
    );
    cancel.cancel();
    assert!(
        events
            .next(Duration::from_secs(15))
            .await
            .unwrap()
            .is_none()
    );
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn loopback_requires_token_numeric_host_and_exact_origin() {
    let port_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = port_probe.local_addr().unwrap();
    drop(port_probe);
    let directory = tempfile::tempdir().unwrap();
    let tokens = rtk_ipc::TokenRegistry::new();
    let token = tokens.mint(&mut rand_core::OsRng).unwrap();
    let (changes, _) = watch::channel(0);
    let inbox = Arc::new(Inbox {
        changes,
        callers: Mutex::new(Vec::new()),
    });
    let server = LocalApi::bind(
        directory.path().join("api.sock"),
        nix::unistd::geteuid().as_raw(),
        tokens,
        inbox.clone(),
        &LoopbackConfig {
            enabled: true,
            address,
            allowed_origins: vec![format!("http://{address}"), "https://hosted.example".into()],
        },
    )
    .await
    .unwrap();
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let task = tokio::spawn(async move { server.run(stop.cancelled()).await });
    for (host, origin, authorization, expected) in [
        (address.to_string(), None, None, "401"),
        (
            "evil.example".into(),
            None,
            Some(token.authorization_header()),
            "421",
        ),
        (
            address.to_string(),
            Some("https://evil.example".into()),
            Some(token.authorization_header()),
            "403",
        ),
        (
            address.to_string(),
            Some(format!("http://{address}")),
            Some(token.authorization_header()),
            "200",
        ),
    ] {
        let mut request =
            format!("GET /openapi.json HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
        if let Some(origin) = origin {
            request.push_str(&format!("Origin: {origin}\r\n"));
        }
        if let Some(authorization) = authorization {
            request.push_str(&format!("Authorization: {}\r\n", authorization.as_str()));
        }
        request.push_str("\r\n");
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let response = raw(stream, request.as_bytes()).await;
        assert!(response.starts_with(format!("HTTP/1.1 {expected}").as_bytes()));
    }
    for origin in [format!("http://{address}"), "https://hosted.example".into()] {
        let body = serde_json::to_string(&inbox_request()).unwrap();
        let request = format!(
            "POST /v1/operations/inbox HTTP/1.1\r\nHost: {address}\r\nOrigin: {origin}\r\nAuthorization: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            token.authorization_header().as_str(),
            body.len()
        );
        let response = raw(
            tokio::net::TcpStream::connect(address).await.unwrap(),
            request.as_bytes(),
        )
        .await;
        assert!(response.starts_with(b"HTTP/1.1 428"));
        let ack = if origin.starts_with("https:") {
            "host-trusting"
        } else {
            "local-bundle"
        };
        let notice = String::from_utf8(response).unwrap();
        assert!(
            notice.contains(ack) && notice.contains(&origin) && notice.contains("sealed content")
        );
        let request = request.replacen(
            "Content-Type:",
            &format!("RTK-Browser-Notice: {ack}\r\nContent-Type:"),
            1,
        );
        let response = raw(
            tokio::net::TcpStream::connect(address).await.unwrap(),
            request.as_bytes(),
        )
        .await;
        assert!(response.starts_with(b"HTTP/1.1 200"));
        // Without this a browser keeps the answer from the page.
        let head = String::from_utf8_lossy(&response).to_ascii_lowercase();
        assert!(head.contains(&format!("access-control-allow-origin: {origin}\r\n")));
    }
    // What a browser asks before it sends the token: only a listed origin hears that it may.
    for (origin, status) in [
        ("https://hosted.example", "204"),
        ("https://evil.example", "405"),
    ] {
        let request = format!(
            "OPTIONS /v1/operations/inbox HTTP/1.1\r\nHost: {address}\r\nOrigin: {origin}\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: authorization,content-type\r\nConnection: close\r\n\r\n"
        );
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let answer = String::from_utf8(raw(stream, request.as_bytes()).await)
            .unwrap()
            .to_ascii_lowercase();
        assert!(
            answer.starts_with(&format!("http/1.1 {status}")),
            "{answer}"
        );
        let allowed = status == "204";
        assert_eq!(answer.contains("access-control-allow-origin"), allowed);
        assert_eq!(
            answer
                .contains("access-control-allow-headers: authorization, content-type, accept\r\n"),
            allowed
        );
    }
    assert_eq!(
        inbox.callers.lock().unwrap().len(),
        2,
        "a question reaches no operation"
    );
    {
        let callers = inbox.callers.lock().unwrap();
        assert_eq!(
            callers[0].frontend,
            Some(rtkd_core::frontend::FrontendClass::LocallyInstalledBundle)
        );
        assert_eq!(
            callers[1].frontend,
            Some(rtkd_core::frontend::FrontendClass::HostTrusting)
        );
    }
    cancel.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn foreign_uid_is_closed_before_any_http_operation_runs() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("api.sock");
    let (changes, _) = watch::channel(0);
    let inbox = Arc::new(Inbox {
        changes,
        callers: Mutex::new(Vec::new()),
    });
    let expected = nix::unistd::geteuid().as_raw().checked_add(1).unwrap();
    let server = LocalApi::bind(
        &path,
        expected,
        rtk_ipc::TokenRegistry::new(),
        inbox.clone(),
        &LoopbackConfig::default(),
    )
    .await
    .unwrap();
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let task = tokio::spawn(async move { server.run(stop.cancelled()).await });
    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    let _ = stream
        .write_all(b"GET /openapi.json HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;
    let mut bytes = Vec::new();
    let result = tokio::time::timeout(Duration::from_secs(15), stream.read_to_end(&mut bytes))
        .await
        .unwrap();
    assert!(result.is_err() || bytes.is_empty());
    assert!(inbox.callers.lock().unwrap().is_empty());
    cancel.cancel();
    task.await.unwrap().unwrap();
}

/// A stand-in for the supervised authority role: it records every frame it is handed.
struct Authority {
    changes: watch::Sender<u64>,
    frames: Mutex<Vec<Vec<u8>>>,
}
impl ApiExecutor for Authority {
    async fn execute(&self, _caller: ApiCaller, request: Request) -> Result<serde_json::Value> {
        reported(request.operation(), Outcome::PolicyDenied, None, None)
    }
    async fn authority_call(
        &self,
        _caller: ApiCaller,
        frame: zeroize::Zeroizing<Vec<u8>>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.frames.lock().unwrap().push(frame.to_vec());
        Ok(zeroize::Zeroizing::new(b"reply".to_vec()))
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }
}

#[tokio::test]
async fn authority_frames_need_the_uid_checked_socket_and_a_live_token() {
    let port_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = port_probe.local_addr().unwrap();
    drop(port_probe);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("api.sock");
    let tokens = rtk_ipc::TokenRegistry::new();
    let token = tokens.mint(&mut rand_core::OsRng).unwrap();
    let (changes, _) = watch::channel(0);
    let authority = Arc::new(Authority {
        changes,
        frames: Mutex::new(Vec::new()),
    });
    let server = LocalApi::bind(
        &path,
        nix::unistd::geteuid().as_raw(),
        tokens.clone(),
        authority.clone(),
        &LoopbackConfig {
            enabled: true,
            address,
            allowed_origins: vec![format!("http://{address}")],
        },
    )
    .await
    .unwrap();
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let task = tokio::spawn(async move { server.run(stop.cancelled()).await });
    let post = |host: String, origin: Option<String>, authorization: Option<String>| {
        let mut request = format!(
            "POST /v1/authority HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/octet-stream\r\nContent-Length: 3\r\nConnection: close\r\n"
        );
        if let Some(origin) = origin {
            request.push_str(&format!("Origin: {origin}\r\n"));
        }
        if let Some(authorization) = authorization {
            request.push_str(&format!("Authorization: {authorization}\r\n"));
        }
        request.push_str("\r\n\x01\x02\x03");
        request.into_bytes()
    };
    let bearer = token.authorization_header().as_str().to_owned();
    // No token: refused before the role is asked anything.
    let response = raw(
        tokio::net::UnixStream::connect(&path).await.unwrap(),
        &post("localhost".into(), None, None),
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 401"));
    // Over loopback HTTP, with or without a frontend's Origin: never served.
    for origin in [None, Some(format!("http://{address}"))] {
        let response = raw(
            tokio::net::TcpStream::connect(address).await.unwrap(),
            &post(address.to_string(), origin, Some(bearer.clone())),
        )
        .await;
        assert!(response.starts_with(b"HTTP/1.1 403"));
    }
    assert!(authority.frames.lock().unwrap().is_empty());
    // On the UID-checked socket the frame reaches the role byte for byte, and its reply returns
    // as a binary body.
    let response = raw(
        tokio::net::UnixStream::connect(&path).await.unwrap(),
        &post("localhost".into(), None, Some(bearer.clone())),
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 200"));
    assert!(response.ends_with(b"reply"));
    assert!(
        String::from_utf8_lossy(&response).contains("application/octet-stream"),
        "binary reply"
    );
    assert_eq!(*authority.frames.lock().unwrap(), vec![vec![1, 2, 3]]);
    // A revoked token is refused with the frame unread.
    tokens.revoke(token.id());
    let response = raw(
        tokio::net::UnixStream::connect(&path).await.unwrap(),
        &post("localhost".into(), None, Some(bearer)),
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 401"));
    assert_eq!(authority.frames.lock().unwrap().len(), 1);
    cancel.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_frontend_origin_is_refused_on_the_authority_route_even_over_the_unix_socket() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("api.sock");
    let tokens = rtk_ipc::TokenRegistry::new();
    let token = tokens.mint(&mut rand_core::OsRng).unwrap();
    let (changes, _) = watch::channel(0);
    let authority = Arc::new(Authority {
        changes,
        frames: Mutex::new(Vec::new()),
    });
    let server = LocalApi::bind(
        &path,
        nix::unistd::geteuid().as_raw(),
        tokens,
        authority.clone(),
        &LoopbackConfig::default(),
    )
    .await
    .unwrap();
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let task = tokio::spawn(async move { server.run(stop.cancelled()).await });
    let post = |origin: Option<&str>| {
        let origin = origin.map_or_else(String::new, |origin| format!("Origin: {origin}\r\n"));
        format!(
            "POST /v1/authority HTTP/1.1\r\nHost: localhost\r\nAuthorization: {}\r\n{origin}Content-Type: application/octet-stream\r\nContent-Length: 3\r\nConnection: close\r\n\r\n\x01\x02\x03",
            token.authorization_header().as_str()
        )
    };
    // A browser page reaches the socket's account with a valid token, and is still refused: the
    // authority's frames carry bearers and are not for frontend code.
    for origin in ["https://frontend.example", "null"] {
        let response = raw(
            tokio::net::UnixStream::connect(&path).await.unwrap(),
            post(Some(origin)).as_bytes(),
        )
        .await;
        assert!(response.starts_with(b"HTTP/1.1 403"), "{origin}");
    }
    assert!(authority.frames.lock().unwrap().is_empty());
    // The same request without an Origin is the local program's, and is served.
    let response = raw(
        tokio::net::UnixStream::connect(&path).await.unwrap(),
        post(None).as_bytes(),
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 200"));
    assert_eq!(authority.frames.lock().unwrap().len(), 1);
    cancel.cancel();
    task.await.unwrap().unwrap();
}

#[cfg(feature = "opaque")]
#[tokio::test]
async fn bridge_grants_authorize_one_exact_session_call_and_expire_with_the_caller() {
    use rtkd_core::roles::bridge::SessionRequest;
    use zeroize::Zeroizing;
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("rtkd.sock");
    let tokens = rtk_ipc::TokenRegistry::new();
    let token = tokens.mint(&mut rand_core::OsRng).unwrap();
    let (changes, _) = watch::channel(0);
    let authority = Arc::new(Authority {
        changes,
        frames: Mutex::new(Vec::new()),
    });
    let server = LocalApi::bind(
        &path,
        nix::unistd::geteuid().as_raw(),
        tokens.clone(),
        authority.clone(),
        &LoopbackConfig::default(),
    )
    .await
    .unwrap();
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let task = tokio::spawn(async move { server.run(stop.cancelled()).await });
    let post = async |route: &str, auth: &str, body: &[u8]| {
        let header = Zeroizing::new(format!(
            "POST /v1/{route} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nAuthorization: {auth}\r\nConnection: close\r\n\r\n",
            body.len()
        ));
        let mut wire = Zeroizing::new(Vec::with_capacity(header.len() + body.len()));
        wire.extend_from_slice(header.as_bytes());
        wire.extend_from_slice(body);
        Zeroizing::new(raw(tokio::net::UnixStream::connect(&path).await.unwrap(), &wire).await)
    };
    let start = SessionRequest::Start {
        principal: rtk_types::PrincipalId::from_bytes([1; 16]),
        request: vec![1, 2],
    };
    let frame = [&[0u8][..], &rtk_codec::to_vec(&start).unwrap()].concat();
    let issue = async || {
        let grant = post(
            "bridge/grant",
            token.authorization_header().as_str(),
            &rtk_crypto::sha256(&frame),
        )
        .await;
        assert!(grant.starts_with(b"HTTP/1.1 200"));
        let offset = grant.windows(4).position(|s| s == b"\r\n\r\n").unwrap() + 4;
        Zeroizing::new(std::str::from_utf8(&grant[offset..]).unwrap().to_owned())
    };
    let permit = issue().await;
    assert!(
        post("authority", &permit, &frame)
            .await
            .starts_with(b"HTTP/1.1 401")
    );
    assert!(
        post("bridge/redeem", &permit, b"different")
            .await
            .starts_with(b"HTTP/1.1 403")
    );
    assert!(
        post("bridge/redeem", &permit, &frame)
            .await
            .starts_with(b"HTTP/1.1 401")
    );
    let permit = issue().await;
    assert!(
        post("bridge/redeem", &permit, &frame)
            .await
            .ends_with(b"reply")
    );
    assert!(
        post("bridge/redeem", &permit, &frame)
            .await
            .starts_with(b"HTTP/1.1 401")
    );
    let permit = issue().await;
    tokens.revoke(token.id());
    assert!(
        post("bridge/redeem", &permit, &frame)
            .await
            .starts_with(b"HTTP/1.1 403")
    );
    assert_eq!(authority.frames.lock().unwrap().len(), 1);
    cancel.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_grant_requires_its_original_connection_and_a_live_parent_token() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::TokioIo;
    use rtk_env::{Clock, SystemClock};
    use rtkd_core::api::mcp::{Holder, PREFIX};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("api.sock");
    let tokens = rtk_ipc::TokenRegistry::new();
    let token = tokens.mint(&mut rand_core::OsRng).unwrap();
    let inbox = Arc::new(Inbox {
        changes: watch::channel(0).0,
        callers: Mutex::new(vec![]),
    });
    let server = LocalApi::bind(
        &path,
        nix::unistd::geteuid().as_raw(),
        tokens.clone(),
        inbox.clone(),
        &LoopbackConfig::default(),
    )
    .await
    .unwrap();
    let stop = CancellationToken::new();
    let cancel = stop.clone();
    let task = tokio::spawn(async move { server.run(cancel.cancelled()).await });
    let connect = async || {
        let stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        let (sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        (sender, tokio::spawn(driver))
    };
    let (mut first, driver) = connect().await;
    let (mut second, other) = connect().await;
    let (holder, payload) = Holder::prepare(
        b"{}",
        SystemClock.now().saturating_add(DurationMs::from_secs(30)),
    );
    let grant = first
        .send_request(
            http::Request::post(format!("{PREFIX}/daemon.status"))
                .header("host", "localhost")
                .header("authorization", token.authorization_header().as_str())
                .body(Full::new(Bytes::from(payload)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(grant.status(), 200);
    let grant = holder
        .present(zeroize::Zeroizing::new(
            grant
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        ))
        .unwrap();
    let invoke = || {
        http::Request::post("/v1/operations/daemon.status")
            .header("host", "localhost")
            .header("authorization", &grant)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap()
    };
    assert_eq!(second.send_request(invoke()).await.unwrap().status(), 401);
    tokens.revoke(token.id());
    first.ready().await.unwrap();
    assert_eq!(first.send_request(invoke()).await.unwrap().status(), 401);
    assert!(inbox.callers.lock().unwrap().is_empty());
    drop((first, second));
    driver.await.unwrap().unwrap();
    other.await.unwrap().unwrap();
    stop.cancel();
    task.await.unwrap().unwrap();
}
