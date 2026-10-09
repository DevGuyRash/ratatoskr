#![cfg(unix)]

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use rtk_ipc::{ClientToken, IpcError, TokenRegistry, UnixPeerListener};
use rtk_types::{HasOutcome, Outcome};
use std::{convert::Infallible, os::unix::fs::PermissionsExt, process::Stdio, time::Duration};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static PROCESS_SPAWNS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn tokens() -> (TokenRegistry, ClientToken, ClientToken) {
    let registry = TokenRegistry::new();
    let mut rng = ChaCha20Rng::from_seed([11; 32]);
    let first = registry.mint(&mut rng).unwrap();
    let second = registry.mint(&mut rng).unwrap();
    (registry, first, second)
}

async fn serve(listener: &UnixPeerListener, registry: TokenRegistry) {
    let (stream, peer) = listener.accept().await.unwrap();
    assert_eq!(peer.uid, nix::unistd::geteuid().as_raw());
    let service = service_fn(move |request: Request<Incoming>| {
        let accepted = registry
            .verify_authorization(
                request
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default(),
            )
            .is_ok();
        async move {
            let (status, body) = if accepted {
                (StatusCode::OK, "{\"openapi\":\"3.1.0\"}")
            } else {
                (StatusCode::UNAUTHORIZED, "policy-denied")
            };
            Ok::<_, Infallible>(
                Response::builder()
                    .status(status)
                    .body(Full::new(Bytes::from_static(body.as_bytes())))
                    .unwrap(),
            )
        }
    });
    hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service)
        .await
        .unwrap();
}

#[tokio::test]
async fn raw_peer_checked_socket_serves_http_without_a_binary_handshake() {
    let (registry, token, _) = tokens();
    let directory = tempdir().unwrap();
    let path = directory.path().join("api/socket");
    let listener = UnixPeerListener::bind(&path, nix::unistd::geteuid().as_raw())
        .await
        .unwrap();
    assert_eq!(
        std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let client = async {
        let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        let request = zeroize::Zeroizing::new(format!(
            "GET /openapi.json HTTP/1.1\r\nHost: localhost\r\nAuthorization: {}\r\nConnection: close\r\n\r\n",
            token.authorization_header().as_str()
        ));
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(response.ends_with("{\"openapi\":\"3.1.0\"}"));
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(serve(&listener, registry), client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn curl_unix_socket_authenticates_each_agent_in_the_http_layer() {
    let _serial = PROCESS_SPAWNS.lock().await;
    match tokio::process::Command::new("curl")
        .arg("--version")
        .output()
        .await
    {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("curl unavailable; raw HTTP test still exercises the server");
            return;
        }
        result => assert!(result.unwrap().status.success()),
    }
    let (registry, first, second) = tokens();
    let directory = tempdir().unwrap();
    let path = directory.path().join("api.sock");
    let listener = UnixPeerListener::bind(&path, nix::unistd::geteuid().as_raw())
        .await
        .unwrap();
    for (index, (token, status)) in [
        (None, "401"),
        (Some(&first), "200"),
        (Some(&second), "200"),
        (Some(&first), "401"),
    ]
    .into_iter()
    .enumerate()
    {
        if index == 3 {
            registry.revoke(first.id());
        }
        let client = async {
            let mut child = tokio::process::Command::new("curl")
                .args([
                    "--silent",
                    "--show-error",
                    "--max-time",
                    "3",
                    "--noproxy",
                    "*",
                    "--unix-socket",
                ])
                .arg(&path)
                .args([
                    "--write-out",
                    "\n%{http_code}",
                    "--config",
                    "-",
                    "http://localhost/openapi.json",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let mut input = child.stdin.take().unwrap();
            if let Some(token) = token {
                let config = zeroize::Zeroizing::new(format!(
                    "header = \"Authorization: {}\"\n",
                    token.authorization_header().as_str()
                ));
                input.write_all(config.as_bytes()).await.unwrap();
            }
            drop(input);
            let output = child.wait_with_output().await.unwrap();
            assert!(
                output.status.success(),
                "curl failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8(output.stdout).unwrap().ends_with(status));
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(serve(&listener, registry.clone()), client);
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn raw_listener_rejects_a_wrong_uid_before_exposing_any_stream() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("api.sock");
    let uid = nix::unistd::geteuid().as_raw();
    let listener = UnixPeerListener::bind(&path, if uid == 0 { 1 } else { 0 })
        .await
        .unwrap();
    let mut client = tokio::net::UnixStream::connect(&path).await.unwrap();
    let error = match listener.accept().await {
        Ok(_) => panic!("wrong UID accepted"),
        Err(error) => error,
    };
    assert!(matches!(error, IpcError::PeerUidMismatch { actual, .. } if actual == uid));
    assert_eq!(error.outcome(), Outcome::PolicyDenied);
    assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
}

#[tokio::test]
async fn raw_listener_preserves_active_sockets_rebinds_stale_and_refuses_symlinks() {
    let _serial = PROCESS_SPAWNS.lock().await;
    let directory = tempdir().unwrap();
    let path = directory.path().join("api.sock");
    let uid = nix::unistd::geteuid().as_raw();
    let listener = UnixPeerListener::bind(&path, uid).await.unwrap();
    assert!(
        matches!(UnixPeerListener::bind(&path, uid).await, Err(IpcError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists)
    );
    drop(listener);
    drop(UnixPeerListener::bind(&path, uid).await.unwrap());
    let link = directory.path().join("link.sock");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(matches!(
        UnixPeerListener::bind(&link, uid).await,
        Err(IpcError::InsecureSocketPath)
    ));
}
