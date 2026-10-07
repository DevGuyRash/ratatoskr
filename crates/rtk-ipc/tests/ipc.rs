#![cfg(unix)]

use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use rtk_ipc::{
    ClientToken, FrameLimits, IpcError, LoopbackHttpGuard, PeerAuthorization, PeerCredentials,
    PeerRequired, TokenRegistry, UnixIpcListener, connect_unix, read_frame, write_frame,
};
use rtk_types::HasOutcome;
use std::os::unix::fs::PermissionsExt;
use tempfile::tempdir;
use tokio::io::AsyncWriteExt;

fn tokens() -> (TokenRegistry, ClientToken, ClientToken) {
    let registry = TokenRegistry::new();
    let mut rng = ChaCha20Rng::from_seed([7_u8; 32]);
    let first = registry.mint(&mut rng).expect("first token");
    let second = registry.mint(&mut rng).expect("second token");
    (registry, first, second)
}

#[tokio::test]
async fn authenticated_socket_round_trip_uses_real_peer_credentials() {
    let (registry, token, _) = tokens();
    let directory = tempdir().expect("temporary directory");
    let socket = directory.path().join("ipc.sock");
    let authorization = PeerAuthorization::for_current_user(registry);
    let listener = UnixIpcListener::bind(&socket, authorization)
        .await
        .expect("bind listener");

    let server = tokio::spawn(async move {
        let mut connection = listener.accept().await.expect("authenticated peer");
        assert_eq!(
            connection.peer_credentials().uid,
            nix::unistd::geteuid().as_raw()
        );
        assert!(connection.peer_credentials().pid.is_some());
        assert_eq!(connection.recv().await.expect("request"), b"request");
        connection.send(b"response").await.expect("response");
    });

    let mut client = connect_unix(&socket, &token).await.expect("connect client");
    client.send(b"request").await.expect("request");
    assert_eq!(client.recv().await.expect("response"), b"response");
    server.await.expect("server task");

    let directory_mode = std::fs::metadata(directory.path())
        .expect("directory metadata")
        .permissions()
        .mode()
        & 0o777;
    let socket_mode = std::fs::metadata(&socket)
        .expect("socket metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(directory_mode, 0o700);
    assert_eq!(socket_mode, 0o600);
}

#[tokio::test]
async fn wrong_token_is_rejected_before_application_frames() {
    let (registry, _valid, _second) = tokens();
    let other_registry = TokenRegistry::new();
    let mut other_rng = ChaCha20Rng::from_seed([8_u8; 32]);
    let wrong = other_registry.mint(&mut other_rng).expect("wrong token");
    let directory = tempdir().expect("temporary directory");
    let socket = directory.path().join("ipc.sock");
    let listener = UnixIpcListener::bind(&socket, PeerAuthorization::for_current_user(registry))
        .await
        .expect("bind listener");
    let server = tokio::spawn(async move { listener.accept().await });

    let client_result = connect_unix(&socket, &wrong).await;
    assert!(matches!(
        client_result,
        Err(IpcError::UnexpectedEof) | Err(IpcError::TokenRejected)
    ));
    assert!(matches!(
        server.await.expect("server task"),
        Err(IpcError::TokenRejected)
    ));
}

#[test]
fn authorization_combines_uid_and_token_and_revocation() {
    let (registry, token, _) = tokens();
    let guard = PeerAuthorization::new(1000, registry.clone());
    let peer = PeerCredentials {
        uid: 1000,
        gid: 1000,
        pid: Some(42),
    };
    guard
        .authorize(&peer, token.id(), token.as_bytes())
        .expect("authorized peer");

    let wrong_uid = PeerCredentials { uid: 1001, ..peer };
    assert!(matches!(
        guard.authorize(&wrong_uid, token.id(), token.as_bytes()),
        Err(IpcError::PeerUidMismatch {
            expected: 1000,
            actual: 1001,
        })
    ));
    registry.revoke(token.id());
    let error = guard
        .authorize(&peer, token.id(), token.as_bytes())
        .expect_err("revoked token");
    assert!(matches!(error, IpcError::TokenRejected));
}

#[test]
fn peer_required_fails_closed_when_dependency_disappears() {
    let peer = PeerRequired::new();
    assert!(matches!(peer.check(), Err(IpcError::PeerRequired)));
    assert_eq!(
        peer.check().expect_err("missing peer").outcome(),
        rtk_types::Outcome::TargetUnavailable
    );
    peer.mark_present();
    peer.require(|| 17).expect("present peer");
    peer.mark_missing();
    assert!(matches!(peer.check(), Err(IpcError::PeerRequired)));
}

#[test]
fn loopback_guard_requires_host_origin_and_token() {
    let (registry, token, _) = tokens();
    let guard = LoopbackHttpGuard::new(
        "127.0.0.1:8111",
        ["https://local.example"],
        registry.clone(),
    )
    .expect("loopback guard");
    let header = token.authorization_header();
    guard
        .check(
            Some(header.as_str()),
            Some("127.0.0.1:8111"),
            Some("https://local.example"),
        )
        .expect("valid loopback request");
    assert_eq!(
        guard
            .check(
                Some(header.as_str()),
                Some("attacker.example"),
                Some("https://local.example"),
            )
            .expect_err("wrong host")
            .outcome(),
        rtk_types::Outcome::PolicyDenied
    );
    assert!(matches!(
        guard.check(
            Some(header.as_str()),
            Some("127.0.0.1:8111"),
            Some("https://evil.example")
        ),
        Err(IpcError::OriginRejected)
    ));
    assert!(matches!(
        guard.check(None, Some("127.0.0.1:8111"), None),
        Err(IpcError::AuthorizationRejected)
    ));
}

#[tokio::test]
async fn framing_rejects_oversized_payload_before_allocation() {
    let limits = FrameLimits::new(4).expect("limits");
    let (mut left, mut right) = tokio::io::duplex(32);
    let writer = tokio::spawn(async move {
        left.write_all(&u32::to_be_bytes(5)).await.expect("prefix");
        left.write_all(b"12345").await.expect("payload");
    });
    assert!(matches!(
        read_frame(&mut right, limits).await,
        Err(IpcError::FrameTooLarge { size: 5, limit: 4 })
    ));
    writer.await.expect("writer task");
}

#[tokio::test]
async fn framing_round_trips_empty_and_nonempty_payloads() {
    let limits = FrameLimits::new(32).expect("limits");
    let (mut left, mut right) = tokio::io::duplex(64);
    write_frame(&mut left, b"", limits)
        .await
        .expect("empty frame");
    write_frame(&mut left, b"bytes", limits)
        .await
        .expect("payload frame");
    assert_eq!(read_frame(&mut right, limits).await.expect("empty"), b"");
    assert_eq!(
        read_frame(&mut right, limits).await.expect("payload"),
        b"bytes"
    );
}

#[test]
fn socket_directory_symlinks_are_refused() {
    let directory = tempdir().expect("temporary directory");
    let real = directory.path().join("real");
    std::fs::create_dir(&real).expect("real directory");
    let link = directory.path().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");
    assert!(matches!(
        rtk_ipc::ensure_secure_socket_dir(&link),
        Err(IpcError::InsecureSocketPath)
    ));
}
