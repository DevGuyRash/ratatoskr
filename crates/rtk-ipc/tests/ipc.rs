#![cfg(unix)]

use proptest::prelude::*;
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use rtk_ipc::{
    ClientToken, HANDSHAKE_TIMEOUT, IpcError, LoopbackHttpGuard, MAX_FRAME_SIZE, PeerAuthorization,
    PeerRequired, TokenRegistry, UnixIpcListener, connect_unix, connect_unix_with_server_uid,
    read_frame, write_frame,
};
use rtk_types::HasOutcome;
use std::os::unix::fs::PermissionsExt;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn tokens() -> (TokenRegistry, ClientToken, ClientToken) {
    let registry = TokenRegistry::new();
    let mut rng = ChaCha20Rng::from_seed([7_u8; 32]);
    let first = registry.mint(&mut rng).expect("first token");
    let second = registry.mint(&mut rng).expect("second token");
    (registry, first, second)
}

fn other_uid() -> u32 {
    let uid = nix::unistd::geteuid().as_raw();
    if uid == 0 { 1 } else { 0 }
}

#[test]
fn minted_tokens_are_distinct_and_bind_secret_to_id() {
    let (registry, first, second) = tokens();
    assert_ne!(first.id(), second.id());
    assert!(registry.verify(first.id(), first.as_bytes()).is_ok());
    let header = first.authorization_header();
    assert_eq!(
        registry.verify_authorization(header.as_str()).unwrap(),
        first.id()
    );
    assert_eq!(
        registry.verify_bearer(&header.as_str()[7..]).unwrap(),
        first.id()
    );
    assert!(matches!(
        registry.verify(second.id(), first.as_bytes()),
        Err(IpcError::TokenRejected)
    ));
}

#[tokio::test]
async fn authenticated_socket_round_trip_uses_real_peer_credentials_and_token_identity() {
    let (registry, token, _) = tokens();
    let token_id = token.id();
    let directory = tempdir().expect("temporary directory");
    let socket = directory.path().join("ipc.sock");
    let authorization = PeerAuthorization::for_current_user(registry.clone());
    let required = authorization.required_peer();
    let listener = UnixIpcListener::bind(&socket, authorization)
        .await
        .expect("bind listener");

    let server = tokio::spawn(async move {
        let pending = listener.accept().await.expect("accepted peer");
        let mut connection = pending.authenticate().await.expect("authenticated peer");
        assert_eq!(connection.token_id(), token_id);
        assert_eq!(
            connection.peer_credentials().uid,
            nix::unistd::geteuid().as_raw()
        );
        assert!(connection.peer_credentials().pid.is_some());
        assert_eq!(connection.recv().await.expect("request"), b"request");
        connection.send(b"response").await.expect("response");
    });

    let mut client = connect_unix(&socket, &token).await.expect("connect client");
    assert!(required.check().is_ok());
    client.send(b"request").await.expect("request");
    assert_eq!(client.recv().await.expect("response"), b"response");
    server.await.expect("server task");
    assert!(matches!(required.check(), Err(IpcError::PeerRequired)));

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
async fn accept_returns_without_waiting_for_a_silent_peer() {
    let (registry, token, _) = tokens();
    let directory = tempdir().expect("temporary directory");
    let socket = directory.path().join("ipc.sock");
    let listener = UnixIpcListener::bind(
        &socket,
        PeerAuthorization::for_current_user(registry.clone()),
    )
    .await
    .expect("bind listener");
    let mut silent = tokio::net::UnixStream::connect(&socket)
        .await
        .expect("silent connection");
    let pending = tokio::time::timeout(std::time::Duration::from_millis(100), listener.accept())
        .await
        .expect("accept deadline")
        .expect("accepted silent peer");
    let slow = tokio::spawn(pending.authenticate());

    let fast_server = tokio::spawn(async move {
        listener
            .accept()
            .await
            .expect("accepted authenticated peer")
            .authenticate()
            .await
            .expect("authenticated peer")
    });
    let fast_client = connect_unix(&socket, &token).await.expect("fast client");
    let fast_server_connection = fast_server.await.expect("fast server task");
    drop(fast_server_connection);
    drop(fast_client);
    slow.abort();
    let _ = slow.await;
    silent.shutdown().await.expect("close silent peer");
}

#[tokio::test]
async fn disconnected_peer_fails_authentication_without_stopping_accepts() {
    let (registry, token, _) = tokens();
    let directory = tempdir().expect("temporary directory");
    let socket = directory.path().join("ipc.sock");
    let authorization = PeerAuthorization::for_current_user(registry);
    let required = authorization.required_peer();
    let listener = UnixIpcListener::bind(&socket, authorization)
        .await
        .expect("bind listener");
    let disconnected = tokio::net::UnixStream::connect(&socket)
        .await
        .expect("short-lived connection");
    drop(disconnected);
    let pending = listener.accept().await.expect("accept disconnected peer");
    assert!(matches!(required.check(), Err(IpcError::PeerRequired)));
    assert!(matches!(
        pending.authenticate().await,
        Err(IpcError::UnexpectedEof | IpcError::PeerCredentials(_) | IpcError::Io(_))
    ));
    assert!(matches!(required.check(), Err(IpcError::PeerRequired)));

    let (client, server) = tokio::join!(connect_unix(&socket, &token), async {
        listener
            .accept()
            .await
            .expect("next accept")
            .authenticate()
            .await
    });
    let mut client = client.expect("next client authenticates");
    let mut server = server.expect("next server authenticates");
    assert!(required.check().is_ok());
    client.send(b"next request").await.expect("next send");
    assert_eq!(server.recv().await.expect("next frame"), b"next request");
}

#[tokio::test]
async fn silent_handshake_times_out_before_any_operation_is_available() {
    let (registry, _, _) = tokens();
    let directory = tempdir().expect("temporary directory");
    let socket = directory.path().join("ipc.sock");
    let listener = UnixIpcListener::bind(&socket, PeerAuthorization::for_current_user(registry))
        .await
        .expect("bind listener");
    let _silent = tokio::net::UnixStream::connect(&socket)
        .await
        .expect("silent connection");
    let pending = listener.accept().await.expect("accepted silent peer");
    let result = tokio::time::timeout(
        HANDSHAKE_TIMEOUT + std::time::Duration::from_secs(1),
        pending.authenticate(),
    )
    .await
    .expect("handshake deadline");
    let error = match result {
        Ok(_) => panic!("silent peer unexpectedly authenticated"),
        Err(error) => error,
    };
    assert!(matches!(error, IpcError::HandshakeTimedOut));
    assert_eq!(error.outcome(), rtk_types::Outcome::TargetUnavailable);
}

#[tokio::test]
async fn wrong_token_is_rejected_before_application_frames() {
    let (registry, _valid, _) = tokens();
    let other_registry = TokenRegistry::new();
    let mut other_rng = ChaCha20Rng::from_seed([8_u8; 32]);
    let wrong = other_registry.mint(&mut other_rng).expect("wrong token");
    let directory = tempdir().expect("temporary directory");
    let socket = directory.path().join("ipc.sock");
    let listener = UnixIpcListener::bind(&socket, PeerAuthorization::for_current_user(registry))
        .await
        .expect("bind listener");
    let server = tokio::spawn(async move {
        listener
            .accept()
            .await
            .expect("accepted peer")
            .authenticate()
            .await
    });

    let client_result = connect_unix(&socket, &wrong).await;
    assert!(matches!(client_result, Err(IpcError::TokenRejected)));
    assert!(matches!(
        server.await.expect("server task"),
        Err(IpcError::TokenRejected)
    ));
}

#[tokio::test]
async fn revoking_a_token_blocks_new_handshakes_and_keeps_identity_on_live_stream() {
    let (registry, token, _) = tokens();
    let token_id = token.id();
    let directory = tempdir().expect("temporary directory");
    let socket = directory.path().join("ipc.sock");
    let listener = UnixIpcListener::bind(
        &socket,
        PeerAuthorization::for_current_user(registry.clone()),
    )
    .await
    .expect("bind listener");
    let server = tokio::spawn(async move {
        let first = listener
            .accept()
            .await
            .expect("first accept")
            .authenticate()
            .await
            .expect("first auth");
        let second = listener
            .accept()
            .await
            .expect("second accept")
            .authenticate()
            .await;
        (first, second)
    });
    let first_client = connect_unix(&socket, &token).await.expect("first client");
    registry.revoke(token_id);
    assert!(!registry.is_active(token_id));
    assert!(matches!(
        connect_unix(&socket, &token).await,
        Err(IpcError::TokenRejected)
    ));
    let (first_server, second_result) = server.await.expect("server task");
    assert_eq!(first_server.token_id(), token_id);
    assert!(matches!(second_result, Err(IpcError::TokenRejected)));
    drop(first_client);
    drop(first_server);
}

#[tokio::test]
async fn malformed_auth_frame_is_rejected() {
    let (registry, _, _) = tokens();
    let directory = tempdir().expect("temporary directory");
    let socket = directory.path().join("ipc.sock");
    let listener = UnixIpcListener::bind(&socket, PeerAuthorization::for_current_user(registry))
        .await
        .expect("bind listener");
    let server = tokio::spawn(async move {
        listener
            .accept()
            .await
            .expect("accepted peer")
            .authenticate()
            .await
    });
    let mut client = tokio::net::UnixStream::connect(&socket)
        .await
        .expect("raw client");
    write_frame(&mut client, b"bad", MAX_FRAME_SIZE)
        .await
        .expect("malformed frame");
    assert!(matches!(
        server.await.expect("server task"),
        Err(IpcError::TokenRejected)
    ));
}

#[tokio::test]
async fn client_checks_server_uid_before_sending_the_token() {
    let (_registry, token, _) = tokens();
    let directory = tempdir().expect("temporary directory");
    let socket = directory.path().join("untrusted.sock");
    let listener = tokio::net::UnixListener::bind(&socket).expect("raw listener");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("raw accept");
        let mut bytes = [0_u8; 1];
        let read = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            stream.read(&mut bytes),
        )
        .await
        .expect("client closes after UID rejection")
        .expect("read raw stream");
        assert_eq!(read, 0, "the token must not be sent");
    });
    let result = connect_unix_with_server_uid(&socket, &token, other_uid()).await;
    assert!(matches!(result, Err(IpcError::PeerUidMismatch { .. })));
    server.await.expect("raw server task");
}

#[tokio::test]
async fn stale_socket_is_rebound_but_active_socket_is_not_replaced() {
    let (registry, _, _) = tokens();
    let directory = tempdir().expect("temporary directory");
    let socket = directory.path().join("ipc.sock");
    let authorization = PeerAuthorization::for_current_user(registry.clone());
    let listener = UnixIpcListener::bind(&socket, authorization.clone())
        .await
        .expect("first bind");
    let active = UnixIpcListener::bind(&socket, authorization.clone()).await;
    assert!(matches!(
        active,
        Err(IpcError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists
    ));
    drop(listener);
    let rebound = UnixIpcListener::bind(&socket, authorization)
        .await
        .expect("stale socket rebind");
    drop(rebound);
}

#[tokio::test]
async fn foreign_uid_authorization_is_checked_through_the_listener() {
    let (registry, token, _) = tokens();
    let directory = tempdir().expect("temporary directory");
    let socket = directory.path().join("ipc.sock");
    let listener = UnixIpcListener::bind(&socket, PeerAuthorization::new(other_uid(), registry))
        .await
        .expect("bind cross-uid listener");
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
    assert_eq!(directory_mode, 0o711);
    assert_eq!(socket_mode, 0o666);
    let server = tokio::spawn(async move {
        listener
            .accept()
            .await
            .expect("accepted peer")
            .authenticate()
            .await
    });
    assert!(matches!(
        connect_unix(&socket, &token).await,
        Err(IpcError::TokenRejected)
    ));
    assert!(matches!(
        server.await.expect("server task"),
        Err(IpcError::PeerUidMismatch { .. })
    ));
}

#[tokio::test]
async fn peer_required_is_counted_and_released_by_authenticated_streams() {
    let (registry, token, _) = tokens();
    let directory = tempdir().expect("temporary directory");
    let socket = directory.path().join("ipc.sock");
    let authorization = PeerAuthorization::for_current_user(registry);
    let required = authorization.required_peer();
    let listener = UnixIpcListener::bind(&socket, authorization)
        .await
        .expect("bind listener");

    let server = tokio::spawn(async move {
        let first = listener
            .accept()
            .await
            .expect("first accept")
            .authenticate()
            .await
            .expect("first auth");
        let second = listener
            .accept()
            .await
            .expect("second accept")
            .authenticate()
            .await
            .expect("second auth");
        (first, second)
    });
    let first_client = connect_unix(&socket, &token).await.expect("first client");
    let second_client = connect_unix(&socket, &token).await.expect("second client");
    let (mut first_server_connection, second_server_connection) =
        server.await.expect("server task");
    assert!(required.check().is_ok());

    drop(first_client);
    assert!(matches!(
        first_server_connection.recv().await,
        Err(IpcError::UnexpectedEof)
    ));
    assert!(required.check().is_ok());
    drop(second_client);
    drop(second_server_connection);
    assert!(matches!(required.check(), Err(IpcError::PeerRequired)));
    drop(first_server_connection);
    assert!(matches!(required.check(), Err(IpcError::PeerRequired)));
}

#[tokio::test]
async fn client_required_peer_fails_closed_on_server_eof_and_client_drop() {
    let (registry, token, _) = tokens();
    let directory = tempdir().expect("temporary directory");
    let socket = directory.path().join("ipc.sock");
    let listener = UnixIpcListener::bind(&socket, PeerAuthorization::for_current_user(registry))
        .await
        .expect("bind listener");
    let required = PeerRequired::new();
    assert!(matches!(required.check(), Err(IpcError::PeerRequired)));

    let (client, server) = tokio::join!(connect_unix(&socket, &token), async {
        listener
            .accept()
            .await
            .expect("accept")
            .authenticate()
            .await
    });
    let mut client = client.expect("client authentication").hold(&required);
    let server = server.expect("server authentication");
    assert!(required.check().is_ok());

    drop(server);
    assert!(matches!(
        tokio::time::timeout(std::time::Duration::from_secs(1), client.recv())
            .await
            .expect("observe server EOF"),
        Err(IpcError::UnexpectedEof)
    ));
    let error = required.check().expect_err("required server disappeared");
    assert!(matches!(error, IpcError::PeerRequired));
    assert_eq!(error.outcome().to_string(), "target-unavailable");

    let (reconnected, server) = tokio::join!(connect_unix(&socket, &token), async {
        listener
            .accept()
            .await
            .expect("accept")
            .authenticate()
            .await
    });
    let reconnected = reconnected.expect("client reconnection").hold(&required);
    let server = server.expect("server reconnection");
    drop(client);
    assert!(required.check().is_ok());
    drop(reconnected);
    assert!(matches!(required.check(), Err(IpcError::PeerRequired)));
    drop(server);
}

#[test]
fn peer_required_starts_fail_closed() {
    let peer = PeerRequired::new();
    assert!(matches!(peer.check(), Err(IpcError::PeerRequired)));
    assert_eq!(
        peer.check().expect_err("missing peer").outcome(),
        rtk_types::Outcome::TargetUnavailable
    );
}

#[tokio::test]
async fn oversized_send_preserves_the_connection_and_required_peer() {
    let (registry, token, _) = tokens();
    let directory = tempdir().expect("temporary directory");
    let socket = directory.path().join("ipc.sock");
    let authorization = PeerAuthorization::for_current_user(registry);
    let required = authorization.required_peer();
    let listener = UnixIpcListener::bind(&socket, authorization)
        .await
        .expect("bind listener");
    let (client, server) = tokio::join!(connect_unix(&socket, &token), async {
        listener
            .accept()
            .await
            .expect("accept")
            .authenticate()
            .await
    });
    let mut client = client.expect("client authentication");
    let mut server = server.expect("server authentication");
    assert!(required.check().is_ok());

    assert!(matches!(
        server.send(&vec![0; MAX_FRAME_SIZE + 1]).await,
        Err(IpcError::FrameTooLarge { size, limit })
            if size == MAX_FRAME_SIZE + 1 && limit == MAX_FRAME_SIZE
    ));
    assert!(required.check().is_ok());
    server.send(b"still connected").await.expect("valid send");
    assert_eq!(
        client.recv().await.expect("valid frame"),
        b"still connected"
    );

    drop(client);
    assert!(matches!(
        server.send(b"peer gone").await,
        Err(IpcError::Io(_))
    ));
    assert!(matches!(required.check(), Err(IpcError::PeerRequired)));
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
    let lowercase_scheme = header.as_str().replacen("Bearer", "bEaReR", 1);
    guard
        .check(
            Some(&lowercase_scheme),
            Some("127.0.0.1:8111"),
            Some("https://local.example"),
        )
        .expect("case-insensitive bearer scheme");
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
    let value = &header.as_str()[7..];
    assert!(matches!(
        registry.verify_bearer(&format!("+1.{value}")),
        Err(IpcError::TokenRejected)
    ));
    assert!(matches!(
        registry.verify_bearer(&format!("01.{value}")),
        Err(IpcError::TokenRejected)
    ));
    registry.revoke(token.id());
    assert!(matches!(
        guard.check(Some(header.as_str()), Some("127.0.0.1:8111"), None),
        Err(IpcError::AuthorizationRejected)
    ));
}

#[tokio::test]
async fn framing_rejects_oversized_payload_before_allocation() {
    let (mut left, mut right) = tokio::io::duplex(32);
    let writer = tokio::spawn(async move {
        left.write_all(&u32::to_be_bytes(5)).await.expect("prefix");
        left.write_all(b"12345").await.expect("payload");
    });
    let error = read_frame(&mut right, 4)
        .await
        .expect_err("oversized frame");
    assert!(matches!(
        error,
        IpcError::FrameTooLarge { size: 5, limit: 4 }
    ));
    writer.await.expect("writer task");
}

#[tokio::test]
async fn framing_round_trips_empty_and_nonempty_payloads() {
    let (mut left, mut right) = tokio::io::duplex(64);
    write_frame(&mut left, b"", 32).await.expect("empty frame");
    write_frame(&mut left, b"bytes", 32)
        .await
        .expect("payload frame");
    assert_eq!(read_frame(&mut right, 32).await.expect("empty"), b"");
    assert_eq!(read_frame(&mut right, 32).await.expect("payload"), b"bytes");
}

#[test]
fn socket_directory_mode_is_tightened_and_symlinked_leaf_is_refused() {
    let directory = tempdir().expect("temporary directory");
    let real = directory.path().join("real");
    std::fs::create_dir(&real).expect("real directory");
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755))
        .expect("permissive mode");
    rtk_ipc::ensure_secure_socket_dir(&real).expect("secure directory");
    assert_eq!(
        std::fs::metadata(&real)
            .expect("real metadata")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    let link = directory.path().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");
    assert!(matches!(
        rtk_ipc::ensure_secure_socket_dir(&link),
        Err(IpcError::InsecureSocketPath)
    ));
}

#[test]
fn symlinked_ancestor_is_allowed_when_the_leaf_is_secure() {
    let directory = tempdir().expect("temporary directory");
    let real = directory.path().join("real");
    std::fs::create_dir(&real).expect("real directory");
    let link = directory.path().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("symlink ancestor");
    let leaf = link.join("nested");
    rtk_ipc::ensure_secure_socket_dir(&leaf).expect("secure leaf through symlink ancestor");
    assert_eq!(
        std::fs::metadata(&leaf)
            .expect("leaf metadata")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}

#[test]
fn missing_socket_directories_are_created_with_restrictive_modes() {
    let directory = tempdir().expect("temporary directory");
    let parent = directory.path().join("new");
    let leaf = parent.join("nested");
    rtk_ipc::ensure_secure_socket_dir(&leaf).expect("nested directories");
    for path in [&parent, &leaf] {
        assert_eq!(
            std::fs::metadata(path)
                .expect("directory metadata")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }
}

proptest! {
    #[test]
    fn bearer_parser_rejects_unminted_arbitrary_strings(candidate in any::<String>()) {
        let (registry, token, _) = tokens();
        let expected = token.authorization_header();
        let accepted = candidate.len() > 7
            && candidate.as_bytes()[..7].eq_ignore_ascii_case(b"Bearer ")
            && candidate.get(7..).is_some_and(|suffix| suffix == &expected.as_str()[7..]);
        let result = registry.verify_authorization(&candidate);
        prop_assert_eq!(result.is_ok(), accepted);
    }

    #[test]
    fn loopback_host_parser_never_panics(
        authorization in proptest::option::of(any::<String>()),
        host in proptest::option::of(any::<String>()),
        origin in proptest::option::of(any::<String>()),
    ) {
        let (registry, token, _) = tokens();
        let guard = LoopbackHttpGuard::new("127.0.0.1:8111", ["https://local.example"], registry)
            .expect("loopback guard");
        let valid = token.authorization_header();
        let _ = guard.check(
            authorization.as_deref().or(Some(valid.as_str())),
            host.as_deref(),
            origin.as_deref(),
        );
    }

    #[test]
    fn frame_parser_never_panics_or_exceeds_the_limit(
        advertised in prop_oneof![
            0_u32..2048,
            Just(MAX_FRAME_SIZE as u32),
            Just(MAX_FRAME_SIZE as u32 + 1),
            any::<u32>(),
        ],
        payload in proptest::collection::vec(any::<u8>(), 0..2048),
    ) {
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let result = runtime.block_on(async {
            let mut bytes = Vec::with_capacity(4 + payload.len());
            bytes.extend_from_slice(&advertised.to_be_bytes());
            bytes.extend_from_slice(&payload);
            let (mut writer, mut reader) = tokio::io::duplex(4096);
            let writer_task = tokio::spawn(async move {
                writer.write_all(&bytes).await.expect("test bytes");
            });
            let result = read_frame(&mut reader, MAX_FRAME_SIZE).await;
            writer_task.await.expect("writer task");
            result
        });
        let advertised = advertised as usize;
        if advertised > MAX_FRAME_SIZE {
            prop_assert!(
                matches!(result, Err(IpcError::FrameTooLarge { size, limit })
                    if size == advertised && limit == MAX_FRAME_SIZE),
                "oversized frame result: {result:?}"
            );
        } else if advertised <= payload.len() {
            prop_assert_eq!(
                result.as_ref().ok().map(Vec::as_slice),
                Some(&payload[..advertised])
            );
        } else {
            prop_assert!(
                matches!(result, Err(IpcError::UnexpectedEof)),
                "truncated frame result: {result:?}"
            );
        }
    }
}
