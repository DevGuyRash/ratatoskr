//! PRD §§4.9 and 17.5. The same caller contract over Unix IPC or a Windows named pipe.
#![cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
use rtk_ipc::{
    IpcListener, PeerAuthorization, PeerListener, TokenRegistry, connect_local, connect_stream,
    current_user_id, peer_credentials,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Duration, timeout};

#[tokio::test]
async fn peer_verified_stream_has_real_process_identity_and_duplex_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test α").join("local.sock");
    let listener = PeerListener::bind(&path, current_user_id()).await.unwrap();
    let server = async {
        let (mut stream, peer) = listener.accept().await.unwrap();
        assert_eq!(peer.uid, current_user_id());
        assert_eq!(peer.pid, Some(std::process::id()));
        assert_eq!(stream.read_u32().await.unwrap(), 1024);
        stream.write_u32(2048).await.unwrap();
    };
    let client = async {
        let mut stream = connect_stream(&path).await.unwrap();
        let peer = peer_credentials(&stream).unwrap();
        assert_eq!(peer.uid, current_user_id());
        assert_eq!(peer.pid, Some(std::process::id()));
        stream.write_u32(1024).await.unwrap();
        assert_eq!(stream.read_u32().await.unwrap(), 2048);
    };
    timeout(Duration::from_secs(8), async {
        tokio::join!(server, client)
    })
    .await
    .unwrap();
    assert!(PeerListener::bind(&path, current_user_id()).await.is_err());
}

#[tokio::test]
async fn local_authentication_refuses_revoked_tokens_and_allows_reconnect() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("local").join("framed.sock");
    let registry = TokenRegistry::new();
    use rand_chacha::rand_core::SeedableRng;
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([3; 32]);
    let former = registry.mint(&mut rng).unwrap();
    let active = registry.mint(&mut rng).unwrap();
    registry.revoke(former.id());
    let authorization = PeerAuthorization::for_current_user(registry);
    let lease = authorization.required_peer();
    let listener = IpcListener::bind(&path, authorization).await.unwrap();
    let server = async {
        assert!(
            listener
                .accept()
                .await
                .unwrap()
                .authenticate()
                .await
                .is_err()
        );
        assert!(lease.check().is_err());
        for _ in 0..2 {
            let mut peer = listener
                .accept()
                .await
                .unwrap()
                .authenticate()
                .await
                .unwrap();
            lease.check().unwrap();
            assert_eq!(peer.token_id(), active.id());
            assert_eq!(peer.recv().await.unwrap(), b"ping");
            peer.send(b"pong").await.unwrap();
            assert!(peer.recv().await.is_err());
            assert!(lease.check().is_err());
        }
    };
    let client = async {
        assert!(connect_local(&path, &former).await.is_err());
        for _ in 0..2 {
            let mut stream = connect_local(&path, &active).await.unwrap();
            stream.send(b"ping").await.unwrap();
            assert_eq!(stream.recv().await.unwrap(), b"pong");
        }
    };
    timeout(Duration::from_secs(8), async {
        tokio::join!(server, client)
    })
    .await
    .unwrap();
}

#[cfg(windows)]
#[tokio::test]
async fn windows_user_pipes_never_translate_arbitrary_unix_uids() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        PeerListener::bind(dir.path().join("host.sock"), 1).await,
        Err(rtk_ipc::IpcError::CapabilityAbsent)
    ));
}

#[tokio::test]
async fn a_disconnect_before_accept_does_not_block_the_next_connection() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ipc").join("early.sock");
    let listener = PeerListener::bind(&path, current_user_id()).await.unwrap();
    drop(connect_stream(&path).await.unwrap());
    let _ = timeout(Duration::from_secs(2), listener.accept()).await;
    let server = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 3);
        stream.write_u8(5).await.unwrap();
    };
    let client = async {
        let mut stream = connect_stream(&path).await.unwrap();
        stream.write_u8(3).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 5);
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(server, client)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn local_peers_observe_each_others_process_ids() {
    const PATH: &str = "RTK_TEST_PEER_PATH";
    if let Some(socket) = std::env::var_os(PATH) {
        let mut stream = connect_stream(socket).await.unwrap();
        let peer = peer_credentials(&stream).unwrap();
        stream.write_u32(peer.pid.unwrap()).await.unwrap();
        assert_eq!(stream.read_u32().await.unwrap(), std::process::id());
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("process").join("peer.sock");
    let listener = PeerListener::bind(&path, current_user_id()).await.unwrap();
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "local_peers_observe_each_others_process_ids"])
        .env(PATH, &path)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    timeout(Duration::from_secs(15), async {
        let (mut stream, peer) = listener.accept().await.unwrap();
        assert_eq!(peer.pid, child.id());
        assert_eq!(stream.read_u32().await.unwrap(), std::process::id());
        stream.write_u32(peer.pid.unwrap()).await.unwrap();
        assert!(child.wait().await.unwrap().success());
    })
    .await
    .unwrap();
}

/// A listener bound for several service identities admits exactly those, and names which one
/// connected (PRD §17.5).
#[cfg(unix)]
#[tokio::test]
async fn a_listener_for_several_users_admits_only_them() {
    let own = rtk_ipc::current_user_id();
    let (service, stranger) = (own + 1, own + 2);
    let directory = tempfile::tempdir().unwrap();
    for (name, admitted, expected) in [
        ("either", [service, own], true),
        ("neither", [service, stranger], false),
    ] {
        let path = directory.path().join(name);
        let listener = PeerListener::bind_for(&path, &admitted).await.unwrap();
        let _client = tokio::net::UnixStream::connect(&path).await.unwrap();
        match listener.accept().await {
            Ok((_, peer)) => assert!(expected && peer.uid == own),
            Err(rtk_ipc::IpcError::PeerUidMismatch { actual, .. }) => {
                assert!(!expected && actual == own);
            }
            Err(error) => panic!("{error}"),
        }
    }
}

#[cfg(windows)]
#[tokio::test]
async fn a_directory_junction_reaches_the_same_local_pipe() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("state");
    let alias = dir.path().join("alias");
    std::fs::create_dir(&real).unwrap();
    // A junction works without developer mode or the privilege to make symbolic links.
    let junction = std::process::Command::new("cmd.exe")
        .current_dir(dir.path())
        .args(["/d", "/c", "mklink", "/J", "alias", "state"])
        .output()
        .unwrap();
    assert!(junction.status.success(), "{junction:?}");
    assert_eq!(real.canonicalize().unwrap(), alias.canonicalize().unwrap());
    // Keep each direction independent of when Windows releases the first pipe.
    for (server, client) in [
        (real.join("one"), alias.join("one")),
        (alias.join("two"), real.join("two")),
    ] {
        let listener = PeerListener::bind(server.join("api.sock"), current_user_id())
            .await
            .unwrap();
        let (accepted, connected) = timeout(Duration::from_secs(8), async {
            tokio::try_join!(listener.accept(), connect_stream(client.join("api.sock")))
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(accepted.1.uid, current_user_id());
        assert_eq!(peer_credentials(&connected).unwrap().uid, current_user_id());
    }
}
