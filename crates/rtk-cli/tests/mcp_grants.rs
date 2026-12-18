//! PRD §§4.8 and 17.2. MCP tool grants across the local HTTP boundary.
#![cfg(unix)]

use rtk_cli::{SurfaceClient, SurfaceError};
use rtk_env::{Clock, SystemClock};
use rtk_types::{DurationMs, Outcome};
use rtkd_core::{
    api::{ApiCaller, ApiExecutor, LocalApi, reported},
    config::LoopbackConfig,
};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{oneshot, watch},
};

#[tokio::test]
async fn refused_exchanges_keep_their_cause_and_never_fall_back() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("api.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let client = SurfaceClient::new(&socket, nix::unistd::geteuid().as_raw(), "Bearer local")
        .for_mcp(SystemClock.now().saturating_add(DurationMs::from_secs(30)));
    let spec = rtk_api::operation("daemon.status").unwrap();
    for (status, expected) in [
        (401, SurfaceError::Authentication),
        (403, SurfaceError::Authentication),
        (404, SurfaceError::CapabilityAbsent),
        (503, SurfaceError::TargetUnavailable),
    ] {
        let server = async {
            let (mut connection, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(connection.read_u8().await.unwrap());
                assert!(request.len() <= 4096);
            }
            assert!(request.starts_with(b"POST /v1/mcp/grants/daemon.status "));
            let mut body = [0u8; rtkd_core::api::mcp::REQUEST_LEN];
            connection.read_exact(&mut body).await.unwrap();
            connection
                .write_all(
                    format!("HTTP/1.1 {status} refused\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
            let mut extra = [0u8; 1];
            assert_eq!(
                connection.read(&mut extra).await.unwrap(),
                0,
                "unexpected operation after refusal"
            );
        };
        let ((), result) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server, client.call(spec, b"{}", Duration::from_secs(4)))
        })
        .await
        .unwrap();
        assert_eq!(result.unwrap_err(), expected);
    }
}

struct Watch(watch::Sender<u64>, tokio::sync::Notify);

impl ApiExecutor for Watch {
    async fn execute(
        &self,
        _caller: ApiCaller,
        request: rtk_api::Request,
    ) -> rtkd_core::Result<serde_json::Value> {
        if *self.0.borrow() != 0 {
            self.1.notify_one();
            std::future::pending::<()>().await;
        }
        reported(request.operation(), Outcome::NotFound, None, None)
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.0.subscribe()
    }
}

#[tokio::test]
async fn expiry_cleanly_ends_idle_and_pending_reads_without_another_event() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("api.sock");
    let tokens = rtk_ipc::TokenRegistry::new();
    let token = tokens.mint(&mut rand_core::OsRng).unwrap();
    let uid = nix::unistd::geteuid().as_raw();
    let watch = Arc::new(Watch(watch::channel(0).0, tokio::sync::Notify::new()));
    let api = LocalApi::bind(
        &socket,
        uid,
        tokens,
        watch.clone(),
        &LoopbackConfig::default(),
    )
    .await
    .unwrap();
    let (stop, done) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        api.run(async {
            let _ = done.await;
        })
        .await
    });
    let client = SurfaceClient::new(&socket, uid, token.authorization_header().as_str());
    let spec = rtk_api::operation("state.watch").unwrap();
    let input=br#"{"space":"space:aaaaaaaaaaaaaaaaaaaaaaaaaa","register":"status","after":null,"limit":1}"#;
    for delayed in [false, true] {
        let end =
            rtk_types::Timestamp::from_millis((SystemClock.now().as_millis() / 1000 + 4) * 1000);
        let mut stream = client
            .for_mcp(end)
            .open_stream(spec, input, Duration::from_secs(5))
            .await
            .unwrap();
        let first = stream.next_response().await.unwrap().unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&first).unwrap()["operation"],
            "state.watch"
        );
        if delayed {
            watch.0.send_replace(1);
            tokio::time::timeout(Duration::from_secs(1), watch.1.notified())
                .await
                .unwrap();
        }
        assert!(stream.next_response().await.unwrap().is_none());
        assert!(SystemClock.now() >= end.checked_sub(DurationMs::from_secs(1)).unwrap());
    }
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}
