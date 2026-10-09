#![cfg(unix)]

//! Shared real-process fixture for daemon operation-group tests.

use std::{process::Stdio, time::Duration};
use tempfile::TempDir;
use tokio::{
    io::AsyncWriteExt,
    process::{Child, Command},
};

pub struct DaemonFixture {
    #[allow(dead_code)] // owns the state directory for the child lifetime
    pub state: TempDir,
    pub child: Child,
    pub client: rtk_api::LocalClient,
}

impl DaemonFixture {
    pub async fn start() -> Self {
        let state = tempfile::tempdir().unwrap();
        let mut seed = zeroize::Zeroizing::new([0; 32]);
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut *seed);
        let (_, token) = rtkd_core::api::bootstrap_token(seed.clone()).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_rtkd"))
            .args(["run", "--state-dir"])
            .arg(state.path())
            .arg("--token-stdin")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&*seed).await.unwrap();
        let socket = state.path().join("api/rtkd.sock");
        let mut client = rtk_api::LocalClient::new(&socket, nix::unistd::geteuid().as_raw());
        client.set_token(token.authorization_header());
        tokio::time::timeout(Duration::from_secs(180), async {
            loop {
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "daemon exited during startup"
                );
                if client
                    .call::<rtk_api::ops::DaemonStatus>(
                        &rtk_api::dto::Empty {},
                        Duration::from_secs(5),
                    )
                    .await
                    .is_ok()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
        Self {
            state,
            child,
            client,
        }
    }
}
