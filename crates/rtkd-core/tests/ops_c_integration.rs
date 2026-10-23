#![cfg(unix)]
//! Integration registration and directory behavior through the real local API.

use rand_core::RngCore;
use rtk_api::{LocalClient, dto::*, ops};
use rtk_types::{Generation, Outcome, SpaceId};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::OnceLock,
    time::Duration,
};

const DEADLINE: Duration = Duration::from_secs(30);

async fn daemon_binary() -> PathBuf {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    tokio::task::spawn_blocking(|| {
        BINARY
            .get_or_init(|| {
                let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
                let output = Command::new(env!("CARGO"))
                    .args([
                        "build",
                        "-p",
                        "rtkd",
                        "--bin",
                        "rtkd",
                        "--message-format=json",
                    ])
                    .current_dir(manifest)
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "rtkd build: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                String::from_utf8(output.stdout)
                    .unwrap()
                    .lines()
                    .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                    .find_map(|artifact| {
                        (artifact["reason"] == "compiler-artifact"
                            && artifact["target"]["name"] == "rtkd")
                            .then(|| artifact["executable"].as_str().map(PathBuf::from))
                            .flatten()
                    })
                    .expect("Cargo reported the rtkd executable")
            })
            .clone()
    })
    .await
    .unwrap()
}

struct Daemon {
    child: Child,
    client: LocalClient,
}

impl Daemon {
    async fn start(state: &Path) -> Self {
        let binary = daemon_binary().await;
        let mut seed = zeroize::Zeroizing::new([0; 32]);
        rand_core::OsRng.fill_bytes(&mut *seed);
        let (_, token) = rtkd_core::api::bootstrap_token(seed.clone()).unwrap();
        let mut child = Command::new(binary)
            .args(["run", "--state-dir"])
            .arg(state)
            .arg("--token-stdin")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&*seed).unwrap();
        let mut client =
            LocalClient::new(state.join("api/rtkd.sock"), nix::unistd::geteuid().as_raw());
        client.set_token(token.authorization_header());
        let mut daemon = Self { child, client };
        tokio::time::timeout(Duration::from_secs(180), async {
            loop {
                if daemon.child.try_wait().unwrap().is_some() {
                    let mut diagnostics = String::new();
                    daemon
                        .child
                        .stderr
                        .take()
                        .unwrap()
                        .read_to_string(&mut diagnostics)
                        .unwrap();
                    panic!("rtkd exited before readiness: {diagnostics}");
                }
                if let Ok(response) = daemon
                    .client
                    .call::<ops::DaemonStatus>(&Empty {}, Duration::from_secs(5))
                    .await
                {
                    let Reply::Completed { result } = response.reply else {
                        panic!("daemon status was refused");
                    };
                    assert!(result.running.contains(&DaemonRole::Custodian));
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("bounded daemon readiness");
        daemon
    }

    async fn stop(mut self) {
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(self.child.id().try_into().unwrap()),
            nix::sys::signal::Signal::SIGTERM,
        )
        .unwrap();
        let status = tokio::time::timeout(DEADLINE, async {
            loop {
                if let Some(status) = self.child.try_wait().unwrap() {
                    return status;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("daemon reaps its custodian before exiting");
        assert!(status.success());
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

#[tokio::test]
async fn unassembled_integrations_are_typed_and_gateway_is_evidence_gated() {
    let state = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(state.path()).await;

    let response = daemon
        .client
        .call::<ops::DirectorySearch>(
            &DirectorySearchRequest {
                direct_fetch_disclosed: true,
                query: "published".into(),
                page: PageRequest {
                    space: None,
                    cursor: None,
                    limit: 10,
                },
            },
            DEADLINE,
        )
        .await
        .unwrap();
    assert!(matches!(
        response.reply,
        Reply::Reported {
            outcome: Outcome::TargetUnavailable,
            result: None,
            proposal_id: None,
            ..
        }
    ));

    let response = daemon
        .client
        .call::<ops::DirectorySearch>(
            &DirectorySearchRequest {
                direct_fetch_disclosed: true,
                query: "published".into(),
                page: PageRequest {
                    space: None,
                    cursor: Some("not-a-position".into()),
                    limit: 10,
                },
            },
            DEADLINE,
        )
        .await
        .unwrap();
    assert!(matches!(
        response.reply,
        Reply::Reported {
            outcome: Outcome::Malformed,
            result: None,
            proposal_id: None,
            ..
        }
    ));

    let response = daemon
        .client
        .call::<ops::WebhookList>(&PageRequest::default(), DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        response.reply,
        Reply::Reported {
            outcome: Outcome::TargetUnavailable,
            result: None,
            proposal_id: None,
            reason: Some(reason),
            ..
        } if reason == "webhook registration service assembly"
    ));

    let response = daemon
        .client
        .call::<ops::BridgeList>(&PageRequest::default(), DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        response.reply,
        Reply::Reported {
            outcome: Outcome::CapabilityAbsent,
            result: None,
            proposal_id: None,
            reason: Some(reason),
            ..
        } if reason == "bridge milestone not present in this build"
    ));

    let response = daemon
        .client
        .call::<ops::NotifyList>(&PageRequest::default(), DEADLINE)
        .await
        .unwrap();
    assert!(matches!(response.reply, Reply::Completed { result } if result.items.is_empty()));

    let response = daemon
        .client
        .call::<ops::GatewayStatus>(&Empty {}, DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        response.reply,
        Reply::Reported {
            outcome: Outcome::TargetUnavailable,
            result: None,
            proposal_id: None,
            reason: Some(reason),
            ..
        } if reason == "gateway is not running"
    ));

    let response = daemon
        .client
        .call::<ops::CallSetSpeakingMode>(
            &SpeakingModeRequest {
                space: SpaceId::from_bytes([9; 16]),
                if_generation: Generation(1),
                hidden_speaking: true,
            },
            DEADLINE,
        )
        .await
        .unwrap();
    // Calls are an optional build feature: without it the operation is absent, never a
    // review gate; with it, an unassembled endpoint is simply unavailable.
    let expected = if cfg!(feature = "calls") {
        Outcome::TargetUnavailable
    } else {
        Outcome::CapabilityAbsent
    };
    assert!(matches!(
        response.reply,
        Reply::Reported {
            outcome,
            result: None,
            proposal_id: None,
            reason: Some(_),
            ..
        } if outcome == expected
    ));

    daemon.stop().await;
}
