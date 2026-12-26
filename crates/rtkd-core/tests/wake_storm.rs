//! PRD §§11.5–11.7, 15.3 W4. One broker, a bounded Tier D daemon per group.
//! The broker budget and coalescing probes live in rtk-e2e's scenarios.
#![cfg(target_os = "linux")]
#[path = "support/ops_daemon.rs"]
mod daemon;
#[path = "support/governance.rs"]
mod governance;

use daemon::{Daemon, completed};
use futures::future::join_all;
use rtk_api::{dto::*, ops};
use rtk_proto::{Payload, TextPayload};
use rtk_sdk::Compose;
use rtk_types::{PrincipalId, WakeLevel};
use rtkd_core::endpoint::EndpointRuntime;
use std::{
    os::unix::fs::PermissionsExt,
    sync::Arc,
    time::{Duration, Instant},
};

struct Group {
    daemon: Daemon,
    workspace: tempfile::TempDir,
    sender: Arc<EndpointRuntime>,
    messages: Vec<(PrincipalId, Compose)>,
}

impl Group {
    async fn prepare(
        fixture: &mut governance::Fixture,
        width: usize,
        binary: &std::path::Path,
        index: usize,
    ) -> Self {
        let sender = fixture.members.remove(0);
        let endpoint = sender.endpoint();
        let mut messages = Vec::new();
        for member in fixture.members.drain(..width) {
            let principal = member.principal();
            let space = if index == 0 && messages.is_empty() {
                fixture.space
            } else {
                let space = endpoint
                    .create_space(
                        sender
                            .release_template(rtk_policy::SpaceTemplate::Team)
                            .unwrap(),
                        rtk_sdk::SpaceKind::Group,
                    )
                    .await
                    .unwrap();
                sender.publish_space(space).await.unwrap();
                governance::admit(&sender, &member, &sender, space).await;
                space
            };
            let thread = endpoint.space_info(space).await.unwrap().main_thread;
            let mut compose = Compose::new(
                space,
                thread,
                Payload::Text(TextPayload {
                    text: "work".into(),
                    supersedes: None,
                }),
            );
            compose.wake = WakeLevel::Normal;
            compose.wake_targets = [principal].into();
            messages.push((principal, compose));
            member.sequencer().await.unwrap().stop().await.unwrap();
        }
        let workspace = rtk_testkit::private_tempdir().unwrap();
        let script = workspace.path().join("agent.sh");
        std::fs::write(&script, "#!/bin/sh\necho begin >> log\nwhile [ ! -e release ]; do sleep 0.1; done\ncat >/dev/null\necho end >> log\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let agent = format!(
            "wake_tier = \"D\"\nwake = \"urgent\"\ncommand = [{script:?}]\nworkspace = {:?}\nconfined = false\nwake_window = \"0ms\"\n",
            workspace.path()
        );
        let mut config = format!("[activation]\nconcurrency = 1\n[agent]\n{agent}");
        let state = fixture.dirs.remove(index + 1);
        drop(governance::keys(&state.path().join("endpoint")).await);
        let agents = state.path().join("agents");
        rtk_ipc::ensure_secure_socket_dir(&agents).unwrap();
        for (principal, _) in &messages[1..] {
            let dir = fixture.dirs.remove(index + 1);
            drop(governance::keys(&dir.path().join("endpoint")).await);
            std::fs::rename(dir.path(), agents.join(principal.to_string())).unwrap();
            config.push_str(&format!("[agents.\"{principal}\"]\n{agent}"));
        }
        std::fs::write(state.path().join("daemon.toml"), config).unwrap();
        let daemon = Daemon::start_binary(state, binary.to_owned(), None).await;
        completed(
            daemon
                .call::<ops::Up>(&UpRequest {
                    broker: Some(fixture.address.clone()),
                    display_name: None,
                })
                .await,
        );
        let socket = daemon.state.path().join("api/rtkd.sock");
        let uid = rtk_ipc::current_user_id();
        for &(principal, _) in &messages[1..] {
            let credential =
                rtkd_core::api::issue_local_agent(&socket, uid, &daemon.authorization, principal)
                    .await
                    .unwrap();
            let mut client = rtk_api::LocalClient::new(&socket, uid);
            client.set_token(credential.authorization);
            completed(
                client
                    .call::<ops::Up>(
                        &UpRequest {
                            broker: None,
                            display_name: None,
                        },
                        Duration::from_secs(60),
                    )
                    .await
                    .unwrap(),
            );
        }
        Self {
            daemon,
            workspace,
            sender,
            messages,
        }
    }

    async fn views(&self) -> Vec<AdapterView> {
        completed(self.daemon.call::<ops::AdapterStatus>(&Empty {}).await).agents
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.workspace.path().join("log")).unwrap_or_default()
    }

    async fn burst(&mut self, start: Instant) -> Duration {
        let endpoint = self.sender.endpoint();
        let client = self.sender.sequencer().await.unwrap();
        let mut sent = Vec::new();
        for (principal, compose) in self.messages.drain(..) {
            sent.push((principal, endpoint.send(compose).await.unwrap()));
        }
        // Time until every recipient has entered activation, including
        // those waiting for the occupied slot. Feedback can arrive later.
        let views = loop {
            let views = self.views().await;
            if views.len() == sent.len()
                && views.iter().all(|v| {
                    v.activation
                        .as_ref()
                        .is_some_and(|a| a.state != ActivationState::Dormant)
                })
            {
                break views;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let elapsed = start.elapsed();
        let mut running = 0;
        for (principal, id) in &sent {
            client.wait_accepted(*id, governance::WAIT).await.unwrap();
            assert_eq!(endpoint.wake_granted(*id).await.unwrap(), WakeLevel::Normal);
            let view = views.iter().find(|v| v.principal == *principal).unwrap();
            match view.activation.as_ref().unwrap().state {
                ActivationState::Running => running += 1,
                ActivationState::Overloaded => {
                    let message = endpoint.sent_ref(*id).await.unwrap();
                    loop {
                        if let Some(overload) = endpoint.activation_overload(message).await.unwrap()
                        {
                            assert_eq!(overload.retry_after, rtk_types::DurationMs::from_secs(1));
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
                ActivationState::Dormant => unreachable!(),
            }
        }
        assert_eq!(running, 1);
        while self.log().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(self.log(), "begin\n");
        std::fs::write(self.workspace.path().join("release"), "").unwrap();
        loop {
            let views = self.views().await;
            if views.len() == sent.len()
                && views
                    .iter()
                    .all(|v| v.activation.as_ref().unwrap().last.is_some())
            {
                for view in views {
                    let run = view.activation.unwrap().last.unwrap();
                    assert_eq!(run.outcome, None);
                    assert_eq!(run.wakes, 1);
                }
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(self.log(), "begin\nend\n".repeat(sent.len()));
        elapsed
    }
}

async fn storm(groups: usize, recipients: usize) -> Duration {
    let binary = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtkd", "rtkd"))
        .await
        .unwrap();
    let mut fixture = governance::Fixture::storm(groups, recipients + 1).await;
    let mut installations = Vec::new();
    for index in 0..groups {
        installations.push(Group::prepare(&mut fixture, recipients, &binary, index).await);
    }
    let start = Instant::now();
    let times = tokio::time::timeout(
        Duration::from_secs(180),
        join_all(installations.iter_mut().map(|group| group.burst(start))),
    )
    .await
    .expect("every wake activates, reports pressure and drains");
    times.into_iter().max().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w4_activation_smoke() {
    storm(2, 2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "PRD §15.3 W4 requires 500 agents and twenty daemons"]
async fn w4_activation_storm() {
    // Stay under the default 30 space creations per sender per minute.
    let elapsed = storm(20, 25).await;
    eprintln!("W4 500 running or queued in {elapsed:?}");
    assert!(elapsed < Duration::from_secs(1));
}
