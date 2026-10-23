//! The shipped `rtkd` serving calls through its separate media processes and a standalone
//! broker (PRD §6.14, §25 B4): operations reach the SDK and the processes, assurance stays
//! "unproven in this build", and a media process that dies is withdrawn from the call instead
//! of lingering in it.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
mod support;

use common::{Backend, Env, Stores, write_config_for};
use rtk_api::{dto::*, ops};
use rtk_types::{EvidenceStatus, Outcome};
use rtkd_core::endpoint::{EndpointRuntime, RemoteBrokerProvision};
use std::{path::Path, time::Duration};
use support::{Daemon, Process, WAIT, completed};

struct Ids {
    space: rtk_types::SpaceId,
    thread: rtk_types::ThreadId,
    principal: rtk_types::PrincipalId,
    device: rtk_types::DeviceId,
}

/// One endpoint on its own `rtkd` attached to a standalone broker, with both call components
/// installed beside the daemon's build output.
struct World {
    _env: Env,
    _broker: Process,
    remote: String,
    daemon: Daemon,
    ids: Ids,
}

async fn keys_released(state: &Path) {
    let directory = state.join("endpoint");
    let machine = rtk_crypto::MachineId::detect().unwrap();
    let key = rtk_crypto::MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
    tokio::time::timeout(WAIT, async {
        loop {
            match rtk_crypto::FileKeyStore::open(
                &directory.join("keys.rce"),
                rtk_crypto::Unlock::MachineKey(&key),
                &machine,
            ) {
                Ok(store) => {
                    drop(store);
                    break;
                }
                Err(rtk_crypto::KeyStoreError::InUse) => tokio::task::yield_now().await,
                Err(error) => panic!("endpoint key store: {error}"),
            }
        }
    })
    .await
    .unwrap();
}

async fn world(measured: bool) -> World {
    let media = support::binary("rtk-calls", "rtk-calls-media").await;
    support::binary("rtk-calls", "rtk-forwarder").await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let state = tempfile::tempdir().unwrap();
    let config = if measured {
        format!(
            "[calls]\nmeasured_downlink_bps=160000\ncomponent_directory={:?}\n",
            media.parent().unwrap()
        )
    } else {
        String::new()
    };
    std::fs::write(state.path().join("daemon.toml"), config).unwrap();
    // The endpoint's identity and the broker that trusts it exist before the daemon runs.
    let runtime = EndpointRuntime::open(state.path()).await.unwrap();
    let identity = runtime.endpoint().identity().await.unwrap();
    let anchor = runtime.broker_anchor().await.unwrap();
    drop(runtime);
    keys_released(state.path()).await;
    let broker_state = env.path("calls-broker");
    std::fs::create_dir_all(&broker_state).unwrap();
    std::fs::write(
        broker_state.join("kt-bootstrap-0.rce"),
        rtk_codec::to_vec(&rtk_kt::KtEntry {
            principal: identity.credential.statement.principal_id,
            devices: vec![identity.certificate.statement],
            custodian_keys: vec![],
            credentials: vec![identity.credential.statement.clone()],
            controller_set: identity.credential.statement.controller_set,
            attributes: vec![],
        })
        .unwrap(),
    )
    .unwrap();
    let broker_key = rtk_broker::BrokerKeys::load_or_create(&broker_state, "rtk.broker.kt")
        .unwrap()
        .verifying_key();
    let config = write_config_for(&env, &broker_state, &Stores::main(&env), &[&anchor], "");
    let (broker, address, mode) =
        Process::broker(&config, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    let provision = RemoteBrokerProvision {
        endpoint: format!("wss://{address}/v1/ws"),
        ca: env.ca.cert_der().to_vec(),
        broker: broker_key,
        anchor,
        addresses: vec![address.ip()],
    };
    std::fs::write(
        state.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&provision).unwrap(),
    )
    .unwrap();
    let daemon = Daemon::resume(state).await;
    let up = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: Some(provision.endpoint.clone()),
                display_name: None,
            })
            .await,
    );
    let threads = completed(
        daemon
            .call::<ops::ThreadList>(&PageRequest {
                space: Some(up.solo.space),
                ..Default::default()
            })
            .await,
    );
    let ids = Ids {
        space: up.solo.space,
        thread: threads.items[0].thread,
        principal: up.principal,
        device: up.device,
    };
    World {
        _env: env,
        _broker: broker,
        remote: provision.endpoint,
        daemon,
        ids,
    }
}

impl World {
    /// Rights are conferred by the space's authority publication, sequenced by the broker
    /// while the daemon is stopped; no call operation can grant itself a right.
    async fn confer_call_rights(&mut self) {
        let process = self.daemon.process.as_mut().unwrap();
        process.signal(nix::sys::signal::Signal::SIGTERM);
        assert!(process.wait().await.success());
        keys_released(self.daemon.state.path()).await;
        let runtime = EndpointRuntime::open(self.daemon.state.path())
            .await
            .unwrap();
        runtime.start_remote_broker(&self.remote).await.unwrap();
        let client = runtime.sequencer().await.unwrap();
        client.refresh_authority().await.unwrap();
        let mut rights = runtime
            .endpoint()
            .authority_view(self.ids.space, self.ids.principal)
            .await
            .unwrap()
            .rights;
        for right in ["call:start", "call:join"] {
            rights.insert(rtk_policy::Right::new(right).unwrap());
        }
        let id = runtime
            .endpoint()
            .publish_authority(
                self.ids.space,
                self.ids.principal,
                rtk_sdk::AuthorityRules {
                    rights: Some(rights),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        client.wait_accepted(id, WAIT).await.unwrap();
        client.stop().await.unwrap();
        drop(client);
        runtime.stop_monitoring().await;
        drop(runtime);
        keys_released(self.daemon.state.path()).await;
        self.daemon.restart().await;
        completed(
            self.daemon
                .call::<ops::Up>(&UpRequest {
                    broker: Some(self.remote.clone()),
                    display_name: None,
                })
                .await,
        );
    }
    fn start(&self) -> CallStartRequest {
        CallStartRequest {
            space: self.ids.space,
            thread: self.ids.thread,
            hidden_speaking: true,
        }
    }
}

/// The pids of the daemon's children whose command line names `component`.
fn children(daemon: &Daemon, component: &str) -> Vec<i32> {
    let parent = daemon.process.as_ref().unwrap().child.id();
    let mut found = Vec::new();
    for task in std::fs::read_dir(format!("/proc/{parent}/task")).unwrap() {
        let Ok(text) = std::fs::read_to_string(task.unwrap().path().join("children")) else {
            continue;
        };
        for pid in text
            .split_whitespace()
            .filter_map(|p| p.parse::<i32>().ok())
        {
            let command = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            if command
                .windows(component.len())
                .any(|w| w == component.as_bytes())
            {
                found.push(pid);
            }
        }
    }
    found
}

async fn until<F, Fut>(mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    tokio::time::timeout(Duration::from_secs(30), async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("condition reached");
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shipped_daemon_serves_a_call_and_withdraws_a_dead_media_process() {
    let mut world = world(true).await;
    // A member holds neither call right by default: the daemon reaches the SDK's decision
    // instead of refusing every call as unreviewed.
    assert!(matches!(
        world
            .daemon
            .call::<ops::CallStart>(&world.start())
            .await
            .reply,
        Reply::Reported {
            outcome: Outcome::PolicyDenied,
            ..
        }
    ));
    world.confer_call_rights().await;
    let daemon = &world.daemon;
    let ids = &world.ids;

    let call = completed(daemon.call::<ops::CallStart>(&world.start()).await);
    assert!(call.active && call.hidden_speaking && call.participants.is_empty());
    assert_eq!(call.assurance, EvidenceStatus::Unreviewed);
    let request = CallRequest {
        announcement: call.announcement,
    };
    assert_eq!(children(daemon, "rtk-forwarder").len(), 1);
    let joined = completed(daemon.call::<ops::CallJoin>(&request).await);
    assert_eq!(joined.participants, vec![ids.device]);
    until(|| async {
        let status = completed(daemon.call::<ops::CallMediaStatus>(&request).await);
        assert_eq!(status.call.assurance, EvidenceStatus::Unreviewed);
        assert_eq!(status.participant_cap, 3);
        status.connected
    })
    .await;
    // The CLI reaches the same operation, with the same result.
    let arguments = serde_json::to_string(&request).unwrap();
    let (code, value) = daemon
        .cli(&["call", "media-status", "--args", &arguments], None)
        .await;
    assert!(code.success());
    assert_eq!(value["reply"]["result"]["call"]["assurance"], "unreviewed");
    // What a person reads says the same in words: the media is unproven in this build.
    let (code, text) = daemon
        .cli_human(&["call", "media-status", "--args", &arguments])
        .await;
    assert!(code.success());
    assert!(
        text.starts_with("call media is unproven in this build\n"),
        "{text}"
    );
    assert!(text.contains("\"assurance\": \"unreviewed\""));

    // Capture is exactly one 20 ms frame; mute is a sequenced moderation state.
    assert!(matches!(
        daemon
            .client
            .call::<ops::CallAudioWrite>(
                &CallAudioInput {
                    announcement: call.announcement,
                    samples: vec![0; 959],
                },
                support::WAIT,
            )
            .await
            .unwrap()
            .reply,
        Reply::Reported {
            outcome: Outcome::Malformed,
            ..
        }
    ));
    completed(
        daemon
            .call::<ops::CallAudioWrite>(&CallAudioInput {
                announcement: call.announcement,
                samples: vec![1000; 960],
            })
            .await,
    );
    completed(
        daemon
            .call::<ops::CallMute>(&CallControlRequest {
                announcement: call.announcement,
                device: ids.device,
                muted: true,
            })
            .await,
    );

    // Recording is proposed through the ceremony, never started by the request.
    let current = completed(
        daemon
            .call::<ops::SpaceGet>(&SpaceRequest { space: ids.space })
            .await,
    );
    completed(
        daemon
            .call::<ops::EgressPublish>(&EgressPublishRequest {
                space: ids.space,
                declaration: Rce::new(&rtk_labels::inventory::EgressDeclaration {
                    space: ids.space,
                    member: ids.principal,
                    device: ids.device,
                    policy_generation: current.policy_generation,
                    issued_at: rtk_env::Clock::now(&rtk_env::SystemClock),
                    refresh_interval: rtk_types::DurationMs::from_days(1),
                    destinations: vec![],
                    persists_plaintext_to_disk: false,
                    user_backup: false,
                    backup_includes_custodian_keys: false,
                    unmediated_paths: vec![],
                    unknown_paths: vec![],
                })
                .unwrap(),
                org_attestation: None,
            })
            .await,
    );
    let proposal = completed(
        daemon
            .call::<ops::CallRecord>(&CallRecordRequest {
                announcement: call.announcement,
                recorder: ids.principal,
                transcribe: false,
                approval: None,
            })
            .await,
    );
    assert_eq!(
        proposal.proposal.decode().unwrap().class,
        rtk_proto::CeremonyClass::DestinationGrowth
    );

    // Kill the media process: the daemon withdraws the participation it can no longer serve.
    let media = children(daemon, "rtk-calls-media");
    assert_eq!(media.len(), 1);
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(media[0]),
        nix::sys::signal::Signal::SIGKILL,
    )
    .unwrap();
    until(|| async {
        completed(daemon.call::<ops::CallMediaStatus>(&request).await)
            .call
            .participants
            .is_empty()
    })
    .await;

    // Ending the call stops the forwarder the daemon started for it.
    let ended = completed(daemon.call::<ops::CallEnd>(&request).await);
    assert!(!ended.active);
    until(|| async { children(daemon, "rtk-forwarder").is_empty() }).await;
    assert!(matches!(
        daemon.call::<ops::CallJoin>(&request).await.reply,
        Reply::Reported {
            outcome: Outcome::TargetUnavailable,
            ..
        }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_downlink_measurement_is_a_configuration_refusal() {
    let world = world(false).await;
    let reply = world
        .daemon
        .call::<ops::CallStart>(&world.start())
        .await
        .reply;
    assert!(
        matches!(&reply, Reply::Reported { outcome: Outcome::TargetUnavailable, reason: Some(reason), .. } if reason.contains("measured_downlink_bps")),
        "{reply:?}"
    );
}
