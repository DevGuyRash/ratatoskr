//! The shipped `rtkd` serving calls through its separate media processes and a standalone
//! broker (PRD §6.14, §25 B4): operations reach the SDK and the processes, assurance stays
//! "unproven in this build", and a media process that dies is withdrawn from the call instead
//! of lingering in it.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/provisioned.rs"]
mod provisioned;
mod support;

use common::{Backend, Env};
use provisioned::provisioned;
use rtk_api::{dto::*, ops};
#[cfg(target_os = "linux")]
use rtk_types::EvidenceStatus;
use rtk_types::Outcome;
#[cfg(target_os = "linux")]
use std::time::Duration;
use support::{Daemon, Process, completed};

struct Ids {
    space: rtk_types::SpaceId,
    thread: rtk_types::ThreadId,
    #[cfg(target_os = "linux")]
    principal: rtk_types::PrincipalId,
    #[cfg(target_os = "linux")]
    device: rtk_types::DeviceId,
}

/// One endpoint on its own `rtkd` attached to a standalone broker, with both call components
/// installed beside the daemon's build output.
struct World {
    _env: Env,
    _broker: Process,
    daemon: Daemon,
    #[cfg(target_os = "linux")]
    broker: String,
    ids: Ids,
}

async fn world(measured: bool) -> World {
    let media = support::binary("rtk-calls", "rtk-calls-media").await;
    support::binary("rtk-calls", "rtk-forwarder").await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let config = if measured {
        format!(
            "[calls]\nbind_ip=\"127.0.0.1\"\nmeasured_downlink_bps=160000\ncomponent_directory={:?}\n",
            media.parent().unwrap()
        )
    } else {
        String::new()
    };
    let (daemon, broker, remote) = provisioned(&env, &config).await;
    let _up = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: Some(remote.clone()),
                display_name: None,
            })
            .await,
    );
    // Calls need a space that requires them of every device (§6.14, §23.4).
    let space = completed(
        daemon
            .call::<ops::SpaceCreate>(&SpaceCreateRequest {
                external_rejoin: false,
                name: "calls".into(),
                template: "template.team".parse().unwrap(),
                confidentiality: rtk_types::Confidentiality::Sealed,
                discoverability: rtk_types::Discoverability::Private,
                required_capabilities: vec!["call.sframe".parse().unwrap()],
                required_proven: Vec::new(),
                keep_little: false,
                default_burn: None,
                retention: None,
                policy: None,
                profile: CryptoProfile::Standard,
                history_policy: HistoryPolicy::None,
                archive_custodians: vec![],
                witnesses: None,
                kt_max_staleness: None,
                verified_within: None,
            })
            .await,
    )
    .space;
    let threads = completed(
        daemon
            .call::<ops::ThreadList>(&PageRequest {
                space: Some(space),
                ..Default::default()
            })
            .await,
    );
    let ids = Ids {
        space,
        thread: threads.items[0].thread,
        #[cfg(target_os = "linux")]
        principal: _up.principal,
        #[cfg(target_os = "linux")]
        device: _up.device,
    };
    World {
        _env: env,
        _broker: broker,
        daemon,
        #[cfg(target_os = "linux")]
        broker: remote,
        ids,
    }
}

impl World {
    /// The operator gives itself the call rights with `rtk role create`, on the running daemon.
    #[cfg(target_os = "linux")]
    async fn confer_call_rights(&self) {
        let role = serde_json::json!({
            "space": self.ids.space,
            "role": "caller",
            "if_generation": 0,
            "rights": ["call:start", "call:join"],
            "constraints": [],
            "holders": [self.ids.principal],
            "parents": [],
            "expires": null,
            "reason": "calls for the team",
        });
        let (status, created) = self
            .daemon
            .cli(&["role", "create", "--args", &role.to_string()], None)
            .await;
        // Queued for its sequenced position: the catalogue's exit code for `durably-queued`.
        assert_eq!(status.code(), Some(8), "{created}");
        until(|| async {
            completed(
                self.daemon
                    .call::<ops::AuthorityGet>(&AuthorityRequest {
                        space: self.ids.space,
                        principal: self.ids.principal,
                        operation: Some("call:join".into()),
                        thread: None,
                    })
                    .await,
            )
            .decision
            .unwrap()
            .allowed
        })
        .await;
    }
    fn start(&self) -> CallStartRequest {
        CallStartRequest {
            space: self.ids.space,
            thread: self.ids.thread,
            hidden_speaking: true,
            wake: Default::default(),
            wake_targets: vec![],
        }
    }
    #[cfg(target_os = "linux")]
    async fn calls(&self) -> Vec<CallView> {
        let page = PageRequest {
            space: Some(self.ids.space),
            ..Default::default()
        };
        completed(self.daemon.call::<ops::CallList>(&page).await).items
    }
}

/// The pids of the daemon's children whose command line names `component`.
#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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
    let world = world(true).await;
    // A member holds neither call right by default: the daemon reaches the SDK's decision
    // instead of refusing every call as unreviewed.
    let refused = world
        .daemon
        .call::<ops::CallStart>(&world.start())
        .await
        .reply;
    assert!(
        matches!(
            refused,
            Reply::Reported {
                outcome: Outcome::PolicyDenied,
                ..
            }
        ),
        "{refused:?}"
    );
    world.confer_call_rights().await;
    let daemon = &world.daemon;
    let ids = &world.ids;

    let call = completed(daemon.call::<ops::CallStart>(&world.start()).await).call;
    assert_eq!(world.calls().await, vec![call.clone()]);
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

    let (code, text) = daemon
        .cli_human(&["call", "list", "--args", r#"{"limit":10}"#])
        .await;
    assert!(code.success());
    assert!(
        text.starts_with("call media is unproven in this build\n"),
        "{text}"
    );
    let (code, listed) = daemon
        .cli(&["call", "list", "--args", r#"{"limit":10}"#], None)
        .await;
    assert!(code.success());
    let listed = &listed["reply"]["result"]["items"][0];
    assert_eq!(listed["announcement"], arguments_json(&request));
    assert_eq!(listed["participants"], serde_json::json!([ids.device]));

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

#[cfg(target_os = "linux")]
fn arguments_json(request: &CallRequest) -> serde_json::Value {
    serde_json::to_value(request).unwrap()["announcement"].clone()
}

/// A daemon killed during its call takes the call's processes with it, and once it runs again the
/// call it can no longer serve ends: nobody has to use calls for that, and the next one starts.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_killed_daemon_leaves_no_call_behind() {
    let mut world = world(true).await;
    world.confer_call_rights().await;
    let call = completed(world.daemon.call::<ops::CallStart>(&world.start()).await).call;
    let request = CallRequest {
        announcement: call.announcement,
    };
    completed(world.daemon.call::<ops::CallJoin>(&request).await);
    let processes = [
        children(&world.daemon, "rtk-forwarder"),
        children(&world.daemon, "rtk-calls-media"),
    ]
    .concat();
    assert_eq!(processes.len(), 2);
    let daemon = world.daemon.process.as_mut().unwrap();
    daemon.signal(nix::sys::signal::Signal::SIGKILL);
    daemon.wait().await;
    until(|| async {
        processes
            .iter()
            .all(|pid| !std::path::Path::new(&format!("/proc/{pid}")).exists())
    })
    .await;
    world.daemon.restart().await;
    // It ends the call as soon as it is attached to its broker again.
    completed(
        world
            .daemon
            .call::<ops::Up>(&UpRequest {
                broker: Some(world.broker.clone()),
                display_name: None,
            })
            .await,
    );
    until(|| async { world.calls().await.is_empty() }).await;
    completed(world.daemon.call::<ops::CallStart>(&world.start()).await);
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
