//! Live daemon API, Opus processes, recording and MLS removal (PRD §6.14, §25 B4).
#![cfg(all(unix, feature = "calls"))]
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-sdk/tests/common/calls.rs"]
mod fixture;
use fixture::Team;
use rtk_api::{Operation, Request, dto::*, ops as api_ops};
use rtk_types::Outcome;
use rtkd_core::{
    api::{ApiCaller, ApiExecutor, LocalApi},
    ops::DispatchContext,
};
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

struct Executor(Arc<DispatchContext>);
impl ApiExecutor for Executor {
    async fn execute(
        &self,
        caller: ApiCaller,
        request: Request,
    ) -> rtkd_core::Result<serde_json::Value> {
        rtkd_core::ops::dispatch_with_caller(
            Some(caller),
            request.operation(),
            request,
            self.0.clone(),
        )
        .await
    }
    fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.0.changes.subscribe()
    }
}
struct Socket {
    client: rtk_api::LocalClient,
    runtime: Arc<rtkd_core::endpoint::EndpointRuntime>,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<rtkd_core::Result<()>>,
    directory: tempfile::TempDir,
}
impl Socket {
    async fn start(
        member: &common::Member,
        broker: Arc<rtk_sdk::BrokerClient>,
        pki: &common::Pki,
    ) -> Self {
        Self::with_bandwidth(member, broker, pki, 160000).await
    }
    async fn with_bandwidth(
        member: &common::Member,
        broker: Arc<rtk_sdk::BrokerClient>,
        pki: &common::Pki,
        downlink: u64,
    ) -> Self {
        Self::provisioned(member, broker, pki, |components| {
            format!(
                "[calls]\nmeasured_downlink_bps={downlink}\ncomponent_directory={components:?}\n"
            )
        })
        .await
    }
    /// A daemon whose `[calls]` section is `calls(directory the built components are in)`.
    async fn provisioned(
        member: &common::Member,
        broker: Arc<rtk_sdk::BrokerClient>,
        pki: &common::Pki,
        calls: impl FnOnce(&std::path::Path) -> String,
    ) -> Self {
        let media =
            tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-calls", "rtk-calls-media"))
                .await
                .unwrap();
        tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-calls", "rtk-forwarder"))
            .await
            .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("api.sock");
        let runtime = Arc::new(
            rtkd_core::endpoint::EndpointRuntime::from_endpoint(
                member.endpoint.clone(),
                pki.release.clone(),
                pki.root.verifying_key(),
                directory.path().to_owned(),
                Some(broker),
            )
            .await
            .unwrap(),
        );
        let config =
            rtkd_core::config::DaemonConfig::from_toml(&calls(media.parent().unwrap())).unwrap();
        let tokens = rtk_ipc::TokenRegistry::new();
        let token = tokens.mint(&mut rand_core::OsRng).unwrap();
        let (changes, _) = tokio::sync::watch::channel(0);
        let context = Arc::new(DispatchContext {
            endpoint: Some(runtime.clone()),
            config: rtkd_core::config::ConfigStore::open(
                directory.path().join("daemon.toml"),
                config,
                pki.pool.clone(),
            )
            .unwrap(),
            classes: ClassReport {
                construction_id: None,
                enforcement: rtk_types::EnforcementClass::X0,
                custodian: rtk_types::CustodianClass::Sc3,
                controller: rtk_types::ControllerSeparation::Cc3,
                delegate: rtk_types::DelegateClass::D2,
                basis: ClassBasis::Declared,
                unavailable: vec![],
            },
            running: vec![DaemonRole::Endpoint],
            peers: vec![],
            custodian: None,
            state_dir: directory.path().to_owned(),
            embedded_broker: false,
            gateway: Default::default(),
            join_driver: Default::default(),
            changes,
            tokens: tokens.clone(),
            agents: Default::default(),
            caller: None,
            lifecycle: Default::default(),
        });
        let server = LocalApi::bind(
            &path,
            nix::unistd::geteuid().as_raw(),
            tokens,
            Arc::new(Executor(context)),
            &Default::default(),
        )
        .await
        .unwrap();
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let task = tokio::spawn(async move { server.run(stop.cancelled()).await });
        let mut client = rtk_api::LocalClient::new(path, nix::unistd::geteuid().as_raw());
        client.set_token(token.authorization_header());
        Self {
            client,
            runtime,
            cancel,
            task,
            directory,
        }
    }
    async fn call<O: Operation>(&self, input: &O::Request) -> Response<O::Result> {
        self.client
            .call::<O>(input, Duration::from_secs(60))
            .await
            .unwrap()
    }
    async fn close(self) {
        self.runtime.stop_monitoring().await;
        self.cancel.cancel();
        self.task.await.unwrap().unwrap();
    }
}
fn completed<T: std::fmt::Debug>(reply: Response<T>) -> T {
    match reply.reply {
        Reply::Completed { result } => result,
        reply => panic!("required completion: {reply:?}"),
    }
}
fn tone() -> Vec<i16> {
    (0..960)
        .map(|i| (12000.0 * (std::f64::consts::TAU * 400.0 * i as f64 / 48000.0).sin()) as i16)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn joins_refuse_a_cap_above_the_receivers_measured_bandwidth() {
    let t = Team::new().await;
    t.rights(t.b.principal, false, true).await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::with_bandwidth(&t.b, t.bc.clone(), &t.pki, 80000).await;
    let call = completed(
        a.call::<api_ops::CallStart>(&CallStartRequest {
            space: t.space,
            thread: t.thread,
            hidden_speaking: true,
        })
        .await,
    );
    let request = CallRequest {
        announcement: call.announcement,
    };
    assert!(matches!(
        b.call::<api_ops::CallJoin>(&request).await.reply,
        Reply::Reported {
            outcome: Outcome::Overloaded,
            ..
        }
    ));
    let state = completed(a.call::<api_ops::CallMediaStatus>(&request).await);
    assert_eq!(state.participant_cap, 3);
    assert!(state.call.hidden_speaking);
    assert!(state.call.participants.is_empty());
    completed(a.call::<api_ops::CallEnd>(&request).await);
    a.close().await;
    b.close().await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_delivers_real_opus_records_only_after_ledgered_consent_and_removes_future_keys() {
    use rtk_crypto::KeyStore;
    use rtk_proto::*;
    let t = Team::new().await;
    t.rights(t.b.principal, false, true).await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let started = completed(
        a.call::<api_ops::CallStart>(&CallStartRequest {
            space: t.space,
            thread: t.thread,
            hidden_speaking: true,
        })
        .await,
    );
    let request = CallRequest {
        announcement: started.announcement,
    };
    completed(a.call::<api_ops::CallJoin>(&request).await);
    completed(b.call::<api_ops::CallJoin>(&request).await);
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            completed(
                a.call::<api_ops::CallAudioWrite>(&CallAudioInput {
                    announcement: request.announcement,
                    samples: tone(),
                })
                .await,
            );
            let audio = completed(b.call::<api_ops::CallAudioRead>(&request).await);
            if audio.frames.iter().any(|f| {
                f.sender == t.a.device
                    && f.samples
                        .iter()
                        .map(|s| i64::from(*s) * i64::from(*s))
                        .sum::<i64>()
                        > 960 * 1_000_000
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("real Opus crosses two endpoint processes and the keyless forwarder");
    let before = completed(a.call::<api_ops::CallMediaStatus>(&request).await);
    assert_eq!(before.call.assurance, rtk_types::EvidenceStatus::Unreviewed);
    assert!(before.connected);
    assert!(before.recording_directory.is_none());
    let proposed = completed(
        a.call::<api_ops::CallRecord>(&CallRecordRequest {
            announcement: request.announcement,
            recorder: t.a.principal,
            transcribe: false,
            approval: None,
        })
        .await,
    );
    let proposal = proposed.proposal.decode().unwrap();
    let rendered = t.a.endpoint.proposal(proposal.id).await.unwrap();
    let key =
        t.a.keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap();
    let confirmation = |channel| {
        Signed::sign(
            CeremonyConfirmation {
                proposal: proposal.id,
                class: proposal.class,
                decision: CeremonyDecision::Confirm,
                rendered: rendered.digest,
                channel,
                device: t.a.device,
                confirmed_at: t.pki.now(),
            },
            &key,
        )
        .unwrap()
    };
    let refused = a
        .call::<api_ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            proposal: proposal.id,
            confirmation: Some(Rce::new(&confirmation(CeremonyChannel::SharedShell)).unwrap()),
        })
        .await;
    assert!(matches!(
        refused.reply,
        Reply::Reported {
            outcome: Outcome::SeparationRequired,
            ..
        }
    ));
    assert!(
        completed(a.call::<api_ops::CallMediaStatus>(&request).await)
            .recording_directory
            .is_none()
    );
    let accepted = a
        .call::<api_ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            proposal: proposal.id,
            confirmation: Some(Rce::new(&confirmation(CeremonyChannel::SeparateDevice)).unwrap()),
        })
        .await;
    let committed = completed(accepted);
    assert!(committed.seq.0 > 0);
    // Every participant sees who records, from the same announcement.
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let seen = completed(b.call::<api_ops::CallMediaStatus>(&request).await).recorders;
            if seen == vec![t.a.device] {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("B learns that A is recording");
    let recorded = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let status = completed(a.call::<api_ops::CallMediaStatus>(&request).await);
            if status.recording_frames > 0 {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let directory = std::path::PathBuf::from(recorded.recording_directory.unwrap());
    assert!(directory.starts_with(a.directory.path()));
    assert!(
        !t.b.endpoint
            .disclosures(t.space, None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    let files = std::fs::read_dir(&directory)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(!files.is_empty());
    assert!(
        files
            .iter()
            .any(|f| std::fs::metadata(f.path()).unwrap().len() >= 1928)
    );
    let removed =
        t.a.endpoint
            .remove_device(t.space, t.b.device)
            .await
            .unwrap();
    t.ac.wait_accepted(removed, common::WAIT).await.unwrap();
    common::eventually(&t.b.endpoint, || async {
        t.b.endpoint
            .call_epoch_keys(request.announcement)
            .await
            .is_err()
    })
    .await;
    let denied = b.call::<api_ops::CallAudioRead>(&request).await;
    assert!(matches!(
        denied.reply,
        Reply::Reported {
            outcome: Outcome::NotAdmitted | Outcome::PolicyDenied | Outcome::TargetUnavailable,
            ..
        }
    ));
    assert!(
        !completed(a.call::<api_ops::CallMediaStatus>(&request).await)
            .call
            .participants
            .contains(&t.b.device)
    );
    completed(a.call::<api_ops::CallEnd>(&request).await);
    a.close().await;
    b.close().await;
    t.close().await;
}

/// Whether `listener` hears a clearly audible tone from `speaker` within the deadline,
/// while `speaker` keeps capturing it.
async fn hears(
    speaker: &Socket,
    listener: &Socket,
    request: &CallRequest,
    from: rtk_types::DeviceId,
) -> bool {
    let audible = |frames: &[CallAudioFrame]| {
        frames.iter().any(|f| {
            f.sender == from
                && f.samples
                    .iter()
                    .map(|s| i64::from(*s) * i64::from(*s))
                    .sum::<i64>()
                    > 960 * 1_000_000
        })
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            completed(
                speaker
                    .call::<api_ops::CallAudioWrite>(&CallAudioInput {
                        announcement: request.announcement,
                        samples: tone(),
                    })
                    .await,
            );
            if audible(&completed(listener.call::<api_ops::CallAudioRead>(request).await).frames) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or(false)
}

fn reported<T: std::fmt::Debug>(reply: &Response<T>, expected: Outcome) -> bool {
    matches!(&reply.reply, Reply::Reported { outcome, .. } if *outcome == expected)
}

async fn call_of(a: &Socket, t: &Team, hidden: bool) -> CallRequest {
    let call = completed(
        a.call::<api_ops::CallStart>(&CallStartRequest {
            space: t.space,
            thread: t.thread,
            hidden_speaking: hidden,
        })
        .await,
    );
    CallRequest {
        announcement: call.announcement,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn call_rights_and_the_speaking_policy_are_enforced_through_the_api() {
    let t = Team::new().await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let start = CallStartRequest {
        space: t.space,
        thread: t.thread,
        hidden_speaking: true,
    };
    // Membership alone grants neither right.
    assert!(reported(
        &b.call::<api_ops::CallStart>(&start).await,
        Outcome::PolicyDenied
    ));
    // A visible call cannot be started while the space policy is hidden.
    assert!(reported(
        &a.call::<api_ops::CallStart>(&CallStartRequest {
            hidden_speaking: false,
            ..start.clone()
        })
        .await,
        Outcome::PolicyDenied
    ));
    let request = call_of(&a, &t, true).await;
    assert!(reported(
        &b.call::<api_ops::CallJoin>(&request).await,
        Outcome::PolicyDenied
    ));
    t.rights(t.b.principal, false, true).await;
    completed(a.call::<api_ops::CallJoin>(&request).await);
    completed(b.call::<api_ops::CallJoin>(&request).await);

    // Hosted transcription is a recipient this build does not have; a stale approval id
    // cannot stand in for the ceremony.
    let record = CallRecordRequest {
        announcement: request.announcement,
        recorder: t.a.principal,
        transcribe: true,
        approval: None,
    };
    assert!(reported(
        &a.call::<api_ops::CallRecord>(&record).await,
        Outcome::CapabilityAbsent
    ));
    assert!(reported(
        &a.call::<api_ops::CallRecord>(&CallRecordRequest {
            transcribe: false,
            approval: Some(rtk_types::ProposalId::from_bytes([1; 16])),
            ..record
        })
        .await,
        Outcome::PolicyDenied
    ));

    // Only a `space:admin` changes the policy, against the generation it read.
    let generation =
        completed(a.call::<api_ops::CallMediaStatus>(&request).await).speaking_policy_generation;
    let visible = SpeakingModeRequest {
        space: t.space,
        if_generation: generation,
        hidden_speaking: false,
    };
    assert!(reported(
        &b.call::<api_ops::CallSetSpeakingMode>(&visible).await,
        Outcome::PolicyDenied
    ));
    assert!(reported(
        &a.call::<api_ops::CallSetSpeakingMode>(&SpeakingModeRequest {
            if_generation: rtk_types::Generation(generation.0 + 7),
            ..visible.clone()
        })
        .await,
        Outcome::CasConflict
    ));
    let committed = completed(a.call::<api_ops::CallSetSpeakingMode>(&visible).await);
    assert_eq!(committed.generation.0, generation.0 + 1);
    // The change retires the live legs: both processes stop and must rejoin on fresh SDP.
    let status = completed(a.call::<api_ops::CallMediaStatus>(&request).await);
    assert!(!status.call.hidden_speaking && status.call.participants.is_empty());
    assert!(!status.connected);
    assert!(reported(
        &a.call::<api_ops::CallAudioWrite>(&CallAudioInput {
            announcement: request.announcement,
            samples: tone(),
        })
        .await,
        Outcome::TargetUnavailable
    ));
    completed(a.call::<api_ops::CallEnd>(&request).await);
    // With the policy now visible, a new call may be visible.
    let again = call_of(&a, &t, false).await;
    let view = completed(a.call::<api_ops::CallMediaStatus>(&again).await);
    assert!(view.call.active && !view.call.hidden_speaking);
    completed(a.call::<api_ops::CallEnd>(&again).await);
    a.close().await;
    b.close().await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mute_leave_and_rejoin_follow_the_sequenced_call() {
    let t = Team::new().await;
    t.rights(t.b.principal, false, true).await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let request = call_of(&a, &t, true).await;
    completed(a.call::<api_ops::CallJoin>(&request).await);
    completed(b.call::<api_ops::CallJoin>(&request).await);
    // Joining again while served is the same participation, not a second one.
    assert_eq!(
        completed(a.call::<api_ops::CallJoin>(&request).await)
            .participants
            .len(),
        2
    );
    assert!(hears(&a, &b, &request, t.a.device).await);

    // A participant mutes itself; only a `space:admin` mutes someone else.
    let mute = |device, muted| CallControlRequest {
        announcement: request.announcement,
        device,
        muted,
    };
    assert!(reported(
        &b.call::<api_ops::CallMute>(&mute(t.a.device, true)).await,
        Outcome::PolicyDenied
    ));
    completed(a.call::<api_ops::CallMute>(&mute(t.b.device, true)).await);
    completed(a.call::<api_ops::CallMute>(&mute(t.b.device, false)).await);
    completed(a.call::<api_ops::CallMute>(&mute(t.a.device, true)).await);
    // Hidden mode keeps sending on the clock; once the mute has taken effect and the audio
    // already in flight has drained, only silence arrives, however loudly A keeps capturing.
    let silent = |frames: &[CallAudioFrame]| {
        frames
            .iter()
            .filter(|f| f.sender == t.a.device)
            .map(|f| f.samples.iter().all(|s| s.abs() < 500))
            .collect::<Vec<_>>()
    };
    let capture = || async {
        completed(
            a.call::<api_ops::CallAudioWrite>(&CallAudioInput {
                announcement: request.announcement,
                samples: tone(),
            })
            .await,
        );
        silent(&completed(b.call::<api_ops::CallAudioRead>(&request).await).frames)
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        let mut quiet = 0;
        while quiet < 10 {
            for frame in capture().await {
                quiet = if frame { quiet + 1 } else { 0 };
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("a muted participant's audio drains out of the call");
    for _ in 0..50 {
        assert!(
            capture().await.into_iter().all(|quiet| quiet),
            "a muted participant's audio never reaches the call"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    completed(a.call::<api_ops::CallMute>(&mute(t.a.device, false)).await);
    assert!(hears(&a, &b, &request, t.a.device).await);

    // Leaving stops this endpoint's media; a rejoin negotiates a new leg and audio resumes.
    let left = completed(a.call::<api_ops::CallLeave>(&request).await);
    assert_eq!(left.participants, vec![t.b.device]);
    assert!(reported(
        &a.call::<api_ops::CallAudioRead>(&request).await,
        Outcome::TargetUnavailable
    ));
    completed(a.call::<api_ops::CallJoin>(&request).await);
    assert!(hears(&a, &b, &request, t.a.device).await);
    completed(a.call::<api_ops::CallEnd>(&request).await);
    a.close().await;
    b.close().await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_withdraws_participation_that_lost_its_media() {
    let t = Team::new().await;
    let first = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let request = call_of(&first, &t, true).await;
    completed(first.call::<api_ops::CallJoin>(&request).await);
    // The daemon goes away with its children; the sequenced state still names this device
    // as a participant of a call whose forwarder it ran.
    first.close().await;
    assert!(
        t.b.endpoint
            .call_session(request.announcement)
            .await
            .unwrap()
            .call
            .participants()
            .contains_key(&t.a.device)
    );
    let second = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let status = completed(second.call::<api_ops::CallMediaStatus>(&request).await);
            if !status.call.active && status.call.participants.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the restarted daemon withdraws what it can no longer serve");
    second.close().await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_epoch_change_reaches_every_live_media_process() {
    use rtk_proto::PrincipalKind;
    let t = Team::new().await;
    t.rights(t.b.principal, false, true).await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let request = call_of(&a, &t, true).await;
    completed(a.call::<api_ops::CallJoin>(&request).await);
    completed(b.call::<api_ops::CallJoin>(&request).await);
    assert!(hears(&a, &b, &request, t.a.device).await);
    let epoch =
        t.a.endpoint
            .call_session(request.announcement)
            .await
            .unwrap()
            .call
            .epoch();
    // Admitting another member commits a new MLS epoch under both live calls. Every media
    // process must take the new exporter keys or its frames stop decrypting.
    let c = common::Member::enroll(&t.pki, 15003, PrincipalKind::Human).await;
    common::introduce(&t.a, &c).await;
    common::introduce(&t.b, &c).await;
    let client = Arc::new(rtk_sdk::BrokerClient::start(
        c.endpoint.clone(),
        t._broker.connector(),
    ));
    client.connected(common::WAIT).await.unwrap();
    common::join(&t.pki, &t.a, &t.ac, &c, t.space).await;
    for member in [&t.a, &t.b] {
        common::eventually(&member.endpoint, || async {
            member
                .endpoint
                .call_session(request.announcement)
                .await
                .unwrap()
                .call
                .epoch()
                > epoch
        })
        .await;
    }
    // Each daemon reports its media on the call's current keys, and audio flows both ways.
    for socket in [&a, &b] {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let status = completed(socket.call::<api_ops::CallMediaStatus>(&request).await);
                if status.connected && status.held.is_none() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("media follows the new epoch");
    }
    assert!(hears(&a, &b, &request, t.a.device).await);
    assert!(hears(&b, &a, &request, t.b.device).await);
    completed(a.call::<api_ops::CallEnd>(&request).await);
    client.stop().await.unwrap();
    a.close().await;
    b.close().await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_participant_is_withdrawn_while_the_call_goes_on() {
    let t = Team::new().await;
    t.rights(t.b.principal, false, true).await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let first = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let request = call_of(&a, &t, true).await;
    completed(a.call::<api_ops::CallJoin>(&request).await);
    completed(first.call::<api_ops::CallJoin>(&request).await);
    first.close().await;
    // B's media died with its daemon; the call, run by A's daemon, is unaffected.
    let second = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let status = completed(second.call::<api_ops::CallMediaStatus>(&request).await);
            if status.call.participants == vec![t.a.device] {
                assert!(status.call.active);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("B's participation is withdrawn");
    // It may join again with fresh media.
    completed(second.call::<api_ops::CallJoin>(&request).await);
    assert!(hears(&a, &second, &request, t.a.device).await);
    completed(a.call::<api_ops::CallEnd>(&request).await);
    a.close().await;
    second.close().await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_components_are_unavailable_not_a_failed_start() {
    let t = Team::new().await;
    let a = Socket::provisioned(&t.a, t.ac.clone(), &t.pki, |_| {
        "[calls]\nmeasured_downlink_bps=160000\ncomponent_directory=\"/nonexistent/rtk\"\n".into()
    })
    .await;
    let reply = a
        .call::<api_ops::CallStart>(&CallStartRequest {
            space: t.space,
            thread: t.thread,
            hidden_speaking: true,
        })
        .await;
    assert!(
        matches!(&reply.reply, Reply::Reported { outcome: Outcome::TargetUnavailable, reason: Some(reason), .. } if reason.contains("not installed")),
        "{reply:?}"
    );
    // Nothing was announced: the space has no call.
    assert!(t.a.endpoint.call_sessions().await.unwrap().is_empty());
    a.close().await;
    t.close().await;
}
