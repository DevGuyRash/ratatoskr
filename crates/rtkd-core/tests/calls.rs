//! Live daemon API, Opus processes, recording and MLS removal (PRD §6.14, §25 B4).
#![cfg(feature = "calls")]
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-sdk/tests/common/calls.rs"]
mod fixture;
#[path = "../../rtk-calls/tests/common/forwarder.rs"]
mod forwarder;
#[path = "support/call_socket.rs"]
mod socket;
use fixture::Team;
use rtk_api::{dto::*, ops as api_ops};
use rtk_types::Outcome;
use socket::{Socket, call_of, completed, hears, reported, start_request, tone};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hosted_playback_requires_the_named_speech_destination() {
    use rtk_labels::inventory::{Destination, DestinationId, DestinationKind, Placement};
    let t = Team::new().await;
    t.rights(t.b.principal, false, true).await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let call = call_of(&a, &t, true).await;
    completed(a.call::<api_ops::CallJoin>(&call).await);
    completed(b.call::<api_ops::CallJoin>(&call).await);
    let request = CallSpeechRequest {
        announcement: call.announcement,
        provider: "speech service".into(),
    };
    assert!(reported(
        &a.call::<api_ops::CallSpeechRead>(&request).await,
        Outcome::PolicyDenied
    ));
    let mut destination = Destination {
        id: DestinationId([0; 16]),
        name: request.provider.clone(),
        kind: DestinationKind::ModelProvider {
            fallback: false,
            speech_or_realtime: true,
        },
        placement: Placement::Service {
            operator: Some("external".parse().unwrap()),
            infrastructure: None,
        },
    };
    destination.id = destination.expected_id().unwrap();
    let id =
        t.a.endpoint
            .update_egress_destinations(t.space, vec![], vec![destination.clone()], None)
            .await
            .unwrap();
    t.ac.wait_accepted(id, common::WAIT).await.unwrap();
    common::eventually(&t.b.endpoint, || async {
        t.b.endpoint
            .space_inventories(t.space)
            .await
            .unwrap()
            .plaintext
            .render()
            .contains(&request.provider)
    })
    .await;
    let capture = CallAudioInput {
        announcement: call.announcement,
        samples: tone(),
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            completed(b.call::<api_ops::CallAudioWrite>(&capture).await);
            tokio::time::sleep(Duration::from_millis(30)).await;
            let batch = completed(a.call::<api_ops::CallSpeechRead>(&request).await);
            if socket::audible(&batch.frames, t.b.device) {
                break;
            }
        }
    })
    .await
    .expect("authorized speech playback receives the other member");
    let id =
        t.a.endpoint
            .update_egress_destinations(t.space, vec![destination.id], vec![], None)
            .await
            .unwrap();
    let seq = t.ac.wait_accepted(id, common::WAIT).await.unwrap();
    common::eventually(&t.a.endpoint, || async {
        t.a.endpoint.space_info(t.space).await.unwrap().cursor >= seq
    })
    .await;
    assert!(reported(
        &a.call::<api_ops::CallSpeechRead>(&request).await,
        Outcome::PolicyDenied
    ));
    completed(a.call::<api_ops::CallEnd>(&call).await);
    a.close().await;
    b.close().await;
    t.close().await;
}

/// The guide's CLI on one side and an agent at the local API on the other (§6.14, §17.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_and_agent_exchange_audio() {
    let program = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-cli", "rtk"))
        .await
        .unwrap();
    let t = Team::new().await;
    t.rights(t.b.principal, false, true).await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let cli = async |command: &str, file: &str| {
        let output = tokio::process::Command::new(&program)
            .current_dir(a.directory.path())
            .env("RTK_API_SOCKET", a.directory.path().join("api.sock"))
            .env("RTK_API_TOKEN", a.authorization.as_str())
            .args(["--json", "call", command, "--args", file])
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(output.status.success(), "{command}: {output:?}");
        let response: Response<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
        completed(response)
    };
    let write = |name: &str, body: serde_json::Value| {
        std::fs::write(a.directory.path().join(name), body.to_string()).unwrap();
    };
    write(
        "start.json",
        serde_json::json!({
            "space": t.space, "thread": t.thread, "hidden_speaking": true
        }),
    );
    let started: CallStarted = serde_json::from_value(cli("start", "@start.json").await).unwrap();
    let announcement = started.call.announcement;
    common::eventually(&t.b.endpoint, || async {
        t.b.endpoint.call_session(announcement).await.is_ok()
    })
    .await;
    let request = CallRequest { announcement };
    write("call.json", serde_json::json!(request));
    let joined: CallView = serde_json::from_value(cli("join", "@call.json").await).unwrap();
    assert_eq!(joined.assurance, rtk_types::EvidenceStatus::Unreviewed);
    completed(b.call::<api_ops::CallJoin>(&request).await);
    let capture = CallAudioInput {
        announcement,
        samples: tone().repeat(2),
    };
    write("capture.json", serde_json::json!(capture));
    tokio::time::timeout(Duration::from_secs(45), async {
        let mut at_cli = false;
        let mut at_agent = false;
        while !(at_cli && at_agent) {
            let queued = cli("audio-write", "@capture.json").await;
            assert_eq!(queued["voice"]["state"], "sending");
            completed(b.call::<api_ops::CallAudioWrite>(&capture).await);
            let played: CallAudioBatch =
                serde_json::from_value(cli("audio-read", "@call.json").await).unwrap();
            at_cli |= socket::audible(&played.frames, t.b.device);
            let heard = completed(b.call::<api_ops::CallAudioRead>(&request).await);
            at_agent |= socket::audible(&heard.frames, t.a.device);
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .expect("each side hears the other device");
    cli("end", "@call.json").await;
    a.close().await;
    b.close().await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn joins_refuse_a_cap_above_the_receivers_measured_bandwidth() {
    let t = Team::new().await;
    t.rights(t.b.principal, false, true).await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::with_bandwidth(&t.b, t.bc.clone(), &t.pki, 80000).await;
    let request = call_of(&a, &t, true).await;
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
    let request = call_of(&a, &t, true).await;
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
            let seen = completed(b.call::<api_ops::CallMediaStatus>(&request).await)
                .call
                .recorders;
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

/// Wait until `socket`'s media is on the call's current epoch keys, then discard what any of
/// `sockets` had already decoded, so that audio heard afterwards was sent under those keys.
async fn on_current_keys(request: &CallRequest, socket: &Socket, sockets: &[&Socket]) {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let status = completed(socket.call::<api_ops::CallMediaStatus>(request).await);
            if status.connected && status.held.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("media follows the new epoch");
    tokio::time::sleep(Duration::from_millis(500)).await;
    for socket in sockets {
        completed(socket.call::<api_ops::CallAudioRead>(request).await);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn call_rights_and_the_speaking_policy_are_enforced_through_the_api() {
    let t = Team::new().await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let start = start_request(&t, true);
    // Membership alone grants neither right.
    assert!(reported(
        &b.call::<api_ops::CallStart>(&start).await,
        Outcome::PolicyDenied
    ));
    // A visible call cannot be started while the space policy is hidden.
    assert!(reported(
        &a.call::<api_ops::CallStart>(&CallStartRequest {
            hidden_speaking: Some(false),
            ..start.clone()
        })
        .await,
        Outcome::PolicyDenied
    ));
    // Nobody chose anything, so who speaks stays hidden from the forwarder.
    let request = call_of(&a, &t, None).await;
    let unasked = completed(a.call::<api_ops::CallMediaStatus>(&request).await);
    assert!(unasked.call.hidden_speaking);
    assert!(reported(
        &b.call::<api_ops::CallJoin>(&request).await,
        Outcome::PolicyDenied
    ));
    t.rights(t.b.principal, false, true).await;
    completed(a.call::<api_ops::CallJoin>(&request).await);
    completed(b.call::<api_ops::CallJoin>(&request).await);

    let picture = |call: &CallRequest| CallVideoInput {
        announcement: call.announcement,
        pixels: {
            let mut data = vec![128; 345600];
            for row in data[..640 * 360].as_chunks_mut::<640>().0 {
                row[..320].fill(42);
                row[320..].fill(207);
            }
            data
        },
    };
    assert!(reported(
        &a.call::<api_ops::CallVideoWrite>(&picture(&request)).await,
        Outcome::CapabilityAbsent
    ));
    assert!(reported(
        &b.call::<api_ops::CallVideoRead>(&request).await,
        Outcome::CapabilityAbsent
    ));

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
    // A caller may still ask for more than the space does, and one who asks for nothing gets what
    // the space chose.
    let hidden = call_of(&a, &t, true).await;
    let view = completed(a.call::<api_ops::CallMediaStatus>(&hidden).await);
    assert!(view.call.hidden_speaking);
    completed(a.call::<api_ops::CallEnd>(&hidden).await);
    let again = call_of(&a, &t, None).await;
    let view = completed(a.call::<api_ops::CallMediaStatus>(&again).await);
    assert!(view.call.active && !view.call.hidden_speaking);
    completed(a.call::<api_ops::CallJoin>(&again).await);
    completed(b.call::<api_ops::CallJoin>(&again).await);
    let input = picture(&again);
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let _ = a.call::<api_ops::CallVideoWrite>(&input).await;
            tokio::time::sleep(Duration::from_millis(180)).await;
            let pictures = completed(b.call::<api_ops::CallVideoRead>(&again).await);
            if pictures.frames.iter().any(|f| {
                f.sender == t.a.device
                    && f.pixels.len() == 345600
                    && f.pixels[100].abs_diff(42) < 10
                    && f.pixels[600].abs_diff(207) < 10
                    && f.pixels[260000].abs_diff(128) < 10
            }) {
                break;
            }
        }
    })
    .await
    .expect("a complete picture crosses the forwarder");
    let stopped = completed(
        a.call::<api_ops::CallVideoWrite>(&CallVideoInput {
            announcement: again.announcement,
            pixels: vec![],
        })
        .await,
    );
    assert_eq!(stopped.voice, CallVoice::Sending);
    assert!(hears(&a, &b, &again, t.a.device).await);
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
    common::eventually(&t.a.endpoint, || async {
        t.a.endpoint
            .call_session(request.announcement)
            .await
            .unwrap()
            .call
            .participants()
            .len()
            == 2
    })
    .await;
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
async fn a_restarted_daemon_ends_the_call_it_can_no_longer_serve() {
    let t = Team::new().await;
    let first = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let request = call_of(&first, &t, true).await;
    completed(first.call::<api_ops::CallJoin>(&request).await);
    // The daemon goes away with its children; the sequenced state still names this device
    // as a participant of a call whose forwarder it ran.
    first.crash().await;
    let session = || async {
        t.b.endpoint
            .call_session(request.announcement)
            .await
            .unwrap()
    };
    assert!(
        session()
            .await
            .call
            .participants()
            .contains_key(&t.a.device)
    );
    // Its successor settles that by itself: nobody uses calls on it. Bob can hear of the end before
    // the starter hears that its own message was accepted.
    let second = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    for member in [&t.b, &t.a] {
        common::eventually(&member.endpoint, || async {
            let session = member.endpoint.call_session(request.announcement).await;
            !session.unwrap().call.is_active()
        })
        .await;
    }
    // And whoever does use calls finds the space free.
    call_of(&second, &t, true).await;
    second.close().await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_epoch_change_reaches_every_live_media_process() {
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
    let c = t.admit(15003, &[]).await;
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
    on_current_keys(&request, &a, &[]).await;
    on_current_keys(&request, &b, &[&a, &b]).await;
    assert!(hears(&a, &b, &request, t.a.device).await);
    assert!(hears(&b, &a, &request, t.b.device).await);
    // The device admitted during the call holds it too: with the right it joins from its own
    // daemon, on the new epoch's keys, and hears and is heard by both.
    t.rights(c.member.principal, false, true).await;
    let newcomer = Socket::start(&c.member, c.client.clone(), &t.pki).await;
    common::eventually(&c.member.endpoint, || async {
        c.member
            .endpoint
            .authority_view(t.space, c.member.principal)
            .await
            .is_ok_and(|view| {
                view.rights
                    .contains(&rtk_policy::Right::new("call:join").unwrap())
            })
    })
    .await;
    completed(newcomer.call::<api_ops::CallJoin>(&request).await);
    on_current_keys(&request, &newcomer, &[]).await;
    assert!(hears(&a, &newcomer, &request, t.a.device).await);
    assert!(hears(&newcomer, &a, &request, c.member.device).await);
    assert!(hears(&b, &newcomer, &request, t.b.device).await);
    completed(a.call::<api_ops::CallEnd>(&request).await);
    newcomer.close().await;
    c.close().await;
    a.close().await;
    b.close().await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_admitted_into_a_space_during_a_call_takes_its_state_and_joins() {
    let t = Team::new().await;
    t.rights(t.b.principal, false, true).await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let request = call_of(&a, &t, true).await;
    completed(a.call::<api_ops::CallJoin>(&request).await);
    completed(b.call::<api_ops::CallJoin>(&request).await);
    // The newcomer is admitted with the call state its Welcome carries, which the anchor its
    // committer sequenced confirms; the other member's human confirms the larger audience, as
    // every admission needs.
    let c = t.admit_unconfirmed(15003, &[]).await;
    t.catch_up_and_confirm().await;
    t.confirmed(&c.member).await;
    t.rights(c.member.principal, false, true).await;
    common::eventually(&c.member.endpoint, || async {
        c.member
            .endpoint
            .authority_view(t.space, c.member.principal)
            .await
            .is_ok_and(|view| {
                view.rights
                    .contains(&rtk_policy::Right::new("call:join").unwrap())
            })
    })
    .await;
    // Its daemon starts, joins the call as the others hold it, and hears and is heard.
    let newcomer = Socket::start(&c.member, c.client.clone(), &t.pki).await;
    completed(newcomer.call::<api_ops::CallJoin>(&request).await);
    assert!(hears(&a, &newcomer, &request, t.a.device).await);
    assert!(hears(&newcomer, &b, &request, c.member.device).await);
    completed(a.call::<api_ops::CallEnd>(&request).await);
    newcomer.close().await;
    c.close().await;
    a.close().await;
    b.close().await;
    t.close().await;
}

/// `space.get` shows how sure a daemon is of the space's state (PRD §7.7). Admitted while the only
/// other member hears nothing, it names the member it has the state from and works; the state is
/// shown confirmed once the other member has answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unconfirmed_state_is_shown_until_another_member_confirms_it() {
    let t = Team::new().await;
    t.gate_b.hold();
    let c = t.admit_unconfirmed(15003, &[]).await;
    let newcomer = Socket::start(&c.member, c.client.clone(), &t.pki).await;
    let get = SpaceRequest { space: t.space };
    let shown = completed(newcomer.call::<api_ops::SpaceGet>(&get).await).confirmation;
    assert!(matches!(
        shown,
        SpaceConfirmation::Unchecked { source, .. } if source == t.a.principal
    ));
    let listed = completed(
        newcomer
            .call::<api_ops::SpaceList>(&PageRequest {
                space: Some(t.space),
                cursor: None,
                limit: 1,
            })
            .await,
    );
    assert_eq!(listed.items[0].confirmation, shown);
    // What `rtk space get` prints.
    let printed = serde_json::to_value(shown).unwrap();
    assert_eq!(printed["state"], "unchecked");
    let send = completed(
        newcomer
            .call::<api_ops::AuthorityGet>(&AuthorityRequest {
                space: t.space,
                principal: c.member.principal,
                operation: Some("send".into()),
                thread: None,
            })
            .await,
    );
    assert!(send.decision.unwrap().allowed);
    t.gate_b.release();
    common::eventually(&c.member.endpoint, || async {
        completed(newcomer.call::<api_ops::SpaceGet>(&get).await).confirmation
            == SpaceConfirmation::Confirmed
    })
    .await;
    newcomer.close().await;
    c.close().await;
    t.close().await;
}

/// A participant's offer that parses but that the forwarder cannot answer: ICE credentials
/// are missing.
async fn poisoned_join(t: &Team, who: &fixture::Guest, message: rtk_types::MessageRef) {
    let rtk_sdk::calls::CallCommand::Join {
        announcement,
        epoch,
        stream,
        offer,
    } = t.join_command(&who.member, message).await
    else {
        unreachable!()
    };
    let stripped: String = offer
        .as_str()
        .lines()
        .filter(|line| !line.starts_with("a=ice-"))
        .map(|line| format!("{line}\r\n"))
        .collect();
    assert_ne!(stripped, offer.as_str());
    let command = rtk_sdk::calls::CallCommand::Join {
        announcement,
        epoch,
        stream,
        offer: rtk_calls::signaling::Sdp::new(stripped).unwrap(),
    };
    t.command(&who.member, &who.client, command).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_refused_offer_does_not_hold_back_the_owners_epoch_update() {
    let t = Team::new().await;
    t.rights(t.b.principal, false, true).await;
    let c = t.admit(15003, &[]).await;
    t.rights(c.member.principal, false, true).await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let request = call_of(&a, &t, true).await;
    // The third member's device is admitted to the call with an offer the owner's forwarder
    // refuses, before the owner's own offer: the refusal sits between the two in the order the
    // forwarder works through them (by device).
    assert!(t.b.device < c.member.device && c.member.device < t.a.device);
    common::eventually(&c.member.endpoint, || async {
        let view = c
            .member
            .endpoint
            .authority_view(t.space, c.member.principal)
            .await;
        view.is_ok_and(|view| {
            view.rights
                .contains(&rtk_policy::Right::new("call:join").unwrap())
        }) && c
            .member
            .endpoint
            .call_session(request.announcement)
            .await
            .is_ok()
    })
    .await;
    poisoned_join(&t, &c, request.announcement).await;
    completed(a.call::<api_ops::CallJoin>(&request).await);
    completed(b.call::<api_ops::CallJoin>(&request).await);
    // The owner still answers the others, and reports the refusal on the call.
    assert!(hears(&a, &b, &request, t.a.device).await);
    assert!(hears(&b, &a, &request, t.b.device).await);
    let status = completed(a.call::<api_ops::CallMediaStatus>(&request).await);
    assert_eq!(status.held, Some(Outcome::Malformed));
    let epoch =
        t.a.endpoint
            .call_session(request.announcement)
            .await
            .unwrap()
            .call
            .epoch();
    // A real MLS epoch change while that offer stands. Both live media processes must take the
    // new keys: B only decrypts the new epoch, so A is heard only if A sends under it.
    let d = t.admit(15004, &[&c]).await;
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
    // B is on the new keys once nothing is held for it; A reports the refusal for as long as it
    // stands, so A's keys are shown by what B hears.
    on_current_keys(&request, &b, &[&a, &b]).await;
    assert!(hears(&a, &b, &request, t.a.device).await);
    assert!(hears(&b, &a, &request, t.b.device).await);
    let status = completed(a.call::<api_ops::CallMediaStatus>(&request).await);
    assert!(status.connected);
    assert_eq!(status.held, Some(Outcome::Malformed));
    let status = completed(b.call::<api_ops::CallMediaStatus>(&request).await);
    assert!(status.held.is_none());
    completed(a.call::<api_ops::CallEnd>(&request).await);
    d.close().await;
    c.close().await;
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
    first.crash().await;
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
        "[calls]\nbind_ip=\"127.0.0.1\"\nmeasured_downlink_bps=160000\ncomponent_directory=\"/nonexistent/rtk\"\n".into()
    })
    .await;
    let reply = a.call::<api_ops::CallStart>(&start_request(&t, true)).await;
    assert!(
        matches!(&reply.reply, Reply::Reported { outcome: Outcome::TargetUnavailable, reason: Some(reason), .. } if reason.contains("not installed")),
        "{reply:?}"
    );
    // Nothing was announced: the space has no call.
    assert!(t.a.endpoint.call_sessions().await.unwrap().is_empty());
    a.close().await;
    t.close().await;
}

/// PRD §6.14: somebody other than the starter runs the forwarder. The starter's daemon starts none
/// of its own then, and the call ends when that forwarder does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_runs_on_somebody_elses_forwarder_and_ends_with_it() {
    let program =
        tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-calls", "rtk-forwarder"))
            .await
            .unwrap();
    let mut service = forwarder::Service::start(&program, None);
    let access = service.grant("alice");
    let t = Team::new().await;
    t.rights(t.b.principal, true, true).await;
    let calls = |access: std::path::PathBuf| {
        move |components: &std::path::Path| {
            format!(
                "[calls]\nbind_ip=\"127.0.0.1\"\nmeasured_downlink_bps=160000\ncomponent_directory={components:?}\nforwarder_access={access:?}\n"
            )
        }
    };
    let a = Socket::provisioned(&t.a, t.ac.clone(), &t.pki, calls(access)).await;
    // B's operator named a file that is not there: B starts nothing, and joins all the same.
    let nowhere = service.directory.path().join("nobody.access");
    let b = Socket::provisioned(&t.b, t.bc.clone(), &t.pki, calls(nowhere)).await;
    let refused = b.call::<api_ops::CallStart>(&start_request(&t, true)).await;
    assert!(reported(&refused, Outcome::TargetUnavailable));

    let request = call_of(&a, &t, true).await;
    // B reads who will see its device connect, and joins only then.
    let page = PageRequest {
        space: Some(request.announcement.space),
        ..Default::default()
    };
    let calls = completed(b.call::<api_ops::CallList>(&page).await);
    let operators: Vec<_> = calls.items.iter().map(|call| &call.forwarded_by).collect();
    assert_eq!(operators, [&Some(forwarder::OPERATOR.to_owned())]);
    assert!(
        calls.items[0]
            .forwarder_logging
            .as_ref()
            .unwrap()
            .contains("keeps no packet metadata")
    );
    assert!(
        calls.items[0]
            .forwarder_logging
            .as_ref()
            .unwrap()
            .contains("video stream sizes and times")
    );
    completed(a.call::<api_ops::CallJoin>(&request).await);
    completed(b.call::<api_ops::CallJoin>(&request).await);
    assert!(hears(&a, &b, &request, t.a.device).await);
    assert!(hears(&b, &a, &request, t.b.device).await);

    // Revocation alone ends forwarding, even with the service still listening.
    service.command("revoke", "alice").unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let ended = async |socket: &Socket| {
                let status = socket.call::<api_ops::CallMediaStatus>(&request).await;
                !completed(status).call.active
            };
            if ended(&a).await && ended(&b).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the call ends for everybody when its forwarder is gone");
    service.end();
    a.close().await;
    b.close().await;
    t.close().await;
}

/// The access to `access`'s forwarder over a line on which each of its answers takes a second.
async fn far_away(access: &std::path::Path) -> std::path::PathBuf {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let line = std::fs::read_to_string(access).unwrap();
    let address = line.split_whitespace().nth(1).unwrap().to_owned();
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let here = relay.local_addr().unwrap().to_string();
    let path = access.with_file_name("far.access");
    let mut file = rtk_crypto::private_fs::create(&path).unwrap();
    std::io::Write::write_all(&mut file, line.replace(&address, &here).as_bytes()).unwrap();
    tokio::spawn(async move {
        while let Ok((near, _)) = relay.accept().await {
            // A forwarder that does not listen yet closes the line.
            let Ok(far) = tokio::net::TcpStream::connect(&address).await else {
                continue;
            };
            let ((mut asks, mut hears), (mut answers, mut takes)) =
                (near.into_split(), far.into_split());
            tokio::spawn(async move { tokio::io::copy(&mut asks, &mut takes).await });
            tokio::spawn(async move {
                let mut bytes = vec![0; 65_536];
                while let Ok(read @ 1..) = answers.read(&mut bytes).await {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if hears.write_all(&bytes[..read]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    path
}

/// The sequencer accepts a call while its starter's daemon still waits for a word of a forwarder
/// far away. The call goes on, and is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_accepted_while_its_forwarder_is_slow_to_answer_goes_on() {
    let program =
        tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-calls", "rtk-forwarder"))
            .await
            .unwrap();
    let service = forwarder::Service::start(&program, None);
    let access = far_away(&service.grant("alice")).await;
    let t = Team::new().await;
    t.rights(t.b.principal, false, true).await;
    let a = Socket::provisioned(&t.a, t.ac.clone(), &t.pki, |components| {
        format!(
            "[calls]\nbind_ip=\"127.0.0.1\"\nmeasured_downlink_bps=160000\ncomponent_directory={components:?}\nforwarder_access={access:?}\n"
        )
    })
    .await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let (request, ()) = tokio::join!(call_of(&a, &t, true), async {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let page = PageRequest {
            space: Some(t.space),
            ..Default::default()
        };
        completed(
            tokio::time::timeout(
                Duration::from_millis(750),
                a.call::<api_ops::CallList>(&page),
            )
            .await
            .expect("discovery is independent of the forwarder"),
        );
    });
    completed(a.call::<api_ops::CallJoin>(&request).await);
    completed(b.call::<api_ops::CallJoin>(&request).await);
    assert!(hears(&a, &b, &request, t.a.device).await);
    completed(a.call::<api_ops::CallEnd>(&request).await);
    a.close().await;
    b.close().await;
    t.close().await;
}

/// The members send to the address that a call names, so a forwarder cannot name any it likes.
#[cfg(any(target_os = "linux", windows))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forwarder_cannot_send_the_members_to_another_address() {
    let program =
        tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-calls", "rtk-forwarder"))
            .await
            .unwrap();
    let (_service, access) = forwarder::Service::elsewhere(&program);
    let t = Team::new().await;
    let a = Socket::provisioned(&t.a, t.ac.clone(), &t.pki, |components| {
        format!(
            "[calls]\nbind_ip=\"127.0.0.1\"\nmeasured_downlink_bps=160000\ncomponent_directory={components:?}\nforwarder_access={access:?}\n"
        )
    })
    .await;
    // Until it listens it is unavailable; then it answers with an address of its own choice.
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let refused = a.call::<api_ops::CallStart>(&start_request(&t, true)).await;
            if reported(&refused, Outcome::Malformed) {
                break;
            }
            assert!(reported(&refused, Outcome::TargetUnavailable));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the start is refused for the address");
    a.close().await;
    t.close().await;
}

/// An acceptance on the other side of a silent connection is not a
/// successful withdrawal, even if the caller's deadline has passed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_start_answer_reports_uncertainty_and_ends_a_late_call() {
    let t = Team::new().await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    t.gate.hold();
    let answer = a.call::<api_ops::CallStart>(&start_request(&t, true)).await;
    assert!(
        reported(&answer, Outcome::OutcomeUnknown { reason: None }),
        "{answer:?}"
    );
    let calls = t.b.endpoint.call_sessions().await.unwrap();
    let announcement = calls
        .into_iter()
        .find(|(space, _)| *space == t.space)
        .unwrap()
        .1
        .unwrap()
        .announcement;
    // Lose the broker session too. The stored log must settle the
    // outstanding start after reconnect without sending it a second time.
    t._broker.cut();
    t.gate.release();
    common::eventually(&t.b.endpoint, || async {
        t.b.endpoint
            .call_session(announcement)
            .await
            .is_ok_and(|s| !s.call.is_active())
    })
    .await;
    a.close().await;
    t.close().await;
}
