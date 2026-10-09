#![cfg(all(unix, feature = "test-support"))]
mod common;
use common::CallFixture;
use rtk_calls::{ipc::*, machine::SpeakingMode, media::Voice};
use rtk_ipc::{AuthenticatedUnixStream, PeerAuthorization, UnixIpcListener};
use std::{
    os::unix::fs::MetadataExt,
    process::{Child, Command as Process, Stdio},
    time::Duration,
};

struct ChildProcess {
    child: Child,
    stream: Option<AuthenticatedUnixStream>,
    _directory: tempfile::TempDir,
}
impl ChildProcess {
    async fn start(binary: &str, seed: u64) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("control.sock");
        let bootstrap = Bootstrap::generate(&mut rtk_crypto::SeededRng::from_u64(seed)).unwrap();
        let (registry, _) = bootstrap.registry().unwrap();
        let listener = UnixIpcListener::bind(&path, PeerAuthorization::for_current_user(registry))
            .await
            .unwrap();
        let uid = std::fs::metadata(directory.path()).unwrap().uid();
        let child = Process::new(binary)
            .args(["--media-test", path.to_str().unwrap(), &uid.to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut result = Self {
            child,
            stream: None,
            _directory: directory,
        };
        bootstrap
            .write_to(&mut result.child.stdin.take().unwrap())
            .unwrap();
        let stream = tokio::time::timeout(Duration::from_secs(10), async {
            listener
                .accept()
                .await
                .unwrap()
                .authenticate()
                .await
                .unwrap()
        })
        .await
        .unwrap();
        result.stream = Some(stream);
        result
    }
    async fn request(&mut self, command: Command) -> Response {
        let stream = self.stream.as_mut().unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            send_command(stream, &command).await.unwrap();
            Response::decode(&stream.recv().await.unwrap()).unwrap()
        })
        .await
        .unwrap()
    }
    async fn control(&mut self, command: Control) -> Response {
        self.request(Command::Control(command)).await
    }
    async fn stats(&mut self) -> Stats {
        match self.control(Control::Stats).await {
            Response::Stats(stats) => stats,
            Response::Refused { reason, .. } => panic!("{reason}"),
            _ => panic!("stats response"),
        }
    }
    async fn stop(&mut self) {
        assert!(matches!(self.control(Control::Stop).await, Response::Ack));
        assert!(self.child.wait().unwrap().success());
        self.stream = None;
    }
}
impl Drop for ChildProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn connect_media(
    fixture: &mut CallFixture,
    forwarder: &mut ChildProcess,
    address: std::net::SocketAddr,
    index: usize,
    seed: u64,
) -> ChildProcess {
    let mut child = ChildProcess::start(env!("CARGO_BIN_EXE_rtk-calls-media"), seed).await;
    assert!(matches!(
        child
            .request(Command::InstallEpoch(fixture.keys(index)))
            .await,
        Response::Ack
    ));
    let offer = match child
        .control(Control::StartMedia {
            bind: "127.0.0.1:0".parse().unwrap(),
            forwarder: address,
            cap: fixture.call.cap(),
            mode: fixture.call.mode(),
        })
        .await
    {
        Response::Ready {
            offer: Some(offer), ..
        } => offer,
        Response::Refused { reason, .. } => panic!("{reason}"),
        _ => panic!("media ready"),
    };
    let answer = match forwarder
        .control(Control::Join {
            call: fixture.call.clone(),
            device: fixture.devices[index].certificate.device,
            offer,
        })
        .await
    {
        Response::Answer(answer) => answer,
        Response::Refused { reason, .. } => panic!("{reason}"),
        _ => panic!("SDP answer"),
    };
    assert!(matches!(
        child.control(Control::AcceptAnswer { sdp: answer }).await,
        Response::Ack
    ));
    child
}

/// B4 audio evidence through the production PCM protocol, two actual media processes
/// and the keyless forwarder. The reference signal is calculated independently here.
#[tokio::test(flavor = "current_thread")]
async fn known_waveform_crosses_two_media_processes_as_opus() {
    use rtk_calls::audio::{PcmFrame, SAMPLES_PER_FRAME};
    let mut fixture = CallFixture::new();
    let mut forwarder = ChildProcess::start(env!("CARGO_BIN_EXE_rtk-forwarder"), 390).await;
    let address = match forwarder
        .control(Control::StartForwarder {
            bind: "127.0.0.1:0".parse().unwrap(),
            call: fixture.call.clone(),
        })
        .await
    {
        Response::Ready { local, .. } => local,
        _ => panic!("forwarder ready"),
    };
    let mut media = Vec::new();
    for i in 0..2 {
        media.push(connect_media(&mut fixture, &mut forwarder, address, i, 391 + i as u64).await);
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if media[0].stats().await.connected && media[1].stats().await.connected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let sender = fixture.devices[0].certificate.device;
    let signal: Vec<i16> = (0..SAMPLES_PER_FRAME)
        .map(|i| {
            let phase = std::f64::consts::TAU * i as f64 / 240.0;
            (10_000.0 * phase.sin() + 4_000.0 * (3.0 * phase).sin()) as i16
        })
        .collect();
    media[1].control(Control::ReadAudio).await;
    for _ in 0..40 {
        assert!(matches!(
            media[0]
                .request(Command::Audio(PcmFrame::new(signal.clone()).unwrap()))
                .await,
            Response::Ack
        ));
    }
    let mut decoded = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let Response::Audio(frames) = media[1].control(Control::ReadAudio).await else {
                panic!("decoded audio");
            };
            for frame in frames {
                assert_eq!(frame.sender, sender);
                assert_eq!(frame.pcm.samples().len(), 960);
                let energy: f64 = frame
                    .pcm
                    .samples()
                    .iter()
                    .map(|s| f64::from(*s).powi(2))
                    .sum();
                if energy / 960.0 > 1_000_000.0 {
                    decoded.extend_from_slice(frame.pcm.samples());
                }
            }
            if decoded.len() >= 25 * 960 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .unwrap();
    // Ignore startup filter convergence and allow Opus algorithmic delay (a phase
    // shift within this 200 Hz signal's 240-sample period). Silence/noise cannot pass.
    let decoded = &decoded[5 * 960..];
    let best = (0..240)
        .map(|delay| {
            let (mut cross, mut expected_energy, mut actual_energy) = (0.0, 0.0, 0.0);
            for (i, &actual) in decoded.iter().enumerate() {
                let expected = f64::from(signal[(i + delay) % signal.len()]);
                let actual = f64::from(actual);
                cross += expected * actual;
                expected_energy += expected * expected;
                actual_energy += actual * actual;
            }
            cross / (expected_energy * actual_energy).sqrt()
        })
        .fold(-1.0_f64, f64::max);
    assert!(best > 0.95, "decoded waveform correlation {best}");
    assert!(forwarder.stats().await.forwarded >= 25);
    // Muting is a production operation, and the peer still gets clocked silence.
    assert!(matches!(
        media[0].control(Control::SetMuted(true)).await,
        Response::Ack
    ));
    let stale = fixture.call.clone();
    let change = fixture
        .call
        .set_speaking_mode(
            rtk_calls::BuildGate::for_test(),
            rtk_calls::machine::Authority {
                device: sender,
                start: true,
                join: true,
                administer: true,
            },
            SpeakingMode::Visible,
        )
        .unwrap();
    assert!(change.disconnect.contains(&sender));
    assert!(matches!(
        forwarder
            .control(Control::SyncCall(fixture.call.clone()))
            .await,
        Response::Ack
    ));
    assert!(!forwarder.stats().await.connected);
    assert!(matches!(
        forwarder.control(Control::SyncCall(stale)).await,
        Response::Refused {
            outcome: rtk_types::Outcome::PolicyDenied,
            ..
        }
    ));
    for child in &mut media {
        child.stop().await;
    }
    media.clear();
    // Fulfill the mode-change effects through actual replacement processes and
    // new stream reservations, then prove audible media reaches the peer again.
    for i in 0..2 {
        fixture
            .call
            .join(
                rtk_calls::BuildGate::for_test(),
                rtk_calls::machine::Authority {
                    device: fixture.devices[i].certificate.device,
                    start: true,
                    join: true,
                    administer: false,
                },
                rtk_calls::machine::SendProfile::HIDDEN_AUDIO,
            )
            .unwrap();
        media.push(connect_media(&mut fixture, &mut forwarder, address, i, 501 + i as u64).await);
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if media[0].stats().await.connected && media[1].stats().await.connected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    for _ in 0..40 {
        assert!(matches!(
            media[0]
                .request(Command::Audio(PcmFrame::new(signal.clone()).unwrap()))
                .await,
            Response::Ack
        ));
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut audible = 0;
        loop {
            let Response::Audio(frames) = media[1].control(Control::ReadAudio).await else {
                panic!("playback after rejoin");
            };
            for frame in frames {
                assert_eq!(frame.sender, sender);
                if frame.pcm.samples().iter().any(|sample| sample.abs() > 500) {
                    audible += 1;
                }
            }
            if audible >= 10 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    for child in &mut media {
        child.stop().await;
    }
    forwarder.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn separate_processes_authenticated_key_handoff_and_forwarding() {
    let mut fixture = CallFixture::new();
    let mut forwarder = ChildProcess::start(env!("CARGO_BIN_EXE_rtk-forwarder"), 90).await;
    let address = match forwarder
        .control(Control::StartForwarder {
            bind: "127.0.0.1:0".parse().unwrap(),
            call: fixture.call.clone(),
        })
        .await
    {
        Response::Ready { local, offer: None } => local,
        _ => panic!("forwarder ready"),
    };
    let mut media = Vec::new();
    for i in 0..3 {
        let mut child =
            ChildProcess::start(env!("CARGO_BIN_EXE_rtk-calls-media"), 91 + i as u64).await;
        assert!(matches!(
            child.request(Command::InstallEpoch(fixture.keys(i))).await,
            Response::Ack
        ));
        let offer = match child
            .control(Control::StartMedia {
                bind: "127.0.0.1:0".parse().unwrap(),
                forwarder: address,
                cap: 3,
                mode: SpeakingMode::Hidden,
            })
            .await
        {
            Response::Ready {
                offer: Some(offer), ..
            } => offer,
            Response::Refused { reason, .. } => panic!("{reason}"),
            _ => panic!("media ready"),
        };
        let answer = match forwarder
            .control(Control::Join {
                call: fixture.call.clone(),
                device: fixture.devices[i].certificate.device,
                offer,
            })
            .await
        {
            Response::Answer(answer) => answer,
            Response::Refused { reason, .. } => panic!("{reason}"),
            _ => panic!("SDP answer"),
        };
        assert!(matches!(
            child.control(Control::AcceptAnswer { sdp: answer }).await,
            Response::Ack
        ));
        assert!(matches!(
            child
                .control(Control::SetVoice(if i == 0 {
                    Voice::Speaking
                } else {
                    Voice::Silent
                }))
                .await,
            Response::Ack
        ));
        media.push(child);
    }
    // Observe the actual process condition under a deadline; time alone is not success.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let mut ready = true;
            for child in &mut media {
                let stats = child.stats().await;
                ready &= stats.connected
                    && stats.received.len() == 2
                    && stats.received.values().all(|n| *n >= 10);
            }
            if ready {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(forwarder.stats().await.forwarded >= 30);
    let mut before = Vec::new();
    for child in &mut media {
        before.push(child.stats().await.received);
    }
    fixture.rotate();
    for (i, child) in media.iter_mut().enumerate() {
        assert!(matches!(
            child.request(Command::InstallEpoch(fixture.keys(i))).await,
            Response::Ack
        ));
        assert!(matches!(
            child.request(Command::InstallEpoch(fixture.keys(i))).await,
            Response::Refused {
                outcome: rtk_types::Outcome::EpochStale,
                ..
            }
        ));
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let mut advanced = true;
            for (i, child) in media.iter_mut().enumerate() {
                let stats = child.stats().await;
                advanced &= before[i].iter().all(|(id, n)| {
                    stats
                        .received
                        .get(id)
                        .is_some_and(|current| *current >= n + 5)
                });
            }
            if advanced {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    for child in &mut media {
        child.stop().await;
    }
    forwarder.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn unauthenticated_peer_cannot_receive_epoch_keys() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("keys.sock");
    let bootstrap = Bootstrap::generate(&mut rtk_crypto::SeededRng::from_u64(1)).unwrap();
    let (registry, _) = bootstrap.registry().unwrap();
    let listener = UnixIpcListener::bind(&path, PeerAuthorization::for_current_user(registry))
        .await
        .unwrap();
    let wrong = rtk_ipc::TokenRegistry::new()
        .mint(&mut rtk_crypto::SeededRng::from_u64(2))
        .unwrap();
    let (client, server) = tokio::join!(rtk_ipc::connect_unix(&path, &wrong), async {
        listener.accept().await.unwrap().authenticate().await
    });
    assert!(client.is_err());
    assert!(server.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn daemon_loss_terminates_child_and_forwarder_rejects_key_opcode() {
    let mut child = ChildProcess::start(env!("CARGO_BIN_EXE_rtk-calls-media"), 101).await;
    child.stream.take();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(status) = child.child.try_wait().unwrap() {
                assert!(!status.success());
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let mut fixture = CallFixture::new();
    let mut child = ChildProcess::start(env!("CARGO_BIN_EXE_rtk-forwarder"), 102).await;
    let stream = child.stream.as_mut().unwrap();
    send_command(stream, &Command::InstallEpoch(fixture.keys(0)))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(3), stream.recv())
            .await
            .unwrap()
            .is_err()
    );
    assert!(!child.child.wait().unwrap().success());
}

proptest::proptest! {
    #[test]
    fn ipc_parsers_never_panic(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(),0..8192)) {
        let _=Command::decode(&bytes);let _=Response::decode(&bytes);
    }
}
