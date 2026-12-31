#![cfg(feature = "test-support")]
mod common;
use common::CallFixture;
use rtk_calls::{ipc::*, machine::SpeakingMode, media::Voice};
use rtk_ipc::{AuthenticatedStream, IpcListener, PeerAuthorization};
use std::{
    process::{Child, Command as Process, Stdio},
    time::Duration,
};

struct ChildProcess {
    child: Child,
    stream: Option<AuthenticatedStream>,
    _directory: tempfile::TempDir,
}
impl ChildProcess {
    async fn start(binary: &str, seed: u64) -> Self {
        Self::start_with_failpoints(binary, seed, "").await
    }
    async fn start_with_failpoints(binary: &str, seed: u64, failpoints: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("control.sock");
        let bootstrap = Bootstrap::generate(&mut rtk_crypto::SeededRng::from_u64(seed)).unwrap();
        let (registry, _) = bootstrap.registry().unwrap();
        let listener = IpcListener::bind(&path, PeerAuthorization::for_current_user(registry))
            .await
            .unwrap();
        let uid = rtk_ipc::current_user_id();
        let child = Process::new(binary)
            .env("RTK_FAILPOINTS", failpoints)
            .args(["--control", path.to_str().unwrap(), &uid.to_string()])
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
        self.request_with_timeout(command, Duration::from_secs(3))
            .await
    }
    async fn request_with_timeout(&mut self, command: Command, limit: Duration) -> Response {
        let stream = self.stream.as_mut().unwrap();
        tokio::time::timeout(limit, async {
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

#[tokio::test(flavor = "current_thread")]
async fn forwarder_refuses_recording_before_any_sink_is_created() {
    let fixture = CallFixture::new();
    let mut forwarder = ChildProcess::start(env!("CARGO_BIN_EXE_rtk-forwarder"), 618).await;
    assert!(matches!(
        forwarder
            .control(Control::StartForwarder {
                bind: "127.0.0.1:0".parse().unwrap(),
                call: (&fixture.call).into()
            })
            .await,
        Response::Ready { .. }
    ));
    let directory = tempfile::tempdir().unwrap();
    let sink = directory.path().join("must-not-exist");
    assert!(matches!(
        forwarder
            .control(Control::StartRecording {
                directory: sink.clone()
            })
            .await,
        Response::Refused {
            outcome: rtk_types::Outcome::PolicyDenied,
            ..
        }
    ));
    assert!(!sink.exists());
    forwarder.stop().await;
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
            call: (&fixture.call).into(),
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
    let (mut forwarder, address) = start_forwarder(&fixture, 390, "").await;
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
    // Only the listener learned the moderator's mute. The sender keeps talking.
    assert!(matches!(
        media[0].control(Control::SetVoice(Voice::Speaking)).await,
        Response::Ack
    ));
    assert!(matches!(
        media[1]
            .control(Control::MuteSources([sender].into()))
            .await,
        Response::Ack
    ));
    let before = forwarder.stats().await.forwarded;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(forwarder.stats().await.forwarded > before);
    assert!(
        matches!(media[1].control(Control::ReadAudio).await, Response::Audio(frames) if frames.is_empty())
    );
    assert!(matches!(
        media[1]
            .control(Control::MuteSources(Default::default()))
            .await,
        Response::Ack
    ));
    // Muting is a production operation, and the peer still gets clocked silence.
    assert!(matches!(
        media[0].control(Control::SetMuted(true)).await,
        Response::Ack
    ));
    // Keep a tone present even once the originally queued waveform would have
    // run out. Discard queued playback and allow for packets in flight and Opus decay.
    assert!(matches!(
        media[0].control(Control::SetVoice(Voice::Speaking)).await,
        Response::Ack
    ));
    media[1].control(Control::ReadAudio).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut last = None;
        let mut quiet = 0;
        loop {
            let Response::Audio(frames) = media[1].control(Control::ReadAudio).await else {
                panic!("muted playback");
            };
            for frame in frames {
                assert_eq!(frame.sender, sender);
                let silent = frame.pcm.samples().iter().all(|s| s.unsigned_abs() < 100);
                if !silent || last.is_some_and(|t| frame.timestamp != t + 960) {
                    quiet = 0;
                }
                last = Some(frame.timestamp);
                if silent {
                    quiet += 1;
                    if quiet == 5 {
                        return;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("five consecutive silent frames at 20 ms intervals");
    assert!(matches!(
        media[0].control(Control::SetMuted(false)).await,
        Response::Ack
    ));
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let Response::Audio(frames) = media[1].control(Control::ReadAudio).await else {
                panic!("unmuted playback");
            };
            if frames.iter().any(|frame| {
                frame.sender == sender && frame.pcm.samples().iter().any(|s| s.unsigned_abs() > 500)
            }) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the same source is audible again after unmuting");
    let stale = fixture.call.clone();
    let change = fixture
        .call
        .set_speaking_mode(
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
            .control(Control::SyncCall((&fixture.call).into()))
            .await,
        Response::Ack
    ));
    assert!(!forwarder.stats().await.connected);
    assert!(matches!(
        forwarder.control(Control::SyncCall((&stale).into())).await,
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

async fn start_forwarder(
    fixture: &CallFixture,
    seed: u64,
    failpoints: &str,
) -> (ChildProcess, std::net::SocketAddr) {
    let mut forwarder =
        ChildProcess::start_with_failpoints(env!("CARGO_BIN_EXE_rtk-forwarder"), seed, failpoints)
            .await;
    let address = match forwarder
        .control(Control::StartForwarder {
            bind: "127.0.0.1:0".parse().unwrap(),
            call: (&fixture.call).into(),
        })
        .await
    {
        Response::Ready { local, offer: None } => local,
        _ => panic!("forwarder ready"),
    };
    (forwarder, address)
}

async fn connected_pair(
    fixture: &mut CallFixture,
    seed: u64,
    failpoints: &str,
) -> (ChildProcess, Vec<ChildProcess>) {
    let (mut forwarder, address) = start_forwarder(fixture, seed, failpoints).await;
    let mut media = Vec::new();
    for i in 0..2 {
        media.push(connect_media(fixture, &mut forwarder, address, i, seed + 1 + i as u64).await);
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
    (forwarder, media)
}

/// §6.14 recording happens only at a member's media process. It writes the plaintext of
/// every stream, its own included, to a private directory; the forwarder cannot.
#[tokio::test(flavor = "current_thread")]
async fn media_process_records_every_stream_privately() {
    use rtk_calls::audio::{PcmFrame, SAMPLES_PER_FRAME};
    const RECORD: usize = 8 + SAMPLES_PER_FRAME * 2;
    let mut fixture = CallFixture::new();
    let (mut forwarder, mut media) = connected_pair(&mut fixture, 700, "").await;
    let directory = rtk_testkit::private_tempdir().unwrap();
    let sink = directory.path().join("recording");
    assert!(matches!(
        media[1]
            .control(Control::StartRecording {
                directory: sink.clone()
            })
            .await,
        Response::Ack
    ));
    assert!(matches!(
        media[1]
            .control(Control::StartRecording {
                directory: directory.path().join("second")
            })
            .await,
        Response::Refused {
            outcome: rtk_types::Outcome::PolicyDenied,
            ..
        }
    ));
    let signal: Vec<i16> = (0..SAMPLES_PER_FRAME)
        .map(|i| (10_000.0 * (std::f64::consts::TAU * i as f64 / 240.0).sin()) as i16)
        .collect();
    for _ in 0..40 {
        assert!(matches!(
            media[0]
                .request(Command::Audio(PcmFrame::new(signal.clone()).unwrap()))
                .await,
            Response::Ack
        ));
    }
    let frames = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let Response::Recording { frames } = media[1].control(Control::RecordingStatus).await
            else {
                panic!("recording status");
            };
            if frames >= 60 {
                break frames;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(frames >= 60);
    #[cfg(unix)]
    let private = |path: &std::path::Path, mode| {
        use std::os::unix::fs::PermissionsExt;
        let permissions = std::fs::metadata(path).unwrap().permissions();
        assert_eq!(permissions.mode() & 0o777, mode);
    };
    #[cfg(unix)]
    private(&sink, 0o700);
    #[cfg(windows)]
    rtk_crypto::private_fs::check_directory(&sink).unwrap();
    let read = |index: usize| {
        let device = fixture.devices[index].certificate.device.to_string();
        let path = sink.join(format!("{}.pcm", device.replace(':', "-")));
        #[cfg(unix)]
        private(&path, 0o600);
        // Opening it checks that nobody else may.
        let mut bytes = Vec::new();
        let mut file = rtk_crypto::private_fs::open(path).unwrap();
        std::io::Read::read_to_end(&mut file, &mut bytes).unwrap();
        bytes
    };
    let (heard, own) = (read(0), read(1));
    assert_eq!((heard.len() % RECORD, own.len() % RECORD), (0, 0));
    // Each record is the RTP timestamp, then the 960 samples as little-endian PCM16.
    let samples = |record: &[u8; RECORD]| -> Vec<i16> {
        record[8..]
            .chunks(2)
            .map(|b| i16::from_le_bytes([b[0], b[1]]))
            .collect()
    };
    let loud = heard
        .as_chunks::<RECORD>()
        .0
        .iter()
        .filter(|record| {
            let energy: f64 = samples(record).iter().map(|s| f64::from(*s).powi(2)).sum();
            energy / SAMPLES_PER_FRAME as f64 > 1_000_000.0
        })
        .count();
    assert!(loud >= 20, "{loud} audible records from the remote sender");
    let silent = own.as_chunks::<RECORD>().0;
    assert!(!silent.is_empty() && silent.iter().all(|r| samples(r).iter().all(|s| *s == 0)));
    for child in &mut media {
        child.stop().await;
    }
    forwarder.stop().await;
}

/// A failed sink is reported as held and never interrupts live playback.
#[tokio::test(flavor = "current_thread")]
async fn failed_recording_sink_is_held_without_stopping_playback() {
    use rtk_calls::audio::{PcmFrame, SAMPLES_PER_FRAME};
    let mut fixture = CallFixture::new();
    let (mut forwarder, address) = start_forwarder(&fixture, 800, "").await;
    let directory = rtk_testkit::private_tempdir().unwrap();
    let sink = directory.path().join("recording");
    let mut listener = connect_media(&mut fixture, &mut forwarder, address, 1, 802).await;
    assert!(matches!(
        listener
            .control(Control::StartRecording {
                directory: sink.clone()
            })
            .await,
        Response::Ack
    ));
    // Occupy the sender's file name before its first frame can arrive. No user can
    // append samples to a directory, even when running with elevated privileges.
    let sender = fixture.devices[0].certificate.device;
    std::fs::create_dir(sink.join(format!("{sender}.pcm").replace(':', "-"))).unwrap();
    assert!(matches!(
        listener.control(Control::RecordingStatus).await,
        Response::Recording { .. }
    ));
    let mut speaker = connect_media(&mut fixture, &mut forwarder, address, 0, 801).await;
    let signal: Vec<i16> = (0..SAMPLES_PER_FRAME)
        .map(|i| (9_000.0 * (std::f64::consts::TAU * i as f64 / 120.0).sin()) as i16)
        .collect();
    tokio::time::timeout(Duration::from_secs(10), async {
        // Hidden-mode silence alone must reach the sink. Send the tone only
        // after failure, so queued audio cannot stand in for live playback.
        loop {
            match listener.control(Control::RecordingStatus).await {
                Response::Refused {
                    outcome: rtk_types::Outcome::Failed,
                    ..
                } => break,
                Response::Recording { .. } => tokio::time::sleep(Duration::from_millis(20)).await,
                _ => panic!("recording status"),
            }
        }
        loop {
            speaker
                .request(Command::Audio(PcmFrame::new(signal.clone()).unwrap()))
                .await;
            if let Response::Audio(frames) = listener.control(Control::ReadAudio).await
                && frames.iter().any(|f| {
                    f.sender == sender && f.pcm.samples().iter().any(|s| s.unsigned_abs() > 500)
                })
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        listener.control(Control::RecordingStatus).await,
        Response::Refused {
            outcome: rtk_types::Outcome::Failed,
            ..
        }
    ));
    speaker.stop().await;
    listener.stop().await;
    forwarder.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn separate_processes_authenticated_key_handoff_and_forwarding() {
    let mut fixture = CallFixture::new();
    let (mut forwarder, address) = start_forwarder(&fixture, 90, "").await;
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
                call: (&fixture.call).into(),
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
    let listener = IpcListener::bind(&path, PeerAuthorization::for_current_user(registry))
        .await
        .unwrap();
    let wrong = rtk_ipc::TokenRegistry::new()
        .mint(&mut rtk_crypto::SeededRng::from_u64(2))
        .unwrap();
    let (client, server) = tokio::join!(rtk_ipc::connect_local(&path, &wrong), async {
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

/// B4-5 wall-clock evidence: an observer at the forwarder must not see the
/// amplified cost of active audio in the sender's departure phase on the call grid.
#[tokio::test(flavor = "current_thread")]
#[cfg_attr(
    windows,
    ignore = "run separately on a quiet Windows host (docs/FOLLOWUPS.md, Calls)"
)]
async fn hidden_packet_timing_does_not_follow_content_dependent_encode_cost() {
    use rtk_calls::media::Forwarder;
    use std::time::Instant;
    use tokio::{
        net::UdpSocket,
        sync::{mpsc, oneshot},
    };

    let mut fixture = CallFixture::new();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let mut child = ChildProcess::start_with_failpoints(
        env!("CARGO_BIN_EXE_rtk-calls-media"),
        610,
        "calls.encode_active=sleep(1)",
    )
    .await;
    assert!(matches!(
        child.request(Command::InstallEpoch(fixture.keys(0))).await,
        Response::Ack
    ));
    let Response::Ready {
        offer: Some(offer), ..
    } = child
        .control(Control::StartMedia {
            bind: "127.0.0.1:0".parse().unwrap(),
            forwarder: address,
            cap: fixture.call.cap(),
            mode: SpeakingMode::Hidden,
        })
        .await
    else {
        panic!("media ready");
    };
    let origin = Instant::now();
    let mut forwarder = Forwarder::new(&fixture.call, address, origin).unwrap();
    let (answer, out) = forwarder
        .join(
            &fixture.call,
            fixture.devices[0].certificate.device,
            &offer,
            origin,
        )
        .unwrap();
    for packet in out.datagrams {
        socket
            .send_to(&packet.contents, packet.destination)
            .await
            .unwrap();
    }
    let (samples, mut arrivals) = mpsc::channel(512);
    let (stop, mut stopped) = oneshot::channel();
    let observer = async {
        let mut buffer = [0; 2048];
        loop {
            let wait = forwarder.deadline().map_or(Duration::from_secs(1), |at| {
                at.saturating_duration_since(Instant::now())
            });
            let out = tokio::select! {
                _ = &mut stopped => break,
                received = socket.recv_from(&mut buffer) => {
                    let (n, source) = received.unwrap();
                    let arrived = Instant::now();
                    // SRTP leaves the RTP timestamp visible. Exclude RTCP/control.
                    if n >= 12 && buffer[0] >> 6 == 2 && !(64..=95).contains(&(buffer[1] & 0x7f)) {
                        let timestamp = u32::from_be_bytes(buffer[4..8].try_into().unwrap());
                        samples.try_send((arrived, timestamp)).unwrap();
                    }
                    forwarder.receive(arrived, source, &buffer[..n]).unwrap()
                }
                () = tokio::time::sleep(wait) => forwarder.tick(Instant::now()).unwrap(),
            };
            for packet in out.datagrams {
                socket
                    .send_to(&packet.contents, packet.destination)
                    .await
                    .unwrap();
            }
        }
    };
    let controller = async {
        assert!(matches!(
            child.control(Control::AcceptAnswer { sdp: answer }).await,
            Response::Ack
        ));
        let (base_time, base_stamp) = arrivals.recv().await.unwrap();
        let mut residuals = [Vec::new(), Vec::new()];
        // Balanced interleaved phases cancel slow clock/load drift. Discard frames
        // already in flight when the authenticated voice-change command completes.
        for active in [false, true, true, false].repeat(3) {
            assert!(matches!(
                child
                    .control(Control::SetVoice(if active {
                        Voice::Speaking
                    } else {
                        Voice::Silent
                    }))
                    .await,
                Response::Ack
            ));
            while arrivals.try_recv().is_ok() {}
            for i in 0..36 {
                let (arrival, stamp) = arrivals.recv().await.unwrap();
                if i >= 4 {
                    residuals[usize::from(active)].push(
                        arrival.duration_since(base_time).as_secs_f64()
                            - f64::from(stamp.wrapping_sub(base_stamp)) / 48_000.0,
                    );
                }
            }
        }
        for class in &mut residuals {
            class.sort_by(f64::total_cmp);
        }
        let silence = residuals[0][residuals[0].len() / 2];
        let active = residuals[1][residuals[1].len() / 2];
        child.stop().await;
        stop.send(()).unwrap();
        let difference = (active - silence).abs();
        eprintln!(
            "active-minus-silent arrival phase: {} us",
            (active - silence) * 1_000_000.0
        );
        assert!(
            difference < 0.00075,
            "active-minus-silent arrival phase: {} us (1 ms timer quantum)",
            (active - silence) * 1_000_000.0
        );
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(observer, controller);
    })
    .await
    .unwrap();
}

/// The actual IPC consumer may stall; playback must keep the newest bounded tail.
#[tokio::test(flavor = "current_thread")]
async fn stalled_playback_keeps_only_the_newest_frames() {
    use rtk_calls::audio::MAX_PLAYBACK_FRAMES;
    let mut fixture = CallFixture::new();
    let (mut forwarder, address) = start_forwarder(&fixture, 620, "").await;
    let mut sender = connect_media(&mut fixture, &mut forwarder, address, 0, 621).await;
    let mut receiver = connect_media(&mut fixture, &mut forwarder, address, 1, 622).await;
    let device = fixture.devices[0].certificate.device;
    let initial = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let n = receiver
                .stats()
                .await
                .received
                .get(&device)
                .copied()
                .unwrap_or(0);
            if n >= 10 {
                break n;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let Response::Audio(before) = receiver.control(Control::ReadAudio).await else {
        panic!("playback");
    };
    let last = before.last().unwrap().timestamp;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            // Stats does not drain playback. Wait for actual validated frames,
            // not elapsed wall time, to exceed its capacity by a known margin.
            let n = receiver.stats().await.received[&device];
            if n >= initial + MAX_PLAYBACK_FRAMES as u64 + 40 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let Response::Audio(frames) = receiver.control(Control::ReadAudio).await else {
        panic!("playback");
    };
    assert_eq!(frames.len(), MAX_PLAYBACK_FRAMES);
    assert!(frames.iter().all(|frame| frame.sender == device));
    assert!(
        frames
            .windows(2)
            .all(|pair| pair[0].timestamp < pair[1].timestamp)
    );
    // Allow command/packet interleaving at the two snapshots. A stopped queue or
    // dropping the newest frame instead of the oldest cannot satisfy this margin.
    assert!(frames[0].timestamp >= last + 30 * 960);
    assert!(frames.last().unwrap().timestamp >= last + (MAX_PLAYBACK_FRAMES as u64 + 30) * 960);
    sender.stop().await;
    receiver.stop().await;
    forwarder.stop().await;
}

/// A datagram the host cannot send is a lost datagram (PRD §6.14): one unreachable address, or a
/// network that is away, does not end the process.
#[tokio::test(flavor = "current_thread")]
async fn a_process_survives_datagrams_the_host_cannot_send() {
    let mut fixture = CallFixture::new();
    // A socket bound to loopback cannot send there at all: every send fails.
    let unreachable: std::net::SocketAddr = "192.0.2.1:9".parse().unwrap();
    let mut media = ChildProcess::start(env!("CARGO_BIN_EXE_rtk-calls-media"), 910).await;
    assert!(matches!(
        media.request(Command::InstallEpoch(fixture.keys(0))).await,
        Response::Ack
    ));
    let Response::Ready {
        offer: Some(offer), ..
    } = media
        .control(Control::StartMedia {
            bind: "127.0.0.1:0".parse().unwrap(),
            forwarder: unreachable,
            cap: 3,
            mode: SpeakingMode::Hidden,
        })
        .await
    else {
        panic!("media ready");
    };
    let device = fixture.devices[0].certificate.device;
    let now = std::time::Instant::now();
    let (answer, _) = rtk_calls::media::Forwarder::new(&fixture.call, unreachable, now)
        .unwrap()
        .join(&fixture.call, device, &offer, now)
        .unwrap();
    // Accepting the answer starts the connection checks toward the address.
    assert!(matches!(
        media.control(Control::AcceptAnswer { sdp: answer }).await,
        Response::Ack
    ));
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(media.child.try_wait().unwrap().is_none());
    assert!(!media.stats().await.connected);
    media.stop().await;
}

/// An endpoint is connected while it hears the forwarder: not when the forwarder has gone silent,
/// and again once it is back.
#[tokio::test(flavor = "current_thread")]
async fn a_silent_forwarder_is_not_a_connection() {
    let mut fixture = CallFixture::new();
    let (mut forwarder, mut media) =
        connected_pair(&mut fixture, 920, "calls.forwarder_sync=sleep(15000)").await;
    let reaches = async |media: &mut ChildProcess, connected| {
        tokio::time::timeout(Duration::from_secs(20), async {
            while media.stats().await.connected != connected {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("connected: {connected}"));
    };
    // Stall the forwarder on an unchanged snapshot for longer than the
    // ten-second silence limit. Keep the sockets and both sessions alive.
    let sync = Command::Control(Control::SyncCall((&fixture.call).into()));
    {
        let syncing = forwarder.request_with_timeout(sync, Duration::from_secs(25));
        tokio::pin!(syncing);
        tokio::select! {
            _ = &mut syncing => panic!("forwarder resumed before both endpoints reported silence"),
            () = async {
                for child in &mut media {
                    reaches(child, false).await;
                }
            } => {}
        }
        assert!(matches!(syncing.await, Response::Ack));
    }
    for child in &mut media {
        reaches(child, true).await;
        child.stop().await;
    }
    forwarder.stop().await;
}

/// Real camera API, libvpx encoder and VP8 decoder. The sender keeps moving
/// while the receiver joins, discards a muted sender, then receives new keys.
#[tokio::test(flavor = "current_thread")]
async fn late_join_and_rotation_restore_moving_video_and_mute_erases_playback() {
    use zeroize::Zeroizing;
    let mut fixture = CallFixture::with_mode(SpeakingMode::Visible);
    let sender = fixture.devices[0].certificate.device;
    let (mut forwarder, address) = start_forwarder(&fixture, 910, "").await;
    let mut a = connect_media(&mut fixture, &mut forwarder, address, 0, 911).await;
    let picture = |light: bool| {
        let mut data = vec![128; 345_600];
        for row in data[..640 * 360].as_chunks_mut::<640>().0 {
            row[..320].fill(if light { 200 } else { 40 });
            row[320..].fill(if light { 40 } else { 200 });
        }
        Command::Video(Zeroizing::new(data))
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        while !a.stats().await.connected {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    for _ in 0..10 {
        assert!(matches!(a.request(picture(false)).await, Response::Ack));
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let mut b = connect_media(&mut fixture, &mut forwarder, address, 1, 912).await;
    for epoch in 0..2 {
        if epoch == 1 {
            fixture.rotate();
            for (i, media) in [&mut a, &mut b].into_iter().enumerate() {
                assert!(matches!(
                    media.request(Command::InstallEpoch(fixture.keys(i))).await,
                    Response::Ack
                ));
            }
        }
        let mut last = None;
        for light in [true, false, true] {
            tokio::time::timeout(Duration::from_secs(8), async {
                loop {
                    assert!(matches!(a.request(picture(light)).await, Response::Ack));
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    let Response::Video(frames) = b.control(Control::ReadVideo).await else {
                        panic!("video read")
                    };
                    for f in frames {
                        assert_eq!(f.sender, sender);
                        assert_eq!(f.pixels.len(), 345_600);
                        assert!(last.is_none_or(|t| f.timestamp > t));
                        last = Some(f.timestamp);
                        if f.pixels[90].abs_diff(if light { 200 } else { 40 }) < 10
                            && f.pixels[500].abs_diff(if light { 40 } else { 200 }) < 10
                        {
                            return;
                        }
                    }
                }
            })
            .await
            .expect("camera change reaches late participant");
        }
        assert!(matches!(
            b.control(Control::MuteSources([sender].into())).await,
            Response::Ack
        ));
        for _ in 0..5 {
            assert!(matches!(a.request(picture(false)).await, Response::Ack));
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert!(matches!(b.control(Control::ReadVideo).await,Response::Video(f) if f.is_empty()));
        assert!(matches!(
            a.request(Command::Video(Zeroizing::new(Vec::new()))).await,
            Response::Ack
        ));
        assert!(matches!(
            b.control(Control::MuteSources(Default::default())).await,
            Response::Ack
        ));
    }
    assert!(matches!(
        a.control(Control::SetVoice(Voice::Speaking)).await,
        Response::Ack
    ));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        matches!(b.control(Control::ReadAudio).await,Response::Audio(f) if f.iter().any(|v|v.sender==sender))
    );
    assert!(matches!(b.control(Control::ReadVideo).await,Response::Video(f) if f.is_empty()));
    a.stop().await;
    b.stop().await;
    forwarder.stop().await;
}

/// An authenticated member can send a frame with a plausible VP8 header
/// and no decodable payload. Exercise that case through the real UDP path.
#[tokio::test(flavor = "current_thread")]
async fn broken_video_from_a_member_does_not_stop_its_voice() {
    use rtk_calls::media::Endpoint;
    use std::time::Instant;
    let mut fixture = CallFixture::with_mode(SpeakingMode::Visible);
    let (mut forwarder, address) = start_forwarder(&fixture, 930, "").await;
    let mut listener = connect_media(&mut fixture, &mut forwarder, address, 1, 931).await;
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sender = fixture.devices[0].certificate.device;
    let (mut endpoint, offer, initial) = Endpoint::new(
        fixture.keys(0),
        3,
        SpeakingMode::Visible,
        socket.local_addr().unwrap(),
        address,
        Instant::now(),
    )
    .unwrap();
    let Response::Answer(answer) = forwarder
        .control(Control::Join {
            call: (&fixture.call).into(),
            device: sender,
            offer,
        })
        .await
    else {
        panic!("answer")
    };
    let mut packets = initial.datagrams;
    packets.extend(
        endpoint
            .accept_answer(&answer, Instant::now())
            .unwrap()
            .datagrams,
    );
    let mut input = [0; 2048];
    let mut sent = 0;
    tokio::time::timeout(Duration::from_secs(15), async {
        while sent < 40 {
            let now = Instant::now();
            let output = endpoint.tick(now, Voice::Speaking).unwrap();
            if !output.captured.is_empty() && listener.stats().await.connected {
                // 640x360 and a legal start code, missing both partitions.
                if sent == 0 || sent == 30 {
                    endpoint
                        .queue_video(&[16, 0, 0, 157, 1, 42, 128, 2, 104, 1])
                        .unwrap();
                }
                sent += 1;
            }
            packets.extend(output.datagrams);
            for packet in packets.drain(..) {
                socket
                    .send_to(&packet.contents, packet.destination)
                    .await
                    .unwrap();
            }
            if let Ok(Ok((size, source))) =
                tokio::time::timeout(Duration::from_millis(3), socket.recv_from(&mut input)).await
            {
                packets.extend(
                    endpoint
                        .receive(Instant::now(), source, &input[..size])
                        .unwrap()
                        .datagrams,
                );
            }
        }
    })
    .await
    .unwrap();
    assert!(listener.stats().await.connected);
    assert!(
        matches!(listener.control(Control::ReadVideo).await,Response::Video(frames) if frames.is_empty())
    );
    assert!(
        matches!(listener.control(Control::ReadAudio).await,Response::Audio(frames)
        if frames.iter().filter(|frame|frame.sender==sender).count()>25)
    );
    listener.stop().await;
    forwarder.stop().await;
}
