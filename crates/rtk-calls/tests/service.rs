//! A forwarder that somebody other than the starter of a call runs (PRD §6.14): what its operator
//! types, who may use it, and media through it.
#![cfg(feature = "test-support")]
mod common;
use common::CallFixture;
use rtk_calls::{
    audio::{PcmFrame, SAMPLES_PER_FRAME},
    driver::Component,
    ipc::{Command, Control, Response, Stats},
    service::Access,
};
use rtk_crypto::SeededRng;
use rtk_types::{HasOutcome, Outcome};
use std::{
    net::SocketAddr,
    path::Path,
    process::{Child, Command as Process, Stdio},
    time::Duration,
};

const FORWARDER: &str = env!("CARGO_BIN_EXE_rtk-forwarder");

/// Run the operator's command and return what it printed, or what it complained of.
fn operator(args: &[&str]) -> Result<String, String> {
    let output = Process::new(FORWARDER).args(args).output().unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    if output.status.success() {
        Ok(text(output.stdout))
    } else {
        Err(text(output.stderr))
    }
}

/// A forwarder on loopback, as its operator set it up and runs it.
struct Service {
    process: Child,
    directory: tempfile::TempDir,
}
impl Service {
    fn start(media_ports: Option<&str>) -> Self {
        let directory = rtk_testkit::private_tempdir().unwrap();
        let state = directory.path().join("forwarder");
        // Free at this moment, and nobody else asks for a certain one.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .unwrap()
            .port()
            .to_string();
        let state = state.to_str().unwrap();
        let mut init = vec!["init", state, "--address", "127.0.0.1", "--port", &port];
        init.extend(media_ports.into_iter().flat_map(|p| ["--media-ports", p]));
        operator(&init).unwrap();
        let process = Process::new(FORWARDER)
            .args(["serve", state])
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        Self { process, directory }
    }
    fn command(&self, command: &str, name: &str) -> Result<String, String> {
        let state = self.directory.path().join("forwarder");
        operator(&[command, state.to_str().unwrap(), name])
    }
    /// The access of `name`, read from the file that person keeps it in.
    fn grant(&self, name: &str) -> Access {
        use std::io::Write;
        let line = self.command("grant", name).unwrap();
        let path = self.directory.path().join(format!("{name}.access"));
        rtk_crypto::private_fs::create(&path)
            .unwrap()
            .write_all(line.as_bytes())
            .unwrap();
        Access::from_file(&path).unwrap()
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Connect, as soon as the service listens.
async fn connect(access: &Access) -> Component {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match Component::connect(access).await {
                Ok(component) => break component,
                Err(error) => assert_eq!(error.outcome(), Outcome::TargetUnavailable, "{error}"),
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the forwarder listens")
}

/// Take a socket for a call, as `call.start` does before it announces the address.
async fn bind(forwarder: &mut Component) -> Result<SocketAddr, rtk_calls::Error> {
    // The service binds where its operator said, whatever a daemon asks for.
    let bind = "0.0.0.0:9".parse().unwrap();
    match forwarder.control(Control::BindForwarder { bind }).await? {
        Response::Ready { local, offer: None } => Ok(local),
        _ => panic!("bound forwarder"),
    }
}

async fn stats(component: &mut Component) -> Stats {
    match component.control(Control::Stats).await.unwrap() {
        Response::Stats(stats) => stats,
        _ => panic!("statistics"),
    }
}

/// The media process of participant `index`, negotiated with `forwarder` at `address`.
async fn participant(
    fixture: &mut CallFixture,
    forwarder: &mut Component,
    address: SocketAddr,
    index: usize,
) -> Component {
    let binary = Path::new(env!("CARGO_BIN_EXE_rtk-calls-media"));
    let mut media = Component::spawn(binary, &mut SeededRng::from_u64(40 + index as u64))
        .await
        .unwrap();
    let keys = Command::InstallEpoch(fixture.keys(index));
    media.request(keys).await.unwrap();
    let Response::Ready {
        offer: Some(offer), ..
    } = media
        .control(Control::StartMedia {
            bind: "127.0.0.1:0".parse().unwrap(),
            forwarder: address,
            cap: fixture.call.cap(),
            mode: fixture.call.mode(),
        })
        .await
        .unwrap()
    else {
        panic!("media offer");
    };
    let Response::Answer(sdp) = forwarder
        .control(Control::Join {
            call: (&fixture.call).into(),
            device: fixture.devices[index].certificate.device,
            offer,
        })
        .await
        .unwrap()
    else {
        panic!("forwarder answer");
    };
    media.control(Control::AcceptAnswer { sdp }).await.unwrap();
    media
}

#[tokio::test]
async fn a_granted_daemon_has_its_call_forwarded_by_somebody_else() {
    let service = Service::start(None);
    let access = service.grant("alice");
    let mut fixture = CallFixture::new();
    let mut forwarder = connect(&access).await;
    let address = bind(&mut forwarder).await.unwrap();
    assert!(address.ip().is_loopback() && address.port() != 9);
    forwarder
        .control(Control::StartForwarder {
            bind: address,
            call: (&fixture.call).into(),
        })
        .await
        .unwrap();
    let mut speaker = participant(&mut fixture, &mut forwarder, address, 0).await;
    let mut listener = participant(&mut fixture, &mut forwarder, address, 1).await;
    let sender = fixture.devices[0].certificate.device;
    // 200 Hz, a whole number of cycles in one frame.
    let sample = |i| 10_000.0 * (std::f64::consts::TAU * f64::from(i) / 240.0).sin();
    let tone = (0..SAMPLES_PER_FRAME as u32).map(|i| sample(i) as i16);
    let tone = PcmFrame::new(tone.collect()).unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            // A full queue is a speaker ahead of its clock.
            let _ = speaker.request(Command::Audio(tone.clone())).await;
            let Response::Audio(frames) = listener.control(Control::ReadAudio).await.unwrap()
            else {
                panic!("playback");
            };
            if frames
                .iter()
                .any(|f| f.sender == sender && f.pcm.samples().iter().any(|s| s.abs() > 500))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the listener hears the speaker through somebody else's forwarder");
    assert!(stats(&mut forwarder).await.forwarded > 0);

    // It neither gets a key nor audio, and it records nothing.
    let keys = Command::InstallEpoch(fixture.keys(2));
    let refused = forwarder.request(keys).await.err().unwrap();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    let sink = service.directory.path().join("sink");
    let directory = sink.clone();
    let refused = forwarder
        .control(Control::StartRecording { directory })
        .await
        .err()
        .unwrap();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    assert!(!sink.exists());

    // The end of the starter's connection is the end of the forwarding.
    assert!(!forwarder.has_exited());
    drop(forwarder);
    tokio::time::timeout(Duration::from_secs(30), async {
        while stats(&mut listener).await.connected {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("nobody forwards once the starter is gone");
    speaker.stop().await.unwrap();
    listener.stop().await.unwrap();
}

#[tokio::test]
async fn only_a_grant_in_force_admits_a_daemon() {
    let service = Service::start(None);
    let (alice, bob) = (service.grant("alice"), service.grant("bob"));
    let mut running = connect(&alice).await;
    connect(&bob).await.stop().await.unwrap();

    // Another forwarder's grant names another certificate and another secret.
    let other = Service::start(None);
    let line = other.command("grant", "alice").unwrap();
    let stranger: Vec<&str> = line.split_whitespace().collect();
    let line = service.command("grant", "carol").unwrap();
    let mut words: Vec<&str> = line.split_whitespace().collect();
    let guessed = [words[0], words[1], words[2], stranger[3]].join(" ");
    let refused = Component::connect(&Access::parse(&guessed).unwrap()).await;
    assert_eq!(refused.err().unwrap().outcome(), Outcome::PolicyDenied);
    // Whoever answers there with another certificate is not sent the secret.
    words[2] = stranger[2];
    let refused = Component::connect(&Access::parse(&words.join(" ")).unwrap()).await;
    assert_eq!(refused.err().unwrap().outcome(), Outcome::TargetUnavailable);

    service.command("revoke", "alice").unwrap();
    let refused = Component::connect(&alice).await.err().unwrap();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    // Her running call goes on, and Bob's grant is his own.
    stats(&mut running).await;
    running.stop().await.unwrap();
    connect(&bob).await.stop().await.unwrap();
}

#[tokio::test]
async fn each_call_takes_one_of_the_operators_ports() {
    // Two ports next to each other that are free now.
    let (first, last) = (0..100)
        .find_map(|_| {
            let one = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let port = one.local_addr().unwrap().port();
            let next = port.checked_add(1)?;
            std::net::UdpSocket::bind(("127.0.0.1", next)).ok()?;
            Some((port, next))
        })
        .expect("two free ports");
    let service = Service::start(Some(&format!("{first}-{last}")));
    let access = service.grant("alice");
    let mut calls = Vec::new();
    for port in [first, last] {
        let mut forwarder = connect(&access).await;
        assert_eq!(bind(&mut forwarder).await.unwrap().port(), port);
        calls.push(forwarder);
    }
    let mut third = connect(&access).await;
    let refused = bind(&mut third).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::Overloaded);
    // A call that ends leaves its port to the next.
    calls.remove(0).stop().await.unwrap();
    let mut next = connect(&access).await;
    assert_eq!(bind(&mut next).await.unwrap().port(), first);
}

#[test]
fn an_operator_is_refused_what_cannot_work() {
    let directory = rtk_testkit::private_tempdir().unwrap();
    let state = directory.path().join("forwarder");
    let state = state.to_str().unwrap();
    let malformed = "malformed: malformed call input\n";
    for args in [
        &["init", state][..],
        &["init", state, "--address", "0.0.0.0", "--port", "7443"],
        &["init", state, "--address", "127.0.0.1", "--port", "0"],
        &[
            "init",
            state,
            "--address",
            "127.0.0.1",
            "--port",
            "7443",
            "--bind",
            "::1",
        ],
        &[
            "init",
            state,
            "--address",
            "127.0.0.1",
            "--port",
            "7443",
            "--media-ports",
            "9-8",
        ],
        &["serve"],
        &["forward", state],
    ] {
        assert_eq!(
            operator(args).unwrap_err().replace('\r', ""),
            malformed,
            "{args:?}"
        );
    }
    assert!(!Path::new(state).exists());
    let init = ["init", state, "--address", "127.0.0.1", "--port", "7443"];
    operator(&init).unwrap();
    // A second one would replace the key that everybody's access names.
    assert!(operator(&init).is_err());
    let line = operator(&["grant", state, "alice"]).unwrap();
    assert!(Access::parse(&line).is_ok());
    for name in ["alice", "", "Alice", "../alice"] {
        assert!(operator(&["grant", state, name]).is_err(), "{name}");
    }
    assert!(
        operator(&["--help"])
            .unwrap()
            .contains("rtk-forwarder serve")
    );
    for text in [
        "",
        "rtk-forwarder1",
        &line.replacen('1', "2", 1),
        &format!("{line} more"),
    ] {
        assert!(Access::parse(text).is_err(), "{text}");
    }
}
