//! A forwarder that somebody other than the starter of a call runs (PRD §6.14): what its operator
//! types, who may use it, and media through it.
#![cfg(feature = "test-support")]
mod common;
#[path = "common/forwarder.rs"]
mod forwarder;
use common::CallFixture;
use forwarder::Service;
use rtk_calls::{
    audio::{PcmFrame, SAMPLES_PER_FRAME},
    driver::Component,
    ipc::{Command, Control, Response, Stats},
    service::Access,
};
use rtk_crypto::SeededRng;
use rtk_types::{DeviceId, HasOutcome, Outcome};
use std::{net::SocketAddr, path::Path, time::Duration};

const FORWARDER: &str = env!("CARGO_BIN_EXE_rtk-forwarder");

fn operator(args: &[&str]) -> Result<String, String> {
    forwarder::operator(Path::new(FORWARDER), args)
}
fn start(media_ports: Option<&str>) -> Service {
    Service::start(Path::new(FORWARDER), media_ports)
}
fn access(service: &Service, name: &str) -> Access {
    Access::from_file(&service.grant(name)).unwrap()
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

async fn start_call(
    fixture: &mut CallFixture,
    forwarder: &mut Component,
) -> (Component, Component) {
    let address = bind(forwarder).await.unwrap();
    assert!(address.ip().is_loopback() && address.port() != 9);
    forwarder
        .control(Control::StartForwarder {
            bind: address,
            call: (&fixture.call).into(),
        })
        .await
        .unwrap();
    let speaker = participant(fixture, forwarder, address, 0).await;
    let listener = participant(fixture, forwarder, address, 1).await;
    (speaker, listener)
}

async fn hear_tone(speaker: &mut Component, listener: &mut Component, sender: DeviceId) {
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
            if frames.iter().any(|f| {
                f.sender == sender && f.pcm.samples().iter().any(|s| s.unsigned_abs() > 500)
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the listener hears the speaker through somebody else's forwarder");
}

#[tokio::test]
async fn a_granted_daemon_has_its_call_forwarded_by_somebody_else() {
    let service = start(None);
    let access = access(&service, "alice");
    let mut fixture = CallFixture::new();
    let mut forwarder = connect(&access).await;
    let (mut speaker, mut listener) = start_call(&mut fixture, &mut forwarder).await;
    let sender = fixture.devices[0].certificate.device;
    hear_tone(&mut speaker, &mut listener, sender).await;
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
    let service = start(None);
    let (alice, bob) = (access(&service, "alice"), access(&service, "bob"));
    let mut running = connect(&alice).await;
    connect(&bob).await.stop().await.unwrap();

    // Another forwarder's grant names another certificate and another secret.
    let other = start(None);
    let line = other.command("grant", "alice").unwrap();
    let stranger: Vec<&str> = line.split_whitespace().collect();
    let line = service.command("grant", "carol").unwrap();
    let mut words: Vec<&str> = line.split_whitespace().collect();
    let guessed = [words[0], words[1], words[2], stranger[3], words[4]].join(" ");
    let refused = Component::connect(&Access::parse(&guessed).unwrap()).await;
    assert_eq!(refused.err().unwrap().outcome(), Outcome::PolicyDenied);
    // Whoever answers there with another certificate is not sent the secret.
    words[2] = stranger[2];
    let refused = Access::parse(&words.join(" "));
    assert_eq!(refused.err().unwrap().outcome(), Outcome::PolicyDenied);

    let mut fixture = CallFixture::new();
    let (mut first, mut second) = start_call(&mut fixture, &mut running).await;
    hear_tone(
        &mut first,
        &mut second,
        fixture.devices[0].certificate.device,
    )
    .await;
    service.command("revoke", "alice").unwrap();
    let refused = Component::connect(&alice).await.err().unwrap();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    // The daemon never asks to end it. Revocation closes its existing connection.
    tokio::time::timeout(Duration::from_secs(10), async {
        while running.control(Control::Stats).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    first.stop().await.unwrap();
    second.stop().await.unwrap();
    connect(&bob).await.stop().await.unwrap();
}

#[tokio::test]
async fn one_grant_cannot_take_all_calls() {
    let service = start(None);
    let alice = access(&service, "alice");
    let bob = access(&service, "bob");
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(connect(&alice).await);
    }
    assert_eq!(
        Component::connect(&alice).await.err().unwrap().outcome(),
        Outcome::Overloaded
    );
    connect(&bob).await.stop().await.unwrap();
    for call in held {
        call.stop().await.unwrap();
    }
}

#[tokio::test]
async fn one_address_cannot_fill_the_handshake_queue() {
    let service = start(None);
    let grant = service.command("grant", "alice").unwrap();
    let access = Access::parse(&grant).unwrap();
    let address = grant.split_whitespace().nth(1).unwrap();
    let mut held = Vec::new();
    let running = connect(&access).await;
    for _ in 0..15 {
        held.push(tokio::net::TcpStream::connect(address).await.unwrap());
    }
    let mut excess = tokio::net::TcpStream::connect(address).await.unwrap();
    use tokio::io::AsyncReadExt;
    let closed = tokio::time::timeout(Duration::from_secs(3), excess.read_u8())
        .await
        .unwrap();
    assert!(closed.is_err());
    drop(held);
    running.stop().await.unwrap();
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
    let service = start(Some(&format!("{first}-{last}")));
    let access = access(&service, "alice");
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
    let init = |rest: &[&'static str]| {
        let mut args = vec!["init", state, "--operator", forwarder::OPERATOR];
        args.extend(rest);
        args
    };
    let there = ["--address", "127.0.0.1", "--port", "7443"];
    for args in [
        init(&[]),
        // Whoever joins a call is to read who forwards it.
        [&["init", state][..], &there[..]].concat(),
        [&["init", state, "--operator", ""][..], &there[..]].concat(),
        init(&["--address", "0.0.0.0", "--port", "7443"]),
        init(&["--address", "127.0.0.1", "--port", "0"]),
        init(&[&there[..], &["--bind", "::1"]].concat()),
        init(&[&there[..], &["--media-ports", "9-8"]].concat()),
        vec!["serve"],
        vec!["forward", state],
    ] {
        assert_eq!(
            operator(&args).unwrap_err().replace('\r', ""),
            malformed,
            "{args:?}"
        );
    }
    assert!(!Path::new(state).exists());
    let init = init(&there);
    operator(&init).unwrap();
    // A second one would replace the key that everybody's access names.
    assert!(operator(&init).is_err());
    let line = operator(&["grant", state, "alice"]).unwrap();
    let access = Access::parse(&line).unwrap();
    assert_eq!(access.operator().as_str(), forwarder::OPERATOR);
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
        // Without the operator's name.
        line.trim_end().rsplit_once(' ').unwrap().0,
        &format!("{line} more"),
    ] {
        assert!(Access::parse(text).is_err(), "{text}");
    }
}
