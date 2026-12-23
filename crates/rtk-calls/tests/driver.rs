//! The daemon-side owner of a component process (PRD §6.14, §25 B4): authenticated spawn,
//! typed refusals, and an orderly stop.
#![cfg(all(unix, feature = "test-support"))]
mod common;
use common::CallFixture;
use rtk_calls::{
    driver::Component,
    ipc::{Command, Control, Response},
    machine::SpeakingMode,
};
use rtk_crypto::SeededRng;
use rtk_types::{HasOutcome, Outcome};
use std::path::Path;

#[tokio::test(flavor = "current_thread")]
async fn components_start_authenticated_keep_typed_refusals_and_stop() {
    let mut fixture = CallFixture::new();
    let mut rng = SeededRng::from_u64(900);
    let mut forwarder = Component::spawn(Path::new(env!("CARGO_BIN_EXE_rtk-forwarder")), &mut rng)
        .await
        .unwrap();
    // The real start order: bind to learn the address, then start with the call.
    let Response::Ready { local, .. } = forwarder
        .control(Control::BindForwarder {
            bind: "127.0.0.1:0".parse().unwrap(),
        })
        .await
        .unwrap()
    else {
        panic!("bound forwarder");
    };
    let Response::Ready { local: started, .. } = forwarder
        .control(Control::StartForwarder {
            bind: local,
            call: fixture.call.clone(),
        })
        .await
        .unwrap()
    else {
        panic!("started forwarder");
    };
    assert_eq!(started, local);
    // A forwarder never records, and its refusal reaches the caller with its outcome.
    let scratch = tempfile::tempdir().unwrap();
    let sink = scratch.path().join("sink");
    let refusal = forwarder
        .control(Control::StartRecording {
            directory: sink.clone(),
        })
        .await
        .err()
        .unwrap();
    assert_eq!(refusal.outcome(), Outcome::PolicyDenied);
    assert!(!sink.exists());

    let mut media = Component::spawn(Path::new(env!("CARGO_BIN_EXE_rtk-calls-media")), &mut rng)
        .await
        .unwrap();
    assert!(matches!(
        media
            .request(Command::InstallEpoch(fixture.keys(0)))
            .await
            .unwrap(),
        Response::Ack
    ));
    let Response::Ready {
        offer: Some(offer), ..
    } = media
        .control(Control::StartMedia {
            bind: "127.0.0.1:0".parse().unwrap(),
            forwarder: local,
            cap: fixture.call.cap(),
            mode: SpeakingMode::Hidden,
        })
        .await
        .unwrap()
    else {
        panic!("media offer");
    };
    assert!(offer.contains("m=audio"));
    media.stop().await.unwrap();
    forwarder.stop().await.unwrap();

    let missing = Component::spawn(Path::new("/nonexistent/rtk-forwarder"), &mut rng)
        .await
        .err()
        .unwrap();
    assert_eq!(missing.outcome(), Outcome::Failed);
}
