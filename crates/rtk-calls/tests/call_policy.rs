#![cfg(feature = "test-support")]
mod common;
use common::CallFixture;
use rtk_calls::{Error, machine::*, media::*};
use rtk_types::{DeviceId, HasOutcome, Outcome};
use std::time::Instant;

fn authority(device: DeviceId) -> Authority {
    Authority {
        device,
        start: true,
        join: true,
        administer: true,
    }
}

/// A device that left and rejoined holds a newer stream reservation: its negotiation
/// replaces the leg of the process that may never have been seen leaving, while a repeat
/// of an answered offer is a conflict. The replacement does not count against the cap.
#[test]
fn rejoin_with_a_newer_stream_replaces_the_leg_and_a_repeat_conflicts() {
    let mut f = CallFixture::new();
    let device = f.devices[0].certificate.device;
    let now = Instant::now();
    let remote = "127.0.0.1:42100".parse().unwrap();
    let local = "127.0.0.1:42101".parse().unwrap();
    let mut sf = Forwarder::new(&f.call, remote, now).unwrap();
    let offer = |f: &mut CallFixture, index| {
        Endpoint::new(f.keys(index), 3, SpeakingMode::Hidden, local, remote, now)
            .unwrap()
            .1
    };
    let first = offer(&mut f, 0);
    sf.join(&f.call, device, &first, now).unwrap();
    assert!(matches!(
        sf.join(&f.call, device, &first, now),
        Err(Error::Conflict)
    ));
    // The call is full: three devices hold the three legs the cap allows.
    for index in [1, 2] {
        let other = f.devices[index].certificate.device;
        let offer = offer(&mut f, index);
        sf.join(&f.call, other, &offer, now).unwrap();
    }
    assert_eq!(sf.participant_count(), 3);
    f.call.leave(device).unwrap();
    f.call
        .join(authority(device), SendProfile::HIDDEN_AUDIO)
        .unwrap();
    let second = offer(&mut f, 0);
    sf.join(&f.call, device, &second, now).unwrap();
    assert_eq!(sf.participant_count(), 3);
    assert!(matches!(
        sf.join(&f.call, device, &second, now),
        Err(Error::Conflict)
    ));
}

#[test]
fn speaking_mode_change_retires_old_legs_and_requires_a_fresh_conforming_join() {
    let mut f = CallFixture::with_mode(SpeakingMode::Visible);
    let device = f.devices[0].certificate.device;
    let now = Instant::now();
    let remote = "127.0.0.1:42000".parse().unwrap();
    let local = "127.0.0.1:42001".parse().unwrap();
    let mut sf = Forwarder::new(&f.call, remote, now).unwrap();
    let (_, old_offer, _) =
        Endpoint::new(f.keys(0), 3, SpeakingMode::Visible, local, remote, now).unwrap();
    sf.join(&f.call, device, &old_offer, now).unwrap();
    let old = f.call.clone();
    let old_stream = f.call.participants()[&device];
    for auth in [
        Authority {
            administer: false,
            ..authority(device)
        },
        authority(DeviceId::from_bytes([99; 16])),
    ] {
        assert_eq!(
            f.call
                .set_speaking_mode(auth, SpeakingMode::Hidden)
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
        assert_eq!(f.call.revision(), old.revision());
        assert_eq!(f.call.mode(), SpeakingMode::Visible);
    }
    let change = f
        .call
        .set_speaking_mode(authority(device), SpeakingMode::Hidden)
        .unwrap();
    assert_eq!(change.previous, SpeakingMode::Visible);
    assert_eq!(
        change.disconnect,
        old.participants().keys().copied().collect()
    );
    assert!(f.call.participants().is_empty());
    assert_eq!(f.call.revision(), old.revision() + 1);
    assert_eq!(sf.sync_call(&f.call).unwrap(), vec![device]);
    assert_eq!(sf.participant_count(), 0);
    assert!(sf.sync_call(&old).is_err());
    assert!(matches!(
        validate_offer(&old_offer, 3, SpeakingMode::Hidden),
        Err(Error::VideoUnavailable)
    ));
    let revision = f.call.revision();
    assert!(
        f.call
            .set_speaking_mode(authority(device), SpeakingMode::Hidden)
            .unwrap()
            .disconnect
            .is_empty()
    );
    assert_eq!(f.call.revision(), revision);
    // A new reservation prevents reuse of SFrame counters even in the same MLS epoch.
    let stream = f
        .call
        .join(authority(device), SendProfile::HIDDEN_AUDIO)
        .unwrap();
    assert_ne!(old_stream, stream);
    let (_, offer, _) =
        Endpoint::new(f.keys(0), 3, SpeakingMode::Hidden, local, remote, now).unwrap();
    sf.join(&f.call, device, &offer, now).unwrap();
    assert_eq!(sf.participant_count(), 1);
    f.call.end(authority(device)).unwrap();
    assert!(matches!(
        f.call
            .set_speaking_mode(authority(device), SpeakingMode::Visible),
        Err(Error::Inactive)
    ));
}

/// Only the starter's daemon runs the forwarder, so the commit that removes the starter's device
/// ends the call; one that removes somebody else does not.
#[test]
fn removing_the_starter_ends_the_call_and_removing_another_does_not() {
    let f = CallFixture::new();
    let [starter, second, third] = [0, 1, 2].map(|i| f.devices[i].certificate.device);
    assert_eq!(f.call.owner(), starter);
    let mut call = f.call.clone();
    let epoch = call.epoch();
    call.update_roster(epoch + 1, [starter, third].into())
        .unwrap();
    assert!(call.is_active());
    assert_eq!(call.participants().len(), 2);
    let mut call = f.call.clone();
    call.update_roster(epoch + 1, [second, third].into())
        .unwrap();
    assert!(!call.is_active() && call.participants().is_empty());
    assert!(matches!(
        call.join(authority(second), SendProfile::HIDDEN_AUDIO),
        Err(Error::Inactive)
    ));
}
