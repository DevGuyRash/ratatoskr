#![cfg(feature = "test-support")]
mod common;
use common::CallFixture;
use rtk_calls::{Error, machine::*, media::*};
use rtk_types::{DeviceId, HasOutcome, Outcome, PrincipalId, WakeLevel};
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
/// of an answered offer is a conflict and the forwarder never exceeds its cap.
#[test]
fn rejoin_with_a_newer_stream_replaces_the_leg_and_a_repeat_conflicts() {
    let mut f = CallFixture::new();
    let device = f.devices[0].certificate.device;
    let now = Instant::now();
    let remote = "127.0.0.1:42100".parse().unwrap();
    let local = "127.0.0.1:42101".parse().unwrap();
    let mut sf = Forwarder::new(&f.call, remote, now).unwrap();
    let offer = |f: &mut CallFixture| {
        Endpoint::new(f.keys(0), 3, SpeakingMode::Hidden, local, remote, now)
            .unwrap()
            .1
    };
    let first = offer(&mut f);
    sf.join(&f.call, device, &first, now).unwrap();
    assert!(matches!(
        sf.join(&f.call, device, &first, now),
        Err(Error::Conflict)
    ));
    f.call.leave(device).unwrap();
    f.call
        .join(authority(device), SendProfile::HIDDEN_AUDIO)
        .unwrap();
    let second = offer(&mut f);
    sf.join(&f.call, device, &second, now).unwrap();
    assert_eq!(sf.participant_count(), 1);
    assert!(matches!(
        sf.join(&f.call, device, &second, now),
        Err(Error::Conflict)
    ));
    // Another device still gets its own leg; the replacement did not consume a slot.
    let other = f.devices[1].certificate.device;
    let (_, other_offer, _) =
        Endpoint::new(f.keys(1), 3, SpeakingMode::Hidden, local, remote, now).unwrap();
    sf.join(&f.call, other, &other_offer, now).unwrap();
    assert_eq!(sf.participant_count(), 2);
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
        Err(Error::Nonconforming)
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

#[test]
fn call_start_wake_requires_start_authority_and_preserves_the_wake_request() {
    let f = CallFixture::new();
    let device = f.devices[0].certificate.device;
    let target = PrincipalId::from_bytes([2; 16]);
    let request = StartCall {
        id: CallId([12; 16]),
        space: f.call.space(),
        epoch: f.call.epoch(),
        roster: [device].into(),
        bandwidth: Bandwidth {
            downlink_bps: 80_000,
            stream_bps: 80_000,
        },
        mode: SpeakingMode::Hidden,
    };
    let wake = rtk_wake::WakeRequest::new(WakeLevel::Urgent, [target]).unwrap();
    for auth in [
        Authority {
            start: false,
            ..authority(device)
        },
        authority(DeviceId::from_bytes([99; 16])),
    ] {
        assert!(matches!(
            Call::start_with_wake(auth, request.clone(), wake.clone()),
            Err(Error::PolicyDenied)
        ));
    }
    let started = Call::start_with_wake(authority(device), request, wake.clone()).unwrap();
    assert!(started.call.is_active());
    assert_eq!(started.wake.call(), started.call.id());
    assert_eq!(started.wake.space(), started.call.space());
    assert_eq!(started.wake.actor(), device);
    assert_eq!(started.wake.request(), &wake);
    started
        .wake
        .request()
        .validate_audience(&[target].into())
        .unwrap();
    assert!(
        started
            .wake
            .request()
            .validate_audience(&Default::default())
            .is_err()
    );
    // The returned intent composes with the shared broker grant evaluator; call:start
    // does not manufacture a grant or bypass recipient consent.
    use rtk_types::{DurationMs, Timestamp};
    use rtk_wake::*;
    let rights = WakeRights {
        ceiling: WakeLevel::Urgent,
        interrupt: false,
        multicast: false,
        targets: WakeTargetScope::Any,
        valid_from: None,
        valid_until: None,
    };
    let mut budgets = WakeBudgetLedger::new(
        WakeBudget::new(1, DurationMs::from_secs(60)),
        WakeBudget::new(1, DurationMs::from_secs(60)),
    );
    let mut coalescer = WakeCoalescer::new(DurationMs::from_secs(1));
    let grant = grant_wake(WakeGrantInput {
        now: Timestamp::from_millis(1),
        sender: PrincipalId::from_bytes([1; 16]),
        recipient: target,
        request: started.wake.request(),
        rights: &rights,
        consent_ceiling: WakeLevel::Normal,
        quiet_hours_ceiling: WakeLevel::Urgent,
        budgets: &mut budgets,
        coalescer: &mut coalescer,
        group: Some(started.wake.space()),
        role: None,
        message_seq: None,
        cycles: &WakeCycleDetector::default(),
    })
    .unwrap();
    assert_eq!(grant.granted, WakeLevel::Normal);
    assert_eq!(
        grant.outcome().unwrap().to_string(),
        "wake-downgraded: recipient-policy"
    );
    assert_eq!(started.wake.request().wake_requested(), WakeLevel::Urgent);
}
