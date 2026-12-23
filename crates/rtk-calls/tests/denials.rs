#![cfg(feature = "test-support")]
mod common;
use common::CallFixture;
use rtk_calls::{Error, keys::*, machine::*, media::*};
use rtk_types::{DeviceId, HasOutcome, Outcome, SpaceId};
use std::time::Instant;

#[test]
fn missing_rights_roster_and_invalid_bandwidth_are_refused() {
    let member = DeviceId::from_bytes([1; 16]);
    let other = DeviceId::from_bytes([2; 16]);
    let request = StartCall {
        id: CallId([2; 16]),
        space: SpaceId::from_bytes([3; 16]),
        roster: [member].into(),
        epoch: 1,
        bandwidth: Bandwidth {
            downlink_bps: 80_000,
            stream_bps: 80_000,
        },
        mode: SpeakingMode::Hidden,
    };
    let auth = Authority {
        device: member,
        start: false,
        join: true,
        administer: false,
    };
    assert!(matches!(
        Call::start(auth, request.clone()),
        Err(Error::PolicyDenied)
    ));
    assert!(matches!(
        Call::start(
            Authority {
                device: other,
                start: true,
                ..auth
            },
            request.clone()
        ),
        Err(Error::PolicyDenied)
    ));
    let mut call = Call::start(
        Authority {
            start: true,
            ..auth
        },
        request,
    )
    .unwrap();
    assert!(matches!(
        call.join(
            Authority {
                join: false,
                ..auth
            },
            SendProfile::HIDDEN_AUDIO
        ),
        Err(Error::PolicyDenied)
    ));
    assert!(call.update_roster(1, [member].into()).is_err());
    assert!(
        Bandwidth {
            downlink_bps: 1,
            stream_bps: 80_000
        }
        .participant_cap()
        .is_err()
    );
    assert!(
        Bandwidth {
            downlink_bps: u64::MAX,
            stream_bps: 0
        }
        .participant_cap()
        .is_err()
    );
    assert_eq!(
        Bandwidth {
            downlink_bps: u64::MAX,
            stream_bps: 80_000
        }
        .participant_cap()
        .unwrap(),
        MAX_PARTICIPANTS
    );
}

#[test]
fn negotiation_refuses_nonconforming_and_unauthorized_peers() {
    let mut fixture = CallFixture::new();
    let now = Instant::now();
    let address = "127.0.0.1:45000".parse().unwrap();
    let mut forwarder = Forwarder::new(&fixture.call, address, now).unwrap();
    let (mut endpoint, offer, _) = Endpoint::new(
        fixture.keys(0),
        3,
        SpeakingMode::Hidden,
        "127.0.0.1:45001".parse().unwrap(),
        address,
        now,
    )
    .unwrap();
    let id = fixture.devices[0].certificate.device;
    for bad in [
        offer.replace("cbr=1", "cbr=0"),
        offer.replace("usedtx=0", "usedtx=1"),
        offer.replace(
            "urn:ietf:params:rtp-hdrext:sdes:mid",
            "urn:ietf:params:rtp-hdrext:ssrc-audio-level",
        ),
        offer.replace("m=audio", "m=video"),
    ] {
        assert!(forwarder.join(&fixture.call, id, &bad, now).is_err());
        assert_eq!(forwarder.participant_count(), 0);
    }
    assert!(matches!(
        forwarder.join(&fixture.call, DeviceId::from_bytes([9; 16]), &offer, now),
        Err(Error::PolicyDenied)
    ));
    let (answer, _) = forwarder.join(&fixture.call, id, &offer, now).unwrap();
    assert!(forwarder.join(&fixture.call, id, &offer, now).is_err());
    assert!(
        endpoint
            .accept_answer(&answer.replace("45000", "45002"), now)
            .is_err()
    );
    assert!(endpoint.is_closed());
    fixture.call.leave(id).unwrap();
    assert_eq!(forwarder.sync_call(&fixture.call).unwrap(), vec![id]);
    assert_eq!(forwarder.participant_count(), 0);
}

#[test]
fn admission_errors_preserve_typed_outcomes_and_local_reasons() {
    let mut fixture = CallFixture::new();
    let device = fixture.devices[0].certificate.device;
    let duplicate = fixture
        .call
        .join(
            Authority {
                device,
                start: true,
                join: true,
                administer: false,
            },
            SendProfile::HIDDEN_AUDIO,
        )
        .unwrap_err();
    assert_eq!(duplicate.outcome(), Outcome::PolicyDenied);
    assert_eq!(duplicate.to_string(), "call state conflict");

    let now = Instant::now();
    let address = "127.0.0.1:45100".parse().unwrap();
    let mut forwarder = Forwarder::new(&fixture.call, address, now).unwrap();
    let (_, offer, _) = Endpoint::new(
        fixture.keys(0),
        3,
        SpeakingMode::Hidden,
        "127.0.0.1:45101".parse().unwrap(),
        address,
        now,
    )
    .unwrap();
    for (media, outcome) in [
        ("application", Outcome::Malformed),
        ("text", Outcome::Malformed),
        ("video", Outcome::CapabilityAbsent),
    ] {
        let result = forwarder.join(
            &fixture.call,
            device,
            &offer.replace("m=audio", &format!("m={media}")),
            now,
        );
        let Err(error) = result else {
            panic!("unsupported media was admitted");
        };
        assert_eq!(error.outcome(), outcome);
        assert_eq!(forwarder.participant_count(), 0);
    }
    forwarder.join(&fixture.call, device, &offer, now).unwrap();
    let Err(duplicate) = forwarder.join(&fixture.call, device, &offer, now) else {
        panic!("duplicate leg was admitted");
    };
    assert_eq!(duplicate.outcome(), Outcome::PolicyDenied);
    assert_eq!(duplicate.to_string(), "call state conflict");
}

#[test]
fn machine_admission_uses_conformance_derived_from_the_offer() {
    let mut fixture = CallFixture::new();
    let (_, offer, _) = Endpoint::new(
        fixture.keys(0),
        3,
        SpeakingMode::Hidden,
        "127.0.0.1:45301".parse().unwrap(),
        "127.0.0.1:45300".parse().unwrap(),
        Instant::now(),
    )
    .unwrap();
    let device = fixture.devices[0].certificate.device;
    let authority = Authority {
        device,
        start: true,
        join: true,
        administer: false,
    };
    fixture.call.leave(device).unwrap();
    for bad in [
        offer.replace("cbr=1", "cbr=0"),
        offer.replace("usedtx=0", "usedtx=1"),
        offer.replace(
            "urn:ietf:params:rtp-hdrext:sdes:mid",
            "urn:ietf:params:rtp-hdrext:ssrc-audio-level",
        ),
    ] {
        // Visible-mode offers are valid profiles, but cannot authorize a hidden join.
        let profile = validate_offer(&bad, 3, SpeakingMode::Visible).unwrap();
        assert!(matches!(
            fixture.call.join(authority, profile),
            Err(Error::Nonconforming)
        ));
        assert!(!fixture.call.participants().contains_key(&device));
        assert!(matches!(
            validate_offer(&bad, 3, SpeakingMode::Hidden),
            Err(Error::Nonconforming)
        ));
    }
    fixture
        .call
        .join(
            authority,
            validate_offer(&offer, 3, SpeakingMode::Hidden).unwrap(),
        )
        .unwrap();
    assert!(fixture.call.participants().contains_key(&device));
}

#[test]
fn start_refuses_invalid_bandwidth_as_malformed() {
    let device = DeviceId::from_bytes([1; 16]);
    for bandwidth in [
        Bandwidth {
            downlink_bps: 160_000,
            stream_bps: 79_999,
        },
        Bandwidth {
            downlink_bps: 160_000,
            stream_bps: 0,
        },
        Bandwidth {
            downlink_bps: 79_999,
            stream_bps: 80_000,
        },
    ] {
        let error = Call::start(
            Authority {
                device,
                start: true,
                join: true,
                administer: false,
            },
            StartCall {
                id: CallId([2; 16]),
                space: SpaceId::from_bytes([3; 16]),
                roster: [device].into(),
                epoch: 1,
                bandwidth,
                mode: SpeakingMode::Hidden,
            },
        )
        .unwrap_err();
        assert!(matches!(error, Error::Malformed));
        assert_eq!(error.outcome(), Outcome::Malformed);
    }
}

#[test]
fn epoch_handoff_cannot_change_identity_call_or_counter_reservation() {
    let mut fixture = CallFixture::new();
    let mut crypto = MediaCrypto::new(fixture.keys(0)).unwrap();
    fixture.rotate();
    assert!(matches!(
        crypto.install_epoch(fixture.keys(1)),
        Err(Error::PolicyDenied)
    ));
    // Exercise a daemon handing a valid root to the wrong call/space, through
    // the public handoff encoding rather than accessing private key storage.
    for different_space in [false, true] {
        let key = fixture.keys(0);
        let wire = key.encode_handoff().unwrap();
        let mut context = key.context().clone();
        if different_space {
            context.space = SpaceId::from_bytes([99; 16]);
        } else {
            context.call = CallId([99; 16]);
        }
        let mut bad = zeroize::Zeroizing::new(Vec::new());
        rtk_codec::write_bytes(&mut bad, &rtk_codec::to_vec(&context).unwrap());
        bad.extend_from_slice(&wire[wire.len() - 32..]);
        assert!(matches!(
            crypto.install_epoch(EpochKeys::decode_handoff(&bad).unwrap()),
            Err(Error::PolicyDenied)
        ));
    }
    let correct = fixture.keys(0);
    let original_call = fixture.call.clone();
    let device = fixture.devices[0].certificate.device;
    fixture.call.leave(device).unwrap();
    fixture
        .call
        .join(
            Authority {
                device,
                start: true,
                join: true,
                administer: false,
            },
            SendProfile::HIDDEN_AUDIO,
        )
        .unwrap();
    assert!(matches!(
        crypto.install_epoch(fixture.keys(0)),
        Err(Error::PolicyDenied)
    ));
    fixture.call = original_call;
    let packet = crypto.encrypt(&[0; FRAME_BYTES]).unwrap();
    for offset in [0, 8, 17, packet.len() - 1] {
        let mut bad = packet.clone();
        bad[offset] ^= 128;
        assert!(crypto.decrypt(&bad).is_err());
    }
    crypto.install_epoch(correct).unwrap();
    assert!(matches!(
        crypto.install_epoch(fixture.keys(0)),
        Err(Error::EpochStale)
    ));
    assert!(crypto.decrypt(&packet).is_err());
}

#[test]
fn stale_call_snapshots_cannot_readmit_departed_devices() {
    for departure in ["leave", "remove", "end"] {
        let mut fixture = CallFixture::new();
        let device = fixture.devices[0].certificate.device;
        let authority = Authority {
            device,
            start: true,
            join: true,
            administer: false,
        };
        let now = Instant::now();
        let address = "127.0.0.1:45200".parse().unwrap();
        let (_, offer, _) = Endpoint::new(
            fixture.keys(0),
            3,
            SpeakingMode::Hidden,
            "127.0.0.1:45201".parse().unwrap(),
            address,
            now,
        )
        .unwrap();
        let stale = fixture.call.clone();
        let mut forwarder = Forwarder::new(&fixture.call, address, now).unwrap();
        forwarder.join(&fixture.call, device, &offer, now).unwrap();
        match departure {
            "leave" => fixture.call.leave(device).unwrap(),
            "remove" => {
                fixture
                    .call
                    .update_roster(
                        fixture.call.epoch() + 1,
                        fixture.devices[1..]
                            .iter()
                            .map(|d| d.certificate.device)
                            .collect(),
                    )
                    .unwrap();
            }
            "end" => fixture.call.end(authority).unwrap(),
            _ => unreachable!(),
        }
        assert_eq!(forwarder.sync_call(&fixture.call).unwrap(), vec![device]);
        assert!(
            matches!(
                forwarder.join(&stale, device, &offer, now),
                Err(Error::PolicyDenied)
            ),
            "{departure}"
        );
        assert!(
            matches!(forwarder.sync_call(&stale), Err(Error::PolicyDenied)),
            "{departure}"
        );
        assert_eq!(forwarder.participant_count(), 0);

        if departure == "leave" {
            // Join must also advance the accepted snapshot, even without SyncCall.
            fixture
                .call
                .join(authority, SendProfile::HIDDEN_AUDIO)
                .unwrap();
            let mut forwarder = Forwarder::new(&stale, address, now).unwrap();
            forwarder.join(&fixture.call, device, &offer, now).unwrap();
            forwarder.leave(device);
            assert!(matches!(
                forwarder.join(&stale, device, &offer, now),
                Err(Error::PolicyDenied)
            ));
            assert!(matches!(
                forwarder.sync_call(&stale),
                Err(Error::PolicyDenied)
            ));
            forwarder.join(&fixture.call, device, &offer, now).unwrap();
            assert_eq!(forwarder.participant_count(), 1);
        }
    }
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(32))]
    #[test]
    fn udp_and_sframe_parsers_do_not_panic(
        bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..2200)
    ) {
        let mut fixture = CallFixture::new();
        let now = Instant::now();
        let address = "127.0.0.1:46000".parse().unwrap();
        let mut forwarder = Forwarder::new(&fixture.call, address, now).unwrap();
        let (mut endpoint, offer, _) = Endpoint::new(
            fixture.keys(0),
            3,
            SpeakingMode::Hidden,
            "127.0.0.1:46001".parse().unwrap(),
            address,
            now,
        ).unwrap();
        forwarder.join(&fixture.call, fixture.devices[0].certificate.device, &offer, now).unwrap();
        let _ = forwarder.receive(now, "127.0.0.1:46001".parse().unwrap(), &bytes);
        let _ = endpoint.receive(now, address, &bytes);
        let mut crypto = MediaCrypto::new(fixture.keys(0)).unwrap();
        let _ = crypto.decrypt(&bytes);
    }
}

#[test]
fn offers_and_answers_must_parse_before_they_are_admitted() {
    let mut fixture = CallFixture::new();
    let forwarder_at = "127.0.0.1:45300".parse().unwrap();
    let (_, offer, _) = Endpoint::new(
        fixture.keys(0),
        3,
        SpeakingMode::Hidden,
        "127.0.0.1:45301".parse().unwrap(),
        forwarder_at,
        Instant::now(),
    )
    .unwrap();
    let device = fixture.devices[0].certificate.device;
    // The payload type is out of range: every line the join profile counts is intact, but the
    // adopted SDP parser refuses it, so a receiver that stopped at the profile would admit an
    // offer its forwarder can never answer.
    let poisoned = |sdp: &str| sdp.replace("UDP/TLS/RTP/SAVPF 111", "UDP/TLS/RTP/SAVPF 99999");
    assert!(matches!(
        validate_offer(&poisoned(&offer), 3, SpeakingMode::Hidden),
        Err(Error::Malformed)
    ));
    validate_offer(&offer, 3, SpeakingMode::Hidden).unwrap();
    // The answer a forwarder gives is admitted; the same answer with the same defect is not.
    let mut forwarder = Forwarder::new(&fixture.call, forwarder_at, Instant::now()).unwrap();
    let (answer, _) = forwarder
        .join(&fixture.call, device, &offer, Instant::now())
        .unwrap();
    validate_answer(&answer, forwarder_at).unwrap();
    assert!(matches!(
        validate_answer(&poisoned(&answer), forwarder_at),
        Err(Error::Malformed)
    ));
}
