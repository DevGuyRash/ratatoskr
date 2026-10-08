#![cfg(feature = "test-support")]
mod common;
use common::*;
use rtk_calls::{BuildGate, Error, keys::*, machine::*};
use rtk_mls::{ExporterPurpose, Group, GroupPolicy, Provider};
use rtk_types::{DeviceId, HasOutcome, Outcome};

fn authority(device: DeviceId) -> Authority {
    Authority {
        device,
        start: true,
        join: true,
        administer: false,
    }
}
fn call(w: &World, group: Group, alice: &mut Device, members: &[DeviceId]) -> Call {
    let mut call = Call::start(
        BuildGate::for_test(),
        authority(alice.certificate.device),
        StartCall {
            id: CallId([3; 16]),
            space: group.space(),
            roster: members.iter().copied().collect(),
            epoch: alice.info(w, group).epoch,
            bandwidth: Bandwidth {
                downlink_bps: 160_000,
                stream_bps: 80_000,
            },
            mode: SpeakingMode::default(),
        },
    )
    .unwrap();
    for device in members {
        call.join(
            BuildGate::for_test(),
            authority(*device),
            SendProfile::HIDDEN_AUDIO,
        )
        .unwrap();
    }
    call
}
fn keys(w: &World, group: Group, d: &mut Device, call: &Call) -> EpochKeys {
    EpochKeys::derive(
        call,
        &group,
        &Provider::new(&w.crypto, &mut d.rng, &d.store),
        &w.validation(),
        d.certificate.device,
    )
    .unwrap()
}

#[test]
fn lifecycle_denials_cap_and_recording_effects() {
    let w = World::new();
    let mut a = w.device(1);
    let group = a.create(&w, space(), GroupPolicy::default());
    let id = a.certificate.device;
    let mut c = call(&w, group, &mut a, &[id]);
    assert_eq!(
        BuildGate::current().check().unwrap_err().to_string(),
        "unproven in this build"
    );
    assert_eq!(
        BuildGate::current().check().unwrap_err().outcome(),
        Outcome::CapabilityAbsent
    );
    assert!(BuildGate::current().offered_capabilities().is_empty());
    assert!(matches!(
        c.join(
            BuildGate::current(),
            authority(id),
            SendProfile::HIDDEN_AUDIO
        ),
        Err(Error::Unproven)
    ));
    assert!(matches!(
        c.join(
            BuildGate::for_test(),
            authority(DeviceId::from_bytes([9; 16])),
            SendProfile::HIDDEN_AUDIO
        ),
        Err(Error::PolicyDenied)
    ));
    assert!(matches!(
        c.join(
            BuildGate::for_test(),
            authority(id),
            SendProfile::HIDDEN_AUDIO
        ),
        Err(Error::Conflict)
    ));
    let recording = c
        .record_start(
            id,
            PlaintextDestination {
                name: "member's recorder".into(),
                host_operated: false,
            },
            rtk_proto::LedgerId::from_bytes([4; 16]),
            rtk_types::AttemptId::from_bytes([5; 16]),
            w.now,
        )
        .unwrap();
    assert_eq!(recording.notify, [id].into());
    assert_eq!(
        recording.disclosure.path,
        rtk_proto::DisclosurePath::CallRecording
    );
    let old_stream = c.participants()[&id];
    c.leave(id).unwrap();
    assert!(
        c.record_start(
            id,
            recording.destination,
            recording.disclosure.ledger_id,
            recording.disclosure.attempt_id,
            w.now
        )
        .is_err()
    );
    for profile in [
        SendProfile {
            dtx: true,
            ..SendProfile::HIDDEN_AUDIO
        },
        SendProfile {
            constant_bitrate: false,
            ..SendProfile::HIDDEN_AUDIO
        },
        SendProfile {
            voice_metadata: true,
            ..SendProfile::HIDDEN_AUDIO
        },
    ] {
        assert!(matches!(
            c.join(BuildGate::for_test(), authority(id), profile),
            Err(Error::Nonconforming)
        ));
    }
    assert!(matches!(
        c.join(
            BuildGate::for_test(),
            authority(id),
            SendProfile {
                video: true,
                ..SendProfile::HIDDEN_AUDIO
            }
        ),
        Err(Error::VideoUnavailable)
    ));
    let stream = c
        .join(
            BuildGate::for_test(),
            authority(id),
            SendProfile::HIDDEN_AUDIO,
        )
        .unwrap();
    assert_ne!(old_stream, stream);
    let all: Vec<_> = (1..=4).map(|n| DeviceId::from_bytes([n; 16])).collect();
    c.update_roster(1, all.iter().copied().collect()).unwrap();
    c.join(
        BuildGate::for_test(),
        authority(all[1]),
        SendProfile::HIDDEN_AUDIO,
    )
    .unwrap();
    c.join(
        BuildGate::for_test(),
        authority(all[2]),
        SendProfile::HIDDEN_AUDIO,
    )
    .unwrap();
    assert!(matches!(
        c.join(
            BuildGate::for_test(),
            authority(all[3]),
            SendProfile::HIDDEN_AUDIO
        ),
        Err(Error::ParticipantCap)
    ));
    assert_eq!(c.mode(), SpeakingMode::Hidden);
    assert!(c.end(authority(all[1])).is_err());
    c.end(authority(id)).unwrap();
    assert!(matches!(c.leave(id), Err(Error::Inactive)));
}

#[test]
fn real_mls_exporter_rotation_removal_replay_and_handoff() {
    let w = World::new();
    let mut a = w.device(1);
    let mut b = w.device(2);
    let mut d = w.device(3);
    let group = a.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut a, &mut b);
    let (commit, header, consent) = invite(&w, group, &mut b, &mut d);
    a.process_commit(&w, group, &commit, &header, &[consent]);
    let members = [
        a.certificate.device,
        b.certificate.device,
        d.certificate.device,
    ];
    let mut c = call(&w, group, &mut a, &members);
    let call_id = c.id();
    let export = |device: &mut Device| {
        group.export_secret(
            &Provider::new(&w.crypto, &mut device.rng, &device.store),
            ExporterPurpose::SFrame,
            &call_id.0,
            &w.validation(),
        )
    };
    let before_a = export(&mut a).unwrap();
    let before_d = export(&mut d).unwrap();
    assert!(before_a.as_bytes() == before_d.as_bytes());
    let mut ac = MediaCrypto::new(keys(&w, group, &mut a, &c)).unwrap();
    let bk = keys(&w, group, &mut b, &c);
    let handoff = bk.encode_handoff().unwrap();
    let mut bc = MediaCrypto::new(EpochKeys::decode_handoff(&handoff).unwrap()).unwrap();
    let mut dc = MediaCrypto::new(keys(&w, group, &mut d, &c)).unwrap();
    let plaintext = [31; FRAME_BYTES];
    let old = ac.encrypt(&plaintext).unwrap();
    assert_eq!(old.len(), ENCRYPTED_FRAME_BYTES);
    assert_ne!(&old[..FRAME_BYTES], &plaintext);
    // Even the correct public KID and roster do not let the SFU guess a base key.
    let mut guessed = bk.encode_handoff().unwrap();
    let base_start = guessed.len() - 32;
    guessed[base_start..].fill(0);
    let mut without_mls = MediaCrypto::new(EpochKeys::decode_handoff(&guessed).unwrap()).unwrap();
    assert!(matches!(
        without_mls.decrypt(&old),
        Err(Error::DecryptFailed)
    ));
    assert_eq!(&*bc.decrypt(&old).unwrap().1, &plaintext);
    assert!(matches!(bc.decrypt(&old), Err(Error::DecryptFailed)));
    assert_eq!(&*dc.decrypt(&old).unwrap().1, &plaintext);
    let header = a.header(space());
    let tx = a.store.transaction();
    let p = Provider::new(&w.crypto, &mut a.rng, &tx);
    let commit = group
        .remove_member(
            &p,
            &a.signer,
            &header,
            b.certificate.device,
            &w.validation(),
        )
        .unwrap();
    group
        .merge_pending(&p, &a.signer, &[], &w.validation(), |_| Ok(()))
        .unwrap();
    tx.commit();
    d.process_commit(&w, group, &commit, &header, &[]);
    b.process_commit(&w, group, &commit, &header, &[]);
    assert!(matches!(export(&mut b), Err(rtk_mls::Error::Inactive)));
    let after_a = export(&mut a).unwrap();
    let after_d = export(&mut d).unwrap();
    assert!(after_a.as_bytes() == after_d.as_bytes());
    assert!(before_a.as_bytes() != after_a.as_bytes());
    assert!(before_d.as_bytes() != after_d.as_bytes());
    c.update_roster(3, [members[0], members[2]].into()).unwrap();
    ac.install_epoch(keys(&w, group, &mut a, &c)).unwrap();
    dc.install_epoch(keys(&w, group, &mut d, &c)).unwrap();
    assert!(matches!(dc.decrypt(&old), Err(Error::DecryptFailed)));
    let new = ac.encrypt(&plaintext).unwrap();
    assert_ne!(old, new);
    assert_eq!(&*dc.decrypt(&new).unwrap().1, &plaintext);
    assert!(matches!(bc.decrypt(&new), Err(Error::DecryptFailed)));
    let from_d = dc.encrypt(&plaintext).unwrap();
    assert_eq!(ac.decrypt(&from_d).unwrap().0, members[2]);
    assert!(matches!(
        EpochKeys::derive(
            &c,
            &group,
            &Provider::new(&w.crypto, &mut b.rng, &b.store),
            &w.validation(),
            members[1]
        ),
        Err(Error::PolicyDenied)
    ));
    assert!(matches!(
        ac.install_epoch(keys(&w, group, &mut a, &c)),
        Err(Error::EpochStale)
    ));
    assert!(matches!(ac.encrypt(&[1; 79]), Err(Error::Nonconforming)));
}

proptest::proptest! {
    #[test]
    fn handoff_parser_is_bounded(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096)) {
        let _ = EpochKeys::decode_handoff(&bytes);
    }
}
