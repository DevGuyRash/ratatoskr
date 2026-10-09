use std::process::Command;

#[test]
fn daemon_operations_do_not_advertise_or_start_unproven_calls() {
    use rtk_calls::{BuildGate, Error, machine::*};
    use rtk_types::{DeviceId, SpaceId};
    let device = DeviceId::from_bytes([1; 16]);
    assert!(BuildGate::current().offered_capabilities().is_empty());
    assert!(matches!(
        Call::start(
            BuildGate::current(),
            Authority {
                device,
                start: true,
                join: true,
                administer: false
            },
            StartCall {
                id: CallId([1; 16]),
                space: SpaceId::from_bytes([1; 16]),
                roster: [device].into(),
                epoch: 0,
                bandwidth: Bandwidth {
                    downlink_bps: 80_000,
                    stream_bps: 80_000
                },
                mode: SpeakingMode::Hidden
            }
        ),
        Err(Error::Unproven)
    ));
}

#[test]
fn processes_refuse_unproven_calls() {
    for binary in [
        env!("CARGO_BIN_EXE_rtk-calls-media"),
        env!("CARGO_BIN_EXE_rtk-forwarder"),
    ] {
        let output = Command::new(binary).output().unwrap();
        assert!(
            !output.status.success(),
            "unproven process must refuse startup"
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("unproven in this build"));
    }
}

#[test]
#[cfg(not(feature = "test-support"))]
fn test_entry_points_cannot_open_a_production_build() {
    for binary in [
        env!("CARGO_BIN_EXE_rtk-calls-media"),
        env!("CARGO_BIN_EXE_rtk-forwarder"),
    ] {
        for flag in ["--media-test", "--synthetic-test"] {
            let output = Command::new(binary).arg(flag).output().unwrap();
            assert!(!output.status.success());
            assert_eq!(
                String::from_utf8(output.stderr).unwrap().trim(),
                "capability-absent: unproven in this build"
            );
        }
    }
}
