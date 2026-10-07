use std::process::Command;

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
