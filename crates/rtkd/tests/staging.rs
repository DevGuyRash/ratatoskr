//! PRD §17.5. Stage the service files without applying them on the build host.
use std::process::Command;

#[test]
fn staged_units_use_the_target_executable_and_reject_relative_paths() {
    let dir = tempfile::tempdir().unwrap();
    let stage = dir.path().join("units");
    let render = |binary: &str| {
        Command::new(env!("CARGO_BIN_EXE_rtkd"))
            .args(["install", "--system", "--stage"])
            .arg(&stage)
            .args(["--stage-executable", binary])
            .output()
            .unwrap()
    };
    let bad = render("bin/rtkd");
    assert!(!bad.status.success());
    assert!(!stage.exists());
    let ok = render("/opt/ratatoskr/rtkd");
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    for (role, command) in [
        ("run", "run --service"),
        ("custodian", "custodian --service endpoint"),
    ] {
        if cfg!(target_os = "macos") {
            let definition =
                std::fs::read_to_string(stage.join(format!("org.ratatoskr.rtkd-{role}.plist")))
                    .unwrap();
            let arguments: String = ["/opt/ratatoskr/endpoint/rtkd"]
                .into_iter()
                .chain(command.split(' '))
                .map(|argument| format!("<string>{argument}</string>"))
                .collect();
            assert!(definition.contains(&arguments), "{definition}");
            continue;
        }
        let unit =
            std::fs::read_to_string(stage.join(format!("systemd/system/rtkd-{role}.service")))
                .unwrap();
        assert!(
            unit.lines()
                .any(|line| line == format!("ExecStart=/opt/ratatoskr/endpoint/rtkd {command}"))
        );
    }
}

/// Windows has a system install, but only for the computer it runs on.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[test]
fn native_system_install_and_uninstall_report_unavailable() {
    let root = tempfile::tempdir().unwrap();
    for args in [vec![], vec!["--uninstall"]] {
        let result = Command::new(env!("CARGO_BIN_EXE_rtkd"))
            .args(["install", "--system", "--root"])
            .arg(root.path())
            .args(args)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("capability-absent"));
        assert!(std::fs::read_dir(root.path()).unwrap().next().is_none());
    }
}
