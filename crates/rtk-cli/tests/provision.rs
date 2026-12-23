//! Adding an extension module to this machine as its operator (PRD §16.4).
#![cfg(unix)]
use rtkd_core::extension::{ERROR_WATCHER_MODULE, error_watcher};
use serde_json::Value;
use std::{path::Path, process::Command};

const CANNOT_LOAD: &str = "this build cannot load the extension module";

fn provision(state: &Path, arguments: &[&str]) -> (bool, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_rtk"))
        .arg("--json")
        .arg("--state-dir")
        .arg(state)
        .args(["ext", "provision"])
        .args(arguments)
        .output()
        .unwrap();
    let value = serde_json::from_slice(&output.stdout).unwrap();
    (output.status.success(), value)
}

#[test]
fn a_module_that_cannot_be_loaded_is_refused_with_its_reason_and_changes_nothing() {
    let state = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    let manifest = files.path().join("manifest.json");
    std::fs::write(
        &manifest,
        serde_json::to_vec(&error_watcher().unwrap()).unwrap(),
    )
    .unwrap();
    let module = files.path().join("module.wasm");
    let catalog = state.path().join("extensions.rce");
    for unloadable in [b"".as_slice(), b"not a module"] {
        std::fs::write(&module, unloadable).unwrap();
        let (provisioned, reply) = provision(
            state.path(),
            &[
                "--module",
                module.to_str().unwrap(),
                "--manifest",
                manifest.to_str().unwrap(),
            ],
        );
        assert!(!provisioned, "{reply}");
        assert_eq!(reply["reply"]["reason"], CANNOT_LOAD, "{reply}");
        assert!(!catalog.exists());
    }
}

/// The template is there, or the person is told why it is not.
#[test]
fn the_error_watcher_template_is_provisioned_or_refused_with_its_reason() {
    let state = tempfile::tempdir().unwrap();
    let (provisioned, reply) = provision(state.path(), &["--template", "error-watcher"]);
    assert_eq!(provisioned, !ERROR_WATCHER_MODULE.is_empty(), "{reply}");
    assert_eq!(state.path().join("extensions.rce").exists(), provisioned);
    if provisioned {
        assert_eq!(reply["namespace"], "ratatoskr.error-watcher");
    } else {
        assert_eq!(reply["reply"]["reason"], CANNOT_LOAD, "{reply}");
    }
}
