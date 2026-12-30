//! The generated bindings (PRD §17.5, "Library"): Python drives the library through them, and
//! every language has a method for every operation of the registry.
#![cfg(target_os = "linux")]
use std::path::PathBuf;
use std::process::Command;

fn cargo(arguments: &[&str]) -> String {
    let output = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(arguments)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn a_python_program_uses_the_generated_bindings() {
    let directory = rtk_testkit::private_tempdir().unwrap();
    let bindings = directory.path().join("bindings");
    cargo(&[
        "run",
        "-p",
        "rtk-ffi",
        "--example",
        "bindings",
        "--",
        bindings.to_str().unwrap(),
    ]);
    let written = |name: &str| std::fs::read_to_string(bindings.join(name)).unwrap();
    for name in ["ratatoskr.py", "Ratatoskr.swift", "Ratatoskr.kt"] {
        let text = written(name);
        for spec in rtk_api::operations() {
            assert!(
                text.contains(&format!("\"{}\"", spec.id)),
                "{name}: {}",
                spec.id
            );
        }
    }
    let library: PathBuf = cargo(&["build", "-p", "rtk-ffi", "--lib", "--message-format=json"])
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .flat_map(|event| event["filenames"].as_array().cloned().unwrap_or_default())
        .filter_map(|name| name.as_str().map(PathBuf::from))
        .find(|name| name.ends_with("librtk_ffi.so"))
        .unwrap();
    let state = directory.path().join("state");
    rtk_crypto::private_fs::create_dir_all(&state).unwrap();
    let output = Command::new("python3")
        .arg("-B")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/client.py"
        ))
        .arg(library)
        .arg(&state)
        .env("PYTHONPATH", &bindings)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
