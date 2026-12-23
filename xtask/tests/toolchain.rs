//! PRD §22.8 (stable Rust only): no program can be built with a compiler or flags that select
//! `curve25519-dalek`'s AVX-512 backend (RUSTSEC-2026-0620). Compiles `rtk-crypto`'s build script
//! and runs it with the environment Cargo gives it.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A `rustc` whose `-vV` reports `release`.
fn compiler(dir: &Path, release: &str) -> PathBuf {
    let path = dir.join(format!("rustc-{release}"));
    std::fs::write(
        &path,
        format!("#!/bin/sh\nprintf 'rustc {release}\\nrelease: {release}\\n'\n"),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
fn a_nightly_or_a_flag_that_selects_the_avx512_backend_fails_the_build() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("build-script");
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let built = Command::new(&rustc)
        .args(["--edition", "2024", "-o"])
        .arg(&script)
        .arg(xtask::workspace::root().join("crates/rtk-crypto/build.rs"))
        .status()
        .unwrap();
    assert!(built.success());
    let run = |rustc: &Path, cfg: Option<(&str, &str)>| -> Output {
        Command::new(&script)
            .env_remove("CARGO_CFG_NIGHTLY")
            .env_remove("CARGO_CFG_CURVE25519_DALEK_BACKEND")
            .env("RUSTC", rustc)
            .envs(cfg)
            .output()
            .unwrap()
    };
    let backend = "CARGO_CFG_CURVE25519_DALEK_BACKEND";

    // The compiler running this test is the pinned one.
    let pinned = Path::new(&rustc);
    let stable = compiler(dir.path(), "1.98.1");
    for (rustc, cfg) in [
        (pinned, None),
        (&*stable, None),
        (&*stable, Some((backend, "serial"))),
    ] {
        let output = run(rustc, cfg);
        assert!(output.status.success(), "{rustc:?} {cfg:?}: {output:?}");
    }
    let nightly = compiler(dir.path(), "1.101.0-nightly");
    for (rustc, cfg) in [
        (&*nightly, None),
        (&*stable, Some(("CARGO_CFG_NIGHTLY", ""))),
        (&*stable, Some((backend, "unstable_avx512"))),
        (&*stable, Some((backend, "avx512"))),
        (Path::new("/nonexistent/rustc"), None),
    ] {
        let output = run(rustc, cfg);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{rustc:?} {cfg:?} is refused");
        assert!(stderr.contains("RUSTSEC-2026-0620"), "{stderr}");
    }
}
