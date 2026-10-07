//! The repository's `deny.toml` fails `cargo deny check bans` on two versions of one crate
//! (PRD §22.8 ED-22, T-LIC-3). Runs the installed `cargo-deny`, as `cargo xtask ci` does.

use std::path::Path;
use std::process::Output;

use xtask::workspace;

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("create directory");
    std::fs::write(path, text).expect("write fixture file");
}

/// A crate `twice` at `version` in `<dir>/twice-<version>`, outside the fixture workspace.
fn twice(dir: &Path, version: &str) {
    let root = dir.join(format!("twice-{version}"));
    write(
        &root.join("Cargo.toml"),
        &format!(
            "[package]\nname = \"twice\"\nversion = \"{version}\"\nedition = \"2024\"\npublish = false\n"
        ),
    );
    write(&root.join("src/lib.rs"), "");
}

/// Runs the repository's bans check on a workspace whose one member depends on `deps`.
fn bans(dir: &Path, deps: &str) -> Output {
    let ws = dir.join("ws");
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"app\"]\nresolver = \"3\"\n",
    );
    write(
        &ws.join("app/Cargo.toml"),
        &format!(
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n\n[dependencies]\n{deps}"
        ),
    );
    write(&ws.join("app/src/lib.rs"), "");
    let _ = std::fs::remove_file(ws.join("Cargo.lock"));
    let config = workspace::root().join("deny.toml");
    workspace::cargo()
        .current_dir(&ws)
        .args(["deny", "--offline", "--config"])
        .arg(&config)
        .args(["check", "bans"])
        .output()
        .expect("run cargo deny (install cargo-deny; cargo xtask ci needs it too)")
}

#[test]
fn two_versions_of_one_crate_fail_the_bans_check() {
    let dir = tempfile::tempdir().expect("temporary directory");
    twice(dir.path(), "1.0.0");
    twice(dir.path(), "2.0.0");

    let one = bans(
        dir.path(),
        "twice = { path = \"../../twice-1.0.0\", version = \"1.0.0\" }\n",
    );
    assert!(
        one.status.success(),
        "one version passes:\n{}",
        String::from_utf8_lossy(&one.stderr)
    );

    let two = bans(
        dir.path(),
        "twice = { path = \"../../twice-1.0.0\", version = \"1.0.0\" }\n\
         twice-two = { package = \"twice\", path = \"../../twice-2.0.0\", version = \"2.0.0\" }\n",
    );
    let stderr = String::from_utf8_lossy(&two.stderr);
    assert!(!two.status.success(), "two versions fail:\n{stderr}");
    assert!(
        stderr.contains("error[duplicate]") && stderr.contains("'twice'"),
        "the failure names the duplicate:\n{stderr}"
    );
}
