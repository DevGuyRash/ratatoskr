//! The repository's `deny.toml` fails `cargo deny check bans` on two versions of one crate
//! (PRD §22.8 ED-22, T-LIC-3). Runs the installed `cargo-deny`, as `cargo xtask ci` does.

use std::path::Path;
use std::process::Output;

use xtask::workspace;

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("create directory");
    std::fs::write(path, text).expect("write fixture file");
}

/// A crate `name` at `version` in `<dir>/<name>-<version>`, outside the fixture workspace.
fn package(dir: &Path, name: &str, version: &str) {
    let root = dir.join(format!("{name}-{version}"));
    write(
        &root.join("Cargo.toml"),
        &format!(
            "[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"2024\"\npublish = false\n"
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
    package(dir.path(), "twice", "1.0.0");
    package(dir.path(), "twice", "2.0.0");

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

/// The review of RUSTSEC-2026-0387 and RUSTSEC-2026-0620 (docs/DEPENDENCIES.md) covers today's
/// dependants and versions. A crate that starts to depend on any package on those paths fails, and
/// so does every other affected version, pre-releases included; the patched versions pass.
#[test]
fn a_new_dependant_or_affected_version_of_the_reviewed_curve_crates_fails() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let banned = |name: &str, version: &str| {
        package(dir.path(), name, version);
        let output = bans(
            dir.path(),
            &format!(
                "{name} = {{ path = \"../../{name}-{version}\", version = \"={version}\" }}\n"
            ),
        );
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let named = stderr.contains(&format!("error[banned]: crate '{name} = {version}'"));
        assert_eq!(
            !output.status.success(),
            named,
            "{name} {version}:\n{stderr}"
        );
        named
    };
    for (name, version) in [
        ("crypto-bigint", "0.5.5"),
        ("elliptic-curve", "0.13.8"),
        ("ecdsa", "0.16.9"),
        ("primeorder", "0.13.6"),
        ("p256", "0.13.2"),
        ("p384", "0.13.1"),
        ("p521", "0.13.3"),
        ("k256", "0.13.4"),
        ("cx448", "0.1.1"),
        ("pgp", "0.21.0"),
        ("voprf", "0.5.0"),
        ("opaque-ke", "3.0.0"),
        ("passkey-auth", "0.1.3"),
        ("hpke-rs-rust-crypto", "0.7.0"),
        ("hpke-rs", "0.7.0"),
        ("openmls_rust_crypto", "0.6.0"),
        ("crypto-bigint", "0.6.0-rc.8"),
        ("crypto-bigint", "0.6.1"),
        ("crypto-bigint", "0.7.0-rc.10"),
        ("crypto-bigint", "0.7.5"),
        ("curve25519-dalek", "4.2.0"),
        ("curve25519-dalek", "5.0.0-rc.1"),
        ("curve25519-dalek", "5.0.0"),
    ] {
        assert!(banned(name, version), "{name} {version} is refused");
    }
    for (name, version) in [
        ("crypto-bigint", "0.7.10"),
        ("curve25519-dalek", "4.1.3"),
        ("curve25519-dalek", "5.1.0"),
    ] {
        assert!(!banned(name, version), "{name} {version} passes");
    }
}

/// `app -> middle -> licensed-leaf`: the forbidden license is genuinely transitive.
fn licenses(dir: &Path, license: &str, exception: bool) -> Output {
    for (name, deps) in [
        ("app", "middle = { path = '../middle' }"),
        ("middle", "licensed-leaf = { path = '../licensed-leaf' }"),
        ("licensed-leaf", ""),
    ] {
        let chosen = if name == "licensed-leaf" {
            license
        } else {
            "MIT"
        };
        write(
            &dir.join(name).join("Cargo.toml"),
            &format!(
                "[package]\nname = '{name}'\nversion = '1.0.0'\nedition = '2024'\nlicense = '{chosen}'\npublish = false\n[dependencies]\n{deps}\n"
            ),
        );
        write(&dir.join(name).join("src/lib.rs"), "");
    }
    write(
        &dir.join("Cargo.toml"),
        "[workspace]\nmembers = ['app']\nexclude = ['middle', 'licensed-leaf']\nresolver = '3'\n",
    );
    let mut config = std::fs::read_to_string(workspace::root().join("deny.toml")).unwrap();
    if exception {
        config = config.replacen(
            "exceptions = [",
            "exceptions = [\n    { crate = 'licensed-leaf', allow = ['MPL-2.0'] },",
            1,
        );
    }
    write(&dir.join("deny.toml"), &config);
    workspace::cargo()
        .current_dir(dir)
        .args([
            "deny",
            "--offline",
            "--config",
            "deny.toml",
            "check",
            "licenses",
        ])
        .output()
        .expect("run installed cargo-deny")
}

#[test]
fn t_lic_1_forbidden_transitive_licenses_fail_naming_the_leaf() {
    let dir = tempfile::tempdir().unwrap();
    let allowed = licenses(dir.path(), "MIT", false);
    assert!(allowed.status.success(), "{allowed:?}");
    for license in [
        "GPL-3.0-only",
        "AGPL-3.0-only",
        "LGPL-3.0-only",
        "SSPL-1.0",
        "BUSL-1.1",
    ] {
        let output = licenses(dir.path(), license, false);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{license} must fail");
        assert!(
            stderr.contains("licensed-leaf") && stderr.contains(license),
            "{stderr}"
        );
    }
}

#[test]
fn t_lic_2_mpl_requires_a_recorded_per_crate_exception() {
    let dir = tempfile::tempdir().unwrap();
    let denied = licenses(dir.path(), "MPL-2.0", false);
    let stderr = String::from_utf8_lossy(&denied.stderr);
    assert!(!denied.status.success());
    assert!(
        stderr.contains("licensed-leaf") && stderr.contains("MPL-2.0"),
        "{stderr}"
    );
    let allowed = licenses(dir.path(), "MPL-2.0", true);
    assert!(allowed.status.success(), "{allowed:?}");
}

#[test]
fn cdla_and_openssl_are_not_blanket_allowances() {
    let dir = tempfile::tempdir().unwrap();
    for license in ["OpenSSL", "CDLA-Permissive-2.0"] {
        let denied = licenses(dir.path(), license, false);
        assert!(!denied.status.success(), "unreviewed {license} must fail");
    }
}
