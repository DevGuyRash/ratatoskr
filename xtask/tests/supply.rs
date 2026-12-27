use std::collections::BTreeMap;
use std::path::Path;
#[cfg(unix)]
use xtask::package::program;
use xtask::{supply, vendor};

fn fixture(root: &Path) {
    let package = root.join("vendor/fixture-1.0.0");
    std::fs::create_dir_all(&package).unwrap();
    std::fs::write(root.join("Cargo.lock"), "version = 4\n[[package]]\nname = 'fixture'\nversion = '1.0.0'\nsource = 'registry+https://github.com/rust-lang/crates.io-index'\nchecksum = 'package-pin'\n").unwrap();
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = 'fixture'\nversion = '1.0.0'\n",
        ),
        ("lib.rs", "pub const ANSWER: u8 = 42;\n"),
    ];
    let mut sums = BTreeMap::new();
    for (name, text) in files {
        std::fs::write(package.join(name), text).unwrap();
        sums.insert(name, supply::digest(text.as_bytes()));
    }
    std::fs::write(
        package.join(".cargo-checksum.json"),
        serde_json::to_vec(&serde_json::json!({"package":"package-pin", "files":sums})).unwrap(),
    )
    .unwrap();
}

#[test]
fn vendor_refuses_changed_missing_added_or_unpinned_sources() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fixture(root);
    let check = || vendor::verify(&root.join("Cargo.lock"), &root.join("vendor"));
    check().unwrap();
    std::fs::write(
        root.join("vendor/fixture-1.0.0/lib.rs"),
        "pub const ANSWER: u8 = 43;",
    )
    .unwrap();
    assert!(check().unwrap_err().contains("checksum mismatch"));
    fixture(root);
    std::fs::remove_file(root.join("vendor/fixture-1.0.0/lib.rs")).unwrap();
    assert!(check().unwrap_err().contains("inventory"));
    fixture(root);
    std::fs::write(root.join("vendor/fixture-1.0.0/extra.rs"), "").unwrap();
    assert!(check().unwrap_err().contains("inventory"));
    std::fs::remove_file(root.join("vendor/fixture-1.0.0/extra.rs")).unwrap();
    let lock = std::fs::read_to_string(root.join("Cargo.lock")).unwrap();
    std::fs::write(
        root.join("Cargo.lock"),
        lock.replace("package-pin", "different-pin"),
    )
    .unwrap();
    assert!(check().unwrap_err().contains("package checksum"));
    fixture(root);
    std::fs::remove_dir_all(root.join("vendor/fixture-1.0.0")).unwrap();
    assert!(check().unwrap_err().contains("missing locked packages"));
}

#[test]
fn malformed_or_empty_cargo_artifacts_do_not_pass() {
    for bytes in [b"".as_slice(), b"{}", b"not JSON"] {
        assert!(supply::executables(bytes).is_err());
    }
}

#[cfg(unix)]
#[test]
fn missing_tools_and_failed_binary_audits_fail_closed() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let cargo = dir.path().join("cargo-fixture");
    let binary = dir.path().join("rtkd");
    std::fs::write(&binary, b"fixture").unwrap();
    std::fs::write(&cargo, "#!/bin/sh\nexit 1\n").unwrap();
    std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o700)).unwrap();
    let missing = supply::tools(&cargo, dir.path()).unwrap_err();
    assert!(
        missing.contains("cargo-auditable")
            && missing.contains("cargo-audit (with binary-scanning)")
    );
    // The test tool accepts only the required offline build/audit invocations.
    std::fs::write(&cargo, r#"#!/bin/sh
case "$*" in
  'auditable --version'|'audit bin --help') exit 0 ;;
  'tree '*) exit 0 ;;
  'auditable build --offline --locked --package rtkd --bin rtkd --features  --release --message-format=json --config '*' --target-dir '*)
    printf '%s\n' '{"reason":"compiler-artifact","profile":{"test":false},"executable":"/fixture/release/rtkd"}' ;;
  'audit --no-fetch --no-yanked bin --max-binary-size 7 /fixture/release/rtkd') echo 'fixture: vulnerable-crate 1.0.0 RUSTSEC advisory details'; echo 'audit failed' >&2; exit 2 ;;
  *) echo 'unexpected or online command' >&2; exit 7 ;;
esac
"#.replace("/fixture/release/rtkd", &binary.display().to_string())).unwrap();
    std::fs::write(dir.path().join("deny.toml"), "[advisories]\nignore = []\n").unwrap();
    let failure = supply::auditable(
        &cargo,
        dir.path(),
        &dir.path().join("target"),
        &[&program("rtkd", "rtkd")],
    )
    .unwrap_err();
    assert!(
        failure.contains("vulnerable-crate 1.0.0 RUSTSEC advisory details")
            && failure.contains("audit failed"),
        "{failure}"
    );
    let script = std::fs::read_to_string(&cargo).unwrap();
    let embedded = format!(
        "Found 'cargo auditable' data in {} (1 dependencies)",
        binary.display()
    );
    for report in [
        "warning: was not built with 'cargo auditable', the report will be incomplete",
        "",
        "Found 'cargo auditable' data in /other/binary (1 dependencies)",
        embedded.as_str(),
    ] {
        let script = script.replace(
            "echo 'fixture: vulnerable-crate 1.0.0 RUSTSEC advisory details'; echo 'audit failed' >&2; exit 2",
            &format!("echo \"{report}\" >&2; exit 0"),
        );
        std::fs::write(&cargo, script).unwrap();
        let result = supply::auditable(
            &cargo,
            dir.path(),
            &dir.path().join("target"),
            &[&program("rtkd", "rtkd")],
        );
        if report == embedded {
            assert_eq!(result.unwrap().as_slice(), std::slice::from_ref(&binary));
        } else {
            assert!(
                result
                    .unwrap_err()
                    .contains("did not confirm an embedded dependency list")
            );
        }
    }
    std::fs::remove_file(&binary).unwrap();
    assert!(
        supply::auditable(
            &cargo,
            dir.path(),
            &dir.path().join("target"),
            &[&program("rtkd", "rtkd")]
        )
        .unwrap_err()
        .contains("cannot measure")
    );
}

proptest::proptest! {
    #[test]
    fn arbitrary_cargo_output_never_panics(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096)) {
        let _ = supply::executables(&bytes);
    }
    #[test]
    fn arbitrary_vendor_lock_never_panics(text in ".{0,2048}") {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.lock"), text).unwrap();
        std::fs::create_dir(dir.path().join("vendor")).unwrap();
        let _ = vendor::verify(&dir.path().join("Cargo.lock"), &dir.path().join("vendor"));
    }
}

#[cfg(unix)]
#[test]
fn vet_requires_in_repo_records_and_propagates_missing_audits() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let cargo = dir.path().join("cargo-fixture");
    std::fs::write(&cargo, "#!/bin/sh\ncase \"$*\" in\n'vet --version') exit 0;;\n'vet --locked --frozen --store-path '*) echo 'missing audit: fixture@1.0.0'; exit 1;;\n*) exit 9;;\nesac\n").unwrap();
    std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        supply::vet(&cargo, dir.path())
            .unwrap_err()
            .contains("missing in-repo vet record")
    );
    let store = dir.path().join("xtask/supply-chain");
    std::fs::create_dir_all(&store).unwrap();
    for name in ["config.toml", "audits.toml", "imports.lock"] {
        std::fs::write(store.join(name), "").unwrap();
    }
    assert!(
        supply::vet(&cargo, dir.path())
            .unwrap_err()
            .contains("missing audit: fixture@1.0.0")
    );
    assert!(
        supply::vet(Path::new("/nonexistent-cargo"), dir.path())
            .unwrap_err()
            .contains("cargo-vet")
    );
}

#[cfg(unix)]
#[test]
fn real_auditable_pipeline_requires_embedded_data_and_names_advisories() {
    use std::os::unix::fs::PermissionsExt;
    let dir =
        tempfile::tempdir_in(xtask::workspace::target_dir(&xtask::workspace::root())).unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join(".cargo")).unwrap();
    std::fs::create_dir_all(root.join("advisories/crates")).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='audit-fixture'\nversion='1.0.0'\nedition='2024'\n[dependencies]\nitoa='=1.0.18'\n[workspace]\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/main.rs"),
        "fn main() { let mut b = itoa::Buffer::new(); println!(\"{}\", b.format(42)); }\n",
    )
    .unwrap();
    std::fs::write(
        root.join(".cargo/audit.toml"),
        format!(
            "[database]\npath = '{}'\nfetch = false\nstale = false\n",
            root.join("advisories").display()
        ),
    )
    .unwrap();
    std::fs::write(
        root.join("deny.toml"),
        "[advisories]\nignore = [{ id = 'RUSTSEC-2026-0001', reason = 'accepted fixture risk' }]\n",
    )
    .unwrap();
    let cargo = supply::cargo_path();
    supply::run(
        std::process::Command::new(&cargo)
            .current_dir(root)
            .args(["generate-lockfile", "--offline"]),
    )
    .unwrap();
    let target = root.join("target");
    let binaries = supply::auditable(
        &cargo,
        root,
        &target,
        &[&program("audit-fixture", "audit-fixture")],
    )
    .unwrap();
    assert_eq!(binaries.len(), 1);
    // A valid ELF may exceed cargo-audit's default 100 MiB input bound. Trailing
    // sparse padding preserves its real embedded dependency section.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&binaries[0])
        .unwrap()
        .set_len(100 * 1024 * 1024 + 1)
        .unwrap();
    let default_limit = supply::run(
        std::process::Command::new(&cargo)
            .current_dir(root)
            .args(["audit", "--no-fetch", "--no-yanked", "bin"])
            .arg(&binaries[0]),
    )
    .unwrap_err();
    assert!(
        default_limit.contains("exceeds max size limit"),
        "{default_limit}"
    );
    let padded_cargo = root.join("cargo-large-artifact");
    let artifact = serde_json::json!({"reason":"compiler-artifact", "profile":{"test":false}, "executable":binaries[0]});
    let script = format!(
        "#!/bin/sh\ncase \"$*\" in\n'auditable build '*) printf '%s\\n' '{}' ;;\n*) exec '{}' \"$@\" ;;\nesac\n",
        artifact.to_string().replace('\'', "'\\''"),
        cargo.display().to_string().replace('\'', "'\\''")
    );
    std::fs::write(&padded_cargo, script).unwrap();
    std::fs::set_permissions(&padded_cargo, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        supply::auditable(
            &padded_cargo,
            root,
            &target,
            &[&program("audit-fixture", "audit-fixture")]
        )
        .unwrap(),
        binaries
    );
    // Cargo-audit may recover dependencies from panic strings or fail outright; the gate
    // must refuse an ordinary binary either way.
    let ordinary = Path::new(env!("CARGO_BIN_EXE_xtask"));
    if let Ok(audit) = supply::run(
        std::process::Command::new(&cargo)
            .current_dir(root)
            .args(["audit", "--no-fetch", "--no-yanked", "bin"])
            .arg(ordinary),
    ) {
        assert!(
            String::from_utf8_lossy(&audit.stderr).contains("not built with 'cargo auditable'")
        );
    }
    let bypass = root.join("cargo-without-auditable");
    let artifact = serde_json::json!({"reason":"compiler-artifact", "profile":{"test":false}, "executable":ordinary});
    let script = format!(
        "#!/bin/sh\ncase \"$*\" in\n'auditable build '*) printf '%s\\n' '{}' ;;\n*) exec '{}' \"$@\" ;;\nesac\n",
        artifact.to_string().replace('\'', "'\\''"),
        cargo.display().to_string().replace('\'', "'\\''")
    );
    std::fs::write(&bypass, script).unwrap();
    std::fs::set_permissions(&bypass, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        supply::auditable(
            &bypass,
            root,
            &target,
            &[&program("audit-fixture", "audit-fixture")]
        )
        .is_err()
    );
    let advisories = root.join("advisories/crates/itoa");
    std::fs::create_dir(&advisories).unwrap();
    std::fs::write(
        advisories.join("RUSTSEC-2026-0001.md"),
        r#"```toml
[advisory]
id = "RUSTSEC-2026-0001"
package = "itoa"
date = "2026-01-01"
url = "https://example.invalid/advisory"
[versions]
patched = [">= 2.0.0"]
```
# Fixture advisory
This advisory exists only in the isolated test database.
"#,
    )
    .unwrap();
    assert_eq!(
        supply::auditable(
            &padded_cargo,
            root,
            &target,
            &[&program("audit-fixture", "audit-fixture")]
        )
        .unwrap()
        .len(),
        1
    );
    std::fs::write(
        advisories.join("RUSTSEC-2026-0002.md"),
        r#"```toml
[advisory]
id = "RUSTSEC-2026-0002"
package = "itoa"
date = "2026-01-02"
url = "https://example.invalid/advisory-2"
[versions]
patched = [">= 3.0.0"]
```
# Second fixture advisory
This advisory is not accepted by the fixture deny list.
"#,
    )
    .unwrap();
    let failure = supply::auditable(
        &padded_cargo,
        root,
        &target,
        &[&program("audit-fixture", "audit-fixture")],
    )
    .unwrap_err();
    assert!(
        failure.contains("itoa")
            && failure.contains("RUSTSEC-2026-0002")
            && failure.contains("3.0.0"),
        "{failure}"
    );
    std::fs::write(
        root.join("src/main.rs"),
        "fn main() { missing_function_for_fixture(); }\n",
    )
    .unwrap();
    let failure = supply::auditable(
        &cargo,
        root,
        &target,
        &[&program("audit-fixture", "audit-fixture")],
    )
    .unwrap_err();
    assert!(
        failure.contains("error[E0425]")
            && failure.contains("missing_function_for_fixture")
            && failure.contains("src/main.rs")
            && failure.contains("could not compile"),
        "{failure}"
    );
    assert!(!failure.contains("\"reason\":"), "{failure}");
}
