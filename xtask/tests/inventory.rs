use std::path::Path;
use xtask::inventory::{self, Metadata, PostgresEvidence};

fn pg() -> Option<PostgresEvidence> {
    Some(PostgresEvidence {
        version: "18.0".into(),
        settings: [
            ("server_version", "18.0"),
            ("fsync", "on"),
            ("full_page_writes", "on"),
            ("synchronous_commit", "on"),
            ("data_checksums", "on"),
        ]
        .into_iter()
        .map(|(k, v)| (k.into(), v.into()))
        .collect(),
    })
}

fn metadata(root: &Path, build_script: bool) -> Metadata {
    let mut targets = vec![];
    if build_script {
        targets.push(serde_json::json!({"kind":["custom-build"],"src_path":root.join("build.rs")}));
    }
    serde_json::from_value(serde_json::json!({"packages":[{
        "name":"fixture", "version":"1.0.0", "manifest_path":root.join("Cargo.toml"),
        "links":"native_fixture", "targets":targets,
    }]}))
    .unwrap()
}

#[test]
fn every_category_is_present_and_new_build_scripts_cannot_disappear() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for (name, text) in [
        ("Cargo.toml", "[package]\nname='fixture'"),
        ("Cargo.lock", "version=4"),
        ("rust-toolchain.toml", "[toolchain]\nchannel='1.98.1'"),
        ("build.rs", "fn main() {}"),
    ] {
        std::fs::write(root.join(name), text).unwrap();
    }
    let before = inventory::generate(
        root,
        &metadata(root, false),
        &[],
        "rustc 1.98.1 (fixture)",
        pg(),
    )
    .unwrap();
    assert_eq!(before.categories.len(), 8);
    assert!(
        before.categories["INV-1"]
            .iter()
            .any(|e| e.component.contains("fixture@1.0.0") && e.source == "Cargo.toml")
    );
    assert!(before.absent.contains_key("INV-6"));
    let after = inventory::generate(
        root,
        &metadata(root, true),
        &[],
        "rustc 1.98.1 (fixture)",
        pg(),
    )
    .unwrap();
    assert!(
        after.categories["INV-2"]
            .iter()
            .any(|e| e.source == "build.rs")
    );
    assert_ne!(before, after);
    let mut missing = after.clone();
    missing.categories.remove("INV-7");
    assert_ne!(missing, after);
    std::fs::write(root.join("extension.wasm"), [0, 97, 115, 109]).unwrap();
    let wasm = inventory::generate(
        root,
        &metadata(root, true),
        &["extension.wasm".into()],
        "rustc 1.98.1 (fixture)",
        pg(),
    )
    .unwrap();
    assert!(!wasm.absent.contains_key("INV-6"));
    assert_ne!(after, wasm);
    for name in ["binding.h", "page.html", "machine.qcow2", "Dockerfile"] {
        std::fs::write(root.join(name), "fixture input").unwrap();
    }
    let inputs = inventory::generate(
        root,
        &metadata(root, true),
        &[
            "binding.h".into(),
            "page.html".into(),
            "machine.qcow2".into(),
            "Dockerfile".into(),
        ],
        "rustc 1.98.1 (fixture)",
        pg(),
    )
    .unwrap();
    assert!(
        inputs.categories["INV-3"]
            .iter()
            .any(|e| e.source == "binding.h")
    );
    assert!(
        inputs.categories["INV-5"]
            .iter()
            .any(|e| e.source == "page.html")
    );
    assert!(
        inputs.categories["INV-7"]
            .iter()
            .any(|e| e.source == "machine.qcow2")
    );
    assert!(
        inputs.categories["INV-7"]
            .iter()
            .any(|e| e.source == "Dockerfile")
    );
    std::fs::write(
        root.join("rust-toolchain.toml"),
        "[toolchain]\nchannel='stable'",
    )
    .unwrap();
    assert!(
        inventory::generate(
            root,
            &metadata(root, true),
            &[],
            "rustc 1.98.1 (fixture)",
            pg()
        )
        .unwrap_err()
        .contains("INV-4")
    );
    std::fs::write(
        root.join("rust-toolchain.toml"),
        "[toolchain]\nchannel='1.98.1'",
    )
    .unwrap();
    for version in ["17.6", "18.0", "19.1", "16.9"] {
        let mut evidence = pg().unwrap();
        evidence.version = version.into();
        evidence
            .settings
            .insert("server_version".into(), version.into());
        let result = inventory::generate(
            root,
            &metadata(root, true),
            &[],
            "rustc 1.98.1 (fixture)",
            Some(evidence),
        );
        assert_eq!(result.is_ok(), version != "16.9", "{version}");
    }
    let skipped = inventory::generate(
        root,
        &metadata(root, true),
        &[],
        "rustc 1.98.1 (fixture)",
        None,
    )
    .unwrap();
    assert!(skipped.categories["INV-8"].is_empty());
    assert!(skipped.absent["INV-8"].contains("unproven in this build"));
    let mut no_config = pg().unwrap();
    no_config.settings.clear();
    assert!(
        inventory::generate(
            root,
            &metadata(root, true),
            &[],
            "rustc 1.98.1 (fixture)",
            Some(no_config)
        )
        .unwrap_err()
        .contains("INV-8")
    );
}

#[test]
fn postgres_inventory_records_the_running_servers_configuration() {
    let Some(evidence) = inventory::postgres().unwrap() else {
        assert_eq!(std::env::var("RTK_ALLOW_SKIP_PG").as_deref(), Ok("1"));
        return;
    };
    assert!(
        evidence
            .version
            .split('.')
            .next()
            .unwrap()
            .parse::<u32>()
            .unwrap()
            >= 17
    );
    assert_eq!(evidence.settings["listen_addresses"], "");
    assert_eq!(evidence.settings["fsync"], "on");
    assert_eq!(evidence.settings["full_page_writes"], "on");
}

#[test]
fn inventory_refuses_to_publish_one_server_as_a_different_major() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("inventory")
        .env("RTK_EVIDENCE_PG_MAJOR", "16")
        .env("RTK_ALLOW_SKIP_PG", "0")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("expected PostgreSQL 16"));
}
