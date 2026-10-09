use std::path::Path;
use xtask::inventory::{self, Metadata, PostgresEvidence};

fn pg() -> PostgresEvidence {
    PostgresEvidence {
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
    }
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
    assert!(inventory::check(&before, &after).is_err());
    inventory::check(&after, &after).unwrap();
    let mut missing = after.clone();
    missing.categories.remove("INV-7");
    assert!(inventory::check(&missing, &after).is_err());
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
    assert!(inventory::check(&after, &wasm).is_err());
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
    let mut no_config = pg();
    no_config.settings.clear();
    assert!(
        inventory::generate(
            root,
            &metadata(root, true),
            &[],
            "rustc 1.98.1 (fixture)",
            no_config
        )
        .unwrap_err()
        .contains("INV-8")
    );
}

#[test]
fn postgres_inventory_records_the_running_servers_configuration() {
    let evidence = inventory::postgres().unwrap();
    assert!(evidence.version.starts_with("18."));
    assert_eq!(evidence.settings["listen_addresses"], "");
    assert_eq!(evidence.settings["fsync"], "on");
    assert_eq!(evidence.settings["full_page_writes"], "on");
}
