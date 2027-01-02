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

#[test]
fn a_dependency_of_a_dependency_is_assessed_like_a_direct_one() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for (name, text) in [
        ("Cargo.toml", "[package]\nname='ours'"),
        ("Cargo.lock", "version=4"),
        ("rust-toolchain.toml", "[toolchain]\nchannel='1.98.1'"),
        ("deep/Cargo.toml", "[package]\nname='deep'"),
        ("deep/build.rs", "fn main() {}"),
        ("deep/src/lib.rs", "mod inner;\npub unsafe fn a() {}"),
        ("deep/src/inner/mod.rs", "fn b() { unsafe { super::a() } }"),
    ] {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let registry = "registry+https://example.org/index";
    let package = |name: &str, uses: serde_json::Value| {
        serde_json::json!({
            "id": name, "name": name, "version": "1.0.0", "source": registry, "license": "MIT",
            "repository": "https://example.org/deep", "authors": ["A"],
            "manifest_path": root.join(name).join("Cargo.toml"),
            "targets": [{"kind": ["custom-build"], "src_path": root.join("deep/build.rs")}],
            "dependencies": uses,
        })
    };
    let mut ours = package("ours", serde_json::json!([{"name": "direct"}]));
    ours["source"] = serde_json::Value::Null;
    ours["targets"] = serde_json::json!([]);
    let mut other = package("deep", serde_json::json!([]));
    other["id"] = "other".into();
    other["version"] = "2.0.0".into();
    let metadata = serde_json::from_value(serde_json::json!({"packages": [
        ours, other,
        package("direct", serde_json::json!([{"name": "deep", "kind": "build"}])),
        package("tested", serde_json::json!([{"name": "deep", "kind": "dev"}])),
        package("deep", serde_json::json!([{"name": "cc", "kind": "build"}])),
    ], "resolve":{"nodes":[
        {"id":"ours","deps":[{"pkg":"direct","dep_kinds":[{"kind":null}]}],"features":[]},
        {"id":"direct","deps":[{"pkg":"deep","dep_kinds":[{"kind":"build"}]}],"features":[]},
        {"id":"tested","deps":[{"pkg":"other","dep_kinds":[{"kind":"dev"}]}],"features":[]},
        {"id":"deep","deps":[],"features":["parser"]},
        {"id":"other","deps":[],"features":["format"]}
    ]}}))
    .unwrap();
    let assessed = inventory::generate(root, &metadata, &[], "rustc 1.98.1 (fixture)", pg())
        .unwrap()
        .dependencies;
    let names: Vec<_> = assessed.iter().map(|a| a.component.as_str()).collect();
    assert_eq!(
        names,
        ["deep@1.0.0", "deep@2.0.0", "direct@1.0.0", "tested@1.0.0"]
    );
    let deep = &assessed[0];
    assert_eq!(deep.needed_by, ["direct@1.0.0"]);
    assert_eq!(deep.rust_lines, 3);
    assert!(deep.features.contains("parser"));
    assert!(assessed[1].needed_by.is_empty());
    assert!(assessed[1].features.contains("format"));
    assert!(!assessed[1].features.contains("parser"));
    assert_eq!(deep.unsafe_sites, 2);
    assert!(deep.native && deep.build_script && !deep.proc_macro);
}
