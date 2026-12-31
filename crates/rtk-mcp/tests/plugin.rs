//! PRD §17.2. Test the local plugin package and the first-run user journey.
#![cfg(any(unix, windows))]

use serde_json::{Value, json};
use std::{process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command, time::timeout};

#[test]
fn both_catalogues_expose_the_same_package() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/ratatoskr");
    let load = |name: &str| -> Value {
        serde_json::from_slice(&std::fs::read(root.join(name)).unwrap()).unwrap()
    };
    let codex = load("plugin.json");
    let claude = load(".claude-plugin/plugin.json");
    let ui = &codex["extensions"]["com.openai"]["interface"];
    for key in ["name", "version", "description", "license", "repository"] {
        assert!(codex[key].is_string());
        assert_eq!(codex[key], claude[key]);
    }
    assert_eq!(codex["name"], "ratatoskr");
    assert!(ui["shortDescription"].as_str().unwrap().chars().count() <= 30);
    assert_eq!(claude["mcpServers"], "./mcp.json");
    assert_eq!(ui["composerIcon"], claude["icon"]);
    assert!(root.join(claude["icon"].as_str().unwrap()).is_file());
    let skill = std::fs::read_to_string(root.join("skills/ratatoskr-inbox/SKILL.md")).unwrap();
    assert_eq!(skill.lines().nth(1), Some("name: ratatoskr-inbox"));
}

/// What a host does with `marketplace add` on this checkout, up to starting the server: it reads the
/// catalogue, finds the plugin that the README tells it to install, and the package in its place.
#[test]
fn the_documented_commands_name_the_package_of_the_catalogue() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let load = |path: std::path::PathBuf| -> Value {
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap()
    };
    let catalogue = load(root.join(".claude-plugin/marketplace.json"));
    let [plugin] = catalogue["plugins"].as_array().unwrap().as_slice() else {
        panic!("one plugin: {catalogue}");
    };
    let package = root.join(plugin["source"].as_str().unwrap());
    for manifest in ["plugin.json", ".claude-plugin/plugin.json"] {
        assert_eq!(load(package.join(manifest))["name"], plugin["name"]);
    }
    let server = load(package.join("mcp.json"));
    let server = server["mcpServers"].as_object().unwrap().values().next();
    assert_eq!(server.unwrap()["command"], "rtk-mcp");

    let named = format!(
        "{}@{}",
        plugin["name"].as_str().unwrap(),
        catalogue["name"].as_str().unwrap()
    );
    let readme = std::fs::read_to_string(root.join("README.md")).unwrap();
    for host in ["codex", "claude"] {
        assert!(readme.contains(&format!("{host} plugin marketplace add \"$PWD\"")));
    }
    for command in ["codex plugin add", "claude plugin install"] {
        assert!(
            readme.contains(&format!("{command} {named}\n")),
            "{command} {named}"
        );
    }
}

#[tokio::test]
async fn local_plugin_reopens_the_cli_identity_and_reads_its_inbox() {
    let state = rtk_testkit::private_tempdir().unwrap();
    let daemon = rtk_testkit::bin_path("rtkd", "rtkd");
    let cli = rtk_testkit::bin_path("rtk-cli", "rtk");
    let server = rtk_testkit::bin_path("rtk-mcp", "rtk-mcp");
    let launch = |path: &std::path::Path| {
        let mut command = Command::new(path);
        command
            .current_dir(state.path())
            .env_clear()
            .envs(rtkd_core::process::child_environment())
            .env("RTK_STATE_DIR", state.path())
            .env("RTKD_BIN", &daemon)
            .kill_on_drop(true);
        command
    };
    let invoke = async |args: &[&str]| {
        let out = launch(&cli)
            .arg("--json")
            .args(args)
            .output()
            .await
            .unwrap();
        assert!(out.status.success(), "rtk exited with {}", out.status);
        let response: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(response["reply"]["status"], "completed");
        response["reply"]["result"].clone()
    };
    let config: Value =
        serde_json::from_str(include_str!("../../../plugins/ratatoskr/mcp.json")).unwrap();
    let entry = &config["mcpServers"]["ratatoskr"];
    assert_eq!(entry["command"], "rtk-mcp");
    assert_eq!(entry["type"], "stdio");
    let args: Vec<String> = serde_json::from_value(entry["args"].clone()).unwrap();
    timeout(Duration::from_secs(180), async {
        let up = invoke(&["up"]).await;
        let space = up["solo"]["space"].as_str().unwrap();
        invoke(&["--start-daemon", "send", "--space", space, "--text", "Hello from my solo space"]).await;
        loop {
            let page = invoke(&["--start-daemon", "message", "search", "--args", r#"{"query":"Hello from my solo space","page":{"limit":10}}"#]).await;
            if !page["items"].as_array().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let mut child = launch(&server).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut input = String::new();
        for (id, method, params) in [
            (1, "initialize", json!({})),
            (2, "tools/call", json!({"name":"daemon_status","arguments":{}})),
            (3, "tools/call", json!({"name":"inbox","arguments":{"page":{"limit":20},"wait":0,"mentioned":false,"replied_to":false}})),
            (4, "tools/call", json!({"name":"space_list","arguments":{"limit":20}})),
        ] {
            input.push_str(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}).to_string());
            input.push('\n');
        }
        stdin.write_all(input.as_bytes()).await.unwrap();
        drop(stdin);
        let out = child.wait_with_output().await.unwrap();
        assert!(out.status.success());
        let replies: Vec<Value> = std::str::from_utf8(&out.stdout).unwrap().lines().map(|s| serde_json::from_str(s).unwrap()).collect();
        assert_eq!(replies.len(), 4);
        for (id, operation) in [(2,"daemon.status"),(3,"inbox"),(4,"space.list")] {
            let reply = replies.iter().find(|r|r["id"]==id).unwrap();
            let envelope: Value = serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(envelope["operation"], operation);
            assert_eq!(envelope["reply"]["status"], "completed");
            if id == 4 {
                assert!(envelope["reply"]["result"]["items"].as_array().unwrap().iter().any(|item| item["space"] == space));
            }
        }
    }).await.expect("local endpoint walkthrough");
}
