use rtk_adapters::hooks::*;
use serde_json::json;
use std::fs;

fn read(path: &std::path::Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn installers_preserve_neighbors_and_are_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join(".claude")).unwrap();
    let claude = dir.path().join(".claude/settings.json");
    fs::write(
        &claude,
        serde_json::to_vec(&json!({
            "model": "user-model",
            "hooks": {
                "SessionStart": [{"matcher": "startup", "hooks": [{"type": "command", "command": "user-hook"}]}],
                "Stop": [{"hooks": [{"type": "command", "command": "stop-hook"}]}]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let first = install_claude_hooks(dir.path()).unwrap();
    assert!(first.changed);
    let document = read(&claude);
    assert_eq!(document["model"], "user-model");
    assert_eq!(
        document["hooks"]["Stop"][0]["hooks"][0]["command"],
        "stop-hook"
    );
    assert_eq!(
        document["hooks"]["SessionStart"].as_array().unwrap().len(),
        2
    );
    assert_eq!(
        document["hooks"]["UserPromptSubmit"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(!install_claude_hooks(dir.path()).unwrap().changed);

    fs::create_dir(dir.path().join(".codex")).unwrap();
    let codex = dir.path().join(".codex/hooks.json");
    fs::write(
        &codex,
        serde_json::to_vec(&json!({
            "description": "keep this",
            "hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "user-hook"}]}]}
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(install_codex_hooks(dir.path()).unwrap().changed);
    let document = read(&codex);
    assert_eq!(document["description"], "keep this");
    assert_eq!(
        document["hooks"]["SessionStart"].as_array().unwrap().len(),
        2
    );
    assert_eq!(
        document["hooks"]["UserPromptSubmit"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(!install_codex_hooks(dir.path()).unwrap().changed);
}

#[test]
fn same_command_with_a_foreign_handler_is_refused_without_rewrite() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join(".claude")).unwrap();
    let path = dir.path().join(".claude/settings.json");
    let original = serde_json::to_vec(&json!({
        "hooks": {"SessionStart": [{"hooks": [{"type": "prompt", "command": INBOX_HOOK_COMMAND}]}]}
    }))
    .unwrap();
    fs::write(&path, &original).unwrap();
    let error = install_claude_hooks(dir.path()).unwrap_err();
    assert!(matches!(
        error,
        rtk_adapters::AdapterError::InvalidConfiguration(_)
    ));
    assert_eq!(fs::read(path).unwrap(), original);
}

#[test]
fn malformed_configuration_is_not_rewritten() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join(".codex")).unwrap();
    let path = dir.path().join(".codex/hooks.json");
    for text in [
        "{",
        "[]",
        r#"{"hooks":42}"#,
        r#"{"hooks":{"SessionStart":"wrong"}}"#,
        r#"{"hooks":{"SessionStart":[{"hooks":42}]}}"#,
    ] {
        fs::write(&path, text).unwrap();
        assert!(install_codex_hooks(dir.path()).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
    }
}

#[cfg(unix)]
#[test]
fn registered_commands_run_through_a_stub_rtk_and_emit_context() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let dir = tempfile::tempdir().unwrap();
    let stub = dir.path().join("stub-bin");
    fs::create_dir(&stub).unwrap();
    let rtk = stub.join("rtk");
    fs::write(&rtk, "#!/bin/sh\nprintf '%s\\n' 'pending message'\n").unwrap();
    fs::set_permissions(&rtk, fs::Permissions::from_mode(0o700)).unwrap();
    let path_env = format!(
        "{}:{}",
        stub.display(),
        std::env::var_os("PATH")
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default()
    );

    let home = dir.path().join("home");
    let claude = install_claude_hooks(&home).unwrap();
    let codex = install_codex_hooks(&home).unwrap();
    for path in [claude.path, codex.path] {
        let document = read(&path);
        for event in ["SessionStart", "UserPromptSubmit"] {
            let command = document["hooks"][event][0]["hooks"][0]["command"]
                .as_str()
                .unwrap();
            assert_eq!(command, INBOX_HOOK_COMMAND);
            let mut words = command.split_whitespace();
            let program = words.next().unwrap();
            let output = Command::new(program)
                .args(words)
                .env("PATH", &path_env)
                .output()
                .unwrap();
            assert!(output.status.success());
            assert_eq!(output.stdout, b"pending message\n");
        }
    }
}
