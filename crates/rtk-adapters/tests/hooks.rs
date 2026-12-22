use rtk_adapters::hooks::*;
use serde_json::json;
use std::fs;
#[cfg(unix)]
#[path = "common/commands.rs"]
mod commands;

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

    let Some(shell) = commands::require_program(
        "sh",
        "registered_commands_run_through_a_stub_rtk_and_emit_context",
    ) else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let stub = dir.path().join("stub-bin");
    fs::create_dir(&stub).unwrap();
    let rtk = stub.join("rtk");
    fs::write(
        &rtk,
        "test \"$#\" = 1 && test \"$1\" = inbox || exit 1\nprintf '%s\\n' 'pending message'\n",
    )
    .unwrap();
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
            let output = Command::new(&shell)
                .args(["-c", command])
                .env("PATH", &path_env)
                .output()
                .unwrap();
            assert!(output.status.success());
            assert_eq!(output.stdout, b"pending message\n");
        }
    }
}

#[test]
fn a_restricted_or_asynchronous_inbox_hook_is_a_conflict() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join(".codex")).unwrap();
    let path = dir.path().join(".codex/hooks.json");
    for group in [
        json!({"matcher":"resume", "hooks":[{"type":"command", "command":INBOX_HOOK_COMMAND}]}),
        json!({"hooks":[{"type":"command", "command":INBOX_HOOK_COMMAND, "async":true}]}),
        json!({"hooks":[{"type":"command", "command":INBOX_HOOK_COMMAND, "commandWindows":"elsewhere"}]}),
    ] {
        let original = serde_json::to_vec(&json!({"hooks":{"SessionStart":[group]}})).unwrap();
        fs::write(&path, &original).unwrap();
        assert!(matches!(
            install_codex_hooks(dir.path()),
            Err(rtk_adapters::AdapterError::InvalidConfiguration(_))
        ));
        assert_eq!(fs::read(&path).unwrap(), original);
    }
}

#[test]
fn explicit_match_all_groups_are_preserved_on_install_and_emptied_on_removal() {
    for codex in [false, true] {
        let home = tempfile::tempdir().unwrap();
        let install = || {
            if codex {
                install_codex_hooks(home.path())
            } else {
                install_claude_hooks(home.path())
            }
        };
        let path = install().unwrap().path;
        let mut settings = read(&path);
        for (event, matcher) in [("SessionStart", "*"), ("UserPromptSubmit", "")] {
            settings["hooks"][event][0]["matcher"] = json!(matcher);
        }
        let original = serde_json::to_vec(&settings).unwrap();
        fs::write(&path, &original).unwrap();
        assert!(!install().unwrap().changed);
        assert_eq!(fs::read(&path).unwrap(), original);
        let removed = if codex {
            uninstall_codex_hooks(home.path())
        } else {
            uninstall_claude_hooks(home.path())
        };
        assert!(removed.unwrap().changed);
        assert_eq!(
            read(&path),
            json!({"hooks":{
                "SessionStart":[{"matcher":"*", "hooks":[]}],
                "UserPromptSubmit":[{"matcher":"", "hooks":[]}]
            }})
        );
    }
}

#[test]
fn removal_only_owns_the_handlers_this_build_installs() {
    let home = tempfile::tempdir().unwrap();
    for codex in [false, true] {
        let change = if codex {
            install_codex_hooks(home.path()).unwrap()
        } else {
            install_claude_hooks(home.path()).unwrap()
        };
        let uninstall = || {
            if codex {
                uninstall_codex_hooks(home.path())
            } else {
                uninstall_claude_hooks(home.path())
            }
        };
        let mut document = read(&change.path);
        document["hooks"]["SessionStart"][0]["hooks"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"command","command":"user-hook"}));
        document["hooks"]["SessionStart"]
            .as_array_mut()
            .unwrap()
            .push(json!({"matcher":"mine","hooks":[]}));
        document["hooks"]["SessionStart"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "matcher":"startup",
                "hooks":[{"type":"command","command":INBOX_HOOK_COMMAND}]
            }));
        document["hooks"]["Stop"] =
            json!([{"hooks":[{"type":"command","command":INBOX_HOOK_COMMAND}]}]);
        document["hooks"]["UserPromptSubmit"]
            .as_array_mut()
            .unwrap()
            .push(json!({"hooks":[{"type":"command","command":"rtk inbox --json"}]}));
        fs::write(&change.path, serde_json::to_vec(&document).unwrap()).unwrap();
        assert!(uninstall().unwrap().changed);
        let after = read(&change.path);
        assert_eq!(
            after["hooks"]["SessionStart"],
            json!([
                {"hooks":[{"type":"command","command":"user-hook"}]},
                {"matcher":"mine","hooks":[]},
                {"matcher":"startup","hooks":[{"type":"command","command":INBOX_HOOK_COMMAND}]}
            ])
        );
        assert_eq!(after["hooks"]["Stop"], document["hooks"]["Stop"]);
        assert_eq!(
            after["hooks"]["UserPromptSubmit"],
            json!([{"hooks":[{"type":"command","command":"rtk inbox --json"}]}])
        );
        let bytes = fs::read(&change.path).unwrap();
        assert!(!uninstall().unwrap().changed);
        assert_eq!(fs::read(&change.path).unwrap(), bytes);
    }
}

#[cfg(unix)]
#[test]
fn install_and_remove_preserve_dotfile_symlinks_and_refuse_fifos() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let home = tempfile::tempdir().unwrap();
    fs::create_dir(home.path().join(".codex")).unwrap();
    let path = home.path().join(".codex/hooks.json");
    let target = home.path().join("dotfile");
    let original = json!({"zSetting":1, "aSetting":2});
    fs::write(&target, serde_json::to_vec(&original).unwrap()).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
    symlink(&target, &path).unwrap();
    assert!(install_codex_hooks(home.path()).unwrap().changed);
    assert!(uninstall_codex_hooks(home.path()).unwrap().changed);
    assert_eq!(read(&target), original);
    assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o640
    );
    fs::remove_file(&path).unwrap();
    nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRUSR).unwrap();
    assert!(install_codex_hooks(home.path()).is_err());
    assert!(uninstall_codex_hooks(home.path()).is_err());
    assert!(
        fs::symlink_metadata(&path).unwrap().file_type()
            != fs::metadata(&target).unwrap().file_type()
    );
}
