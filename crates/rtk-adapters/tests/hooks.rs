//! Tier B installers over settings the user owns (§17.1). Every test uses a temporary directory.
use rtk_adapters::AdapterError;
use rtk_adapters::hooks::*;
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

const HARNESSES: [(Harness, &str); 2] = [
    (Harness::ClaudeCode, "settings.json"),
    (Harness::Codex, "hooks.json"),
];

fn read(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn install_then_remove_gives_the_user_the_same_bytes_back() {
    for (harness, file) in HARNESSES {
        for original in [
            "{\n  \"zebra\": 1,\n  \"apple\": {\"nested\": [1, 2]},\n  \"hooks\": {\n    \"SessionStart\": [\n      {\n        \"matcher\": \"startup\",\n        \"hooks\": [\n          {\n            \"type\": \"command\",\n            \"command\": \"user-hook\"\n          }\n        ]\n      }\n    ],\n    \"Stop\": [\n      {\n        \"hooks\": [\n          {\n            \"type\": \"command\",\n            \"command\": \"stop-hook\"\n          }\n        ]\n      }\n    ]\n  }\n}\n",
            "{\n\t\"model\": \"mine\"\n}",
        ] {
            // The file as the user's own tools write it: keys in their order, this indentation.
            let normal = {
                let value: serde_json::Value = serde_json::from_str(original).unwrap();
                let indent: &[u8] = if original.contains('\t') {
                    b"\t"
                } else {
                    b"  "
                };
                let mut bytes = Vec::new();
                let mut serializer = serde_json::Serializer::with_formatter(
                    &mut bytes,
                    serde_json::ser::PrettyFormatter::with_indent(indent),
                );
                serde::Serialize::serialize(&value, &mut serializer).unwrap();
                if original.ends_with('\n') {
                    bytes.push(b'\n');
                }
                bytes
            };
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(file);
            fs::write(&path, &normal).unwrap();
            assert!(install(harness, dir.path()).unwrap().changed);
            let installed = fs::read(&path).unwrap();
            let document = read(&path);
            for event in LifecycleEvent::ALL {
                let groups = document["hooks"][event.name()].as_array().unwrap();
                assert_eq!(
                    groups.last().unwrap(),
                    &json!({"hooks": [{"type": "command", "command": HOOK_COMMAND, "timeout": 30}]})
                );
            }
            assert_eq!(
                inspect(harness, dir.path()).unwrap().installed,
                LifecycleEvent::ALL
            );
            assert!(!install(harness, dir.path()).unwrap().changed);
            assert_eq!(fs::read(&path).unwrap(), installed, "a second install");

            assert!(remove(harness, dir.path()).unwrap().changed);
            assert_eq!(fs::read(&path).unwrap(), normal);
            assert!(!remove(harness, dir.path()).unwrap().changed);
            assert!(inspect(harness, dir.path()).unwrap().installed.is_empty());
        }
    }
}

#[test]
fn a_handler_the_user_changed_is_a_conflict_and_nothing_is_written() {
    for (harness, file) in HARNESSES {
        for group in [
            json!({"hooks": [{"type": "prompt", "command": HOOK_COMMAND}]}),
            json!({"matcher": "resume", "hooks": [{"type": "command", "command": HOOK_COMMAND}]}),
            json!({"hooks": [{"type": "command", "command": HOOK_COMMAND, "async": true}]}),
            json!({"hooks": [
                {"type": "command", "command": HOOK_COMMAND},
                {"type": "command", "command": HOOK_COMMAND},
            ]}),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(file);
            let original = serde_json::to_vec(&json!({"hooks": {"Stop": [group]}})).unwrap();
            fs::write(&path, &original).unwrap();
            assert!(matches!(
                install(harness, dir.path()),
                Err(AdapterError::InvalidConfiguration(_))
            ));
            assert_eq!(fs::read(&path).unwrap(), original);
            let report = inspect(harness, dir.path()).unwrap();
            assert_eq!(report.conflicting, [LifecycleEvent::Stop]);
        }
    }
}

#[test]
fn settings_that_do_not_parse_are_left_alone() {
    for (harness, file) in HARNESSES {
        for text in [
            "{",
            "[]",
            "{\"a\": 1} // comment",
            r#"{"hooks":42}"#,
            r#"{"hooks":{"SessionStart":"wrong"}}"#,
            r#"{"hooks":{"SessionStart":[{"hooks":42}]}}"#,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(file);
            fs::write(&path, text).unwrap();
            assert!(install(harness, dir.path()).is_err(), "{text}");
            assert!(remove(harness, dir.path()).is_err(), "{text}");
            assert!(inspect(harness, dir.path()).is_err(), "{text}");
            assert_eq!(fs::read_to_string(&path).unwrap(), text);
        }
    }
}

#[test]
fn removal_keeps_what_the_user_added_around_the_hook() {
    for (harness, file) in HARNESSES {
        let dir = tempfile::tempdir().unwrap();
        install(harness, dir.path()).unwrap();
        let path = dir.path().join(file);
        let mut document = read(&path);
        document["hooks"]["SessionStart"][0]["hooks"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type": "command", "command": "user-hook"}));
        document["hooks"]["UserPromptSubmit"][0]["matcher"] = json!("*");
        document["hooks"]["PreToolUse"] =
            json!([{"matcher": "Bash", "hooks": [{"type": "command", "command": "guard"}]}]);
        fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
        assert!(remove(harness, dir.path()).unwrap().changed);
        assert_eq!(
            read(&path)["hooks"],
            json!({
                "SessionStart": [{"hooks": [{"type": "command", "command": "user-hook"}]}],
                "UserPromptSubmit": [{"matcher": "*", "hooks": []}],
                "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "guard"}]}],
            })
        );
    }
}

#[test]
fn a_switch_that_turns_hooks_off_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("settings.json"),
        r#"{"disableAllHooks": true}"#,
    )
    .unwrap();
    install(Harness::ClaudeCode, dir.path()).unwrap();
    let report = inspect(Harness::ClaudeCode, dir.path()).unwrap();
    assert_eq!(report.disabled_by, Some("disableAllHooks"));
    assert_eq!(report.installed, LifecycleEvent::ALL);

    install(Harness::Codex, dir.path()).unwrap();
    assert_eq!(
        inspect(Harness::Codex, dir.path()).unwrap().disabled_by,
        None
    );
    for (config, switch) in [
        ("[features]\nhooks = false\n", Some("hooks")),
        ("[features]\ncodex_hooks = false\n", Some("codex_hooks")),
        ("[features]\nhooks = true\n", None),
    ] {
        let path = dir.path().join("config.toml");
        fs::write(&path, config).unwrap();
        assert_eq!(
            inspect(Harness::Codex, dir.path()).unwrap().disabled_by,
            switch
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), config);
    }
}

#[test]
fn the_harness_says_where_its_settings_are() {
    let environment = |set: &'static [(&'static str, &'static str)]| {
        move |name: &str| {
            set.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| PathBuf::from(value))
        }
    };
    assert_eq!(
        Harness::ClaudeCode.directory(environment(&[("HOME", "/home/user")])),
        Some(PathBuf::from("/home/user/.claude"))
    );
    assert_eq!(
        Harness::Codex.directory(environment(&[
            ("HOME", "/home/user"),
            ("CODEX_HOME", "/elsewhere"),
        ])),
        Some(PathBuf::from("/elsewhere"))
    );
    assert_eq!(
        Harness::ClaudeCode.directory(environment(&[("CLAUDE_CONFIG_DIR", "/other")])),
        Some(PathBuf::from("/other"))
    );
    assert_eq!(Harness::Codex.directory(environment(&[])), None);
}

#[test]
fn the_answer_is_the_json_both_harnesses_document() {
    let parse = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap();
    // Briefing text that is itself JSON stays a string.
    let briefing = "{\"decision\": \"approve\"}\nsecond";
    for event in [
        LifecycleEvent::SessionStart,
        LifecycleEvent::UserPromptSubmit,
    ] {
        assert_eq!(
            parse(&answer(event, briefing)),
            json!({"hookSpecificOutput": {
                "hookEventName": event.name(),
                "additionalContext": briefing,
            }})
        );
    }
    assert_eq!(
        parse(&answer(LifecycleEvent::Stop, briefing)),
        json!({"decision": "block", "reason": briefing})
    );
    let input: HookInput = serde_json::from_value(json!({
        "session_id": "abc123",
        "hook_event_name": "Stop",
        "stop_hook_active": true,
        "last_assistant_message": "done",
    }))
    .unwrap();
    assert_eq!(input.hook_event_name, LifecycleEvent::Stop);
    assert!(input.stop_hook_active);
}

#[cfg(unix)]
#[test]
fn dotfile_symlinks_and_modes_survive_and_a_fifo_is_refused() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("hooks.json");
    let target = home.path().join("dotfile");
    let original = json!({"zSetting": 1, "aSetting": 2});
    fs::write(&target, serde_json::to_vec(&original).unwrap()).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
    symlink(&target, &path).unwrap();
    assert!(install(Harness::Codex, home.path()).unwrap().changed);
    assert!(remove(Harness::Codex, home.path()).unwrap().changed);
    assert_eq!(read(&target), original);
    assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o640
    );
    fs::remove_file(&path).unwrap();
    nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRUSR).unwrap();
    assert!(install(Harness::Codex, home.path()).is_err());
    assert!(remove(Harness::Codex, home.path()).is_err());
}
