use rtk_adapters::hooks::*;
use serde_json::json;
use std::fs;

#[test]
fn uninstall_preserves_neighbors_in_a_shared_group() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join(".claude")).unwrap();
    let path = dir.path().join(".claude/settings.json");
    fs::write(&path, serde_json::to_vec(&json!({"hooks":{"Stop":[{"matcher":"*","hooks":[{"type":"command","command":INBOX_FETCH_COMMAND},{"type":"command","command":"my-user-hook"}]}]}})).unwrap()).unwrap();
    uninstall_claude_hooks(dir.path()).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(
        value["hooks"]["Stop"][0]["hooks"][0]["command"],
        "my-user-hook"
    );
}

#[test]
fn codex_notify_never_overwrites_an_existing_command() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join(".codex")).unwrap();
    let path = dir.path().join(".codex/config.toml");
    let original = "# keep my comments\nnotify = ['python3', 'user.py']\nmodel = 'user-model'\n";
    fs::write(&path, original).unwrap();
    assert!(install_codex_notify(dir.path()).is_err());
    assert_eq!(fs::read_to_string(path).unwrap(), original);
}

#[test]
fn gated_installers_leave_all_configuration_untouched() {
    use rtk_types::{HasOutcome, Outcome};
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        install_claude_hooks(dir.path()).unwrap_err().outcome(),
        Outcome::CapabilityAbsent
    );
    assert_eq!(
        install_codex_notify(dir.path()).unwrap_err().outcome(),
        Outcome::CapabilityAbsent
    );
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn uninstall_follows_dotfile_symlinks_and_ignores_stale_temps() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join(".claude")).unwrap();
    let target = dir.path().join("dotfile.json");
    fs::write(&target, r#"{"zSetting":1,"hooks":{"Stop":[{"hooks":[{"type":"command","command":"rtk inbox --json"}]}]},"aSetting":2}"#).unwrap();
    let path = dir.path().join(".claude/settings.json");
    symlink(&target, &path).unwrap();
    fs::write(path.with_extension("rtk.tmp"), b"old crash").unwrap();
    assert!(uninstall_claude_hooks(dir.path()).unwrap().changed);
    assert!(fs::symlink_metadata(path).unwrap().is_symlink());
    let updated = fs::read_to_string(target).unwrap();
    assert!(updated.find("zSetting").unwrap() < updated.find("aSetting").unwrap());
    assert!(!uninstall_claude_hooks(dir.path()).unwrap().changed);
}

#[test]
fn uninstall_preserves_toml_comments_and_other_values() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join(".codex")).unwrap();
    let path = dir.path().join(".codex/config.toml");
    fs::write(&path, "# user header\nnotify = ['rtk', 'inbox', '--json']\n\n# model comment\nmodel = 'my-model' # trailing comment\n").unwrap();
    assert!(uninstall_codex_notify(dir.path()).unwrap().changed);
    let output = fs::read_to_string(path).unwrap();
    assert!(output.contains("# user header"), "{output}");
    assert!(output.contains("# model comment\nmodel = 'my-model' # trailing comment"));
    assert!(!output.contains("notify"));
    assert!(!uninstall_codex_notify(dir.path()).unwrap().changed);
}

#[test]
fn malformed_configuration_is_not_rewritten() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join(".claude")).unwrap();
    let path = dir.path().join(".claude/settings.json");
    for text in [
        "{",
        "[]",
        r#"{"hooks":{"Stop":"wrong"}}"#,
        r#"{"hooks":42}"#,
    ] {
        fs::write(&path, text).unwrap();
        assert!(uninstall_claude_hooks(dir.path()).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
    }
}

#[cfg(unix)]
#[test]
fn fifo_configuration_is_refused_without_waiting_for_a_writer() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join(".claude")).unwrap();
    nix::unistd::mkfifo(
        &dir.path().join(".claude/settings.json"),
        nix::sys::stat::Mode::S_IRUSR,
    )
    .unwrap();
    assert!(uninstall_claude_hooks(dir.path()).is_err());
}

#[test]
fn unrelated_empty_hook_groups_and_events_are_preserved() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join(".claude")).unwrap();
    let path = dir.path().join(".claude/settings.json");
    fs::write(&path, serde_json::to_vec(&json!({"hooks":{"SessionStart":[],"Stop":[{"matcher":"mine","hooks":[]},{"hooks":[{"type":"command","command":INBOX_FETCH_COMMAND}]}]}})).unwrap()).unwrap();
    assert!(uninstall_claude_hooks(dir.path()).unwrap().changed);
    let document: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(
        document,
        json!({"hooks":{"SessionStart":[],"Stop":[{"matcher":"mine","hooks":[]}]}})
    );
}

#[test]
fn codex_notify_removal_keeps_comment_positions_and_spacing() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join(".codex")).unwrap();
    let path = dir.path().join(".codex/config.toml");
    let input = "model = 'mine'\n\n# callback comment\nnotify = ['rtk', 'inbox', '--json'] # inline callback\n# next comment\nother = 2\n";
    fs::write(&path, input).unwrap();
    uninstall_codex_notify(dir.path()).unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "model = 'mine'\n\n# callback comment\n# inline callback\n# next comment\nother = 2\n"
    );
    let input = "model = 'mine'\n# callback comment\nnotify = ['rtk', 'inbox', '--json']\n# trailing comment\n";
    fs::write(&path, input).unwrap();
    uninstall_codex_notify(dir.path()).unwrap();
    assert_eq!(
        fs::read_to_string(path).unwrap(),
        "model = 'mine'\n# callback comment\n# trailing comment\n"
    );
}
