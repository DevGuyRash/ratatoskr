//! Tier B installation is gated until the local CLI supplies validated, event-specific hook
//! output. Safe removal of the earlier fetch-only hooks remains available for migration.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};
use toml_edit::Document;

use crate::AdapterError;

/// The legacy fetch-only command, recognized solely for safe uninstallation.
pub const INBOX_FETCH_COMMAND: &str = "rtk inbox --json";
const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const CLAUDE_EVENTS: &[&str] = &["SessionStart", "UserPromptSubmit", "Stop"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookChange {
    pub path: PathBuf,
    pub changed: bool,
}

/// No hook is installed: `rtk-cli` has no event-specific output path in this build. In
/// particular, stdout from a fetch command does not implement a Stop continuation decision.
pub fn install_claude_hooks(_home: impl AsRef<Path>) -> Result<HookChange, AdapterError> {
    Err(AdapterError::CapabilityAbsent(
        "Claude lifecycle briefing output",
    ))
}

/// Remove only our handlers, retaining other handlers and metadata in the same group.
pub fn uninstall_claude_hooks(home: impl AsRef<Path>) -> Result<HookChange, AdapterError> {
    let path = home.as_ref().join(".claude/settings.json");
    let mut settings = read_json_object(&path)?;
    let mut changed = false;
    if let Some(hooks) = settings.get_mut("hooks") {
        let hooks = hooks
            .as_object_mut()
            .ok_or(AdapterError::InvalidConfiguration(
                "Claude hooks must be an object",
            ))?;
        for event in CLAUDE_EVENTS {
            if let Some(entries) = hooks.get_mut(*event) {
                let entries = entries
                    .as_array_mut()
                    .ok_or(AdapterError::InvalidConfiguration(
                        "Claude lifecycle hook list must be an array",
                    ))?;
                let had_entries = !entries.is_empty();
                for entry in entries.iter() {
                    if entry
                        .get("hooks")
                        .is_some_and(|handlers| !handlers.is_array())
                    {
                        return Err(AdapterError::InvalidConfiguration(
                            "Claude hook group must contain an array",
                        ));
                    }
                }
                entries.retain_mut(|entry| {
                    let Some(handlers) = entry.get_mut("hooks").and_then(Value::as_array_mut)
                    else {
                        return true;
                    };
                    let before = handlers.len();
                    handlers.retain(|hook| !is_our_hook(hook));
                    let removed = handlers.len() != before;
                    changed |= removed;
                    !(removed && handlers.is_empty())
                });
                if had_entries && entries.is_empty() {
                    hooks.shift_remove(*event);
                }
            }
        }
        if hooks.is_empty() {
            settings.shift_remove("hooks");
        }
    }
    if changed {
        let bytes =
            serde_json::to_vec_pretty(&settings).map_err(AdapterError::InvalidClaudeSettings)?;
        write_atomic(&path, &bytes)?;
    }
    Ok(HookChange { path, changed })
}

/// Codex `notify` is an outbound notification callback, not a briefing injection hook. Refuse
/// an existing foreign callback explicitly, otherwise report the missing lifecycle integration.
/// Nothing in `config.toml` is modified, including comments.
pub fn install_codex_notify(home: impl AsRef<Path>) -> Result<HookChange, AdapterError> {
    let path = home.as_ref().join(".codex/config.toml");
    let config = read_toml(&path)?;
    if config.contains_key("notify") && !is_our_notify(&config) {
        return Err(AdapterError::InvalidConfiguration(
            "Codex notify already configured",
        ));
    }
    Err(AdapterError::CapabilityAbsent(
        "Codex lifecycle briefing output",
    ))
}

/// Removes only the legacy Ratatoskr callback while preserving unrelated TOML formatting.
pub fn uninstall_codex_notify(home: impl AsRef<Path>) -> Result<HookChange, AdapterError> {
    let path = home.as_ref().join(".codex/config.toml");
    let config = read_toml(&path)?;
    let changed = is_our_notify(&config);
    if changed {
        // Use parser spans to remove only the owned assignment. Keeping the surrounding raw
        // text preserves comments in place, including before later tables and at EOF.
        let start = config
            .as_table()
            .key("notify")
            .and_then(toml_edit::Key::span)
            .ok_or(AdapterError::InvalidConfiguration(
                "Codex notify source span",
            ))?
            .start;
        let end = config
            .get("notify")
            .and_then(toml_edit::Item::span)
            .ok_or(AdapterError::InvalidConfiguration(
                "Codex notify source span",
            ))?
            .end;
        let before = config
            .raw()
            .get(..start)
            .ok_or(AdapterError::InvalidConfiguration(
                "Codex notify source span",
            ))?;
        let after = config
            .raw()
            .get(end..)
            .ok_or(AdapterError::InvalidConfiguration(
                "Codex notify source span",
            ))?
            .trim_start_matches([' ', '\t']);
        let after = if after.starts_with('#') {
            after
        } else {
            after
                .strip_prefix("\r\n")
                .or_else(|| after.strip_prefix('\n'))
                .unwrap_or(after)
        };
        write_atomic(&path, format!("{before}{after}").as_bytes())?;
    }
    Ok(HookChange { path, changed })
}

fn is_our_notify(config: &Document<String>) -> bool {
    config
        .get("notify")
        .and_then(toml_edit::Item::as_array)
        .is_some_and(|args| {
            args.len() == 3
                && args
                    .iter()
                    .zip(["rtk", "inbox", "--json"])
                    .all(|(value, expected)| value.as_str() == Some(expected))
        })
}

fn is_our_hook(hook: &Value) -> bool {
    hook.get("type").and_then(Value::as_str) == Some("command")
        && hook.get("command").and_then(Value::as_str) == Some(INBOX_FETCH_COMMAND)
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, AdapterError> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits());
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // A dangling symlink is not an absent configuration file.
            if fs::symlink_metadata(path).is_ok() {
                return Err(error.into());
            }
            return Ok(Vec::new());
        }
        Err(error) => return Err(error.into()),
    };
    if !file.metadata()?.is_file() {
        return Err(AdapterError::PermissionDenied);
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(AdapterError::RecordTooLarge);
    }
    Ok(bytes)
}

fn read_json_object(path: &Path) -> Result<Map<String, Value>, AdapterError> {
    let bytes = read_bounded(path)?;
    if bytes.is_empty() && !path.exists() {
        return Ok(Map::new());
    }
    let value: Value =
        serde_json::from_slice(&bytes).map_err(AdapterError::InvalidClaudeSettings)?;
    value
        .as_object()
        .cloned()
        .ok_or(AdapterError::InvalidConfiguration(
            "settings root must be an object",
        ))
}

fn read_toml(path: &Path) -> Result<Document<String>, AdapterError> {
    let bytes = read_bounded(path)?;
    let text =
        std::str::from_utf8(&bytes).map_err(|_| AdapterError::InvalidInput("Codex UTF-8"))?;
    Document::parse(text.to_owned()).map_err(AdapterError::InvalidCodexConfig)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), AdapterError> {
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(AdapterError::RecordTooLarge);
    }
    // Uninstallation only writes an existing regular file; preserve dotfile-sync symlinks.
    let target = path.canonicalize()?;
    let parent = target.parent().ok_or(AdapterError::InvalidConfiguration(
        "hook path has no parent",
    ))?;
    let mut temp = tempfile::Builder::new()
        .prefix(".rtk-hooks-")
        .tempfile_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file()
        .set_permissions(fs::metadata(&target)?.permissions())?;
    temp.as_file().sync_all()?;
    temp.persist(&target)
        .map_err(|error| AdapterError::Io(error.error))?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}
