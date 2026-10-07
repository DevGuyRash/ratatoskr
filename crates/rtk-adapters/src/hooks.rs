//! Tier B lifecycle-hook installers.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use toml::Value as TomlValue;

use crate::AdapterError;

/// The only command written by the built-in hook installers. It talks to the local API and
/// contains no bearer, session, or other secret value.
pub const INBOX_FETCH_COMMAND: &str = "rtk inbox --json";

const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const CLAUDE_EVENTS: &[&str] = &["SessionStart", "UserPromptSubmit", "Stop"];

/// Result of an idempotent hook operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookChange {
    /// The file that was inspected or changed.
    pub path: PathBuf,
    /// Whether the operation changed the file.
    pub changed: bool,
}

/// Installs the documented Claude Code lifecycle hooks under `home/.claude/settings.json`.
/// Existing settings and unrelated hooks are preserved.
pub fn install_claude_hooks(home: impl AsRef<Path>) -> Result<HookChange, AdapterError> {
    let path = home.as_ref().join(".claude").join("settings.json");
    let mut settings = read_json_object(&path)?;
    let hooks = settings
        .entry("hooks")
        .or_insert_with(|| Value::Object(Map::new()));
    let hooks = hooks
        .as_object_mut()
        .ok_or(AdapterError::InvalidConfiguration(
            "Claude hooks must be an object",
        ))?;
    let mut changed = false;
    for event in CLAUDE_EVENTS {
        let entries = hooks
            .entry((*event).to_owned())
            .or_insert_with(|| Value::Array(Vec::new()));
        let entries = entries
            .as_array_mut()
            .ok_or(AdapterError::InvalidConfiguration(
                "Claude lifecycle hook list must be an array",
            ))?;
        let already_present = entries.iter().any(claude_entry_has_command);
        if !already_present {
            entries.push(json!({
                "hooks": [{"type": "command", "command": INBOX_FETCH_COMMAND}]
            }));
            changed = true;
        }
    }
    if changed {
        write_json_atomic(&path, &Value::Object(settings))?;
    }
    Ok(HookChange { path, changed })
}

/// Removes only the Ratatoskr Claude Code hooks. Repeating the call is a no-op.
pub fn uninstall_claude_hooks(home: impl AsRef<Path>) -> Result<HookChange, AdapterError> {
    let path = home.as_ref().join(".claude").join("settings.json");
    if !path.exists() {
        return Ok(HookChange {
            path,
            changed: false,
        });
    }
    let mut settings = read_json_object(&path)?;
    let mut changed = false;
    if let Some(hooks_value) = settings.get_mut("hooks") {
        let hooks = hooks_value
            .as_object_mut()
            .ok_or(AdapterError::InvalidConfiguration(
                "Claude hooks must be an object",
            ))?;
        for event in CLAUDE_EVENTS {
            if let Some(entries_value) = hooks.get_mut(*event) {
                let entries =
                    entries_value
                        .as_array_mut()
                        .ok_or(AdapterError::InvalidConfiguration(
                            "Claude lifecycle hook list must be an array",
                        ))?;
                let before = entries.len();
                entries.retain(|entry| !claude_entry_has_command(entry));
                changed |= before != entries.len();
                if entries.is_empty() {
                    hooks.remove(*event);
                }
            }
        }
        if hooks.is_empty() {
            settings.remove("hooks");
        }
    }
    if changed {
        write_json_atomic(&path, &Value::Object(settings))?;
    }
    Ok(HookChange { path, changed })
}

/// Installs the Codex CLI `notify` command under `home/.codex/config.toml`.
/// The value is a TOML argv array, so no shell interpolation or secret-bearing environment is
/// written.
pub fn install_codex_notify(home: impl AsRef<Path>) -> Result<HookChange, AdapterError> {
    let path = home.as_ref().join(".codex").join("config.toml");
    let mut config = read_toml_table(&path)?;
    let notify = config
        .entry("notify".to_owned())
        .or_insert_with(|| TomlValue::Array(Vec::new()));
    let notify = notify
        .as_array_mut()
        .ok_or(AdapterError::InvalidConfiguration(
            "Codex notify must be an array",
        ))?;
    let desired = ["rtk", "inbox", "--json"];
    let already_present = notify.len() == desired.len()
        && notify
            .iter()
            .zip(desired)
            .all(|(value, expected)| value.as_str() == Some(expected));
    if already_present {
        return Ok(HookChange {
            path,
            changed: false,
        });
    }
    *notify = desired
        .into_iter()
        .map(|value| TomlValue::String(value.to_owned()))
        .collect();
    write_toml_atomic(&path, &config)?;
    Ok(HookChange {
        path,
        changed: true,
    })
}

/// Removes the Ratatoskr Codex `notify` command. Repeating the call is a no-op; another notify
/// command is left untouched rather than being treated as Ratatoskr configuration.
pub fn uninstall_codex_notify(home: impl AsRef<Path>) -> Result<HookChange, AdapterError> {
    let path = home.as_ref().join(".codex").join("config.toml");
    if !path.exists() {
        return Ok(HookChange {
            path,
            changed: false,
        });
    }
    let mut config = read_toml_table(&path)?;
    let remove = config
        .get("notify")
        .and_then(TomlValue::as_array)
        .is_some_and(|notify| {
            let desired = ["rtk", "inbox", "--json"];
            notify.len() == desired.len()
                && notify
                    .iter()
                    .zip(desired)
                    .all(|(value, expected)| value.as_str() == Some(expected))
        });
    if !remove {
        return Ok(HookChange {
            path,
            changed: false,
        });
    }
    config.remove("notify");
    write_toml_atomic(&path, &config)?;
    Ok(HookChange {
        path,
        changed: true,
    })
}

fn claude_entry_has_command(entry: &Value) -> bool {
    entry
        .get("hooks")
        .and_then(Value::as_array)
        .is_some_and(|hooks| {
            hooks.iter().any(|hook| {
                hook.get("type").and_then(Value::as_str) == Some("command")
                    && hook.get("command").and_then(Value::as_str) == Some(INBOX_FETCH_COMMAND)
            })
        })
}

fn read_json_object(path: &Path) -> Result<Map<String, Value>, AdapterError> {
    if !path.exists() {
        return Ok(Map::new());
    }
    let bytes = fs::read(path)?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(AdapterError::RecordTooLarge);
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

fn read_toml_table(path: &Path) -> Result<toml::map::Map<String, TomlValue>, AdapterError> {
    if !path.exists() {
        return Ok(toml::map::Map::new());
    }
    let bytes = fs::read(path)?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(AdapterError::RecordTooLarge);
    }
    let text = String::from_utf8(bytes).map_err(|_| AdapterError::InvalidInput("Codex UTF-8"))?;
    text.parse::<toml::Table>()
        .map_err(AdapterError::InvalidCodexConfig)
}

fn write_json_atomic(path: &Path, value: &Value) -> Result<(), AdapterError> {
    let bytes = serde_json::to_vec_pretty(value).map_err(AdapterError::InvalidClaudeSettings)?;
    write_atomic(path, &bytes)
}

fn write_toml_atomic(
    path: &Path,
    table: &toml::map::Map<String, TomlValue>,
) -> Result<(), AdapterError> {
    let text = toml::to_string_pretty(table).map_err(AdapterError::RenderCodexConfig)?;
    write_atomic(path, text.as_bytes())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), AdapterError> {
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(AdapterError::RecordTooLarge);
    }
    let parent = path.parent().ok_or(AdapterError::InvalidConfiguration(
        "hook path has no parent",
    ))?;
    #[cfg(unix)]
    let parent_existed = parent.exists();
    fs::create_dir_all(parent)?;
    #[cfg(unix)]
    if !parent_existed {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    let temporary = path.with_extension("rtk.tmp");
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)
        .map_err(AdapterError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    let write_result = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()
    })();
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temporary);
        return Err(AdapterError::Io(error));
    }
    fs::rename(temporary, path)?;
    Ok(())
}

/// Reads a hook file for tests and diagnostics while retaining the same size bound as the
/// installer.
pub fn read_installed_file(path: impl AsRef<Path>) -> Result<Vec<u8>, AdapterError> {
    let bytes = fs::read(path)?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(AdapterError::RecordTooLarge);
    }
    Ok(bytes)
}

/// Explicitly keep the installer command free of environment expansion or shell syntax.
pub fn is_safe_fetch_command(command: &str) -> bool {
    command == INBOX_FETCH_COMMAND
}

/// The default command is a local API fetch and contains no secret.
pub fn default_fetch_command() -> &'static str {
    INBOX_FETCH_COMMAND
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_is_constant_and_secret_free() {
        assert!(is_safe_fetch_command(default_fetch_command()));
        assert!(!is_safe_fetch_command("rtk inbox --token=secret"));
    }
}
