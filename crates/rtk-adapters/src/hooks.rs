//! Tier B lifecycle-hook installers for Claude Code and Codex.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::AdapterError;

/// The plain command whose stdout becomes lifecycle context in both supported harnesses.
pub const INBOX_HOOK_COMMAND: &str = "rtk inbox";
const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const LIFECYCLE_EVENTS: &[&str] = &["SessionStart", "UserPromptSubmit"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookChange {
    pub path: PathBuf,
    pub changed: bool,
}

/// Installs `rtk inbox` for the two Claude lifecycle events that accept plain stdout as context.
/// Stop is deliberately omitted because it requires a structured continuation decision.
pub fn install_claude_hooks(home: impl AsRef<Path>) -> Result<HookChange, AdapterError> {
    install_json_hooks(home.as_ref().join(".claude/settings.json"))
}

/// Installs `rtk inbox` in the documented user-level Codex hooks file. Stop is deliberately
/// omitted because it requires a structured continuation decision.
pub fn install_codex_hooks(home: impl AsRef<Path>) -> Result<HookChange, AdapterError> {
    install_json_hooks(home.as_ref().join(".codex/hooks.json"))
}

fn install_json_hooks(path: PathBuf) -> Result<HookChange, AdapterError> {
    let mut settings = read_json_object(&path)?;
    let hooks = match settings.get_mut("hooks") {
        Some(value) => value
            .as_object_mut()
            .ok_or(AdapterError::InvalidConfiguration(
                "lifecycle hooks must be an object",
            ))?,
        None => settings
            .entry("hooks")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or(AdapterError::InvalidConfiguration(
                "lifecycle hooks must be an object",
            ))?,
    };

    let mut changed = false;
    for event in LIFECYCLE_EVENTS {
        let entries = match hooks.get_mut(*event) {
            Some(value) => value
                .as_array_mut()
                .ok_or(AdapterError::InvalidConfiguration(
                    "lifecycle hook list must be an array",
                ))?,
            None => {
                hooks.insert(
                    (*event).to_owned(),
                    json!([{"hooks": [{"type": "command", "command": INBOX_HOOK_COMMAND}]}]),
                );
                changed = true;
                continue;
            }
        };

        for entry in entries.iter() {
            if let Some(handlers) = entry.get("hooks") {
                let handlers = handlers
                    .as_array()
                    .ok_or(AdapterError::InvalidConfiguration(
                        "lifecycle hook group must contain an array",
                    ))?;
                for hook in handlers {
                    if hook.get("command").and_then(Value::as_str) == Some(INBOX_HOOK_COMMAND)
                        && hook.get("type").and_then(Value::as_str) != Some("command")
                    {
                        return Err(AdapterError::InvalidConfiguration(
                            "lifecycle hook command already has a foreign handler",
                        ));
                    }
                }
            }
        }
        if entries.iter().any(entry_has_our_hook) {
            continue;
        }
        entries.push(json!({
            "hooks": [{"type": "command", "command": INBOX_HOOK_COMMAND}],
        }));
        changed = true;
    }

    if changed {
        let bytes =
            serde_json::to_vec_pretty(&settings).map_err(AdapterError::InvalidClaudeSettings)?;
        write_atomic(&path, &bytes)?;
    }
    Ok(HookChange { path, changed })
}

fn entry_has_our_hook(entry: &Value) -> bool {
    entry
        .get("hooks")
        .and_then(Value::as_array)
        .is_some_and(|handlers| {
            handlers.iter().any(|hook| {
                hook.get("type").and_then(Value::as_str) == Some("command")
                    && hook.get("command").and_then(Value::as_str) == Some(INBOX_HOOK_COMMAND)
            })
        })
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

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), AdapterError> {
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(AdapterError::RecordTooLarge);
    }
    let parent = path.parent().ok_or(AdapterError::InvalidConfiguration(
        "hook path has no parent",
    ))?;
    fs::create_dir_all(parent)?;
    let target = match path.canonicalize() {
        Ok(target) => target,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            parent.canonicalize()?.join(path.file_name().ok_or(
                AdapterError::InvalidConfiguration("hook path has no filename"),
            )?)
        }
        Err(error) => return Err(error.into()),
    };
    let target_metadata = fs::metadata(&target).ok();
    let target_parent = target.parent().ok_or(AdapterError::InvalidConfiguration(
        "hook path has no parent",
    ))?;
    let mut temp = tempfile::Builder::new()
        .prefix(".rtk-hooks-")
        .tempfile_in(target_parent)?;
    temp.write_all(bytes)?;
    if let Some(metadata) = target_metadata {
        temp.as_file().set_permissions(metadata.permissions())?;
    }
    temp.as_file().sync_all()?;
    temp.persist(&target)
        .map_err(|error| AdapterError::Io(error.error))?;
    #[cfg(unix)]
    File::open(target_parent)?.sync_all()?;
    Ok(())
}
