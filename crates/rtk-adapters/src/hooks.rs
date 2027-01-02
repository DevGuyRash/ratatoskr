//! Tier B lifecycle hooks for Claude Code and Codex (§17.1): installed, inspected and removed in
//! the user's own settings, whose other entries stay as they are.
//!
//! Both harnesses run a command at the start of a session, when a prompt is submitted and when
//! the agent is about to stop, and take context back as JSON on its standard output. The
//! command is [`HOOK_COMMAND`]; [`answer`] writes what it returns.
//!
//! Formats: <https://code.claude.com/docs/en/hooks> and
//! <https://developers.openai.com/codex/hooks>, read on 2026-12-23 against Claude Code 2.1.354
//! and Codex 0.179.0.

use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::AdapterError;

/// The command both harnesses run at each lifecycle event.
pub const HOOK_COMMAND: &str = "rtk inbox hook";
/// Seconds the harness waits for it. A prompt waits as long as its hooks do.
const TIMEOUT_SECONDS: u64 = 30;
const MAX_CONFIG_BYTES: usize = 1024 * 1024;

/// A harness whose lifecycle hooks this build installs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Harness {
    /// Claude Code: `settings.json` in `~/.claude` or `$CLAUDE_CONFIG_DIR`.
    ClaudeCode,
    /// Codex: `hooks.json` in `~/.codex` or `$CODEX_HOME`.
    Codex,
}

impl Harness {
    /// Who runs the models it uses, unless its user set it up otherwise.
    pub fn provider(self) -> &'static str {
        match self {
            Self::ClaudeCode => "Anthropic",
            Self::Codex => "OpenAI",
        }
    }

    /// The directory the harness reads the user's settings from.
    pub fn directory(self, environment: impl Fn(&str) -> Option<PathBuf>) -> Option<PathBuf> {
        let (variable, name) = match self {
            Self::ClaudeCode => ("CLAUDE_CONFIG_DIR", ".claude"),
            Self::Codex => ("CODEX_HOME", ".codex"),
        };
        environment(variable)
            .filter(|path| !path.as_os_str().is_empty())
            .or_else(|| environment("HOME").map(|home| home.join(name)))
            .or_else(|| environment("USERPROFILE").map(|home| home.join(name)))
    }

    fn file(self, directory: &Path) -> PathBuf {
        directory.join(match self {
            Self::ClaudeCode => "settings.json",
            Self::Codex => "hooks.json",
        })
    }
}

/// A point in the agent's turn where the harness runs the hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LifecycleEvent {
    /// A session started, resumed or was compacted.
    SessionStart,
    /// The user submitted a prompt.
    UserPromptSubmit,
    /// The agent is about to stop.
    Stop,
}

impl LifecycleEvent {
    /// Every event the installers register.
    pub const ALL: [LifecycleEvent; 3] = [Self::SessionStart, Self::UserPromptSubmit, Self::Stop];

    /// Its name in both harnesses.
    pub const fn name(self) -> &'static str {
        match self {
            Self::SessionStart => "SessionStart",
            Self::UserPromptSubmit => "UserPromptSubmit",
            Self::Stop => "Stop",
        }
    }
}

/// What a harness writes to the hook's standard input. Other fields are ignored: the prompt
/// and the transcript are not this hook's to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub struct HookInput {
    /// The event.
    pub hook_event_name: LifecycleEvent,
    /// Whether the agent is already continuing because of a stop hook.
    #[serde(default)]
    pub stop_hook_active: bool,
}

/// The hook's standard output for a briefing. At `Stop` it asks the agent to go on, which
/// starts model work, so the caller passes a briefing there only for a wake (§11.9).
pub fn answer(event: LifecycleEvent, briefing: &str) -> String {
    match event {
        LifecycleEvent::Stop => json!({"decision": "block", "reason": briefing}),
        event => json!({"hookSpecificOutput": {
            "hookEventName": event.name(),
            "additionalContext": briefing,
        }}),
    }
    .to_string()
}

/// What an installer did to a settings file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookChange {
    /// The file.
    pub path: PathBuf,
    /// Whether it was written.
    pub changed: bool,
}

/// What a harness's settings say about this build's hooks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookReport {
    /// The settings file.
    pub path: PathBuf,
    /// The events the hook is registered for.
    pub installed: Vec<LifecycleEvent>,
    /// The events with a handler for the same command that this build did not write.
    pub conflicting: Vec<LifecycleEvent>,
    /// The setting that turns every hook off, where the user set it.
    pub disabled_by: Option<&'static str>,
}

/// Register the hook for every lifecycle event. An entry that already runs the command another
/// way is a conflict, and then nothing is written.
pub fn install(harness: Harness, directory: &Path) -> Result<HookChange, AdapterError> {
    let mut settings = Settings::read(harness.file(directory))?;
    let hooks = settings
        .document
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or(AdapterError::InvalidConfiguration(
            "lifecycle hooks must be an object",
        ))?;
    let mut changed = false;
    for event in LifecycleEvent::ALL {
        let groups = hooks
            .entry(event.name())
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or(AdapterError::InvalidConfiguration(
                "lifecycle hook list must be an array",
            ))?;
        match registration(groups)? {
            Registration::Absent => {
                groups.push(json!({"hooks": [{
                    "type": "command",
                    "command": HOOK_COMMAND,
                    "timeout": TIMEOUT_SECONDS,
                }]}));
                changed = true;
            }
            Registration::Ours => {}
            Registration::Conflict => {
                return Err(AdapterError::InvalidConfiguration(
                    "an existing hook runs the same command differently",
                ));
            }
        }
    }
    settings.save(changed)
}

/// Remove the handlers this build installs and nothing else.
pub fn remove(harness: Harness, directory: &Path) -> Result<HookChange, AdapterError> {
    let mut settings = Settings::read(harness.file(directory))?;
    let mut changed = false;
    if let Some(hooks) = settings.document.get_mut("hooks") {
        let hooks = hooks
            .as_object_mut()
            .ok_or(AdapterError::InvalidConfiguration(
                "lifecycle hooks must be an object",
            ))?;
        for event in LifecycleEvent::ALL {
            let Some(groups) = hooks.get_mut(event.name()) else {
                continue;
            };
            let groups = groups
                .as_array_mut()
                .ok_or(AdapterError::InvalidConfiguration(
                    "lifecycle hook list must be an array",
                ))?;
            registration(groups)?;
            let mut removed = false;
            groups.retain_mut(|group| {
                if !is_unrestricted_group(group) {
                    return true;
                }
                let has_metadata = group.as_object().is_some_and(|group| group.len() > 1);
                let Some(handlers) = group.get_mut("hooks").and_then(Value::as_array_mut) else {
                    return true;
                };
                let before = handlers.len();
                handlers.retain(|hook| !is_our_hook(hook));
                let removed_here = before != handlers.len();
                removed |= removed_here;
                !removed_here || !handlers.is_empty() || has_metadata
            });
            changed |= removed;
            if removed && groups.is_empty() {
                hooks.shift_remove(event.name());
            }
        }
        if changed && hooks.is_empty() {
            settings.document.shift_remove("hooks");
        }
    }
    settings.save(changed)
}

/// Say what is registered, without writing anything.
pub fn inspect(harness: Harness, directory: &Path) -> Result<HookReport, AdapterError> {
    let settings = Settings::read(harness.file(directory))?;
    let mut report = HookReport {
        path: settings.path,
        installed: Vec::new(),
        conflicting: Vec::new(),
        disabled_by: None,
    };
    for event in LifecycleEvent::ALL {
        let groups = match settings.document.get("hooks") {
            Some(hooks) => hooks
                .as_object()
                .ok_or(AdapterError::InvalidConfiguration(
                    "lifecycle hooks must be an object",
                ))?
                .get(event.name()),
            None => None,
        };
        let Some(groups) = groups else { continue };
        let groups = groups.as_array().ok_or(AdapterError::InvalidConfiguration(
            "lifecycle hook list must be an array",
        ))?;
        match registration(groups)? {
            Registration::Absent => {}
            Registration::Ours => report.installed.push(event),
            Registration::Conflict => report.conflicting.push(event),
        }
    }
    report.disabled_by = match harness {
        Harness::ClaudeCode => (settings.document.get("disableAllHooks")
            == Some(&Value::Bool(true)))
        .then_some("disableAllHooks"),
        Harness::Codex => codex_hooks_disabled(directory)?,
    };
    Ok(report)
}

/// Codex keeps the switch in `config.toml`, which this crate reads and never writes.
fn codex_hooks_disabled(directory: &Path) -> Result<Option<&'static str>, AdapterError> {
    let bytes = read_bounded(&directory.join("config.toml"))?;
    let Some(features) = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| text.parse::<toml::Table>().ok())
        .and_then(|config| config.get("features").cloned())
    else {
        return Ok(None);
    };
    Ok(["hooks", "codex_hooks"]
        .into_iter()
        .find(|name| features.get(name).and_then(toml::Value::as_bool) == Some(false)))
}

enum Registration {
    Absent,
    Ours,
    Conflict,
}

/// Where the hook command stands in one event's groups.
fn registration(groups: &[Value]) -> Result<Registration, AdapterError> {
    let mut found = Registration::Absent;
    for group in groups {
        let handlers = group.get("hooks").and_then(Value::as_array).ok_or(
            AdapterError::InvalidConfiguration("lifecycle hook group must contain an array"),
        )?;
        for hook in handlers {
            if !hook.is_object() {
                return Err(AdapterError::InvalidConfiguration(
                    "lifecycle handler must be an object",
                ));
            }
            if hook.get("command").and_then(Value::as_str) != Some(HOOK_COMMAND) {
                continue;
            }
            found = match found {
                Registration::Absent if is_our_hook(hook) && is_unrestricted_group(group) => {
                    Registration::Ours
                }
                // Twice would brief twice.
                _ => return Ok(Registration::Conflict),
            };
        }
    }
    Ok(found)
}

fn is_our_hook(hook: &Value) -> bool {
    hook.as_object().is_some_and(|handler| {
        handler
            .keys()
            .all(|key| ["type", "command", "timeout"].contains(&key.as_str()))
    }) && hook.get("type").and_then(Value::as_str) == Some("command")
        && hook.get("command").and_then(Value::as_str) == Some(HOOK_COMMAND)
}

fn is_unrestricted_group(entry: &Value) -> bool {
    entry
        .get("matcher")
        .is_none_or(|matcher| matches!(matcher.as_str(), Some("" | "*")))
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

/// A settings file as it was read, so that writing it back can preserve what it does not change.
struct Settings {
    path: PathBuf,
    original: Vec<u8>,
    document: Map<String, Value>,
}

impl Settings {
    fn read(path: PathBuf) -> Result<Self, AdapterError> {
        let original = read_bounded(&path)?;
        let document = if original.is_empty() {
            Map::new()
        } else {
            match serde_json::from_slice(&original).map_err(AdapterError::InvalidHookSettings)? {
                Value::Object(document) => document,
                _ => {
                    return Err(AdapterError::InvalidConfiguration(
                        "settings root must be an object",
                    ));
                }
            }
        };
        Ok(Self {
            path,
            original,
            document,
        })
    }

    fn save(self, changed: bool) -> Result<HookChange, AdapterError> {
        if changed {
            let mut bytes = Vec::new();
            let indent = indentation(&self.original);
            let formatter = serde_json::ser::PrettyFormatter::with_indent(&indent);
            let mut serializer = serde_json::Serializer::with_formatter(&mut bytes, formatter);
            self.document
                .serialize(&mut serializer)
                .map_err(AdapterError::InvalidHookSettings)?;
            if self.original.is_empty() || self.original.ends_with(b"\n") {
                bytes.push(b'\n');
            }
            write_atomic(&self.path, &self.original, &bytes)?;
        }
        Ok(HookChange {
            path: self.path,
            changed,
        })
    }
}

/// The indentation the file uses: the white space before its first indented line.
fn indentation(original: &[u8]) -> Vec<u8> {
    let indent: Vec<u8> = original
        .split(|byte| *byte == b'\n')
        .nth(1)
        .unwrap_or_default()
        .iter()
        .copied()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .collect();
    if indent.is_empty() {
        b"  ".to_vec()
    } else {
        indent
    }
}

/// Replace the file in one step, unless something changed it since `original` was read.
fn write_atomic(path: &Path, original: &[u8], bytes: &[u8]) -> Result<(), AdapterError> {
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
    let target_metadata = match fs::metadata(&target) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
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
    if read_bounded(&target)? != original {
        return Err(AdapterError::InvalidConfiguration(
            "the settings changed while they were edited; try again",
        ));
    }
    temp.persist(&target)
        .map_err(|error| AdapterError::Io(error.error))?;
    #[cfg(unix)]
    File::open(target_parent)?.sync_all()?;
    Ok(())
}
