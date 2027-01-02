//! Workspace identity (§4.4): `.ratatoskr/identity` binds a workspace directory to one device
//! on one machine. It holds a reference to the device and a machine-binding record, never a key
//! or a secret. `rtk` resolves it by walking up from the current directory and checks it before
//! doing anything else: a workspace copied to another machine refuses to run, and offers
//! `rtk enroll --new-device` instead of becoming a live clone.

use std::path::{Path, PathBuf};

use rtk_identity::{WorkspaceIdentity, resolve_identity_path};
use rtk_types::{DeviceId, HasOutcome, Outcome};

const LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: 64 * 1024,
    max_depth: 8,
    max_seq_len: 1024,
};

/// What a refused workspace says to do.
pub const NEW_DEVICE_HINT: &str = "this workspace identity is bound to another machine; enroll this workspace as a new device with `rtk enroll --new-device`";

/// What a workspace says when the daemon `rtk` would use is not the device it refers to.
pub const OTHER_DEVICE_HINT: &str = "this directory belongs to another installation: name its state directory or run `rtk` in your own directory";

fn location(directory: &Path) -> PathBuf {
    directory.join(".ratatoskr").join("identity")
}

/// The nearest workspace identity at or above `cwd`.
pub fn find(cwd: &Path) -> Option<PathBuf> {
    let found: Vec<PathBuf> = cwd
        .ancestors()
        .map(location)
        .filter(|path| path.is_file())
        .collect();
    resolve_identity_path(cwd, &found)
}

/// This machine's binding record. A machine whose identity cannot be detected cannot be
/// recognized as the bound one.
fn machine_binding() -> Result<[u8; 32], Outcome> {
    rtk_crypto::MachineId::detect()
        .map(|machine| machine.binding())
        .map_err(|_| Outcome::PolicyDenied)
}

fn read(path: &Path) -> Result<WorkspaceIdentity, Outcome> {
    let bytes = std::fs::read(path).map_err(|_| Outcome::Malformed)?;
    rtk_codec::from_slice_with_limits(&bytes, LIMITS).map_err(|_| Outcome::Malformed)
}

/// Load the workspace identity at `path` on this machine: the device it refers to, once its
/// machine binding matched.
pub fn load(path: &Path) -> Result<DeviceId, Outcome> {
    let identity = read(path)?;
    identity
        .load(machine_binding()?, identity.state_counter)
        .map(|loaded| loaded.device)
        .map_err(|error| error.outcome())
}

/// The device of the daemon whose state directory is `state`, from the public bootstrap
/// record the daemon writes there; none before the daemon has an identity.
pub fn daemon_device(state: &Path) -> Option<DeviceId> {
    bootstrap(state).map(|public| public.identity.certificate.statement.device)
}

fn bootstrap(state: &Path) -> Option<rtkd_core::endpoint::PublicBootstrap> {
    let bytes = std::fs::read(state.join("endpoint-bootstrap.rce")).ok()?;
    rtk_codec::from_slice(&bytes).ok()
}

/// The founder has no local agent name. A binding outside this installation
/// cannot select a profile, even when another agent is named explicitly.
pub(crate) fn owner(state: &Path, device: DeviceId) -> Result<Option<String>, Outcome> {
    if daemon_device(state) == Some(device) {
        Ok(None)
    } else {
        rtkd_core::api::agent_name_for_device(state, device)
            .map(Some)
            .ok_or(Outcome::PolicyDenied)
    }
}

pub(crate) fn person(state: &Path) -> bool {
    bootstrap(state).is_some_and(|public| {
        public.identity.credential.statement.kind == rtk_proto::PrincipalKind::Human
    })
}

/// Bind the workspace at or above `cwd` to `device` on this machine: the nearest workspace
/// identity is replaced, with its state counter advanced, or one is created in `cwd`.
pub fn bind(cwd: &Path, device: DeviceId) -> Result<PathBuf, Outcome> {
    save(cwd, device, find(cwd))
}

/// Up claims only the current directory. Concurrent first users cannot
/// replace a binding another process has already published.
pub(crate) fn claim(cwd: &Path, device: DeviceId) -> Result<PathBuf, Outcome> {
    let path = location(cwd);
    if path.is_file() {
        return Ok(path);
    }
    save(cwd, device, None)
}

fn save(cwd: &Path, device: DeviceId, existing: Option<PathBuf>) -> Result<PathBuf, Outcome> {
    let binding = machine_binding()?;
    let replace = existing.is_some();
    let (path, identity) = match existing {
        Some(path) => {
            let held = read(&path)?;
            let mut next = held
                .advance(held.state_counter.saturating_add(1))
                .map_err(|error| error.outcome())?;
            next.device = device;
            next.machine_binding = binding;
            (path, next)
        }
        None => (
            location(cwd),
            WorkspaceIdentity {
                device,
                machine_binding: binding,
                state_counter: 0,
                secret_handles: Vec::new(),
            },
        ),
    };
    let directory = path.parent().ok_or(Outcome::Malformed)?;
    std::fs::create_dir_all(directory).map_err(|_| Outcome::Failed)?;
    let bytes = rtk_codec::to_vec(&identity).map_err(|_| Outcome::Malformed)?;
    let staged = tempfile::NamedTempFile::new_in(directory).map_err(|_| Outcome::Failed)?;
    std::fs::write(staged.path(), bytes).map_err(|_| Outcome::Failed)?;
    if replace {
        staged.persist(&path).map_err(|_| Outcome::Failed)?;
    } else if let Err(error) = staged.persist_noclobber(&path)
        && error.error.kind() != std::io::ErrorKind::AlreadyExists
    {
        return Err(Outcome::Failed);
    }
    Ok(path)
}
