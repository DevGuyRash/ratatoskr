//! Pure workspace identity resolution and duplicate-session/monotonic-counter decisions.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rtk_types::{DeviceId, Generation};
use serde::{Deserialize, Serialize};

use crate::error::IdentityError;

/// The contents of `.ratatoskr/identity`.  It is a reference and machine binding, never a
/// private key or secret value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceIdentity {
    /// Referenced device.
    pub device: DeviceId,
    /// Machine-binding record (public digest of the platform binding).
    pub machine_binding: [u8; 32],
    /// Monotonic state counter.
    pub state_counter: u64,
    /// Secret handles referenced by configuration.
    pub secret_handles: Vec<rtk_types::SecretHandleId>,
}

impl WorkspaceIdentity {
    /// Validates the machine binding before a driver opens any key store or session.
    pub fn load(
        &self,
        machine_binding: [u8; 32],
        observed_counter: u64,
    ) -> Result<WorkspaceLoad, IdentityError> {
        if self.machine_binding != machine_binding {
            return Err(IdentityError::MachineBindingMismatch);
        }
        if observed_counter < self.state_counter {
            return Err(IdentityError::BrokerRecordRegressed);
        }
        Ok(WorkspaceLoad {
            device: self.device,
            counter: observed_counter,
        })
    }

    /// Advances the counter monotonically and returns a new record.
    pub fn advance(&self, next: u64) -> Result<Self, IdentityError> {
        if next < self.state_counter {
            return Err(IdentityError::BrokerRecordRegressed);
        }
        let mut updated = self.clone();
        updated.state_counter = next;
        Ok(updated)
    }
}

/// Result of loading an identity reference after machine-binding validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkspaceLoad {
    /// Device reference.
    pub device: DeviceId,
    /// High-water counter.
    pub counter: u64,
}

/// Resolves a `.ratatoskr/identity` path from a caller-provided directory inventory.  The
/// decision layer never reads the filesystem; a driver supplies the paths it found while walking
/// upward and this function chooses the nearest one deterministically.
pub fn resolve_identity_path(cwd: &Path, existing_identity_paths: &[PathBuf]) -> Option<PathBuf> {
    let mut current = cwd.to_path_buf();
    if current.is_file() {
        current.pop();
    }
    loop {
        let candidate = current.join(".ratatoskr").join("identity");
        if existing_identity_paths
            .iter()
            .any(|path| path == &candidate)
        {
            return Some(candidate);
        }
        if !current.pop() {
            break;
        }
    }
    None
}

/// A live session registry used to detect copied workspaces presenting one device key twice.
#[derive(Clone, Debug, Default)]
pub struct DeviceSessionRegistry {
    sessions: BTreeMap<DeviceId, [u8; 16]>,
}

impl DeviceSessionRegistry {
    /// Registers a session, refusing duplicate device keys and failing both callers closed.
    pub fn start(&mut self, device: DeviceId, session: [u8; 16]) -> Result<(), IdentityError> {
        if self.sessions.contains_key(&device) {
            return Err(IdentityError::DeviceDuplicate);
        }
        self.sessions.insert(device, session);
        Ok(())
    }

    /// Ends a known session.
    pub fn end(&mut self, device: DeviceId, session: [u8; 16]) -> bool {
        if self.sessions.get(&device) == Some(&session) {
            self.sessions.remove(&device);
            true
        } else {
            false
        }
    }

    /// Whether a device currently has a live session.
    pub fn is_live(&self, device: DeviceId) -> bool {
        self.sessions.contains_key(&device)
    }
}

/// Compares local and broker generation records before any restored MLS state is used.
pub fn generation_decision(
    local: Generation,
    broker: Generation,
    hardware_counter: Option<u64>,
    checkpoint_generation: Option<Generation>,
) -> Result<(), IdentityError> {
    if broker < local
        || hardware_counter.is_some_and(|counter| counter > local.0)
        || checkpoint_generation.is_some_and(|checkpoint| broker < checkpoint)
    {
        return Err(IdentityError::BrokerRecordRegressed);
    }
    Ok(())
}
