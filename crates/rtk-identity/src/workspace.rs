//! Pure workspace identity resolution and duplicate-session/monotonic-counter decisions.

use std::path::{Path, PathBuf};

use rtk_types::DeviceId;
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
        Ok(WorkspaceLoad {
            device: self.device,
            counter: observed_counter,
            restored: observed_counter < self.state_counter,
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
    /// The observed endpoint counter is behind the persisted high-water mark and must enter the
    /// safe-rejoin restore path before using MLS or E2/E3 state.
    pub restored: bool,
}

/// Resolves a `.ratatoskr/identity` path from a caller-provided directory inventory.  The
/// decision layer never reads the filesystem; a driver supplies the paths it found while walking
/// upward and this function chooses the nearest one deterministically.
pub fn resolve_identity_path(cwd: &Path, existing_identity_paths: &[PathBuf]) -> Option<PathBuf> {
    for current in cwd.ancestors() {
        let candidate = current.join(".ratatoskr").join("identity");
        if existing_identity_paths
            .iter()
            .any(|path| path == &candidate)
        {
            return Some(candidate);
        }
    }
    None
}
