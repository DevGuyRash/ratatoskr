//! Generation-fenced state recovery for native extension owners (PRD §16.4–16.5; spec 12).
use crate::*;
use rtk_types::{Generation, Outcome, RegistrationId};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// A new versioned record, separate from existing IPC/install and signed package layouts.
#[derive(Clone, Serialize, Deserialize)]
pub enum InstanceCheckpoint {
    V1 {
        instance: RegistrationId,
        generation: Generation,
        module_hash: [u8; 32],
        #[serde(with = "crate::ipc::erased_bytes")]
        state: Zeroizing<Vec<u8>>,
        effects: Vec<EffectReport>,
    },
}
impl ExtensionInstance {
    /// Snapshot what has been committed: the state and the unreconciled effects. An invocation
    /// that is still running has committed nothing and saves nothing, so other invocations may
    /// be running (its own finish is checkpointed in turn); only a stopping or swapping
    /// instance refuses. Handles and grants are never saved.
    pub fn checkpoint(&self) -> Result<InstanceCheckpoint> {
        let control = self.inner.control.lock().map_err(|_| Error::Host)?;
        if control.quiescing {
            return Err(Error::Quiescing);
        }
        Ok(InstanceCheckpoint::V1 {
            instance: self.inner.id,
            generation: control.generation,
            module_hash: control.module.module_hash(),
            state: control.state.clone(),
            effects: control.effects.values().cloned().collect(),
        })
    }
    /// Recovery can only seed an unused, fresh generation of the exact same signed module.
    pub fn restore_checkpoint(&self, checkpoint: InstanceCheckpoint) -> Result<()> {
        let InstanceCheckpoint::V1 {
            instance,
            generation,
            module_hash,
            state,
            effects,
        } = checkpoint;
        let mut control = self.inner.control.lock().map_err(|_| Error::Host)?;
        if instance != self.inner.id
            || generation >= control.generation
            || module_hash != control.module.module_hash()
        {
            return Err(Error::StaleHandle);
        }
        if !control.active.is_empty()
            || control.state_version != 0
            || !control.grants.is_empty()
            || control.declaration.is_some()
        {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        let limit = control
            .module
            .manifest()
            .state
            .as_ref()
            .map_or(0, |schema| schema.max_bytes as usize);
        if state.len() > limit
            || effects.len() > 256
            || effects.iter().any(|effect| {
                effect.generation > generation || effect.status != rtk_proto::OutcomeStatus::Unknown
            })
        {
            return Err(Error::Invalid(Invalid::StateSchema));
        }
        let retained =
            state.len() as u64 + effects.len() as u64 * crate::instance::EFFECT_REPORT_BYTES;
        if retained > self.inner.budgets.instance.host_allocation {
            return Err(Error::Refused(Outcome::ExtensionBudgetExceeded {
                axis: MeterAxis::HostAllocation,
            }));
        }
        let count = effects.len();
        let effects = effects
            .into_iter()
            .map(|effect| (effect.attempt.attempt_id, effect))
            .collect::<std::collections::BTreeMap<_, _>>();
        if count != effects.len() {
            return Err(Error::Invalid(Invalid::StateSchema));
        }
        self.inner
            .account
            .lock()
            .map_err(|_| Error::Host)?
            .usage
            .host_allocation = retained;
        control.state = state;
        control.effects = effects;
        control.state_version = 1;
        Ok(())
    }
}
