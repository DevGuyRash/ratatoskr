use std::collections::BTreeMap;

use rtk_types::{Outcome, Seq};
use serde::{Deserialize, Serialize};

use crate::error::{DeliveryError, Result};

/// One sequenced register version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterVersion {
    /// Sequence at which this write committed.
    pub seq: Seq,
    /// Raw RCE value.
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
    /// Whether a burn has invalidated this version.
    pub valid: bool,
}

/// Latest-valid register state. History is retained even when a caller requests latest-only
/// projections, so a burned current value can safely fall back to the previous valid write.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Register {
    /// Sealed register name.
    pub name: String,
    history: BTreeMap<Seq, RegisterVersion>,
}

impl Register {
    /// Create an empty register.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            history: BTreeMap::new(),
        }
    }

    /// Latest valid version.
    pub fn current(&self) -> Option<&RegisterVersion> {
        self.history.values().rev().find(|version| version.valid)
    }

    /// All versions in sequence order.
    pub fn history(&self) -> impl Iterator<Item = &RegisterVersion> {
        self.history.values()
    }

    /// Apply a sequenced write. A conditional write must name the current valid sequence.
    pub fn write(
        &mut self,
        seq: Seq,
        value: Vec<u8>,
        if_seq: Option<Seq>,
    ) -> Result<RegisterVersion> {
        if seq.0 == 0
            || self
                .history
                .last_key_value()
                .is_some_and(|(latest, _)| seq <= *latest)
        {
            return Err(DeliveryError::Outcome(Outcome::CasConflict));
        }
        if if_seq
            .is_some_and(|expected| self.current().is_none_or(|current| current.seq != expected))
        {
            return Err(DeliveryError::Outcome(Outcome::CasConflict));
        }
        let version = RegisterVersion {
            seq,
            value,
            valid: true,
        };
        self.history.insert(seq, version.clone());
        Ok(version)
    }

    /// Burn a version; the reader falls back to the previous valid write.
    pub fn burn(&mut self, seq: Seq) -> Result<()> {
        let version = self
            .history
            .get_mut(&seq)
            .ok_or(DeliveryError::Outcome(Outcome::NotFound))?;
        version.valid = false;
        Ok(())
    }

    /// Discard post-anchor writes, then resolve from the retained valid history.
    pub fn reconcile_anchor(&mut self, anchor: Seq) {
        self.history.retain(|seq, _| *seq <= anchor);
    }
    /// Apply the shared sealed wire record after the driver's current authority decision.
    pub fn apply(
        &mut self,
        seq: Seq,
        write: rtk_proto::RegisterWrite,
        authority: core::result::Result<(), Outcome>,
    ) -> Result<RegisterVersion> {
        authority?;
        if write.register != self.name {
            return Err(Outcome::HeaderMismatch.into());
        }
        self.write(seq, write.value, write.if_seq)
    }
}

/// One conditional write of a sequenced budget's cumulative consumption.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct SpendWrite {
    pub seq: Seq,
    pub total: u64,
    pub valid: bool,
}
/// Recipient custodians reserve against one latest-valid sequenced value. Conditional writes
/// include the currently observed sequence (`Seq(0)` denotes the initially unset register).
#[derive(Clone, Debug)]
pub struct SpendRegister {
    ceiling: u64,
    writes: BTreeMap<Seq, SpendWrite>,
}
impl SpendRegister {
    pub fn new(ceiling: u64) -> Self {
        Self {
            ceiling,
            writes: BTreeMap::new(),
        }
    }
    pub fn current(&self) -> Option<&SpendWrite> {
        self.writes.values().rev().find(|w| w.valid)
    }
    pub fn total(&self) -> u64 {
        self.current().map_or(0, |w| w.total)
    }
    pub fn reserve(
        &mut self,
        seq: Seq,
        expected: Seq,
        amount: u64,
        recipient_custodian: bool,
    ) -> Result<SpendWrite> {
        if !recipient_custodian {
            return Err(Outcome::PolicyDenied.into());
        }
        if expected != self.current().map_or(Seq(0), |w| w.seq) {
            return Err(Outcome::CasConflict.into());
        }
        if seq.0 == 0
            || self
                .writes
                .last_key_value()
                .is_some_and(|(last, _)| seq <= *last)
        {
            return Err(Outcome::Fenced.into());
        }
        let total = self
            .total()
            .checked_add(amount)
            .filter(|n| *n <= self.ceiling)
            .ok_or(Outcome::SecretBudgetExhausted)?;
        let write = SpendWrite {
            seq,
            total,
            valid: true,
        };
        self.writes.insert(seq, write);
        Ok(write)
    }
    pub fn reconcile_anchor(&mut self, anchor: Seq) {
        self.writes.retain(|seq, _| *seq <= anchor)
    }
}
