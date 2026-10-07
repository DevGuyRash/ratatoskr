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
        if self.history.contains_key(&seq) {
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

    /// Recompute a register after succession by applying writes in sequence order.
    pub fn recompute(&mut self) {
        let versions: Vec<_> = self.history.values().cloned().collect();
        self.history.clear();
        for version in versions {
            self.history.insert(version.seq, version);
        }
    }
}

/// A spent amount recorded as a sequenced register value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendWrite {
    /// Sequence number.
    pub seq: Seq,
    /// Reservation amount.
    pub amount: u64,
    /// Whether still valid.
    pub valid: bool,
}

/// Spend register with latest-valid resolution.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendRegister {
    writes: BTreeMap<Seq, SpendWrite>,
}

impl SpendRegister {
    /// Apply a spend write.
    pub fn write(&mut self, seq: Seq, amount: u64) -> Result<SpendWrite> {
        if self.writes.contains_key(&seq) {
            return Err(DeliveryError::Outcome(Outcome::CasConflict));
        }
        let write = SpendWrite {
            seq,
            amount,
            valid: true,
        };
        self.writes.insert(seq, write);
        Ok(write)
    }
    /// Burn one spend write.
    pub fn burn(&mut self, seq: Seq) -> Result<()> {
        self.writes
            .get_mut(&seq)
            .map(|write| write.valid = false)
            .ok_or(DeliveryError::Outcome(Outcome::NotFound))
    }
    /// Sum valid reservations in sequence order.
    pub fn total(&self) -> u64 {
        self.writes
            .values()
            .filter(|write| write.valid)
            .map(|write| write.amount)
            .sum()
    }
    /// Current valid writes.
    pub fn writes(&self) -> impl Iterator<Item = &SpendWrite> {
        self.writes.values()
    }
}
