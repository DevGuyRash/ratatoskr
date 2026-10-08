use std::collections::BTreeMap;

use rtk_types::{Outcome, Seq};
use serde::Serialize;

use crate::error::{DeliveryError, Result};

/// One sequenced register version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RegisterVersion {
    /// Sequence at which this write committed.
    pub seq: Seq,
    /// Raw RCE value.
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
    /// Whether this version participates in conditional-write resolution. Burns do not change it.
    pub cas_valid: bool,
    /// Whether this version is currently readable.
    pub burned: bool,
}

/// In latest-only mode the replacement schedules a burn of the old write. Until the burn
/// decision arrives it remains a valid fallback, as required by §6.13.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum RegisterHistory {
    All,
    LatestOnly(rtk_types::BurnTrigger),
}
/// Latest-valid register state. History is retained even when a caller requests latest-only
/// projections, so a burned current value can safely fall back to the previous valid write.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Register {
    /// Sealed register name.
    pub name: String,
    history: BTreeMap<Seq, RegisterVersion>,
    mode: RegisterHistory,
    replacement_burns: BTreeMap<Seq, rtk_types::BurnTrigger>,
}

impl Register {
    /// Create an empty register.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            history: BTreeMap::new(),
            mode: RegisterHistory::All,
            replacement_burns: BTreeMap::new(),
        }
    }

    pub fn with_history(name: impl Into<String>, mode: RegisterHistory) -> Result<Self> {
        if let RegisterHistory::LatestOnly(trigger) = mode
            && !matches!(
                trigger,
                rtk_types::BurnTrigger::AfterAck
                    | rtk_types::BurnTrigger::AtTime { .. }
                    | rtk_types::BurnTrigger::AfterDuration { .. }
            )
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let mut register = Self::new(name);
        register.mode = mode;
        Ok(register)
    }
    pub fn replacement_burns(&self) -> impl Iterator<Item = (&Seq, &rtk_types::BurnTrigger)> {
        self.replacement_burns.iter()
    }
    /// Latest valid version.
    pub fn current(&self) -> Option<&RegisterVersion> {
        self.history.values().rev().find(|version| !version.burned)
    }

    fn cas_current(&self) -> Option<&RegisterVersion> {
        self.history
            .values()
            .rev()
            .find(|version| version.cas_valid)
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
        if if_seq.is_some_and(|expected| {
            self.cas_current()
                .is_none_or(|current| current.seq != expected)
        }) {
            return Err(DeliveryError::Outcome(Outcome::CasConflict));
        }
        if let RegisterHistory::LatestOnly(trigger) = self.mode
            && let Some(prior) = self.cas_current()
        {
            self.replacement_burns.insert(prior.seq, trigger);
        }
        let version = RegisterVersion {
            seq,
            value,
            cas_valid: true,
            burned: false,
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
        version.burned = true;
        version.value.clear();
        self.replacement_burns.remove(&seq);
        Ok(())
    }

    /// Discard post-anchor writes, then resolve from the retained valid history.
    pub fn reconcile_anchor(&mut self, anchor: Seq) {
        self.history.retain(|seq, _| *seq <= anchor);
        self.replacement_burns.clear();
        if let RegisterHistory::LatestOnly(trigger) = self.mode {
            let mut prior = None;
            for version in self.history.values() {
                if let Some(prior) = prior {
                    self.replacement_burns.insert(prior, trigger);
                }
                prior = Some(version.seq);
            }
        }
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
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodianRole {
    Recipient,
    Other,
}
/// Recipient custodians reserve against one latest-valid sequenced value. Conditional writes
/// include the currently observed sequence (`Seq(0)` denotes the initially unset register).
#[derive(Clone, Debug)]
pub struct SpendRegister {
    ceiling: u64,
    writes: BTreeMap<Seq, SpendWrite>,
    unresolved: Vec<(Seq, u64)>,
}
impl SpendRegister {
    pub fn new(ceiling: u64) -> Self {
        Self {
            ceiling,
            writes: BTreeMap::new(),
            unresolved: Vec::new(),
        }
    }
    pub fn current(&self) -> Option<&SpendWrite> {
        self.writes.values().next_back()
    }
    pub fn total(&self) -> u64 {
        self.current().map_or(0, |w| w.total).saturating_add(
            self.unresolved
                .iter()
                .map(|(_, amount)| *amount)
                .fold(0, u64::saturating_add),
        )
    }
    pub fn reserve(
        &mut self,
        seq: Seq,
        expected: Seq,
        amount: u64,
        recipient_custodian: CustodianRole,
    ) -> Result<SpendWrite> {
        if recipient_custodian != CustodianRole::Recipient {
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
            return Err(DeliveryError::Invalid("spend sequence is not increasing"));
        }
        let total = self
            .current()
            .map_or(0, |w| w.total)
            .checked_add(amount)
            .filter(|n| {
                n.saturating_add(
                    self.unresolved
                        .iter()
                        .map(|(_, amount)| *amount)
                        .fold(0, u64::saturating_add),
                ) <= self.ceiling
            })
            .ok_or(Outcome::SecretBudgetExhausted)?;
        let write = SpendWrite { seq, total };
        self.writes.insert(seq, write);
        Ok(write)
    }
    pub fn reconcile_anchor(&mut self, anchor: Seq) {
        let mut prior = 0;
        let mut unresolved = Vec::new();
        for (seq, write) in &self.writes {
            if *seq <= anchor {
                prior = write.total;
            } else {
                let amount = write.total.saturating_sub(prior);
                unresolved.push((*seq, amount));
                prior = write.total;
            }
        }
        self.writes.retain(|seq, _| *seq <= anchor);
        self.unresolved.extend(unresolved);
    }

    /// Release the oldest unresolved reservation at this sequence after reconciling it as not
    /// spent. Successions can reuse sequences; each reservation remains a separate charge.
    pub fn release_unresolved(&mut self, seq: Seq) -> Result<u64> {
        let index = self
            .unresolved
            .iter()
            .position(|(s, _)| *s == seq)
            .ok_or(Outcome::NotFound)?;
        Ok(self.unresolved.remove(index).1)
    }

    pub fn unresolved(&self) -> impl Iterator<Item = (&Seq, &u64)> {
        self.unresolved.iter().map(|(seq, amount)| (seq, amount))
    }
}
