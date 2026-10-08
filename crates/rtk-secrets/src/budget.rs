//! Use-count budgets and rates. These are independent of the charged-channel ledger.
use crate::{CustodianId, Error, Result, SliceId};
use rtk_types::{DurationMs, Outcome, Param, Seq, Timestamp, defaults};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BudgetMode {
    None,
    Partitioned,
    Sequenced,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceGrant {
    pub id: SliceId,
    pub custodian: CustodianId,
    pub size: u64,
}

/// Signed policy shape. A count cannot silently become an uncounted policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetPolicy {
    pub mode: BudgetMode,
    pub count: Option<u64>,
    pub slices: Vec<SliceGrant>,
}
impl BudgetPolicy {
    pub fn validate(&self, custodians: &BTreeSet<CustodianId>) -> Result<()> {
        if custodians.is_empty() {
            return Err(Error::policy("no recipient custodians"));
        }
        match self.mode {
            BudgetMode::None if self.count.is_none() && self.slices.is_empty() => Ok(()),
            BudgetMode::Sequenced if self.count.is_some() && self.slices.is_empty() => Ok(()),
            BudgetMode::Partitioned => {
                let count = self.count.ok_or_else(|| Error::policy("count required"))?;
                let mut ids = BTreeSet::new();
                let mut owners = BTreeSet::new();
                let mut total = 0u64;
                for slice in &self.slices {
                    if !ids.insert(slice.id)
                        || !owners.insert(slice.custodian)
                        || !custodians.contains(&slice.custodian)
                    {
                        return Err(Error::policy("duplicate slice or invalid custodian"));
                    }
                    total = total
                        .checked_add(slice.size)
                        .ok_or_else(|| Error::policy("slice sum overflow"))?;
                }
                if total > count || &owners != custodians {
                    return Err(Error::policy("slices must cover recipients within count"));
                }
                Ok(())
            }
            _ => Err(Error::policy("invalid budget mode fields")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CountSlice {
    owner: CustodianId,
    remaining: u64,
    next_ordinal: u64,
}

/// Persist a spend stamp before using the credential. Transfer stamps are not use stamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SpendStamp {
    Uncounted,
    Partitioned { slice: SliceId, ordinal: u64 },
    Sequenced { slot: u64, seq: Seq, uses: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountBudget {
    mode: BudgetMode,
    slices: BTreeMap<SliceId, CountSlice>,
    count: Option<u64>,
    next_slot: u64,
    seq: Option<Seq>,
    recipients: BTreeSet<CustodianId>,
}
impl CountBudget {
    pub fn new(policy: &BudgetPolicy, recipients: BTreeSet<CustodianId>) -> Result<Self> {
        policy.validate(&recipients)?;
        Ok(Self {
            mode: policy.mode,
            slices: policy
                .slices
                .iter()
                .map(|s| {
                    (
                        s.id,
                        CountSlice {
                            owner: s.custodian,
                            remaining: s.size,
                            next_ordinal: 1,
                        },
                    )
                })
                .collect(),
            count: policy.count,
            next_slot: 0,
            seq: None,
            recipients,
        })
    }
    pub fn mode(&self) -> BudgetMode {
        self.mode
    }
    pub fn sequence(&self) -> Option<Seq> {
        self.seq
    }
    pub fn next_slot(&self) -> u64 {
        self.next_slot
    }
    pub fn remaining(&self, custodian: CustodianId) -> Option<u64> {
        match self.mode {
            BudgetMode::None => None,
            BudgetMode::Partitioned => Some(
                self.slices
                    .values()
                    .filter(|s| s.owner == custodian)
                    .fold(0u64, |n, s| n.saturating_add(s.remaining)),
            ),
            BudgetMode::Sequenced => self.count.map(|c| c.saturating_sub(self.next_slot)),
        }
    }
    /// Total allowance in this authoritative snapshot, including every locally held slice.
    /// Exported slices are tombstones here; the receiving custodian reports its own state.
    pub fn total_remaining(&self) -> Option<u64> {
        match self.mode {
            BudgetMode::None => None,
            BudgetMode::Partitioned => Some(
                self.slices
                    .values()
                    .fold(0u64, |n, s| n.saturating_add(s.remaining)),
            ),
            BudgetMode::Sequenced => self.count.map(|c| c.saturating_sub(self.next_slot)),
        }
    }
    /// Exact decrement, never a saturating spend. Caller persists this state before execution.
    pub fn spend_partitioned(
        &mut self,
        custodian: CustodianId,
        slice: SliceId,
    ) -> Result<SpendStamp> {
        if self.mode == BudgetMode::None && self.recipients.contains(&custodian) {
            return Ok(SpendStamp::Uncounted);
        }
        if self.mode != BudgetMode::Partitioned {
            return Err(Error::denied("wrong budget authority"));
        }
        let s = self
            .slices
            .get_mut(&slice)
            .ok_or_else(|| Error::denied("unknown slice"))?;
        if s.owner != custodian {
            return Err(Error::denied("slice belongs to another custodian"));
        }
        if s.remaining == 0 {
            return Err(Outcome::SecretBudgetExhausted.into());
        }
        let next = s
            .next_ordinal
            .checked_add(1)
            .ok_or_else(|| Error::denied("ordinal exhausted"))?;
        let stamp = SpendStamp::Partitioned {
            slice,
            ordinal: s.next_ordinal,
        };
        s.remaining -= 1;
        s.next_ordinal = next;
        Ok(stamp)
    }
    /// The spend-register's conditional write. Run at its single sequenced authority.
    pub fn reserve_sequenced(
        &mut self,
        custodian: CustodianId,
        expected: Option<Seq>,
        at: Seq,
        uses: u64,
        reachable: bool,
    ) -> Result<SpendStamp> {
        if !reachable {
            return Err(Outcome::SecretBudgetUnreachable.into());
        }
        if self.mode != BudgetMode::Sequenced || !self.recipients.contains(&custodian) || uses == 0
        {
            return Err(Error::denied("invalid register reservation"));
        }
        if self.seq != expected || self.seq.is_some_and(|s| at <= s) {
            return Err(Outcome::CasConflict.into());
        }
        let end = self
            .next_slot
            .checked_add(uses)
            .filter(|n| self.count.is_some_and(|c| *n <= c))
            .ok_or_else(|| Error::from(Outcome::SecretBudgetExhausted))?;
        let stamp = SpendStamp::Sequenced {
            slot: self.next_slot,
            seq: at,
            uses,
        };
        self.next_slot = end;
        self.seq = Some(at);
        Ok(stamp)
    }
    /// Transfers allowance, never copies it. The returned grant becomes usable after this
    /// source transition is durable. Child IDs must be globally unique in the source ledger.
    pub fn transfer(
        &mut self,
        owner: CustodianId,
        source: SliceId,
        child: SliceGrant,
    ) -> Result<()> {
        if self.mode != BudgetMode::Partitioned
            || self.slices.contains_key(&child.id)
            || child.size == 0
        {
            return Err(Error::denied("invalid transfer"));
        }
        let s = self
            .slices
            .get_mut(&source)
            .ok_or_else(|| Error::denied("unknown slice"))?;
        if s.owner != owner {
            return Err(Error::denied("slice owner"));
        }
        if child.size > s.remaining {
            return Err(Outcome::SecretBudgetExhausted.into());
        }
        s.remaining -= child.size;
        self.recipients.insert(child.custodian);
        self.slices.insert(
            child.id,
            CountSlice {
                owner: child.custodian,
                remaining: child.size,
                next_ordinal: 1,
            },
        );
        Ok(())
    }
    /// Move a newly transferred slice to a child's independent count state. Retain a
    /// zero-allowance tombstone here so its ID can never be reused or spent by the parent.
    pub(crate) fn export_slice(&mut self, id: SliceId) -> Result<()> {
        let s = self
            .slices
            .get_mut(&id)
            .ok_or_else(|| Error::denied("unknown exported slice"))?;
        if s.next_ordinal != 1 {
            return Err(Error::denied("exported slice already spent"));
        }
        s.remaining = 0;
        Ok(())
    }
    /// Restoration destroys local slices; sequenced state lives at the register, not here.
    pub fn discard_restored_slices(&mut self, custodian: CustodianId) {
        for s in self.slices.values_mut().filter(|s| s.owner == custodian) {
            s.remaining = 0;
        }
    }
    pub fn backup_allowed(&self) -> bool {
        self.mode != BudgetMode::Partitioned
    }
}

/// Creator/recipient comparison of use-ledger stamps. A duplicate contradicts the space.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SpendAudit {
    seen: BTreeSet<(Option<SliceId>, u64)>,
    ranges: BTreeMap<u64, u64>,
    contradicted: bool,
}
impl SpendAudit {
    pub fn contradicted(&self) -> bool {
        self.contradicted
    }
    pub fn observe(&mut self, stamp: SpendStamp) -> Result<()> {
        let key = match stamp {
            SpendStamp::Uncounted => return Ok(()),
            SpendStamp::Partitioned { slice, ordinal } => (Some(slice), ordinal),
            SpendStamp::Sequenced { slot, uses, .. } => {
                let end = slot
                    .checked_add(uses)
                    .filter(|_| uses > 0)
                    .ok_or_else(|| Error::malformed("invalid reservation range"))?;
                if self
                    .ranges
                    .range(..=slot)
                    .next_back()
                    .is_some_and(|(_, end)| *end > slot)
                    || self
                        .ranges
                        .range(slot..)
                        .next()
                        .is_some_and(|(start, _)| *start < end)
                {
                    self.contradicted = true;
                    return Err(Error::policy(
                        "contradicted: overlapping winning reservations",
                    ));
                }
                self.ranges.insert(slot, end);
                return Ok(());
            }
        };
        if !self.seen.insert(key) {
            self.contradicted = true;
            return Err(Error::policy("contradicted: duplicate spend stamp"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rate {
    pub count: u64,
    pub per: DurationMs,
}
impl Rate {
    pub fn validate(self) -> Result<()> {
        Param::SecretUseRate.check(defaults::Value::Rate {
            count: self.count,
            per: self.per,
        })?;
        if self.count == 0 || self.per == DurationMs::ZERO {
            return Err(Error::policy("zero rate"));
        }
        Ok(())
    }
    pub fn aggregate(self, custodians: usize) -> Result<Self> {
        Ok(Self {
            count: self
                .count
                .checked_mul(custodians as u64)
                .ok_or_else(|| Error::policy("aggregate rate overflow"))?,
            per: self.per,
        })
    }
    pub fn narrows(self, parent: Self) -> bool {
        self.per == parent.per && self.count <= parent.count
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RateWindow {
    uses: VecDeque<Timestamp>,
    last: Option<Timestamp>,
}
impl RateWindow {
    pub fn admit(&mut self, rate: Rate, now: Timestamp) -> Result<()> {
        rate.validate()?;
        if self.last.is_some_and(|t| now < t) {
            return Err(Outcome::PolicyInputStale.into());
        }
        while self
            .uses
            .front()
            .is_some_and(|t| now.saturating_since(*t) >= rate.per)
        {
            self.uses.pop_front();
        }
        if self.uses.len() as u64 >= rate.count {
            return Err(Error::denied("per-custodian rate exhausted"));
        }
        self.uses.push_back(now);
        self.last = Some(now);
        Ok(())
    }
}

pub fn check_freshness(as_of: Timestamp, now: Timestamp, freshness: DurationMs) -> Result<()> {
    Param::RevocationFeedFreshness.check(defaults::Value::Duration(freshness))?;
    if now.checked_since(as_of).is_none_or(|age| age > freshness) {
        return Err(Outcome::PolicyInputStale.into());
    }
    Ok(())
}
