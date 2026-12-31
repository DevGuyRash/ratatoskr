//! Exact charged-channel accounting. Security comparisons use integer products of alphabet
//! sizes: log2(a) + log2(b) = log2(a*b). Floating point is used only for display, never admission.
use crate::{CustodianId, Error, ReleaseId, Result, SliceId};
use rtk_types::{LineageId, Outcome, Param, defaults};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MAX_FACTOR: u64 = 1u64 << defaults::Q_L_CAP_BITS;

/// Worst-case channel size, including its timing buckets. Private representation prevents
/// a negative, NaN, or underestimated logarithmic charge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct Charge(u64);
impl Charge {
    pub fn alphabet(symbols: u64, buckets: u64) -> Result<Self> {
        symbols
            .checked_mul(buckets)
            .ok_or_else(|| Error::bound(Param::QL))
            .and_then(Self::try_from)
    }
    pub fn bits(bits: u32) -> Result<Self> {
        if bits > defaults::Q_L_CAP_BITS {
            return Err(Error::bound(Param::QL));
        }
        Ok(Self(1u64 << bits))
    }
    pub const fn factor(self) -> u64 {
        self.0
    }
    pub fn as_bits(self) -> f64 {
        (self.0 as f64).log2()
    }
    pub fn combine(self, other: Self) -> Result<Self> {
        Self::alphabet(self.0, other.0)
    }
}
impl TryFrom<u64> for Charge {
    type Error = Error;
    fn try_from(n: u64) -> Result<Self> {
        if n == 0 || n > MAX_FACTOR {
            return Err(Error::bound(Param::QL));
        }
        Ok(Self(n))
    }
}
impl From<Charge> for u64 {
    fn from(c: Charge) -> Self {
        c.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tier {
    H,
    M,
    L,
}
pub fn tier(h: u32, margin: u32) -> Tier {
    if h < margin {
        Tier::L
    } else if h - margin < defaults::Q_L_CAP_BITS {
        Tier::M
    } else {
        Tier::H
    }
}

/// Unknown entropy is zero. Imports cannot raise the custodian's conservative estimate.
pub fn import_entropy(declared: Option<u32>, estimated: Option<u32>) -> u32 {
    declared.unwrap_or(0).min(estimated.unwrap_or(0))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LedgerStatus {
    Active,
    Paused,
    Unavailable,
    Frozen,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct LeakSlice {
    owner: CustodianId,
    cap: u32,
    spent: u64,
    /// Relayed away: its custodian spends it from a ledger of its own, so it cannot shrink here.
    #[serde(default)]
    given: bool,
}
impl LeakSlice {
    fn at_level(&self, level: u32) -> u32 {
        if self.given {
            self.cap
        } else {
            self.cap.min(level.max(floor(self.spent)))
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Reservation {
    slice: SliceId,
    charge: Charge,
}

/// One lineage across all versions, custodians, relays, and authority slots. The authoritative
/// state is sealed and anchored by the driver; never reconstruct it from a handle display.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawLeakageLedger")]
pub struct LeakageLedger {
    id: LineageId,
    h: u32,
    margin: u32,
    cap: u32,
    spent: u64,
    status: LedgerStatus,
    withdrawn: bool,
    slices: BTreeMap<SliceId, LeakSlice>,
    reservations: BTreeMap<ReleaseId, Reservation>,
    consumed: BTreeMap<ReleaseId, Reservation>,
    candidate_attempts: u64,
    n_try: u64,
    comparisons_ended: bool,
}
impl LeakageLedger {
    pub fn new(id: LineageId, h: u32, margin: u32, cap: Option<u32>) -> Result<Self> {
        Param::ResidualSecurityMargin.check(defaults::Value::Bits(margin))?;
        let cap = cap.unwrap_or_else(|| defaults::l_cap(h, margin));
        defaults::check_q_l(cap, None, h, margin)?;
        Ok(Self {
            id,
            h,
            margin,
            cap,
            spent: 1,
            status: LedgerStatus::Active,
            withdrawn: false,
            slices: BTreeMap::new(),
            reservations: BTreeMap::new(),
            consumed: BTreeMap::new(),
            candidate_attempts: 0,
            n_try: defaults::N_TRY,
            comparisons_ended: false,
        })
    }
    pub fn id(&self) -> LineageId {
        self.id
    }
    pub fn entropy(&self) -> u32 {
        self.h
    }
    pub fn margin(&self) -> u32 {
        self.margin
    }
    pub fn cap(&self) -> u32 {
        self.cap
    }
    pub fn tier(&self) -> Tier {
        tier(self.h, self.margin)
    }
    pub fn guarantee_available(&self) -> bool {
        !self.withdrawn
    }
    pub fn status(&self) -> LedgerStatus {
        self.status
    }
    pub fn spent_factor(&self) -> u64 {
        self.spent
    }
    pub fn spent_bits(&self) -> f64 {
        (self.spent as f64).log2()
    }
    pub fn reserved_factor(&self) -> u64 {
        product(self.reservations.values().map(|r| r.charge.factor())).unwrap_or(MAX_FACTOR + 1)
    }
    pub fn available_bits(&self) -> f64 {
        (self.cap as f64 - self.spent_bits() - (self.reserved_factor() as f64).log2()).max(0.0)
    }
    /// What can still be spent of `slice`, which may be less than its lineage has left.
    pub fn slice_bits(&self, slice: SliceId) -> f64 {
        let Some(s) = self.slices.get(&slice) else {
            return 0.0;
        };
        let reserved: f64 = self
            .reservations
            .values()
            .filter(|r| r.slice == slice)
            .map(|r| (r.charge.factor() as f64).log2())
            .sum();
        (f64::from(s.cap) - (s.spent as f64).log2() - reserved)
            .min(self.available_bits())
            .max(0.0)
    }
    pub fn recovery_probability(&self) -> f64 {
        2f64.powf(self.spent_bits() - self.h as f64).min(1.0)
    }
    /// Even a zero-bit slice is an existing allocation during reconciliation.
    pub fn has_slices(&self) -> bool {
        !self.slices.is_empty()
    }
    pub fn has_open_reservations(&self) -> bool {
        !self.reservations.is_empty()
    }
    pub fn ensure_active(&self) -> Result<()> {
        match self.status {
            LedgerStatus::Active => Ok(()),
            LedgerStatus::Paused | LedgerStatus::Unavailable => Err(Error::bound(Param::QL)),
            LedgerStatus::Frozen => Err(Error::denied("lineage frozen")),
        }
    }
    pub fn allocate(&mut self, id: SliceId, owner: CustodianId, bits: u32) -> Result<()> {
        self.ensure_active()?;
        let allocated: u64 = self.slices.values().map(|s| s.cap as u64).sum();
        if self.slices.contains_key(&id) {
            return Err(Error::denied("slice already exists"));
        }
        if allocated + bits as u64 > self.cap as u64 {
            return Err(Outcome::SecretBudgetExhausted.into());
        }
        self.slices.insert(
            id,
            LeakSlice {
                owner,
                cap: bits,
                spent: 1,
                given: false,
            },
        );
        Ok(())
    }
    /// The lowest cap this lineage can still take: what it has spent, in whole bits.
    pub fn floor(&self) -> u32 {
        floor(self.spent)
    }
    pub fn slice_cap(&self, id: SliceId) -> Option<u32> {
        self.slices.get(&id).map(|s| s.cap)
    }
    /// Capacity not already assigned to a custodian. Re-import never reallocates
    /// another custodian's lifetime allowance, including its recorded spending.
    pub fn unallocated_bits(&self) -> u32 {
        let allocated: u64 = self.slices.values().map(|s| u64::from(s.cap)).sum();
        u64::from(self.cap).saturating_sub(allocated) as u32
    }
    pub fn can_reserve(&self, slice: SliceId, owner: CustodianId, charge: Charge) -> Result<()> {
        self.ensure_active()?;
        let s = self
            .slices
            .get(&slice)
            .ok_or_else(|| Error::denied("unknown leak slice"))?;
        if s.owner != owner {
            return Err(Error::denied("leak slice owner"));
        }
        let local = product(
            self.reservations
                .values()
                .filter(|r| r.slice == slice)
                .map(|r| r.charge.factor()),
        )?;
        fits(s.spent, local, charge.factor(), s.cap)
            .map_err(|_| Error::from(Outcome::SecretBudgetExhausted))?;
        fits(
            self.spent,
            self.reserved_factor(),
            charge.factor(),
            self.cap,
        )
        .map_err(|_| Error::from(Outcome::SecretBudgetExhausted))
    }
    /// Reserve before computing. A crash retains this charge. The same logical release can
    /// only adopt the original slice/charge, and consumption will never debit it twice.
    pub fn reserve(
        &mut self,
        release: ReleaseId,
        slice: SliceId,
        owner: CustodianId,
        charge: Charge,
    ) -> Result<bool> {
        if let Some(r) = self
            .reservations
            .get(&release)
            .or_else(|| self.consumed.get(&release))
        {
            if r.slice != slice
                || r.charge != charge
                || self.slices.get(&slice).is_none_or(|s| s.owner != owner)
            {
                return Err(Error::denied("release identity collision"));
            }
            return Ok(false);
        }
        self.can_reserve(slice, owner, charge)?;
        self.reservations
            .insert(release, Reservation { slice, charge });
        Ok(true)
    }
    pub(crate) fn reserved_by(
        &self,
        release: ReleaseId,
        slice: SliceId,
        owner: CustodianId,
        charge: Charge,
    ) -> bool {
        self.reservations
            .get(&release)
            .is_some_and(|r| r.slice == slice && r.charge == charge)
            && self.slices.get(&slice).is_some_and(|s| s.owner == owner)
    }
    pub fn consume(&mut self, release: ReleaseId) -> Result<()> {
        if self.consumed.contains_key(&release) {
            return Ok(());
        }
        // Reservations made before a lowering resolve while the lineage is paused, and never
        // cross the smaller cap.
        if self.status != LedgerStatus::Paused {
            self.ensure_active()?;
        }
        let r = self
            .reservations
            .get(&release)
            .ok_or_else(|| Error::denied("no reservation"))?
            .clone();
        fits(self.spent, 1, r.charge.factor(), self.cap)?;
        let s = self
            .slices
            .get_mut(&r.slice)
            .ok_or_else(|| Error::denied("unknown leak slice"))?;
        fits(s.spent, 1, r.charge.factor(), s.cap)?;
        self.spent *= r.charge.factor();
        s.spent *= r.charge.factor();
        self.reservations.remove(&release);
        self.consumed.insert(release, r);
        self.resume();
        Ok(())
    }
    /// Resolve a reservation whose observation is kept back. Its charge stays. Where a lowered
    /// cap no longer covers it, everything the cap still holds is spent instead.
    pub fn settle(&mut self, release: ReleaseId) -> Result<()> {
        if self.consumed.contains_key(&release) {
            return Ok(());
        }
        if self.status == LedgerStatus::Unavailable {
            return self.cancel_unobserved(release);
        }
        if let Some(r) = self.reservations.get(&release)
            && self.status == LedgerStatus::Paused
            && let Some(s) = self.slices.get(&r.slice)
        {
            let left = |cap: u32, spent: u64| (1u64 << cap) / spent;
            let charge = r
                .charge
                .factor()
                .min(left(self.cap, self.spent))
                .min(left(s.cap, s.spent))
                .max(1);
            if let Some(r) = self.reservations.get_mut(&release) {
                r.charge = Charge(charge);
            }
        }
        self.consume(release)
    }
    /// Resolve an abandoned reservation only after proving no observation was delivered.
    /// Restart alone never calls this. The release ID remains a tombstone and cannot be reused.
    pub fn cancel_unobserved(&mut self, release: ReleaseId) -> Result<()> {
        let mut r = self
            .reservations
            .remove(&release)
            .ok_or_else(|| Error::denied("no open reservation"))?;
        r.charge = Charge(1);
        self.consumed.insert(release, r);
        self.resume();
        Ok(())
    }
    pub fn transfer(
        &mut self,
        source: SliceId,
        owner: CustodianId,
        child: SliceId,
        recipient: CustodianId,
        bits: u32,
    ) -> Result<()> {
        self.ensure_active()?;
        if self.slices.contains_key(&child) {
            return Err(Error::denied("slice already exists"));
        }
        let s = self
            .slices
            .get(&source)
            .ok_or_else(|| Error::denied("unknown slice"))?;
        if s.owner != owner {
            return Err(Error::denied("slice owner"));
        }
        let new_cap = s
            .cap
            .checked_sub(bits)
            .ok_or_else(|| Error::from(Outcome::SecretBudgetExhausted))?;
        let reserved = product(
            self.reservations
                .values()
                .filter(|r| r.slice == source)
                .map(|r| r.charge.factor()),
        )?;
        fits(s.spent, reserved, 1, new_cap)
            .map_err(|_| Error::from(Outcome::SecretBudgetExhausted))?;
        if let Some(s) = self.slices.get_mut(&source) {
            s.cap = new_cap;
        }
        self.slices.insert(
            child,
            LeakSlice {
                owner: recipient,
                cap: bits,
                spent: 1,
                given: true,
            },
        );
        Ok(())
    }
    /// Pauses the lineage's charged releases until its open reservations have resolved and its
    /// slices fit the smaller cap. Both happen with the last of them, or here if none is open.
    pub fn lower_cap(&mut self, cap: u32) -> Result<()> {
        defaults::check_q_l(cap, Some(self.cap), self.h, self.margin)?;
        fits(self.spent, 1, 1, cap)?;
        if cap < self.cap {
            self.cap = cap;
            if self.status == LedgerStatus::Active {
                self.status = LedgerStatus::Paused;
            }
            self.resume();
        }
        Ok(())
    }
    /// R-CONT: no new budget, including after an upward entropy change.
    pub fn register_non_independent(&mut self, h: u32) -> Result<()> {
        if self.status == LedgerStatus::Frozen {
            return Err(Error::denied("lineage frozen"));
        }
        if h < self.margin || !entropy_covers(self.spent, h - self.margin) {
            return Err(Error::bound(Param::QL));
        }
        self.lower_entropy(h);
        self.resume();
        Ok(())
    }
    /// A corrected estimate can invalidate already published claims; it never erases spend.
    pub fn revise_entropy_down(&mut self, h: u32) -> Result<()> {
        if h > self.h {
            return Err(Error::denied("entropy revisions cannot raise H"));
        }
        self.lower_entropy(h);
        if h < self.margin || !entropy_covers(self.spent, h - self.margin) {
            if self.status != LedgerStatus::Frozen {
                self.status = LedgerStatus::Unavailable;
            }
            self.withdrawn = true;
        }
        self.resume();
        Ok(())
    }
    fn lower_entropy(&mut self, h: u32) {
        if h < self.h {
            self.h = h;
            self.cap = self.cap.min(defaults::l_cap(h, self.margin));
            if self.status == LedgerStatus::Active {
                self.status = LedgerStatus::Paused;
            }
        }
    }
    /// This custodian's `slice` takes at most `share` of a lowered cap that other custodians
    /// spend from ledgers of their own, and never less than it has spent.
    pub fn limit_slice(&mut self, slice: SliceId, share: u32) {
        if let Some(s) = self.slices.get_mut(&slice) {
            s.given = false;
            s.cap = s.cap.min(share.max(floor(s.spent)));
        }
        self.resume();
    }
    /// End a pause once nothing is reserved: the largest unspent slices shrink in the same
    /// transition until all of them fit the cap. What was relayed away stays counted in full. If
    /// that and what is spent already fill the cap, nothing is left and the pause stands.
    fn resume(&mut self) {
        if self.status != LedgerStatus::Paused || !self.reservations.is_empty() {
            return;
        }
        let fits = |level: &u32| {
            let total: u64 = self
                .slices
                .values()
                .map(|s| u64::from(s.at_level(*level)))
                .sum();
            total <= u64::from(self.cap)
        };
        let Some(level) = (0..=defaults::Q_L_CAP_BITS).rev().find(fits) else {
            return;
        };
        for s in self.slices.values_mut() {
            s.cap = s.at_level(level);
        }
        self.status = LedgerStatus::Active;
    }
    pub fn freeze(&mut self) -> Result<()> {
        if !self.reservations.is_empty() {
            return Err(Error::denied("resolve reservations before replacement"));
        }
        self.status = LedgerStatus::Frozen;
        Ok(())
    }
    pub fn require_veiled(&self) -> Result<()> {
        if self.tier() == Tier::L || self.cap == 0 {
            return Err(Outcome::SecretBudgetZeroVeiledRefused.into());
        }
        self.ensure_active()?;
        if self.spent == (1u64 << self.cap) {
            return Err(Outcome::SecretBudgetExhausted.into());
        }
        Ok(())
    }
    /// How many candidate comparisons N_try allows this lineage.
    pub fn candidate_limit(&self) -> u64 {
        self.n_try
    }
    /// A new ledger under the deployment's own N_try.
    pub(crate) fn with_candidate_limit(mut self, n: u64) -> Result<Self> {
        Param::NTry.check(defaults::Value::Count(n))?;
        self.n_try = n;
        Ok(self)
    }
    pub fn set_candidate_limit(&mut self, n: u64) -> Result<()> {
        Param::NTry.check(defaults::Value::Count(n))?;
        if n > self.n_try {
            return Err(Error::bound(Param::NTry));
        }
        self.n_try = n;
        Ok(())
    }
    /// Counts whole-value comparisons for a Tier-L lineage across rotations and relays. At most
    /// N_try are admitted in the lineage's lifetime. Each tests one candidate, so they recover the
    /// value with a chance of at most N_try · 2^−H (§7.11 Tier L; bounds table). The use path must
    /// independently debit the per-custodian rate.
    pub fn candidate_comparison(&mut self) -> Result<()> {
        self.ensure_active()?;
        if self.tier() != Tier::L {
            return Ok(());
        }
        if self.comparisons_ended || self.candidate_attempts >= self.n_try {
            return Err(Error::bound(Param::NTry));
        }
        self.candidate_attempts += 1;
        Ok(())
    }
    /// No further comparison of this Tier-L lineage shows a result: a comparison found the
    /// value, or a detected restore left the lineage's count unknown. Comparisons already
    /// admitted are released without being made, and none is admitted again.
    pub fn end_candidate_comparisons(&mut self) {
        self.comparisons_ended |= self.tier() == Tier::L;
    }
    /// Whether this Tier-L lineage's comparisons ended ([`Self::end_candidate_comparisons`]).
    pub fn candidate_comparisons_ended(&self) -> bool {
        self.tier() == Tier::L && self.comparisons_ended
    }
    pub fn candidate_recovery_probability(&self) -> f64 {
        (self.n_try as f64 * 2f64.powf(-(self.h as f64))).min(1.0)
    }
}
/// The fewest whole bits that cover what was spent.
fn floor(spent: u64) -> u32 {
    spent.next_power_of_two().trailing_zeros()
}
fn entropy_covers(factor: u64, bits: u32) -> bool {
    bits >= 64 || factor <= (1u64 << bits)
}
fn fits(spent: u64, reserved: u64, charge: u64, bits: u32) -> Result<()> {
    let cap = 1u128
        .checked_shl(bits)
        .ok_or_else(|| Error::bound(Param::QL))?;
    if (spent as u128)
        .checked_mul(reserved as u128)
        .and_then(|n| n.checked_mul(charge as u128))
        .is_none_or(|n| n > cap)
    {
        return Err(Error::bound(Param::QL));
    }
    Ok(())
}
fn product(mut values: impl Iterator<Item = u64>) -> Result<u64> {
    values.try_fold(1u64, |a, b| {
        a.checked_mul(b)
            .filter(|n| *n <= MAX_FACTOR)
            .ok_or_else(|| Error::bound(Param::QL))
    })
}

#[derive(Deserialize)]
struct RawLeakageLedger {
    id: LineageId,
    h: u32,
    margin: u32,
    cap: u32,
    spent: u64,
    status: LedgerStatus,
    withdrawn: bool,
    slices: BTreeMap<SliceId, LeakSlice>,
    reservations: BTreeMap<ReleaseId, Reservation>,
    consumed: BTreeMap<ReleaseId, Reservation>,
    candidate_attempts: u64,
    n_try: u64,
    /// Absent in a ledger of before, which recorded the end as `n_try` attempts.
    #[serde(default)]
    comparisons_ended: bool,
}

impl TryFrom<RawLeakageLedger> for LeakageLedger {
    type Error = Error;
    fn try_from(r: RawLeakageLedger) -> Result<Self> {
        let l = Self {
            id: r.id,
            h: r.h,
            margin: r.margin,
            cap: r.cap,
            spent: r.spent,
            status: r.status,
            withdrawn: r.withdrawn,
            slices: r.slices,
            reservations: r.reservations,
            consumed: r.consumed,
            candidate_attempts: r.candidate_attempts,
            n_try: r.n_try,
            comparisons_ended: r.comparisons_ended,
        };
        Param::ResidualSecurityMargin.check(defaults::Value::Bits(l.margin))?;
        defaults::check_q_l(l.cap, None, l.h, l.margin)?;
        Param::NTry.check(defaults::Value::Count(l.n_try))?;
        Param::NTry.check(defaults::Value::Count(l.candidate_attempts))?;
        if !(1..=MAX_FACTOR).contains(&l.spent)
            || l.slices
                .values()
                .any(|s| s.cap > 48 || !(1..=MAX_FACTOR).contains(&s.spent))
        {
            return Err(Error::malformed("invalid ledger snapshot"));
        }
        if l.slices
            .values()
            .try_fold(0u32, |a, s| a.checked_add(s.cap))
            .is_none_or(|n| n > 48)
            || product(l.consumed.values().map(|r| r.charge.factor()))? != l.spent
            || product(l.slices.values().map(|s| s.spent))? != l.spent
        {
            return Err(Error::malformed("inconsistent ledger totals"));
        }
        for (id, r) in &l.reservations {
            if l.consumed.contains_key(id) || !l.slices.contains_key(&r.slice) {
                return Err(Error::malformed("invalid reservation snapshot"));
            }
        }
        if l.consumed
            .values()
            .any(|r| !l.slices.contains_key(&r.slice))
        {
            return Err(Error::malformed("orphaned consumption"));
        }
        for (id, s) in &l.slices {
            if product(
                l.consumed
                    .values()
                    .filter(|r| r.slice == *id)
                    .map(|r| r.charge.factor()),
            )? != s.spent
            {
                return Err(Error::malformed("inconsistent slice spend"));
            }
            fits(
                s.spent,
                product(
                    l.reservations
                        .values()
                        .filter(|r| r.slice == *id)
                        .map(|r| r.charge.factor()),
                )?,
                1,
                48,
            )?;
        }
        fits(l.spent, l.reserved_factor(), 1, 48)?;
        if l.withdrawn && !matches!(l.status, LedgerStatus::Unavailable | LedgerStatus::Frozen) {
            return Err(Error::malformed("withdrawn guarantee revived"));
        }
        if l.status == LedgerStatus::Unavailable && !l.withdrawn {
            return Err(Error::malformed("inconsistent guarantee"));
        }
        if l.status == LedgerStatus::Active {
            fits(l.spent, l.reserved_factor(), 1, l.cap)?;
            for (id, s) in &l.slices {
                fits(
                    s.spent,
                    product(
                        l.reservations
                            .values()
                            .filter(|r| r.slice == *id)
                            .map(|r| r.charge.factor()),
                    )?,
                    1,
                    s.cap,
                )?;
            }
        }
        Ok(l)
    }
}
