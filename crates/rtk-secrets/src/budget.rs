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
impl BudgetMode {
    /// Whether a secret under this budget may be backed up (§7.11 "Backups"): a partitioned
    /// slice never is, so a restore cannot re-spend its uses.
    pub fn backed_up(self) -> bool {
        self != BudgetMode::Partitioned
    }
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
    /// Whether use counts carry over from the previous generation (§7.11: "use counts do not
    /// carry over unless the new policy says so"). It is part of the signed policy digest, so
    /// only the creator decides it. `None` resets the count. `Some(basis)` carries it and names,
    /// for every slice of a partitioned budget, the spend (uses plus relayed allowance) the new
    /// count accounts for; an uncounted carry names none. Sequenced counts never carry.
    #[serde(
        serialize_with = "serialize_carry",
        deserialize_with = "deserialize_carry"
    )]
    pub carry: Option<BTreeMap<SliceId, u64>>,
    /// What was added to a carried count, once anything was.
    pub grown: Option<Growth>,
}

/// The uses added to a carried count (§7.11 zero-trust table: "two-signer for large use-count
/// top-ups"). A top-up is large where it brings what was added since the last addition two people or
/// controllers signed above the number of uses the secret was first given.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Growth {
    /// The number of uses the secret was first given.
    pub first: u64,
    /// The uses added on one signature since the last addition that had two.
    pub alone: u64,
    /// The uses this generation adds, where they need a second signature. Otherwise zero.
    pub seconded: u64,
}
// JSON object keys cannot be byte arrays. Render ordered pairs for
// confirmation and explanation while preserving the signed RCE map.
fn serialize_carry<S: serde::Serializer>(
    carry: &Option<BTreeMap<SliceId, u64>>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
        carry
            .as_ref()
            .map(|m| m.iter().collect::<Vec<_>>())
            .serialize(serializer)
    } else {
        carry.serialize(serializer)
    }
}

fn deserialize_carry<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<BTreeMap<SliceId, u64>>, D::Error> {
    if !deserializer.is_human_readable() {
        return Deserialize::deserialize(deserializer);
    }
    Option::<Vec<(SliceId, u64)>>::deserialize(deserializer)?
        .map(|pairs| {
            let len = pairs.len();
            let map: BTreeMap<_, _> = pairs.into_iter().collect();
            if map.len() != len {
                return Err(serde::de::Error::custom("duplicate carry slice"));
            }
            Ok(map)
        })
        .transpose()
}

impl BudgetPolicy {
    /// What `added` more uses make of the growth of this count.
    pub fn grow(&self, added: u64) -> Result<Option<Growth>> {
        let first = self.count.ok_or_else(|| Error::policy("count required"))?;
        let before = self.grown.unwrap_or(Growth {
            first,
            alone: 0,
            seconded: 0,
        });
        if added == 0 {
            return Ok(self.grown.map(|_| Growth {
                seconded: 0,
                ..before
            }));
        }
        let alone = before
            .alone
            .checked_add(added)
            .ok_or_else(|| Error::policy("added uses overflow"))?;
        Ok(Some(if alone > before.first {
            Growth {
                first: before.first,
                alone: 0,
                seconded: added,
            }
        } else {
            Growth {
                first: before.first,
                alone,
                seconded: 0,
            }
        }))
    }
    /// Whether this budget says of itself what it adds to `before`, the one of the generation
    /// right before it. A policy that hides a large top-up is none its creator's endpoint signs.
    pub fn follows(&self, before: &Self) -> Result<()> {
        if self.carry.is_none() || self.mode != BudgetMode::Partitioned {
            return Ok(());
        }
        let added = match (self.count, before.count) {
            (Some(now), Some(then)) => now.saturating_sub(then),
            _ => return Err(Error::policy("count required")),
        };
        if self.grown != before.grow(added)? {
            return Err(Error::policy("the policy does not state the uses it adds"));
        }
        Ok(())
    }
    pub fn validate(&self, custodians: &BTreeSet<CustodianId>) -> Result<()> {
        if custodians.is_empty() {
            return Err(Error::policy("no recipient custodians"));
        }
        if self.grown.is_some_and(|grown| {
            self.carry.is_none()
                || self.mode != BudgetMode::Partitioned
                || grown.alone > grown.first
                || grown.seconded != 0 && grown.alone != 0
        }) {
            return Err(Error::policy("added uses without a carried count"));
        }
        match self.mode {
            BudgetMode::None
                if self.count.is_none()
                    && self.slices.is_empty()
                    && self.carry.as_ref().is_none_or(BTreeMap::is_empty) =>
            {
                Ok(())
            }
            BudgetMode::Sequenced
                if self.count.is_some() && self.slices.is_empty() && self.carry.is_none() =>
            {
                Ok(())
            }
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
                    // A carried slice's lifetime is its new size, or its recorded spend if
                    // that is larger: the signed count must cover both, in every custodian.
                    let lifetime = match &self.carry {
                        Some(basis) => {
                            slice.size.max(*basis.get(&slice.id).ok_or_else(|| {
                                Error::policy("carry basis must name every slice")
                            })?)
                        }
                        None => slice.size,
                    };
                    total = total
                        .checked_add(lifetime)
                        .ok_or_else(|| Error::policy("slice sum overflow"))?;
                }
                if self
                    .carry
                    .as_ref()
                    .is_some_and(|basis| basis.keys().any(|id| !ids.contains(id)))
                {
                    return Err(Error::policy("carry basis names an unknown slice"));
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
    /// Allowance committed to children is unavailable to this slice after rotation.
    transferred: u64,
    /// Exported or restored slices cannot regain allowance through count carry.
    discarded: bool,
}
impl CountSlice {
    fn committed(&self) -> u64 {
        self.next_ordinal
            .saturating_sub(1)
            .saturating_add(self.transferred)
    }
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
                            transferred: 0,
                            discarded: false,
                        },
                    )
                })
                .collect(),
            recipients,
        })
    }
    /// Apply the new signed limits while carrying usage, transfer debits and ordinals.
    /// Changing slice identities or owners requires an explicit count reset.
    ///
    /// Each slice keeps its new size minus its recorded spend, and a slice whose recorded
    /// spend exceeds both its new size and its signed basis refuses the carry: the creator
    /// signed against less spending than happened. Validation makes the signed count cover
    /// every slice's larger of size and basis, so when every custodian accepts, lifetime uses
    /// stay within the signed count even though each custodian knows only its own spending.
    pub(crate) fn carry_into(
        &self,
        policy: &BudgetPolicy,
        recipients: BTreeSet<CustodianId>,
    ) -> Result<Self> {
        let basis = policy
            .carry
            .as_ref()
            .ok_or_else(|| Error::policy("the signed policy does not carry counts"))?;
        if self.mode != policy.mode || self.mode == BudgetMode::Sequenced {
            return Err(Error::policy(
                "count carry requires the same local budget mode",
            ));
        }
        let mut next = Self::new(policy, recipients)?;
        for (id, slice) in &mut next.slices {
            let old = self
                .slices
                .get(id)
                .filter(|old| old.owner == slice.owner)
                .ok_or_else(|| Error::policy("count carry changes slice identity or owner"))?;
            let signed = basis.get(id).copied().unwrap_or(0);
            if old.committed() > slice.remaining.max(signed) {
                return Err(Error::policy(
                    "recorded spend exceeds the signed carry basis",
                ));
            }
            slice.remaining = if old.discarded {
                0
            } else {
                slice.remaining.saturating_sub(old.committed())
            };
            slice.next_ordinal = old.next_ordinal;
            slice.transferred = old.transferred;
            slice.discarded = old.discarded;
        }
        for (id, old) in &self.slices {
            if !next.slices.contains_key(id) {
                if !old.discarded || old.committed() != 0 {
                    return Err(Error::policy("count carry drops a slice"));
                }
                // Keep tombstones even when the new policy does not name them.
                next.slices.insert(*id, old.clone());
            }
        }
        Ok(next)
    }
    pub fn mode(&self) -> BudgetMode {
        self.mode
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
            BudgetMode::Sequenced => None,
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
            BudgetMode::Sequenced => None,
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
        let transferred = s
            .transferred
            .checked_add(child.size)
            .ok_or_else(|| Error::denied("transferred count overflow"))?;
        s.remaining -= child.size;
        s.transferred = transferred;
        self.recipients.insert(child.custodian);
        self.slices.insert(
            child.id,
            CountSlice {
                owner: child.custodian,
                remaining: child.size,
                next_ordinal: 1,
                transferred: 0,
                discarded: false,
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
        s.discarded = true;
        Ok(())
    }
    /// Restoration destroys local slices; sequenced state lives at the register, not here.
    pub fn discard_restored_slices(&mut self, custodian: CustodianId) {
        for s in self.slices.values_mut().filter(|s| s.owner == custodian) {
            s.remaining = 0;
            s.discarded = true;
        }
    }
    pub fn backup_allowed(&self) -> bool {
        self.mode.backed_up()
    }
}

/// The single authoritative spend register in the creating space. It is never restored
/// from a recipient custodian snapshot. Persist each successful CAS before handing its
/// won reservation to `UseState::admit` or `relay`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SpendRegister {
    policy: [u8; 32],
    count: u64,
    next_slot: u64,
    seq: Option<Seq>,
    recipients: BTreeSet<CustodianId>,
}
impl SpendRegister {
    pub fn new(policy: &crate::policy::UsePolicy) -> Result<Self> {
        let recipients = policy.recipients.iter().map(|r| r.custodian).collect();
        policy.budget.validate(&recipients)?;
        if policy.budget.mode != BudgetMode::Sequenced {
            return Err(Error::policy("spend register needs sequenced policy"));
        }
        Ok(Self {
            policy: policy.digest()?,
            count: policy
                .budget
                .count
                .ok_or_else(|| Error::policy("count required"))?,
            next_slot: 0,
            seq: None,
            recipients,
        })
    }
    pub fn remaining(&self) -> u64 {
        self.count.saturating_sub(self.next_slot)
    }
    pub fn sequence(&self) -> Option<Seq> {
        self.seq
    }
    pub fn next_slot(&self) -> u64 {
        self.next_slot
    }
    /// The spend-register's conditional write. Run at its single sequenced authority,
    /// only after `admit` or `relay` with no winner returns `secret-budget-unreachable`.
    /// Every other preflight refusal stops before this write; successful writes spend
    /// the allowance even if a later change prevents the custodian from using it.
    pub fn reserve(
        &mut self,
        custodian: CustodianId,
        command: [u8; 32],
        expected: Option<Seq>,
        at: Seq,
        uses: u64,
        reachable: bool,
    ) -> Result<WonReservation> {
        if !reachable {
            return Err(Outcome::SecretBudgetUnreachable.into());
        }
        if !self.recipients.contains(&custodian) || uses == 0 {
            return Err(Error::denied("invalid register reservation"));
        }
        if self.seq != expected || self.seq.is_some_and(|s| at <= s) {
            return Err(Outcome::CasConflict.into());
        }
        let end = self
            .next_slot
            .checked_add(uses)
            .filter(|n| *n <= self.count)
            .ok_or_else(|| Error::from(Outcome::SecretBudgetExhausted))?;
        let stamp = SpendStamp::Sequenced {
            slot: self.next_slot,
            seq: at,
            uses,
        };
        self.next_slot = end;
        self.seq = Some(at);
        Ok(WonReservation {
            policy: self.policy,
            custodian,
            command,
            stamp,
        })
    }
}

/// An authenticated register decision, bound to the policy, custodian and exact use or
/// child-policy digest. Drivers deserialize only after verifying the sequenced winning write.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WonReservation {
    policy: [u8; 32],
    custodian: CustodianId,
    command: [u8; 32],
    stamp: SpendStamp,
}
impl WonReservation {
    pub fn stamp(&self) -> SpendStamp {
        self.stamp
    }
    pub(crate) fn validate(
        &self,
        policy: &crate::policy::UsePolicy,
        custodian: CustodianId,
        command: [u8; 32],
        uses: u64,
    ) -> Result<SpendStamp> {
        if self.policy != policy.digest()?
            || self.custodian != custodian
            || self.command != command
            || !matches!(self.stamp, SpendStamp::Sequenced { uses: n, .. } if n == uses && n > 0)
        {
            return Err(Error::denied("winning reservation binding"));
        }
        Ok(self.stamp)
    }
}

/// Bind E1 to its exact passport; bind E2/E3 to the immutable effect command, so a fresh
/// passport for the same journaled effect (its retry, or the use after its reservation) names
/// the same register command and cannot consume another use count.
pub fn use_count_command(request: &rtk_proto::UseRequest) -> Result<[u8; 32]> {
    let digest = match request.effect {
        rtk_proto::UseEffect::Internal => {
            rtk_proto::tagged_digest("ratatoskr.secret.count-use", request)
        }
        rtk_proto::UseEffect::Journaled { class, ext_key, .. } => rtk_proto::tagged_digest(
            "ratatoskr.secret.count-effect/1",
            &(
                request.handle,
                &request.use_name,
                &request.parameters,
                request.space,
                request.request_id,
                class,
                ext_key,
                &request.clause,
            ),
        ),
    };
    digest.map_err(|_| Error::malformed("count request"))
}

/// [`use_count_command`] at a custodian's restoration `epoch`: 0 until it detects a restoration,
/// then its key store's counter at the latest one (§7.11 `sequenced`: the register, not the
/// custodian's state, is the authority). A winner proved before a restoration may already have
/// been used, its consumption lost with the restored state; no command of a later epoch matches
/// it, so every execution after the restoration spends new allowance.
pub fn epoch_count_command(request: &rtk_proto::UseRequest, epoch: u64) -> Result<[u8; 32]> {
    let command = use_count_command(request)?;
    if epoch == 0 {
        return Ok(command);
    }
    rtk_proto::tagged_digest("ratatoskr.secret.count-epoch/1", &(epoch, command))
        .map_err(|_| Error::malformed("count request"))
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
    /// The most uses `custodians` together allow in the longest of the windows of `clauses`: the
    /// sum of their rates (§7.11), because each custodian counts its own. `None` where one clause
    /// has no rate, for then nothing bounds the sum.
    pub fn total(
        clauses: impl IntoIterator<Item = Option<Self>>,
        custodians: usize,
    ) -> Result<Option<Self>> {
        let Some(clauses) = clauses.into_iter().collect::<Option<Vec<_>>>() else {
            return Ok(None);
        };
        let Some(per) = clauses.iter().map(|rate| rate.per).max() else {
            return Ok(None);
        };
        let mut count = 0u64;
        for rate in clauses {
            rate.validate()?;
            // Every window that a stretch of `per` touches can be used up within it.
            let windows = per.as_millis().div_ceil(rate.per.as_millis());
            count = rate
                .count
                .checked_mul(windows)
                .and_then(|uses| count.checked_add(uses))
                .ok_or_else(|| Error::policy("aggregate rate overflow"))?;
        }
        Self { count, per }.aggregate(custodians).map(Some)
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
        // Two uses at the same time may come here in the other order. An earlier one counts as the
        // latest known: it leaves the window later for that, so nothing is allowed more often.
        let now = self.last.map_or(now, |last| now.max(last));
        while self
            .uses
            .front()
            .is_some_and(|t| now.saturating_since(*t) >= rate.per)
        {
            self.uses.pop_front();
        }
        if self.uses.len() as u64 >= rate.count {
            return Err(Error::new(
                Outcome::SecretUseDenied {
                    reason: Some(rtk_types::SecretUseDeniedReason::RateLimit),
                },
                "per-custodian rate exhausted",
            ));
        }
        self.uses.push_back(now);
        self.last = Some(now);
        Ok(())
    }
}

pub fn check_freshness(as_of: Timestamp, now: Timestamp, freshness: DurationMs) -> Result<()> {
    Param::RevocationFeedFreshness.check(defaults::Value::Duration(freshness))?;
    if !as_of.is_fresh(now, freshness) {
        return Err(Outcome::PolicyInputStale.into());
    }
    Ok(())
}
