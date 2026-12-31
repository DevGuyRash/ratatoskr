//! MRA-2 field comparison and reviewed reflection escalation. Response bytes are borrowed
//! only for comparison/shape validation; decisions contain field names, never values.
use crate::ledger::{Charge, LeakageLedger};
use crate::{CustodianId, Error, ReleaseId, Result, SliceId};
use rtk_types::{LineageId, Outcome, PrincipalId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwinMetadata {
    pub primary: LineageId,
    pub twin: LineageId,
    pub twin_version: crate::VersionId,
    pub same_principal: bool,
    pub same_issuer_scope: bool,
    pub distinct_fingerprints: bool,
    pub independent_minting: bool,
}
impl TwinMetadata {
    pub fn validate(&self) -> Result<()> {
        if self.primary == self.twin || !self.distinct_fingerprints {
            return Err(Outcome::TwinNotDistinct.into());
        }
        if !self.same_principal || !self.same_issuer_scope || !self.independent_minting {
            return Err(Outcome::TwinNotIndependent.into());
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CollisionBound {
    NearUniform { bits: u32 },
    Probability { numerator: u64, denominator: u64 },
}
impl CollisionBound {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::NearUniform { bits } if *bits <= 4096 => Ok(()),
            Self::Probability {
                numerator,
                denominator,
            } if *denominator > 0 && *numerator > 0 && numerator <= denominator => Ok(()),
            _ => Err(Error::policy("invalid collision bound")),
        }
    }
    pub fn probability(&self) -> f64 {
        match self {
            Self::NearUniform { bits } => 2f64.powf(-(*bits as f64)),
            Self::Probability {
                numerator,
                denominator,
            } => *numerator as f64 / *denominator as f64,
        }
    }
    /// Exact collision probability from a complete reduced-space projection histogram.
    pub fn histogram(counts: &[u32]) -> Result<Self> {
        let total = counts
            .iter()
            .try_fold(0u64, |a, n| a.checked_add(*n as u64))
            .ok_or_else(|| Error::malformed("histogram overflow"))?;
        let denominator = total
            .checked_mul(total)
            .filter(|n| *n > 0)
            .ok_or_else(|| Error::malformed("histogram size"))?;
        let numerator = counts
            .iter()
            .try_fold(0u64, |a, n| a.checked_add((*n as u64) * (*n as u64)))
            .ok_or_else(|| Error::malformed("histogram overflow"))?;
        Ok(Self::Probability {
            numerator,
            denominator,
        })
    }
    pub fn successive(&self, releases: u32) -> f64 {
        self.probability().powf(releases as f64)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdentifierScheme {
    MonotonicInteger {
        maximum: u64,
    },
    Enumeration(BTreeSet<Vec<u8>>),
    Timestamp {
        minimum: u64,
        maximum: u64,
    },
    UuidV4,
    /// The sidecar independently recomputes this identifier from public inputs. The expected
    /// bytes are an input to comparison, never asserted by the destination.
    Recomputed,
}
impl IdentifierScheme {
    fn conforms(&self, value: &[u8], expected: Option<&[u8]>) -> bool {
        match self {
            Self::Enumeration(set) => set.contains(value),
            Self::Recomputed => expected == Some(value),
            Self::MonotonicInteger { maximum }
            | Self::Timestamp {
                minimum: 0,
                maximum,
            } => decimal(value).is_some_and(|n| n <= *maximum),
            Self::Timestamp { minimum, maximum } => {
                decimal(value).is_some_and(|n| n >= *minimum && n <= *maximum)
            }
            Self::UuidV4 => {
                value.len() == 36
                    && value.iter().enumerate().all(|(i, b)| {
                        if [8, 13, 18, 23].contains(&i) {
                            *b == b'-'
                        } else {
                            b.is_ascii_hexdigit()
                        }
                    })
                    && value.get(14) == Some(&b'4')
                    && value
                        .get(19)
                        .is_some_and(|b| matches!(b, b'8' | b'9' | b'a' | b'b' | b'A' | b'B'))
            }
        }
    }
}
fn decimal(value: &[u8]) -> Option<u64> {
    if value.is_empty() || value.len() > 20 || value.len() > 1 && value.first() == Some(&b'0') {
        return None;
    }
    value.iter().try_fold(0u64, |a, b| {
        if b.is_ascii_digit() {
            a.checked_mul(10)?.checked_add((b - b'0') as u64)
        } else {
            None
        }
    })
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FieldRule {
    Compared {
        bound: CollisionBound,
    },
    Volatile,
    TwinVariant,
    SecretDerived,
    Identifier {
        scheme: IdentifierScheme,
        capacity: Charge,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionSchema {
    pub fields: BTreeMap<String, FieldRule>,
    pub max_field_bytes: usize,
}
impl ProjectionSchema {
    pub fn validate(&self) -> Result<()> {
        if self.fields.is_empty() || self.max_field_bytes == 0 || self.max_field_bytes > 64 * 1024 {
            return Err(Error::policy("invalid projection bounds"));
        }
        for rule in self.fields.values() {
            if let FieldRule::Compared { bound } = rule {
                bound.validate()?;
            }
        }
        Ok(())
    }
    /// Display only. A biased field can never acquire the near-uniform headline.
    pub fn worst_bound(&self) -> Option<CollisionBound> {
        self.fields
            .values()
            .filter_map(|r| {
                if let FieldRule::Compared { bound } = r {
                    Some(bound)
                } else {
                    None
                }
            })
            .max_by(|a, b| a.probability().total_cmp(&b.probability()))
            .cloned()
    }
}
pub struct Projection<'a> {
    pub fields: BTreeMap<String, &'a [u8]>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TwinDecision {
    Release {
        fields: BTreeSet<String>,
        identifier_charge: Charge,
    },
    Reissue,
    Quarantined {
        event: ReflectionEvent,
        rotate_at_source: bool,
        adapter_review: bool,
    },
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ReflectionBook {
    suspicions: BTreeMap<(String, String), BTreeSet<PrincipalId>>,
    quarantined: BTreeSet<String>,
    dropped: BTreeMap<String, BTreeSet<String>>,
}
/// What the comparison of a suspect field across independent principals, or a rotation of the value
/// alone, showed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Baseline {
    RecurringPerKeyAlphabet,
    Undetermined,
    ValueRotationChanged,
    ValueRotationUnchanged,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Escalation {
    BenignDrop,
    HumanReviewAlarm,
    AdapterQuarantined,
}
impl ReflectionBook {
    pub fn is_quarantined(&self, adapter: &str) -> bool {
        self.quarantined.contains(adapter)
    }
    pub fn record_suspected(&mut self, adapter: &str, field: &str, principal: PrincipalId) {
        self.suspicions
            .entry((adapter.into(), field.into()))
            .or_default()
            .insert(principal);
    }
    /// Human reviewed evidence from independent principals, never an automatic response to
    /// divergence or a primary/twin swap. A definitive same-identity rotation discriminates.
    pub fn review(
        &mut self,
        adapter: &str,
        field: &str,
        baseline: Baseline,
        human_reviewed: bool,
        independent_principals: &BTreeSet<PrincipalId>,
    ) -> Escalation {
        let reproduced = self
            .suspicions
            .get(&(adapter.into(), field.into()))
            .is_some_and(|s| s.intersection(independent_principals).count() >= 2);
        if !human_reviewed || !reproduced {
            return Escalation::HumanReviewAlarm;
        }
        match baseline {
            Baseline::RecurringPerKeyAlphabet | Baseline::ValueRotationUnchanged => {
                self.dropped
                    .entry(adapter.into())
                    .or_default()
                    .insert(field.into());
                Escalation::BenignDrop
            }
            Baseline::ValueRotationChanged => {
                self.quarantined.insert(adapter.into());
                Escalation::AdapterQuarantined
            }
            Baseline::Undetermined => Escalation::HumanReviewAlarm,
        }
    }
    /// The suspected fields no person has judged yet, with the number of principals each differed
    /// for.
    pub fn unjudged(&self) -> Vec<(String, String, usize)> {
        self.suspicions
            .iter()
            .filter(|((adapter, field), _)| {
                !self.is_quarantined(adapter) && !self.field_dropped(adapter, field)
            })
            .map(|((adapter, field), principals)| {
                (adapter.clone(), field.clone(), principals.len())
            })
            .collect()
    }
    /// The fields a review dropped for every use of `adapter`.
    pub fn dropped(&self, adapter: &str) -> impl Iterator<Item = &String> {
        self.dropped.get(adapter).into_iter().flatten()
    }
    pub fn field_dropped(&self, adapter: &str, field: &str) -> bool {
        self.dropped.get(adapter).is_some_and(|f| f.contains(field))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TwinGate {
    pair: TwinMetadata,
    adapter: String,
    operation: String,
    principal: PrincipalId,
    schema: ProjectionSchema,
    /// Only a completed match resets the reissue limit (§7.11), even across recovery.
    reissued: bool,
    quarantined: bool,
    dropped: BTreeSet<String>,
    pending: Option<(ReleaseId, Charge)>,
    completed: BTreeSet<ReleaseId>,
}
pub struct TwinCharge {
    pub release: ReleaseId,
    pub primary_slice: SliceId,
    pub twin_slice: SliceId,
    pub custodian: CustodianId,
}
impl TwinGate {
    pub fn arm(
        pair: TwinMetadata,
        adapter: String,
        operation: String,
        principal: PrincipalId,
        schema: ProjectionSchema,
    ) -> Result<Self> {
        pair.validate()?;
        schema.validate()?;
        if !schema
            .fields
            .values()
            .any(|r| matches!(r, FieldRule::Compared { .. }))
        {
            return Err(Error::policy("twin gate needs compared fields"));
        }
        Ok(Self {
            pair,
            adapter,
            operation,
            principal,
            schema,
            reissued: false,
            quarantined: false,
            dropped: BTreeSet::new(),
            pending: None,
            completed: BTreeSet::new(),
        })
    }
    pub fn matches(
        &self,
        clause: &crate::policy::UseClause,
        primary: LineageId,
        owner: PrincipalId,
    ) -> bool {
        self.pair.primary == primary
            && clause.twin == Some(self.pair.twin_version)
            && self.principal == owner
            && matches!(&clause.form, crate::policy::UseForm::Bound { adapter, operation, .. } if *adapter == self.adapter && *operation == self.operation)
    }
    pub fn worst_bound(&self) -> Option<CollisionBound> {
        self.schema.worst_bound()
    }
    /// Replay records retained across completed calls, including recovered attempts.
    pub fn completed_releases(&self) -> usize {
        self.completed.len()
    }

    /// A prepared call must settle on these exact lineages before a rotation.
    pub fn pending(&self) -> bool {
        self.pending.is_some()
    }

    pub fn fallback(&self) -> bool {
        self.quarantined
    }
    /// Fields dropped for this secret by a persistent mismatch. They are never released again,
    /// including by the MRA-3 fallback the quarantine leaves the operation at.
    pub fn dropped(&self) -> &BTreeSet<String> {
        &self.dropped
    }
    /// Whether a persistent mismatch left no compared field to read. Whether such a read succeeds
    /// would be all that it still tells, and that may be what differed.
    pub fn nothing_left(&self) -> bool {
        self.quarantined && self.compared().is_subset(&self.dropped)
    }
    fn compared(&self) -> BTreeSet<String> {
        self.schema
            .fields
            .iter()
            .filter(|(_, rule)| matches!(rule, FieldRule::Compared { .. }))
            .map(|(name, _)| name.clone())
            .collect()
    }
    /// Reserve the worst declared identifier capacity and the one-bit mismatch alarm
    /// before either request. A match refunds the unobserved alarm; a mismatch refunds
    /// identifiers that never leave the custodian. Persist this before issuing the pair.
    pub fn prepare(
        &mut self,
        charge: &TwinCharge,
        ledgers: &mut BTreeMap<LineageId, LeakageLedger>,
    ) -> Result<()> {
        if self.quarantined || self.pending.is_some() || self.completed.contains(&charge.release) {
            return Err(Error::denied(
                "twin operation unavailable or release reused",
            ));
        }
        let mut capacity = Charge::bits(0)?;
        for rule in self.schema.fields.values() {
            if let FieldRule::Identifier { capacity: c, .. } = rule {
                capacity = capacity.combine(*c)?;
            }
        }
        let mut next = ledgers.clone();
        for (id, slice) in [
            (self.pair.primary, charge.primary_slice),
            (self.pair.twin, charge.twin_slice),
        ] {
            let l = next
                .get_mut(&id)
                .ok_or_else(|| Error::denied("missing twin lineage"))?;
            if !l.reserve(
                alarm_id(charge.release),
                slice,
                charge.custodian,
                Charge::bits(1)?,
            )? {
                return Err(Error::denied("twin alarm identity reused"));
            }
        }
        if capacity.factor() > 1
            && !next
                .get_mut(&self.pair.primary)
                .ok_or_else(|| Error::denied("missing primary"))?
                .reserve(
                    charge.release,
                    charge.primary_slice,
                    charge.custodian,
                    capacity,
                )?
        {
            return Err(Error::denied("identifier release reused"));
        }
        *ledgers = next;
        self.pending = Some((charge.release, capacity));
        Ok(())
    }
    /// Resolve a prepared call only after proving no projection or alarm was delivered.
    /// Restart alone never refunds it: restore this gate and resume `compare`, or retain
    /// the reservation until that proof exists. The call ID remains unusable forever.
    pub fn abort_unobserved(
        &mut self,
        ledgers: &mut BTreeMap<LineageId, LeakageLedger>,
    ) -> Result<()> {
        let (release, capacity) = self
            .pending
            .ok_or_else(|| Error::denied("no pending twin call"))?;
        let mut next = ledgers.clone();
        for id in [self.pair.primary, self.pair.twin] {
            next.get_mut(&id)
                .ok_or_else(|| Error::denied("missing twin lineage"))?
                .cancel_unobserved(alarm_id(release))?;
        }
        if capacity.factor() > 1 {
            next.get_mut(&self.pair.primary)
                .ok_or_else(|| Error::denied("missing primary lineage"))?
                .cancel_unobserved(release)?;
        }
        *ledgers = next;
        self.pending = None;
        self.completed.insert(release);
        Ok(())
    }
    /// Recover an interrupted call with no proof of non-observation. Retain every
    /// charge, tombstone the release, and permit a fresh call. Never recompute it.
    pub fn recover_pending(
        &mut self,
        ledgers: &mut BTreeMap<LineageId, LeakageLedger>,
    ) -> Result<bool> {
        let Some((release, capacity)) = self.pending else {
            return Ok(false);
        };
        let mut next = ledgers.clone();
        for id in [self.pair.primary, self.pair.twin] {
            next.get_mut(&id)
                .ok_or_else(|| Error::denied("missing twin lineage"))?
                .settle(alarm_id(release))?;
        }
        if capacity.factor() > 1 {
            next.get_mut(&self.pair.primary)
                .ok_or_else(|| Error::denied("missing primary"))?
                .settle(release)?;
        }
        *ledgers = next;
        self.pending = None;
        self.completed.insert(release);
        Ok(true)
    }
    /// The driver runs both requests concurrently, in injected random order on independent
    /// connections. Call only after reserving any declared identifier capacity; a successful
    /// comparison is a release decision, not an I/O or durability acknowledgment.
    pub fn compare(
        &mut self,
        primary: &Projection<'_>,
        twin: &Projection<'_>,
        recomputed: &BTreeMap<String, Vec<u8>>,
        charge: &TwinCharge,
        ledgers: &mut BTreeMap<LineageId, LeakageLedger>,
        reflection: &mut ReflectionBook,
    ) -> Result<TwinDecision> {
        let Some(capacity) = self.prepared(charge, reflection)? else {
            return Ok(QUARANTINED);
        };
        let mut fields = BTreeSet::new();
        let mut mismatched = BTreeSet::new();
        for (name, rule) in &self.schema.fields {
            if self.dropped.contains(name)
                || reflection.field_dropped(&self.adapter, name)
                || matches!(
                    rule,
                    FieldRule::Volatile | FieldRule::TwinVariant | FieldRule::SecretDerived
                )
            {
                continue;
            }
            let Some(a) = primary.fields.get(name).copied() else {
                return Err(Error::denied("projection schema mismatch"));
            };
            let Some(b) = twin.fields.get(name).copied() else {
                return Err(Error::denied("projection schema mismatch"));
            };
            let long = |value: &[u8]| value.len() > self.schema.max_field_bytes;
            match (long(a), long(b)) {
                (false, false) => {}
                (true, true) => return Err(Error::denied("projection schema mismatch")),
                // Only one of the two answers is refused.
                _ => {
                    return self.mismatch(self.compared(), capacity, charge, ledgers, reflection);
                }
            }
            match rule {
                FieldRule::Compared { .. } => {
                    if a == b {
                        fields.insert(name.clone());
                    } else {
                        mismatched.insert(name.clone());
                    }
                }
                FieldRule::Identifier { scheme, .. }
                    if scheme.conforms(a, recomputed.get(name).map(Vec::as_slice)) =>
                {
                    fields.insert(name.clone());
                }
                _ => {}
            }
        }
        if mismatched.is_empty() {
            let mut next = ledgers.clone();
            if capacity.factor() > 1 {
                next.get_mut(&self.pair.primary)
                    .ok_or_else(|| Error::denied("missing primary"))?
                    .consume(charge.release)?;
            }
            for id in [self.pair.primary, self.pair.twin] {
                next.get_mut(&id)
                    .ok_or_else(|| Error::denied("missing twin"))?
                    .cancel_unobserved(alarm_id(charge.release))?;
            }
            *ledgers = next;
            self.pending = None;
            self.completed.insert(charge.release);
            self.reissued = false;
            return Ok(TwinDecision::Release {
                fields,
                identifier_charge: capacity,
            });
        }
        self.mismatch(mismatched, capacity, charge, ledgers, reflection)
    }
    /// The destination answered both requests and the adapter refused exactly one of the answers.
    /// That is a mismatch like any other. Which field it was is unknown, so no compared field is
    /// released any more once it persists.
    pub fn one_refused(
        &mut self,
        charge: &TwinCharge,
        ledgers: &mut BTreeMap<LineageId, LeakageLedger>,
        reflection: &mut ReflectionBook,
    ) -> Result<TwinDecision> {
        let Some(capacity) = self.prepared(charge, reflection)? else {
            return Ok(QUARANTINED);
        };
        self.mismatch(self.compared(), capacity, charge, ledgers, reflection)
    }
    /// The capacity reserved for this call, or `None` once the operation is quarantined.
    fn prepared(&self, charge: &TwinCharge, reflection: &ReflectionBook) -> Result<Option<Charge>> {
        if reflection.is_quarantined(&self.adapter) {
            return Err(Error::denied("orp-reflection-detected"));
        }
        if self.quarantined {
            return Ok(None);
        }
        let (pending, capacity) = self
            .pending
            .ok_or_else(|| Error::denied("prepare twin reservation before execution"))?;
        if pending != charge.release {
            return Err(Error::denied("twin request binding"));
        }
        Ok(Some(capacity))
    }
    fn mismatch(
        &mut self,
        mismatched: BTreeSet<String>,
        capacity: Charge,
        charge: &TwinCharge,
        ledgers: &mut BTreeMap<LineageId, LeakageLedger>,
        reflection: &mut ReflectionBook,
    ) -> Result<TwinDecision> {
        if !self.reissued {
            self.reissued = true;
            return Ok(TwinDecision::Reissue);
        }
        // Confidentiality always fails closed. If either lineage is exhausted, quarantine still
        // happens; its one-bit alarm is not released until both debits can be recorded.
        self.quarantined = true;
        self.dropped.extend(mismatched.iter().cloned());
        for field in mismatched {
            reflection.record_suspected(&self.adapter, &field, self.principal);
        }
        let mut next = ledgers.clone();
        if capacity.factor() > 1 {
            next.get_mut(&self.pair.primary)
                .ok_or_else(|| Error::denied("missing primary"))?
                .cancel_unobserved(charge.release)?;
        }
        for id in [self.pair.primary, self.pair.twin] {
            let l = next
                .get_mut(&id)
                .ok_or_else(|| Error::denied("missing twin lineage"))?;
            l.settle(alarm_id(charge.release))?;
        }
        *ledgers = next;
        self.pending = None;
        self.completed.insert(charge.release);
        Ok(QUARANTINED)
    }
}
const QUARANTINED: TwinDecision = TwinDecision::Quarantined {
    event: ReflectionEvent::Suspected,
    rotate_at_source: true,
    adapter_review: true,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReflectionEvent {
    Suspected,
    Detected,
}
impl ReflectionEvent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Suspected => "orp-reflection-suspected",
            Self::Detected => "orp-reflection-detected",
        }
    }
}

fn alarm_id(release: ReleaseId) -> ReleaseId {
    let mut input = b"ratatoskr.twin.alarm".to_vec();
    input.extend_from_slice(&release.0);
    let hash = rtk_crypto::sha256(&input);
    let mut id = [0; 16];
    id.copy_from_slice(&hash[..16]);
    ReleaseId(id)
}
