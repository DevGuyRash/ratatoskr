//! CI-1′ through CI-5: custodian-owned provenance, reserve-before-compute, durable
//! delivery barriers and fixed-alphabet observations. Persist each successful mutation
//! under the current anchor before acting on it. Restore only an authenticated snapshot
//! whose digest matches the external anchor; never feed a cell's state into this machine.
use crate::epoch::{Authorization, QuorumEvidence, VerifierState};
use crate::ledger::{Charge, LeakageLedger};
use crate::{CellId, CustodianId, Error, ReleaseId, Result, SliceId};
use rtk_types::{DurationMs, LineageId, Outcome, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Only these channels may carry a value-dependent observation out of a cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObservationClass {
    C1Declassified,
    C2Predicate,
    C3IssuancePhase,
    C4TimingOrCompletion,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Channel {
    pub class: ObservationClass,
    /// Includes index 0 (`sealed`) and index 1 (the sole error symbol). Application
    /// symbols must use this same alphabet; neither errors nor omissions add a channel.
    pub symbols: u64,
    pub buckets: u64,
    pub first_at: Timestamp,
    pub bucket_width: DurationMs,
}
impl Channel {
    pub fn charge(&self) -> Result<Charge> {
        if self.symbols < 2 || self.buckets == 0 || self.bucket_width == DurationMs::ZERO {
            return Err(Error::malformed("invalid observation alphabet"));
        }
        self.emits_at(self.buckets - 1)?;
        Charge::alphabet(self.symbols, self.buckets)
    }
    pub fn emits_at(&self, bucket: u64) -> Result<Timestamp> {
        if bucket >= self.buckets {
            return Err(Error::malformed("timing bucket"));
        }
        let delta = self
            .bucket_width
            .as_millis()
            .checked_mul(bucket)
            .ok_or_else(|| Error::malformed("timing overflow"))?;
        let at = self
            .first_at
            .as_millis()
            .checked_add(delta)
            .ok_or_else(|| Error::malformed("timing overflow"))?;
        Ok(Timestamp::from_millis(at))
    }
    pub fn encode(&self, symbol: u64, bucket: u64) -> Result<[u8; 16]> {
        if symbol >= self.symbols {
            return Err(Error::malformed("observation outside alphabet"));
        }
        self.emits_at(bucket)?;
        let mut b = [0; 16];
        b[..8].copy_from_slice(&symbol.to_be_bytes());
        b[8..].copy_from_slice(&bucket.to_be_bytes());
        Ok(b)
    }
    pub fn decode(&self, bytes: &[u8]) -> Result<(u64, u64)> {
        let b: &[u8; 16] = bytes
            .try_into()
            .map_err(|_| Error::malformed("observation length"))?;
        let mut a = [0; 8];
        a.copy_from_slice(&b[..8]);
        let symbol = u64::from_be_bytes(a);
        a.copy_from_slice(&b[8..]);
        let bucket = u64::from_be_bytes(a);
        self.encode(symbol, bucket)?;
        Ok((symbol, bucket))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Provenance {
    Veiled,
    /// An MRA-3 projection or a twinless read's fields.
    UncertifiedMediated,
    /// A pass-through answer, conceded as reveal-equivalent.
    Contained,
    KeyBound,
    TwinMatched,
    ValidatedIdentifier,
    ChargedProjection,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Cell {
    lineages: BTreeSet<LineageId>,
    /// Those of them whose uncertified projections the cell holds.
    #[serde(default)]
    projected: BTreeSet<LineageId>,
    need: Charge,
    fence: u64,
    barrier: Option<ReleaseId>,
    destroyed: bool,
    order: Vec<ReleaseId>,
    delivered: usize,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChargeSource {
    pub slice: SliceId,
    pub custodian: CustodianId,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Record {
    cell: CellId,
    extra: BTreeSet<LineageId>,
    channel: Channel,
    lineages: BTreeSet<LineageId>,
    sources: BTreeMap<LineageId, ChargeSource>,
    bytes: Option<[u8; 16]>,
    bucket: u64,
    aborted: bool,
    sealed: bool,
    delivered: bool,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ReleaseBook {
    cells: BTreeMap<CellId, Cell>,
    records: BTreeMap<ReleaseId, Record>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Compute,
    Adopt,
    Sealed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    Added,
    Certified,
    Queued,
}
impl ReleaseBook {
    pub fn create_cell(&mut self, id: CellId, need: Charge, fence: u64) -> Result<()> {
        if self.cells.contains_key(&id) {
            return Err(Error::denied("cell instance cannot be reused"));
        }
        self.cells.insert(
            id,
            Cell {
                lineages: BTreeSet::new(),
                projected: BTreeSet::new(),
                need,
                fence,
                barrier: None,
                destroyed: false,
                order: vec![],
                delivered: 0,
            },
        );
        Ok(())
    }
    fn cell(&self, id: CellId, fence: u64) -> Result<&Cell> {
        let c = self
            .cells
            .get(&id)
            .ok_or_else(|| Error::denied("unknown cell"))?;
        if c.destroyed {
            return Err(Error::denied("cell destroyed"));
        }
        if c.fence != fence {
            return Err(Outcome::Fenced.into());
        }
        Ok(c)
    }
    pub fn lineages(&self, id: CellId) -> Result<&BTreeSet<LineageId>> {
        self.cells
            .get(&id)
            .map(|c| &c.lineages)
            .ok_or_else(|| Error::denied("unknown cell"))
    }
    pub fn deliver(
        &mut self,
        id: CellId,
        fence: u64,
        lineage: LineageId,
        provenance: Provenance,
        ledgers: &BTreeMap<LineageId, LeakageLedger>,
        sources: &BTreeMap<LineageId, ChargeSource>,
    ) -> Result<Delivery> {
        let delivery = self.check_delivery(id, fence, lineage, provenance, ledgers, sources)?;
        if delivery == Delivery::Added
            && let Some(c) = self.cells.get_mut(&id)
        {
            c.lineages.insert(lineage);
            if provenance == Provenance::UncertifiedMediated {
                c.projected.insert(lineage);
            }
        }
        Ok(delivery)
    }
    /// What delivering this output would do to the cell. Asked again before a request is sent, so
    /// that `cell-would-seal` comes before the effect and not after it.
    pub fn check_delivery(
        &self,
        id: CellId,
        fence: u64,
        lineage: LineageId,
        provenance: Provenance,
        ledgers: &BTreeMap<LineageId, LeakageLedger>,
        sources: &BTreeMap<LineageId, ChargeSource>,
    ) -> Result<Delivery> {
        let c = self.cell(id, fence)?;
        if matches!(
            provenance,
            Provenance::KeyBound
                | Provenance::TwinMatched
                | Provenance::ValidatedIdentifier
                | Provenance::ChargedProjection
        ) {
            return Ok(Delivery::Certified);
        }
        if c.barrier.is_some() {
            return Ok(Delivery::Queued);
        }
        let l = ledgers
            .get(&lineage)
            .ok_or_else(|| Error::denied("missing lineage"))?;
        if provenance == Provenance::Veiled {
            l.require_veiled()?;
        }
        // A cell that declared no release has nothing a spent or paused lineage could seal.
        if c.need.factor() == 1 {
            return Ok(Delivery::Added);
        }
        for id in c.lineages.iter().chain([&lineage]) {
            let source = sources
                .get(id)
                .ok_or_else(|| Error::denied("missing charge authority"))?;
            let l = ledgers
                .get(id)
                .ok_or_else(|| Error::denied("missing lineage"))?;
            l.can_reserve(source.slice, source.custodian, c.need)
                .map_err(|e| {
                    if e.outcome == Outcome::SecretBudgetExhausted {
                        Error::from(Outcome::CellWouldSeal)
                    } else {
                        e
                    }
                })?;
        }
        Ok(Delivery::Added)
    }
    /// Charge what the cell itself supplies toward a destination, in full, against every lineage
    /// whose projection it was given (CI-1′). `alphabet` counts the requests the cell could have
    /// made here; `None` is more than any budget covers. The credential the custodian injects is
    /// not part of it. `release` is the use the bytes go out with. Pass-through output was conceded as reveal-equivalent and prices nothing.
    pub fn supply(
        &self,
        cell: CellId,
        fence: u64,
        release: ReleaseId,
        alphabet: Option<Charge>,
        sources: &BTreeMap<LineageId, ChargeSource>,
        ledgers: &mut BTreeMap<LineageId, LeakageLedger>,
    ) -> Result<()> {
        let c = self.cell(cell, fence)?;
        if c.projected.is_empty() || alphabet.is_some_and(|a| a.factor() == 1) {
            return Ok(());
        }
        let charge = alphabet.ok_or_else(|| Error::from(Outcome::SecretBudgetExhausted))?;
        let mut input = b"ratatoskr.secret.supplied".to_vec();
        input.extend_from_slice(&release.0);
        let mut supplied = [0; 16];
        supplied.copy_from_slice(&rtk_crypto::sha256(&input)[..16]);
        let supplied = ReleaseId(supplied);
        let mut planned = ledgers.clone();
        for id in &c.projected {
            let source = sources
                .get(id)
                .ok_or_else(|| Error::denied("missing charge authority"))?;
            let l = planned
                .get_mut(id)
                .ok_or_else(|| Error::denied("missing lineage"))?;
            l.reserve(supplied, source.slice, source.custodian, charge)?;
            l.consume(supplied)?;
        }
        *ledgers = planned;
        Ok(())
    }
    /// Reserve every lineage atomically. `extra` names a directly charged credential
    /// (a C2 predicate or charged MRA response) even when Λ is empty.
    #[allow(clippy::too_many_arguments)] // Explicit transaction inputs, no ambient state.
    pub fn reserve(
        &mut self,
        cell: CellId,
        fence: u64,
        release: ReleaseId,
        channel: Channel,
        extra: &BTreeSet<LineageId>,
        sources: &BTreeMap<LineageId, ChargeSource>,
        ledgers: &mut BTreeMap<LineageId, LeakageLedger>,
    ) -> Result<Admission> {
        self.reserve_inner(cell, fence, release, channel, extra, sources, ledgers, None)
    }
    /// Transfer an admitted use's still-open reservation into its sole durable S_C
    /// record. The opaque admission binds its charge and source; a consumed debit
    /// or a request-selected smaller alphabet can never be adopted.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_use(
        &mut self,
        cell: CellId,
        fence: u64,
        admitted: &crate::machine::AdmittedUse,
        channel: Channel,
        sources: &BTreeMap<LineageId, ChargeSource>,
        ledgers: &mut BTreeMap<LineageId, LeakageLedger>,
    ) -> Result<Admission> {
        if !admitted.charged
            || channel.charge()? != admitted.response_alphabet
            || sources.get(&admitted.lineage) != Some(&admitted.charge_source)
        {
            return Err(Error::denied(
                "admitted release alphabet or source mismatch",
            ));
        }
        self.reserve_inner(
            cell,
            fence,
            admitted.release,
            channel,
            &BTreeSet::from([admitted.lineage]),
            sources,
            ledgers,
            Some(admitted),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn reserve_inner(
        &mut self,
        cell: CellId,
        fence: u64,
        release: ReleaseId,
        channel: Channel,
        extra: &BTreeSet<LineageId>,
        sources: &BTreeMap<LineageId, ChargeSource>,
        ledgers: &mut BTreeMap<LineageId, LeakageLedger>,
        admitted: Option<&crate::machine::AdmittedUse>,
    ) -> Result<Admission> {
        let c = self.cell(cell, fence)?;
        let charge = channel.charge()?;
        if let Some(r) = self.records.get(&release) {
            if r.cell != cell
                || r.channel != channel
                || r.aborted
                || r.sources != *sources
                || r.extra != *extra
            {
                return Err(Error::denied("release identity collision"));
            }
            if !c.lineages.is_subset(&r.lineages) {
                return Err(Error::denied("provenance grew after reservation"));
            }
            return Ok(if r.sealed {
                Admission::Sealed
            } else {
                Admission::Adopt
            });
        }
        if c.barrier.is_some() {
            return Err(Error::denied("release barrier active"));
        }
        let mut lineages = c.lineages.clone();
        lineages.extend(extra);
        let mut planned = ledgers.clone();
        let mut sealed = false;
        for id in &lineages {
            let source = sources
                .get(id)
                .ok_or_else(|| Error::denied("missing charge authority"))?;
            let l = planned
                .get_mut(id)
                .ok_or_else(|| Error::denied("missing lineage"))?;
            l.ensure_active()?;
            match l.reserve(release, source.slice, source.custodian, charge) {
                Ok(true) => {}
                Ok(false)
                    if admitted.is_some_and(|a| a.lineage == *id)
                        && l.reserved_by(release, source.slice, source.custodian, charge) => {}
                Ok(false) => return Err(Error::denied("release already owned by another record")),
                Err(e) if e.outcome == Outcome::SecretBudgetExhausted => {
                    sealed = true;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        let r = Record {
            cell,
            extra: extra.clone(),
            channel,
            lineages,
            sources: sources.clone(),
            bytes: None,
            bucket: 0,
            aborted: false,
            sealed,
            delivered: false,
        };
        if !sealed {
            *ledgers = planned;
        }
        if let Some(c) = self.cells.get_mut(&cell) {
            c.barrier = Some(release);
            c.order.push(release);
        }
        self.records.insert(release, r);
        Ok(if sealed {
            Admission::Sealed
        } else {
            Admission::Compute
        })
    }
    pub fn commit_command(&self, release: ReleaseId, symbol: u64, bucket: u64) -> Result<[u8; 32]> {
        let r = self
            .records
            .get(&release)
            .ok_or_else(|| Error::denied("unknown release"))?;
        r.channel.encode(symbol, bucket)?;
        rtk_proto::tagged_digest(
            "ratatoskr.secret.release",
            &(release, r.cell, &r.lineages, &r.channel, symbol, bucket),
        )
        .map_err(|_| Error::malformed("release encoding"))
    }
    /// Commit the debit and observable in one anchored write, with a one-shot authorization
    /// for exactly these bytes. A retry adopts bytes; it never recomputes or recharges them.
    #[allow(clippy::too_many_arguments)] // The commit binds fence, bytes and V authorization.
    pub fn commit(
        &mut self,
        release: ReleaseId,
        fence: u64,
        symbol: u64,
        bucket: u64,
        ledgers: &mut BTreeMap<LineageId, LeakageLedger>,
        v: &mut VerifierState,
        authorization: &Authorization,
        proof: Option<&QuorumEvidence>,
    ) -> Result<()> {
        let r = self
            .records
            .get(&release)
            .ok_or_else(|| Error::denied("unknown release"))?;
        let c = self.cell(r.cell, fence)?;
        let bytes = r.channel.encode(symbol, bucket)?;
        if r.aborted && (symbol != 0 || bucket != 0) {
            return Err(Error::denied("aborted slot emits only sealed"));
        }
        if let Some(stored) = r.bytes {
            return if stored == bytes {
                Ok(())
            } else {
                Err(Error::denied("committed observation immutable"))
            };
        }
        if !r.aborted && !c.lineages.is_subset(&r.lineages) {
            return Err(Error::denied("provenance grew; abort reservation"));
        }
        if r.sealed && (symbol != 0 || bucket != 0) {
            return Err(Error::denied("capacity refusal must emit constant sealed"));
        }
        if authorization.release != Some(release) {
            return Err(Error::denied("authorization names another release"));
        }
        let command = self.commit_command(release, symbol, bucket)?;
        let mut planned = ledgers.clone();
        if !r.sealed {
            for id in &r.lineages {
                let ledger = planned
                    .get_mut(id)
                    .ok_or_else(|| Error::denied("missing lineage"))?;
                // The constant `sealed` shows nothing, so a lowered cap never keeps it open.
                if symbol == 0 {
                    ledger.settle(release)?;
                } else {
                    ledger.consume(release)?;
                }
            }
        }
        v.redeem(authorization, command, proof)?;
        *ledgers = planned;
        let cell = r.cell;
        if let Some(r) = self.records.get_mut(&release) {
            r.bytes = Some(bytes);
            r.bucket = bucket;
        }
        if let Some(c) = self.cells.get_mut(&cell)
            && c.barrier == Some(release)
        {
            c.barrier = None;
        }
        Ok(())
    }
    /// Read only after the driver has persisted commit. CI-5 returns one fixed-length
    /// observable, at the scheduled bucket boundary, in admission order on one channel.
    pub fn emit(&mut self, release: ReleaseId, fence: u64, now: Timestamp) -> Result<[u8; 16]> {
        let r = self
            .records
            .get(&release)
            .ok_or_else(|| Error::denied("unknown release"))?;
        let c = self.cell(r.cell, fence)?;
        let bytes = r
            .bytes
            .ok_or_else(|| Error::denied("debit and bytes not committed"))?;
        if now != r.channel.emits_at(r.bucket)? {
            return Err(Error::denied("not at scheduled bucket boundary"));
        }
        if !r.delivered && c.order.get(c.delivered) != Some(&release) {
            return Err(Error::denied("release out of admission order"));
        }
        let cell = r.cell;
        let first = !r.delivered;
        if let Some(r) = self.records.get_mut(&release) {
            r.delivered = true;
        }
        if first && let Some(c) = self.cells.get_mut(&cell) {
            c.delivered += 1;
        }
        Ok(bytes)
    }
    pub fn stored(&self, release: ReleaseId) -> Option<[u8; 16]> {
        self.records.get(&release).and_then(|r| r.bytes)
    }
    /// Used only when trusted recovery proves no observation escaped. Destruction alone
    /// does not refund a reservation. Tombstones prohibit reusing a logical release ID.
    /// The driver must still commit and emit symbol 0 in this scheduled slot before later
    /// slots: aborting never introduces an omitted-slot or ordering side channel.
    pub fn abort_unobserved(
        &mut self,
        release: ReleaseId,
        fence: u64,
        ledgers: &mut BTreeMap<LineageId, LeakageLedger>,
    ) -> Result<()> {
        let r = self
            .records
            .get(&release)
            .ok_or_else(|| Error::denied("unknown release"))?;
        self.cell(r.cell, fence)?;
        if r.bytes.is_some() || r.aborted {
            return Err(Error::denied("release already resolved"));
        }
        let mut planned = ledgers.clone();
        if !r.sealed {
            for id in &r.lineages {
                planned
                    .get_mut(id)
                    .ok_or_else(|| Error::denied("missing lineage"))?
                    .cancel_unobserved(release)?;
            }
        }
        *ledgers = planned;
        let cell = r.cell;
        if let Some(r) = self.records.get_mut(&release) {
            r.aborted = true;
            r.sealed = true;
        }
        if let Some(c) = self.cells.get_mut(&cell)
            && c.barrier == Some(release)
        {
            c.barrier = None;
        }
        Ok(())
    }
    pub fn takeover(&mut self, cell: CellId, expected: u64, next: u64, online: bool) -> Result<()> {
        self.cell(cell, expected)?;
        if !online {
            return Err(Outcome::SecretBudgetUnreachable.into());
        }
        if next <= expected {
            return Err(Outcome::Fenced.into());
        }
        if let Some(c) = self.cells.get_mut(&cell) {
            c.fence = next;
        }
        Ok(())
    }
    pub fn destroy(&mut self, cell: CellId, fence: u64) -> Result<()> {
        let c = self.cell(cell, fence)?;
        if c.barrier.is_some() {
            return Err(Error::denied("resolve release before destroying cell"));
        }
        if let Some(c) = self.cells.get_mut(&cell) {
            c.lineages.clear();
            c.projected.clear();
            c.destroyed = true;
        }
        Ok(())
    }
}
