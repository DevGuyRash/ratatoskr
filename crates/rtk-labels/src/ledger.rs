//! Disclosure intents, immutable issuer-separated observations, and C1 key-retention decisions.
use crate::{
    Error,
    labels::{ExposureMark, LabelHistory},
};
use rtk_crypto::VerifyingKey;
use rtk_proto::{
    AttemptEvent, AttemptRecord, DisclosureIntent, DisclosurePath, DisclosureState, LedgerId,
    OutcomeRecord, OutcomeStatus, ReconciliationRecord, Resolution, Signed,
};
use rtk_types::{DurationMs, Generation, HasOutcome, Outcome, Seq, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The storage driver's result of appending to the independent evidence journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalAppend {
    Durable {
        position: Seq,
        generation: Generation,
        independent: bool,
    },
    Unavailable,
    Fenced,
}
impl JournalAppend {
    fn check(self, generation: Generation) -> Result<Seq, Error> {
        match self {
            Self::Durable {
                position,
                generation: g,
                independent: true,
            } if g == generation => Ok(position),
            Self::Durable {
                independent: false, ..
            }
            | Self::Unavailable => Err(Error::new(
                Outcome::JournalUnavailable,
                "independent evidence journal required",
            )),
            _ => Err(Error::new(Outcome::Fenced, "journal generation fenced")),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IssuerKind {
    EndpointDeclared,
    BrokerObserved,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerObservation {
    pub ledger: LedgerId,
    pub event: String,
    pub observed_at: Timestamp,
}
impl rtk_proto::Statement for BrokerObservation {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.disclosure-observation",
            rtk_crypto::KeyClass::Broker,
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum LedgerRecord {
    Intent {
        position: Seq,
        event: Box<AttemptEvent>,
    },
    Started {
        ledger: LedgerId,
        at: Timestamp,
    },
    Outcome {
        position: Seq,
        record: Signed<OutcomeRecord>,
    },
    Reconciled {
        position: Seq,
        record: Signed<ReconciliationRecord>,
    },
    Revoked {
        ledger: LedgerId,
        at: Timestamp,
    },
    BrokerObserved(Signed<BrokerObservation>),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LedgerEntry {
    intent: DisclosureIntent,
    attempt: AttemptRecord,
    state: DisclosureState,
    final_at: Option<Timestamp>,
    revoked_at: Option<Timestamp>,
    last_at: Timestamp,
    generation: Generation,
    resolution: Option<Resolution>,
}

/// Sink identity and URL are sealed under a per-entry data key by the storage driver. The
/// decision core only decides when their reduced representation is allowed to be shown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkDetail {
    pub identity: String,
    pub url: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DetailView {
    Full(SinkDetail),
    Reduced,
}
/// The later of final state and exposure end starts the C1 retention timer.
pub fn detail_view(
    detail: SinkDetail,
    final_at: Option<Timestamp>,
    exposure_end: Option<Timestamp>,
    now: Timestamp,
    retention: DurationMs,
) -> Result<DetailView, Error> {
    let Some(final_at) = final_at else {
        return Ok(DetailView::Full(detail));
    };
    let end = final_at.max(exposure_end.unwrap_or(final_at));
    let until = end
        .checked_add(retention)
        .ok_or_else(|| Error::invalid("detail retention overflows time"))?;
    Ok(if now >= until {
        DetailView::Reduced
    } else {
        DetailView::Full(detail)
    })
}
impl LedgerEntry {
    pub fn intent(&self) -> &DisclosureIntent {
        &self.intent
    }
    pub fn attempt(&self) -> &AttemptRecord {
        &self.attempt
    }
    pub fn state(&self) -> DisclosureState {
        self.state
    }
    pub fn final_at(&self) -> Option<Timestamp> {
        self.final_at
    }
    pub fn revoked_at(&self) -> Option<Timestamp> {
        self.revoked_at
    }
    pub fn issuer(&self) -> IssuerKind {
        IssuerKind::EndpointDeclared
    }
    pub fn counts_as_exposure(&self) -> bool {
        matches!(
            self.state,
            DisclosureState::Possible
                | DisclosureState::Acknowledged
                | DisclosureState::EndpointClaimed
        )
    }
    pub fn live(&self, now: Timestamp) -> bool {
        self.revoked_at.is_none()
            && self.intent.expiry.is_none_or(|e| now < e)
            && !matches!(
                self.state,
                DisclosureState::Rejected | DisclosureState::NotOccurred
            )
    }
    pub fn visible(&self, can_see_object: bool, inspect_disclosure: bool) -> bool {
        can_see_object || inspect_disclosure
    }
    pub fn retention(&self, _now: Timestamp, cohort: Option<CohortId>) -> RetentionEntry {
        let end = if matches!(self.intent.path, DisclosurePath::Link(_)) {
            self.revoked_at.or(self.intent.expiry)
        } else {
            self.final_at
        };
        RetentionEntry {
            ledger: self.intent.ledger_id,
            final_at: self.final_at,
            exposure_end: end,
            cohort,
        }
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DisclosureLedger {
    entries: BTreeMap<LedgerId, LedgerEntry>,
    records: Vec<LedgerRecord>,
    last_position: Option<Seq>,
}
impl DisclosureLedger {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn entries(&self) -> impl Iterator<Item = &LedgerEntry> {
        self.entries.values()
    }
    pub fn entry(&self, id: LedgerId) -> Option<&LedgerEntry> {
        self.entries.get(&id)
    }
    pub fn records(&self) -> &[LedgerRecord] {
        &self.records
    }
    pub fn broker_observations(&self) -> impl Iterator<Item = &Signed<BrokerObservation>> {
        self.records.iter().filter_map(|r| {
            if let LedgerRecord::BrokerObserved(o) = r {
                Some(o)
            } else {
                None
            }
        })
    }
    fn position(&self, position: Seq) -> Result<(), Error> {
        if self.last_position.is_some_and(|last| position <= last) {
            Err(Error::new(
                Outcome::Fenced,
                "ledger journal position must advance",
            ))
        } else {
            Ok(())
        }
    }
    /// Accept only the wire protocol's atomic attempt+intent record, after durable append.
    pub fn record_intent(
        &mut self,
        event: AttemptEvent,
        key: &VerifyingKey,
        ack: JournalAppend,
        history: &LabelHistory,
        generation: Generation,
        now: Timestamp,
    ) -> Result<LedgerId, Error> {
        let attempt = event
            .record()
            .verify(key)
            .map_err(|e| Error::new(e.outcome(), "attempt signature"))?;
        let signed_intent = event
            .disclosure()
            .ok_or_else(|| Error::invalid("missing disclosure intent"))?;
        let intent = signed_intent
            .verify(key)
            .map_err(|e| Error::new(e.outcome(), "intent signature"))?;
        history.check_disclosure(intent.host_operated, generation)?;
        if intent.time > now || attempt.time > now || intent.expiry.is_some_and(|t| t <= now) {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "disclosure intent is not live",
            ));
        }
        if let rtk_proto::DisclosedObject::ThreadRange { from, to, .. } = &intent.object
            && from > to
        {
            return Err(Error::invalid("reversed disclosure range"));
        }
        crate::catalog::registered_disclosure_path(&intent.path)?;
        let position = ack.check(generation)?;
        self.position(position)?;
        if self.entries.contains_key(&intent.ledger_id) {
            return Err(Error::new(
                Outcome::CasConflict,
                "ledger intent already recorded",
            ));
        }
        let id = intent.ledger_id;
        let entry = LedgerEntry {
            intent: intent.clone(),
            attempt: attempt.clone(),
            state: DisclosureState::Authorized,
            final_at: None,
            revoked_at: None,
            last_at: now,
            generation,
            resolution: None,
        };
        self.entries.insert(id, entry);
        self.records.push(LedgerRecord::Intent {
            position,
            event: Box::new(event),
        });
        self.last_position = Some(position);
        Ok(id)
    }
    /// Must run before the effect. On crash recovery call this for an authorized attempt that
    /// could have started; this conservatively records `possible` and a permanent mark.
    pub fn start(
        &mut self,
        id: LedgerId,
        history: &mut LabelHistory,
        generation: Generation,
        now: Timestamp,
    ) -> Result<(), Error> {
        let entry = self
            .entries
            .get_mut(&id)
            .ok_or_else(|| Error::new(Outcome::NotFound, "ledger entry"))?;
        history.check_disclosure(entry.intent.host_operated, generation)?;
        if entry.state != DisclosureState::Authorized
            || generation != entry.generation
            || now < entry.last_at
        {
            return Err(Error::new(
                Outcome::Fenced,
                "attempt is not authorized under this generation",
            ));
        }
        if !entry.live(now) {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "revoked or expired disclosure",
            ));
        }
        entry.state = DisclosureState::Possible;
        entry.last_at = now;
        if entry.intent.host_operated {
            history.mark(ExposureMark {
                ledger: id,
                object: entry.intent.object.clone(),
                time: now,
                possible: true,
            });
        }
        self.records.push(LedgerRecord::Started {
            ledger: id,
            at: now,
        });
        Ok(())
    }
    pub fn record_outcome(
        &mut self,
        record: Signed<OutcomeRecord>,
        key: &VerifyingKey,
        ack: JournalAppend,
        generation: Generation,
    ) -> Result<(), Error> {
        let r = record
            .verify(key)
            .map_err(|e| Error::new(e.outcome(), "outcome signature"))?;
        let position = ack.check(generation)?;
        self.position(position)?;
        let entry = self
            .entries
            .values_mut()
            .find(|e| e.intent.attempt_id == r.attempt_id)
            .ok_or_else(|| Error::new(Outcome::NotFound, "attempt"))?;
        if r.effect_id != entry.attempt.effect_id
            || r.request_id != entry.attempt.request_id
            || r.executor != entry.attempt.executor
            || r.claim_generation != entry.attempt.claim_generation
            || r.time < entry.last_at
        {
            return Err(Error::new(
                Outcome::Fenced,
                "outcome does not match attempt",
            ));
        }
        let next = r
            .disclosure_state
            .ok_or_else(|| Error::invalid("missing disclosure state"))?;
        let allowed = matches!(
            (entry.state, next, r.status),
            (
                DisclosureState::Authorized,
                DisclosureState::Rejected,
                OutcomeStatus::FailedDefinite
            ) | (
                DisclosureState::Possible,
                DisclosureState::Acknowledged | DisclosureState::EndpointClaimed,
                OutcomeStatus::Done
            ) | (
                DisclosureState::Possible,
                DisclosureState::Rejected,
                OutcomeStatus::FailedDefinite
            ) | (
                DisclosureState::Possible,
                DisclosureState::Possible,
                OutcomeStatus::Unknown
            )
        );
        if !allowed || entry.resolution.is_some() {
            return Err(Error::invalid("invalid disclosure state transition"));
        }
        entry.state = next;
        entry.last_at = r.time;
        if next != DisclosureState::Possible {
            entry.final_at = Some(r.time);
        }
        self.records
            .push(LedgerRecord::Outcome { position, record });
        self.last_position = Some(position);
        Ok(())
    }
    pub fn reconcile(
        &mut self,
        record: Signed<ReconciliationRecord>,
        key: &VerifyingKey,
        ack: JournalAppend,
        generation: Generation,
        history: &mut LabelHistory,
    ) -> Result<(), Error> {
        let r = record
            .verify(key)
            .map_err(|e| Error::new(e.outcome(), "reconciliation signature"))?;
        let position = ack.check(generation)?;
        self.position(position)?;
        let entry = self
            .entries
            .values_mut()
            .find(|e| e.intent.attempt_id == r.attempt_id)
            .ok_or_else(|| Error::new(Outcome::NotFound, "attempt"))?;
        if entry.state != DisclosureState::Possible
            || entry.resolution.is_some()
            || r.effect_id != entry.attempt.effect_id
            || r.request_id != entry.attempt.request_id
            || r.time < entry.last_at
        {
            return Err(Error::invalid(
                "reconciliation is not for an unresolved attempt",
            ));
        }
        entry.state = match r.resolution {
            Resolution::ConfirmedDone => DisclosureState::EndpointClaimed,
            Resolution::ConfirmedNotDone => DisclosureState::NotOccurred,
            Resolution::Abandoned => DisclosureState::Possible,
        };
        entry.resolution = Some(r.resolution);
        entry.final_at = Some(r.time);
        entry.last_at = r.time;
        if entry.intent.host_operated && r.resolution == Resolution::ConfirmedNotDone {
            history.not_occurred(entry.intent.ledger_id, r.time);
        }
        self.records
            .push(LedgerRecord::Reconciled { position, record });
        self.last_position = Some(position);
        Ok(())
    }
    /// Revocation stops future service; it never changes the disclosure's outcome.
    pub fn revoke(&mut self, id: LedgerId, now: Timestamp) -> Result<(), Error> {
        let e = self
            .entries
            .get_mut(&id)
            .ok_or_else(|| Error::new(Outcome::NotFound, "entry"))?;
        if now < e.last_at {
            return Err(Error::new(Outcome::Fenced, "revocation time regressed"));
        }
        if e.revoked_at.is_none() {
            e.revoked_at = Some(now);
            e.last_at = now;
            self.records.push(LedgerRecord::Revoked {
                ledger: id,
                at: now,
            });
        }
        Ok(())
    }
    /// Authenticated broker observations remain separate from endpoint claims and cannot
    /// promote an endpoint's state or reveal its sealed detail to the broker.
    pub fn observe(
        &mut self,
        observation: Signed<BrokerObservation>,
        key: &VerifyingKey,
    ) -> Result<(), Error> {
        observation
            .verify(key)
            .map_err(|e| Error::new(e.outcome(), "broker observation"))?;
        self.records.push(LedgerRecord::BrokerObserved(observation));
        Ok(())
    }
    pub fn exported_objects(&self, now: Timestamp) -> ExportedObjects {
        let mut live = BTreeMap::new();
        let mut historical = BTreeMap::new();
        let mut host_readable = 0;
        for e in self.entries.values() {
            let name = match &e.intent.path {
                DisclosurePath::Link(rtk_types::LinkLevel::L1 | rtk_types::LinkLevel::L2) => {
                    "sealed links"
                }
                DisclosurePath::Link(_) => "links",
                DisclosurePath::Webhook => "egress webhooks",
                DisclosurePath::Notify(_) => "notify registrations",
                DisclosurePath::Bridge(_) => "bridge deliveries",
                DisclosurePath::Projection => "projections",
                DisclosurePath::Snapshot => "snapshots",
                DisclosurePath::Report => "reports",
                DisclosurePath::Archive => "archives",
                DisclosurePath::GatewayRead => "gateway reads",
                DisclosurePath::CallRecording => "call recordings",
                DisclosurePath::Backup => "backups",
            };
            if e.counts_as_exposure() || e.state == DisclosureState::Authorized {
                let map = if e.live(now) {
                    &mut live
                } else {
                    &mut historical
                };
                *map.entry(name.to_owned()).or_insert(0) += 1;
            }
            if e.intent.host_operated && e.counts_as_exposure() {
                host_readable += 1;
            }
        }
        ExportedObjects {
            live,
            historical,
            host_readable_disclosures: host_readable,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedObjects {
    pub live: BTreeMap<String, usize>,
    pub historical: BTreeMap<String, usize>,
    pub host_readable_disclosures: usize,
}
impl ExportedObjects {
    pub fn render(&self) -> String {
        let counts = |m: &BTreeMap<String, usize>, prefix: &str| {
            m.iter()
                .map(|(name, n)| format!("{n} {prefix}{name}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!(
            "Objects shared outside this space: {}. Historical: {}, {} host-readable disclosure{}.",
            if self.live.is_empty() {
                "none".into()
            } else {
                counts(&self.live, "live ")
            },
            if self.historical.is_empty() {
                "none".into()
            } else {
                counts(&self.historical, "expired or revoked ")
            },
            self.host_readable_disclosures,
            if self.host_readable_disclosures == 1 {
                ""
            } else {
                "s"
            }
        )
    }
}

/// UTC day containing an entry's fixed retention end. Keys are held outside the journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CohortId(pub u64);
impl CohortId {
    pub fn destroy_at(self) -> Result<Timestamp, Error> {
        self.0
            .checked_add(1)
            .and_then(|d| d.checked_mul(DurationMs::from_days(1).as_millis()))
            .map(Timestamp::from_millis)
            .ok_or_else(|| Error::invalid("cohort end overflows time"))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionEntry {
    pub ledger: LedgerId,
    pub final_at: Option<Timestamp>,
    pub exposure_end: Option<Timestamp>,
    pub cohort: Option<CohortId>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewrapDataKey {
    pub ledger: LedgerId,
    pub cohort: CohortId,
    pub retention_end: Timestamp,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShredPlan {
    /// Execute these first, durably remove the independent per-entry wraps, then destroy keys.
    pub rewrap: Vec<RewrapDataKey>,
    /// Each cohort's only unwrap key and all live key copies must be destroyed by the driver.
    pub destroy: BTreeSet<CohortId>,
}
pub fn plan_retention(
    entries: &[RetentionEntry],
    existing_cohorts: &BTreeSet<CohortId>,
    retention: DurationMs,
    now: Timestamp,
) -> Result<ShredPlan, Error> {
    let mut plan = ShredPlan::default();
    let mut seen = BTreeSet::new();
    let mut cohorts = existing_cohorts.clone();
    for entry in entries {
        if !seen.insert(entry.ledger) {
            return Err(Error::invalid("duplicate retention entry"));
        }
        if let Some(c) = entry.cohort {
            cohorts.insert(c);
        }
        let (Some(final_at), Some(end)) = (entry.final_at, entry.exposure_end) else {
            continue;
        };
        let retention_end = final_at
            .max(end)
            .checked_add(retention)
            .ok_or_else(|| Error::invalid("retention end overflows time"))?;
        let cohort = CohortId(retention_end.as_millis() / DurationMs::from_days(1).as_millis());
        cohort.destroy_at()?;
        match entry.cohort {
            Some(previous) if previous != cohort => {
                return Err(Error::invalid("fixed retention end cannot be changed"));
            }
            Some(_) => {}
            None => plan.rewrap.push(RewrapDataKey {
                ledger: entry.ledger,
                cohort,
                retention_end,
            }),
        }
        cohorts.insert(cohort);
    }
    for c in cohorts {
        if now >= c.destroy_at()? {
            plan.destroy.insert(c);
        }
    }
    Ok(plan)
}
