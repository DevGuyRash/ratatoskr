//! Disclosure intents, immutable issuer-separated observations, and C1 key-retention decisions.
use crate::{
    Error,
    inventory::Destination,
    labels::{ExposureMark, LabelHistory},
};
use rtk_crypto::VerifyingKey;
use rtk_proto::{
    AttemptEvent, AttemptRecord, DisclosureIntent, DisclosurePath, DisclosureState, EvidenceEvent,
    LedgerId, OutcomeRecord, OutcomeStatus, Receipt, ReceiptSubject, ReconciliationRecord,
    Resolution, Signed,
};
use rtk_types::{
    DurationMs, Generation, HasOutcome, OperatingParty, Outcome, Seq, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The storage driver's result of appending to the independent evidence journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalAppend {
    Durable { position: Seq, independent: bool },
    Unavailable,
    Fenced,
}
impl JournalAppend {
    fn check(self) -> Result<Seq, Error> {
        match self {
            Self::Durable {
                position,
                independent: true,
            } => Ok(position),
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LedgerEntry {
    intent: DisclosureIntent,
    attempt: AttemptRecord,
    state: DisclosureState,
    final_at: Option<Timestamp>,
    revoked_at: Option<Timestamp>,
    last_at: Timestamp,
    /// Retained only while authorized, to fence the start under the same policy.
    policy_generation: Option<Generation>,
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
    let Some(exposure_end) = exposure_end else {
        return Ok(DetailView::Full(detail));
    };
    let end = final_at.max(exposure_end);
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
    fn outcome_state(&self, r: &OutcomeRecord) -> Result<DisclosureState, Error> {
        if r.effect_id != self.attempt.effect_id
            || r.request_id != self.attempt.request_id
            || r.executor != self.attempt.executor
            || r.claim_generation != self.attempt.claim_generation
            || r.time < self.last_at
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
            (self.state, next, r.status),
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
        if !allowed || self.resolution.is_some() {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "invalid disclosure state transition",
            ));
        }
        Ok(next)
    }
    fn apply_outcome(
        &mut self,
        r: &OutcomeRecord,
        history: &mut LabelHistory,
    ) -> Result<(), Error> {
        let next = self.outcome_state(r)?;
        self.state = next;
        self.policy_generation = None;
        self.last_at = r.time;
        if next != DisclosureState::Possible {
            self.final_at = Some(r.time);
        }
        if self.intent.host_operated
            && matches!(
                next,
                DisclosureState::Acknowledged | DisclosureState::EndpointClaimed
            )
        {
            history.mark(ExposureMark {
                ledger: self.intent.ledger_id,
                object: self.intent.object.clone(),
                time: r.time,
                possible: false,
            });
        }
        Ok(())
    }
    fn reconciliation_state(&self, r: &ReconciliationRecord) -> Result<DisclosureState, Error> {
        if self.state != DisclosureState::Possible
            || self.resolution.is_some()
            || r.effect_id != self.attempt.effect_id
            || r.request_id != self.attempt.request_id
            || r.time < self.last_at
        {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "reconciliation is not for an unresolved attempt",
            ));
        }
        Ok(match r.resolution {
            Resolution::ConfirmedDone => DisclosureState::EndpointClaimed,
            Resolution::ConfirmedNotDone => DisclosureState::NotOccurred,
            Resolution::Abandoned => DisclosureState::Possible,
        })
    }
    fn apply_reconciliation(
        &mut self,
        r: &ReconciliationRecord,
        history: &mut LabelHistory,
    ) -> Result<(), Error> {
        self.state = self.reconciliation_state(r)?;
        self.resolution = Some(r.resolution);
        self.final_at = Some(r.time);
        self.last_at = r.time;
        if self.intent.host_operated {
            match r.resolution {
                Resolution::ConfirmedDone => history.mark(ExposureMark {
                    ledger: self.intent.ledger_id,
                    object: self.intent.object.clone(),
                    time: r.time,
                    possible: false,
                }),
                Resolution::ConfirmedNotDone => {
                    history.not_occurred(self.intent.ledger_id, r.time);
                }
                Resolution::Abandoned => {}
            }
        }
        Ok(())
    }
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
    pub fn retention(&self, now: Timestamp, cohort: Option<CohortId>) -> RetentionEntry {
        let end = if matches!(self.intent.path, DisclosurePath::Link(_)) {
            match (self.revoked_at, self.intent.expiry) {
                (Some(revoked), Some(expiry)) => Some(revoked.min(expiry)),
                (Some(revoked), None) => Some(revoked),
                (None, Some(expiry)) => Some(expiry),
                (None, None) => None,
            }
            .filter(|end| *end <= now)
        } else {
            self.final_at.filter(|end| *end <= now)
        };
        RetentionEntry {
            ledger: self.intent.ledger_id,
            final_at: self.final_at,
            exposure_end: end,
            cohort,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DisclosureLedger {
    space: SpaceId,
    entries: BTreeMap<LedgerId, LedgerEntry>,
    observations: Vec<Signed<Receipt>>,
    last_position: Option<Seq>,
}

/// A disclosure intent that passed all live policy checks and is ready for the journal append.
/// Drivers obtain this before appending to the independent journal, then call [`apply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedIntent {
    event: AttemptEvent,
    attempt: AttemptRecord,
    intent: DisclosureIntent,
    policy_generation: Generation,
    authorized_at: Timestamp,
}

impl DisclosureLedger {
    pub fn new(space: SpaceId) -> Self {
        Self {
            space,
            entries: BTreeMap::new(),
            observations: Vec::new(),
            last_position: None,
        }
    }
    pub fn entries(&self) -> impl Iterator<Item = &LedgerEntry> {
        self.entries.values()
    }
    pub fn entry(&self, id: LedgerId) -> Option<&LedgerEntry> {
        self.entries.get(&id)
    }
    pub fn broker_observations(&self) -> impl Iterator<Item = &Signed<Receipt>> {
        self.observations.iter()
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
    /// Validate an intent before the independent journal append.
    pub fn authorize_intent(
        &self,
        event: AttemptEvent,
        key: &VerifyingKey,
        history: &LabelHistory,
        policy_generation: Generation,
        now: Timestamp,
        destination: Option<(&Destination, &BTreeSet<OperatingParty>)>,
    ) -> Result<AuthorizedIntent, Error> {
        let attempt = event
            .record()
            .verify(key)
            .map_err(|e| Error::new(e.outcome(), "attempt signature"))?
            .clone();
        let signed_intent = event
            .disclosure()
            .ok_or_else(|| Error::invalid("missing disclosure intent"))?;
        let intent = signed_intent
            .verify(key)
            .map_err(|e| Error::new(e.outcome(), "intent signature"))?
            .clone();
        if intent.space != self.space {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "disclosure intent belongs to another space",
            ));
        }
        let undeclared_is_host_operated = !(matches!(
            intent.path,
            DisclosurePath::Link(
                rtk_types::LinkLevel::L0 | rtk_types::LinkLevel::L1 | rtk_types::LinkLevel::L2
            ) | DisclosurePath::Snapshot
        ) && intent.recipient_class
            == rtk_proto::RecipientClass::LinkHolders);
        let derived_host_operated = destination
            .map(|(destination, host_parties)| destination.placement.host_operated(host_parties))
            .unwrap_or(undeclared_is_host_operated);
        if intent.host_operated != derived_host_operated {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "host-operated status must match the declared destination placement",
            ));
        }
        history.check_disclosure(intent.host_operated, policy_generation)?;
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
        crate::catalog::path_for(&intent.path)?;
        if self.entries.contains_key(&intent.ledger_id) {
            return Err(Error::new(
                Outcome::CasConflict,
                "ledger intent already recorded",
            ));
        }
        Ok(AuthorizedIntent {
            event,
            attempt,
            intent,
            policy_generation,
            authorized_at: now,
        })
    }

    /// Apply a previously authorized intent after the journal append is durable.
    pub fn apply(
        &mut self,
        authorized: AuthorizedIntent,
        ack: JournalAppend,
    ) -> Result<LedgerId, Error> {
        let position = ack.check()?;
        self.position(position)?;
        let id = authorized.intent.ledger_id;
        if self.entries.contains_key(&id) {
            return Err(Error::new(
                Outcome::CasConflict,
                "ledger intent already recorded",
            ));
        }
        self.entries.insert(
            id,
            LedgerEntry {
                intent: authorized.intent,
                attempt: authorized.attempt,
                state: DisclosureState::Authorized,
                final_at: None,
                revoked_at: None,
                last_at: authorized.authorized_at,
                policy_generation: Some(authorized.policy_generation),
                resolution: None,
            },
        );
        self.last_position = Some(position);
        Ok(id)
    }

    /// Replay a journal event after restore. Replay trusts the already-journaled event and does
    /// not rerun live expiry, label-generation, or disclosure-path gates. Record identity and
    /// state transitions are still checked. An attempt with no outcome is conservatively possible.
    /// Rebuild exposure history alongside the ledger, using the journaled attempt time for
    /// possible exposures whose actual start time is unknown after a crash.
    /// An authorized attempt rejected before `start` made no live exposure mark. Replay cannot
    /// distinguish that case from a started attempt and conservatively retains a possible mark
    /// even after `Rejected`; only a reconciler can record that the exposure did not occur.
    pub fn replay(
        &mut self,
        event: EvidenceEvent,
        position: Seq,
        history: &mut LabelHistory,
    ) -> Result<(), Error> {
        self.position(position)?;
        match event {
            EvidenceEvent::Attempt(event) => {
                let Some(disclosure) = event.disclosure() else {
                    self.last_position = Some(position);
                    return Ok(());
                };
                let intent = disclosure.statement.clone();
                if intent.space != self.space {
                    return Err(Error::new(
                        Outcome::PolicyDenied,
                        "replayed disclosure intent belongs to another space",
                    ));
                }
                let attempt = event.record().statement.clone();
                if self.entries.contains_key(&intent.ledger_id) {
                    return Err(Error::new(
                        Outcome::CasConflict,
                        "ledger intent already replayed",
                    ));
                }
                if intent.host_operated {
                    history.mark(ExposureMark {
                        ledger: intent.ledger_id,
                        object: intent.object.clone(),
                        time: attempt.time,
                        possible: true,
                    });
                }
                self.entries.insert(
                    intent.ledger_id,
                    LedgerEntry {
                        intent,
                        attempt: attempt.clone(),
                        state: DisclosureState::Possible,
                        final_at: None,
                        revoked_at: None,
                        last_at: attempt.time,
                        policy_generation: None,
                        resolution: None,
                    },
                );
            }
            EvidenceEvent::Outcome(record) => {
                let outcome = record.statement.clone();
                let entry = self
                    .entries
                    .values_mut()
                    .find(|entry| entry.intent.attempt_id == outcome.attempt_id)
                    .ok_or_else(|| Error::new(Outcome::NotFound, "attempt"))?;
                entry.apply_outcome(&outcome, history)?;
            }
            EvidenceEvent::Reconciliation(record) => {
                let reconciliation = record.statement.clone();
                let entry = self
                    .entries
                    .values_mut()
                    .find(|entry| entry.intent.attempt_id == reconciliation.attempt_id)
                    .ok_or_else(|| Error::new(Outcome::NotFound, "attempt"))?;
                entry.apply_reconciliation(&reconciliation, history)?;
            }
            EvidenceEvent::ApprovalConsumption(_) => {}
        }
        self.last_position = Some(position);
        Ok(())
    }

    /// Start an authorized attempt before the external effect. On restart, replay restores a
    /// journaled attempt as possible, since it may already have performed the effect (§7.10).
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
            || Some(generation) != entry.policy_generation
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
        entry.policy_generation = None;
        entry.last_at = now;
        if entry.intent.host_operated {
            history.mark(ExposureMark {
                ledger: id,
                object: entry.intent.object.clone(),
                time: now,
                possible: true,
            });
        }
        Ok(())
    }

    /// Validate under the driver's fence before appending an outcome to the journal (§19).
    pub fn check_outcome(
        &self,
        record: &Signed<OutcomeRecord>,
        key: &VerifyingKey,
    ) -> Result<(), Error> {
        let r = record
            .verify(key)
            .map_err(|e| Error::new(e.outcome(), "outcome signature"))?;
        let entry = self
            .entries
            .values()
            .find(|e| e.intent.attempt_id == r.attempt_id)
            .ok_or_else(|| Error::new(Outcome::NotFound, "attempt"))?;
        entry.outcome_state(r).map(|_| ())
    }
    /// Validate under the driver's fence before appending a reconciliation to the journal (§19).
    pub fn check_reconciliation(
        &self,
        record: &Signed<ReconciliationRecord>,
        key: &VerifyingKey,
    ) -> Result<(), Error> {
        let r = record
            .verify(key)
            .map_err(|e| Error::new(e.outcome(), "reconciliation signature"))?;
        let entry = self
            .entries
            .values()
            .find(|e| e.intent.attempt_id == r.attempt_id)
            .ok_or_else(|| Error::new(Outcome::NotFound, "attempt"))?;
        entry.reconciliation_state(r).map(|_| ())
    }
    pub fn record_outcome(
        &mut self,
        record: Signed<OutcomeRecord>,
        key: &VerifyingKey,
        ack: JournalAppend,
        history: &mut LabelHistory,
    ) -> Result<(), Error> {
        let r = record
            .verify(key)
            .map_err(|e| Error::new(e.outcome(), "outcome signature"))?;
        let position = ack.check()?;
        self.position(position)?;
        let entry = self
            .entries
            .values_mut()
            .find(|e| e.intent.attempt_id == r.attempt_id)
            .ok_or_else(|| Error::new(Outcome::NotFound, "attempt"))?;
        entry.apply_outcome(r, history)?;
        self.last_position = Some(position);
        Ok(())
    }
    pub fn reconcile(
        &mut self,
        record: Signed<ReconciliationRecord>,
        key: &VerifyingKey,
        ack: JournalAppend,
        history: &mut LabelHistory,
    ) -> Result<(), Error> {
        let r = record
            .verify(key)
            .map_err(|e| Error::new(e.outcome(), "reconciliation signature"))?;
        let position = ack.check()?;
        self.position(position)?;
        let entry = self
            .entries
            .values_mut()
            .find(|e| e.intent.attempt_id == r.attempt_id)
            .ok_or_else(|| Error::new(Outcome::NotFound, "attempt"))?;
        entry.apply_reconciliation(r, history)?;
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
        }
        Ok(())
    }
    /// A broker receipt is an issuer-separated observation. It must refer to an existing ledger
    /// entry and cannot promote the endpoint's state.
    pub fn observe(
        &mut self,
        observation: Signed<Receipt>,
        key: &VerifyingKey,
    ) -> Result<(), Error> {
        let receipt = observation
            .verify(key)
            .map_err(|e| Error::new(e.outcome(), "broker receipt"))?;
        let exists = match receipt.subject() {
            ReceiptSubject::Effect {
                effect_id,
                attempt_id,
            } => self.entries.values().any(|entry| {
                entry.attempt.effect_id == *effect_id && entry.attempt.attempt_id == *attempt_id
            }),
            ReceiptSubject::Link { .. } => {
                return Err(Error::new(
                    Outcome::PolicyDenied,
                    "link receipt correlation is unavailable until ledger intents carry link IDs",
                ));
            }
            _ => false,
        };
        if !exists {
            return Err(Error::new(
                Outcome::NotFound,
                "broker receipt subject has no ledger entry",
            ));
        }
        if self
            .observations
            .iter()
            .any(|previous| previous == &observation)
        {
            return Err(Error::new(
                Outcome::CasConflict,
                "broker receipt already recorded",
            ));
        }
        self.observations.push(observation);
        Ok(())
    }
    pub fn exported_objects(&self, now: Timestamp) -> ExportedObjects {
        let mut live = BTreeMap::new();
        let mut historical = BTreeMap::new();
        let mut host_readable = 0;
        for e in self.entries.values() {
            let name = match &e.intent.path {
                DisclosurePath::Link(rtk_types::LinkLevel::L1 | rtk_types::LinkLevel::L2) => {
                    "sealed link"
                }
                DisclosurePath::Link(_) => "link",
                DisclosurePath::Webhook => "egress webhook",
                DisclosurePath::Notify(_) => "notify registration",
                DisclosurePath::Bridge(_) => "bridge delivery",
                DisclosurePath::Projection => "projection",
                DisclosurePath::Snapshot => "snapshot",
                DisclosurePath::Report => "report",
                DisclosurePath::Archive => "archive",
                DisclosurePath::GatewayRead => "gateway read",
                DisclosurePath::CallRecording => "call recording",
                DisclosurePath::Backup => "backup",
            };
            // One registration/link may produce many notices or deliveries. Until the wire
            // intent carries a registration ID, each ledger entry is the countable object.
            let key = name.to_owned();
            if e.counts_as_exposure() || e.state == DisclosureState::Authorized {
                let map = if e.live(now) {
                    &mut live
                } else {
                    &mut historical
                };
                *map.entry(key).or_insert(0) += 1;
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
                .map(|(key, n)| {
                    let plural = if *n == 1 { "" } else { "s" };
                    format!("{n} {prefix}{key}{plural}")
                })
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
                counts(&self.historical, "expired ")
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
        if final_at > now || end > now {
            continue;
        }
        let retention_end = final_at
            .max(end)
            .checked_add(retention)
            .ok_or_else(|| Error::invalid("retention end overflows time"))?;
        let cohort = CohortId(retention_end.as_millis() / DurationMs::from_days(1).as_millis());
        cohort.destroy_at()?;
        match entry.cohort {
            Some(previous) if previous != cohort => continue,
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
