//! Issuance protocols, AF1–AF5 and permanent quarantine closures (§7.11). The driver
//! persists the intent before executing an action. Issuer responses and authority never
//! go to a cell: the only agent-visible result is a charged C3 phase enum through `release`.
use crate::machine::AdmittedUse;
use crate::{AuthorityHandleId, Error, IssuanceId, Result};
use rtk_types::{DurationMs, LineageId, Outcome, Param, Timestamp, defaults};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
/// How long after its start an exchange can still reach its issuer: a few calls of ten seconds.
const ASKED: DurationMs = DurationMs::from_mins(1);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuanceProtocol {
    pub issuer: String,
    pub initial: String,
    pub states: BTreeSet<String>,
    pub terminal: BTreeSet<String>,
    pub transitions: BTreeMap<(String, String), String>,
    pub emitted_types: BTreeSet<String>,
    /// Complete immediate/poll/page/artifact/callback/recovery retrieval operation set.
    pub retrieval_operations: BTreeSet<String>,
    pub enumerable: bool,
    pub idempotency: bool,
    pub issuer_supports_expiry: bool,
    pub revocable_with_evidence: bool,
    pub scope_confined: bool,
    pub authority_lifetime: Option<DurationMs>,
    /// The longest any authority of this issuer lives, whatever was asked of it. An outcome that
    /// nobody can reconcile is evidenced dead once it has passed.
    #[serde(default)]
    pub longest_lifetime: Option<DurationMs>,
}
impl IssuanceProtocol {
    pub fn validate(&self, ceremony: bool) -> Result<()> {
        if self.issuer.is_empty()
            || self.states.is_empty()
            || !self.states.contains(&self.initial)
            || self.terminal.is_empty()
            || !self.terminal.is_subset(&self.states)
            || self.transitions.is_empty()
            || self.emitted_types.is_empty()
            || !self.scope_confined
        {
            return Err(Error::denied(
                "incomplete protocol or account-wide authenticator",
            ));
        }
        for ((from, op), to) in &self.transitions {
            if !self.states.contains(from)
                || !self.states.contains(to)
                || self.terminal.contains(from)
                || op.is_empty()
            {
                return Err(Error::policy("invalid issuance transition"));
            }
        }
        let ops: BTreeSet<_> = self.transitions.keys().map(|(_, op)| op.clone()).collect();
        if !self.retrieval_operations.is_subset(&ops) {
            return Err(Error::policy(
                "retrieval path absent from issuance protocol",
            ));
        }
        if (!self.enumerable || !self.revocable_with_evidence) && !ceremony {
            return Err(Outcome::CeremonyRequired.into());
        }
        if self.issuer_supports_expiry && self.authority_lifetime.is_none() {
            return Err(Error::denied("issuer expiry required"));
        }
        if let Some(l) = self.authority_lifetime {
            Param::GateMintedAuthorityLifetime.check(defaults::Value::Duration(l))?;
            if l == DurationMs::ZERO {
                return Err(Error::denied("empty authority lifetime"));
            }
        }
        if !self.enumerable && !self.idempotency && self.authority_lifetime.is_none() {
            return Err(Error::denied("unreconcilable non-expiring issuance"));
        }
        Ok(())
    }
    pub fn orphan_possible(&self) -> bool {
        !self.enumerable && !self.idempotency
    }
}
/// Results of the reviewed adapter's operation-and-arguments classification. Unclassified
/// operations fail AF4; the cell cannot assert these fields on its own behalf.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthorityConfinement {
    pub classified: bool,
    pub sidecar_generated_authenticators: bool,
    pub authority_parameters_sidecar_bound: bool,
    pub external_principal_in_named_set: bool,
    /// The person's decision this one issuance rests on, by the digest of what they confirmed.
    /// `None` where nobody was asked.
    pub human_ceremony: Option<[u8; 32]>,
    pub issuer_scope_within_operation_set: bool,
}
impl AuthorityConfinement {
    pub fn validate(&self) -> Result<()> {
        if !self.classified
            || !self.sidecar_generated_authenticators
            || !self.authority_parameters_sidecar_bound
            || !self.issuer_scope_within_operation_set
        {
            return Err(Error::denied("AF1 AF2 AF4 or issuer scope refusal"));
        }
        if !self.external_principal_in_named_set && self.human_ceremony.is_none() {
            return Err(Outcome::CeremonyRequired.into());
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    Pending,
    Ready,
    Rejected,
    IssuanceAborted,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyStep {
    Fresh,
    CacheExpired,
    RevokedOrNarrowed,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IssuanceAction {
    Execute(String),
    RevalidatePolicy,
    Reconcile,
    /// Reconciliation found the original issuance; seal its artifacts with `complete`,
    /// not a new `step` or a second mint.
    RetrieveAndSeal,
    SealAndRevoke,
    AwaitExpiry,
    Terminal,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reconciled {
    Found,
    Absent,
    Unknown,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Intent {
    pub instance: IssuanceId,
    pub issuer: String,
    pub idempotency_key: Option<String>,
    pub lineage: LineageId,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Instance {
    intent: Intent,
    protocol: IssuanceProtocol,
    state: String,
    started: Timestamp,
    in_flight: Option<String>,
    unknown: bool,
    aborting: bool,
    terminal: bool,
    closure: IssuanceId,
    policy_digest: [u8; 32],
    /// What a person confirmed for it. It serves this instance alone, unless the issuer says that
    /// it issued nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ceremony: Option<[u8; 32]>,
    /// A session of the credential itself ([`IssuanceBook::start_session`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    session: bool,
}
impl Instance {
    /// When authority of a step without a known answer, a crashed one included, is dead at the
    /// issuer. `None` while no such step is open; `Some(None)` where the issuer names no bound.
    fn orphaned_until(&self) -> Option<Option<Timestamp>> {
        (!self.terminal && self.in_flight.is_some() && self.protocol.orphan_possible()).then(|| {
            self.protocol
                .longest_lifetime
                .map(|longest| self.started.saturating_add(longest).saturating_add(ASKED))
        })
    }
    fn open(&self, now: Timestamp) -> bool {
        !self.terminal && !matches!(self.orphaned_until(), Some(Some(dead)) if now >= dead)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EmittedHandle {
    pub id: AuthorityHandleId,
    pub declared_type: Option<String>,
    pub authority: bool,
    pub issuer_expires: Option<Timestamp>,
    pub confirmed_revoked: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Closure {
    records: BTreeSet<IssuanceId>,
    handles: BTreeMap<AuthorityHandleId, EmittedHandle>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IssuanceBook {
    admissions: BTreeSet<crate::ReleaseId>,
    instances: BTreeMap<IssuanceId, Instance>,
    closures: BTreeMap<IssuanceId, Closure>,
    owners: BTreeMap<AuthorityHandleId, IssuanceId>,
}
impl IssuanceBook {
    /// The admitted use has already consumed its single-use passport and passed authority,
    /// freshness, custody, count and attempt-journal checks. Persist this intent first.
    pub fn start(
        &mut self,
        intent: Intent,
        protocol: IssuanceProtocol,
        admitted: &AdmittedUse,
        confinement: &AuthorityConfinement,
        policy_digest: [u8; 32],
        now: Timestamp,
    ) -> Result<()> {
        confinement.validate()?;
        protocol.validate(confinement.human_ceremony.is_some())?;
        if let Some(ceremony) = confinement.human_ceremony
            && self
                .instances
                .values()
                .any(|instance| instance.ceremony == Some(ceremony))
        {
            // One decision, one issuance (§7.11 AF5: a human ceremony per use).
            return Err(Outcome::CeremonyRequired.into());
        }
        if self.admissions.contains(&admitted.release)
            || admitted.lineage != intent.lineage
            || admitted.policy_digest != policy_digest
            || self.instances.contains_key(&intent.instance)
            || intent.issuer != protocol.issuer
            || protocol.idempotency && intent.idempotency_key.as_ref().is_none_or(|k| k.is_empty())
        {
            return Err(Error::denied("issuance intent binding"));
        }
        self.admissions.insert(admitted.release);
        self.open(
            intent,
            protocol,
            policy_digest,
            confinement.human_ceremony,
            false,
            now,
        );
        Ok(())
    }
    /// A session that a credential opens for the calls its own policy allows (§7.11, "downstream
    /// artifacts … inherit the parent's policy and stay sealed"). It is no authority beyond the
    /// credential's and never leaves custody, so no person decides about each one. It has to
    /// expire at its issuer. Earlier sessions of the credential that are dead there go: a bridge
    /// opens them for as long as it runs.
    pub fn start_session(
        &mut self,
        intent: Intent,
        protocol: IssuanceProtocol,
        policy_digest: [u8; 32],
        now: Timestamp,
    ) -> Result<()> {
        protocol.validate(true)?;
        if protocol.authority_lifetime.is_none()
            || protocol.longest_lifetime.is_none()
            || self.instances.contains_key(&intent.instance)
            || intent.issuer != protocol.issuer
        {
            return Err(Error::denied("issuance intent binding"));
        }
        let dead: Vec<_> = self
            .instances
            .iter()
            .filter(|(id, i)| {
                i.session
                    && i.intent.lineage == intent.lineage
                    && i.closure == **id
                    && self
                        .closures
                        .get(id)
                        .is_some_and(|closure| closure.records.len() == 1)
                    && matches!(self.closure_open(**id, now), Ok(false))
            })
            .map(|(id, _)| *id)
            .collect();
        for id in dead {
            self.instances.remove(&id);
            self.closures.remove(&id);
            self.owners.retain(|_, owner| *owner != id);
        }
        self.open(intent, protocol, policy_digest, None, true, now);
        Ok(())
    }
    fn open(
        &mut self,
        intent: Intent,
        protocol: IssuanceProtocol,
        policy_digest: [u8; 32],
        ceremony: Option<[u8; 32]>,
        session: bool,
        now: Timestamp,
    ) {
        let id = intent.instance;
        self.instances.insert(
            id,
            Instance {
                state: protocol.initial.clone(),
                intent,
                protocol,
                started: now,
                in_flight: None,
                unknown: false,
                aborting: false,
                terminal: false,
                closure: id,
                policy_digest,
                ceremony,
                session,
            },
        );
        self.closures.insert(
            id,
            Closure {
                records: BTreeSet::from([id]),
                handles: BTreeMap::new(),
            },
        );
    }
    pub fn intent(&self, id: IssuanceId) -> Option<&Intent> {
        self.instances.get(&id).map(|i| &i.intent)
    }
    /// Continuations need no new passport, but recheck current policy at every step.
    pub fn step(
        &mut self,
        id: IssuanceId,
        operation: &str,
        policy: PolicyStep,
        current_policy: [u8; 32],
    ) -> Result<IssuanceAction> {
        let i = self
            .instances
            .get_mut(&id)
            .ok_or_else(|| Error::denied("unknown issuance"))?;
        if i.terminal {
            return Ok(IssuanceAction::Terminal);
        }
        if policy == PolicyStep::RevokedOrNarrowed || current_policy != i.policy_digest {
            i.aborting = true;
            return Ok(IssuanceAction::SealAndRevoke);
        }
        if i.aborting {
            return Ok(IssuanceAction::SealAndRevoke);
        }
        if policy == PolicyStep::CacheExpired {
            return Ok(IssuanceAction::RevalidatePolicy);
        }
        if i.unknown {
            return Ok(if i.protocol.orphan_possible() {
                IssuanceAction::AwaitExpiry
            } else {
                IssuanceAction::Reconcile
            });
        }
        if i.in_flight.is_some() {
            return Err(Error::denied("issuance step already in flight"));
        }
        if !i
            .protocol
            .transitions
            .contains_key(&(i.state.clone(), operation.into()))
        {
            return Err(Error::denied("unclassified issuance operation"));
        }
        i.in_flight = Some(operation.into());
        Ok(IssuanceAction::Execute(operation.into()))
    }
    pub fn unknown_outcome(&mut self, id: IssuanceId) -> Result<()> {
        let i = self
            .instances
            .get_mut(&id)
            .ok_or_else(|| Error::denied("unknown issuance"))?;
        if i.in_flight.is_none() {
            return Err(Error::denied("no in-flight issuance"));
        }
        i.unknown = true;
        Ok(())
    }
    /// The issuer answered that it issued nothing: the record ends with no authority in it.
    pub fn rejected(&mut self, id: IssuanceId) -> Result<Phase> {
        let i = self
            .instances
            .get_mut(&id)
            .ok_or_else(|| Error::denied("unknown issuance"))?;
        if i.in_flight.take().is_none() || i.unknown {
            return Err(Error::denied("no answered issuance step"));
        }
        i.terminal = true;
        i.ceremony = None;
        Ok(Phase::Rejected)
    }
    pub fn reconcile(&mut self, id: IssuanceId, result: Reconciled) -> Result<IssuanceAction> {
        let i = self
            .instances
            .get_mut(&id)
            .ok_or_else(|| Error::denied("unknown issuance"))?;
        if !i.unknown || i.protocol.orphan_possible() {
            return Err(Error::denied("issuer cannot reconcile this outcome"));
        }
        match result {
            Reconciled::Unknown => Ok(IssuanceAction::Reconcile),
            Reconciled::Found => {
                i.unknown = false;
                Ok(IssuanceAction::RetrieveAndSeal)
            }
            Reconciled::Absent => {
                i.unknown = false;
                i.in_flight = None;
                Ok(IssuanceAction::RevalidatePolicy)
            }
        }
    }
    /// All emitted fields not known to be non-handles are supplied here, including unknown
    /// schema fields. Consuming a handle unions closures, including cycles and self-edges.
    pub fn complete(
        &mut self,
        id: IssuanceId,
        mut emitted: Vec<EmittedHandle>,
        consumed: &[AuthorityHandleId],
        now: Timestamp,
    ) -> Result<Phase> {
        let i = self
            .instances
            .get(&id)
            .ok_or_else(|| Error::denied("unknown issuance"))?;
        if i.aborting || i.unknown {
            return Err(Error::denied("issuance must abort or reconcile first"));
        }
        let op = i
            .in_flight
            .as_ref()
            .ok_or_else(|| Error::denied("no pending issuance step"))?;
        let next = i
            .protocol
            .transitions
            .get(&(i.state.clone(), op.clone()))
            .cloned()
            .ok_or_else(|| Error::denied("unknown transition"))?;
        for h in &mut emitted {
            if h.declared_type
                .as_ref()
                .is_none_or(|t| !i.protocol.emitted_types.contains(t))
            {
                h.authority = true;
            }
            if h.confirmed_revoked {
                return Err(Error::denied(
                    "new authority cannot assert its own revocation",
                ));
            }
            if (h.authority || h.declared_type.is_none())
                && let Some(lifetime) = i.protocol.authority_lifetime
                // Its life began at the latest with this answer, which came after the start.
                && h.issuer_expires
                    .is_none_or(|end| end <= now || end > now.saturating_add(lifetime))
            {
                return Err(Error::denied("minted authority lifetime exceeds bound"));
            }
        }
        let mut next_book = self.clone();
        for handle in consumed {
            let owner = *next_book
                .owners
                .get(handle)
                .ok_or_else(|| Error::denied("unknown consumed authority handle"))?;
            next_book.merge(id, owner)?;
        }
        for handle in emitted {
            if let Some(owner) = next_book.owners.get(&handle.id).copied() {
                next_book.merge(id, owner)?;
            }
            let closure = next_book
                .instances
                .get(&id)
                .ok_or_else(|| Error::denied("missing instance"))?
                .closure;
            let c = next_book
                .closures
                .get_mut(&closure)
                .ok_or_else(|| Error::denied("missing closure"))?;
            if let Some(old) = c.handles.get(&handle.id) {
                if old.issuer_expires != handle.issuer_expires || old.authority != handle.authority
                {
                    return Err(Error::denied("authority handle metadata changed"));
                }
            } else {
                c.handles.insert(handle.id, handle.clone());
            }
            next_book.owners.insert(handle.id, id);
        }
        let instance = next_book
            .instances
            .get_mut(&id)
            .ok_or_else(|| Error::denied("missing instance"))?;
        instance.state = next;
        instance.in_flight = None;
        instance.terminal = instance.protocol.terminal.contains(&instance.state);
        let phase = if instance.terminal {
            Phase::Ready
        } else {
            Phase::Pending
        };
        *self = next_book;
        Ok(phase)
    }
    fn merge(&mut self, a: IssuanceId, b: IssuanceId) -> Result<()> {
        let a = self
            .instances
            .get(&a)
            .ok_or_else(|| Error::denied("unknown closure record"))?
            .closure;
        let b = self
            .instances
            .get(&b)
            .ok_or_else(|| Error::denied("unknown closure record"))?
            .closure;
        if a == b {
            return Ok(());
        }
        let (keep, drop) = if a < b { (a, b) } else { (b, a) };
        let old = self
            .closures
            .remove(&drop)
            .ok_or_else(|| Error::denied("closure missing"))?;
        let target = self
            .closures
            .get_mut(&keep)
            .ok_or_else(|| Error::denied("closure missing"))?;
        target.records.extend(old.records.iter().copied());
        target.handles.extend(old.handles);
        for id in old.records {
            if let Some(i) = self.instances.get_mut(&id) {
                i.closure = keep;
            }
        }
        Ok(())
    }
    /// Continue only far enough to seal authority already created when policy was revoked.
    /// Unknown outcomes must still be reconciled first. No authority or response is released.
    pub fn seal_during_abort(
        &mut self,
        id: IssuanceId,
        emitted: Vec<EmittedHandle>,
        consumed: &[AuthorityHandleId],
        now: Timestamp,
    ) -> Result<()> {
        let mut next = self.clone();
        let i = next
            .instances
            .get_mut(&id)
            .ok_or_else(|| Error::denied("unknown issuance"))?;
        if !i.aborting {
            return Err(Error::denied("instance not aborting"));
        }
        if i.unknown {
            return Err(Error::denied(
                "reconcile unknown outcome before sealing abort",
            ));
        }
        i.aborting = false;
        next.complete(id, emitted, consumed, now)?;
        if let Some(i) = next.instances.get_mut(&id) {
            i.aborting = true;
            i.terminal = false;
        }
        *self = next;
        Ok(())
    }
    pub fn authority_possibly_live(&self, lineage: LineageId, now: Timestamp) -> bool {
        self.instances
            .values()
            .filter(|i| i.intent.lineage == lineage)
            .any(|i| self.closure_open(i.intent.instance, now).unwrap_or(true))
    }
    pub fn confirm_revoked(
        &mut self,
        handle: AuthorityHandleId,
        authenticated: bool,
    ) -> Result<()> {
        if !authenticated {
            return Err(Error::denied("unauthenticated revocation"));
        }
        let owner = self
            .owners
            .get(&handle)
            .and_then(|i| self.instances.get(i))
            .ok_or_else(|| Error::denied("unknown authority handle"))?
            .closure;
        let h = self
            .closures
            .get_mut(&owner)
            .and_then(|c| c.handles.get_mut(&handle))
            .ok_or_else(|| Error::denied("unknown authority handle"))?;
        h.confirmed_revoked = true;
        Ok(())
    }
    pub fn abort_completed(
        &mut self,
        id: IssuanceId,
        all_created_authority_sealed: bool,
    ) -> Result<Phase> {
        let i = self
            .instances
            .get_mut(&id)
            .ok_or_else(|| Error::denied("unknown issuance"))?;
        if !i.aborting || !all_created_authority_sealed {
            return Err(Error::denied("abort requires sealing authority"));
        }
        i.terminal = true;
        i.in_flight = None;
        Ok(Phase::IssuanceAborted)
    }
    /// An artifact can leave quarantine only when its whole closure is known to be
    /// terminal (§7.11). Missing evidence keeps the artifact sealed.
    pub fn closure_closed_for(&self, handle: AuthorityHandleId, now: Timestamp) -> bool {
        self.owners
            .get(&handle)
            .is_some_and(|id| matches!(self.closure_open(*id, now), Ok(false)))
    }
    pub fn closure_open(&self, id: IssuanceId, now: Timestamp) -> Result<bool> {
        let i = self
            .instances
            .get(&id)
            .ok_or_else(|| Error::denied("unknown issuance"))?;
        let c = self
            .closures
            .get(&i.closure)
            .ok_or_else(|| Error::denied("missing closure"))?;
        Ok(c.records
            .iter()
            .any(|id| self.instances.get(id).is_none_or(|i| i.open(now)))
            || c.handles.values().any(|h| {
                (h.authority || h.declared_type.is_none())
                    && !h.confirmed_revoked
                    && !h.issuer_expires.is_some_and(|e| now >= e)
            }))
    }
    /// AF5 (§7.11): authority an issuer lists that the gate did not create. The items the book
    /// does not hold yet join it as one terminal detection record whose closure stays open, so
    /// its lineage shows "authority possibly live", until each item is confirmed revoked
    /// (closure semantics 4). An item the issuer stops listing is no evidence of its death.
    /// Returns the items newly quarantined; none when the book already holds them all.
    pub fn quarantine_detected(
        &mut self,
        detection: Intent,
        types: BTreeSet<String>,
        items: &BTreeSet<AuthorityHandleId>,
        policy_digest: [u8; 32],
        now: Timestamp,
    ) -> Result<BTreeSet<AuthorityHandleId>> {
        let fresh: BTreeSet<_> = items
            .iter()
            .filter(|item| !self.owners.contains_key(item))
            .copied()
            .collect();
        if fresh.is_empty() {
            return Ok(fresh);
        }
        let id = detection.instance;
        if self.instances.contains_key(&id) || self.closures.contains_key(&id) {
            return Err(Error::denied("detection record already exists"));
        }
        let detected = String::from("detected");
        self.instances.insert(
            id,
            Instance {
                protocol: IssuanceProtocol {
                    issuer: detection.issuer.clone(),
                    initial: detected.clone(),
                    states: BTreeSet::from([detected.clone()]),
                    terminal: BTreeSet::from([detected.clone()]),
                    transitions: BTreeMap::new(),
                    emitted_types: types,
                    retrieval_operations: BTreeSet::new(),
                    enumerable: true,
                    idempotency: false,
                    issuer_supports_expiry: false,
                    revocable_with_evidence: false,
                    scope_confined: false,
                    authority_lifetime: None,
                    longest_lifetime: None,
                },
                intent: detection,
                state: detected,
                started: now,
                in_flight: None,
                unknown: false,
                aborting: false,
                terminal: true,
                closure: id,
                policy_digest,
                ceremony: None,
                session: false,
            },
        );
        self.closures.insert(
            id,
            Closure {
                records: BTreeSet::from([id]),
                handles: fresh
                    .iter()
                    .map(|item| {
                        (
                            *item,
                            EmittedHandle {
                                id: *item,
                                declared_type: None,
                                authority: true,
                                issuer_expires: None,
                                confirmed_revoked: false,
                            },
                        )
                    })
                    .collect(),
            },
        );
        for item in &fresh {
            self.owners.insert(*item, id);
        }
        Ok(fresh)
    }
    pub fn targets_closure(&self, handle: AuthorityHandleId) -> bool {
        self.owners.contains_key(&handle)
    }
    /// Whether an exchange for this lineage may have left authority that nobody holds, and until
    /// when at the latest, where the issuer's bound says.
    pub fn orphan(&self, lineage: LineageId, now: Timestamp) -> Option<Option<Timestamp>> {
        self.instances
            .values()
            .filter(|i| i.intent.lineage == lineage && i.open(now))
            .filter_map(Instance::orphaned_until)
            .max_by_key(|until| until.map_or(u64::MAX, Timestamp::as_millis))
    }
    pub fn orphan_possible(&self, id: IssuanceId) -> Result<bool> {
        self.instances
            .get(&id)
            .map(|i| i.protocol.orphan_possible())
            .ok_or_else(|| Error::denied("unknown issuance"))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthorityMonitor {
    cadence: DurationMs,
    last: Timestamp,
    created: BTreeSet<AuthorityHandleId>,
}
impl AuthorityMonitor {
    pub fn new(cadence: DurationMs, now: Timestamp) -> Result<Self> {
        Param::OrpMonitorCadence.check(defaults::Value::Duration(cadence))?;
        if cadence == DurationMs::ZERO {
            return Err(Error::policy("zero monitor cadence"));
        }
        Ok(Self {
            cadence,
            last: now,
            created: BTreeSet::new(),
        })
    }
    /// List this target at least every `cadence` from now on.
    pub fn hold_to(&mut self, cadence: DurationMs) -> Result<()> {
        self.cadence = Self::new(cadence, self.last)?.cadence;
        Ok(())
    }
    /// When the issuer's list was last compared, or watching began.
    pub fn last(&self) -> Timestamp {
        self.last
    }
    pub fn gate_created(&mut self, handle: AuthorityHandleId) {
        self.created.insert(handle);
    }
    pub fn due(&self, now: Timestamp) -> bool {
        now.checked_since(self.last)
            .is_none_or(|age| age >= self.cadence)
    }
    pub fn diff(
        &mut self,
        issuer_set: &BTreeSet<AuthorityHandleId>,
        authenticated: bool,
        now: Timestamp,
    ) -> Result<BTreeSet<AuthorityHandleId>> {
        if !authenticated || now < self.last {
            return Err(Outcome::PolicyInputStale.into());
        }
        let unexpected = issuer_set.difference(&self.created).copied().collect();
        self.last = now;
        Ok(unexpected)
    }
    pub fn ensure_current(&self, now: Timestamp) -> Result<()> {
        if now
            .checked_since(self.last)
            .is_none_or(|age| age > self.cadence)
        {
            return Err(Outcome::PolicyInputStale.into());
        }
        Ok(())
    }
}
