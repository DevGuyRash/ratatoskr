//! The four disclosure paths, current labels, and immutable history (§3.4–3.5).
use crate::{
    Epoch, Error,
    inventory::{Destination, Member, PlaintextInventory},
    ledger::ExportedObjects,
};
use rtk_proto::{DisclosedObject, LedgerId};
use rtk_types::{
    ClientClass, ConfidentialityLabel, DurationMs, Generation, OperatingParty, Outcome, Param, Seq,
    Timestamp, defaults::Value,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisclosurePath {
    FraudulentDevice,
    HostSatisfiableAdmission,
    HostServedClient,
    HostOperatedPlaintextService,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdmissionPolicy {
    HostIndependent,
    Open,
    HostedProviderOrg,
    HostOperatedAgent,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinPath {
    pub approve_on_redeem: bool,
    pub expires_at: Timestamp,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KtStatus {
    pub head_at: Option<Timestamp>,
    pub max_staleness: DurationMs,
    pub required_witnesses: u64,
    /// Independently operated witnesses already authenticated and de-duplicated by the KT driver.
    pub independent_witnesses: u64,
}
impl KtStatus {
    pub fn fresh(&self, now: Timestamp) -> bool {
        self.head_at
            .and_then(|at| now.checked_since(at))
            .is_some_and(|age| age <= self.max_staleness)
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorStatementEffects {
    /// Logged statement references for the sequencer and every route broker.
    pub statements: Vec<String>,
    pub declares_release_signer: bool,
    pub declares_enrollment_service: bool,
    pub declares_plaintext_services: Vec<String>,
}
/// Explicit current inputs. Past marks are deliberately absent from this type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelInputs {
    pub broker_readable: bool,
    pub admission: AdmissionPolicy,
    pub join_links: Vec<JoinPath>,
    pub roster: Vec<Member>,
    pub plaintext_services: Vec<Destination>,
    pub host_parties: BTreeSet<OperatingParty>,
    pub standing_host_readable_paths: Vec<String>,
    pub host_readable_exports_enabled: bool,
    pub kt: KtStatus,
    pub release_trust_independent: bool,
    pub member_embedded_sequencer: bool,
    pub operator: OperatorStatementEffects,
    /// Results from other §3.9 bound evaluators. Only security-bound parameters belong here.
    pub violated_bounds: BTreeSet<Param>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenPath {
    pub path: Option<DisclosurePath>,
    pub description: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelDecision {
    pub label: ConfidentialityLabel,
    pub open_paths: Vec<OpenPath>,
    pub unavailable_bounds: BTreeSet<Param>,
    pub operator_statements: Vec<String>,
    pub member_embedded_without_witnesses: bool,
}
impl LabelDecision {
    /// The assurance label is withheld when a security bound it depends on is outside §3.9.
    pub fn presentable_label(&self) -> Option<ConfidentialityLabel> {
        if self.label == ConfidentialityLabel::HostConfidential
            && !self.unavailable_bounds.is_empty()
        {
            None
        } else {
            Some(self.label)
        }
    }
    pub fn render(&self) -> String {
        if !self.unavailable_bounds.is_empty() && self.label == ConfidentialityLabel::Sealed {
            return format!(
                "Host-confidential unavailable: {}.",
                self.unavailable_bounds
                    .iter()
                    .map(|p| format!("bound-violated:{p}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        if self.member_embedded_without_witnesses && self.label == ConfidentialityLabel::Sealed {
            return "sealed. Sequencer: member-embedded. No remote operator. No independent witnesses.".into();
        }
        match self.label {
            ConfidentialityLabel::HostConfidential => "The host operator cannot read new content in this space unless it compromises a member's device or a declared plaintext service.".into(),
            ConfidentialityLabel::Sealed => format!("Encrypted end to end. The host could obtain content through: {}.", self.open_paths.iter().map(|p| p.description.as_str()).collect::<Vec<_>>().join("; ")),
            ConfidentialityLabel::OpenSealed => "Encrypted between participants and at rest on the broker. Anyone who meets the admission rule can join and read, and that may include the host operator.".into(),
            ConfidentialityLabel::Transparent => "The host and its moderators can read this space.".into(),
        }
    }

    /// Render all three lines carried with a sealed label. The current line comes from
    /// inputs 1–3; history and exported objects come only from append-only records.
    pub fn render_lines(
        &self,
        history: &LabelHistory,
        inventory: &PlaintextInventory,
        objects: &ExportedObjects,
    ) -> RenderedLabel {
        RenderedLabel {
            label: self.render(),
            declared_destinations: inventory.render(),
            history: history.render(),
            exported_objects: objects.render(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedLabel {
    pub label: String,
    pub declared_destinations: String,
    pub history: String,
    pub exported_objects: String,
}
pub fn evaluate(input: &LabelInputs, now: Timestamp) -> LabelDecision {
    let mut paths = vec![];
    let mut add = |path, description: String| paths.push(OpenPath { path, description });
    let admission_open = input.admission != AdmissionPolicy::HostIndependent
        || input
            .join_links
            .iter()
            .any(|p| !p.approve_on_redeem && now < p.expires_at)
        || input.roster.iter().any(|m| m.admission.host_satisfiable());
    if admission_open {
        add(
            Some(DisclosurePath::HostSatisfiableAdmission),
            "host-satisfiable-admission".into(),
        );
    }
    for member in &input.roster {
        if member.certificate.client_class == ClientClass::HostTrusting {
            add(
                Some(DisclosurePath::HostServedClient),
                format!("host-trusting device {}", member.certificate.device),
            );
        }
        if member.admission.enrollment_host_operated {
            add(
                Some(DisclosurePath::FraudulentDevice),
                format!(
                    "admitted by {:?} enrollment (same party as host)",
                    member.certificate.admitted_by
                ),
            );
        }
    }
    for service in &input.plaintext_services {
        if service.placement.host_operated(&input.host_parties) {
            add(
                Some(DisclosurePath::HostOperatedPlaintextService),
                format!("host-operated {}", service.name),
            );
        }
    }
    for path in &input.standing_host_readable_paths {
        add(
            Some(DisclosurePath::HostOperatedPlaintextService),
            path.clone(),
        );
    }
    if input.host_readable_exports_enabled {
        add(
            Some(DisclosurePath::HostOperatedPlaintextService),
            "policy enables host-readable exports".into(),
        );
    }
    if !input.release_trust_independent || input.operator.declares_release_signer {
        add(
            Some(DisclosurePath::HostServedClient),
            "release trust: same party as host".into(),
        );
    }
    if input.operator.declares_enrollment_service {
        add(
            Some(DisclosurePath::FraudulentDevice),
            "operator statement: host operates enrollment service".into(),
        );
    }
    for name in &input.operator.declares_plaintext_services {
        add(
            Some(DisclosurePath::HostOperatedPlaintextService),
            format!("operator statement: host operates {name}"),
        );
    }
    if !input.kt.fresh(now) {
        add(None, "KT is stale or missing".into());
    }
    if input.kt.independent_witnesses < input.kt.required_witnesses {
        add(
            None,
            "fewer than k independent witnesses; host confidentiality unavailable".into(),
        );
    }
    let mut bounds = input
        .violated_bounds
        .iter()
        .copied()
        .filter(|p| p.spec().kind == rtk_types::defaults::BoundKind::Security)
        .collect::<BTreeSet<_>>();
    for (p, v) in [
        (
            Param::KtMaxStaleness,
            Value::Duration(input.kt.max_staleness),
        ),
        (Param::KtWitnessK, Value::Count(input.kt.required_witnesses)),
    ] {
        if p.check(v).is_err() {
            bounds.insert(p);
        }
    }
    for parameter in &bounds {
        add(None, format!("bound-violated:{parameter}"));
    }
    let label = if input.broker_readable {
        ConfidentialityLabel::Transparent
    } else if admission_open {
        ConfidentialityLabel::OpenSealed
    } else if paths.is_empty() {
        ConfidentialityLabel::HostConfidential
    } else {
        ConfidentialityLabel::Sealed
    };
    LabelDecision {
        label,
        open_paths: paths,
        unavailable_bounds: bounds,
        operator_statements: input.operator.statements.clone(),
        member_embedded_without_witnesses: input.member_embedded_sequencer
            && input.kt.independent_witnesses == 0,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Position {
    pub epoch: Epoch,
    pub seq: Seq,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryRecord {
    pub from: Position,
    pub generation: Generation,
    pub at: Timestamp,
    pub decision: LabelDecision,
    pub host_exports_enabled: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposureMark {
    pub ledger: LedgerId,
    pub object: DisclosedObject,
    pub time: Timestamp,
    pub possible: bool,
}
/// An append-only record may be disproved by a later reconciler event, never edited or removed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExposureRecord {
    Mark(ExposureMark),
    ConfirmedNotOccurred { ledger: LedgerId, at: Timestamp },
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelHistory {
    ranges: Vec<HistoryRecord>,
    exposures: Vec<ExposureRecord>,
}
impl LabelHistory {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn ranges(&self) -> &[HistoryRecord] {
        &self.ranges
    }
    pub fn exposures(&self) -> &[ExposureRecord] {
        &self.exposures
    }
    /// Append a permanent exposure mark. Repeated ledger IDs are idempotent.
    pub fn append_exposure_mark(&mut self, mark: ExposureMark) {
        self.mark(mark);
    }
    /// Append a reconciler's negative observation without rewriting the earlier mark.
    pub fn append_not_occurred(&mut self, ledger: LedgerId, at: Timestamp) {
        self.not_occurred(ledger, at);
    }
    pub fn current(&self) -> Option<&HistoryRecord> {
        self.ranges.last()
    }
    /// Apply an observed sequenced state. A driver cannot replace an earlier range through this API.
    pub fn advance(
        &mut self,
        from: Position,
        generation: Generation,
        input: &LabelInputs,
        now: Timestamp,
    ) -> Result<&HistoryRecord, Error> {
        let mut decision = evaluate(input, now);
        if let Some(previous) = self.current() {
            if from.seq <= previous.from.seq
                || from.epoch < previous.from.epoch
                || generation < previous.generation
                || now < previous.at
            {
                return Err(Error::new(
                    Outcome::Fenced,
                    "label history must advance monotonically",
                ));
            }
            if previous.decision.label == ConfidentialityLabel::HostConfidential
                && decision.label != ConfidentialityLabel::HostConfidential
                && input.host_readable_exports_enabled
                && generation <= previous.generation
            {
                return Err(Error::prohibited("PC-05"));
            }
            if decision.label == ConfidentialityLabel::HostConfidential
                && previous.decision.label != ConfidentialityLabel::HostConfidential
                && from.epoch <= previous.from.epoch
            {
                decision.label = ConfidentialityLabel::Sealed;
                decision.open_paths.push(OpenPath {
                    path: None,
                    description: "MLS epoch must advance after removal of the weakening cause"
                        .into(),
                });
            }
        }
        self.ranges.push(HistoryRecord {
            from,
            generation,
            at: now,
            decision,
            host_exports_enabled: input.host_readable_exports_enabled,
        });
        self.current()
            .ok_or_else(|| Error::invalid("empty label history"))
    }
    /// Check immediately before an external disclosure, under the driver's current policy generation.
    pub fn check_disclosure(
        &self,
        host_readable: bool,
        generation: Generation,
    ) -> Result<(), Error> {
        let current = self
            .current()
            .ok_or_else(|| Error::new(Outcome::PolicyInputStale, "no sequenced label"))?;
        if generation != current.generation {
            return Err(Error::new(
                Outcome::Fenced,
                "disclosure uses another policy generation",
            ));
        }
        if host_readable
            && (current.decision.label == ConfidentialityLabel::HostConfidential
                || !current.host_exports_enabled)
        {
            return Err(Error::prohibited("PC-05"));
        }
        Ok(())
    }
    pub(crate) fn mark(&mut self, mark: ExposureMark) {
        if !self
            .exposures
            .iter()
            .any(|e| matches!(e, ExposureRecord::Mark(m) if m.ledger == mark.ledger))
        {
            self.exposures.push(ExposureRecord::Mark(mark));
        }
    }
    pub(crate) fn not_occurred(&mut self, ledger: LedgerId, at: Timestamp) {
        self.exposures
            .push(ExposureRecord::ConfirmedNotOccurred { ledger, at });
    }
    pub fn render(&self) -> String {
        let Some(last) = self.current() else {
            return "No sequenced label history.".into();
        };
        let mut out = String::new();
        let current_start = self
            .ranges
            .iter()
            .rev()
            .take_while(|r| r.decision.label == last.decision.label)
            .last()
            .unwrap_or(last);
        let qualified = self
            .ranges
            .iter()
            .any(|r| r.decision.label != ConfidentialityLabel::HostConfidential)
            || !self.exposures.is_empty();
        if last.decision.label == ConfidentialityLabel::HostConfidential {
            out = if qualified {
                format!(
                    "Host-confidential since epoch {}.",
                    current_start.from.epoch.0
                )
            } else {
                "Host-confidential.".into()
            };
        }
        for pair in self.ranges.windows(2) {
            if let [a, b] = pair {
                out.push_str(&format!(
                    " Epochs {} to {} (seq {} to {}): {}. {}",
                    a.from.epoch.0,
                    b.from.epoch.0.saturating_sub(1).max(a.from.epoch.0),
                    a.from.seq.0,
                    b.from.seq.0.saturating_sub(1),
                    a.decision.label,
                    a.decision
                        .open_paths
                        .iter()
                        .map(|p| p.description.as_str())
                        .collect::<Vec<_>>()
                        .join("; ")
                ));
            }
        }
        for e in &self.exposures {
            match e {
                ExposureRecord::Mark(m) => out.push_str(&format!(
                    " {:?} {}delivered to a host-operated destination at {}ms.",
                    m.object,
                    if m.possible { "possibly " } else { "was " },
                    m.time.as_millis()
                )),
                ExposureRecord::ConfirmedNotOccurred { ledger, .. } => out.push_str(&format!(
                    " Reconciler confirmed {:?} did not occur; original exposure record retained.",
                    ledger
                )),
            }
        }
        out.trim().to_owned()
    }
}
