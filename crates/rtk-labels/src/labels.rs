//! The four disclosure paths, current labels, and immutable history (§3.4–3.5).
use crate::{
    Epoch, Error,
    inventory::{Destination, Member, PlaintextInventory},
    ledger::ExportedObjects,
};
use rtk_proto::{Admitter, DisclosedObject, LedgerId};
use rtk_types::{
    ClientClass, ConfidentialityLabel, CryptoProfile, DeviceId, DurationMs, Generation,
    OperatingParty, Outcome, Param, Seq, Timestamp, defaults::Value,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisclosurePath {
    FraudulentDevice,
    HostSatisfiableAdmission,
    HostServedClient,
    HostOperatedPlaintextService,
}

/// Host-readable paths from §3.5 not yet representable by the core journal wire.
/// This gate is usable before that integration; it is not a journal acknowledgment or a
/// substitute for the write-before-effect ledger. No exposure may start on this gate alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostDisclosurePath {
    TransparentCrossPost,
    HostTerminatedIngest,
}
impl HostDisclosurePath {
    pub fn exposure_kind(self) -> crate::catalog::ExposureKind {
        match self {
            Self::TransparentCrossPost => crate::catalog::ExposureKind::TransparentCrossPost,
            Self::HostTerminatedIngest => crate::catalog::ExposureKind::HostIngest,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdmissionPolicy {
    HostIndependent,
    Open,
    HostedProviderOrg,
    HostOperatedAgent,
}
/// Sequenced label and egress policy (§3.4–3.5, §7.5). Host parties include parties
/// controlled by the broker operator; member declarations cannot remove them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceLabelPolicy {
    pub admission: AdmissionPolicy,
    pub host_parties: BTreeSet<OperatingParty>,
    pub approved_destinations: Option<BTreeSet<crate::inventory::DestinationId>>,
    pub egress_expansion: crate::inventory::ExpansionPolicy,
}
impl Default for SpaceLabelPolicy {
    fn default() -> Self {
        Self {
            admission: AdmissionPolicy::HostIndependent,
            host_parties: BTreeSet::new(),
            approved_destinations: None,
            egress_expansion: crate::inventory::ExpansionPolicy::Notify,
        }
    }
}
impl SpaceLabelPolicy {
    pub fn validate(&self) -> Result<(), Error> {
        if self.host_parties.len() > 64
            || self
                .approved_destinations
                .as_ref()
                .is_some_and(|v| v.len() > 4096)
        {
            return Err(Error::invalid("label policy collection limit"));
        }
        Ok(())
    }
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
            .is_some_and(|at| at.is_fresh(now, self.max_staleness))
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorStatementEffects {
    /// Logged statement references for the sequencer and every route broker.
    pub statements: Vec<String>,
    pub declares_release_signer: bool,
    pub declares_enrollment_service: bool,
    pub declares_plaintext_services: Vec<String>,
    /// Whether a signed statement of the server that runs the space is held here. Without one
    /// nothing is known of what the host runs beside it.
    #[serde(default)]
    pub held: bool,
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
    /// Results from other §3.9 bound evaluators. Only parameters that affect the selected
    /// host-confidentiality claim are consumed here.
    pub violated_bounds: BTreeSet<Param>,
    /// What the group encrypts under (§7.2). It changes no label, and the history names it.
    #[serde(default)]
    pub profile: CryptoProfile,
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
/// What every surface says of a transparent space (§3.5).
pub const TRANSPARENT_TEXT: &str = "The host and its moderators can read this space.";
/// What a transparent space that is Listed says besides (§6.9, §13.1, §17.5).
pub const PUBLIC_TEXT: &str = "It is Listed: anyone can search what was said in it since then, and read the newest posts in a public feed.";

impl LabelDecision {
    /// The assurance label is withheld when a security bound it depends on is outside §3.9.
    pub fn presentable_label(&self) -> Option<ConfidentialityLabel> {
        if self.bound_unavailable_for_label() {
            None
        } else {
            Some(self.label)
        }
    }
    /// Every way by which this decision lets the host read content through something it runs
    /// (§3.4, path 4). The answer about host confidentiality reads the same list as the label.
    pub fn host_paths(&self) -> impl Iterator<Item = &str> {
        // The reductions and the wait for an epoch carry no path of their own.
        const READS: [&str; 2] = ["LR-03: ", "LR-14: "];
        self.open_paths
            .iter()
            .filter(|open| {
                open.path == Some(DisclosurePath::HostOperatedPlaintextService)
                    || open.description == AWAITING_EPOCH
                    || READS.iter().any(|rule| open.description.starts_with(rule))
            })
            .map(|open| open.description.as_str())
    }
    pub fn render(&self) -> String {
        let mut rendered = self.render_base();
        if self.label != ConfidentialityLabel::Sealed || self.bound_unavailable_for_label() {
            self.append_device_disclosures(&mut rendered);
        }
        self.append_operator_statements(&mut rendered);
        rendered
    }

    /// The same operator references accompany full and short labels (§3.8).
    pub fn append_operator_statements(&self, rendered: &mut String) {
        for statement in &self.operator_statements {
            rendered.push('\n');
            rendered.extend(statement.chars().filter(|c| !c.is_control()));
        }
    }

    /// Short labels, including bridged conversations, omit the ordinary sealed path list.
    pub fn append_device_disclosures(&self, rendered: &mut String) {
        for path in &self.open_paths {
            if path.path == Some(DisclosurePath::FraudulentDevice) {
                rendered.push_str(&format!(" {}.", path.description));
            }
        }
    }

    fn render_base(&self) -> String {
        if self.bound_unavailable_for_label() {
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
            let mut text = String::from(
                "sealed. Sequencer: member-embedded. No remote operator. No independent witnesses.",
            );
            for path in &self.open_paths {
                if path.description != WITNESS_SHORTFALL {
                    text.push_str(&format!(" {}.", path.description));
                }
            }
            return text;
        }
        let mut rendered = match self.label {
            ConfidentialityLabel::HostConfidential => "The host operator cannot read new content in this space unless it compromises a member's device or a declared plaintext service.".into(),
            ConfidentialityLabel::Sealed => format!("Encrypted between the sender's and recipients' devices. The host could obtain content through: {}.", self.open_paths.iter().map(|p| p.description.as_str()).collect::<Vec<_>>().join("; ")),
            ConfidentialityLabel::OpenSealed => "Encrypted between participants and at rest on the broker. Anyone who meets the admission rule can join and read, and that may include the host operator.".into(),
            ConfidentialityLabel::Transparent => TRANSPARENT_TEXT.into(),
        };
        if self.label != ConfidentialityLabel::Sealed {
            for note in self
                .open_paths
                .iter()
                .filter(|p| p.description.starts_with("LR-"))
            {
                rendered.push_str(&format!(" {}.", note.description));
            }
        }
        rendered
    }

    fn bound_unavailable_for_label(&self) -> bool {
        !self.unavailable_bounds.is_empty()
            && matches!(
                self.label,
                ConfidentialityLabel::HostConfidential | ConfidentialityLabel::Sealed
            )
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
const WITNESS_SHORTFALL: &str =
    "fewer than k independent witnesses; host confidentiality unavailable";

const AWAITING_EPOCH: &str = "MLS epoch must advance after removal of the weakening cause";

/// The ways by which the host reads through a member's device itself: it serves the client or
/// holds the key.
fn device_paths(
    certificate: &rtk_proto::DeviceCertificate,
    host: &BTreeSet<OperatingParty>,
) -> impl Iterator<Item = OpenPath> {
    let served = (certificate.client_class == ClientClass::HostTrusting).then(|| OpenPath {
        path: Some(DisclosurePath::HostServedClient),
        description: format!("host-trusting device {}", certificate.device),
    });
    let held = match &certificate.key_custody {
        rtk_types::KeyCustody::OperatedBy(party) if host.contains(party) => Some(OpenPath {
            path: Some(DisclosurePath::FraudulentDevice),
            description: format!("host holds the key of device {}", certificate.device),
        }),
        _ => None,
    };
    served.into_iter().chain(held)
}

fn service_path(service: &Destination, host: &BTreeSet<OperatingParty>) -> Option<OpenPath> {
    service.placement.host_operated(host).then(|| OpenPath {
        path: Some(DisclosurePath::HostOperatedPlaintextService),
        description: if matches!(
            service.placement,
            crate::inventory::Placement::Service { operator: None, .. }
        ) {
            format!(
                "operator unknown, treated as host-operated {}",
                service.name
            )
        } else {
            format!("host-operated {}", service.name)
        },
    })
}

/// Whether the host reads what the members of a space receive: through one of their devices, or
/// through a service that one of them declares (§3.4, §3.5). The label names the same paths.
pub fn host_reads_through_members(
    members: &[rtk_proto::DeviceCertificate],
    services: &[Destination],
    host: &BTreeSet<OperatingParty>,
) -> bool {
    members
        .iter()
        .any(|member| device_paths(member, host).next().is_some())
        || services
            .iter()
            .any(|service| service_path(service, host).is_some())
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
        for open in device_paths(&member.certificate, &input.host_parties) {
            add(open.path, open.description);
        }
        if member.admission.enrollment_host_operated {
            add(
                Some(DisclosurePath::FraudulentDevice),
                format!(
                    "{} (same party as host)",
                    enrollment_disclosure(member.certificate.admitted_by)
                ),
            );
        } else if matches!(member.certificate.admitted_by, Admitter::OrgEnrollment(_)) {
            add(
                Some(DisclosurePath::FraudulentDevice),
                format!(
                    "{} (independence from host unknown)",
                    enrollment_disclosure(member.certificate.admitted_by)
                ),
            );
        }
    }
    for service in &input.plaintext_services {
        if let Some(open) = service_path(service, &input.host_parties) {
            add(open.path, open.description);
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
    if input.operator.declares_release_signer {
        add(
            Some(DisclosurePath::HostServedClient),
            "release trust: same party as host".into(),
        );
    } else if !input.release_trust_independent {
        add(
            Some(DisclosurePath::HostServedClient),
            "release trust: independence from host unknown".into(),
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
        add(None, WITNESS_SHORTFALL.into());
    }
    let mut bounds = input
        .violated_bounds
        .iter()
        .copied()
        .filter(|p| matches!(p, Param::KtMaxStaleness | Param::KtWitnessK))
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

fn weakening_devices(input: &LabelInputs) -> BTreeSet<DeviceId> {
    input
        .roster
        .iter()
        .filter(|member| {
            member.admission.host_satisfiable()
                || member.admission.enrollment_host_operated
                || matches!(member.certificate.admitted_by, Admitter::OrgEnrollment(_))
                || matches!(&member.certificate.key_custody, rtk_types::KeyCustody::OperatedBy(p) if input.host_parties.contains(p))
                || member.certificate.client_class == ClientClass::HostTrusting
        })
        .map(|member| member.certificate.device)
        .collect()
}

fn removal_requires_epoch(
    previous: &HistoryRecord,
    input: &LabelInputs,
    decision: &LabelDecision,
) -> bool {
    previous.weakening_devices.iter().any(|device| {
        !input
            .roster
            .iter()
            .any(|member| member.certificate.device == *device)
    }) || previous.decision.open_paths.iter().any(|path| {
        path.path == Some(DisclosurePath::HostOperatedPlaintextService)
            && !decision.open_paths.contains(path)
    })
}

/// The §4.2 enrollment line shared by space labels and signed directory cards.
pub fn enrollment_disclosure(admitter: Admitter) -> String {
    let source = match admitter {
        Admitter::Device(device) => format!("device {device}"),
        Admitter::RecoverySigner(principal) => format!("recovery signer {principal}"),
        Admitter::OrgEnrollment(org) => org.to_string(),
    };
    format!("admitted by {source} enrollment")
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
    /// Present roster devices whose provenance can open a host-readable path.
    pub weakening_devices: BTreeSet<DeviceId>,
    /// The profile everything of this range was encrypted under. Old ciphertext keeps it (§7.2).
    #[serde(default)]
    pub profile: CryptoProfile,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposureMark {
    pub path: rtk_proto::DisclosurePath,
    pub ledger: LedgerId,
    pub object: DisclosedObject,
    pub time: Timestamp,
    pub possible: bool,
}
/// An append-only record may be disproved by a later reconciler event, never edited or removed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExposureRecord {
    Mark(ExposureMark),
    Refused { ledger: LedgerId, at: Timestamp },
    ConfirmedNotOccurred { ledger: LedgerId, at: Timestamp },
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelHistory {
    ranges: Vec<HistoryRecord>,
    exposures: Vec<ExposureRecord>,
    /// Latest observed state, even when the label range coalesces.
    last_advance: Option<(Position, Generation, Timestamp)>,
    regain_after_epoch: Option<Epoch>,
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
    /// The current range; its generation and position name the beginning of that range.
    pub fn current(&self) -> Option<&HistoryRecord> {
        self.ranges.last()
    }
    pub fn current_generation(&self) -> Option<Generation> {
        self.last_advance.map(|(_, generation, _)| generation)
    }
    /// Latest observed position, including advances coalesced into an existing label range.
    pub fn current_position(&self) -> Option<Position> {
        self.last_advance.map(|(position, _, _)| position)
    }
    /// Import an inviter's declared history without granting it reconciliation authority (§3.5,
    /// §7.10). Existing ranges and exposure records remain; new peer marks can only add exposure.
    /// Retractions are accepted only by the driver's verified journal/reconciler path.
    pub fn merge_declared_snapshot(&self, snapshot: &Self) -> Result<Self, Error> {
        if self.last_advance.is_some_and(|(position, generation, _)| {
            snapshot
                .last_advance
                .is_none_or(|(next, next_generation, _)| {
                    next.seq < position.seq
                        || next.epoch < position.epoch
                        || next_generation < generation
                })
                || snapshot.ranges.iter().any(|range| {
                    range.from.seq > position.seq
                        && (range.from.epoch < position.epoch || range.generation < generation)
                })
        }) {
            return Err(Error::new(
                Outcome::Fenced,
                "label snapshot regresses known position",
            ));
        }
        if snapshot.last_advance.is_some() == snapshot.ranges.is_empty()
            || snapshot.ranges.windows(2).any(|pair| {
                pair[1].from.seq <= pair[0].from.seq
                    || pair[1].from.epoch < pair[0].from.epoch
                    || pair[1].generation < pair[0].generation
                    || pair[1].at < pair[0].at
            })
            || snapshot.current().zip(snapshot.last_advance).is_some_and(
                |(range, (position, generation, at))| {
                    range.from.seq > position.seq
                        || range.from.epoch > position.epoch
                        || range.generation > generation
                        || range.at > at
                },
            )
        {
            return Err(Error::invalid("label snapshot has invalid ranges"));
        }
        let mut merged = snapshot.clone();
        // Ranges describe this observer's evidence and observation time. Another endpoint
        // can disagree about either without contradicting the sequenced position (§3.5).
        // Keep every local range; the inviter can supply only previously unobserved ranges.
        if let Some((position, generation, at)) = self.last_advance {
            merged.ranges = self.ranges.clone();
            // A peer range may start before our cursor and continue beyond it. Split at
            // the first unobserved sequence so coalescing cannot erase that continuation.
            // The known epoch/generation are lower bounds until the next peer boundary.
            if snapshot
                .current_position()
                .is_some_and(|next| next.seq > position.seq)
                && let Some(next_seq) = position.seq.0.checked_add(1).map(Seq)
                && let Some(peer) = snapshot
                    .ranges
                    .iter()
                    .rev()
                    .find(|range| range.from.seq <= position.seq)
                && snapshot
                    .ranges
                    .iter()
                    .find(|range| range.from.seq > position.seq)
                    .is_none_or(|range| range.from.seq > next_seq)
                && self.current().is_none_or(|local| {
                    local.decision != peer.decision
                        || local.host_exports_enabled != peer.host_exports_enabled
                        || local.weakening_devices != peer.weakening_devices
                        || local.profile != peer.profile
                })
            {
                let mut continuation = peer.clone();
                continuation.from = Position {
                    epoch: position.epoch,
                    seq: next_seq,
                };
                continuation.generation = continuation.generation.max(generation);
                continuation.at = continuation.at.max(at);
                merged.ranges.push(continuation);
            }
            merged.ranges.extend(
                snapshot
                    .ranges
                    .iter()
                    .filter(|range| range.from.seq > position.seq)
                    .cloned()
                    .map(|mut range| {
                        range.at = range.at.max(at);
                        range
                    }),
            );
            if let Some((_, _, next_at)) = &mut merged.last_advance {
                *next_at = (*next_at).max(at);
            }
        }
        // Only a subsequent, observed MLS epoch can discharge a known regain barrier.
        merged.regain_after_epoch = self.regain_after_epoch.max(snapshot.regain_after_epoch);
        merged.exposures = self.exposures.clone();
        for record in &snapshot.exposures {
            if let ExposureRecord::Mark(mark) = record {
                merged.mark(mark.clone());
            }
        }
        Ok(merged)
    }
    /// Apply an observed sequenced state. A driver cannot replace an earlier range through this API.
    pub fn advance(
        &mut self,
        from: Position,
        generation: Generation,
        input: &LabelInputs,
        now: Timestamp,
    ) -> Result<&HistoryRecord, Error> {
        self.advance_with_combinations(from, generation, input, None, now)
    }
    /// Use the same observed combination projection as execution and presentation (§23.3).
    pub fn advance_with_combinations(
        &mut self,
        from: Position,
        generation: Generation,
        input: &LabelInputs,
        facts: Option<&crate::ConfigFacts>,
        now: Timestamp,
    ) -> Result<&HistoryRecord, Error> {
        // Wall clocks can step backwards and peers can be within the allowed skew (§17.3).
        // Sequence/epoch/generation fence the history; observation time only qualifies it.
        let observed_at = self.last_advance.map_or(now, |(_, _, at)| now.max(at));
        let mut decision = evaluate(input, now);
        if let Some(facts) = facts {
            crate::combinations::apply_reductions(&mut decision, facts);
        }
        let weakening_devices = weakening_devices(input);
        let mut regain_after_epoch = self.regain_after_epoch.filter(|epoch| from.epoch <= *epoch);
        if let Some((position, previous_generation, _)) = self.last_advance {
            if from.seq <= position.seq
                || from.epoch < position.epoch
                || generation < previous_generation
            {
                return Err(Error::new(
                    Outcome::Fenced,
                    "label history must advance monotonically",
                ));
            }
            let previous = self
                .current()
                .ok_or_else(|| Error::invalid("empty label history"))?;
            if previous.decision.label == ConfidentialityLabel::HostConfidential
                && decision.label != ConfidentialityLabel::HostConfidential
                && input.host_readable_exports_enabled
                && generation <= previous_generation
            {
                return Err(Error::prohibited("PC-05"));
            }
            if removal_requires_epoch(previous, input, &decision) && from.epoch == position.epoch {
                regain_after_epoch = Some(from.epoch);
            }
        }
        if decision.label == ConfidentialityLabel::HostConfidential && regain_after_epoch.is_some()
        {
            decision.label = ConfidentialityLabel::Sealed;
            decision.open_paths.push(OpenPath {
                path: None,
                description: AWAITING_EPOCH.into(),
            });
        }
        self.last_advance = Some((from, generation, observed_at));
        self.regain_after_epoch = regain_after_epoch;
        let should_coalesce = self.current().is_some_and(|previous| {
            previous.decision == decision
                && previous.host_exports_enabled == input.host_readable_exports_enabled
                && previous.weakening_devices == weakening_devices
                && previous.profile == input.profile
        });
        if should_coalesce {
            return self
                .current()
                .ok_or_else(|| Error::invalid("empty label history"));
        }
        self.ranges.push(HistoryRecord {
            from,
            generation,
            at: observed_at,
            decision,
            host_exports_enabled: input.host_readable_exports_enabled,
            weakening_devices,
            profile: input.profile,
        });
        self.current()
            .ok_or_else(|| Error::invalid("empty label history"))
    }
    /// Whether a sequenced removal is waiting for the MLS epoch to advance.
    pub fn awaiting_epoch(&self, epoch: Epoch) -> bool {
        self.regain_after_epoch
            .is_some_and(|barrier| epoch <= barrier)
    }
    /// Apply the same epoch barrier to a current presentation before another message sequences.
    /// Refreshing a service declaration cannot make the displayed claim stronger than execution.
    pub fn qualify_current(&self, input: &LabelInputs, epoch: Epoch, decision: &mut LabelDecision) {
        let pending = self
            .regain_after_epoch
            .is_some_and(|barrier| epoch <= barrier)
            || self.last_advance.is_some_and(|(position, _, _)| {
                epoch == position.epoch
                    && self
                        .current()
                        .is_some_and(|previous| removal_requires_epoch(previous, input, decision))
            });
        if decision.label == ConfidentialityLabel::HostConfidential && pending {
            decision.label = ConfidentialityLabel::Sealed;
            decision.open_paths.push(OpenPath {
                path: None,
                description: AWAITING_EPOCH.into(),
            });
        }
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
        if Some(generation) != self.current_generation() {
            return Err(Error::new(
                Outcome::Fenced,
                "disclosure uses another policy generation",
            ));
        }
        if host_readable && current.decision.label == ConfidentialityLabel::HostConfidential {
            return Err(Error::prohibited("PC-05"));
        }
        if host_readable && !current.host_exports_enabled {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "host-readable exports are disabled by policy",
            ));
        }
        Ok(())
    }

    pub fn check_host_disclosure(
        &self,
        path: HostDisclosurePath,
        generation: Generation,
    ) -> Result<(), Error> {
        if !crate::catalog::EXPOSURE_PATHS
            .iter()
            .any(|entry| entry.kind == path.exposure_kind())
        {
            return Err(Error::invalid("unregistered disclosure path"));
        }
        if matches!(path, HostDisclosurePath::HostTerminatedIngest) {
            let current = self
                .current()
                .ok_or_else(|| Error::new(Outcome::PolicyInputStale, "no sequenced label"))?;
            if Some(generation) != self.current_generation() {
                return Err(Error::new(
                    Outcome::Fenced,
                    "disclosure uses another policy generation",
                ));
            }
            if current.decision.label == ConfidentialityLabel::HostConfidential {
                return Err(Error::prohibited("PC-05"));
            }
            return Ok(());
        }
        self.check_disclosure(true, generation)
    }
    pub(crate) fn mark(&mut self, mark: ExposureMark) {
        let same = self.exposures.iter().rev().find_map(|entry| match entry {
            ExposureRecord::Mark(existing) if existing.ledger == mark.ledger => {
                Some(existing == &mark)
            }
            _ => None,
        });
        if same != Some(true) {
            self.exposures.push(ExposureRecord::Mark(mark));
        }
    }
    pub(crate) fn refused(&mut self, ledger: LedgerId, at: Timestamp) {
        let refusal = ExposureRecord::Refused { ledger, at };
        if !self.exposures.contains(&refusal) {
            self.exposures.push(refusal);
        }
    }
    pub(crate) fn not_occurred(&mut self, ledger: LedgerId, at: Timestamp) {
        self.exposures
            .push(ExposureRecord::ConfirmedNotOccurred { ledger, at });
    }
    /// Which profile each range was encrypted under (§7.2).
    pub fn render_profiles(&self) -> String {
        let mut starts: Vec<&HistoryRecord> = Vec::new();
        for range in &self.ranges {
            if starts
                .last()
                .is_none_or(|last| last.profile != range.profile)
            {
                starts.push(range);
            }
        }
        let mut out = String::new();
        for (index, range) in starts.iter().enumerate() {
            let until = starts.get(index + 1);
            out.push_str(&match (index, until) {
                (0, None) => format!("Encryption profile: `{}`.", range.profile.name()),
                (_, None) => format!(
                    " Encryption profile since epoch {}: `{}`.",
                    range.from.epoch.0,
                    range.profile.name()
                ),
                (index, Some(next)) => format!(
                    "{}Encryption profile in epochs {} to {}: `{}`.",
                    if index == 0 { "" } else { " " },
                    range.from.epoch.0,
                    next.from.epoch.0.saturating_sub(1),
                    range.profile.name()
                ),
            });
        }
        if let Some(last) = starts.last() {
            out.push(' ');
            out.push_str(last.profile.protection());
        }
        out
    }
    pub fn render(&self) -> String {
        let Some(last) = self.current() else {
            return "No sequenced label history.".into();
        };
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
        let mut out = if last.decision.label == ConfidentialityLabel::HostConfidential {
            if qualified {
                format!(
                    "Host-confidential since epoch {}.",
                    current_start.from.epoch.0
                )
            } else {
                "Host-confidential.".into()
            }
        } else {
            format!(
                "{} since epoch {}.",
                last.decision.label, current_start.from.epoch.0
            )
        };
        for pair in self.ranges.windows(2) {
            if let [a, b] = pair {
                if a.from.epoch == b.from.epoch {
                    out.push_str(&format!(
                        " Epoch {} (seq {} to {}): {}.",
                        a.from.epoch.0,
                        a.from.seq.0,
                        b.from.seq.0.saturating_sub(1),
                        a.decision.label
                    ));
                } else {
                    out.push_str(&format!(
                        " Epochs {} to {}: {}.",
                        a.from.epoch.0,
                        b.from.epoch.0.saturating_sub(1),
                        a.decision.label
                    ));
                }
                if !a.decision.open_paths.is_empty() {
                    out.push_str(&format!(
                        " Cause: {}.",
                        a.decision
                            .open_paths
                            .iter()
                            .map(|p| p.description.as_str())
                            .collect::<Vec<_>>()
                            .join("; ")
                    ));
                }
            }
        }
        let mut latest_marks = BTreeMap::new();
        let mut ended = BTreeMap::new();
        for exposure in &self.exposures {
            match exposure {
                ExposureRecord::Mark(mark) => {
                    latest_marks
                        .entry(mark.ledger)
                        .and_modify(|(latest, _)| *latest = mark)
                        .or_insert((mark, mark.time));
                }
                ExposureRecord::Refused { ledger, at } => {
                    ended.insert(*ledger, ("was refused", *at));
                }
                ExposureRecord::ConfirmedNotOccurred { ledger, at } => {
                    ended.insert(*ledger, ("did not occur according to the reconciler", *at));
                }
            }
        }
        for (mark, first_at) in latest_marks.values() {
            if ended.contains_key(&mark.ledger) {
                continue;
            }
            match &mark.path {
                rtk_proto::DisclosurePath::HostEnlistment(service) => {
                    out.push_str(&format!(
                        " Host service enrollment ({service:?}) recorded on {}.",
                        date_text(*first_at)
                    ));
                    continue;
                }
                rtk_proto::DisclosurePath::HostIngest => {
                    out.push_str(&format!(
                        " Host-terminated inbound event recorded on {}.",
                        date_text(*first_at)
                    ));
                    continue;
                }
                _ => {}
            }
            out.push_str(&format!(
                " {} {}delivered to a host-operated sink on {}.",
                object_text(&mark.object),
                if mark.possible { "possibly " } else { "was " },
                date_text(*first_at)
            ));
        }
        for (ledger, (status, at)) in ended {
            let object = latest_marks
                .get(&ledger)
                .map(|(mark, _)| object_text(&mark.object))
                .unwrap_or_else(|| "Host disclosure attempt".into());
            out.push_str(&format!(
                " {object} (ledger {}) {status} on {}. The audit record is retained.",
                ledger_text(ledger),
                date_text(at)
            ));
        }
        out.trim().to_owned()
    }
}

fn object_text(object: &DisclosedObject) -> String {
    match object {
        DisclosedObject::Message(message) => {
            format!("Message {} (seq {})", message.space, message.seq.0)
        }
        DisclosedObject::ThreadRange { thread, from, to } => {
            format!("Thread {thread} (seq {} to {})", from.0, to.0)
        }
        DisclosedObject::Space => "Space".into(),
    }
}

fn ledger_text(ledger: LedgerId) -> String {
    let mut text = String::with_capacity(32);
    for byte in ledger.as_bytes() {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn date_text(timestamp: Timestamp) -> String {
    let days = timestamp.as_millis() / DurationMs::from_days(1).as_millis();
    let Ok(days) = i64::try_from(days) else {
        return "far-future".into();
    };
    // Howard Hinnant's civil-from-days conversion, with the Unix epoch as day zero.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let month = match month {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        _ => "Dec",
    };
    format!("{day} {month}")
}
