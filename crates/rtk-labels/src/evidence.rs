//! Per-capability, per-build evidence status and claim gating (§23.1–23.5).
use crate::Error;
use rtk_crypto::{KeyClass, Signature, StatementClass, VerifyingKey};
use rtk_types::{CapabilityId, EvidenceStatus, HasOutcome, Outcome, Param, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub mod results;
pub use results::{EvidenceKind, EvidenceRun, ResultRecord, ResultTarget, RunOutcome};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvidenceRequirement {
    None,
    SecurityGuarantee,
    VerifiedClaim,
    Interoperability,
    StorageRecovery,
    CrossOs,
    BoundUseOpacity,
    Ceremony,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityEvidence {
    pub capability: CapabilityId,
    pub statuses: BTreeSet<EvidenceStatus>,
    pub requirement: EvidenceRequirement,
    pub configuration: String,
}
impl CapabilityEvidence {
    pub fn new(
        capability: CapabilityId,
        requirement: EvidenceRequirement,
        configuration: impl Into<String>,
    ) -> Self {
        Self {
            capability,
            statuses: BTreeSet::new(),
            requirement,
            configuration: configuration.into(),
        }
    }
    pub fn records(&self, status: EvidenceStatus) -> bool {
        self.statuses.contains(&status)
    }
    pub fn meets_requirement(&self) -> bool {
        !self.statuses.is_empty()
            && !self.records(EvidenceStatus::Unimplemented)
            && !self.records(EvidenceStatus::Unreviewed)
            && (!matches!(
                self.capability.as_str(),
                "store.e1"
                    | "store.postgres.fenced"
                    | "journal.authority.first"
                    | "journal.evidence"
                    | "identity.recovery"
            ) || self.records(EvidenceStatus::OperationallyTested))
            && (!review_gated(&self.capability) || self.records(EvidenceStatus::Reviewed))
            && self
                .required_statuses()
                .iter()
                .all(|status| self.records(*status))
    }
    fn required_statuses(&self) -> &'static [EvidenceStatus] {
        match self.requirement {
            EvidenceRequirement::None => &[],
            EvidenceRequirement::SecurityGuarantee => &[
                EvidenceStatus::Rehearsed,
                EvidenceStatus::ImplementationTested,
                EvidenceStatus::Reviewed,
            ],
            EvidenceRequirement::VerifiedClaim => &[
                EvidenceStatus::Rehearsed,
                EvidenceStatus::ImplementationTested,
            ],
            EvidenceRequirement::Interoperability => &[EvidenceStatus::InteropTested],
            EvidenceRequirement::StorageRecovery => &[EvidenceStatus::OperationallyTested],
            EvidenceRequirement::CrossOs => &[EvidenceStatus::ImplementationTested],
            EvidenceRequirement::BoundUseOpacity => {
                &[EvidenceStatus::Reviewed, EvidenceStatus::Rehearsed]
            }
            EvidenceRequirement::Ceremony => &[EvidenceStatus::Reviewed],
        }
    }
    pub fn best_status(&self) -> EvidenceStatus {
        if self.statuses.contains(&EvidenceStatus::Unimplemented) {
            EvidenceStatus::Unimplemented
        } else if review_gated(&self.capability) && !self.records(EvidenceStatus::Reviewed) {
            EvidenceStatus::Unreviewed
        } else if self.meets_requirement() {
            // Operationally-tested is a drill status; keep the most informative present status.
            self.statuses
                .iter()
                .rev()
                .copied()
                .next()
                .unwrap_or(EvidenceStatus::ImplementedUnproven)
        } else if self.statuses.contains(&EvidenceStatus::Unreviewed) {
            EvidenceStatus::Unreviewed
        } else if self.statuses.is_empty() {
            EvidenceStatus::Unimplemented
        } else {
            self.statuses
                .iter()
                .max()
                .copied()
                .unwrap_or(EvidenceStatus::ImplementedUnproven)
        }
    }
    pub fn claim_label(&self, promised: &str) -> String {
        if self.meets_requirement() {
            promised.into()
        } else {
            "unproven in this build".into()
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairCoverage {
    pub first: CapabilityId,
    pub second: CapabilityId,
    pub first_class: String,
    pub second_class: String,
    pub covered: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupCoverage {
    pub id: String,
    pub covered: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceManifest {
    pub build_hash: [u8; 32],
    pub configuration: String,
    pub capabilities: BTreeMap<CapabilityId, CapabilityEvidence>,
    pub security_relevant_set: BTreeSet<CapabilityId>,
    pub outside_security_relevant_set: BTreeSet<CapabilityId>,
    pub parameter_partitions: BTreeMap<CapabilityId, Vec<String>>,
    pub pairs: Vec<PairCoverage>,
    pub groups: Vec<GroupCoverage>,
    pub bound_parameters: BTreeSet<Param>,
    /// Actual result artifacts, including failed and skipped cases. Covered by the signature;
    /// statuses and coverage are recomputed from these records during verification.
    pub results: Vec<ResultRecord>,
    /// The release authority's signature over every field above.
    pub signature: Option<Signature>,
    /// Those of the other release signers over the same fields (§7.8: k of n sign a release).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cosignatures: Vec<Signature>,
}

/// Named high-risk groups from §23.3. A manifest lists all of them, including those not run.
pub const NAMED_GROUPS: &[&str] = &[
    "NG-01", "NG-02", "NG-03", "NG-04", "NG-05", "NG-06", "NG-07", "NG-08", "NG-09", "NG-10",
    "NG-11", "NG-12", "NG-13", "NG-14", "NG-15", "NG-16", "NG-17", "NG-18", "NG-19", "NG-20",
    "NG-21",
];

/// Ratatoskr-designed protocols whose claims stay `unreviewed` until an independent review is
/// recorded. The list is intentionally explicit so a new capability cannot silently bypass the
/// review gate.
pub const REVIEW_GATED: &[&str] = &[
    "controller.set",
    "secret.budget.partitioned",
    "secret.budget.sequenced",
    "reporting.franking",
    "identity.recovery",
    "identity.key-material-binding",
    "extension.endpoint",
    "extension.broker",
    "core.signature-binding",
    "core.admission-validation",
    "core.verification-states",
    "core.secret-handle-gate",
    "core.security-bounds",
    "journal.evidence",
    "reach.r0",
    "reach.r1",
    "reach.r2",
    "journal.authority.first",
    "secret.s2.bound",
    "secret.s2.contained",
    "bridge.email.relay-sealed.hp",
    "ceremony.cli",
    "ceremony.frontend",
    "identity.device-code",
    "consent.manifest",
    "consent.bridge-opt-in",
    rtk_types::capabilities::SPACE_CONTROLS,
    "space.direct",
    "space.bridged-pair",
    "space.transparent",
    "locator",
    "register",
    "link.l0",
    "link.l1",
    "link.l2",
    "link.l3",
    "webhook.ping",
    "store.postgres.fenced",
    rtk_types::capabilities::STORE_E1,
    rtk_types::capabilities::FILE_USE,
    "call.sframe",
];

/// The four records required before a first-party interpreter may replace the reference runtime.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterpreterSwapGate {
    pub spec_suite_passed: bool,
    pub differential_fuzzing_completed: bool,
    pub independent_review_recorded: bool,
    pub owner_accepted_obligations: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterpreterGateProperty {
    pub name: String,
    pub assurance: crate::guarantees::AssuranceLevel,
    pub holds: bool,
}
impl InterpreterSwapGate {
    /// A failed default-runtime gate is also visible to labels, not only a typed refusal.
    pub fn evidence_label(&self) -> &'static str {
        if self.authorize().is_ok() {
            "interpreter gate satisfied"
        } else {
            "unproven in this build"
        }
    }
    pub fn authorize(&self) -> Result<(), Error> {
        for property in self.properties() {
            if !property.holds {
                return Err(Error::new(
                    Outcome::PolicyDenied,
                    format!("interpreter gate missing {} record", property.name),
                ));
            }
        }
        Ok(())
    }

    pub fn properties(&self) -> Vec<InterpreterGateProperty> {
        vec![
            InterpreterGateProperty {
                name: "spec-suite".into(),
                assurance: crate::guarantees::AssuranceLevel::Enforced,
                holds: self.spec_suite_passed,
            },
            InterpreterGateProperty {
                name: "differential-fuzzing".into(),
                assurance: crate::guarantees::AssuranceLevel::Enforced,
                holds: self.differential_fuzzing_completed,
            },
            InterpreterGateProperty {
                name: "independent-review".into(),
                assurance: crate::guarantees::AssuranceLevel::Enforced,
                holds: self.independent_review_recorded,
            },
            InterpreterGateProperty {
                name: "named-owner".into(),
                assurance: crate::guarantees::AssuranceLevel::Enforced,
                holds: self.owner_accepted_obligations,
            },
        ]
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VettingRecord {
    pub component: String,
    pub release: String,
    pub enabled_features: Vec<String>,
    pub review_scope: String,
    pub reviewer: String,
    pub reviewed_at: Timestamp,
    pub open_findings: Vec<String>,
    pub update_policy: String,
}
impl VettingRecord {
    /// A current record matches the installed component, exact release and feature set.
    /// Open findings remain part of that record; "vetted" does not claim an absence of findings.
    pub fn require(
        component: &str,
        release: &str,
        enabled_features: &BTreeSet<String>,
        now: Timestamp,
        record: Option<&Self>,
    ) -> Result<(), Error> {
        let valid_text = |text: &str| {
            !text.trim().is_empty() && text.len() <= 1024 && !text.chars().any(char::is_control)
        };
        if record.is_some_and(|r| {
            let features: BTreeSet<_> = r.enabled_features.iter().cloned().collect();
            r.component == component
                && r.release == release
                && features == *enabled_features
                && features.len() == r.enabled_features.len()
                && features.iter().all(|f| valid_text(f))
                && [
                    r.component.as_str(),
                    r.release.as_str(),
                    r.review_scope.as_str(),
                    r.reviewer.as_str(),
                    r.update_policy.as_str(),
                ]
                .iter()
                .all(|s| valid_text(s))
                && r.reviewed_at <= now
                && r.open_findings.iter().all(|finding| valid_text(finding))
        }) {
            Ok(())
        } else {
            Err(Error::new(
                Outcome::CapabilityAbsent,
                format!("no-vetting-record:{component}"),
            ))
        }
    }
}

/// Require a registered capability proven by this build's verified manifest. This is the
/// evidence gate; runtime availability and deployment conditions are checked by the driver.
pub fn require_capability(id: &str, manifest: Option<&VerifiedManifest>) -> Result<(), Error> {
    let definition = rtk_types::capabilities::lookup(id)
        .ok_or_else(|| Error::new(Outcome::CapabilityAbsent, "unregistered capability"))?;
    if definition.is_withdrawn() {
        return Err(Error::new(
            Outcome::CapabilityWithdrawn {
                id: definition.capability_id(),
            },
            "capability withdrawn",
        ));
    }
    if manifest.is_some_and(|checked| {
        checked
            .manifest()
            .capabilities
            .get(&definition.capability_id())
            .is_some_and(CapabilityEvidence::meets_requirement)
    }) {
        Ok(())
    } else {
        Err(Error::new(
            Outcome::CapabilityAbsent,
            "unproven in this build",
        ))
    }
}

const OPTIONAL_SECURITY_RELEVANT: &[&str] = &[
    "store.restore",
    "store.succession",
    "identity.recovery",
    "tls.renewal",
    "reporting.franking",
    "secret.s1",
    "secret.s2.bound",
    "secret.s2.contained",
    "secret.budget.partitioned",
    "secret.budget.sequenced",
    "link.l0",
    "link.l1",
    "link.l2",
    "link.l3",
    rtk_types::capabilities::BRIDGE_PLATFORMS,
    "bridge.notify.fixed",
    "bridge.email.relay-sealed.hp",
    "webhook.ping",
    "reach.r0",
    "reach.r1",
    "reach.r2",
    "consent.manifest",
    "consent.bridge-opt-in",
    "ceremony.cli",
    "ceremony.frontend",
    "identity.device-code",
    "call.sframe",
    "store.postgres.fenced",
    rtk_types::capabilities::STORE_E1,
    rtk_types::capabilities::FILE_USE,
    rtk_types::capabilities::WAKE_JOIN,
];

fn review_gated(id: &CapabilityId) -> bool {
    REVIEW_GATED.contains(&id.as_str()) || id.as_str().starts_with("secret.adapter.")
}

fn is_security_relevant(id: &CapabilityId) -> bool {
    let Some(definition) = rtk_types::capabilities::lookup(id.as_str()) else {
        return false;
    };
    if definition.is_withdrawn() {
        return false;
    }
    matches!(
        definition.kind(),
        rtk_types::capabilities::CapabilityKind::MandatorySecurity
            | rtk_types::capabilities::CapabilityKind::SpaceRequired
    ) || OPTIONAL_SECURITY_RELEVANT.contains(&id.as_str())
        || id.as_str().starts_with("secret.adapter.")
}

fn parameter_classes(id: &CapabilityId) -> Vec<String> {
    let classes: &[&str] = match id.as_str() {
        "core.admission-validation" => &["native", "host-trusting"],
        "secret.s2.bound" | "secret.s2.contained" => &["SC-1", "SC-2", "SC-3"],
        "secret.budget.partitioned" => &["partitioned"],
        "secret.budget.sequenced" => &["sequenced"],
        "consent.manifest" | "consent.bridge-opt-in" => &["fresh", "stale"],
        rtk_types::capabilities::BRIDGE_PLATFORMS => &["chat", "email", "phone"],
        "bridge.notify.fixed" => &["notify"],
        "bridge.email.relay-sealed.hp" => &["relay-sealed"],
        "store.postgres.fenced" => &["postgres"],
        "link.l0" => &["L0"],
        "link.l1" => &["L1"],
        "link.l2" => &["L2"],
        "link.l3" => &["L3"],
        "reach.r0" => &["R0"],
        "reach.r1" => &["R1"],
        "reach.r2" => &["R2"],
        _ => &["default"],
    };
    classes.iter().map(|class| (*class).into()).collect()
}

/// A manifest after its signature, build hash, and configuration have been checked. Claims can
/// only be made through this type; a deserialized or hand-edited manifest is never sufficient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedManifest(EvidenceManifest);

impl VerifiedManifest {
    pub fn manifest(&self) -> &EvidenceManifest {
        &self.0
    }

    pub fn claim(&self, id: &CapabilityId, promised: &str) -> Result<Claim, Error> {
        let e = self.0.capabilities.get(id).ok_or_else(|| {
            Error::new(
                Outcome::UnsupportedRequirement { id: id.clone() },
                "capability absent",
            )
        })?;
        Ok(Claim {
            capability: id.clone(),
            promised: promised.into(),
            label: e.claim_label(promised),
            status: e.best_status(),
        })
    }
}

impl VerifiedManifest {
    pub(crate) fn evidence_for(
        &self,
        id: &str,
        requirement: EvidenceRequirement,
    ) -> (EvidenceStatus, bool) {
        self.0
            .capabilities
            .values()
            .find(|e| e.capability.as_str() == id)
            .map_or((EvidenceStatus::Unimplemented, false), |e| {
                let mut e = e.clone();
                e.requirement = requirement;
                let measured = requirement != EvidenceRequirement::VerifiedClaim
                    || self.0.results.iter().any(|record| {
                        let run = record.run();
                        matches!(&run.target, ResultTarget::Capability(target) if target == &e.capability)
                            && run.kind == EvidenceKind::RuntimeFaultInjectionAndTrace
                            && run.outcome == RunOutcome::Passed
                            && run.case.strip_prefix("detection-latency-ms=").is_some_and(|value| value.parse::<u64>().is_ok())
                    });
                (e.best_status(), measured && e.meets_requirement())
            })
    }
}
impl EvidenceManifest {
    pub fn new(build_hash: [u8; 32], configuration: impl Into<String>) -> Self {
        let configuration = configuration.into();
        let mut capabilities = BTreeMap::new();
        for def in rtk_types::capabilities::all() {
            let id = def.capability_id();
            let mut evidence = CapabilityEvidence::new(
                id.clone(),
                match id.as_str() {
                    name if name.starts_with("interop.") => EvidenceRequirement::Interoperability,
                    "ceremony.frontend" | "ceremony.cli" => EvidenceRequirement::Ceremony,
                    "store.restore" | "store.succession" | "tls.renewal" | "identity.recovery" => {
                        EvidenceRequirement::StorageRecovery
                    }
                    name if name.starts_with("secret.adapter.") => {
                        EvidenceRequirement::BoundUseOpacity
                    }
                    _ => EvidenceRequirement::SecurityGuarantee,
                },
                configuration.clone(),
            );
            evidence.statuses.insert(EvidenceStatus::Unimplemented);
            if review_gated(&id) {
                evidence.statuses.insert(EvidenceStatus::Unreviewed);
            }
            capabilities.insert(id, evidence);
        }
        let security_relevant_set: BTreeSet<CapabilityId> = rtk_types::capabilities::all()
            .map(|def| def.capability_id())
            .filter(is_security_relevant)
            .collect();
        let all_capabilities: BTreeSet<CapabilityId> = rtk_types::capabilities::all()
            .filter(|def| !def.is_withdrawn())
            .map(|def| def.capability_id())
            .collect();
        let outside_security_relevant_set = all_capabilities
            .difference(&security_relevant_set)
            .cloned()
            .collect();
        let bound_parameters = rtk_types::defaults::all()
            .filter(|spec| spec.kind == rtk_types::defaults::BoundKind::Security)
            .map(|spec| spec.param)
            .collect();
        let parameter_partitions: BTreeMap<CapabilityId, Vec<String>> = security_relevant_set
            .iter()
            .map(|id| (id.clone(), parameter_classes(id)))
            .collect();
        let mut pairs = Vec::new();
        let ids: Vec<_> = security_relevant_set.iter().cloned().collect();
        for (index, first) in ids.iter().enumerate() {
            for second in ids.iter().skip(index + 1) {
                for first_class in &parameter_partitions[first] {
                    for second_class in &parameter_partitions[second] {
                        pairs.push(PairCoverage {
                            first: first.clone(),
                            second: second.clone(),
                            first_class: first_class.clone(),
                            second_class: second_class.clone(),
                            covered: false,
                        });
                    }
                }
            }
        }
        let groups = NAMED_GROUPS
            .iter()
            .map(|id| GroupCoverage {
                id: (*id).into(),
                covered: false,
            })
            .collect();
        Self {
            build_hash,
            configuration,
            capabilities,
            security_relevant_set,
            outside_security_relevant_set,
            parameter_partitions,
            pairs,
            groups,
            bound_parameters,
            results: Vec::new(),
            signature: None,
            cosignatures: Vec::new(),
        }
    }
    pub fn add_capability(&mut self, evidence: CapabilityEvidence) {
        self.capabilities
            .insert(evidence.capability.clone(), evidence);
    }
    pub fn set_status(&mut self, id: &CapabilityId, status: EvidenceStatus) -> Result<(), Error> {
        let evidence = self.capabilities.get_mut(id).ok_or_else(|| {
            Error::new(
                Outcome::UnsupportedRequirement { id: id.clone() },
                "capability absent from evidence manifest",
            )
        })?;
        if status != EvidenceStatus::Unimplemented {
            evidence.statuses.remove(&EvidenceStatus::Unimplemented);
        }
        if status == EvidenceStatus::Reviewed {
            evidence.statuses.remove(&EvidenceStatus::Unreviewed);
        }
        evidence.statuses.insert(status);
        Ok(())
    }

    /// A security-relevant provider replacement invalidates dependent evidence until the new
    /// build reruns its evidence set. Regenerate the signed manifest with `from_results` after
    /// that rerun; changing this in-memory status cannot produce new build evidence.
    pub fn replace_security_provider(&mut self, dependent: &[CapabilityId]) {
        for id in dependent {
            if let Some(evidence) = self.capabilities.get_mut(id) {
                evidence.statuses.clear();
                evidence
                    .statuses
                    .insert(EvidenceStatus::ImplementedUnproven);
                if review_gated(id) {
                    evidence.statuses.insert(EvidenceStatus::Unreviewed);
                }
            }
        }
    }
    pub fn verify_signature(&self, key: &VerifyingKey) -> Result<(), Error> {
        let signature = self.signature.as_ref().ok_or_else(|| {
            Error::new(
                Outcome::SignatureInvalid,
                "evidence manifest signature missing",
            )
        })?;
        key.verify(
            StatementClass::new("ratatoskr.evidence-manifest", KeyClass::ReleaseSigner),
            &self.signing_view(),
            signature,
        )
        .map_err(|e| Error::new(e.outcome(), "evidence manifest signature"))?;
        Ok(())
    }
    fn signing_view(&self) -> Self {
        let mut view = self.clone();
        view.signature = None;
        view.cosignatures.clear();
        view
    }

    /// Join what other release signers signed of the same manifest. One that says anything else is
    /// refused, whatever its signature.
    pub fn cosign(&mut self, other: Self) -> Result<(), Error> {
        if other.signing_view() != self.signing_view() {
            return Err(Error::invalid(
                "the signers signed different evidence manifests",
            ));
        }
        self.cosignatures
            .extend(other.signature.into_iter().chain(other.cosignatures));
        Ok(())
    }

    /// [`Self::verify`] for the release's own rule (§7.8): at least `threshold` of the pinned
    /// `release_keys` signed this manifest. A signer counts once.
    pub fn verify_threshold(
        &self,
        release_keys: &[VerifyingKey],
        threshold: usize,
        expected_build_hash: &[u8; 32],
        expected_configuration: &str,
    ) -> Result<VerifiedManifest, Error> {
        // As many signatures as there can be signers; more is no manifest of a release.
        const MAX_COSIGNATURES: usize = 32;
        if self.cosignatures.len() > MAX_COSIGNATURES {
            return Err(Error::invalid("too many evidence manifest signatures"));
        }
        let mut single = self.signing_view();
        let mut signers = BTreeSet::new();
        let mut verified = None;
        for signature in self.signature.iter().chain(&self.cosignatures) {
            single.signature = Some(*signature);
            let Some(key) = release_keys
                .iter()
                .find(|key| single.verify_signature(key).is_ok())
            else {
                continue;
            };
            if signers.insert(key.to_bytes()) && verified.is_none() {
                verified = Some(single.verify(key, expected_build_hash, expected_configuration)?);
            }
        }
        verified
            .filter(|_| signers.len() >= threshold.max(1))
            .ok_or_else(|| {
                Error::new(
                    Outcome::SignatureInvalid,
                    "evidence manifest lacks the threshold of the release signers",
                )
            })
    }

    /// Validate the manifest's shape. This method intentionally does not authorize claims: the
    /// caller must use `verify` with the release key and expected build context.
    pub fn validate(&self) -> Result<(), Error> {
        self.check_result_derivation()?;
        if self.capabilities.iter().any(|(id, evidence)| {
            &evidence.capability != id || evidence.configuration != self.configuration
        }) {
            return Err(Error::invalid(
                "capability evidence does not match its manifest context",
            ));
        }
        if self
            .capabilities
            .keys()
            .any(|id| rtk_types::capabilities::lookup(id.as_str()).is_none())
        {
            return Err(Error::invalid("unknown capability in evidence manifest"));
        }
        for def in rtk_types::capabilities::all() {
            if !self.capabilities.contains_key(&def.capability_id()) {
                return Err(Error::invalid(
                    "evidence manifest omits a registered capability",
                ));
            }
        }
        for spec in rtk_types::defaults::all()
            .filter(|spec| spec.kind == rtk_types::defaults::BoundKind::Security)
        {
            if !self.bound_parameters.contains(&spec.param) {
                return Err(Error::invalid("evidence manifest omits a security bound"));
            }
        }
        let all_capabilities: BTreeSet<_> = rtk_types::capabilities::all()
            .filter(|def| !def.is_withdrawn())
            .map(|def| def.capability_id())
            .collect();
        let expected_security: BTreeSet<_> = all_capabilities
            .iter()
            .filter(|id| is_security_relevant(id))
            .cloned()
            .collect();
        if self.security_relevant_set != expected_security {
            return Err(Error::invalid(
                "evidence manifest security-relevant set is incomplete",
            ));
        }
        let expected_outside: BTreeSet<_> = all_capabilities
            .difference(&expected_security)
            .cloned()
            .collect();
        if self.outside_security_relevant_set != expected_outside {
            return Err(Error::invalid(
                "evidence manifest outside-security-relevant set is incomplete",
            ));
        }
        if self.parameter_partitions.len() != expected_security.len()
            || expected_security.iter().any(|id| {
                self.parameter_partitions
                    .get(id)
                    .is_none_or(|classes| classes.is_empty())
            })
        {
            return Err(Error::invalid(
                "evidence manifest parameter partitions are incomplete",
            ));
        }
        // check_result_derivation already compares every pair and group with
        // the canonical list, including every parameter class.
        if self.groups.len() != NAMED_GROUPS.len()
            || NAMED_GROUPS
                .iter()
                .any(|id| !self.groups.iter().any(|group| group.id == *id))
        {
            return Err(Error::invalid(
                "evidence manifest group coverage is incomplete",
            ));
        }
        if self.signature.is_none() {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "evidence manifest is not signed",
            ));
        }
        Ok(())
    }

    /// Verify the release signature and bind the manifest to the build/configuration being
    /// queried. A valid signature for another build is rejected.
    pub fn verify(
        &self,
        release_key: &VerifyingKey,
        expected_build_hash: &[u8; 32],
        expected_configuration: &str,
    ) -> Result<VerifiedManifest, Error> {
        self.validate()?;
        if &self.build_hash != expected_build_hash {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "evidence manifest build hash does not match the running build",
            ));
        }
        if self.configuration != expected_configuration {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "evidence manifest configuration does not match the running configuration",
            ));
        }
        self.verify_signature(release_key)?;
        Ok(VerifiedManifest(self.clone()))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub capability: CapabilityId,
    pub promised: String,
    pub label: String,
    pub status: EvidenceStatus,
}
