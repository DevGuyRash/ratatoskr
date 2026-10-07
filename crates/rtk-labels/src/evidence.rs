//! Per-capability, per-build evidence status and claim gating (§23.1–23.5).
use crate::Error;
use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
use rtk_types::{CapabilityId, EvidenceStatus, HasOutcome, Outcome, Param, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The fixed eight statuses from §23.2, kept as a registry so a manifest cannot silently omit
/// one from its schema.
pub const EVIDENCE_STATUSES: &[EvidenceStatus] = EvidenceStatus::ALL;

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
        self.required_statuses()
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
    pub parameter_partitions: BTreeMap<CapabilityId, Vec<String>>,
    pub pairs: Vec<PairCoverage>,
    pub groups: Vec<GroupCoverage>,
    pub bound_parameters: BTreeSet<Param>,
    /// The release authority's signature over every field above.
    pub signature: Option<Signature>,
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
    "consent.manifest",
    "consent.bridge-opt-in",
    "space.direct",
    "space.bridged-pair",
    "locator",
    "register",
    "link.l0",
    "link.l1",
    "link.l2",
    "link.l3",
    "webhook.ping",
    "store.postgres.fenced",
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
impl InterpreterSwapGate {
    pub fn authorize(&self) -> Result<(), Error> {
        if !self.spec_suite_passed {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "interpreter gate missing spec-suite record",
            ));
        }
        if !self.differential_fuzzing_completed {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "interpreter gate missing differential-fuzzing record",
            ));
        }
        if !self.independent_review_recorded {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "interpreter gate missing independent-review record",
            ));
        }
        if !self.owner_accepted_obligations {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "interpreter gate missing named-owner record",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VettingRecord {
    pub component: String,
    pub release: String,
    pub enabled_features: Vec<String>,
    pub review_scope: String,
    pub reviewed_at: Timestamp,
    pub open_findings: Vec<String>,
    pub update_policy: String,
}
impl VettingRecord {
    pub fn require(component: &str, record: Option<&Self>) -> Result<(), Error> {
        if record
            .is_some_and(|record| record.component == component && record.open_findings.is_empty())
        {
            Ok(())
        } else {
            Err(Error::new(
                Outcome::CapabilityAbsent,
                format!("no-vetting-record:{component}"),
            ))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatedCapability {
    pub id: &'static str,
    pub reason: &'static str,
}
pub const GATED_CAPABILITIES: &[GatedCapability] = &[
    GatedCapability {
        id: "pairing",
        reason: "no-vetting-record:pairing-pake",
    },
    GatedCapability {
        id: "secret.s2.bound",
        reason: "unreviewed",
    },
    GatedCapability {
        id: "bridge.email.relay-sealed.hp",
        reason: "unreviewed",
    },
    GatedCapability {
        id: "reach.r0",
        reason: "unproven in this build",
    },
    GatedCapability {
        id: "reach.r1",
        reason: "unproven in this build",
    },
    GatedCapability {
        id: "reach.r2",
        reason: "unproven in this build",
    },
];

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
                (e.best_status(), e.meets_requirement())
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
                EvidenceRequirement::SecurityGuarantee,
                configuration.clone(),
            );
            evidence.statuses.insert(EvidenceStatus::Unimplemented);
            if REVIEW_GATED.contains(&id.as_str()) {
                evidence.statuses.insert(EvidenceStatus::Unreviewed);
            }
            capabilities.insert(id, evidence);
        }
        let security_relevant_set: BTreeSet<CapabilityId> = rtk_types::capabilities::all()
            .filter(|def| !def.is_withdrawn())
            .map(|def| def.capability_id())
            .collect();
        let bound_parameters = rtk_types::defaults::all()
            .filter(|spec| spec.kind == rtk_types::defaults::BoundKind::Security)
            .map(|spec| spec.param)
            .collect();
        let security_relevant: BTreeSet<_> = security_relevant_set.iter().cloned().collect();
        let mut pairs = Vec::new();
        for (index, first) in security_relevant.iter().enumerate() {
            for second in security_relevant.iter().skip(index + 1) {
                pairs.push(PairCoverage {
                    first: first.clone(),
                    second: second.clone(),
                    covered: false,
                });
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
            parameter_partitions: BTreeMap::new(),
            pairs,
            groups,
            bound_parameters,
            signature: None,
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
    /// build reruns its evidence set.
    pub fn replace_security_provider(&mut self, dependent: &[CapabilityId]) {
        for id in dependent {
            if let Some(evidence) = self.capabilities.get_mut(id) {
                evidence.statuses.clear();
                evidence
                    .statuses
                    .insert(EvidenceStatus::ImplementedUnproven);
                if REVIEW_GATED.contains(&id.as_str()) {
                    evidence.statuses.insert(EvidenceStatus::Unreviewed);
                }
            }
        }
    }
    /// Sign the canonical manifest body with the release/build authority.
    pub fn sign(&mut self, key: &SigningKey) -> Result<(), Error> {
        if key.class() != KeyClass::ReleaseSigner {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "evidence manifest requires a release-signer key",
            ));
        }
        self.signature = Some(
            key.sign(
                StatementClass::new("ratatoskr.evidence-manifest", KeyClass::ReleaseSigner),
                &self.signing_view(),
            )
            .map_err(|e| Error::new(e.outcome(), "evidence manifest signature"))?,
        );
        Ok(())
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
        view
    }

    /// Validate the manifest's shape. This method intentionally does not authorize claims: the
    /// caller must use `verify` with the release key and expected build context.
    pub fn validate(&self) -> Result<(), Error> {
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
        let expected_security: BTreeSet<_> = rtk_types::capabilities::all()
            .filter(|def| !def.is_withdrawn())
            .map(|def| def.capability_id())
            .collect();
        if self.security_relevant_set != expected_security {
            return Err(Error::invalid(
                "evidence manifest security-relevant set is incomplete",
            ));
        }
        let mut expected_pairs = Vec::new();
        let ids: Vec<_> = expected_security.iter().cloned().collect();
        for (index, first) in ids.iter().enumerate() {
            for second in ids.iter().skip(index + 1) {
                expected_pairs.push((first.clone(), second.clone()));
            }
        }
        if self.pairs.len() != expected_pairs.len()
            || expected_pairs.iter().any(|pair| {
                !self
                    .pairs
                    .iter()
                    .any(|coverage| coverage.first == pair.0 && coverage.second == pair.1)
            })
        {
            return Err(Error::invalid(
                "evidence manifest pair coverage is incomplete",
            ));
        }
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

    /// A raw manifest cannot authorize a claim. Use `verify` first.
    pub fn claim(&self, _id: &CapabilityId, _promised: &str) -> Result<Claim, Error> {
        Err(Error::new(
            Outcome::SignatureInvalid,
            "evidence manifest must be verified against the release key and build context",
        ))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub capability: CapabilityId,
    pub promised: String,
    pub label: String,
    pub status: EvidenceStatus,
}
