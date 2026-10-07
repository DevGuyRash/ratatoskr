//! Per-capability, per-build evidence status and claim gating (§23.1–23.5).
use crate::Error;
use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
use rtk_types::{CapabilityId, EvidenceStatus, HasOutcome, Outcome, Param};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The fixed eight statuses from §23.2, kept as a registry so a manifest cannot silently omit
/// one from its schema.
pub const EVIDENCE_STATUSES: &[EvidenceStatus] = EvidenceStatus::ALL;
pub fn all_statuses() -> impl Iterator<Item = EvidenceStatus> {
    EVIDENCE_STATUSES.iter().copied()
}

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
    CombinationCoverage,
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
    pub fn with_status(mut self, status: EvidenceStatus) -> Self {
        self.statuses.insert(status);
        self
    }
    pub fn records(&self, status: EvidenceStatus) -> bool {
        self.statuses.contains(&status)
    }
    pub fn meets_requirement(&self) -> bool {
        if self.statuses.contains(&EvidenceStatus::Unimplemented)
            || self.statuses.contains(&EvidenceStatus::ImplementedUnproven)
        {
            return false;
        }
        if self.statuses.contains(&EvidenceStatus::Unreviewed) {
            return false;
        }
        match self.requirement {
            EvidenceRequirement::None => true,
            EvidenceRequirement::SecurityGuarantee => [
                EvidenceStatus::Rehearsed,
                EvidenceStatus::ImplementationTested,
                EvidenceStatus::Reviewed,
            ]
            .iter()
            .all(|s| self.records(*s)),
            EvidenceRequirement::VerifiedClaim => [
                EvidenceStatus::Rehearsed,
                EvidenceStatus::ImplementationTested,
            ]
            .iter()
            .all(|s| self.records(*s)),
            EvidenceRequirement::Interoperability => self.records(EvidenceStatus::InteropTested),
            EvidenceRequirement::StorageRecovery => {
                self.records(EvidenceStatus::OperationallyTested)
            }
            EvidenceRequirement::CrossOs => self.records(EvidenceStatus::ImplementationTested),
            EvidenceRequirement::BoundUseOpacity => {
                self.records(EvidenceStatus::Reviewed) && self.records(EvidenceStatus::Rehearsed)
            }
            EvidenceRequirement::Ceremony => self.records(EvidenceStatus::Reviewed),
            EvidenceRequirement::CombinationCoverage => {
                self.records(EvidenceStatus::Rehearsed)
                    && self.records(EvidenceStatus::ImplementationTested)
            }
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
        } else if self.statuses.contains(&EvidenceStatus::ImplementedUnproven)
            || self.statuses.is_empty()
        {
            EvidenceStatus::ImplementedUnproven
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
    /// A driver may attach an external signature. This crate verifies structural binding and
    /// delegates the signature algorithm to the release/build authority.
    pub signed: bool,
    pub signature: Option<Signature>,
    pub results_digest: [u8; 32],
}
impl EvidenceManifest {
    pub fn new(build_hash: [u8; 32], configuration: impl Into<String>) -> Self {
        let configuration = configuration.into();
        let mut capabilities = BTreeMap::new();
        for def in rtk_types::capabilities::all() {
            let id = def.capability_id();
            capabilities.insert(
                id.clone(),
                CapabilityEvidence::new(
                    id,
                    EvidenceRequirement::SecurityGuarantee,
                    configuration.clone(),
                ),
            );
        }
        let security_relevant_set = rtk_types::capabilities::all()
            .filter(|def| {
                matches!(
                    def.kind(),
                    rtk_types::CapabilityKind::MandatorySecurity
                        | rtk_types::CapabilityKind::SpaceRequired
                )
            })
            .map(|def| def.capability_id())
            .collect();
        let bound_parameters = rtk_types::defaults::all()
            .filter(|spec| spec.kind == rtk_types::defaults::BoundKind::Security)
            .map(|spec| spec.param)
            .collect();
        Self {
            build_hash,
            configuration,
            capabilities,
            security_relevant_set,
            parameter_partitions: BTreeMap::new(),
            pairs: vec![],
            groups: vec![],
            bound_parameters,
            signed: false,
            signature: None,
            results_digest: [0; 32],
        }
    }
    pub fn add_capability(&mut self, evidence: CapabilityEvidence) {
        self.capabilities
            .insert(evidence.capability.clone(), evidence);
    }
    pub fn set_status(&mut self, id: &CapabilityId, status: EvidenceStatus) -> Result<(), Error> {
        self.capabilities
            .get_mut(id)
            .ok_or_else(|| {
                Error::new(
                    Outcome::UnsupportedRequirement { id: id.clone() },
                    "capability absent from evidence manifest",
                )
            })?
            .statuses
            .insert(status);
        Ok(())
    }
    pub fn evidence_for(
        &self,
        id: &str,
        requirement: EvidenceRequirement,
    ) -> (EvidenceStatus, bool) {
        self.capabilities
            .values()
            .find(|e| e.capability.as_str() == id)
            .map_or((EvidenceStatus::ImplementedUnproven, false), |e| {
                let mut e = e.clone();
                e.requirement = requirement;
                (e.best_status(), e.meets_requirement())
            })
    }
    /// Bind the manifest to a canonical result digest before an external authority signs it.
    pub fn seal(&mut self) -> Result<(), Error> {
        self.results_digest = self.digest()?;
        Ok(())
    }
    /// Sign the sealed manifest with the release/build authority. The signature covers the
    /// canonical manifest body, including the exact build hash and result digest.
    pub fn sign(&mut self, key: &SigningKey) -> Result<(), Error> {
        if key.class() != KeyClass::ReleaseSigner {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "evidence manifest requires a release-signer key",
            ));
        }
        self.seal()?;
        self.signature = Some(
            key.sign(
                StatementClass::new("ratatoskr.evidence-manifest", KeyClass::ReleaseSigner),
                &self.signing_view(),
            )
            .map_err(|e| Error::new(e.outcome(), "evidence manifest signature"))?,
        );
        self.signed = true;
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
        view.signed = false;
        view
    }
    pub fn digest(&self) -> Result<[u8; 32], Error> {
        let mut copy = self.clone();
        copy.results_digest = [0; 32];
        copy.signed = false;
        copy.signature = None;
        let bytes =
            rtk_codec::to_vec(&copy).map_err(|_| Error::invalid("evidence manifest encoding"))?;
        Ok(rtk_crypto::sha256(&bytes))
    }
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
        if self.results_digest != self.digest()? {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "evidence manifest result digest does not match its statuses",
            ));
        }
        if !self.signed || self.signature.is_none() {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "evidence manifest is not signed",
            ));
        }
        Ok(())
    }
    pub fn claim(&self, id: &CapabilityId, promised: &str) -> Result<Claim, Error> {
        self.validate()?;
        let e = self.capabilities.get(id).ok_or_else(|| {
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub capability: CapabilityId,
    pub promised: String,
    pub label: String,
    pub status: EvidenceStatus,
}
