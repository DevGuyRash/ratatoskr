//! Pure decisions for PRD §3, §7.5, §7.10, §20, §22–24 and §25 C1.
//!
//! [`labels`] computes current confidentiality and maintains append-only history;
//! [`inventory`] separates MLS membership from signed declarations; [`ledger`] consumes
//! journal acknowledgments before allowing disclosures and plans day-cohort shredding.
//! [`guarantees`] describes assurance and bound availability, [`host_confidentiality`] what the
//! label's own decision says of that guarantee; [`evidence`] binds claims to
//! build/configuration evidence; [`combinations`] evaluates all 83 PC and 23 LR predicates; [`ux`] returns
//! the eighteen security answers as data. [`catalog`] contains the normative trust catalogs.
//!
//! No function reads time, performs I/O, or draws randomness. Drivers supply verified
//! domain facts, sequencer/journal acknowledgments and `Timestamp`s. Persistence, sealing
//! control messages, executing effects and destroying keys are driver responsibilities.
//! A decision or a serialized UX answer is never a durability acknowledgment or a ceremony.
#![forbid(unsafe_code)]

pub mod basis;
pub mod catalog;
pub mod combinations;
pub mod evidence;
pub mod guarantees;
pub mod host_confidentiality;
pub mod inventory;
pub mod labels;
pub mod ledger;
pub mod platform;
pub mod ux;

pub use catalog::{
    ACTORS, EXPOSURE_PATHS, HOST_CAPABILITIES, HOST_INVISIBLE, HOST_VISIBLE_METADATA,
    SECRET_LIMITS, SECRET_RESIDUALS, SecretApplicability, SecretLimit,
};

pub use combinations::{CombinationReport, ConfigFacts, LabelReduction, Rule, RuleViolation};
pub use evidence::{
    CapabilityEvidence, EvidenceManifest, EvidenceRequirement, InterpreterGateProperty,
    InterpreterSwapGate, REVIEW_GATED, VerifiedManifest, VettingRecord, require_capability,
};
pub use guarantees::{
    AssuranceLevel, AssuranceProperty, Bounds, BridgeAssurance, ConditionId, ExternalKeyAssurance,
    GuaranteeRecord, GuaranteeView, ReportingMode, authority_presentation, bridge_assurance,
    reporting_label,
};
pub use inventory::{CryptographicMembershipInventory, EgressDeclaration, PlaintextInventory};
pub use labels::{LabelDecision, LabelHistory, LabelInputs, RenderedLabel};
pub use ledger::{DetailView, DisclosureLedger, JournalAppend, ShredPlan};
pub use ux::{QuestionId, SecurityAnswer, TypedAnswer};

use rtk_types::{HasOutcome, Outcome};
use serde::{Deserialize, Serialize};

/// A typed refusal with non-secret diagnostic context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Error {
    pub outcome: Outcome,
    pub reason: String,
}
impl Error {
    pub fn new(outcome: Outcome, reason: impl Into<String>) -> Self {
        Self {
            outcome,
            reason: reason.into(),
        }
    }
    pub(crate) fn invalid(reason: impl Into<String>) -> Self {
        Self::new(Outcome::Malformed, reason)
    }
    pub(crate) fn prohibited(id: &'static str) -> Self {
        Self::new(
            Outcome::ProhibitedCombination {
                rule: id.parse().expect("static PC identifier"),
            },
            id,
        )
    }
}
impl HasOutcome for Error {
    fn outcome(&self) -> Outcome {
        self.outcome.clone()
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.outcome, self.reason)
    }
}
impl std::error::Error for Error {}

/// An MLS epoch. Tier 0 uses integers in wire records; decisions distinguish it from a seq.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Epoch(pub u64);
