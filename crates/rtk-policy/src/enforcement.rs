use crate::authority::{MemberDeclaration, Right, SpaceMinimums};
use crate::error::PolicyError;
use rtk_types::{ControllerSeparation, EnforcementClass};
use serde::{Deserialize, Serialize};

/// One normative row from the §12.7 enforcement map.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcementMapRow {
    /// Stable row number.
    pub number: u8,
    /// Rule being enforced.
    pub rule: &'static str,
    /// Component(s) that enforce it.
    pub where_enforced: &'static str,
    /// Whether plaintext is needed at that component.
    pub needs_plaintext: bool,
    /// Maximum assurance label the row may claim.
    pub label: &'static str,
}

/// Structured assurance class extracted from a normative map row; qualifiers remain explanatory
/// text and cannot change the class used for comparisons.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Assurance {
    Enforced,
    EnforcedConditional,
    Verified,
    AdvisoryNoBound,
    Unavailable,
}

impl EnforcementMapRow {
    /// The comparable assurance class for this row.
    pub fn assurance(&self) -> Assurance {
        if self.label.starts_with("advisory") {
            Assurance::AdvisoryNoBound
        } else if self.label.starts_with("enforced-conditional")
            || self.label.starts_with("enforced at")
            || self.label.starts_with("by ")
        {
            Assurance::EnforcedConditional
        } else if self.label.starts_with("verified") {
            Assurance::Verified
        } else if self.label.starts_with("unavailable") {
            Assurance::Unavailable
        } else {
            Assurance::Enforced
        }
    }
}

const MAP: [EnforcementMapRow; 35] = [
    EnforcementMapRow {
        number: 1,
        rule: "who can read",
        where_enforced: "MLS and endpoint admission validation",
        needs_plaintext: false,
        label: "enforced-conditional",
    },
    EnforcementMapRow {
        number: 2,
        rule: "direct-space membership lock",
        where_enforced: "every endpoint admission validation",
        needs_plaintext: false,
        label: "enforced",
    },
    EnforcementMapRow {
        number: 3,
        rule: "bridged pair space lock",
        where_enforced: "every endpoint admission validation",
        needs_plaintext: false,
        label: "enforced",
    },
    EnforcementMapRow {
        number: 4,
        rule: "send rights, wake rights, rate limits, size, kinds",
        where_enforced: "broker header and endpoint re-verification",
        needs_plaintext: false,
        label: "enforced",
    },
    EnforcementMapRow {
        number: 5,
        rule: "requested versus granted wake",
        where_enforced: "header, broker annotation and endpoint minimum",
        needs_plaintext: false,
        label: "enforced at endpoint",
    },
    EnforcementMapRow {
        number: 6,
        rule: "operation authority",
        where_enforced: "endpoint validation pipeline and tool gate",
        needs_plaintext: true,
        label: "enforced at X1/X2 mediated paths; advisory at X0",
    },
    EnforcementMapRow {
        number: 7,
        rule: "hop count and ancestry",
        where_enforced: "broker request records and endpoint",
        needs_plaintext: false,
        label: "enforced",
    },
    EnforcementMapRow {
        number: 8,
        rule: "header and body consistency",
        where_enforced: "recipient endpoint before injection",
        needs_plaintext: true,
        label: "enforced",
    },
    EnforcementMapRow {
        number: 9,
        rule: "secret containment",
        where_enforced: "HPKE custodian envelope and sidecar",
        needs_plaintext: false,
        label: "enforced",
    },
    EnforcementMapRow {
        number: 10,
        rule: "secret opacity",
        where_enforced: "mediated/veiled gate and sidecar",
        needs_plaintext: true,
        label: "by use class",
    },
    EnforcementMapRow {
        number: 11,
        rule: "secret use policy and destination pinning",
        where_enforced: "custodian gate",
        needs_plaintext: true,
        label: "enforced-conditional on SC-1/SC-2 and X1/X2",
    },
    EnforcementMapRow {
        number: 12,
        rule: "secret use counts",
        where_enforced: "custodian counters or spend register",
        needs_plaintext: false,
        label: "enforced-conditional",
    },
    EnforcementMapRow {
        number: 13,
        rule: "secret use rates",
        where_enforced: "each custodian",
        needs_plaintext: false,
        label: "enforced-conditional",
    },
    EnforcementMapRow {
        number: 14,
        rule: "register validity and resolution",
        where_enforced: "every endpoint",
        needs_plaintext: true,
        label: "enforced",
    },
    EnforcementMapRow {
        number: 15,
        rule: "locator opacity",
        where_enforced: "space locator key",
        needs_plaintext: false,
        label: "enforced",
    },
    EnforcementMapRow {
        number: 16,
        rule: "join requests and approval",
        where_enforced: "broker limits and admit endpoints",
        needs_plaintext: true,
        label: "enforced at compliant endpoints",
    },
    EnforcementMapRow {
        number: 17,
        rule: "non-enumeration",
        where_enforced: "broker, gateway and KT",
        needs_plaintext: false,
        label: "enforced for callers; never against host",
    },
    EnforcementMapRow {
        number: 18,
        rule: "bridge identity ceiling",
        where_enforced: "every endpoint",
        needs_plaintext: false,
        label: "enforced",
    },
    EnforcementMapRow {
        number: 19,
        rule: "bridge mirroring per author",
        where_enforced: "bridge endpoint and consent projection",
        needs_plaintext: true,
        label: "enforced",
    },
    EnforcementMapRow {
        number: 20,
        rule: "notify notice schema",
        where_enforced: "recipient endpoint",
        needs_plaintext: true,
        label: "enforced",
    },
    EnforcementMapRow {
        number: 21,
        rule: "controlled credential budgets",
        where_enforced: "ledger and credential proxy",
        needs_plaintext: true,
        label: "enforced-conditional",
    },
    EnforcementMapRow {
        number: 22,
        rule: "uncontrolled credential budgets",
        where_enforced: "endpoint self-report",
        needs_plaintext: false,
        label: "advisory, no bound",
    },
    EnforcementMapRow {
        number: 23,
        rule: "inherited constraints and taint",
        where_enforced: "endpoint gate",
        needs_plaintext: true,
        label: "by enforcement class",
    },
    EnforcementMapRow {
        number: 24,
        rule: "sealed-space content moderation",
        where_enforced: "member reports",
        needs_plaintext: true,
        label: "accountability only",
    },
    EnforcementMapRow {
        number: 25,
        rule: "transparent-space moderation",
        where_enforced: "broker and moderators",
        needs_plaintext: true,
        label: "enforced",
    },
    EnforcementMapRow {
        number: 26,
        rule: "burn",
        where_enforced: "broker ciphertext and endpoints plaintext",
        needs_plaintext: true,
        label: "§8.1",
    },
    EnforcementMapRow {
        number: 27,
        rule: "inbound delivery consent",
        where_enforced: "recipient endpoint and opt-in broker subset",
        needs_plaintext: true,
        label: "enforced at delivery boundary",
    },
    EnforcementMapRow {
        number: 28,
        rule: "consent loosening",
        where_enforced: "controller signature verification",
        needs_plaintext: false,
        label: "enforced when controller separated",
    },
    EnforcementMapRow {
        number: 29,
        rule: "controller-set changes",
        where_enforced: "every endpoint and KT",
        needs_plaintext: false,
        label: "enforced",
    },
    EnforcementMapRow {
        number: 30,
        rule: "external-key roles",
        where_enforced: "endpoint and fresh KT head",
        needs_plaintext: false,
        label: "enforced-conditional",
    },
    EnforcementMapRow {
        number: 31,
        rule: "consent over derivatives",
        where_enforced: "deriving endpoint and bridge",
        needs_plaintext: true,
        label: "enforced at X1/X2; advisory at X0",
    },
    EnforcementMapRow {
        number: 32,
        rule: "reply and mention validity",
        where_enforced: "recipient endpoint",
        needs_plaintext: true,
        label: "enforced",
    },
    EnforcementMapRow {
        number: 33,
        rule: "link serving and redemption",
        where_enforced: "broker, gateway and creation endpoint",
        needs_plaintext: false,
        label: "enforced for serving",
    },
    EnforcementMapRow {
        number: 34,
        rule: "webhook destination limits and signing",
        where_enforced: "broker and emitting endpoint",
        needs_plaintext: false,
        label: "enforced",
    },
    EnforcementMapRow {
        number: 35,
        rule: "human ceremonies",
        where_enforced: "ceremony channel",
        needs_plaintext: false,
        label: "enforced-conditional",
    },
];

/// Return the normative map in stable row order.
pub fn enforcement_map() -> &'static [EnforcementMapRow; 35] {
    &MAP
}

/// Return one map row by its one-based ID.
pub fn enforcement_map_row(number: u8) -> Option<&'static EnforcementMapRow> {
    MAP.iter().find(|row| row.number == number)
}

/// Check a member against a space minimum for a right.
pub fn check_space_minimum(
    member: &MemberDeclaration,
    minimums: &SpaceMinimums,
    rights: &std::collections::BTreeSet<Right>,
) -> Result<(), PolicyError> {
    if minimums.permits(rights, member) {
        Ok(())
    } else {
        Err(PolicyError::PolicyDenied)
    }
}

/// X0/X1/X2 status for an authority report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnforcementStatus {
    /// Strongly enforced on the path.
    Enforced,
    /// Enforced only when the declared construction holds.
    EnforcedConditional,
    /// Advisory with no finite bound.
    AdvisoryNoBound,
    /// The requested construction cannot be built on this platform.
    Unavailable,
}

/// Report the status of a right's mediated path.
pub fn enforcement_status(member: &MemberDeclaration, mediated_path: bool) -> EnforcementStatus {
    match member.enforcement {
        EnforcementClass::X0 => EnforcementStatus::AdvisoryNoBound,
        EnforcementClass::X1 if mediated_path => EnforcementStatus::Enforced,
        EnforcementClass::X1 => EnforcementStatus::AdvisoryNoBound,
        EnforcementClass::X2 => EnforcementStatus::EnforcedConditional,
    }
}

/// S2 delivery floor: X0 and SC-3 members cannot receive S2 secrets.
pub fn permits_s2(member: &MemberDeclaration) -> Result<(), PolicyError> {
    if member.enforcement < EnforcementClass::X1
        || member.custodian > rtk_types::CustodianClass::Sc2
    {
        Err(PolicyError::UnsupportedForRecipient)
    } else {
        Ok(())
    }
}

/// Contained secret forms require X2.
pub fn permits_contained_secret(member: &MemberDeclaration) -> Result<(), PolicyError> {
    if member.enforcement < EnforcementClass::X2 {
        Err(PolicyError::UnsupportedForRecipient)
    } else {
        Ok(())
    }
}

/// A right that requires separated controller material in the F1 floor.
pub fn template_floor_right(right: &Right) -> bool {
    right.as_str() == "invite"
        || right.as_str() == "admit"
        || right.as_str() == "declassify"
        || right.as_str() == "spend"
        || right.as_str().starts_with("spend:")
        || right.as_str() == "secret:share"
        || right.as_str() == "bridge:attach"
        || right.as_str() == "project"
        || right.as_str() == "burn"
        || right.as_str() == "secret:create"
        || right.as_str().starts_with("webhook:register:")
        || right.as_str().starts_with("link:create:") && right.as_str() != "link:create:L0"
        || right.as_str() == "role:create"
        || right.as_str() == "role:edit"
        || right.as_str() == "space:admin"
}

/// Exact product statement required by §12.8. No sealed-sender mode is offered.
pub const SENDER_PRIVACY_STATEMENT: &str = "a deployment that needs sender privacy runs Ratatoskr over an anonymity network and accepts that the broker still sees which authenticated device submitted each message.";

/// A report for a human-readable authority card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcementReport {
    /// Endpoint class.
    pub class: EnforcementClass,
    /// Custodian class.
    pub custodian: rtk_types::CustodianClass,
    /// Controller separation class.
    pub controller_separation: ControllerSeparation,
    /// Status of mediated operation authority.
    pub operation_status: EnforcementStatus,
    /// Exact statement about sender privacy.
    pub sender_privacy_statement: &'static str,
}

impl EnforcementReport {
    /// Build a report from the declaration.
    pub fn from_member(member: &MemberDeclaration) -> Self {
        Self {
            class: member.enforcement,
            custodian: member.custodian,
            controller_separation: member.controller_separation,
            operation_status: enforcement_status(member, true),
            sender_privacy_statement: SENDER_PRIVACY_STATEMENT,
        }
    }
}
