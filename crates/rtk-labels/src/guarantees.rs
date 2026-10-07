//! Assurance and guarantee records (§3.2, §3.6, §3.9, §23.2).
use crate::{
    Error,
    evidence::{EvidenceManifest, EvidenceRequirement},
};
use rtk_types::{EvidenceStatus, Outcome, Param};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AssuranceLevel {
    Enforced,
    EnforcedConditional,
    Verified,
    Advisory,
    Unavailable,
}
impl AssuranceLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforced => "enforced",
            Self::EnforcedConditional => "enforced-conditional",
            Self::Verified => "verified",
            Self::Advisory => "advisory",
            Self::Unavailable => "unavailable",
        }
    }
}
impl std::fmt::Display for AssuranceLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
impl std::str::FromStr for AssuranceLevel {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "enforced" => Ok(Self::Enforced),
            "enforced-conditional" => Ok(Self::EnforcedConditional),
            "verified" => Ok(Self::Verified),
            "advisory" => Ok(Self::Advisory),
            "unavailable" => Ok(Self::Unavailable),
            _ => Err("AssuranceLevel"),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuaranteeRecord {
    pub id: String,
    pub scope: String,
    pub issuer: String,
    pub failure_mode: String,
    pub assurance: AssuranceLevel,
    pub statement: String,
    pub bounds: BTreeSet<Param>,
    pub component: Option<String>,
    pub conditions: Vec<Condition>,
    pub detector: Option<String>,
    pub procedure: Option<String>,
    pub detection_latency: Option<String>,
    pub detection_does_not_cover: Option<String>,
    pub maximum_overshoot: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Condition {
    pub name: String,
    pub holds: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnavailableReason {
    pub reason: String,
    pub outcome: Option<Outcome>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuaranteeView {
    pub record: GuaranteeRecord,
    pub assurance: Option<AssuranceLevel>,
    pub unavailable: Option<UnavailableReason>,
    pub evidence: EvidenceStatus,
    pub evidence_label: String,
}
impl GuaranteeView {
    pub fn label(&self) -> Option<AssuranceLevel> {
        self.assurance
    }
    pub fn is_unavailable(&self) -> bool {
        self.unavailable.is_some()
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bounds {
    pub violated: BTreeSet<Param>,
}
impl Bounds {
    pub fn ok() -> Self {
        Self {
            violated: BTreeSet::new(),
        }
    }
    pub fn violated(params: impl IntoIterator<Item = Param>) -> Self {
        Self {
            violated: params.into_iter().collect(),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatalogEntry {
    pub id: &'static str,
    pub assurance: AssuranceLevel,
    pub statement: &'static str,
}
pub const GUARANTEES: &[CatalogEntry] = &[
    CatalogEntry {
        id: "confidentiality",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "Content sealed in epoch *E* is readable only by devices that were members in *E*, and every party those devices pass plaintext to. History policy may extend to newcomers (§7.3). Former members keep what they already received.",
    },
    CatalogEntry {
        id: "host-confidentiality",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "Only under §3.4 and §3.5 conditions, with §3.9 bounds, only for the history range the label names. **Unavailable** in a deployment without the independent witnesses §7.6 requires.",
    },
    CatalogEntry {
        id: "admission",
        assurance: AssuranceLevel::Enforced,
        statement: "No compliant endpoint encrypts to a device it has not validated (§4.3).",
    },
    CatalogEntry {
        id: "direct-space-lock",
        assurance: AssuranceLevel::Enforced,
        statement: "A direct space never admits a device of a third principal, and never admits a bridge (§6.11).",
    },
    CatalogEntry {
        id: "authenticity",
        assurance: AssuranceLevel::Enforced,
        statement: "Every message is signed by the sending device, and its header is bound to its body.",
    },
    CatalogEntry {
        id: "completeness",
        assurance: AssuranceLevel::Verified,
        statement: "Sender chains detect a gap once a later message or checkpoint arrives. Cannot detect a withheld final message until the next checkpoint exchange. Cannot detect a conversation hidden from every member. Verification states in §7.7.",
    },
    CatalogEntry {
        id: "authority",
        assurance: AssuranceLevel::Enforced,
        statement: "Consequential typed operations are validated before injection or action (§6.4, §12). For members in enforcement class **X0**: **advisory, no bound**.",
    },
    CatalogEntry {
        id: "consent",
        assurance: AssuranceLevel::Enforced,
        statement: "Applied wherever Ratatoskr controls what is delivered into the principal's context (every tier). Consent about what other principals' endpoints do with a principal's content is enforced only on their mediated paths, and only against a policy those endpoints hold fresh (§12.9). Loosening a consent manifest is enforced only where the controller key is separated from the agent.",
    },
    CatalogEntry {
        id: "secrets-containment",
        assurance: AssuranceLevel::Enforced,
        statement: "A secret's value is never placed in a model context, a tool argument, a log, a header, a URL, a ledger, a journal, or any derivative by compliant software outside the authorized use itself (the sidecar placing the credential into declared positions of requests it builds, or a veiled cell holding the value with no egress). Protects against accidental exposure; does not bound what an agent learns through declared use channels (the ledger does).",
    },
    CatalogEntry {
        id: "secrets-opacity-veiled",
        assurance: AssuranceLevel::Enforced,
        statement: "Agent code holds the value only in a no-egress, no-persistent-write cell; every released observation is charged against the per-lineage ledger with atomic admission. At most the ledger bound per live lineage.",
    },
    CatalogEntry {
        id: "secrets-opacity-mediated-key-bound",
        assurance: AssuranceLevel::Enforced,
        statement: "By construction.",
    },
    CatalogEntry {
        id: "secrets-opacity-mediated-bearer-read-twin-gated",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "The p_f bound; 2^−m for near-uniform compared fields.",
    },
    CatalogEntry {
        id: "secrets-opacity-mediated-bearer-write-or-twinless-read",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "On reviewed non-reflection (T-DNR).",
    },
    CatalogEntry {
        id: "secrets-opacity-pass-through",
        assurance: AssuranceLevel::Unavailable,
        statement: "Reveal-equivalent, acknowledged by the creator, and labeled.",
    },
    CatalogEntry {
        id: "secrets-shared-basis",
        assurance: AssuranceLevel::Advisory,
        statement: "In every mediated class the agent never holds the value (**I-NOCRED**). A bearer or symmetric value is held by its destination, which can disclose it. Every class rests on the attested custodian boundary, the reviewed closed operation set, and the ledger's crash-safe accounting.",
    },
    CatalogEntry {
        id: "secrets-use-policy-and-destination-pinning",
        assurance: AssuranceLevel::Enforced,
        statement: "At the gate and sidecar; every use carries a **passport** the custodian validates (caller-bound proof, policy clause, nonce, attestation). Pinning extends to objects where operations address attacker-influenceable targets.",
    },
    CatalogEntry {
        id: "secrets-budgets",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "Per-lineage bit ledgers with atomic reserve-before-release, **enforced** at each custodian; lineage lifetime caps **enforced** across rotation and relay; use counts in `partitioned`/`sequenced` modes, with rollback and equivocation **verified** through the use ledger and checkpoints. Commit layer (L-keyed atomic state machine, one-time leases, V-at-commit authorizations, authenticated COMMIT) makes accounting survive host rollback and concurrent retriers.",
    },
    CatalogEntry {
        id: "locators",
        assurance: AssuranceLevel::Enforced,
        statement: "Reveal nothing to a non-member or the host; resolve only for those who can already see the target (§6.12).",
    },
    CatalogEntry {
        id: "non-discoverability",
        assurance: AssuranceLevel::Enforced,
        statement: "Identifiers are unguessable; unknown and private identifiers return the same response; KT does not enumerate; the directory contains only what was deliberately listed (§13.9). It is not hiding from the host.",
    },
    CatalogEntry {
        id: "effects",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "No unconditional exactly-once claim. Evidence that an attempt happened survives broker restoration (§10.3, §19).",
    },
    CatalogEntry {
        id: "authority-journal",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "An authority event is committed exactly when durable in the independent authority journal; the primary store is derived from it; a crash or restore can neither lose a committed revocation nor apply an uncommitted one (§19).",
    },
    CatalogEntry {
        id: "receipts",
        assurance: AssuranceLevel::Verified,
        statement: "Each receipt names who issued it and what that issuer observed. No receipt implies another (§9.2).",
    },
    CatalogEntry {
        id: "budgets-cost-14-3",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "Enforced-conditional with controlled credentials; advisory with **no bound** with uncontrolled credentials.",
    },
    CatalogEntry {
        id: "burn-and-expiry",
        assurance: AssuranceLevel::Advisory,
        statement: "Burn = compliant deletion, signed deletion claims, and cryptographic erasure conditional on all key copies destroyed. **Never** deletion provable against a hostile host. Managed-quote deletion converges for compliant endpoints that sync the burn feed, and is bounded by a staleness window otherwise (§8.5), within §3.9's bound.",
    },
    CatalogEntry {
        id: "exposure",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "Every link, webhook, bridge delivery, notify notice, and gateway read Ratatoskr creates is declared and recorded before it takes effect. Cannot record a copy a member makes by other means (§7.10).",
    },
    CatalogEntry {
        id: "human-ceremonies",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "A decision that needs a human is complete only when confirmed on a channel the agent cannot drive; otherwise the dependent guarantee is unavailable (§20.1).",
    },
    CatalogEntry {
        id: "wake",
        assurance: AssuranceLevel::Advisory,
        statement: "Endpoints enforce semantic dispatch. The broker can suppress, delay, downgrade (visibly), and generate content-free traffic.",
    },
    CatalogEntry {
        id: "metadata",
        assurance: AssuranceLevel::Advisory,
        statement: "No hiding from the host, no sender privacy. Minimized via padding buckets, header minimalism, sealed references, optional oblivious relays for unauthenticated reads. No anonymity claim. What the host says it keeps is advisory; that its statement changed is verified (§3.8).",
    },
];
pub fn catalog() -> impl Iterator<Item = &'static CatalogEntry> {
    GUARANTEES.iter()
}
pub fn lookup(id: &str) -> Option<&'static CatalogEntry> {
    catalog().find(|g| g.id == id)
}
fn requirement(level: AssuranceLevel) -> EvidenceRequirement {
    match level {
        AssuranceLevel::Enforced | AssuranceLevel::EnforcedConditional => {
            EvidenceRequirement::SecurityGuarantee
        }
        AssuranceLevel::Verified => EvidenceRequirement::VerifiedClaim,
        AssuranceLevel::Advisory | AssuranceLevel::Unavailable => EvidenceRequirement::None,
    }
}
/// A bound failure always wins over evidence and never degrades to a weaker label.
pub fn evaluate(
    id: &str,
    bounds: &Bounds,
    manifest: Option<&EvidenceManifest>,
) -> Result<GuaranteeView, Error> {
    let def = lookup(id).ok_or_else(|| Error::new(Outcome::NotFound, "guarantee"))?;
    let dependencies = dependent_bounds(def.id);
    let record = GuaranteeRecord {
        id: def.id.into(),
        scope: format!("Ratatoskr capability: {}", def.id),
        issuer: "Ratatoskr".into(),
        failure_mode: "named in the guarantee statement".into(),
        assurance: def.assurance,
        statement: def.statement.into(),
        bounds: dependencies.clone(),
        component: matches!(
            def.assurance,
            AssuranceLevel::Enforced | AssuranceLevel::EnforcedConditional
        )
        .then(|| "the named Ratatoskr boundary".into()),
        conditions: if def.assurance == AssuranceLevel::EnforcedConditional {
            vec![Condition {
                name: "the conditions and bounds named by this guarantee".into(),
                holds: bounds.violated.is_empty(),
            }]
        } else {
            Vec::new()
        },
        detector: (def.assurance == AssuranceLevel::Verified)
            .then(|| "the named verifier or monitoring party".into()),
        procedure: (def.assurance == AssuranceLevel::Verified)
            .then(|| "the protocol's verification procedure".into()),
        detection_latency: (def.assurance == AssuranceLevel::Verified)
            .then(|| "the configured freshness or polling bound".into()),
        detection_does_not_cover: (def.assurance == AssuranceLevel::Verified).then(|| {
            "undetectable withheld final events and behavior outside the procedure".into()
        }),
        maximum_overshoot: (def.assurance == AssuranceLevel::Advisory).then(|| "no bound".into()),
    };
    if let Some(p) = bounds.violated.iter().find(|p| dependencies.contains(p)) {
        return Ok(GuaranteeView {
            record,
            assurance: None,
            unavailable: Some(UnavailableReason {
                reason: format!("bound-violated:{p}"),
                outcome: Some(Outcome::BoundViolated { parameter: *p }),
            }),
            evidence: EvidenceStatus::ImplementedUnproven,
            evidence_label: "unavailable".into(),
        });
    }
    let required = requirement(def.assurance);
    let (evidence, proven) = if required == EvidenceRequirement::None {
        (EvidenceStatus::ImplementedUnproven, true)
    } else {
        manifest.map_or((EvidenceStatus::ImplementedUnproven, false), |m| {
            m.evidence_for(def.id, required)
        })
    };
    if def.assurance == AssuranceLevel::Unavailable {
        return Ok(GuaranteeView {
            record,
            assurance: None,
            unavailable: Some(UnavailableReason {
                reason: "capability is unavailable in this configuration".into(),
                outcome: Some(Outcome::CapabilityAbsent),
            }),
            evidence,
            evidence_label: "unavailable".into(),
        });
    }
    let allowed = proven
        && !matches!(
            evidence,
            EvidenceStatus::Unimplemented
                | EvidenceStatus::ImplementedUnproven
                | EvidenceStatus::Unreviewed
        );
    Ok(GuaranteeView {
        record,
        assurance: allowed.then_some(def.assurance),
        unavailable: (!allowed).then_some(UnavailableReason {
            reason: "unproven in this build".into(),
            outcome: None,
        }),
        evidence,
        evidence_label: if allowed {
            def.assurance.to_string()
        } else {
            "unproven in this build".into()
        },
    })
}
pub fn with_bounds(
    mut record: GuaranteeRecord,
    bounds: impl IntoIterator<Item = Param>,
) -> GuaranteeRecord {
    record.bounds.extend(bounds);
    record
}

fn dependent_bounds(id: &str) -> BTreeSet<Param> {
    let mut bounds = BTreeSet::new();
    match id {
        "host-confidentiality" => {
            bounds.insert(Param::KtMaxStaleness);
            bounds.insert(Param::KtWitnessK);
        }
        "admission" => {
            bounds.insert(Param::KtMaxStaleness);
            bounds.insert(Param::KtWitnessK);
        }
        "authority-journal" => {
            bounds.insert(Param::VQuorum);
        }
        "secrets-budgets" => {
            bounds.insert(Param::QL);
            bounds.insert(Param::ResidualSecurityMargin);
        }
        "burn-and-expiry" => {
            bounds.insert(Param::BurnSyncMaxStaleness);
        }
        _ => {}
    }
    bounds
}
