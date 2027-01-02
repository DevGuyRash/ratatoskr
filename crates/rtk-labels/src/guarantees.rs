//! Assurance and guarantee records (§3.2, §3.6, §3.9, §23.2).
use crate::{
    Error,
    basis::{self, Basis},
    evidence::{EvidenceRequirement, VerifiedManifest},
    inventory::UNPROTECTED_FIELDS,
};
use rtk_proto::BridgeMode;
use rtk_types::{EnforcementClass, EvidenceStatus, Outcome, Param};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AssuranceLevel {
    Enforced,
    EnforcedConditional,
    Verified,
    Advisory,
    NotProvided,
    Unavailable,
}

/// The authority presentation changes for X0 because the endpoint cannot enforce tool use.
pub fn authority_presentation(class: EnforcementClass) -> (AssuranceLevel, &'static str) {
    match class {
        EnforcementClass::X0 => (AssuranceLevel::Advisory, "advisory, no bound"),
        EnforcementClass::X1 | EnforcementClass::X2 => (
            AssuranceLevel::Enforced,
            "enforced at the controlled boundary",
        ),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalKeyAssurance {
    pub signature_valid: bool,
    pub algorithm_allowed: bool,
    pub openpgp_binding_signature_valid: bool,
    pub openpgp_back_signature_valid: bool,
    pub webauthn_user_presence_or_verification: bool,
    pub role_binding_live_at_fresh_kt_head: bool,
    pub hardware_provenance_claimed: bool,
    pub external_revocation_verified: bool,
    pub people_statements_advisory: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssuranceProperty {
    pub name: String,
    pub assurance: AssuranceLevel,
    pub holds: bool,
}
impl ExternalKeyAssurance {
    pub fn all_currently_hold(&self) -> bool {
        self.properties().iter().all(|property| property.holds)
    }

    pub fn properties(&self) -> Vec<AssuranceProperty> {
        self.properties_with_hardware_attestation(false)
    }

    /// The crypto/identity driver supplies successful attestation-chain verification against a
    /// vendor root pinned by this deployment. A declaration alone never establishes provenance.
    pub fn properties_with_hardware_attestation(
        &self,
        verified_to_pinned_vendor_root: bool,
    ) -> Vec<AssuranceProperty> {
        vec![
            AssuranceProperty {
                name: "signature valid".into(),
                assurance: AssuranceLevel::Enforced,
                holds: self.signature_valid,
            },
            AssuranceProperty {
                name: "algorithm allowed".into(),
                assurance: AssuranceLevel::Enforced,
                holds: self.algorithm_allowed,
            },
            AssuranceProperty {
                name: "OpenPGP binding and back-signatures valid".into(),
                assurance: AssuranceLevel::Enforced,
                holds: self.openpgp_binding_signature_valid && self.openpgp_back_signature_valid,
            },
            AssuranceProperty {
                name: "WebAuthn user presence or verification".into(),
                assurance: AssuranceLevel::Enforced,
                holds: self.webauthn_user_presence_or_verification,
            },
            AssuranceProperty {
                name: "role binding live at a fresh KT head".into(),
                // §22.3 gates the designed lifecycle even when the observation holds.
                assurance: AssuranceLevel::Unavailable,
                holds: self.role_binding_live_at_fresh_kt_head,
            },
            AssuranceProperty {
                name: "hardware provenance".into(),
                assurance: if self.hardware_provenance_claimed && verified_to_pinned_vendor_root {
                    AssuranceLevel::EnforcedConditional
                } else {
                    AssuranceLevel::NotProvided
                },
                holds: self.hardware_provenance_claimed && verified_to_pinned_vendor_root,
            },
            AssuranceProperty {
                name: "external revocation verified".into(),
                assurance: AssuranceLevel::Verified,
                holds: self.external_revocation_verified,
            },
            AssuranceProperty {
                name: "people statements".into(),
                assurance: AssuranceLevel::Advisory,
                holds: self.people_statements_advisory,
            },
        ]
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeAssurance {
    pub mode: BridgeMode,
    pub host_operated: bool,
    pub statement: String,
    pub plaintext_recipients: Vec<String>,
    pub properties: Vec<AssuranceProperty>,
}
/// PRD §25 E3. The approval and inventory use the same disclosure.
pub const MATRIX_RELAY_LABEL: &str = "The bridge operator and Matrix recipients can read the messages and files. Matrix homeservers see ciphertext, room membership, sender and device identifiers, timing, sizes, event relationships and redactions. Deletion is not guaranteed. Matrix devices do not establish a Ratatoskr identity.";

pub fn bridge_assurance(
    mode: BridgeMode,
    host_operated: bool,
    platform: impl Into<String>,
) -> BridgeAssurance {
    let platform = platform.into();
    let matrix = mode == BridgeMode::RelaySealed && platform.eq_ignore_ascii_case("matrix");
    let statement = match mode {
        BridgeMode::RelaySealed if matrix => MATRIX_RELAY_LABEL.into(),
        BridgeMode::Notify => format!("fixed-schema activity metadata reaches {platform}"),
        BridgeMode::Mirror => format!(
            "plaintext reaches the bridge operator and {platform}, which keeps what it receives"
        ),
        BridgeMode::RelaySealed => format!(
            "encrypted from the bridge to your key; the bridge operator can read it; {platform} receives ciphertext and sees {UNPROTECTED_FIELDS}"
        ),
    };
    let plaintext_recipients = match mode {
        BridgeMode::Notify => vec![],
        BridgeMode::Mirror => vec!["bridge operator".into(), platform.clone()],
        BridgeMode::RelaySealed if matrix => {
            vec!["bridge operator".into(), "Matrix recipients".into()]
        }
        BridgeMode::RelaySealed => vec!["bridge operator".into()],
    };
    let mut properties = vec![
        AssuranceProperty {
            name: match mode {
                BridgeMode::Notify => "What the platform receives: no more than the fixed notice schema",
                BridgeMode::RelaySealed => "What the platform receives: ciphertext plus the listed unprotected fields",
                BridgeMode::Mirror => "What the platform receives: declared exposure; no confidentiality from the platform",
            }.into(),
            assurance: if matrix { AssuranceLevel::Unavailable } else if mode == BridgeMode::Mirror { AssuranceLevel::NotProvided } else { AssuranceLevel::Enforced },
            holds: !matrix && mode != BridgeMode::Mirror,
        },
        AssuranceProperty {
            name: "Per-author platform opt-in, identity ceilings, and command confirmation at compliant endpoints".into(),
            assurance: AssuranceLevel::Enforced,
            holds: true,
        },
        AssuranceProperty {
            name: "Deletion on a platform: advisory, no bound".into(),
            assurance: AssuranceLevel::Advisory,
            holds: false,
        },
    ];
    if matches!(mode, BridgeMode::Mirror | BridgeMode::RelaySealed) {
        properties.push(AssuranceProperty {
            name: "Confidentiality from the bridge operator: none".into(),
            assurance: AssuranceLevel::NotProvided,
            holds: false,
        });
    }
    BridgeAssurance {
        mode,
        host_operated,
        statement,
        plaintext_recipients,
        properties,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReportingMode {
    Enabled,
    DeniabilityKept,
}
pub fn reporting_label(mode: ReportingMode) -> &'static str {
    match mode {
        ReportingMode::Enabled => {
            "reporting enabled; unreviewed; unproven in this build. A reported message is non-deniable to the moderator. Reporting cannot reverse a spend, retract a leak, or refund a wake"
        }
        ReportingMode::DeniabilityKept => {
            "reporting disabled; deniability kept, accountability given up"
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportingClaim {
    pub mode: ReportingMode,
    pub text: String,
    pub evidence: EvidenceStatus,
    pub assurance: Option<AssuranceLevel>,
}

/// Reporting needs evidence specific to the franking protocol (§9.4).
pub fn reporting_claim(mode: ReportingMode, manifest: Option<&VerifiedManifest>) -> ReportingClaim {
    let (status, proven) = manifest.map_or((EvidenceStatus::Unreviewed, false), |m| {
        m.evidence_for("reporting.franking", EvidenceRequirement::SecurityGuarantee)
    });
    let proven = mode == ReportingMode::Enabled && proven;
    ReportingClaim {
        mode,
        text: if proven {
            "reporting enabled; moderator reports are verifiable; reported messages are non-deniable to the moderator. Reporting cannot reverse a spend, retract a leak, or refund a wake".into()
        } else {
            reporting_label(mode).into()
        },
        evidence: if status == EvidenceStatus::Unimplemented {
            EvidenceStatus::Unreviewed
        } else {
            status
        },
        assurance: proven.then_some(AssuranceLevel::Enforced),
    }
}
impl AssuranceLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforced => "enforced",
            Self::EnforcedConditional => "enforced-conditional",
            Self::Verified => "verified",
            Self::Advisory => "advisory",
            Self::NotProvided => "not-provided",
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
            "not-provided" => Ok(Self::NotProvided),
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
    pub component: String,
    pub conditions: Vec<Condition>,
    pub detector: String,
    pub procedure: String,
    pub detection_latency: String,
    pub detection_does_not_cover: String,
    pub maximum_overshoot: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Condition {
    pub id: ConditionId,
    pub name: String,
    pub holds: Option<bool>,
    /// What was looked at and when, or why nobody can look.
    #[serde(default)]
    pub basis: Option<Basis>,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ConditionId {
    Parameter(Param),
    Named(String),
}
impl ConditionId {
    pub fn named(name: impl Into<String>) -> Self {
        Self::Named(name.into())
    }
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
    pub scope: &'static str,
    pub issuer: &'static str,
    pub failure_mode: &'static str,
    pub component: &'static str,
    pub conditions: &'static [&'static str],
    pub detector: &'static str,
    pub procedure: &'static str,
    pub detection_latency: &'static str,
    pub detection_does_not_cover: &'static str,
    pub maximum_overshoot: &'static str,
    pub bounds: &'static [Param],
    pub capabilities: &'static [&'static str],
}

const ROLLBACK_ANCHOR: &str = "the V or hardware rollback anchor is available";
const INDEPENDENT_QUORUM: &str = "the independent V quorum or hardware counter is available";

/// What only a custodian's rollback anchor can show (§3.9, V quorum).
pub const VERIFIER_CONDITIONS: [&str; 2] = [ROLLBACK_ANCHOR, INDEPENDENT_QUORUM];

/// Class semantics, independent of whether this deployment meets their conditions (§10.2).
pub const EFFECT_ASSURANCE: &str = "E1 exactly-once is enforced for fenced, deduplicated internal transactions with durable commits. E2 exactly-once is enforced-conditional on the external system honoring its idempotency contract within the key-retention window. E3 has no exactly-once guarantee. The independent journal preserves attempt evidence across broker restoration (§10.3, §19).";

pub const GUARANTEES: &[CatalogEntry] = &[
    CatalogEntry {
        id: "confidentiality",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "Content sealed in epoch *E* is readable only by devices that were members in *E*, and every party those devices pass plaintext to. History policy may extend to newcomers (§7.3). Former members keep what they already received.",
        scope: "sealed message content within an MLS epoch and its declared plaintext recipients",
        issuer: "the sending and receiving endpoints",
        failure_mode: "a member device or declared plaintext recipient is compromised",
        component: "MLS encryption and endpoint admission validation",
        conditions: &[basis::GROUP_VALID],
        detector: "endpoint members",
        procedure: "verify the signed MLS sender chain and membership state",
        detection_latency: "on each commit and message validation",
        detection_does_not_cover: "content already passed to a plaintext recipient",
        maximum_overshoot: "not applicable",
        bounds: &[],
        capabilities: &["core.signature-binding", "core.admission-validation"],
    },
    CatalogEntry {
        id: "host-confidentiality",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "Only under §3.4 and §3.5 conditions, with §3.9 bounds, only for the history range the label names. **Unavailable** in a deployment without the independent witnesses §7.6 requires.",
        scope: "new content in a space during the history range named by its label",
        issuer: "the compliant endpoint and its witnessed KT inputs",
        failure_mode: "the host controls an admission or plaintext path",
        component: "endpoint admission, MLS sealing, KT witness verification, and label evaluation",
        conditions: &[
            basis::HOST_INDEPENDENT,
            basis::KT_FRESH,
            basis::KT_WITNESSED,
            basis::NO_HOST_PATH,
            basis::RELEASE_INDEPENDENT,
        ],
        detector: "KT witnesses and space members",
        procedure: "compare witnessed KT heads and re-evaluate the four disclosure paths",
        detection_latency: "at each sequenced head and within the configured KT staleness bound",
        detection_does_not_cover: "content sent during an earlier weaker range or to a declared plaintext recipient",
        maximum_overshoot: "not applicable",
        bounds: &[Param::KtMaxStaleness, Param::KtWitnessK],
        capabilities: &[
            "core.admission-validation",
            "core.signature-binding",
            "core.security-bounds",
        ],
    },
    CatalogEntry {
        id: "admission",
        assurance: AssuranceLevel::Enforced,
        statement: "Compliant endpoints validate each proposed device before admission (§4.3). They reject a host-trusting certificate if the current label or policy minimum is host-confidential.",
        scope: "device admission to an MLS group",
        issuer: "each compliant admitting endpoint",
        failure_mode: "an unvalidated or fraudulent device is admitted",
        component: "the endpoint admission validator",
        conditions: &[basis::ADMISSION_VALID],
        detector: "the admitting endpoint and other members",
        procedure: "verify the certificate and its client class, consent, authority, KT witnesses and freshness",
        detection_latency: "before the commit is accepted",
        detection_does_not_cover: "a false client class certified by a compromised admitting device or a malicious member that shares plaintext",
        maximum_overshoot: "not applicable",
        bounds: &[Param::KtMaxStaleness, Param::KtWitnessK],
        capabilities: &["core.admission-validation"],
    },
    CatalogEntry {
        id: "direct-space-lock",
        assurance: AssuranceLevel::Enforced,
        statement: "A direct space never admits a device of a third principal, and never admits a bridge (§6.11).",
        scope: "membership and bridge composition of a direct space",
        issuer: "the two direct-space member endpoints",
        failure_mode: "a third principal or bridge is admitted",
        component: "the direct-space policy validator",
        conditions: &[basis::DIRECT],
        detector: "the direct-space members",
        procedure: "compare the authenticated roster and policy generation",
        detection_latency: "at each membership commit",
        detection_does_not_cover: "behavior of a compromised member endpoint",
        maximum_overshoot: "not applicable",
        bounds: &[],
        capabilities: &["space.direct"],
    },
    CatalogEntry {
        id: "authenticity",
        assurance: AssuranceLevel::Enforced,
        statement: "Every message is signed by the sending device, and its header is bound to its body. The signature cannot tell you whether the header is truthful or whether a person, an operator or a model caused the device to sign.",
        scope: "sender identity and header/body binding of each message",
        issuer: "the sending device and receiving endpoint",
        failure_mode: "a forged signature or mismatched body is accepted",
        component: "the signed rtk-proto header and body verifier",
        conditions: &[basis::KEY_UNCOMPROMISED],
        detector: "every receiving endpoint",
        procedure: "verify the domain-separated device signature and header digest",
        detection_latency: "before dispatch or decryption",
        detection_does_not_cover: "a signer that deliberately sends misleading but valid content",
        maximum_overshoot: "not applicable",
        bounds: &[],
        capabilities: &["core.signature-binding"],
    },
    CatalogEntry {
        id: "completeness",
        assurance: AssuranceLevel::Verified,
        statement: "Sender chains detect a gap once a later message or checkpoint arrives. Cannot detect a withheld final message until the next checkpoint exchange. Cannot detect a conversation hidden from every member. Verification states in §7.7.",
        scope: "the observed sender chain and checkpoints",
        issuer: "space members and checkpoint witnesses",
        failure_mode: "a withheld or missing message is not detected until a later comparison",
        component: "the sender-chain and checkpoint verifier",
        conditions: &[basis::LATER_MESSAGE],
        detector: "space members",
        procedure: "compare sequence continuity and witnessed checkpoints",
        detection_latency: "when the next later message or checkpoint arrives",
        detection_does_not_cover: "a final message withheld from every member",
        maximum_overshoot: "not applicable",
        bounds: &[],
        capabilities: &["core.verification-states"],
    },
    CatalogEntry {
        id: "authority",
        assurance: AssuranceLevel::Enforced,
        statement: "Consequential typed operations are validated before injection or action (§6.4, §12). For members in enforcement class **X0**: **advisory, no bound**.",
        scope: "typed operations at controlled dispatch boundaries",
        issuer: "the endpoint dispatch gate",
        failure_mode: "an operation is injected or acted on without the required authority",
        component: "the typed operation registry and dispatch gate",
        conditions: &[basis::CLASS_SUPPORTS],
        detector: "the endpoint and its policy evaluator",
        procedure: "validate the operation, rights, consent, and generation immediately before action",
        detection_latency: "at every action boundary",
        detection_does_not_cover: "actions by an uncontrolled X0 endpoint",
        maximum_overshoot: "not applicable",
        bounds: &[
            Param::CapabilityTokenLifetime,
            Param::CapabilityTokenLifetimeSensitive,
        ],
        capabilities: &["core.typed-outcomes"],
    },
    CatalogEntry {
        id: "consent",
        assurance: AssuranceLevel::Enforced,
        statement: "Applied wherever Ratatoskr controls what is delivered into the principal's context (every tier). Consent about what other principals' endpoints do with a principal's content is enforced only on their mediated paths, and only against a policy those endpoints hold fresh (§12.9). Loosening a consent manifest is enforced only where the controller key is separated from the agent.",
        scope: "delivery and mediated effects governed by a consent manifest",
        issuer: "the recipient's endpoint and separated controller",
        failure_mode: "a stale or unauthorized consent loosening is applied",
        component: "the consent manifest evaluator and controller-key gate",
        conditions: &[basis::CONSENT_FRESH, basis::CONTROLLER_SEPARATE],
        detector: "the recipient endpoint",
        procedure: "evaluate the signed consent projection and generation",
        detection_latency: "at delivery and effect dispatch",
        detection_does_not_cover: "what another endpoint does after receiving plaintext",
        maximum_overshoot: "not applicable",
        bounds: &[Param::ConsentFreshness, Param::ControllerObjectionWindow],
        capabilities: &["consent.manifest", "consent.bridge-opt-in"],
    },
    CatalogEntry {
        id: "secrets-containment",
        assurance: AssuranceLevel::Enforced,
        statement: "A secret's value is never placed in a model context, a tool argument, a log, a header, a URL, a ledger, a journal, or any derivative by compliant software outside the authorized use itself (the sidecar placing the credential into declared positions of requests it builds, or a veiled cell holding the value with no egress). Protects against accidental exposure; does not bound what an agent learns through declared use channels (the ledger does).",
        scope: "secret values outside the authorized custodian gate",
        issuer: "the custodian and endpoint boundary",
        failure_mode: "a value is copied into context, logs, metadata, or durable evidence",
        component: "the custodian handle gate and typed effect boundary",
        conditions: &[basis::VALUE_INSIDE],
        detector: "the custodian and runtime canary tests",
        procedure: "inspect boundary records and run the no-value canary suite",
        detection_latency: "for every use and crash-recovery path",
        detection_does_not_cover: "a destination's authorized use of the value",
        maximum_overshoot: "not applicable",
        bounds: &[],
        capabilities: &["core.secret-handle-gate"],
    },
    CatalogEntry {
        id: "secrets-opacity-veiled",
        assurance: AssuranceLevel::Enforced,
        statement: "Agent code holds the value only in a no-egress, no-persistent-write cell; every released observation is charged against the per-lineage ledger with atomic admission. At most the ledger bound per live lineage.",
        scope: "veiled cell releases for one live secret lineage",
        issuer: "the custodian leak ledger",
        failure_mode: "charged output exceeds the lineage bound",
        component: "the no-egress cell and atomic lineage ledger",
        conditions: &[ROLLBACK_ANCHOR],
        detector: "the custodian and independent verifier",
        procedure: "verify reserve-before-release and the signed monotone ledger",
        detection_latency: "before each release",
        detection_does_not_cover: "side channels outside the modeled ledger",
        maximum_overshoot: "not applicable",
        bounds: &[Param::QL, Param::VQuorum],
        capabilities: &["secret.s2.bound"],
    },
    CatalogEntry {
        id: "secrets-opacity-mediated-key-bound",
        assurance: AssuranceLevel::Enforced,
        statement: "By construction.",
        scope: "key-bound mediated adapter operations",
        issuer: "the reviewed bound-use adapter",
        failure_mode: "the agent receives a credential or destination can use an unbound key",
        component: "the typed adapter request builder",
        conditions: &[basis::ADAPTER_REVIEWED],
        detector: "the adapter review gate",
        procedure: "verify the typed request schema and reflection evidence",
        detection_latency: "at adapter admission and each use",
        detection_does_not_cover: "destination behavior outside the reviewed operation",
        maximum_overshoot: "not applicable",
        bounds: &[Param::RevocationFeedFreshness],
        capabilities: &["secret.s2.bound"],
    },
    CatalogEntry {
        id: "secrets-opacity-mediated-bearer-read-twin-gated",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "The p_f bound; 2^−m for near-uniform compared fields.",
        scope: "twin-gated bearer-read projections",
        issuer: "the twin gate and custodian",
        failure_mode: "a reflecting or colluding destination defeats the probabilistic bound",
        component: "the twin comparison and reissue gate",
        conditions: &[basis::TWIN_INDEPENDENT, basis::COMPARED_COVERED],
        detector: "the twin-gate verifier",
        procedure: "compare projections and quarantine on mismatch",
        detection_latency: "per paired use and reissue",
        detection_does_not_cover: "identity-canonicalizing collusion and unmodeled fields",
        maximum_overshoot: "not applicable",
        bounds: &[Param::TwinGateReissue, Param::TwinComparisonCoverage],
        capabilities: &["secret.s2.bound"],
    },
    CatalogEntry {
        id: "secrets-opacity-mediated-bearer-write-or-twinless-read",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "On reviewed non-reflection (T-DNR).",
        scope: "mediated bearer writes and twinless reads",
        issuer: "the reviewed adapter and destination",
        failure_mode: "the destination reflects a credential-derived value",
        component: "the reviewed adapter reflection declaration",
        conditions: &[basis::REFLECTION_CURRENT],
        detector: "the adapter review process",
        procedure: "run the reflecting-fake rehearsal and record the projection",
        detection_latency: "at adapter review and each release",
        detection_does_not_cover: "a destination side effect or unprojected reflection",
        maximum_overshoot: "not applicable",
        bounds: &[Param::OrpMonitorCadence],
        capabilities: &["secret.s2.bound"],
    },
    CatalogEntry {
        id: "secrets-opacity-pass-through",
        assurance: AssuranceLevel::NotProvided,
        statement: "Reveal-equivalent, acknowledged by the creator, and labeled.",
        scope: "pass-through secret uses",
        issuer: "the creator and destination",
        failure_mode: "the agent can extract the value by design",
        component: "no opacity boundary is provided",
        conditions: &[basis::REVEAL_ACKNOWLEDGED],
        detector: "the disclosure ledger",
        procedure: "render the reveal-equivalent wording before use",
        detection_latency: "before each use",
        detection_does_not_cover: "all extraction through the unrestricted request surface",
        maximum_overshoot: "not applicable",
        bounds: &[],
        capabilities: &["secret.s2.contained"],
    },
    CatalogEntry {
        id: "secrets-shared-basis",
        assurance: AssuranceLevel::Advisory,
        statement: "In every mediated class the agent never holds the value (**I-NOCRED**). A bearer or symmetric value is held by its destination, which can disclose it. Every class rests on the attested custodian boundary, the reviewed closed operation set, and the ledger's crash-safe accounting.",
        scope: "the common assumptions of mediated secret use",
        issuer: "the custodian boundary",
        failure_mode: "custodian compromise or incorrect operation classification",
        component: "the attested custodian and operation registry",
        conditions: &[basis::CUSTODIAN_CLASS, basis::CLOSED_SET],
        detector: "the custodian and review gate",
        procedure: "check attestation, operation admission, and ledger state",
        detection_latency: "at admission and use",
        detection_does_not_cover: "physical and microarchitectural side channels",
        maximum_overshoot: "no bound",
        bounds: &[],
        capabilities: &["secret.s2.bound"],
    },
    CatalogEntry {
        id: "secrets-use-policy-and-destination-pinning",
        assurance: AssuranceLevel::Enforced,
        statement: "At the gate and sidecar; every use carries a **passport** the custodian validates (caller-bound proof, policy clause, nonce, attestation). Pinning extends to objects where operations address attacker-influenceable targets.",
        scope: "secret use requests and pinned destinations",
        issuer: "the custodian use gate",
        failure_mode: "a use reaches an unnamed destination or operation",
        component: "the passport validator and destination pinning policy",
        conditions: &[basis::PASSPORT_CURRENT, basis::DESTINATION_MATCHES],
        detector: "the custodian",
        procedure: "validate passport, policy clause, nonce, attestation, and resolved destination",
        detection_latency: "before the first byte",
        detection_does_not_cover: "a destination's behavior after authorized receipt",
        maximum_overshoot: "not applicable",
        bounds: &[Param::RevocationFeedFreshness],
        capabilities: &["core.secret-handle-gate"],
    },
    CatalogEntry {
        id: "secrets-budgets",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "Per-lineage bit ledgers with atomic reserve-before-release, **enforced** at each custodian; lineage lifetime caps **enforced** across rotation and relay; use counts in `partitioned`/`sequenced` modes, with rollback and equivocation **verified** through the use ledger and checkpoints. Commit layer (L-keyed atomic state machine, one-time leases, V-at-commit authorizations, authenticated COMMIT) makes accounting survive host rollback and concurrent retriers.",
        scope: "per-lineage bits and counted secret uses",
        issuer: "the custodian and independent spend register",
        failure_mode: "concurrent or rolled-back custodians overspend",
        component: "the atomic reserve and sequenced spend ledger",
        conditions: &[INDEPENDENT_QUORUM],
        detector: "the spend register and checkpoints",
        procedure: "replay the anchored ledger and compare total reservations",
        detection_latency: "at each reservation and restore",
        detection_does_not_cover: "a compromised custodian boundary",
        maximum_overshoot: "not applicable",
        bounds: &[Param::QL, Param::VQuorum],
        capabilities: &["secret.budget.partitioned", "secret.budget.sequenced"],
    },
    CatalogEntry {
        id: "locators",
        assurance: AssuranceLevel::Enforced,
        statement: "Reveal nothing to a non-member or the host; resolve only for those who can already see the target (§6.12).",
        scope: "locator resolution for sealed objects",
        issuer: "the endpoint resolver",
        failure_mode: "a non-member learns a target or resolution performs an action",
        component: "the locator access check",
        conditions: &[basis::REQUESTER_SEES],
        detector: "the resolving endpoint",
        procedure: "compare membership and object visibility before resolving",
        detection_latency: "for each resolution",
        detection_does_not_cover: "metadata visible to the broker. A locator shows a key number, by which anyone can tell that two locators come from the same space until its administrator changes the key. A former member keeps the keys it had and can read from a locator which space and position it names, and none of the content",
        maximum_overshoot: "not applicable",
        bounds: &[],
        capabilities: &["locator"],
    },
    CatalogEntry {
        id: "non-discoverability",
        assurance: AssuranceLevel::Enforced,
        statement: "Identifiers are unguessable; unknown and private identifiers return the same response; KT does not enumerate; the directory contains only what was deliberately listed (§13.9). It is not hiding from the host.",
        scope: "private identifiers and directory lookups",
        issuer: "the compliant broker and gateway",
        failure_mode: "unknown and private identifiers receive distinguishable responses",
        component: "the uniform probe response",
        conditions: &[basis::UNGUESSABLE, basis::LISTING_EXPLICIT],
        detector: "the probe test harness",
        procedure: "compare response class and body for unknown and private IDs",
        detection_latency: "on every lookup",
        detection_does_not_cover: "traffic analysis by the host",
        maximum_overshoot: "not applicable",
        bounds: &[],
        capabilities: &["locator"],
    },
    CatalogEntry {
        id: "effects",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: EFFECT_ASSURANCE,
        scope: "external effects and their attempt evidence",
        issuer: "the effect runner and independent evidence journal",
        failure_mode: "an effect is acknowledged without a durable attempt or is silently retried",
        component: "the journal-first effect protocol",
        conditions: &[basis::EVIDENCE_REACHABLE, basis::E2_CONTRACT],
        detector: "the reconciler and evidence journal",
        procedure: "replay attempt, outcome, and reconciliation records",
        detection_latency: "at append and restore",
        detection_does_not_cover: "the external system's own transaction semantics",
        maximum_overshoot: "not applicable",
        bounds: &[Param::DedupRetention],
        capabilities: &["journal.evidence"],
    },
    CatalogEntry {
        id: "authority-journal",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "An authority event is committed exactly when durable in the independent authority journal; the primary store is derived from it; a crash or restore can neither lose a committed revocation nor apply an uncommitted one (§19).",
        scope: "authority events and primary-store application",
        issuer: "the independent authority journal",
        failure_mode: "a committed revocation is lost or an uncommitted event is applied",
        component: "journal-first authority commit and replay",
        conditions: &[basis::JOURNAL_DURABLE],
        detector: "the restore driver and journal witnesses",
        procedure: "append, apply past applied_through, and compare witnessed heads",
        detection_latency: "at commit and restore",
        detection_does_not_cover: "events after an unavailable or gapped journal",
        maximum_overshoot: "not applicable",
        bounds: &[],
        capabilities: &["journal.authority.first"],
    },
    CatalogEntry {
        id: "receipts",
        assurance: AssuranceLevel::Advisory,
        statement: "Each receipt names who issued it and what that issuer observed. No receipt implies another (§9.2).",
        scope: "issuer-labeled protocol receipts",
        issuer: "the receipt issuer",
        failure_mode: "a receipt is interpreted as evidence of another issuer's observation",
        component: "rtk-proto receipt kind and issuer checks",
        conditions: &[basis::ISSUER_ROLE],
        detector: "the receiving endpoint",
        procedure: "verify receipt signature, kind, subject, and issuer",
        detection_latency: "on receipt ingestion",
        detection_does_not_cover: "what the issuer did not observe",
        maximum_overshoot: "no bound",
        bounds: &[],
        capabilities: &[],
    },
    CatalogEntry {
        id: "budgets-cost-14-3",
        assurance: AssuranceLevel::Advisory,
        statement: "Enforced-conditional with controlled credentials; advisory with **no bound** with uncontrolled credentials.",
        scope: "operation cost budgets",
        issuer: "the policy and delivery budget evaluator",
        failure_mode: "an uncontrolled credential is presented as bounded",
        component: "the cost budget evaluator",
        conditions: &[basis::CREDENTIAL_CONTROLLED],
        detector: "the policy evaluator",
        procedure: "classify credential control before applying a budget",
        detection_latency: "at policy admission",
        detection_does_not_cover: "overshoot for uncontrolled credentials",
        maximum_overshoot: "no bound",
        bounds: &[],
        capabilities: &[],
    },
    CatalogEntry {
        id: "burn-and-expiry",
        assurance: AssuranceLevel::Enforced,
        statement: "Deletion is enforced within compliant software and advisory against hostile parties. The broker and endpoints retire ciphertext, plaintext, keys and queue entries. Managed quotes follow the burn feed within the freshness bound.",
        scope: "burn, expiry, and managed copies",
        issuer: "compliant endpoints and the burn feed",
        failure_mode: "a hostile host retains a copy despite a deletion claim",
        component: "burn feed synchronization and endpoint deletion",
        conditions: &[basis::BURN_SYNCED],
        detector: "members and burn-feed checkpoints",
        procedure: "verify signed burn notices and endpoint state",
        detection_latency: "within the burn-sync bound",
        detection_does_not_cover: "host-held copies and unsynced endpoints",
        maximum_overshoot: "no bound",
        bounds: &[Param::BurnSyncMaxStaleness],
        // Journal order and signatures do not establish deletion.
        capabilities: &[],
    },
    CatalogEntry {
        id: "burn-receipts",
        assurance: AssuranceLevel::Advisory,
        statement: "Signed deletion claims are advisory. A receipt identifies who claimed to delete which copy and when. A valid chain cannot prove deletion.",
        scope: "signed deletion receipts",
        issuer: "the broker or recipient device",
        failure_mode: "a signer claims deletion while retaining a copy",
        component: "burn receipts",
        conditions: &[],
        detector: "members",
        procedure: "check the signer, object and time on the receipt",
        detection_latency: "when the receipt arrives",
        detection_does_not_cover: "the truth of a signed deletion claim",
        maximum_overshoot: "no bound",
        bounds: &[],
        capabilities: &[],
    },
    CatalogEntry {
        id: "burn-key-erasure",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "Cryptographic erasure is enforced-conditional. Retained ciphertext becomes unreadable only once every recipient, archive, backup and custodian has destroyed every relevant key and the MLS epoch has advanced.",
        scope: "ciphertext retained after a burn",
        issuer: "each holder of a decryption key",
        failure_mode: "a recipient or backup retains key material",
        component: "message and epoch key deletion",
        conditions: &[basis::KEYS_DESTROYED],
        detector: "each endpoint for its own copies",
        procedure: "check local erasure and MLS epoch advancement",
        detection_latency: "after key destruction and epoch advancement",
        detection_does_not_cover: "other devices and uncontrolled copies",
        maximum_overshoot: "no bound",
        bounds: &[],
        // No registered capability attests destruction of all key copies.
        capabilities: &[],
    },
    CatalogEntry {
        id: "exposure",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "Every link, webhook, bridge delivery, notify notice, and gateway read Ratatoskr creates is declared and recorded before it takes effect. Cannot record a copy a member makes by other means (§7.10).",
        scope: "Ratatoskr-created links, webhooks, bridges, notices, and reads",
        issuer: "the disclosure ledger",
        failure_mode: "an external effect starts without an intent recorded first",
        component: "ledger-before-effect and disclosure-path registry",
        conditions: &[basis::LEDGER_DURABLE],
        detector: "the ledger and reconciler",
        procedure: "replay intent, possible, outcome, and reconciliation states",
        detection_latency: "before the first byte and after restore",
        detection_does_not_cover: "copies made outside Ratatoskr's paths",
        maximum_overshoot: "not applicable",
        bounds: &[],
        capabilities: &["journal.evidence"],
    },
    CatalogEntry {
        id: "human-ceremonies",
        assurance: AssuranceLevel::EnforcedConditional,
        statement: "A decision that needs a human is complete only when confirmed on a channel the agent cannot drive; otherwise the dependent guarantee is unavailable (§20.1).",
        scope: "human-needed policy decisions",
        issuer: "a conforming ceremony client",
        failure_mode: "an agent-driven confirmation is accepted as human consent",
        component: "the ceremony channel and signed rendered digest",
        conditions: &[basis::CHANNEL_SEPARATE],
        detector: "the ceremony verifier",
        procedure: "verify proposal digest, wording, channel, and confirmation signature",
        detection_latency: "before the decision takes effect",
        detection_does_not_cover: "a compromised human or conforming client",
        maximum_overshoot: "not applicable",
        bounds: &[],
        capabilities: &["ceremony.cli"],
    },
    CatalogEntry {
        id: "wake",
        assurance: AssuranceLevel::Advisory,
        statement: "Endpoints enforce semantic dispatch. The broker can suppress, delay, downgrade (visibly), and generate content-free traffic.",
        scope: "wake requests and broker grants",
        issuer: "the endpoint dispatch gate",
        failure_mode: "a broker downgrade is hidden or a wake is mistaken for semantic dispatch",
        component: "wake grant and endpoint semantic-dispatch checks",
        conditions: &[basis::VALIDATED_FIRST],
        detector: "the endpoint",
        procedure: "compare requested, granted, and dispatched wake levels",
        detection_latency: "on every wake",
        detection_does_not_cover: "broker availability and timing",
        maximum_overshoot: "no bound",
        bounds: &[],
        capabilities: &[],
    },
    CatalogEntry {
        id: "metadata",
        assurance: AssuranceLevel::Advisory,
        statement: "No hiding from the host, no sender privacy. Minimized via padding buckets, header minimalism, sealed references, optional oblivious relays for unauthenticated reads. No anonymity claim. What the host says it keeps is advisory; that its statement changed is verified (§3.8).",
        scope: "broker-visible metadata in sealed spaces",
        issuer: "the protocol headers and operator statement",
        failure_mode: "metadata is mistaken for hidden content or anonymity",
        component: "header minimization and padding",
        conditions: &[basis::HOST_KEEPS_LIST],
        detector: "members and monitoring clients",
        procedure: "compare emitted metadata with the HostVisibleMetadata registry",
        detection_latency: "on each protocol change",
        detection_does_not_cover: "traffic analysis and host-visible sender identity",
        maximum_overshoot: "no bound",
        bounds: &[],
        capabilities: &[],
    },
];
/// The original burn question covers all three §8.1 guarantees.
pub const BURN_GUARANTEES: [&str; 3] = ["burn-and-expiry", "burn-receipts", "burn-key-erasure"];

pub fn catalog() -> impl Iterator<Item = &'static CatalogEntry> {
    GUARANTEES.iter()
}
/// The opacity a use of `class` has (§7.11). One secret can have uses of several classes, and
/// what holds for one of them says nothing about another.
pub fn secret_opacity(class: rtk_types::UseClass) -> &'static str {
    use rtk_types::{MraClass, UseClass};
    match class {
        UseClass::Veiled => "secrets-opacity-veiled",
        UseClass::Mediated(MraClass::Mra1) => "secrets-opacity-mediated-key-bound",
        UseClass::Mediated(MraClass::Mra2) => "secrets-opacity-mediated-bearer-read-twin-gated",
        UseClass::Mediated(MraClass::Mra3) => {
            "secrets-opacity-mediated-bearer-write-or-twinless-read"
        }
        UseClass::Mediated(MraClass::Mra4) => "secrets-opacity-pass-through",
        UseClass::Mediated(MraClass::Mra5) => "secrets-shared-basis",
    }
}
pub fn lookup(id: &str) -> Option<&'static CatalogEntry> {
    catalog().find(|g| g.id == id)
}
pub(crate) fn requirement(level: AssuranceLevel) -> EvidenceRequirement {
    match level {
        AssuranceLevel::Enforced | AssuranceLevel::EnforcedConditional => {
            EvidenceRequirement::SecurityGuarantee
        }
        AssuranceLevel::Verified => EvidenceRequirement::VerifiedClaim,
        AssuranceLevel::Advisory | AssuranceLevel::NotProvided | AssuranceLevel::Unavailable => {
            EvidenceRequirement::None
        }
    }
}

fn condition_id(name: &str) -> ConditionId {
    match name {
        basis::KT_FRESH => ConditionId::Parameter(Param::KtMaxStaleness),
        basis::KT_WITNESSED => ConditionId::Parameter(Param::KtWitnessK),
        ROLLBACK_ANCHOR => ConditionId::Parameter(Param::VQuorum),
        basis::BURN_SYNCED => ConditionId::Parameter(Param::BurnSyncMaxStaleness),
        basis::CONSENT_FRESH => ConditionId::Parameter(Param::ConsentFreshness),
        basis::COMPARED_COVERED => ConditionId::Parameter(Param::TwinComparisonCoverage),
        _ => ConditionId::Named(name.into()),
    }
}

/// A condition or bound failure wins over evidence and never degrades to a weaker label.
/// Unmet conditions must name a condition or bound of the selected guarantee.
pub fn evaluate(
    id: &str,
    bounds: &Bounds,
    unmet_conditions: &BTreeSet<ConditionId>,
    manifest: Option<&VerifiedManifest>,
) -> Result<GuaranteeView, Error> {
    let def = lookup(id).ok_or_else(|| Error::new(Outcome::NotFound, "guarantee"))?;
    let dependencies: BTreeSet<Param> = def.bounds.iter().copied().collect();
    let record = GuaranteeRecord {
        id: def.id.into(),
        scope: def.scope.into(),
        issuer: def.issuer.into(),
        failure_mode: def.failure_mode.into(),
        assurance: def.assurance,
        statement: def.statement.into(),
        bounds: dependencies.clone(),
        component: def.component.into(),
        conditions: def
            .conditions
            .iter()
            .map(|name| {
                let condition = condition_id(name);
                let holds = !unmet_conditions.contains(&condition)
                    && match condition {
                        ConditionId::Parameter(parameter) => !bounds.violated.contains(&parameter),
                        ConditionId::Named(_) => true,
                    };
                Condition {
                    id: condition,
                    name: (*name).into(),
                    holds: Some(holds),
                    basis: None,
                }
            })
            .collect(),
        detector: def.detector.into(),
        procedure: def.procedure.into(),
        detection_latency: def.detection_latency.into(),
        detection_does_not_cover: def.detection_does_not_cover.into(),
        maximum_overshoot: def.maximum_overshoot.into(),
    };
    if unmet_conditions.iter().any(|condition| {
        !record.conditions.iter().any(|known| &known.id == condition)
            && !matches!(condition, ConditionId::Parameter(parameter) if dependencies.contains(parameter))
    }) {
        return Err(Error::invalid("unknown condition"));
    }
    let required = requirement(def.assurance);
    let (evidence, proven) = if required == EvidenceRequirement::None {
        (EvidenceStatus::ImplementedUnproven, true)
    } else {
        let absent = if def
            .capabilities
            .iter()
            .any(|id| crate::evidence::REVIEW_GATED.contains(id))
        {
            EvidenceStatus::Unreviewed
        } else {
            EvidenceStatus::ImplementedUnproven
        };
        manifest.map_or((absent, false), |m| {
            let mut status = EvidenceStatus::OperationallyTested;
            let mut proven = true;
            for capability in def.capabilities {
                let (candidate, candidate_proven) = m.evidence_for(capability, required);
                if candidate < status {
                    status = candidate;
                }
                proven &= candidate_proven;
            }
            if def.capabilities.is_empty() {
                (EvidenceStatus::Unimplemented, false)
            } else {
                (status, proven)
            }
        })
    };
    if let Some(p) = bounds.violated.iter().find(|p| dependencies.contains(p)) {
        return Ok(GuaranteeView {
            record,
            assurance: None,
            unavailable: Some(UnavailableReason {
                reason: format!("bound-violated:{p}"),
                outcome: Some(Outcome::BoundViolated { parameter: *p }),
            }),
            evidence,
            evidence_label: "unavailable".into(),
        });
    }
    let unmet = record
        .conditions
        .iter()
        .find(|condition| condition.holds == Some(false))
        .map(|condition| condition.name.clone())
        .or_else(|| {
            unmet_conditions
                .iter()
                .find_map(|condition| match condition {
                    ConditionId::Parameter(parameter) if dependencies.contains(parameter) => {
                        Some(parameter.to_string())
                    }
                    _ => None,
                })
        });
    if let Some(condition) = unmet {
        let unavailable = UnavailableReason {
            reason: format!("condition unmet: {condition}"),
            outcome: (id == "human-ceremonies").then_some(Outcome::CeremonyRequired),
        };
        return Ok(GuaranteeView {
            record,
            assurance: None,
            unavailable: Some(unavailable),
            evidence,
            evidence_label: "unavailable".into(),
        });
    }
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
        && (required == EvidenceRequirement::None
            || !matches!(
                evidence,
                EvidenceStatus::Unimplemented
                    | EvidenceStatus::ImplementedUnproven
                    | EvidenceStatus::Unreviewed
            ));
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

/// Measurements at one endpoint, in one space (§3.9). Absence is never success.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Observations {
    pub conditions: std::collections::BTreeMap<String, bool>,
    pub parameters: std::collections::BTreeMap<Param, bool>,
    /// By condition, and `bound:⟨parameter⟩` for a bound: what the entry above rests on, or why
    /// there is none.
    pub bases: std::collections::BTreeMap<String, Basis>,
}

pub type ConditionStates = std::collections::BTreeMap<String, Option<bool>>;
pub type GuaranteeStates = std::collections::BTreeMap<String, ConditionStates>;

impl GuaranteeView {
    pub fn failed_bound(&self) -> Option<Param> {
        match self.unavailable.as_ref()?.outcome.as_ref()? {
            Outcome::BoundViolated { parameter } => Some(*parameter),
            _ => None,
        }
    }

    pub fn observed_assurance(&self, complete: bool) -> Option<AssuranceLevel> {
        self.assurance.filter(|level| {
            complete
                || matches!(
                    level,
                    AssuranceLevel::Advisory | AssuranceLevel::NotProvided
                )
        })
    }

    pub fn states(&self) -> ConditionStates {
        self.record
            .conditions
            .iter()
            .map(|c| (c.name.clone(), c.holds))
            .collect()
    }
}

impl Observations {
    pub fn observe(&mut self, condition: &str, holds: bool, basis: Basis) {
        self.conditions.insert(condition.into(), holds);
        self.bases.insert(condition.into(), basis);
    }

    pub fn observe_bound(&mut self, parameter: Param, holds: bool, basis: Basis) {
        self.parameters.insert(parameter, holds);
        self.bases.insert(format!("bound:{parameter}"), basis);
    }

    /// Say why `condition` has no value here. A value observed otherwise keeps its own basis.
    pub fn unknown(&mut self, condition: &str, why: Basis) {
        if !self.conditions.contains_key(condition) {
            self.bases.insert(condition.into(), why);
        }
    }

    /// As [`Self::unknown`], for a bound.
    pub fn unknown_bound(&mut self, parameter: Param, why: Basis) {
        if !self.parameters.contains_key(&parameter) {
            self.bases.insert(format!("bound:{parameter}"), why);
        }
    }

    fn basis(&self, name: &str) -> Basis {
        self.bases
            .get(name)
            .cloned()
            .unwrap_or_else(|| basis::missing(name))
    }

    /// The custodian checks both the independent verifier and hardware alternatives (§3.9).
    pub fn record_v_quorum(&mut self, holds: bool) {
        self.parameters.insert(Param::VQuorum, holds);
        for condition in VERIFIER_CONDITIONS {
            self.conditions.insert(condition.into(), holds);
        }
    }

    pub fn bounds(&self) -> Bounds {
        Bounds::violated(
            self.parameters
                .iter()
                .filter_map(|(&p, &holds)| (!holds).then_some(p)),
        )
    }

    pub fn view(
        &self,
        id: &str,
        manifest: Option<&VerifiedManifest>,
    ) -> Result<GuaranteeView, Error> {
        self.view_for_bound(id, manifest, None)
    }

    /// A query for a particular parameter reports that violation first, even
    /// when another dependency failed in the same space.
    pub fn view_for_bound(
        &self,
        id: &str,
        manifest: Option<&VerifiedManifest>,
        parameter: Option<Param>,
    ) -> Result<GuaranteeView, Error> {
        let entry = lookup(id).ok_or_else(|| Error::new(Outcome::NotFound, "guarantee"))?;
        let unmet = entry
            .conditions
            .iter()
            .filter(|&&name| self.conditions.get(name) == Some(&false))
            .map(|name| condition_id(name))
            .collect();
        let mut bounds = self.bounds();
        if let Some(p) = parameter
            && bounds.violated.contains(&p)
        {
            bounds.violated.retain(|other| *other == p);
        }
        let mut view = evaluate(id, &bounds, &unmet, manifest)?;
        for condition in &mut view.record.conditions {
            condition.holds = self.conditions.get(&condition.name).copied();
            condition.basis = Some(self.basis(&condition.name));
        }
        // A measurement here and a property of all endpoints are distinct (e.g. burn sync).
        for &parameter in entry.bounds {
            let name = format!("bound:{parameter}");
            view.record.conditions.push(Condition {
                id: ConditionId::Parameter(parameter),
                basis: Some(self.basis(&name)),
                name,
                holds: self.parameters.get(&parameter).copied(),
            });
        }
        if view.assurance
            != view.observed_assurance(view.record.conditions.iter().all(|c| c.holds.is_some()))
        {
            view.assurance = None;
            view.evidence_label = "conditions unobserved".into();
        }
        Ok(view)
    }
}
