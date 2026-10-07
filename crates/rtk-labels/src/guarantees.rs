//! Assurance and guarantee records (§3.2, §3.6, §3.9, §23.2).
use crate::{
    Error,
    evidence::{EvidenceRequirement, VerifiedManifest},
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
                name: "OpenPGP back-signature valid".into(),
                assurance: AssuranceLevel::Verified,
                holds: self.openpgp_back_signature_valid,
            },
            AssuranceProperty {
                name: "WebAuthn user presence or verification".into(),
                assurance: AssuranceLevel::Enforced,
                holds: self.webauthn_user_presence_or_verification,
            },
            AssuranceProperty {
                name: "role binding live at a fresh KT head".into(),
                assurance: AssuranceLevel::Enforced,
                holds: self.role_binding_live_at_fresh_kt_head,
            },
            AssuranceProperty {
                name: "hardware provenance".into(),
                assurance: AssuranceLevel::NotProvided,
                holds: self.hardware_provenance_claimed,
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
}
pub fn bridge_assurance(
    mode: BridgeMode,
    host_operated: bool,
    platform: impl Into<String>,
) -> BridgeAssurance {
    let platform = platform.into();
    let statement = match mode {
        BridgeMode::Notify => format!("fixed-schema activity metadata reaches {platform}"),
        BridgeMode::Mirror => format!("plaintext reaches the bridge operator and {platform}"),
        BridgeMode::RelaySealed => format!(
            "plaintext reaches the bridge operator; {platform} receives protected mail fields"
        ),
    };
    let plaintext_recipients = match mode {
        BridgeMode::Notify => vec![],
        BridgeMode::Mirror => vec!["bridge operator".into(), platform.clone()],
        BridgeMode::RelaySealed => vec!["bridge operator".into()],
    };
    BridgeAssurance {
        mode,
        host_operated,
        statement,
        plaintext_recipients,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReportingMode {
    Enabled,
    DeniabilityKept,
}
pub fn reporting_label(mode: ReportingMode) -> &'static str {
    match mode {
        ReportingMode::Enabled => "reporting enabled; moderator reports are verifiable",
        ReportingMode::DeniabilityKept => "reporting disabled; deniability kept",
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
    pub id: ConditionId,
    pub name: String,
    pub holds: bool,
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

const NONE: &[&str] = &[];
const NO_BOUNDS: &[Param] = &[];
type CatalogDetails = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static [Param],
    &'static [&'static str],
);

const fn catalog_id(key: u8) -> &'static str {
    match key {
        0 => "confidentiality",
        1 => "host-confidentiality",
        2 => "admission",
        3 => "direct-space-lock",
        4 => "authenticity",
        5 => "completeness",
        6 => "authority",
        7 => "consent",
        8 => "secrets-containment",
        9 => "secrets-opacity-veiled",
        10 => "secrets-opacity-mediated-key-bound",
        11 => "secrets-opacity-mediated-bearer-read-twin-gated",
        12 => "secrets-opacity-mediated-bearer-write-or-twinless-read",
        13 => "secrets-opacity-pass-through",
        14 => "secrets-shared-basis",
        15 => "secrets-use-policy-and-destination-pinning",
        16 => "secrets-budgets",
        17 => "locators",
        18 => "non-discoverability",
        19 => "effects",
        20 => "authority-journal",
        21 => "receipts",
        22 => "budgets-cost-14-3",
        23 => "burn-and-expiry",
        24 => "exposure",
        25 => "human-ceremonies",
        26 => "wake",
        27 => "metadata",
        _ => panic!("invalid guarantee catalog key"),
    }
}

const fn catalog_entry(
    key: u8,
    id: &'static str,
    assurance: AssuranceLevel,
    statement: &'static str,
) -> CatalogEntry {
    assert!(catalog_id(key) == id);
    let (
        scope,
        issuer,
        failure_mode,
        component,
        conditions,
        detector,
        procedure,
        latency,
        not_covered,
        overshoot,
        bounds,
        capabilities,
    ): CatalogDetails = match key {
        0 => (
            "sealed message content within an MLS epoch and its declared plaintext recipients",
            "the sending and receiving endpoints",
            "a member device or declared plaintext recipient is compromised",
            "MLS encryption and endpoint admission validation",
            &["the MLS group state and device keys remain valid"],
            "endpoint members",
            "verify the signed MLS sender chain and membership state",
            "on each commit and message validation",
            "content already passed to a plaintext recipient",
            "not applicable",
            NO_BOUNDS,
            &["core.signature-binding", "core.admission-validation"],
        ),
        1 => (
            "new content in a space during the history range named by its label",
            "the compliant endpoint and its witnessed KT inputs",
            "the host controls an admission or plaintext path",
            "endpoint admission, MLS sealing, KT witness verification, and label evaluation",
            &[
                "host-independent admission",
                "fresh KT head",
                "k independent witnesses",
                "no host-operated plaintext path",
                "independent release trust",
            ],
            "KT witnesses and space members",
            "compare witnessed KT heads and re-evaluate the four disclosure paths",
            "at each sequenced head and within the configured KT staleness bound",
            "content sent during an earlier weaker range or to a declared plaintext recipient",
            "not applicable",
            &[Param::KtMaxStaleness, Param::KtWitnessK],
            &[
                "core.admission-validation",
                "core.signature-binding",
                "core.security-bounds",
            ],
        ),
        2 => (
            "device admission to an MLS group",
            "each compliant admitting endpoint",
            "an unvalidated or fraudulent device is admitted",
            "the endpoint admission validator",
            &["the admission credential and join consent are valid"],
            "the admitting endpoint and other members",
            "verify the certificate, consent, authority, and freshness checks",
            "before the commit is accepted",
            "a malicious endpoint that lies after admission",
            "not applicable",
            &[Param::KtMaxStaleness, Param::KtWitnessK],
            &["core.admission-validation"],
        ),
        3 => (
            "membership and bridge composition of a direct space",
            "the two direct-space member endpoints",
            "a third principal or bridge is admitted",
            "the direct-space policy validator",
            &["the space remains a direct space"],
            "the direct-space members",
            "compare the authenticated roster and policy generation",
            "at each membership commit",
            "behavior of a compromised member endpoint",
            "not applicable",
            NO_BOUNDS,
            &["space.direct"],
        ),
        4 => (
            "sender identity and header/body binding of each message",
            "the sending device and receiving endpoint",
            "a forged signature or mismatched body is accepted",
            "the signed rtk-proto header and body verifier",
            &["the device signing key remains uncompromised"],
            "every receiving endpoint",
            "verify the domain-separated device signature and header digest",
            "before dispatch or decryption",
            "a signer that deliberately sends misleading but valid content",
            "not applicable",
            NO_BOUNDS,
            &["core.signature-binding"],
        ),
        5 => (
            "the observed sender chain and checkpoints",
            "space members and checkpoint witnesses",
            "a withheld or missing message is not detected until a later comparison",
            "the sender-chain and checkpoint verifier",
            &["a later message or checkpoint arrives"],
            "space members",
            "compare sequence continuity and witnessed checkpoints",
            "when the next later message or checkpoint arrives",
            "a final message withheld from every member",
            "not applicable",
            NO_BOUNDS,
            &["core.verification-states"],
        ),
        6 => (
            "typed operations at controlled dispatch boundaries",
            "the endpoint dispatch gate",
            "an operation is injected or acted on without the required authority",
            "the typed operation registry and dispatch gate",
            &["the endpoint enforcement class supports the operation"],
            "the endpoint and its policy evaluator",
            "validate the operation, rights, consent, and generation immediately before action",
            "at every action boundary",
            "actions by an uncontrolled X0 endpoint",
            "not applicable",
            NO_BOUNDS,
            &["core.typed-outcomes"],
        ),
        7 => (
            "delivery and mediated effects governed by a consent manifest",
            "the recipient's endpoint and separated controller",
            "a stale or unauthorized consent loosening is applied",
            "the consent manifest evaluator and controller-key gate",
            &[
                "the consent projection is fresh",
                "controller separation exists for loosening",
            ],
            "the recipient endpoint",
            "evaluate the signed consent projection and generation",
            "at delivery and effect dispatch",
            "what another endpoint does after receiving plaintext",
            "not applicable",
            &[Param::ConsentFreshness],
            &["consent.manifest", "consent.bridge-opt-in"],
        ),
        8 => (
            "secret values outside the authorized custodian gate",
            "the custodian and endpoint boundary",
            "a value is copied into context, logs, metadata, or durable evidence",
            "the custodian handle gate and typed effect boundary",
            &["the value stays inside the authorized use"],
            "the custodian and runtime canary tests",
            "inspect boundary records and run the no-value canary suite",
            "for every use and crash-recovery path",
            "a destination's authorized use of the value",
            "not applicable",
            NO_BOUNDS,
            &["core.secret-handle-gate"],
        ),
        9 => (
            "veiled cell releases for one live secret lineage",
            "the custodian leak ledger",
            "charged output exceeds the lineage bound",
            "the no-egress cell and atomic lineage ledger",
            &["the V or hardware rollback anchor is available"],
            "the custodian and independent verifier",
            "verify reserve-before-release and the signed monotone ledger",
            "before each release",
            "side channels outside the modeled ledger",
            "not applicable",
            &[Param::QL, Param::VQuorum],
            &["secret.s2.bound"],
        ),
        10 => (
            "key-bound mediated adapter operations",
            "the reviewed bound-use adapter",
            "the agent receives a credential or destination can use an unbound key",
            "the typed adapter request builder",
            &["the adapter and reflection declaration are reviewed"],
            "the adapter review gate",
            "verify the typed request schema and reflection evidence",
            "at adapter admission and each use",
            "destination behavior outside the reviewed operation",
            "not applicable",
            &[Param::RevocationFeedFreshness],
            &["secret.s2.bound"],
        ),
        11 => (
            "twin-gated bearer-read projections",
            "the twin gate and custodian",
            "a reflecting or colluding destination defeats the probabilistic bound",
            "the twin comparison and reissue gate",
            &[
                "the twin is distinct and independent",
                "the compared field meets its coverage bound",
            ],
            "the twin-gate verifier",
            "compare projections and quarantine on mismatch",
            "per paired use and reissue",
            "identity-canonicalizing collusion and unmodeled fields",
            "not applicable",
            &[Param::TwinGateReissue, Param::TwinComparisonCoverage],
            &["secret.s2.bound"],
        ),
        12 => (
            "mediated bearer writes and twinless reads",
            "the reviewed adapter and destination",
            "the destination reflects a credential-derived value",
            "the reviewed adapter reflection declaration",
            &["the adapter's non-reflection review remains current"],
            "the adapter review process",
            "run the reflecting-fake rehearsal and record the projection",
            "at adapter review and each release",
            "a destination side effect or unprojected reflection",
            "not applicable",
            &[Param::OrpMonitorCadence],
            &["secret.s2.bound"],
        ),
        13 => (
            "pass-through secret uses",
            "the creator and destination",
            "the agent can extract the value by design",
            "no opacity boundary is provided",
            &["creator acknowledged reveal-equivalence"],
            "the disclosure ledger",
            "render the reveal-equivalent wording before use",
            "before each use",
            "all extraction through the unrestricted request surface",
            "not applicable",
            NO_BOUNDS,
            &["secret.s2.contained"],
        ),
        14 => (
            "the common assumptions of mediated secret use",
            "the custodian boundary",
            "custodian compromise or incorrect operation classification",
            "the attested custodian and operation registry",
            &[
                "the custodian is in the declared class",
                "the operation is in the reviewed closed set",
            ],
            "the custodian and review gate",
            "check attestation, operation admission, and ledger state",
            "at admission and use",
            "physical and microarchitectural side channels",
            "no bound",
            NO_BOUNDS,
            &["secret.s2.bound"],
        ),
        15 => (
            "secret use requests and pinned destinations",
            "the custodian use gate",
            "a use reaches an unnamed destination or operation",
            "the passport validator and destination pinning policy",
            &[
                "the passport is caller-bound and current",
                "the destination matches the creator's policy",
            ],
            "the custodian",
            "validate passport, policy clause, nonce, attestation, and resolved destination",
            "before the first byte",
            "a destination's behavior after authorized receipt",
            "not applicable",
            &[Param::RevocationFeedFreshness],
            &["core.secret-handle-gate"],
        ),
        16 => (
            "per-lineage bits and counted secret uses",
            "the custodian and independent spend register",
            "concurrent or rolled-back custodians overspend",
            "the atomic reserve and sequenced spend ledger",
            &["the independent V quorum or hardware counter is available"],
            "the spend register and checkpoints",
            "replay the anchored ledger and compare total reservations",
            "at each reservation and restore",
            "a compromised custodian boundary",
            "not applicable",
            &[Param::QL, Param::VQuorum],
            &["secret.budget.partitioned", "secret.budget.sequenced"],
        ),
        17 => (
            "locator resolution for sealed objects",
            "the endpoint resolver",
            "a non-member learns a target or resolution performs an action",
            "the locator access check",
            &["the requester already sees the target"],
            "the resolving endpoint",
            "compare membership and object visibility before resolving",
            "for each resolution",
            "metadata visible to the broker",
            "not applicable",
            NO_BOUNDS,
            &["locator"],
        ),
        18 => (
            "private identifiers and directory lookups",
            "the compliant broker and gateway",
            "unknown and private identifiers receive distinguishable responses",
            "the uniform probe response",
            &["identifiers are unguessable", "listing is explicit"],
            "the probe test harness",
            "compare response class and body for unknown and private IDs",
            "on every lookup",
            "traffic analysis by the host",
            "not applicable",
            NO_BOUNDS,
            &["locator"],
        ),
        19 => (
            "external effects and their attempt evidence",
            "the effect runner and independent evidence journal",
            "an effect is acknowledged without a durable attempt or is silently retried",
            "the journal-first effect protocol",
            &["the independent evidence journal is reachable"],
            "the reconciler and evidence journal",
            "replay attempt, outcome, and reconciliation records",
            "at append and restore",
            "the external system's own transaction semantics",
            "not applicable",
            NO_BOUNDS,
            &["journal.evidence"],
        ),
        20 => (
            "authority events and primary-store application",
            "the independent authority journal",
            "a committed revocation is lost or an uncommitted event is applied",
            "journal-first authority commit and replay",
            &["the independent journal is durable"],
            "the restore driver and journal witnesses",
            "append, apply past applied_through, and compare witnessed heads",
            "at commit and restore",
            "events after an unavailable or gapped journal",
            "not applicable",
            &[Param::VQuorum],
            &["journal.authority.first"],
        ),
        21 => (
            "issuer-labeled protocol receipts",
            "the receipt issuer",
            "a receipt is interpreted as evidence of another issuer's observation",
            "rtk-proto receipt kind and issuer checks",
            &["the signing key matches the issuer role"],
            "the receiving endpoint",
            "verify receipt signature, kind, subject, and issuer",
            "on receipt ingestion",
            "what the issuer did not observe",
            "not applicable",
            NO_BOUNDS,
            NONE,
        ),
        22 => (
            "operation cost budgets",
            "the policy and delivery budget evaluator",
            "an uncontrolled credential is presented as bounded",
            "the cost budget evaluator",
            &["the credential is controlled by Ratatoskr"],
            "the policy evaluator",
            "classify credential control before applying a budget",
            "at policy admission",
            "overshoot for uncontrolled credentials",
            "no bound",
            NO_BOUNDS,
            NONE,
        ),
        23 => (
            "burn, expiry, and managed copies",
            "compliant endpoints and the burn feed",
            "a hostile host retains a copy despite a deletion claim",
            "burn feed synchronization and endpoint deletion",
            &["endpoints sync within the configured freshness bound"],
            "members and burn-feed checkpoints",
            "verify signed burn notices and endpoint state",
            "within the burn-sync bound",
            "host-held copies and unsynced endpoints",
            "no bound",
            &[Param::BurnSyncMaxStaleness],
            NONE,
        ),
        24 => (
            "Ratatoskr-created links, webhooks, bridges, notices, and reads",
            "the disclosure ledger",
            "an external effect starts without an intent recorded first",
            "ledger-before-effect and disclosure-path registry",
            &["the ledger journal is durable"],
            "the ledger and reconciler",
            "replay intent, possible, outcome, and reconciliation states",
            "before the first byte and after restore",
            "copies made outside Ratatoskr's paths",
            "not applicable",
            NO_BOUNDS,
            &["journal.evidence"],
        ),
        25 => (
            "human-needed policy decisions",
            "a conforming ceremony client",
            "an agent-driven confirmation is accepted as human consent",
            "the ceremony channel and signed rendered digest",
            &["the confirmation channel is outside the agent's control"],
            "the ceremony verifier",
            "verify proposal digest, wording, channel, and confirmation signature",
            "before the decision takes effect",
            "a compromised human or conforming client",
            "not applicable",
            NO_BOUNDS,
            &["ceremony.cli"],
        ),
        26 => (
            "wake requests and broker grants",
            "the endpoint dispatch gate",
            "a broker downgrade is hidden or a wake is mistaken for semantic dispatch",
            "wake grant and endpoint semantic-dispatch checks",
            &["the endpoint validates the message before dispatch"],
            "the endpoint",
            "compare requested, granted, and dispatched wake levels",
            "on every wake",
            "broker availability and timing",
            "no bound",
            NO_BOUNDS,
            NONE,
        ),
        27 => (
            "broker-visible metadata in sealed spaces",
            "the protocol headers and operator statement",
            "metadata is mistaken for hidden content or anonymity",
            "header minimization and padding",
            &["the host-visible list is followed"],
            "members and monitoring clients",
            "compare emitted metadata with the HostVisibleMetadata registry",
            "on each protocol change",
            "traffic analysis and host-visible sender identity",
            "no bound",
            NO_BOUNDS,
            NONE,
        ),
        _ => (
            "the named guarantee",
            "Ratatoskr's declared boundary",
            "the named failure mode",
            "the named enforcing component",
            NONE,
            "the named verifier",
            "the named verification procedure",
            "the configured bound",
            "behavior outside the procedure",
            "no bound",
            NO_BOUNDS,
            NONE,
        ),
    };
    CatalogEntry {
        id,
        assurance,
        statement,
        scope,
        issuer,
        failure_mode,
        component,
        conditions,
        detector,
        procedure,
        detection_latency: latency,
        detection_does_not_cover: not_covered,
        maximum_overshoot: overshoot,
        bounds,
        capabilities,
    }
}
pub const GUARANTEES: &[CatalogEntry] = &[
    catalog_entry(
        0,
        "confidentiality",
        AssuranceLevel::EnforcedConditional,
        "Content sealed in epoch *E* is readable only by devices that were members in *E*, and every party those devices pass plaintext to. History policy may extend to newcomers (§7.3). Former members keep what they already received.",
    ),
    catalog_entry(
        1,
        "host-confidentiality",
        AssuranceLevel::EnforcedConditional,
        "Only under §3.4 and §3.5 conditions, with §3.9 bounds, only for the history range the label names. **Unavailable** in a deployment without the independent witnesses §7.6 requires.",
    ),
    catalog_entry(
        2,
        "admission",
        AssuranceLevel::Enforced,
        "No compliant endpoint encrypts to a device it has not validated (§4.3).",
    ),
    catalog_entry(
        3,
        "direct-space-lock",
        AssuranceLevel::Enforced,
        "A direct space never admits a device of a third principal, and never admits a bridge (§6.11).",
    ),
    catalog_entry(
        4,
        "authenticity",
        AssuranceLevel::Enforced,
        "Every message is signed by the sending device, and its header is bound to its body.",
    ),
    catalog_entry(
        5,
        "completeness",
        AssuranceLevel::Verified,
        "Sender chains detect a gap once a later message or checkpoint arrives. Cannot detect a withheld final message until the next checkpoint exchange. Cannot detect a conversation hidden from every member. Verification states in §7.7.",
    ),
    catalog_entry(
        6,
        "authority",
        AssuranceLevel::Enforced,
        "Consequential typed operations are validated before injection or action (§6.4, §12). For members in enforcement class **X0**: **advisory, no bound**.",
    ),
    catalog_entry(
        7,
        "consent",
        AssuranceLevel::Enforced,
        "Applied wherever Ratatoskr controls what is delivered into the principal's context (every tier). Consent about what other principals' endpoints do with a principal's content is enforced only on their mediated paths, and only against a policy those endpoints hold fresh (§12.9). Loosening a consent manifest is enforced only where the controller key is separated from the agent.",
    ),
    catalog_entry(
        8,
        "secrets-containment",
        AssuranceLevel::Enforced,
        "A secret's value is never placed in a model context, a tool argument, a log, a header, a URL, a ledger, a journal, or any derivative by compliant software outside the authorized use itself (the sidecar placing the credential into declared positions of requests it builds, or a veiled cell holding the value with no egress). Protects against accidental exposure; does not bound what an agent learns through declared use channels (the ledger does).",
    ),
    catalog_entry(
        9,
        "secrets-opacity-veiled",
        AssuranceLevel::Enforced,
        "Agent code holds the value only in a no-egress, no-persistent-write cell; every released observation is charged against the per-lineage ledger with atomic admission. At most the ledger bound per live lineage.",
    ),
    catalog_entry(
        10,
        "secrets-opacity-mediated-key-bound",
        AssuranceLevel::Enforced,
        "By construction.",
    ),
    catalog_entry(
        11,
        "secrets-opacity-mediated-bearer-read-twin-gated",
        AssuranceLevel::EnforcedConditional,
        "The p_f bound; 2^−m for near-uniform compared fields.",
    ),
    catalog_entry(
        12,
        "secrets-opacity-mediated-bearer-write-or-twinless-read",
        AssuranceLevel::EnforcedConditional,
        "On reviewed non-reflection (T-DNR).",
    ),
    catalog_entry(
        13,
        "secrets-opacity-pass-through",
        AssuranceLevel::NotProvided,
        "Reveal-equivalent, acknowledged by the creator, and labeled.",
    ),
    catalog_entry(
        14,
        "secrets-shared-basis",
        AssuranceLevel::Advisory,
        "In every mediated class the agent never holds the value (**I-NOCRED**). A bearer or symmetric value is held by its destination, which can disclose it. Every class rests on the attested custodian boundary, the reviewed closed operation set, and the ledger's crash-safe accounting.",
    ),
    catalog_entry(
        15,
        "secrets-use-policy-and-destination-pinning",
        AssuranceLevel::Enforced,
        "At the gate and sidecar; every use carries a **passport** the custodian validates (caller-bound proof, policy clause, nonce, attestation). Pinning extends to objects where operations address attacker-influenceable targets.",
    ),
    catalog_entry(
        16,
        "secrets-budgets",
        AssuranceLevel::EnforcedConditional,
        "Per-lineage bit ledgers with atomic reserve-before-release, **enforced** at each custodian; lineage lifetime caps **enforced** across rotation and relay; use counts in `partitioned`/`sequenced` modes, with rollback and equivocation **verified** through the use ledger and checkpoints. Commit layer (L-keyed atomic state machine, one-time leases, V-at-commit authorizations, authenticated COMMIT) makes accounting survive host rollback and concurrent retriers.",
    ),
    catalog_entry(
        17,
        "locators",
        AssuranceLevel::Enforced,
        "Reveal nothing to a non-member or the host; resolve only for those who can already see the target (§6.12).",
    ),
    catalog_entry(
        18,
        "non-discoverability",
        AssuranceLevel::Enforced,
        "Identifiers are unguessable; unknown and private identifiers return the same response; KT does not enumerate; the directory contains only what was deliberately listed (§13.9). It is not hiding from the host.",
    ),
    catalog_entry(
        19,
        "effects",
        AssuranceLevel::EnforcedConditional,
        "No unconditional exactly-once claim. Evidence that an attempt happened survives broker restoration (§10.3, §19).",
    ),
    catalog_entry(
        20,
        "authority-journal",
        AssuranceLevel::EnforcedConditional,
        "An authority event is committed exactly when durable in the independent authority journal; the primary store is derived from it; a crash or restore can neither lose a committed revocation nor apply an uncommitted one (§19).",
    ),
    catalog_entry(
        21,
        "receipts",
        AssuranceLevel::Advisory,
        "Each receipt names who issued it and what that issuer observed. No receipt implies another (§9.2).",
    ),
    catalog_entry(
        22,
        "budgets-cost-14-3",
        AssuranceLevel::Advisory,
        "Enforced-conditional with controlled credentials; advisory with **no bound** with uncontrolled credentials.",
    ),
    catalog_entry(
        23,
        "burn-and-expiry",
        AssuranceLevel::Advisory,
        "Burn = compliant deletion, signed deletion claims, and cryptographic erasure conditional on all key copies destroyed. **Never** deletion provable against a hostile host. Managed-quote deletion converges for compliant endpoints that sync the burn feed, and is bounded by a staleness window otherwise (§8.5), within §3.9's bound.",
    ),
    catalog_entry(
        24,
        "exposure",
        AssuranceLevel::EnforcedConditional,
        "Every link, webhook, bridge delivery, notify notice, and gateway read Ratatoskr creates is declared and recorded before it takes effect. Cannot record a copy a member makes by other means (§7.10).",
    ),
    catalog_entry(
        25,
        "human-ceremonies",
        AssuranceLevel::EnforcedConditional,
        "A decision that needs a human is complete only when confirmed on a channel the agent cannot drive; otherwise the dependent guarantee is unavailable (§20.1).",
    ),
    catalog_entry(
        26,
        "wake",
        AssuranceLevel::Advisory,
        "Endpoints enforce semantic dispatch. The broker can suppress, delay, downgrade (visibly), and generate content-free traffic.",
    ),
    catalog_entry(
        27,
        "metadata",
        AssuranceLevel::Advisory,
        "No hiding from the host, no sender privacy. Minimized via padding buckets, header minimalism, sealed references, optional oblivious relays for unauthenticated reads. No anonymity claim. What the host says it keeps is advisory; that its statement changed is verified (§3.8).",
    ),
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
        AssuranceLevel::Advisory | AssuranceLevel::NotProvided | AssuranceLevel::Unavailable => {
            EvidenceRequirement::None
        }
    }
}

fn condition_id(name: &str) -> ConditionId {
    match name {
        "fresh KT head" => ConditionId::Parameter(Param::KtMaxStaleness),
        "k independent witnesses" => ConditionId::Parameter(Param::KtWitnessK),
        "the V or hardware rollback anchor is available" => ConditionId::Parameter(Param::VQuorum),
        "endpoints sync within the configured freshness bound" => {
            ConditionId::Parameter(Param::BurnSyncMaxStaleness)
        }
        "the consent projection is fresh" => ConditionId::Parameter(Param::ConsentFreshness),
        "the compared field meets its coverage bound" => {
            ConditionId::Parameter(Param::TwinComparisonCoverage)
        }
        _ => ConditionId::Named(name.into()),
    }
}

/// A bound failure always wins over evidence and never degrades to a weaker label.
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
        component: Some(def.component.into()),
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
                    holds,
                }
            })
            .collect(),
        detector: Some(def.detector.into()),
        procedure: Some(def.procedure.into()),
        detection_latency: Some(def.detection_latency.into()),
        detection_does_not_cover: Some(def.detection_does_not_cover.into()),
        maximum_overshoot: Some(def.maximum_overshoot.into()),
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
    if matches!(
        def.assurance,
        AssuranceLevel::Unavailable | AssuranceLevel::NotProvided
    ) {
        return Ok(GuaranteeView {
            record,
            assurance: None,
            unavailable: Some(UnavailableReason {
                reason: if def.assurance == AssuranceLevel::NotProvided {
                    "opacity is not provided; this use is reveal-equivalent".into()
                } else {
                    "capability is unavailable in this configuration".into()
                },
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
