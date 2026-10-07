//! The finite §23.3 combination registry. IDs are stable protocol identifiers; descriptions are
//! copied from the governing specification and are deliberately plain data.
use crate::{Error, labels::LabelDecision};
use rtk_types::{CapabilityId, Outcome, Param, RuleId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CombinationKind {
    Prohibited,
    LabelReducing,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    pub id: &'static str,
    pub kind: CombinationKind,
    pub description: &'static str,
    pub why: &'static str,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleViolation {
    pub id: RuleId,
    pub description: String,
    pub outcome: Outcome,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelReduction {
    pub id: RuleId,
    pub description: String,
}

pub const PROHIBITED: &[Rule] = &[
    Rule {
        id: "PC-01",
        kind: CombinationKind::Prohibited,
        description: "A host-confidential label with admission that is not host-independent, or with a present member carrying `host-satisfiable-admission`",
        why: "§3.4, path 2; §3.5",
    },
    Rule {
        id: "PC-02",
        kind: CombinationKind::Prohibited,
        description: "A host-confidential space with host-trusting devices",
        why: "Path 3",
    },
    Rule {
        id: "PC-03",
        kind: CombinationKind::Prohibited,
        description: "A host-confidential space with any host-operated plaintext service, custodian, bridge, or OPAQUE server, or a gateway, bridge, or sink that declares no independent operator",
        why: "Path 4",
    },
    Rule {
        id: "PC-04",
        kind: CombinationKind::Prohibited,
        description: "A host-confidential label without *k* independent witnesses, or with any bound of §3.9 exceeded",
        why: "§3.9, §7.6",
    },
    Rule {
        id: "PC-05",
        kind: CombinationKind::Prohibited,
        description: "A host-readable disclosure from a space while it carries the host-confidential label",
        why: "§3.5. The space first moves to a weaker label by a sequenced policy change.",
    },
    Rule {
        id: "PC-06",
        kind: CombinationKind::Prohibited,
        description: "Any mechanism that clears or weakens an exposure mark or label history",
        why: "§3.5",
    },
    Rule {
        id: "PC-07",
        kind: CombinationKind::Prohibited,
        description: "An operator statement that raises a label",
        why: "§3.8",
    },
    Rule {
        id: "PC-08",
        kind: CombinationKind::Prohibited,
        description: "A parameter outside its security bound presented with the guarantee that depends on it",
        why: "§3.9",
    },
    Rule {
        id: "PC-09",
        kind: CombinationKind::Prohibited,
        description: "A capability token whose lifetime exceeds the bound for its rights",
        why: "§3.9, §4.10",
    },
    Rule {
        id: "PC-10",
        kind: CombinationKind::Prohibited,
        description: "Floor *F* > 0 with a trigger that may fire before *F*, without `hide-until-floor`",
        why: "§8.3",
    },
    Rule {
        id: "PC-11",
        kind: CombinationKind::Prohibited,
        description: "An acknowledgment-based or request-based trigger with an infinite ceiling",
        why: "§8.3",
    },
    Rule {
        id: "PC-12",
        kind: CombinationKind::Prohibited,
        description: "An acceptance contract requiring reproducible evidence, with evidence that burns before dispute closure",
        why: "§8.4",
    },
    Rule {
        id: "PC-13",
        kind: CombinationKind::Prohibited,
        description: "A `long-term-confidential` space with a member device that lacks the approved hybrid suite",
        why: "That device cannot join (§7.2)",
    },
    Rule {
        id: "PC-14",
        kind: CombinationKind::Prohibited,
        description: "An E3 operation with automatic retry after an ambiguous outcome, unless declared `duplicate-tolerant`",
        why: "§10.2, §17.3",
    },
    Rule {
        id: "PC-15",
        kind: CombinationKind::Prohibited,
        description: "A journal record that carries a bare digest of arguments, or any argument value",
        why: "§10.3",
    },
    Rule {
        id: "PC-16",
        kind: CombinationKind::Prohibited,
        description: "An E2 or E3 attempt acknowledged before the record is durable in the independent journal",
        why: "§10.3",
    },
    Rule {
        id: "PC-17",
        kind: CombinationKind::Prohibited,
        description: "An authority event acknowledged or enforced before it is durable in the independent authority journal, or applied to the primary without a journal entry",
        why: "§19",
    },
    Rule {
        id: "PC-18",
        kind: CombinationKind::Prohibited,
        description: "A sequenced write that does not take the space's sequencer row lock, or that decides from cached rather than stored state",
        why: "§19",
    },
    Rule {
        id: "PC-19",
        kind: CombinationKind::Prohibited,
        description: "A claim of E1 on a replicated store whose acknowledgments do not wait for synchronous durability",
        why: "§19",
    },
    Rule {
        id: "PC-20",
        kind: CombinationKind::Prohibited,
        description: "A strict budget with an operation whose cost cannot be bounded",
        why: "§14.3",
    },
    Rule {
        id: "PC-21",
        kind: CombinationKind::Prohibited,
        description: "Tier C with wake level `interrupt`",
        why: "§17",
    },
    Rule {
        id: "PC-22",
        kind: CombinationKind::Prohibited,
        description: "A request for sender privacy from the broker",
        why: "Not offered (§12.8)",
    },
    Rule {
        id: "PC-23",
        kind: CombinationKind::Prohibited,
        description: "A broker-side extension with access to sealed bodies",
        why: "Impossible by construction",
    },
    Rule {
        id: "PC-24",
        kind: CombinationKind::Prohibited,
        description: "A quote whose header class is weaker than its target's",
        why: "§6.7",
    },
    Rule {
        id: "PC-25",
        kind: CombinationKind::Prohibited,
        description: "Rendering or injecting a quoted excerpt without a fresh burn feed",
        why: "§6.7",
    },
    Rule {
        id: "PC-26",
        kind: CombinationKind::Prohibited,
        description: "A commit that adds a leaf without the invitee's join-consent",
        why: "§4.3",
    },
    Rule {
        id: "PC-27",
        kind: CombinationKind::Prohibited,
        description: "A commit that adds a third principal, a gateway, or a bridge to a direct space, or any policy change that unlocks one",
        why: "§6.11",
    },
    Rule {
        id: "PC-28",
        kind: CombinationKind::Prohibited,
        description: "A bridged pair space labeled or described as direct, or one that admits a second bridge or a device of another principal",
        why: "§6.11",
    },
    Rule {
        id: "PC-29",
        kind: CombinationKind::Prohibited,
        description: "A mirror or relay-sealed bridge attached to a direct or solo space",
        why: "§6.11, §17.6",
    },
    Rule {
        id: "PC-30",
        kind: CombinationKind::Prohibited,
        description: "Consent loosening signed by an agent device key",
        why: "§12.9",
    },
    Rule {
        id: "PC-31",
        kind: CombinationKind::Prohibited,
        description: "A controller-set change accepted below the change threshold without an unvetoed objection window, or a one-key controller set shown without its takeover label",
        why: "§12.9",
    },
    Rule {
        id: "PC-32",
        kind: CombinationKind::Prohibited,
        description: "A controller or recovery statement accepted from an external key without a live role binding at a fresh KT head, or validated by its signer's own timestamp",
        why: "§4.11",
    },
    Rule {
        id: "PC-33",
        kind: CombinationKind::Prohibited,
        description: "An export outside the space, or a bridge mirror, on an unknown or stale consent projection",
        why: "§12.9",
    },
    Rule {
        id: "PC-34",
        kind: CombinationKind::Prohibited,
        description: "A message mirrored or relay-sealed to a platform without its author's opt-in naming that attachment, or that platform and operator",
        why: "§12.9, §17.6",
    },
    Rule {
        id: "PC-35",
        kind: CombinationKind::Prohibited,
        description: "Declassification that overrides an author's `derivative_policy`",
        why: "§8.8",
    },
    Rule {
        id: "PC-36",
        kind: CombinationKind::Prohibited,
        description: "A notify notice carrying any field outside the fixed schema, a string supplied by another principal, or sent without a ledger intent; a notify registration made for another principal",
        why: "§17.6",
    },
    Rule {
        id: "PC-37",
        kind: CombinationKind::Prohibited,
        description: "Relay-sealed email without mandatory header protection, or described as end to end without naming the bridge",
        why: "§17.6, §3.2",
    },
    Rule {
        id: "PC-38",
        kind: CombinationKind::Prohibited,
        description: "A secret value in any header, URL, log, journal record, ledger entry, audit record, `explain` output, preflight output, briefing, bundle in clear, webhook, bridge post, notify notice, or link",
        why: "§7.11",
    },
    Rule {
        id: "PC-39",
        kind: CombinationKind::Prohibited,
        description: "Any secret handle, display name, kind, or policy in a bridge post or notify notice",
        why: "§7.11, §17.6",
    },
    Rule {
        id: "PC-40",
        kind: CombinationKind::Prohibited,
        description: "Any managed derivative of a secret object",
        why: "§7.11",
    },
    Rule {
        id: "PC-41",
        kind: CombinationKind::Prohibited,
        description: "An S2 secret delivered to a member at X0 or with an SC-3 custodian",
        why: "§7.11",
    },
    Rule {
        id: "PC-42",
        kind: CombinationKind::Prohibited,
        description: "A secret use at a destination or in a form its policy does not name, or a relay that widens a policy or adds a contained use",
        why: "§7.11",
    },
    Rule {
        id: "PC-43",
        kind: CombinationKind::Prohibited,
        description: "A secret use policy with no expiry",
        why: "§7.11",
    },
    Rule {
        id: "PC-44",
        kind: CombinationKind::Prohibited,
        description: "A raw `sign`, `mac`, or `decrypt` over agent-supplied bytes; a key secret bound to more than one adapter domain; a decryption adapter over a format not secure against chosen-ciphertext attack, or with distinguishable errors",
        why: "§7.11",
    },
    Rule {
        id: "PC-45",
        kind: CombinationKind::Prohibited,
        description: "A contained use granted to an agent without the creator's `reveal-equivalent` acknowledgment, or a contained use without a rate",
        why: "§7.11",
    },
    Rule {
        id: "PC-46",
        kind: CombinationKind::Prohibited,
        description: "A bound use labeled opaque before its adapter and reflection declaration are reviewed",
        why: "§7.11, §22.3",
    },
    Rule {
        id: "PC-47",
        kind: CombinationKind::Prohibited,
        description: "A counted secret held by more than one custodian without explicit slices or `sequenced` mode; a relay that copies rather than transfers a partitioned allowance; a partitioned slice in a backup",
        why: "§7.11, §7.9",
    },
    Rule {
        id: "PC-48",
        kind: CombinationKind::Prohibited,
        description: "A secret value accepted as a command-line argument, or delivered to the endpoint process during creation",
        why: "§7.11",
    },
    Rule {
        id: "PC-49",
        kind: CombinationKind::Prohibited,
        description: "A locator that carries content, an excerpt, or authority, or whose resolution performs an operation",
        why: "§6.12",
    },
    Rule {
        id: "PC-50",
        kind: CombinationKind::Prohibited,
        description: "Listing a space or principal as a side effect of any other setting, or without the `list` right",
        why: "§13.9, P14",
    },
    Rule {
        id: "PC-51",
        kind: CombinationKind::Prohibited,
        description: "An API that answers differently for unknown and for private identifiers",
        why: "§13.9",
    },
    Rule {
        id: "PC-52",
        kind: CombinationKind::Prohibited,
        description: "A join request approved into a host-confidential space without the short-code comparison",
        why: "§13.9",
    },
    Rule {
        id: "PC-53",
        kind: CombinationKind::Prohibited,
        description: "A paste with no creator principal",
        why: "§13.10",
    },
    Rule {
        id: "PC-54",
        kind: CombinationKind::Prohibited,
        description: "Any secret in a URL query string, and any credential in a URL path",
        why: "§13.4",
    },
    Rule {
        id: "PC-55",
        kind: CombinationKind::Prohibited,
        description: "A passphrase-only link whose wrapped key the host stores, or a passphrase layer outside the identity layer",
        why: "§13.6",
    },
    Rule {
        id: "PC-56",
        kind: CombinationKind::Prohibited,
        description: "A server-checked passphrase for broker authentication, or any passphrase verifier other than an OPAQUE record",
        why: "§4.8, §4.11",
    },
    Rule {
        id: "PC-57",
        kind: CombinationKind::Prohibited,
        description: "An OpenPGP or SSH key used as a device key or MLS leaf key",
        why: "§4.11",
    },
    Rule {
        id: "PC-58",
        kind: CombinationKind::Prohibited,
        description: "A one-directional binding presented as an identity attestation",
        why: "§4.11",
    },
    Rule {
        id: "PC-59",
        kind: CombinationKind::Prohibited,
        description: "A link with no expiry, or a link that grants a right on the ceiling list",
        why: "§13.5",
    },
    Rule {
        id: "PC-60",
        kind: CombinationKind::Prohibited,
        description: "A snapshot link of a `view-once` or `after-n-reads` message, or of a secret",
        why: "§13.6",
    },
    Rule {
        id: "PC-61",
        kind: CombinationKind::Prohibited,
        description: "A join link without approve-on-redeem into a host-confidential space, or any join link into a direct, solo, or bridged pair space",
        why: "§13.5, §6.11",
    },
    Rule {
        id: "PC-62",
        kind: CombinationKind::Prohibited,
        description: "Plaintext served by the broker as a link level",
        why: "§13.5",
    },
    Rule {
        id: "PC-63",
        kind: CombinationKind::Prohibited,
        description: "A shortener holding any secret, or a shortened ticket",
        why: "§13.7",
    },
    Rule {
        id: "PC-64",
        kind: CombinationKind::Prohibited,
        description: "A `GET` that consumes a link, or a link whose fetch performs an operation",
        why: "§13.4, §13.6",
    },
    Rule {
        id: "PC-65",
        kind: CombinationKind::Prohibited,
        description: "Egress webhook content or bridge mirroring for `view-once` or `after-n-reads` messages",
        why: "§17.3, §17.6",
    },
    Rule {
        id: "PC-66",
        kind: CombinationKind::Prohibited,
        description: "A bridge-asserted identity holding a right on the ceiling list, counting toward an approval threshold, or acting as a controller",
        why: "§17.6",
    },
    Rule {
        id: "PC-67",
        kind: CombinationKind::Prohibited,
        description: "A typed operation from a bridge that runs without confirmation on the principal's device or by an approver",
        why: "§17.6, P9",
    },
    Rule {
        id: "PC-68",
        kind: CombinationKind::Prohibited,
        description: "A ceremony decision completed through an API caller that is not a conforming ceremony client, or presented as completed when it was not",
        why: "§20.1",
    },
    Rule {
        id: "PC-69",
        kind: CombinationKind::Prohibited,
        description: "A platform reporting SC-2, X2, CC-2, or D1 through a construction the platform table of §17.5 does not list",
        why: "§17.5",
    },
    Rule {
        id: "PC-70",
        kind: CombinationKind::Prohibited,
        description: "A media forwarder holding media keys",
        why: "§6.14",
    },
    Rule {
        id: "PC-71",
        kind: CombinationKind::Prohibited,
        description: "A sealed-space feed",
        why: "§17.5",
    },
    Rule {
        id: "PC-72",
        kind: CombinationKind::Prohibited,
        description: "A web interface served from a host origin presented as native",
        why: "§3.4, path 3",
    },
    Rule {
        id: "PC-73",
        kind: CombinationKind::Prohibited,
        description: "A broker-emitted webhook carrying sealed content",
        why: "Impossible by construction (§17.3)",
    },
    Rule {
        id: "PC-74",
        kind: CombinationKind::Prohibited,
        description: "An inbound webhook that carries a typed operation",
        why: "§17.3",
    },
    Rule {
        id: "PC-75",
        kind: CombinationKind::Prohibited,
        description: "Host-terminated ingest in a host-confidential space",
        why: "§17.3",
    },
    Rule {
        id: "PC-76",
        kind: CombinationKind::Prohibited,
        description: "A webhook sink, bridge platform endpoint, secret-use destination, or challenge target at a private, loopback, link-local, or metadata address, unless it matches an operator-authorized internal destination",
        why: "§17.3",
    },
    Rule {
        id: "PC-77",
        kind: CombinationKind::Prohibited,
        description: "A retry that changes the payload under the same event ID",
        why: "§17.3",
    },
    Rule {
        id: "PC-78",
        kind: CombinationKind::Prohibited,
        description: "An approval of a mutable reference",
        why: "§6.9",
    },
    Rule {
        id: "PC-79",
        kind: CombinationKind::Prohibited,
        description: "A bundle import that exceeds the parser limits, or that rolls back a high-water mark",
        why: "§5.1",
    },
    Rule {
        id: "PC-80",
        kind: CombinationKind::Prohibited,
        description: "An E2 or E3 effect, or a secret use, started from stale authority or without journal reachability",
        why: "§5.1",
    },
    Rule {
        id: "PC-81",
        kind: CombinationKind::Prohibited,
        description: "A template that produces any prohibited combination, or a parameter outside its bound",
        why: "§6.15",
    },
    Rule {
        id: "PC-82",
        kind: CombinationKind::Prohibited,
        description: "Consent that grants a right",
        why: "P11",
    },
    Rule {
        id: "PC-83",
        kind: CombinationKind::Prohibited,
        description: "A user-chosen password as a server-checked link credential",
        why: "§4.8",
    },
];
pub const LABEL_REDUCING: &[Rule] = &[
    Rule {
        id: "LR-01",
        kind: CombinationKind::LabelReducing,
        description: "the release signer is the same party as the host",
        why: "(cross-ref §7.8: host confidentiality depends on that party not shipping a malicious release; the label says \"release trust: same party as host.\" This is label-reducing, not prohibiting.)",
    },
    Rule {
        id: "LR-02",
        kind: CombinationKind::LabelReducing,
        description: "the org's enrollment service is the same party as the host",
        why: "(cross-ref §3.4 path 1 residual: path 1 is open for those agents \"and the space's label says so\"; §4.2: the label shows \"admitted by ⟨org⟩ enrollment\")",
    },
    Rule {
        id: "LR-03",
        kind: CombinationKind::LabelReducing,
        description: "the org escrow or archive key is held by the host's org",
        why: "—",
    },
    Rule {
        id: "LR-04",
        kind: CombinationKind::LabelReducing,
        description: "KT is stale",
        why: "—",
    },
    Rule {
        id: "LR-05",
        kind: CombinationKind::LabelReducing,
        description: "fewer than *k* independent witnesses",
        why: "host-confidential unavailable",
    },
    Rule {
        id: "LR-06",
        kind: CombinationKind::LabelReducing,
        description: "a member's declaration is missing",
        why: "—",
    },
    Rule {
        id: "LR-07",
        kind: CombinationKind::LabelReducing,
        description: "a live join link without approve-on-redeem",
        why: "the space is open-sealed, and joiners stay marked",
    },
    Rule {
        id: "LR-08",
        kind: CombinationKind::LabelReducing,
        description: "an L3 gateway link or a gateway delegate",
        why: "the gateway operator and the delegate's own services are plaintext recipients",
    },
    Rule {
        id: "LR-09",
        kind: CombinationKind::LabelReducing,
        description: "a gateway custodian for delegates",
        why: "the gateway operator holds secret values",
    },
    Rule {
        id: "LR-10",
        kind: CombinationKind::LabelReducing,
        description: "a mirror or relay-sealed bridge",
        why: "the bridge operator, and for mirror the platform, are plaintext recipients; for relay-sealed, mail providers see the listed fields",
    },
    Rule {
        id: "LR-11",
        kind: CombinationKind::LabelReducing,
        description: "a bridged pair space",
        why: "the bridge operator and the platform read everything",
    },
    Rule {
        id: "LR-12",
        kind: CombinationKind::LabelReducing,
        description: "a notify registration",
        why: "fixed-schema activity metadata to the platform",
    },
    Rule {
        id: "LR-13",
        kind: CombinationKind::LabelReducing,
        description: "contained secret uses",
        why: "reveal-equivalent to the agents that hold them",
    },
    Rule {
        id: "LR-14",
        kind: CombinationKind::LabelReducing,
        description: "host-terminated ingest",
        why: "—",
    },
    Rule {
        id: "LR-15",
        kind: CombinationKind::LabelReducing,
        description: "an attached shortener, and broker-enforced consent rules",
        why: "shortener: click metadata; broker-enforced consent rules: disclosed to the host",
    },
    Rule {
        id: "LR-16",
        kind: CombinationKind::LabelReducing,
        description: "passphrase backup retrieval through an OPAQUE server",
        why: "—",
    },
    Rule {
        id: "LR-17",
        kind: CombinationKind::LabelReducing,
        description: "calls with speaking activity visible to the forwarder",
        why: "—",
    },
    Rule {
        id: "LR-18",
        kind: CombinationKind::LabelReducing,
        description: "a member-embedded sequencer without independent witnesses",
        why: "—",
    },
    Rule {
        id: "LR-19",
        kind: CombinationKind::LabelReducing,
        description: "controller separation class CC-3, and custodian class SC-3",
        why: "S2 refused for that member",
    },
    Rule {
        id: "LR-20",
        kind: CombinationKind::LabelReducing,
        description: "a one-key controller set",
        why: "takeover by one key",
    },
    Rule {
        id: "LR-21",
        kind: CombinationKind::LabelReducing,
        description: "an external-key role binding with stale external status",
        why: "—",
    },
    Rule {
        id: "LR-22",
        kind: CombinationKind::LabelReducing,
        description: "a PostgreSQL deployment with only asynchronous replication",
        why: "E1 not claimed",
    },
    Rule {
        id: "LR-23",
        kind: CombinationKind::LabelReducing,
        description: "a human whose only interface has no ceremony channel",
        why: "decisions labeled as made without a separated confirmation",
    },
];

/// Neutral, serializable facts shared by config, policy, registration and template validation.
/// Boolean rule slots are intentionally explicit: a caller that knows a fact can assert it
/// without constructing a product-specific config type. Domain fields below cover the named
/// cross-cutting reductions and let the validator derive the important PC rows.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigFacts {
    pub host_confidential: bool,
    pub admission_host_independent: bool,
    pub present_host_satisfiable_member: bool,
    pub host_trusting_device: bool,
    pub host_operated_plaintext: bool,
    pub witnesses_independent: bool,
    pub bound_violated: bool,
    pub host_readable_disclosure: bool,
    pub clears_history_or_mark: bool,
    pub operator_raises_label: bool,
    pub tier_c_interrupt: bool,
    pub sender_privacy_requested: bool,
    pub direct_space_third_principal: bool,
    pub direct_space_bridge: bool,
    pub bridge_pair_described_direct: bool,
    pub mirror_on_direct_space: bool,
    pub consent_loosened_by_agent: bool,
    pub stale_projection_export: bool,
    pub unopted_bridge_message: bool,
    pub host_confidential_ingest: bool,
    pub mutable_reference_approved: bool,
    pub no_journal_reachability: bool,
    pub sender_privacy_supported: bool,
    pub long_term_without_hybrid: bool,
    pub e3_ambiguous_retry: bool,
    pub bound_parameter: Option<Param>,
    pub unsupported_requirement: Option<CapabilityId>,
    pub sender: Option<String>,
    pub active_prohibited: BTreeSet<RuleId>,
    pub active_reductions: BTreeSet<RuleId>,
}
impl ConfigFacts {
    pub fn trigger(id: &str) -> Result<Self, rtk_types::ParseError> {
        let mut f = Self::default();
        f.active_prohibited.insert(id.parse()?);
        Ok(f)
    }
    pub fn with_prohibited(mut self, id: &str) -> Result<Self, rtk_types::ParseError> {
        self.active_prohibited.insert(id.parse()?);
        Ok(self)
    }
    pub fn with_reduction(mut self, id: &str) -> Result<Self, rtk_types::ParseError> {
        self.active_reductions.insert(id.parse()?);
        Ok(self)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CombinationReport {
    pub prohibited: Vec<RuleViolation>,
    pub reductions: Vec<LabelReduction>,
}
impl CombinationReport {
    pub fn is_valid(&self) -> bool {
        self.prohibited.is_empty()
    }
}
fn rid(id: &str) -> RuleId {
    id.parse().expect("registry rule id is valid")
}
fn triggered(id: &str, f: &ConfigFacts) -> bool {
    if f.active_prohibited.contains(&rid(id)) {
        return true;
    }
    match id {
        "PC-01" => {
            f.host_confidential
                && (!f.admission_host_independent || f.present_host_satisfiable_member)
        }
        "PC-02" => f.host_confidential && f.host_trusting_device,
        "PC-03" => f.host_confidential && f.host_operated_plaintext,
        "PC-04" => f.host_confidential && !f.witnesses_independent,
        "PC-05" => f.host_confidential && f.host_readable_disclosure,
        "PC-06" => f.clears_history_or_mark,
        "PC-07" => f.operator_raises_label,
        "PC-08" => f.bound_violated,
        "PC-13" => f.long_term_without_hybrid,
        "PC-14" => f.e3_ambiguous_retry,
        "PC-21" => f.tier_c_interrupt,
        "PC-22" => f.sender_privacy_requested,
        "PC-27" => f.direct_space_third_principal || f.direct_space_bridge,
        "PC-28" => f.bridge_pair_described_direct,
        "PC-29" => f.mirror_on_direct_space,
        "PC-30" => f.consent_loosened_by_agent,
        "PC-33" => f.stale_projection_export,
        "PC-34" => f.unopted_bridge_message,
        "PC-75" => f.host_confidential_ingest,
        "PC-78" => f.mutable_reference_approved,
        "PC-80" => f.no_journal_reachability,
        _ => false,
    }
}
fn outcome_for(rule: &Rule, facts: &ConfigFacts) -> Outcome {
    match rule.id {
        "PC-08" => facts.bound_parameter.map_or_else(
            || Outcome::ProhibitedCombination { rule: rid(rule.id) },
            |parameter| Outcome::BoundViolated { parameter },
        ),
        "PC-10" => Outcome::BurnConflictsRetentionFloor,
        "PC-12" => Outcome::BurnConflictsAcceptanceContract,
        "PC-13" => facts.unsupported_requirement.clone().map_or_else(
            || Outcome::ProhibitedCombination { rule: rid(rule.id) },
            |id| Outcome::UnsupportedRequirement { id },
        ),
        _ => Outcome::ProhibitedCombination { rule: rid(rule.id) },
    }
}
pub fn validate(facts: &ConfigFacts) -> CombinationReport {
    let prohibited = PROHIBITED
        .iter()
        .filter(|r| triggered(r.id, facts))
        .map(|r| RuleViolation {
            id: rid(r.id),
            description: r.description.into(),
            outcome: outcome_for(r, facts),
        })
        .collect();
    let reductions = LABEL_REDUCING
        .iter()
        .filter(|r| facts.active_reductions.contains(&rid(r.id)))
        .map(|r| LabelReduction {
            id: rid(r.id),
            description: r.description.into(),
        })
        .collect();
    CombinationReport {
        prohibited,
        reductions,
    }
}
pub fn reject(facts: &ConfigFacts) -> Result<(), Error> {
    let report = validate(facts);
    report.prohibited.first().map_or(Ok(()), |v| {
        Err(Error::new(
            v.outcome.clone(),
            format!("{} ({})", v.description, v.id),
        ))
    })
}
pub fn all_rules() -> impl Iterator<Item = &'static Rule> {
    PROHIBITED.iter().chain(LABEL_REDUCING)
}
pub fn rule(id: &str) -> Option<&'static Rule> {
    all_rules().find(|r| r.id == id)
}

/// Apply reductions that are known from facts to a current label. Reductions never raise it.
pub fn apply_reductions(label: &mut LabelDecision, facts: &ConfigFacts) {
    for reduction in LABEL_REDUCING
        .iter()
        .filter(|r| facts.active_reductions.contains(&rid(r.id)))
    {
        if reduction.id == "LR-05"
            && label.label == rtk_types::ConfidentialityLabel::HostConfidential
        {
            label.label = rtk_types::ConfidentialityLabel::Sealed;
        } else if reduction.id == "LR-07" {
            label.label = rtk_types::ConfidentialityLabel::OpenSealed;
        }
        label.open_paths.push(crate::labels::OpenPath {
            path: None,
            description: format!("{}: {}", reduction.id, reduction.description),
        });
    }
}
