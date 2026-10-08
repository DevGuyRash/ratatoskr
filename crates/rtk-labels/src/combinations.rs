//! The finite §23.3 combination registry. IDs are stable protocol identifiers; descriptions are
//! copied from the governing specification and are deliberately plain data.
use crate::{Error, labels::LabelDecision};
use rtk_types::{CapabilityId, DurationMs, Outcome, Param, RuleId, Timestamp, defaults::Value};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    pub id: &'static str,
    pub description: &'static str,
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
        description: "A host-confidential label with admission that is not host-independent, or with a present member carrying `host-satisfiable-admission`",
    },
    Rule {
        id: "PC-02",
        description: "A host-confidential space with host-trusting devices",
    },
    Rule {
        id: "PC-03",
        description: "A host-confidential space with any host-operated plaintext service, custodian, bridge, or OPAQUE server, or a gateway, bridge, or sink that declares no independent operator",
    },
    Rule {
        id: "PC-04",
        description: "A host-confidential label without *k* independent witnesses, or with any bound of §3.9 exceeded",
    },
    Rule {
        id: "PC-05",
        description: "A host-readable disclosure from a space while it carries the host-confidential label",
    },
    Rule {
        id: "PC-06",
        description: "Any mechanism that clears or weakens an exposure mark or label history",
    },
    Rule {
        id: "PC-07",
        description: "An operator statement that raises a label",
    },
    Rule {
        id: "PC-08",
        description: "A parameter outside its security bound presented with the guarantee that depends on it",
    },
    Rule {
        id: "PC-09",
        description: "A capability token whose lifetime exceeds the bound for its rights",
    },
    Rule {
        id: "PC-10",
        description: "Floor *F* > 0 with a trigger that may fire before *F*, without `hide-until-floor`",
    },
    Rule {
        id: "PC-11",
        description: "An acknowledgment-based or request-based trigger with an infinite ceiling",
    },
    Rule {
        id: "PC-12",
        description: "An acceptance contract requiring reproducible evidence, with evidence that burns before dispute closure",
    },
    Rule {
        id: "PC-13",
        description: "A `long-term-confidential` space with a member device that lacks the approved hybrid suite",
    },
    Rule {
        id: "PC-14",
        description: "An E3 operation with automatic retry after an ambiguous outcome, unless declared `duplicate-tolerant`",
    },
    Rule {
        id: "PC-15",
        description: "A journal record that carries a bare digest of arguments, or any argument value",
    },
    Rule {
        id: "PC-16",
        description: "An E2 or E3 attempt acknowledged before the record is durable in the independent journal",
    },
    Rule {
        id: "PC-17",
        description: "An authority event acknowledged or enforced before it is durable in the independent authority journal, or applied to the primary without a journal entry",
    },
    Rule {
        id: "PC-18",
        description: "A sequenced write that does not take the space's sequencer row lock, or that decides from cached rather than stored state",
    },
    Rule {
        id: "PC-19",
        description: "A claim of E1 on a replicated store whose acknowledgments do not wait for synchronous durability",
    },
    Rule {
        id: "PC-20",
        description: "A strict budget with an operation whose cost cannot be bounded",
    },
    Rule {
        id: "PC-21",
        description: "Tier C with wake level `interrupt`",
    },
    Rule {
        id: "PC-22",
        description: "A request for sender privacy from the broker",
    },
    Rule {
        id: "PC-23",
        description: "A broker-side extension with access to sealed bodies",
    },
    Rule {
        id: "PC-24",
        description: "A quote whose header class is weaker than its target's",
    },
    Rule {
        id: "PC-25",
        description: "Rendering or injecting a quoted excerpt without a fresh burn feed",
    },
    Rule {
        id: "PC-26",
        description: "A commit that adds a leaf without the invitee's join-consent",
    },
    Rule {
        id: "PC-27",
        description: "A commit that adds a third principal, a gateway, or a bridge to a direct space, or any policy change that unlocks one",
    },
    Rule {
        id: "PC-28",
        description: "A bridged pair space labeled or described as direct, or one that admits a second bridge or a device of another principal",
    },
    Rule {
        id: "PC-29",
        description: "A mirror or relay-sealed bridge attached to a direct or solo space",
    },
    Rule {
        id: "PC-30",
        description: "Consent loosening signed by an agent device key",
    },
    Rule {
        id: "PC-31",
        description: "A controller-set change accepted below the change threshold without an unvetoed objection window, or a one-key controller set shown without its takeover label",
    },
    Rule {
        id: "PC-32",
        description: "A controller or recovery statement accepted from an external key without a live role binding at a fresh KT head, or validated by its signer's own timestamp",
    },
    Rule {
        id: "PC-33",
        description: "An export outside the space, or a bridge mirror, on an unknown or stale consent projection",
    },
    Rule {
        id: "PC-34",
        description: "A message mirrored or relay-sealed to a platform without its author's opt-in naming that attachment, or that platform and operator",
    },
    Rule {
        id: "PC-35",
        description: "Declassification that overrides an author's `derivative_policy`",
    },
    Rule {
        id: "PC-36",
        description: "A notify notice carrying any field outside the fixed schema, a string supplied by another principal, or sent without a ledger intent; a notify registration made for another principal",
    },
    Rule {
        id: "PC-37",
        description: "Relay-sealed email without mandatory header protection, or described as end to end without naming the bridge",
    },
    Rule {
        id: "PC-38",
        description: "A secret value in any header, URL, log, journal record, ledger entry, audit record, `explain` output, preflight output, briefing, bundle in clear, webhook, bridge post, notify notice, or link",
    },
    Rule {
        id: "PC-39",
        description: "Any secret handle, display name, kind, or policy in a bridge post or notify notice",
    },
    Rule {
        id: "PC-40",
        description: "Any managed derivative of a secret object",
    },
    Rule {
        id: "PC-41",
        description: "An S2 secret delivered to a member at X0 or with an SC-3 custodian",
    },
    Rule {
        id: "PC-42",
        description: "A secret use at a destination or in a form its policy does not name, or a relay that widens a policy or adds a contained use",
    },
    Rule {
        id: "PC-43",
        description: "A secret use policy with no expiry",
    },
    Rule {
        id: "PC-44",
        description: "A raw `sign`, `mac`, or `decrypt` over agent-supplied bytes; a key secret bound to more than one adapter domain; a decryption adapter over a format not secure against chosen-ciphertext attack, or with distinguishable errors",
    },
    Rule {
        id: "PC-45",
        description: "A contained use granted to an agent without the creator's `reveal-equivalent` acknowledgment, or a contained use without a rate",
    },
    Rule {
        id: "PC-46",
        description: "A bound use labeled opaque before its adapter and reflection declaration are reviewed",
    },
    Rule {
        id: "PC-47",
        description: "A counted secret held by more than one custodian without explicit slices or `sequenced` mode; a relay that copies rather than transfers a partitioned allowance; a partitioned slice in a backup",
    },
    Rule {
        id: "PC-48",
        description: "A secret value accepted as a command-line argument, or delivered to the endpoint process during creation",
    },
    Rule {
        id: "PC-49",
        description: "A locator that carries content, an excerpt, or authority, or whose resolution performs an operation",
    },
    Rule {
        id: "PC-50",
        description: "Listing a space or principal as a side effect of any other setting, or without the `list` right",
    },
    Rule {
        id: "PC-51",
        description: "An API that answers differently for unknown and for private identifiers",
    },
    Rule {
        id: "PC-52",
        description: "A join request approved into a host-confidential space without the short-code comparison",
    },
    Rule {
        id: "PC-53",
        description: "A paste with no creator principal",
    },
    Rule {
        id: "PC-54",
        description: "Any secret in a URL query string, and any credential in a URL path",
    },
    Rule {
        id: "PC-55",
        description: "A passphrase-only link whose wrapped key the host stores, or a passphrase layer outside the identity layer",
    },
    Rule {
        id: "PC-56",
        description: "A server-checked passphrase for broker authentication, or any passphrase verifier other than an OPAQUE record",
    },
    Rule {
        id: "PC-57",
        description: "An OpenPGP or SSH key used as a device key or MLS leaf key",
    },
    Rule {
        id: "PC-58",
        description: "A one-directional binding presented as an identity attestation",
    },
    Rule {
        id: "PC-59",
        description: "A link with no expiry, or a link that grants a right on the ceiling list",
    },
    Rule {
        id: "PC-60",
        description: "A snapshot link of a `view-once` or `after-n-reads` message, or of a secret",
    },
    Rule {
        id: "PC-61",
        description: "A join link without approve-on-redeem into a host-confidential space, or any join link into a direct, solo, or bridged pair space",
    },
    Rule {
        id: "PC-62",
        description: "Plaintext served by the broker as a link level",
    },
    Rule {
        id: "PC-63",
        description: "A shortener holding any secret, or a shortened ticket",
    },
    Rule {
        id: "PC-64",
        description: "A `GET` that consumes a link, or a link whose fetch performs an operation",
    },
    Rule {
        id: "PC-65",
        description: "Egress webhook content or bridge mirroring for `view-once` or `after-n-reads` messages",
    },
    Rule {
        id: "PC-66",
        description: "A bridge-asserted identity holding a right on the ceiling list, counting toward an approval threshold, or acting as a controller",
    },
    Rule {
        id: "PC-67",
        description: "A typed operation from a bridge that runs without confirmation on the principal's device or by an approver",
    },
    Rule {
        id: "PC-68",
        description: "A ceremony decision completed through an API caller that is not a conforming ceremony client, or presented as completed when it was not",
    },
    Rule {
        id: "PC-69",
        description: "A platform reporting SC-2, X2, CC-2, or D1 through a construction the platform table of §17.5 does not list",
    },
    Rule {
        id: "PC-70",
        description: "A media forwarder holding media keys",
    },
    Rule {
        id: "PC-71",
        description: "A sealed-space feed",
    },
    Rule {
        id: "PC-72",
        description: "A web interface served from a host origin presented as native",
    },
    Rule {
        id: "PC-73",
        description: "A broker-emitted webhook carrying sealed content",
    },
    Rule {
        id: "PC-74",
        description: "An inbound webhook that carries a typed operation",
    },
    Rule {
        id: "PC-75",
        description: "Host-terminated ingest in a host-confidential space",
    },
    Rule {
        id: "PC-76",
        description: "A webhook sink, bridge platform endpoint, secret-use destination, or challenge target at a private, loopback, link-local, or metadata address, unless it matches an operator-authorized internal destination",
    },
    Rule {
        id: "PC-77",
        description: "A retry that changes the payload under the same event ID",
    },
    Rule {
        id: "PC-78",
        description: "An approval of a mutable reference",
    },
    Rule {
        id: "PC-79",
        description: "A bundle import that exceeds the parser limits, or that rolls back a high-water mark",
    },
    Rule {
        id: "PC-80",
        description: "An E2 or E3 effect, or a secret use, started from stale authority or without journal reachability",
    },
    Rule {
        id: "PC-81",
        description: "A template that produces any prohibited combination, or a parameter outside its bound",
    },
    Rule {
        id: "PC-82",
        description: "Consent that grants a right",
    },
    Rule {
        id: "PC-83",
        description: "A user-chosen password as a server-checked link credential",
    },
];
pub const LABEL_REDUCING: &[Rule] = &[
    Rule {
        id: "LR-01",
        description: "the release signer is the same party as the host",
    },
    Rule {
        id: "LR-02",
        description: "the org's enrollment service is the same party as the host",
    },
    Rule {
        id: "LR-03",
        description: "the org escrow or archive key is held by the host's org",
    },
    Rule {
        id: "LR-04",
        description: "KT is stale",
    },
    Rule {
        id: "LR-05",
        description: "fewer than *k* independent witnesses",
    },
    Rule {
        id: "LR-06",
        description: "a member's declaration is missing",
    },
    Rule {
        id: "LR-07",
        description: "a live join link without approve-on-redeem",
    },
    Rule {
        id: "LR-08",
        description: "an L3 gateway link or a gateway delegate",
    },
    Rule {
        id: "LR-09",
        description: "a gateway custodian for delegates",
    },
    Rule {
        id: "LR-10",
        description: "a mirror or relay-sealed bridge",
    },
    Rule {
        id: "LR-11",
        description: "a bridged pair space",
    },
    Rule {
        id: "LR-12",
        description: "a notify registration",
    },
    Rule {
        id: "LR-13",
        description: "contained secret uses",
    },
    Rule {
        id: "LR-14",
        description: "host-terminated ingest",
    },
    Rule {
        id: "LR-15",
        description: "an attached shortener, and broker-enforced consent rules",
    },
    Rule {
        id: "LR-16",
        description: "passphrase backup retrieval through an OPAQUE server",
    },
    Rule {
        id: "LR-17",
        description: "calls with speaking activity visible to the forwarder",
    },
    Rule {
        id: "LR-18",
        description: "a member-embedded sequencer without independent witnesses",
    },
    Rule {
        id: "LR-19",
        description: "controller separation class CC-3, and custodian class SC-3",
    },
    Rule {
        id: "LR-20",
        description: "a one-key controller set",
    },
    Rule {
        id: "LR-21",
        description: "an external-key role binding with stale external status",
    },
    Rule {
        id: "LR-22",
        description: "a PostgreSQL deployment with only asynchronous replication",
    },
    Rule {
        id: "LR-23",
        description: "a human whose only interface has no ceremony channel",
    },
];

/// The verified snapshot supplied by a configuration/policy driver. Each field is a concrete
/// property of that snapshot; rule IDs are never accepted as input, so a caller cannot select a
/// violation by name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigFacts {
    pub capability_token_lifetime: Option<DurationMs>,
    pub token_sensitive_rights: bool,
    pub attempt_acknowledged: bool,
    pub evidence_journal_independent_durable: bool,
    pub authority_acknowledged_or_applied: bool,
    pub authority_journal_independent_durable: bool,
    pub s2_delivery: bool,
    pub secret_use_policy_present: bool,
    pub secret_use_expiry: Option<Timestamp>,
    pub contained_use_to_agent: bool,
    pub reveal_equivalent_acknowledged: bool,
    pub contained_use_has_rate: bool,
    pub link_present: bool,
    pub link_expiry: Option<Timestamp>,
    pub link_grants_ceiling_right: bool,
    pub join_link_present: bool,
    pub join_approve_on_redeem: bool,
    pub direct_solo_or_bridged_pair: bool,
    pub egress_webhook_or_bridge_export: bool,
    pub view_once_or_after_n_reads: bool,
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
    pub long_term_without_hybrid: bool,
    pub e3_ambiguous_retry: bool,
    pub kt_stale: bool,
    pub release_signer_host: bool,
    pub enrollment_service_host: bool,
    pub escrow_key_host: bool,
    pub member_declaration_missing: bool,
    pub live_join_link_without_approval: bool,
    pub l3_gateway_or_delegate: bool,
    pub gateway_custodian: bool,
    pub mirror_or_relay_bridge: bool,
    pub bridged_pair: bool,
    pub notify_registration: bool,
    pub contained_secret_use: bool,
    pub host_terminated_ingest: bool,
    pub shortener_or_broker_consent: bool,
    pub opaque_backup: bool,
    pub speaking_visible: bool,
    pub embedded_sequencer_without_witnesses: bool,
    pub s2_recipient_unsupported: bool,
    pub one_key_controller: bool,
    pub external_role_stale: bool,
    pub async_replication_only: bool,
    pub no_ceremony_channel: bool,
    pub bound_parameter: Option<Param>,
    pub unsupported_requirement: Option<CapabilityId>,
}
/// Rules whose inputs belong to a later owner. They remain visible in the registry but cannot be
/// asserted through this crate's validator until that owner supplies a typed snapshot.
pub const DELEGATED_PROHIBITED: &[&str] = &[
    // Producer ownership follows ARCHITECTURE §2; citations name the governing spec rule.
    // rtk-retention: spec 08 §8.3/8.4/8.5 and §6.7/6.10 (retention and derivatives).
    "PC-10", "PC-11", "PC-12", "PC-24", "PC-25", "PC-40",
    // rtk-delivery / rtk-store: spec 09 §10.3 and spec 15 §19 (effect and store evidence).
    "PC-15", "PC-18", "PC-19", "PC-20", "PC-77",
    // rtk-wasm: spec 12 §16.3 (broker extension capabilities).
    "PC-23", // rtk-identity / rtk-mls: spec 02 §4.3/4.11 and spec 10 §12.9.
    "PC-26", "PC-31", "PC-32", "PC-57", "PC-58",
    // rtk-policy: spec 10 §12.9 and spec 04 §6.15 (consent and templates).
    "PC-35", "PC-81", "PC-82",
    // rtk-bridges / rtk-delivery: spec 14 §17.6 (platform payloads and identity).
    "PC-36", "PC-37", "PC-39", "PC-66", "PC-67",
    // rtk-custodian / rtk-sdk: spec 07 §7.11 (value-bearing runtime boundaries).
    "PC-38", "PC-44", "PC-48",
    // rtk-secrets: spec 06/07 §7.11 (policies, adapter review, and budgets).
    "PC-42", "PC-46", "PC-47",
    // rtk-links / rtk-broker: spec 11 §6.12, §13.1/13.4/13.7/13.9/13.10.
    "PC-49", "PC-50", "PC-51", "PC-52", "PC-53", "PC-54", "PC-55", "PC-60", "PC-62", "PC-63",
    "PC-64", "PC-83",
    // rtk-identity / rtk-proto: spec 02 §4.8/4.11 (authentication).
    "PC-56",
    // rtk-sdk / rtkd-core: spec 15 §20.1 and spec 14 §17.5 (ceremonies/platform classes).
    "PC-68", "PC-69", "PC-72", // rtk-calls: spec 04 §6.14 (media key custody).
    "PC-70", // rtk-broker: spec 14 §17.2 (transparent-only feeds).
    "PC-71", // rtk-webhooks: spec 13 §17.3 (outbound and inbound payloads).
    "PC-73", "PC-74",
    // rtk-net: spec 13 §17.3 (resolved destination network policy).
    "PC-76", // rtk-proto / rtk-sdk: spec 03 §5.1 (bundle parsing and freshness).
    "PC-79",
];
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CombinationReport {
    pub prohibited: Vec<RuleViolation>,
    pub reductions: Vec<LabelReduction>,
    /// Rules whose inputs are owned by a later crate and were not evaluated here.
    pub not_evaluated: Vec<String>,
}
fn rid(id: &str) -> RuleId {
    id.parse().expect("registry rule id is valid")
}
fn triggered(id: &str, f: &ConfigFacts) -> bool {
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
        "PC-09" => f.capability_token_lifetime.is_some_and(|lifetime| {
            let parameter = if f.token_sensitive_rights {
                Param::CapabilityTokenLifetimeSensitive
            } else {
                Param::CapabilityTokenLifetime
            };
            parameter.check(Value::Duration(lifetime)).is_err()
        }),
        "PC-13" => f.long_term_without_hybrid,
        "PC-14" => f.e3_ambiguous_retry,
        "PC-16" => f.attempt_acknowledged && !f.evidence_journal_independent_durable,
        "PC-17" => f.authority_acknowledged_or_applied && !f.authority_journal_independent_durable,
        "PC-21" => f.tier_c_interrupt,
        "PC-22" => f.sender_privacy_requested,
        "PC-27" => f.direct_space_third_principal || f.direct_space_bridge,
        "PC-28" => f.bridge_pair_described_direct,
        "PC-29" => f.mirror_on_direct_space,
        "PC-30" => f.consent_loosened_by_agent,
        "PC-33" => f.stale_projection_export,
        "PC-34" => f.unopted_bridge_message,
        "PC-41" => f.s2_delivery && f.s2_recipient_unsupported,
        "PC-43" => f.secret_use_policy_present && f.secret_use_expiry.is_none(),
        "PC-45" => {
            f.contained_secret_use
                && (!f.contained_use_has_rate
                    || (f.contained_use_to_agent && !f.reveal_equivalent_acknowledged))
        }
        "PC-59" => f.link_present && (f.link_expiry.is_none() || f.link_grants_ceiling_right),
        "PC-61" => {
            f.join_link_present
                && (f.direct_solo_or_bridged_pair
                    || (f.host_confidential && !f.join_approve_on_redeem))
        }
        "PC-65" => f.egress_webhook_or_bridge_export && f.view_once_or_after_n_reads,
        "PC-75" => f.host_confidential_ingest,
        "PC-78" => f.mutable_reference_approved,
        "PC-80" => f.no_journal_reachability,
        _ => false,
    }
}
fn reduction_triggered(id: &str, f: &ConfigFacts) -> bool {
    match id {
        "LR-01" => f.release_signer_host,
        "LR-02" => f.enrollment_service_host,
        "LR-03" => f.escrow_key_host,
        "LR-04" => f.kt_stale,
        "LR-05" => f.host_confidential && !f.witnesses_independent,
        "LR-06" => f.member_declaration_missing,
        "LR-07" => f.live_join_link_without_approval,
        "LR-08" => f.l3_gateway_or_delegate,
        "LR-09" => f.gateway_custodian,
        "LR-10" => f.mirror_or_relay_bridge,
        "LR-11" => f.bridged_pair,
        "LR-12" => f.notify_registration,
        "LR-13" => f.contained_secret_use,
        "LR-14" => f.host_terminated_ingest,
        "LR-15" => f.shortener_or_broker_consent,
        "LR-16" => f.opaque_backup,
        "LR-17" => f.speaking_visible,
        "LR-18" => f.embedded_sequencer_without_witnesses,
        "LR-19" => f.s2_recipient_unsupported,
        "LR-20" => f.one_key_controller,
        "LR-21" => f.external_role_stale,
        "LR-22" => f.async_replication_only,
        "LR-23" => f.no_ceremony_channel,
        _ => false,
    }
}
fn outcome_for(rule: &Rule, facts: &ConfigFacts) -> Outcome {
    match rule.id {
        "PC-08" => facts.bound_parameter.map_or_else(
            || Outcome::ProhibitedCombination { rule: rid(rule.id) },
            |parameter| Outcome::BoundViolated { parameter },
        ),
        "PC-09" => Outcome::BoundViolated {
            parameter: if facts.token_sensitive_rights {
                Param::CapabilityTokenLifetimeSensitive
            } else {
                Param::CapabilityTokenLifetime
            },
        },
        "PC-41" => Outcome::UnsupportedForRecipient,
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
        .filter(|r| reduction_triggered(r.id, facts))
        .map(|r| LabelReduction {
            id: rid(r.id),
            description: r.description.into(),
        })
        .collect();
    CombinationReport {
        prohibited,
        reductions,
        not_evaluated: DELEGATED_PROHIBITED.iter().map(|id| (*id).into()).collect(),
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
/// Apply reductions that are known from facts to a current label. Reductions never raise it.
pub fn apply_reductions(label: &mut LabelDecision, facts: &ConfigFacts) {
    for reduction in LABEL_REDUCING
        .iter()
        .filter(|r| reduction_triggered(r.id, facts))
    {
        if matches!(
            reduction.id,
            "LR-01" | "LR-02" | "LR-03" | "LR-04" | "LR-05" | "LR-14" | "LR-18"
        ) && label.label == rtk_types::ConfidentialityLabel::HostConfidential
        {
            label.label = rtk_types::ConfidentialityLabel::Sealed;
        } else if reduction.id == "LR-07"
            && matches!(
                label.label,
                rtk_types::ConfidentialityLabel::HostConfidential
                    | rtk_types::ConfidentialityLabel::Sealed
            )
        {
            label.label = rtk_types::ConfidentialityLabel::OpenSealed;
        }
        label.open_paths.push(crate::labels::OpenPath {
            path: None,
            description: format!("{}: {}", reduction.id, reduction.description),
        });
    }
}
