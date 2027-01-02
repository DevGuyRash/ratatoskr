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
        description: "An acceptance contract requiring reproducible evidence, with required evidence (including a file) that becomes unavailable before dispute closure",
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
        description: "too few independent witnesses for host confidentiality",
    },
    Rule {
        id: "LR-06",
        description: "a member's declaration is missing",
    },
    Rule {
        id: "LR-07",
        description: "a live join link permits entry without approval. The space is open-sealed and joiners remain marked",
    },
    Rule {
        id: "LR-08",
        description: "the gateway operator and the delegate’s own services receive plaintext",
    },
    Rule {
        id: "LR-09",
        description: "the gateway operator holds secret values for delegates",
    },
    Rule {
        id: "LR-10",
        description: "the bridge operator reads plaintext. A mirror also sends plaintext to the platform. Relay-sealed mail exposes the listed outer fields to mail providers",
    },
    Rule {
        id: "LR-11",
        description: "the bridge operator and platform read everything in the bridged pair",
    },
    Rule {
        id: "LR-12",
        description: "the platform receives fixed-schema activity metadata",
    },
    Rule {
        id: "LR-13",
        description: "contained secret uses are reveal-equivalent to the agents that hold them",
    },
    Rule {
        id: "LR-14",
        description: "host-terminated ingest",
    },
    Rule {
        id: "LR-15",
        description: "the shortener sees click metadata and the host sees broker-enforced consent rules",
    },
    Rule {
        id: "LR-16",
        description: "passphrase backup retrieval through an OPAQUE server",
    },
    Rule {
        id: "LR-17",
        description: "the call forwarder sees speaking activity and video stream sizes and times",
    },
    Rule {
        id: "LR-18",
        description: "a member-embedded sequencer without independent witnesses",
    },
    Rule {
        id: "LR-19",
        description: "controller separation is absent (CC-3). Members with SC-3 custody cannot receive S2",
    },
    Rule {
        id: "LR-20",
        description: "a single controller key can take over the account",
    },
    Rule {
        id: "LR-21",
        description: "an external-key role binding with stale external status",
    },
    Rule {
        id: "LR-22",
        description: "the sequencer reports asynchronous replication only, so E1 is unavailable",
    },
    Rule {
        id: "LR-23",
        description: "no ceremony channel is available. Decisions lack separated confirmation",
    },
];

/// The verified snapshot supplied by a configuration/policy driver. Each field is a concrete
/// property of that snapshot; rule IDs are never accepted as input, so a caller cannot select a
/// violation by name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigFacts {
    pub retention_floor: Option<DurationMs>,
    pub trigger_may_fire_before_floor: bool,
    pub hide_until_floor: bool,
    pub ack_or_request_trigger: bool,
    pub infinite_retention_ceiling: bool,
    pub acceptance_requires_reproducible_evidence: bool,
    pub evidence_burns_before_dispute_close: bool,
    pub e3_duplicate_tolerant: bool,
    pub journal_bare_argument_digest: bool,
    pub journal_argument_value: bool,
    pub sequenced_write: bool,
    pub sequencer_row_locked: bool,
    pub decision_from_cached_state: bool,
    pub e1_claim: bool,
    pub replicated_store: bool,
    pub synchronous_durability: bool,
    pub strict_budget: bool,
    pub operation_cost_unboundable: bool,
    pub broker_extension_reads_sealed: bool,
    pub quote_header_weaker_than_target: bool,
    pub rendering_quoted_excerpt: bool,
    pub burn_feed_fresh: bool,
    pub adds_leaf: bool,
    pub invitee_join_consent: bool,
    pub direct_space_gateway: bool,
    pub direct_space_unlocked: bool,
    pub bridged_pair_second_bridge: bool,
    pub bridged_pair_other_principal: bool,
    pub mirror_or_relay_on_solo_space: bool,
    pub controller_set_change: bool,
    pub controller_change_threshold_met: bool,
    pub unvetoed_objection_window: bool,
    pub one_key_takeover_label_shown: bool,
    pub external_controller_or_recovery_statement: bool,
    pub external_role_binding_live: bool,
    pub external_role_kt_fresh: bool,
    pub external_statement_uses_signer_time: bool,
    pub declassification_overrides_author_policy: bool,
    pub notify_notice: bool,
    pub notify_extra_fields: bool,
    pub notify_foreign_string: bool,
    pub notify_ledger_intent: bool,
    pub notify_for_other_principal: bool,
    pub relay_sealed_email: bool,
    pub relay_header_protection: bool,
    pub relay_e2e_claim_without_bridge: bool,
    /// Driver observations only: values and secret metadata must never enter this snapshot.
    pub secret_value_in_output: bool,
    pub secret_metadata_in_bridge_or_notify: bool,
    pub managed_secret_derivative: bool,
    pub secret_use: bool,
    pub use_destination_and_form_named: bool,
    pub relay_widens_policy: bool,
    pub relay_adds_contained_use: bool,
    pub raw_crypto_on_agent_bytes: bool,
    pub key_adapter_domains: u64,
    pub decryption_adapter: bool,
    pub decryption_cca_secure: bool,
    pub decryption_errors_indistinguishable: bool,
    pub opaque_bound_use_claim: bool,
    pub adapter_reviewed: bool,
    pub reflection_declaration_reviewed: bool,
    pub counted_secret: bool,
    pub secret_custodian_count: u64,
    pub explicit_budget_slices: bool,
    pub sequenced_secret_budget: bool,
    pub partitioned_allowance_copied: bool,
    pub partitioned_slice_in_backup: bool,
    pub secret_value_cli_argument: bool,
    pub secret_creation_via_endpoint: bool,
    pub locator_content_or_excerpt: bool,
    pub locator_authority: bool,
    pub locator_resolution_operation: bool,
    pub listing: bool,
    pub listing_is_side_effect: bool,
    pub list_right: bool,
    pub private_unknown_responses_differ: bool,
    pub approving_join_request: bool,
    pub short_code_compared: bool,
    pub paste: bool,
    pub paste_creator_present: bool,
    pub secret_in_url_query: bool,
    pub credential_in_url_path: bool,
    pub passphrase_only_host_stored_key: bool,
    pub passphrase_outside_identity_layer: bool,
    pub broker_passphrase_authentication: bool,
    pub non_opaque_passphrase_verifier: bool,
    pub external_key_as_device_or_leaf: bool,
    pub identity_attestation_claim: bool,
    pub attestation_both_directions: bool,
    pub snapshot_link: bool,
    pub snapshot_of_secret: bool,
    pub broker_plaintext_link: bool,
    pub shortener_holds_secret: bool,
    pub shortened_ticket: bool,
    pub get_consumes_link: bool,
    pub link_fetch_operation: bool,
    pub bridge_identity_ceiling_right: bool,
    pub bridge_identity_approval_vote: bool,
    pub bridge_identity_controller: bool,
    pub bridge_typed_operation: bool,
    pub bridge_operation_confirmed: bool,
    pub ceremony_completed: bool,
    pub conforming_ceremony_client: bool,
    pub ceremony_claimed_without_completion: bool,
    pub elevated_platform_class_claim: bool,
    pub platform_construction_listed: bool,
    pub forwarder_holds_media_keys: bool,
    pub sealed_space_feed: bool,
    pub host_origin_presented_native: bool,
    pub broker_webhook_sealed_content: bool,
    pub inbound_webhook_typed_operation: bool,
    pub destination_restricted_address: bool,
    pub operator_authorized_internal_destination: bool,
    pub retry_changes_payload_same_event: bool,
    pub bundle_exceeds_parser_limits: bool,
    pub bundle_rolls_back_high_water: bool,
    pub e2_e3_or_secret_use: bool,
    pub authority_stale: bool,
    /// The remaining fields describe the fully expanded template, not the template source.
    pub template_present: bool,
    pub consent_grants_right: bool,
    pub user_password_server_checked_link: bool,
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
    pub shortener_attached: bool,
    pub broker_consent: bool,
    /// A space grants contained use. PC-45 checks each actual use separately.
    pub contained_use_granted: bool,
    pub opaque_backup: bool,
    pub speaking_visible: bool,
    pub embedded_sequencer_without_witnesses: bool,
    pub s2_recipient_unsupported: bool,
    /// CC-3 reduces the label independently of the recipient's S2 eligibility.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub controller_unseparated: bool,
    pub one_key_controller: bool,
    pub external_role_stale: bool,
    pub async_replication_only: bool,
    pub no_ceremony_channel: bool,
    pub bound_parameter: Option<Param>,
    /// Reserved for qualified requirements. PC-13 names a profile, not a capability.
    pub unsupported_requirement: Option<CapabilityId>,
}
/// Kept for source compatibility. All 83 predicates now run in this crate; drivers still
/// supply the concrete facts and enforce the returned refusal before changing configuration.
pub const DELEGATED_PROHIBITED: &[&str] = &[];
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CombinationReport {
    pub prohibited: Vec<RuleViolation>,
    pub reductions: Vec<LabelReduction>,
    /// Rules outside the observation scope of a partial report.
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
        "PC-04" => f.host_confidential && (!f.witnesses_independent || f.bound_violated),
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
        "PC-14" => f.e3_ambiguous_retry && !f.e3_duplicate_tolerant,
        "PC-16" => f.attempt_acknowledged && !f.evidence_journal_independent_durable,
        "PC-17" => f.authority_acknowledged_or_applied && !f.authority_journal_independent_durable,
        "PC-21" => f.tier_c_interrupt,
        "PC-22" => f.sender_privacy_requested,
        "PC-27" => {
            f.direct_space_third_principal
                || f.direct_space_bridge
                || f.direct_space_gateway
                || f.direct_space_unlocked
        }
        "PC-28" => {
            f.bridge_pair_described_direct
                || f.bridged_pair_second_bridge
                || f.bridged_pair_other_principal
        }
        "PC-29" => f.mirror_on_direct_space || f.mirror_or_relay_on_solo_space,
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
        "PC-75" => f.host_confidential_ingest || (f.host_confidential && f.host_terminated_ingest),
        "PC-78" => f.mutable_reference_approved,
        "PC-80" => f.no_journal_reachability || (f.e2_e3_or_secret_use && f.authority_stale),
        "PC-10" => {
            f.retention_floor.is_some_and(|floor| floor.as_millis() > 0)
                && f.trigger_may_fire_before_floor
                && !f.hide_until_floor
        }
        "PC-11" => f.ack_or_request_trigger && f.infinite_retention_ceiling,
        "PC-12" => {
            f.acceptance_requires_reproducible_evidence && f.evidence_burns_before_dispute_close
        }
        "PC-15" => f.journal_bare_argument_digest || f.journal_argument_value,
        "PC-18" => f.sequenced_write && (!f.sequencer_row_locked || f.decision_from_cached_state),
        "PC-19" => f.e1_claim && f.replicated_store && !f.synchronous_durability,
        "PC-20" => f.strict_budget && f.operation_cost_unboundable,
        "PC-23" => f.broker_extension_reads_sealed,
        "PC-24" => f.quote_header_weaker_than_target,
        "PC-25" => f.rendering_quoted_excerpt && !f.burn_feed_fresh,
        "PC-26" => f.adds_leaf && !f.invitee_join_consent,
        "PC-31" => {
            (f.controller_set_change
                && !f.controller_change_threshold_met
                && !f.unvetoed_objection_window)
                || (f.one_key_controller && !f.one_key_takeover_label_shown)
        }
        "PC-32" => {
            f.external_controller_or_recovery_statement
                && (!f.external_role_binding_live
                    || !f.external_role_kt_fresh
                    || f.external_statement_uses_signer_time)
        }
        "PC-35" => f.declassification_overrides_author_policy,
        "PC-36" => {
            (f.notify_notice
                && (f.notify_extra_fields || f.notify_foreign_string || !f.notify_ledger_intent))
                || f.notify_for_other_principal
        }
        "PC-37" => {
            (f.relay_sealed_email && !f.relay_header_protection) || f.relay_e2e_claim_without_bridge
        }
        "PC-38" => f.secret_value_in_output,
        "PC-39" => f.secret_metadata_in_bridge_or_notify,
        "PC-40" => f.managed_secret_derivative,
        "PC-42" => {
            (f.secret_use && !f.use_destination_and_form_named)
                || f.relay_widens_policy
                || f.relay_adds_contained_use
        }
        "PC-44" => {
            f.raw_crypto_on_agent_bytes
                || f.key_adapter_domains > 1
                || (f.decryption_adapter
                    && (!f.decryption_cca_secure || !f.decryption_errors_indistinguishable))
        }
        "PC-46" => {
            f.opaque_bound_use_claim && (!f.adapter_reviewed || !f.reflection_declaration_reviewed)
        }
        "PC-47" => {
            (f.counted_secret
                && f.secret_custodian_count > 1
                && !f.explicit_budget_slices
                && !f.sequenced_secret_budget)
                || f.partitioned_allowance_copied
                || f.partitioned_slice_in_backup
        }
        "PC-48" => f.secret_value_cli_argument || f.secret_creation_via_endpoint,
        "PC-49" => {
            f.locator_content_or_excerpt || f.locator_authority || f.locator_resolution_operation
        }
        "PC-50" => f.listing && (f.listing_is_side_effect || !f.list_right),
        "PC-51" => f.private_unknown_responses_differ,
        "PC-52" => f.host_confidential && f.approving_join_request && !f.short_code_compared,
        "PC-53" => f.paste && !f.paste_creator_present,
        "PC-54" => f.secret_in_url_query || f.credential_in_url_path,
        "PC-55" => f.passphrase_only_host_stored_key || f.passphrase_outside_identity_layer,
        "PC-56" => f.broker_passphrase_authentication || f.non_opaque_passphrase_verifier,
        "PC-57" => f.external_key_as_device_or_leaf,
        "PC-58" => f.identity_attestation_claim && !f.attestation_both_directions,
        "PC-60" => f.snapshot_link && (f.view_once_or_after_n_reads || f.snapshot_of_secret),
        "PC-62" => f.broker_plaintext_link,
        "PC-63" => f.shortener_holds_secret || f.shortened_ticket,
        "PC-64" => f.get_consumes_link || f.link_fetch_operation,
        "PC-66" => {
            f.bridge_identity_ceiling_right
                || f.bridge_identity_approval_vote
                || f.bridge_identity_controller
        }
        "PC-67" => f.bridge_typed_operation && !f.bridge_operation_confirmed,
        "PC-68" => {
            (f.ceremony_completed && !f.conforming_ceremony_client)
                || f.ceremony_claimed_without_completion
        }
        "PC-69" => f.elevated_platform_class_claim && !f.platform_construction_listed,
        "PC-70" => f.forwarder_holds_media_keys,
        "PC-71" => f.sealed_space_feed,
        "PC-72" => f.host_origin_presented_native,
        "PC-73" => f.broker_webhook_sealed_content,
        "PC-74" => f.inbound_webhook_typed_operation,
        "PC-76" => f.destination_restricted_address && !f.operator_authorized_internal_destination,
        "PC-77" => f.retry_changes_payload_same_event,
        "PC-79" => f.bundle_exceeds_parser_limits || f.bundle_rolls_back_high_water,
        "PC-81" => {
            f.template_present
                && PROHIBITED
                    .iter()
                    .any(|rule| rule.id != "PC-81" && triggered(rule.id, f))
        }
        "PC-82" => f.consent_grants_right,
        "PC-83" => f.user_password_server_checked_link,
        _ => false,
    }
}
fn reduction_triggered(id: &str, f: &ConfigFacts) -> bool {
    match id {
        "LR-01" => f.release_signer_host,
        "LR-02" => f.enrollment_service_host,
        "LR-03" => f.escrow_key_host,
        "LR-04" => f.kt_stale,
        "LR-05" => !f.witnesses_independent,
        "LR-06" => f.member_declaration_missing,
        "LR-07" => f.live_join_link_without_approval,
        "LR-08" => f.l3_gateway_or_delegate,
        "LR-09" => f.gateway_custodian,
        "LR-10" => f.mirror_or_relay_bridge,
        "LR-11" => f.bridged_pair,
        "LR-12" => f.notify_registration,
        "LR-13" => f.contained_secret_use || f.contained_use_granted,
        "LR-14" => f.host_terminated_ingest,
        "LR-15" => f.shortener_attached || f.broker_consent,
        "LR-16" => f.opaque_backup,
        "LR-17" => f.speaking_visible,
        "LR-18" => f.embedded_sequencer_without_witnesses,
        "LR-19" => f.s2_recipient_unsupported || f.controller_unseparated,
        "LR-20" => f.one_key_controller,
        "LR-21" => f.external_role_stale,
        "LR-22" => f.async_replication_only,
        "LR-23" => f.no_ceremony_channel,
        _ => false,
    }
}
fn outcome_for(rule: &Rule, facts: &ConfigFacts) -> Outcome {
    match rule.id {
        "PC-04" if facts.bound_violated && facts.bound_parameter.is_some() => {
            Outcome::BoundViolated {
                parameter: facts.bound_parameter.expect("checked above"),
            }
        }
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
        "PC-10" => Outcome::BurnConflictsRetentionFloor,
        "PC-12" => Outcome::BurnConflictsAcceptanceContract,
        "PC-16" | "PC-17" => Outcome::JournalUnavailable,
        "PC-20" => Outcome::BudgetUnboundable,
        "PC-24" => Outcome::QuoteWeakensClass,
        "PC-25" => Outcome::QuoteHiddenSyncRequired,
        "PC-32" if !facts.external_role_kt_fresh => Outcome::PolicyInputStale,
        "PC-33" => Outcome::PolicyStaleSyncRequired,
        "PC-42" => Outcome::SecretUseDenied { reason: None },
        "PC-52" | "PC-67" | "PC-68" => Outcome::CeremonyRequired,
        "PC-69" => Outcome::CapabilityAbsent,
        "PC-79" if facts.bundle_rolls_back_high_water => Outcome::BundleStale,
        "PC-80" if facts.no_journal_reachability => Outcome::JournalUnavailable,
        "PC-80" => Outcome::PolicyInputStale,
        "PC-41" => Outcome::UnsupportedForRecipient,
        "PC-13" => Outcome::UnsupportedRequirementUnqualified,
        _ => Outcome::ProhibitedCombination { rule: rid(rule.id) },
    }
}
fn reduction_description(rule: &Rule, facts: &ConfigFacts) -> &'static str {
    match (rule.id, facts.shortener_attached, facts.broker_consent) {
        ("LR-19", _, _) if !facts.s2_recipient_unsupported => {
            "controller separation is absent (CC-3)"
        }
        ("LR-19", _, _) if !facts.controller_unseparated => {
            "members with SC-3 custody cannot receive S2"
        }
        ("LR-15", true, false) => "an attached shortener sees click metadata",
        ("LR-15", false, true) => "broker-enforced consent rules disclosed to the host",
        _ => rule.description,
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
            description: reduction_description(r, facts).into(),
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
            description: format!(
                "{}: {}",
                reduction.id,
                reduction_description(reduction, facts)
            ),
        });
    }
}
