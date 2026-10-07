//! Normative catalogs (§3.1, §3.3, §3.7, §7.11, §24). Catalog text is data, not evidence.
use crate::Error;
use rtk_proto::DisclosurePath;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActorTrust {
    pub actor: &'static str,
    pub trusted_for: &'static str,
    pub residual: &'static str,
}
pub const ACTORS: &[ActorTrust] = &[
    ActorTrust {
        actor: "Broker / host operator",
        trusted_for: "Availability. Ordering of each space's MLS handshake and application messages. Enforcing header-level policy. Storing ciphertext.",
        residual: "Reading sealed content. Forging messages. Deciding admission (endpoints validate admission themselves, §4.3). Serving code to native clients (it has no update channel, §7.8). Honest deletion (§8). Honest statements about its own logging (§3.8). Withholding and equivocation are verified, not prevented (§7.7).",
    },
    ActorTrust {
        actor: "Identity authority (logically separate from the broker; may be run by the org)",
        trusted_for: "Issuing and revoking principal credentials. Publishing role definitions. Operating the key-transparency (KT) log, and the status monitor for external keys (§4.11).",
        residual: "Adding devices to a human principal's device set; that requires one of the principal's own devices or its recovery signer (§4.3). Exception: for org-managed agents the org's enrollment service *is* the admission authority, and that is disclosed (§4.2). Misbehavior detected through witnessed KT (§7.6).",
    },
    ActorTrust {
        actor: "Admission authority (per space)",
        trusted_for: "Deciding who may join: members holding invite or admit, an admission agent, or org policy.",
        residual: "Host confidentiality depends on this authority being one the host operator cannot satisfy (§3.4 path 2).",
    },
    ActorTrust {
        actor: "Controller (operator authority of an agent/service, or the human for a human principal)",
        trusted_for: "Signing consent loosening, manifest replacement, and controller-set changes with controller keys separate from the agent's device keys (§12.9). A controller-set change needs the set's change threshold, or one signature plus an unvetoed objection window.",
        residual: "A compromised or malicious controller defeats the principal's consent by design. Controller/agent separation is enforced only in the deployment classes §12.9 lists. A principal whose controller set has a single key can be taken over permanently by whoever obtains that key, and its card says so in those words (§12.9).",
    },
    ActorTrust {
        actor: "Endpoint (agent sidecar or SDK runtime, gateway, or human's client)",
        trusted_for: "Holding keys. Decrypting. Validating admission and authority before it acts. Applying its principal's consent. Enforcing rules at the boundaries it controls (§12.6).",
        residual: "Nothing beyond its own declared behavior. A compromised endpoint sees everything its member sees and can lie in its declarations.",
    },
    ActorTrust {
        actor: "Secret custodian (§7.11)",
        trusted_for: "Holding secret-unwrap keys apart from the agent's model and tools; enforcing use policies and budgets; releasing a value only inside a gate, at a use the secret's policy allows.",
        residual: "It is a plaintext recipient of every secret it holds. A custodian the agent's process can drive (SC-3) provides no separation, and S2 secrets are refused to it. Containment does not make a contained use secret from an adversarial agent.",
    },
    ActorTrust {
        actor: "Secret-use destinations (§7.11)",
        trusted_for: "Accepting the credential for the operations the use policy names.",
        residual: "They receive the value; whether they reflect it is their behavior. Opacity by class: key-bound enforced by construction; twin-gated bearer reads probabilistically bounded; other bearer operations conditional on reviewed non-reflection (T-DNR); pass-through (MRA-4) reveal-equivalent against an agent that tries.",
    },
    ActorTrust {
        actor: "Plaintext services (model providers, credential proxies, endpoint extensions, bridges, gateways, summarizers, moderators, archive custodians, fetch services used by gateway delegates)",
        trusted_for: "Whatever the member who chose them trusts them for. Ratatoskr trusts them for nothing.",
        residual: "They receive plaintext. They appear in the plaintext inventory as declared (§7.5). A contract with a provider is not cryptographic confidentiality.",
    },
    ActorTrust {
        actor: "Bridge platforms (chat workspaces, mail providers, code forges, telephony carriers/providers; §17.6)",
        trusted_for: "Delivering what a bridge hands them.",
        residual: "They read everything a mirror bridge sends, the unprotected mail fields of relay-sealed email, and the fixed-schema metadata of a notify registration. Their retention is outside Ratatoskr's control. They appear by name in the declared-destinations line.",
    },
    ActorTrust {
        actor: "Gateway operator (§17.4)",
        trusted_for: "Isolating its delegates from each other and enforcing each delegate's scope.",
        residual: "Sees every object it reads for its delegates and every secret value it uses for them. Independent of the host only if it declares an operator and infrastructure that the host does not operate (§3.4 path 4).",
    },
    ActorTrust {
        actor: "Release signers",
        trusted_for: "Signing native client builds and built-in templates, under a threshold, through a transparency log (§7.8).",
        residual: "If the host operator is also a release signer, it can defeat host confidentiality through an update; the space's label discloses this.",
    },
    ActorTrust {
        actor: "KT witnesses",
        trusted_for: "Co-signing log heads, including operator-statement entries (§3.8). Clients assume at most *k−1* of the configured *n* witnesses collude with the log operator, with *k* ≥ the §3.9 bound and each counted witness independent under §7.6.",
        residual: "Witnesses see log heads only; never content.",
    },
    ActorTrust {
        actor: "Oblivious relays (§5)",
        trusted_for: "Hiding a fetcher's IP address from the broker for unauthenticated reads.",
        residual: "See the fetcher's IP and which relay target it used, never request content. A relay colluding with the broker restores the link.",
    },
    ActorTrust {
        actor: "Media forwarders (§6.14)",
        trusted_for: "Forwarding encrypted call media.",
        residual: "See connections, packet timing, sizes, and, where a space enables it, speaking activity. Never hold media keys.",
    },
    ActorTrust {
        actor: "Network",
        trusted_for: "Nothing.",
        residual: "TLS hides payloads and most headers; it does not hide IP addresses, traffic timing, or traffic sizes.",
    },
    ActorTrust {
        actor: "Extensions (WASM)",
        trusted_for: "Only the capabilities they were granted, under the plugin threat model of §16.",
        residual: "Everything else. Endpoint-side extensions that see plaintext are plaintext recipients.",
    },
    ActorTrust {
        actor: "Shortener operator (attached by an operator, §13.7)",
        trusted_for: "Keeping short names resolving.",
        residual: "Secrecy of anything. Sees that a link exists and every click; can redirect. Keys and credentials never pass through it.",
    },
    ActorTrust {
        actor: "Link holders and webhook sinks",
        trusted_for: "Nothing.",
        residual: "Receive exactly what a link or webhook was declared to give them; nothing they receive can be recalled (§7.10, §8.10).",
    },
];

pub const HOST_VISIBLE_METADATA: &[&str] = &[
    "The space ID.",
    "The sending principal and device (every submission is authenticated; no sender privacy from the host, §12.8).",
    "Recipients and timestamps, the thread ID, each message's audience and wake targets. Audience expansions and subscription changes are visible as such.",
    "Sizes, padded to the space's size buckets.",
    "The message kind and operation class, including that a message carries a sealed secret (kind: secret) or a register write (kind: state), including the reservation writes of a sequenced secret budget (§7.11).",
    "Request IDs and their ancestry, claimed state transitions and their generations, and hop counts.",
    "The requested wake level and the level the broker granted.",
    "Membership changes, the policy generation, budget claims, the burn and retention class, and franking commitments. That a space has exactly two principals (the look of a direct space, §6.11), and the shape of a bridged pair space (§6.11).",
    "Attempt-journal metadata: attempt IDs, claim generations, effect classes, executor devices, timestamps, coarse attempt status. Not arguments and not outcome details (§10.3). Includes attempts of secret uses that are E2 or E3 effects, never the value, the secret's name, its use policy, or its destination (§7.11).",
    "Authority-journal metadata: that an authority event of a given class (revocation, role change, controller-set change, bridge detachment) was committed for a scope, and when (§19).",
    "Burn notices: sequence number, header digest, trigger class of every burned message (§8.5).",
    "Link records and every fetch or redemption of a link (time, IP address, user agent), and the registry of broker-emitted webhooks including their sink URLs.",
    "Join requests to Listed and Unlisted spaces: who asked to join which space, and when (§13.9).",
    "For calls: which devices are connected to the media forwarder, packet timing and sizes, and, where a space enables it, speaking activity (§6.14).",
    "Any consent rule a principal chose to have the broker enforce (§12.9).",
    "Connection IP addresses and session timing, except for unauthenticated reads made through an oblivious relay (§5).",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ExposureKind {
    SealedLink,
    GatewayLink,
    UnapprovedJoinLink,
    PingWebhook,
    EgressWebhook,
    HostIngest,
    MirrorBridge,
    RelaySealedBridge,
    BridgedPair,
    Notify,
    GatewayCustodian,
    ContainedUse,
    CallForwarding,
    OpaqueBackup,
    JoinRequest,
    Shortener,
    TransparentCrossPost,
    ThreadHeader,
    AudienceAndBurnMetadata,
    BrokerConsent,
    GatewayDelegate,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExposurePathDef {
    pub kind: ExposureKind,
    pub feature: &'static str,
    pub exposed: &'static str,
    pub recipients: &'static str,
    pub relation: &'static str,
    pub default: &'static str,
}
pub const EXPOSURE_PATHS: &[ExposurePathDef] = &[
    ExposurePathDef {
        kind: ExposureKind::SealedLink,
        feature: "Sealed link, L1 or L2 (§13.5), including pastes (§13.10)",
        exposed: "One snapshot or drop box, as an age box",
        recipients: "Holders of the link key (and passphrase). The host sees ciphertext and fetch metadata. Host-proof only on a native opening path (§13.4).",
        relation: "Declared plaintext recipient: \"holders of link ⟨id⟩\"",
        default: "Needs declassify",
    },
    ExposurePathDef {
        kind: ExposureKind::GatewayLink,
        feature: "Gateway link, L3",
        exposed: "One object, as plaintext",
        recipients: "The gateway operator, its credential holders, and every service the reading agent uses to fetch or process the response",
        relation: "Path 4",
        default: "A host-operated gateway disqualifies host-confidential. A gateway that declares no independent operator counts as host-operated.",
    },
    ExposurePathDef {
        kind: ExposureKind::UnapprovedJoinLink,
        feature: "Join link without approve-on-redeem",
        exposed: "Admission",
        recipients: "Anyone who obtains the URL",
        relation: "Path 2",
        default: "The space is open-sealed while the link is live, and the provenance of whoever joined stays marked",
    },
    ExposurePathDef {
        kind: ExposureKind::PingWebhook,
        feature: "Ping webhook (§17.3)",
        exposed: "Event metadata",
        recipients: "The sink",
        relation: "Metadata",
        default: "Fields listed in §17.3",
    },
    ExposurePathDef {
        kind: ExposureKind::EgressWebhook,
        feature: "Egress webhook (§17.3)",
        exposed: "Plaintext of selected messages",
        recipients: "The sink",
        relation: "Path 4 (a bridge)",
        default: "Off; needs webhook:register:egress and approval",
    },
    ExposurePathDef {
        kind: ExposureKind::HostIngest,
        feature: "Host-terminated ingest, I-2 (§17.3)",
        exposed: "Inbound external payloads",
        recipients: "The host",
        relation: "Path 4",
        default: "Off in host-confidential spaces",
    },
    ExposurePathDef {
        kind: ExposureKind::MirrorBridge,
        feature: "Mirror bridge (§17.6)",
        exposed: "Plaintext of bridged threads, with attachments",
        recipients: "The bridge operator and the platform: a chat workspace, mail providers, a forge, a carrier",
        relation: "Path 4 if the bridge is host-operated; otherwise a declared plaintext recipient",
        default: "Off; needs bridge:attach, approval, and each author's platform opt-in",
    },
    ExposurePathDef {
        kind: ExposureKind::RelaySealedBridge,
        feature: "Relay-sealed bridge (§17.6)",
        exposed: "Plaintext to the bridge operator; OpenPGP or S/MIME ciphertext to mail providers, together with the unprotected fields listed in §17.6 (addresses, dates, sizes, message and threading IDs, MIME outer structure)",
        recipients: "The bridge operator; providers see the listed fields",
        relation: "As mirror, for the bridge operator. Not one end-to-end channel from the sender to the human.",
        default: "Off; needs bridge:attach, approval, and each author's platform opt-in",
    },
    ExposurePathDef {
        kind: ExposureKind::BridgedPair,
        feature: "Bridged pair space (§6.11, §17.6)",
        exposed: "Everything in that space",
        recipients: "The bridge operator and its platform",
        relation: "Path 4 if the bridge is host-operated; otherwise a declared plaintext recipient",
        default: "Created only when a bridge user starts a conversation; never called direct",
    },
    ExposurePathDef {
        kind: ExposureKind::Notify,
        feature: "Notify registration (§17.6)",
        exposed: "The fixed notice schema: an event type, a recipient-chosen alias, a bucketed count, a locator, timing, and, only on opt-in, mention and reply events and a recipient-chosen sender alias",
        recipients: "The platform",
        relation: "Metadata",
        default: "Off; registered by the recipient for itself, ledgered per notice",
    },
    ExposurePathDef {
        kind: ExposureKind::GatewayCustodian,
        feature: "Secret custodian at a gateway (§7.11)",
        exposed: "Secret values used for gateway delegates",
        recipients: "The gateway operator",
        relation: "Path 4",
        default: "Declared",
    },
    ExposurePathDef {
        kind: ExposureKind::ContainedUse,
        feature: "Contained secret use (§7.11)",
        exposed: "The secret's value",
        recipients: "The pinned destination or launched process, and through it any agent that holds the use right and tries to extract it",
        relation: "Not a path to the host unless the destination is host-operated; a reveal to the agent by equivalence",
        default: "For agents, only with the creator's reveal-equivalent acknowledgment",
    },
    ExposurePathDef {
        kind: ExposureKind::CallForwarding,
        feature: "Call media forwarding (§6.14)",
        exposed: "Connections, timing, sizes, and optionally speaking activity",
        recipients: "The forwarder's operator",
        relation: "Metadata",
        default: "Speaking activity hidden in host-confidential spaces",
    },
    ExposurePathDef {
        kind: ExposureKind::OpaqueBackup,
        feature: "Passphrase backup retrieval through OPAQUE (§4.11)",
        exposed: "The ability to test passphrase guesses offline against the stored record",
        recipients: "The OPAQUE server's operator",
        relation: "A path to the backup if the server is host-operated",
        default: "Off",
    },
    ExposurePathDef {
        kind: ExposureKind::JoinRequest,
        feature: "Join requests (§13.9)",
        exposed: "Who asked to join which space, and when",
        recipients: "The host",
        relation: "Metadata",
        default: "Only for Listed and Unlisted spaces",
    },
    ExposurePathDef {
        kind: ExposureKind::Shortener,
        feature: "Shortener (§13.7)",
        exposed: "That a link exists, and every click",
        recipients: "The shortener operator",
        relation: "Metadata",
        default: "None attached",
    },
    ExposurePathDef {
        kind: ExposureKind::TransparentCrossPost,
        feature: "Cross-post into a transparent space (§6.6)",
        exposed: "The cross-posted message",
        recipients: "The host and the transparent space's readers",
        relation: "The object becomes transparent; a permanent exposure mark (§3.5)",
        default: "Needs declassify; not available in a host-confidential space",
    },
    ExposurePathDef {
        kind: ExposureKind::ThreadHeader,
        feature: "Thread ID in the header (§6.3)",
        exposed: "Which messages belong together, and per-thread activity",
        recipients: "The host",
        relation: "Metadata",
        default: "Always",
    },
    ExposurePathDef {
        kind: ExposureKind::AudienceAndBurnMetadata,
        feature: "Audience expansion, subscription changes, burn notices (§6.8, §8.5)",
        exposed: "Who was added to a delivery, and which messages burned",
        recipients: "The host",
        relation: "Metadata",
        default: "Always",
    },
    ExposurePathDef {
        kind: ExposureKind::BrokerConsent,
        feature: "Broker-enforced consent rule (§12.9)",
        exposed: "Whom the principal blocks, allows, or limits",
        recipients: "The host",
        relation: "Metadata",
        default: "Off; opt-in per rule",
    },
    ExposurePathDef {
        kind: ExposureKind::GatewayDelegate,
        feature: "Gateway delegate (§17.4)",
        exposed: "Everything the gateway reads for its delegates",
        recipients: "The gateway operator and the delegate's own fetch and model services",
        relation: "Path 4",
        default: "Declared",
    },
];

/// All ledger paths are closed enums; string subtypes are checked before construction.
pub fn registered_disclosure_path(path: &DisclosurePath) -> Result<(), Error> {
    match path {
        DisclosurePath::Bridge(mode)
            if !["mirror", "relay-sealed", "notify"].contains(&mode.as_str()) =>
        {
            Err(Error::invalid("unregistered bridge mode"))
        }
        DisclosurePath::Notify(event)
            if !["activity", "digest", "mention", "reply"].contains(&event.as_str()) =>
        {
            Err(Error::invalid("unregistered notify event"))
        }
        _ => Ok(()),
    }
}

pub const SECRET_LIMITS: &[&str] = &[
    "L1. A destination receiving a bare bearer credential holds independently exercisable authority until issuer-side expiry or revocation; local budgets never bound the destination. Sender-constrained credentials are required where issuers support them. For a bearer or symmetric credential, the destination holds the value and can disclose it (MRA-5).",
    "L2. The ledger bounds disclosure; it does not make it zero. At most Q_L bits per lineage through charged channels. The ≤ Q_L bound is a charged-channel guarantee: it covers veiled output, C1, C3, C4, declared predicates, and charged mode. It does not cover MRA-1/2/3 mediated responses, which carry their own per-class guarantees (construction; the p_f bound against a non-colluding, identity-blind destination; T-DNR).",
    "L3. At-most-once external effect is impossible against a replaying network and hostile sink; the design guarantees at-most-once creation and at-most-once effect with an honest redemption endpoint.",
    "L4. Review (ORP) is fallible. Twin gating detects a misclassified bearer read at release. Nothing in-band detects a misclassified bearer write, a twinless read, or a destination side effect (T-DNR, T-ORP-CHANNEL). Allowlists, seal-on-creation, and the revocation cascade bound authority.",
    "L5. Pass-through uses are reveal-equivalent (MRA-4).",
    "L6. A compromised custodian boundary, or an SC-3 deployment, exposes every value it holds.",
    "L7. Creation by import exposes the value to the importing path before sealing.",
    "L8. Any use right is the credential's authority within the allowed operations. An injected agent can exercise that authority for the attacker — through the gate, budgeted, audited, and revocable, but not beyond it.",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResidualTrust {
    pub id: &'static str,
    pub assumption: &'static str,
    pub breach: &'static str,
    pub narrowed_by: &'static str,
}
pub const SECRET_RESIDUALS: &[ResidualTrust] = &[
    ResidualTrust {
        id: "T-ROOT",
        assumption: "The attestation root, the hardware vendor, and the verifier V (attestation verifier, freshness anchor, epoch source, per-commit authorizer).",
        breach: "A rogue custodian receives keys; a forged anchor defeats rollback detection. Blast radius: that custodian's slots and epoch. Composition: if one operator controls the host, the custodian's storage, and every counted V, and no hardware counter outside that operator's control is bound into the ledger, rollback resistance and anchoring fall together, and the operator can re-spend every lineage's budget for a colluding agent. Q_L is not enforced against that operator, and the label says so — including for custodian fencing, which a compromised or equivocating V can fork exactly as it forks the anchored ledger.",
        narrowed_by: "An independent V quorum, or a hardware counter the operator cannot reset.",
    },
    ResidualTrust {
        id: "T-CODE",
        assumption: "Correctness of the measured custodian code.",
        breach: "Attestation proves identity, not correctness.",
        narrowed_by: "—",
    },
    ResidualTrust {
        id: "T-SIDE",
        assumption: "Physical/microarchitectural side channels and the modeled timing bound.",
        breach: "Leakage beyond the charged bound is not ledgered.",
        narrowed_by: "—",
    },
    ResidualTrust {
        id: "T-CRYPTO",
        assumption: "HPKE, signatures, hashes, KDFs.",
        breach: "—",
        narrowed_by: "—",
    },
    ResidualTrust {
        id: "T4",
        assumption: "Operation/parameter classification correct.",
        breach: "Undecidable in general.",
        narrowed_by: "The ledgers, allowlists, and twin gating are the backstops.",
    },
    ResidualTrust {
        id: "T-GATE",
        assumption: "Semantic classification and cross-lineage Λ metadata from the gate.",
        breach: "—",
        narrowed_by: "Mitigated by over-approximating Λ to the slot.",
    },
    ResidualTrust {
        id: "T-AF (issuer)",
        assumption: "The issuer interprets operations as reviewed; identifiers stable; authenticators have exactly their enforced scope; no continuation turns gated auth into transferable authority. T-ID-SCHEME: a declared low-capacity identifier scheme's secret-independence rests on the issuer honoring its documented id-assignment process — reviewed at admission, not enforced per response.",
        breach: "Any T-ID-SCHEME breach is bounded by the scheme's charged capacity.",
        narrowed_by: "—",
    },
    ResidualTrust {
        id: "T-REVOKE / T-RP",
        assumption: "Issuer revocation/expiry and relying-party validation behave as documented.",
        breach: "—",
        narrowed_by: "—",
    },
    ResidualTrust {
        id: "T-MEM / T-CELL",
        assumption: "Clean restart and memory isolation hold.",
        breach: "Without clean-restart evidence, new lineages inherit old ledgers (availability cost, not safety).",
        narrowed_by: "—",
    },
    ResidualTrust {
        id: "T-HUMAN",
        assumption: "Owner keys, closed named set, ceremonies.",
        breach: "A compromised owner can authorize anything within owner authority.",
        narrowed_by: "—",
    },
    ResidualTrust {
        id: "T-META",
        assumption: "Broker-visible metadata is not sensitive beyond traffic analysis.",
        breach: "—",
        narrowed_by: "—",
    },
    ResidualTrust {
        id: "Cross-slot identity",
        assumption: "No global budget principal; separately provisioned same-authority credentials are not linked.",
        breach: "—",
        narrowed_by: "—",
    },
    ResidualTrust {
        id: "T6",
        assumption: "Honest stateful redemption endpoint, required for at-most-once *external effect* (as opposed to at-most-once *creation*, which the mechanism guarantees alone).",
        breach: "—",
        narrowed_by: "—",
    },
    ResidualTrust {
        id: "T-DNR (destination non-reflection, for bearer writes and twinless reads)",
        assumption: "For an MRA-3 operation, the destination computes no function of the credential, beyond the authentication decision, that reaches the declared outcome enumeration or the projected fields. *Assurance:* reviewed with the adapter and rehearsed against a reflecting fake (§21.2); not tested in production.",
        breach: "Up to log2 of the operation's projected alphabet in credential bits per call, undetected in-band. *Not a breach:* comparing an agent-supplied candidate against the *whole* credential (re-authentication, password change) is online guessing — each call tests one candidate, bounded by the rate and the attempt cap, so recovery ≤ N_try · 2^−H.",
        narrowed_by: "A twin (moves reads to MRA-2), charged mode, and key-bound credentials where the issuer offers them.",
    },
    ResidualTrust {
        id: "T-ENTROPY",
        assumption: "—",
        breach: "A value whose true min-entropy is below the custodian's estimate receives too large a budget.",
        narrowed_by: "Preferring generate.",
    },
    ResidualTrust {
        id: "T-ORP-CHANNEL",
        assumption: "Review admitted an operation whose effect carries authenticated data, or a function of the credential, to a party outside every Ratatoskr boundary: the destination sends it, stores it publicly, or executes it.",
        breach: "*Recorded:* the disclosure ledger records it as an effect. *Priced:* no. *Detected:* only out of band. *Bounded:* by the credential's issuer-enforced scope.",
        narrowed_by: "—",
    },
    ResidualTrust {
        id: "T-ROLE-SIGNAL",
        assumption: "The twin bound additionally assumes the destination does not condition its response on which credential of the pair was presented, beyond the authentication decision. A bearer credential is an inherent role signal; this precondition is unverifiable in-band and is part of the non-collusion assumption.",
        breach: "Collapses to MRA-5 when violated.",
        narrowed_by: "Key-bound credentials (MRA-1) and charged mode.",
    },
    ResidualTrust {
        id: "T-TWIN-DOS",
        assumption: "—",
        breach: "A destination or benign per-key variance in a compared field forces, automatically, only the per-secret fallback (drop field / MRA-3, one operation, one secret); availability only, never a confidentiality loss.",
        narrowed_by: "Adapter-wide quarantine requires the baseline control plus human review, so benign variance cannot trigger an automatic adapter-wide DoS.",
    },
    ResidualTrust {
        id: "T-SWAP-HEURISTIC",
        assumption: "The baseline control for *adapter-wide* escalation is heuristic.",
        breach: "A reflection crafted to mimic low-entropy recurring per-key metadata can evade adapter-wide auto-detection. It is nonetheless caught and contained per-secret (the diverging field is dropped and the operation falls to MRA-3): an operational-detection/assurance residual, never a confidentiality loss.",
        narrowed_by: "—",
    },
    ResidualTrust {
        id: "T-PROJ-ENTROPY",
        assumption: "The 2^−m twin headline rests on the reviewed near-uniformity (collision entropy H2 ≥ m) of every compared field.",
        breach: "A field whose true collision entropy is below the estimate yields only the weaker p_f bound. Reviewed at admission, not enforced per response.",
        narrowed_by: "Preferring verbatim/injective compared fields and dropping low-entropy ones.",
    },
    ResidualTrust {
        id: "T-IMPORT-ORACLE",
        assumption: "Low-entropy values are register-isolated, so the sharp oracle is closed.",
        breach: "For high-entropy values a bounded online equality oracle remains: recovery ≤ N_import · 2^−H ≤ N_import · 2^−M under a deployment-global, Sybil-resistant budget. The load-bearing dependency is the entropy estimator at the Tier-L boundary (T-ENTROPY), which errs toward isolation.",
        narrowed_by: "—",
    },
    ResidualTrust {
        id: "T-VSET-EQUIV",
        assumption: "—",
        breach: "An old quorum that is fully malicious *and* also controls the k-of-n witness/anchor layer can present disjoint single-head views to two successor configs and fork a V-set transition undetectably (the T-ROOT composition). Equivocation by a malicious-but-not-witness-controlling quorum remains detectable and halting.",
        narrowed_by: "Witnesses independent of the V operator or a non-equivocating external anchor.",
    },
    ResidualTrust {
        id: "T-PROV-COARSE",
        assumption: "—",
        breach: "Coarse Λ-tainting of a cell that consumes a non-certified mediated output over-charges and couples releases; availability/assurance only, never a confidentiality loss.",
        narrowed_by: "Isolating non-certified reads in their own cells; preferring twin-matched reads, MRA-1, and charged mode.",
    },
    ResidualTrust {
        id: "T-DEPLOY-FORK",
        assumption: "—",
        breach: "One value across n unfederated deployments holds one lineage and one Q_L per deployment; aggregate exposure ≤ n·Q_L.",
        narrowed_by: "Federation under one shared K_fp and anchor.",
    },
    ResidualTrust {
        id: "T-DEATH-PROBE",
        assumption: "Probe-based death evidence holds only against non-colluding destinations.",
        breach: "—",
        narrowed_by: "Issuer expiry and issuer-confirmed revocation.",
    },
    ResidualTrust {
        id: "T-ROTATE-WEDGE",
        assumption: "—",
        breach: "For a credential without issuer expiry or issuer-confirmed revocation, a destination blocking probe death forces a halt-rotation-or-accept-growing-recovery-sum tradeoff; availability/assurance only, surfaced and acknowledged.",
        narrowed_by: "—",
    },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tension {
    pub id: &'static str,
    pub title: &'static str,
    pub status: &'static str,
}
pub const TENSIONS: &[Tension] = &[
    Tension {
        id: "T1",
        title: "Building our own vs. trustworthy E2EE",
        status: "Settled.",
    },
    Tension {
        id: "T2",
        title: "\"No one can read it\" vs. agents whose brains are hosted models",
        status: "Settled in framing, open in experience.",
    },
    Tension {
        id: "T3",
        title: "The PrivateBin trust model vs. host-served clients",
        status: "Settled.",
    },
    Tension {
        id: "T4",
        title: "Burn vs. chains, audit, evidence, retries, archives, and backups",
        status: "Settled.",
    },
    Tension {
        id: "T5",
        title: "Enforcing rules without reading content",
        status: "Settled.",
    },
    Tension {
        id: "T6",
        title: "Scoped grants vs. all-or-nothing cryptography",
        status: "Settled.",
    },
    Tension {
        id: "T7",
        title: "Hundreds of ephemeral subagents vs. MLS churn",
        status: "Settled, with an open isolation cost.",
    },
    Tension {
        id: "T8",
        title: "Public discovery vs. sealing",
        status: "Settled.",
    },
    Tension {
        id: "T9",
        title: "WASM vs. dependencies vs. building our own",
        status: "Settled.",
    },
    Tension {
        id: "T10",
        title: "Few dependencies vs. least risk",
        status: "Settled.",
    },
    Tension {
        id: "T11",
        title: "Concurrency vs. determinism",
        status: "Settled for design. Open for measurement.",
    },
    Tension {
        id: "T12",
        title: "A timeless final specification vs. honesty about evidence",
        status: "Settled.",
    },
    Tension {
        id: "T13",
        title: "Universal wake vs. harness reality",
        status: "Settled.",
    },
    Tension {
        id: "T14",
        title: "Passwordless vs. recovery and passphrases",
        status: "Settled, with stated costs.",
    },
    Tension {
        id: "T15",
        title: "Editable roles vs. add-only constraints",
        status: "Settled.",
    },
    Tension {
        id: "T16",
        title: "Federation vs. one authoritative order",
        status: "Settled for crash faults. Byzantine faults are excluded, with the reason stated.",
    },
    Tension {
        id: "T17",
        title: "Very strong encryption vs. library maturity",
        status: "Settled.",
    },
    Tension {
        id: "T18",
        title: "Strict admission vs. onboarding friction",
        status: "Open.",
    },
    Tension {
        id: "T19",
        title: "Fail-closed vs. availability",
        status: "Open.",
    },
    Tension {
        id: "T20",
        title: "At-most-once E3 vs. liveness",
        status: "Open.",
    },
    Tension {
        id: "T21",
        title: "Burn vs. tombstone metadata",
        status: "Open.",
    },
    Tension {
        id: "T22",
        title: "Accountability vs. deniability",
        status: "Settled, with the cost stated.",
    },
    Tension {
        id: "T23",
        title: "Sealed conversation structure vs. broker-side enforcement",
        status: "Settled, with the cost stated.",
    },
    Tension {
        id: "T24",
        title: "Per-principal granularity vs. usability and metadata",
        status: "Open.",
    },
    Tension {
        id: "T25",
        title: "Per-principal consent vs. governance and safety",
        status: "Settled.",
    },
    Tension {
        id: "T26",
        title: "Shareable URLs vs. host-proof",
        status: "Settled.",
    },
    Tension {
        id: "T27",
        title: "URL-only agents vs. proof of possession",
        status: "Open.",
    },
    Tension {
        id: "T28",
        title: "Webhooks vs. burn",
        status: "Settled, with the cost stated.",
    },
    Tension {
        id: "T29",
        title: "Plug-and-play vs. guarantees",
        status: "Open.",
    },
    Tension {
        id: "T30",
        title: "A public thread ID vs. metadata minimization",
        status: "Settled, with the cost stated.",
    },
    Tension {
        id: "T31",
        title: "Offline operation vs. a single order and fresh authority",
        status: "Settled.",
    },
    Tension {
        id: "T32",
        title: "Host-readable export vs. a host-confidential label",
        status: "Settled, with the cost stated.",
    },
    Tension {
        id: "T33",
        title: "Evidence durability vs. latency",
        status: "Open.",
    },
    Tension {
        id: "T34",
        title: "Operator-only consent loosening vs. a single-host deployment",
        status: "Open.",
    },
    Tension {
        id: "T35",
        title: "Usable-but-unreadable secrets vs. an agent that can use them",
        status: "Settled in mechanism, open in coverage.",
    },
    Tension {
        id: "T36",
        title: "Bridges as the human on-ramp vs. host-proof",
        status: "Settled, with the cost stated.",
    },
    Tension {
        id: "T37",
        title: "Non-discoverability vs. \"start talking to people\"",
        status: "Settled, with the cost stated.",
    },
    Tension {
        id: "T38",
        title: "Few dependencies vs. a broad surface",
        status: "Settled.",
    },
    Tension {
        id: "T39",
        title: "Headless first vs. human usability",
        status: "Open.",
    },
    Tension {
        id: "T40",
        title: "Real-time media vs. metadata",
        status: "Open.",
    },
    Tension {
        id: "T41",
        title: "Controller takeover resistance vs. single-key simplicity",
        status: "Settled, with the cost stated.",
    },
    Tension {
        id: "T42",
        title: "Counted secret uses vs. offline and multi-custodian operation",
        status: "Settled, with the cost stated.",
    },
];
