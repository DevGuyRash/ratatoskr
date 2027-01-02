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
        residual: "Sees every object it reads for its delegates and every secret value its custodian holds for them. Independent of the host only if it declares an operator and infrastructure that the host does not operate (§3.4 path 4).",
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

/// §18.5. This applies equally to an embedded sequencer.
pub const SEQUENCER_ASSURANCE: &str = "Sequencer equivocation (verified). A sequencer can give members conflicting orders. Members detect the conflict only when they compare their records. Until then it can go undetected.";

/// §7.4: what renewed and deleted keys protect, and what they do not.
pub const KEY_RENEWAL: &str = "Every device renews its keys here about once a week. That shuts out somebody who copied its keys and has lost access to it, and nobody who is still in it. An old message can't be opened with a device taken later once every device that received it has deleted its key. Secrets handed over here stay openable until they are revoked or their custodian's key changes.";

pub(crate) const FILE_VISIBILITY: [&str; 2] = [
    "Brokers and couriers see file presence. Only the designated sequencer sees the ordered references, reuse and each deadline on submission, even on submissions it opens and refuses. It can link files to senders, threads, audiences and other uses without a download. A successor, operators with replica access and anyone with readable backups can learn the associations.",
    "Storage and transfer operators see ciphertext references, sizes, chunk counts, timing and any space, device, card purpose or deadline on their path. This includes proxies that terminate a transfer. Timing and size can suggest associations. A download does not establish a read.",
];

pub const HOST_VISIBLE_METADATA: &[&str] = &[
    "The space ID.",
    "The sending principal and device (every submission is authenticated; no sender privacy from the host, §12.8).",
    "Recipients and timestamps, the thread ID, each message's audience and wake targets. Audience expansions and subscription changes are visible as such.",
    "Sizes, padded to the space's size buckets.",
    FILE_VISIBILITY[0],
    FILE_VISIBILITY[1],
    "The message kind and operation class, including that a message carries a sealed secret (kind: secret) or a register write (kind: state), including the reservation writes of a sequenced secret budget (§7.11).",
    "Request IDs and their ancestry, claimed state transitions and their generations, and hop counts.",
    "The requested wake level and the level the broker granted.",
    "Membership changes, the policy generation, budget claims, the burn and retention class, and franking commitments. That a space has exactly two principals (the look of a direct space, §6.11), and the shape of a bridged pair space (§6.11).",
    "The broker policy includes membership locks, visibility, confidentiality, join mode, any published directory card and admission key, pending listing status, the hop limit and whether webhooks are allowed. It names broker roles, their rights, assignments, defaults and per-right expiry times. Monetary budget slices have identifiers, ceilings and concurrency limits. The broker also knows the retention policy it enforces.",
    "Attempt-journal metadata: attempt IDs, claim generations, effect classes, executor devices, timestamps, coarse attempt status. Not arguments and not outcome details (§10.3). Includes attempts of secret uses that are E2 or E3 effects, never the value, the secret's name, its use policy, or its destination (§7.11).",
    "Authority-journal metadata: that an authority event of a given class (revocation, role change, controller-set change, bridge detachment) was committed for a scope, and when (§19).",
    "The authority journal permanently keeps the first signed deletion claim per recipient device and message, including its observation time and the sending device (§9.2).",
    "The authenticated sender identifies a grant issuance or a declassified projection on the accepted message. The audit records its device, message reference and time, the first publication of each device and the principal and time of a recorded recovery. The signal exposes no grantee, rights, source selection or content (§9.3).",
    "Burn notices: sequence number, header digest, trigger class of every burned message (§8.5).",
    "Link records and every fetch or redemption of a link (time, IP address, user agent), and the registry of broker-emitted webhooks including their sink URLs.",
    "Join requests to Listed and Unlisted spaces: who asked to join which space, and when (§13.9).",
    "For calls: which devices are connected to the media forwarder, packet timing and sizes, and, where a space enables visible mode, speaking activity and video stream sizes and times (§6.14).",
    "Any consent rule a principal chose to have the broker enforce (§12.9).",
    "Connection IP addresses and session timing, except for unauthenticated reads made through an oblivious relay (§5).",
    "Push providers (APNs, FCM), where a device uses one: which broker sent a ping to that device, and when. A ping carries nothing else (§11.4).",
];

pub const HOST_INVISIBLE: &[&str] = &[
    "Message bodies, operation arguments, attachment contents, keys, names and media types, thread titles, reply references, and mentions.",
    "Sealed locator targets, register names and values, secret values, secret use policies and secret use budgets.",
    "Call media, consent manifests except for the broker-enforced subset, and member egress declarations.",
    "Egress webhook and notify payloads, sealed outcome details, and the private fields inside encrypted envelopes.",
];

pub const HOST_CAPABILITIES: &[&str] = &[
    "Withhold or delay delivery, refuse service, reorder before sequencing, and equivocate between members.",
    "Generate network traffic, content-free push pings, and forged ping webhooks.",
    "Correlate metadata over time, serve malicious code to host-trusting sessions, and read content through a plaintext path it controls.",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SecretApplicability {
    All,
    Mediated,
    Veiled,
    TwinGated,
    PassThrough,
}
impl SecretApplicability {
    /// Select catalog entries using the handle's configured use classes, supplied by its owner.
    pub fn applies_to(self, classes: &[rtk_types::UseClass]) -> bool {
        use rtk_types::{MraClass, UseClass};
        match self {
            Self::All => true,
            Self::Mediated => classes
                .iter()
                .any(|class| matches!(class, UseClass::Mediated(_))),
            Self::Veiled => classes.contains(&UseClass::Veiled),
            Self::TwinGated => classes.contains(&UseClass::Mediated(MraClass::Mra2)),
            Self::PassThrough => classes.contains(&UseClass::Mediated(MraClass::Mra4)),
        }
    }
}

/// The catalog's mode-specific limits plus its common limits, for `explain secret`.
pub fn secret_limits_for(
    classes: &[rtk_types::UseClass],
) -> impl Iterator<Item = &'static SecretLimit> + '_ {
    SECRET_LIMITS
        .iter()
        .filter(|limit| limit.applicability.applies_to(classes))
}

/// Named assumptions, breach consequences and mitigations remain separate fields.
pub fn secret_residuals_for(
    classes: &[rtk_types::UseClass],
) -> impl Iterator<Item = &'static ResidualTrust> + '_ {
    SECRET_RESIDUALS
        .iter()
        .filter(|residual| residual.applicability().applies_to(classes))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretLimit {
    pub id: &'static str,
    pub applicability: SecretApplicability,
    pub text: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ExposureKind {
    SealedLink,
    GatewayLink,
    UnapprovedJoinLink,
    PingWebhook,
    EgressWebhook,
    HostIngest,
    HostEnlistment,
    MirrorBridge,
    RelaySealedBridge,
    BridgedPair,
    Notify,
    GatewayCustodian,
    ContainedUse,
    SecretCarry,
    CallRecording,
    UserBackup,
    CallForwarding,
    OpaqueBackup,
    JoinRequest,
    Shortener,
    TransparentCrossPost,
    ThreadHeader,
    AudienceAndBurnMetadata,
    BrokerConsent,
    GatewayDelegate,
    Projection,
    Archive,
    Report,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ExposureRelation {
    Path2,
    Path4,
    Metadata,
    DeclaredRecipient,
    Transparent,
    GatewayOperator,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ExposureDefault {
    Off,
    NeedsApproval,
    NeedsDeclassify,
    Declared,
    Always,
    NoneAttached,
    OpenSealed,
    CreatorAcknowledgment,
    HiddenByDefault,
    ListedAndUnlisted,
    SelfRegistered,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExposurePathDef {
    pub kind: ExposureKind,
    pub feature: &'static str,
    pub exposed: &'static str,
    pub recipients: &'static str,
    pub relation: ExposureRelation,
    pub default: ExposureDefault,
}
pub const EXPOSURE_PATHS: &[ExposurePathDef] = &[
    ExposurePathDef {
        kind: ExposureKind::CallRecording,
        feature: "Call recording (§7.10)",
        exposed: "The recorded media",
        recipients: "The recording recipient and its declared services",
        relation: ExposureRelation::DeclaredRecipient,
        default: ExposureDefault::Off,
    },
    ExposurePathDef {
        kind: ExposureKind::UserBackup,
        feature: "User-opted-in endpoint backup (§7.9, §7.10)",
        exposed: "The opted-in backup contents, encrypted under the user's backup key",
        recipients: "Holders of the user's backup key; the storage provider holds ciphertext",
        relation: ExposureRelation::DeclaredRecipient,
        default: ExposureDefault::Off,
    },
    ExposurePathDef {
        kind: ExposureKind::SealedLink,
        feature: "Sealed link, L1 or L2 (§13.5), including pastes (§13.10)",
        exposed: "One snapshot or drop box, as an age box",
        recipients: "Holders of the link key (and passphrase). The host sees ciphertext and fetch metadata. Host-proof only on a native opening path (§13.4).",
        relation: ExposureRelation::DeclaredRecipient,
        default: ExposureDefault::NeedsDeclassify,
    },
    ExposurePathDef {
        kind: ExposureKind::GatewayLink,
        feature: "Gateway link, L3",
        exposed: "One object, as plaintext",
        recipients: "The gateway operator, its credential holders, and every service the reading agent uses to fetch or process the response",
        relation: ExposureRelation::Path4,
        default: ExposureDefault::Declared,
    },
    ExposurePathDef {
        kind: ExposureKind::UnapprovedJoinLink,
        feature: "Join link without approve-on-redeem",
        exposed: "Admission",
        recipients: "Anyone who obtains the URL",
        relation: ExposureRelation::Path2,
        default: ExposureDefault::OpenSealed,
    },
    ExposurePathDef {
        kind: ExposureKind::PingWebhook,
        feature: "Ping webhook (§17.3)",
        exposed: "Event metadata",
        recipients: "The sink",
        relation: ExposureRelation::Metadata,
        default: ExposureDefault::Off,
    },
    ExposurePathDef {
        kind: ExposureKind::EgressWebhook,
        feature: "Egress webhook (§17.3)",
        exposed: "Plaintext of selected messages",
        recipients: "The sink",
        relation: ExposureRelation::Path4,
        default: ExposureDefault::NeedsApproval,
    },
    ExposurePathDef {
        kind: ExposureKind::HostEnlistment,
        feature: "Enlisting a host-operated service (§3.5)",
        exposed: "Access to the declared service scope, without proof of any particular transfer",
        recipients: "The host-operated service",
        relation: ExposureRelation::Path4,
        default: ExposureDefault::Off,
    },
    ExposurePathDef {
        kind: ExposureKind::HostIngest,
        feature: "Host-terminated ingest, I-2 (§17.3)",
        exposed: "Inbound external payloads",
        recipients: "The host",
        relation: ExposureRelation::Path4,
        default: ExposureDefault::Off,
    },
    ExposurePathDef {
        kind: ExposureKind::MirrorBridge,
        feature: "Mirror bridge (§17.6)",
        exposed: "Plaintext of bridged threads, with attachments",
        recipients: "The bridge operator and the platform: a chat workspace, mail providers, a forge, a carrier",
        relation: ExposureRelation::Path4,
        default: ExposureDefault::NeedsApproval,
    },
    ExposurePathDef {
        kind: ExposureKind::RelaySealedBridge,
        feature: "Relay-sealed bridge (§17.6)",
        exposed: "Plaintext to the bridge operator; OpenPGP or S/MIME ciphertext to mail providers, together with the unprotected fields listed in §17.6 (addresses, dates, sizes, message and threading IDs, MIME outer structure, transport path and timing)",
        recipients: "The bridge operator; providers see the listed fields",
        relation: ExposureRelation::GatewayOperator,
        default: ExposureDefault::NeedsApproval,
    },
    ExposurePathDef {
        kind: ExposureKind::BridgedPair,
        feature: "Bridged pair space (§6.11, §17.6)",
        exposed: "Everything in that space",
        recipients: "The bridge operator and its platform",
        relation: ExposureRelation::Path4,
        default: ExposureDefault::OpenSealed,
    },
    ExposurePathDef {
        kind: ExposureKind::Notify,
        feature: "Notify registration (§17.6)",
        exposed: "The fixed notice schema: an event type, a recipient-chosen alias, a bucketed count, a locator, timing, and, only on opt-in, mention and reply events and a recipient-chosen sender alias",
        recipients: "The platform",
        relation: ExposureRelation::Metadata,
        default: ExposureDefault::SelfRegistered,
    },
    ExposurePathDef {
        kind: ExposureKind::GatewayCustodian,
        feature: "Secret custodian at a gateway (§7.11)",
        exposed: "Secret values used for gateway delegates",
        recipients: "The gateway operator",
        relation: ExposureRelation::Path4,
        default: ExposureDefault::Declared,
    },
    ExposurePathDef {
        kind: ExposureKind::SecretCarry,
        feature: "Carrying a sealed gift across spaces (§7.11)",
        exposed: "The original space ID and log position, maker and device, recipient devices, handle, policy, deadline and sealed envelopes. Signed updates show when the maker checked this gift, replacement, revocation or deletion. No other gifts or roster are included.",
        recipients: "The delivery group sees the sealed gift. Only named custodians can open it. Status updates address the named recipients.",
        relation: ExposureRelation::DeclaredRecipient,
        default: ExposureDefault::CreatorAcknowledgment,
    },
    ExposurePathDef {
        kind: ExposureKind::ContainedUse,
        feature: "Contained secret use (§7.11)",
        exposed: "The secret's value",
        recipients: "The pinned destination or launched process, and through it any agent that holds the use right and tries to extract it",
        relation: ExposureRelation::DeclaredRecipient,
        default: ExposureDefault::CreatorAcknowledgment,
    },
    ExposurePathDef {
        kind: ExposureKind::CallForwarding,
        feature: "Call media forwarding (§6.14)",
        exposed: "Connections, timing, sizes, and optionally speaking activity",
        recipients: "The forwarder's operator",
        relation: ExposureRelation::Metadata,
        default: ExposureDefault::HiddenByDefault,
    },
    ExposurePathDef {
        kind: ExposureKind::OpaqueBackup,
        feature: "Passphrase backup retrieval through OPAQUE (§4.11)",
        exposed: "The ability to test passphrase guesses offline against the stored record",
        recipients: "The OPAQUE server's operator",
        relation: ExposureRelation::Path4,
        default: ExposureDefault::Off,
    },
    ExposurePathDef {
        kind: ExposureKind::JoinRequest,
        feature: "Join requests (§13.9)",
        exposed: "Who asked to join which space, and when",
        recipients: "The host",
        relation: ExposureRelation::Metadata,
        default: ExposureDefault::ListedAndUnlisted,
    },
    ExposurePathDef {
        kind: ExposureKind::Shortener,
        feature: "Shortener (§13.7)",
        exposed: "That a link exists, and every click",
        recipients: "The shortener operator",
        relation: ExposureRelation::Metadata,
        default: ExposureDefault::NoneAttached,
    },
    ExposurePathDef {
        kind: ExposureKind::TransparentCrossPost,
        feature: "Cross-post into a transparent space (§6.6)",
        exposed: "The cross-posted message",
        recipients: "The host and the transparent space's readers",
        relation: ExposureRelation::Transparent,
        default: ExposureDefault::NeedsDeclassify,
    },
    ExposurePathDef {
        kind: ExposureKind::ThreadHeader,
        feature: "Thread ID in the header (§6.3)",
        exposed: "Which messages belong together, and per-thread activity",
        recipients: "The host",
        relation: ExposureRelation::Metadata,
        default: ExposureDefault::Always,
    },
    ExposurePathDef {
        kind: ExposureKind::AudienceAndBurnMetadata,
        feature: "Audience expansion, subscription changes, burn notices (§6.8, §8.5)",
        exposed: "Who was added to a delivery, and which messages burned",
        recipients: "The host",
        relation: ExposureRelation::Metadata,
        default: ExposureDefault::Always,
    },
    ExposurePathDef {
        kind: ExposureKind::BrokerConsent,
        feature: "Broker-enforced consent rule (§12.9)",
        exposed: "Whom the principal blocks, allows, or limits",
        recipients: "The host",
        relation: ExposureRelation::Metadata,
        default: ExposureDefault::Off,
    },
    ExposurePathDef {
        kind: ExposureKind::GatewayDelegate,
        feature: "Gateway delegate (§17.4)",
        exposed: "Everything the gateway reads for its delegates",
        recipients: "The gateway operator and the delegate's own fetch and model services",
        relation: ExposureRelation::Path4,
        default: ExposureDefault::Declared,
    },
    ExposurePathDef {
        kind: ExposureKind::Projection,
        feature: "Projection (§7.10)",
        exposed: "A plaintext projection of selected objects",
        recipients: "The projection recipient and its services",
        relation: ExposureRelation::Path4,
        default: ExposureDefault::Declared,
    },
    ExposurePathDef {
        kind: ExposureKind::Archive,
        feature: "Archive (§7.10)",
        exposed: "A plaintext archive copy of selected objects",
        recipients: "The archive operator",
        relation: ExposureRelation::Path4,
        default: ExposureDefault::Declared,
    },
    ExposurePathDef {
        kind: ExposureKind::Report,
        feature: "Report (§7.10)",
        exposed: "A report containing the selected object or details",
        recipients: "The named moderator or report recipient",
        relation: ExposureRelation::Path4,
        default: ExposureDefault::NeedsApproval,
    },
];

/// All ledger paths are closed enums; string subtypes are checked before construction.
pub fn path_for(path: &DisclosurePath) -> Result<&'static ExposurePathDef, Error> {
    let kind = match path {
        DisclosurePath::Link(rtk_types::LinkLevel::L3) => ExposureKind::GatewayLink,
        DisclosurePath::Link(_) => ExposureKind::SealedLink,
        DisclosurePath::Webhook => ExposureKind::EgressWebhook,
        DisclosurePath::HostIngest => ExposureKind::HostIngest,
        DisclosurePath::HostEnlistment(_) => ExposureKind::HostEnlistment,
        DisclosurePath::Bridge(mode) => match mode.as_str() {
            "mirror" => ExposureKind::MirrorBridge,
            "relay-sealed" => ExposureKind::RelaySealedBridge,
            "notify" => ExposureKind::Notify,
            _ => return Err(Error::invalid("unregistered bridge mode")),
        },
        DisclosurePath::Notify(event)
            if [
                "new-message",
                "new-member",
                "request",
                "decision-pending",
                "digest",
                "mention",
                "reply",
            ]
            .contains(&event.as_str()) =>
        {
            ExposureKind::Notify
        }
        DisclosurePath::Notify(_) => return Err(Error::invalid("unregistered notify event")),
        DisclosurePath::Projection => ExposureKind::Projection,
        DisclosurePath::Archive => ExposureKind::Archive,
        DisclosurePath::Snapshot => ExposureKind::SealedLink,
        DisclosurePath::Report | DisclosurePath::ReportPreserve => ExposureKind::Report,
        DisclosurePath::GatewayRead => ExposureKind::GatewayLink,
        DisclosurePath::CallRecording => ExposureKind::CallRecording,
        DisclosurePath::SecretCarry => ExposureKind::SecretCarry,
        DisclosurePath::CallForwarding(_) => ExposureKind::CallForwarding,
        DisclosurePath::Backup => ExposureKind::UserBackup,
    };
    EXPOSURE_PATHS
        .iter()
        .find(|entry| entry.kind == kind)
        .ok_or_else(|| Error::invalid("exposure path is not registered"))
}

pub const SECRET_LIMITS: &[SecretLimit] = &[
    SecretLimit {
        id: "L1",
        applicability: SecretApplicability::Mediated,
        text: "A destination receiving a bare bearer credential holds independently exercisable authority until issuer-side expiry or revocation; local budgets never bind the destination. Sender-constrained credentials are required where issuers support them. For a bearer or symmetric credential, the destination holds the value and can disclose it (MRA-5).",
    },
    SecretLimit {
        id: "L2",
        applicability: SecretApplicability::Veiled,
        text: "The ledger bounds disclosure; it does not make it zero. At most Q_L bits per lineage through charged channels. The ≤ Q_L bound covers veiled output, C1, C3, C4, declared predicates, and charged mode; mediated responses carry their own per-class guarantees.",
    },
    SecretLimit {
        id: "L3",
        applicability: SecretApplicability::All,
        text: "At-most-once external effect is impossible against a replaying network and hostile sink; the design guarantees at-most-once creation and at-most-once effect with an honest redemption endpoint.",
    },
    SecretLimit {
        id: "L4",
        applicability: SecretApplicability::TwinGated,
        text: "Review (ORP) is fallible. Twin gating detects a misclassified bearer read at release. Nothing in-band detects a misclassified bearer write, a twinless read, or a destination side effect (T-DNR, T-ORP-CHANNEL).",
    },
    SecretLimit {
        id: "L5",
        applicability: SecretApplicability::PassThrough,
        text: "Pass-through uses are reveal-equivalent (MRA-4).",
    },
    SecretLimit {
        id: "L6",
        applicability: SecretApplicability::All,
        text: "A compromised custodian boundary, or an SC-3 deployment, exposes every value it holds.",
    },
    SecretLimit {
        id: "L7",
        applicability: SecretApplicability::All,
        text: "Creation by import exposes the value to the importing path before sealing.",
    },
    SecretLimit {
        id: "L8",
        applicability: SecretApplicability::All,
        text: "Any use right is the credential's authority within the allowed operations. An injected agent can exercise that authority for the attacker — through the gate, budgeted, audited, and revocable, but not beyond it.",
    },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResidualTrust {
    pub id: &'static str,
    pub assumption: &'static str,
    pub breach: &'static str,
    pub narrowed_by: &'static str,
}
impl ResidualTrust {
    pub fn applicability(&self) -> SecretApplicability {
        match self.id {
            id if id.starts_with("T-TWIN") || id.starts_with("T-PROJ") || id == "T-ROLE-SIGNAL" => {
                SecretApplicability::TwinGated
            }
            id if id.starts_with("T-DNR") || id.starts_with("T-ORP") => {
                SecretApplicability::Mediated
            }
            _ => SecretApplicability::All,
        }
    }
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

/// PRD §12.5, shown alongside the rights and handles of a gateway delegate.
pub const GATEWAY_ISOLATION: &str = "The gateway enforces scope through process and network isolation. Gateway compromise exposes everything it read for every delegate and every secret its custodian held for them. Anyone with a bearer credential can act as that delegate.";

/// §7.11. A space describes all use classes. A particular handle describes
/// only the limits that apply to the uses its policy allows.
pub fn secret_disclosures(classes: Option<&[rtk_types::UseClass]>) -> String {
    let mut lines = Vec::new();
    for limit in SECRET_LIMITS {
        if classes.is_none_or(|c| limit.applicability.applies_to(c)) {
            lines.push(format!(
                "{} ({:?}) {}",
                limit.id, limit.applicability, limit.text
            ));
        }
    }
    for trust in SECRET_RESIDUALS {
        if classes.is_none_or(|c| trust.applicability().applies_to(c)) {
            lines.push(format!(
                "{} ({:?}) {} {} {}",
                trust.id,
                trust.applicability(),
                trust.assumption,
                trust.breach,
                trust.narrowed_by
            ));
        }
    }
    lines.join("\n")
}
