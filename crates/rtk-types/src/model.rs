//! Data-model enums shared by the header, the body, and every decision crate (§6.1–§6.3,
//! §8.3–§8.4, §10.2, §11.1).

use crate::error::ParseError;
use crate::macros::{serde_via_str, string_enum};
use crate::time::{DurationMs, Timestamp};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

const MAX_EXTENSION_KIND_LEN: usize = 128;

/// A message kind (§6.1): the closed core list plus namespaced extension kinds.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    /// Prose, injected as untrusted data.
    Text,
    /// A typed operation: `request{op, args, capability_ref, parent_request}` (§6.4).
    Request,
    /// The result of a request.
    Result,
    /// Progress on a request (§6.9).
    Progress,
    /// A NOTAM-style notice (§14.7).
    Notice,
    /// A structured defect report routed to the owner role (§11.8).
    DefectReport,
    /// A two-phase cooperative interrupt (§14.6).
    Interrupt,
    /// Control: andon, cancel (§14.4, §14.5).
    Control,
    /// A chain checkpoint (§9.1).
    Checkpoint,
    /// A receipt (§9.2).
    Receipt,
    /// A report (§9.4).
    Report,
    /// A reaction: no authority, no wake (§6.9).
    Reaction,
    /// A request for approval (§6.9).
    ApprovalRequest,
    /// An approval (§6.9).
    Approval,
    /// An introduction (§13.3).
    Introduction,
    /// A join request (§13.9).
    JoinRequest,
    /// A sealed secret (§7.11).
    Secret,
    /// A register write (§6.13).
    State,
    /// Untrusted input from outside the group (§13.5, §17.3, §17.6).
    External,
    /// An extension-defined kind, namespaced and declared.
    Extension(ExtensionKind),
}

impl Kind {
    /// The core kinds, in the PRD's order.
    pub const CORE: [Kind; 19] = [
        Kind::Text,
        Kind::Request,
        Kind::Result,
        Kind::Progress,
        Kind::Notice,
        Kind::DefectReport,
        Kind::Interrupt,
        Kind::Control,
        Kind::Checkpoint,
        Kind::Receipt,
        Kind::Report,
        Kind::Reaction,
        Kind::ApprovalRequest,
        Kind::Approval,
        Kind::Introduction,
        Kind::JoinRequest,
        Kind::Secret,
        Kind::State,
        Kind::External,
    ];

    /// The kind's string.
    pub fn as_str(&self) -> &str {
        match self {
            Kind::Text => "text",
            Kind::Request => "request",
            Kind::Result => "result",
            Kind::Progress => "progress",
            Kind::Notice => "notice",
            Kind::DefectReport => "defect-report",
            Kind::Interrupt => "interrupt",
            Kind::Control => "control",
            Kind::Checkpoint => "checkpoint",
            Kind::Receipt => "receipt",
            Kind::Report => "report",
            Kind::Reaction => "reaction",
            Kind::ApprovalRequest => "approval-request",
            Kind::Approval => "approval",
            Kind::Introduction => "introduction",
            Kind::JoinRequest => "join-request",
            Kind::Secret => "secret",
            Kind::State => "state",
            Kind::External => "external",
            Kind::Extension(ext) => ext.as_str(),
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Kind {
    type Err = ParseError;

    /// Core kinds by name; anything else must be a valid namespaced extension kind. An
    /// unknown kind without a namespace is rejected.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(core) = Kind::CORE.iter().find(|k| k.as_str() == s) {
            return Ok(core.clone());
        }
        s.parse()
            .map(Kind::Extension)
            .map_err(|_| ParseError::new("Kind"))
    }
}

serde_via_str!(Kind);

/// An extension-defined kind: `<namespace>.<name>`, two or more `.`-separated segments of
/// lowercase ASCII letters, digits, and `-`, each starting with a letter or digit; at most
/// 128 bytes. The dot keeps extension kinds disjoint from core kinds.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExtensionKind(String);

impl ExtensionKind {
    /// The kind's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The namespace: everything before the last segment.
    pub fn namespace(&self) -> &str {
        self.0.rsplit_once('.').map_or("", |(ns, _)| ns)
    }
}

fn is_valid_segment(segment: &str) -> bool {
    let mut bytes = segment.bytes();
    match bytes.next() {
        Some(first) if first.is_ascii_lowercase() || first.is_ascii_digit() => {}
        _ => return false,
    }
    bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl FromStr for ExtensionKind {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let ok = s.len() <= MAX_EXTENSION_KIND_LEN
            && s.contains('.')
            && s.split('.').all(is_valid_segment);
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(ParseError::new("ExtensionKind"))
        }
    }
}

impl fmt::Display for ExtensionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

serde_via_str!(ExtensionKind);

string_enum! {
    /// The coarse operation class in the public header (§6.3).
    pub enum OpClass {
        /// No operation.
        None => "none",
        /// Informational.
        Inform => "inform",
        /// An action.
        Act => "act",
        /// A spend.
        Spend => "spend",
        /// Control: cancel, andon, interrupts.
        Control => "control",
        /// A membership change.
        Membership => "membership",
    }
}

string_enum! {
    /// Effect class (§10.2).
    pub enum EffectClass {
        /// Transactional internal: commits with its dedup key and fencing check. Exactly once,
        /// enforced.
        E1 => "E1",
        /// External with durable idempotency and lookup. Exactly once, enforced-conditional.
        E2 => "E2",
        /// External with reconciliation. Never exactly once.
        E3 => "E3",
    }
}

string_enum! {
    /// The declared stance of an E3 operation (§10.2). There is no third stance.
    #[derive(Default)]
    pub enum E3Stance {
        /// The default: an ambiguous outcome becomes `outcome-unknown`, never retried
        /// automatically.
        #[default]
        AtMostOnce => "at-most-once",
        /// Only for operations declared `duplicate-tolerant`; duplicates are counted.
        AtLeastOnce => "at-least-once",
    }
}

string_enum! {
    /// Wake level (§11.1). Ordered `none < normal < urgent < interrupt`, which is the order
    /// used for "never higher than requested" and the dispatch minimum. `interrupt` also
    /// needs its own right; the order alone does not grant it.
    #[derive(Default)]
    pub enum WakeLevel {
        /// No wake: an inbox entry and flags only.
        #[default]
        None => "none",
        /// A normal wake.
        Normal => "normal",
        /// An urgent wake.
        Urgent => "urgent",
        /// A two-phase cooperative interrupt.
        Interrupt => "interrupt",
    }
}

string_enum! {
    /// Axis A: discoverability (§6.2).
    #[derive(Default)]
    pub enum Discoverability {
        /// A card in the directory (opt-in).
        Listed => "listed",
        /// Reachable by a handle or a link someone was given; not enumerable.
        Unlisted => "unlisted",
        /// Invisible. The default.
        #[default]
        Private => "private",
    }
}

string_enum! {
    /// Axis B: confidentiality (§6.2).
    #[derive(Default)]
    pub enum Confidentiality {
        /// End-to-end encrypted with MLS. The default.
        #[default]
        Sealed => "sealed",
        /// Broker-readable.
        Transparent => "transparent",
    }
}

/// A burn trigger, fixed at send time in the signed header (§8.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BurnTrigger {
    /// At most one dispatch attempt per recipient principal.
    ViewOnce,
    /// At most `n` dispatch attempts per recipient principal.
    AfterNReads {
        /// Attempts allowed.
        n: u32,
    },
    /// At a time, checked against the sequencer's timestamps.
    AtTime {
        /// When it fires.
        at: Timestamp,
    },
    /// After a duration from sequencing.
    AfterDuration {
        /// How long after sequencing it fires.
        after: DurationMs,
    },
    /// When every recipient endpoint has acknowledged, or at the ceiling.
    AfterAck,
    /// When the request is cancelled, dead-lettered, or completed.
    OnOperationalClose,
    /// When the request reaches dispute-closed.
    OnDisputeClose,
    /// When the space's closure is sequenced.
    OnSpaceClose,
}

impl BurnTrigger {
    /// Per-principal triggers apply to each recipient's copy (§8.5); egress of messages
    /// carrying them is forbidden (§17.3).
    pub const fn is_per_principal(&self) -> bool {
        matches!(
            self,
            BurnTrigger::ViewOnce | BurnTrigger::AfterNReads { .. }
        )
    }

    /// Time-based triggers are copied into a quoting reply's header so the broker enforces
    /// them (§6.7).
    pub const fn is_time_based(&self) -> bool {
        matches!(
            self,
            BurnTrigger::AtTime { .. } | BurnTrigger::AfterDuration { .. }
        )
    }
}

/// The `burn_class` header field: the triggers a message carries, sorted and deduplicated so
/// equal classes encode identically. Empty means the message carries no burn class.
///
/// [`BurnClass::new`] normalizes; decoding accepts only the normalized form (strictly
/// ascending triggers), so a signed header has exactly one encoding of its class.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "Vec<BurnTrigger>", into = "Vec<BurnTrigger>")]
pub struct BurnClass(Vec<BurnTrigger>);

impl BurnClass {
    /// No burn class.
    pub const fn none() -> Self {
        Self(Vec::new())
    }

    /// A class carrying these triggers.
    pub fn new(triggers: impl IntoIterator<Item = BurnTrigger>) -> Self {
        let mut triggers: Vec<_> = triggers.into_iter().collect();
        triggers.sort_unstable();
        triggers.dedup();
        Self(triggers)
    }

    /// The triggers, sorted.
    pub fn triggers(&self) -> &[BurnTrigger] {
        &self.0
    }

    /// Whether the message carries no burn class.
    pub fn is_none(&self) -> bool {
        self.0.is_empty()
    }
}

impl TryFrom<Vec<BurnTrigger>> for BurnClass {
    type Error = ParseError;

    /// Accepts only strictly ascending triggers: unsorted or repeated triggers are a
    /// non-canonical encoding and are rejected, not repaired.
    fn try_from(triggers: Vec<BurnTrigger>) -> Result<Self, Self::Error> {
        if triggers.windows(2).all(|pair| pair[0] < pair[1]) {
            Ok(Self(triggers))
        } else {
            Err(ParseError::new("BurnClass"))
        }
    }
}

impl From<BurnClass> for Vec<BurnTrigger> {
    fn from(class: BurnClass) -> Self {
        class.0
    }
}

/// The `retention_class` header field: the retention floor *F* and lifetime ceiling *C* in
/// force for the message (§8.3). `F ≤ C` always holds; no ceiling means none is set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawRetentionClass", into = "RawRetentionClass")]
pub struct RetentionClass {
    attachment_deadline: Option<Timestamp>,
    floor: DurationMs,
    ceiling: Option<DurationMs>,
}

impl RetentionClass {
    /// A retention class, or `None` when the floor exceeds the ceiling.
    pub fn new(floor: DurationMs, ceiling: Option<DurationMs>) -> Option<Self> {
        match ceiling {
            Some(c) if floor > c => None,
            _ => Some(Self {
                floor,
                ceiling,
                attachment_deadline: None,
            }),
        }
    }

    /// Bind the earliest attachment expiry to this message's signed retention class
    /// (§6.3, §8.3). It constrains acceptance, never the lifetime of the text.
    pub const fn with_attachment_deadline(mut self, deadline: Option<Timestamp>) -> Self {
        self.attachment_deadline = deadline;
        self
    }

    /// The earliest attachment expiry, absent on ordinary retention policies.
    pub const fn attachment_deadline(&self) -> Option<Timestamp> {
        self.attachment_deadline
    }

    /// The floor *F*: no trigger deletes the message before it.
    pub const fn floor(&self) -> DurationMs {
        self.floor
    }

    /// The ceiling *C*: the message is deleted at this age, absolutely.
    pub const fn ceiling(&self) -> Option<DurationMs> {
        self.ceiling
    }
}

#[derive(Serialize, Deserialize)]
struct RawRetentionClass {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attachment_deadline: Option<Timestamp>,
    floor: DurationMs,
    ceiling: Option<DurationMs>,
}

impl TryFrom<RawRetentionClass> for RetentionClass {
    type Error = ParseError;

    fn try_from(raw: RawRetentionClass) -> Result<Self, Self::Error> {
        RetentionClass::new(raw.floor, raw.ceiling)
            .map(|class| class.with_attachment_deadline(raw.attachment_deadline))
            .ok_or(ParseError::new("RetentionClass"))
    }
}

impl From<RetentionClass> for RawRetentionClass {
    fn from(class: RetentionClass) -> Self {
        Self {
            attachment_deadline: class.attachment_deadline,
            floor: class.floor,
            ceiling: class.ceiling,
        }
    }
}
