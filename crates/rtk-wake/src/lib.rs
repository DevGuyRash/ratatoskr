//! Deterministic wake and dispatch decisions for PRD §11 and the wake portions of §6.8.
//!
//! This crate is deliberately sans-I/O. A broker supplies the sender's effective role
//! rights and records the returned grant in its separately authenticated delivery
//! annotation. An endpoint supplies its verified role proof, consent and local policy, and
//! runs [`dispatch_wake`] before it gives a message to an agent. File writes, push delivery,
//! signature verification and process activation belong to the adapters and services that
//! call these decisions.
//!
//! The public surface is grouped around the requirements it protects:
//! [`WakeRequest`] carries the sender's requested mode; [`grant_wake`] computes a broker
//! grant; [`minimum_dispatch_level`] and [`dispatch_wake`] enforce the endpoint's four-way
//! minimum; [`WakeBudgetLedger`], [`WakeCoalescer`], [`PingLimiter`] and
//! [`ActivationLimiter`] keep wake work bounded; [`resolve_role_wake`] implements anycast and
//! multicast; [`QuorumWake`] and [`WakeCycleDetector`] implement the §6.6 derived patterns;
//! and [`notification_level`] keeps Delivered, Flag and Wake costs distinct.
#![forbid(unsafe_code)]

use rtk_types::{
    DurationMs, Generation, HasOutcome, HeaderDigest, Outcome, PrincipalId, Seq, Timestamp,
    WakeLevel, WakeReason,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry};
use std::fmt;

/// An error from a wake decision. It contains no input text, so hostile values cannot make
/// diagnostics unbounded or disclose message content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WakeError {
    /// A signed header has no targets for a non-`none` wake, or has a target outside audience.
    InvalidHeader,
    /// A role or target right is missing.
    NoRight,
    /// A recipient policy denied the wake entirely.
    RecipientPolicy,
    /// A group mention was sent without `mention:all`.
    MentionRightRequired,
    /// A requested multicast has no `wake:multicast` right.
    MulticastRightRequired,
    /// A role had no eligible claimant.
    NoWillingExecutor,
    /// A configured or active limit is exhausted.
    RateLimited,
    /// A bounded queue or activation slot is full.
    Overloaded,
    /// A message was not validated before a dispatch decision was requested.
    Unvalidated,
    /// The sender was not admitted at the message epoch.
    NotAdmitted,
    /// A hop count is inconsistent with its parent or exceeds the configured limit.
    InvalidAncestry,
    /// A quorum declaration is not k-of-n.
    InvalidQuorum,
    /// The automatic-reply depth cap requires controller attention.
    ReplyDepthLimit,
    /// A fingerprint or report field exceeded its bounded input size.
    InputTooLarge,
}

impl fmt::Display for WakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidHeader => "invalid wake header",
            Self::NoRight => "wake right denied",
            Self::RecipientPolicy => "wake denied by recipient policy",
            Self::MentionRightRequired => "mention:all right required",
            Self::MulticastRightRequired => "wake:multicast right required",
            Self::NoWillingExecutor => "no willing executor",
            Self::RateLimited => "wake rate limited",
            Self::Overloaded => "wake activation overloaded",
            Self::Unvalidated => "message was not validated",
            Self::NotAdmitted => "sender was not admitted",
            Self::InvalidAncestry => "invalid wake ancestry",
            Self::InvalidQuorum => "invalid quorum wake",
            Self::ReplyDepthLimit => "automatic reply requires controller attention",
            Self::InputTooLarge => "wake input is too large",
        })
    }
}

impl std::error::Error for WakeError {}

impl HasOutcome for WakeError {
    fn outcome(&self) -> Outcome {
        match self {
            Self::NoRight | Self::MulticastRightRequired => Outcome::WakeDenied {
                reason: Some(WakeReason::NoRight),
            },
            Self::RecipientPolicy => Outcome::WakeDenied {
                reason: Some(WakeReason::RecipientPolicy),
            },
            Self::RateLimited => Outcome::WakeDowngraded {
                reason: Some(WakeReason::RateLimit),
            },
            Self::Overloaded => Outcome::Overloaded,
            Self::NoWillingExecutor => Outcome::NoWillingExecutor,
            Self::MentionRightRequired => Outcome::PolicyDenied,
            Self::InvalidHeader => Outcome::HeaderMismatch,
            Self::Unvalidated => Outcome::SignatureInvalid,
            Self::NotAdmitted => Outcome::NotAdmitted,
            Self::InvalidAncestry | Self::ReplyDepthLimit => Outcome::PolicyDenied,
            Self::InvalidQuorum | Self::InputTooLarge => Outcome::Malformed,
        }
    }
}

/// The sender-signed wake fields in a message header. The broker must not mutate this value;
/// its grant is returned separately in [`WakeGrant`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WakeRequest {
    /// The level the sender asks for.
    wake_requested: WakeLevel,
    /// Principals in the header's audience that the sender asks to wake.
    wake_targets: BTreeSet<PrincipalId>,
}

impl<'de> Deserialize<'de> for WakeRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawWakeRequest {
            wake_requested: WakeLevel,
            wake_targets: BTreeSet<PrincipalId>,
        }
        let raw = RawWakeRequest::deserialize(deserializer)?;
        Self::new(raw.wake_requested, raw.wake_targets).map_err(serde::de::Error::custom)
    }
}

impl WakeRequest {
    /// Builds a request and rejects invalid shapes and oversized explicit fan-out.
    pub fn new(
        wake_requested: WakeLevel,
        targets: impl IntoIterator<Item = PrincipalId>,
    ) -> Result<Self, WakeError> {
        Self::new_with_max_targets(wake_requested, targets, 256)
    }

    /// Builds a request with an explicit maximum wake target count.
    pub fn new_with_max_targets(
        wake_requested: WakeLevel,
        targets: impl IntoIterator<Item = PrincipalId>,
        max_wake_targets: usize,
    ) -> Result<Self, WakeError> {
        let wake_targets: BTreeSet<_> = targets.into_iter().collect();
        if wake_targets.len() > max_wake_targets {
            return Err(WakeError::InputTooLarge);
        }
        if (wake_requested == WakeLevel::None) != wake_targets.is_empty() {
            return Err(WakeError::InvalidHeader);
        }
        Ok(Self {
            wake_requested,
            wake_targets,
        })
    }

    /// The no-wake mode.
    pub fn none() -> Self {
        Self {
            wake_requested: WakeLevel::None,
            wake_targets: BTreeSet::new(),
        }
    }

    /// The requested wake level.
    pub const fn wake_requested(&self) -> WakeLevel {
        self.wake_requested
    }

    /// The signed wake target set.
    pub fn wake_targets(&self) -> &BTreeSet<PrincipalId> {
        &self.wake_targets
    }

    /// Checks the header invariant that every wake target is in the public audience.
    pub fn validate_audience(&self, audience: &BTreeSet<PrincipalId>) -> Result<(), WakeError> {
        if self.wake_targets.is_subset(audience) {
            Ok(())
        } else {
            Err(WakeError::InvalidHeader)
        }
    }

    fn targets(&self, recipient: PrincipalId) -> bool {
        self.wake_targets.contains(&recipient)
    }
}

/// The set of principals a role proof permits a sender to wake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WakeTargetScope {
    /// The role may wake any principal in the message audience.
    Any,
    /// The role may wake only these principals.
    AllowList(BTreeSet<PrincipalId>),
}

impl Default for WakeTargetScope {
    fn default() -> Self {
        Self::AllowList(BTreeSet::new())
    }
}

impl WakeTargetScope {
    fn allows(&self, target: PrincipalId) -> bool {
        match self {
            Self::Any => true,
            Self::AllowList(allowed) => allowed.contains(&target),
        }
    }
}

/// Effective role-derived wake rights. The caller computes this from roles and passes it to
/// both the broker and endpoint; this crate never interprets role or capability tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeRights {
    /// The highest ordinary wake level the role can authorize.
    pub ceiling: WakeLevel,
    /// `interrupt` is a separate right even though it is ordered above `urgent`.
    pub interrupt: bool,
    /// Whether the sender may wake every member of a role.
    pub multicast: bool,
    /// The principals this proof covers.
    pub targets: WakeTargetScope,
    /// First sequence at which this proof is valid, inclusive.
    pub valid_from: Option<Seq>,
    /// Last sequence at which this proof is valid, inclusive.
    pub valid_until: Option<Seq>,
}

impl WakeRights {
    /// No wake rights.
    pub fn none() -> Self {
        Self {
            ceiling: WakeLevel::None,
            interrupt: false,
            multicast: false,
            targets: WakeTargetScope::default(),
            valid_from: None,
            valid_until: None,
        }
    }

    /// Whether this proof is valid for a sequenced message.
    pub fn is_effective_for(&self, message_seq: Option<Seq>) -> bool {
        match message_seq {
            Some(message) => {
                self.valid_from.is_none_or(|from| message >= from)
                    && self.valid_until.is_none_or(|until| message <= until)
            }
            None => self.valid_from.is_none() && self.valid_until.is_none(),
        }
    }

    /// The maximum level this proof authorizes for `requested` and `target`.
    pub fn authorized_level(&self, requested: WakeLevel, target: PrincipalId) -> WakeLevel {
        if requested == WakeLevel::None || !self.targets.allows(target) {
            return WakeLevel::None;
        }
        let ordinary_ceiling = self.ceiling.min(WakeLevel::Urgent);
        let ceiling = if requested == WakeLevel::Interrupt && self.interrupt {
            WakeLevel::Interrupt
        } else {
            ordinary_ceiling
        };
        requested.min(ceiling)
    }
}

/// The grant returned to a broker for one recipient. The annotation and sender receipt use
/// this value separately, so a grant can never overwrite [`WakeRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeGrant {
    /// The requested level.
    pub requested: WakeLevel,
    /// The level put in the broker annotation.
    pub granted: WakeLevel,
    /// Why a lower grant was selected, if any.
    pub reason: Option<WakeReason>,
    /// Whether this message joined an existing coalesced wake window.
    pub coalesced: bool,
    /// The wake already covering a coalesced message, when there is one.
    pub coalesced_level: Option<WakeLevel>,
}

impl WakeGrant {
    /// The typed outcome visible in the sender receipt, if the wake was reduced.
    pub fn outcome(&self) -> Option<Outcome> {
        if self.coalesced {
            return Some(Outcome::WakeDowngraded {
                reason: self.reason,
            });
        }
        if self.granted == self.requested {
            return None;
        }
        let reason = self.reason;
        Some(
            if self.granted == WakeLevel::None && self.reason != Some(WakeReason::RateLimit) {
                Outcome::WakeDenied { reason }
            } else {
                Outcome::WakeDowngraded { reason }
            },
        )
    }

    /// Exact receipt text from §11.2; the receipt also carries `coalesced_level` when present.
    pub fn receipt_reason(&self) -> Option<String> {
        self.outcome()
            .map(|outcome| format!("delivered, {outcome}"))
    }
}

/// A fixed-window counter used for sender, recipient, group, role and ping limits. A zero-length
/// window is deny-all; it can never be interpreted as an unlimited policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeBudget {
    capacity: u32,
    used: u32,
    window: DurationMs,
    window_started: Option<Timestamp>,
}

impl WakeBudget {
    /// Creates an empty fixed-window budget.
    pub const fn new(capacity: u32, window: DurationMs) -> Self {
        Self {
            capacity,
            used: 0,
            window,
            window_started: None,
        }
    }

    /// Returns the remaining tokens at `now`, resetting an expired window.
    pub fn available_at(&mut self, now: Timestamp) -> u32 {
        self.reset_if_expired(now);
        if self.window.as_millis() == 0 {
            0
        } else {
            self.capacity.saturating_sub(self.used)
        }
    }

    fn reset_if_expired(&mut self, now: Timestamp) {
        let Some(started) = self.window_started else {
            return;
        };
        if self.window.as_millis() > 0
            && now.saturating_since(started).as_millis() >= self.window.as_millis()
        {
            self.used = 0;
            self.window_started = None;
        }
    }

    /// Consumes `amount` tokens, returning false without consuming when the budget is short.
    pub fn try_take(&mut self, now: Timestamp, amount: u32) -> bool {
        self.reset_if_expired(now);
        if self.window.as_millis() == 0 || amount > self.capacity.saturating_sub(self.used) {
            return false;
        }
        if amount == 0 {
            return true;
        }
        if self.window_started.is_none() {
            self.window_started = Some(now);
        }
        self.used = self.used.saturating_add(amount);
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
enum BudgetKey {
    Sender(PrincipalId),
    Recipient(PrincipalId),
    Group(String),
    Role(String),
}

/// Hierarchical wake budgets. Sender and recipient buckets are mandatory: unseen principals get
/// the configured defaults rather than an unlimited path. Group and role buckets stay optional.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeBudgetLedger {
    default_sender: WakeBudget,
    default_recipient: WakeBudget,
    buckets: BTreeMap<BudgetKey, WakeBudget>,
}

impl Default for WakeBudgetLedger {
    fn default() -> Self {
        Self::new(
            WakeBudget::new(0, DurationMs::from_secs(60)),
            WakeBudget::new(0, DurationMs::from_secs(60)),
        )
    }
}

impl WakeBudgetLedger {
    /// Creates a ledger with mandatory lazy defaults for sender and recipient principals.
    pub fn new(default_sender: WakeBudget, default_recipient: WakeBudget) -> Self {
        Self {
            default_sender,
            default_recipient,
            buckets: BTreeMap::new(),
        }
    }

    /// Sets a sender bucket.
    pub fn set_sender(&mut self, principal: PrincipalId, budget: WakeBudget) {
        self.buckets.insert(BudgetKey::Sender(principal), budget);
    }

    /// Sets a recipient bucket.
    pub fn set_recipient(&mut self, principal: PrincipalId, budget: WakeBudget) {
        self.buckets.insert(BudgetKey::Recipient(principal), budget);
    }

    /// Sets a group-address bucket.
    pub fn set_group(&mut self, group: impl Into<String>, budget: WakeBudget) {
        self.buckets.insert(BudgetKey::Group(group.into()), budget);
    }

    /// Sets a role-address bucket.
    pub fn set_role(&mut self, role: impl Into<String>, budget: WakeBudget) {
        self.buckets.insert(BudgetKey::Role(role.into()), budget);
    }

    /// Atomically consumes one token from each configured applicable bucket.
    pub fn try_consume(
        &mut self,
        now: Timestamp,
        sender: PrincipalId,
        recipient: PrincipalId,
        group: Option<&str>,
        role: Option<&str>,
    ) -> bool {
        let sender_key = BudgetKey::Sender(sender);
        let recipient_key = BudgetKey::Recipient(recipient);
        self.buckets
            .entry(sender_key.clone())
            .or_insert_with(|| self.default_sender.clone());
        self.buckets
            .entry(recipient_key.clone())
            .or_insert_with(|| self.default_recipient.clone());
        let mut keys = vec![sender_key, recipient_key];
        for key in [
            group.map(|key| BudgetKey::Group(key.to_owned())),
            role.map(|key| BudgetKey::Role(key.to_owned())),
        ]
        .into_iter()
        .flatten()
        {
            if self.buckets.contains_key(&key) {
                keys.push(key);
            }
        }
        if keys.iter().any(|key| {
            self.buckets
                .get_mut(key)
                .is_none_or(|bucket| bucket.available_at(now) < 1)
        }) {
            return false;
        }
        for key in keys {
            if let Some(bucket) = self.buckets.get_mut(&key) {
                let _ = bucket.try_take(now, 1);
            }
        }
        true
    }
}

/// Per-recipient wake windows. Higher levels break through lower windows; a refused upgrade
/// leaves the existing covering wake intact. Briefing contents live in the caller's inbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WakeCoalescer {
    window: DurationMs,
    entries: BTreeMap<PrincipalId, (Timestamp, WakeLevel)>,
}

impl WakeCoalescer {
    pub fn new(window: DurationMs) -> Self {
        Self {
            window,
            entries: BTreeMap::new(),
        }
    }

    fn covering_level(
        &mut self,
        now: Timestamp,
        recipient: PrincipalId,
        level: WakeLevel,
    ) -> Option<WakeLevel> {
        self.entries
            .retain(|_, (started, _)| now.saturating_since(*started) < self.window);
        self.entries
            .get(&recipient)
            .and_then(|(_, covering)| (level <= *covering).then_some(*covering))
    }

    /// Drops a recipient's window after the adapter consumes its briefing.
    pub fn clear(&mut self, recipient: PrincipalId) {
        self.entries.remove(&recipient);
    }
}

/// Named broker grant inputs. Consent and quiet hours are evaluated separately for each target.
pub struct WakeGrantInput<'a> {
    pub now: Timestamp,
    pub sender: PrincipalId,
    pub recipient: PrincipalId,
    pub request: &'a WakeRequest,
    pub rights: &'a WakeRights,
    pub consent_ceiling: WakeLevel,
    pub quiet_hours_ceiling: WakeLevel,
    pub budgets: &'a mut WakeBudgetLedger,
    pub coalescer: &'a mut WakeCoalescer,
    pub group: Option<&'a str>,
    pub role: Option<&'a str>,
    pub message_seq: Option<Seq>,
    /// Per-space loop detector containing authenticated wake observations.
    pub cycles: &'a WakeCycleDetector,
}

/// Computes a broker grant for one recipient. The caller signs the returned level in its
/// delivery annotation and sends the receipt to the sender.
pub fn grant_wake(input: WakeGrantInput<'_>) -> Result<WakeGrant, WakeError> {
    let WakeGrantInput {
        now,
        sender,
        recipient,
        request,
        rights,
        consent_ceiling,
        quiet_hours_ceiling,
        budgets,
        coalescer,
        group,
        role,
        message_seq,
        cycles,
    } = input;
    let requested = if request.targets(recipient) {
        request.wake_requested()
    } else {
        WakeLevel::None
    };
    if requested == WakeLevel::None {
        return Ok(WakeGrant {
            requested: WakeLevel::None,
            granted: WakeLevel::None,
            reason: None,
            coalesced: false,
            coalesced_level: None,
        });
    }
    let authorized = if cycles.is_quarantined(sender)
        || cycles.is_quarantined(recipient)
        || !rights.is_effective_for(message_seq)
    {
        WakeLevel::None
    } else {
        rights.authorized_level(requested, recipient)
    };
    if authorized == WakeLevel::None {
        return Ok(WakeGrant {
            requested,
            granted: WakeLevel::None,
            reason: Some(WakeReason::NoRight),
            coalesced: false,
            coalesced_level: None,
        });
    }

    let mut granted = authorized;
    let mut reason = (granted < requested).then_some(WakeReason::NoRight);
    if consent_ceiling < granted {
        granted = consent_ceiling;
        reason = Some(WakeReason::RecipientPolicy);
    }
    if quiet_hours_ceiling < granted {
        granted = quiet_hours_ceiling;
        reason = Some(WakeReason::RecipientPolicy);
    }
    if granted == WakeLevel::None {
        return Ok(WakeGrant {
            requested,
            granted,
            reason,
            coalesced: false,
            coalesced_level: None,
        });
    }

    if let Some(covering_level) = coalescer.covering_level(now, recipient, granted) {
        return Ok(WakeGrant {
            requested,
            granted: WakeLevel::None,
            reason: reason.or(Some(WakeReason::RateLimit)),
            coalesced: true,
            coalesced_level: Some(covering_level),
        });
    }
    if !budgets.try_consume(now, sender, recipient, group, role) {
        return Ok(WakeGrant {
            requested,
            granted: WakeLevel::None,
            reason: Some(WakeReason::RateLimit),
            coalesced: false,
            coalesced_level: None,
        });
    }
    coalescer.entries.insert(recipient, (now, granted));
    Ok(WakeGrant {
        requested,
        granted,
        reason,
        coalesced: false,
        coalesced_level: None,
    })
}

/// Resolves a role address to one claimant (anycast) or every member (multicast).
pub fn resolve_role_wake(
    members: &[PrincipalId],
    claimant: Option<PrincipalId>,
    multicast_requested: bool,
    rights: &WakeRights,
    fanout_cap: usize,
) -> Result<Vec<PrincipalId>, WakeError> {
    let all_members: BTreeSet<_> = members.iter().copied().collect();
    if all_members.is_empty() {
        return Err(WakeError::NoWillingExecutor);
    }
    if multicast_requested {
        if !rights.multicast {
            return Err(WakeError::MulticastRightRequired);
        }
        if all_members
            .iter()
            .any(|member| !rights.targets.allows(*member))
        {
            return Err(WakeError::NoRight);
        }
        if fanout_cap == 0 || all_members.len() > fanout_cap {
            return Err(WakeError::Overloaded);
        }
        return Ok(all_members.into_iter().collect());
    }
    if fanout_cap == 0 {
        return Err(WakeError::Overloaded);
    }
    let unique: BTreeSet<_> = all_members
        .into_iter()
        .filter(|member| rights.targets.allows(*member))
        .collect();
    let selected = claimant.filter(|candidate| unique.contains(candidate));
    selected
        .map(|value| vec![value])
        .ok_or(WakeError::NoWillingExecutor)
}

/// The endpoint minimum from §11.2. `role_rights` is applied last and can never be raised by
/// a hostile broker grant or a permissive consent manifest.
pub fn minimum_dispatch_level(
    requested: WakeLevel,
    broker_granted: Option<WakeLevel>,
    consent_ceiling: WakeLevel,
    local_policy_ceiling: WakeLevel,
    role_rights: &WakeRights,
    target: PrincipalId,
    message_seq: Option<Seq>,
) -> WakeLevel {
    if broker_granted.is_none() || !role_rights.is_effective_for(message_seq) {
        return WakeLevel::None;
    }
    let role_level = role_rights.authorized_level(requested, target);
    [
        requested,
        broker_granted.unwrap_or(WakeLevel::None),
        consent_ceiling,
        local_policy_ceiling,
        role_level,
    ]
    .into_iter()
    .min()
    .unwrap_or(WakeLevel::None)
}

/// Validation facts that must be established before wake computation. Signature and MLS
/// verification happen outside this crate; this value is their result.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageValidation {
    /// Sender signature and header binding verified.
    pub signature_valid: bool,
    /// Sender device is admitted at the message epoch.
    pub sender_admitted: bool,
    /// Body and public header agree.
    pub header_honest: bool,
}

impl MessageValidation {
    /// All mandatory receive-pipeline checks passed.
    pub const fn is_valid(self) -> bool {
        self.signature_valid && self.sender_admitted && self.header_honest
    }
}

/// Dispatch gates that run after validation and before model injection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DispatchGate {
    /// All gates are open.
    #[default]
    Ready,
    /// The message burned before this endpoint could dispatch it.
    Burned,
    /// A local consent or runtime gate holds it in the inbox.
    Held,
}

/// The local flags computed from a sealed body. They never consume wake budget.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationFlags {
    /// A verified mention of this recipient.
    pub mentioned: bool,
    /// A verified reply to this recipient's message.
    pub replied_to: bool,
}

/// Input to [`dispatch_wake`].
pub struct DispatchInput<'a> {
    /// The message identifier used for endpoint replay deduplication.
    pub message_id: HeaderDigest,
    /// The sender's wake request from the signed header.
    pub request: &'a WakeRequest,
    /// The recipient being evaluated.
    pub target: PrincipalId,
    /// Authenticated sender principal.
    pub sender: PrincipalId,
    /// Per-space loop detector.
    pub cycles: &'a WakeCycleDetector,
    /// The broker annotation, verified separately from the header.
    pub broker_grant: Option<WakeLevel>,
    /// Recipient consent manifest ceiling.
    pub consent_ceiling: WakeLevel,
    /// Endpoint local policy ceiling.
    pub local_policy_ceiling: WakeLevel,
    /// Verified sender role proof.
    pub role_proof: &'a WakeRights,
    /// Sequence of the message for role-tightening checks.
    pub message_seq: Option<Seq>,
    /// Receive-pipeline validation result.
    pub validation: MessageValidation,
    /// Post-validation dispatch gate.
    pub gate: DispatchGate,
    /// Local flags computed from the sealed body.
    pub flags: NotificationFlags,
    /// Current decision time; used only for a cooperative interrupt deadline.
    pub now: Timestamp,
    /// Deadline selected by the adapter for an interrupt.
    pub interrupt_deadline: Timestamp,
}

/// The action an endpoint may take after validation and the wake minimum.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DispatchDecision {
    /// A burned message is discarded and all of its flags deleted.
    Discarded {
        outcome: Outcome,
        flags: NotificationFlags,
    },
    /// Held content stays in the inbox and never reaches the model.
    Held {
        /// Flags still visible locally.
        flags: NotificationFlags,
    },
    /// A replayed delivery was ignored.
    Duplicate,
    /// Inbox entry and flags only; no model run.
    InboxOnly { flags: NotificationFlags },
    /// Brief or launch a normal/urgent run after adapter-specific gates.
    Wake {
        level: WakeLevel,
        flags: NotificationFlags,
    },
    /// Start the two-phase cooperative interrupt.
    Interrupt {
        deadline: Timestamp,
        flags: NotificationFlags,
    },
}

/// Endpoint state for replay deduplication and content-free push-ping rate limiting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointWakeState {
    seen: BTreeSet<HeaderDigest>,
    /// Local limiter for content-free pings. A ping can only lead to a fetch.
    pub pings: PingLimiter,
}

impl EndpointWakeState {
    /// Creates endpoint state with the supplied ping budget.
    pub fn new(ping_budget: WakeBudget) -> Self {
        Self {
            seen: BTreeSet::new(),
            pings: PingLimiter::new(ping_budget),
        }
    }
}

/// Applies validation, replay deduplication, the four-way minimum and dispatch gates. The
/// role proof is an explicit input, so a broker cannot turn a forged annotation into a model
/// run.
pub fn dispatch_wake(
    state: &mut EndpointWakeState,
    input: DispatchInput<'_>,
) -> Result<DispatchDecision, WakeError> {
    if !input.validation.signature_valid {
        return Err(WakeError::Unvalidated);
    }
    if !input.validation.sender_admitted {
        return Err(WakeError::NotAdmitted);
    }
    if !input.validation.header_honest {
        return Err(WakeError::InvalidHeader);
    }
    if !state.seen.insert(input.message_id) {
        return Ok(DispatchDecision::Duplicate);
    }
    match input.gate {
        DispatchGate::Burned => {
            return Ok(DispatchDecision::Discarded {
                outcome: Outcome::BurnedBeforeDelivery,
                flags: NotificationFlags::default(),
            });
        }
        DispatchGate::Held => {
            return Ok(DispatchDecision::Held { flags: input.flags });
        }
        DispatchGate::Ready => {}
    }

    if input.cycles.is_quarantined(input.sender) || input.cycles.is_quarantined(input.target) {
        return Ok(DispatchDecision::Held { flags: input.flags });
    }
    let level = minimum_dispatch_level(
        if input.request.targets(input.target) {
            input.request.wake_requested()
        } else {
            WakeLevel::None
        },
        input.broker_grant,
        input.consent_ceiling,
        input.local_policy_ceiling,
        input.role_proof,
        input.target,
        input.message_seq,
    );
    Ok(match level {
        WakeLevel::None => DispatchDecision::InboxOnly { flags: input.flags },
        WakeLevel::Normal | WakeLevel::Urgent => DispatchDecision::Wake {
            level,
            flags: input.flags,
        },
        WakeLevel::Interrupt => DispatchDecision::Interrupt {
            deadline: input.interrupt_deadline,
            flags: input.flags,
        },
    })
}

/// Local content-free ping rate limiter. It returns only `Fetch`; it has no operation that can
/// launch an agent, which makes forged broker pings cost at most a rate-limited fetch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PingLimiter {
    budget: WakeBudget,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PingDecision {
    /// The sidecar may fetch and then validate signed messages.
    Fetch,
    /// The ping was suppressed locally.
    RateLimited,
}

impl PingLimiter {
    /// A limiter backed by `budget`.
    pub fn new(budget: WakeBudget) -> Self {
        Self { budget }
    }

    /// Admits a ping. This never returns a semantic wake.
    pub fn admit(&mut self, now: Timestamp) -> PingDecision {
        if self.budget.try_take(now, 1) {
            PingDecision::Fetch
        } else {
            PingDecision::RateLimited
        }
    }
}

/// A bounded activation slot counter for dormant tier-D agents and W4 storms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivationLimiter {
    limit: usize,
    active: usize,
}

impl ActivationLimiter {
    /// A limiter with at most `limit` concurrent launches.
    pub const fn new(limit: usize) -> Self {
        Self { limit, active: 0 }
    }

    /// Attempts to reserve one slot.
    pub fn try_start(&mut self) -> Result<(), WakeError> {
        if self.active >= self.limit {
            Err(WakeError::Overloaded)
        } else {
            self.active = self.active.saturating_add(1);
            Ok(())
        }
    }

    /// Releases one slot. Extra releases are ignored rather than panicking at a shutdown edge.
    pub fn finish(&mut self) {
        self.active = self.active.saturating_sub(1);
    }
}

/// Quorum-wake state: k distinct principals over receipts and claims.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumWake {
    required: usize,
    participants: BTreeSet<PrincipalId>,
    arrived: BTreeSet<PrincipalId>,
    deadline: Timestamp,
    terminal: Option<QuorumDecision>,
}

/// Current quorum state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuorumDecision {
    /// Fewer than k participants have arrived and the deadline is not past.
    Pending,
    /// k distinct participants have supplied a receipt or claim.
    Fired,
    /// The deadline passed without k participants.
    ExpiredUnmet,
}

impl QuorumWake {
    /// Creates a k-of-n condition.
    pub fn new(
        required: usize,
        participants: impl IntoIterator<Item = PrincipalId>,
        deadline: Timestamp,
    ) -> Result<Self, WakeError> {
        let participants: BTreeSet<_> = participants.into_iter().collect();
        if required == 0 || required > participants.len() {
            return Err(WakeError::InvalidQuorum);
        }
        Ok(Self {
            required,
            participants,
            arrived: BTreeSet::new(),
            deadline,
            terminal: None,
        })
    }

    /// Records a receipt before the deadline. Unknown principals and terminal records do not count.
    pub fn record_receipt(&mut self, now: Timestamp, principal: PrincipalId) -> bool {
        if self.evaluate(now) != QuorumDecision::Pending || !self.participants.contains(&principal)
        {
            return false;
        }
        let added = self.arrived.insert(principal);
        self.evaluate(now);
        added
    }

    /// Records a claim; one principal counts once across both receipts and claims.
    pub fn record_claim(&mut self, now: Timestamp, principal: PrincipalId) -> bool {
        self.record_receipt(now, principal)
    }

    /// Evaluates and latches the terminal result. An observed deadline cannot be undone.
    pub fn evaluate(&mut self, now: Timestamp) -> QuorumDecision {
        if let Some(terminal) = self.terminal {
            return terminal;
        }
        let result = if now >= self.deadline {
            QuorumDecision::ExpiredUnmet
        } else if self.arrived.len() >= self.required {
            QuorumDecision::Fired
        } else {
            return QuorumDecision::Pending;
        };
        self.terminal = Some(result);
        result
    }

    /// The exact typed outcome for a terminal quorum state.
    pub fn outcome(&mut self, now: Timestamp) -> Option<Outcome> {
        match self.evaluate(now) {
            QuorumDecision::Fired => Some(Outcome::Fired),
            QuorumDecision::ExpiredUnmet => Some(Outcome::ExpiredUnmet),
            QuorumDecision::Pending => None,
        }
    }
}

/// Validates the authenticated ancestry and hop-count invariant before dispatch.
pub fn validate_hop_count(
    parent_hop_count: Option<u32>,
    hop_count: u32,
    max_hops: u32,
) -> Result<(), WakeError> {
    if hop_count > max_hops {
        return Err(WakeError::InvalidAncestry);
    }
    match parent_hop_count {
        Some(parent) if parent.checked_add(1) == Some(hop_count) => Ok(()),
        None if hop_count == 0 => Ok(()),
        _ => Err(WakeError::InvalidAncestry),
    }
}

/// Windowed cycle detection over authenticated wakes, scoped to one space. Drivers record each
/// non-duplicate granted wake once. A cycle must traverse every edge twice inside the window;
/// an ordinary request and reply is allowed. State exhaustion fails closed with `overloaded`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WakeCycleDetector {
    edges: BTreeMap<PrincipalId, BTreeMap<PrincipalId, (Timestamp, u32)>>,
    quarantined: BTreeSet<PrincipalId>,
    window: DurationMs,
    max_edges: usize,
}

impl Default for WakeCycleDetector {
    fn default() -> Self {
        Self::new(DurationMs::from_secs(60), 4096)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CycleDecision {
    Allowed,
    Quarantine(BTreeSet<PrincipalId>),
}

impl WakeCycleDetector {
    pub const fn new(window: DurationMs, max_edges: usize) -> Self {
        Self {
            edges: BTreeMap::new(),
            quarantined: BTreeSet::new(),
            window,
            max_edges,
        }
    }

    pub fn record_edge(
        &mut self,
        now: Timestamp,
        sender: PrincipalId,
        recipient: PrincipalId,
    ) -> Result<CycleDecision, WakeError> {
        self.edges.retain(|_, outgoing| {
            outgoing.retain(|_, (started, _)| now.saturating_since(*started) < self.window);
            !outgoing.is_empty()
        });
        if self.window == DurationMs::ZERO {
            return Err(WakeError::Overloaded);
        }
        let present = self
            .edges
            .get(&sender)
            .is_some_and(|outgoing| outgoing.contains_key(&recipient));
        if !present && self.edges.values().map(BTreeMap::len).sum::<usize>() >= self.max_edges {
            return Err(WakeError::Overloaded);
        }
        let (_, count) = self
            .edges
            .entry(sender)
            .or_default()
            .entry(recipient)
            .or_insert((now, 0));
        *count = count.saturating_add(1);
        if *count < 2 {
            return Ok(CycleDecision::Allowed);
        }
        let Some(participants) = find_path(&self.edges, recipient, sender) else {
            return Ok(CycleDecision::Allowed);
        };
        if self.quarantined.union(&participants).count() > self.max_edges.saturating_mul(2) {
            return Err(WakeError::Overloaded);
        }
        self.quarantined.extend(&participants);
        Ok(CycleDecision::Quarantine(participants))
    }

    pub fn is_quarantined(&self, principal: PrincipalId) -> bool {
        self.quarantined.contains(&principal)
    }

    /// An operator can release a participant after handling the loop; incident edges are cleared
    /// so that old observations cannot immediately quarantine it again.
    pub fn release(&mut self, principal: PrincipalId) {
        self.quarantined.remove(&principal);
        self.edges.remove(&principal);
        self.edges.retain(|_, outgoing| {
            outgoing.remove(&principal);
            !outgoing.is_empty()
        });
    }
}

// Each vertex is visited once, with no recursion or enumeration of alternative paths.
fn find_path(
    edges: &BTreeMap<PrincipalId, BTreeMap<PrincipalId, (Timestamp, u32)>>,
    from: PrincipalId,
    target: PrincipalId,
) -> Option<BTreeSet<PrincipalId>> {
    let mut queue = VecDeque::from([from]);
    let mut parent = BTreeMap::from([(from, from)]);
    while let Some(current) = queue.pop_front() {
        if current == target {
            let mut participants = BTreeSet::from([current]);
            let mut node = current;
            while node != from {
                node = *parent.get(&node)?;
                participants.insert(node);
            }
            return Some(participants);
        }
        if let Some(outgoing) = edges.get(&current) {
            for (next, (_, traversals)) in outgoing {
                if *traversals >= 2
                    && let Entry::Vacant(entry) = parent.entry(*next)
                {
                    entry.insert(current);
                    queue.push_back(*next);
                }
            }
        }
    }
    None
}

/// The SDK derives reply depth from held ancestors (§6.7), then calls this guard before sending
/// an automatic reply. Reaching the cap asks a controller; it does not discard the incoming text.
pub fn check_auto_reply_depth(
    claimed: u64,
    derived: Option<u64>,
    maximum: u64,
) -> Result<(), WakeError> {
    if claimed.max(derived.unwrap_or(claimed)) >= maximum {
        Err(WakeError::ReplyDepthLimit)
    } else {
        Ok(())
    }
}

/// Prevents a bridge from ingesting its own platform post again.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BridgeEchoGuard {
    own_posts: BTreeSet<String>,
}

impl BridgeEchoGuard {
    /// Records the platform event ID emitted by this bridge.
    pub fn remember(&mut self, platform_event_id: impl Into<String>) {
        self.own_posts.insert(platform_event_id.into());
    }

    /// Returns true when an incoming event is one this bridge emitted.
    pub fn is_self_echo(&self, platform_event_id: &str) -> bool {
        self.own_posts.contains(platform_event_id)
    }
}

/// The three notification levels and their local effects (§11.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotificationLevel {
    /// Routing and an inbox entry.
    Delivered,
    /// A local mention or reply flag; no broker wake and no wake budget.
    Flag,
    /// A broker-mediated wake.
    Wake(WakeLevel),
}

/// Selects the highest notification level caused by one delivered message. Flags are local;
/// a wake takes precedence when the broker grant and endpoint minimum are non-`none`.
pub fn notification_level(dispatched: WakeLevel, flags: NotificationFlags) -> NotificationLevel {
    if dispatched != WakeLevel::None {
        NotificationLevel::Wake(dispatched)
    } else if flags.mentioned || flags.replied_to {
        NotificationLevel::Flag
    } else {
        NotificationLevel::Delivered
    }
}

/// A mention target, including the membership epoch for role mentions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MentionTarget {
    /// One principal.
    Principal(PrincipalId),
    /// A role and its sealed membership snapshot.
    Role {
        role: String,
        membership_epoch: Generation,
        members: Vec<PrincipalId>,
    },
    /// A group mention such as `@all`.
    Group(Vec<PrincipalId>),
}

/// Inputs that the endpoint has derived from the sealed mention and its local roster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MentionRequest {
    /// The mention target.
    pub target: MentionTarget,
    /// Whether the recipient is subscribed to the thread.
    pub subscribed: bool,
    /// Recipient consent for mention notification.
    pub recipient_policy_allows: bool,
    /// Whether the sender holds `mention:all` for a group mention.
    pub mention_all_right: bool,
    /// Whether the sender holds `wake:multicast`.
    pub multicast_right: bool,
    /// A wake level requested separately in the message header.
    pub wake_requested: WakeLevel,
    /// The claimant selected for an anycast role wake.
    pub claimant: Option<PrincipalId>,
}

/// Mention resolution status visible to the sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MentionStatus {
    /// The mention resolved and was delivered as a local flag.
    Valid,
    /// The roster member is valid but not subscribed.
    ValidNotDelivered,
    /// Uniform unresolved/out-of-scope result.
    Unresolved,
    /// Uniform consent-blocked result.
    NotNotifiedRecipientPolicy,
}

impl MentionStatus {
    /// The PRD outcome, where one exists.
    pub const fn outcome(self) -> Option<Outcome> {
        match self {
            Self::Valid => None,
            Self::ValidNotDelivered => Some(Outcome::ValidNotDelivered),
            Self::Unresolved => Some(Outcome::MentionUnresolved),
            Self::NotNotifiedRecipientPolicy => Some(Outcome::NotNotifiedRecipientPolicy),
        }
    }
}

/// Result of mention resolution, including flags and optional role wake recipients.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MentionResolution {
    /// Status shown to the mentioner.
    pub status: MentionStatus,
    /// Members that set a local `mentioned` flag.
    pub flag_targets: Vec<PrincipalId>,
    /// Members selected for a separate, explicitly requested role wake.
    pub wake_targets: Vec<PrincipalId>,
    /// Role membership epoch used for rendering.
    pub role_membership_epoch: Option<Generation>,
}

/// Group-mention rate limiting state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MentionRateLimiter {
    group_budget: WakeBudget,
    role_budget: WakeBudget,
}

impl MentionRateLimiter {
    /// Creates equal group and role mention budgets.
    pub fn new(budget: WakeBudget) -> Self {
        Self {
            group_budget: budget.clone(),
            role_budget: budget,
        }
    }

    /// Admits one group mention.
    pub fn admit_group(&mut self, now: Timestamp) -> bool {
        self.group_budget.try_take(now, 1)
    }

    /// Admits one role mention.
    pub fn admit_role(&mut self, now: Timestamp) -> bool {
        self.role_budget.try_take(now, 1)
    }
}

/// Resolves a principal, role or group mention. A mention itself never creates a wake; role
/// wake targets are returned only when a separate header wake was requested.
pub fn resolve_mention(
    now: Timestamp,
    request: &MentionRequest,
    group_rate: &mut MentionRateLimiter,
    fanout_cap: usize,
) -> Result<MentionResolution, WakeError> {
    let (members, role_epoch, is_group) = match &request.target {
        MentionTarget::Principal(principal) => (vec![*principal], None, false),
        MentionTarget::Role {
            membership_epoch,
            members,
            ..
        } => {
            if !group_rate.admit_role(now) {
                return Err(WakeError::RateLimited);
            }
            (members.clone(), Some(*membership_epoch), false)
        }
        MentionTarget::Group(members) => {
            if !request.mention_all_right {
                return Err(WakeError::MentionRightRequired);
            }
            if !group_rate.admit_group(now) {
                return Err(WakeError::RateLimited);
            }
            (members.clone(), None, true)
        }
    };
    let unique: BTreeSet<_> = members.into_iter().collect();
    if unique.is_empty() {
        return Ok(MentionResolution {
            status: MentionStatus::Unresolved,
            flag_targets: Vec::new(),
            wake_targets: Vec::new(),
            role_membership_epoch: role_epoch,
        });
    }
    if fanout_cap == 0 || unique.len() > fanout_cap {
        return Err(WakeError::Overloaded);
    }
    if !request.recipient_policy_allows {
        return Ok(MentionResolution {
            status: MentionStatus::NotNotifiedRecipientPolicy,
            flag_targets: Vec::new(),
            wake_targets: Vec::new(),
            role_membership_epoch: role_epoch,
        });
    }
    let flag_targets = if request.subscribed {
        unique.iter().copied().collect()
    } else {
        Vec::new()
    };
    let status = if request.subscribed {
        MentionStatus::Valid
    } else {
        MentionStatus::ValidNotDelivered
    };
    let wake_targets =
        if request.wake_requested == WakeLevel::None || (is_group && !request.multicast_right) {
            Vec::new()
        } else if is_group || matches!(request.target, MentionTarget::Role { .. }) {
            let member_vec: Vec<_> = unique.iter().copied().collect();
            resolve_role_wake(
                &member_vec,
                request.claimant,
                request.multicast_right,
                &WakeRights {
                    ceiling: request.wake_requested,
                    interrupt: request.wake_requested == WakeLevel::Interrupt,
                    multicast: request.multicast_right,
                    targets: WakeTargetScope::Any,
                    valid_from: None,
                    valid_until: None,
                },
                fanout_cap,
            )?
        } else {
            Vec::new()
        };
    Ok(MentionResolution {
        status,
        flag_targets,
        wake_targets,
        role_membership_epoch: role_epoch,
    })
}
