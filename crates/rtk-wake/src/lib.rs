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
    DurationMs, Generation, HasOutcome, HeaderDigest, MessageRef, Outcome, PrincipalId, Seq,
    SpaceId, ThreadId, Timestamp, WakeLevel, WakeReason,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry};
use std::fmt;

/// An error from a wake decision. It contains no input text, so hostile values cannot make
/// diagnostics unbounded or disclose message content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WakeError {
    /// Invalid wake header shape, target audience, or interrupt dispatch deadline.
    InvalidHeader,
    /// A role or target right is missing.
    NoRight,
    /// A group mention was sent without `mention:all`.
    MentionRightRequired,
    /// A requested multicast has no `wake:multicast` right.
    MulticastRightRequired,
    /// A role had no eligible claimant.
    NoWillingExecutor,
    /// A wake fan-out, state table, queue, or activation limit was exceeded.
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
    /// A decoded target list or role identifier exceeded its bounded input size.
    InputTooLarge,
}

impl fmt::Display for WakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidHeader => "invalid wake header",
            Self::NoRight => "wake right denied",
            Self::MentionRightRequired => "mention:all right required",
            Self::MulticastRightRequired => "wake:multicast right required",
            Self::NoWillingExecutor => "no willing executor",
            Self::Overloaded => "wake capacity overloaded",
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
            #[serde(deserialize_with = "deserialize_wake_targets")]
            wake_targets: BTreeSet<PrincipalId>,
        }
        let raw = RawWakeRequest::deserialize(deserializer)?;
        Self::new(raw.wake_requested, raw.wake_targets).map_err(serde::de::Error::custom)
    }
}

/// Decode-time sanity ceiling for a signed wake request, not a policy default. Deployments must configure fan-out caps at or below this bound. Request construction and role resolution refuse excess fan-out as `overloaded`; decoding rejects oversized lists before unbounded allocation. Bulk sends use bounded batches.
pub const MAX_WAKE_TARGETS: usize = 256;

fn deserialize_wake_targets<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeSet<PrincipalId>, D::Error> {
    struct Targets;
    impl<'de> serde::de::Visitor<'de> for Targets {
        type Value = BTreeSet<PrincipalId>;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a bounded set of unique wake targets")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut sequence: A,
        ) -> Result<Self::Value, A::Error> {
            let mut targets = BTreeSet::new();
            while let Some(target) = sequence.next_element()? {
                if targets.len() >= MAX_WAKE_TARGETS {
                    return Err(serde::de::Error::custom(WakeError::InputTooLarge));
                }
                if !targets.insert(target) {
                    return Err(serde::de::Error::custom(WakeError::InvalidHeader));
                }
            }
            Ok(targets)
        }
    }
    deserializer.deserialize_seq(Targets)
}

impl WakeRequest {
    /// Builds a request, rejecting invalid shapes and duplicate targets as `InvalidHeader`, and fan-out above [`MAX_WAKE_TARGETS`] as `Overloaded`.
    pub fn new(
        wake_requested: WakeLevel,
        targets: impl IntoIterator<Item = PrincipalId>,
    ) -> Result<Self, WakeError> {
        let mut wake_targets = BTreeSet::new();
        for (count, target) in targets.into_iter().enumerate() {
            if count >= MAX_WAKE_TARGETS {
                return Err(WakeError::Overloaded);
            }
            if !wake_targets.insert(target) {
                return Err(WakeError::InvalidHeader);
            }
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

/// The interval signed by the short form of a role's wake budget (§11.3).
pub const ROLE_WINDOW: DurationMs = DurationMs::from_secs(60);

/// Bounds on a single source of wake authority (§11.3, §12.2).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeBounds {
    pub ceiling: Option<WakeLevel>,
    pub targets: Option<BTreeSet<PrincipalId>>,
    pub maximum: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<DurationMs>,
}

impl WakeBounds {
    pub fn intersect(&mut self, other: &Self) {
        if let Some(level) = other.ceiling {
            self.ceiling = Some(self.ceiling.map_or(level, |old| old.min(level)));
        }
        if let Some(maximum) = other.maximum {
            let mut window = other.window.unwrap_or(ROLE_WINDOW);
            if self.maximum.is_some() {
                window = window.max(self.window.unwrap_or(ROLE_WINDOW));
            }
            self.window = (window != ROLE_WINDOW).then_some(window);
            self.maximum = Some(self.maximum.map_or(maximum, |old| old.min(maximum)));
        }
        if let Some(allowed) = &other.targets {
            match &mut self.targets {
                None => self.targets = Some(allowed.clone()),
                Some(current) => current.retain(|p| allowed.contains(p)),
            }
        }
    }

    pub fn tightens(&self, prior: &Self) -> bool {
        self.ceiling.unwrap_or(WakeLevel::Interrupt)
            <= prior.ceiling.unwrap_or(WakeLevel::Interrupt)
            && prior.maximum.is_none_or(|old| {
                self.maximum.is_some_and(|new| new <= old)
                    && self.window.unwrap_or(ROLE_WINDOW) >= prior.window.unwrap_or(ROLE_WINDOW)
            })
            && prior
                .targets
                .as_ref()
                .is_none_or(|old| self.targets.as_ref().is_some_and(|new| new.is_subset(old)))
    }
}

/// Stable across policy projections, without sending a capability to the broker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct WakeLoanId(pub [u8; 32]);

/// One right in a space-wide grant. Its fallback levels share the same ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeLoan {
    pub id: WakeLoanId,
    pub bounds: WakeBounds,
    pub expiry: Timestamp,
}

/// Alternatives for one level, in the order the space sequenced them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeSources {
    pub direct: bool,
    pub loans: Vec<WakeLoan>,
}

/// Effective role-derived wake rights. The caller computes this from roles and passes it to
/// both the broker and endpoint; this crate never interprets role or capability tokens. Validity
/// intervals must come from the caller's authenticated, sequenced role history, including every
/// tightening through the message sequence; an obsolete proof alone cannot establish its end.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeRights {
    /// The highest ordinary wake level; capped at `urgent` when evaluated.
    pub ceiling: WakeLevel,
    /// `interrupt` is a separate right even though it is ordered above `urgent`.
    pub interrupt: bool,
    /// Whether the sender may wake every member of a role.
    pub multicast: bool,
    /// The principals this proof covers.
    pub targets: WakeTargetScope,
    /// Per-holder cap in the existing sender window (§11.3). Never increases the operator budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_limit: Option<u32>,
    /// Counting interval from the signed roles. Operator buckets are independent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_duration: Option<DurationMs>,
    /// Levels for which a whole-space grant can add authority.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub borrowed: BTreeMap<WakeLevel, WakeSources>,
    /// First sequence at which this proof is valid, inclusive.
    pub valid_from: Option<Seq>,
    /// Last sequence at which this proof is valid, inclusive.
    pub valid_until: Option<Seq>,
}

impl WakeRights {
    /// Every admission counts here, independently of any loan.
    pub fn role_window(&self) -> DurationMs {
        self.sender_duration.unwrap_or(ROLE_WINDOW)
    }

    /// No wake rights.
    pub fn none() -> Self {
        Self {
            ceiling: WakeLevel::None,
            interrupt: false,
            multicast: false,
            targets: WakeTargetScope::default(),
            sender_limit: None,
            sender_duration: None,
            borrowed: Default::default(),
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
        self.choose(requested, target, None).level
    }

    /// Both grant and dispatch prefer the direct right at each level. Only
    /// descend a level after exhausting all eligible sources at this one.
    fn choose(
        &self,
        requested: WakeLevel,
        target: PrincipalId,
        budget: Option<(&WakeBudgetLedger, Timestamp)>,
    ) -> WakeChoice {
        for level in [WakeLevel::Interrupt, WakeLevel::Urgent, WakeLevel::Normal] {
            let held = if level == WakeLevel::Interrupt {
                self.interrupt
            } else {
                level <= self.ceiling
            };
            if level > requested || !held {
                continue;
            }
            let sources = self.borrowed.get(&level);
            if self.targets.allows(target) && sources.is_none_or(|s| s.direct) {
                return WakeChoice { level, loan: None };
            }
            for loan in sources.into_iter().flat_map(|s| &s.loans) {
                let bound = &loan.bounds;
                if bound.ceiling.is_some_and(|max| level > max)
                    || bound
                        .targets
                        .as_ref()
                        .is_some_and(|allowed| !allowed.contains(&target))
                {
                    continue;
                }
                let Some((ledger, now)) = budget else {
                    return WakeChoice { level, loan: None };
                };
                if now > loan.expiry {
                    continue;
                }
                let duration = bound.window.unwrap_or(ROLE_WINDOW);
                let window =
                    DispatchWindow::current(ledger.loan_charges.get(&loan.id), now, duration);
                if duration != DurationMs::ZERO && bound.maximum.is_none_or(|max| window.used < max)
                {
                    let mut charge = window.charged();
                    charge.end = charge
                        .end
                        .min(loan.expiry.saturating_add(DurationMs::from_millis(1)));
                    return WakeChoice {
                        level,
                        loan: Some((loan.id, charge)),
                    };
                }
            }
        }
        WakeChoice {
            level: WakeLevel::None,
            loan: None,
        }
    }
}

/// A proposed admission. Commit its loan charge only once the other gates pass.
pub struct WakeChoice {
    pub level: WakeLevel,
    loan: Option<(WakeLoanId, DispatchWindow)>,
}

impl WakeChoice {
    pub fn pay(self, ledger: &mut WakeBudgetLedger) {
        if let Some((id, window)) = self.loan {
            ledger.loan_charges.insert(id, window);
        }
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
    /// Whether this message joined an existing coalesced wake window. Its own grant is `none`,
    /// so it cannot launch a second run; its inbox entry joins the covering wake's briefing.
    pub coalesced: bool,
    /// The covering wake reduced to the level allowed for this join.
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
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

    fn active_start(&self, now: Timestamp) -> Option<Timestamp> {
        // A clock correction must not pin a full bucket in the future.
        self.window_started
            .filter(|&start| start <= now && now.saturating_since(start) < self.window)
    }

    fn reset_if_expired(&mut self, now: Timestamp) {
        if self.active_start(now).is_none() {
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

/// Role bucket identity. Kept separate from space IDs and principal IDs.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct RoleId(String);
impl RoleId {
    pub fn new(name: &str) -> Result<Self, WakeError> {
        if name.is_empty() || name.len() > 128 {
            return Err(WakeError::InputTooLarge);
        }
        Ok(Self(name.to_owned()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
enum BudgetKey {
    Sender(PrincipalId),
    Recipient(PrincipalId),
    Group(SpaceId),
    Role(RoleId),
}

/// One recipient's charges against a sequencer sender window (§11.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchWindow {
    start: Timestamp,
    end: Timestamp,
    used: u32,
}

impl DispatchWindow {
    /// A counting interval is closed on either side of its clock range.
    pub fn contains(self, now: Timestamp) -> bool {
        self.start <= now && now < self.end
    }

    fn current(prior: Option<&Self>, now: Timestamp, duration: DurationMs) -> Self {
        if let Some(mut window) = prior.copied() {
            window.realign(now, duration);
            if window.contains(now) {
                return window;
            }
        }
        Self {
            start: now,
            end: now.saturating_add(duration),
            used: 0,
        }
    }

    /// Reconcile an incoming interval with the saved one. Overlap preserves
    /// the local origin and charges, and can only extend the end.
    pub fn select(
        at: Timestamp,
        start: Timestamp,
        duration: DurationMs,
        next: Option<Self>,
    ) -> Option<Self> {
        let end = start.saturating_add(duration);
        if at < start || at >= end {
            return None;
        }
        match next {
            Some(prior) if prior.start < end && start < prior.end => Some(Self {
                end: prior.end.max(end),
                ..prior
            }),
            _ => Some(Self {
                start,
                end,
                used: 0,
            }),
        }
    }

    /// The fixed origin survives changes to the signed length of a live interval.
    pub fn start(self) -> Timestamp {
        self.start
    }

    /// A signed edit changes the end of a live window, keeping its origin
    /// and usage. An interval that already closed cannot be revived.
    pub fn realign(&mut self, now: Timestamp, duration: DurationMs) {
        if self.contains(now) {
            self.end = self.start.saturating_add(duration);
        }
    }

    /// The exclusive upper bound of the interval.
    pub fn end(self) -> Timestamp {
        self.end
    }

    /// Persist only after the operator's independent dispatch budget admits the wake.
    pub fn charged(mut self) -> Self {
        self.used = self.used.saturating_add(1);
        self
    }

    /// A retry can reuse payment but must still obey a new zero cap.
    pub fn limit_dispatch(window: Option<Self>, rights: &mut WakeRights, reuse: bool) {
        let used = if reuse {
            0
        } else {
            window.map_or(0, |w| w.used)
        };
        if rights.sender_limit.is_some_and(|limit| used >= limit) {
            rights.ceiling = WakeLevel::None;
            rights.interrupt = false;
        }
        for sources in rights.borrowed.values_mut() {
            sources.loans.retain(|loan| loan.bounds.maximum != Some(0));
        }
    }
}

/// Hierarchical wake budgets. Sender and recipient buckets are mandatory: unseen principals get
/// the configured defaults rather than an unlimited path. Group and role buckets stay optional.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WakeBudgetLedger {
    default_sender: WakeBudget,
    default_recipient: WakeBudget,
    buckets: BTreeMap<BudgetKey, WakeBudget>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    role_charges: BTreeMap<PrincipalId, DispatchWindow>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    loan_charges: BTreeMap<WakeLoanId, DispatchWindow>,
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
            role_charges: BTreeMap::new(),
            loan_charges: BTreeMap::new(),
        }
    }

    /// Select the right that can fund the actual level after consent and policy.
    pub fn choose_wake(
        &self,
        rights: &WakeRights,
        offered: WakeLevel,
        target: PrincipalId,
        now: Timestamp,
    ) -> WakeChoice {
        rights.choose(offered, target, Some((self, now)))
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
    pub fn set_group(&mut self, group: SpaceId, budget: WakeBudget) {
        self.buckets.insert(BudgetKey::Group(group), budget);
    }

    /// Sets a role-address bucket.
    pub fn set_role(&mut self, role: RoleId, budget: WakeBudget) {
        self.buckets.insert(BudgetKey::Role(role), budget);
    }

    /// The signed role interval, independent of any operator configuration.
    pub fn sender_window(&self, sender: PrincipalId) -> Option<(Timestamp, DurationMs)> {
        let window = self.role_charges.get(&sender)?;
        Some((window.start, window.end.saturating_since(window.start)))
    }

    /// Atomically consumes one token from each configured applicable bucket.
    pub fn try_consume(
        &mut self,
        now: Timestamp,
        sender: PrincipalId,
        recipient: PrincipalId,
        group: Option<SpaceId>,
        role: Option<&RoleId>,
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
            group.map(BudgetKey::Group),
            role.cloned().map(BudgetKey::Role),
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
}

/// The highest wake a recipient's quiet hours let through at `now` (§11.2).
pub fn quiet_hours_ceiling(hours: Option<&rtk_types::QuietHours>, now: Timestamp) -> WakeLevel {
    let Some(hours) = hours else {
        return WakeLevel::Interrupt;
    };
    let day = i64::from(rtk_types::QuietHours::DAY);
    let minute = i64::try_from(now.as_millis() / 60_000 % u64::from(rtk_types::QuietHours::DAY))
        .unwrap_or(0)
        .saturating_add(i64::from(hours.utc_offset_minutes))
        .rem_euclid(day);
    let (from, until) = (i64::from(hours.from_minute), i64::from(hours.until_minute));
    let quiet = if from < until {
        (from..until).contains(&minute)
    } else {
        minute >= from || minute < until
    };
    if quiet {
        hours.ceiling
    } else {
        WakeLevel::Interrupt
    }
}

/// Whether `new` lets no wake through that `old` held back, at any minute of the day. Anything
/// else loosens who may wake a principal (§12.9).
pub fn quiet_hours_tighten(
    old: Option<&rtk_types::QuietHours>,
    new: Option<&rtk_types::QuietHours>,
) -> bool {
    (0..u64::from(rtk_types::QuietHours::DAY)).all(|minute| {
        let at = Timestamp::from_millis(minute * 60_000);
        quiet_hours_ceiling(new, at) <= quiet_hours_ceiling(old, at)
    })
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
    pub group: Option<SpaceId>,
    pub role: Option<&'a RoleId>,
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
    // The sender may hold the right and gets it back once the loop is quiet, so the
    // receipt must not send it to ask for a role.
    if cycles.is_quarantined(sender) || cycles.is_quarantined(recipient) {
        return Ok(WakeGrant {
            requested,
            granted: WakeLevel::None,
            reason: Some(WakeReason::RateLimit),
            coalesced: false,
            coalesced_level: None,
        });
    }
    let authorized = if !rights.is_effective_for(message_seq) {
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

    if !cycles.can_track(now, sender, recipient) {
        return Ok(WakeGrant {
            requested,
            granted: WakeLevel::None,
            reason: Some(WakeReason::RateLimit),
            coalesced: false,
            coalesced_level: None,
        });
    }
    let duration = rights.role_window();
    let window = DispatchWindow::current(budgets.role_charges.get(&sender), now, duration);
    let used = window.used;
    // Consent can turn an interrupt into ordinary work. Recheck the level
    // actually offered, since an interrupt alone never authorizes urgent work.
    let offered = authorized.min(consent_ceiling).min(quiet_hours_ceiling);
    let permitted = rights.authorized_level(offered, recipient);
    let choice = budgets.choose_wake(rights, permitted, recipient, now);
    let granted = choice.level;
    let reason = if offered < authorized {
        Some(WakeReason::RecipientPolicy)
    } else if granted < permitted {
        Some(WakeReason::RateLimit)
    } else {
        (granted < requested).then_some(WakeReason::NoRight)
    };
    if granted == WakeLevel::None {
        return Ok(WakeGrant {
            requested,
            granted,
            reason,
            coalesced: false,
            coalesced_level: None,
        });
    }

    // Each safe-point request has its own deadline and report. It cannot borrow a
    // previous grant, even when two requests arrive within one briefing window.
    let covering = if requested == WakeLevel::Interrupt {
        None
    } else {
        coalescer.covering_level(now, recipient, granted)
    };
    // A join arriving after the covering briefing can start another run.
    // Reserve that possibility under the same role cap, across recipients.
    let charge = covering.is_none() || rights.sender_limit.is_some() || choice.loan.is_some();
    if charge
        && (duration == DurationMs::ZERO
            || rights.sender_limit.is_some_and(|limit| used >= limit)
            || !budgets.try_consume(now, sender, recipient, group, role))
    {
        return Ok(WakeGrant {
            requested,
            granted: WakeLevel::None,
            reason: Some(WakeReason::RateLimit),
            coalesced: false,
            coalesced_level: None,
        });
    }
    if charge {
        budgets.role_charges.insert(sender, window.charged());
        choice.pay(budgets);
    }
    if let Some(covering_level) = covering {
        return Ok(WakeGrant {
            requested,
            granted: WakeLevel::None,
            reason: reason.or(Some(WakeReason::RateLimit)),
            coalesced: true,
            coalesced_level: Some(covering_level.min(granted)),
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

/// Resolves a role address to one claimant (anycast) or every member (multicast). Configure `fanout_cap` at or below [`MAX_WAKE_TARGETS`]; exceeding either bound returns `overloaded` before constructing a signed wake request.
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
        if all_members.len() > fanout_cap.min(MAX_WAKE_TARGETS) {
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
    let offered = requested
        .min(broker_granted.unwrap_or(WakeLevel::None))
        .min(consent_ceiling)
        .min(local_policy_ceiling);
    role_rights.authorized_level(offered, target)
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
    /// Current decision time, injected by the endpoint driver.
    pub now: Timestamp,
    /// Deadline selected by the adapter; must be strictly after `now` when dispatching an interrupt.
    pub interrupt_deadline: Timestamp,
    /// Immutable expiry derived from the verified message lifetime by the retention driver.
    /// Use the maximum timestamp for messages without a time ceiling. Never use a broker's
    /// delivery timestamp or a new deadline on replay. Dedup records are safe to prune only
    /// after this instant, when the message can no longer dispatch.
    pub expires_at: Timestamp,
}

/// The action an endpoint may take after validation and the wake minimum.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DispatchDecision {
    /// A burned or expired message is discarded and all of its flags deleted.
    Discarded { outcome: Outcome },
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

/// Endpoint state for replay deduplication and content-free push-ping rate limiting. The driver
/// persists this state with inbox/dispatch updates. Never evict a live ID to make space: doing so
/// would let a hostile broker replay it into a second model run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointWakeState {
    seen: BTreeMap<HeaderDigest, Timestamp>,
    capacity: usize,
    /// Local limiter for content-free pings. A ping can only lead to a fetch.
    pub pings: PingLimiter,
}

impl EndpointWakeState {
    /// Creates endpoint state with the supplied ping budget. Size `capacity` for the endpoint's lifetime message volume, including inbox-only deliveries and messages without an expiry; exhaustion refuses new IDs with `overloaded` rather than evicting live replay protection.
    ///
    /// The driver must persist the dedup table atomically with inbox/dispatch updates and submit verified burns through [`DispatchGate::Burned`] to remove their entries. Replays of burned messages must keep that gate. Apart from burns, entries are removed only after their immutable, verified expiry.
    pub fn new(ping_budget: WakeBudget, capacity: usize) -> Self {
        Self {
            seen: BTreeMap::new(),
            capacity,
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
    decide_dispatch(Some(state), &input)
}

/// Apply the same gates where replay protection belongs to a durable, sequenced
/// inbox. Its driver records the decision and charge in one transaction (§11.4).
pub fn dispatch_inbox(input: &DispatchInput<'_>) -> Result<DispatchDecision, WakeError> {
    decide_dispatch(None, input)
}

fn decide_dispatch(
    mut state: Option<&mut EndpointWakeState>,
    input: &DispatchInput<'_>,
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
    match input.gate {
        DispatchGate::Burned => {
            if let Some(state) = state {
                state.seen.remove(&input.message_id);
            }
            return Ok(DispatchDecision::Discarded {
                outcome: Outcome::BurnedBeforeDelivery,
            });
        }
        DispatchGate::Held => {
            return Ok(DispatchDecision::Held { flags: input.flags });
        }
        DispatchGate::Ready => {}
    }

    if let Some(state) = &mut state {
        state.seen.retain(|_, expires_at| input.now < *expires_at);
    }
    if input.now >= input.expires_at {
        return Ok(DispatchDecision::Discarded {
            outcome: Outcome::ExpiredUndelivered,
        });
    }
    if state
        .as_ref()
        .is_some_and(|state| state.seen.contains_key(&input.message_id))
    {
        return Ok(DispatchDecision::Duplicate);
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
    if level == WakeLevel::Interrupt && input.interrupt_deadline <= input.now {
        return Err(WakeError::InvalidHeader);
    }
    if let Some(state) = state {
        if state.seen.len() >= state.capacity {
            return Err(WakeError::Overloaded);
        }
        state.seen.insert(input.message_id, input.expires_at);
    }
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

/// Persist charges separately from the operator's current limit (§11.4).
#[derive(Default, Serialize, Deserialize)]
pub struct PingHistory {
    started: Option<Timestamp>,
    used: u32,
}

impl PingLimiter {
    /// Apply this limiter's current policy to the device's durable charges.
    pub fn admit_with_history(&self, now: Timestamp, history: &mut PingHistory) -> PingDecision {
        let mut limiter = self.clone();
        limiter.budget.window_started = history.started;
        limiter.budget.used = history.used;
        let decision = limiter.admit(now);
        history.started = limiter.budget.window_started;
        history.used = limiter.budget.used;
        decision
    }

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

    /// The participants counted so far.
    pub fn arrived(&self) -> &BTreeSet<PrincipalId> {
        &self.arrived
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

/// Cycle detection over authenticated wakes, scoped to one space. Drivers record each non-duplicate granted wake once. Self-wakes are ignored; a cycle must repeat every edge at least `min_traversals` times without an inactivity gap of `window` on that edge. State exhaustion fails closed with `overloaded`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeCycleDetector {
    edges: BTreeMap<PrincipalId, BTreeMap<PrincipalId, (Timestamp, u64)>>,
    quarantined: BTreeSet<PrincipalId>,
    window: DurationMs,
    max_edges: usize,
    min_traversals: u64,
}

impl Default for WakeCycleDetector {
    fn default() -> Self {
        Self::new(
            DurationMs::from_secs(120),
            4096,
            rtk_types::defaults::MAX_AUTO_REPLY_DEPTH,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CycleDecision {
    Allowed,
    Quarantine(BTreeSet<PrincipalId>),
}

impl WakeCycleDetector {
    /// Sets the per-edge inactivity window, graph capacity and repetition threshold. Defaults allow two minutes between traversals and require `MAX_AUTO_REPLY_DEPTH` traversals of every cycle edge. A zero window or threshold refuses observations with `overloaded`.
    pub const fn new(window: DurationMs, max_edges: usize, min_traversals: u64) -> Self {
        Self {
            edges: BTreeMap::new(),
            quarantined: BTreeSet::new(),
            window,
            max_edges,
            min_traversals,
        }
    }

    /// Admission before charging a wake. Saturation leaves existing senders
    /// running and new edges inbox-only until the first inactive edge expires.
    pub fn can_track(&self, now: Timestamp, sender: PrincipalId, recipient: PrincipalId) -> bool {
        sender == recipient
            || self
                .edges
                .get(&sender)
                .is_some_and(|out| out.contains_key(&recipient))
            || self.edges.values().map(BTreeMap::len).sum::<usize>() < self.max_edges
            || self
                .edges
                .values()
                .flat_map(BTreeMap::values)
                .any(|(last, _)| now.saturating_since(*last) >= self.window)
    }

    pub fn record_edge(
        &mut self,
        now: Timestamp,
        sender: PrincipalId,
        recipient: PrincipalId,
    ) -> Result<CycleDecision, WakeError> {
        if sender == recipient {
            return Ok(CycleDecision::Allowed);
        }
        self.edges.retain(|_, outgoing| {
            outgoing.retain(|_, (last_seen, _)| now.saturating_since(*last_seen) < self.window);
            !outgoing.is_empty()
        });
        if self.window == DurationMs::ZERO || self.min_traversals == 0 {
            return Err(WakeError::Overloaded);
        }
        let present = self
            .edges
            .get(&sender)
            .is_some_and(|outgoing| outgoing.contains_key(&recipient));
        if !present && self.edges.values().map(BTreeMap::len).sum::<usize>() >= self.max_edges {
            return Err(WakeError::Overloaded);
        }
        let (last_seen, count) = self
            .edges
            .entry(sender)
            .or_default()
            .entry(recipient)
            .or_insert((now, 0));
        *last_seen = (*last_seen).max(now);
        *count = count.saturating_add(1);
        if *count < self.min_traversals {
            return Ok(CycleDecision::Allowed);
        }
        let Some(participants) = find_path(&self.edges, recipient, sender, self.min_traversals)
        else {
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

    /// A quarantine ends once no stopped participant has tried to wake another for a whole
    /// detection window. A device sees only its own edges, a broker those of the whole space; the
    /// rule is the same. Old observations of the loop go with it, so they cannot stop it again.
    pub fn release_quiet(&mut self, now: Timestamp) -> Vec<PrincipalId> {
        let stopped = &self.quarantined;
        let recent = |from: &PrincipalId, to: &PrincipalId| {
            self.edges
                .get(from)
                .and_then(|edges| edges.get(to))
                .is_some_and(|&(at, _)| at <= now && now.saturating_since(at) < self.window)
        };
        let released: Vec<_> = stopped
            .iter()
            .filter(|one| {
                !stopped
                    .iter()
                    .any(|other| recent(one, other) || recent(other, one))
            })
            .copied()
            .collect();
        for one in &released {
            self.edges.remove(one);
            for outgoing in self.edges.values_mut() {
                outgoing.remove(one);
            }
            self.quarantined.remove(one);
        }
        self.edges.retain(|_, outgoing| !outgoing.is_empty());
        released
    }

    /// A broker calls this before it grants a wake. It ends a quarantine that has been quiet long
    /// enough, and an attempt between two participants that are still stopped breaks the quiet.
    pub fn attempt(
        &mut self,
        now: Timestamp,
        sender: PrincipalId,
        recipient: PrincipalId,
    ) -> Vec<PrincipalId> {
        let released = self.release_quiet(now);
        if sender != recipient
            && self.is_quarantined(sender)
            && self.is_quarantined(recipient)
            && self.can_track(now, sender, recipient)
        {
            let (last, _) = self
                .edges
                .entry(sender)
                .or_default()
                .entry(recipient)
                .or_insert((now, 0));
            *last = (*last).max(now);
        }
        released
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
    edges: &BTreeMap<PrincipalId, BTreeMap<PrincipalId, (Timestamp, u64)>>,
    from: PrincipalId,
    target: PrincipalId,
    min_traversals: u64,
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
                if *traversals >= min_traversals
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

/// Depth for display and automatic reply decisions (§6.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplyDepth {
    pub depth: u32,
    pub verified: bool,
}

/// A held ancestor supplies its authenticated reference and its own reply target.
/// A missing ancestor leaves only the sender's claim. A bounded walk of a long
/// intact chain retains its lower bound without claiming an exact depth.
pub fn reply_depth<E>(
    claimed: u32,
    mut parent: Option<MessageRef>,
    mut lookup: impl FnMut(MessageRef) -> Result<Option<(MessageRef, Option<MessageRef>)>, E>,
) -> Result<ReplyDepth, E> {
    let mut depth = 0;
    while let Some(target) = parent {
        depth += 1;
        if depth > 64 {
            return Ok(ReplyDepth {
                depth: claimed.max(depth),
                verified: false,
            });
        }
        match lookup(target)? {
            Some((held, next)) if held == target => parent = next,
            _ => {
                return Ok(ReplyDepth {
                    depth: claimed,
                    verified: false,
                });
            }
        }
    }
    Ok(ReplyDepth {
        depth: claimed.max(depth),
        verified: true,
    })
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

/// A resolved mention target. The SDK supplies the recorded-epoch roster for role/group entries;
/// wire parsing and the role's display name remain in `rtk-proto`/`rtk-sdk`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MentionTarget {
    Principal(PrincipalId),
    Role { membership_epoch: Generation },
    Group,
}

/// Per-member facts from the SDK's scoped roster and the recipient's consent manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MentionRecipient {
    pub principal: PrincipalId,
    /// False for non-members and for members outside the resolver's authorized scope.
    pub in_roster: bool,
    pub subscribed: bool,
    pub pull_allowed: bool,
    pub max_level: NotificationLevel,
    pub policy_allows: bool,
}

/// Mention decisions borrow already-resolved membership; they do not deserialize unbounded
/// copies of wire rosters. A mention grants no wake authority.
#[derive(Clone, Copy, Debug)]
pub struct MentionRequest<'a> {
    pub target: MentionTarget,
    pub recipients: &'a [MentionRecipient],
    pub mention_all_right: bool,
    pub multicast_right: bool,
    /// Explicit sender-signed wake request; a mention alone cannot supply targets.
    pub wake: &'a WakeRequest,
    pub claimant: Option<PrincipalId>,
}

/// Non-member, out-of-scope, policy and flood-limit denials use the same result (§6.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MentionStatus {
    Notified,
    ValidNotDelivered,
    NotNotified,
}

impl MentionStatus {
    pub const fn outcome(self) -> Option<Outcome> {
        match self {
            Self::Notified => None,
            Self::ValidNotDelivered => Some(Outcome::ValidNotDelivered),
            Self::NotNotified => Some(Outcome::NotNotifiedRecipientPolicy),
        }
    }
}

/// What a mention resolves to for the mentioner (§6.8, Appendix C). Every failure cause
/// (not in the roster, out of scope, the target's consent, a flood limit) is the one uniform
/// `mention-unresolved`; a roster member who does not follow the thread is `valid, not
/// delivered`. Only a target that explicitly reveals its rule can identify a refusal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MentionResult {
    /// Valid: the target is in the roster at this epoch and its endpoint reported nothing else.
    Valid,
    /// `valid, not delivered`: a roster member not subscribed to the thread; the mentioner may
    /// offer it a subscription request.
    ValidNotDelivered,
    /// `mention-unresolved`: plain text that never notifies and never admits.
    Unresolved,
    /// A refusal the named recipient chose to explain to the mentioning device (§12.9).
    Revealed { reason: String },
}

impl MentionResult {
    /// The typed outcome the mentioner is shown, if any.
    pub fn outcome(&self) -> Option<Outcome> {
        match self {
            MentionResult::Valid => None,
            MentionResult::ValidNotDelivered => Some(Outcome::ValidNotDelivered),
            MentionResult::Unresolved => Some(Outcome::MentionUnresolved),
            MentionResult::Revealed { .. } => Some(Outcome::NotNotifiedRecipientPolicy),
        }
    }
}

impl From<MentionStatus> for MentionResult {
    fn from(status: MentionStatus) -> Self {
        match status {
            MentionStatus::Notified => Self::Valid,
            MentionStatus::ValidNotDelivered => Self::ValidNotDelivered,
            MentionStatus::NotNotified => Self::Unresolved,
        }
    }
}

/// Local per-member effects, with any separate wake refusal kept apart from free local flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MentionResolution {
    pub statuses: BTreeMap<PrincipalId, MentionStatus>,
    pub flag_targets: BTreeSet<PrincipalId>,
    /// Candidate wake levels capped by mention consent. The broker and endpoint must still run
    /// their ordinary wake-right/budget/consent checks; these candidates are not grants.
    pub wake_targets: BTreeMap<PrincipalId, WakeLevel>,
    pub wake_outcome: Option<Outcome>,
    pub role_membership_epoch: Option<Generation>,
}

/// One group/role mention consumes one flood-limit token, independently of its member count and
/// of wake budgets. A flood refusal has the same opaque result as other mention refusals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MentionRateLimiter {
    group_budget: WakeBudget,
    role_budget: WakeBudget,
}

impl MentionRateLimiter {
    pub fn new(budget: WakeBudget) -> Self {
        Self {
            group_budget: budget.clone(),
            role_budget: budget,
        }
    }

    /// Whether anything taken from it still counts at `now`. If not, it is as good as a new one.
    pub fn counts_at(&self, now: Timestamp) -> bool {
        [&self.group_budget, &self.role_budget]
            .iter()
            .any(|budget| budget.active_start(now).is_some())
    }
}

/// What a gateway delegate or a bridge-asserted identity learns about a principal (§6.8). It gets
/// no roster: a member that has not appeared in a thread it may read resolves as an outsider does.
pub fn resolve_scoped_mention<E>(
    member: bool,
    readable: &BTreeSet<ThreadId>,
    mut appeared: impl FnMut(&ThreadId) -> Result<bool, E>,
) -> Result<MentionResult, E> {
    if member {
        for thread in readable {
            if appeared(thread)? {
                return Ok(MentionResult::Valid);
            }
        }
    }
    Ok(MentionResult::Unresolved)
}

pub fn resolve_mention(
    now: Timestamp,
    request: &MentionRequest<'_>,
    mention_rate: &mut MentionRateLimiter,
    fanout_cap: usize,
) -> Result<MentionResolution, WakeError> {
    let (admitted, epoch) = match request.target {
        MentionTarget::Principal(_) => (true, None),
        MentionTarget::Role { membership_epoch } => (
            mention_rate.role_budget.try_take(now, 1),
            Some(membership_epoch),
        ),
        MentionTarget::Group => {
            if !request.mention_all_right {
                return Err(WakeError::MentionRightRequired);
            }
            (mention_rate.group_budget.try_take(now, 1), None)
        }
    };
    let mut result = MentionResolution {
        statuses: BTreeMap::new(),
        flag_targets: BTreeSet::new(),
        wake_targets: BTreeMap::new(),
        wake_outcome: None,
        role_membership_epoch: epoch,
    };
    if let MentionTarget::Principal(principal) = request.target {
        result
            .statuses
            .insert(principal, MentionStatus::NotNotified);
    }
    let mut seen = BTreeSet::new();
    for recipient in request.recipients {
        if let MentionTarget::Principal(principal) = request.target
            && principal != recipient.principal
        {
            continue;
        }
        if !seen.insert(recipient.principal) {
            return Err(WakeError::InvalidHeader);
        }
        let status = if !admitted
            || !recipient.in_roster
            || !recipient.policy_allows
            || recipient.max_level == NotificationLevel::Delivered
        {
            MentionStatus::NotNotified
        } else if !recipient.subscribed && !recipient.pull_allowed {
            MentionStatus::ValidNotDelivered
        } else {
            MentionStatus::Notified
        };
        result.statuses.insert(recipient.principal, status);
        if status != MentionStatus::Notified {
            continue;
        }
        result.flag_targets.insert(recipient.principal);
        if let NotificationLevel::Wake(ceiling) = recipient.max_level {
            let level = request.wake.wake_requested().min(ceiling);
            if level != WakeLevel::None && request.wake.targets(recipient.principal) {
                result.wake_targets.insert(recipient.principal, level);
            }
        }
    }
    if matches!(request.target, MentionTarget::Group) && !request.multicast_right {
        if !result.wake_targets.is_empty() {
            result.wake_outcome = Some(WakeError::MulticastRightRequired.outcome());
            result.wake_targets.clear();
        }
    } else if matches!(request.target, MentionTarget::Role { .. }) && !request.multicast_right {
        let selected = request.claimant.and_then(|claimant| {
            result
                .wake_targets
                .get(&claimant)
                .map(|level| (claimant, *level))
        });
        if !result.wake_targets.is_empty() && selected.is_none() {
            result.wake_outcome = Some(Outcome::NoWillingExecutor);
        }
        result.wake_targets.clear();
        result.wake_targets.extend(selected);
    }
    if result.wake_targets.len() > fanout_cap {
        result.wake_targets.clear();
        result.wake_outcome = Some(Outcome::Overloaded);
    }
    Ok(result)
}

/// Durable §11.2/§11.5 history of a broker space. Only sender and recipient
/// buckets are configured by the broker. Names and operator limits stay out of
/// the checkpoint, so a restart uses today's limits with the actual charges.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct WakeHistory {
    charges: Vec<(PrincipalId, bool, Timestamp, u32)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    role_charges: BTreeMap<PrincipalId, DispatchWindow>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    loan_charges: BTreeMap<WakeLoanId, DispatchWindow>,
    covering: BTreeMap<PrincipalId, (Timestamp, WakeLevel)>,
    edges: BTreeMap<PrincipalId, BTreeMap<PrincipalId, (Timestamp, u64)>>,
    quarantined: BTreeSet<PrincipalId>,
}

impl WakeHistory {
    /// Apply changes at publication even when nobody asks for another
    /// wake before the old deadline (§11.3).
    pub fn realign(&mut self, at: Timestamp, duration: impl Fn(PrincipalId) -> DurationMs) {
        self.role_charges.retain(|sender, window| {
            window.realign(at, duration(*sender));
            window.contains(at)
        });
    }

    pub fn capture(
        budgets: &WakeBudgetLedger,
        coalescer: &WakeCoalescer,
        cycles: &WakeCycleDetector,
        now: Timestamp,
    ) -> Self {
        let charges = budgets
            .buckets
            .iter()
            .filter_map(|(key, budget)| {
                let (principal, sender) = match key {
                    BudgetKey::Sender(p) => (*p, true),
                    BudgetKey::Recipient(p) => (*p, false),
                    _ => return None,
                };
                Some((principal, sender, budget.active_start(now)?, budget.used))
            })
            .collect();
        Self {
            charges,
            role_charges: budgets
                .role_charges
                .iter()
                .filter(|(_, w)| w.contains(now))
                .map(|(p, w)| (*p, *w))
                .collect(),
            loan_charges: budgets
                .loan_charges
                .iter()
                .filter(|(_, w)| w.contains(now))
                .map(|(id, w)| (*id, *w))
                .collect(),
            covering: coalescer.entries.clone(),
            edges: cycles.edges.clone(),
            quarantined: cycles.quarantined.clone(),
        }
    }

    pub fn restore(
        self,
        sender: WakeBudget,
        recipient: WakeBudget,
        window: DurationMs,
    ) -> (WakeBudgetLedger, WakeCoalescer, WakeCycleDetector) {
        let mut ledger = WakeBudgetLedger::new(sender, recipient);
        ledger.role_charges = self.role_charges;
        ledger.loan_charges = self.loan_charges;
        for (principal, sending, started, used) in self.charges {
            let (key, mut bucket) = if sending {
                (BudgetKey::Sender(principal), ledger.default_sender.clone())
            } else {
                (
                    BudgetKey::Recipient(principal),
                    ledger.default_recipient.clone(),
                )
            };
            bucket.window_started = Some(started);
            bucket.used = used;
            ledger.buckets.insert(key, bucket);
        }
        (
            ledger,
            WakeCoalescer {
                window,
                entries: self.covering,
            },
            WakeCycleDetector {
                edges: self.edges,
                quarantined: self.quarantined,
                ..Default::default()
            },
        )
    }
}
