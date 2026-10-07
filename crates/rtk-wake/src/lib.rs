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
//! and [`notification_effect`] keeps Delivered, Flag and Wake costs distinct.
#![forbid(unsafe_code)]

use rtk_types::{
    DurationMs, Generation, HasOutcome, HeaderDigest, Kind, MessageRef, Outcome, PrincipalId,
    RequestId, SecretHandleId, Seq, Timestamp, WakeLevel, WakeReason, WakeTier,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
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
    /// A file-drop item did not pass sidecar signature verification.
    UnverifiedFile,
    /// A secret value was offered to a file drop; only its handle may be written.
    SecretValueInFileDrop,
    /// A hop count is inconsistent with its parent or exceeds the configured limit.
    InvalidAncestry,
    /// A quorum declaration is not k-of-n.
    InvalidQuorum,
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
            Self::UnverifiedFile => "file-drop message is not verified",
            Self::SecretValueInFileDrop => "secret value cannot be written to file drop",
            Self::InvalidAncestry => "invalid wake ancestry",
            Self::InvalidQuorum => "invalid quorum wake",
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
            Self::UnverifiedFile => Outcome::SignatureInvalid,
            Self::MentionRightRequired | Self::SecretValueInFileDrop => Outcome::PolicyDenied,
            Self::InvalidHeader => Outcome::HeaderMismatch,
            Self::Unvalidated => Outcome::SignatureInvalid,
            Self::InvalidAncestry => Outcome::PolicyDenied,
            Self::InvalidQuorum | Self::InputTooLarge => Outcome::Malformed,
        }
    }
}

/// The sender-signed wake fields in a message header. The broker must not mutate this value;
/// its grant is returned separately in [`BrokerWakeGrant`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeRequest {
    /// The level the sender asks for.
    pub wake_requested: WakeLevel,
    /// Principals in the header's audience that the sender asks to wake.
    pub wake_targets: BTreeSet<PrincipalId>,
}

impl WakeRequest {
    /// Builds a request and rejects the one invalid shape defined by §11.1: `none` with
    /// targets (or a non-`none` request without a target).
    pub fn new(
        wake_requested: WakeLevel,
        targets: impl IntoIterator<Item = PrincipalId>,
    ) -> Result<Self, WakeError> {
        let wake_targets: BTreeSet<_> = targets.into_iter().collect();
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

    /// Checks the header invariant that every wake target is in the public audience.
    pub fn validate_audience(&self, audience: &BTreeSet<PrincipalId>) -> Result<(), WakeError> {
        if self.wake_targets.is_subset(audience) {
            Ok(())
        } else {
            Err(WakeError::InvalidHeader)
        }
    }

    /// Whether this request asks for a wake.
    pub fn is_wake(&self) -> bool {
        self.wake_requested != WakeLevel::None
    }
}

/// Compatibility names used by send and protocol callers.
pub type WakeMode = WakeRequest;
/// Compatibility name for the sender-side mode.
pub type SendWakeMode = WakeRequest;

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
    /// The per-space sequence at which this proof became effective.
    pub effective_at: Option<Seq>,
}

impl WakeRights {
    /// No wake rights.
    pub fn none() -> Self {
        Self {
            ceiling: WakeLevel::None,
            interrupt: false,
            multicast: false,
            targets: WakeTargetScope::default(),
            effective_at: None,
        }
    }

    /// Unrestricted rights for a trusted role snapshot. The caller still supplies budgets.
    pub fn unrestricted(ceiling: WakeLevel) -> Self {
        Self {
            ceiling,
            interrupt: ceiling == WakeLevel::Interrupt,
            multicast: false,
            targets: WakeTargetScope::Any,
            effective_at: None,
        }
    }

    /// Whether this proof is valid for a sequenced message.
    pub fn is_effective_for(&self, message_seq: Option<Seq>) -> bool {
        match (self.effective_at, message_seq) {
            (Some(at), Some(message)) => message >= at,
            (Some(_), None) => false,
            (None, _) => true,
        }
    }

    /// The maximum level this proof authorizes for `requested` and `target`.
    pub fn authorized_level(&self, requested: WakeLevel, target: PrincipalId) -> WakeLevel {
        if requested == WakeLevel::None || !self.targets.allows(target) {
            return WakeLevel::None;
        }
        let ceiling = if requested == WakeLevel::Interrupt && !self.interrupt {
            WakeLevel::Urgent.min(self.ceiling)
        } else {
            self.ceiling
        };
        requested.min(ceiling)
    }

    /// Whether the proof permits a role multicast.
    pub const fn allows_multicast(&self) -> bool {
        self.multicast
    }
}

/// An authenticated role proof supplied by an endpoint. The proof bytes and signature are
/// verified by the caller; this value records the already-verified effective rights.
pub type RoleProof = WakeRights;
/// Name used by broker callers when passing effective rights.
pub type EffectiveWakeRights = WakeRights;

/// The adapter mechanism represented by a member's wake tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WakeTierMechanism {
    /// Native SDK inside a controlled runtime.
    Native,
    /// Lifecycle hook at a turn boundary.
    Hook,
    /// Tested PTY wrapper at a positively recognized idle prompt.
    ProcessWrapper,
    /// Headless activation run.
    Activation,
    /// Skill or tool polling only.
    Polling,
    /// Sidecar-verified file drop.
    FileDrop,
    /// Human channel, webhook or bridge.
    BestEffort,
}

/// Static data for tiers A–G. Dormancy and whether a run is currently active are never part of
/// this value or published to the directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeTierInfo {
    /// The tier.
    pub tier: WakeTier,
    /// How the adapter reaches it.
    pub mechanism: WakeTierMechanism,
    /// Whether a validated wake can start or resume semantic work.
    pub semantic_wake: bool,
    /// Whether a fresh run can be launched by the adapter.
    pub launches_run: bool,
    /// The receipt state a compliant adapter reports, when it can report one.
    pub receipt: Option<&'static str>,
}

/// Returns the fixed tier data from §17.1.
pub const fn wake_tier_info(tier: WakeTier) -> WakeTierInfo {
    match tier {
        WakeTier::A => WakeTierInfo {
            tier,
            mechanism: WakeTierMechanism::Native,
            semantic_wake: true,
            launches_run: false,
            receipt: Some("injected-into-context"),
        },
        WakeTier::B => WakeTierInfo {
            tier,
            mechanism: WakeTierMechanism::Hook,
            semantic_wake: true,
            launches_run: false,
            receipt: Some("injected-into-context"),
        },
        WakeTier::C => WakeTierInfo {
            tier,
            mechanism: WakeTierMechanism::ProcessWrapper,
            semantic_wake: true,
            launches_run: false,
            receipt: Some("written-to-pty"),
        },
        WakeTier::D => WakeTierInfo {
            tier,
            mechanism: WakeTierMechanism::Activation,
            semantic_wake: true,
            launches_run: true,
            receipt: Some("injected-into-context"),
        },
        WakeTier::E => WakeTierInfo {
            tier,
            mechanism: WakeTierMechanism::Polling,
            semantic_wake: false,
            launches_run: false,
            receipt: None,
        },
        WakeTier::F => WakeTierInfo {
            tier,
            mechanism: WakeTierMechanism::FileDrop,
            semantic_wake: false,
            launches_run: false,
            receipt: None,
        },
        WakeTier::G => WakeTierInfo {
            tier,
            mechanism: WakeTierMechanism::BestEffort,
            semantic_wake: true,
            launches_run: false,
            receipt: None,
        },
    }
}

/// A broker's separately authenticated delivery annotation. `authenticated` is a result of
/// signature verification by the broker client; rtk-wake intentionally has no crypto or I/O.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerWakeGrant {
    /// The granted level in the delivery annotation.
    pub wake_granted: WakeLevel,
    /// The annotation's broker-authentication status, established by the caller.
    pub authenticated: bool,
}

impl BrokerWakeGrant {
    /// A grant produced by a trusted broker path.
    pub const fn authenticated(wake_granted: WakeLevel) -> Self {
        Self {
            wake_granted,
            authenticated: true,
        }
    }

    /// An absent or unverified grant. Endpoints fail closed to `none`.
    pub const fn unverified() -> Self {
        Self {
            wake_granted: WakeLevel::None,
            authenticated: false,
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
    /// Whether this message joined an existing coalesced wake window.
    pub coalesced: bool,
}

impl WakeGrant {
    /// The typed outcome visible in the sender receipt, if the wake was reduced.
    pub fn outcome(&self) -> Option<Outcome> {
        if self.coalesced {
            return None;
        }
        if self.granted == self.requested && !self.coalesced {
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

    /// The receipt text required by §11.2. Coalescing is explicit so it is never silent.
    pub fn receipt_reason(&self) -> Option<String> {
        if self.coalesced {
            return Some("coalesced".to_owned());
        }
        self.outcome()
            .map(|outcome| format!("delivered, {outcome}"))
    }
}

/// The annotation fields that are signed by a broker in the wire protocol. Signing is left
/// to the broker; this is only the pure data returned by the decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeAnnotation {
    /// Sequence of the delivery, when the broker has one.
    pub sequence: Option<Seq>,
    /// Sequencer generation, when the broker has one.
    pub generation: Option<Generation>,
    /// Delivery timestamp supplied by the driver.
    pub delivered_at: Timestamp,
    /// The separately authenticated wake grant.
    pub wake_granted: WakeLevel,
}

/// A fixed-window counter used for sender, recipient, group, role and ping limits. A zero
/// capacity is a valid policy that denies every wake. Values are operational policy; the
/// security bound for dependent guarantees remains the registry in `rtk-types`.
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

    /// The configured capacity.
    pub const fn capacity(&self) -> u32 {
        self.capacity
    }

    /// The number of tokens still available without advancing time.
    pub const fn remaining(&self) -> u32 {
        self.capacity.saturating_sub(self.used)
    }

    /// Returns the remaining tokens at `now`, resetting an expired window.
    pub fn available_at(&mut self, now: Timestamp) -> u32 {
        self.reset_if_expired(now);
        self.remaining()
    }

    fn reset_if_expired(&mut self, now: Timestamp) {
        let Some(started) = self.window_started else {
            return;
        };
        if self.window.as_millis() == 0
            || now.saturating_since(started).as_millis() >= self.window.as_millis()
        {
            self.used = 0;
            self.window_started = None;
        }
    }

    /// Consumes `amount` tokens, returning false without consuming when the budget is short.
    pub fn try_take(&mut self, now: Timestamp, amount: u32) -> bool {
        self.reset_if_expired(now);
        if amount > self.remaining() {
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

/// Hierarchical sender/recipient/group/role wake budgets. Missing buckets mean that level of
/// policy is not configured and therefore does not consume a token.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeBudgetLedger {
    sender: BTreeMap<PrincipalId, WakeBudget>,
    recipient: BTreeMap<PrincipalId, WakeBudget>,
    group: BTreeMap<String, WakeBudget>,
    role: BTreeMap<String, WakeBudget>,
}

impl WakeBudgetLedger {
    /// Sets a sender bucket.
    pub fn set_sender(&mut self, principal: PrincipalId, budget: WakeBudget) {
        self.sender.insert(principal, budget);
    }

    /// Sets a recipient bucket.
    pub fn set_recipient(&mut self, principal: PrincipalId, budget: WakeBudget) {
        self.recipient.insert(principal, budget);
    }

    /// Sets a group-address bucket.
    pub fn set_group(&mut self, group: impl Into<String>, budget: WakeBudget) {
        self.group.insert(group.into(), budget);
    }

    /// Sets a role-address bucket.
    pub fn set_role(&mut self, role: impl Into<String>, budget: WakeBudget) {
        self.role.insert(role.into(), budget);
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
        let mut possible = true;
        if let Some(bucket) = self.sender.get_mut(&sender) {
            bucket.available_at(now);
            possible &= bucket.remaining() >= 1;
        }
        if let Some(bucket) = self.recipient.get_mut(&recipient) {
            bucket.available_at(now);
            possible &= bucket.remaining() >= 1;
        }
        if let Some(key) = group
            && let Some(bucket) = self.group.get_mut(key)
        {
            bucket.available_at(now);
            possible &= bucket.remaining() >= 1;
        }
        if let Some(key) = role
            && let Some(bucket) = self.role.get_mut(key)
        {
            bucket.available_at(now);
            possible &= bucket.remaining() >= 1;
        }
        if !possible {
            return false;
        }
        if let Some(bucket) = self.sender.get_mut(&sender) {
            let _ = bucket.try_take(now, 1);
        }
        if let Some(bucket) = self.recipient.get_mut(&recipient) {
            let _ = bucket.try_take(now, 1);
        }
        if let Some(key) = group
            && let Some(bucket) = self.group.get_mut(key)
        {
            let _ = bucket.try_take(now, 1);
        }
        if let Some(key) = role
            && let Some(bucket) = self.role.get_mut(key)
        {
            let _ = bucket.try_take(now, 1);
        }
        true
    }
}

/// State for the per-recipient wake window. All messages in a live window share one wake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeCoalescer {
    window: DurationMs,
    entries: BTreeMap<PrincipalId, CoalescedWake>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CoalescedWake {
    started: Timestamp,
    messages: u32,
}

/// Result of admitting one message to a wake window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CoalesceResult {
    /// This is the first message in the window and should create a wake.
    NewWake,
    /// The message joins the existing wake and is included in its briefing.
    Coalesced { message_count: u32 },
}

impl WakeCoalescer {
    /// A coalescer with `window` duration.
    pub fn new(window: DurationMs) -> Self {
        Self {
            window,
            entries: BTreeMap::new(),
        }
    }

    /// Adds one message for `recipient` to its window.
    pub fn observe(&mut self, now: Timestamp, recipient: PrincipalId) -> CoalesceResult {
        if let Some(entry) = self.entries.get_mut(&recipient)
            && self.window.as_millis() > 0
            && now.saturating_since(entry.started).as_millis() < self.window.as_millis()
        {
            entry.messages = entry.messages.saturating_add(1);
            return CoalesceResult::Coalesced {
                message_count: entry.messages,
            };
        }
        self.entries.insert(
            recipient,
            CoalescedWake {
                started: now,
                messages: 1,
            },
        );
        CoalesceResult::NewWake
    }

    /// Drops a recipient's window, for example after the activation consumed its briefing.
    pub fn clear(&mut self, recipient: PrincipalId) {
        self.entries.remove(&recipient);
    }
}

/// Computes a broker grant for one recipient. The caller signs the returned level in its
/// delivery annotation and sends the receipt to the sender.
#[allow(clippy::too_many_arguments)] // each argument is an independent authenticated policy input
pub fn grant_wake(
    now: Timestamp,
    sender: PrincipalId,
    recipient: PrincipalId,
    request: &WakeRequest,
    rights: &WakeRights,
    consent_ceiling: WakeLevel,
    quiet_hours_ceiling: WakeLevel,
    budgets: &mut WakeBudgetLedger,
    coalescer: &mut WakeCoalescer,
    group: Option<&str>,
    role: Option<&str>,
) -> Result<WakeGrant, WakeError> {
    if request.wake_requested == WakeLevel::None {
        return Ok(WakeGrant {
            requested: WakeLevel::None,
            granted: WakeLevel::None,
            reason: None,
            coalesced: false,
        });
    }
    if !request.wake_targets.contains(&recipient) {
        return Err(WakeError::InvalidHeader);
    }

    let authorized = rights.authorized_level(request.wake_requested, recipient);
    if authorized == WakeLevel::None {
        return Ok(WakeGrant {
            requested: request.wake_requested,
            granted: WakeLevel::None,
            reason: Some(WakeReason::NoRight),
            coalesced: false,
        });
    }

    let mut granted = authorized;
    let mut reason = (granted < request.wake_requested).then_some(WakeReason::NoRight);
    if consent_ceiling < granted {
        granted = consent_ceiling;
        reason = Some(WakeReason::RecipientPolicy);
    }
    if quiet_hours_ceiling < granted {
        granted = quiet_hours_ceiling;
        reason = Some(WakeReason::RateLimit);
    }
    if granted == WakeLevel::None {
        return Ok(WakeGrant {
            requested: request.wake_requested,
            granted,
            reason,
            coalesced: false,
        });
    }

    if let CoalesceResult::Coalesced { .. } = coalescer.observe(now, recipient) {
        return Ok(WakeGrant {
            requested: request.wake_requested,
            granted: WakeLevel::None,
            reason: None,
            coalesced: true,
        });
    }
    if !budgets.try_consume(now, sender, recipient, group, role) {
        coalescer.clear(recipient);
        return Ok(WakeGrant {
            requested: request.wake_requested,
            granted: WakeLevel::None,
            reason: Some(WakeReason::RateLimit),
            coalesced: false,
        });
    }
    Ok(WakeGrant {
        requested: request.wake_requested,
        granted,
        reason,
        coalesced: false,
    })
}

/// Computes grants for every target in a request. A failed fan-out decision does not partially
/// consume the supplied hygiene state: grants are evaluated on a clone and committed together.
#[allow(clippy::too_many_arguments)] // mirrors the per-delivery broker decision inputs
pub fn grant_wakes(
    now: Timestamp,
    sender: PrincipalId,
    request: &WakeRequest,
    rights: &WakeRights,
    consent_ceiling: WakeLevel,
    quiet_hours_ceiling: WakeLevel,
    budgets: &mut WakeBudgetLedger,
    coalescer: &mut WakeCoalescer,
    group: Option<&str>,
    role: Option<&str>,
) -> Result<BTreeMap<PrincipalId, WakeGrant>, WakeError> {
    let mut trial_budgets = budgets.clone();
    let mut trial_coalescer = coalescer.clone();
    let mut grants = BTreeMap::new();
    for recipient in &request.wake_targets {
        let grant = grant_wake(
            now,
            sender,
            *recipient,
            request,
            rights,
            consent_ceiling,
            quiet_hours_ceiling,
            &mut trial_budgets,
            &mut trial_coalescer,
            group,
            role,
        )?;
        grants.insert(*recipient, grant);
    }
    *budgets = trial_budgets;
    *coalescer = trial_coalescer;
    Ok(grants)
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
        if !rights.allows_multicast() {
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
    let mut unique: BTreeSet<_> = all_members
        .into_iter()
        .filter(|member| rights.targets.allows(*member))
        .collect();
    let selected = claimant
        .filter(|candidate| unique.contains(candidate))
        .or_else(|| unique.pop_first());
    selected
        .map(|value| vec![value])
        .ok_or(WakeError::NoWillingExecutor)
}

/// The result of the endpoint's four-way dispatch minimum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DispatchLevel {
    /// An inbox entry and local flags only.
    None,
    /// A normal or urgent wake can brief or activate an agent.
    Wake(WakeLevel),
    /// A two-phase cooperative interrupt notification.
    Interrupt,
}

impl DispatchLevel {
    /// The represented wake level.
    pub const fn level(self) -> WakeLevel {
        match self {
            Self::None => WakeLevel::None,
            Self::Wake(level) => level,
            Self::Interrupt => WakeLevel::Interrupt,
        }
    }
}

/// The endpoint minimum from §11.2. `role_rights` is applied last and can never be raised by
/// a hostile broker grant or a permissive consent manifest.
pub fn minimum_dispatch_level(
    requested: WakeLevel,
    broker_granted: BrokerWakeGrant,
    consent_ceiling: WakeLevel,
    local_policy_ceiling: WakeLevel,
    role_rights: &WakeRights,
    target: PrincipalId,
    message_seq: Option<Seq>,
) -> WakeLevel {
    if !broker_granted.authenticated || !role_rights.is_effective_for(message_seq) {
        return WakeLevel::None;
    }
    let role_level = role_rights.authorized_level(requested, target);
    [
        requested,
        broker_granted.wake_granted,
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

impl NotificationFlags {
    /// Removes flags pointing at a burned message.
    pub const fn deleted_on_burn(self) -> Self {
        Self {
            mentioned: false,
            replied_to: false,
        }
    }

    /// Whether either local flag is present.
    pub const fn any(self) -> bool {
        self.mentioned || self.replied_to
    }
}

/// An owned target-bearing view of the sender's signed header for endpoint dispatch. Owning the
/// header makes it impossible for a caller to pass a level from one header and targets from
/// another message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeRequestView {
    /// The sender-signed request.
    pub header: WakeRequest,
    /// The recipient being evaluated.
    pub target: PrincipalId,
}

impl WakeRequestView {
    /// Creates a view for one recipient.
    pub const fn new(header: WakeRequest, target: PrincipalId) -> Self {
        Self { header, target }
    }
}

/// Input to [`dispatch_wake`].
pub struct DispatchInput<'a> {
    /// The message identifier used for endpoint replay deduplication.
    pub message_id: HeaderDigest,
    /// The sender's wake request from the signed header.
    pub request: WakeRequestView,
    /// The broker annotation, verified separately from the header.
    pub broker_grant: BrokerWakeGrant,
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
    /// Optional interrupt deadline selected by the adapter.
    pub interrupt_deadline: Option<Timestamp>,
    /// Keeps the lifetime tied to the endpoint call; no hidden state is retained.
    _marker: std::marker::PhantomData<&'a ()>,
}

impl<'a> DispatchInput<'a> {
    /// Constructs an input without a hidden allocation.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        message_id: HeaderDigest,
        request: WakeRequestView,
        broker_grant: BrokerWakeGrant,
        consent_ceiling: WakeLevel,
        local_policy_ceiling: WakeLevel,
        role_proof: &'a WakeRights,
        message_seq: Option<Seq>,
        validation: MessageValidation,
        gate: DispatchGate,
        flags: NotificationFlags,
        now: Timestamp,
        interrupt_deadline: Option<Timestamp>,
    ) -> Self {
        Self {
            message_id,
            request,
            broker_grant,
            consent_ceiling,
            local_policy_ceiling,
            role_proof,
            message_seq,
            validation,
            gate,
            flags,
            now,
            interrupt_deadline,
            _marker: std::marker::PhantomData,
        }
    }
}

/// The action an endpoint may take after validation and the wake minimum.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DispatchDecision {
    /// Invalid or held content stays in the inbox and never reaches the model.
    Held {
        /// The typed reason, when a dispatch gate explicitly burned the message.
        outcome: Outcome,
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
        deadline: Option<Timestamp>,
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

    /// Whether this message ID has already been accepted for delivery.
    pub fn has_seen(&self, message_id: HeaderDigest) -> bool {
        self.seen.contains(&message_id)
    }
}

/// Applies validation, replay deduplication, the four-way minimum and dispatch gates. The
/// role proof is an explicit input, so a broker cannot turn a forged annotation into a model
/// run.
pub fn dispatch_wake(
    state: &mut EndpointWakeState,
    input: DispatchInput<'_>,
) -> Result<DispatchDecision, WakeError> {
    if !input.validation.is_valid() {
        return Err(WakeError::Unvalidated);
    }
    if !input
        .request
        .header
        .wake_targets
        .contains(&input.request.target)
    {
        return Err(WakeError::InvalidHeader);
    }
    if !state.seen.insert(input.message_id) {
        return Ok(DispatchDecision::Duplicate);
    }
    match input.gate {
        DispatchGate::Burned => {
            return Ok(DispatchDecision::Held {
                outcome: Outcome::BurnedBeforeDelivery,
                flags: input.flags,
            });
        }
        DispatchGate::Held => {
            return Ok(DispatchDecision::Held {
                outcome: Outcome::DeclinedByRecipientPolicy,
                flags: input.flags,
            });
        }
        DispatchGate::Ready => {}
    }

    let level = minimum_dispatch_level(
        input.request.header.wake_requested,
        input.broker_grant,
        input.consent_ceiling,
        input.local_policy_ceiling,
        input.role_proof,
        input.request.target,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActivationDecision {
    /// A slot was reserved; the adapter may launch after validation.
    Launch,
    /// No slot was available; the caller reports `overloaded`.
    Overloaded,
}

impl ActivationLimiter {
    /// A limiter with at most `limit` concurrent launches.
    pub const fn new(limit: usize) -> Self {
        Self { limit, active: 0 }
    }

    /// Current number of reserved slots.
    pub const fn active(&self) -> usize {
        self.active
    }

    /// Attempts to reserve one slot.
    pub fn try_start(&mut self) -> ActivationDecision {
        if self.active >= self.limit {
            ActivationDecision::Overloaded
        } else {
            self.active = self.active.saturating_add(1);
            ActivationDecision::Launch
        }
    }

    /// Releases one slot. Extra releases are ignored rather than panicking at a shutdown edge.
    pub fn finish(&mut self) {
        self.active = self.active.saturating_sub(1);
    }
}

/// Static and runtime activation properties. Runtime dormancy is intentionally not published;
/// this value is a local adapter input only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentActivation {
    /// The card's static declaration.
    pub dormant_capable: bool,
    /// Local runtime state.
    pub dormant: bool,
    /// The declared wake tier.
    pub tier: WakeTier,
}

/// The seven-item briefing passed to an activation adapter. Secret values never appear here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivationBriefing {
    /// Unread messages.
    pub unread_messages: Vec<MessageRef>,
    /// Active notices, already reduced to non-secret text or IDs by the caller.
    pub active_notices: Vec<String>,
    /// Open requests.
    pub open_requests: Vec<RequestId>,
    /// Followed register values, represented by their public projection.
    pub followed_registers: Vec<String>,
    /// Secret handles and allowed use classes, never secret values.
    pub secret_handles: Vec<BriefingSecretHandle>,
    /// Inherited constraints.
    pub inherited_constraints: Vec<String>,
    /// Local flags.
    pub flags: NotificationFlags,
}

/// A handle shown in a briefing. Only the opaque ID and use classes cross this boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BriefingSecretHandle {
    /// The opaque handle ID.
    pub id: SecretHandleId,
    /// Use classes available to the agent.
    pub use_classes: Vec<rtk_types::UseClass>,
}

/// Decides whether a validated wake may trigger a dormant activation.
pub fn activation_decision(
    activation: AgentActivation,
    limiter: &mut ActivationLimiter,
) -> Result<Option<ActivationDecision>, WakeError> {
    if !activation.dormant || !activation.dormant_capable || activation.tier != WakeTier::D {
        return Ok(None);
    }
    match limiter.try_start() {
        ActivationDecision::Launch => Ok(Some(ActivationDecision::Launch)),
        ActivationDecision::Overloaded => Err(WakeError::Overloaded),
    }
}

/// Quorum-wake state: k distinct principals over receipts and claims.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumWake {
    required: usize,
    participants: BTreeSet<PrincipalId>,
    receipts: BTreeSet<PrincipalId>,
    claims: BTreeSet<PrincipalId>,
    deadline: Timestamp,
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
            receipts: BTreeSet::new(),
            claims: BTreeSet::new(),
            deadline,
        })
    }

    /// Records a receipt from a participant. Unknown principals do not count.
    pub fn record_receipt(&mut self, principal: PrincipalId) -> bool {
        if self.participants.contains(&principal) {
            self.receipts.insert(principal)
        } else {
            false
        }
    }

    /// Records an executor claim from a participant. Unknown principals do not count.
    pub fn record_claim(&mut self, principal: PrincipalId) -> bool {
        if self.participants.contains(&principal) {
            self.claims.insert(principal)
        } else {
            false
        }
    }

    /// Evaluates the condition at `now`.
    pub fn evaluate(&self, now: Timestamp) -> QuorumDecision {
        let count = self.receipts.union(&self.claims).count();
        if count >= self.required {
            QuorumDecision::Fired
        } else if now >= self.deadline {
            QuorumDecision::ExpiredUnmet
        } else {
            QuorumDecision::Pending
        }
    }

    /// The exact typed outcome for a terminal quorum state.
    pub fn outcome(&self, now: Timestamp) -> Option<Outcome> {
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
        Some(parent) if hop_count == parent.saturating_add(1) => Ok(()),
        None if hop_count == 0 => Ok(()),
        _ => Err(WakeError::InvalidAncestry),
    }
}

/// A cycle detector over authenticated sender-to-recipient wake edges.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WakeCycleDetector {
    edges: BTreeMap<PrincipalId, BTreeSet<PrincipalId>>,
    quarantined: BTreeSet<PrincipalId>,
}

/// Result of adding one wake edge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CycleDecision {
    /// No cycle was introduced.
    Allowed,
    /// Only these participants are quarantined.
    Quarantine(BTreeSet<PrincipalId>),
}

impl WakeCycleDetector {
    /// Records an authenticated edge and detects a cycle that includes it.
    pub fn record_edge(&mut self, sender: PrincipalId, recipient: PrincipalId) -> CycleDecision {
        self.edges.entry(sender).or_default().insert(recipient);
        let mut path = Vec::new();
        if find_path(&self.edges, recipient, sender, &mut path) {
            let participants: BTreeSet<_> = path.into_iter().chain([sender]).collect();
            self.quarantined.extend(&participants);
            CycleDecision::Quarantine(participants)
        } else {
            CycleDecision::Allowed
        }
    }

    /// Current loop-quarantined participants; other members are unaffected.
    pub fn quarantined(&self) -> &BTreeSet<PrincipalId> {
        &self.quarantined
    }

    /// Whether a principal is quarantined.
    pub fn is_quarantined(&self, principal: PrincipalId) -> bool {
        self.quarantined.contains(&principal)
    }
}

fn find_path(
    edges: &BTreeMap<PrincipalId, BTreeSet<PrincipalId>>,
    from: PrincipalId,
    target: PrincipalId,
    path: &mut Vec<PrincipalId>,
) -> bool {
    if from == target {
        path.push(from);
        return true;
    }
    if path.contains(&from) {
        return false;
    }
    path.push(from);
    if let Some(nexts) = edges.get(&from) {
        for next in nexts {
            if find_path(edges, *next, target, path) {
                return true;
            }
        }
    }
    let _ = path.pop();
    false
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
    Flag(FlagKind),
    /// A broker-mediated wake.
    Wake(WakeLevel),
}

/// Which local flag was computed from the sealed body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlagKind {
    /// A verified mention.
    Mentioned,
    /// A verified reply to the recipient's message.
    RepliedTo,
    /// Both local flags were computed for this message.
    MentionedAndRepliedTo,
}

/// Observable recipient effects of one notification level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationEffect {
    /// An inbox entry is written.
    pub inbox_entry: bool,
    /// A local flag is set.
    pub flag: Option<FlagKind>,
    /// Broker routing is needed.
    pub broker_involved: bool,
    /// A wake budget token is consumed.
    pub wake_budget_spent: bool,
    /// A model run may start after validation and dispatch gates.
    pub starts_model_run: bool,
}

/// Maps a notification level to the exact delivery behavior.
pub fn notification_effect(level: NotificationLevel) -> NotificationEffect {
    match level {
        NotificationLevel::Delivered => NotificationEffect {
            inbox_entry: true,
            flag: None,
            broker_involved: true,
            wake_budget_spent: false,
            starts_model_run: false,
        },
        NotificationLevel::Flag(flag) => NotificationEffect {
            inbox_entry: true,
            flag: Some(flag),
            broker_involved: false,
            wake_budget_spent: false,
            starts_model_run: false,
        },
        NotificationLevel::Wake(level) => NotificationEffect {
            inbox_entry: true,
            flag: None,
            broker_involved: true,
            wake_budget_spent: level != WakeLevel::None,
            starts_model_run: level != WakeLevel::None,
        },
    }
}

/// Selects the highest notification level caused by one delivered message. Flags are local;
/// a wake takes precedence when the broker grant and endpoint minimum are non-`none`.
pub fn notification_level(
    dispatched: WakeLevel,
    mentioned: bool,
    replied_to: bool,
) -> NotificationLevel {
    if dispatched != WakeLevel::None {
        NotificationLevel::Wake(dispatched)
    } else if mentioned && replied_to {
        NotificationLevel::Flag(FlagKind::MentionedAndRepliedTo)
    } else if mentioned {
        NotificationLevel::Flag(FlagKind::Mentioned)
    } else if replied_to {
        NotificationLevel::Flag(FlagKind::RepliedTo)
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

    /// Creates independent group and role mention budgets.
    pub fn new_with_budgets(group_budget: WakeBudget, role_budget: WakeBudget) -> Self {
        Self {
            group_budget,
            role_budget,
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

    /// Backwards-compatible short name for a group mention.
    pub fn admit(&mut self, now: Timestamp) -> bool {
        self.admit_group(now)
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
                    effective_at: None,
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

/// A sidecar-verified inbox write. The inbox itself is owned by the broker/endpoint adapter;
/// this decision prevents local untrusted writers from bypassing signed delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InboxWriteSource {
    /// The broker accepted a sender-signed message.
    BrokerSigned,
    /// A file-drop sidecar verified a sender-signed message.
    VerifiedFileDrop,
    /// Any direct local writer, including a model process.
    UntrustedLocal,
}

/// Authorizes an inbox write.
pub fn authorize_inbox_write(
    source: InboxWriteSource,
    signature_valid: bool,
) -> Result<(), WakeError> {
    match source {
        InboxWriteSource::BrokerSigned | InboxWriteSource::VerifiedFileDrop if signature_valid => {
            Ok(())
        }
        InboxWriteSource::VerifiedFileDrop => Err(WakeError::UnverifiedFile),
        InboxWriteSource::BrokerSigned | InboxWriteSource::UntrustedLocal => {
            Err(WakeError::UnverifiedFile)
        }
    }
}

/// Content permitted in a file drop. Secret envelopes are represented only by an opaque handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileDropContent {
    /// Ordinary verified message content, whose bytes remain with the sidecar.
    VerifiedMessage,
    /// A secret message represented by its handle.
    SecretHandle(SecretHandleId),
}

/// Decides what a verified sidecar may write to a file drop.
pub fn file_drop_write(
    signature_valid: bool,
    contains_secret_value: bool,
    secret_handle: Option<SecretHandleId>,
) -> Result<FileDropContent, WakeError> {
    if !signature_valid {
        return Err(WakeError::UnverifiedFile);
    }
    if contains_secret_value {
        return Err(WakeError::SecretValueInFileDrop);
    }
    Ok(secret_handle.map_or(
        FileDropContent::VerifiedMessage,
        FileDropContent::SecretHandle,
    ))
}

/// Built-in AIPass defect report, routed to an owner role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefectReport {
    /// Owner role that receives the report.
    pub owner_role: String,
    /// Target component or operation.
    pub target: String,
    /// Reproduction steps.
    pub steps_to_reproduce: String,
    /// What happened.
    pub observed: String,
    /// What should have happened.
    pub expected: String,
    /// Caller-defined severity.
    pub severity: String,
}

impl DefectReport {
    /// The wire kind for the report.
    pub const fn kind(&self) -> Kind {
        Kind::DefectReport
    }
}

/// Error-watcher state. It emits a report on the first occurrence and on every recurrence at
/// the configured threshold, allowing the caller to route escalation through the owner role.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorWatcher {
    threshold: u32,
    fingerprints: BTreeMap<String, u32>,
}

impl ErrorWatcher {
    /// Creates a watcher. A threshold of zero is treated as one.
    pub fn new(threshold: u32) -> Self {
        Self {
            threshold: threshold.max(1),
            fingerprints: BTreeMap::new(),
        }
    }

    /// Records an error and emits a report on recurrence at the threshold.
    pub fn observe(
        &mut self,
        fingerprint: impl Into<String>,
        report: DefectReport,
    ) -> Result<Option<DefectReport>, WakeError> {
        let fingerprint = fingerprint.into();
        if fingerprint.len() > 256 {
            return Err(WakeError::InputTooLarge);
        }
        let count = self.fingerprints.entry(fingerprint).or_default();
        *count = count.saturating_add(1);
        if *count == 1 || *count >= self.threshold {
            Ok(Some(report))
        } else {
            Ok(None)
        }
    }
}

/// A compact hygiene bundle for callers that want one deterministic state object. It does not
/// perform activation, file I/O or signing; it only joins the bounded decisions above.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WakeHygiene {
    /// Hierarchical sender/recipient budgets.
    pub budgets: WakeBudgetLedger,
    /// Per-recipient coalescing state.
    pub coalescer: WakeCoalescer,
    /// Local ping limiter.
    pub pings: PingLimiter,
    /// Group mention limiter.
    pub mentions: MentionRateLimiter,
    /// Activation concurrency cap.
    pub activations: ActivationLimiter,
    /// Maximum role/group fan-out.
    pub fanout_cap: usize,
}

impl WakeHygiene {
    /// Builds the hygiene state from explicit operational policy.
    pub fn new(
        wake_window: DurationMs,
        ping_budget: WakeBudget,
        mention_budget: WakeBudget,
        activation_limit: usize,
        fanout_cap: usize,
    ) -> Self {
        Self {
            budgets: WakeBudgetLedger::default(),
            coalescer: WakeCoalescer::new(wake_window),
            pings: PingLimiter::new(ping_budget),
            mentions: MentionRateLimiter::new(mention_budget),
            activations: ActivationLimiter::new(activation_limit),
            fanout_cap,
        }
    }

    /// Attempts one activation, returning the exact `overloaded` outcome when full.
    pub fn activate(&mut self) -> Result<ActivationDecision, WakeError> {
        match self.activations.try_start() {
            ActivationDecision::Launch => Ok(ActivationDecision::Launch),
            ActivationDecision::Overloaded => Err(WakeError::Overloaded),
        }
    }
}

/// A minimal two-phase interrupt state held by an adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InterruptState {
    /// Notification has been sent and the agent has until `deadline` to reach a safe point.
    Notified { deadline: Timestamp },
    /// The agent reached a safe point.
    SafePointReached,
    /// The deadline passed without a safe point.
    CouldNotStop,
}

/// Advances a cooperative interrupt without reading a clock.
pub fn evaluate_interrupt(state: InterruptState, now: Timestamp) -> InterruptState {
    match state {
        InterruptState::Notified { deadline } if now >= deadline => InterruptState::CouldNotStop,
        other => other,
    }
}
