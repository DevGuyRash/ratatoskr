//! Typed deployment settings for PRD §25 C1 and Appendix I (spec 19 §5 and spec 20 §5.4).
//! Durations serialize as whole milliseconds, sizes as bytes, and counts as unsigned integers.
//! These are operational choices; security bounds remain in the bounds registry. Drivers take
//! this value explicitly and validate it before replacing their active configuration.
use crate::defaults::*;
use crate::{DurationMs, Outcome};
use serde::{Deserialize, Serialize};

/// An event budget and its explicit time unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    pub count: u64,
    pub per: DurationMs,
}

/// How long after a request closed it can still be accepted, and then disputed (PRD §6.5, §25 C1).
/// The requester's deployment chooses both, and every party has to count the same ones, so they
/// travel in the request's signed header where they differ from the shipped ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingWindows {
    /// See [`Param::AcceptanceDeadline`].
    pub acceptance: DurationMs,
    /// See [`Param::DisputeWindow`].
    pub dispute: DurationMs,
}
impl ClosingWindows {
    /// Longer than any choice that makes sense, and short enough that no party's clock arithmetic
    /// overflows on what a requester stated.
    pub const LONGEST: DurationMs = DurationMs::from_days(100 * 365);

    pub fn check(self) -> Result<Self, Outcome> {
        for (window, parameter) in [
            (self.acceptance, Param::AcceptanceDeadline),
            (self.dispute, Param::DisputeWindow),
        ] {
            if window > Self::LONGEST {
                return Err(Outcome::BoundViolated { parameter });
            }
        }
        Ok(self)
    }
}
impl Default for ClosingWindows {
    fn default() -> Self {
        Self {
            acceptance: ACCEPTANCE_DEADLINE,
            dispute: DISPUTE_WINDOW,
        }
    }
}

/// Every fixed operational default in the registry. Human-readable configuration fills omissions before decoding this complete record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct OperationalDefaults {
    /// See [`Param::KtWitnessN`]; durations are milliseconds and sizes are bytes.
    pub kt_witness_n: u64,
    /// See [`Param::AirlockWindow`]; durations are milliseconds and sizes are bytes.
    pub airlock_window: DurationMs,
    /// See [`Param::BurnCeiling`]; durations are milliseconds and sizes are bytes.
    pub burn_ceiling: DurationMs,
    /// See [`Param::DisputeWindow`]; durations are milliseconds and sizes are bytes.
    pub dispute_window: DurationMs,
    /// See [`Param::AcceptanceDeadline`]; durations are milliseconds and sizes are bytes.
    pub acceptance_deadline: DurationMs,
    /// See [`Param::LedgerDetailRetention`]; durations are milliseconds and sizes are bytes.
    pub ledger_detail_retention: DurationMs,
    /// See [`Param::LinkL0Lifetime`]; durations are milliseconds and sizes are bytes.
    pub link_l0_lifetime: DurationMs,
    /// See [`Param::LinkL1Lifetime`]; durations are milliseconds and sizes are bytes.
    pub link_l1_lifetime: DurationMs,
    /// See [`Param::LinkL2Lifetime`]; durations are milliseconds and sizes are bytes.
    pub link_l2_lifetime: DurationMs,
    /// See [`Param::LinkL3Lifetime`]; durations are milliseconds and sizes are bytes.
    pub link_l3_lifetime: DurationMs,
    /// See [`Param::TicketLifetime`]; durations are milliseconds and sizes are bytes.
    pub ticket_lifetime: DurationMs,
    /// See [`Param::MaxAutoReplyDepth`]; durations are milliseconds and sizes are bytes.
    pub max_auto_reply_depth: u64,
    /// See [`Param::UnverifiedDepthAutoReplies`]; durations are milliseconds and sizes are bytes.
    pub unverified_depth_auto_replies: RateLimit,
    /// See [`Param::WebhookAttemptDeadline`]; durations are milliseconds and sizes are bytes.
    pub webhook_attempt_deadline: DurationMs,
    /// See [`Param::WebhookConnectDeadline`]; durations are milliseconds and sizes are bytes.
    pub webhook_connect_deadline: DurationMs,
    /// See [`Param::IngestAckDeadline`]; durations are milliseconds and sizes are bytes.
    pub ingest_ack_deadline: DurationMs,
    /// See [`Param::RetryBackoffBase`]; durations are milliseconds and sizes are bytes.
    pub retry_backoff_base: DurationMs,
    /// See [`Param::RetryBackoffCap`]; durations are milliseconds and sizes are bytes.
    pub retry_backoff_cap: DurationMs,
    /// See [`Param::RetryHorizon`]; durations are milliseconds and sizes are bytes.
    pub retry_horizon: DurationMs,
    /// See [`Param::RedriveWindow`]; durations are milliseconds and sizes are bytes.
    pub redrive_window: DurationMs,
    /// See [`Param::SignatureFreshness`]; durations are milliseconds and sizes are bytes.
    pub signature_freshness: DurationMs,
    /// See [`Param::ResponseBodyReadMax`]; durations are milliseconds and sizes are bytes.
    pub response_body_read_max: u64,
    /// See [`Param::PingMaxSize`]; durations are milliseconds and sizes are bytes.
    pub ping_max_size: u64,
    /// See [`Param::EgressEventMaxSize`]; durations are milliseconds and sizes are bytes.
    pub egress_event_max_size: u64,
    /// See [`Param::IngestBodyMaxSize`]; durations are milliseconds and sizes are bytes.
    pub ingest_body_max_size: u64,
    /// See [`Param::SinkUrlMaxLength`]; durations are milliseconds and sizes are bytes.
    pub sink_url_max_length: u64,
    /// See [`Param::ChallengeReverifyInterval`]; durations are milliseconds and sizes are bytes.
    pub challenge_reverify_interval: DurationMs,
    /// See [`Param::ChallengeReverifyLead`]; durations are milliseconds and sizes are bytes.
    pub challenge_reverify_lead: DurationMs,
    /// See [`Param::BundleMaxSize`]; durations are milliseconds and sizes are bytes.
    pub bundle_max_size: u64,
    /// See [`Param::BundleMaxItems`]; durations are milliseconds and sizes are bytes.
    pub bundle_max_items: u64,
    /// See [`Param::BundleMaxQrParts`]; durations are milliseconds and sizes are bytes.
    pub bundle_max_qr_parts: u64,
    /// See [`Param::BundleReassemblyTimeout`]; durations are milliseconds and sizes are bytes.
    pub bundle_reassembly_timeout: DurationMs,
}
impl Default for OperationalDefaults {
    fn default() -> Self {
        Self {
            kt_witness_n: KT_WITNESS_N,
            airlock_window: AIRLOCK_WINDOW,
            burn_ceiling: BURN_CEILING,
            dispute_window: DISPUTE_WINDOW,
            acceptance_deadline: ACCEPTANCE_DEADLINE,
            ledger_detail_retention: LEDGER_DETAIL_RETENTION,
            link_l0_lifetime: LINK_L0_LIFETIME,
            link_l1_lifetime: LINK_L1_LIFETIME,
            link_l2_lifetime: LINK_L2_LIFETIME,
            link_l3_lifetime: LINK_L3_LIFETIME,
            ticket_lifetime: TICKET_LIFETIME,
            max_auto_reply_depth: MAX_AUTO_REPLY_DEPTH,
            unverified_depth_auto_replies: RateLimit {
                count: UNVERIFIED_DEPTH_AUTO_REPLIES,
                per: UNVERIFIED_DEPTH_AUTO_REPLY_WINDOW,
            },
            webhook_attempt_deadline: WEBHOOK_ATTEMPT_DEADLINE,
            webhook_connect_deadline: WEBHOOK_CONNECT_DEADLINE,
            ingest_ack_deadline: INGEST_ACK_DEADLINE,
            retry_backoff_base: RETRY_BACKOFF_BASE,
            retry_backoff_cap: RETRY_BACKOFF_CAP,
            retry_horizon: RETRY_HORIZON,
            redrive_window: REDRIVE_WINDOW,
            signature_freshness: SIGNATURE_FRESHNESS,
            response_body_read_max: RESPONSE_BODY_READ_MAX,
            ping_max_size: PING_MAX_SIZE,
            egress_event_max_size: EGRESS_EVENT_MAX_SIZE,
            ingest_body_max_size: INGEST_BODY_MAX_SIZE,
            sink_url_max_length: SINK_URL_MAX_LENGTH,
            challenge_reverify_interval: CHALLENGE_REVERIFY_INTERVAL,
            challenge_reverify_lead: CHALLENGE_REVERIFY_LEAD,
            bundle_max_size: BUNDLE_MAX_SIZE,
            bundle_max_items: BUNDLE_MAX_ITEMS,
            bundle_max_qr_parts: BUNDLE_MAX_QR_PARTS,
            bundle_reassembly_timeout: BUNDLE_REASSEMBLY_TIMEOUT,
        }
    }
}
impl OperationalDefaults {
    /// What this deployment's own requests state about their closure.
    pub fn closing_windows(&self) -> ClosingWindows {
        ClosingWindows {
            acceptance: self.acceptance_deadline,
            dispute: self.dispute_window,
        }
    }
    /// Check units, all stated maxima, and the relationships the runtime requires.
    pub fn validate(&self) -> Result<(), Outcome> {
        for (parameter, value) in self.values() {
            parameter.check(value)?;
        }
        self.closing_windows().check()?;
        for (valid, parameter) in [
            (
                self.webhook_connect_deadline <= self.webhook_attempt_deadline,
                Param::WebhookConnectDeadline,
            ),
            (
                self.retry_backoff_base <= self.retry_backoff_cap,
                Param::RetryBackoffBase,
            ),
            (
                self.challenge_reverify_lead <= self.challenge_reverify_interval,
                Param::ChallengeReverifyLead,
            ),
            // These owners still enforce the C1 protocol ceilings. Refuse settings they
            // cannot honor instead of persisting a misleading deployment choice.
            (
                self.webhook_attempt_deadline <= WEBHOOK_ATTEMPT_DEADLINE,
                Param::WebhookAttemptDeadline,
            ),
            (
                self.bundle_max_size > 0 && self.bundle_max_size <= BUNDLE_MAX_SIZE,
                Param::BundleMaxSize,
            ),
            (
                self.bundle_max_items > 0 && self.bundle_max_items <= BUNDLE_MAX_ITEMS,
                Param::BundleMaxItems,
            ),
            (
                self.bundle_max_qr_parts > 0 && self.bundle_max_qr_parts <= BUNDLE_MAX_QR_PARTS,
                Param::BundleMaxQrParts,
            ),
            (
                self.bundle_reassembly_timeout <= BUNDLE_REASSEMBLY_TIMEOUT,
                Param::BundleReassemblyTimeout,
            ),
        ] {
            if !valid {
                return Err(Outcome::BoundViolated { parameter });
            }
        }
        Ok(())
    }
    /// The registry identity and unit of every configured field, for API/driver inspection.
    pub fn values(&self) -> Vec<(Param, Value)> {
        vec![
            (Param::KtWitnessN, Value::Count(self.kt_witness_n)),
            (Param::AirlockWindow, Value::Duration(self.airlock_window)),
            (Param::BurnCeiling, Value::Duration(self.burn_ceiling)),
            (Param::DisputeWindow, Value::Duration(self.dispute_window)),
            (
                Param::AcceptanceDeadline,
                Value::Duration(self.acceptance_deadline),
            ),
            (
                Param::LedgerDetailRetention,
                Value::Duration(self.ledger_detail_retention),
            ),
            (
                Param::LinkL0Lifetime,
                Value::Duration(self.link_l0_lifetime),
            ),
            (
                Param::LinkL1Lifetime,
                Value::Duration(self.link_l1_lifetime),
            ),
            (
                Param::LinkL2Lifetime,
                Value::Duration(self.link_l2_lifetime),
            ),
            (
                Param::LinkL3Lifetime,
                Value::Duration(self.link_l3_lifetime),
            ),
            (Param::TicketLifetime, Value::Duration(self.ticket_lifetime)),
            (
                Param::MaxAutoReplyDepth,
                Value::Count(self.max_auto_reply_depth),
            ),
            (
                Param::UnverifiedDepthAutoReplies,
                Value::Rate {
                    count: self.unverified_depth_auto_replies.count,
                    per: self.unverified_depth_auto_replies.per,
                },
            ),
            (
                Param::WebhookAttemptDeadline,
                Value::Duration(self.webhook_attempt_deadline),
            ),
            (
                Param::WebhookConnectDeadline,
                Value::Duration(self.webhook_connect_deadline),
            ),
            (
                Param::IngestAckDeadline,
                Value::Duration(self.ingest_ack_deadline),
            ),
            (
                Param::RetryBackoffBase,
                Value::Duration(self.retry_backoff_base),
            ),
            (
                Param::RetryBackoffCap,
                Value::Duration(self.retry_backoff_cap),
            ),
            (Param::RetryHorizon, Value::Duration(self.retry_horizon)),
            (Param::RedriveWindow, Value::Duration(self.redrive_window)),
            (
                Param::SignatureFreshness,
                Value::Duration(self.signature_freshness),
            ),
            (
                Param::ResponseBodyReadMax,
                Value::Bytes(self.response_body_read_max),
            ),
            (Param::PingMaxSize, Value::Bytes(self.ping_max_size)),
            (
                Param::EgressEventMaxSize,
                Value::Bytes(self.egress_event_max_size),
            ),
            (
                Param::IngestBodyMaxSize,
                Value::Bytes(self.ingest_body_max_size),
            ),
            (
                Param::SinkUrlMaxLength,
                Value::Count(self.sink_url_max_length),
            ),
            (
                Param::ChallengeReverifyInterval,
                Value::Duration(self.challenge_reverify_interval),
            ),
            (
                Param::ChallengeReverifyLead,
                Value::Duration(self.challenge_reverify_lead),
            ),
            (Param::BundleMaxSize, Value::Bytes(self.bundle_max_size)),
            (Param::BundleMaxItems, Value::Count(self.bundle_max_items)),
            (
                Param::BundleMaxQrParts,
                Value::Count(self.bundle_max_qr_parts),
            ),
            (
                Param::BundleReassemblyTimeout,
                Value::Duration(self.bundle_reassembly_timeout),
            ),
        ]
    }
}
