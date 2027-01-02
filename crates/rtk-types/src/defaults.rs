//! The bounds registry: every §3.9 security bound and every §25 C1 operational default.
//!
//! A **security bound** is a floor or ceiling a guarantee depends on. A deployment may make
//! it stricter, never looser; a looser value makes the dependent guarantee unavailable and
//! operations that need it fail with `bound-violated:⟨parameter⟩` (§3.9). An **operational
//! default** carries no guarantee beyond its own statement and is tuned freely; the few C1
//! values with a stated maximum (link and ticket lifetimes, the declared ingest size) are
//! checked against it too.
//!
//! Each parameter has a typed default constant (for example [`KT_MAX_STALENESS`]) and a
//! [`ParamSpec`] row reached through [`Param::spec`]. [`Param::check`] validates a configured
//! value. Rows whose bound depends on more than the value itself are [`Bound::Rule`] rows:
//! [`Param::check`] refuses every value for them, and their own functions decide:
//! [`check_q_l`] and [`l_cap`] (§25 C2), [`check_v_quorum`], [`check_dedup_retention`].

use crate::macros::string_enum;
use crate::outcome::Outcome;
use crate::time::DurationMs;
use core::cmp::Ordering;
use core::fmt;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;

string_enum! {
    /// Whether a parameter is a security bound (in the obligation set, §23.1) or an
    /// operational default (§25).
    pub enum BoundKind {
        /// A floor or ceiling a guarantee depends on (§3.9).
        Security => "security-bound",
        /// A value no guarantee depends on beyond its own statement (§3.9, §25).
        Operational => "operational-default",
    }
}

string_enum! {
    /// Twin comparison coverage for a twin-gated use (§3.9). Ordered weaker to stronger.
    pub enum Coverage {
        /// A sampled comparison: detection only, and the use is labeled MRA-3.
        Sampled => "sampled",
        /// Every call is compared.
        EveryCall => "every-call",
    }
}

/// The kind of quantity a parameter holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Unit {
    /// A time span.
    Duration,
    /// A plain count.
    Count,
    /// A quantity of entropy or information, in bits.
    Bits,
    /// A size in bytes.
    Bytes,
    /// A count per time window.
    Rate,
    /// A [`Coverage`] level.
    Coverage,
}

/// A parameter value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Value {
    /// A time span.
    Duration(DurationMs),
    /// A plain count.
    Count(u64),
    /// Bits of entropy or information.
    Bits(u32),
    /// A size in bytes.
    Bytes(u64),
    /// `count` events per `per`.
    Rate {
        /// Events allowed in each window.
        count: u64,
        /// The window.
        per: DurationMs,
    },
    /// A coverage level.
    Coverage(Coverage),
}

impl Value {
    /// The unit of this value.
    pub const fn unit(&self) -> Unit {
        match self {
            Value::Duration(_) => Unit::Duration,
            Value::Count(_) => Unit::Count,
            Value::Bits(_) => Unit::Bits,
            Value::Bytes(_) => Unit::Bytes,
            Value::Rate { .. } => Unit::Rate,
            Value::Coverage(_) => Unit::Coverage,
        }
    }

    /// Compares two values of the same unit. Rates and mixed units do not compare.
    pub fn compare(&self, other: &Value) -> Option<Ordering> {
        match (self, other) {
            (Value::Duration(a), Value::Duration(b)) => Some(a.cmp(b)),
            (Value::Count(a), Value::Count(b)) => Some(a.cmp(b)),
            (Value::Bits(a), Value::Bits(b)) => Some(a.cmp(b)),
            (Value::Bytes(a), Value::Bytes(b)) => Some(a.cmp(b)),
            (Value::Coverage(a), Value::Coverage(b)) => Some(a.cmp(b)),
            _ => None,
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Duration(d) => write!(f, "{}ms", d.as_millis()),
            Value::Count(n) => write!(f, "{n}"),
            Value::Bits(n) => write!(f, "{n}bits"),
            Value::Bytes(n) => write!(f, "{n}B"),
            Value::Rate { count, per } => write!(f, "{count}/{}ms", per.as_millis()),
            Value::Coverage(c) => f.write_str(c.as_str()),
        }
    }
}

/// A parameter's default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DefaultValue {
    /// A fixed value.
    Value(Value),
    /// None shipped; the named party states one (the operator, the creator).
    Declared(&'static str),
    /// Computed per instance by the stated rule.
    Derived(&'static str),
}

impl fmt::Display for DefaultValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DefaultValue::Value(v) => write!(f, "{v}"),
            DefaultValue::Declared(by) => write!(f, "declared by {by}"),
            DefaultValue::Derived(rule) => write!(f, "derived: {rule}"),
        }
    }
}

/// A parameter's bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Bound {
    /// The value must not exceed this.
    AtMost(Value),
    /// The value must be at least this.
    AtLeast(Value),
    /// A value must be stated; any value is acceptable.
    Required,
    /// Checked by a dedicated function; [`Param::check`] refuses every value.
    Rule(&'static str),
    /// No bound (an operational default).
    Unbounded,
}

impl fmt::Display for Bound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Bound::AtMost(v) => write!(f, "<= {v}"),
            Bound::AtLeast(v) => write!(f, ">= {v}"),
            Bound::Required => f.write_str("required"),
            Bound::Rule(rule) => write!(f, "rule: {rule}"),
            Bound::Unbounded => f.write_str("unbounded"),
        }
    }
}

/// One registry row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ParamSpec {
    /// The parameter.
    pub param: Param,
    /// Security bound or operational default.
    pub kind: BoundKind,
    /// The unit its values use.
    pub unit: Unit,
    /// The shipped default.
    pub default: DefaultValue,
    /// The bound a configured value must respect.
    pub bound: Bound,
    /// The guarantee or behavior that depends on it.
    pub depends: &'static str,
    /// Where the PRD fixes it.
    pub source: &'static str,
}

impl ParamSpec {
    /// Checks a configured value against this row. A rate over a zero-length window is
    /// never a valid rate.
    pub fn check(&self, value: Value) -> Result<(), Outcome> {
        let violated = Outcome::BoundViolated {
            parameter: self.param,
        };
        let zero_window = matches!(value, Value::Rate { per, .. } if per == DurationMs::ZERO);
        if value.unit() != self.unit || zero_window {
            return Err(violated);
        }
        let ok = match self.bound {
            Bound::AtMost(limit) => matches!(
                value.compare(&limit),
                Some(Ordering::Less | Ordering::Equal)
            ),
            Bound::AtLeast(limit) => matches!(
                value.compare(&limit),
                Some(Ordering::Greater | Ordering::Equal)
            ),
            Bound::Required | Bound::Unbounded => true,
            Bound::Rule(_) => false,
        };
        if ok { Ok(()) } else { Err(violated) }
    }
}

macro_rules! params {
    (
        $(
            $(#[$m:meta])*
            $v:ident => $s:literal {
                kind: $kind:ident,
                unit: $unit:ident,
                default: $default:expr,
                bound: $bound:expr,
                depends: $dep:literal,
                source: $src:literal $(,)?
            }
        ),+ $(,)?
    ) => {
        string_enum! {
            /// A registered parameter. Its string is the identifier used in
            /// `bound-violated:⟨parameter⟩` (§3.9); where the PRD names one, it is the PRD's.
            pub enum Param {
                $( $(#[$m])* $v => $s ),+
            }
        }

        impl Param {
            /// This parameter's registry row.
            pub const fn spec(self) -> &'static ParamSpec {
                match self {
                    $(
                        Param::$v => {
                            const SPEC: ParamSpec = ParamSpec {
                                param: Param::$v,
                                kind: BoundKind::$kind,
                                unit: Unit::$unit,
                                default: $default,
                                bound: $bound,
                                depends: $dep,
                                source: $src,
                            };
                            &SPEC
                        }
                    )+
                }
            }
        }
    };
}

impl Param {
    /// Checks a configured value: `Ok` when it respects the bound, otherwise
    /// `bound-violated:⟨parameter⟩`. A value of the wrong unit fails closed.
    pub fn check(self, value: Value) -> Result<(), Outcome> {
        self.spec().check(value)
    }

    /// Its value as a configuration writes it, with the unit: `3`, `96bits`, `256MiB`, `24h`, `5/1h`.
    pub fn read(self, text: &str) -> Option<Value> {
        if text.len() > 80 {
            return None;
        }
        Some(match self.spec().unit {
            Unit::Count => Value::Count(text.parse().ok()?),
            Unit::Bits => Value::Bits(text.strip_suffix("bits")?.parse().ok()?),
            Unit::Bytes => Value::Bytes(quantity(
                text,
                &[
                    ("GiB", 1 << 30),
                    ("MiB", 1 << 20),
                    ("KiB", 1 << 10),
                    ("B", 1),
                ],
            )?),
            Unit::Duration => Value::Duration(duration(text)?),
            Unit::Coverage => Value::Coverage(text.parse().ok()?),
            Unit::Rate => {
                let (count, per) = text.split_once('/')?;
                Value::Rate {
                    count: count.parse().ok()?,
                    per: duration(per)?,
                }
            }
        })
    }

    /// The fixed default, when there is one.
    pub fn default_value(self) -> Option<Value> {
        match self.spec().default {
            DefaultValue::Value(v) => Some(v),
            DefaultValue::Declared(_) | DefaultValue::Derived(_) => None,
        }
    }
}

/// A duration as a configuration writes it: `250ms`, `30s`, `10m`, `24h`, `30d`.
pub fn duration(text: &str) -> Option<DurationMs> {
    quantity(
        text,
        &[
            ("ms", 1),
            ("s", 1000),
            ("m", 60_000),
            ("h", 3_600_000),
            ("d", 86_400_000),
        ],
    )
    .map(DurationMs::from_millis)
}

fn quantity(text: &str, units: &[(&str, u64)]) -> Option<u64> {
    let (n, multiplier) = units
        .iter()
        .find_map(|(unit, multiplier)| Some((text.strip_suffix(unit)?, multiplier)))?;
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.parse::<u64>().ok()?.checked_mul(*multiplier)
}

/// Every registry row, in declaration order (§3.9 rows, then §25 C1).
pub fn all() -> impl Iterator<Item = &'static ParamSpec> {
    Param::ALL.iter().map(|p| p.spec())
}

const fn dur(d: DurationMs) -> Value {
    Value::Duration(d)
}

const fn fixed(v: Value) -> DefaultValue {
    DefaultValue::Value(v)
}

/// How long before a mail arrives its member may have signed it (§17.6 "inside its replay window").
/// The PRD states no value for mail. This one is a decision of 23 December 2026, which the owner
/// has still to confirm (docs/FOLLOWUPS.md). It is no row of §3.9, so it is not in the registry
/// below, and nothing configures it.
pub const MAIL_SIGNATURE_WINDOW: DurationMs = DurationMs::from_days(7);

// ---- §3.9 security bounds: defaults ----

/// `kt-max-staleness` default (§3.9).
pub const KT_MAX_STALENESS: DurationMs = DurationMs::from_hours(1);
/// KT and release witnesses: default *k* (§3.9).
pub const KT_WITNESS_K: u64 = 2;
/// KT and release witnesses: default *n* (§3.9).
pub const KT_WITNESS_N: u64 = 3;
/// Maximum capability-token lifetime (§3.9).
pub const CAPABILITY_TOKEN_LIFETIME: DurationMs = DurationMs::from_hours(1);
/// Revocation-feed freshness for a secret use (§3.9).
pub const REVOCATION_FEED_FRESHNESS: DurationMs = DurationMs::from_mins(5);
/// How far ahead of the clock of whoever acts on it something may be dated that another machine
/// dates to say how fresh it is ([`Timestamp::is_fresh`](crate::Timestamp::is_fresh)). The clocks
/// of two machines never agree exactly.
pub const CLOCK_LEAD: DurationMs = DurationMs::from_mins(1);
/// How far ahead of the sequencer's time a signer may date a statement for the members to take it
/// (PRD §9.1, §12.9, §7.10, §12.3, §14.1).
pub const SIGNER_LEAD: DurationMs = DurationMs::from_mins(5);
/// `consent-freshness` (§3.9).
pub const CONSENT_FRESHNESS: DurationMs = DurationMs::from_hours(1);
/// `burn-sync-max-staleness` (§3.9).
pub const BURN_SYNC_MAX_STALENESS: DurationMs = DurationMs::from_mins(15);
/// Dedup retention for effects, webhooks, and ingest (§3.9).
pub const DEDUP_RETENTION: DurationMs = DurationMs::from_days(30);
/// Floor of the dedup-retention bound (§3.9).
pub const DEDUP_RETENTION_FLOOR: DurationMs = DurationMs::from_days(7);
/// Minimum distinct controller signatures for immediate high-risk effect (§25 F1).
pub const HIGH_RISK_CONTROLLER_KEYS: u8 = 2;
/// Controller-set objection window (§3.9).
pub const CONTROLLER_OBJECTION_WINDOW: DurationMs = DurationMs::from_hours(72);
/// How long a reveal that waited out its objection window can still be carried out (§12.9).
pub const SETTLED_REVEAL_LIFETIME: DurationMs = DurationMs::from_days(2);
/// External-key role-binding lifetime (§3.9).
pub const EXTERNAL_KEY_ROLE_BINDING_LIFETIME: DurationMs = DurationMs::from_days(90);
/// External-key status polling interval (§3.9).
pub const EXTERNAL_KEY_STATUS_POLLING: DurationMs = DurationMs::from_hours(24);
/// Generated passphrase entropy, bits (§3.9).
pub const PASSPHRASE_ENTROPY_BITS: u32 = 96;
/// The most a generated passphrase holds: the strength of the key that it wraps.
pub const PASSPHRASE_ENTROPY_CEILING: u32 = 256;
/// Argon2id memory cost for passphrase wraps, bytes (§3.9).
pub const ARGON2ID_MEMORY_BYTES: u64 = 256 * MIB;
/// Argon2id passes for passphrase wraps (§3.9).
pub const ARGON2ID_PASSES: u64 = 3;
/// The most Argon2id memory that a reader spends on a wrap: 1 GiB.
pub const ARGON2ID_MEMORY_CEILING: u64 = 1024 * MIB;
/// The most Argon2id passes that a reader spends on a wrap.
pub const ARGON2ID_PASSES_CEILING: u64 = 8;
/// Airlock window (§3.9, §25 C1).
pub const AIRLOCK_WINDOW: DurationMs = DurationMs::from_days(14);
/// `twin-gate-reissue` (§3.9).
pub const TWIN_GATE_REISSUE: u64 = 1;
/// Twin comparison coverage for a twin-gated use (§3.9).
pub const TWIN_COMPARISON_COVERAGE: Coverage = Coverage::EveryCall;
/// `unevidenced-live-values-per-slot` (§3.9).
pub const UNEVIDENCED_LIVE_VALUES_PER_SLOT: u64 = 2;
/// `orp-monitor-cadence` (§3.9).
pub const ORP_MONITOR_CADENCE: DurationMs = DurationMs::from_mins(5);
/// Residual-security margin `M`, bits (§3.9).
pub const RESIDUAL_SECURITY_MARGIN_BITS: u32 = 80;
/// `N_try`: whole-value candidate comparisons on a Tier-L secret per lineage lifetime (§3.9).
pub const N_TRY: u64 = 5;
/// `N_import`: deployment-global cross-principal register submissions per epoch (§3.9).
pub const N_IMPORT: u64 = 20;
/// Cap on `L_ℓ` and so on `Q_L`, bits (§3.9, §25 C2).
pub const Q_L_CAP_BITS: u32 = 48;
/// Lifetime of authority minted through the gate, where the issuer supports expiry (§3.9).
pub const GATE_MINTED_AUTHORITY_LIFETIME: DurationMs = DurationMs::from_hours(24);

// ---- §25 C1 operational defaults ----

/// Ceiling *C* for spaces whose policy enables a burn trigger (§25 C1).
pub const BURN_CEILING: DurationMs = DurationMs::from_days(90);
/// Dispute window *D* (§25 C1).
pub const DISPUTE_WINDOW: DurationMs = DurationMs::from_days(30);
/// `acceptance-deadline` (§6.5, §25 C1).
pub const ACCEPTANCE_DEADLINE: DurationMs = DurationMs::from_days(14);
/// `ledger-detail-retention` (§25 C1).
pub const LEDGER_DETAIL_RETENTION: DurationMs = DurationMs::from_days(90);
/// L0 link serving lifetime, default (§25 C1).
pub const LINK_L0_LIFETIME: DurationMs = DurationMs::from_days(90);
/// L1 link serving lifetime, default (§25 C1).
pub const LINK_L1_LIFETIME: DurationMs = DurationMs::from_days(7);
/// L2 link serving lifetime, default (§25 C1).
pub const LINK_L2_LIFETIME: DurationMs = DurationMs::from_days(7);
/// L3 link serving lifetime, default (§25 C1).
pub const LINK_L3_LIFETIME: DurationMs = DurationMs::from_hours(1);
/// L1/L2 join and enrollment ticket lifetime, default (§25 C1).
pub const TICKET_LIFETIME: DurationMs = DurationMs::from_hours(24);
/// `max-auto-reply-depth` (§6.7, §25 C1).
pub const MAX_AUTO_REPLY_DEPTH: u64 = 8;
/// Maximum distinct destinations on one device's egress declaration (§7.5).
pub const MAX_DECLARED_DESTINATIONS: usize = 64;
/// Automatic replies per sender per thread in an unverified-depth chain (§25 C1).
pub const UNVERIFIED_DEPTH_AUTO_REPLIES: u64 = 4;
/// The window for [`UNVERIFIED_DEPTH_AUTO_REPLIES`] (§25 C1).
pub const UNVERIFIED_DEPTH_AUTO_REPLY_WINDOW: DurationMs = DurationMs::from_hours(24);
/// One absolute deadline per outbound webhook attempt (§25 C1).
pub const WEBHOOK_ATTEMPT_DEADLINE: DurationMs = DurationMs::from_secs(20);
/// Connect plus TLS deadline inside a webhook attempt (§25 C1).
pub const WEBHOOK_CONNECT_DEADLINE: DurationMs = DurationMs::from_secs(5);
/// Ingest acknowledgment deadline (§25 C1).
pub const INGEST_ACK_DEADLINE: DurationMs = DurationMs::from_secs(3);
/// First retry delay of the full-jitter exponential backoff (§25 C1).
pub const RETRY_BACKOFF_BASE: DurationMs = DurationMs::from_secs(5);
/// Retry delay cap (§25 C1).
pub const RETRY_BACKOFF_CAP: DurationMs = DurationMs::from_hours(1);
/// Retry horizon before dead-lettering (§25 C1).
pub const RETRY_HORIZON: DurationMs = DurationMs::from_hours(24);
/// Manual redrive window after dead-lettering (§25 C1).
pub const REDRIVE_WINDOW: DurationMs = DurationMs::from_days(7);
/// Webhook signature freshness (§25 C1).
pub const SIGNATURE_FRESHNESS: DurationMs = DurationMs::from_mins(5);
/// Webhook response-body read limit, bytes (§25 C1).
pub const RESPONSE_BODY_READ_MAX: u64 = 64 * KIB;
/// Ping webhook size limit, bytes (§25 C1).
pub const PING_MAX_SIZE: u64 = 4 * KIB;
/// Egress webhook event size limit, bytes (§25 C1).
pub const EGRESS_EVENT_MAX_SIZE: u64 = MIB;
/// Ingest body size limit, bytes (§25 C1).
pub const INGEST_BODY_MAX_SIZE: u64 = MIB;
/// Largest ingest body an adapter may declare, bytes (§25 C1).
pub const INGEST_BODY_DECLARED_MAX: u64 = 25 * MIB;
/// Sink URL length limit, characters (§25 C1).
pub const SINK_URL_MAX_LENGTH: u64 = 2_048;
/// Challenge re-verification interval (§25 C1).
pub const CHALLENGE_REVERIFY_INTERVAL: DurationMs = DurationMs::from_days(7);
/// How long before lapse re-verification starts (§25 C1).
pub const CHALLENGE_REVERIFY_LEAD: DurationMs = DurationMs::from_hours(24);
/// Bundle size limit, bytes (§5.1, §25 C1).
pub const BUNDLE_MAX_SIZE: u64 = 256 * MIB;
/// Bundle item limit (§5.1, §25 C1).
pub const BUNDLE_MAX_ITEMS: u64 = 100_000;
/// QR parts per bundle sequence (§5.1, §25 C1).
pub const BUNDLE_MAX_QR_PARTS: u64 = 256;
/// QR reassembly timeout (§5.1, §25 C1).
pub const BUNDLE_REASSEMBLY_TIMEOUT: DurationMs = DurationMs::from_mins(10);

params! {
    // ---- §3.9 security bounds (25 rows; multi-value rows are split) ----
    /// Maximum KT staleness for admission and the host-confidential label.
    KtMaxStaleness => "kt-max-staleness" {
        kind: Security, unit: Duration,
        default: fixed(dur(KT_MAX_STALENESS)),
        bound: Bound::AtMost(dur(DurationMs::from_hours(24))),
        depends: "Admission validation (§4.3) and the host-confidential label (§3.5)",
        source: "§3.9",
    },
    /// *k*: co-signing KT and release witnesses, counted only when independent (§7.6).
    KtWitnessK => "kt-witness-k" {
        kind: Security, unit: Count,
        default: fixed(Value::Count(KT_WITNESS_K)),
        bound: Bound::AtLeast(Value::Count(2)),
        depends: "Host-confidential (§3.4, §7.6), release trust (§7.8)",
        source: "§3.9",
    },
    /// *n*: configured KT and release witnesses.
    KtWitnessN => "kt-witness-n" {
        kind: Operational, unit: Count,
        default: fixed(Value::Count(KT_WITNESS_N)),
        bound: Bound::Unbounded,
        depends: "How many witness outages are tolerated (k of n)",
        source: "§3.9",
    },
    /// Maximum lifetime of a capability token, any right.
    CapabilityTokenLifetime => "capability-token-lifetime" {
        kind: Security, unit: Duration,
        default: fixed(dur(CAPABILITY_TOKEN_LIFETIME)),
        bound: Bound::AtMost(dur(DurationMs::from_hours(24))),
        depends: "Revocation reaching disconnected executors (§4.7, §4.10)",
        source: "§3.9",
    },
    /// Maximum lifetime of a token for rights that start E2 or E3 effects, use or relay
    /// secrets, spend, declassify, admit, invite, attach bridges, or register webhooks.
    CapabilityTokenLifetimeSensitive => "capability-token-lifetime-sensitive" {
        kind: Security, unit: Duration,
        default: fixed(dur(CAPABILITY_TOKEN_LIFETIME)),
        bound: Bound::AtMost(dur(DurationMs::from_hours(1))),
        depends: "Revocation reaching disconnected executors (§4.7, §4.10)",
        source: "§3.9",
    },
    /// Revocation-feed freshness for a secret use.
    RevocationFeedFreshness => "revocation-feed-freshness" {
        kind: Security, unit: Duration,
        default: fixed(dur(REVOCATION_FEED_FRESHNESS)),
        bound: Bound::AtMost(dur(DurationMs::from_mins(15))),
        depends: "Secret revocation (§7.11)",
        source: "§3.9",
    },
    /// Freshness of consent policy held at the export boundary.
    ConsentFreshness => "consent-freshness" {
        kind: Security, unit: Duration,
        default: fixed(dur(CONSENT_FRESHNESS)),
        bound: Bound::AtMost(dur(DurationMs::from_hours(24))),
        depends: "Consent at the export boundary (§12.9)",
        source: "§3.9",
    },
    /// Maximum burn-feed staleness before quoting and exporting.
    BurnSyncMaxStaleness => "burn-sync-max-staleness" {
        kind: Security, unit: Duration,
        default: fixed(dur(BURN_SYNC_MAX_STALENESS)),
        bound: Bound::AtMost(dur(DurationMs::from_hours(24))),
        depends: "Managed-quote convergence and the in-flight window for exports (§6.7, §8.5, §17.3)",
        source: "§3.9",
    },
    /// Dedup retention for effects, webhooks, and ingest: checked by
    /// [`check_dedup_retention`], since the bound depends on the retry and redrive horizon.
    DedupRetention => "dedup-retention" {
        kind: Security, unit: Duration,
        default: fixed(dur(DEDUP_RETENTION)),
        bound: Bound::Rule(
            "at least 7 days, and at least the longest declared retry and redrive horizon plus the maximum tolerated clock skew"
        ),
        depends: "E2 exactly-once, webhook and ingest deduplication (§10.2, §17.3)",
        source: "§3.9",
    },
    /// Controller-set objection window.
    ControllerObjectionWindow => "controller-objection-window" {
        kind: Security, unit: Duration,
        default: fixed(dur(CONTROLLER_OBJECTION_WINDOW)),
        bound: Bound::AtLeast(dur(DurationMs::from_hours(24))),
        depends: "Controller-set changes (§12.9)",
        source: "§3.9",
    },
    /// External-key role-binding lifetime.
    ExternalKeyRoleBindingLifetime => "external-key-role-binding-lifetime" {
        kind: Security, unit: Duration,
        default: fixed(dur(EXTERNAL_KEY_ROLE_BINDING_LIFETIME)),
        bound: Bound::AtMost(dur(DurationMs::from_days(365))),
        depends: "External-key roles, and how long an unseen external revocation can keep authority (§4.11)",
        source: "§3.9",
    },
    /// External-key status polling interval.
    ExternalKeyStatusPolling => "external-key-status-polling" {
        kind: Security, unit: Duration,
        default: fixed(dur(EXTERNAL_KEY_STATUS_POLLING)),
        bound: Bound::AtMost(dur(DurationMs::from_days(7))),
        depends: "Detection latency for external revocations (§4.11)",
        source: "§3.9",
    },
    /// Generated passphrase entropy.
    PassphraseEntropy => "passphrase-entropy" {
        kind: Security, unit: Bits,
        default: fixed(Value::Bits(PASSPHRASE_ENTROPY_BITS)),
        bound: Bound::AtLeast(Value::Bits(80)),
        depends: "Offline-guessing resistance of wrapped objects (§4.11)",
        source: "§3.9",
    },
    /// Argon2id memory cost for passphrase wraps.
    Argon2idMemory => "argon2id-memory" {
        kind: Security, unit: Bytes,
        default: fixed(Value::Bytes(ARGON2ID_MEMORY_BYTES)),
        bound: Bound::AtLeast(Value::Bytes(64 * MIB)),
        depends: "Offline-guessing cost of passphrase-wrapped objects (§4.11, §13.4)",
        source: "§3.9",
    },
    /// Argon2id passes for passphrase wraps.
    Argon2idPasses => "argon2id-passes" {
        kind: Security, unit: Count,
        default: fixed(Value::Count(ARGON2ID_PASSES)),
        bound: Bound::AtLeast(Value::Count(3)),
        depends: "Offline-guessing cost of passphrase-wrapped objects (§4.11, §13.4)",
        source: "§3.9",
    },
    /// Secret-use rate: required on every contained use, with no upper bound.
    SecretUseRate => "secret-use-rate" {
        kind: Security, unit: Rate,
        default: DefaultValue::Declared("the secret's creator"),
        bound: Bound::Required,
        depends: "Probing speed only; a rate never bounds extraction (§7.11)",
        source: "§3.9",
    },
    /// Airlock window.
    AirlockWindow => "airlock-window" {
        kind: Operational, unit: Duration,
        default: fixed(dur(AIRLOCK_WINDOW)),
        bound: Bound::Unbounded,
        depends: "None beyond its own statement",
        source: "§3.9, §25 C1",
    },
    /// Backup retention *B*.
    BackupRetention => "backup-retention" {
        kind: Operational, unit: Duration,
        default: DefaultValue::Declared("the operator"),
        bound: Bound::Unbounded,
        depends: "Disclosure accuracy only; burn never claims deletion from backups (§8.10)",
        source: "§3.9",
    },
    /// Re-issues of a mismatched twin pair before quarantine.
    TwinGateReissue => "twin-gate-reissue" {
        kind: Security, unit: Count,
        default: fixed(Value::Count(TWIN_GATE_REISSUE)),
        bound: Bound::AtMost(Value::Count(1)),
        depends: "The p_f bound for twin-gated bearer reads (§7.11)",
        source: "§3.9",
    },
    /// Twin comparison coverage for a use labeled twin-gated.
    TwinComparisonCoverage => "twin-comparison-coverage" {
        kind: Security, unit: Coverage,
        default: fixed(Value::Coverage(TWIN_COMPARISON_COVERAGE)),
        bound: Bound::AtLeast(Value::Coverage(Coverage::EveryCall)),
        depends: "The p_f bound for twin-gated bearer reads; sampled is detection only, labeled MRA-3 (§7.11)",
        source: "§3.9",
    },
    /// Unevidenced live values per slot.
    UnevidencedLiveValuesPerSlot => "unevidenced-live-values-per-slot" {
        kind: Security, unit: Count,
        default: fixed(Value::Count(UNEVIDENCED_LIVE_VALUES_PER_SLOT)),
        bound: Bound::AtMost(Value::Count(2)),
        depends: "The slot recovery bound Σ 2^(spent−H) ≤ 2^(1−M) (§7.11, R-CONT)",
        source: "§3.9",
    },
    /// AF5 diff cadence.
    OrpMonitorCadence => "orp-monitor-cadence" {
        kind: Security, unit: Duration,
        default: fixed(dur(ORP_MONITOR_CADENCE)),
        bound: Bound::AtMost(dur(DurationMs::from_mins(15))),
        depends: "Amplification detection latency for enumerable authority (§7.11)",
        source: "§3.9",
    },
    /// Residual-security margin `M`.
    ResidualSecurityMargin => "M" {
        kind: Security, unit: Bits,
        default: fixed(Value::Bits(RESIDUAL_SECURITY_MARGIN_BITS)),
        bound: Bound::AtLeast(Value::Bits(64)),
        depends: "The leak-budget floor and the use-class tiers (§7.11)",
        source: "§3.9",
    },
    /// `N_try`.
    NTry => "N_try" {
        kind: Security, unit: Count,
        default: fixed(Value::Count(N_TRY)),
        bound: Bound::AtMost(Value::Count(10)),
        depends: "The Tier-L recovery bound N_try · 2^−H (§7.11)",
        source: "§3.9",
    },
    /// `N_import`.
    NImport => "N_import" {
        kind: Security, unit: Count,
        default: fixed(Value::Count(N_IMPORT)),
        bound: Bound::AtMost(Value::Count(100)),
        depends: "The high-entropy import-equality recovery bound N_import · 2^−H ≤ N_import · 2^−M (§7.11)",
        source: "§3.9",
    },
    /// V quorum: checked by [`check_v_quorum`].
    VQuorum => "v-quorum" {
        kind: Security, unit: Count,
        default: DefaultValue::Derived(
            "1 operator-run V: the documented bootstrap exception; the dependent guarantee is unavailable and labeled until an independent quorum or hardware counter is present"
        ),
        bound: Bound::Rule(
            "more than half of the independent Vs (k_ind > n_ind/2, n_ind >= 1), or a hardware monotonic counter outside the operator's control"
        ),
        depends: "Q_L against the operator; commit ordering and anchor integrity (§7.11)",
        source: "§3.9",
    },
    /// `Q_L`: lineage lifetime cap on charged-channel bits, set per lineage: checked by
    /// [`check_q_l`].
    QL => "Q_L" {
        kind: Security, unit: Bits,
        default: DefaultValue::Derived("L_l = max(0, min(48, H_l - M)); never rises"),
        bound: Bound::Rule(
            "at most L_l = max(0, min(48, H_l - M)) for the lineage (H_l the lowest H of any version ever registered to it), and never raised"
        ),
        depends: "At most Q_L bits per live lineage through charged channels; per-lineage recovery <= 2^(Q_L - H_l) <= 2^-M (§7.11, §25 C2)",
        source: "§3.9, §25 C2",
    },
    /// Lifetime of authority minted through the gate, where the issuer supports expiry.
    GateMintedAuthorityLifetime => "gate-minted-authority-lifetime" {
        kind: Security, unit: Duration,
        default: fixed(dur(GATE_MINTED_AUTHORITY_LIFETIME)),
        bound: Bound::AtMost(dur(DurationMs::from_days(7))),
        depends: "Lifetime of orphaned or misclassified gate-minted authority (§7.11)",
        source: "§3.9",
    },

    // ---- §25 C1 operational defaults ----
    /// Ceiling *C* for spaces whose policy enables a burn trigger; no default otherwise.
    BurnCeiling => "burn-ceiling" {
        kind: Operational, unit: Duration,
        default: fixed(dur(BURN_CEILING)),
        bound: Bound::Unbounded,
        depends: "A request deadline of up to 46 d never hits burn-conflicts-acceptance-contract",
        source: "§25 C1",
    },
    /// Dispute window *D*.
    DisputeWindow => "dispute-window" {
        kind: Operational, unit: Duration,
        default: fixed(dur(DISPUTE_WINDOW)),
        bound: Bound::Unbounded,
        depends: "Evidence reaches dispute-close by the request deadline + 44 d",
        source: "§25 C1",
    },
    /// `acceptance-deadline`.
    AcceptanceDeadline => "acceptance-deadline" {
        kind: Operational, unit: Duration,
        default: fixed(dur(ACCEPTANCE_DEADLINE)),
        bound: Bound::Unbounded,
        depends: "When an unaccepted request lapses (§6.5)",
        source: "§6.5, §25 C1",
    },
    /// `ledger-detail-retention`, from the later of final state and end of exposure.
    LedgerDetailRetention => "ledger-detail-retention" {
        kind: Operational, unit: Duration,
        default: fixed(dur(LEDGER_DETAIL_RETENTION)),
        bound: Bound::Unbounded,
        depends: "When disclosure-ledger detail becomes unreadable (§7.10)",
        source: "§25 C1",
    },
    /// L0 link serving lifetime (maximum 365 d).
    LinkL0Lifetime => "link-l0-lifetime" {
        kind: Operational, unit: Duration,
        default: fixed(dur(LINK_L0_LIFETIME)),
        bound: Bound::AtMost(dur(DurationMs::from_days(365))),
        depends: "Serving lifetime checked at every online redemption (§13.8)",
        source: "§25 C1",
    },
    /// L1 link serving lifetime (maximum 30 d).
    LinkL1Lifetime => "link-l1-lifetime" {
        kind: Operational, unit: Duration,
        default: fixed(dur(LINK_L1_LIFETIME)),
        bound: Bound::AtMost(dur(DurationMs::from_days(30))),
        depends: "Serving lifetime checked at every online redemption (§13.8)",
        source: "§25 C1",
    },
    /// L2 link serving lifetime (maximum 30 d).
    LinkL2Lifetime => "link-l2-lifetime" {
        kind: Operational, unit: Duration,
        default: fixed(dur(LINK_L2_LIFETIME)),
        bound: Bound::AtMost(dur(DurationMs::from_days(30))),
        depends: "Serving lifetime checked at every online redemption (§13.8)",
        source: "§25 C1",
    },
    /// L3 link serving lifetime (maximum 24 h).
    LinkL3Lifetime => "link-l3-lifetime" {
        kind: Operational, unit: Duration,
        default: fixed(dur(LINK_L3_LIFETIME)),
        bound: Bound::AtMost(dur(DurationMs::from_hours(24))),
        depends: "Serving lifetime checked at every online redemption (§13.8)",
        source: "§25 C1",
    },
    /// L1/L2 join and enrollment ticket lifetime (maximum 7 d; still `once`).
    TicketLifetime => "ticket-lifetime" {
        kind: Operational, unit: Duration,
        default: fixed(dur(TICKET_LIFETIME)),
        bound: Bound::AtMost(dur(DurationMs::from_days(7))),
        depends: "Serving lifetime checked at every online redemption (§13.8)",
        source: "§25 C1",
    },
    /// `max-auto-reply-depth`.
    MaxAutoReplyDepth => "max-auto-reply-depth" {
        kind: Operational, unit: Count,
        default: fixed(Value::Count(MAX_AUTO_REPLY_DEPTH)),
        bound: Bound::Unbounded,
        depends: "Agents stop automatic replies at this chain depth and ask their controller (§6.7)",
        source: "§25 C1",
    },
    /// Automatic replies per sender per thread in chains whose depth cannot be verified.
    UnverifiedDepthAutoReplies => "unverified-depth-auto-replies" {
        kind: Operational, unit: Rate,
        default: fixed(Value::Rate { count: UNVERIFIED_DEPTH_AUTO_REPLIES, per: UNVERIFIED_DEPTH_AUTO_REPLY_WINDOW }),
        bound: Bound::Unbounded,
        depends: "Loop protection for unverified reply chains (§6.7)",
        source: "§25 C1",
    },
    /// Absolute deadline of one outbound webhook attempt.
    WebhookAttemptDeadline => "webhook-attempt-deadline" {
        kind: Operational, unit: Duration,
        default: fixed(dur(WEBHOOK_ATTEMPT_DEADLINE)),
        bound: Bound::Unbounded,
        depends: "Outbound webhook attempt clock (§17.3)",
        source: "§25 C1",
    },
    /// Connect plus TLS deadline; a miss is a pre-send failure and is retried.
    WebhookConnectDeadline => "webhook-connect-deadline" {
        kind: Operational, unit: Duration,
        default: fixed(dur(WEBHOOK_CONNECT_DEADLINE)),
        bound: Bound::Unbounded,
        depends: "Pre-send versus post-send failure typing (§17.3)",
        source: "§25 C1",
    },
    /// Ingest acknowledgment deadline; durable accept first, then processing.
    IngestAckDeadline => "ingest-ack-deadline" {
        kind: Operational, unit: Duration,
        default: fixed(dur(INGEST_ACK_DEADLINE)),
        bound: Bound::Unbounded,
        depends: "Ingest acknowledgment (§17.3)",
        source: "§25 C1",
    },
    /// First delay of the full-jitter exponential backoff.
    RetryBackoffBase => "retry-backoff-base" {
        kind: Operational, unit: Duration,
        default: fixed(dur(RETRY_BACKOFF_BASE)),
        bound: Bound::Unbounded,
        depends: "Retry schedule (§10.1, §17.3)",
        source: "§25 C1",
    },
    /// Cap on the retry delay.
    RetryBackoffCap => "retry-backoff-cap" {
        kind: Operational, unit: Duration,
        default: fixed(dur(RETRY_BACKOFF_CAP)),
        bound: Bound::Unbounded,
        depends: "Retry schedule (§10.1, §17.3)",
        source: "§25 C1",
    },
    /// Retry horizon, after which work is dead-lettered.
    RetryHorizon => "retry-horizon" {
        kind: Operational, unit: Duration,
        default: fixed(dur(RETRY_HORIZON)),
        bound: Bound::Unbounded,
        depends: "Dead-lettering; dedup retention must exceed it plus the redrive window (§10.2)",
        source: "§25 C1",
    },
    /// Manual redrive window after dead-lettering.
    RedriveWindow => "redrive-window" {
        kind: Operational, unit: Duration,
        default: fixed(dur(REDRIVE_WINDOW)),
        bound: Bound::Unbounded,
        depends: "Redrive; an E2 sink keeps event IDs longer than the horizon plus this window (§10.2)",
        source: "§25 C1",
    },
    /// Webhook signature freshness.
    SignatureFreshness => "signature-freshness" {
        kind: Operational, unit: Duration,
        default: fixed(dur(SIGNATURE_FRESHNESS)),
        bound: Bound::Unbounded,
        depends: "Webhook replay window (§17.3)",
        source: "§25 C1",
    },
    /// Response-body read limit.
    ResponseBodyReadMax => "response-body-read-max" {
        kind: Operational, unit: Bytes,
        default: fixed(Value::Bytes(RESPONSE_BODY_READ_MAX)),
        bound: Bound::Unbounded,
        depends: "Outbound webhook response handling (§17.3)",
        source: "§25 C1",
    },
    /// Ping webhook size limit.
    PingMaxSize => "ping-max-size" {
        kind: Operational, unit: Bytes,
        default: fixed(Value::Bytes(PING_MAX_SIZE)),
        bound: Bound::Unbounded,
        depends: "Ping webhooks (§17.3)",
        source: "§25 C1",
    },
    /// Egress event size limit; an oversize message is skipped and reported, never truncated.
    EgressEventMaxSize => "egress-event-max-size" {
        kind: Operational, unit: Bytes,
        default: fixed(Value::Bytes(EGRESS_EVENT_MAX_SIZE)),
        bound: Bound::Unbounded,
        depends: "Egress webhooks (§17.3)",
        source: "§25 C1",
    },
    /// Ingest body size limit; an adapter may declare up to 25 MiB.
    IngestBodyMaxSize => "ingest-body-max-size" {
        kind: Operational, unit: Bytes,
        default: fixed(Value::Bytes(INGEST_BODY_MAX_SIZE)),
        bound: Bound::AtMost(Value::Bytes(INGEST_BODY_DECLARED_MAX)),
        depends: "Ingest webhooks (§17.3)",
        source: "§25 C1",
    },
    /// Sink URL length limit, in characters.
    SinkUrlMaxLength => "sink-url-max-length" {
        kind: Operational, unit: Count,
        default: fixed(Value::Count(SINK_URL_MAX_LENGTH)),
        bound: Bound::Unbounded,
        depends: "Webhook registration (§17.3)",
        source: "§25 C1",
    },
    /// Challenge re-verification interval (also at every signing-key rotation).
    ChallengeReverifyInterval => "challenge-reverify-interval" {
        kind: Operational, unit: Duration,
        default: fixed(dur(CHALLENGE_REVERIFY_INTERVAL)),
        bound: Bound::Unbounded,
        depends: "Sink challenge verification; deliveries pause only once it lapses (§17.3)",
        source: "§25 C1",
    },
    /// How long before lapse re-verification starts.
    ChallengeReverifyLead => "challenge-reverify-lead" {
        kind: Operational, unit: Duration,
        default: fixed(dur(CHALLENGE_REVERIFY_LEAD)),
        bound: Bound::Unbounded,
        depends: "Sink challenge verification (§17.3)",
        source: "§25 C1",
    },
    /// Bundle size limit; `rtk bundle export` splits larger exports.
    BundleMaxSize => "bundle-max-size" {
        kind: Operational, unit: Bytes,
        default: fixed(Value::Bytes(BUNDLE_MAX_SIZE)),
        bound: Bound::Unbounded,
        depends: "Bundle parser limits (§5.1)",
        source: "§5.1, §25 C1",
    },
    /// Bundle item limit.
    BundleMaxItems => "bundle-max-items" {
        kind: Operational, unit: Count,
        default: fixed(Value::Count(BUNDLE_MAX_ITEMS)),
        bound: Bound::Unbounded,
        depends: "Bundle parser limits (§5.1)",
        source: "§5.1, §25 C1",
    },
    /// QR parts per bundle sequence.
    BundleMaxQrParts => "bundle-max-qr-parts" {
        kind: Operational, unit: Count,
        default: fixed(Value::Count(BUNDLE_MAX_QR_PARTS)),
        bound: Bound::Unbounded,
        depends: "Bundle parser limits (§5.1)",
        source: "§5.1, §25 C1",
    },
    /// QR reassembly timeout; an incomplete sequence is discarded at the timeout.
    BundleReassemblyTimeout => "bundle-reassembly-timeout" {
        kind: Operational, unit: Duration,
        default: fixed(dur(BUNDLE_REASSEMBLY_TIMEOUT)),
        bound: Bound::Unbounded,
        depends: "Bundle parser limits (§5.1)",
        source: "§5.1, §25 C1",
    },
}

/// `L_ℓ = max(0, min(48, H_ℓ − M))` (§25 C2), where `h_bits` is the lowest H of any version
/// ever registered to the lineage and `m_bits` the residual-security margin.
pub const fn l_cap(h_bits: u32, m_bits: u32) -> u32 {
    let surplus = h_bits.saturating_sub(m_bits);
    if surplus < Q_L_CAP_BITS {
        surplus
    } else {
        Q_L_CAP_BITS
    }
}

/// Checks a requested `Q_L` for a lineage (§25 C2): it must not exceed `L_ℓ`, and, once a
/// lineage has a `Q_L`, it may be lowered but never raised.
pub fn check_q_l(
    requested_bits: u32,
    current_bits: Option<u32>,
    h_bits: u32,
    m_bits: u32,
) -> Result<(), Outcome> {
    let within_cap = requested_bits <= l_cap(h_bits, m_bits);
    let never_rises = current_bits.is_none_or(|current| requested_bits <= current);
    if within_cap && never_rises {
        Ok(())
    } else {
        Err(Outcome::BoundViolated {
            parameter: Param::QL,
        })
    }
}

/// Checks the V-quorum row (§3.9): more than half of `independent_n ≥ 1` independent Vs, or a
/// hardware monotonic counter outside the operator's control. The single operator-run V
/// default fails this check: its dependent guarantee is unavailable and labeled.
pub fn check_v_quorum(
    independent_k: u64,
    independent_n: u64,
    hardware_counter: bool,
) -> Result<(), Outcome> {
    let quorum =
        independent_n >= 1 && independent_k <= independent_n && independent_k > independent_n / 2;
    if hardware_counter || quorum {
        Ok(())
    } else {
        Err(Outcome::BoundViolated {
            parameter: Param::VQuorum,
        })
    }
}

/// Checks the full dedup-retention bound (§3.9): at least 7 days, and at least the longest
/// declared retry and redrive horizon plus the maximum tolerated clock skew.
pub fn check_dedup_retention(
    retention: DurationMs,
    longest_retry_and_redrive_horizon: DurationMs,
    max_clock_skew: DurationMs,
) -> Result<(), Outcome> {
    // A horizon plus skew beyond the largest duration is more than any retention covers.
    let covered = longest_retry_and_redrive_horizon
        .checked_add(max_clock_skew)
        .is_some_and(|needed| retention >= needed);
    if retention >= DEDUP_RETENTION_FLOOR && covered {
        Ok(())
    } else {
        Err(Outcome::BoundViolated {
            parameter: Param::DedupRetention,
        })
    }
}
