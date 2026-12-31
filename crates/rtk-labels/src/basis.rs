//! What an answer about a guarantee rests on (§3.2, §3.9): for each condition what was looked at
//! on this installation and when, or why nobody can look.
use rtk_types::defaults::Value;
use rtk_types::{DurationMs, Param, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// What is known of one condition besides whether it holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Basis {
    /// What was looked at, or why the condition cannot be observed or was not.
    pub seen: String,
    /// When the fact was established, for one that ages.
    #[schemars(with = "Option<u64>")]
    pub at: Option<Timestamp>,
    /// How old the fact was when this answer was given.
    #[schemars(with = "Option<u64>")]
    pub age: Option<DurationMs>,
    /// How old it may be, or the value in force and the limit it has to respect.
    pub bound: Option<String>,
    /// `false` when no participant can observe the condition, here or elsewhere.
    pub observable: bool,
}

impl Basis {
    /// A fact that was read for this answer.
    pub fn now(seen: impl Into<String>) -> Self {
        Self {
            seen: seen.into(),
            at: None,
            age: None,
            bound: None,
            observable: true,
        }
    }

    /// A fact that was established at `at`.
    pub fn since(seen: impl Into<String>, at: Timestamp, now: Timestamp) -> Self {
        Self {
            at: Some(at),
            age: Some(now.saturating_since(at)),
            ..Self::now(seen)
        }
    }

    /// The age up to which the fact counts.
    pub fn within(mut self, limit: DurationMs) -> Self {
        self.bound = Some(format!("at most {} old", plain(limit)));
        self
    }

    fn never(seen: &str) -> Self {
        Self {
            observable: false,
            ..Self::now(seen)
        }
    }
}

/// The largest unit that keeps the value to a few digits, rounded down.
fn plain(duration: DurationMs) -> String {
    let seconds = duration.as_millis() / 1_000;
    match seconds {
        0..120 => format!("{seconds} s"),
        120..7_200 => format!("{} min", seconds / 60),
        7_200..172_800 => format!("{} h", seconds / 3_600),
        _ => format!("{} days", seconds / 86_400),
    }
}

impl std::fmt::Display for Basis {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.seen)?;
        if let Some(age) = self.age {
            write!(f, ", seen {} ago", plain(age))?;
        }
        if let Some(bound) = &self.bound {
            write!(f, ", {bound}")?;
        }
        Ok(())
    }
}

/// The value of `parameter` in force here beside its limit (§3.9). `None` for a bound that is a
/// relation between values, not a limit on one.
pub fn in_force(parameter: Param, value: Value) -> (bool, Basis) {
    let holds = parameter.check(value).is_ok();
    let mut basis = Basis::now(format!("{parameter} is {value} here"));
    basis.bound = Some(format!("the limit is {}", parameter.spec().bound));
    (holds, basis)
}

pub const HOST_INDEPENDENT: &str = "host-independent admission";
pub const KT_FRESH: &str = "fresh KT head";
pub const KT_WITNESSED: &str = "k independent witnesses";
pub const NO_HOST_PATH: &str = "no host-operated plaintext path";
pub const RELEASE_INDEPENDENT: &str = "independent release trust";
pub const DIRECT: &str = "the space remains a direct space";
pub const GROUP_VALID: &str = "the MLS group state and device keys remain valid";
pub const ADMISSION_VALID: &str = "the admission credential and join consent are valid";
pub const KEY_UNCOMPROMISED: &str = "the device signing key remains uncompromised";
pub const LATER_MESSAGE: &str = "a later message or checkpoint arrives";
pub const CLASS_SUPPORTS: &str = "the endpoint enforcement class supports the operation";
pub const CONSENT_FRESH: &str = "the consent projection is fresh";
pub const CONTROLLER_SEPARATE: &str = "controller separation exists for loosening";
pub const VALUE_INSIDE: &str = "the value stays inside the authorized use";
pub const ADAPTER_REVIEWED: &str = "the adapter and reflection declaration are reviewed";
pub const TWIN_INDEPENDENT: &str = "the twin is distinct and independent";
pub const COMPARED_COVERED: &str = "the compared field meets its coverage bound";
pub const REFLECTION_CURRENT: &str = "the adapter's non-reflection review remains current";
pub const REVEAL_ACKNOWLEDGED: &str = "creator acknowledged reveal-equivalence";
pub const CUSTODIAN_CLASS: &str = "the custodian is in the declared class";
pub const CLOSED_SET: &str = "the operation is in the reviewed closed set";
pub const PASSPORT_CURRENT: &str = "the passport is caller-bound and current";
pub const DESTINATION_MATCHES: &str = "the destination matches the creator's policy";
pub const REQUESTER_SEES: &str = "the requester already sees the target";
pub const UNGUESSABLE: &str = "identifiers are unguessable";
pub const LISTING_EXPLICIT: &str = "listing is explicit";
pub const EVIDENCE_REACHABLE: &str = "the independent evidence journal is reachable";
pub const E2_CONTRACT: &str = "for E2 exactly-once (enforced-conditional), the external system honors its idempotency contract within the key-retention window";
pub const JOURNAL_DURABLE: &str = "the independent journal is durable";
pub const LEDGER_DURABLE: &str = "the ledger journal is durable";
pub const ISSUER_ROLE: &str = "the signing key matches the issuer role";
pub const CREDENTIAL_CONTROLLED: &str = "the credential is controlled by Ratatoskr";
pub const BURN_SYNCED: &str = "endpoints sync within the configured freshness bound";
pub const KEYS_DESTROYED: &str =
    "all decryption keys and derivation secrets were destroyed everywhere";
pub const CHANNEL_SEPARATE: &str = "the confirmation channel is outside the agent's control";
pub const VALIDATED_FIRST: &str = "the endpoint validates the message before dispatch";
pub const HOST_KEEPS_LIST: &str = "the host-visible list is followed";

/// Conditions that no participant can observe, each with the reason. An answer that depends on one
/// never says that the guarantee is in force; a contradiction that was seen still fails it.
pub const UNOBSERVABLE: &[(&str, &str)] = &[
    (
        KEY_UNCOMPROMISED,
        "a copied key signs exactly as the original does, so nobody can see that it was not copied; a revocation or a suspect range tells it afterwards",
    ),
    (
        VALUE_INSIDE,
        "a value that leaves a use in changed form cannot be recognized; only recognizable echoes are recorded",
    ),
    (
        REQUESTER_SEES,
        "it is decided for one requester at each opening, and there is no standing fact to observe",
    ),
    (
        UNGUESSABLE,
        "how an identifier was drawn cannot be seen from the identifier; this program draws its own from the operating system's random source",
    ),
    (
        E2_CONTRACT,
        "only the external system knows how it treats a repeated key; a duplicate it reports is recorded",
    ),
    (
        KEYS_DESTROYED,
        "other members, archives, backups and custodians can keep copies that nobody else sees; each deletion receipt is only its issuer's claim",
    ),
    (
        HOST_KEEPS_LIST,
        "what the host reads or keeps beyond its list happens on its own machine; only a change of its signed statement is seen",
    ),
];

/// Why `condition` has no value in an answer that gives no reason of its own.
pub(crate) fn missing(condition: &str) -> Basis {
    UNOBSERVABLE
        .iter()
        .find(|(name, _)| *name == condition)
        .map_or_else(
            || Basis::now("not observed here"),
            |(_, why)| Basis::never(why),
        )
}
