//! The security bounds one deployment chose (PRD §3.9, P17), stricter than or equal to the bounds
//! registry's.
//!
//! A [`SecurityBounds`] only ever holds values that pass their row of [`crate::defaults`]:
//! [`SecurityBounds::set`] refuses every other one with `bound-violated:⟨parameter⟩`. Only what an
//! endpoint takes from here is a setting: a daemon refuses every other row in its configuration, so
//! that no accepted setting is without effect.
use crate::defaults::{self, Param, Value};
use crate::{DurationMs, Outcome};
use serde::{Deserialize, Serialize};

macro_rules! security_bounds {
    ($($field:ident: $kind:ident($type:ty) = $default:expr, $param:ident;)+) => {
        /// What one deployment stated, by parameter; the registry's default stands for the others.
        /// Durations serialize as whole milliseconds, sizes as bytes.
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "kebab-case", default)]
        pub struct SecurityBounds {
            $(
                #[serde(skip_serializing_if = "Option::is_none")]
                $field: Option<$type>,
            )+
        }
        impl SecurityBounds {
            $(
                #[doc = concat!("The value in force for [`Param::", stringify!($param), "`].")]
                pub fn $field(&self) -> $type {
                    self.$field.unwrap_or($default)
                }
            )+
            /// What the deployment stated itself, in the registry's order.
            pub fn stated(&self) -> impl Iterator<Item = (Param, Value)> {
                [$(self.$field.map(|value| (Param::$param, Value::$kind(value))),)+]
                    .into_iter()
                    .flatten()
            }
            /// Whether a deployment can state `parameter` for itself.
            pub fn is_setting(parameter: Param) -> bool {
                matches!(parameter, $(Param::$param)|+)
            }
            fn store(&mut self, parameter: Param, value: Value) -> bool {
                match (parameter, value) {
                    $((Param::$param, Value::$kind(value)) => self.$field = Some(value),)+
                    _ => return false,
                }
                true
            }
        }
    };
}

security_bounds! {
    kt_max_staleness: Duration(DurationMs) = defaults::KT_MAX_STALENESS, KtMaxStaleness;
    kt_witness_k: Count(u64) = defaults::KT_WITNESS_K, KtWitnessK;
    capability_token_lifetime: Duration(DurationMs) = defaults::CAPABILITY_TOKEN_LIFETIME, CapabilityTokenLifetime;
    capability_token_lifetime_sensitive: Duration(DurationMs) = defaults::CAPABILITY_TOKEN_LIFETIME, CapabilityTokenLifetimeSensitive;
    revocation_feed_freshness: Duration(DurationMs) = defaults::REVOCATION_FEED_FRESHNESS, RevocationFeedFreshness;
    consent_freshness: Duration(DurationMs) = defaults::CONSENT_FRESHNESS, ConsentFreshness;
    burn_sync_max_staleness: Duration(DurationMs) = defaults::BURN_SYNC_MAX_STALENESS, BurnSyncMaxStaleness;
    external_key_status_polling: Duration(DurationMs) = defaults::EXTERNAL_KEY_STATUS_POLLING, ExternalKeyStatusPolling;
    controller_objection_window: Duration(DurationMs) = defaults::CONTROLLER_OBJECTION_WINDOW, ControllerObjectionWindow;
    dedup_retention: Duration(DurationMs) = defaults::DEDUP_RETENTION, DedupRetention;
}

impl SecurityBounds {
    /// Takes a deployment's own value.
    pub fn set(&mut self, parameter: Param, value: Value) -> Result<(), Outcome> {
        let violated = Outcome::BoundViolated { parameter };
        // Nothing is fresh for no time at all, and a token of no lifetime allows nothing.
        if value == Value::Duration(DurationMs::ZERO) {
            return Err(violated);
        }
        match (parameter, value) {
            // The rule of this row needs the longest time that anything here is sent again for.
            (Param::DedupRetention, Value::Duration(retention)) => defaults::check_dedup_retention(
                retention,
                defaults::RETRY_HORIZON.saturating_add(defaults::REDRIVE_WINDOW),
                defaults::SIGNATURE_FRESHNESS,
            )?,
            _ => parameter.check(value)?,
        }
        if self.store(parameter, value) {
            Ok(())
        } else {
            Err(violated)
        }
    }

    /// These settings, each checked again: what was stored or sent is no more than a claim.
    pub fn checked(self) -> Result<Self, Outcome> {
        let mut checked = Self::default();
        for (parameter, value) in self.stated() {
            checked.set(parameter, value)?;
        }
        Ok(checked)
    }

    /// The longest a token may live whose rights start effects, use secrets, spend, admit or
    /// attach (`sensitive`), or any other one: the registry's bound, or less where the deployment
    /// stated less.
    pub fn longest_token(&self, sensitive: bool) -> DurationMs {
        let parameter = if sensitive {
            Param::CapabilityTokenLifetimeSensitive
        } else {
            Param::CapabilityTokenLifetime
        };
        let bound = match parameter.spec().bound {
            defaults::Bound::AtMost(Value::Duration(bound)) => bound,
            _ => defaults::CAPABILITY_TOKEN_LIFETIME,
        };
        let stated = self.capability_token_lifetime.unwrap_or(bound);
        let stated = if sensitive {
            stated.min(self.capability_token_lifetime_sensitive.unwrap_or(bound))
        } else {
            stated
        };
        bound.min(stated)
    }

    /// How old the transparency log's head may be in a space whose policy allows `space`.
    pub fn kt_staleness_in(&self, space: DurationMs) -> DurationMs {
        self.kt_max_staleness.map_or(space, |own| own.min(space))
    }

    /// How many independent witnesses a head needs in a space whose policy asks for `space`.
    pub fn kt_witnesses_in(&self, space: u64) -> u64 {
        self.kt_witness_k.map_or(space, |own| own.max(space))
    }
}
