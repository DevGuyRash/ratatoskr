//! Signed withdrawal of broken mechanisms (PRD §23.4; spec 17 CN-11, CN-12, T-CN-7, T-CN-8).
//!
//! A mechanism found to be broken is withdrawn through a policy statement that a release signer
//! of the deployment signs. Withdrawal is monotone: once an endpoint applied it, the mechanism
//! stays withdrawn, and the endpoint refuses it wherever it appears afterwards (a capability
//! offer, a space requirement, a use). A bound-use adapter is withdrawn by its capability
//! identifier `secret.adapter.<id>`, so a secret whose policy allows only that adapter has no
//! usable clause left until its creator re-issues it.
use crate::error::PolicyError;
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_proto::Signed;
use rtk_types::capabilities::{self, CapabilityId, CapabilityKind};
use rtk_types::{Outcome, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Domain separation for withdrawal statements: only a release signer signs one.
pub const CAPABILITY_WITHDRAWAL: StatementClass =
    StatementClass::new("ratatoskr.capability-withdrawal", KeyClass::ReleaseSigner);

/// The prefix of a bound-use adapter's capability identifier (§23.4).
pub const ADAPTER_PREFIX: &str = "secret.adapter.";

/// The longest reason a withdrawal carries.
pub const MAX_WITHDRAWAL_REASON: usize = 1024;

/// The most withdrawals one endpoint keeps.
pub const MAX_WITHDRAWALS: usize = 4096;

/// A policy statement withdrawing one broken mechanism.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityWithdrawal {
    /// The withdrawn mechanism: a registered capability, or a bound-use adapter.
    pub capability: CapabilityId,
    /// When the release signer withdrew it.
    pub withdrawn_at: Timestamp,
    /// Why, for the operators and the explain view.
    pub reason: String,
}

impl rtk_proto::Statement for CapabilityWithdrawal {
    fn statement_class(&self) -> StatementClass {
        CAPABILITY_WITHDRAWAL
    }
}

/// The capability identifier of a bound-use adapter.
pub fn adapter_capability(adapter: &str) -> Result<CapabilityId, PolicyError> {
    format!("{ADAPTER_PREFIX}{adapter}")
        .parse()
        .map_err(|_| PolicyError::Malformed)
}

/// The withdrawals an endpoint applied: monotone, never undone.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Withdrawals {
    applied: BTreeMap<CapabilityId, Signed<CapabilityWithdrawal>>,
}

impl Withdrawals {
    /// Apply a withdrawal signed by one of the deployment's release signers. Returns whether it
    /// withdrew something not withdrawn before. A mandatory-security capability cannot be
    /// negotiated away, so a statement withdrawing one is refused (its replacement comes with a
    /// release); so is one naming neither a registered capability nor a bound-use adapter.
    pub fn apply(
        &mut self,
        signed: &Signed<CapabilityWithdrawal>,
        release_signers: &[VerifyingKey],
        now: Timestamp,
    ) -> Result<bool, PolicyError> {
        let statement = &signed.statement;
        if !release_signers.iter().any(|key| signed.verify(key).is_ok()) {
            return Err(PolicyError::SignatureInvalid);
        }
        if statement.reason.trim().is_empty() || statement.reason.len() > MAX_WITHDRAWAL_REASON {
            return Err(PolicyError::Malformed);
        }
        if statement.withdrawn_at > now {
            return Err(PolicyError::PolicyInputStale);
        }
        let id = statement.capability.as_str();
        let adapter = id
            .strip_prefix(ADAPTER_PREFIX)
            .is_some_and(|name| !name.is_empty());
        match capabilities::lookup(id) {
            Some(def) if def.kind() == CapabilityKind::MandatorySecurity => {
                return Err(PolicyError::PolicyDenied);
            }
            None if !adapter => return Err(PolicyError::PolicyDenied),
            _ => {}
        }
        if self.applied.contains_key(&statement.capability) {
            return Ok(false);
        }
        if self.applied.len() >= MAX_WITHDRAWALS {
            return Err(PolicyError::PolicyDenied);
        }
        self.applied
            .insert(statement.capability.clone(), signed.clone());
        Ok(true)
    }

    /// Whether a mechanism is withdrawn: by the registry, or by a statement applied here.
    pub fn is_withdrawn(&self, id: &CapabilityId) -> bool {
        self.applied.contains_key(id)
            || capabilities::lookup(id.as_str()).is_some_and(|def| def.is_withdrawn())
    }

    /// Refuse a withdrawn mechanism with its own outcome, `capability-withdrawn:<id>`.
    pub fn check(&self, id: &CapabilityId) -> Result<(), Outcome> {
        if self.is_withdrawn(id) {
            Err(Outcome::CapabilityWithdrawn { id: id.clone() })
        } else {
            Ok(())
        }
    }

    /// The statements applied here, in identifier order.
    pub fn statements(&self) -> impl Iterator<Item = &Signed<CapabilityWithdrawal>> {
        self.applied.values()
    }
}
