//! The secret handle: what a model and every crate outside the custodian hold in place of a
//! secret's value (§7.11). It is not secret to members and never crosses a bridge.
//!
//! The value type does not exist in this crate; only `rtk-custodian` can name it.

use crate::classes::{EnforcementClass, MraClass, SecretKind, UseClass};
use crate::ids::SecretHandleId;
use crate::time::Timestamp;
use serde::{Deserialize, Serialize};

/// The words every handle shows when any pass-through (MRA-4) use is allowed (§7.11).
pub const REVEAL_EQUIVALENT_LABEL: &str = "reveal-equivalent if your agent tries.";

/// What the server can still conceal about a revocation or burn (§7.11, §18.5).
pub const SECRET_END_NOTICE: &str = "A server can hide a revocation or burn from other devices for up to 72 hours after the maker’s last confirmation (longer with a slow clock), or until expiry if it hides the end from the maker too.";

/// One allowed use as the handle shows it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HandleUse {
    /// The use as the policy names it, such as `bound:github:get_repo` or `http-header`.
    pub name: String,
    /// Its use class.
    pub class: UseClass,
    /// The enforcement class on its path of use (§12.6).
    pub enforcement: EnforcementClass,
}

/// A secret handle: `secret:<id>` with the metadata §7.11 says the handle shows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "RawSecretHandle")]
pub struct SecretHandle {
    id: SecretHandleId,
    display_name: String,
    kind: SecretKind,
    uses: Vec<HandleUse>,
    budget_remaining: Option<u64>,
    expiry: Timestamp,
    labels: Vec<String>,
}

impl SecretHandle {
    /// Builds a handle. When any use is pass-through (MRA-4), the reveal-equivalent label is
    /// added if missing, so no handle for such a secret can omit it.
    pub fn new(
        id: SecretHandleId,
        display_name: String,
        kind: SecretKind,
        uses: Vec<HandleUse>,
        budget_remaining: Option<u64>,
        expiry: Timestamp,
        mut labels: Vec<String>,
    ) -> Self {
        let pass_through = uses
            .iter()
            .any(|u| u.class == UseClass::Mediated(MraClass::Mra4));
        if pass_through && !labels.iter().any(|l| l == REVEAL_EQUIVALENT_LABEL) {
            labels.push(REVEAL_EQUIVALENT_LABEL.to_owned());
        }
        Self {
            id,
            display_name,
            kind,
            uses,
            budget_remaining,
            expiry,
            labels,
        }
    }

    /// The handle ID, shown as `secret:<id>`.
    pub fn id(&self) -> SecretHandleId {
        self.id
    }

    /// The creator's display name.
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// The declared kind.
    pub fn kind(&self) -> SecretKind {
        self.kind
    }

    /// The allowed uses with their classes.
    pub fn uses(&self) -> &[HandleUse] {
        &self.uses
    }

    /// A published count is not evidence of what this custodian can still use (§7.11).
    pub fn without_budget_evidence(mut self) -> Self {
        if self.budget_remaining.take().is_some() {
            self.labels.push("remaining uses not known".to_owned());
        }
        self
    }

    /// The budget remaining as the custodian last knew it. Unknown counts carry a label
    /// to distinguish them from policies with no count.
    pub fn budget_remaining(&self) -> Option<u64> {
        self.budget_remaining
    }

    /// The expiry every use policy carries.
    pub fn expiry(&self) -> Timestamp {
        self.expiry
    }

    /// Label strings the handle shows, such as "reviewed, not tested." or
    /// [`REVEAL_EQUIVALENT_LABEL`].
    pub fn labels(&self) -> &[String] {
        &self.labels
    }
}

#[derive(Deserialize)]
struct RawSecretHandle {
    id: SecretHandleId,
    display_name: String,
    kind: SecretKind,
    uses: Vec<HandleUse>,
    budget_remaining: Option<u64>,
    expiry: Timestamp,
    labels: Vec<String>,
}

impl From<RawSecretHandle> for SecretHandle {
    fn from(raw: RawSecretHandle) -> Self {
        SecretHandle::new(
            raw.id,
            raw.display_name,
            raw.kind,
            raw.uses,
            raw.budget_remaining,
            raw.expiry,
            raw.labels,
        )
    }
}
