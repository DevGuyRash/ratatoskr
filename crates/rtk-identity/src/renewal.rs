//! Renewal of an org's online certificates (§4.1, §4.7).
//!
//! An identity authority certifies a principal for [`CREDENTIAL_LIFETIME`], and the org root
//! certifies the authority's signing key for as long. Both are renewed once a third of that is
//! left. A renewal says again what was said before and moves only the expiry: the key or the
//! principal, its org, kind and controller set stay, and so does `issued_at`, because a statement
//! signed before the renewal is still checked at its own time. Whoever reads a renewal holds the
//! earlier one and checks exactly that, so a renewal cannot widen anything. A handle may differ:
//! the authority changes it on its own (§13.9), and it names the principal without giving it
//! anything. The authority may also add the objection window its deployment chose since (§3.9), which
//! stands for later entries of the journal only.
//!
//! A clock that runs ahead certifies for too long, and from a day that has not come. Nobody with a
//! right clock takes such a renewal on ([`overlong`]), and nobody accepts a certificate before it
//! begins. Whoever made either replaces it once its own clock is right ([`to_renew`]). Only then
//! does `issued_at` move, back to the present: nothing was signed before it that it would exclude.
//!
//! The authority decides on its own, from what it recorded, whom it renews. No device asks for a
//! renewal, so the holder of a stolen device key has nothing to ask with.

use crate::error::IdentityError;
use crate::org::{IdentityAuthorityKeyCertificate, OrgRoot};
use rtk_crypto::SigningKey;
use rtk_proto::{PrincipalCredential, Signed};
use rtk_types::{DurationMs, Timestamp};
use serde::{Deserialize, Serialize};

/// How long an authority certificate or a principal credential is issued and renewed for.
pub const CREDENTIAL_LIFETIME: DurationMs = DurationMs::from_days(30);

/// What is left of [`CREDENTIAL_LIFETIME`] when a renewal is due: a third, as for every
/// certificate (§4.7).
pub const RENEWAL_LEAD: DurationMs = DurationMs::from_days(10);

/// Whether something that expires at `expiry` is due for renewal.
pub fn renewal_due(expiry: Timestamp, now: Timestamp) -> bool {
    expiry <= now.saturating_add(RENEWAL_LEAD)
}

/// Whether something that expires at `expiry` was renewed by a clock that ran ahead of `now`: no
/// renewal lasts longer than [`CREDENTIAL_LIFETIME`]. An hour is left for clocks that differ.
pub fn overlong(expiry: Timestamp, now: Timestamp) -> bool {
    expiry
        > now
            .saturating_add(CREDENTIAL_LIFETIME)
            .saturating_add(DurationMs::from_hours(1))
}

/// Whether what this authority made from `issued_at` until `expiry` is to be made again: it is due,
/// or a clock that ran ahead made it.
pub fn to_renew(issued_at: Timestamp, expiry: Timestamp, now: Timestamp) -> bool {
    renewal_due(expiry, now) || overlong(expiry, now) || issued_at > now
}

/// Whether the deployment chose another objection window than `held` states, so that `held` is made
/// again before it is due.
pub fn window_differs(held: &PrincipalCredential, window: DurationMs, now: Timestamp) -> bool {
    held.objection_windows.changed_to(window, now).is_some()
}

/// A renewed principal credential, as the identity authority journals it for the principal: every
/// device of the principal and every member of its spaces reads it there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialRenewal {
    /// The credential.
    pub credential: Signed<PrincipalCredential>,
    /// The authority key that signed it, certified by the org root.
    pub authority: IdentityAuthorityKeyCertificate,
}

/// Whether `next` says what `held` says and lasts longer, from the same day on or from an earlier
/// one: what a clock that ran ahead issued was issued again with a right date.
pub fn renews(held: &PrincipalCredential, next: &PrincipalCredential) -> bool {
    next.expiry > held.expiry && next.issued_at <= held.issued_at && says_the_same(held, next)
}

/// Whether `next` takes the place of `held` at `now`: it renews it, or `held` is one of a clock that
/// ran ahead. Never one that is such itself.
pub fn replaces(held: &PrincipalCredential, next: &PrincipalCredential, now: Timestamp) -> bool {
    let wrong = |credential: &PrincipalCredential| {
        overlong(credential.expiry, now) || credential.issued_at > now
    };
    says_the_same(held, next) && !wrong(next) && (wrong(held) || renews(held, next))
}

fn says_the_same(held: &PrincipalCredential, next: &PrincipalCredential) -> bool {
    next.objection_windows.extends(&held.objection_windows)
        && *next
            == PrincipalCredential {
                issued_at: next.issued_at,
                expiry: next.expiry,
                handle: next.handle.clone(),
                recovery_receipts: next.recovery_receipts.clone(),
                external_roles: next.external_roles.clone(),
                objection_windows: next.objection_windows.clone(),
                ..held.clone()
            }
}

impl IdentityAuthorityKeyCertificate {
    /// Whether this certifies the key `held` certifies, for the same org, and lasts longer from the
    /// same time on, or begins earlier: a clock that ran ahead made `held`.
    pub fn renews(&self, held: &Self) -> bool {
        self.org == held.org
            && self.key == held.key
            && (self.issued_at < held.issued_at
                || self.issued_at == held.issued_at && self.expiry > held.expiry)
    }

    /// This certificate, valid for another [`CREDENTIAL_LIFETIME`] from `now`.
    pub fn renewed(&self, root: &SigningKey, now: Timestamp) -> Result<Self, IdentityError> {
        Self::sign(
            self.org,
            self.key,
            self.issued_at.min(now),
            now.saturating_add(CREDENTIAL_LIFETIME),
            root,
        )
    }
}

impl CredentialRenewal {
    /// What the authority `authority` certifies makes of `held` at `now`: it never lasts beyond the
    /// certificate. `window` is the objection window that the authority's deployment has now. Nothing
    /// where that would not last longer.
    pub fn next(
        held: &PrincipalCredential,
        authority: &IdentityAuthorityKeyCertificate,
        window: DurationMs,
        now: Timestamp,
    ) -> Option<PrincipalCredential> {
        let windows = held.objection_windows.changed_to(window, now);
        let next = PrincipalCredential {
            issued_at: held.issued_at.min(now),
            expiry: now
                .saturating_add(CREDENTIAL_LIFETIME)
                .min(authority.expiry),
            objection_windows: windows.unwrap_or_else(|| held.objection_windows.clone()),
            ..held.clone()
        };
        replaces(held, &next, now).then_some(next)
    }

    /// Renew `held` with the authority key `authority` certifies.
    pub fn sign(
        held: &PrincipalCredential,
        authority: IdentityAuthorityKeyCertificate,
        key: &SigningKey,
        window: DurationMs,
        now: Timestamp,
    ) -> Result<Self, IdentityError> {
        let next = Self::next(held, &authority, window, now)
            .filter(|_| key.verifying_key() == authority.key)
            .ok_or(IdentityError::PolicyDenied)?;
        Ok(Self {
            credential: Signed::sign(next, key).map_err(|_| IdentityError::SignatureInvalid)?,
            authority,
        })
    }

    /// Check it at `now` under the pinned `root`, against the credential held before.
    pub fn verify(
        &self,
        held: &PrincipalCredential,
        root: &OrgRoot,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        crate::core::verify_principal_credential(&self.credential, &self.authority, root, now)?;
        if !replaces(held, &self.credential.statement, now) {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(())
    }
}
