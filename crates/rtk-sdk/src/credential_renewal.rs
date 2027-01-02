//! Renewed principal credentials (§4.1, §4.7).
//!
//! A credential lasts [`rtk_identity::CREDENTIAL_LIFETIME`]. The org's identity authority renews
//! it once a third of that is left and journals the renewal for the principal. The principal's
//! devices and the members of its spaces read that journal anyway, and each takes the renewal on
//! after checking that it says exactly what the credential it holds says, for longer.
//!
//! The authority decides from the principal's journal, which it has just read, whom it renews: a
//! principal a re-issuance ended or one without an active device is left to lapse, and the broker
//! refuses to journal a renewal for one that is revoked.

use rtk_crypto::SigningKey;
use rtk_env::log::{Step, note};
use rtk_identity::{
    CredentialRenewal, IdentityEvent, IdentityRecord, renewal_due, replaces, to_renew,
    window_differs,
};
use rtk_types::{HasOutcome, Outcome, PrincipalId, Timestamp};

use crate::endpoint::{Ctx, IDENTITY};
use crate::store::kind;
use crate::{BrokerClient, Endpoint, Result, SdkError};

pub(crate) const PAST_AUTHORITIES: &str = "founder-past-authorities";

/// The renewal of this device's own credential that its principal's journal does not hold yet.
const UNJOURNALED: &[u8] = b"credential-renewal-unjournaled";

/// When this device last took on a renewal of its own credential.
const RENEWED_AT: &[u8] = b"credential-renewed-at";

/// Refresh the public role snapshot only from binding evidence this issuer verified.
fn with_roles(
    ctx: &Ctx<'_>,
    held: &rtk_proto::PrincipalCredential,
) -> Result<rtk_proto::PrincipalCredential> {
    let mut next = held.clone();
    next.external_roles.clear();
    for binding in crate::identity_bindings::live(ctx, held.principal_id)? {
        if binding.revoked_at().is_none()
            && binding.validity_start() <= ctx.now
            && ctx.now < binding.expiry()
        {
            next.external_roles.push(rtk_proto::CredentialRole {
                key: binding.key().id()?,
                role: binding.role(),
                valid_from: binding.validity_start(),
                expires: binding.expiry(),
            });
        }
    }
    next.external_roles
        .sort_by_key(|r| (r.key.0, r.role.kt_name(), r.valid_from));
    Ok(next)
}

/// Use a fresh witnessed lookup to renew a contact already known to this
/// device. A signature alone cannot replace the trusted history or the pinned root.
pub(crate) fn from_lookup(ctx: &Ctx<'_>, facts: &mut crate::PrincipalFacts) -> Result<()> {
    use rtk_kt::KtAttribute;
    let principal = facts.principal();
    if !ctx.tx.exists(kind::SINGLETON, IDENTITY)? || principal == ctx.principal()? {
        return Ok(());
    }
    let Some(proof) = facts.newest_lookup() else {
        return Ok(());
    };
    let entry = &proof.lookup.entry;
    let [next] = entry.credentials.as_slice() else {
        return Ok(());
    };
    if !replaces(&facts.credential.statement, next, ctx.now) {
        return Ok(());
    }
    let Some(held) = crate::facts::load(ctx.tx, principal)? else {
        return Ok(());
    };
    let log = crate::partner::log_of(ctx.tx, &ctx.inner.trust, held.credential.statement.org)?;
    let Ok(entry) = crate::receive::verdict(log.principal_entry(ctx, principal, proof))? else {
        return Ok(());
    };
    let mut signature = None;
    let mut authority = None;
    for attribute in &entry.attributes {
        match attribute {
            KtAttribute::CredentialSignature(sig) if signature.is_none() => signature = Some(*sig),
            KtAttribute::CredentialIssuer(bytes) if authority.is_none() => {
                let Ok(issuer) = rtk_codec::from_slice(bytes) else {
                    return Ok(());
                };
                authority = Some(issuer);
            }
            KtAttribute::CredentialSignature(_) | KtAttribute::CredentialIssuer(_) => return Ok(()),
            _ => {}
        }
    }
    let (Some(signature), Some(authority)) = (signature, authority) else {
        return Ok(());
    };
    let renewal = CredentialRenewal {
        credential: rtk_proto::Signed {
            statement: next.clone(),
            signature,
        },
        authority,
    };
    let root = crate::trust::root(ctx, held.credential.statement.org)?;
    if renewal
        .verify(&held.credential.statement, &root, ctx.now)
        .is_ok()
    {
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Admission,
            "verified a contact renewal from a witnessed lookup and the pinned organization root",
            principal
        );
        facts.credential = renewal.credential;
        facts.authority = renewal.authority;
    }
    Ok(())
}

/// Take on `renewal` where it renews the credential held for its principal; `false` where it
/// changes nothing or does not check.
fn adopt(ctx: &Ctx<'_>, renewal: &CredentialRenewal) -> Result<bool> {
    let next = &renewal.credential.statement;
    let principal = next.principal_id;
    let Some(mut facts) = crate::facts::load(ctx.tx, principal)? else {
        return Ok(false);
    };
    if !replaces(&facts.credential.statement, next, ctx.now) {
        return Ok(false);
    }
    facts.credential = renewal.credential.clone();
    facts.authority = renewal.authority.clone();
    if let Err(outcome) = crate::receive::verdict(crate::facts::record(
        ctx.tx,
        &ctx.inner.trust,
        ctx.now,
        facts,
    ))? {
        note!(
            Refused,
            Step::Admission,
            "a renewed credential did not check; the one held stays",
            principal,
            outcome
        );
        return Ok(false);
    }
    if ctx.tx.exists(kind::SINGLETON, IDENTITY)? {
        let mut identity = ctx.identity()?;
        if identity.certificate.statement.principal == principal {
            identity.credential = renewal.credential.clone();
            identity.authority = renewal.authority.clone();
            ctx.tx.put(kind::SINGLETON, IDENTITY, &identity)?;
            ctx.tx.put(kind::SINGLETON, RENEWED_AT, &ctx.now)?;
        }
    }
    Ok(true)
}

/// Take on the renewals the journal held here for `principal` carries. One that could not be
/// checked when it arrived, because a change of the org's root had not, counts once it can.
pub(crate) fn settle(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<()> {
    let own = principal == ctx.principal()?;
    for notice in crate::identity_journal::entries_of(ctx.tx, principal, own)? {
        if let Ok(Some(IdentityEvent::Record(IdentityRecord::Renewal(renewal)))) =
            IdentityEvent::from_authority(&notice.event)
        {
            adopt(ctx, &renewal)?;
        }
    }
    Ok(())
}

/// Settle the renewals of `principal` if the credential held for it is due for one, or a clock that
/// ran ahead made it.
pub(crate) fn settle_due(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<()> {
    if crate::facts::load(ctx.tx, principal)?.is_some_and(|facts| {
        let held = &facts.credential.statement;
        to_renew(held.issued_at, held.expiry, ctx.now)
    }) {
        settle(ctx, principal)?;
    }
    Ok(())
}

/// Whether the identity authority may renew `principal`, from what its journal says here.
fn renewable(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<bool> {
    if crate::identity_journal::ended(ctx.tx, &ctx.inner.trust, ctx.now, principal)? {
        return Ok(false);
    }
    let Some(facts) = crate::facts::load(ctx.tx, principal)? else {
        return Ok(false);
    };
    let removed: std::collections::BTreeSet<_> = facts
        .removals
        .iter()
        .map(|removal| removal.removal.statement.device)
        .collect();
    Ok(facts
        .chain
        .iter()
        .any(|entry| !removed.contains(&entry.certificate.statement.device)))
}

impl Endpoint {
    /// When this device's own credential, and the certificate of the authority key behind it,
    /// expire: whichever is first.
    pub async fn credential_expiry(&self) -> Result<Timestamp> {
        self.run(|ctx| {
            let identity = ctx.identity()?;
            Ok(identity
                .credential
                .statement
                .expiry
                .min(identity.authority.expiry))
        })
        .await
    }

    /// Whether this device looks for a renewal of its own credential: the credential or the
    /// certificate behind it is due or has not begun, or this device took the last renewal on while
    /// its clock ran ahead.
    pub async fn wants_renewal(&self) -> Result<bool> {
        self.run(|ctx| {
            let identity = ctx.identity()?;
            let (held, authority) = (&identity.credential.statement, &identity.authority);
            let renewed: Option<Timestamp> = ctx.tx.get(kind::SINGLETON, RENEWED_AT)?;
            Ok(renewal_due(held.expiry.min(authority.expiry), ctx.now)
                || held.issued_at.max(authority.issued_at) > ctx.now
                || renewed.is_some_and(|at| at > ctx.now))
        })
        .await
    }

    /// When this device's own credential, and the certificate of the authority key behind it,
    /// begin to count: whichever is later.
    pub async fn credential_begins(&self) -> Result<Timestamp> {
        self.run(|ctx| {
            let identity = ctx.identity()?;
            let issued = identity.credential.statement.issued_at;
            Ok(issued.max(identity.authority.issued_at))
        })
        .await
    }

    /// As the founder of this endpoint's org, holding its `root` and its identity-authority key:
    /// renew the authority's certificate and this principal's credential when either is due.
    /// Refused when this device was removed from its principal, or a re-issuance ended it. The
    /// renewal is journaled for the principal by [`Self::journal_renewal`].
    pub async fn renew_founder(&self, root: SigningKey, authority: SigningKey) -> Result<bool> {
        self.renew_with(Some(root), authority, None).await
    }

    /// Use an authority key already certified by the offline root (§4.1).
    pub async fn renew_online(
        &self,
        authority: SigningKey,
        certificate: rtk_identity::IdentityAuthorityKeyCertificate,
    ) -> Result<bool> {
        self.renew_with(None, authority, Some(certificate)).await
    }

    async fn renew_with(
        &self,
        root: Option<SigningKey>,
        authority: SigningKey,
        certified: Option<rtk_identity::IdentityAuthorityKeyCertificate>,
    ) -> Result<bool> {
        self.run_changed(move |ctx| {
            let identity = ctx.identity()?;
            let held = &identity.credential.statement;
            let certificate = certified.as_ref().unwrap_or(&identity.authority);
            let changed = certificate != &identity.authority;
            let certificate_due =
                root.is_some() && to_renew(certificate.issued_at, certificate.expiry, ctx.now);
            let window = ctx.bounds()?.controller_objection_window();
            if !changed
                && !to_renew(held.issued_at, held.expiry, ctx.now)
                && !window_differs(held, window, ctx.now)
                && !certificate_due
            {
                return Ok(false);
            }
            let live = crate::trust::root(ctx, held.org)?;
            let removed = crate::facts::load(ctx.tx, held.principal_id)?.is_none_or(|facts| {
                facts
                    .removals
                    .iter()
                    .any(|removal| removal.removal.statement.device == ctx.inner.device)
            });
            if root
                .as_ref()
                .is_some_and(|root| live.key() != root.verifying_key())
                || live.is_compromised()
                || certificate.key != authority.verifying_key()
                || removed
                || !renewable(ctx, held.principal_id)?
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let certificate = match root {
                Some(root) if certificate_due => identity.authority.renewed(&root, ctx.now)?,
                _ => certificate.clone(),
            };
            certificate.verify(&live, ctx.now)?;
            let renewal = CredentialRenewal::sign(
                &with_roles(ctx, held)?,
                certificate,
                &authority,
                window,
                ctx.now,
            )?;
            if !adopt(ctx, &renewal)? {
                return Err(Outcome::PolicyInputStale.into());
            }
            ctx.tx.put(kind::SINGLETON, UNJOURNALED, &renewal)?;
            if changed {
                // Existing members still have credentials issued with the previous
                // key. Keep servicing them until each journal carries its renewal.
                let key = live.key().to_bytes();
                let mut past: Vec<rtk_crypto::VerifyingKey> =
                    ctx.tx.get(PAST_AUTHORITIES, &key)?.unwrap_or_default();
                if !past.contains(&identity.authority.key) {
                    past.push(identity.authority.key);
                    ctx.tx.put(PAST_AUTHORITIES, &key, &past)?;
                }
            }
            note!(
                Info,
                Step::Admission,
                "own credential renewed",
                principal = identity.certificate.statement.principal,
                authority_changed = changed
            );
            Ok(true)
        })
        .await
    }

    /// Take on the renewal of this principal's credential that its org's authority service answered
    /// with; `false` where it changes nothing or does not check. [`Self::journal_renewal`] passes
    /// it on.
    pub async fn take_renewal(&self, renewal: CredentialRenewal) -> Result<bool> {
        self.run_changed(move |ctx| {
            if renewal.credential.statement.principal_id != ctx.principal()?
                || !adopt(ctx, &renewal)?
            {
                return Ok(false);
            }
            ctx.tx.put(kind::SINGLETON, UNJOURNALED, &renewal)?;
            Ok(true)
        })
        .await
    }

    /// Journal the renewal [`Self::renew_founder`] made or [`Self::take_renewal`] took on for this
    /// principal, so its other devices and the members of its spaces take it on.
    pub async fn journal_renewal(&self, client: &BrokerClient) -> Result<()> {
        let Some(renewal) = self
            .run(|ctx| {
                ctx.tx
                    .get::<CredentialRenewal>(kind::SINGLETON, UNJOURNALED)
            })
            .await?
        else {
            return Ok(());
        };
        self.submit_identity_record(client, IdentityRecord::Renewal(renewal.clone()))
            .await?;
        self.run(move |ctx| {
            if ctx
                .tx
                .get::<CredentialRenewal>(kind::SINGLETON, UNJOURNALED)?
                == Some(renewal)
            {
                ctx.tx.delete(kind::SINGLETON, UNJOURNALED)?;
            }
            Ok(())
        })
        .await
    }

    /// As the identity authority of another principal, whose journal it has just read: the
    /// renewal of that principal's credential, when it is due and the principal is in good
    /// standing.
    pub async fn renewal_for(
        &self,
        principal: PrincipalId,
        authority: SigningKey,
    ) -> Result<Option<IdentityRecord>> {
        self.run(move |ctx| {
            let facts = crate::facts::load(ctx.tx, principal)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            let held = &facts.credential.statement;
            let window = ctx.bounds()?.controller_objection_window();
            let due = to_renew(held.issued_at, held.expiry, ctx.now)
                || window_differs(held, window, ctx.now);
            if !due || !renewable(ctx, principal)? {
                return Ok(None);
            }
            let certificate = ctx.identity()?.authority;
            match CredentialRenewal::sign(
                &with_roles(ctx, held)?,
                certificate,
                &authority,
                window,
                ctx.now,
            ) {
                Ok(renewal) => Ok(Some(IdentityRecord::Renewal(renewal))),
                Err(error) => {
                    note!(
                        Warn,
                        Step::Admission,
                        "a credential due for renewal could not be renewed",
                        principal,
                        expiry = held.expiry,
                        outcome = error.outcome()
                    );
                    Ok(None)
                }
            }
        })
        .await
    }
}
