//! An org's credentials signed again with another authority key (PRD §18.6, §4.1): what the
//! identity authority itself issued, and taking the new signatures on.

use crate::endpoint::IDENTITY;
use crate::store::kind;
use crate::{Endpoint, Result, SdkError};
use rtk_crypto::VerifyingKey;
use rtk_identity::{Expulsion, IdentityAuthorityKeyCertificate, LinkApproval};
use rtk_proto::{PrincipalCredential, Signed};
use rtk_types::{DeviceId, DurationMs, Outcome, Timestamp};

/// The longest lifetime a renewal gives a credential. One dated further ahead is not this
/// authority's work.
const LONGEST: DurationMs = DurationMs::from_days(31);

/// A credential of the org, with where it comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedCredential {
    /// The credential as this endpoint issued it, with the lifetime a renewal gave it since.
    pub credential: PrincipalCredential,
    /// The principal's first device.
    pub device: Option<DeviceId>,
    /// When the principal was enrolled.
    pub enrolled_at: Timestamp,
    /// Whether what this endpoint last saw of the principal says something else.
    pub altered: bool,
}

/// Every credential of the org this endpoint knows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrgCredentials {
    /// Those it issued: its own, and one for each ticket it redeemed.
    pub issued: Vec<IssuedCredential>,
    /// Those signed with the same authority key that it did not issue.
    pub strangers: Vec<IssuedCredential>,
    /// Those of either whose principal that key expelled since (§4.7).
    pub expelled: Vec<IssuedCredential>,
    /// Every expulsion the key signed.
    pub expulsions: Vec<Expulsion>,
}

/// Whether `seen` is `issued` or a renewal of it.
fn renews(seen: &PrincipalCredential, issued: &PrincipalCredential, now: Timestamp) -> bool {
    seen.expiry <= now.saturating_add(LONGEST)
        && PrincipalCredential {
            issued_at: issued.issued_at,
            expiry: issued.expiry,
            ..seen.clone()
        } == *issued
}

impl Endpoint {
    /// The credentials signed with `authority`, this endpoint's identity-authority key, told apart
    /// by this endpoint's own record of the tickets it redeemed. What the log or a peer says adds
    /// nobody.
    pub async fn issued_credentials(&self, authority: VerifyingKey) -> Result<OrgCredentials> {
        self.run(move |ctx| {
            let own = ctx.identity()?;
            let principal = own.credential.statement.principal_id;
            let mut credentials = OrgCredentials {
                issued: vec![IssuedCredential {
                    enrolled_at: own.credential.statement.issued_at,
                    device: Some(own.certificate.statement.device),
                    credential: own.credential.statement,
                    altered: false,
                }],
                ..Default::default()
            };
            for (_, (_, approval)) in ctx
                .tx
                .scan::<([u8; 32], LinkApproval)>(kind::TICKET_REDEEMED, &[])?
            {
                let issued = approval.credential.statement;
                let facts = crate::facts::load(ctx.tx, issued.principal_id)?;
                // Issued under a key replaced since, and either signed again with this one or left
                // out then.
                let member = approval.authority.key == authority
                    || facts
                        .as_ref()
                        .is_some_and(|facts| facts.authority.key == authority);
                if !member || issued.principal_id == principal {
                    continue;
                }
                let seen = facts.map(|facts| facts.credential.statement);
                let renewed = seen
                    .as_ref()
                    .filter(|seen| renews(seen, &issued, ctx.now))
                    .cloned();
                credentials.issued.push(IssuedCredential {
                    enrolled_at: issued.issued_at,
                    device: Some(approval.certificate.statement.device),
                    altered: seen.is_some() && renewed.is_none(),
                    credential: renewed.unwrap_or(issued),
                });
            }
            for (_, facts) in ctx.tx.scan::<crate::PrincipalFacts>(kind::PEER, &[])? {
                if facts.authority.key == authority
                    && credentials
                        .issued
                        .iter()
                        .all(|held| held.credential.principal_id != facts.principal())
                {
                    credentials.strangers.push(IssuedCredential {
                        enrolled_at: facts.credential.statement.issued_at,
                        device: facts
                            .chain
                            .first()
                            .map(|entry| entry.certificate.statement.device),
                        credential: facts.credential.statement,
                        altered: false,
                    });
                }
            }
            let expulsions = crate::departure::signed_with(ctx.tx, &authority)?;
            for held in [&mut credentials.issued, &mut credentials.strangers] {
                let (expelled, kept) =
                    std::mem::take(held)
                        .into_iter()
                        .partition::<Vec<_>, _>(|held| {
                            expulsions.contains_key(&held.credential.principal_id)
                        });
                *held = kept;
                credentials.expelled.extend(expelled);
            }
            credentials.expulsions = expulsions.into_values().collect();
            Ok(credentials)
        })
        .await
    }

    /// Take on `credentials` and `expulsions`, signed again with the key `authority` certifies under
    /// the root now pinned here: this endpoint's own credential, those of the principals it knows,
    /// and who stays expelled (§4.7). A ticket nobody redeemed yet was made under the old key and
    /// ends. An endpoint that this key certifies already took them on, or was enrolled since:
    /// nothing changes, and a credential renewed since stays.
    pub async fn take_on_reissued(
        &self,
        authority: IdentityAuthorityKeyCertificate,
        credentials: Vec<Signed<PrincipalCredential>>,
        expulsions: Vec<Signed<Expulsion>>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let mut identity = ctx.identity()?;
            let mine = |credential: &Signed<PrincipalCredential>| {
                credential.statement.principal_id == identity.credential.statement.principal_id
            };
            if identity.authority.key == authority.key {
                return Ok(());
            }
            // A device whose org left it out keeps what it has: it is no member any more.
            let own = credentials
                .iter()
                .find(|credential| mine(credential))
                .cloned()
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            for credential in credentials {
                crate::trust::verify_credential(
                    ctx.tx,
                    &ctx.inner.trust,
                    &credential,
                    &authority,
                    ctx.now,
                )?;
                let principal = credential.statement.principal_id;
                let Some(mut facts) = crate::facts::load(ctx.tx, principal)? else {
                    continue;
                };
                if facts.credential.statement.org != credential.statement.org
                    || facts.credential.statement.kind != credential.statement.kind
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                facts.credential = credential;
                facts.authority = authority.clone();
                crate::facts::record(ctx.tx, &ctx.inner.trust, ctx.now, facts)?;
            }
            for expulsion in expulsions {
                crate::departure::take_on_reissued(ctx, &authority, expulsion)?;
            }
            identity.credential = own;
            identity.authority = authority;
            ctx.tx.put(kind::SINGLETON, IDENTITY, &identity)?;
            ctx.tx.delete_prefix(kind::ENROLLMENT_TICKET, &[])
        })
        .await
    }
}
