//! An org's credentials signed again with another authority key (PRD §18.6, §4.1): what the
//! identity authority itself issued, and taking the new signatures on.

use crate::endpoint::{Ctx, IDENTITY};
use crate::store::kind;
use crate::{Endpoint, Result, SdkError};
use rtk_broker::wire::IdentitySequenced;
use rtk_crypto::VerifyingKey;
use rtk_identity::{Expulsion, IdentityAuthorityKeyCertificate, LinkApproval};
use rtk_identity::{IdentityEvent, IdentityRecord};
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

pub use rtk_identity::CarriedDecision;

const DECISIONS: &str = "reissued-authority-decision";

fn decision_key(at: &IdentitySequenced) -> Vec<u8> {
    crate::identity_journal::position_key(at.principal, at.position)
}

/// The broker receipt always authenticates the original bytes. Substitute only
/// the re-certified signature for replay, never for forwarding that receipt.
pub(crate) fn carried(
    tx: &crate::store::Tx<'_>,
    at: &IdentitySequenced,
    event: IdentityEvent,
) -> Result<IdentityEvent> {
    let IdentityEvent::Record(
        old @ (IdentityRecord::AuthorityVeto { .. }
        | IdentityRecord::Recovery {
            authority: Some(_), ..
        }),
    ) = &event
    else {
        return Ok(event);
    };
    let Some(new) = tx.get::<CarriedDecision>(DECISIONS, &decision_key(at))? else {
        return Ok(event);
    };
    if new.at != *at || !rtk_identity::same_decision(old, &new.record) {
        return Err(Outcome::PolicyInputStale.into());
    }
    // A later replacement may have arrived through the journal alone.
    // Never obscure the original receipt with an older local signature.
    if crate::facts::load(tx, at.principal)?
        .is_some_and(|facts| new.verify(&facts.authority.key).is_err())
    {
        return Ok(event);
    }
    Ok(IdentityEvent::Record(new.record))
}

impl Endpoint {
    /// Journal this authority's retained decisions once, so late readers can
    /// apply them at their original positions. A lost reply is deduplicated.
    pub async fn publish_decisions(
        &self,
        client: &crate::BrokerClient,
        access: rtk_broker::wire::AuthorityAccess,
    ) -> Result<bool> {
        let principal = access.access.statement.principal;
        let key = access.authority.key;
        let missing = self
            .run(move |ctx| {
                let held = ctx
                    .tx
                    .scan::<CarriedDecision>(DECISIONS, principal.as_bytes())?;
                if held.is_empty() {
                    return Ok(Vec::new());
                }
                let notices = crate::identity_journal::entries_of(
                    ctx.tx,
                    principal,
                    principal == ctx.principal()?,
                )?;
                let published: std::collections::BTreeSet<_> = notices
                    .iter()
                    .filter_map(|notice| {
                        let IdentityEvent::Record(IdentityRecord::Recertified { decision, .. }) =
                            IdentityEvent::from_authority(&notice.event).ok()??
                        else {
                            return None;
                        };
                        Some(decision)
                    })
                    .collect();
                Ok(held
                    .into_iter()
                    .map(|(_, d)| d)
                    .filter(|d| {
                        d.verify(&key).is_ok()
                            && !rtk_codec::to_vec(d).is_ok_and(|word| published.contains(&word))
                    })
                    .collect::<Vec<_>>())
            })
            .await?;
        let any = !missing.is_empty();
        for held in missing {
            self.authority_submit(
                client,
                access.clone(),
                IdentityRecord::Recertified {
                    principal,
                    decision: rtk_codec::to_vec(&held)?,
                },
            )
            .await?;
        }
        Ok(any)
    }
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
    /// Verified decisions at their original journal positions.
    pub decisions: Vec<CarriedDecision>,
    /// Positions that cannot be certified again. The operator must see these before committing.
    pub unverified: Vec<IdentitySequenced>,
}

/// Whether `seen` is `issued` or a renewal of it.
fn renews(seen: &PrincipalCredential, issued: &PrincipalCredential, now: Timestamp) -> bool {
    seen.expiry <= now.saturating_add(LONGEST)
        && seen.objection_windows.extends(&issued.objection_windows)
        && PrincipalCredential {
            objection_windows: issued.objection_windows.clone(),
            recovery_receipts: issued.recovery_receipts.clone(),
            external_roles: issued.external_roles.clone(),
            issued_at: issued.issued_at,
            expiry: issued.expiry,
            ..seen.clone()
        } == *issued
}

// A replacement signature can change the authority, never the identity it certifies.
// A local legacy ID stays local. A proven home cannot lose its opening.
fn same_member(held: &PrincipalCredential, next: &PrincipalCredential) -> Result<()> {
    if held.org != next.org
        || held.principal_id != next.principal_id
        || held.home_nonce != next.home_nonce
        || held.kind != next.kind
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

/// Take on `credential`, signed again with the key `authority` certifies, where its principal is
/// known here.
fn take_on(
    ctx: &Ctx<'_>,
    credential: Signed<PrincipalCredential>,
    authority: &IdentityAuthorityKeyCertificate,
) -> Result<()> {
    let Some(mut facts) = crate::facts::load(ctx.tx, credential.statement.principal_id)? else {
        return Ok(());
    };
    same_member(&facts.credential.statement, &credential.statement)?;
    facts.credential = credential;
    facts.authority = authority.clone();
    crate::facts::record_reissued(ctx.tx, &ctx.inner.trust, ctx.now, facts)
}

impl Endpoint {
    /// The credentials signed with `authority`, this endpoint's identity-authority key, told apart
    /// by this endpoint's own record of the tickets it redeemed. What the log or a peer says adds
    /// nobody.
    pub async fn issued_credentials(&self, authority: VerifyingKey) -> Result<OrgCredentials> {
        self.credentials(authority, false).await
    }

    /// The operator's membership list (§13.9). A restored installation still
    /// waiting for credentials, or a removal in progress, cannot give a full answer.
    pub async fn org_members(&self, authority: VerifyingKey) -> Result<OrgCredentials> {
        self.credentials(authority, true).await
    }

    async fn credentials(&self, authority: VerifyingKey, current: bool) -> Result<OrgCredentials> {
        self.run(move |ctx| {
            let own = ctx.identity()?;
            if current
                && (ctx.tx.any_with_prefix(crate::resumption::UNREAD, &[])?
                    || ctx.tx.any_with_prefix(crate::resumption::UNMET, &[])?
                    || ctx
                        .tx
                        .any_with_prefix(crate::identity_confirm::EXPULSION_OPEN, &[])?)
            {
                return Err(Outcome::PolicyInputStale.into());
            }
            let principal = own.credential.statement.principal_id;
            let mut credentials = OrgCredentials {
                issued: vec![IssuedCredential {
                    enrolled_at: own.credential.statement.issued_at,
                    device: if current {
                        crate::facts::load(ctx.tx, principal)?.and_then(|facts| {
                            facts
                                .chain
                                .first()
                                .map(|entry| entry.certificate.statement.device)
                        })
                    } else {
                        Some(own.certificate.statement.device)
                    },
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
            if current {
                for held in [&mut credentials.issued, &mut credentials.strangers] {
                    for record in std::mem::take(held) {
                        if record.credential.org == own.authority.org
                            && !crate::identity_journal::ended(
                                ctx.tx,
                                &ctx.inner.trust,
                                ctx.now,
                                record.credential.principal_id,
                            )?
                        {
                            held.push(record);
                        }
                    }
                }
                return Ok(credentials);
            }
            let root = crate::trust::root(ctx, own.authority.org)?.for_history();
            let mut expulsions = crate::departure::signed_with(ctx.tx, &authority)?;
            let mut seen = std::collections::BTreeSet::new();
            for store in [kind::IDENTITY_JOURNAL, kind::IDENTITY_NOTICE] {
                for (_, notice) in ctx.tx.scan::<crate::IdentityNotice>(store, &[])? {
                    let at = notice.receipt.statement;
                    let Some(event) = IdentityEvent::from_authority(&notice.event)? else {
                        continue;
                    };
                    let IdentityEvent::Record(record) = carried(ctx.tx, &at, event)? else {
                        continue;
                    };
                    let certificate = match &record {
                        IdentityRecord::Expulsion { expulsion, .. }
                            if expulsion.statement.org == root.org() =>
                        {
                            if expulsion.verify(&authority).is_ok() {
                                let word = &expulsion.statement;
                                expulsions
                                    .entry((word.principal, word.device))
                                    .or_insert_with(|| word.clone());
                            }
                            continue;
                        }
                        IdentityRecord::AuthorityVeto { authority, .. }
                        | IdentityRecord::Recovery {
                            authority: Some(authority),
                            ..
                        } => authority,
                        _ => continue,
                    };
                    if certificate.org != root.org() || !seen.insert((at.principal, at.position)) {
                        continue;
                    }
                    let decision = CarriedDecision { at, record };
                    if decision
                        .verify(&authority)
                        .is_ok_and(|cert| root.vouched(cert, decision.at.sequenced_at).is_ok())
                    {
                        credentials.decisions.push(decision);
                    } else {
                        credentials.unverified.push(decision.at);
                    }
                }
            }
            for held in [&mut credentials.issued, &mut credentials.strangers] {
                let (expelled, kept) =
                    std::mem::take(held)
                        .into_iter()
                        .partition::<Vec<_>, _>(|held| {
                            expulsions.contains_key(&(held.credential.principal_id, None))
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
    /// ends; a re-issuance whose decision is signed again gets another one when asked. A credential
    /// that has run out since is taken on all the same and waits for its renewal, and one of somebody
    /// else that does not check is passed over: neither keeps this endpoint from going on. An endpoint that this key certifies already took them on, or was enrolled since:
    /// nothing changes, and a credential renewed since stays.
    pub async fn take_on_reissued(
        &self,
        authority: IdentityAuthorityKeyCertificate,
        credentials: Vec<Signed<PrincipalCredential>>,
        expulsions: Vec<Signed<Expulsion>>,
    ) -> Result<()> {
        self.take_on_reissued_with_decisions(authority, credentials, expulsions, Vec::new())
            .await
    }

    /// Adopt credentials and the signatures for prior decisions in one endpoint transaction.
    pub async fn take_on_reissued_with_decisions(
        &self,
        authority: IdentityAuthorityKeyCertificate,
        credentials: Vec<Signed<PrincipalCredential>>,
        expulsions: Vec<Signed<Expulsion>>,
        decisions: Vec<CarriedDecision>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let mut identity = ctx.identity()?;
            let mine = |credential: &Signed<PrincipalCredential>| {
                credential.statement.principal_id == identity.credential.statement.principal_id
            };
            if identity.authority.key == authority.key {
                let root = crate::trust::root(ctx, identity.credential.statement.org)?;
                if root.certified(&identity.authority) == &authority && identity.authority != authority {
                    authority.verify(&root, authority.issued_at)?;
                    take_on(ctx, identity.credential.clone(), &authority)?;
                    identity.authority = authority;
                    ctx.tx.put(kind::SINGLETON, IDENTITY, &identity)?;
                }
                return Ok(());
            }
            // A device whose org left it out keeps what it has: it is no member any more.
            let own = credentials
                .iter()
                .find(|credential| mine(credential))
                .cloned()
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            same_member(&identity.credential.statement, own.verify(&authority.key)?)?;
            for credential in credentials {
                let (principal, own) = (credential.statement.principal_id, mine(&credential));
                match crate::receive::verdict(take_on(ctx, credential, &authority))? {
                    Err(outcome) if own => return Err(outcome.into()),
                    Err(outcome) => {
                        tracing::warn!(target: "rtk_sdk", %principal, %outcome, "a member's credential under the replaced root did not check");
                    }
                    Ok(()) => {}
                }
            }
            for expulsion in expulsions {
                crate::departure::take_on_reissued(ctx, &authority, expulsion)?;
            }
            let mut touched = std::collections::BTreeSet::new();
            let root = crate::trust::root(ctx, authority.org)?;
            for decision in &decisions {
                let certificate = decision.verify(&authority.key)?;
                if certificate.org != authority.org {
                    return Err(Outcome::PolicyDenied.into());
                }
                root.vouched(certificate, decision.at.sequenced_at)?;
                ctx.tx.put(DECISIONS, &decision_key(&decision.at), decision)?;
                touched.insert(decision.at.principal);
            }
            crate::identity_ticket::carry_reissues(ctx, &decisions)?;
            identity.credential = own;
            identity.authority = authority;
            ctx.tx.put(kind::SINGLETON, IDENTITY, &identity)?;
            for principal in touched {
                crate::identity_journal::keep_in_force(ctx, principal, true)?;
            }
            ctx.tx.delete_prefix(kind::ENROLLMENT_TICKET, &[])
        })
        .await
    }
}
