//! Probation of a principal (PRD §13.3): whoever came in through an invitation link may do less
//! until its organization ends that.
//!
//! The endpoint that holds the organization's identity authority keeps whom it put on probation.
//! The agents somebody on probation adds begin on it as well, or adding one would be the way out.
//! It has no end by time: the PRD names none, and whoever holds a link that went astray would only
//! have to wait. A person ends it in a ceremony (§20.1), for each principal by name.
//!
//! Every endpoint knows of its own probation, because its home server says so with each
//! session. A server that was appointed to one of its conversations has no say in it.
use crate::endpoint::{Ctx, Endpoint};
use crate::store::kind;
use crate::{Result, SdkError};
use rtk_crypto::SigningKey;
use rtk_identity::PrincipalStatus;
use rtk_proto::Signed;
use rtk_types::{Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// At the authority: the members it put on probation or took off it, by principal.
const MEMBER: &str = "member-probation";
const OWN: &[u8] = b"own-probation";

#[derive(Serialize, Deserialize)]
struct Held {
    /// Since when it was on probation. Unknown for a member enrolled before this was kept.
    since: Option<Timestamp>,
    status: Option<Signed<PrincipalStatus>>,
    /// Somebody decided that it ends.
    ending: bool,
    /// Whether the broker has `status`.
    sent: bool,
}

/// This endpoint's own probation, with what its principal is told of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnProbation {
    pub principal: PrincipalId,
    /// Since when this endpoint knows of it.
    pub since: Timestamp,
}
impl std::fmt::Display for OwnProbation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} is on probation. Until that ends it sends no secrets and no introductions to people of other organizations, wakes one member at a time, is not listed, attaches no bridges and has lower limits. The operator of your organization can end it with `rtk enroll --end-probation {}`, or with `rtkd org-root end-probation --principal {}` where the organization's authority runs on its own. If your server treats your whole organization as untrusted, the server's operator decides instead.",
            self.principal, self.principal, self.principal
        )
    }
}

/// Keep the status of a member that begins on probation.
pub(crate) fn began(ctx: &Ctx<'_>, status: Signed<PrincipalStatus>, sent: bool) -> Result<()> {
    let principal = status.statement.principal;
    if ctx.tx.exists(MEMBER, principal.as_bytes())? {
        return Ok(());
    }
    let held = Held {
        since: Some(status.statement.issued_at),
        status: Some(status),
        ending: false,
        sent,
    };
    ctx.tx.put(MEMBER, principal.as_bytes(), &held)
}

/// Whether `principal` is on probation, or may be. An authority that was set up again from its
/// recovery code no longer holds whom it put on probation, nor whom it let in.
fn may_be_on(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<bool> {
    if let Some(held) = ctx.tx.get::<Held>(MEMBER, principal.as_bytes())? {
        return Ok(!held.ending);
    }
    if principal == ctx.principal()? {
        return Ok(false);
    }
    // Whoever came in with a ticket was not on it, unless the ticket was a link's: nobody kept a
    // record of those at first.
    for (id, (_, approval)) in ctx
        .tx
        .scan::<([u8; 32], rtk_identity::LinkApproval)>(kind::TICKET_REDEEMED, &[])?
    {
        if approval.certificate.statement.principal == principal {
            let id = crate::store::exact(&id, "ticket ID")?;
            return crate::link_enroll::behind_link(ctx, rtk_identity::EnrollmentTicketId(id));
        }
    }
    Ok(true)
}

/// `principal` begins on probation where `from`, which added it or which it replaces, is on it.
pub(crate) fn inherit(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    from: Option<PrincipalId>,
    authority: &SigningKey,
) -> Result<()> {
    let Some(from) = from else {
        return Ok(());
    };
    if !may_be_on(ctx, from)? {
        return Ok(());
    }
    let org = ctx.identity()?.credential.statement.org;
    let status = PrincipalStatus::enrolled_by_link(org, principal, ctx.now);
    began(ctx, Signed::sign(status, authority)?, false)
}

/// Whether the probation of `principal` may end. Whoever was expelled, or whose identity was
/// recovered after a theft and is still open to an objection, stays on it.
pub(crate) fn may_end(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<bool> {
    let facts = crate::facts::load(ctx.tx, principal)?.ok_or(Outcome::NotFound)?;
    if crate::departure::expelled(ctx.tx, &ctx.inner.trust, ctx.now, principal)? {
        return Ok(false);
    }
    let devices = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
    for device in devices.active_devices() {
        if crate::identity_journal::withholds_high_risk(ctx, principal, device)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Decide that the probation of `principal` ends. The authority signs it and the broker journals it
/// afterwards.
pub(crate) fn decide_end(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<()> {
    if !may_end(ctx, principal)? {
        return Err(Outcome::PolicyDenied.into());
    }
    let held = ctx.tx.get::<Held>(MEMBER, principal.as_bytes())?;
    let mut held = held.unwrap_or(Held {
        since: None,
        status: None,
        ending: false,
        sent: true,
    });
    if held.ending {
        return Ok(());
    }
    held.ending = true;
    ctx.tx.put(MEMBER, principal.as_bytes(), &held)
}

/// Nobody on probation gives a secret to a stranger, who is somebody of another organization
/// (§13.3). It holds for secrets of every class, or a lower class would be the way round it.
pub(crate) fn require_no_stranger(ctx: &Ctx<'_>, recipient: PrincipalId) -> Result<()> {
    let Some(since) = ctx.tx.get::<Timestamp>(kind::SINGLETON, OWN)? else {
        return Ok(());
    };
    let own = ctx.identity()?.credential.statement;
    let org = crate::facts::load(ctx.tx, recipient)?.map(|facts| facts.credential.statement.org);
    if recipient == own.principal_id || org == Some(own.org) {
        return Ok(());
    }
    Err(SdkError::OnProbation(OwnProbation {
        principal: own.principal_id,
        since,
    }))
}

impl Endpoint {
    /// Take what this principal's server says of its probation.
    pub(crate) async fn note_probation(&self, probationary: bool) -> Result<()> {
        self.run(move |ctx| {
            let known = ctx.tx.exists(kind::SINGLETON, OWN)?;
            match (probationary, known) {
                (true, false) => ctx.tx.put(kind::SINGLETON, OWN, &ctx.now),
                (false, true) => ctx.tx.delete(kind::SINGLETON, OWN),
                _ => Ok(()),
            }
        })
        .await
    }

    /// Whether this principal is on probation (§13.3).
    pub async fn own_probation(&self) -> Result<Option<OwnProbation>> {
        self.run(|ctx| {
            let Some(since) = ctx.tx.get::<Timestamp>(kind::SINGLETON, OWN)? else {
                return Ok(None);
            };
            Ok(Some(OwnProbation {
                principal: ctx.principal()?,
                since,
            }))
        })
        .await
    }

    /// At the organization's identity authority: who is on probation, and since when.
    pub async fn members_on_probation(&self) -> Result<BTreeMap<PrincipalId, Timestamp>> {
        self.run(|ctx| {
            let mut members = BTreeMap::new();
            for (key, held) in ctx.tx.scan::<Held>(MEMBER, &[])? {
                if let (Ok(id), Some(since), false) = (
                    <[u8; 16]>::try_from(key.as_slice()),
                    held.since,
                    held.ending,
                ) {
                    members.insert(PrincipalId::from_bytes(id), since);
                }
            }
            Ok(members)
        })
        .await
    }

    /// At the organization's identity authority: decide that the probation of `members` ends. The
    /// caller is the administrator; anybody else confirms a proposal
    /// ([`crate::identity_ops::IdentityDecision::EndProbation`]).
    pub async fn end_probation(&self, members: Vec<PrincipalId>) -> Result<()> {
        self.run_changed(move |ctx| members.iter().try_for_each(|who| decide_end(ctx, *who)))
            .await
    }

    /// Position reflected by this authority before the principal's first KT publication.
    /// No device can connect yet. Count only the initial probation record that the
    /// broker acknowledged. It rejects publication if the journal has advanced.
    pub async fn initial_journal_position(&self, principal: PrincipalId) -> Result<u64> {
        self.run(move |ctx| {
            let held = ctx.tx.get::<Held>(MEMBER, principal.as_bytes())?;
            Ok(u64::from(held.is_some_and(|held| {
                held.sent
                    && held.status.is_some_and(|status| {
                        status.statement.probationary && status.statement.version == 1
                    })
            })))
        })
        .await
    }

    /// The word on the probation of `principal` that its broker doesn't have yet, signed with the
    /// organization's `authority`.
    pub async fn unsent_probation(
        &self,
        principal: PrincipalId,
        authority: SigningKey,
    ) -> Result<Option<Signed<PrincipalStatus>>> {
        self.run(move |ctx| {
            let Some(mut held) = ctx.tx.get::<Held>(MEMBER, principal.as_bytes())? else {
                return Ok(None);
            };
            let said = held.status.as_ref().map(|status| &status.statement);
            if held.ending && said.is_none_or(|said| said.probationary) {
                let status = PrincipalStatus {
                    principal,
                    org: ctx.identity()?.credential.statement.org,
                    // A member enrolled before this was kept has the first version at its broker.
                    version: said.map_or(1, |said| said.version).saturating_add(1),
                    probationary: false,
                    issued_at: ctx.now,
                };
                held.status = Some(Signed::sign(status, &authority)?);
                held.sent = false;
                ctx.tx.put(MEMBER, principal.as_bytes(), &held)?;
            }
            Ok(held.status.filter(|_| !held.sent))
        })
        .await
    }

    /// The broker has `status`.
    pub async fn probation_sent(&self, status: Signed<PrincipalStatus>) -> Result<()> {
        self.run(move |ctx| {
            let principal = status.statement.principal;
            if let Some(mut held) = ctx.tx.get::<Held>(MEMBER, principal.as_bytes())?
                && held.status.as_ref() == Some(&status)
            {
                held.sent = true;
                ctx.tx.put(MEMBER, principal.as_bytes(), &held)?;
            }
            Ok(())
        })
        .await
    }
}
