//! Organizer's home check before retirement and each new Add (PRD §§5.1 and 18.4).
//! The old server may have stopped sequencing the space. Its organization's
//! authority is still needed. Never use the replacement as that authority.
use super::{Plan, admission::agreed_device, agreement_id, prepared};
use crate::{BrokerClient, Result, endpoint::Ctx, facts};
use rtk_broker::succession::fresh::HomeCheck;
use rtk_proto::{KtTreeHead, Signed};
use rtk_types::{Outcome, PrincipalId, SpaceId};

const HOME: &str = "succession-home";

impl crate::Endpoint {
    /// A saved Welcome needs no home service. On a blocked new Add,
    /// distinguish a stale home check from a pending replacement session.
    pub async fn opening_home_due(
        &self,
        destination: SpaceId,
        candidate: PrincipalId,
    ) -> Result<bool> {
        self.run(move |ctx| {
            let plan = prepared(ctx, destination)?.ok_or(Outcome::NotAdmitted)?;
            match require_home(ctx, &plan) {
                Ok(_) => {
                    let facts = facts::load(ctx.tx, candidate)?.ok_or(Outcome::NotAdmitted)?;
                    Ok(!facts.log_recent(ctx.tx, ctx.now, &ctx.inner.trust)?)
                }
                Err(crate::SdkError::Outcome(Outcome::PolicyInputStale)) => Ok(true),
                Err(e) => Err(e),
            }
        })
        .await
    }
}

impl BrokerClient {
    /// Only the agreeing organizer can request a new home check.
    pub async fn check_opening_home(
        &self,
        destination: SpaceId,
        directory: &crate::KtSource,
        candidate: Option<PrincipalId>,
    ) -> Result<()> {
        let (id, members) = self
            .endpoint
            .run(move |ctx| {
                let plan = prepared(ctx, destination)?.ok_or(Outcome::NotAdmitted)?;
                if ctx.principal()? != plan.organizer
                    || agreed_device(ctx, destination, plan.organizer)? != ctx.inner.device
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                crate::identity_journal::require_high_risk(ctx)?;
                let id = agreement_id(&plan)?;
                // Before the switch, check the whole agreed list. After
                // retirement an unrelated pending lookup must not veto an Add.
                let members = match (super::live(ctx.tx, destination)?, candidate) {
                    (None, None) => plan
                        .members
                        .into_iter()
                        .filter(|p| *p != plan.organizer)
                        .collect(),
                    (Some(_), Some(person))
                        if super::agreed_add(
                            ctx.tx,
                            destination,
                            ctx.inner.device,
                            person,
                            None,
                        )? =>
                    {
                        vec![person]
                    }
                    _ => return Err(Outcome::NotAdmitted.into()),
                };
                Ok((id, members))
            })
            .await?;
        // A current signed head alone does not renew a device's
        // inclusion proof. Refresh at the pinned directory (§4.3).
        if self
            .endpoint
            .refresh_old_lookups(directory, members)
            .await?
            != 0
        {
            return Err(crate::SdkError::RecoveryStep {
                outcome: Outcome::PolicyInputStale,
                reason: "A device lookup is out of date. Ask the home operator to restore current directory proofs. Retry this step for that device when its lookup is available.",
            });
        }
        crate::secret_gate::read_organizer_home(self, destination, id).await
    }
}

pub(crate) fn record_home(
    ctx: &Ctx<'_>,
    dest: SpaceId,
    agreement: [u8; 32],
    home: &Signed<HomeCheck>,
    feeds: &crate::AuthorityFeeds,
) -> Result<()> {
    let check = home.verify(&ctx.inner.trust.broker)?;
    let kt = feeds.kt_head.ok_or(Outcome::PolicyInputStale)?;
    let at = Some(check.at);
    if !check.current(agreement, ctx.inner.device, ctx.now)
        || feeds.kt_at != at
        || feeds.revocation_head.map(|(_, t)| t) != at
        || feeds.burn_head.map(|(_, t)| t) != at
        || !feeds.revoked_tokens.is_empty()
        || !feeds.tombstones.is_empty()
        || facts::overtaken(ctx, feeds, None)?
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    facts::check_log_head(facts::marks(ctx.tx)?.kt, kt)?;
    if let Some((old, prior)) = ctx
        .tx
        .get::<(Signed<HomeCheck>, KtTreeHead)>(HOME, dest.as_bytes())?
    {
        facts::check_log_head(Some(prior), kt)?;
        if check.at < old.statement.at {
            return Err(Outcome::PolicyInputStale.into());
        }
    }
    ctx.tx.put(HOME, dest.as_bytes(), &(home, kt))
}

pub(crate) fn require_home(ctx: &Ctx<'_>, plan: &Plan) -> Result<Signed<HomeCheck>> {
    if ctx
        .tx
        .exists(crate::store::kind::SINGLETON, crate::partner::CONFLICT)?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let (home, kt) = ctx
        .tx
        .get::<(Signed<HomeCheck>, KtTreeHead)>(HOME, plan.destination.as_bytes())?
        .ok_or(Outcome::PolicyInputStale)?;
    let check = home.verify(&ctx.inner.trust.broker)?;
    if !check.current(agreement_id(plan)?, ctx.inner.device, ctx.now)
        || crate::rejoin::restore_unresolved(ctx.tx, plan.statement.space)?
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    facts::check_log_head(facts::marks(ctx.tx)?.kt, kt)?;
    Ok(home)
}
