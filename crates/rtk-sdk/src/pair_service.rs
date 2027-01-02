//! A dedicated original sequencer for one bridged conversation (§6.11, §17.6, §18.4).
//! Each party installs the same two pins and roles independently before creation. The
//! invitation names the pair server. It cannot supply or replace the local trust anchor.
use crate::endpoint::Ctx;
use crate::provision::RemoteBrokerProvision;
use crate::store::{Tx, kind};
use crate::{Endpoint, Invitation, Result, SpaceKind};
use rtk_crypto::VerifyingKey;
use rtk_proto::BrokerId;
use rtk_types::{Outcome, SpaceId};
use serde::{Deserialize, Serialize};

const SERVICE: &[u8] = b"pair-service";
const BOUND: &[u8] = b"pair-space";
const CONFIRMED: &str = "pair-confirmed";

/// Operator-approved provisioning for the bridge and the counterpart. It carries
/// only the public transport and the parties already named by the invitation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairService {
    pub home: VerifyingKey,
    pub service: RemoteBrokerProvision,
    pub pair: SpaceKind,
    pub successors: std::collections::BTreeSet<BrokerId>,
    pub enrollment: Option<(rtk_types::DeviceId, VerifyingKey)>,
}

impl PairService {
    /// An appointment changes the active sequencer, never the original provision.
    /// Both the operator file writer and a reopening endpoint enforce this.
    pub fn check_reinstall(&self, installed: &Self) -> Result<()> {
        if self != installed {
            return Err(Outcome::Fenced.into());
        }
        Ok(())
    }

    /// The public lock loses the distinction between the two humans. Keep
    /// their original roles in both policies and bind the labelled account.
    pub fn plan(&self) -> Result<rtk_broker::succession::Plan> {
        let SpaceKind::BridgedPair {
            bridge,
            counterpart,
            linked_principal,
            ..
        } = &self.pair
        else {
            return Err(Outcome::PolicyDenied.into());
        };
        let represented = match (linked_principal, self.enrollment) {
            (None, None) => None,
            (Some(person), Some((device, key))) => Some((*person, device, key)),
            _ => return Err(Outcome::NotAdmitted.into()),
        };
        let (group, _) = self.pair.initial_group(*bridge, false)?;
        let plan = rtk_broker::succession::Plan {
            origin: self.service.broker,
            brokers: self.successors.clone(),
            group: None,
            pair: Some(rtk_broker::succession::PairRule {
                bridge: *bridge,
                counterpart: *counterpart,
                home: BrokerId::from_key(&self.home),
                binding: rtk_proto::tagged_digest("ratatoskr.pair.account", &self.pair)?,
                represented,
            }),
        };
        plan.validate(&crate::space::admission_lock(&group))
            .map_err(|_| Outcome::PolicyDenied)?;
        Ok(plan)
    }
}

pub(crate) fn initial(
    ctx: &Ctx<'_>,
    id: SpaceId,
    kind: &SpaceKind,
) -> Result<Option<rtk_broker::succession::Plan>> {
    if configured(ctx, id, kind)?.is_some() {
        return Ok(Some(service(ctx.tx)?.ok_or(Outcome::Fenced)?.plan()?));
    }
    Ok(None)
}

impl Endpoint {
    /// Install a single dedicated original service. Refuse rebinding on reopen.
    pub async fn provision_pair(
        &self,
        home: RemoteBrokerProvision,
        pin: PairService,
    ) -> Result<()> {
        home.validate()?;
        pin.service.validate()?;
        let SpaceKind::BridgedPair {
            bridge,
            counterpart,
            ..
        } = &pin.pair
        else {
            return Err(Outcome::PolicyDenied.into());
        };
        let plan = pin.plan()?;
        let mut parties = vec![*bridge, *counterpart];
        if let Some((person, _, _)) = plan.pair.and_then(|rule| rule.represented) {
            parties.push(person);
        }
        self.run(move |ctx| {
            if ctx.delegate.is_some()
                || !parties.contains(&ctx.principal()?)
                || home.broker != ctx.inner.trust.broker
                || pin.home != home.broker
                || pin.service.anchor != home.anchor
                || pin.service.broker == home.broker
                || pin.service.origin() == home.origin()
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if let Some(old) = service(ctx.tx)? {
                return pin.check_reinstall(&old);
            }
            if crate::space::all(ctx.tx)?
                .iter()
                .any(|record| record.policy.kind == pin.pair)
            {
                return Err(Outcome::Fenced.into());
            }
            ctx.tx.put(kind::SINGLETON, SERVICE, &pin)
        })
        .await
    }

    /// The original, operator-pinned route survives a change of signing key.
    pub async fn pair_service(&self, space: SpaceId) -> Result<Option<PairService>> {
        self.run(move |ctx| bound(ctx.tx, space)).await
    }
}

fn service(tx: &Tx<'_>) -> Result<Option<PairService>> {
    tx.get(kind::SINGLETON, SERVICE)
}

pub(crate) fn space(tx: &Tx<'_>) -> Result<Option<SpaceId>> {
    tx.get(kind::SINGLETON, BOUND)
}

fn bound(tx: &Tx<'_>, id: SpaceId) -> Result<Option<PairService>> {
    if space(tx)? != Some(id) {
        return Ok(None);
    }
    Ok(Some(service(tx)?.ok_or(Outcome::Fenced)?))
}

pub(crate) fn original(tx: &Tx<'_>, id: SpaceId) -> Result<Option<VerifyingKey>> {
    Ok(bound(tx, id)?.map(|pin| pin.service.broker))
}

fn configured(ctx: &Ctx<'_>, id: SpaceId, kind: &SpaceKind) -> Result<Option<BrokerId>> {
    if !matches!(kind, SpaceKind::BridgedPair { .. }) {
        return Ok(None);
    }
    let Some(pin) = service(ctx.tx)? else {
        return Ok(None);
    };
    if &pin.pair != kind {
        if let (
            SpaceKind::BridgedPair {
                bridge,
                platform,
                platform_user,
                counterpart,
                ..
            },
            SpaceKind::BridgedPair {
                bridge: b,
                platform: p,
                platform_user: u,
                counterpart: q,
                ..
            },
        ) = (kind, &pin.pair)
            && (bridge, platform, platform_user, counterpart) == (b, p, u, q)
        {
            return Err(Outcome::PolicyInputStale.into());
        }
        return Ok(None);
    }
    if ctx.inner.trust.broker != pin.home || space(ctx.tx)?.is_some_and(|held| held != id) {
        return Err(Outcome::Fenced.into());
    }
    Ok(Some(BrokerId::from_key(&pin.service.broker)))
}

pub(crate) fn bind(ctx: &Ctx<'_>, id: SpaceId, pair: &SpaceKind) -> Result<()> {
    if configured(ctx, id, pair)?.is_some() && space(ctx.tx)?.is_none() {
        if crate::space::find(ctx.tx, id)?.is_some()
            || crate::sequencer::partner(ctx.tx, id)?.is_some()
        {
            return Err(Outcome::Fenced.into());
        }
        ctx.tx.put(kind::SINGLETON, BOUND, &id)?;
        ctx.inner.route_change.send_replace(());
    }
    Ok(())
}

pub(crate) fn invited(
    ctx: &Ctx<'_>,
    invitation: &Invitation,
) -> Result<Option<crate::sequencer::Partner>> {
    if let Some(id) = configured(ctx, invitation.space, &invitation.policy.kind)? {
        if invitation.sequencer != Some(id)
            || invitation.policy.succession
                != initial(ctx, invitation.space, &invitation.policy.kind)?
        {
            return Err(Outcome::NotAdmitted.into());
        }
        return Ok(None);
    }
    if invitation
        .policy
        .succession
        .as_ref()
        .is_some_and(|plan| plan.pair.is_some())
    {
        // A partnership or the inviter's assertion cannot supply the missing pin.
        return Err(Outcome::NotAdmitted.into());
    }
    if space(ctx.tx)? == Some(invitation.space) {
        return Err(Outcome::Fenced.into());
    }
    if let Some((_, partner)) = crate::succession::invited_to(ctx, invitation)? {
        return Ok(partner);
    }
    if crate::succession::invited(ctx, invitation)? {
        return crate::succession::opened_with(ctx, invitation.space);
    }
    crate::sequencer::named(ctx, invitation.sequencer)
}

// An accepted send can raise only its own server's floor. Home also checks
// the device-wide hardware counter, independently of this per-space register.
pub(crate) fn confirmed(tx: &Tx<'_>, id: SpaceId) -> Result<u64> {
    Ok(tx.get(CONFIRMED, id.as_bytes())?.unwrap_or(0))
}

pub(crate) fn record(tx: &Tx<'_>, id: SpaceId, generation: u64) -> Result<()> {
    if confirmed(tx, id)? < generation {
        tx.put(CONFIRMED, id.as_bytes(), &generation)?;
    }
    Ok(())
}

use crate::{SdkError, TypedDecision, ceremony};
use rtk_broker::succession::{CONTINUITY_WINDOW, Continuity, Offer, PairBallot};
use rtk_delivery::{SuccessionStatement, SuccessionVote};
use rtk_proto::{CeremonyConfirmation, Signed};

const READY: &str = "pair-continuity";
const REVIEW: &str = "represented-review";

pub(crate) fn held(
    tx: &Tx<'_>,
    statement: &SuccessionStatement,
) -> Result<Option<Signed<Continuity>>> {
    tx.get(READY, &statement.anchor.hash)
}

fn verify(ctx: &Ctx<'_>, proof: &Signed<Continuity>) -> Result<PairService> {
    let pin = service(ctx.tx)?.ok_or(Outcome::NotAdmitted)?;
    let plan = pin.plan()?;
    let rule = plan.pair.as_ref().ok_or(Outcome::PolicyDenied)?;
    let key = crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        rule.bridge,
        proof.statement.device,
    )?;
    let ready = proof.verify(&key)?;
    ready.predecessor().map_err(|_| Outcome::Fenced)?;
    if ctx.delegate.is_some()
        || pin.home != ctx.inner.trust.broker
        || ready.plan != plan
        || !ready.checked_at.is_fresh(ctx.now, CONTINUITY_WINDOW)
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    crate::recovery_evidence::require_ready(ctx)?;
    crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
    Ok(pin)
}

pub(crate) fn require(ctx: &Ctx<'_>, statement: &SuccessionStatement) -> Result<()> {
    let proof = held(ctx.tx, statement)?.ok_or(Outcome::DependencyMissing)?;
    verify(ctx, &proof)?;
    if proof.statement.statement != *statement {
        return Err(Outcome::HeaderMismatch.into());
    }
    Ok(())
}

impl Endpoint {
    /// Issued by the bridge after checking the independent carrier, attachment,
    /// completed join and current link. This is never a succession vote.
    pub async fn attest_pair(&self, offer: Signed<Offer>) -> Result<Signed<Continuity>> {
        let statement = self.inspect_succession(offer.clone()).await?;
        self.run(move |ctx| {
            let space = statement.space;
            let pin = bound(ctx.tx, space)?.ok_or(Outcome::NotAdmitted)?;
            let plan = pin.plan()?;
            let rule = plan.pair.as_ref().ok_or(Outcome::PolicyDenied)?;
            if rule.bridge != ctx.principal()? || ctx.delegate.is_some() {
                return Err(Outcome::PolicyDenied.into());
            }
            crate::recovery_evidence::require_ready(ctx)?;
            crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
            let proof = Signed::sign(
                Continuity {
                    device: ctx.inner.device,
                    checked_at: offer.statement.checked_at,
                    changes: offer.statement.proposal.changes.clone(),
                    previous: crate::server_keys::newest(
                        ctx.tx,
                        crate::sequencer::key(ctx, space)?,
                    )?,
                    prior: crate::succession::moves(ctx.tx, space)?
                        .pop()
                        .map(|m| m.installed),
                    plan,
                    statement,
                    files: offer.statement.files,
                },
                ctx.inner.keys().signing(),
            )?;
            ctx.tx
                .put(READY, &proof.statement.statement.anchor.hash, &proof)?;
            Ok(proof)
        })
        .await
    }

    /// A member must already have checked the operator's matching report.
    pub async fn review_pair(&self, proof: Signed<Continuity>) -> Result<Signed<Offer>> {
        self.run(move |ctx| {
            verify(ctx, &proof)?;
            let statement = &proof.statement.statement;
            let hash = &statement.anchor.hash;
            if bound(ctx.tx, statement.space)?.is_none() {
                return Err(Outcome::NotAdmitted.into());
            }
            let report: Signed<Offer> = ctx
                .tx
                .get(crate::succession::INSPECTED, hash)?
                .ok_or(Outcome::DependencyMissing)?;
            if report.statement.proposal.space != statement.space
                || report.statement.proposal.previous
                    != BrokerId::from_key(&proof.statement.previous)
                || proof.statement.prior.as_ref()
                    != crate::succession::moves(ctx.tx, statement.space)?
                        .last()
                        .map(|m| &m.installed)
            {
                return Err(Outcome::HeaderMismatch.into());
            }
            ctx.tx.put(READY, hash, &proof)?;
            Ok(report)
        })
        .await
    }

    /// A nonmember verifies the same checkpoint under two independently
    /// authenticated keys. Neither the underlying messages nor the inspection
    /// file with the members' generation records goes to that voter.
    pub async fn review_represented(&self, ballot: PairBallot) -> Result<()> {
        self.run(move |ctx| check_counterpart(ctx, &ballot).map(drop))
            .await
    }

    /// The represented voter has no group, history or authority to follow this route.
    pub async fn approve_represented(
        &self,
        ballot: PairBallot,
        confirmation: Option<Signed<CeremonyConfirmation>>,
    ) -> Result<SuccessionVote> {
        self.run_changed(move |ctx| {
            let pin = check_counterpart(ctx, &ballot)?;
            let proof = &ballot.continuity;
            let statement = proof.statement.statement.clone();
            let space = statement.space;
            if let Some(old) = ctx.tx.get::<SuccessionVote>(crate::succession::VOTE, space.as_bytes())? {
                if old.statement.decision == statement {
                    ctx.tx.put(READY, &statement.anchor.hash, proof)?;
                    return Ok(Ok(old));
                }
                if proof.statement.prior.as_ref().map(|p| &p.statement.0) != Some(&old.statement.decision) {
                    return Err(Outcome::CasConflict.into());
                }
            }
            if proof.statement.prior.is_some()
                && !ctx.tx.exists(crate::succession::VOTE, space.as_bytes())?
                && crate::succession::retirement::release(ctx.tx, &statement)?.is_none()
            {
                return Err(Outcome::DependencyMissing.into());
            }
            let at = proof.statement.checked_at;
            let typed = TypedDecision::Succession {
                previous: BrokerId::from_key(&proof.statement.previous),
                inspected_at: Some(at),
                files: proof.statement.files,
                rule: format!("{} You are the represented person outside the group. The counterpart and bridge signed this checkpoint. You have no message history and will not join. {}",
                    pin.pair.bridged_label(proof.statement.plan.pair.as_ref().ok_or(Outcome::PolicyDenied)?.bridge)?
                        .ok_or(Outcome::PolicyDenied)?.1, proof.statement.plan.rule()),
                statement: statement.clone(),
            };
            let Some(confirmation) = confirmation else {
                let window = at.saturating_add(CONTINUITY_WINDOW).saturating_since(ctx.now);
                let (id, _) = ceremony::require_once(ctx, typed, window)?;
                ctx.tx.put(REVIEW, id.as_bytes(), &ballot)?;
                return Ok(Err(SdkError::CeremonyRequired(id)));
            };
            let id = ceremony::proposal(ctx.principal()?, &typed, ctx.now, ctx.now)?.id;
            let pending = ceremony::pending(ctx.tx, id)?.ok_or(Outcome::CeremonyRequired)?;
            ceremony::complete_own(ctx, &pending, &confirmation, ceremony::Separation::Required)?;
            let vote = crate::succession::retirement::sign(ctx, statement.clone())?;
            ctx.tx.put(READY, &statement.anchor.hash, proof)?;
            ctx.tx.put(crate::succession::VOTE, space.as_bytes(), &vote)?;
            ctx.tx.delete(REVIEW, id.as_bytes())?;
            ctx.next_generation()?;
            Ok(Ok(vote))
        }).await?
    }

    pub(crate) async fn represented_review(
        &self,
        id: rtk_types::ProposalId,
    ) -> Result<Option<PairBallot>> {
        self.run(move |ctx| ctx.tx.get(REVIEW, id.as_bytes())).await
    }

    pub async fn pair_ballot(&self, space: SpaceId) -> Result<Option<PairBallot>> {
        let Some(vote) = self.succession_vote(space).await? else {
            return Ok(None);
        };
        self.run(move |ctx| {
            let continuity =
                held(ctx.tx, &vote.statement.decision)?.ok_or(Outcome::DependencyMissing)?;
            Ok(Some(PairBallot { vote, continuity }))
        })
        .await
    }
}

fn check_counterpart(ctx: &Ctx<'_>, ballot: &PairBallot) -> Result<PairService> {
    let pin = verify(ctx, &ballot.continuity)?;
    let statement = &ballot.continuity.statement.statement;
    let rule = pin.plan()?.pair.ok_or(Outcome::NotAdmitted)?;
    let counterpart_key = crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        rule.counterpart,
        ballot.vote.statement.device,
    )?;
    if &ballot.vote.verify(&counterpart_key)?.decision != statement {
        return Err(Outcome::HeaderMismatch.into());
    }
    let (principal, device, key) = rule.represented.ok_or(Outcome::NotAdmitted)?;
    if crate::space::find(ctx.tx, statement.space)?.is_some()
        || principal != ctx.principal()?
        || device != ctx.inner.device
        || key != ctx.inner.keys().signing().verifying_key()
        || crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, principal, device)? != key
    {
        return Err(Outcome::NotAdmitted.into());
    }
    Ok(pin)
}
