//! Member-equivocation recovery (§7.7, §24 T19). All surviving participants agree on one
//! pre-fork checkpoint and the complete new policy. Execution authority is never migrated.
use crate::endpoint::Ctx;
use crate::{Endpoint, Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{CeremonyConfirmation, Checkpoint, Payload, Signed, Statement};
use rtk_types::{DeviceId, DurationMs, MessageRef, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReinitializationPlan {
    pub source: SpaceId,
    pub checkpoint: Signed<Checkpoint>,
    pub survivors: BTreeSet<PrincipalId>,
    pub carry: Vec<MessageRef>,
    pub template: rtk_policy::TemplateDocument,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryMembership {
    pub source: SpaceId,
    pub checkpoint: rtk_types::Seq,
    pub excluded: PrincipalId,
    pub participants: BTreeSet<PrincipalId>,
    pub evidence: [u8; 32],
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryAgreement {
    pub plan: [u8; 32],
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub expires: Timestamp,
}
impl Statement for RecoveryAgreement {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.reinitialization", KeyClass::Device)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReinitializationDecision {
    pub plan: ReinitializationPlan,
    pub excluded: PrincipalId,
    pub evidence: [u8; 32],
}
fn digest(plan: &ReinitializationPlan) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.sdk.reinitialization-plan",
        plan,
    )?)
}
fn check(ctx: &mut Ctx<'_>, plan: &ReinitializationPlan) -> Result<ReinitializationDecision> {
    crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
    crate::recovery_evidence::require_ready(ctx)?;
    let source = crate::space::load(ctx.tx, plan.source)?;
    if source.state != crate::SpaceState::Contradicted
        || plan.survivors.is_empty()
        || plan.survivors.len() > 64
        || plan.carry.len() > 64
        || !plan.survivors.contains(&ctx.principal()?)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let rtk_kt::VerificationState::Contradicted { evidence } =
        crate::verification::state(ctx, plan.source)?
    else {
        return Err(Outcome::PolicyDenied.into());
    };
    let (excluded, limit) = match evidence.response()? {
        rtk_kt::ForkResponse::MemberReinitialize { member, checkpoint } => (member, checkpoint),
        // The sequencer's fencing and quorum-signed succession are broker-owned. No local
        // acknowledgment replaces a valid succession; expose fork_response() to that driver.
        rtk_kt::ForkResponse::BrokerSuccession { .. } => return Err(Outcome::Fenced.into()),
    };
    if plan.survivors.contains(&excluded)
        || plan
            .survivors
            .iter()
            .any(|p| !source.policy.rights.contains_key(p))
        || plan.checkpoint.statement.space != plan.source
        || plan.checkpoint.statement.position > limit
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let signer = plan.checkpoint.statement.signer;
    let principal = crate::facts::principal_of(ctx.tx, signer)?
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    plan.checkpoint.verify(&crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        principal,
        signer,
    )?)?;
    let own: Signed<Checkpoint> = ctx
        .tx
        .get(
            "own-checkpoint",
            &crate::store::seq_key(plan.source, plan.checkpoint.statement.position),
        )?
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
    // The comparison baseline was signed by this endpoint when it made the checkpoint.
    own.verify(&crate::evidence::historical_signer(
        ctx,
        ctx.inner.device,
        &own,
    )?)
    .map_err(|_| crate::store::corrupt("own checkpoint"))?;
    if own.statement.epoch != plan.checkpoint.statement.epoch
        || own.statement.epoch_authenticator != plan.checkpoint.statement.epoch_authenticator
        || own.statement.chain_heads != plan.checkpoint.statement.chain_heads
    {
        return Err(Outcome::PolicyDenied.into());
    }
    for m in &plan.carry {
        if m.space != plan.source || m.seq > plan.checkpoint.statement.position {
            return Err(Outcome::PolicyDenied.into());
        }
        crate::dispatch::retention_gate(ctx, *m)?.map_err(SdkError::Outcome)?;
    }
    Ok(ReinitializationDecision {
        plan: plan.clone(),
        excluded,
        evidence: evidence.digest()?,
    })
}
impl Endpoint {
    pub async fn fork_response(&self, space: SpaceId) -> Result<rtk_kt::ForkResponse> {
        self.run(move |ctx| {
            if let rtk_kt::VerificationState::Contradicted { evidence } =
                crate::verification::state(ctx, space)?
            {
                return Ok(evidence.response()?);
            }
            let pairs = ctx
                .tx
                .scan_after::<(rtk_proto::SignedAnnotation, rtk_proto::SignedAnnotation)>(
                    crate::store::kind::EQUIVOCATION,
                    space.as_bytes(),
                    None,
                    1,
                )?;
            if let Some((_, (left, right))) = pairs.first() {
                return Ok(rtk_kt::ContradictionEvidence::broker_sequences(
                    left,
                    right,
                    &ctx.inner.trust.broker,
                )?
                .response()?);
            }
            Err(Outcome::PolicyDenied.into())
        })
        .await
    }
    /// Each survivor confirms the exact checkpoint, excluded member, new template and
    /// selected historical references through the normative ceremony renderer.
    pub async fn agree_reinitialization(
        &self,
        plan: ReinitializationPlan,
        confirmation: Option<Signed<CeremonyConfirmation>>,
    ) -> Result<Signed<RecoveryAgreement>> {
        self.run_changed(move |ctx| {
            let decision = check(ctx, &plan)?;
            let typed = crate::TypedDecision::Reinitialize(decision);
            let prospective = crate::ceremony::proposal(
                ctx.principal()?,
                &typed,
                ctx.now,
                ctx.now.saturating_add(DurationMs::from_mins(20)),
            )?;
            let Some(confirmation) = confirmation else {
                return Ok(Err(crate::ceremony::require(
                    ctx,
                    typed,
                    DurationMs::from_mins(20),
                )?));
            };
            let proposal = crate::ceremony::pending(ctx.tx, prospective.id)?
                .ok_or(SdkError::Outcome(Outcome::CeremonyRequired))?;
            let facts = crate::facts::load(ctx.tx, ctx.principal()?)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            crate::ceremony::complete(
                &proposal,
                &confirmation,
                &facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?,
                crate::ceremony::Separation::Required,
                ctx.now,
            )?;
            Ok(Ok(Signed::sign(
                RecoveryAgreement {
                    plan: digest(&plan)?,
                    principal: ctx.principal()?,
                    device: ctx.inner.device,
                    expires: proposal.expiry,
                },
                ctx.inner.keys().signing(),
            )?))
        })
        .await?
    }
    /// Create a fresh MLS group, permanently excluding the equivocator. Other agreeing
    /// survivors enter through ordinary join-consent and Welcome validation. Only selected
    /// pre-fork history is retained; no claims, approvals, effect keys or ratchet is copied.
    pub async fn reinitialize(
        &self,
        plan: ReinitializationPlan,
        agreements: Vec<Signed<RecoveryAgreement>>,
    ) -> Result<SpaceId> {
        self.run_changed(move |ctx| {
            let checked = check(ctx, &plan)?;
            let wanted = digest(&plan)?;
            if let Some(space) = ctx.tx.get("reinitialized", &wanted)? {
                return Ok(space);
            }
            if agreements.len() != plan.survivors.len() {
                return Err(Outcome::PolicyDenied.into());
            }
            let mut agreed = BTreeSet::new();
            for signed in agreements {
                let a = &signed.statement;
                signed.verify(&crate::facts::device_key(
                    ctx.tx,
                    ctx.now,
                    &ctx.inner.trust,
                    a.principal,
                    a.device,
                )?)?;
                if a.plan != wanted || a.expires <= ctx.now || !agreed.insert(a.principal) {
                    return Err(Outcome::PolicyDenied.into());
                }
            }
            if agreed != plan.survivors {
                return Err(Outcome::PolicyDenied.into());
            }
            let lineage = RecoveryMembership {
                source: plan.source,
                checkpoint: plan.checkpoint.statement.position,
                excluded: checked.excluded,
                participants: agreed,
                evidence: checked.evidence,
            };
            let space = crate::space::create_reinitialized(ctx, plan.template, lineage)?;
            for source in plan.carry {
                let held = crate::receive::message(ctx.tx, source.space, source.seq)?
                    .filter(|held| held.reference() == source)
                    .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
                let body = crate::receive::held_body(ctx.tx, &held)?;
                // Historical payloads are data, never applied as operations. Secret objects
                // and attachment/effect keys are not carried into the new cryptographic group.
                if matches!(body.payload, Payload::Secret(_)) {
                    return Err(Outcome::PolicyDenied.into());
                }
                let key = [
                    space.as_bytes().to_vec(),
                    crate::store::seq_key(source.space, source.seq),
                ]
                .concat();
                let encoded = zeroize::Zeroizing::new(rtk_codec::to_vec(&body.payload)?);
                ctx.tx
                    .put_with_secret("recovered-history", &key, &source, Some(&encoded))?;
                ctx.tx.put(
                    "recovered-source",
                    &[
                        crate::store::seq_key(source.space, source.seq),
                        space.as_bytes().to_vec(),
                    ]
                    .concat(),
                    &key,
                )?;
            }
            ctx.tx.put("reinitialized", &wanted, &space)?;
            Ok(space)
        })
        .await
    }
    pub async fn recovered_history(&self, space: SpaceId) -> Result<Vec<(MessageRef, Payload)>> {
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            if record.policy.recovery.is_none() {
                return Err(Outcome::NotFound.into());
            }
            let mut out = Vec::new();
            for (key, source) in
                ctx.tx
                    .scan_after::<MessageRef>("recovered-history", space.as_bytes(), None, 64)?
            {
                if crate::dispatch::retention_gate(ctx, source)?.is_err() {
                    ctx.tx.delete("recovered-history", &key)?;
                    continue;
                }
                // The row is there, so its payload is this endpoint's own record of it: a burn
                // deletes the two together.
                let bytes = ctx
                    .tx
                    .get_secret("recovered-history", &key)?
                    .ok_or_else(|| crate::store::missing("recovered history"))?;
                out.push((source, crate::store::stored("recovered history", &bytes)?));
            }
            Ok(out)
        })
        .await
    }
}

pub(crate) fn burned(tx: &crate::store::Tx<'_>, source: MessageRef) -> Result<()> {
    let prefix = crate::store::seq_key(source.space, source.seq);
    let mut after = None;
    loop {
        let page = tx.scan_after::<Vec<u8>>("recovered-source", &prefix, after.as_deref(), 64)?;
        if page.is_empty() {
            break;
        }
        for (at, key) in page {
            tx.delete("recovered-history", &key)?;
            after = Some(at);
        }
    }
    Ok(())
}
