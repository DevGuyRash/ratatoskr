//! Signed approvals, reactions and progress (§6.9). Approval plans are evaluated under the
//! sequencer transaction; consumption is applied at that transaction's durable commit point.
use crate::{DeliveryError, JournalResult, Result};
use rtk_crypto::VerifyingKey;
use rtk_proto::{Approval, ApprovalDecision, ApprovalDigest, ApprovalScope, AttemptEvent, Signed};
use rtk_types::{
    BurnClass, BurnTrigger, Confidentiality, ControllerSeparation, DeviceId, Discoverability,
    DurationMs, Generation, MessageRef, Outcome, PrincipalId, RequestId, RetentionClass, SpaceId,
    Timestamp,
};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Clone, Debug)]
pub struct ApprovalContext {
    pub space: SpaceId,
    pub policy_generation: Generation,
    pub op: String,
    pub args: Vec<u8>,
    pub scope: ApprovalScope,
    pub request: RequestId,
    pub request_generation: Generation,
    pub named_approvers: BTreeSet<PrincipalId>,
    pub threshold: usize,
    pub authority: core::result::Result<(), Outcome>,
    pub human_required: bool,
}
/// Principal/device binding and revocation/ceremony decisions come from the authenticated
/// identity/policy driver; the signature itself is always verified here.
#[derive(Clone, Debug)]
pub struct ApprovalCandidate {
    pub approval: Signed<Approval>,
    pub key: VerifyingKey,
    pub principal: PrincipalId,
    pub bridge_asserted: bool,
    pub standing_fresh: bool,
    pub ceremony_confirmed: bool,
    pub separation: ControllerSeparation,
    pub human: bool,
}
#[derive(Clone, Debug)]
pub struct ApprovalPlan {
    digests: BTreeSet<ApprovalDigest>,
    expiries: BTreeSet<(Timestamp, ApprovalDigest)>,
    revisions: BTreeMap<ApprovalDigest, u64>,
    request: RequestId,
    scope: ApprovalScope,
}
impl ApprovalPlan {
    pub fn digests(&self) -> &BTreeSet<ApprovalDigest> {
        &self.digests
    }
}
#[derive(Clone, Debug, Default)]
pub struct ApprovalBook {
    consumed: BTreeSet<ApprovalDigest>,
    revoked: BTreeSet<ApprovalDigest>,
    revisions: BTreeMap<ApprovalDigest, u64>,
    standing_used: BTreeMap<ApprovalDigest, u64>,
    expiries: BTreeSet<(Timestamp, ApprovalDigest)>,
}
impl ApprovalBook {
    /// Revocation after consumption cannot undo a committed operation. The driver authorizes the
    /// revocation and supplies the approver's authenticated key and maximum tolerated clock skew.
    /// The digest and expiry come from the same verified approval, even before its first use.
    pub fn revoke(
        &mut self,
        approval: &Signed<Approval>,
        key: &VerifyingKey,
        now: Timestamp,
        max_clock_skew: DurationMs,
    ) -> Result<()> {
        let expiry = approval.verify(key)?.expiry;
        let digest = approval.digest()?;
        self.expire(now, max_clock_skew);
        if now >= expiry {
            return Err(Outcome::PolicyDenied.into());
        }
        if self.consumed.contains(&digest) {
            return Err(Outcome::PolicyDenied.into());
        }
        if !self.revisions.contains_key(&digest) && self.revisions.len() >= 65_536 {
            return Err(Outcome::Overloaded.into());
        }
        let next = self
            .revisions
            .get(&digest)
            .copied()
            .unwrap_or_default()
            .checked_add(1)
            .ok_or(Outcome::PolicyDenied)?;
        self.revoked.insert(digest);
        if !self.revisions.contains_key(&digest) {
            self.expiries.insert((expiry, digest));
        }
        self.revisions.insert(digest, next);
        Ok(())
    }
    /// Expired approvals can never be used again. Retain their revocation/consumption state
    /// through the tolerated clock skew, including reach counters and optimistic revisions.
    pub fn expire(&mut self, now: Timestamp, max_clock_skew: DurationMs) {
        while self.expiries.first().is_some_and(|(expiry, _)| {
            expiry
                .checked_add(max_clock_skew)
                .is_some_and(|end| now >= end)
        }) {
            if let Some((_, digest)) = self.expiries.pop_first() {
                self.consumed.remove(&digest);
                self.revoked.remove(&digest);
                self.revisions.remove(&digest);
                self.standing_used.remove(&digest);
            }
        }
    }
    /// Preflight evaluates this same function; it never consumes an approval.
    pub fn evaluate(
        &self,
        c: &ApprovalContext,
        candidates: &[ApprovalCandidate],
        now: Timestamp,
    ) -> Result<ApprovalPlan> {
        if candidates.len() > 4096 {
            return Err(Outcome::Overloaded.into());
        }
        c.authority.clone()?;
        if c.threshold == 0 || c.threshold > c.named_approvers.len() {
            return Err(Outcome::PolicyDenied.into());
        }
        let args = rtk_proto::args_digest(&c.args)?;
        let op = rtk_proto::operation_digest(&c.op, &c.args)?;
        let scope = c.scope.digest()?;
        let mut principals = BTreeSet::new();
        let mut digests = BTreeSet::new();
        let mut expiries = BTreeSet::new();
        let mut human_refusal = None;
        if let ApprovalScope::Standing {
            expiry,
            reach_bound,
            ..
        } = &c.scope
            && (now >= *expiry || *reach_bound == 0)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        for candidate in candidates {
            let Ok(a) = candidate.approval.verify(&candidate.key) else {
                continue;
            };
            if !candidate.standing_fresh
                || candidate.bridge_asserted
                || candidate.principal != a.approver_principal
                || !c.named_approvers.contains(&candidate.principal)
            {
                continue;
            }
            if a.space_id != c.space
                || a.policy_generation != c.policy_generation
                || a.op_id != c.op
                || a.op_digest != op
                || a.args_digest != args
                || a.scope_digest != scope
                || a.request_id != c.request
                || a.request_generation != c.request_generation
                || a.decision != ApprovalDecision::Approve
                || now < a.not_before
                || now >= a.expiry
            {
                continue;
            }
            let Ok(digest) = candidate.approval.digest() else {
                continue;
            };
            if self.consumed.contains(&digest) || self.revoked.contains(&digest) {
                continue;
            }
            if let ApprovalScope::Standing { reach_bound, .. } = &c.scope
                && self.standing_used.get(&digest).copied().unwrap_or_default() >= *reach_bound
            {
                continue;
            }
            if c.human_required {
                if !candidate.human || candidate.separation == ControllerSeparation::Cc3 {
                    human_refusal.get_or_insert(Outcome::SeparationRequired);
                    continue;
                }
                if !candidate.ceremony_confirmed {
                    human_refusal.get_or_insert(Outcome::CeremonyRequired);
                    continue;
                }
            }
            principals.insert(candidate.principal);
            // Every verified device digest is consumed, even when two devices represent one
            // principal. Distinct principals still determine the threshold.
            digests.insert(digest);
            expiries.insert((a.expiry, digest));
        }
        if principals.len() < c.threshold {
            return Err(human_refusal.unwrap_or(Outcome::PolicyDenied).into());
        }
        let revisions = digests
            .iter()
            .map(|digest| {
                (
                    *digest,
                    self.revisions.get(digest).copied().unwrap_or_default(),
                )
            })
            .collect();
        Ok(ApprovalPlan {
            digests,
            expiries,
            revisions,
            request: c.request,
            scope: c.scope.clone(),
        })
    }
    fn consume(
        &mut self,
        plan: ApprovalPlan,
        now: Timestamp,
        max_clock_skew: DurationMs,
    ) -> Result<()> {
        self.expire(now, max_clock_skew);
        if plan.expiries.iter().any(|(expiry, _)| now >= *expiry)
            || matches!(plan.scope, ApprovalScope::Standing { expiry, .. } if now >= expiry)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        if plan.revisions.iter().any(|(digest, revision)| {
            self.revisions.get(digest).copied().unwrap_or_default() != *revision
                || self.revoked.contains(digest)
                || (matches!(plan.scope, ApprovalScope::Resolved(_))
                    && self.consumed.contains(digest))
        }) {
            return Err(Outcome::PolicyDenied.into());
        }
        let additional = plan
            .digests
            .iter()
            .filter(|digest| !self.revisions.contains_key(digest))
            .count();
        if self.revisions.len().saturating_add(additional) > 65_536 {
            return Err(Outcome::Overloaded.into());
        }
        for digest in &plan.digests {
            let next = self
                .revisions
                .get(digest)
                .copied()
                .unwrap_or_default()
                .checked_add(1)
                .ok_or(Outcome::PolicyDenied)?;
            self.revisions.insert(*digest, next);
        }
        self.expiries.extend(plan.expiries);
        match plan.scope {
            ApprovalScope::Resolved(_) => self.consumed.extend(plan.digests),
            ApprovalScope::Standing { .. } => {
                for digest in plan.digests {
                    let used = self.standing_used.entry(digest).or_default();
                    *used = used.checked_add(1).ok_or(Outcome::PolicyDenied)?;
                }
            }
        }
        Ok(())
    }
    /// The driver performs the E1 operation and these consumptions inside one fenced transaction.
    pub fn consume_e1(
        &mut self,
        plan: ApprovalPlan,
        durable_commit: core::result::Result<(), Outcome>,
        now: Timestamp,
        max_clock_skew: DurationMs,
    ) -> Result<()> {
        durable_commit?;
        self.consume(plan, now, max_clock_skew)
    }
    /// These exact digests must be included in the attempt's single independent-journal append.
    pub fn consume_attempt(
        &mut self,
        plan: ApprovalPlan,
        event: &AttemptEvent,
        ack: JournalResult,
        now: Timestamp,
        max_clock_skew: DurationMs,
    ) -> Result<()> {
        match ack {
            JournalResult::Unavailable => return Err(Outcome::JournalUnavailable.into()),
            JournalResult::Fenced => return Err(Outcome::Fenced.into()),
            JournalResult::DurableApplied => {}
        }
        if event.approvals() != &plan.digests || event.record().statement.request_id != plan.request
        {
            return Err(Outcome::HeaderMismatch.into());
        }
        self.consume(plan, now, max_clock_skew)
    }
    pub fn consumed(&self, digest: ApprovalDigest) -> bool {
        self.consumed.contains(&digest)
    }

    /// Standing reach is read from the persisted approval book, never from a caller counter.
    pub fn scope_allows(
        &self,
        digest: ApprovalDigest,
        scope: &ApprovalScope,
        now: Timestamp,
        target: MessageRef,
        selector_matches: bool,
    ) -> bool {
        match scope {
            ApprovalScope::Resolved(items) => items.contains(&(target.seq, target.header_digest)),
            ApprovalScope::Standing {
                reach_bound,
                expiry,
                ..
            } => {
                now < *expiry
                    && selector_matches
                    && self.standing_used.get(&digest).copied().unwrap_or_default() < *reach_bound
            }
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReactionSemantics {
    pub broker_may_rank: bool,
    pub burn: BurnClass,
    pub retention: RetentionClass,
}
pub fn reaction_semantics(
    confidentiality: Confidentiality,
    discoverability: Discoverability,
    burn: BurnClass,
    retention: RetentionClass,
    rate_allowed: bool,
) -> Result<ReactionSemantics> {
    if !rate_allowed {
        return Err(Outcome::Overloaded.into());
    }
    Ok(ReactionSemantics {
        broker_may_rank: confidentiality == Confidentiality::Transparent
            && discoverability == Discoverability::Listed,
        burn,
        retention,
    })
}
/// Per-principal reactions replace the earlier token and coalesce; they never become approvals.
#[derive(Clone, Debug, Default)]
pub struct ReactionBook {
    reactions: BTreeMap<(MessageRef, PrincipalId), rtk_proto::ReactionToken>,
}
impl ReactionBook {
    pub fn react(
        &mut self,
        principal: PrincipalId,
        reaction: rtk_proto::Reaction,
        rate_allowed: bool,
    ) -> Result<()> {
        if !rate_allowed {
            return Err(Outcome::Overloaded.into());
        }
        self.reactions
            .insert((reaction.target, principal), reaction.token);
        Ok(())
    }
    pub fn count(&self, target: MessageRef, token: rtk_proto::ReactionToken) -> usize {
        self.reactions
            .iter()
            .filter(|((m, _), t)| *m == target && **t == token)
            .count()
    }
    pub fn burn(&mut self, target: MessageRef) {
        self.reactions.retain(|(m, _), _| *m != target)
    }
}
/// Progress is fenced by generation and lease as well as holder, and can renew the same lease.
pub fn progress(
    claim: &mut crate::ClaimCoordinator,
    sender: DeviceId,
    generation: Generation,
    now: Timestamp,
    renew: Option<rtk_types::DurationMs>,
) -> Result<BurnClass> {
    claim.check(sender, generation, now)?;
    if let Some(lease) = renew {
        claim.renew(sender, generation, now, lease)?;
    }
    Ok(progress_burn())
}

/// The default lifetime of a partial report, including a claim renewal (§6.9).
pub fn progress_burn() -> BurnClass {
    BurnClass::new([BurnTrigger::OnOperationalClose])
}

/// Coalesced progress is the latest report for a request, and never requests wake.
#[derive(Clone, Debug, Default)]
pub struct ProgressBook {
    reports: BTreeMap<RequestId, rtk_proto::ProgressPayload>,
}
impl ProgressBook {
    pub fn update(
        &mut self,
        payload: rtk_proto::ProgressPayload,
        claim: &mut crate::ClaimCoordinator,
        sender: DeviceId,
        generation: Generation,
        now: Timestamp,
    ) -> Result<BurnClass> {
        if payload.request != claim.request_id() {
            return Err(DeliveryError::Invalid(
                "progress request does not match claim",
            ));
        }
        let burn = progress(claim, sender, generation, now, None)?;
        self.reports.insert(payload.request, payload);
        Ok(burn)
    }
    pub fn latest(&self, id: RequestId) -> Option<&rtk_proto::ProgressPayload> {
        self.reports.get(&id)
    }
    pub fn operationally_closed(&mut self, id: RequestId) {
        self.reports.remove(&id);
    }
}
