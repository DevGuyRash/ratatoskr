//! Auto-admission through an admission agent (PRD §13.2, §3.4 path 2, §4.3; spec 11 §2.4).
//!
//! A space's policy may name one member as its admission agent, with the rule it applies. The
//! agent's endpoint answers the join requests that meet the rule, and every member checks each
//! such admission against the same sequenced rule: naming an agent gives it nothing beyond that.
//! The rule is never a default. Whoever sets it states the label it produces, and the change is
//! refused while the two differ, so the label was seen before it was chosen.
use crate::endpoint::{Ctx, Endpoint};
use crate::space::{self, SpacePolicy, SpaceRecord};
use crate::{Result, SdkError};
use rtk_labels::labels::AdmissionPolicy;
use rtk_types::{ConfidentialityLabel, OperatingParty, OrgId, Outcome, PrincipalId, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Who admits, and whom.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoAdmitRule {
    /// The member that admits. It needs `admit`, like whoever approves a request by hand.
    pub agent: PrincipalId,
    /// Who operates the agent, as the policy's author declares it.
    pub agent_operator: Option<OperatingParty>,
    /// The orgs whose principals are admitted, each with who holds its root. None admits anyone.
    pub orgs: BTreeMap<OrgId, Option<OperatingParty>>,
}

impl AutoAdmitRule {
    pub(crate) fn check(&self) -> Result<()> {
        if self.orgs.len() > 64 {
            return Err(Outcome::Malformed.into());
        }
        Ok(())
    }

    fn admits(&self, credential: &rtk_proto::PrincipalCredential) -> bool {
        !credential.reissued && (self.orgs.is_empty() || self.orgs.contains_key(&credential.org))
    }

    /// What the rule rests on (§3.4): it is host-independent only when neither the agent nor any
    /// accepted org is the host's. A party nobody declared counts as the host.
    fn admission(&self, host: &BTreeSet<OperatingParty>) -> AdmissionPolicy {
        let hosts =
            |party: &Option<OperatingParty>| party.as_ref().is_none_or(|p| host.contains(p));
        if self.orgs.is_empty() {
            AdmissionPolicy::Open
        } else if hosts(&self.agent_operator) {
            AdmissionPolicy::HostOperatedAgent
        } else if self.orgs.values().any(hosts) {
            AdmissionPolicy::HostedProviderOrg
        } else {
            AdmissionPolicy::HostIndependent
        }
    }
}

/// The admission policy `policy` declares, given who the host is.
pub(crate) fn admission(policy: &SpacePolicy, host: &BTreeSet<OperatingParty>) -> AdmissionPolicy {
    match policy
        .auto_admit
        .as_ref()
        .map_or(AdmissionPolicy::HostIndependent, |rule| {
            rule.admission(host)
        }) {
        AdmissionPolicy::HostIndependent => policy.labels.admission,
        open => open,
    }
}

/// Whether `principal`'s approvals of join requests are the space's auto-admissions.
pub(crate) fn is_agent(policy: &SpacePolicy, principal: PrincipalId) -> bool {
    policy
        .auto_admit
        .as_ref()
        .is_some_and(|rule| rule.agent == principal)
}

/// Whether the space's rule lets `agent` admit this principal.
pub(crate) fn permits(
    policy: &SpacePolicy,
    agent: PrincipalId,
    credential: &rtk_proto::PrincipalCredential,
) -> bool {
    is_agent(policy, agent)
        && policy
            .auto_admit
            .as_ref()
            .is_some_and(|rule| rule.admits(credential))
}

/// Whether this device may admit a requester only after its human compared a short code with it
/// (§13.9 step 4, §21.2): in a host-confidential space, unless it applies a rule there that the
/// host cannot satisfy, which needs no person (§13.2).
pub(crate) fn needs_comparison(ctx: &mut Ctx<'_>, record: &SpaceRecord) -> Result<bool> {
    #[cfg(feature = "test-support")]
    if ctx.tx.exists(space::UNCOMPARED, record.space.as_bytes())? {
        return Ok(false);
    }
    let host = crate::label_state::host_parties(ctx, record.space, &record.policy)?;
    if is_agent(&record.policy, ctx.principal()?)
        && admission(&record.policy, &host) == AdmissionPolicy::HostIndependent
    {
        return Ok(false);
    }
    Ok(space::protection(ctx, record)? == ConfidentialityLabel::HostConfidential)
}

/// Judge the join request that `requester` made in the exchange `asked` by what the space is now.
/// `by_rule` says that the admission agent approved it, or is about to.
///
/// [`crate::permission`] asks this when the request is approved, when it is answered, and after each
/// change of the space, and ends the approval once it does not hold. What else ends an approval is
/// there as well. Taking a space out of the directory ends nothing: it stops new requests at the
/// broker.
pub(crate) fn judge_request(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    requester: PrincipalId,
    asked: &crate::permission::Exchange,
    by_rule: bool,
) -> Result<()> {
    let me = ctx.principal()?;
    // Another device of a member may ask to come in as well.
    let inside = space::roster(ctx, record.space)?
        .iter()
        .any(|member| (member.principal, member.device) == (requester, asked.device));
    if inside || record.policy.policy.join_mode == rtk_proto::JoinMode::InviteOnly {
        return Err(Outcome::NotAdmitted.into());
    }
    // What was approved by a rule rests on it: once it is gone or no longer covers the requester,
    // no person ever approved the request.
    let agent = is_agent(&record.policy, me);
    let credential = crate::facts::load(ctx.tx, requester)?
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?
        .credential
        .statement;
    if (by_rule || agent) && !permits(&record.policy, me, &credential) {
        return Err(Outcome::NotAdmitted.into());
    }
    if credential.reissued && !record.policy.holds_at(me, "invite", ctx.now) {
        return Err(Outcome::PolicyDenied.into());
    }
    if needs_comparison(ctx, record)? {
        crate::join::comparison_proof(ctx, record.space, asked.request)?;
    }
    Ok(())
}

/// Check a policy its author is about to sequence: its rule may stand in the space it describes,
/// and a rule that is new names an agent that is a member and can admit, with the label the space
/// earns by it as its author stated it.
pub(crate) fn choose(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    next: &SpacePolicy,
    stated: Option<ConfidentialityLabel>,
) -> Result<()> {
    let Some(rule) = &next.auto_admit else {
        return Ok(());
    };
    let host = crate::label_state::host_parties(ctx, record.space, next)?;
    if next.policy.min_label == ConfidentialityLabel::HostConfidential
        && admission(next, &host) != AdmissionPolicy::HostIndependent
    {
        // §23.3: no host-confidential space admits by a rule the host can satisfy.
        return Err(Outcome::ProhibitedCombination {
            rule: "PC-01".parse().map_err(|_| Outcome::Failed)?,
        }
        .into());
    }
    if next.auto_admit == record.policy.auto_admit {
        return Ok(());
    }
    if !record.policy.holds_at(rule.agent, "admit", ctx.now)
        || !space::roster(ctx, record.space)?
            .iter()
            .any(|member| member.principal == rule.agent)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if stated != Some(earned(ctx, record, next)?.label) {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

fn earned(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    next: &SpacePolicy,
) -> Result<rtk_labels::LabelDecision> {
    let (roster, epoch) = crate::endpoint::with_mls_read(ctx, |provider, validation| {
        let info = rtk_mls::Group::from_space(record.space).info(provider, validation)?;
        Ok((info.members, info.epoch))
    })?;
    space::earned_label(ctx, record.space, next, &record.group, &roster, epoch)
}

impl Endpoint {
    /// The label the space would earn under `rule`, and the sentence that says what it means:
    /// what the policy screen shows before the rule is chosen (§13.2).
    pub async fn auto_admit_label(
        &self,
        space: SpaceId,
        rule: AutoAdmitRule,
    ) -> Result<(ConfidentialityLabel, String)> {
        self.run(move |ctx| {
            rule.check()?;
            let record = space::load(ctx.tx, space)?;
            let mut next = record.policy.clone();
            next.policy.join_mode = rtk_proto::JoinMode::AutoAdmit;
            next.auto_admit = Some(rule);
            let decision = earned(ctx, &record, &next)?;
            Ok((decision.label, decision.render()))
        })
        .await
    }

    /// Whether the space's rule would let `principal` in again after a removal. A rule names orgs
    /// and there is no ban, so whoever removes somebody has to end or narrow the rule as well.
    pub async fn rule_readmits(&self, space: SpaceId, principal: PrincipalId) -> Result<bool> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let Some(facts) = crate::facts::load(ctx.tx, principal)? else {
                return Ok(false);
            };
            let credential = &facts.credential.statement;
            let rule = record.policy.auto_admit.as_ref();
            Ok(rule.is_some_and(|rule| rule.agent != principal && rule.admits(credential)))
        })
        .await
    }

    /// As the admission agent of its spaces, approve the join requests that meet their rules. A
    /// request that does not is left for a member to decide, or to lapse.
    pub(crate) async fn admit_by_rule(&self) -> Result<()> {
        let requests = self
            .run(|ctx| {
                let me = ctx.principal()?;
                let mut meeting = Vec::new();
                for (_, pending) in ctx.tx.scan::<crate::join::PendingJoinRequest>(
                    crate::store::kind::JOIN_REQUEST,
                    &[],
                )? {
                    if pending.expires <= ctx.now
                        || crate::join_flow::decision(ctx, pending.space, pending.request)?
                            != crate::join_flow::Decision::None
                    {
                        continue;
                    }
                    let Some(record) = space::find(ctx.tx, pending.space)? else {
                        continue;
                    };
                    let Some(facts) = crate::facts::load(ctx.tx, pending.requester)? else {
                        continue;
                    };
                    if permits(&record.policy, me, &facts.credential.statement) {
                        meeting.push((pending.space, pending.request));
                    }
                }
                Ok(meeting)
            })
            .await?;
        for (space, request) in requests {
            if let Err(error) = self.decide_join(Some(space), request, true).await {
                if !crate::receive::item_error(&error) {
                    return Err(error);
                }
                // The next pass asks again: the agent may lack `admit` for now.
                rtk_env::log::note!(
                    Debug,
                    rtk_env::log::Step::Admission,
                    "auto-admission deferred",
                    space,
                    request,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
            }
        }
        Ok(())
    }
}

/// The shape every member holds a rule to: it exists exactly in the auto-admit mode.
pub(crate) fn check_shape(policy: &SpacePolicy) -> Result<()> {
    let automatic = policy.policy.join_mode == rtk_proto::JoinMode::AutoAdmit;
    if automatic != policy.auto_admit.is_some() {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    policy
        .auto_admit
        .as_ref()
        .map_or(Ok(()), AutoAdmitRule::check)
}
