//! Member-produced summaries and hierarchical digests (PRD §6.6, §8.8 and §14.8).
//! Sources pass their ordinary read, retention and author-derivative gates before the summary is sealed. The broker receives only the ordinary encrypted message.
use crate::endpoint::Endpoint;
use crate::{Compose, OutboxId, Result, SdkError};
use rtk_delivery::{SummaryMembership, SummaryProducer, TaintLineage};
use rtk_proto::{ControlPayload, HeaderBurnClass, Payload};
use rtk_types::{MessageRef, Outcome, SpaceId, ThreadId};

pub use rtk_delivery::{SUMMARY_CONTROL as CONTROL, SummaryContent};

/// A signed, live role names the producer in this space. A human holding the same role
/// still cannot speak as an agent. Check the sequenced policy again at delivery.
pub(crate) fn declared(
    ctx: &crate::endpoint::Ctx<'_>,
    policy: &crate::SpacePolicy,
    sender: rtk_types::PrincipalId,
    at: rtk_types::Timestamp,
) -> Result<bool> {
    Ok(policy
        .roles_of(sender, Some(at))
        .any(|role| role.role == "summarizer" && role.holders.contains(&sender))
        && crate::facts::load(ctx.tx, sender)?.is_some_and(|facts| {
            facts.credential.statement.kind == rtk_proto::PrincipalKind::Agent
        }))
}

impl Endpoint {
    /// Seal an endpoint-produced summary with verified source lineage and the strictest source retention (§6.6).
    pub async fn summarize(
        &self,
        space: SpaceId,
        thread: ThreadId,
        sources: Vec<MessageRef>,
        text: String,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            if sources.is_empty() || sources.len() > 1024 || text.len() > 1024 * 1024 {
                return Err(Outcome::Malformed.into());
            }
            let record = crate::space::load(ctx.tx, space)?;
            let principal = ctx.principal()?;
            if !crate::space::roster(ctx, space)?
                .iter()
                .any(|m| m.principal == principal)
            {
                return Err(Outcome::NotAdmitted.into());
            }
            if !declared(ctx, &record.policy, principal, ctx.now)? {
                return Err(Outcome::PolicyDenied.into());
            }
            let selected = sources.iter().copied().collect();
            let mut lineage = Vec::new();
            let mut classes = Vec::new();
            for source in sources {
                if source.space != space {
                    return Err(Outcome::PolicyDenied.into());
                }
                crate::dispatch::retention_gate(ctx, source)?.map_err(SdkError::Outcome)?;
                let held = crate::receive::message(ctx.tx, space, source.seq)?
                    .filter(|h| h.reference() == source)
                    .ok_or(SdkError::Outcome(Outcome::TargetMismatch))?;
                let body = crate::receive::held_body(ctx.tx, &held)?;
                if matches!(body.payload, Payload::Secret(_)) {
                    return Err(Outcome::PolicyDenied.into());
                }
                crate::derivation::author_summary_consent(ctx, source, held.sender, &body)?;
                let class = crate::space_management::source_class(ctx.tx, &record, &held)?;
                let prior = TaintLineage {
                    derived_from: body.lineage.derived_from.clone(),
                    trust_floor: crate::lineage::floor(ctx, &held, &body)?,
                    retention: class.retention,
                    burn: class.burn.triggers.clone(),
                };
                lineage.push((source, prior));
                classes.push(class);
            }
            let mut lineage = rtk_delivery::derive_summary(
                &lineage,
                SummaryMembership::DeclaredMember,
                SummaryProducer::MemberAgent,
                record.policy.policy.confidentiality,
            )?;
            let at = rtk_retention::derivatives::made_at(&classes, ctx.now);
            let (triggers, retention) = rtk_retention::derivatives::inherit(&classes, at)?;
            lineage.burn = triggers.clone();
            lineage.retention = retention;
            let burn = HeaderBurnClass {
                triggers,
                hide_until_floor: false,
            };
            rtk_retention::policy::check_send(&record.policy.envelope()?, &burn, at)?;
            let mut compose = Compose::new(
                space,
                thread,
                Payload::Control(ControlPayload::Domain {
                    name: CONTROL.into(),
                    body: rtk_codec::to_vec(&SummaryContent { text, lineage })?,
                }),
            );
            // The outbox expands the authenticated lineage of these actual inputs. Inherited
            // foreign references describe an earlier export, not a new cross-space read.
            compose.derived_from = selected;
            compose.inherit(burn);
            crate::outbox::queue(ctx, compose)
        })
        .await
    }
}
