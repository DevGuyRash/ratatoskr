//! Member-produced summaries and hierarchical digests (PRD §6.6, §8.8 and §14.8).
//! Sources pass their ordinary read, retention and author-derivative gates before the summary is sealed. The broker receives only the ordinary encrypted message.
use crate::endpoint::Endpoint;
use crate::{Compose, OutboxId, Result, SdkError};
use rtk_delivery::{SummaryMembership, SummaryProducer, TaintLineage, TrustFloor};
use rtk_proto::{ControlPayload, HeaderBurnClass, Payload, SealedBody};
use rtk_types::{MessageRef, Outcome, SpaceId, ThreadId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub(crate) const CONTROL: &str = "rtk-sdk.summary";
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SummaryContent {
    pub text: String,
    pub lineage: TaintLineage,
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
                let bytes = crate::receive::message_body(ctx.tx, space, source.seq)?
                    .ok_or(SdkError::Outcome(Outcome::TargetBurned))?;
                let body = SealedBody::from_plaintext(&bytes)?;
                if matches!(body.payload, Payload::Secret(_)) {
                    return Err(Outcome::PolicyDenied.into());
                }
                crate::derivation::author_consent(
                    ctx,
                    source,
                    held.sender,
                    &body,
                    rtk_policy::DerivativeKind::CrossPost,
                )?;
                let prior = match &body.payload {
                    Payload::Control(ControlPayload::Domain { name, body }) if name == CONTROL => {
                        rtk_codec::from_slice::<SummaryContent>(body)?.lineage
                    }
                    _ => TaintLineage {
                        derived_from: BTreeSet::new(),
                        trust_floor: if matches!(body.payload, Payload::External(_)) {
                            TrustFloor::External
                        } else {
                            TrustFloor::MemberVerified
                        },
                        retention: held.header.statement.retention_class,
                        burn: held.header.statement.burn_class.triggers.clone(),
                    },
                };
                lineage.push((source, prior));
                classes.push(rtk_retention::derivatives::SourceClass {
                    source,
                    sequenced_at: held.annotation.statement.delivered_at,
                    burn: held.header.statement.burn_class,
                    retention: held.header.statement.retention_class,
                });
            }
            let mut lineage = rtk_delivery::derive_summary(
                &lineage,
                SummaryMembership::DeclaredMember,
                SummaryProducer::MemberAgent,
                record.policy.policy.confidentiality,
            )?;
            let (triggers, retention) = rtk_retention::derivatives::inherit(&classes, ctx.now)?;
            lineage.burn = triggers.clone();
            lineage.retention = retention;
            let burn = HeaderBurnClass {
                triggers,
                hide_until_floor: false,
            };
            rtk_retention::policy::check_send(&record.policy.envelope()?, &burn, ctx.now)?;
            let derived_from = lineage.derived_from.clone();
            let mut compose = Compose::new(
                space,
                thread,
                Payload::Control(ControlPayload::Domain {
                    name: CONTROL.into(),
                    body: rtk_codec::to_vec(&SummaryContent { text, lineage })?,
                }),
            );
            compose.derived_from = derived_from;
            compose.burn = Some(burn);
            crate::outbox::queue(ctx, compose)
        })
        .await
    }
}
