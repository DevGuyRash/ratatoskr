//! Read-only send previews over authenticated endpoint state (PRD §21.5).
use crate::{Endpoint, Result, SdkError, SpaceInfo};
use rtk_proto::HeaderBurnClass;
use rtk_types::{MessageRef, Outcome, SpaceId, ThreadId, WakeLevel};
use std::collections::BTreeSet;

/// Metadata needed by the daemon's send preflight; no body, token or private recipient rule.
pub struct SendPreview {
    pub snapshot: [u8; 32],
    pub info: SpaceInfo,
    pub destinations: Vec<String>,
    pub open_paths: Vec<String>,
    pub burn_conflicts: Vec<Outcome>,
    pub ceremony_required: bool,
}

pub struct SendPreviewInput {
    pub space: SpaceId,
    pub thread: Option<ThreadId>,
    pub wake: WakeLevel,
    pub wake_targets: BTreeSet<rtk_types::PrincipalId>,
    pub burn: Option<HeaderBurnClass>,
    pub quote: Option<MessageRef>,
}

impl Endpoint {
    /// Evaluate send's space, posting-right, wake-shape and retention gates without queuing,
    /// allocating identifiers, making a claim, opening content or recording a disclosure.
    /// Recipient-local consent is deliberately absent: the surface must report it unknown.
    pub async fn preflight_send(&self, input: SendPreviewInput) -> Result<SendPreview> {
        let SendPreviewInput {
            space,
            thread,
            wake,
            wake_targets,
            burn,
            quote,
        } = input;
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            crate::space::require_sendable(&record)?;
            if !record.policy.holds(ctx.principal()?, "send") {
                return Err(Outcome::PolicyDenied.into());
            }
            let info = crate::space::info(ctx, space)?;
            let roster = crate::space::roster(ctx, space)?;
            let open_paths = crate::space::earned_label(ctx, &record, &roster, info.epoch)?
                .open_paths
                .into_iter()
                .map(|path| path.description)
                .collect();
            let membership_grew = record.membership_generation > record.acknowledged_generation;
            let human =
                ctx.identity()?.credential.statement.kind == rtk_proto::PrincipalKind::Human;
            if membership_grew && !human && !crate::space::agent_policy_validates(ctx, &record)? {
                return Err(Outcome::PolicyDenied.into());
            }
            let ceremony_required = membership_grew && human && record.policy.policy.expansion_hold;
            if let Some(thread) = thread {
                if thread != record.main_thread
                    && !ctx.tx.exists(
                        crate::store::kind::THREAD,
                        &crate::space::thread_key(space, thread),
                    )?
                {
                    return Err(Outcome::NotFound.into());
                }
            }
            let request = rtk_wake::WakeRequest::new(wake, wake_targets)?;
            request.validate_audience(&info.members)?;
            let class = burn.unwrap_or_else(|| record.policy.default_burn.clone());
            let mut conflicts = Vec::new();
            if let Err(error) =
                rtk_retention::policy::check_send(&record.policy.envelope()?, &class, ctx.now)
            {
                conflicts.push(rtk_types::HasOutcome::outcome(&error));
            }
            if let Some(quote) = quote {
                let held = crate::receive::message(ctx.tx, quote.space, quote.seq)?
                    .filter(|held| held.reference() == quote)
                    .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
                let reply = rtk_retention::derivatives::SourceClass {
                    source: quote,
                    sequenced_at: ctx.now,
                    burn: class,
                    retention: record.policy.retention_class(),
                };
                let source = rtk_retention::derivatives::SourceClass {
                    source: quote,
                    sequenced_at: held.annotation.statement.delivered_at,
                    burn: held.header.statement.burn_class.clone(),
                    retention: held.header.statement.retention_class,
                };
                if let Err(error) = rtk_retention::derivatives::check_quote_class(
                    &reply,
                    &source,
                    &record.policy.envelope()?,
                ) {
                    conflicts.push(rtk_types::HasOutcome::outcome(&error));
                }
            }
            let destinations = crate::gateway_inventory::records(ctx, space)?
                .into_iter()
                .flat_map(|record| {
                    record
                        .statement
                        .declaration
                        .statement
                        .destinations
                        .into_iter()
                        .map(|destination| destination.name)
                })
                .collect();
            let snapshot = rtk_crypto::sha256(&rtk_codec::to_vec(&(
                &record.policy,
                info.epoch,
                info.cursor,
                ctx.now,
            ))?);
            Ok(SendPreview {
                snapshot,
                info,
                destinations,
                open_paths,
                burn_conflicts: conflicts,
                ceremony_required,
            })
        })
        .await
    }
}
