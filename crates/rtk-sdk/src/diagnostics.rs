//! Authorized, metadata-only observations for local diagnostics (PRD §21.1).
use crate::{Endpoint, HistoryEntry, Result, SdkError};
use rtk_types::{Generation, MessageRef, Outcome, RequestId, WakeLevel};

pub struct MessageTrace {
    pub entry: HistoryEntry,
    pub generation: Generation,
    pub policy_generation: Generation,
    pub requested: WakeLevel,
    pub granted: WakeLevel,
}

impl Endpoint {
    /// The generation of this device's existing live claim. An API retry must reuse the
    /// claim instead of acquiring the same fencing generation a second time.
    pub async fn owned_claim_generation(
        &self,
        space: rtk_types::SpaceId,
        request: RequestId,
    ) -> Result<Option<Generation>> {
        self.run(move |ctx| {
            let held = crate::request::require(ctx.tx, space, request)?;
            match held.claim {
                None => Ok(None),
                Some(claim)
                    if claim.device == ctx.inner.device
                        && claim.principal == ctx.principal()?
                        && claim.at.saturating_add(crate::effect::CLAIM_LEASE) > ctx.now =>
                {
                    Ok(Some(claim.generation))
                }
                Some(_) => Err(Outcome::Fenced.into()),
            }
        })
        .await
    }
    /// A trace opens no body and never consumes view-once state. The current read right
    /// still applies, including to observations retained after a burn or removal.
    pub async fn message_trace(&self, reference: MessageRef) -> Result<MessageTrace> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, reference.space)?;
            if !record.policy.holds(ctx.principal()?, "read") {
                return Err(Outcome::NotVisible.into());
            }
            let held = crate::receive::message(ctx.tx, reference.space, reference.seq)?
                .filter(|held| held.reference() == reference)
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let trace = MessageTrace {
                generation: held.annotation.statement.generation,
                policy_generation: held.header.statement.policy_generation,
                requested: held.header.statement.wake_requested,
                granted: held.annotation.statement.wake_granted,
                entry: crate::receive::HistoryEntry::of(held),
            };
            Ok(trace)
        })
        .await
    }

    /// Resolve a request only among locally held, readable records. An ID reused in more
    /// than one space is ambiguous, so a diagnostic never silently selects one of them.
    pub async fn request_trace_message(&self, request: RequestId) -> Result<MessageRef> {
        self.run(move |ctx| {
            let mut found = None;
            for (_, held) in ctx
                .tx
                .scan::<crate::request::RequestRecord>(crate::store::kind::REQUEST, &[])?
            {
                if held.request_id() != request {
                    continue;
                }
                let record = crate::space::load(ctx.tx, held.space)?;
                if !record.policy.holds(ctx.principal()?, "read") {
                    continue;
                }
                if found.is_some() {
                    return Err(Outcome::TargetMismatch.into());
                }
                found = Some(held.message());
            }
            found.ok_or(SdkError::Outcome(Outcome::NotFound))
        })
        .await
    }
}
