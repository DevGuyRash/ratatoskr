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
    /// Verify listings against authenticated owner/device state before exposing any card.
    /// Unresolved owners require an authenticated KT/device-set lookup by the transport.
    pub async fn verify_directory_cards(
        &self,
        cards: Vec<rtk_proto::Signed<rtk_proto::Card>>,
    ) -> Result<Vec<rtk_proto::Card>> {
        self.run(move |ctx| {
            let mut verified = Vec::new();
            for card in cards {
                let value = &card.statement;
                if value.version == 0 || value.issued_at > ctx.now {
                    continue;
                }
                match value.subject {
                    rtk_proto::CardSubject::Principal(principal) if principal != value.owner => {
                        continue;
                    }
                    rtk_proto::CardSubject::Space(space) => {
                        let Ok(record) = crate::space::load(ctx.tx, space) else {
                            return Err(Outcome::TargetUnavailable.into());
                        };
                        if record.policy.creator != value.owner
                            || record.policy.policy.discoverability
                                != rtk_types::Discoverability::Listed
                        {
                            continue;
                        }
                    }
                    _ => {}
                }
                let owner = crate::facts::load(ctx.tx, value.owner)?
                    .ok_or(SdkError::Outcome(Outcome::TargetUnavailable))?;
                if owner.credential.statement.expiry <= ctx.now {
                    continue;
                }
                let devices = owner.device_set(ctx.now)?;
                let mut valid = false;
                for entry in &owner.chain {
                    let certificate = &entry.certificate.statement;
                    if certificate.issued_at <= value.issued_at
                        && devices
                            .device(certificate.device)
                            .is_some_and(|device| device.is_active())
                        && card.verify(&certificate.device_key).is_ok()
                    {
                        valid = true;
                        break;
                    }
                }
                if !valid {
                    continue;
                }
                let key = rtk_codec::to_vec(&value.subject)?;
                let digest = rtk_crypto::sha256(&rtk_codec::to_vec(value)?);
                if let Some((version, old)) = ctx
                    .tx
                    .get::<(u64, [u8; 32])>("directory-card-version", &key)?
                    && (value.version < version || (value.version == version && old != digest))
                {
                    continue;
                }
                ctx.tx
                    .put("directory-card-version", &key, &(value.version, digest))?;
                verified.push(card.statement);
            }
            Ok(verified)
        })
        .await
    }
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
