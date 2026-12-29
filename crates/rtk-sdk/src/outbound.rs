//! Stable outbound identities (§10.6) carried inside the sender-signed request arguments.
use crate::{Result, SdkError};
use rtk_types::{EffectId, Generation, MessageRef, Outcome, RegistrationId, RequestId, SpaceId};
use serde::{Deserialize, Serialize};

const PREFIX: &[u8] = b"\0ratatoskr.outbound/1\0";
const IDENTITY: &str = "outbound-identity";

/// Names one bridge/webhook post or notify digest across attempts, claims and redrives.
/// `generation` is the platform configuration generation, never the executor's claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundEvent {
    pub registration: RegistrationId,
    pub message: MessageRef,
    pub generation: Generation,
}
impl OutboundEvent {
    /// Decode the bounded envelope after the endpoint has authenticated the request.
    pub fn decode_arguments(bytes: &[u8]) -> Result<(Self, zeroize::Zeroizing<Vec<u8>>)> {
        if bytes.len() > rtk_proto::MAX_FRAME_LEN / 2 {
            return Err(Outcome::Malformed.into());
        }
        let bytes = bytes
            .strip_prefix(PREFIX)
            .ok_or(SdkError::Outcome(Outcome::Malformed))?;
        let (event, payload): (Self, serde_bytes::ByteBuf) = rtk_codec::from_slice(bytes)?;
        Ok((event, zeroize::Zeroizing::new(payload.into_vec())))
    }
    /// Pass these bytes as `RequestSpec.args`. The complete envelope remains the arguments
    /// the external system receives and the attempt commitment authenticates.
    pub fn arguments(&self, payload: &[u8]) -> Result<Vec<u8>> {
        let mut bytes = PREFIX.to_vec();
        bytes.extend(rtk_codec::to_vec(&(
            self,
            serde_bytes::Bytes::new(payload),
        ))?);
        if bytes.len() > rtk_proto::MAX_FRAME_LEN / 2 {
            return Err(Outcome::Overloaded.into());
        }
        Ok(bytes)
    }
    pub fn effect_id(&self, request: RequestId) -> Result<EffectId> {
        Ok(rtk_delivery::outbound_event_id(
            self.registration,
            self.message,
            request,
            self.generation,
        )?)
    }
}

impl crate::Endpoint {
    /// Author, accept and claim the request of one outbound effect in `carrier`, a space this
    /// endpoint created, under this endpoint's own authority (PRD §10.6). The operation's right is
    /// added to the carrier's broker owner role first, so no other member's space carries a
    /// request this executor could not authorize. The request is addressed to `executor`.
    #[allow(clippy::too_many_arguments)]
    pub async fn submit_outbound(
        &self,
        client: &crate::BrokerClient,
        carrier: SpaceId,
        executor: rtk_types::PrincipalId,
        op: String,
        args: Vec<u8>,
        request: RequestId,
        now: rtk_types::Timestamp,
    ) -> Result<()> {
        const WAIT: std::time::Duration = std::time::Duration::from_secs(30);
        let right =
            rtk_policy::Right::new(&op).map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
        self.authorize_outbound_ops(client, carrier, vec![right.clone()])
            .await?;
        let info = self.space_info(carrier).await?;
        let capability = self
            .grant_capability(
                carrier,
                self.device_key(),
                [right].into(),
                rtk_types::DurationMs::from_mins(30),
            )
            .await?;
        let (outbox, request) = self
            .request_with_id(
                crate::RequestSpec {
                    space: carrier,
                    thread: info.main_thread,
                    op,
                    args,
                    capability,
                    deadline: now.saturating_add(rtk_types::DurationMs::from_hours(1)),
                    parent: None,
                    audience: rtk_proto::Audience::Principals([executor].into()),
                    wake: rtk_types::WakeLevel::None,
                    wake_targets: Default::default(),
                },
                request,
            )
            .await?;
        rtk_env::failpoint!("outbound.queued")?;
        client.wait_accepted(outbox, WAIT).await?;
        rtk_env::failpoint!("outbound.accepted")?;
        crate::EffectRunner::new(self.clone())
            .claim(client, carrier, request, rtk_types::Generation(1))
            .await
    }
}

pub(crate) fn record(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    request: RequestId,
    args: &[u8],
) -> Result<()> {
    if let Some(bytes) = args.strip_prefix(PREFIX) {
        let (event, _): (OutboundEvent, serde_bytes::ByteBuf) = rtk_codec::from_slice(bytes)?;
        if event.message.space != space {
            return Err(Outcome::TargetMismatch.into());
        }
        tx.put(IDENTITY, &crate::request::key(space, request), &event)?;
    }
    Ok(())
}

pub(crate) fn registration(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<Option<RegistrationId>> {
    Ok(tx
        .get::<OutboundEvent>(IDENTITY, &crate::request::key(space, request))?
        .map(|event| event.registration))
}

pub(crate) fn effect_id(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<EffectId> {
    match tx.get::<OutboundEvent>(IDENTITY, &crate::request::key(space, request))? {
        Some(event) if event.message.space == space => event.effect_id(request),
        Some(_) => Err(SdkError::Outcome(Outcome::TargetMismatch)),
        None => Ok(rtk_crypto::effect_id(&space, &request, b"")),
    }
}
