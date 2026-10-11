//! Request-to-join admission handoffs carried over an authenticated broker session.

use crate::endpoint::{Ctx, Endpoint, with_mls};
use crate::space::{Invitation, JoinDecision, JoinOffer, PendingAdmission, Welcome};
use crate::store::kind;
use crate::{Result, SdkError};
use rtk_mls::KeyPackage;
use rtk_proto::Signed;
use rtk_types::{DeviceId, Outcome, PrincipalId, RequestId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingJoinRequest {
    pub request: RequestId,
    pub space: SpaceId,
    pub requester: PrincipalId,
    pub device: DeviceId,
    pub note: String,
    pub expires: Timestamp,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct SealedJoinRequest {
    pub request: RequestId,
    pub sealed: crate::EncryptedJoinRequest,
}

/// Public metadata exposed to the admission controller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinRequestInfo {
    pub request: RequestId,
    pub space: SpaceId,
    pub requester: PrincipalId,
    pub note: String,
    pub proposal: Option<rtk_types::ProposalId>,
}

/// A broker handoff response.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum JoinHandoff {
    Invitation(Signed<Invitation>),
    Offer(JoinOffer),
    Welcome(Welcome),
    Declined,
}

impl Endpoint {
    /// Prepare the requester's fresh KeyPackage and signed airlock envelope.
    pub async fn prepare_join_request(
        &self,
        space: SpaceId,
        request: RequestId,
        note: String,
    ) -> Result<Vec<u8>> {
        let key = self.admission_public_key(space).await?;
        self.prepare_join_request_with_key(space, request, key, note)
            .await
    }

    /// Prepare a request with the public admission key obtained from a listed space card. A
    /// requester is not a member and therefore cannot read the endpoint-local admission-key
    /// distribution; the card is the public input to this operation.
    pub async fn prepare_join_request_with_key(
        &self,
        space: SpaceId,
        request: RequestId,
        key: crate::admission_key::AdmissionPublicKey,
        note: String,
    ) -> Result<Vec<u8>> {
        if note.len() > 4096 {
            return Err(Outcome::Malformed.into());
        }
        if key.space != space {
            return Err(Outcome::PolicyInputStale.into());
        }
        let sealed = self
            .run_changed(move |ctx| {
                let identity = ctx.identity()?;
                let certificate = identity.certificate.statement.clone();
                let key_package = with_mls(ctx, |provider, validation| {
                    let key_package = KeyPackage::generate(
                        provider,
                        ctx.inner.keys.mls(),
                        &certificate,
                        rtk_types::DurationMs::from_days(1),
                        validation,
                    )?;
                    Ok(key_package.reference())
                })?;
                crate::admission_key::seal_join_request_ctx(ctx, key, key_package, note)
            })
            .await?;
        Ok(rtk_codec::to_vec(&SealedJoinRequest { request, sealed })?)
    }

    /// Store one broker-delivered request in the admission airlock.
    pub async fn receive_join_request(&self, bytes: Vec<u8>) -> Result<JoinRequestInfo> {
        self.run_changed(move |ctx| {
            let request: SealedJoinRequest = rtk_codec::from_slice(&bytes)?;
            if request.request == RequestId::from_bytes([0; 16]) {
                return Err(SdkError::Outcome(Outcome::NotAdmitted));
            }
            let data = crate::admission_key::open_join_request_ctx(ctx, request.sealed)?;
            store_join_request(ctx, request.request, data.clone())?;
            Ok(JoinRequestInfo {
                request: request.request,
                space: data.space,
                requester: data.requester,
                note: data.note,
                proposal: None,
            })
        })
        .await
    }

    /// Read pending requests for an admission controller.
    pub async fn join_requests(&self, space: SpaceId) -> Result<Vec<JoinRequestInfo>> {
        self.run(move |ctx| {
            let mut requests = Vec::new();
            for (_key, pending) in ctx.tx.scan::<PendingJoinRequest>(kind::JOIN_REQUEST, &[])? {
                if pending.space == space && pending.expires > ctx.now {
                    requests.push(JoinRequestInfo {
                        request: pending.request,
                        space: pending.space,
                        requester: pending.requester,
                        note: pending.note,
                        proposal: None,
                    });
                }
            }
            requests.sort_by_key(|request| request.request);
            Ok(requests)
        })
        .await
    }

    /// Read one pending request by its stable surface identity.
    pub async fn join_request_info(&self, request: RequestId) -> Result<JoinRequestInfo> {
        self.run(move |ctx| {
            let pending: PendingJoinRequest = ctx
                .tx
                .get(kind::JOIN_REQUEST, request.as_bytes())?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if pending.expires <= ctx.now {
                return Err(SdkError::Outcome(Outcome::NotAdmitted));
            }
            if !crate::space::load(ctx.tx, pending.space)?
                .policy
                .holds(ctx.principal()?, "admit")
                && !crate::space::load(ctx.tx, pending.space)?
                    .policy
                    .holds(ctx.principal()?, "invite")
            {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            Ok(JoinRequestInfo {
                request: pending.request,
                space: pending.space,
                requester: pending.requester,
                note: pending.note,
                proposal: None,
            })
        })
        .await
    }

    /// Remove a request after the broker has durably accepted its decision. Until this point the
    /// airlock entry remains retryable across a daemon restart.
    pub async fn finish_join_request(&self, request: RequestId) -> Result<()> {
        self.run_changed(move |ctx| ctx.tx.delete(kind::JOIN_REQUEST, request.as_bytes()))
            .await
    }

    /// Create the signed invitation that a controller sends back to the requester.
    pub async fn approve_join_request(&self, request: RequestId) -> Result<JoinHandoff> {
        self.run(move |ctx| {
            let pending: PendingJoinRequest = ctx
                .tx
                .get(kind::JOIN_REQUEST, request.as_bytes())?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let record = crate::space::load(ctx.tx, pending.space)?;
            if !record.policy.holds(ctx.principal()?, "admit")
                && !record.policy.holds(ctx.principal()?, "invite")
            {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            if pending.expires <= ctx.now {
                return Err(SdkError::Outcome(Outcome::NotAdmitted));
            }
            let invitation = crate::space::invite(ctx, pending.space, pending.requester)?;
            Ok(JoinHandoff::Invitation(invitation))
        })
        .await
    }

    /// Turn an invitation handoff into the requester's join offer.
    pub async fn answer_join_invitation(
        &self,
        invitation: Signed<Invitation>,
    ) -> Result<JoinHandoff> {
        match self.consider_invitation(invitation).await? {
            JoinDecision::Offer(offer) => Ok(JoinHandoff::Offer(*offer)),
            JoinDecision::Held { .. } => Err(SdkError::Outcome(Outcome::CeremonyRequired)),
            JoinDecision::Declined => Ok(JoinHandoff::Declined),
        }
    }

    /// Admit a requester's offer through the ordinary six-check SDK path.
    pub async fn admit_join_offer(&self, offer: JoinOffer) -> Result<PendingAdmission> {
        self.admit(offer).await
    }

    /// Complete the requester's side of a broker-delivered Welcome.
    pub async fn accept_join_welcome(&self, welcome: Welcome) -> Result<SpaceId> {
        self.accept_welcome(welcome).await
    }
}

pub(crate) fn store_join_request(
    ctx: &mut Ctx<'_>,
    request: RequestId,
    data: crate::JoinRequestData,
) -> Result<()> {
    let record = crate::space::load(ctx.tx, data.space)?;
    if !record.policy.holds(ctx.principal()?, "admit")
        && !record.policy.holds(ctx.principal()?, "invite")
    {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    ctx.tx.put(
        kind::JOIN_REQUEST,
        request.as_bytes(),
        &PendingJoinRequest {
            request,
            space: data.space,
            requester: data.requester,
            device: data.device,
            note: data.note,
            expires: data.expires,
        },
    )
}

pub(crate) fn open_and_store_join_request(
    ctx: &mut Ctx<'_>,
    request: SealedJoinRequest,
) -> Result<()> {
    let data = crate::admission_key::open_join_request_ctx(ctx, request.sealed)?;
    store_join_request(ctx, request.request, data)
}
