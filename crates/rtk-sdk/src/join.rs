//! Request-to-join admission handoffs carried over an authenticated broker session.

use crate::endpoint::{Ctx, Endpoint, with_mls};
use crate::space::{Invitation, JoinDecision, JoinOffer, PendingAdmission, Welcome};
use crate::store::kind;
use crate::{Result, SdkError};
use rtk_crypto::StatementClass;
use rtk_mls::KeyPackage;
use rtk_proto::{DeviceCertificate, Signed, Statement};
use rtk_types::{DeviceId, Outcome, PrincipalId, RequestId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

/// A requester's signed, untrusted admission envelope.  The note is airlock data and is never
/// interpreted as an instruction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequestEnvelope {
    pub request: RequestId,
    pub space: SpaceId,
    pub requester: PrincipalId,
    pub device: DeviceId,
    #[serde(with = "serde_bytes")]
    pub key_package: Vec<u8>,
    pub certificate: Signed<DeviceCertificate>,
    pub note: String,
    pub expires: Timestamp,
}

impl Statement for JoinRequestEnvelope {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.sdk.join-request-envelope",
            rtk_crypto::KeyClass::Device,
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingJoinRequest {
    pub request: RequestId,
    pub space: SpaceId,
    pub requester: PrincipalId,
    pub device: DeviceId,
    #[serde(with = "serde_bytes")]
    pub key_package: Vec<u8>,
    pub certificate: Signed<DeviceCertificate>,
    pub note: String,
    pub expires: Timestamp,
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
        if note.len() > 4096 {
            return Err(Outcome::Malformed.into());
        }
        self.run_changed(move |ctx| {
            let identity = ctx.identity()?;
            let cert = identity.certificate.clone();
            let key_package = with_mls(ctx, |p, v| {
                let kp = KeyPackage::generate(
                    p,
                    ctx.inner.keys.mls(),
                    &cert.statement,
                    rtk_types::DurationMs::from_days(1),
                    v,
                )?;
                kp.encode().map_err(Into::into)
            })?;
            let envelope = JoinRequestEnvelope {
                request,
                space,
                requester: identity.certificate.statement.principal,
                device: identity.certificate.statement.device,
                key_package,
                certificate: cert,
                note,
                expires: ctx.now.saturating_add(rtk_types::DurationMs::from_days(14)),
            };
            Ok(rtk_codec::to_vec(&Signed::sign(
                envelope,
                ctx.inner.keys.signing(),
            )?)?)
        })
        .await
    }

    /// Store one broker-delivered request in the admission airlock.
    pub async fn receive_join_request(&self, bytes: Vec<u8>) -> Result<JoinRequestInfo> {
        self.run_changed(move |ctx| {
            let signed: Signed<JoinRequestEnvelope> = rtk_codec::from_slice(&bytes)?;
            let envelope = signed.statement.clone();
            if envelope.request == RequestId::from_bytes([0; 16])
                || envelope.note.len() > 4096
                || envelope.expires <= ctx.now
                || envelope.space == SpaceId::from_bytes([0; 16])
                || envelope.requester != envelope.certificate.statement.principal
                || envelope.device != envelope.certificate.statement.device
            {
                return Err(SdkError::Outcome(Outcome::NotAdmitted));
            }
            signed.verify(&envelope.certificate.statement.device_key)?;
            store_join_request(ctx, envelope.clone())?;
            Ok(JoinRequestInfo {
                request: envelope.request,
                space: envelope.space,
                requester: envelope.requester,
                note: envelope.note,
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

    /// Create the signed invitation that a controller sends back to the requester.
    pub async fn approve_join_request(&self, request: RequestId) -> Result<JoinHandoff> {
        self.run(move |ctx| {
            let pending: PendingJoinRequest = ctx
                .tx
                .get(kind::JOIN_REQUEST, request.as_bytes())?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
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

pub(crate) fn store_join_request(ctx: &mut Ctx<'_>, envelope: JoinRequestEnvelope) -> Result<()> {
    let record = crate::space::load(ctx.tx, envelope.space)?;
    if !record.policy.holds(ctx.principal()?, "admit")
        && !record.policy.holds(ctx.principal()?, "invite")
    {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    ctx.tx.put(
        kind::JOIN_REQUEST,
        envelope.request.as_bytes(),
        &PendingJoinRequest {
            request: envelope.request,
            space: envelope.space,
            requester: envelope.requester,
            device: envelope.device,
            key_package: envelope.key_package,
            certificate: envelope.certificate,
            note: envelope.note,
            expires: envelope.expires,
        },
    )
}
