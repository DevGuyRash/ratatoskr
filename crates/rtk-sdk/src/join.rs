//! Request-to-join admission handoffs carried over an authenticated broker session.

use crate::endpoint::{Ctx, Endpoint, with_mls};
use crate::space::{Invitation, JoinDecision, JoinOffer, PendingAdmission, Welcome};
use crate::store::kind;
use crate::{Result, SdkError};
use rtk_mls::KeyPackage;
use rtk_proto::Signed;
use rtk_types::{DeviceId, Outcome, PrincipalId, RequestId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

/// Requester-signed admission intent. It carries no note or private consent rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinIntent {
    pub request: RequestId,
    pub space: SpaceId,
    pub requester: PrincipalId,
    pub device: DeviceId,
    pub expires: Timestamp,
}
impl rtk_proto::Statement for JoinIntent {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new("ratatoskr.sdk.join-intent", rtk_crypto::KeyClass::Device)
    }
}
pub(crate) fn verify_intent(
    tx: &crate::store::Tx<'_>,
    now: Timestamp,
    trust: &crate::endpoint::TrustAnchors,
    intent: &Signed<JoinIntent>,
    space: SpaceId,
    requester: PrincipalId,
) -> Result<()> {
    let value = &intent.statement;
    if value.space != space || value.requester != requester || value.expires <= now {
        return Err(Outcome::NotAdmitted.into());
    }
    intent.verify(&crate::facts::device_key(
        tx,
        now,
        trust,
        requester,
        value.device,
    )?)?;
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PendingJoinRequest {
    pub request: RequestId,
    pub space: SpaceId,
    pub requester: PrincipalId,
    pub device: DeviceId,
    pub note: String,
    pub expires: Timestamp,
    pub intent: Signed<JoinIntent>,
}

pub(crate) fn pending_request(ctx: &Ctx<'_>, request: RequestId) -> Result<PendingJoinRequest> {
    let pending: PendingJoinRequest = ctx
        .tx
        .get(kind::JOIN_REQUEST, request.as_bytes())?
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    let record = crate::space::load(ctx.tx, pending.space)?;
    if !record.policy.holds(ctx.principal()?, "admit")
        && !record.policy.holds(ctx.principal()?, "invite")
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if pending.expires <= ctx.now {
        return Err(Outcome::NotAdmitted.into());
    }
    Ok(pending)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct SealedJoinRequest {
    pub request: RequestId,
    pub sealed: crate::EncryptedJoinRequest,
    pub intent: Signed<JoinIntent>,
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
                        ctx.inner.keys().mls(),
                        &certificate,
                        rtk_types::DurationMs::from_days(1),
                        validation,
                    )?;
                    Ok(key_package.reference())
                })?;
                let intent = Signed::sign(
                    JoinIntent {
                        request,
                        space,
                        requester: ctx.principal()?,
                        device: ctx.inner.device,
                        expires: ctx.now.saturating_add(ctx.operational()?.airlock_window),
                    },
                    ctx.inner.keys().signing(),
                )?;
                let sealed =
                    crate::admission_key::seal_join_request_ctx(ctx, key, key_package, note)?;
                Ok(SealedJoinRequest {
                    request,
                    sealed,
                    intent,
                })
            })
            .await?;
        Ok(rtk_codec::to_vec(&sealed)?)
    }

    /// Store one broker-delivered request in the admission airlock.
    pub async fn receive_join_request(&self, bytes: Vec<u8>) -> Result<JoinRequestInfo> {
        self.run_changed(move |ctx| {
            let request: SealedJoinRequest = rtk_codec::from_slice(&bytes)?;
            if request.request == RequestId::from_bytes([0; 16]) {
                return Err(SdkError::Outcome(Outcome::NotAdmitted));
            }
            let data = crate::admission_key::open_join_request_ctx(ctx, request.sealed)?;
            store_join_request(ctx, request.request, data.clone(), request.intent)?;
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
            let pending = pending_request(ctx, request)?;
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
            let invitation = crate::space::invite_requested(
                ctx,
                pending.space,
                pending.requester,
                pending.intent,
            )?;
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
    intent: Signed<JoinIntent>,
) -> Result<()> {
    verify_intent(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        &intent,
        data.space,
        data.requester,
    )?;
    if intent.statement.request != request
        || intent.statement.device != data.device
        || intent.statement.expires != data.expires
    {
        return Err(Outcome::NotAdmitted.into());
    }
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
            intent,
        },
    )
}

pub(crate) fn open_and_store_join_request(
    ctx: &mut Ctx<'_>,
    request: SealedJoinRequest,
) -> Result<()> {
    let data = crate::admission_key::open_join_request_ctx(ctx, request.sealed)?;
    store_join_request(ctx, request.request, data, request.intent)
}

pub(crate) fn receive_join_notice(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    requester: PrincipalId,
    request: RequestId,
    sealed: &[u8],
) -> Result<()> {
    // A member device restored from a snapshot asks its readmitter for a fresh leaf (§4.6).
    if crate::rejoin::receive_rejoin_notice(ctx, space, requester, request, sealed)? {
        return Ok(());
    }
    let record = crate::space::load(ctx.tx, space)?;
    let holder = record.policy.holds(ctx.principal()?, "invite")
        || record.policy.holds(ctx.principal()?, "admit");
    if !holder || requester == record.policy.creator {
        return Ok(());
    }
    // Rejected airlock items do not hold the ordered cursor. The shared notice handler
    // retains transient authority failures for retry when feeds or identity facts change.
    let sealed_request = rtk_codec::from_slice::<SealedJoinRequest>(sealed)
        .map_err(|_| SdkError::from(Outcome::Malformed))?;
    if sealed_request.request != request
        || sealed_request.sealed.key.space != space
        || sealed_request.sealed.requester != requester
    {
        return Err(Outcome::Malformed.into());
    }
    let facts = crate::facts::load(ctx.tx, requester)?.ok_or(Outcome::PolicyInputStale)?;
    if facts.entry(sealed_request.sealed.device).is_none() {
        return Err(Outcome::PolicyInputStale.into());
    }
    open_and_store_join_request(ctx, sealed_request)
}

impl crate::BrokerClient {
    /// Obtain and verify the public HPKE admission key from the target's signed space card.
    pub async fn space_join_key(
        &self,
        endpoint: &Endpoint,
        space: SpaceId,
    ) -> Result<crate::AdmissionPublicKey> {
        let accepted: rtk_broker::wire::Accepted = self
            .request(
                &rtk_broker::wire::JoinCardRead { space },
                std::time::Duration::from_secs(10),
            )
            .await?;
        let card: Signed<rtk_proto::Card> =
            rtk_codec::from_slice(&accepted.data.ok_or(SdkError::Outcome(Outcome::NotFound))?)?;
        endpoint
            .run(move |ctx| {
                let value = &card.statement;
                if value.subject != rtk_proto::CardSubject::Space(space)
                    || value.version == 0
                    || value.join_mode == Some(rtk_proto::JoinMode::InviteOnly)
                {
                    return Err(Outcome::NotAdmitted.into());
                }
                let facts = crate::facts::load(ctx.tx, value.owner)?
                    .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
                if !facts
                    .device_set_with_trust(ctx.now, &ctx.inner.trust)?
                    .active_device_keys()
                    .any(|key| card.verify(&key).is_ok())
                {
                    return Err(Outcome::SignatureInvalid.into());
                }
                Ok(crate::AdmissionPublicKey {
                    space,
                    generation: rtk_types::Generation(value.version),
                    public: value
                        .admission_key
                        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?,
                })
            })
            .await
    }
}

impl Endpoint {
    /// Build a signed space card with its current public admission key. The directory publisher
    /// submits this artifact through the ordinary sequenced listing path; no private key leaves.
    /// The card version is the admission-key generation used by a requester's HPKE envelope.
    pub async fn admission_card(
        &self,
        space: SpaceId,
        name: String,
        description: String,
    ) -> Result<Signed<rtk_proto::Card>> {
        let key = self.admission_public_key(space).await?;
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            if !record.policy.holds(ctx.principal()?, "invite")
                && !record.policy.holds(ctx.principal()?, "admit")
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if name.trim().is_empty() || name.len() > 256 || description.len() > 4096 {
                return Err(Outcome::Malformed.into());
            }
            Ok(Signed::sign(
                rtk_proto::Card {
                    subject: rtk_proto::CardSubject::Space(space),
                    version: key.generation.0,
                    name,
                    description,
                    capabilities: Vec::new(),
                    accepted_operations: Vec::new(),
                    join_mode: Some(rtk_proto::JoinMode::RequestToJoin),
                    admission_key: Some(key.public),
                    label: record.policy.label,
                    label_history: "admission key publication".into(),
                    owner: ctx.principal()?,
                    egress: Default::default(),
                    availability: None,
                    gateway: None,
                    handle: None,
                    issued_at: ctx.now,
                },
                ctx.inner.keys().signing(),
            )?)
        })
        .await
    }
}

/// The broker space policy this endpoint last saw, from the broker's authenticated notices.
pub(crate) const BROKER_POLICY: &str = "native-broker-policy";

/// Whether the card a requester would read differs from the one the current admission key needs
/// (§13.9): a Listed space lists a card carrying exactly the key every current holder shares, and
/// lists nothing while no such key exists.
pub(crate) fn card_stale(
    ctx: &mut Ctx<'_>,
    record: &crate::space::SpaceRecord,
    stored: Option<&rtk_broker::SpacePolicy>,
) -> Result<bool> {
    let listed = stored.is_some_and(|p| p.visibility == rtk_types::Discoverability::Listed);
    if record.policy.policy.discoverability != rtk_types::Discoverability::Listed {
        return Ok(listed);
    }
    let Some(key) = crate::admission_key::current_key(ctx, record.space)? else {
        return Ok(listed);
    };
    Ok(!stored
        .and_then(|policy| policy.card.as_ref())
        .is_some_and(|card| card_current(card, record, &key)))
}

/// Whether `principal` may list the space's card: the broker's `list` right, which the broker
/// checks for every listing step (§13.9).
pub(crate) fn may_list(stored: Option<&rtk_broker::SpacePolicy>, principal: PrincipalId) -> bool {
    stored.is_some_and(|policy| {
        rtk_broker::policy::holds(
            &policy.rights_of(principal),
            rtk_broker::policy::rights::LIST,
        )
    })
}

fn card_current(
    card: &Signed<rtk_proto::Card>,
    record: &crate::space::SpaceRecord,
    key: &crate::AdmissionPublicKey,
) -> bool {
    let card = &card.statement;
    card.subject == rtk_proto::CardSubject::Space(record.space)
        && card.admission_key == Some(key.public)
        && card.version == key.generation.0
        && card.name == record.policy.name
        && card.join_mode == Some(record.policy.policy.join_mode)
}

/// Set the listing fields of the broker policy this endpoint publishes for `record` (§13.1,
/// §13.9). The sealed discoverability is published as is, except that a Listed space stays
/// Unlisted at the broker until its card can carry the admission key every current holder shares;
/// the current card is reused, or a holder of `list` signs one for the current key.
pub(crate) fn apply_listing(
    ctx: &mut Ctx<'_>,
    record: &crate::space::SpaceRecord,
    stored: Option<&rtk_broker::SpacePolicy>,
    policy: &mut rtk_broker::SpacePolicy,
) -> Result<()> {
    policy.join_mode = record.policy.policy.join_mode;
    policy.card = None;
    if record.policy.policy.discoverability != rtk_types::Discoverability::Listed {
        return Ok(());
    }
    policy.visibility = rtk_types::Discoverability::Unlisted;
    let Some(key) = crate::admission_key::current_key(ctx, record.space)? else {
        return Ok(());
    };
    if let Some(card) = stored
        .and_then(|policy| policy.card.as_ref())
        .filter(|card| card_current(card, record, &key))
    {
        policy.card = Some(card.clone());
    } else if may_list(stored, ctx.principal()?) {
        let description = stored
            .and_then(|policy| policy.card.as_ref())
            .map(|card| card.statement.description.clone())
            .unwrap_or_default();
        policy.card = Some(Signed::sign(
            rtk_proto::Card {
                subject: rtk_proto::CardSubject::Space(record.space),
                version: key.generation.0,
                name: record.policy.name.clone(),
                description,
                capabilities: Vec::new(),
                accepted_operations: Vec::new(),
                join_mode: Some(record.policy.policy.join_mode),
                admission_key: Some(key.public),
                label: record.policy.label,
                label_history: "admission key publication".into(),
                owner: ctx.principal()?,
                egress: Default::default(),
                availability: None,
                gateway: None,
                handle: None,
                issued_at: ctx.now,
            },
            ctx.inner.keys().signing(),
        )?);
    }
    if policy.card.is_some() {
        policy.visibility = rtk_types::Discoverability::Listed;
    }
    Ok(())
}

impl Endpoint {
    /// Publish a prepared admission card through the broker's sequenced listing operation.
    pub async fn publish_admission_card(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
        name: String,
        description: String,
    ) -> Result<()> {
        let card = self.admission_card(space, name, description).await?;
        let change = self
            .run(move |ctx| {
                let record = crate::space::load(ctx.tx, space)?;
                let mut policy = ctx
                    .tx
                    .get::<rtk_broker::SpacePolicy>("native-broker-policy", space.as_bytes())?
                    .unwrap_or(crate::local_broker::initial_policy(&record)?);
                policy.generation = rtk_types::Generation(
                    policy
                        .generation
                        .0
                        .checked_add(1)
                        .ok_or(SdkError::Outcome(Outcome::Malformed))?,
                );
                policy.visibility = rtk_types::Discoverability::Listed;
                policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
                policy.card = Some(card);
                Ok(rtk_broker::wire::PolicyChange { space, policy })
            })
            .await?;
        let _: rtk_broker::wire::AuthorityAck = client
            .request(&change, std::time::Duration::from_secs(10))
            .await?;
        self.run_changed(move |ctx| {
            ctx.tx
                .put("native-broker-policy", space.as_bytes(), &change.policy)
        })
        .await
    }
}
