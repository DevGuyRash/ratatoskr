//! Request-to-join admission handoffs carried over an authenticated broker session.

use crate::ceremony::{AdmissionApproval, TypedDecision};
use crate::endpoint::{Ctx, Endpoint, with_mls};
use crate::join_flow::Decision;
use crate::space::{Invitation, JoinDecision, JoinOffer, PendingAdmission, Welcome};
use crate::store::kind;
use crate::{Result, SdkError};
use rtk_links::admission::AdmissionContext;
use rtk_mls::KeyPackage;
use rtk_proto::Signed;
use rtk_types::{
    DeviceId, Discoverability, Outcome, PrincipalId, ProposalId, RequestId, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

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
    let keys = crate::facts::device_keys_at(tx, now, trust, requester, value.device)?;
    crate::facts::verify_with_one(intent, &keys)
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
    /// The KeyPackage the requester asks to be added with, which the short code covers.
    pub key_package: rtk_proto::KeyPackageRef,
    pub client_class: rtk_types::ClientClass,
    /// What the requester's device declares about where it sends what it reads.
    pub egress: Option<Signed<rtk_labels::inventory::EgressDeclaration>>,
    /// What the requester signed, for a holder that could not read it when it came.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed: Option<Signed<crate::JoinRequestData>>,
}

/// A request that came while this device could not read it: only a holder of the key can.
const UNREAD: &str = "join-request-unread";
#[derive(Serialize, Deserialize)]
struct Unread {
    device: DeviceId,
    principal: PrincipalId,
    expires: Timestamp,
}
/// Remember that such a request came. The broker holds a space to a limited number of them.
fn note_unread(ctx: &Ctx<'_>, sealed: &SealedJoinRequest) -> Result<()> {
    let intent = &sealed.intent.statement;
    let space = sealed.sealed.key.space;
    for (key, unread) in ctx.tx.scan::<Unread>(UNREAD, space.as_bytes())? {
        if unread.expires <= ctx.now {
            ctx.tx.delete(UNREAD, &key)?;
        }
    }
    let expires = intent
        .expires
        .min(crate::admission_key::request_expiry(ctx)?);
    ctx.tx.put(
        UNREAD,
        &request_key(space, sealed.request),
        &Unread {
            device: sealed.sealed.device,
            principal: sealed.sealed.requester,
            expires,
        },
    )
}
/// Whether a request into `space` may wait that this device cannot read.
pub(crate) fn unread_in(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    let unread = ctx.tx.scan::<Unread>(UNREAD, space.as_bytes())?;
    Ok(unread.iter().any(|(_, unread)| unread.expires > ctx.now))
}
/// `request`, or every request into `space`, needs nobody to read it for this device any more.
pub(crate) fn forget_unread(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: Option<RequestId>,
) -> Result<()> {
    if let Some(request) = request {
        return ctx.tx.delete(UNREAD, &request_key(space, request));
    }
    for (key, _) in ctx.tx.scan::<Unread>(UNREAD, space.as_bytes())? {
        ctx.tx.delete(UNREAD, &key)?;
    }
    Ok(())
}
/// The same for whatever `member` asked, once it is in.
pub(crate) fn forget_unread_of(
    ctx: &Ctx<'_>,
    space: SpaceId,
    member: &rtk_proto::DeviceCertificate,
) -> Result<()> {
    for (key, unread) in ctx.tx.scan::<Unread>(UNREAD, space.as_bytes())? {
        if (unread.principal, unread.device) == (member.principal, member.device) {
            ctx.tx.delete(UNREAD, &key)?;
        }
    }
    Ok(())
}
/// The requests into `space` that this device can read and nobody decided, as far as it knows.
pub(crate) fn undecided(ctx: &Ctx<'_>, space: SpaceId) -> Result<Vec<PendingJoinRequest>> {
    let mut open = Vec::new();
    for (_, asked) in ctx
        .tx
        .scan::<PendingJoinRequest>(kind::JOIN_REQUEST, space.as_bytes())?
    {
        if asked.expires > ctx.now
            && crate::join_flow::decision(ctx, space, asked.request)? == Decision::None
        {
            open.push(asked);
        }
    }
    Ok(open)
}
/// What an approver is told about the requests that it cannot read (§13.9), instead of nothing.
fn unread_notice(ctx: &mut Ctx<'_>, only: Option<SpaceId>) -> Result<Option<String>> {
    let mut waiting = BTreeMap::<SpaceId, usize>::new();
    for (key, unread) in ctx.tx.scan::<Unread>(UNREAD, &[])? {
        let Some(space) = key.get(..16).and_then(|id| id.try_into().ok()) else {
            continue;
        };
        let space = SpaceId::from_bytes(space);
        if unread.expires > ctx.now && only.is_none_or(|only| only == space) {
            *waiting.entry(space).or_default() += 1;
        }
    }
    let me = ctx.principal()?;
    let mut notices = Vec::new();
    for (space, count) in waiting {
        let Some(record) = crate::space::find(ctx.tx, space)? else {
            continue;
        };
        if !record.is_operational() || !may_decide(ctx, &record)? {
            continue;
        }
        let (readers, _) = crate::admission_key::readers(ctx, space)?;
        let mut earlier = BTreeSet::new();
        for member in crate::space::roster(ctx, space)? {
            if member.principal != me
                && readers.contains(&crate::chain::slot_of(ctx.tx, space, &member)?)
            {
                earlier.insert(member.principal);
            }
        }
        let mut names = Vec::new();
        for principal in earlier {
            names.push(crate::who::Who::of(ctx, principal)?.to_string());
        }
        let who = if names.is_empty() {
            "whoever could decide before you".to_owned()
        } else {
            names.join("; ")
        };
        notices.push(format!(
            "Join requests into {space} that came before you could read them, and may still wait: {count}. Who can decide them, and hands them on to you once online: {who}."
        ));
    }
    Ok((!notices.is_empty()).then(|| notices.join(" ")))
}

/// The KeyPackage a pending request of this device named: approval adds exactly that one.
const REQUESTED_PACKAGE: &str = "join-request-package";
/// A pending request of this device, as it was sent.
const OWN_REQUEST: &str = "join-request-own";
pub(crate) fn requested_package(
    ctx: &Ctx<'_>,
    request: RequestId,
) -> Result<Option<(Vec<u8>, rtk_proto::KeyPackageRef)>> {
    ctx.tx.get(REQUESTED_PACKAGE, request.as_bytes())
}

pub(crate) fn forget_own(ctx: &Ctx<'_>, request: RequestId) -> Result<()> {
    if let Some((_, package)) = requested_package(ctx, request)? {
        crate::join_packages::end(ctx, package)?;
    }
    ctx.tx.delete(OWN_REQUEST, request.as_bytes())?;
    ctx.tx.delete(REQUESTED_PACKAGE, request.as_bytes())
}

/// Where a request waits. Its requester chose the ID, and everybody in the space sees it, so the
/// same one can name somebody else's request into another space.
pub(crate) fn request_key(space: SpaceId, request: RequestId) -> Vec<u8> {
    [space.as_bytes().as_slice(), request.as_bytes()].concat()
}
/// The stored request `request` names, in `space` if that is given. An ID that names several is
/// not guessed at.
pub(crate) fn find(
    ctx: &Ctx<'_>,
    space: Option<SpaceId>,
    request: RequestId,
) -> Result<Option<PendingJoinRequest>> {
    if let Some(space) = space {
        return ctx.tx.get(kind::JOIN_REQUEST, &request_key(space, request));
    }
    let mut named = ctx
        .tx
        .scan::<PendingJoinRequest>(kind::JOIN_REQUEST, &[])?
        .into_iter()
        .map(|(_, asked)| asked)
        .filter(|asked| asked.request == request);
    let found = named.next();
    if named.next().is_some() {
        return Err(Outcome::CasConflict.into());
    }
    Ok(found)
}

/// The ceremony in which this device compares a code with a requester (§13.9 step 4), by space and
/// request.
const COMPARISON: &str = "join-request-comparison";
#[derive(Clone, Serialize, Deserialize)]
struct Comparison {
    proposal: ProposalId,
    /// Its confirmation, once the human said that the codes are the same.
    approval: Option<AdmissionApproval>,
}
fn comparison(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<Option<Comparison>> {
    ctx.tx.get(COMPARISON, &request_key(space, request))
}

/// What the code of a request covers. Every member builds it from the Add and finds the same.
pub(crate) fn comparison_context(
    intent: &JoinIntent,
    key: &rtk_crypto::VerifyingKey,
    key_package: rtk_proto::KeyPackageRef,
) -> AdmissionContext {
    AdmissionContext::Request {
        request: intent.request,
        space: intent.space,
        requester: intent.requester,
        key: key.to_bytes(),
        key_package,
    }
}
fn context_of(ctx: &Ctx<'_>, asked: &PendingJoinRequest) -> Result<AdmissionContext> {
    let key = crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        asked.requester,
        asked.device,
    )?;
    Ok(comparison_context(
        &asked.intent.statement,
        &key,
        asked.key_package,
    ))
}

/// Ask this device's human to compare codes with whoever sent `asked`, unless that is done. The
/// ceremony that waits stays as it was shown, unless the requester's device has another key since:
/// then the codes differ, and what was asked or answered before says nothing.
pub(crate) fn require_comparison(
    ctx: &Ctx<'_>,
    asked: &PendingJoinRequest,
) -> Result<Option<ProposalId>> {
    let decision = TypedDecision::Admission(context_of(ctx, asked)?);
    let proposal = crate::ceremony::proposal(ctx.principal()?, &decision, ctx.now, asked.expires)?;
    if let Some(held) = comparison(ctx, asked.space, asked.request)? {
        if held.proposal == proposal.id && held.approval.is_some() {
            return Ok(None);
        }
        if held.proposal == proposal.id && crate::link_join::answerable(ctx, held.proposal)? {
            return Ok(Some(held.proposal));
        }
        forget_comparison(ctx, asked.space, asked.request)?;
    }
    crate::ceremony::keep(ctx.tx, &proposal)?;
    ctx.tx.put(
        COMPARISON,
        &request_key(asked.space, asked.request),
        &Comparison {
            proposal: proposal.id,
            approval: None,
        },
    )?;
    Ok(Some(proposal.id))
}

/// Keep the human's word that the codes of `asked` are the same.
pub(crate) fn compared(
    ctx: &Ctx<'_>,
    asked: &PendingJoinRequest,
    approval: AdmissionApproval,
) -> Result<()> {
    let id = approval.proposal.id;
    if comparison(ctx, asked.space, asked.request)?.is_none_or(|held| held.proposal != id) {
        return Err(Outcome::NotFound.into());
    }
    ctx.tx.delete(kind::PROPOSAL, id.as_bytes())?;
    ctx.tx.put(
        COMPARISON,
        &request_key(asked.space, asked.request),
        &Comparison {
            proposal: id,
            approval: Some(approval),
        },
    )
}

/// The proof that this device's human compared codes with whoever sent `request`, checked as the
/// members will check it.
pub(crate) fn comparison_proof(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<AdmissionApproval> {
    let asked = pending_request(ctx, Some(space), request)?;
    let approval = comparison(ctx, space, request)?
        .and_then(|held| held.approval)
        .ok_or(SdkError::Outcome(Outcome::CeremonyRequired))?;
    let devices = crate::facts::load(ctx.tx, ctx.principal()?)?
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?
        .device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
    approval.verify(ctx, &devices, &context_of(ctx, &asked)?, ctx.now)?;
    Ok(approval)
}

pub(crate) fn forget_comparison(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<()> {
    if let Some(held) = comparison(ctx, space, request)? {
        ctx.tx.delete(kind::PROPOSAL, held.proposal.as_bytes())?;
    }
    ctx.tx.delete(COMPARISON, &request_key(space, request))
}

pub(crate) fn visible_redemption(
    ctx: &Ctx<'_>,
    d: &rtk_links::machine::Declaration,
    only: Option<SpaceId>,
) -> Result<bool> {
    Ok(only.is_none_or(|s| s == d.space)
        && d.device == ctx.inner.device
        && !crate::links::has_ended(ctx, d.link)?
        && crate::space::find(ctx.tx, d.space)?
            .is_some_and(|r| r.is_operational() && r.policy.stands(d, ctx.now)))
}

fn may_decide(ctx: &Ctx<'_>, record: &crate::space::SpaceRecord) -> Result<bool> {
    let me = ctx.principal()?;
    Ok(record.policy.holds_at(me, "admit", ctx.now)
        || record.policy.holds_at(me, "invite", ctx.now))
}

pub(crate) fn pending_request(
    ctx: &Ctx<'_>,
    space: Option<SpaceId>,
    request: RequestId,
) -> Result<PendingJoinRequest> {
    let pending = find(ctx, space, request)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
    let record = crate::space::load(ctx.tx, pending.space)?;
    if !may_decide(ctx, &record)? {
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
impl SealedJoinRequest {
    /// Whether this device sent it.
    pub fn is_own(&self, ctx: &Ctx<'_>) -> Result<bool> {
        Ok((self.sealed.requester, self.sealed.device) == (ctx.principal()?, ctx.inner.device))
    }
}

/// A pending request as those who decide it see it. Everything the requester wrote is untrusted
/// text and never an instruction (§13.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinRequestInfo {
    pub request: RequestId,
    pub space: SpaceId,
    pub requester: PrincipalId,
    /// Who that is, for the person who decides.
    pub who: crate::Who,
    /// The org that vouches for the requester.
    pub org: rtk_types::OrgId,
    pub device: DeviceId,
    pub client_class: rtk_types::ClientClass,
    /// What the requester is, and who holds the device's keys.
    pub kind: rtk_proto::PrincipalKind,
    pub key_custody: rtk_types::KeyCustody,
    /// A request from outside the group is external data even with a verified device.
    pub trust_floor: rtk_proto::TrustFloor,
    pub note: String,
    pub expires: Timestamp,
    /// Where the device declares it sends what it reads, and whether the host operates it as far
    /// as this endpoint knows (§3.4 path 4).
    pub destinations: Vec<(rtk_labels::inventory::Destination, bool)>,
    /// Somebody approved it, and nobody came in by it yet. A decline takes that back until
    /// the requester's answer is being carried out.
    pub approved: bool,
    /// Whose device approved it, this one or another. That device takes it back at once; its owner's
    /// other devices and a holder of `space:admin` do so through the space.
    pub approved_by: Option<(PrincipalId, DeviceId)>,
    /// What both sides compare over a channel the host does not control, where the space is
    /// host-confidential (§13.9 step 4). The requester sees the same one. `None` while this
    /// endpoint does not vouch for the requester's device key.
    pub code: Option<String>,
    /// The ceremony in which the approver confirms that, while it waits.
    pub proposal: Option<ProposalId>,
}
fn info(ctx: &Ctx<'_>, pending: PendingJoinRequest) -> Result<JoinRequestInfo> {
    let facts = crate::facts::load(ctx.tx, pending.requester)?
        .ok_or_else(|| crate::store::missing("join requester's facts"))?;
    let device = facts
        .entry(pending.device)
        .ok_or_else(|| crate::store::missing("join requester's device"))?;
    let credential = &facts.credential.statement;
    let code = crate::receive::verdict(context_of(ctx, &pending))?
        .ok()
        .map(|context| rtk_links::admission::comparison_code(&context))
        .transpose()
        .map_err(crate::links::mapped)?;
    let approved_by = match crate::join_flow::decision(ctx, pending.space, pending.request)? {
        Decision::Approved | Decision::Admitting => Some((ctx.principal()?, ctx.inner.device)),
        Decision::Elsewhere(principal, device) => Some((principal, device)),
        Decision::None | Decision::Final => None,
    };
    // The requester does not know yet who the host of the space is.
    let host = match crate::space::find(ctx.tx, pending.space)? {
        Some(record) => crate::label_state::host_parties(ctx, pending.space, &record.policy)?,
        None => Default::default(),
    };
    Ok(JoinRequestInfo {
        who: crate::Who::of(ctx, pending.requester)?,
        org: credential.org,
        kind: credential.kind,
        key_custody: device.certificate.statement.key_custody.clone(),
        destinations: pending
            .egress
            .map(|declared| declared.statement.destinations)
            .unwrap_or_default()
            .into_iter()
            .map(|destination| {
                let host_operated = destination.placement.host_operated(&host);
                (destination, host_operated)
            })
            .collect(),
        request: pending.request,
        space: pending.space,
        requester: pending.requester,
        device: pending.device,
        client_class: pending.client_class,
        trust_floor: rtk_proto::TrustFloor::External,
        note: pending.note,
        expires: pending.expires,
        approved: approved_by.is_some(),
        approved_by,
        code,
        proposal: comparison(ctx, pending.space, pending.request)?
            .filter(|held| held.approval.is_none() && approved_by.is_none())
            .map(|held| held.proposal),
    })
}

/// A broker handoff response.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum JoinHandoff {
    /// The invitation, and who signed it.
    Invitation(Signed<Invitation>, Vec<crate::IdentityCard>),
    Offer(JoinOffer),
    Welcome(Welcome),
    Declined,
    /// The device was added and does not take its Welcome.
    Refused(Signed<crate::WelcomeRefusal>),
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
                // The signed intent and the sealed request say the same, or the approver refuses them.
                let expires = crate::admission_key::request_expiry(ctx)?;
                let (encoded, key_package) = with_mls(ctx, |provider, validation| {
                    let key_package = KeyPackage::generate(
                        provider,
                        ctx.inner.keys().mls(),
                        &certificate,
                        rtk_mls::KEY_PACKAGE_LIFETIME,
                        validation,
                    )?;
                    Ok((key_package.encode()?, key_package.reference()))
                })?;
                crate::join_packages::answered_by(ctx, key_package, expires)?;
                ctx.tx.put(
                    REQUESTED_PACKAGE,
                    request.as_bytes(),
                    &(encoded, key_package),
                )?;
                let intent = Signed::sign(
                    JoinIntent {
                        request,
                        space,
                        requester: ctx.principal()?,
                        device: ctx.inner.device,
                        expires,
                    },
                    ctx.inner.keys().signing(),
                )?;
                ctx.tx.put(
                    OWN_REQUEST,
                    request.as_bytes(),
                    &PendingJoinRequest {
                        request,
                        space,
                        requester: intent.statement.requester,
                        device: intent.statement.device,
                        note: note.clone(),
                        expires: intent.statement.expires,
                        intent: intent.clone(),
                        key_package,
                        client_class: certificate.client_class,
                        egress: ctx.tx.get("prepared-join-egress", space.as_bytes())?,
                        signed: None,
                    },
                )?;
                let sealed = crate::admission_key::seal_join_request_ctx(
                    ctx,
                    key,
                    key_package,
                    note,
                    expires,
                )?;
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
            let (space, id) = (request.sealed.key.space, request.request);
            open_and_store_join_request(ctx, request)?;
            let pending = pending_request(ctx, Some(space), id)?;
            info(ctx, pending)
        })
        .await
    }

    /// The requests that wait for this principal's decision in `space`, or in every space it can
    /// admit to, and those it approved that nobody came in by yet.
    pub async fn join_requests(
        &self,
        space: impl Into<Option<SpaceId>>,
    ) -> Result<Vec<JoinRequestInfo>> {
        let space = space.into();
        self.run(move |ctx| {
            let mut requests = Vec::new();
            for (_key, pending) in ctx.tx.scan::<PendingJoinRequest>(kind::JOIN_REQUEST, &[])? {
                if space.is_some_and(|space| space != pending.space)
                    || crate::join_flow::decision(ctx, pending.space, pending.request)?
                        == Decision::Final
                {
                    continue;
                }
                // One that lapsed, or that this principal may no longer decide, is not shown.
                if let Ok(pending) = crate::receive::verdict(pending_request(
                    ctx,
                    Some(pending.space),
                    pending.request,
                ))? {
                    requests.push(info(ctx, pending)?);
                }
            }
            requests.sort_by_key(|request| (request.expires, request.request));
            Ok(requests)
        })
        .await
    }

    /// A standing inbox notice for the current holders. No note, name or
    /// other requester-supplied text goes into a notification or dispatch.
    pub async fn admission_notice(&self, only: Option<SpaceId>) -> Result<Option<String>> {
        self.run(move |ctx| {
            let mut count = 0;
            for (_, pending) in ctx.tx.scan::<PendingJoinRequest>(kind::JOIN_REQUEST, &[])? {
                if only.is_none_or(|s| s == pending.space)
                    && pending.expires > ctx.now
                    && crate::join_flow::decision(ctx, pending.space, pending.request)? == Decision::None
                    && let Some(record) = crate::space::find(ctx.tx, pending.space)?
                    && record.is_operational()
                    && may_decide(ctx, &record)?
                {
                    count += 1;
                }
            }
            let links = crate::link_join::pending_count(ctx, only)? + crate::link_enroll::pending_count(ctx, only)?;
            let mut notices = crate::contact::failures(ctx, only)?;
            if count > 0 || links > 0 {
                notices.push(format!(
                "Admission decisions waiting. Join requests in `rtk join list` ({count}). Link redemptions in `rtk link list` ({links}). Compare codes independently before approving."
                ));
            }
            notices.extend(unread_notice(ctx, only)?);
            Ok((!notices.is_empty()).then(|| notices.join(" ")))
        }).await
    }

    /// The requests that this principal could decide and this device cannot read, in words.
    pub async fn unread_join_requests(&self, only: Option<SpaceId>) -> Result<Option<String>> {
        self.run(move |ctx| unread_notice(ctx, only)).await
    }

    /// Read one pending request by its stable surface identity.
    pub async fn join_request_info(&self, request: RequestId) -> Result<JoinRequestInfo> {
        self.run(move |ctx| {
            let pending = pending_request(ctx, None, request)?;
            info(ctx, pending)
        })
        .await
    }

    /// Read a pending request as its approver, or as the requester that sent it.
    pub async fn join_request(&self, request: RequestId) -> Result<JoinRequestInfo> {
        self.run(move |ctx| {
            if let Some(own) = ctx
                .tx
                .get::<PendingJoinRequest>(OWN_REQUEST, request.as_bytes())?
            {
                return info(ctx, own);
            }
            let pending = pending_request(ctx, None, request)?;
            info(ctx, pending)
        })
        .await
    }

    /// Remove a request after the broker has durably accepted its decision. Until this point the
    /// airlock entry remains retryable across a daemon restart.
    pub async fn finish_join_request(&self, request: RequestId) -> Result<()> {
        self.run_changed(move |ctx| {
            let Some(asked) = find(ctx, None, request)? else {
                return Ok(());
            };
            forget_comparison(ctx, asked.space, request)?;
            ctx.tx
                .delete(kind::JOIN_REQUEST, &request_key(asked.space, request))
        })
        .await
    }

    /// Create the signed invitation that a controller sends back to the requester.
    pub async fn approve_join_request(&self, request: RequestId) -> Result<JoinHandoff> {
        self.run(move |ctx| {
            let pending = pending_request(ctx, None, request)?;
            let invitation = crate::space::invite_requested(ctx, pending)?;
            let cards = crate::identity_card::for_invitation(ctx, &invitation.statement)?;
            Ok(JoinHandoff::Invitation(invitation, cards))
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
    signed: Signed<crate::JoinRequestData>,
    intent: Signed<JoinIntent>,
) -> Result<()> {
    let data = signed.statement.clone();
    let space = data.space;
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
    if !may_decide(ctx, &record)? {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    // What was decided stays as it was when it was decided.
    if crate::join_flow::decision(ctx, data.space, request)? != Decision::None {
        return Ok(());
    }
    if let Some(held) = find(ctx, Some(data.space), request)? {
        // Nor does an ID that somebody else's request holds here name another one.
        if (held.requester, held.device) != (data.requester, data.device) {
            return Err(Outcome::NotAdmitted.into());
        }
        // Another KeyPackage has another code.
        if held.key_package != data.key_package {
            forget_comparison(ctx, data.space, request)?;
        }
    }
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Admission,
        "held a join request for an admission decision without waking",
        space = data.space,
        request
    );
    ctx.tx.put(
        kind::JOIN_REQUEST,
        &request_key(data.space, request),
        &PendingJoinRequest {
            request,
            space: data.space,
            requester: data.requester,
            device: data.device,
            note: data.note,
            expires: data.expires,
            intent,
            key_package: data.key_package,
            client_class: data.client_class,
            egress: data.egress,
            signed: Some(signed),
        },
    )?;
    forget_unread(ctx, space, Some(request))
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
    // This device's own request, from before it came in.
    if sealed_request.is_own(ctx)? {
        return Ok(());
    }
    // Whoever cannot read it yet may be asked to decide it before it lapses.
    if !may_decide(ctx, &record)? || !crate::admission_key::readers(ctx, space)?.1 {
        return note_unread(ctx, &sealed_request);
    }
    open_and_store_join_request(ctx, sealed_request)
}

impl crate::BrokerClient {
    /// Obtain and verify the public HPKE admission key from the target's signed space card. A
    /// card of somebody this endpoint never met is verified through `kt`.
    pub async fn space_join_key(
        &self,
        endpoint: &Endpoint,
        space: SpaceId,
        kt: Option<&crate::KtSource>,
    ) -> Result<crate::AdmissionPublicKey> {
        let accepted: rtk_broker::wire::Accepted = self
            .request(
                &rtk_broker::wire::JoinCardRead { space },
                std::time::Duration::from_secs(10),
            )
            .await?;
        let card: Signed<rtk_proto::Card> =
            rtk_codec::from_slice(&accepted.data.ok_or(SdkError::Outcome(Outcome::NotFound))?)?;
        let value = &card.statement;
        if value.subject != rtk_proto::CardSubject::Space(space)
            || !matches!(
                value.join_mode,
                Some(rtk_proto::JoinMode::RequestToJoin | rtk_proto::JoinMode::AutoAdmit)
            )
        {
            return Err(Outcome::NotAdmitted.into());
        }
        let key = crate::AdmissionPublicKey {
            space,
            generation: rtk_types::Generation(value.version),
            public: value.admission_key.ok_or(Outcome::PolicyInputStale)?,
        };
        let owner = value.owner;
        let met = {
            let card = card.clone();
            endpoint
                .run(move |ctx| verify_card(ctx, &card, false))
                .await
        };
        let genuine = match (met, kt) {
            (Err(SdkError::Outcome(Outcome::TargetUnavailable)), Some(kt)) => {
                let (log, proof) = endpoint.proof_of_stranger(kt, owner).await?;
                endpoint
                    .run(move |ctx| verify_card_by_kt(ctx, &card, false, &log, &proof))
                    .await?
            }
            (Err(SdkError::Outcome(Outcome::TargetUnavailable)), None) => {
                return Err(Outcome::PolicyInputStale.into());
            }
            (met, _) => met?,
        };
        if !genuine {
            return Err(Outcome::SignatureInvalid.into());
        }
        Ok(key)
    }
}

/// The publisher this endpoint took `space`'s admission key from, if it asked to join it.
/// Browsing a directory alone cannot establish who owns a space.
fn selected_publisher(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<PrincipalId>> {
    ctx.tx.get("selected-join-owner", space.as_bytes())
}

/// Whether the policy of an invitation bears out the publisher the request was sealed to: the
/// space's creator, or a member that holds `list`.
pub(crate) fn publisher_may_list(
    ctx: &Ctx<'_>,
    space: SpaceId,
    policy: &crate::space::SpacePolicy,
) -> Result<bool> {
    let Some(publisher) = selected_publisher(ctx, space)? else {
        return Ok(true);
    };
    Ok(publisher == policy.creator
        || crate::governance::authentic(ctx, policy.clone())?.holds_at(publisher, "list", ctx.now))
}

/// Whether `card` is what its owner published: `signers` are the owner's devices, authenticated
/// by whoever calls. A member of a listed space also holds the card to the space's own policy.
fn card_is_genuine(
    ctx: &Ctx<'_>,
    card: &Signed<rtk_proto::Card>,
    listed: bool,
    signed: bool,
) -> Result<bool> {
    let value = &card.statement;
    if value.version == 0 || value.issued_at.is_ahead_of(ctx.now) || !signed {
        return Ok(false);
    }
    match value.subject {
        rtk_proto::CardSubject::Principal(principal) if principal != value.owner => {
            return Ok(false);
        }
        rtk_proto::CardSubject::Space(space) => {
            if value.label.is_none() || value.egress.is_none() {
                return Ok(false);
            }
            if let Some(record) = crate::space::find(ctx.tx, space)? {
                if (record.policy.creator != value.owner
                    && !record.policy.holds_at(value.owner, "list", ctx.now))
                    || (listed && record.policy.policy.discoverability != Discoverability::Listed)
                {
                    return Ok(false);
                }
            } else if selected_publisher(ctx, space)?.is_some_and(|known| known != value.owner) {
                return Ok(false);
            }
        }
        _ => {}
    }
    let key = match value.subject {
        rtk_proto::CardSubject::Space(_) => rtk_codec::to_vec(&(value.subject, value.owner))?,
        rtk_proto::CardSubject::Principal(_) => rtk_codec::to_vec(&value.subject)?,
    };
    let digest = rtk_crypto::sha256(&rtk_codec::to_vec(value)?);
    if let Some((version, old)) = ctx
        .tx
        .get::<(u64, [u8; 32])>("directory-card-version", &key)?
        && (value.version < version || (value.version == version && old != digest))
    {
        return Ok(false);
    }
    ctx.tx
        .put("directory-card-version", &key, &(value.version, digest))?;

    if !listed && let rtk_proto::CardSubject::Space(space) = value.subject {
        ctx.tx
            .put("selected-join-owner", space.as_bytes(), &value.owner)?;
    }
    Ok(true)
}

/// Verify a card against the owner's facts held here; `target-unavailable` without any.
fn verify_card(ctx: &Ctx<'_>, card: &Signed<rtk_proto::Card>, listed: bool) -> Result<bool> {
    let value = &card.statement;
    let owner = crate::facts::load(ctx.tx, value.owner)?
        .ok_or(SdkError::Outcome(Outcome::TargetUnavailable))?;
    let credential = &owner.credential.statement;
    crate::partner::check_home(&ctx.inner.trust, credential)?;
    crate::partner::log_of(ctx.tx, &ctx.inner.trust, credential.org)?;
    if credential.expiry <= ctx.now {
        return Ok(false);
    }
    let devices = owner.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
    let signed = owner.chain.iter().any(|entry| {
        let certificate = &entry.certificate.statement;
        devices.device(certificate.device).is_some_and(|device| {
            // A rotation leaves what the device signed before it in force (§4.5).
            device.is_active()
                && [
                    &certificate.device_key,
                    &device.current_certificate().device_key,
                ]
                .into_iter()
                .any(|key| card.verify(key).is_ok())
        })
    });
    card_is_genuine(ctx, card, listed, signed)
}

/// Verify a card of an owner this endpoint never met against the owner's entry in KT, at a head
/// that is fresh and witnessed (§7.6). It establishes who published the card and nothing more:
/// admission still replays the facts of everybody it concerns.
fn verify_card_by_kt(
    ctx: &Ctx<'_>,
    card: &Signed<rtk_proto::Card>,
    listed: bool,
    log: &crate::partner::OrgLog,
    proof: &crate::KtProof,
) -> Result<bool> {
    let owner = card.statement.owner;
    let entry = log.principal_entry(ctx, owner, proof)?;
    // An entry may leave its credential to the authority's own feed; one it states has to live.
    let mut stated = entry
        .credentials
        .iter()
        .filter(|credential| credential.principal_id == owner)
        .peekable();
    let known = entry.principal == owner
        && (stated.peek().is_none() || stated.any(|credential| credential.expiry > ctx.now));
    let signed = known
        && entry
            .devices
            .iter()
            .any(|device| card.verify(&device.device_key).is_ok());
    card_is_genuine(ctx, card, listed, signed)
}

/// A card without a handle its owner's KT entry does not give it: the directory never says who
/// holds a name (§13.9).
fn proven_handle(mut card: rtk_proto::Card, held: &[&str]) -> rtk_proto::Card {
    card.handle = card.handle.filter(|handle| held.contains(&handle.as_str()));
    crate::directory::displayed(card)
}

impl Endpoint {
    /// Verify listings against authenticated owner/device state before exposing any card.
    /// Unresolved owners require an authenticated KT/device-set lookup by the transport.
    pub async fn verify_directory_cards(
        &self,
        cards: Vec<Signed<rtk_proto::Card>>,
    ) -> Result<Vec<rtk_proto::Card>> {
        self.run(move |ctx| {
            let mut verified = Vec::new();
            let mut unresolved = false;
            for card in cards {
                match verify_card(ctx, &card, true) {
                    Ok(true) => {
                        let owner = crate::facts::load(ctx.tx, card.statement.owner)?;
                        let held = owner
                            .iter()
                            .flat_map(|facts| facts.active_handles())
                            .collect::<Vec<_>>();
                        verified.push(proven_handle(card.statement, &held));
                    }
                    Ok(false) => {}
                    Err(SdkError::Outcome(Outcome::TargetUnavailable)) => unresolved = true,
                    Err(error) => return Err(error),
                }
            }
            if unresolved && verified.is_empty() {
                return Err(Outcome::TargetUnavailable.into());
            }
            Ok(verified)
        })
        .await
    }

    /// Verify the listing of an owner this endpoint never met, by the owner's current KT lookup
    /// (§13.1, §7.6): how an outsider reads the directory.
    pub async fn verify_strangers_card(
        &self,
        card: Signed<rtk_proto::Card>,
        proof: crate::KtProof,
    ) -> Result<Option<rtk_proto::Card>> {
        self.run(move |ctx| {
            // The directory lists what this endpoint's own broker serves.
            let own = crate::partner::OrgLog::own(&ctx.inner.trust);
            if !verify_card_by_kt(ctx, &card, true, &own, &proof)? {
                return Ok(None);
            }
            let held = crate::facts::handles_of(&proof.lookup.entry).collect::<Vec<_>>();
            Ok(Some(proven_handle(card.statement, &held)))
        })
        .await
    }
}

/// How long a listed card may keep a stronger or older derived line than this endpoint derives.
/// Two publishers can differ about it for a while, and must not replace each other's card in turn.
const DERIVED_REFRESH: rtk_types::DurationMs = rtk_types::DurationMs::from_hours(1);

/// The card `record` earns now, unsigned and without its version (§13.1).
fn space_card(
    ctx: &mut Ctx<'_>,
    record: &crate::space::SpaceRecord,
    key: &crate::AdmissionPublicKey,
) -> Result<rtk_proto::Card> {
    let (roster, epoch) = crate::endpoint::with_mls_read(ctx, |provider, validation| {
        let info = rtk_mls::Group::from_space(record.space).info(provider, validation)?;
        Ok((info.members, info.epoch))
    })?;
    let label = crate::space::earned_label(
        ctx,
        record.space,
        &record.policy,
        &record.group,
        &roster,
        epoch,
    )?
    .label;
    let inventories = crate::label_state::inventories(ctx, record.space)?;
    let mut label_history = inventories.history.render();
    if let Some(warning) = crate::archive_warning(&record.group.history) {
        label_history.push('\n');
        label_history.push_str(warning);
    }
    let card = record.policy.card.clone();
    Ok(rtk_proto::Card {
        subject: rtk_proto::CardSubject::Space(record.space),
        version: 0,
        name: record.policy.name.clone(),
        description: card.description,
        capabilities: card.capabilities,
        accepted_operations: card.accepted_operations,
        join_mode: Some(record.policy.policy.join_mode),
        admission_key: Some(key.public),
        label: Some(label),
        label_history,
        owner: ctx.principal()?,
        egress: Some(crate::directory::egress_summary(&inventories)),
        availability: None,
        gateway: card.gateway,
        handle: None,
        issued_at: ctx.now,
    })
}

/// The broker space policy this endpoint last saw, from the broker's authenticated notices.
pub(crate) const BROKER_POLICY: &str = "native-broker-policy";

/// Changing a listing takes `list`. An Unlisted handle takes administration.
pub(crate) fn may_publish(
    policy: &rtk_broker::SpacePolicy,
    visibility: Discoverability,
    principal: PrincipalId,
) -> bool {
    use rtk_broker::policy::{holds, rights};
    let held = policy.rights_of(principal);
    let listing =
        policy.visibility == Discoverability::Listed || visibility == Discoverability::Listed;
    holds(&held, if listing { rights::LIST } else { rights::ADMIN })
}

/// Whether the published `card` still says what this endpoint derives. The label's strength and
/// history line may lag: a weaker label is corrected at once, anything else within the hour.
pub(crate) fn card_current(
    ctx: &mut Ctx<'_>,
    card: &Signed<rtk_proto::Card>,
    record: &crate::space::SpaceRecord,
    key: &crate::AdmissionPublicKey,
) -> Result<bool> {
    let card = &card.statement;
    let earned = space_card(ctx, record, key)?;
    let same = rtk_proto::Card {
        version: card.version,
        owner: card.owner,
        issued_at: card.issued_at,
        label: card.label,
        label_history: card.label_history.clone(),
        ..earned.clone()
    } == *card;
    let derived = card.label == earned.label && card.label_history == earned.label_history;
    // Labels are declared strongest first.
    let overstated = card.label < earned.label;
    Ok(same
        && (derived || (!overstated && ctx.now.saturating_since(card.issued_at) < DERIVED_REFRESH)))
}

/// Set the listing fields of the broker policy this endpoint publishes for `record` (§13.1,
/// §13.9). The sealed discoverability is published as is, except that a Listed space stays
/// Unlisted at the broker until its card can carry an admission key that only current holders have;
/// the current card is reused, or a holder of `list` signs one for the current key.
pub(crate) fn apply_listing(
    ctx: &mut Ctx<'_>,
    record: &crate::space::SpaceRecord,
    stored: Option<&rtk_broker::SpacePolicy>,
    policy: &mut rtk_broker::SpacePolicy,
) -> Result<()> {
    policy.join_mode = record.policy.policy.join_mode;
    policy.card = None;
    policy.awaiting_card = false;
    let visibility = record.policy.policy.discoverability;
    if visibility == Discoverability::Private {
        return Ok(());
    }
    policy.visibility = Discoverability::Unlisted;
    policy.awaiting_card = visibility == Discoverability::Listed;
    let Some(key) = crate::admission_key::current_key(ctx, record.space)? else {
        return Ok(());
    };
    let published = stored
        .filter(|policy| policy.visibility == visibility)
        .and_then(|policy| policy.card.as_ref());
    let current = match published {
        Some(card) => card_current(ctx, card, record, &key)?,
        None => false,
    };
    if current {
        policy.card = published.cloned();
    } else if may_publish(stored.unwrap_or(policy), visibility, ctx.principal()?) {
        let mut card = space_card(ctx, record, &key)?;
        // The broker sequences the card with its policy generation, which only grows.
        card.version = stored
            .map_or(policy.generation.0, |stored| {
                stored.generation.0.saturating_add(1)
            })
            .max(published.map_or(0, |card| card.statement.version.saturating_add(1)));
        policy.card = Some(Signed::sign(card, ctx.inner.keys().signing())?);
    }
    if policy.card.is_some() {
        policy.visibility = visibility;
        policy.awaiting_card = false;
    }
    Ok(())
}
