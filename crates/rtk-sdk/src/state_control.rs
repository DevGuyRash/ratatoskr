//! Controls of the space's own state (PRD §4.10, §7.7, §11.3, §12.2): which they are, and the one
//! rule by which every member decides whether one applies.
//!
//! Members compare digests of the state they derived ([`crate::newcomer`]), so a control that one
//! honest member applies and another refuses halts the space on honest evidence. Whether a control
//! applies therefore depends on the control, on its sequenced position and time, and on state
//! derived from the same sequence, and on nothing else: not on what this endpoint holds of other
//! messages, of the author's devices, or of its delegations and consents. This module enforces the
//! part of that common to all of them (the message's form, its author, its size) and hands each
//! handler an [`Author`] to check the documents in it against; a handler reads nothing beside it
//! but the space's record, the roster and the tables [`crate::newcomer`] hands on.
//!
//! What only this endpoint knows is judged where an action is taken, never here
//! (`docs/notes/newcomer-state.md`).

use rtk_crypto::VerifyingKey;
use rtk_proto::{
    Audience, ControlPayload, DeviceCertificate, HeaderBurnClass, Payload, SealedBody, Signed,
    SignedAnnotation, SignedHeader,
};
use rtk_types::{DeviceId, Outcome, PrincipalId};

use crate::Result;
use crate::endpoint::Ctx;
use crate::space;

/// The most a space's state may encode to once something is added to it. A Welcome carries the
/// state twice beside the MLS Welcome and has to fit the broker's frame.
const MAX_STATE: usize = 256 * 1024;

/// Whether the state of `space` still has room for one more member. An Add is no control, so its
/// committer asks before it commits.
pub(crate) fn require_room(ctx: &Ctx<'_>, space: rtk_types::SpaceId) -> Result<()> {
    if crate::newcomer::state_size(ctx, space)? >= MAX_STATE {
        return Err(Outcome::Overloaded.into());
    }
    Ok(())
}

/// Whether `name` is a control whose effect is part of the state members agree on.
/// Additions or changed effects require a new space.controls identifier (§23.4,
/// docs/ARCHITECTURE.md §4.1). Declare new names as constants ending in CONTROL.
fn is_named(name: &str) -> bool {
    [
        crate::newcomer::ANCHOR_CONTROL,
        crate::newcomer::REQUEST_CONTROL,
        crate::authority::CONTROL,
        crate::governance::ROLE_CONTROL,
        crate::governance::GRANT_CONTROL,
        crate::governance::GRANT_REVOKE_CONTROL,
        crate::space_management::CONTROL,
        crate::space_management::LEAVE_CONTROL,
        crate::andon::ANDON_CONTROL,
        crate::andon::LEGACY_ANDON_CONTROL,
        crate::capability::CONTROL,
        crate::join_link::CREATED_CONTROL,
        crate::join_link::ENDED_CONTROL,
        crate::reporting::CONTROL,
        crate::permission::ENDED_CONTROL,
        crate::bridge_approval::ATTACHMENT_CONTROL,
        crate::bridge_approval::DETACHED_CONTROL,
        crate::derivation::CONSENT_CONTROL,
        crate::derivation::WIDENING_CONTROL,
    ]
    .contains(&name)
        || is_call_control(name)
}
/// Whether the control `name` may change what a member may do in the space or whom it may let in, and
/// with it whether a commit counts.
pub(crate) use rtk_proto::custody::changes_authority;
/// Whether `payload` may take something from somebody: a right, a permission, or work that was going
/// on. The key that a member's grants are signed with, and a request to leave, count as that: whoever
/// lacks the one takes a later stop for void, and whoever lacks the other the commit that follows it.
/// Its header says so (`op_class: control`), because whoever never reads it has to know that it
/// may lack that ([`crate::missed`]), and because the sequencer lets nobody burn what says it. Of the
/// space's own state, one that does not say it is void.
///
/// The space's host learns by it which controls these are, and not what they say.
pub(crate) fn takes_away(payload: &Payload) -> bool {
    let Payload::Control(ControlPayload::Domain { name, body }) = payload else {
        return false;
    };
    changes_authority(name)
        || [
            crate::andon::ANDON_CONTROL,
            crate::andon::LEGACY_ANDON_CONTROL,
            crate::approval::REVOKE_CONTROL,
            crate::bridge_approval::DETACHED_CONTROL,
            crate::capability::CONTROL,
            crate::derivation::CONSENT_CONTROL,
            crate::governance::NARROWING_CONTROL,
            crate::join_link::ENDED_CONTROL,
            crate::links::REVOKED_CONTROL,
            crate::reporting::CONTROL,
            crate::safety::CONTROL,
            crate::safety::CONSTRAINT_CONTROL,
            crate::space_close::CONTROL,
            crate::space_management::LEAVE_CONTROL,
        ]
        .contains(&name.as_str())
        || name == crate::derivation::WIDENING_CONTROL
            && crate::derivation::widening_takes_away(body)
        || name == crate::coordination::CONTROL && crate::coordination::takes_away(body)
        || is_call_control(name) && call_takes_away(body)
}
/// Whether whoever never read `payload` may be behind the members: it is of the space's state, or takes
/// something away. Members hand each other copies of nothing else.
pub(crate) fn leaves_behind(payload: &Payload) -> bool {
    of(payload).is_some()
        || takes_away(payload)
        || matches!(payload, Payload::Control(ControlPayload::Domain { name, .. })
            if name == crate::request_lifecycle::CONTROL || name == crate::acceptance::CONTROL)
}
/// Whether every member has to be able to read `payload` for as long as the space keeps anything: what
/// [`leaves_behind`], and what an Add is checked against.
pub(crate) fn lasts(payload: &Payload) -> bool {
    leaves_behind(payload)
        || matches!(payload, Payload::Control(ControlPayload::Domain { name, .. })
            if name == space::ADMISSION_CONTROL)
}
/// Whether `header` says itself when its content goes, by a burn trigger or a ceiling. A control that
/// [`lasts`] is void then for everybody: the space's ceiling ends it (§8.3), and nothing else may.
/// Otherwise its sender could choose who reads it, and whoever came too late would hold another state,
/// or have to assume so. However long the ceiling is, this asks for nothing but the header, because
/// members that missed a change of the space's ceiling would answer differently.
pub(crate) fn names_its_end(header: &rtk_proto::PublicHeader) -> bool {
    header.burn_class != HeaderBurnClass::default() || header.retention_class.ceiling().is_some()
}
/// Whether the state control `name` says only who confirms whose admission. No other one is judged by
/// that, and it is not judged again ([`crate::missed`]).
pub(crate) fn stands_alone(name: &str) -> bool {
    [
        crate::newcomer::ANCHOR_CONTROL,
        crate::newcomer::REQUEST_CONTROL,
    ]
    .contains(&name)
}
#[cfg(feature = "calls")]
fn call_takes_away(body: &[u8]) -> bool {
    crate::calls::takes_away(body)
}
#[cfg(not(feature = "calls"))]
fn call_takes_away(_: &[u8]) -> bool {
    false
}
#[cfg(feature = "calls")]
fn is_call_control(name: &str) -> bool {
    name == crate::calls::CONTROL
}
#[cfg(not(feature = "calls"))]
fn is_call_control(_: &str) -> bool {
    false
}

/// The name and body of the state control `payload` is, if it is one. What a change of authority says
/// to the custodians in front of its body is compared before it applies ([`crate::custody_evidence::check`]).
pub(crate) fn of(payload: &Payload) -> Option<(&str, &[u8])> {
    match payload {
        Payload::Control(ControlPayload::Domain { name, body }) if is_named(name) => {
            let own = match rtk_proto::custody::Shift::split(body) {
                Ok((_, own)) if changes_authority(name) => own,
                // One that is malformed is no body either, and is refused as that.
                _ => body,
            };
            Some((name, own))
        }
        _ => None,
    }
}

/// What the change of authority `payload` says to the custodians. `None` for anything else.
fn says(payload: &Payload) -> Option<Option<rtk_proto::custody::Shift>> {
    match payload {
        Payload::Control(ControlPayload::Domain { name, body }) if changes_authority(name) => {
            // One that is malformed is refused as a body.
            let (shift, _) = rtk_proto::custody::Shift::split(body).ok()?;
            Some(shift)
        }
        _ => None,
    }
}

/// The member device that sent a control, as the group's roster names it at the control's position.
pub(crate) struct Author {
    pub principal: PrincipalId,
    pub device: DeviceId,
    key: VerifyingKey,
}
impl Author {
    /// The member `principal` with its `device`.
    pub(crate) fn of(
        roster: &[DeviceCertificate],
        principal: PrincipalId,
        device: DeviceId,
    ) -> Result<Self> {
        let member = roster
            .iter()
            .find(|member| (member.principal, member.device) == (principal, device))
            .ok_or(Outcome::NotAdmitted)?;
        Ok(Self {
            principal,
            device,
            key: member.device_key,
        })
    }
    /// The member that signed `header`. Two people can have the device number it names: then the key
    /// says whose it is.
    fn signed(roster: &[DeviceCertificate], header: &SignedHeader) -> Result<Self> {
        let device = header.statement.sender_device;
        let mut holders = roster.iter().filter(|member| member.device == device);
        let only = holders.next().filter(|_| holders.next().is_none());
        let member = only
            .or_else(|| {
                roster.iter().find(|member| {
                    member.device == device && header.verify(&member.device_key).is_ok()
                })
            })
            .ok_or(Outcome::NotAdmitted)?;
        Self::of(roster, member.principal, device)
    }

    /// The key the device's leaf holds at that position.
    pub(crate) fn key(&self) -> &VerifyingKey {
        &self.key
    }

    /// Whether the author itself made `signed`, which names `principal` and `device` as its
    /// signer. Another device's document is refused even when it is genuine: who has which devices
    /// is not something the members agree on, except for the ones in the group.
    pub(crate) fn made<T: rtk_proto::Statement + serde::Serialize>(
        &self,
        signed: &Signed<T>,
        principal: PrincipalId,
        device: DeviceId,
    ) -> Result<()> {
        if (principal, device) != (self.principal, self.device) {
            return Err(Outcome::PolicyDenied.into());
        }
        signed.verify(&self.key)?;
        Ok(())
    }
}

/// What a control did to the state, as far as the limit on its size is concerned.
pub(crate) enum Effect {
    /// It took something away, or is bounded by itself: no limit on the whole refuses it.
    Bounded,
    /// It added something.
    Added,
}

/// Whether what is addressed to `audience` goes to everybody in `roster`.
pub(crate) fn is_for_all(audience: &Audience, roster: &[DeviceCertificate]) -> bool {
    match audience {
        Audience::ThreadSubscribers => true,
        Audience::Principals(named) => roster.iter().all(|m| named.contains(&m.principal)),
    }
}

/// The broker cannot distinguish a tightening inside a sealed document, so every
/// version takes the journal path. Role edits have their own journaled marker for audit (§19).
pub(crate) fn journaled(payload: &Payload) -> bool {
    matches!(
        of(payload),
        Some((
            crate::authority::CONTROL | crate::governance::GRANT_REVOKE_CONTROL,
            _
        ))
    )
}

pub(crate) fn withdraws_approval(payload: &Payload) -> bool {
    matches!(payload, Payload::Control(ControlPayload::Domain { name, .. })
        if name == crate::approval::REVOKE_CONTROL)
}

/// Whether `payload` takes something away and `header` does not say it. The sequencer orders commits
/// against such controls by their headers (`rtk_broker::wire::CommitBasis`), and a member that never reads
/// one learns from its header that it lacks it.
pub(crate) fn hides_what_it_takes(header: &rtk_proto::PublicHeader, payload: &Payload) -> bool {
    (takes_away(payload) && header.op_class != rtk_types::OpClass::Control)
        || (header.claimed_state_change == Some(rtk_proto::StateChange::RevokeApproval)
            && !withdraws_approval(payload))
        || journaled(payload)
            != (header.claimed_state_change == Some(rtk_proto::StateChange::AuthorityChange))
}

/// Role contents stay sealed. The broker sees the type of change for its audit (§9.3).
pub(crate) fn role_change(payload: &Payload) -> bool {
    of(payload).is_some_and(|(name, _)| name == crate::governance::ROLE_CONTROL)
}

/// Every member receives the control, for as long as the space keeps anything, and it says nothing
/// beside itself that a member could judge by its own history. What is refused for this changes nothing
/// for anybody, its sender included.
pub(crate) fn check_form(
    header: &SignedHeader,
    body: &SealedBody,
    roster: &[DeviceCertificate],
) -> Result<()> {
    let header = &header.statement;
    if !is_for_all(&header.audience, roster) {
        return Err(Outcome::PolicyDenied.into());
    }
    if names_its_end(header)
        || role_change(&body.payload)
            != (header.claimed_state_change == Some(rtk_proto::StateChange::RoleChange))
        || hides_what_it_takes(header, &body.payload)
        || body.payload.kind() != header.kind
        || body.reply_to.is_some()
        || body.quote.is_some()
        || body.reply_depth != 0
        || !body.mentions.is_empty()
        || !body.refs.is_empty()
        || !body.attachments.is_empty()
        || !body.lineage.derived_from.is_empty()
        || body.bridge_only
        || body.derivative_policy != Default::default()
        || body.effect_key.is_some()
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    Ok(())
}

/// Apply the state control in `body` at its sequenced time (`ctx.now`, set by the caller).
pub(crate) fn apply(
    ctx: &mut Ctx<'_>,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    body: &SealedBody,
) -> Result<()> {
    let space = header.statement.space;
    let (name, bytes) = of(&body.payload).ok_or(Outcome::Malformed)?;
    let roster = space::roster(ctx, space)?;
    check_form(header, body, &roster)?;
    let author = Author::signed(&roster, header)?;
    // Of the space's own state a guest changes nothing but its own stay (§13.5). An anchor is
    // among what it does not send: whoever found a link's URL would otherwise settle what a
    // newcomer holds, or halt the space, with a digest nobody can check.
    if space::load(ctx.tx, space)?
        .policy
        .is_guest(author.principal)
    {
        crate::join_link::guest_says(&body.payload)?;
    }
    let changes_rights = match name {
        crate::newcomer::ANCHOR_CONTROL => {
            return crate::newcomer::receive_anchor(ctx, space, &author, bytes);
        }
        crate::newcomer::REQUEST_CONTROL => {
            let slot = crate::chain::slot(ctx.tx, space, author.principal, author.device)?;
            return crate::newcomer::receive_request(ctx, space, slot);
        }
        crate::permission::ENDED_CONTROL => {
            return crate::permission::apply_ended(ctx, space, &author, bytes);
        }
        crate::space_management::LEAVE_CONTROL => {
            return crate::space_management::apply_leave(ctx, space, &roster, &author, bytes);
        }
        #[cfg(feature = "calls")]
        crate::calls::CONTROL => {
            return crate::calls::receive(ctx, annotation, header, author.principal, bytes);
        }
        crate::andon::ANDON_CONTROL
        | crate::andon::LEGACY_ANDON_CONTROL
        | crate::capability::CONTROL
        | crate::join_link::CREATED_CONTROL
        | crate::join_link::ENDED_CONTROL
        | crate::bridge_approval::ATTACHMENT_CONTROL
        | crate::bridge_approval::DETACHED_CONTROL
        | crate::derivation::CONSENT_CONTROL
        | crate::derivation::WIDENING_CONTROL => false,
        _ => true,
    };
    let seq = annotation.statement.seq;
    if changes_rights {
        // A right can have run out by itself since the last change, and come back with this one. What
        // rested on it does not.
        crate::join_link::close_fallen(ctx, space, annotation.statement.delivered_at)?;
        crate::permission::follow(ctx, space)?;
    }
    crate::succession::proof::keep(ctx, name, annotation, header, body)?;
    let before = crate::newcomer::state_size(ctx, space)?;
    let place = (seq, author.device);
    let gave = match says(&body.payload) {
        Some(says) => Some(crate::custody_evidence::check(
            ctx,
            space,
            (name, bytes),
            says.as_ref(),
            place,
        )?),
        None => None,
    };
    let effect = match name {
        crate::andon::ANDON_CONTROL | crate::andon::LEGACY_ANDON_CONTROL => {
            let message = annotation.statement.message_ref();
            crate::andon::apply(ctx, message, author.principal, name, bytes)?;
            Effect::Bounded
        }
        crate::capability::CONTROL => {
            crate::capability::receive(ctx, space, &author, seq, bytes)?;
            Effect::Added
        }
        crate::authority::CONTROL => crate::authority::apply(ctx, space, &author, bytes)?,
        crate::governance::ROLE_CONTROL => {
            crate::governance::apply_role_edit(ctx, space, &author, seq, bytes)?
        }
        crate::governance::GRANT_CONTROL => {
            crate::governance::apply_grant_issuance(ctx, space, &author, seq, bytes)?;
            Effect::Added
        }
        crate::governance::GRANT_REVOKE_CONTROL => {
            crate::governance::apply_grant_revocation(ctx, space, &author, seq, bytes)?;
            Effect::Bounded
        }
        crate::space_management::CONTROL => {
            crate::space_management::apply(
                ctx,
                space,
                &author,
                seq,
                bytes,
                header.statement.claimed_state_change,
            )?;
            Effect::Bounded
        }
        crate::join_link::CREATED_CONTROL => {
            crate::join_link::apply_created(ctx, space, &author, bytes)?
        }
        crate::join_link::ENDED_CONTROL => {
            crate::join_link::apply_ended(ctx, space, &author, bytes)?;
            Effect::Bounded
        }
        crate::reporting::CONTROL => {
            crate::reporting::apply(ctx, space, &author, &roster, bytes)?;
            Effect::Bounded
        }
        crate::bridge_approval::ATTACHMENT_CONTROL => {
            crate::bridge_approval::apply_announced(ctx, space, &roster, &author, seq, bytes)?;
            Effect::Added
        }
        crate::bridge_approval::DETACHED_CONTROL => {
            crate::bridge_approval::apply_detached(ctx, space, &author, seq, bytes)?;
            Effect::Bounded
        }
        crate::derivation::CONSENT_CONTROL | crate::derivation::WIDENING_CONTROL => {
            crate::derivation::apply_consent(ctx, space, author.principal, header, name, bytes)?;
            let message = annotation.statement.message_ref();
            let device = header.statement.sender_device;
            let said = crate::governance::Said::Decision;
            crate::governance::consent_said(ctx.tx, message, author.principal, device, said)?;
            if name == crate::derivation::WIDENING_CONTROL {
                Effect::Added
            } else {
                Effect::Bounded
            }
        }
        _ => return Err(Outcome::Malformed.into()),
    };
    if let Some(gave) = gave {
        crate::custody_evidence::note(ctx, space, place, gave)?;
    }
    if changes_rights {
        // A change that waited for its commit on an earlier generation waits in vain now.
        crate::space_management::drop_abandoned(ctx, space, &roster)?;
        crate::join_link::close_fallen(ctx, space, annotation.statement.delivered_at)?;
        // A bridge stays attached only while its attacher may attach one.
        let at = annotation.statement.delivered_at;
        crate::bridge_approval::follow(ctx, space, &roster, (seq, at))?;
        // What a member may do changed: a participant that lost `call:join` leaves the call here.
        #[cfg(feature = "calls")]
        crate::calls::authority_changed(ctx, space)?;
    }
    if matches!(effect, Effect::Added) {
        let after = crate::newcomer::state_size(ctx, space)?;
        if changes_rights
            && (after > before || after > MAX_STATE)
            && crate::missed::uncertain_size(ctx.tx, space, seq)?
        {
            ctx.unjudged.set(true);
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Control,
                "missing state could change whether this right fits",
                space,
                seq,
                before,
                after
            );
        }
        if after > MAX_STATE && after > before {
            return Err(Outcome::Overloaded.into());
        }
    }
    // Whom this device said yes to under what the space was may not come in under what it is.
    crate::permission::follow(ctx, space)
}
