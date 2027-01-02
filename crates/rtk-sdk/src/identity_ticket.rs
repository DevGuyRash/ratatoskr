//! Enrollment by ticket (§4.2).
//!
//! An operator or parent principal issues a short-lived, single-use ticket for a new agent, or
//! an invitation for a human's first device. The enrolling device generates its keys locally
//! and presents the ticket with a proof of possession of its device key; the issuing device
//! redeems the ticket once, has its org's identity authority certify the new principal, and
//! hands back what the enrolling device installs. Tickets, presentations and approvals travel
//! out of band, and the ticket's bearer token only ever travels sealed: to the native client
//! that asked for the ticket, and from the enrolling side back to the issuing device.

use rtk_crypto::{X25519Public, X25519Secret};
use rtk_env::log::{Step, note};
use rtk_identity::{
    EnrollmentAuthentication, EnrollmentMode, EnrollmentProof, EnrollmentTicket,
    EnrollmentTicketId, EnrollmentToken, FirstDeviceCeremony, LinkApproval, RecoverySignerBinding,
    TicketClaim, TicketGrant, TicketIssuer, TicketPresentation,
};
use rtk_proto::{
    Admitter, CeremonyConfirmation, ControllerSet, DeviceCertificate, PrincipalCredential,
    PrincipalKind, Signed, Statement,
};
use rtk_types::{
    ClientClass, DeviceId, DurationMs, KeyCustody, Outcome, PrincipalId, ProposalId, Timestamp,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::endpoint::Ctx;
use crate::facts::{ChainEntry, PrincipalFacts};
use crate::store::kind;
use crate::{Endpoint, Result, SdkError, TypedDecision};

/// How long a human has to confirm a first-device enrollment.
const CEREMONY_LIFETIME: DurationMs = DurationMs::from_days(1);

/// A human's first-device enrollment, as its ceremony shows it (§4.2, §20.1): the invitation it
/// redeems, every key it creates, and the native client the recovery code is released to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirstDeviceDecision {
    /// The invitation.
    pub ticket: EnrollmentTicketId,
    /// The first device.
    pub device: DeviceId,
    /// Its key.
    pub device_key: rtk_crypto::VerifyingKey,
    /// The working and offline controller keys.
    pub controllers: ControllerSet,
    /// The recovery signer.
    pub recovery_key: rtk_crypto::VerifyingKey,
    /// The native client the recovery code is released to.
    pub recipient: X25519Public,
}

/// What presenting a ticket produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TicketPresented {
    /// A human's first-device enrollment waits for its ceremony: confirm this proposal on a
    /// separated channel and authenticate, then present again.
    Ceremony(ProposalId),
    /// The presentation to carry, with the sealed bearer token, to the issuer.
    Presentation(Box<TicketPresentation>),
}

/// A ticket as it is handed over out of band: its public part, which the enrolling device
/// presents, and its bearer token. Whoever holds it can redeem the ticket once.
pub struct TicketHandoff {
    pub ticket: EnrollmentTicket,
    pub bearer: TicketBearer,
}

/// The bearer token of a handed-over ticket. A native client opens it from the issuer's grant
/// and, on the enrolling side, seals it back to the issuer, so neither endpoint ever sees it in
/// the clear.
pub struct TicketBearer {
    claim_key: X25519Public,
    token: Zeroizing<Vec<u8>>,
}

impl TicketHandoff {
    /// A ticket issued by a separate authority, sealed back to its public claim key.
    pub fn issued(
        ticket: EnrollmentTicket,
        claim_key: X25519Public,
        token: Zeroizing<Vec<u8>>,
    ) -> Self {
        Self {
            ticket,
            bearer: TicketBearer { claim_key, token },
        }
    }

    /// Open the token of a grant that was sealed to `key`.
    pub fn open(grant: TicketGrant, key: &X25519Secret) -> Result<Self> {
        let token = rtk_crypto::hpke_open(
            key,
            rtk_identity::TICKET_GRANT_CONTEXT,
            &grant.ticket.id.0,
            &grant.sealed_token,
        )?;
        Ok(Self {
            ticket: grant.ticket,
            bearer: TicketBearer {
                claim_key: grant.claim_key,
                token: Zeroizing::new(token.to_vec()),
            },
        })
    }

    /// Read a handed-over ticket: its public part in hex, `#`, its token in hex.
    pub fn parse(text: &str) -> Result<Self> {
        let malformed = || SdkError::Outcome(Outcome::Malformed);
        let hex = |text: &str| {
            data_encoding::HEXLOWER_PERMISSIVE
                .decode(text.as_bytes())
                .map_err(|_| malformed())
        };
        let (public, token) = text.trim().split_once('#').ok_or_else(malformed)?;
        let token = Zeroizing::new(hex(token)?);
        let (ticket, claim_key) = rtk_codec::from_slice(&hex(public)?)?;
        Ok(Self {
            ticket,
            bearer: TicketBearer { claim_key, token },
        })
    }

    /// The text [`Self::parse`] reads.
    pub fn to_text(&self) -> Result<Zeroizing<String>> {
        let public = rtk_codec::to_vec(&(&self.ticket, self.bearer.claim_key))?;
        let token = Zeroizing::new(data_encoding::HEXLOWER.encode(&self.bearer.token));
        Ok(Zeroizing::new(format!(
            "{}#{}",
            data_encoding::HEXLOWER.encode(&public),
            token.as_str()
        )))
    }
}

impl TicketBearer {
    /// What to carry back to the issuer for `presentation`.
    pub fn claim(&self, presentation: TicketPresentation) -> Result<TicketClaim> {
        Ok(TicketClaim {
            sealed_token: rtk_crypto::hpke_seal(
                &self.claim_key,
                rtk_identity::TICKET_CLAIM_CONTEXT,
                &presentation.digest()?,
                &self.token,
            )?,
            presentation,
        })
    }
}

/// The key store name of this endpoint's key for bearer tokens sealed back to it.
const CLAIM_KEY: &str = "rtk-sdk.enrollment-claim";

/// A refused ticket is `not-admitted` (§4.2): unknown, already redeemed, expired, or presented
/// without its bearer token.
fn not_usable() -> SdkError {
    SdkError::Identity(rtk_identity::IdentityError::TicketNotUsable)
}

pub(crate) fn claim_key(ctx: &mut Ctx<'_>) -> Result<X25519Secret> {
    Ok(match ctx.inner.keystore.agreement_key(CLAIM_KEY)? {
        Some(key) => key,
        None => {
            let key = X25519Secret::generate(ctx.rng);
            ctx.inner.keystore.put_agreement_key(CLAIM_KEY, &key)?;
            key
        }
    })
}

impl Endpoint {
    /// Issue a ticket for a new principal of this endpoint's org: an agent, a human whose first
    /// device enrolls with it (§4.2), or a service whose keys the named operator holds (§4.1). It names the principal it creates, lapses after
    /// `lifetime` (24 hours unless given, seven days at most) and redeems once. The bearer
    /// token comes back sealed to `recipient`, the key of the native client that hands the
    /// ticket over.
    pub async fn issue_enrollment_ticket(
        &self,
        recipient: X25519Public,
        principal_kind: PrincipalKind,
        custody: KeyCustody,
        lifetime: Option<DurationMs>,
    ) -> Result<TicketGrant> {
        self.run(move |ctx| issue(ctx, recipient, principal_kind, custody, lifetime, None))
            .await
    }

    /// Reserve the replacement and its sealed ticket before submitting the §4.6
    /// re-issuance. An identical request retrieves the live grant. A new recipient,
    /// corrected kind or custody, or expiry retires the old ticket and issues a new
    /// one for the same replacement. Submit only the announcement
    /// returned by [`Self::reissued_by`], which may predate this call.
    pub async fn issue_reissue_ticket(
        &self,
        recipient: X25519Public,
        principal_kind: PrincipalKind,
        custody: KeyCustody,
        previous: PrincipalId,
        announcement: Signed<rtk_identity::RecoveryAnnouncement>,
    ) -> Result<TicketGrant> {
        self.run(move |ctx| {
            use rtk_identity::{RecoveryEventKind, RecoveryState};
            if announcement.statement.principal != previous
                || announcement.statement.kind != RecoveryEventKind::IdentityReissued
                || announcement.statement.device.is_some()
            {
                return Err(Outcome::Malformed.into());
            }
            let trust = &ctx.inner.trust;
            if crate::departure::expelled(ctx.tx, trust, ctx.now, previous)? {
                return Err(Outcome::PolicyDenied.into());
            }
            let pending = ctx
                .tx
                .get::<PendingReissue>(kind::PENDING_REISSUE, previous.as_bytes())?;
            let (mut original, mut replacement) = if let Some(pending) = &pending {
                let ticket = &pending.ticket;
                if ctx.tx.exists(kind::TICKET_REDEEMED, &ticket.id.0)? {
                    return Err(Outcome::PolicyDenied.into());
                }
                let (owner, held) = reissue_for(ctx, ticket.id)?.ok_or_else(not_usable)?;
                if owner != previous {
                    return Err(Outcome::PolicyDenied.into());
                }
                if ticket.principal
                    != Some(PrincipalCredential::id_for_home(
                        ticket.org,
                        pending.home_nonce,
                    ))
                {
                    return Err(not_usable());
                }
                (held, Some(pending.home_nonce))
            } else {
                let replacement = announcement.statement.replacement;
                (announcement, replacement)
            };
            let mut applied = None;
            // A terminal identity permits only delivery of the replacement
            // authorized by this exact event. Cancellation never shortens the window.
            for record in
                crate::identity_journal::held_recoveries(ctx.tx, trust, ctx.now, previous)?
            {
                let live = matches!(
                    record.state,
                    RecoveryState::WindowOpen { .. } | RecoveryState::Applied { .. }
                );
                if record.announcement == original && pending.is_some() {
                    if !live {
                        return Err(Outcome::PolicyDenied.into());
                    }
                } else if live
                    && record.announcement.statement.kind == RecoveryEventKind::IdentityReissued
                    && record.announcement.statement.device.is_none()
                {
                    // The backup may predate the reservation. Only the signed original
                    // can recover it, and only once the complete log ruled out prior use.
                    if pending.is_some()
                        || applied.is_some()
                        || !ctx
                            .tx
                            .exists(kind::LOGGED_AT_RESTORE, previous.as_bytes())?
                    {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    let reserved = record
                        .announcement
                        .statement
                        .replacement
                        .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
                    original = record.announcement;
                    replacement = Some(reserved);
                } else {
                    continue;
                }
                applied = Some(matches!(record.state, RecoveryState::Applied { .. }));
            }
            if let Some(nonce) = replacement {
                let org = ctx.identity()?.credential.statement.org;
                if original.statement.org != Some(org)
                    || original
                        .statement
                        .replacement
                        .is_some_and(|held| held != nonce)
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                let id = PrincipalCredential::id_for_home(org, nonce);
                if id == previous {
                    return Err(Outcome::PolicyDenied.into());
                }
                if already_used(ctx, id)? {
                    return Err(SdkError::ReplacementEnrolled(id));
                }
            }
            if let Some(pending) = pending {
                let id = pending.ticket.id;
                // The authority need not possess the lost reply to replace a ticket.
                // Retire it in the same transaction as issuing its successor.
                if let Some(bound) = pending.recipient {
                    if !ctx.tx.exists(kind::ENROLLMENT_TICKET, &id.0)? {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    if bound == recipient
                        && pending.kind == principal_kind
                        && pending.ticket.custody == custody
                        && ctx.now < pending.ticket.expiry
                    {
                        let sealed = ctx
                            .tx
                            .get_secret(kind::PENDING_REISSUE, previous.as_bytes())?
                            .ok_or_else(not_usable)?;
                        return Ok(TicketGrant {
                            ticket: pending.ticket,
                            claim_key: pending.claim_key,
                            sealed_token: crate::store::stored(kind::PENDING_REISSUE, &sealed)?,
                        });
                    }
                    ctx.tx.delete(kind::ENROLLMENT_TICKET, &id.0)?;
                }
                ctx.tx.delete(kind::REISSUE_TICKET, &id.0)?;
            }
            let mut lifetime = rtk_types::defaults::TICKET_LIFETIME;
            if applied != Some(true) {
                lifetime = DurationMs::from_millis(
                    ctx.bounds()?
                        .controller_objection_window()
                        .as_millis()
                        .saturating_add(lifetime.as_millis()),
                );
            }
            let grant = issue(
                ctx,
                recipient,
                principal_kind,
                custody,
                Some(lifetime),
                replacement,
            )?;
            ctx.tx.put(
                kind::REISSUE_TICKET,
                &grant.ticket.id.0,
                &(previous, original),
            )?;
            let pending = PendingReissue {
                recipient: Some(recipient),
                kind: principal_kind,
                home_nonce: replacement.unwrap_or_else(|| opening(&grant.ticket)),
                ticket: grant.ticket,
                claim_key: grant.claim_key,
            };
            ctx.tx.put_with_secret(
                kind::PENDING_REISSUE,
                previous.as_bytes(),
                &pending,
                Some(&rtk_codec::to_vec(&grant.sealed_token)?),
            )?;
            Ok(TicketGrant {
                ticket: pending.ticket,
                ..grant
            })
        })
        .await
    }

    /// The principal a ticket this endpoint issued re-issues, if it is a re-issuance ticket.
    pub async fn reissued_by(
        &self,
        ticket: EnrollmentTicketId,
    ) -> Result<Option<(PrincipalId, Signed<rtk_identity::RecoveryAnnouncement>)>> {
        self.run(move |ctx| reissue_for(ctx, ticket)).await
    }
}

/// Cancellation retires the invitation and erases its sealed token, but preserves
/// the approved replacement and its objection window. A veto ends the reservation.
#[derive(Serialize, Deserialize)]
struct PendingReissue {
    recipient: Option<X25519Public>,
    kind: PrincipalKind,
    home_nonce: [u8; 16],
    ticket: EnrollmentTicket,
    claim_key: X25519Public,
}

fn already_used(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<bool> {
    Ok(ctx
        .tx
        .exists(kind::LOGGED_AT_RESTORE, principal.as_bytes())?
        || crate::facts::load(ctx.tx, principal)?.is_some())
}

/// Leave the replacement and its announcement, never a usable delivery from the copy.
pub(crate) fn resume_reissues(ctx: &Ctx<'_>) -> Result<()> {
    for (previous, pending) in ctx.tx.scan::<PendingReissue>(kind::PENDING_REISSUE, &[])? {
        // The invitation may have been redeemed since this copy was made. A principal
        // already in the complete log must never be handed out to a second claimant.
        if already_used(ctx, pending.ticket.principal.ok_or_else(not_usable)?)? {
            ctx.tx.delete(kind::PENDING_REISSUE, &previous)?;
        } else {
            pending.cancel_delivery(ctx, &previous)?;
        }
    }
    Ok(())
}

/// After the root was replaced: keep the replacement of every re-issuance among `decisions`, those
/// signed again, under its new signature (§18.6). Its invitation from before is retired. A
/// re-issuance left out then delivers nobody.
pub(crate) fn carry_reissues(
    ctx: &Ctx<'_>,
    decisions: &[rtk_identity::CarriedDecision],
) -> Result<()> {
    use rtk_identity::IdentityRecord;
    for (previous, pending) in ctx.tx.scan::<PendingReissue>(kind::PENDING_REISSUE, &[])? {
        let ticket = pending.ticket.id;
        let held = reissue_for(ctx, ticket)?;
        let signed_again = held.and_then(|(principal, held)| {
            decisions
                .iter()
                .find_map(|decision| match &decision.record {
                    IdentityRecord::Recovery { announcement, .. }
                        if announcement.statement == held.statement =>
                    {
                        Some((principal, announcement))
                    }
                    _ => None,
                })
        });
        if let Some(signed_again) = signed_again {
            ctx.tx.put(kind::REISSUE_TICKET, &ticket.0, &signed_again)?;
            pending.cancel_delivery(ctx, &previous)?;
        } else {
            ctx.tx.delete(kind::PENDING_REISSUE, &previous)?;
        }
    }
    Ok(())
}

impl PendingReissue {
    fn cancel_delivery(mut self, ctx: &Ctx<'_>, previous: &[u8]) -> Result<()> {
        self.recipient = None;
        ctx.tx
            .put_with_secret(kind::PENDING_REISSUE, previous, &self, None)
    }
}

/// Only a verified veto of this exact announcement ends delivery.
pub(crate) fn discard_vetoed_grant(
    ctx: &Ctx<'_>,
    previous: PrincipalId,
    state: &rtk_identity::IdentityState,
) -> Result<()> {
    for record in &state.recoveries {
        if record.state == rtk_identity::RecoveryState::Vetoed
            && record.announcement.statement.kind
                == rtk_identity::RecoveryEventKind::IdentityReissued
            && record.announcement.statement.device.is_none()
            && let Some(pending) = ctx
                .tx
                .get::<PendingReissue>(kind::PENDING_REISSUE, previous.as_bytes())?
            && let Some((_, announcement)) = reissue_for(ctx, pending.ticket.id)?
            && announcement == record.announcement
        {
            return ctx.tx.delete(kind::PENDING_REISSUE, previous.as_bytes());
        }
    }
    Ok(())
}

fn reissue_for(
    ctx: &Ctx<'_>,
    ticket: EnrollmentTicketId,
) -> Result<Option<(PrincipalId, Signed<rtk_identity::RecoveryAnnouncement>)>> {
    ctx.tx.get(kind::REISSUE_TICKET, &ticket.0)
}

fn reserved_for(
    ctx: &Ctx<'_>,
    ticket: EnrollmentTicketId,
) -> Result<Option<(PrincipalId, PendingReissue)>> {
    if let Some((previous, _)) = reissue_for(ctx, ticket)?
        && let Some(pending) = ctx
            .tx
            .get::<PendingReissue>(kind::PENDING_REISSUE, previous.as_bytes())?
        && pending.ticket.id == ticket
    {
        return Ok(Some((previous, pending)));
    }
    Ok(None)
}

/// Issue a ticket for a new principal of this endpoint's org, its bearer token sealed to
/// `recipient`.
pub(crate) fn issue(
    ctx: &mut Ctx<'_>,
    recipient: X25519Public,
    principal_kind: PrincipalKind,
    custody: KeyCustody,
    lifetime: Option<DurationMs>,
    replacement: Option<[u8; 16]>,
) -> Result<TicketGrant> {
    let (ticket, token, claim_key) =
        issue_for(ctx, principal_kind, custody, lifetime, replacement)?;
    let sealed_token = rtk_crypto::hpke_seal(
        &recipient,
        rtk_identity::TICKET_GRANT_CONTEXT,
        &ticket.id.0,
        token.expose(),
    )?;
    Ok(TicketGrant {
        ticket,
        claim_key,
        sealed_token,
    })
}

/// Issue and record such a ticket, with the key its token is sealed back to. The caller sees to
/// it that the token leaves only sealed: to a native client, or in a link's box.
pub(crate) fn issue_bearer(
    ctx: &mut Ctx<'_>,
    principal_kind: PrincipalKind,
    custody: KeyCustody,
    lifetime: Option<DurationMs>,
) -> Result<(EnrollmentTicket, EnrollmentToken, X25519Public)> {
    issue_for(ctx, principal_kind, custody, lifetime, None)
}

fn issue_for(
    ctx: &mut Ctx<'_>,
    principal_kind: PrincipalKind,
    custody: KeyCustody,
    lifetime: Option<DurationMs>,
    replacement: Option<[u8; 16]>,
) -> Result<(EnrollmentTicket, EnrollmentToken, X25519Public)> {
    let identity = ctx.identity()?;
    // A service is always operated by somebody, and nobody else is: the credential's kind follows
    // from the custody when the ticket is redeemed.
    let (mode, operator) = match (principal_kind, custody) {
        (PrincipalKind::Agent, KeyCustody::PrincipalHeld) => (EnrollmentMode::AgentTicket, None),
        (PrincipalKind::Human, KeyCustody::PrincipalHeld) => {
            (EnrollmentMode::HumanFirstDevice, None)
        }
        (PrincipalKind::Service, KeyCustody::OperatedBy(operator)) => {
            (EnrollmentMode::AgentTicket, Some(operator))
        }
        _ => return Err(Outcome::PolicyDenied.into()),
    };
    let (mut ticket, token) = EnrollmentTicket::issue(
        TicketIssuer::Principal(identity.certificate.statement.principal),
        identity.credential.statement.org,
        None,
        mode,
        ctx.now,
        lifetime.unwrap_or(rtk_types::defaults::TICKET_LIFETIME),
        ctx.rng,
    )?;
    // The ticket ID is random and public. Use a separate opening so the ticket ID
    // itself never has to be published in the directory.
    ticket.principal = Some(PrincipalCredential::id_for_home(
        ticket.org,
        replacement.unwrap_or_else(|| opening(&ticket)),
    ));
    let ticket = match operator {
        Some(operator) => ticket.operated_by(operator)?,
        None => ticket,
    };
    let claim_key = claim_key(ctx)?.public_key();
    ctx.tx.put(kind::ENROLLMENT_TICKET, &ticket.id.0, &ticket)?;
    Ok((ticket, token, claim_key))
}

fn opening(ticket: &EnrollmentTicket) -> [u8; 16] {
    let mut nonce = [0; 16];
    nonce.copy_from_slice(&rtk_crypto::sha256(&ticket.id.0)[..16]);
    nonce
}

/// The recovery signer that `principal`'s first device presents with the ticket, as its binding.
pub fn binding_of(
    principal: PrincipalId,
    presentation: &TicketPresentation,
) -> Option<Signed<crate::RecoveryBinding>> {
    presentation.recovery.as_ref().map(|recovery| Signed {
        statement: crate::RecoveryBinding {
            principal,
            key: recovery.key,
            bound_at: recovery.bound_at,
        },
        signature: recovery.signature,
    })
}

/// Check that the ceremony covers precisely the presented device, controllers
/// and recovery key and render it identically for both authority deployments.
pub fn presentation_rendering(presentation: &TicketPresentation) -> Result<Option<String>> {
    let id = presentation.proof.ticket;
    // A human's first-device ceremony must name exactly the keys presented; the identity
    // crate then checks its confirmation against this library's rendering.
    Ok(match &presentation.ceremony {
        Some(ceremony) => {
            let TypedDecision::FirstDeviceEnrollment(decision) =
                crate::ceremony::decision(&ceremony.proposal)?
            else {
                return Err(Outcome::PolicyDenied.into());
            };
            if decision.ticket != id
                || decision.device != presentation.proof.device
                || decision.device_key != presentation.proof.device_key
                || decision.controllers != presentation.controllers
                || presentation
                    .recovery
                    .as_ref()
                    .is_none_or(|recovery| recovery.key != decision.recovery_key)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            Some(crate::ceremony::render(&ceremony.proposal)?.text)
        }
        None => None,
    })
}

/// Everything a claim has to hold before the ticket it names makes a principal: the ticket, used up
/// by it, whom it enrolls and with which device, as judged at `at`. Nothing is stored.
pub(crate) fn enrollable(
    ctx: &mut Ctx<'_>,
    claim: &TicketClaim,
    at: Timestamp,
) -> Result<(EnrollmentTicket, PrincipalId, rtk_identity::EnrollmentClaim)> {
    let presentation = &claim.presentation;
    let id = presentation.proof.ticket;
    let mut ticket: EnrollmentTicket = ctx
        .tx
        .get(kind::ENROLLMENT_TICKET, &id.0)?
        .ok_or_else(not_usable)?;
    // A re-issuance takes effect only after its objection window closed without a veto
    // from a surviving device or the recovery signer of the principal it replaces (§4.6).
    if let Some((previous, announcement)) = reissue_for(ctx, id)?
        && (crate::departure::expelled(ctx.tx, &ctx.inner.trust, ctx.now, previous)?
            || !matches!(
                crate::identity_journal::recovery_state(
                    ctx.tx,
                    &ctx.inner.trust,
                    at,
                    previous,
                    false,
                    &announcement,
                )?,
                Some(rtk_identity::RecoveryState::Applied { .. })
            ))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    // A member that ended, or a device it lost, brings in nobody with a ticket it got before.
    if !crate::parent_ticket::stands(ctx, &ticket)? {
        return Err(not_usable());
    }
    let key = claim_key(ctx)?;
    let token = rtk_crypto::hpke_open(
        &key,
        rtk_identity::TICKET_CLAIM_CONTEXT,
        &presentation.digest()?,
        &claim.sealed_token,
    )
    .map_err(|_| not_usable())?;
    let token = EnrollmentToken::from_bytes(&token)?;
    let rendering = presentation_rendering(presentation)?;
    let enrolled = ticket.redeem_presentation(
        &token,
        presentation,
        rendering.as_deref(),
        Some(ctx.inner.webauthn()),
        at,
    )?;
    let principal = ticket.principal.ok_or_else(not_usable)?;
    if let Some(binding) = binding_of(principal, presentation) {
        if binding.statement.bound_at > at {
            return Err(Outcome::NotAdmitted.into());
        }
        crate::facts::check_binding(&binding, principal, &presentation.certificate.statement)?;
    }
    if crate::facts::load(ctx.tx, principal)?.is_some()
        || crate::facts::principal_of(ctx.tx, enrolled.device)?.is_some()
    {
        return Err(Outcome::DeviceDuplicate.into());
    }
    Ok((ticket, principal, enrolled))
}

/// End the ticket `id`, as [`Endpoint::cancel_enrollment_ticket`] says.
pub(crate) fn cancel(ctx: &mut Ctx<'_>, id: EnrollmentTicketId) -> Result<Option<PrincipalId>> {
    if let Some((_, approval)) = ctx
        .tx
        .get::<([u8; 32], LinkApproval)>(kind::TICKET_REDEEMED, &id.0)?
    {
        return Ok(Some(approval.certificate.statement.principal));
    }
    if !ctx.tx.exists(kind::ENROLLMENT_TICKET, &id.0)? {
        return Err(Outcome::NotFound.into());
    }
    // A link's use may be on its way for it, and nobody could enroll by that link then.
    if crate::link_enroll::in_use(ctx, id)? {
        return Err(Outcome::CasConflict.into());
    }
    if let Some((previous, pending)) = reserved_for(ctx, id)? {
        pending.cancel_delivery(ctx, previous.as_bytes())?;
    }
    ctx.tx.delete(kind::ENROLLMENT_TICKET, &id.0)?;
    crate::parent_ticket::forget(ctx, id)?;
    Ok(None)
}

impl Endpoint {
    /// On the enrolling device: present `ticket` with this device's locally generated key, as
    /// the first device of the principal the ticket names, with `controllers` as that
    /// principal's controller set and the recovery signer this device generates for it. Only an
    /// endpoint that belongs to no space can take on the new identity, so only such an endpoint
    /// presents a ticket.
    ///
    /// A human's first device enrolls in a ceremony (§4.2, §20.1): the first call proposes it,
    /// naming every key the enrollment creates and `recipient`, the native client the recovery
    /// code will be released to; the presentation follows once the human confirmed exactly that
    /// proposal on a separated channel and authenticated with an authenticator.
    pub async fn present_enrollment_ticket(
        &self,
        ticket: EnrollmentTicket,
        controllers: ControllerSet,
        recipient: Option<X25519Public>,
        confirmation: Option<Signed<CeremonyConfirmation>>,
        authentication: Option<EnrollmentAuthentication>,
    ) -> Result<TicketPresented> {
        let device = self.device();
        self.run(move |ctx| {
            let principal = ticket
                .principal
                .ok_or(SdkError::Outcome(Outcome::Malformed))?;
            if !matches!(
                ticket.mode,
                EnrollmentMode::AgentTicket | EnrollmentMode::HumanFirstDevice
            ) {
                return Err(not_usable());
            }
            if !crate::space::all(ctx.tx)?.is_empty() {
                return Err(Outcome::PolicyDenied.into());
            }
            // The issuer's answer to an earlier presentation may have been lost on its way back.
            // It redeems the ticket for exactly that one, so a repeated attempt presents it again.
            if let Some((_, earlier)) = ctx
                .tx
                .scan::<TicketPresentation>(kind::TICKET_PRESENTED, &[])?
                .into_iter()
                .find(|(_, earlier)| {
                    earlier.proof.ticket == ticket.id
                        && earlier.certificate.statement.principal == principal
                        && earlier.controllers == controllers
                })
            {
                return Ok(TicketPresented::Presentation(Box::new(earlier)));
            }
            // Only the issuer knows whether that exact presentation arrived in time.
            // Locally, expiry prevents making a new one.
            if ctx.now >= ticket.expiry {
                return Err(not_usable());
            }
            // The enrolling device generates the principal's recovery signer (§4.2, §4.6); its
            // code is handed to the human through a ceremony.
            let (recovery_key, _) = crate::recovery_handoff::generate(ctx, principal)?;
            let keys = ctx.inner.keys();
            let key = keys.signing();
            let ceremony = match ticket.mode {
                EnrollmentMode::HumanFirstDevice => {
                    let decision =
                        TypedDecision::FirstDeviceEnrollment(Box::new(FirstDeviceDecision {
                            ticket: ticket.id,
                            device,
                            device_key: key.verifying_key(),
                            controllers: controllers.clone(),
                            recovery_key,
                            recipient: recipient.ok_or(SdkError::Outcome(Outcome::Malformed))?,
                        }));
                    let proposal = crate::ceremony::proposal(
                        principal,
                        &decision,
                        ctx.now,
                        ticket.expiry.min(ctx.now.saturating_add(CEREMONY_LIFETIME)),
                    )?;
                    let proposal = match crate::ceremony::pending(ctx.tx, proposal.id)? {
                        Some(held) if held.expiry > ctx.now => held,
                        _ => {
                            crate::ceremony::keep(ctx.tx, &proposal)?;
                            proposal
                        }
                    };
                    let (Some(confirmation), Some(_)) = (confirmation, &authentication) else {
                        return Ok(TicketPresented::Ceremony(proposal.id));
                    };
                    Some(FirstDeviceCeremony {
                        proposal,
                        confirmation,
                    })
                }
                _ => None,
            };
            // This machine's clock may be behind the one that issued the ticket. The certificate and
            // the recovery signer bound under it carry one date.
            let dated = ctx.now.max(ticket.issued_at);
            let certificate = Signed::sign(
                DeviceCertificate {
                    device,
                    principal,
                    device_key: key.verifying_key(),
                    client_class: ClientClass::Native,
                    key_custody: ticket.custody.clone(),
                    admitted_by: Admitter::Device(device),
                    issued_at: dated,
                },
                key,
            )?;
            let binding = crate::RecoveryBinding {
                principal,
                key: recovery_key,
                bound_at: dated,
            };
            let recovery = RecoverySignerBinding {
                key: recovery_key,
                bound_at: dated,
                signature: key.sign(binding.statement_class(), &binding)?,
            };
            let presentation = TicketPresentation {
                certificate,
                controllers,
                recovery: Some(recovery),
                proof: EnrollmentProof::sign_ticket(ticket.id, device, key)?,
                authentication: ceremony.as_ref().and(authentication),
                ceremony,
            };
            ctx.tx.put(
                kind::TICKET_PRESENTED,
                &presentation.digest()?,
                &presentation,
            )?;
            Ok(TicketPresented::Presentation(Box::new(presentation)))
        })
        .await
    }

    /// On the issuing device: cancel the ticket `id`, so that nobody can enroll with it. Returns
    /// the principal that already did, whom this no longer touches. A ticket this device did not
    /// issue is `not-found`.
    pub async fn cancel_enrollment_ticket(
        &self,
        id: EnrollmentTicketId,
    ) -> Result<Option<PrincipalId>> {
        self.run_changed(move |ctx| cancel(ctx, id)).await
    }

    /// On the issuing device: redeem `claim` once (§4.2). The bearer token sealed back to this
    /// device, the ticket's expiry and single use, and the proof of possession are checked by
    /// `rtk_identity`; then `authority`, the org's identity-authority key this endpoint's own
    /// credential was certified with, certifies the new principal with the controller set the
    /// enrolling device brought, and the principal's facts are recorded here. A repeated claim of
    /// the same presentation returns the same approval; any other claim on a redeemed ticket is
    /// refused.
    pub async fn redeem_enrollment_ticket(
        &self,
        claim: TicketClaim,
        authority: rtk_crypto::SigningKey,
    ) -> Result<LinkApproval> {
        self.redeem_claim(claim, authority, None).await
    }

    /// As [`Self::redeem_enrollment_ticket`]. `at` is for a ticket behind a link, whose use was
    /// taken and judged then.
    pub(crate) async fn redeem_claim(
        &self,
        claim: TicketClaim,
        authority: rtk_crypto::SigningKey,
        at: Option<Timestamp>,
    ) -> Result<LinkApproval> {
        self.run_changed(move |ctx| {
            let identity = ctx.identity()?;
            if identity.authority.key != authority.verifying_key() {
                return Err(Outcome::PolicyDenied.into());
            }
            let presentation = &claim.presentation;
            let id = presentation.proof.ticket;
            // The token is sealed anew each time a claim is made; what it is bound to decides.
            let digest = presentation.digest()?;
            if let Some((redeemed, approval)) = ctx
                .tx
                .get::<([u8; 32], LinkApproval)>(kind::TICKET_REDEEMED, &id.0)?
            {
                return if redeemed == digest {
                    Ok(approval)
                } else {
                    Err(not_usable())
                };
            }
            if at.is_none() && crate::link_enroll::behind_link(ctx, id)? {
                return Err(not_usable());
            }
            let at = at.unwrap_or(ctx.now);
            // Two clocks never agree exactly. A claim that only its dates keep from counting is
            // told so, and its device asks again; nothing is taken from the ticket.
            let dated = dated(presentation);
            if dated > at && enrollable(ctx, &claim, dated).is_ok() {
                return Err(if dated.is_ahead_of(at) {
                    SdkError::ClocksApart
                } else {
                    SdkError::DatedAhead
                });
            }
            let (ticket, principal, enrolled) = enrollable(ctx, &claim, at)?;
            let reissue = reissue_for(ctx, ticket.id)?;
            let reserved = if let Some((previous, _)) = &reissue {
                ctx.tx
                    .get::<PendingReissue>(kind::PENDING_REISSUE, previous.as_bytes())?
                    .filter(|pending| pending.ticket.id == ticket.id)
                    .map(|pending| pending.home_nonce)
            } else {
                None
            };
            let nonce = reserved.unwrap_or_else(|| opening(&ticket));
            let added = match &reissue {
                // Whose agent it is outlasts the loss of its keys.
                Some((previous, _)) => crate::facts::load(ctx.tx, *previous)?
                    .map(|facts| facts.credential.statement)
                    .map(|held| crate::AddedAgent {
                        agent_of: held.agent_of,
                        may_add_agents: held.may_add_agents,
                        asked_by: None,
                    })
                    .unwrap_or_default(),
                None => crate::parent_ticket::added(ctx, ticket.id)?,
            };
            PrincipalCredential::check_home(principal, ticket.org, Some(nonce))?;
            let credential = Signed::sign(
                PrincipalCredential {
                    agent_of: added.agent_of,
                    may_add_agents: added.may_add_agents,
                    recovery_receipts: Vec::new(),
                    external_roles: Vec::new(),
                    enrollment_passkey: presentation
                        .authentication
                        .as_ref()
                        .filter(|_| ticket.mode == EnrollmentMode::HumanFirstDevice)
                        .and_then(|auth| rtk_proto::PasskeyKind::from_assertion(&auth.assertion)),
                    reissued: reissue.is_some(),
                    home_nonce: Some(nonce),
                    principal_id: principal,
                    kind: match (ticket.mode, &ticket.custody) {
                        (EnrollmentMode::HumanFirstDevice, _) => PrincipalKind::Human,
                        (_, KeyCustody::OperatedBy(_)) => PrincipalKind::Service,
                        _ => PrincipalKind::Agent,
                    },
                    org: identity.credential.statement.org,
                    handle: None,
                    controller_set: Some(presentation.controllers.clone()),
                    objection_windows: rtk_proto::ObjectionWindows::issued(
                        ctx.bounds()?.controller_objection_window(),
                        ctx.now,
                    ),
                    issued_at: ctx.now,
                    expiry: ctx
                        .now
                        .saturating_add(rtk_identity::CREDENTIAL_LIFETIME)
                        .min(identity.authority.expiry),
                },
                &authority,
            )?;
            let facts = PrincipalFacts {
                credential: credential.clone(),
                authority: identity.authority.clone(),
                chain: vec![ChainEntry {
                    proof: rtk_identity::DeviceProof::Enrollment,
                    certificate: presentation.certificate.clone(),
                    signer: enrolled.device_key,
                }],
                recovery_key: presentation.recovery.as_ref().map(|recovery| recovery.key),
                recovery_binding: binding_of(principal, presentation),
                recovery_changes: Vec::new(),
                kt: Vec::new(),
                removals: Vec::new(),
                rotations: Vec::new(),
            };
            crate::facts::record(ctx.tx, &ctx.inner.trust, ctx.now, facts.clone())?;
            let from = reissue.as_ref().map(|(previous, _)| *previous);
            crate::probation::inherit(ctx, principal, from.or(added.agent_of), &authority)?;
            let approval = LinkApproval {
                certificate: presentation.certificate.clone(),
                certificate_signer: enrolled.device_key,
                credential,
                authority: identity.authority,
                facts: rtk_codec::to_vec(&facts)?,
            };
            if let Some((previous, _)) = reserved_for(ctx, id)? {
                ctx.tx.delete(kind::PENDING_REISSUE, previous.as_bytes())?;
            }
            ctx.tx.put(kind::ENROLLMENT_TICKET, &id.0, &ticket)?;
            ctx.tx
                .put(kind::TICKET_REDEEMED, &id.0, &(digest, approval.clone()))?;
            note!(
                Info,
                Step::Enrollment,
                "enrollment ticket redeemed",
                principal,
                device = presentation.certificate.statement.device,
                reissue = reissue.is_some()
            );
            Ok(approval)
        })
        .await
    }
}

/// The latest date the presenting device gave what it signed: its certificate, the recovery signer
/// bound with that, and its person's confirmation.
pub(crate) fn dated(presentation: &TicketPresentation) -> Timestamp {
    let certified = presentation.certificate.statement.issued_at;
    let bound = presentation.recovery.as_ref().map(|value| value.bound_at);
    let confirmed = presentation
        .ceremony
        .as_ref()
        .map(|value| value.confirmation.statement.confirmed_at);
    certified.max(bound.max(confirmed).unwrap_or(certified))
}

/// Whether `approval` certifies exactly a certificate this device presented with a ticket.
pub(crate) fn presented(ctx: &Ctx<'_>, approval: &LinkApproval) -> Result<bool> {
    Ok(ctx
        .tx
        .scan::<TicketPresentation>(kind::TICKET_PRESENTED, &[])?
        .into_iter()
        .any(|(_, presentation)| {
            presentation.certificate == approval.certificate
                && presentation.proof.device_key == approval.certificate_signer
        }))
}
