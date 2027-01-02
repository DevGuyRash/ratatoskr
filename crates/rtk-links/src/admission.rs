//! Sealed airlock requests and admission ceremonies. Identity owns checks (a)–(f) and
//! verified join-consent; this module binds those decisions to the pending request.
use crate::{Error, Result, discovery::RateDecision};
use rtk_crypto::{HpkeEnvelope, Rng, X25519Public, X25519Secret};
use rtk_identity::{AdmissionRequest, DeviceSet, EndpointAdmissionPolicy, VerifiedJoinConsent};
use rtk_proto::{
    CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, KeyPackageRef,
    Proposal, Signed,
};
use rtk_types::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use zeroize::{Zeroize, Zeroizing};

const INFO: &[u8] = b"ratatoskr.join-request/1";
const MAX_REQUEST: usize = 64 * 1024;

/// The secret is held only by the authenticated admit/invite holder endpoints. The SDK
/// distributes it via its sealed key-control path; changing that set always generates a
/// fresh key before publishing the next card/L0 page.
pub struct AdmissionKey {
    secret: X25519Secret,
    holders: BTreeSet<PrincipalId>,
}
impl AdmissionKey {
    pub fn new(secret: X25519Secret, holders: BTreeSet<PrincipalId>) -> Result<Self> {
        if holders.is_empty() {
            return Err(Error::denied());
        }
        Ok(Self { secret, holders })
    }
    pub fn public_key(&self) -> X25519Public {
        self.secret.public_key()
    }
    /// Persist the current key through `KeyStore::put_agreement_key` after creation or
    /// rotation. The opaque key cannot be logged or serialized as plaintext.
    pub fn key_for_store(&self) -> &X25519Secret {
        &self.secret
    }
    pub fn rotate(&mut self, holders: BTreeSet<PrincipalId>, rng: &mut dyn Rng) -> Result<bool> {
        if holders.is_empty() {
            return Err(Error::denied());
        }
        if holders == self.holders {
            return Ok(false);
        }
        self.secret = X25519Secret::generate(rng);
        self.holders = holders;
        Ok(true)
    }
    pub fn open(
        &self,
        holder: PrincipalId,
        request: &SealedJoinRequest,
    ) -> Result<UntrustedJoinRequest> {
        if !self.holders.contains(&holder) || request.envelope.ciphertext.len() > MAX_REQUEST {
            return Err(not_admitted());
        }
        let aad = rtk_codec::to_vec(&(request.id, request.space, request.requester, request.at))?;
        let plain = rtk_crypto::hpke_open(&self.secret, INFO, &aad, &request.envelope)
            .map_err(|_| not_admitted())?;
        let mut payload: RequestPayload = rtk_codec::from_slice_with_limits(
            &plain,
            rtk_codec::Limits {
                max_size: MAX_REQUEST,
                max_depth: 8,
                max_seq_len: MAX_REQUEST,
            },
        )
        .map_err(|_| not_admitted())?;
        Ok(UntrustedJoinRequest {
            request: request.clone(),
            note: Zeroizing::new(std::mem::take(&mut payload.note)),
            key_package: payload.key_package,
            client_class: payload.client_class,
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedJoinRequest {
    pub id: RequestId,
    pub requester: PrincipalId,
    pub space: SpaceId,
    pub at: Timestamp,
    pub envelope: HpkeEnvelope,
}
#[derive(Serialize, Deserialize)]
struct RequestPayload {
    note: String,
    key_package: KeyPackageRef,
    client_class: ClientClass,
}
impl Drop for RequestPayload {
    fn drop(&mut self) {
        self.note.zeroize();
    }
}
pub struct UntrustedJoinRequest {
    pub request: SealedJoinRequest,
    pub note: Zeroizing<String>,
    pub key_package: KeyPackageRef,
    pub client_class: ClientClass,
}

#[allow(clippy::too_many_arguments)]
pub fn seal_request(
    id: RequestId,
    space: SpaceId,
    requester: PrincipalId,
    note: Zeroizing<String>,
    key_package: KeyPackageRef,
    client_class: ClientClass,
    key: &X25519Public,
    now: Timestamp,
) -> Result<SealedJoinRequest> {
    if note.len() > MAX_REQUEST - 1024 {
        return Err(Error::malformed());
    }
    let aad = rtk_codec::to_vec(&(id, space, requester, now))?;
    let payload = RequestPayload {
        note: note.to_string(),
        key_package,
        client_class,
    };
    let plain = Zeroizing::new(rtk_codec::to_vec(&payload)?);
    Ok(SealedJoinRequest {
        id,
        space,
        requester,
        at: now,
        envelope: rtk_crypto::hpke_seal(key, INFO, &aad, &plain)?,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AirlockState {
    Pending,
    Admitted,
    Ended,
    Contradicted,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Airlock {
    request: SealedJoinRequest,
    until: Timestamp,
    state: AirlockState,
}
impl Airlock {
    /// Broker admission uses authenticated visibility, join-policy and rate decisions.
    pub fn submit(
        request: SealedJoinRequest,
        visibility: Discoverability,
        policy: &rtk_policy::JoinPolicy,
        rates: RateDecision,
        probation_allows: bool,
        now: Timestamp,
        operational: &rtk_types::OperationalDefaults,
    ) -> Result<Self> {
        operational
            .validate()
            .map_err(|o| crate::Error::new(o, "operational settings"))?;
        if !rates.allowed()
            || !probation_allows
            || visibility == Discoverability::Private
            || request.at > now.saturating_add(crate::machine::MAX_CLOCK_SKEW)
            || request.envelope.ciphertext.len() > MAX_REQUEST
            || rtk_policy::evaluate_join_policy(policy, true).0
                == rtk_policy::JoinDecision::NotAdmitted
        {
            return Err(not_admitted());
        }
        let until = now
            .checked_add(operational.airlock_window)
            .ok_or_else(not_admitted)?;
        if now >= until {
            return Err(not_admitted());
        }
        Ok(Self {
            request,
            until,
            state: AirlockState::Pending,
        })
    }
    pub fn state(&self, now: Timestamp) -> AirlockState {
        if self.state == AirlockState::Pending && now >= self.until {
            AirlockState::Ended
        } else {
            self.state
        }
    }
    pub fn decline(&mut self) {
        if self.state == AirlockState::Pending {
            self.state = AirlockState::Ended;
        }
    }
    pub fn pending(&self, now: Timestamp) -> Result<()> {
        if self.state(now) != AirlockState::Pending {
            return Err(not_admitted());
        }
        Ok(())
    }
    /// Checks the same admission validator every MLS endpoint uses. The returned consent
    /// goes to Group::add_member; the caller persists this state with that MLS transaction.
    pub fn approve(
        &mut self,
        opened: &UntrustedJoinRequest,
        request: &AdmissionRequest,
        policy: &EndpointAdmissionPolicy,
        ceremony: Option<&VerifiedCeremony>,
        now: Timestamp,
    ) -> Result<VerifiedJoinConsent> {
        self.pending(now)?;
        if opened.request != self.request
            || request.space != self.request.space
            || request.certificate.statement.principal != self.request.requester
            || request.key_package_ref != opened.key_package
            || request.certificate.statement.client_class != opened.client_class
        {
            return Err(not_admitted());
        }
        let context = AdmissionContext::Request {
            request: self.request.id,
            space: self.request.space,
            requester: self.request.requester,
            key: request.certificate.statement.device_key.to_bytes(),
            key_package: request.key_package_ref,
        };
        if request.label == ConfidentialityLabel::HostConfidential {
            require_ceremony(
                ceremony,
                &context,
                CeremonyClass::HostConfidentialJoin,
                request.committer.statement.committer_principal,
                now,
            )?;
        }
        rtk_identity::validate_add_commit(request, policy, now)?;
        let consent = request.join_consent.clone().ok_or_else(not_admitted)?;
        self.state = AirlockState::Admitted;
        Ok(consent)
    }
    /// A received Add failing endpoint admission contradicts the space, even if an earlier
    /// local approval succeeded. No epoch/Welcome may be applied on this path.
    pub fn validate_commit(
        &mut self,
        request: &AdmissionRequest,
        policy: &EndpointAdmissionPolicy,
        now: Timestamp,
    ) -> Result<()> {
        if request.space != self.request.space
            || request.certificate.statement.principal != self.request.requester
            || rtk_identity::validate_add_commit(request, policy, now).is_err()
        {
            self.state = AirlockState::Contradicted;
            return Err(Error::new(
                Outcome::NotAdmitted,
                "admission commit rejected",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdmissionContext {
    Request {
        request: RequestId,
        space: SpaceId,
        requester: PrincipalId,
        key: [u8; 32],
        key_package: KeyPackageRef,
    },
    Ticket {
        link: LinkId,
        verb: crate::LinkVerb,
        space: SpaceId,
        principal: PrincipalId,
        device: DeviceId,
        key: [u8; 32],
        key_package: Option<KeyPackageRef>,
    },
}
pub struct VerifiedCeremony {
    context: AdmissionContext,
    class: CeremonyClass,
    approver: PrincipalId,
    expiry: Timestamp,
}
/// The code both sides of an admission compare over a channel the host does not control: 80 bits
/// over everything the admission binds. The host can search for a KeyPackage that gives a code it
/// was shown, so the code has to be longer than what such a search reaches while the link lives.
pub fn comparison_code(context: &AdmissionContext) -> Result<String> {
    let digest = rtk_proto::tagged_digest("ratatoskr.link.admission-code/2", context)?;
    let code = data_encoding::BASE32_NOPAD.encode(&digest[..10]);
    let groups: Vec<_> = (0..16).step_by(4).map(|at| &code[at..at + 4]).collect();
    Ok(groups.join("-"))
}
pub fn render_ceremony(context: &AdmissionContext) -> Result<String> {
    let subject = match context {
        AdmissionContext::Request {
            space, requester, ..
        } => format!("Admit principal {requester} to space {space}, as it requested."),
        AdmissionContext::Ticket {
            link,
            verb: crate::LinkVerb::Enroll,
            principal,
            device,
            ..
        } => format!(
            "Enroll device {device} as new principal {principal}, through enrollment link {link}."
        ),
        AdmissionContext::Ticket {
            link,
            space,
            principal,
            device,
            ..
        } => format!(
            "Admit device {device} of principal {principal} to space {space} as a guest, through join link {link}. A guest reads every thread from now on."
        ),
    };
    Ok(format!(
        "{subject} Approve only after comparing code {} with the person at that device, over a channel the host does not control.\nDevice binding: {}\n",
        comparison_code(context)?,
        data_encoding::BASE64URL_NOPAD.encode(&rtk_codec::to_vec(context)?)
    ))
}
/// Whether `confirmation` proves `proposal` for `context` at `now`. Whoever dated `now` has another
/// clock than the human's devices, so it is compared with the expiry and with no date of theirs.
pub fn verify_ceremony(
    proposal: &Proposal,
    confirmation: Option<&Signed<CeremonyConfirmation>>,
    devices: &DeviceSet,
    context: &AdmissionContext,
    now: Timestamp,
) -> Result<VerifiedCeremony> {
    verify_separated(proposal, confirmation, devices, context, now, false)
}
/// [`verify_ceremony`] for a caller that has the person's controllers and where their agents run:
/// `touched` says that it verified the security key's own signature in the confirmation, and that
/// no agent reaches the session it was given in (§25 B3).
pub fn verify_separated(
    proposal: &Proposal,
    confirmation: Option<&Signed<CeremonyConfirmation>>,
    devices: &DeviceSet,
    context: &AdmissionContext,
    now: Timestamp,
    touched: bool,
) -> Result<VerifiedCeremony> {
    let signed = confirmation.ok_or_else(|| Error::ceremony(proposal.id))?;
    devices
        .device(signed.statement.device)
        .filter(|d| d.is_active())
        .ok_or_else(not_admitted)?;
    // A phone can rotate between comparing and sequencing, and its clock
    // need not agree with the sequencer. The signed proposal, not that clock,
    // fixes the decision. Removal still disqualifies the whole device.
    let c = devices
        .keys_of(signed.statement.device)
        .find_map(|key| signed.verify(&key).ok())
        .ok_or_else(|| {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Admission,
                "no key held by the confirming device signed the admission",
                device = signed.statement.device
            );
            not_admitted()
        })?;
    let rendered = render_ceremony(context)?;
    if !matches!(
        proposal.class,
        CeremonyClass::ApproveOnRedeem | CeremonyClass::HostConfidentialJoin
    ) || proposal.principal != devices.principal()
        || proposal.decision != rtk_codec::to_vec(context)?
        || c.proposal != proposal.id
        || c.class != proposal.class
        || c.decision != CeremonyDecision::Confirm
        || now >= proposal.expiry
        || c.confirmed_at < proposal.created_at
        || c.confirmed_at >= proposal.expiry
        || c.rendered != rtk_proto::rendered_digest(proposal, &rendered)?
        || match c.channel {
            CeremonyChannel::SeparateDevice => false,
            CeremonyChannel::HardwareAuthenticator(_) => !touched,
            CeremonyChannel::SharedShell => true,
        }
    {
        return Err(not_admitted());
    }
    Ok(VerifiedCeremony {
        context: context.clone(),
        class: proposal.class,
        approver: proposal.principal,
        expiry: proposal.expiry,
    })
}
pub(crate) fn require_ceremony(
    c: Option<&VerifiedCeremony>,
    context: &AdmissionContext,
    class: CeremonyClass,
    approver: PrincipalId,
    now: Timestamp,
) -> Result<()> {
    if c.is_none_or(|c| {
        &c.context != context || c.class != class || c.approver != approver || now >= c.expiry
    }) {
        return Err(not_admitted());
    }
    Ok(())
}
pub(crate) fn not_admitted() -> Error {
    Error::new(Outcome::NotAdmitted, "not admitted")
}
