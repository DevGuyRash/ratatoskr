//! Ceremony proposals, their rendering and digest, and completion (§20.1, decision B3).
//!
//! A machine path that reaches a decision only a human may make gets `ceremony-required` with a
//! proposal ID; the proposal and its typed decision are kept here so a conforming ceremony
//! client can complete it. Rendering is this module's alone and uses only the proposal's typed
//! fields with fixed wording per class: no text from a peer, a bridge, a model or a requester's
//! prose ever reaches it. The confirmation signs [`rtk_proto::rendered_digest`] of exactly that
//! rendering, so what is shown is what is signed. The same rendering and digest serve every
//! surface (the C ABI wraps them).
//!
//! A ceremony is complete only when all four conditions hold (INV-CER-8): the confirmation came
//! from a channel the agent cannot drive (a separate device of the human, or a hardware
//! authenticator's user-presence step), the rendering is this module's, the confirmation signs
//! its digest, and it was given within the proposal's lifetime by an active device of the human
//! the proposal names.

use rtk_identity::DeviceSet;
use rtk_proto::{
    ApprovalScope, CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision,
    Proposal, Signed,
};
use rtk_types::{
    ClientClass, ControllerSeparation, DeviceId, Generation, KeyCustody, Outcome, PrincipalId,
    ProposalId, RequestId, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

use crate::endpoint::{Ctx, Endpoint};
use crate::error::{Result, SdkError};
use crate::store::{Tx, kind};

/// The typed decision of a proposal this library owns, one shape per ceremony class. Only these
/// fields are ever rendered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum TypedDecision {
    /// A declared, ledgered recording of a call at the confirming principal's endpoint (§6.14).
    #[cfg(feature = "calls")]
    CallRecording(crate::calls::CallRecordingDecision),
    /// CER-6b for newly declared plaintext recipients, bound to the sequenced change.
    EgressExpansion {
        space: SpaceId,
        changes: Vec<crate::EgressGrowth>,
    },
    /// An outgoing invitation is a proposal; it carries no Welcome or group key.
    OutgoingInvitation {
        invitation: Box<Signed<crate::Invitation>>,
    },
    /// Exact source selection for a derived space, awaiting export approval.
    SpaceFork {
        sources: Vec<rtk_types::MessageRef>,
        destination: SpaceId,
        policy: Box<crate::SpacePolicy>,
        group: rtk_mls::GroupPolicy,
    },
    /// Exact identity mutation awaiting a separated confirmation (§20.1).
    Identity(crate::identity_ops::IdentityDecision),
    /// CER-2: a statement nobody signed yet, for this principal's controllers to sign (§12.9). Their
    /// signatures complete it, and no confirmation of a device does.
    ControllerStatement(Box<rtk_proto::ControllerStatementBody>),
    /// CER-2a: a bounded target-side mention-pull allowance.
    MentionPull {
        space: SpaceId,
        sender: PrincipalId,
        generation: u64,
        expires: Timestamp,
    },
    /// CER-4: an approval whose registry entry requires a human.
    HumanApproval(HumanApprovalDecision),
    /// CER-6b: sending into a membership that grew under `expansion: hold`.
    DestinationGrowth(GrowthDecision),
    /// CER-3a: an individual request or offer for this principal.
    Incoming(Box<crate::Inquiry>),
    /// CER-3a: answering an `ask` from the airlock with a join.
    AirlockAsk(Box<AirlockDecision>),
    /// CER-3b: accepting an introduction.
    IntroductionAccept(IntroductionDecision),
    /// CER-7c: acknowledging a contradiction.
    AcknowledgeContradiction(ContradictionDecision),
    Reinitialize(crate::ReinitializationDecision),
    /// Appoint a fresh destination. Each member still has to join separately.
    FreshAppointment(
        rtk_broker::succession::fresh::Plan,
        Option<rtk_broker::blob::FileRecovery>,
    ),
    FreshMembership(rtk_broker::succession::fresh::Plan, u64),
    /// CER-7c. Appoint a replacement at the verified tip (§18.4).
    Succession {
        previous: rtk_proto::BrokerId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inspected_at: Option<Timestamp>,
        /// What the inspection said about the files of earlier messages.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        files: Option<rtk_broker::blob::FileRecovery>,
        rule: String,
        statement: rtk_delivery::SuccessionStatement,
    },
    /// CER-7d: acknowledging an evidence-gap decision.
    AcknowledgeEvidenceGap(EvidenceGapDecision),
    /// CER-7d: what is recorded about a request whose evidence has a gap.
    ReconcileEvidenceGap(GapResolution),
    /// Local enrollment recovery handoff. Only the public recovery verifier and, when the code
    /// is released through an API, the key of the native client it is sealed to are rendered.
    RecoverySetup(RecoverySetupDecision),
    /// A human's first-device enrollment (§4.2, §20.1).
    FirstDeviceEnrollment(Box<crate::identity_ticket::FirstDeviceDecision>),
    /// CER-3: admitting one device after comparing codes with it over a channel the host does not
    /// control: a redeemed link's (§13.5, §13.8), or a join request's (§13.9). `rtk-links` owns
    /// what is compared and its rendering, and every member checks the confirmation there.
    Admission(rtk_links::admission::AdmissionContext),
    /// CER-7a: taking a restored broker's loss as it is (§4.6, §19).
    AcknowledgeRegression(crate::Regression),
}

/// A completed admission ceremony as the members who check the Add receive it: what was shown,
/// and the committer's confirmation of exactly that.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionApproval {
    pub proposal: Proposal,
    pub confirmation: Signed<CeremonyConfirmation>,
}
impl AdmissionApproval {
    /// The ceremony this proves, for `context` and a human whose devices are `devices`. A device
    /// of theirs that is not known here yet is an input to wait for: they may have linked it since.
    pub(crate) fn verify(
        &self,
        ctx: &Ctx<'_>,
        devices: &DeviceSet,
        context: &rtk_links::admission::AdmissionContext,
        now: Timestamp,
    ) -> Result<rtk_links::admission::VerifiedCeremony> {
        let confirmed = &self.confirmation.statement;
        let separate = !matches!(confirmed.channel, CeremonyChannel::HardwareAuthenticator(_))
            || touched(ctx, devices.principal(), confirmed, now)? != ControllerSeparation::Cc3;
        self.verified(devices, context, now, separate)
    }

    /// [`Self::verify`] for an Add that the space sequenced at `at`, by every member, whenever it
    /// reads it. A touch that this one cannot verify is an input to wait for too: the human's
    /// device admitted nobody before it could, and their journal may not have come this far here.
    pub(crate) fn verify_sequenced(
        &self,
        ctx: &Ctx<'_>,
        devices: &DeviceSet,
        context: &rtk_links::admission::AdmissionContext,
        at: Timestamp,
    ) -> Result<rtk_links::admission::VerifiedCeremony> {
        let confirmed = &self.confirmation.statement;
        if matches!(confirmed.channel, CeremonyChannel::HardwareAuthenticator(_))
            && !touched_by(ctx, devices.principal(), confirmed, at)?
        {
            return Err(Outcome::PolicyInputStale.into());
        }
        self.verified(devices, context, at, true)
    }

    fn verified(
        &self,
        devices: &DeviceSet,
        context: &rtk_links::admission::AdmissionContext,
        now: Timestamp,
        separate: bool,
    ) -> Result<rtk_links::admission::VerifiedCeremony> {
        if devices.device(self.confirmation.statement.device).is_none() {
            return Err(Outcome::PolicyInputStale.into());
        }
        rtk_links::admission::verify_separated(
            &self.proposal,
            Some(&self.confirmation),
            devices,
            context,
            now,
            separate,
        )
        .map_err(|_| Outcome::NotAdmitted.into())
    }
}

/// What a recovery-setup proposal releases: the code of the recovery signer `key` and, when the
/// code is released through an API, the native client `recipient` it is sealed to. A proposal
/// naming no client keeps the shape proposed before clients were named, with the same encoding
/// and so the same proposal ID; both shapes are read (`rtk_broker::wire::compat`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RecoverySetupDecision {
    /// The recovery signer's public key.
    pub key: rtk_crypto::VerifyingKey,
    /// The native client the code is sealed to, when it is released through an API.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient: Option<rtk_crypto::X25519Public>,
}

impl<'de> Deserialize<'de> for RecoverySetupDecision {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        use rtk_broker::wire::compat;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            key: rtk_crypto::VerifyingKey,
            #[serde(default)]
            recipient: compat::Newer<Option<rtk_crypto::X25519Public>>,
        }
        let fields: Fields = compat::fields(deserializer)?;
        Ok(RecoverySetupDecision {
            key: fields.key,
            recipient: fields.recipient.0,
        })
    }
}

impl TypedDecision {
    fn class(&self) -> CeremonyClass {
        match self {
            #[cfg(feature = "calls")]
            TypedDecision::CallRecording(_) => CeremonyClass::DestinationGrowth,
            TypedDecision::OutgoingInvitation { .. } => CeremonyClass::AirlockAsk,
            TypedDecision::SpaceFork { .. } => CeremonyClass::HumanApproval,
            TypedDecision::Identity(decision) => decision.class(),
            TypedDecision::RecoverySetup(_) | TypedDecision::FirstDeviceEnrollment(_) => {
                CeremonyClass::FirstDeviceEnrollment
            }
            TypedDecision::MentionPull { .. } => CeremonyClass::ConsentLoosening,
            TypedDecision::ControllerStatement(body) => controller_class(body),
            TypedDecision::HumanApproval(_) => CeremonyClass::HumanApproval,
            TypedDecision::EgressExpansion { .. } => CeremonyClass::DestinationGrowth,
            TypedDecision::DestinationGrowth(_) => CeremonyClass::DestinationGrowth,
            TypedDecision::Incoming(_) | TypedDecision::AirlockAsk(_) => CeremonyClass::AirlockAsk,
            TypedDecision::IntroductionAccept(_) => CeremonyClass::IntroductionAccept,
            TypedDecision::AcknowledgeContradiction(_)
            | TypedDecision::Reinitialize(_)
            | TypedDecision::FreshMembership(..)
            | TypedDecision::FreshAppointment(..)
            | TypedDecision::Succession { .. } => CeremonyClass::AcknowledgeContradiction,
            TypedDecision::AcknowledgeEvidenceGap(_) | TypedDecision::ReconcileEvidenceGap(_) => {
                CeremonyClass::AcknowledgeEvidenceGap
            }
            TypedDecision::Admission(context) => match context {
                rtk_links::admission::AdmissionContext::Ticket { .. } => {
                    CeremonyClass::ApproveOnRedeem
                }
                rtk_links::admission::AdmissionContext::Request { .. } => {
                    CeremonyClass::HostConfidentialJoin
                }
            },
            TypedDecision::AcknowledgeRegression(_) => CeremonyClass::AcknowledgeRecovery,
        }
    }

    /// The bytes a proposal carries. An admission's are its context alone, which is what
    /// `rtk-links` checks a confirmation against.
    fn encode(&self) -> Result<Vec<u8>> {
        Ok(match self {
            TypedDecision::Admission(context) => rtk_codec::to_vec(context)?,
            _ => rtk_codec::to_vec(self)?,
        })
    }

    fn decode(proposal: &Proposal) -> Result<Self> {
        let limits = rtk_codec::Limits {
            max_size: 1 << 20,
            max_depth: 16,
            max_seq_len: 4096,
        };
        let bytes = &proposal.decision;
        match proposal.class {
            CeremonyClass::ApproveOnRedeem | CeremonyClass::HostConfidentialJoin => {
                rtk_codec::from_slice_with_limits(bytes, limits).map(TypedDecision::Admission)
            }
            _ => rtk_codec::from_slice_with_limits(bytes, limits),
        }
        .map_err(|_| SdkError::Outcome(Outcome::Malformed))
    }
}

/// One device added to a space's membership, as the growth decision shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddedDevice {
    /// The device.
    pub device: DeviceId,
    /// Its principal.
    pub principal: PrincipalId,
    /// Whether the principal is new to the space (otherwise: a new device of a member).
    pub new_principal: bool,
    /// The device's client class.
    pub client_class: ClientClass,
    /// Who holds its key.
    pub key_custody: KeyCustody,
    /// How it came to act for its principal: which device approved it, or what stood in for one
    /// (§4.5). Absent where its principal's device history is not held here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<rtk_labels::ux::MembershipEvent>,
}

/// What grew in a space's membership since the human last sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrowthDecision {
    /// The space.
    pub space: SpaceId,
    /// The membership generation being confirmed.
    pub membership_generation: u64,
    /// Devices added.
    pub added: Vec<AddedDevice>,
    /// Devices removed.
    pub removed: Vec<DeviceId>,
    /// Somebody else made the transparent space public (§6.2).
    pub public: bool,
}

/// Joining a space whose invitation waits in the airlock.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirlockDecision {
    /// Archive mode bound to the signed invitation, distinct from member re-sharing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub archived: bool,
    /// A partner is already present according to the signed invitation.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shared_with_partner: bool,
    /// Pinned from the signed invitation, absent for home and older proposals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub foreign_sequencer: Option<rtk_proto::BrokerId>,
    /// The space.
    pub space: SpaceId,
    /// Who invited.
    pub inviter: crate::Who,
    /// Whether it is a direct space with the inviter.
    pub direct: bool,
    pub invitation_digest: [u8; 32],
    pub policy: crate::SpacePolicy,
}

/// Accepting an introduction from the airlock: a principal sharing no space with this one
/// proposes a direct space.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntroductionDecision {
    /// Pinned from the signed invitation, absent for home and older proposals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub foreign_sequencer: Option<rtk_proto::BrokerId>,
    /// The introducing principal.
    pub sender: crate::Who,
    pub invitation_digest: [u8; 32],
    /// The proposed direct space.
    pub space: SpaceId,
}

pub use rtk_proto::HumanApprovalDecision;

/// Acknowledging a contradicted space.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContradictionDecision {
    /// The space.
    pub space: SpaceId,
    /// The kind of conflicting evidence.
    pub evidence: String,
    /// Its digest: evidence found later is another decision.
    pub digest: [u8; 32],
    /// Where the evidence names nobody, whose statement or act this device disagreed with.
    pub disputed: BTreeSet<PrincipalId>,
}

/// Acknowledging an `outcome-unknown: evidence-gap` decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceGapDecision {
    /// The space.
    pub space: SpaceId,
    /// The request.
    pub request: RequestId,
}

pub use rtk_proto::GapResolution;

/// A proposal with its rendering: exactly the text a conforming client shows and the digest its
/// confirmation signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedProposal {
    /// The proposal.
    pub proposal: Proposal,
    /// The rendered decision, plain text.
    pub text: String,
    /// The digest a confirmation signs.
    pub digest: rtk_proto::RenderedDigest,
}

/// How a completed ceremony is labeled (§20.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CeremonyLabel {
    /// Confirmed on a channel the agent cannot drive.
    Separated,
    /// Confirmed from a shell on a CC-3 host: "without a separated confirmation".
    WithoutSeparatedConfirmation,
    /// Likewise, and a security key shows that somebody was there. An agent may have changed what
    /// they were shown (§25 B3).
    WithoutSeparatedConfirmationButPresent,
}

/// Whether a decision accepts a confirmation without a separated channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Separation {
    /// CC-1 or CC-2 required: a shell confirmation is refused (`separation-required`).
    Required,
    /// A shell confirmation completes, labeled "without a separated confirmation".
    Labeled,
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A controller key as a ceremony shows it: its identifier.
fn render_key(key: &rtk_proto::KeyMaterial) -> String {
    key.id()
        .map_or_else(|_| "unreadable".to_owned(), |id| hex(id.as_bytes()))
}

/// Whom this device's own evidence does not convict, and whom it disagreed with all the same (§7.7).
fn render_disputed(members: &BTreeSet<PrincipalId>) -> String {
    let mut text = String::new();
    for member in members {
        text.push_str(&format!("This device disagreed with a statement or a change of principal {member}. That proves nothing against them: the broker, another member or this device can be what is wrong.\n"));
    }
    text
}

fn binding_vote(statement: &rtk_delivery::SuccessionStatement) -> String {
    let mut text = String::new();
    if let Some(choice) = &statement.selection {
        let voters = choice
            .voters
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        text.push_str(&format!(
            "Attempt {} needs the votes of {voters}. ",
            choice.attempt
        ));
    }
    text.push_str("Your vote binds you until the named server issues a signed receipt that this decision has never begun and never will. There is no timeout. If that server is lost, recover it or start a separate conversation without claiming to continue this one. Appoint it?\n");
    text
}

fn invitation_route(
    text: &mut String,
    shared: bool,
    inviter: &crate::Who,
    foreign: Option<rtk_proto::BrokerId>,
) {
    if let Some(id) = foreign {
        text.push_str(&crate::operator_labels::exposure(true, id));
        text.push('\n');
    } else if shared || (!inviter.same_org && inviter.credential.is_some()) {
        if shared {
            text.push_str("The inviter shares this space with a partner organization. ");
        }
        // The inviter can live across the link even when this server
        // sequences the space. Two organizations can also share one server.
        text.push_str("When sharing across servers, both operators handle traffic. ");
        text.push_str(crate::PARTNER_EXPOSURE);
        text.push(' ');
        text.push_str(crate::GUEST_ROUTE);
        text.push('\n');
    }
}

fn render_decision(proposal: &Proposal, decision: &TypedDecision) -> Result<String> {
    let mut text = String::new();
    match decision {
        // Whole, without this module's ending: the members compare exactly this text.
        TypedDecision::Admission(context) => {
            return rtk_links::admission::render_ceremony(context)
                .map_err(|error| rtk_types::HasOutcome::outcome(&error).into());
        }
        #[cfg(feature = "calls")]
        TypedDecision::CallRecording(value) => {
            text.push_str(&format!("Record the call announced at sequence {} in space {}. Recorder: {}. Plaintext destination: {} (this endpoint's disk). Every participant is notified before recording starts. Call media is unproven in this build.\n", value.announcement.seq.0, value.announcement.space, value.recorder, value.destination.name));
        }
        TypedDecision::EgressExpansion { space, changes } => {
            text.push_str(&format!(
                "Resume sending to space {space} after these changes:\n"
            ));
            for change in changes {
                text.push_str(&change.describe());
                if change.added.values().any(|d| {
                    matches!(
                        d.kind,
                        rtk_labels::inventory::DestinationKind::Bridge { .. }
                    )
                }) {
                    text.push_str("To opt in separately, use rtk consent bridge-opt-in. This confirmation does not opt you in.\n");
                }
            }
            text.push_str("Declarations are statements by members, not verified facts.\n");
        }
        TypedDecision::OutgoingInvitation { invitation } => {
            let i = &invitation.statement;
            text.push_str(&format!("Principal {} proposes that principal {} join space {}. No Welcome or group key is created until the recipient's endpoint signs join consent. Policy generation: {}. Membership kind: {:?}.\n", i.inviter, i.invitee, i.space, i.policy.generation.0, i.policy.kind));
            text.push_str(&transparent_notice(&i.policy));
            if let Some(warning) = crate::archive_warning(&i.group.history) {
                text.push_str(warning);
                text.push('\n');
            }
        }
        TypedDecision::SpaceFork {
            sources,
            destination,
            policy,
            group,
        } => {
            text.push_str("Create a separately keyed derived space from the following immutable sources. Scoped project and declassify authority, authors' derivative consent, and an approval of the complete destination and selection are required before any content is copied.\n");
            text.push_str(&render_sources(sources));
            if let Some(warning) = crate::archive_warning(&group.history) {
                text.push_str(warning);
                text.push('\n');
            }
            text.push_str(&format!("Destination space: {destination}; name: {}. Confidentiality: {:?}; discoverability: {:?}; cryptographic profile: {:?}; history: {:?}. Retention floor: {}; ceiling: {:?}. Execution authority is not migrated.\n", policy.name, policy.policy.confidentiality, policy.policy.discoverability, group.profile, group.history, policy.retention_floor.as_millis(), policy.retention_ceiling));
            text.push_str(&transparent_notice(policy));
        }
        // Whole as well: the broker compares exactly this text before it takes the removal.
        TypedDecision::Identity(
            decision @ crate::identity_ops::IdentityDecision::RemoveDevice { .. },
        ) => {
            return decision.render(proposal.principal, proposal.expiry);
        }
        TypedDecision::Identity(decision) => {
            text.push_str(&decision.render(proposal.principal, proposal.expiry)?)
        }
        TypedDecision::RecoverySetup(RecoverySetupDecision { key, recipient }) => {
            text.push_str(&format!("Save the recovery code for principal {} on your separated device. Recovery verifier: {}. {} The code is a bearer secret: anyone holding it can recover the identity, and a malicious client or social engineering can phish it, so enter it only into a native client. ", proposal.principal, hex(&key.to_bytes()), rtk_labels::ux::recovery_loss("this code")));
            text.push_str(&match recipient {
                Some(recipient) => format!("It is released once, only to the native client whose key is {}, sealed to that key, and never through an agent's API answer.\n", hex(&recipient.to_bytes())),
                None => "It is released once, only to the native client on this device that confirms this, and never through an agent's API answer.\n".to_owned(),
            });
        }
        TypedDecision::FirstDeviceEnrollment(decision) => {
            text.push_str(&format!("Enroll device {} (key {}) as the first device of human principal {} with the invitation {}. Working controller {}; offline controller {}; recovery signer {}. These keys were generated on this device: the second controller key and the recovery signer are part of this enrollment. The recovery code is a bearer secret: anyone holding it can recover the identity, and a malicious client or social engineering can phish it, so enter it only into a native client. {} The recovery code is released once, only to the native client whose key is {}, sealed to that key.\n",
                decision.device,
                hex(&decision.device_key.to_bytes()),
                proposal.principal,
                hex(&decision.ticket.0),
                decision.controllers.keys().first().map_or_else(String::new, render_key),
                decision.controllers.keys().get(1).map_or_else(String::new, render_key),
                hex(&decision.recovery_key.to_bytes()),
                rtk_labels::ux::recovery_loss("the recovery code"),
                hex(&decision.recipient.to_bytes()),
            ));
        }
        TypedDecision::MentionPull {
            space,
            sender,
            generation,
            expires,
        } => {
            text.push_str(&format!("Allow principal {sender} to pull you into threads in space {space} until {} (milliseconds since the epoch), from consent generation {generation}? Ordinary mention and wake restrictions still apply.\n", expires.as_millis()));
        }
        TypedDecision::ControllerStatement(body) => {
            text.push_str(
                &rtk_policy::render_statement_body(body)
                    .map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
            );
            text.push_str(
                "The controllers of the principal sign this, on a device that holds their keys.\n",
            );
        }
        TypedDecision::HumanApproval(value) => {
            let approval = &value.approval;
            let verb = match approval.decision {
                rtk_proto::ApprovalDecision::Approve => "Approve",
                rtk_proto::ApprovalDecision::Reject => "Reject",
            };
            text.push_str(&format!(
                "{verb} operation {:?} in space {} for request {} (generation {}).\n",
                approval.op_id,
                approval.space_id,
                approval.request_id,
                approval.request_generation.0
            ));
            text.push_str(&render_arguments(value)?);
            match &value.scope {
                ApprovalScope::Resolved(messages) => {
                    text.push_str("Resolved immutable scope:\n");
                    for (seq, digest) in messages { text.push_str(&format!("  sequence {}, header {}\n", seq.0, hex(digest.as_bytes()))); }
                }
                ApprovalScope::Standing { selector, reach_bound, expiry } => text.push_str(&format!("Approves future deliveries matching {:?} until {} (milliseconds since the epoch), at most {} messages.\n", selector, expiry.as_millis(), reach_bound)),
            }
            text.push_str(&format!(
                "Operation digest: {}\nArguments digest: {}\nScope digest: {}\n",
                hex(&approval.op_digest),
                hex(&approval.args_digest),
                hex(&approval.scope_digest)
            ));
            text.push_str(&format!(
                "Valid from {} until {} (milliseconds since the epoch), under policy generation {}.\n",
                approval.not_before.as_millis(),
                approval.expiry.as_millis(),
                approval.policy_generation.0
            ));
        }
        TypedDecision::DestinationGrowth(growth) => {
            let changed = !growth.added.is_empty() || !growth.removed.is_empty();
            if changed || !growth.public {
                text.push_str(&format!(
                    "The membership of space {} changed since you last sent (membership generation {}).\n",
                    growth.space, growth.membership_generation
                ));
            }
            for added in &growth.added {
                use rtk_labels::ux::MembershipEvent;
                let origin = match added.origin {
                    Some(MembershipEvent::NewDevice { approved_by }) => {
                        format!("approved by device {approved_by}, ")
                    }
                    None | Some(MembershipEvent::NewPrincipal) => String::new(),
                    Some(event) => format!("{}, ", event.render()),
                };
                if added.new_principal {
                    text.push_str(&format!(
                        "+ new principal {} with device {} ({origin}client {}, key custody {})\n",
                        added.principal, added.device, added.client_class, added.key_custody
                    ));
                } else {
                    text.push_str(&format!(
                        "+ new device {} of {} ({origin}client {}, key custody {})\n",
                        added.device, added.principal, added.client_class, added.key_custody
                    ));
                }
            }
            for removed in &growth.removed {
                text.push_str(&format!("- removed device {removed}\n"));
            }
            if growth.public {
                text.push_str(&format!(
                    "Space {} became public since you last sent. {} {}\nWhat you wrote for it before and has not been sent waits for this decision.\nSend to everyone from now on? To decline withdraws what waits, and nothing you write there is sent until you confirm.\n",
                    growth.space,
                    rtk_labels::labels::TRANSPARENT_TEXT,
                    rtk_labels::labels::PUBLIC_TEXT
                ));
            } else {
                text.push_str("Send to this membership?\n");
            }
        }
        TypedDecision::Incoming(inquiry) => text.push_str(&inquiry.render()),
        TypedDecision::AirlockAsk(airlock) => {
            invitation_route(
                &mut text,
                airlock.shared_with_partner,
                &airlock.inviter,
                airlock.foreign_sequencer,
            );
            if let crate::SpaceKind::BridgedPair {
                bridge,
                platform,
                platform_user,
                ..
            } = &airlock.policy.kind
            {
                let shown = crate::platform_display(platform)?;
                if !airlock.inviter.same_org {
                    text.push_str(&format!("The invitation comes from {}.\n", airlock.inviter));
                }
                // The person's answers cross only if they agree to that, and this is where they do.
                text.push_str(&format!(
                    "{platform_user:?} on {shown} asks to talk with you through bridge {bridge}, in space {}. The bridge operator and {shown} read everything here.\n\
                     What you write there is sent to {platform_user:?} on {shown}, and can stay there after a burn. If you accept, you opt in to that for this conversation alone. `rtk consent withdraw` ends it.\n",
                    airlock.space
                ));
            } else {
                text.push_str(&format!("Who asks: {}.\n", airlock.inviter));
                text.push_str(&if let crate::SpaceKind::Direct { peer } = &airlock.policy.kind
                    && airlock.inviter.principal == proposal.principal
                {
                    let peer = if *peer == proposal.principal { airlock.policy.creator } else { *peer };
                    format!("Another device of yours asks this device to join your direct space {} with {peer}.\n", airlock.space)
                } else if airlock.direct {
                    format!(
                        "They ask to open a direct space {} with you, locked to you and them.\n",
                        airlock.space
                    )
                } else {
                    format!("They invite you to join space {}.\n", airlock.space)
                });
            }
            text.push_str(&format!(
                "The space is meant to be {}. {}\n",
                airlock.policy.label,
                if airlock.policy.policy.history_none {
                    "You will see nothing sent before you join."
                } else {
                    "Messages sent before you join may be shown to you, and later members may be shown yours."
                }
            ));
            if airlock.archived {
                text.push_str(crate::space_archive::WARNING);
                text.push('\n');
            }
            if airlock.policy.kind == crate::SpaceKind::Group {
                text.push_str(&crate::space::controller_label(&airlock.policy));
                text.push('\n');
            } else if !airlock.direct && airlock.policy.policy.floor.without_separation() {
                text.push_str(crate::space::WITHOUT_SEPARATION);
                text.push('\n');
            }
            text.push_str(&transparent_notice(&airlock.policy));
            text.push_str("Accept?\n");
            text.push_str(&format!("Invitation digest: {}\nConfidentiality: {:?}; visibility: {:?}; minimum label: {:?}. Retention floor: {} milliseconds; ceiling: {:?}; auditor: {:?}.\n", hex(&airlock.invitation_digest), airlock.policy.policy.confidentiality, airlock.policy.policy.discoverability, airlock.policy.policy.min_label, airlock.policy.retention_floor.as_millis(), airlock.policy.retention_ceiling, airlock.policy.auditor));
        }
        TypedDecision::IntroductionAccept(intro) => {
            invitation_route(&mut text, false, &intro.sender, intro.foreign_sequencer);
            text.push_str(&format!(
                "Who asks: {}.\nThey share no space with you, and propose a direct space {} with \
                 you, locked to you and them.\nAccept the introduction?\n",
                intro.sender, intro.space
            ));
        }
        TypedDecision::FreshAppointment(plan, _) | TypedDecision::FreshMembership(plan, _) => {
            let at = plan.statement.anchor.seq.0;
            let members = plan
                .members
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            text.push_str(&format!(
                "Replace broker {} with broker {} at generation {}. Continue space {} as fresh space {}.\nI checked the common history through {} (checkpoint {}). The proposed members are {}. Each must agree separately before joining.\n",
                hex(plan.previous.as_bytes()), hex(plan.statement.new_broker.as_bytes()),
                plan.statement.generation.0, plan.statement.space, plan.destination, at, hex(&plan.statement.anchor.hash), members
            ));
            if let Some(fork) = plan.fork {
                text.push_str(&format!("The old server signed conflicting records at position {}. Keep both records.\n", fork.0));
            }
            if at < plan.end.0 {
                text.push_str(&format!("Leave out positions {} through {}. Those messages will not appear in the new history.\n", at + 1, plan.end.0));
            }
            if !plan.left_out.is_empty() {
                let omitted = plan
                    .left_out
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                text.push_str(&format!(
                    "The members left out ({omitted}) cannot join the recovered group later.\n"
                ));
            }
            text.push_str(&format!(
                "{} will put this group together. ",
                plan.organizer
            ));
            match crate::succession::Losses::of(plan) {
                Some(losses) => {
                    text.push_str(&format!(
                        "{losses}{}{}\nIf the old server was also {}'s home server, the operator of broker {} vouches for that person's device in its place, and only for a device that was already in this conversation at the agreed point.\n",
                        crate::succession::changes(&plan.later),
                        crate::succession::unheard(&plan.unheard),
                        plan.organizer,
                        hex(plan.statement.new_broker.as_bytes()),
                    ));
                }
                None => text.push_str("Existing budget balances remain with the original journal. No money is reissued.\n"),
            }
            text.push_str("Only the agreed devices can join. You cannot add a new device or replace a lost one in this group. To include anyone else or use another device, start another group on a working home service and invite people there.\n");
            text.push_str("The new space starts private, by invitation only. The creator stays the same. The organizer may bring each named device into this group exactly once. This gives no continuing right to invite. No organizer gains rights. The approval threshold, retention, role limits and expiry dates stay in force. The new space drops old grants, export exceptions, automatic admission, public listings, invitations, report recipients and successor lists. Old links and drop boxes stay with the old space.\n");
            text.push_str("Entering the new space abandons any unanswered membership change or key renewal in the old space.\n");
            text.push_str("The old server can never take the conversation back. The operator can close the old space and open the agreed destination. Each person needs a new admission. Keep whatever is left of the original journals. An outside action may already have happened. Never repeat it on the strength of this agreement. ");
            if let TypedDecision::FreshMembership(_, pending) = decision {
                let noun = if *pending == 1 { "send" } else { "sends" };
                text.push_str(&format!("This device has {pending} pending {noun} in the old space. On entry, messages that never left it will be reported as not sent. Delivery of unanswered sends will be reported as unknown. Nothing queued here will move to the new space. "));
                let eligible = plan
                    .eligible
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                let needed = plan
                    .statement
                    .selection
                    .as_ref()
                    .ok_or(Outcome::PolicyDenied)?
                    .voters
                    .len();
                text.push_str(&format!("The eligible voters are {eligible}. Appointment requires {needed} votes. Your agreement is separate from a vote. "));
                text.push_str("Join with exactly these people at this checkpoint? Your approval lasts one hour. Old links and drop boxes do not move. Each item in the archive keeps its original access rules and burn duties.\n");
            } else {
                if let TypedDecision::FreshAppointment(_, files) = decision {
                    text.push_str(&crate::succession::files_ahead(files.as_ref()));
                    text.push(' ');
                }
                text.push_str(&binding_vote(&plan.statement));
            }
        }
        TypedDecision::Succession {
            previous,
            inspected_at,
            files,
            rule,
            statement,
        } => {
            let files = crate::succession::files_ahead(files.as_ref());
            let inspected = match inspected_at {
                Some(at) => format!("At {} the replacement reported checking the full sequence, both journals and the signed audit record. That inspection expires after five minutes. Installation checks the stores again.", at.rfc3339()),
                None => "This proposal covers the ordering checkpoint only. No signed inspection of the journals or audit records was supplied.".into(),
            };
            text.push_str(&format!(
                "Appoint broker {} to sequence space {} in place of broker {} at generation {}.\nThis device checked every position it received through {} (checkpoint {}). No positions are being discarded. The replacement takes over the files of these messages. {files} {inspected} {rule} Once installed, the old server can never take this space back. If you enabled push, this device will register its token with the replacement. {}",
                hex(statement.new_broker.as_bytes()), statement.space, hex(previous.as_bytes()),
                statement.generation.0, statement.anchor.seq.0, hex(&statement.anchor.hash), binding_vote(statement),
            ));
        }
        TypedDecision::Reinitialize(recovery) => {
            let plan = &recovery.plan;
            let agreed = &plan.checkpoint.statement;
            text.push_str(&format!(
                "Go on from space {} in a new space {}.\n",
                plan.source, plan.destination
            ));
            text.push_str(&match (&recovery.named, recovery.kind.is_empty()) {
                (Some(named), _) => format!("This device holds evidence of its own ({}, {}) that principal {named} conflicted.\n", recovery.kind, hex(&recovery.evidence)),
                (None, false) => format!("The evidence this device holds ({}, {}) does not show who conflicted. Whether to go on with these members is your decision.\n", recovery.kind, hex(&recovery.evidence)),
                (None, true) => "This device's own copy of the space was not stopped. Whether to go on with these members is your decision.\n".into(),
            });
            text.push_str(&render_disputed(&recovery.disputed));
            for &excluded in &plan.excluded {
                text.push_str(&format!(
                    "Principal {excluded} stays out and can't be invited to the new space.\n"
                ));
                if recovery.named != Some(excluded) {
                    text.push_str(if recovery.proven.contains(&excluded) {
                        "The proposer sent two statements signed by them that can't both be true. This device checked that.\n"
                    } else {
                        "Only the proposer says that they conflicted. This device has no evidence of it.\n"
                    });
                }
            }
            text.push_str(&format!("Principal {} creates the new space and owns it: they alone administer it at first, whoever administered the old one.\nMembers who go on:\n", recovery.owner));
            for member in &plan.survivors {
                text.push_str(&format!("  {member}\n"));
            }
            if !recovery.left_out.is_empty() {
                text.push_str("Members who are left out, and can be invited later:\n");
                for member in &recovery.left_out {
                    text.push_str(&format!("  {member}\n"));
                }
            }
            text.push_str(&format!("They agree on everything up to sequence {} (epoch {}). Nothing after it carries over. Messages that carry over as history:\n", agreed.position.0, agreed.epoch));
            text.push_str(&render_sources(&plan.carry));
            if plan.carry.is_empty() {
                text.push_str("  none\n");
            }
            let policy = &plan.template.policy;
            text.push_str(&format!("The new space starts from {}. Confidentiality: {:?}; discoverability: {:?}; joining: {:?}; label it aims at: {:?}. Everybody but its owner joins as an ordinary member.\nThe template sets the retention limits, approval threshold, moderator and comparison interval again.\n", plan.template.id(), policy.confidentiality, policy.discoverability, policy.join_mode, policy.min_label));
            if plan.without_separation {
                text.push_str("Keep the old group's exception. ");
                text.push_str(crate::space::WITHOUT_SEPARATION);
                text.push_str(
                    " An agent on the same computer could act with its controller's rights.\n",
                );
            }
            text.push_str("The old space stays as it is. No role, grant, emergency stop, approval, claim, effect key or message key carries over: raise a stop again in the new space if it still has to hold.\n");
        }
        TypedDecision::AcknowledgeContradiction(contradiction) => {
            text.push_str(&format!(
                "Space {} is contradicted: {} (evidence {}).\n",
                contradiction.space,
                contradiction.evidence,
                hex(&contradiction.digest)
            ));
            text.push_str(&render_disputed(&contradiction.disputed));
            text.push_str(if contradiction.evidence == crate::contradiction::EVIDENCE_CONFLICT {
                "The server's record of the work with outside effects in this space is not the one this device read before. It was restored from an older state, or replaced the record. Ask whoever runs it, outside this server.\nTake the present record and go on in this space? Work that only the former record showed becomes outcome-unknown: evidence-gap and is not run again. Otherwise leave this open: the space stays stopped.\n"
            } else {
                "Sending and agent automation there stay stopped. Acknowledge the contradiction?\n"
            });
        }
        TypedDecision::AcknowledgeRegression(lost) => {
            let since = "The broker was restored from an older state, or withholds part of its record. Since this was found, this device started no work with outside effects through it";
            text.push_str(&match lost.space {
                Some(space) if lost.only_told() => format!("The broker says that it was restored from an older state and lost messages of space {space}, which other members may have. This device has nothing up to sequence {} that it lacks. Since then this device started no work with outside effects through the broker, and sent nothing in this space.\nStart such work through this broker again? This space takes nothing new, from nobody, until the broker has its record back. What you send there waits here. Otherwise go on with its members in a new space.\n", lost.held),
                Some(space) => format!("The broker reported that space {space} ended at sequence {}. This device has evidence that the space reached up to sequence {}. {since}, and sent nothing in this space.\nStart such work through this broker again? The broker could reuse the missing positions for different messages. What you send in this space waits here, and new messages of others are not shown there, until this device can verify that the original record is back. Otherwise go on with its members in a new space.\n", lost.broker, lost.held),
                None => format!("The broker's record of this device is at state generation {}, and this device is at {}. {since}, and sent nothing in any space.\nWork through this broker again? It is told of this device's present state. A space the broker lost part of asks on its own.\n", lost.broker, lost.held),
            });
        }
        TypedDecision::AcknowledgeEvidenceGap(gap) => {
            text.push_str(&format!(
                "Request {} in space {} is outcome-unknown: evidence-gap. It will not be run \
                 again. Acknowledge?\n",
                gap.request, gap.space
            ));
        }
        TypedDecision::ReconcileEvidenceGap(gap) => {
            return Ok(gap.render(proposal.id, proposal.expiry));
        }
    }
    text.push_str(&format!(
        "Proposal {}; decide before {}.\n",
        proposal.id,
        proposal.expiry.rfc3339()
    ));
    Ok(text)
}

/// The class of a statement that a controller has still to sign.
fn controller_class(body: &rtk_proto::ControllerStatementBody) -> CeremonyClass {
    use rtk_proto::ControllerStatementBody as Body;
    match body.opened() {
        Body::ConsentNarrow(_)
        | Body::ConsentSealed(_)
        | Body::ConsentLoosen(_)
        | Body::ConsentReplace(_)
        | Body::ConsentReset { .. }
        | Body::DerivativeRelax { .. }
        | Body::DerivativeLoosen { .. }
        | Body::MentionPull { .. }
        | Body::LiftThread { .. } => CeremonyClass::ConsentLoosening,
        Body::ControllerChange { .. } => CeremonyClass::ControllerSetChange,
        Body::Veto { .. } => CeremonyClass::ControllerVeto,
        Body::BridgeOptIn { .. } => CeremonyClass::BridgeOptIn,
        Body::RoleBinding(_) => CeremonyClass::ExternalKeyBinding,
        Body::Reveal { .. } | Body::RevealAllow { .. } => CeremonyClass::ControllerReveal,
        Body::AskAnswer { .. } | Body::DispatchAllow { .. } => CeremonyClass::AirlockAsk,
        Body::Approval { .. } => CeremonyClass::HumanApproval,
    }
}

/// How long the controllers can take over a statement that names no end of its own.
const CONTROLLER_DECISION: rtk_types::DurationMs = rtk_types::DurationMs::from_days(7);

/// Until when a statement can be signed: as long as what it says would hold.
fn sign_until(body: &rtk_proto::ControllerStatementBody, now: Timestamp) -> Timestamp {
    use rtk_proto::ControllerStatementBody as Body;
    match body {
        Body::BridgeOptIn { expiry, .. } | Body::MentionPull { expiry, .. } => *expiry,
        Body::RoleBinding(binding) => binding.expiry,
        _ => now.saturating_add(CONTROLLER_DECISION),
    }
}

/// Decode a proposal's typed decision; the class must agree.
pub fn decision(proposal: &Proposal) -> Result<TypedDecision> {
    let decision = TypedDecision::decode(proposal)?;
    if let TypedDecision::HumanApproval(value) = &decision
        && (value.args.len() > crate::receive::rtk_policy_args_limit()
            || rtk_proto::args_digest(&value.args)? != value.approval.args_digest
            || rtk_proto::operation_digest(&value.approval.op_id, &value.args)?
                != value.approval.op_digest
            || value.scope.digest()? != value.approval.scope_digest)
    {
        return Err(Outcome::Malformed.into());
    }
    if decision.class() != proposal.class {
        return Err(SdkError::Outcome(Outcome::Malformed));
    }
    Ok(decision)
}

/// The rendering of a proposal: only its typed fields, with the class's wording.
pub fn render(proposal: &Proposal) -> Result<RenderedProposal> {
    let decision = decision(proposal)?;
    let text = render_decision(proposal, &decision)?;
    let digest = rtk_proto::rendered_digest(proposal, &text)?;
    Ok(RenderedProposal {
        proposal: proposal.clone(),
        text,
        digest,
    })
}

/// A proposal for `decision`, made by `principal`'s endpoint now and lapsing at `expiry`. Its ID
/// is fixed by the class and the decision, so every rendering of the same decision agrees.
pub fn proposal(
    principal: PrincipalId,
    decision: &TypedDecision,
    created_at: Timestamp,
    expiry: Timestamp,
) -> Result<Proposal> {
    let bytes = decision.encode()?;
    let id = rtk_policy::proposal_id(&rtk_codec::to_vec(&(decision.class(), &bytes))?);
    Ok(Proposal {
        id,
        class: decision.class(),
        principal,
        decision: bytes,
        created_at,
        expiry,
    })
}

/// Keep a pending proposal so a conforming client can fetch and complete it. One that no client
/// could show a person is refused here (`capability-absent`), not left for them to find.
pub(crate) fn keep(tx: &Tx<'_>, proposal: &Proposal) -> Result<()> {
    render(proposal)?;
    if let TypedDecision::HumanApproval(value) = decision(proposal)? {
        let mut key = crate::request::key(value.approval.space_id, value.approval.request_id);
        key.extend_from_slice(proposal.id.as_bytes());
        tx.put("proposal-request", &key, &proposal.id)?;
    }
    let mut metadata = proposal.clone();
    metadata.decision.clear();
    tx.put_with_secret(
        kind::PROPOSAL,
        proposal.id.as_bytes(),
        &metadata,
        Some(&proposal.decision),
    )
}

pub(crate) fn pending(tx: &Tx<'_>, id: ProposalId) -> Result<Option<Proposal>> {
    let Some(mut proposal) = tx.get::<Proposal>(kind::PROPOSAL, id.as_bytes())? else {
        return Ok(None);
    };
    if let Some(bytes) = tx.get_secret(kind::PROPOSAL, id.as_bytes())? {
        proposal.decision = bytes.to_vec();
    }
    // This endpoint encoded the pending decision itself. Its parser's input verdict belongs
    // to a presented proposal; a kept decision that no longer decodes or binds is local damage.
    decision(&proposal).map_err(|_| crate::store::corrupt("ceremony proposal"))?;
    Ok(Some(proposal))
}

/// Propose `decision` to this endpoint's human and refuse the machine path with
/// `ceremony-required` naming the proposal.
pub(crate) fn require(
    ctx: &Ctx<'_>,
    decision: TypedDecision,
    lifetime: rtk_types::DurationMs,
) -> Result<SdkError> {
    let principal = ctx.principal()?;
    let proposal = proposal(
        principal,
        &decision,
        ctx.now,
        ctx.now.saturating_add(lifetime),
    )?;
    keep(ctx.tx, &proposal)?;
    Ok(SdkError::CeremonyRequired(proposal.id))
}

/// As [`require`], unless this decision waits already: asking again must not void a confirmation
/// that is under way. Says whether the proposal is a new one.
pub(crate) fn require_once(
    ctx: &Ctx<'_>,
    decision: TypedDecision,
    lifetime: rtk_types::DurationMs,
) -> Result<(ProposalId, bool)> {
    let asked = proposal(ctx.principal()?, &decision, ctx.now, ctx.now)?.id;
    let waits = pending(ctx.tx, asked)?.is_some_and(|waiting| ctx.now < waiting.expiry);
    if !waits {
        require(ctx, decision, lifetime)?;
    }
    Ok((asked, !waits))
}

/// Check the four completion conditions (INV-CER-8) for a confirmation of `proposal` signed by a
/// device of the proposal's principal, another member. It reads the channel as the confirmation
/// names it, and accepts no security key: this caller has neither the person's controllers nor where
/// their agents run. This endpoint's own decisions are judged by [`complete_own`], which reads both.
pub fn complete(
    proposal: &Proposal,
    confirmation: &Signed<CeremonyConfirmation>,
    devices: &DeviceSet,
    separation: Separation,
    now: Timestamp,
) -> Result<CeremonyLabel> {
    let worth = match confirmation.statement.channel {
        CeremonyChannel::SeparateDevice => ControllerSeparation::Cc1,
        CeremonyChannel::HardwareAuthenticator(_) | CeremonyChannel::SharedShell => {
            ControllerSeparation::Cc3
        }
    };
    complete_with(
        proposal,
        confirmation,
        devices,
        worth,
        separation,
        now,
        None,
    )
}

fn complete_with(
    proposal: &Proposal,
    confirmation: &Signed<CeremonyConfirmation>,
    devices: &DeviceSet,
    worth: ControllerSeparation,
    separation: Separation,
    now: Timestamp,
    local: Option<&Ctx<'_>>,
) -> Result<CeremonyLabel> {
    let confirmed = &confirmation.statement;
    let device = devices
        .device(confirmed.device)
        .filter(|device| device.is_active())
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let key = match local {
        Some(ctx) if confirmed.device == ctx.inner.device => {
            crate::device_rotation::confirming_key(ctx, device.current_key())?
        }
        _ => device.current_key(),
    };
    confirmation.verify(&key)?;
    if devices.principal() != proposal.principal {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    decided(proposal, confirmed, worth, separation, now)
}

/// What the channel of `confirmed`, a confirmation of `principal`, is worth at `at`. A separate device
/// is taken at its word here ([`separated_by`] is not).
pub(crate) fn worth(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    confirmed: &CeremonyConfirmation,
    at: Timestamp,
) -> Result<ControllerSeparation> {
    match confirmed.channel {
        CeremonyChannel::SeparateDevice => Ok(ControllerSeparation::Cc1),
        CeremonyChannel::HardwareAuthenticator(_) => touched(ctx, principal, confirmed, at),
        CeremonyChannel::SharedShell => Ok(ControllerSeparation::Cc3),
    }
}

/// [`complete`] for a confirmation whose channel is known to be `worth` that.
pub(crate) fn complete_as(
    proposal: &Proposal,
    confirmation: &Signed<CeremonyConfirmation>,
    devices: &DeviceSet,
    worth: ControllerSeparation,
    now: Timestamp,
) -> Result<CeremonyLabel> {
    complete_with(
        proposal,
        confirmation,
        devices,
        worth,
        Separation::Required,
        now,
        None,
    )
}

/// The controllers of `principal`, as far as this endpoint knows them.
fn controllers(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Option<rtk_proto::ControllerSet>> {
    Ok(
        match crate::identity_journal::set_in_force(ctx.tx, principal)? {
            Some(set) => Some(set),
            None => crate::facts::load(ctx.tx, principal)?
                .and_then(|facts| facts.credential.statement.controller_set),
        },
    )
}

/// Whether a person of `principal` can decide on `device` by touching a security key, apart from
/// their agents.
pub(crate) fn touch_decides(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    device: DeviceId,
) -> Result<bool> {
    let (records, _) = crate::identity_journal::custody(ctx, principal)?;
    Ok(controllers(ctx, principal)?.is_some_and(|set| records.touch_decides(&set, device)))
}

/// What a confirmation is worth that a person of `principal` gave by touching a security key, as it
/// stood at `at` (§20.1, §25 B3). Refused if no key that is their controller signed exactly it.
fn touched(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    confirmed: &CeremonyConfirmation,
    at: Timestamp,
) -> Result<ControllerSeparation> {
    let set = controllers(ctx, principal)?.ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
    // A key that was lost and taken back confirms nothing any more, whatever date it was given.
    let mut bindings = crate::identity_bindings::live(ctx, principal)?;
    bindings.retain(|binding| binding.revocation().is_none());
    rtk_identity::verify_presence(
        &set,
        principal,
        confirmed,
        &bindings,
        at,
        at,
        crate::facts::marks(ctx.tx)?
            .kt_at
            .unwrap_or(Timestamp::from_millis(0)),
        ctx.bounds()?.kt_max_staleness(),
        Some(ctx.inner.webauthn()),
    )?;
    let (records, _) = crate::identity_journal::custody(ctx, principal)?;
    let worth = records.touch_separation(confirmed.device);
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Admission,
        "a security key signed this confirmation: it is separate only where no agent reaches the person's session",
        principal,
        device = confirmed.device,
        separate = worth != ControllerSeparation::Cc3
    );
    Ok(worth)
}

/// Whether a security key that was a controller of `principal` at `at` signed exactly this
/// confirmation, on a device whose custodian had stated that no agent reaches the person there.
/// Later changes, such as the loss of that key, do not alter what was sequenced before them.
fn touched_by(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    confirmed: &CeremonyConfirmation,
    at: Timestamp,
) -> Result<bool> {
    let CeremonyChannel::HardwareAuthenticator(presence) = &confirmed.channel else {
        return Ok(false);
    };
    let mut bindings = crate::identity_bindings::live(ctx, principal)?;
    bindings.retain(|binding| {
        binding.key().id().is_ok_and(|id| id == presence.key)
            && binding.revocation().is_none_or(|revoked| revoked.at > at)
    });
    let Some(key) = bindings.first().map(|binding| binding.key().clone()) else {
        return Ok(false);
    };
    let verified = rtk_identity::verify_presence(
        &rtk_proto::ControllerSet::new(1, vec![key], 1, 1)?,
        principal,
        confirmed,
        &bindings,
        at,
        at,
        // The controllers were read with the journal, up to here.
        at,
        ctx.bounds()?.kt_max_staleness(),
        Some(ctx.inner.webauthn()),
    );
    let (records, _) = crate::identity_journal::custody(ctx, principal)?;
    Ok(verified.is_ok() && records.were_agents_apart(confirmed.device))
}

/// On which channel `confirmed` separates the decision of `principal` from their agents, or
/// `separation-required` where it does not.
pub(crate) fn separated_by(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    confirmed: &CeremonyConfirmation,
    at: Timestamp,
) -> Result<ControllerSeparation> {
    let refused = SdkError::Outcome(Outcome::SeparationRequired);
    match &confirmed.channel {
        CeremonyChannel::SeparateDevice => {
            separated_device(ctx, principal, confirmed.device)?;
            Ok(ControllerSeparation::Cc1)
        }
        CeremonyChannel::HardwareAuthenticator(_) => {
            match touched(ctx, principal, confirmed, at)? {
                ControllerSeparation::Cc3 => Err(refused),
                separated => Ok(separated),
            }
        }
        CeremonyChannel::SharedShell => Err(refused),
    }
}

/// The conditions of [`complete`] beside whose device signed it.
fn decided(
    proposal: &Proposal,
    confirmed: &CeremonyConfirmation,
    worth: ControllerSeparation,
    separation: Separation,
    now: Timestamp,
) -> Result<CeremonyLabel> {
    if confirmed.rendered != render(proposal)?.digest {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    confirmed_in_form(proposal, confirmed, worth, separation, now)
}

/// The conditions of [`complete`] that the proposal and what was confirmed decide by themselves, alike
/// in every build: it confirms exactly this proposal, in time, over a channel that is `worth` what
/// `separation` accepts. Not whose device signed it, and not the words the person was shown. Those are this
/// build's, so members that compared them would part from each other with the next wording.
pub(crate) fn confirmed_in_form(
    proposal: &Proposal,
    confirmed: &CeremonyConfirmation,
    worth: ControllerSeparation,
    separation: Separation,
    now: Timestamp,
) -> Result<CeremonyLabel> {
    if confirmed.proposal != proposal.id || confirmed.class != proposal.class {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    if confirmed.confirmed_at < proposal.created_at
        || confirmed.confirmed_at >= proposal.expiry
        || now >= proposal.expiry
    {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    if confirmed.decision != CeremonyDecision::Confirm {
        return Err(SdkError::Outcome(Outcome::DeclinedByRecipientPolicy));
    }
    match (worth, separation) {
        (ControllerSeparation::Cc1 | ControllerSeparation::Cc2, _) => Ok(CeremonyLabel::Separated),
        (ControllerSeparation::Cc3, Separation::Labeled) => Ok(match confirmed.channel {
            CeremonyChannel::HardwareAuthenticator(_) => {
                CeremonyLabel::WithoutSeparatedConfirmationButPresent
            }
            _ => CeremonyLabel::WithoutSeparatedConfirmation,
        }),
        (ControllerSeparation::Cc3, Separation::Required) => {
            Err(SdkError::Outcome(Outcome::SeparationRequired))
        }
    }
}

/// [`complete`] a proposal of this endpoint's own principal. What the confirming device says of its
/// channel is checked against where the device stands.
pub(crate) fn complete_own(
    ctx: &Ctx<'_>,
    proposal: &Proposal,
    confirmation: &Signed<CeremonyConfirmation>,
    separation: Separation,
) -> Result<CeremonyLabel> {
    let principal = ctx.principal()?;
    if proposal.principal != principal {
        return Err(Outcome::PolicyDenied.into());
    }
    let devices = crate::facts::load(ctx.tx, principal)?
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?
        .device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
    let label = complete_with(
        proposal,
        confirmation,
        &devices,
        worth(ctx, principal, &confirmation.statement, ctx.now)?,
        separation,
        ctx.now,
        Some(ctx),
    )?;
    if confirmation.statement.channel == CeremonyChannel::SeparateDevice {
        separated_device(ctx, principal, confirmation.statement.device)?;
    }
    Ok(label)
}

/// The scope a request approval covers: exactly the request message (§6.9: a mutable reference
/// approves nothing).
pub(crate) fn request_scope(message: rtk_types::MessageRef) -> ApprovalScope {
    ApprovalScope::Resolved(vec![(message.seq, message.header_digest)])
}

/// Requests are immutable: a changed request is a new request, so every request approval names
/// its first and only generation.
pub(crate) const REQUEST_GENERATION: Generation = Generation(1);

impl Endpoint {
    /// Keep a statement that no controller signed yet as a decision for them (§20.1), and name it.
    /// Asking the same again names the same one.
    pub async fn ask_controllers(
        &self,
        body: rtk_proto::ControllerStatementBody,
    ) -> Result<ProposalId> {
        self.run(move |ctx| {
            if let rtk_proto::ControllerStatementBody::ControllerChange { base_version, .. } = &body
                && *base_version != crate::governance::current_controller_set(ctx)?.version()
            {
                return Err(SdkError::Outcome(Outcome::PolicyInputStale));
            }
            let expiry = sign_until(&body, ctx.now);
            if expiry <= ctx.now {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            let decision = TypedDecision::ControllerStatement(Box::new(body));
            require_once(ctx, decision, expiry.saturating_since(ctx.now)).map(|(id, _)| id)
        })
        .await
    }

    /// Forget what [`Self::ask_controllers`] kept, now that they signed it.
    pub async fn controllers_answered(
        &self,
        body: &rtk_proto::ControllerStatementBody,
    ) -> Result<()> {
        let decision = TypedDecision::ControllerStatement(Box::new(body.opened().clone()));
        self.run(move |ctx| {
            let id = proposal(ctx.principal()?, &decision, ctx.now, ctx.now)?.id;
            ctx.tx.delete(kind::PROPOSAL, id.as_bytes())
        })
        .await
    }

    /// A pending proposal this endpoint's human must decide, with its rendering and digest.
    pub async fn proposal(&self, id: ProposalId) -> Result<RenderedProposal> {
        self.run(move |ctx| {
            // A saved ballot remains readable while the home server is gone.
            // Looking up unrelated growth would require a live roster.
            let saved = pending(ctx.tx, id)?;
            if let Some(p) = &saved
                && p.class != CeremonyClass::DestinationGrowth
            {
                return render(p);
            }
            // A send that a growth pauses leaves nothing behind, so its proposal is made again from
            // the growth itself; that also asks anew once the last time to confirm it lapsed.
            let proposal = match crate::space::pending_growth(ctx, id)? {
                Some(proposal) => {
                    keep(ctx.tx, &proposal)?;
                    proposal
                }
                None => saved.ok_or(SdkError::Outcome(Outcome::NotFound))?,
            };
            render(&proposal)
        })
        .await
    }

    /// Render any proposal from its typed fields: the text a conforming ceremony client shows and
    /// the digest its confirmation signs.
    pub fn render_proposal(&self, proposal: &Proposal) -> Result<RenderedProposal> {
        render(proposal)
    }

    /// Sign a ceremony confirmation on this device: the conforming-client side of a ceremony
    /// (decision B3). The rendering is this library's own; `channel` states how the human
    /// confirmed. Refused unless this device is a verified conforming ceremony client.
    pub async fn confirm_proposal(
        &self,
        proposal: Proposal,
        decision: CeremonyDecision,
        channel: CeremonyChannel,
    ) -> Result<Signed<CeremonyConfirmation>> {
        let device = self.device();
        self.run(move |ctx| {
            crate::conformance::require_conforming_client(ctx, &proposal)?;
            if proposal.principal != ctx.principal()? || ctx.now >= proposal.expiry {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            if channel != CeremonyChannel::SharedShell {
                separated_device(ctx, proposal.principal, device)?;
            }
            let rendered = render(&proposal)?;
            Ok(Signed::sign(
                CeremonyConfirmation {
                    proposal: proposal.id,
                    class: proposal.class,
                    decision,
                    rendered: rendered.digest,
                    channel,
                    device,
                    confirmed_at: ctx.now,
                },
                ctx.inner.keys().signing(),
            )?)
        })
        .await
    }
}

/// What a person deciding about a transparent space is told first (§3.5, §6.2).
fn transparent_notice(policy: &crate::SpacePolicy) -> String {
    match policy.policy.confidentiality {
        rtk_types::Confidentiality::Transparent => {
            let public = if policy.policy.discoverability == rtk_types::Discoverability::Listed {
                format!(" {}", rtk_labels::labels::PUBLIC_TEXT)
            } else {
                String::new()
            };
            format!(
                "Transparent. {}{public}\n",
                rtk_labels::labels::TRANSPARENT_TEXT
            )
        }
        rtk_types::Confidentiality::Sealed => String::new(),
    }
}

fn render_sources(sources: &[rtk_types::MessageRef]) -> String {
    sources
        .iter()
        .map(|source| {
            format!(
                "  space {}, sequence {}, header {}\n",
                source.space,
                source.seq.0,
                hex(source.header_digest.as_bytes())
            )
        })
        .collect()
}

pub(crate) fn render_arguments(value: &HumanApprovalDecision) -> Result<String> {
    // Extension owners may use this fixed primitive schema. An unknown schema gets no
    // digest-only human confirmation; its owning surface must provide a conforming client.
    if value.schema == crate::arguments::SCALAR_U64 {
        let amount: u64 = rtk_codec::from_slice(&value.args)?;
        return Ok(format!("Unsigned argument: {amount}\n"));
    }
    match value.approval.op_id.as_str() {
        "link:create:L3" => {
            let link: rtk_links::machine::Declaration = rtk_codec::from_slice(&value.args)?;
            if link.level != rtk_types::LinkLevel::L3
                || link.space != value.approval.space_id
                || link.scope != value.scope
            {
                return Err(Outcome::TargetMismatch.into());
            }
            let gateway = link.gateway.as_ref().ok_or(Outcome::Malformed)?;
            let ApprovalScope::Resolved(items) = &link.scope else {
                return Err(Outcome::Malformed.into());
            };
            let sources = items
                .iter()
                .map(|(seq, header_digest)| rtk_types::MessageRef {
                    space: link.space,
                    seq: *seq,
                    header_digest: *header_digest,
                })
                .collect::<Vec<_>>();
            Ok(format!(
                "L3 {:?} link {} by {}. Gateway {} at {:?}, operator {:?}, infrastructure {:?}. Retrieval {:?}, uses {:?}, expires {}. Receiver {:?}. {} messages omitted. {}\nSources:\n{}",
                link.verb,
                link.link,
                link.creator,
                gateway.principal,
                gateway.origin,
                gateway.declaration.operator,
                gateway.declaration.infrastructure,
                link.mode,
                link.uses,
                link.expiry.rfc3339(),
                link.receiver.as_ref().map(|receiver| receiver.principal),
                link.skipped.len(),
                link.sharing_notice(),
                render_sources(&sources)
            ))
        }
        "fork" | "cross-post" => {
            let plan: crate::ExportSelection = rtk_codec::from_slice(&value.args)?;
            if plan.separate_export && (plan.projection || value.approval.op_id != "cross-post") {
                return Err(Outcome::PolicyDenied.into());
            }
            let warning = if plan.separate_export {
                "Approve a separate export under destination retention. It may outlive the source indefinitely. Burning the source will not erase this copy.\n"
            } else {
                ""
            };
            Ok(format!(
                "{warning}Sources:\n{}Destination space: {}; thread: {}\nAudience: {}\nSeparately keyed projection: {}. The projector is a declassification authority; recipients cannot detect leaks of excluded source content.\n",
                render_sources(&plan.sources),
                plan.destination,
                plan.thread,
                plan.audience
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                plan.projection
            ))
        }
        op @ (crate::bridge_approval::OP
        | crate::bridge_approval::EGRESS_OP
        | crate::bridge_approval::RELAY_OP
        | crate::bridge_approval::TOP_UP_OP
        | crate::bridge_approval::CHANGE_OP) => crate::bridge_approval::render_standing(
            op,
            &value.args,
            value.approval.space_id,
            &value.scope,
        ),
        "declassify" => {
            let plan: crate::ArchivePlan = rtk_codec::from_slice(&value.args)
                .map_err(|_| SdkError::Outcome(Outcome::CapabilityAbsent))?;
            let custodians: Vec<_> = plan
                .custodians
                .iter()
                .map(|c| c.statement.principal)
                .collect();
            Ok(format!(
                "Create archive {}. Sources:\n{}Archive retention: {} milliseconds. Custodians: {}.\nOld-epoch erasure requires every custodian to destroy every old key copy; broker backups age out under their declared retention.\n",
                hex(&plan.archive.0),
                render_sources(&plan.sources),
                plan.retention.as_millis(),
                custodians
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        }
        _ => Err(Outcome::CapabilityAbsent.into()),
    }
}

pub(crate) fn operation_scope(
    op: &str,
    args: &[u8],
    request: rtk_types::MessageRef,
) -> Result<ApprovalScope> {
    let sources = match op {
        "link:create:L3" => {
            let link: rtk_links::machine::Declaration = rtk_codec::from_slice(args)?;
            if link.space != request.space
                || link.level != rtk_types::LinkLevel::L3
                || !matches!(&link.scope, ApprovalScope::Resolved(items) if items.len() <= rtk_links::machine::MAX_GATEWAY_SOURCES)
            {
                return Err(Outcome::TargetMismatch.into());
            }
            return Ok(link.scope);
        }
        "fork" | "cross-post" => {
            Some(rtk_codec::from_slice::<crate::ExportSelection>(args)?.sources)
        }
        "declassify" => rtk_codec::from_slice::<crate::ArchivePlan>(args)
            .ok()
            .map(|p| p.sources),
        _ => None,
    };
    if let Some(sources) = sources {
        if sources.is_empty()
            || sources.len() > 64
            || sources.iter().any(|m| m.space != request.space)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        return Ok(ApprovalScope::Resolved(
            sources
                .into_iter()
                .map(|m| (m.seq, m.header_digest))
                .collect(),
        ));
    }
    Ok(request_scope(request))
}

/// Confirmation evidence keeps only hashes after signing. The immutable request supplies
/// the arguments again during verification, so burning it erases this controlled copy too.
pub(crate) fn compact_approval(proposal: &Proposal) -> Result<Proposal> {
    let mut typed: TypedDecision = rtk_codec::from_slice(&proposal.decision)?;
    if let TypedDecision::HumanApproval(value) = &mut typed {
        value.args.clear();
    }
    let mut result = proposal.clone();
    result.decision = rtk_codec::to_vec(&typed)?;
    Ok(result)
}
pub(crate) fn restore_approval(proposal: &Proposal, args: &[u8]) -> Result<Proposal> {
    let typed = crate::store::stored("ceremony decision", &proposal.decision)?;
    with_args(proposal, typed, args)
}
/// [`restore_approval`] of a proposal another member sent, or `None` where it decided something
/// else. One that does not decode is that member's fault, not a fault of this endpoint's storage.
pub(crate) fn restore_received(proposal: &Proposal, args: &[u8]) -> Result<Option<Proposal>> {
    let typed = rtk_codec::from_slice(&proposal.decision)?;
    Ok(with_args(proposal, typed, args).ok())
}
fn with_args(proposal: &Proposal, mut typed: TypedDecision, args: &[u8]) -> Result<Proposal> {
    let TypedDecision::HumanApproval(value) = &mut typed else {
        return Err(Outcome::Malformed.into());
    };
    value.args = args.to_vec();
    let mut result = proposal.clone();
    result.decision = rtk_codec::to_vec(&typed)?;
    decision(&result)?;
    Ok(result)
}

/// The channel a decision of this principal needs that asks for `asked` by itself: whoever has a
/// separated device decides there, and only somebody without one may in a shared shell (§20.1).
pub(crate) fn own_separation(ctx: &Ctx<'_>, asked: Separation) -> Result<Separation> {
    if crate::declaration::has_separate_device(ctx, ctx.principal()?)? {
        return Ok(Separation::Required);
    }
    Ok(asked)
}

/// Whether `device` is one the principal's agents cannot drive (§20.1 condition 1). The org root says
/// so of the device itself. What an identity authority declares follows from where the controllers
/// are, which is elsewhere for every device of the principal once they were moved; there the device
/// has to hold a controller itself ([`rtk_identity::CustodyRecords::decides`]).
pub(crate) fn separated_device(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    device: DeviceId,
) -> Result<()> {
    let posture = crate::posture::current(ctx.tx, &ctx.inner.trust, (principal, device), ctx.now)?
        .ok_or(Outcome::SeparationRequired)?;
    check_separation(ctx, &posture)
}

/// Apply the same separation and custody rules to a verified declaration,
/// whether it came from the local store or accompanied a recorded decision.
pub(crate) fn check_separation(ctx: &Ctx<'_>, posture: &crate::MemberPosture) -> Result<()> {
    let principal = posture.principal;
    let device = posture.device;
    let refused = || SdkError::Outcome(Outcome::SeparationRequired);
    if posture.declaration.controller_separation == rtk_types::ControllerSeparation::Cc3 {
        return Err(refused());
    }
    if posture.issued.is_some() {
        let facts = crate::facts::load(ctx.tx, principal)?.ok_or_else(refused)?;
        let set = crate::declaration::set_of(ctx.tx, &facts, posture)?.ok_or_else(refused)?;
        let (records, active) = crate::identity_journal::custody(ctx, principal)?;
        if !records.decides(device, &set, &active) {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Enrollment,
                "confirming device lacks an active separate controller key",
                principal,
                device
            );
            return Err(refused());
        }
    }
    Ok(())
}
