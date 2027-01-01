//! Ceremony proposals and confirmations (§20.1, decision B3).
//!
//! A machine path that reaches a human decision gets `ceremony-required` with a [`Proposal`]'s
//! ID; only a conforming ceremony client completes it. That client renders the decision from the
//! proposal's typed fields with the normative wording for its class (rendering lives in
//! `rtk-sdk`, with the shared reconciliation wording in [`crate::GapResolution`]), and the confirmation signs the digest of exactly what was rendered
//! ([`rendered_digest`]): what is shown is what is signed.

use rtk_crypto::StatementClass;
use rtk_types::{DeviceId, PrincipalId, ProposalId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::sign::{Statement, classes, tagged_digest};
use crate::{ControllerKeyId, ControllerSignature, ProtoError};

/// The decisions that need a ceremony (§20.1, CER-1 to CER-8, plus enrollment and the import
/// activation that §7.11 names a ceremony).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CeremonyClass {
    /// CER-1a: device linking (comparing a short authenticated string).
    DeviceLinking,
    /// CER-1b: approve-on-redeem.
    ApproveOnRedeem,
    /// CER-1c: a join request into a host-confidential space.
    HostConfidentialJoin,
    /// CER-1d: pairing.
    Pairing,
    /// CER-2a: a consent loosening.
    ConsentLoosening,
    /// CER-2b: a controller-set change.
    ControllerSetChange,
    /// CER-2c: a veto.
    ControllerVeto,
    /// CER-2d: an external-key binding.
    ExternalKeyBinding,
    /// CER-2e: a reveal to a controller.
    ControllerReveal,
    /// CER-3a: answering an `ask` from the airlock.
    AirlockAsk,
    /// CER-3b: accepting an introduction.
    IntroductionAccept,
    /// CER-4: an approval whose registry entry requires a human.
    HumanApproval,
    /// CER-5a: confirming a bridge-proposed operation.
    BridgeProposedOperation,
    /// CER-5b: linking a platform account.
    PlatformAccountLink,
    /// CER-6a: opting in to a bridge platform for one's own messages.
    BridgeOptIn,
    /// CER-6b: confirming a growth of destinations under `expansion: hold`.
    DestinationGrowth,
    /// CER-7a: acknowledging a recovery.
    AcknowledgeRecovery,
    /// CER-7b: acknowledging a re-issue.
    AcknowledgeReissue,
    /// CER-7c: acknowledging a contradiction.
    AcknowledgeContradiction,
    /// CER-7d: acknowledging an evidence gap.
    AcknowledgeEvidenceGap,
    /// CER-8: revealing an S3 or `controller`-reveal secret.
    SecretReveal,
    /// First-device enrollment.
    FirstDeviceEnrollment,
    /// §7.11 CI-3′: the separate authorization ceremony that makes an imported secret usable
    /// under its creator's policy, signing the controller grants of its pass-through uses.
    SecretActivation,
}

/// A pending human decision. `decision` is the typed decision the owning crate defines (an
/// approval, a controller statement, a device to link, …), RCE-encoded; it is rendered only from
/// these fields, never from a peer's, bridge's, model's, or requester's text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    /// The proposal ID returned with `ceremony-required`.
    pub id: ProposalId,
    /// The decision class.
    pub class: CeremonyClass,
    /// The human who must decide.
    pub principal: PrincipalId,
    /// The typed decision fields.
    #[serde(with = "serde_bytes")]
    pub decision: Vec<u8>,
    /// When it was proposed.
    pub created_at: Timestamp,
    /// When it lapses.
    pub expiry: Timestamp,
}

/// The digest of a rendered decision: the input is the proposal ID, its class, and exactly the
/// rendered text, so a signature over one rendering never verifies for another.
pub fn rendered_digest(proposal: &Proposal, rendered: &str) -> Result<RenderedDigest, ProtoError> {
    digest(proposal.id, proposal.class, rendered)
}

pub(crate) fn digest(
    id: ProposalId,
    class: CeremonyClass,
    rendered: &str,
) -> Result<RenderedDigest, ProtoError> {
    Ok(RenderedDigest(tagged_digest(
        "ratatoskr.ceremony.rendered",
        &(&id, class, rendered),
    )?))
}

/// Digest of the rendered decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RenderedDigest(pub [u8; 32]);

/// The human's decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CeremonyDecision {
    /// Confirmed.
    Confirm,
    /// Declined.
    Decline,
}

/// The channel the confirmation came through (§20.1 condition 1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CeremonyChannel {
    /// A separate device of the human (the CC-1 condition).
    SeparateDevice,
    /// A hardware authenticator's user-presence or user-verification step. It shows that a person was
    /// there and not what they read (§25 B3), so it is the CC-2 condition only on an installation
    /// whose agents cannot reach that person's session. The confirming device's word proves neither:
    /// whoever judges the confirmation checks both.
    HardwareAuthenticator(Box<Presence>),
    /// A shell on a CC-3 host: labeled "without a separated confirmation".
    SharedShell,
}

/// What a hardware authenticator signed for one confirmation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Presence {
    /// The controller key the authenticator holds.
    pub key: ControllerKeyId,
    /// Its signature over the confirmation's [`PresenceStatement`], under
    /// [`classes::CEREMONY_PRESENCE`].
    pub signature: ControllerSignature,
}

/// What the authenticator signs: everything the confirmation says but its channel, the digest of
/// exactly the rendered decision in it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresenceStatement {
    /// The proposal.
    pub proposal: ProposalId,
    /// Its class.
    pub class: CeremonyClass,
    /// The decision.
    pub decision: CeremonyDecision,
    /// The digest of exactly what was rendered.
    pub rendered: RenderedDigest,
    /// The device whose confirmation it goes into.
    pub device: DeviceId,
    /// When it was confirmed.
    pub confirmed_at: Timestamp,
}

impl PresenceStatement {
    /// The confirmation that carries `presence`, for the device to sign.
    pub fn confirmed_with(self, presence: Presence) -> CeremonyConfirmation {
        CeremonyConfirmation {
            proposal: self.proposal,
            class: self.class,
            decision: self.decision,
            rendered: self.rendered,
            channel: CeremonyChannel::HardwareAuthenticator(Box::new(presence)),
            device: self.device,
            confirmed_at: self.confirmed_at,
        }
    }
}

/// A ceremony confirmation, signed by the confirming device over the rendered digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CeremonyConfirmation {
    /// The proposal.
    pub proposal: ProposalId,
    /// Its class.
    pub class: CeremonyClass,
    /// The decision.
    pub decision: CeremonyDecision,
    /// The digest of exactly what was rendered.
    pub rendered: RenderedDigest,
    /// The channel.
    pub channel: CeremonyChannel,
    /// The confirming device.
    pub device: DeviceId,
    /// When it was confirmed.
    pub confirmed_at: Timestamp,
}

impl CeremonyConfirmation {
    /// What an authenticator has to have signed for this confirmation.
    pub fn presence_statement(&self) -> PresenceStatement {
        PresenceStatement {
            proposal: self.proposal,
            class: self.class,
            decision: self.decision,
            rendered: self.rendered,
            device: self.device,
            confirmed_at: self.confirmed_at,
        }
    }
}

impl Statement for CeremonyConfirmation {
    fn statement_class(&self) -> StatementClass {
        classes::CEREMONY_CONFIRMATION
    }
}
