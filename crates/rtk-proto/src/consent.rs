//! Consent manifests, per-message derivative policies, and controller statements (§12.9).
//!
//! A manifest version is signed either by a device key (`consent:narrow` only, [`Signed`] with
//! [`classes::CONSENT_NARROW`]) or by controller keys inside a [`ControllerStatement`]
//! (`consent:narrow`, `consent:loosen`, `consent:replace`). Every controller statement kind has
//! its own domain tag of the controller key class, which no device key can produce. Evaluation of
//! manifests is `rtk-policy`'s; thresholds, objection windows and external-key verification are
//! `rtk-identity`'s.

use std::borrow::Cow;
use std::collections::BTreeSet;

use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
use rtk_types::{
    DeviceId, MessageRef, OrgId, PrincipalId, ProposalId, RegistrationId, SecretHandleId, SpaceId,
    ThreadId, Timestamp, WakeLevel,
};
use serde::{Deserialize, Serialize};

use crate::ProtoError;
use crate::identity::KeyMaterial;
use crate::ids::ControllerKeyId;
use crate::sign::{Signed, Statement, classes, tagged_digest};

/// A derivative decision value (§12.9).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum DerivativeValue {
    /// Not allowed.
    Deny,
    /// Allowed within the space only; the default, and the direct-space default.
    #[default]
    WithinSpace,
    /// Allowed.
    Allow,
}

/// The sealed per-message `derivative_policy` (§6.3, §12.9): the author's restriction on quotes,
/// cross-posts, snapshots, webhook content and projections, and which bridge platforms may
/// mirror the message. Cannot be loosened for the message except by a controller-signed
/// `derivative-relax` for future derivatives.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivativePolicy {
    /// Quotes.
    pub quote: DerivativeValue,
    /// Cross-posts.
    pub cross_post: DerivativeValue,
    /// Link snapshots.
    pub snapshot: DerivativeValue,
    /// Webhook content.
    pub webhook: DerivativeValue,
    /// Projections.
    pub project: DerivativeValue,
    /// Bridge platforms that may mirror it; none by default.
    pub bridge_platforms: BTreeSet<String>,
}

/// Who a consent rule is about (§12.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConsentSubject {
    /// A principal.
    Principal(PrincipalId),
    /// A role in a space.
    Role {
        /// The space.
        space: SpaceId,
        /// The role name.
        role: String,
    },
    /// An org.
    Org(OrgId),
    /// Anyone.
    Anyone,
    /// Contact through a bridge.
    ViaBridge,
    /// An unknown party.
    Unknown,
    /// A controller opts into direct introductions without a further ceremony.
    DirectIntroduction {
        /// Only members of this organization.
        org: OrgId,
        /// Optionally only this member.
        principal: Option<PrincipalId>,
    },
    /// A space whose policy permits notice registrations.
    NotifyAllowed,
    /// A current peer has registered a notice destination.
    PeerNotify,
    /// An egress destination outside the listed names or platforms.
    DestinationOutside(BTreeSet<String>),
    /// A peer with less enforcement than required.
    PeerBelow(rtk_types::EnforcementClass),
    /// A space with less confidentiality than required.
    LabelBelow(rtk_types::ConfidentialityLabel),
    /// A secret delivery. All specified conditions must match the same use.
    Secret {
        /// Creator or relayer.
        principal: Option<PrincipalId>,
        /// S2 when true, S1 when false.
        sealed: Option<bool>,
        /// An onward transfer rather than the original offer.
        relay: Option<bool>,
        /// Exact authorized use class.
        class: Option<rtk_types::UseClass>,
        /// Exact use name.
        name: Option<String>,
    },
    /// An operation requested by a particular principal or by anyone.
    Operation {
        /// Registry name, matched exactly.
        name: String,
        /// Limit the rule to this sender.
        principal: Option<PrincipalId>,
    },
}

/// The ten consent-controlled actions (§12.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConsentAction {
    /// Contact from a stranger.
    Contact,
    /// Being added to a space or thread.
    Admission,
    /// Waking me.
    Wake,
    /// Mentioning me.
    Mention,
    /// Reply notifications.
    ReplyNotification,
    /// Requests addressed to me.
    Dispatch,
    /// Secrets sent to me.
    Secrets,
    /// Derivatives of my messages.
    Derivatives,
    /// Read acknowledgements and card details.
    Observation,
    /// The conditions under which I stay in or send into a space.
    SpacePosture,
}

/// A rule's decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConsentDecision {
    /// Allowed.
    Allow,
    /// Routed to a controller.
    Ask,
    /// Denied.
    Deny,
}

/// A rule's scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConsentScope {
    /// Everywhere.
    Global,
    /// One space.
    Space(SpaceId),
    /// One thread.
    Thread(SpaceId, ThreadId),
}

/// What a bridge rule names (§12.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BridgeTarget {
    /// One bridge attachment.
    Attachment(RegistrationId),
    /// A platform together with the bridge's declared operator.
    Platform {
        /// The platform.
        platform: String,
        /// The bridge's declared operator.
        operator: String,
    },
}

/// One manifest rule (§12.9). Every `allow` carries an expiry: no unlimited standing allowance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawRule")]
pub struct ConsentRule {
    subject: ConsentSubject,
    action: ConsentAction,
    decision: ConsentDecision,
    ceiling: Option<WakeLevel>,
    scope: ConsentScope,
    expiry: Option<Timestamp>,
    reveal: bool,
    bridge: Option<BridgeTarget>,
    derivative: Option<DerivativePolicy>,
}

impl ConsentRule {
    /// A rule. Refused when it allows without an expiry.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        subject: ConsentSubject,
        action: ConsentAction,
        decision: ConsentDecision,
        ceiling: Option<WakeLevel>,
        scope: ConsentScope,
        expiry: Option<Timestamp>,
        reveal: bool,
        bridge: Option<BridgeTarget>,
        derivative: Option<DerivativePolicy>,
    ) -> Result<Self, ProtoError> {
        if decision == ConsentDecision::Allow && expiry.is_none() {
            return Err(ProtoError::Invalid("consent rule: allow without expiry"));
        }
        if matches!(
            subject,
            ConsentSubject::NotifyAllowed
                | ConsentSubject::PeerNotify
                | ConsentSubject::DestinationOutside(_)
                | ConsentSubject::PeerBelow(_)
                | ConsentSubject::LabelBelow(_)
        ) && (action != ConsentAction::SpacePosture || decision == ConsentDecision::Allow)
        {
            return Err(ProtoError::Invalid(
                "consent rule: expected a space posture restriction",
            ));
        }
        if matches!(subject, ConsentSubject::DirectIntroduction { .. })
            && (action != ConsentAction::Contact || decision != ConsentDecision::Allow)
        {
            return Err(ProtoError::Invalid(
                "direct introduction needs a contact allowance",
            ));
        }
        if matches!(subject, ConsentSubject::Secret { .. }) && action != ConsentAction::Secrets {
            return Err(ProtoError::Invalid("consent rule: secret requires secrets"));
        }
        if let ConsentSubject::Operation { name, .. } = &subject
            && (action != ConsentAction::Dispatch || name.trim().is_empty())
        {
            return Err(ProtoError::Invalid(
                "consent rule: operation requires dispatch",
            ));
        }
        Ok(ConsentRule {
            subject,
            action,
            decision,
            ceiling,
            scope,
            expiry,
            reveal,
            bridge,
            derivative,
        })
    }

    /// Who the rule is about.
    pub fn subject(&self) -> &ConsentSubject {
        &self.subject
    }

    /// The action.
    pub fn action(&self) -> ConsentAction {
        self.action
    }

    /// The decision.
    pub fn decision(&self) -> ConsentDecision {
        self.decision
    }

    /// An optional ceiling, such as the maximum wake level.
    pub fn ceiling(&self) -> Option<WakeLevel> {
        self.ceiling
    }

    /// The scope.
    pub fn scope(&self) -> ConsentScope {
        self.scope
    }

    /// The expiry; always present on `allow`.
    pub fn expiry(&self) -> Option<Timestamp> {
        self.expiry
    }

    /// Whether a denial may say which rule applied.
    pub fn reveal(&self) -> bool {
        self.reveal
    }

    /// The bridge attachment or platform a bridge rule names.
    pub fn bridge(&self) -> Option<&BridgeTarget> {
        self.bridge.as_ref()
    }

    /// For derivative rules, the values and bridge platforms.
    pub fn derivative(&self) -> Option<&DerivativePolicy> {
        self.derivative.as_ref()
    }
}

#[derive(Deserialize)]
struct RawRule {
    subject: ConsentSubject,
    action: ConsentAction,
    decision: ConsentDecision,
    ceiling: Option<WakeLevel>,
    scope: ConsentScope,
    expiry: Option<Timestamp>,
    reveal: bool,
    bridge: Option<BridgeTarget>,
    derivative: Option<DerivativePolicy>,
}

impl TryFrom<RawRule> for ConsentRule {
    type Error = ProtoError;

    fn try_from(raw: RawRule) -> Result<Self, Self::Error> {
        ConsentRule::new(
            raw.subject,
            raw.action,
            raw.decision,
            raw.ceiling,
            raw.scope,
            raw.expiry,
            raw.reveal,
            raw.bridge,
            raw.derivative,
        )
    }
}

/// One version of a principal's consent manifest (§12.9). Device-signed only as a narrowing;
/// loosening and replacement are controller statements.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentManifest {
    /// The principal.
    pub principal: PrincipalId,
    /// This version.
    pub version: u64,
    /// The version it replaces; a loosening is a compare-and-set against it.
    pub base_version: Option<u64>,
    /// The rules.
    pub rules: Vec<ConsentRule>,
    /// When it was signed.
    pub issued_at: Timestamp,
}

impl Statement for ConsentManifest {
    /// A device signs a manifest only as `consent:narrow`.
    fn statement_class(&self) -> StatementClass {
        classes::CONSENT_NARROW
    }
}

/// A change to the controller set (§12.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ControllerSetChange {
    /// Add a key.
    AddKey(KeyMaterial),
    /// Remove a key.
    RemoveKey(ControllerKeyId),
    /// Replace a key.
    ReplaceKey {
        /// The key removed.
        old: ControllerKeyId,
        /// The key added.
        new: KeyMaterial,
    },
    /// Change the thresholds.
    SetThresholds {
        /// The new use threshold.
        use_threshold: u8,
        /// The new change threshold.
        change_threshold: u8,
    },
}

/// The role an external key binding grants (§4.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BindingRole {
    /// A controller key.
    Controller,
    /// A recovery signer.
    RecoverySigner,
    /// The OpenPGP or S/MIME key the email bridge encrypts relay-sealed mail to (§4.11, §17.6). It
    /// authorizes nothing else: no statement, no recovery.
    MailEncryption,
    /// The OpenPGP or S/MIME key whose signature on inbound mail makes it the principal's own
    /// (§4.11 "source authentication of signed inbound email", §17.6). It authorizes nothing else:
    /// no statement, no recovery, and nothing is encrypted to it.
    MailSigning,
    /// A two-way identity statement only. Grants no authority (§4.11).
    IdentityAttestation,
}

impl BindingRole {
    /// The role's name in a key-transparency attribute (§4.11, §7.6).
    pub fn kt_name(self) -> &'static str {
        match self {
            Self::Controller => "controller",
            Self::RecoverySigner => "recovery-signer",
            Self::MailEncryption => "mail-encryption",
            Self::MailSigning => "mail-signing",
            Self::IdentityAttestation => "identity-attestation",
        }
    }
    /// The role a key-transparency attribute names, if it names one.
    pub fn from_kt_name(name: &str) -> Option<Self> {
        [
            Self::Controller,
            Self::RecoverySigner,
            Self::MailEncryption,
            Self::MailSigning,
            Self::IdentityAttestation,
        ]
        .into_iter()
        .find(|role| role.kt_name() == name)
    }
}

/// An external-key role binding (§4.11), signed in both directions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleBinding {
    /// The role granted.
    pub role: BindingRole,
    /// The exact key that will sign.
    pub key: KeyMaterial,
    /// Valid from.
    pub validity_start: Timestamp,
    /// Valid until; never past the §3.9 bound nor the key's own expiry.
    pub expiry: Timestamp,
    /// Where the status monitor polls (WKD, a keyserver, a revocation certificate).
    pub status_sources: Vec<String>,
}

/// The decision of an `ask` answered in a ceremony.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AskAnswer {
    /// Allow this once.
    Allow,
    /// Deny.
    Deny,
}

/// The statements a controller signs (§12.9), each under its own domain tag.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ControllerStatementBody {
    /// `consent:narrow` signed by a controller.
    ConsentNarrow(ConsentManifest),
    /// A `consent:loosen`, `consent:replace`, bridge opt-in or `derivative-relax`, as it is signed for
    /// the journal: the other forms of these say to everybody what they change.
    ConsentSealed(SealedConsent),
    /// `consent:loosen`; names its base version.
    ConsentLoosen(ConsentManifest),
    /// `consent:replace`.
    ConsentReplace(ConsentManifest),
    /// The `consent:replace` of somebody who cannot name the version in force, because what an earlier
    /// sealed statement says is known on none of their devices any more. It takes the place of every
    /// consent statement journaled before it, whatever those say.
    ConsentReset {
        /// The digest of the last consent statement in the principal's identity journal, sealed or
        /// not and whatever became of it; none where there is none. The reset counts only while that
        /// is the last one.
        follows: Option<[u8; 32]>,
        /// What holds from then on. It names no base version, and its number is given by its place in
        /// the journal.
        manifest: ConsentManifest,
    },
    /// `controller:change`.
    ControllerChange {
        /// The set version changed.
        base_version: u64,
        /// The change.
        change: ControllerSetChange,
        /// When it was proposed; the objection window runs from here.
        proposed_at: Timestamp,
    },
    /// A veto of a pending `controller:change`.
    Veto {
        /// The digest of the vetoed signed statement.
        change: [u8; 32],
    },
    /// `derivative-relax` for future derivatives of one message.
    DerivativeRelax {
        /// The message.
        target: MessageRef,
        /// The relaxed policy.
        policy: DerivativePolicy,
    },
    /// The `consent:loosen` of the projection an author published in one space: what others may
    /// derive there from now on. It names the decision it replaces and counts for no other.
    DerivativeLoosen {
        /// The space.
        space: SpaceId,
        /// The consent generation `cg` in force when it was decided. The new one is the next.
        base: u64,
        /// The wider decision.
        value: DerivativeValue,
    },
    /// The `consent:loosen` that lets one member's mentions reach this principal in threads of a space
    /// that it does not follow (§6.8).
    MentionPull {
        /// The space.
        space: SpaceId,
        /// Whose mentions.
        sender: PrincipalId,
        /// The device of this principal it holds at. Each device keeps these by itself, so one that
        /// was stopped here is not good at another either.
        device: DeviceId,
        /// How often that device decided this before for that member: the decision this one replaces.
        base: u64,
        /// When it lapses.
        expiry: Timestamp,
    },
    /// An author's bridge opt-in.
    BridgeOptIn {
        /// The attachment or platform and operator.
        target: BridgeTarget,
        /// The space, or all spaces.
        space: Option<SpaceId>,
        /// When it lapses.
        expiry: Timestamp,
    },
    /// The answer to an `ask` held in the airlock.
    AskAnswer {
        /// The ceremony proposal.
        proposal: ProposalId,
        /// The answer.
        answer: AskAnswer,
    },
    /// A secret `reveal` to a controller.
    Reveal {
        /// The secret.
        secret: SecretHandleId,
    },
    /// F1 authorization of one exact reveal of the principal's own secret, for whoever signs it with
    /// too few keys to reveal at once: it counts once nobody objected (§12.9).
    RevealAllow {
        /// The secret, for whoever may object.
        secret: SecretHandleId,
        /// The digest the confirming device signed: the policy, the device, the key the value is
        /// sealed to and the controller grants.
        decision: [u8; 32],
    },
    /// F1 authorization to dispatch one high-risk request from the airlock.
    DispatchAllow {
        /// The exact proposal seen by the controllers.
        proposal: ProposalId,
    },
    /// F1 approval of an exact decision, without exposing the space or request in the identity journal.
    Approval {
        /// Commitment to the typed approval, including scope, generation and lifetime.
        digest: [u8; 32],
    },
    /// An external-key role binding (the controller direction).
    RoleBinding(RoleBinding),
    /// Stop applying just the named thread's restrictions in one signed projection (§12.9).
    /// All other rules, positions and per-message limits continue unchanged.
    LiftThread {
        /// Space in which the statement can take effect.
        space: SpaceId,
        /// Policy generation at publication.
        generation: rtk_types::Generation,
        /// The only scope being reopened.
        thread: ThreadId,
        /// Sequence of the device-signed projection.
        position: rtk_types::Seq,
        /// Digest of that signed projection.
        digest: [u8; 32],
    },
}

/// What a sealed consent statement says, with the random bytes that keep anybody from guessing it
/// from its commitment. It stays between the principal's own devices, its controllers and those who
/// sign with them, and is part of neither the signed bytes nor any journal.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "OpeningParts")]
pub struct ConsentOpening {
    salt: [u8; 32],
    body: Box<ControllerStatementBody>,
}

#[derive(Deserialize)]
struct OpeningParts {
    salt: [u8; 32],
    body: Box<ControllerStatementBody>,
}

impl TryFrom<OpeningParts> for ConsentOpening {
    type Error = &'static str;

    /// Nothing but what is sealed for its own sake: a change of the controllers that nobody else
    /// could read, or one seal in another, is none.
    fn try_from(OpeningParts { salt, body }: OpeningParts) -> Result<Self, Self::Error> {
        if !body.is_readable_consent() {
            return Err("sealed statement of another kind");
        }
        Ok(Self { salt, body })
    }
}

impl ConsentOpening {
    /// What it says.
    pub fn body(&self) -> &ControllerStatementBody {
        &self.body
    }

    /// The commitment that the controllers sign in its place.
    pub fn commitment(&self) -> Result<[u8; 32], ProtoError> {
        tagged_digest("ratatoskr.consent-commitment", self)
    }
}

impl core::fmt::Debug for ConsentOpening {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConsentOpening").finish_non_exhaustive()
    }
}

/// A consent statement as everybody may see it (§12.9, §3.3): that there is one, and nothing of what
/// it says. Whoever holds the opening beside it can read it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SealedParts")]
pub struct SealedConsent {
    commitment: [u8; 32],
    #[serde(skip_serializing_if = "Option::is_none")]
    opening: Option<ConsentOpening>,
}

#[derive(Deserialize)]
struct SealedParts {
    commitment: [u8; 32],
    #[serde(default)]
    opening: Option<ConsentOpening>,
}

impl TryFrom<SealedParts> for SealedConsent {
    type Error = &'static str;

    fn try_from(parts: SealedParts) -> Result<Self, Self::Error> {
        let mut sealed = Self {
            commitment: parts.commitment,
            opening: None,
        };
        if let Some(opening) = parts.opening
            && !sealed.open(opening)
        {
            return Err("opening of another consent statement");
        }
        Ok(sealed)
    }
}

impl SealedConsent {
    /// What the controllers signed.
    pub fn commitment(&self) -> [u8; 32] {
        self.commitment
    }

    /// What it says, where that is known here.
    pub fn opening(&self) -> Option<&ConsentOpening> {
        self.opening.as_ref()
    }

    /// Put `opening` beside it, if it is the one that was committed to.
    pub fn open(&mut self, opening: ConsentOpening) -> bool {
        let fits = opening
            .commitment()
            .is_ok_and(|commitment| commitment == self.commitment);
        if fits {
            self.opening = Some(opening);
        }
        fits
    }
}

impl ControllerStatementBody {
    /// Whether this says in the clear what only the principal's own devices may know (§3.3): a version
    /// of its manifest, an opt-in that becomes a rule of it, or what may be derived from a message of
    /// a space that not everybody who reads the principal's journal is in. It is signed sealed
    /// ([`Self::sealed`]) for the journal. Entries from before that hold it as it is.
    pub fn is_readable_consent(&self) -> bool {
        matches!(
            self,
            Self::ConsentLoosen(_)
                | Self::ConsentReplace(_)
                | Self::ConsentReset { .. }
                | Self::BridgeOptIn { .. }
                | Self::DerivativeRelax { .. }
                | Self::DerivativeLoosen { .. }
                | Self::LiftThread { .. }
        )
    }

    /// Whether this may change what the principal accepts, as far as anybody can tell who does not
    /// know what a sealed one says. What a [`Self::ConsentReset`] follows is one of these.
    pub fn is_consent_change(&self) -> bool {
        matches!(self, Self::ConsentSealed(_)) || self.is_readable_consent()
    }

    /// The form a controller signs for the journal: this, or for a readable consent the commitment to
    /// it with its opening beside it.
    pub fn sealed(self, rng: &mut dyn rtk_crypto::Rng) -> Result<Self, ProtoError> {
        if !self.is_readable_consent() {
            return Ok(self);
        }
        let mut salt = [0; 32];
        rng.fill_bytes(&mut salt);
        let opening = ConsentOpening {
            salt,
            body: Box::new(self),
        };
        Ok(Self::ConsentSealed(SealedConsent {
            commitment: opening.commitment()?,
            opening: Some(opening),
        }))
    }

    /// What this says: the opening's body for a sealed consent whose opening is here, and itself for
    /// everything else.
    pub fn opened(&self) -> &Self {
        match self {
            Self::ConsentSealed(sealed) => sealed.opening().map_or(self, ConsentOpening::body),
            _ => self,
        }
    }

    /// The version of the manifest that a loosening, replacement or reset puts in force, where it can
    /// be read here.
    pub fn next_manifest(&self) -> Option<&ConsentManifest> {
        match self.opened() {
            Self::ConsentLoosen(next)
            | Self::ConsentReplace(next)
            | Self::ConsentReset { manifest: next, .. } => Some(next),
            _ => None,
        }
    }
}

/// A controller statement: who it is for, what it says, and when it was signed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerStatement {
    /// The principal whose controller signs.
    pub principal: PrincipalId,
    /// The statement.
    pub body: ControllerStatementBody,
    /// When it was signed.
    pub signed_at: Timestamp,
}

impl ControllerStatement {
    /// This without the opening of a sealed consent: what is signed, digested and journaled.
    pub fn closed(&self) -> Cow<'_, Self> {
        match &self.body {
            ControllerStatementBody::ConsentSealed(sealed) if sealed.opening.is_some() => {
                Cow::Owned(Self {
                    principal: self.principal,
                    body: ControllerStatementBody::ConsentSealed(SealedConsent {
                        commitment: sealed.commitment,
                        opening: None,
                    }),
                    signed_at: self.signed_at,
                })
            }
            _ => Cow::Borrowed(self),
        }
    }
}

impl Statement for ControllerStatement {
    fn statement_class(&self) -> StatementClass {
        match self.body {
            ControllerStatementBody::ConsentSealed(_) => classes::CONTROLLER_CONSENT_SEALED,
            ControllerStatementBody::ConsentReset { .. } => classes::CONTROLLER_CONSENT_RESET,
            ControllerStatementBody::ConsentNarrow(_) => classes::CONTROLLER_CONSENT_NARROW,
            ControllerStatementBody::ConsentLoosen(_) => classes::CONTROLLER_CONSENT_LOOSEN,
            ControllerStatementBody::ConsentReplace(_) => classes::CONTROLLER_CONSENT_REPLACE,
            ControllerStatementBody::ControllerChange { .. } => classes::CONTROLLER_CHANGE,
            ControllerStatementBody::Veto { .. } => classes::CONTROLLER_VETO,
            ControllerStatementBody::DerivativeRelax { .. } => classes::CONTROLLER_DERIVATIVE_RELAX,
            ControllerStatementBody::DerivativeLoosen { .. } => {
                classes::CONTROLLER_DERIVATIVE_LOOSEN
            }
            ControllerStatementBody::LiftThread { .. } => classes::CONTROLLER_LIFT_THREAD,
            ControllerStatementBody::MentionPull { .. } => classes::CONTROLLER_MENTION_PULL,
            ControllerStatementBody::BridgeOptIn { .. } => classes::CONTROLLER_BRIDGE_OPT_IN,
            ControllerStatementBody::AskAnswer { .. } => classes::CONTROLLER_ASK_ANSWER,
            ControllerStatementBody::RevealAllow { .. } => classes::CONTROLLER_REVEAL_ALLOW,
            ControllerStatementBody::DispatchAllow { .. } => classes::CONTROLLER_DISPATCH_ALLOW,
            ControllerStatementBody::Approval { .. } => classes::CONTROLLER_APPROVAL,
            ControllerStatementBody::Reveal { .. } => classes::CONTROLLER_REVEAL,
            ControllerStatementBody::RoleBinding(_) => classes::CONTROLLER_ROLE_BINDING,
        }
    }
}

/// A signature by one controller key, in the form its material produces. Every form signs the
/// same bytes, [`SignedControllerStatement::signed_bytes`] (a passkey signs their SHA-256 as its
/// WebAuthn challenge).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ControllerSignature {
    /// A native Ed25519 signature.
    Ed25519(Signature),
    /// An armored `sshsig` signature, namespace `ratatoskr-controller`.
    Sshsig(String),
    /// An OpenPGP detached signature.
    OpenPgp(#[serde(with = "serde_bytes")] Vec<u8>),
    /// A WebAuthn assertion.
    WebAuthn {
        /// Authenticator data.
        #[serde(with = "serde_bytes")]
        authenticator_data: Vec<u8>,
        /// Client data JSON, embedding the challenge.
        #[serde(with = "serde_bytes")]
        client_data_json: Vec<u8>,
        /// The assertion signature.
        #[serde(with = "serde_bytes")]
        signature: Vec<u8>,
    },
}

/// A controller statement with the signatures of one or more controller keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedControllerStatement {
    /// The statement.
    pub statement: ControllerStatement,
    /// One signature per signing key, named by key ID.
    pub signatures: Vec<(ControllerKeyId, ControllerSignature)>,
}

impl SignedControllerStatement {
    /// This without the opening of a sealed consent, as everybody may see it.
    pub fn closed(&self) -> Self {
        Self {
            statement: self.statement.closed().into_owned(),
            signatures: self.signatures.clone(),
        }
    }

    /// The exact bytes every controller signature covers: `RCE(tag) ‖ RCE(statement)`, the statement
    /// [closed](ControllerStatement::closed).
    pub fn signed_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        Ok(rtk_crypto::signed_bytes(
            self.statement.statement_class(),
            &*self.statement.closed(),
        )?)
    }

    /// Sign `statement` with native Ed25519 controller keys.
    pub fn sign_ed25519(
        statement: ControllerStatement,
        keys: &[&SigningKey],
    ) -> Result<Self, ProtoError> {
        let class = statement.statement_class();
        let mut signatures = Vec::with_capacity(keys.len());
        for key in keys {
            if key.class() != KeyClass::Controller {
                return Err(rtk_crypto::CryptoError::KeyClassMismatch {
                    key: key.class(),
                    statement: class.tag(),
                }
                .into());
            }
            let id = KeyMaterial::Ed25519(key.verifying_key()).id()?;
            signatures.push((
                id,
                ControllerSignature::Ed25519(key.sign(class, &*statement.closed())?),
            ));
        }
        Ok(SignedControllerStatement {
            statement,
            signatures,
        })
    }

    /// Whether `key` (a native Ed25519 controller key) has a valid signature here.
    pub fn verify_ed25519(&self, key: &VerifyingKey) -> Result<bool, ProtoError> {
        let id = KeyMaterial::Ed25519(*key).id()?;
        let class = self.statement.statement_class();
        let statement = self.statement.closed();
        Ok(self.signatures.iter().any(|(signer, signature)| {
            *signer == id
                && matches!(signature, ControllerSignature::Ed25519(sig)
                    if key.verify(class, &*statement, sig).is_ok())
        }))
    }

    /// The digest a veto names.
    pub fn digest(&self) -> Result<[u8; 32], ProtoError> {
        tagged_digest("ratatoskr.controller-statement", &self.closed())
    }
}

/// A device-signed narrowing of a consent manifest.
pub type DeviceNarrowing = Signed<ConsentManifest>;

/// The explicitly opted-in, host-visible consent projection and its holder-bound Biscuit.
/// The token's signed authority block binds the exact projection; `rtk-policy` imports and
/// evaluates it. Publication must authenticate the principal, audience, and holder. This wire
/// value is untrusted until imported; token bytes are deliberately omitted from diagnostics.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerConsentFilter {
    pub manifest: ConsentManifest,
    #[serde(with = "serde_bytes")]
    pub token: Vec<u8>,
    pub root: [u8; 32],
    pub holder: [u8; 32],
    pub audience: String,
}
impl core::fmt::Debug for BrokerConsentFilter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BrokerConsentFilter")
            .field("principal", &self.manifest.principal)
            .field("version", &self.manifest.version)
            .finish_non_exhaustive()
    }
}

/// A device requests reissue of its current version (§25 F3). No manifest crosses the broker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentRenewal {
    /// Subject and requesting device.
    pub principal: PrincipalId,
    /// Active device of the agent.
    pub device: DeviceId,
    /// The local version the service signature must replace.
    pub base_version: u64,
    /// Date of the requested controller signature.
    pub at: Timestamp,
}

impl Statement for ConsentRenewal {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.consent-renewal", KeyClass::Device)
    }
}

/// Authority receipt for a routine approval (§25 F3). Both ends reconstruct the signed
/// statement independently, from the reviewed rules and the rules still in force respectively.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentReissue {
    /// Exact requested version, device and signing time.
    pub request: ConsentRenewal,
    /// Security owner's original review time, unchanged by reissue.
    pub reviewed_at: Timestamp,
    /// Approval service signature over the reconstructed replacement.
    pub signatures: Vec<(ControllerKeyId, ControllerSignature)>,
}

impl Statement for ConsentReissue {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.consent-reissue", KeyClass::IdentityAuthority)
    }
}
