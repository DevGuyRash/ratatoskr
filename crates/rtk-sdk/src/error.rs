//! The one error type of the endpoint library. Every variant maps to exactly one typed outcome
//! (§6.5, P8); diagnostics name the failing rule and never carry content, keys or tokens.

use rtk_types::{HasOutcome, Outcome, Timestamp};

/// Why an endpoint operation was refused or did not complete.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SdkError {
    /// A key that its server has replaced signed this, and nothing here shows that it did so
    /// before the change.
    #[error(
        "The server has replaced the key that signed position {} of space {space}. Connect, so that the server can confirm that the key had signed this before the change. Then try again.", seq.0
    )]
    RetiredSigner {
        space: rtk_types::SpaceId,
        seq: rtk_types::Seq,
    },
    /// A large Welcome needs a confirmed file lifetime before admission.
    #[error(
        "Waiting for the server to confirm how long it will keep the members’ cards. They do not fit in the Welcome. Admission will be tried again."
    )]
    CardsPending,
    /// A positive receipt cannot be established for the original action (§18.4).
    #[error("{0} Keep the original record. Do not repeat the action.")]
    OriginalUnknown(&'static str),
    /// One step of recovery cannot go on. Keep the original outcome
    /// while saying who can supply the missing input.
    #[error("{reason}")]
    RecoveryStep {
        outcome: Outcome,
        reason: &'static str,
    },
    /// This principal is on probation, which this needs the end of (§13.3).
    #[error("{0}")]
    OnProbation(crate::OwnProbation),
    /// A ballot or installation would omit or skip positions (§18.4).
    #[error(transparent)]
    SuccessionHistory(#[from] rtk_broker::succession::HistoryGap),
    /// An identity history reached a lifetime limit.
    #[error("identity history full ({0})")]
    HistoryFull(#[from] rtk_identity::history::HistoryLimit),
    /// The installation predates the current endpoint layout.
    #[error(
        "This installation comes from an incompatible development build. Set it up anew in a new state directory."
    )]
    IncompatibleInstallation,
    /// Information only. Never substitute this principal as the destination.
    #[error("handle-retired")]
    HandleForward {
        principal: rtk_types::PrincipalId,
        org: String,
        until: Timestamp,
    },
    /// This space's signed copy restrictions would exceed the projection limit.
    #[error(
        "Copy restrictions for this space exceed 16 KiB. You can still deny copies for the whole space."
    )]
    CopyRestrictionTooLarge,
    /// None of the organization's signatures given with a declaration covers it now.
    #[error("The organization's signature does not count: {}.", .0.shortfall().unwrap_or_default())]
    OrgSignature(rtk_labels::inventory::OrgSignature),
    /// Public KT reports the quota scope without identifying the reader.
    #[error("overloaded: {0}")]
    LookupLimited(&'static str),
    /// Key-transparency verification failed.
    #[error("key transparency: {0}")]
    Kt(#[from] rtk_kt::KtError),
    /// A typed refusal or uncertainty, reported exactly as the PRD names it.
    #[error("{0}")]
    Outcome(Outcome),
    /// This member may change the sealed policy but cannot publish its projection.
    #[error("A role editor or space administrator must publish the broker update.")]
    PublisherNeeded,
    /// A role or a grant lets this member make the link, and the broker was not told of it yet.
    #[error(
        "The server does not know yet that you may make this link. The device of an administrator or role editor tells it soon after it is connected."
    )]
    LinkRightUntold,
    /// An editor published any restrictions but could not relax a wake limit.
    #[error("A space administrator must publish the looser wake limits.")]
    AdministratorNeeded,
    /// Endpoint storage failed. `outcome-unknown` may have committed; the checkpoint-pending
    /// variant proves the write committed and only its WAL cleanup remains.
    #[error("endpoint storage: {0}")]
    Store(#[from] rtk_store::StoreError),
    /// An MLS refusal; the caller's transaction rolled back and the group state was reloaded.
    #[error("mls: {0}")]
    Mls(#[from] rtk_mls::Error),
    /// A wire structure was refused.
    #[error("protocol: {0}")]
    Proto(#[from] rtk_proto::ProtoError),
    /// The broker transport failed.
    #[error("transport: {0}")]
    Transport(#[from] rtk_proto::TransportError),
    /// An identity decision refused.
    #[error("identity: {0}")]
    Identity(#[from] rtk_identity::IdentityError),
    /// A policy decision refused.
    #[error("policy: {0}")]
    Policy(#[from] rtk_policy::PolicyError),
    /// A delivery or effect decision refused.
    #[error("delivery: {0}")]
    Delivery(#[from] rtk_delivery::DeliveryError),
    /// A retention or burn decision refused.
    #[error("retention: {0}")]
    Retention(#[from] rtk_retention::Error),
    /// A cryptographic check failed.
    #[error("crypto: {0}")]
    Crypto(#[from] rtk_crypto::CryptoError),
    /// The device key store failed.
    #[error("key store: {0}")]
    KeyStore(#[from] rtk_crypto::KeyStoreError),
    /// The compute pool refused or lost a job.
    #[error("compute pool: {0}")]
    Pool(#[from] rtk_crypto::PoolError),
    /// An outbound network operation failed.
    #[error("network: {0}")]
    Net(#[from] rtk_net::Error),
    /// A wake decision refused.
    #[error("wake: {0}")]
    Wake(rtk_wake::WakeError),
    /// The reply did not leave. Ask the local controller about this target.
    #[error("automatic reply requires controller attention")]
    ReplyStopped(rtk_types::MessageRef),
    /// An encoding failed or stored bytes did not decode.
    #[error("encoding: {0}")]
    Codec(#[from] rtk_codec::Error),
    /// A configured failpoint fired at a persistence boundary.
    #[error("failpoint {0} fired")]
    Failpoint(String),
    /// A local invariant failed; the static text names it.
    #[error("invalid: {0}")]
    Invalid(&'static str),
    /// The decision needs a human: `ceremony-required` with the proposal a conforming ceremony
    /// client completes (§20.1). Fetch it with [`Endpoint::proposal`](crate::Endpoint::proposal).
    #[error("ceremony-required: {0}")]
    CeremonyRequired(rtk_types::ProposalId),
    /// A notify-only change shown before a human sends (§4.3).
    #[error("Audience changed in {0}. Nothing sent. Review the changes and retry.\n{1}")]
    AudienceChanged(rtk_types::SpaceId, String),
    /// An agent's first message to a transparent space since that is public (§6.2): refused once,
    /// `policy-denied`, so that the agent knows before it writes for everyone. The next one goes.
    #[error("policy-denied: the space is public now")]
    SpaceIsPublic,
    /// A space's policy named an amount as its budget, which nothing would hold anybody to (§6.15).
    #[error(
        "policy-denied: a space's policy only says that requests need a budget claim (swarm_budget 1). Amounts are set with `rtk budget apply`."
    )]
    BudgetAmount,
    /// A change of the members or the policy waits, because this device may have lost the right to it
    /// without hearing of it (§4.3, §7.7): `policy-input-stale`.
    #[error("policy-input-stale: {}", MAY_BE_BEHIND)]
    MayBeBehind,
    /// A re-issue already led to an enrollment, possibly since the last backup.
    #[error(
        "The replacement {0} already enrolled. If the member is still active and lost everything, re-identify them and request a re-issue for {0}."
    )]
    ReplacementEnrolled(rtk_types::PrincipalId),
    /// The creator disappeared after consumption but before posting an answer.
    #[error(
        "The link was used. Ask the organization to check whether it enrolled this device before trying another link."
    )]
    EnrollmentUnresolved,
    /// The publisher is known but the principal lacks a matching home-org grant.
    #[error("Your organization must grant you template:apply for publisher {0}.")]
    TemplateGrantRequired(rtk_types::OrgId),
    /// The high-risk rights of this device are withheld (§4.6): `policy-denied`, and why.
    #[error("policy-denied: {0}")]
    Withheld(Withheld),
    /// A second local begin cannot acquire the same handling slot (§10.1).
    #[error(
        "Work on this request has already begun. Use `rtk handling get` with the same space and request to see its state."
    )]
    HandlingBegun,
    /// A statement about this principal's consent cannot be journaled from here (§12.9), and why.
    #[error("{outcome}: {0}", outcome = .0.outcome())]
    Consent(ConsentRefused),
    /// A server dated its own answer further from this device's clock than two clocks may differ:
    /// `policy-input-stale`, and why.
    #[error("policy-input-stale: {}", CLOCKS_APART)]
    ClocksApart,
    /// This device carries as many gifts of one maker out of a space as it can keep up:
    /// `overloaded`, and why.
    #[error("overloaded: {}", CARRIES_ENOUGH)]
    CarriesEnough,
    /// What a machine asks for counts but for its dates, which this device's clock reaches within a
    /// minute: `policy-input-stale`, and why. Asked again then, it is granted.
    #[error("policy-input-stale: {}", DATED_AHEAD)]
    DatedAhead,
    /// A link could not be fetched from its server, or its ticket not be redeemed or used there.
    #[error("link: {0}")]
    Link(Box<rtk_links::Error>),
    /// No notices of a space may go to a platform (§17.6): `policy-denied`, and which rule says so.
    #[error("policy-denied: {0}")]
    NotifyRefused(NotifyRefused),
}

const MAY_BE_BEHIND: &str = "This device missed something in the space that may have changed what it may do there. It asks the other members for a copy, or to let it in again. Try again when one who read it has been online. After a week it no longer waits for that.";

/// Which rule keeps notices of a space from a platform (§12.9, §17.6), as the principal whose own
/// notices they are reads it.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NotifyRefused {
    /// The space's policy.
    #[error("This space allows no notices to other services. Whoever administers it decides that.")]
    Space,
    /// The principal lacks `read` there.
    #[error("You have no right to read this space, so you can get no notices of it.")]
    Unreadable,
    /// The principal's own consent does not approve this platform.
    #[error("Your own consent does not approve {0} as a destination for notices.")]
    Destination(String),
    /// The same for an agent, whose operator lists what it approves (§25 F3).
    #[error(
        "This agent's consent does not approve {0} as a destination for notices. Its operator adds \"{0}\" to `approved_destinations` under [consent] in the daemon.toml file of the daemon's state directory, and restarts the daemon."
    )]
    AgentDestination(String),
    /// The principal's own consent does not accept the space, whatever the destination.
    #[error(
        "Your own consent does not accept this space as it is now, so no notices of it are sent. `rtk consent review` shows your rules."
    )]
    Posture,
}

/// What a person is told for [`SdkError::ClocksApart`].
pub const CLOCKS_APART: &str =
    "the clocks of this machine and of the server are more than a minute apart; set both right";
/// What a person is told for [`SdkError::CarriesEnough`].
const CARRIES_ENOUGH: &str = "this device already carries 256 secrets of that giver out of this space, and keeps no more of them usable. Nothing was sent. Let another member forward it, or wait until one of the others has ended";
/// What a person is told for [`SdkError::DatedAhead`].
pub const DATED_AHEAD: &str = "the clock of the machine that asks is a little ahead of this one's; ask again in a minute at most";

/// Why a device of a recovered principal has no high-risk right now (§4.6), as its person reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Withheld {
    /// The recovery is not in the journal yet, so the time to object has not begun.
    #[error(
        "The recovery that brought this device is not announced yet. Until it is, and until the time to object to it is over after that (72 hours unless your organization chose another), no device of yours has a high-risk right: none can invite or admit anybody, declassify, share a secret or spend."
    )]
    Unannounced,
    /// The time to object is over then.
    #[error(
        "This identity was recovered, and the time to object is over at {}. Until then no device of yours has a high-risk right: none can invite or admit anybody, declassify, share a secret or spend.",
        .0.rfc3339()
    )]
    Until(Timestamp),
    /// Somebody objected in time.
    #[error(
        "Somebody objected to the recovery that brought this device, so it has no high-risk right: it cannot invite or admit anybody, declassify, share a secret or spend."
    )]
    Objected,
}

/// Why this device does not journal a signed statement about its principal's consent, as the person
/// reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConsentRefused {
    /// It was signed as it reads.
    #[error(
        "This statement says in the open whom you refuse, and everybody who shares a space with you could read it on the server. Sign it once more with this version of `rtkd device sign`, which seals it."
    )]
    Readable,
    /// It is sealed, and nobody told this device what it says.
    #[error(
        "This statement is sealed, and what it says is missing. Take the text exactly as `rtkd device sign` printed it."
    )]
    Closed,
    /// An earlier one that is in effect cannot be read on this device.
    #[error(
        "An earlier change of your consent is in effect, and this device does not know what it says. It asks your other devices for that; those that share a note-to-self with it answer once they are online. If you still have the signed text of that change, give it to this device as you gave it to the other one. If neither is possible any more, preview a new list with `rtk consent reset`. It prepares a `consent-reset` with `\"follows\":{}`. It replaces everything decided before.",
        json(.follows)
    )]
    Unread {
        /// What a statement that starts anew has to name.
        follows: Option<[u8; 32]>,
    },
}

impl ConsentRefused {
    fn outcome(&self) -> Outcome {
        match self {
            Self::Readable => Outcome::PolicyDenied,
            Self::Closed => Outcome::Malformed,
            Self::Unread { .. } => Outcome::PolicyInputStale,
        }
    }
}

/// `digest` as it stands in the JSON of a statement.
fn json(digest: &Option<[u8; 32]>) -> String {
    digest.map_or_else(
        || "null".to_owned(),
        |digest| format!("{digest:?}").replace(' ', ""),
    )
}

impl SdkError {
    /// A typed refusal.
    pub fn outcome_error(outcome: Outcome) -> Self {
        SdkError::Outcome(outcome)
    }
}

impl From<Outcome> for SdkError {
    fn from(outcome: Outcome) -> Self {
        SdkError::Outcome(outcome)
    }
}

impl From<rtk_links::Error> for SdkError {
    fn from(error: rtk_links::Error) -> Self {
        SdkError::Link(Box::new(error))
    }
}

impl From<rtk_wake::WakeError> for SdkError {
    fn from(error: rtk_wake::WakeError) -> Self {
        SdkError::Wake(error)
    }
}

impl From<rtk_env::FailpointError> for SdkError {
    fn from(error: rtk_env::FailpointError) -> Self {
        SdkError::Failpoint(error.name().to_owned())
    }
}

impl From<rusqlite::Error> for SdkError {
    fn from(error: rusqlite::Error) -> Self {
        SdkError::Store(rtk_store::StoreError::Backend(error.to_string()))
    }
}

impl HasOutcome for SdkError {
    /// The outcome a caller reports. A failpoint is a simulated crash and reports `failed`:
    /// nothing after it ran.
    fn outcome(&self) -> Outcome {
        match self {
            SdkError::CardsPending => Outcome::TargetUnavailable,
            SdkError::OnProbation(_) => Outcome::PolicyDenied,
            SdkError::RecoveryStep { outcome, .. } => outcome.clone(),
            SdkError::OriginalUnknown(_) => Outcome::OutcomeUnknown { reason: None },
            SdkError::RetiredSigner { .. } => Outcome::DependencyMissing,
            SdkError::SuccessionHistory(gap) => gap.outcome(),
            Self::HistoryFull(_) => Outcome::NotAdmitted,
            Self::HandleForward { .. } => Outcome::HandleRetired,
            SdkError::Kt(error) => error.outcome(),
            SdkError::Outcome(outcome) => outcome.clone(),
            SdkError::PublisherNeeded | SdkError::AdministratorNeeded => Outcome::PolicyDenied,
            SdkError::LinkRightUntold => Outcome::PolicyInputStale,
            SdkError::Store(error) => error.outcome(),
            SdkError::Mls(error) => error.outcome(),
            SdkError::Proto(error) => error.outcome(),
            SdkError::Transport(error) => error.outcome(),
            SdkError::Identity(error) => error.outcome(),
            SdkError::Policy(error) => error.outcome(),
            SdkError::Delivery(error) => error.outcome(),
            SdkError::Retention(error) => error.outcome(),
            SdkError::Crypto(error) => error.outcome(),
            SdkError::KeyStore(error) => error.outcome(),
            SdkError::Pool(error) => error.outcome(),
            SdkError::Net(error) => error.outcome(),
            SdkError::Wake(error) => error.outcome(),
            SdkError::AudienceChanged(..) | SdkError::ReplyStopped(_) => Outcome::PolicyDenied,
            SdkError::Codec(error) => error.outcome(),
            SdkError::IncompatibleInstallation => Outcome::CapabilityAbsent,
            SdkError::Failpoint(_) => Outcome::Failed,
            SdkError::Invalid(_) => Outcome::Malformed,
            SdkError::CeremonyRequired(_) => Outcome::CeremonyRequired,
            SdkError::EnrollmentUnresolved => Outcome::OutcomeUnknown { reason: None },
            SdkError::ReplacementEnrolled(_)
            | SdkError::SpaceIsPublic
            | SdkError::BudgetAmount
            | SdkError::TemplateGrantRequired(_) => Outcome::PolicyDenied,
            SdkError::HandlingBegun => Outcome::CasConflict,
            SdkError::Withheld(_) => Outcome::PolicyDenied,
            SdkError::OrgSignature(rtk_labels::inventory::OrgSignature::Expired) => {
                Outcome::PolicyInputStale
            }
            SdkError::OrgSignature(_) => Outcome::PolicyDenied,
            SdkError::MayBeBehind => Outcome::PolicyInputStale,
            SdkError::Consent(why) => why.outcome(),
            SdkError::LookupLimited(_)
            | SdkError::CarriesEnough
            | Self::CopyRestrictionTooLarge => Outcome::Overloaded,
            SdkError::ClocksApart | SdkError::DatedAhead => Outcome::PolicyInputStale,
            SdkError::Link(error) => error.outcome(),
            SdkError::NotifyRefused(_) => Outcome::PolicyDenied,
        }
    }

    fn proposal(&self) -> Option<rtk_types::ProposalId> {
        match self {
            SdkError::CeremonyRequired(proposal) => Some(*proposal),
            _ => None,
        }
    }

    fn explanation(&self) -> Option<String> {
        match self {
            Self::Identity(rtk_identity::IdentityError::AdmissionRejected { check: rtk_identity::AdmissionCheck::ClientClass }) =>
                Some("This space excludes devices running code served by the host. Join from a native client.".into()),
            Self::Kt(rtk_kt::KtError::NoQuorum | rtk_kt::KtError::Stale) =>
                Some("Check the configured independent witnesses and refresh the key log. Retry with a fresh checkpoint signed by the required witnesses.".into()),
            SdkError::OriginalUnknown(_) | SdkError::RecoveryStep { .. } | SdkError::AudienceChanged(..) | SdkError::CardsPending | SdkError::OnProbation(_) => Some(self.to_string()),
            SdkError::RetiredSigner { .. } => Some(self.to_string()),
            SdkError::SuccessionHistory(gap) => gap.explanation(),
            SdkError::ReplacementEnrolled(_) | SdkError::IncompatibleInstallation | SdkError::HandlingBegun | SdkError::EnrollmentUnresolved | SdkError::BudgetAmount | SdkError::TemplateGrantRequired(_) => Some(self.to_string()),
            SdkError::ReplyStopped(_) => Some("Check rtk approval list with your controller. Return a result without reply_to if only the work needs closing.".into()),
            Self::HistoryFull(limit) => Some(limit.explanation()),
            Self::Retention(rtk_retention::Error::DefaultCeilingBelowFloor) => Some(self.to_string()),
            SdkError::Withheld(why) => Some(why.to_string()),
            SdkError::MayBeBehind => Some(MAY_BE_BEHIND.to_owned()),
            SdkError::Consent(why) => Some(why.to_string()),
            SdkError::Store(error) => error.explanation(),
            SdkError::Codec(error) => error.explanation(),
            SdkError::Link(error) => error.explanation(),
            Self::HandleForward { principal, org, until } => Some(format!("Retired handle. Forward to {principal} at {org} until {} (Unix ms).", until.as_millis())),
            Self::CopyRestrictionTooLarge | Self::OrgSignature(_) => Some(self.to_string()),
            SdkError::LookupLimited(reason) => Some((*reason).to_owned()),
            SdkError::ClocksApart => Some(CLOCKS_APART.to_owned()),
            SdkError::CarriesEnough => Some(CARRIES_ENOUGH.to_owned()),
            SdkError::DatedAhead => Some(DATED_AHEAD.to_owned()),
            SdkError::NotifyRefused(why) => Some(why.to_string()),
            _ => None,
        }
    }

    fn retry_after(&self) -> Option<rtk_types::DurationMs> {
        match self {
            SdkError::Link(error) => error.retry_after(),
            // A place comes free when a gift ends, which is no matter of moments.
            SdkError::CarriesEnough => Some(rtk_types::DurationMs::from_hours(1)),
            _ => None,
        }
    }
}

/// The result alias used across the library.
pub type Result<T, E = SdkError> = std::result::Result<T, E>;
