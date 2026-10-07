//! Join-consent verification and the ordering that keeps Welcome construction behind it.

use rtk_crypto::{SigningKey, VerifyingKey};
use rtk_proto::{ConsentDecision, DeviceCertificate, JoinConsent, KeyPackageRef, Signed};
use rtk_types::{PrincipalId, SpaceId, Timestamp};

use crate::admission::AdmissionAccepted;
use crate::error::IdentityError;

/// A join-consent that has been verified against the invitee's device key and expected context.
/// The fields are private so callers cannot manufacture this gate without verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedJoinConsent {
    consent: JoinConsent,
    verified_by: VerifyingKey,
}

impl VerifiedJoinConsent {
    /// Verifies a signed consent and all context values before returning the gate token.
    pub fn verify(
        signed: &Signed<JoinConsent>,
        invitee_certificate: &DeviceCertificate,
        space: SpaceId,
        key_package_ref: KeyPackageRef,
        inviter_principal: PrincipalId,
        now: Timestamp,
    ) -> Result<Self, IdentityError> {
        let consent = signed
            .verify(&invitee_certificate.device_key)
            .map_err(|_| IdentityError::SignatureInvalid)?
            .clone();
        if consent.space != space
            || consent.key_package_ref != key_package_ref
            || consent.inviter_principal != inviter_principal
            || now >= consent.expiry
        {
            return Err(IdentityError::AdmissionRejected {
                check: crate::error::AdmissionCheck::JoinConsent,
            });
        }
        Ok(Self {
            consent,
            verified_by: invitee_certificate.device_key,
        })
    }

    /// The verified wire record.
    pub fn consent(&self) -> &JoinConsent {
        &self.consent
    }

    /// The endpoint key that signed the consent.
    pub fn verified_by(&self) -> &VerifyingKey {
        &self.verified_by
    }

    /// Context values used by admission validation.
    pub fn space(&self) -> SpaceId {
        self.consent.space
    }

    /// KeyPackage reference.
    pub fn key_package_ref(&self) -> KeyPackageRef {
        self.consent.key_package_ref
    }

    /// Inviter principal.
    pub fn inviter_principal(&self) -> PrincipalId {
        self.consent.inviter_principal
    }

    /// Expiry.
    pub fn expiry(&self) -> Timestamp {
        self.consent.expiry
    }
}

/// Signs a join-consent on an invitee endpoint.  The resulting wire record must still be
/// verified by every member through [`VerifiedJoinConsent::verify`].
pub fn sign_join_consent(
    consent: JoinConsent,
    invitee_key: &SigningKey,
) -> Result<Signed<JoinConsent>, IdentityError> {
    Signed::sign(consent, invitee_key).map_err(|_| IdentityError::SignatureInvalid)
}

/// A Welcome gate.  It contains no MLS key material; the MLS crate may only derive Welcome
/// secrets after receiving this value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WelcomeAuthorization {
    consent: VerifiedJoinConsent,
    committed_at: Timestamp,
}

impl WelcomeAuthorization {
    /// Creates the authorization after a valid consent has been obtained.
    pub fn new(consent: VerifiedJoinConsent, committed_at: Timestamp) -> Self {
        Self {
            consent,
            committed_at,
        }
    }

    /// The verified consent.
    pub fn consent(&self) -> &VerifiedJoinConsent {
        &self.consent
    }

    /// Commit time.
    pub fn committed_at(&self) -> Timestamp {
        self.committed_at
    }
}

/// The endpoint-side join flow.  It makes the consent-before-commit ordering explicit and keeps
/// airlock content out of model execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinState {
    /// A request has not yet been answered.
    Invited,
    /// Manifest returned `ask`; the request is held until a ceremony.
    AirlockHeld { until: Timestamp },
    /// A valid consent is available.
    Consented(VerifiedJoinConsent),
    /// A commit and Welcome were created only after consent.
    Committed(WelcomeAuthorization),
    /// All members accepted the commit; the invitee's Welcome is pending.
    WelcomePending(WelcomeAuthorization),
    /// Welcome processed after a second manifest evaluation.
    Joined,
    /// Denied, declined, or lapsed.
    Ended,
    /// A commit failed checks (a)–(f); the space must be contradicted by the caller.
    Contradicted,
}

impl JoinState {
    /// Starts an invite under the invitee's manifest decision.
    pub fn invited(
        decision: ConsentDecision,
        now: Timestamp,
        airlock_window: rtk_types::DurationMs,
    ) -> Self {
        match decision {
            ConsentDecision::Allow => Self::Invited,
            ConsentDecision::Ask => Self::AirlockHeld {
                until: now.saturating_add(airlock_window),
            },
            ConsentDecision::Deny => Self::Ended,
        }
    }

    /// Allows an airlocked request after a ceremony and supplies the verified consent.
    pub fn allow(
        self,
        consent: VerifiedJoinConsent,
        now: Timestamp,
    ) -> Result<Self, IdentityError> {
        match self {
            JoinState::Invited => Ok(JoinState::Consented(consent)),
            JoinState::AirlockHeld { until } if now < until => Ok(JoinState::Consented(consent)),
            JoinState::AirlockHeld { .. } => Ok(JoinState::Ended),
            _ => Err(IdentityError::Invalid("join state")),
        }
    }

    /// Creates a Welcome authorization.  No API accepts an unverified `JoinConsent` here.
    pub fn commit(self, now: Timestamp) -> Result<Self, IdentityError> {
        match self {
            JoinState::Consented(consent) if now < consent.expiry() => {
                let auth = WelcomeAuthorization::new(consent, now);
                Ok(JoinState::Committed(auth))
            }
            JoinState::Consented(_) => Err(IdentityError::AdmissionRejected {
                check: crate::error::AdmissionCheck::JoinConsent,
            }),
            _ => Err(IdentityError::AdmissionRejected {
                check: crate::error::AdmissionCheck::JoinConsent,
            }),
        }
    }

    /// Marks the commit as accepted by all existing members.
    pub fn accept_commit(self, _admission: AdmissionAccepted) -> Result<Self, IdentityError> {
        match self {
            JoinState::Committed(auth) => Ok(JoinState::WelcomePending(auth)),
            _ => Err(IdentityError::Invalid("join commit state")),
        }
    }

    /// Re-checks the manifest immediately before Welcome processing. The policy engine owns the
    /// manifest evaluation; identity consumes its typed decision instead of a caller boolean.
    pub fn process_welcome(self, decision: ConsentDecision) -> Result<Self, IdentityError> {
        match (self, decision) {
            (JoinState::WelcomePending(_), ConsentDecision::Allow) => Ok(JoinState::Joined),
            (JoinState::WelcomePending(_), ConsentDecision::Ask | ConsentDecision::Deny) => {
                Ok(JoinState::Ended)
            }
            _ => Err(IdentityError::Invalid("welcome state")),
        }
    }

    /// Rejects a commit before an MLS epoch advance.
    pub fn reject_commit(self) -> Self {
        match self {
            JoinState::Committed(_) | JoinState::WelcomePending(_) => Self::Contradicted,
            other => other,
        }
    }

    /// Declines an airlocked or consented invitation before a commit exists.
    pub fn decline(self) -> Self {
        match self {
            JoinState::Invited | JoinState::AirlockHeld { .. } | JoinState::Consented(_) => {
                Self::Ended
            }
            other => other,
        }
    }

    /// Lapses an airlock at its recorded deadline.
    pub fn lapse(self, now: Timestamp) -> Self {
        match self {
            JoinState::AirlockHeld { until } if now >= until => Self::Ended,
            other => other,
        }
    }
}
