use rtk_types::{Outcome, WakeLevel, WakeReason};

use crate::error::{DeliveryError, Result};

/// Inputs to the broker's wake grant decision. The role right and interrupt right are separate;
/// recipient consent can only reduce the requested level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WakeGrantInput {
    /// Sender's requested level.
    pub requested: WakeLevel,
    /// Highest level allowed by sender role.
    pub role_ceiling: WakeLevel,
    /// Highest level allowed by recipient consent.
    pub consent_ceiling: WakeLevel,
    /// Whether the sender has a wake right for this target.
    pub has_wake_right: bool,
    /// Whether the sender has the separate interrupt right.
    pub has_interrupt_right: bool,
    /// Whether the sender/recipient wake budget has headroom.
    pub budget_available: bool,
}

/// Broker wake result and the visible typed reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WakeGrant {
    /// Granted level in the broker-signed annotation.
    pub granted: WakeLevel,
    /// Typed reason when reduced.
    pub reason: Option<WakeReason>,
}

impl WakeGrant {
    /// Whether the request was fully granted.
    pub fn unchanged(&self, requested: WakeLevel) -> bool {
        self.granted == requested && self.reason.is_none()
    }
    /// Sender receipt outcome for this result.
    pub fn receipt_outcome(&self) -> Option<Outcome> {
        match self.reason {
            Some(WakeReason::NoRight) => Some(Outcome::WakeDenied {
                reason: Some(WakeReason::NoRight),
            }),
            Some(WakeReason::RateLimit) => Some(Outcome::WakeDowngraded {
                reason: Some(WakeReason::RateLimit),
            }),
            Some(WakeReason::RecipientPolicy) if self.granted == WakeLevel::None => {
                Some(Outcome::WakeDenied {
                    reason: Some(WakeReason::RecipientPolicy),
                })
            }
            Some(WakeReason::RecipientPolicy) => Some(Outcome::WakeDowngraded {
                reason: Some(WakeReason::RecipientPolicy),
            }),
            None => None,
        }
    }
}

/// Compute a wake grant. Messages remain deliverable even when wake is denied/downgraded.
pub fn grant_wake(input: WakeGrantInput) -> Result<WakeGrant> {
    if input.requested == WakeLevel::None {
        return Ok(WakeGrant {
            granted: WakeLevel::None,
            reason: None,
        });
    }
    if !input.has_wake_right {
        return Ok(WakeGrant {
            granted: WakeLevel::None,
            reason: Some(WakeReason::NoRight),
        });
    }
    if input.requested == WakeLevel::Interrupt && !input.has_interrupt_right {
        return Ok(WakeGrant {
            granted: WakeLevel::None,
            reason: Some(WakeReason::NoRight),
        });
    }
    if !input.budget_available {
        return Ok(WakeGrant {
            granted: WakeLevel::Normal
                .min(input.requested)
                .min(input.role_ceiling)
                .min(input.consent_ceiling),
            reason: Some(WakeReason::RateLimit),
        });
    }
    let role = input.role_ceiling.min(input.requested);
    let granted = role.min(input.consent_ceiling);
    let reason = (granted < input.requested).then_some(WakeReason::RecipientPolicy);
    Ok(WakeGrant { granted, reason })
}

/// An endpoint's four-way dispatch gate. A hostile broker cannot raise the role proof or consent
/// ceiling because all four inputs are reduced with `min`.
pub fn endpoint_dispatch(input: WakeGrantInput, broker_granted: WakeLevel) -> Result<WakeLevel> {
    if input.requested == WakeLevel::Interrupt && !input.has_interrupt_right {
        return Ok(WakeLevel::None);
    }
    Ok(input
        .requested
        .min(broker_granted)
        .min(input.consent_ceiling)
        .min(input.role_ceiling))
}

/// Validate wake targets against an audience. Empty targets are required for `none`.
pub fn validate_wake_targets(
    requested: WakeLevel,
    targets_nonempty: bool,
    audience_allows: bool,
) -> Result<()> {
    if requested == WakeLevel::None && targets_nonempty {
        return Err(DeliveryError::Outcome(Outcome::Malformed));
    }
    if requested != WakeLevel::None && !audience_allows {
        return Err(DeliveryError::Outcome(Outcome::PolicyDenied));
    }
    Ok(())
}
