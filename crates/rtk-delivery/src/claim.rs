use rtk_types::{DeviceId, DurationMs, Generation, Outcome, RequestId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::{DeliveryError, Result};

/// A leased request claim. The generation is the fencing token for every subsequent write.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    /// Claimed request.
    pub request_id: RequestId,
    /// Current holder.
    pub holder: DeviceId,
    /// Monotone fencing generation.
    pub claim_generation: Generation,
    /// Lease expiry.
    pub lease_expires_at: Timestamp,
}

impl Claim {
    /// Whether the lease is still valid at `now`.
    pub fn valid_at(&self, now: Timestamp) -> bool {
        now < self.lease_expires_at
    }

    /// Check holder and generation under the storage lock's decision inputs.
    pub fn accepts(&self, holder: DeviceId, generation: Generation, now: Timestamp) -> bool {
        self.holder == holder && self.claim_generation == generation && self.valid_at(now)
    }
}

/// Anycast claim state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimState {
    Unclaimed,
    Held(Claim),
    Stale(Claim),
}

/// A pure claim coordinator. The driver persists each transition as an E1 transaction.
#[derive(Clone, Debug)]
pub struct ClaimCoordinator {
    request_id: RequestId,
    state: ClaimState,
    next_generation: Generation,
}

impl ClaimCoordinator {
    /// Create an unclaimed request.
    pub const fn new(request_id: RequestId) -> Self {
        Self {
            request_id,
            state: ClaimState::Unclaimed,
            next_generation: Generation(0),
        }
    }

    /// Current state.
    pub const fn state(&self) -> ClaimState {
        self.state
    }
    /// Current generation, including the next generation to allocate.
    pub const fn next_generation(&self) -> Generation {
        self.next_generation
    }

    /// Acquire or take over a lease. An unexpired claim cannot be stolen.
    pub fn acquire(
        &mut self,
        holder: DeviceId,
        now: Timestamp,
        lease: DurationMs,
    ) -> Result<Claim> {
        if let ClaimState::Held(current) = self.state {
            if current.valid_at(now) {
                return Err(DeliveryError::Outcome(Outcome::Overloaded));
            }
            self.state = ClaimState::Stale(current);
        }
        let generation = self
            .next_generation
            .next()
            .ok_or(DeliveryError::Outcome(Outcome::Failed))?;
        let claim = Claim {
            request_id: self.request_id,
            holder,
            claim_generation: generation,
            lease_expires_at: now.saturating_add(lease),
        };
        self.next_generation = generation;
        self.state = ClaimState::Held(claim);
        Ok(claim)
    }

    /// Renew the current holder's lease without changing its generation.
    pub fn renew(
        &mut self,
        holder: DeviceId,
        generation: Generation,
        now: Timestamp,
        lease: DurationMs,
    ) -> Result<Claim> {
        match self.state {
            ClaimState::Held(mut claim) if claim.accepts(holder, generation, now) => {
                claim.lease_expires_at = now.saturating_add(lease);
                self.state = ClaimState::Held(claim);
                Ok(claim)
            }
            _ => Err(DeliveryError::Outcome(Outcome::Fenced)),
        }
    }

    /// Check a write path. A stale holder is rejected even if it has not observed takeover.
    pub fn check(&self, holder: DeviceId, generation: Generation, now: Timestamp) -> Result<()> {
        match self.state {
            ClaimState::Held(claim) if claim.accepts(holder, generation, now) => Ok(()),
            _ => Err(DeliveryError::Outcome(Outcome::Fenced)),
        }
    }

    /// Release a claim after a result or decline.
    pub fn release(
        &mut self,
        holder: DeviceId,
        generation: Generation,
        now: Timestamp,
    ) -> Result<()> {
        self.check(holder, generation, now)?;
        self.state = ClaimState::Unclaimed;
        Ok(())
    }

    /// A claimant declines under its own consent; the request returns to the pool.
    pub fn decline(
        &mut self,
        holder: DeviceId,
        generation: Generation,
        now: Timestamp,
    ) -> Result<()> {
        self.release(holder, generation, now)
    }
}

/// Result of trying all eligible anycast claimants.
pub fn anycast_outcome(eligible: usize, declined: usize) -> Outcome {
    if eligible > 0 && declined >= eligible {
        Outcome::NoWillingExecutor
    } else {
        Outcome::DurablyQueued
    }
}
