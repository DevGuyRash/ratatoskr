use rtk_types::{DeviceId, DurationMs, Generation, Outcome, RequestId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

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
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuorumStatus {
    Unknown,
    Established,
    Lost,
}

/// A pure claim coordinator. The driver persists each transition as an E1 transaction.
#[derive(Clone, Debug)]
pub struct ClaimCoordinator {
    request_id: RequestId,
    state: ClaimState,
    next_generation: Generation,
    eligible: BTreeSet<DeviceId>,
    declined: BTreeSet<DeviceId>,
    quorum: QuorumStatus,
}

impl ClaimCoordinator {
    /// Create an unclaimed request.
    pub const fn new(request_id: RequestId) -> Self {
        Self {
            request_id,
            state: ClaimState::Unclaimed,
            next_generation: Generation(0),
            eligible: BTreeSet::new(),
            declined: BTreeSet::new(),
            quorum: QuorumStatus::Unknown,
        }
    }

    /// Restore the last allocated generation and current lease from the locked request row.
    /// Last-generation survives release/expiry so a restart cannot reuse a stale holder's fence.
    pub fn from_stored(
        request: RequestId,
        last_generation: Generation,
        claim: Option<Claim>,
        eligible: BTreeSet<DeviceId>,
        declined: BTreeSet<DeviceId>,
    ) -> Result<Self> {
        if !eligible.is_empty() && !declined.is_subset(&eligible) {
            return Err(Outcome::Malformed.into());
        }
        if claim.is_some_and(|c| {
            c.request_id != request
                || c.claim_generation != last_generation
                || declined.contains(&c.holder)
        }) {
            return Err(Outcome::Malformed.into());
        }
        Ok(Self {
            request_id: request,
            state: claim.map_or(ClaimState::Unclaimed, ClaimState::Held),
            next_generation: last_generation,
            eligible,
            declined,
            quorum: QuorumStatus::Unknown,
        })
    }
    /// Freeze the addressed workers at submission, before any decline. The broker and
    /// recipients supply their authenticated roster and claim-right decisions (§6.6).
    pub fn pool(
        audience: &rtk_proto::Audience,
        members: impl IntoIterator<Item = (DeviceId, rtk_types::PrincipalId)>,
        may_claim: impl Fn(rtk_types::PrincipalId) -> bool,
    ) -> BTreeSet<DeviceId> {
        members
            .into_iter()
            .filter_map(|(device, principal)| {
                let addressed = match audience {
                    rtk_proto::Audience::Principals(targets) => targets.contains(&principal),
                    rtk_proto::Audience::ThreadSubscribers => true,
                };
                (addressed && may_claim(principal)).then_some(device)
            })
            .collect()
    }

    /// Role-addressed requests admit only these workers and remember declines.
    pub fn anycast(request: RequestId, eligible: BTreeSet<DeviceId>) -> Result<Self> {
        if eligible.is_empty() {
            return Err(Outcome::NoWillingExecutor.into());
        }
        let mut c = Self::new(request);
        c.eligible = eligible;
        Ok(c)
    }
    /// A partition without quorum must stop new claims and renewals.
    pub fn set_quorum(&mut self, value: QuorumStatus) {
        self.quorum = value;
    }
    pub fn exhausted(&self) -> bool {
        !self.eligible.is_empty() && self.eligible.is_subset(&self.declined)
    }
    pub const fn request_id(&self) -> RequestId {
        self.request_id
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
        if self.quorum != QuorumStatus::Established {
            return Err(Outcome::Fenced.into());
        }
        if self.exhausted() {
            return Err(Outcome::NoWillingExecutor.into());
        }
        if (!self.eligible.is_empty() && !self.eligible.contains(&holder))
            || self.declined.contains(&holder)
        {
            return Err(Outcome::DeclinedByExecutor.into());
        }
        let lease_expires_at = now
            .checked_add(lease)
            .filter(|at| *at > now)
            .ok_or(Outcome::Malformed)?;
        if let ClaimState::Held(current) = self.state
            && current.valid_at(now)
        {
            return Err(DeliveryError::Invalid("claim already held"));
        }
        let generation = self
            .next_generation
            .next()
            .ok_or(DeliveryError::Outcome(Outcome::Failed))?;
        let claim = Claim {
            request_id: self.request_id,
            holder,
            claim_generation: generation,
            lease_expires_at,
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
        if self.quorum != QuorumStatus::Established {
            return Err(Outcome::Fenced.into());
        }
        let expiry = now
            .checked_add(lease)
            .filter(|at| *at > now)
            .ok_or(Outcome::Malformed)?;
        match self.state {
            ClaimState::Held(mut claim) if claim.accepts(holder, generation, now) => {
                claim.lease_expires_at = expiry.max(claim.lease_expires_at);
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
    ) -> Result<Outcome> {
        self.release(holder, generation, now)?;
        self.declined.insert(holder);
        Ok(Outcome::DeclinedByExecutor)
    }
}
