use std::collections::BTreeSet;

use rtk_proto::{ApprovalDecision, ApprovalScope};
use rtk_types::{Generation, Outcome, PrincipalId, RequestId, Timestamp};

use crate::error::{DeliveryError, Result};

/// One verified approval ready for consumption at the commit point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalEntry {
    /// Approval digest.
    pub digest: rtk_proto::ApprovalDigest,
    /// Request it names.
    pub request_id: RequestId,
    /// Request generation.
    pub request_generation: Generation,
    /// Operation ID.
    pub op_id: String,
    /// Immutable arguments digest.
    pub args_digest: [u8; 32],
    /// Immutable scope digest.
    pub scope_digest: [u8; 32],
    /// Principal approver.
    pub principal: PrincipalId,
    /// Decision.
    pub decision: ApprovalDecision,
    /// Validity interval.
    pub not_before: Timestamp,
    /// Expiry.
    pub expiry: Timestamp,
    /// Whether consumed.
    pub consumed: bool,
    /// Whether revoked before commit.
    pub revoked: bool,
}

impl ApprovalEntry {
    /// Check immutable scope and validity.
    pub fn valid_for(
        &self,
        now: Timestamp,
        request: RequestId,
        generation: Generation,
        op: &str,
        args: [u8; 32],
        scope: [u8; 32],
    ) -> bool {
        !self.consumed
            && !self.revoked
            && self.request_id == request
            && self.request_generation == generation
            && self.op_id == op
            && self.args_digest == args
            && self.scope_digest == scope
            && now >= self.not_before
            && now <= self.expiry
            && self.decision == ApprovalDecision::Approve
    }
}

/// Approval verifier/consumer. The caller performs durable consumption in the same transaction
/// as the effect; this machine ensures one digest can be consumed only once.
#[derive(Clone, Debug, Default)]
pub struct ApprovalBook {
    entries: Vec<ApprovalEntry>,
}

impl ApprovalBook {
    /// Add a verified approval.
    pub fn add(&mut self, entry: ApprovalEntry) {
        self.entries.push(entry);
    }
    /// Revoke an approval before the commit point.
    pub fn revoke(&mut self, digest: rtk_proto::ApprovalDigest) -> Result<()> {
        self.entries
            .iter_mut()
            .find(|entry| entry.digest == digest)
            .map(|entry| {
                entry.revoked = true;
            })
            .ok_or(DeliveryError::Outcome(Outcome::NotFound))
    }
    /// Consume one approval if valid and not raced by revocation.
    #[allow(clippy::too_many_arguments)]
    pub fn consume(
        &mut self,
        digest: rtk_proto::ApprovalDigest,
        now: Timestamp,
        request: RequestId,
        generation: Generation,
        op: &str,
        args: [u8; 32],
        scope: [u8; 32],
    ) -> Result<()> {
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.digest == digest)
            .ok_or(DeliveryError::Outcome(Outcome::NotFound))?;
        if !entry.valid_for(now, request, generation, op, args, scope) {
            return Err(DeliveryError::Outcome(Outcome::PolicyDenied));
        }
        entry.consumed = true;
        Ok(())
    }
    /// Count distinct approving principals for a request and scope.
    #[allow(clippy::too_many_arguments)]
    pub fn threshold_met(
        &self,
        now: Timestamp,
        request: RequestId,
        generation: Generation,
        op: &str,
        args: [u8; 32],
        scope: [u8; 32],
        k: usize,
    ) -> bool {
        let principals: BTreeSet<_> = self
            .entries
            .iter()
            .filter(|entry| entry.valid_for(now, request, generation, op, args, scope))
            .map(|entry| entry.principal)
            .collect();
        principals.len() >= k
    }
    /// Read entries.
    pub fn entries(&self) -> &[ApprovalEntry] {
        &self.entries
    }
}

/// Check a proto approval scope against an immutable target. Standing approvals are bounded by
/// their expiry and selector; callers resolve the selector before committing.
pub fn scope_allows(
    scope: &ApprovalScope,
    now: Timestamp,
    target_seq: Option<rtk_types::Seq>,
    target_header: Option<rtk_types::HeaderDigest>,
    selector: &str,
) -> bool {
    match scope {
        ApprovalScope::Resolved(items) => target_seq
            .zip(target_header)
            .is_some_and(|target| items.contains(&target)),
        ApprovalScope::Standing {
            selector: expected,
            reach_bound,
            expiry,
        } => {
            now <= *expiry
                && expected == selector
                && target_seq.is_some_and(|seq| seq.0 <= *reach_bound)
        }
    }
}

/// Reactions carry no authority and never satisfy an approval threshold.
pub fn reaction_has_authority() -> bool {
    false
}

/// Progress may be sent only by the current claim holder.
pub fn progress_allowed(
    current_holder: Option<rtk_types::DeviceId>,
    sender: rtk_types::DeviceId,
) -> Result<()> {
    if current_holder == Some(sender) {
        Ok(())
    } else {
        Err(DeliveryError::Outcome(Outcome::Fenced))
    }
}
