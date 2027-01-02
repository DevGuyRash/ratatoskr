//! Approvals (§6.9): the normative signed statement
//!
//! `approval = Sign_device("ratatoskr.approval" ‖ canonical(space_id, policy_generation, op_id,
//! op_digest, args_digest, scope_digest, request_id, request_generation, approver_principal,
//! decision, not_before, expiry))`
//!
//! carried in a message of kind `approval`. `canonical` is RCE; the domain tag is
//! [`classes::APPROVAL`], so an approval signature never verifies as any other statement.
//! Verification against the operation being committed, thresholds, consumption and revocation
//! are the executor's (`rtk-delivery`); this module fixes the encoding and the digests.

use rtk_crypto::StatementClass;
use rtk_types::{Generation, HeaderDigest, PrincipalId, RequestId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::ProtoError;
use crate::sign::{Signed, Statement, classes, tagged_digest};

/// The approver's decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalDecision {
    /// Approves the operation within the scope.
    Approve,
    /// Rejects it.
    Reject,
}

/// The approval statement. Field names are the PRD's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// The space the operation runs in.
    pub space_id: SpaceId,
    /// The policy generation the approver saw.
    pub policy_generation: Generation,
    /// The registry operation.
    pub op_id: String,
    /// Digest of the typed operation ([`operation_digest`]).
    pub op_digest: [u8; 32],
    /// Digest of the typed arguments ([`args_digest`]).
    pub args_digest: [u8; 32],
    /// Digest of the resolved immutable scope or the standing scope ([`ApprovalScope::digest`]).
    pub scope_digest: [u8; 32],
    /// The request being approved.
    pub request_id: RequestId,
    /// The request generation; part of the signed bytes, so an approval of one generation does
    /// not satisfy another.
    pub request_generation: Generation,
    /// The approving principal.
    pub approver_principal: PrincipalId,
    /// Approve or reject.
    pub decision: ApprovalDecision,
    /// Not valid before.
    pub not_before: Timestamp,
    /// Not valid after.
    pub expiry: Timestamp,
}

impl Approval {
    /// What the controllers sign for this decision (§25 F1). The device signs the approval itself.
    pub fn controller_body(
        &self,
        schema: &str,
    ) -> Result<crate::ControllerStatementBody, ProtoError> {
        Ok(crate::ControllerStatementBody::Approval {
            digest: tagged_digest("ratatoskr.approval.controller-decision", &(schema, self))?,
        })
    }
}

impl Statement for Approval {
    fn statement_class(&self) -> StatementClass {
        classes::APPROVAL
    }
}

impl Signed<Approval> {
    /// The digest that consumes this approval in the evidence journal (§6.9, §19).
    pub fn digest(&self) -> Result<ApprovalDigest, ProtoError> {
        Ok(ApprovalDigest(tagged_digest(
            "ratatoskr.approval-digest",
            self,
        )?))
    }
}

/// Digest of a signed approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ApprovalDigest(pub [u8; 32]);

/// What an approval covers (§6.9). A mutable reference approves nothing: it is resolved to an
/// immutable set first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalScope {
    /// The resolved immutable set of `(seq, header_digest)` pairs.
    Resolved(Vec<(Seq, HeaderDigest)>),
    /// A standing scope for registrations that cover future messages: rendered to the approver
    /// as "approves future deliveries matching S until E."
    Standing {
        /// The selector `S`.
        selector: String,
        /// An upper bound on its reach (messages).
        reach_bound: u64,
        /// The expiry `E`.
        expiry: Timestamp,
    },
}

impl ApprovalScope {
    /// `scope_digest`.
    pub fn digest(&self) -> Result<[u8; 32], ProtoError> {
        tagged_digest("ratatoskr.approval-scope", self)
    }
}

/// Exact typed inputs behind a human approval, checked against all three signed digests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanApprovalDecision {
    pub approval: Approval,
    pub schema: String,
    pub args: Vec<u8>,
    pub scope: ApprovalScope,
}

/// `op_digest`: digest of the registry operation and its typed arguments.
pub fn operation_digest(op_id: &str, args: &[u8]) -> Result<[u8; 32], ProtoError> {
    tagged_digest(
        "ratatoskr.approval-op",
        &(op_id, serde_bytes::Bytes::new(args)),
    )
}

/// `args_digest`: digest of the typed arguments alone.
pub fn args_digest(args: &[u8]) -> Result<[u8; 32], ProtoError> {
    tagged_digest("ratatoskr.approval-args", serde_bytes::Bytes::new(args))
}
