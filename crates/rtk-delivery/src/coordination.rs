//! Sealed coordination commands and public projections for PRD §6.6, §6.13 and §10.1.
//! Services authenticate the sender, sequence commands and persist the existing decision machines in the same transaction as the message.
use crate::{CommitRevealRound, RegisterHistory, Workflow, WorkflowStep};
use rtk_types::{Generation, Outcome, PrincipalId, RequestId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum CoordinationCommand {
    /// The requester names one acceptance authority for this request (§6.5).
    AcceptanceAuthority {
        request: RequestId,
        authority: PrincipalId,
    },
    /// Operator-selected handling bounds for this space (§10.1).
    HandlingPolicy {
        max_attempts: u32,
        poison_after: u32,
    },
    CreateRound {
        round: RequestId,
        participants: BTreeSet<PrincipalId>,
        commit_deadline: Timestamp,
        reveal_deadline: Timestamp,
    },
    Commit {
        round: RequestId,
        digest: [u8; 32],
    },
    Reveal {
        round: RequestId,
        answer: Vec<u8>,
        nonce: [u8; 32],
    },
    CreateWorkflow {
        workflow: RequestId,
        steps: Vec<WorkflowStep>,
    },
    BeginStep {
        workflow: RequestId,
        request: RequestId,
        generation: Generation,
        resume: bool,
    },
    FinishStep {
        workflow: RequestId,
        request: RequestId,
        generation: Generation,
        outcome: Option<Outcome>,
    },
    CancelWorkflow {
        workflow: RequestId,
        request: RequestId,
    },
    Compensated {
        workflow: RequestId,
        request: RequestId,
    },
    RegisterHistory {
        register: String,
        history: RegisterHistory,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum CoordinationView {
    Round {
        round: CommitRevealRound,
        withheld: BTreeSet<PrincipalId>,
    },
    Workflow(Workflow),
}
