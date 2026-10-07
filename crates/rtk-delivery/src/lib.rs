//! Decisions: sequencer, claims, effects, retries, registers, budgets, delivery machines.
//!
//! PRD: §6.5, §6.6, §6.9, §6.13, §10, §14, §18, §19.
#![forbid(unsafe_code)]

mod approval;
mod budget;
mod claim;
mod control;
mod delegation;
mod effect;
mod error;
mod federation;
mod journal;
mod outbound;
mod patterns;
mod register;
mod request;
mod retry;
mod sequencer;
mod wake;

pub use approval::{
    ApprovalBook, ApprovalEntry, progress_allowed, reaction_has_authority, scope_allows,
};
pub use budget::{
    BudgetLedger, BudgetMode, CostInput, CredentialControl, DefensibleCost, PriceTable,
    Reservation, ReservationState, defensible_maximum,
};
pub use claim::{Claim, ClaimCoordinator, ClaimState, anycast_outcome};
pub use control::{
    Andon, AndonTarget, Cancellation, CancellationState, CleanupStep, CooperativeInterrupt,
    InterruptState, Notice, NoticeBoard, TaintLineage, TrustFloor, WakeCoalescer, dispatch_level,
};
pub use delegation::{
    Constraint, DelegationChain, DelegationStep, InheritedConstraints, Workflow, WorkflowStep,
    WorkflowStepState,
};
pub use effect::{
    AttemptPhase, AttemptState, EffectClassification, EffectDecision, EffectMachine,
    ExternalResult, JournalResult, OperationDescriptor, ReconcileDecision, TakeoverDecision,
    classify_internal, classify_operation, derive_attempt_commitment, derive_effect_id_for,
    derive_external_key,
};
pub use error::{DeliveryError, Result};
pub use federation::{
    Anchor, AnchorReconciliation, EquivocationDetector, EquivocationResult, Partition,
    SequenceStamp, SequencerView, SuccessionStatement, reconcile_after_anchor, valid_stamp,
};
pub use journal::{EvidenceJournal, JournalAppend, JournalCompleteness};
pub use outbound::{
    AuthorizationDecision, BridgeGate, EgressMachine, EgressState, OutboundKind, OutboundMachine,
    OutboundState, bridge_gates,
};
pub use patterns::{
    CommitRevealRound, Commitment, DerivationDecision, DerivedSummary, ErrorWatcher, FloorControl,
    FloorState, ForkProvenance, QuorumWake, RevealPhase, commit, cross_post_decision,
    derive_summary, fork_decision, mark_withheld, quorum_wake, verify_opening, wait_for,
};
pub use register::{Register, RegisterVersion, SpendRegister, SpendWrite};
pub use request::{
    ACCEPTANCE_DEADLINE, AcceptanceEvidence, CloseReason, DISPUTE_WINDOW, DependencyStatus,
    DependencyWait, LifecycleEvent, RequestAdmission, RequestLifecycle, RequestState,
    dependency_status, validate_request_admission,
};
pub use retry::{
    DeadLetter, QuarantineEntry, RetryDecision, RetryPolicy, retry_after, safe_redrive,
};
pub use sequencer::{
    Acceptance, ParentAncestry, QueueDecision, RecipientQueue, SendKey, SendRequest, Sequencer,
    SequencerConfig, SequencerDecision, accept_generation, validate_ancestry, wake_target_count,
};
pub use wake::{WakeGrant, WakeGrantInput, endpoint_dispatch, grant_wake, validate_wake_targets};

pub use rtk_crypto::{EffectKey, args_commitment, effect_id, ext_key};
/// Re-export the protocol and crypto records most drivers need at a delivery boundary.
pub use rtk_proto::{
    ArgsCommitment, AttemptEvent, AttemptRecord, DisclosureIntent, EvidenceEvent, OutcomeRecord,
    OutcomeStatus, ReconciliationRecord, Resolution,
};
