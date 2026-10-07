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
mod outbound;
mod patterns;
mod register;
mod request;
mod retry;
mod sequencer;

pub use approval::{
    ApprovalBook, ApprovalCandidate, ApprovalContext, ApprovalPlan, ReactionBook,
    ReactionSemantics, progress, reaction_has_authority, reaction_semantics, scope_allows,
};
pub use budget::{
    BudgetId, BudgetLedger, BudgetMode, CostInput, CredentialControl, DefensibleCost, PriceTable,
    Reservation, ReservationState, defensible_maximum,
};
pub use claim::{Claim, ClaimCoordinator, ClaimState, anycast_outcome};
pub use control::{
    Andon, Cancellation, CancellationState, CancellationTree, CleanupStep, CooperativeInterrupt,
    ExecutionScope, ForceCloseRecord, InterruptState, Notice, NoticeBoard, TaintLineage,
    TrustFloor, dispatch_level,
};
pub use delegation::{
    Constraint, DelegationChain, DelegationStep, InheritedConstraints, Workflow, WorkflowStep,
    WorkflowStepState,
};
pub use effect::{
    AttemptState, CallPermit, EffectChecks, EffectClassification, EffectDeclaration, EffectMachine,
    EpochResolution, ExternalResult, JournalResult, RecoveredOutcome, RecoveryAction,
    classify_operation, derive_attempt_commitment,
};
pub use error::{DeliveryError, Result};
pub use federation::{
    Anchor, AnchorReconciliation, EquivocationDetector, EquivocationEvidence, EquivocationResult,
    Partition, SequenceStamp, SequencerView, SuccessionPolicy, SuccessionQuorum, SuccessionSigner,
    SuccessionStatement, SuccessionVote, decode_succession, reconcile_after_anchor, valid_stamp,
    verify_succession,
};
pub use outbound::{
    AuthorizationDecision, BridgeAuthorization, BridgeRoute, EgressAuthorization,
    NotifyAuthorization, OutboundKind, OutboundMachine, OutboundState, authorize_egress,
    authorize_notify, bridge_route, outbound_event_id,
};
pub use patterns::{
    CommitRevealRound, Commitment, Dependency, DerivationInput, DerivationPlan, DerivativeCopy,
    FloorControl, FloorState, RevealPhase, commit, cross_post_decision, derive_summary,
    fork_decision, verify_opening, wait_for,
};
pub use register::{Register, RegisterVersion, SpendRegister, SpendWrite};
pub use request::{
    ACCEPTANCE_DEADLINE, AcceptanceEvidence, AcceptanceStatement, CloseReason, DISPUTE_WINDOW,
    LifecycleEvent, RequestAdmission, RequestBook, RequestLifecycle, RequestState,
    validate_request_admission,
};
pub use retry::{
    DeadLetter, DeliveryQueueItem, RedriveChecks, RetryDecision, RetryPolicy, retry_after,
    safe_redrive,
};
pub use sequencer::{
    Acceptance, ParentAncestry, QueueDecision, RecipientQueue, SendKey, SendRequest, Sequencer,
    SequencerConfig, SequencerDecision, accept_generation, validate_ancestry,
};

pub use rtk_crypto::{EffectKey, args_commitment, effect_id, ext_key};
/// Re-export the protocol and crypto records most drivers need at a delivery boundary.
pub use rtk_proto::{
    ArgsCommitment, AttemptEvent, AttemptRecord, DisclosureIntent, EvidenceEvent, OutcomeRecord,
    OutcomeStatus, ReconciliationRecord, Resolution,
};
