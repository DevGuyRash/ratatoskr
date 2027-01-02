//! Deterministic delivery decisions for PRD §6.5–6.6, §6.9, §6.13, §10, §14, §15.1–15.2, §17.3, §17.6 and §18.2–18.5.
//!
//! `Sequencer` and `ClaimCoordinator` consume fenced storage projections. `Sequencer::accept` returns a proposal without mutation; `Sequencer::commit` applies it after the driver durably persists acceptance, deduplication, scheduling and fence checks together. Other transaction snapshots are discarded on abort, and acknowledgements wait for configured synchronous durability. Use `from_stored` to reconstruct these projections under the storage lock.
//!
//! `effect::EffectMachine` owns the journal-first external-call protocol. `prepare` emits the shared `EvidenceEvent`; only `JournalResult::DurableApplied` for that exact event permits `start_call`. `observe` and `record_outcome` create the signed coarse outcome append, and completion waits for its acknowledgement. `recover`, `restore_epochs`, E2 lookup, evidence-gap decisions and signed reconciliations govern restart. Persist local attempt copies and emit `attempt_copy` into the sender chain in the driver.
//!
//! `OutboundMachine` uses that same protocol for webhooks, bridge posts, notify notices, pings and burn deletions, adding authorization, byte-boundary semantics, payload commitments and C1 horizons. `ApprovalBook` verifies signatures and immutable bindings, returns a non-consuming plan, and applies consumption at the same commit point as the effect.
//!
//! `DeliveryQueue` owns bounded message/request handling, retries, poison quarantine and checked DLQ redrive. After a refused `begin`, the driver must `defer` transient refusals or `dead_letter` permanent ones so the next message can proceed. Persist each changed `DeliveryEntry` under the scheduling fence, including timeout records from `next_ready`.
//!
//! `RequestLifecycle`, `RequestBook`, `BudgetLedger`, `Register`, `SpendRegister`, `Workflow`, `CancellationTree`, `Andon`, `CooperativeInterrupt`, `NoticeBoard`, `TaintLineage`, floor control and commit-reveal expose the remaining pure decisions. `verify_succession` uses a separate trusted quorum policy; `SequencerView` admits successors and `EquivocationDetector` preserves contradictions. This is crash-fault succession and verified detection, not BFT ordering.
//!
//! All authority, consent, burn, wake, identity bindings, journal completeness and network-policy facts are explicit driver inputs. They must be current and authenticated. Time is always a supplied `Timestamp`; retry randomness is an injected `rtk_crypto::Rng`. There are no storage, transport, process, clock or OS-randomness calls in this crate. Every public error implements `rtk_types::HasOutcome`.
#![forbid(unsafe_code)]

mod approval;
mod budget;
mod claim;
mod control;
mod coordination;
pub use coordination::{CoordinationCommand, CoordinationView};
mod delegation;
mod derived;
pub mod effect;
mod error;
mod federation;
mod handling;
mod monetary;
pub use monetary::{
    BudgetCommand, BudgetView, GenerationEnded, ModelCostBinding, ProviderModel, ProviderUsage,
};
mod outbound;
mod patterns;
mod register;
mod request;
mod safety;
pub use safety::{InterruptReport, SafetyCommand, SafetyView};
mod retry;
mod sequencer;
pub mod trace;

pub use approval::{
    ApprovalBook, ApprovalCandidate, ApprovalContext, ApprovalPlan, ProgressBook, ReactionBook,
    ReactionSemantics, progress, progress_burn, reaction_semantics,
};
pub use budget::{
    BudgetId, BudgetLedger, BudgetMode, BudgetSlot, CostInput, CredentialControl, DefensibleCost,
    PriceTable, Reservation, ReservationState, defensible_maximum,
};
pub use claim::{Claim, ClaimCoordinator, ClaimState, QuorumStatus};
pub use control::{
    Andon, Cancellation, CancellationState, CancellationTree, CleanupStep, CooperativeInterrupt,
    ExecutionScope, ForceCloseRecord, GenerationStop, InterruptState, Notice, NoticeBoard,
    TaintLineage, TrustFloor,
};
pub use delegation::{
    Constraint, DelegationChain, InheritedConstraints, Workflow, WorkflowStep, WorkflowStepState,
};
pub use derived::{
    AttachmentInfo, DerivedContent, ExportSelection, ProjectionManifest, RESHARE_SOURCE, Reshared,
    SUMMARY_CONTROL, SummaryContent, UNNAMED_SOURCE, copied_text, readable_text, words,
};
pub use effect::{
    AttemptState, CallPermit, EffectChecks, EffectClassification, EffectDeclaration, EffectMachine,
    EpochResolution, ExternalResult, JournalResult, LookupResult, ReconcilerDecision,
    RecoveredOutcome, RecoveryAction, SignerBinding, classify_operation, definite_refusal,
};
pub use error::{DeliveryError, Result};
pub use federation::{
    Anchor, AnchorReconciliation, BindingVote, EquivocationDetector, EquivocationEvidence,
    EquivocationResult, Retirement, SequenceStamp, SequencerView, SuccessionPolicy,
    SuccessionQuorum, SuccessionSigner, SuccessionStatement, SuccessionVote, VoterSelection,
    decode_succession, opened_space, reconcile_after_anchor, valid_stamp, verify_succession,
};
pub use handling::{
    DeadLetterEntry, DeliveryChecks, DeliveryEntry, DeliveryItem, DeliveryQueue, DeliveryState,
    QuarantineEntry,
};
pub use outbound::{
    AuthorizationDecision, BridgeAuthorization, BridgeRoute, EgressAuthorization,
    NotifyAuthorization, OutboundKind, OutboundMachine, OutboundQuarantineEntry, OutboundState,
    RedriveMode, authorize_egress, authorize_notify, bridge_route, outbound_event_id,
    webhook_refusal,
};
pub use patterns::{
    CommitRevealRound, Commitment, Dependency, DerivationInput, DerivationPlan, DerivativeCopy,
    FloorAction, FloorControl, FloorState, FloorStatus, RevealPhase, SummaryMembership,
    SummaryProducer, commit, cross_post_decision, derive_summary, fork_decision, verify_opening,
    wait_for,
};
pub use register::{
    CustodianRole, Register, RegisterHistory, RegisterVersion, SpendRegister, SpendWrite,
};
pub use request::{
    ACCEPTANCE_DEADLINE, AcceptanceEvidence, AcceptanceStatement, CloseReason, DISPUTE_WINDOW,
    LifecycleEvent, RequestAdmission, RequestBook, RequestLifecycle, RequestState,
    validate_request_admission,
};
pub use retry::{RetryDecision, RetryPolicy, retry_after, retry_with_samples};
pub use sequencer::{
    Acceptance, ParentAncestry, SendKey, SendRequest, Sequencer, SequencerConfig,
    SequencerDecision, StoredAcceptance, accept_generation, validate_ancestry,
    validate_header_ancestry,
};

pub use rtk_crypto::{EffectKey, args_commitment, effect_id, ext_key};
/// Re-export the protocol and crypto records most drivers need at a delivery boundary.
pub use rtk_proto::{
    ArgsCommitment, AttemptEvent, AttemptRecord, DisclosureIntent, EvidenceEvent, OutcomeRecord,
    OutcomeStatus, ReconciliationRecord, Resolution,
};
