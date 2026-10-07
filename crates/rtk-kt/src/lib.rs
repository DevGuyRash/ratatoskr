//! Ratatoskr key transparency and release-trust infrastructure.
//!
//! This tier-2 crate implements the append-only RFC 6962/9162 Merkle log and its RFC 9381 VRF
//! exact-match index (§7.6, §13.9), C2SP signed checkpoints and witness role (§7.6, §25 A2),
//! verification states and fork evidence (§7.7), release transparency and operator statements
//! (§7.8, §3.8), and A2/A3/A4/F4 decisions from spec 19. The VRF construction and the
//! Ratatoskr composition remain [`rtk_types::EvidenceStatus::Unreviewed`] until an external
//! review record exists; callers must not label a dependent space host-confidential solely from
//! this crate.
//!
//! Decision functions take an explicit [`rtk_types::Timestamp`] and never read a clock. The
//! witness and log drivers persist through [`LogStore`] and [`WitnessStore`]; [`MemoryStore`] and
//! [`SqliteStore`] are provided for tests and deployment assembly. Network bindings can use the
//! request/response types and [`Witness::add_checkpoint`] without granting this crate a broker
//! path.
#![forbid(unsafe_code)]

mod crypto;
mod error;
mod handles;
mod log;
mod monitor;
mod operator;
mod policy;
mod pool;
mod relay;
mod release;
mod storage;
mod verification;
mod witness;

pub use crypto::{TransparencyPublicKey, TransparencySigningKey, VrfKey, VrfProof, VrfPublicKey};
pub use error::KtError;
pub use handles::{
    ExternalKeyRoleBinding, HandleBinding, HandleRegistry, HandleResolution, HandleStatus,
    RoleBindingState, classify_role_binding, confusable_skeleton, normalize_handle,
    verify_role_binding,
};
pub use log::{
    CheckpointNote, KtAttribute, KtEntry, KtLog, LogAppend, LogHead, LookupIdentifier,
    LookupResponse, LookupResult, NotFoundResponse, NoteSignature, TransparencyLog,
    verify_consistency, verify_inclusion, verify_lookup,
};
pub use monitor::{
    MonitorAlert, PrincipalMonitorState, WitnessedJournalHead, check_journal_mirror,
    compare_epoch_authenticators, monitor_principal, require_inclusion_at_fresh_head,
};
pub use operator::{
    GatewayKeyConfig, GatewayKeyConfigCache, OperatorStatement, SignedOperatorStatement,
    sign_operator_statement, validate_gateway_configs, verify_operator_statement,
};
pub use policy::{
    DigestSignature, IndependentParty, KT_EVIDENCE_STATUS, KtFreshness, PartyRole, StaleReason,
    WitnessList, accept_witness_list_rotation, count_independent_parties, evaluate_freshness,
    sign_digest,
};
pub use pool::{CuratedPoolMember, PoolRegistration, WitnessPool};
pub use relay::{
    FetchDisclosure, RelayLabel, RelayRecord, RelaySelection, RelaySource, select_relay,
};
pub use release::{
    DowngradeStatement, ReleaseArtifact, ReleaseLogLeaf, ReleaseSignature, ReleaseSignerSet,
    ReleaseUpdate, TestedListing, sign_downgrade, sign_release, verify_release_update,
};
pub use storage::{LogStore, MemoryStore, SqliteStore, StoredHead, WitnessStore};
pub use verification::{
    ComparisonArtifacts, ContradictionEvidence, ContradictionKind, ContradictionStore,
    ForkResponse, VerificationState, compare_views, gate_send, refresh_state, respond_to_fork,
};
pub use witness::{
    AddCheckpointRequest, AddCheckpointResponse, Cosignature, IndependenceStatement, Witness,
    WitnessHttpStatus, WitnessPolicy, WitnessRecord, validate_staleness_bound,
};
