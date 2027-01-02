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

pub mod channel;
pub mod records;
pub use channel::{ReleaseChannel, ReleaseTrust};
pub use records::RecordLog;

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
mod trust_change;
mod verification;
mod witness;

pub use crypto::{
    NoteRole, TransparencyPublicKey, TransparencySigningKey, VrfKey, VrfProof, VrfPublicKey,
};
pub use error::{KtError, WitnessRefusalClause};
pub use handles::{
    ExternalKeyRoleBinding, HandleBinding, HandleStatus, RoleBindingState, classify_role_binding,
    verify_role_binding,
};
pub use log::{
    CheckpointNote, KtAttribute, KtEntry, LogAppend, LogHead, LogUpdate, LoggedKeyChange,
    LookupIdentifier, LookupResponse, LookupResult, NoteSignature, TransparencyLog,
    verify_consistency, verify_inclusion, verify_lookup,
};
pub use monitor::{
    JournalKind, MonitorAlert, WitnessedJournalHead, check_journal_mirror,
    compare_epoch_authenticators, encode_journal_head, monitor_principal,
    principal_entry_at_fresh_head, require_custodian_inclusion_at_fresh_head,
    require_inclusion_at_fresh_head,
};
pub use operator::{
    EncryptionLayer, GatewayKeyConfig, GatewayKeyConfigCache, OperatorRole, OperatorStatement,
    SignedOperatorStatement, StorageDeclaration, sign_operator_statement, validate_gateway_configs,
    verify_operator_statement,
};
pub use policy::{
    FreshHead, KT_EVIDENCE_STATUS, KtFreshness, StaleReason, WitnessList,
    accept_witness_list_rotation, evaluate_freshness, evaluate_from_held,
    evaluate_observed_freshness, sign_witness_list,
};
pub use pool::{CuratedPoolMember, WitnessPool, sign_pool_curation};
pub use relay::{
    FetchDisclosure, RelayChoice, RelayLabel, RelayRecord, RelayRegistration, RelaySelection,
    RelaySource, select_relay, sign_relay_list,
};
pub use release::{
    DowngradeStatement, ListingStatement, ReleaseArtifact, ReleaseEvidence, ReleaseLogLeaf,
    ReleaseSignature, ReleaseSignerSet, ReleaseUpdate, TestedListing, sign_downgrade, sign_release,
    sign_release_signer_rotation, sign_tested_listing, verify_release_update,
};
pub use storage::{LogStore, MemoryStore, SqliteStore, StoredHead, WitnessStore};
pub use trust_change::{TrustChange, sign_trust_change};
pub use verification::{
    Attribution, ComparisonArtifacts, ContradictionEvidence, ContradictionKind, ForkResponse,
    VerificationState, compare_views, gate_send, record_contradiction, refresh_state,
    respond_to_fork,
};
pub use witness::{
    AddCheckpointRequest, AddCheckpointResponse, Cosignature, IndependenceStatement,
    UniformWitnessPolicy, Witness, WitnessHttpStatus, WitnessPolicy, WitnessRecord,
    count_independent, validate_staleness_bound,
};
