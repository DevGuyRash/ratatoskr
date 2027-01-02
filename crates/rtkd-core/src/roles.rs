//! Privilege-separated authority and witness services (PRD §4.2, §4.11, §7.6, §17.5).
#![cfg(any(unix, windows))]

mod authority;
pub(crate) use authority::IDENTITY_KEY as AUTHORITY_IDENTITY_KEY;
pub use authority::bridge;
pub(crate) use authority::enrollment;
pub use authority::enrollment::{approve_device_code, enrollment_broker};
pub(crate) use authority::{MONITOR_NETWORK_FILE, monitor_network, monitored_keys};
pub mod verifiers;
mod witness;
pub use authority::{
    AuthorityDatabase, AuthorityMonitorNetwork, AuthorityPostgres, AuthorityPublicKeys,
    AuthorityRefusal, AuthorityRequest, AuthorityResponse, AuthorityRoleConfiguration,
    AuthoritySecret, InternalSource, OpaqueLoginId, OpaqueOperation, VerifierProvisioning,
    VerifierRequest, VerifierResponse, authority, authority_provisioning, authority_public_keys,
    call_local_authority, verifier_declaration,
};
pub use witness::{
    StoppedLog, WitnessConfiguration, WitnessDeclaration, WitnessLogRegistration, WitnessStatement,
    configure_witness, stop_witnessing, witness, witness_public_key, witness_statement,
};
pub(crate) use witness::{follow_server_keys, note_signer};
