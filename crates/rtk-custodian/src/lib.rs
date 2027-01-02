//! Services: the sealed-secret custodian and its bound-use adapters.
//!
//! PRD: §7.11 (sealed secrets: envelopes, custodian key, handle, use policy, MRA classes, twin
//! gating, cells, quantitative opacity, CI-1′–CI-5, R-CONT/R-IND′, budgets, `secret.use`,
//! relay, lifecycle), §10.6 (secret use and exchange boundaries), §15.1 (custodian
//! concurrency), §17.5 (credential routing, adapter priority), §22.3 and §22.8 (adapter
//! evidence, typed secrets and adapters), §24 T35, §25 E1 and F2, Appendices F and G.
//!
//! This crate is the only one that can name a secret's value: the value type is private to it,
//! zeroized on drop, and implements neither `Debug`, `Display`, `Clone` nor serialization.
//! Everything outside holds a `SecretHandle`. Every decision (budgets, ledgers, Q_L, twins,
//! releases, passports, policy verification, V epochs) comes from `rtk-secrets`; this crate
//! persists their state, performs the I/O they authorize, and places credentials itself.
//!
//! Public API for the daemon:
//! - [`Custodian::open`] with a [`CustodianConfig`] (store, key store, clock, network, compute
//!   pool, conformance facts, cell backend, RNG, reviewed adapters). `rtkd custodian` runs
//!   [`serve::serve`] with a [`serve::ServeConfig`]: the ingest socket for the local creator
//!   and the use socket for the gate, both over `rtk-ipc`.
//! - Ingest ([`Custodian::put`], [`Custodian::generate`], [`Custodian::exchange`],
//!   [`Custodian::activate`], [`Custodian::finalize`]) answer [`protocol::IngestAnswer`]; the
//!   CLI streams a value with [`serve::put_secret`].
//! - Gate calls ([`protocol::GateCall`]): [`Custodian::accept`], [`Custodian::register_cell`],
//!   [`Custodian::destroy_cell`], [`Custodian::use_secret`], [`Custodian::relay`],
//!   [`Custodian::revoke`], [`Custodian::burn`], [`Custodian::explain`],
//!   [`Custodian::ledger`], [`Custodian::statement`].
//! - Adapters: the [`adapter::BoundAdapter`] trait with [`adapter::CredentialPlacement`],
//!   schema-generated from `adapters/*.toml` (`build.rs`), feature-gated; the evidence registry
//!   ([`Custodian::adapters`]) and the reflection-declaration harness ([`adapter::harness`]).
//! - Custody backup (§7.9, §7.11 "Backups"): [`Custodian::backup_custody`] seals the keys and
//!   the held secrets, but never a partitioned slice, to the user's recovery key on opt-in;
//!   [`backup::RestoredCustody`] opens one and [`Custodian::open_restored`] adopts it in a
//!   custodian that holds nothing yet.
//! - Keys and evidence: [`keys::CustodianKeys`] (backup only on opt-in), the conformance
//!   statement ([`conformance`]), and veiled-use availability ([`CellBackend`]).
//! - AF5 (§7.11): accepting a credential lists the issuer authority its destinations' adapters
//!   declare enumerable, before any use; [`Custodian::run_authority_monitor`] lists every such
//!   destination again at least every `orp-monitor-cadence` ([`Custodian::monitor_authority`]
//!   is one pass) and quarantines authority the gate did not create in the issuance book.
//! - Routing: [`Custodian::route_tool`] selects the installed adapter or an explicitly granted
//!   contained use; [`Custodian::record_controller_grant`] records D3/D4 grants before use.
//! - Provider budgets: [`ModelReservation`] is the stable protocol projection of a durable
//!   rtk-delivery reservation. The gate supplies it with provider calls and settles usage.
//! - Optional `egress-proxy`: `sidecar::EgressProxy` terminates CONNECT/TLS with a per-session
//!   CA and a bounded authorization channel to the gate's EffectRunner. Optional
//!   `remote-custodian`: `remote::serve_remote` and `remote::RemoteClient` use mutual TLS,
//!   pinned SPKIs and the signed custodian identity. [`verifier::VClient`] is the authenticated
//!   V protocol client for the authority role, wired into protected transitions and store commits;
//!   an omitted configuration selects the labeled local bootstrap V.
//!
//! The value type cannot be named outside this crate:
//!
//! ```compile_fail
//! use rtk_custodian::value::SecretValue;
//! ```
//!
//! Features: `adapter-http` (the HTTP framework), `adapter-reference` (Appendix G's `acme-http`
//! fixture, never enabled in rtkd), `adapter-crypto` (git commit, sshsig, JWT, Standard
//! Webhooks signing and verify-mac), `adapter-decrypt` (age, HPKE, OpenPGP), `adapter-aws`
//! (pinned-model SigV4), `adapter-git` (smart HTTP and canonical objects), `adapter-registry`
//! (npm/PyPI/OCI/crates.io), `adapter-ssh` (pinned native SSH), `adapter-postgres`
//! (TLS SCRAM), `adapter-cloud` (GCP/Azure RFC 7523 exchange), `adapter-llm` (OpenAI/Anthropic), `egress-proxy`,
//! `remote-custodian`, `postgres` (the
//! state store on PostgreSQL) and `cell-test-backend` (an in-process stand-in for the veiled
//! cell, for tests only). The default build has none of them.
#![forbid(unsafe_code)]

mod accept;
pub mod adapter;
pub mod assurance;
mod authority;
mod authorize;
pub mod backup;
mod bridge;
pub mod change;
#[cfg(all(feature = "cell-hypervisor", target_os = "linux"))]
pub mod cell_guest;
pub mod cells;
mod commit;
pub mod conformance;
pub mod counter;
mod custodian;
mod delivery;
mod designations;
#[cfg(all(
    any(feature = "adapter-pkcs11", feature = "remote-custodian"),
    target_os = "linux"
))]
pub mod device;
mod dpop;
pub use designations::Designations;
mod entropy;
mod envelope;
mod error;
mod evidence;
mod feed;
pub mod follow;
mod grant;
#[cfg(all(feature = "cell-hypervisor", target_os = "linux"))]
mod hypervisor;
pub mod ingest;
mod issuer;
pub mod keys;
pub mod lifecycle;
pub mod model;
mod named;
mod net;
pub mod pair;
mod server_keys;
pub use model::ModelReservation;
mod probe;
pub mod protocol;
mod remote_config;
pub use remote_config::{Ownership, Placement, REMOTE, RemoteConfig, host_mark};
mod relay;
#[cfg(feature = "remote-custodian")]
pub mod remote;
pub mod reveal;
mod rotation;
pub mod routing;
pub mod scrub;
pub mod serve;
pub mod settle;
#[cfg(feature = "egress-proxy")]
pub mod sidecar;
#[cfg(feature = "test-support")]
pub mod spend_register;
#[cfg(not(feature = "test-support"))]
mod spend_register;
mod state;
mod store;
#[cfg(feature = "postgres")]
mod store_pg;
mod twin;
#[cfg(feature = "test-support")]
mod use_trace;
mod usepath;
mod value;
pub mod verifier;

pub use bridge::ServedBridge;
pub use cells::{CellBackend, TCellStatus};
pub use conformance::{CONFINEMENT, ConformanceInput, ConformanceStatement};
pub use custodian::{Custodian, CustodianConfig};
pub use envelope::{LeakGrant, PolicyBundle};
pub use error::{Error, Result};
pub use lifecycle::Explanation;
pub use named::{KeyEvidence, KeyPins};
pub use net::{NetworkConfig, note_closed_port};
pub use rotation::KeyRotation;
pub use state::{CellAttestationRecord, CellKind, LedgerEvent, LedgerScope, UseLedgerEntry};
pub use store::StoreConfig;
/// Replacing a PostgreSQL store with a restored custody backup (§7.9). A SQLite store is files,
/// which whoever owns their directory moves.
#[cfg(feature = "postgres")]
pub mod replaced_store {
    pub use crate::store_pg::{discard_aside, put_back, set_aside};
}
