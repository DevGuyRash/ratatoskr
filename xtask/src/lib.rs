//! Workspace automation behind `cargo xtask <command>`.
//!
//! PRD: §22.1 (license policy checked transitively with cargo-deny), §22.2 and §22.8 (every
//! dependency has a complete manifest entry, with default features off;
//! `#![forbid(unsafe_code)]` outside the one FFI crate;
//! cargo-deny bans, advisories and sources; a minimal daemon build carries no optional surface);
//! docs/ARCHITECTURE.md §2 (crate tier order) and §3.1.
//!
//! Commands (see `main.rs`): `ci` runs every check below plus `cargo fmt --check`,
//! `cargo clippy -D warnings`, `cargo test` and `cargo deny check licenses bans advisories
//! sources` (ED-22: bans refuse duplicate versions, advisories carry `yanked = "deny"`), then
//! reports what the tests recorded as unproven in this build ([`results::unproven`], for
//! example PostgreSQL skipped under `RTK_ALLOW_SKIP_PG=1`);
//! `tiers` ([`tiers::check`]), `unsafe` ([`forbid_unsafe::check`]), `deps`
//! ([`deps::check_workspace`]), `secrets` ([`secrets::check`], no secret-shaped literal in a tracked file) and `minimal` ([`minimal::check_tree`] over `cargo tree`, after
//! building `rtkd --no-default-features`) run one check each.
#![forbid(unsafe_code)]

pub mod deps;
pub mod evidence;
pub mod forbid_unsafe;
pub mod inventory;
pub mod license;
pub mod minimal;
pub mod provenance;
pub mod results;
pub mod sans_io;
pub mod secrets;
pub mod supply;
pub mod tiers;
pub mod vendor;
pub mod workspace;
