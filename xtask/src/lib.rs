//! Workspace automation behind `cargo xtask <command>`.
//!
//! PRD: §22.1 (license policy checked transitively with cargo-deny), §22.2 and §22.8 (every
//! dependency has a complete manifest entry, with default features off;
//! `#![forbid(unsafe_code)]` outside the one FFI crate;
//! cargo-deny bans, advisories and sources; a minimal daemon build carries no optional surface);
//! docs/ARCHITECTURE.md §2 (crate tier order) and §3.1.
//!
//! Commands: `ci` runs formatting, linting, tests, cargo-deny and the workspace gates, in the
//! parts [`ci`] defines, so that machines can share the work;
//! `tiers`, `unsafe`, `deps`, `secrets`, `license`, `sans-io`, `layouts`, `src`, `minimal`, `vendor`,
//! `vet`, `inventory`, and `auditable` run individual gates. `fuzz` runs a campaign against a parser. `evidence` signs a manifest
//! from explicit build-bound result artifacts; `release-archive` packages sources and
//! verified license inputs. `dco <baseline>` checks an explicit baseline; `cargo xtask ci` uses
//! the committed `xtask/dco-baseline` revision.
//! Missing capability evidence stays unproven, including PostgreSQL backend skips recorded
//! under `RTK_ALLOW_SKIP_PG=1`; see [`results::unproven`] and the crate README.
#![forbid(unsafe_code)]

pub mod ci;
pub mod claims;
pub mod contracts;
pub mod deps;
pub mod evidence;
pub mod forbid_unsafe;
pub mod fuzz;
pub mod installer;
pub mod inventory;
pub mod layouts;
pub mod license;
pub mod logging;
pub mod minimal;
pub mod notices;
pub mod package;
pub mod provenance;
pub mod reproduce;
pub mod results;
pub mod sans_io;
pub mod secrets;
pub mod supply;
pub mod tiers;
pub mod vendor;
pub mod workspace;
