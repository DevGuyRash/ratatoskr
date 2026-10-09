//! Dev: test support for Ratatoskr's integration and end-to-end tests.
//!
//! PRD: §21.2 (harness fakes: conforming and non-conforming external systems, webhook sinks),
//! §21.3–§21.4 (real-runtime suite on real PostgreSQL and real TLS), §19 and Appendix C3
//! (a local stand-in for C3's replication settings: primary with two synchronous standbys and
//! fenced failover; not the C3 deployment), §10.2 (the E2 idempotency and outcome lookup
//! contract), §17.3 (HTTPS-only sinks; deliveries, failures, slow responses).
//!
//! Public API:
//! - [`bin_path`]`(package, bin)`: builds a workspace binary once per test process with the
//!   running test's profile and target directory, and returns its path.
//! - [`free_port`]: an unused loopback TCP port.
//! - [`PgCluster`]: a temporary PostgreSQL cluster — [`PgCluster::start`] (one server) or
//!   [`PgCluster::start_replicated`] (primary + synchronous standbys `s1`, `s2`) — with
//!   per-test databases, connection helpers, and `stop`/`restart`/`promote` for failover tests
//!   (promotion requires a stopped primary and the most advanced standby).
//!   Missing PostgreSQL panics unless `RTK_ALLOW_SKIP_PG=1`, which yields a [`Skip`]; its
//!   report is recorded under `RTK_RESULTS_DIR`, so `cargo xtask ci` reports PostgreSQL as
//!   unproven in this build.
//! - [`TestCa`] and [`ServerCert`]: a throwaway CA issuing `localhost` server certificates,
//!   with TLS 1.3-only rustls client and server configurations.
//! - [`ExternalFake`] ([`ExternalMode`], [`Disposition`], [`ExternalCounts`]): an HTTPS
//!   external system for E2 and E3 effects, conforming or non-conforming, with counters, whose
//!   next requests can fail before the effect or lose the answer after it.
//! - [`WebhookSink`] ([`Reply`], [`Delivery`]): an HTTPS webhook sink that records deliveries
//!   and can fail, delay, or respond slowly.
//!
//! The servers here need a Tokio runtime (`#[tokio::test]`); dropping one stops it.
#![forbid(unsafe_code)]

mod bin;
pub mod canary;
pub mod destinations;
mod dns;
mod external;
mod https;
mod pg;
mod port;
pub mod s3;
pub mod shortener;
mod sink;
mod time;
mod tls;

pub use bin::bin_path;
pub use dns::FakeDns;
pub use external::{Disposition, ExternalCounts, ExternalFake, ExternalMode, IDEMPOTENCY_KEY};
pub use pg::{PgCluster, PgNode, Skip};
pub use port::free_port;
pub use sink::{Delivery, Reply, WebhookSink};
pub use time::{assert_pending, with_paused_time};
pub use tls::{ServerCert, TestCa};
