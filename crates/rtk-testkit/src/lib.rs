//! Dev: test support for Ratatoskr's integration and end-to-end tests.
//!
//! PRD: §21.2 (external systems, adversarial destinations, DNS/S3, shorteners, bridge
//! platforms, scripted models and naive agents), §21.3 (canary scans over every sink),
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
//! - [`canary`] scans captures, streams, files and quiescent directories. Embedded base64 at
//!   all alignments requires at least seven input bytes. Diagnostics contain only canary indices,
//!   representations, offsets and file paths for directory scans.
//! - [`FakeDns`] and [`s3`]: rebinding/mixed answers and authenticated conditional object writes.
//! - [`destinations`]: echo/extraction, reflection-declaration violations and redirectors.
//! - [`shortener`]: shlink create/lookup/list/edit/delete, author isolation and malicious redirects.
//! - [`platform`]: signed Slack/GitHub commands and events, rate limits, re-ingest and deletion.
//! - [`provider`]: GitHub, Discord and its gateway, Telnyx, Twilio and the Bot Framework
//!   connector, each with its own signatures, rate limits, lost answers and repeats.
//! - [`smime`]: a mail user's S/MIME key and its detached signatures.
//! - [`unportable_names`]: what a directory holds under a name that Windows refuses.
//! - [`agents`]: R0/R1/R2 tool restrictions, unfurlers and deterministic model scripts.
//!
//! The servers here need a Tokio runtime (`#[tokio::test]`); dropping a server stops it.
//! The migrated [`s3::fake_s3`] instead returns an owned task: abort and await it to stop it.
#![forbid(unsafe_code)]

pub mod agents;
mod bin;
pub mod canary;
pub mod credential_api;
pub mod destinations;
mod dns;
mod external;
mod https;
mod pg;
pub mod platform;
mod port;
pub mod provider;
pub mod s3;
pub mod server_keys;
pub mod shortener;
mod sink;
pub mod smime;
mod time;
mod tls;

pub use bin::{bin_path, bin_path_with_features, crash_command, logged, ordinary_bin, test_logs};
pub use dns::FakeDns;
pub use external::{
    Disposition, ExternalCounts, ExternalFake, ExternalMode, ExternalRequest, IDEMPOTENCY_KEY,
};
pub use pg::{PgCluster, PgNode, Skip};
pub use port::free_port;
pub use sink::{Delivery, Reply, WebhookSink};
pub use time::{assert_pending, boxed, with_paused_time};
pub use tls::{ServerCert, TestCa};

/// Private per-test state for fixtures that store identity or service keys (§4.4).
pub fn private_tempdir() -> std::io::Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    rtk_crypto::private_fs::restrict_empty_directory(dir.path())?;
    Ok(dir)
}

/// Everything below `directory` whose name Windows refuses: state has one layout on every system,
/// and a run on another one is to find such a name too.
pub fn unportable_names(directory: &std::path::Path) -> std::io::Result<Vec<std::path::PathBuf>> {
    let mut refused = Vec::new();
    let mut stack = vec![directory.to_owned()];
    while let Some(path) = stack.pop() {
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                stack.push(entry.path());
            }
            let name = entry.file_name();
            let portable = name.to_str().is_some_and(|name| {
                !name.contains(|c: char| c.is_control() || r#"<>:"/\|?*"#.contains(c))
                    && !name.ends_with(['.', ' '])
            });
            if !portable {
                refused.push(entry.path());
            }
        }
    }
    Ok(refused)
}
