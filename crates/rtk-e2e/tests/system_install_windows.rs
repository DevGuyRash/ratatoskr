//! The Windows system install, proved on Windows: an elevated administrator, virtual service
//! accounts, the service manager, named pipes, access control lists and data protection
//! (PRD §17.5, §7.11, §20.1, §25 F2).
//!
//! It installs `rtkd` on the machine it runs on, the way an administrator does, plays the operator,
//! an agent of the operator's own account and another person against it, and removes it again. No
//! machine that somebody uses should take part: it refuses one that has an installation, and only
//! runs where `RTK_PROVE_ON_THIS_COMPUTER=1` says that it may, from an elevated process, as on
//! GitHub's Windows machines. Elsewhere on Windows it fails, unless `RTK_ALLOW_SKIP_GUEST=1` says
//! that this run leaves the separation unproven. On another system there is nothing for it to do.
//!
//! A passing run writes `system-install-proof-windows.json` to the target directory: the exact build
//! it proved and the steps it passed. `release-records sign` and `rtkd release` take it to sign that
//! build's conformance record. Without that record an installation reports SC-3 and says that the
//! keys do not count as separated.
#[cfg(windows)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[cfg(windows)]
#[path = "../../rtk-gateway/tests/support/group.rs"]
mod group;
#[cfg(windows)]
#[path = "support/installed_gateway.rs"]
mod installed_gateway;
#[cfg(windows)]
#[path = "support/installed_service.rs"]
mod installed_service;
#[cfg(windows)]
#[path = "support/listed_agent.rs"]
mod listed_agent;
#[cfg(windows)]
#[path = "support/system_install_windows.rs"]
mod proof;
#[cfg(windows)]
#[path = "../examples/release-records.rs"]
#[allow(dead_code)]
mod release_records;
#[cfg(windows)]
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
#[cfg(windows)]
#[path = "support/service_diagnostics.rs"]
mod service_diagnostics;

#[cfg(windows)]
fn main() {
    proof::main();
}

#[cfg(not(windows))]
fn main() {
    println!(
        "system_install_windows: only Windows can run this; the separation there is unproven here"
    );
}
