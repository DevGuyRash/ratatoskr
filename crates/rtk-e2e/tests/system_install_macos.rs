//! The macOS system install, proved on a Mac: root, role accounts, launchd, socket peer credentials,
//! file modes and access control lists (PRD §17.5, §7.11, §20.1, §25 F2).
//!
//! It installs `rtkd` on the machine it runs on, the way an administrator does, plays the operator,
//! an agent of the operator's own account and another person against it, and removes it again. No
//! machine that somebody uses should take part: it refuses one that has an installation, and only
//! runs with `RTK_PROVE_ON_THIS_MAC=1`. Only the job account should have passwordless sudo.
//! The test operator must need a password. Results with System Integrity Protection off do
//! not cover a Mac with it enabled. Skipping with `RTK_ALLOW_SKIP_GUEST=1` leaves separation
//! unproven. On another system there is nothing for it to do.
//!
//! A passing run writes `system-install-proof-macos.json` to the target directory: the exact build it
//! proved and the steps it passed. `release-records sign` and `rtkd release` take it to sign that
//! build's conformance record. Without that record an installation reports SC-3 and says that the
//! keys do not count as separated.
#[cfg(target_os = "macos")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[cfg(target_os = "macos")]
#[path = "../../rtk-gateway/tests/support/group.rs"]
mod group;
#[cfg(target_os = "macos")]
#[path = "support/installed_gateway.rs"]
mod installed_gateway;
#[cfg(target_os = "macos")]
#[path = "support/listed_agent.rs"]
mod listed_agent;
#[cfg(target_os = "macos")]
#[path = "support/system_install_macos.rs"]
mod proof;
#[cfg(target_os = "macos")]
#[path = "../examples/release-records.rs"]
#[allow(dead_code)]
mod release_records;
#[cfg(target_os = "macos")]
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
#[cfg(target_os = "macos")]
#[path = "support/service_diagnostics.rs"]
mod service_diagnostics;

#[cfg(target_os = "macos")]
fn main() {
    proof::main();
}

#[cfg(not(target_os = "macos"))]
fn main() {
    println!(
        "system_install_macos: only a Mac can run this; the separation there is unproven here"
    );
}
