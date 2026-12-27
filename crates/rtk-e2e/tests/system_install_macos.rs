//! The macOS system install, proved on a Mac: root, role accounts, launchd, socket peer credentials,
//! file modes and access control lists (PRD §17.5, §7.11, §20.1, §25 F2).
//!
//! It installs `rtkd` on the machine it runs on, the way an administrator does, plays the operator,
//! an agent of the operator's own account and another person against it, and removes it again. No
//! machine that somebody uses should take part: it refuses one that has an installation, and only
//! runs where `RTK_PROVE_ON_THIS_MAC=1` says that it may and `sudo` asks for no password, as on
//! GitHub's macOS machines. Elsewhere on macOS it fails, unless `RTK_ALLOW_SKIP_GUEST=1` says that this
//! run leaves the separation unproven. On another system there is nothing for it to do.
//!
//! A passing run writes `system-install-proof-macos.json` to the target directory: the exact build it
//! proved and the steps it passed. `release-records sign` and `rtkd release` take it to sign that
//! build's conformance record. Without that record an installation reports SC-3 and says that the
//! keys do not count as separated.
#[cfg(target_os = "macos")]
#[path = "support/system_install_macos.rs"]
mod proof;
#[cfg(target_os = "macos")]
#[path = "../examples/release-records.rs"]
#[allow(dead_code)]
mod release_records;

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
