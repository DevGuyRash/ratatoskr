#![cfg(target_os = "linux")]
//! The Linux system install, proved where it can be: root, real accounts, systemd, socket peer
//! credentials and file permissions in a disposable guest (PRD §17.5, §7.11, §20.1, §25 F2).
//!
//! On the host this program builds the shipped binaries, boots the guest ([`guest`]) and reports
//! what happened inside it. In the guest, as root, it installs `rtkd` the way an administrator
//! does and then plays everyone else: the operator with the `rtk` command, an agent running as
//! the operator's own user, another user, the other service identities, and the platform. It
//! needs KVM, QEMU and a readable kernel; without them it fails, unless `RTK_ALLOW_SKIP_GUEST=1`
//! says that this run leaves SC-2 unproven.
//!
//! A passing run writes `system-install-proof.json` to the target directory: the exact build it
//! proved and the steps it passed. `release-records sign` takes it to sign that build's
//! conformance record.
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/guest.rs"]
mod guest;
#[path = "support/installed_workers.rs"]
mod installed_workers;
#[path = "support/mod.rs"]
mod support;
#[path = "support/system_install.rs"]
mod system_install;

use std::{path::PathBuf, time::Duration};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["guest"] => system_install::guest(),
        ["attack", ref targets @ ..] => system_install::attack(targets),
        ["enroll", state, second] => system_install::enroll(state.as_ref(), second.as_ref()),
        ["upload", request] => system_install::upload(request.as_ref()),
        ["impostor", socket] => system_install::impostor(socket.as_ref()),
        ["journey", journey] => system_install::journey(journey),
        _ if args.iter().any(|arg| arg == "--list") => println!("system_install: test"),
        _ => host(),
    }
}

fn host() {
    if let Some(reason) = guest::unavailable() {
        assert!(
            std::env::var_os("RTK_ALLOW_SKIP_GUEST").is_some_and(|value| value == "1"),
            "the system install needs a guest: {reason}"
        );
        println!("test system_install ... skipped, SC-2 is unproven in this run: {reason}");
        return;
    }
    let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let share = tempfile::Builder::new()
        .prefix("system-install-")
        .tempdir_in(&target)
        .unwrap();
    let bin = share.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    for (package, name) in [
        ("rtkd", "rtkd"),
        ("rtk-cli", "rtk"),
        ("rtk-broker", "rtk-broker"),
    ] {
        let built = rtk_testkit::bin_path(package, name);
        std::fs::copy(built, bin.join(name)).unwrap();
    }
    std::fs::copy(std::env::current_exe().unwrap(), bin.join("program")).unwrap();
    let console = guest::boot(share.path(), Duration::from_secs(40 * 60));
    let log = std::fs::read_to_string(share.path().join("log")).unwrap_or_default();
    print!("{log}");
    let proof = std::fs::read(share.path().join("proof.json"))
        .unwrap_or_else(|_| panic!("the guest reported nothing; its console ends:\n{console}"));
    let report: serde_json::Value = serde_json::from_slice(&proof).unwrap();
    assert_eq!(report["passed"], true, "the guest's last step failed");
    let proof_file = target.parent().unwrap().join("system-install-proof.json");
    std::fs::write(&proof_file, proof).unwrap();
    signs_records(share.path(), &proof_file);
    println!(
        "test system_install ... ok ({} steps, recorded in {})",
        report["steps"].as_array().map_or(0, Vec::len),
        proof_file.display()
    );
}

/// Whoever ships the build turns this proof into the records an installer verifies, and cannot
/// with a proof of other bytes.
fn signs_records(share: &std::path::Path, proof: &std::path::Path) {
    use rtk_sdk::installation::{BuildConformance, DistributionArtifact};
    let keys = share.join("release-keys");
    let output = share.join("records");
    let tool = |arguments: &[&std::path::Path]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_release-records"))
            .args(arguments)
            .output()
            .unwrap()
    };
    let key = tool(&["key".as_ref(), &keys]);
    assert!(key.status.success(), "{key:?}");
    let key: [u8; 32] = data_encoding::HEXLOWER
        .decode(String::from_utf8(key.stdout).unwrap().trim().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let key = rtk_crypto::VerifyingKey::from_bytes(&key).unwrap();
    let rtkd = share.join("bin/rtkd");
    let signed = tool(&["sign".as_ref(), &keys, &rtkd, proof, &output]);
    assert!(signed.status.success(), "{signed:?}");
    let build = rtk_crypto::sha256(&std::fs::read(&rtkd).unwrap());
    let conformance: rtk_proto::Signed<BuildConformance> =
        rtk_codec::from_slice(&std::fs::read(output.join("conformance.rce")).unwrap()).unwrap();
    BuildConformance::check(
        &conformance,
        rtkd_core::service::CONSTRUCTION,
        build,
        &[key],
    )
    .unwrap();
    let distribution: rtk_proto::Signed<DistributionArtifact> =
        rtk_codec::from_slice(&std::fs::read(output.join("distribution.rce")).unwrap()).unwrap();
    assert_eq!(distribution.statement.sha256, build);
    let other = tool(&[
        "sign".as_ref(),
        &keys,
        &share.join("bin/rtk"),
        proof,
        &output,
    ]);
    assert!(!other.status.success(), "a record of another build");
}
