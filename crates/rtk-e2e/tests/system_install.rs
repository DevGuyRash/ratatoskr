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
//! The proof is a base, the installation up to SC-2, and parts that each start from what the base
//! left, in a guest of their own ([`system_install::select`]). Named on the command line, only those
//! parts run, on the base an earlier run left for the same builds; that proves nothing by itself.
//!
//! A passing run of all of it writes `system-install-proof.json` to the target directory: the exact build it
//! proved and the steps it passed. `release-records sign` takes it to sign that build's
//! conformance record.
#[cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[cfg(target_os = "linux")]
#[path = "../../rtk-gateway/tests/support/group.rs"]
mod group;
#[cfg(target_os = "linux")]
#[path = "support/guest.rs"]
mod guest;
#[cfg(target_os = "linux")]
#[path = "support/installed_gateway.rs"]
mod installed_gateway;
#[cfg(target_os = "linux")]
#[path = "../examples/release-records.rs"]
mod release_records;
#[cfg(target_os = "linux")]
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
#[cfg(target_os = "linux")]
#[path = "support/service_diagnostics.rs"]
mod service_diagnostics;
#[path = "support/mod.rs"]
mod support;
#[cfg(target_os = "linux")]
#[path = "support/system_install.rs"]
mod system_install;

#[cfg(target_os = "linux")]
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

#[cfg(target_os = "linux")]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["guest"] => system_install::guest(),
        ["storage-child"] => system_install::storage_child(),
        ["security-key"] => system_install::security_key::answers(),
        ["attack", ref targets @ ..] => system_install::attack(targets),
        ["starter", credential] => system_install::starter(credential),
        ["confined-agent"] => system_install::confined_agent(),
        ["impostor", socket] => system_install::impostor(socket.as_ref()),
        _ if args.iter().any(|arg| arg == "--list") => println!("system_install: test"),
        ref parts => host(parts),
    }
}

#[cfg(target_os = "linux")]
fn host(arguments: &[&str]) {
    let named: Vec<&str> = arguments
        .iter()
        .copied()
        .filter(|argument| !argument.starts_with('-'))
        .collect();
    let parts = system_install::select(&named).unwrap_or_else(|error| panic!("{error}"));
    if let Some(reason) = guest::unavailable() {
        assert!(
            std::env::var_os("RTK_ALLOW_SKIP_GUEST").is_some_and(|value| value == "1"),
            "the system install needs a guest: {reason}"
        );
        println!("test system_install ... skipped, SC-2 is unproven in this run: {reason}");
        return;
    }
    let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let work = tempfile::Builder::new()
        .prefix("system-install-")
        .tempdir_in(&target)
        .unwrap();
    let bin = work.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    // The installed gateway's custodian runs in rtkd. Its cancellation uses the CI adapter.
    let daemon = rtk_testkit::bin_path_with_features("rtkd", "rtkd", &["adapter-ci"]);
    // The proof names the `rtkd` it ran, and release signers take it for exactly those bytes.
    if std::env::var_os("RTK_GUEST_SHORT_RTKD").is_none() {
        std::fs::copy(daemon, bin.join("rtkd")).unwrap();
    } else {
        stage(&daemon, &bin.join("rtkd"));
    }
    for (package, name) in [
        ("rtk-cli", "rtk"),
        ("rtk-gateway", "rtk-gateway"),
        ("rtk-broker", "rtk-broker"),
    ] {
        stage(&rtk_testkit::bin_path(package, name), &bin.join(name));
    }
    stage(&std::env::current_exe().unwrap(), &bin.join("program"));
    // The veiled cell's init ships beside `rtkd` (§7.11).
    std::fs::copy(
        rtk_testkit::bin_path_with_features("rtk-custodian", "rtk-cell-init", &["cell-hypervisor"]),
        bin.join("rtk-cell-init"),
    )
    .unwrap();

    let base = target.join("system-install-base.tar");
    let builds = target.join("system-install-base.builds");
    let digests: String = ["rtkd", "rtk-gateway", "rtk-broker", "rtk-cell-init"]
        .iter()
        .map(|name| {
            data_encoding::HEXLOWER
                .encode(&rtk_crypto::sha256(&std::fs::read(bin.join(name)).unwrap()))
        })
        .collect();
    let mut reports = Vec::new();
    if named.is_empty() || std::fs::read_to_string(&builds).ok().as_ref() != Some(&digests) {
        let _ = std::fs::remove_file(&builds);
        let share = share(work.path(), "base", None);
        reports.push(ran(&share, "base"));
        std::fs::rename(share.join("base.tar"), &base).unwrap();
        std::fs::write(&builds, digests).unwrap();
    }
    // Each guest has four gigabytes: two at a time.
    let waiting = std::sync::Mutex::new(parts.iter().copied());
    let next = || waiting.lock().unwrap().next();
    let finished: Vec<_> = std::thread::scope(|scope| {
        let runners: Vec<_> = (0..2)
            .map(|_| {
                scope.spawn(|| {
                    std::iter::from_fn(next)
                        .map(|part| {
                            let share = share(work.path(), part, Some(&base));
                            std::panic::catch_unwind(|| ran(&share, part))
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        runners
            .into_iter()
            .flat_map(|runner| runner.join().unwrap())
            .collect()
    });
    let failed = finished.iter().filter(|part| part.is_err()).count();
    assert_eq!(failed, 0, "{failed} parts of the proof failed");
    reports.extend(finished.into_iter().map(Result::unwrap));
    // This executable is its own harness. Report only the guest proofs verified
    // by ran() in this invocation, excluding skipped guests and cached bases.
    let summary = || {
        println!(
            "test result: ok. {} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out",
            reports.len()
        );
    };
    if !named.is_empty() {
        summary();
        println!("test system_install ... only {parts:?} passed; SC-2 is unproven in this run");
        println!(
            "test result: ok. {} passed; 0 failed; 0 ignored",
            parts.len()
        );
        return;
    }

    // One proof of one build: what was observed of it, in every part.
    let mut proof = reports[0].clone();
    let steps: Vec<_> = reports
        .iter()
        .flat_map(|report| report["steps"].as_array().unwrap().clone())
        .collect();
    for report in &reports {
        for same in ["construction", "build", "kernel", "systemd"] {
            assert_eq!(report[same], proof[same], "{same}");
        }
    }
    proof["steps"] = steps.into();
    // The part with the veiled use names the cell init it ran with.
    proof["cell_init"] = reports
        .iter()
        .map(|report| &report["cell_init"])
        .find(|init| !init.is_null())
        .expect("a veiled use ran")
        .clone();
    proof["not_covered"] = serde_json::json!([]);
    let proof_file = target.parent().unwrap().join("system-install-proof.json");
    std::fs::write(&proof_file, serde_json::to_vec_pretty(&proof).unwrap()).unwrap();
    signs_records(work.path(), &proof_file);
    println!(
        "test system_install ... ok ({} steps, recorded in {})",
        proof["steps"].as_array().map_or(0, Vec::len),
        proof_file.display()
    );
    summary();
}

/// Put `built` at `to` without its symbols. They are nearly half of it, and the guest reads, hashes
/// and copies each program many times.
#[cfg(target_os = "linux")]
fn stage(built: &Path, to: &Path) {
    let stripped = std::process::Command::new("strip")
        .arg("--strip-all")
        .arg("-o")
        .args([to, built])
        .status()
        .unwrap();
    assert!(stripped.success(), "strip {}", built.display());
}

/// The directory the guest of `part` sees at `/proof`: the builds, and what the base left.
#[cfg(target_os = "linux")]
fn share(work: &Path, part: &str, base: Option<&Path>) -> PathBuf {
    let share = work.join(part);
    std::fs::create_dir_all(share.join("bin")).unwrap();
    for file in std::fs::read_dir(work.join("bin")).unwrap() {
        let file = file.unwrap();
        std::fs::hard_link(file.path(), share.join("bin").join(file.file_name())).unwrap();
    }
    if let Some(base) = base {
        std::fs::hard_link(base, share.join("base.tar")).unwrap();
    }
    if part == "storage" {
        let bin = std::env::var_os("RTK_PG_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/usr/bin"));
        std::fs::write(share.join("postgres-bin"), bin.to_str().unwrap()).unwrap();
    }
    std::fs::write(share.join("part"), part).unwrap();
    share
}

/// Run `part` in a guest of its own, print what it said, and give its report.
#[cfg(target_os = "linux")]
fn ran(share: &Path, part: &str) -> serde_json::Value {
    let console = guest::boot(share, Duration::from_secs(90 * 60));
    let log = std::fs::read_to_string(share.join("log")).unwrap_or_default();
    println!("==== {part}\n{log}");
    let proof = std::fs::read(share.join("proof.json"))
        .unwrap_or_else(|_| panic!("the guest reported nothing; its console ends:\n{console}"));
    let report: serde_json::Value = serde_json::from_slice(&proof).unwrap();
    // A guest killed before writing its next step can leave only the initial
    // report. The kernel's reason is on the console, outside the service log.
    assert_eq!(
        report["passed"], true,
        "the last step of {part} failed. Guest console:\n{console}"
    );
    report
}

/// Whoever ships the build turns this proof into the records an installer verifies, and cannot
/// with a proof of other bytes.
#[cfg(target_os = "linux")]
fn signs_records(share: &Path, proof: &Path) {
    let desk = share.join("release-desk");
    let output = share.join("records");
    let rtkd = share.join("bin/rtkd");
    let tool = |command: &str, arguments: &[&Path]| {
        let mut all = vec![command];
        all.extend(arguments.iter().map(|argument| argument.to_str().unwrap()));
        release_records::run(&all)
    };
    let init = share.join("bin/rtk-cell-init");
    tool("trust", &[&desk, &output]).unwrap();
    tool("sign", &[&desk, "1".as_ref(), &rtkd, proof, &output, &init]).unwrap();
    let read = |name: &str| std::fs::read(output.join(name)).unwrap();
    let trust: rtk_kt::ReleaseTrust = rtk_codec::from_slice(&read("release-trust.rce")).unwrap();
    let conformance: rtk_sdk::installation::ConformanceRecord =
        rtk_codec::from_slice(&read("conformance.rce")).unwrap();
    let bytes = std::fs::read(&rtkd).unwrap();
    conformance
        .check(
            rtkd_core::service::CONSTRUCTION,
            rtk_crypto::sha256(&bytes),
            &trust.signers,
        )
        .unwrap();
    let release: rtkd_core::release::ReleaseRecord =
        rtk_codec::from_slice(&read("release.rce")).unwrap();
    rtk_kt::ReleaseChannel::open(share.join("release.db"), trust)
        .unwrap()
        .accept(
            &release.update,
            &bytes,
            rtk_env::Clock::now(&rtk_env::SystemClock),
        )
        .unwrap();
    // A record of another build is refused.
    assert!(
        tool(
            "sign",
            &[&desk, "2".as_ref(), &share.join("bin/rtk"), proof, &output]
        )
        .is_err()
    );
}

#[cfg(not(target_os = "linux"))]
fn main() {}
