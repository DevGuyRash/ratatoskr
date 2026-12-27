//! bin_path builds a workspace binary with the test's profile, keeps it and locates it.

use std::process::Command;

use rtk_testkit::{bin_path, bin_path_with_features};

#[test]
fn builds_a_workspace_binary_with_the_profile_of_the_test() {
    let path = bin_path("xtask", "xtask");

    let test_exe = std::env::current_exe().expect("test executable");
    let profile_dir = test_exe
        .parent()
        .and_then(|deps| deps.parent())
        .expect("profile directory");
    assert!(path.starts_with(profile_dir));

    let output = Command::new(&path).output().expect("run the built binary");
    assert!(!output.status.success(), "xtask without a command fails");
    assert!(String::from_utf8_lossy(&output.stderr).contains("usage: cargo xtask"));
}

/// Cargo puts a build with features where the ordinary one was. Whoever started the ordinary one
/// still has it, and finds its sibling beside it.
#[test]
fn an_ordinary_program_stays_what_it_was_after_a_build_with_features() {
    let ordinary = bin_path("rtk-calls", "rtk-forwarder");
    let first = std::fs::read(&ordinary).expect("ordinary build");
    let featured = bin_path_with_features("rtk-calls", "rtk-forwarder", &["test-support"]);
    let featured = std::fs::read(featured).expect("build with features");
    assert!(featured != first, "the feature makes another program");

    let again = bin_path("rtk-calls", "rtk-forwarder");
    assert_eq!(again, ordinary);
    assert!(std::fs::read(again).expect("ordinary build") == first);
    let sibling = bin_path("rtk-calls", "rtk-calls-media");
    assert_eq!(sibling.parent(), ordinary.parent());
    assert_eq!(sibling.file_stem().unwrap(), "rtk-calls-media");
}

#[test]
fn concurrent_callers_get_the_same_path() {
    let threads: Vec<_> = (0..4)
        .map(|_| std::thread::spawn(|| bin_path("xtask", "xtask")))
        .collect();
    let paths: Vec<_> = threads
        .into_iter()
        .map(|t| t.join().expect("thread"))
        .collect();

    assert!(paths.windows(2).all(|w| w[0] == w[1]));
    assert!(paths[0].is_file());
}

#[test]
#[should_panic(expected = "cargo build of no-such-package/no-such-bin failed")]
fn unknown_binary_fails_with_cargo_output() {
    bin_path("no-such-package", "no-such-bin");
}
