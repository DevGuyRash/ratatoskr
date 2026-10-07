//! bin_path builds a workspace binary with the test's profile and locates it.

use std::process::Command;

use rtk_testkit::bin_path;

#[test]
fn builds_a_workspace_binary_next_to_the_test_executable() {
    let path = bin_path("xtask", "xtask");

    let test_exe = std::env::current_exe().expect("test executable");
    let profile_dir = test_exe
        .parent()
        .and_then(|deps| deps.parent())
        .expect("profile directory");
    assert_eq!(path.parent(), Some(profile_dir));

    let output = Command::new(&path).output().expect("run the built binary");
    assert!(!output.status.success(), "xtask without a command fails");
    assert!(String::from_utf8_lossy(&output.stderr).contains("usage: cargo xtask"));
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
