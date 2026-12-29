//! The public binary fixture must build into the same Cargo layout as its caller, including
//! an explicit host target whose directory contains its own CACHEDIR.TAG.
#[test]
fn child_binary_is_in_the_running_test_profile() {
    let executable = rtk_testkit::bin_path("xtask", "xtask");
    assert!(executable.is_file());
    let current = std::env::current_exe().unwrap();
    let expected_profile = current.parent().unwrap().parent().unwrap();
    assert_eq!(
        executable.parent().unwrap().parent().unwrap(),
        expected_profile
    );
}
