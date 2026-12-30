//! Appendix E5 release qualification on a disposable GitHub runner.
#![forbid(unsafe_code)]

#[test]
#[ignore = "requires Docker on GitHub Actions"]
fn author_only() {
    assert!(
        std::process::Command::new("bash")
            .arg("tests/shlink_image.sh")
            .status()
            .unwrap()
            .success()
    );
}
