//! PRD §§9.3, 16.2d and the release boundary of §22.8.
use xtask::{logging, package};

#[test]
fn gate_sees_imports_nested_macros_setups_and_details() {
    let source = r#"
    use tracing as t;
    fn f() {
        tracing_subscriber::fmt().init();
        tokio::select! { _ = wait() => tracing::info!("x") }
        log::warn!("x");
        let _ = "tracing::error!()";
        if event != other || log != previous || note != current {}
        log::note!(Warn, Step::Api, "failed", development_detail = text());
        log::note!(Change, Step::Api, "busy", from = false, to = true);
        log::note!(Refused, Step::Api, "too large", bytes, limit);
        log::note!(Wait, Step::Api, "reply", limit = limit, elapsed = elapsed);
    }"#;
    let found = logging::inventory(source).unwrap();
    assert_eq!(found.foreign.len(), 3);
    assert_eq!(found.setups.len(), 1);
    assert_eq!(found.notes.len(), 4);
    assert_eq!(found.detail.len(), 1);
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("crates/example/src");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("lib.rs");
    std::fs::write(&path, source).unwrap();
    let problems = logging::check(root.path()).unwrap();
    assert_eq!(problems.len(), 4, "{problems:?}");
    let old = "crates/example/src/lib.rs:6: use note! of rtk-env";
    assert!(
        problems.iter().any(|problem| problem == old),
        "{problems:?}"
    );
    std::fs::write(
        &path,
        "fn f() { rtk_env::log::failure(Step::Api,&Outcome::Failed); }",
    )
    .unwrap();
    assert!(logging::check(root.path()).unwrap().is_empty());
    std::fs::write(
        path,
        "fn f() { log::__write_note(step, form, text, fill); }",
    )
    .unwrap();
    let dir = root.path().join("crates/rtk-custodian/src");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("lib.rs"),
        r#"fn f() { log::note!(Debug, Step::Custodian, "no", development_detail = text()); }"#,
    )
    .unwrap();
    assert_eq!(logging::check(root.path()).unwrap().len(), 2);
}

#[test]
fn release_rejects_the_feature_and_a_substituted_binary() {
    for program in package::programs() {
        assert!(!package::fixtures(program, "rtk-env v0.1.0|dev-logs").is_empty());
        assert!(package::fixtures(program, "rtk-env v0.1.0|").is_empty());
    }
    assert!(logging::release_binary(b"prefix RTK DEV-LOGS: suffix").is_err());
    assert!(logging::release_binary(b"local metadata").is_ok());
}
