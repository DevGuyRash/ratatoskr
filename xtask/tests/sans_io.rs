use proptest::prelude::*;
use xtask::{sans_io, workspace};

#[test]
fn clocks_entropy_io_aliases_macros_and_inactive_platforms_fail() {
    for source in [
        "fn f() { std::time::SystemTime::now(); }",
        "use std::time::Instant as Wall; fn f() { Wall::now(); }",
        "type Wall = std::time::Instant; fn f() { Wall::now(); }",
        "fn f(clock: &impl Clock) { clock.now(); }",
        "fn f(c: &Clock) { assert!(c.now() > 0); }",
        "fn f(c: &Clock) { format!(\"{}\", c.elapsed()); }",
        "fn f() { assert!(true, \"{}\", { println!(\"x\"); 1 }); }",
        "pub use std::fs::read as slurp;",
        "fn f() { disk::read(\"x\"); use std::fs as disk; }",
        "fn f() { std::os::unix::net::UnixStream::connect(\"x\"); }",
        "#[cfg(any(test, windows))] fn f() { std::fs::read(\"x\"); }",
        "fn f() { rand::random::<u64>(); }",
        "use rtk_crypto::OsRng; fn f() { let _ = OsRng; }",
        "fn f() { StdRng::from_entropy(); }",
        "extern crate rand as entropy; fn f() { entropy::rng(); }",
        "use std::{fs::{self as disk}}; fn f() { disk::read(\"x\"); }",
        "fn f() { std::net::TcpStream::connect(\"remote\"); }",
        "#[cfg(windows)] fn f() { std::process::Command::new(\"x\"); }",
        "macro_rules! bad { () => { std::fs::read(\"x\") } }",
        "fn f() { println!(\"output\"); }",
        "include!(\"unchecked.rs\");",
        "use std::time::*; fn f() { Instant::now(); }",
        "#[cfg(test)] use mock as std; fn f() { std::fs::read(\"x\"); }",
        "mod m { #[cfg(test)] use mock as std; fn f() { std::fs::read(\"x\"); } }",
        "#[cfg(test)] extern crate mock as std; fn f() { std::fs::read(\"x\"); }",
        "#[cfg(test)] type std = Mock; fn f() { std::fs::read(\"x\"); }",
        "fn f() { writeln!(std::io::stdout(), \"output\"); }",
        "use inert as std; fn f() { ::std::fs::read(\"x\"); }",
        "fn f() { rtk_env::failpoint!(\"decision\"); }",
        "fn f() { tokio::select! { _ = a => {} } }",
        "fn f(reader: &mut impl std::io::Read) { reader.read(&mut []); }",
        "fn f() { rand::random_range(0..5); }",
        "fn f(time: std::time::Instant) { std::time::Instant::elapsed(&time); }",
    ] {
        assert!(
            !sans_io::check_source(source).unwrap().is_empty(),
            "missed {source}"
        );
    }
}

#[test]
fn explicit_inputs_pure_time_values_and_test_only_code_pass() {
    let source = r#"
        // std::fs::read("comment");
        fn decision(now: Timestamp, rng: &mut impl Rng) {
            let _ = now;
            let _ = rng.next_u64();
            let _doc = "std::time::Instant::now()";
            let _: Option<std::time::SystemTime> = None;
        }
        use std::io::{Error, ErrorKind, Result};
        #[cfg(test)] impl Example { fn f() { std::fs::read("x"); } }
        impl Example { #[cfg(test)] fn f() { std::fs::read("x"); } }
        trait Example { #[cfg(test)] fn f() { std::fs::read("x"); } }
        #[cfg(test)] const X: () = { std::fs::read("x"); };
        #[cfg(test)] struct X(std::fs::File);
        #[cfg(test)] static X: () = { std::fs::read("x"); };
        #[cfg(all(test, unix))] fn g() { std::fs::read("x"); }
        #[tokio::test] async fn test_async() { tokio::spawn(async {}); }
        #[cfg(test)] mod tests {
            #[test] fn test_clock() { std::time::Instant::now(); }
        }
    "#;
    assert!(sans_io::check_source(source).unwrap().is_empty());
    assert!(sans_io::check_source("not a Rust file {").is_err());
}

#[test]
fn current_tier_one_source_is_sans_io() {
    assert_eq!(
        sans_io::check(&workspace::packages().unwrap()).unwrap(),
        Vec::<String>::new()
    );
}

proptest! {
    #[test]
    fn arbitrary_source_never_panics(source in ".{0,4096}") {
        let _ = sans_io::check_source(&source);
    }
}

#[test]
fn scans_nested_tier_one_sources_and_service_machines_with_lines() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("src/a")).unwrap();
    std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname='fixture'\n").unwrap();
    std::fs::write(
        dir.path().join("src/a/b.rs"),
        "fn f() {\n    std::fs::read(\"x\");\n}\n",
    )
    .unwrap();
    let mut package = workspace::Package {
        name: "rtk-policy".into(),
        manifest_path: dir.path().join("Cargo.toml"),
        deps: vec![],
        roots: vec![],
    };
    let violations = sans_io::check(std::slice::from_ref(&package)).unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v.replace('\\', "/").contains("src/a/b.rs:2:") && v.contains("std::fs::read")),
        "{violations:?}"
    );
    package.name = "rtk-net".into();
    assert!(
        sans_io::check(std::slice::from_ref(&package))
            .unwrap()
            .is_empty()
    );
    package.name = "rtk-links".into();
    assert!(
        sans_io::check(std::slice::from_ref(&package))
            .unwrap()
            .is_empty()
    );
    std::fs::write(
        dir.path().join("src/machine.rs"),
        "fn f() { std::time::Instant::now(); }",
    )
    .unwrap();
    assert!(
        sans_io::check(&[package])
            .unwrap()
            .iter()
            .any(|v| v.replace('\\', "/").contains("src/machine.rs:1:"))
    );
}

#[test]
fn decision_dependencies_reject_ambient_providers_but_allow_injected_rngs() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("src")).unwrap();
    let package = workspace::Package {
        name: "rtk-policy".into(),
        manifest_path: dir.path().join("Cargo.toml"),
        deps: vec![],
        roots: vec![],
    };
    for dep in [
        "tokio",
        "getrandom",
        "uuid",
        "chrono",
        "reqwest",
        "hyper",
        "fastrand",
        "rand",
    ] {
        std::fs::write(
            &package.manifest_path,
            format!("[dependencies]\nrenamed = {{ package = '{dep}', version = '1' }}\n"),
        )
        .unwrap();
        let violations = sans_io::check(std::slice::from_ref(&package)).unwrap();
        assert!(
            violations.iter().any(|v| v.contains(dep)),
            "{dep}: {violations:?}"
        );
    }
    for table in ["dependencies", "target.'cfg(windows)'.dependencies"] {
        std::fs::write(&package.manifest_path, format!("[workspace.dependencies]\nrand = {{ version = '0.9', default-features = false, features = ['os_rng'] }}\n[{table}]\nrand.workspace = true\n")).unwrap();
        assert!(
            !sans_io::check(std::slice::from_ref(&package))
                .unwrap()
                .is_empty()
        );
    }
    std::fs::write(&package.manifest_path, "[workspace.dependencies]\nrand = { version='0.9', default-features=false }\n[dependencies]\nrand = { workspace=true, default-features=true }\n").unwrap();
    assert!(
        !sans_io::check(std::slice::from_ref(&package))
            .unwrap()
            .is_empty()
    );
    std::fs::write(&package.manifest_path, "[dependencies]\nrand = { version='0.9', default-features=false }\n[dev-dependencies]\ntokio='1'\n").unwrap();
    assert!(sans_io::check(&[package]).unwrap().is_empty());
}

#[test]
fn wildcard_findings_include_the_import_line() {
    let problems = sans_io::check_source("\nuse std::time::*;\n").unwrap();
    assert!(
        problems
            .iter()
            .any(|p| p.starts_with("2: ") && p.contains("wildcard")),
        "{problems:?}"
    );
}
