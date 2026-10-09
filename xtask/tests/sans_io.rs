use proptest::prelude::*;
use xtask::{sans_io, workspace};

#[test]
fn clocks_entropy_io_aliases_macros_and_inactive_platforms_fail() {
    for source in [
        "fn f() { std::time::SystemTime::now(); }",
        "use std::time::Instant as Wall; fn f() { Wall::now(); }",
        "type Wall = std::time::Instant; fn f() { Wall::now(); }",
        "fn f(clock: &impl Clock) { clock.now(); }",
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
