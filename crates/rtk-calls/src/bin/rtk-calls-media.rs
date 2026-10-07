//! `rtk-calls-media` binary.
#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    use rtk_types::HasOutcome;
    let error = rtk_calls::BuildGate::current()
        .check()
        .expect_err("no media review record ships");
    eprintln!("{}: {error}", error.outcome());
    std::process::ExitCode::FAILURE
}
