//! `rtk-forwarder` binary.
#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    #[cfg(unix)]
    {
        rtk_calls::process::main_for(rtk_calls::process::Role::Forwarder)
    }
    #[cfg(not(unix))]
    {
        use rtk_types::HasOutcome;
        let error = rtk_calls::BuildGate::current()
            .check()
            .expect_err("no media review record ships");
        eprintln!("{}: {error}", error.outcome());
        std::process::ExitCode::FAILURE
    }
}
