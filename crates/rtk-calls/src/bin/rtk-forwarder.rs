//! `rtk-forwarder` binary.
#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    #[cfg(unix)]
    {
        rtk_env::on_main_stack(|| rtk_calls::process::main_for(rtk_calls::process::Role::Forwarder))
    }
    #[cfg(not(unix))]
    {
        eprintln!("capability-absent: media components are unix-only in this build");
        std::process::ExitCode::FAILURE
    }
}
