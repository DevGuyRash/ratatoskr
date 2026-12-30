//! `rtk-forwarder` binary: a daemon's own forwarder, or one that serves the calls of others.
#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    rtk_crypto::log::init(rtk_env::log::Program::Forwarder, None);
    let code = rtk_env::on_main_stack(|| {
        rtk_calls::process::main_for(rtk_calls::process::Role::Forwarder)
    });
    rtk_env::log::exit(code == std::process::ExitCode::SUCCESS);
    code
}
