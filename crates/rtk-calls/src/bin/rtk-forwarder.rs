//! `rtk-forwarder` binary: a daemon's own forwarder, or one that serves the calls of others.
#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    rtk_env::on_main_stack(|| rtk_calls::process::main_for(rtk_calls::process::Role::Forwarder))
}
