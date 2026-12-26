//! `rtk-calls-media` binary.
#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    rtk_env::on_main_stack(|| rtk_calls::process::main_for(rtk_calls::process::Role::Media))
}
