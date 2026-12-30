//! `rtk-calls-media` binary.
#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    rtk_crypto::log::init(rtk_env::log::Program::Media, None);
    let code =
        rtk_env::on_main_stack(|| rtk_calls::process::main_for(rtk_calls::process::Role::Media));
    rtk_env::log::exit(code == std::process::ExitCode::SUCCESS);
    code
}
