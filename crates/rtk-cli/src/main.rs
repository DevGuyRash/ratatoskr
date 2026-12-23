//! `rtk` binary entry point.
#![forbid(unsafe_code)]

fn main() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(rtk_env::STACK)
        .enable_all()
        .build()
        .expect("surface runtime");
    let code =
        rtk_env::on_main_stack(|| runtime.block_on(rtk_cli::command::run(std::env::args_os())));
    std::process::exit(code);
}
