//! Link admission (§13.5) exercises the same nested join driver on the calling thread and on Tokio workers.
/// Give both the stack used by the shipped daemon, including in unoptimized builds.
pub fn on_stack<F: std::future::Future<Output = ()> + 'static>(test: fn() -> F) {
    std::thread::Builder::new()
        .stack_size(rtk_env::STACK)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_stack_size(rtk_env::STACK)
                .enable_all()
                .build()
                .unwrap()
                .block_on(test());
        })
        .unwrap()
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}
