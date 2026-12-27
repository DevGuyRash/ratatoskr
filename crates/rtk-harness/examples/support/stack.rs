//! §21.2. The full scenario registry and coverage matrices exceed the default debug test stack.
pub type CoverageResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub fn on_coverage_stack<T: Send + 'static>(
    work: impl FnOnce() -> CoverageResult<T> + Send + 'static,
) -> CoverageResult<T> {
    std::thread::Builder::new()
        .name(
            std::thread::current()
                .name()
                .unwrap_or("coverage")
                .to_owned(),
        )
        .stack_size(8 * 1024 * 1024)
        .spawn(work)?
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}
