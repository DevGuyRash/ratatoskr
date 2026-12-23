//! The stack a program's `main` runs on, the same on every platform.

/// The stack an unoptimized build of our programs needs: what Linux and macOS give a main thread.
/// Every thread that runs their code gets as much: tokio's workers have 2 MiB unless told, and the
/// futures of a deep operation alone can take that in an unoptimized build.
pub const STACK: usize = 8 * 1024 * 1024;

/// Run a program's `main` with a stack of at least 8 MiB. Every shipped program starts through
/// this.
///
/// Windows gives the main thread 1 MiB, which the argument parser alone overflows in an
/// unoptimized build, and `ulimit -s` can do the same on Linux. There `main` runs on a thread of
/// its own. Otherwise it is called in place: `rtkd`'s role processes must have one thread when
/// they close inherited descriptors and bind their lifetime to the daemon's.
///
/// # Panics
///
/// Passes on a panic of `main`, so the program ends with the usual status, and panics when the
/// thread cannot be started.
pub fn on_main_stack<T: Send>(main: impl FnOnce() -> T + Send) -> T {
    if main_stack().is_none_or(|size| size >= STACK as u64) {
        return main();
    }
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("main".into())
            .stack_size(STACK)
            .spawn_scoped(scope, main)
            .expect("the main thread's stack")
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// The main thread's stack in bytes, `None` when it has no limit or the platform's own is enough.
fn main_stack() -> Option<u64> {
    if cfg!(windows) {
        return Some(1024 * 1024);
    }
    if !cfg!(target_os = "linux") {
        return None;
    }
    let limits = std::fs::read_to_string("/proc/self/limits").ok()?;
    let line = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max stack size"))?;
    line.split_whitespace().next()?.parse().ok()
}
