//! A forged extension process against the real endpoint; see `endpoint`. An extension process
//! exists only where its confinement does: x86-64 Linux.
#![forbid(unsafe_code)]

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod endpoint;

fn main() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    endpoint::main();
}
