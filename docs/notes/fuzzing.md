# AFL++ from outside, on the stable toolchain (`cargo xtask fuzz`)

Read on 2026-12-31. Nothing here was run: the tool is not installed in the project's checks, and no campaign has been started.

Sources: [the setup page of the Rust Fuzz Book](https://rust-fuzz.github.io/book/afl/setup.html) and [`cargo-afl/src/main.rs` on the default branch of `rust-fuzz/afl.rs`](https://raw.githubusercontent.com/rust-fuzz/afl.rs/master/cargo-afl/src/main.rs).

- `cargo afl <arguments>` passes its arguments to `cargo` and adds compiler flags: LLVM's own coverage pass (`-C passes=sancov-module` with `trace-pc-guard` and `trace-compares`), debug assertions, overflow checks, and AFL's runtime object at the link. A nightly toolchain is needed only for its optional plugins, which this project does not use.
- It sets `--cfg fuzzing` unless `AFL_NO_CFG_FUZZING` is set. `cargo xtask fuzz` sets that variable, so the parsers and their dependencies run the code that ships.
- It needs a C compiler and `make`, and supports Linux on x86-64 and macOS on x86-64 and ARM64. Its license is Apache-2.0.
- **Inferred, not confirmed:** a program that does not use the `afl` crate and reads its input from standard input works with `cargo afl fuzz`, one process for each input. The `afl` crate's `fuzz!` macro adds a loop inside one process, which is faster. The first campaign will show whether the inference holds.
- AFL++ recognizes a crash by the signal that ended the process. That is why `parsers run` aborts after a panic instead of exiting with an error.

`cargo-fuzz` was the alternative. It normally needs a nightly toolchain, and `libfuzzer-sys` builds libFuzzer's C++ into the test program under the NCSA license, which `deny.toml` does not allow.
