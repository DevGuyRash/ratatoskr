//! PRD §22.8 (stable Rust only). Refuses to build with a compiler or flags that would select the
//! AVX-512 backend of `curve25519-dalek`, which computes wrong results for scalar multiplication
//! of attacker-chosen points (RUSTSEC-2026-0620). Every program links this crate, so none can be
//! built that way. See docs/DEPENDENCIES.md, "Advisory review".
//!
//! `curve25519-dalek` 4.1.3 compiles that backend when `$RUSTC` is a nightly, or when `--cfg
//! nightly` is passed by hand; 4.2.0 to 5.0.0 name it in `--cfg curve25519_dalek_backend`.
use std::env;
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    println!("cargo:rerun-if-changed=build.rs");
    for variable in [
        "RUSTC",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_CFG_NIGHTLY",
        "CARGO_CFG_CURVE25519_DALEK_BACKEND",
    ] {
        println!("cargo:rerun-if-env-changed={variable}");
    }
    let Some(reason) = refusal() else {
        return ExitCode::SUCCESS;
    };
    eprintln!(
        "{reason}. That can select curve25519-dalek's AVX-512 backend, which is wrong for \
         attacker-chosen points (RUSTSEC-2026-0620). Build with the toolchain that \
         rust-toolchain.toml pins and without these flags."
    );
    ExitCode::FAILURE
}

fn refusal() -> Option<String> {
    if env::var_os("CARGO_CFG_NIGHTLY").is_some() {
        return Some("this build passes `--cfg nightly`".to_owned());
    }
    if let Ok(backend) = env::var("CARGO_CFG_CURVE25519_DALEK_BACKEND")
        && backend.contains("avx512")
    {
        return Some(format!(
            "this build passes `--cfg curve25519_dalek_backend=\"{backend}\"`"
        ));
    }
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let version = Command::new(&rustc).arg("-vV").output();
    match version {
        Ok(output) if output.status.success() => {
            let version = String::from_utf8_lossy(&output.stdout);
            let release = version
                .lines()
                .find_map(|line| line.strip_prefix("release: "))
                .unwrap_or_default();
            (release.is_empty() || release.contains("nightly"))
                .then(|| format!("the compiler's release is `{release}`, not a stable one"))
        }
        _ => Some(format!(
            "`{} -vV` does not say which compiler this is",
            rustc.display()
        )),
    }
}
