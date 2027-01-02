//! PRD §17.5. On macOS a build can carry the signed programs that put its installed services into
//! the App Sandbox (`packaging/macos/sign-services.sh`). Without them it installs as before, and
//! its services say that they aren't confined.
#![forbid(unsafe_code)]

use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rustc-check-cfg=cfg(signed_services)");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=RTK_MACOS_SERVICES");
    let variable = |name| env::var(name).unwrap_or_default();
    if variable("CARGO_CFG_TARGET_OS") != "macos" {
        return;
    }
    let directory = match env::var_os("RTK_MACOS_SERVICES") {
        Some(named) if named.is_empty() => return,
        Some(named) => PathBuf::from(named),
        None => PathBuf::from(variable("CARGO_MANIFEST_DIR"))
            .join("../../release/macos-services")
            .join(variable("CARGO_CFG_TARGET_ARCH")),
    };
    println!("cargo:rerun-if-changed={}", directory.display());
    // A directory that was named and isn't there fails the build where its files are included.
    if directory.is_dir() || env::var_os("RTK_MACOS_SERVICES").is_some() {
        println!("cargo:rustc-env=RTK_MACOS_SERVICES={}", directory.display());
        println!("cargo:rustc-cfg=signed_services");
    }
}
