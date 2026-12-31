//! PRD §17.5. The release-signed installer covers the signed service programs too.
#![forbid(unsafe_code)]

fn main() {
    println!("cargo:rustc-check-cfg=cfg(signed_services)");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=RTK_MACOS_SERVICES");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos")
        && let Ok(path) = std::env::var("RTK_MACOS_SERVICES")
    {
        println!("cargo:rerun-if-changed={path}");
        println!("cargo:rustc-cfg=signed_services");
    }
}
