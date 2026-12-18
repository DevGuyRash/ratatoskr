//! PRD §5, architecture §2. MSVC puts the private symbols outside the executable.
//! Save a linker map for the broker's no-MLS executable check.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        let dir = std::env::var("OUT_DIR").expect("Cargo supplies the build output directory");
        println!("cargo:rustc-link-arg-bin=rtk-broker=/MAP:{dir}/rtk-broker.map");
    }
}
