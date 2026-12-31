//! PRD §25 B1: a program that a release ships alone carries the complete license and notice set.
//! `cargo xtask auditable` names the file; an ordinary build has none.
use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo::rerun-if-env-changed=RTK_NOTICES");
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    let notices = output.join("notices.txt");
    match env::var_os("RTK_NOTICES").map(PathBuf::from) {
        Some(source) => {
            println!("cargo::rerun-if-changed={}", source.display());
            fs::copy(&source, notices).expect("RTK_NOTICES names a readable file");
        }
        None => fs::write(notices, "").expect("the build directory is writable"),
    }
}
