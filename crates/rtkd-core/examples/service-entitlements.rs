//! PRD §17.5. Writes what `packaging/macos/sign-services.sh` signs the services' starters with: for
//! each account of a macOS system install its entitlements and the information about its program.
#![forbid(unsafe_code)]

use rtkd_core::service::Service;
use std::{env, fs, io, path::PathBuf};

fn main() -> io::Result<()> {
    let directory = PathBuf::from(env::args_os().nth(1).ok_or(io::ErrorKind::InvalidInput)?);
    for starter in Service::all().flat_map(Service::sandbox_starters) {
        let file = |kind| directory.join(format!("{}.{kind}", starter.account));
        fs::write(file("entitlements"), starter.entitlements)?;
        fs::write(file("info"), starter.information)?;
    }
    Ok(())
}
