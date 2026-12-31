//! PRD §17.5. Produce one signing input for every installable launchd identity.
#![forbid(unsafe_code)]

use rtkd_core::{process::BridgePlatform, service::Service};
use std::{env, fs, io, path::PathBuf};

fn main() -> io::Result<()> {
    let directory = PathBuf::from(env::args_os().nth(1).ok_or(io::ErrorKind::InvalidInput)?);
    for service in [Service::Endpoint, Service::Gateway]
        .into_iter()
        .chain(BridgePlatform::ALL.map(Service::Bridge))
    {
        for (name, contents) in service.sandbox_entitlements() {
            fs::write(directory.join(format!("{name}.plist")), contents)?;
        }
    }
    Ok(())
}
