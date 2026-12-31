//! Native service programs for a macOS system install (PRD §17.5).
//! The outer release commits to the exact bytes, including Apple's signatures.
//! Only the verified installer itself may supply these bytes after handover.
use super::{Service, plain::command};
use crate::{Error, Result};
use rtk_env::log::{Step, note};
use std::path::Path;

type Programs = [(&'static str, &'static [u8]); 3];

pub(super) const WORKER: &str = "rtkd-service";

#[cfg(signed_services)]
pub(super) fn programs(service: Service) -> Result<Programs> {
    macro_rules! asset {
        ($name:expr) => {
            ($name, include_bytes!(concat!(env!("RTK_MACOS_SERVICES"), "/", $name)).as_slice())
        };
    }
    macro_rules! pair {
        ($name:literal) => {
            [asset!("rtkd-service"), asset!(concat!("rtk-", $name)), asset!(concat!("rtk-custodian-", $name))]
        };
    }
    Ok(match service.name().as_str() {
        "endpoint" => pair!("endpoint"),
        "gateway" => pair!("gateway"),
        "bridge-email" => pair!("bridge-email"),
        "bridge-slack" => pair!("bridge-slack"),
        "bridge-github" => pair!("bridge-github"),
        "bridge-discord" => pair!("bridge-discord"),
        "bridge-sms" => pair!("bridge-sms"),
        "bridge-teams" => pair!("bridge-teams"),
        "bridge-voice" => pair!("bridge-voice"),
        "bridge-matrix" => pair!("bridge-matrix"),
        "bridge-telegram" => pair!("bridge-telegram"),
        _ => return Err(Error::absent("missing signed launchd service")),
    })
}

#[cfg(not(signed_services))]
pub(super) fn programs(_: Service) -> Result<Programs> {
    note!(Refused, Step::Process, "this build has no signed App Sandbox services");
    Err(Error::absent("macOS system installation needs the release built with packaging/macos/sign-services.sh"))
}

/// Check what was installed before launchd can load it, including the gateway
/// that comes from a separate release channel.
pub(super) fn verify(service: Service) -> Result<()> {
    let check = |path: &Path, inherits: bool| {
        let sandbox = "anchor apple generic and entitlement[com.apple.security.app-sandbox] exists";
        let inherit = "entitlement[com.apple.security.inherit]";
        let requirement = if inherits {
            format!("= {sandbox} and {inherit} exists")
        } else {
            format!("= {sandbox} and !({inherit} exists)")
        };
        if !command("/usr/bin/codesign")
            .args(["--verify", "--strict", "-R", &requirement])
            .arg(path)
            .status()?.success() {
            note!(Refused, Step::Process, "installed program lacks the required App Sandbox signature", inherits);
            return Err(Error::absent("macOS service signature or sandbox entitlements"));
        }
        Ok(())
    };
    for role in [service.user(), service.custody_account()] {
        check(&service.directory().join(role), false)?;
    }
    check(&service.directory().join(WORKER), true)?;
    if service == Service::Gateway {
        check(&super::gateway_program(), true)?;
    }
    note!(Info, Step::Process, "verified App Sandbox service signatures before launchd registration");
    Ok(())
}
