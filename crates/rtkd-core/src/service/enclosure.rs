//! What confines an installed endpoint, bridge or gateway on FreeBSD (PRD §17.5): a jail with a file
//! tree of its own. These three cannot serve in capability mode, and the custodian that holds their
//! keys does ([`crate::outside`]). Why not: `docs/notes/service-confinement.md`.
//!
//! This is the plan as data. [`crate::sandbox`]'s jail carries it out, as root.
use super::{RUNTIME, Service};
use std::path::PathBuf;

/// The configuration of the system, this installation's own included. The files only root reads stay
/// root's there.
const CONFIGURATION: &str = "/etc";

/// What `service` sees beside the system's programs, in the order it is mounted, and whether it may
/// write there.
pub(crate) fn sees(service: Service) -> Vec<(PathBuf, bool)> {
    vec![
        (CONFIGURATION.into(), false),
        // Every service's sockets. Only its own directory there belongs to this account, and each
        // socket asks who connects. The kernel refuses (`EDEADLK`) to mount a directory upon its
        // own view in an earlier mount, so the others cannot be read-only around it.
        (RUNTIME.into(), true),
        // Closed to this account. It checks that the directory is the custodian's alone.
        (service.custody_root(), false),
        (service.state(), true),
    ]
}

/// What its jail is, beside its name and path. The network is the computer's: a service reaches
/// servers, and is reached, as its operator configured.
#[cfg(target_os = "freebsd")]
pub(crate) const PARAMETERS: [&str; 14] = [
    // A key file is bound to the machine, which the jail is part of.
    "host=inherit",
    "ip4=inherit",
    "ip6=inherit",
    "persist",
    "children.max=0",
    "enforce_statfs=2",
    "securelevel=3",
    "sysvmsg=disable",
    "sysvsem=disable",
    "sysvshm=disable",
    "allow.noraw_sockets",
    "allow.noset_hostname",
    "allow.nochflags",
    "allow.nounprivileged_proc_debug",
];

/// The arguments its program runs with.
#[cfg(target_os = "freebsd")]
pub(crate) fn arguments(service: Service) -> Vec<String> {
    let words: &[&str] = match service {
        Service::Endpoint => &["run", "--service"],
        Service::Gateway => &["gateway-service"],
        Service::Bridge(platform) => &["bridge", platform.as_str(), "--service"],
    };
    words.iter().map(|word| (*word).to_owned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn a_service_sees_what_it_needs_and_nothing_of_another() {
        for service in Service::all() {
            let sees = sees(service);
            let writes: Vec<_> = sees
                .iter()
                .filter(|(_, writes)| *writes)
                .map(|(path, _)| path.clone())
                .collect();
            assert_eq!(writes, [PathBuf::from(RUNTIME), service.state()]);
            // No mount lies upon its own view in an earlier one.
            for (at, (path, _)) in sees.iter().enumerate() {
                assert!(!sees[..at].iter().any(|(above, _)| path.starts_with(above)));
            }
            // What it needs to start is there.
            for needed in [
                service.api_socket(),
                service.custodian_socket(),
                service.custody_root(),
                service.state(),
                super::super::CONFIGURATION.into(),
            ] {
                assert!(
                    sees.iter().any(|(path, _)| needed.starts_with(path)),
                    "{service:?} {needed:?}"
                );
            }
            // Nothing of another service, of its custodian, of the installer or of a person.
            for other in Service::all().filter(|other| *other != service) {
                for hidden in [other.state(), other.custody_root()] {
                    assert!(
                        !sees.iter().any(|(path, _)| hidden.starts_with(path)),
                        "{service:?} {hidden:?}"
                    );
                }
            }
            for hidden in ["/home", "/root", "/var/lib/rtk-installer", "/var/log"] {
                assert!(
                    !sees
                        .iter()
                        .any(|(path, _)| Path::new(hidden).starts_with(path)),
                    "{service:?} {hidden}"
                );
            }
        }
    }
}
