//! The rc.d scripts of a FreeBSD system install (PRD §17.5 "FreeBSD"), as text.
//!
//! `daemon(8)` runs each program under its own account, writes what it says to a file and starts it
//! again however it ends. A script is on unless the administrator turns it off in `rc.conf`, since
//! the installer put it there for that. What it holds is static text, checked names and the
//! checked path of the executable, so nothing in it needs quoting.
use super::{
    InstallFile, Service,
    launchd::{handed, log},
    program,
};
use crate::{Error, Result};
use std::collections::BTreeSet;

/// The names of the sandbox launcher and of the operator's starter.
pub(super) const LAUNCHER: &str = "rtkd_launcher";
pub(super) const STARTER: &str = "rtkd_starter";

impl Service {
    /// The name rc.d knows the service by.
    pub fn rcd_name(self) -> String {
        name(&self.unit())
    }
    /// The name rc.d knows its custodian by.
    pub fn custodian_rcd_name(self) -> String {
        name(&self.custodian_unit())
    }
}
/// A name that `rc.subr` can make shell variables from.
fn name(unit: &str) -> String {
    unit.trim_end_matches(".service").replace('-', "_")
}

struct Script<'a> {
    name: String,
    description: String,
    /// What has to be started before it.
    after: Option<String>,
    user: &'a str,
    /// Whether it is given seeds.
    seeded: bool,
    command: String,
}
impl Script<'_> {
    fn file(&self, service: Option<Service>) -> InstallFile {
        let Self {
            name,
            description,
            after,
            user,
            seeded,
            command,
        } = self;
        let after = after
            .as_ref()
            .map_or_else(String::new, |after| format!(" {after}"));
        let environment = if *seeded {
            format!(
                "{name}_env=\"CREDENTIALS_DIRECTORY={}\"\n",
                handed(name).display()
            )
        } else {
            String::new()
        };
        InstallFile {
            relative_path: format!("rc.d/{name}").into(),
            text: format!(
                "#!/bin/sh\n#\n# PROVIDE: {name}\n# REQUIRE: NETWORKING{after}\n# KEYWORD: shutdown\n\n. /etc/rc.subr\n\nname=\"{name}\"\ndesc=\"Ratatoskr {description}\"\nrcvar=\"{name}_enable\"\n\nload_rc_config \"$name\"\n: ${{{name}_enable:=\"YES\"}}\n\n{environment}pidfile=\"/var/run/{name}.pid\"\ncommand=\"/usr/sbin/daemon\"\ncommand_args=\"-c -f -H -R 5 -P $pidfile -o {} -u {user} {command}\"\n\nrun_rc_command \"$1\"\n",
                log(name).display()
            ),
            service,
        }
    }
}

/// What `newsyslog(8)`, which FreeBSD runs every hour, does with the logs of `names`, each beside the
/// account it belongs to: past one megabyte it starts a new file, keeps the one before and has
/// `daemon` open the new one (PRD §16.2 (d)).
fn log_limits(names: &[(String, &str)], service: Option<Service>) -> InstallFile {
    let text = names
        .iter()
        .map(|(name, owner)| {
            format!(
                "{} {owner} 600 1 1024 * - /var/run/{name}.pid\n",
                log(name).display()
            )
        })
        .collect();
    let named = service.map_or_else(String::new, |service| format!("-{}", service.name()));
    InstallFile {
        relative_path: format!("newsyslog.conf.d/ratatoskr{named}.conf").into(),
        text,
        service,
    }
}

/// The scripts of `services` and their custodians, of the sandbox launcher and of `operator`'s
/// starter, with what limits their logs, relative to `/usr/local/etc`.
pub(super) fn definitions(
    executable: &str,
    services: &BTreeSet<Service>,
    operator: &str,
) -> Result<Vec<InstallFile>> {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"_-.".contains(&byte);
    if operator.is_empty() || operator.starts_with('-') || !operator.bytes().all(plain) {
        return Err(Error::malformed("operator account name"));
    }
    let mut files = vec![
        Script {
            name: LAUNCHER.into(),
            description: "launcher of the jails that agents are confined in".into(),
            after: None,
            // Only root makes a jail.
            user: "root",
            seeded: false,
            command: format!("{executable} sandbox-launcher"),
        }
        .file(None),
        Script {
            name: STARTER.into(),
            description: "starter of the agents that messages wake".into(),
            after: Some(Service::Endpoint.rcd_name()),
            user: operator,
            seeded: false,
            command: format!("{executable} agent-starter"),
        }
        .file(None),
        log_limits(
            &[
                (LAUNCHER.into(), "root:wheel"),
                (STARTER.into(), "root:wheel"),
            ],
            None,
        ),
    ];
    for service in services {
        let (name, user) = (service.name(), service.user());
        let account = service.custody_account();
        let program = program(executable, *service);
        files.push(log_limits(
            &[
                (
                    service.custodian_rcd_name(),
                    &format!("{account}:{account}"),
                ),
                (service.rcd_name(), &format!("{user}:{user}")),
            ],
            Some(*service),
        ));
        files.push(
            Script {
                name: service.custodian_rcd_name(),
                description: format!("custodian of the {name} service"),
                after: None,
                user: &account,
                seeded: true,
                command: format!("{program} custodian --service {name}"),
            }
            .file(Some(*service)),
        );
        files.push(
            Script {
                name: service.rcd_name(),
                description: format!("{name} service"),
                after: Some(service.custodian_rcd_name()),
                user: &user,
                seeded: true,
                command: match service {
                    Service::Endpoint => format!("{program} run --service"),
                    Service::Gateway => format!("{program} gateway-service"),
                    Service::Bridge(platform) => {
                        format!("{program} bridge {} --service", platform.as_str())
                    }
                },
            }
            .file(Some(*service)),
        );
    }
    Ok(files)
}
