//! A system install whose services each run in a container of their own (PRD §17.5 "Containers").
//!
//! The image is an offline installation (`rtkd install --system --root DIR --container`): the
//! receipt, the accounts and the programs are root's and part of the image, and it holds no seed. An
//! ordinary start is three containers of that image, as `packaging/container/compose.yaml` has them:
//! [`prepare`] once, the custodian, and the endpoint that serves the agents. What a service manager
//! would give each service, its directories and its seeds, are volumes.
//!
//! The runtime's word counts for nothing here. The custodian is apart when each side sees the other
//! under another account and in another process namespace, the keys lie on a volume that only the
//! custodian has mounted, and neither has the other's keys below any other mount ([`apart`]).
//!
//! An agent has a container of its own too, beside these ([`crate::agent::starter`]): one that has
//! no network and none of the volumes with keys or credentials ([`agent_apart`]).
use super::{
    RUNTIME, Service,
    install::{credentials, remove, replace},
    installation::{Installation, OPERATOR, credential_file, read_root_owned, within},
};
use crate::{Error, Result};
use rtk_types::Outcome;
use std::{
    fs::{self, Permissions},
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt, chown},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// Below it each service and each custodian finds its own seeds, on a volume of its own.
const SEEDS: &str = "/run/rtk-seeds";
/// What only root writes and every service reads, on a volume that all their containers have: the
/// machine's name, and the devices root admitted ([`super::set_import_device`]).
pub(super) const ADMINISTERED: &str = "/etc/ratatoskr/administered";
/// The name in it of the machine these containers are, which their key files are bound to.
const MACHINE: &str = "machine-id";
/// Where an agent's container has the agent's files.
pub(crate) use crate::sandbox::machine::WORKSPACE;
/// Where it has the records of the agent's runs, which are root's.
pub(crate) const AGENT_RUNS: &str = "/var/lib/rtk-agents";
/// How long a service that was started first waits for its custodian.
const CUSTODIAN: Duration = Duration::from_secs(60);

/// One mount as `/proc/self/mountinfo` tells it: which file system, what of it, and where.
struct Mount<'a> {
    device: &'a str,
    root: &'a Path,
    target: &'a Path,
}
fn mounts(table: &str) -> impl Iterator<Item = Mount<'_>> {
    table.lines().filter_map(|line| {
        let mut fields = line.split(' ').skip(2);
        Some(Mount {
            device: fields.next()?,
            root: Path::new(fields.next()?),
            target: Path::new(fields.next()?),
        })
    })
}
fn table() -> Result<String> {
    Ok(fs::read_to_string("/proc/self/mountinfo")?)
}

/// The volume the custodian keys of this process are on: its file system and its place there, which
/// is the same in every container that mounts it. None where the keys are on no volume of their own.
pub(crate) fn custody_volume() -> Option<String> {
    let table = table().ok()?;
    let roots = [Service::Endpoint, Service::Gateway].map(Service::custody_root);
    // The last one mounted at a place is the one that is seen there.
    let mount = mounts(&table).filter(|mount| roots.iter().any(|root| root == mount.target));
    Some(name(&mount.last()?))
}
fn name(mount: &Mount<'_>) -> String {
    format!("{} {}", mount.device, mount.root.display())
}

/// The volumes of this endpoint that no agent may have: its own state, its seeds, and the
/// operator's credential.
pub(crate) fn endpoint_volumes() -> Result<Vec<String>> {
    let kept = [
        Service::Endpoint.state(),
        PathBuf::from(SEEDS),
        PathBuf::from(OPERATOR),
    ];
    Ok(mounts(&table()?)
        .filter(|mount| kept.iter().any(|place| mount.target.starts_with(place)))
        .map(|mount| name(&mount))
        .collect())
}

/// Whether the agent of this container is confined by it (PRD §17.5 "Containers", X2): no way out
/// but the endpoint's socket, processes of its own, and none of the volumes in `kept`.
pub(crate) fn agent_apart(kept: &[String]) -> Result<()> {
    if std::process::id() != 1 {
        return Err(Error::absent(
            "this container shares its processes, or `rtkd` isn't its first program",
        ));
    }
    crate::sandbox::no_way_out().map_err(|_| Error::absent("this container has a network"))?;
    let table = table()?;
    if kept.iter().any(|volume| !apart(&table, volume)) {
        return Err(Error::absent(
            "this container has a volume with keys or credentials of the services",
        ));
    }
    Ok(())
}

/// End whatever an agent of this container left behind. Only its first process may ask: the signal
/// goes to every other one here.
pub(crate) fn end_agent() {
    use nix::{
        sys::{
            signal::{Signal, kill},
            wait::{WaitPidFlag, WaitStatus, waitpid},
        },
        unistd::Pid,
    };
    if std::process::id() != 1 {
        return;
    }
    let everybody = Pid::from_raw(-1);
    let _ = kill(everybody, Signal::SIGKILL);
    // They are this process's children now. None is left when there is nothing to wait for.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        match waitpid(everybody, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) => std::thread::sleep(Duration::from_millis(10)),
            Ok(_) | Err(nix::errno::Errno::EINTR) => {}
            Err(_) => return,
        }
    }
}

/// Whether nothing in this container shows the volume its custodian named.
pub(crate) fn sees_no_custody(volume: Option<&str>) -> Result<()> {
    let volume = volume
        .ok_or_else(|| Error::absent("the custodian's keys are on no volume of their own"))?;
    if apart(&table()?, volume) {
        Ok(())
    } else {
        Err(Error::absent(
            "this container has the volume with the custodian's keys",
        ))
    }
}
fn apart(table: &str, volume: &str) -> bool {
    let Some((device, held)) = volume.split_once(' ') else {
        return false;
    };
    let held = Path::new(held);
    let roots = [Service::Endpoint, Service::Gateway].map(Service::custody_root);
    mounts(table).all(|mount| {
        let same = mount.device == device
            && (mount.root.starts_with(held) || held.starts_with(mount.root));
        !same && !roots.iter().any(|root| mount.target.starts_with(root))
    })
}

/// Whether the process at the other end is in a process namespace this one cannot see into. The
/// kernel names a process that has no number here as 0.
pub(crate) fn hidden(peer: &rtk_ipc::PeerCredentials) -> bool {
    peer.pid == Some(0)
}

/// Make the volumes what the services expect: each directory its own account's, and the seeds, once,
/// where only their reader finds them. Run as root in a container that ends before the others start.
pub fn prepare() -> Result<()> {
    let installation = Installation::for_service()?;
    if !installation.in_container() || !crate::platform::container_detected() {
        return Err(Error::denied(
            "only a container of an image made with `rtkd install --container` has volumes to prepare",
        ));
    }
    if !nix::unistd::geteuid().is_root() {
        return Err(Error::denied(
            "preparing the volumes needs the container's root",
        ));
    }
    let services = installation.services()?;
    credentials(Path::new("/"), &services, installation.operator_uid())?;
    let administered = Path::new(ADMINISTERED);
    directory(administered, 0o755, 0)?;
    let machine = administered.join(MACHINE);
    if !machine.try_exists()? {
        let mut name = [0; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut name);
        let name = format!("{}\n", data_encoding::HEXLOWER.encode(&name));
        replace(&machine, name.as_bytes(), 0o644, 0)?;
    }
    for service in services {
        let user = installation.service_uid(service)?;
        let custodian = installation.custodian_uid(service)?;
        let runtime = service.custodian_socket();
        let runtime = runtime
            .parent()
            .ok_or_else(|| Error::malformed("custodian runtime directory"))?;
        directory(&service.state(), 0o700, user)?;
        directory(&Path::new(RUNTIME).join(service.user()), 0o711, user)?;
        directory(&service.custody_root(), 0o700, custodian)?;
        directory(&service.custodian_state(), 0o700, custodian)?;
        directory(runtime, 0o711, custodian)?;
        let given = [
            (service.name(), user, service.credentials()),
            (custodian_seeds(service), custodian, &["link"][..]),
        ];
        for (reader, account, names) in given {
            let place = Path::new(SEEDS).join(reader);
            directory(&place, 0o700, account)?;
            for name in names {
                let seed =
                    zeroize::Zeroizing::new(read_root_owned(&credential_file(service, name), 32)?);
                hand_over(&place.join(name), &seed, account)?;
            }
        }
    }
    Ok(())
}
fn custodian_seeds(service: Service) -> String {
    format!("{}-custodian", service.name())
}
/// Where the seeds of `service`, or of its custodian, are in its container.
pub(super) fn seeds(name: &str) -> Option<PathBuf> {
    Service::all()
        .flat_map(|service| [service.name(), custodian_seeds(service)])
        .map(|reader| Path::new(SEEDS).join(reader))
        .find(|place| place.join(name).is_file())
}

fn directory(path: &Path, mode: u32, account: u32) -> Result<()> {
    fs::create_dir_all(path)?;
    let now = fs::symlink_metadata(path)?;
    if now.is_dir() && now.uid() == account && now.mode() & 0o7777 == mode {
        // Its service may be running.
        return Ok(());
    }
    // While it is root's, nobody else can put a link in the way.
    chown(path, Some(0), None)?;
    fs::set_permissions(path, Permissions::from_mode(mode))?;
    chown(path, Some(account), None)?;
    Ok(())
}
fn hand_over(path: &Path, seed: &[u8], account: u32) -> Result<()> {
    let place = path
        .parent()
        .ok_or_else(|| Error::malformed("seed directory"))?;
    let mut file = tempfile::NamedTempFile::new_in(place)?;
    file.write_all(seed)?;
    file.as_file()
        .set_permissions(Permissions::from_mode(0o400))?;
    std::os::unix::fs::fchown(file.as_file(), Some(account), None)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

/// Wait for the custodian of `service`, whose container starts at the same time.
pub fn await_custodian(service: Service) -> Result<()> {
    if !Installation::for_service()?.in_container() {
        return Ok(());
    }
    let deadline = Instant::now() + CUSTODIAN;
    while std::os::unix::net::UnixStream::connect(service.custodian_socket()).is_err() {
        if Instant::now() >= deadline {
            return Err(Error::refused(
                Outcome::TargetUnavailable,
                "the custodian's container is not running",
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

/// Refuse what an image cannot hold: it is made below another directory, where nothing runs.
pub(super) fn check_image(root: &Path) -> Result<()> {
    if root == Path::new("/") {
        return Err(Error::malformed(
            "an image is made below another directory: name it with --root",
        ));
    }
    if !root.join("etc/passwd").is_file() {
        return Err(Error::refused(
            Outcome::NotFound,
            "the image has no accounts yet; copy its base there first",
        ));
    }
    Ok(())
}

/// An image is no machine: whoever has it must not share a name with everybody else who does. Each
/// deployment finds its own where [`prepare`] made it.
pub(super) fn leave_unnamed(root: &Path) -> Result<()> {
    let place = within(root, Path::new("/etc/machine-id"));
    remove(&place)?;
    std::os::unix::fs::symlink(Path::new(ADMINISTERED).join(MACHINE), place)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::apart;

    #[test]
    fn a_volume_is_known_by_what_it_is_and_not_by_where_it_is_mounted() {
        let own = "1 0 0:50 / / rw - overlay overlay rw\n\
                   2 1 8:1 /volumes/endpoint /var/lib/rtk-endpoint rw - ext4 /dev/sda1 rw\n";
        let with = |line: &str| format!("{own}{line}\n");
        let keys = "8:1 /volumes/custody";
        assert!(apart(own, keys));
        // The same folder elsewhere, a folder above it, one inside it, and any mount in its place.
        for line in [
            "3 1 8:1 /volumes/custody /mnt rw - ext4 /dev/sda1 rw",
            "3 1 8:1 /volumes /mnt rw - ext4 /dev/sda1 rw",
            "3 1 8:1 /volumes/custody/endpoint /mnt rw - ext4 /dev/sda1 rw",
            "3 1 8:2 / /var/lib/rtk-custodian ro - ext4 /dev/sdb1 rw",
        ] {
            assert!(!apart(&with(line), keys), "{line}");
        }
        // Another folder whose name only begins the same, and the same path on another disk.
        for line in [
            "3 1 8:1 /volumes/custody-2 /mnt rw - ext4 /dev/sda1 rw",
            "3 1 8:2 /volumes/custody /mnt rw - ext4 /dev/sdb1 rw",
        ] {
            assert!(apart(&with(line), keys), "{line}");
        }
        assert!(!apart(own, ""), "a custodian that names no volume");
    }
}
