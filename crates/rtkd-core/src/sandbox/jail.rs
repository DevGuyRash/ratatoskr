//! X2 on FreeBSD (PRD §17.5): a jail with a network stack of its own, which holds nothing but
//! `lo0`, so that the only way out is the stream of its first program, `rtkd sandbox guest`.
//!
//! Only root makes one, so the launcher service does ([`super::launcher`]). The jail sees the
//! system's programs read-only, an empty `/tmp`, a few devices, and the caller's workspace. The
//! system's own tools do each step, and the guest then observes what came of it. Sources:
//! `docs/notes/agent-machines.md`.
use super::machine::{Begun, Held, WORKSPACE};
use crate::{Error, Result};
use nix::unistd::{Uid, User};
use std::{
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::process::{Child, Command};

/// The roots of the jails, below a directory only root can write to.
const CELLS: &str = "/var/run/rtk-cells";
/// What a program needs of the system. Nothing of it is written to, and no program there gains
/// rights by being started.
const SYSTEM: [&str; 11] = [
    "/bin",
    "/sbin",
    "/lib",
    "/libexec",
    "/usr/bin",
    "/usr/lib",
    "/usr/libexec",
    "/usr/share",
    "/usr/local",
    "/etc/ssl",
    crate::service::PREFIX,
];
/// What `ldconfig(8)` wrote.
const LINKER: &str = "/var/run/ld-elf.so.hints";
/// `devfsrules_jail` in `/etc/defaults/devfs.rules`: the devices that every program needs, and no other.
const DEVICE_RULES: &str = "ruleset=4";

pub(super) struct Jail {
    name: String,
    child: Option<Box<Child>>,
}

async fn tool(program: &str, arguments: &[&str], step: &'static str) -> Result<()> {
    let status = Command::new(program)
        .args(arguments)
        .env_clear()
        .env("PATH", "/sbin:/usr/sbin:/bin:/usr/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        // The service's log says why a system tool refused.
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .status()
        .await?;
    if status.success() {
        Ok(())
    } else {
        Err(Error::absent(step))
    }
}

/// A path as the text that the system's tools take.
fn text(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error::malformed("a path of the jail"))
}

async fn mount(kind: &str, options: &str, from: &str, at: &Path) -> Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(at)?;
    tool(
        "/sbin/mount",
        &["-t", kind, "-o", options, from, text(at)?],
        "a file system of the jail could not be mounted",
    )
    .await
}

/// The account a jail's program has: the caller's where it works in the caller's folder, and
/// otherwise the one that owns nothing.
fn account(workspace: Option<&Path>, peer: u32) -> Result<User> {
    let user = match workspace {
        Some(_) => User::from_uid(Uid::from_raw(peer)),
        None => User::from_name("nobody"),
    };
    user.ok()
        .flatten()
        .filter(|user| !user.uid.is_root())
        .ok_or_else(|| Error::absent("the account for the jail's program"))
}

impl Jail {
    pub async fn begin(workspace: Option<&Path>, peer: u32) -> Result<Begun> {
        let user = account(workspace, peer)?;
        let mut unique = [0; 8];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut unique);
        // Dropping it takes back whatever part of the jail there is by then.
        let mut jail = Self {
            name: format!("rtk-agent-{:016x}", u64::from_be_bytes(unique)),
            child: None,
        };
        let root = Path::new(CELLS).join(&jail.name);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(CELLS)?;
        mount("tmpfs", "nosuid,size=16m,mode=755", "tmpfs", &root).await?;
        let within = |path: &str| root.join(path.trim_start_matches('/'));
        for source in SYSTEM {
            if Path::new(source).is_dir() {
                mount("nullfs", "ro,nosuid", source, &within(source)).await?;
            }
        }
        mount("devfs", DEVICE_RULES, "devfs", &within("/dev")).await?;
        mount(
            "tmpfs",
            "nosuid,size=1g,mode=1777",
            "tmpfs",
            &within("/tmp"),
        )
        .await?;
        // Where the run-time linker finds the libraries of installed programs.
        if let Ok(hints) = std::fs::read(LINKER) {
            let at = within(LINKER);
            std::fs::create_dir_all(at.parent().unwrap_or(&root))?;
            std::fs::write(&at, hints)?;
        }
        if let Some(workspace) = workspace {
            let at = within(WORKSPACE);
            mount("nullfs", "nosuid", text(workspace)?, &at).await?;
            // The path may have led elsewhere when it was mounted, so what is mounted decides.
            let mounted = std::fs::symlink_metadata(&at)?;
            if !mounted.is_dir() || mounted.uid() != peer {
                return Err(Error::denied(
                    "the workspace is not the caller's own folder",
                ));
            }
        }
        let (name, path) = (
            format!("name={}", jail.name),
            format!("path={}", text(&root)?),
        );
        tool(
            "/usr/sbin/jail",
            &[
                "-c",
                &name,
                &path,
                "host.hostname=agent",
                "vnet=new",
                "persist",
                "children.max=0",
                "enforce_statfs=2",
                "securelevel=3",
                "sysvmsg=disable",
                "sysvsem=disable",
                "sysvshm=disable",
                "allow.noraw_sockets",
                "allow.noset_hostname",
                "allow.noreserved_ports",
            ],
            "a jail with a network stack of its own could not be made",
        )
        .await?;
        tool(
            "/sbin/ifconfig",
            &["-j", &jail.name, "lo0", "inet", "127.0.0.1/8", "up"],
            "the jail's loopback link; FreeBSD 14 or later is needed",
        )
        .await?;
        let mut child = Command::new("/usr/sbin/jexec")
            .args(["-l", "-d", "/tmp", "-u", &user.name, &jail.name])
            .arg(Path::new(crate::service::PREFIX).join("rtkd"))
            .args(["sandbox", "guest"])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let (Some(input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(Error::absent("jail connection"));
        };
        jail.child = Some(Box::new(child));
        Ok(Begun {
            input: Box::new(input),
            output: Box::new(output),
            held: Held::Jail(jail),
        })
    }

    pub async fn end(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
        }
        let name = std::mem::take(&mut self.name);
        if !name.is_empty() {
            let _ = tokio::task::spawn_blocking(move || take_back(&name)).await;
        }
    }
}
impl Drop for Jail {
    fn drop(&mut self) {
        if !self.name.is_empty() {
            take_back(&self.name);
        }
    }
}

/// End every process of the jail `name` and remove what was made for it. Each step that has
/// nothing to do fails, and the next one is still right.
fn take_back(name: &str) {
    let run = |program: &str, arguments: &[&str]| {
        std::process::Command::new(program)
            .args(arguments)
            .env_clear()
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
    };
    let _ = run("/usr/sbin/jail", &["-r", name]);
    let root = Path::new(CELLS).join(name);
    let mounted: Vec<PathBuf> = run("/sbin/mount", &["-p"])
        .map(|listed| {
            String::from_utf8_lossy(&listed.stdout)
                .lines()
                .filter_map(|line| line.split_whitespace().nth(1).map(PathBuf::from))
                .filter(|at| at.starts_with(&root))
                .collect()
        })
        .unwrap_or_default();
    // The last one mounted lies upon the others.
    for at in mounted.iter().rev() {
        if let Some(at) = at.to_str() {
            let _ = run("/sbin/umount", &["-f", at]);
        }
    }
    // Only an empty directory goes: a workspace that is still mounted keeps its files.
    let _ = std::fs::remove_dir(&root);
}

/// Take back the jails that an earlier launcher left when it was killed.
pub(super) fn sweep() {
    for entry in std::fs::read_dir(CELLS).into_iter().flatten().flatten() {
        if let Some(name) = entry.file_name().to_str() {
            take_back(name);
        }
    }
}
