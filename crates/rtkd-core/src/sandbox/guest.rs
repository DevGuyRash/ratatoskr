//! The end of X2 inside a virtual machine (PRD §17.5): `rtkd sandbox guest`, which the operator's
//! image holds. It observes what the machine really lacks before anything else runs in it, starts
//! the program under the Linux construction's system-call filter, and carries the program's input,
//! output and connections to the keeper. It ends, and the machine with it, when the keeper does.
use super::{
    SandboxRequest,
    link::{self, Frame, GATE, Kind, Link},
    machine::{Ended, MAX_CONNECTIONS, PROTOCOL, Plan, Report, WORKSPACE},
    program as confined,
};
use crate::{Error, Result};
use std::{
    io::Read,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    os::{fd::OwnedFd, unix::net::UnixStream},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::net::TcpListener;

/// How long the program's last output may take once it has ended.
const LAST_OUTPUT: Duration = Duration::from_secs(2);

pub(super) fn run() -> Result<i32> {
    // The program has this process's account and must not reach into it.
    system::protect()?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(serve())
}

async fn serve() -> Result<i32> {
    let mut input = tokio::io::stdin();
    let plan: Plan = link::read(&mut input).await?.read_setup()?;
    let (link, writer) = Link::new(tokio::io::stdout());
    let prepared = prepare(&plan).await;
    let report = Report {
        protocol: PROTOCOL,
        refusal: prepared
            .as_ref()
            .err()
            .map(|error| error.context().unwrap_or("guest setup").to_owned()),
        address: prepared
            .as_ref()
            .ok()
            .and_then(|listener| listener.local_addr().ok()),
    };
    link.send(Frame::setup(&report)?).await?;
    if let (Ok(listener), Some(request)) = (prepared, &plan.request) {
        let ended = attend(&link, input, listener, request).await?;
        link.send(Frame::setup(&ended)?).await?;
    }
    drop(link);
    writer
        .await
        .map_err(|_| Error::absent("guest connection"))??;
    Ok(0)
}

async fn prepare(plan: &Plan) -> Result<TcpListener> {
    if plan.protocol != PROTOCOL {
        return Err(Error::absent("the image holds another version of rtkd"));
    }
    for (here, outside) in [
        (
            Ipv4Addr::UNSPECIFIED.into(),
            Ipv4Addr::new(192, 0, 2, 1).into(),
        ),
        (
            Ipv6Addr::UNSPECIFIED.into(),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(),
        ),
    ] {
        // Connecting a datagram socket sends nothing. It only asks the kernel for a route.
        if UdpSocket::bind(SocketAddr::new(here, 0))
            .is_ok_and(|socket| socket.connect(SocketAddr::new(outside, 9)).is_ok())
        {
            return Err(Error::absent("the machine has a route out"));
        }
    }
    system::observe(
        plan.request
            .as_ref()
            .is_some_and(|request| request.workspace.is_some()),
    )?;
    if let Some(request) = &plan.request {
        request.validate_content()?;
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    // The address exists while the interface is down, so only a connection shows that it works.
    let address = listener.local_addr()?;
    let connecting = tokio::time::timeout(LAST_OUTPUT, async {
        tokio::try_join!(tokio::net::TcpStream::connect(address), listener.accept())
    });
    if !matches!(connecting.await, Ok(Ok(_))) {
        return Err(Error::absent("the machine's loopback link"));
    }
    Ok(listener)
}

/// What a Linux machine is asked about itself.
#[cfg(target_os = "linux")]
mod system {
    use super::{Error, Result, WORKSPACE};

    /// File systems through which a machine sees files of its host.
    const SHARED: [&str; 7] = ["virtiofs", "9p", "drvfs", "vboxsf", "nfs", "nfs4", "cifs"];

    pub fn protect() -> Result<()> {
        nix::sys::prctl::set_dumpable(false).map_err(|_| Error::absent("guest process"))
    }
    pub fn observe(workspace: bool) -> Result<()> {
        no_route_out(
            &std::fs::read_to_string("/proc/net/route")?,
            &std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default(),
        )?;
        no_privileges(&std::fs::read_to_string("/proc/self/status")?)?;
        only_workspace_shared(&std::fs::read_to_string("/proc/self/mountinfo")?, workspace)
    }
    pub(in crate::sandbox) use crate::sandbox::linux::seccomp as filter;
    /// Linux has no mode in which this process could only use what it has open.
    pub fn close_in() -> Result<()> {
        Ok(())
    }

    /// Neither table may lead anywhere but to the machine itself.
    fn no_route_out(ipv4: &str, ipv6: &str) -> Result<()> {
        let leads_out = ipv4
            .lines()
            .skip(1)
            .filter_map(|line| line.split_whitespace().next())
            .chain(
                ipv6.lines()
                    .filter_map(|line| line.split_whitespace().last()),
            )
            .any(|interface| interface != "lo");
        if leads_out {
            return Err(Error::absent("the machine has a route out"));
        }
        Ok(())
    }

    fn no_privileges(status: &str) -> Result<()> {
        let empty = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
                .is_some_and(|set| set.trim().bytes().all(|digit| digit == b'0'))
        };
        if ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"]
            .into_iter()
            .all(empty)
        {
            Ok(())
        } else {
            Err(Error::absent("the machine's program would have privileges"))
        }
    }

    fn only_workspace_shared(mounts: &str, workspace: bool) -> Result<()> {
        let mut given = false;
        for line in mounts.lines() {
            let Some((mount, filesystem)) = line.split_once(" - ") else {
                return Err(Error::absent("the machine's mounts"));
            };
            let kind = filesystem.split_whitespace().next().unwrap_or_default();
            let target = mount.split_whitespace().nth(4).unwrap_or_default();
            // The runtime's own three files, which it writes for every container.
            let own = ["/etc/hosts", "/etc/hostname", "/etc/resolv.conf"].contains(&target);
            if target == WORKSPACE {
                given = true;
            } else if (SHARED.contains(&kind) || kind.starts_with("fuse")) && !own {
                return Err(Error::absent("the machine sees other files of its host"));
            }
        }
        if given == workspace {
            Ok(())
        } else {
            Err(Error::absent("the machine's workspace"))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_route_a_privilege_or_a_host_folder_is_seen() {
            let table = "Iface\tDestination\tGateway\n";
            let local = "00000000000000000000000000000001 80 0 00 0 0 1 2 80200001 lo\n";
            no_route_out(table, local).unwrap();
            assert!(no_route_out(&format!("{table}eth0\t00000000\t0101A8C0\n"), "").is_err());
            assert!(no_route_out(table, &format!("{local}fe80 40 0 00 0 0 1 1 1 eth0\n")).is_err());

            let none =
                "CapInh:\t0000\nCapPrm:\t0000\nCapEff:\t0000\nCapBnd:\t0000\nCapAmb:\t0000\n";
            no_privileges(none).unwrap();
            assert!(no_privileges(&none.replace("CapBnd:\t0000", "CapBnd:\t0400")).is_err());
            assert!(no_privileges("").is_err());

            let root = "20 1 254:0 / / rw - ext4 /dev/vda rw\n";
            let workspace = "21 20 0:30 / /workspace rw - virtiofs share rw\n";
            only_workspace_shared(root, false).unwrap();
            only_workspace_shared(&format!("{root}{workspace}"), true).unwrap();
            assert!(only_workspace_shared(root, true).is_err());
            let disk = "22 20 0:31 / /mnt/c rw - 9p C: rw\n";
            assert!(only_workspace_shared(&format!("{root}{workspace}{disk}"), true).is_err());
        }
    }
}
/// What a FreeBSD jail is asked about itself. The launcher made it as root; this process has the
/// account the program will have, so what it cannot do the program cannot do either.
#[cfg(target_os = "freebsd")]
mod system {
    use super::{Error, Result};
    use std::process::Command;

    fn printed(program: &str, arguments: &[&str]) -> Result<String> {
        let output = Command::new(program)
            .args(arguments)
            .env_clear()
            .output()
            .map_err(|_| Error::absent("the jail's system programs"))?;
        if !output.status.success() {
            return Err(Error::absent("the jail cannot be observed"));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    /// No other process may trace this one or read its memory.
    pub fn protect() -> Result<()> {
        use rustix::process::{DumpableBehavior, set_dumpable_behavior};
        set_dumpable_behavior(None, DumpableBehavior::NotDumpable)
            .map_err(|_| Error::absent("guest process"))
    }
    pub fn observe(workspace: bool) -> Result<()> {
        for (name, missing) in [
            ("security.jail.jailed", "the program would run in no jail"),
            (
                "security.jail.vnet",
                "the jail has no network stack of its own",
            ),
        ] {
            if printed("/sbin/sysctl", &["-n", name])? != "1" {
                return Err(Error::absent(missing));
            }
        }
        if printed("/sbin/ifconfig", &["-l"])? != "lo0" {
            return Err(Error::absent("the jail has a network interface"));
        }
        if rustix::process::geteuid().is_root() || rustix::process::getuid().is_root() {
            return Err(Error::absent("the jail's program would have privileges"));
        }
        // The account's own folders are among the first things a jail must not show.
        for outside in ["/home", "/usr/home", "/root", "/var", "/etc/master.passwd"] {
            if std::path::Path::new(outside).exists() {
                return Err(Error::absent("the jail sees other files of its host"));
            }
        }
        if std::path::Path::new(super::WORKSPACE).exists() != workspace {
            return Err(Error::absent("the jail's workspace"));
        }
        Ok(())
    }
    /// The jail itself keeps the program from the host's kernel objects; there is no filter of
    /// system calls for a program that was not written for one.
    pub fn filter() -> Result<()> {
        Ok(())
    }
    /// Enter capability mode (Capsicum): from here on this process can use what it has open, and
    /// neither open a path nor make a connection.
    pub fn close_in() -> Result<()> {
        capsicum::enter().map_err(|_| Error::absent("capability mode of the jail's guest"))?;
        if !capsicum::sandboxed() {
            return Err(Error::absent("capability mode of the jail's guest"));
        }
        Ok(())
    }
}

/// Start the program and carry everything between it and the keeper until it has ended.
async fn attend(
    link: &Link,
    mut input: tokio::io::Stdin,
    listener: TcpListener,
    request: &SandboxRequest,
) -> Result<Ended> {
    let (near, far) = UnixStream::pair()?;
    near.set_nonblocking(true)?;
    let mut unread = far.try_clone()?;
    let mut child = tokio::process::Command::new(std::env::current_exe()?)
        .args(["sandbox", "guest-program"])
        .env_clear()
        .env(
            "RTK_GUEST_REQUEST",
            serde_json::to_string(request).map_err(|_| Error::malformed("sandbox plan"))?,
        )
        .stdin(Stdio::from(OwnedFd::from(far)))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    // The program runs. What is left for this process is to carry bytes.
    system::close_in()?;
    let gate = link.attach(GATE);
    let delivered = Arc::new(AtomicBool::new(false));
    let mut carrying = {
        let (link, gate_end) = (link.clone(), tokio::net::UnixStream::from_std(near)?);
        tokio::spawn(async move { link.carry(gate, gate_end).await })
    };
    let receiver = {
        let (link, delivered) = (link.clone(), delivered.clone());
        tokio::spawn(async move {
            while let Ok(frame) = link::read(&mut input).await {
                if frame.channel == GATE && frame.kind == Kind::End {
                    delivered.store(true, Ordering::Release);
                }
                if link.dispatch(frame).is_err() {
                    break;
                }
            }
        })
    };
    tokio::pin!(receiver);
    let mut channel = GATE;
    let status = loop {
        tokio::select! {
            status = child.wait() => break status?,
            // The keeper is gone. The machine ends with this process.
            _ = &mut receiver => return Err(Error::absent("agent keeper")),
            accepted = listener.accept(), if link.open_channels() <= MAX_CONNECTIONS => {
                let Ok((connection, _)) = accepted else { continue };
                channel = channel.checked_add(1).ok_or_else(|| Error::absent("machine channel"))?;
                let attached = link.attach(channel);
                link.send(Frame::new(Kind::Open, channel, Vec::new())).await?;
                let link = link.clone();
                tokio::spawn(async move { link.carry(attached, connection).await });
            }
        }
    };
    unread.set_nonblocking(true)?;
    let left =
        !delivered.load(Ordering::Acquire) || unread.read(&mut [0]).is_ok_and(|length| length > 0);
    // The last hold on the program's end: its output ends here.
    drop(unread);
    let _ = tokio::time::timeout(LAST_OUTPUT, &mut carrying).await;
    Ok(Ended {
        code: status.code(),
        unread: left,
    })
}

/// `rtkd sandbox guest-program`: this process becomes the program. The machine keeps it from the
/// host; the filter also keeps it from sockets that lead to the host beside the network (vsock).
pub(super) fn program() -> Result<i32> {
    let request: SandboxRequest = std::env::var("RTK_GUEST_REQUEST")
        .ok()
        .and_then(|plan| serde_json::from_str(&plan).ok())
        .ok_or_else(|| Error::malformed("sandbox plan"))?;
    system::filter()?;
    let environment = confined::take_bootstrap(&request)?;
    let program = found(&request.executable, environment.get("PATH"))?;
    let directory = match request.workspace {
        Some(_) => WORKSPACE,
        None => "/tmp",
    };
    confined::become_program(&program, &request.args, &environment, directory)
}

/// The program in this image: a path, or a name on the `PATH` it will have.
fn found(program: &Path, path: Option<&String>) -> Result<PathBuf> {
    if program.is_absolute() {
        return Ok(program.to_owned());
    }
    path.into_iter()
        .flat_map(std::env::split_paths)
        .map(|directory| directory.join(program))
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| Error::absent("agent program in the image"))
}
