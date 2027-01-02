# Confinement of the platform's own services

PRD §17.5 names a mechanism for each system, in the rows of installations an administrator makes. It limits what one of our own services can do once it was taken over. It is never counted as the confinement of an agent (X2), and a user install has none of it. `rtk --service endpoint daemon status` says for the endpoint and its custodian what each process saw of its own confinement, and `rtk gateway` says it for the gateway. @@STATE@@

**What a custodian still takes on its service's word.** An installed service that runs its own broker tells the custodian that broker's key. The first key stays, a later one needs the broker's signed change, and an administrator's `--broker` always wins. The custodian takes no secret without the key of its space's server, and refuses another server for a space it already holds a secret of. But which server a space is at, the service says. Once taken over, it can name its own broker for a new secret of a space the custodian holds nothing of yet, and then hide that secret's revocation. Secrets that came in before are safe from that. [What closes it](../FOLLOWUPS.md) is the server's key inside the secret's envelope.

## Windows

Each service and each custodian gets an AppContainer of its own, and its token is write-restricted. No certificate is needed.

- **Who starts what.** The program the service manager starts does no work. It makes the container, named like the service, starts itself in it with the same arguments, and passes on readiness and stopping. Both are in a job that ends the inner process with the outer one. If Windows refuses the container, the service does not start and `service.log` says why. `win-custody` has these calls in a safe interface ([why this one](../DEPENDENCIES.md#win-custody)).
- **Network.** A custodian gets `internetClient` and `privateNetworkClientServer`. The endpoint, the bridges and the gateway also get `internetClientServer`, since others may call them. The process that starts them compares the token with this list, and the status shows what the running process holds.
- **This computer's own addresses.** Windows lets no container reach `127.0.0.1` or be reached there, except by an exemption that Microsoft describes [for development only](https://learn.microsoft.com/en-us/windows/apps/develop/communication/interprocess-communication). We don't set it. The outer process listens and connects in place of the inner one, for TCP, and hands each connection over by a pipe (`rtk-ipc/src/door.rs`). It opens no other address. UDP to this computer, and connections from a chosen source address to it, don't go through: the status says so.
- **Files and pipes.** An access needs the account and the container both. Our lists name the account, and beside it `S-1-15-2-1`, which stands for all containers. Since each account runs one container, that lets in nobody else. Pipes name the exact container, because the operator's account also runs containers of other programs.
- **Whether the operator administers the computer** is a question about the members of a group, and Windows does not answer it in a container. The process outside asks and answers over the same pipe (`rtk_ipc::door::administers`). A service asks before every statement of its class, because somebody can become an administrator after the installation. Without an answer there is no class.

- **The `NUL` device** is closed to a container: starting a child process with a discarded output failed with "Access is denied". The process outside opens it, and a service passes that handle on to its own children (`private_fs::nowhere`). So don't write `Stdio::null()` in what a Windows service runs.
- **Files you name yourself,** such as a TLS key, have to be readable for the account and for `ALL APPLICATION PACKAGES`: `icacls FILE /grant "*S-1-15-2-1:R"`.
- **The restricted token** comes from the service SID type `Restricted` ([SERVICE_SID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info)). A write then also needs an entry for the service, its logon, everyone or `S-1-5-33`. Microsoft says a change takes effect at the next start of the system, so an installation that was upgraded needs a restart. No process can observe this part, and the status says it is configured, not measured.
- **Outside the container** stays the service `rtk-launcher`, which starts the virtual machines: `wslc` acts by the ordinary token.

## macOS

macOS puts a program into the App Sandbox by entitlements in its signature. So this needs the Developer ID certificate, and a build without it installs its services unconfined, as before, and the status begins with "Not confined".

- **Who starts what.** launchd starts a small signed program as root, one for each account (`packaging/macos/start.rs`). Its signature names what that account may reach. It gives root up for good, changes to the account and becomes the installed `rtkd`, and the sandbox stays. Apple's engineers say that a child process [inherits the sandbox](https://developer.apple.com/forums/thread/678819) whatever its program is signed with, and a child, too, becomes that program only after it has the sandbox. So `rtkd` itself stays the program it is in a user install, for the operator and as the sandbox launcher, all of which run outside.
- **Why launchd doesn't change the account.** With `UserName` in the definition of a sandboxed program, macOS ends it with code 1 before `main`. It writes nothing, and only the system's log has the reason: `(libsystem_secinit.dylib) Incoming message euid:471 does not match secinitd uid:0`, then `Home directory … does not exist or is otherwise temporarily unavailable`. The helper that sets up the sandbox of a daemon runs as root and serves nobody else. We saw this on macOS 15 with six variants: with and without the hardened runtime, with our starter and without, and with three places for the home directory. Developers report the same on Apple's forum ([856568](https://developer.apple.com/forums/thread/856568), [847977](https://developer.apple.com/forums/thread/847977)). So don't put `UserName` back.
- **What the starter does as root.** It takes its account from its own file name, and everything else from the definition, which root alone can change. It gives up the other groups, then the group, then the user, and stops with a reason in the service's log if a step fails or if it could become root again. Before launchd hears of a starter, the installer checks that root alone can change it and every directory above it. An installation without starters keeps `UserName`.
- **What is signed.** `packaging/macos/sign-services.sh` makes the 22 starters. They are built into `rtkd`, so the release signers' digest covers them. The installer asks `codesign` whether macOS accepts each, before launchd hears of it.
- **What each may reach:** the network, the installed files and `/etc/ratatoskr` for reading, its own directories and log for writing, the socket of the sandbox launcher, and for a service the sockets of its custodian, which makes one for each session under a name of its own (`Service::sandbox_starters`). The exceptions for files don't cover sockets: macOS refused to open one in a directory the service may write to (`deny(1) network-bind`). So the signature also has a rule for the sockets (`temporary-exception.sbpl`). A file you name yourself, such as a TLS key, has to be below `/etc/ratatoskr` or in the service's own directory.
- **Inherited handles.** The sandbox also refuses to open `/dev/stdin` by its name. A process that waits for the end of its parent's pipe reads the handle it has.
- **What is observed.** No program can ask macOS for its [effective sandbox](https://developer.apple.com/forums/thread/858464). The service tries to write to `/private/tmp`, where everybody may, and counts "not permitted" as the answer of the sandbox. Where the installation has starters and the write succeeds, the service does not start.
- **Containers.** macOS gives each signed program a directory for its temporary files in the home directory of the account it starts under, here root's (`/var/root/Library/Containers/org.ratatoskr.*`). The service can't use it, so the starter names the service's own directories instead. What macOS keeps of it after a removal is empty.
- **Upgrades.** The starters belong to the service's files in the receipt. A release with them, one without, and going back from either to the other each put the matching definition and program in place.
- **The gateway** comes with the installer (`--gateway-executable`). macOS refuses a sandboxed process the start of a program it wrote itself, so `rtk gateway install` through a confined endpoint leads nowhere. That is an inference from how macOS marks such files, not shown.

**Against it stands:** an Apple engineer writes that the App Sandbox is for apps, that it may be made to work for daemons, and that this is ["not a well-trodden path"](https://developer.apple.com/forums/thread/118718). No document of Apple's describes a sandboxed daemon that changes its account itself, so a later macOS could refuse it. Run the proof below on each new macOS before a release carries starters: if macOS refuses them, an upgrade goes back by itself, and a first installation fails.

`-` in place of a certificate signs for one Mac alone. The workflow's `macos` proof uses that and runs twice, without starters and with them, so the sandbox can be tried on a Mac of GitHub's before there is a certificate.

## FreeBSD

Written on 30 December 2026 and 1 January 2027. **None of it has ever run on FreeBSD.** The compiler accepts it for `x86_64-unknown-freebsd`, checked on Linux against a standard library built from the compiler's own sources; no program was linked. The agents' jail is in `agent-machines.md`.

| Process | Account | What confines it |
|---|---|---|
| Custodian | its own | Capability mode, entered before it serves anybody |
| The process beside it, `rtkd custodian --outside` | the custodian's | Its account alone. It uses names for the custodian, by a fixed list, and holds no key |
| Endpoint, each bridge, the gateway and what it starts | its own | A jail of its own, **not** capability mode |
| The process that keeps such a jail, `rtkd sandbox-launcher --service` | root | Nothing. It takes no input from anybody |
| Launcher of the agents' jails | root | Nothing. It serves the accounts of this installation alone |
| Starter of the operator's agents | the operator's | Nothing. It starts the operator's own programs |
| Guest in an agent's jail | the agent's | The jail, and capability mode once the program runs |
| An agent's program | the agent's | The jail without a network |

### Users and services

`rtkd-core/src/service/freebsd.rs` and `rcd.rs` install what `macos.rs` and `launchd.rs` do on a Mac, and `plain.rs` holds what the two have in common. Each service and each custodian has an account of its own that nobody can log in as. rc.d starts `daemon(8)`, which runs the program, writes its output to a file under `/var/log/ratatoskr` and starts it again however it ends. A custodian's has its account from the start. What makes jails is root: the launcher, and the process that keeps a service's jail.

Read in the sources of FreeBSD 15.0 (`releng/15.0`):

| What | Where | What follows |
|---|---|---|
| `daemon -c -f -R SECONDS -P FILE -o FILE -u USER` opens its log and pid file as root and becomes the user in the child. It passes `SIGTERM` on and does not start the program again after it. | `usr.sbin/daemon/daemon.8`, `daemon.c` | A service cannot replace its own log or pid file. Stopping one is `service NAME onestop`. |
| `-u` takes the umask from the login class, so `${name}_umask` has no effect. | `daemon.c`: `setusercontext` with `LOGIN_SETALL` | The state directories are 0700, whatever the umask. |
| `${name}_env` is given to the command. | `libexec/rc/rc.subr` | It names the directory with the seeds. |
| `cleanvar` empties `/var/run` at every start. | `libexec/rc/rc.d/cleanvar` | The sockets are under `/var/lib/rtk-run`, as on macOS. |
| `pw useradd -n -c -d -s -w no` makes a group of the same name. | `usr.sbin/pw/pw.8` | No number is chosen here. |
| `ls -l` marks an access control list with `+`. | `bin/ls/ls.1` | A list on an installed path takes SC-2 away until it is gone. |

The installed scripts are on by themselves. `NAME_enable="NO"` in `rc.conf` turns one off.

Two things still open the keys to a program of the operator's account, and the installer says so: membership in the group `operator`, which reads the disks, and a `sudo` or `doas` that asks for no password.

### Capsicum

In capability mode the kernel refuses every global name: paths, addresses and other processes. `capsicum::enter()` puts a process there, and `capsicum::sandboxed()` asks the kernel whether it is.

**The custodian** opens its store, its keys and its two sockets, and enters before it serves anybody (`custody/service.rs`). It reports SC-2 only while the kernel says that it is in capability mode. What it needs by name afterwards comes from a second process of the same program and account, `rtkd custodian --outside` (`outside.rs`), which holds no key and answers a fixed list:

- resolve a name, and open a TCP connection to an address that the custodian checked;
- open a connection to the launcher, or to a server of the PostgreSQL store in the custodian's own network file;
- make a session's directory with its sockets, and an empty file for the creator's token, which the custodian writes itself;
- check the installation, read four files that the administrator configured, and make the next file of the log.

Each request has its own connection, handed over on one channel, so none waits for another. Descriptors come back over the same connection. If either process ends, so does the other, and `daemon(8)` starts the custodian again. The files that change while it serves, its sealed key with the state counter and the marks of a restore and a new administrator, are reached from their open directory (`rtk_crypto::private_fs::Directory`).

SQLite works there because everything it uses is open: one connection in WAL mode, whose three files stay open, and temporary tables in memory. It cannot remove the WAL file when it closes; the next start takes it up.

**The guest in the jail** enters once the program has started (`sandbox/guest.rs`). It only carries bytes from then on. The program itself is the operator's and stays outside capability mode; the jail confines it.

**Never in it:** the launcher, the starter and the second process above, whose work is to start programs or to use names, and the services below.

### The jail of a service

The endpoint, the bridges and the gateway cannot do their work in capability mode. Two calls forbid it:

- **`open(2)`, made by SQLite.** They make databases while they serve: one for each agent that is enrolled, each space of the embedded server, each attachment of a bridge and each session of the gateway. SQLite opens the database, its log and its shared memory by path, and has no way to take a descriptor instead. A file layer of our own would need `unsafe` code, which only `rtk-ffi` may hold. The custodian escapes this because it has one store, open before it enters.
- **`execve(2)`.** They start programs by path: the process of a call's media, the gateway's released program, an agent's keeper.

So each runs in a jail of its own, the strictest thing that leaves it both (`service/enclosure.rs` says what is in it, `sandbox/jail.rs` makes it). rc.d starts `rtkd sandbox-launcher --service NAME` as root, which makes the jail and runs the service in it under the service's account.

- **What it sees:** the system's programs and `/etc`, read-only; its state; the directory of the installation's sockets; the directory of its custodian, which its account cannot enter and whose owner it checks; and, for the endpoint, the workspaces in `agents-endpoint.toml`, read-only. No home directory, log, other service's state or other part of the disk is there. A file you name yourself, such as a TLS key, has to be below `/etc`, `/usr/local` or the service's state.
- **What it cannot do:** use raw sockets, read another process's memory, make another jail, change file flags or the computer's name, or use System V memory.
- **What the jail leaves open:** the network, which is the computer's own. A service can connect to any address, `127.0.0.1` included. That is the difference to capability mode that matters most.
- **What is observed.** A service starts only when the kernel says that it is in a jail (`security.jail.jailed`) and root's mark `/.ratatoskr-service` lies in its root. The status then says "a jail of its own, not capability mode". It never counts toward SC-2, which the custodian's own confinement earns.
- **The end.** When the service or its keeper ends, the jail goes with everything in it. A keeper that was killed leaves it; the next start, a stop by the installer and a removal take it back.

Read in `releng/15.0`: `jexec.c` attaches, becomes the user and then replaces itself with the program, so the signal to stop reaches the service, and it keeps the environment unless it is given `-l`. `null_vfsops.c` refuses with `EDEADLK` to mount a directory upon its own view in an earlier mount, so the sockets' directory is one mount that can be written to, where each subdirectory belongs to one account. `null_vnops.c` has no operation of its own for Unix sockets, from which follows, not shown, that they work through the mount. `jail -R` removes a jail without reading `jail.conf` (`jail.8`).

Rejected: FreeBSD 15's service jails (`NAME_svcj` in `rc.conf`) keep the whole disk in view.

What the mode allows is marked `CAPENABLED` in `sys/kern/syscalls.master` of `releng/15.0`: among others `accept4`, `sendmsg`, `recvmsg`, `socketpair`, `kevent`, `wait4`, `getsockopt`, `fcntl`, `flock`, `mmap`, `fsync`, and `openat`, `renameat` and `unlinkat`. `open`, `bind`, `connect`, `access`, `stat` and `unlink` are not. `kill` reaches only the process itself (`kern_sig.c`), so the guest cannot end its program; the launcher removes the jail with everything in it. A kernel without `options CAPABILITY_MODE` answers `ENOSYS` (`cap_enter.2`), and the custodian then does not start. That SQLite never opens a file by name after the first use of its store is inferred from how its WAL mode works.
