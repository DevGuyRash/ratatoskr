# Confinement of the platform's own services

PRD §17.5 names a mechanism for each system. This note says which one is written, and from what documentation.

## Windows

Every installed service has the service SID type `Restricted` (`rtkd-core/src/service/windows_install.rs`). Source: [SERVICE_SID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info), read on 30 December 2026.

- The token becomes write-restricted. Its restricted list holds the service SID, the logon SID of the service, `S-1-1-0` (everyone) and `S-1-5-33`. A write needs one of these as well as the ordinary permission.
- Inference, not shown: the account of a service is `NT SERVICE\<name>`, whose SID is the service SID, so the directories and pipes that name the account stay writable.
- All services of one process have to be restricted. Each of ours has its own process.
- Microsoft says that a change takes effect at the next start of the system. An upgraded installation therefore needs a restart before it can count on the restriction.

Written, not run on Windows. AppContainer isn't used: starting a process in one needs a call that takes `unsafe` code.

## macOS

App Sandbox isn't applied. It comes with entitlements in the signature of a program, so it needs the signing certificate. The entitlement would also hold for `rtkd` in a user install, which works in directories the person chooses, so the services need a program signed separately.

## FreeBSD

Written on 30 December 2026. **None of these lines has ever been compiled for FreeBSD or run on it.** The jail is in `agent-machines.md`.

### Users and services

`rtkd-core/src/service/freebsd.rs` and `rcd.rs` install what `macos.rs` and `launchd.rs` do on a Mac, and `plain.rs` holds what the two have in common. Each service and each custodian has an account of its own that nobody can log in as. rc.d starts `daemon(8)`, which runs the program under that account, writes its output to a file under `/var/log/ratatoskr` and starts it again however it ends. Only the launcher of the jails stays root.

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

Each request has its own connection, handed over on one channel, so none waits for another. Descriptors come back over the same connection. If either process ends, so does the other, and `daemon(8)` starts the custodian again. The custodian's one file that changes while it serves is reached from its open directory (`custody/room.rs`).

SQLite works there because everything it uses is open: one connection in WAL mode, whose three files stay open, and temporary tables in memory. It cannot remove the WAL file when it closes; the next start takes it up.

**The guest in the jail** enters once the program has started (`sandbox/guest.rs`). It only carries bytes from then on. The program itself is the operator's and stays outside capability mode; the jail confines it.

**Not in capability mode yet:** the endpoint, the gateway and the bridges. **Never in it:** the launcher, the starter and the second process above, whose work is to start programs or to use names.

What the mode allows is marked `CAPENABLED` in `sys/kern/syscalls.master` of `releng/15.0`: among others `accept4`, `sendmsg`, `recvmsg`, `socketpair`, `kevent`, `wait4`, `getsockopt`, `fcntl`, `flock`, `mmap`, `fsync`, and `openat`, `renameat` and `unlinkat`. `open`, `bind`, `connect`, `access`, `stat` and `unlink` are not. `kill` reaches only the process itself (`kern_sig.c`), so the guest cannot end its program; the launcher removes the jail with everything in it. A kernel without `options CAPABILITY_MODE` answers `ENOSYS` (`cap_enter.2`), and the custodian then does not start. That SQLite never opens a file by name after the first use of its store is inferred from how its WAL mode works.
