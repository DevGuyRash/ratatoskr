# Linux sandbox (X2 / SC separation) — verified technical note

Scope: the `rtkd sandbox` re-exec helper (spec 14 §17.5 table rows Linux-system / Linux-user; §12.6 X2; §7.11 SC-2/SC-3) and `SO_PEERCRED`/`getpeereid` for `rtk-ipc`. Every API claim below was compiled on the pinned toolchain (rustc 1.98.1, edition 2024) and run. Probe crate: `scratchpad/probes/linux-sandbox/` (`src/main.rs` is the full sandbox launch; `src/bin/mt.rs` the multithread check). Nothing in the repo was modified.

## This machine (checked empirically, not just sysctl)

- Kernel `6.18.54-2-lts`, Arch Linux, x86_64. LSMs active: `capability,landlock,lockdown,yama,bpf`.
- Unprivileged user namespaces: **allowed**. `kernel.unprivileged_userns_clone = 1`; `user.max_user_namespaces = 255944`; `kernel/apparmor_restrict_unprivileged_userns` does **not exist** (no AppArmor userns clamp — that is a Debian/Ubuntu knob, absent on Arch). The probe ran as uid 1000 with no privileges and created **user+mount+PID+net** namespaces in one `unshare(2)`.
- Landlock: `CONFIG_SECURITY_LANDLOCK=y`, enabled at boot; `restrict_self()` returned `RulesetStatus::FullyEnforced`.
- Seccomp: `CONFIG_SECCOMP_FILTER=y`; filter installed and enforced.
- `yama/ptrace_scope = 0` (irrelevant once seccomp denies `ptrace`).
- Runtime capability check (do NOT trust the sysctl): attempt `unshare(CLONE_NEWUSER)` and map `EPERM`/`EINVAL` → report **`capability-absent`** for X2 (spec T-D7/T-D4). The sysctl can read 1 while AppArmor/seccomp still blocks it, so the real signal is the syscall result.

## Crate versions, features, licenses

| Crate | Version (locked) | Features needed | License |
|---|---|---|---|
| `nix` | **0.30.1** when this was read; the workspace uses 0.31.3 since 2026-12-31, and its changelog names no change to the calls below | `user, sched, socket, process, signal, fs, mount, hostname` (+ `ptrace`, `uio` only if you call them) | MIT |
| `landlock` | **0.4.7** | default | `MIT OR Apache-2.0`, MSRV 1.71 |
| `seccompiler` | **0.5.0** | default (no `json` unless you load filters from JSON) | `Apache-2.0 OR BSD-3-Clause` |
| `libc` | 0.2.x | — (needed directly for `ioctl`/`SIOC*` to bring `lo` up; nix has no safe wrapper for interface flags) | `MIT OR Apache-2.0` |

Workspace `[workspace.dependencies]` already pins exactly these (`landlock = "0.4"`, `seccompiler = "0.5"`, `nix = { version = "0.30", features = ["user","sched","socket","process","signal","fs","mount","hostname"] }`). Note `rtk-ipc`/sandbox code lives under `#![forbid(unsafe_code)]`; the one `libc::ioctl` call for `lo` must be isolated (its own module with a local `#[allow(unsafe_code)]`, or shell out to a netlink helper) — `forbid` cannot be locally overridden, only `deny` can, so the unsafe must sit in a crate/module that does not set `forbid`.

## The recipe (exact call sequence, verified in order)

Must run **single-threaded, before tokio starts** — proven: `unshare(CLONE_NEWUSER)` from a multithreaded process returns **`EINVAL`** (probe `mt.rs`). This is the whole reason for the `rtkd sandbox` re-exec entry: the real daemon is multithreaded, so it `exec`s a fresh `rtkd sandbox` process that does all of the below in `main()` before any runtime.

```rust
// 0. capture creds BEFORE unshare
let (uid, gid) = (getuid(), getgid());

// 1. one unshare for all four namespaces
unshare(CloneFlags::CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET)?;

// 2. uid/gid map -> root inside. setgroups=deny MUST precede gid_map when unprivileged.
write("/proc/self/setgroups", "deny")?;
write("/proc/self/uid_map", format!("0 {} 1\n", uid))?;
write("/proc/self/gid_map", format!("0 {} 1\n", gid))?;

// 3. fork: child is PID 1 of the new PID namespace (NEWPID affects children, not the caller)
match unsafe { fork() }? {
    ForkResult::Parent{child} => { waitpid(child, None)?; /* supervise */ }
    ForkResult::Child => {
        // 4. private mounts, then a fresh /proc that reflects THIS pid ns
        mount(None, "/", None, MS_REC|MS_PRIVATE, None)?;
        mount(Some("proc"), "/proc", Some("proc"), MS_NOSUID|MS_NODEV|MS_NOEXEC, None)?;
        // 5. net ns: bring lo up (ioctl SIOCSIFFLAGS); add NO default route / NO veth.
        bring_lo_up()?;
        // 6. landlock: read-only tree, no custodian socket/keys in the rule set
        Ruleset::default()
            .handle_access(AccessFs::from_all(abi))?
            .create()?
            .add_rule(PathBeneath::new(PathFd::new("/usr")?, AccessFs::from_read(abi)))?   // etc.
            .restrict_self()?;              // -> assert status.ruleset == FullyEnforced
        // 7. seccomp LAST (after landlock, which needs the landlock syscall)
        apply_filter(&filter)?;            // seccompiler installs PR_SET_NO_NEW_PRIVS for you
        // 8. exec agent
        execv("/bin/sh", &["/bin/sh","-c", cmd])?;
    }
}
```

Verified probe output (`/bin/sh -c "id; ls /proc | head; cat /etc/hostname"`):
`id` -> `uid=0(root) gid=0(root)`; `/proc` lists only in-namespace PIDs (`1`, plus the `ls`/`head` children); landlock status `FullyEnforced`; a write to `/tmp` -> `permission denied`; `PTRACE_TRACEME` -> `EPERM`; `process_vm_readv` -> `EPERM`; child exited 0.

### Landlock specifics (0.4.7)
- Builder: `Ruleset::default().handle_access(AccessFs::from_all(abi))?.create()?.add_rule(..)?.restrict_self()? -> RestrictionStatus`. Add many paths with `add_rules(path_beneath_rules(&[...], AccessFs::from_read(abi)))`. `path_beneath_rules` **silently skips paths that don't exist** — if a path must be present, build the `PathBeneath`/`PathFd` directly so a missing path errors.
- `ABI` is an explicit enum `V1..V9` (V9 = Linux 7.1). **Do not** pick the ABI from the running kernel yourself; set the newest ABI you code against plus `set_compatibility(CompatLevel::BestEffort)` (the default) so it degrades on older kernels, then **check `status.ruleset`**: treat anything other than `FullyEnforced` as "do not claim X2 here" (report the weaker class honestly, per §17.5 rule 15/16). Probe used `ABI::V5` and got `FullyEnforced` on 6.18.
- `restrict_self()` sets `PR_SET_NO_NEW_PRIVS` itself. Landlock applies to the **calling thread**; since the helper is single-threaded this is the whole process. (`set_no_new_privs(false)` exists but don't.)
- Landlock does **not** govern `mount` (arbitrary mounts are always denied under Landlock, a kernel limitation) — that is why namespace+mount isolation is separate from Landlock, not replaceable by it.

### seccompiler specifics (0.5.0)
- `SeccompFilter::new(rules: BTreeMap<i64, Vec<SeccompRule>>, mismatch_action, match_action, target_arch)?` then `let bpf: BpfProgram = filter.try_into()?;` then `seccompiler::apply_filter(&bpf)?`.
- Use a **denylist**: `mismatch_action = SeccompAction::Allow`, `match_action =` the denial, rules = empty `vec![]` per denied syscall (empty rule = match regardless of args):
  `[(SYS_ptrace, vec![]), (SYS_process_vm_readv, vec![]), (SYS_process_vm_writev, vec![])]`.
- Denial action choice: `Errno(EPERM)` (observable, process survives — used in the probe) or `KillProcess` (spec T-D5 only needs "the attempt fails"; `KillProcess` is the stricter reading). Either satisfies §17.5. `mismatch_action` and `match_action` must differ or `new()` errors (`IdenticalActions`).
- `target_arch`: `std::env::consts::ARCH.try_into().unwrap()` -> `TargetArch`. The compiled filter embeds an **arch check that `SECCOMP_RET_KILL_PROCESS` on arch mismatch**, which on x86_64 kills the x32 ABI path — good (closes the x32 syscall-number bypass; this kernel has `CONFIG_X86_X32_ABI=y`). Supported arches: x86_64, aarch64, riscv64 only.
- `apply_filter` sets `NO_NEW_PRIVS`. Apply seccomp **after** Landlock; a `TSYNC` all-threads variant (`apply_filter_all_threads`) exists but is unneeded single-threaded.

### Networking (the "only route is a Unix-socket proxy")
`CLONE_NEWNET` gives an empty net ns with `lo` down and no other interface. Bring `lo` up (probe does `ioctl(SIOCGIFFLAGS/SIOCSIFFLAGS)` via `libc`; alternatively an `AF_NETLINK`/`RTM_NEWLINK` message — `nix` exposes `NetlinkAddr` but no high-level rtnetlink, so raw netlink or a tiny helper). Add **no veth and no default route**, so the agent has no IP egress at all. The custodian's proxy reaches the agent by **passing an already-connected Unix-socket fd across the `exec`** (clear `FD_CLOEXEC` on just that fd); an open fd is unaffected by Landlock/seccomp/netns, so the proxy socket keeps working while everything else is blocked. That socket is the gate (§7.11/§12.6).

## Peer credentials for rtk-ipc

- **`std::os::unix::net::UnixStream::peer_cred` is UNSTABLE on 1.98.1** — confirmed: `error[E0658] use of unstable library feature 'peer_credentials_unix_socket'` (tracking #42839). Do not use it on stable.
- **Linux — use `nix`** (`SO_PEERCRED`), verified:
  ```rust
  use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};   // needs feature "socket"
  let cred = getsockopt(&stream, PeerCredentials)?;   // UnixCredentials: .pid() .uid() .gid()
  ```
  Probe printed `pid=… uid=1000 gid=984`. `PeerCredentials` is `#[cfg(linux_android)]`. (`PeerPidfd` for `SO_PEERPIDFD` also exists, Linux-only, if you want a race-free pidfd.)
- **macOS — `nix::unistd::getpeereid(fd) -> (Uid, Gid)`** is `#[cfg(bsd)]`, so it is available on Apple targets; it returns **uid+gid only, no pid**. For the peer pid on macOS use `getsockopt(&s, sockopt::LocalPeerPid)` (`#[cfg(apple_targets)]`, `LOCAL_PEERPID`). `LocalPeerCred` on Apple yields `XuCred` (uid). Gate these with `#[cfg]`, since the sockopt/type names differ per OS.

## PRD requirements the crates cannot meet (honest fallbacks)

- **No single crate does the whole launch.** `nix` gives the syscalls, `landlock`/`seccompiler` the two LSMs; the orchestration (map writing, fork-as-PID1, /proc, fd passing, proxy) is yours. No pitfall, just scope.
- **x2 only where the kernel allows it.** On a host with `unprivileged_userns_clone=0`, an AppArmor userns restriction (Debian/Ubuntu `apparmor_restrict_unprivileged_userns=1`), or a seccomp policy blocking `unshare`, the `unshare` fails → you MUST report `capability-absent` for X2 (and SC-3 for a same-user unconfined agent), never a weaker mechanism under the X2 name (§17.5 rules 15–16, T-D7). This machine allows it.
- **`forbid(unsafe_code)` vs `fork`/`ioctl`.** `nix::unistd::fork` is `unsafe` and the `lo`-up `ioctl` is `unsafe`; the workspace lint is `unsafe_code = "forbid"`. `forbid` cannot be lifted by a local `#[allow]`. The sandbox crate (likely `rtkd-core`'s launcher, or a dedicated `rtk-platform`/sandbox crate) must therefore carry its **own `[lints]` table** permitting unsafe, exactly as `rtk-ffi` already does (ARCHITECTURE §8). Flag this to the owner — it is an architectural exception the current one-crate-exempt rule (`rtk-ffi`) does not yet cover.
- **Landlock best-effort is not all-or-nothing by default.** If you need a hard guarantee, check `status.ruleset == FullyEnforced` and refuse to label X2 otherwise; do not assume `restrict_self()` succeeding means full enforcement.
- **UTS namespace not included** in the §17.5 recipe (hostname stays the host's, as the probe showed). The `nix` `hostname` feature + `CLONE_NEWUTS` + `sethostname` are available if you later want to hide the hostname; not required by the spec.
