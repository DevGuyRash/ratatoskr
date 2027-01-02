# rtkd-core

The `rtkd` executable uses this crate to supervise process roles, classify platform guarantees, serve the local API and connect requests to endpoint operations (PRD §§5.1, 7.11, 12, 17.5 and 20.1). See [operation dispatch](src/ops/README.md) for the caller and response contracts.

`platform::PLATFORM_TABLE` is the only class construction table. `platform::probe_host(&SandboxLauncher)` runs isolated syscall probes and the complete construction, observes container markers, cgroups, the root filesystem and PID 1, and checks writable cgroup delegation files without changing them. Overlay/VirtioFS roots and a PID 1 other than init/systemd conservatively select the container row; deployments with other container layouts must declare `InstallType::Container`. A probe result describes support; it never labels an ordinary same-user process X2. `classify(&HostProbe, ClassContext)` accepts a private receipt borrowed from a live `SandboxChild` to report X2/D1, and SC-2 for the Linux user-install construction. Linux system SC-2 additionally needs `ServiceSeparation::observe` over an authenticated IPC stream and the dedicated `rtk-custodian` account's private key-store directory; `custody::ServicePeer` adds the installation, conformance and KT checks below. Generated service units alone do not earn a class. Containers override the local-install row; the [container section](#containers) says what separate containers earn. macOS, Windows and FreeBSD local constructions return `capability-absent`. Remote use-API custody and separate-device controller placement are explicitly declared deployment inputs, never attestation. Every class has basis `declared`; no vendor-root attestation implementation exists.

`SandboxLauncher::launch(request, connected_gate)` re-executes the caller-selected signed daemon binary. That binary must call `sandbox::reexec_entry()` as its first statement in synchronous `main`, and exit on `Some(code)` before constructing Tokio. The first stage captures the outer UID/GID, unshares user/mount/PID/network namespaces plus an IPC namespace (so System V and POSIX message queues cannot reach host peers), writes the maps, and starts a second re-exec as PID 1. PID 1 makes mounts private, brings up loopback through the documented `/usr/bin/ip` helper, builds a tmpfs root exposing read-only system runtime files and `/program`, mounts a PID-scoped `/proc`, pivots away from and detaches the host root, installs Landlock ABI V5 with a checked `FullyEnforced` result, then installs seccomp. Seccomp denies process inspection, namespace escape, host-reaching socket families, descriptor import, keyrings, io_uring and related bypasses; clone namespace flags and x32 aliases are covered. IPv4/IPv6 loopback remains usable inside the empty network namespace for Part B’s tool proxy; no veth or external route exists. Only the connected gate survives into the target as fd 0/1/2 (`RTK_GATE_FD=0`). No host key directory or custodian socket is mounted. The optional operator-approved workspace is the sole persistent writable tree. It must contain no daemon keys, identity state or sockets, including on mounted volumes. PID 1 binds the runtime and workspace trees recursively. Before detaching the old root, it skips mounts directly covered at the same mount point and pins each remaining nested mount by descriptor and mount ID. It refuses another host mount of the same device with an equal, ancestor or descendant root. Disjoint subvolumes can share a device. Nested runtime mounts become read-only and nested workspace mounts retain their write restrictions. `/tmp` belongs to the disposable tmpfs root. The gate, workspace contents and executable are trusted launcher inputs. Safe wrappers are `nix`, `rustix`, `landlock`, `seccompiler` and `std::process::Command`; no first-party unsafe fork, pre-exec hook or ioctl is used.

The launcher reports success over a separate setup channel only after all layers apply, and disconnects that channel before executing untrusted code. Any unavailable layer returns `capability-absent`; setup deadlines return `timed-out (state unknown)` and lost setup replies return `failed`. A namespace keeper watches the supervisor process, so a launch remains alive after its calling thread exits. It owns PID 1, which has a parent-death SIGKILL tied to the keeper; destroying PID 1 destroys its namespace's remaining processes. `SandboxChild` owns and reaps the keeper and removes the temporary mountpoint. This Linux namespace construction supplies X2, not T-CELL: `forms::require_veiled_launch_support` always returns `capability-absent`, and veiled programs run only in the custodian's KVM cells (built with the `cell-hypervisor` feature, with `rtk-cell-init` installed beside `rtkd` and each program provisioned under `custodian/veiled/<sha256>/program`), mounted as `rtk run --secret NAME=<handle>@veiled`. `PassThroughPlan` contains a typed handle, exact HTTPS origin and fresh per-run placeholder, plus the mandatory MRA-4 reveal-equivalent label. It is a launch plan, not policy or ceremony authorization; the custodian owns D4/F2/high-value checks, passport validation, pinning, journal-before-effect, substitution and scrubbing.

`Supervisor::start` runs one task per configured child, with a bounded eight-request channel and one state watch channel. `run` stays in the endpoint/supervisor process; it is rejected as a recursive child role. Linux role entries close inherited non-stdio descriptors, suppress core dumps and bind their lifetime to the parent before starting Tokio. Each child incarnation receives new random token material through its private stdin pipe; token material is never in argv, environment, config or a file. The supervisor's rtk-ipc connections to each child check UID, token and exact kernel PID. One carries control requests and another observes peer loss. Four independent streams carry secret uses, ordered by destination for platform posts and by handle otherwise. The injected body calls `RoleContext::ready` only after its own initialization and required-peer authentication. Unmediated paths are named explicitly in each unconfined class report. Required peers fail with `target-unavailable` during startup, disconnection, backoff and restart exhaustion. A lost reply for an admitted request is `outcome-unknown`; the supervisor never resends a request on restart. Restarts use capped exponential backoff, including clean exits of long-lived roles. The optional user custodian keeps retrying so messaging can continue during an outage. Other roles have a finite consecutive-failure budget. Running for at least `max_backoff` resets the budget; incarnation numbers continue increasing. `RestartPolicy` exposes validated startup and call deadlines. A timeout answers only that caller. The same exchange drains the late reply before the stream can be reused. The monitor checks responsiveness independently and restarts a child that stops answering heartbeats. Startup remains cancellable even with a long deadline. Shutdown cancels all roles and kills/reaps their process groups; cleanup failures reach the supervisor owner. Binaries implement their bodies via `read_child_bootstrap` and `run_child(bootstrap, body)`. `RoleContext` supplies the authenticated application stream, its private token registry, readiness signal and cancellation token; the registry is revoked on supervisor loss or role-body completion. High-risk extension bodies must also use rtk-wasm's `IsolatedProcess::from_authenticated_supervisor` before receiving extension work; the generic supervisor does not label an unconfined ext-host X2. `extension::ext_host` is that body; `extension::Extensions` runs one such process per (space, namespace) for the endpoint and `extension::LivePolicy` loads the metadata policy of `rtkd broker` and processes staged replacements, both from operator provisions (`extensions.rce`, `metadata-extension.rce`); see `rtk-wasm`'s README. An extension's network effect is decided in this order: the request and the grant that confers exactly that origin, the member's declared destination, then the network policy (which is the first step that resolves a name); it is abandoned at the invocation's wall clock or when a swap's drain ends, and it is done only when the operation's completion contract in the verified manifest accepts the response (any other 2xx leaves it `outcome-unknown` for its reconciler). Each instance has one durable record (generation, running module, committed state, declared destinations, and the requests that began an effect, written before the effect) from which a restart or a swap names every effect the journal shows as unreconciled. A swap adds the candidate's destinations to the old module's before new requests stop, and retires what no instance still declares only after the old generation's requests have ended. The full custodian/SDK assembly remains Part B.

`config::DaemonConfig::load`, `from_toml`, `from_json` and `to_toml` bound input to 64 KiB, reject unknown fields, accept only canonical `SecretHandleId` values in credential slots, suppress input-bearing parser diagnostics, validate every override with the rtk-types bounds registry and reject configured Tier C interrupts through rtk-labels. Broker endpoints are HTTPS/WSS origins without credentials, paths, queries or fragments. JSON and TOML reject secret-shaped values and suppress input-bearing dependency diagnostics. Bound strings carry explicit units (`1h`, `96bits`, `64KiB`, `5/1m`, `every-call`); count values are decimal strings. Context-dependent registry bounds such as Q_L cannot be overridden without their instance evidence and fail with their exact `bound-violated:<parameter>` outcome. `LoopbackConfig` defaults off; the enabled decision uses rtk-ipc's per-client token, numeric Host and exact Origin checks. It opens no server.

`frontend::classify_frontend` requires loopback for a signed local bundle and always labels host-origin code host-trusting. Host-trusting sessions are refused from host-confidential spaces through the shared PC-02 rule. `ceremony::unavailable` returns a proposal-bound `ceremony-required`, or `separation-required` for a CC-3 human-required approval, and the exact “without a separated confirmation” label. It exposes no completion function that could mistake API access, a TTY or a boolean for human consent.

### A sequencer on the LAN

`rtk up --broker URL` attaches the broker that `remote-broker.rce` pins. When that broker is on the local network and its address changes, put a `lan.json` beside the provision (PRD §5.1):

```json
{
  "networks": ["192.168.10.0/24"],
  "client_certificate": "lan-client.pem",
  "client_key": "lan-client-key.pem"
}
```

The daemon then browses mDNS for up to ten seconds when it attaches and after a failed connection attempt. It tries an announcement only if its port is the provisioned one and its address is inside a listed network, and uses it only once the peer has proved the provisioned name under the provisioned CA. The broker's key and the device's session proof are checked as usual. If nothing suitable answers, it uses the provisioned addresses. The certificate and key are for a broker that sets `server.client_ca`; without `networks` they apply to the provisioned addresses alone. Keep the daemon running after a move. It retries queued messages when it reconnects.

Discovery is the `lan` feature, which is on by default. An announcement carries a fresh random name, a port, addresses and the fixed record `protocol=rtk/1`, and nothing about spaces, principals or the host. It is withdrawn at shutdown.

## Linux system install

`rtk install --system` (or `rtkd install --system`) run as root installs the PRD §17.5 system construction, whose custodian can earn SC-2 under the conditions below. Nothing elevates: another user is refused before anything changes. A first installation names the existing account that operates the services, the executable with its release record, and the release trust to pin:

```sh
rtk install --system --operator alice --release-trust release-trust.rce --executable ./rtkd --release release.rce --conformance conformance.rce [--cell-init rtk-cell-init] [--bridge slack=bridge.toml] [--network SERVICE=FILE] [--broker SERVICE=connection.toml]
```

This first command runs as root whatever `rtk` and `rtkd` are, before anything has checked them. Take both from the signed distribution into a directory only root can write to, check them there, and run them by that path. A copy on your own `PATH` is one your agents can replace.

Add `--person bob` when a person at this computer has an account of their own, apart from the agents that run under `alice`. The daemon tells the two apart by the kernel's word about the peer of the socket. `bob` reads the operator token from a file of their own, and the custodian signs for the identity journal that no agent reaches their session. It signs that only while the accounts differ, neither is root and `alice` is in no administrative group. With it, [a security key's touch](../../docs/operations.md#controller-decisions) counts as CC-2. Windows refuses the option.

From then on root has its own executable. Upgrade and remove with that one; it takes the same options, and only reads the files they name:

```sh
sudo /opt/ratatoskr/rtkd install --system --executable ./rtkd --release release.rce --conformance conformance.rce
sudo /opt/ratatoskr/rtkd install --system --uninstall
```

What may be installed is decided by `release`, the rule every signed update follows (PRD §7.8): the threshold of the pinned signers, a fresh witnessed head of the release log that contains the release, and no older version without a downgrade statement under the same threshold. Only a rotation the signers sign changes them. The log and its witnesses are replaced only by a release whose signers and former witnesses [changed the trust](../../docs/RELEASING.md#change-the-log-or-the-witnesses): the installer then says which log it trusts now, and refuses a `--release-trust` that no such change leads to. `release-records` in `rtk-e2e/examples` makes such records for a lab or an operator's own machines.

Each endpoint and bridge service (`endpoint`, and one `bridge-<platform>` per bridge) runs as its own user, `rtk-endpoint` or `rtk-bridge-<platform>`. Each has a custodian of its own, which runs as a user of its own too, `rtk-custodian-<service>`. No other account can list its state under `/var/lib/rtk-custodian-<service>`, also not another custodian. A custodian's control socket admits one client: the user of the service it was installed for, by `SO_PEERCRED`, holding a seed that systemd hands to those two units alone (`LoadCredential=`). The binary is `/opt/ratatoskr/rtkd`. Each service runs a link to it, `/opt/ratatoskr/<service>/rtkd`, beside the record of what that build earns, so that one service can stay at the version before or be removed alone. Configuration and the receipt are in `/etc/ratatoskr`. All of it is root's. The operator's account, under which their agents also run, reaches a service only through its local API at `/run/rtk-<service>/rtkd.sock`; `rtk --service endpoint …` and `rtkd token --service endpoint` use it with the operator's own credential.

`--broker SERVICE=FILE` takes the connection file that the broker’s operator hands out. Compare its fingerprint first: `rtk connect FILE` without `--fingerprint` shows it and changes nothing. For pins without the log’s trust, such as the RCE-encoded `RemoteBrokerProvision` of a gateway’s enrollment, add `--kt-trust SERVICE=TRUST_FILE` with the matching `KtTrust`. For private destinations, use `--network gateway=NETWORK_FILE` to provision the gateway custodian.

On Linux and macOS the same installer can add a [separately released gateway](../rtk-gateway/README.md#same-machine-custody). Its supervisor and program run as `rtk-gateway` and its custodian runs as `rtk-custodian-gateway`. Only the service account has the gateway management socket. Agents reach its REST interface with their own delegate credentials. The installation gives the gateway no operator API token.

The custodian states SC-2, and it is in force only while all of the following hold. Both sides check again at every call and otherwise report SC-3 and refuse S2 uses; `rtk --service endpoint daemon status` says which one fails.

- The receipt records a finished installation, and every file it lists is unchanged and root's alone.
- The service and custodian run the installed programs outside a container, or [each in one of its own](#containers). The custodian runs under its designated account and keeps its keys private to it.
- A `ConformanceRecord` under the threshold of the release signers says the harness proved `linux-system-service-identity` with exactly this build (§25 F2).
- The digest of the custodian's conformance statement is in the custodian key's KT entry. The endpoint certifies the key, its identity authority publishes it, and the endpoint reads it back.

Running the installer again upgrades or repairs. Options left out keep what is installed: the build with its release and conformance records, the operator and each service's files. An installed file that is missing is put back; one that was edited is refused. A run that was cut off, however often, is finished by the next one, or removed by `--uninstall`, which deletes services, accounts, state and keys. An upgrade is done by the program that is being installed, because only that knows the units, accounts and directories of its version: the installed one checks its release, puts it at `/opt/ratatoskr/rtkd.installer` and starts it with the same options. `--remove SERVICE` removes one bridge or the gateway with its accounts, state and keys while the others run on. Detach a bridge from its spaces first, because afterwards nobody holds its keys.

When an upgrade fails before any service serves, the previous version comes back with its services' stores as they were when they stopped, because the new version may already have migrated them. When some services served and others did not, each of the others goes back by itself, and the installer names it; the next run tries it with the new version again. A service that served keeps the new version: its stores have moved on and may hold what the previous version cannot read. What going back needs is on disk before the upgrade changes anything and stays there until that is settled. So wherever a run is cut off, the next one first settles it, and only then does what it was asked. Until then no service starts, also after a restart of the machine, and each says what to run: `rtkd.installer`, `rtkd.previous` or `rtkd` in `/opt/ratatoskr`, the first of them that exists. When the stores cannot be saved, for example on a full disk, nothing is upgraded and the previous version starts again.

`--stage DIR` writes the units and account files for review; whoever installs them by hand also makes each service's link to the program. `--root DIR` prepares an offline image without starting anything, with the units and accounts that the `rtkd` you run knows, so run the one you put into the image.

The operator's token is also what their agents hold, so no local operation may weaken the custodian. A backup of the endpoint takes no passphrase there, because an agent could name one. The administrator reaches the custodian directly for [backups and restores](#installed-custody-backups). `config.set` refuses the settings that belong to the administrator (custodian, trust, socket, broker and loopback), changes to where webhooks reach and to the passkey relying party, and it never changes the consent lists; the administrator writes those three in the service's own `daemon.toml`. Activating a secret, widening its uses and revealing its value need a confirmation on a device that is separate from the agents' machine, the first such device is admitted by root alone, and once it exists it confirms every other. Nothing is decided in this machine's shell. What the token can still do is stop a service or revoke a secret.

Veiled uses (PRD §7.11 T-CELL) need `--cell-init`: the conformance record names the exact `rtk-cell-init` it was proved with, root installs it beside `rtkd`, and the custodians may then open `/dev/kvm` and read the kernel image. The administrator puts each program in `/opt/ratatoskr/veiled/SHA256/`. Without it, or on a host that cannot build the cell, veiled uses answer `capability-absent`. [Allow up to 55 seconds](../../docs/operations.md#secrets-on-a-machine-of-their-own) for the cell to start and run.

On every system the [administrator can provision confined programs](../../docs/operations.md#start-an-agent-under-the-installed-launcher) independently of the operator’s session. The keeper checks the sandbox before releasing the briefing and run credential. The service observes each run and checks the device’s standing separately from the last run shown in adapter status. Other agents can use [the operator’s session](../rtk-cli/README.md#on-a-linux-system-install). Its starter connects to `/run/rtk-endpoint/starter.sock` on Linux with the operator’s account and credential and takes the program from the operator’s `agents.toml`. A session’s report alone earns no X2.

Set `confined = true` for an agent on macOS or in a Windows system install, and it runs in a Linux virtual machine without a network. Install Apple's `container` or WSL 2.9.3 and [build the image](../../docs/notes/agent-machines.md#the-image) first; without them the agent isn't started, and `rtk adapter status` says what is missing. On Windows the starter reads `%APPDATA%\ratatoskr\agents.toml`. This has not been run on either system.

The installers on macOS and Windows register the starter for the operator, start it at once if they are logged in and remove it with the installation. On macOS it is `/Library/LaunchAgents/org.ratatoskr.rtkd-starter.plist`, which ends at once for every other account, and on Windows the task `\Ratatoskr\agent-starter`.

## Containers

The custodian earns SC-2 in containers only when it has one of its own (PRD §17.5). In one container with the endpoint the class is SC-3, and `daemon status` says why. [`packaging/container`](../../packaging/container) has the image and the compose file, for Docker and for Podman. This has not run yet.

Put `rtkd`, `rtk`, `release.rce`, `release-trust.rce` and `conformance.rce` of one release into a directory, here `release`, and use `podman` or `docker`:

```sh
podman build --file packaging/container/Containerfile --tag localhost/ratatoskr release
podman compose --file packaging/container/compose.yaml up --detach
podman compose --file packaging/container/compose.yaml exec --user operator endpoint rtk --service endpoint daemon status
```

The image is an offline system install (`rtkd install --system --container --root DIR`) with the accounts, the programs and the signed records. It holds no seed or key, so you can give it to somebody else. A first container makes the directories and seeds on the volumes, and ends. The custodian and the endpoint then run under their own accounts, without privileges and with a read-only file system.

SC-2 holds while all of this is observed. When one ends, the next use of a secret is refused, and `daemon status` names the reason:

- Each side sees the other under its own account and cannot see its processes. Don't share a process namespace, with `pid:` or in a pod that shares one.
- The custodian's keys are on the volume `custody`, which the endpoint's container doesn't have, under any path and not as part of a larger folder.
- The image is unchanged, and the release signers' record for `linux-separate-container` names this build.
- Key transparency carries the custodian's statement.

Give the volume `custody` and its backups to no other container. Nothing in these containers can see another one that has it, and `daemon status` says so while SC-2 is in force. `podman ps --all --filter volume=ratatoskr_custody` (or `docker`) lists every container that has it: only `custodian` and the ended `volumes` may be there.

**Your confirming device.** A secret is used only after you confirmed it on a device that no agent here reaches. Link one as in a system install: `rtk --service endpoint enroll --add-device` in the endpoint's container prints what `rtkd device join` on your device takes. Only the last step here is another one, because no service's container has root:

```sh
podman compose --file packaging/container/compose.yaml run --rm -T administrator device admit --service endpoint --code CODE
```

It reads your device's answer from its input. `administrator device revoke --service endpoint --device ID` takes the admission back.

**Agents.** Give each agent that messages wake a container of its own. It is confined (X2) by that container: it has no network, and its only way out is the endpoint's local API.

1. Make an image with your agent's program and an `agents.toml` that says what a wake starts:

   ```dockerfile
   FROM localhost/ratatoskr
   RUN apt-get update && apt-get install --yes --no-install-recommends YOUR-AGENTS-PACKAGES
   COPY agents.toml /etc/ratatoskr/agents.toml
   ```

   ```toml
   [agent]
   command = ["your-agent", "--its-options"]
   workspace = "/workspace"
   ```

2. Build it as `localhost/ratatoskr-agents`, or name yours in `RATATOSKR_AGENT_IMAGE`.
3. Start it with the others: `podman compose --file packaging/container/compose.yaml --profile agent up --detach`. `rtk adapter status` then shows wake tier D, and X2 after the first run.

For a further agent, add `[agents.NAME]` to `agents.toml` and a copy of the service `agent` to a compose file of yours, with volumes of its own in the place of `workspace` and `agent-runs` and `--agent NAME` at the end of its command.

Before each run the first process of that container looks at what the container really has. It starts nothing if there is a network, if the processes are shared with another container, or if one of the services' volumes is there; `rtk adapter status` then names the reason, and the wake waits. The agent runs as `operator` without privileges, in `/workspace`, and whatever it leaves running ends with the run. A host folder in the place of the volume `workspace` has to belong to user 1000.

An agent that you run in any other way, in the endpoint's container or in one of your own with the volume `endpoint-socket`, gets SC-3 and no S2 secret, because it shares a volume with the custodian or nobody saw that it doesn't. Tools that need a contained secret (`rtk run`) start only if the runtime lets the endpoint's container make user namespaces, which Docker's default profile refuses.

**Upgrade.** Build the next image from the present one, with `--build-arg BASE=localhost/ratatoskr`. It then refuses a release that is older than the one it holds or that the signers withdrew. Stop the containers, copy the volumes, and start them with the new image. To go back, use the old image with the copies: a store that a new version has changed doesn't open in an old one.

**Backup.** With the containers stopped, copy the volumes `custody`, `endpoint`, `seeds`, `operator` and `administered` together, and keep the copy as safe as the keys that are in it. The other volumes are made again at the next start. The key files open only beside the machine's name in `administered`, so don't run a copy beside the original.

## macOS system install

**Do not count on it yet.** The [installation test](../rtk-e2e/tests/system_install_macos.rs) assumes a disposable Mac where only the account running the job can use sudo without a password. The operator is a separate administrator with no cached authorization. On the first GitHub runner, every administrator could use sudo without a password. The operator could become root and restart the custodian. The workflow now removes that group-wide exception before the test.

**Another local account may be able to interrupt the service.** On GitHub’s Intel and Apple silicon Macs running macOS 15 and 26, even a standard account could restart a system service. The installed custodian also restarted in the macOS installation trial. Restarting the custodian does not by itself give that account access to the keys or disclose the secret. A request in progress can lose its reply. If an operation reports `outcome-unknown`, check whether it took effect before submitting a new request.

All those machines had System Integrity Protection (SIP) disabled. We have not tested the restart with SIP enabled and do not know whether SIP changes the result. Leave SIP enabled. The [installation test](../rtk-e2e/tests/system_install_macos.rs) prints its status and records it in the report.

`sudo rtk install --system` on a Mac is to make the same installation with the same options, records, paths, upgrade and removal as [on Linux](#linux-system-install), under launchd. Each service and every custodian runs under a role account that nobody can log in as, with the aim of keeping programs under your account from reading the keys, tracing the custodian or using its socket. Do not assume that an administrator account has this protection. The conformance record names `macos-system-service-identity`; without one for exactly this build the installation reports SC-3 and says not to count your keys as separated.

**What still reaches the keys**, and only you can prevent:

- **A program with Full Disk Access.** macOS takes snapshots of the disk, and such a program can open one as if every file were its own, without a password. An app you gave this right passes it to everything it starts. Open System Settings, Privacy & Security, Full Disk Access. The list shows every app that asked for it, with a switch: neither the terminal nor the editor your agents run in may be on, nor the agent itself. `rtk --service endpoint daemon status` repeats this for as long as it reports SC-2, because it cannot see the list itself.
- **An administrator's password.** A program of your account can change your shell's start files and wait for you to type it, and is root from then on. The first account of a Mac is an administrator's. It is safer to run agents under a standard account and to install from another. A `sudo` that asks for no password, and one you used in the same terminal a moment ago, open the keys as well.
- **A backup of the disk.** Time Machine copies the services' files with everything else. Encrypt the backup, and turn FileVault on: without it, whoever has the disk has the keys.

An agent of your account can also do what your own `rtk` can: use a secret as its policy allows, stop a service, revoke a secret. It never gets the value.

What differs from Linux:

- launchd's definitions are `/Library/LaunchDaemons/org.ratatoskr.*.plist`. What the services say to their standard error goes to `/var/log/ratatoskr`, one file each, which only root and that service can read. A service empties its file once it is past a megabyte. On FreeBSD `newsyslog` does that and keeps the file before.
- Sockets are in `/var/lib/rtk-run`. Each service's seeds are in `/etc/ratatoskr/handed`, in files that it alone can read, because launchd hands over no secrets.
- An access control list can let an account in where a file's mode does not show it. Any entry that allows something on the installed files, the stores or a directory above them withdraws SC-2, and the reason names the command that removes it.
- `rtk run` with a secret and confined delegates need `--agent-image FILE`: the [image](../../docs/notes/agent-machines.md#the-image) saved with `container image save`. The installer then also runs `org.ratatoskr.rtkd-launcher`, which starts the virtual machines as root, because `container` registers its services with launchd. Without the image both answer `capability-absent`. The tool or delegate is a Linux program of the image, and it sees no folder of the Mac.
- A release with [signed starters](../../docs/notes/service-confinement.md#macos) runs each service and each custodian in the App Sandbox. None has them yet: `daemon status` says under `service_confinement` and `custodian_confinement` that the services are not confined. With them, a file you name yourself, such as a TLS key, has to be below `/etc/ratatoskr` or in the service's directory.
- `--root` and veiled cells answer `capability-absent`.
- The keys are in files, because [neither the keychain nor the Secure Enclave](../../docs/notes/macos-keys.md) would keep them from a program with Full Disk Access. The programs are not [signed for Apple](../../docs/RELEASING.md#before-the-first-signed-release).

## FreeBSD system install

`rtk install --system`, run as root, is to make the same installation under rc.d, with the same options, records, paths, upgrade and removal as [on Linux](#linux-system-install). It has never been built or run on FreeBSD. Each service and every custodian has an account of its own that nobody can log in as. The custodian runs in capability mode: the kernel refuses it every path and address, and a second process beside it opens the few that it needs. The installation always includes the launcher that makes the jails for confined agents, so `--agent-image` is refused.

- The scripts are in `/usr/local/etc/rc.d` and start with the machine. `sysrc rtkd_run_enable=NO` turns one off, and `service rtkd_run status` asks about it.
- Logs are in `/var/log/ratatoskr`.
- Keep the operator's account out of the group `operator`, whose members can read the disks, and give it no `sudo` or `doas` without a password.

The conformance record names `freebsd-system-service-identity`. Without one for exactly this build the installation reports SC-3 and says not to count your keys as separated.

## Windows system install

The Windows installer supports the endpoint, bridges and an optional [gateway](../rtk-gateway/README.md#same-machine-custody). The gateway and its custodian have separate virtual accounts. Only an elevated administrator can provision the gateway or collect its one-time delegate handoffs.

**Do not count on it yet.** The [installation test](../rtk-e2e/tests/system_install_windows.rs) started the services under separate virtual accounts and completed a secret’s creation and use. Copying the running services’ files for inspection failed with sharing violations. Upgrade and removal remain unverified.

An administrator installs the services with the same options in an elevated terminal (PRD §17.5):

```powershell
rtk install --system --operator alice --release-trust release-trust.rce --executable rtkd.exe --release release.rce --conformance conformance.rce
& "$env:ProgramFiles\Ratatoskr\rtkd.exe" install --system --uninstall
```

`rtk --service endpoint …` works as on Linux, and so does what is said there about releases, upgrades and what the operator's token can ask. The differences:

- Every service and every custodian is a Windows service with a virtual account of its own, such as `NT SERVICE\rtk-endpoint` and `NT SERVICE\rtk-custodian-endpoint`. Nobody can log on with one. The program is in `%ProgramFiles%\Ratatoskr`, with a copy of it for each service in a directory of that service; the receipt, the configuration and the services' directories are in `%ProgramData%\Ratatoskr`. A service writes when it started and why it ended to `service.log` in its directory, which administrators can read and which starts anew past a megabyte.
- Each service and each custodian runs in [an AppContainer of its own](../../docs/notes/service-confinement.md#windows) with a restricted token. `daemon status` shows what each holds. A file you name yourself, such as a TLS key, has to be readable for the service's account and for `ALL APPLICATION PACKAGES`.
- A custodian's keys are in a directory that only its account opens, under that account's data protection (DPAPI). Its pipe admits only the account of the service it was installed for.
- **The operator must not administer the computer.** Programs of an administrator's account can make themselves elevated without a question, so nothing is out of their reach. The installer accepts such an account, says that the keys are not separated, and every status reports SC-3 with that reason. Members of Server Operators, Backup Operators and Hyper-V Administrators count too. The built-in administrator is refused.
- `rtk run` with a secret and confined delegates need `--agent-image FILE`: the [image](../../docs/notes/agent-machines.md#the-image) saved with `wslc image save`. The installer then also registers the service `rtk-launcher`, which starts the machines under a virtual account of its own. Nobody has shown that `wslc` works for such an account. Where it does not, both answer `capability-absent` with the reason. The tool or delegate is a Linux program of the image, and it sees no folder of the computer.
- Veiled uses, `--cell-init` and `--root` are refused.
- While an upgrade can still go back, the program it replaced lies beside the new one as `rtkd.replaced.exe`. If the new one does not start, run that with `install --system`.

SC-2 needs the release signers' record for `windows-virtual-service-account` and this exact build. Without it the installation works and reports SC-3.

## Installed custody backups

Link a [second device](#second-device). `rtkd device join` shows a recovery sheet **before** it gives the answer to carry back. Write down the principal and code. Type the confirmation shown, then take only the final answer and comparison code to the administrator. Keep the sheet away from the agents' machine. The administrator compares the answer during `rtkd device admit`. Read its note to see whether the new paper counts. If admission was interrupted, use the same answer and comparison code again.

The comparison covers the public key that opens no backup but lets the custodian seal one. The administrator's command gives the signer directly to the installed custodian through a separate socket that checks the administrator's OS identity and the service credential. When the code changes, the previous signer signs the change and the new one signs the backup key. The daemon reads the identity journal before backing up. The custodian checks the chain from the signer it remembers. A missing link stops the backup with `capability-absent`. A service without a compared device can still use a public key supplied explicitly by the administrator with `install --system --backup-key SERVICE=FILE`. That setting cannot override an admission, with one exception: a [backup code](#backup-codes) that the administrator gives counts beside the admitted signer, because the custodian cannot check the external recovery key that signed for it.

### Backup codes

Somebody whose recovery key only signs, such as an OpenPGP card or a PKCS#11 key, keeps a backup code of their own ([how to get one](../../docs/operations.md#independent-recovery-signer-46-411)). A service takes it only with a recovery key's signature. The custodian checks that of a PKCS#11 recovery signer in force itself. For a code signed by an external recovery key, the administrator compares the name on the paper and runs `install --system --backup-key SERVICE=FILE` with what `rtkd recovery backup-code` printed. Without that, `secret.backup` refuses with `capability-absent`.

For example, save the complete JSON reply from the endpoint. For an agent, `secret.backup` takes the same declaration. Partitioned allowances stay out. Anyone with both the file and the paper can read what went in, even after a code change.

```sh
rtk --service endpoint --json secret backup --args "{\"declaration\":\"I opt in to backing up this custodian's keys under my recovery key. Anyone who holds the recovery key can open every secret sealed to this custodian. Budget slices are never backed up.\"}" > custody.json
```

1. On a device you control, run `rtkd recovery open-backup --backup custody.json --key-file KEY` and type the code it names. Give the administrator that one key and the matching backup by a trusted route. Keep the key out of the operator's account. On Unix it must belong to root with mode 0600.
2. Use an empty installed custodian. Leave it running. On Linux the administrator runs `sudo /opt/ratatoskr/rtkd recovery restore-custody --service endpoint --backup custody.json --key-file KEY`. On Windows run the installed `rtkd.exe` as administrator with the same arguments. Use the appropriate service name for a bridge. A wrong key gives `decrypt-failed`. A custodian holding even a pending secret refuses with `policy-denied`. The operator's `secret.restore` request returns `separation-required` and names the administrator command.
3. `staged_custodian` identifies the backup accepted for the next start. Delete the key copies. The custodian restarts to adopt the backup. Check `rtk --service endpoint daemon status` for the actual class and `rtk --service endpoint secret list` for the restored handles. The release record, isolation and transparency checks still decide whether SC-2 applies. A restored secret has no fresh leakage allowance.

## Second device

A principal whose controller keys are where its agents run (CC-3) is refused the high-authority rights of a multi-party space with `separation-required` (PRD §12.9, §25 F1). A person moves them to a machine of their own:

1. `rtk enroll --add-device` prints an invitation.
2. `rtkd device join --state-dir DIR` on the other machine reads it and shows your recovery code: write it down with the principal it names, and type `CONFIRM` and the code under it. It makes a device key and two controller keys there, and prints an answer and a code.
3. `rtk enroll --admit-device ANSWER --code CODE` links the device, changes the controller set to its keys and destroys the ones on this machine.
4. `rtkd device finish --state-dir DIR` on the other machine takes the result in. The code you wrote down in step 2 now opens the backups that the daemon makes. The daemon had made a recovery code of its own, which any program of your account could have read; that one is destroyed in step 3. Where `rtk device alerts` names a recovery code that counts and that this machine did not make, as after you put it back from an older copy, steps 3 and 4 make and show none: they say what is known of that code, and you accept it with `rtk device accept-alerts` and `rtkd device confirm`, or do not. `rtkd device check-code --key KEY` on the other machine takes the code from your paper and says whether it is that one.

Where [security keys](../../docs/operations.md#controller-decisions) decide for you already, this machine has no controller key to give away, so step 3 refuses first and names a proposal. Plug in your keys and run `rtk confirm PROPOSAL --security-key`: that signs that the new device decides beside them. Hand in what it prints with `rtk controller change --args @FILE`, and repeat step 3 with the same answer and code. One key alone waits out the 72-hour objection period, and step 3 says until when. Two keys of yours carry it at once. Where your touch counts as separate from your agents, step 3 first asks for a touch that links the device, in the same way.

The texts of these steps pass through a clipboard, a file or a terminal that an agent may control. The code covers every byte of the answer, which carries the invitation as the daemon signed it, and the daemon signs what goes back. If something changed or lost the result on its way back, repeat step 3 with the same answer and code: it finishes what is missing and prints the result again. `rtkd device join` prints that answer and code again, whatever it is given, and never replaces them; `rtkd device finish` can be repeated too. Only while nothing was admitted can you start over from step 1, with a new `--state-dir`.

Carry the whole `handover` on one line, including the dots between pages for a long identity journal. The same applies to `rtkd recovery finish`. Each page carries at most 512 KiB of text. The daemon reserves room in the 8 MiB local API reply for the admission itself. If the history already takes too much room, the daemon reports `capability-absent` before moving controllers or spending the recovery code.

For a service of a system install, write down the [recovery sheet in step 2](#installed-custody-backups). Root does step 3, because the operator's credential is their agents' too and whoever links a device decides from then on: `sudo /opt/ratatoskr/rtkd device admit --service endpoint --code CODE`, with the answer on its input. That file is root's; do not run an `rtk` as root that your own account can write to. A daemon you run yourself shares its account with your agents, so one of them could link a device of its own before you do. The class still says where the keys are, and its basis says that this is the installation's own word.

For a system install, finish steps 1 through 4 before the first `rtk secret put`. In step 3 the administrator compares the code with the one on the separate machine. Once the controller change completes, the command automatically records the principal, device and public keys for that service. For an import kept only by its creator, the custodian reads that record at confirmation, even if it was already running when the device joined. No restart is needed. Confirm the proposal with `rtkd device confirm` there and return the answer with `rtk confirm`. Until then the secret stays unusable.

If the service has no admission for this principal, the custodian needs the organization's signed device declaration and current log evidence under the administrator's broker and log pins. Pass `--broker SERVICE=connection.toml` to install both, or provide the separate files with `--broker SERVICE=FILE` and `--kt-trust SERVICE=FILE`. If neither is available, `capability-absent` tells you to link a device or repeat step 3 with the original answer and code. Repeat only for the device you still use to decide. A local admission cannot authorize sharing or a reveal.

If you lose or replace the device, run `rtkd device revoke --service NAME --device ID` as administrator on this installation too. That clears the local admission before contacting the daemon. A recovery or revocation made elsewhere reaches the custodian through the log: with both pins installed it accepts a confirmation only with evidence, at most an hour old, that the device and its controllers still stand. For the first hour after the admission it does without, because the log may not list the device yet. Without both pins the custodian has nobody but the daemon to ask, and only this command ends the admission there. If the command is interrupted, retry it to finish revoking the device.

`rtkd device confirm` then shows any proposal `rtk proposal get` printed and signs the person's decision for `rtk confirm`. Each is shown in the words of the library that checks the confirmation, and a decision nobody could be shown is refused when it is proposed. The person answers with a code the device makes after it shows the decision; whatever was pasted with the proposal is dropped. A reveal is made for a key the device generates, so it has its own step: `rtkd device reveal` prints the key for `rtk secret reveal`, confirms the proposal that prints, and shows the value there alone. With one controller key it also signs the statement the person's devices can object to for 72 hours, and `rtkd device reveal --finish` shows the value [after that](../../docs/operations.md#controller-decisions). `rtkd device sign` shows a controller statement given as JSON in words and signs it. It refuses the three that name their subject by an ID alone and says where each is decided: an answer to a request on its proposal (`rtkd device confirm`), a veto with `rtk controller object`, and a reveal with `rtkd device reveal`. An agent that enrolls by device code is approved with `rtk enroll --approve-device-code` instead. That state directory serves no agent: `rtkd run` refuses it.

The controller class follows from signed evidence in the principal's identity journal. Each device states which controller keys it holds, whether it serves agents, marks of its machine (its machine ID and boot ID, hashed under the principal), and the classes it gives its agents (PRD §12.6): enforcement, unmediated paths and wake tier. An authority cannot know those classes, so its declaration carries the device's own signed statement of them, and every reader takes them from that. The class of its custodian is the device's word in the same way: the declaration carries the certificate the device signed. A daemon states X1. A key that an agent's machine ever held stays reachable, two devices with one mark are one machine, and the organization's authority states where the keys of an org-managed set are. The identity authority declares the class from that for each of its members, renews it every three days and replaces it at once when the evidence changes; members of the principal's spaces read it in the same journal. `rtk controller get` shows each key's class and on whose word it rests. A device decides in the person's name only if it holds a controller key in force itself and never served an agent. How it was let in, and what it later says of itself, change nothing about that, so a further device that you link reads and writes as you but confirms nothing. The device your controllers are on is removed only by your confirmation on it, or by root on a system install (`sudo /opt/ratatoskr/rtkd device revoke --service endpoint --device ID`), and while it decides it is asked about every other device too. A person who runs a second machine for the agent and calls it their own is not detected; the label then names the device whose statement that was.

## A bridge in an organization

A bridge without a configured broker is an organization of its own, and its conversations reach nobody else’s spaces. One identity belongs to one organization, so say where a bridge belongs when you install it, before its first `up`. One that already founded its own is [removed](#linux-system-install) with `--remove` and installed again. There are three places for it:

- **The organization your installed endpoint founded** with `rtk up`. Its broker serves this machine alone and keeps its connection file in its state: `sudo /opt/ratatoskr/rtkd install --system --bridge slack=bridge.toml --broker bridge-slack=/var/lib/rtk-endpoint/broker/connection.toml` (on Windows `C:\ProgramData\Ratatoskr\services\rtk-endpoint\state\broker\connection.toml`). Then `rtk --service endpoint enroll --issue-ticket --operated-by "NAME"` prints an invitation, with the operator that the bridge’s configuration names, and `rtk --service bridge-slack enroll --ticket @invitation` uses it.
- **The organization of a server** you or somebody else runs: the same with the server’s `connection.toml` and an invitation from its operator.
- **A partner organization**, whose spaces reach yours over a [partnership](../../docs/operations.md#share-spaces-with-another-organizations-server): give the bridge that organization’s connection and `--partner-orgs bridge-slack=LIST`.

In every case the endpoint then invites the bridge’s principal into the space and attaches it.

To enroll a bridge in an organization that runs its own identity authority without an invitation, the operator runs `rtk --service bridge-slack enroll`, and a person of the organization approves the code on their own device with a plan whose kind is `Service` and whose key custody names the operator in the bridge's configuration; any other is refused. After `rtk --service bridge-slack enroll --poll-device-code TICKET` and `up`, the organization's authority declares the bridge and publishes its custodian, which earns SC-2 as above.

## Recovering after losing every device

A person who loses every device comes back with their recovery code (PRD §4.6). Your [second device](#second-device) makes it when it is linked and shows it until you confirm you wrote it down. The code is typed only in `rtkd recovery`, on a device of your own that hosts no agent. A device whose class the organization declared without `rtkd device join` receives the code the daemon made with `rtkd recovery save --state-dir <dir>`, `rtk enroll --recovery-setup <recipient>` and `rtk enroll --recovery-code <confirmation>`. Write down the principal and recovery code, then type `CONFIRM` and the short code under the sheet. Until you confirm, repeat all three steps on the same devices after an interruption. The same recipient gets the same sealed code after a fresh confirmation.

After the loss:

1. On the new machine, run `rtk enroll --recover <principal>` and carry its `handover` to `rtkd recovery use`. Type the code. It shows the code that replaces the one you typed; write it down before you confirm, and keep both until the next step says that the recovery is announced. Only then is the old one used up.
2. On the new machine, run `rtk enroll --recovery-proof <handover>`. It prints an `admission`: whoever issued your ticket runs `rtk enroll --admit-recovery <admission>`, and you run `rtk enroll --recovered <approval>`. Where the organization runs its own authority service, that service answers at once and there is nothing to carry.

Whoever admits the new device announces the recovery to all of your devices and spaces before anyone can meet it. A surviving device can object for 72 hours, and the recovered principal has no high-risk rights until then: `rtk dm`, for example, starts no conversation, and says until when. `rtk up` works at once. It releases no recovery code, because the one you wrote down in step 1 counts.

This gives you a machine for your agents again, and no device that decides for you. For that, go on with the next section on the recovered machine, with the new code.

## Changing your recovery code

Do this when somebody may have seen the code, while you still have it and your devices (PRD §4.6, §4.11):

1. On the daemon's machine, run `rtk enroll --change-code`. It prints a `handover`.
2. On a device of your own that hosts no agent, run `rtkd recovery change` with that text on its input, and type the code you have. It shows the new one; write that down, confirm, and keep both.
3. On the daemon's machine, run `rtk enroll --changed-code <handover>` with what it printed. If it was cut off, the same command goes on. If another change has since replaced that code, the reply warns you to keep your codes and backups.
4. Once that says that the new code counts, make a new backup with it, and only then destroy the old code and the old backups. The old code still opens the backups made with it, and the new one does not.

If you lost the code, in step 2 run `rtkd recovery change-by-controllers --state-dir PATH` on the device holding your controller keys. The current set must meet its change threshold and be uncontested. The device from step 1 still has to agree in step 3.

The change takes effect when recorded. If a recovery with the old code was announced first, object to that recovery.

## Keeping your recovery code under a security key

A FIDO2 security key can keep the code beside the paper (PRD §4.6, §4.11). It needs a PIN, support for `hmac-secret`, and libfido2's programs (`fido2-token`, `fido2-cred` and `fido2-assert`) on a device of your own that hosts no agent:

- `rtkd recovery seal --principal <principal> --out FILE` asks the key three times, then for the code, and writes `FILE`. Only this key with its PIN opens it. Keep a copy of the file where a loss of your devices does not reach it. Two keys need two files.
- `rtkd recovery use`, `change` and `settle` take `--sealed FILE` instead of a typed code. Everything else goes as it does with the paper: a new code is shown, you write it down, and others have the same 72 hours to object.

The file holds the code you typed, so after every new code seal that one. If the key is lost or stolen, change the code: what the file holds counts no more. If the key was your only copy and you lose it together with your devices, your identity cannot be recovered; the command says so before it writes the file.

An OpenPGP key or a hardware signing key can also authorize recovery independently until its role expires. See [Independent recovery signer](../../docs/operations.md#independent-recovery-signer-46-411) for enrollment and the `--signer` option. Keep the original code for old backups.

## Replacing the device that decides for you

If your [second device](#second-device) is lost, or the only security key that decides for you, the recovery code puts another device in its place (PRD §4.6, §12.9). If you still have one of your security keys, that one decides and you need no code. Otherwise:

1. On the daemon's machine, run `rtk enroll --recover-device`. It prints a `handover` and a comparison `code`.
2. On the new device, run `rtkd recovery use --state-dir DIR` with that text on its input. Compare the displayed groups with the code on the daemon. Stop if they differ. If they match, type the separate confirmation code shown on the new device, then your recovery code when prompted. It makes its own keys, shows the code that replaces the one you typed, and prints a `handover` after you confirmed. Keep both codes until step 3 says that the recovery is announced: until then the old one counts, and from then on the new one.
3. On the daemon's machine, run `rtk enroll --admit-recovery <handover>`. If somebody else's daemon enrolled you, this prints an `admission`: that person runs the same command with it, and only that announces the recovery. What comes out goes to the new device.
4. On the new device, run `rtkd recovery finish --state-dir DIR` with that text on its input. It says until when others can object.

The 72 hours count from the time the broker journaled the announcement, never from a time a device claims. Until they are over the lost device or key decides as before and the new one decides nothing. Then the keys of the new device replace all of your controllers, and the lost one decides nothing any more. Repeat steps 3 and 4 with the same text to see it, and then remove the lost device: `rtk device revoke` gives a proposal, which you confirm on the new device with `rtkd device confirm`, and the same command again removes it. An organization that manages your controllers keeps doing so, and a set that is contested waits for the organization's identity authority.

Until the 72 hours are over, no device of yours has a high-risk right: nobody can invite, admit, share secrets or spend for you.

### When somebody objects

A device that learns of a recovery with your code says so with every `rtk` command and in `rtk daemon status`, with the time until when it can object and the command. Every device you had immediately before can object, also after the recovered one removed it: `rtk controller object` on the daemon's machine, or `rtkd recovery object --state-dir DIR` on your own device, which asks the broker itself. On an installed service that takes root (`sudo /opt/ratatoskr/rtkd device object --service NAME --proposal ID`) or your own device, because an agent there must not be able to stop you. A device that was removed earlier has no voice.

Nobody can tell from the record who is honest. So an objection stops the new keys for good, but it takes nothing else away: the new device goes on reading and writing. It can no longer remove or link devices, and no other recovery takes your controllers over until the objection is settled:

- **Your daemon and your recovery code together** remove any other device, also the one that objected and the one that decided for you: `rtk enroll --remove-with-code <device>` on the daemon's machine, `rtkd recovery settle` on a device of your own with that text and the code, and `rtk enroll --settle <proof>` with what it prints. The next code counts from then on. After that start the replacement again; the 72 hours begin anew. The daemon must not itself have come back through a recovery.
- **The device that decides for you** removes the one the recovery brought, if the recovery was not yours: `rtkd recovery object --state-dir DIR --remove`. The code of that recovery is void then, and no command makes another yet (`docs/FOLLOWUPS.md`).
- **The organization's identity authority** establishes your controllers again.

What somebody else can do with a part of this:

- **Anyone with your code** can read and write as you at once and disconnect your devices, and becomes you if none of them objects. If you did not start a recovery, object within 72 hours, even from a disconnected device. Keep the code apart from your devices.
- **The lost device, unlocked,** decides until the 72 hours are over and can object. It cannot object to its removal with your daemon and your code.
- **An agent on the daemon's machine** can object as well, or keep the texts from you, and so delay a recovery. It cannot finish one, settle one or put its own keys in: that takes the code.
- **Your code and your daemon's machine together** are enough for everything.


This holds as well in an organization that runs the separate authority service: it reads which devices you linked and which code counts.

## Changing an org's root

This section is for an org that runs the separate [authority service](#authority-service). An org founded with `rtk up` keeps its root in the founder's daemon and names no signers, so its root does not rotate. If its keys were stolen, go to [the last part](#when-the-keys-of-a-team-founded-with-rtk-up-were-stolen).

The root key and the keys of the signers who must agree to change it stay offline, each in a key directory of its own (PRD §18.6, §4.1). Each step reads one line on its input, shows what it is about to sign, waits until you type `CONFIRM` and the code under it, and prints one JSON object per line. Give the whole printed line to the next step.

### Founding the org

1. On the authority's host, run `rtkd authority-key --state-dir DIR --namespace org.example`. It prints the authority's public keys.
2. On an offline machine, run `rtkd org-root create --key-dir ROOT`. Each signer runs `rtkd org-root create --key-dir SIGNER --signer` on their own machine. Both print the public `key`.
3. Run `rtkd org-root certify --key-dir ROOT` and give it one line of JSON with `authority` (what step 1 printed), `namespace`, `operators`, `org_recovery_controller`, `reidentification_threshold`, `signers` (the keys of step 2) and `signer_threshold`. `feed_readers` and `security_owners` are optional. It prints `trust`, which is public, and `renew_before`. **Keep the `trust` line: every later step needs the newest one.**
4. On the authority's host, run `rtkd org-root install --state-dir DIR --anchor ANCHOR` with the `trust` line, where `ANCHOR` is the file the broker's configuration names under `[trust] anchors`. Start both.

The authority's certificate lasts a year. **On the date `renew_before`, nobody in the org can connect any more unless the authority was certified again before.** The authority warns in its log from 60 days before. To certify it for another year, run `rtkd org-root renew --key-dir ROOT` on the offline machine with the newest `trust` line, then repeat step 4 with what it prints and restart the authority and its broker. A broker elsewhere takes the `pin` line with `rtkd org-root install --anchor ANCHOR`. The root stays, so members do nothing. It also works after the date has passed. A rotation of the root certifies the authority for another year as well. Members' own credentials last 30 days at most from their first renewal, and never longer than that certificate. Each member's daemon asks the authority for a new one from 10 days before, and gets it unless the member was revoked.

### Rotating the root

1. Run `rtkd org-root rotate --key-dir ROOT --new-key-dir NEXT` with the newest `trust` line. It prints a `rotation`.
2. Give that line to one signer after another, each of whom runs `rtkd org-root sign --key-dir SIGNER`. The last one needed also prints a `statement` line and a new `trust` line.
3. Any member runs `rtk org-root apply --args '<statement line>'`. The broker hands it on, and members who are connected follow within a minute. Others follow when they connect.
4. **Do this at once:** until it is done, the authority still shows its certificate under the old root, and the broker lists nobody new. Stop the authority and the broker, run `rtkd org-root install --state-dir DIR --anchor ANCHOR` with the new `trust` line, and start them.
5. Give every machine you set up from now on a `remote-broker.rce` with the new anchor. The old one names a root the org has left.

Each signer sees the new root, the next signers, and every online authority key with its last day. Compare the authority keys with what `rtkd authority-key` printed: whoever has the root could slip in a key of their own.

### When the root was stolen

1. Run `rtkd org-root compromise --key-dir ROOT --since MILLISECONDS` with the newest `trust` line. `--since` counts milliseconds since 1970: `date -d '2026-12-23 14:00' +%s000` prints it. Any member runs `rtk org-root apply` with the `statement` line. From then on nobody new is admitted in the org's name, and nobody follows a rotation.
2. Run `rtkd org-root replace --new-key-dir FRESH` with the newest `trust` line. It prints a new `trust` line and a `fingerprint`.
3. Stop the authority and the broker, run `rtkd org-root install --state-dir DIR --anchor ANCHOR` with the new `trust` line, and start them. Do this **before** the members' step.
4. Send every member the new `trust` line by any channel. Give them the `fingerprint` in person or by phone.
5. Each member stops their daemon (`rtk daemon stop`), runs `rtkd org-root repin --state-dir DIR --fingerprint FINGERPRINT` with the line on its input, and starts it again. Until then they hold the org's admissions `stale`.

A service installed with `rtk install --system` takes its pin from its administrator's file at every start, so `repin --state-dir` refuses it. As root, copy `/etc/ratatoskr/broker-SERVICE.rce`, run `rtkd org-root repin --provision COPY --fingerprint FINGERPRINT`, and run the installed `rtkd install --system --broker SERVICE=COPY`.

### When the keys of a team founded with `rtk up` were stolen

The root and the key that signs memberships are in one key store, so a thief who has one has both. Do this in order, on the operator's machine once you trust it again. The key store does not open on another machine.

1. **Say so.** Stop the daemon. Run `rtkd org-root compromise --state-dir DIR --since MILLISECONDS`, with the time as above. Start the daemon and run `rtk org-root apply --args '<statement line>'`. Connected members learn of it within a minute, and nobody new is admitted in the org's name.
2. **Replace both keys.** Stop the daemon again and run `rtkd org-root replace --state-dir DIR`. It lists everyone your daemon enrolled, with their kind and the time. Read the list before you confirm: a thief who used your daemon can have enrolled somebody. To leave somebody out, stop there and run it again with `--without <principal>`. Whoever you name leaves every space for good as well, removed by the members once they pinned the new root, and would need a new identity to come back. What you confirm says how many they are and names your own agents on this machine among them. Everyone your daemon did not enroll itself is left out already. They leave the spaces too if you name them. Whoever was expelled before stays out.
3. **Start the daemon.** It takes the new keys into use. Every member is cut off until they have done step 5.
4. **Tell every member.** Send them the line with `pin` by any channel. Give them the `fingerprint` in person or by phone.
5. **Each member** stops their daemon, runs `rtkd org-root repin --state-dir DIR --fingerprint FINGERPRINT` with that line on its input, and starts it again. A broker you run elsewhere needs `rtkd org-root install --anchor ANCHOR` with the same line. A member's service installed with `rtk install --system` cannot take the new credential from its administrator's file: enroll it again.
6. **Replace what else the machine held.** If the controllers were still here, first link a [second device](#second-device), which moves them there: a new key for this device is confirmed on that one, and `rtk device rotate` refuses while there is none. Then run `rtk device rotate --args '{"device":"DEVICE"}'` with the ID of the operator's device on the operator's daemon and confirm on the second device what it proposes. Run `rtk custodian rotate` on that daemon too, and replace every credential for another service. Do this at once: until the device has its new key, whoever has the old one can sign as this device, and until the controllers have moved they can also decide in the operator's name and link a device of their own. So look through `rtk device list PRINCIPAL` afterwards and remove every device that is not yours.

A space in which somebody you left out changed the state may refuse people who join later, because nobody vouches for that signature any more. Open a new space if that happens.

This does not change the keys of the broker that the daemon runs itself. Whoever copied the whole state directory has those too and could pose as that broker to your members. If that may have happened, found a new org instead.

## Rotating the custodian key

`rtk custodian rotate` seals every held secret to a new key and destroys the old one (PRD §4.5). The custodian remembers its certifying device across restarts and checks continuity when that device rotates its own key. An installed custodian needs the organization and log pinned at installation and a current declaration of the device certifying its present key. Policies, budgets and spent uses stay as they were. A custody backup you made before the rotation still opens what was sealed until then, so make a new one and destroy the old. A secret somebody sealed to the old key, and has not delivered yet, is refused with `decrypt-failed` and has to be sent again. If the answer is lost, repeat the request with `--args '{"replace":"<old key>"}'`: it rotates only once. A secret stays usable through 32 rotations; the next one is refused until the secret is issued again or burned.

## Bridge credentials

A bridge's operator gives its principal a second device as above. `rtk --service bridge-slack up` attaches the broker and returns the bridge's own space, where it holds `secret:create` and `secret:use` and later journals its posts. `rtk --service bridge-slack secret put` streams the value from the operator's process to the bridge's custodian, the operator confirms its activation on the second device, and `rtk --service bridge-slack config set` names the handle under `[credentials]`. A user's notify credential goes to the endpoint's custodian the same way. The confirmation shows until when the credential may be used. The capability tokens under it last one hour (PRD §3.9) and are issued again without a new value or confirmation until then. Revoking the secret ends its uses within the revocation feed's bound, and a custodian cut off from the feed refuses uses once the policy’s freshness bound passes.

The proof is `cargo test -p rtk-e2e --test system_install`; see the [end-to-end tests](../rtk-e2e/README.md#proofs-in-a-guest).

## User service

`rtk install` puts the released `rtkd` in `<state>/bin`, registers it to start when its user logs in, and starts it (`user_service`, PRD §17.5). Nothing needs an administrator. `rtk install --no-service` installs the executable only.

The program comes from the release channel that the package names, `share/ratatoskr/channels/rtkd.rce` beside the `bin` directory `rtk` runs from. It is the newest release, checked exactly as an update is (PRD §7.8), and `rtk install` says which signers and witnesses it counted. No caller can name another channel: whoever names the release signers chooses the program that runs. The first installation pins the signers, the log and the witnesses in `<state>/release.db`. `rtk-cell-init`, for veiled uses on Linux, comes the same way from a line of its own, recorded in `<state>/cell-init`. The custodian starts no other cell init than the one accepted there. The gateway's channel file is kept as `<state>/gateway/channel.rce`, for `rtk gateway install`. `rtk install --remove` deletes it again if no gateway was installed. A build that came with no channel file is refused with `signature-invalid`, because nobody signed it.

Running `rtk install` again changes nothing that is in place and still is the accepted release.

| Platform | Registration | After a failure |
|---|---|---|
| Linux | a systemd user unit, `~/.config/systemd/user/ratatoskr-<id>.service` | systemd restarts it |
| macOS | a launchd agent, `~/Library/LaunchAgents/org.ratatoskr.ratatoskr-<id>.plist` | launchd restarts it |
| Windows | the user's `Run` registry key | nothing restarts it before the next logon |

`<id>` comes from the state directory, so one user can have a service for each. Windows runs a real service only when an administrator registers it, which is the [system install](#windows-system-install). A Linux service ends with the user's last session unless the user enables lingering (`loginctl enable-linger`). A host without a service manager for the user answers `capability-absent`, with the executable installed.

The service shares its token with its user's commands as `rtk daemon run` does, so `rtk`, `rtk --agent NAME` and `rtk-mcp --start-daemon` use the running service. The token comes from a seed in `<state>/service/token`, which only that user can read, and `rtkd token --state-dir` uses it when no other credential is given. An agent that must not have the bootstrap credential needs a token of its own from `rtkd token`, and confinement if it runs as the same user.

`rtkd release-update --state-dir <state> --channel FILE --install <state>/bin/rtkd` with the package's `rtkd.rce` upgrades through the release channel and restarts the service on the accepted release. If the new release does not answer, the command says so and leaves it in place: it may already have migrated the state. `rtk install --remove` stops the service and deletes its registration, its credential, the installed executables and the release trust they pinned. The state directory keeps the identity, its keys and its messages.

The Linux behavior is proved end to end [with the shipped commands](../rtk-e2e/tests/support/user_service.rs) under a systemd user manager of its own. The macOS and Windows registrations have been compiled and their definitions tested as text; neither has run on its platform.

## Custodian on another machine

A custodian that runs on another machine is SC-1 (`custody::remote_host`, PRD §17.5, §7.11). It is the custody §25 F2 requires for a signing or decryption key unless its creator accepts custody on the same host, and on macOS and Windows the only one that may hold an S2 secret. It serves one daemon.

### Set it up

`rtkd remote-custodian` does it in steps. A step prints JSON with the text to carry to the other machine (`handover`) and a `code`. Carry the text any way you like, and compare the code on the two screens. Neither is secret. `STATE` is the daemon's state directory, `~/.local/state/ratatoskr` on Linux unless you chose another.

```sh
# On the custodian's machine
rtkd remote-custodian init --state-dir /srv/custodian --url https://custodian.example:8443 --address 192.0.2.7 --release-trust release-trust.rce --conformance conformance.rce
# On the daemon's machine
rtkd remote-custodian request --state-dir STATE
# On the custodian's machine, with the request's text on standard input and its code
rtkd remote-custodian admit --state-dir /srv/custodian --code CODE < request.txt
# At the independent infrastructure authority, after checking both physical hosts
rtkd remote-custodian endorse --state-dir DESK --code CODE --daemon-controller ops-a --custodian-controller ops-b < proposal.txt
# Back on the custodian machine with that authority's independently compared public key
rtkd remote-custodian place --state-dir /srv/custodian --owner PUBLIC_KEY < endorsement.txt
rtkd remote-custodian serve --state-dir /srv/custodian
# On the daemon's machine, with the answer's text and its code; then restart the daemon
rtkd remote-custodian connect --state-dir STATE --owner PUBLIC_KEY --code CODE < answer.txt
```

For each input copy the preceding step’s `handover` text. The infrastructure authority keeps its signing key in its own protected directory and gives both operators its public key through a separate trusted channel. Use canonical lowercase physical controller identifiers, including any parent hypervisor or container host. Never sign for a guest under the daemon’s control. Re-admit and repeat the check on a change of machine, owner or client key. Stop service before a transfer. The signature, distinct declared controllers, custodian installation and paired keys are checked. Actual ownership is declared and requires independent operational review.

For an **installed service** the choice is the administrator’s. Install the service first. Then, as administrator, run `request` and `connect` with a private directory of your own as `STATE`, and give that directory to the installer: `sudo /opt/ratatoskr/rtkd install --system --remote-custodian endpoint=DIR`. From its next start the service uses that custodian, and its own stays installed and idle. The installer keeps the client key sealed for that service. Delete the directory afterwards. After a new `connect` name it again. `--remote-custodian endpoint=` with nothing after the equals sign gives the service its own custodian back. A bridge needs a custodian that was made with `init --bridge`, which takes secrets with bound uses only. That cannot be changed later.

`connect` writes the `[custodian]` table of `daemon.toml` and says whether it reached the custodian. From its next start the daemon runs no custodian of its own, and secrets that its own custodian held are not moved. `serve` runs in the foreground: let that machine's service manager keep it running, under an account of its own. Only an explicit custody backup preserves this custodian’s keys. Keep the means to replace each credential separately.

After every update of `rtkd` on the custodian's machine, give it the record of the new build with `rtkd remote-custodian records --state-dir /srv/custodian --conformance conformance.rce` and restart `serve`. `init` works without the two records, and `records` brings them later.

`rtk daemon status` reports SC-1 while all of these hold, and SC-3 with the reason otherwise:

- The release signers' [conformance record](../../docs/RELEASING.md#release-a-version) covers the custodian's build. If you build it yourself, [you sign the record](../rtk-e2e/README.md#proofs-in-a-guest) after your own proof.
- Both sides see different machine marks and have the signed physical control declaration for this deployment. Machine marks alone cannot distinguish a guest from independent infrastructure.
- The daemon has read the digest of the custodian's statement in its principal's KT entry, which takes a minute or two after the start.

Keep the clocks of both machines right. The custodian checks broker-signed pages against its own journal position and clock. A complete answer counts for the policy’s freshness interval (five minutes by default). A page dated more than a minute ahead is refused. Install the independently verified broker connection with `trust` before starting the remote service. Without its broker pin a separate custodian refuses uses. If the clocks are further apart than that, a use can answer `policy-input-stale`, and its reason then names the clocks.

For signed feeds and ceremony-authorized reveals, the custodian operator runs `rtkd remote-custodian trust --state-dir DIR --connection connection.toml --fingerprint FINGERPRINT` and restarts the service. Compare the fingerprint independently with the organization. The custodian checks the deciding device against that authority and its transparency log and seals only to the confirmed ephemeral key. Without those pins a reveal is unavailable.

Use the same trust pins before `rtk custodian rotate`. The remote service checks the authority, log and continuity of the certifying device. It re-seals locally, keeps spent counters, and destroys the old key. Use waits for the new statement in KT. After a lost reply use `rtk custodian rotate --args '{"replace":"OLD_KEY"}'`. Reconnect before the original configured key falls out of the 32-key history. The console refreshes its public key record on restart if a rotation was interrupted.

### Back up and restore remote custody

Use `rtkd recovery backup-key` on the deciding machine. On the custodian host run `rtkd remote-custodian backup-key --state-dir DIR --file PUBLIC_BINDING --name NAME` with the public binding and the name compared separately. Restart the service. Repeat after changing the recovery code. The daemon’s `rtk secret backup` still requires opt-in, the current recovery key and disclosure in each covered space. The service returns only the wrapped snapshot. Check its included and omitted principals. Partitioned slices stay out.

On loss stop the old service. On the deciding device use `rtkd recovery open-backup` with the saved backup to produce its single-backup key file. Carry the backup and the owner-only key file securely to the new custody host. Run `rtkd remote-custodian restore --state-dir EMPTY --backup FILE --key-file KEY_FILE` there, then run `init` in that directory. Restore stages the store under a local machine key. To use PKCS#11 or Secret Service, select it during `init`. After creating the TLS authority, `init` rewraps the store and removes the staging key before adopting the backup. If interrupted, repeat the same `init` with the same URL, source and credential. Compare the restored key, repeat pairing and trust setup, and securely remove the key file. The certifying device binding survives. No daemon command can replace the service’s keys. Neither the recovery code nor a raw secret goes through the remote gate.

### Unlock the remote custodian with an HSM or credential service

On a **separate Linux machine**, choose one source when you run `init` in a fresh state directory. Without either option, the key store uses a local machine key. Keep the daemon's machine out of the custodian account, its service manager, token, session bus and keyring. Give the daemon only the authenticated use API. The CLI and the daemon's `secret.use` operation use the same handles and policy as below.

**PKCS#11** requires OpenSC's `/usr/bin/pkcs11-tool`, a trusted module and a token with a unique label. On the token, provision a dedicated, private, sensitive, non-extractable 256-bit generic secret key with signing permission for `CKM_SHA256_HMAC` and a unique ID. Give its ID in hex. Pass the user PIN as one line through a private pipe to both `init` and every `serve`. For example, with a service manager supplying a protected PIN file, use the following commands at the corresponding steps above. Give the absolute, symlink-free path to the installed module. Both `init` and `serve` require the file and every directory above it to belong to root or the custodian account and to deny group and other write access. An unsafe path gives `policy-denied`.

```sh
rtkd remote-custodian init --state-dir /srv/custodian --url https://custodian.example:8443 --address 192.0.2.7 --release-trust release-trust.rce --conformance conformance.rce --pkcs11-module /usr/lib/vendor/pkcs11.so --pkcs11-token custody --pkcs11-id 01 < "$CREDENTIALS_DIRECTORY/pin"
rtkd remote-custodian serve --state-dir /srv/custodian < "$CREDENTIALS_DIRECTORY/pin"
```

OpenSC reads the PIN directly. Disable automatic retries on failed login to avoid locking the token. At startup the token computes a MAC over a fixed purpose and the digest of this installation's TLS authority certificate. The custodian uses the MAC to unlock its machine-bound key store. No caller can choose the input. Keep the module and state directory protected against modification.

**Secret Service** uses `/usr/bin/secret-tool` from libsecret and the custodian's own session bus. Create a unique item in an unlocked collection, storing exactly 32 random bytes as 64 lowercase hex characters without a newline. The name is public. Use the same account and session bus for `init` and `serve`. Run the ordinary `serve` command above.

```sh
openssl rand -hex 32 | tr -d '\n' | secret-tool store --label=custody ratatoskr-custodian signing
rtkd remote-custodian init --state-dir /srv/custodian --url https://custodian.example:8443 --address 192.0.2.7 --release-trust release-trust.rce --conformance conformance.rce --secret-service signing
```

`rtkd remote-custodian status --state-dir /srv/custodian` reports the configured `key_source` and `declared` basis. It does not try the PIN or check service availability. A missing tool or unsupported platform gives `capability-absent`. A failed login, lookup or 30-second timeout gives `target-unavailable`. A malformed item gives `malformed`. A different valid key gives `decrypt-failed`. Restore the original source before restarting. There is no fallback to a local key.

**What this protects.** Copying the custodian directory alone leaves the store locked. The running process has the decrypted custodian keys and performs the uses in software. TLS server keys remain files. Stop the process to cut off use immediately. Removing the token or locking the keyring affects the next start. Neither source raises the custody class by itself. The remote construction still requires the checks above. Software tests cannot establish hardware non-extractability, PIN retry limits, vendor attestation or the independence of the two machines.

### Put a secret into it

Keep the value off the daemon's machine. You can enter it on the custodian's machine or send it sealed from another device. For an Ed25519 key that signs JWTs, write this to `key.json`:

```json
{
  "space": "space:…", "display_name": "issuer key", "kind": "signing-key", "origin": "import-from-device",
  "value_len": 32, "declared_entropy_bits": 256, "recipients": ["principal:… (your own)"],
  "policy": {
    "bound_uses": [{
      "adapter": "jwt", "operation": "sign_jwt",
      "parameters": {
        "iss": {"kind": "enumeration", "values": ["https://issuer.example"]},
        "aud": {"kind": "enumeration", "values": ["api.example"]},
        "kid": {"kind": "enumeration", "values": ["k1"]},
        "sub": {"kind": "text", "max_bytes": 256},
        "scope": {"kind": "text", "max_bytes": 512},
        "lifetime_s": {"kind": "integer", "min": 1, "max": 600}
      },
      "destination": {"kind": "executable", "digest": "0505050505050505050505050505050505050505050505050505050505050505", "arguments": []},
      "charged": false, "rate": {"uses": 10, "per": 60000}
    }],
    "budget": {"mode": "none"}, "expiry": 1800000000000, "reveal": "never",
    "acknowledgments": ["acknowledged: reveal-equivalent"], "require_charged": false
  }
}
```

Replace the space, principal and expiry with yours. The expiry is the time at which this secret stops working, in milliseconds since the Unix epoch. For 90 days from now, `echo $(( ($(date +%s) + 90 * 86400) * 1000 ))` prints it. The value above is 15 January 2027. The key is a 32-byte seed.

#### Local entry at the remote custodian

First run `rtkd remote-custodian trust --state-dir DIR --connection connection.toml --fingerprint FINGERPRINT` on the custodian’s machine with the independently checked fingerprint and restart the service. Without those pins the custodian cannot verify the confirming device and refuses preparation with `capability-absent`.

Set `origin` to `import` in that example. Name only the creating principal as recipient. On the daemon's machine run the first command below with metadata alone. An agent can instead call `secret.put` with `{"source":"custodian","metadata":…}`. The agent needs `secret:create`. A completed reply gives `entry`, `proposal` and `expires`. No value has been supplied yet.

```sh
rtk --json secret put --at-custodian --metadata @key.json
```

Carry the entry ID to the custodian's machine. There, as the account running `rtkd remote-custodian serve`, check the space, principal, destinations, uses and expiry before giving it a value. Anyone controlling the admitted daemon can propose a policy. Compare the proposal ID and the custodian key with the ones you intend to approve. Stop if they differ.

```sh
rtk --state-dir /srv/custodian secret put --entry ENTRY --preview
rtk --state-dir /srv/custodian secret put --entry ENTRY --value-file seed.bin
```

The custodian accepts 1 byte through 1 MiB per value, up to 32 waiting plans and 8 simultaneous entry connections. A connection lasts at most three minutes. The command disconnects while you type, then reconnects and compares the entire plan before uploading. A changed plan stops the upload. The original deadline still applies.

For other values you can omit `--value-file` to type one line with echo off on Unix or pipe exactly `value_len` bytes through standard input. Never give a value as an argument. Keep agents out of this account. The command lists what could see the value before sealing. It reports `imported, pending-activation` and the proposal ID, with an `Expires by` line in UTC. Return to the daemon's machine and run `rtk --json proposal get --args '{"proposal":"PROPOSAL"}'`. Give the result to `rtkd device confirm --state-dir DIR` on your separate confirming device. Check the policy again there, then give its answer to `rtk confirm --args @FILE` at the daemon. Finish within 15 minutes of preparation or by the policy expiry if sooner.

A custodian on the daemon's machine answers `capability-absent` to this request. For `unsupported-for-recipient` check SC-1 in `rtk daemon status`. A wrong, spent or expired entry ID gives `not-found`. Restarting the custodian forgets unused entries. Ask for a new one if needed. A short or long file gives `malformed` and you can correct it and retry the same entry. If the upload answer was lost, try the confirmation before preparing a replacement.

#### The credential of a bridge

A bridge can keep its platform credential with a custodian on another machine. Run it as `rtkd bridge PLATFORM --state-dir DIR --config FILE --token-stdin` or install it as a service. Start it once and run `rtk up` against it. Add `--bridge` to `rtkd remote-custodian init` before pairing. For an installed bridge use `--remote-custodian bridge-PLATFORM=DIR` with the installer after pairing. Name the bridge on the custodian's machine before entering its credential.

```sh
rtkd remote-custodian bridge --state-dir /srv/custodian --platform slack --principal PRINCIPAL --account TEAM --destination https://slack.com --destination https://files.slack.com
```

Take the principal from `rtk up`. Repeat `--account` and `--destination` for each account, origin and gateway URL that the [credential's policy](#bridge-process) names, written as there. Restart the custodian's service. It then takes no credential but this bridge's, for bound uses of its platform at those destinations. `policy-denied` means that the bridge's machine proposed something else. Another bridge needs a custodian of its own. The bridge serves nothing until its custodian names it, and its log says so.

Prepare the credential on the bridge's machine and enter it [at the custodian](#local-entry-at-the-remote-custodian). Before the value is read, `rtk secret put --entry` says which bridge the credential is for, in which space, and every account and address it goes to. Confirm it on the bridge's second device and name its handle under `[credentials]`. No sealed value is ever sent to a bridge.

#### From another computer of yours

To choose among devices, use the device ID from `rtk device list PRINCIPAL`. Add `"recipient_devices": {"principal:…": "device:…"}` to the metadata, with the same principal ID as in `recipients`. The daemon refuses the request if that device lacks a verified custodian in the space. Without a choice it selects the strongest eligible custodian, then the newest. Check the device ID and custodian key on the confirming device.

Keep `origin` as `import-from-device`. [Link a second computer](../../docs/operations.md#a-second-computer-for-the-same-person) that runs a daemon with its own custodian and belongs to the same space. On that computer run both commands.

```sh
rtk --json secret put --metadata @key.json --value-file seed.bin
rtk --json proposal get --args '{"proposal":"PROPOSAL"}'
```

The value is the key's 32-byte seed. Give what the second command prints to `rtkd device confirm --state-dir DIR` on the device that decides for you, and its answer to `rtk confirm --args @FILE`. **Confirm only if it names the `custodian_key` that `rtkd remote-custodian status` prints on the custodian's machine.** Otherwise the secret goes to another device: the strongest custodian among your other devices in that space gets it.

The daemon that has this custodian then uses the secret with [`rtk secret use`](#secrets-through-the-local-api), and `rtk secret revoke` on any of your devices ends it, as long as that daemon is yours alone. `rtk run` and veiled uses need a custodian on the daemon's machine, and an agent with an identity of its own cannot be given a secret in this version. [The register](../../docs/FOLLOWUPS.md#rtk-secrets) has the rest.

### When the daemon's machine is stolen or taken over

**Stop `rtkd remote-custodian serve` first, then replace the credential at the service that issued it.** The daemon can withhold a revocation only until the last complete signed feed ages out, but it may still use a credential within policy during that interval. A dishonest broker can also conceal events. With the service stopped run `rtkd remote-custodian disconnect --state-dir DIR`. To admit a new daemon repeat the pairing and infrastructure declaration before starting service again.

The same holds on a machine that is still yours: every program of the daemon's account can read `remote-custodian/client.key` and the daemon's other keys, and call the custodian itself. It never gets the value. It can use the secret within its policy without the daemon's approvals or its stop, and it can delete what the custodian holds. So keep policies narrow and expiries short.

## Secrets through the local API

`secret.use` performs one use of a secret for the caller: `{space, request, handle, use_name, args, deadline}` (`secret_use`, PRD §7.11). It needs an activated secret and SC-2 or SC-1 custody, which a [confined Linux installation](../../docs/operations.md#secrets-on-one-computer-with-your-agents), a [system install](#linux-system-install) or a [custodian on another machine](#custodian-on-another-machine) can provide. An operation with an external effect is journaled under `request` before the custodian is asked, so a retry reads the journal first. Internal operations use no external journal, except those with an answer charged to the secret’s leak budget, such as a veiled use. The custodian keeps such an answer. If it got lost, repeat the same request and get the same bytes, with nothing computed or charged again. Direct uses get separate execution cells, including when one agent starts two uses together.

The external operation is E3 at most once. None of these destinations guarantees both durable idempotency and outcome lookup for the retry horizon. Where the space requires E3 approval, the endpoint asks the named approvers before reserving money or starting a call. Repeat a refused direct use with the same request and arguments after approval. A confined tool waits up to 30 seconds for approval. If the wait ends, approve the pending question and repeat the same command, mount and request with the same caller. The daemon can reuse that question for 15 minutes, subject to the earlier expiry of the secret or delegate. No claim, paid reservation or external call is made while approval is pending.

The daemon remembers pending tool questions in memory. If it restarts before the retry, the next run asks for approval again. An answer to the earlier question cannot authorize that new request or cause a second call. This applies only to the intercepted use that timed out waiting for approval. If the tool made other calls before it stopped, rerunning the command can repeat them.

An ambiguous call remains `outcome-unknown` until evidence or a named reconciler settles it through `rtk reconcile`. Only `confirmed-not-done` allows a deliberate new attempt after an uncertain call. Abandonment ends the request as failed. A confirmed effect without a recoverable projection returns `null` for its output.

What goes into `args`, and what comes back in `output`, depends on the use:

| Use | `args` | `output` |
|---|---|---|
| Bound (`bound:<adapter>:<operation>`) | `{parameters, content_base64?}`, the adapter's typed parameters and the document of an operation that takes one | The fields the adapter lets through |
| Call to a language model (`openai`, `anthropic`) | The same, and `budget`: the ledger that pays, as `rtk run --budget` takes it. The highest possible price is reserved before the call and settled on the usage the provider reports. Without a ledger the answer is `budget-denied` | The text and the tokens |
| Contained (`contained-0`) | `{request: {method, path, headers}, content_base64?}`. The secret's ID without `secret:` stands where the credential goes, for example `Authorization: Bearer <id>` | `{status, headers, body_base64}`, with the value removed. The service can still give it away in another form, so the use is marked `reveal_equivalent` |
| Veiled | Nothing. The program and its arguments are in the secret's policy, and it runs in the custodian's cell | `{symbol}`, one number, always after the same time |

A use whose count is shared between devices takes its place in the space's order first, as with `rtk run`. A delegate names no budget.

**In a space that takes secrets for X2 members only,** such as the `swarm` template, a member needs device X2 and a confined use path. A single `rtk run` cannot establish device X2. A device can withdraw that class while the adapter still shows a successful last run. A contained use also needs the member’s authority to name it in `contained_secret_uses`.

## Local API and supervised roles

`api::LocalApi::bind` uses `rtk_ipc::UnixPeerListener` and an optional numeric loopback listener. `run` owns at most 64 connection tasks and handles bounded headers, 8 MiB JSON, per-request tokens, the registry's exact operation paths, OpenAPI and SSE. `ApiExecutor` is the public domain-dispatch seam: its input is the exhaustive `rtk_api::Request`, its output is checked against the operation's response contract, and its change feed wakes authorized SSE reads without producer tasks. A page of another origin can call the loopback listener once `loopback.allowed_origins` names its exact origin: the listener answers the browser's preflight question and lets the page read the answers. It says neither to any other origin, and every request still needs the token. `ApiCaller.frontend` carries local-bundle versus host-origin browser provenance, without weakening an enrolled device's own class. `api::completed` and `reported` preserve the common envelopes. `api::bootstrap_token` supports the initial client and daemon sharing one fresh seed through a private inherited pipe. API tests drive real Unix/TCP sockets, token revocation, SSE, curl, and wrong peer UIDs. These tests prove the transport, not execution of every domain operation.

`Supervisor::start_in` supplies a role-owned state directory through the existing private bootstrap pipe. `custody::run` assembles a real custodian in the child, with a machine-bound key file, SQLite store, the normal rtk-net policy and truthful SC-3 conformance until stronger evidence is installed. `CustodianPeer` exposes metadata and authenticated gate calls. Its `creator` method binds an already authenticated creating principal to a separate, expiring ingest listener and credential. `CreatorConnection` has no Debug or serialization and is used directly with `rtk_custodian::serve::put_secret`; values never travel through the supervisor channel. Creator credentials cannot authenticate to the gate. The binary integration test imports a canary, verifies the pending-activation outcome and sealed files, then kills the custodian and observes fail-closed supervisor behavior.

`rtkd run --state-dir PATH --token-stdin` starts the endpoint, local API and custodian. The `up` operation attaches a configured broker or starts a separate broker and returns the solo space and recovery proposal. `rtkd broker --config PATH` runs the standalone broker when the `broker` feature is enabled. The identity authority is a separately supervised role. An unavailable authority leaves ordinary endpoint operations running.

`AgentDirectory` associates issued local credentials with their own device and state directory. The daemon restores active credentials on restart. A revoked agent loses API access while its stored identity remains subject to retention.

`config::ConfigStore` backs the additive `config.get` and `config.set` operations. Writes use the same bounded `DaemonConfig::from_toml` validator as files, sync a private temporary file, atomically rename it, and sync the directory. The API returns canonical TOML and `restart_required`; it does not claim that running listeners or roles have been reconfigured. A subsequent default startup reads the persisted `state-dir/daemon.toml`. After an uncertain directory-sync reply, `config.get` resolves the published state.

`CustodianPeer::http_creator` provides a distinct expiring creator credential and Unix HTTP socket in the custodian process. `POST /v1/imports` accepts the metadata-only `ingest_http::HttpImport` (creator context and canonical ingest request); `PUT /v1/imports/{request}` streams the exact declared bytes to that custodian. Plans are one-use and bounded, every request checks the creator token and kernel UID, and creator credentials grant no gate access. Imported values still need the custodian's separate activation ceremony. The end-to-end tests in [boundaries.rs](../rtk-e2e/tests/boundaries.rs) exercise ingestion and activation across real process boundaries.

`calls::CallDriver` (feature `calls`, started with the daemon so that a call it left behind is settled) is the one actor that owns the media and forwarder processes of this endpoint, or its connection to a forwarder that somebody else runs, and reconciles the sequenced call with them; see `rtk-calls`' README for provisioning (`[calls]` in `daemon.toml`), recording and failure behavior. A build without the feature answers every call operation `capability-absent`.

## Webhooks

A ping tells an HTTPS sink that something happened in a space, never what. The broker delivers it and so knows the sink. An egress webhook sends the plaintext of selected messages from this endpoint, and the broker never learns where. An ingest webhook takes a provider's signed events into a space through a listener of this process. A ping can add `kind` and `wake-granted` (`include`), which its sink then holds. A ping about something that will burn has neither, and no cursor. A ping authorizes nothing. A sink that is no member can take it as a signal and nothing more. A member reads the space with its own access afterwards, and a sink behind a gateway needs a delegate capability of its own. Registering any of them needs `webhook:register:ping`, `webhook:register:egress` or `webhook:register:ingest` in the space, and each stops when that right is withdrawn. A space whose policy sets `webhooks_allowed` to `false` (`space.update`) has none of them.

An egress webhook is the space's decision. Its registration names who runs the sink (`operator`) and on whose hardware or cloud (`infrastructure`). Approvers are shown both, every member finds them among the space's declared destinations, and the space's label follows from them. A sink that names neither counts as the host's, and is refused where the space lets its host read nothing. The first `webhook.register` returns `ceremony-required` with a proposal. Another member finds it with `approval.list`, runs `approval.propose` on its message and confirms it on an enrolled device. The registrant's own approval does not count. Repeat the call with `approval` set to the proposal. The selector is `all` or a combination of `thread:<id>`, `from:<principal>` and `kind:<kind>`. It covers whatever a member says: text, notices, requests and their results, register writes, secrets and the rest. Controls, receipts, reports and join requests never match. A message leaves only when its author's message policy and published decision both allow webhooks, and it is checked again after connecting. View-limited messages never leave, and a secret leaves as its handle.

An egress webhook whose E2 key window is at most the retry plus redrive horizon (eight days by default) runs as E3 at-most-once. Check the reason in preflight, the approval and `rtk explain`. After an ambiguous delivery, check the sink before reconciling. An E2 window above the horizon must also cover clock skew and the deduplication floor. Extension manifests must declare E3 explicitly if their keys fall short. Provisioning an invalid E2 manifest returns `bound-violated:dedup-retention`.

Ping and egress sinks prove their origin with the challenge that registration returns. An ingest webhook has none: here the provider is the sender, and each of its events proves itself by its signature.

A sink must keep the `webhook-id` of every event it acted on for at least 24 hours and five minutes, the time in which an event is retried plus the time in which a captured request stays fresh, and do nothing for an ID it already has. An event that is redriven keeps its ID, so a sink of an egress webhook should keep the IDs for eight days and five minutes. These IDs are for webhook events only. The frames of a [member delivery](../rtk-cli/README.md#receive-encrypted-member-deliveries) carry none: a fresh proof signed by the broker authenticates each attempt, and the member deduplicates by message ID.

When omitted, `scope` is `unknown`, `stance` is E3 at most once and `signing` is `ed25519`. Use HTTPS routes without credentials, queries or encoded segments for delivery and E2 lookup. The endpoint accepts up to 16 active or pending egress and ingest registrations per registrant. Revoking a device ends its registrations, including across restarts. Revoking the principal ends them on all devices.

Each attempt journals the final payload digest and whether the destination needed an internal exception. Retries and manual redrives share one effect and webhook ID, even across requests. Missing or altered event bytes stop delivery. Both signing modes check removal, source authority, thread consent and burn again after TLS connects. A burn can still race transmission for up to the burn feed staleness bound plus transmission time. The sink decides how long it keeps a copy. A burn-by hint has no bound.

A 2xx acknowledges delivery. A 4xx ends it except for 408, 425 and 429. Those three and other unclear answers after sending leave the outcome unknown. The default waits for `reconcile`. E2 checks the sink's lookup and the duplicate-tolerant option retries with backoff and jitter. Pre-send failures can retry within the original horizon, including a new DNS check after an address refusal. A forbidden address receives nothing.

`webhook.get`, `webhook.list` and `explain webhook` report `possible_duplicates` by event ID for recent successes. A dead letter can be redriven for up to seven days from its first dead letter, bounded by the original retry horizon plus seven days. Redriving never extends that limit. A burn deletes the queued content. What may already have happened stays listed until reconciled. `webhook.rotate` signs with the old and the new key together for at least 24 hours and asks the origin to prove itself again.

For a sink that cannot verify Ed25519, set `signing` to `compat-hmac`. Both sides can forge with a shared secret, and the approval says so. A ping's secret is made by the broker and returned once as `secret`. An egress webhook's secret is put in custody first:

```sh
rtk --json secret put --webhook-secret --metadata @webhook-secret.json
```

```json
{
  "space": "space:…", "display_name": "build hook", "kind": "mac-key", "origin": "import",
  "value_len": 0, "declared_entropy_bits": 256, "recipients": ["principal:…"],
  "policy": {
    "bound_uses": [{
      "adapter": "webhook-v1", "operation": "deliver_event",
      "parameters": {"path": {"kind": "enumeration", "values": ["/hook"]}},
      "destination": {"kind": "origin", "origin": "https://sink.example.org", "method": null, "path_prefix": null},
      "charged": false, "rate": {"uses": 100, "per": 60000}
    }],
    "budget": {"mode": "none"}, "expiry": 1800000000000, "reveal": "never",
    "acknowledgments": ["acknowledged: reveal-equivalent"], "require_charged": false
  }
}
```

Replace `expiry` with the time at which this secret shall stop working, in Unix milliseconds. For 90 days from now, `echo $(( ($(date +%s) + 90 * 86400) * 1000 ))` prints it. The value above is 15 January 2027.

The use names the sink's origin and exact path (`deliver_keyed_event` for an E2 sink). No adapter of a shipped custodian has an independent review on record, so the use is labeled reveal-equivalent, needs that acknowledgment and is confirmed on another device. The command prints `webhook_secret` once, for the sink, and the proposal to confirm. Then register with the handle as `signing_handle`. The custodian must run under its own service identity: a user install answers `unsupported-for-recipient` to a registration that names a shared secret in custody (PRD §7.11, §17.5), and can use `ed25519` or a ping instead. The custodian signs each whole event and sends it, so this endpoint never holds the secret. To rotate, give the sink the next secret beside the current one, call `webhook.rotate` with the new handle, then serve the new challenge: deliveries move to the new secret when the origin proves itself.

The daemon and broker each take `allowed_origins`, `denied_origins` and `source_address` under `[webhooks]`. Use exact HTTPS origins. An empty allowlist permits any otherwise eligible origin. Denial wins. The source must be a local bind address on the sending machine. The endpoint's private destination grants remain separate and its custodian must also permit the destination. Registrations sharing an origin share its rate and failure limits within a worker pool.

```toml
[webhooks]
allowed_origins = ["https://hooks.example.internal"]
denied_origins = []
# source_address = "192.0.2.10"
# Sinks inside the operator's network. No registration can add one.
internal = [{ origin = "https://hooks.example.internal", addresses = ["10.0.0.7"] }]

[webhooks.ingest]
# A name this member controls, reached without TLS ending on the way.
origin = "https://events.example.org"

[webhooks.ingest.listener]
listen = "0.0.0.0:8443"
certificate = "/etc/rtkd/events.pem"
key = "/etc/rtkd/events.key"
```

The provider calls the `origin` and the daemon listens on `listen`. An `origin` without a port means 443. So either forward port 443 to 8443 without ending TLS, listen on 443, or write the port into the origin, as in `https://events.example.org:8443`, if the provider calls such an address.

The ingest profile is `rtk.cap.webhook.ingest.standard-webhooks-v1a/1` or `rtk.cap.webhook.ingest.telnyx/1` with the provider's public key, or `rtk.cap.webhook.ingest.standard-webhooks-v1/1` or `rtk.cap.webhook.ingest.github/1` with the custodian handle of the webhook's secret. A Standard Webhooks secret needs the bound use `verify` of the adapter `webhook-verify`. The provider must support TLS 1.3. Give it the `callback_url` that registration returns. It ends in a random part that no other member is shown, so keep it between you and the provider.

Five more senders have a reviewed record. Each makes its secret itself and shows it to you, so it takes placement `i1` alone. Name the custodian handle of that secret, whose policy allows this use of `webhook-verify`:

| Profile | Secret | Use |
|---|---|---|
| `rtk.cap.webhook.ingest.sentry/1` | The client secret of your Sentry integration | `verify_body` |
| `rtk.cap.webhook.ingest.pagerduty/1` | The secret shown when the V3 subscription is made | `verify_body` |
| `rtk.cap.webhook.ingest.stripe/1` | The endpoint's signing secret, whole | `verify_stripe` |
| `rtk.cap.webhook.ingest.linear/1` | The webhook's signing secret | `verify_body` |
| `rtk.cap.webhook.ingest.gitlab/1` | The webhook's signing token (GitLab 19.1 or later), not its older secret token | `verify` |

A member without a listener can use placement `i2` with the broker's own name as `domain`. The broker then ends TLS, sees every payload and judges the signature. This is a labeled downgrade, and a host-confidential space refuses it. The broker makes the secret for a provider that shares one and returns it once as `secret`. `message.read` says "verified by the host, not by a member" of every event taken in this way. It believes this, and what a bridge says of a platform user, only from the member that declared the webhook and from a bridge the space approved for that platform. The same content from anyone else is shown as that member's own claim.

Each verdict on a shared secret is recorded in the secret's space. Anyone who knows a callback URL can cause a failed one, so failures are told of together, at most every 10 minutes, and an address that has only ever failed is answered `429` after 10 of them.

## Bridge process

`rtkd bridge PLATFORM` serves one platform through its custodian. Its `bridge.toml` names the operator, the spaces it answers in, each as `{ id = "space:…", creator = "principal:…" }`, the platform workspace and conversation, and the credential's handle. A space's creator reads both IDs in `rtk space get`. The bridge joins no space whose policy somebody else signed, and its log says so. GitHub, SMS, voice and Teams call the bridge, so they also need an `[inbound]` section with the exact `url` configured at the platform and an `[inbound.listener]`, under a name outside the broker's own domain. GitHub adds `signing_secret`, the handle of the webhook's secret. Telnyx adds `public_key`. Teams adds `app_id`. Twilio needs nothing more, since its auth token signs; it fetches the files of mirrored messages from the same listener, under `<url>/media/`. Email, Matrix and Telegram take no such section. Slack and Discord need none either, and take one only where the network lets the bridge open no connection to them. For Slack, turn Socket Mode off, name the URL for events, interactivity and commands, and give `signing_secret`, the handle of the app's signing secret with the bound use `verify`; `[credentials]` must then have no `slack-socket`. For Discord, name the URL as the interactions endpoint and give the application's `public_key`. Discord sends commands and buttons there and nothing that people just write in the channel: only its Gateway brings that.

The space's list of recipients names the bridge's `workspace`. Add `workspace_name` to show the name people know beside that ID. A GitHub bridge needs `private_repository = true`, and it asks GitHub before it posts: while the repository is public nothing goes there, and what waited follows once it is private again.

Email uses one credential with two bound uses of `bridge-platform`: `send` (and `notify`) to the submission server, as `smtps://mail.example.org` or `smtp://mail.example.org:587`, and `receive` from the mailbox, as `imaps://mail.example.org`. Both need TLS. The server must offer `AUTH PLAIN`. A custodian reaches port 443 alone until its operator opens others (PRD §17.3), so give its network file the line `"ports": ["smtps:465", "imaps:993"]` first ([`rtk operator write custodian-network`](../rtk-cli/README.md), or `--network SERVICE=FILE` of the installer) and restart it. `secret put` refuses a credential for a closed port and names the line that is missing. The bridge takes mail that arrived after its attachment was adopted.

A thread of the Slack channel becomes a thread of the space, named by its time, and what members say there is posted back into it. A thread that a member opens in the space stays there.

A thread of the Discord channel becomes a thread of the space too, named after it. `target` may name several channels of the server, separated by commas. The first is the space's main thread, and each of the others is a thread of its own. The bot must be able to see them. What is said in a private thread is never passed on, because Discord shows it only to those who were invited to it.

Each thread of the space is a mail thread of its own. Its mails have the thread's title as their subject once the title's author lets their words go to the mail bridge, and a neutral one until then. An answer to one of them comes back into its thread.

Mail to somebody whose OpenPGP or S/MIME key is bound (`rtk key bind`, role `mail-encryption`) is encrypted to that key unless the request says `"mode": "mirror"`. Give the certificate as `relay_certificate`: the armored OpenPGP one, or the S/MIME one as PEM. The bridge itself still reads everything, and mail providers see addresses, times, sizes and which mail answers which. An S/MIME certificate must allow key agreement (P-256, P-384, P-521) or key encipherment (RSA of at least 3072 bits), and the bound key has to be the one mail is encrypted to: with separate certificates for signing and encryption, `rtk key bind` cannot prove that the second is yours.

Slack takes two tokens and refuses each where the other belongs, so its bridge has two credentials. Name their handles under `[credentials]` with `rtk --service bridge-slack config set`:

| Entry | Token | Rights at Slack | Uses in its policy | `gateway` |
|---|---|---|---|---|
| `slack` | The bot token | `chat:write`, `files:write`, `files:read`, and `channels:history`, `groups:history` and `im:history` for the events | `send`, `upload`, `download` | `https://files.slack.com` |
| `slack-socket` | The app-level token | `connections:write` | `receive` | `wss://*.slack.com`, with `gateway_pin` `public` |

Turn on Socket Mode and subscribe the bot to `message.channels`, `message.groups` and `message.im`. The bridge ignores the separate `app_mention` notification for the same post. Without `slack-socket` the bridge posts and hears nothing. Without `slack` it does neither, because an attachment posts with that credential. The service's log names the entry that is missing.

Slack names the host of the socket anew each time and publishes no list. `wss://*.slack.com` therefore stands for any one host directly below `slack.com`, and the activation you confirm says so. Only this use may have it, and the token does not go to that host, but what that host sends counts as coming from Slack. Everywhere else the address is exact.

A custodian with a network file reaches only the origins written out in it and trusts only the authority named in it, also under the pin `public`. `wss://*.slack.com` then allows no more than the hosts the file lists.

The credential's creator fixes where it may be used: the API origin and certificate pin, the `account` and the `gateway`. The pin `public` (64 zeros) accepts any certificate that a public authority issued for that name, so the platform can change its certificate. Any other pin is the SHA-256 of one public key. For GitHub the account is `owner/repository`. To act as a GitHub App, it is `owner/repository#CLIENT_ID`, and the credential is the App's private key file as GitHub gave it, stored with the kind `signing-key`. Such a key asks for a custodian on another machine; one on this host needs the policy's `acknowledged: same-host-custody`, and refuses with `unsupported-for-recipient` an App that may write more than issues, pull requests and contents. The custodian signs with the key for tokens of an hour that reach that one repository, and the App has to be installed there. For Telnyx it is the sending number and the gateway is the media origin. For Twilio it is the account SID and the gateway is the sending number, except that the `verify` use has the callback URL there. For Teams it is the app ID followed by the connector's service path, and the gateway is the tenant's token endpoint. For Matrix it is the bridge account's full user ID, and for Telegram the bot's username; both have the API origin as their gateway.

A command typed on a platform runs nothing. `bridge.proposals` lists what waits for the caller: what their own linked account typed or a mail they signed, and, where its sender is linked to nobody who could confirm it, what the space's policy routes to its approvers, the members who hold `approval:sign`. A mail that no member signed is asked of them too, and is shown as a claim. Three operations of one account and 16 of all such senders of an attachment may wait at once; what goes past that lapses, and the bridge's log counts it. `bridge.confirm` runs an operation as whoever confirms it first.

For ordinary Matrix mirroring, join the Matrix account to the room and leave it unencrypted. Encrypted relay remains subject to the independent review gate. In a build with that review, `rtk bridge list` reports a hold when the bridge cannot verify every device in the room. The operator must verify fingerprints independently and update the pins or remove the unverified device or member. Posts wait and retry automatically. A Telegram bot reads a whole group only with its privacy mode off, and the target is the group's number. Someone who links a Telegram account opens the bot first, because a bot cannot write to a person who has not.

A person decides what a bridge asks on their [second device](#second-device), and is told to link one if they have none. In each case the second device shows what `rtk --json` printed, and its answer goes into `FILE`:

- **Attach a bridge.** The one who attaches it runs `rtk bridge attach --args REQUEST`; their own approval does not count. Each approver finds it in `rtk approval list` and gives what `rtk --json approval propose --args '{"message":MESSAGE}'` prints to `rtkd device confirm`, then runs `rtk confirm --args @FILE`. The first repeats the request with `approval` set to the proposal it was told.
- **Link an account.** Give what `rtk --json bridge link --args REQUEST` prints to `rtkd device confirm`. Then repeat the command with `--code CODE --confirmation @FILE`, where the code is the one the bridge said to that account in private.
- **Run an operation.** Take its `id` from `rtk bridge proposals`, give what `rtk --json proposal get --args '{"proposal":ID}'` prints to `rtkd device confirm`, and run `rtk bridge confirm --args @FILE`.

The bridge allows one code per requester and three per platform account in five minutes. A refusal tells you when to retry. To end a link use `rtk bridge unlink --args REQUEST` with `registration`, `principal` and `platform_account` (workspace/user). The API operation is `bridge.unlink` and the MCP tool is `bridge_unlink`. The linked person ends it everywhere. A space administrator can stop its use in that space and the bridge mentions the person there. Links count only in spaces the person belongs to. Leaving the organization or the last shared bridge space ends the link. A private conversation continues with the unlinked platform account and the former link no longer offers a direct conversation. Messages and operations already proposed retain their original attribution.

If a platform file download fails temporarily, the bridge retries for five minutes from first receipt. Only messages in that conversation wait. If the download still fails, the text arrives with a missing file notice.

Whether an author's messages stand on a platform is that author's decision. They opt in with a statement signed on their second device (`rtkd device sign`, then `rtk consent bridge-opt-in --args @FILE`), for one attachment or for every bridge of an operator on a platform. From then on a plain `rtk send` crosses. After `rtk consent withdraw`, or with a `derivative_policy` that names no platform, the platform gets a placeholder. A withdrawal outweighs an opt-in: opting in again lifts a withdrawal of the same bridge that is no wider than the new opt-in, so a withdrawal for all spaces is lifted only by an opt-in for all spaces. `rtk consent list` shows the `version` that a withdrawal names. Quotes, cross-posts, links and webhooks are decided apart from this and stay as they were.

### Reply from a chat platform or phone

Send `talk name@org` privately to the bridge to ask for a conversation. By mail, write `rtk talk name@org` as the subject. The address on a mail proves nothing, so the bridge writes to it once, and goes on when you answer that mail with `talk name@org` as its first line. Wait for the person to join. With one conversation you can simply send a message. With several on the same account, use the platform’s **Reply** on a message in the conversation or continue its thread. On SMS, or if the bridge cannot tell which conversation you mean, send a new message such as `to name@org Are you free?` using the exact handle you used with `talk`. Only “Are you free?” goes into that conversation.

To hear what is new, say `updates every` (each new person at once), `updates hourly` or `updates daily` (a summary of new people, new messages and open requests, counted as in a notice) or `updates off`. Said in a shared channel, the choice is for that channel and the summary goes there. Said in private, it is for the conversations you started. The older `updates mentions` command also stops summaries. All mirrored messages still arrive. For personal notices about mentions and replies only, use `rtk notify add` on your own device with choice `mentions-and-replies` and opt in to both events derived from sealed content. A conversation by relay-sealed mail has no summaries, because they would be readable on the way. Your answer to any mail of a conversation goes into that conversation.

If the bridge asks you to choose, nobody received your message. Resend it with the handle outside the old thread. The bridge and platform can read what you send. A shared secret appears only as a notice with a locator. Open it in a native client.

When a platform user starts a conversation with one member, the invitation says that what the member writes goes to that person on the platform and can stay there after a burn. A person who accepts it on their second device opts in for that conversation alone. Whoever lets such contact in with a standing `allow` is asked nothing, so their answers cross only if they opted in to the bridge as above. An agent always needs the rule its controller signed. To end the crossing, withdraw the platform and operator with the conversation as `scope`.

### Telephone calls

**They have met no real provider,** and nobody has run them on a system install ([what is open](../../docs/FOLLOWUPS.md#rtk-calls)). In a build without the feature `voice` every way in answers `capability-absent`.

`rtkd bridge voice` lets the person who holds one telephone take part in one space's calls (feature `voice`); `spaces` names that space alone. The bridge's device joins the call like any member's device, through its own media process, so the forwarder and the broker hold no key. Telnyx is the reference provider of PRD §25 E3. It signs its reports and the connection that carries the audio with one public key, so no shared secret is needed to judge either, and its audio stream needs no media server.

1. The person dials the bridge's number. Caller ID proves nothing, so that call is turned away. If the space has a call and the bridge holds `call:join`, the bridge rings the number its attachment names: whoever answers holds that telephone. Whoever dials while the bridge is still ending the previous call is only turned away and has to dial again. Anybody can claim the number and so make it ring: after three times in a row in which nobody pressed the key, it is left alone for ten minutes.
2. They are told that the bridge's operator, the named provider and the carriers hear everything, and press 1 to join. A voicemail box does not. Until then nothing crosses in either direction.
3. The bridge joins and tells the space whose voice it carries. `call.media_status` lists the telephone under `phones` with who hears the call on the way, and the space's declared destinations have named them since the attachment.
4. The telephone plays only the members whose own consent names this attachment, or this platform and operator. The person is told how many they cannot hear, and that the call is recorded. From the moment the bridge learns of a recording, nothing the person says goes into the call until the provider has reported that this sentence was spoken to its end; when that takes longer than 45 seconds, for whatever reason, they are let go. What was already on its way when the recording began can still be in it, as with every participant.

The call is let go when either side hangs up, the space's call ends, the space accepts no sends, the bridge is detached or loses `call:join`, whoever attached it loses `bridge:attach`, the daemon stops, the bridge's media has no connection for 30 seconds, or the provider's stream is silent for about 20 seconds. The rights and each speaker's consent are read again every second, beside the audio, and the call is let go when they cannot be read for 15 seconds. A slow machine costs audio, never delay: at most 500 ms is held for either side, and the oldest is dropped. A telephone is not rung again, and nothing is said again, when the provider's answer or the journal's was lost; a person who may not know that they are recorded is let go instead. Audio stops at the bridge first. At most 20 other callers a minute are turned away; the rest ring until they give up, so that nobody who dials the number can use up what the person's own call needs. A hangup the provider could not be told about is on record and is told again, also after a restart. Telnyx ends any leg after four hours.

```toml
# bridge.toml
operator = "Acme Corp"
spaces = [{ id = "space:…", creator = "principal:…" }]
workspace = "1494404757140276705"   # the Call Control application, used by this bridge alone
target = "+15550100099"             # the telephone that may join
credential = "secret:…"

[inbound]
url = "https://bridge.example.org/telnyx"
public_key = "…"                    # the account's public key, from Telnyx's portal

[inbound.listener]
listen = "0.0.0.0:8443"
certificate = "/etc/rtkd/bridge.pem"
key = "/etc/rtkd/bridge.key"
```

As with webhooks, `url` without a port means 443, and the example listens on 8443: forward the one to the other without ending TLS, or write the port into `url`. Set the application's webhook to `url`. The audio stream comes to the same listener, under `url` followed by `/media/`. The credential is a Telnyx API key with the one bound use `send`: its `account` is the application's ID, a slash and the calling number, and its `gateway` is `wss://` and the host and port of `url`. The custodian streams a call nowhere else. `daemon.toml` needs the `[calls]` section any participant needs. On a [system install](#linux-system-install), which is what gives the bridge the custodian it needs, the installer places `rtkd` alone: put `rtk-calls-media` into a directory only root can write to, and name it as `component_directory` in the `[calls]` section of the service's own `daemon.toml`.

The caller hears when they are muted or when the bridge can listen but cannot speak. Each participant without a current voice opt-in sees that the telephone cannot hear them.

For Twilio use the Account SID as `workspace`, omit `public_key`, set the incoming voice webhook to POST to `url` and let the custodian use the Auth Token for `send` and `verify`. Use platform `voice`, account `<Account SID>/<calling number>`, the exact HTTPS callback as `gateway` and Twilio’s API origin. Give the bridge a directly reachable TLS listener on port 443. The bridge plays announcements with TwiML and only resumes after a fresh signed stream starts. See [provider profiles](../../docs/notes/calls-media.md).

For spoken notices select platform `voice` and an E.164 target in `notify.add`. The credential needs the separate `notify` use. Bind a Telnyx TeXML application ID or Twilio Account SID and a calling number as above. The phone may play notices to voicemail. A notice reads the recipient’s own aliases and bucketed activity or the fixed secret placeholder, followed by its locator. No attachment to a call is needed.

## Authority service

The authenticated local authority API transports the signed requests defined in [the authority protocol](src/roles/authority/protocol.rs). The service verifies device, controller, ceremony and operator signatures in the owning library. Handle lookups bind the exact name, organization and expiry to an active device. The authority derives the rate-limit principal from that device. Re-identification returns a public replacement ticket and a private single-use bearer in separate parts of the reply. A surviving device retains its objection right.

For a verifier deployment, run `rtkd verifier-key --state-dir DIR` offline before starting the role. Supply a JSON object on stdin containing the deployment’s `independence` statement and `availability_commitment` string. The command signs the declaration with the verifier key in `DIR/authority/verifier` and prints only the signed public declaration. Reuse the returned declaration in the operator-signed verifier configuration. Keep this store and its rollback counter separate from the identity authority keys. The role never provisions a missing verifier on startup.

The verifier requests carry the signed epoch, lease, commitment, redemption and transition messages from §7.11 within the local API frame limit. The single-operator bootstrap configuration retains the explicit bootstrap label. An independent configuration still needs its actual member declarations, quorum and witnessed handover evidence.

### Headless enrollment

For a server that several machines join, follow [Run a server for your team](../../docs/operations.md). The operator's daemon holds the identity authority there, and machines enroll with invitations. The rest of this section describes the separately supervised authority, which has no setup command yet.

On a Unix organization host, provision the supervised authority and put a broker configuration at `authority/enrollment-broker.toml` under the daemon state directory. Use the broker feature, a dedicated broker state directory and direct TLS. Reserve this broker for devices managed by this authority. Pin its organization root and authority certificate in the broker trust configuration. The daemon supervises the broker as a separate process and reports its readiness in `rtk daemon status`. Standalone brokers and installations without this file do not expose enrollment.

On a fresh agent machine, install the operator's independently authenticated `remote-broker.rce` before starting the daemon. It supplies the exact WSS address ending in `/v1/ws`, CA, address allowlist, broker key and organization anchor. Run `rtk install --kt-trust FILE` with the authority's independently authenticated KT bundle. Restart a running daemon after installing pins. Monitoring pins must agree. If native link verification uses a different broker log, select its pins for `rtk open` with `RTK_KT_TRUST`.

1. Run `rtk enroll` in the agent's workspace. Give the approver the short code, device ID, principal ID and public ticket. Keep the ticket until installation completes. The state directory also holds the most recent public reference in `device-code-ticket`. It contains neither the short code nor a bearer. For an on-demand daemon add `--start-daemon --state-dir DIR` to the agent commands.
2. On a separate enrolled human device that the agent cannot control, use the same public provisioning and close the human's daemon so its key store is available. Prepare a JSON file with `device` set to the expected agent device ID and `plan` set to the [EnrollmentPlan](../rtk-authority/src/authority.rs) for the displayed principal. Choose the controller and recovery keys independently of the agent. Run `rtk --state-dir HUMAN_DIR enroll --approve-device-code TICKET --args @approval.json`. Enter the short code, compare it and both IDs with the agent's display, and inspect the certificate, controller set, custody and expiry. Type the displayed confirmation only if all fields match. The human device signs both the rendered decision and the agent certificate. A shared shell does not establish separation. With an enrolled security key and a separated session, leave the human daemon running and use `rtk --service endpoint enroll --approve-device-code TICKET --args @approval.json --security-key` from the person’s account. Compare the agent and plan before touching the key.
3. Run `rtk enroll --poll-device-code TICKET` on the agent using `pending_device_code.ticket`. A pending reply has no credential and leaves the workspace unbound. Poll again after approval and run `rtk up --broker WSS_URL` with the provisioned endpoint.

The authority allows five starts per minute and five pending codes per IPv4 address or IPv6 /64. Agents sharing a NAT share this limit. A pending code expires in ten minutes. Start again if it expires or the authority restarts before approval. An approval survives restart. The broker can publish a first approved entry only in the absence of a conflict. It consults the supervised authority at session admission and on subsequent actions, and checks idle sessions for revocation. This single-authority setup still requires independent protocol and usability review.

### Bridge web sessions

With the Unix `opaque` feature and a provisioned local authority, start `rtkd bridge email --web-session-state DIR` alongside `rtkd run`. The bridge serves `POST /v1/bridge/session` on `DIR/api/bridge-email.sock`. The platform name selects the listener. The credential identifies the human for the bridge purpose across that authority. It grants no platform writes, broker access, backup retrieval or link read.

A trusted native client uses [roles::bridge::call](src/roles/authority/bridge.rs) with its local API authorization and a `SessionRequest`. The client sends its local authorization only to the daemon. The daemon issues a one-use grant for the digest of that exact request, with a 60-second deadline. The bridge can redeem it only on the bridge route. The daemon checks the original caller is still active before dispatch. Keep the socket private to the installation. There is no browser or TCP listener. `Start` takes the principal and OPAQUE client request. The client finishes the exchange locally and sends its finalization in the private field of `Finish`. Only a successful finish returns the five-minute credential. `Current` takes that credential in the private field and returns the signed-in principal, expiry and host-path label. `SignOut` invalidates just the presented bridge session. Replacing the registration, revoking the principal or restarting the authority ends access. No platform account or space right follows from signing in.

With the `notify` feature, `SessionRequest::NotificationPreferences` takes the platform and registration ID. Pass the current bridge session credential in the private field. The daemon verifies the bridge session with the authority, reads its own notification index and returns only the signed-in recipient’s saved opt-ins for mentions, replies, sender aliases and digest cadence. A missing registration, another recipient’s settings, a locally removed registration and a registration on another platform all return `not-found`. This is a local preference read. Use `notify.list` on the endpoint to check live removal status with the sequencer.

### A dedicated verifier set (§7.11, A3)

Use separate service accounts and private, persistent state directories. Use a fresh verifier key directory for each service, separate from an authority's. Exchange the following public files over an authenticated operator channel. Each command takes `--state-dir DIR`. Stop custody before maintenance. For a gateway use `--gateway` on custodian commands and give the directory passed to its custodian child.

1. Run `rtkd verifier-key` at each verifier as above. The signed commitment includes the scope of observation. A declaration's independence fields are controlling_entity, administrators (list), hosting_account, state_backend and infrastructure (list).
2. Construct a JSON plan with `generation` zero, `urls` (each HTTPS origin followed by `/v`, in member order), `network` (DER byte arrays in `ca`, exact origin and IP-list pairs in `internal_destinations`, both normally empty), and `configuration`. The configuration contains `members` (the signed declarations), `quorum` (normally two of three), `host` and `custodian` (independence fields), `bootstrap` and `trusted_clock` both false, and `witnesses`, `release_witness_quorum` and `release_log` (signed witness records, threshold and public log key). An empty list, zero and null respectively defer pinning witnesses until a successor plan supplies them. Use up to 16 distinct members.
3. Before first startup, run `rtkd verifier-init < plan.json` at the custodian. Keep the returned public custodian key and config ID. Repeating the same setup recovers the report. Omitting or substituting the pins on an existing store fails closed. Without an initial selection a fresh store uses the operator-local bootstrap exception.
4. At each V run `rtkd verifier-install` with JSON on stdin containing `plan`, `previous` (null for initial membership), `custodian` (the returned statement key), and `listener` with `listen` (socket address), `certificate` and `key` (absolute paths to the PEM chain and owner-only PKCS#8 key). Compare its config ID. On Linux the returned `unit` is a staged user service. Enable it from its permanent absolute path with `systemctl --user enable --now UNIT_PATH`. For direct supervision run `rtkd verifier --state-dir DIR` as a foreground service under the service manager. Keep the service database and encrypted key store together.
5. Run `rtkd verifier-check` at the custodian before starting it. The report distinguishes checked declarations from signatures on a fresh challenge. Independence, infrastructure ownership and willingness to serve are declared. The program checks signed membership, distinct keys, disjoint declared facts and a majority. It cannot verify the operators' actual relationships. The protocol is unreviewed. A partition without quorum returns `secret-budget-unreachable`.

### Handing custody to a successor (§7.11)

Use a distinct C2SP log origin for each outgoing generation. Run `rtkd verifier-log-key` at custody with a JSON object containing `origin` on stdin. Use the returned JSON public key as `release_log`. Register that origin and key at the independent release witnesses with `rtkd witness-configure`. Pass the saved JSON output with `--log-key` and its name with `--log-origin`. Put their records and a majority threshold of at least two into the plan. The outgoing plan's pins take precedence. If it has none the incoming plan must supply them. The chosen network must reach those witnesses. Keep host and custodian declarations unchanged.

Provision the incoming services in fresh directories with the same custodian statement key, the next generation number and the entire outgoing plan as `previous`. Start them before the cut. They refuse ordinary votes until adopted. At the stopped custodian use `rtkd verifier-change < successor.json`. The config ID combines the big-endian generation with a 224-bit digest binding the precise signed configuration and member keys. Keep the returned report with the plans. Check that the generation advanced, the epoch counter is zero and the checked witness and voter counts meet their thresholds.

If interrupted, repeat the same command with the same plan. Once a verifier votes to freeze it cannot sign a different handover or authorize another commit. Keep `handover-GENERATION.rce` with custody. It preserves the old quorum record whose hash is the only leaf at that log origin. The witnesses can refresh their signatures on that same head. Each successor checks that record before accepting it and requires a successor quorum before activation. The database switches by compare-and-set before the pin file changes. Restart custody after the command succeeds. For a member that missed activation, repeat the command during maintenance after it returns. Catch-up never resets a member's later head.

The operator JSON limit is 1 MiB. The bounded transfer and archive each allow 16 MiB, including the redemption history. A missing quorum stops the operation. The current build uses epoch time only and one custodian per dedicated verifier service. The authority's separate device-lease API remains available for enrolled authority cells.

### Agents sharing a custodian (§4.9, §7.11)

A managed agent's API token selects its principal and local records. A space member can see secret handles in the space. A creator can inspect its own policy and the use history. Local inventory, use and reveal belong to the recipient named for this custodian. Give two local agents separate handles, even for the same value. One policy naming this custodian for both is refused. An additional agent on a system installation cannot enroll its own confirming device. It can receive a secret or generate one without a pass-through use.

The installation shares a custodian, its import allowance and the operator's backup authority. One agent's imports can exhaust the allowance for others. Handles of the same value share a leakage budget with the lowest applicable ceiling. An independent rotation that ends that value ends it for all those handles, including another agent's. Revocation of a single handle leaves the others alone. The service and its administrator are trusted across these agents. Use separate installations if that is unsuitable.

Only the installation owner can request `secret backup`. The recovery key covers the shared custodian. Each local principal checks its own secrets and declares the backup in each affected space. The result names principals with included secrets and principals with omissions. A principal may appear in both lists. Pending imports, partitioned slices, ended secrets and generations without current confirmation from that principal stay out. A restore does not replenish leakage budgets. Until the custodian verifies the shared spend register, a restored sequenced handle reports “remaining uses not known”.

### Secret drop boxes (§13.5, §7.11)

A local custodian, including the installed service, imports sealed deposits. A remote gate alone cannot ingest them. The box quota counts accepted deposits. High-entropy imports across all boxes and ordinary puts share the deployment's 20 submissions per verifier epoch. At the first protected operation in a later UTC hour the custodian requests the verifier's approval to advance the epoch. The local bootstrap verifier relies on the host clock. A backward clock step never restores the allowance. Until the next epoch a waiting deposit stays at the broker subject to the link's expiry, revocation and remaining quota.

The receiver resumes the same pending import after a restart. A confirmed removal before acceptance ends the unredeemed import. Once acceptance might have reached the broker, the receiver waits for readmission to settle it. A redeemed deposit's notice uses the current space permissions and consent. It carries an activation proposal. Only the creator's confirmation publishes the secret.

### Sealed gifts in transit (§4.5, §7.10–7.11)

A giver keeps a temporary seal for the selected device until its signed receipt or the gift’s end. A retired transport key stays destroyed. The recipient can request the same envelope under a certified successor. The original grant, budget, deadline and end still govern. A failed delivery appears under `secret.get`. If the giver no longer holds it, ask for a new gift.

A giver’s daemon logs the handle, device and reason when sealing again must wait. A relay retry with the same request ID reuses the debit and saved envelope after a final message refusal. If the recipient refuses the delivered relay, the sender logs the refusal and a retry reports it. The uses stay spent because the recipient may retain a usable copy.

To send a gift outside its creating space, first open a direct conversation with the final recipient. In `secret.put`, name that principal as the sole recipient and in `relay_to`, allow at least one hop and choose a partitioned or uncounted budget. The creator asks the final device for signed consent in the direct conversation. It seals the value to that device’s certified custodian. In the original space, a member with `secret:share` uses `secret.forward` with the source message and a delivery space containing the final device. The recipient uses the handle in the delivery space with `secret:use`. A carrier needs no access to the value. It records the disclosure against the original message. Without the right to share or the creator’s onward grant, `secret.forward` gives `policy-denied` before anything is sent.

`secret.forward` reports that the gift was handed over, and in `note` whether it can be used yet. The recipient’s custodian needs a recent signed word of the creator’s device that the gift stands. With the first forward the carrier’s device tells the creator’s device that it carries the gift, and the word normally follows within seconds. While the creator’s device is away, the recipient reads `policy-input-stale` with that reason.

The creator’s device then signs a new word about every two minutes for each device that said so and still holds `secret:share`. One message holds the words for up to 64 gifts. The carrier repeats its notice every 15 minutes, and sooner when the last word gets old, so a creator’s device that lost its records goes on by itself. An hour after the last notice the renewals stop. The notice gives no right: every word is checked against the current rights and the state of the gift. A device keeps up at most 256 gifts of one creator out of one space. `secret.forward` refuses the next with `overloaded` before anything is sent, until one of them has ended or another member forwards it.

A word counts through any current member of the delivery space who forwarded the gift. If a carrier leaves, goes offline or loses `secret:share`, the gift does not end. It pauses when the last word runs out, until the carrier is back or another member who may share forwards the same message again. The recipient’s own departure from the delivery space ends it, and so does burning the copy it was taken from. The gift is used in the space where it was taken in. The next generation of a rotated gift can come through another space.

The custodian checks the signing key that the seal binds into the policy, the exact gift and policy, and the age of the creator’s last complete read of its feed and log. It also reads the signed feed of the delivery space itself. Both dates must be within the policy’s limit, five minutes by default. Forwarding, withholding or replaying a word never extends it. The limit is measured with clocks: a date up to one minute ahead still counts, so an ended gift can be used for up to six minutes when the clocks are that far apart. A custodian whose clock is slow by more adds the difference, and so does a carrier that holds a word back while the clocks of the creator’s device and its server both run ahead.

Revocation ends the gift, rotation retires the old generation and burning deletes the envelope. The creator’s device sends an end at once, before any renewal and in a message of its own, to every device known to carry the gift, also to one that lost `secret:share`. A carrier passes it on before anything else it has to say about carried gifts. An end wins over any other word and cannot be undone. A known end gives `secret-use-denied`. If every carrier has left the creating space, no end can reach the recipient: uses stop within the limit above, and the sealed envelope stays in the custodian until the gift expires. If the creator loses `secret:create` or leaves the creating space, the words stop too. A server that hides another device’s withdrawal from the creator’s device is a separate limitation described in [FOLLOWUPS](../../docs/FOLLOWUPS.md). Wait for that device’s confirmation or rotate the credential at its issuer.

| Who | Learns of a gift that is carried out |
|---|---|
| Recipient and the members of the delivery space | The handle with its name and uses, the policy, deadline, named devices, creator, the creator’s device and its nonce and root digest, how the value came in, the grants, the sealed envelope, who forwarded it, and the time and state of each word with the reason for an end. The original space appears only as an alias derived from the handle and generation. |
| The recipient’s custodian | Also the value and, inside the seal, the original space. |
| Carrier | The source message, and with each word the state of the gifts it carries. A repair request or receipt names the final device and principal. |
| Creator’s device | Which devices carry which of its gifts, and that they still do. Not into which space. A repair request or receipt names the final device and principal. |
| Other members of the creating space | From the headers, that the creator’s device regularly sends something to one member, and that this member sometimes answers. |
| Servers | The same headers, with timing, size and message kind. A server that sees both spaces can link them, because the carrier passes each word on within seconds, and can tell when the creator’s device is online. |

No roster, feed page, burn list or unrelated handle crosses into the delivery space. The words, notices and secret contents stay encrypted.

An older recipient that cannot confirm the offer, or one without a qualifying custodian, gets `unsupported-for-recipient` before the gift goes out. A sequenced budget requires the creating space’s spend register and gives `secret-budget-unreachable` outside it. For a further recipient ask the creator for a new direct seal. A carried gift cannot certify an S2 transfer in the source. An installed custodian cannot verify a relay by role alone. Ask the giver to name the principal in the policy and relay to that name.
