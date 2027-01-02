# Agents in a virtual machine on macOS and Windows, and in a jail on FreeBSD (X2)

PRD §17.5 asks for a Linux virtual machine under Apple's Virtualization framework on macOS, and for a Hyper-V isolated container or a WSL2 virtual machine on Windows, each with the gate as its only network path. Everything below was read on 30 December 2026. Nothing of it has run on either system.

## What is used

| System | Program | Read in |
|---|---|---|
| macOS | Apple's `container` 1.8.0. Each container has a virtual machine of its own under the Virtualization framework. | `docs/command-reference.md` of [apple/container](https://github.com/apple/container), and in its source `Utility.swift` and `NetworkClient.swift`: `--network none` attaches no interface. `Vminitd.swift` of [apple/containerization](https://github.com/apple/containerization) brings `lo` up. |
| Windows | `wslc`, part of WSL from 2.9.3. | [WSL container](https://learn.microsoft.com/en-us/windows/wsl/wsl-container), the [architecture](https://devblogs.microsoft.com/commandline/wslc-architecture-deep-dive/), and in [microsoft/WSL](https://github.com/microsoft/WSL) `ContainerRunCommand.cpp`, `ArgumentDefinitions.h` and `ContainerService.cpp`, which accepts `none` as a network |

Both take the same arguments, so `rtkd-core/src/sandbox/machine.rs` is one part for both systems. `vfkit` was the alternative on macOS. It needs a kernel, an initramfs and an init of our own.

**A limit on Windows.** The containers of one account share the virtual machine of its `wslc` session. That machine has a network, and the agent's container in it has none. The agent has no privileges there and a filter on its system calls, but a fault in that Linux kernel would lead to the network and to the account's other containers. On macOS the machine itself has no network device.

## How it works

The keeper runs `run --rm --interactive --network none --cap-drop ALL --user 0 --tmpfs /tmp --entrypoint /usr/local/bin/rtkd --volume WORKSPACE:/workspace IMAGE sandbox guest`. The Linux `rtkd` in the image is the other end. Both speak over that command's standard input and output (`sandbox/link.rs`), which also carries each connection the agent makes to the address in `RTK_API_LOOPBACK`. The keeper joins those to the local API of the agent's daemon and to nothing else.

The guest reports before any other program runs in the container, and the launch is refused unless it saw all of this: no route leads out and the kernel finds none, no Linux capability is left, no folder of the host is mounted but the workspace, and the loopback link works. Then it starts the agent under the system-call filter of the Linux construction, which also denies the sockets between a machine and its host (vsock). The guest ends when its input does, so the container ends with the keeper.

The report is as good as the image. The operator builds it, as they choose the agent's program on Linux.

## Who starts the machine

| Who needs one | Who starts it |
|---|---|
| An agent that a message wakes | the keeper in the operator's session, with the operator's own runtime and image. The service counts it as unconfined, because only that account says otherwise. |
| A delegate (D1) of a daemon somebody runs themselves on macOS | that daemon |
| A delegate, or `rtk run` with a secret, of an installed service | the launcher service, `rtkd sandbox-launcher` (`rtkd-core/src/sandbox/launcher.rs`) |

An installed service cannot run the runtimes itself. `container` registers its helpers with launchd in the domain that `launchctl managername` names: `System`, `Background` or `Aqua` (`Sources/ContainerPlugin/ServiceManager.swift`). Outside a person's session that is the system domain, where only root may do it. `wslc` keeps its sessions, storage and settings for each calling account (`WSLCSessionManager.cpp`), and for distributions WSL refuses LocalSystem (`LxssUserSessionFactory.cpp`, `WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED`). So the launcher is root on macOS, and on Windows a service with a virtual account of its own. It alone has an unrestricted service SID, since `wslc` works by the account's token in directories that do not name the service. No documentation says whether `wslc` runs for such an account.

The launcher admits the installation's services and custodians, which the kernel names, and starts one machine for each connection. It loads the image that the administrator gave with `--agent-image` (`image load --input`, in both runtimes) and reads nothing of what passes. Whoever ordered the machine speaks with the guest and checks its report. It refuses a workspace: the runtime would open the folder as the launcher's account. So an agent that an [administrator lists](../operations.md#on-macos-and-windows) for a service to start has none, and works in the machine's `/tmp`.

**A tool with a secret.** The custodian orders the machine, so the tool's raw output never reaches the endpoint. The endpoint sends the program, gets the gate's address, opens the session as on Linux and sends the bootstrap. The tool's connections go to the custodian's egress proxy as streams of the machine (`ToolConnections::Machine`). The exit code comes back with the scrubbed output.

**A delegate.** The daemon serves its local API on the machine's streams, for that delegate alone.

## The starter

- macOS: a LaunchAgent in `/Library/LaunchAgents` is loaded for everybody who logs in. The program ends with success for every account but the operator's, and `KeepAlive` with `SuccessfulExit` false starts it again only after a failure ([Creating launchd jobs](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html); [launchd.plist(5)](https://keith.github.io/xcode-man-pages/launchd.plist.5.html)).
- Windows: a task at the operator's logon with their interactive token and the least privileges ([Task Scheduler schema](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-schema)). `Repetition` without a duration tries it again every minute for ever, and `IgnoreNew` starts no second one while it runs.

## The image

It is named `localhost/ratatoskr-agent:latest`, which no registry can serve. It holds the agents' programs, and the Linux `ratatoskr` package of the same release for the machine's processor.

The recipe is [`packaging/agent-image/Containerfile`](../../packaging/agent-image/Containerfile). Every `ratatoskr` package has it in `share/ratatoskr/agent-image`. Copy it to a directory of your own, put the verified Linux package beside it as `ratatoskr.deb`, and add your agents' programs. No release ships a finished image, because it would lack them.

Build it with `container build -t localhost/ratatoskr-agent:latest .` on macOS (after `container system start`), or with `wslc build -t localhost/ratatoskr-agent:latest .` on Windows. The `command` in `agents.toml` then names a program of the image.

An installed service gets it as a file: `container image save --output agent-image.tar localhost/ratatoskr-agent:latest`, or the same with `wslc`, and then `--agent-image agent-image.tar` for the installer.

## The jail on FreeBSD

Only root can make a jail, so the launcher makes every one, also for the operator's own agents. It runs as root under rc.d, takes orders from the installation's services, custodians and the operator, whom the kernel names, and does nothing else (`sandbox/jail.rs`). For each order it builds a root directory of read-only `nullfs` mounts of the system's own directories, adds the workspace if one was ordered, and runs `rtkd sandbox guest` in it with `jexec` as the account that asked. When the connection ends it removes the jail and its mounts.

The jail has a network stack of its own (`vnet`) with nothing in it but `lo0`. No `epair` or other interface is put in, so the only way out is the connection to whoever ordered it, which leads to the gate. It has no raw sockets, no jails of its own, and only the devices of the rule set `devfsrules_jail`.

The guest reports before the program runs, and the launch is refused unless it saw all of this: the kernel says that it is in a jail with a network stack of its own, no interface but `lo0` exists, no route leads out, it is not root, and neither the host's home directories, `/var/db` and `/var/lib` nor its password file is there. There is no filter on system calls, which Linux and the machines above have: FreeBSD has none for a program that was not written for one, and capability mode would keep it from opening any file.

Read on 30 December 2026 in the manual pages of `releng/15.0`: `jail.8` (`vnet`, `persist`, `children.max`, `enforce_statfs`, `securelevel`, `devfs_ruleset`, `allow.noraw_sockets`), `jexec.8`, `mount_nullfs.8`. The compiler accepts it for FreeBSD; **it has never run there.**
