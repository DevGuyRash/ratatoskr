# Agents in a virtual machine on macOS and Windows (X2)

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

## The image

It is named `localhost/ratatoskr-agent:latest`, which no registry can serve. It holds the agents' programs, and the Linux `rtkd` and `rtk` of the same release for the machine's processor:

```dockerfile
FROM docker.io/library/debian:stable-slim
COPY rtkd rtk /usr/local/bin/
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git
# Install your agent's program here.
```

Build it with `container build -t localhost/ratatoskr-agent:latest .` on macOS (after `container system start`), or with `wslc build -t localhost/ratatoskr-agent:latest .` on Windows. The `command` in `agents.toml` then names a program of the image.
