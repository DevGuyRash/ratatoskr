# Confinement of the platform's own services

PRD §17.5 names a mechanism for each system, in the rows of installations an administrator makes. It limits what one of our own services can do once it was taken over. It is never counted as the confinement of an agent (X2), and a user install has none of it. `rtk --service endpoint daemon status` says for the endpoint and its custodian what each process saw of its own confinement, and `rtk gateway` says it for the gateway. Nothing here has run on Windows or macOS.

## Windows

Each service and each custodian gets an AppContainer of its own, and its token is write-restricted. No certificate is needed.

- **Who starts what.** The program the service manager starts does no work. It makes the container, named like the service, starts itself in it with the same arguments, and passes on readiness and stopping. Both are in a job that ends the inner process with the outer one. If Windows refuses the container, the service does not start and `service.log` says why. `win-custody` has these calls in a safe interface ([why this one](../DEPENDENCIES.md#win-custody)).
- **Network.** A custodian gets `internetClient` and `privateNetworkClientServer`. The endpoint, the bridges and the gateway also get `internetClientServer`, since others may call them. The process that starts them compares the token with this list, and the status shows what the running process holds.
- **This computer's own addresses.** Windows lets no container reach `127.0.0.1` or be reached there, except by an exemption that Microsoft describes [for development only](https://learn.microsoft.com/en-us/windows/apps/develop/communication/interprocess-communication). We don't set it. The outer process listens and connects in place of the inner one, for TCP, and hands each connection over by a pipe (`rtk-ipc/src/door.rs`). It opens no other address. UDP to this computer, and connections from a chosen source address to it, don't go through: the status says so.
- **Files and pipes.** An access needs the account and the container both. Our lists name the account, and beside it `S-1-15-2-1`, which stands for all containers. Since each account runs one container, that lets in nobody else. Pipes name the exact container, because the operator's account also runs containers of other programs.
- **Files you name yourself,** such as a TLS key, have to be readable for the account and for `ALL APPLICATION PACKAGES`: `icacls FILE /grant "*S-1-15-2-1:R"`.
- **The restricted token** comes from the service SID type `Restricted` ([SERVICE_SID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info)). A write then also needs an entry for the service, its logon, everyone or `S-1-5-33`. Microsoft says a change takes effect at the next start of the system, so an installation that was upgraded needs a restart. No process can observe this part, and the status says it is configured, not measured.
- **Outside the container** stays the service `rtk-launcher`, which starts the virtual machines: `wslc` acts by the ordinary token.

## macOS

macOS puts a program into the App Sandbox by entitlements in its signature. So this needs the Developer ID certificate, and a build without it installs its services unconfined, as before, and the status begins with "Not confined".

- **Who starts what.** launchd starts a small signed program, one for each account (`packaging/macos/start.rs`). Its signature names what that account may reach. It then becomes the installed `rtkd`, and the sandbox stays. Apple's engineers say that a child process [inherits the sandbox](https://developer.apple.com/forums/thread/678819) whatever its program is signed with, and a child, too, becomes that program only after it has the sandbox. So `rtkd` itself stays the program it is in a user install, for the operator and as the sandbox launcher, all of which run outside.
- **What is signed.** `packaging/macos/sign-services.sh` makes the 22 starters. They are built into `rtkd`, so the release signers' digest covers them. The installer asks `codesign` whether macOS accepts each, before launchd hears of it.
- **What each may reach:** the network, the installed files and `/etc/ratatoskr` for reading, its own directories and log for writing, the socket of the sandbox launcher, and for a service the socket of its custodian (`Service::sandbox_starters`). A file you name yourself, such as a TLS key, has to be below `/etc/ratatoskr` or in the service's own directory.
- **What is observed.** No program can ask macOS for its [effective sandbox](https://developer.apple.com/forums/thread/858464). The service tries to write to `/private/tmp`, where everybody may, and counts "not permitted" as the answer of the sandbox. Where the installation has starters and the write succeeds, the service does not start.
- **Containers.** macOS gives each signed program a directory for its temporary files in the home directory of its account. Other programs, root's too, may be refused it, and an upgrade copies a service's state. So these accounts have a home of their own below `/var/lib/rtk-containers`. What macOS keeps of it after a removal holds nothing of ours but temporary files.
- **Upgrades.** The starters belong to the service's files in the receipt. A release with them, one without, and going back from either to the other each put the matching definition and program in place.

- **The gateway** comes with the installer (`--gateway-executable`). macOS refuses a sandboxed process the start of a program it wrote itself, so `rtk gateway install` through a confined endpoint leads nowhere. That is an inference from how macOS marks such files, not shown.

**Against it stands:** an Apple engineer writes that the App Sandbox is for apps, that it may be made to work for daemons, and that this is ["not a well-trodden path"](https://developer.apple.com/forums/thread/118718). For a daemon under an account of its own, as ours are, nothing of Apple's says whether it works. So run the proof below before a release carries starters: if macOS refuses them, an upgrade goes back by itself, and a first installation fails.

`-` in place of a certificate signs for one Mac alone. The workflow's `macos` proof uses that and runs twice, without starters and with them, so the sandbox can be tried on a Mac of GitHub's before there is a certificate.

## FreeBSD

A system install creates separate service accounts and rc.d scripts. The launcher confines agents in a jail with its own network stack. The platform table requires a completed launch for the X2 claim. A user install provides neither the jail nor separate custody. Capsicum confinement is absent from this build. The system installation and jail still need native validation.
