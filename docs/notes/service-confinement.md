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

A system install creates separate service accounts and rc.d scripts. The launcher confines agents in a jail with its own network stack. The platform table requires a completed launch for the X2 claim. A user install provides neither the jail nor separate custody. Capsicum confinement is absent from this build. The system installation and jail still need native validation.
