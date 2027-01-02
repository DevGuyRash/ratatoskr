# First-party component assessments

PRD §22.2 assesses every first-party component on the same six dimensions as a dependency. [DEPENDENCIES.md](DEPENDENCIES.md) covers the external packages. This page is an assessment by the project itself. It is not a §22.4 vetting record: no independent review of any component exists, so every protocol Ratatoskr designed stays `unreviewed`.

## What holds for every component

- **Publisher count.** One party can push first-party code: the owner of the repository, whose commits are signed. The external packages beneath a component add their publishers. The table counts those packages.
- **Maintenance health.** The code dates from October 2026 and has not been released. It has no record of security updates yet. [SECURITY.md](../SECURITY.md) sets the patch window it will be held to.
- **Ownership.** The repository's owner is accountable for every component. No component has a second maintainer, which is the largest maintenance risk here.
- **Unsafe code.** `#![forbid(unsafe_code)]` holds in every crate except `rtk-ffi`, and `cargo xtask unsafe` checks it. No first-party crate contains C or assembly.
- **Fuzzing.** Property tests feed arbitrary and mutated input to the parsers named below, at every `cargo test`. [FUZZING.md](FUZZING.md) lists every parser with the target that feeds it and says how to run a campaign with coverage feedback. No campaign has been run yet.

## Per component

*Packages* counts the external packages reachable from the crate through normal and build dependencies with all features on all six platforms, measured on 23 December 2026 with `cargo metadata --all-features`. One program contains fewer. *Native* names the C and assembly it reaches: aws-lc and ring for TLS, SQLite for storage. In the crates that make no connection of their own, aws-lc and ring come through `rtk-crypto`'s optional S/MIME verification. Lines are those of `src/`.

### Components that hold keys or secrets, or run with privilege

| Component | Privileged position | Code that untrusted input reaches | Lines | Packages | Native |
|---|---|---|---|---|---|
| `rtk-crypto` | Holds every key type and the encrypted key store | Keys, signatures, envelopes, OpenPGP, SSH, S/MIME and passkey inputs. Property tests cover each | 4,300 | 354 | aws-lc, ring |
| `rtk-custodian` | The only component that holds secret values. Signs and injects credentials. Starts the virtual machines for veiled use | Use and ingest requests from local processes, answers from every destination, server messages of SSH, PostgreSQL and git, output of a veiled cell | 24,000 | 625 | aws-lc, ring, SQLite |
| `rtkd-core` | Starts and confines processes. Holds device and role keys. Runs as root for a system install | The local API, configuration, `/proc`, inbound HTTPS for witnesses, ingest and bridge callbacks, release packages | 39,600 | 744 | aws-lc, ring, SQLite |
| `rtkd` | The entry point of all of `rtkd-core`'s roles | Command-line arguments and bootstrap input on standard input | 1,500 | 744 | as `rtkd-core` |
| `rtk-authority` | Holds an organization's issuing keys and passphrase records | Enrollment, handle and revocation requests, external key documents | 7,600 | 530 | aws-lc, ring, SQLite |
| `rtk-mls` | Holds group secrets | MLS messages, key packages and welcomes from any member or broker. Tests mutate valid ones | 2,700 | 372 | aws-lc, ring |
| `rtk-sdk` | Holds a device's keys and history through the crates above | Every message, attachment and bundle a peer or broker sends, after decoding in `rtk-proto` and `rtk-mls` | 60,500 | 672 | aws-lc, ring, SQLite |
| `rtk-ffi` | As `rtk-sdk`, inside another program | Pointers and buffers from the host program. The only crate with `unsafe`: 20 sites. Property tests cover pointers, handles and requests | 1,300 | 744 | aws-lc, ring, SQLite |

### Components that face a network

| Component | Privileged position | Code that untrusted input reaches | Lines | Packages | Native |
|---|---|---|---|---|---|
| `rtk-net` | Opens every outbound connection and decides what may be reached | URLs, DNS answers, TLS, HTTP, WebSocket, mail and Oblivious HTTP from any server | 4,400 | 490 | aws-lc, ring |
| `rtk-broker` | Orders messages. Sees metadata and ciphertext, not content | Every frame and HTTP request of any client or peer broker | 33,000 | 651 | aws-lc, ring, SQLite |
| `rtk-gateway` | Holds the delegate credentials of hosted assistants and sees their plaintext | HTTP, SSE and MCP requests from the internet | 3,600 | 672 | aws-lc, ring, SQLite |
| `rtk-bridges` | Sees the plaintext of bridged conversations. Uses credentials through the custodian | Webhooks, mail and API answers of each platform | 11,800 | 679 | aws-lc, ring, SQLite |
| `rtk-webhooks` | Signs deliveries through the custodian | Inbound webhook headers and bodies, signatures, sink answers | 5,100 | 533 | aws-lc, ring |
| `rtk-links` | Holds link secrets while it makes or opens a link | Link URLs, encrypted boxes, tickets, redemption requests | 6,300 | 576 | aws-lc, ring, SQLite |
| `rtk-calls` | Holds call keys for one epoch. Runs as its own process | RTP, RTCP, SFrame, Opus and SDP from any participant or forwarder | 2,600 | 435 | aws-lc, ring |
| `rtk-kt` | Holds log and witness keys in those roles | Checkpoints, proofs, co-signatures and release records | 4,700 | 368 | aws-lc, ring, SQLite |

### Components that parse or decide, without keys or a network

| Component | Privileged position | Code that untrusted input reaches | Lines | Packages | Native |
|---|---|---|---|---|---|
| `rtk-codec` | None. Every signed byte passes through it | The canonical decoder, on any input | 1,200 | 10 | none |
| `rtk-proto` | None | Every wire structure, bundles and QR parts | 7,000 | 356 | aws-lc, ring |
| `rtk-types` | None. Holds the security bounds | Identifiers and outcome strings | 3,700 | 10 | none |
| `rtk-env` | None. `RTK_FAILPOINTS` in the environment can stop a process at a named point, in release builds too | Failpoint configuration and trace files of the local user | 600 | 57 | none |
| `rtk-identity` | Decides who is admitted | Certificates, handles, revocations, attestations | 9,600 | 365 | aws-lc, ring |
| `rtk-policy` | Decides authority and consent | Capability tokens and consent manifests | 6,600 | 388 | aws-lc, ring |
| `rtk-secrets` | Decides secret use. Never sees a value | Policies, ledgers, charge and register records | 7,200 | 388 | aws-lc, ring |
| `rtk-retention` | Decides burns and holds | Burn, checkpoint and report records | 3,600 | 362 | aws-lc, ring |
| `rtk-delivery` | Decides delivery and whether an effect may run | Coordination, succession and outbound records | 6,100 | 356 | aws-lc, ring |
| `rtk-wake` | Decides wakes | Wake fields of a message header | 1,500 | 10 | none |
| `rtk-labels` | Decides what may be claimed | Peer snapshots, declarations and evidence manifests | 7,400 | 356 | aws-lc, ring |
| `rtk-explain` | None | Text from other members, rendered into diagrams | 2,200 | 397 | aws-lc, ring |
| `rtk-store` | Holds state at rest, without decrypting it | Stored records, S3 answers for the object journal | 4,800 | 428 | aws-lc, ring, SQLite |
| `rtk-store-pg` | As `rtk-store`, in PostgreSQL | Rows from the operator's own server. No property test | 1,700 | 455 | aws-lc, ring, SQLite |
| `rtk-ipc` | Authenticates local callers | Frames and tokens from any local process that reaches the socket | 1,400 | 364 | aws-lc, ring |
| `rtk-api` | None | JSON requests of every surface, event streams | 7,200 | 431 | aws-lc, ring |
| `rtk-wasm` | Runs untrusted extension code under limits | Extension modules, their manifests and every host call they make | 4,100 | 549 | aws-lc, ring |
| `rtk-adapters` | Writes hook files and types into terminals as the user | Terminal screens of the wrapped agent, file-drop entries | 2,200 | 387 | aws-lc, ring, SQLite |

### Local programs and tooling

| Component | Privileged position | Code that untrusted input reaches | Lines | Packages | Native |
|---|---|---|---|---|---|
| `rtk-cli` (`rtk`) | Acts with the user's local token. Passes a secret straight to the custodian | Arguments, files and links the user opens. No property test of its own: the parsers are in the crates it calls | 5,100 | 758 | aws-lc, ring, SQLite |
| `rtk-mcp` | Acts with an agent's local token. Can serve HTTP | MCP requests, OAuth tokens | 2,000 | 758 | aws-lc, ring, SQLite |
| `rtk-harness` | None. Linked into `rtk` for `rtk rehearse`, with the reference adapter fixture | Recorded traces | 18,600 | 747 | aws-lc, ring, SQLite |
| `rtk-testkit`, `rtk-e2e` | Test only. `cargo xtask package` refuses a shipped program that contains the test kit | None in a release | 5,800 | 527 | aws-lc, ring |
| `xtask` | Builds and packages releases. Holds no release key | The dependency sources and tool output of the build machine | 4,400 | 368 | aws-lc, ring |

## What follows from it

The components to review first are `rtk-custodian`, `rtk-crypto` with `rtk-mls`, the sandbox and installer in `rtkd-core`, and `rtk-ffi`. They combine a privileged position with input from someone else. Next come `rtk-broker` and `rtk-gateway`, which take input from the internet.
