# Fuzzing

The requirement is PRD §22.2 and §22.8: every parser of untrusted input is fuzzed, first-party ones as much as adopted ones. This document lists where bytes from outside are first read, what feeds each place, and how a campaign with coverage feedback is started.

## Two kinds of runs

**In every test run.** `cargo test -p rtk-e2e --test parsers` gives each target below its seeds, every input a campaign ever found, and damaged and random inputs from a fixed generator. It needs no tool and no time budget, and it is part of the ordinary checks. Property tests beside the parsers do the same with more knowledge of the format.

**A campaign.** `cargo xtask fuzz <target> [minutes]` lets AFL++ choose the inputs by the code they reach. It runs on the pinned stable toolchain and links nothing into the project. No campaign has been run yet, so nothing here says how the parsers do under one.

## Starting a campaign

1. Install the driver once: `cargo install cargo-afl --locked`. It needs a C compiler and `make`, and works on Linux and macOS. It is a tool like `cargo-deny`, not a dependency.
2. `cargo xtask fuzz` lists the targets. `cargo xtask fuzz link-box 60` builds the test program with AFL's instrumentation in `target/fuzz`, writes the seeds, and runs for an hour on one processor. Without a number it runs for 60 minutes. The next campaign on the same target continues from the inputs the last one kept in `target/fuzz/corpus`.
3. Before a release, run each target for at least eight hours, and again after a change to its parser. That is a rule of thumb rather than a measured figure: extend a campaign that still reports new paths in its last hour.

## What a finding becomes

The command copies each input that crashed or hung the parser to `crates/rtk-e2e/tests/parsers/found/<target>/`, named by its SHA-256, and fails. From then on the ordinary test fails on that input until the parser is repaired. Commit the file with the repair: it stays as a regression test. Treat it as a vulnerability first (`SECURITY.md`), since a stranger can send it. Look at the input before committing it: the fuzzer starts from the seeds in this repository, so it holds nothing private unless you gave it a corpus of your own.

## Targets

Each is one function in `crates/rtk-e2e/tests/parsers/`. The test fails when this table and the targets differ.

| Target | Where the bytes come from | What reads them | Property tests beside it |
| --- | --- | --- | --- |
| `wire-frame` | broker, client, partner broker | `Frame::decode` and the bodies behind it, `PeerMessage::decode` | `rtk-proto/tests/properties.rs`, `rtk-broker` |
| `wire-record` | any signer | the codec, signed records, journal and identity records, retention feed, succession | `rtk-proto`, `rtk-identity`, `rtk-retention`, `rtk-delivery` |
| `message-body` | a member of the space | `SealedBody`, `ClearMessage`, derived content, reports, sealed webhook events | `rtk-proto`, `rtk-sdk`, `rtk-retention` |
| `group-message` | a member, through the broker | MLS envelopes, Welcomes and policies; the broker's own reading of them | `rtk-mls`, `rtk-broker/tests/mls_framing.rs` |
| `bundle` | a file, a QR code | `UnverifiedBundle`, `QrPart`, `QrReassembly` | `rtk-proto/tests/properties.rs` |
| `session-event` | broker, gateway | `SseDecoder` | `rtk-api` |
| `json-value` | a member, a tool's arguments | the SDK's JSON values, `Decimal`, operation arguments | `rtk-sdk`, `rtk-proto/tests/json.rs` |
| `link-address` | whoever sends a link | link addresses, fragments, locators, origins, credentials, ticket handoffs | `rtk-links`, `rtk-net` |
| `link-box` | the host of a link, its creator | age files, link boxes, drop boxes, ticket boxes, passphrase headers, receiver files | `rtk-links/tests/boxes_locators.rs` |
| `link-answer` | the host of a link, a shortener | snapshots, ticket submissions and answers, admission handles, notifications, expiry | `rtk-links` |
| `webhook-request` | the internet | HTTP message signatures, Standard Webhooks headers and bodies | `rtk-webhooks` |
| `webhook-record` | the internet, a store | selectors, signature headers, timestamps, CloudEvents, frozen events, replay caches | `rtk-webhooks` |
| `bridge-event` | Slack, GitHub, Discord, Telnyx | the signed request and the event in it, its text and its files | `rtk-bridges` |
| `bridge-teams` | Teams | published keys, the bearer token, the activity | `rtk-bridges` |
| `bridge-mail` | a mail sender | `ReceivedMail`: headers, MIME, charsets, OpenPGP parts | `rtk-bridges` |
| `bridge-voice` | the telephone provider | call events and media frames | `rtk-bridges` |
| `bridge-answer` | every platform's API | the identifiers of a sent post, links to files | `rtk-bridges` |
| `gateway-request` | a hosted agent | authorization header, JSON-RPC body | `rtk-gateway` |
| `local-api` | a local program, and the daemon toward its client | all operations' requests and responses | `rtk-api` |
| `mcp-message` | the agent's MCP client | `McpServer::handle` | none |
| `provider-answer` | every provider an adapter calls | `BoundAdapter::finish` of all operations | `acme-http`, LLM, git, AWS and issuer answers in `rtk-custodian` |
| `custodian-call` | the gate, a policy's author, a contained program | gate and ingest calls and answers, `PolicyBundle`, `sidecar::check_request` | `rtk-custodian` |
| `foreign-signature` | whoever brings a key | OpenSSH, OpenPGP, S/MIME, passkeys, TLS certificates and keys | `rtk-crypto`, `rtk-net` |
| `log-note` | a transparency log, a witness | checkpoints, notes, witness requests | `rtk-kt/tests/kt.rs` |
| `extension-module` | an extension's publisher | the WebAssembly module and its imports, the messages of its process | `rtk-wasm` |
| `call-description` | a peer, the forwarder | SDP offers and answers, the media process's messages | `rtk-calls` |
| `configuration` | an operator, a connection file, text pasted from another device | the configuration of daemon, bridge, broker and gateway, `Connection`, device texts | `rtkd-core` (daemon only) |
| `release-package` | the release channel, an operator | `ReleasePackage`, `ReleaseConfiguration` | none |
| `program-hooks` | another program's settings files | `hooks::inspect` | none |

## Read inside a crate

These have no public entry that takes the bytes alone, or none that a crate without `unsafe` may call, so property tests of their own crate feed them.

| Where the bytes come from | What reads them | Test |
| --- | --- | --- |
| A git server | `rtk-custodian/src/adapter/git.rs`: `refs`, `pack` | in that file |
| Slack, GitHub and the other platforms' APIs | `rtk-custodian/src/adapter/platform/transfer.rs`: the replies of posts and file uploads | in that file |
| Telegram's API | `rtk-custodian/src/adapter/platform/telegram.rs`: `moved` | in that file |
| A Matrix homeserver | `rtk-bridges/src/transport/poll.rs`: `Known::admit_active` | in that file |
| An OpenID provider, through a browser | `rtkd-core/src/oidc.rs`: the ID token's header and claims | in that file |
| A PostgreSQL server | `rtk-custodian/src/adapter/postgres.rs`: its messages, `Challenge` | in that file, `rtk-custodian/tests/pass2.rs` |
| An agent's virtual machine | `rtkd-core/src/sandbox/link.rs`: `read`, `Link::dispatch` | in that file |
| A model provider | `rtk-custodian/src/adapter/llm.rs`: `stream_response` | in that file |
| A browser's return to the local callback | `rtkd-core`: the callback request | in `oidc.rs` |
| Encoded audio, before the codec | `rtk-calls/src/audio.rs` | `rtk-calls/tests` |
| The program that embeds the C ABI | `rtk-ffi/src/lib.rs`: pointers, handles and requests | `rtk-ffi/tests/parsers.rs` |

## Read by someone else's parser

HTTP heads and WebSocket frames are read by `hyper`, `h2` and `tungstenite`, TLS records by `rustls`, SSH by `russh`, and packets of a call by `str0m`. Their own projects fuzz them or not, as `docs/DEPENDENCIES.md` records for each. The bodies and headers they hand over are in the tables above. The encrypted events of a Matrix room that a relay-sealed bridge receives are read by `matrix-sdk-crypto` and `vodozemac`, in the custodian (`rtk-custodian/src/adapter/platform/sealed.rs`).

The differential campaign of §16.8 is a condition for an interpreter of the project's own. There is none: `select_runtime("first-party")` refuses with `Error::InterpreterGate`, and `rtk-labels` accepts no evidence for one without a completed campaign. The two adopted interpreters run the same corpus against each other in `rtk-wasm/tests/runtime.rs`.
