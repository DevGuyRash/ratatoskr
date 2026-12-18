# Follow-ups

This register separates resolved review findings from remaining implementation and deployment work.

## Resolved findings

- **CLI R3**. The operator supplies an independently authenticated public bundle to `rtk install --kt-trust`. `rtk-cli/tests/open.rs` installs the pins before exercising direct and OHTTP opens. `rtk-kt/tests/kt.rs` checks witness independence, duplicate keys and names.
- **Identity N24 and retention V4/V6**. `rtk-identity/tests/bindings.rs` covers all four refused renewal variants. `rtk-retention/tests/derivatives.rs` pins the digit-bearing principal ID, backslash and four Hangul filler escapes.
- **Secrets n6, N06, N07, N39 and N50**. `lifecycle.rs` checks that the current lineage appears last even when it has the smallest version ID. `accounting.rs`, `use_paths.rs` and `epochs.rs` check state after refused reservations, grants and anchored commits.
- **Secrets N3–N6**. The signed carry basis and refusal hold are documented in `rtk-secrets/README.md`. `use_paths.rs` exercises separate custodian states, discarded spend, later generations of transferred slices and restored slices.
- **Store N9–N12**. The immutable dedup index bounds orphan traversal. Independent object journals require conditional head write access even for readers because retry and restore inspect the retained head before any append. An unverified lock must be repaired under the current ETag and verified before returning the head. A concurrent writer may be fenced once. Local-only writes need no response ETag. Tests compare 4 and 4,000 entries and cover two consecutive no-tag writes.
- **Testkit N1–N3**. `rtk-testkit/tests/canary.rs` checks unique matches across buffers, streams and directory scans, and distinguishes unreadable entries from readable mode-zero files. The scanner documentation states the minimum size for embedded base64 at all alignments.
- **Daemon keeper cleanup**. `rtkd-core/src/sandbox.rs` retains the parent directory and removes the mountpoint by relative name. `sandbox_lifetime_follows_the_process` checks a private temporary directory after reaping the keeper.
- **Network N1**. HTTP/2 uses private transport progress for connection setup. The caller sees the request acceptance and response status through its own progress object. `rtk-net/tests/http2.rs` checks both sides of request acceptance, including cancellation and deadlines.
- **Link disclosure receipts**. The creator, broker and importing L3 gateway bind the link ID when they replay the disclosure. The serving transaction enforces one link per ledger ID. `rtk-links/tests/roundtrip.rs` records a real redemption observation on the live and restored ledgers and checks that the broker observation leaves the endpoint state unchanged.

## Integration and evidence

- [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html) blocks release. RustSec recommends `crypto-bigint` 0.7.9 or later. Both `cx448` 0.1.1 and `elliptic-curve` 0.13.8 require the 0.5 series. The published `pgp` 0.22.1 still requires both parents and `opaque-ke` 4.0.1 still needs the old elliptic-curve series. Recheck with `cargo tree --locked --workspace --all-features -i crypto-bigint@0.5.5` after upstream updates.
- [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) also blocks the version check. The pinned stable compiler follows RustSec’s workaround for `curve25519-dalek` 4.1.3 on x86-64. Keep the stable pin and the advisory gate. A patched graph needs 5.1.0 or later throughout, including the paths through OpenPGP, OPAQUE and the MLS provider. Check with `cargo tree --locked --workspace --all-features -i curve25519-dalek@4.1.3`. Integration requires a passing `cargo xtask ci`.
- The [harness](../crates/rtk-harness/README.md) separates joint observations from implementation evidence. Rehearsals alone cannot establish native isolation, external provider delivery, the full PostgreSQL fault matrix or production capacity.
- On Windows 11 x64, the pinned Rust 1.98.1 MSVC workspace check passed at `b1e60640`. The CLI, MCP and plugin tests exercised a shared daemon and the standalone gateway ran on SQLite and PostgreSQL. The workspace run at that revision failed checks for PostgreSQL restart, broker shutdown and coverage stack size. The PostgreSQL restart fixture now handles Windows port conflicts. The affected discovery test passed on both stores at `e59febdd`. An aggregate Windows pass remains unverified.
- For a native rerun, use a disposable checkout and an ordinary account. In x64 Developer PowerShell set `$env:AWS_LC_SYS_PREBUILT_NASM = '1'` and point `$env:RTK_PG_BIN` at the PostgreSQL 18 server binaries. Use a Git checkout with history. Run `cargo fetch --locked` and install `cargo-deny`. Put `age.exe`, `age-keygen.exe`, `openssl.exe`, `sleep.exe` and a TLS 1.3 capable `curl.exe` on the test path. Set `$env:TAR` to the full path of GNU tar, for example `"$env:ProgramFiles\Git\usr\bin\tar.exe"` with Git for Windows. The `b1e60640` deposit test executable also passed a separate run with curl 8.24.0 (LibreSSL) and age 1.4.0. Run `cargo check --workspace --all-targets --locked` and `cargo test --workspace --locked --no-fail-fast`. Check for aborted executables and count only tests that ran. Several Unix-only suites report zero tests on Windows, including the Linux process workloads and MCP lifecycle tests.
- The [process suite](../crates/rtk-e2e/README.md#capacity-workloads) lists each W1–W8 command and the hardware requirements. A release build on a shared machine can expose problems but cannot certify the reference host.
- The [CLI](../crates/rtk-cli/README.md#receive-encrypted-member-deliveries) supports verified encrypted member delivery. Daemon dispatch still needs services for other webhook registrations, rotation and redrive. Email registration and isolated transport tests leave the credential-bound daemon sender and real destination delivery unverified.

## rtk-identity

- **PRD question (recovery signer)**: the PRD's principal key was ruled to be the recovery signer (rotation needs the old signer and one active device, §4.5). The PRD gives no mechanism for replacing a *lost* recovery signer while devices remain; the existing recovery-event machinery has no replacement-signer payload. Decide whether a device-signed replacement with an objection window (vetoable by any other device) is intended before building one.

## rtk-authority

Source reviews: `.git/review1-gpt-w2-authority.md` (round 1; F1 and F2 were left open by decision, their owners named below), `.git/review2-gpt-w2-authority.md` (round 2) and `.git/review3-gpt-w2-authority.md` (round 3).

The daemon role serves tickets, device codes, org-managed and first-human enrollment, the status monitor and OPAQUE through the local API (`POST /v1/authority`).

- **F1, headless enrollment and installation**. The [native enrollment path](../crates/rtkd-core/README.md#headless-enrollment) uses a separately supervised broker, a signed human decision on a different device and an authenticated device poll. The [authority process test](../crates/rtk-e2e/tests/authority.rs) drives the CLI and a broker session with separate state directories. Physical channel separation and independent ceremony usability review still need external evidence. The [directory test](../crates/rtk-sdk/tests/links.rs) reads the admitting organization from a signed card, and the [membership test](../crates/rtk-sdk/tests/label_runtime.rs) checks the label after a managed agent joins.
- **F1, cross-principal first admission**. The authority now signs a confirmation of the approving key and exact signed first certificate for device-code and parent-ticket enrollments. It journals that confirmation with the agent’s KT entry. The SDK checks the pinned log, principal lookup and authority signature when installing the device. The broker verifies the approval without adding the human to the agent’s device set. [Authority process tests](../crates/rtk-e2e/tests/authority.rs) exercise installation, a handle change, restart and an authenticated SDK session. Older entries lacking the confirmation cannot bootstrap a sponsored session. This protocol still needs independent review under §22.4.
- **F1, cards and explain**. The key list and key explanation now read the supervised monitor when its authority certificate matches the endpoint. An unavailable or differently configured role cannot provide these observations. Journaled revocations take precedence over a live poll, and fresh witnessed KT evidence is still required separately. The process test checks the monitor read, stale state and a mismatched certificate.
- **F2, OPAQUE bridge sessions (ID-4.11-OPAQUE, partial)**. The [Unix bridge](../crates/rtkd-core/README.md#bridge-web-sessions) now consumes the human web credential and checks the current session with the authority on each request. The [process test](../crates/rtk-e2e/tests/authority.rs) checks sign-in, session lookup, isolated sign-out, backup and gateway separation, registration replacement and authority restart. The daemon checks the signed-in principal against the saved notification owner and returns only the settings for that registration and platform. The test registers and removes notices through the endpoint API before the bridge reads the preferences. Live platform actions remain unproven. The gateway remains a separate component.
- **Supervised authority operations**. Signed handle changes and lookups, re-identification and vetoes, manifest review and co-signing, and the verifier calls now use the [authority role](../crates/rtkd-core/README.md#authority-service). The daemon process tests cover retirement, a replacement enrollment with an objection, approval with a separate confirmation, and an operator-run verifier through restart. Multi-party verifier handover is exercised in the authority library. A distributed deployment remains unproven.
- **Legacy status watches** (`monitor.rs`): a watch registered by a build without the polling index is not enumerated by `monitor_page` until its binding is renewed, and a watch registered without its OpenPGP certificate (`monitor_binding` rather than `register_monitor`) accepts a certificate-carrying revocation but not a standalone signature. No shipped build stored either, because the role did not exist; renew any such binding with `register_monitor`.
- **Private frame and derivation buffers**. The workspace enables the `zeroize` features of `hmac` and `sha2` for the SHA-256 states used in enrollment. The daemon wipes private frames it owns exclusively. Transport buffers shared with hyper, HKDF temporaries and compiler-generated stack copies remain outside that guarantee.
- **Backups past one frame** (`rtk-authority` `MAX_ENCRYPTED_BACKUP`, `rtkd-core`): a backup crosses the 1 MiB IPC frame in one piece each way, so the limit is 960 KiB. A larger limit needs a chunked upload and retrieval protocol with its own authenticated read handle; the PRD sets no backup size.

## rtk-broker

Source reviews: `.git/verify-final-w3-rtk-broker.md` and `.git/verify-final-w3-rtk-broker-minor.md`. The final minor round resolved N1–N6 and P1–P2. The earlier APNs HTTP/2 item from `.git/review-c-ipc-net.md` is also resolved by the provider implementation and conforming HTTP/2 fixture.

- **W2 capacity evidence** (`THROUGHPUT.md`, `rtk-e2e`): the live fan-out and catch-up regressions prove bounded batching and reduced durable commit counts, not PRD §15.3 W2's sustained 15,000 recipient deliveries/s, bounded memory or latency in other spaces. Run the complete workload on named reference hardware and storage before making a capacity claim; per-recipient reads and writes remain proportional to fan-out.
- **Federation test storage latency** (`tests/federation.rs`): snapshot replay now completes the authority handshake explicitly and waits for both peers with Tokio time held stationary, so 1,050 sequential durable commits are not a 30-second performance assertion. The testkit's separate five-minute deadlock guard still requires storage to make progress. These replay and checkpoint regressions do not certify PRD §15.3 W5 latency on reference hardware.

## rtk-sdk

Source reviews: `.git/verify-final-w3-rtk-sdk.md` and `.git/verify-final-w3-rtk-sdk-r7.md`. Round 7 resolved N1–N2, M1–M3 and the W1 feature-map documentation advisory; the accepted declines leave the following future obligations.

- **Pre-distribution record-version boundary** (source review `.git/verify-w1-labels-r2.md`, §3/N5; ARCHITECTURE §4.2): earlier development/test stores containing `space`, `join`, `airlock`, `gateway-inventory` or `admission-data` records without the `sdk-record-version` marker are refused with `capability-absent` before MLS or partial space state is loaded. No migration is provided: identity keys remain in the key store, but the old space store is unusable until it is deliberately discarded. Revisit this decision before any build is distributed; subsequent incompatible layout changes then need a real data migration, which the single global `RECORD_VERSION` marker does not provide. The signed `RoleBinding` record and its KT attribute gained the role `mail-encryption` (`BindingRole::MailEncryption`, PRD §4.11, §17.6): a build without it refuses a binding or KT entry that names it, so builds must agree on it before distribution. The sealed bridge attachment announcement's `Approved` record gained `relay_certificate` (the attacher's armored OpenPGP certificate for relay-sealed mail; never in the public declaration), and `bridge.attach` (contract 3) takes it as `relay_certificate`: a bridge of an earlier build cannot decode a newer announcement.
- **W1 fleet certification** (`rtk-e2e`, `docs/feature-map-b.md`): the SDK's WSS session test proves wake delivery, message content and all three receipts under a hang watchdog. PRD §15.3 W1 requires fleet p99 with 300 active and 5,000 dormant agents, 200 spaces and 20 messages/s on published reference hardware with the build and configuration named. The feature map now assigns that measurement to the fleet benchmark; no per-message debug timing result certifies W1.
- **W2 recipient capacity**. The SDK indexes recorded device owners on a cold lookup and invalidates the index on peer changes. A hit still reads and checks the selected principal. Release measurements at 300 members and 50 messages/s are outstanding.

## rtk-secrets

- **Operator-created bridge credential**. PRD §17.3 and §17.5 give a bridge its platform credential as a handle used through its custodian's bound adapters, created by the operator. This assembly cannot do that: `secret.put` seals only to the importer's own custodian (other recipients are refused `not-admitted`), `secret.relay` is `capability-absent` because recipient custodian keys are neither published to nor read from KT, and every use path needs the creator's local policy record. Until recipient custodian keys are in KT and a recipient-side use path exists, the operator administers the provisioning space and grants the bridge only `secret:create` and `secret:use` by an ordinary role grant (§12.1), and the bridge imports the value and holds the handle (rtkd-core `tests/bridge_workers.rs`).

## rtk-custodian

Source reviews: `.git/review-rtk-custodian-fixes-claude.md` n3, `.git/verify-final-w3-rtk-custodian.md` “n3 decline (issuer scope evidence): justified”, and `.git/verify-final-w3-rtk-custodian-r3.md` (merge verdict).

- **PRD reading note (declined n3, twin issuer identity/scope evidence)**: PRD §7.11 MRA-2 defines a twin as the same principal with identical issuer-enforced scope and requires fallback to MRA-3 when no distinct independent twin exists. An authenticated token reply without subject or scope evidence does not prove those conditions; omitted OAuth fields must not be inferred from the request to label the pair twin-gated. Keep the safe MRA-3 fallback unless authenticated equality is established. The claimed recipient-availability defect was also disproved: `issuer-scope/` records are global within a shared deployment (`keys.rs::global_record`), not confined to the exchanging member. Commit `fd0736c` covers absent subject, absent scope and mismatched scope; this is a documented PRD reading, not an outstanding implementation defect.

## rtk-calls

Source review: `.git/review-c-calls-audio.md`, with fix dispositions in `.git/worktrees/c-calls-audio/fix-report.md`. The fix round resolved M1, m1–m4 and n1–n3; the orchestrator verified the timing regression (mutant fails 3/3, real implementation passes 3/3). Wave-4a integration corrected n4's stale codec note and process-test timing references. The remaining evidence limitation from m1 is non-blocking.

- **m1 allocation-guard evidence** (`src/signaling.rs`, `check_size`): the new ingress tests pin context binding and the SDP bounds, but do not independently prove the frame-size check's pre-decode allocation effect because the SDP bound rejects the same oversized inputs. Retain this as an accepted coverage gap; any future allocation probe must distinguish pre-decode rejection from the later SDP refusal.

## Remaining test timing budgets

Source: the test-robustness worker's original audit, preserved in `.git/worktrees/fix-test-robustness/codex-fix-last.md`; `.git/worktrees/fix-test-robustness/fix-report.md` now contains the later U1–U3 fix report. `.git/verify-final-fix-test-robustness.md` confirms the audit. The following budgets were outside that worker's assigned crates. Review them in their owners without weakening the behavior they prove; these are risks, not observed failures in this integration.

| Location | Budget and risk assessment |
|---|---|
| `rtk-crypto/passphrases.rs:121,134` | 500 ms rejection budget; high risk of false failures from CPU scheduling. |
| `rtk-crypto/pool.rs:104` | 10 s channel watchdog; moderate risk under worker starvation. |
| `rtk-env/failpoints.rs:123,125` | 60 ms minimum sleep assertion; low load sensitivity because it has no upper bound. |
| `rtk-ipc/ipc.rs:99,172,293,438` | 100 ms accept/EOF checks, 1 s disconnect check, and handshake deadline plus 1 s; high scheduling sensitivity for the short bounds. |
| `rtk-store/sqlite_writer.rs:42` | 2 s reader-response watchdog; scheduling or storage stalls can cause false failures. |
| `rtk-store/common/cancellation.rs:40,81` | 3 s notification watchdogs; event ordering is explicit, but readiness remains load-sensitive. |
| `rtk-store/common/commit_races.rs:141` | 5 s for concurrent durable operations; high fsync/scheduling sensitivity. |
| `rtk-store/common/process_fence.rs:90`; `rtk-store/crash.rs:60` | 20 s and 10 s child-progress watchdogs; moderate process-start/storage sensitivity. |
| `rtk-store-pg/topology.rs:115,121` | 200 ms negative commit window and 10 s recovery bound; an unscheduled commit can satisfy the negative assertion, and slow recovery can fail the upper bound. |
| `rtk-store-pg/transaction_cleanup.rs:31` | 2 s outer timeout with a 1 s PostgreSQL lock timeout; high sensitivity to delayed rollback/lock cleanup. |
| `rtk-adapters/pty_runtime/mod.rs:72,86,209` | 5 s connection/read waits and a less-than-2 s drop assertion; process scheduling can cause false failures. |
| `rtk-adapters/pty_safety.rs:20` | 3 s adversarial matcher budget; CPU contention can resemble an algorithmic regression. |
| `rtk-adapters/activation.rs:306,395,399` | 5 s child exit, less-than-1 s polling, and 2 s completion bounds; the short bounds are scheduling-sensitive. |
| `rtk-net/transports.rs:471,482` | Exact five-second equality with paused time; low host sensitivity, but susceptible to timer-rounding assumptions. |
| `rtk-net/transports.rs:513,518,531,533` | Real I/O followed by 12 s + 8 s advances and a 20–21 s assertion; mixed-clock setup and automatic advancement can distort the budget. |
| `rtk-net/transports.rs:736` | 3 s advance before resuming real time for address fallback; remaining connection time can race scheduling. |
| `rtk-net/transports.rs:1004` | Advance exactly five seconds, then poll once; high risk from millisecond rounding and timer-driver progress. |
| `rtk-net/transports.rs:1114,1124` | 10 s lifetime probe and exact 60 s idle-budget advance; rounding/automatic-advance assumptions remain. |
| `rtk-net/acme.rs:247` | Advance exactly the five-second renewal budget while using real I/O; rounding and automatic advancement remain risks. |
| `rtk-net/common/mod.rs:175` | 10 s task-join watchdog; moderate scheduling sensitivity. |
| `rtk-wasm/lifecycle.rs:247,259,273,706` | 40 ms invocation budget checked against a 2 s wall bound, plus 2 s readiness waits; CPU/worker contention can cause false failures. |
| `rtk-wasm/process.rs:108,164,236,446,451,471,478` | 3 s socket reads, 2–10 s process waits, 100 ms collection, and a 40 ms negative shutdown window; short response bounds and unobserved shutdown progress are high risk. |
| `rtk-wasm/common/mod.rs:171,183` | 10 s supervision and 30 s child shutdown bounds; moderate process/scheduling sensitivity. |
| `rtk-calls/processes.rs:46,62,161,188,288,306,398,434,483,501,674,695` | 3/5/10 s readiness, audio-progress, socket and shutdown waits, some polling real sleeps; moderate scheduling sensitivity. Locations refreshed after the real Opus audio integration. |
| `rtk-calls/processes.rs:640,649` | Active/silent arrival-phase medians must differ by less than 750 µs with an injected 1 ms active-encode cost, inside a 30 s watchdog; this real-process regression detects voice-dependent transmit timing but remains sensitive to OS scheduling and overload. |

The calls transport, denial and media tests use `Instant::now()` as a base for explicit simulated instants; deterministic `ManualClock.advance` inputs and label-state advances are excluded from this list. Locations refer to each crate’s `tests/` directory and the worker’s audited line numbers, except the calls process locations refreshed during wave-4a integration.

## d-svc review dispositions

Source review: `.git/verify-final-d-svc.md`. The service-operation, transfer, diagnostics, directory, notify and approval findings are implemented on `fix/d-svc`; the commit IDs and validation are recorded in `fix2-report.md`.

- **S1 residual interpretation (declined):** `introduction.send` takes a named source space and introduces one known principal to a recipient who is a member of that space. Its no-shared-space direct-message flow is the existing `open_direct` invitation and airlock path (§6.11 and §12.9), so adding a second broker mailbox to this operation would change the DTO's named-space semantics and duplicate that flow.

- **Bridge gate disposition:** `bridge.*` remains `capability-absent` until the evidence manifest contains the §25 E3 `IngestMirror` milestone. Email notification registration has a separate milestone. The daemon still needs a sender that resolves the recipient’s delivery destination and uses the provider credential through the custodian.
