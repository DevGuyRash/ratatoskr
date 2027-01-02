# End-to-end tests

Run the suite as an ordinary user on Linux with the workspace toolchain and PostgreSQL 18 server utilities on `PATH` or in `RTK_PG_BIN`. The [test kit](../rtk-testkit/README.md) builds the locked executables, provisions temporary stores and isolates the child processes. Use a local `TMPDIR` with low fsync latency. The daemon enforces its ordinary deadlines during the tests.

```sh
cargo test --locked -p rtk-e2e --no-fail-fast
```

To run one suite, add `--test` and the name in the first column. For example, `cargo test --locked -p rtk-e2e --test scenarios canonical_` runs the canonical SQLite and PostgreSQL scenarios.

| Suite | What crosses the process boundary |
|---|---|
| [scenarios](tests/scenarios.rs) | CLI, API and MCP responses, enrollment, remote TLS attachment, message and reply delivery, request claims and results, burn, web locators, gateway access and revocation, broker journal crashes and recovery |
| [authority](tests/authority.rs) | Ticket and device-code enrollment, organization-managed devices, binding status, OPAQUE sessions and backup retrieval, authority restart and fencing |
| [boundaries](tests/boundaries.rs) | Custodian import, confirmation, use, output filtering, revocation, sequenced budgets, media review gates and restart at three bootstrap boundaries |
| [host_sees](tests/host_sees.rs) | PRD §3.3 and AT-A1 on SQLite and PostgreSQL. Three members check the same retained MLS epoch derivatives, including the exporter, after a membership commit. OpenMLS discards the intermediate epoch secret. Checks planted values in attempted SDK submissions, broker rows, surviving files and captured output. Checks selected reply, mention and locator associations within individual records. Does not cover every encoding, sequence-only references, transient storage or transport changes. |
| [calls](tests/calls.rs) | A call served by the shipped `rtkd` through its media processes against a standalone broker, withdrawal of a killed media process, and the end of a call whose daemon was killed |
| [links](tests/links.rs) | One-use and passphrase-protected pastes, drop box creation and screening of deposits |
| [delivery_coordination](tests/delivery_coordination.rs) | Durable decisions and disputes, commit and reveal, cancellation, claim fencing and summaries |
| [fork_attachments](tests/fork_attachments.rs) | Locator resolution across SDK, API and CLI, locator explanation, refused hybrid profiles and excessive KT staleness through CLI, API, preflight, templates and forks, held attachment uploads and restart on both stores |
| [labels](tests/labels.rs) | Label history, signed destination policy, retirement and configuration changes across restarts |
| [kt_retention](tests/kt_retention.rs) and [journal_witness](tests/journal_witness.rs) | Key transparency, retention, independent witnesses, retained heads, mirror regression and outage reporting |
| [evidence_gap](tests/evidence_gap.rs) | A restored broker's evidence-gap mark, an ordinary restart, and a token that cannot settle the marked effect |
| [network_lifecycle](tests/network_lifecycle.rs) | Certificate issuance, renewal, replacement, restart and relay failure |
| [release_channel](tests/release_channel.rs) | Native installer verification of delivered bytes and persisted downgrade authority |
| [system_install](tests/system_install.rs) | The Linux system install and its SC-2 custodian in a disposable guest: installation, credentials, a veiled use, workers that notice and mirror by themselves, attacks, damage, restart, upgrade and removal |
| [system_install_macos](tests/system_install_macos.rs) | The macOS system install and its SC-2 custodian on a Mac nobody uses, as GitHub's are: installation, a secret's use, attacks, damage, upgrade and removal. GitHub runs it without and with the services' [signed starters](../../docs/notes/service-confinement.md#macos). It runs only with `RTK_PROVE_ON_THIS_MAC=1` and assumes [passwordless sudo for the job account alone](../rtkd-core/README.md#macos-system-install). A trial with System Integrity Protection off cannot verify operation with it enabled. A pass writes `target/system-install-proof-macos.json`. It has not passed yet |
| [remote_custodian](tests/remote_custodian.rs) | A custodian on another machine, for which a disposable guest stands: setup, SC-1 and its absence on the same machine, a signing key put there from a second computer, its use and its end |
| [wording](tests/wording.rs) | Appendix F wording in CLI strings, rendered labels and six counterexamples |

## Scripted agent qualification

The [class contracts](../../xtask/src/evidence/reach.rs) bind each required success and failure journey to its workspace test program. The standing CI suite runs [links](tests/links.rs) for R0 and R2 and [gateway](tests/gateway.rs) plus the [gateway process test](../rtk-gateway/tests/process.rs) for R1. The local SC-3 refusal cannot qualify as a successful handle use. R1 also requires `standalone_gateway_with_handle::sqlite` of the gateway process test, which uses a handle at a custodian on another machine.

Read `xtask-results/tested-agents.json` after CI. It lists the contracts, test executable hashes, qualified scripted clients and missing observations. Each case must pass once in its own program. An unsuccessful CI join withholds all qualifications. The signed `agents-evidence.json` records one implementation result per class for the test bundle. The bundle hash covers the compact JSON encoding of the report's `bundle` object. Release binaries retain their own evidence requirements. No result qualifies a hosted tool or establishes its browser or network policy.

## Interpreting the results

The [canonical scenarios](tests/support/daemon.rs) use one broker. The [journal tests](tests/support/journals.rs) cover crashes and lost evidence. For both SQLite and PostgreSQL, E2 and E3 attempts are interrupted before append, after append, after the domain write and after apply. The tests inspect durable rows before restart and check both retries against the original attempt ID and the single retained position. The [SDK process tests](../rtk-sdk/tests/effects.rs) abort a child executor at PB1 through PB5 for E2 and both E3 stances, on both database backends. They keep the external HTTPS service alive and check its counters across two recovery calls. They use the SDK test broker, including a WSS child connection. Full cross-principal execution of E1, E2 and E3 with the deployed broker under every restoration schedule still needs separate evidence. The [rehearsal harness](../rtk-harness/README.md) describes which failures it can reproduce deterministically.

The secret tests use provisioned policies, a confirming device and controlled services for successful uses. They also check refusal on an unconfined installation and refusal of relay without authenticated recipient custody. The gateway tests check authorized plaintext and scan broker storage and captures for a canary. Those scans cover the exercised paths only.

The [workloads](tests/support/workloads.rs) run on both stores. W1 checks ordered delivery to a small fleet. W2 checks catch-up under queue pressure. W3 checks churn, stale epochs and retries. W4 checks coalesced wake grants. Separate ordinary tests exercise the sender and recipient budgets, daemon activation and W6 sinks below. W5 checks journal recovery and deduplication after a broker kill. It also measures attempt and authority acknowledgments on an established connection. The [PRD §15.3](../../context/PRD.md) capacity targets require separate measurements on named release hardware.

## Proofs in a guest

[system_install](tests/system_install.rs) needs root, distinct accounts and systemd, so it boots a disposable QEMU/KVM guest as an ordinary user. The guest runs the host's own kernel image and read-only `/usr` over 9p, keeps every write in memory, has no network, and is gone when the test ends. It needs `/dev/kvm`, `qemu-system-x86_64`, `cpio`, systemd and a readable `/usr/lib/modules/<version>/vmlinuz` with its 9p modules; `RTK_GUEST_KERNEL=<version>` picks one. Without them the test fails, unless `RTK_ALLOW_SKIP_GUEST=1` accepts a run that leaves SC-2 unproven.

A base installs the services and brings them to SC-2. The parts `custody`, `veiled`, `upgrades`, `organization` and `removal` then each start from what the base left, and `journey` from an empty machine, two guests at a time. While you work on one, name it after `--`: only that part runs, on the base an earlier run left for the same builds of `rtkd`, `rtk-broker` and `rtk-cell-init`. That proves nothing by itself.

A part that does not pass yet goes into `OPEN`: it runs only by name, and the proof lists it under `not_covered`. There is none now.

A passing run of all of it writes `target/system-install-proof.json`, which names the build it proved. The `release-records` tool turns that into the records an installation needs, signed by whoever ships the build:

```sh
cargo test --locked -p rtk-e2e --test system_install
cargo run --locked -p rtk-e2e --example release-records -- trust DESK OUTPUT
cargo run --locked -p rtk-e2e --example release-records -- sign DESK VERSION target/debug/rtkd target/system-install-proof.json OUTPUT CELL-INIT
```

[remote_custodian](tests/remote_custodian.rs) boots the same guest as a second machine with one forwarded port, and writes `target/remote-custodian-proof.json`. Its two external unlock tests need Ubuntu packages `opensc`, `libsofthsm2`, `libsecret-tools`, `gnome-keyring` and `dbus-daemon` in the shared system. They exercise software implementations only. Sign its record the same way, without the cell init, and give `release-trust.rce` and `conformance.rce` to `rtkd remote-custodian init`. A guest is run by this host, so the test shows that the parts work between two kernels, not that such a guest separates anything.

Each proof covers only those exact bytes. With `RTK_GUEST_SHORT_RTKD=1` the guest gets `rtkd` without its symbols, which is much faster to read for a debug build; such a proof is of that other file, and `release-records` and `rtkd release sign-conformance` refuse it for yours. A release build needs its own run, with `--release` and `target/release/rtkd`. The guest is one kernel and one systemd version with no security module, desktop session or package manager; a run on a real host must still confirm the installation there.

## Native restart and failover drills

Run `cargo test --locked -p rtk-e2e --test first_use native_user_restart_and_retry -- --exact` on Linux, macOS or Windows. Two agent identities on one daemon start from empty user state, check SC-3, CC-3 and X1 for the daemon gate, exchange a direct message, restart, retry with the original key and check delivery in both directions. Linux runs the case in the workspace suite. The full macOS and Windows jobs select it explicitly. This single journey does not establish the complete cross-platform runtime suite.

Run `cargo test --locked -p rtk-e2e --test postgres_scale acknowledged_work_survives_a_new_sequencer_and_primary -- --exact` on a Unix host with the testkit PostgreSQL binaries. The drill transfers a space after broker death, promotes a synchronous replica, retries acknowledged writes and checks the original ciphertext, claim and next sequence. It uses the W7 components without its fleet or timing requirements. Certificate renewal failure already has a [separate driver](tests/network_lifecycle.rs).

## Native crash, takeover and restore cases

Run `cargo test --locked -p rtk-e2e --test extensions whole_journey::sqlite_pb3 -- --exact --nocapture` on Linux x86-64. Substitute one of the exact suffixes below. Each case reports elapsed time after binary setup. The target is well under two minutes. A four-minute test timeout leaves room to diagnose slow restarts on shared runners. Each case uses two daemons with distinct principals and devices and their CLI, a standalone broker, external witnesses and the testkit HTTPS and S3 services. The object store is independent of the disposable primary but runs on the same machine. The explicit claim expires after 12 seconds. Each row adds the named E3 cut to an E2 cut at PB3 and broker cuts before and after the revocation append. Five cases per store are the minimum for five different E3 cuts with one E3 request apiece.

| SQLite | PostgreSQL | E3 and restore |
|---|---|---|
| `sqlite_pb1` | `postgres_pb1` | No attempt. B makes the first call. |
| `sqlite_pb2` | `postgres_pb2` | Attempt without a call. Reconcile as not done. E2 provider ignores keys. |
| `sqlite_pb3` | `postgres_pb3` | Call without outcome. Restore intact and reconcile as done. |
| `sqlite_pb4` | `postgres_pb4` | Recorded outcome. Restore with the later evidence missing. Require fail-closed and the named gap before recovering the missing objects and seeking a confirmed decision. B’s own shell must leave the proposal pending. A third space member who was offline across the backup sees the same gap without holding a claim. A separately enrolled device of B confirms it. Restart B and require both the proposal and the gap to be gone. The explanation must still name the approved attempt and the confirmed decision. |
| `sqlite_pb5` | `postgres_pb5` | At least once, first response lost. Count duplicate and restore intact after result queueing. |

| PRD lines | Native observation or gap |
|---|---|
| 4029, 4031 | All ten exchange work and withdraw a device right. E2 uses a keyed extension. The credentialed E2 is in `canonical`, below. |
| 4032–4036 | PB1 through PB5 respectively. Require the named executor crash and the provider count. PB5 is after durable queueing, before waiting for acceptance. It cannot prove the first byte left the process. |
| 4038, 4048 | All ten check access before commitment, no primary application at either crash, replay, deduplication and denial on restart and after any restore. |
| 4040 | All ten check B's second generation for the same request. The relay and the slice are in `canonical`. |
| 4042 | PB3–5 on both stores. Copy the stopped primary after the claim, before E3 and revocation. Require later witnessed heads. PB4 rolls back the evidence objects alone. |
| 4044–4047 | All ten compare one E1 message reference across agents and after restart. PB2 forces an E2 duplicate, the others require one keyed effect. PB1–4 cover at most once. PB5 requires counted retries. |
| 4049 | Not in these rows, where no secret passes through the extension. `canonical` holds it. The model's capture checks cannot establish native budget conservation or non-disclosure. |
| 4050–4052 | All ten check delivery, claims, results or explicit uncertainty and CLI explanations. The attempt check excludes the argument marker. PB2, PB3 and PB5 also compare commitments across effects. PB1 tries a short list of arguments against the commitment, with every 32 bytes of the journal as the key: none fits, and the members' key finds the one that was meant. |
| 4054 | Both stores and the combinations above. A server that lies and a partner's server are not combined with this scenario. |

PB4 uses the live broker log and `rtk enroll --add-device`. A separate `rtkd device` process runs with its own state, keys, machine ID and boot ID in a Linux mount namespace. It joins B’s identity, never the space. The test supplies the displayed confirmation code. This exercises separate enrollment and signing on one host, without proving physical isolation or human presence. The other cases use the fixture’s static organization declarations. In all cases the two witnesses run as processes, the revoked device is a separate broker client, and the HTTPS providers and object store are loopback test servers in the test process.

### The same scenario with the secret

Run `cargo test --locked -p rtk-e2e --test canonical sqlite_pb3 -- --exact --nocapture` on Linux. The suffixes are those of the table, `sqlite_pb3_forgets_keys` and `postgres_pb3_forgets_keys` for a destination that ignores keys, and `sqlite_pb4_evidence_lost` and `postgres_pb4_evidence_lost` for a restore that lost the evidence journal too. Two people's `rtkd` run with their custodians as proven SC-2 builds. A's custodian relays the credential and two of its four uses to B's. The same signed extension on both asks for `bound:acme-http:set_enabled`, an E2 effect, and A crashes at the named boundary. The broker crashes on either side of the revocation's append and, from PB3 on, goes on from the backup made before A's attempt. B claims the request again and finishes. Where the evidence was lost, the broker starts closed and names the request, and B may not act even after the missing objects are found: the outcome stays unknown and B's slice whole.

A case checks that the destination acted once or that its repeat was reported, that both computers used one external key, that A's and B's slices and the uses made add up to the original four, that the use gave back the adapter's one field although the destination sent the credential back beside it, that the value is in neither endpoint's memory nor any state, journal, log or answer, and that `rtk explain` names A's attempt and the outcome. Memory is read as W8's scan reads it, for the two endpoints and not for their custodians.

The additional cases `sqlite_pb3_two_histories` and `postgres_pb3_two_histories` split a stopped server into two copies with the same signing key. The device that sees both histories must stop the affected space. The test checks the two `server_records` returned by `rtk space recovery` against the server key. The companion `across_brokers` tests `a_partners_server_tells_two_histories_sqlite` and `a_partners_server_tells_two_histories_postgres` check what a member on a partner server sees and whether an unrelated space remains usable. These cases are written and have not run.

Each case writes `target/canonical-<case>.json` with every step it has to show. A step it never reached stays "not run". The build proof is made by the example release desk for the binary under test, so the class shows how the parts behave when a build is proven, not that this one is. One host runs everything.

CI reports the individual workspace test observations in `w5.json`. W5 stays open even if every row passes.

## Capacity workloads

Run one workload at a time on a dedicated Linux host. Put `TMPDIR` on the NVMe volume under test and allow enough file descriptors for the fleet. Use the [PRD §15.3](../../context/PRD.md) hardware profile, 8 vCPUs and 16 GiB RAM with durable group commit, and record the commit, binary hashes, CPU allocation, storage, journal topology and competing load. Keep the release profile for subprocesses. RAM-backed trials diagnose behavior only.

```sh
ulimit -Sn 32768
cargo test --locked --release -p rtk-e2e --test scenarios scale::w1_fleet -- --ignored --nocapture
cargo test --locked --release -p rtk-e2e --test scenarios scale::w2_hot_space -- --ignored --nocapture
cargo test --locked --release -p rtk-e2e --test scenarios churn::w3_churn -- --ignored --nocapture
cargo test --locked --release -p rtk-e2e --test scenarios scale::w4_wake_storm -- --ignored --nocapture
cargo test --locked --release -p rtkd-core --test wake_storm w4_activation_storm -- --ignored --nocapture
cargo test --locked --release -p rtk-e2e --test scenarios workloads::w5_ -- --nocapture --test-threads=1
cargo test --locked --release -p rtk-e2e --test sinks w6_webhooks_bridges_links -- --ignored --nocapture
cargo test --locked --release -p rtk-e2e --test postgres_scale w7_postgres_cluster -- --ignored --nocapture
cargo test --locked --release -p rtk-e2e --test boundaries custody_scale::w8_secret_uses -- --ignored --nocapture
```

W2 includes a ten-minute baseline, ten minutes of scheduled traffic and a separate replay phase. W5 runs in the regular suite. W6 uses local TLS fixtures and failing sinks. W7 starts disposable broker processes, a PostgreSQL primary and two synchronous standbys, then kills a broker and the primary. The single-host exercise covers failover and fencing, with no evidence of site independence. W8 needs X2 confinement and 200 endpoints. Cargo builds the same Rust load client for each confined agent and its direct control. Each process uses fresh HTTP connections on a fixed schedule and measures through the last response byte. Both groups run concurrently. It compares requests with and without a secret, grouped by budget, adapter and response size. The request without a secret is a plain HTTPS request from outside the sandbox. A contained use is an E3 effect, whose journaled attempt §10.3 requires with or without a secret, so its overhead here includes that journal. `rtk run` takes no command without a secret, so the same contained request without one cannot be measured through the shipped programs. Check the actual test count and printed measurements for every run. A timeout, skipped test or unmet percentile leaves that workload open.

### Matched W5 drivers

Use `cargo test --locked --release -p rtk-e2e --test scenarios workloads::w5_latency_sqlite -- --exact --nocapture` for the durable local control and `cargo test --locked --release -p rtk-e2e --test scenarios workloads::w5_object_sqlite -- --ignored --exact --nocapture` for the object protocol. Replace `sqlite` with `postgres` for the other primary. Set `RTK_RESULTS_DIR` to an existing fresh absolute directory for each repetition. Alternate order between repetitions. Keep both primaries on comparable durable volumes. The same established client measures ordinary send, alternating E3/E2 attempt and authority acknowledgments in order, 100 of each series. The JSON files contain individual nanosecond values in sample order. Compare each series separately. A failed run disqualifies its samples.

The S3 fixture exercises the independent journal protocol on a loopback, memory-backed service. Its declarations describe the fixture. No measurements here establish the cost of a durable external quorum. The two local journal files or databases share the primary's failure domain. Neither configuration qualifies W5 for release.

For separate W8 processing costs, run `cargo test --release -p rtk-custodian --features adapter-reference --lib w8_response_costs -- --nocapture`. Expect six JSON records covering contained body scrubbing and bound JSON decoding plus projection at 256, 4096 and 16384 bytes. Publish the p50 and p99 nanoseconds with the workload results. These isolated measurements exclude headers, transport, authorization and journaling. Debug runs take only three samples per case and are smoke tests.

### W4 and W6 coverage

No W1–W8 result qualifies on the reference configuration. There are no measured W4 activation times, W6 acceptance percentiles or ping journal timings for these drivers. The local W5 samples below belong to the named older revision. The old in-memory W2 run and any timings from the former dispatcher fixture cannot establish durable capacity.

The ordinary Linux cases need no reference host. Run them separately.

```sh
cargo test --locked -p rtk-e2e --test scenarios scale::w4_budget_smoke
cargo test --locked -p rtkd-core --test wake_storm w4_activation_smoke
cargo test --locked -p rtk-e2e --test sinks w6_sinks_smoke
```

W4 has two probes. The standalone broker grants three wakes in the small case and 500 in the reference case. Duplicate bursts, an urgent upgrade and a fresh target past the budget check both sender feedback and recipient annotations. The activation probe uses one embedded broker and two two-agent daemons, or twenty 25-agent daemons at reference size. Each daemon has one slot. A Tier D command holds it until every waiting message has returned typed overload feedback with a retry delay to its sender. The process log and final status check that all commands then finish once in sequence. The reference timer runs from the start of sending until every daemon reports every agent running or queued. Process completion is outside that second.

W6 uses four verified HTTPS ping receivers (one returning 503), one mirror, ten notify registrations and 50 fetches of one link in the ordinary run. The manual run uses 200 receivers (50 returning 503), 20 mirrors, 200 notify registrations and 1,000 fetches across 20 links. It compares 1,200 scheduled sends during the loaded minute with two idle samples of 1,200 sends each in the same space. Each sink must receive traffic during the minute. The mirror load enters at `Delivery::run` with the daemon's Slack worker limits, real SDK claims and a rate-limiting HTTPS fake. It checks three 429s and an open breaker per channel. Policy inputs and platform transport are fixtures. This covers registered notices and mirror delivery, not a running bridge daemon or notice throughput. Links must return the original ciphertext and refuse the 121st request from a fresh address within a minute.

W6 defines unchanged as a loaded-to-idle p99 ratio within 0.95–1.05. This is a fixed engineering tolerance. Both extremes allowed by the two order-statistic intervals must fit. Disjoint results outside tolerance fail as changed. Ambiguous results fail as “not precise enough”. The four binomial tails give at least 95% joint coverage under independent stationary sampling within each population. Queuing can correlate adjacent sends, so inspect repeated runs for dependence before claiming reference evidence.

The broker polls each registration every five seconds after finishing its previous round. Keep failing receivers down through the load and until each breaker has opened after five failed POSTs. Retry jitter and cooldown can extend this beyond a minute even in the small case. After recovery every sink must reach the last accepted cursor and the broker must hold its signed delivery receipt before removal and the closing baseline.

### W6 evidence cost by inspection

[The ping loop](../rtk-broker/src/ping_hook.rs) signs and commits a start before acquiring a worker permit and commits delivered or unknown afterward. One attempt per registration costs 400 evidence appends for 200 registrations. With one event each, 150 first successes and 50 receivers failing five times cost 400 attempts and 800 appends through breaker opening. Each further retry adds two, even if a permit refusal prevents a POST. For the full 1,200-message stream each successful page covers at most 64 messages. Catching up all 200 receivers therefore requires at least 3,800 successful POSTs plus 250 failures, or at least 8,100 evidence entries through recovery. These counts assume uninterrupted commits and include drain time. They are neither per-minute rates nor counts of physical disk flushes.

Each [commit](../rtk-broker/src/journal.rs) also applies its entry to the primary. [Journal-first commit](../rtk-store/src/apply.rs) reserves the affected scope across journal reads and writes. SQLite releases the database writer during journal I/O. Other spaces on the shard can still queue behind local validation and application. PostgreSQL locks the same space's sequencer row. The space actor also processes the separate registration saves to freeze a page and advance the cursor or retry state. Acceptance does not await the HTTP response, but it can queue behind these writes. The 32 default HTTP slots do not bound concurrent start records. Only a reference run can quantify the latency effect.

## Local W5 measurements

W5 checks that PostgreSQL has `fsync`, `full_page_writes`, `synchronous_commit` and TLS enabled before the broker starts. W7 checks the same settings on all three nodes. Record the filesystem used for `TMPDIR` as well. A RAM-backed directory can exercise recovery after a process crash but cannot demonstrate storage durability.

On December 14, 2026, revision `e40c4318` passed the four W5 broker tests above, including kill, replay and deduplication on each store. The release build used Rust 1.98.1 on Linux x86-64. The broker, clients and databases shared CPUs 0–7 on an AMD Ryzen 9 3900X, with a 16 GiB memory limit and swap disabled for the workload. The host also ran unrelated processes. The primary, authority journal and evidence journal used separate SQLite files or separate databases in one PostgreSQL 18.7 cluster. All used the same ext4 volume on NVMe under `/var/tmp`.

Each row measures 100 consecutive, non-deduplicated acknowledgments in milliseconds. Attempts alternate E3 and E2. Authority writes revoke a different test device each time. Timings include the client round trip and acknowledgment decoding. Setup, connection establishment and claim issuance occur outside the measured interval.

| Store | Acknowledgment | p50 (ms) | p99 (ms) | Maximum (ms) |
|---|---|---:|---:|---:|
| SQLite | Attempt | 358.270 | 1902.229 | 2095.645 |
| SQLite | Authority | 355.574 | 1436.339 | 2176.602 |
| PostgreSQL | Attempt | 305.925 | 1503.550 | 1568.720 |
| PostgreSQL | Authority | 303.176 | 1104.323 | 1582.382 |

The broker SHA-256 was `8cc7478d54f09dbc14a96c9d91ff76b1d84f39262281780134e92ea472394821`. The scenarios executable SHA-256 was `caf7b17a919f5ef63115453262ec3d516e6117be0665e1b6729c56b87905e4ca`.

The [workload](tests/support/workloads.rs) prints nearest-rank percentiles on each run. These figures describe one local workload. Release capacity and deployment-specific p99 targets still require measurements on the chosen hardware and journal topology.

The Linux `system_install` part `storage` runs both primary stores on a private 256 MiB guest tmpfs. Set `RTK_PG_BIN` to the PostgreSQL bin directory under the guest-visible `/usr`. The test preserves a stopped baseline, acknowledges a later write on volatile storage, discards that generation and checks recovery and deduplicated replay. It then fills only that guest volume and checks refusal and retry. This models loss of an acknowledged generation, not torn writes or hardware certification.
