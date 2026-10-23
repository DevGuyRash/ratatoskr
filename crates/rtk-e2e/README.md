# Staging end-to-end tests

The current assignment is: “Make the canonical scenario pass end to end on SQLite and PostgreSQL, fixing the defects in their OWNING crates on this branch” and “Never weaken an e2e assertion to make it pass.” Existing acceptance assertions remain in force. A prerequisite, refusal, or smaller workload does not establish the complete canonical effect/restore matrix.

Run `cargo test -p rtk-e2e --no-fail-fast`. PostgreSQL is required. `rtk-testkit::bin_path` builds the actual CLI, daemon, broker, gateway, MCP, media and forwarder executables with the locked workspace. The tests use real Unix IPC, pinned TLS 1.3 on loopback, SQLite, and PostgreSQL. SDK/PKI fixtures provision trusted test identities and documents through public APIs; they do not replace the processes under test. Process guards bound waits, capture stdout/stderr, terminate owned process groups, reap children and remove temporary state.

Keep `TMPDIR` on a volume with ordinary fsync latency, such as the default `/tmp` on tmpfs. Every fixture keeps its stores there, and one secret use commits durably many times, while the daemon's own waits are product deadlines that no test lengthens: 30 s for a tool run, for an effect request and for each proxy exchange, and 60 s for the CLI's API exchange. On a loaded shared disk (fsync near 0.6 s) the `rtk run` and secret tests end `timed-out`, `outcome-unknown` or at the CLI's bound, and an import outlasts a short expiry, whatever the code.

`tests/scenarios.rs` covers CLI/API/MCP parity for status and pairing refusal, unauthenticated IPC rejection, the daemon's custodian and embedded-broker process separation, kill/restart durability, five broker authority-journal crash boundaries, authority/evidence journal loss, and daemon-managed gateway/delegate lifecycle on both backends. Gateway reads explicitly opt into disclosure. The canary must appear in the authorized R1 response and must not appear in broker files, journals, WAL, captures, or PostgreSQL stored pages and WAL. Revocation is tested across restart. This is message-plaintext canary coverage, not a completed secret-use scenario.

`tests/boundaries.rs` exercises the shipped media components' control-only entry point, actual `rtk run --secret` refusal, direct-custodian-ingest prerequisites with a canary scan over process output and regular stored files, and restart after three endpoint bootstrap persistence failures. `tests/calls.rs` serves a call from the shipped `rtkd` through its media processes against a standalone broker and withdraws a killed media process from it. `tests/wording.rs` checks CLI/label string tables (including macro literals), rendered label JSON, and the six appendix wording counterexamples.

At the staging implementation's validation, 13 tests passed and 8 failed: enrollment/remote-broker prerequisites on both stores, secret ingestion, three cold-start recovery cases, and two detections of the same sealed-label wording defect. The suite deliberately does not ignore these tests. See the worktree's `staging-report.md` in its Git directory for the final commands, results, commits and owner defects.

## Current canonical composition and CI workloads

The canonical tests now assert operator-provisioned first-device enrollment, remote TLS attachment and display-name publication, a new space published after attachment, message/reply delivery and restart, scoped requests with fenced claims/results, an initiating endpoint's burn, and a native web locator with a content-free static page on both stores. All participants attach to one broker; cross-principal MLS membership and the complete E1/E2/E3 exchange still need composition. The actual validation results and fix commits belong in the worktree Git directory's `canon-report.md`.

The direct-import success assertion remains in force. The owner-signed policy now carries the requested leakage ceiling, and the custodian applies it to its anchored lineage ledger without allowing increases or bypassing the entropy bound. An ordinary direct import remains pending until independent activation; the CLI preserves that outcome and actual custodian refusals. The default production user install reports SC-3, where the PRD forbids S2 use. Successful `rtk run --secret` still requires a qualified custodian, a separate confirming device, and the managed proxy/effect-runner assembly; the current refusal and import scan do not prove successful secret use.

`tests/support/workloads.rs` drives the standalone executable over WSS/HTTPS on both stores. Its PKI fixtures use org-enrolled agent certificates and correctly framed opaque broker inputs. These scenarios prove broker sequencing, queues and wake annotations; native MLS decryption and activation need additional composition. Release throughput and p99 targets must be measured on release hardware with native agents and the complete services enabled.

| Workload | CI scenario | PRD §15.3 release-hardware benchmark |
|---|---|---|
| W1 | `w1_ci_fleet_{sqlite,postgres}`: four active clients, eight dormant recipients, three spaces, 36 × 4 KiB messages; exact delivery order and one stored ciphertext per sequence. | 300 active/5,000 dormant agents; 200 spaces; 20 messages/s aggregate; 4 KiB median. Tier-A wake p99 < 1 s and broker acceptance p99 < 50 ms. |
| W2 | `w2_ci_hot_space_{sqlite,postgres}`: 40 × 16 KiB messages, an HTTPS laggard, queue bound 8, ordered cursor catch-up and independent quiet-space acceptance samples. | 300 members; 50 messages/s; 16 KiB; 10% lagging ten minutes. Bounded broker memory, catch-up, and other-space p99 at most twice baseline. |
| W3 | `w3_ci_churn_{sqlite,postgres}`: six join/leave cycles; typed `epoch-stale`, resend and deduplication at the same sequence. | 50 joins/leaves per minute in a 200-member space; every stale-epoch message refused and resent without silent loss. |
| W4 | `w4_ci_wake_coalescing_{sqlite,postgres}`: six recipients/four burst messages; one granted wake per recipient and every message delivered. Native activation/cap/overload remains missing. | 500 agents woken within one second; coalescing/budgets, activation concurrency cap and typed `overloaded`. |
| W5 | `w5_ci_journal_recovery_{sqlite,postgres}`: eight E1 messages and eight E2/E3 attempt records, real broker kill, exact replay and attempt deduplication; acknowledgment samples recorded. Existing journal crash/replay/loss cases also run. External execution, endpoint PB1–PB5 and older-backup composition remain missing. | Full §21.3 matrix under every fault class, including older-backup E3 restore and authority append/application crashes. No E1 loss/duplication, no conforming E2 duplication, visible ambiguous E3, committed revocations retained, independent-journal acknowledgment p99 measured/published. |
| W6 | Native locator serving is composed. Mixed ping/egress, mirror bridge, notify, live-link and failing-sink workload remains missing because those daemon services are unassembled. | 200 ping webhooks (50 slow/failing), 20 rate-limited mirror bridges, 200 notify registrations, 1,000 fetches/minute against 20 live links. Breakers isolate failures, sequencing p99 unchanged within noise, link limits hold. |
| W7 | Still missing: replicated-PG fleet/failover and duplicate-lease workload. | Three brokers; PG primary/two synchronous standbys; 20,000 dormant/2,000 active agents; 2,000 spaces; 500 messages/s; broker/primary kills and duplicate lease. Acceptance p99 < 100 ms; no acknowledged loss; displaced writes fenced or serialized correctly. |
| W8 | Still missing: qualified SC-2 secret-use fleet and overhead/projection measurements. | 200 agents × five uses/s, half bound HTTP/half contained header; 20 sequenced-budget secrets. Bound/contained overhead p99 < 5 ms for none/partitioned budgets; sequenced overhead and scrub/projection cost published. |

## Original coverage of the 22 owned feature-map rows

“Still missing” means the entire row is not proven, even when one component has a passing test. None of these partial runs grants runtime, workload, interop, or operational evidence status.

| Feature | Status and evidence |
|---|---|
| TEST-HOST-CANARY | Still missing: gateway tests scan broker/PG storage and captures for message plaintext; push/webhook sinks and a successful secret use are not covered. |
| TEST-LABEL-LIFECYCLE | Still missing: the complete bridge/link/weaken/re-attest lifecycle needs the daemon's unassembled integration services. |
| SEC-15.3-W1 | Still missing: the real enrolled native fleet and wake-injection workload is blocked by the daemon's remote enrollment/broker path; no reference-hardware p99 measurement. |
| SEC-15.3-W2 | Still missing: no complete native 300-member/10-minute-lag workload while remote deployment and membership are unavailable through the daemon. |
| SEC-15.3-W3 | Still missing: no real 200-member join/leave workload through the unavailable remote admission path. |
| SEC-15.3-W4 | Still missing: no real 500-agent activation/wake workload across the unassembled fleet. |
| SEC-15.3-W5 | Still missing: journal replay/loss tests pass on both stores, but canonical E1/E2/E3 effects, older backups and acknowledgment latency are not covered. |
| SEC-15.3-W6 | Still missing: daemon webhook, bridge and notify services remain unassembled; the full mixed workload is absent. |
| SEC-15.3-W7 | Still missing: the three-broker replicated-PG fleet/failover benchmark and its latency evidence are absent. Single-PG restart tests do not substitute. |
| SEC-15.3-W8 | Still missing: secret ingestion and the managed proxy are unavailable; no 200-agent SC-2 bound/contained-use workload or cost evidence. |
| SEC-15.4-REAL-RUNTIME-FAULTS | Still missing: five broker boundaries pass on both stores; all three endpoint bootstrap restart probes fail, and PB1–PB5/canonical effects cannot run through the daemon. |
| WH-17.3-HOSTILE-BROKER | Still missing: no real-process hostile ping/member-delivery suite through the unavailable webhook assembly. |
| GW-17.4-NAIVE-SUITE | Still missing: `daemon_manages_gateway_and_r1_delegate_{sqlite,postgres}` proves the basic R1 lifecycle, not every R0/R1/R2 mandatory/failure case, age-CLI path or secret use. |
| TST-17.6-HARNESS | Still missing: native daemon/process tests are present; complete bridge/platform scenarios require the bridge/notify assemblies. |
| TEST-W5-W7-RESTORE-FAILOVER | Still missing: full W5/W7 suites and capability-bound evidence collection are absent. |
| HARN-21.2-REACH | Still missing: limited CLI/API/MCP parity and R1 checks pass; every-operation SDK/surface parity and the full reader/ceremony matrix remain absent. |
| CANON-21.3-RESTORE | Still missing: canonical effects cannot execute, so older-backup replay/evidence-gap acceptance is unproven. Journal-loss tests cover a narrower boundary. |
| EVID-21.4-REALRUNTIME | Still missing: full runtime faults do not pass, and daemon/broker/SDK drivers expose no runtime TraceSink collector for replay evidence. |
| EVID-21.4-INTEROP | Still missing: no complete independent 12-protocol suite or interop evidence. The media components start without a review record and stay labeled unproven in this build. |
| EVID-21.4-DRILLS | Still missing: journal-loss checks do not cover all six operational drills or their evidence publication. |
| EVID-21.4-CROSSOS | Still missing: this fixture runs on Unix; only Linux was available, and CI has no tier-one cross-OS matrix. |
| APX-WORDING-LINT | Implemented: `cli_and_label_string_tables_obey_appendix_wording`, `rendered_label_json_names_encryption_endpoints`, and `wording_lint_rejects_the_six_appendix_counterexamples`; the first two currently fail on the same `rtk-labels` claim. |
