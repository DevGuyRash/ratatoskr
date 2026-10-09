# Staging end-to-end tests

The user's acceptance rule is: “Each row's test must fail if the behaviour it proves is broken.” The change scope is: “fix only integration breakage.” These tests therefore keep missing required behavior as failing assertions; a refusal, a smaller workload, or a component test is not a passing canonical scenario or a workload certification.

Run `cargo test -p rtk-e2e --no-fail-fast`. PostgreSQL is required. `rtk-testkit::bin_path` builds the actual CLI, daemon, broker, gateway, MCP, media and forwarder executables with the locked workspace. The tests use real Unix IPC, pinned TLS 1.3 on loopback, SQLite, and PostgreSQL. SDK/PKI fixtures provision trusted test identities and documents through public APIs; they do not replace the processes under test. Process guards bound waits, capture stdout/stderr, terminate owned process groups, reap children and remove temporary state.

`tests/scenarios.rs` covers CLI/API/MCP parity for status and pairing refusal, unauthenticated IPC rejection, the daemon's custodian and embedded-broker process separation, kill/restart durability, five broker authority-journal crash boundaries, authority/evidence journal loss, and daemon-managed gateway/delegate lifecycle on both backends. Gateway reads explicitly opt into disclosure. The canary must appear in the authorized R1 response and must not appear in broker files, journals, WAL, captures, or PostgreSQL stored pages and WAL. Revocation is tested across restart. This is message-plaintext canary coverage, not a completed secret-use scenario.

`tests/boundaries.rs` exercises the shipped media gates, actual `rtk run --secret` refusal, direct-custodian-ingest prerequisites with a canary scan over process output and regular stored files, and restart after three endpoint bootstrap persistence failures. `tests/wording.rs` checks CLI/label string tables (including macro literals), rendered label JSON, and the six appendix wording counterexamples.

At the staging implementation's validation, 13 tests passed and 8 failed: enrollment/remote-broker prerequisites on both stores, secret ingestion, three cold-start recovery cases, and two detections of the same sealed-label wording defect. The suite deliberately does not ignore these tests. See the worktree's `staging-report.md` in its Git directory for the final commands, results, commits and owner defects.

## Coverage of the 22 owned feature-map rows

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
| EVID-21.4-INTEROP | Still missing: no complete independent 12-protocol suite or interop evidence. Media binaries correctly keep their production review gate. |
| EVID-21.4-DRILLS | Still missing: journal-loss checks do not cover all six operational drills or their evidence publication. |
| EVID-21.4-CROSSOS | Still missing: this fixture runs on Unix; only Linux was available, and CI has no tier-one cross-OS matrix. |
| APX-WORDING-LINT | Implemented: `cli_and_label_string_tables_obey_appendix_wording`, `rendered_label_json_names_encryption_endpoints`, and `wording_lint_rejects_the_six_appendix_counterexamples`; the first two currently fail on the same `rtk-labels` claim. |
