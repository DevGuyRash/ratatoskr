# rtk-harness

`rtk-harness` rehearses the merged decision machines with an injected `ManualClock`, a seeded RNG, a finite network scheduler and the real `rtk-store` journal-first protocol over SQLite. It is a library for development and the future `rtk rehearse` command. Individual successful real-machine runs can produce `rehearsed` evidence. The whole canonical report stays `implemented-unproven` while its explicit prerequisites are missing; no harness run produces `implementation-tested` evidence.

## Running and replaying

- `canonical_scenario(StoreModel) -> Report` runs the 56 valid combinations of PB1–PB5, E3 stance, provider behavior and restore state. Both intact and lost-evidence restore variants start after an acknowledged attempt and an actual E3 effect. PB2 with at-most-once is tested without restore because that crash intentionally leaves the call unmade and the work uncertain.
- `canonical_scenario_with_seed(StoreModel, u64)` selects reproducible fixture material and network ordering. `run_case(StoreModel, seed, FaultSchedule) -> Result<CaseReport, Error>` replays an exact saved schedule. An incompatible restore starting point returns `malformed`.
- `run_seeds(seeds) -> Result<Vec<Report>, Error>` runs one sampled schedule per seed on SQLite. It joins every worker, caps concurrency at the available CPUs or 32, and preserves input seed order . A worker failure returns a typed error; invariant failures remain in each report with their trace and captures.
- `check_trace(records, &ReplaySecrets) -> Result<TraceCheck, Error>` checks canonical inputs, input digests, machine/schema identity, and decisions by running the machines again. The first divergence names its record index. `check_case_trace(&CaseReport)` reconstructs private fixture material from the case seed and checks the recorded inputs; it does not replace them with a freshly generated trace.

`CaseReport::passed()` is true only when every recorded criterion passed. The case digest binds the machine trace, network and other captures, and fault schedule; `TraceCheck::digest` covers only machine records. Record order matters. Neither digest authenticates a runtime recording or proves that it is complete.

The checker currently accepts harness-local `trace::Input` and `Decision` encodings inside `rtk_env::TraceRecord`. Effect keys and typed original arguments arrive separately through `ReplaySecrets`. These schemas support the paths explicitly represented by their enums; they do not constitute production broker/SDK trace integration. The independent-driver test checks a dev-side machine call through `TraceSink` only.

M8 requires an architecture-owner decision outside the assigned `rtk-harness` crate: publish replay input/output DTOs beside each deciding machine, with `rtk-env` retaining the neutral record envelope, then instrument the shipped drivers. The tier rules forbid broker/SDK imports from this crate, and moving the current DTOs to `rtk-env` would introduce upward dependencies. The shared contract must cover verified retention trigger facts, full wake scopes/groups/roles/cycle observations, effect reconciliation/epoch restoration/withholding and outbound transitions. Those real-driver traces are currently unsupported, not credited as coverage; adding e2e wrappers around duplicate calls would not solve the boundary.

## Model boundaries

`SqliteHarnessStore` drives `rtk-store::commit_authority_event`, `commit_evidence_event`, `replay_journal` and `mark_evidence_gaps` over the production SQLite backend. SQLite's backup API takes consistent primary snapshots; independent journal images stay outside them. Per-run journal and domain-handler faults stop before append, after durable append, during transactional apply, or after commit without process-global failpoints. The former SQLite/PostgreSQL lock models were removed; PostgreSQL runtime coverage remains outstanding.

The canonical run exchanges three logical work requests through a shared faulted network queue and uses the real sequencer, claim, effect, retention, wake and label evaluators. Attempts and outcomes go through the real commit protocol and its signature/fence checks. Local attempt copies persist outside broker backups; sealed attempt-control copies are sequenced. The two executor fixtures derive the same external key. The external fakes expose actual call/effect counts, and every duplicate or uncertain outcome appears in the report. Revocation inputs model an already-authorized authority event; identity signatures and policy evaluation are not reimplemented here.

The secret, custodian, broker, SDK and explain owners are stubs in this checkout. The former private budget, secret relay and constant bound-use projection were deleted: they provided no product evidence. `CaseReport::missing` names AT-CAN-07/08 (real secret use, projection and relay), AT-CAN-11 (real explain output), and the remaining backend/service fault coverage. The canary scanner remains a utility tested with deliberately leaking captures; it contributes no capability evidence until a real owner supplies the captures.

## Coverage and evidence

`scenario_registry()` contains the permanent 101 H-* IDs. `run_scenarios(seed, model)` returns checks and missing prerequisites for every ID. `Coverage::Rehearsed` requires executable coverage without a listed prerequisite gap; the `evidence` field is rehearsed only if the checks passed. Presence in the registry alone is never a passing test. Catalogue integration tests compare the registry directly with spec 16.

`coverage::covering_array` constructs bounded pairwise plans from registered capability parameter classes. `combination_report(build_hash, seed)` produces an unsigned `rtk-labels::EvidenceManifest`, records only the two journal capabilities actually exercised together, and leaves the remaining pairs and all 21 not-yet-executed named groups uncovered. A covering-array row is a plan, not evidence of execution.

Unavailable identity, policy, secrets, custodian, SDK, explain, links, webhook, bridge, gateway, broker and adapter assemblies leave explicit partial or not-run standing scenarios. In particular, full admission and consent races, bundle import/rejoin, all adapter extraction variants, Appendix G, whole preflight parity and the naive-agent/OS suite remain dependent on their owners. W2/W7 and journal/sequenced-budget latency measurements require real services and deployments. These are coverage gaps, not fabricated `capability-absent` product gates. The complete owned-feature status is supplied in the worktree implementation report.

## Verification

Run `cargo fmt -p rtk-harness`, `cargo build -p rtk-harness`, `cargo test -p rtk-harness`, and `cargo clippy -p rtk-harness --all-targets -- -D warnings`. The integration suite includes 1,024 seeds on SQLite, the canonical matrix, stored-claim and writer-lock fencing, every journal crash boundary, restore corruption/loss, independent trace recording and divergence, bounded hostile-input properties, canary-scanner checks, signed burn/quote/approval scenarios, and pairwise-plan checks. Real process and database evidence belongs to `rtk-e2e`.
