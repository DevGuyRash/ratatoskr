# Ratatoskr handoff

**Paused by the owner on December 16, 2026. Hold release.** This inventory was checked on December 18. Resume development only when asked. The working tree at the repository root was clean at `7a42a2851997673f32d70fd64a30db74193859a3` on `fix/complete-daemon` before this documentation update. All results below identify the code they cover. The interrupted jobs have stopped.

The owner's goal was to “finish W2, W8, the Windows issues and all remaining production integrations” and leave only upstream advisories. **W8, native Windows qualification, live integrations and independent review are still open.** W2 passed once on RAM-backed storage. Durable reference hardware remains unverified.

## Where the work lives

Start in the root checkout on `fix/complete-daemon`. At the code checkpoint, `main` and `origin/main` both pointed to `632d706f`. The working branch contained all of that history plus 299 commits. The owner later authorized pushing all branches and this handoff to GitHub. The tables record the code checkpoint and the separate worktree snapshots. No PR, merge or release was requested.

The other checkout paths below are relative to `.claude/worktrees/`. **Six have uncommitted work.** Preserve those edits and untracked tests. The `w2-` branch names mean development wave 2. They are separate from the PRD's W2 hot-space workload.

| Local branch | Tip | Checkout | Relation to the code checkpoint and work left there |
|---|---|---|---|
| `main` | `632d706f` | None | Shared base for links, policy and SDK. |
| `fix/complete-daemon` | `7a42a285` | Repository root | Active implementation and release checks. |
| `integrate/wave0` | `1821c661` | `int-wave0` | Included, clean. Gateway custody lifetime and prior integration work. |
| `feat/w2-authority` | `21f969fe` | `w2-authority` | Included through merge `8353c808`, clean. Authority role, enrollment and revocation. |
| `feat/w2-bridges` | `34894ba6` | `w2-bridges` | 41 commits outside HEAD. 14 modified files plus untracked `bridge_workers.rs` and `support/member_daemon.rs` under `crates/rtkd-core/tests/`. Notification worker, platform transport, custody and mirror delivery. |
| `feat/w2-calls` | `0fb33eae` | `w2-calls` | 34 outside, clean. Call-state synchronization, epoch keys and resend timing. Round 3 still requested fixes. |
| `feat/w2-links` | `997585bb` | `w2-links` | 26 outside. One local change in SDK `links/dropbox.rs`. The active branch already screens deposits after a release error. |
| `feat/w2-policy` | `670c60df` | `w2-policy` | 7 outside. 11 modified files plus untracked SDK `src/authority_admission.rs` and `tests/authority_admission.rs`. Roles, consent, grants and admission. |
| `feat/w2-sdk` | `455659a5` | `w2-sdk` | 11 outside. Five modified files plus untracked `crates/rtkd-core/tests/support/restore.rs`. Readmission, secret gate and daemon maintenance. |
| `feat/w2-secrets` | `ba8327c7` | `w2-secrets` | 42 outside. Four modified files covering custody suspension during restore, backup and boundary tests. |
| `feat/w2-wasm` | `badebbe1` | `w2-wasm` | 23 outside. Three modified files covering SDK effects, extension swap and socket confinement tests. |

“Outside” counts commits reachable from that tip but absent from `7a42a285`. Bridges, calls, secrets and WASM diverged at `ebc5a3d7`. Ancestry alone cannot establish missing functionality. Compare the actual behavior and tests before porting anything. Use `git worktree list`, `git -C <checkout> status --short -uall`, `git -C <checkout> diff HEAD` and `git log --oneline 7a42a285..<branch>`. Inspect untracked files separately.

### Recover the unfinished work from GitHub

Git does not transfer linked checkout directories. Each signed snapshot below has the original feature tip as its sole parent and includes all modified and untracked source and test files from that checkout. The local files, indexes and feature tips were left intact. These snapshots preserve unfinished work and have no release qualification. The three clean worktrees are fully represented by their original branches above.

| Checkout under `.claude/worktrees/` | Snapshot branch on `origin` | Snapshot | Parent | Files |
|---|---|---|---|---:|
| `w2-bridges` | `codex/wip-w2-bridges` | `2444e71c` | `34894ba6` | 16 |
| `w2-links` | `codex/wip-w2-links` | `6344b0df` | `997585bb` | 1 |
| `w2-policy` | `codex/wip-w2-policy` | `2e463c6f` | `670c60df` | 13 |
| `w2-sdk` | `codex/wip-w2-sdk` | `329d4cf0` | `455659a5` | 6 |
| `w2-secrets` | `codex/wip-w2-secrets` | `ba7641ca` | `ba8327c7` | 4 |
| `w2-wasm` | `codex/wip-w2-wasm` | `e7ca5c72` | `badebbe1` | 3 |

After `git fetch origin`, inspect a snapshot with `git show --stat origin/codex/wip-w2-bridges` or compare it with its parent using `git diff 34894ba6 2444e71c`. Check for later local edits before applying any snapshot to an existing worktree.

Local historical records include `.git/rtk-orchestrator-state.md`, `.git/review*-gpt-w2-*.md`, `.git/eff-*-opus.md` and `.local/takeover-2026101{3,4}/`. Check each review's target SHA. The last available wave reviews requested fixes for bridges, calls, policy, SDK, secrets and WASM. Some tips or local edits postdate those reports. Authority round 4 approved integration. None of these reviews signs off the current combined branch.

## What passed and what stopped

Evidence filenames refer to the local ignored `target/` directory. They will not travel with a clone. The older `nx-release.md` contains obsolete running-session IDs. Use the logs and exit files below for the latest outcomes.

| Check | Last observed result | Evidence |
|---|---|---|
| Linux at `7a42a285` | Workspace build, all-target check, formatting and Clippy passed. CI recorded 4,649 passes, zero failures and 14 ignored entries across configurations. Privileged service separation checks skipped. `cargo xtask ci` exited 1 on the two advisories. | `nx-ci7.log`, `nx-ci7.exit` |
| Rehearsal and coverage at `7a42a285` | Each of 102 named scenarios passed on seeds 0, 1 and 2. All 811 parameter pairs, 21 groups and 4,292 observations passed. The harness includes simulations. | `nx-harness7.log`, `nx-rehearse7.json`, `nx-pairs7.json` |
| Windows x64 MSVC | At `c46b9718`, all four failed comparisons matched after accounting for CRLF. `8509846b` preserves fixture bytes. At `a4b15a37`, all 32 checked-out fixture hashes matched Git and the workspace check passed. The full test run was interrupted. The queued `7a42a285` run never reached its workspace check. | `nx-previous-final*.log`, `nx-res-win6.log`, `nx-res-win7.log`, `nx-stop-qa.log` |
| W2 at `c46b9718` | Passed on shared Linux with 8 CPUs, 16 GiB, swap disabled and tmpfs. 30,000 sends took 600.051 s with zero overloads. All 269 live and 30 lagging recipients received all messages. Quiet-space p99 ratios ranged from 1.552× to 1.980×. | `nx-long2.log` and earlier failed `nx-isolated-w2.log`, `nx-buffer-w2.log` |
| W8 at `a4b15a37` | Full 200-agent run timed out on a bound use with no budget after 17 authorizations at endpoint 4. Direct-control p99 was 1.864 s. At 24 CPUs it was 913 ms and a contained use timed out. Neither produced a valid full overhead percentile. | `nx-res-w8.log`, `nx-res-w8-diag24.log` |
| W8 at `7a42a285` | One six-agent trial completed. The repeat and queued full workload stopped on request with exit 143. The full log has no test result. | `nx-ack-small.log`, `nx-ack-full.log` |

Earlier measurements in `target/eff-release.md` cover W1 fleet, W3 churn, W4 wake and activation, W5 disk-backed crash recovery, W6 sinks and W7 PostgreSQL failover. W5 covered four broker cases. W6 passed twice after matching sender scheduling. W7 moved 667 leases on a single host. These results do not certify the final revision, independent sites or the full fault matrix. The [workload guide](crates/rtk-e2e/README.md#capacity-workloads) lists commands and storage requirements.

## What changed and why

- **Transport and broker.** `2636ecec` separated SQLite WAL reads from blocking-pool contention. The frame cache in `ef55443f` was reverted by `ea63e983` after inconclusive measurements. `ee80e715` set 16 KiB WebSocket read buffers while retaining frame and message limits. `b28758c3` advances the HTTP/2 test clock after the server has accepted a request. The full HTTP/2 suite and ten focused repeats passed.
- **Custody and W8.** `856aea15`, `99c517ff` and `a4b15a37` reduced repeated reads, reused a prepared query within each transaction, combined capability issuance with its rights check and avoided rendering the whole space view just to obtain a cursor or thread. Label checks still use the full view.
- **Load generator.** `c46b9718` replaced per-request shell and curl launches with one fixed-rate Rust client per agent and control. The isolated build avoids Tokio signal initialization inside X2. The sandbox stayed intact. `7a42a285` disabled Nagle on the HTTPS fixture. The paired experiment reduced direct medians from about 42 ms to 1 ms. Confined timings showed no consistent gain, so the proxy experiment was discarded. See `nx-before-nodelay.log`, `nx-after-nodelay.log` and `nx-ack-small.log`.
- **Integrations.** `6e7a5ba9` aligned webhook preflight and registration rights. `e69fb442` and `647ee641` preserved shared notification destinations and reused removal acknowledgements on retry. [Member delivery](README.md#connect-a-webhook) supports encrypted frames. [MCP](README.md#connect-an-mcp-client-directly) supports stdio, Streamable HTTP and HTTPS, SSE and WS/WSS. The [shared Claude and Codex plugin](plugins/ratatoskr) and [installation guide](README.md#install-the-agent-plugin) are present.

## Planned next steps when work resumes

1. **Recover native evidence.** Confirm the checked-out SHA and available disk space. The disposable Windows checkout was under `%USERPROFILE%\ratatoskr-qa-jODc2PKy` on `winpc`. Verify it still exists and inspect any `golden.log`, `golden-cargo.log` and `golden.exit` before reuse. The stop check found zero remaining QA processes. Check out the current commit and run a fresh all-target check and complete native workspace suite using [the prerequisites](docs/FOLLOWUPS.md#integration-and-evidence). Confirm the actual exit code and all four golden tests. The old Linux temporary directory is gone. `target/nx-verification-settings.json` contains historical paths and revisions. Use fresh temporary paths. Local bundles and `target/profile-run` were retained.
2. **Measure W8 on the corrected fixture.** Run the release `boundaries` test `custody_scale::w8_secret_uses` on an otherwise idle reference host. Keep both groups concurrent. [The harness](crates/rtk-e2e/tests/support/custody_scale.rs) requires 200 X2 agents, five uses per second, 20 sequenced budgets, every response within 200 ms and paired p99 overhead below 5 ms for non-sequenced uses. Publish the sequenced figures and per-size costs. If it still fails, measure queue time separately from authority refresh, journal and ledger commits, TLS, projection and scrubbing in [the use path](crates/rtkd-core/src/secret_run.rs). The cause of the remaining slowdown is unresolved. Preserve authorization, journal ordering and the original limits. Repeat W2 on durable NVMe without concurrent builds.
3. **Finish service assembly.** Start with the preserved bridge worker and its native tests. Compare them with [daemon dispatch](crates/rtkd-core/src/ops/integration.rs), [webhook registration](crates/rtkd-core/src/ops/webhook.rs), [notification ownership](crates/rtkd-core/src/ops/notify.rs) and the [platform milestones](crates/rtkd-core/bridge-milestones.json). Ping, egress and ingest registration, key rotation and manual redrive still return `target-unavailable`. The email milestone covers registration. Credential-bound sending and receipt at the intended destination remain unverified. Bridge operations report `capability-absent` without ingest and mirror evidence. Verify end-to-end behavior before changing those claims. Live provider work needs appropriate operator access and an authorized destination.
4. **Requalify the combined revision.** Follow [AGENTS.md](AGENTS.md), [the PRD](context/PRD.md), [architecture](docs/ARCHITECTURE.md) and [open findings](docs/FOLLOWUPS.md). Recheck `RUSTSEC-2026-0387` and `RUSTSEC-2026-0620` against the locked graph without forks or waivers. Run affected tests, workspace checks, CI, rehearsal, native and workload gates on the source being evaluated. Hosted CI is [manual](.github/workflows/ci.yml). The last solo pass had no independent Opus review. Required review and independent protocol qualification remain outstanding.

The owner lifted the percentage cap, requested solo work and later said “stop for now.” The subsequent handoff and push requests leave development paused. Elevation requires a separate notice and a user-visible prompt for manual approval.
