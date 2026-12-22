# Ratatoskr handoff

**Development is paused. Hold release.** Resume only when the owner asks, and start with [Questions for the owner](#questions-for-the-owner). The integration branch is `fix/complete-daemon`; its last code commit is `6f5c8c8d` and only documentation follows it. It is pushed to `origin`. `main` and `origin/main` are at `632d706f`. No pull request, merge to `main` or release has been made.

The owner's goal is to "finish W2, W8, the Windows issues and all remaining production integrations" and leave only upstream advisories. **Still open:** the calls and policy lanes (blocked on questions 1 and 2), the SDK and links lanes, the bridge credential path and the remaining platform services, W8, W2 on durable storage, T-CELL and native Windows runs of the integrated branch, and the opposite-family (GPT) review of the work merged since the previous handoff.

## Before you change anything

- Follow [AGENTS.md](AGENTS.md) and [CLAUDE.md](CLAUDE.md), and read [the PRD](context/PRD.md), [the architecture](docs/ARCHITECTURE.md) and [open findings](docs/FOLLOWUPS.md).
- **Review debt.** The secrets, bridges and WASM lanes and the fixes merged on top of them (`dd940b62` through `6f5c8c8d`) were reviewed only by fresh Claude reviewers, because no GPT model was available. The repository requires a GPT review of all of it before anything reaches `main`; see question 5.
- **Settled owner decisions,** recorded as PRD deviations in `docs/FOLLOWUPS.md`: the PRD §7.9 backup key is deferred, and when it is built a user whose recovery signer is an OpenPGP card or an HSM gets a typed refusal; the PRD §10.6 reconciler for an outcome-unknown exchange is deferred.
- Elevation needs a separate notice to the owner and a user-visible OS prompt that the owner approves manually.

## Where the work lives

Worktree paths are under `.claude/worktrees/`. Git does not transfer worktrees or local edits, so each one with uncommitted edits also has a signed snapshot branch on `origin`.

| Branch | Tip | Worktree | State |
|---|---|---|---|
| `fix/complete-daemon` | `6f5c8c8d` + docs | repository root | Integration branch. Contains `integrate/wave0`, `feat/w2-authority`, `feat/w2-secrets`, `feat/w2-bridges` and `feat/w2-wasm`; those branches remain only on `origin`. |
| `feat/w2-calls` | `77815fcb` | `w2-calls`, clean | Not merged; blocked on question 1. Call-state sync, epoch keys, resend timing. |
| `evidence/calls-welcome-handoff` | `9d39e682` | none | A failed calls design, kept as evidence. |
| `feat/w2-policy` | `61bca4b0` | `w2-policy`, clean | Not merged; blocked on question 2. Also open: findings R8 and R10–R13, and calls F4. |
| `feat/w2-sdk` | `455659a5` | `w2-sdk`, five modified files | Readmission, secret gate, daemon maintenance. Its last review requested fixes for 9 MAJOR findings. Local edits are snapshotted on `origin/codex/wip-w2-sdk`. |
| `feat/w2-links` | `997585bb` | `w2-links`, one modified file | Links and drop boxes. Local edit snapshotted on `origin/codex/wip-w2-links`. |

The `origin/codex/wip-w2-{bridges,secrets,wasm,policy}` snapshots predate the finished lanes and are superseded by them; check before deleting.

**Local-only records** (not in a clone): lane reports with every finding's disposition, command and exit code in `.git/lane-{bridges,secrets,wasm,calls,calls-repair,policy}-report.md`; fresh Claude reviews in `.git/review-claude-w2-*.md` (earlier rounds as `*.prev-*.md`); the calls diagnosis in `.git/diagnosis-calls-sync.md`; older GPT reviews in `.git/review*-gpt-*.md`; earlier takeovers in `.local/`. Test and CI logs are in the ignored `target/`: `target/logs-w2-integration/` for the integrated branch and `target/nx-*.log` for earlier W2, W8 and Windows runs. `target/profile-run` is a retained profiling run.

## Verified state of `6f5c8c8d`

- `cargo test --locked --workspace --no-fail-fast`: 3,659 passed, 6 failed, 13 ignored. All six failures are T-CELL: two `rtk-custodian` `tcell` tests and four `rtk-e2e` `boundaries` cases that get `capability-absent` because the host had no readable kernel image.
- `--all-features` per crate: `rtkd-core`, `rtk-net`, `rtk-store`, `rtk-wasm` and `rtk-bridges` passed; `rtk-custodian` passed except the same two T-CELL tests. `rtk-adapters`, `rtk-broker`, `rtk-calls` and `rtk-crypto` last passed with all features at `6e9ddfef`, before the bridges and WASM merges.
- `cargo check --workspace --all-targets` and `cargo clippy --workspace --all-targets -- -D warnings` passed just before the merge commits.
- `cargo xtask ci` last ran at `2effa4c1`: every gate before tests passed; `advisories` failed only on the accepted upstream RUSTSEC-2026-0387 and RUSTSEC-2026-0620; its tests stopped at T-CELL.
- **Windows** (native run at `53392bc7`): the all-target check passed and 3,077 tests passed with two failures. `transmission_retries` was a test defect, fixed in `6e9ddfef`. The Raft `a_minority_holder_stops_and_a_majority_takes_over::sqlite` failure is load-sensitive: it passes alone and fails about 40% of the time with both variants in parallel on 4 CPUs. Contributing product limits are the 5 s SQLite init-lock deadline in `launch.rs` and the 30 s federation redial cap.
- **Workloads.** W2 passed once at `c46b9718` on RAM-backed storage (30,000 sends in 600 s, zero overloads); durable storage is unverified. W8 has never produced a valid full run: at `a4b15a37` the 200-agent run timed out after 17 authorizations, and the cause of the slowdown is unresolved.

## Remaining work, in order

1. Answer questions 1 and 2, then build one shared newcomer-state anchor for calls and policy, finish policy R8, R10–R13 and calls F4, and integrate both lanes.
2. The SDK lane (`feat/w2-sdk`, 9 MAJOR findings) and the links lane.
3. The bridge credential path (question 3). Then GitHub, Discord, SMS and Teams ingest and mirror; inbound email signature mapping (member-verified OpenPGP or S/MIME); ping, egress and ingest registration, key rotation and manual redrive, which still return `target-unavailable`. `crates/rtkd-core/bridge-milestones.json` records what is verified. Live provider checks need operator credentials and an authorized destination.
4. W8 on an otherwise idle reference host: run the release `boundaries` test `custody_scale::w8_secret_uses` ([harness](crates/rtk-e2e/tests/support/custody_scale.rs)); if it fails, measure queue time apart from authority refresh, journal and ledger commits, TLS, projection and scrubbing in [the use path](crates/rtkd-core/src/secret_run.rs). Then W2 on durable NVMe with no concurrent builds. The [workload guide](crates/rtk-e2e/README.md#capacity-workloads) lists commands.
5. T-CELL tests (`cargo test -p rtk-custodian --all-features --test tcell`, the T-CELL cases of `rtk-e2e --test boundaries`, secrets F5 and the R3a reversion) and a native Windows run of the integrated branch.
6. The GPT review of every unreviewed batch (question 5), fixes, then `cargo xtask ci` at the merge commit before anything reaches `main`.

## Machine notes

- The `dev-cache` cargo wrapper sends builds without an explicit `CARGO_TARGET_DIR` to `/opt/dev-cache`, which can fill `/opt` and crash the linker with bus errors. Always set `CARGO_TARGET_DIR` to a directory on `/home`. The wrapper also leaks three lock-file descriptors into test processes, which the confined-extension tests refuse; run those through a runner that closes descriptors 3–9. Both are defects in the dev-cache project.
- Per-crate `--all-features` runs each build a separate copy of the workspace, and incremental caches grow past 60 GB per worktree. Use `CARGO_INCREMENTAL=0`, delete stale targets between runs, and keep builds niced.
- T-CELL needs the running kernel's modules and image. After a kernel package update, reboot before running T-CELL tests.
- `winpc` keeps a disposable checkout at `%USERPROFILE%\ratatoskr-qa-jODc2PKy`. Launch builds there only through a scheduled task in the logged-on session (`q1218-run.cmd` is the template); from WMI or a plain SSH child, `cl.exe` crashes with 0xc0000142.

## Questions for the owner

1. **Calls: how does a newcomer learn the current call state?** Three designs failed review: a vote with a barrier, a Welcome handoff (`evidence/calls-welcome-handoff`) and a sealed epoch anchor (`feat/w2-calls`). All three let one member's claim stand in for state the whole group verifies. **A (recommended):** two-source confirmation; the committer's handoff must match an anchor from a different holder before the newcomer acts on it. **B:** detect and flag; a lying committer can briefly mislead a newcomer, but never undetectably.
2. **Policy: how does a newcomer learn the space's authority state, and who may create capabilities?** The vouch mechanism on `feat/w2-policy` failed review with a critical finding: vouched state is installed without signature or rights checks (`.git/review-claude-w2-policy.md`, F1–F9). It shares the calls root cause, so the plan is to reuse whatever anchor question 1 settles; confirm or object. Separately (R6), only a space's creator can create capabilities today. **(a)** the creator's endpoint issues on others' behalf (smallest change, but the creator's endpoint becomes a liveness dependency); **(b)** a delegable issuance token per member; **(c)** per-member issuer keys in the space policy.
3. **Bridges: how do bridge and notify workers get platform credentials?** No deployable custodian provides them: SC-2 (a Linux system install) is gated off and no SC-1 remote-custodian server ships. **A (recommended):** build SC-2 on a Linux system install as the PRD specifies; it takes several sessions and proving it needs root through a prompt the owner approves. **B:** ship an SC-1 server plus non-creator secret use. **C:** amend the spec so the bridge host seals straight to a remote custodian.
4. **Bridges: may a space's only approver approve their own bridge attachment?** Today the attacher's own approval does not count, so a space whose only human `approval:sign` holder is the attacher can never attach a bridge. Confirm or relax.
5. **Review: wait for GPT, or accept substitutes?** Should the Claude-only reviews of the merged lanes stand in for the required GPT review so the work can reach `main`, or should `main` wait until a GPT review is available?
