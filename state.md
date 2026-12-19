# Ratatoskr handoff

**Resumed by the owner on December 18, 2026, with the instruction to "get this project to completion fully". Work stopped the same day before the owner's usage stop point. Hold release.** The integration branch is `fix/complete-daemon`; its code checkpoint is `6f5c8c8d`, and only this documentation commit follows it. It is pushed to `origin` with the lane branches below. `main` is unchanged at `632d706f`. No PR, merge to `main` or release was made.

The owner's standing goal was to "finish W2, W8, the Windows issues and all remaining production integrations" and leave only upstream advisories. **Still open:** W8, W2 on durable storage, the calls and policy lanes, the SDK and links lanes, the bridge credential path and the remaining platform services, native Windows requalification of the merged branch, and every opposite-family (GPT) review of today's work. The owner had no GPT usage on December 18 and forbade launching GPT models; all of today's reviews are fresh Claude reviews, a substitute for the required GPT review, recorded below.

## Owner decisions on December 18

- No GPT/Codex use anywhere, including subagents. Stop all work at 30% weekly usage. Keep builds niced and resource-bounded and clean up processes and files.
- Secrets F4, the PRD §7.9 backup key: **Defer**. Both backups still seal to a caller-supplied key, recorded as an open PRD deviation in `docs/FOLLOWUPS.md`. When it is built, users whose recovery signer is an OpenPGP card or HSM get a typed refusal.
- Secrets F8, the PRD §10.6 reconciler for outcome-unknown exchanges: **Defer**, recorded the same way.

## Decisions waiting for the owner

1. **Calls newcomer state** (`feat/w2-calls`, not merged). Three designs failed fresh review: vote/barrier, Welcome handoff (`evidence/calls-welcome-handoff`) and sealed epoch anchor (`feat/w2-calls` at `77815fcb`). See `.git/diagnosis-calls-sync.md` and `.git/review-claude-w2-calls.md`. Options: **A** two-source confirmation (the committer's handoff must match an anchor from a different holder; recommended) or **B** detect-and-flag (a lying committer can briefly mislead a newcomer but never undetectably).
2. **Policy newcomer authority state** (`feat/w2-policy` at `61bca4b0`, not merged). The vouch mechanism (from the GPT-written WIP) failed review with one CRITICAL: vouched state is installed without signature or rights checks (`.git/review-claude-w2-policy.md`, F1–F9). It has the same root as the calls problem; one shared anchor design for calls and policy is likely right, so decide item 1 first. Also **R6**: only a space's creator can create capabilities. Options: (a) the creator's endpoint fulfils issuance for others, (b) a delegable token per member, (c) per-member issuer keys in the space policy.
3. **Bridge credential path.** No deployable custodian provides S2 platform credentials in this build: SC-2 (Linux system install) is gated off and no SC-1 remote-custodian server ships. Bridge and notify workers therefore cannot use a platform credential in any deployment; `crates/rtkd-core/bridge-milestones.json` says so. Options: **A** build SC-2 on a Linux system install (PRD-specified; several sessions; proving it needs root through a user-approved prompt; recommended), **B** ship an SC-1 server plus non-creator secret use, **C** amend the spec to let the bridge host seal straight to a remote custodian.
4. **Bridge self-approval.** The attacher's own approval no longer counts as the space's approval. A space whose only human `approval:sign` holder is the attacher can therefore never attach a bridge. Confirm or relax.

## What landed on `fix/complete-daemon` today

| Change | Commits | Review |
|---|---|---|
| wasmtime 51.0.2 for RUSTSEC-2026-0691/0692/0693 (published 2026-12-17) | `dd940b62` | self-reviewed lockfile bump |
| Secrets lane: restore race, budget settlement (explicit `before_call`), backup disclosure entries, `rtk-cell-init` shipped under a signed artifact, rotation lock, restore crash order, T-CELL status, deferred F4/F8 docs | ff to `2effa4c1` | two fresh Claude rounds; round-2 fixes self-checked |
| Windows: `transmission_retries` waited on the wrong signal | `6e9ddfef` | self-reviewed |
| Bridges lane: attach regression after merge, own-entry settlement without rewinding the sender chain, consent generations and lost-tightening republish, requester exclusion, `rtkd bridge` starts only the bridge worker, email relay-sealed with a `MailEncryption` binding read from a fresh witnessed KT lookup, mirrored-copy burn, notify journal with one owner, mail_fallback decode fix | merge `3cda877a` | three fresh Claude rounds; last round's fixes not re-reviewed |
| WASM lane: F5–F11, per-operation completion contracts (uncontracted 2xx is outcome-unknown; at-least-once requires a contract; 2xx never retried), effect reports pruned from the journal, broker policy budget renews hourly | merge `c4556963` | two fresh Claude rounds; last round's fixes not re-reviewed |
| Integration fixes: harness records the first wave's notify milestones; sender test compares the field set | `e7c21059`, `6f5c8c8d` | self-reviewed |

Lane reports with every disposition, command and exit code: `.git/lane-{bridges,secrets,calls,calls-repair,wasm,policy}-report.md`. Fresh reviews: `.git/review-claude-w2-*.md` (earlier versions kept as `*.prev-*.md`).

## Verification at `6f5c8c8d`

- `cargo test --locked --workspace --no-fail-fast`: 3,659 passed, 6 failed, 13 ignored. All 6 failures are T-CELL: two `rtk-custodian` tcell tests and four `rtk-e2e` boundaries cases that create veiled-use secrets and get `capability-absent` (no readable kernel image).
- `--all-features` per crate on this head: rtkd-core 222, rtk-net 83, rtk-store 64, rtk-wasm 54, rtk-bridges 102 (1 ignored, live Microsoft metadata), all passing; rtk-custodian 192 passed and the same 2 T-CELL failures. rtk-adapters, rtk-broker, rtk-calls and rtk-crypto passed with all features at `6e9ddfef` (45, 345, 49, 84) and were not rerun after the bridges and WASM merges.
- Before the merge commit: `cargo check --workspace --all-targets`, `cargo clippy --workspace --all-targets -- -D warnings`, rtkd-core checked alone and the rtk-api schema and contract tests all passed.

Logs are in the ignored `target-logs/` directory. `cargo xtask ci` was last run at `2effa4c1`: every gate before tests passed (fmt, tiers, unsafe, deps, secrets, license, dco, sans-io, src, minimal, inventory, vet, clippy workspace and per crate); advisories failed only on RUSTSEC-2026-0387 and RUSTSEC-2026-0620; its test phase stopped at the T-CELL tests.

**T-CELL needs a reboot.** An update removed the running kernel's (7.3.8) modules and image, so T-CELL cannot be built until the host boots 7.3.9. After rebooting, run `cargo test -p rtk-custodian --all-features --test tcell`, the T-CELL cases of `rtk-e2e --test boundaries`, secrets F5 (veiled-program files shadowing base files) and the R3a reversion.

**Windows.** The native run at `53392bc7` on `winpc` passed the all-target check and 3,077 tests with two failures. `transmission_retries` was a test defect, fixed in `6e9ddfef` and verified 10/10 on winpc. The Raft `a_minority_holder_stops_and_a_majority_takes_over::sqlite` failure is load-sensitive (3/3 alone, about 40% failure with both variants in parallel on 4 CPUs); residual product limits are the 5 s SQLite init-lock deadline in `launch.rs` and the 30 s federation redial cap. A native run of the merged branch is still needed. Launch only through a scheduled task in the logged-on session (`q1218-run.cmd` in `%USERPROFILE%\ratatoskr-qa-jODc2PKy` is the template); WMI or a plain SSH child makes `cl.exe` crash with 0xc0000142.

## Branches and checkouts

| Branch | Tip | Checkout under `.claude/worktrees/` | State |
|---|---|---|---|
| `fix/complete-daemon` | `6f5c8c8d` | repository root | integration branch |
| `feat/w2-calls` | `77815fcb` | `w2-calls` | not merged; decision 1 |
| `evidence/calls-welcome-handoff` | `9d39e682` | none | failed design, evidence only |
| `feat/w2-policy` | `61bca4b0` | `w2-policy` | not merged; decision 2; R8, R10–R13, calls F4 open |
| `feat/w2-sdk` | `455659a5` | `w2-sdk` | untouched today; 9 MAJOR from its last review; WIP on `codex/wip-w2-sdk` |
| `feat/w2-links` | `997585bb` | `w2-links` | untouched; one local change |
| `feat/w2-secrets`, `feat/w2-bridges`, `feat/w2-wasm` | merged | removed | fully contained in the integration branch |
| `integrate/wave0`, `feat/w2-authority` | unchanged | unchanged | included earlier |

## Remaining work, in order

1. Get the owner's answers to the four decisions. Then build the shared newcomer-state anchor for calls and policy, finish policy R8, R10–R13 and calls F4, and integrate both.
2. SDK lane (`feat/w2-sdk`, 9 MAJOR) and links lane.
3. Bridge credential path (decision 3), then GitHub, Discord, SMS and Teams ingest/mirror, inbound email signature mapping (member-verified from OpenPGP/S/MIME), and the state.md step 3 integrations: ping, egress/ingest registration, key rotation, manual redrive. Live provider verification needs credentials and an authorized destination.
4. W8 diagnosis and measurement on an idle reference host (`crates/rtk-e2e/tests/support/custody_scale.rs`); W2 on durable NVMe.
5. Reboot, then T-CELL tests; native Windows run of the merged branch.
6. GPT (opposite-family) review of all December 18 work once GPT is available; required by `CLAUDE.md` before anything reaches `main`.

## Machine notes

- The `dev-cache` cargo wrapper routes builds without an explicit `CARGO_TARGET_DIR` to `/opt/dev-cache` (99 GB), which filled and crashed linkers with bus errors. Always set `CARGO_TARGET_DIR` on `/home`. The wrapper also leaks three lock-file descriptors into test processes; confined-extension tests refuse inherited descriptors, so run them with a runner that closes descriptors 3–9. Both are issues for the dev-cache project.
- Per-crate `--all-features` runs each build a separate copy of the workspace; one root target reached 185 GB. Use `CARGO_INCREMENTAL=0` and delete stale targets between runs.
