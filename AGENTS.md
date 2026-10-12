# Working in the Ratatoskr repository

Ratatoskr is an end-to-end-encrypted, agent-first communication platform written in Rust. The product requirements are `context/PRD.md`; their implementation-oriented extraction is `context/spec/NN-*.md`; the engineering contract is `docs/ARCHITECTURE.md`; `docs/feature-map-a.md` and `docs/feature-map-b.md` map every feature ID to the crate that owns it; `docs/notes/` holds verified API notes for adopted components (OpenMLS, Biscuit, age, KT/witness, webhooks, wasmi, str0m/SFrame, Linux sandbox, OHTTP/PRECIS/OPAQUE). Read `docs/ARCHITECTURE.md` before changing code.

## Rules

- Stay inside the crates you were assigned. You may add entries to the root `Cargo.toml` `[workspace.dependencies]` (reuse listed versions) and to `docs/DEPENDENCIES.md`.
- Every change to `Cargo.lock` requires running `cargo vet regenerate exemptions --locked --frozen --store-path xtask/supply-chain` from the workspace root (offline) and committing the regenerated store with the lockfile change, because the vet gate checks every locked dependency.
- Respect the tier order in `docs/ARCHITECTURE.md` §2 (`cargo xtask tiers` checks it). Tier-1 decision crates are sans-I/O: no clock reads, no randomness draws, no I/O; they take `now` and an injected RNG.
- `#![forbid(unsafe_code)]` everywhere except `rtk-ffi`. Newtype IDs. Errors implement `rtk_types::HasOutcome` and map to the PRD's exact typed outcome strings. Secret material is zeroizing and never `Debug`/`Display`/`Serialize`. No panic reachable from untrusted input.
- **Do not over-engineer.** Build what the PRD and specs require with the simplest correct design: no speculative traits, plugin systems, configuration knobs, or abstraction layers that nothing needs now. Do build the full required behavior; no stubs or placeholder TODOs for required features. Where the PRD says a capability is unavailable in this build, return its exact typed refusal.
- **Tests prove behavior** through public interfaces: integration tests in `tests/`, end-to-end tests in `rtk-e2e`, property tests for parsers of untrusted input, unit tests only for edge-heavy pure functions. No brittle tests of internals.
- Commit small and often with conventional commits scoped to the crate (`feat(rtk-kt): …`, `fix(rtk-net): …`, `test(rtk-wake): …`). Commits are SSH-signed automatically (this repository's local git config uses a dedicated build signing key); never disable or bypass signing, and if a signature fails, retry with a short backoff. Leave no uncommitted work.
- Never commit a secret-shaped literal, even a fake one or a published test vector: hosted secret scanners flag token formats (`ghp_…`, `AKIA…`, `whsec_…`, PEM private keys and others). Assemble such test values at run time (for example `["gh", "p_", body].concat()`); `cargo xtask secrets` enforces this in CI.
- **Do not push, open pull requests, or merge.** Implementers and fixers commit on their own branch only; the orchestrator integrates each branch into `main` after its opposite-family review passes (see Review policy). This repository's convention overrides any general instruction to push, open a pull request, or merge when checks pass.
- Implementers and fixers do not spawn sub-agents or call other models to review their own work; the orchestrator runs every opposite-family review.
- Before finishing: `cargo fmt`, then `cargo build`, `cargo test`, and `cargo clippy --all-targets -- -D warnings` for your crates must pass.
- PostgreSQL 18 binaries are in `/usr/bin`; `rtk-testkit` starts temporary clusters for tests.

## Review policy

Every change is reviewed by a model from the opposite family before it merges: work written by a GPT model (GPT-6 Astra via Codex) is reviewed by Claude Sonnet, and work written by a Claude model is reviewed by GPT-6 Astra. This includes fix commits and merge-time follow-up commits, not only first implementations. A review names correctness bugs, PRD/spec violations, security defects, missing or untested owned features, and over-engineering; the author's family then fixes, and the fix diff is reviewed again by the opposite family.
