# Workspace gates

`cargo xtask ci` is the CI entry point. Individual gates fail with a nonzero exit status and name the offending input. Gates do not install system tools.

## License and contribution intake

`cargo xtask license` requires the exact first-party expression `Apache-2.0 OR MIT` chosen by PRD §25 B1, either written explicitly in a member manifest or inherited from the workspace. Both `LICENSE-APACHE` and `LICENSE-MIT` must be present and nonempty, and release staging copies both.

`cargo xtask dco` checks every commit in `bb8e9f93c55eaa5d288592f92b27cd5459c61444..HEAD`. This fixed, exclusive baseline was the current main HEAD when this gate was introduced on 2026-10-09. Earlier history is grandfathered because it predates DCO enforcement; moving main does not move the baseline. Full history is required, and an unrelated or missing baseline fails closed. Each new commit, including a merge, must have its author's `Signed-off-by: Name <email>` in the Git trailer block. Use `git commit --signoff`; SSH commit signing and DCO are separate requirements.

## Decision source

`cargo xtask sans-io` parses tier-1 Rust source, including inactive platform branches and macro bodies, and rejects direct ambient clocks, entropy sources, filesystem/network/process access, and output macros. Explicit imports and aliases are resolved; injected RNG calls and pure time values are allowed. Comments, string literals, and inline `#[cfg(test)]` modules are not executable production code. This is a source lint, not whole-program effect analysis: dependencies and procedural macro implementations still need review. The stricter dependency-graph obligation remains depends-on-rtk-crypto (its unconditional OS RNG and rtk-env connection must be feature-separated by their owners).

## Offline supply tools

`cargo xtask auditable` requires `cargo-auditable` and `cargo-audit` with binary scanning. It builds all workspace binaries with all features, offline and locked, in `target/xtask-auditable`, then runs `cargo audit --no-fetch --no-yanked bin` on each executable Cargo reports. Cargo-audit uses its locally provisioned advisory database and refuses missing or stale data; this gate neither downloads tools nor refreshes the database. Yanked-package checking remains the separate cargo-deny responsibility. A missing executable artifact, missing tool, or failed audit fails the gate locally and in CI.

`cargo xtask vendor` uses `cargo vendor --offline --locked --versioned-dirs` in a temporary directory, checks every external locked package, package checksum, recorded file hash, and file inventory, and removes the tree on completion. It rejects missing or extra files, unpinned packages, and symlinks. Release source trees stay outside Git, as ARCHITECTURE §11 requires.

`cargo xtask inventory` writes `target/xtask-supply/inventory.json`. INV-1 records native build/link inputs; INV-2 records build scripts and proc macros; INV-3 records ABI and binding generators; INV-4 records the exact pinned compiler and reports reproducibility as unproven; INV-5 records browser assets and page generators; INV-6 records compiled WASM assets; INV-7 records container/VM image inputs; INV-8 records an actual PostgreSQL 18 server's version and complete `pg_settings`. Every file entry has a content hash, and empty categories have an explicit absence reason. PostgreSQL is started only on a private Unix socket, queried, and stopped; its baseline configuration is explicitly distinguished from production and the testkit's non-durable process-crash profiles. Runtime-loaded extensions and production deployments must supply their own inventory/evidence; this CI probe does not certify them.

`cargo xtask src` checks `xtask/security-components.toml` against all 31 PRD §22.3 decisions, verifies the recorded source files and provider dependency edges in the locked graph, and rejects first-party implementations of primitive-provider traits. Missing implementations remain visible as owner-specific dependencies or `capability-absent`, including WebAuthn, pairing, and the current bridge stub. The register cannot grant reviewed status. This is a provenance and adoption-boundary gate: static syntax checks cannot prove that arbitrary code contains no ad hoc cryptographic algorithm, and independent code review remains required.
