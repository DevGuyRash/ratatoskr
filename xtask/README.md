# Workspace gates

`cargo xtask ci` is the CI entry point. Individual gates fail with a nonzero exit status and name the offending input. Gates do not install system tools.

## License and contribution intake

`cargo xtask license` requires the exact first-party expression `Apache-2.0 OR MIT` chosen by PRD §25 B1, either written explicitly in a member manifest or inherited from the workspace. Both `LICENSE-APACHE` and `LICENSE-MIT` must be present and nonempty, and release staging copies both.

`cargo xtask dco` checks every commit in `bb8e9f93c55eaa5d288592f92b27cd5459c61444..HEAD`. This fixed, exclusive baseline was the current main HEAD when this gate was introduced on 2026-10-09. Earlier history is grandfathered because it predates DCO enforcement; moving main does not move the baseline. Full history is required, and an unrelated or missing baseline fails closed. Each new commit, including a merge, must have its author's `Signed-off-by: Name <email>` in the Git trailer block. Use `git commit --signoff`; SSH commit signing and DCO are separate requirements.

## Decision source

`cargo xtask sans-io` parses tier-1 Rust source, including inactive platform branches and macro bodies, and rejects direct ambient clocks, entropy sources, filesystem/network/process access, and output macros. Explicit imports and aliases are resolved; injected RNG calls and pure time values are allowed. Comments, string literals, and inline `#[cfg(test)]` modules are not executable production code. This is a source lint, not whole-program effect analysis: dependencies and procedural macro implementations still need review. The stricter dependency-graph obligation remains depends-on-rtk-crypto (its unconditional OS RNG and rtk-env connection must be feature-separated by their owners).
