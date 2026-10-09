# Workspace gates

`cargo xtask ci` is the CI entry point. Individual gates fail with a nonzero exit status and name the offending input. Gates do not install system tools.

## License and contribution intake

`cargo xtask license` requires the exact first-party expression `Apache-2.0 OR MIT` chosen by PRD §25 B1, either written explicitly in a member manifest or inherited from the workspace. Both `LICENSE-APACHE` and `LICENSE-MIT` must be present and nonempty, and release staging copies both.

`cargo xtask dco` checks every commit in `bb8e9f93c55eaa5d288592f92b27cd5459c61444..HEAD`. This fixed, exclusive baseline was the current main HEAD when this gate was introduced on 2026-10-09. Earlier history is grandfathered because it predates DCO enforcement; moving main does not move the baseline. Full history is required, and an unrelated or missing baseline fails closed. Each new commit, including a merge, must have its author's `Signed-off-by: Name <email>` in the Git trailer block. Use `git commit --signoff`; SSH commit signing and DCO are separate requirements.
