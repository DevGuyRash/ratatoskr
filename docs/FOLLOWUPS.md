# Follow-ups

Minor items left open after opposite-family verification; each names its crate and source review file.

## rtk-labels

Source review: `.git/verify-final-w1-rtk-labels.md` (final verification of wave1/rtk-labels, merged as a low-severity carry-over).

- **D8** (`rtk-labels`, `ledger.rs` replay): replaying an authorized, never-started attempt that was recorded `Rejected` restores a "possibly delivered" exposure mark that the live path never made; document the conservative divergence in the `replay` doc comment and pin it with one assertion in the live-versus-replayed test.
- **D9** (`rtk-labels`, `labels.rs` render with `ledger.rs` reconciliation): a reconciled delivery is dated with the reconciliation time instead of the delivery time, so the history line is wrong when reconciliation happens a day or more later; keep the first mark's time per ledger and take only the `possible` flag from the latest, and add a test that reconciles on a later day.
- **D10** (`rtk-labels`, `tests/public.rs`): no test replays a `host_operated = false` attempt, outcome and reconciliation and asserts `history.exposures().is_empty()`, so the claim that independent destinations gain no replay mark is untested.

## rtk-identity

- **PRD question (recovery signer)**: the PRD's principal key was ruled to be the recovery signer (rotation needs the old signer and one active device, §4.5). The PRD gives no mechanism for replacing a *lost* recovery signer while devices remain; the existing recovery-event machinery has no replacement-signer payload. Decide whether a device-signed replacement with an objection window (vetoable by any other device) is intended before building one.

Source review: `.git/verify-final-w1-rtk-identity.md` (final verification of wave1/rtk-identity, merged as a minor carry-over).

- **N24** (`rtk-identity`, `handles.rs` `ExternalRoleBinding::renew`, `tests/bindings.rs`): four renewal guards survive mutation because no test exercises them (`attestation.principal != self.principal`, `attestation.key != self.key`, `validity_start != attestation.validity_start`, `validity_start >= self.expiry`); extend `renewal_requires_exact_signed_interval_and_a_still_live_binding` with one renewal per guard (another principal, another external key expecting `PolicyDenied` with the binding unchanged, a `validity_start` equal to the old `expiry`, a `validity_start` that differs from the attestation's).

## rtk-adapters

Source review: `.git/verify-final-w2-rtk-adapters.md` (final verification of wave2/rtk-adapters, merged as a minor carry-over).

- **N8** (`rtk-adapters`, `hooks.rs` `is_unrestricted_group`, `tests/hooks.rs`): only the restricted side of the matcher predicate that install and uninstall share is tested, so narrowing it to an absent `matcher` keeps every hooks test green while install would refuse an existing match-all group (`"matcher": "*"` or `""`) as a conflict and uninstall would leave this build's `rtk inbox` handler registered in it; add a test that, for both the Claude and the Codex file, installs over and uninstalls from `"*"` and `""` groups holding that handler (install unchanged, uninstall empties both groups' `hooks`).
