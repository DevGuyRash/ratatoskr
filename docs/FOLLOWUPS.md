# Follow-ups

Minor items left open after opposite-family verification; each names its crate and source review file.

## rtk-labels

Source review: `.git/verify-final-w1-rtk-labels.md` (final verification of wave1/rtk-labels, merged as a low-severity carry-over).

- **D8** (`rtk-labels`, `ledger.rs` replay): replaying an authorized, never-started attempt that was recorded `Rejected` restores a "possibly delivered" exposure mark that the live path never made; document the conservative divergence in the `replay` doc comment and pin it with one assertion in the live-versus-replayed test.
- **D9** (`rtk-labels`, `labels.rs` render with `ledger.rs` reconciliation): a reconciled delivery is dated with the reconciliation time instead of the delivery time, so the history line is wrong when reconciliation happens a day or more later; keep the first mark's time per ledger and take only the `possible` flag from the latest, and add a test that reconciles on a later day.
- **D10** (`rtk-labels`, `tests/public.rs`): no test replays a `host_operated = false` attempt, outcome and reconciliation and asserts `history.exposures().is_empty()`, so the claim that independent destinations gain no replay mark is untested.
