# Follow-ups

Minor items left open after opposite-family verification; each names its crate and source review file.

## rtk-labels

Source review: `.git/verify-final-c-labels.md`. The completeness branch resolved the previous D8, D9 and D10 entries.

- **R1** (`ledger.rs`, link receipts): add a link-bound entry and assert that a `WebhookDelivered` receipt with `ReceiptSubject::Link` returns `not-found`; this pins the surviving link-kind guard in `broker_observations_require_matching_kind_and_path`.
- **N1** (`tests/results.rs`, manifest mutation property): draw the byte index across the entire encoded manifest, including its signature and bound list, and construct it with `EvidenceManifest::from_results` containing a result record so that record decoding is exercised.
- **N2** (`labels.rs`, host-ingest generation fence): extend `host_ingest_is_gated_by_the_label_without_the_exports_policy_flag` with a stale generation expecting `fenced` and an empty history expecting `policy-input-stale`.
- **N3** (`ledger.rs`, replay after object revocation): initialize a replayed entry's `revoked_at` from `revoked_objects`, and test replay after revocation so the inventory, entry view and link retention all preserve historical status; keep or remove the now-redundant object-level guards with that case covered.

## rtk-identity

- **PRD question (recovery signer)**: the PRD's principal key was ruled to be the recovery signer (rotation needs the old signer and one active device, §4.5). The PRD gives no mechanism for replacing a *lost* recovery signer while devices remain; the existing recovery-event machinery has no replacement-signer payload. Decide whether a device-signed replacement with an objection window (vetoable by any other device) is intended before building one.

Source review: `.git/verify-final-w1-rtk-identity.md` (final verification of wave1/rtk-identity, merged as a minor carry-over).

- **N24** (`rtk-identity`, `handles.rs` `ExternalRoleBinding::renew`, `tests/bindings.rs`): four renewal guards survive mutation because no test exercises them (`attestation.principal != self.principal`, `attestation.key != self.key`, `validity_start != attestation.validity_start`, `validity_start >= self.expiry`); extend `renewal_requires_exact_signed_interval_and_a_still_live_binding` with one renewal per guard (another principal, another external key expecting `PolicyDenied` with the binding unchanged, a `validity_start` equal to the old `expiry`, a `validity_start` that differs from the attestation's).

## rtk-adapters

Source review: `.git/verify-final-w2-rtk-adapters.md` (final verification of wave2/rtk-adapters, merged as a minor carry-over).

- **N8** (`rtk-adapters`, `hooks.rs` `is_unrestricted_group`, `tests/hooks.rs`): only the restricted side of the matcher predicate that install and uninstall share is tested, so narrowing it to an absent `matcher` keeps every hooks test green while install would refuse an existing match-all group (`"matcher": "*"` or `""`) as a conflict and uninstall would leave this build's `rtk inbox` handler registered in it; add a test that, for both the Claude and the Codex file, installs over and uninstalls from `"*"` and `""` groups holding that handler (install unchanged, uninstall empties both groups' `hooks`).

## rtk-delivery

Source review: `.git/verify-final-c-delivery.md`.

- **V1** (`handling.rs`, first DLQ timestamp): add the verifier's `a_requarantine_after_redrive_keeps_the_first_dlq_time` case to `tests/handling.rs`; DLQ, manual redrive, re-quarantine and another DLQ must retain the first DLQ time and refuse redrive at the original seven-day boundary.
- **V2** (`control.rs`, cleanup boundary): add `(t(10), true)` to `late_cleanup_is_recorded_without_claiming_timely_completion`, so a step completed exactly at its deadline still prevents `CleanedUp` when every other step has completed.
- **V3** (`handling.rs`, deferral backoff): extend `deferral_requires_a_future_time_inside_the_existing_deadlines` with a `RetryPending` row and `until = next_at - 1`, expecting `malformed` without shortening the retry backoff.
- **V5** (`outbound.rs`, quarantine clock guard): assert that `dead_letter_quarantine` before the quarantine time returns `malformed` with an unchanged snapshot, or remove the redundant guard.

## rtk-retention

Source review: `.git/verify-final-c-delivery.md`.

- **V4** (`derivatives.rs`, citation escaping): assert the exact citation for `PrincipalId::from_bytes([0xff; 16])`, whose encoded ID contains digits, and assert the generated escape for a backslash; this pins digit pass-through and backslash encoding.
- **V6** (`derivatives.rs`, citation handle contract): document that the identity layer supplies a PRECIS-validated handle, or explicitly escape the invisible Hangul fillers U+115F, U+1160, U+3164 and U+FFA0 that `is_alphanumeric()` currently passes through.

## rtk-harness

Source review: `.git/verify-final-c-labels.md`.

- **N4** (`tests/coverage.rs`, evidence derivation): assert that every observed capability has `EvidenceStatus::Rehearsed` and that `manifest.validate()` fails only because the manifest is not signed, pinning the result kind and outcome as well as pair coverage.

## rtk-net

Source review: `.git/verify-final-c-ipc-net.md` (joint rtk-ipc/rtk-net verification).

- **N1** (`http2.rs`, excluding preface bytes from application progress): removing `suppress_application_writes()` survives the suite. No production fix is required; retain this as an accepted coverage gap, or simplify by removing `track_writes`, `suppress_application_writes` and the corresponding README claim while retaining `mark_application_write`. Do not introduce a racy reset-after-TLS test.

## rtk-explain

Source review: `.git/verify-final-w3-rtk-explain.md`.

- **R2-1** (`consent.rs`, standing-allowance history): make `list` return a `Result` and reject history for another principal, versions not strictly increasing, or versions at or above the current manifest with `malformed`; add a test for each rejection so an incorrectly ordered history cannot silently understate allowance age.
- **R2-2 — HIGH PRIORITY** (`preflight.rs`, approval composition): dropping `!requirement.human_required` from the early return at the review's line 677 still passes the suite and would allow a ceremony-only operation. Register an operation with `approval_required=false`, `ceremony_required=true` and no approval input, and assert `Refused(CeremonyRequired)`. Also change the supplied approval context's `op` and `args` after signing and assert that the action's binding still governs, and pin `Unknown` against `Deferred` in the decision-lattice test.

## rtk-api

Source review: `.git/verify-final-w3-rtk-api.md`. I1 was addressed during integration with parsed JSON comparisons and recursively key-sorted digests.

- **R1** (`README.md`, decoder/schema contract): document that the decoder accepts a superset of the published schemas and that the schemas define the contract; the remaining positional-struct, unit-variant-object and omitted-retention-ceiling encodings predate the fix round. If strict equality is later required, use a cached generated-schema validator before typed decoding while preserving exact bound outcomes.
- **T1** (`tests/secret_policy.rs`, request envelope): add an unknown envelope member and a duplicate `operation` to `dispatch_envelopes_require_objects_and_operation_strings`, asserting refusal through both `Request::from_json` and ordinary serde decoding.
- **T2** (`tests/dtos.rs`, preflight decoder): loop over all ten supported operations from the request corpus, asserting the expected variant through decode/re-encode equality, and refuse an eleventh operation.
- **T3** (`tests/schemas.rs`, integer bounds): walk OpenAPI, every MCP input schema and every standalone request/response schema, asserting that every integer node has both `minimum` and `maximum` so a future unsupported integer width cannot become unbounded silently.
- **N6** (`registry.rs` and `dto/intent.rs`, object-only decoding): explain the mirror enum and reparse on the first use, and share the small `object_json(deserializer)` object check so repeated variants and field attributes do not drift unnoticed.

## rtk-secrets

Source review: `.git/verify-final-w3-rtk-secrets.md` (r3), with the surviving-mutant definitions in `.git/verify-final-w3-rtk-secrets-mutants.py` and explanations in `.git/verify-final-w3-rtk-secrets-r1.md`.

- **n6** (`registry.rs` / `labels.rs`, Appendix G recovery-bound wording): emit the current version's term last instead of ordering all terms by `VersionId`, and pin the sentence when the newest version has the smaller ID.
- **N06** (`budget.rs`, register recipient guard): test a non-recipient custodian's reservation and require refusal with unchanged register state, so it cannot burn slots it cannot use.
- **N07** (`budget.rs`, register sequence guard): test an equal and a lower sequence with the correct expected head and require refusal with unchanged register state.
- **N39** (`machine.rs`, high-value write grant): exercise recording the residual label with a grant that does not permit the high-value write, and assert that the label remains conservative.
- **N50** (`epoch.rs`, anchored commit): pass a release authorization to `AnchorGuard::commit` and assert refusal without redeeming it or advancing the anchor.
- **N3** (`README.md` / `tests/use_paths.rs`, independent custodian counts): qualify the total clamp as covering only spend recorded in the same state; for separate custodian states the creator must ensure `count >= sum(max(spend_i, size_i))` and never size a carried slice below its uses plus relayed allowance. Add the verifier's two-state example so the test does not claim a global clamp.
- **N4** (`machine.rs`, carry/reset authority): document that drivers obtain `carry_counts` only from the creator-signed rotation and default to reset, or bind the decision into the signed budget policy and read it there.
- **N5** (`README.md`, refused rotation): state that a refused rotation makes the handle unusable until a corrected signed policy or authorized reset is applied; a driver holding a newer generation must not continue admitting uses under the older one.
- **N6** (`tests/use_paths.rs`, later carried rotations): extend relay-transfer and restored-state tests with another carried rotation that raises the count; assert that transferred allowance stays debited, restored/exported slices stay zero, and the shared-state total still includes discarded slices' recorded spend (surviving mutants R09, R10 and R21).
