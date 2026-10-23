# Follow-ups

Minor items left open after opposite-family verification; each names its crate and source review file.

## rtk-cli

Source review: `.git/verify-final-fs-cli.md`.

- **M1 daemon handoff** (`rtkd-core`, secret ingestion): produce the authenticated `SecretIngestPlan` and assemble the durable secret-message handoff after the custodian seals it. `rtk-api` currently exposes only a metadata plan; its completion does not represent message publication. The CLI's direct custodian outcome and socket/UID guards are exercised through the real binary against conforming handoff fixtures; when the daemon path lands, carry the sealed payload and policy into its finalization operation instead of discarding them.
- **m1 token persistence** (`rtkd-core`): persist and revoke per-client local API credentials through daemon-owned lifecycle operations; CLI/MCP signal cleanup now independently reaps their owned daemon leases.
- **N7** (`command.rs`, `dm --from-bridged`): the CLI form is named by spec 04 §6.11, but `rtk-api::dto::DmRequest` still requires a `target`; the catalogue owner must make that field optional (or add the bridged-target DTO) before the surface can forward the form. The CLI keeps this as an API dependency rather than returning a silent capability gate.
- **R3 KT trust provisioning** (source review `.git/verify-final-fs-cli-r2.md`; `rtkd-core` installer/operator handoff, consumed by `rtk-cli`): no shipped workspace path writes `<state-dir>/kt-trust.rce`. Provision the public log origin/key, VRF key and independently declared witness policy through the installation trust channel before native link opening can succeed (PRD §7.6; spec 05 E-7.6-5). Until that handoff exists, an operator must supply the canonical file described in `crates/rtk-cli/README.md` or select it with `RTK_KT_TRUST`; a fresh installation fails closed with `policy-input-stale`, as the native binary regression verifies. Fetching these pins from the link server would not supply independent trust.
- **R5 non-message locator results** (source review `.git/verify-final-fs-cli-r2.md`; `rtk-api` catalogue and `rtkd-core` dispatch, consumed by `rtk-cli`): native and web message locators now reach `locator.resolve` through the SDK's existing parser. The SDK also resolves thread and space targets, but `LocatorResolve` returns only `MessageView`, and the daemon maps these other resolved variants to `target-mismatch`. Extend the result DTO and daemon mapping to preserve those locations (PRD §6.12; **DM-6.12-LOCATOR-RESOLVE**), then add binary tests for those targets. The CLI cannot manufacture the endpoint's membership or target state, and a second locator decoder would duplicate the SDK owner.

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

## rtk-store and rtk-store-pg

Source review: `.git/verify-final-c-store.md` (r2). These are the accepted N9–N12 follow-ups, not integration blockers.

- **N9** (`rtk-store/src/object_journal.rs`, orphan dedup lookup): pass the dedup index's recorded position into `committed_dedup` as a traversal floor, so an orphan at the head of a long journal does not scan to genesis twice; add a request-counting orphan retry test that demonstrates constant cost.
- **N10** (`rtk-store/src/object_journal.rs`, head repair): `load_head` can conditionally PUT a repaired head from read paths and fence an in-flight holder once. Restrict repair to holder operations (`advance_generation`, `append_cas`) or document that readers require head-object write access.
- **N11** (`rtk-store/src/object_journal.rs`, head ETag): return an optional ETag from `save_head` and require it only where repair needs it; a successful LocalOnly PUT whose caller discards the tag currently reports `CommitUnknown` when the response omits it.
- **N12** (`rtk-store/tests/object_journal.rs`, `rtk-store/tests/dedup_lookup.rs`, `rtk-store-pg/tests/dedup_lookup.rs`): compare fresh-append request counts at two journal lengths instead of asserting the literal total 15. The 4,000 durable SQLite/PostgreSQL appends can remain; their fsync cost under saturated storage is environmental and does not justify changing testkit defaults.

## rtk-links

Source reviews: `.git/review-c-labels.md` and `.git/review-c-ipc-net.md`, “Wave-3 adaptations at merge”.

- **Disclosure receipts** (`machine.rs`, `serving.rs` and the creation driver): carry the `LinkId` alongside each disclosure intent, bind authorization with `AuthorizedIntent::for_exported_object(ExportedObjectId::Link(link))`, and restore it with `replay_for_exported_object`; otherwise `DisclosureLedger::observe` cannot record the emitted `LinkRedeemed` receipt and returns `not-found`.
- **HTTPS origins** (`machine.rs`): check `Protocol::Https` wherever an HTTPS-only origin is intended. `Destination::parse` and `Origin::parse` also accept `smtp://` and `imap://` (as well as the previously accepted non-HTTPS schemes).

## rtk-authority

Source reviews: `.git/review1-gpt-w2-authority.md` (round 1; F1 and F2 were left open by decision, their owners named below) and `.git/review2-gpt-w2-authority.md` (round 2).

The daemon role serves tickets, device codes, org-managed and first-human enrollment, the status monitor and OPAQUE through the local API (`POST /v1/authority`). The audit rows ID-4.2-DEVCODE, ID-4.2-ORGENR and ID-4.11-OPAQUE stay PARTIAL until these consumers exist, and they belong to other lanes:

- **F1, `rtk enroll` and installation** (owner: the CLI/API lane, batches 19 and 21: `rtk-api`, `rtk-cli`, `rtkd-core` ops, with `rtk-sdk` and `rtk-broker`): no surface yet takes a ticket or a device code, calls the authority, or installs the result with `Endpoint::install_identity`; `rtk enroll` still runs the old operation (`ops/device.rs`, `EnrollRequest`). The authority is reachable only through its owner's local API; an agent's own endpoint needs a broker route to the org's authority (a capability ID in `rtk-types`, a frame service in `rtk-broker`) before `rtk enroll` can drive the rendezvous from a headless machine (PRD §4.2; spec 02 T-ENR-5, T-ENR-6). The org-enrolled space label ("admitted by ⟨org⟩ enrollment") and the agent card are the same lane's, through the existing label computation.
- **F1, cross-principal first admission** (owner: `rtk-identity` `DeviceSet`, with the CLI/API lane): a device-code or parent-ticket agent's first certificate is admitted by another principal's device, and `DeviceSet::from_initial` accepts only a self-admitted one. The authority records and publishes such a certificate in KT; an endpoint cannot yet build its device set from it (org-managed agents use `from_initial_org` and can).
- **F1, cards and explain read another authority instance** (owner: `rtkd-core` ops, batches 19 and 21): `ops/key.rs` (`KeyList`) and `ops/diagnostics.rs` consult the endpoint's own `identity-authority/` instance, not the supervised `authority/` role, so the external-key status the role polls does not yet reach those surfaces.
- **F2, a bridge or gateway consumer of the OPAQUE web-session credential** (owner: the bridges and gateway work, batch 14 `rtk-bridges` and `rtk-gateway`): the role issues purpose-scoped five-minute credentials and checks them through its own `WebSession` call, and backup retrieval is complete through the local API; no bridge or gateway process yet signs a human in with the exchange or validates the credential on a web-session request (PRD §4.11, §4.8).
- **Handles, re-identification, approval service and verifier over the role** (`rtkd-core` `roles/authority`): the library implements them; the role's request set does not carry them yet.
- **Compromise evidence for a binding already revoked** (owner: `rtk-authority` `monitor.rs`, `submit_external_revocation`): evidence is taken once per binding, expired or not, so that repeated submissions cannot make the authority journal unbounded entries. A binding that a statement revoked first (without a compromise time) therefore does not learn one from OpenPGP evidence that arrives afterwards. Recording an earlier compromise time on a revoked binding needs a bound on how often it can be raised (for example, only a strictly earlier time, once per binding); PRD §4.11 does not say.
- **Legacy status watches** (`monitor.rs`): a watch registered by a build without the polling index is not enumerated by `monitor_page` until its binding is renewed, and a watch registered without its OpenPGP certificate (`monitor_binding` rather than `register_monitor`) accepts a certificate-carrying revocation but not a standalone signature. No shipped build stored either, because the role did not exist; renew any such binding with `register_monitor`.
- **Copies of a private frame and of the bearer's key schedule that this code does not own** (owner: `rtk-crypto` and the workspace dependency set for the first; `rtkd-core` `api` for the second): the daemon wipes every buffer it allocates for an authority frame (enrollment bearers, OPAQUE messages, web-session credentials) and wipes a received frame it holds the only handle to (a small request that arrived with its headers, which is where a bearer travels), but a frame that shares hyper's connection read buffer (every frame of a body that arrives in several reads) stays there until hyper reuses or frees it, and `local_post` may have hyper flatten a request into its write buffer. And `EnrollmentBearer::rng` derives its stream with HKDF-SHA-256 inside `hkdf`, `hmac` and `sha2`, which the workspace builds without their `zeroize` features (checked with `cargo tree -e features`); `hmac` 0.13 holds the key-derived hash states of its inner and outer pads in its own struct, and `sha2` wipes a state on drop only when built with `zeroize`. So each derivation leaves key-derived bytes in memory this code cannot reach (and stack residue that no feature reaches). Wiping them needs a private-frame transport that does not pass through hyper's buffers (the supervisor's secret-frame IPC is one) and the `zeroize` features of `hmac` and `sha2` enabled in the workspace dependency set, which is the crypto owner's to decide for every HKDF and HMAC user. Until then the claim, in the code beside each, is only that this code leaves no unwiped copy of its own.
- **Backups past one frame** (`rtk-authority` `MAX_ENCRYPTED_BACKUP`, `rtkd-core`): a backup crosses the 1 MiB IPC frame in one piece each way, so the limit is 960 KiB. A larger limit needs a chunked upload and retrieval protocol with its own authenticated read handle; the PRD sets no backup size.

## rtk-broker

Source reviews: `.git/verify-final-w3-rtk-broker.md` and `.git/verify-final-w3-rtk-broker-minor.md`. The final minor round resolved N1–N6 and P1–P2. The earlier APNs HTTP/2 item from `.git/review-c-ipc-net.md` is also resolved by the provider implementation and conforming HTTP/2 fixture.

- **W2 capacity evidence** (`THROUGHPUT.md`, `rtk-e2e`): the live fan-out and catch-up regressions prove bounded batching and reduced durable commit counts, not PRD §15.3 W2's sustained 15,000 recipient deliveries/s, bounded memory or latency in other spaces. Run the complete workload on named reference hardware and storage before making a capacity claim; per-recipient reads and writes remain proportional to fan-out.
- **Federation test storage latency** (`tests/federation.rs`): snapshot replay now completes the authority handshake explicitly and waits for both peers with Tokio time held stationary, so 1,050 sequential durable commits are not a 30-second performance assertion. The testkit's separate five-minute deadlock guard still requires storage to make progress. These replay and checkpoint regressions do not certify PRD §15.3 W5 latency on reference hardware.

## rtk-sdk

Source reviews: `.git/verify-final-w3-rtk-sdk.md` and `.git/verify-final-w3-rtk-sdk-r7.md`. Round 7 resolved N1–N2, M1–M3 and the W1 feature-map documentation advisory; the accepted declines leave the following future obligations.

- **Pre-distribution record-version boundary** (source review `.git/verify-w1-labels-r2.md`, §3/N5; ARCHITECTURE §4.2): earlier development/test stores containing `space`, `join`, `airlock`, `gateway-inventory` or `admission-data` records without the `sdk-record-version` marker are refused with `capability-absent` before MLS or partial space state is loaded. No migration is provided: identity keys remain in the key store, but the old space store is unusable until it is deliberately discarded. Revisit this decision before any build is distributed; subsequent incompatible layout changes then need a real data migration, which the single global `RECORD_VERSION` marker does not provide.
- **Historical device-key rotation** (`facts.rs`, `evidence.rs`): `PrincipalFacts` currently carries no device-key rotation record, so reachable devices retain their certificate keys. When rotation is added, make `evidence::historical_key` select the key in force at the signature time and test replay across rotation; do not assume the current key authenticates historical evidence.
- **W1 fleet certification** (`rtk-e2e`, `docs/feature-map-b.md`): the SDK's WSS session test proves wake delivery, message content and all three receipts under a hang watchdog. PRD §15.3 W1 requires fleet p99 with 300 active and 5,000 dormant agents, 200 spaces and 20 messages/s on published reference hardware with the build and configuration named. The feature map now assigns that measurement to the fleet benchmark; no per-message debug timing result certifies W1.
- **W2 recipient capacity** (source review `.git/verify-w1-labels-r3.md`, §3/R3-5; `facts.rs::principal_of`, `receive.rs::follow_chain`): ordinary received items still scan recorded principals to resolve the sender's device, so `PrincipalFacts` decode counts grow with roster size even when only two members declare destinations. Index that lookup in the identity/receive owner and measure complete recipient processing in release builds at PRD §15.3 W2's 300 members and 50 messages/s before making a capacity claim. The labels regression establishes removal of the quadratic declaration lookup; it does not certify W2 throughput.

## rtkd-core

Source review: `.git/verify-final-w4-rtkd-core.md` (round 2, minors 1 and 2 and the accepted install gate).

- **Minor 1** (`sandbox.rs`, keeper cleanup after supervisor death): the keeper shares init's mount namespace, so `pivot_root` makes the absolute host `plan.root` path unresolvable and leaves an empty `rtkd-cell-*` directory after the supervisor is killed. The verifier confirmed the smallest fix: before spawning init, set the keeper's current directory to `plan.root.parent()` and retain `plan.root.file_name()`, then remove that relative name in the supervisor-death branch. Extend `sandbox_lifetime_follows_the_process` with a private `TMPDIR` for the `sandbox-parent` child and assert that it contains no `rtkd-cell-*` after `waitpid(keeper)`. The graceful `SandboxChild::drop` path already removes the directory.
- **Minor 2** (`platform.rs`, class reports): `ClassReport` and `PlatformReport` lack the `construction_id` required by spec 14 §17.5. Add a stable construction identifier from the classifier table (for example `linux-userns-landlock-seccomp`, `linux-system-service-identity`, `remote-use-api` or `none`) to the serialized report and pin it in the existing serialization test; prose labels and `basis` alone do not identify the construction.
- **Owned installation gap** (`service.rs`, **DMN-17.5-INSTALL-SYSTEM** and the install half of **DMN-17.5-LINUX-SYSTEM**): `SystemInstall::apply` and `uninstall` deliberately return `capability-absent` without mutation, including for root. Building the dedicated users, units and directories and their uninstall lifecycle remains owned by `rtkd-core`, with `rtk-cli` as caller. Until that implementation lands, a package or operator must provision the generated sysusers/tmpfiles/unit text, and Linux system SC-2 is earned only from observed authenticated service identity and 0700 store ownership, never from generated install artifacts.

## rtk-custodian

Source reviews: `.git/review-rtk-custodian-fixes-claude.md` n3, `.git/verify-final-w3-rtk-custodian.md` “n3 decline (issuer scope evidence): justified”, and `.git/verify-final-w3-rtk-custodian-r3.md` (merge verdict).

- **PRD reading note (declined n3, twin issuer identity/scope evidence)**: PRD §7.11 MRA-2 defines a twin as the same principal with identical issuer-enforced scope and requires fallback to MRA-3 when no distinct independent twin exists. An authenticated token reply without subject or scope evidence does not prove those conditions; omitted OAuth fields must not be inferred from the request to label the pair twin-gated. Keep the safe MRA-3 fallback unless authenticated equality is established. The claimed recipient-availability defect was also disproved: `issuer-scope/` records are global within a shared deployment (`keys.rs::global_record`), not confined to the exchanging member. Commit `fd0736c` covers absent subject, absent scope and mismatched scope; this is a documented PRD reading, not an outstanding implementation defect.

## rtk-calls

Source review: `.git/review-c-calls-audio.md`, with fix dispositions in `.git/worktrees/c-calls-audio/fix-report.md`. The fix round resolved M1, m1–m4 and n1–n3; the orchestrator verified the timing regression (mutant fails 3/3, real implementation passes 3/3). Wave-4a integration corrected n4's stale codec note and process-test timing references. The remaining evidence limitation from m1 is non-blocking.

- **m1 allocation-guard evidence** (`src/signaling.rs`, `check_size`): the new ingress tests pin context binding and the SDP bounds, but do not independently prove the frame-size check's pre-decode allocation effect because the SDP bound rejects the same oversized inputs. Retain this as an accepted coverage gap; any future allocation probe must distinguish pre-decode rejection from the later SDP refusal.

## rtk-testkit

Source review: `.git/verify-final-c-testkit-fakes.md`. The first review's major, minor and nit findings are resolved or accepted as documented scope; N1–N3 below are the final verification's non-blocking findings.

- **N1** (`src/canary.rs`, duplicate leak reports): overlapping padded, unpadded and interior base64 patterns can emit identical `Leak` entries for one occurrence. Include the encoding in each sort key and deduplicate the sorted results, including directory-scan tuples; a non-empty result already signals a leak correctly, but callers must not assume one entry per occurrence until this is fixed.
- **N2** (`README.md`, `src/lib.rs`, scanner scope): qualify embedded base64 detection at any byte alignment as applying to values of at least seven bytes, matching the eight-character interior-pattern guard, and include directories in the module's list of supported scan sources.
- **N3** (`tests/canary.rs`, unreadable-directory test): mode `0o000` does not deny reads to root. After setting permissions, skip only the unreadable-entry half if `File::open` still succeeds, while preserving the symlink refusal check; the current suite assumes an unprivileged test user.

## Remaining test timing budgets

Source: the test-robustness worker's original audit, preserved in `.git/worktrees/fix-test-robustness/codex-fix-last.md`; `.git/worktrees/fix-test-robustness/fix-report.md` now contains the later U1–U3 fix report. `.git/verify-final-fix-test-robustness.md` confirms the audit. The following budgets were outside that worker's assigned crates. Review them in their owners without weakening the behavior they prove; these are risks, not observed failures in this integration.

| Location | Budget and risk assessment |
|---|---|
| `rtk-crypto/passphrases.rs:121,134` | 500 ms rejection budget; high risk of false failures from CPU scheduling. |
| `rtk-crypto/pool.rs:104` | 10 s channel watchdog; moderate risk under worker starvation. |
| `rtk-env/failpoints.rs:123,125` | 60 ms minimum sleep assertion; low load sensitivity because it has no upper bound. |
| `rtk-ipc/ipc.rs:99,172,293,438` | 100 ms accept/EOF checks, 1 s disconnect check, and handshake deadline plus 1 s; high scheduling sensitivity for the short bounds. |
| `rtk-store/sqlite_writer.rs:42` | 2 s reader-response watchdog; scheduling or storage stalls can cause false failures. |
| `rtk-store/common/cancellation.rs:40,81` | 3 s notification watchdogs; event ordering is explicit, but readiness remains load-sensitive. |
| `rtk-store/common/commit_races.rs:141` | 5 s for concurrent durable operations; high fsync/scheduling sensitivity. |
| `rtk-store/common/process_fence.rs:90`; `rtk-store/crash.rs:60` | 20 s and 10 s child-progress watchdogs; moderate process-start/storage sensitivity. |
| `rtk-store-pg/topology.rs:115,121` | 200 ms negative commit window and 10 s recovery bound; an unscheduled commit can satisfy the negative assertion, and slow recovery can fail the upper bound. |
| `rtk-store-pg/transaction_cleanup.rs:31` | 2 s outer timeout with a 1 s PostgreSQL lock timeout; high sensitivity to delayed rollback/lock cleanup. |
| `rtk-adapters/pty_runtime/mod.rs:72,86,209` | 5 s connection/read waits and a less-than-2 s drop assertion; process scheduling can cause false failures. |
| `rtk-adapters/pty_safety.rs:20` | 3 s adversarial matcher budget; CPU contention can resemble an algorithmic regression. |
| `rtk-adapters/activation.rs:306,395,399` | 5 s child exit, less-than-1 s polling, and 2 s completion bounds; the short bounds are scheduling-sensitive. |
| `rtk-net/transports.rs:471,482` | Exact five-second equality with paused time; low host sensitivity, but susceptible to timer-rounding assumptions. |
| `rtk-net/transports.rs:513,518,531,533` | Real I/O followed by 12 s + 8 s advances and a 20–21 s assertion; mixed-clock setup and automatic advancement can distort the budget. |
| `rtk-net/transports.rs:736` | 3 s advance before resuming real time for address fallback; remaining connection time can race scheduling. |
| `rtk-net/transports.rs:1004` | Advance exactly five seconds, then poll once; high risk from millisecond rounding and timer-driver progress. |
| `rtk-net/transports.rs:1114,1124` | 10 s lifetime probe and exact 60 s idle-budget advance; rounding/automatic-advance assumptions remain. |
| `rtk-net/acme.rs:247` | Advance exactly the five-second renewal budget while using real I/O; rounding and automatic advancement remain risks. |
| `rtk-net/common/mod.rs:175` | 10 s task-join watchdog; moderate scheduling sensitivity. |
| `rtk-wasm/lifecycle.rs:247,259,273,706` | 40 ms invocation budget checked against a 2 s wall bound, plus 2 s readiness waits; CPU/worker contention can cause false failures. |
| `rtk-wasm/process.rs:108,164,236,446,451,471,478` | 3 s socket reads, 2–10 s process waits, 100 ms collection, and a 40 ms negative shutdown window; short response bounds and unobserved shutdown progress are high risk. |
| `rtk-wasm/common/mod.rs:171,183` | 10 s supervision and 30 s child shutdown bounds; moderate process/scheduling sensitivity. |
| `rtk-calls/processes.rs:46,62,161,188,288,306,398,434,483,501,674,695` | 3/5/10 s readiness, audio-progress, socket and shutdown waits, some polling real sleeps; moderate scheduling sensitivity. Locations refreshed after the real Opus audio integration. |
| `rtk-calls/processes.rs:640,649` | Active/silent arrival-phase medians must differ by less than 750 µs with an injected 1 ms active-encode cost, inside a 30 s watchdog; this real-process regression detects voice-dependent transmit timing but remains sensitive to OS scheduling and overload. |

The calls transport, denial and media tests use `Instant::now()` as a base for explicit simulated instants; deterministic `ManualClock.advance` inputs and label-state advances are excluded from this list. Locations refer to each crate’s `tests/` directory and the worker’s audited line numbers, except the calls process locations refreshed during wave-4a integration.

## d-svc review dispositions

Source review: `.git/verify-final-d-svc.md`. The service-operation, transfer, diagnostics, directory, notify and approval findings are implemented on `fix/d-svc`; the commit IDs and validation are recorded in `fix2-report.md`.

- **S1 residual interpretation (declined):** `introduction.send` takes a named source space and introduces one known principal to a recipient who is a member of that space. Its no-shared-space direct-message flow is the existing `open_direct` invitation and airlock path (§6.11 and §12.9), so adding a second broker mailbox to this operation would change the DTO's named-space semantics and duplicate that flow.

- **Bridge gate disposition:** `bridge.*` remains `capability-absent` until the evidence manifest contains the §25 E3 `IngestMirror` milestone. Notify egress is independently assembled and does not wait for that milestone.
