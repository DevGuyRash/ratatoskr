# rtk-secrets

Pure decisions for §7.11, §3.9, C2, D3, D4, F2 and Appendices G/H. There is no secret value type, I/O, clock read, ambient RNG, adapter implementation or custodian process here. IDs, time, outcomes, handle types, protocol requests and capabilities come from tier 0; capability tokens use `rtk-policy` exclusively. S2 and this protocol composition remain `unreviewed`.

## Entry points

| Decision | Public API |
|---|---|
| Validate, authorize and attenuate policy | `UsePolicy`, `PolicyCredential`, `PolicyVerification`, `VerifiedPolicy`; `UsePolicy::intersect`; `RelayCertificate` |
| Caller-bound use | `PassportBook::redeem` on `Signed<rtk_proto::UseRequest>`, then `UseState::admit` |
| Custody, attestation, carry and key output floors | `CapabilityEvidence`, `Conformance::evaluate`, `check_recipient`, `crypto_output`, `check_decryption` |
| Count, rate and revocation checks | `CountBudget`, `BudgetPolicy`, `RateWindow`, `SpendAudit`, `check_freshness` |
| Exact leakage accounting | `LeakageLedger`, `Charge`, `Tier`; `reserve`, `consume`, `transfer`, `register_non_independent`, `revise_entropy_down`, `reconcile_slices` |
| Cell provenance and charged observables | `ReleaseBook`, `Channel`, `ObservationClass`, `Provenance` |
| Twin gating and reflection review | `TwinGate::prepare` / `compare`, `ProjectionSchema`, `IdentifierScheme`, `CollisionBound`, `ReflectionBook` |
| Registration, import activation and replacement | `LineageRegistry`, `Registration`, `Fingerprint`, `DeathEvidence`, `Recovery` |
| Issuance and quarantine | `IssuanceBook`, `IssuanceProtocol`, `AuthorityConfinement`, `AuthorityMonitor` |
| Epochs, one-shot commits and rollback | `VerifierState`, `EpochLease`, `AnchorGuard`, `CounterBinding`, `operator_guarantee` |
| Handle and ledger evidence | `labels::handle_panel`, `HandleEvidence`, `LedgerStatement`, `SecretHandle` |

## Driver transaction contract

These machines are transaction projections. Load them under the owning store's lock, verify their sealed snapshot against the current independent anchor, apply a transition to staged state, and atomically persist all changed projections before executing an action. Discard staged state if persistence fails. In particular, V redemption and the register or release mutation it authorizes are one commit, as are a passport nonce, the count debit, the leakage reservation and the admitted use. In-memory success is not a durability acknowledgment. The custodian driver must sign and anchor ledger, fingerprint, quarantine, policy and release state together. `AnchorGuard` must be initialized from the current external head; a head copied from the snapshot cannot detect rollback.

`PassportBook` is the authoritative replay store, including rejected uses. Persist its tombstones even when admission is refused. `UseState` additionally prevents a previously borrowed verified passport or logical release ID from being admitted twice. Every use rechecks the verified policy against the exact caller, cell key, space and supplied time. `observed_capabilities` comes from the custodian's reviewed adapter/issuer and org-policy observations, while `operation_effect` comes from the operation registry; neither is supplied by the cell. Controller evidence comes from identity and ceremony evaluation, and network destinations are the normalized, pinned results of `rtk-net`.

For contained uses, supply `UseContext::contained` from the actual outgoing request or process invocation. `ContainedRequest` binds the form and credential position, and checks the policy's method and path prefix against the normalized method and path. Missing or mismatching evidence refuses before spending. Reveal admission applies the signed policy's attestation requirement and same-host acknowledgment to the custodian that opens the envelope.

`CountBudget::reserve_sequenced` runs at the single spend-register authority. Never run competing copies at disconnected custodians. The register's conditional write must win and be durable before performing the admitted use. Partitioned state belongs to the named custodian and may be used offline only within the revocation-feed bound; restoration discards its slices. A relay transfers allowance before emission and tombstones the exported count slice in the parent's state. Its signed transfer certificate is made only after the count and leakage transfer is durable. Child token attenuation remains in `rtk-policy`; certificates bind the narrowing metadata to the original owner-signed policy audience. Recipient role membership and custodian signing-key bindings are independently authenticated inputs.

After detecting custodian restoration, call `UseState::discard_restored_slices` for each restored custodian before admitting uses. This leaves sequenced spending at the live register unchanged. The separate anchored leakage ledger and its reservations must still be recovered against the external head; discarding count slices never refunds leakage.

Leakage uses exact integer products: the charge for an alphabet of size `a` is `log2(a)`, and accumulating charges multiplies the alphabet sizes. Admission never uses floating point. The per-slice capacities partition the lineage cap; reservations remain charged across a crash. `lower_cap` and every lowering of H pause charged releases until reservations resolve and slices shrink. `cancel_unobserved` requires proof that no observation escaped; a restart alone is never that proof. Downward revisions can withdraw a guarantee permanently for the lineage, including after freezing it.

For cell output, call `ReleaseBook::reserve` before computing anything value-dependent. Persist the reservation and delivery barrier before computation; commit the debit and encoded observable using a current, one-shot V authorization; persist that commit; only then emit the fixed-length symbol at its scheduled bucket boundary. A restored open transaction retains the barrier. A canceled slot still commits and emits the constant `sealed` symbol in admission order. A stored committed output is the sole source for byte-identical retries. The driver owns the single output channel and must not expose parser failures, crash timing, exit status, or output length separately. C1–C4 alphabets include the sealed and fixed error symbols; Appendix G's two-symbol predicate is represented by `Charge::bits(1)` at the use-admission seam.

For MRA-2, `TwinGate::prepare` reserves the worst declared identifier capacity and the possible one-bit alarm before I/O. Persist it, then run the pair concurrently in injected random order on independent connections without primary/twin role metadata. `compare` returns only field names to release from the primary projection. Persist debits and quarantine before publishing that decision. A matching pair cancels the unobserved alarm; a persistent mismatch consumes one bit from each lineage and cancels unreleased identifiers. `abort_unobserved` is explicit recovery with proof of no release. Quarantine and completed call IDs survive snapshots. Adapter-wide escalation requires reviewed evidence from independent principals; a swap alone is not evidence.

Populate `AdapterAdmission::persistent_twin_mismatch` and `quarantined` from the anchored twin gate and reflection book. Pass the same current per-use evidence to `HandleEvidence::adapters`: admission and rendering share `AdapterAdmission::effective_class`. Missing current evidence suppresses a bound-use opacity claim, twin fallback displays MRA-3, and adapter quarantine refuses execution and displays unavailability. A withdrawn leakage guarantee never displays a positive charged-channel bound.

Issuance admission is for one instance. Persist its intent before the first effect, recheck current policy on every continuation, reconcile unknown outcomes before retrying, and seal every handle including unknown schema fields. `RetrieveAndSeal` resumes completion of the original issuance; it is not a fresh mint. On revocation or narrowing, use `seal_during_abort`, perform the returned revocation work, and record a charged C3 abort phase. Cleanup itself releases nothing and consumes no leakage budget. Closures remain in the permanent quarantine ledger, merge on consumption, and remain open until every record is terminal and every emitted authority is evidenced dead.

## Evidence and limits

The tests exercise the actual public decision APIs, signed passports and Biscuit policies, snapshot round trips, exact accounting, the Appendix G paths and a seeded 10,000-pair twin experiment. They do not claim process isolation, real adapter reflection handling, network pinning, storage durability or hardware attestation. Those execution obligations belong to `rtk-custodian`, `rtk-authority`, the platform classifier and their system tests. This crate accepts their verified evidence as explicit inputs.

The shared capability wrapper currently requires its revocation input within five minutes. `check_freshness` supports the secret-policy bound up to fifteen minutes, but token verification applies the stricter wrapper window. There is no fallback around it. V quorum membership IDs and evidence must come from the authenticated authority configuration; successor IDs must satisfy the specified epoch ordering. Operator protection is unavailable under the single operator-run V bootstrap exception unless an independent quorum or qualified hardware counter supplies it.

`cargo fmt -p rtk-secrets`, `cargo build -p rtk-secrets`, `cargo test -p rtk-secrets`, and `cargo clippy -p rtk-secrets --all-targets -- -D warnings` are the crate checks. `cargo xtask tiers`, `cargo xtask secrets`, and `cargo xtask deps` check the repository contracts.
