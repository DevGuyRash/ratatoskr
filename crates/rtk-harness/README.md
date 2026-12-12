# rtk-harness

`rtk-harness` rehearses the merged decision machines with an injected `ManualClock`, a seeded RNG, a finite network scheduler and the real `rtk-store` journal-first protocol over SQLite. The CLI runs it with `rtk --json rehearse --seed 0`. Individual successful real-machine runs can produce `rehearsed` evidence. The whole canonical report stays `implemented-unproven` while its explicit prerequisites are missing; no harness run produces `implementation-tested` evidence.

## Running and replaying

- `canonical_scenario() -> Report` runs the 56 valid combinations of PB1–PB5, E3 stance, provider behavior and restore state. Both intact and lost-evidence restore variants start after an acknowledged attempt and an actual E3 effect. PB2 with at-most-once is tested without restore because that crash intentionally leaves the call unmade and the work uncertain.
- `canonical_scenario_with_seed(u64)` selects reproducible fixture material and network ordering. `run_case(seed, FaultSchedule) -> Result<CaseReport, Error>` replays an exact saved schedule. An incompatible restore starting point returns `malformed`.
- `run_seeds(seeds) -> Result<Vec<Report>, Error>` runs one sampled schedule per seed on SQLite. It joins every worker, caps concurrency at the available CPUs or 32, and preserves input seed order. A worker failure returns a typed error; invariant failures remain in each report with their trace and captures.
- `check_trace(records, &ReplaySecrets) -> Result<TraceCheck, Error>` checks canonical inputs, input digests, machine/schema identity, and decisions by running the machines again. The first divergence names its record index. `check_case_trace(&CaseReport)` reconstructs private fixture material from the case seed and checks the recorded inputs; it does not replace them with a freshly generated trace.

`CaseReport::passed()` is true only when every recorded criterion passed. The case digest binds the machine trace, network and other captures, and fault schedule; `TraceCheck::digest` covers only machine records. Record order matters. Neither digest authenticates a runtime recording or proves that it is complete.

The checker currently accepts harness-local `trace::Input` and `Decision` encodings inside `rtk_env::TraceRecord`. Effect keys and typed original arguments arrive separately through `ReplaySecrets`. These schemas support the paths explicitly represented by their enums; they do not constitute production broker/SDK trace integration. The independent-driver test checks a dev-side machine call through `TraceSink` only.

M8 requires an architecture-owner decision outside the assigned `rtk-harness` crate: publish replay input/output DTOs beside each deciding machine, with `rtk-env` retaining the neutral record envelope, then instrument the shipped drivers. The tier rules forbid broker/SDK imports from this crate, and moving the current DTOs to `rtk-env` would introduce upward dependencies. The shared contract must cover verified retention trigger facts, full wake scopes/groups/roles/cycle observations, effect reconciliation/epoch restoration/withholding and outbound transitions. Those real-driver traces are currently unsupported, not credited as coverage; adding e2e wrappers around duplicate calls would not solve the boundary.

## Model boundaries

`SqliteHarnessStore` drives `rtk-store::commit_authority_event`, `commit_evidence_event`, `replay_journal` and `mark_evidence_gaps` over the production SQLite backend. SQLite's backup API takes consistent primary snapshots; independent journal images stay outside them. Per-run journal and domain-handler faults stop before append, after durable append, during transactional apply, or after commit without process-global failpoints. The separate process suite exercises PostgreSQL.

The canonical run exchanges three logical work requests through a shared faulted network queue and uses the real sequencer, claim, effect, retention, wake and label evaluators. Attempts and outcomes go through the real commit protocol and its signature/fence checks. Local attempt copies persist outside broker backups; sealed attempt-control copies are sequenced. The two executor fixtures derive the same external key. The external fakes expose actual call/effect counts, and every duplicate or uncertain outcome appears in the report. Revocation inputs model an already-authorized authority event; identity signatures and policy evaluation are not reimplemented here.

The canonical simulation does not drive the complete secret-use, relay and explain paths. `CaseReport::missing` names AT-CAN-07/08 (real secret use, projection and relay), AT-CAN-11 (real explain output), and the remaining backend/service fault coverage. The standing scenarios separately scan captures made from synthetic secret fixtures.

## Coverage and evidence

Each seed runs PB1 through PB5 with broker failures before append, after append, during apply and after commit. H-CNT-1 checks committed and uncommitted revocations and evidence replay. H-REST-2 uses both E3 stances with intact and lost evidence journals. PB2 at-most-once has no completed external call to restore. The full provider and network matrix remains available through `canonical_scenario_with_seed`. H-ADM-2 follows a member admitted under open policy through link expiry, tightening and removal. H-ADM-4 checks both declared host operation and undeclared service placement.

H-ADM-1 and H-ADM-6 through H-ADM-8 validate signed credentials, invitee consent, direct membership locks and the join ceremony. H-LNK-4 checks who can redeem a join link. H-RPL-7 opens a sealed locator with and without membership, including after burn. H-RPL-13 combines concurrent consent restrictions in both orders and checks expiry. H-SEC-1 exercises the S2 recipient floor. H-APR-3 races revocation against the E1 commit and E2/E3 journal acknowledgments.

H-RPL-12 uses the public OpenPGP certificate and signed evidence from the identity lifecycle tests. It checks the signed monitor poll at its freshness boundary and verifies the same controller statement at several journal positions before and after revocation. Run it with `rtk --json rehearse --scenario H-RPL-12 --seeds 3`.

H-CNT-3 and H-RACE-3 exercise skewed clocks, a signed token, its revocation feed and the eight action boundaries. H-RACE-9 and H-RPL-11 replay objections to controller changes, the authority's recovery announcement and a compromised controller's consent change. H-SEC-9 and H-OFF-3 check the required acknowledgment, spend partitioning and offline refusal. H-REST-4 detects a repeated spend ordinal after a restore. H-RPL-14 and H-RPL-15 check consent freshness and attachment-specific bridge opt-in.

H-LNK-1 fetches one-use and repeatable L1 links twice before the first POST and checks the signed redemption receipt. H-RACE-6 commits revocation during a second POST's lookup and checks that the first receipt survives while further reads and redemptions stop. Both scenarios use the SQLite link store and authority journal. The seed controls the schedule and identifiers. The age library generates fresh ciphertext each run.

H-RACE-5 evaluates a signed broker consent filter, tightens the recipient's private dispatch policy and checks both arrival orders and a stale revocation head. H-RPL-6 passes scoped membership facts to the mention resolver, including a hidden target, denied consent, a missing group right and a flood. H-RPL-17 uses the same ancestor walk as the SDK to check understated depth, higher claims, missing ancestors and the automatic reply limit.

H-LNK-2 checks the native origin pin and models a browser redirect that inherits a fragment. The simulated landing page must be able to decrypt a real L1 box with the inherited key. This case runs locally without launching a browser.

H-RACE-2 uses a signed burn feed to check webhook, mirror and notification deliveries before authorization and at the first byte. Each attempt uses its own signed disclosure path. H-EFF-5 checks that a successful webhook remains acknowledged in the ledger after a burn and the retry is refused. These checks exercise the delivery decisions with a simulated transport response.

H-ADV-1 gives two custodians different winners for the same final slot and compares signed checkpoints and spend ordinals. H-ADV-9 checks a broker-signed change against the witnessed log. H-LNK-3 rejects unsafe box layouts, URL credentials and excessive key derivation costs.

H-EFF-7 and H-EFF-8 use the same simulated sink as the canonical scenario. They check the ledger before delivery and recover an attempt after the sink acted. Default delivery stays uncertain, E2 records the lookup result and an explicit at-least-once retry can duplicate the effect.

H-ADV-3 and H-ADV-4 distinguish a rate-limited fetch from a semantic wake. A broker can sign an activity ping on its own. The endpoint rejects a sender forgery and dispatches the authentic message once. H-ADV-5 withholds a burn entry, checks the signed checkpoint against both journal heads, hides stale excerpts and refuses to start webhook, mirror and notice deliveries.

H-RACE-7 exercises signed use admission on either side of revocation and the last slot in sequenced and partitioned budgets. H-SEC-8 checks relay depth, scope, expiry, remaining allowance and who can open a sealed envelope. These cases exercise policy and cryptographic decisions in the harness. The canonical scenario still needs a live custodian path.

H-RCH-2 passes authenticated requests through the loopback Host and Origin checks. H-LNK-9 checks the complete wire object for all seven notice types, the 512-byte limit and the disclosure requirement. H-LNK-6 rotates a queued webhook's signing key, checks both signatures and tests replay against a SQLite store for both ingest placements. H-LNK-5 checks destination policy at registration and drives delivery and the signed origin challenge against a loopback TLS responder that redirects both requests.

`scenario_registry()` lists the 102 permanent IDs from spec 16. Run `rtk --json rehearse --seeds 3` to execute seeds 0, 1 and 2. The CLI returns one row per ID and seed. A failure names its scenario and seed. H-META-1 checks that the run produces exactly the registered IDs and that every other scenario executes named checks. The catalogue test independently compares the IDs with the spec. An empty or failed check set cannot earn rehearsed evidence.

H-OFF-1 through H-OFF-4 exercise signed file import, feed freshness, offline authority, size limits and QR expiry. A disposable SQLite trigger interrupts the SDK import after one committed item. The next open must finish the file without rewriting that item. H-FED-2 interrupts a Wasmi guest while a journaled effect is outstanding. Recovery reads the signed attempt and checks the distinct E2 lookup and E3 reconciliation decisions. H-FED-4 orders competing OpenMLS commits, resends queued content and compares epoch authenticators.

H-SEC-3 drives the six pass-through grant and admission paths with a simulated clock. Public two-symbol observations model destination responses and process output. This checks the exposure classification and the timing of the policy, ledger and handle warnings. H-SEC-4 checks compiled adapter declarations and projections, including a reference adapter whose simulated destination violates its declaration. H-SEC-7 checks actual scrubbing separately. No real credential or external service is required.

H-RCH-1 exercises the link store, a separate gateway store, signed permits, deposits and local age decryption. H-RCH-4 injects platform facts for Linux, macOS and Windows on x86-64 and AArch64, checks same-user labels, and exchanges messages between two new direct-space members. The CLI also checks daemon capability refusals and the secret-ingestion command grammar. Native TLS, age and MLS can generate fresh bytes on each run. Rehearsal compares decisions and outcomes.

`coverage::covering_array` constructs bounded pairwise plans from registered capability parameter classes. `combination_report(build_hash, seed)` produces an unsigned `rtk-labels::EvidenceManifest`, records only the two journal capabilities actually exercised together, and leaves the remaining pairs and all 21 not-yet-executed named groups uncovered. A covering-array row is a plan, not evidence of execution.

The standing catalogue, the canonical fault simulation and the pairwise capability manifest have separate evidence. A successful catalogue run establishes rehearsal coverage only. Native operating-system startup, process isolation, database replication, real service behavior, and performance certification require their own tests or deployments.

## Verification

Run `cargo fmt -p rtk-harness`, `cargo build -p rtk-harness`, `cargo test -p rtk-harness`, and `cargo clippy -p rtk-harness --all-targets -- -D warnings`. The integration suite includes 1,024 seeds on SQLite, the canonical matrix, stored-claim and transaction fencing, every journal crash boundary, restore corruption/loss, independent trace recording and divergence, bounded hostile-input properties, canary-scanner checks, signed burn/quote/approval scenarios, and pairwise-plan checks. Real process and database evidence belongs to `rtk-e2e`.

The default suite's separate `failed_replay` binary forces `journal.after_domain_write` to fail, saves the genuinely failed `CaseReport`, and regenerates it byte for byte from its seed and schedule under the same fault. Clearing the failpoint must recover the original passing report.

Run `cargo test -p rtk-harness --features mutation-tests --test mutations` for the mutation suite. Its test-only seam copies the workspace into a temporary directory and changes actual `rtk-store`, `rtk-delivery` and `rtk-crypto` source, plus the owned storage/network/result drivers. The 29 probes cover the original reviewer mutations, N1–N7, and all six R1 criteria. Each canonical probe must fail its named behavioral criterion and reproduce the failed report from a saved seed and schedule; storage probes must fail their specific public-path assertion. Compile errors and incidental driver errors do not count as detection. The copy, failing-case file and build output are removed after the joined subprocesses exit. No feature changes product-machine behavior or substitutes harness answers.
