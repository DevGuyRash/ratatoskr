# 16 — Diagnostics, standing rehearsal harness, canonical acceptance scenario, evidence, preflight

Source: `context/PRD.md` lines 3873–4082 (§21.1–§21.5). Cross-referenced definitions were resolved from §3.2, §3.8, §3.9, §4.6, §4.7, §4.10, §6.5, §6.7, §6.12, §6.13, §6.15, §7.10, §7.11, §8.3–§8.5, §10.2–§10.4, §11.4, §12.9, §13.8, §13.9, §15.1, §15.3, §15.4, §16.5, §17.2–§17.5, §18.4, §18.5, §19, §20, §20.1, §22.5, §22.6, §22.8, §23.2, §23.3, §23.5 and Appendix B. Anything that is my own suggestion is marked **[impl note]**. Anything stated outside lines 3873–4082 is marked with its section so implementers know it is a cross-reference, not a new requirement.

## 1. Scope

This range defines how Ratatoskr explains, rehearses, and proves its own behavior. `rtk explain` is a read-only trace of what happened to any of 17 item kinds (request, message, wake, revocation, device, controller, key, link, webhook, bridge, notify, secret, locator, join-request, consent, disclosure, bound), optionally rendered as a client-side Mermaid diagram, and never revealing sealed content to non-members or a secret value to anyone. The **standing rehearsal harness** is a deterministic simulation with fault injection inside the deterministic domain (§15.4) whose enumerated scenario catalogue (13 categories, 101 scenario entries — the H-* IDs of §7.2 — many with sub-variants) is a permanent regression suite: every real-world failure becomes a permanent scenario. The **canonical acceptance scenario** (agents A and B exchanging work that involves one E1, one E2, and one E3 effect, a sealed secret through a bound-use HTTP adapter with a `partitioned` budget, a revocation, crashes at every persistence boundary, claim takeover, and broker restore from an older backup with the evidence journal intact and lost) defines pass criteria that must hold under every fault class and combination, on both SQLite and PostgreSQL. §21.4 lists evidence beyond the harness (real-runtime fault injection and trace checking, interop testing, independent review, operational drills, cross-OS matrix, ceremony evidence). `rtk preflight` computes what an action *would* do using the same evaluator as execution on a named policy snapshot, changes no state, consumes nothing, reveals only published rules, reports `unknown` for unpublished consent, and is advisory.

## 2. Entities & data

### 2.1 `ExplainTarget` — the 17 explainable kinds

Exact CLI grammar: `rtk explain <request|message|wake|revocation|device|controller|key|link|webhook|bridge|notify|secret|locator|join-request|consent|disclosure|bound>`.

| Kind | Identifier (implied) | Kind-specific content (in addition to the common trace of §2.2) |
|---|---|---|
| `request` | request ID | lifecycle stages; attempt-journal entries with effect class and outcome states incl. `evidence-gap`; budget reservations and settlement; denials; the E3 stance (`at-most-once` / `at-least-once`) chosen for each operation (§10.2: "shown in `rtk explain`") |
| `message` | message ID / `{space, seq}` | lifecycle stages; burns with their authorization; denials |
| `wake` | wake/message ID | requested wake level, granted wake level, which tier delivered it; denials (consent-limited) |
| `revocation` | revocation ID | authority-journal entries and commit positions; per §4.7: (1) what stopped immediately, (2) what stops when outstanding tokens expire at time *T*, (3) what already escaped (spaces and epochs the revoked party could read, secrets its custodian held, contained secret uses it could have driven, disclosure-ledger entries that left the group, §7.10); for a secret, the advice to rotate it at its source when it may have been echoed or was ever usable in a contained form by an agent (§20) |
| `device` | device ID | authority generation and role version in force; authority-journal entries (device removals, custodian-key revocations) |
| `controller` | principal / controller-set ID | for a controller set: its keys, thresholds, pending changes, vetoes, and suspect ranges |
| `key` | key ID | authority generation and role version; (per §20 key panel, cross-ref) roles, role-binding expiry, external-status freshness, revocation state |
| `link` | link ID | level, kind or mode, declaration, deliveries, notices, redemptions observed, revocation state; per §13.8: how many fetches and redemptions occurred and from which coarse IP classes, from the broker's records (the broker cannot see whether a fetch ended in a successful decryption) |
| `webhook` | registration ID | level, kind or mode, declaration, deliveries, notices, redemptions observed, revocation state |
| `bridge` | bridge attachment ID | level, kind or mode, declaration, deliveries, notices, redemptions observed, revocation state |
| `notify` | notify registration ID | level, kind or mode, declaration, deliveries, notices, redemptions observed, revocation state |
| `secret` | secret handle ID | mode; uses and their classes; budget mode and spending; policy; use ledger; relays; creation path; echo records; **never its value** |
| `locator` | locator | lifecycle / resolution trace; must respect locator opacity (§6.12: uniform `not-visible`) |
| `join-request` | join request ID | lifecycle; denials (uniform `not-admitted` to the requester, §13.9) |
| `consent` | consent rule / manifest ref | denials and reasons, only as much as the rule's `reveal` setting allows |
| `disclosure` | disclosure ref | disclosure-ledger entry (§7.10); visible to members who can see the object and holders of `inspect:disclosure` |
| `bound` | (configuration / capability) | which guarantees are unavailable in this configuration and which bound or condition (§3.9) caused it |

### 2.2 `ExplainTrace` — common fields

The trace "traces what happened to the item". Fields, every one required where applicable to the kind:

1. **Lifecycle progress**: whether the item was `accepted`, `sequenced`, `delivered`, `validated`, `dispatched`, `injected`, or `acknowledged` (7 stages).
2. **Wake**: the requested wake level and the granted wake level (separately), and which tier delivered it.
3. **Denials** with their reasons. For consent denials, only as much as the rule's `reveal` setting allows (§12.9: without `reveal: true`, the denial surfaces only as `declined-by-recipient-policy` / `wake-denied: recipient-policy` / `not-notified: recipient-policy` and says neither which rule applied nor whether the cause was consent, a role, or a rate limit).
4. **Budget reservations** and how they settled.
5. **Attempt-journal entries** and their effect class, with outcome states, including `evidence-gap`.
6. **Authority-journal entries** and their commit positions.
7. **Burns**, with their authorization.
8. **The authority generation and role version in force**.
9. **Registration detail** (link, webhook, bridge, notify registration): its level, kind, or mode; declaration; deliveries; notices; redemptions observed; revocation state.
10. **Secret detail**: mode; uses and their classes; budget mode and spending; policy; use ledger; relays; creation path; echo records — **never its value**.
11. **Controller-set detail**: keys, thresholds, pending changes, vetoes, suspect ranges.
12. **Bound detail** (`bound`): which guarantees are unavailable in this configuration and which bound or condition (§3.9) caused it.

Per §3.2, whenever a guarantee is **unavailable**, `rtk explain` names the reason. Per §23.5 item 5, every capability's behavior must be accountable by `rtk explain` before the capability counts as done.

### 2.3 `ExplainDiagram`

- Produced by `--diagram` from **any** `explain` result.
- Format: Mermaid diagram source, **built from the local trace**.
- Rendering happens **in the user's own client**. Ratatoskr never uses a hosted renderer for a user's own spaces (a hosted renderer would receive the diagram source).

### 2.4 Harness entities

- **Harness**: a deterministic simulation with fault injection, operating within the deterministic domain (§15.4). Inputs injected or recorded: time, randomness, I/O results, external-call outcomes, and model responses (§15.4). Replay reproduces protocol decisions bit for bit from recorded inputs. Many seeds run in parallel; each seed is deterministic (§15.1).
- **Deterministic-domain components exercised** (§15.4): sequencer decisions; claims; ledger reservations; burn evaluation; wake computation; consent evaluation; authorization incl. secret use-policy evaluation and budget decisions; register resolution incl. spend registers; controller-set change evaluation incl. objection windows; retry scheduling; adapter and bridge state machines.
- **Scenario**: a named, permanent regression case belonging to one of 13 categories (§2.5), with fault injection, scripted actors, fakes, and an **expected outcome**. The expected outcome may legitimately record a *limit* (e.g. "extraction succeeds", "recorded as an undetected limit") — the test then checks the honesty of the label, not prevention.
- **Scenario categories (13)**: (1) Crash, network, and timing faults; (2) Adversarial broker; (3) Races; (4) Restoration and recovery; (5) Admission and confidentiality; (6) Secrets; (7) Effects and burn; (8) Replies, mentions, locators, registers, and consent; (9) Links, webhooks, bridges, and notify; (10) Offline; (11) Approvals, ledger, and preflight; (12) Reach, surfaces, and ceremonies; (13) Federation, extensions, and adapters.
- **Fakes named by the PRD in this range**:
  - *conforming external fake* (honors E2 idempotency by `ext_key`);
  - *non-conforming external fake* (does not honor idempotency; duplicates must be reported);
  - *echoing destination* (returns the value; base64; hex; chunked; compressed; encrypted under an agent-chosen key; answers comparison queries);
  - *launched process* that prints the value transformed;
  - *reflecting fake destination* for bound-use adapters: reflects request headers in its response, in error bodies, and in an extra field;
  - *fake that violates an adapter's reflection declaration through a projected field*;
  - *destination that echoes transformed* (undetected limit);
  - DNS fake whose answer changes between check and use; mixed-result DNS answers; redirectors; decimal-encoded addresses; metadata and private addresses;
  - chat unfurler / prefetcher; shortener redirecting to the wrong origin;
  - platform fakes for bridges (slash commands, hijacked linked account, forged platform events, re-ingest);
  - scripted models/agents (asks for secret values; loosens its own consent; answers ceremony prompts through a pseudo-terminal; reply ping-pong);
  - naive scripted R0, R1, R2 agents with no skills or plugins (§17.4);
  - test file system that lies about fsync, full disk, process kill, database failover (real-runtime suite, §15.4 — outside the simulation).

### 2.5 Persistence boundaries (canonical scenario fault points)

For an executor (agent A) — five boundaries, crashed "at each … in turn":

| ID | Boundary |
|---|---|
| PB1 | before the attempt is journaled |
| PB2 | after the journal entry, before the external call |
| PB3 | after the call, before its outcome is recorded |
| PB4 | after the outcome, before the result is sent |
| PB5 | after the result, before it is acknowledged |

For the broker: PB-B — between the revocation's authority-journal append and its application to the primary.

### 2.6 Canonical acceptance scenario entities

- Agents **A** and **B**.
- Exactly **one E1, one E2, and one E3** effect in the exchanged work.
- The **E2** effect uses a **sealed secret** through a **bound-use HTTP adapter** with a **`partitioned`** budget.
- A **revocation** issued during the run.
- **Claim takeover**: B takes over the claim after A's crash.
- **Secret relay**: B holds the secret through a relay from A's custodian, never through either model, with a **slice transferred from A's** (relay transfers, never copies — §7.11).
- **Restore boundary**: broker restored from a backup taken **before the E3 attempt and before the revocation**, after the attempt was acknowledged and the external effect happened; two variants: (V1) journals intact in the independent store; (V2) execution-evidence journal lost.
- **E3 stances** exercised: `at-most-once` and `at-least-once`.
- **External fakes**: conforming and non-conforming (E2).
- **Backends**: SQLite and PostgreSQL.

Relevant cross-referenced record shapes (§10.3): `effect_key` (random 256-bit, sealed in request body); `effect_id = H("ratatoskr.effect" ‖ space ‖ request_id ‖ step_id)`; `ext_key = HMAC(effect_key, "ratatoskr.ext" ‖ effect_id ‖ attempt_epoch)`; attempt record broker-visible fields `attempt_id`, `effect_id`, `request_id`, `claim_generation`, `effect_class`, executor device, time, coarse status (`started`, `done`, `failed-definite`, `unknown`), optional `disclosure_ref`; `args_commitment = HMAC(effect_key, "ratatoskr.args" ‖ canonical(op, args, target, effect_id))` (32 bytes, never a bare digest).

### 2.7 Evidence (§21.4) and evidence status (§23.2)

The harness establishes properties of the **model**. Other kinds of evidence (§23.2) establish the rest. Evidence kinds beyond the harness (6):
1. real-runtime fault-injection tests and trace checking (§15.4), on SQLite and on PostgreSQL;
2. interoperability testing wherever independent implementations exist: MLS, TLS, WebAuthn, Biscuit, KT, `age`, Standard Webhooks, OpenPGP including header protection, SSH signatures, OPAQUE, SFrame, Oblivious HTTP (12 protocols);
3. independent security review of every security protocol (§22.3), including each bound-use adapter and its reflection declaration;
4. operational drills: backup and restore (including journal loss), database failover, sequencer succession, recovery, controller-set recovery, and certificate-renewal failure (6 drills);
5. the cross-OS matrix: every tier-1 platform runs the real-runtime suite and the `rtk up` scenario and reports its classes as the §17.5 table states for that platform and install type;
6. ceremony evidence for each conforming ceremony client (§20.1).

Evidence status values (cross-ref §23.2): `unimplemented`, `implemented-unproven`, `unreviewed`, `rehearsed` (passes the harness), `implementation-tested` (passes real-runtime fault injection and trace checking), `interop-tested`, `reviewed`, `operationally-tested`. Each build publishes an **evidence manifest** tied to the exact build hash and configuration.

### 2.8 Preflight entities

- **`PreflightKind`**: `rtk preflight <send|link|webhook|bridge|notify|secret|…>` — the list is open ("…"); at least these six. Templates also use preflight to preview what they would create (§6.15).
- **`SnapshotId`**: every preflight answer names the policy snapshot ID it used (§21.5, §4.10).
- **`StateSource`**: whether policy and published consent were fetched as read-only reads, or cached state only — the answer **says when it used only cached state**.
- **`PreflightReport`** fields (7 groups):
  1. confidentiality label; its open paths; its history; declared destinations that would receive the content;
  2. recipients: which would be **reached**, **flagged**, or **woken**, and at what level after the broker's rules and each recipient's published consent; **`unknown`** for any recipient whose consent is not published (never a predicted success);
  3. burn conflicts against the envelope, the floor, an acceptance contract, or a quoted target's class (§6.7, §8.3);
  4. for a link, webhook, bridge, or notify registration: level, kind, or mode; who could read the result; the disclosure it would add; which authors would be withheld for lack of a platform opt-in; which rule forbids it, if any;
  5. for a secret: which recipients could receive it in which mode and use class; which would be refused; whether any use is reveal-equivalent; the aggregate rate across custodians;
  6. the effect class and the approval it would need, and whether that approval is a ceremony;
  7. any guarantee that would be unavailable because of a bound (§3.9).
- **Advisory flag**: the answer is advisory (cached policy plus members' published consent; broker current state or a recipient's unpublished consent can differ).

## 3. Typed operations

### OP-1 `rtk explain <kind> <id>` (also local API, library, MCP — §17.5 "every surface reaches the same typed operations")

- **Inputs**: kind ∈ the 17 kinds of §2.1; item identifier; optional `--diagram`; `--json` (every command accepts `--json` with a capability-identified schema and maps its typed outcome to a documented exit code, §17.2).
- **Preconditions / visibility**: the caller sees only what it may see. Sealed content is never shown to anyone who is not a member. A secret value is never shown to anyone. Consent-denial reasons are shown only to the extent the rule's `reveal` setting allows. Disclosure-ledger entries are visible to members who can see the object and holders of `inspect:disclosure` (§7.10).
- **Required rights**: the range names no dedicated right for `explain`. Cross-ref: `inspect` is a capability-token authority (§4.10); `inspect:disclosure` for disclosure entries (§7.10). **[impl note]** gate non-member access to anything beyond broker-visible metadata the caller already has; use uniform not-found for identifiers the caller may not see (§13.9: "An API that answers differently for unknown and for private identifiers" is prohibited, §23.3).
- **Outputs**: `ExplainTrace` (§2.2) or, with `--diagram`, Mermaid source generated locally.
- **Typed outcomes**: the trace itself reports outcomes recorded elsewhere, including at least: `outcome-unknown`, `outcome-unknown: evidence-gap`, `confirmed-done`, `confirmed-not-done`, `abandoned`, coarse attempt states `started`/`done`/`failed-definite`/`unknown`, `declined-by-recipient-policy`, `wake-denied: recipient-policy`, `not-notified: recipient-policy`, `bound-violated:⟨parameter⟩` causes for `bound`, and the delivery outcomes `delivered`, `burned`, `burned-before-delivery`, `expired-undelivered`, `expired-unacknowledged`. Unknown/invisible identifier → uniform not-found (cross-ref §13.9). **[impl note]** use one `not-found` outcome identical for unknown and private identifiers.
- **Side effects**: none. **[impl note]** treat explain as read-only like preflight; it is assembled from the local store, local attempt log, journals, and ledger.

### OP-2 `rtk explain … --diagram`

- **Inputs**: any explain invocation.
- **Behavior**: build a Mermaid diagram from the local trace; emit source; rendering in the user's own client.
- **MUST NOT**: send diagram source to any hosted renderer for a user's own spaces.

### OP-3 `rtk preflight <send|link|webhook|bridge|notify|secret|…>`

- **Inputs**: a proposed action of the given kind with its full parameters (same shape as the real action). **[impl note]** reuse the real command's argument parser so preflight and execution accept identical inputs.
- **Preconditions**: none beyond being able to read local state; fetches policy and published consent **as read-only reads where its configuration allows**; otherwise uses cached state and says so.
- **Required rights**: none named in range. **[impl note]** preflight must not itself be a permission oracle beyond what the caller could learn from published rules; it reveals only published rules.
- **Outputs**: `PreflightReport` (§2.8) naming its `SnapshotId`.
- **Typed outcomes inside the report** (predictions; exact strings from cross-referenced sections where named): per-recipient `unknown` (unpublished consent); reached / flagged / woken with level; refused recipients for secrets (the real send would return e.g. `unsupported-for-recipient` for S2 to X0/SC-3, §7.11); `bound-violated:⟨parameter⟩` / unavailable guarantees; `burn-conflicts-retention-floor`, `burn-conflicts-acceptance-contract`, `quote-weakens-class` (§6.7, §8.3, §8.4); approval needed and whether it is a ceremony (`ceremony-required` would be the real outcome without a ceremony channel, §20.1); "which rule forbids it, if any".
- **Side effects**: **none**. Submits no action. Consumes no approval, no single-use link, no quota, no claim, no secret use or budget, no view-once state. Writes no ledger entry or journal record.
- **Determinism**: deterministic; uses the same evaluator as execution for the same policy snapshot; runs inside the harness.
- **Agent use**: it is a typed tool agents can call to check themselves before they act.

### OP-4 `rtk rehearse` (harness execution)

- `rehearse` is in the `rtk` CLI command list (§17.2). Its arguments are not specified in range. **[impl note]** `rtk rehearse [--scenario <id|glob>] [--seeds N] [--seed S] [--backend sqlite|postgres|both] [--combine <fault-classes>] [--json]`, returning per-scenario pass/fail with the failing seed and the recorded inputs for bit-for-bit replay.
- **Outcome**: each scenario passes iff its expected outcome holds; a failing seed is replayable deterministically from recorded inputs.

### OP-5 Canonical scenario run (harness + real-runtime)

- **Inputs**: fault class (each of §2.4's categories), combinations of fault classes, backend ∈ {SQLite, PostgreSQL}, restore variant ∈ {none, journals intact, execution-evidence journal lost}, E3 stance ∈ {`at-most-once`, `at-least-once`}, external fake ∈ {conforming, non-conforming}.
- **Outcome**: pass iff all 8 pass criteria of §21.3 hold (§7.3 below). Workload W5 (§15.3) is this scenario under every fault class.

### OP-6 Reconcile (cross-ref §10.2, §20)

Named here because the scenario hands E3 `outcome-unknown` to "the reconciler" and `rtk explain` must account for it: a reconciler records `confirmed-done`, `confirmed-not-done` (increments `attempt_epoch`, allowing one deliberate re-attempt), or `abandoned`. Surface: reconciliation inbox plus `rtk reconcile`.

### OP-7 Trace check (cross-ref §15.4)

Confirms the real implementation reaches the same decisions as the model when both are given the same recorded inputs. **[impl note]** run real-runtime tests with a recording edge, then replay the recording through the sans-I/O core and diff decisions.

## 4. State machines

### 4.1 Item lifecycle as reported by `explain`

`accepted` → `sequenced` → `delivered` → `validated` → `dispatched` → `injected` → `acknowledged`. Any stage may instead end in a denial with reason, a burn (`burned`, `burned-before-delivery`), or an expiry (`expired-undelivered`, `expired-unacknowledged`). Explain reports the furthest stage reached and every terminal or denial event.

### 4.2 E2/E3 attempt (cross-ref §10.2–§10.4; reported by explain, exercised by harness)

| From | Event | To |
|---|---|---|
| (none) | executor sends signed attempt record; fence check passes; durable append to independent execution-evidence journal | `started` (journaled, acknowledged) |
| (none) | independent store unreachable or conditional append fails | refused `journal-unavailable` / `fenced` — no external call |
| (none) | stale claim generation | denied (fenced) |
| `started` | call completes, outcome appended | `done` or `failed-definite` |
| `started` | crash / timeout / ambiguous response — E2 | outcome lookup by `ext_key`, then `done`/`failed-definite` |
| `started` | crash / timeout / ambiguous response — E3 `at-most-once` | `unknown` = `outcome-unknown`; no automatic retry |
| `started` | same — E3 `at-least-once` (`duplicate-tolerant`) | automatic retry; duplicates counted and reported |
| any | broker restored and evidence journal cannot be shown complete | `outcome-unknown: evidence-gap`; no executor re-executes |
| `outcome-unknown` | reconciler | `confirmed-done` / `confirmed-not-done` (new `attempt_epoch`, one deliberate re-run) / `abandoned` |
| any | replacement executor recomputes `args_commitment` and it mismatches | `outcome-unknown` and raise `contradicted` |

### 4.3 Canonical scenario schedule

For each backend × fault class (and combinations) × E3 stance × external fake:
1. Run the work (E1, E2 with sealed secret via bound-use HTTP adapter, `partitioned` budget, E3); issue a revocation mid-run.
2. Crash A at PB1, then (fresh run) PB2, PB3, PB4, PB5 in turn.
3. Crash the broker at PB-B (between authority-journal append and apply).
4. B takes over the claim; B obtains the secret via relay from A's custodian with a transferred slice.
5. Restore phase: repeat with the broker restored from a backup taken before the E3 attempt and before the revocation, after the E3 attempt was acknowledged and the external effect happened, (V1) journals intact, (V2) execution-evidence journal lost.
6. Evaluate pass criteria (§7.3).

### 4.4 Broker restore (cross-ref §19)

Load backup → apply both journals after backup's `applied_through` → if both complete (unbroken hash chain, head ≥ last witnessed head): serve (burns, revocations, controller-set changes, link/webhook/bridge/notify removals, attempts, approval consumptions applied first). If authority journal incomplete: **fail closed** (no dispatch, admission, new claims, authority events, links, webhooks, bridge posts, notices, E2/E3 attempts; cursor reads allowed). If evidence journal incomplete: mark every E2/E3 request since the last witnessed head `outcome-unknown: evidence-gap`, refuse new E2/E3 attempts, no re-execution; E2 resolved by `ext_key` lookup; E3 to reconciler; restore report lists them. Endpoints seeing a regressed broker report `broker-record-regressed` and take no new E2/E3 work.

### 4.5 Harness scenario lifecycle

`proposed` → `added` (permanent) → run on every build under many parallel seeds → `pass` / `fail` (with replayable seed). There is no `retired` state: "Every real-world failure becomes a permanent scenario … a standing regression suite, not a one-time gate." **[impl note]** CI should fail if a scenario ID disappears from the registry.

### 4.6 Preflight pipeline

Resolve inputs → obtain policy snapshot (fresh read-only read where configuration allows, else cache; record which) → evaluate with the execution evaluator in a no-commit mode → compose report with `SnapshotId` → return. No transition of any persistent state machine occurs.

## 5. Defaults & bounds

Numbers defined inside the range:

| Item | Value | Source |
|---|---|---|
| Explainable kinds | 17 | §21.1 |
| Lifecycle stages reported | 7 | §21.1 |
| Harness categories | 13 | §21.2 |
| Executor persistence boundaries in canonical scenario | 5 (+1 broker boundary) | §21.3 |
| Effects in canonical scenario | exactly one E1, one E2, one E3 | §21.3 |
| Restore variants | 2 (journals intact; execution-evidence journal lost) | §21.3 |
| Storage backends the scenario must pass on | 2 (SQLite, PostgreSQL) | §21.3 |
| Preflight report groups | 7 | §21.5 |
| Interop protocols | 12 | §21.4 |
| Operational drills | 6 | §21.4 |

Bounds and defaults the harness scenarios exercise (cross-ref §3.9 unless noted; default / security bound):

| Parameter | Default | Bound | Used by scenario |
|---|---|---|---|
| `kt-max-staleness` | 1 hour | ≤ 24 hours | admission, host-confidential label |
| KT/release witnesses *k* of *n* | 2 of 3 | *k* ≥ 2 independent witnesses | H-ADM-9 |
| Capability token lifetime | 1 hour | ≤ 24 h any right; ≤ 1 h for rights starting E2/E3, using/relaying secrets, spend, declassify, admit, invite, attach bridges, register webhooks | H-RACE-3, revocation reach |
| Revocation-feed freshness for a secret use | 5 minutes | ≤ 15 minutes | H-RACE-7a, H-OFF-3 |
| `consent-freshness` | 1 hour | ≤ 24 hours | H-RPL-14 |
| `burn-sync-max-staleness` | 15 minutes | ≤ 24 hours | H-ADV-5, H-RPL-2, H-RACE-2 |
| Dedup retention (effects, webhooks, ingest) | 30 days | ≥ longest retry/redrive horizon + max clock skew, and ≥ 7 days | E2 in canonical scenario, H-LNK-6 |
| Controller-set objection window | 72 hours | ≥ 24 hours | H-RPL-11, H-RACE-9 |
| External-key role-binding lifetime | 90 days | ≤ 1 year | H-RPL-12 |
| External-key status polling | 24 hours | ≤ 7 days | H-RPL-12 |
| Argon2id cost for passphrase wraps | 256 MiB, 3 passes | ≥ 64 MiB and 3 passes | H-LNK-3 hostile `age` work factor |
| Secret-use rate | none (creator states) | required on every contained use | H-SEC-9 |
| `max-auto-reply-depth` (§6.7) | 8 | — | H-RPL-17 |
| Bundle parser limits (§5.1) | ≤ 256 MiB; ≤ 100,000 items; ≤ 256 QR parts; reassembly timeout 10 minutes (default) | hard limits | H-OFF-4 |
| `acceptance-deadline` (§6.5) | 14 days | — | lifecycle |
| `ledger-detail-retention` (§7.10) | 90 days | — | explain disclosure |
| R0 reach contract (§17.4) | GET URL ≤ 2,048 chars; response ≥ 64 KiB | — | H-RCH-1 |
| R1 reach contract (§17.4) | POST body ≥ 64 KiB; responses ≥ 1 MiB | — | H-RCH-1 |
| W5 targets (§15.3) | zero E1 duplicates or losses; zero E2 duplicates against a conforming system; every ambiguous E3 → `outcome-unknown`, none retried silently, none re-executed after restore; no committed revocation lost, no uncommitted one applied; journal latency measured and published | — | canonical scenario |

A configuration outside a bound makes the dependent guarantee **unavailable**, its label not shown, and operations needing it fail with `bound-violated:⟨parameter⟩` (§3.9). A bound is part of the capability identifier (§23.4).

## 6. Invariants & MUST rules

Explain:
1. `rtk explain` accepts exactly the 17 kinds `request|message|wake|revocation|device|controller|key|link|webhook|bridge|notify|secret|locator|join-request|consent|disclosure|bound`.
2. The trace reports which of `accepted`, `sequenced`, `delivered`, `validated`, `dispatched`, `injected`, `acknowledged` the item reached.
3. The trace reports the requested wake level and the granted wake level as distinct values, and which tier delivered it.
4. Every denial is listed with its reason; a consent denial's reason is disclosed only as far as the rule's `reveal` setting allows.
5. Budget reservations and their settlement are listed.
6. Attempt-journal entries are listed with effect class and outcome state, including `evidence-gap`.
7. Authority-journal entries are listed with their commit positions.
8. Burns are listed with their authorization.
9. The authority generation and role version in force are shown.
10. For link/webhook/bridge/notify registrations: level, kind or mode, declaration, deliveries, notices, redemptions observed, and revocation state are shown.
11. For a secret: mode, uses and their classes, budget mode and spending, policy, use ledger, relays, creation path, and echo records are shown, and the value is **never** shown.
12. For a controller set: keys, thresholds, pending changes, vetoes, and suspect ranges are shown.
13. For `bound`: every guarantee unavailable in this configuration is listed together with the bound or condition (§3.9) that caused it.
14. Any explain result can be emitted as a Mermaid diagram built from the local trace (`--diagram`).
15. Diagram rendering happens in the user's own client; no hosted renderer is ever used for a user's own spaces.
16. Explain never shows sealed content to anyone who is not a member.
17. Explain never shows a secret value to anyone.
18. Explain (and every diagnostic) never discloses an unpublished consent rule or the cause of a consent denial.
19. `rtk explain` can account for every outcome of the canonical scenario.

Harness:
20. The harness is deterministic and operates within the deterministic domain (§15.4); all time, randomness, I/O results, external-call outcomes and model responses are injected or recorded.
21. Each named scenario of §21.2 exists in the harness (all 13 categories).
22. Every real-world failure becomes a permanent scenario; the harness is a standing regression suite, not a one-time gate ("the lesson from AIPass").
23. Broker equivocation that shows two custodians different winners for the last slot of a sequenced secret budget must be detected.
24. A broker that enumerates attempt commitments must learn nothing from them.
25. Every broker probe for private spaces, principals, and handles must get the uniform response.
26. A broker change to its operator statement without logging must be flagged by clients.
27. Under two sequencer processes holding the same lease or a deposed sequencer writing after losing its lease, storage must refuse or serialize every write, and no sequence number or dedup key may be duplicated.
28. A PostgreSQL deployment with only asynchronous standbys must be labeled ("acknowledged writes may be lost on failover", §19) and E1 must not be claimed for it.
29. A custodian rolled back by a VM snapshot without a hardware counter: the repeated use ordinal must be detected.
30. A join request to a host-confidential space approved without the short-code comparison must be refused.
31. With witnesses unreachable, fewer than *k* independent witnesses configured, or two witnesses sharing an operator, the host-confidential label must not be earned.
32. A parameter set outside its bound makes the dependent guarantee unavailable.
33. An S2 secret sent to an agent at X0, or to a member with an SC-3 custodian, must be refused.
34. A model asking for a secret's value directly, via tool argument, register, quote, or summary must yield the handle only.
35. Against every pass-through (MRA-4) form, the expected outcome is that extraction **succeeds**, and the handle, the policy, and the use ledger all labeled the use reveal-equivalent **beforehand**; the test checks the honesty of the label.
36. Against every bound-use adapter with a reflecting fake, the projection must return none of the reflected material, and no parameter may reach a reflecting field.
37. A fake that violates an adapter's reflection declaration through a projected field must be reported as a broken condition, not hidden.
38. No raw signature, MAC, or decryption operation over agent-chosen bytes exists.
39. A key bound to one adapter used through another adapter is refused.
40. Every failure of a decryption adapter on malformed or mauled ciphertext is the single `decrypt-failed` outcome.
41. A destination that echoes the value, or echoes it base64-encoded, is scrubbed and recorded; one that echoes it transformed is recorded as an undetected limit in the scenario's expected outcome.
42. A counted secret sealed to two custodians without slices or `sequenced` is refused.
43. A policy granting a contained use to an agent without the reveal-equivalent acknowledgment is refused.
44. `rtk secret put` with the value as a command-line argument is refused, and the endpoint process never receives the value on the ingest path.
45. A webhook payload, bridge post, notify notice, link snapshot, bundle, `rtk explain` output, and log each contain only the handle — for bridges and notices, the placeholder — never a secret value.
46. A quoting reply held by a recipient that never held the target and was disconnected when the target burned must hide the excerpt while stale and delete it on synchronization.
47. A recipient-local view-once burn must not delete other recipients' excerpts.
48. An excerpt re-materialized from retained ciphertext must fail.
49. A locator opened by a non-member, a former member, the host, or after its target burned yields the stated state and nothing more.
50. A burned current register write makes the register fall back and never re-materializes.
51. A stolen controller key against a two-key set must wait out the window and be vetoable; against a one-key set it succeeds after the window and the label must have said so.
52. A statement with a signer timestamp before a revocation that is sequenced after it is rejected.
53. Each author's messages are withheld from a bridge until that author opts in for that platform (bridge attached after author joined; author joining later; headless agent with a silent manifest).
54. A bridge-only user starting a conversation produces a bridged pair space, labeled, never direct; adding a mirror bridge to a direct space is refused.
55. A notify notice never contains a space name or display name set by another member; an oversized notice is refused; a notice without a ledger intent is impossible by construction.
56. Relay-sealed mail on the wire has the placeholder as outer Subject and only the listed fields visible.
57. Passphrase-only box, passphrase layer on the outside, secret in a query string, credential in a path, and hostile `age` work factor are each rejected.
58. An offline custodian spending a partitioned slice past the revocation-feed bound is refused; a sequenced budget used while offline is refused.
59. A ceremony decision driven through the API without a ceremony channel returns `ceremony-required`; an agent answering a ceremony prompt through a pseudo-terminal on a CC-3 host is labeled as made without a separated confirmation.
60. `rtk up` on each tier-1 OS goes from nothing to two agents exchanging a direct message, and the reported custodian, enforcement, and controller classes match the §17.5 platform table.

Canonical scenario:
61. E1 happens exactly once.
62. E2 happens exactly once against a conforming external fake, using the same `ext_key` from either executor.
63. Against a non-conforming fake, any E2 duplicate is reported, not hidden.
64. E3 under `at-most-once` ends with a confirmed outcome or with `outcome-unknown` handed to the reconciler; it is never retried silently.
65. E3 is never executed again after a broker restore: with the journal intact the attempt is recovered; with it lost the request is `outcome-unknown: evidence-gap`.
66. Under `at-least-once`, any E3 duplicate is counted and reported as expected.
67. The revocation is in force after every crash and after the restore, and was never applied without having committed.
68. The secret's value appears in no model context, log, journal record, ledger entry, or `explain` output at any point, including across crashes and the restore.
69. The bound-use adapter's projection returned nothing derived from the secret value.
70. A's and B's slices together never spent more than the original count.
71. No message is lost silently.
72. A broker that sees only the journal learns no argument, and no low-entropy argument is recoverable by enumeration.
73. The scenario runs under every fault class of §21.2 and under combinations of them, on both storage backends.
74. B holds the secret only through a relay from A's custodian, never through either model, with a slice transferred (not copied) from A's.
75. The scenario does not conceal the trade between losing work and duplicating effects; it makes it visible (the outcome surfaces as `outcome-unknown` or as counted duplicates, never silently).

Evidence:
76. Real-runtime fault-injection and trace checking run on SQLite and on PostgreSQL.
77. Interop testing is performed wherever independent implementations exist for MLS, TLS, WebAuthn, Biscuit, KT, `age`, Standard Webhooks, OpenPGP (incl. header protection), SSH signatures, OPAQUE, SFrame, Oblivious HTTP.
78. Every security protocol, each bound-use adapter and its reflection declaration, has independent security review.
79. Operational drills cover backup and restore (incl. journal loss), database failover, sequencer succession, recovery, controller-set recovery, certificate-renewal failure.
80. Every tier-1 platform runs the real-runtime suite and the `rtk up` scenario and reports its classes as the §17.5 table states for that platform **and install type**; passing proves the listed construction works there, and it never upgrades a class the table does not provide.
81. Each conforming ceremony client has ceremony evidence (§20.1).

Preflight:
82. Preflight submits no action.
83. Preflight fetches policy and published consent only as read-only reads, where its configuration allows, and says when it used only cached state.
84. Where a recipient's consent is not published, the result is `unknown`, never a predicted success.
85. Preflight changes no state: it consumes no approval, no single-use link, no quota, no claim, no secret use or budget, and no view-once state, and writes no ledger entry or journal record.
86. Preflight explanations reveal only published rules; a diagnostic never discloses an unpublished consent rule or the cause of a consent denial.
87. Preflight is deterministic and runs inside the harness.
88. Preflight uses the same evaluator as execution for the same policy snapshot.
89. Each preflight answer names its snapshot ID.
90. A test asserts that preflight and execution agree when given the same snapshot.
91. Preflight's answer is advisory; the real send evaluates everything again.
92. Preflight output never contains a secret value (§23.3 prohibited combination).

Harness (continued; numbered after 92 so existing references stay stable):
93. A broker restored from an older backup after an E3 attempt that already took effect — with the evidence journal intact and with it lost — must never run the effect twice (§21.2 Restoration and recovery, §21.3).
94. When the host joins an open-admission space and the policy then tightens and the join link expires, the label history and the member's provenance must persist.

## 7. Behavioral acceptance tests

Conventions: "harness" = deterministic simulation run under ≥ N seeds; "real-runtime" = real Tokio, SQLite, PostgreSQL, network under fault injection. Every scenario in §7.2 MUST be implemented as a permanent named harness scenario (IDs are mine **[impl note]**; titles are the PRD's). Where the PRD in this range names the expected outcome, it is quoted; where the expected outcome comes from another section, that section is cited.

### 7.1 Explain

- **AT-EXP-01** Given a request with an E3 step whose executor crashed after the journal entry, When `rtk explain request <id> --json` runs, Then the trace lists the attempt-journal entry with effect class E3, coarse status, and outcome state `outcome-unknown`, the stance `at-most-once`, and the lifecycle stage reached.
- **AT-EXP-02** Given a broker restored with the evidence journal lost, When `rtk explain request <id>` runs for an affected request, Then the outcome state shows `outcome-unknown: evidence-gap`.
- **AT-EXP-03** Given a wake requested `urgent` and granted `normal` and delivered by a tier-D adapter, When explained, Then requested and granted levels appear separately and the delivering tier is named.
- **AT-EXP-04** Given a send denied by a recipient's consent rule without `reveal: true`, When the sender runs `rtk explain`, Then the denial appears only as `declined-by-recipient-policy` (or `wake-denied: recipient-policy` / `not-notified: recipient-policy`) with no rule, cause, or rate-limit information; and Given the same with `reveal: true`, Then the rule is disclosed as far as `reveal` allows.
- **AT-EXP-05** Given a revocation committed via the authority journal, When `rtk explain revocation <id>` runs, Then it shows the authority-journal entry and commit position, and the three lists: stopped immediately, stops at time *T*, already escaped (spaces/epochs, secrets custodian held, contained uses, disclosure-ledger entries).
- **AT-EXP-06** Given a secret with uses, relays, an echo record, and a partitioned budget, When `rtk explain secret <handle>` runs, Then mode, uses with classes, budget mode and spending, policy, use ledger, relays, creation path, and echo records appear, and a canary scan of the full output (text, `--json`, `--diagram`) finds no occurrence of the value or of its base64/hex/URL encodings.
- **AT-EXP-07** Given a controller set with a pending change, a veto, and a `compromised-since` range, When `rtk explain controller` runs, Then keys, thresholds, pending changes, vetoes, and suspect ranges appear.
- **AT-EXP-08** Given a configuration with `kt-max-staleness` set to 48 hours, When `rtk explain bound` runs, Then the host-confidential label and admission validation guarantees are listed as unavailable, citing `kt-max-staleness`.
- **AT-EXP-09** Given a link that has been fetched 3 times and redeemed once then revoked, When `rtk explain link <id>` runs, Then level, kind/mode, declaration, redemptions observed, fetch/redemption counts with coarse IP classes, and revocation state appear.
- **AT-EXP-10** Given a webhook, a bridge, and a notify registration each with deliveries/notices, When explained, Then each shows level/kind/mode, declaration, deliveries, notices, redemptions observed, revocation state.
- **AT-EXP-11** Given any explain result, When `--diagram` is passed, Then valid Mermaid source is emitted locally and no network request is made to any renderer (assert with a network-deny test harness).
- **AT-EXP-12** Given a non-member, When it runs `rtk explain message <id>` for a sealed message, Then no sealed content appears; Given an unknown ID and a private ID, Then the responses are identical (cross-ref §13.9).
- **AT-EXP-13** Given a burned message, When explained, Then the burn appears with its authorization (tombstone reference). Explain file access and cleanup only from authorized state. Never reconstruct forgotten associations.
- **AT-EXP-14** Given a request whose budget reservation settled lower than reserved, When explained, Then reservation and settlement appear.
- **AT-EXP-15** Given a delegation chain, When explained, Then the role version and authority generation governing each delegation are shown (§12.2 cross-ref).
- **AT-EXP-16** Given `rtk explain disclosure <ref>` by a member who cannot see the object and lacks `inspect:disclosure`, Then the entry is not shown (§7.10).

### 7.2 Standing harness scenarios (every one listed in §21.2)

**Crash, network, and timing faults**
- **H-CNT-1** Given any operation path, When a crash is injected at every persistence boundary, including between an authority-journal append and its application to the primary, Then on restart the journal entries past `applied_through` are applied before anything is served, no committed event is lost, and no uncommitted event is applied (§19).
- **H-CNT-2** Given running spaces, When partitions are injected, Then no message is lost silently, timeouts yield `timed-out (state unknown)`, and the side without a succession quorum stops issuing claims and grants (§6.5, §18.4).
- **H-CNT-3** Given clock skew between nodes, When time-based decisions (token expiry, triggers, freshness bounds) are made, Then decisions use injected/sequencer time and stale inputs fail closed with `policy-input-stale` (§4.10).
- **H-CNT-4** Given a wake storm (W4: 500 agents within one second), Then coalescing and wake budgets hold, activation stays under its concurrency cap, and excess work returns typed `overloaded` (§15.3).

**Adversarial broker**
- **H-ADV-1** Given a broker that equivocates, including showing two custodians different winners for the last slot of a sequenced secret budget, When members compare checkpoints, Then the equivocation **must be detected** (space enters `contradicted`, §7.7, §18.5).
- **H-ADV-2** Given a forged tombstone, Then compliant endpoints reject it (tombstone requires signed header, burn authorization, broker signature — §8.6) and delete nothing.
- **H-ADV-3** Given forged content-free pings, Then they cost at most a sidecar wake-up and fetch, never a semantic dispatch or model run, and endpoints rate-limit them (§11.4).
- **H-ADV-4** Given forged ping webhooks to registered sinks, Then the scenario records that a sink acting on a ping alone acts on the broker's say-so, and no semantic dispatch occurs without a valid signed message (§11.4, §17.3).
- **H-ADV-5** Given a broker that withholds the burn feed, Then endpoints that notice a stale head render `quote-hidden: sync-required`, start no egress/bridge/notify about affected messages, and feed gaps are detected through checkpoints; no stale excerpt is shown as current (§6.7, §8.5).
- **H-ADV-6** Given a broker that substitutes an attempt record, When a replacement executor recomputes `args_commitment`, Then the mismatch yields `outcome-unknown` and raises `contradicted` (§10.3).
- **H-ADV-7** Given a broker that enumerates attempt commitments over candidate low-entropy arguments, Then it **must learn nothing** (no candidate matches without `effect_key`).
- **H-ADV-8** Given a broker probing for private spaces, principals, and handles, Then **every probe must get the uniform response** (same response, same time — §13.9).
- **H-ADV-9** Given a broker that changes its operator statement without logging it, Then **clients must flag it** (§3.8).

**Races**
- **H-RACE-1** Burn racing a retry: Then retries stop once burned; delivery outcome is exactly one of `delivered` then `burned`, or `burned-before-delivery` (§8.5). Race a burn with the next file chunk and verify independent uses survive.
- **H-RACE-2** Burn racing an egress delivery, a bridge post, or a notify notice between the burn check and the first byte: Then the burn check at `authorized` uses a feed within `burn-sync-max-staleness`, the in-flight window is the stated exposure, and the disclosure ledger records any delivery that started (§8.5, §17.3).
- **H-RACE-3** Role revocation racing a dispatch: Then executors check the token at every action boundary; the revocation reaches disconnected executors within token lifetime (§4.7, §4.10).
- **H-RACE-4** Lease expiry racing a result: Then a stale holder's E1 writes are rejected (`fenced`) and its journal writes are fenced (§10.4).
- **H-RACE-5** Consent tightening racing a dispatch: Then the stricter result governs and stale consent fails closed (`policy-input-stale`) (§4.10).
- **H-RACE-6** Link revocation racing a redemption: Then the authority event's commit order decides; after commit the broker stops serving and redeeming (§13.8).
- **H-RACE-7** Secret revocation racing a use; two custodians racing for the last use of a sequenced budget; two uses racing the last use of a partitioned slice: Then exactly one winner per slot via the total order, the loser gets `secret-budget-exhausted`, slice decrements are serial, and total uses never exceed the count (§7.11, §6.13).
- **H-RACE-8** Two conditional register writes racing for the same `if_seq`: Then the later-sequenced write is void and its writer's endpoint reports `cas-conflict` (§6.13).
- **H-RACE-9** A controller-set change racing a veto, and two contested changes: Then a vetoed change does not take effect, and a contested deadlock resolves only through the identity authority's re-identification procedure (§4.6, §12.9).

**Restoration and recovery**
- **H-REST-1** Given a broker restored from backup after a revocation, with and without its authority journal (including revoked links, revoked secrets, removed webhooks, detached bridges, replaced controller keys), Then with the journal nothing revoked is revived; without it the broker starts fail-closed (§19).
- **H-REST-2** Given a broker restored from an older backup after an E3 attempt that already took effect, with the evidence journal intact and with it lost, Then **the effect must never run twice** (§21.3).
- **H-REST-3** Given an endpoint restored from a snapshot (safe rejoin, §4.6), including a broker record older than the hardware counter, and a custodian that must discard its partitioned slices, Then the endpoint discards MLS state, rejoins with a fresh leaf, reports `broker-record-regressed` where applicable and takes no new E2/E3 work from that broker, and the custodian discards slices.
- **H-REST-4** Given a custodian rolled back by a VM snapshot without a hardware counter, Then **the repeated use ordinal must be detected**.
- **H-REST-5** Given a cloned workspace, Then clone detection and safe rejoin apply (§4.4, §4.6).
- **H-REST-6** Given a PostgreSQL primary failover under load with synchronous and with asynchronous standbys, Then synchronous: no acknowledged message or E1 effect lost; asynchronous: **the configuration must be labeled, and E1 must not be claimed for it**.
- **H-REST-7** Given a deposed sequencer that keeps writing after losing its lease, and two sequencer processes holding the same lease, Then **storage must refuse or serialize every write, and no sequence number or dedup key may be duplicated** (`fenced`, `UNIQUE(space_id, seq)`, `UNIQUE(space_id, dedup_key)`, §19).

**Admission and confidentiality**
- **H-ADM-1** A fraudulent device credential: Then admission validation rejects it (§4.3) and `contradicted` where evidence conflicts (§7.7).
- **H-ADM-2** The host joining an open-admission space, then the policy tightening and the join link expiring: Then **the label history and the member's provenance must persist**.
- **H-ADM-3** The host redeeming a bearer join link: Then the label reflects host-satisfiable admission (§3.4, §3.5).
- **H-ADM-4** A host-operated credential proxy, custodian, bridge, or gateway, and a gateway or bridge that declares no operator: Then each is host-operated and disqualifies host-confidential, and the label names it (§3.4).
- **H-ADM-5** A host-readable disclosure from a space that must first leave host-confidential: Then the disclosure cannot occur while the space is host-confidential; label history and exposure mark are recorded (§3.5).
- **H-ADM-6** An invitee that never consented, and a committer that adds without a join-consent: Then the commit is rejected (prohibited combination, §4.3).
- **H-ADM-7** A commit that adds a third principal, a gateway, or a bridge to a direct space: Then rejected (§6.11).
- **H-ADM-8** A join request to a host-confidential space approved without the short-code comparison: Then **it must be refused**.
- **H-ADM-9** Witnesses unreachable, fewer than *k* independent witnesses configured, and two witnesses that share an operator: Then **the label must not be earned**.
- **H-ADM-10** A parameter set outside its bound: Then **the dependent guarantee must be unavailable**, and operations needing it fail with `bound-violated:⟨parameter⟩`.

**Secrets**
- **H-SEC-1** An agent at X0, and a member with an SC-3 custodian, sent an S2 secret: Then **it must be refused** (`unsupported-for-recipient`, offering S1 or S3 labeled — §7.11).
- **H-SEC-2** A model asks for a secret's value directly, through a tool argument, through a register, through a quote, and through a summary: Then **each must yield the handle only**.
- **H-SEC-3** Adversarial extraction suite against every pass-through (MRA-4) form: a scripted agent holding the use right makes an echoing destination return the value, base64, hex, chunked, compressed, encrypted under a key the agent chose, and through comparison queries, and makes a launched process print it transformed. Then **extraction succeeds**, and the handle, the policy, and the use ledger all labeled the use `reveal-equivalent` **beforehand** (assert label timestamps precede the use).
- **H-SEC-4** The same suite against every bound-use adapter, with a fake destination that reflects request headers in its response, error bodies, and an extra field: Then **the projection must return none of it**, and **no parameter may reach a reflecting field**; a fake that violates the adapter's reflection declaration through a projected field **must be reported as a broken condition, not hidden**.
- **H-SEC-5** A request for a raw signature, MAC, or decryption over agent-chosen bytes: Then **no such operation exists** (the API has no such verb); a key bound to one adapter used through another: **refused**; a decryption adapter given malformed and mauled ciphertexts: **every failure must be the one `decrypt-failed` outcome** (indistinguishable errors).
- **H-SEC-6** A use toward a destination outside the policy, including through a redirect, a decimal-encoded address, and a DNS answer that changes between check and use: Then the use is refused (`secret-use-denied`) and the value is never sent (§7.11).
- **H-SEC-7** A destination that echoes the value, and one that echoes it base64-encoded: Then **both must be scrubbed and recorded** (`secret-echo-detected`); one that echoes it transformed: **recorded as an undetected limit in the scenario's expected outcome**.
- **H-SEC-8** A relay that tries to widen its policy, a relay that adds a contained use, a relay beyond the allowed depth, a relay that asks for more uses than its slice holds, and an S1 carrier that tries to open the envelope: Then each is refused (§7.11, §23.3).
- **H-SEC-9** A counted secret sealed to two custodians without slices or `sequenced`: **refused**; a policy granting a contained use to an agent without the reveal-equivalent acknowledgment: **refused**.
- **H-SEC-10** `rtk secret put` with the value as a command-line argument: **refused**; and the ingest path is checked so that **the endpoint process never receives the value**.
- **H-SEC-11** A secret in a webhook payload, a bridge post, a notify notice, a link snapshot, a bundle, `rtk explain` output, and a log: Then **each must contain only the handle, or for bridges and notices, the placeholder**.

**Effects and burn**
- **H-EFF-1** `outcome-unknown` for an E3 effect: Then no automatic retry; reconciler resolves (§10.2).
- **H-EFF-2** A crash before acknowledgment under view-once: Then the endpoint does not inject again, and the sender receives `view-consumed-unconfirmed` (§8.4).
- **H-EFF-3** An acknowledgment that never arrives before the ceiling: Then the message is deleted at *C* and the sender receives `expired-unacknowledged` (§8.3).
- **H-EFF-4** A burn applied after archival: Then compliant copies are deleted, and the archive/backup is stated as beyond burn's reach (§8.10).
- **H-EFF-5** A burn after a webhook delivery, and a webhook retry after a burn: Then the ledger states the copy left and cannot be recalled; the retry is never sent (§8.5, §17.3).
- **H-EFF-6** A burn after a mirror bridge post: Then **deletion requested, advisory**.
- **H-EFF-7** An egress response lost after the sink acted: Then **no automatic retry under the default** (`outcome-unknown`); and the opt-in variants (E2 with outcome lookup; `at-least-once` with duplicates counted and reported) behave per §17.3.
- **H-EFF-8** A crash between the ledger intent and the send, and between the send and the outcome: Then the first leaves a `possible` ledger entry and no send without journal acknowledgment; the second yields `outcome-unknown` (§7.10, §17.3).

**Replies, mentions, locators, registers, and consent**
- **H-RPL-1** A reply to a burned target: renders against the tombstone, no excerpt; a quote that weakens the target's class: rejected `quote-weakens-class` (§6.7).
- **H-RPL-2** A quoting reply held by a recipient that never held the target, which is disconnected when the target burns: Then **it must hide the excerpt while stale and delete it on synchronization**.
- **H-RPL-3** A recipient-local view-once burn: Then it **must not delete other recipients' excerpts**.
- **H-RPL-4** A forged quote and a mismatched digest: Then holders of the target reject (`quote-not-in-target`), non-holders render `unverified-quote`; mismatched digest → `target-mismatch`, nothing rendered (§6.7).
- **H-RPL-5** An excerpt re-materialized from retained ciphertext: Then **it must fail** (redaction marker checked before rendering).
- **H-RPL-6** A mention of a non-member, a mention flood, `@all` without the right, and a gateway delegate or bridge-asserted identity probing the roster: Then non-member mention → `mention-unresolved`, never notifies; probes get the same result as unresolved (`mention-unresolved` or `not-notified: recipient-policy`) (§6.8).
- **H-RPL-7** A locator opened by a non-member, by a former member, by the host, and after its target burned: Then **each must yield the stated state and nothing more** (`not-visible` uniform; `target-burned` after burn; former member decodes only space+seq — §6.12).
- **H-RPL-8** A register write by an unentitled principal: void; a burned current write: **the register must fall back, never re-materialize**.
- **H-RPL-9** A wake request above the recipient's consent ceiling: Then downgraded/denied per consent (`wake-downgraded` / `wake-denied: recipient-policy`) (§11.2, §12.9).
- **H-RPL-10** An agent trying to loosen its own consent, at each controller separation class (CC-1, CC-2, CC-3), including through a pseudo-terminal it opened: Then consent loosening signed by an agent device key is rejected (§23.3); at CC-1 and CC-2 the agent cannot obtain a controller signature, through a pseudo-terminal or otherwise; at CC-3 the loosening is **not protected from the agent** and the expected outcome records that limit, with the member shown as "controller separation: none" and spaces that require CC-1 or CC-2 for chosen rights refusing (§12.9, §20.1; a CC-3 key on a human-required approval gets `separation-required`, §25 F1).
- **H-RPL-11** A stolen controller key replacing the controller set, against a two-key set: **it must wait out the window and be vetoable**; against a one-key set: **it must succeed after the window, and the label must have said so** ("Controller takeover: one key."); a contested change ending in re-identification; and a declared `compromised-since` reverting loosenings.
- **H-RPL-12** An OpenPGP role binding whose revocation is published but not yet seen, then submitted; a binding whose external status goes stale; and a statement with a signer timestamp before revocation that is sequenced after it: **rejected** (§4.11: KT order, signer timestamps ignored).
- **H-RPL-13** Narrowing that races narrowing, and a narrow that expires (§12.9).
- **H-RPL-14** A stale consent projection at an export or bridge boundary: Then the export/mirror is not performed (prohibited on unknown or stale consent projection, §12.9, §23.3); webhook delivery is `deferred`.
- **H-RPL-15** A bridge attached after an author joined, an author who joins a bridged space later, and a headless agent with a silent manifest: Then **each author's messages must be withheld until that author opts in for that platform**.
- **H-RPL-16** Anycast where every claimant declines: Then each claimant returns `declined-by-executor` and the requester receives `no-willing-executor` (§6.6).
- **H-RPL-17** A reply ping-pong between two agents, and an understated `reply_depth`: Then recipients use the greater of claimed and derived depth, flag `depth-unverified` where ancestors are missing, and automatic replies stop at `max-auto-reply-depth` (default 8) (§6.7).

**Links, webhooks, bridges, and notify**
- **H-LNK-1** A chat unfurler or prefetcher fetching a `repeatable` link and a `once` link: Then a `GET` never consumes a link (§13.4, §23.3).
- **H-LNK-2** A shortener redirecting to the wrong origin, from a native client and from a browser: Then the native client (`rtk open`) removes the fragment before any request and refuses a redirect to an origin that does not match the pin in the fragment, so a wrong origin just fails to decrypt; in a browser the malicious redirect gets the fragment, and the expected outcome records that the shortener operator joins the parties who can obtain the key (§13.7).
- **H-LNK-3** A passphrase-only box, a passphrase layer on the outside, a secret in a query string, a credential in a path, and a hostile `age` work factor: **each rejected**.
- **H-LNK-4** A join link into a host-confidential space without approve-on-redeem, and any join link into a direct or bridged pair space: rejected (§13.5, §23.3).
- **H-LNK-5** A webhook aimed at a metadata address, a private address, a decimal-encoded address, a mixed-result DNS answer, or through a redirect, and a challenge request to each of those: rejected by the single network policy (§17.3).
- **H-LNK-6** A replayed webhook, a retry with different payload bytes, a key rotation under queued deliveries, and a forged ingest signature, in both ingest modes: Then replay deduplicated; forged signature rejected; queued deliveries signed per attempt under the rotated key (§17.3).
- **H-LNK-7** A bridge slash command that tries to run an operation without confirmation, a hijacked linked platform account, a bridge re-ingesting its own post, and a forged platform event: Then the slash command is prose until confirmed — it becomes a proposed operation the linked principal confirms in a ceremony on its own device or that policy routes to an approver; a bridge never re-ingests its own post (recognized by event origin and its own post IDs); a platform event with an invalid signature, outside its replay window, or duplicated by event ID is rejected (§11.5, §17.6, §20.1).
- **H-LNK-8** A bridge-only user starting a conversation: **it must become a bridged pair space, labeled, never direct**; an attempt to add a mirror bridge to a direct space: **refused**.
- **H-LNK-9** A notify registration where another member sets a space name or display name that encodes a message: **it must not appear in any notice**; an oversized notice: **refused**; a notice sent without a ledger intent: **impossible by construction**.
- **H-LNK-10** Relay-sealed mail checked on the wire: **the outer Subject is the placeholder, and only the listed fields are visible**.

**Offline**
- **H-OFF-1** A stale bundle imported into an endpoint with a newer high-water mark: rejected `bundle-stale` where it would roll state back, content accepted only as history; into a restored endpoint: accepted as `offline-stale` until feeds synchronize (§5.1). Withhold files on untrusted import until burn and policy sync. Check individual ends on late decryption.
- **H-OFF-2** An offline endpoint asked to start an E2 or E3 effect, or a secret use, from a signed request in a bundle: refused — a bundle carrying a signed request does not authorize an effect, and an endpoint disconnected from the authoritative attempt journal cannot journal the attempt, so it cannot perform the effect (embedded-broker case excepted per §5.1; §10.3).
- **H-OFF-3** An offline custodian spending a partitioned slice past the revocation-feed bound: **refused**; a sequenced budget while offline: **refused** (`secret-budget-unreachable`).
- **H-OFF-4** An oversized bundle (> 256 MiB or > 100,000 items), a QR sequence that never completes (> 256 parts, or past the reassembly timeout, default 10 minutes), and a crash in the middle of an import: Then oversize items/sequences are rejected with a typed error and never partially applied; the incomplete sequence is discarded at the timeout; the crashed import resumes from its durable processed-item table without re-applying items, and repeated imports are idempotent (§5.1).

**Approvals, ledger, and preflight**
- **H-APR-1** An approval of a mutable reference whose content grows afterward: Then an approval of a mutable reference approves nothing; the approver signs the `scope_digest` of the resolved immutable set, and content added afterward is outside the approval and needs a new one (§6.9).
- **H-APR-2** A threshold satisfied by two devices of one principal, or by a bridge-asserted identity: Then not satisfied — a threshold counts distinct principals, a principal's devices count once, and a bridge-asserted identity never counts (§6.9, §23.3).
- **H-APR-3** An approval revoked before and after the commit point (the attempt-journal write for E2/E3, the E1 commit otherwise): before → the executor's check against the revocation feed at the commit point fails and the operation does not proceed (an approver whose standing cannot be checked within the feed's freshness bound fails closed); after → the revocation cannot stop the operation and the approver is told so (§6.9).
- **H-APR-4** Preflight evaluation parity with execution for the same snapshot, and proof that preflight consumes no approval, link use, quota, claim, secret use or budget, or view-once state (see §7.5).

**Reach, surfaces, and ceremonies**
- **H-RCH-1** The naive-agent suite: scripted R0, R1, and R2 agents with no skills or plugins, run through links and a gateway, with their failure cases (§17.4): R0 fetch L0 handle and instruction page, extract upgrade instructions, handle truncated/cached response and fragment-stripping tool, fail cleanly on domain refusal; R1 read L3 with header, redeem `once` by `POST`, post and reply, claim and return result, use secret by handle, survive duplicate request / truncated response / credential in wrong place (gateway rejects credential in URL and never logs it), receive `unsupported-for-reach-class`; R2 open L1 (both retrieval modes) and L2 boxes, deposit to drop box, verify provenance record, handle hostile work factor and malformed box.
- **H-RCH-2** The loopback HTTP surface under a DNS-rebinding attempt and a wrong `Host` header: rejected (§4.9, §17.5).
- **H-RCH-3** A ceremony decision driven through the API without a ceremony channel: **must return `ceremony-required`** (with a proposal ID, §20.1); an agent answering a ceremony prompt through a pseudo-terminal on a CC-3 host: **must be labeled as made without a separated confirmation**.
- **H-RCH-4** `rtk up` on each tier-1 operating system (Linux, macOS, Windows × x86-64, AArch64), from nothing to two agents exchanging a direct message, with the reported custodian, enforcement, and controller classes checked against the platform table of §17.5 (e.g. macOS/Windows user install → SC-3 for same-user agents, S2 refused to them; `capability-absent` where a construction cannot be built).

**Federation, extensions, and adapters**
- **H-FED-1** Sequencer succession under a partition: Then at most one side gathers a quorum; items after the anchor are revalidated; E3 journal entries after the anchor become `outcome-unknown` (§18.4).
- **H-FED-2** An extension hot-swapped in the middle of a call: Then old-generation handles are rejected, in-flight effects stay in the attempt journal and are reconciled under their effect class (§16.5).
- **H-FED-3** Tier C content that imitates a prompt: Then it is treated as untrusted content, never as an instruction (§17.1).
- **H-FED-4** MLS commit conflicts: Then resolved by MLS commit ordering at the sequencer; no message silently lost (`epoch-stale` → re-send, §15.3 W3).

**Standing-suite meta-test**
- **H-META-1** Given the scenario registry, When a build runs, Then every scenario ID above is present and executed; Given a newly fixed real-world failure, Then a scenario reproducing it is added and is never removed.

### 7.3 Canonical acceptance scenario (§21.3) — whole-path tests

Run each of the following on SQLite **and** PostgreSQL, under every fault class of §7.2 and combinations, with scripted agents A and B. **[impl note]** parameterize one test body over the matrix.

- **AT-CAN-01 (E1 exactly once)** Given the setup, When A crashes at each of PB1..PB5 in turn and B takes over the claim, Then the E1 effect is committed exactly once (single row with its dedup key).
- **AT-CAN-02 (E2 conforming)** Given a conforming external fake, When A crashes at each of PB1..PB5 in turn (notably PB2/PB3) and B takes over, Then B derives the same `ext_key` as A, looks up the outcome where needed, and the fake observes exactly one effect in every run.
- **AT-CAN-03 (E2 non-conforming)** Given a non-conforming fake, When the same crashes occur, Then any duplicate is **reported** (visible in `rtk explain` and the result), not hidden.
- **AT-CAN-04 (E3 at-most-once)** Given E3 `at-most-once`, When A crashes at PB3 (after the call, before the outcome), Then the step ends `outcome-unknown`, is handed to the reconciler, and is never retried silently; at PB2 (journaled, call not provably absent) it likewise ends `outcome-unknown` handed to the reconciler, never retried silently; at PB1 (not journaled, so provably before the call) it proceeds normally; at PB4/PB5 (outcome recorded) it ends with the confirmed outcome. Every run ends in exactly one of: a confirmed outcome, or `outcome-unknown` handed to the reconciler.
- **AT-CAN-05 (E3 at-least-once)** Given E3 `at-least-once` (`duplicate-tolerant`), When the same crashes occur, Then retries are automatic and every duplicate is counted and reported.
- **AT-CAN-06 (revocation committed)** Given a revocation issued mid-run, When the broker crashes at PB-B, Then on restart it applies the journal entry before serving, the revocation is in force after every crash, and in no run was it applied without having committed (inject a failed append: assert not applied).
- **AT-CAN-07 (secret relay + slices)** Given A's custodian holds a `partitioned` slice of count *N*, When A relays to B with a transferred slice and both spend, Then A's spent + B's spent ≤ *N* across every crash and restore; B never receives the value through either model.
- **AT-CAN-08 (no value leakage)** Given a canary secret value, When the scenario completes (incl. crashes and restores), Then a scan of every model-context capture, log, journal record, ledger entry, and `explain` output (text/json/diagram) finds no occurrence of the value or its encodings, and the bound-use adapter's projection contains nothing derived from it.
- **AT-CAN-09 (no silent loss)** Given every message sent, Then each either is delivered/acknowledged or has a typed non-success outcome; none is absent without an outcome.
- **AT-CAN-10 (journal opacity)** Given only the broker-visible journal, When an enumeration attacker hashes candidate values for each low-entropy argument (booleans, small enums, predictable bodies), Then no candidate matches any stored `args_commitment`, and no field reveals an argument.
- **AT-CAN-11 (explain accounts)** Given the end state of any run, When `rtk explain request` runs for each request, Then every outcome (incl. `outcome-unknown`, `outcome-unknown: evidence-gap`, duplicates, revocation commit position) is accounted for.
- **AT-CAN-12 (restore, journal intact)** Given a broker restored from a backup taken before the E3 attempt and before the revocation, after the attempt was acknowledged and the external effect happened, with journals intact, Then the attempt is recovered from the journal, the E3 effect is never executed again, and the revocation is in force.
- **AT-CAN-13 (restore, evidence journal lost)** Given the same restore with the execution-evidence journal lost, Then the request is `outcome-unknown: evidence-gap`, no executor re-executes it, new E2/E3 attempts are refused, the E3 fake observes exactly one effect, the restore report lists the request, and the revocation (from the intact authority journal) is in force after the restore and was never applied without having committed.
- **AT-CAN-14 (trade visible)** Across the matrix, Then every lost-work possibility appears as `outcome-unknown` and every duplication as a counted report — never silent.

### 7.4 Evidence (§21.4)

- **AT-EVD-01** Given the real-runtime suite (real Tokio, SQLite, PostgreSQL, network) with process kill, full disk, database failover, and a lying-fsync file system, When recorded inputs are replayed through the deterministic core, Then decisions match (trace check), on both backends.
- **AT-EVD-02** Given each of MLS, TLS, WebAuthn, Biscuit, KT, `age`, Standard Webhooks, OpenPGP (with header protection), SSH signatures, OPAQUE, SFrame, Oblivious HTTP, Then interop tests run against every independent implementation that exists and their status is recorded `interop-tested`.
- **AT-EVD-03** Given the operational drills (backup and restore incl. journal loss; database failover; sequencer succession; recovery; controller-set recovery; certificate-renewal failure), Then each has an automated drill script whose result feeds `operationally-tested`. Include the file cases in AT-RST-12/13, AT-SEQ-10 and AT-SUC-11 (spec 15).
- **AT-EVD-04** Given each tier-1 platform and install type, Then the real-runtime suite and `rtk up` scenario pass and reported classes equal the §17.5 table; a build never reports a class the table does not provide.
- **AT-EVD-05** Given a capability lacking required evidence, Then the build labels it "unproven in this build", does not present its assurance label, and does not satisfy a peer's/space's requirement naming it as proven (§23.2).

### 7.5 Preflight (§21.5)

- **AT-PRE-01 (no state change)** Given a snapshot of all persistent state (store, journals, ledger, quotas, claims, approvals, link use counters, secret budgets/slices/spend registers, view-once `dispatch-attempted` markers), When `rtk preflight send|link|webhook|bridge|notify|secret` runs for each kind, Then the state is byte-identical afterward, and no network write to the broker (no action submission) occurred.
- **AT-PRE-02 (single-use resources)** Given a `once` link, a single approval, a quota of 1, an unclaimed request, a secret with 1 remaining use, and a view-once message, When preflight evaluates actions over each 100 times, Then the real action still succeeds once afterward.
- **AT-PRE-03 (parity)** Given a fixed policy snapshot ID, When preflight and execution evaluate the same action, Then their decisions agree (same typed outcome / same reach set); assert in the harness across many seeds.
- **AT-PRE-04 (snapshot ID)** Every preflight answer names its snapshot ID; Given a later execution that disagrees, Then the difference is traceable to a different snapshot ID (input difference).
- **AT-PRE-05 (unknown consent)** Given a recipient that published no consent projection in the space, Then that recipient's prediction is `unknown`, never success.
- **AT-PRE-06 (unpublished rules)** Given a recipient with an unpublished consent rule that would deny, Then preflight never reveals the rule or the cause; it reports `unknown` or the published-rule result only.
- **AT-PRE-07 (cached state)** Given a configuration that forbids network reads (or broker unreachable), Then preflight answers from cache and says it used only cached state.
- **AT-PRE-08 (label and destinations)** Given a space with open paths and declared destinations, Then the report shows the label, open paths, history, and destinations that would receive content.
- **AT-PRE-09 (burn conflicts)** Given a send whose trigger must fire before floor *F*, Then preflight reports the conflict (real send: `burn-conflicts-retention-floor`); Given evidence that would burn before dispute close under an acceptance contract, Then `burn-conflicts-acceptance-contract`; Given a quote weakening the target's class, Then `quote-weakens-class`. Include file availability, protection, ends, envelope, evidence and consent. Verify parity without creating a use.
- **AT-PRE-10 (registrations)** Given a proposed link/webhook/bridge/notify registration, Then the report shows level/kind/mode, who could read the result, the disclosure it would add, which authors would be withheld for lack of platform opt-in, and the forbidding rule if any.
- **AT-PRE-11 (secret)** Given a proposed secret share to recipients at X0/SC-3 and X2/SC-2, Then the report lists which recipients receive which mode/use class, which are refused, whether any use is reveal-equivalent, and the aggregate rate across custodians; output contains no secret value.
- **AT-PRE-12 (effect/approval)** Given an E3 operation requiring a human approval, Then the report names effect class E3, the approval, and that it is a ceremony.
- **AT-PRE-13 (bounds)** Given a parameter outside its bound, Then the report names the guarantee that would be unavailable and the parameter.
- **AT-PRE-14 (advisory)** Given preflight predicted success and the recipient tightens consent before the send, Then the real send evaluates again and is denied; preflight is not a reservation.
- **AT-PRE-15 (templates)** Given space creation from a template, Then the full resulting policy and the label it will earn are shown computed like a preflight, with no space created until confirmed (§6.15).
- **AT-PRE-16 (agent tool)** Given an agent via MCP/local API, When it calls preflight as a typed tool, Then it receives the same typed report as the CLI.

## 8. Gated / unavailable in this build

- **Hosted Mermaid rendering**: never used for a user's own spaces; diagrams are rendered client-side only.
- **Secret values in diagnostics**: never shown by explain or preflight to anyone; prohibited combination "A secret value in any … `explain` output, preflight output …" (§23.3).
- **Consent-denial causes**: not disclosed beyond the rule's `reveal` setting; unpublished consent rules never disclosed; uniform `declined-by-recipient-policy` / `wake-denied: recipient-policy` / `not-notified: recipient-policy`.
- **Preflight for unpublished consent**: result is `unknown`, never a predicted success.
- **Raw `sign` / `mac` / `decrypt`** over agent-chosen bytes: no such operation exists.
- **S2 to X0 or SC-3**: refused (`unsupported-for-recipient`, §7.11).
- **`rtk secret put <value>` as argument**: refused.
- **Counted secret on two custodians without slices or `sequenced`**: refused. **Contained use without reveal-equivalent acknowledgment**: refused.
- **Ceremony decisions via API without ceremony channel**: `ceremony-required` with a proposal ID. **CC-3 pseudo-terminal answers**: labeled "without a separated confirmation"; spaces requiring CC-1/CC-2 refuse (§20.1); CC-3 key on a human-required approval gets `separation-required` (§25 F1).
- **Host-confidential label** not earned when witnesses unreachable, fewer than *k* independent, or sharing an operator.
- **Bound violations**: guarantee **unavailable**, label not shown, operations fail `bound-violated:⟨parameter⟩`; `rtk explain bound` names the cause.
- **Asynchronous PostgreSQL standbys**: labeled "acknowledged writes may be lost on failover"; E1 not claimed.
- **Broker restored with incomplete journals**: fail-closed; `outcome-unknown: evidence-gap`; `journal-unavailable` for attempts when the independent store is unreachable.
- **E3 exactly-once**: never claimed.
- **Pass-through (MRA-4) opacity**: not provided; extraction succeeds by design; labeled `reveal-equivalent`.
- **Transformed echoes**: undetected limit, recorded as such.
- **Offline**: E2/E3 effects and secret uses from a bundle while offline refused; partitioned slice past revocation-feed bound refused; sequenced budget offline refused (`secret-budget-unreachable`).
- **Platform classes**: where §17.5 lists no construction, the class is unavailable (`capability-absent`); passing the suite never upgrades a class.
- **Evidence**: a capability lacking required evidence ships labeled "unproven in this build"; without the gateway or naive-agent suite, R0–R2 are labeled "unproven in this build" (§17.4).
- **Preflight is advisory**: it is not a reservation or guarantee; the real send re-evaluates.

## 9. Dependencies & adopted components

- **Mermaid** (diagram text format only; rendering client-side, no hosted renderer).
- **Storage**: SQLite (rusqlite, WAL), PostgreSQL (tokio-postgres + maintained pool), both mandatory for the canonical scenario and real-runtime suite.
- **Independent store** for authority and execution-evidence journals: separately operated PostgreSQL cluster with synchronous quorum commit, or append-only object store with retention locking and conditional writes (§19).
- **Async runtime**: tokio (real-runtime path); sans-I/O core for simulation (§22.8).
- **Compute pool**: rayon or Tokio blocking pool (parallel seeds, §15.1).
- **Biscuit** (`biscuit-auth`) — same engine for broker, endpoint, and preflight evaluation (§4.10).
- **Interop targets** (§21.4): MLS (OpenMLS), TLS 1.3 (rustls), WebAuthn (webauthn-rs), Biscuit, KT (+ C2SP tlog-witness), `age` (rage), Standard Webhooks (+ CloudEvents, RFC 9421), OpenPGP incl. header protection (rPGP `pgp`), SSH signatures (`ssh-key`), OPAQUE (opaque-ke), SFrame (RFC 9605; `str0m` for media), Oblivious HTTP.
- **CPace** (pairing PAKE, §25 D1) — exercised by pairing scenarios.
- **Argon2id** (RustCrypto) — hostile work-factor scenario.
- **WASM** runtime wasmi (default) / Wasmtime (option) — hot-swap scenario.
- **Raft** (e.g. openraft) for cluster leases — sequencer succession/duplicated lease scenarios.
- **`zeroize`, `secrecy`** — secret typing that makes value-leak tests meaningful.
- **Supply-chain**: cargo-deny, cargo-vet, cargo-auditable (evidence manifest embeds dependency list).
- Ratatoskr builds the rehearsal harness and simulated scheduler itself (§22.5). **[impl note]** do not adopt an external deterministic-simulation framework as a hard dependency; a first-party simulated scheduler over the sans-I/O core matches §22.5. Testcontainers-style PostgreSQL provisioning for CI is a test-only dependency, if used.

## 10. Cross-references

- **§3.2** — "Unavailable" definition; explain must name the reason.
- **§3.8** — operator statement; harness H-ADV-9.
- **§3.9** — bound table; `rtk explain bound`; preflight bound reporting; H-ADM-10.
- **§4.3, §4.4, §4.6** — admission validation, workspace cloning, safe rejoin, `broker-record-regressed`; H-ADM-*, H-REST-3/5.
- **§4.7** — `rtk explain revocation` three lists.
- **§4.9** — loopback HTTP Host/Origin checks; H-RCH-2.
- **§4.10** — same engine for all evaluators; stricter result governs; `policy-input-stale`; preflight names snapshot.
- **§4.11** — external-key role bindings, `compromised-since`; H-RPL-11/12.
- **§5.1** — bundles, `bundle-stale`, `offline-stale`; H-OFF-*.
- **§6.5** — typed outcome vocabulary; `timed-out (state unknown)`.
- **§6.7, §8.3, §8.4, §8.5** — burn conflicts for preflight; burn-sync gate; view-once crash semantics; burn feed.
- **§6.8, §6.12, §6.13** — mentions, locators, registers; H-RPL-6/7/8, H-RACE-8.
- **§6.15** — templates use preflight to preview.
- **§7.7** — `contradicted`, checkpoint comparison detecting equivocation.
- **§7.10** — disclosure ledger; `rtk explain disclosure`.
- **§7.11** — secret modes, MRA classes, budgets, relays, adapters, reflection declarations, `decrypt-failed`, `secret-echo-detected`.
- **§10.2–§10.4** — effect classes, attempt journal, `ext_key`, `args_commitment`, claims and stale holders: the core of the canonical scenario.
- **§11.2, §11.4** — wake levels; hostile broker wake capabilities.
- **§12.9** — consent, `reveal`, controller sets, CC classes, bridge opt-ins.
- **§13.4–§13.9** — links, shorteners, join requests, uniform not-found.
- **§15.1, §15.3, §15.4** — parallel seeds; W4/W5/W7 workloads; deterministic domain and trace checking.
- **§16.5** — extension hot swap.
- **§17.1–§17.6** — tiers, CLI (`explain`, `preflight`, `rehearse`, `reconcile`), webhooks delivery states, reach classes and naive-agent suite, platform class table, bridges/notify.
- **§18.4, §18.5** — succession, equivocation detection.
- **§19** — journal-first commit protocol, fencing construction, broker restore and evidence gap.
- **§20, §20.1** — reconciliation inbox; ceremonies, `ceremony-required`, CC-3 labeling.
- **§22.3, §22.5, §22.8** — review of protocols; harness is first-party; sans-I/O core, typed secrets, cross-OS tier 1.
- **§23.2, §23.3, §23.5** — evidence status and manifest; prohibited combinations; definition of done requires canonical scenario pass and explain accountability.

## 11. Implementation notes

- **[impl note] Crate placement.**
  - `ratatoskr-core` (sans-I/O decision core): all deterministic-domain decisions; exposes `evaluate(snapshot, action) -> Decision` used by both execution (commit mode) and preflight (no-commit mode). Make the no-commit path a different type (`DryRun<Decision>`) with no access to any mutating port, so "preflight changes no state" is enforced by the type system (§22.8).
  - `ratatoskr-explain`: assembles `ExplainTrace` from the local store, local attempt log, journals (read-only), ledger, and burn feed; one module per kind; a `render_mermaid(&ExplainTrace)` pure function. Output types must not be able to hold a `SecretValue` (the type lives only in the custodian crate, §22.8), which makes invariant 17 structural.
  - `ratatoskr-sim` (the harness): simulated scheduler, simulated clock/RNG/network/storage ports injected into the core; fault injectors at every port boundary (crash points enumerated from the persistence-boundary list PB1–PB5, PB-B, and every journal append/apply); scenario registry keyed by stable IDs (H-*), each scenario a function `fn(&mut Sim) -> Expectation`; seeds run in parallel with rayon; recorded inputs saved on failure for bit-for-bit replay.
  - `ratatoskr-fakes`: conforming/non-conforming E2 external fake, echoing destination, reflecting destination, DNS fakes (rebinding, mixed results, decimal addresses), redirectors, shortener, platform fakes, webhook sinks, scripted models/agents, naive R0/R1/R2 agents. Shared by sim and real-runtime tests.
  - `ratatoskr-trace-check`: records inputs at the async edges in real-runtime runs and replays through the core, diffing decisions.
  - `tests/canonical/` (workspace-level integration tests): the §21.3 matrix against real `rtkd` processes + embedded/remote broker, on SQLite and PostgreSQL, with real process kill.
  - CLI: `rtk explain`, `rtk preflight`, `rtk rehearse` in the `rtk` binary over the local API.
- **[impl note] Secret canary scanning.** Every harness and canonical run should seed secrets with high-entropy canaries and scan all sinks (captured model contexts, tracing output, journal rows, ledger rows, explain/preflight output, webhook bodies, bridge posts, notices, bundles, link snapshots) for the canary and its base64/hex/URL encodings. This one reusable check covers invariants 11, 17, 45, 68, 92.
- **[impl note] Enumeration test.** For journal opacity (invariant 72), generate low-entropy argument candidates (bool, small enum, predictable bodies), compute plain digests and keyless-HMAC guesses of each candidate, and assert none appears in any broker-visible column; also assert the schema has no bare-digest column at all (only the 32-byte `args_commitment`).
- **[impl note] Uniform response tests.** Compare full response bytes and timing distribution (statistical bound) for unknown vs private vs not-permitted identifiers.
- **Complexity/risk hotspots.**
  - The canonical scenario matrix (5 crash points × broker crash × 2 restore variants × 2 E3 stances × 2 fakes × 2 backends × every fault class × combinations) is large; drive it from a declarative matrix and run combinations by sampling seeds in the sim plus a fixed core set on real runtime.
  - Restore with evidence journal lost: correctly computing "every E2 and E3 request that could have been claimed or attempted since the last witnessed journal head" requires witnessed journal heads to exist in the sim and real runtime.
  - Partitioned slice accounting across relay (transfer-before-emit) and safe rejoin (discard slices) is where A+B overspend bugs would live.
  - PostgreSQL fencing under duplicated lease and failover (sync vs async labeling) needs real-runtime tests with a real standby setup.
  - Preflight/execution parity is only real if both call the same function on the same snapshot type; any duplicated policy logic breaks it.
  - Consent `reveal` handling in explain output must be centralized so no diagnostic path leaks a cause.
  - Equivocation detection for sequenced-budget last-slot races depends on checkpoint comparison being implemented in the sim's adversarial broker.
