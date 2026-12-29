# Spec 09: Delivery semantics, effects, wake and dispatch

Source: `context/PRD.md` lines 2046-2318 (§10 Delivery semantics and effects, §11 Wake and dispatch). Cross-referenced definitions were resolved from §3.2, §3.9, §4.6, §5.1, §6.3, §6.4, §6.5, §6.6, §6.7, §7.10, §9.2, §12.2, §12.9, §13.7, §14.2, §14.4, §14.6, §15.1, §15.4, §17.1, §17.3, §17.6, §19, §21.1, §21.2, §21.3, §25 C1 and Appendix B. Text marked **[impl note]** is an implementer suggestion, not a PRD requirement. Everything else is normative and uses the PRD's vocabulary.

---

## 1. Scope

This range defines how Ratatoskr accepts, deduplicates, schedules, retries, quarantines, dead-letters and redrives messages (§10.1); how every registry operation is classified into effect classes E1 (transactional internal, exactly-once enforced), E2 (external with durable idempotency and outcome lookup, exactly-once enforced-conditional) and E3 (external requiring reconciliation, with exactly one of two stances `at-most-once` or `at-least-once`) (§10.2); the device-independent effect identity (`effect_key`, `effect_id`, `ext_key`, `attempt_epoch`), the signed attempt record with its keyed `args_commitment`, and the journal-first execution-evidence protocol that commits every E2/E3 attempt to the independent execution-evidence journal before the external call, including restoration and `outcome-unknown: evidence-gap` (§10.3); how claims fence stale holders including their attempt-journal writes and how a replacement executor resumes (§10.4); ordering (total per space, none across spaces) (§10.5); the table of mediated external boundaries (short URLs, webhooks, bridges, notify, burn-deletion requests, secret use and creation, gateway reads/writes, ingest, bundle import) with initiating authority, effect identity, class/journal and ambiguous-outcome handling, and the rule that a gateway or bridge never raises a delegate's authority (§10.6). §11 defines wake as a send mode (`wake_requested` ∈ {`none`,`normal`,`urgent`,`interrupt`}, `wake_targets`), the separation between requested wake and broker-signed `wake_granted`, the sender receipt and its reasons, the endpoint's four-way minimum, wake rights from roles enforced at broker and endpoint, the hostile-broker capability list, wake hygiene (coalescing, wake budgets, fan-out caps, quiet hours, priority lanes, quorum wakes, loop protection), the write-protected inbox and file-drop adapters, lazy activation of dormant agents with a defined briefing, the AIPass-derived `defect-report` kind and error-watcher template, and the three notification levels (Delivered, Flag, Wake).

---

## 2. Entities & data

### 2.1 Send-side and delivery records (§10.1)

| Entity | Fields / content | Invariants |
|---|---|---|
| **Send idempotency key** (`idempotency_key` in the public header, §6.3) | Scope triple: sender device, space, request | Deduplicates *sends* only. Is NOT the identity of an external effect (that is `effect_id`, §10.3). |
| **Acceptance record** | message, dedup key, schedule entry, sequence number at `next_seq`, sequencer generation | Acceptance, file uses, deduplication and scheduling commit in **one storage transaction**, under the fencing construction of §19. |
| **Per-request outcome record** | request_id, typed outcome (§6.5 list), deadline | Outcomes are tracked **per request**, not only through cursors. Every wait has a deadline. |
| **Retry schedule** | attempt count, next-attempt time, backoff state (exponential with jitter), horizon | Retries are bounded. |
| **Poison-message quarantine entry** | message ref, failed handling attempt count (≥ N), quarantine time | Applies after N failed handling attempts. |
| **Dead-letter queue (DLQ) entry** | message/request ref, reason, dead-letter time, effect class | Redrive is "safe": re-checks effective authority, budgets, burn state, consent, and effect class. E3 work is never redriven automatically. |

### 2.2 Operation registry entry, effect-class fields (§10.2, §6.4)

Each registry entry (core or namespaced extension, §6.4) declares, in addition to arguments schema, required rights, `op_class`, approval requirement and ceremony requirement:

- `effect_class`: one of `E1`, `E2`, `E3`. **An undeclared external operation is treated as E3 `at-most-once`.**
- For E3: `stance`: exactly one of `at-most-once` (default) or `at-least-once`. `at-least-once` is allowed only if the entry declares the operation `duplicate-tolerant`. There is no third stance.
- `duplicate-tolerant`: boolean declaration on the entry.
- For E2: the external system's idempotency-key / fencing-token **retention window** (recorded in the registration), an outcome lookup facility (by key), and whether the external system checks fencing tokens.
- For durable workflows (§6.6): steps with E2 or E3 effects declare a **compensation step**.
- A secret use takes the effect class of the operation it serves.

### 2.3 Effect classes (§10.2)

| Class | Definition (all conditions) | Exactly-once label |
|---|---|---|
| **E1** transactional internal | Effect inside Ratatoskr's own storage (claims, state transitions, ledger reservations, role and grant changes, message acceptance) AND commits in a single transaction together with its **deduplication key** AND its **fencing check**, under §19. On a replicated store, an acknowledged commit must also survive failover. Lacking dedup OR fencing ⇒ not E1. Living in Ratatoskr storage is necessary but not sufficient. | **enforced** |
| **E1 (authority event)** | Revocations, burns, role downgrades, controller-set changes, link revocations, bridge detachments, and the other authority-journal entries (§19). Commit point = durable in the **independent authority journal**; primary store applies from it. | enforced |
| **E2** external, durable idempotency + lookup | External system durably accepts an idempotency key or fencing token, **retains it for a stated window**, and supports outcome lookup by that key. Retention window must exceed the longest retry **and** redrive horizon, within §3.9's bound; registration records it. Shorter retention ⇒ E3. | **enforced-conditional** (holds only if the external system honors its idempotency contract within its key-retention window) |
| **E3** external, reconciliation | No durable idempotency, or no outcome lookup. Never claims exactly-once. Stance `at-most-once` (default) or `at-least-once` (opt-in, `duplicate-tolerant` only). | never exactly-once |

### 2.4 Effect identity (§10.3)

| Item | Definition | Invariants |
|---|---|---|
| `effect_key` | Random 256-bit value carried in the request's **sealed body** (§6.3) for any request with an E2 or E3 operation. | Readable by every member able to read the request, and nobody else (the broker cannot read it). |
| `effect_id` | `H("ratatoskr.effect" ‖ space ‖ request_id ‖ step_id)` | Names the **logical effect**. Independent of device, claim generation, and attempt. |
| `ext_key` (external idempotency key) | `HMAC(effect_key, "ratatoskr.ext" ‖ effect_id ‖ attempt_epoch)` | Every executor (original, replacement, restored endpoint) derives the same `ext_key` for the same logical effect and epoch. Pseudorandom to the external system; reveals nothing about request structure. |
| `attempt_epoch` | Integer starting at 0 | Increases **only** when a reconciler records `confirmed-not-done` and the operation is deliberately run again. |

### 2.5 Attempt record (§10.3) — a signed record, signed by the executing device

Broker-visible fields:
- `attempt_id`
- `effect_id`
- `request_id`
- `claim_generation`
- `effect_class`
- executor device
- time
- coarse status: one of `started`, `done`, `failed-definite`, `unknown`
- `disclosure_ref` (§7.10) — present only where the operation is a disclosure; it is the disclosure-ledger intent's ledger ID, and the intent carries the `attempt_id` (mutually authenticated, one journal append, §7.10/§19)
- `args_commitment` — 32 bytes: `HMAC(effect_key, "ratatoskr.args" ‖ canonical(op, args, target, effect_id))`
- outcome sequence reference — reference to the sealed outcome control message (not the outcome itself)
- device signature

Invariants:
- The broker uses the visible fields for fencing, ordering, replication; it needs no argument.
- A bare digest of arguments is **never** stored. The commitment is a PRF output, not a hash.
- When a secret is used, the arguments contain the handle ID and the operation, never the value.
- `canonical` is the wire protocol's deterministic encoding (§6.9 usage).

**Sealed outcome details:** response, error body, external reference — sent as **sealed control messages in the space, sequenced like any message**. The record carries only their sequence reference.

**Additional copies (non-authoritative):**
- **Local attempt log** kept by the executor.
- Sealed **`attempt` control message** in the executor's sender chain, so a gap is detectable by other members once a later message arrives (§7.7).
- Neither replaces the independent journal; they are what an executor consults, and what members use to detect regression, when the journal is in doubt.

### 2.6 Execution-evidence journal (§10.3, §19)

Lives in the **independent store** (never the primary DB or its backups: a separately operated PostgreSQL cluster with synchronous quorum commit, or an append-only object store with retention locking and conditional writes). Hash-chained; heads checkpointed with witnesses; mirrored to peers when federated. Contains:
- every attempt record with its `effect_id`, claim generation, executor, `args_commitment`;
- every recorded outcome status, and references to sealed outcome details;
- every disclosure intent and its state (§7.10);
- every approval consumption (§6.9).

Each entry: position (`applied_through + 1`), sequencer generation, previous entry hash, deduplication key. Append is a compare-and-set on `(scope, position)` with a generation check. The append is the commit point; the primary's copy is derived. The attempt record and the ledger intent of a disclosure are **one append**. Appends to the execution-evidence journal for a given request are a serial commit point (§15.1).

### 2.7 Reconciliation

- **Reconciler**: a named role or a human.
- Resolution records: `confirmed-done`, `confirmed-not-done`, `abandoned`.
- `confirmed-not-done` permits a deliberate re-run under `attempt_epoch + 1` (egress: "one deliberate re-attempt under a new `attempt_epoch`", §17.3).

### 2.8 Duplicate accounting

For E3 `at-least-once`: duplicates are **counted and reported**. For E2 against a non-conforming external system (§21.3), any duplicate must be reported, not hidden.

### 2.9 Claim (§10.4, §14.2, §6.6)

- A lease with a fencing generation (`claim_generation`). Exactly one claim generation is valid at a time. That does not mean only one worker physically executes; a stale holder may run until it observes the fence.
- Stale holder's E1 writes rejected; stale holder's attempt-journal writes rejected.

### 2.10 Ordering (§10.5)

- Per-space total order set by the space's sequencer. Register resolution (§6.13), including sequenced secret budgets (§7.11), depends on it.
- Cross-space references record dependencies but do not enforce them. `wait-for` declaration (§6.6): dependency reference + deadline.

### 2.11 Mediated external boundaries table (§10.6) — 13 rows

| # | Boundary | Initiating authority | Effect identity | Class and journal | If the outcome is ambiguous |
|---|---|---|---|---|---|
| 1 | Create a short URL (§13.7) | The link creator's capability | Slug derived from `effect_id`, so a retry asks for the same slug | E2 where the shortener supports a deterministic slug and lookup; otherwise E3. Journaled. | E2: look up by slug. E3: `outcome-unknown`; the link stays valid without the short name. |
| 2 | Delete a short URL | The link revoker or the creator | `effect_id` of the revocation | E2 (deleting is idempotent and checkable by lookup), best-effort cleanup | Revocation at the broker is authoritative regardless |
| 3 | Egress webhook delivery (§17.3) | The registration's capability, per delivery | `effect_id` per `(registration, message, sink generation)` | E3 `at-most-once` by default. E2 when the sink honors the event ID and offers outcome lookup. | Per the state machine in §17.3 |
| 4 | Ping webhook | The registration's capability | Event ID per ping | E3 `duplicate-tolerant` | Retried within the horizon |
| 5 | Bridge post to a platform (§17.6) | The bridge attachment's capability, per post | `effect_id` per `(attachment, message, platform generation)` | E3. `duplicate-tolerant` by default for chat platforms; `at-most-once` for email and phone | Per the declared stance |
| 6 | Notify notice to a platform (§17.6) | The recipient's own notify registration | `effect_id` per `(registration, digest or notice)` | E3 `duplicate-tolerant`; ledger intent written first | Retried within the horizon; a duplicate notice is a nuisance, and it is counted |
| 7 | Bridge deletion request after a burn | The burn's authorization | `effect_id` of the burn per attachment | E3 `duplicate-tolerant`, advisory | Retried within the horizon; the burn stands regardless |
| 8 | Secret use (§7.11) | The effective authority of the operation it serves | That operation's `effect_id` | That operation's class; the handle ID and operation are in the arguments, never the value | As that operation's class says |
| 9 | Secret creation by `exchange` (§7.11) | The creator's `secret:create` right | `effect_id` of the creation request | E3 `at-most-once` unless the issuer offers idempotent issuance | `outcome-unknown`; the reconciler checks the issuer and revokes any orphaned credential |
| 10 | Gateway read for a delegate (§17.4) | The delegate's effective authority, not the gateway's | Not an external state change. A read is repeatable and idempotent. | A disclosure, recorded in the ledger before the response is sent. Not E2 or E3. | Not applicable. The ledger records a possible exposure if the gateway crashed after sending. |
| 11 | Gateway write on behalf of a delegate | The delegate's token, carried in the message as `on_behalf_of` | `effect_id` of the request the delegate created | As the operation's registry entry says | As the operation's class says |
| 12 | Ingest sealing (§17.3, §17.6) | The ingest member's `external` send right | `H(source, provider event ID)` | E1 (deduplicated acceptance) | Not applicable |
| 13 | Bundle import effects (§5.1) | The importing endpoint's authority, which must be fresh | Per operation | Only operations that can be journaled | Stale authority performs no E2 or E3 effect |

The general rules of §10.2 to §10.4 apply to every row. These are adapters that cross the boundary of Ratatoskr where no ordinary claimed request exists; each row states its initiating authority, effect identity, journal behavior, and reconciliation outcome.

### 2.12 Wake fields (§11.1, §11.2, §6.3)

| Field | Location | Values / content | Invariants |
|---|---|---|---|
| `wake_requested` | Sender's **signed header** | `none`, `normal`, `urgent`, `interrupt` | Written only by the sender. |
| `wake_targets` | Sender's signed header | Principals to wake; a subset of `audience` | Empty when `wake_requested` is `none`. |
| `wake_granted` | **Broker-signed delivery annotation** (separate from header; annotations also carry sequence number, sequencer generation, delivery time) | Wake level | Never higher than requested. Broker never writes into the sender's header; the sender never writes the annotation. |
| Sender receipt wake fields | Receipt to sender | granted level + reason, e.g. `delivered, wake-downgraded: rate-limit`, `delivered, wake-denied: no-right`; recipient-policy reductions reported as `recipient-policy` | Nothing is downgraded silently (P8). |

Wake level ordering used for "never higher" and "minimum": `none` < `normal` < `urgent` < `interrupt` — **[impl note]** the PRD treats `interrupt` both as the top of the min-computation and as a separate transition requiring its own right; implement as an ordered enum for the min, plus a separate right check for `interrupt`.

### 2.13 Wake rights, budgets and hygiene state (§11.3, §11.5)

- Role rights `wake:*` (§12.2) determine whom a sender may wake, at what level, how often. `wake:multicast` is required to wake every member of a role. `interrupt` "needs its own right" (the interrupt right).
- **Wake budget** per sender and per recipient, under hierarchical rate limits.
- **Wake window** per agent: N messages arriving within it produce one wake carrying a briefing (coalescing).
- **Quiet hours, priority lanes, quorum wakes** (§6.6; quorum wake = k-of-n over receipts and claims, outcomes `fired`, `expired-unmet`).
- **Wake-cycle detector** state; authenticated ancestry and `hop_count` (§6.4); reply-depth (§6.7).
- **Consent manifest wake ceiling** (§12.9): highest wake level per sender class or principal; optional broker-enforced **consent filter** (attenuated Biscuit) including a wake ceiling per sender class.

### 2.14 Inbox, flags, file drop (§11.6, §11.9)

- **Inbox entry**: written only through the broker, only by signed messages.
- **Flags** (`mentioned`, `replied-to`): local endpoint state computed from the sealed body; deleted by compliant endpoints when the message they point at burns.
- **File-drop directory**: writable only by the sidecar's OS user; holds sidecar-verified messages; secret envelopes rendered as handles.

### 2.15 Agent activation (§11.7)

- **Dormant-capable**: static declaration on the agent's card (§13.1); appears in the sealed in-space projection, not in the plaintext directory (directory carries only wake tier class).
- **Dormant/active at a moment**: runtime state that Ratatoskr does **not publish**.
- Design property: hundreds of registered agents cost almost nothing while they are idle (agents are dormant by default).
- **Activation adapter** (tier D, §17.1): sidecar that launches a headless run (`claude -p`, `codex exec`, any CLI or API agent) with a briefing.
- **Briefing** contents (7 items): unread messages; active notices; open requests; current values of the registers the agent follows (§6.13); handles of secrets available to it with their use classes, never values (§7.11); inherited constraints; flags `mentioned` and `replied-to` (§11.9).

### 2.16 Built-in patterns (§11.8)

- **`defect-report` kind**: structured report routed to the **owner role**, containing: target; steps to reproduce; observed versus expected behavior; severity.
- **Error-watcher template** (an extension): fingerprints errors; dispatches defect reports; escalates through the owner's role when the same fingerprint keeps recurring.

### 2.17 Notification levels (§11.9)

| Level | Caused by | Broker involved | Cost to the recipient |
|---|---|---|---|
| **Delivered** | Any message | Yes, for routing | An inbox entry |
| **Flag** | `replied-to` and `mentioned`, which the recipient's endpoint computes from the sealed body (§6.7, §6.8) | No | A flag in the inbox and in the next briefing. No wake budget is spent. |
| **Wake** (`normal`, `urgent`, `interrupt`) | `wake_requested` with the recipient in `wake_targets`, reduced as §11.2 describes | Yes | A push ping or a dispatch, and wake budget |

Only the Wake level can start a model run.

---

## 3. Typed operations

Notation: **In** = inputs, **Pre** = preconditions, **Rights** = required rights, **Out** = typed outcomes (exact strings).

### 3.1 `send` acceptance (broker) — §10.1, §19

- **In:** signed header (incl. `idempotency_key`, `wake_requested`, `wake_targets`, `request_id`, `parent_request`, `hop_count`), MLS ciphertext.
- **Pre:** sequencer holds the current lease for the space (generation + holder match under row lock / SQLite write txn).
- **Rights:** `send` (and wake rights, see 3.14).
- **Effect:** acceptance + all validated file uses (§7.9) + dedup + scheduling in one storage transaction under fencing; acknowledgement waits for durability on synchronous standbys.
- **Out:** `accepted-by-broker` receipt with sequence number and `wake_granted`; deduplicated earlier result on duplicate `idempotency_key`; `fenced` (stale generation/holder); `overloaded` (with retry-after); other §6.5 outcomes (`policy-denied`, `budget-denied`, `bound-violated`, `wake-denied`, `wake-downgraded`, …).

### 3.2 Retry delivery / handling

- Bounded retries with exponential backoff + jitter.
- **Out:** success; after N failed handling attempts → poison quarantine; on exhaustion → dead-letter; at deadline → `timed-out` (distinct from `failed`; per §6.5 `timed-out (state unknown)`).

### 3.3 Poison-message quarantine

- **Pre:** N failed handling attempts.
- **Effect:** message quarantined (not retried further).

### 3.4 Dead-letter

- **Effect:** move to DLQ; record visible (for ping webhooks: "a record the registrant can see", §17.3).

### 3.5 Redrive (from DLQ)

- **In:** DLQ entry.
- **Pre / re-checks (all at redrive time):** effective authority; budgets; burn state; consent; effect class.
- **Rule:** E3 work is never redriven automatically (manual only). A burned message is never redriven (§17.3). Redrive of dead-lettered egress re-checks everything `authorized` checks (§17.3).
- **Out:** requeued; or denial with the failing check's typed outcome (`policy-denied`, `budget-denied`, `burned-before-delivery`, `declined-by-recipient-policy`, …).

### 3.6 Classify operation (registry / `rtk explain`)

- **In:** registry entry.
- **Out:** `E1` | `E2` | `E3 at-most-once` | `E3 at-least-once`; undeclared external ⇒ `E3 at-most-once`; E2 with retention ≤ horizon ⇒ E3; internal without dedup or fencing ⇒ not E1; E1 on async-only replication ⇒ E1 cannot be claimed (label "acknowledged writes may be lost on failover", §19). `rtk explain` shows the chosen stance (lose work vs duplicate).

### 3.7 Journal attempt (executor → broker → independent journal) — §10.3 steps 1–3

- **In:** signed attempt record {`attempt_id`, `effect_id`, `request_id`, `claim_generation`, `effect_class`, executor device, time, status=`started`, `args_commitment`, optional `disclosure_ref`}.
- **Pre:** executor holds the current claim generation; executor's authority high-water marks fresh (§5.1); broker not fail-closed (§19); broker not reported `broker-record-regressed` by this endpoint.
- **Broker:** fence check on `claim_generation` and `attempt_id` only (never reads commitment); conditional append at next journal position under current generation; ack only after durable (quorum).
- **Out:** `Acknowledge` (commit point reached); `fenced` / Denied (stale claim generation — "a stale holder never gets the acknowledgment it needs"); `journal-unavailable` (independent store unreachable, or conditional append fails); deduplicated earlier result (retry with same dedup key whose append landed).
- **Rule:** no E2/E3 call without the acknowledgment. Ordinary E1 effects unaffected by `journal-unavailable`.

### 3.8 Execute external call — §10.3 step 4

- **Pre:** acknowledgment from 3.7.
- **In:** op, args, target, `ext_key` (E2: passed as idempotency key; fencing token passed to every system that checks it).
- **Out (executor-local):** outcome response; definite failure before the call left the executor (not ambiguous; retried); ambiguous (timeout, crash, ambiguous response) ⇒ E2: lookup; E3 `at-most-once`: `outcome-unknown`; E3 `at-least-once`: automatic retry with duplicate counting.

### 3.9 Record outcome — §10.3 step 5

- **In:** coarse status (`done` | `failed-definite` | `unknown`) in the record; sealed outcome details as a sealed control message sequenced in the space; record carries its sequence reference.
- **Effect:** appended to the execution-evidence journal the same way (journal-first).
- **Out:** ack | `journal-unavailable` | `fenced`.

### 3.10 E2 outcome lookup

- **In:** `ext_key` (or slug for short URLs, event ID for webhook E2).
- **Use:** after crash/ambiguity, by original or replacement executor, and for evidence-gap E2 requests after restore.
- **Out:** outcome known (done / not done → retry with same key until known).

### 3.11 Reconcile (`outcome-unknown` resolution)

- **In:** request/effect ref; resolution ∈ {`confirmed-done`, `confirmed-not-done`, `abandoned`}.
- **Rights:** named reconciler (a role or a human); for egress, the registrant or a named reconciler (§17.3).
- **Effects:** `confirmed-done` → step done, dependents unblock; `confirmed-not-done` → allows a deliberate re-run under `attempt_epoch + 1` (new `ext_key`); disclosure ledger entry → `not-occurred`; `abandoned` → step terminal (abandoned). For secret creation by `exchange`: reconciler checks the issuer and revokes any orphaned credential.

### 3.12 Replacement executor takeover — §10.4

- **In:** replacement claim (new `claim_generation`); A's attempt record(s) from the execution-evidence journal; the request (B holds `effect_key`).
- **Steps:** recompute `args_commitment`, compare with record; verify record signature (device).
- **Out:** match + E2 ⇒ lookup by same `ext_key`, continue; match + E3 `at-most-once` ⇒ `outcome-unknown` (B does not execute until reconciled); match + E3 `at-least-once` ⇒ B retries, possible duplicate reported; mismatch ⇒ `outcome-unknown` and raise `contradicted`; restored-broker case ⇒ journal-as-restored or `evidence-gap` ⇒ no E3 execution whose evidence is unavailable.

### 3.13 Broker restore evidence replay — §10.3, §19

- **Steps:** replay the execution-evidence journal (and authority journal) before serving any claim.
- **Out:** complete ⇒ serve; cannot show complete ⇒ every E2/E3 request that could have been claimed or attempted since the last witnessed journal head marked `outcome-unknown: evidence-gap`; no executor re-executes; E2 resolved by lookup by `ext_key`; E3 to reconciler; restore report lists them; new E2/E3 attempts refused until journals reconciled; authority journal incomplete ⇒ fail-closed.

### 3.14 Wake grant computation (broker) — §11.2, §11.3

- **In:** header `wake_requested`, `wake_targets`; sender's role rights; wake budgets; quiet hours; coalescing state; any broker-enforced consent filter (§12.9).
- **Out:** broker-signed `wake_granted` (≤ requested) in the delivery annotation; sender receipt with granted level and reason: `delivered, wake-downgraded: rate-limit`, `delivered, wake-denied: no-right`, `recipient-policy` (wording: `wake-denied: recipient-policy`, §12.9), `wake-denied`, `wake-downgraded`.

### 3.15 Endpoint dispatch decision — §11.2, §6.4 step 6

- **In:** validated message; requested; granted; recipient consent manifest + local policy; level authorized by sender's role proof (verified by endpoint).
- **Pre:** validation pipeline (§6.4 steps 1–5) passed first.
- **Out (min level):** `none` ⇒ inbox entry and flags only, no model run; `normal`/`urgent` ⇒ brief or launch the agent after validation and the dispatch gates; `interrupt` ⇒ start two-phase cooperative interrupt only if sender holds the interrupt right and consent allows it. Dispatch-gate failure ⇒ held as inbox entry or discarded as `burned-before-delivery`. Receipts: `validated`, `dispatch-attempted`, `injected-into-context` (tier C: `written-to-pty`).

### 3.16 Two-phase cooperative interrupt — §14.6

- **Rights:** the interrupt right (separate from urgent wake).
- **Steps:** 1. notification sent; 2. deadline follows. By the deadline the agent reaches a safe point or reports that it couldn't.

### 3.17 Lazy activation — §11.7

- **Pre:** validated wake reaches a dormant agent.
- **Effect:** activation adapter (tier D) launches a fresh run with the briefing (7 items).
- **Out:** run launched; `overloaded` when activation concurrency cap exceeded (W4, §15.3).

### 3.18 Coalesce wakes — §11.5

- N messages within the agent's wake window ⇒ one wake with a briefing.

### 3.19 Role-addressed wake (anycast / multicast) — §11.5

- Default: message addressed to a role wakes a single claimant (anycast).
- `wake:multicast` required to wake every member of a role.

### 3.20 Loop protection / quarantine — §11.5

- Inputs: authenticated ancestry + `hop_count` (§6.4), wake-cycle detector, reply-depth limit (§6.7).
- Out: quarantine of only the loop participants; never the whole space. Bridge self-ingest suppressed.

### 3.21 File-drop write — §11.6

- Sidecar verifies signature; writes into sidecar-only-writable directory; secret envelopes → handle.

### 3.22 `wait-for` — §10.5, §6.6

- **In:** dependency reference, deadline.
- **Out:** satisfied; `dependency-missing` (not arrived by deadline, or reference to unknown message); `dependency-burned`.

### 3.23 `defect-report` send and error-watcher — §11.8

- `defect-report` routes to the owner role. Error-watcher fingerprints, dispatches, escalates via owner's role on recurrence.

### 3.24 Flag computation and deletion — §11.9

- Endpoint computes `mentioned`, `replied-to` from sealed body; no wake budget; deleted when target message burns.

### 3.25 Typed outcome catalogue for this range (exact strings)

`timed-out`, `timed-out (state unknown)`, `failed`, `outcome-unknown`, `outcome-unknown: evidence-gap`, `evidence-gap`, `confirmed-done`, `confirmed-not-done`, `abandoned`, `journal-unavailable`, `fenced`, `contradicted`, `started`, `done`, `failed-definite`, `unknown`, `wake-denied`, `wake-downgraded`, `delivered, wake-downgraded: rate-limit`, `delivered, wake-denied: no-right`, `recipient-policy`, `wake-denied: recipient-policy`, `burned-before-delivery`, `overloaded`, `dependency-missing`, `dependency-burned`, `declined-by-executor`, `no-willing-executor`, `broker-record-regressed`, `depth-unverified`, `bound-violated:⟨parameter⟩`, receipts `accepted-by-broker`, `delivered-to-endpoint`, `validated`, `dispatch-attempted`, `injected-into-context`, `written-to-pty`, `outcome-unknown` (receipt by executor or reconciler), ledger states `authorized`, `possible`, `acknowledged`, `rejected`, `not-occurred`, `endpoint-claimed`; quorum-wake outcomes `fired`, `expired-unmet`.

---

## 4. State machines

### 4.1 Message delivery (§10.1)

| From | Event | To |
|---|---|---|
| (submitted) | accepted + deduped + scheduled in one txn | Scheduled |
| (submitted) | duplicate `idempotency_key` | earlier result returned (no new acceptance) |
| Scheduled | handling succeeds | Delivered/handled |
| Scheduled | handling fails, attempts < bound | Retry pending (exponential backoff + jitter) |
| Retry pending | N failed handling attempts | Poison-quarantined |
| Retry pending | retries exhausted / horizon passed | Dead-lettered |
| Dead-lettered | manual redrive passes re-checks (authority, budgets, burn, consent, effect class) | Scheduled |
| Dead-lettered | E3 work | (no automatic redrive) |
| any waiting | deadline passes | `timed-out` (≠ `failed`) |

### 4.2 Effect attempt lifecycle (E2/E3) (§10.2–§10.4)

| From | Event | To |
|---|---|---|
| NoAttempt | executor submits attempt record; claim generation stale | NoAttempt (`fenced`/Denied; no call) |
| NoAttempt | independent journal unreachable or conditional append fails | NoAttempt (`journal-unavailable`; no call) |
| NoAttempt | durable append acknowledged | Journaled (`started`) — commit point |
| Journaled | failure provably before the call left the executor | NoAttempt/retry (not ambiguous; retried) |
| Journaled | call completes with result | Done (`done`) or FailedDefinite (`failed-definite`); outcome appended |
| Journaled | crash / timeout / ambiguous response — E2 | LookingUp → by `ext_key` → Done, or retry with same `ext_key` until known |
| Journaled | crash / timeout / ambiguous response — E3 `at-most-once` | OutcomeUnknown (`unknown`); no automatic retry |
| Journaled | crash / timeout / ambiguous response — E3 `at-least-once` | Retrying (automatic; duplicates counted and reported) |
| OutcomeUnknown | reconciler `confirmed-done` | Done |
| OutcomeUnknown | reconciler `confirmed-not-done` (+ deliberate re-run) | NoAttempt with `attempt_epoch + 1` |
| OutcomeUnknown | reconciler `abandoned` | Abandoned |
| any | broker restore with incomplete evidence journal | OutcomeUnknown: evidence-gap (no re-execution; E2 → lookup; E3 → reconciler) |
| Journaled (A stale) | replacement B: commitment mismatch | OutcomeUnknown + `contradicted` |
| Journaled (A stale) | partitioned A journaled *before* the fence and makes its call *after* it | OutcomeUnknown (the one remaining stale-holder case) |
| Journaled (A crashed) | replacement B: commitment matches, signature verifies, record has no outcome | E2 → LookingUp by the same `ext_key`; E3 `at-most-once` → OutcomeUnknown; E3 `at-least-once` → Retrying (duplicate reported) |

Coarse status values in the record: `started`, `done`, `failed-definite`, `unknown`.

### 4.3 Egress webhook delivery (§17.3 — referenced by §10.6 row 3)

States: `queued` → `authorized` → `journaled` → `started` → one of `acknowledged`, `rejected`, `outcome-unknown`, or `deferred`; plus terminal `abandoned`.
- Queued → Authorized: right, approval, author consent, burn feed, network policy all checked now.
- Queued → Deferred: burn feed or consent projection stale. Deferred → Queued: synchronized.
- Authorized → Journaled: attempt record + ledger intent durable in independent journal.
- Authorized → Rejected: policy refusal, burned, or registration lapsed.
- Journaled → Started: first request byte written.
- Journaled → Queued: failure before any byte left, retried inside the horizon.
- Started → Acknowledged: 2xx. Started → Rejected: definite 4xx refusal (400, 401, 403, 404, 410, 413, 422; not 408/425/429). Started → OutcomeUnknown: timeout, reset, 5xx, crash, ambiguous status (408/425/429 after bytes sent).
- OutcomeUnknown → Acknowledged (reconciler confirms done, or E2 lookup finds it); → Queued (confirmed not done, new attempt epoch; or duplicate-tolerant opt-in); → Abandoned (reconciler abandons).

### 4.4 Request lifecycle interaction (§6.5, §6.6)

- A durable-workflow step that ends `outcome-unknown` blocks dependent steps until reconciled.
- Cancellation (§14.4): requested → acknowledged → stopped → cleaned up; operator force-close records what was left undone, including any `outcome-unknown` effects.

### 4.5 Claim (§10.4, §14.2)

| From | Event | To |
|---|---|---|
| Unclaimed | claim granted (gen g) | Held(g) |
| Held(g) | lease lost / succession to g+1 | Stale(g) for old holder; Held(g+1) for new holder |
| Stale(g) | E1 write | rejected (`fenced`) |
| Stale(g) | attempt-journal write | rejected (`fenced`) |
| Stale(g) | E2 call with old fencing token | rejected by external systems that check fences |
| Held | claimant declines under own consent | Unclaimed (`declined-by-executor`); all decline ⇒ requester `no-willing-executor` |

### 4.6 Broker restore (evidence path) (§10.3, §19)

Load backup → apply both journals from `applied_through` → check (available, hash chain unbroken, head ≥ last witnessed head):
- yes → Serve (journal effects applied first);
- authority journal incomplete → Fail closed (no dispatch, admission, claims, authority events, links, webhooks, bridge posts, notices, E2/E3 attempts; cursor reads allowed) → operator reconciles → Serve;
- evidence journal incomplete → mark E2/E3 since last witnessed head `outcome-unknown: evidence-gap`, refuse new E2/E3 attempts → operator reconciles → resume; reconciler resolves each evidence-gap request.

### 4.7 Wake dispatch at the endpoint (§11.2)

| Min level | Action |
|---|---|
| `none` | Inbox entry and flags only; no model run |
| `normal` / `urgent` | Brief or launch the agent after validation and dispatch gates |
| `interrupt` | Two-phase cooperative interrupt, only if sender holds interrupt right and consent allows |

### 4.8 Two-phase cooperative interrupt (§14.6)

Notified → (deadline) → SafePointReached | ReportedCouldNot.

### 4.9 Agent activation (§11.7)

Dormant (default) → validated wake → ActivationAdapter launches fresh run with briefing → Running. (Runtime state is not published.)

### 4.10 Flag lifecycle (§11.9)

Absent → (endpoint computes `mentioned` / `replied-to`) → Set → (target message burns) → Deleted.

---

## 5. Defaults & bounds

| Parameter | Value | Bound / source |
|---|---|---|
| `effect_key` size | 256 bits, random | §10.3 |
| `args_commitment` size | 32 bytes (HMAC output) | §10.3 |
| `attempt_epoch` initial value | 0 | increases only on `confirmed-not-done` + deliberate re-run |
| Poison quarantine threshold | N failed handling attempts | **N not specified in PRD** — [impl note] make it a configurable operational default |
| Retry policy | bounded, exponential backoff with jitter | §10.1; C1 (§25) for webhooks: full-jitter exponential backoff starting at 5 s, doubling to a 1 h cap, over a 24 h horizon |
| Manual redrive window | 7 d after dead-lettering | C1; E2 registration needs the sink to keep event IDs longer than the horizon plus the redrive window |
| E2 retention window | must exceed the longest retry and redrive horizon | within the §3.9 dedup-retention bound; shorter ⇒ E3 |
| Dedup retention for effects, webhooks, ingest | default 30 days | security bound: at least the longest declared retry and redrive horizon plus the maximum tolerated clock skew, and at least 7 days (§3.9) |
| Ping webhook retry horizon | default 24 hours | §17.3 |
| Outbound webhook attempt deadline | one absolute 20 s from start; connect+TLS within 5 s (miss = pre-send failure, retried) | C1 |
| Capability token max lifetime for rights that start E2 or E3 effects | default 1 hour | bound: at most 1 hour (§3.9) |
| `burn-sync-max-staleness` | 15 minutes | at most 24 hours (§3.9) |
| `consent-freshness` | 1 hour | at most 24 hours (§3.9) |
| `max-auto-reply-depth` | 8 | §6.7, C1; unverified-depth chains: 4 automatic replies per sender per thread per 24 h |
| `acceptance-deadline` | 14 d | §6.5 |
| Availability field changes (incl. dormant-capable, quiet hours) | at most one change per hour | §13.1 |
| Wake window, wake budgets, quiet hours | per-agent / per-sender / per-recipient, hierarchical | **values not specified** — [impl note] configurable |
| W1 fleet target | 300 active + 5,000 dormant agents | Tier-A wake p99 < 1 s; broker acceptance p99 < 50 ms (§15.3) |
| W4 wake storm | 500 agents woken within one second | coalescing and wake budgets hold; activation under its concurrency cap; excess → `overloaded` |
| Wake levels | `none`, `normal`, `urgent`, `interrupt` | granted ≤ requested; dispatched = min of four |
| E1 durability | `synchronous_commit = on` + `synchronous_standby_names` quorum (PostgreSQL) | async-only ⇒ labeled, E1 not claimed (§19) |

A configuration outside a security bound makes the dependent guarantee **unavailable** and operations needing it fail with `bound-violated:⟨parameter⟩` (§3.9).

---

## 6. Invariants & MUST rules

### Delivery (§10.1)
1. Acceptance, file uses, deduplication, and scheduling MUST happen in one storage transaction, under the fencing construction of §19.
2. Retries MUST be bounded and MUST use exponential backoff with jitter.
3. Send idempotency keys MUST be scoped per sender device, per space, and per request.
4. Send idempotency keys MUST deduplicate sends and MUST NOT be used as the identity of an external effect.
5. Outcomes MUST be tracked per request, not only through cursors.
6. Poison-message quarantine MUST apply after N failed handling attempts.
7. Redriving a message MUST re-check effective authority, budgets, burn state, consent, and the effect class.
8. E3 work MUST NEVER be redriven automatically.
9. Every wait MUST have a deadline.
10. `timed-out` MUST be distinct from `failed`.

### Effect classes (§10.2)
11. Every operation in the registry MUST declare its effect class.
12. An undeclared external operation MUST be treated as E3 `at-most-once`.
13. Classification MUST depend on the stated properties, not on where the effect happens; living inside Ratatoskr storage is necessary but not sufficient for E1.
14. A secret use MUST take the effect class of the operation it serves.
15. An E1 effect MUST commit in a single transaction together with its deduplication key and its fencing check.
16. An internal effect that does not deduplicate, or is not fenced against a stale claim, MUST NOT be classified E1.
17. On a replicated store, E1 MUST require that an acknowledged commit survive failover; an async-only replication deployment cannot claim E1 and is labeled "acknowledged writes may be lost on failover".
18. Authority events MUST commit when durable in the independent authority journal, and the primary store MUST apply them from it.
19. For E2, Ratatoskr MUST retry until the outcome is known and MUST look the outcome up after a crash.
20. An E2 registration MUST record the external retention window, and that window MUST exceed the longest retry and redrive horizon within the §3.9 bound.
21. An external system whose retention window is shorter than the retry/redrive horizon MUST be classified E3.
22. E2's exactly-once MUST be labeled enforced-conditional (conditional on the external idempotency contract within its key-retention window).
23. Fencing tokens MUST be passed to every external system that checks them.
24. Ratatoskr MUST NEVER claim exactly-once for E3.
25. Each E3 operation MUST declare exactly one stance: `at-most-once` (default) or `at-least-once`; there is no third stance.
26. `at-least-once` MUST be permitted only for operations whose registry entry declares them `duplicate-tolerant`.
27. Under `at-most-once`, the attempt MUST be journaled before the call.
28. Under `at-most-once`, a crash, timeout, or ambiguous response that leaves an attempt with no recorded outcome MUST put the operation in `outcome-unknown`, and it MUST NOT be retried automatically.
29. A failure that provably happened before the call left the executor MUST NOT be treated as ambiguous, and MUST be retried.
30. `outcome-unknown` MUST be resolved only by a named reconciler (a role or a human) recording `confirmed-done`, `confirmed-not-done`, or `abandoned`.
31. Work MUST NEVER be lost silently. Stated limit: `at-most-once` **can lose work**, if the call never actually happened (an `outcome-unknown` resolved as `abandoned`, or never re-run); that loss is always surfaced, never silent.
32. Under `at-least-once`, retries MUST be automatic, and duplicates MUST be counted and reported.
33. The choice between losing work and duplicating effects MUST be explicit per operation and MUST be shown in `rtk explain`.

### Effect identity and attempt records (§10.3)
34. A request with an E2 or E3 operation MUST carry a random 256-bit `effect_key` in its sealed body, readable by every member able to read the request and nobody else.
35. `effect_id` MUST equal `H("ratatoskr.effect" ‖ space ‖ request_id ‖ step_id)` and MUST NOT depend on the device, claim generation, or attempt.
36. `ext_key` MUST equal `HMAC(effect_key, "ratatoskr.ext" ‖ effect_id ‖ attempt_epoch)`.
37. `attempt_epoch` MUST start at 0 and MUST increase only when a reconciler records `confirmed-not-done` and the operation is deliberately run again.
38. Every executor (including a replacement or restored endpoint) MUST derive the same `ext_key` for the same logical effect.
39. The attempt record MUST be signed by the executing device.
40. The broker-visible attempt-record fields MUST be exactly: `attempt_id`, `effect_id`, `request_id`, `claim_generation`, `effect_class`, executor device, time, coarse status (`started`, `done`, `failed-definite`, `unknown`), and `disclosure_ref` where the operation is a disclosure (plus the `args_commitment` and outcome sequence reference).
41. `args_commitment` MUST equal `HMAC(effect_key, "ratatoskr.args" ‖ canonical(op, args, target, effect_id))` and MUST be 32 bytes.
42. A bare digest of the arguments MUST NEVER be stored.
43. When a secret is used, the arguments MUST contain the handle ID and the operation, never the value.
44. Outcome details (response, error body, external reference) MUST be sealed control messages in the space, sequenced like any message; the record MUST carry only their sequence reference.
45. The broker's fencing check MUST use only `claim_generation` and `attempt_id` and MUST NEVER read the commitment.
46. A replacement executor MUST read the request (it holds `effect_key`), recompute `args_commitment` and compare it with the record; a mismatch means the broker substituted or altered the record, or the request changed, and the executor MUST treat the effect as `outcome-unknown` and raise `contradicted`. A match means the earlier attempt was for exactly this logical effect.
46a. Attempt records are signed by the executing device so the broker cannot forge an attempt; a replacement executor MUST verify the signature to establish who attempted what, and MUST NOT trust a record whose signature fails.
46b. Stated metadata limit: the broker still sees that attempts happened, their number and timing, and their classes (it already sees requests and claims). It MUST NOT see arguments, outcome details, or anything that lets it invert or enumerate `args_commitment` (every candidate would need the 256-bit `effect_key`).
46c. The record that an attempt happened MUST be held to the same restoration standard as a revocation (P13) and committed by the same journal-first rule (§19).
47. Before any E2 or E3 call, the executor MUST send the attempt record to the broker.
48. The broker MUST append the attempt record to the execution-evidence journal in the independent store and MUST acknowledge only after that append is durable there (a quorum, in a cluster); the append is the commit point.
49. The primary store's copy of execution evidence MUST be derived from the journal.
50. If the independent store cannot be reached, the broker MUST refuse the attempt with `journal-unavailable`; ordinary E1 effects MUST be unaffected. The broker's append is a conditional append at the next journal position under the current generation; if that conditional append fails, the executor receives `journal-unavailable` or `fenced` and no E2 or E3 call is made.
51. The executor MUST make no E2 or E3 call without an acknowledgment.
52. The executor MUST record the outcome, appended to the journal the same way.
53. The executor MUST keep a local attempt log and MUST emit the attempt as a sealed `attempt` control message in its sender chain; neither replaces the independent journal.
54. The attempt record and the ledger intent of a disclosure MUST be one journal append (§19, §7.10).
55. Restoring a broker MUST replay the execution-evidence journal before it serves any claim.
56. If the evidence journal cannot be shown complete, every E2 and E3 request that could have been claimed or attempted since the last witnessed journal head MUST be marked `outcome-unknown: evidence-gap`, and no executor MAY re-execute it.

### Claims and stale holders (§10.4)
57. A replacement executor MUST read the prior attempt record from the execution-evidence journal and verify its commitment against the request.
58. For E2, the replacement MUST look up the outcome by the same `ext_key` and continue.
59. For E3 `at-most-once`, the replacement MUST NOT execute the step until a reconciler resolves it.
60. For E3 `at-least-once`, the replacement retries and the possible duplicate MUST be reported.
61. A stale holder's E1 writes MUST be rejected by the lease and, on PostgreSQL, by the locked generation check in storage.
62. A stale holder's attempt-journal writes MUST be fenced, so a compliant stale holder never receives the acknowledgment and never makes a new E3 call after the fence.
63. An attempt journaled before the fence whose call is made after it MUST surface as `outcome-unknown`.
64. After a broker restore, a replacement MUST NOT execute an E3 step whose evidence is unavailable.

### Ordering (§10.5)
65. Ordering MUST be total per space, set by the space's sequencer. Register resolution (§6.13), including sequenced secret budgets, depends on this order.
66. Ratatoskr MUST NOT claim ordering across spaces; references record dependencies but do not enforce them; an endpoint that needs to wait declares `wait-for`.

### Mediated boundaries (§10.6)
67. Every mediated boundary in §10.6 MUST follow the general rules of §10.2–§10.4 and the row's class/journal/ambiguity behavior.
68. A short-URL slug MUST be derived from `effect_id`, so a retry asks for the same slug.
69. Short-URL deletion is best-effort; revocation at the broker MUST be authoritative regardless.
70. Egress webhook `effect_id` MUST be per `(registration, message, sink generation)`.
71. Bridge post `effect_id` MUST be per `(attachment, message, platform generation)`; default stance `duplicate-tolerant` for chat platforms, `at-most-once` for email and phone.
72. Notify notice `effect_id` MUST be per `(registration, digest or notice)`, and the ledger intent MUST be written first.
73. Bridge deletion after burn is advisory; the burn MUST stand regardless.
74. Secret creation by `exchange` is E3 `at-most-once` unless the issuer offers idempotent issuance; on `outcome-unknown` the reconciler checks the issuer and revokes any orphaned credential.
75. A gateway read for a delegate MUST be recorded in the disclosure ledger before the response is sent, and is not E2 or E3.
76. A gateway write MUST carry the delegate's token as `on_behalf_of` and use the `effect_id` of the request the delegate created.
77. Ingest sealing MUST be E1 (deduplicated acceptance) keyed by `H(source, provider event ID)`.
78. Bundle import MUST allow only operations that can be journaled, and stale authority MUST perform no E2 or E3 effect.
79. A gateway or bridge MUST NEVER raise a delegate's authority: operations it performs for a delegate carry the delegate's capability and attribution and MUST be validated against the delegate's effective authority, not the gateway's/bridge's. A gateway signs messages as itself, because it is the member, but the delegate's prose MUST NEVER become a more privileged operation under the gateway's own authority (§17.4). The same holds for a bridge acting for a bridged human (§17.6).

### Wake (§11)
80. The sender MUST set `wake_requested` in the signed header to one of `none`, `normal`, `urgent`, `interrupt`, and name the principals in `wake_targets`.
81. `interrupt` MUST start a two-phase cooperative interrupt (§14.6), a separate transition from an urgent wake, and MUST require its own right.
82. The broker MUST attach a broker-signed `wake_granted` to the delivery annotation.
83. The granted level MUST never be higher than the requested level.
84. The broker MUST compute the granted level from the sender's role rights, wake budgets, quiet hours, coalescing, and any recipient-chosen broker-enforced consent rule.
85. The sender's receipt MUST carry the granted level and the reason.
86. A reduction from the recipient's own policy MUST be reported as `recipient-policy` and MUST NEVER say which rule applied (unless the rule has `reveal: true`, §12.9).
87. Nothing MAY be downgraded silently (P8).
88. The endpoint MUST dispatch at the minimum of: requested level; granted level; recipient's consent manifest and local policy; level the sender's role proof authorizes as verified by the endpoint.
89. The endpoint MUST validate the message before computing/applying the wake minimum.
90. The sender's roles determine whom it may wake, at what level, and how often. The broker MUST enforce wake rights from the header; the endpoint MUST enforce them from the role proof.
91. Role changes MUST be sequenced in the same per-space order as messages, and a tightening MUST apply to every dispatch sequenced after it.
92. Consent can lower a role's wake ceiling for specific senders and MUST NEVER raise it.
93. Endpoints MUST deduplicate by message ID (so broker replays achieve nothing).
94. Endpoints MUST rate-limit content-free push pings locally.
95. Semantic dispatch (briefing injection or activation run) MUST NOT occur without a valid message signed by a sender who holds the wake right, as verified by the endpoint.
96. Activation adapters (tier D) MUST launch a run only after validation.
96a. Hostile-broker wake capabilities (§11.4, stated, not prevented): a hostile broker **can** suppress a wake; delay one; coalesce wakes; downgrade a wake (visible to the sender whenever the receipt reaches it, invisible otherwise); replay old deliveries (achieves nothing, because endpoints deduplicate by message ID); generate network traffic and content-free push pings that wake device radios, sidecar processes, and fetch loops, costing battery and compute (endpoints rate-limit these locally); and send forged ping webhooks to registered sinks — a sink that acts on a ping alone is acting on a broker's say-so (§17.3). It **cannot** cause semantic dispatch (a briefing injected into an agent's context, or an activation run launched for it) without a valid message signed by a sender who holds the wake right, as verified by the endpoint. A forged ping therefore costs a sidecar wake-up and a fetch; it MUST NOT cost a model run.
97. N messages within an agent's wake window MUST produce one wake carrying a briefing.
98. Each sender and each recipient MUST have a wake budget, under hierarchical rate limits.
99. Waking every member of a role MUST require `wake:multicast`; by default a role-addressed message wakes a single claimant (anycast).
100. Loop protection MUST use authenticated ancestry and hop counts, a wake-cycle detector, and the reply-depth limit.
101. Loop quarantine MUST target only the loop participants, never the whole space.
102. A bridge MUST NEVER re-ingest a post it made itself, recognized by the platform event's origin and the bridge's own post IDs.
103. An agent's inbox MUST be writable only through the broker and only by signed messages.
104. For file-drop adapters, the sidecar (not the model) MUST verify signatures.
105. The sidecar MUST write verified messages into a directory only the sidecar's OS user can write to.
106. Secret envelopes MUST NEVER be written to a file drop; the file shows the handle.
107. Agents MUST be dormant by default; a validated wake to a dormant agent goes to its activation adapter, which launches a fresh run with the briefing (7 items, §2.15).
108. Briefings MUST include secret handles with use classes, NEVER values.
109. Dormant-capable MUST be a static card declaration; whether an agent is dormant at a moment MUST NOT be published.
110. `defect-report` MUST route to the owner role and contain target, steps to reproduce, observed versus expected, severity.
111. The error-watcher MUST escalate through the owner's role when the same fingerprint keeps recurring.
112. Only the Wake notification level MAY start a model run; Delivered and Flag MUST NOT.
113. Flags MUST be computed by the recipient endpoint from the sealed body, MUST spend no wake budget, and the broker MUST NOT be involved.
114. Compliant endpoints MUST delete flags when the message they point at burns.
115. Each notify notice MUST be ledgered before it is sent, according to the human's digest choice and opted-in event types.

---

## 7. Behavioral acceptance tests

Favoring whole-path tests across broker + endpoint(s) + independent journal + fake external systems, on both SQLite and PostgreSQL backends, under the deterministic simulation harness where noted.

### 7.1 Delivery

- **T-DLV-1 (atomic accept):** Given a sender submits a message with files, When the broker crashes at any point inside acceptance, Then either the message is accepted, its uses recorded, deduped and scheduled together, or none happened; no dedup key exists without a scheduled message.
- **T-DLV-2 (send dedup):** Given the same `(sender device, space, request)` idempotency key is submitted twice, Then exactly one message is sequenced and the second submission returns the earlier result. Lose the first reply and rotate the instruction key. Resolve prior acceptance before any reseal. Neither retry nor redrive adds a use or changes an end.
- **T-DLV-3 (send key ≠ effect id):** Given device D1 sends request R with an E2 operation and a replacement device D2 later executes it, When both derive keys, Then their send idempotency keys differ but `effect_id` and `ext_key` are identical.
- **T-DLV-4 (bounded retry):** Given a recipient whose handling always fails, Then retries follow exponential backoff with jitter, stop at the bound, the message is quarantined after N failed handling attempts, and it lands in the DLQ with a visible record.
- **T-DLV-5 (safe redrive denies):** Given a dead-lettered message whose sender's authority was revoked (or budget exhausted, or message burned, or consent withdrawn), When an operator redrives it, Then redrive is refused with the corresponding typed outcome and nothing is delivered.
- **T-DLV-6 (no auto redrive E3):** Given a dead-lettered E3 request, When the system runs any automatic redrive pass, Then the E3 request is not redriven.
- **T-DLV-7 (timeout distinct):** Given a request whose deadline passes with a silent broker/partition, Then its outcome is `timed-out (state unknown)`, never `failed`.
- **T-DLV-8 (per-request outcome):** Given 3 requests in one space with different outcomes, Then each request's typed outcome is queryable individually (not inferred from a cursor), and `rtk explain request` shows it.

### 7.2 Effect classes

- **T-EFF-1 (undeclared ⇒ E3 at-most-once):** Given an extension operation with an external effect and no declared class, Then `rtk explain` shows E3 `at-most-once`, and an ambiguous outcome produces `outcome-unknown` without retry.
- **T-EFF-2 (E2 retention too short ⇒ E3):** Given an external system registered as E2 with a retention window shorter than retry+redrive horizon, Then the operation is classified E3 and `rtk explain` says why.
- **T-EFF-3 (at-least-once requires duplicate-tolerant):** Given an operation not declared `duplicate-tolerant`, When a registration requests `at-least-once`, Then it is refused; the only stances accepted are `at-most-once` and `at-least-once`.
- **T-EFF-4 (async replica no E1):** Given a PostgreSQL deployment with only asynchronous standbys, Then the deployment is labeled "acknowledged writes may be lost on failover" and E1 is not claimed in `rtk explain bound`.
- **T-EFF-5 (pre-call failure retried):** Given an E3 `at-most-once` attempt that is journaled and then fails with DNS failure / connection refused / TLS handshake failure before any byte left, Then it is retried automatically and does not enter `outcome-unknown`.
- **T-EFF-6 (E3 ambiguous):** Given an E3 `at-most-once` call that times out after bytes were sent, Then the step is `outcome-unknown`, an `outcome-unknown` receipt is issued, no retry occurs, and dependent workflow steps stop until a reconciler records a resolution.
- **T-EFF-7 (reconcile not-done re-run):** Given an `outcome-unknown` E3 step, When the reconciler records `confirmed-not-done` and re-runs it, Then the new attempt uses `attempt_epoch = 1` and a new `ext_key`; the disclosure ledger entry (if any) becomes `not-occurred`.
- **T-EFF-8 (reconcile done / abandoned):** `confirmed-done` → dependents proceed; `abandoned` → step terminal, recorded, and `rtk explain` accounts for it.
- **T-EFF-9 (at-least-once duplicates reported):** Given an E3 `at-least-once` op whose response is lost, Then it is retried automatically and the duplicate count is incremented and reported.
- **T-EFF-10 (authority event commit point):** Given a revocation, When the broker crashes after the authority-journal append and before primary apply, Then after restart the revocation is in force before anything is served.

### 7.3 Attempt journal

- **T-JRN-1 (journal-first):** Given an E2/E3 step, Then the fake external system observes no call before the broker acknowledges the attempt record's durable append.
- **T-JRN-2 (journal-unavailable):** Given the independent store is unreachable, When an executor submits an attempt record, Then the broker returns `journal-unavailable`, the executor makes no E2/E3 call, and E1 operations (e.g. claims, message acceptance) still succeed.
- **T-JRN-3 (conditional append fails):** Given a deposed sequencer attempts a journal append at a taken position or stale generation, Then the append is refused and the executor receives `journal-unavailable` or `fenced`; no external call.
- **T-JRN-4 (broker learns no argument):** Given a broker with full journal access and an operation whose argument is a boolean, When the broker enumerates candidate arguments, Then it cannot match `args_commitment` (it lacks `effect_key`), and no bare argument digest exists in storage.
- **T-JRN-5 (substituted record):** Given a hostile broker that substitutes or alters an attempt record, When replacement executor B recomputes `args_commitment`, Then mismatch ⇒ `outcome-unknown` and `contradicted` raised; B does not execute.
- **T-JRN-6 (forged record):** Given a broker that fabricates an attempt record not signed by the claimed device, Then the replacement executor's signature check fails and the record is not trusted.
- **T-JRN-7 (outcome sealed):** Given an attempt completes, Then the broker-visible record shows only coarse status and a sequence ref, and the response body exists only as a sealed control message.
- **T-JRN-8 (secret use args):** Given an E2 secret use, Then the args committed contain the handle ID and operation, and the secret value appears in no journal record, log, ledger entry, or `explain` output.
- **T-JRN-9 (sender-chain gap):** Given an executor's sealed `attempt` control message is withheld by the broker, When a later message from that executor arrives, Then other members detect the sender-chain gap.
- **T-JRN-10 (disclosure atomicity):** Given an egress delivery, Then the attempt record and the ledger intent are a single append, mutually referencing (`disclosure_ref` ↔ `attempt_id`).

### 7.4 Claims, stale holders, canonical scenario (§10.4, §21.3)

- **T-CLM-1 (canonical crash matrix):** Given agents A and B with one E1, one E2 (sealed secret via bound-use HTTP adapter, `partitioned` budget), and one E3 effect, When A crashes at each boundary in turn — before the attempt is journaled; after the journal entry, before the external call; after the call, before its outcome is recorded; after the outcome, before the result is sent; after the result, before it is acknowledged — and the broker also crashes between a revocation's authority-journal append and its application, and B takes over the claim, Then: E1 exactly once; E2 exactly once against a conforming fake using the same `ext_key` from either executor; against a non-conforming fake any duplicate is reported; E3 `at-most-once` ends confirmed or `outcome-unknown` handed to the reconciler and is never retried silently; E3 `at-least-once` duplicates counted and reported; the revocation is in force after every crash and never applied without having committed; no message lost silently; `rtk explain` accounts for every outcome. Run on both storage backends and under combined fault classes.
- **T-CLM-2 (stale E1 rejected):** Given A loses its claim to B, When A attempts an E1 write, Then it is rejected (`fenced`) by the lease and, on PostgreSQL, by the locked generation check.
- **T-CLM-3 (stale journal write fenced):** Given A is stale, When A submits an attempt record, Then the broker denies it and A never receives the acknowledgment and makes no E3 call.
- **T-CLM-4 (stale E2 token):** Given A is stale and calls an E2 system that checks fencing tokens, Then the external system rejects A's old token.
- **T-CLM-5 (partitioned A window):** Given A journaled before the fence and makes the call after it, Then that attempt surfaces as `outcome-unknown` for B.
- **T-CLM-6 (E2 takeover):** Given A's E2 call took effect and the response was lost, When B takes over, Then B looks up by the same `ext_key`, finds the outcome, and does not re-execute.
- **T-CLM-7 (decline):** Given a role-addressed request where every eligible claimant declines under its consent, Then each decline is `declined-by-executor` and the requester receives `no-willing-executor`.

### 7.5 Restore boundary

- **T-RST-1 (journal intact):** Given a broker restored from a backup taken before an E3 attempt and before a revocation, after the attempt was acknowledged and the effect happened, with journals intact, Then the attempt is recovered from the journal, the E3 effect is never executed again, and the revocation is in force.
- **T-RST-2 (evidence journal lost):** Same setup but the execution-evidence journal lost, Then every E2/E3 request since the last witnessed head is `outcome-unknown: evidence-gap`, no executor re-executes, E2 resolved by lookup, E3 sent to reconciler, restore report lists them, and new E2/E3 attempts are refused until reconciled.
- **T-RST-3 (authority journal incomplete):** Given the authority journal is unavailable or has a hash-chain gap or is behind the last witnessed head, Then the broker starts fail-closed: no dispatch, admission, claims, links, webhooks, bridge posts, notices, E2/E3 attempts or authority events; cursor reads allowed.
- **T-RST-4 (broker-record-regressed):** Given an endpoint whose state is newer than the broker's record, Then it reports `broker-record-regressed` and takes no new E2/E3 work from that broker.
- **T-RST-5 (offline bundle):** Given an offline endpoint asked to start an E2 or E3 effect from a signed request in a bundle, Then it does not perform the effect (cannot journal), and stale authority performs no E2/E3.
- **T-RST-6 (replay before claims):** Given a broker restored from an older backup while the execution-evidence journal holds attempts newer than the backup, When an executor requests a claim during startup, Then no claim is served until the evidence journal has been replayed; a replacement executor then sees the journal as restored from the independent store (or `evidence-gap`) and does not execute an E3 step whose evidence is unavailable.

### 7.6 Ordering

- **T-ORD-1:** Given concurrent sends to one space from many senders, Then all members observe a single total order identical across members.
- **T-ORD-2 (wait-for):** Given a message referencing one in another space with `wait-for` and a deadline, When the dependency does not arrive in time, Then the outcome is `dependency-missing`; if it was burned, `dependency-burned`.

### 7.7 Mediated boundaries

- **T-MED-1 (short URL retry):** Given short-URL creation via a shortener supporting deterministic slugs, When the create call is ambiguous and retried, Then the same slug (derived from `effect_id`) is requested and looked up; with a non-deterministic shortener, ambiguity yields `outcome-unknown` and the link stays valid without the short name.
- **T-MED-2 (short URL delete):** Given a revoked link whose shortener delete fails, Then the link is still refused at the broker.
- **T-MED-3 (egress default):** Given an egress registration with defaults, Then deliveries follow the §17.3 state machine as E3 `at-most-once`; a 5xx after bytes sent ⇒ `outcome-unknown` with ledger `possible`.
- **T-MED-4 (ping duplicate-tolerant):** Given a ping sink that times out, Then pings are retried within the 24 h horizon with the same event ID, then dead-lettered with a visible record.
- **T-MED-5 (bridge stance):** Given a Slack mirror and an email bridge, Then an ambiguous Slack post is retried (duplicate counted), and an ambiguous email post becomes `outcome-unknown`.
- **T-MED-6 (notify):** Given a notify registration, Then each notice's ledger intent is written before sending; a duplicate notice after retry is counted.
- **T-MED-7 (burn deletion advisory):** Given a burn of a mirrored message where the platform deletion fails repeatedly, Then the burn stands, retries stay within the horizon, and the burn UI reports deletion requested, not guaranteed.
- **T-MED-8 (secret exchange orphan):** Given secret creation by `exchange` whose issuer response is lost, Then the request is `outcome-unknown`; the reconciler's path checks the issuer and revokes any orphaned credential.
- **T-MED-9 (gateway read):** Given a gateway serving a delegate read, When the gateway crashes after sending, Then the ledger shows a possible exposure recorded before the response.
- **T-MED-10 (gateway does not raise authority):** Given a delegate lacking a right the gateway holds, When the delegate's prose asks the gateway to perform that operation, Then validation against the delegate's effective authority denies it with a typed denial ([impl note] e.g. `policy-denied`; the PRD names no specific string), and the message carries `on_behalf_of` attribution.
- **T-MED-11 (bridge does not raise authority):** Same as T-MED-10 for a bridged human via a bridge.
- **T-MED-12 (ingest dedup):** Given the same provider event delivered twice, Then exactly one `external` message is sealed (dedup by `H(source, provider event ID)`).

### 7.8 Wake

- **T-WAK-1 (granted ≤ requested):** Given any sender rights/budgets, Then `wake_granted` never exceeds `wake_requested` and is broker-signed in the annotation, not in the header.
- **T-WAK-2 (no right):** Given a sender without the wake right requesting `urgent`, Then the receipt says `delivered, wake-denied: no-right`, the message is delivered, and no model run starts.
- **T-WAK-3 (rate limit):** Given a sender exceeding its wake budget, Then the receipt says `delivered, wake-downgraded: rate-limit`.
- **T-WAK-4 (recipient policy opaque):** Given a recipient consent rule capping the sender's wake, Then the sender's receipt says `recipient-policy` (`wake-denied: recipient-policy` when denied) and does not identify the rule (unless `reveal: true`).
- **T-WAK-5 (four-way min):** Given requested=`urgent`, granted=`urgent`, consent ceiling=`normal`, role proof authorizes `urgent`, Then the endpoint dispatches at `normal`. Repeat with a hostile broker that grants above the role proof: endpoint dispatches at role-proof level.
- **T-WAK-6 (min none):** Given the min is `none`, Then the endpoint records an inbox entry and flags only and launches no model run.
- **T-WAK-7 (interrupt right):** Given `wake_requested = interrupt` from a sender lacking the interrupt right (or consent disallows), Then no interrupt starts; with the right and consent, a two-phase interrupt starts: notification, deadline, and by the deadline the agent reaches a safe point or reports it could not.
- **T-WAK-8 (role tightening):** Given a role tightening sequenced at seq S, Then a wake in a message sequenced after S is evaluated under the tightened role at both broker and endpoint.
- **T-WAK-9 (consent never raises):** Given a consent rule with ceiling above the role's ceiling, Then dispatch is at the role ceiling.
- **T-WAK-10 (hostile broker replay):** Given a broker replays an old delivery, Then the endpoint dedups by message ID and nothing is dispatched twice.
- **T-WAK-11 (forged ping):** Given a hostile broker sends content-free pings / forged ping webhooks, Then the sidecar wakes and fetches, is rate-limited locally, and no model run is launched without a valid signed message from a sender holding the wake right.
- **T-WAK-12 (coalescing):** Given N messages arrive within an agent's wake window, Then exactly one wake occurs with a briefing covering all.
- **T-WAK-13 (wake storm W4):** Given 500 agents woken within one second, Then coalescing and budgets hold, activation stays under its concurrency cap, and excess work returns `overloaded`.
- **T-WAK-14 (anycast / multicast):** Given a message addressed to a role, Then exactly one claimant is woken; with `wake:multicast` all members are woken; a role mention without `wake:multicast` sets flags but wakes only one claimant.
- **T-WAK-15 (loop quarantine):** Given two agents in a wake cycle in a space with other active members, Then the wake-cycle detector quarantines only the two participants, and other members' traffic is unaffected.
- **T-WAK-16 (bridge self-ingest):** Given a bridge posts to a platform and the platform echoes the event back, Then the bridge does not re-ingest it.
- **T-WAK-17 (inbox write-protected):** Given a file is planted into a tier F file-drop directory by another OS user, Then the write fails when directory permissions hold; the sidecar writes only verified messages; a secret message in the drop shows the handle, never the value.
- **T-WAK-18 (lazy activation briefing):** Given a dormant tier D agent and a validated wake, Then the adapter launches a fresh run whose briefing contains unread messages, active notices, open requests, followed register values, secret handles with use classes (no values), inherited constraints, and `mentioned`/`replied-to` flags.
- **T-WAK-19 (dormancy unpublished):** Given an agent repeatedly starting and stopping, Then no card/directory field changes; only the static dormant-capable declaration exists.
- **T-WAK-20 (flags):** Given a reply and a mention, Then flags are set locally with no wake budget spent and no broker involvement; when the target burns, the flags are deleted.
- **T-WAK-21 (defect report):** Given the error-watcher sees the same fingerprint recur, Then it dispatches `defect-report` messages (target, steps, observed vs expected, severity) to the owner role and escalates through the owner's role.
- **T-WAK-22 (wake rights at endpoint):** Given a hostile broker that ignores wake rights and grants `urgent` to a sender without the right, Then the endpoint's role-proof check yields no semantic dispatch.
- **T-WAK-23 (hostile downgrade visibility):** Given a hostile broker that downgrades or denies a wake, When the receipt reaches the sender, Then the receipt carries the granted level and a typed reason (never a silent downgrade, P8); when the broker withholds the receipt, the downgrade is invisible to the sender (stated limit, §11.4) and the recipient endpoint still dispatches only at the four-way minimum.

---

## 8. Gated / unavailable in this build

| Item | Treatment / exact typed refusal |
|---|---|
| Exactly-once for E3 | Never claimed. |
| `at-least-once` for an operation not `duplicate-tolerant` | Refused; only `at-most-once` allowed. |
| Any third E3 stance | Does not exist. |
| E2 with retention window ≤ retry/redrive horizon | Classified E3. |
| E1 on async-only replication | Labeled "acknowledged writes may be lost on failover"; E1 cannot be claimed. |
| Dedup retention configured below the §3.9 bound | Dependent guarantee (E2 exactly-once, webhook/ingest dedup) unavailable; operations fail with `bound-violated:⟨parameter⟩`. |
| E2/E3 attempt with independent store unreachable | `journal-unavailable`. |
| Stale claim holder journaling or writing | `fenced` / denied. |
| E2/E3 after restore with incomplete evidence journal | `outcome-unknown: evidence-gap`; no re-execution; new E2/E3 attempts refused until reconciled. |
| Broker restore with incomplete authority journal | Fail-closed (no dispatch, admission, claims, links, webhooks, bridge posts, notices, E2/E3 attempts, authority events). |
| Endpoint finds broker record regressed | `broker-record-regressed`; no new E2/E3 work from that broker. |
| Stale authority / bundle import | No E2 or E3 effect. |
| Automatic redrive of E3 | Never. Burned messages never redriven. |
| Ordering across spaces | No guarantee. |
| "True interrupts" for arbitrary tool execution | Not claimed; interruption inside a tool is cooperative unless the tool supports cancellation (§14.6). |
| File-drop planted-file protection | Holds only if directory permissions hold — stated limit. |
| Tier E (skill/tool only) | No wake and no unattended delivery progress. |
| Tier C | Receipt is `written-to-pty`, never `injected-into-context`. |
| Hostile broker wake suppression/delay/coalescing/downgrade | Possible; downgrade visible to sender only if the receipt reaches it. |
| Hostile broker replay of old deliveries | Possible but achieves nothing (endpoint dedup by message ID). |
| Hostile broker network traffic and content-free push pings | Possible; costs battery and compute (device radios, sidecar processes, fetch loops); endpoints rate-limit locally; never a model run. |
| Hostile broker forged ping webhooks to registered sinks | Possible; a sink that acts on a ping alone is acting on a broker's say-so (§17.3). |
| E3 `at-most-once` work whose call never actually happened | Can be lost (stated limit); never lost silently. |
| Broker-visible attempt metadata | Stated leak: that attempts happened, their number, timing, and classes. |
| Wake semantics for bundles | Do not apply (unbounded latency, §5.1). |
| Publishing whether an agent is dormant | Not published. |

---

## 9. Dependencies & adopted components

- **Independent store** for the execution-evidence and authority journals: separately operated PostgreSQL cluster with synchronous quorum commit, **or** append-only object store with retention locking and conditional writes (§19).
- **SQLite** via `rusqlite` (WAL, one writer per DB, sharded by space) and **PostgreSQL** via `tokio-postgres` + pool (row-lock fencing construction, `synchronous_commit = on`, `synchronous_standby_names` quorum) (§19, §22.6).
- **openraft** (or maintained Raft) for cluster leases / sequencer generations (§22.6).
- **HMAC / hash**: RustCrypto (`hmac`, `sha2` or equivalent) for `effect_id`, `ext_key`, `args_commitment` (§22.6 "Primitives").
- **Ed25519** (dalek) for device-signed attempt records; broker-signed `wake_granted` annotations.
- **OpenMLS** for sealed bodies (`effect_key`), sealed outcome control messages, sealed `attempt` control messages.
- **biscuit-auth** for capability tokens and the broker-enforced consent filter (wake ceiling per sender class).
- **tokio** async runtime; **rayon** / blocking pool for CPU-bound crypto; bounded channels for backpressure (§15.1).
- **hyper** for webhook/bridge/shortener HTTP; **rustls** for TLS.
- **Standard Webhooks**, **CloudEvents 1.0** (ping envelope `type: ratatoskr.activity`), **RFC 9421** for webhook conventions (§17.3).
- **shlink** reference shortener adapter (external service, not a build dependency), interface `create(long_url, expiry, max_visits, tags)` / `delete(short_url)` (§13.7).
- Wire protocol **canonical** deterministic encoding (first-party, §22.5).
- Activation targets: `claude -p`, `codex exec`, any CLI or API agent (tier D).

---

## 10. Cross-references

| Section | Dependency |
|---|---|
| §3.2 | Labels enforced / enforced-conditional / advisory / unavailable for E1/E2/E3. |
| §3.9 | Dedup-retention bound for E2 and webhook/ingest dedup; capability-token ≤ 1 h for E2/E3 rights; `burn-sync-max-staleness`, `consent-freshness`; `bound-violated`. |
| §4.6 | `broker-record-regressed`; endpoint restore does not resume E2/E3. |
| §5.1 | Bundle import: stale authority performs no E2/E3; embedded broker journal restore. |
| §6.3 | Header fields `idempotency_key`, `wake_requested`, `wake_targets`, `effect_key`, `request_id`, `hop_count`; delivery annotations incl. `wake_granted`. |
| §6.4 | Registry entry declares effect class; validation pipeline and dispatch gates precede wake dispatch; ancestry / hop count. |
| §6.5 | Typed outcome list; `timed-out (state unknown)`; request lifecycle. |
| §6.6 | `wait-for`, quorum wakes, quiet hours/priority lanes context, anycast claims and `declined-by-executor`/`no-willing-executor`, durable workflow compensation and `outcome-unknown` blocking. |
| §6.7, §6.8 | Reply depth limit; `replied-to`, `mentioned` flags; role mentions and `wake:multicast`. |
| §6.9 | Approval consumption in evidence journal; egress at-least-once approval. |
| §6.13 | Register resolution depends on per-space total order; briefing includes followed registers. |
| §7.7 | Sender-chain gap detection for `attempt` control messages. |
| §7.10 | `disclosure_ref`; write-before-effect; ledger states (`possible`, `not-occurred`, …). |
| §7.11 | Secret use takes served op's class; handles not values; `exchange`. |
| §9.2 | Receipts incl. `outcome-unknown`, `written-to-pty`. |
| §12.1, §12.2 | Effective authority (redrive re-check); role tightening applies to subsequent dispatch; `wake:*` rights. |
| §12.9 | Consent manifest wake ceiling; broker-enforced consent filter; `recipient-policy` opacity and `reveal`. |
| §13.1 | Card: dormant-capable static, availability change rate. |
| §13.7 | Shortener adapter. |
| §14.2, §14.4, §14.6 | Claims; cancellation and force-close recording `outcome-unknown`; two-phase interrupt. |
| §15.1, §15.3, §15.4 | Serial commit points (journal append per request, claim grants); W1/W4 targets; wake computation and retry scheduling inside the deterministic domain. |
| §17.1 | Tiers A–G, tier D activation, tier F file drop. |
| §17.3 | Egress delivery state machine; ping webhook; pre-send failure definition; dead-letter visibility. |
| §17.4 | Gateway delegate reads/writes, `on_behalf_of`. |
| §17.6 | Bridge posts, notify notices, burn deletion requests, bridge loops. |
| §19 | Fencing construction; independent store; journal-first commit protocol; restore and evidence-gap. |
| §21.1 | `rtk explain` shows effect class/stance, attempt-journal entries incl. `evidence-gap`, requested vs granted wake and delivering tier. |
| §21.2, §21.3 | Rehearsal harness fault classes and the canonical acceptance scenario. |
| §25 C1 | Retry/backoff/horizon/redrive-window and webhook timing defaults. |

---

## 11. Implementation notes

- **[impl note] Crate placement.**
  - `rtk-core` (sans-I/O, deterministic): `effects` module — `EffectClass`, `E3Stance`, classification function over registry entries, attempt state machine (§4.2), reconciliation transitions, retry scheduler (backoff+jitter with injected RNG and clock), DLQ/redrive re-check orchestration as pure decision over injected stored state. `wake` module — `WakeLevel` ordered enum, broker grant computation (rights, budgets, quiet hours, coalescing, consent filter) returning `(granted, reason)`, endpoint four-way min, coalescing window, hierarchical token-bucket budgets, wake-cycle detector, loop quarantine selection. All time/randomness injected so the simulation harness replays bit-for-bit (§15.4).
  - `rtk-crypto` (or `rtk-proto`): `effect_id`, `ext_key`, `args_commitment` derivations with domain tags; use length-prefixed canonical framing for `‖` to avoid concatenation ambiguity; zeroize `effect_key`.
  - `rtk-journal`: `EvidenceJournal` and `AuthorityJournal` traits with conditional-append `(scope, position, generation, prev_hash, dedup_key)`; impls for PostgreSQL (unique key + generation check), object store (conditional put), and an in-memory/SQLite test double for the harness. Head checkpointing and completeness check (`hash chain unbroken && head ≥ last witnessed head`).
  - `rtk-storage`: SQLite and PostgreSQL backends implementing the §19 fencing construction; acceptance+dedup+schedule in one txn; DLQ and poison-quarantine tables; per-request outcome table.
  - `rtk-broker`: attempt-record intake endpoint (fence check on `claim_generation` + `attempt_id` only → journal append → ack), wake-grant annotation signing, receipts with reasons, restore procedure producing the evidence-gap restore report.
  - `rtkd` / endpoint runtime (`rtk-endpoint`): executor (local attempt log, sealed `attempt` control messages, journal-first call discipline, E2 lookup, replacement-executor verification, `contradicted`), dispatch pipeline (validation → wake min → gates → inject/brief/activate), activation adapter (tier D) with concurrency cap and `overloaded`, file-drop sidecar writer with OS-permission checks, flag store with burn deletion.
  - `rtk-adapters`: mediated boundaries (shortener, egress/ping webhooks, bridge posts, notify, burn deletion, secret exchange) each declaring their class/stance and `effect_id` derivation tuple per the §10.6 table.
  - `rtk` CLI: `rtk explain` rendering of effect class/stance, attempt journal entries, wake requested/granted; reconciler commands (`confirmed-done`, `confirmed-not-done`, `abandoned`) and manual redrive.
- **[impl note] `attempt_epoch` recovery.** The PRD does not list `attempt_epoch` among broker-visible attempt fields, yet every executor must derive the same `ext_key`. Derive it deterministically from the count of `confirmed-not-done` reconciler records for that `effect_id` in the evidence journal (or carry it in the sealed outcome/reconciler record); never from local state alone.
- **[impl note] `H`.** The PRD uses an abstract `H`; choose one profile hash (e.g. SHA-256) with the stated domain-separation strings, fixed by the wire-protocol spec, and make it part of the capability identifier.
- **[impl note] Pre-call failure detection.** "Provably before the call left the executor" must be a typed result from the HTTP/client layer (DNS failure, connect refused, TLS handshake failure, address-policy rejection, connect+TLS 5 s miss) distinct from post-first-byte failures; build this into the shared outbound client used by webhooks, bridges, shorteners, and bound-use adapters.
- **[impl note] Risk hotspots.**
  1. Crash windows between journal ack, external call, and outcome append — drive with the §21.3 crash matrix in the deterministic harness and with real process kills.
  2. Restore completeness and the "since the last witnessed journal head" set computation — must be conservative (over-mark rather than under-mark).
  3. Fencing on journal appends for stale holders (two processes with the same lease must serialize or be refused).
  4. Canonical encoding stability for `args_commitment` across SDK languages and versions; a change silently produces `contradicted`.
  5. Wake min computation spread across broker and endpoint; endpoint must not trust the broker's grant above the role proof.
  6. Coalescing and budgets under W4 storm with bounded activation concurrency; use bounded channels and return `overloaded` rather than queueing unboundedly.
  7. Loop detection precision (quarantine only participants).
- **[impl note] Concurrency.** Per §15.1, attempt-journal appends are serial per request and claim grants serial per space actor; verification of attempt-record signatures and HMAC recomputation run in the bounded compute pool; webhook/bridge/notify workers run in separate bounded pools with per-sink/per-platform limits so they never compete with sequencing.
- **[impl note] Unspecified values** (poison N, wake window length, wake budget sizes, quiet-hour semantics beyond §6.6) should be configurable operational defaults surfaced by `rtk explain`; they carry no §3.9 bound.
