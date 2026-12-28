# Spec 12: Delegation, budgets, safety controls (§14), scale and concurrency with the deterministic domain (§15), WASM extensions (§16)

Source: `context/PRD.md` lines 2931–3198. Cross-referenced definitions were resolved from §3.2, §3.4, §3.9, §4.10, §6.3–§6.6, §6.10, §7.11, §8.5, §8.8, §10.2–§10.6, §11.1–§11.7, §12.1–§12.9, §17.1, §17.3, §17.5, §19, §21.2–§21.5, §22.2, §22.6, §22.8, §23.2–§23.4, Appendix B. Anything marked **[impl note]** is a suggestion by the extractor, not a PRD requirement.

## 1. Scope

This range defines the agent-safety control plane and the runtime shape of the whole system. §14 covers capability delegation by Biscuit tokens, claims as fenced leases, cost-model budgets with a credential proxy and hierarchical ledgers sliced without global serialization, four-state cancellation with a force-close escape hatch, andon (pause dispatch and stop execution as two separate controls), two-phase cooperative interrupts, NOTAM-style notices (including pins), per-message taint lineage (derived-from set, trust floor, retention class), and monotone inherited constraints along delegation chains. §15 covers the concurrency model (parallel preparation, serial decision at nine named commit points), hot-space and slow-recipient handling (queue limits, catch-up mode, weighted fair queuing, shard isolation, `overloaded` backpressure, fan-out coalescing), eight measurable scale workloads W1–W8 on a reference hardware class, and the deterministic domain (what is replayed bit for bit from recorded inputs, what is only tested on the real runtime, and trace checking between them). §16 covers WASM extensions: broker-side (headers and metadata only) versus endpoint-side (plaintext, treated as a plugin system and a declared plaintext recipient), the malicious-module threat model and its countermeasures, eight metered resource axes, capability binding and lifecycle (`ext:install` grants no authority), generation-numbered hot swap with quiesce/revoke/migrate/rollback, process isolation for high-risk extensions, the `ExtensionHost` runtime interface (wasmi default, Wasmtime option), and the gate that must be met before a homemade interpreter may replace the reference runtime.

## 2. Entities & data

### 2.1 Capability token (delegation carrier; §14.1, defined in §4.10)

- Format: Biscuit token, adopted spec and reference implementation (`biscuit-auth`). Ratatoskr does not define its own encoding.
- Fields/properties: issuer, audience, expiry, binding to the holder's session key (holder-bound), revocation identifiers, attenuation blocks (offline attenuation).
- Rights carried (examples from §4.10): send, wake, claim, spend, inspect, use a secret, and so on. Link tickets, consent filters, secret use policies, and delegate credentials are also Biscuit tokens.
- Invariants: holder-bound, expiring, attenuable (attenuation can only narrow). Each right has a maximum lifetime within §3.9; a token whose lifetime exceeds the bound for its rights is refused at issuance and at every boundary.
- Evaluation: broker and endpoints use the same engine and the same policy language; stricter result governs where enforced at both; stale inputs fail closed with `policy-input-stale`.

### 2.2 Delegation chain and inherited constraints (§14.1, §14.9, §12.1, §12.5)

- `DelegationChain`: ordered list of attenuations from root authority to the current holder; `effective = … ∩ every delegation constraint along the chain ∩ …` (§12.1).
- `InheritedConstraints`: the accumulated set of constraints along the chain. Monotone: constraints are only ever added, never removed.
- Enforcement point: at the gate, according to the member's enforcement class (§12.6): X0 advisory with no bound; X1 on mediated paths only; X2 enforced-conditional on confinement.
- Inherited constraints are part of every lazy-activation briefing (§11.7).
- Delegate classes D1, D2, D3, GD (§12.5) carry delegated tokens; delegate tokens expire with the task; on delegate exit the parent revokes its tokens and closes IPC handles.

### 2.3 Claim (lease with fencing generation) (§14.2, §10.4, §6.6, §19)

- Fields: `request_id`, claimant (principal/device), `claim_generation` (fencing generation, monotone), lease expiry. Header carries `claimed_state_change`, `claim_generation` (§6.3).
- Invariant: exactly one claim generation is valid at a time for a request (§6.6 anycast). That does not mean only one worker is physically executing; a stale holder may still run until it observes the fence.
- Claims are E1 effects (§10.2), committed in one transaction with their deduplication key and fencing check; on PostgreSQL under the sequencer row lock with stored state re-read under the lock (§19).
- Claim and lease grants are a serial commit point (§15.1) and are inside the deterministic domain (§15.4).

### 2.4 Budget, ledger, slice, reservation (§14.3)

- `CredentialControl`: `controlled` (spend goes through the credential proxy) or `uncontrolled` (agent holds credentials; self-reported spend).
- `BudgetMode` per policy: `strict` or `advisory` (advisory for an unboundable op only "if the policy explicitly allows that"; uncontrolled credentials are always advisory with no bound).
- `Ledger` (one per node of the hierarchy): level ∈ {org, space, role, agent, request} nesting org → space → role → agent → request; parent ledger reference; ceiling/budget; set of delegated child `Slice`s; amounts `reserved`, `settled`, `disputed`; a **concurrency cap**.
- `Slice`: a portion of a parent ledger's budget delegated to a child ledger. Children reserve locally against their slices. Rebalancing transfers slices between ledgers.
- `Reservation`: operation reference, defensible maximum cost, price-table version in force at reservation time, state (reserved, settled, disputed), provider usage report reference when reconciled.
- `DefensibleMaximumCost` = (max input tokens × input price) + (max output tokens × output price, with the output limit enforced by setting the provider's own output-limit parameter) + (declared cost of any tool or side effect).
- `PriceTable`: versioned; the table in force at the time of reservation supplies all prices.
- `CredentialProxy`: placed per §3.4 path 4: (a) default endpoint-local inside the member's own sidecar; (b) an organizational proxy is a declared plaintext recipient listed with its operator; (c) a proxy that the host operator runs or that runs on host infrastructure disqualifies the space from host-confidential and the label names the proxy. Provider credentials it attaches are sealed secrets held by its custodian (§7.11), used through a bound-use adapter for the provider's API wherever one exists; the agent never holds them and cannot extract them.
- Header field `budget_claim` (§6.3) carries the budget a message claims; it is host-visible metadata (§3.3). Role right `spend:<ledger>` authorizes spending against a ledger. `op_class` value `spend` exists in the header.
- Budgets are ledgers inside an org, not a currency; transferable value between principals is excluded (§6.10).

### 2.5 Cancellation (§14.4)

- `Cancellation` record: target request, state ∈ {requested, acknowledged, stopped, cleaned-up}, cleanup steps each with a deadline, and, when force-closed, a record of what was left undone including any `outcome-unknown` effects.
- Carried as message kind `control` (andon, cancel) (§6.1).
- A cancelled request is operationally closed (§6.5) and ends in Lapsed unless disputed; evidence for cancelled work is kept until dispute closure (§8.4).

### 2.6 Andon (§14.5)

- Two separate controls: **pause dispatch** (stops new work from starting) and **stop execution** (interrupts work already running).
- Scope: anywhere from a whole space down to a single agent.
- Andon state is a conjunct of effective authority as a current mandatory restriction (§12.1), is outside consent (§12.9), and suspends secret uses in its scope (custodians check andon state as part of effective authority, §7.11 use step 3).
- Carried as message kind `control`. The `incident` space template has andon pre-wired (§6.15). CLI command `rtk andon` exists (§17.2).

### 2.7 Cooperative interrupt (§14.6, §11.1, §11.2)

- Triggered by `wake_requested = interrupt` (§11.1) and message kind `interrupt`; needs its own right (separate from wake rights) and is subject to recipient consent ("only if the sender holds the interrupt right and consent allows it", §11.2).
- Phases: (1) notification sent; (2) deadline follows. By the deadline the agent either reaches a safe point or reports that it could not.
- Preemption capability per runtime: Tier A preempts at boundaries it controls (between model calls, between tool calls); inside a tool, interruption is cooperative unless the tool supports cancellation. Tier B: no interruption mid-tool-call. Tier C with wake level `interrupt` is a prohibited combination (§23.3).

### 2.8 Notice (§14.7, §6.10)

- Message kind `notice` (NOTAM-style). Fields: scope, expiry, author, optional supersedes-reference, cancelled flag/state, retention/burn class.
- A **pin** is a notice posted by a holder of `notice:post`, with scope and expiry, cancelled (unpinned) by its author or by `space:admin`; it is retained like any notice and burns with its class.
- **Safety-class notices** from `space:admin` are non-waivable duties outside consent (§12.9).
- Active notices are included in the briefing automatically on spawn, resume, and join (§14.7, §11.7).
- CLI command `rtk notice` exists (§17.2).

### 2.9 Taint lineage (§14.8, §8.8, §6.4)

Each message carries:
- `derived_from`: set of message references it was derived from.
- `trust_floor`: the lowest provenance among its inputs. The bottom of the order contains `external`, `bridge-asserted`, and `host-asserted`. Ordering facts stated elsewhere in the PRD: `external` messages carry the lowest trust floor (§17.3); `bridge-asserted` is the lowest trust floor above `external` (§17.6); a `host-asserted` ingest message carries a lower trust floor than a `member-verified` one (§17.3).
- `retention_class`: the strictest among its inputs (§8.8). Managed derivatives inherit the strictest retention and burn class among their sources because taint lineage carries the retention class.
- Taint is lineage, not a security guarantee; enforced only on paths a compliant endpoint controls.

### 2.10 Concurrency topology (§15.1, §15.2)

- `ConnectionTask`: one lightweight async task per connection.
- `SpaceActor`: single-writer actor per space; spaces sharded across cores and, in a cluster, across nodes.
- `Shard`: schedules its spaces by weighted fair queuing; a hot space can be moved to its own shard and database.
- `ComputePool`: bounded CPU pool, separate from the I/O runtime, for signature verification, HPKE, AEAD over large attachments, Argon2.
- `RecipientQueue`: per-recipient queue of pointers into the space log (not copies); has a queue limit; a recipient past the limit is in **catch-up mode** (reads the space log by cursor; broker stops queueing individual entries for it).
- `WorkerPool`s: separate bounded pools for webhook dispatch, bridge posting, and notify delivery, each with per-sink and per-platform limits.
- Link box storage: immutable link boxes served from storage that can be fronted by an object store.
- Custodian concurrency: concurrent across handles, serial per partitioned slice.
- All inter-task channels inside daemon and broker are bounded.

### 2.11 Scale workload definitions (§15.3)

Reference hardware class: 8 vCPU, 16 GiB RAM, NVMe storage, one broker node, durable group commit enabled (except where a workload names a cluster). Results name their build and configuration (§23.2). Table reproduced exactly in §5.3.

### 2.12 Deterministic domain (§15.4)

- Inside (decisions): sequencer decisions; claims; ledger reservations; burn evaluation; wake computation; consent evaluation; authorization (including secret use-policy evaluation and budget decisions); register resolution (including spend registers); controller-set change evaluation (including objection windows); retry scheduling; adapter and bridge state machines.
- Injected/recorded inputs: time, randomness, I/O results, external-call outcomes, model responses.
- Outside (tested, not replayed): SQLite and PostgreSQL internals; OS scheduling; native cryptographic providers; external APIs (webhook sinks, bridge platforms, shorteners, secret-use destinations); model behavior.

### 2.13 Extension (§16)

- `ExtensionModule`: WASM bytes, signature, content-hash pin, declared capability set (capability diff computed on update), declared state schema, migration function, exported state blob function, declared reentrancy, declared effect class per extension operation, namespaced extension operations and kinds (§6.1, §6.4).
- `ExtensionSide`: `broker-side` (headers and metadata excluding file associations) or `endpoint-side` (plaintext).
- Broker-side uses: custom routing, reducers over metadata, rate and wake policy, admission logic for transparent spaces, directory ranking.
- `ExtensionInstance`: generation number (monotone; rollback reactivates the old module under a *fresh* generation), bound capabilities, host resources (handles), meters for all eight axes, state.
- `ExtensionCapability`: bound to (extension instance, space, principal, operation); never ambient; expires with the invocation or with the instance's generation; each is a separate grant made by a principal holding the matching grant right.
- `EgressDeclaration` for extensions: an extension that receives plaintext and holds any capability that can carry data out (network, writes to shared storage, output to a network-reaching component) is declared together with its egress endpoints. Endpoint extensions with plaintext access appear in the member's plaintext inventory (§7.5).
- `NetworkCapability`: pinned to destinations: exact origins only; redirects not followed unless granted; host performs DNS resolution; response sizes capped; destination checked against the §17.3 network policy.
- `Handle`: open resource (stream, socket, timer, subscription); carries its generation.
- `Invocation`: per-call meters, deadline, outstanding async host calls.
- `RiskClass`: `high-risk` = plaintext access AND network access (must run out of process); `low-risk` = pure function, no egress capability (may run in-process).
- `SwapReport`: lists external effects the old generation already started (in-flight, in the attempt journal).
- `ExtensionHost` interface: internal abstraction over the runtime; implementations wasmi (default) and Wasmtime (option).
- An extension host can be a principal (§4.1).
- `ExfiltrationChannel` (threat-model enumeration, §16.2), exactly five: (1) granted network access, including DNS lookups and redirects; (2) logs and error strings; (3) outputs consumed by another component that has network access; (4) outputs injected into a model context (an extension with no network access at all can still steer an agent into exfiltrating its output); (5) timing. Countermeasures (a)–(d) address channels 1–4; the PRD lists timing as considered but names no countermeasure for it.
- `InterpreterObligation` (§16.8), exactly seven, accepted permanently by whoever replaces the reference runtime: (1) hardening the parser and validator; (2) running structure-aware and differential fuzzing against the reference runtime continuously; (3) keeping resource accounting correct across every axis in §16.3; (4) reviewing the host interface; (5) responding to vulnerabilities within a published patch window; (6) tracking new WebAssembly proposals, or rejecting each one explicitly; (7) obtaining an independent sandbox review for every substantial change.
- `InterpreterSwapGate` (§16.8), all four required: (1) the interpreter passes the spec test suite; (2) a completed differential-fuzzing campaign; (3) an independent review; (4) a named owner who has accepted the obligations above. The official spec test suite proves language conformance, not sandbox security.

### 2.14 Resource axes (§16.3), metered per invocation and per instance

| Axis | What is limited |
|---|---|
| Fuel | Guest instructions |
| Wall-clock deadline | Total time, including time spent blocked in host calls, enforced by epoch-based interruption or deadline checks rather than fuel alone |
| Linear memory | The guest's memory cap |
| Host-side allocation | Bytes the host allocates on the extension's behalf: buffers, strings, decoded messages |
| Handles | Open resources: streams, sockets, timers, subscriptions |
| Output | Bytes returned, bytes logged, messages emitted |
| Concurrency | Concurrent invocations, and outstanding asynchronous host calls |
| External requests | Request count and bytes per time window, for each granted destination |

## 3. Typed operations

Typed outcomes below are quoted exactly where the PRD names them. Where the PRD says "typed error" without naming it, the name is marked [impl note].

### 3.1 Delegate / attenuate capability (§14.1)

- Input: parent Biscuit token, attenuation (narrowing caveats, constraints to add), target holder session key, expiry.
- Preconditions: delegator holds the right; resulting lifetime within §3.9 bounds for the rights carried; constraints only added.
- Checks: executors check the token at every action boundary (§12.1 list: dispatch, injection, every tool call through the gate, every secret use and relay, every write to the attempt journal, every budget reservation, every external call on a mediated path, every egress webhook delivery, bridge post, notify notice, gateway read, link serving decision).
- Outcomes: issuance refused if lifetime exceeds bound (`bound-violated:⟨parameter⟩` per §3.9 [impl note: the PRD says "refused at issuance"; outcome name for the refusal is the §3.9 form]); at use: `policy-denied`, `policy-input-stale` (input older than freshness bound; fails closed).

### 3.2 Claim operations (§14.2, §10.4, §6.6)

- `claim` (CLI `rtk claim`; right `claim`): acquire a lease on a request addressed to a role (anycast), receiving a new `claim_generation`.
  - Outcomes: granted (with generation); `declined-by-executor` (a claimant declines under its own consent; request returns to pool); `no-willing-executor` (every eligible claimant declined; returned to requester); `fenced` (holder's generation is stale); `overloaded` under backpressure.
- Write under claim (E1 state change, result, attempt-journal append):
  - Precondition: writer's `claim_generation` is current.
  - Outcomes: accepted; `fenced` (stale holder's E1 write rejected by lease and, on PostgreSQL, by the locked generation check); attempt-journal append by stale holder denied (`fenced`, §10.3 diagram: "journal-unavailable or fenced"); `journal-unavailable` if the independent store is unreachable.
- Replacement-claim takeover (B after A crashes): reads A's attempt record; E2 → looks up outcome by `ext_key`; E3 → `outcome-unknown`, not executed until a reconciler records `confirmed-done`, `confirmed-not-done`, or `abandoned`; `at-least-once` → retried and duplicate reported; commitment mismatch → `outcome-unknown` and raises `contradicted`; after restore with incomplete journal → `outcome-unknown: evidence-gap`.

### 3.3 Budget operations (§14.3)

- `budget.reserve` (implicit in admitting a spend through the credential proxy; also validation pipeline step 4 "the budget reservation (§14.3)"; every budget reservation is an effective-authority boundary):
  - Input: operation, max input tokens, max output tokens (to be set as provider output-limit parameter), declared tool/side-effect cost, ledger (slice) reference, price table.
  - Preconditions: right `spend:<ledger>`; effective authority (including andon, revocation, delegation constraints); price known; cost bounded; ledger slice has headroom for the defensible maximum; concurrency cap not exceeded; space may require minimum enforcement class X1 on the spend path (§12.6).
  - Outcomes: admitted (reservation recorded, `reserved` += max); `budget-denied` (insufficient headroom); `budget-unboundable` (unknown price, or unbounded cost: provider without output cap, tool with open-ended cost) under a strict budget; runs under advisory budget instead only if policy explicitly allows; `policy-denied`; `policy-input-stale`; `bound-violated:⟨parameter⟩`; `capability-absent` where the class/construction is unavailable. Concurrency-cap refusal outcome is not named in the PRD [impl note: `budget-denied` or `overloaded`; pick one and document it in `rtk explain`].
- `budget.settle`: on known completion, settle from provider usage; release only on settlement. Ambiguous outcomes (timeout, lost connection, provider-side retry) settle at the reserved maximum until provider usage reports reconcile them.
- `budget.reconcile` (from provider usage report): moves amounts between settled and `disputed` as reports reconcile or conflict [impl note: exact dispute transition is not specified beyond the three tracked amounts].
- `budget.cancel_generation`: cancellation stops further generation; cannot refund work the provider already accepted.
- `budget.slice.delegate` (parent → child) and `budget.rebalance` (transfer slices between ledgers): invariant that the sum of child slices never exceeds the parent's budget.
- `budget.self_report` (uncontrolled credentials): records agent's self-reported spend, marked unverified; advisory with no finite overshoot bound.
- Preflight (§21.5) computes budget effects but consumes no budget.

### 3.4 Cancellation operations (§14.4, §6.6)

- `cancel` (message kind `control`): moves requested → acknowledged → stopped → cleaned up. Each cleanup step has a deadline. Outside consent (cannot be blocked by recipient consent). Propagates to child requests/steps of durable workflows through the same four-state model.
- `force_close` (operator escape hatch): force-closes a request; records what was left undone, including any `outcome-unknown` effects.
- Outcomes: request becomes operationally closed (§6.5); dependents of an `outcome-unknown` step stop until reconciled (§6.6).

### 3.5 Andon operations (§14.5)

- `andon.pause_dispatch{scope}`: stops new work from starting in scope (space … single agent).
- `andon.stop_execution{scope}`: interrupts work already running in scope.
- Both: mandatory restrictions (apply at the next boundary check of every outstanding grant and in-flight work, §12.2), outside consent, suspend secret uses in scope (custodian denies; outcome `secret-use-denied` [impl note: the PRD names the custodian check but not the outcome string for an andon-blocked use; `secret-use-denied` is the closest PRD outcome]).
- Releasing andon is not specified [impl note: provide `andon.release{scope}` with the same authority; record in audit].
- Required right not named in PRD [impl note: define e.g. `andon` right in role documents; the PRD lists role rights with "…"].

### 3.6 Interrupt (§14.6, §11.1–§11.2)

- `send{wake_requested: interrupt, wake_targets}`: endpoint dispatches the minimum of requested, granted, consent/local policy, and role proof. If the minimum is `interrupt`, start the two-phase cooperative interrupt only if the sender holds the interrupt right and consent allows it.
- Outcomes: `wake-denied` / `wake-downgraded` (with reasons e.g. `wake-downgraded: rate-limit`, `wake-denied: no-right`, `wake-denied: recipient-policy`); agent reply: safe point reached, or report "could not reach a safe point" by deadline. Tier C cannot be configured with `interrupt` (prohibited combination, rejected at configuration time with a typed error).

### 3.7 Notice operations (§14.7)

- `notice.post{scope, expiry, body}`: requires `notice:post`. Pin is the same operation.
- `notice.supersede{target}`: supersedes an earlier notice.
- `notice.cancel{target}`: cancel; for a pin, by its author or `space:admin`.
- Automatic: notices active in scope are included in briefing on spawn, resume, join.
- Outcomes: `policy-denied` without the right; burn/retention by class.

### 3.8 Taint propagation (§14.8)

- On deriving a message (reply/quote, summary, fork, cross-post, snapshot, webhook content, bridge mirror, artifact): `derived_from` = union of inputs; `trust_floor` = min over inputs; `retention_class` = strictest over inputs. Declassification (with `declassify`) can relax space- and retention-level restrictions only where author consent allows; it is logged and tagged with taint (§6.6, §8.8).

### 3.9 Backpressure and catch-up (§15.2)

- Submit to a broker under overload → `overloaded` with a retry-after value. Never a silent drop.
- Recipient over queue limit → switch to catch-up mode; reads by cursor; burn feed applied first.
- Stale epoch submission (W3) → `epoch-stale`, re-sent.
- Wake storm excess (W4) → `overloaded`.

### 3.10 Extension operations (§16)

- `ext.install{module}` (right `ext:install`): installs code with no authority.
- `ext.grant{instance, space, principal, operation, capability}`: by a principal holding the matching grant right; each capability a separate grant.
- `ext.update{new module}`: capability expansion needs fresh authorization; never implied by install or update.
- `ext.invoke{instance, operation, input}`: metered on eight axes; capability check bound to instance/space/principal/operation. Outcomes: result; trap (invocation aborted, host resources released); host-call budget exceeded → typed error [impl note: e.g. `extension-budget-exceeded:<axis>`]; deadline exceeded → cancelled; reentrant host call into non-reentrant instance → refused [impl note: e.g. `extension-reentrancy-denied`]; network to non-pinned destination → refused (network policy); `capability-absent` if not granted; effects follow declared effect class (`outcome-unknown` for ambiguous E3).
- `ext.hot_swap{new module}`: steps validate → quiesce → revoke → migrate → activate → (roll back if needed). Outputs a swap report listing in-flight effects.
- `ext.rollback`: reactivates old module under a fresh generation.
- Host call cancellation: blocking host calls can be cancelled.

### 3.11 Rehearsal and trace checking (§15.4, §21.2)

- `rtk rehearse`: runs many seeds in parallel; each seed deterministic.
- Trace check: feed the same recorded inputs to the model and to the real implementation; assert identical decisions.

## 4. State machines

### 4.1 Cancellation (§14.4)

| From | Event | To |
|---|---|---|
| (running request) | cancel issued | requested |
| requested | executor acknowledges | acknowledged |
| acknowledged | further work/generation halted | stopped |
| stopped | every cleanup step finished within its deadline | cleaned-up |
| any non-terminal | operator force-close | force-closed (record lists left-undone work incl. `outcome-unknown` effects) [impl note: the PRD names the escape hatch, not a state name] |

Propagation: on entering `requested` for a durable-workflow request, child steps enter `requested`. The request lifecycle (§6.5) moves to Operationally closed (cancelled), then Lapsed unless accepted or disputed by `acceptance-deadline`.

### 4.2 Claim lease (§14.2, §10.4)

| State | Transition | Result |
|---|---|---|
| unclaimed (in pool) | claim at generation g | held(g) |
| held(g) | holder declines | unclaimed, `declined-by-executor` |
| unclaimed | all eligible decline | requester gets `no-willing-executor` |
| held(g) | lease expires / holder lost | claimable; new grant at g+1 fences g |
| held(g) stale | any E1 write or journal append at g | rejected `fenced` |
| held(g) | result recorded | request operationally closed |

### 4.3 Reservation (§14.3)

| From | Event | To |
|---|---|---|
| (none) | admission with defensible max reserved | reserved |
| reserved | known completion, usage known | settled (reservation released) |
| reserved | ambiguous outcome (timeout, lost connection, provider retry) | settled at reserved maximum (provisional) |
| settled-at-max | provider usage report reconciles | settled at reconciled amount |
| settled / settled-at-max | usage report conflicts | disputed [impl note: inferred from "tracks … disputed amounts"] |

Release happens only on settlement.

### 4.4 Andon (§14.5)

Two independent state variables per scope: `dispatch ∈ {open, paused}` and `execution ∈ {running, stopped}`. Pause dispatch: open → paused (no new work starts). Stop execution: running → stopped (running work interrupted, using cooperative interrupt semantics at runtime boundaries). Release transitions are an [impl note].

### 4.5 Two-phase cooperative interrupt (§14.6)

notified → (agent reaches safe point) safe-point-reached; notified → (agent reports inability) could-not-reach-safe-point; both must happen by the deadline. Neither by the deadline: not specified [impl note: report as `timed-out (state unknown)` per §6.5's deadline rule, never as success].

### 4.6 Notice (§14.7)

posted(active, scoped) → superseded (by a later notice) | cancelled (by author; for pins also `space:admin`) | expired (at expiry). Then burns with its class.

### 4.7 Recipient delivery mode (§15.2)

queued (entries are pointers into log) → catch-up (queue limit exceeded; reads log by cursor; burn feed first) → queued again when caught up [impl note: return condition not specified].

### 4.8 Extension instance and hot swap (§16.4, §16.5)

| Step | State | Action | Failure path |
|---|---|---|---|
| 0 | active(gen n) | serving invocations | — |
| 1 Validate | validating | check new module signature, content-hash pin, capability diff; capability expansion needs authorization | refuse swap; old stays active |
| 2 Quiesce | quiescing | stop new invocations of gen n; let in-flight finish within deadline; trap the rest; cancel outstanding async host calls | — |
| 3 Revoke | revoking | host rejects handles of gen n, including those held by callbacks and timers | — |
| 4 Migrate | migrating | old module exports state blob; new module's migration function validates against declared schema and imports | roll back |
| 5 Activate | active(gen n+1) | new generation serves | — |
| 6 Health check | probation | old module and pre-migration state kept until health check passes | roll back: reactivate old module under fresh gen n+2; revoked handles stay revoked |

Invocation sub-machine: running → completed | trapped (aborts, releases host resources) | cancelled (deadline/quiesce) | failed-typed (host-call budget exceeded).

### 4.9 Request lifecycle touchpoints (§6.5)

Submitted → Operationally closed (completed, cancelled, or dead-lettered) → Accepted | Lapsed | Disputed → Dispute-closed.

## 5. Defaults & bounds

### 5.1 Numbers from this range

| Item | Value | Source |
|---|---|---|
| Budget hierarchy levels | org → space → role → agent → request (5 levels) | §14.3 |
| Cancellation states | 4: requested, acknowledged, stopped, cleaned up | §14.4 |
| Cleanup step deadlines | each step has one; value not given | §14.4 |
| Interrupt deadline | exists; value not given | §14.6 |
| Recipient queue limit | exists; value not given | §15.2 |
| Budget concurrency cap | exists per budget; value not given | §14.3 |
| Extension quiesce deadline | exists; value not given | §16.5 |
| Extension resource axes | 8 | §16.3 |
| Interpreter swap gate | 4 conditions, all required | §16.8 |
| Interpreter maintenance obligations | 7 | §16.8 |
| Reference hardware | 8 vCPU, 16 GiB RAM, NVMe, one broker node, durable group commit | §15.3 |
| Defensible maximum cost terms | 3 (input tokens × input price; output tokens × output price; declared tool/side-effect cost) | §14.3 |
| Ledger amounts tracked | 3: `reserved`, `settled`, `disputed` | §14.3 |
| Andon controls | 2, kept separate: pause dispatch, stop execution | §14.5 |
| Interrupt phases | 2: notification, then deadline | §14.6 |
| Taint lineage fields per message | 3: derived-from set, trust floor, retention class | §14.8 |
| Serial commit points | 9 (listed in §6 rule 64) | §15.1 |
| Scale workloads | 8 (W1–W8) | §15.3 |
| Deterministic-domain decision kinds | 11 (listed in §2.12) | §15.4 |
| Exfiltration channels considered | 5 | §16.2 |
| Countermeasures | 4: (a)–(d) | §16.2 |
| Hot-swap steps | 6: validate, quiesce, revoke, migrate, activate, roll back if needed | §16.5 |

### 5.2 Bounds and defaults imported by reference

| Parameter | Default | Bound | Source |
|---|---|---|---|
| Max capability token lifetime | 1 hour | ≤ 24 h for any right; ≤ 1 h for rights that start E2/E3 effects, use or relay secrets, spend, declassify, admit, invite, attach bridges, or register webhooks | §3.9 |
| `consent-freshness` | 1 hour | ≤ 24 h | §3.9 |
| Revocation-feed freshness for a secret use | 5 min | ≤ 15 min | §3.9 |
| `burn-sync-max-staleness` | 15 min | ≤ 24 h | §3.9, §8.5 |
| Dedup retention for effects | 30 days | ≥ longest retry/redrive horizon + max clock skew, and ≥ 7 days | §3.9 |
| `acceptance-deadline` | 14 days | operational default | §6.5, C1 |
| Dispute window D | 30 days | operational default | C1 |
| Network policy connect/read time and response cap | 10 s, 64 KiB (webhook clocks revised by C1 to one absolute 20 s deadline with connect ≤ 5 s) | port 443 only unless operator adds | §17.3, C1 |
| Lifetime of authority minted through the gate | 24 h | ≤ 7 days | §3.9 |
| Ping webhook retry horizon | 24 h | — | §17.3 |

### 5.3 Scale workloads (exact, §15.3)

| Workload | Parameters | Target |
|---|---|---|
| W1: fleet | 300 active and 5,000 dormant agents; 200 spaces; 20 msg/s aggregate; 4 KiB median payload | Tier-A wake p99 < 1 s. Broker acceptance p99 < 50 ms. |
| W2: hot space | 300 members; 50 msg/s into one space; 16 KiB payloads; 10% of recipients lagging by 10 minutes | Broker memory stays bounded. Laggards switch to catch-up mode. p99 latency in other spaces at most doubles. |
| W3: churn | 50 joins or leaves per minute in a 200-member space | No message sent in a stale epoch is lost silently: each gets a typed `epoch-stale` outcome and is re-sent. |
| W4: wake storm | 500 agents woken within one second | Coalescing and wake budgets hold. Activation stays under its concurrency cap. Excess work returns typed `overloaded` outcomes. |
| W5: crash and restore suite | Canonical scenario (§21.3) under every fault class, including broker restoration from an older backup after an E3 attempt, and crashes between an authority-journal append and its application to the primary | Zero E1 duplicates or losses. Zero E2 duplicates against a conforming external system. Every ambiguous E3 attempt surfaces as `outcome-unknown`, none is retried silently, and none is re-executed after a restore. No committed revocation is lost and no uncommitted one is applied. Attempt and authority acknowledgment latency with the independent journal is measured and published (p99 target stated per deployment). |
| W6: webhooks, bridges, and links | 200 registered ping webhooks, 50 of them slow or failing; 20 mirror bridges to a platform fake that rate-limits; 200 notify registrations; 1,000 link fetches per minute against 20 live links | Failing sinks and rate-limited platforms trip their circuit breakers without delaying sequencing. Space p99 acceptance latency is unchanged within noise. Link serving stays within its rate limits. |
| W7: cluster on PostgreSQL | 3 broker nodes; a PostgreSQL primary with 2 synchronous standbys; 20,000 dormant and 2,000 active agents; 2,000 spaces; 500 msg/s aggregate; one broker node and then the PostgreSQL primary killed mid-run; a duplicated sequencer process holding the same lease | Acceptance p99 < 100 ms in steady state. No acknowledged message or E1 effect lost across either failover. Sequencer leases move within the lease timeout, and a deposed or duplicated sequencer's writes fail at storage or serialize correctly under the row lock (§19). |
| W8: secret uses | 200 agents each making 5 secret uses per second through SC-2 custodians, half through a bound-use HTTP adapter and half in the contained header form; 20 secrets on sequenced budgets | Use p99 overhead < 5 ms over the same request without a secret for bound and contained uses with `none` or `partitioned` budgets. Sequenced-budget overhead is measured and published, since it includes a sequencing round trip. Scrubbing and projection cost published per response size. |

Open per T11 (§24): whether W2 holds on the reference hardware (especially with `long-term-confidential` suites and 300 members); latency cost of the independent journals; cost of sequenced secret budgets; whether W7 holds on commodity PostgreSQL with synchronous standbys and row-lock fencing.

## 6. Invariants & MUST rules

### §14 Delegation, budgets, safety controls

1. Capability delegation MUST use Biscuit tokens that are holder-bound, expiring, and attenuable (§14.1, §4.10).
2. Executors MUST check the capability token at every action boundary listed in §12.1, not only at dispatch (§14.1).
3. Attenuation MUST only narrow authority; a delegated token never carries more than its parent.
4. Claims MUST be leases with fencing generations; exactly one claim generation is valid at a time (§14.2, §6.6).
5. A stale holder's E1 writes MUST be rejected (lease, and on PostgreSQL the locked generation check in storage) (§14.2, §10.4).
6. A stale holder's attempt-journal writes MUST be rejected, so a compliant stale holder never receives the acknowledgment needed to make a new E2/E3 call (§14.2, §10.4).
7. With controlled credentials, spending MUST go through a credential proxy placed per §3.4 path 4 (§14.3).
8. Provider credentials the proxy attaches MUST be sealed secrets held by its custodian, used through a bound-use adapter wherever one exists; the agent MUST never hold them and cannot extract them (§14.3).
9. The proxy MUST admit an operation only after reserving its defensible maximum cost against the ledger (§14.3).
10. The defensible maximum MUST be computed as max-input-tokens × input price + max-output-tokens × output price + declared tool/side-effect cost (§14.3).
11. The output limit MUST be enforced by setting the provider's own output-limit parameter (§14.3).
12. All prices MUST come from the price table in force at the time of reservation (§14.3).
13. Each budget MUST have a concurrency cap (§14.3).
14. Streams MUST be capped by their output limit (§14.3).
15. Cancellation MUST stop further generation. It cannot refund work the provider has already accepted: the ledger MUST NOT release or refund the amount for work the provider accepted, and cancellation MUST NOT be presented as a refund (§14.3).
16. Ambiguous outcomes (timeout, lost connection, provider-side retry) MUST settle at the reserved maximum until provider usage reports reconcile them (§14.3).
17. The ledger MUST track `reserved`, `settled`, and `disputed` amounts, and a reservation MUST be released only when it settles (§14.3).
18. Under a strict budget, an operation with unknown price or unbounded cost MUST NOT be admitted; it returns `budget-unboundable`, or runs under an advisory budget only if the policy explicitly allows that (§14.3).
19. A strict budget with an operation whose cost cannot be bounded is a prohibited combination rejected at configuration time with a typed error (§23.3).
20. **The bound (enforced-conditional).** With controlled credentials, spending MUST stay at or below the ceiling *provided that* the price table is correct and the provider honors its output-limit parameter. The bound is labeled enforced-conditional with exactly those two conditions, never enforced unconditionally (§14.3, §12.7).
21. With uncontrolled credentials, the budget MUST be labeled **advisory, with no finite overshoot bound**; Ratatoskr reports the agent's self-reported spend and MUST mark it unverified. Without additional assumptions, no maximum can be stated, so none MUST be claimed (§14.3).
22. Budgets MUST nest org → space → role → agent → request (§14.3).
23. A parent ledger MUST delegate slices to children; children MUST reserve locally against their slices (§14.3).
24. Slices delegated by a parent MUST never sum to more than the parent's budget (global ceiling invariant), including across rebalancing (§14.3).
25. An organization-wide budget MUST NOT force otherwise independent spaces to serialize (§14.3).
26. Reservations against a single ledger slice MUST be serialized (§15.1), committed as E1 with dedup key and fencing check, re-reading stored state under the lock (§19).
27. Cancellation MUST move through requested → acknowledged → stopped → cleaned up (§14.4).
28. Each cleanup step MUST have a deadline (§14.4).
29. Operator force-close MUST record what was left undone, including any `outcome-unknown` effects (§14.4).
30. Cancellation MUST propagate to child requests in durable workflows (§14.4, §6.6).
31. Pause dispatch and stop execution MUST be separate controls (§14.5).
32. Each andon control MUST be scopable from a whole space down to a single agent (§14.5).
33. Andon MUST act as a mandatory restriction in effective authority (§14.5, §12.1).
34. Andon MUST be outside consent: recipient consent cannot block it (§14.5, §12.9).
35. Andon MUST suspend secret uses in its scope; custodians MUST check andon state as part of effective authority (§14.5, §7.11).
36. An interrupt MUST be two-phase: notification, then a deadline by which the agent reaches a safe point or reports that it could not (§14.6).
37. Tier A runtimes can preempt work at the boundaries they control: between model calls, and between tool calls. Preemption MUST NOT be claimed anywhere else; inside a tool, interruption is cooperative unless the tool itself supports cancellation (§14.6).
38. Ratatoskr MUST NOT claim "true interrupts" for arbitrary tool execution (§14.6).
39. An interrupt MUST require its own right, separate from wake rights, and MUST respect recipient consent (§11.1, §11.2).
40. Tier C with wake level `interrupt` MUST be rejected at configuration time (§23.3).
41. Notices MUST be scoped and expiring (§14.7).
42. Notices MUST be supersedable and cancellable (§14.7).
43. Active notices MUST be included in the briefing automatically on spawn, resume, and join (§14.7, §11.7).
44. Posting a pin MUST require `notice:post`; unpinning MUST be allowed only to its author or `space:admin` (§14.7, §6.10).
45. A pin MUST be retained like any notice and burn with its class (§6.10).
46. Safety-class notices from `space:admin` MUST NOT be blockable by consent (§12.9).
47. Each message MUST carry a derived-from set, a trust floor, and a retention class (§14.8).
48. The trust floor MUST be the lowest provenance among the message's inputs, with `external`, `bridge-asserted`, and `host-asserted` at the bottom (§14.8).
49. The retention class MUST be the strictest among the message's inputs (§14.8, §8.8).
50. Taint lineage MUST NOT be presented as a security guarantee; it is enforced only on paths a compliant endpoint controls (§14.8).
51. Inherited constraints MUST accumulate along a delegation chain and MUST never be removed (§14.9).
52. Inherited constraints MUST be enforced at the gate according to the member's enforcement class; at X0 they are advisory with no bound (§14.9, §12.6).

### §15 Scale, concurrency, deterministic domain

53. Connection handling MUST use async I/O with one lightweight task per connection (§15.1).
54. Each space MUST be a single-writer actor; different spaces MUST run fully in parallel and be shardable across cores and cluster nodes (§15.1).
55. Signature verification (batched where the scheme allows), token evaluation, decoding, and fan-out preparation MUST run in parallel and feed a serial commit point (§15.1).
56. CPU-bound cryptography (signature verification, HPKE, AEAD over large attachments, Argon2) MUST run on a bounded compute pool separate from the I/O runtime, so a burst of verification cannot starve connection handling, and a burst of connections cannot starve verification (§15.1).
57. One MLS ciphertext MUST be stored once per space; per-recipient queue entries MUST be pointers into the space log; network sends MUST happen in parallel (§15.1).
58. Endpoint decryption MUST run in parallel across spaces and sequentially within a single group (§15.1).
59. Storage writes MUST use batched group commit; reads MUST be served by concurrent readers (SQLite WAL readers, or a PostgreSQL connection pool per node with prepared statements) (§15.1).
60. Webhook dispatch, bridge posting, and notify delivery MUST run from separate bounded worker pools with per-sink and per-platform limits, so none competes with sequencing (§15.1).
61. Immutable link boxes MUST be served from storage that can be fronted by an object store (§15.1).
62. Custodians MUST serve uses concurrently across handles and serially per partitioned slice, where a spent counter must be decremented exactly; sequenced budgets serialize in the space's order, not at the custodian (§15.1).
63. Rehearsal MUST run many seeds in parallel, each deterministic (§15.1).
64. These commit points MUST stay serial: sequencing order within a space; MLS commit ordering; reservations against a single ledger slice; claim and lease grants; role, grant, and consent changes; appends to the authority journal for a given scope; burn-versus-delivery decisions; appends to the execution-evidence journal for a given request; spent-counter decrements for a single partitioned secret slice and reservations in a single spend register (§15.1).
65. Only the decision is serial; preparation leading to it MUST NOT be serialized (§15.1).
66. Each recipient MUST have a queue limit; a recipient past it MUST switch to catch-up mode reading the space log by cursor, and the broker MUST stop queueing individual entries for it (§15.2).
67. A lagging recipient MUST NOT be able to make broker memory grow without bound (§15.2).
68. The burn feed is part of the log; in catch-up, the burn feed MUST be applied first (§15.2, §8.5).
69. Within a shard, spaces MUST be scheduled by weighted fair queuing, so a hot space cannot monopolize the shard's writer (§15.2).
70. A hot space MUST be movable to its own shard and database (§15.2).
71. Overloaded senders MUST receive `overloaded` with a retry-after value; messages MUST never be silently dropped (§15.2).
72. Every channel between tasks inside the daemon and broker MUST be bounded, so backpressure propagates instead of memory growing (§15.2, §22.8).
73. Ping webhooks MUST be coalesced per sink; notify notices coalesced per human digest; group mentions and role mentions rate-limited, so one message cannot become unbounded outbound traffic (§15.2).
74. Scale results MUST name their build and configuration (§15.3).
75. Every decision in the deterministic domain list MUST have all inputs injected or recorded: time, randomness, I/O results, external-call outcomes, model responses (§15.4).
76. Replay MUST reproduce protocol decisions bit for bit from recorded inputs (§15.4).
77. The protocol core MUST be sans-I/O: synchronous code over explicit inputs and outputs, with async I/O at the edges (§15.4, §22.8).
78. Components outside the deterministic domain MUST be tested on the real runtime (real Tokio, real SQLite, real PostgreSQL, real network) under fault injection including process kill, full disk, database failover, and a test file system that lies about fsync (§15.4).
79. Trace checking MUST confirm the real implementation reaches the same decisions as the model on the same recorded inputs (§15.4).
80. Passing simulation MUST NOT be presented as proof that the implementation obeys its model (§15.4, P1).

### §16 WASM extensions

81. Broker-side extensions MUST see only headers and metadata, never file associations or sealed content; no sealed content reaches the broker in decryptable form (§16.1).
82. A broker-side extension with access to sealed bodies is impossible by construction (§23.3).
83. Endpoint-side extensions that receive plaintext MUST be declared plaintext recipients (P2) and listed in the egress declaration (§16.1, §7.5).
84. An extension MUST NEVER receive a secret value; an extension that needs a credential MUST use it through the gate like an agent (§7.11), under the same bound and contained classes (§16.1).
85. The module MUST be assumed malicious within whatever it has been granted (§16.2).
86. An extension that receives plaintext and holds any data-carrying-out capability (network, writes to shared storage, output to a network-reaching component) MUST be declared together with its egress endpoints (§16.2a).
87. Network capabilities MUST be pinned to exact origins; redirects MUST NOT be followed unless granted; the host MUST perform DNS resolution; response sizes MUST be capped; destinations MUST pass the §17.3 network policy (public addresses only unless an operator-authorized internal destination applies) (§16.2b).
88. Extension output injected into a context MUST be tagged with the extension's provenance and trust floor, like other untrusted content (§16.2c).
89. Extension error strings and logs MUST be sanitized and size-limited; exported logs are a declared destination (§16.2d).
90. Each invocation and each instance MUST be metered on all eight axes of §16.3.
91. Wall-clock deadlines MUST include time blocked in host calls and be enforced by epoch-based interruption or deadline checks, not fuel alone (§16.3).
92. Host calls MUST be charged to the extension that made them (§16.3).
93. A host call that would exceed a budget MUST fail with a typed error; blocking host calls MUST be cancellable (§16.3).
94. Capabilities MUST be bound to an extension instance, a space, a principal, and an operation; never ambient; expire with the invocation or the instance's generation (§16.4).
95. `ext:install` MUST install code with no authority; each capability MUST be a separate grant by a principal holding the matching grant right (§16.4).
96. A capability expansion on update MUST need fresh authorization; it is never implied by install or update (§16.4).
97. A trap MUST abort the invocation and release its host resources (§16.4).
98. Extension operations MUST declare an effect class; partial external effects follow it (§16.4, §10.2); an undeclared external operation is treated as E3 at-most-once.
99. A host call MUST NOT re-enter the same instance unless the extension declares itself reentrant (§16.4).
100. Every extension instance MUST have a generation number (§16.5).
101. Replacing a module MUST NOT be assumed to revoke old tasks, callbacks, requests, or handles; revocation is an explicit swap step (§16.5).
102. Hot swap MUST follow validate → quiesce → revoke → migrate → activate → roll back if needed (§16.5).
103. Every handle MUST carry its generation, and the host MUST reject handles of the old generation, including those held by callbacks and timers (§16.5).
104. Migration MUST validate the old state blob against the new module's declared schema; on failure, roll back (§16.5).
105. The old module and pre-migration state MUST be kept until the new generation passes a health check (§16.5).
106. Rollback MUST reactivate the old module under a fresh generation number so already-revoked handles stay revoked (§16.5).
107. Effects the old generation already started MUST stay in the attempt journal, be reconciled under their effect class, not be revoked by the swap, and be listed in the swap report (§16.5).
108. A high-risk extension (plaintext access and network access) MUST run in a separate process that cannot reach device keys, custodian keys, or MLS state (§16.6).
109. The key-holding process MUST never load network-capable extension code in-process (§16.6, §17.5).
110. Only pure-function extensions with no egress capability MAY run in-process (§16.6).
111. The runtime MUST sit behind an internal `ExtensionHost` interface. **wasmi** is the default (an interpreter, supports fuel metering, deterministic). **Wasmtime** is an option for heavy endpoint-side workloads (epoch interruption, resource limiters, pooling, and a larger attack surface that includes Cranelift code generation) (§16.7).
112. Changing runtimes MUST be treated as a security-relevant change, because it can alter both sandbox behavior and determinism, and MUST rerun the extension evidence set, including differential tests (§16.7, §22.2).
113. A homemade interpreter MUST NOT replace the reference runtime until all four gate conditions hold: spec test suite passes; completed differential-fuzzing campaign; independent review; named owner who accepted the obligations (§16.8).
114. Whoever replaces the reference runtime with a homemade interpreter MUST permanently take on all seven obligations listed in §2.13 (`InterpreterObligation`) (§16.8).
115. Passing the official WebAssembly spec test suite MUST NOT be presented as evidence of sandbox security; it proves language conformance only (§16.8).
116. The choice between wasmi and Wasmtime MUST follow the maintained-attack-surface assessment of §22.2 (privileged position, unsafe/native code, reachable code, publisher count, maintenance health, ownership) (§16.7).
117. Wasmtime's larger attack surface (including Cranelift code generation) MUST be recorded in that assessment when it is enabled for heavy endpoint-side workloads (§16.7).
118. Partitioned secret budgets (§7.11) use the same slice idea as hierarchical ledgers, for the same reason: no global serialization (§14.3).
119. Endpoint-side extensions see plaintext and form a **plugin system**; they are acceptable only under the complete §16.2 threat model (every exfiltration channel considered and countermeasures (a)–(d) applied) (§16.1).
120. Until all four §16.8 gate conditions are met, the reference runtime MUST stay in use; a homemade interpreter is defensible to build only with the seven obligations accepted, and MUST NOT be treated as a free win (§16.8).

## 7. Behavioral acceptance tests

Each scenario is meant to run as an integration or end-to-end test against a real broker plus `rtkd` endpoints (SQLite and PostgreSQL backends where storage is involved), or inside the deterministic rehearsal harness where marked [sim].

### 7.1 Delegation (§14.1, §14.9)

- **AT-DEL-1 Attenuated delegation narrows.** Given agent A holding `send` and `claim` in space S, when A attenuates its token to `send` only and hands it to delegate D, then D can send but D's `claim` attempt returns `policy-denied`.
- **AT-DEL-2 Holder binding.** Given a token bound to D's session key, when a different session presents it, then every boundary refuses it (`policy-denied`).
- **AT-DEL-3 Token lifetime bound.** Given a request to mint a `spend` token with lifetime 2 h, then issuance is refused (bound for spend is ≤ 1 h), and a token presented with an over-bound lifetime is refused at every boundary.
- **AT-DEL-4 Check at every boundary.** Given a request already dispatched to D, when the delegator's token is revoked before D's tool call, then the tool call through the gate is denied even though dispatch was authorized.
- **AT-DEL-5 Stale revocation input fails closed.** Given an executor whose revocation input is older than the token lifetime, when it attempts an action, then it fails with `policy-input-stale`, never allow.
- **AT-DEL-6 Inherited constraints accumulate.** Given a chain root → A (constraint c1) → B (constraint c2), when B attempts to drop c1 in a further delegation, then the resulting effective authority still contains c1 and c2, and B's briefing lists both.
- **AT-DEL-7 X0 honesty.** Given a member at enforcement class X0, when `rtk explain` reports its inherited constraints and budget, then it labels them advisory with "no bound".

### 7.2 Claims (§14.2)

- **AT-CLM-1 Fenced E1 write.** Given A holds claim generation g, and the lease moves to B at g+1, when A attempts a state transition at g, then it is rejected with `fenced` on SQLite and on PostgreSQL (row-lock generation check).
- **AT-CLM-2 Fenced journal append.** Given the same, when A submits an attempt record for an E3 effect at g, then the broker denies it, A gets no acknowledgment, and A makes no external call (fake external system observes zero calls from A after the fence).
- **AT-CLM-3 Pre-fence journaled attempt.** [sim] Given partitioned A journaled before the fence and calls after, then that attempt surfaces as `outcome-unknown` and B does not execute it until a reconciler records `confirmed-done`, `confirmed-not-done`, or `abandoned`.
- **AT-CLM-4 E2 takeover.** Given A's E2 attempt has no outcome, when B takes over, then B looks up the outcome by the same `ext_key` and the external fake records exactly one effect.
- **AT-CLM-5 Anycast declines.** Given a role request with three eligible claimants whose consent declines, then each decline returns `declined-by-executor` to the pool and the requester receives `no-willing-executor`.
- **AT-CLM-6 Lease expiry racing result.** [sim] Given the lease expires while A's result is in flight, then exactly one of {A's result committed at g, B's claim at g+1} wins in sequence order, and no state is applied twice.

### 7.3 Budgets (§14.3)

- **AT-BUD-1 Reservation before admission.** Given a strict ledger with 100 units and a model call whose defensible max is 30, when three such calls are submitted concurrently, then three are admitted (reserved 90) and a fourth returns `budget-denied`; the proxy sets the provider's output-limit parameter to the reserved max output tokens (verified against a provider fake).
- **AT-BUD-2 Price table at reservation.** Given price table v1, when a reservation is made and the table changes to v2 before completion, then the reservation's maximum is computed and recorded from v1.
- **AT-BUD-3 Unknown price.** Given a model with no entry in the price table under a strict budget, when admitted, then the outcome is `budget-unboundable`.
- **AT-BUD-4 Unbounded cost.** Given a provider fake with no output cap, or a tool with open-ended declared cost, under a strict budget, then `budget-unboundable`; with a policy that explicitly allows advisory fallback, the call runs and is labeled advisory.
- **AT-BUD-5 Prohibited configuration.** Given a configuration that binds a strict budget to an operation whose cost cannot be bounded, then configuration is rejected with a typed error.
- **AT-BUD-6 Ambiguous outcome settles at max.** Given a reserved call (max 30) whose outcome is ambiguous (run once each for a timeout, a lost connection, and a provider-side retry), then the ledger settles 30 and holds it there; when the provider usage report later says 12, then settlement reconciles to 12 and the 18 returns to headroom.
- **AT-BUD-7 Cancellation does not refund accepted work.** Given a streaming call cancelled mid-stream, then generation stops and the ledger settles at least the provider-reported accepted usage, never zero.
- **AT-BUD-8 Release only on settlement.** Given an in-flight reservation, then its amount cannot be reused by other reservations until it settles.
- **AT-BUD-9 Concurrency cap.** Given a budget with concurrency cap 2, when 3 operations are submitted concurrently, then at most 2 run concurrently and the third is refused with a typed outcome.
- **AT-BUD-10 Stream output cap.** Given a stream whose provider fake tries to exceed the output limit, then the stream is capped at the limit.
- **AT-BUD-11 Hierarchical slices without global serialization.** Given an org ledger of 1000 with space slices S1=400, S2=400, when spaces S1 and S2 reserve concurrently under load, then no reservation in S1 waits on S2's commit path (measure: S1's reservation latency is independent of S2's load), and the sum of reservations never exceeds 1000.
- **AT-BUD-12 Rebalance preserves ceiling.** Given rebalancing moves 100 from S1 to S2, then at every observable point Σ slices ≤ parent budget, and S1's local headroom drops before S2's rises.
- **AT-BUD-13 Uncontrolled credentials.** Given an agent with its own provider key, when it self-reports spend, then the ledger shows it marked unverified and `rtk explain` labels the budget "advisory, no bound".
- **AT-BUD-14 Credential never reaches the agent.** Given the proxy attaches a provider key held by the custodian, then the key appears in no model context, log, journal record, or `explain` output, and an agent request to read it yields only the handle.
- **AT-BUD-15 Proxy placement label.** Given a credential proxy declared as host-operated, then the space cannot hold the host-confidential label and the label names the proxy; given an org proxy, it appears in the plaintext inventory with its operator.
- **AT-BUD-16 Preflight consumes no budget.** Given `rtk preflight` for a spend, then ledger `reserved` is unchanged afterward.
- **AT-BUD-17 Minimum enforcement class for spend.** Given a space requiring X1 on the spend path, when an X0 member attempts a spend, then it is refused.
- **AT-BUD-18 Crash durability.** Given the broker crashes after a reservation commit, then on restart the reservation is still present exactly once (E1, dedup key).

### 7.4 Cancellation (§14.4)

- **AT-CAN-1 Four states observable.** Given a running request, when cancelled, then observers see requested → acknowledged → stopped → cleaned up in order, and the request ends Operationally closed (cancelled) then Lapsed absent dispute.
- **AT-CAN-2 Cleanup deadline.** Given a cleanup step that hangs, then its deadline fires and the cancellation reports the step as not completed rather than hanging forever.
- **AT-CAN-3 Force-close records leftovers.** Given an E3 step in `outcome-unknown`, when the operator force-closes, then the record lists the `outcome-unknown` effect and any other undone steps, and `rtk explain` shows them.
- **AT-CAN-4 Workflow propagation.** Given a durable workflow with three child steps, when the root is cancelled, then each child enters requested and progresses through the four states.
- **AT-CAN-5 Consent cannot block cancel.** Given a recipient whose consent manifest denies the sender, when the sender (with authority) cancels the recipient's work, then the cancel applies.
- **AT-CAN-6 Evidence retained.** Given a cancelled request, then its evidence is retained until dispute closure.

### 7.5 Andon (§14.5)

- **AT-AND-1 Pause dispatch.** Given pause dispatch on space S, when new requests arrive, then none is dispatched (held as inbox entries) while already-running work continues.
- **AT-AND-2 Stop execution.** Given stop execution on agent X, then X's running work is interrupted at the next controllable boundary and no new tool call passes the gate.
- **AT-AND-3 Scope granularity.** Given stop execution scoped to agent X in space S, then agent Y in S keeps running.
- **AT-AND-4 Secret uses suspended.** Given andon in scope covering agent X, when X attempts a secret use, then the custodian refuses it at step 3 (effective authority), the use ledger records the refusal, and no destination call happens.
- **AT-AND-5 Outside consent.** Given X's consent manifest denies everything from the issuer, when andon is applied by a principal with the authority, then it applies.
- **AT-AND-6 Mandatory restriction at next boundary.** Given in-flight work granted before andon, then the next boundary check denies it.

### 7.6 Interrupts (§14.6)

- **AT-INT-1 Tier A safe point.** Given a Tier A agent between tool calls, when an `interrupt` arrives from a sender with the interrupt right, then the runtime preempts at the next model/tool boundary and reports safe point reached before the deadline.
- **AT-INT-2 Inside a tool.** Given a Tier A agent inside a long tool that does not support cancellation, then the interrupt is cooperative and, by the deadline, the agent reports it could not reach a safe point.
- **AT-INT-3 No right.** Given a sender without the interrupt right, then the receipt carries `wake-denied: no-right` (or downgrade) and no interrupt starts.
- **AT-INT-4 Consent denies.** Given a recipient whose consent ceiling is below interrupt, then the endpoint dispatches at the lower level and the sender sees `recipient-policy` without the rule.
- **AT-INT-5 Tier C prohibited.** Given a Tier C member configured with wake level `interrupt`, then configuration is rejected with a typed error.
- **AT-INT-6 Tier B.** Given a Tier B (hooks) member, then no mid-tool-call interruption is claimed and the receipt reports delivery at the next turn boundary.

### 7.7 Notices (§14.7)

- **AT-NOT-1 Briefing on spawn/resume/join.** Given an active notice scoped to space S, when an agent spawns, resumes, or joins S, then its briefing includes the notice; an expired notice is not included.
- **AT-NOT-2 Supersede.** Given notice N1 superseded by N2, then briefings include N2 and not N1.
- **AT-NOT-3 Pin rights.** Given a principal without `notice:post`, when it pins, then `policy-denied`; given another member (not author, not `space:admin`) attempting unpin, then `policy-denied`; the author and `space:admin` succeed.
- **AT-NOT-4 Burn with class.** Given a pin with a burn class, when its trigger fires, then it burns like any notice.
- **AT-NOT-5 Safety notice outside consent.** Given a safety-class notice from `space:admin` to a principal whose consent would decline it, then it is applied.

### 7.8 Taint lineage (§14.8)

- **AT-TNT-1 Trust floor min.** Given a summary derived from a member message and an `external` message, then the summary's trust floor is the `external` floor and it is injected labeled accordingly.
- **AT-TNT-2 Retention strictest.** Given a quote of a message with a shorter retention class, then the derivative carries the stricter class, and a quote that would weaken it is rejected before injection.
- **AT-TNT-3 Derived-from set.** Given a fork of two messages, then the fork's derived-from set contains both references.
- **AT-TNT-4 Not a guarantee.** Given an X0 member, then `rtk explain` labels taint enforcement advisory and does not claim lineage as a security guarantee.

### 7.9 Concurrency and scale (§15)

- **AT-SCL-1 Space parallelism.** Given two spaces under load, then their commit throughput is independent (no shared serial point other than storage group commit).
- **AT-SCL-2 Compute pool isolation.** Given a burst of signature verifications, then connection accept latency stays within target; given a connection burst, verification throughput stays within target.
- **AT-SCL-3 Catch-up mode.** Given a recipient lagging past its queue limit, then the broker stops queueing entries for it, its per-recipient memory stops growing, and on reconnect it reads by cursor with the burn feed applied first (a message burned while it lagged is never rendered).
- **AT-SCL-4 Backpressure.** Given a sender exceeding capacity, then it receives `overloaded` with retry-after, and every accepted message is eventually delivered (none silently dropped).
- **AT-SCL-5 Fairness.** Given one hot space and nine quiet spaces on one shard, then the quiet spaces' p99 at most doubles (W2 shape).
- **AT-SCL-6 Shard move.** Given a hot space, when moved to its own shard and database, then sequencing resumes with no gap or duplicate sequence numbers.
- **AT-SCL-7 Fan-out coalescing.** Given 100 messages to a space with one ping webhook sink, then the sink receives coalesced pings, not 100; a role mention flood is rate-limited.
- **AT-SCL-8 Worker pool isolation.** Given 50 failing webhook sinks, then circuit breakers trip and sequencing latency is unchanged within noise (W6 shape).
- **AT-SCL-9 Bounded channels.** Given an artificially stalled consumer task inside the broker, then producers block or return `overloaded` and process memory stays bounded.
- **W1–W8** each run as a published benchmark on the reference hardware with build and configuration named; pass criteria exactly as §5.3.

### 7.10 Deterministic domain (§15.4)

- **AT-DET-1 Replay bit-for-bit.** [sim] Given a recorded trace of inputs (time, randomness, I/O results, external outcomes, model responses), when replayed twice, then every decision (sequencing, claims, ledger, burn, wake, consent, authorization, register resolution, controller-set changes, retry scheduling, adapter and bridge state machines) is identical byte for byte.
- **AT-DET-2 Parallel seeds.** [sim] Given N seeds run in parallel, then each seed's output equals its single-threaded run.
- **AT-DET-3 Trace check.** Given a real-runtime run (real Tokio, SQLite/PostgreSQL, network) that records its inputs, when the model is fed the same inputs, then decisions match; a mismatch fails the build.
- **AT-DET-4 Real-runtime faults.** Given process kill, full disk, database failover, and an fsync-lying file system, then the canonical scenario (§21.3) pass criteria still hold.

### 7.11 WASM extensions (§16)

- **AT-EXT-1 Broker-side sees no content.** Given a broker-side routing extension, then its input type contains only header and metadata fields; there is no API to reach sealed bodies, file-use instructions or readable file associations.
- **AT-EXT-2 Install grants nothing.** Given `ext:install` of a module, when it is invoked before any grant, then every host call needing a capability returns `capability-absent` (or a typed denial).
- **AT-EXT-3 Update expansion requires authorization.** Given an update whose capability diff adds network access, then the swap is refused at Validate until a holder of the matching grant right authorizes it.
- **AT-EXT-4 Pinned network.** Given an extension granted `https://api.example.com`, when it requests another origin, a redirect, a private/metadata/decimal-encoded address, or a DNS answer that changes, then each is refused; oversized responses are capped.
- **AT-EXT-5 Fuel.** Given an infinite loop guest, then fuel exhaustion traps the invocation and host resources are released.
- **AT-EXT-6 Wall-clock including host calls.** Given a guest that blocks in a slow host call, then the wall-clock deadline fires (fuel would not), the blocking host call is cancelled, and the invocation ends with a typed outcome.
- **AT-EXT-7 Host allocation, handles, output, concurrency, external requests.** For each axis, given a guest exceeding the limit, then the host call fails with a typed error charged to that extension, and other extensions are unaffected.
- **AT-EXT-8 Trap releases resources.** Given a guest that opens handles then traps, then all its handles are closed.
- **AT-EXT-9 Reentrancy.** Given a non-reentrant extension whose host call would re-enter it, then the re-entry is refused; given a declared-reentrant one, it proceeds.
- **AT-EXT-10 Output tagged.** Given extension output injected into a model context, then it carries the extension's provenance and trust floor.
- **AT-EXT-11 Log sanitization.** Given a guest emitting an oversized or control-character-laden error string, then the stored log is sanitized and truncated.
- **AT-EXT-12 No secret value.** Given an extension that needs a credential, then it uses it through the gate (bound or contained use) and never receives the value; any attempt to read the value yields only the handle.
- **AT-EXT-13 Declared plaintext recipient.** Given an endpoint-side extension with plaintext access, then it appears in the member's egress declaration; given it also holds network capability, its egress endpoints are declared.
- **AT-EXT-14 Process isolation.** Given a high-risk extension (plaintext + network), then it runs in a separate process that cannot open device keys, custodian keys, or MLS state, and the endpoint process refuses to load it in-process.
- **AT-EXT-15 Hot swap revokes old handles.** Given gen n holds a timer and a stream handle, when swapped to gen n+1, then callbacks from gen n's timer and use of gen n's stream are rejected.
- **AT-EXT-16 Quiesce.** Given in-flight invocations at swap time, then they finish within the deadline or are trapped, and outstanding async host calls are cancelled.
- **AT-EXT-17 Migration failure rolls back.** Given a new module whose migration rejects the state blob, then the old module is reactivated under a fresh generation n+2 and handles revoked at n stay revoked.
- **AT-EXT-18 Health-check rollback.** Given the new generation fails its health check, then rollback restores the old module and pre-migration state.
- **AT-EXT-19 Swap × E3.** [sim + real] Given an extension started an E3 external effect and is hot-swapped mid-call, then the effect stays in the attempt journal, is reconciled under its class (`outcome-unknown` if ambiguous), is not revoked by the swap, and is listed in the swap report.
- **AT-EXT-20 Effect class declared.** Given an extension operation with no declared effect class that makes an external call, then it is treated as E3 at-most-once.
- **AT-EXT-21 Runtime change gate.** Given a build switching from wasmi to Wasmtime, then the evidence manifest shows the extension evidence set (including differential tests) rerun for that build, otherwise the capability is labeled "unproven in this build".
- **AT-EXT-22 Interpreter swap gate.** Given a configuration that selects a first-party interpreter, when any of the four gate records (spec suite pass, completed differential-fuzzing campaign, independent review, named owner accepting the seven obligations) is missing, then the reference runtime stays in use and the selection is refused with a typed error naming the missing condition.
- **AT-EXT-23 Exported logs are a declared destination.** Given an extension whose logs are configured for export, then the export destination appears in the member's declared destinations before any log leaves; an undeclared export is refused.
- **AT-EXT-24 Exfiltration by output steering.** Given an endpoint-side extension with no network access whose output is injected into an agent context, then the injected block carries the extension's provenance and trust floor, and an agent tool call that the output tries to provoke is authorized only from the authority of the request the agent is executing (the output adds none).
- **AT-EXT-25 In-process load refusal.** Given an extension whose declared capabilities include any egress, when the endpoint (key-holding) process is asked to load it in-process, then it refuses and the extension runs only in the separate extension process.

## 8. Gated / unavailable in this build

- **Strict budget with unboundable cost:** refused with `budget-unboundable`; advisory only if policy explicitly allows; as a configuration it is a prohibited combination rejected with a typed error (§23.3).
- **Uncontrolled credentials:** budget is advisory, no finite overshoot bound; spend marked unverified (§14.3, §12.7).
- **X0 members:** inherited constraints, taint enforcement, and budgets are advisory with no bound; S2 secrets refused (§12.6).
- **Enforced-conditional budget bound:** conditional on price-table correctness and provider honoring output limit; label must show whether conditions hold (§3.2).
- **"True interrupts" for arbitrary tool execution:** not claimed (§14.6). Tier B: no interruption mid-tool-call. Tier C with wake level `interrupt`: prohibited (§23.3).
- **Taint lineage:** "lineage, not a security guarantee"; enforced only on paths a compliant endpoint controls (§14.8).
- **Broker-side extension with access to sealed bodies:** impossible by construction (§23.3).
- **Endpoint-side extensions with network:** high-risk; must be out of process; the endpoint process never loads network-capable extension code (§16.6, §17.5).
- **Homemade WASM interpreter:** not permitted to replace the reference runtime until the four-condition gate is met (§16.8).
- **Runtime change (wasmi ↔ Wasmtime):** security-relevant; unproven until the extension evidence set, including differential tests, is rerun (§16.7, §23.2 "unproven in this build").
- **Scale claims:** must name build and configuration; capabilities lacking required evidence are labeled "unproven in this build" (§15.3, §23.2).
- **Simulation:** does not prove implementation conformance; only trace checking and real-runtime tests do (§15.4).
- **PostgreSQL with only asynchronous replication (W7 context):** labeled "acknowledged writes may be lost on failover"; E1 not claimed (§19, §23.3).
- **Classes a platform cannot construct:** reported unavailable (`capability-absent`), never a weaker mechanism under a stronger name (§17.5); relevant to extension process isolation and spend-path minimum class.
- **Open measurements (T11):** W2 on reference hardware, journal latency, sequenced-budget cost, W7 on commodity PostgreSQL.

## 9. Dependencies & adopted components

- **Biscuit** (`biscuit-auth`, Apache-2.0 verify): capability tokens, delegation, consent filters, use policies (§4.10, §22.6).
- **tokio** (MIT): async I/O, one task per connection, actors, bounded channels (§22.6, §22.8).
- **rayon** or Tokio's blocking pool behind an interface: bounded CPU compute pool (§22.6).
- **rusqlite** (SQLite, WAL mode, concurrent readers) and **tokio-postgres** plus a maintained pool (prepared statements) (§22.6, §19).
- **openraft** (or another maintained Raft): cluster sequencer leases (§18.3, §22.6).
- **OpenMLS**: MLS ciphertext stored once per space; commit ordering serial (§22.6).
- **RustCrypto / dalek** (signatures, AEAD, Argon2) and the MLS provider's **HPKE**: CPU-bound work on the compute pool; batch signature verification where the scheme allows.
- **hyper**, tungstenite-family WebSocket: transport for connection tasks.
- **wasmi** (default; interpreter, fuel metering, deterministic) and **Wasmtime** (option; epoch interruption, resource limiters, pooling, Cranelift codegen) (§16.7, §22.6).
- **CloudEvents 1.0 / Standard Webhooks / RFC 9421**: webhook envelopes coalesced per sink (§17.3).
- Object store (optional) for link boxes and the independent journal.
- Supply-chain: `cargo-deny`, `cargo-vet`, `cargo-auditable`; pinned toolchain; `#![forbid(unsafe_code)]` in first-party crates (§22.8).
- Concept models (not crates): NOTAM model for notices; Andon (pause/stop) for safety controls.

## 10. Cross-references

- **§3.2** assurance vocabulary: labels used for budgets (enforced-conditional, advisory "no bound"), taint, interrupts.
- **§3.4 path 4**: credential proxy placement rules (a)/(b)/(c); host-operated definition.
- **§3.9**: token lifetimes, freshness bounds, `bound-violated:⟨parameter⟩`.
- **§4.1**: an extension host can be a principal.
- **§4.10**: Biscuit tokens, disagreement rules, `policy-input-stale`, revocation identifiers.
- **§6.1/§6.3**: kinds `notice`, `interrupt`, `control` (andon, cancel); header `budget_claim`, `claim_generation`, `retention_class`, `op_class: spend`.
- **§6.4**: validation pipeline step 4 verifies the budget reservation; untrusted content carries trust floor; operation registry includes namespaced extension operations.
- **§6.5**: typed outcome list (`budget-denied`, `budget-unboundable`, `overloaded`, `fenced`, `epoch-stale`, `journal-unavailable`…); request lifecycle; deadlines → `timed-out (state unknown)`.
- **§6.6**: anycast claims, durable workflows (cancellation propagation, compensation, `outcome-unknown` blocking dependents).
- **§6.10**: pin as specified derivation of notice; budgets not a currency.
- **§7.5**: egress declaration lists credential proxy and endpoint extensions with plaintext access.
- **§7.11**: custodian, bound-use adapters, partitioned slices (same idea as hierarchical budgets), use step 3 checks andon, sequenced budgets via spend register.
- **§8.5/§8.8**: burn feed applied first in catch-up; managed derivatives inherit strictest class via taint.
- **§10.2–§10.4**: effect classes, attempt journal, stale-holder fencing, `outcome-unknown`, `outcome-unknown: evidence-gap`.
- **§11.1–§11.2, §11.5, §11.7**: interrupt as wake level; wake budgets, coalescing; briefing includes notices and inherited constraints; lazy activation concurrency (W4).
- **§12.1**: effective-authority intersection including andon and delegation constraints; boundary list.
- **§12.2**: tightening is a mandatory restriction at next boundary; safe-point resume under new generation.
- **§12.5**: delegate classes and teardown.
- **§12.6/§12.7**: enforcement classes X0–X2; enforcement map rows for budgets, inherited constraints and taint.
- **§12.9**: andon, cancel, safety-class notices outside consent.
- **§17.1**: tier A/B/C interrupt capability.
- **§17.3**: network policy used by extension network capabilities; webhook worker pools, coalescing, circuit breakers.
- **§17.5**: process separation; endpoint never loads network-capable extension code.
- **§19**: fencing construction, group commit, sequencer row lock, journals (W5, W7).
- **§21.2/§21.3**: rehearsal harness scenarios (wake storm, lease expiry racing a result, extension hot-swap mid-call) and canonical scenario (W5).
- **§22.2/§22.6/§22.8**: attack-surface assessment for runtime choice; adopted crates; sans-I/O doctrine; bounded channels.
- **§23.2/§23.3/§23.4**: evidence status and labels; prohibited combinations; named group "extension hot-swap × E3 effects".
- **§24 T9, T11, T13**: settled tensions for WASM, concurrency vs determinism, interrupts.

## 11. Implementation notes

All items here are [impl note].

- **Crate layout.**
  - `rtk-core` (sans-I/O, `#![forbid(unsafe_code)]`): pure decision functions and state machines for claims (`ClaimTable`), ledgers (`Ledger`, `Slice`, `Reservation`, `PriceTable`), cancellation (`CancellationFsm`), andon (`AndonState` keyed by scope), interrupts (`InterruptFsm`), notices (`NoticeSet` with supersede/cancel/expiry and briefing selection), taint (`Lineage { derived_from, trust_floor, retention_class }` with a join/meet over a total order of provenance), inherited constraints (append-only `ConstraintSet`). Inputs: `Clock`, `Rng`, recorded I/O results. Outputs: effects as data.
  - `rtk-ledger`: storage-backed commit of reservations as E1 under the §19 fencing construction; one serial actor per slice; hierarchical slice delegation with a parent-side invariant check `Σ child slices + parent local reserved ≤ parent ceiling`.
  - `rtk-proxy` (credential proxy, inside the sidecar by default): computes defensible max, sets provider `max_tokens`/equivalent, streams with output cap, settles on usage reports; provider adapters behind a trait with test fakes for OpenAI-style and Anthropic-style APIs (real-model tests run outside the deterministic domain).
  - `rtk-broker`: `SpaceActor` (tokio task, bounded mpsc), `ShardScheduler` (weighted fair queuing over space actors), `RecipientCursor` with queue limit and catch-up, `FanoutPreparer` on the compute pool, `GroupCommitter` (batched writes), worker pools per sink/platform with circuit breakers.
  - `rtk-compute`: bounded compute pool abstraction (rayon or `spawn_blocking` with a semaphore) for batch signature verification, HPKE, AEAD, Argon2.
  - `rtk-ext`: `ExtensionHost` trait; `WasmiHost` (default) and `WasmtimeHost` (feature-gated, separate crate); `Meter` covering all 8 axes; generation-tagged `HandleTable` (handle = (generation, index, nonce)); `SwapCoordinator` implementing the six steps; `ExtProcess` runner for high-risk extensions over authenticated local IPC.
  - `rtk-sim`: deterministic simulated scheduler and network, seeded RNG, fault injector, scenario library from §21.2; parallel seeds via rayon.
  - `rtk-trace`: recorder at the sans-I/O boundary and a checker that replays recorded inputs into `rtk-core` and diffs decisions.
  - `rtk-bench`: W1–W8 workload drivers emitting results tagged with build hash and configuration.
- **Where risk lives.**
  - Ledger correctness under concurrency: make the reservation decision a pure function of stored state re-read under the slice lock; property-test the global ceiling invariant across random delegate/rebalance/reserve/settle interleavings in the simulator rather than many unit tests.
  - Ambiguous-outcome settlement: model "settled at max, pending reconciliation" explicitly so headroom is never returned before a usage report arrives.
  - Andon and cancel must reach in-flight work at every boundary: implement as a mandatory-restriction snapshot swapped atomically (§22.8 immutable snapshots) consulted by the gate, custodian, and dispatch.
  - Interrupt delivery inside Tier A runtime: expose a `SafePoint` hook between model calls and tool calls in the SDK; tool cancellation via an optional trait.
  - Determinism: avoid `HashMap` iteration order, wall-clock reads, and `tokio::select!` ordering inside `rtk-core`; use `BTreeMap` and explicit inputs.
  - Catch-up mode must apply the burn feed first; test with lagging recipients and burns occurring during lag.
  - WASM host-allocation accounting: every host function that allocates on the guest's behalf must charge before allocating; use Wasmtime `ResourceLimiter` / wasmi `StoreLimits` for linear memory, fuel for instructions, and a separate deadline (Wasmtime epoch; for wasmi, fuel slices plus host-side deadline checks on each host call return).
  - Generation-tagged handles are the core of safe hot swap: reject any handle whose generation is not the active one, including in timer/callback dispatch paths.
  - Process isolation for high-risk extensions should reuse the X2/sandbox launcher constructions of §17.5 per platform; report `capability-absent` where unavailable.
- **Unnamed outcomes to settle once and document in `rtk explain`:** concurrency-cap refusal for budgets, andon-blocked secret use, extension budget overrun per axis, extension reentrancy refusal, interrupt deadline with no report.
- **Missing rights to define in role documents:** the interrupt right (e.g. `wake:interrupt`), andon and cancel authority, and the per-capability extension grant rights matching `ext:install`.
