# Spec 07 (part 2): Sealed secrets — policy tail, carry modes, custodian classes, adapters, budgets, use, relay, lifecycle, limits, residual trust

Source: `context/PRD.md` lines 1613–1814 (§7.11, continuation). Cross-referenced definitions were resolved from Appendix B (lines 4973–5072), §3.9 (lines 339–420), §6.5 (lines 819–830), §6.13 (line 1167ff), §7.11 part 1 (lines 1410–1612), §12.6 (line 2400ff), §17.5 (line 3429ff), §21.2 (lines 3947–3958), §22.3 (lines 4123–4160), §23.2–§23.4 (lines 4265–4450) and Appendix G (line 5373ff). Everything not marked **[impl note]** is normative PRD content; PRD vocabulary and quoted strings are kept verbatim.

## 1. Scope

This range finishes the §7.11 **use policy** (the `relay`, `budget`, `expiry`, `reveal`, and `acknowledgment` fields, and the rule that there are no raw `sign`/`mac`/`decrypt` forms), then defines: the three ways to carry a secret (S1 carry, S2 use by reference in its bound and contained variants, S3 readable) and their assurance labels; the refusal of S2 toward X0 or SC-3 members; the custodian classes SC-1/SC-2/SC-3; the **bound-use adapter** contract (seven required parts) and its cryptographic variant (object, domain, output disposition, authority statement, decryption adapters); what is and is not enforced for **pass-through (MRA-4)** contained uses, including process forms and advisory scrubbing; the three **budget modes** (`none`, `partitioned`, `sequenced`) with slices, relay transfer, restoration, offline rules and what each count claims; the eight-step **`secret.use`** pipeline and the **use ledger**; **`secret.relay`** with policy intersection and budget transfer; the secret **lifecycle** (create via `generate`/`exchange`/`import`/import-from-another-device, rotate, revoke, burn, backups); gateway and bridge rules; what the host sees; two normative diagrams (use decision flow; S1 carry and S2 relay sequence); the stated **limits** (including the charged-channel scope of the ≤ Q_L bound); the **zero-trust table**; the **assume-breach** statement; and the complete list of **residual trust assumptions** (T-ROOT … T-ROTATE-WEDGE). Q_L, the leak ledger, Λ, MRA classes, twin gating, ORP, R-CONT and V themselves are defined in part 1 (lines 1410–1612) and are only cross-referenced here where this range relies on them.

## 2. Entities & data

### 2.1 Use policy — fields defined in this range (continuation of the part-1 list)

The use policy is a Biscuit token (§4.10), signed by the creator, attenuable (part 1, line ~1606). Part 1 defines its `bound`, `contained`, and `veiled` use entries. This range adds:

| Field | Values / shape | Rules |
|---|---|---|
| `relay` | to **exact principals or roles**, with a **maximum relay depth** | Checked by the relaying custodian on `secret.relay` ("checks `relayable`, the relay depth"). |
| `budget` | a **mode** (`none`, `partitioned`, `sequenced`); a **use count** where the mode has one; a **rate** | The rate is **required for every contained use** (§3.9). For `partitioned`: per-custodian **slices** naming the custodian key and slice size; slices sum to at most the count. |
| `expiry` | timestamp | **Always required.** A policy with no expiry is prohibited (§23.3). |
| `reveal` | `never` (**default**), `controller`, `human-recipient` | `controller`: the recipient's controller may display it on a user-verified device, in a ceremony (§20.1). `human-recipient`: S3 readable toward a human. |
| `acknowledgment` | `acknowledged: reveal-equivalent`; `acknowledged: reviewed-not-tested`; `accept-unevidenced-recovery` | Signed by the creator. Required: (a) every pass-through (MRA-4) use granted to an **agent** principal carries `acknowledged: reveal-equivalent`; (b) granting an **MRA-3** use to an agent needs `acknowledged: reviewed-not-tested`; (c) exceeding `unevidenced-live-values-per-slot` needs `accept-unevidenced-recovery`. A policy that grants a pass-through use to an agent without (a) is **refused**, "so nobody grants one believing it to be opaque." |
| adapter domain (key secrets) | exactly one adapter domain | Recorded in the use policy. A key secret (`signing-key`, `mac-key`, `decryption-key`, SSH keys) is bound to exactly one adapter domain. |
| policy generation | monotone integer per handle | Advanced on rotate; custodians use the newest generation they hold. |
| creation path + importer | `generate` / `exchange` / `import` (incl. import from another device) + importer principal | "Every secret records its creation path and its importer." |
| display fields | display name, kind, allowed uses with class, budget remaining (as custodian last knew), expiry, reveal-equivalent wording | Visible to members via the handle (part 1). Never to bridges/host. |

There are **no raw `sign`, `mac`, or `decrypt` forms** in any policy.

### 2.2 Carry modes

| Mode | What the carrier holds | What it can do | Assurance against the carrier's own model (label text) |
|---|---|---|---|
| **S1 carry** | An envelope sealed to the **final** user's custodian key. The carrier holds no key that opens it. | Deliver it. It cannot use it. | **Enforced**, cryptographically. The carrier could never read it. |
| **S2 use by reference, bound** | An envelope sealed to its own custodian key, usable only through bound-use adapters | Use it at the gate through the adapter's operations | Containment **enforced**. Opacity **by MRA class**: MRA-1 enforced by construction; MRA-2 enforced, probabilistically bounded (the p_f bound); MRA-3 enforced-conditional on reviewed non-reflection (T-DNR). All classes enforced-conditional on custodian class SC-1 or SC-2 and enforcement class X1 or X2 on the path of use. |
| **S2 use by reference, contained** | An envelope sealed to its own custodian key, usable in a contained form | Use it at the gate, in an allowed form, at an allowed destination | Containment **enforced**. Opacity **none**: reveal-equivalent against an agent that tries. Policy and pinning **enforced-conditional** on SC-1 or SC-2 and X1 or X2. |
| **S3 readable** | A value its endpoint may display, because `reveal` permits it | Anything | **Advisory, no bound.** "Directed not to read it" is an instruction, not a control. Offered for humans, and for agents whose controller chooses it, labeled in those words. |

Note (§22.3, line 4137): until the custodian protocol is reviewed, S2 carries evidence status `unreviewed` and cannot be labeled enforced-conditional. Labels above are the target claims, displayed only when evidence status permits (§23.2: enforced/enforced-conditional needs `rehearsed` + `implementation-tested` + `reviewed`).

### 2.3 Custodian classes (mirror controller separation, §12.9; constructions per platform in §17.5)

| Class | Definition | Label |
|---|---|---|
| **SC-1, separated** | The custodian is a different machine, an HSM, or a credential service that the agent's host cannot command except through the use API. | *Enforced.* |
| **SC-2, isolated on the same host** | The custodian runs as a different OS user, or outside a confinement the agent cannot leave; its keys are in a store that the agent cannot read; its only interface toward the agent's side is the use API over authenticated IPC (§4.9, §17.5). | *Enforced-conditional* on that isolation, as constructed for the platform. |
| **SC-3, co-located** | The agent's OS user can read the custodian's keys or memory. | *Not enforced.* The member's card says "secret custody: none," and S2 is refused. |

The custodian class is published in KT with the custodian key (part 1 / §4.1). The custodian exposes two separate APIs: the **use API** and the **ingest API** ("separate from the use API").

### 2.4 Bound-use adapter (general HTTP)

A reviewed component that turns a credential into a closed set of typed operations. It is a security protocol (P4). Fields / required parts:

1. **Closed operation set.** For an HTTP service, per operation: a fixed **method**; a fixed **origin** (with certificate validation, and a **pin** where the service publishes one); a **URL template** whose only variable parts are **typed path parameters**. No free-form path, no free-form header, no free-form body.
2. **Typed parameter schema.** Types, lengths, enumerations, patterns. **No parameter may be**: a URL, a header name, a template, a reference to any secret, or a field the destination is documented to echo into a response together with the credential.
3. **One credential placement.** Exactly one place the adapter defines (a header, a signature, a TLS client key); never a place the agent's parameters can influence.
4. **Transport rules.** No redirects. Network policy of §17.3 applies. Responses are size-capped.
5. **Typed response projection.** Output schema; only allow-listed fields of declared types and bounded lengths return to the agent. A response that does not match the schema becomes **one fixed typed error**. Raw error bodies never return. The projection also drops every field the destination documents as reflecting request headers or credentials.
6. **Reflection declaration** (per operation): the destination, as documented, does not return the credential or any function of it through the projected fields, and does not expose an operation that compares the credential with agent-supplied data. Reviewed with the adapter; checked in the harness against a fake of the destination's documented API (§21.2). It is a statement about a third party's behavior. Not a condition on opacity for MRA-1 (key-bound) or MRA-2 (twin-gated reads); for other bearer operations (MRA-3) it survives as the reviewed residual **T-DNR**; if the destination violates it, opacity fails for that adapter and the condition is **named in the label**.
7. **What leaks anyway, stated.** Success or failure, timing, and the projected fields are visible to the agent. Because the agent cannot choose how the credential combines with its inputs, these signals carry information about the destination's state and not about the credential's bits, at the operation's MRA class guarantee (MRA-1 by construction; MRA-2 bounded against a non-colluding, identity-blind destination; MRA-3 conditional on reviewed non-reflection, T-DNR).

Additional per-adapter state: `adapter-id`; **evidence status** (`unreviewed` until an independent review is recorded, §22.3); per-operation MRA class (part 1); capability identifier `secret.adapter.<id>` (§23.4).

### 2.5 Cryptographic bound-use adapter

**A key is never a raw oracle.** A cryptographic adapter fixes everything a raw `sign`/`mac`/`decrypt` would let the agent choose:

- **Object** — the gate constructs the signed/MACed object from typed fields in a fixed format. Named examples (each a distinct domain):
  - git commit object: tree ID, parent IDs, message, author **fixed to the principal**;
  - `sshsig` signature with a fixed namespace naming one verifier;
  - JWT with fixed issuer, audience, `typ`, and key ID, claims drawn from a typed schema, and an expiry no later than the policy allows;
  - webhook signature in the **Standard Webhooks** format over a payload the gate builds for one named sink;
  - SSH user-authentication signature over a session the gate's own SSH client opened to a **pinned host key**;
  - (output-attached example) a request signature such as **AWS SigV4**.
- **Domain** — each key bound to exactly one adapter domain, recorded in its use policy. A key bound to git commit signing cannot sign a JWT, an SSH authentication, or any other format (cross-protocol forgery excluded by construction).
- **Output disposition** — either `returned` to the agent, where the adapter declares the output public by design (a commit signature), or `attached` by the gate to an effect the gate itself performs and **never returned** (AWS SigV4 request signature, SSH authentication, webhook signature).
- **Authority statement (what the agent gains)** — within the domain, the agent can obtain signatures or MACs over **any object it can describe in the typed fields**. That **is** the key's authority within that domain, and the handle states it plainly, e.g. *"Can sign any git commit as ⟨principal⟩."* It does not yield the key: queries do not reveal key material because the adopted signature and MAC schemes are secure against chosen-message attack.
- **Decryption adapters**:
  - accept only formats secure against chosen-ciphertext attack: `age`, HPKE, OpenPGP **with integrity protection required**;
  - collapse **every** failure to one `decrypt-failed` outcome;
  - may constrain ciphertext provenance: signed by a named sender, or taken from a named space;
  - plaintext disposition: if returned to the agent, the adapter is a **read right over everything encrypted to that key**, and the handle says so; otherwise the plaintext goes only to a destination the adapter names.
- **Budgets** apply per operation, like any use.

### 2.6 Contained (pass-through, MRA-4) use

An unchanged tool, or the agent itself, sends requests with an unrestricted method, path, query, and body to a pinned origin and receives unprojected responses. Forms (from part 1): `http-header`, `http-basic`, `form-fill`, `env`, `file`, `stdin`.

- **Pinning tuple** (enforced-conditional): exact origin after normalization; optional method and path-prefix constraint; the named header or field; the network policy; no redirects.
- **Enforced-conditional (SC-1 or SC-2 and X1 or X2)**, the complete list: containment; the form and destination pinning (tuple above); the budget; revocation and expiry; andon.
- **Not enforced: opacity.** The destination receives the value, and an agent that can choose request bodies, paths within the allowed prefix, or a process's inputs can usually make the value come back in some form.
- **Rates** bound how fast a contained use can be probed or exercised. They do not bound extraction, because one use can return the whole value.
- **Process forms** (`env`, `file`, `stdin`), two cases:
  1. **Veiled local execution** — the process genuinely needs the value locally; it runs in a no-egress, no-persistent-write cell (veiled use, part 1); the value never leaves that cell except through charged release.
  2. **Pass-through (MRA-4) network tools** — the tool only needs the credential to call a network service; the tool's own process holds a **per-run placeholder** and never receives the value; the sidecar substitutes the credential toward the pinned origin.
  - A process invocation becomes a **bound** use (MRA-1…MRA-3) only when registered as an adapter: whole invocation templated from typed parameters, no agent-controlled input reaches it, output projected through a schema.
- **Scrubbing (advisory)** — responses, stdout, stderr, and files the agent reads back are scanned for the value and its common encodings (base64, hex, URL encoding). Every match is replaced by the handle and recorded as `secret-echo-detected`. Scrubbing catches accidents. It does **not** catch transformation, and it is never presented as protection against an agent that tries.

### 2.7 Budget

| Field | Meaning |
|---|---|
| `mode` | `none` \| `partitioned` (default for counted secrets) \| `sequenced` |
| `count` | total uses (absent for `none`) |
| `rate` | per custodian; required for every contained use; display shows aggregate = sum of custodians' rates |
| `slices[]` (`partitioned`) | `{slice ID, custodian key, size}`; Σ size ≤ count; each slice held by exactly one custodian key named in the policy |
| `spent counter` (per slice, custodian-local durable) | decremented **before** each use; bound to a hardware monotonic counter where the custodian has one |
| use stamp (`partitioned`) | `(slice ID, ordinal)` |
| spend register (`sequenced`) | a register (§6.13) in the space where the secret was created, restricted to the secret's recipient custodians, written only by conditional writes; one slot per use |
| register slot (`sequenced`) | the slot a winning conditional write reserved |

A secret sealed to several recipients under `partitioned` **states each recipient's slice** in the policy.

**What the count claims (assurance labels, normative):**

| Mode | Claim | Failure that can re-spend | How it is **verified** |
|---|---|---|---|
| `none` | No count; expiry and the per-custodian rate apply. | — | — |
| `partitioned` | **Enforced-conditional** at SC-1 or SC-2 on the custodian's state not being rolled back without detection. | An undetected rollback (for example a virtual-machine snapshot on a host without a hardware counter) can re-spend uses. | Every use is recorded in the sequenced use ledger with its ordinal, so a repeated ordinal is visible to the creator and the recipients, and it makes the space `contradicted` (§7.7). |
| `sequenced` | **Enforced-conditional** on the sequencer not equivocating. | A sequencer that shows two custodians different orders can let both win the last slot. | Checkpoint comparison detects the fork, and two winning reservations for one slot make the space `contradicted` (§7.7). |

- **Restoration and `sequenced`:** restoration does not matter — the register in the space is the authority, not the custodian's state.
- **Which mode to choose** (shown to the creator): `partitioned` works offline and does not depend on the sequencer, at the cost of splitting the count in advance. `sequenced` shares one count among many custodians, at the cost of needing the sequencer for every use.

### 2.8 Use request and use ledger

- **Use request**: `secret.use{handle, use, parameters}`, carried inside the request the agent is executing.
- **Gate**: the tool gateway, credential proxy, or sandbox launcher of §12.6.
- **Use ledger entry** (a **sealed control message** visible to the secret's creator and recipients): `handle`, `use`, `destination`, `slice ordinal` or `register slot`, `time`, `outcome`, and for contained uses the mark `reveal-equivalent`. Refused attempts at the policy step (`secret-use-denied`) are also recorded (flowchart). Relays and transfers are recorded (sequence diagram).
- **Attempt journal record** (E2/E3 only, §10.3): handle ID and operation, **never the value**; written into the independent journal.

### 2.9 Relay request and child envelope

- **Request**: `secret.relay{handle, to, uses?, narrowing?}`; needs right `secret:share`.
- **Child secret message**: new envelope **re-sealed** to the recipient's custodian key; use policy = original policy **intersected** with the relayer's narrowing; budget = a **partitioned** slice of the transferred size naming the new custodian key; relay depth incremented [impl note: depth accounting is implied by "relay depth" checks].

### 2.10 Secret record (lifecycle)

- handle ID (stable across rotations), policy generation, creation path, importer, envelope(s), use ledger, revocation/burn state.
- Origin paths: `generate`, `exchange`, `import`, **import from another device** (S1-style message sealed to the agent's custodian key from KT).

### 2.11 Gateway custodian, bridge placeholder, host-visible metadata

- Gateway custodian (R1): the gateway operator holds every value it uses for its delegates; the gateway's declaration says so (§3.7, path 4).
- Bridge placeholder text: *"A sealed secret was shared here. Open it in a native client,"* with a locator. This metadata is listed (§17.6).
- Host-visible: message of kind `secret` sent; its size bucket; coarse attempt metadata of uses that are E2 or E3 effects (§10.3); for a sequenced budget, that `state` writes occurred; per-commit V authorizations and anchored heads (operator-run by default); the deployment's sequenced fingerprint-to-lineage register structure (not the values). **Never**: value, display name, use policy, budget, destination.

### 2.12 Use passport (zero-trust table)

Caller-bound proof: the attested cell key signs request, nonce, policy clause (part 1 adds attestation); validated by the custodian against the owner-signed policy; **single-use per use**; no cross-use caching beyond policy TTL; the custodian re-derives admission, charge, and Λ every time.

### 2.13 Residual trust assumption registry

Named residual trust assumptions ("nothing silent"); [impl note] model them as named conditions usable in labels, `explain` output, and harness scenario expectations: T-ROOT, T-CODE, T-SIDE, T-CRYPTO, T4, T-GATE, T-AF (with T-ID-SCHEME), T-REVOKE / T-RP, T-MEM / T-CELL, T-HUMAN, T-META, Cross-slot identity, T6, T-DNR, T-ENTROPY, T-ORP-CHANNEL, T-ROLE-SIGNAL, T-TWIN-DOS, T-SWAP-HEURISTIC, T-PROJ-ENTROPY, T-IMPORT-ORACLE, T-VSET-EQUIV, T-PROV-COARSE, T-DEPLOY-FORK, T-DEATH-PROBE, T-ROTATE-WEDGE. Full text in §6.5; stated limits in §6.2; zero-trust table in §6.3; assume-breach in §6.4.

## 3. Typed operations

Typed outcome strings that appear in this range or are named by its diagrams: `unsupported-for-recipient`, `decrypt-failed`, `secret-echo-detected` (ledger record, not a failure), `secret-use-denied`, `policy-denied`, `secret-budget-exhausted`, `secret-budget-unreachable`, space state `contradicted`, evidence status `unreviewed`, use mark `reveal-equivalent`, acknowledgments `acknowledged: reveal-equivalent`, `acknowledged: reviewed-not-tested`, `accept-unevidenced-recovery`. Related outcomes from the §6.5 catalog that the paths below can surface: `cas-conflict`, `journal-unavailable`, `epoch-stale`, `capability-absent`, `fenced`. From part 1: `secret-use-denied: outside adapter`, `bound-violated:Q_L`, `twin-not-distinct`, `orp-reflection-suspected`, `issuance-aborted`, `secret-budget-zero-veiled-refused`.

### 3.1 `policy.create` / seal a secret with a use policy (creator endpoint)

- **Inputs**: value source (creation path), recipients (custodian keys from KT), use policy fields (§2.1).
- **Rights**: `secret:create` (§12.1 role rights).
- **Preconditions / refusals** (all "refused"; PRD gives §23.3 prohibited-combination status rather than a distinct string — see [impl note] at end of this subsection):
  1. no `expiry` → refused (§23.3 "A secret use policy with no expiry");
  2. a contained use with no `rate` → refused (§23.3);
  3. a pass-through (MRA-4) use granted to an agent principal without creator-signed `acknowledged: reveal-equivalent` → refused;
  4. an MRA-3 use granted to an agent without `acknowledged: reviewed-not-tested` → refused (needs it);
  5. a replacement exceeding `unevidenced-live-values-per-slot` without `accept-unevidenced-recovery` → refused (part 1 R-CONT);
  6. a count with more than one custodian without stating slices or `sequenced` → refused (§23.3);
  7. `partitioned` slices summing to more than the count → refused [derived from "the slices sum to at most the count"];
  8. a key secret bound to more than one adapter domain → refused (§23.3);
  9. any raw `sign`, `mac`, or `decrypt` form → no such form exists; refused (§23.3);
  10. a decryption adapter over a format not secure against chosen-ciphertext attack, or with distinguishable errors → refused (§23.3);
  11. a bound use labeled opaque before its adapter and reflection declaration are reviewed → prohibited (§23.3, §22.3).
- **Outcome on success**: secret message of kind `secret` with envelope HPKE-sealed to recipients' custodian keys, signed policy; records creation path and importer.
- [impl note] Surface policy-validation refusals as `policy-denied` with a machine-readable reason naming the violated rule (e.g. `policy-denied: missing-expiry`, `policy-denied: contained-use-without-rate`, `policy-denied: missing-reveal-equivalent-ack`, `policy-denied: count-without-slices-or-sequenced`). The PRD names no dedicated strings; keep reason codes stable.

### 3.2 Deliver an S2 secret to a member

- **Precondition**: recipient member at enforcement class X1/X2 and custodian class SC-1/SC-2 (space minimum: receiving S2 requires X1 and SC-2 at least, §12.6 line 2420).
- **Outcome**: if recipient is X0 or SC-3 → creator's endpoint refuses with **`unsupported-for-recipient`** and **offers S1** (if the member only carries it onward) **or S3 (labeled)**.

### 3.3 `secret.use{handle, use, parameters}` (gate → custodian use API)

- **Caller**: the gate (tool gateway, credential proxy, sandbox launcher, §12.6) on behalf of the agent's executing request, carrying a single-use use passport.
- **Rights**: effective authority for the operation the use serves (§12.1), including effect class, approvals, budget, andon. Capability tokens for rights that use or relay secrets live at most 1 hour (§3.9).
- **Pipeline** (custodian, in order; normative 8 steps, plus the class check from the flowchart):
  0. Path check: enforcement class X1 or X2 on this path **and** custodian class SC-1 or SC-2. Else **refuse** ("S2 secrets are never used at X0 or SC-3").
  1. **Handle live**: not expired; not revoked (against the revocation feed within its bound, §3.9); not burned. Else "Refuse with a typed outcome."
  2. **Policy check**:
     - bound use: adapter (reviewed — flowchart), operation allowed, parameters valid against the adapter schema and the creator's constraints;
     - contained use: form and destination, after normalizing the destination exactly as the network policy of §17.3 does; the network policy itself; reveal-equivalent acknowledged for agents.
     - Fail → **`secret-use-denied`**; the refused attempt is recorded in the use ledger. (Part 1: requests outside an adapter's closed grammar → `secret-use-denied: outside adapter`.)
  3. **Authority**: caller's effective authority for the operation (§12.1): effect class, approvals, budget, andon state. Fail → **`policy-denied`**.
  4. **Journal**: if the operation is E2 or E3 (§10.3), journal the attempt in the independent journal with the handle ID and the operation, never the value. (Journal unreachable → refused; §23.3 row "secret use … without journal reachability"; [impl note] `journal-unavailable`.)
  5. **Spend** one unit: partitioned decrement, or a sequenced reservation that must win before continuing. Fail → **`secret-budget-exhausted`** (no use left / no slot) or **`secret-budget-unreachable`** (sequencer unreachable).
  6. **Perform**: bound → adapter builds and sends the whole request or object, places the credential once, follows no redirect; pass-through (MRA-4) → substitute the credential inside the gate toward the pinned origin (tool process holds only a placeholder); veiled local execution → provision the value into the no-egress cell.
  7. **Return**: bound → only the adapter's typed projection (non-matching response → the one fixed typed error); contained → response or output after advisory scrubbing, recording any match as **`secret-echo-detected`**, with the handle in place of every match.
  8. **Record** the use in the use ledger (handle, use, destination, slice ordinal or register slot, time, outcome, `reveal-equivalent` mark for contained).
- **Outcomes**: success (projection / scrubbed response / cell provisioned) | refuse at class check | typed not-live refusal | `secret-use-denied` | `policy-denied` | `journal-unavailable` [via §23.3] | `secret-budget-exhausted` | `secret-budget-unreachable` | `decrypt-failed` (decryption adapters) | adapter's fixed typed error (schema mismatch). Side records: `secret-echo-detected`; ledger entry; attempt-journal record.
- [impl note] The PRD does not name the not-live outcome or the use-time X0/SC-3 refusal string. Suggest `secret-use-denied: expired` / `: revoked` / `: burned` and `unsupported-for-recipient` respectively, keeping the §6.5 catalog closed. Flag to lead for confirmation.

### 3.4 Partitioned spend (custodian-internal)

- Precondition: slice has a use left; revocation feed within freshness bound (also when offline).
- Effect: durably decrement spent counter **before** the use; stamp `(slice ID, ordinal)`; bind to hardware monotonic counter if present.
- Outcome on empty slice: `secret-budget-exhausted`.
- Offline with stale feed: no use [impl note: refuse as not-live, since the revocation check of step 1 cannot be satisfied].

### 3.5 Sequenced reserve (custodian → spend register)

- Conditional write reserving the next slot in the spend register (§6.13) in the creating space.
- Perform only after the write is **sequenced** and **resolves as the winning write for its slot**.
- Sequencer unreachable → do not use: **`secret-budget-unreachable`**.
- Lost race → writer's endpoint sees `cas-conflict` (§6.13) [impl note: retry on the next slot until count exhausted, then `secret-budget-exhausted`].
- Two winning reservations for one slot (sequencer equivocation detected by checkpoint comparison) → space becomes **`contradicted`** (§7.7).

### 3.6 `secret.relay{handle, to, uses?, narrowing?}`

- **Rights**: `secret:share` (high-risk right withheld during a recovery window, §4.6 line 502).
- **Custodian checks**: `relayable` to `to` (exact principals or roles); relay depth ≤ maximum; recipient's custodian class (SC-1/SC-2 for S2); recipient's consent; revocation; expiry; for partitioned, relaying custodian's slice ≥ `uses`.
- **Effects** (on pass): transfer budget as the mode requires — partitioned: **durably reduce own slice by `uses` before emitting the child**; sequenced: **reserve `uses` in the spend register and wait for the win**, then child gets a partitioned slice of that size; **re-seal** the value to the recipient's custodian key; emit a **new secret message** whose policy = original ∩ narrowing; record the relay and the transfer in the use ledger.
- **Outcomes**: success (child secret message) | "Refused with a typed outcome" on any failed check or slice smaller than requested. Refusals to cover: widening the policy; adding a contained use to a bound-only secret; beyond depth; more uses than slice holds; recipient at X0/SC-3 (`unsupported-for-recipient`); no consent; not relayable to that principal; expired/revoked.
- A relay can never widen a policy **because the policy is an attenuable token**; in particular it can never add a contained use to a secret that allowed only bound uses. The value moves from custodian to custodian and never passes through either model.
- [impl note] Suggested strings: `secret-use-denied: not-relayable`, `secret-use-denied: relay-depth`, `secret-use-denied: widening`, `secret-budget-exhausted` (slice too small), `declined-by-recipient-policy` (no consent, §6.5), `unsupported-for-recipient` (class). Confirm with lead.

### 3.7 S1 carry forward

- Carrier forwards the envelope **unchanged** inside a message to the final user. The final custodian verifies the creator's policy signature and the custodian key's KT entry. The carrier cannot open it (no key).
- **Strongest form** (relative to S2 relay): the creator seals to the final user directly (S1), and each carrier only forwards an envelope it cannot open.

### 3.8 Create

- Containment starts when the value is sealed, and Ratatoskr does not extend it backward over how the value arrived. There are three creation paths, **from strongest to weakest**: `generate`, `exchange`, `import`.
- **`generate`**: custodian generates the value (signing key pair, random token to register with a service) and exports only the public part or a registration request. **The value never exists outside the custodian.**
- **`exchange`**: custodian performs issuance itself (OAuth authorization-code exchange, token-minting call to the issuer) through the network policy. **The value is seen by the issuer and the custodian, and by nothing on the agent's side.**
- **`import`** via **`rtk secret put`**: connects directly to the custodian's **ingest API** (separate from the use API) and hands it the value; the endpoint process never receives it. Value source: controlling terminal with echo off, stdin, or a file. **Never** a command-line argument (refused), because argument lists are visible to other processes and land in shell history. Output names who saw the value before sealing for the path used: the `rtk` process (zeroizing buffer), the terminal and scrollback where echo was not off, whatever process produced stdin, the file and its backups, any process that can inspect the `rtk` process. On a host where an agent runs unconfined as the same OS user, `rtk` says the import is visible to that agent and recommends `generate`, `exchange`, or an import from another device.
- **Import from another device**: human's native device seals the value directly to the agent's custodian key taken from KT and sends it as an S1-style message. The value never touches the agent's host outside the custodian. This is **the recommended way** for a human to give an agent a credential the human already has (and what `rtk` recommends alongside `generate`/`exchange`).
- **From a bridge**: only through a sealed drop box opened on a native or local-decryptor path (§13.5), because a value typed into a chat platform has already been read by that platform.
- All paths: record creation path and importer; opacity never claimed toward the importer.

### 3.9 Rotate

- New value, same handle ID, new policy generation. Use counts do not carry over unless the new policy says so. Bit budgets follow R-CONT (non-independent rotation keeps lineage and spent bits).

### 3.10 Revoke / burn

- Revoke: compliant custodians stop further uses within the revocation feed's freshness bound.
- Burn: deletes the envelope from compliant copies (§8).
- Neither un-discloses. If (a) the secret ever allowed a contained use to an agent, (b) a use ever reached a destination that echoes, (c) a scrubbing match was recorded, or (d) the secret was ever S3 → creator is told to **rotate the credential at its source**; `rtk explain secret` states this in those words.

### 3.11 `rtk explain secret`

- States rotate-at-source advice per §3.10; contains only the handle, never the value (§21.2).

### 3.12 Backups

- Custodian keys excluded from endpoint backups unless user opts in → wrapped under the recovery key (§7.9). Partitioned slices are **never** backed up.

### 3.13 Restoration detected (custodian)

- On detecting its own restoration (§4.6): **discard every slice it holds**.

### 3.14 Bridge render

- Bridge receives none of: envelope, value, handle, display name, kind, policy. Renders placeholder text with a locator. Secrets excluded from bridged threads.

## 4. State machines

### 4.1 Use decision flow (normative flowchart, lines 1702–1728)

| # | State / check | Pass → | Fail → |
|---|---|---|---|
| T | X1/X2 on path **and** SC-1/SC-2? | L | `RX` "Refuse. S2 secrets are never used at X0 or SC-3" |
| L | Handle live (not expired, not revoked within feed bound, not burned)? | K | `RL` "Refuse with a typed outcome" |
| K | Bound or contained? | bound → PB; contained → PC | — |
| PB | Adapter reviewed, operation allowed, parameters valid against adapter schema and creator's constraints? | A | `RP` `secret-use-denied`; refused attempt recorded in the use ledger |
| PC | Form and normalized destination allowed, network policy passes, reveal-equivalent acknowledged for agents? | A | `RP` `secret-use-denied`; recorded |
| A | Effective authority, approvals, budget, andon hold now? | J | `RA` `policy-denied` |
| J | Operation E2 or E3? | yes → JW (journal attempt with handle ID, never value) → BU; no → BU | — |
| BU | Partitioned slice has a use left, or sequenced reservation won its slot? | SUB | `RB` `secret-budget-exhausted` or `secret-budget-unreachable` |
| SUB | Perform | bound → AD (adapter builds whole request/object, places credential once, no redirect) → PJ (return only typed projection); contained → CS (custodian substitutes inside gate toward pinned origin (MRA-4), or provisions no-egress cell (veiled)) → SC (advisory scrub; record echo; mark reveal-equivalent) | — |
| UL | Record in sealed use ledger with ordinal or slot | R | — |
| R | Return result to the model, handles in place of any match | end | — |

### 4.2 Partitioned slice

States: `held(n_left)` → per use `decrement-durable` → `held(n_left−1)` … → `exhausted`. Transitions: `relay(k)`: `held(n)` → `held(n−k)` (durable) → child emitted; `restoration-detected`: any → `discarded`; `offline`: spending allowed only while revocation feed fresh.

### 4.3 Sequenced reservation

`requested` → (`sequencer-unreachable` → refuse `secret-budget-unreachable`) | `write-submitted` → `sequenced` → `won` → perform | `lost` (`cas-conflict`) → retry next slot or `secret-budget-exhausted`. Fork evidence (two winners for one slot) → space `contradicted`. Custodian restoration has no effect on this machine (the register in the space is the authority, not the custodian's state).

### 4.4 Relay (normative sequence diagram, lines 1730–1749)

S1 carry: `C` → `A`: secret message with envelope sealed to BC's custodian key from KT → `A` → `BC`: forward unchanged → `BC` verifies creator's policy signature and the custodian key's KT entry.

S2 relay: `C` → `AC`: envelope sealed to AC, policy relayable to B, with AC's budget slice → `A` → `AC`: `secret.relay` to B with uses and optional narrowing under `secret:share` → `AC` checks relayable and depth, B's custodian class, B's consent, revocation, expiry →
- alt any check fails, or AC's slice < uses requested: `AC` → `A`: refused with a typed outcome;
- else: `AC` durably reduces its slice by transferred uses, or reserves them in the spend register and waits for the win → `AC` → `BC`: new envelope sealed to BC, policy = original ∩ narrowing, budget = transferred partitioned slice → `AC` records relay and transfer in the use ledger.

### 4.5 Secret lifecycle

`created(path ∈ {generate, exchange, import, import-from-device})` → `live(gen g)` ⇄ `rotated → live(gen g+1)` → `revoked` (uses stop within feed bound) → `burned` (envelope deleted from compliant copies). `expired` reachable from `live`. Rotate-at-source advisory flag set if any of the four disclosure conditions (§3.10) ever held; sticky.

### 4.6 Adapter evidence status

`unreviewed` → (independent review recorded, §22.3) → `reviewed`. Opaque label available only in `reviewed`. Harness detection of a reflection-declaration violation → reported as a **broken condition**; opacity fails for that adapter; condition named in the label.

### 4.7 Space verification

Repeated `(slice ID, ordinal)` in the use ledger, or two winning reservations for one spend-register slot → space `contradicted` (§7.7).

### 4.8 Carry mode selection at delivery

recipient ∈ {X1,X2} × {SC-1,SC-2} → S2 allowed; else → `unsupported-for-recipient`, offer S1 (carrier only) or S3 (labeled).

## 5. Defaults & bounds

| Parameter | Default | Bound | Source |
|---|---|---|---|
| `reveal` | `never` | — | this range |
| Budget mode for counted secrets | `partitioned` | — | this range |
| `expiry` | none (must be stated) | always required | this range; §23.3 |
| Secret-use rate | none (the creator states one) | required on every contained use; **no upper bound** (a rate bounds only probing speed) | §3.9 |
| Max relay depth | creator-stated | — | this range |
| Slices | creator-stated | Σ slices ≤ count; each slice to exactly one custodian key | this range |
| Revocation-feed freshness for a secret use | 5 minutes | at most 15 minutes | §3.9 |
| Capability token lifetime for rights that use or relay secrets | 1 hour | at most 1 hour | §3.9 |
| `unevidenced-live-values-per-slot` | 2 | at most 2 | §3.9 |
| `orp-monitor-cadence` (AF5) | 5 minutes | at most 15 minutes | §3.9 |
| Residual-security margin `M` | 80 bits | at least 64 bits | §3.9 |
| `N_try` (whole-value candidate comparisons, Tier-L, per lineage lifetime) | 5 | at most 10 | §3.9 |
| `Q_L` | L_ℓ (48 Tier H at M=80; H_ℓ − M Tier M; 0 Tier L) | ≤ L_ℓ = max(0, min(48, H_ℓ − M)); never rises | §3.9, part 1 |
| Per-lineage recovery | — | ≤ 2^(Q_L − H_ℓ) ≤ 2^−M | §3.9 |
| Slot recovery | — | Σ_live 2^(spent − H) ≤ 2^(1−M) | §3.9 |
| V quorum | 1 operator-run V (bootstrap exception; dependent guarantee unavailable and labeled) | k_ind > n_ind/2, n_ind ≥ 1, or hardware monotonic counter outside operator control | §3.9 |
| Gate-minted authority lifetime (issuer supports expiry) | 24 hours | at most 7 days | §3.9 |
| Twin detection bound | — | P[m bits first] ≤ p_f (2^−m for near-uniform compared fields, collision entropy H2 ≥ m) | part 1, T-PROJ-ENTROPY |
| T-DNR breach | — | up to log2(projected alphabet) credential bits per call | this range |
| Online guessing (whole-value comparison) | — | recovery ≤ N_try · 2^−H | this range |
| T-IMPORT-ORACLE | — | recovery ≤ N_import · 2^−H ≤ N_import · 2^−M (deployment-global, Sybil-resistant budget) | this range |
| T-DEPLOY-FORK | — | aggregate exposure ≤ n · Q_L over n unfederated deployments | this range |
| Host rollback | — | never undetected rollback beyond one window | assume-breach |
| Response size | adapter-defined | capped (bound adapters) | this range |
| Projected fields | adapter-defined | declared types, bounded lengths | this range |
| JWT expiry (crypto adapter) | — | no later than the policy allows | this range |
| W8 performance | — | p99 use overhead < 5 ms vs. same request without a secret, for bound and contained uses with `none` or `partitioned` budgets; sequenced overhead measured and published; scrubbing/projection cost published per response size (200 agents × 5 uses/s via SC-2, 20 sequenced secrets) | §15.3 workload W8, line 3066 |

## 6. Invariants & MUST rules

### 6.1 MUST rules

Use policy and acknowledgments
1. Every use policy MUST carry an `expiry`; a policy without one is refused.
2. Every contained use MUST carry a `rate`; a contained use without one is refused.
3. `reveal` MUST default to `never`.
4. `reveal: controller` MUST display only on a user-verified device, in a ceremony (§20.1).
5. Every pass-through (MRA-4) use granted to an agent principal MUST carry `acknowledged: reveal-equivalent`, signed by the creator; otherwise the policy is refused.
6. Granting an MRA-3 use to an agent MUST require `acknowledged: reviewed-not-tested`.
7. Exceeding `unevidenced-live-values-per-slot` MUST require `accept-unevidenced-recovery`.
8. No raw `sign`, `mac`, or `decrypt` operation exists; a key secret (`signing-key`, `mac-key`, `decryption-key`, SSH keys) MUST be usable only through a cryptographic bound-use adapter.
9. Each key secret MUST be bound to exactly one adapter domain, recorded in its use policy; using it through another adapter is refused.

Carry modes and classes
10. An S2 secret MUST NOT be delivered to a member at X0 or with an SC-3 custodian; the creator's endpoint refuses with `unsupported-for-recipient` and offers S1 (if the member only carries it onward) or S3 (labeled).
11. An S2 secret MUST NOT be used at X0 or SC-3 on the path of use.
12. An S1 carrier MUST hold no key that opens the envelope; it forwards the envelope unchanged.
13. The final custodian MUST verify the creator's policy signature and the custodian key's KT entry before accepting an S1 envelope.
14. S3 MUST be labeled "Advisory, no bound." and the "Directed not to read it" instruction MUST never be presented as a control.
14a. S3 is offered for humans, and for agents only whose controller chooses it, labeled in those words.
15. An SC-3 member's card MUST say "secret custody: none," and S2 MUST be refused for it.
16. A custodian class MUST be reported only through a construction the §17.5 platform table lists.

Bound-use adapters
17. A bound-use adapter MUST carry evidence status `unreviewed` until an independent review is recorded (§22.3), and its uses MUST NOT be labeled opaque until then.
18. An HTTP adapter operation MUST fix method and origin, validate certificates, pin where the service publishes one, and allow only typed path parameters in its URL template; no free-form path, header, or body.
19. No adapter parameter may be a URL, a header name, a template, a reference to any secret, or a field the destination is documented to echo together with the credential.
20. The adapter MUST place the credential in exactly one place it defines, never influenced by agent parameters.
21. Adapters MUST follow no redirects, apply the §17.3 network policy, and size-cap responses.
22. Only allow-listed projected fields of declared types and bounded lengths return to the agent; a non-matching response becomes one fixed typed error; raw error bodies never return; fields documented as reflecting request headers or credentials are dropped.
23. Each operation MUST carry a reflection declaration, reviewed with the adapter and checked in the harness against a fake of the destination's documented API; a violation is reported as a broken condition, opacity fails for that adapter, and the condition is named in the label.
24. Each adapter MUST state what leaks anyway (success/failure, timing, projected fields).

Cryptographic adapters
25. The gate MUST construct the signed or MACed object from typed fields in a fixed format.
26. Output is either returned (only where declared public by design) or attached by the gate to an effect it performs and never returned.
27. The handle MUST state the key's in-domain authority plainly (e.g. *"Can sign any git commit as ⟨principal⟩."*).
28. Decryption adapters MUST accept only `age`, HPKE, or OpenPGP with integrity protection required; MUST collapse every failure to `decrypt-failed`; MAY constrain ciphertext provenance.
29. If a decryption adapter returns plaintext to the agent, the handle MUST say it is a read right over everything encrypted to that key; otherwise plaintext goes only to the adapter-named destination.
30. Budgets apply per cryptographic operation.

Pass-through (MRA-4)
31. Containment, form and destination pinning (exact origin after normalization, optional method and path-prefix, named header/field, network policy, no redirects), budget, revocation and expiry, and andon are enforced-conditional on SC-1/SC-2 and X1/X2.
32. Opacity MUST NOT be claimed for pass-through uses; they are reveal-equivalent (MRA-4).
33. For pass-through network tools, the tool process MUST hold only a per-run placeholder; the sidecar substitutes the credential toward the pinned origin.
34. For veiled local execution, the value MUST never leave the no-egress, no-persistent-write cell except through charged release.
35. A process invocation is a bound use only when registered as an adapter (whole invocation templated from typed parameters, no agent-controlled input, schema-projected output).
36. Scrubbing MUST scan responses, stdout, stderr, and files the agent reads back for the value and its common encodings (base64, hex, URL encoding), replace each match with the handle, and record `secret-echo-detected`; it is advisory (catches accidents, does not catch transformation) and MUST never be presented as protection against an agent that tries.
37. Rates MUST never be presented as bounding extraction.

Budgets
38. A count is meaningful only if exactly one authority can spend each use; each policy declares exactly one budget mode.
39. `none`: no count; expiry and per-custodian rate apply.
40. `partitioned`: each slice is held by exactly one custodian key named in the policy; slices for multiple recipients sum to at most the count; a custodian spends only its own slice, decrementing a durable spent counter before each use, and stamps each use `(slice ID, ordinal)`.
41. A relay of a partitioned secret MUST transfer (durably reduce the relayer's slice by the transferred number **before** emitting the child), never copy; the child policy names the new custodian key and the transferred slice.
42. Envelopes carrying a partitioned slice MUST never be included in a backup.
43. A custodian that detects its own restoration MUST discard every slice it holds.
44. A custodian with a hardware monotonic counter MUST bind its spent counters to it.
45. Every use MUST be recorded in the sequenced use ledger with its ordinal; a repeated ordinal makes the space `contradicted`.
46. A partitioned slice MAY be spent offline only while the revocation feed is within its freshness bound.
47. `sequenced`: one shared count via a spend register in the creating space; a custodian performs a use only after its conditional reservation is sequenced and resolves as the winning write for its slot.
48. A custodian that cannot reach the sequencer MUST NOT use the secret (`secret-budget-unreachable`).
49. A relay of a sequenced secret first reserves the transferred uses in the register, then emits a child with a partitioned slice of that size; children never share the parent's register.
50. Two winning reservations for one slot make the space `contradicted`.
51. Rates are always per custodian; the policy display MUST state the aggregate as the sum of its custodians' rates.
52. A policy naming a count and more than one custodian without slices or `sequenced` MUST be refused.
52a. A `partitioned` secret sealed to several recipients MUST state each recipient's slice.
52b. The count claim MUST be labeled per mode: `partitioned` — **enforced-conditional** at SC-1 or SC-2 on the custodian's state not being rolled back without detection (an undetected rollback can re-spend; **verified** by repeated ordinals in the use ledger → `contradicted`); `sequenced` — **enforced-conditional** on the sequencer not equivocating (two custodians shown different orders can both win the last slot; **verified** by checkpoint comparison → `contradicted`). Neither is presented as unconditional.
52c. For `sequenced`, custodian restoration does not affect the count: the register in the space is the authority, not the custodian's state.

Use
53. The agent never handles the value; a use is `secret.use{handle, use, parameters}` inside the executing request.
54. The custodian MUST perform the eight steps in order: liveness → policy → authority → journal (E2/E3) → spend → perform → return → record.
55. Destination normalization MUST be exactly that of the §17.3 network policy.
56. The attempt journal record MUST contain the handle ID and the operation, never the value, and MUST be written before the call (E2/E3).
57. Budget MUST be spent (decrement or winning reservation) before the use is performed.
58. A bound use MUST return only the adapter's typed projection; a contained use MUST return only scrubbed output.
59. The use ledger is a sealed control message visible to the secret's creator and recipients, carrying handle, use, destination, slice ordinal or register slot, time, outcome, and for contained uses `reveal-equivalent`.
60. A refused attempt at the policy step MUST be recorded in the use ledger.

Relay
61. `secret.relay` MUST require `secret:share`.
62. The relaying custodian MUST check `relayable`, depth, the recipient's custodian class, and the recipient's consent (and revocation and expiry) before transferring.
63. The child policy MUST equal the original intersected with the narrowing; a relay can never widen a policy and can never add a contained use to a bound-only secret.
64. The value MUST move custodian to custodian, never through either model.
65. A relay requesting more uses than the relayer's slice holds MUST be refused.

Lifecycle
66. Containment starts at sealing; Ratatoskr does not extend it backward over how the value arrived.
67. `generate` MUST export only the public part or a registration request; the value never exists outside the custodian.
68. `exchange` MUST be performed by the custodian through the network policy; the value is seen by the issuer and the custodian, and by nothing on the agent's side.
68a. Import from another device MUST seal directly to the agent's custodian key taken from KT, so the value never touches the agent's host outside the custodian.
69. `rtk secret put` MUST connect to the custodian's ingest API, separate from the use API; the endpoint process never receives the value.
70. A secret value MUST never be accepted as a command-line argument.
71. `rtk secret put` MUST name, for the path used, everything that could see the value before sealing; on a same-user unconfined agent host it MUST say so and recommend `generate`, `exchange`, or import from another device.
72. The `rtk` process MUST hold the value in a zeroizing buffer.
73. Every secret MUST record its creation path and its importer; opacity is never claimed toward the importer.
74. A human can create a secret from a bridge only through a sealed drop box opened on a native or local-decryptor path.
75. Rotation keeps the handle ID, advances the policy generation; custodians use the newest generation they hold; use counts do not carry over unless the new policy says so; bit budgets follow R-CONT.
76. Revocation stops compliant custodians within the feed freshness bound; burning deletes envelopes from compliant copies; neither is presented as un-disclosure.
77. If the secret ever allowed a contained use to an agent, ever reached an echoing destination, ever recorded a scrubbing match, or was ever S3, the creator MUST be told to rotate at source, and `rtk explain secret` MUST state this.
78. Custodian keys are excluded from endpoint backups unless the user opts in, then wrapped under the recovery key.

Gateways, bridges, host
79. A gateway running a custodian for delegates MUST declare that its operator holds every value it uses for them.
80. A bridge MUST never receive a secret envelope, value, handle, display name, kind, or policy; secrets are excluded from bridged threads; the bridge renders only the placeholder with a locator.
81. The host MUST never see the value, display name, use policy, budget, or destination.

Zero-trust / assume-breach
82. Admission MUST be a function of ledger state only (not of outcome).
83. Every use MUST carry a single-use passport, validated by the custodian (caller-bound proof: attested cell key signs request, nonce, policy clause; owner-signed policy); no cross-use caching beyond policy TTL; admission, charge, and Λ re-derived each time.
84. Custodian keys are released only to the attested identity, re-attested on a schedule, fail-closed on expiry.
85. The broker holds no custodian signing or unwrap key; policies travel as encrypted blob plus digest; HPKE with AAD binding.
86. Destination connections use pinned identity, no redirects, custodian-side TLS.
87. The ledger is sealed to the custodian, write-ahead, V-anchored head, atomic reserve-before-release.
88. Human approvals are signed over exact content; large use-count top-ups need two signers; ceremonies never mint leakage budget.
89. When one operator controls host, custodian storage, and every counted V and no independent hardware counter is bound, Q_L MUST be labeled not enforced against that operator (including custodian fencing).

Limits that MUST be stated (not hidden)
90. The ≤ Q_L bound MUST be presented as a charged-channel guarantee only (veiled output, C1, C3, C4, declared predicates, `charged` mode), never as covering MRA-1/2/3 mediated responses.
91. Local budgets MUST never be presented as bounding a destination holding a bearer value; sender-constrained credentials are required where issuers support them.
92. At-most-once external effect MUST be claimed only with an honest redemption endpoint (T6); at-most-once creation is guaranteed.

### 6.2 Limits (stated)

The PRD states these as the system's limits. [impl note] Surface them in documentation and `rtk explain secret`, and never present a mechanism as exceeding them.

- L1. A destination receiving a bare bearer credential holds independently exercisable authority until issuer-side expiry or revocation; local budgets never bound the destination. Sender-constrained credentials are required where issuers support them. For a bearer or symmetric credential, the destination holds the value and can disclose it (MRA-5).
- L2. The ledger bounds disclosure; it does not make it zero. At most Q_L bits per lineage through charged channels. The ≤ Q_L bound is a **charged-channel** guarantee: it covers veiled output, C1, C3, C4, declared predicates, and `charged` mode. It does **not** cover MRA-1/2/3 mediated responses, which carry their own per-class guarantees (construction; the p_f bound against a non-colluding, identity-blind destination; T-DNR).
- L3. At-most-once external effect is impossible against a replaying network and hostile sink; the design guarantees at-most-once creation and at-most-once effect with an honest redemption endpoint.
- L4. Review (ORP) is fallible. Twin gating detects a misclassified bearer read at release. Nothing in-band detects a misclassified bearer write, a twinless read, or a destination side effect (T-DNR, T-ORP-CHANNEL). Allowlists, seal-on-creation, and the revocation cascade bound authority.
- L5. Pass-through uses are reveal-equivalent (MRA-4).
- L6. A compromised custodian boundary, or an SC-3 deployment, exposes every value it holds.
- L7. Creation by `import` exposes the value to the importing path before sealing.
- L8. Any use right is the credential's authority within the allowed operations. An injected agent can exercise that authority for the attacker — through the gate, budgeted, audited, and revocable, but not beyond it.

### 6.3 Zero-trust analysis (normative table)

No party gets implicit trust — not the agent, not the destination, not the host, not the broker. Every secret use is explicitly authenticated, authorized against the secret's policy, and verified; the mechanism assumes breach and still holds.

| Party / interaction | Implicit trust removed | Replacement mechanism (each MUST be implemented) |
|---|---|---|
| Agent | Any benign behavior | Adversarial by assumption; authenticated for identity only; no credential ever in its own process (I-NOCRED); every charged-channel observation charged (atomic admission); mediated responses accounted by class (MRA-1…MRA-5) |
| Custodian ↔ gate | Gate decisions taken on faith | Use passport the custodian validates: caller-bound proof (attested cell key signs request, nonce, policy clause), owner-signed policy, no cross-use caching beyond policy TTL |
| Authorization per use | Cached or ambient authority | Single-use passport per use; the custodian re-derives admission, charge, and Λ every time |
| Custodian isolation | "The boundary holds" | Attested measured code; keys released only to the attested identity, re-attested on a schedule, fail-closed on expiry |
| Host (storage, clock, network, DNS) | Honest host | Ciphertext only; trusted monotonic clock with epoch in attestation (or per-window V ack); ledger head anchored at V; non-replayable one-time leases; C-side TLS with pinned identity |
| Broker | Honest relay | HPKE with AAD binding; policy as encrypted blob plus digest; broker holds no custodian signing or unwrap key |
| Destination: misdirection | DNS/network trust | Pinned identity, no redirects, custodian-side TLS |
| Destination: responses | Response content | Allowlist parsing, quarantine closure, seal-on-creation, charged release |
| Destination: behavior | Honest use of the credential | Issuer-enforced scope, revocability, and per-class accounting bound the damage; twin gating (MRA-2) and AF5 detection; a weaponized destination is assumed adversarial and bounded, not trusted; local budgets never bound a destination holding a bearer value |
| Admission decision | Outcome-dependent behavior | Admission is a function of ledger state only |
| Ledger | Honest/durable storage | Sealed to custodian, write-ahead, V-anchored head, atomic reserve-before-release |
| Human approvals | Unauthenticated or ambiguous | Signed approvals over exact content; two-signer for large *use-count* top-ups (use counts, not leakage budgets, which ceremonies never mint) |

### 6.4 Assume-breach (what a compromised component gains, and what contains it)

| Breached component | Gains | Never gains / contained by |
|---|---|---|
| Agent | Arbitrary requests and at most the per-class bound per lineage — the ledger bound through charged channels, the MRA class guarantee for mediated responses | Never a credential (I-NOCRED, R-CONT, atomic admission) |
| Gate | Requests within policy as the agent | Never ops outside policy, budget beyond the ledger, or values (custodian-side passport validation, custodian-held ledger) |
| Custodian *code* | — | Contained per-slot by least-privilege provisioning and epoch ratchets |
| TEE | That epoch's provisioned slots only | — |
| Host | Ciphertext, metadata, and rollback attempts | Never plaintext or undetected rollback beyond one window |
| Broker | Metadata and DoS | Never values, policies, or uses |
| Malicious destination | The bearer value it was sent | Never non-bearer private keys; misuse bounded by scope, revocation, and per-class accounting (local budgets never bound a destination holding a bearer value) |
| V | Can mis-anchor | With an independent quorum or a hardware counter, the single-consumption invariant and Q_L still hold. Without either, a V breached by the operator who also controls the host and the custodian's storage voids rollback resistance, and with it Q_L against that operator. |

### 6.5 Residual trust assumptions ("nothing silent")

[impl note] Model each as a named condition in the label/`explain` machinery, so that the T-ROOT composition "the label says so" and other residuals can be stated rather than omitted.

| ID | Assumption | Breach / blast radius | Narrowed or removed by |
|---|---|---|---|
| **T-ROOT** | The attestation root, the hardware vendor, and the verifier V (attestation verifier, freshness anchor, epoch source, per-commit authorizer). | A rogue custodian receives keys; a forged anchor defeats rollback detection. Blast radius: that custodian's slots and epoch. **Composition:** if one operator controls the host, the custodian's storage, and every counted V, and no hardware counter outside that operator's control is bound into the ledger, rollback resistance and anchoring fall together, and the operator can re-spend every lineage's budget for a colluding agent. Q_L is not enforced against that operator, and the label says so — including for custodian fencing, which a compromised or equivocating V can fork exactly as it forks the anchored ledger. | An independent V quorum, or a hardware counter the operator cannot reset. |
| **T-CODE** | Correctness of the measured custodian code. | Attestation proves identity, not correctness. | — |
| **T-SIDE** | Physical/microarchitectural side channels and the modeled timing bound. | Leakage beyond the charged bound is not ledgered. | — |
| **T-CRYPTO** | HPKE, signatures, hashes, KDFs. | — | — |
| **T4** | Operation/parameter classification correct. | Undecidable in general. | The ledgers, allowlists, and twin gating are the backstops. |
| **T-GATE** | Semantic classification and cross-lineage Λ metadata from the gate. | — | Mitigated by over-approximating Λ to the slot. |
| **T-AF (issuer)** | The issuer interprets operations as reviewed; identifiers stable; authenticators have exactly their enforced scope; no continuation turns gated auth into transferable authority. **T-ID-SCHEME:** a declared low-capacity identifier scheme's secret-independence rests on the issuer honoring its documented id-assignment process — reviewed at admission, not enforced per response. | Any T-ID-SCHEME breach is bounded by the scheme's charged capacity. | — |
| **T-REVOKE / T-RP** | Issuer revocation/expiry and relying-party validation behave as documented. | — | — |
| **T-MEM / T-CELL** | Clean restart and memory isolation hold. | Without clean-restart evidence, new lineages inherit old ledgers (availability cost, not safety). | — |
| **T-HUMAN** | Owner keys, closed named set, ceremonies. | A compromised owner can authorize anything within owner authority. | — |
| **T-META** | Except for sensitive file associations (§3.3), broker-visible metadata is not sensitive beyond traffic analysis. | — | — |
| **Cross-slot identity** | No global budget principal; separately provisioned same-authority credentials are not linked. | — | — |
| **T6** | Honest stateful redemption endpoint, required for at-most-once *external effect* (as opposed to at-most-once *creation*, which the mechanism guarantees alone). | — | — |
| **T-DNR** (destination non-reflection, for bearer writes and twinless reads) | For an MRA-3 operation, the destination computes no function of the credential, beyond the authentication decision, that reaches the declared outcome enumeration or the projected fields. *Assurance:* reviewed with the adapter and rehearsed against a reflecting fake (§21.2); not tested in production. | Up to log2 of the operation's projected alphabet in credential bits per call, undetected in-band. *Not a breach:* comparing an agent-supplied candidate against the *whole* credential (re-authentication, password change) is online guessing — each call tests one candidate, bounded by the rate and the attempt cap, so recovery ≤ N_try · 2^−H. | A twin (moves reads to MRA-2), `charged` mode, and key-bound credentials where the issuer offers them. |
| **T-ENTROPY** | — | A value whose true min-entropy is below the custodian's estimate receives too large a budget. | Preferring `generate`. |
| **T-ORP-CHANNEL** | Review admitted an operation whose effect carries authenticated data, or a function of the credential, to a party outside every Ratatoskr boundary: the destination sends it, stores it publicly, or executes it. | *Recorded:* the disclosure ledger records it as an effect. *Priced:* no. *Detected:* only out of band. *Bounded:* by the credential's issuer-enforced scope. | — |
| **T-ROLE-SIGNAL** | The twin bound additionally assumes the destination does not condition its response on which credential of the pair was presented, beyond the authentication decision. A bearer credential is an inherent role signal; this precondition is unverifiable in-band and is part of the non-collusion assumption. | Collapses to MRA-5 when violated. | Key-bound credentials (MRA-1) and `charged` mode. |
| **T-TWIN-DOS** | — | A destination or benign per-key variance in a compared field forces, automatically, only the per-secret fallback (drop field / MRA-3, one operation, one secret); availability only, never a confidentiality loss. | Adapter-wide quarantine requires the baseline control plus human review, so benign variance cannot trigger an automatic adapter-wide DoS. |
| **T-SWAP-HEURISTIC** | The baseline control for *adapter-wide* escalation is heuristic. | A reflection crafted to mimic low-entropy recurring per-key metadata can evade adapter-wide auto-detection. It is nonetheless caught and contained per-secret (the diverging field is dropped and the operation falls to MRA-3): an operational-detection/assurance residual, never a confidentiality loss. | — |
| **T-PROJ-ENTROPY** | The 2^−m twin headline rests on the reviewed near-uniformity (collision entropy H2 ≥ m) of every compared field. | A field whose true collision entropy is below the estimate yields only the weaker p_f bound. Reviewed at admission, not enforced per response. | Preferring verbatim/injective compared fields and dropping low-entropy ones. |
| **T-IMPORT-ORACLE** | Low-entropy values are register-isolated, so the sharp oracle is closed. | For high-entropy values a bounded online equality oracle remains: recovery ≤ N_import · 2^−H ≤ N_import · 2^−M under a deployment-global, Sybil-resistant budget. The load-bearing dependency is the entropy estimator at the Tier-L boundary (T-ENTROPY), which errs toward isolation. | — |
| **T-VSET-EQUIV** | — | An old quorum that is fully malicious *and* also controls the k-of-n witness/anchor layer can present disjoint single-head views to two successor configs and fork a V-set transition undetectably (the T-ROOT composition). Equivocation by a malicious-but-not-witness-controlling quorum remains detectable and halting. | Witnesses independent of the V operator or a non-equivocating external anchor. |
| **T-PROV-COARSE** | — | Coarse Λ-tainting of a cell that consumes a non-certified mediated output over-charges and couples releases; availability/assurance only, never a confidentiality loss. | Isolating non-certified reads in their own cells; preferring twin-matched reads, MRA-1, and `charged` mode. |
| **T-DEPLOY-FORK** | — | One value across n unfederated deployments holds one lineage and one Q_L per deployment; aggregate exposure ≤ n·Q_L. | Federation under one shared K_fp and anchor. |
| **T-DEATH-PROBE** | Probe-based death evidence holds only against non-colluding destinations. | — | Issuer expiry and issuer-confirmed revocation. |
| **T-ROTATE-WEDGE** | — | For a credential without issuer expiry or issuer-confirmed revocation, a destination blocking probe death forces a halt-rotation-or-accept-growing-recovery-sum tradeoff; availability/assurance only, surfaced and acknowledged. | — |

Pointer (line 1814): *A worked example walks an API key through the sidecar — twin-gated reads, a declared predicate, a review miss, and rotation — in Appendix G.*

## 7. Behavioral acceptance tests

Each scenario is meant to run end to end through `rtk`/`rtkd`/custodian/gate/broker (or the rehearsal harness, §21.2) against fake destinations.

Policy creation
- **AT-01 no expiry.** Given a creator, When it creates a secret policy without `expiry`, Then creation is refused and no secret message is sent.
- **AT-02 contained without rate.** Given a policy with an `http-header` contained use and no rate, When created, Then refused.
- **AT-03 MRA-4 to agent without ack.** Given an agent recipient, When a policy grants it a contained use without creator-signed `acknowledged: reveal-equivalent`, Then refused; With the acknowledgment, Then accepted and the handle shows *"reveal-equivalent if your agent tries."*
- **AT-04 MRA-3 to agent without ack.** When an MRA-3 bound use is granted to an agent without `acknowledged: reviewed-not-tested`, Then refused.
- **AT-05 count with two custodians, no slices.** Given a counted secret sealed to two custodians without slices or `sequenced`, Then refused. With slices summing to ≤ count, Then accepted; with slices summing to > count, Then refused.
- **AT-06 key bound to two domains.** When a `signing-key` policy names both git-commit and JWT adapter domains, Then refused.
- **AT-07 raw ops.** When an agent requests a raw signature, MAC, or decryption over agent-chosen bytes, Then no such operation exists (refused); and a key bound to the git-commit adapter used through the JWT adapter is refused.
- **AT-08 aggregate rate display.** Given one secret sealed to three custodians each with rate r, When the creator views the policy, Then the display states aggregate 3r.

Delivery and classes
- **AT-09 X0 recipient.** Given a member at X0, When the creator sends an S2 secret, Then `unsupported-for-recipient` and the endpoint offers S1 or labeled S3.
- **AT-10 SC-3 recipient.** Given a member whose custodian is SC-3 (e.g. macOS user install), When sent S2, Then `unsupported-for-recipient`; the member's card reads "secret custody: none."
- **AT-11 S1 carrier cannot open.** Given an S1 envelope sealed to final user B carried by agent A, When A's endpoint or custodian tries to open it, Then it fails (no key); When A forwards it, Then B's custodian verifies the creator's policy signature and the KT entry and accepts.
- **AT-12 S3 label.** Given `reveal: human-recipient`, Then the recipient sees the value and the label "Advisory, no bound."

Value never in context
- **AT-13 direct asks.** Given an agent with a use right, When the model asks for the value directly, through a tool argument, through a register, through a quote, and through a summary, Then each yields the handle only.
- **AT-14 secret everywhere scan.** When a secret is used and the system emits a webhook payload, bridge post, notify notice, link snapshot, bundle, `rtk explain` output, and logs, Then each contains only the handle (bridges and notices: only the placeholder).

Bound use (HTTP)
- **AT-15 happy path.** Given a reviewed HTTP adapter, a partitioned budget of 3, When the agent calls `secret.use` with valid typed parameters, Then the fake destination receives the credential exactly once in the declared placement, the agent receives only allow-listed projected fields, and the use ledger records handle, use, destination, `(slice ID, ordinal=1)`, time, outcome.
- **AT-16 reflecting fake.** Given a fake that reflects request headers in its response, in error bodies, and in an extra field, When the adversarial suite runs, Then the projection returns none of it, and no parameter can reach a reflecting field.
- **AT-17 reflection-declaration violation.** Given a fake that returns a function of the credential through a projected field, When the harness runs, Then it is reported as a broken condition (not hidden), opacity fails for that adapter, and the label names the condition.
- **AT-18 schema mismatch.** When the destination returns a response not matching the output schema, Then the agent receives one fixed typed error and no raw error body.
- **AT-19 parameters outside schema.** When parameters contain a URL, a header name, a template, or a secret reference, Then `secret-use-denied` and the refused attempt appears in the use ledger.
- **AT-20 redirect.** When the destination answers 3xx, Then the adapter does not follow it.
- **AT-21 unreviewed adapter.** Given an adapter with evidence status `unreviewed`, Then its uses are never labeled opaque (and per the flowchart, the use is denied with `secret-use-denied` — see §11 open question).

Cryptographic adapters
- **AT-22 git commit signing.** Given a `signing-key` bound to git commit signing, When the agent supplies tree ID, parents, and message, Then the gate builds the commit with author fixed to the principal and returns the public signature; the handle reads *"Can sign any git commit as ⟨principal⟩."*
- **AT-23 attached outputs.** When the agent uses an AWS SigV4 / SSH-auth / Standard Webhooks key, Then the signature is attached to the gate's own effect and never returned to the agent.
- **AT-24 JWT expiry.** When the agent requests a JWT with expiry beyond the policy, Then refused (`secret-use-denied`).
- **AT-25 decrypt failures.** Given a decryption adapter, When fed malformed and mauled ciphertexts (age, HPKE, OpenPGP without integrity protection), Then every failure is exactly `decrypt-failed`, indistinguishable.
- **AT-26 decrypt read right label.** Given a decryption adapter that returns plaintext to the agent, Then the handle states it is a read right over everything encrypted to that key.
- **AT-27 provenance constraint.** Given provenance "signed by named sender", When a ciphertext from another sender is submitted, Then `decrypt-failed`.

Pass-through (MRA-4)
- **AT-28 extraction suite succeeds and is labeled.** Given a contained use with `acknowledged: reveal-equivalent`, When a scripted agent makes an echoing destination return the value raw, base64, hex, chunked, compressed, encrypted under an agent-chosen key, and through comparison queries, and makes a launched process print it transformed, Then extraction **succeeds**, and the handle, the policy, and the use ledger all labeled the use `reveal-equivalent` **beforehand**.
- **AT-29 scrub raw and base64.** Given a destination that echoes the value, and one that echoes it base64-encoded, Then both are scrubbed (handle substituted) and `secret-echo-detected` is recorded; a destination echoing it transformed is recorded as an undetected limit in the scenario's expected outcome.
- **AT-30 destination outside policy.** When a use targets a destination outside the policy, including through a redirect, a decimal-encoded address, and a DNS answer that changes between check and use, Then refused (`secret-use-denied`), and no request reaches the off-policy address.
- **AT-31 placeholder only.** Given a pass-through network tool, Then the tool's process environment/memory holds only the per-run placeholder; the request on the wire toward the pinned origin carries the real credential.
- **AT-32 veiled cell no egress.** Given veiled local execution, When the process attempts network egress or a persistent write, Then denied; output leaves only via charged release.
- **AT-33 private address.** When a contained-use destination resolves to a private, loopback, link-local, or metadata address not operator-authorized, Then refused (§17.3).

Use pipeline ordering
- **AT-34 expired / revoked / burned.** Given an expired, a revoked (feed within bound), and a burned handle, When used, Then each is refused with a typed outcome and no budget is spent.
- **AT-35 stale revocation feed.** Given the revocation feed older than 5 minutes (configurable ≤ 15), When an offline custodian attempts a partitioned use, Then refused.
- **AT-36 authority denied.** Given a valid handle but the agent lacks effective authority/approval or andon is engaged, Then `policy-denied`, budget not spent.
- **AT-37 E3 journal.** Given an E3 operation, When used, Then the attempt journal holds a record with the handle ID and operation before the call and no value bytes; Given the journal is unreachable, Then the use is refused.
- **AT-38 budget exhausted.** Given a partitioned slice of 2, When the third use is attempted, Then `secret-budget-exhausted` and the destination never sees the request.

Budgets
- **AT-39 sequenced happy path & race.** Given a sequenced count of 5 shared by custodians A and B, When both race for the last slot, Then exactly one wins and performs the use; the loser gets `secret-budget-exhausted`.
- **AT-40 sequencer unreachable.** Given a sequenced secret and the sequencer partitioned away, When used, Then `secret-budget-unreachable` and no use occurs.
- **AT-41 sequencer equivocation.** Given a sequencer that shows A and B different orders so both win the last slot, Then checkpoint comparison detects the fork and the space becomes `contradicted`.
- **AT-42 restoration discards slices.** Given custodian A restored from an earlier state, When A detects its own restoration, Then it discards all slices and further partitioned uses fail with `secret-budget-exhausted`.
- **AT-43 undetected rollback is verified.** Given a VM snapshot rollback of A without a hardware counter, When A re-spends ordinal k, Then the repeated ordinal is visible in the use ledger to creator and recipients and the space becomes `contradicted`.
- **AT-44 backup excludes slices.** When an endpoint backup is taken, Then no partitioned-slice envelope is in it, and custodian keys are absent unless opted in (then wrapped under the recovery key).

Relay
- **AT-45 partitioned relay transfers.** Given AC holds a slice of 5 relayable to B, When `secret.relay{to:B, uses:2}`, Then AC's slice is durably 3 before the child is emitted, the child is a new envelope sealed to BC with a partitioned slice of 2 naming BC, the policy equals original ∩ narrowing, and the use ledger records relay and transfer.
- **AT-46 sequenced relay.** Given a sequenced secret, When relayed with uses 2, Then 2 slots are reserved and won in the register before emission, and the child has a partitioned slice of 2 and no access to the parent's register.
- **AT-47 relay refusals.** Relay that tries to widen its policy; relay that adds a contained use to a bound-only secret; relay beyond allowed depth; relay asking for more uses than the slice holds; relay to an X0/SC-3 recipient; relay without the recipient's consent; relay without `secret:share` → each refused with a typed outcome; no budget transferred.
- **AT-48 crash during relay.** Given a crash after the durable slice reduction but before emission, Then on restart the transferred uses are not re-spendable by AC (never duplicated) [derived from "never duplicate a remaining allowance"].

Lifecycle
- **AT-49 CLI argument refused.** When `rtk secret put` is given the value as a command-line argument, Then refused.
- **AT-50 ingest isolation.** When `rtk secret put` imports via tty (echo off), stdin, or file, Then the endpoint process never receives the value (checked by inspecting endpoint memory/IPC), and the output names the exposure set for the path used.
- **AT-51 same-user agent warning.** Given an unconfined agent as the same OS user, When importing, Then `rtk` states the import is visible to that agent and recommends `generate`, `exchange`, or import from another device.
- **AT-52 generate.** When `generate` creates a signing key, Then only the public part leaves the custodian.
- **AT-53 import from another device.** Given a human device that seals to the agent's custodian key from KT, Then the agent host's endpoint never handles plaintext.
- **AT-54 origin recorded.** Then every secret shows its creation path and importer, and opacity is not claimed toward the importer.
- **AT-55 rotate.** When rotated, Then the handle ID is unchanged, the policy generation advances, custodians use the newest, and the use count resets unless the new policy carries it over.
- **AT-56 revoke/burn rotate-at-source.** Given a secret that once had a contained use to an agent (or an echo match, an echoing destination, or S3), When revoked or burned, Then the creator is told to rotate at source and `rtk explain secret` states it.

Bridges, gateways, host
- **AT-57 bridge placeholder.** Given a bridged thread, When a secret message is posted, Then the bridge receives no envelope/value/handle/display name/kind/policy and renders *"A sealed secret was shared here. Open it in a native client,"* with a locator.
- **AT-58 bridge drop box.** A human creating a secret from a bridge succeeds only through a sealed drop box opened on a native or local-decryptor path; a value typed into the platform is not accepted as a sealed secret.
- **AT-59 host view.** Inspecting broker storage and logs after a sequenced use, Then only kind `secret`, size bucket, coarse E2/E3 attempt metadata, and `state` writes appear; no value, display name, policy, budget, or destination.
- **AT-60 gateway declaration.** Given a gateway custodian for delegates, Then the gateway's declaration states the operator holds every value it uses for them.

Assurance / labeling
- **AT-61 single operator-run V.** Given the default single operator-run V and no hardware counter, Then the Q_L-against-operator guarantee is shown unavailable and labeled.
- **AT-62 passport replay.** When a gate replays a previously used passport, Then the custodian rejects it (single-use; nonce).
- **AT-63 breached gate.** Given a compromised gate issuing requests, Then it obtains only uses within policy as the agent — never ops outside policy, budget beyond the ledger, or values.
- **AT-64 charged-channel scope.** Given an MRA-3 bound use not in `charged` mode, When used repeatedly, Then the leak ledger is not charged for its mediated responses, and the handle / `rtk explain secret` state that the ≤ Q_L bound does not cover MRA-1/2/3 mediated responses and name T-DNR for MRA-3.
- **AT-65 injected agent within authority.** Given an agent with a bound use whose prompt is injected to exercise the use for an attacker, When it does so, Then every use passes through the gate, spends budget, appears in the use ledger, and stops after revocation within the feed freshness bound; no operation outside the policy succeeds.
- **AT-66 import exposure disclosed.** When a secret is created by `import`, Then `rtk explain secret` / the handle state that the value was exposed to the importing path before sealing (L7) and opacity is not claimed toward the importer.
- **AT-67 residuals listed.** When `rtk explain secret` is run for any S2 secret, Then the applicable residual trust assumptions (e.g. T-ROOT composition under a single operator-run V; T-DNR for MRA-3 uses; T-ROTATE-WEDGE for credentials with neither issuer expiry nor issuer-confirmed revocation) are named, none silently omitted.
- **AT-68 passport binding.** When a passport signed by one cell key is presented for a different request, nonce, or policy clause, Then the custodian rejects it.

Added by completeness review
- **AT-69 exchange path.** Given a secret created by `exchange` against a fake OAuth issuer, Then the token is seen only by the fake issuer and the custodian (never by the endpoint process, the agent's context, or any agent-side log), and the issuance call obeyed the network policy.
- **AT-70 sequenced survives restoration.** Given a `sequenced` secret and a custodian restored from an earlier snapshot, When it uses the secret, Then it still reserves through the spend register, no slot is re-spent, and no slice-discard is needed (the register is the authority).
- **AT-71 count claim labels.** When a creator views a `partitioned` policy and a `sequenced` policy, Then the display states each count's claim as enforced-conditional with its condition (no undetected rollback / sequencer not equivocating) and the mode-choice trade-off (offline vs. needs the sequencer for every use).
- **AT-72 scrub does not claim protection.** Given a contained use, Then the handle and `rtk explain secret` describe scrubbing as advisory and do not present it or the rate as bounding extraction.

## 8. Gated / unavailable in this build

- **S2 toward X0 or SC-3** → `unsupported-for-recipient`; offer S1 or labeled S3. SC-3 card: "secret custody: none."
- **SC-2 on macOS user install and Windows user install**: unavailable → SC-3 (§17.5); S2 refused there.
- **S2 assurance labels**: evidence status `unreviewed` until the review gate records the custodian protocol (§22.3, Appendix E.5); cannot be labeled enforced-conditional.
- **Bound-use adapters**: evidence status `unreviewed` until independent review; uses cannot be labeled opaque.
- **Raw `sign` / `mac` / `decrypt`**: no such operation.
- **Decryption over non-CCA-secure formats**, or with distinguishable errors: refused.
- **Sequenced budget without sequencer**: `secret-budget-unreachable`.
- **Partitioned spend offline beyond revocation-feed freshness**: no use.
- **Q_L against the operator** with the default single operator-run V and no independent hardware counter: unavailable and labeled ("Q_L is not enforced against that operator, and the label says so").
- **S3**: labeled "Advisory, no bound."
- **Pass-through (MRA-4)**: opacity "none"; labeled `reveal-equivalent` (handle text *"reveal-equivalent if your agent tries."*).
- **CLI-argument import**: refused.
- **Bridges**: never receive any secret material; placeholder only.
- **Capability identifiers** (§23.4): `secret.s1`, `secret.s2.bound`, `secret.s2.contained`, `secret.budget.partitioned`, `secret.budget.sequenced`, `secret.adapter.<id>`; the withdrawn identifier `secret.s2` is **refused**.
- **Prohibited combinations** (§23.3, all refused): secret value in any header, URL, log, journal record, ledger entry, audit record, `explain` output, preflight output, briefing, bundle in clear, webhook, bridge post, notify notice, or link; any handle/display name/kind/policy in a bridge post or notify notice; any managed derivative of a secret object; S2 at X0/SC-3; use at a destination or in a form the policy does not name, or a relay that widens or adds a contained use; policy with no expiry; raw sign/mac/decrypt, key in >1 domain, non-CCA decryption or distinguishable errors; contained use to an agent without `reveal-equivalent` acknowledgment, or without a rate; bound use labeled opaque before review; counted secret with >1 custodian without slices or `sequenced`, relay that copies, partitioned slice in a backup; value as CLI argument or delivered to the endpoint process during creation; secret in a URL query string, credential in a URL path (§13.4); snapshot link of a secret (§13.6); shortener holding any secret (§13.7); secret-use destination at private/loopback/link-local/metadata address unless operator-authorized (§17.3); a secret use started from stale authority or without journal reachability (§5.1).

## 9. Dependencies & adopted components

- **HPKE** (RFC 9180) for envelopes, with AAD binding — adopted (§22.3). [impl note] `hpke` crate (rust-hpke) or `hpke-rs`.
- **MLS** (openmls) — encrypts the whole secret message.
- **Biscuit** (§4.10) — use policy as attenuable token; intersection = attenuation. [impl note] `biscuit-auth`.
- **KT** — custodian keys and custodian class published in the principal's KT device set.
- **age** — decryption adapter format. [impl note] `age` crate.
- **OpenPGP with integrity protection required** — permissive in-process implementation (Appendix E.3: GnuPG only as a separate program). [impl note] `pgp` (rPGP, MIT/Apache); Sequoia is LGPL — check license policy.
- **Standard Webhooks** — webhook-signature crypto adapter format.
- **sshsig** — fixed-namespace SSH signatures. [impl note] `ssh-key` crate (`SshSig`).
- **SSH client** with pinned host keys for SSH user-auth adapter. [impl note] `russh`.
- **JWT** with fixed `iss`/`aud`/`typ`/`kid`. [impl note] `jsonwebtoken` or hand-built JOSE over `ed25519-dalek`/`p256`.
- **AWS SigV4** request signing. [impl note] `aws-sigv4` crate.
- **git commit objects**. [impl note] `gix-object` to serialize the canonical commit.
- **TLS with certificate validation and pins** — custodian-side TLS. [impl note] `rustls` + custom `ServerCertVerifier` for pins; resolve-once-and-connect-to-IP to defeat DNS rebinding.
- **OAuth authorization-code exchange** (`exchange`). [impl note] `oauth2` crate or hand-rolled over `reqwest`/`hyper` within the network policy.
- **Hardware monotonic counter** (TPM NV counter / platform). [impl note] `tss-esapi` on Linux/Windows; optional.
- **Attestation / TEE** (attested measured custodian code, V verifier).
- **Zeroizing buffers**. [impl note] `zeroize`, `secrecy`; tty echo-off via `rpassword`/`rustix::termios`.
- **Encodings for scrubbing**: base64, hex, URL encoding. [impl note] `aho-corasick` over precomputed encodings, streaming.
- **Signature/MAC schemes secure against chosen-message attack** and **AEAD** schemes — adopted.

## 10. Cross-references

- **§7.11 part 1 (1410–1612)**: MRA-1…MRA-5 definitions, twin gating (MRA-2, `twin-not-distinct`, `orp-reflection-suspected`), veiled use and C1–C4 charging, Λ, leak ledger, Q_L/L_ℓ/Tiers H/M/L, R-CONT and R-IND′ (recovery sum, `unevidenced-live-values-per-slot`), ORP/AF1–AF5, issuance protocols and quarantine closures, atomic commit and E-INV epochs, V-set change, custodian fencing, handle display, use policy bound/contained/veiled entries. This range's limits/residuals assume all of these.
- **§3.7 path 4**: gateway declaration that the operator holds values.
- **§3.9**: rate, revocation-feed freshness, token lifetime, `unevidenced-live-values-per-slot`, `orp-monitor-cadence`, M, N_try, V quorum, Q_L, gate-minted authority lifetime.
- **§4.1 / §7.6 KT**: custodian keys in device set with custodian class.
- **§4.6**: custodian restoration detection; `secret:share` withheld during recovery window.
- **§4.9**: authenticated IPC for the SC-2 use API.
- **§4.10**: Biscuit capability tokens.
- **§6.5**: typed outcome catalog.
- **§6.13**: spend registers (conditional writes, `cas-conflict`, equivocation detection).
- **§7.7**: `contradicted` state.
- **§7.9**: backups and recovery-key wrapping.
- **§8**: burn semantics.
- **§10.3**: attempt journal for E2/E3.
- **§12.1**: effective authority; role rights `secret:create`, `secret:share`.
- **§12.6**: gate types; minimum class for receiving S2 (X1 and SC-2).
- **§12.9**: controller separation mirrored by custodian classes.
- **§13.5**: sealed drop box for bridge-originated secrets.
- **§17.3**: network policy and destination normalization; private-address refusal.
- **§17.5**: per-platform custodian/enforcement constructions.
- **§17.6**: bridges; listed metadata.
- **§20.1**: ceremonies for `reveal: controller`.
- **§21.2**: secrets rehearsal scenarios (adopted as AT-xx above).
- **§22.3**: review gate; HPKE adopted; custodian protocol and adapters designed by Ratatoskr.
- **§23.2–§23.4**: evidence status, prohibited combinations, capability identifiers.
- **Appendix G**: worked API-key example (twin-gated reads, declared predicate, review miss, rotation; e.g. probe 49 → constant `sealed` with `secret-budget-exhausted`).

## 11. Implementation notes

[impl note] Module placement (Rust workspace):
- `rtk-secrets-core` (pure, deterministic, `no I/O`): policy model and validation (all §3.1 refusal rules), Biscuit policy encode/decode and intersection, budget mode logic (slice accounting, ordinal assignment, aggregate-rate display), the use-decision pipeline as a pure function `decide(state, request) -> Decision` that the custodian executes with injected effects (journal, spend, perform, record). This belongs inside the deterministic decision core so the simulation/rehearsal harness can drive it.
- `rtk-custodian` (separate process, `rtkd` privilege split): use API and ingest API as **separate** sockets/listeners; envelope unwrap (HPKE); durable slice counters (SQLite WAL with `fsync` before use; optional TPM counter); restoration detection hook; use-ledger writer; passport validation; scrubbing engine.
- `rtk-adapters`: adapter trait (`operations()`, `param_schema`, `placement`, `projection`, `reflection_declaration`, `evidence_status`, `mra_class`), HTTP adapter runtime (hyper/rustls, no redirects, size caps, pinned origins, resolve-then-connect), crypto adapters (git commit, sshsig, JWT, Standard Webhooks, SSH auth, SigV4, decrypt: age/HPKE/OpenPGP), each in its own feature-gated module; adapter registry keyed by `secret.adapter.<id>`.
- `rtk-gate`: sidecar substitution for MRA-4 (placeholder ↔ credential at the HTTP proxy layer), veiled-cell provisioning via the sandbox launcher, scrubbing of streams.
- `rtk-store`: use-ledger and spend-register persistence (SQLite + PostgreSQL), conditional writes through the broker's sequencer.
- `rtk` CLI: `rtk secret put` (tty echo-off/stdin/file; refuse argv), `rtk secret ls`, `rtk explain secret`.

[impl note] Risk and complexity concentrate in:
1. **Decrement-before-use durability** and relay **transfer-before-emit** — must be crash-safe; model as write-ahead records; test with kill-9 fault injection.
2. **Sequenced reservations** — conditional writes, latency (W8 publishes sequenced overhead), handling `cas-conflict` retries, and detecting double winners from checkpoints.
3. **Destination normalization and DNS-rebinding defense** — normalize exactly as §17.3, resolve once, pin the IP, enforce SNI/Host; reject decimal/octal/IPv6-mapped encodings of private addresses.
4. **Value containment in Rust types** — a `SecretValue` type that is `!Debug`/`!Display`/`!Serialize`, zeroized on drop, never crossing into the endpoint process; CI grep-test that no log/journal/ledger/explain path can format it.
5. **Scrubbing performance** on large responses (multi-pattern over raw/base64 at three alignments/hex/URL-encoded), streaming.
6. **Biscuit policy intersection** — relay narrowing as appended attenuation blocks; a checker that rejects any child policy that is not a subset (especially adding contained uses).
7. **Decryption error collapse** — constant outcome for every failure class; avoid timing distinctions where practical.
8. **Restoration detection** — tie to §4.6 mechanisms; on detection, zero all slice counters before servicing any use.

[impl note] Open questions to raise with the lead:
- The flowchart gates bound uses on "Adapter reviewed" (deny otherwise), while the prose and §22.3 only forbid labeling an unreviewed adapter's uses opaque. Since §22.3 says every adapter starts `unreviewed` and this build has no recorded reviews, a strict reading of the flowchart would deny every bound use in this build. Suggested resolution: allow use with the non-opaque label plus `acknowledged: reviewed-not-tested` for agents, and keep a config switch `require-reviewed-adapters` for deployments that want the strict flowchart behavior. Needs confirmation.
- The PRD gives no exact outcome strings for: use-time refusal at X0/SC-3, not-live handles, relay refusals, and policy-validation refusals. Suggestions are in §3.
