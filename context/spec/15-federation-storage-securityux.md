# Spec 15: Federation and sequencing, storage, backup, broker restoration, security UX and ceremonies

Source: `context/PRD.md` lines 3631–3872, covering §18 (Federation and sequencing, §18.1–§18.7), §19 (Storage, backup, and broker restoration), §20 (Security UX) and §20.1 (Ceremonies). Definitions pulled from outside the range for resolution are cited by section and marked as cross-references. Suggestions that are not PRD text are marked **[impl note]**.

---

## 1. Scope

This range defines how brokers federate by peering (cross-org trust through pinned roots plus witnessed KT, cross-federation handle resolution, routing with hop limits and message-ID dedup, metadata exposure per broker), how exactly one designated sequencer per space orders items under a sequencer lease with a monotonically increasing generation (Raft-backed coordinator inside a cluster, quorum-signed succession statements with an anchor across federation, reconciliation of items sequenced after the anchor, detection-not-prevention of Byzantine sequencer equivocation), how foreign authority is scoped and how revocations propagate (priority on federation links, partition healing, root rotation and compromise). It defines the storage interface with two reference backends (SQLite and PostgreSQL) and the exact PostgreSQL fencing construction (per-space sequencer row, lock-ordered succession, lock-first sequenced transactions, re-read-under-lock decisions, unique constraints), durability-before-acknowledgment, and the **independent store** holding the **authority journal** and **execution-evidence journal**, which are the **commit log** (journal-first commit protocol: validate, conditional append, commit point, apply, act) with crash recovery. It defines broker restoration (load backup, replay both journals past `applied_through`, fail-closed when a journal is unavailable/gapped/behind witnessed head, `outcome-unknown: evidence-gap` marking, `broker-record-regressed` detection by endpoints), encryption at rest, declared backup retention *B*, and expiry. Finally it defines the security UX: 18 typed answers to user questions, available through the CLI and the local API, the rule that a warning never coexists with unrestricted automation, the set of decisions that require a **ceremony**, the four conditions that complete a ceremony, which clients conform, what is unavailable without one (`ceremony-required`, "without a separated confirmation"), and onboarding.

---

## 2. Entities & data

### 2.1 Federation

| Entity | Fields / content | Invariants |
|---|---|---|
| **Broker (federated peer)** | identity; home broker for some members; peering links to other brokers; operator statement (§3.8) | Brokers federate by **peering**; design draws on IETF MIMI work for cross-provider MLS. A space can include members homed on different brokers. |
| **Org root (pinned)** | org root public key; pinned by each org/client | Each org pins its own root. Trust between orgs is explicit: **pinned roots plus witnessed KT**. Pinned roots authenticate organizations; they do **not** establish a single authoritative ordering history (sequencing does). |
| **Org root rotation statement** | new root; signature by the **old root**; signatures from a **threshold of the org's signers** | A root rotates only with both. |
| **Handle** `name@org.example` | name, org | Resolves through the KT log of the org named in it (§13.9), **by exact match only**. Federated handles resolve through the org's home KT. (Cross-ref §13.9: rate-limited per caller; org shown with every handle.) |
| **Foreign role** | role issued by a foreign org; scope | Grants authority only within the scopes that the space's policy **delegates to that org's root**. |
| **Space policy: foreign-org delegation** | per foreign org root → delegated scopes | Source of the foreign role ceiling. |
| **Revocation feed (per org)** | revocation events; max staleness | Revocations propagate through each org's KT and revocation feed, subject to a **maximum staleness**. |
| **Route header** | path (list of brokers traversed), hop limit | Prevents routing loops. |
| **Message ID** | unique ID per message | Every broker deduplicates delivery by message ID (§3 OP-FED-7). |
| **Federation exposure disclosure** | in the space's configuration | When a space is federated, its configuration states the metadata exposure (§18.7). |
| **Home broker of links / webhooks / bridges / consent filters** | the creator's or registrant's home broker | These objects are homed there; the sequencer sees their sealed control messages' headers. |

### 2.2 Sequencing

| Entity | Fields | Invariants |
|---|---|---|
| **Designated sequencer** | broker/process; space_id | **Exactly one** per space. Holds a **sequencer lease** at generation *g*. |
| **Sequencer lease** | generation *g*; holder ID *h* | Granted by a consensus-backed coordinator (adopted Raft, §22.6). Each acquisition gets a generation **no earlier acquisition held**, plus a **unique holder ID**. Renewal requires a majority (minority partition cannot renew). |
| **Sequenced item** | (*g*, *seq*) pair, plus content | Every item the sequencer sequences carries the pair. |
| **Highest accepted generation** | per (endpoint or broker, space) | Endpoints and brokers reject any item whose generation is lower than the highest generation they have accepted. |
| **Succession policy** (in space policy) | (1) brokers eligible to become sequencer; (2) **succession quorum**: *k* of the members who hold `space:admin` | Direct space: no `space:admin` beyond its two principals → quorum is **both** of them. Bridged pair space: quorum is its **counterpart** and, if linked with enrolled devices, the **represented principal**; **never the bridge alone**. |
| **Succession statement** | signed by the quorum; **new broker**; **new generation g+1**; **anchor** = last checkpoint every signer has verified, given as **sequence number and hash** | Endpoints accept a new sequencer only on receipt of a valid succession statement; after accepting, reject the old sequencer. |
| **Checkpoint** | sequence number, hash (plus signatures; §7.7) | Used as anchor; used for equivocation detection via witnessed comparison (§7.7). |
| **Coordinator** | Raft cluster (openraft or similar) | Consensus-backed; safety never depends on lease timing (storage fence provides safety). |

### 2.3 Storage (primary store)

| Entity | Fields | Invariants |
|---|---|---|
| **Storage interface** | trait implemented by backends | Two reference backends; both must pass the same evidence set (§23). Any other backend must implement the same interface and pass the same evidence set. |
| **SQLite backend** | WAL mode; **one writer per database**; **sharded by space** | For embedded brokers, single-node deployments, laptops, edge devices. No row lock needed (single writer), but applies the same **generation and holder check inside its write transaction**. |
| **PostgreSQL backend** | — | For scalable/HA deployments: multi-node broker clusters, large fleets, high message volume. |
| **`sequencer` row** | `sequencer(space_id PRIMARY KEY, generation, holder_id, next_seq)` | One row per space. Every write to sequenced state goes through its row lock. |
| **Sequenced items table** | `space_id`, `seq`, `dedup_key`, item | `UNIQUE(space_id, seq)` and `UNIQUE(space_id, dedup_key)`. |
| **Sequenced state** | claims, ledger slices, approval consumption, spend registers, dedup keys; partitioned and sequenced secret budgets | Decisions re-read these **under the lock**, never from an in-memory copy. Commit in transactions under the fencing construction with their dedup key and fencing check (§10.2). |
| **`applied_through`** (per scope) | journal position applied to primary | Advanced in the same transaction that applies a journal event. |
| **Backup** | snapshot of primary; carries the backup's `applied_through` | Primary backup set. Journals live **outside** the backup set. |
| **Backup retention *B*** | declared days | Bounded and declared; disclosed in the envelope disclosure (§8.10) and the operator statement (§3.8). |
| **Encryption at rest declaration** | what volume/storage-layer encryption is used | Covers metadata on either backend; operator statement names it (§3.8). |
| **Replication mode label** | sync quorum vs async-only | Async-only config labeled **"acknowledged writes may be lost on failover"**; cannot claim E1. |

### 2.4 Independent store and journals

| Entity | Fields | Invariants |
|---|---|---|
| **Independent store** | either (a) separately operated **PostgreSQL cluster with synchronous quorum commit**, or (b) **append-only object store with retention locking and conditional writes** | **Never the same database as the primary store or its backups.** (Cross-ref C3: shares no hosts, storage, credentials, etcd or backup repository with the primary.) |
| **Authority journal** | entries, hash-chained, per scope | Lives outside the backup set; is the commit log for authority events. |
| **Execution-evidence journal** | entries, hash-chained | Lives outside the backup set; restored under the same rule; is the commit log for attempt records. |
| **Journal entry** | `scope`, `position` (= `applied_through + 1`), **sequencer generation**, **previous entry's hash**, **event's deduplication key**, event body | Append is compare-and-set on `(scope, position)` + generation check. |
| **Journal head** | (position, hash) per scope | Checkpointed with the witnesses; in federated deployments mirrored to peers. |
| **Last witnessed head** | head the witnesses co-signed | Restore completeness compares against it. |
| **Object-store head record** (cross-ref C3) | per-scope `{position, generation}` | Linearizable CAS; succession advances generation first; append commits only when CAS moves head (p−1, g) → (p, g); put-if-absent entries count only once a committed head names them. |

**Authority journal entry kinds** (exactly these 12 categories):
1. revocations, including secret revocations and external-key binding revocations;
2. role downgrades;
3. controller-set changes, and their vetoes;
4. burns, the burn feed and view claims for `view-once` and `after-n-reads` (§8.4), without file lists or view acknowledgments;
5. device removals and custodian-key revocations;
6. policy generations including holds and consent generations;
7. visibility changes (listing and unlisting, §13.9);
8. sequencer generations;
9. KT heads;
10. link revocations and expiries;
11. webhook registration removals, bridge detachments, and notify registration removals;
12. broker-enforced consent filter changes.

**Execution-evidence journal entry kinds** (exactly these 4):
1. every attempt record (§10.3) with its `effect_id`, claim generation, executor, and `args_commitment`;
2. every recorded outcome status, and the references to sealed outcome details;
3. every disclosure intent and its state (§7.10);
4. every approval consumption (§6.9).

Cross-ref (§10.3) attempt record broker-visible fields: `attempt_id`, `effect_id`, `request_id`, `claim_generation`, `effect_class`, executor device, time, coarse status (`started`, `done`, `failed-definite`, `unknown`), `disclosure_ref` where a disclosure; `args_commitment` (32 bytes, HMAC). The attempt record and the ledger intent of a disclosure are **one append**.

### 2.5 Restoration

| Entity | Fields | Invariants |
|---|---|---|
| **Broker serving mode** | `serving` / `fail-closed` (+ evidence-gap marks) | Fail-closed until operator reconciles journals to completeness. |
| **Restore report** | lists every request marked `outcome-unknown: evidence-gap`, restore outcome and aggregate file report (OP-RST-1) | Produced by restore. |
| **Evidence-gap request mark** | request id, `outcome-unknown: evidence-gap`, effect class | E2 resolved by `ext_key` lookup; E3 to reconciler; never re-executed. |
| **`broker-record-regressed` report** (endpoint side, §4.6) | broker, evidence (local state / hardware counter / other members' checkpoints) | While unresolved, endpoint takes no new E2/E3 work from that broker. |

### 2.6 Security UX (typed answers)

| Entity | Content |
|---|---|
| **Membership event types** | exactly four, each with its own wording: *new principal*; *new device (approved by D2)*; *recovered with recovery key*; *identity re-issued by ⟨org⟩, no continuity*. |
| **Pre-send banner** | lists exactly what changed (membership, egress, bridge); for a bridge, asks whether the user's own messages may cross it (silence = no). |
| **Confidentiality label view** | label, open paths, history line (§3.5); MLS roster with admission provenance and key custody; declared-destinations line with staleness, every bridge by mode and platform, every notify registration; exported-objects line (live and historical); file observations by role (§3.3); operator statement in force (§3.8). |
| **Direct / bridged pair wording** | direct: "locked to you and Q" (lock enforced, §6.11); bridged pair: "bridged conversation with ⟨u⟩ through ⟨bridge⟩ on ⟨platform⟩; the bridge operator and ⟨platform⟩ read everything here", never "direct". |
| **Visibility line** | Private; Unlisted (and who holds a handle or L0 link); Listed (the card exactly as the public sees it) (§13.9). |
| **Disclosure ledger on a message** | links, webhooks, bridge posts, notify notices, projections, reports (§7.10), including possible exposures. |
| **Link panel** | level, verb, retrieval mode, expiry, uses, whether the shortener sees clicks, plain statement of who can read it, including opening paths on which it is host-proof (§13.5). |
| **Handle panel (secret)** | mode (S1, S2, S3); mediated or veiled use class; custodian class and attestation state; enforcement class on each path of use; lineage ledger (bits spent and remaining, lifetime cap); use ledger; any recorded echo; per-use-class normative wording (§6 below). |
| **Consent panel** | every rule with its expiry; any marked "disclosed to host"; any whose acceptance grows with role membership; every bridge platform the user opted in to (§12.9); controller separation class CC-1/CC-2/CC-3 in plain words. |
| **Controller panel** | controller set; change threshold; any pending change with its objection window; for a one-key set: *"Controller takeover: one key."* (§12.9). |
| **Key panel** | every key material bound to the principal (§4.11); its roles; each role binding's expiry; its external-status freshness; its revocation state; every identity attestation with its two directions. |
| **Verification state view** | three visibly distinct states (missing/unchecked, stale, contradicted) (§7.7). |
| **Burn conflict warning** | at request creation and before send: reject or warn when a burn class conflicts with an acceptance contract or a retention floor (§8.3, §8.4). |
| **Revocation explanation** | `rtk explain revocation`: stopped now; stops at time *T*; already escaped (§4.7); for a secret, advice to rotate at its source when it may have been echoed or was ever usable in a contained form by an agent. |
| **Unrecoverable-loss statement** | at enrollment shows exactly what becomes unrecoverable if every recovery secret is lost; requires acknowledgment; available any time from `rtk device`. |
| **Reconciliation inbox** | lists every `outcome-unknown` effect, including those marked `evidence-gap` after a restore, with its attempt record; `rtk reconcile`. |
| **Unavailable guarantee display** | any guarantee whose bound or condition fails shown as **unavailable**, naming the parameter or condition (§3.9). |

### 2.7 Ceremonies

| Entity | Fields | Invariants |
|---|---|---|
| **Ceremony decision class** | one of the classes in §3.CER below | Each class has normative wording; rendered only from typed fields. |
| **Proposal** | **proposal ID**; typed decision fields; decision expiry | Returned with `ceremony-required` to non-conforming callers; completable by a conforming client. |
| **Ceremony confirmation** | signature over the **digest of exactly the rendered decision** (§6.9); channel class (separate device = CC-1 condition; hardware authenticator UP/UV signing the digest = CC-2 condition); short code compared by the human where applicable | What is shown is what is signed. |
| **Conforming ceremony client** | `rtk` CLI (under conditions) or separately built frontend whose build passes the ceremony evidence in its own evidence manifest (§23.2) | Required for every ceremony decision. |
| **Separation label** | "without a separated confirmation" | Applied to decisions made by a human whose only interface is a shell on a CC-3 host. |

---

## 3. Typed operations

Typed outcome strings that appear in this range or that this range's operations must return (exact spelling): `fenced`, `outcome-unknown`, `outcome-unknown: evidence-gap`, `evidence-gap`, `broker-record-regressed`, `contradicted`, `stale`, `ceremony-required`, label text "acknowledged writes may be lost on failover", label text "without a separated confirmation". From cross-referenced sections and required by these paths: `journal-unavailable` (§10.3, T33), `bound-violated:⟨parameter⟩` (§3.9), `policy-input-stale` (§4.10), `confirmed-done` / `confirmed-not-done` / `abandoned` (reconciler, §10.2), `timed-out (state unknown)` (§6.5), `separation-required` (Appendix F1, approvals with CC-3 key).

### 3.FED Federation (§18.1, §18.6, §18.7)

**OP-FED-1 Peer brokers.** Establish a federation link between two brokers.
- Inputs: peer broker identity, its org's pinned root.
- Preconditions: each org pins its own root; trust between orgs is explicit (pinned roots + witnessed KT).
- Effects: members of a space may be homed on different brokers.
- Outcomes: link established; [impl note] a peer whose org root is not pinned is not trusted (no implicit trust).

**OP-FED-2 Resolve handle across federation.** `resolve(name@org.example)`.
- Resolves through the KT log of the org named in the handle, exact match only (§13.9: rate-limited per caller; not enumerable).
- Outcomes: resolved principal card / uniform not-found (§13.9 uniform not-found applies) [cross-ref].

**OP-FED-3 Evaluate foreign role.** On any authorization check involving a role issued by a foreign org.
- Grants only within the scopes that the space's policy delegates to that org's root. Anything outside → denied (`policy-denied`, cross-ref §6.5).

**OP-FED-4 Propagate revocation.** Revocations (including secret revocations §7.11 and external-key binding revocations §4.11) propagate via each org's KT and revocation feed, subject to maximum staleness.
- Federation links carry revocation events **ahead of other traffic** (priority queue).
- During a partition: the revocation reaches the other side when the partition heals, **or** when affected tokens expire (§4.10), whichever is first; token lifetimes bounded by §3.9.
- A decision made with a revocation input older than its freshness bound fails closed with `policy-input-stale` (cross-ref §4.10).

**OP-FED-5 Rotate org root.** Requires signature by the old root **plus** a threshold of the org's signers. Outcome: rotated / refused (missing old-root signature or below threshold).

**OP-FED-6 Handle org root compromise.** A compromised root requires **re-pinning out of band**. Until re-pinned, spaces with members from that org treat its admissions as `stale`.

**OP-FED-7 Route message.** Each message's route header carries its path and a hop limit.
- Every broker deduplicates delivery by message ID. Pass a resealed instruction through to the current sequencer despite an unchanged message ID. Deduplicate acceptance by scoped send identity.
- [impl note] A message arriving at a broker already in its path, or with an exhausted hop limit, is not forwarded (loop prevention is the stated purpose).

### 3.SEQ Sequencing (§18.2–§18.5)

**OP-SEQ-1 Acquire lease (cluster).** Coordinator (Raft) grants (*g*, *h*): *g* greater than any earlier acquisition's generation, *h* unique holder ID.

**OP-SEQ-2 Renew lease.** Requires a majority. Minority side of a partition **cannot renew → stops sequencing**.

**OP-SEQ-3 Advance fence on succession (PostgreSQL).**
`UPDATE sequencer SET generation = g, holder_id = h WHERE space_id = $s AND generation < g` — takes the row lock; waits for in-flight transaction of the old holder to commit or abort; commits only after it.
- Outcome: fence advanced, or 0 rows (generation already ≥ *g*) → this holder is not the current one [impl note: treat as lost lease].
- Object-store journal (cross-ref C3): succession advances the generation in the per-scope head record before the new holder sequences anything.

**OP-SEQ-4 Sequenced write (PostgreSQL)**, the only way to change a space's sequenced state:
1. `SELECT generation, holder_id, next_seq FROM sequencer WHERE space_id = $s FOR UPDATE`.
2. If generation or holder ≠ writer's lease → abort with **`fenced`**.
3. Re-read every row the decision depends on (claims, ledger slices, approval consumption, spend registers, dedup keys) under the lock.
4. Write the item at `next_seq` under `UNIQUE(space_id, seq)` and `UNIQUE(space_id, dedup_key)`.
5. Increment `next_seq`; commit.
- Outcomes: committed at (*g*, *seq*); `fenced`; duplicate rejected by unique constraint (→ deduplicated earlier result) [impl note: map a dedup_key unique violation to returning the earlier result, consistent with §19 journal semantics].
- Applies to maintenance (expiry, compaction) too.

**OP-SEQ-5 Sequenced write (SQLite).** Single writer per DB; same generation and holder check inside the write transaction. Outcome: committed / `fenced`.

**OP-SEQ-6 Accept sequenced item (endpoint or broker).** Reject when item's *g* < highest accepted generation for that space.

**OP-SEQ-7 Issue succession statement (federation).**
- Inputs: new broker (must be in the policy's eligible list), new generation *g+1*, anchor (seq, hash) = last checkpoint every signer has verified.
- Required signers: the succession quorum (*k* of `space:admin` holders; direct space: both principals; bridged pair space: counterpart + represented principal if linked with enrolled devices; never the bridge alone).
- Outcomes: valid statement; invalid (insufficient quorum / ineligible broker / bad generation / anchor not verified by all signers) → not accepted [impl note: name a typed rejection reason].

**OP-SEQ-8 Accept succession statement (endpoint).**
- Accept new sequencer only on valid succession statement. After acceptance, reject the old sequencer.
- Reconcile items after the anchor (OP-SEQ-9).

**OP-SEQ-9 Reconcile post-anchor items.** Anything the old sequencer issued after the anchor is not part of the space's history:
- E1 claims and state changes → revalidated against the new history.
- Register values, including spend registers → recomputed from the new history (§6.13).
- A secret use whose reservation fell after the anchor → reconciled like an E3 attempt.
- E2 and E3 work → reconciled through the execution-evidence journal; for E3, journal entries made after the anchor become `outcome-unknown`.
- Fence the former service for transfers, changes and removal. Seal only necessary live state to the validated successor generation, including access to chunks, retention duties and pending removals. Apply later restrictions first. Only anchored uses grant access. If the predecessor is gone or state or chunks are missing, withhold affected files, report loss and apply OP-RST-1. A returning predecessor verifies authority before acting and retires copies under declared terms. A hostile predecessor may keep copies. Require fresh uploads for drafts and member-card packages.

**OP-SEQ-10 Detect equivocation.** Through checkpoints and witnessed comparison (§7.7) → space enters `contradicted` → members respond with succession (OP-SEQ-7). Also detects over-spend of a sequenced secret budget (§7.11: two winning reservations for the same slot).

**OP-SEQ-11 Side without quorum.** Stops issuing claims and grants.

### 3.STO Storage and journals (§19)

**OP-STO-1 Acknowledge a write.** Waits for commit durable on the configured synchronous standbys. If configuration is asynchronous-only → label "acknowledged writes may be lost on failover"; E1 cannot be claimed for that deployment.

**OP-STO-2 Commit an authority event (journal-first protocol).** Inputs: event, deduplication key, scope.
1. **Validate.** Sequencer for the scope validates the event against primary state **under its fence**. Before validating: confirm `applied_through` == journal head; if not, read missing entries and apply them first (advancing `applied_through`).
2. **Append conditionally** at position `applied_through + 1`, with sequencer generation, previous entry hash, dedup key. CAS: succeeds only if position empty **and** generation current (PostgreSQL journal: unique key on `(scope, position)` + generation check; object store: conditional put + C3 head CAS).
3. **Commit point** = append durable (quorum-acknowledged).
4. **Apply** to primary in one transaction that also advances `applied_through`.
5. **Act**: acknowledge requester, then enforce. Scope's events processed serially.
- Outcomes: acknowledged (then enforced); **`fenced`** (append refused: position taken or generation stale); **the deduplicated earlier result** (retry with same dedup key whose append had landed); `journal-unavailable` when the independent store cannot be reached (cross-ref §10.3/T33; ordinary messages and E1 unaffected).

**OP-STO-3 Commit an attempt record / outcome / disclosure intent / approval consumption** (execution-evidence journal). Same journal-first rule (§10.3): attempt committed when append durable; attempt record and the ledger intent of a disclosure are one append. Outcomes: acknowledged; `journal-unavailable`; `fenced`; stale claim generation → denied (no ack) (§10.3).

**OP-STO-4 Broker startup repair.** Before serving anything, apply every journal entry after `applied_through`.

**OP-STO-5 Checkpoint journal heads with witnesses**; in federated deployments **mirror** journals to peers.

### 3.RST Broker restoration (§19)

**OP-RST-1 Restore broker.**
1. Load the backup.
2. Apply every entry of both journals after the backup's `applied_through`. Burns, revocations, controller-set changes, link, webhook, bridge, and notify removals, attempt records, outcomes, and approval consumptions are applied **before anything is served**. Include policy, holds and view claims. Count all grants but close every open view, including those in the backup, before serving. Apply elapsed ends in order.
3. If **either** journal is unavailable, or a gap appears in its hash chain, or its head is behind the last witnessed (co-signed) head → start **fail-closed**: no dispatch, no admission, no new claims, serves no links, emits no webhooks, posts through no bridge, sends no notices, accepts no E2 or E3 attempt and no authority event. **Cursor reads are allowed.** Stays until an operator reconciles the journals to completeness. File access, new uses and cleanup stay blocked.
4. **Evidence gap.** If the execution-evidence journal cannot be shown complete up to the present → every E2 and E3 request that could have been claimed or attempted since the last witnessed journal head is marked **`outcome-unknown: evidence-gap`**. No executor re-executes any. E2 → outcome lookup by `ext_key` at the external system. E3 → reconciler. Restore report lists them.
5. Endpoints finding the broker's record older than their own state or other members' checkpoints report `broker-record-regressed` and take no new E2/E3 work from that broker until resolved.
6. Before serving, accepting references or removing files, reconcile every surviving store. Restore uses only from the message backup. Serve pre-restore files only through shown uses that survive replay. Withhold the rest from everyone including uploaders. Reject reuse, extension and redeclaration. Require fresh uploads, including for drafts and member-card packages.
7. Preserve every withheld file (including drafts and files absent from the backup) and files whose shown uses have ended. Add the greatest *F* across all generations from backup through replay to the time the former broker was fenced, or restore start if unfenced. Keep bytes through that date even without *C* and regardless of draft or card expiry. Honor longer obligations and all potentially covering holds. Then release under §7.9 once all uses end.
8. Report the gap, withheld count, deferred cleanup date (or open hold, updated on release) and any missing protected data, without listing files. Files used only by lost messages are lost at the broker. Drafts may be lost too and unreadable bytes may remain longer.
- Outcomes: `serving`; `fail-closed` (with reason: journal unavailable / hash-chain gap / head behind witnessed head, per journal); evidence-gap set; restore report.

**OP-RST-2 Operator reconcile journals.** Brings journals to completeness → complete OP-RST-1 before resuming; reconciler resolves each evidence-gap request.

**OP-RST-3 Reconciler resolve** (cross-ref §10.2): record `confirmed-done`, `confirmed-not-done`, or `abandoned`. (`confirmed-not-done` increments `attempt_epoch` for deliberate re-run, §10.3.)

**OP-RST-4 Endpoint regression report** (`broker-record-regressed`, §4.6).

### 3.UX Security UX typed answers (§20)

Each is available as a typed result through the **CLI and the local API**; any separately built frontend must render it without weakening it.

| ID | Operation (question) | Typed result |
|---|---|---|
| UX-1 | Classify membership event | one of four event types with own wording (§2.6). |
| UX-2 | Pre-send growth check | pre-send rule (§4.3, §7.5); under `hold` send pauses until user confirms in a ceremony; banner lists exactly what changed; bridge: asks whether user's own messages may cross; silence = no (§12.9). |
| UX-3 | Who can see this message | confidentiality label + open paths + history line; MLS roster with admission provenance and key custody; declared-destinations line with staleness, every bridge by mode and platform, every notify registration; exported-objects line (live and historical); file observations by role (§3.3); operator statement in force. |
| UX-4 | Is this really two-person | direct: "locked to you and Q" (enforced, §6.11); bridged pair: "bridged conversation with ⟨u⟩ through ⟨bridge⟩ on ⟨platform⟩; the bridge operator and ⟨platform⟩ read everything here"; never "direct". |
| UX-5 | Who could find this space or me | visibility line: Private / Unlisted (+ who holds a handle or L0 link) / Listed (card exactly as public sees it). |
| UX-6 | Has this message left the group | disclosure ledger on the message: links, webhooks, bridge posts, notify notices, projections, reports, including possible exposures. |
| UX-7 | Who can open this link | link panel (fields §2.6). |
| UX-8 | Can my agent read this secret | handle panel (fields §2.6 and wording §6 INV-UX-H*). |
| UX-9 | Who may wake/mention/add/send me secrets | consent panel. |
| UX-10 | Can my agent loosen its own consent | consent panel shows CC-1/CC-2/CC-3 in plain words. |
| UX-11 | Who can take over my controller | controller panel; one-key set: *"Controller takeover: one key."* |
| UX-12 | Which of my keys can do what | key panel. |
| UX-13 | Verification missing/stale/contradicted | three visibly distinct states; `contradicted` stops sending and pauses automation (§7.7). |
| UX-14 | Will burning destroy evidence | at request creation and before send: reject or warn on burn-class conflict with acceptance contract or retention floor. |
| UX-15 | What does revoking stop | `rtk explain revocation <id>`: stopped now; stops at *T*; already escaped; for a secret, rotate-at-source advice. |
| UX-16 | If I lose every recovery secret | enrollment statement + required acknowledgment; `rtk device`. |
| UX-17 | Outcome unknown? | reconciliation inbox + `rtk reconcile`. |
| UX-18 | Is a guarantee in force | unavailable shown with parameter/condition named. |

### 3.CER Ceremony decisions (§20.1)

**OP-CER-0 Reach a ceremony decision through a non-conforming caller.** Any API caller (not a conforming ceremony client) that reaches one of these decisions receives **`ceremony-required`** with a **proposal ID**, which a conforming client can complete.

Decision classes that need a ceremony (exhaustive):
- CER-1 comparing a short authenticated string or code: (a) device linking, (b) approve-on-redeem, (c) join requests into host-confidential spaces, (d) pairing;
- CER-2 signing any controller statement: (a) consent loosening, (b) controller-set changes and (c) vetoes, (d) external-key bindings, (e) reveals to a controller;
- CER-3 (a) answering an `ask` from the airlock, (b) accepting an introduction;
- CER-4 approvals whose registry entry requires a human (§6.9);
- CER-5 (a) confirming a bridge-proposed operation (§17.6), (b) linking a platform account;
- CER-6 (a) opting in to a bridge platform for one's own messages (§12.9), (b) confirming a growth of destinations under `expansion: hold` (§4.3);
- CER-7 acknowledging (a) recovery, (b) re-issue, (c) contradiction, (d) evidence-gap decisions (§4.6, §7.7, §19);
- CER-8 revealing an S3 or `controller`-reveal secret (§7.11).
- Also (from Onboarding text): first-device enrollment and device linking (QR or short authenticated string) are ceremonies.

**OP-CER-1 Complete ceremony (conforming client).** Inputs: proposal ID; typed decision. Must satisfy all four completion conditions (INV-CER-*). Output: signature over digest of exactly the rendered decision; short-code comparison done by the human.
- Outcomes: completed (confirmed/declined); refused where the space requires CC-1 or CC-2 for the decision and the human only has a CC-3 shell; labeled "without a separated confirmation" when made from a CC-3 shell in a space that does not require CC-1/CC-2; lapse at decision expiry (bridge-only human: decisions go to an approver or lapse).
- Cross-ref Appendix F1: for approvals whose registry entry requires a human, a CC-3 key gets **`separation-required`** rather than a labeled pass; a service key never qualifies.

### 3.CLI CLI commands named in range
- `rtk explain revocation <id>` (UX-15).
- `rtk device` (UX-16 statement any time).
- `rtk reconcile` (UX-17).
- `rtk up` (onboarding, §17.5).
- `rtk install --system` (where platform table requires it for SC-2, §17.5).
- [impl note] Typed results also via local API (socket) per §17.5; every answer in UX table needs a `--json` form.

---

## 4. State machines

### 4.1 Sequencer lease per space (cluster)

| State | Event | Next | Notes |
|---|---|---|---|
| no-holder | acquire granted (*g*, *h*) | holder(*g*, *h*), fence not yet advanced | |
| holder, fence pending | `UPDATE … WHERE generation < g` commits | holder(*g*,*h*) active | waits behind old holder's in-flight txn |
| holder active | renew (majority) | holder active | |
| holder active | renew fails (minority partition) | stopped sequencing | consistency over availability |
| holder active | another acquisition commits fence (*g'* > *g*) | deposed | every subsequent write → `fenced` at storage even before noticing |
| deposed | any sequenced write | `fenced` | |

### 4.2 Endpoint/broker view of the sequencer (federation)

| State | Event | Next |
|---|---|---|
| following gen *g* | item with gen ≥ *g* | accept (track highest) |
| following gen *g* | item with gen < highest accepted | reject |
| following gen *g* | valid succession statement (gen *g+1*, anchor) | following *g+1*; reject old sequencer; reconcile post-anchor items |
| following gen *g* | invalid/insufficient succession statement | unchanged (reject statement) |
| any | equivocation detected (checkpoint/witness conflict) | space `contradicted` → initiate succession |

### 4.3 Partition sides

| Side | Behavior |
|---|---|
| Cluster majority | renews lease, continues sequencing |
| Cluster minority | cannot renew; stops sequencing |
| Federation side with succession quorum (k > half of admins) | can appoint successor |
| Federation side without quorum | stops issuing claims and grants; lost availability, stated |

### 4.4 Space verification state (cross-ref §7.7)
`unchecked` → `verified` ↔ `stale`; any → `contradicted` (on authenticated conflicting evidence). `contradicted`: stop sending, pause agent automation (default), preserve evidence, alert owner and operator; broker equivocation → succession (§18.4) + reinit with members agreeing on a checkpoint. Only state from before the fork point carries forward.

### 4.5 Org admission freshness
`fresh` → `stale` (org root compromised) → `fresh` (after out-of-band re-pin).

### 4.6 Authority event / attempt record commit lifecycle

| State | Transition | Next |
|---|---|---|
| received | `applied_through` < head | catching-up (apply missing entries) → received |
| received | validate under fence fails | rejected (typed, e.g. `fenced`, `policy-denied`) |
| validated | conditional append refused (position taken or gen stale) | `fenced` or deduplicated earlier result |
| validated | journal unreachable | `journal-unavailable` |
| validated | append durable | **committed** |
| committed | apply txn (event + `applied_through`) | applied |
| applied | ack + enforce | done |
| committed (crash before apply) | restart | applied (repair before serving) |
| received (crash before commit) | requester retries same dedup key | journal recognizes if append landed → earlier result; else re-run |

### 4.7 Broker restore

```
loading-backup -> applying-journals -> check
check: both journals available AND hash chains unbroken AND heads >= last witnessed heads -> reconcile files (OP-RST-1) -> serving
check: authority journal incomplete -> fail-closed
check: evidence journal incomplete -> fail-closed (step 3 text) + evidence-gap marks (step 4)
fail-closed -> (operator reconciles journals to completeness) -> reconcile files (OP-RST-1) -> serving (resumed); reconciler resolves each evidence-gap request
```
Fail-closed allows cursor reads only.

### 4.8 Evidence-gap request
`outcome-unknown: evidence-gap` → E2: lookup by `ext_key` → resolved; E3: reconciler → `confirmed-done` | `confirmed-not-done` | `abandoned`. Never automatically re-executed.

### 4.9 Endpoint trust in a broker after restore
`normal` → (broker record older than own state or other members' checkpoints) → `broker-record-regressed` (no new E2/E3 work from that broker) → (report resolved) → `normal`.

### 4.10 Ceremony

| State | Event | Next |
|---|---|---|
| — | non-conforming caller reaches decision | `ceremony-required` (proposal ID issued) |
| proposed | conforming client renders from typed fields, human confirms on channel agent cannot drive, signs digest of rendered decision | completed |
| proposed | human declines | declined |
| proposed | decision expiry | lapsed |
| proposed | only CC-3 shell available, space requires CC-1/CC-2 | refused |
| proposed | only CC-3 shell available, space does not require CC-1/CC-2 | completed, labeled "without a separated confirmation" |
| proposed | bridge-only human (no enrolled device) | bridge carries only a locator; decision goes to an approver or lapses |

### 4.11 Automation pause
`running` → (space `contradicted`, or space loses a condition it needs for its label) → `paused` (default). [impl note] resume requires the condition restored or an explicit acknowledgment ceremony (CER-7c for contradiction).

### 4.12 Pre-send hold (`expansion: hold`)
`sending` → (membership, egress, or bridge growth since last send) → `held` (banner listing exactly what changed) → (ceremony confirm, or an agent's policy validates it per §4.3) → `sending`. For a bridge, the opt-in question defaults to no on silence.

---

## 5. Defaults & bounds

| Item | Value | Bound / rule | Source |
|---|---|---|---|
| Designated sequencers per space | 1 | exactly one | §18.2 |
| Successor generation | *g+1* | strictly greater than any accepted | §18.4 |
| Lease generation per acquisition | new | no earlier acquisition held it; unique holder ID | §18.3 |
| Succession quorum *k* | policy | *k* > half of `space:admin` holders for "at most one valid successor" | §18.4 |
| Direct-space quorum | both principals | fixed | §18.4 |
| Bridged pair quorum | counterpart (+ represented principal if linked with enrolled devices) | never the bridge alone | §18.4 |
| BFT ordering | not provided | would need ≥ 3*f*+1 independently operated sequencers per space and a cross-org agreement round per item | §18.5 |
| Cluster liveness | majority | minority stops sequencing | §18.3 |
| Revocation max staleness | via KT/revocation feed | `kt-max-staleness` default 1 h, ≤ 24 h; revocation-feed freshness for a secret use default 5 min, ≤ 15 min | §18.6 → §3.9 |
| Token lifetime (partition revocation bound) | 1 h default | ≤ 24 h any right; ≤ 1 h for rights that start E2/E3, use/relay secrets, spend, declassify, admit, invite, attach bridges, register webhooks | §18.6 → §3.9 |
| Hop limit | per route header | must prevent loops | §18.7 (value not specified; [impl note] choose a small default, e.g. 8, and make it configurable) |
| PostgreSQL isolation | READ COMMITTED | sufficient under row lock | §19 |
| PostgreSQL durability | `synchronous_commit = on`, `synchronous_standby_names` = quorum of standbys | ack waits for sync standbys | §19 |
| PostgreSQL topology (cross-ref C3) | PG 17+; 3 nodes in 3 failure domains (1 primary + 2 sync standbys); Patroni 4+ strict quorum + watchdog over 3-member etcd; `synchronous_standby_names = ANY 1 (…)`; data checksums on; `transaction_timeout` on broker role; 3 broker nodes with multi-host `target_session_attrs=read-write`; pgBackRest WAL archiving to object storage for backup set B; CloudNativePG equivalent on Kubernetes | managed service qualifies only if it acks after durable in a second failure domain and never falls back to async | Appendix C3 |
| SQLite | WAL; one writer per DB; sharded by space | | §19 |
| Journal append position | `applied_through + 1` | CAS on position + generation | §19 |
| Independent store (object store option, cross-ref C3) | retention lock ≥ *B* + 7 days, compliance-mode; durable in a second failure domain before ack; linearizable CAS on per-scope head {position, generation} | put-if-absent alone does not qualify | Appendix C3 |
| Independent store default (cross-ref C3) | PG deployments: second PG cluster same layout, sharing no hosts, storage, credentials, etcd or backup repository; SQLite deployments that configure one: object store | | Appendix C3 |
| Backup retention *B* | declared by operator | none (disclosure accuracy only) | §19, §3.9 |
| Backup disclosure wording | "broker backups may retain ciphertext and file associations for up to *B* days after removal" | | §19, §8.10 |
| Ceremony time limit | none shorter than the decision's own expiry | | §20.1 |
| First-device enrollment and device linking | under one minute for a human | | §20.1 |
| Controller-set objection window (controller panel) | 72 h | ≥ 24 h | §3.9 |
| Dedup retention (journal dedup keys) | 30 days | ≥ longest retry/redrive horizon + max clock skew, and ≥ 7 days | §3.9 |
| W7 (cluster on PG) | acceptance p99 < 100 ms steady state; leases move within the lease timeout | | §21 W7 |
| W5 | attempt and authority ack latency with independent journal measured and published (p99 target stated per deployment) | | §21 W5 |

---

## 6. Invariants & MUST rules

### Federation (§18.1, §18.6, §18.7)
- INV-FED-1: Brokers federate only by peering; a space MAY include members homed on different brokers.
- INV-FED-2: Each org pins its own root; inter-org trust MUST be explicit via pinned roots plus witnessed KT.
- INV-FED-3: Pinned roots MUST NOT be treated as establishing ordering; ordering comes only from sequencing.
- INV-FED-4: A handle `name@org.example` MUST resolve only through the KT log of the org named in it, by exact match only.
- INV-FED-5: A role issued by a foreign org grants authority only within scopes the space's policy delegates to that org's root.
- INV-FED-6: Revocations propagate through each org's KT and revocation feed, subject to a maximum staleness.
- INV-FED-7: Federation links MUST carry revocation events (including secret revocations and external-key binding revocations) ahead of other traffic.
- INV-FED-8: During a partition, a revocation takes effect on the other side no later than min(partition heal, affected token expiry); token lifetimes are bounded by §3.9.
- INV-FED-9: An org root rotates only with a signature from the old root plus a threshold of the org's signers.
- INV-FED-10: A compromised root requires out-of-band re-pinning; until then, spaces with members from that org treat its admissions as `stale`.
- INV-FED-11: Each message's route header carries its path and a hop limit; routing loops MUST NOT occur.
- INV-FED-12: Every broker deduplicates delivery by message ID while allowing resealed submissions through.
- INV-FED-13: Every broker on a route, and the sequencer, publishes an operator statement (§3.8), and the space's label links to all of them.
- INV-FED-14: Links, webhooks, bridges, and consent filters are homed on the creator's or registrant's home broker.
- INV-FED-15: When a space is federated, its configuration states the metadata exposure (each member's home broker, every forwarding broker, sequencer sees whole-space metadata).
- INV-FED-16: Every broker on a route sees the header metadata of the traffic it handles; that includes each member's home broker and every forwarding broker. The **sequencer sees the metadata for the entire space.** The exposure disclosure (INV-FED-15) and the label's operator-statement links (INV-FED-13) MUST cover all of them. All hops see file presence. Only the designated sequencer reads submitted groupings. Transfer and combined observations follow §3.3.

### Sequencing (§18.2–§18.5)
- INV-SEQ-1: Each space has exactly one designated sequencer holding a lease at generation *g*.
- INV-SEQ-2: Every sequenced item carries (*g*, *seq*).
- INV-SEQ-3: Endpoints and brokers reject any item whose generation is lower than the highest generation they have accepted.
- INV-SEQ-4: Each lease acquisition gets a generation no earlier acquisition held, and a unique holder ID.
- INV-SEQ-5: Safety never depends on lease timing; only the storage fence provides it.
- INV-SEQ-6: A deposed sequencer fails at storage even if it has not noticed it lost the lease.
- INV-SEQ-7: Two processes holding the same lease serialize instead of interleaving.
- INV-SEQ-8: The minority side of a partition cannot renew the lease and stops sequencing; liveness requires a majority. This is a deliberate choice of consistency over availability.
- INV-SEQ-9: A succession statement is signed by the succession quorum and contains the new broker, generation *g+1*, and an anchor (sequence number and hash of the last checkpoint every signer verified).
- INV-SEQ-10: The new broker MUST be one the space's succession policy names as eligible.
- INV-SEQ-11: A direct space's succession quorum is both its principals; a bridged pair space's quorum is its counterpart and (if linked with enrolled devices) the represented principal, never the bridge alone.
- INV-SEQ-12: An endpoint accepts a new sequencer only on a valid succession statement, and after acceptance rejects the old sequencer.
- INV-SEQ-13: Items issued by the old sequencer after the anchor are not part of the space's history.
- INV-SEQ-14: After succession, E1 claims and state changes are revalidated against the new history.
- INV-SEQ-15: After succession, register values including spend registers are recomputed from the new history.
- INV-SEQ-16: A secret use whose reservation fell after the anchor is reconciled like an E3 attempt.
- INV-SEQ-17: E2 and E3 work is reconciled through the execution-evidence journal; E3 journal entries made after the anchor become `outcome-unknown`.
- INV-SEQ-18: With *k* > half of the admins, at most one side of a partition can gather a quorum, so at most one valid successor exists. (Rationale, PRD: without this rule both partitions could issue plausible orders and claims, and reconciliation afterward would find duplicate consequential actions.)
- INV-SEQ-19: The side without a quorum stops issuing claims and grants. The cost is lost availability on that side, and it is stated (disclosed, not hidden).
- INV-SEQ-20: For liveness, sequencers are assumed to fail only by crashing.
- INV-SEQ-21: Equivocation is detected (checkpoints and witnessed comparison, §7.7), putting the space in `contradicted`, and members respond with succession.
- INV-SEQ-22: Equivocation is the only way to over-spend a sequenced secret budget, and it is detected the same way.
- INV-SEQ-23: Equivocation is labeled **verified**, not **enforced**, and the label says so; Ratatoskr MUST NOT claim BFT ordering (it would need at least 3*f*+1 independently operated sequencers per space and an agreement round across organizations for every sequenced item, a cost and operating model that does not fit spaces made of two agents on a laptop, or a small team).

### Storage and fencing (§19)
- INV-STO-1: Storage sits behind one interface; SQLite and PostgreSQL reference backends pass the same evidence set (§23); any other backend implements the same interface and passes the same evidence set.
- INV-STO-2: SQLite runs in WAL mode, one writer per database, sharded by space.
- INV-STO-3: PostgreSQL has exactly one `sequencer` row per space: `(space_id PRIMARY KEY, generation, holder_id, next_seq)`.
- INV-STO-4: Succession advances the fence with `UPDATE sequencer SET generation = g, holder_id = h WHERE space_id = $s AND generation < g` under the row lock.
- INV-STO-5: Every sequenced transaction starts with `SELECT generation, holder_id, next_seq … FOR UPDATE`; on generation or holder mismatch it aborts with `fenced`.
- INV-STO-5a: "The stored generation matches" is not enough on its own, because two processes can hold the same generation and a check made outside the commit can race with succession. The generation **and holder** check MUST be made inside the committing transaction while the row lock is held, so the check and the commit are atomic with respect to succession: either succession committed first (this check sees the new generation and aborts with `fenced`), or this transaction committed first under the old generation, which is a legitimate ordering.
- INV-STO-5b: Succession's fence `UPDATE` takes the row lock, so it waits for any in-flight transaction of the old holder to commit or abort, and commits only after it.
- INV-STO-6: Inside the transaction, the writer re-reads every row its decision depends on (claims, ledger slices, approval consumption, spend registers, dedup keys) and MUST NOT decide from an in-memory copy.
- INV-STO-7: Items are written at `next_seq` under `UNIQUE(space_id, seq)` and `UNIQUE(space_id, dedup_key)`; `next_seq` is incremented in the same transaction.
- INV-STO-8: Every write to a space's sequenced state goes through the row lock, including expiry and compaction; nothing writes around it.
- INV-STO-9: READ COMMITTED is sufficient, because the row lock serializes every writer of the space and every read in step 4 happens after the lock is held. A duplicated process that holds the same lease serializes behind the lock and decides from the same stored state, and duplicates are rejected by the unique constraints.
- INV-STO-10: PostgreSQL durability: `synchronous_commit = on` with `synchronous_standby_names` set to a quorum of standbys.
- INV-STO-11: Ledger slices, claims, partitioned and sequenced secret budgets, and approval consumption commit under this construction with their dedup key and fencing check.
- INV-STO-12: SQLite applies the same generation and holder check inside its write transaction.
- INV-STO-13: Acknowledgments to senders wait for the commit to be durable on the configured synchronous standbys.
- INV-STO-14: An asynchronous-only replication configuration is labeled "acknowledged writes may be lost on failover" and MUST NOT claim E1 for that deployment (an acknowledged write lost in an asynchronous failover would break E1).
- INV-STO-15: The independent store is never the same database as the primary store or its backups; it is a separately operated PostgreSQL cluster with synchronous quorum commit, or an append-only object store with retention locking and conditional writes.
- INV-STO-16: Encryption at rest for broker storage covers metadata on either backend through volume or storage-layer encryption. PostgreSQL provides no encryption of its own data files, so the operator statement names what is used (§3.8). Sealed content is already ciphertext.
- INV-STO-17: Backup retention is bounded and declared (*B* days), and the envelope disclosure states "broker backups may retain ciphertext and file associations for up to *B* days after removal".
- INV-STO-18: Expiry ends access. Apply §§7.9, 8 and OP-RST-1 before removal. No additional recoverable use record.
- INV-STO-19: Under the same fence all processes MUST serialize chunk grants, changes to uses, burns, holds, expiry, succession and retirement against current committed state. Block stale reads and removal during unapplied decisions. Preserve chunks and pending removals across failover. Only the retired instance may be removed, even after retries. Never reuse a retired reference.

### Journals and commit protocol (§19)
- INV-JNL-1: Both journals live outside the backup set and are restored under the same rule. (Why journals and not a high-water mark: a high-water mark only records that events happened; it does not hold what is needed to rebuild current policy, or to know what has already been done in the world. A restore design that relies on high-water marks alone does not conform.)
- INV-JNL-2: The independent journal is the commit point for every event it holds; the primary store is a derived view of it.
- INV-JNL-3: Before validating, the sequencer confirms `applied_through` equals the journal head and applies missing entries first.
- INV-JNL-4: The append is at position `applied_through + 1` and carries sequencer generation, previous entry's hash, and the event's dedup key.
- INV-JNL-5: The append is compare-and-set: it succeeds only if the position is empty and the generation is current; a deposed or duplicated sequencer's append fails.
- INV-JNL-6: An event is committed exactly when its append is durable (quorum-acknowledged); not before.
- INV-JNL-7: The primary applies the event in one transaction that also advances `applied_through`.
- INV-JNL-8: The broker acknowledges the requester and enforces consequences only after the apply.
- INV-JNL-9: The sequencer processes a scope's events serially, so nothing acts on primary state between the commit point (step 3) and the apply (step 4).
- INV-JNL-10: A retry with the same dedup key is recognized by the journal if the append landed (returns the earlier result).
- INV-JNL-11: At restart, before serving anything, the broker applies every journal entry after `applied_through`.
- INV-JNL-12: An event in the journal is never treated as "an event that never committed."
- INV-JNL-13: Execution-evidence records follow the same rule: an attempt is committed when its append is durable; an attempt record and the ledger intent of a disclosure are one append.
- INV-JNL-14: Both journals are hash-chained; their heads are checkpointed with the witnesses; in federated deployments they are mirrored to peers.
- INV-JNL-15: "The journal is complete" means exactly: its hash chain is unbroken and its head is at or beyond the last witnessed head. An event absent from an unbroken journal never committed.
- INV-JNL-16 (cross-ref §23.3 prohibited): An authority event is never acknowledged or enforced before durable in the authority journal, nor applied to the primary without a journal entry.
- INV-JNL-17 (cross-ref §10.3): An E2/E3 attempt is never acknowledged before the record is durable in the independent journal; the executor makes no E2/E3 call without that acknowledgment.
- INV-JNL-18: Authority events pay one extra quorum round trip (the independent-journal append), which ordinary messages do not; that cost is measured (W5). Ordinary messages MUST NOT be routed through the journal commit path.
- INV-JNL-19: Storing a journal "separately" is not by itself sufficient: the journal MUST be the commit point, because a crash between a primary commit and a journal append would leave a revocation a later restore could lose, and a crash the other way would leave a journal entry for an event the primary never applied. A design that commits to the primary first and appends to the journal afterward (or the reverse as two independent commits) does not conform.

### Restoration (§19)
- INV-RST-1: Restore applies every entry of both journals after the backup's `applied_through` before anything is served (burns, revocations, controller-set changes, link/webhook/bridge/notify removals, attempt records, outcomes, approval consumptions).
- INV-RST-2: If either journal is unavailable, has a hash-chain gap, or has a head behind the last witnessed head, the broker starts fail-closed: no dispatch, no admission, no new claims, no links served, no webhooks emitted, no bridge posts, no notices, no E2/E3 attempt accepted, no authority event accepted.
- INV-RST-3: In fail-closed mode, cursor reads are allowed. This grants no file access.
- INV-RST-4: Fail-closed persists until an operator reconciles the journals to completeness.
- INV-RST-5: If the execution-evidence journal cannot be shown complete up to the present, every E2 and E3 request that could have been claimed or attempted since the last witnessed journal head is marked `outcome-unknown: evidence-gap`.
- INV-RST-6: No executor re-executes any evidence-gap request; E2 resolves by outcome lookup by `ext_key`; E3 goes to the reconciler.
- INV-RST-7: The restore report lists every evidence-gap request.
- INV-RST-8: Endpoints that find the broker's record older than their own state or other members' checkpoints report `broker-record-regressed` and take no new E2/E3 work from that broker until resolved.
- INV-RST-9: With complete journals, restoring a broker never revives revoked authority, revoked links or secrets, removed webhooks/bridges/notify registrations, a replaced controller key, or burned ciphertext, and never causes an E3 effect to run twice.
- INV-RST-10: When journals are incomplete, the broker says so and fails closed; nothing is silently assumed.
- INV-RST-11: Restoring a broker does nothing for an endpoint; endpoint restore is §4.6.

### Security UX (§20)
- INV-UX-1: Ratatoskr ships no graphical frontend; each answer in the §20 table is available as a typed result through the CLI and the local API. These are security decisions, not interface polish.
- INV-UX-1a: Typed availability is not the same as a decision a human understood and confirmed; returning a decision as JSON establishes only that a machine can reach it. Decisions that need a human are governed by §20.1 (ceremonies), never satisfied by the typed answer alone.
- INV-UX-2: Any separately built frontend must render each typed answer without weakening it.
- INV-UX-3: A warning never coexists with unrestricted automation: whenever a space is `contradicted` or loses a condition it needs for its label, agent automation in that space pauses by default.
- INV-UX-4: New principal, new device, recovery, and re-issue are four distinct event types, each with its own wording: *new principal*; *new device (approved by D2)*; *recovered with recovery key*; *identity re-issued by ⟨org⟩, no continuity*.
- INV-UX-5: Under `hold`, sending pauses until the user confirms in a ceremony; the banner lists exactly what changed.
- INV-UX-6: For bridge growth, the banner asks whether the user's own messages may cross the bridge, and silence means no.
- INV-UX-7: A direct space shows "locked to you and Q" and the lock is enforced (§6.11).
- INV-UX-8: A bridged pair space shows "bridged conversation with ⟨u⟩ through ⟨bridge⟩ on ⟨platform⟩; the bridge operator and ⟨platform⟩ read everything here," and is never called "direct."
- INV-UX-9: The visibility line shows Private, Unlisted (with who holds a handle or L0 link), or Listed (with the card exactly as the public sees it).
- INV-UX-10: The disclosure ledger on a message lists links, webhooks, bridge posts, notify notices, projections, reports, including possible exposures.
- INV-UX-11: The link panel shows level, verb, retrieval mode, expiry, uses, whether the shortener sees clicks, and a plain statement of who can read it including opening paths on which it is host-proof.
- INV-UX-H1 (veiled use wording): *"never given to your agent; it can learn at most ⟨Q_L⟩ bits about the live value through charged channels"*.
- INV-UX-H2 (key-bound): *"never given to your agent; the destination never holds the key"*.
- INV-UX-H3 (twin-gated bearer read): *"never given to your agent; if the destination reflects it per request without singling out one of the two keys, your agent's chance of learning m bits before detection is at most 2^−m for a near-uniform projected field, and in general at most p_f = Pr[f(primary)=f(twin)] for that field, shown on the handle. A destination holds the bearer value and can return a function of it, or disclose it, undetected."*
- INV-UX-H4 (other bearer operations): *"never given to your agent; secret from it only if the destination does not reflect it (reviewed, not tested)"*.
- INV-UX-H5 (pass-through): *"never given to your agent, but not secret from it if it tries"*.
- INV-UX-H6 (every bearer or symmetric credential): *"the destination holds the value."*
- INV-UX-H7 (key adapters): *"your agent can cause the gate to sign ⟨objects⟩ as ⟨principal⟩ within budget."*
- INV-UX-H8 (bare-bearer destinations): *"the destination holds independently exercisable authority until the issuer expires or revokes it."*
- INV-UX-12: The handle panel shows mode (S1/S2/S3), mediated or veiled use class, custodian class and attestation state, enforcement class on each path of use, the lineage ledger (bits spent and remaining, lifetime cap), the use ledger, and any recorded echo, and for every use the class wording above.
- INV-UX-13: The consent panel lists every rule with expiry, any marked "disclosed to host", any whose acceptance grows with role membership, every bridge platform opted in to, and the controller separation class (CC-1/CC-2/CC-3) in plain words.
- INV-UX-14: The controller panel shows the controller set, change threshold, any pending change with its objection window, and for a one-key set *"Controller takeover: one key."*
- INV-UX-15: The key panel lists every key material bound to the principal, its roles, each role binding's expiry, its external-status freshness, its revocation state, and every identity attestation with its two directions.
- INV-UX-16: Missing, stale, and contradicted verification are three visibly distinct states; `contradicted` stops sending and pauses automation.
- INV-UX-17: At request creation and before a send, Ratatoskr rejects or warns when a burn class conflicts with an acceptance contract or a retention floor.
- INV-UX-18: `rtk explain revocation` returns stopped now / stops at *T* / already escaped; for a secret, it advises rotating at source when it may have been echoed or was ever usable in a contained form by an agent.
- INV-UX-19: At enrollment, the client shows exactly what becomes unrecoverable if every recovery secret is lost and requires acknowledgment; the same statement is available any time from `rtk device`.
- INV-UX-20: A reconciliation inbox lists every `outcome-unknown` effect, including `evidence-gap` ones after a restore, with its attempt record; `rtk reconcile` resolves them.
- INV-UX-21: Any guarantee whose bound or condition fails is shown as unavailable, with the parameter or condition named; never as a weaker form.

### Ceremonies (§20.1)
- INV-CER-0: A ceremony exists for decisions that are only meaningful if a human made them, understood them, and could not have been impersonated by the agent in the loop.
- INV-CER-1: Every decision in classes CER-1…CER-8 (plus first-device enrollment and device linking) requires a ceremony.
- INV-CER-2 (condition 1): The confirmation comes from a channel the agent cannot drive: a separate device of the human (CC-1 condition) or a hardware authenticator's user-presence or user-verification step that signs the digest of the decision (CC-2 condition).
- INV-CER-3: A terminal on the agent's host is not such a channel by itself; a TTY check MUST NOT be accepted as proof of who answered.
- INV-CER-4 (condition 2): The ceremony client renders the decision from its typed fields using the normative wording for that decision class; it never renders text supplied by a peer, a bridge, a model, or the requester's prose.
- INV-CER-5 (condition 3): The confirmation signs the digest of exactly the rendered decision (§6.9).
- INV-CER-6: A short code shown on both sides is compared by the human, not by software.
- INV-CER-7 (condition 4): Presentation is plain text that works with screen readers, carries no meaning by color alone, and has no time limit shorter than the decision's own expiry.
- INV-CER-8: A ceremony is complete only when all four conditions hold.
- INV-CER-9: The `rtk` CLI is a conforming ceremony client only when it runs on a device of the human that hosts no agent with access to the human's session, or when it requires a hardware authenticator's presence for the decision.
- INV-CER-10: A separately built frontend conforms only when its build passes the ceremony evidence in its own evidence manifest (§23.2).
- INV-CER-11: Any other API caller reaching a ceremony decision receives `ceremony-required` with a proposal ID that a conforming client can complete.
- INV-CER-12: A guarantee that depends on a ceremony is unavailable wherever no conforming client exists for that human.
- INV-CER-13: A bridge-only human with no enrolled device cannot approve, be a controller, answer an `ask`, confirm a proposed operation, or opt in to a bridge; their bridge carries only locators to those decisions, which go to an approver or lapse.
- INV-CER-14: A human whose only interface is a shell on a CC-3 host has no ceremony channel; their decisions are labeled as made "without a separated confirmation", and spaces that require CC-1 or CC-2 for them refuse.

### Onboarding (§20.1)
- INV-ONB-1: Onboarding uses a signed native installer or signed platform package, then `rtk up`, or `rtk install --system` where the platform table requires it for SC-2.
- INV-ONB-2: First-device enrollment and device linking (QR or short authenticated string) are ceremonies and take under a minute for a human.
- INV-ONB-3: Recovery-key setup and the second controller key of the default controller set are part of enrollment, not separate steps.
- INV-ONB-4: A bridge-only human may start from the bridge and enroll later; until then they are bridge-asserted or linked with the implied ceilings, their conversations are bridged pair spaces, and every ceremony is unavailable to them.

---

## 7. Behavioral acceptance tests

Tests are whole-path (broker + endpoints + storage + journals) unless stated. "Harness" means the deterministic simulation/rehearsal harness; "real" means real processes with real PostgreSQL/SQLite.

### Federation
- **AT-FED-1 Cross-broker space.** Given brokers B1 (org A) and B2 (org B) peered with pinned roots and witnessed KT, When alice@a (homed B1) and bob@b (homed B2) join one space, Then both can send and receive, and every item carries (*g*, *seq*) from the single designated sequencer.
- **AT-FED-2 Handle exact match.** Given bob@b.example registered in org B's KT, When alice resolves `bob@b.example`, Then it resolves via org B's KT; When she resolves a prefix, a near-miss name, or `bob@c.example` (same name, different org), Then she gets uniform not-found (exact match only; no enumeration), and the org is shown with every resolved handle.
- **AT-FED-3 Foreign role scoping.** Given space policy delegates scope S to org B's root, When a principal with an org-B-issued role attempts an action in scope S, Then it is allowed; outside S, Then it is denied.
- **AT-FED-4 Revocation priority.** Given a federation link saturated with ordinary traffic, When org A revokes a device (and separately a secret and an external-key binding), Then the revocation events are delivered over the link ahead of the queued traffic.
- **AT-FED-5 Revocation across partition.** Given B1 and B2 partitioned, When org A revokes a token holder's device on B1, Then on B2 the revoked token stops being honored at min(heal time, token expiry); with token lifetime 1 h and partition 3 h, it stops at expiry; with partition 10 min, it stops at heal.
- **AT-FED-6 Token lifetime bound.** When a token with a lifetime exceeding §3.9's bound is presented across a federation link, Then it is refused (cross-ref §4.10).
- **AT-FED-7 Root rotation.** When org A rotates its root with old-root signature + threshold of signers, Then peers accept it; When either is missing, Then peers reject the rotation.
- **AT-FED-8 Compromised root.** Given org B's root flagged compromised, Then spaces with org-B members show org-B admissions as `stale` until an out-of-band re-pin, after which they return to normal.
- **AT-FED-9 Routing loop.** Given three brokers configured in a cycle, When a message is forwarded, Then the hop limit/path stops it, and each broker delivers it at most once (dedup by message ID); a replayed message ID is dropped.
- **AT-FED-10 Exposure disclosure.** Given a federated space, When a member queries the space configuration/label, Then it states federation exposure and links to the operator statement of the sequencer and every broker on its routes. Check §3.3 at each hop, including a resealed retry and a rejected declaration.
- **AT-FED-11 Homing.** When a member creates a link, webhook, bridge, or consent filter in a federated space, Then the object is homed on that member's home broker, and the sequencer sees only the sealed control message headers.

### Sequencing within a cluster
- **AT-SEQ-1 Deposed sequencer at storage (PG, real).** Given sequencer process P1 holds (*g*=5, *h1*), When the coordinator grants (*g*=6, *h2*) to P2 and P2 advances the fence, and P1 (unaware) attempts a sequenced write, Then P1's transaction aborts with `fenced` and no item is written.
- **AT-SEQ-2 Fence waits for in-flight txn (PG, real).** Given P1 has an open sequenced txn holding the row lock, When P2 runs the fence `UPDATE`, Then P2 blocks until P1 commits/aborts; P1's commit (old generation) is retained as a legitimate ordering and P2's subsequent writes continue at the next `next_seq`.
- **AT-SEQ-3 Duplicated sequencer (PG, real).** Given two processes holding the same lease (*g*, *h*), When both write concurrently with the same and with different dedup keys, Then they serialize behind the row lock, no `seq` is duplicated, no dedup key is duplicated, and the duplicate write returns the earlier result.
- **AT-SEQ-4 Decisions from stored state.** Given P1 has a stale in-memory cache of a claim, When another holder changed the claim in storage, Then P1's decision (made under the lock) reflects stored state.
- **AT-SEQ-5 Maintenance through the lock.** When expiry/compaction runs concurrently with a fenced-out sequencer, Then maintenance writes also take the row lock and a deposed maintenance process gets `fenced`.
- **AT-SEQ-6 SQLite fence.** Given SQLite backend, When a writer with an outdated (*g*, *h*) attempts a write transaction, Then it fails with `fenced`.
- **AT-SEQ-7 Minority partition stops (harness + real Raft).** Given a 3-node broker cluster, When one node is partitioned while it is leader/holder, Then it cannot renew and stops sequencing; the majority side acquires a new lease (*g+1*) and continues within the lease timeout; no item with the old generation is accepted after endpoints see *g+1*.
- **AT-SEQ-8 Lower generation rejected.** Given an endpoint that has accepted generation 7, When it receives an item with generation 6, Then it rejects it.
- **AT-SEQ-9 Async replication label (real PG).** Given PostgreSQL configured with only asynchronous standbys, Then the deployment's label states "acknowledged writes may be lost on failover" and no E1 claim is presented; with synchronous quorum standbys, Then acknowledgments wait for standby durability and a primary kill loses no acknowledged write (W7).
- **AT-SEQ-10 Files on two PostgreSQL brokers.** Race duplicate holders accepting reuse and retiring the same file. Verify one serialized outcome and no stale grants after burn. Depose a worker between retirement and deletion. Retry cleanup after failover and verify the replacement upload survives.

### Succession across federation
- **AT-SUC-1 Valid succession.** Given a federated space with 5 admins, *k*=3, eligible brokers {B1, B2}, When 3 admins sign a succession statement (B2, *g+1*, anchor = verified checkpoint), Then endpoints switch to B2 and reject B1's subsequent items.
- **AT-SUC-2 Insufficient quorum.** When only 2 of 5 admins sign, Then endpoints reject the statement and keep the old sequencer.
- **AT-SUC-3 Ineligible broker.** When the statement names a broker not in the policy's eligible list, Then it is rejected.
- **AT-SUC-4 Split-brain prevention (harness).** Given 5 admins partitioned 3|2 with *k*=3, Then only the 3-side can produce a valid successor; the 2-side stops issuing claims and grants; after heal, no duplicate consequential actions exist.
- **AT-SUC-5 Direct space quorum.** Given a direct space, When only one principal signs, Then the statement is invalid; both → valid.
- **AT-SUC-6 Bridged pair quorum.** Given a bridged pair space, When the bridge alone signs, Then invalid; counterpart (+ represented principal if linked with enrolled devices) → valid.
- **AT-SUC-7 Post-anchor E1 revalidation.** Given the old sequencer issued a claim at seq > anchor, When succession completes, Then that claim is not in history and is revalidated against the new history (it may be re-granted or denied).
- **AT-SUC-8 Register recompute.** Given a register and a spend register written after the anchor, Then their values are recomputed from the new history; a secret-use reservation after the anchor is reconciled like an E3 attempt (outcome-unknown if attempted).
- **AT-SUC-9 E3 after anchor.** Given an E3 attempt journaled after the anchor with no outcome, Then after succession it is `outcome-unknown` and appears in the reconciliation inbox; it is not re-executed.
- **AT-SUC-10 E2 after anchor.** Given an E2 attempt after the anchor, Then it is reconciled via the evidence journal and outcome lookup by `ext_key`, with no duplicate at a conforming external system.
- **AT-SUC-11 Files.** Transfer live state to a validated successor. An anchored use survives, a later burn still restricts access and a discarded post-anchor use grants none. Check the predecessor is fenced. Repeat without the predecessor and verify withholding and loss disclosure. Verify drafts and card packages require fresh uploads.

### Byzantine detection
- **AT-BYZ-1 Equivocation detected.** Given a sequencer that shows two members different items at the same position, When members exchange checkpoints / witnessed comparison, Then the space enters `contradicted`, sending stops, automation pauses, evidence preserved, owner and operator alerted; members initiate succession.
- **AT-BYZ-2 Over-spend detection.** Given a sequenced secret budget with one slot left and an equivocating sequencer that lets two custodians win it, Then the duplicate reservation is detected and the space is `contradicted`.
- **AT-BYZ-3 Label honesty.** Then `rtk explain` / labels show equivocation protection as **verified**, not enforced, and no BFT claim.

### Journals and commit protocol
- **AT-JNL-1 Happy path.** When a revocation with dedup key K is submitted, Then the journal append at `applied_through+1` becomes durable, the primary applies it and advances `applied_through`, then the requester is acknowledged and the revocation enforced (in that order; ack never precedes durable append).
- **AT-JNL-2 Crash before commit point.** Given a crash before the append is durable, Then the requester has no ack; on retry with K, if the append had landed the journal returns the earlier result; otherwise the event is committed once. No double application.
- **AT-JNL-3 Crash between commit and apply.** Given a crash after durable append and before primary apply, When the broker restarts, Then before serving anything it applies all entries after `applied_through`; the revocation is in force; the requester's retry with K gets the earlier result.
- **AT-JNL-4 Behind head.** Given the primary's `applied_through` < journal head, When a new authority event arrives, Then the sequencer first applies missing entries, then validates.
- **AT-JNL-5 Deposed append.** Given a deposed sequencer (old generation), When it attempts a journal append, Then the CAS fails and the requester gets `fenced` (PostgreSQL journal and object-store journal both).
- **AT-JNL-6 Duplicated append.** Given two processes racing for the same position, Then exactly one append wins; the other gets `fenced` or the deduplicated earlier result.
- **AT-JNL-7 Journal unavailable.** Given the independent store unreachable, When an authority event or an E2/E3 attempt is submitted, Then it is refused with `journal-unavailable` and no external call is made; ordinary messages and E1 effects continue.
- **AT-JNL-8 Disclosure single append.** When a disclosure-type attempt is recorded, Then the attempt record and the disclosure ledger intent are one journal entry.
- **AT-JNL-9 Hash chain and witness checkpoint.** Then each entry's previous-hash links to its predecessor, and journal heads are checkpointed with witnesses; in a federated deployment the journal is mirrored to peers.
- **AT-JNL-10 Independent store separation.** When a deployment configures the independent store as the same database as the primary or its backups, Then configuration is refused [impl note: or the dependent guarantee labeled unavailable].
- **AT-JNL-11 W5 metrics.** Then attempt and authority ack latency with the independent journal is measured and published.

### Broker restoration
- **AT-RST-1 Restore with intact journals revives nothing revoked.** Given a backup taken before: a revocation, a link revocation, a secret revocation, a webhook removal, a bridge detachment, a notify removal, a controller key replacement, and a burn; When the broker restores from that backup with both journals intact, Then all of those are applied before serving; the revoked link is not served, the removed webhook emits nothing, the bridge posts nothing, the old controller key is rejected, burned ciphertext is not served.
- **AT-RST-2 E3 never twice (canonical, §21.3).** Given an E3 attempt that took effect after the backup, When restored with the evidence journal intact, Then the attempt is recovered and not re-executed; When restored with the evidence journal lost, Then the request is `outcome-unknown: evidence-gap`, appears in the restore report and reconciliation inbox, and is not re-executed.
- **AT-RST-3 Authority journal unavailable → fail-closed.** Given the authority journal unreachable at restore, Then the broker does no dispatch, no admission, no new claims, serves no links, emits no webhooks, posts through no bridge, sends no notices, accepts no E2/E3 attempt and no authority event; cursor reads succeed. Cursor access allows neither file access nor deletion.
- **AT-RST-4 Hash-chain gap → fail-closed.** Given a journal with a missing/corrupted entry, Then the broker starts fail-closed.
- **AT-RST-5 Head behind witnessed head → fail-closed.** Given a journal whose head is behind the last witness-co-signed head, Then the broker starts fail-closed.
- **AT-RST-6 Evidence journal incomplete.** Given the execution-evidence journal cannot be shown complete, Then every E2/E3 request claimable/attempted since the last witnessed head is marked `outcome-unknown: evidence-gap`; E2 resolve by `ext_key` lookup with no duplicate; E3 go to the reconciler; new E2/E3 attempts are refused.
- **AT-RST-7 Operator reconcile.** Given fail-closed, When an operator reconciles the journals to completeness, Then the broker resumes serving, and the reconciler resolves each evidence-gap request (`confirmed-done` / `confirmed-not-done` / `abandoned`).
- **AT-RST-8 Endpoint detects regressed broker.** Given an endpoint whose state (or other members' checkpoints) is newer than the restored broker's record, Then it reports `broker-record-regressed` and takes no new E2/E3 work from that broker until resolved.
- **AT-RST-9 No committed revocation lost, no uncommitted applied (W5).** Under fault injection at every commit-protocol step, Then no committed revocation is lost and no uncommitted one is applied.
- **AT-RST-10 Broker restore does not restore endpoints.** Then endpoint state is untouched by broker restore (endpoint restore is a separate §4.6 path).
- **AT-RST-11 Backup disclosure.** Then the envelope disclosure and operator statement state "broker backups may retain ciphertext and file associations for up to *B* days after removal" and the storage encryption used.
- **AT-RST-12 Acceptance and burn after backup.** On both backends back up a draft, accept a message using it and globally burn it before draft expiry. Restore with complete journals. Neither member nor uploader can read a chunk, reuse, extend or relabel it as cards. A fresh upload works. With the former broker fenced on day 3 and a floor *F* of 7 d, verify one withheld file, no list, cleanup due day 10, bytes intact until then and removed within 24 hours of release. Repeat with a covering hold through day 12 and verify deferred removal.
  - Repeat with an upload absent from the backup but present in storage, then with an unused draft and a card package uploaded before day 0 and due to expire between days 3 and 10. Preserve all bytes through day 10 without serving them. Require fresh uploads.
  - For a `view-once` message with a file, back up the accepted message, claim, then restore. Repeat in the order claim, backup, signed acknowledgment, restore. In both cases refuse the next chunk and a new claim to every device of that principal. For `after-n-reads` with n = 2, only a fresh second claim restores access. No third claim succeeds.
- **AT-RST-13 Lost second use.** Back up a live use, accept another, then restore with no ceiling and a floor raised and then lowered after backup. Only the shown use works. End it before the restore start plus the peak floor (no prior fencing). Verify denial, preservation through that date and subsequent removal. Repeat with the shown use burned during the gap, a stale replica and another restore. No access returns.

### Security UX
- **AT-UX-1 Four event types.** Given a principal added, a device added (approved by D2), a recovery-key recovery, and an org re-issue, Then the CLI/API return four distinct typed events with the four wordings.
- **AT-UX-2 Pre-send hold.** Given a host-confidential space (`expansion: hold`), When a new member device or a bridge is added and the user sends, Then send pauses; the banner lists exactly what changed; for the bridge, user's messages do not cross unless they opt in (silence = no); after ceremony confirmation, send proceeds.
- **AT-UX-3 Who can see.** Then the typed result includes label, open paths, history, roster with provenance and key custody, declared-destinations with staleness, bridges by mode and platform, notify registrations, exported-objects line live and historical, file observations by role, operator statement in force.
- **AT-UX-4 Direct vs bridged pair wording.** Then a direct space shows "locked to you and Q"; a bridged pair space shows the bridged wording and never "direct"; attempting to add a third party to a direct space is refused (lock enforced).
- **AT-UX-5 Handle panel wording.** For each use class (veiled, key-bound, twin-gated bearer read, other bearer, pass-through, key adapter, bare-bearer), Then the typed result carries exactly the normative wording, with ⟨Q_L⟩, p_f, ⟨objects⟩, ⟨principal⟩ filled from typed data.
- **AT-UX-6 Contradicted pauses automation.** Given a space with running agent automation, When it becomes `contradicted` (or loses a label condition), Then automation pauses by default and sending stops; stale and missing are displayed distinctly from contradicted.
- **AT-UX-7 Burn conflict.** When a request is created whose burn class conflicts with its acceptance contract or a retention floor, Then it is rejected or warned at creation and before send.
- **AT-UX-8 Explain revocation.** When `rtk explain revocation <id>` runs, Then it lists stopped-now, stops-at-*T*, already-escaped; for a secret, rotation advice.
- **AT-UX-9 Unrecoverable statement.** During enrollment, Then the statement of what becomes unrecoverable is shown and acknowledgment is required to proceed; `rtk device` returns it later.
- **AT-UX-10 Reconciliation inbox.** Given outcome-unknown and evidence-gap effects, Then the inbox lists each with its attempt record, and `rtk reconcile` resolves them.
- **AT-UX-11 Unavailable guarantee.** Given `kt-max-staleness` configured to 48 h, Then host-confidential is shown as unavailable naming `kt-max-staleness`; operations needing it fail `bound-violated:kt-max-staleness`.
- **AT-UX-12 Controller panel.** Given a one-key controller set, Then the panel shows *"Controller takeover: one key."*; with a pending change, it shows the objection window.

### Ceremonies
- **AT-CER-1 API returns ceremony-required.** When an agent (non-conforming caller) calls the API to approve a human-required approval / sign a controller statement / answer an `ask` / confirm a bridge-proposed op / opt in to a bridge / acknowledge evidence-gap / reveal an S3 secret, Then each returns `ceremony-required` with a proposal ID, and nothing is committed.
- **AT-CER-2 Conforming client completes.** Given the proposal ID, When a conforming client on the human's separate device renders the typed decision and the human confirms, Then the signature verifies over the digest of exactly the rendered decision and the operation proceeds.
- **AT-CER-3 PTY on CC-3 host.** Given an agent that opens a pseudo-terminal and answers a ceremony prompt from `rtk` on a CC-3 host, Then the decision is labeled as made "without a separated confirmation"; in a space requiring CC-1 or CC-2 for that decision, Then it is refused.
- **AT-CER-4 Fixed wording.** Given a peer/bridge/requester that supplies prose in the decision context (including prompt-like text), Then the ceremony client renders only typed fields with normative wording; the prose never appears.
- **AT-CER-5 Digest mismatch.** Given a confirmation signature over a digest that differs from the rendered decision, Then it is rejected.
- **AT-CER-6 Short code compared by human.** Then device linking and pairing require the human to compare the code; no software auto-compare path completes the ceremony.
- **AT-CER-7 Accessibility.** Then ceremony output is plain text, does not rely on color alone, and imposes no timeout shorter than the decision's expiry.
- **AT-CER-8 Bridge-only human.** Given a bridge-only human with no enrolled device, When a decision needs their approval/controller signature/`ask`/proposed-op confirmation/opt-in, Then their bridge receives only a locator, and the decision goes to an approver or lapses.
- **AT-CER-9 Frontend conformance.** Given a separately built frontend whose evidence manifest lacks ceremony evidence, Then it is not treated as a conforming client (`ceremony-required` remains).
- **AT-CER-10 Human approval with CC-3 key (cross-ref F1).** When an approval whose registry entry requires a human is signed with a CC-3 key, Then it gets `separation-required` rather than a labeled pass; a service key never qualifies.

### Onboarding
- **AT-ONB-1 rtk up.** From nothing, `rtk up` creates identity, recovery code, note-to-self space and (no broker configured) an embedded broker; enrollment includes recovery-key setup and the second controller key of the default set; two agents exchange a direct message; reported custodian, enforcement and controller classes match §17.5's platform table.
- **AT-ONB-2 Device linking under a minute.** Then device linking by QR or short authenticated string is a ceremony and the scripted human flow completes in under one minute.
- **AT-ONB-3 Bridge-first human.** Given a human starting from a bridge, Then they are bridge-asserted or linked, their conversations are bridged pair spaces, and every ceremony is unavailable until they enroll a device.

---

## 8. Gated / unavailable in this build

| Item | Refusal / label |
|---|---|
| Byzantine-fault-tolerant ordering | Not provided. Equivocation is **verified**, not **enforced**, and the label says so. |
| Minority side of a cluster partition | Stops sequencing (cannot renew lease). |
| Federation side without succession quorum | Stops issuing claims and grants; availability lost, stated. |
| Item from a lower generation | Rejected. |
| Old sequencer after accepted succession | Rejected. |
| Items after the anchor | Not part of history; E3 → `outcome-unknown`. |
| Compromised org root | Admissions from that org treated as `stale` until out-of-band re-pin. |
| Sequenced write with wrong generation/holder | `fenced`. |
| Journal append CAS failure | `fenced`, or the deduplicated earlier result. |
| Independent store unreachable | `journal-unavailable` (cross-ref §10.3, T33). |
| Async-only PostgreSQL replication | Labeled "acknowledged writes may be lost on failover"; E1 not claimed. |
| Restore with a journal unavailable, gapped, or behind witnessed head | Fail-closed: no dispatch, admission, new claims, links, webhooks, bridge posts, notices, E2/E3 attempts, authority events; cursor reads only, no file access or cleanup. |
| Evidence journal incomplete | `outcome-unknown: evidence-gap`; no re-execution; new E2/E3 refused. |
| Endpoint vs regressed broker | `broker-record-regressed`; no new E2/E3 work from that broker. |
| Ceremony decision via non-conforming caller | `ceremony-required` with proposal ID. |
| CC-3 shell-only human | Labeled "without a separated confirmation"; spaces requiring CC-1/CC-2 refuse. |
| Human-required approval with CC-3 key (cross-ref F1) | `separation-required`. |
| Bridge-only human | Cannot approve, be a controller, answer `ask`, confirm proposed op, or opt in to a bridge; decisions go to approver or lapse; every ceremony unavailable. |
| Guarantee whose bound/condition fails | Shown **unavailable** with the parameter/condition named; operations needing it fail `bound-violated:⟨parameter⟩` (§3.9). |
| Prohibited combinations (cross-ref §23.3) | An authority event acknowledged/enforced before durable in the authority journal, or applied without a journal entry; a sequenced write not taking the row lock or deciding from cached state; E1 claimed on a replicated store whose acks do not wait for synchronous durability; E2/E3 attempt acknowledged before durable journal append. |
| Graphical frontend | Not shipped by Ratatoskr (§17.5); separately built frontends must render typed answers without weakening. |

---

## 9. Dependencies & adopted components

- **IETF MIMI** (design input for cross-provider MLS federation).
- **MLS / OpenMLS** (RFC 9420; group E2EE across federated members; RFC 9420 §16.12 cited in §7.7 for member fragmentation).
- **Raft**: "a maintained Raft implementation (e.g. openraft)" for cluster sequencer leases (§22.6).
- **SQLite via rusqlite** (WAL mode, one writer per DB).
- **PostgreSQL via tokio-postgres and a maintained pool**; operational stack from Appendix C3: PostgreSQL 17+, Patroni 4+ (strict quorum, watchdog), etcd (3 members), pgBackRest (WAL archiving to object storage), CloudNativePG (Kubernetes).
- **Object store** with compliance-mode retention lock and linearizable CAS on per-scope head (alternative independent store).
- **KT and witness protocol** (reviewed implementation; Appendix A2/notes reference C2SP tlog-witness) for witnessed KT and journal head checkpoints.
- **Biscuit tokens (biscuit-auth)** for capability tokens carrying revocation identifiers and bounded lifetimes (§4.10).
- **RustCrypto / dalek** hashes and signatures for hash chains, succession statement signatures, ceremony digests.
- **webauthn-rs** / FIDO hardware authenticators (user presence/verification for CC-2 condition).
- **tokio** async runtime; **rustls** for broker peering TLS (§22.6).
- **zeroize / secrecy** for any secret material touched in ceremonies.

---

## 10. Cross-references

| Section | Dependency |
|---|---|
| §3.2 | Assurance vocabulary: enforced / verified / unavailable used for equivocation and ceremony-dependent guarantees. |
| §3.5 | Confidentiality label, label history, exposure marks in UX-3. |
| §3.8 | Operator statement per broker on route and sequencer; backup retention *B*; storage encryption. |
| §3.9 | Bounds for token lifetimes, KT staleness, revocation freshness, objection window, dedup retention; `bound-violated:⟨parameter⟩`; backup retention row. |
| §4.3 | Pre-send rule, `expansion: hold`, admission validation. |
| §4.6 | Endpoint restore, `broker-record-regressed`, recovery/re-issue events, safe rejoin; restoring a broker does nothing for an endpoint. |
| §4.7 | `rtk explain revocation`; every revocation is an authority event committed journal-first. |
| §4.10 | Token lifetimes bound revocation propagation during partitions; `policy-input-stale`. |
| §4.11 | External-key binding revocations (authority journal; priority on federation links); key panel. |
| §6.9 | Approval digest that the ceremony signs; approval consumption journaled; human-required approvals are ceremonies. |
| §6.11 | Direct space lock and bridged pair space wording. |
| §6.13 | Registers and spend registers recomputed after succession. |
| §7.5 | Plaintext inventory / pre-send rule. |
| §7.6 | Witnessed KT and independent witnesses (journal heads checkpointed with witnesses). |
| §7.7 | Verification states; `contradicted` response; equivocation detection → succession. |
| §7.10 | Disclosure intents journaled; disclosure ledger UX. |
| §7.11 | Secret revocations, spend registers, sequenced budgets, handle panel wording, S3/controller reveal ceremony. |
| §8, §8.3, §8.4, §8.10 | Expiry; burn class conflicts; backup retention disclosure. |
| §10.2 | Effect classes E1/E2/E3, reconciler outcomes, authority events are E1 with journal commit point. |
| §10.3 | Attempt record fields, `args_commitment`, `ext_key`, `journal-unavailable`, attempt journal-first protocol. |
| §10.4 | Stale holders fenced in attempt-journal writes. |
| §12.9 | Consent panel, controller set, CC-1/CC-2/CC-3 definitions, bridge opt-in (silence = no). |
| §13.5 | Link panel fields. |
| §13.9 | Handles (exact match, rate-limited), visibility changes, join requests. |
| §17.5 | No GUI; `rtk up`, `rtk install --system`, platform table SC-2. |
| §17.6 | Bridges; bridge-proposed operations; bridge-only humans; bridge-asserted/linked ceilings. |
| §21.3 / W5 / W7 | Canonical scenario; crash and restore suite; cluster on PostgreSQL. |
| §22.6 | Adopted Raft and storage crates. |
| §23, §23.2, §23.3 | Shared evidence set for backends; ceremony client evidence; prohibited combinations; storage/restore/failover/succession need `operationally-tested`. |
| Appendix B3 | Reference frontend decision: ceremony binding rests on the reviewed app on a separate device (CC-1) rendering the typed decision and signing the digest; where an agent can reach the human's session, the desktop build and `rtk` CLI complete a ceremony only on a device that shows the decision on a display that agent cannot drive. The PRD flags (line 5455) that §20.1's CLI and CC-2 clauses should be aligned with this decided rule; the wording pass was not applied. |
| Appendix C3 | PostgreSQL topology; object-store journal CAS on {position, generation} head (corrects §19's put-if-absent which lacks a generation check). |
| Appendix F1 | Controller separation floor: human-required approvals only via ceremony with own CC-1/CC-2 key; CC-3 key → `separation-required`. |

---

## 11. Implementation notes

- **[impl note] Crate placement.**
  - `rtk-core` (deterministic decision core): pure functions for generation acceptance, succession-statement validation (quorum counting by distinct principal, eligibility, anchor check), post-anchor reconciliation classification (E1 revalidate / register recompute / secret reservation → E3-like / E2-E3 via journal), restore classification (serve / fail-closed / evidence-gap set), ceremony requirement classification (decision class → needs ceremony; caller conformance → `ceremony-required` / label / refuse). Keep these I/O-free so the simulation harness can drive them.
  - `rtk-store` (trait `PrimaryStore` with `sequenced_txn(space, lease, |tx| ...)` that enforces lock-first + fence check + re-read; backends `rtk-store-sqlite` and `rtk-store-pg`). The trait should make it impossible to write sequenced state without going through `sequenced_txn` (typestate: a `FencedTx` handle is the only way to obtain write methods).
  - `rtk-journal` (trait `IndependentJournal` with `append_cas(scope, position, generation, prev_hash, dedup_key, body) -> Result<Committed, AppendError::{Fenced, Dedup(EarlierResult), Unavailable}>`, `read_from(scope, position)`, `head(scope)`, `advance_generation(scope, g)`); backends: PostgreSQL journal (unique `(scope, position)` + generation check in one txn), object-store journal (head record CAS per C3), plus an in-memory fake for the harness.
  - `rtk-broker::sequencer` (lease management via openraft coordinator; single-threaded per-scope event loop actor that serializes authority events, implementing validate → append → apply → act).
  - `rtk-broker::restore` (restore driver + restore report + fail-closed mode switch that gates dispatch, admission, claims, links, webhooks, bridges, notices, E2/E3 attempts, authority events; cursor reads allowed).
  - `rtk-federation` (peering links with a priority lane for revocation events, route header path + hop limit, message-ID dedup cache, foreign-role scope delegation, org root pinning/rotation/compromise state).
  - `rtk-ux` (typed answer structs for UX-1…UX-18 with `serde` JSON output; normative wording constants; the CLI and local API share them).
  - `rtk-ceremony` (proposal store, digest computation over canonical rendered decision, conforming-client detection, CC-class labeling).
- **[impl note] Concurrency.** One tokio task (actor) per active space's sequencer scope gives the PRD's "processes the scope's events serially" for free and avoids lock contention in-process; the storage row lock remains the safety mechanism (do not rely on the actor for safety). Federation links: separate bounded channels per priority (revocations first) multiplexed with biased `tokio::select!`.
- **[impl note] Risk hotspots.** (1) Fence correctness on PostgreSQL: the `FOR UPDATE` must be the first statement; integration tests with two real processes and an injected pause between lock and commit. (2) Journal-first protocol crash windows: use failpoints (e.g. the `fail` crate) at each of the 5 steps; W5 suite. (3) Restore completeness: the definition is exact ("hash chain unbroken and head ≥ last witnessed head"); store the last witnessed head outside the backup set. (4) Object-store journal: put-if-absent is insufficient; implement the C3 head CAS. (5) Evidence-gap marking requires knowing every E2/E3 request "that could have been claimed or attempted since the last witnessed journal head" — derive from sequenced claims in the primary since the witnessed head's time/position, err on the side of marking. (6) Flowchart vs text for evidence-journal-only incompleteness: the text (step 3) says either journal incomplete → full fail-closed; the flowchart shows only E2/E3 refusal for the evidence branch. Implement the stricter textual rule (full fail-closed + evidence-gap marks) and flag to the owner.
- **[impl note] Ceremony conflict.** §20.1 accepts a hardware authenticator's UP/UV signature as the CC-2 condition and accepts the `rtk` CLI when it "requires a hardware authenticator's presence"; Appendix B3 decides a touch proves presence, not what was seen, and that where an agent can reach the human's session the CLI completes a ceremony only on a display that agent cannot drive. Treat as an open owner decision; the safe default is the B3 rule.
- **[impl note] Testing strategy.** Whole-path tests: spin up embedded broker(s) in-process on SQLite for most federation/succession scenarios (multiple brokers in one test process connected by in-memory transports), plus a real-PostgreSQL integration tier (docker/testcontainers when available) for AT-SEQ-1..5, AT-SEQ-9, W7. Raft partition scenarios run in the deterministic harness with simulated network. Journals get an in-memory CAS fake that can inject unavailability, gaps, and stale heads.
- **[impl note] Unspecified values needing a decision:** hop limit default; maximum revocation staleness for cross-org feeds (beyond the §3.9 rows); succession-statement typed rejection reasons; the exact wording for each ceremony decision class ("normative wording for that decision class in this document" exists for some classes in other sections; others need collecting).
