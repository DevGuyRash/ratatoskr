# Spec 08: Retention, expiry, burn-after-reading; integrity, receipts, audit log, reporting and franking

Source: `context/PRD.md` lines 1815–2045 (§8 Retention, expiry, and burn-after-reading; §9 Integrity, receipts, audit, and reporting). Cross-referenced definitions were resolved from §3.2, §3.5, §3.6, §3.7, §3.9, §6.3, §6.4, §6.5, §6.7, §6.10, §7.5, §7.7, §7.9, §7.10, §12.1, §12.6, §12.7, §12.9, §13.5, §13.6, §13.8, §17.3, §17.6, §19, §21.1, §21.2, §21.5, §22.3, §23.3, §24 (T21, T22, T23), §25 (C1), and Appendix B. Anything taken from outside 1815–2045 is tagged with its section. Anything that is this spec's own suggestion is tagged **[impl note]**.

## 1. Scope

This range defines what "burn" means in Ratatoskr and how deletion, retention, and expiry are decided, propagated, authorized, and verified; and it defines the integrity and accountability layer that sits beside burn: per-sender hash chains and checkpoints, issuer-labeled receipts, the broker's hash-chained audit log, and message franking for verifiable abuse reports. Burn is explicitly three things only (compliant deletion, signed deletion claims, conditional cryptographic erasure) and never "provably deleted." Policy attaches at five levels (space → thread → message → recipient copy → attachment) under a per-space envelope (retention floor *F*, lifetime ceiling *C*) with a fixed precedence. Triggers (`view-once`, `after-n-reads`, `at-time`, `after-duration`, `after-ack`, `on-operational-close`, `on-dispute-close`, `on-space-close`, secret expiry) have exact semantics and are classed as **global** or **recipient-local**. The space sequencer is the single writer that decides burned-vs-delivered; global burns are published as burn notices in an ordered **burn feed** (an authority stream committed journal-first), and compliant endpoints gate quoting and every export on a fresh burn-feed head (`burn-sync-max-staleness`). Tombstones keep the signed header (which carries a hiding `content_commitment`), a checkable burn authorization, the broker signature, and the time, so chain verification survives burn; an unauthorized tombstone drives the space to `contradicted`. Managed derivatives inherit the strictest class of their sources; declassification never overrides an author's `derivative_policy`. §9 adds checkpoints (signed chain heads + MLS epoch authenticator), fifteen issuer-labeled receipt types (no receipt implies another), the metadata-only broker audit log checkpointed to KT witnesses, and an adopted committing franking construction adapted to MLS (sender commitment in the signed header, broker MAC tag in the delivery annotation, report = plaintext + *k_f* + header + tag), which is accountability, never prevention, and whose reporting claim cannot be labeled enforced until the construction (including its MLS integration) passes the §22.3 review gate.

## 2. Entities & data

### 2.1 Burn provisions (what burn provides; §8.1)

Burn provides exactly three things, each with a fixed label. The product never uses the words "provably deleted."

Rationale stated by the PRD (and which burn never claims otherwise about): **no one can prove deletion to someone who does not trust the host.** A host can copy ciphertext before it deletes it, and then return exactly the same receipts it would have returned without copying. An endpoint can do the same with plaintext.

| # | Provision | Mechanism | Label (exact) |
|---|---|---|---|
| B1 | **Compliant deletion** | Software that follows the protocol (the broker, plus every compliant endpoint) stops affected access at the trigger and deletes ciphertext, plaintext, keys and queue entries subject to scope, floors, holds and §§7.9 and 19. Ratatoskr software does this unconditionally. Whether the host or an endpoint actually runs compliant software cannot be checked from outside. | *enforced within compliant software; advisory against hostile parties* |
| B2 | **Signed deletion claims** | The broker and each recipient endpoint return a signed **burn receipt** saying what the issuer did and when (hidden, retained, pending removal or deleted). These receipts are **claims, not proofs**; they serve accountability (a party that signed a false claim can be held to it). | *advisory* |
| B3 | **Cryptographic erasure** | Once every copy of every key that can decrypt a message has been destroyed, any retained ciphertext of that message, wherever it is, becomes unreadable. | *enforced-conditional* |

**KeyCopySet** ("every copy" for B3) — these five categories plus file recovery paths:
1. the message key at every recipient device;
2. the epoch secrets from which that key could be re-derived;
3. any archive wrapping key (§7.9);
4. any backup key that covers the message;
5. for a secret envelope, every custodian key it was sealed to.

For files include every key and every path to it, including retained bodies, independent uses, bundles, archives, backups and exports. Claim only loss of access through the ended use while any such path remains.

**MLS erasure condition (per device):** a device's copy is erased once the device has consumed (or, on burn, deleted) the message key **and** the epoch has advanced past that message's epoch. Erasure therefore waits for epoch advance. A space's burn policy can force an MLS update after a burn to shorten that wait. The B3 condition depends on every other recipient behaving compliantly; Ratatoskr can confirm only the copies it controls.

### 2.2 Policy attachment levels (§8.2)

Ordered, outermost first: **space → thread → message → recipient copy → attachment.**

- **Space**: a group chat *is* a space; a direct space works the same way. The chat's "disappearing messages" setting = the space's default burn trigger; it must fall within the space's envelope.
- **Thread**: can override the space default (within the envelope).
- **Message**: can always choose something stricter.
- **Recipient copy**: local deletion behavior, not cryptographic isolation (see §2.6 RecipientCopyBurn).
- **Attachment** applies per accepted use (§7.9). End with the message or at an earlier `at-time` or `after-duration` measured from acceptance. No separate manual end. A file's own end closes only that use. The text, other files, independent uses and text quotes survive. There is no burn notice, tombstone or `burned` outcome. Only the sequencer and holders of the opening can check this end.
- UI: each level is exposed directly on the chat; users never configure a separate hierarchy.

### 2.3 Envelope (§8.3)

| Field | Type | Invariant |
|---|---|---|
| `floor` *F* | duration (retention floor, ≥ 0) | *F ≤ C* (policy validation) |
| `ceiling` *C* | duration or ∞ (lifetime ceiling) | Must be finite if the space allows acknowledgment-based (`after-ack`) or request-based (`on-operational-close`, `on-dispute-close`) triggers |
| `policy_generation` | monotone integer | Every envelope change (including a legal hold) is a policy-generation change visible to every member |
| `hide_until_floor_allowed` | implied by sender choice per send | n/a |
| `compact_tombstones` | bool (space option `compact-tombstones`) | §2.9 |
| `force_mls_update_after_burn` | bool (space burn policy) | optional; shortens B3 wait |
| `reporting_enabled` | bool | A space may disable reporting; its label then says so (§9.4) |
| `auditor` | optional member reference | §8.9 content audit: visible to everyone |
| `legal_hold` | optional | Raises *F*; if *F* would exceed *C*, raises *C* too |

- Members see the envelope **before they join** and are **notified of every change** to it.
- **Precedence, highest first** (§8.3, exact order):
  1. **The ceiling *C* wins absolutely.** Deleted at age *C* whether or not delivered or acknowledged, regardless of triggers; `expired-undelivered` / `expired-unacknowledged` to the sender; finite *C* required for ack- or request-based triggers; a legal hold that pushes *F* above *C* raises *C* too. The ceiling in force at any moment is absolute.
  2. **The floor *F*.** No trigger deletes a message before *F* (`burn-conflicts-retention-floor`; `hide-until-floor`).
  3. **Burn triggers.** The signed header fixes message triggers and commits to file ends; later policy changes can make them stricter, never looser.
  4. **Delivery and acknowledgment.** Can make a message wait for its trigger, never extend its life past *C*.
- Default ceiling (§25 C1): spaces whose policy enables a burn trigger default to *C* = 90 d. Other spaces get no default ceiling. A default trigger longer than *C* requires raising *C* explicitly.

### 2.4 Burn triggers (§8.4)

Triggers are fixed at send time in the signed header (`burn_class`, `retention_class` header fields, §6.3). A later space policy change can make them **stricter** for existing messages, never looser.

| Trigger | Category | Fires when | Scope when it fires (§8.5) | Floor class (§8.3) |
|---|---|---|---|---|
| `view-once` | per-principal / read-based | At most **one** dispatch attempt per recipient principal, into a model context or a human view | **Recipient-local** | *may* fire before *F* |
| `after-n-reads` | per-principal / read-based | Same rule as view-once, counted per attempt (n attempts) | **Recipient-local** | *may* fire before *F* (by "same rule as view-once"; see Open Q1) |
| `at-time` | time-based | At the stated time, checked against the sequencer's timestamps; never waits for acknowledgment | Global for message triggers only | *must* fire before *F* iff time < send time + *F* |
| `after-duration` | time-based | After the stated duration, checked against sequencer timestamps; never waits for acknowledgment | Global for message triggers only | *must* fire before *F* iff duration < *F* |
| `after-ack` | acknowledgment-based | When every recipient endpoint has acknowledged, or at *C*, whichever comes first | Global | *may* fire before *F* |
| `on-operational-close` | request-based (secret task inputs) | When the request is cancelled, dead-lettered, or completed | Global | *may* fire before *F* |
| `on-dispute-close` | request-based (evidence) | When the request reaches *dispute-closed* (§6.5): after acceptance, or after lapse, and after the dispute window has closed | Global | *may* fire before *F* |
| `on-space-close` | event | When the space's closure is sequenced under a signed close statement | Global | not stated (see Open Q1) |
| secret expiry | time-based (use policy, §7.11) | Secrets carry their own expiry in the use policy; the envelope also burns at that expiry | Global (time-based) | as time-based |
| ceiling *C* | absolute | Message reaches age *C* | Global | n/a (*C* ≥ *F*) |
| explicit burn | event | A holder of `burn` requests it | Global | see Open Q2 |
| recipient's own-copy burn by choice | event | Recipient chooses (§8.2) | Recipient-local | see Open Q2 |

Trigger semantics details:
- **view-once multi-device**: a recipient with several devices coordinates through a **broker claim**; only the device that obtains the claim may dispatch. The claim opens one attempt covering text and files (§3.5).
- **view-once durable record**: before calling the model or rendering the view, the endpoint durably records `dispatch-attempted`.
- **Reaching an agent's context means the content reached that agent's model provider.**
- **Request-based split rationale**: secret inputs and acceptance evidence need independent lifetimes. Cancellation and dead-lettering are exactly the cases where forensic evidence matters, so evidence is kept until dispute closure even when a request is cancelled. A request never accepted lapses at the `acceptance-deadline` and its window then runs out (it is not held open forever).

### 2.5 Send-time burn options

| Option | Meaning |
|---|---|
| `hide-until-floor` | Explicit sender choice that allows a trigger that *may* fire before *F* in a space where *F* > 0. When such a trigger fires, the message is removed from all views and contexts immediately and is deleted at *F*. The label says so. |

### 2.6 Burn events and scopes (§8.5, §8.2)

`BurnKind ∈ {Global, RecipientLocal}`.

| Event | Kind | Effect on others' copies and on managed derivatives |
|---|---|---|
| Explicit burn by a holder of `burn` | **Global** | Published in the burn feed. Every compliant endpoint applies §§7.9 and 8.1 to its copy. Quoted excerpts of the message are dropped everywhere (§6.7). |
| Ceiling `C` reached | Global | As above |
| A message's `at-time` or `after-duration` | Global | As above |
| `after-ack` firing (all recipients acknowledged) | Global | As above |
| `on-operational-close`, `on-dispute-close` | Global | As above |
| `on-space-close` | Global | As above |
| `view-once`, `after-n-reads` consumed by one recipient principal | **Recipient-local** | Ends that recipient's access at the close of the last permitted attempt. Others' copies, and excerpts others hold, are unaffected. That recipient's own endpoint drops excerpts of this message that it would render from its own burned copy. A reply carrying the same per-principal trigger burns per recipient by its own rules. |
| A recipient burning its own copy by choice (§8.2) | Recipient-local | As above |

**RecipientCopyBurn** (§8.2): the recipient's endpoint deletes its plaintext and its message key, and the broker drops that recipient's queue entry. Every recipient shares the single group ciphertext, so a non-compliant recipient that kept its epoch state could still decrypt any other retained copy. For cryptographically independent access for one recipient, send through a separate space (separate MLS group), e.g. a direct space. A recipient-copy burn is not a global burn.

### 2.7 Per-recipient delivery outcome (broker side; §8.5)

Exactly one of:
- `delivered`, then later `burned`; or
- `burned-before-delivery`.

Decided by the **space sequencer** (single writer for the space). Burns never race the broker's own retries of that delivery.

Sender-facing expiry outcomes (§8.3): `expired-undelivered` (ceiling before delivery, per recipient), `expired-unacknowledged` (ceiling before acknowledgment, per recipient). View-once crash outcome: `view-consumed-unconfirmed`.

### 2.8 Burn notice and burn feed (§8.5)

**BurnNotice** (one per global burn), fields:
- `seq` — the sequence number of the burned message;
- `header_digest` — the digest of the burned message's signed header;
- `trigger_class` — which trigger/event class;
- `authorization_ref` — a reference to the burn authorization (§8.6).

The **full tombstone is retrievable** from the notice.

**BurnFeed** (per space):
- An ordered stream of burn notices **in the space's ordered log**, delivered to **all current members regardless of the burned message's audience**.
- An **authority stream**, committed under the journal-first protocol (§19): burns and the burn feed are authority-journal entries; an event is committed exactly when the journal append is durable; restoration applies burns before serving anything (§19).
- Members track a **cursor**; an offline member applies the feed from its cursor when it reconnects. This is how an endpoint that never held a message learns that it burned (§6.7).
- Exposure: the notice tells members outside the audience that a message with that header digest existed and burned — metadata within a group whose members share one set of epoch keys; listed in §3.7 ("Audience expansion, subscription changes, burn notices … to the host … Always").

**BurnFeedHead** (per endpoint, per space): last applied position + a **broker-signed time**. Fresh iff age ≤ `burn-sync-max-staleness`. For quoted excerpts (§6.7) the head must also be not behind the reply's own sequence number.

### 2.9 Sender chain, tombstone, compact tombstone (§8.6)

**Chain link** (one chain per sender per space, §9.1):
`L_n = H(L_{n−1} ‖ n ‖ signed_header_n)`
- The signed header includes `prev_link` (= `L_{n−1}`) and `content_commitment`, a **hiding** commitment to the body created by the sender under a random opening key (§9.4 franking key *k_f*).
- The chain never commits to plaintext or to an unsalted plaintext hash; low-entropy content cannot be brute-forced from it.

**Tombstone** fields (kept after burn):
| Field | Note |
|---|---|
| `seq` | sequence number |
| `signed_header` | sender-signed; includes `prev_link` and `content_commitment` |
| `burn_authorization` | per-trigger, see table below |
| `broker_signature` | broker signs the tombstone |
| `time` | burn time |
| *(no body, no plaintext hash)* | MUST NOT be kept |

**Burn authorization the tombstone carries** (exact table):

| Trigger | Authorization the tombstone carries |
|---|---|
| A message's time trigger | The header plus the sequencer timestamps |
| Acknowledgment-based | References to the recipients' signed acknowledgments |
| `view-once`, `after-n-reads` | The recipients' signed view claims (recipient-local) |
| Explicit burn | A signed request from a principal holding `burn` |
| Ceiling | The policy generation in force |
| `on-operational-close`, `on-dispute-close` | The signed request state transitions that closed the request, and, for dispute close, the acceptance or lapse record and the end of the window |
| `on-space-close` | The signed space-close statement |

A tombstone without valid authorization is evidence of suppression and puts the space into `contradicted` (§7.7).

**Tombstone metadata:** tombstones keep the header metadata, which the host already saw (no new exposure is created by keeping it; see §24 T21 open tension).

**Compact tombstone** (space option `compact-tombstones`): once every member has signed a checkpoint covering a range, tombstones in that range are reduced to `{seq, link}`; chain verification for that range then relies on the checkpoint.

### 2.10 Managed derivatives (§8.8)

Managed derivatives: **quotes (§6.7), summaries, forks, cross-posts, link snapshots (§13.4), webhook content (§17.3), bridge mirrors (§17.6), and artifacts that a compliant endpoint produces from a message.**

Not managed derivatives:
- a **locator** (§6.12);
- a **notify notice** — carries no content; it is a ledgered metadata exposure (§17.6);
- a **secret object** — has no managed derivatives at all (§7.11; any managed derivative of a secret object is a prohibited combination, §23.3).

Derivative fields/properties:
- `derived_from` set and `retention_class` = strictest among its sources (taint lineage carries the retention class, §14.8);
- burn class = strictest among its sources;
- `declassified` flag + log entry when an inheritance exception was made under `declassify`.

Author-side restriction inputs:
- sealed per-message `derivative_policy` (body field, §6.3): restricts quotes, cross-posts, snapshots, bridge mirroring (per platform), and webhook content; cannot be loosened for that message except by a controller-signed `derivative-relax` for future derivatives (§12.9);
- the principal's **consent manifest** default (§12.9), reaching deriving endpoints via the sealed **consent projection** with consent generation `cg`, which must be no older than `consent-freshness` (§12.9).

**RedactionMarker** (§6.7, used by the cascade): keyed by (reply, excerpt digest); recorded when a global burn of a quoted target arrives; checked before any rendering so the excerpt cannot be re-materialized from retained ciphertext of the reply. Authorization for the redaction is the target's tombstone; no other signature is needed, and none exists.

### 2.11 Acceptance citation after burn (§8.7)

**CitationStatus** for a cited piece of evidence:
- live: normal citation;
- burned: renders exactly *"attested by X at T; content no longer available."* A third party can no longer re-verify it. The acceptance itself remains valid as a statement that an authority accepted the result; it is not a statement that the work was correct.

### 2.12 Content-audit configuration (§8.9)

A space that needs a content audit sets a **retention floor** and declares an **auditor member**, visible to everyone. Content audit and burn exclude each other only to the extent the envelope says. Every member sees the envelope before joining. (§12.9: auditor and envelope duties declared before a principal joined are non-waivable by consent; recourse is to leave.)

### 2.13 Checkpoint (§9.1)

| Field | Note |
|---|---|
| `chain_heads` | signed sender-chain heads (one chain per sender per space) |
| `epoch_authenticator` | the MLS epoch authenticator |
| signer, signature, space, position | [impl note] needed to detect "two signed checkpoints for the same position" (§7.7) |

Exchanged: **periodically**, **on request**, and **before any high-risk operation that the space's policy names**. Also exchanged inside the space on a policy schedule and over direct channels where those exist (§7.7).

### 2.14 Receipts (§9.2)

Every receipt is **issuer-labeled** and states what its issuer observed. **No receipt implies another.**

| Receipt | Issued by | Meaning |
|---|---|---|
| `accepted-by-broker` | Broker | The broker accepted the message. |
| `delivered-to-endpoint` | Endpoint | The recipient's endpoint received it. |
| `validated` | Endpoint | It passed the validation pipeline (§6.4). |
| `dispatch-attempted` | Endpoint | The endpoint attempted dispatch. |
| `injected-into-context` | Endpoint (a claim) | It was injected into the agent's context. |
| `written-to-pty` | Tier C wrapper | It was written to the agent's PTY. This is not injection. |
| `acknowledged-by-agent` | Agent | The agent acknowledged it. |
| `acted-upon` | Agent (a claim) | The agent says it acted on it. |
| `outcome-unknown` | Executor or reconciler | The effect's outcome cannot be determined. |
| `burned` | Each issuer (a claim) | The issuer states its action and time under B2. |
| `webhook-delivered` | Broker or emitting endpoint | The sink returned a 2xx response. The sink accepted the request, and nothing follows about what it did with it. |
| `bridge-posted` | Bridge endpoint | The platform accepted the post. Nothing follows about who read it there, or how long the platform keeps it. |
| `notice-sent` | The recipient's own endpoint | The platform accepted a notify notice. Nothing follows about who saw it. |
| `secret-used` | Custodian (a claim) | The custodian performed a use of the stated kind at the stated destination. Nothing follows about what the destination did with the value. |
| `link-redeemed` | Broker | The broker saw a redemption request for the link, from a stated IP class and time. Nothing follows about whether the redeemer could decrypt. |

Receipt record fields [impl note]: `kind`, `issuer` (role + identity), `claim: bool` (true for rows marked "(a claim)"), subject reference (space, seq, header digest / effect id / link id), observed time, signature by issuer.

### 2.15 Audit log (§9.3)

- Records **metadata events only**, never sealed content and never secret values.
- Example event types (non-exhaustive list given by the PRD): sent, delivered, burned, role changed, grant issued, wake denied, declassified, device added, controller set changed, recovery, revocation, link created and revoked, webhook registered and removed, bridge attached and detached, notify registered and removed, space listed and unlisted, and join request decided.
- **Hash-chained** and **signed by the broker**; its **heads are checkpointed to the KT witnesses** so rewriting the log can be detected.
- Retention of the audit log is a metadata category declared in the operator statement (§3.8).

### 2.16 Franking (§9.4)

| Element | Where | Definition |
|---|---|---|
| *k_f* (franking key) | sealed body field `franking_key` (§6.3) | Random, generated by the sender per message |
| `content_commitment` | signed header (MLS authenticated data) | `Commit(k_f; header ‖ plaintext)` — committing construction |
| BrokerFrankingRecord | broker store | commitment, sender device, space, epoch, sequence number, time |
| broker tag *t* | delivery annotation (broker-signed, §6.3) | `t = MAC_broker(commitment ‖ sender ‖ space ‖ epoch ‖ seq)` |
| Report | reporter → moderator | the plaintext, *k_f*, the header, and *t*; may include adjacent messages for context, each verifiable on its own |
| Moderator | declared plaintext recipient for reports | Own retention and egress policy; appears as "moderator routes for reports" in each member's egress declaration (§7.5) |

A report binds: the sender, space, epoch, header, the exact message, and the opening. It discloses the reported message including its file keys; it never reveals an epoch secret. A report of a `secret` message discloses its handle and policy, never the envelope's value.

Note on "header ‖ plaintext" inside the commitment vs `content_commitment` being a header field: [impl note] the committed "header" must be the header *excluding* `content_commitment` (and, if signatures are computed over the header, excluding the signature) to avoid circularity; define a canonical `header_for_commitment` serialization.

## 3. Typed operations

Exact outcome strings from this range are in `code`. Outcomes taken from other sections are tagged with their section.

### 3.1 `space.policy.set_envelope` (create/modify envelope)
- **Inputs:** *F*, *C*, allowed trigger set, default burn trigger ("disappearing messages"), `compact-tombstones`, burn policy (force MLS update after burn), reporting enabled/disabled, auditor.
- **Preconditions / validation:**
  - *F ≤ C*.
  - If acknowledgment-based or request-based triggers are allowed → *C* finite. Violation is a **prohibited combination** rejected at configuration time with a typed error (§23.3: "An acknowledgment-based or request-based trigger with an infinite ceiling").
  - Default trigger must fall within the envelope; a default trigger longer than *C* requires raising *C* explicitly (§25 C1).
  - Default *C* = 90 d when a burn trigger is enabled and no *C* given (§25 C1).
- **Rights:** space administration [impl note: `space:admin`; the PRD does not name the right in this range].
- **Effects:** new policy generation, sequenced; every member notified; prospective members see the envelope before joining.
- **Outcomes:** success (new `policy_generation`); typed configuration error for prohibited combinations (§23.3; exact string not given in PRD — [impl note] use `prohibited-combination:<id>`).

### 3.2 `space.legal_hold.apply`
- **Inputs:** new floor *F′*.
- **Effect:** raises *F*. If *F′* > *C*, the hold must raise *C* too. That is a policy-generation change visible to every member; it applies only to messages not yet deleted. Deleted messages stay deleted. The ceiling in force at any moment is absolute. Apply elapsed file ends first. A hold can extend outstanding preservation even for a hidden use. It cannot reopen a use or protect bytes already due for cleanup.
- **Outcomes:** success (new policy generation). [impl note] Rights not named in the PRD.

### 3.3 `message.send` (burn/retention aspects)
- **Inputs:** header `burn_class`, `retention_class`, optional `hide-until-floor`, body `derivative_policy`, `franking_key`; header `content_commitment`, `prev_link`, `policy_generation`. For files include `file_commitment` and the sealed instruction (§6.3).
- **Validation (sender endpoint and broker):**
  1. Trigger *must* fire before *F* → reject `burn-conflicts-retention-floor`.
  2. *F* > 0 and trigger *may* fire before *F* (view-once, after-ack, request-based) and no `hide-until-floor` → reject `burn-conflicts-retention-floor`.
  3. *F* > 0, *may*-fire trigger, `hide-until-floor` chosen → accept; label states hide-until-floor.
  4. Message-level class may only be stricter than thread/space default; thread may override space default within the envelope.
  5. A quoting reply's `burn_class` and `retention_class` must be at least as strict as the target's (§6.7) → else `quote-weakens-class` (§6.7). Time-based triggers of the target are copied into the reply's header. A quote whose required trigger may fire before *F* → `burn-conflicts-retention-floor` unless the sender replies bare or chooses `hide-until-floor` (§6.7).
- **Broker effects:** `accepted-by-broker`; stores franking record and computes tag *t* (§3.15); sequence number; schedules ceiling and time triggers. Check each file end against the same envelope, floor conflicts and hiding rules. Record every use and schedule its end with acceptance.
- **Outcomes:** `accepted-by-broker`; `burn-conflicts-retention-floor`; `quote-weakens-class` (§6.7); per recipient later: `delivered`/`burned`/`burned-before-delivery`, `expired-undelivered`, `expired-unacknowledged`, `view-consumed-unconfirmed`.

### 3.4 `request.create` with acceptance contract (§8.4)
- **Endpoint check:** if an acceptance contract requires independently reproducible evidence, and the request's evidence (including a required file) would become unavailable before dispute closure → reject at creation with `burn-conflicts-acceptance-contract` (also a §23.3 prohibited combination).
- **Default arithmetic (§25 C1):** D = 30 d, `acceptance-deadline` = 14 d; evidence reaches dispute-close by request deadline + 44 d; a request with a deadline up to 46 d without earlier evidence expiry never hits `burn-conflicts-acceptance-contract` under the 90 d default ceiling.
- **Outcomes:** created; `burn-conflicts-acceptance-contract`.

### 3.5 `view_once.claim` and `dispatch` (recipient endpoint + broker; §8.4, §6.4 step 6–7)
- **Inputs:** message (seq), recipient principal, device.
- **Preconditions:** validated (`validated` issued); burn state checked (a message burned before dispatch is never injected → held or discarded as `burned-before-delivery`); broker claim obtained for view-once/after-n-reads.
- **Steps:**
  1. Device requests the broker claim. Only the device that obtains the claim may dispatch.
  2. Endpoint **durably records** `dispatch-attempted` before calling the model or rendering the view (also issued as a receipt).
  3. Inject or render (issue `injected-into-context` claim for agents). Within this single attempt, allow the winning device to present text and each file once in any order and finish an interrupted download. Check for burn or expiry before each chunk and presentation.
  4. The device's signed acknowledgment closes only the named attempt, ending its file access and burning the recipient's copy after the last permitted attempt. Without acknowledgment access lasts until message end, subject to earlier file ends, restore (§19) or a later grant for that principal. Count each grant even without acknowledgment.
- **Crash before acknowledgment** (injected, then crashed before recording the outcome or acknowledging): the endpoint does **not** inject again; the sender receives `view-consumed-unconfirmed`; the content may have been lost; the sender may send again. No atomicity is claimed across the endpoint's database and the model provider.
- **Outcomes:** claim granted / claim denied (no attempt available) [impl note: name e.g. `claim-held`]; `dispatch-attempted`; `injected-into-context`; `view-consumed-unconfirmed`; `burned-before-delivery`.
- **Burn authorization produced:** the recipient's signed view claim (recipient-local tombstone).

### 3.6 `message.burn` (explicit burn; CLI `rtk burn`, §17.1)
- **Inputs:** message ref (space, seq), signed request.
- **Rights:** `burn` on the message; authors hold `burn` for their own messages (§6.10 "Delete = author-initiated burn"). `burn` is never grantable by a link (guest role, §13.5) nor to bearer-class delegates or bridge-asserted identities.
- **Effects:** Global burn decided by the sequencer; burn notice appended to burn feed via authority journal (journal-first); tombstone created with "a signed request from a principal holding `burn`"; end all uses of this message in the same decision even without connected endpoints, hiding under floors and holds (§7.9); quoted excerpts dropped everywhere (§6.7 cascade); retries (incl. webhook and bridge retries) stop; link serving revoked by the creator's endpoint on learning of the burn (§13.8); optional forced MLS update.
- **Outcomes:** burned (tombstone + notice position); denial when the right is missing [§6.5 generic `policy-denied`]; `burned` receipts from broker and each endpoint.

### 3.7 `message.burn_own_copy` (recipient-local by choice; §8.2)
- **Effects:** endpoint deletes plaintext and message key; broker drops the recipient's queue entry; endpoint drops excerpts it would render from its own burned copy. Not published in the global burn feed as a global burn. Stop only that recipient's file access through this copy. Preserve broker retention obligations.
- **Outcomes:** `burned` receipt (endpoint claim; broker claim for the queue entry).

### 3.8 `sequencer.decide_burn` (broker; §8.5) — internal
- **Inputs:** trigger firing (time, ceiling, ack completion, request transition, space close, explicit request) and per-recipient delivery state.
- **Rules:** single writer; per recipient decides `delivered` vs `burned-before-delivery`; never races its own retries; stops all retries on burn; time-based triggers do not wait for delivery/ack; *C* wins absolutely; floor respected (hide-until-floor ⇒ hidden now, delete at *F*); writes through the space's sequencer row lock (§19 rule 5: expiry and compaction included).
- **Outputs:** per-recipient outcomes; sender outcomes `expired-undelivered`/`expired-unacknowledged`; burn notice; tombstone; `burned` receipt (broker claim).

### 3.9 `burn_feed.sync` / `burn_feed.apply` (endpoint; §8.5)
- **Inputs:** cursor; notices in order; broker-signed head time.
- **Rules:** apply in order; verify each notice's authorization (retrieve full tombstone as needed); a gap the broker cannot explain → `contradicted` (§7.7); on each global notice: delete local copy (plaintext, keys, local search indexes, notification flags), drop quoted excerpts and record redaction markers (§6.7), revoke serving of included link snapshots (§13.8), stop egress/bridge/notify retries. Apply §7.9 to the affected files, including late decryption.
- **Outcomes:** head advanced (with broker-signed time); `contradicted`.

### 3.10 Burn-sync gate (endpoint; §8.5 synchronization rule)
Compliant endpoints **refuse** each of the following unless the burn-feed head is within `burn-sync-max-staleness`:
1. render quoted excerpts → `quote-hidden: sync-required` (§6.7);
2. start an egress delivery → stays `deferred` (§17.3);
3. a bridge post → deferred/refused (§17.6);
4. a notify notice about a message → deferred/refused (§17.6);
5. serve a gateway read of a managed derivative → refused (§13.8, §17.4).

That bound is the endpoint's in-flight exposure window for a burn already sequenced (plus transmission time for webhooks, §17.3). If `burn-sync-max-staleness` is configured above its bound (24 h), the dependent guarantee is unavailable and operations needing it fail with `bound-violated:burn-sync-max-staleness` (§3.9 format `bound-violated:⟨parameter⟩`).

### 3.11 `tombstone.verify` / `chain.verify` (any verifier; §8.6, §9.1)
- **Inputs:** retained headers (from messages and tombstones), tombstone authorizations, checkpoints.
- **Rules:** recompute `L_n` from retained headers across burned messages; check each tombstone's authorization per table; for compacted ranges rely on all-member-signed checkpoint.
- **Outcomes:** chain valid (meaning only: headers consistent, tombstones authorized — **not** deletion, **not** agreement); chain gap detected (completeness, verified); unauthorized tombstone → `contradicted`.

### 3.12 `tombstones.compact` (`compact-tombstones`; §8.6)
- **Precondition:** every member has signed a checkpoint covering the range.
- **Effect:** tombstones in range reduced to `{seq, link}`.
- **Outcome:** compacted; not-yet-eligible (stalls when any member is offline long, T21) [impl note: typed `compaction-pending`].

### 3.13 `checkpoint.exchange` (CLI `rtk checkpoint`; §9.1)
- **Triggers:** periodically (policy schedule), on request, before any high-risk operation named by space policy.
- **Content:** signed chain heads + MLS epoch authenticator (+ KT heads compared for `verified`, §7.7).
- **Outcomes:** verification state `verified` / `unchecked` / `stale` / `contradicted` (§7.7). On `contradicted`: endpoint stops sending in the space, pauses agent automation there, preserves the evidence, alerts its owner and operator.
- [impl note] If policy names an operation as high-risk and a checkpoint exchange cannot complete, the op should not proceed; the PRD's only named gate is `verified-within T` before sending (§7.7).

### 3.14 `receipt.issue` (§9.2)
Each component issues only the receipts in its row. No component synthesizes one receipt from another.

### 3.15 Franking operations (§9.4)
- **`frank.send`** (sender): generate random *k_f*; put *k_f* in sealed body `franking_key`; compute `content_commitment = Commit(k_f; header ‖ plaintext)`; place in signed header (MLS authenticated data).
- **`frank.accept`** (broker): store (commitment, sender device, space, epoch, seq, time); compute `t = MAC_broker(commitment ‖ sender ‖ space ‖ epoch ‖ seq)`; include *t* in the delivery annotation.
- **`report.submit`** (recipient; CLI `rtk report`):
  - **Inputs:** plaintext, *k_f*, header, *t*; optional adjacent messages (each with own plaintext, *k_f*, header, *t*).
  - **Preconditions:** reporting enabled in the space; the reporter's copy has not burned (or was preserved for report); moderator route declared; disclosure ledger intent written before sending (write-before-effect, §7.10); if the moderator is host-operated, it is a host-readable disclosure and leaves an exposure mark (§3.5), which a host-confidential space cannot perform without first moving to a weaker label by a sequenced policy change (§3.5) [derived from cross-reference]. Warn of included file keys. A file's end does not prevent a report. Include the key but never the ended file. A redaction cannot serve as the original opening.
  - **Outcomes:** report delivered to moderator; refusal when reporting disabled; refusal when copy burned. [impl note: exact strings not in PRD — suggest `reporting-disabled`, `report-unavailable: burned`.]
- **`report.verify`** (moderator): check the commitment opening (Commit(k_f; header ‖ plaintext) == header.content_commitment), the sender's signature on the header, and the broker tag *t*. Outcomes: report verified; forged (opening fails or tag fails). [impl note: suggest `report-invalid:opening` / `report-invalid:tag` / `report-invalid:signature`.]
- **`message.preserve_for_report`** (UI "preserve for report", before a burn): a **declassification under the `report` right**; recorded (disclosure ledger) and logged. Outcomes: preserved; denied without `report`.

### 3.16 Derivative creation and export (§8.8)
- **Inputs:** source messages, derivative kind, export path.
- **Rules:** derivative inherits strictest retention and burn class among sources. A file's own end passes only to derivatives containing the file or content from it. Text-only quotes of the message do not inherit it. Delete re-shares and forwards on learning of a source burn (§7.9). An exception requires `declassify`, is flagged and logged, and never overrides an author's `derivative_policy` or consent manifest; evaluate strictest of {space policy, author policy, deriving principal's rights} against a policy the deriving endpoint holds fresh (`consent-freshness`); bridge mirroring and relay-sealing need the author's platform-specific opt-in.
- **Three separate checks at each export path** (link creation, each webhook delivery, each bridge post, forks, cross-posts): (a) the registration or creation approval, (b) the per-object author consent, (c) the per-delivery effective authority (§12.1). Passing one never substitutes for another.
- **Outcomes (cross-ref):** `policy-stale: sync required` (§12.9, stale/missing consent projection), `quote-denied-by-author` (§6.7), `declined-by-recipient-policy` (§12.9), §23.3 prohibited combination "Declassification that overrides an author's `derivative_policy`".

### 3.17 Acceptance citation rendering (§8.7)
Renders a burned cited item as "attested by X at T; content no longer available."

### 3.18 Audit log append / verify (§9.3)
- **Append:** broker appends metadata event; hash-chains; signs.
- **Checkpoint:** heads checkpointed to KT witnesses.
- **Verify:** recompute hash chain; compare head against witness-cosigned checkpoints; mismatch = rewriting detected.

### 3.19 Diagnostics touching this range
- `rtk explain message` shows burns with their authorization (§21.1); `rtk explain disclosure <ref>` (§7.10).
- `rtk preflight send` reports burn conflicts against the envelope, the floor, an acceptance contract, a file end or a quoted target's class (§21.5); preflight consumes no view-once state and writes no ledger/journal record.

## 4. State machines

### 4.1 Per-recipient copy lifecycle (§8.5 diagram, exact)

States: `Sequenced`, `Delivered`, `BurnedBeforeDelivery`, `Hidden`, `Dispatched`, `Burned`, `Erased`, `BurnedBeforeDeliveryErased`.

| From | To | Condition |
|---|---|---|
| [*] | Sequenced | message sequenced |
| Sequenced | Delivered | recipient endpoint receives it |
| Sequenced | BurnedBeforeDelivery | global event or ceiling fires first |
| Delivered | Hidden | trigger fires inside the floor under hide-until-floor |
| Hidden | Burned | floor *F* reached |
| Delivered | Dispatched | injected or rendered, after the burn-state check |
| Dispatched | Burned | trigger fires |
| Dispatched | Hidden | trigger fires inside the floor under hide-until-floor |
| Delivered | Burned | trigger or ceiling fires, outside any floor |
| Burned | Erased | epoch advanced and every key copy destroyed |
| BurnedBeforeDelivery | BurnedBeforeDeliveryErased | epoch advanced and every key copy destroyed |
| Erased | [*] | — |
| BurnedBeforeDeliveryErased | [*] | — |

Note (from the diagram): a recipient-local burn moves only this recipient's copy. A global burn moves every copy and is published in the burn feed.

Sender-visible mapping: ceiling at `Sequenced` → `expired-undelivered`; ceiling at `Delivered`/`Dispatched` without ack → `expired-unacknowledged`; view-once crash at `Dispatched` without ack → `view-consumed-unconfirmed`.

### 4.2 Broker delivery outcome per recipient (§8.5)

`pending → delivered → burned` or `pending → burned-before-delivery`. Exactly one path; decided by the single-writer sequencer.

### 4.3 view-once / after-n-reads dispatch (§8.4)

| From | To | Condition |
|---|---|---|
| Validated | ClaimRequested | device asks broker for claim |
| ClaimRequested | Claimed | broker grants (immediately closes any earlier attempt for that message and principal) |
| ClaimRequested | NotClaimed | claim denied → this device must not dispatch |
| Claimed | AttemptRecorded | `dispatch-attempted` durably recorded |
| AttemptRecorded | Injected | injected/rendered |
| Injected | Acknowledged | signed acknowledgment for this open attempt recorded → recipient-local burn (after-n-reads: when attempts reach n) |
| Claimed / AttemptRecorded / Injected / ConsumedUnconfirmed | Closed | later grant for this message and principal or broker restore ends access. Ignore late acknowledgments for closed attempts. |
| AttemptRecorded / Injected | ConsumedUnconfirmed | crash before outcome/ack → never re-injected; sender gets `view-consumed-unconfirmed` |
| any pre-dispatch | BurnedBeforeDelivery | burn state check fails (global burn or ceiling) |

### 4.4 Request lifecycle → request-based triggers (§6.5, §8.4)

`Submitted → OperationallyClosed` (completed, cancelled, dead-lettered) ⇒ fires `on-operational-close`.
`OperationallyClosed → Accepted | Lapsed | Disputed`; `Accepted/Lapsed → Disputed` (inside window); `Accepted → DisputeClosed` (window closes); `Lapsed → DisputeClosed` (window closes, outcome unaccepted); `Disputed → DisputeClosed` (resolved) ⇒ fires `on-dispute-close`.
Lapse: `acceptance-deadline` (default 14 d). Dispute window *D* (default 30 d) runs after the later of operational close and acceptance, or after lapse.

### 4.5 Message hidden-until-floor

`Visible → Hidden` (may-fire trigger fires before *F*, sender chose `hide-until-floor`: removed from all views and contexts immediately) `→ Burned` (at *F*).

### 4.6 Envelope generations

`Generation g → g+1` on any envelope change; legal hold: *F* ↑ and, if *F* > *C*, *C* ↑ in the same generation; applies only to not-yet-deleted messages.

### 4.7 Tombstone form

`Full tombstone → Compact tombstone {seq, link}` when every member has signed a checkpoint covering the range (only if `compact-tombstones`).

### 4.8 Space verification state (§7.7) as driven by this range

`verified | unchecked | stale → contradicted` on: tombstone without authorization; gap in the burn feed the broker cannot explain; two signed checkpoints for the same position; two epoch authenticators for the same epoch. `contradicted` ⇒ stop sending in the space, pause agent automation, preserve evidence, alert owner and operator. Never displayed like offline/stale.

### 4.9 Burn-sync gate per endpoint per space

`Fresh` (head age ≤ `burn-sync-max-staleness` and, for a quote, head ≥ reply seq) ↔ `Stale` (otherwise). In `Stale`: excerpts hidden (`quote-hidden: sync-required`), egress/bridge/notify deferred, gateway reads of managed derivatives refused; a synchronization is scheduled.

### 4.10 Reportability of a message (§9.4)

`Reportable` (reporter holds the copy, reporting enabled) → `Preserved` ("preserve for report", declassification under `report`) — remains reportable after burn; `Reportable → Unreportable` when the reporter's copy burns without preservation; space with reporting disabled: always `Unreportable`, label says so.

## 5. Defaults & bounds

| Parameter | Default | Bound / rule | Source |
|---|---|---|---|
| `burn-sync-max-staleness` | 15 minutes | security bound: at most 24 hours; outside the bound ⇒ dependent guarantee unavailable, `bound-violated:burn-sync-max-staleness` | §8.5, §3.9 |
| Webhook in-flight exposure window | — | at most `burn-sync-max-staleness` + transmission time | §17.3 |
| Ceiling *C* | 90 d for spaces whose policy enables a burn trigger; none otherwise | finite if ack- or request-based triggers allowed; *F ≤ C*; a default trigger longer than *C* requires raising *C* explicitly | §8.3, §25 C1 |
| Floor *F* | not stated (0 implied when unset) [impl note] | *F ≤ C*; legal hold may raise *F* (and *C*) | §8.3 |
| view-once dispatch attempts | 1 per recipient principal | at most one | §8.4 |
| after-n-reads | n per recipient principal | counted per attempt | §8.4 |
| Dispute window *D* | 30 d | — | §25 C1 |
| `acceptance-deadline` | 14 d | — | §6.5, §25 C1 |
| Max request deadline without earlier evidence expiry that avoids `burn-conflicts-acceptance-contract` | 46 d | 46 + 14 + 30 = 90 d ceiling | §25 C1 |
| `consent-freshness` (export checks for derivatives) | 1 hour | at most 24 hours | §3.9, §12.9 |
| `ledger-detail-retention` | 90 d | counted from later of final state and end of exposure | §7.10, §25 C1 |
| Backup retention *B* | declared by operator | no bound; burn never claims deletion from backups | §3.9, §8.10 |
| Link serving expiry for snapshots | level default/max (L1/L2 7 d/30 d; L3 1 h/24 h; L0 90 d/365 d) | capped at earliest included message or file time limit and at remaining ceiling | §25 C1, §13.6 |
| Checkpoint cadence | set by space policy | plus on request and before policy-named high-risk ops | §9.1, §7.7 |
| Compaction eligibility | — | every member must have signed a covering checkpoint | §8.6 |
| `verified-within T` | host-confidential spaces default to requiring it | policy | §7.7 |

## 6. Invariants & MUST rules

Burn semantics
1. The product never uses the words "provably deleted."
2. Ratatoskr software MUST apply B1 to each affected copy and file use, subject to §§7.9 and 19.
3. Burn receipts are signed claims by the broker and each recipient endpoint stating the action and time under B2; they are labeled advisory and never presented as proofs.
4. Cryptographic erasure is labeled enforced-conditional, and a copy counts as erased only when the message key was consumed or deleted **and** the epoch has advanced past the message's epoch, and every copy in the KeyCopySet (including file recovery paths) is destroyed.
5. Ratatoskr claims erasure only for copies it controls.
6. A space's burn policy may force an MLS update after a burn.

Granularity
7. Retention and burn policies attach at exactly five levels: space → thread → message → recipient copy → attachment.
8. A chat's disappearing-messages setting is the space's default burn trigger and must fall within the space's envelope.
9. A thread may override the space default; a message may always choose something stricter.
10. A recipient-copy burn deletes only that recipient's plaintext and message key and the broker drops only that recipient's queue entry; it is never presented as cryptographic isolation. For files apply §7.9 to that copy.
11. A recipient-copy burn is not a global burn.

Envelope and precedence
12. Policy validation requires *F ≤ C*.
13. Members see the envelope before they join and are notified of every change to it.
14. The ceiling *C* wins absolutely: a message is deleted at age *C* regardless of delivery, acknowledgment, or triggers.
15. If *C* arrives before delivery, the sender receives `expired-undelivered` for that recipient; if before acknowledgment, `expired-unacknowledged`.
16. Recipients who never acknowledge cannot keep a message alive.
17. Any space that allows acknowledgment-based or request-based triggers must have a finite ceiling.
18. A legal hold raises *F*; if *F* would exceed *C*, the hold raises *C* too, as a policy-generation change visible to every member, applying only to messages not yet deleted; deleted messages stay deleted.
19. No trigger deletes a message before *F*.
20. A send carrying a trigger that must fire before *F* is rejected with `burn-conflicts-retention-floor`.
21. In a space with *F* > 0, a send carrying a trigger that may fire before *F* (view-once, after-ack, request-based) is rejected with `burn-conflicts-retention-floor` unless the sender explicitly chooses `hide-until-floor`.
22. Under `hide-until-floor`, a fired trigger removes the message from all views and contexts immediately and the message is deleted at *F*; the label says so.
23. The signed header fixes message triggers and commits to file ends; a later space policy change can make them stricter for existing messages, never looser.
24. Delivery and acknowledgment can make a message wait for its trigger but never extend its life past *C*.

Triggers
25. `view-once` permits at most one dispatch attempt per recipient principal, into a model context or a human view.
26. With several devices, only the device that obtains the broker claim may dispatch a view-once (or after-n-reads) message. Enforce one attempt across text and files (§3.5).
27. Before calling the model or rendering the view, the endpoint durably records `dispatch-attempted`.
28. After a crash between injection and outcome/acknowledgment, the endpoint never injects the message again, and the sender receives `view-consumed-unconfirmed`. The content may have been lost, because the call might never have reached the model; this is an explicit choice (view-once means *at most one attempt*: possible loss is traded for no duplication), and the sender may send the message again.
29. No atomicity is claimed across the endpoint's database and the model provider.
30. `after-n-reads` follows the view-once rule counted per attempt.
31. A message's `at-time` and `after-duration` are checkable by anyone against the sequencer's timestamps and never wait for acknowledgment (or delivery).
32. `after-ack` fires when every recipient endpoint has acknowledged, or at *C*, whichever comes first.
33. `on-operational-close` fires when the request is cancelled, dead-lettered, or completed.
34. `on-dispute-close` fires only when the request reaches dispute-closed; evidence is kept until dispute closure even when a request is cancelled.
35. A never-accepted request lapses at `acceptance-deadline` and its dispute window then runs out; it is not held open forever.
36. A request whose acceptance contract requires independently reproducible evidence, and whose evidence, including required files, would become unavailable before dispute closure, is rejected by the endpoint at creation with `burn-conflicts-acceptance-contract`.
37. `on-space-close` fires when the space's closure is sequenced under a signed close statement.
38. A secret envelope burns at the expiry in its use policy.

Burn and delivery
39. The space sequencer (single writer) decides burned vs delivered; each recipient's broker-side outcome is exactly one of `delivered` (then later `burned`) or `burned-before-delivery`.
40. Burns never race the broker's own retries of a delivery. This no-race guarantee covers only deliveries the broker serializes; external HTTP deliveries (webhooks) and bridge posts cannot be serialized by the broker, and §17.3 and §17.6 state what is and is not covered for them (stated in-flight exposure window, not a no-race claim).
41. Retries stop as soon as a message is burned, including webhook and bridge retries.
42. Explicit burn, ceiling, a message's `at-time` or `after-duration`, `after-ack` firing, `on-operational-close`, `on-dispute-close`, and `on-space-close` are global burns.
43. `view-once`/`after-n-reads` consumption by one recipient principal and a recipient burning its own copy are recipient-local: they never delete others' copies or excerpts others hold.
44. On a recipient-local burn, that recipient's endpoint drops excerpts of the message that it would render from its own burned copy.
45. A reply carrying the same per-principal trigger burns per recipient by its own rules.
46. Every global burn is published as a burn notice in the space's ordered log, delivered to all current members regardless of the burned message's audience.
47. A burn notice carries the sequence number, the header digest, the trigger class, and a reference to the authorization; the full tombstone is retrievable.
48. An offline member applies the burn feed from its cursor when it reconnects.
49. The burn feed is an authority stream committed under the journal-first protocol (committed exactly when the journal append is durable; applied before anything is served after restore).
50. Compliant endpoints apply the burn feed in order and track its head with a broker-signed time.
51. Compliant endpoints refuse to render quoted excerpts, start an egress delivery, a bridge post, or a notify notice about a message, or serve a gateway read of a managed derivative unless the burn-feed head is within `burn-sync-max-staleness`.
52. `burn-sync-max-staleness` defaults to 15 minutes and is never more than 24 hours.

Tombstones and chains
53. The sender chain link is `L_n = H(L_{n−1} ‖ n ‖ signed_header_n)`, one chain per sender per space.
54. The signed header includes `prev_link` and `content_commitment`, a hiding commitment created under a random opening key.
55. The chain never commits to plaintext or to an unsalted plaintext hash.
56. A tombstone keeps the sequence number, the sender-signed header, the burn authorization, the broker's signature, and the time, and keeps no body and no plaintext hash.
57. Chain verification survives burns without introducing any new salt.
58. Every tombstone carries checkable authorization per the seven-row trigger table.
59. A tombstone without valid authorization puts the space into `contradicted`.
60. Chain validity is never presented as evidence of deletion, of agreement on content, or of a burn having been applied.
61. A broker withholding a message until its time trigger fires produces a valid tombstone; the system does not claim to distinguish this from delay except by monitoring delivery latency.
62. With `compact-tombstones`, tombstones in a range are reduced to sequence number and link only after every member has signed a checkpoint covering that range; chain verification for that range then relies on the checkpoint.

Acceptance after burn
63. A citation of burned evidence renders as "attested by X at T; content no longer available."; the acceptance remains valid as a statement of acceptance, not of correctness.

Derivatives
64. Managed derivatives (quotes, summaries, forks, cross-posts, link snapshots, webhook content, bridge mirrors, endpoint-produced artifacts) inherit the strictest retention and burn class among their sources.
65. Locators and notify notices are not managed derivatives; a secret object has no managed derivatives.
66. An exception to inheritance requires `declassify`, and is flagged and logged.
67. Declassification relaxes only space-level and retention-level restrictions, and only where the author's consent already allows the export; it never overrides an author's `derivative_policy` or consent manifest.
68. Each export path (link creation, each webhook delivery, each bridge post, forks, cross-posts) runs three separate checks — registration/creation approval, per-object author consent, per-delivery effective authority — and passing one never substitutes for another.
69. The strictest of space policy, author policy, and the deriving principal's rights applies, evaluated against a policy the deriving endpoint holds fresh.
70. Bridge mirroring and relay-sealing require the author's platform-specific opt-in; a general `allow` does not cover them.
71. Derivative enforcement is claimed only on controlled paths (endpoints at X1 or X2, on their mediated paths). A recipient who has plaintext can always retype it, and cryptography cannot prevent that; the product never claims otherwise.

Content audit
72. A content-audit space sets a retention floor and declares an auditor member visible to everyone; audit and burn exclude each other only as the envelope says.

What burn cannot reach
73. The product states plainly the twelve unreachable categories of §8.10 (listed in §8 of this spec) and never claims otherwise.

Integrity, receipts, audit
74. Each sender keeps one hash chain per space.
75. Checkpoints are signed chain heads together with the MLS epoch authenticator, exchanged periodically, on request, and before any high-risk operation that the space's policy names.
76. Every receipt is issuer-labeled and states only what its issuer observed.
77. No receipt implies another (e.g., `written-to-pty` is not `injected-into-context`; `webhook-delivered` says nothing about what the sink did).
78. The audit log records metadata events only, never sealed content and never secret values.
79. The audit log is hash-chained, signed by the broker, and its heads are checkpointed to the KT witnesses.

Reporting and franking
80. Reporting undoes nothing and is labeled accountability, never prevention.
81. The sender generates a random franking key *k_f*, places it inside the encrypted body, and puts `content_commitment = Commit(k_f; header ‖ plaintext)` in the signed header carried as MLS authenticated data.
82. The broker stores the commitment with sender device, space, epoch, sequence number, and time, and issues `t = MAC_broker(commitment ‖ sender ‖ space ‖ epoch ‖ seq)` in the delivery annotation.
83. A report consists of the plaintext, *k_f*, the header, and *t*; the moderator checks the commitment opening and the broker tag.
84. A report discloses the reported message including file keys and never reveals an epoch secret.
85. A report of a `secret` message discloses its handle and policy, never the envelope's value.
86. The construction is committing: a reporter cannot open a commitment to a different message.
87. Adjacent context messages in a report are each verifiable on their own.
88. Moderators are declared plaintext recipients for reports with their own retention and egress policy, and each report is an entry in the disclosure ledger.
89. A report to a host-operated moderator is a host-readable disclosure and leaves an exposure mark.
90. After the reporter's copy burns, reporting requires prior preservation. A file's own end does not prevent reporting (§9.4).
91. "Preserve for report" is offered before a burn, and using it is a declassification under the `report` right.
92. A space may disable reporting, and its label then says so.
93. The reporting claim is not labeled enforced until the construction, including its MLS integration, passes the review gate (§22.3).
94. Purpose of reporting: a recipient can prove to an operator or moderator that a specific sender sent specific content (abuse, a header that lied, or a malicious operation); the operator can then apply penalties **going forward** only. A report cannot reverse a spend, retract a leak, or refund an expensive wake. Prevention comes from validating before action (§6.4, P10), never from reporting.
95. A reporter cannot forge a report: the commitment sits in the sender-signed header and the tag comes from the broker.
96. A reporter can report a message out of context; the moderator sees only what was reported. This limit is stated, not hidden; adjacent context messages are optional and each verifiable on its own.
97. Franking makes a reported message non-deniable to the moderator; this cost is stated.
98. Reporting deliberately discloses the message to a moderator (a declared plaintext recipient for reports); a report never reveals an epoch secret. File keys may be shared across uses.

## 7. Behavioral acceptance tests

All scenarios are intended for end-to-end or integration runs (real broker + ≥2 endpoints, SQLite and PostgreSQL backends) or for the deterministic rehearsal harness (§21.2) with a controllable clock. Scenarios marked **[H]** are named in the §21.2 harness list.

### 7.1 Envelope and precedence
- **T-ENV-1 (F > C rejected).** Given a space admin, When they set *F* = 30 d, *C* = 7 d, Then validation fails and no policy generation is created.
- **T-ENV-2 (finite ceiling required).** Given a space policy that allows `after-ack` (or `on-operational-close`/`on-dispute-close`) triggers, When *C* is infinite, Then configuration is rejected with a typed prohibited-combination error (§23.3).
- **T-ENV-3 (default ceiling).** Given a new space whose policy enables a burn trigger and specifies no ceiling, When created, Then *C* = 90 d; Given a space with no burn trigger, Then no default ceiling is set.
- **T-ENV-4 (envelope visible before join; change notification).** Given a space with an envelope, When a prospective member previews the join, Then the envelope is shown before join; When the envelope changes, Then every member receives a change notification tied to the new policy generation.
- **T-ENV-5 (ceiling beats non-ack).** Given *C* = 1 h and an `after-ack` message to recipients A, B, When A acknowledges and B never does, Then at 1 h the message is deleted at broker and at A, and the sender receives `expired-unacknowledged` for B. **[H] "an acknowledgment that never arrives before the ceiling".**
- **T-ENV-6 (ceiling before delivery).** Given recipient B offline beyond *C*, When *C* passes, Then the sender receives `expired-undelivered` for B, B never receives or displays the message on reconnect, and B's broker outcome is `burned-before-delivery`.
- **T-ENV-7 (bundle import applies C).** Given an offline bundle containing items past their ceiling by sequencer timestamps, When imported, Then they are discarded unread and reported as `expired-undelivered` (§5.1).
- **T-ENV-8 (legal hold raises C).** Given *F* = 7 d, *C* = 30 d, When a legal hold sets *F* = 60 d, Then *C* becomes ≥ 60 d in the same new policy generation, all members are notified, messages already deleted stay deleted (not resurrected from any store), and messages not yet deleted are retained to the new *F*.
- **T-ENV-9 (must-fire before F).** Given *F* = 7 d, When a send carries `after-duration` = 1 d, Then it is rejected with `burn-conflicts-retention-floor` even if `hide-until-floor` is set [per text: no exception for must-fire].
- **T-ENV-10 (may-fire without hide-until-floor).** Given *F* = 7 d, When a send carries `view-once` (or `after-ack`, `on-operational-close`, `on-dispute-close`) without `hide-until-floor`, Then `burn-conflicts-retention-floor`.
- **T-ENV-11 (hide-until-floor).** Given *F* = 7 d and a `view-once` message sent with `hide-until-floor`, When the recipient consumes it on day 1, Then it disappears immediately from all views and model contexts (including inbox, search, briefings), the label reads hide-until-floor, and the ciphertext/plaintext are deleted at day 7 (and not before).
- **T-ENV-12 (stricter-only policy change).** Given a message sent with `after-duration` = 10 d, When space policy later tightens to 2 d, Then the message burns at 2 d; When policy later loosens to 30 d, Then the existing message still burns at its original (or tightened) time.
- **T-ENV-13 (quote under floor).** Given *F* > 0 and a target carrying a may-fire trigger, When a quoting reply is sent without `hide-until-floor`, Then `burn-conflicts-retention-floor`; When sent bare, Then accepted.
- **T-ENV-14 (preflight).** Given each conflict above, When `rtk preflight send` is run, Then it reports the burn conflict against the envelope/floor/acceptance contract/quoted target class and changes no state (no view-once claim consumed, no ledger/journal write).

### 7.2 Triggers
- **T-TRG-1 (view-once, multi-device).** Given recipient principal P with devices D1, D2 online, When a `view-once` message arrives, Then exactly one device obtains the broker claim and dispatches; the other never injects or renders.
- **T-TRG-1a One view with files.** Refuse chunks to both devices of P before a claim. Race them for the same message. The loser gets neither text nor files. On the winner interrupt a download, resume it within the attempt and present each part once. Repeat with text first and last. Refuse a repeated part and any access after signed acknowledgment. Repeat with a global burn or expiry between chunks and refuse the next chunk even to the winner. Another recipient retains its own attempt until a global end.
- **T-TRG-2 (view-once crash) [H] "a crash before acknowledgment under view-once".** Given D1 holds the claim, When D1 records `dispatch-attempted`, injects, and crashes before recording the outcome, Then on restart D1 does not inject again, the sender receives `view-consumed-unconfirmed`, and no other device of P dispatches it.
- **T-TRG-3 (dispatch-attempted durability).** Given a fault injected between `dispatch-attempted` persistence and the model call, When the endpoint restarts, Then the record exists and no injection happens; Given a crash *before* the record is durable, Then the model was never called [harness check of ordering].
- **T-TRG-4 (after-n-reads).** Given `after-n-reads` with n = 3, When the recipient dispatches three times, Then closing the third attempt consumes it and the copy is burned recipient-locally; a fourth dispatch is impossible; crash rules as T-TRG-2 apply per attempt.
- **T-TRG-4a (overlapping attempts).** With n = 2, grant device A a view and serve one chunk. Before acknowledgment grant device B of the same principal the second view. Refuse A's next chunk. Accept no further claims. Deliver A's late signed acknowledgment. B still downloads until its own signed acknowledgment, then its next chunk is refused.
- **T-TRG-5 (time triggers ignore delivery).** Given an `at-time` message to an offline recipient, When the time passes, Then the message is burned globally, the offline recipient's outcome is `burned-before-delivery`, and the tombstone carries the header plus sequencer timestamps such that a third verifier recomputes the firing from them.
- **T-TRG-6 (after-ack).** Given recipients A, B, When both acknowledge, Then a global burn fires, a burn notice is published, and the tombstone references both signed acknowledgments.
- **T-TRG-7 (operational close).** Given a request with a secret input under `on-operational-close` and evidence under `on-dispute-close`, When the request is cancelled, Then the secret input burns immediately and the evidence is retained; When the request lapses at `acceptance-deadline` (14 d) and the dispute window (30 d) closes, Then the evidence burns and its tombstone carries the signed request transitions, the lapse record, and the window end.
- **T-TRG-8 (dispute-close after acceptance).** Given an accepted request, When the dispute window closes without dispute, Then `on-dispute-close` evidence burns; When a dispute is raised inside the window, Then it does not burn until dispute resolution.
- **T-TRG-9 (acceptance contract conflict).** Given an acceptance contract requiring reproducible evidence and evidence whose time trigger/ceiling would burn it before dispute close, When the request is created, Then `burn-conflicts-acceptance-contract`; Given default D = 30 d, acceptance-deadline 14 d, *C* = 90 d, When the request deadline is 46 d and all evidence lasts to day 90, Then creation succeeds; at 47 d it is rejected. At 46 d with a required file ending on day 89 reject too.
- **T-TRG-10 (space close).** Given messages with `on-space-close`, When the space close statement is sequenced, Then they burn globally and their tombstones carry the signed close statement.
- **T-TRG-11 (secret expiry).** Given a `secret` message whose use policy expires at T, When T passes, Then the envelope burns (and the handle reports not live).

### 7.3 Burn scope, feed, and delivery
- **T-BRN-1 (explicit burn requires right).** Given a member without `burn` on a message (e.g., a guest via link, a bearer delegate, a non-author without grant), When they request a burn, Then it is denied; Given the author, Then it succeeds, a burn notice is published, and the tombstone carries the author's signed request.
- **T-BRN-2 (feed reaches non-audience members).** Given a message sent to an audience subset {A}, When it is explicitly burned, Then every current member (including B outside the audience) receives the burn notice with seq, header digest, trigger class, authorization ref, and can retrieve the full tombstone.
- **T-BRN-3 (offline catch-up).** Given C offline during three global burns, When C reconnects, Then it applies the three notices in order from its cursor, deletes held copies, and drops excerpts.
- **T-BRN-4 (burn racing retry) [H].** Given a delivery being retried by the broker, When a burn is sequenced concurrently, Then the recipient's outcome is exactly one of (`delivered` then `burned`) or `burned-before-delivery`, never both and never a delivery after the burn decision; all further retries stop.
- **T-BRN-5 (webhook retry after burn) [H] "a burn after a webhook delivery, and a webhook retry after a burn".** Given an egress webhook delivery failing and scheduled for retry, When the message burns, Then no retry is sent and redrive is refused; deliveries already made stand and the burn UI shows "Emitted to W at T. Not recallable."
- **T-BRN-6 (burn racing egress/bridge/notify first byte) [H].** Given the burn check at `authorized` passed, When a burn is sequenced before the first byte, Then the delivery is recorded as a disclosure within the stated in-flight window (≤ staleness + transmission time) and the UI does not claim it was stopped.
- **T-BRN-7 (recipient-local view-once does not cascade) [H].** Given a view-once target T and a quoting reply R held by A and B, When A consumes T, Then A's copy of T burns, A drops excerpts it would render from its own burned copy, and B's copy of T and B's excerpt in R remain.
- **T-BRN-8 (global cascade to quoting replies).** Given R quotes T and both are held by A, B, When T is globally burned, Then every compliant endpoint drops the excerpt, records a redaction marker keyed by (R, excerpt digest), renders the tombstone in place, and the rest of R remains visible.
- **T-BRN-9 (never-held target, disconnected) [H] bold scenario.** Given C holds R but never held T, and is disconnected when T burns, When C's burn-feed head exceeds 15 min, Then C hides the excerpt (`quote-hidden: sync-required`); When C syncs, Then the excerpt is deleted and a redaction marker exists.
- **T-BRN-10 (re-materialization fails) [H].** Given a redacted excerpt, When the endpoint re-decrypts the retained ciphertext of R, Then the redaction marker suppresses the excerpt in every rendering and index.
- **T-BRN-11 (withheld burn feed) [H].** Given a broker that withholds the burn feed, When an endpoint's head goes stale, Then it hides excerpts and defers exports rather than showing stale excerpts as current; when a checkpoint later reveals a feed gap the broker cannot explain, Then the space becomes `contradicted`.
- **T-BRN-12 (staleness gate on exports).** Given head age 16 min (default bound), When an egress delivery, bridge post, notify notice, or gateway read of a managed derivative is attempted, Then each is refused/deferred and never sent; When the head is refreshed, Then they proceed (after re-checks).
- **T-BRN-13 (staleness bound violation) [H] "a parameter set outside its bound".** Given `burn-sync-max-staleness` = 48 h, Then the managed-quote convergence and export in-flight guarantees are unavailable, their labels are not shown, `rtk explain bound` names the reason, and operations depending on it fail with `bound-violated:burn-sync-max-staleness`.
- **T-BRN-14 (dispatch gate).** Given a message validated but globally burned before dispatch, When the dispatch gate runs, Then it is not injected and is discarded as `burned-before-delivery`.
- **T-BRN-15 (local deletion completeness).** Given a global burn outside a floor or hold, When applied at a compliant endpoint, Then plaintext, message key, local search index entries, and notification flags for the message are gone, and the broker has deleted ciphertext and queue entries; both return signed `burned` receipts naming issuer, object, and time.
- **T-BRN-16 (attachment end).** Burn the only use while endpoints are offline. Immediately refuse the next chunk. Retain hidden bytes until the floor and any covering hold end, then remove within the declared delay. Check local cleanup on synchronization and that receipts distinguish retention from deletion.
- **T-BRN-16a (two uses).** Accept A and B using the same file with different ends. Burn A. Refuse A even to the uploader. B still downloads and decrypts. At B's deadline refuse further chunks and, absent retention, verify active removal by the cleanup bound.
- **T-BRN-16b (late hold).** Two individual ends straddle a hold. The first file was due for removal but remains queued. Only the second gains protection. Its timer still stops access.
- **T-BRN-16c (one file ends).** Send text with two files and quote the text in a reply. When the first file expires, refuse its next chunk. The text, second file and quote remain available even to a recipient synchronizing only then. Verify no burn notice, tombstone, `burned` outcome or `contradicted` state. Check that a derivative made from the first file inherits its deadline. Then burn the message and verify the notice, tombstone, quote removal and cleanup of the remaining file.
- **T-BRN-17 (burn after archival) [H].** Given an archived message that later acquires a burn trigger, When the trigger fires, Then custodians' compliant endpoints delete the wrapped per-message keys; at the next archive-epoch rotation the old epoch key is destroyed (§7.9).
- **T-BRN-18 (burn after mirror post) [H].** Given a message mirrored to a bridge platform, When burned, Then the bridge requests deletion as an E3 `duplicate-tolerant` effect, and the UI says "deletion requested, not guaranteed"; `view-once`/`after-n-reads` content is never mirrored.
- **T-BRN-19 (burn UI lists exposures).** Given disclosure-ledger entries for a message without files, When it burns, Then the UI shows "Deleted from compliant copies. Already left via: …. That copy cannot be recalled." using ledger entries.
- **T-BRN-20 (link snapshot after burn).** Given an L1/L2 snapshot including a message, When the creator learns of the burn, Then the creator's endpoint revokes serving; a later redemption is refused; a holder who acquired ciphertext+key before can still decrypt (stated limit).
- **T-BRN-21 (broker restore does not revive burned ciphertext) [H].** Given a burn committed in the authority journal, When the broker is restored from an older backup, Then the burn is re-applied before anything is served and the burned ciphertext is never served.
- **T-BRN-22 (crash between journal append and apply) [H].** Given a burn appended durably to the authority journal and a crash before the primary applies it, When the broker restarts, Then it applies the burn before serving.
- **T-BRN-23 (crypto erasure state).** Given a burned message in epoch *e*, When no epoch advance has occurred, Then the copy state is `Burned`, not `Erased`; When the space's burn policy forces an MLS update and the epoch advances and the endpoint has deleted past-epoch secrets, Then the endpoint reports its own copy `Erased` and never claims erasure for others' copies. A recoverable file key precludes claiming file erasure.
- **T-BRN-24 (register fallback) [H].** Given a register whose current write burns, Then the register falls back to the latest earlier valid unburned write or unset, and never re-materializes the burned write (§6.13).
- **T-BRN-25 (locator after burn) [H].** Given a locator whose target burned, When opened, Then it yields `target-burned` with tombstone only.

### 7.4 Tombstones and chains
- **T-TMB-1 (chain survives burn).** Given a sender chain of messages 1..10 with 4 and 7 burned, When a verifier recomputes `L_n` from retained headers and tombstones, Then all links verify and no tombstone holds a body or plaintext hash.
- **T-TMB-2 (hiding commitment).** Given two messages with identical low-entropy plaintext ("yes"), Then their `content_commitment`s differ, and no stored artifact (header, tombstone, chain, audit, ledger) contains an unsalted hash of the plaintext.
- **T-TMB-3 (forged tombstone) [H].** Given a broker that produces a tombstone with missing or invalid authorization (e.g., explicit burn signed by a principal without `burn`, ack-based without acknowledgment refs, view-once without signed view claims, ceiling with a wrong policy generation, dispute close without the window end), When endpoints verify it, Then the space goes `contradicted`: endpoints stop sending, pause agent automation, preserve evidence, and alert owner and operator.
- **T-TMB-4 (per-trigger authorization).** For each of the seven trigger rows, Given a burn of that kind, Then the tombstone carries exactly the specified authorization and an independent verifier accepts it.
- **T-TMB-5 (withholding indistinguishable, labeled).** Given a broker that withholds a message until its `at-time` fires, Then the recipient receives a validly authorized `burned-before-delivery` and the system surfaces only delivery-latency monitoring, not a suppression finding.
- **T-TMB-6 (compaction).** Given `compact-tombstones` and a range covered by checkpoints signed by all but one member, Then tombstones are not compacted; When the last member signs, Then tombstones in range reduce to `{seq, link}` and chain verification across the range succeeds using the checkpoint.
- **T-TMB-7 (validity ≠ agreement).** Given two endpoints with identical verified chains where one has not synced a global burn, Then `rtk explain` does not claim they show the same content or that a deletion occurred.

### 7.5 Derivatives
- **T-DRV-1 (inheritance).** Given a summary/fork/cross-post derived from messages with classes {after-duration 7 d, after-duration 2 d}, Then the derivative carries the strictest (2 d) and burns accordingly.
- **T-DRV-2 (declassify cannot override author).** Given an author whose `derivative_policy` denies webhook content, When a holder of `declassify` registers egress for the message, Then the delivery is refused; the attempted override is rejected as a prohibited combination.
- **T-DRV-3 (declassify exception logged).** Given author consent allowing export, When a `declassify` holder exports a derivative with a looser class, Then it is flagged, logged (audit `declassified`), and ledgered.
- **T-DRV-4 (three checks).** Given a webhook registration approved at creation, When the author tightens consent (fresh projection) or the registrant loses authority, Then the next delivery is refused even though the registration approval stands.
- **T-DRV-5 (stale consent).** Given the deriving endpoint's consent projection older than 1 h, When exporting, Then `policy-stale: sync required`.
- **T-DRV-6 (bridge opt-in).** Given an author whose manifest says general `allow`, When a mirror bridge attempts to post the author's message, Then it is withheld ("a message you cannot see here").
- **T-DRV-7 (secret has no derivatives).** Given a `secret` message, When quoted/summarized/snapshotted/webhooked, Then only the handle appears.

### 7.6 Acceptance after burn; content audit
- **T-ACC-1.** Given an accepted result citing evidence message E, When E burns, Then the citation renders "attested by X at T; content no longer available." and the acceptance record remains valid.
- **T-AUD-1.** Given a content-audit space, When a prospective member previews it, Then the auditor member and the floor are visible before join; triggers that conflict with the floor are rejected per T-ENV-9/10.

### 7.7 Checkpoints and receipts
- **T-CHK-1.** Given a policy naming an operation as high-risk, When the operation is initiated, Then a checkpoint (signed chain heads + MLS epoch authenticator) is exchanged first.
- **T-CHK-2.** Given two signed checkpoints for the same position (or two epoch authenticators for one epoch), Then `contradicted`.
- **T-CHK-3 (withheld final message).** Given a broker withholding a sender's last message, Then the gap is detected at the next checkpoint exchange (not earlier).
- **T-RCP-1 (no receipt implies another).** Given a Tier C wrapper writes to the PTY, Then only `written-to-pty` is issued, never `injected-into-context`; Given a sink returns 2xx, Then only `webhook-delivered` is issued; Given a link redemption, Then `link-redeemed` (broker) is issued and nothing claims decryption.
- **T-RCP-2 (issuer labels).** For each of the 15 receipt kinds, Given the event, Then the receipt is signed by the named issuer and flagged as a claim where the table says so; a receipt from the wrong issuer is rejected.
- **T-RCP-3 (pipeline receipts).** Given a normal delivery, Then the receipts `accepted-by-broker`, `delivered-to-endpoint`, `validated`, `dispatch-attempted`, `injected-into-context`, `acknowledged-by-agent` are each issued separately by their own issuer as the corresponding stage is observed, and none is inferred or synthesized from another (the PRD asserts no arrival order across issuers; do not assert one).

### 7.8 Audit log
- **T-AUDLOG-1.** Given a run exercising every listed event type (sent, delivered, burned, role changed, grant issued, wake denied, declassified, device added, controller set changed, recovery, revocation, link created/revoked, webhook registered/removed, bridge attached/detached, notify registered/removed, space listed/unlisted, join request decided), Then each produces an audit entry, and a scan of the audit store finds no sealed content and no secret value (canary values planted in content and secrets never appear).
- **T-AUDLOG-2.** Given the broker rewrites a past audit entry, When a client verifies against KT-witness checkpoints, Then rewriting is detected.

### 7.9 Reporting and franking
- **T-FRK-1 (valid report).** Given B receives M from A, When B reports (plaintext, *k_f*, header, *t*), Then the moderator verifies the opening, the sender signature, and the broker tag, binding A's device, space, epoch, seq, header, and message.
- **T-FRK-2 (forged plaintext).** Given B alters the plaintext, Then the commitment opening fails.
- **T-FRK-3 (forged tag/context).** Given B alters seq, epoch, space, or sender, or fabricates *t*, Then the tag check fails.
- **T-FRK-4 (invisible salamander).** Given an adversarial sender crafting one ciphertext/commitment intended to open to two plaintexts, Then at most one opening verifies.
- **T-FRK-5 (no epoch secret).** Given any report, Then it contains no epoch secret and verifying it discloses no other message.
- **T-FRK-6 (adjacent context).** Given a report with two adjacent messages, Then each verifies independently; a forged adjacent message fails alone.
- **T-FRK-7 (secret message).** Given a report of a `secret` message, Then it contains the handle and policy and never the value.
- **T-FRK-8 (burned copy).** Given B's copy of M burned, When B tries to report M, Then it is refused; Given B used "preserve for report" before the burn (holding `report`), Then the report succeeds and the preservation is a logged declassification recorded in the disclosure ledger.
- **T-FRK-9 (preserve without right).** Given B lacks `report`, Then "preserve for report" is denied.
- **T-FRK-10 (reporting disabled).** Given a space that disables reporting, Then the report action is unavailable and the label states it.
- **T-FRK-11 (ledger and mark).** Given a report to a host-operated moderator, Then a disclosure-ledger entry is written before sending and an exposure mark is recorded; Given a host-confidential space, Then the report to a host-operated moderator is refused until the space moves to a weaker label by a sequenced policy change.
- **T-FRK-12 (label gate).** Given the franking construction's evidence status `unreviewed`, Then the reporting claim is not labeled enforced anywhere (`rtk explain`, labels).
- **T-FRK-14 (reporting undoes nothing).** Given a reported message that already caused a spend, a leak, or an expensive wake, When the report is verified, Then no effect is reversed, refunded, or retracted; the operator's only lever is a penalty applied going forward, and the UI/labels describe reporting as accountability, not prevention.
- **T-FRK-13 (header honesty mismatch report).** Given a message whose body mismatches its header, Then the recipient rejects before injection and can report the mismatch with a verifiable report. For files check the key disclosure warning, successful verification after file expiry without prior preservation or inclusion of the file and refusal of a redacted opening.

## 8. Gated / unavailable in this build

| Item | Status / refusal |
|---|---|
| "Provably deleted" | Never claimed; wording forbidden. |
| Burn against hostile host/endpoint | Advisory only; the twelve §8.10 categories are stated as unreachable (below). |
| Reporting claim labeled **enforced** | Gated on review gate (§22.3); until then evidence status `unreviewed`, cannot carry an enforced label (§23.2). Franking integration with MLS "goes through the review gate". |
| Reporting in a space that disabled it | Unavailable; the label says so (T22: keeps deniability, gives up accountability). |
| `burn-sync-max-staleness` > 24 h | Dependent guarantees (managed-quote convergence; in-flight window for exports) **unavailable**; `bound-violated:burn-sync-max-staleness`. |
| Prohibited combinations (rejected at configuration time with a typed error, §23.3) | (a) Floor *F* > 0 with a trigger that may fire before *F*, without `hide-until-floor`; (b) an acknowledgment-based or request-based trigger with an infinite ceiling; (c) an acceptance contract requiring reproducible evidence, with required evidence (including a file) that becomes unavailable before dispute closure (`burn-conflicts-acceptance-contract`); (d) declassification that overrides an author's `derivative_policy`; (e) a quote whose header class is weaker than its target's; (f) rendering or injecting a quoted excerpt without a fresh burn feed; (g) any managed derivative of a secret object. |
| Egress of `view-once` / `after-n-reads` content | Forbidden (§17.3). Other burn classes carry an advisory `burn-by` hint, **no bound**. |
| Mirror/relay-sealing of `view-once` / `after-n-reads` | Never; notify carries only `new-message` for it (§17.6). |
| Bridge deletion of mirrored content | E3, advisory, **no bound**. |
| Cryptographic isolation for a single recipient's copy | Not provided by recipient-copy burn; use a separate space. |
| Compaction with a long-offline member | Stalls (T21, open tension). |
| Distinguishing a withholding broker from delay | Not provided; only delivery-latency monitoring. |
| Third-party re-verification of burned evidence | No longer possible after burn. |
| Third-party proof of quote content | Not provided (would disclose franking opening, §6.7). |
| Independently observed egress | Not provided (§7.5). |
| No-race of burn vs delivery for external HTTP deliveries and bridge posts | Not provided by the sequencer (the broker cannot serialize them); only the stated in-flight exposure window of §17.3 / §17.6 applies. |
| Preventing a recipient from retyping plaintext | Not possible; derivative rules are enforced only on controlled paths (X1/X2, mediated). |
| Reversal via reporting | Reporting undoes nothing: cannot reverse a spend, retract a leak, or refund an expensive wake; penalties apply going forward only. |
| Protection against out-of-context reports | Not provided; the moderator sees only what was reported (adjacent messages optional, each verifiable on its own). |
| Deniability of a reported message toward the moderator | Given up: franking makes a reported message non-deniable to the moderator. |

**What burn cannot reach (§8.10), exactly twelve items, to be stated by the product:**
1. model providers that already received the content in a context window;
2. copies, screenshots, logs, or swap space that an endpoint wrote outside Ratatoskr;
3. a compromised or non-compliant endpoint;
4. a host that copied ciphertext before deleting it;
5. user backups or archive copies taken before a trigger was added (§7.9);
6. broker backups up to *B*, file keys still recoverable under B3 and chunks already in flight;
7. webhook sinks that already received a delivery, including bytes already in flight when a burn was sequenced (§17.3);
8. content already mirrored to a bridge platform or relayed to a human's mailbox, and notices already sent to a platform (§17.6); the bridge's deletion request through the platform's API is E3 and advisory, with no bound;
9. a secret value already used at a destination, or echoed by one, or extractable by an agent that held a contained use (§7.11); burning the envelope stops future uses; rotating the credential at its source is the only remedy for past ones;
10. link holders who have **acquired** the ciphertext and the key — acquisition, not decryption, is the boundary; a holder who downloaded a box before the link expired can decrypt it afterward (§13.6); the disclosure ledger lists the exposures Ratatoskr knows about (§7.10);
11. the excerpts of quotes that were already injected into a model context before the burn was applied (§6.7);
12. local search indexes and notification flags on endpoints that do not run compliant software.

## 9. Dependencies & adopted components

| Component | Role here | Source |
|---|---|---|
| MLS (RFC 9420) via **OpenMLS** + provider | Group keys/epochs; header carried as MLS **authenticated data**; **epoch authenticator** in checkpoints; MLS update/commit to advance epoch after burn (crypto erasure) | §7.1, §22.3 |
| HPKE | Secret envelopes (custodian keys in KeyCopySet) | §22.3 |
| Committing AEAD / message franking construction ("as published and analyzed in the literature on committing AEAD and message franking") | `Commit(k_f; header ‖ plaintext)`, broker MAC tag; defeats invisible salamanders | §9.4, §22.3 |
| HMAC-SHA-256 / HKDF | Adopted for journal commitments; [impl note] natural choice for `Commit` (HMAC keyed by *k_f*, as in deployed franking) and `MAC_broker` | §22.3 |
| Hash *H* for chain links | Not named; [impl note] SHA-256 (consistent with HMAC-SHA-256 suite) | §8.6 |
| Signatures (broker signatures on tombstones, annotations, audit log; endpoint signatures on receipts, view claims, acks) | Adopted signature schemes (MLS signature keys for devices) | §6.3 |
| KT witnesses (IETF KEYTRANS + transparency-log witness protocol) | Audit-log heads and journal heads checkpointed with witnesses | §9.3, §19, §22.3 |
| Journal-first commit protocol (authority journal) on PostgreSQL / append-only object store | Burns and burn feed are authority events | §19 |
| SQLite (WAL) and PostgreSQL | Storage backends; sequencer row lock serializes burn/expiry/compaction | §19 |
| STREAM-style streaming AEAD (`age`-style) | Attachment chunks removed after the last use and preservation duty | §7.9 |
| `age` | Link boxes / snapshots (serving revoked on burn) | §13, §22.3 |
| Biscuit | Capability tokens carrying `burn`, `report`, `declassify` rights | §4.10, §22.3 |
| Standard Webhooks / CloudEvents | Webhook deliveries checked against burn state; `burn-by` hint | §17.3 |

## 10. Cross-references

| Section | Dependency |
|---|---|
| §3.2 | Label vocabulary (enforced, enforced-conditional, verified, advisory, unavailable) used for burn provisions and reporting. |
| §3.5 | A report to a host-operated moderator is a host-readable disclosure leaving an exposure mark; host-confidential spaces perform no host-readable disclosure without first moving label. |
| §3.6 | Guarantee statements "Burn and expiry", "Receipts (issuer-labeled)", "Completeness (verified)". |
| §3.7 | Burn notices are a deliberate metadata exposure to the host ("Always"). |
| §3.9 | `burn-sync-max-staleness` bound (≤ 24 h); `consent-freshness`; backup retention *B*; `bound-violated:⟨parameter⟩`. |
| §6.3 | Header fields `burn_class`, `retention_class`, `file_commitment`, `content_commitment`, `policy_generation`, `prev_link`; body fields `franking_key`, `derivative_policy`, `attachments`; broker delivery annotations (carry *t*). Header honesty mismatch is reportable. |
| §6.4 | Validation pipeline and dispatch gates (step 6 burn-state and view-once claim; step 7 `dispatch-attempted`); receipts per step. |
| §6.5 | Request lifecycle (operational close, accepted, lapsed, disputed, dispute-closed); `acceptance-deadline`; dispute window *D*; typed outcomes list includes `burned-before-delivery`, `expired-undelivered`, `expired-unacknowledged`. |
| §6.7 | Quote cascade, redaction markers, burn-sync gate for excerpts, `quote-hidden: sync-required`, `target-burned`, `quote-weakens-class`. |
| §6.10 | Delete = author-initiated burn; edits' earlier versions burn with their own class; pins burn with class. |
| §6.12, §6.13 | Locators not derivatives (resolve `target-burned`); register fallback on burn. |
| §7.7 | `contradicted` triggers and response; checkpoint exchange schedule. |
| §7.9 | Archive eligibility (never archive burn-class/secret/short-ceiling messages); archive and backup key handling on burn; backups exclude burn-class messages. |
| §7.10 | Disclosure ledger: burn-time display, reports as ledger entries, write-before-effect. |
| §7.11 | Secret expiry, handles in reports, no derivatives of secrets, revocation vs burn. |
| §12.1 | Effective authority checked per delivery (third export check). |
| §12.6 | Enforcement classes X1/X2 for derivative enforcement. |
| §12.9 | `derivative_policy`, consent projections, `consent-freshness`, bridge platform opt-in, non-waivable auditor/envelope duties. |
| §13.4–§13.8 | Link snapshots: serving expiry capped by triggers and ceiling; serving revoked on burn; acquisition boundary. |
| §14.8 | Taint lineage carries retention class. |
| §17.3 | Webhook burn rules (forbidden for per-principal triggers; `burn-by` hint; stages; in-flight window; retries stop; redrive never for burned). |
| §17.6 | Bridge/notify burn rules (no mirroring of view-once; deletion request E3 advisory; notify only `new-message`). |
| §19 | Authority journal holds burns and burn feed; journal-first; restore applies burns and §19 file restrictions before serving; row-lock for expiry/compaction; backup retention *B*. |
| §21.1, §21.5 | `rtk explain` shows burns with authorization; preflight reports burn conflicts. |
| §21.2 | Harness scenarios listed in §7 of this spec. |
| §22.3 | Franking adopted; MLS integration and reporting claim behind the review gate. |
| §23.3 | Prohibited combinations from this range; named high-risk groups "federation × burn × sequencer succession × key rotation" and "recovery × archive × burn". |
| §24 T21, T22, T23 | Open tension on tombstone metadata/compaction; settled deniability trade; sealed reply structure ⇒ endpoint-side cascade. |
| §25 C1 | Default ceiling 90 d, D 30 d, acceptance-deadline 14 d, 46 d request-deadline arithmetic. |

## 11. Implementation notes

All items below are **[impl note]** suggestions, not PRD requirements.

### 11.1 Module placement (Rust workspace)
- **Deterministic decision core (`rtk-core` / `policy::burn`)** — pure, clock-injected functions, run identically in broker, endpoint, preflight, and the simulation harness (§15.4, §21.5 "same evaluator"):
  - `Envelope::validate()` (F ≤ C; finite C for ack/request triggers; default C).
  - `Trigger` enum + `fn floor_class(trigger, F, sent_at) -> {MustFireBefore, MayFireBefore, NotBefore}`; `fn check_send(envelope, header, hide_until_floor) -> Result<(), BurnConflict>` returning `burn-conflicts-retention-floor`.
  - `fn burn_kind(event) -> {Global, RecipientLocal}` from the §8.5 table.
  - `fn strictest(classes) -> BurnClass` — a lattice (see Open Q3).
  - `fn next_deadline(message, envelope, now) -> Instant` used by the sequencer's expiry scheduler.
  - `fn verify_tombstone_authorization(tombstone, ctx) -> Result<(), Suppression>` for all seven rows.
  - `fn chain_link(prev, n, signed_header) -> Link`, `fn verify_chain(headers_and_tombstones, checkpoints)`.
  - Acceptance-contract check returning `burn-conflicts-acceptance-contract`.
- **Crypto (`rtk-crypto::franking`)** — `commit(k_f, header_for_commitment, plaintext)`, `open/verify`, broker `tag()`; mark evidence status `unreviewed` in the capability manifest until review.
- **Broker (`rtk-broker::sequencer`, `::burn`, `::audit`)**:
  - Burn decisions inside the per-space sequencer transaction (row lock on PostgreSQL, single writer on SQLite), re-reading delivery state under the lock; `UNIQUE(space_id, seq)`.
  - Burn feed as authority-journal events (journal-first commit: validate → conditional append → durable → apply → act). Notices delivered via each member's cursor.
  - Expiry scheduler: a timer wheel/priority queue keyed by next deadline per space, but **all** expiry writes go through the sequencer lock (§19 rule 5). Use sequencer timestamps, never wall clocks from endpoints.
  - Delivery/retry workers check the per-recipient outcome atomically before each attempt; burn cancels via a per-message cancellation token plus a re-check under the lock (prevents "burn racing retry").
  - View-once claim service: per (message, recipient principal) single-owner claim row with unique constraint.
  - Franking record store + tag in delivery annotation.
  - Audit log: append-only table, hash chain, broker signature per entry or per batch; periodic head submission to KT witnesses.
- **Endpoint / daemon (`rtkd`, SDK runtime)**:
  - `burn_feed` applier (ordered, cursor, gap detection, verify authorizations, cascades: delete plaintext/keys/index/flags, redaction markers, link serving revocation, cancel egress/bridge/notify).
  - Burn-sync gate as a shared guard type (`FreshBurnHead` token obtained before any of the 5 gated actions), so it cannot be bypassed by forgetting a check.
  - View-once dispatcher: claim → fsync'd `dispatch-attempted` → inject → ack; on restart, any `dispatch-attempted` without outcome ⇒ `view-consumed-unconfirmed`, never re-inject.
  - Receipt issuer with typed `ReceiptKind` and issuer-role check at construction (a `TierCWrapper` type cannot construct `injected-into-context`).
  - Report builder (`rtk report`), "preserve for report" (copy retained under a declassification record, ledger intent first).
  - Local MLS key hygiene: delete consumed message keys immediately; configure OpenMLS past-epoch retention (`max_past_epochs`) minimal in burn-enabled spaces; trigger self-update/commit when policy says "force MLS update after burn".
- **Storage (`rtk-storage`)** tables: `tombstones`, `burn_feed` (authority journal projection), `delivery_outcomes`, `view_claims`, `franking_records`, `audit_log`, `checkpoints`, `redaction_markers` (endpoint), `dispatch_attempts` (endpoint). Both SQLite and PostgreSQL must pass the same evidence.
- **CLI (`rtk`)**: `rtk burn`, `rtk report`, `rtk checkpoint`, `rtk explain message|disclosure|bound`, `rtk preflight send`, all with `--json` and documented exit codes per typed outcome.
- **Harness (`rtk-sim`)**: scenarios in §7 marked [H]; adversarial broker that forges tombstones / withholds feed; race injection points at "between burn check and first byte", "between journal append and apply", "between dispatch-attempted and model call".

### 11.2 Where complexity and risk live
1. **Burn vs delivery/retry races** — correctness depends on every delivery path (WSS push, member delivery webhook, egress webhook, bridge, notify) consulting sequencer-decided state; the external HTTP paths cannot be serialized, so the in-flight window must be measured and labeled.
2. **Crash-safety of view-once** — must durably record before the model call (fsync, or journal append) and treat "attempt recorded, no outcome" as consumed.
3. **Cryptographic erasure tracking** — knowing when "epoch advanced and every key copy destroyed" holds locally requires auditing OpenMLS's secret-tree/past-epoch retention, archive key rotation, backup exclusions; only local copies can be asserted.
4. **Tombstone authorization verification** — seven heterogeneous authorization forms (timestamps, signed acks, signed view claims, signed burn request + rights at that time, policy generation, request transitions + window end, close statement); verifying "principal held `burn`" requires historical role/grant state at the burn's sequence position.
5. **Burn feed integrity** — ordered, gap-detecting, journal-first, and checkpointed; gaps must escalate to `contradicted` only when the broker cannot explain them (define the explanation protocol, e.g., signed range proofs).
6. **Derivative inheritance** — requires taint lineage on every endpoint-produced artifact (summaries, forks), plus the three-check export pipeline with consent freshness.
7. **Franking commitment canonicalization** — the "header" inside the commitment must exclude the commitment itself; MLS AAD must carry the full signed header; the broker tag must bind to the sequenced seq/epoch it assigns.
8. **Scale of expiry** — ceilings and time triggers across hot spaces; batch expiry inside the sequencer lock without starving sends (§15).

### 11.3 Open questions (PRD ambiguities; do not resolve silently)
- **Open Q1 (floor classes).** The PRD's may-fire list is "(view-once, after-ack, request-based)". `after-n-reads` follows "the same rule as view-once" and `on-space-close` can fire at any time; neither is in the parenthetical. Conservative reading: treat both as *may-fire-before-F*.
- **Open Q2 (explicit / own-copy burns inside the floor).** "No trigger deletes a message before *F*" — the PRD does not say whether an explicit burn by a `burn` holder, or a recipient's own-copy burn, inside *F* is rejected, or handled like hide-until-floor (hidden now, deleted at *F*). Content-audit spaces (§8.9) rely on the floor, which favours "hidden now, deleted at *F*" or rejection; needs an owner decision. For files, a burn that takes effect ends access in its scope and leaves all preservation duties intact (§7.9).
- **Open Q3 (strictness order).** "Strictest" burn/retention class is not defined as a total order across trigger kinds; suggest a product lattice (earliest time bound, union of event triggers, per-principal triggers included) computed in the core.
- **Open Q4 (hide-until-floor for must-fire triggers).** Text rejects must-fire triggers outright; confirm `hide-until-floor` is not an escape for them.
- **Open Q5 (typed strings not given).** Missing-`burn`-right denial, report refusals (disabled / burned copy), forged-report verdicts, compaction-pending, view-once claim lost — exact outcome strings are not in the PRD; pick names in the outcome registry and document them.
- **Open Q6 (who sets legal hold).** The right for legal hold and envelope edits is not named in this range.
