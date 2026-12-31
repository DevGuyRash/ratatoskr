# Spec 04 — Replies, mentions, approvals/reactions/progress, primitive inventory, direct/solo/bridged pair spaces, locators, registers, calls, space templates

Source: `context/PRD.md` lines 918–1208 (§6.7–§6.15). Cross-referenced definitions resolved from §3.9, §4.3, §6.1, §6.3, §6.6, §8.5, §8.8, §11.2, §11.9, §12.9, §13.10, §21.2, §23.3, §23.4, §25 (B4, F1), and Appendix B. Text marked **[impl note]** is an implementer suggestion, not a PRD requirement. Everything else is normative and uses the PRD's vocabulary; exact typed strings are in backticks.

## 1. Scope

This range defines the sealed-reference layer that sits on top of messages and spaces: **replies** (sealed `reply_to`, `quote`, `reply_depth`, resolution states, quote verification, the burn-sync gate, the quote-burn cascade, and author notification), **mentions** (sealed principal/role references, validity vs. deliverability, uniform failure outcomes, flags vs. wake, metadata posture, consent, burn), **approvals** (a normative signed encoding bound to an exact operation and an immutable resolved scope, standing-scope approvals, distinct-principal thresholds, single use, revocation up to the commit point, human ceremonies), **reactions** and **progress** messages, the **primitive inventory** (Core / Specified derivation / Composition only / Excluded, including the derivations for edit, delete, forward, pin, announcement, ranking, reminders and search), **locked spaces** (direct `pair(P,Q)`, note-to-self `solo(P)`, and bridged pair `bridged(B,u,Q)`, their admission lock, opening flows, labels and wording), **locators** (AEAD-sealed permalinks with a per-space rotating key, native and web forms, uniform `not-visible` resolution), **registers** (`state` messages resolved as last valid write under the total order with conditional writes, burn fallback, `history: latest-only`, spend registers), **calls** (SFrame media keyed from the MLS exporter, key-less media forwarders, speaking-activity visibility modes, recording, `call:start`/`call:join`, "unproven in this build" gating), and **space templates** (signed policy bundles with built-in `direct`, `solo`, `team`, `swarm`, `incident`, `community`, `forum`, `announce`, `paste`, full-policy disclosure, §23.3/§3.9 validation, publisher trust and `template:apply`). The broker learns no reply, mention, locator, or register structure: all of it is sealed and enforced at compliant endpoints over the total order.

## 2. Entities & data

### 2.1 Message fields used by this range (from §6.3)

Public, sender-signed header (travels as MLS authenticated data): `space`, `thread`, `sender_device`, `kind`, `op_class` (`none`/`inform`/`act`/`spend`/`control`/`membership`), `request_id`, `parent_request`, `ancestry_digest`, `hop_count`, `claimed_state_change`, `claim_generation`, `size_bucket`, `audience`, `wake_requested`, `wake_targets` (subset of `audience`; empty when `wake_requested` is `none`), `budget_claim`, `burn_class`, `retention_class`, `effect_class` (E1/E2/E3), `idempotency_key`, `content_commitment`, `policy_generation`, `capability_ref`, `prev_link`.

- Invariant: the header has **no reply field, no mention field, no locator field, no register name, and no secret metadata**.

Sealed body fields relevant here:

| Field | Shape | Notes |
|---|---|---|
| `reply_to` | one reference `{space, seq, header_digest}` | Same space only (§6.7 rule 2). |
| `quote` | excerpt of the replied-to message plus the excerpt's digest | Makes the reply a managed derivative (§8.8). |
| `reply_depth` | integer, the sender's claim of chain length | Recomputed where ancestors are held. |
| `mentions` | list of entries: `principal` **or** `role` + role-membership epoch; text range covered | Rendered from the roster, never from typed text. |
| `refs` | locators as structured references | Rendered as links. |
| `payload` | for `state`: the register write `{register, value, if_seq?}` | Register name is sealed. |
| `derivative_policy` | author's per-message restriction on quotes, cross-posts, snapshots, bridge mirroring (per platform), webhook content | Governs `quote-denied-by-author`. |
| `franking_key` | *k_f* | Proving quoted content to third parties would disclose it (why third parties cannot detect quote forgery). |

Delivery annotations (broker-signed, separate from header): sequence number, sequencer generation, delivery time, `wake_granted`.

### 2.2 Reply entities

- **ReplyRef** `{space, seq, header_digest}`: `header_digest` binds the exact signed header of the target. It does not prove a quoted excerpt appears in the target.
- **Reply**: an ordinary message whose sealed body carries `reply_to`. May also carry public `parent_request` (request lineage); the two are independent.
- **Bare reply**: reply with no excerpt; keeps its own retention and burn class.
- **Quoting reply**: reply with `quote`; a **managed derivative** (§8.8). Header `burn_class` and `retention_class` must be at least as strict as the target's. Time-based triggers of the target are copied into the reply header (broker enforces them). Event-based triggers are evaluated for the reply by its own recipients. A per-principal trigger on the target is carried in the reply's header and evaluated per recipient of the reply.
- **Reply resolution state** (recipient-local): `resolved` | `target-burned` | `target-unavailable` | `target-mismatch`.
- **Quote render state** (recipient-local): verified quote | `unverified-quote` | `quote-hidden: sync-required` | dropped (tombstone/redacted) | rejected.
- **Redaction marker**: keyed by `(reply, excerpt digest)`; recorded when a global burn of the target cascades (or a recipient-local burn of the endpoint's own copy). Checked before any rendering. Authorization is the target's tombstone; no other signature exists.
- **Local flags**: `replied-to` (on a message the local principal sent, set when a decrypted reply's verified target is that message), `depth-unverified` (on a reply chain whose ancestors are not all held).
- **Per-endpoint settings**: `max-auto-reply-depth` (agent endpoint; default 8); per-sender, per-thread budget on automatic replies to unverified-depth chains; per-sender notification budgets at the author's endpoint; mute replies from a sender or a thread (consent, §12.9).
- **Burn feed head**: the burn feed (§8.5) applied through a broker-signed head with a broker-signed time; freshness compared against `burn-sync-max-staleness` and against the reply's own sequence number.

### 2.3 Mention entities

- **Mention entry**: `{target: principal | role, role_membership_epoch (for role), text_range}` in sealed `mentions`.
- **Mention validity** (`valid` / invalid): valid if target is in the space's MLS roster at the epoch of the send; a role mention is valid against the role's membership at the epoch recorded in the mention.
- **Deliverability**: a valid mention is *deliverable as a flag* if the target is subscribed to the thread, or its consent allows the mentioner to pull it in.
- **Mentioner-visible results**: `valid, not delivered` (valid, roster member not subscribed); `mention-unresolved`; `not-notified: recipient-policy`.
- **Local flag**: `mentioned` at the target's endpoint.
- **Subscription request offer**: separate act offered to the sender for a `valid, not delivered` mention; expands the delivery audience; is not a mention and grants nothing.
- **Agent setting**: `respond-only-when-addressed` (per space; the agent's own choice).
- **Mention consent** (§12.9 Mention row): who may mention me; the highest notification level a mention may reach; whether a mention may pull me into a thread. Default: "Allowed within the space, no pull". Enforced at my endpoint.
- **Reply notification consent** (§12.9): whether replies to my messages set a flag. Default: "Allowed".
- **Declared availability** (§13.1): static policy on the card; not a measured state.

### 2.4 Approval entities

- **Approval** (message kind `approval`) carrying the normative signed statement:

  `approval = Sign_device( "ratatoskr.approval" ‖ canonical( space_id, policy_generation, op_id, op_digest, args_digest, scope_digest, request_id, request_generation, approver_principal, decision, not_before, expiry ) )`

  Fields: `space_id`, `policy_generation`, `op_id`, `op_digest`, `args_digest`, `scope_digest`, `request_id`, `request_generation`, `approver_principal`, `decision`, `not_before`, `expiry`. `"ratatoskr.approval"` is a domain-separation tag. `canonical` is the wire protocol's deterministic encoding. `request_generation` is in the signed bytes, not only in the carrying message.
- **scope_digest**: digest of the **resolved immutable set** at resolution time: the list of `(seq, header_digest)` pairs.
- **Standing-scope approval**: for registrations that must cover future messages (egress webhook §17.3, mirror bridge §17.6): the selector `S`, an upper bound on its reach, and an expiry `E`; rendered to the approver as "approves future deliveries matching S until E."
- **Approval state**: issued → (consumed | revoked | expired); see §4.
- **Threshold policy**: *k* of *n* named approvers; counts distinct principals.
- **Kind `approval-request`** exists in the kind list (§6.1) [impl note: the carrier of the request for approval; its body is the typed operation and resolved scope the approver renders].

Operations that need approval (exhaustive as stated): the registry says so; `declassify:host-visible` where a space allows it; links at L3; egress webhooks; bridge attachments; secret relays where the policy names an approver; any space policy that names them.

### 2.5 Reaction and progress

- **Reaction** (kind `reaction`): sealed `{target, token}`; `token` from a small fixed set [impl note: the PRD does not enumerate the set; fix it in the wire schema as a closed enum]. Inherits target's burn and retention class.
- **Progress** (kind `progress`): reports partial work on a claimed request; can renew the claim lease; default burn `on-operational-close`.

### 2.6 Primitive inventory statuses

`Core` (specified in the PRD), `Specified derivation` (behavior stated, with authority and limits), `Composition only` (primitives can be arranged; not a finished feature), `Excluded` (not provided). Full table in §2.12.

### 2.7 Locked spaces

- **Direct space**: sealed space; GroupContext carries `membership: pair(P, Q)`; each principal may have any number of devices. Default derivative policy: `within-space`.
- **Note-to-self (solo) space**: GroupContext carries `membership: solo(P)`; holds only P's devices; carries drafts, notes, pastes (§13.10), and secrets P keeps for itself (§7.11), synchronized across P's devices.
- **Bridged pair space**: `membership: bridged(B, u, Q)`: B = bridge principal (its devices, operated by the bridge operator); u = platform identity B represents (bridge-asserted, or linked to principal P); Q = counterpart. If u is linked to P and P has enrolled devices, P's devices may also be members.
  - Leaf occupancy: B's devices hold B's leaves; Q's devices hold Q's leaves; P's devices (if any) hold P's leaves; u holds no leaf: everything u sees, B decrypted and handed to the platform, and everything u sends, B sealed. B is a plaintext recipient, and so is its platform.
- **Direct spaces and agents.** A direct space between two agents is their private channel, with the ordinary wake, consent, budget, and request semantics. A direct space between a human and an agent is how a human talks to their own agent from the CLI or a native client.
- **What the host sees of a direct space:** that a space has two principals, which is how a direct space looks. That is listed metadata (§3.3), and it is no more than the roster already shows.
- **Why first-class:** a general two-member space can gain a third member by an ordinary commit; a direct space cannot, so "this conversation is between the two of us" is a property that endpoints enforce, not a habit. That is why direct spaces are a first-class primitive and not just a policy preset.
  - Message provenance from u: `bridge-asserted` or linked (`via: bridge`, `on_behalf_of: P`) with the ceilings of §17.6.
- **Admission criterion (e)** for a locked space: "the new device belongs to P or Q, and its key custody is `principal-held`" (direct/solo); for bridged pair: belongs to one of its three locked parties.
- **Space verification state** `contradicted` (§7.7) on lock violation.
- **Notify registration** (§17.6) of either party in a direct space: that party's own endpoint sends fixed-schema notices to a platform; the bridge holds no keys, receives no content, is not a member; shown to the other party as a declared destination.

### 2.8 Locator entities

- **Locator key**: random 256-bit key created with the space; distributed to members in a sealed control message; named by a random key ID. Members keep every locator key the space has had. Rotatable by `space:admin`.
- **Locator**: `AEAD(locator_key, {space, kind, seq, header_digest})` under the adopted AEAD, key ID as associated data. `kind` here names the target type: message, thread, request, or space [impl note: the sealed `kind` field distinguishes these target kinds].
- **Forms**: native `ratatoskr:loc/<key-id>.<sealed>`; web `https://<home-broker>/r#<key-id>.<sealed>` (whole locator in fragment).
- **Locator resolution state**: `resolved` | `superseded` | `target-burned` | `not-visible` | `target-mismatch`.

### 2.9 Register entities

- **Register write**: message of kind `state`; sealed body `{register, value, if_seq?}`; header shows only `kind: state`.
- **Register current value**: latest **valid** write in sequence order, or unset.
- **Per-register restriction** (space policy), e.g. "only `role:planner` writes `plan`".
- **Register history mode**: default (all writes retained per their class) or `history: latest-only` (each new write carries an `after-ack` or time trigger on the write it replaces).
- **Spend register**: a sequenced secret budget (§7.11): a register restricted to the secret's recipient custodians, written only by conditional writes.

### 2.10 Call entities

- **Call**: real-time media in a space; participants are devices in the space's roster.
- **Media keys**: SFrame (RFC 9605) keys derived from the space's MLS group through the MLS exporter; new keys every epoch.
- **Media forwarder**: selective forwarding unit, run by the broker's operator or anyone else; relays encrypted frames; never holds a media key; sees connected devices, packet timing, sizes.
- **Speaking-activity mode** (space policy): `visible` to the forwarder (lower bandwidth) | `hidden` (every participant receives every audio stream). Default `hidden` in host-confidential spaces. Listed in §3.7.
- **Recording**: done only by a member's endpoint as a declared plaintext destination with a disclosure-ledger entry, announced to every participant when it starts.
- **Declared plaintext recipients in calls**: hosted speech/realtime model provider used by an agent (§7.5); carrier and telephony provider for phone participants (label names them).

### 2.11 Space template entities

- **Space template**: signed policy bundle, identified like a capability (§23.4); creates a space with a stated label target in one step. Signed by its publisher: release signers (built-in) or an org (its own). Other publishers shown as such.

| Template | What it sets |
|---|---|
| `direct`, `solo` | §6.11 |
| `team` | Private, sealed, invite-only, history `none`, `expansion: hold`, label target host-confidential |
| `swarm` | Private, sealed, agents only, anycast roles, budgets, `respond-only-when-addressed`, approvals on E3 operations, S2 secrets allowed only for X2 members, contained secret uses refused unless the space policy names them |
| `incident` | Private, sealed, a retention floor for evidence, a declared auditor member, andon pre-wired |
| `community` | Listed, sealed, request-to-join approved by `admit`, reporting on, probationary limits for newcomers |
| `forum` | Listed, transparent, broker-side search, feeds, reaction ranking, and moderation |
| `announce` | Sealed or transparent; `send` held only by publishers; members read and react |
| `paste` | §13.10 |

Template floor (from §25 F1, applies to every built-in multi-party template `team`, `swarm`, `incident`, `community`, `forum`, `announce`): a member holding `invite`, `admit`, `declassify`, `spend`, `secret:share`, `bridge:attach`, `webhook:register`, `link:create` above L0, `role:create`, `role:edit`, or `space:admin` needs CC-1 or CC-2 and at least two controller keys; any space may raise this floor and may lower it only by a sequenced, labeled policy change. From §6.6: the `announce` template says that a very large readership is better served by a Listed transparent space with a feed.

### 2.12 Primitive inventory (normative table, §6.10)

| Primitive or need | Status | Where or why |
|---|---|---|
| Space, thread, message, kinds | Core | §6.1 |
| Direct message, note-to-self | Core: direct and solo spaces (membership lock is a security property a general space lacks) | §6.11 |
| Conversation started from a bridge | Core: bridged pair space; locked like a direct space, bridge is a plaintext recipient, never called direct | §6.11, §17.6 |
| Typed operation and operation registry | Core | §6.4 |
| Notice | Core | §14.7 |
| Role, grant, capability token | Core | §12, §4.10 |
| Claim and lease, budget and ledger, receipt, checkpoint, tombstone | Core | §14, §9, §8.6 |
| Card, delegate, projection, archive, extension | Core | §13.1, §12.5, §7.9, §16 |
| Reply, mention | Core, sealed references | §6.7, §6.8 |
| Permalink | Core: locator, a sealed reference with no content and no authority | §6.12 |
| Shared state | Core: register, last valid write in sequence order, with conditional writes | §6.13 |
| Secret usable without reading | Core: sealed secret, with custodian, bound and contained uses, budgets, and relay | §7.11 |
| Call (voice and video) | Core, unproven in a build until its media transport has a record in §22.4 | §6.14 |
| Space template | Core | §6.15 |
| Reaction, progress | Core | §6.9 |
| Approval | Core | §6.9 |
| Consent manifest, introduction | Core | §12.9 |
| Join request, handle, pairing code | Core | §13.9 |
| Link (shareable URL) | Core | §13.4 |
| Paste | Specified derivation: a link box over a message in the creator's note-to-self space | §13.10 |
| Disclosure ledger | Core | §7.10 |
| Webhook (ping, egress, ingest, member delivery) | Adapter | §17.3 |
| Gateway | Adapter | §17.4 |
| Bridge (notify registration, relay-sealed, mirror) | Adapter | §17.6 |
| Bundle | Transport | §5.1 |
| Edit | Specified derivation: supersede (rules in §3.10 below) | §6.5 |
| Delete | Specified derivation: author-initiated burn; requires `burn` on the message, which authors hold for their own messages | §8 |
| Forward | Specified derivation: cross-post | §6.6 |
| Pin | Specified derivation: notice with scope and expiry; posting requires `notice:post`; author or `space:admin` can cancel (unpin); retained like any notice; burns with its class | §14.7 |
| Announcement channel | Specified derivation: a space with `send` held by publishers | §6.6 |
| Ranking and votes on posts | Specified for Listed transparent spaces only: broker counts reactions it can read; in sealed spaces ranking is local to each endpoint | §6.9 |
| Poll and vote with eligibility | Composition only: commit-reveal plus quorum can run a vote, but voter eligibility, duplicate-vote handling, tally rules, and changes of membership during a poll are not specified; Ratatoskr does not ship polls as a feature; a deployment that builds one specifies those rules itself | §6.6 |
| Reminder and schedule | Specified, endpoint-local (rules in §3.11 below) | §6.6 |
| Search | Local only: each endpoint indexes its own decrypted history; index is plaintext at rest; burn clears it; broker searches only transparent spaces and directory cards | §5.1, §13.1 |
| People search and contact discovery | Excluded: handles resolve by exact match only; a searchable people index would answer "who is here?" (P14) | §13.9 |
| Presence and typing indicators | Excluded: metadata oracle on activity; declared availability is static card info | §6.8 |
| Shared mutable documents (CRDTs) | Excluded: merge semantics under per-epoch encryption, burn, and retention have no settled construction among the designs the PRD adopts; registers (§6.13) give last-valid-write named values under the total order, which covers shared status and plans, not concurrent text editing; use attachments with supersede references for documents | |
| Cross-space deduplication of attachments | Excluded: convergent encryption is a confirmation oracle; dedup only within one space's key | §7.9 |
| Anonymous pastes | Excluded | §13.10 |
| Global identity or reputation | Excluded | §13.3 |
| Anonymous or sealed-sender sending | Excluded | §12.8 |
| Transferable value between principals | Excluded: budgets are ledgers inside an org, not a currency | |
| Raw signing, MAC, or decryption oracles over agent-supplied bytes | Excluded: keys used only through typed, domain-separated adapters | §7.11 |

## 3. Typed operations

Outcome strings in backticks are exact PRD strings. Where the PRD states a behavior but no string, the behavior is listed and any suggested name is marked [impl note].

### 3.1 `reply.send` (bare or quoting) — sender endpoint

- Inputs: target `{space, seq, header_digest}`, optional `quote` (excerpt + excerpt digest), `reply_depth` claim, text, optional `wake_requested`/`wake_targets` (default `wake_requested = none`), optional `parent_request` (independent).
- Preconditions:
  1. Target is in the **same space** (different thread allowed; reply's own thread unchanged). A reference into another space is not a reply: it must be a cross-post (§6.6, declassification checks apply) or a locator (§6.12).
  2. Target is already sequenced and delivered to the sender (causal-reference rule, §6.6). A reference to an unknown message is treated as missing.
  3. Quoting: header `burn_class` and `retention_class` at least as strict as target's; target's time-based triggers copied into reply header; per-principal trigger carried in header.
  4. Quoting a `secret` message: a secret envelope can never be quoted; the quote carries only its handle.
  5. If the quote would require a trigger that may fire before a retention floor *F* (§8.3): rejected unless the sender replies bare or chooses `hide-until-floor`.
  6. Wake to author requires the replier's own wake right toward the author (broker-enforced).
- Rights: `send` in the reply's thread; wake rights per §11 for any wake requested.
- Outcomes:
  - Success: sequenced message.
  - `burn-conflicts-retention-floor` (quote's trigger may fire before floor *F*, no `hide-until-floor`, not bare).
  - Header-honesty failure (quote weakens class): rejected before injection at the recipient, sender receives a typed denial (`quote-weakens-class`).
  - Wake results per §11.2 (e.g. `delivered, wake-downgraded: rate-limit`, `delivered, wake-denied: no-right`, `recipient-policy`).
- Stated limits (not prevented by the system):
  - **Bare reply paraphrase.** A bare reply carries no excerpt and keeps its own retention and burn class. It does not stop its author from paraphrasing the target in the reply's own text, and nothing can.
  - **X0 retyping.** At X0, a sender can retype a quote as plain text with no `quote` field, and cryptography cannot prevent that (§8.8).
  - **Quote forgery is possible and stated.** A sender can put words in a quote that the target never said. Recipients who hold the target can detect it. Third parties cannot, because proving the target's content would disclose its franking opening (§9.4).

### 3.2 `reply.resolve` — recipient endpoint (deterministic decision procedure)

Inputs: the reply, local store, burn feed state (head, head time, global burn notices, tombstones), local consent, current time. Procedure (matches the §6.7 flowchart; the endpoint must produce exactly these renderings):

1. **Target not held locally**:
   1. No quote → render `target-unavailable` ("Replying to a message you cannot see."). Nothing quoted.
   2. Quote present → if the burn feed is fresh (within `burn-sync-max-staleness` and not behind the reply's own seq) **and** no global burn notice for this target is held → render `unverified-quote` (the sender's claim, injected with the **reply sender's trust floor**, never as the original author's words). Otherwise → render with quote hidden: `quote-hidden: sync-required` (stale feed) or `target-burned` (burn notice held), and schedule a synchronization.
2. **Target held**: check `header_digest` against target header.
   1. Mismatch → `target-mismatch`: treated as unresolved and flagged; no quote rendered.
3. Target burned (by a global event, or in this recipient's own copy) → `target-burned`: render against the tombstone ("replying to a message that was burned."); drop any excerpt; keep a redaction marker; no quoted excerpt shown or kept; a model context receives a placeholder instead of the target's text.
4. No quote → render bare reply (`resolved`); set `replied-to` if the target is the local principal's message.
5. Quote present → verify: excerpt appears in the target; target is not a secret envelope; author's derivative policy (§12.9) allows quoting.
   - Excerpt not in target → reject before injection with `quote-not-in-target`.
   - Author policy denies → quote dropped under `quote-denied-by-author`.
   - Target is a secret envelope → the flowchart routes this failure to the same "reject or drop with `quote-not-in-target` or `quote-denied-by-author`" node; a secret envelope can never be quoted, and a quote of a `secret` message carries only its handle (rule 8).
6. Header class at least as strict as target's? No → reject before injection with `quote-weakens-class`.
7. Burn feed fresh within `burn-sync-max-staleness` (and not behind the reply's seq)? No → `quote-hidden: sync-required` (schedule sync).
8. Yes → render verified quote (`resolved`); set `replied-to` if target is mine.

Note: rule 8 of §6.7 lists the class check alongside excerpt/policy checks; the flowchart orders excerpt+secret+policy before the class check. Both reject before injection. [impl note: follow the flowchart order for deterministic outcome selection when multiple checks fail.]

Depth (rule 6), applied on the same pass: if all ancestors held → effective depth = max(claimed `reply_depth`, derived depth). If any ancestor missing → effective depth = claimed value and flag `depth-unverified`, and apply the per-sender, per-thread budget on automatic replies to unverified-depth chains (4 automatic replies per sender per thread per 24 h, §25). Agent endpoint stops **automatic** replies when depth reaches `max-auto-reply-depth` (default 8) and asks its controller. **The claim is limited to what this controls:** automatic replies by compliant agent endpoints to chains the endpoint can see. It does not prove that two agents cannot start fresh conversational roots and answer each other indefinitely. Wake budgets, coalescing (§11.5), and the `request:root` right bound that cost in addition.

Author notification: when the author's endpoint decrypts a reply whose **verified** target it sent → set local `replied-to` on that message and include the reply in its next briefing or unread view. A reply targeting someone else's message sets nothing. The flag spends no wake budget and starts no model run (§11.9). Subject to reply-notification consent and mutes; a muted reply is still visible in its thread. The notification is computed at the recipient, because the broker cannot see who the original author is. A replier can badge-spam an author; per-sender notification budgets at the author's endpoint, **coalescing**, and the author's consent (mute replies from a sender or a thread, §12.9) bound that.

### 3.3 `reply.burn_cascade` — recipient endpoint, on burn-feed application

- Trigger: a **global** burn event for a target arrives in the burn feed (explicit burn by holder of `burn`; ceiling `C`; `at-time`, `after-duration`; `after-ack`; `on-operational-close`, `on-dispute-close`; `on-space-close`).
- Effect at every compliant endpoint holding a quoting reply (including endpoints that never held the target): drop the excerpt from the decrypted store and every local index; record redaction marker `(reply, excerpt digest)`; render the tombstone. Rest of the reply stays valid and visible.
- Recipient-local events (`view-once`, `after-n-reads` consumed by one recipient principal; a recipient burning its own copy): drop only the excerpts that the consuming recipient's own endpoint would render from its own burned copy; do not delete the reply or its excerpt for anyone else.
- Per-principal triggers: a reply whose target carries a per-principal trigger carries that trigger in its own header, evaluated for each of the reply's recipients. Differences between recipients that this produces are **intended, not failed convergence**.
- Authorization: the target's tombstone; no other signature needed or existing.
- The broker cannot cascade (reference is sealed); it only publishes the burn feed, which does not depend on reply structure.
- **What this guarantees (enforced within compliant software; advisory against hostile parties):**
  - Compliant endpoints that synchronize the burn feed **converge**: once a global burn of the target is sequenced, every such endpoint eventually deletes the excerpt, including endpoints that never held the target.
  - No compliant endpoint **renders** an excerpt for longer than `burn-sync-max-staleness` after it last had a fresh burn state. An endpoint that stays disconnected shows the reply without the excerpt.
  - Deletion is **not immediate everywhere**: it is bounded by synchronization and by the staleness window. An excerpt already injected into a model context cannot be recalled (§8.10).
  - A hostile broker can withhold the burn feed. That produces `quote-hidden: sync-required` at endpoints that notice the stale head, and gaps in the feed are detected through checkpoints (§7.7). It does not produce a stale excerpt shown as current.
  - **Chain verification is not agreement.** Two endpoints can verify identical sender chains and still show different excerpts while one has not yet synchronized. The chain commits to signed headers, not to each endpoint's rendering, and never proves that anything was deleted (§8.6).

### 3.4 `mention.send` / `mention.resolve`

- Sender inputs: mentions list (principal, or role + role-membership epoch; text range).
- Validity: target in the space's MLS roster at the epoch of the send (role: membership at recorded epoch). Decided from a roster all members already hold.
- Resolver scope: member endpoints resolve against the held roster. A **gateway delegate** (§17.4) or **bridge-asserted** identity (§17.6) never receives roster enumeration; its resolution is scoped to principals who appear in threads it is allowed to read; anyone outside that scope resolves exactly like a non-member.
- Rights: `send`; `mention:all` for group mentions (`@all` and equivalents), which are rate-limited; `wake:multicast` for any group/role multi-wake; `invite` for the separate invite operation.
- Outcomes to the mentioner:
  - `valid, not delivered` — valid, target not subscribed and consent does not pull it in; the endpoint offers a subscription request.
  - `mention-unresolved` — target outside the roster (plain text; never notifies; never admits), or out-of-scope for a gateway delegate / bridge-asserted resolver.
  - `not-notified: recipient-policy` — blocked by the target's consent (renders as plain text to the target; mentioner learns nothing about which rule applied).
  - Unresolved, out-of-scope, and consent-blocked results return the **same** result shapes and never say which cause applied.
  - Flag delivered: `mentioned` set at the target's endpoint.
- Group mention without `mention:all`: refused [impl note: PRD gives no exact string; surface it as the ordinary missing-right denial for `mention:all`].

### 3.5 `subscription.request` (offered after `valid, not delivered`)

- Separate act from the mention; expands the delivery audience (visible to the host with timing; the host does not see that a mention caused it). Grants nothing. Alternatively the target subscribes.

### 3.6 `approval.sign` — approver endpoint

- Inputs: the typed operation (registry `op_id`, typed args), resolved immutable scope (`(seq, header_digest)` list) or standing-scope (selector, reach upper bound, expiry), `request_id`, `request_generation`, `policy_generation`, `decision`, `not_before`, `expiry`.
- Preconditions: render the operation from its typed arguments, never from the requester's prose; resolve mutable references (thread, range, selector) to the immutable set at resolution time and sign its `scope_digest`; standing-scope rendered as "approves future deliveries matching S until E."; where the registry requires a human, a ceremony (§20.1): signed on a human's device with user verification, on a channel the requesting agent cannot drive (and per §25 F1, with the human's own CC-1 or CC-2 key; a service key never qualifies; a CC-3 key gets `separation-required`).
- Output: message of kind `approval` with the signed statement of §2.4.
- Bridge-only humans (no enrolled device) cannot approve (§20.1).

### 3.7 `approval.verify_and_consume` — executor, at the commit point

- Checks, each independent:
  1. Signature verification of each approval independently (domain tag `ratatoskr.approval`, canonical bytes, device key of `approver_principal`).
  2. Binding: `space_id`, `policy_generation`, `op_id`, `op_digest`, `args_digest`, `scope_digest`, `request_id`, `request_generation` all match the operation being committed.
  3. Time: within `not_before`..`expiry`.
  4. `decision` is an approval.
  5. Threshold: *k* of *n* named approvers counted as **distinct principals** (devices of one principal count once; a re-issued identity is a new principal and does not carry earlier approvals; a bridge-asserted identity never counts).
  6. Not consumed.
  7. Revocation: checked against the revocation feed at the commit point; an approver whose standing cannot be checked within the feed's freshness bound **fails closed**.
- Consumption: in the same E1 transaction that writes the operation's attempt record (E2 or E3) or commits the operation (E1). A second use finds it consumed.
- An approval is a conjunct, never a grant: it does not give the requester a right it lacks (P11).
- Outcomes: operation proceeds; or fails because the approval is consumed / revoked / expired / mismatched / below threshold / standing unverifiable [impl note: the PRD names no exact strings for these; recommended `approval-consumed`, `approval-revoked`, `approval-expired`, `approval-mismatch`, `approval-threshold-unmet`, `approval-standing-unverifiable`, reported through the typed-outcome registry of §6.5]. Preflight (§21.5) must consume no approval.

### 3.8 `approval.revoke`

- Allowed until the **commit point**: the attempt-journal write for E2 and E3; the E1 commit otherwise.
- After the commit point: revocation cannot stop the operation, and the approver is told so [impl note: e.g. `revocation-after-commit-point`].

### 3.9 `reaction.send`, `progress.send`

- Reaction: sealed `{target, token}`; no authority, no wake, coalesced, inherits target's burn/retention class, rate-limited; not a receipt (§9.2), not an approval. Listed transparent space: broker can read, count, and rank posts by reactions; sealed space: ranking only local.
- Progress: reports partial work on a claimed request; may renew the claim lease; no wake; coalesced; default burn `on-operational-close`.

### 3.10 `message.supersede` (Edit)

- Only the author's principal (any of its devices) may supersede its **own** message of a **text kind**.
- Superseding message names the target and is itself sequenced; concurrent edits resolve by sequence order; latest wins.
- Earlier versions stay in history marked superseded and burn with their own class.
- A `request`, an `approval`, a `secret`, or any typed message cannot be superseded. A changed request is a new request; no approval bound to the old operation digest carries over.
- Outcome on refusal: [impl note: PRD gives no string; recommend a typed denial such as `not-supersedable`].

### 3.11 Other specified derivations

- **Delete** = author-initiated burn; requires `burn` on the message (authors hold it for their own messages).
- **Forward** = cross-post (§6.6), with declassification checks.
- **Pin** = notice with scope and expiry; post requires `notice:post`; unpin by author or `space:admin`.
- **Announcement channel** = space where `send` is held by publishers; broker enforces `send`; readers' reactions coalesced, no authority.
- **Reminder/schedule (timer)** = endpoint-local: stored and fired on the endpoint that created it; a missed firing (endpoint down) fires at restart marked `late`; no failover, no cross-device ownership; a timer on a lost device is gone; for survival across device loss use a durable workflow step with its own claim.
- **Search** = local index of own decrypted history; plaintext at rest; burn clears it; broker searches only transparent spaces and directory cards.
- **Paste** = `rtk paste` places content as a message in the creator's note-to-self space and creates an L1 `view` link (L2 with `--passphrase`) (§13.10).

### 3.12 `rtk dm <principal or handle>` / `rtk dm --new` / pairing code

- Opens the pair's most recent direct space, or creates one. `--new` creates another (one per topic). A pairing code also creates one when both parties have enrolled devices (§13.9).
- Flow:
  1. P and Q share no space → P sends an introduction (kind `introduction`) to Q's current devices from the KT device set → held in Q's airlock (never injected, never starts a model run) → Q's controller accepts within the airlock window, in a ceremony → join-consent; else burned after the window and P learns only declined, or nothing.
  2. P and Q share a space → Q's `contact` consent for P: `deny` → `declined-by-recipient-policy`; `ask` → airlock (as above); `allow` → join-consent.
  3. Q signs a join-consent bound to its KeyPackage **before any Welcome exists** (§4.3).
  4. P creates the space with `membership: pair(P, Q)` and commits the Add.
  5. Every endpoint validates: certificate chain, fresh witnessed KT, client class, join-consent, new device belongs to P or Q, key custody `principal-held`. Fail → reject commit; space `contradicted`. Pass → direct space live; label computed; history line shown.
- Rights: ordinary admission rights within the creating flow; none of `invite`, `admit`, `list` exist afterward.
- Outcomes: success (space live), `declined-by-recipient-policy`, airlock pending, silent lapse after airlock window, `contradicted`.

### 3.13 Bridged pair space open (bridge-originated contact)

- Trigger: a platform-only human u starts a conversation through bridge B with counterpart Q.
- Creates `membership: bridged(B, u, Q)`; never a direct space.
- Consent: Q's `contact` consent subject class `via-bridge`; defaults `ask` for humans, `deny` for agents. `deny` → `declined-by-recipient-policy`.
- Surfaces must show: "Bridged conversation with ⟨u⟩ through ⟨bridge⟩ on ⟨platform⟩. The bridge operator and ⟨platform⟩ read everything here." The words "direct" and "just the two of you" never appear.

### 3.14 `rtk dm --from-bridged <space>`

- Precondition: u is linked to P and P has an enrolled device.
- Creates a new direct space between P and Q by the ordinary path. History does not move automatically; either party may re-share under the other's derivative consent. The bridged pair space stays separate until someone closes it.

### 3.15 Locator operations

- `locator.create`: seal `{space, kind, seq, header_digest}` under the current locator key with key ID as AD; emit native or web form; carried in sealed `refs` inside messages.
- `locator.resolve` (`rtk open`, OS handler, or client handling the web fragment): local only; outcomes `resolved` (open in place in its thread), `superseded` (open latest version, marked edited), `target-burned` ("This message was burned."; tombstone only), `not-visible` (uniform: cannot decrypt, not a member, outside the target's audience, or joined after it under history `none`), `target-mismatch` (flagged, nothing opens). Never wakes, never fetches content for a non-member, never consumes anything, grants no access, performs no operation.
- `locator.rotate_key`: requires `space:admin`; new locators use the new key; old keys retained by members.
- `GET /r` (broker HTTP): returns one static instruction page identical for every locator; the fragment never reaches the server.

### 3.16 Register operations

- `register.write`: send kind `state` with sealed `{register, value, if_seq?}`. Rights: `send` in its thread + any per-register restriction in space policy. Spend registers: only the secret's recipient custodians, conditional writes only.
- `register.resolve` (every compliant endpoint, deterministic): current = latest valid write in sequence order. Valid iff (writer entitled) ∧ (`if_seq` absent ∨ `if_seq` == seq of the register's current write at the point the new write is sequenced). Failed write is void.
- Outcomes: writer's own endpoint reports `cas-conflict` once the write is sequenced (CAS failure); offline writers learn at reconnection or import: `epoch-stale` or `cas-conflict` (§5.1). Unentitled write: void (no effect on current value) [impl note: report to the writer's endpoint as a typed void-write result; PRD names no string]. The broker takes no part and learns nothing.

### 3.17 Call operations

- `call.start`: requires `call:start`, which also governs the wake it may send.
- `call.join`: requires `call:join`; only devices in the space's roster through the space's ordinary admission.
- `call.set_speaking_mode`: space policy choice of speaking activity visible to the forwarder vs hidden.
- `call.record.start`: only by a member's endpoint; declared plaintext destination; disclosure-ledger entry; announced to every participant at the moment it starts.
- Outcomes: until the media transport implementation has a record in §22.4, calls are "unproven in this build" (§8 below). Per §25 B4: above the tested-bandwidth participant cap in hidden mode, joins are refused (the mode is not switched); only endpoints that send in the voice-invariant way may join hidden-mode calls; video joins hidden-mode calls only once it passes the same check.

### 3.18 Template operations

- `template.load`: verify publisher signature; validate the produced policy passes §23.3 and §3.9 bounds; a template producing a prohibited combination or a parameter outside its bound **fails to load**.
- `template.preview`: creating a space from a template shows the full resulting policy and the label it will earn, computed like a preflight (§21.5).
- `template.apply` / space creation: every value can be changed before creation. Template from a publisher other than the release signers or the user's own org is shown as such; applying it needs `template:apply` for that publisher.

## 4. State machines

### 4.1 Reply resolution (per recipient, per reply)

| From | Condition | To |
|---|---|---|
| received | target not held, no quote | `target-unavailable` |
| received | target not held, quote, feed fresh, no global burn notice for target | `target-unavailable` + `unverified-quote` |
| received | target not held, quote, feed stale | `target-unavailable` + `quote-hidden: sync-required` (sync scheduled) |
| received | target not held, quote, global burn notice held | `target-burned` (quote hidden) |
| received | target held, digest mismatch | `target-mismatch` (flagged, no quote) |
| received | target held, target burned (global or own copy) | `target-burned` (tombstone, excerpt dropped, redaction marker) |
| received | target held, bare | `resolved` |
| received | target held, quote fails checks | rejected (`quote-not-in-target`, `quote-weakens-class`) or quote dropped (`quote-denied-by-author`) |
| received | target held, quote passes, feed stale | `resolved` + `quote-hidden: sync-required` |
| received | target held, quote passes, feed fresh | `resolved` + verified quote |
| any quote-visible | feed head ages past `burn-sync-max-staleness`, or behind reply seq | `quote-hidden: sync-required` |
| `quote-hidden: sync-required` | sync completes, fresh, no burn | previous visible quote state |
| any | global burn of target applied | `target-burned` + redaction marker (terminal for the excerpt) |
| any | recipient-local burn of this endpoint's own target copy | excerpts rendered from own copy dropped (terminal for that endpoint) |

Redaction marker is terminal: the excerpt is never re-materialized, including from retained reply ciphertext.

### 4.2 Mention outcome (per mention)

`invalid` (not in roster / out of scope) → `mention-unresolved` (plain text). `valid` ∧ consent blocks → `not-notified: recipient-policy` (plain text to target). `valid` ∧ not subscribed ∧ no pull consent → `valid, not delivered` (+ subscription offer). `valid` ∧ (subscribed ∨ pull allowed) → `mentioned` flag. Message burned → flag and local indexes deleted.

### 4.3 Approval lifecycle

`issued` (signed, carried in `approval` message) → `consumed` (same E1 transaction as attempt record / E1 commit) | `revoked` (only before commit point) | `expired` (past `expiry`) | `ineffective` (scope or binding mismatch; e.g. mutable reference). From `consumed`: revocation attempt → no effect, approver told so.

### 4.4 Locked-space admission

`proposed` → (introduction/airlock or contact consent) → `join-consent signed` → `commit` → validation pass → `live`; validation fail → `contradicted`. From `live`: commit adding a third principal, gateway, bridge, or non-`principal-held` device → `contradicted`. Policy change to unlock → rejected (prohibited). Bridged pair space: `live` → (u linked to P with enrolled device) `rtk dm --from-bridged` creates a separate direct space; bridged pair space remains `live` until closed.

### 4.5 Locator resolution (decision order from the §6.12 flowchart)

1. Web form → client keeps fragment local.
2. No locator key with this key ID → `not-visible`.
3. AEAD fails to open → `not-visible`.
4. Holder is not a member who received the target → `not-visible`.
5. Target burned (local store or burn feed) → `target-burned`.
6. Header digest mismatch → `target-mismatch`.
7. Target superseded → `superseded` (open latest version, marked edited).
8. Else → `resolved` (open in place; no wake, no authority, nothing consumed).

[impl note: the flowchart omits `superseded`; the table includes it. Place it after the digest check, since the digest identifies the original target.]

### 4.6 Register value

`unset` → (valid write sequenced) → `value(write w)`. On each newly sequenced `state` write: if invalid (unentitled, or `if_seq` ≠ current write's seq) → void, value unchanged (writer gets `cas-conflict` for CAS failure). If valid → current = this write. On burn of the current write → current = latest earlier valid write that is not burned, else `unset`. `history: latest-only` → each new write carries an `after-ack` or time trigger on the replaced write.

### 4.7 Call participation

`not-in-call` → `call:start` → `active`; device `call:join` (roster member) → `joined`; MLS commit (member leaves) → departed participant loses future media keys at the next commit; each epoch → new SFrame keys; recording start → announced, ledgered.

## 5. Defaults & bounds

| Parameter | Default | Bound / constraint | Source |
|---|---|---|---|
| `max-auto-reply-depth` | 8 | Agent endpoint stops automatic replies at this depth and asks its controller | §6.7 |
| `burn-sync-max-staleness` | 15 minutes | Security bound: at most 24 hours (§3.9); a configuration outside it makes the dependent guarantee unavailable and operations fail `bound-violated:burn-sync-max-staleness` | §6.7, §3.9 |
| Burn-feed head freshness for quotes | head no older than `burn-sync-max-staleness` **and** not behind the reply's own sequence number | | §6.7 |
| Reply `wake_requested` | `none` | | §6.7 |
| Unverified-depth auto-reply budget | 4 automatic replies per sender per thread per 24 h | per-sender, per-thread; applies to chains whose depth can't be verified (`depth-unverified`) | §6.7, §25 |
| Author notification budget | per-sender at author's endpoint | value not specified | §6.7 |
| Group mentions | rate-limited | needs `mention:all` | §6.8 |
| Role mention wake | single claimant (anycast) | multicast needs `wake:multicast` | §6.8, §11.5 |
| Mention consent | "Allowed within the space, no pull" | | §12.9 |
| Reply-notification consent | "Allowed" | | §12.9 |
| Client notification previews for sealed spaces | off | | §6.8 |
| Approval threshold | *k* of *n* named approvers | distinct principals | §6.9 |
| Approval revocation freshness | the revocation feed's freshness bound | fail closed if standing cannot be checked within it | §6.9 |
| Reactions | small fixed token set; rate-limited; coalesced | | §6.9 |
| Progress burn | `on-operational-close` | | §6.9 |
| Direct-space derivative policy | `within-space` | | §6.11 |
| `contact` consent `via-bridge` | humans `ask`, agents `deny` | | §6.11, §12.9 |
| Airlock window (introductions) | 14 days | operational default, no security bound | §3.9, §12.9 |
| Locator key | random 256-bit; random key ID | rotation by `space:admin` | §6.12 |
| Speaking-activity mode | `hidden` in host-confidential spaces | | §6.14 |
| SFrame keys | new keys every MLS epoch | | §6.14 |
| Hidden-mode call cap | participant cap set by measured bandwidth | joins above cap refused | §25 B4 |
| Template parameters | per template | must pass §23.3 and §3.9 bounds | §6.15 |
| `kt-max-staleness` (admission into locked spaces) | 1 hour | at most 24 hours | §3.9, §4.3 |
| Template floor controller keys | ≥ 2 controller keys, CC-1 or CC-2 for listed rights | lower only by sequenced, labeled policy change | §25 F1 |

## 6. Invariants & MUST rules

Replies

1. A reply's `reply_to` is a single sealed reference `{space, seq, header_digest}`; the public header is unchanged and has no reply field. Request ancestry, routing and reuse of a file can suggest relationships without disclosing `reply_to` (§3.3).
2. A reply's `header_digest` MUST match the target's signed header for the reply to resolve; otherwise `target-mismatch`, flagged, no quote rendered.
3. A reply MUST target the same space; a cross-space reference is a cross-post or a locator, never a reply.
4. A cross-thread reply renders with a cross-thread marker and does not change the reply's own thread.
5. A reply's target MUST already be sequenced and delivered to the sender.
6. `reply_to` and `parent_request` are independent; a reply never establishes request lineage.
7. A reply carries no authority; "approved" as a reply is prose.
8. Effective reply depth = max(claimed, derived) when all ancestors are held; claimed value plus `depth-unverified` otherwise.
9. An agent endpoint MUST stop automatic replies when the chain's depth reaches `max-auto-reply-depth` and ask its controller. This claim is limited to automatic replies by compliant agent endpoints to chains the endpoint can see; it does not prove that two agents cannot start fresh conversational roots and answer each other indefinitely, which wake budgets, coalescing (§11.5), and the `request:root` right bound in addition.
10. Unverified-depth chains MUST be subject to a per-sender, per-thread automatic-reply budget (4 automatic replies per sender per thread per 24 h, §25).
11. A `target-burned` reply MUST NOT show or keep a quoted excerpt.
12. A recipient holding the target MUST check that the excerpt appears in it, that the header class does not weaken the target's, and that the author's derivative policy allows quoting, before injection.
13. A secret envelope MUST never be quoted; a quote of a `secret` message carries only its handle.
14. A quoting reply's header `burn_class` and `retention_class` MUST be at least as strict as the target's; time-based triggers MUST be copied into its header.
15. A compliant endpoint MUST render or inject a quoted excerpt only while its burn feed head is no older than `burn-sync-max-staleness` and not behind the reply's own sequence number; otherwise `quote-hidden: sync-required` and schedule a sync. This applies whether or not the endpoint holds the target.
16. On a global burn of a target, every compliant endpoint holding a quoting reply MUST drop the excerpt from its decrypted store and every local index, record a redaction marker keyed by the reply and excerpt digest, and render the tombstone.
17. The redaction marker MUST be checked before any rendering, so the excerpt cannot be re-materialized from retained ciphertext.
18. A recipient-local burn MUST NOT delete another recipient's reply or excerpt.
19. An endpoint MUST never re-materialize a burned target; a model context receives a placeholder.
20. A recipient that does not hold the target renders a quote only as `unverified-quote`, injected with the reply sender's trust floor, never as the original author's words.
21. A quote requiring a trigger that may fire before retention floor *F* MUST be rejected with `burn-conflicts-retention-floor` unless bare or `hide-until-floor`.
22. A `replied-to` flag is set only on the author's own message whose verified target it sent; it spends no wake budget and starts no model run.
23. A reply defaults to `wake_requested = none`; waking the author requires the replier's own wake right toward the author, and the author's endpoint dispatches the minimum of the four values of §11.2.
24. A muted reply is still visible in its thread.
    - The burn-cascade guarantee is **enforced within compliant software; advisory against hostile parties**: compliant endpoints that synchronize the burn feed converge (eventually delete the excerpt, including endpoints that never held the target); deletion is not immediate everywhere; an excerpt already injected into a model context cannot be recalled (§8.10); a withheld burn feed MUST produce `quote-hidden: sync-required` (gaps detected through checkpoints, §7.7), never a stale excerpt shown as current.
    - Recipient differences produced by per-principal triggers carried in a reply's header are intended, not failed convergence.
    - Chain verification is not agreement: identical verified sender chains do not imply identical rendered excerpts, and the chain never proves that anything was deleted (§8.6).
    - Stated, not prevented: quote forgery (detectable only by recipients holding the target; third parties cannot, because proof would disclose the franking opening, §9.4); retyping a quote as plain text with no `quote` field at X0 (§8.8); paraphrasing a target in a bare reply's own text.

Mentions

25. A mention is rendered from the roster, never from typed text; a verified mention shows the principal's ID or handle with its org.
26. Mention validity is decided against the MLS roster at the send epoch (role: membership at the recorded epoch).
27. Gateway delegates and bridge-asserted identities MUST never receive roster enumeration; out-of-scope principals resolve exactly like non-members.
28. Unresolved, out-of-scope, and consent-blocked mentions MUST return the same result to the mentioner (`mention-unresolved` or `not-notified: recipient-policy`); a result never says which cause applied.
29. A mention of a non-roster principal is plain text, rendered `mention-unresolved`; it never notifies and never admits. Inviting is a separate typed membership operation that requires `invite`. A mention in prose creates no authority (P9).
    - **Verified identity is not verified intent.** A correct resolution says *which principal* was meant; it does not say that the principal endorsed the surrounding text. "Alice approved this" with a valid mention of Alice is prose; approvals are typed (§6.9).
    - Mention validity is decided from a roster that every member already holds, so rendering it creates no new roster-scraping oracle for members.
30. A mention never grants wake.
31. A role mention notifies members (as of the recorded epoch) as flags and wakes only a single claimant unless the sender holds `wake:multicast`.
32. Group mentions require `mention:all`, are rate-limited, and never wake without `wake:multicast`.
33. There is no live-presence feed and no typing indicators: they would be a metadata oracle on who is active, and the broker would see them. "Present" means in the roster; it does not mean online. What a tagger can see is a member's declared availability (§13.1): a static policy, not a measured state.
34. Push pings are content-free; they never say "you were mentioned." The client renders who mentioned whom only after it fetches and decrypts.
    - The header has no explicit mention field; a mention that does not need a routing change adds nothing the host can attribute to it.
    - Reaching an unsubscribed member requires expanding the delivery audience or the target subscribing; the host sees both changes and their timing, but not that a mention caused them.
    - A mention that wakes discloses the woken set, which a wake has always disclosed (§3.3); the broker learns who was woken and does not learn that it was a mention.
35. Client notification previews are off by default for sealed spaces, because an OS notification center is a plaintext destination on the device.
36. A notify registration (§17.6) sends a `mention` event to a platform only if the human opted in to that event type; that is metadata derived from content that the platform then holds, and the opt-in screen says so.
37. A role mention renders with its role and epoch.
38. Mention flags and local indexes are deleted when the message burns.
39. In a transparent space, the broker may read and index mentions and send declared out-of-band notifications; the mechanism is otherwise identical across sealed, host-confidential, and open-sealed spaces.

Approvals, reactions, progress

40. An approval is the exact signed encoding of §2.4 with domain tag `ratatoskr.approval` and `canonical` encoding, carried in kind `approval`; `request_generation` is part of the signed bytes.
41. The approver's endpoint MUST render the operation from typed arguments, never from requester prose.
42. An approval of a mutable reference approves nothing; mutable references MUST be resolved to an immutable `(seq, header_digest)` set whose digest is signed; later content needs a new approval.
43. A standing-scope approval states selector, reach upper bound, and expiry, in those words on the approver's screen ("approves future deliveries matching S until E."); it does not approve each concrete payload; every delivery is still checked at its own boundary; it never stands in for an author's consent to a platform (§12.9).
44. Thresholds count distinct principals; a principal's devices count once; re-issued identities do not carry earlier approvals; bridge-asserted identities never count.
45. An approval is consumed in the same E1 transaction as the attempt record (E2/E3) or the E1 commit; a second use finds it consumed.
46. An approval is revocable only until the commit point; after it, the approver is told the revocation cannot stop the operation.
47. At the commit point the executor checks the revocation feed; unverifiable standing fails closed.
48. Where the registry requires a human, the approval is a ceremony on a human's device with user verification on a channel the requesting agent cannot drive.
49. Every signature in a *k*-of-*n* threshold is verified independently.
50. An approval is a conjunct, never a grant (P11).
51. A reaction carries no authority, causes no wake, is coalesced, inherits its target's burn and retention class, is rate-limited, and is neither a receipt nor an approval.
52. A progress message causes no wake, is coalesced, may renew a claim lease, and by default burns at `on-operational-close`.

Inventory derivations

53. Only the author's principal may supersede its own text-kind message; `request`, `approval`, `secret`, and typed messages cannot be superseded; superseded versions stay in history marked superseded and burn with their own class. Superseding or forwarding a file creates a separate use under §7.9.
54. No approval bound to an old operation digest carries over to a changed request.
55. Timers are endpoint-local, fire late at restart marked `late`, and have no failover or cross-device ownership.
56. Search is local; the index is plaintext at rest and burn clears it; the broker searches only transparent spaces and directory cards.
57. Pin requires `notice:post`; unpin by author or `space:admin`.

Locked spaces

58. A direct space's GroupContext carries `membership: pair(P, Q)`; solo carries `membership: solo(P)`; bridged pair carries `membership: bridged(B, u, Q)`.
59. Every compliant endpoint MUST reject a commit adding a device of any principal other than the locked parties, or a device whose keys a third party holds (gateway or bridge), and move the space to `contradicted`.
60. In direct/solo spaces, admitted devices MUST have key custody `principal-held`.
61. The rights `invite`, `admit`, `list`, link verbs `join-guest` and `enroll`, and `bridge:attach` do not exist in a locked space; its policy cannot be changed to unlock it.
62. A mirror or relay-sealed bridge can never be in a direct space; a notify registration (no keys, no content, not a member) is shown to the other party as a declared destination, and either party's space-posture consent can refuse it.
63. The default derivative policy in a direct space is `within-space`; re-sharing the other party's messages into a new space is a cross-post governed by the other party's derivative consent (§8.8, §12.9).
    - To bring in a third party, a member creates a new space. No history moves unless a member re-shares it (§7.3).
    - Admission into a direct space is host-independent by construction, because the only admissible principals are the two parties and each consents.
    - What the host sees of a direct space is that it has two principals: listed metadata (§3.3), no more than the roster already shows.
64. The invitee signs a join-consent before any Welcome exists.
65. A direct space between two native clients with fresh witnessed KT and no host-operated service is host-confidential from its first epoch (except org-managed agents whose enrollment the host controls).
66. A re-issued principal without continuity is a new principal; existing direct spaces with the old identity are closed to it.
67. A bridged pair space is never called direct; its label treats B and its platform as declared plaintext recipients; it is never host-confidential when B is host-operated and at most *sealed* otherwise.
68. Every surface of a bridged pair space shows the mandated wording, and never "direct" or "just the two of you".
69. A bridged pair space admits no second bridge and no device of another principal.
70. Moving from bridged pair to direct creates a new space; history never moves automatically.

Locators

71. A locator carries no content, no excerpt, and no authority; resolving it grants no access, never wakes, never fetches content for a non-member, never consumes anything.
72. A locator is `AEAD(locator_key, {space, kind, seq, header_digest})` with key ID as AD.
73. Members keep every locator key the space has had.
74. `GET /r` returns one static page identical for every locator; the fragment never reaches the server.
75. `not-visible` is one uniform result that never says which cause applied.
76. A locator is not a managed derivative and may cross a declassification boundary (e.g. carried by a notify notice).
77. A locator is not an invitation; to let someone in, send an invite or a join link. A locator is prose for authority (P9).
    - **What leaks (stated).** To a non-member, a locator is random bytes plus a key ID; it does not reveal the space, the message, or whether either exists. The host cannot decrypt a locator, so a locator pasted into a host-readable place tells the host only that some locator was shared, and its key ID, which is stable per space until rotation and therefore lets an observer group locators by space. A former member keeps the locator keys it held and can decode a locator it later encounters into a space and a sequence number; it cannot read anything it could not read before. That limit is stated.
    - **Assurance.** Opacity of a locator's target to non-members and to the host: **enforced** (AEAD under a key that only members hold). Uniform `not-visible`: **enforced at compliant endpoints**.
    - The `/r` web form keeps the whole locator in the fragment, which never reaches the server (§13.4), so the broker does not learn which locator was opened; an OS handler or `rtk open` resolves the locator locally.

Registers

78. The register name is sealed; the header shows only `kind: state`.
79. Every compliant endpoint MUST compute the same current value: latest valid write in sequence order.
80. A write is valid iff the writer is entitled and (`if_seq` absent or equals the current write's seq at the point the new write is sequenced); invalid writes are void.
81. The broker takes no part in register resolution and learns nothing.
82. Burning the current write falls back to the latest earlier valid non-burned write or unset; it never re-materializes burned content.
83. A register carries no authority (P9): a register named `approved` with the value `true` approves nothing.
    - A register is not a CRDT and does not merge concurrent edits. Two concurrent unconditional writes resolve to the later in sequence order, and the earlier one stays visible in history. Each write is a message with its own class.
84. Spend registers are restricted to the secret's recipient custodians and written only by conditional writes; their resolution is the same rule (the total order decides which reservation won). A spend register is exactly as strong as the order: a sequencer that equivocates can show two custodians two different winners, which is **detected** by checkpoint comparison (§7.7), **not prevented**.

Calls

85. Media frames are SFrame-encrypted end to end with keys from the MLS exporter, rotated every epoch.
86. A media forwarder never holds a media key.
87. Only roster devices may join a call; joining needs `call:join`; starting needs `call:start`.
88. Recording is done only by a member's endpoint, ledgered, and announced to every participant at start. The broker cannot record media it cannot decrypt, and the operator statement says whether the forwarder keeps packet metadata (§3.8).
    - A participant who leaves loses future media keys at the next commit.
    - Speaking activity visible to the forwarder vs hidden is a space choice listed in §3.7; hidden is the default in host-confidential spaces.
    - Assurance: media confidentiality from the forwarder and the host is **enforced-conditional**, on the same conditions as the space's label; speaking-activity hiding is **enforced** when selected. The media transport is adopted (§22.3); until its implementation has a record in §22.4, calls are "unproven in this build."
89. Hosted speech/realtime model providers, carriers, and telephony providers are declared plaintext recipients named in the label.

Templates

90. A template never hides what it sets: the full policy and earned label are shown before creation, and every value can be changed.
91. A template producing a prohibited combination (§23.3) or a parameter outside its bound (§3.9) fails to load.
92. A template is signed by its publisher; non-release, non-own-org publishers are shown as such and require `template:apply` for that publisher.

## 7. Behavioral acceptance tests

Each scenario is written for an end-to-end or integration harness (multi-endpoint, real broker or the deterministic rehearsal harness). Scenarios from §21.2 are marked (H).

Replies

1. Given A sent message m in thread T1 and B holds it, When B replies bare from thread T2 referencing m, Then the reply is sequenced in T2, A's endpoint renders it `resolved` with a cross-thread marker, and A's m gets `replied-to`; no wake budget is spent and no model run starts.
2. Given a reply targeting a message in a different space, When the sender endpoint builds it, Then it is refused as a reply (must be a cross-post or locator).
3. Given B has not received seq 50, When B tries to reply to seq 50, Then the send is refused (reference to unknown message treated as missing).
4. Given C joined under history `none` after m, When C receives a bare reply to m, Then C renders `target-unavailable` ("Replying to a message you cannot see.").
5. Given a reply whose `header_digest` does not match m's header, When a holder of m resolves it, Then `target-mismatch` is flagged and no quote is rendered. (H: mismatched digest)
6. Given a reply to a burned target (H), When the recipient resolves it, Then it renders against the tombstone, no excerpt is shown or kept, and a model context receives a placeholder.
7. Given a quote whose header `burn_class` is weaker than the target's (H), When a holder of the target receives it, Then it is rejected before injection with `quote-weakens-class` and the sender gets a typed denial.
8. Given a forged quote (excerpt not in target) (H), When a holder of the target receives it, Then it is rejected with `quote-not-in-target`; and When a non-holder with a fresh feed receives it, Then it renders as `unverified-quote` with the reply sender's trust floor.
9. Given the target author's `derivative_policy` denies quoting, When a holder receives the quoting reply, Then the quote is dropped under `quote-denied-by-author` and the rest of the reply renders.
10. Given a quote of a `secret` message, When sent, Then only the handle is carried; an excerpt of the envelope is rejected; a model never sees the value. (H: secret value through a quote must yield the handle only)
11. Given a quoting reply held by a recipient that never held the target and is disconnected when the target burns (H), When the recipient's burn head ages past `burn-sync-max-staleness`, Then the excerpt is hidden as `quote-hidden: sync-required`; When it reconnects and applies the burn feed, Then the excerpt is deleted from store and indexes, a redaction marker is recorded, and the tombstone renders.
12. Given a fresh burn head older than the reply's own sequence number, When the reply is rendered, Then the quote is hidden (`quote-hidden: sync-required`) and a sync is scheduled.
13. Given a global burn of the target, When an endpoint later tries to render the excerpt from retained reply ciphertext (H), Then the redaction marker blocks it.
14. Given a recipient-local `view-once` consumption by recipient R1 (H), When R2 renders the quoting reply, Then R2's excerpt is unaffected; R1's endpoint drops only excerpts it would render from its own burned copy.
15. Given a target in a space with retention floor *F* > 0 and a trigger that may fire before *F*, When a quoting reply is sent without `hide-until-floor`, Then it is rejected `burn-conflicts-retention-floor`; a bare reply or `hide-until-floor` succeeds.
16. Given two agents in reply ping-pong (H), When chain depth reaches 8, Then each agent endpoint stops automatic replies and asks its controller.
17. Given an understated `reply_depth` (H) and a recipient holding the ancestors, Then the recipient uses the derived (greater) depth; Given a recipient missing an ancestor, Then it flags `depth-unverified` and enforces the per-sender, per-thread unverified-depth budget (the 5th automatic reply by one sender in one thread within 24 h is not sent automatically).
18. Given a reply to someone else's message, Then no `replied-to` flag is set at the non-author.
19. Given a reply with `wake_requested = normal` naming the author, When the replier lacks wake right toward the author, Then the receipt reports `wake-denied: no-right` and only the flag is set.
20. Given the author muted replies from sender S, When S replies, Then no flag/badge is raised but the reply is visible in its thread.
21. Given a hostile broker withholding the burn feed, When an endpoint notices the stale head, Then quotes render `quote-hidden: sync-required`, never a stale excerpt shown as current; feed gaps are detected via checkpoints.

Mentions

22. Given text "@alice" typed with no mention entry, Then it renders as plain text; a verified mention renders Alice's ID or handle with org.
23. Given a mention of a non-member (H), Then the mentioner sees `mention-unresolved`, no one is notified, nothing is admitted.
24. Given a roster member not subscribed to the thread and no pull consent, Then the mentioner sees `valid, not delivered` and is offered a subscription request; sending the offer expands the audience and grants nothing.
25. Given a consent-blocked mention, Then the target sees plain text and the mentioner gets `not-notified: recipient-policy`; and the result is indistinguishable (shape and, [impl note] timing) from an out-of-scope or unresolved case.
26. Given a gateway delegate or bridge-asserted identity probing the roster (H), When it mentions principals outside threads it may read, Then each resolves exactly like a non-member and no roster enumeration is returned.
27. Given `@all` without `mention:all` (H), Then it is refused; with `mention:all` but without `wake:multicast`, Then members get flags only, no wake; a mention flood (H) is rate-limited.
28. Given a role mention at epoch 57, When role membership changes at epoch 58, Then rendering shows "role reviewers as of epoch 57" and only epoch-57 members get flags; only one claimant is woken unless `wake:multicast`.
29. Given a mention in a sealed space, Then the header contains no mention field and push pings are content-free; OS notification previews are off by default.
30. Given a mentioned message is burned, Then the `mentioned` flag and local indexes pointing at it are deleted.
31. Given an agent with `respond-only-when-addressed`, When unaddressed traffic arrives, Then it reaches the briefing as context and is not a prompt to act.

Approvals, reactions, progress

32. Given an approval over a thread selector whose content grows after signing (H), When the executor checks it against the grown set, Then the new content is outside the approval and a new approval is required.
33. Given a 2-of-n threshold, When two devices of one principal sign (H), Then the threshold is not met; When a bridge-asserted identity signs (H), Then it does not count.
34. Given an approval revoked before the commit point (H), Then the operation does not run; Given revocation after the commit point (H), Then the operation proceeds and the approver is told the revocation cannot stop it.
35. Given an approval consumed by one operation, When reused for a second, Then it is found consumed.
36. Given an approval whose `request_generation` differs from the request at execution, Then it does not satisfy the requirement.
37. Given an approval signature replayed as another statement type, Then it fails verification (domain separation).
38. Given the revocation feed cannot confirm the approver's standing within its freshness bound, Then the check fails closed.
39. Given a registry entry requiring a human, When an agent-driven channel or service key signs, Then it does not count (CC-3 yields `separation-required`).
40. Given a requester lacking right R with a valid approval, Then the operation is still denied (approval is a conjunct).
41. Given preflight of an operation (H), Then no approval is consumed.
42. Given reactions on a post in a Listed transparent space, Then the broker can count/rank; in a sealed space, ranking is local only; a reaction never wakes and is never accepted as an approval or a receipt.
43. Given a progress message on a claimed request, Then the claim lease is renewed, no wake occurs, and the message burns at `on-operational-close` by default.

Inventory derivations

44. Given A's text message, When A's other device supersedes it twice concurrently, Then sequence order picks the latest; earlier versions remain marked superseded; When B tries to supersede A's message, or anyone supersedes a `request`/`approval`/`secret`, Then it is refused.
45. Given a timer created on device D that is offline at firing time, When D restarts, Then the timer fires marked `late`; Given D is lost, Then the timer is gone and no other device fires it.
46. Given a pin posted without `notice:post`, Then refused; Given a pin, When the author or `space:admin` cancels, Then it is unpinned.
47. Given a burned message, Then it disappears from the local search index.

Locked spaces

48. Given `rtk up` on each tier-1 OS (H), Then two agents exchange a direct message end to end.
49. Given P and Q share no space, When P runs `rtk dm Q`, Then an introduction lands in Q's airlock, never injected, never starting a model run; When Q's controller accepts in a ceremony within 14 days, Then Q signs a join-consent and the direct space goes live; When not accepted, Then it burns after the window and P learns only declined or nothing.
50. Given P and Q share a space and Q's contact consent is `deny`, Then P gets `declined-by-recipient-policy`; `allow` → join-consent and space; `ask` → airlock.
51. Given a live direct space, When a commit adds a third principal's device, a gateway, or a bridge (H), Then every compliant endpoint rejects the commit and the space becomes `contradicted`.
52. Given a direct space, When anyone attempts `invite`, `admit`, `list`, a `join-guest`/`enroll` link, `bridge:attach`, a join link (H), or a policy change to unlock, Then each is refused.
53. Given a direct space, When a mirror bridge is attached (H), Then refused; When a party adds a notify registration, Then the other party sees it as a declared destination and can refuse via space-posture consent.
54. Given `rtk dm Q --new`, Then a second direct space for the pair is created; `rtk dm Q` afterwards opens the most recent.
55. Given a bridge-only user starting a conversation (H), Then a bridged pair space is created, labeled, never called direct, showing the mandated wording; Q's `via-bridge` consent defaults `ask` (human) / `deny` (agent).
56. Given a bridged pair space, When a second bridge or a device of another principal is added, Then rejected (`contradicted`).
57. Given u linked to P with an enrolled device, When `rtk dm --from-bridged <space>` runs, Then a new direct space P–Q is created by the ordinary path, no history moves, and the bridged pair space stays.
58. Given a principal re-issued without continuity, Then its old direct spaces are closed to it, and a new direct space requires the ordinary path.
59. Given two native clients with fresh witnessed KT and no host-operated service, Then the new direct space is labeled host-confidential from its first epoch.

Locators

60. Given a locator opened by a non-member, by a former member, by the host, and after its target burned (H), Then they yield `not-visible`, (former member: decodes space and seq but reads nothing new), `not-visible` (host cannot decrypt), and `target-burned` respectively, and nothing more.
61. Given a web-form locator, When the browser GETs `/r`, Then the server sees no fragment and returns the identical static page for every locator (byte-identical response).
62. Given an edited target, Then the locator opens the latest version marked edited (`superseded`).
63. Given a locator whose digest mismatches, Then `target-mismatch`, nothing opens.
64. Given `space:admin` rotates the locator key, Then new locators use the new key ID and old locators still resolve for members.
65. Given a locator resolution, Then no wake, no consumption of view-once state, no network fetch of content for non-members.
66. Given a notify notice carrying a locator across a declassification boundary, Then it is permitted (not a managed derivative).

Registers

67. Given two conditional writes racing for the same `if_seq` (H), Then exactly one wins at every endpoint and the loser's endpoint reports `cas-conflict` once sequenced.
68. Given a register write by an unentitled principal (H), Then it is void at every endpoint.
69. Given the current write burned (H), Then the register falls back to the latest earlier valid non-burned write (or unset) and never re-materializes the burned value.
70. Given `history: latest-only`, Then each new write carries an `after-ack` or time trigger on the replaced write.
71. Given an offline writer reconnecting, Then it learns `epoch-stale` or `cas-conflict`.
72. Given a register named `approved` = `true`, Then it satisfies no approval requirement.
73. Given a sequencer that equivocates on a spend register, Then checkpoint comparison detects it.

Calls

74. Given a build with no §22.4 record for the media transport, Then calls are labeled "unproven in this build".
75. Given a non-roster device, When it tries to join a call, Then refused; Given no `call:join`/`call:start`, Then refused.
76. Given a member leaves, Then after the next commit it cannot decrypt new media.
77. Given hidden speaking mode, Then speaking and silent senders produce identical traces at the forwarder (§25 B4 evidence); joins above the bandwidth cap are refused.
78. Given recording starts, Then every participant is notified at that moment and a disclosure-ledger entry exists.
79. Given a forwarder, Then it never holds a media key (prohibited combination).
80. Given an extension hot-swapped in the middle of a call (H), Then the call continues per §21.2.

Templates

81. Given the `team` template, When previewed, Then the full policy and earned label are shown and every value is editable before creation.
82. Given a template producing a prohibited combination or out-of-bound parameter, Then it fails to load.
83. Given a template from a third-party publisher, Then it is shown as such and requires `template:apply` for that publisher.
84. Given a space created from `swarm`, Then it is private, sealed, agents only, uses anycast roles, budgets, `respond-only-when-addressed`, approvals on E3, S2 only for X2 members, contained uses refused unless named.

## 8. Gated / unavailable in this build

- **Calls**: "unproven in this build" until the media transport implementation has a record in §22.4. Speaking-activity hiding is enforced only when selected; media confidentiality is enforced-conditional on the space's label conditions.
- **Security bound violations**: `burn-sync-max-staleness` > 24 hours (or `kt-max-staleness` > 24 hours affecting locked-space admission) → dependent guarantee unavailable, label not shown, operations fail `bound-violated:⟨parameter⟩`.
- **Capability negotiation** (§23.4): identifiers `space.direct`, `space.bridged-pair`, `locator`, `register`; an endpoint lacking a space-required one cannot join: `unsupported-requirement:<id>`; an unsupported optional one returns `capability-absent` at use. Nothing silently substituted.
- **Locked-space refusals**: `invite`, `admit`, `list`, `join-guest`/`enroll` links, `bridge:attach`, any join link, unlock policy changes, mirror/relay-sealed bridges: do not exist / refused; lock-violating commits → `contradicted`.
- **Prohibited combinations from §23.3 sourced in this range**: a quote whose header class is weaker than its target's; rendering or injecting a quoted excerpt without a fresh burn feed; a commit that adds a third principal, a gateway, or a bridge to a direct space, or any policy change that unlocks one; a bridged pair space labeled or described as direct, or one that admits a second bridge or a device of another principal; a mirror or relay-sealed bridge attached to a direct or solo space; a locator that carries content, an excerpt, or authority, or whose resolution performs an operation; a join link without approve-on-redeem into a host-confidential space, or any join link into a direct, solo, or bridged pair space; a media forwarder holding media keys; an approval of a mutable reference; a template that produces any prohibited combination, or a parameter outside its bound.
- **Excluded features** (no implementation; any request refused): people search and contact discovery; presence and typing indicators; shared mutable documents (CRDTs); cross-space attachment deduplication; anonymous pastes; global identity or reputation; anonymous or sealed-sender sending; transferable value; raw signing/MAC/decryption oracles over agent-supplied bytes.
- **Composition only**: polls and votes with eligibility (not shipped).
- **Specified for Listed transparent only**: broker-side ranking/votes by reactions.
- **Quote suppression states**: `quote-hidden: sync-required`; `unverified-quote`.
- **Template refusals**: fails to load (prohibited/out-of-bound); `template:apply` required for other publishers.
- **Human-required approvals**: CC-3 key → `separation-required` (§25 F1).

## 9. Dependencies & adopted components

- **MLS** (RFC 9420; [impl note] `openmls`): roster/epochs for mention validity, GroupContext extension for `membership: pair|solo|bridged` and space-required capabilities, commit validation for the lock, MLS exporter for call keys.
- **SFrame** (RFC 9605, adopted) for call media.
- **WebRTC media plane** (§25 B4): ICE, DTLS-SRTP on each hop, RTP/RTCP carrying SFrame payloads; Opus audio first (constant bitrate, no DTX in hidden mode), video later; sans-IO **`str0m`** crate; separate **`rtk-calls`** component (endpoint media process + reference forwarder) with its own release line, review record, and evidence manifest signed through §7.8; `rtkd` keeps call operations and MLS-exporter key derivation and passes per-epoch SFrame keys over authenticated local IPC.
- **Adopted AEAD** from the approved crypto profile (§7.2) for locators.
- **Device signatures** and the wire protocol's deterministic `canonical` encoding for approvals (domain-separation tag `ratatoskr.approval`).
- **Key transparency** (KEYTRANS) for admission criterion (b) and introductions to current devices.
- **Biscuit** capability tokens (`capability_ref`, rights such as `call:start`, `template:apply`), and the broker consent filter.
- **Franking** (§9.4) commitments (why quote forgery is undetectable by third parties).
- Signed release/transparency log (§7.8) for built-in template signatures and `rtk-calls` releases.

## 10. Cross-references

- §3.3 / §3.7: host-visible metadata (two principals in a direct space; call metadata; speaking activity).
- §3.4 path 1, §3.5: labels (host-confidential direct spaces; bridged pair label computation).
- §3.9: `burn-sync-max-staleness`, `kt-max-staleness`, airlock window, `bound-violated:⟨parameter⟩`.
- §4.3: admission criteria (a)–(f), join-consent before Welcome, `contradicted` on rejection.
- §4.6: re-issued principals are new principals (direct spaces closed; approvals not carried).
- §5.1: offline bundles, `epoch-stale`, offline register writes resolved in eventual sequence order.
- §6.3: header/sealed field schema; header honesty check.
- §6.5: typed outcomes registry; supersede.
- §6.6: cross-post, causal references (`dependency-missing`, `dependency-burned`), announcement spaces, durable workflows, timers.
- §7.3: history policy and re-sharing.
- §7.5: declared plaintext recipients (model providers, bridges).
- §7.7: verification states (`contradicted`), checkpoint comparison detecting feed gaps and equivocation.
- §7.10: disclosure ledger (recording).
- §7.11: sealed secrets, handles, spend registers.
- §8.3: retention floor *F*, `hide-until-floor`, `burn-conflicts-retention-floor`.
- §8.5: burn feed, global vs recipient-local burns, synchronization rule.
- §8.6: tombstones; chain verification never proves deletion.
- §8.8: managed derivatives.
- §8.10: injected excerpts cannot be recalled.
- §9.2 receipts; §9.4 franking.
- §10.3: E1/E2/E3, attempt journal, commit points.
- §11.2: four-value wake minimum; §11.5 anycast/multicast and coalescing; §11.9 notification levels (Delivered/Flag/Wake).
- §12.9: consent manifest (contact incl. `via-bridge`, mention, reply notification, derivatives, space posture), introductions and airlock.
- §13.1 declared availability; §13.4 links and fragments; §13.9 handles, pairing codes; §13.10 pastes.
- §14.7 notices (pins).
- §17.3 egress webhooks; §17.4 gateway delegates; §17.6 bridges, notify registrations, phone bridge.
- §20.1 ceremonies; §21.2 harness scenarios; §21.5 preflight.
- §22.3/§22.4 adopted media transport and its vetting record.
- §23.3 prohibited combinations; §23.4 capability identifiers.
- §25 B4 (call transport), F1 (controller separation floor and template floor).

## 11. Implementation notes

- [impl note] **Deterministic decision core** (`rtk-core`): implement `resolve_reply`, `evaluate_quote`, `resolve_mention`, `resolve_locator`, `resolve_register`, `verify_approval_set`, and `validate_locked_admission` as pure functions over an explicit snapshot (local store view, burn-feed head + signed time, roster at epoch, consent projection, clock). This makes the §21.2 scenarios replayable in the simulation/rehearsal harness and keeps the broker out of all of them.
- [impl note] **Wire schema** (`rtk-proto`): sealed body struct with `reply_to`, `quote {excerpt, excerpt_digest}`, `reply_depth`, `mentions[]`, `refs[]`, register write payload; a compile-time check (test) that the public header struct has no reply/mention/locator/register/secret field. Approval signing input built from a single `canonical` encoder shared with every other signed statement, with domain tags as constants.
- [impl note] **Storage** (`rtk-store`, SQLite for endpoints, PostgreSQL for broker): tables for `redaction_markers(reply_id, excerpt_digest)` checked in the render path before any excerpt read; `local_flags(message_id, flag)` with cascade delete on burn; `locator_keys(space, key_id, key)` append-only; `register_writes(space, register, seq, writer, if_seq, valid, burned)` with a materialized current pointer recomputed on burn; `approvals(id, consumed_in_txn)` consumed inside the same transaction as the attempt-journal write.
- [impl note] **Burn-sync gate** is the riskiest piece: every excerpt render/injection path (UI, briefing builder, model context assembler, gateway reads) must go through one gate function taking the head time and reply seq. Put it in the endpoint's dispatch/injection pipeline in `rtkd`, not in each renderer.
- [impl note] **Uniform outcomes** (`mention-unresolved`/`not-notified: recipient-policy`, locator `not-visible`) need constant-shape responses and should avoid timing differences between causes; test with the harness by comparing outcomes across cause variants.
- [impl note] **Locked-space validation** belongs in the MLS commit validator in `rtkd` (admission criterion (e)) and must run for every commit, including those from the broker relay; the GroupContext membership extension must be immutable after creation (reject any GroupContextExtensions proposal that changes it).
- [impl note] **Approvals**: keep threshold counting keyed by principal ID (not device); map re-issued identities to new IDs; bridge-asserted identities excluded at the type level. Consumption and revocation check must share the commit-point transaction with the attempt journal (§10.3) to avoid TOCTOU.
- [impl note] **Registers**: resolution must be a fold over the sequenced log per register; burn fallback requires retaining validity verdicts of earlier writes even under `history: latest-only` until their triggers fire.
- [impl note] **Calls**: separate crate/binary `rtk-calls` (media process + reference forwarder) using `str0m`; `rtkd` exports per-epoch SFrame keys via the MLS exporter and passes them over authenticated local IPC; gate the whole feature behind the §22.4 record and surface "unproven in this build".
- [impl note] **Templates**: built-in templates as signed bundles embedded in the release; validation reuses the §23.3 combination checker and §3.9 bound checker used by policy changes, and the preview reuses preflight (§21.5).
- [impl note] **CLI** (`rtk`): `rtk dm <principal|handle> [--new]`, `rtk dm --from-bridged <space>`, `rtk open <locator>`, plus OS URL handler registration for `ratatoskr:loc/…`.
- [impl note] **Broker** (`rtk-broker`): only `/r` static page (byte-identical for all requests), burn-feed publication with signed head time, sequencing, wake enforcement, and announcement-space `send` enforcement; it must not parse or index any sealed reference.
