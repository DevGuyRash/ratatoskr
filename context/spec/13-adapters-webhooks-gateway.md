# 13 — Adapter tiers, other adapter surfaces, webhooks, gateways and URL-only agents

Source: `context/PRD.md` lines 3199–3428 (§17.1 Tiers, §17.2 Other adapter surfaces, §17.3 Webhooks, §17.4 Gateways and agents that can only use URLs). Cross-referenced definitions were resolved from §3.4, §3.7, §3.9, §4.7–§4.10, §6.5, §6.9, §6.11, §7.10, §7.11, §8.5, §9.2, §10.2–§10.6, §11.6, §12.5, §12.6, §12.9, §13.5, §17.5, §19, §20.1, §21.2, §23.2–§23.4 and the decisions C1, B2, E2, E3, E4 of §25. Text marked **[impl note]** is a suggestion by the extractor, not a PRD requirement. Text marked **[xref]** is normative content imported from another section to make this range implementable; the owning spec file is authoritative for it.

---

## 1. Scope

This range defines how Ratatoskr reaches every kind of agent harness and external system. §17.1 defines the three per-member adapter properties (wake tier A–G, enforcement class X0–X2, reach class R0–R3), the seven wake tiers with their wake guarantees, and the tier C (PTY wrapper) safety rules. §17.2 fixes the `rtk` CLI as the universal participation floor (its full command list, `--json`, typed-outcome exit codes, `ceremony-required`), and names MCP and A2A as adapters. §17.3 defines seven distinct notification mechanisms with no blanket delivery guarantee across them, and fully specifies four webhook mechanisms (member delivery, ping, egress, ingest): CloudEvents envelopes, Standard Webhooks signing (Ed25519 default, labeled `compat-hmac`), stable event identity, payload immutability, per-attempt timestamps, key rotation, the ingest adapter contract, the E3 `at-most-once` egress delivery state machine with E2 and `at-least-once` opt-ins, ingest placements I-1 and I-2 with forgeability disclosure and deduplication, registration rights, the origin challenge, declared external effect scope, the universal outbound network policy (SSRF defense) for every emitter, burn interaction, and what a hostile broker can do. §17.4 defines reach classes R0–R3 as contracts, the gateway as a member endpoint and declared plaintext recipient, gateway-delegate (GD) authorization and bearer rights ceiling, self-describing instruction pages, the scoped "plug-and-play" claim, and the five obligations (reference gateway, naive-agent conformance suite, documented formats, tested harness list, evidence) that make that claim true.

---

## 2. Entities & data

### 2.1 Member adapter profile

Every member reports three properties, published together (§12.6 adds custodian class to the published set):

| Field | Values | Meaning |
|---|---|---|
| `wake_tier` | `A`, `B`, `C`, `D`, `E`, `F`, `G` | How promptly the member can be reached (§17.1). |
| `enforcement_class` | `X0`, `X1`, `X2` (§12.6) | What Ratatoskr can actually stop the member from doing. |
| `reach_class` | `R0`, `R1`, `R2`, `R3` (§17.4) | Where its endpoint lives, therefore whose device holds the keys. |
| `custodian_class` [xref §12.6, §7.11] | `SC-1`, `SC-2`, `SC-3` | Published together with the two classes above. |

Invariants: wake tier and enforcement class are separate properties (axes); a tier never implies a class. Receipts report which tier delivered.

### 2.2 Wake tiers

| Tier | Mechanism | Fits | Wake guarantee | Typical enforcement class |
|---|---|---|---|---|
| **A: Native** | The Rust SDK, or another language's SDK over the wire protocol or the C ABI, inside an agent runtime Ratatoskr controls | Custom agents | Push within milliseconds. Preemption at the boundaries the runtime controls; cooperative inside tools (§14.6). | X1–X2 |
| **B: Hooks** | Lifecycle hooks (Claude Code, Codex) inject a briefing at turn boundaries and on stop/idle | Claude Code, Codex | At the next turn boundary. No interruption mid-tool-call. | X0–X1 (tool hooks can gate specific tools) |
| **C: Process wrapper** | A sidecar runs the harness CLI under a PTY | **Only harness configurations that have been tested and listed** (harness, version range, terminal mode) | At a *positively recognized* idle prompt. No correctness guarantee. | X0 |
| **D: Activation** | A sidecar launches a headless run (`claude -p`, `codex exec`, any CLI or API agent) with a briefing | Anything with a non-interactive mode | Cold start, launched only after validation | X1–X2 when confined by the sidecar, on platforms where §17.5 provides X2 |
| **E: Skill / tool only** | A skill or MCP tool teaches the agent to run `rtk inbox` / `send` / `ack` | Agents with skills but no hooks | **No wake and no unattended delivery progress.** Delivery advances only when the agent runs `rtk`. If the agent stops polling, nothing arrives, and there is no latency bound. | X0 |
| **F: File drop** | The sidecar verifies messages and writes them to a directory only it can write to (§11.6) | Agents that can only read files | No wake unless combined with tier C or D | X0 |
| **G: Human channels, webhooks, and bridges** | Push, bridges, notify registrations, and webhooks (§17.3, §17.6) | Humans, external systems, serverless runtimes | Best effort | n/a |

Tier-specific facts imported from cross-references:
- Tier A preemption [xref §14.6]: tier A runtimes preempt between model calls and between tool calls; inside a tool, interruption is cooperative unless the tool supports cancellation; no "true interrupts" claim for arbitrary tool execution.
- Tier D [xref §11.4, §11.7]: activation adapters launch a run only after validation; a forged ping costs a sidecar wake-up and a fetch, never a model run. Agents are dormant by default; a validated wake to a dormant agent goes to the tier D adapter, which launches a fresh run with a briefing covering unread messages, active notices, open requests, current values of followed registers, secret handles with use classes (never values), inherited constraints, and flags `mentioned` and `replied-to`.
- Tier F [xref §11.6]: the sidecar verifies signatures (the model does not); writes only into a directory only the sidecar's OS user can write to; a planted file is excluded only if those permissions hold (stated limit); secret envelopes are never written to a file drop — the file shows the handle.

### 2.3 Tier C wrapper configuration and tested listing

Tier C listing record [§17.1 + xref §25 E2]:
- `harness` (name), `version` (range in §17.1; E2 adds the exact version), `build_digest` of the installed artifact, and the tested envelope: `locale`, `authentication_mode`, `configuration_profile` supplied by the wrapper, `terminal_mode`.
- Terminal mode (E2): a PTY the wrapper owns, `TERM=xterm-256color`, fixed 120×40 geometry, bracketed paste on, no multiplexer.
- Idle-prompt signature: recognition matches the whole idle-screen region with declared variable fields, never a prompt substring (E2).
- Each listing takes effect only as a dated record that is threshold-signed and logged in the release channel under §7.8, including listings produced by automatic re-qualification (E2).
- Candidate order (E2): Claude Code and Codex CLI interactive TUIs, then Gemini CLI, GitHub Copilot CLI, OpenCode and Aider; Grokbot, Muse and Dots right after Codex if A1 finds they are PTY harnesses.

Wrapper runtime state (per wrapped harness) [impl note]: `{ listing_ref, verified_digest: bool, screen_state: Recognized-Idle | Partial-Input | Permission-Prompt | Confirmation-Prompt | Streaming | Unrecognized, queue: Vec<PendingMessage> }`.

### 2.4 The `rtk` CLI command set (universal floor)

The universal floor is the `rtk` CLI: any agent that can run a shell command can take part fully, without wakes and at enforcement class X0 (§17.2).

Exactly these commands (44): `up`, `install`, `send` (with `--reply-to`, `--quote`, `--mention`, `--ref`), `inbox`, `ack`, `claim`, `result`, `accept`, `approve`, `confirm`, `reconcile`, `explain`, `preflight`, `rehearse`, `space`, `template`, `dm`, `pair`, `join`, `role`, `grant`, `consent`, `controller`, `link`, `paste`, `locate`, `state`, `secret`, `webhook`, `bridge`, `notify`, `gateway`, `call`, `bundle`, `notice`, `andon`, `burn`, `checkpoint`, `enroll`, `device`, `key`, `recover`, `report`, `daemon`.

Per-command contract fields: accepts `--json`; the JSON output schema is identified by a capability identifier (§23.4, e.g. `cli.json.inbox`); every typed outcome maps to a documented exit code.

Note: §13.5's R3 row names `rtk open`, `join`, `enroll`, `post`, `revoke`. `open`, `post` and `revoke` are not in the §17.2 command list; they must be provided as subcommands (e.g. of `link`) or the list reconciled. **[impl note]** treat `rtk link open|post|revoke` as the canonical forms and alias top-level `open`/`post`/`revoke` only if the owner confirms.

### 2.5 Notification mechanism catalog (§17.3 table)

| Mechanism | Reaches | Carries | Authority | Delivery state machine | Label |
|---|---|---|---|---|---|
| Content-free push ping (APNs, FCM) | Phones and sleeping devices | "Something on broker X" | None | Best effort; a miss costs one poll | §5 |
| **Member delivery webhook** | A member endpoint that cannot hold a socket | The member's own MLS frames | As WSS | Transport retry, at-least-once, deduplicated by message ID | Enforced as WSS |
| **Ping webhook** | Any HTTPS sink | Metadata and a cursor, never content | None | E3 `duplicate-tolerant`, retried inside a horizon | Metadata disclosure to the sink |
| **Egress webhook** | Any HTTPS sink | Plaintext of selected messages, produced by a member's endpoint | None in Ratatoskr | E3 `at-most-once` by default; E2 or `at-least-once` only on explicit registration | Declared plaintext recipient (a bridge) |
| **Ingest webhook** | A space, from an external system | External payloads, in | None | Deduplicated acceptance (E1) | §17.3, ingest |
| Bridges (§17.6) | Humans and external tools | Fixed-schema notices, relay-sealed content, or mirrored content | None | Per bridge and mode | §17.6 |
| Polling (`rtk inbox`, gateway long-poll) | Tier E and F agents, R1 and above | Pull | As the member | Pull; no retry state | Per tier |

These are distinct; never conflated; no blanket delivery guarantee across them; each has its own state machine.

### 2.6 Webhook registration

Common fields [impl note: field names; the content is normative]:
- `registration_id` (appears in the challenge path `/.well-known/ratatoskr-sink/⟨registration id⟩`).
- `kind`: `member-delivery` | `ping` | `egress` | `ingest`.
- `registrant` (principal, and the capability it descends from — revocation of the registrant removes it, §4.7).
- `space` (and the opaque space handle used in pings and challenges).
- `sink_url` (HTTPS only; ≤ 2,048 characters per C1) and normalized `sink_origin`.
- `sink_generation` (input to egress event ID).
- `signing_mode`: `ed25519` (default) | `compat-hmac` (labeled "both sides can forge it").
- `signing_key_id` / public key the sink pins at registration.
- `challenge_state`: verified-at timestamp, lapse time (see §4 state machines).
- `effect_scope` (egress, and any registration reaching a sink that may act): `notify` | `page` | `deploy` | `billing` | `unknown` (default `unknown`).
- `effect_stance` (egress): `e3-at-most-once` (default) | `e2` (records `outcome_lookup_url` and the sink's idempotency window) | `at-least-once` (declared `duplicate-tolerant`; registration shows "duplicates possible").
- `retry_horizon` (ping default 24 h; C1 24 h), redrive window (C1: 7 d).
- `internal_destination_exception` (name of operator-listed internal origin, if matched; named on the registration and in the ledger).
- Egress only: `selector` (S), `expiry` (E), the standing-scope approval reference (§6.9), `age_recipient` (optional sink `age` recipient key).
- Ping only: optional registrant-added `kind` and `wake_granted` fields that the sink then holds as metadata.
- Ingest only: the ingest adapter declaration (§2.11) and the placement `I-1` | `I-2`.
- Member delivery only: the member's own device and URL.

Who stores the sink URL: for **ping**, the broker stores it (a hostile broker can see ping sink URLs). For **egress**, the endpoint sends, so the broker never learns the sink URL.

### 2.7 Ping event envelope (CloudEvents 1.0 structured JSON)

Fields, exactly:
- `type: ratatoskr.activity`
- `id` — the stable event ID
- `source` — the broker
- `time` — when the event was created (not the attempt timestamp)
- `data` — the subscription, an opaque space handle, and a cursor
- optional, registrant-added: `kind`, `wake_granted`

Everything else stays out. This list is exactly the metadata a ping discloses, together with its timing. For burn-classed messages: no cursor and no kind; pings coalesced. Size ≤ 4 KiB (C1).

### 2.8 Egress payload

CloudEvents with: the message rendered as plaintext, tagged `untrusted`, with provenance, a message reference, and a disclosure-ledger ID. Optional: encrypted to the sink's `age` recipient key (so intermediaries such as relays and CDNs see only ciphertext). Secret envelopes never appear; a `secret` message is rendered as its handle. For a message with a burn class other than `view-once`/`after-n-reads`: an advisory `burn-by` hint (no bound). Size ≤ 1 MiB per event; attachments only as handles; an oversize message is skipped and reported, never truncated (C1).

### 2.9 Event identity and the attempt record

- `webhook-id` (event ID) for egress: `H(registration ‖ message ref ‖ sink generation)`, derived once per logical event, identical across every retry and redrive.
- For ping: an event ID per ping (§10.6).
- `effect_id` per `(registration, message, sink generation)` for egress (§10.6).
- Payload digest: fixed when the attempt is first journaled; journal records the digest.
- `attempt_epoch`: increments only on `confirmed-not-done` deliberate re-attempt [xref §10.3].
- Attempt record [xref §10.3]: `attempt_id`, `effect_id`, `request_id`, `claim_generation`, `effect_class`, executor device, time, coarse status (`started`, `done`, `failed-definite`, `unknown`), `disclosure_ref`, `args_commitment` (HMAC, never a bare digest). Ledger intent carries the attempt ID; the attempt record carries the intent's ledger ID.

### 2.10 Delivery authentication headers (Standard Webhooks)

- `webhook-id`: stable event ID.
- `webhook-timestamp`: fresh per attempt.
- `webhook-signature`: fresh per attempt; Ed25519 by default (asymmetric; the sink pins the public key received at registration); `compat-hmac` = Standard Webhooks HMAC-SHA256 with shared secret.

### 2.11 Ingest adapter declaration (registration precondition)

An ingest adapter must declare, as a condition of being registered, and the declaration is shown at registration:
1. the signature scheme and secret holder;
2. the field that carries the provider's event ID;
3. the provider's retry horizon;
4. its own freshness rule.

[xref §25 E4] The generic verifier covers a sender only together with a **profile** that fixes those fields (signature scheme and secret holder, event-ID field, freshness rule, retry-and-redrive horizon). The profile comes from the sender's own signed profile (Ratatoskr deployments publish one with their egress) or from a reviewed per-provider record. A registrant's declaration alone never shortens dedup retention. The provider's signing secret is a sealed secret held by the ingest member's custodian (§7.11), used through a bound verification adapter.

### 2.12 External (ingested) message

- kind `external`, signed into the space by the ingest member.
- `provenance`: `member-verified` (I-1) | `host-asserted` (I-2).
- Who can forge it — the `external` message carries this alongside `provenance` (§17.3 "Who can forge each ingest mode"):
  - I-1, `member-verified`, with an asymmetric source signature: only the source's key holder.
  - I-1, with a shared HMAC secret: the source and the member (both hold the secret). Disclosed.
  - I-2, `host-asserted`: the host. An ingest member that trusts the host's "verified" statement seals whatever the host handed it, and the host can manufacture source-authenticated ingress; the member trusts only the host's assertion and has no original-source evidence.
- Trust floor: lowest; `host-asserted` lower than `member-verified`.
- Cannot carry typed operations. Can wake only within the ingest member's role.
- Dedup key: `H(source, provider event ID)` (E4: from signed bytes only; if the provider's event ID lies outside its signature, the key is the hash of the signed body).
- Effect identity `H(source, provider event ID)`; class E1 deduplicated acceptance (§10.6).

### 2.13 Challenge object

A signed challenge object that names: the registration, the registrant, the space handle, and the sink origin. The sink returns the token at `/.well-known/ratatoskr-sink/⟨registration id⟩` on the **origin**. Requested by the broker (ping) or the endpoint (egress).

### 2.14 Network policy configuration

- Operator internal-destination list (specific internal origins; written by the operator; never given to a registrant-supplied sink).
- Allowed ports (default only 443; operator may add).
- Connect/read time cap and response-size cap (defaults 10 seconds, 64 KiB in §17.3; C1 fixes webhook attempt clocks — see §5).
- Per-sink rate limits, concurrency caps, circuit breaker, per-registrant quotas, operator allow- and deny-lists of sink origins.
- Identified egress addresses and a stable user agent.

### 2.15 Reach classes

| Class | What the agent can do (the contract) | Where its endpoint is | Membership | What it gets |
|---|---|---|---|---|
| **R0** | `GET` over HTTPS to a URL of at most 2,048 characters, and read a text response of at least 64 KiB. No headers, no `POST`, no local code. | A gateway | None. R0 is not a member and not a delegate. | **Discovery and instructions only:** L0 handles, gateway and locator instruction pages, and feeds of Listed transparent spaces. It can learn what a link or gateway is, what it grants, and how to upgrade. **No sealed content, no posting, no claims, no wake.** |
| **R1** | R0, plus custom headers (`Authorization`), `POST` with a body of at least 64 KiB, and responses of at least 1 MiB | A gateway | Gateway delegate (GD) | L3 reads, `once`-mode redemption, replies, drop-box posts, claims, and results through the gateway's REST API. Secret uses through the gateway's custodian, never values; bound uses are opaque to the delegate under the conditions of §7.11, contained uses are not. X0 for its own tools. Bearer class. No wake. |
| **R2** | R1, plus running local code and standard tools (`age`, `openssl`, Python), with stdin and stdout | Itself, for boxes | Not a member | Open sealed boxes (L1, L2) and post ciphertext to drop boxes, using documented formats. It holds an `age` **object decryption key** for the box. It holds **no MLS membership keys**. |
| **R3** | Install `rtk` or an SDK | Itself | D3 member | Everything the tiers allow (§17.1). |

Classes are cumulative. "Take part" means: R0 *discover and be instructed*; R1 *read, reply, and post through a gateway, and take and return work*; R2 *also open sealed boxes and deposit to drop boxes without trusting a gateway*; R3 *be a member*. The product states the class of each member next to its name.

Upgrade path (§17.4 flowchart): R0 → R1 by adding any header-capable HTTP tool. R1 delegates are "bearer or signed"; R3 gets tiers A to F on its own device as a D3 member.

**The plug-and-play claim, exactly as scoped (§17.4).** *Any agent that can make an HTTPS request can be reached and told how to proceed. Any agent that can also send a header and a `POST` can take part through a gateway, with the guarantees of its reach class. Any agent or human that can run one install command gets a daemon that works locally with no further configuration (§17.5).* No reach class below R3 holds MLS membership keys. That is the whole claim. It does not say that every agent gets end-to-end encryption on its own device, and it does not say that an agent restricted to a bare `GET` can read anything sealed.

### 2.16 Gateway

- A member endpoint, operated by a human or an org, that holds MLS keys and exposes HTTPS: a REST API (described by OpenAPI), SSE and long-poll delivery, MCP over HTTP, and plain-text instruction pages.
- **The gateway is the endpoint. Encryption ends there.** It is a declared plaintext recipient and appears in the plaintext inventory with its delegates.
- Device certificates carry key custody `operated-by ⟨gateway operator⟩` → never admissible to a direct space (§6.11).
- Declaration: names its **operator and infrastructure**; lists its delegates (with class GD) and the services its delegates use, where known (§12.5). B2: the reference gateway refuses to start until its operator records an operator-and-infrastructure declaration, with no default.
- Host-operated if its operator or infrastructure is the host's, or if it declares none → disqualifies host-confidential, and the label names it (§3.4 path 4).
- Its own custodian (B2) for delegates' secret uses.
- Delegates: GD principals holding scoped capability tokens as **bearer-class** credentials, or signing requests (RFC 9421) where they can (§4.9).

### 2.17 Gateway delegate (GD) [xref §12.5]

A remote principal reaching a gateway over HTTPS with a scoped bearer or signed credential; runs outside the gateway's process; cannot reach the gateway's memory, keys, or other delegates' state. The gateway enforces its scope: each request validated against the delegate's effective authority intersected with the gateway's own. If a deployment lets delegates reach unrestricted gateway state, it is classified D2. Compromise of the gateway exposes every delegate under it. Possession of the bearer value is the delegate's whole identity, so theft of the credential is theft of the delegate. Bearer class is a labeled downgrade, because the proof of possession in §4.9 does not apply to a delegate that cannot sign.

### 2.18 Naive-agent conformance suite, tested list, evidence entries

- Suite: scripted R0, R1, R2 agents with no skills and no plugins, inside the standing harness (§21.2), each with mandatory success cases and realistic failure cases (listed in §7 below). They must complete the mandatory success cases of their class **and** pass the failure cases: passing a weak subset proves nothing, so the contract is the unit of evidence.
- Tested list per reach class (as with tier C, §25 E2). An agent harness that passes the class contract qualifies. Each entry qualifies on its class's mandatory success and failure cases; hosted-tool listings lapse 30 days after their last pass (E2). Arbitrary hosted tools may restrict domains, methods, URL length, redirects, binary downloads, or fragments, may cache responses, and may strip headers; a scripted HTTP client is not evidence about them, and the claim is about the contract, not about every agent that has some HTTPS ability.
- Evidence: each reach class is a capability with its own evidence-manifest entry: `reach.r0`, `reach.r1`, `reach.r2` (B2 places `reach.r1` and gateway instruction pages in the gateway's manifest; `reach.r0` and `reach.r2` in core manifests).

---

## 3. Typed operations

Exact typed outcome strings that appear in or are required by this range: `written-to-pty`, `injected-into-context` (never issued by tier C), `ceremony-required` (with a proposal ID), `unsupported-for-reach-class`, `outcome-unknown`, `confirmed-done`, `confirmed-not-done`, `abandoned`, `acknowledged`, `rejected`, `deferred`, `queued`, `authorized`, `journaled`, `started`, `received`, `possible`, `webhook-delivered`, `duplicate-tolerant`, `at-most-once`, `at-least-once`, `member-verified`, `host-asserted`, `external`, `webhook-declared`, `ratatoskr.activity`, `compat-hmac`, `untrusted`, `burn-by`. Imported outcomes used on these paths: `journal-unavailable`, `fenced`, `policy-denied`, `policy-input-stale`, `policy-stale: sync required`, `bound-violated:⟨parameter⟩`, `capability-absent`, `unsupported-requirement:<id>`, `burned-before-delivery`, `timed-out (state unknown)`, `outcome-unknown: evidence-gap`, `contradicted`, `not-admitted`, `not-visible`, `secret-use-denied`. Labels (exact strings): "duplicates possible"; "this sink keeps what it receives. A burn-by hint is advisory, with no bound."; "this sink may treat deliveries as authority"; "approves future deliveries matching S until E."; "Emitted to W at T. Not recallable."; "A sink's own retention cannot be controlled."; "verified by the host, not by a member"; "unproven in this build"; "retry horizon unknown" (E4).

### OP-1 Tier C inject (wrapper)
- Inputs: a validated message for the wrapped agent.
- Preconditions: listing exists for the harness and envelope; installed artifact digest verified (E2); screen positively recognized as the idle input prompt from a tested signature; no partially typed input.
- Effect: strip terminal control sequences and escape sequences; inject as a framed, quoted block, using bracketed paste where supported.
- Outcomes: receipt `written-to-pty` (never `injected-into-context`). Any other state → queue the message and fall back to tier D or E behavior. Digest/envelope mismatch → fall back to tier D/E (E2).
- Prohibited configuration: tier C with wake level `interrupt` is rejected at configuration time with a typed error (§23.3) **[impl note]** use `policy-denied` or a dedicated `prohibited-combination` code from the §23.3 owner spec.

### OP-2 Tier D activation
- Launches a headless run (`claude -p`, `codex exec`, any CLI/API agent) with a briefing, only after validation. Enforcement X1–X2 only when confined by the sidecar on a platform where §17.5 provides X2; otherwise lower and reported honestly.

### OP-3 Tier E / tier F delivery
- Tier E: delivery advances only when the agent runs `rtk inbox` / `send` / `ack`. No wake, no latency bound.
- Tier F: sidecar verifies and writes to its write-protected directory; secret envelopes rendered as handles.

### OP-4 `rtk <command>` (universal CLI contract)
- Every command: `--json` output with capability-identified schema; typed outcome → documented exit code.
- A command that would complete a human ceremony, invoked without a ceremony channel → `ceremony-required` with a proposal ID (§20.1).

### OP-5 MCP adapter tool call
- Exposes the same operations as tools. HTTP MCP uses OAuth 2.1 at the edge; the adapter translates OAuth tokens into narrower, short-lived Ratatoskr capability tokens (§4.8). Same typed outcomes as the underlying operation.

### OP-6 A2A / other agent protocol bridge
- Bridged through cards and request/result mapping. The bridge is a declared plaintext recipient.

### OP-7 Register member delivery webhook
- Who: any member, for its own device.
- Effect: broker POSTs the member's own frames (ciphertext and annotations) — the same frames WSS carries — authenticated as §4.9.

### OP-8 Register ping webhook
- Required right: `webhook:register:ping`, and the space policy must allow webhooks.
- Preconditions: sink passes the network policy; challenge passes before first delivery.
- Effects: emits a sealed `webhook-declared` control message that every member sees; the broker stores the sink URL.
- Capability-token lifetime for this right: ≤ 1 hour (§3.9 row for "register webhooks").
- Denials: missing right / policy disallows webhooks → `policy-denied` **[impl note]**; network policy refusal (typed per §23.3 prohibited combination) **[impl note]** `policy-denied` with reason `network-policy`.

### OP-9 Register egress webhook
- Required right: `webhook:register:egress`. Declassification event. Can require *k*-of-*n* approval (§6.9). The approval is a `standing-scope` approval naming the selector and expiry, the sink and its declared external effect scope, and stating the loss of control: "this sink keeps what it receives. A burn-by hint is advisory, with no bound." The approver screen states "approves future deliveries matching S until E."
- If declared effect scope is an `act` or `spend` class: the registrant must hold the matching right and the matching approval.
- `unknown` scope (default): treated as E3 at-most-once; approval screen says "this sink may treat deliveries as authority".
- `at-least-once` opt-in: registrant declares the effect `duplicate-tolerant`; needs the approval §6.9 requires for egress; registration shows "duplicates possible".
- E2 opt-in: sink honors the event ID as an idempotency key for a window longer than the retry horizon (C1: longer than horizon plus the 7 d redrive window) and offers an outcome lookup whose URL the registration records.
- Records the sink as a declared plaintext recipient in the egress declaration (the endpoint becomes a bridge).
- Approval rules [xref §6.9]: counts distinct principals; bridge-asserted identities never count; consumed in the same E1 transaction that writes the attempt record; revocable until the commit point; an approval is a conjunct, never a grant; never stands in for an author's consent.
- Capability-token lifetime ≤ 1 hour.

### OP-10 Register ingest webhook
- Required right: `webhook:register:ingest`.
- Preconditions: the adapter declaration (§2.11) is complete; placement chosen (I-1 or I-2); I-2 is refused in host-confidential spaces (prohibited combination, §23.3).
- I-1 requires a member-controlled domain with TLS passthrough; a host-controlled domain does not qualify.

### OP-11 Sink challenge (verify registration)
- Who sends: broker (ping) or endpoint (egress).
- Precondition: the full network policy applies to the challenge request before it is sent.
- Pass condition: the sink returns the token at `/.well-known/ratatoskr-sink/⟨registration id⟩` on the origin.
- Repeats: at every key rotation and at least every 30 days (§17.3); C1 sets re-verification every 7 d and at every signing-key rotation, starting 24 h before lapse.
- Lapse: deliveries pause while verification has lapsed (C1: only once verification has lapsed).
- What it proves is limited: *someone controlling that origin returned that token at that time.* It does not show that the operator wants to receive events, that the registrant is the operator, or that ownership continues; a generic echo endpoint, a changed owner, or a compromised origin passes it. The token must be on the **origin** so that control of one path on a shared host does not satisfy it.

### OP-12 Remove webhook registration
- An authority event (§19): committed journal-first in the independent authority journal before acknowledgment. Stops future deliveries; recalls nothing. Revoking the registrant removes all its registrations (§4.7).

### OP-13 Emit ping
- Emitted by the broker to the sink. E3 `duplicate-tolerant`; retried with exponential backoff and jitter inside a horizon (default 24 hours), then dead-lettered with a record the registrant can see.
- Burn-classed message: ping carries no cursor and no kind; coalesced.
- On 2xx: broker records `webhook-delivered` (broker-observed ledger entry).

### OP-14 Member delivery POST
- Retries until the member's cursor advances, until burn, or until the ceiling; deduplicated by message ID. Transport, not an external effect. The frames are the same ones WSS carries, so nothing new is exposed.

### OP-15 Egress delivery (per message × registration)
- Executor: the member's endpoint. Check order (flowchart):
  1. Registration live, challenge current, registrant holds `webhook:register:egress`, standing-scope approval in force? no → **Deny**.
  2. Message has `view-once` or `after-n-reads`? yes → **Forbidden**.
  3. Author derivative policy and space policy both allow webhook derivatives, against a fresh consent projection? no → **Skip the message and report that it was skipped**. Stale consent → **deferred** (text rule).
  4. Registrant's current effective authority holds, including any `act` or `spend` scope? no → **Deny**.
  5. Message burned → **Skip** (flowchart) / `rejected` (state diagram). Burn feed older than `burn-sync-max-staleness` → **Defer until synchronized** (`deferred`).
  6. Sink passes the network policy and the effect class is resolved (E3 at-most-once, E2, or duplicate-tolerant)? no → **Deny**.
  7. Write the attempt record and ledger intent to the independent journal (wait for durable ack; on failure `journal-unavailable` / `fenced`, nothing sent).
  8. Send, with secret envelopes rendered as handles; add advisory `burn-by` hint for other burn classes; follow the delivery state machine.
- Typed outcomes: `acknowledged`, `rejected`, `outcome-unknown`, `deferred`; ledger `possible` until resolved.
- Mapping of "Deny"/"Forbidden"/"Skip" to wire outcomes **[impl note]**: Deny → `policy-denied`; Forbidden → `policy-denied` with reason `burn-class-forbidden`; stale consent → `policy-stale: sync required`; stale policy input → `policy-input-stale`; skip → reported per message as `skipped` with reason.

### OP-16 Reconcile `outcome-unknown`
- Who: the registrant or a named reconciler.
- Inputs: one of `confirmed-done` (→ `acknowledged`), `confirmed-not-done` (→ allows one deliberate re-attempt under a new `attempt_epoch`, back to `queued`; ledger `not-occurred`), `abandoned` (→ terminal Abandoned).
- Ledger entry stays `possible` until then.

### OP-17 E2 outcome lookup
- For E2 registrations: ambiguous attempts look up the outcome at the recorded URL and retry with the same event ID until known. Lookup fetches are subject to the network policy.

### OP-18 Redrive dead-lettered egress
- Never automatic. Re-checks everything `authorized` checks. A burned message is never redriven. C1: manual redrive allowed for 7 d after dead-lettering. Same `webhook-id` as original.

### OP-19 Ingest receive
- I-1: the URL terminates at a member's endpoint on a domain the member controls, through a TLS-passthrough tunnel that the broker cannot read; **member verifies the source's signature itself** with a secret the host does not hold → `provenance: member-verified`. Disclosure: the host sees the SNI, IP addresses, and sizes. A host-controlled domain does not qualify, because the host could obtain a certificate for it.
- I-2: broker terminates TLS; **the host sees every inbound payload**; **host verifies the signature** and tells the ingest member it did → `provenance: host-asserted`; labeled downgrade, path 4; off in host-confidential spaces.
- Either: verifier enforces a replay window; hands the payload to an ingest member that signs it as kind `external`. Dedup by `H(source, provider event ID)`. Acknowledge within 3 s (durable accept first, then processing) (C1). Size ≤ 1 MiB, or up to 25 MiB where an adapter declares it (C1). Payload's source secret never in the URL.
- Refusals: bad signature; outside replay/freshness window; event whose signed creation time is older than dedup retention (E4: refused, not accepted again); duplicate → accepted-once (deduplicated acceptance, return prior acceptance) **[impl note]**; inbound payload carrying a typed operation → refused (prohibited combination §23.3).

### OP-20 Signing key rotation / compat-hmac secret rotation
- Ed25519: the sink pins the new public key before the old one retires; old key valid for verification until every event queued under it has reached a final state or the retry horizon has passed, whichever is later. Challenge repeats at rotation.
- `compat-hmac`: secret shown once; then held as a sealed secret and used only through the webhook-signing bound adapter (§7.11); rotates with an overlap window.

### OP-21 Destination validation (network policy check)
- Applies to every emitter and every path (list in §6, rule NP-1).
- Outcome: allow (pinned address) | deny. Denial is typed per §23.3 ("rejected at configuration time with a typed error" for sinks at private/loopback/link-local/metadata addresses unless operator-authorized).

### OP-22 Gateway REST operations for a delegate (R1)
- Read L3 object (`GET` with `Authorization`, `repeatable`); redeem `once` link by `POST`; post and reply; drop-box post; claim a request and return a result; use a secret by handle through the gateway's custodian (never values); SSE / long-poll delivery; MCP over HTTP.
- Authorization: delegate's effective authority ∩ gateway's; never converts delegate prose into an operation under its own authority (§10.6). Gateway write carries the delegate's token as `on_behalf_of` and attribution.
- Gateway read: a disclosure recorded in the ledger before the response is sent; not E2/E3; repeatable and idempotent. Burn-sync freshness required before serving a gateway read of a managed derivative (§8.5).
- Outcomes: operation-specific typed outcomes; an operation the reach class cannot perform → `unsupported-for-reach-class`; credential in a URL → rejected and never logged **[impl note]** typed as `policy-denied` reason `credential-in-url` (PRD gives no exact string).
- Idempotency: survive duplicate requests by idempotency key.

### OP-23 Instruction page (self-describing)
- Every L0 handle and every gateway root returns, for `Accept: text/markdown` or `text/plain`, a short instruction page: what this is, what it grants, how to read, reply, and post, and what it cannot do. Content is untrusted documentation from whoever serves it.

### OP-24 `rtk gateway` (install/run reference gateway)
- One binary, one command. B2: installs/updates `rtk-gateway` through the same verify-before-install path; refuses to start until the operator records an operator-and-infrastructure declaration, with no default.

---

## 4. State machines

### 4.1 Egress delivery (E3 `at-most-once` default)

States: `queued`, `deferred`, `authorized`, `journaled`, `started`, `acknowledged`, `rejected`, `outcome-unknown`, `abandoned` (terminal). Optional observation: `received` (known only if the sink says so).

| From | To | Trigger |
|---|---|---|
| (start) | `queued` | An eligible message waits for its sink. |
| `queued` | `authorized` | Right, approval, author consent, burn feed, and network policy all checked now (registration live and verified; registrant's current effective authority; standing approval and scope; author consent against fresh policy; burn state vs. feed within `burn-sync-max-staleness`; sink network policy). |
| `queued` | `deferred` | Burn feed or consent projection stale. |
| `deferred` | `queued` | Synchronized. |
| `authorized` | `journaled` | Attempt record and ledger intent durable in the independent journal (broker's durable ack). |
| `authorized` | `rejected` | Policy refusal, burned, or registration lapsed. |
| `journaled` | `started` | First request byte written to an established connection. |
| `journaled` | `queued` | Failure before any byte left (name resolution failure, connection refused, TLS handshake failure, policy rejection of the address; C1: connect+TLS miss of 5 s); retried inside the horizon. Text classifies this as a `rejected` pre-send failure that is retried automatically. |
| `started` | `acknowledged` | 2xx. |
| `started` | `rejected` | Definite 4xx refusal: 400, 401, 403, 404, 410, 413, 422 (any 4xx other than 408, 425, 429). Final; not retried. |
| `started` | `outcome-unknown` | Timeout, reset, 5xx, 408/425/429 after bytes were sent, crash, or ambiguous status. No automatic retry (default stance). |
| `outcome-unknown` | `acknowledged` | Reconciler confirms done (`confirmed-done`), or E2 lookup finds it. |
| `outcome-unknown` | `queued` | `confirmed-not-done` → new `attempt_epoch` (one deliberate re-attempt); or `duplicate-tolerant` opt-in (automatic retry inside horizon, duplicates counted). |
| `outcome-unknown` | `abandoned` | Reconciler abandons. |
| `acknowledged`/`rejected`/`abandoned` | (end) | Final. |
| any non-final | dead-letter | Retry horizon (24 h, C1) exhausted; redrive manual only, within 7 d. |
| any non-final | stop | Message burned → retries stop (§8.5); deliveries already made stand. |

Opt-in variants:
- **E2**: from `outcome-unknown` (or crash with no outcome), look up the outcome by event ID; retry with the same event ID until known.
- **`at-least-once`**: from `outcome-unknown`, retry automatically inside the horizon; duplicates counted and reported.

State meanings (§17.3, exact):
- `deferred`: waiting for a fresh burn feed, fresh consent, or sync. **Not a failure.**
- `started`: the first byte of the request was written to an established connection. From here the sink may have received it.
- `acknowledged`: a 2xx response. The sink accepted the request, and nothing follows about what it did with it.

Ledger entry state mapping [xref §7.10]: `authorized` → ledger `authorized` (not an exposure); `journaled`/`started`/`outcome-unknown` → `possible` (counts as exposure); `acknowledged` → `acknowledged`; `rejected` (definite or pre-send) → `rejected`; `confirmed-not-done` → `not-occurred`; endpoint claims without observation → `endpoint-claimed`.

Delivery stages as used for burn (§17.3 "Burn and webhooks" item 3): `queued`, `authorized`, `started`, `received` (known only if the sink says so), `acknowledged`. Burn check happens at `authorized`, immediately before `started`.

### 4.2 Ping webhook

`queued` → attempt → 2xx → delivered (`webhook-delivered` recorded) | failure/ambiguous → retry with exponential backoff and jitter (C1: full jitter, starting 5 s, doubling to 1 h cap) while within horizon (24 h) → after horizon: dead-lettered with a registrant-visible record. Retries stop on burn. Same `webhook-id` every retry; fresh timestamp and signature per attempt.

### 4.3 Member delivery webhook

`pending` → POST frames → retry (transport) until: member cursor advances (done) | burn | ceiling. Deduplicated by message ID at the member.

### 4.4 Ingest acceptance

`received` → verify signature (member for I-1; host for I-2) → check replay/freshness window → dedup check on `H(source, provider event ID)` → durable accept (E1, ≤ 3 s ack) → ingest member seals as `external` with provenance. Failures: signature invalid → refused; stale → refused; duplicate → deduplicated (no second message).

### 4.5 Registration lifecycle [impl note: state names; transitions normative]

`proposed` → (approval if required; ceremony if human-required) → `pending-challenge` → challenge passes → `verified` → (every key rotation, every ≤ 30 d / C1 7 d) re-challenge → `verified` | fails/lapses → `lapsed` (deliveries pause) → re-verified → `verified`. Any state → `removed` on removal (authority event) or registrant revocation (§4.7) or expiry (egress standing-scope expiry E).

### 4.6 Tier C wrapper

`launch` → verify digest/envelope (mismatch → fallback tier D/E) → loop: on message arrival, if screen = recognized idle prompt and no partial input → sanitize → inject framed block (bracketed paste) → receipt `written-to-pty`; else → queue and fall back to tier D or E behavior. Refuse on partial input, permission or confirmation prompts, streaming output, any unrecognized screen (E2).

---

## 5. Defaults & bounds

| Parameter | Default | Bound / rule | Source |
|---|---|---|---|
| Tier A push latency | within milliseconds | — | §17.1 |
| Tier E latency | none | no latency bound | §17.1 |
| Ping retry horizon | 24 hours | then dead-lettered with registrant-visible record | §17.3, C1 |
| Webhook retry backoff | full-jitter exponential, start 5 s, doubling, 1 h cap | within the 24 h horizon | C1 |
| Manual redrive window | 7 d after dead-lettering | never automatic | C1 |
| Outbound webhook attempt deadline | one absolute 20 s deadline from attempt start | connect + TLS ≤ 5 s (miss = pre-send failure, retried); request upload and response status share the remaining time | C1 |
| Network policy connect/read time | 10 seconds | cap required for every emitter | §17.3 (C1 governs webhook attempts) |
| Network policy response size | 64 KiB | cap required (C1: response-body read 64 KiB) | §17.3, C1 |
| Allowed ports | 443 only | operator may add others | §17.3 |
| Redirects | none | never followed | §17.3 |
| Signature freshness (sink) | 5 minutes | sinks reject timestamps more than five minutes off | §17.3, C1 |
| Sink event-ID retention obligation | — | at least the retry horizon plus the freshness window | §17.3 |
| E2 sink idempotency window | — | longer than the retry horizon (C1: longer than horizon + redrive window); shorter → E3 | §17.3, §10.2, C1 |
| Dedup retention for effects, webhooks, ingest | 30 days | ≥ longest declared retry and redrive horizon + max tolerated clock skew, and ≥ 7 days; never less than the §3.9 bound | §3.9, §17.3 |
| Ingest dedup | ≥ adapter's declared retry horizon | never less than §3.9 bound; no horizon fixed → full deployment retention + label "retry horizon unknown" | §17.3, E4 |
| Ingest ack | within 3 s | durable accept first, then processing | C1 |
| Ping size | 4 KiB | — | C1 |
| Egress event size | 1 MiB | attachments only as handles, never reusable storage references or file-use instructions; oversize skipped and reported, never truncated | C1 |
| Ingest size | 1 MiB | up to 25 MiB where an adapter declares it | C1 |
| Sink URL length | ≤ 2,048 characters | — | C1 |
| Challenge re-verification | every key rotation and at least every 30 days | C1: every 7 d and at every signing-key rotation, starting 24 h before lapse; deliveries pause only once lapsed | §17.3, C1 |
| `burn-sync-max-staleness` | 15 minutes | at most 24 hours | §3.9 |
| In-flight exposure window | — | at most the staleness bound plus transmission time | §17.3 |
| `consent-freshness` | 1 hour | at most 24 hours | §3.9, §12.9 |
| Capability token lifetime (register webhooks, start E2/E3, attach bridges, relay secrets, declassify…) | 1 hour | at most 1 hour | §3.9 |
| Revocation-feed freshness for a secret use (gateway custodian) | 5 minutes | at most 15 minutes | §3.9 |
| `ledger-detail-retention` | 90 days | sink identities/URLs removed after; marks stay | §7.10, C1 |
| Signing key validity for verification after rotation | — | until every event queued under it is final or the retry horizon passed, whichever later | §17.3 |
| R0 URL length | at most 2,048 characters | contract | §17.4 |
| R0 text response | at least 64 KiB readable | contract | §17.4 |
| R1 POST body | at least 64 KiB | contract | §17.4 |
| R1 responses | at least 1 MiB | contract | §17.4 |
| L3 credential | generated 128-bit token | never user-chosen | §13.5, §4.8 |
| L3 link serving lifetime | 1 h default / 24 h max | serving lifetime | C1 |
| Tier C terminal envelope | `TERM=xterm-256color`, 120×40, bracketed paste on, no multiplexer | must match listing | E2 |
| Hosted-tool (reach class) listings | lapse 30 days after last pass | — | E2 |
| Default effect scope | `unknown` | treated as E3 at-most-once | §17.3 |
| Default egress stance | E3 `at-most-once` | E2 / `at-least-once` opt-in only | §17.3 |
| Default signing | Ed25519 | `compat-hmac` opt-in, labeled | §17.3 |

---

## 6. Invariants & MUST rules

Tiers and adapters
1. Every member MUST report a wake tier, an enforcement class, and a reach class; wake tier and enforcement class are independent.
2. Receipts MUST report which tier delivered.
3. Tier C MUST be offered only for harness configurations that have been tested and listed (harness, version range, terminal mode); it is never a universal capability.
4. Tier C MUST inject only when it positively recognizes the harness's idle input prompt from a tested signature and sees no partially typed input; otherwise it queues the message and falls back to tier D or E behavior (fail closed).
5. Tier C MUST strip terminal control sequences and escape sequences, and inject content as a framed, quoted block, using bracketed paste where the harness supports it.
6. Incoming content that imitates a prompt MUST NOT trigger tier C injection.
7. Tier C's receipt MUST be `written-to-pty`, never `injected-into-context`.
8. Tier C with wake level `interrupt` MUST be rejected (prohibited combination, §23.3).
9. Tier C recognition MUST match the whole idle-screen region with declared variable fields, never a prompt substring; on digest or envelope mismatch the wrapper falls back to tier D/E (E2).
10. Tier D MUST launch a run only after validation.
11. Tier E MUST NOT claim any wake or unattended delivery progress.
12. Tier F MUST write only verified messages to a directory only the sidecar can write, and never write secret envelopes (handles only). Tier F gives no wake unless combined with tier C or D.
13. Every `rtk` command MUST accept `--json` with a capability-identified schema and map its typed outcome to a documented exit code.
14. A command that would complete a human ceremony, invoked without a ceremony channel, MUST return `ceremony-required` with a proposal ID.
15. The MCP adapter MUST expose the same operations as tools and use OAuth at the edge, translating OAuth tokens into narrower, short-lived Ratatoskr capability tokens.
16. An A2A (or other agent protocol) bridge MUST be a declared plaintext recipient.

Webhook mechanisms
17. The seven notification mechanisms MUST NOT be conflated; there is no blanket delivery guarantee across them.
18. A member delivery webhook MUST carry only the member's own frames (ciphertext and annotations), authenticated as §4.9, and is registrable only by the member for its own device. Nothing new is exposed; it is transport, not an external effect.
19. A ping MUST carry no content: only `type: ratatoskr.activity`, `id`, `source`, `time`, `data` (subscription, opaque space handle, cursor), and optional registrant-added `kind` and `wake_granted`.
20. A ping authorizes nothing; a pull after a ping MUST use the puller's own authorization (a gateway pull needs the delegate's capability).
21. A broker-emitted webhook MUST never carry sealed content (impossible by construction).
22. In a transparent space, any broker-emitted content webhook is a declared transparent-space feature governed by policy.
23. An egress webhook MUST be sent by a member's endpoint, which becomes a bridge: a declared plaintext recipient in the egress declaration, with a declassification event per message, and an E3 effect.
24. Egress payloads MUST be tagged `untrusted` with provenance, a message reference, and a disclosure-ledger ID; secret envelopes MUST never appear (a `secret` message is rendered as its handle).
25. Where the sink holds an `age` recipient key, the egress payload can be encrypted to it.
26. The broker MUST never learn an egress sink URL.

Event identity and signing
(Rules 27–29 and 33 apply to all mechanisms that retry.)
27. The `webhook-id` MUST be derived once per logical event (egress: `H(registration ‖ message ref ‖ sink generation)`) and be identical across every retry and redrive; a retry never allocates a new ID.
28. The payload bytes for an event ID MUST be fixed when the attempt is first journaled, with their digest in the journal; a retry with different bytes under the same ID MUST be refused and treated as a new logical event needing a fresh authorization check.
29. Each attempt MUST carry a fresh `webhook-timestamp` and a fresh signature; the event creation time is `time` in the payload and not the attempt timestamp.
30. Deliveries MUST use the Standard Webhooks headers `webhook-id`, `webhook-timestamp`, `webhook-signature`.
31. Default signing MUST be asymmetric Ed25519 with the sink pinning the public key received at registration.
32. `compat-hmac` MUST be labeled (both sides can forge it); its secret is shown once, then held as a sealed secret used only through the webhook-signing bound adapter (§7.11), and rotates with an overlap window.
33. A signing key MUST stay valid for verification until every event queued under it has reached a final state or the retry horizon has passed, whichever is later. The sink pins the new public key before the old one retires.
34. HTTPS with certificate validation is required for every sink; plain HTTP is never used.
35. The documented sink obligation: reject timestamps more than five minutes off; deduplicate by `webhook-id`; keep event IDs for at least the retry horizon plus the freshness window.

Ingest
36. An ingest adapter MUST declare signature scheme and secret holder, provider event-ID field, provider retry horizon, and its own freshness rule before registration; the declaration is shown at registration.
37. Provider signing conventions are used as declared; the universal egress signing rules do not override them.
38. The provider's signing secret MUST be a sealed secret held by the ingest member's custodian, used through a bound verification adapter.
39. Bridges' inbound paths MUST be ingest adapters under this contract.
40. I-1 MUST terminate at a member's endpoint on a domain the member controls via a TLS-passthrough tunnel the broker cannot read; a host-controlled domain does not qualify (the host could obtain a certificate for it); the member verifies the signature with a secret the host does not hold. The disclosure states that the host sees the SNI, IP addresses, and sizes.
41. I-2 (host-terminated) MUST be labeled as a downgrade (path 4) and MUST be off in host-confidential spaces; the disclosure states that the host sees every inbound payload.
42. The verifier MUST enforce a replay window; the ingest member signs the payload into the space as kind `external`.
43. External messages MUST carry the lowest trust floor, MUST NOT carry typed operations, and can wake only within the ingest member's role.
44. A payload's source secret MUST never be in the URL.
45. External messages MUST carry `provenance: member-verified` or `host-asserted`, and who can forge it (I-1 asymmetric: only the source's key holder; I-1 shared HMAC: the source and the member, disclosed; I-2: the host); host-asserted has a lower trust floor and the UI says "verified by the host, not by a member".
46. Ingest dedup MUST be by `H(source, provider event ID)` for at least the adapter's declared retry horizon and never for less than the §3.9 bound; dedup keys come only from signed bytes (else hash of signed body); with no fixed horizon, full retention and the label "retry horizon unknown"; events with signed creation time older than retention are refused (E4).

Egress delivery
47. At `authorized`, the endpoint MUST check, at that boundary: registration live and verified; the registrant's current effective authority; the standing approval and its scope; author consent against a fresh policy; burn state against a burn feed within `burn-sync-max-staleness`; the sink's network policy.
48. A stale burn feed or stale consent MUST defer the delivery and never send.
49. Nothing MUST be sent before the attempt record and ledger intent are durably acknowledged by the independent journal.
50. A pre-send failure (before the first request byte left) is retried automatically within the horizon.
51. A refusing 4xx (other than 408, 425, 429) is final and not retried.
52. Under the default stance, `outcome-unknown` MUST NOT be retried automatically; it is resolved by the registrant or a named reconciler as `confirmed-done`, `confirmed-not-done` (one deliberate re-attempt under a new `attempt_epoch`), or `abandoned`; the ledger entry is `possible` until then.
53. Redrive of dead-lettered egress MUST never be automatic, MUST re-check everything `authorized` checks, and MUST never redrive a burned message.
54. E2 opt-in requires the sink to honor the event ID as an idempotency key for a window longer than the retry horizon and to offer an outcome lookup whose URL is recorded.
55. `at-least-once` opt-in requires a `duplicate-tolerant` declaration and the §6.9 egress approval; duplicates are counted and reported; registration shows "duplicates possible".
56. An E3 operation with automatic retry after an ambiguous outcome, unless declared `duplicate-tolerant`, is prohibited.

Registration and authority
57. Ping registration requires `webhook:register:ping` and a space policy allowing webhooks, and MUST emit a sealed `webhook-declared` control message every member sees.
58. Egress registration requires `webhook:register:egress`, is a declassification event, and can require *k*-of-*n* `standing-scope` approval naming selector, expiry, sink and declared effect scope, and stating "this sink keeps what it receives. A burn-by hint is advisory, with no bound."
59. Ingest registration requires `webhook:register:ingest`.
60. A registration MUST descend from the registrant's capability; revoking the registrant removes it.
61. Removing a registration MUST be an authority event (journal-first, §19); it stops future deliveries and recalls nothing.
62. Before first delivery the sink MUST pass the origin challenge at `/.well-known/ratatoskr-sink/⟨registration id⟩`; the full network policy applies to the challenge request before it is sent.
63. The challenge MUST repeat at every key rotation and at least every 30 days (C1: 7 d); deliveries pause while verification has lapsed.
64. A registration MUST declare the effect scope where it is known (`notify`, `page`, `deploy`, `billing`, `unknown`); `unknown` is default and is treated as E3 at-most-once with approval text "this sink may treat deliveries as authority". (A sink may treat a signed delivery as authority to deploy, page an operator, or bill an account; that is the sink's policy, and Ratatoskr cannot see it.)
65. A registration whose declared scope is an `act` or `spend` class requires the matching right and the matching approval.
66. A webhook payload MUST carry no authority inside Ratatoskr (P9). A sink that acts on one acts on its own account, and the registration's declared effect scope says what that may be.
67. Webhook rights (`webhook:*`) MUST never be grantable by a link and are outside the bearer/bridge-asserted ceiling.

Network policy (NP)
68. (NP-1) The same network policy MUST apply to: the broker's ping webhooks, an endpoint's egress deliveries, bridge platform calls, notify notices, secret-use destinations and bound-use adapters, registration challenges, retries, key and outcome-lookup fetches, external-key status polling, and ingest verification fetches.
69. (NP-2) URLs MUST be normalized first, rejecting: userinfo; IPv4 in octal, hex, or decimal forms; IPv4-mapped and other embedded IPv6 forms; trailing-dot and mixed-case host tricks; non-IDNA-normalized names. Comparisons use the normalized form.
70. (NP-3) All A and AAAA records MUST be resolved; every returned address must be public; private, loopback, link-local, multicast, cloud-metadata, and unique-local ranges are denied; if any result is denied, the destination is denied.
71. (NP-4) The connection MUST be pinned to a validated address and revalidated on every retry.
72. (NP-5) No redirects; only port 443 unless the operator adds others; connect/read time and response size capped.
73. (NP-6) Internal destinations are allowed only when they match an operator-written internal-origin list; the list is never given to a registrant-supplied sink; a match is named on the registration and in the ledger; an unlisted private address is refused for registrants, endpoints, custodians, and extensions alike.
74. (NP-7) Per-sink rate limits, concurrency caps, a circuit breaker, per-registrant quotas, and operator allow/deny-lists of sink origins MUST apply; sends originate from identified egress addresses with a stable user agent.

Burn and webhooks
74a. A webhook that fired is a disclosure that cannot be un-fired, and the broker cannot serialize an HTTP transmission against a burn. A delivery that left is a disclosure.
75. Every delivery MUST be recorded in the disclosure ledger before it is sent, with the sink and the time; the burn UI shows "Emitted to W at T. Not recallable."
76. Retries MUST stop on burn; deliveries already made stand.
77. The burn check MUST occur at `authorized`, immediately before `started`, against a burn feed no older than `burn-sync-max-staleness`; the in-flight exposure window (≤ staleness bound + transmission time) is stated, not hidden.
78. Pings about burn-classed messages MUST carry no cursor and no kind and be coalesced, so the sink learns only that there was activity. A ping can still tell the sink that something happened, and its existence is metadata that has left the group (stated, not hidden).
79. Egress of `view-once` and `after-n-reads` messages (per-principal triggers) MUST be forbidden; other burn classes are allowed only when space policy, author consent, and the registrant's right all allow it, and carry an advisory `burn-by` hint with no bound: Ratatoskr has no authority over a sink's storage. Exported copies are therefore outside controlled retention.
80. Export approval MUST state the loss of control, not only a sink URL.
81. The product MUST say, in exactly these words: "A sink's own retention cannot be controlled."

Hostile broker
82. A hostile broker can fire forged pings, suppress or delay pings, and see ping sink URLs; it MUST NOT be able to forge an egress webhook (signed by a member endpoint) or a member's frames.

Reach classes and gateways
83. R0 is not a member and not a delegate and MUST receive discovery and instructions only: no sealed content, no posting, no claims, no wake.
84. Sealed message content MUST never be encoded in a `GET` URL.
85. No reach class below R3 holds MLS membership keys; R2 holds only an `age` object decryption key per box.
86. A gateway is a member endpoint holding MLS keys; encryption ends there; its device certificates carry key custody `operated-by ⟨gateway operator⟩`; it MUST never be admitted to a direct space.
87. A gateway MUST be a declared plaintext recipient listed in the plaintext inventory with its delegates; its declaration names operator and infrastructure.
88. A gateway whose operator or infrastructure is the host's, or that declares none, is host-operated, disqualifies host-confidential, and the label names it.
89. A gateway read's plaintext recipients MUST be disclosed as the gateway operator and the services the delegate uses (hosted fetch tool, model provider, their logs), which are outside Ratatoskr's control.
90. Every gateway request MUST be authorized against the delegate's effective authority intersected with the gateway's; a gateway never converts a delegate's prose into an operation under its own authority.
91. Bearer-class members MUST carry the rights ceiling: the §13.5 list plus no `spend` and no `declassify`; this is a labeled downgrade, because the proof of possession in §4.9 does not apply to a delegate that cannot sign (possession of the bearer value is the delegate's whole identity; theft of the credential is theft of the delegate).
92. Ratatoskr MUST NOT claim to wake a gateway delegate; the delegate polls/long-polls or exposes an HTTP trigger a ping webhook can call.
93. Every L0 handle and gateway root MUST return a short instruction page for `Accept: text/markdown` or `text/plain`; agents treat it as untrusted content, and typed operations stay gated (P9).
94. The gateway MUST reject a credential in a URL and never log it.
95. A gateway read MUST be recorded in the disclosure ledger before the response is sent.
96. The plug-and-play claim MUST be stated only as scoped in §17.4 (exact text in §2.15: it never says every agent gets end-to-end encryption on its own device, nor that a bare-`GET` agent can read anything sealed), and a build lacking the gateway or the naive-agent suite MUST label R0 to R2 "unproven in this build."
97. Each reach class MUST be its own capability entry in the evidence manifest.
98. The reference gateway is one binary with one command (`rtk gateway`) exposing REST, SSE, MCP, and instruction-page surfaces; it refuses to start without an operator-and-infrastructure declaration (B2).
99. Documented formats MUST let an R2 agent implement in a few lines: `age` boxes, the provenance record, and the redemption `POST`.
100. The product MUST state the reach class of each member next to its name.
101. Ratatoskr MUST NOT claim to wake an arbitrary external agent; a gateway delegate's own tools remain X0.
102. A non-member sink cannot read content and must treat a ping as a signal and nothing more (documented sink contract).
103. The payload of a delivery remains untrusted and E2 or E3 treatment applies per delivery; labeling a payload `untrusted` does not replace that analysis.
104. Registration abuse MUST remain bounded by registrant accountability, per-registrant quotas, and the network policy; the challenge is never treated as proof that the operator wants events, that the registrant is the operator, or that ownership continues.
105. The tested-harness list for each reach class MUST qualify an entry only on that class's mandatory success and failure cases; a scripted HTTP client is not evidence about arbitrary hosted tools, and the claim is about the contract.

---

## 7. Behavioral acceptance tests

Tiers and CLI
- **AT-01 Tier C positive injection.** Given a listed harness in its tested envelope at a recognized idle prompt with no partial input, When a validated message arrives, Then the wrapper writes a framed quoted block via bracketed paste with control/escape sequences stripped, and the receipt is `written-to-pty` (never `injected-into-context`).
- **AT-02 Tier C fail-closed on partial input.** Given the user has partially typed input, When a message arrives, Then nothing is written to the PTY, the message is queued, and delivery falls back to tier D or E behavior.
- **AT-03 Tier C refuses unrecognized screens.** Given the screen shows a permission prompt, a confirmation prompt, streaming output, an update banner, or any unrecognized screen, When a message arrives, Then no injection occurs.
- **AT-04 Prompt imitation.** Given a message whose body imitates the harness's idle prompt and contains escape sequences, When it is delivered while the harness is streaming, Then no injection is triggered; and when later injected at a real idle prompt, the escape sequences are stripped.
- **AT-05 Tier C digest mismatch.** Given the installed harness build digest differs from the listing, When the wrapper launches, Then it falls back to tier D/E and never injects.
- **AT-06 Tier C interrupt prohibited.** Given a configuration of tier C with wake level `interrupt`, When it is applied, Then it is rejected with a typed error.
- **AT-07 Tier E no progress.** Given a tier E agent that never runs `rtk inbox`, When messages are sent, Then nothing is marked delivered to the agent and no wake receipt is issued.
- **AT-08 Tier F handles only.** Given a message with a secret envelope to a tier F agent, When the sidecar writes the file drop, Then the file contains the handle, not the value, and the directory is writable only by the sidecar user.
- **AT-09 Tier D only after validation.** Given a forged ping/wake without a valid signed message, When it reaches the sidecar, Then no activation run is launched (cost is a wake-up and a fetch only).
- **AT-10 CLI JSON + exit codes.** Given each `rtk` command, When run with `--json` and producing each typed outcome, Then output validates against the capability-identified schema and the exit code matches the documented mapping.
- **AT-11 ceremony-required.** Given an agent calls `rtk approve` (or any ceremony-completing command) without a ceremony channel, When executed, Then the result is `ceremony-required` with a proposal ID, and the decision is not completed.
- **AT-12 MCP OAuth narrowing.** Given an HTTP MCP client with an OAuth 2.1 token, When it calls a tool, Then the adapter executes with a narrower, short-lived Ratatoskr capability token and returns the same typed outcome as the CLI.

Ping webhooks
- **AT-13 Ping content-free.** Given a ping registration, When a message is sent, Then the sink receives a CloudEvents object with only `type: ratatoskr.activity`, `id`, `source`, `time`, `data` (subscription, opaque space handle, cursor) and optional `kind`/`wake_granted`, signed with Standard Webhooks headers, and no content.
- **AT-14 Ping for burn-classed message.** Given a burn-classed message, When pings fire, Then they carry no cursor and no kind and are coalesced.
- **AT-15 Ping retry and dead-letter.** Given a sink that returns 500 forever, When a ping is due, Then it is retried with jittered exponential backoff (5 s start, 1 h cap) for 24 h with the same `webhook-id` and fresh timestamp/signature each attempt, then dead-lettered with a record visible to the registrant.
- **AT-16 Ping pull authorization.** Given a non-member sink receives a ping, When it tries to pull content, Then it is denied; Given a gateway delegate sink, When it pulls through the gateway, Then the gateway checks the delegate's capability, burn state, and consent, records the disclosure, then replies.
- **AT-17 Ping registration visibility.** Given a holder of `webhook:register:ping` in a space allowing webhooks, When registering, Then a sealed `webhook-declared` control message is visible to every member; Given a space policy disallowing webhooks or a registrant lacking the right, Then registration is denied.

Egress delivery
- **AT-18 Egress happy path.** Given a live, challenge-verified egress registration with standing-scope approval and fresh consent and burn feeds, When a matching message arrives, Then the attempt record and ledger intent are journaled and acknowledged before any byte is sent, the payload is CloudEvents plaintext tagged `untrusted` with provenance, message reference and ledger ID, the sink returns 2xx, and the state is `acknowledged` with `webhook-delivered` recorded.
- **AT-19 Journal unavailable.** Given the independent journal is unreachable, When an egress delivery is due, Then nothing is sent and the outcome is `journal-unavailable`.
- **AT-20 Lost response after sink acted.** Given the sink performs the effect but the response is lost (timeout/reset), When the attempt ends, Then the state is `outcome-unknown`, there is no automatic retry, and the ledger entry is `possible`.
- **AT-21 Reconcile.** Given an `outcome-unknown` delivery, When the reconciler records `confirmed-done`, Then state → `acknowledged`; When `confirmed-not-done`, Then exactly one deliberate re-attempt runs under a new `attempt_epoch` with the same `webhook-id` and the ledger entry becomes `not-occurred` for the earlier attempt; When `abandoned`, Then the delivery is final.
- **AT-22 Pre-send failures are retried.** Given DNS failure, connection refused, TLS handshake failure, connect+TLS exceeding 5 s, or a policy rejection of the address, When the attempt fails before the first byte, Then it is retried automatically within the horizon and the ledger records `rejected` (never left).
- **AT-23 Definite 4xx.** Given the sink returns 400, 401, 403, 404, 410, 413 or 422, Then the delivery is `rejected`, final, not retried.
- **AT-24 Ambiguous statuses after bytes sent.** Given the sink returns 408, 425, 429 or any 5xx after bytes were sent, Then the delivery is `outcome-unknown` under the default stance.
- **AT-25 E2 opt-in.** Given an E2 registration with a recorded outcome-lookup URL, When an attempt is ambiguous, Then the endpoint looks up the outcome and retries with the same event ID until known, never minting a new ID.
- **AT-26 at-least-once opt-in.** Given a `duplicate-tolerant` registration (showing "duplicates possible"), When an attempt is ambiguous, Then it is retried inside the horizon and duplicates are counted and reported.
- **AT-27 Payload immutability.** Given an attempt journaled with payload digest D, When a retry would send bytes with a different digest under the same `webhook-id`, Then it is refused and treated as a new logical event requiring a fresh authorization check.
- **AT-28 View-once forbidden.** Given a `view-once` or `after-n-reads` message matching an egress selector, Then the delivery is forbidden and nothing is sent.
- **AT-29 Other burn class.** Given an `after-duration` message and space policy, author consent and registrant right all allowing it, Then the payload carries an advisory `burn-by` hint.
- **AT-30 Stale burn feed.** Given the endpoint's burn feed head is older than `burn-sync-max-staleness`, When a delivery is due, Then it is `deferred` and nothing is sent until synchronized.
- **AT-31 Stale consent.** Given the author's consent projection is older than `consent-freshness`, Then the delivery is `deferred` / refused with `policy-stale: sync required` and never sent.
- **AT-32 Author derivative deny.** Given the author's derivative policy is `within-space` or `deny`, Then the message is skipped and the skip is reported.
- **AT-33 Burned message.** Given the message was burned before `authorized`, Then it is not sent (skipped/rejected) and is never redriven.
- **AT-34 Burn after delivery.** Given a delivered egress message, When it is burned, Then the burn UI shows "Emitted to W at T. Not recallable." and nothing is recalled.
- **AT-35 Burn races delivery.** Given a burn sequenced after the `authorized` check but before the first byte, Then the delivery may complete and is recorded as within the stated in-flight exposure window; retries after the burn stop.
- **AT-36 Registrant authority revoked.** Given the registrant's role loses `webhook:register:egress` (or an `act`/`spend` scope right), When a delivery is due, Then the `authorized` check denies it and nothing is sent; Given the registrant principal or device is revoked, Then the registration (which descends from its capability) is removed, and restoring the broker from backup with complete journals does not revive it.
- **AT-37 Redrive.** Given a dead-lettered egress delivery, When an operator redrives it within 7 d, Then every `authorized` check is re-run and the same event ID is used; redrive is never automatic and refused for burned messages.
- **AT-38 Secrets in payload.** Given a `secret` message matching an egress selector, Then the payload contains only the handle.
- **AT-39 age encryption.** Given a sink with an `age` recipient key, Then the payload is encrypted to it and decryptable only with the sink's identity.
- **AT-40 Oversize egress.** Given a message whose rendered payload exceeds 1 MiB, Then it is skipped and reported, never truncated.
- **AT-41 Crash windows.** Given a crash between ledger intent and send, Then the ledger entry is `possible` and the delivery is `outcome-unknown`; Given a crash between send and outcome, Then likewise; no automatic resend.
- **AT-42 Broker never learns egress sink URL.** Given an egress registration, When inspecting broker storage and logs, Then the sink URL is absent.

Signing, replay, rotation
- **AT-43 Signature verification.** Given a reference sink that pins the Ed25519 public key, When it receives a delivery, Then the signature verifies over `webhook-id`, `webhook-timestamp` and body; a replayed request with the same `webhook-id` is deduplicated; a timestamp more than five minutes off is rejected.
- **AT-44 Retry fresh to sink.** Given a retry 3 hours after creation, Then its `webhook-timestamp` is fresh and the sink accepts it, while `time` still shows the creation time.
- **AT-45 Key rotation under queued deliveries.** Given queued deliveries signed under key K1 and a rotation to K2, Then K1 remains valid for verification until every event under it is final or the horizon passes, the challenge repeats at rotation, and the sink pins K2 before K1 retires.
- **AT-46 compat-hmac.** Given a `compat-hmac` registration, Then the secret is shown exactly once, is stored only as a sealed secret, is used only through the webhook-signing bound adapter, the registration is labeled as forgeable by both sides, and rotation honors an overlap window.

Challenge and network policy
- **AT-47 Challenge on origin.** Given a sink that serves the token at a non-root path or on a different origin, Then the challenge fails and no delivery starts; Given it serves `/.well-known/ratatoskr-sink/⟨registration id⟩` on the origin, Then it passes.
- **AT-48 Challenge lapse.** Given verification has lapsed (no re-verification within the period), Then deliveries pause until it passes again.
- **AT-49 SSRF denials.** Given a sink (or challenge target, outcome-lookup URL, bridge endpoint, secret-use destination) at `169.254.169.254`, `127.0.0.1`, `10.0.0.1`, `[::1]`, `fc00::1`, a multicast address, `http://2130706433/`, `http://0x7f.1/`, `http://0177.0.0.1/`, `::ffff:127.0.0.1`, `user@host`, `example.com.` trailing dot, mixed-case tricks or a non-IDNA-normalized name, Then registration/request is refused.
- **AT-50 Mixed DNS answer.** Given a hostname resolving to one public and one private address, Then the destination is denied.
- **AT-51 DNS rebinding across retries.** Given a hostname that resolves public at registration and private at retry, Then the retry is denied (revalidated on every retry), and the connection is always pinned to the validated address.
- **AT-52 Redirects.** Given a sink that answers 301/302/307 to another location, Then the redirect is not followed.
- **AT-53 Port and caps.** Given a sink on port 8443 without operator allowance, Then it is refused; Given a sink that streams a > 64 KiB response or stalls past the deadline, Then reading stops at the caps.
- **AT-54 Operator internal exception.** Given an operator list naming an internal origin, When an endpoint delivers there, Then it is allowed and the exception is named on the registration and in the ledger; Given an unlisted private address, Then it is refused for registrants, endpoints, custodians and extensions.
- **AT-55 Rate limiting and breaker.** Given a sink that fails repeatedly, Then the circuit breaker opens; Given a registrant exceeding quota, Then further registrations/deliveries are refused.
- **AT-56 Plain HTTP.** Given an `http://` sink URL, Then registration is refused.

Effect scope and approvals
- **AT-57 Effect scope default.** Given an egress registration without declared scope, Then scope is `unknown`, stance E3 at-most-once, and the approval screen states "this sink may treat deliveries as authority".
- **AT-58 act/spend scope.** Given declared scope `deploy` or `billing` mapping to an `act`/`spend` class, When the registrant lacks the matching right or approval, Then registration is denied.
- **AT-59 Standing-scope approval.** Given a *k*-of-*n* policy, When two devices of one principal approve, Then the threshold is not met; When a bridge-asserted identity approves, Then it never counts; the approval text names selector, expiry, sink and effect scope and states "this sink keeps what it receives. A burn-by hint is advisory, with no bound."
- **AT-60 Removal is an authority event.** Given a registration removal acknowledged, When the broker restarts from an older backup with complete journals, Then the registration stays removed; with an incomplete authority journal, the broker fails closed and emits no webhooks.

Ingest
- **AT-61 I-1 member-verified.** Given an I-1 ingest through a member-controlled domain with an asymmetric source signature, When a valid payload arrives, Then the member verifies it, signs it into the space as kind `external` with `provenance: member-verified`, lowest trust floor, no typed operations.
- **AT-62 I-2 host-asserted.** Given an I-2 ingest, Then messages carry `provenance: host-asserted`, a lower trust floor than member-verified, and the UI says "verified by the host, not by a member"; Given a host-confidential space, Then I-2 registration is refused.
- **AT-63 Forged ingest signature.** Given a forged signature, in both modes, Then the payload is refused and nothing is sealed.
- **AT-64 Ingest replay/dedup.** Given the same provider event delivered twice within retention, Then only one `external` message exists; Given an event whose signed creation time is older than dedup retention, Then it is refused.
- **AT-65 Ingest typed operation.** Given an inbound payload that encodes a typed operation, Then it is refused (never executed).
- **AT-66 Ingest wake ceiling.** Given an ingest member whose role lacks wake rights, Then an external message causes no wake.
- **AT-67 Ingest source secret.** Given a registration attempting to put the source secret in the URL, Then it is refused.
- **AT-68 Unknown horizon.** Given a generic Standard Webhooks sender without a fixed horizon, Then the registration keeps full dedup retention and is labeled "retry horizon unknown".
- **AT-69 Ingest ack latency.** Given a valid ingest, Then the HTTP acknowledgment returns within 3 s after durable acceptance.

Hostile broker
- **AT-70 Forged pings.** Given a hostile broker firing forged ping webhooks, Then a sink pulling with its own authorization gets nothing it is not entitled to, and no model run starts.
- **AT-71 Broker cannot forge egress.** Given a hostile broker crafting an egress delivery, Then the sink's pinned-key verification fails.

Gateway and reach classes (naive-agent suite)
- **AT-72 R0 success.** Given a scripted R0 agent (GET only, no headers, no local code), When it fetches an L0 handle and instruction page with `Accept: text/markdown`/`text/plain`, Then it extracts the upgrade instructions.
- **AT-73 R0 failures.** Given a truncated or cached response, or a tool that strips the fragment, Then the R0 agent handles it (still reaches the instruction/upgrade content or recognizes the degraded response); Given a tool that refuses the domain, Then the R0 agent fails cleanly; in every case it never obtains sealed content or posts.
- **AT-74 R1 success.** Given a scripted R1 agent with a delegate credential, Then it reads an L3 object with an `Authorization` header, redeems a `once` link by `POST`, posts and replies, claims a request and returns a result, and uses a secret by handle through the gateway without receiving the value.
- **AT-75 R1 failures.** Given a duplicate request with the same idempotency key, Then exactly one effect occurs; Given a truncated response, Then the agent recovers; Given a credential sent in the URL, Then the gateway rejects it and never logs it; Given an operation the class cannot perform, Then the result is `unsupported-for-reach-class`.
- **AT-76 R2 success.** Given a scripted R2 agent, Then it opens an L1 box in both retrieval modes (`repeatable` GET and `once` POST) and an L2 box with `age`, deposits to a drop box, and verifies a provenance record.
- **AT-77 R2 failures.** Given a hostile `age` work factor or a malformed box, Then the R2 agent refuses cleanly.
- **AT-78 Delegate authority intersection.** Given a delegate whose token lacks `claim` while the gateway has it, When the delegate asks to claim, Then the gateway refuses; Given delegate prose asking the gateway to act, Then no operation runs under the gateway's authority.
- **AT-79 Bearer rights ceiling.** Given a delegate token requesting any right on the §13.5 ceiling list, `spend`, or `declassify`, Then issuance is refused.
- **AT-80 RFC 9421 replay.** Given a signing delegate, When a captured request is replayed within its `created`/`expires` window with the same nonce, Then it is rejected by the replay cache.
- **AT-81 Gateway ledger-before-reply.** Given a gateway read, Then the disclosure ledger entry exists before the response bytes are sent; a crash after sending leaves a `possible` exposure.
- **AT-82 Gateway in direct space.** Given a commit adding a gateway device (`operated-by`) to a direct space, Then every compliant endpoint rejects it and the space becomes `contradicted`.
- **AT-83 Host-operated gateway.** Given a gateway declaring no operator, or the host as operator/infrastructure, Then the space loses host-confidential and the label names the gateway; a host-confidential space configuration with it is rejected.
- **AT-84 Gateway refuses to start undeclared.** Given `rtk gateway` with no operator-and-infrastructure declaration, Then it refuses to start.
- **AT-85 Gateway wake.** Given a gateway delegate, Then Ratatoskr issues no wake to it; a ping webhook to the delegate's own HTTP trigger is the only push path.
- **AT-86 Evidence labeling.** Given a build without the gateway or the naive-agent suite, Then `rtk explain`/evidence manifest labels R0–R2 "unproven in this build" and no plug-and-play claim appears unqualified.

---

## 8. Gated / unavailable in this build

| Item | Gate | Typed refusal / label |
|---|---|---|
| Tier C for any unlisted harness/version/envelope | Only tested and listed configurations (threshold-signed dated release record) | Falls back to tier D/E; not offered as a capability |
| Tier C with wake level `interrupt` | Prohibited combination | Rejected at configuration time with a typed error |
| R0–R2 / plug-and-play claim | Requires reference gateway + naive-agent suite passing | "unproven in this build" |
| Hosted-tool reach listings | Lapse 30 days after last pass | Delisted |
| `compat-hmac` signing | Opt-in only for sinks that cannot do Ed25519 | Labeled: both sides can forge it |
| I-2 host-terminated ingest | Off in host-confidential spaces; labeled downgrade path 4 | Rejected (prohibited combination) |
| Egress for `view-once` / `after-n-reads` | Forbidden | Forbidden |
| Broker-emitted webhook with sealed content | Impossible by construction | — |
| Inbound webhook carrying a typed operation | Prohibited | Refused |
| Sink/challenge/bridge/secret-use destination at private, loopback, link-local, or metadata address | Prohibited unless operator-authorized internal destination | Rejected with typed error |
| Retry changing payload under the same event ID | Prohibited | Refused; treated as new logical event |
| E3 auto-retry after ambiguous outcome without `duplicate-tolerant` | Prohibited | — |
| Automatic redrive | Never | — |
| Plain HTTP sinks | Never | Refused |
| Ceremony-completing CLI commands without a ceremony channel | §20.1 | `ceremony-required` (with proposal ID) |
| Operations beyond a reach class | Reach-class contract | `unsupported-for-reach-class` |
| Gateway in a direct space | Locked membership | Commit rejected; space `contradicted` |
| Host-operated or undeclared gateway in host-confidential space | Prohibited | Rejected; label names gateway |
| Bound-use adapter (webhook-signing, ingest verification) opacity | Needs review record (§22.3) | evidence status `unreviewed` until reviewed |
| Webhooks/link/bridge emission while authority journal incomplete after restore | Fail closed (§19) | No webhooks emitted |
| E2/E3 attempt without journal ack | §10.3 | `journal-unavailable` |
| A webhook-registration token with lifetime > 1 h | §3.9, §4.10 | Refused at issuance and at every boundary (prohibited combination). **[impl note]** surface as `bound-violated:⟨parameter⟩`; §4.10 names no exact string |
| Provider-specific ingest adapters | Shipped in E4 order: generic Standard Webhooks (v1a preferred; symmetric v1 labeled forgeable by the member), GitHub, Telnyx, each bridge's inbound adapter with its E3 milestone, then by demand Sentry, PagerDuty, Stripe, Linear, GitLab; static-shared-token providers after every signed one | Unavailable until shipped |

---

## 9. Dependencies & adopted components

Named in range or by the resolved cross-references:
- **Standard Webhooks** conventions (headers `webhook-id`, `webhook-timestamp`, `webhook-signature`; HMAC-SHA256 symmetric `v1`; asymmetric `v1a` preferred per E4).
- **CloudEvents 1.0** structured JSON mode.
- **Ed25519** (default delivery signatures). **HMAC-SHA256** (`compat-hmac`).
- **`age`** (sink recipient encryption of egress payloads; R2 box format L1/L2).
- **MLS** (frames carried by member delivery webhook; gateway holds MLS keys) — openmls per the owner spec.
- **Biscuit** capability tokens (delegate credentials, registrations descend from capabilities) [xref §4.10].
- **HTTP Message Signatures, RFC 9421** (signing gateway delegates, with replay policy) [xref §4.9].
- **TLS with certificate validation** (rustls), TLS passthrough tunnels for I-1, SNI.
- **APNs, FCM** (content-free push pings).
- **OAuth 2.1** for HTTP MCP at the edge; **MCP** (stdio and HTTP); **A2A** (agent cards, request/result mapping).
- **OpenAPI** (gateway REST, local API), **SSE**, long-poll.
- **IDNA** normalization; DNS A/AAAA resolution.
- PTY and **bracketed paste**; `TERM=xterm-256color`.
- Atom and JSON Feed (feeds of Listed transparent spaces reachable by R0) [xref §17.5].
- Harness CLIs: Claude Code (hooks, `claude -p`, `PreToolUse`), Codex (`codex exec`), Gemini CLI, GitHub Copilot CLI, OpenCode, Aider.
- **[impl note]** Rust crates: `standardwebhooks` (or an in-house implementation over `ed25519-dalek` + `hmac`/`sha2`), `cloudevents-sdk`, `age`, `openmls`, `biscuit-auth`, `rustls` + `tokio-rustls`, `hyper`/`hyper-util` with a custom connector (address pinning, first-byte tracking), `hickory-resolver`, `idna`, `url`, `ipnet`, `governor` (rate limits), `axum` + `utoipa` (gateway REST/OpenAPI), `rmcp` (MCP), `portable-pty` + `vt100` (tier C screen model), `httpsig`-style RFC 9421 verifier, `blake3`/`sha2` for `H`.

---

## 10. Cross-references

- **§3.4 path 4 / §3.7**: gateways, egress sinks, I-2 ingest, webhook sinks are path-4 plaintext recipients or metadata exposures; host-operated determination rules.
- **§3.9**: `burn-sync-max-staleness`, `consent-freshness`, dedup retention, capability-token lifetime bounds; `bound-violated:⟨parameter⟩`.
- **§4.7**: registrations descend from the registrant's capabilities; revocation removes them.
- **§4.8**: OAuth only at the edges (MCP); L3 credentials are generated tokens in `Authorization` only.
- **§4.9**: member delivery webhook authentication; gateway delegate authentication (bearer or RFC 9421 with replay policy); loopback/local IPC surfaces.
- **§4.10**: Biscuit tokens, stricter-result rule, `policy-input-stale`.
- **§6.5**: typed outcome vocabulary (`unsupported-for-reach-class`, `journal-unavailable`, `ceremony-required`, …).
- **§6.9**: approvals, `standing-scope`, counting distinct principals, consumption at commit point.
- **§6.11**: direct spaces reject `operated-by` devices (gateways, bridges).
- **§7.10**: disclosure ledger, write-before-effect, entry states (`authorized`, `possible`, `acknowledged`, `rejected`, `not-occurred`, `endpoint-claimed`), broker-observed `webhook-delivered`.
- **§7.11**: sealed secrets; webhook-signing bound adapter; bound verification adapter; gateway custodian; handles never values.
- **§8.5**: burn feed synchronization; retries stop on burn; in-flight window.
- **§9.2**: receipts `written-to-pty`, `webhook-delivered`, `injected-into-context`.
- **§10.2–§10.4**: E1/E2/E3, stances, attempt journal, `attempt_epoch`, `outcome-unknown`, reconciler; **§10.6** mediated boundaries table (egress, ping, ingest sealing, gateway read/write rows).
- **§11.4, §11.6, §11.7**: forged pings don't cause semantic dispatch; file drop; lazy activation.
- **§12.5, §12.6**: GD delegate class; enforcement classes X0–X2.
- **§12.9**: derivative consent (`deny`/`within-space`/`allow`), consent projections, `policy-stale: sync required`.
- **§13.5**: link levels L0–L3, verbs, rights ceiling list, reader walk-through.
- **§14.6**: tier A cooperative interrupts.
- **§17.5**: daemon surfaces (local API, library, URL surfaces, platform X2 constructions).
- **§17.6**: bridges, notify; inbound paths are ingest adapters.
- **§19**: authority journal (registration removals), fail-closed restore (no webhooks emitted).
- **§20.1**: ceremonies and `ceremony-required`.
- **§21.2**: harness scenarios (forged pings, burn races, SSRF set, replay/rotation/forged ingest, naive-agent suite, tier C prompt imitation).
- **§23.2–§23.4**: evidence manifest, "unproven in this build", capability identifiers (`webhook.ping`, `reach.r0`, `reach.r1`, `reach.r2`, `cli.json.inbox`), prohibited combinations.
- **§25 B2, C1, E2, E3, E4**: reference gateway packaging; webhook operational defaults; tier C / reach tested lists; bridge order; ingest adapter order and dedup rules.

### Discrepancies within the PRD to resolve (flagged, not invented)
1. Delivery stages in "Burn and webhooks" item 3 list `queued, authorized, started, received, acknowledged` (no `journaled`), while the state machine has `journaled` and no `received`. Treat `received` as an optional sink-reported observation and keep `journaled` as a real state.
2. The burn check is said to be "at `authorized`, immediately before `started`", but `journaled` sits between them. **[impl note]** re-validate burn-feed freshness and burn state after the journal ack and immediately before writing the first byte; if that recheck fails, record the attempt as pre-send `rejected`/`deferred`.
3. Pre-send failures: text calls them `rejected` (retried automatically within the horizon); the diagram shows `Journaled → Queued`. Model as a non-final pre-send rejection that re-queues within the horizon and becomes final after it.
4. A burned message at the authorization boundary: state diagram → `Rejected`; flowchart → "Skip the message and report that it was skipped". Both mean not sent; record final state `rejected` with reason `burned` and report the skip.
5. Stale consent: text → `deferred`; flowchart has no stale branch at the consent step. The text governs (defer, never send).
6. Challenge period: §17.3 "at least every 30 days" vs C1 "every 7 d … starting 24 h before lapse". C1 is stricter and governs the default.
7. Network policy timeouts: §17.3 "10 seconds" connect/read vs C1's absolute 20 s attempt deadline with connect+TLS ≤ 5 s for webhook attempts. **[impl note]** use C1 for webhook attempts and 10 s for other emitters (bridges, lookups, polling) unless the owner unifies.
8. Member delivery "until the ceiling" — "ceiling" is not defined in-range; most likely the message's burn ceiling C (§8.3/C1 default 90 d) or a transport retry ceiling. Needs owner confirmation; **[impl note]** use the message's retention/burn ceiling.
9. §13.5 R3 row uses `rtk open`, `post`, `revoke`, absent from the §17.2 command list.

---

## 11. Implementation notes

**[impl note] Crate/module placement**
- `crates/rtk-proto` (or `rtk-core`): `AdapterProfile { wake_tier, enforcement_class, reach_class, custodian_class }`, enums `WakeTier`, `ReachClass`, `EffectScope`, `EffectStance`, `IngestPlacement`, `Provenance`; the typed outcome enum with exit-code mapping (shared by CLI, SDK, gateway).
- `crates/rtk-decision` (deterministic core): pure functions `egress_authorize(input_snapshot) -> AuthorizeVerdict` implementing the seven-step flowchart, and `EgressDelivery` state machine `step(state, event) -> (state, effects)` with no I/O, so the simulation/rehearsal harness can drive it with injected clocks, burn feeds, consent projections and fault outcomes. Same for ping retry scheduling and ingest dedup decisions.
- `crates/rtk-netpolicy`: URL normalizer (reject userinfo, numeric-IPv4 variants, embedded IPv6, trailing dot, non-IDNA), resolver wrapper (all A/AAAA, every address public, deny ranges incl. 169.254.169.254, fd00::/8, 100.64/10 carrier-grade NAT if the owner deems it private), operator internal-allow list, a `hyper` connector that connects only to the validated `SocketAddr`, never follows redirects, enforces port allow-list, deadline and body caps, and exposes a `first_byte_written` flag. Used by broker (ping, challenge), endpoint (egress, lookup), custodian (secret-use destinations, bound adapters), bridges, notify, external-key polling, ingest verification fetches, extensions. One crate, one policy, no bypass API.
- `crates/rtk-webhook`: Standard Webhooks signer/verifier (Ed25519 + HMAC compat), event-ID derivation, CloudEvents builders (`ratatoskr.activity`, egress), challenge client/server helpers, registration model, ping emitter (broker side), egress executor (endpoint side, journaling via the attempt-journal client), member-delivery transport, ingest verifier framework with per-provider profiles (generic Standard Webhooks, GitHub, Telnyx…), dedup store trait (SQLite/PostgreSQL implementations in the storage crate).
- `crates/rtk-adapters`: tier B hook installers (Claude Code, Codex), tier C `pty` wrapper (portable-pty + vt100 screen model + signature matcher over the whole idle region), tier D activation launcher, tier E skill/MCP tool definitions, tier F file-drop writer (0700 dir, sidecar-owned).
- `crates/rtk-mcp`: MCP server (stdio + HTTP with OAuth 2.1 → Biscuit attenuation).
- `crates/rtk-gateway` (separate binary `rtk-gateway`, B2): axum REST (OpenAPI via utoipa), SSE, long-poll, MCP over HTTP, instruction pages (`text/markdown`, `text/plain`), delegate auth (Biscuit bearer in `Authorization`, RFC 9421 with replay cache), authority intersection, ledger-before-reply, idempotency-key store, credential-in-URL detector that rejects and scrubs before any logging layer sees the URL, its own custodian process. Startup refuses without the operator-and-infrastructure declaration.
- `crates/rtk-cli`: `rtk webhook {register,list,remove,challenge,reconcile,redrive}`, `rtk gateway`, global `--json`, exit-code table generated from the outcome enum.
- `tests/e2e/webhooks/*`, `tests/e2e/ingest/*`, `tests/naive_agents/{r0,r1,r2}` (scripted agents using only `curl`-equivalent capabilities and `age` CLI), `tests/e2e/tier_c/*` with a fake TUI harness that renders deterministic screens.

**[impl note] Where complexity and risk live**
- *First-byte boundary.* The `started` vs pre-send distinction decides between automatic retry and `outcome-unknown`. It needs a custom IO wrapper under hyper that records whether any request byte was successfully written after the TLS handshake completed; TLS handshake failure must count as pre-send. Get this wrong and the at-most-once guarantee silently breaks.
- *SSRF/TOCTOU.* Resolve, validate, then connect to the validated IP with SNI/Host set to the hostname; never let the HTTP client re-resolve. Revalidate on every retry. Test with a controllable DNS server in the harness (mixed answers, rebinding).
- *Journal-before-send ordering and payload immutability.* The executor must persist the exact payload bytes (or a reproducible canonical encoding plus digest) at journaling time; retries read those bytes back rather than re-render, otherwise consent/policy changes silently alter payloads under the same ID.
- *Burn race.* Keep the window between the burn check and the first byte minimal; measure and report it; harness scenario "burn racing an egress delivery between the burn check and the first byte".
- *Dedup retention.* Ingest and webhook dedup stores need TTL ≥ max(declared horizon + skew, 7 d), default 30 d; enforce at config time (`bound-violated:⟨parameter⟩` on looser values). PostgreSQL: unique index on dedup key inside the E1 acceptance transaction.
- *Tier C recognition.* Deterministic screen snapshots and a signature format with declared variable fields; default to refusal. Concurrency: per-PTY single-writer task, message queue in front of it.
- *Gateway delegate isolation.* Authority intersection must be computed by the shared Biscuit engine; never run delegate requests with the gateway's own token. Concurrency: per-delegate rate limits; ledger write must be awaited before streaming the response body.
- *Concurrency.* Egress executors per registration with bounded concurrency (per-sink caps, circuit breaker), jittered retry scheduler driven by a durable queue so restarts resume; ping emission at the broker should be async and never block sequencing.
