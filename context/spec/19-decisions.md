# Spec 19: §25 Decisions A1–F4

Source: `context/PRD.md` lines 4711–4941, covering §25 (Decisions) entries A1–A4 (supply), B1–B4 (product structure), C1–C3 (parameters), D1–D4 (crypto and protocol), E1–E5 (adapters and bridges) and F1–F4 (policy floors). Definitions resolved from outside the range are marked "(xref §N)" and are cited only to make this range implementable; this file does not re-specify them. Suggestions that are not in the PRD are marked **[impl note]**. Exact PRD strings (outcomes, labels, field names) are in backticks or quotes exactly as written.

---

## 1. Scope

§25 records the decisions that closed every question the round-9 candidate left open (propose → attack → finalize; each entry carries a decision, a rationale, and an attack disposition ADOPT / REPAIR / REBUT). It fixes: how un-inspectable hosted assistants (Grokbot, Muse, Dots) are classified and floored (A1); where KT and release witnesses, independent verifiers (V), and oblivious relays come from and how clients count them (A2–A4); Ratatoskr's own license and contribution terms (B1); the reference gateway `rtk-gateway`, the first-party frontend, and the call stack `rtk-calls` as separately released components (B2–B4); every still-open operational default — burn ceiling, dispute window, acceptance deadline, ledger-detail retention with day-cohort crypto-shredding, link serving lifetimes, airlock, auto-reply depth, webhook clocks and sizes, challenge re-verification, bundle limits (C1); the normative upper bound on `Q_L` and what happens when a lineage's min-entropy estimate drops (C2); the PostgreSQL topology and the fenced journal store, including the object-store compare-and-swap head (C3); CPace for pairing and its FAIL vetting outcome that makes pairing unavailable in this build (D1); that L3 reads accept only the generated 128-bit credential, never OPAQUE (D2); the rules for `high-value` secrets (D3) and agent pass-through MRA-4 (D4); the bound-use adapter build queue with the AWS pinned-model taxonomy and SSH policy (E1); the tier C and reach-class tested lists keyed on build digest and configuration envelope (E2); bridge order and per-platform notify-egress then ingest/mirror milestones (E3); ingest adapter order and sender profiles for dedup (E4); shortener scope with server-proven key isolation (E5); the controller-separation product floor, template floor, and default org-managed controller set (F1); the custodian SC-1 floor keyed on capability plus the conformance statement and `attested`/`declared` basis (F2); the reference consent manifest for agents (F3); and the handle namespace policy (F4). None of these sets a security bound except C2, which makes normative the bound Appendix H already assumed; every other guarantee-bearing bound is fixed in §3.9 (xref).

---

## 2. Entities & data

### 2.0 Decision-record meta

| Entity | Fields | Invariants |
|---|---|---|
| Decision entry | id (A1…F4); decision; rationale; attack disposition ∈ {`ADOPT` (attack accepted or rebutted, proposal stands), `REPAIR` (proposal modified to survive), `REBUT` (attack refuted with reason)} | Dispositions in this range: A1–A4 REPAIR; B1–B4 REPAIR; C1–C3 REPAIR; D1 REPAIR; D2 ADOPT; D3, D4 REPAIR; E1–E5 REPAIR; F1, F2 REPAIR; F3, F4 REBUT. |
| Named default | the decision; what real-world fact would change it | Per Appendix I (xref): A1 (assistant internals uninspectable; a passing suite run changes it), A2/A3 (no witness/V operators yet; three curated operators accepting the terms changes it), A4 (no relay operators yet; one curated or peer relay changes it), E2 (no harnesses examined yet; the stated examination order). |
| Unverified facts carried | GitHub 25 MB webhook cap (C1/E4); PostgreSQL 17 / Patroni 4 specifics (C3); CPace crate status and document status (D1); AWS token-issuing operation examples (E1); iOS App Store re-signing (B3) | Each is flagged in its entry; implementers SHOULD re-verify before relying on the number. **[impl note]** C2SP tlog-witness existence was verified (Appendix I). |

### 2.1 A1 — Assistant classification (Grokbot, Muse, Dots)

| Entity | Fields | Invariants |
|---|---|---|
| Assistant classification record | assistant id ∈ {Grokbot, Muse, Dots}; per dimension d ∈ {wake, enforcement, reach}: status ∈ {`unexamined`, passed(class, date), not-shown(date)} | Initial status on all three dimensions is `unexamined`. Displayed as "not yet examined", **never** as a tier it lacks. A failed check records "not shown (date)", **never** "none". A pass records the class **with its date**. |
| Construction floor (applies while no dated pass exists, and after demotion) | wake: no wake relied on (no trigger is registered); enforcement: X0 (no sidecar mediates its tools); reach: R0 material only | R0 material only = no delegate credential, no sealed content, no posting, no claims, no secret use. Floor values describe Ratatoskr's own setup, not the assistant. |
| Tested-list row (§17.4 xref) | assistant; class per dimension; date; suite run evidence; wake probe evidence | Created only once the reference gateway and the naive-agent suite exist. Muse first. A row is filled by running the suite and a wake probe **through the assistant's own user-facing tools**. |
| Contract-violation record | assistant; request id; violation; recorded-by = gateway; time | Only a violation the gateway records **in the assistant's own requests** counts. Timeouts, outages, gateway faults are not violations. |
| Delegate credential (xref §12.5 GD, §4.10 Biscuit) | assistant; scope; status | Revoked on a counted violation until the assistant passes again. |

Rationale facts that shape tests: the black-box suite needs one user session per assistant, not internal access; Muse goes first because this round's VM is a Muse environment where shell and cron were already observed. A credential exposed once is already exposed, so demotion does not wait for a reproduced violation.

### 2.2 A2 — KT and release witness supply

| Entity | Fields | Invariants |
|---|---|---|
| Curated public witness pool | listed witness operators | Default witness source for small and self-hosted deployments. |
| Peer-org witness | witness named in an org's signed configuration | Any org may count these instead of, or in addition to, the pool. |
| Witness operator curation record | operator; verified real-world identity; affiliate group (affiliates under common control); signed statement {jurisdiction, client-IP retention, other Ratatoskr roles held}; durable rollback-protected state attestation; co-signing history of release-log heads (start date) | Listed only if it meets all six curation terms (§5 / §6) **and** has already co-signed release-log heads for 30 days. Never a release signer or the release log's operator. Removed on proven equivocation. |
| Witness co-signing policy | published, uniform rate-limit and refusal policy | Applies uniformly to every deployment that registers its log keys (not per-witness discretion). |
| Deployment log-key registration | deployment; log keys; registered-with witness | After registration, the witness co-signs every witnessed head of that deployment under the uniform policy. |
| Witness list | version n; members; k; signatures | **Genesis list**: ≥ three operators meeting the curation terms; embedded in the installer; authenticated directly by the release-signing threshold. **Later list n+1**: takes effect only when logged with k co-signatures from list n. If fewer than k of list n survive, only a re-pinned installer can replace it. |
| Head co-signature (client view) | head; witness; signature; timestamp | Clients count **actual, timely** co-signatures from **independent** witnesses, never listed entries. |

Rationale facts that shape tests: the pool gives a deployment with no peers its k witnesses without bending §7.6, and peers let an org avoid the pool; the installer's pinned root is the only anchor every client already trusts; three proven co-signers keep the §3.9 default of 2 of 3 with one outage tolerated.

### 2.3 A3 — Independent verifier (V) supply

| Entity | Fields | Invariants |
|---|---|---|
| Independent V | operator; source ∈ {curated pool, peer org}; signed independence statement; (pool) availability commitment; (pool) signed statement of what a V sees | Pool Vs meet all witness curation terms **plus** an availability commitment **plus** a signed statement of what a V sees (never values, policies, or destinations). |
| Independence statement (shared by V and witness roles) | controlling entity (affiliates under common control merged); administrators; hosting account; state backend; infrastructure operated | One independence test for both roles. No counted V or witness may share any of {controlling entity, administrators, hosting account, state backend} with another counted V or witness, or with the host or custodian operator. None may run on infrastructure that any of them operates. Parties that share any of these count once, in one role. |
| V quorum | n_ind; k_ind | k_ind > n_ind/2, n_ind ≥ 1 (xref §3.9 row). Named default: one operator-run V under the labeled bootstrap exception. Recommended independent set: three Vs from three operators (2 of 3, one outage tolerated). A single independent V is allowed with no outage tolerance. |
| Hardware monotonic counter binding | vendor root (pinned); device-unique identity; binding log entry in the witness-anchored log; final-value attestation of retiring counter (on rebinding) | Qualifies only if all four conditions hold (§6 A3-HW). Replacement/migration/reprovisioning is a witnessed rebinding; budget history before the rebinding is labeled unverified unless the retiring counter attests its final value. |

Rationale facts that shape tests: T-VSET-EQUIV is defeated only by witnesses independent of the V operators, so independence must be tested on anything that would let one compromise satisfy both quorums (hence one test across every counted V and witness, replacing role separation by declared operator); and a counter resists rollback only if a replacement can be told apart from the original (hence the pinned device identity behind witnessed rebinding, so a fresh counter under the same vendor root is detected instead of accepted).

### 2.4 A4 — Oblivious relay supply

| Entity | Fields | Invariants |
|---|---|---|
| Relay | operator; infrastructure; source ∈ {curated pool (stateless add-on for witness operators), peer org, release-channel signed default relay list, org signed configuration, hand-entered} | The **fetching client**, never the broker, picks the relay, and only from the release channel's signed default relay list or its own org's signed configuration. |
| Relay label | `user-set` (hand-entered; never earns the oblivious label); oblivious; direct-fetch-equivalent (declared operator or infrastructure is the target host's, or declares none) | A `user-set` relay never counts as oblivious separation. |
| User relay setting | choice among allowed relays; or relaying off | May only choose among signed-list/org-config relays or turn relaying off. |
| Gateway key configuration (OHTTP, xref §22.3) | broker; UTC day; exactly one gateway; exactly one key configuration; published-before (must precede the day's start); source = broker's witnessed operator statement (§3.8 xref) | One configuration per broker per UTC day, published before that day begins. Client uses only the current day's configuration, read from a witnessed head no older than `kt-max-staleness`; rejects any other. A revocation, or a second configuration for the same day, suspends oblivious fetch to that broker until the next day. |
| Deployment gateway registration with a relay | deployment; relay; accepted? | Named default: no relay until a curated or peer relay accepts the registration; after acceptance, native clients use the relay by default. |

### 2.5 B1 — License

| Entity | Fields | Invariants |
|---|---|---|
| Ratatoskr-authored code license | `Apache-2.0 OR MIT` | Applies to every crate, binary and artifact the project ships, including `rtk-gateway`, `rtk-calls`, and the first-party frontend. No network-use copyleft. |
| Artifact license bundle | artifact; full dependency tree (Cargo **and** non-Cargo); per-dependency license; complete license and notice set; MPL-2.0 component sources availability | Third-party code keeps its own license under §22.1 (xref), enforced on each artifact's full dependency tree whether or not it comes from Cargo. Every artifact carries that tree's complete license and notice set and makes the source of any MPL-2.0 component available as that license requires. |
| Contribution | DCO sign-off | Same terms (`Apache-2.0 OR MIT`); DCO sign-off; no CLA; no copyright assignment. |

### 2.6 B2 — Reference gateway `rtk-gateway`

| Entity | Fields | Invariants |
|---|---|---|
| `rtk-gateway` component | own crate; own binary; own process set (including its own custodian); own version line; own §22.4 record; own §23.2 evidence manifest | Separate native component. Built only on the public SDK with no private hooks, with the SDK core linked into its own build; never depends on a local `rtkd` at run time. Threshold-signed and logged through §7.8. |
| Gateway evidence manifest | exact build hash; capabilities `reach.r1` and the gateway's instruction pages; names of the broker and endpoint builds it was rehearsed against | `reach.r0` and `reach.r2` stay in the core (broker/endpoint) manifests, because brokers and endpoints serve them. No pinned compatibility tuple: components interoperate by capability identifier, not product version (§23.4 xref). |
| Operator-and-infrastructure declaration | operator; infrastructure | Required before start; **no default**. (xref §17.4: a gateway whose operator or infrastructure is the host's, or that declares none, is host-operated.) |

### 2.7 B3 — Frontend project

| Entity | Fields | Invariants |
|---|---|---|
| Reference frontend project | own review record; own evidence manifest | First-party, separate project, built by the Ratatoskr maintainers. |
| Mobile apps | iOS (SwiftUI) and Android (Jetpack Compose) over the SDK's C ABI | Ship first, together. Each install is a separate device of the human (CC-1). |
| Ceremony signature | typed decision; rendered output; digest of what was rendered; device signature; hardware-keystore key requiring user verification | Binding rests on the reviewed app rendering the typed decision and signing the digest of what it rendered. The hardware-keystore UV key is defense in depth, **not** the binding. |
| Frontend build release record | reproducible build; threshold signature; §7.8 log entry; store operator (if store-delivered) | Logged before store submission. A store-delivered build counts as native, with the store operator named in its release trust. If the host also runs the store: "release trust: same party as host". |
| Release sequence | 1: §20.1 ceremony client alone (every listed decision class together with the §20 answers each decision displays); 2: messaging; 3: desktop | — |

### 2.8 B4 — Calls `rtk-calls`

| Entity | Fields | Invariants |
|---|---|---|
| Media plane | ICE; DTLS-SRTP on each hop; RTP/RTCP carrying RFC 9605 SFrame payloads; Opus audio (first), video (later) | Implemented through the sans-IO `str0m` crate. Always through a forwarder that endpoints dial out to; **never** peer to peer. |
| `rtk-calls` component | endpoint media process; reference forwarder; own release line; review record; evidence manifest; §7.8 signing | Separate from `rtkd`. |
| `rtkd` call responsibilities | call operations; MLS-exporter key derivation | Passes per-epoch SFrame keys to the media process over authenticated local IPC. |
| Hidden speaking mode (per call) | mode flag; participant cap (from measured bandwidth) | Every endpoint (speaking, silent or muted) sends packets whose size and timing depend only on the call clock and network feedback; Opus constant bitrate, no DTX, no marker bit, header extension or RTCP field that varies with voice. Every endpoint receives every stream. Only endpoints that send this way may join. Above the cap, joins are refused (mode never switched). Video joins only once it passes the same check. |
| Hidden-mode evidence | harness run: speaking vs silent senders, identical network conditions, traces at the forwarder | Traces must be identical. |

### 2.9 C1 — Operational defaults (see §5 for the full table)

| Entity | Fields | Invariants |
|---|---|---|
| Space lifetime ceiling C | per space | Spaces whose policy enables a burn trigger default to C = 90 d. Other spaces get no default ceiling. A default trigger longer than C requires raising C explicitly. |
| Request lifecycle windows | dispute window D = 30 d; `acceptance-deadline` = 14 d | Evidence reaches dispute-close by the request deadline + 44 d. |
| Disclosure-ledger entry detail (xref §7.10) | object ID; path; recipient class; host-operated flag; time; **sealed detail** {sink identities, URLs} under a per-entry data key | Per-entry data key kept **outside the journal**. `ledger-detail-retention` = 90 d counted from the later of the entry's final state and the end of its exposure (link expiry or revocation). |
| Day-cohort key | UTC day (retention-end day) | When an entry's retention end is fixed, its per-entry data key is re-wrapped under the key for that end's day cohort; the cohort key is destroyed when the day ends. |
| Link serving lifetime | level; default; max | See §5. Drop boxes take their level's values. Every serving expiry is capped at the earliest included message or file time limit and at the remaining ceiling. Checked at every online redemption (§13.8 xref). Not §3.9 capability-token lifetimes. |
| Webhook attempt clock | absolute 20 s deadline; connect+TLS 5 s | Request upload and response status share the remaining time. (The former separate 15 s post-request clock is dropped.) |
| Retry schedule | full-jitter exponential backoff; base 5 s; doubling; cap 1 h; horizon 24 h | Then dead-letter; manual redrive window 7 d after dead-lettering. |
| Webhook registration challenge | re-verification cadence | Every 7 d and at every signing-key rotation, starting 24 h before lapse; deliveries pause only once verification has lapsed. |
| Bundle | ≤ 256 MiB; ≤ 100,000 items; ≤ 256 QR parts per sequence; 10-minute reassembly timeout | `rtk bundle export` splits a larger export into numbered bundles within those limits. |

### 2.10 C2 — `Q_L` upper bound

| Entity | Fields | Invariants |
|---|---|---|
| Lineage ℓ (xref §7.11) | H_ℓ = the lowest H of any version ever registered to ℓ; spent_ℓ (bits released through charged channels, leak ledger); Q_L; open reservations; unspent slices; tier ∈ {H, M, L}; guarantee status ∈ {available, paused, unavailable} | L_ℓ = max(0, min(48, H_ℓ − M)). Q_L ≤ L_ℓ. Shipped default Q_L = L_ℓ (48 bits for Tier H at M = 80; H_ℓ − M for Tier M; 0 for Tier L). A deployment or creator may set Q_L lower, never higher. Q_L never rises. |
| Registered version | lineage; H; independence (R-IND′ or not) | A non-independent version with H < spent_ℓ + M is refused registration with `bound-violated:Q_L`. |
| Handle display (secret) | actual bound 2^(spent_ℓ − H_ℓ) when guarantee unavailable | Labels withdrawn when unavailable. |
| Tier M rule (amended) | veiled declassification allowed "while spent_ℓ < Q_L" | Replaces "while L > 0"; glossary changed to match. |

### 2.11 C3 — PostgreSQL topology and journal store

| Entity | Fields | Invariants |
|---|---|---|
| Supported PostgreSQL majors | PostgreSQL 17 and every later community-supported major | Each must pass the evidence set; each dropped at its community end of life. |
| Reference HA layout | 3 PostgreSQL nodes, 3 failure domains; 1 primary + 2 synchronous standbys; `synchronous_commit = on`; Patroni 4+ strict quorum mode, watchdog on; 3-member etcd; `synchronous_standby_names = ANY 1 (…)` maintained by Patroni; data checksums on; `transaction_timeout` set on the broker role; 3 broker nodes connecting by multi-host `target_session_attrs=read-write`; pgBackRest WAL archiving to object storage for backup set B | CloudNativePG under equivalent settings is the Kubernetes form. |
| Managed PostgreSQL service | — | Qualifies only if it acknowledges a commit after it is durable in a second failure domain and never falls back to asynchronous replication. |
| Independent journal store | kind ∈ {second PostgreSQL cluster, object store} | PostgreSQL deployments default to a second PostgreSQL cluster in the same layout sharing **no** hosts, storage, credentials, etcd or backup repository with the primary. Object store is the supported alternative, selectable at install, and the default for SQLite deployments that configure one. |
| Object-store head record (per scope) | {position, generation} | Must support linearizable compare-and-swap. Succession advances the generation before the new holder sequences anything. Append commits only when CAS moves head (p − 1, g) → (p, g). Entries written put-if-absent count only once a committed head names them. |

### 2.12 D1 — Pairing (CPace)

| Entity | Fields | Invariants |
|---|---|---|
| CPace suite | draft-irtf-cfrg-cpace; ristretto255/SHA-512; pinned exact revision whose test vectors the implementation passes | — |
| Pairing code | ≥ 32 bits; state ∈ {live, burned} | Burns (and both sides are shown it) once an endpoint that has accepted a valid PAKE element under that code sees the run fail, abort, or time out. |
| Pairing session | sid (derived from fresh nonces from both endpoints); channel identifier / associated data binding both identity keys and roles, plus the suite and the pinned revision; two key-confirmation tags (one per direction) | Two-way key confirmation completes before admission. |
| §22.4 record for the PAKE implementation | — | None exists → outcome FAIL → pairing unavailable in this build. |

### 2.13 D2 — L3 credential

| Entity | Fields | Invariants |
|---|---|---|
| L3 read credential | generated 128-bit credential; carried only in the `Authorization` header | The only thing L3 gateway reads accept. |
| OPAQUE record (xref §4.11) | — | Confined to §4.11's two uses (a human's sign-in to a bridge or gateway web session; passphrase-based retrieval of an encrypted backup). A gateway web session signed in through OPAQUE never authorizes an L3 read by itself. |

### 2.14 D3 — `high-value` secrets

| Entity | Fields | Invariants |
|---|---|---|
| Secret flag `high-value` | set by creator or org policy | See rules in §6 D3. |
| Gate-minted expiring write credential | lineage (its own); `high-value` flag (inherited); lifetime | Lifetime within §3.9's bound for gate-minted authority (default 24 h, at most 7 d). |
| Write grant ceremony record (issuer offers no expiring credential) | grant (to an agent); §20.1 ceremony; signer = creator's controller | Each grant of that write to an agent needs one. Handle states "write side effects: reviewed, not tested (T-ORP-CHANNEL)". |

### 2.15 D4 — Pass-through (MRA-4) for agents

| Entity | Fields | Invariants |
|---|---|---|
| MRA-4 grant | (secret, agent, pinned destination); §20.1 ceremony; signature by creator's controller over `acknowledged: reveal-equivalent` | Off by default for agent principals. Counts as a reveal, not a use right. Never signed by a device key or an agent (including an agent that created the secret). Refused for `high-value` secrets. |
| Use-ledger / label entry | "revealed by equivalence to ⟨agent⟩" | Not limited to the destination. Persists until the value is rotated. |
| Terminology | §7.11 "S1 pass-through" → "S1 carry" | "pass-through" means only MRA-4. |

### 2.16 E1 — Bound-use adapter queue

| Entity | Fields | Invariants |
|---|---|---|
| Adapter queue (normative order) | 1 AWS SigV4 re-signer (S3 first grammar); 2 SSH and git over SSH; 3 GCP and Azure via one RFC 7523 assertion-exchange adapter with a profile per provider; 4 PostgreSQL (SCRAM-SHA-256); 5 git over HTTPS (one smart-HTTP grammar for every forge, GitHub first, twin comparison over the canonical object set); 6 npm, PyPI, OCI distribution, crates.io (install and publish granted separately); 7 CI runners (GitHub Actions first); 8 CA-pinning, non-TLS and off-network tools (routed per the table; no adapter work this wave) | Any adapter that passes review may be admitted out of queue order. |
| AWS service-model snapshot | pinned snapshot of AWS's published service models | Every request maps to its operation in the snapshot; unmodeled operations refused. |
| Credential-issuing taxonomy | reviewed; marks every operation that returns, mints or registers credentials or tokens (STS, IAM key and service-credential creation, ECR and CodeArtifact authorization tokens, and others of that kind) | Each marked operation is issuance-bound or refused. |
| Issuance-bound result | sealed results; placeholders to tool; lifetime cap = deployment's gate-minted setting (24 h default, ≤ 7 d) | — |
| SSH grant | default: git service commands on pinned repositories; optional separate grant labeled host authority (shells and other exec) | Port, agent and X11 forwarding always refused. SSH runs as a proxying MRA-1 client. |
| Adapter review status | built-unreviewed; reviewed | Built-unreviewed may enforce its grammar; its uses stay labeled reveal-equivalent (MRA-4) and need the creator's signed acknowledgment until review is recorded. |

### 2.17 E2 — Tested lists (tier C, R0, R1, R2)

| Entity | Fields | Invariants |
|---|---|---|
| Tier C listing | harness; version; build digest of installed artifact; tested envelope {locale, authentication mode, configuration profile the wrapper supplies, terminal mode}; date; threshold signature; release-channel log entry | Takes effect only as a dated record threshold-signed and logged in the release channel under §7.8 — including listings produced by automatic re-qualification. |
| Terminal mode (tier C envelope) | PTY owned by the wrapper; `TERM=xterm-256color`; fixed 120×40 geometry; bracketed paste on; no multiplexer | — |
| Tier C signature suite | idle-screen region; declared variable fields | Requires positive recognition of the idle prompt; refusal on partial input, permission or confirmation prompts, streaming output, and any unrecognized screen. Recognition matches the whole idle-screen region with declared variable fields, never a prompt substring. |
| Reach-class (R0/R1/R2) listing | harness/tool; class; mandatory success and failure cases (§17.4 xref) passed; date | Hosted-tool listings lapse 30 days after their last pass. |
| Examination order | Tier C: Claude Code and Codex CLI TUIs → (Grokbot, Muse, Dots if A1 finds PTY harnesses) → Gemini CLI, GitHub Copilot CLI, OpenCode, Aider. R0: Anthropic web fetch tool, OpenAI hosted web-search open-page action, Gemini URL context → Claude Code WebFetch, Gemini CLI web_fetch. R1: remote-MCP clients (Claude and ChatGPT connectors) and OpenAPI-action platforms against the reference gateway → n8n HTTP nodes. R2: Claude Code and Codex in no-install sandboxes. | No hosted fetch tool is assumed to be R1. Listed only after passing in the standing harness. |

### 2.18 E3 — Bridges

| Entity | Fields | Invariants |
|---|---|---|
| Platform order | email, Slack, GitHub, Discord, SMS, Microsoft Teams, then voice (once B4 exists) | Second wave: Matrix (mirror, plus an end-to-end-encrypted relay-sealed variant over matrix-rust-sdk through the review gate), then Telegram (notify and mirror). XMPP and IRC only as reviewed community bridges; IRC notify only. |
| Milestone notify-egress | keyless fixed-schema sender run by the recipient's own endpoint; no inbound path | Ships first, in platform order; never waits on an ingest/mirror milestone. |
| Milestone ingest/mirror | member bridge in mirror mode (+ relay-sealed for email); inbound path | Ships in platform order, only after its inbound path passes the harness for (1) its §17.3 ingest declaration, (2) identity mapping and ceilings, (3) replay window, (4) event-ID deduplication, (5) loop suppression. |
| Inbound transport | outbound-connection (IMAP IDLE or JMAP push; Slack Socket Mode; Discord Gateway), declared connection-authenticated; else I-1 | Outbound-connection used wherever the platform offers one. |
| GitHub bridge defaults | notify + ingest; mirror only into private repositories | — |
| Telephony provider | Telnyx reference; Twilio second provider profile behind the same interface | — |

### 2.19 E4 — Ingest adapters

| Entity | Fields | Invariants |
|---|---|---|
| Ingest adapter order | 1 generic Standard Webhooks verifier (asymmetric v1a preferred; symmetric v1 labeled as forgeable by the member); 2 GitHub; 3 Telnyx; 4 each bridge's inbound adapter with its E3 ingest/mirror milestone (Teams' Bot Framework JWT; Slack and Discord HTTP-mode signatures only for deployments that cannot use Socket Mode or the Gateway); 5 by measured demand: Sentry, PagerDuty, Stripe, Linear, GitLab | Static-shared-token-only providers come after every signed one. |
| Sender profile | signature scheme and secret holder; event-ID field; freshness rule; retry-and-redrive horizon; source ∈ {sender's own signed profile, reviewed per-provider record} | The generic verifier covers a sender only together with such a profile. Ratatoskr deployments publish one with their egress. |
| Ingest registration | profile; dedup retention; label | If no horizon is fixed: full dedup retention (default 30 d, never below the §3.9 bound) and label "retry horizon unknown". A registrant's declaration alone never shortens dedup retention. |
| Dedup key | derived only from bytes the provider's signature covers | If the provider's event ID lies outside its signature, key = hash of the signed body. |

### 2.20 E5 — Shortener

| Entity | Fields | Invariants |
|---|---|---|
| Shortener adapter | kind (shlink reference; others) ; listing ∈ {listed for shared operator use, listed for own-instance only, unlisted} | shlink is the only reference adapter (only shortener tested in the standing harness). Others attach through the same create/delete interface and are labeled unlisted until they pass the same conformance cases. |
| Operator shortener attachment | base URL in deployment configuration; per-principal author-only API key | Endpoint holds the key as a sealed secret and uses it via a bound shlink adapter. |
| shlink version listing | version; conformance result for server-enforced ownership | Listed for shared operator use only if a key cannot look up, list, edit, delete or read visit data for a URL created under another key. A failing version is listed only for a principal's own instance. |

### 2.21 F1 — Controller separation

| Entity | Fields | Invariants |
|---|---|---|
| Product floor | — | No space or org can lower it (§6 F1). |
| Template floor | applies to built-in multi-party templates `team`, `swarm`, `incident`, `community`, `forum`, `announce`; floor rights list | Any space may raise it; may lower it only by a sequenced, labeled policy change. |
| Floor rights list | `invite`, `admit`, `declassify`, `spend`, `secret:share`, `bridge:attach`, `webhook:register`, `link:create` above L0, `role:create`, `role:edit`, `space:admin` | Holder needs CC-1 or CC-2 and at least two controller keys. |
| Controller-set class | computed | "A set's class being that of its weakest key subset that can meet its lowest use threshold." |
| Default controller set (org-managed agent) | K1: per-agent key in the org's HSM-backed approval service; K2: named accountable operator's own device or hardware key (CC-1); K3: offline org recovery key (set changes and vetoes); change threshold 2; use thresholds {routine: 1, high-risk: 2} | None of the keys is ever generated on or importable to the agent's host. K1 signs nothing beyond the reviewed default manifest until a named org approver completes a ceremony in it. |
| Statement classification | routine; high-risk | See §6 F1. |
| Objection window | 72 h default; ≥ 24 h (§3.9 bound) | Applies to a high-risk statement signed by one key; broadcast and vetoable exactly like a controller-set change; statement has no effect during it. |

### 2.22 F2 — Custodian floor and conformance

| Entity | Fields | Invariants |
|---|---|---|
| Secret capability evidence | declared kind; operations its policy allows; destinations; issuer-reported scope (read at ingest by a reviewed adapter); creator's declaration that the issuer permits minting | Any one showing decryption-key or authority-minting capability puts the secret under the SC-1 hard floor. |
| Secret kind display | kind; basis ∈ {corroborated, "creator-declared"} | Shown as creator-declared when nothing else corroborates it. |
| Same-host-custody acknowledgment | creator's signed `acknowledged: same-host-custody`; shown on the handle | Lowers SC-1 → SC-2 only for `signing-key`, `ssh-key`, `certificate`, and anything tagged `production` (by creator or creating org's policy, e.g. by pinned destination). |
| Custodian conformance statement template | capability-identified schema; versioned; in the signed release; authored by the project's security maintainers | — |
| Custodian conformance statement | template version; exact build digest; declared constructions; signer = whoever ships the agent runtime or custodian; digest bound into the custodian key's KT entry | Earns a class only when every declared construction matches a §17.5 row and passes the §21.2 harness on that platform, reproducibly from that build. An unlisted construction reports the next lower class until reviewed into the table. |
| Custodian class display | class (SC-1/SC-2/SC-3); basis ∈ {`attested`, `declared`} | `attested` only while a current attestation, verified against a vendor root the deployment pins, binds the deployed custodian key to that build's measured code or to non-extractable hardware; `declared` otherwise. A creator's policy may require `attested`. |

### 2.23 F3 — Reference consent manifest for agents

| Entity | Fields | Invariants |
|---|---|---|
| Reference manifest | shipped by the project in the signed release; concrete rules (§6 F3) | Every org's default agent manifest starts from it. Contains no bridge opt-ins. |
| Org manifest version | author; reviewer = org's security owner (≠ author, except one-admin org self-review labeled as such); approval ceremony; review date; diff against reference listing every loosening | — |
| `allow` rule | expiry ≤ 30 d; re-issue source version; re-issue time | Re-issued by the org approval service only from a version reviewed within the last 90 days; otherwise lapses and falls back to `deny` or `ask` default. |
| Agent bridge opt-in rule | names exactly one attachment; expiry ≤ 30 d; signed in a CC-1 or CC-2 ceremony | Never names a whole platform. |

### 2.24 F4 — Handle namespace

| Entity | Fields | Invariants |
|---|---|---|
| Handle | `name@org`; normalized form (PRECIS UsernameCaseMapped); UTS #39 confusable skeleton; status ∈ {unissued, reserved, issued, retired}; principal ID binding | Never bound to a different principal once issued. Org part verified against the issuing org's root. Never moves between orgs. |
| Reservation list | org; names in its own namespace | Identity-authority refusal list; never written to KT; resolves exactly like an unissued name. An org may reserve none outside its namespace. |
| Retired handle | KT history entry; optional forward (opt-in, ≤ 90 days) | Resolves to `handle-retired`. Permanent. |
| Rename event | old handle; new handle; initiator ∈ {principal's controller, org ("renamed by ⟨org⟩")} | Keeps principal ID, keys, roles, spaces; appears as an event in every shared space. |
| Successor attestation | old principal (org A); new principal (org B); signed by both controller sets | Two-way. Shown as a statement, never as carried-over authority or membership. |
| Cross-org forward | published by old org; principal opt-in; ≤ 90 days | — |

---

## 3. Typed operations

Outcome strings are exact where the PRD gives one. Where the PRD requires a typed refusal but gives no exact string, this is said explicitly and a name is suggested as **[impl note]**.

### A1

**OP-A1-1 `classify-assistant` (tested-list run).** Inputs: assistant id; dimension(s); suite run (naive-agent suite, §17.4 xref) and wake probe, executed through the assistant's own user-facing tools. Preconditions: the reference gateway and the naive-agent suite exist. Outcomes: pass → record class with date; failed check → record "not shown (date)" (never "none"); timeout/outage/gateway fault → the operation fails closed, classification unchanged.

**OP-A1-2 `serve-assistant` (floor enforcement).** Inputs: request from an `unexamined` or demoted assistant. Outcomes: R0 material served; requests for a delegate credential, sealed content, posting, claims, or secret use are refused (**[impl note]** reuse `unsupported-for-reach-class` from §6.5/§17.4); no wake trigger is registered; enforcement reported as X0.

**OP-A1-3 `record-contract-violation`.** Inputs: gateway-observed violation in the assistant's own request. Effect: assistant drops to the floor on all dimensions; its delegate credential is revoked until it passes again. Violations not in the assistant's own requests, and availability failures, do not demote.

### A2

**OP-A2-1 `witness-cosign-release-head`.** A listed witness co-signs release-log heads over C2SP tlog-witness (verifies consistency with last co-signed head, xref §7.6).

**OP-A2-2 `register-deployment-log-keys`.** Inputs: deployment log keys. Effect: the witness co-signs every witnessed head of that deployment, subject to its published, uniform rate-limit and refusal policy. Outcome on refusal: per the published policy (PRD names no string; **[impl note]** `witness-refused:<policy-clause>`).

**OP-A2-3 `list-witness-operator`.** Actor: release signers. Preconditions: all six curation terms met; ≥ 30 days of co-signing release-log heads. Otherwise not listed.

**OP-A2-4 `publish-witness-list`.** Genesis: embedded in installer, authenticated by the release-signing threshold, ≥ 3 operators. Later: list n+1 takes effect only when logged with k co-signatures from list n; if fewer than k of list n survive, refused except via a re-pinned installer.

**OP-A2-5 `accept-head` (client).** Counts actual, timely co-signatures from independent witnesses (independence under A3's single test), never listed entries; accepted iff count ≥ k (xref §3.9: k ≥ 2, default 2 of 3). Else KT `stale` (xref §7.6/§7.7).

**OP-A2-6 `remove-witness`.** Trigger: proven equivocation. Effect: removal from the list (via a later logged list).

### A3

**OP-A3-1 `count-independent-set`.** Inputs: signed independence statements of every counted V and witness, plus host and custodian operator facts. Effect: parties sharing any of {controlling entity (affiliates merged), administrators, hosting account, state backend}, or running on infrastructure any of them operates, count once, in one role. Output: n_ind, witness count.

**OP-A3-2 `v-quorum-authorize`.** Accepts iff signatures from k_ind > n_ind/2 independent Vs, or a qualified hardware counter. Bootstrap (one operator-run V): dependent guarantee unavailable and labeled (xref §3.9).

**OP-A3-3 `bind-hardware-counter` / `rebind-hardware-counter`.** Preconditions: attestation under a pinned vendor root; device-unique identity recorded in the witness-anchored log at binding. Rebinding (replacement, migration, reprovisioning) must be witnessed; pre-rebinding budget history labeled unverified unless the retiring counter attests its final value. A fresh counter under the same vendor root that is not a witnessed rebinding is detected, not accepted.

### A4

**OP-A4-1 `select-relay` (client).** Candidates only from the release channel's signed default relay list or the org's signed configuration; user may choose among them or turn relaying off. Broker-supplied relays are never used. Hand-entered → labeled `user-set`, not oblivious. Relay whose declared operator/infrastructure is the target host's, or declares none → counted as a direct fetch.

**OP-A4-2 `fetch-gateway-key-config`.** Source: broker's witnessed operator statement only. Accept iff: it is for the current UTC day; it was published before the day began; exactly one gateway and one key configuration for that day; read from a witnessed head no older than `kt-max-staleness`. Otherwise reject. Revocation or a second same-day configuration → oblivious fetch to that broker suspended until next UTC day.

**OP-A4-3 `oblivious-fetch`.** If unavailable (no relay accepted the registration, suspended, user turned off, etc.) the client fetches directly only after stating that the host sees the fetch IP; never silently. (PRD gives no exact statement string; **[impl note]** label `direct-fetch: host sees fetch IP`.)

### B1

**OP-B1-1 `license-gate` (CI/release).** For each artifact: compute full dependency tree (Cargo and non-Cargo, e.g. frontend package managers); every dependency's license within §22.1; emit complete license and notice set into the artifact; publish MPL-2.0 component sources as the license requires. **OP-B1-2 `dco-check`**: every contribution carries a DCO sign-off; no CLA.

### B2

**OP-B2-1 `rtk gateway` (install/update).** Same verify-before-install path native clients use: verify threshold signature and release-log inclusion with witness co-signatures (xref §7.8); refuse rollback without a downgrade statement. **OP-B2-2 gateway start.** Precondition: operator-and-infrastructure declaration recorded. Otherwise refuses to start (no default). PRD gives no string; **[impl note]** `gateway-declaration-required`.

### B3

**OP-B3-1 `complete-ceremony` (frontend).** Render typed decision with normative wording; sign the digest of exactly what was rendered with the device key (and hardware-keystore UV key as defense in depth). **OP-B3-2 ceremony from desktop/CLI** where an agent can reach the human's session: completes only on a device that shows the decision itself on a display that agent cannot drive; otherwise the caller gets `ceremony-required` with a proposal ID (xref §20.1).

### B4

**OP-B4-1 call operations in `rtkd`** (start/join/leave etc., xref §6.14) + `derive-sframe-key(epoch)` via MLS exporter; `hand-off-key` to the media process over authenticated local IPC. **OP-B4-2 `join-call` (hidden speaking mode).** Preconditions: endpoint sends in the voice-independent way (Opus CBR, no DTX, no voice-varying marker bit/header extension/RTCP field); current participants < measured-bandwidth cap; media is audio (video only once it passes the check). Outcomes: join; refused (PRD gives no string; **[impl note]** `call-hidden-mode-nonconforming`, `call-participant-cap`). Never switches the mode to admit a join. **OP-B4-3 peer-to-peer connection**: never established; always via a forwarder the endpoints dial out to.

### C1

**OP-C1-1 `set-space-ceiling` / create space with burn trigger.** Default C = 90 d when the policy enables a burn trigger. A default trigger longer than C requires explicitly raising C.

**OP-C1-2 `create-request`.** If the acceptance contract requires independently reproducible evidence and evidence would burn before dispute closure (deadline + 14 d + 30 d > remaining C or earlier end of a required file): reject with `burn-conflicts-acceptance-contract` (xref §8.4). With C = 90 d, a request deadline ≤ 46 d without earlier evidence expiry never hits it.

**OP-C1-3 `create-link`.** Lifetime ≤ level max (table §5); default applied when unspecified; serving expiry capped at the earliest included message or file time limit and the remaining ceiling. L1/L2 join and enrollment tickets remain `once`. Exceeding max: refused (PRD gives no string here; **[impl note]** `bound-violated`-style naming is reserved for §3.9 bounds, so use a distinct `link-lifetime-exceeds-max`).

**OP-C1-4 `redeem-link` (online).** Serving lifetime checked at every online redemption (§13.8 xref).

**OP-C1-5 `auto-reply`.** Agent endpoint stops automatic replies at chain depth 8 (`max-auto-reply-depth`) and asks its controller; chains whose depth can't be verified: at most 4 automatic replies per sender per thread per 24 h.

**OP-C1-6 `webhook-attempt` (egress).** Absolute 20 s deadline from start; connect + TLS ≤ 5 s (miss = pre-send failure, retried); upload + response status within remaining time; response body read ≤ 64 KiB. Event payload ≤ 1 MiB (attachments only as handles); oversize message skipped and reported, never truncated. Ping ≤ 4 KiB.

**OP-C1-7 `retry` / `dead-letter` / `redrive`.** Full-jitter exponential backoff from 5 s doubling to 1 h cap, horizon 24 h → dead-letter. Manual redrive allowed for 7 d after dead-lettering (after that refused).

**OP-C1-8 `ingest-accept`.** Acknowledge within 3 s; durable accept first, then processing. Body ≤ 1 MiB, or ≤ 25 MiB where the adapter declares it. Signature freshness 5 min.

**OP-C1-9 `register-sink`.** Sink URL ≤ 2,048 characters. E2 registration requires the sink to keep event IDs longer than horizon (24 h) + redrive window (7 d) (xref §10.2).

**OP-C1-10 `challenge-reverify`.** Every 7 d and at every signing-key rotation, starting 24 h before lapse; deliveries pause only once verification has lapsed.

**OP-C1-11 `rtk bundle export` / import.** ≤ 256 MiB, ≤ 100,000 items, ≤ 256 QR parts per sequence, 10-minute reassembly timeout; larger export split into numbered bundles within limits.

**OP-C1-12 ledger-detail expiry.** On retention end fixed: re-wrap entry data key under day-cohort key; at end of that day destroy the cohort key.

### C2

**OP-C2-1 `set-QL`.** Allowed only if new Q_L ≤ current Q_L ≤ L_ℓ (lower only, never higher, never rises). **[impl note]** refusal outcome `bound-violated:Q_L` (consistent with §3.9's `bound-violated:⟨parameter⟩`).

**OP-C2-2 `register-version(ℓ, H)`.** If non-independent and H < spent_ℓ + M → refused with `bound-violated:Q_L`; may enter only as an independent replacement (R-IND′, new lineage). If accepted with H < H_ℓ (a lowering of H_ℓ) → ℓ's charged releases pause with `bound-violated:Q_L` until open reservations resolve and unspent slices are durably shrunk to the new cap (new L_ℓ, Q_L).

**OP-C2-3 `revise-H(ℓ, version, H')` (downward; re-arrival with lower H, or corrected estimate, T-ENTROPY).** If H' < spent_ℓ + M → ℓ's guarantee becomes unavailable (§3.2), and with it the recovery bound of every slot where ℓ is live; labels withdrawn; operations that need them fail with `bound-violated:Q_L`; the handle shows 2^(spent_ℓ − H_ℓ); only R-IND′ restores a guarantee. If spent_ℓ + M ≤ H' < H_ℓ → this is still a lowering of H_ℓ ("Any lowering of H_ℓ"), so ℓ's charged releases pause with `bound-violated:Q_L` exactly as in OP-C2-2 until open reservations resolve and unspent slices are durably shrunk to the new cap.

**OP-C2-4 charged release.** Allowed only while spent_ℓ + charge ≤ Q_L and guarantee not paused/unavailable; Tier M veiled declassification only while spent_ℓ < Q_L.

### C3

**OP-C3-1 `journal-append(scope, entry)`.** Commits only when CAS moves the head from (p − 1, g) to (p, g). On generation mismatch or position mismatch the append fails (xref §6.5 outcome `fenced`). Put-if-absent writes count only once a committed head names them.

**OP-C3-2 `succession(scope)`.** Advance the generation in the head record before the new holder sequences anything.

**OP-C3-3 `install-select-journal-store`.** Choose second PostgreSQL cluster (default for PostgreSQL deployments) or object store; validate the object store's four conditions; refuse a store lacking linearizable CAS on the head (put-if-absent alone does not qualify).

### D1

**OP-D1-1 `rtk pair`.** In this build: refuses with a typed outcome naming the missing §22.4 record; the pairing capability is not advertised (xref §23.4); pairing codes entered through a bridge are also unavailable. PRD gives no exact string; **[impl note]** `capability-absent` (§6.5) with detail `pairing.cpace: no §22.4 record`.

**OP-D1-2 CPace run (specified; enabled only once a §22.4 record exists and the flow passes the review gate).** sid from both endpoints' fresh nonces; CI/AD binds both identity keys and roles, suite, pinned revision; two-way key confirmation with distinct per-direction tags before admission. Malformed messages (undecodable, invalid or identity element, wrong suite/revision/sid) → dropped without burning. After an endpoint has accepted a valid PAKE element under the code, any failure, abort or timeout → code burned, shown to both sides.

### D2

**OP-D2-1 `gateway-L3-read`.** Accept only the generated 128-bit credential in the `Authorization` header. An OPAQUE-signed-in web session alone → refused. (xref §17.4: a credential in a URL is rejected and never logged.)

### D3

**OP-D3-1 `use-high-value-secret`.** Bearer read with twin available → twin-gated on every call. Write, twinless read, or read dropped out of MRA-2 by persistent mismatch → `charged` under ≤ Q_L. Key-bound MRA-1 → neither. Pass-through → refused. Budget spent → use sealed until value replaced under R-IND′.

**OP-D3-2 `high-value-bearer-write`.** Where the issuer offers expiring credentials: mint one at the gate (lifetime within §3.9 gate-minted bound; inherits `high-value` under its own lineage) and use it instead of the value. Where it offers none: each grant of that write to an agent requires a §20.1 ceremony signed by the creator's controller; handle states "write side effects: reviewed, not tested (T-ORP-CHANNEL)".

### D4

**OP-D4-1 `grant-pass-through(secret, agent, pinned destination)`.** Requires a §20.1 ceremony in which the creator's controller signs `acknowledged: reveal-equivalent`. Refused if signed by a device key or an agent (including an agent that created the secret); refused for `high-value` secrets. Effect: use ledger and label record "revealed by equivalence to ⟨agent⟩" until rotation; the gate delivers the value only toward the pin.

### E1

**OP-E1-1 `aws-resign(request)`.** Map to operation in pinned snapshot; not found → refused. Marked by taxonomy → issuance-bound (sealed results, placeholders, lifetime ≤ gate-minted setting) or refused. Other modeled ops → pass-through, labeled MRA-4.

**OP-E1-2 `ssh-proxy(command)`.** Git service commands on pinned repositories → allowed (MRA-1 proxying client). Shell/other exec → only with a separate grant labeled host authority. Port, agent, X11 forwarding → always refused. SSH commands that return tokens → same rule as AWS token ops (issuance-bound or refused).

**OP-E1-3 `pg-connect`.** Sidecar performs SCRAM-SHA-256; no cleartext or MD5 fallback (refuse if server requests them). Tier-L passwords follow §7.11.

**OP-E1-4 registry ops.** npm/PyPI/OCI/crates.io: install and publish granted separately.

**OP-E1-5 `use-unreviewed-adapter`.** Grammar enforced; uses labeled reveal-equivalent (MRA-4); requires the creator's signed acknowledgment.

### E2

**OP-E2-1 `tier-c-launch`.** Wrapper launches the harness into the envelope and verifies the build digest; on any mismatch falls back to tier D/E.

**OP-E2-2 `tier-c-inject`.** Only on positive whole-region recognition of the idle screen with declared variable fields; refuse on partial input, permission/confirmation prompts, streaming output, unrecognized screen (including unpinned variance: remote feature flags, account notices, update banners). Receipt `written-to-pty` (xref §17.1).

**OP-E2-3 `publish-listing`.** Takes effect only as a dated record threshold-signed and logged in the release channel under §7.8 (also for automatic re-qualification). Hosted-tool listings lapse 30 days after their last pass.

### E3

**OP-E3-1 `ship-milestone`** (release gate). notify-egress may ship independently; ingest/mirror requires its harness pass on the five inbound checks. **OP-E3-2 `bridge-inbound-connect`.** Use outbound-connection transport where offered, declared connection-authenticated; else I-1. **OP-E3-3 GitHub mirror target.** Private repositories only.

### E4

**OP-E4-1 `register-ingest(profile)`.** Requires a sender profile (sender's signed profile or reviewed per-provider record) for the generic verifier to cover a sender. No horizon → full retention + "retry horizon unknown". Registrant declaration cannot shorten retention.

**OP-E4-2 `verify-ingest-event`.** Standard Webhooks v1a (asymmetric) preferred; v1 (symmetric) accepted but labeled as forgeable by the member. Event with signed creation time older than dedup retention → refused. Dedup key from signed bytes only (hash of signed body if event ID is unsigned).

**OP-E4-3 `publish-egress-sender-profile`.** Ratatoskr deployments publish a signed sender profile with their egress.

### E5

**OP-E5-1 `shorten(long_url, expiry, max_visits, tags)` / `delete(short_url)`** (interface xref §13.7). Caller: endpoint only (native client, daemon, gateway acting for delegates); never the broker. Instance: principal's own or operator's (base URL from deployment config; per-principal author-only API key held as a sealed secret, used through a bound shlink adapter; agents never see the key). **OP-E5-2 `shlink-conformance`.** Five cross-key checks (look up, list, edit, delete, read visit data) must all be refused by the server for shared listing.

### F1

**OP-F1-1 `count-approval`.** If the registry entry requires a human: counts only when a human signs in a ceremony with their own CC-1 or CC-2 key; service key → never counts; CC-3 key → `separation-required` (not a labeled pass).

**OP-F1-2 `reveal: controller`.** Displays only on a human controller's CC-1 device; never on the agent's host.

**OP-F1-3 `grant-floor-right`.** Holder of a template-floor right needs CC-1 or CC-2 and ≥ 2 controller keys (class computed from weakest qualifying subset).

**OP-F1-4 `lower-template-floor`.** Only by a sequenced, labeled policy change.

**OP-F1-5 `sign-controller-statement`.** Routine (1 key): applying or re-issuing, unchanged, an org version or rules from it whose review ceremony in the last 90 days the endpoint verifies (bridge opt-ins excepted); any approval or `ask` answer not high-risk. High-risk (2 keys): approvals and `ask` answers for operations that start an E3 effect or exercise a template-floor right; `reveal`; bridge opt-ins; external-key bindings; every other loosening or replacement. High-risk with 2 keys: normally operator's ceremony + approval service co-signature (service co-signs only within the reviewed version's stated bounds, or after a ceremony in it by a named org approver other than that operator). High-risk with 1 key: enters the objection window (72 h, ≥ 24 h), broadcast and vetoable exactly like a controller-set change; no effect during it.

### F2

**OP-F2-1 `ingest-secret`.** Refuse a declared kind that contradicts a recognizable key format; display kind as creator-declared if uncorroborated; evaluate capability evidence (5 indicators) to set the floor.

**OP-F2-2 `use-or-relay-secret`.** For SC-1-floor secrets: only bound uses at the custodian; refuse veiled, pass-through (MRA-4), and S3 delivery to an agent principal; refuse custodians below SC-1 regardless of acknowledgment. Floor checked against whichever custodian can open the envelope; rechecked at every relay hop (S1 carriers unaffected).

**OP-F2-3 `acknowledge-same-host-custody`.** Creator signs `acknowledged: same-host-custody` → SC-2 allowed for eligible kinds/tags; shown on the handle; a veiled use of such a secret counts as same-host custody.

**OP-F2-4 `publish-custodian-conformance`.** Fill template for exact build digest, sign, bind digest into the custodian key's KT entry. Class earned per §2.22; displayed `attested` or `declared`. Creator policy requiring `attested` refuses a `declared` custodian.

### F3

**OP-F3-1 `evaluate-agent-consent`** per reference rules (§6 F3). **OP-F3-2 `renew-allow-rule`** by the org approval service (only from a version reviewed ≤ 90 d; else lapse → fallback). **OP-F3-3 `approve-org-version`** (ceremony by the org's security owner ≠ author; one-admin self-review labeled). **OP-F3-4 `diff-against-reference`** (lists every loosening). **OP-F3-5 `create-agent-bridge-opt-in`** (one attachment; expiry ≤ 30 d; CC-1/CC-2 ceremony).

### F4

**OP-F4-1 `reserve-handle`.** Own namespace only; not written to KT. **OP-F4-2 `issue-handle`.** Normalize (PRECIS UsernameCaseMapped); refuse with `handle-unavailable` (names no other handle, gives no reason) when the UTS #39 skeleton matches an issued, reserved, or retired name in that org. **OP-F4-3 `rename-handle`.** By the org's identity authority at the request of the principal's controller or on the org's own initiative ("renamed by ⟨org⟩"); keeps principal ID, keys, roles, spaces; event in every shared space; old handle retired. **OP-F4-4 `resolve-handle`.** Exact match only (VRF-indexed KT, rate-limited per caller, xref §13.9); reserved → same as unissued; retired → `handle-retired` (+ forward if opted in and ≤ 90 d). **OP-F4-5 `retire-on-revoke/re-issue`** (§4.6). **OP-F4-6 `successor-attest`** (two-way, both controller sets). **OP-F4-7 `publish-cross-org-forward`** (old org, principal opt-in, ≤ 90 d).

---

## 4. State machines

### SM-A1 Assistant classification (per assistant, per dimension)

| From | Event | To |
|---|---|---|
| `unexamined` ("not yet examined"; floor applies) | suite + wake probe pass (dated) | passed(class, date) |
| `unexamined` | check fails | not-shown(date) ("not shown (date)"; floor applies) |
| not-shown(date) | later pass | passed(class, date') |
| passed(class, date) | gateway records a contract violation in the assistant's own requests | floor (delegate credential revoked) |
| floor (demoted) | passes again | passed(class, date') (credential may be reissued) |
| any | timeout / outage / gateway fault | unchanged (operation fails closed) |

### SM-A2a Witness operator

candidate → (meets 6 curation terms ∧ 30 days co-signing release-log heads) → eligible → (included in a logged list) → listed → (proven equivocation) → removed (via next logged list).

### SM-A2b Witness list chain

genesis (installer-embedded, release-threshold-authenticated, ≥ 3 operators) → list n → [logged with ≥ k co-signatures from list n] → list n+1. If fewer than k of list n survive: stuck → only re-pinned installer → new genesis.

### SM-A3 Hardware counter

unbound → (vendor-root attestation ∧ identity logged) → bound → (replacement/migration/reprovisioning) → witnessed rebinding → bound' with pre-rebinding history = verified iff retiring counter attests final value, else labeled unverified. Unwitnessed replacement → detected, not accepted.

### SM-A4 Oblivious fetch to a broker (per client)

| State | Condition | Behavior |
|---|---|---|
| no-relay (named default) | no curated/peer relay accepted deployment's gateway registration | direct fetch after stating host sees fetch IP |
| relay-default | relay accepted registration; native clients | oblivious fetch via relay chosen from signed lists |
| user-off | user turned relaying off | direct fetch after statement |
| suspended(day) | revocation, or second configuration for the same UTC day | direct fetch after statement until next UTC day → relay-default |
| config-rejected | config not current-day, not published before day start, or from witnessed head older than `kt-max-staleness` | not used; direct fetch after statement |

### SM-B2 Gateway process

installed (verified) → start requested → [declaration recorded?] no → refused to start; yes → running.

### SM-B4 Hidden-mode call join

request → [sender conforms?] no → refused; yes → [participants < cap?] no → refused (mode unchanged); yes → [video?] yes and video not passed check → refused; else → joined (receives every stream; sends voice-independent traffic).

### SM-C1a Request lifecycle timing (xref §6.5)

created (deadline d) → operationally closed → accepted | lapsed (at `acceptance-deadline` = 14 d) → dispute window D = 30 d → dispute-closed. Evidence reaches dispute-close by d + 44 d.

### SM-C1b Ledger entry detail

active (exposure live) → final state + exposure ended → retention end fixed (= later of the two + 90 d) → per-entry key re-wrapped under day-cohort key for retention-end day → day ends → cohort key destroyed → detail unreadable (structural fields remain; hash chain untouched; backups age out within B).

### SM-C1c Egress webhook delivery

| State | Event | Next |
|---|---|---|
| attempt-start | connect+TLS not done by 5 s | pre-send-failure → retry-scheduled |
| connected | upload + status not done by 20 s absolute | attempt-failed → retry-scheduled |
| connected | status received | delivered / attempt-failed per status |
| retry-scheduled | delay = full-jitter exp(5 s · 2^n, cap 1 h); 24 h horizon exceeded | dead-lettered |
| dead-lettered | manual redrive ≤ 7 d (rechecks everything `authorized` checks; burned message never redriven, xref §17.3) | attempt-start (same event ID) |
| dead-lettered | > 7 d | redrive refused |

### SM-C1d Sink challenge verification

current → (7 d cadence or signing-key rotation; re-verification starts 24 h before lapse) → re-verifying (deliveries continue) → success → current; failure past lapse → lapsed (deliveries paused) → success → current.

### SM-C2 Lineage guarantee

| From | Event | To |
|---|---|---|
| available | version registered with H ≥ spent_ℓ + M but H < H_ℓ (H_ℓ lowers) | paused (`bound-violated:Q_L` on charged releases) |
| available | downward revision of a registered H to H' with spent_ℓ + M ≤ H' < H_ℓ (H_ℓ lowers) | paused (`bound-violated:Q_L` on charged releases) |
| paused | open reservations resolved ∧ unspent slices durably shrunk to new cap | available (new Q_L ≤ new L_ℓ) |
| any | non-independent version with H < spent_ℓ + M | unchanged; registration refused `bound-violated:Q_L` |
| available/paused | downward revision of a registered H below spent_ℓ + M | unavailable (labels withdrawn; slot recovery bound unavailable for every slot where ℓ is live; handle shows 2^(spent_ℓ − H_ℓ)) |
| unavailable | — | terminal for ℓ; only R-IND′ (new lineage) restores a guarantee |
| available | spent budget (D3 high-value) | sealed until value replaced under R-IND′ |

### SM-C3 Journal head (per scope)

head (p − 1, g) → append CAS → (p, g) [commit]; CAS fails if generation ≠ g or position moved → append fails (deposed/duplicated sequencer). Succession: (p, g) → (p, g + 1) before new holder sequences.

### SM-D1 Pairing code (specified; unavailable in this build)

live → malformed message → live (dropped, no burn) ; live → valid element accepted → in-run → both confirmation tags verified → admitted (code consumed) ; in-run → fail/abort/timeout → burned (shown to both sides).

### SM-D4 MRA-4 grant

off (default) → ceremony with controller signature `acknowledged: reveal-equivalent` → granted(secret, agent, pin), label "revealed by equivalence to ⟨agent⟩" → value rotated → label cleared for the new value.

### SM-E1 Adapter review

built-unreviewed (grammar enforced; uses labeled MRA-4; creator's signed ack required) → review recorded → reviewed (admissible, even out of queue order).

### SM-E2 Listing

candidate → passes in standing harness → dated record threshold-signed and logged → listed → (hosted tool: 30 d after last pass without new pass) → lapsed; (tier C: digest/envelope mismatch at launch) → fallback D/E for that launch.

### SM-E3 Bridge platform

none → notify-egress shipped → (inbound harness passes all five checks) → ingest/mirror shipped.

### SM-F1 High-risk statement with one key

signed(1 key) → objection window (72 h; broadcast) → vetoed → void | window ends unvetoed → effective. During window: no effect.

### SM-F3 `allow` rule

active (expiry ≤ 30 d) → expiry → [org version reviewed within 90 d?] yes → re-issued (active) ; no → lapsed → fallback `deny`/`ask` default.

### SM-F4 Handle

unissued ↔ reserved (resolves identically to unissued) ; unissued → issued (normalized, skeleton clear) → retired (on rename, revocation, re-issue §4.6) [+ optional forward ≤ 90 d → forward expired]. retired is terminal; never re-bound.

---

## 5. Defaults & bounds

| Parameter | Value | Bound / note | Decision |
|---|---|---|---|
| Witness operator pre-listing co-signing | 30 days of release-log heads | Required | A2 |
| Genesis witness list size | 3 operators | First public release ships only once three form the list | A2 |
| Witness k of n | default 2 of 3 (one outage tolerated) | k ≥ 2 (xref §3.9) | A2 |
| V quorum | named default: 1 operator-run V (bootstrap exception, labeled); recommended 3 Vs / 3 operators (2 of 3) | k_ind > n_ind/2, n_ind ≥ 1; single independent V allowed, no outage tolerance | A3 |
| Gateway key configuration | exactly 1 gateway + 1 key configuration per broker per UTC day, published before the day | Read from witnessed head ≤ `kt-max-staleness` (default 1 h, bound ≤ 24 h, xref §3.9) | A4 |
| Oblivious relay | none until a curated or peer relay accepts registration | Then default on for native clients | A4 |
| Ceiling C (spaces with burn trigger) | 90 d | No default for other spaces | C1 |
| Dispute window D | 30 d | — | C1 |
| `acceptance-deadline` | 14 d | — | C1 |
| Evidence reaches dispute-close | request deadline + 44 d | deadline ≤ 46 d without earlier evidence expiry never hits `burn-conflicts-acceptance-contract` (at C = 90 d) | C1 |
| `ledger-detail-retention` | 90 d | from later of entry's final state and end of exposure | C1 |
| Detail unreadable after retention end | within 1 day | via day-cohort key destruction | C1 |
| Link L0 serving lifetime | default 90 d / max 365 d | — | C1 |
| Link L1, L2 | 7 d / 30 d | — | C1 |
| Link L3 | 1 h / 24 h | — | C1 |
| L1/L2 join and enrollment tickets | 24 h / 7 d | still `once` | C1 |
| Drop boxes | their level's values | — | C1 |
| Serving expiry cap | earliest included message or file time limit; remaining ceiling | — | C1 |
| Airlock window | 14 d | operational default (xref §3.9, no bound) | C1 |
| `max-auto-reply-depth` | 8 | — | C1 |
| Unverified-depth automatic replies | 4 per sender per thread per 24 h | — | C1 |
| Webhook attempt deadline | 20 s absolute from start | — | C1 |
| Connect + TLS | 5 s | miss = pre-send failure, retried | C1 |
| Ingest acknowledgment | 3 s | durable accept first | C1 |
| Retry backoff | full jitter; start 5 s; doubling; cap 1 h | — | C1 |
| Retry horizon | 24 h | — | C1 |
| Manual redrive window | 7 d after dead-lettering | E2 sink must keep event IDs > 24 h + 7 d | C1 |
| Dedup retention | 30 d (xref §3.9 bound ≥ longest horizon + redrive + max skew, and ≥ 7 d) | 24 h + 7 d + skew inside 30 d | C1, E4 |
| Signature freshness | 5 min | — | C1 |
| Response-body read | 64 KiB | — | C1 |
| Ping size | 4 KiB | — | C1 |
| Egress event size | 1 MiB per event | attachments only as handles; oversize skipped and reported, never truncated | C1 |
| Ingest body | 1 MiB; up to 25 MiB where an adapter declares it | GitHub's 25 MB cap (unverified) | C1 |
| Sink URL length | ≤ 2,048 characters | — | C1 |
| Challenge re-verification | every 7 d and every signing-key rotation; starts 24 h before lapse | deliveries pause only once lapsed | C1 |
| Bundle size | 256 MiB | — | C1 |
| Bundle items | 100,000 | — | C1 |
| QR parts per sequence | 256 | — | C1 |
| QR reassembly timeout | 10 min | — | C1 |
| L_ℓ | max(0, min(48, H_ℓ − M)) | — | C2 |
| Q_L | default L_ℓ: 48 bits Tier H at M = 80; H_ℓ − M Tier M; 0 Tier L | ≤ L_ℓ; never rises; may be set lower only | C2 |
| M | 80 bits (xref §3.9) | ≥ 64 bits | C2 |
| Per-lineage recovery | ≤ 2^(Q_L − H_ℓ) ≤ 2^−M | — | C2 |
| Slot recovery | Σ_live 2^(spent − H) ≤ 2^(1−M) | with `unevidenced-live-values-per-slot` (2, ≤ 2) | C2 |
| D2 (Appendix H) | Σc ≤ Q_L ≤ min(48, H_ℓ − M), E[recovery] ≤ 2^(Σc − H_ℓ) ≤ 2^−M | — | C2 |
| PostgreSQL | ≥ 17 | each later community-supported major; dropped at EOL | C3 |
| Patroni | ≥ 4, strict quorum, watchdog | — | C3 |
| PostgreSQL nodes / failure domains | 3 / 3 (1 primary + 2 sync standbys) | — | C3 |
| etcd members | 3 | — | C3 |
| Broker nodes | 3 | — | C3 |
| Object-store retention lock | compliance mode, ≥ B + 7 days | — | C3 |
| Pairing code | ≥ 32 bits | — | D1 |
| L3 credential | 128-bit generated | `Authorization` header only | D2 |
| Gate-minted authority lifetime | 24 h default | ≤ 7 d (xref §3.9) | D3, E1 |
| Adapter queue | 8 positions as listed | out-of-order admission on review pass | E1 |
| Tier C terminal | `TERM=xterm-256color`, 120×40, bracketed paste on, no multiplexer | — | E2 |
| Hosted-tool listing lapse | 30 days after last pass | — | E2 |
| Ingest dedup retention w/o horizon | full retention, default 30 d | never below §3.9 bound | E4 |
| Objection window | 72 h | ≥ 24 h (xref §3.9) | F1 |
| Routine-statement review currency | review ceremony within last 90 days | — | F1 |
| Default org controller set | 3 keys; change threshold 2; use thresholds 1 (routine) / 2 (high-risk) | — | F1 |
| `allow` rule expiry | 30 days | — | F3 |
| Org version review currency for re-issue | 90 days | — | F3 |
| Agent bridge opt-in expiry | within 30 days | — | F3 |
| Handle forward (retired / cross-org) | ≤ 90 days | opt-in | F4 |

---

## 6. Invariants & MUST rules

### A1
1. A1-1: Grokbot, Muse, and Dots MUST each carry classification status `unexamined` on wake, enforcement, and reach until a dated pass exists.
2. A1-2: `unexamined` MUST be displayed as "not yet examined" and MUST NOT be displayed as a tier the assistant lacks.
3. A1-3: Until a dated pass, the assistant MUST get only the construction floor: no wake relied on (no trigger registered); enforcement X0; R0 material only (no delegate credential, sealed content, posting, claims, or secret use).
4. A1-4: Each becomes a §17.4 tested-list row only once the reference gateway and the naive-agent suite exist; Muse MUST be examined first.
5. A1-5: A row MUST be filled by running the suite and a wake probe through the assistant's own user-facing tools.
6. A1-6: A pass MUST record the class with its date; a failed check MUST record "not shown (date)" and MUST NOT record "none".
7. A1-7: One contract violation recorded by the gateway in the assistant's own requests MUST drop the assistant to the floor and revoke its delegate credential until it passes again.
8. A1-8: Timeouts, outages, and gateway faults MUST fail that operation closed and MUST leave the classification unchanged.
9. A1-9: Violations not seen in the assistant's own requests MUST NOT demote it.

### A2
10. A2-1: Small and self-hosted deployments MUST default to the curated public witness pool; an org MAY instead or also count peer-org witnesses named in its signed configuration.
11. A2-2: A listed witness MUST co-sign the release log over C2SP tlog-witness.
12. A2-3: A listed witness MUST co-sign every witnessed head of any deployment that registers its log keys, under a published, uniform rate-limit and refusal policy.
13. A2-4: Release signers MUST list an operator only if it meets every curation term and has already co-signed release-log heads for 30 days.
14. A2-5: Curation terms (all required): (a) verified real-world identity; (b) affiliates under common control counted once; (c) a signed statement of jurisdiction, client-IP retention, and other Ratatoskr roles held; (d) durable, rollback-protected state; (e) removal on proven equivocation; (f) never a release signer or the release log's operator.
15. A2-6: The first public release MUST NOT ship until three such operators form the genesis list.
16. A2-7: The installer MUST embed the genesis list, authenticated directly by the release-signing threshold.
17. A2-8: A later list MUST take effect only when logged with k co-signatures from the list it replaces.
18. A2-9: If fewer than k of that list survive, only a re-pinned installer can replace it.
19. A2-10: Clients MUST count actual, timely co-signatures from independent witnesses and MUST NOT count listed entries.

### A3
20. A3-1: Independent Vs come from the curated pool and from peer orgs; pool Vs MUST meet the witness curation terms plus an availability commitment plus a signed statement of what a V sees (never values, policies, or destinations).
21. A3-2: Vs MUST be counted under k_ind > n_ind/2, with one independence test for both V and witness roles.
22. A3-3: No counted V or witness may share a controlling entity (affiliates under common control merged), administrators, a hosting account, or a state backend with another counted V or witness, or with the host or custodian operator.
23. A3-4: No counted V or witness may run on infrastructure that any of them operates.
24. A3-5: Independence facts MUST be declared in signed statements; parties that share any of them MUST count once, in one role.
25. A3-6: The named default is one operator-run V under the labeled bootstrap exception (dependent guarantee unavailable and labeled, xref §3.9).
26. A3-7: A hardware counter qualifies only if: (a) it is attested under a pinned vendor root; (b) its device-unique identity is recorded in the witness-anchored log when bound; (c) no snapshot, restore, reset, or vendor-support action the operator can trigger rolls it back or re-issues that identity; (d) any replacement, migration, or reprovisioning is a witnessed rebinding, and budget history before the rebinding is labeled unverified unless the retiring counter attests its final value.

### A4
27. A4-1: The fetching client, never the broker, MUST pick the relay, only from the release channel's signed default relay list or its own org's signed configuration.
28. A4-2: A user setting MAY only choose among those or turn relaying off.
29. A4-3: A hand-entered relay MUST be labeled `user-set` and MUST NOT earn the oblivious label.
30. A4-4: A relay whose declared operator or infrastructure is the target host's, or that declares none, MUST count as a direct fetch.
31. A4-5: The client MUST take the gateway key configuration only from the broker's witnessed operator statement, which names exactly one gateway and one key configuration per UTC day, published before that day begins.
32. A4-6: The client MUST use only the current day's configuration, read from a witnessed head no older than `kt-max-staleness`, and MUST reject any other.
33. A4-7: A revocation, or a second configuration for the same day, MUST suspend oblivious fetch to that broker until the next day.
34. A4-8: Whenever oblivious fetch is unavailable, the client MUST fetch directly only after stating that the host sees the fetch IP, and MUST NOT fall back silently.
35. A4-9: Named default: no relay until a curated or peer relay accepts the deployment's gateway registration; after that, native clients MUST use the relay by default.

### B1
36. B1-1: All Ratatoskr-authored code in every crate, binary, and artifact (including `rtk-gateway`, `rtk-calls`, first-party frontend) MUST be licensed `Apache-2.0 OR MIT`, with no network-use copyleft.
37. B1-2: Third-party code MUST keep its own license under §22.1, enforced on each artifact's full dependency tree whether or not it comes from Cargo.
38. B1-3: Every artifact MUST carry its tree's complete license and notice set and MUST make the source of any MPL-2.0 component available as that license requires.
39. B1-4: Contributions MUST come in under the same terms with a DCO sign-off; no CLA; no copyright assignment.

### B2
40. B2-1: `rtk-gateway` MUST be a separate native component with its own crate, binary, process set (including its own custodian), version line, and §22.4 record.
41. B2-2: It MUST be built only on the public SDK with no private hooks, linking the SDK core into its own build, and MUST NOT depend on a local `rtkd` at run time.
42. B2-3: Its §23.2 evidence manifest MUST cover `reach.r1` and the gateway's instruction pages for its exact build hash and name the broker and endpoint builds it was rehearsed against; `reach.r0` and `reach.r2` MUST stay in the core manifests.
43. B2-4: It MUST be threshold-signed and logged through §7.8.
44. B2-5: `rtk gateway` MUST install and update it through the same verify-before-install path native clients use for their own updates.
45. B2-6: It MUST refuse to start until its operator records an operator-and-infrastructure declaration; there is no default.
46. B2-7: Components interoperate by capability identifier, not by a pinned product-version compatibility tuple (§23.4).
46a. B2-8 (rationale-derived): Because the gateway answers inbound bearer-class requests with plaintext (the opposite of an `rtkd` that only dials out), keeping it separate leaves that surface out of default installs: `rtk-gateway` is not part of a default install, and gateway fixes and core releases ship without waiting on each other.
46b. B2-9: `rtk gateway` reuses the updater that already holds the pinned trust root; it MUST NOT add a second first-install trust point.

### B3
47. B3-1: The reference frontend MUST be a first-party separate project with its own review record and evidence manifest.
48. B3-2: Native iOS (SwiftUI) and Android (Jetpack Compose) apps over the SDK's C ABI ship first, together; each install is a separate device of the human (CC-1).
49. B3-3: The ceremony binding MUST rest on the reviewed app rendering the typed decision and signing the digest of what it rendered; a hardware-keystore key requiring user verification is defense in depth, not the binding.
50. B3-4: Each build MUST be reproducibly built, threshold-signed and logged through §7.8 before store submission.
51. B3-5: A store-delivered build counts as native with the store operator named in its release trust; a host that also runs the store MUST get "release trust: same party as host".
52. B3-6: The first release is the §20.1 ceremony client alone, covering every listed decision class together with the §20 answers each decision displays; messaging second; desktop third.
53. B3-7: Where an agent can reach the human's session, the desktop build and the `rtk` CLI MUST complete a ceremony only on a device that shows the decision itself on a display that agent cannot drive.
53a. B3-8: Stores re-sign or regenerate what users install, so the store operator joins release trust; a verified store-to-log mapping is **not** a precondition for store delivery (iOS gives users no such mapping; from memory, not re-verified online).
53b. B3-9: A touch on a keystore or authenticator proves a human was present, not what they saw; it MUST NOT be treated as the ceremony binding (the binding is the reviewed app on a separate device rendering and signing the digest of what it rendered).
53c. B3-10: The claim stays true only if it names every party that can change the installed app or the digest it signs. This decision corrects §20.1's CLI and CC-2 clauses; §12.9 and T34 wording follow.

### B4
54. B4-1: Calls MUST use the WebRTC media plane (ICE, DTLS-SRTP on each hop, RTP/RTCP carrying RFC 9605 SFrame payloads; Opus audio first, video later) through the sans-IO `str0m` crate.
55. B4-2: Calls MUST always go through a forwarder that endpoints dial out to, never peer to peer.
56. B4-3: Calls ship as the separate `rtk-calls` component (endpoint media process + reference forwarder) with its own release line, review record and evidence manifest, signed through §7.8.
57. B4-4: `rtkd` MUST keep only the call operations and the MLS-exporter key derivation and pass per-epoch SFrame keys to the media process over authenticated local IPC.
58. B4-5: In hidden speaking mode every endpoint (speaking, silent or muted) MUST send packets whose size and timing depend only on the call clock and network feedback: Opus at a constant bitrate, no DTX, and no marker bit, header extension or RTCP field that varies with voice.
59. B4-6: In hidden speaking mode every endpoint MUST receive every stream, and only endpoints that send this way may join.
60. B4-7: The mode's evidence MUST include a harness run in which speaking and silent senders produce identical traces at the forwarder under identical network conditions.
61. B4-8: Measured bandwidth sets a participant cap above which joins MUST be refused rather than the mode being switched.
62. B4-9: Video MUST NOT join hidden-mode calls until it passes the same check.
62a. B4-10 (rationale-derived): The separate media process exists to keep codec parsing away from device keys and MLS state: codec parsing runs only in the media process, which holds neither device keys nor MLS state and receives only per-epoch SFrame keys from `rtkd`. The sans-IO `str0m` is chosen so it can run under the harness scheduler (the basis for B4-7's trace evidence). Forwarding every stream to everyone hides the speaker only from recipients; only uplink traffic that does not vary with voice hides who is speaking from the forwarder.

### C1
63. C1-1: Spaces whose policy enables a burn trigger default to ceiling C = 90 d; other spaces get no default ceiling; a default trigger longer than C requires raising C explicitly.
64. C1-2: D = 30 d; `acceptance-deadline` = 14 d; evidence reaches dispute-close by request deadline + 44 d; a request with a deadline ≤ 46 d without earlier evidence expiry never hits `burn-conflicts-acceptance-contract`.
65. C1-3: `ledger-detail-retention` = 90 d, counted from the later of the entry's final state and the end of its exposure (link expiry or revocation).
66. C1-4: Sink identities and URLs MUST be sealed under a per-entry data key kept outside the journal.
67. C1-5: Once the entry's retention end is fixed, its key MUST be re-wrapped under the key for that end's day cohort, and the cohort key MUST be destroyed when the day ends; detail becomes unreadable within a day of its retention end.
68. C1-6: Hash-chained or retention-locked records MUST NOT be rewritten; backup copies age out within the declared B.
69. C1-7: Link serving lifetimes (default/max): L0 90 d/365 d; L1 and L2 7 d/30 d; L3 1 h/24 h; L1/L2 join and enrollment tickets 24 h/7 d, still `once`; drop boxes take their level's values.
70. C1-8: Every serving expiry MUST be capped at the earliest included message or file time limit and at the remaining ceiling.
71. C1-9: Serving lifetimes MUST be checked at every online redemption (§13.8); they are not §3.9 capability-token lifetimes.
72. C1-10: Airlock window = 14 d.
73. C1-11: `max-auto-reply-depth` = 8; chains whose depth can't be verified get 4 automatic replies per sender per thread per 24 h.
74. C1-12: Each outbound webhook attempt MUST run under one absolute 20 s deadline from its start; connect plus TLS MUST finish within 5 s (a miss is a pre-send failure and is retried); upload and response status share the remaining time.
75. C1-13: Ingest MUST acknowledge within 3 s (durable accept first, then processing).
76. C1-14: Retries MUST use full-jitter exponential backoff starting at 5 s and doubling to a 1 h cap, over a 24 h horizon.
77. C1-15: Manual redrive is allowed for 7 d after dead-lettering; an E2 registration needs the sink to keep event IDs longer than the horizon plus the redrive window.
78. C1-16: Signature freshness = 5 min.
79. C1-17: Sizes: response-body read 64 KiB; ping 4 KiB; egress 1 MiB per event with attachments only as handles (no storage references or file instructions); an oversize message MUST be skipped and reported, never truncated; ingest 1 MiB, or up to 25 MiB where an adapter declares it; sink URLs at most 2,048 characters.
80. C1-18: Challenge re-verification MUST run every 7 d and at every signing-key rotation, starting 24 h before lapse; deliveries MUST pause only once verification has lapsed.
81. C1-19: Bundles are limited to 256 MiB, 100,000 items, 256 QR parts per sequence and a 10-minute reassembly timeout; `rtk bundle export` MUST split a larger export into numbered bundles within those limits.

### C2
82. C2-1: Q_L ≤ L_ℓ = max(0, min(48, H_ℓ − M)), H_ℓ being the lowest H of any version ever registered to ℓ.
83. C2-2: A deployment or creator MAY set Q_L lower, never higher; Q_L MUST never rise.
84. C2-3: Shipped default Q_L = L_ℓ.
85. C2-4: The guarantee (≤ Q_L charged-channel bits per live lineage; per-lineage recovery ≤ 2^(Q_L − H_ℓ) ≤ 2^−M; slot recovery Σ_live 2^(spent − H) ≤ 2^(1−M) with `unevidenced-live-values-per-slot`) holds against the operator only under the V-quorum row and only while no registered H falls below spent_ℓ + M.
86. C2-5: Any lowering of H_ℓ MUST pause ℓ's charged releases (`bound-violated:Q_L`) until its open reservations resolve and its unspent slices are durably shrunk to the new cap.
87. C2-6: A non-independent version with H < spent_ℓ + M MUST be refused registration with `bound-violated:Q_L` and may enter only as an independent replacement (R-IND′).
88. C2-7: A downward revision of a registered H below spent_ℓ + M MUST make ℓ's guarantee unavailable, and with it the recovery bound of every slot where ℓ is live; labels withdrawn; operations that need them fail with `bound-violated:Q_L`; the handle shows 2^(spent_ℓ − H_ℓ); only R-IND′ restores a guarantee.
89. C2-8: Tier M veiled declassification is allowed "while spent_ℓ < Q_L".

### C3
90. C3-1: Supported PostgreSQL = 17 and every later community-supported major, each passing the evidence set, each dropped at community EOL.
91. C3-2: Reference HA layout per §2.11 (3 nodes / 3 failure domains; 1 primary + 2 sync standbys; `synchronous_commit = on`; Patroni 4+ strict quorum + watchdog over 3-member etcd maintaining `synchronous_standby_names = ANY 1 (…)`; data checksums; `transaction_timeout` on broker role; 3 brokers with multi-host `target_session_attrs=read-write`; pgBackRest WAL archive to object storage for B). CloudNativePG equivalent for Kubernetes.
92. C3-3: A managed service qualifies only if it acknowledges a commit after it is durable in a second failure domain and never falls back to asynchronous replication.
93. C3-4: The PostgreSQL-deployment default independent journal store is a second PostgreSQL cluster in the same layout sharing no hosts, storage, credentials, etcd or backup repository with the primary.
94. C3-5: An object store qualifies only if: (a) it shares no storage, credentials or backup repository with the primary; (b) it acknowledges a write only once durable in a second failure domain; (c) it holds a compliance-mode retention lock of at least B + 7 days; (d) it offers a linearizable compare-and-swap on a per-scope head record {position, generation}.
95. C3-6: Succession MUST advance the generation in the head record before the new holder sequences anything.
96. C3-7: An append commits only when its CAS moves the head from (p − 1, g) to (p, g); entries written put-if-absent count only once a committed head names them; put-if-absent alone does not qualify.
97. C3-8: A deposed or duplicated sequencer's append MUST fail on either store.
97a. C3-9: Both journal stores (the second PostgreSQL cluster and the object store) MUST enforce the same position-and-generation compare-and-set; witness-checkpointed heads keep integrity independent of the store choice.
97b. C3-10: This supersedes §19's object-store append ("a conditional put that fails if the object exists"), which never checks the generation, so a deposed sequencer's late put could commit; that form MUST NOT be implemented as the commit rule.
97c. C3-11: Default-store choice stands: PostgreSQL deployments default to the second PostgreSQL cluster (the journal there carries a burn notice for each expiring message and an attempt record for each E2/E3 delivery, so per-request charges and slower object round trips would hit every append); a low-volume HA deployment can still choose the object store at install.

### D1
98. D1-1: Pairing uses CPace (draft-irtf-cfrg-cpace, ristretto255/SHA-512), pinned to the exact revision whose test vectors the implementation passes.
99. D1-2: Codes MUST carry at least 32 bits.
100. D1-3: The sid MUST be derived from fresh nonces from both endpoints.
101. D1-4: Both identity keys and roles, plus the suite and the pinned revision, MUST be bound into the session key through CPace's channel identifier and associated data.
102. D1-5: Two-way key confirmation with a separate tag per direction MUST complete before admission.
103. D1-6: A code MUST burn, and both sides MUST be shown it, once an endpoint that has accepted a valid PAKE element under that code sees the run fail, abort or time out.
104. D1-7: Messages rejected before that point (undecodable, invalid or identity element, wrong suite, revision or sid) MUST be dropped without burning the code.
105. D1-8: The §22.4 outcome is FAIL; pairing codes (including codes entered through a bridge) are unavailable in this build; `rtk pair` MUST refuse with a typed outcome naming the missing record; the capability MUST NOT be advertised.
105a. D1-9 (rationale property, checkable in the harness once enabled): a relaying host gets one online guess per attempt (§13.9) and gains nothing from malformed traffic beyond the drop it can already cause. Pairing stays off until a pinned upstream release has a §22.4 record (a review Ratatoskr may fund but not write, P16) and the flow passes the review gate. The FAIL rests on §22.4's record rule, not on the unverified crate facts.

### D2
106. D2-1: L3 gateway reads MUST accept only the generated 128-bit credential in the `Authorization` header.
107. D2-2: OPAQUE stays confined to §4.11's two uses; a gateway web session signed in through OPAQUE MUST NOT authorize an L3 read by itself.

### D3
108. D3-1: For a `high-value` secret, bearer reads MUST be twin-gated on every call wherever the issuer can mint a twin.
109. D3-2: Every other bearer use (writes, twinless reads, reads that a persistent mismatch drops out of MRA-2) MUST run `charged` under ≤ Q_L.
110. D3-3: Key-bound MRA-1 uses need neither.
111. D3-4: Pass-through MUST be refused.
112. D3-5: A spent budget MUST seal the use until the value is replaced under R-IND′.
113. D3-6: A high-value bearer write MUST go out under an expiring credential minted at the gate wherever the issuer offers one; its lifetime stays within §3.9's gate-minted bound; it inherits the flag under its own lineage.
114. D3-7: Where the issuer offers none, each grant of that write to an agent MUST need a §20.1 ceremony signed by the creator's controller, and the handle MUST state "write side effects: reviewed, not tested (T-ORP-CHANNEL)".
114a. D3-8: A controller accepts that named residual per grant, never the agent or an agent that created the secret; such a grant signed by an agent (including the creating agent) MUST NOT count.
114b. D3-9: Charging prices only what a response releases, not what a write leaves in destination state (T-ORP-CHANNEL); only keeping the value out of the request bounds a write's side effects, so the gate-minted path keeps the `high-value` value off the write path and that channel can expose only authority that expires.

### D4
115. D4-1: For agent principals, MRA-4 is off by default and counts as a reveal, not a use right.
116. D4-2: It is granted only per (secret, agent, pinned destination) through a §20.1 ceremony in which the creator's controller signs `acknowledged: reveal-equivalent`.
117. D4-3: A device key or an agent MUST NOT sign it, including an agent that created the secret.
118. D4-4: It MUST be refused for `high-value` secrets.
119. D4-5: The pin governs only where the gate delivers the value; the use ledger and the label MUST record "revealed by equivalence to ⟨agent⟩", not limited to the destination, until the value is rotated.
120. D4-6: Humans keep pass-through as reveal-equivalent.
121. D4-7: §7.11 "S1 pass-through" is renamed "S1 carry"; "pass-through" means only MRA-4.
121a. D4-8: The ceremony is per grant, not per use (so tools without adapters keep working, and every grant stays visible pressure toward adapters).
121b. D4-9: The pin is enforced containment, not audit metadata: under MRA-4 the gate substitutes the value toward the pin and the tool holds only a placeholder (§7.11), so the bearer value is kept away from every other destination, and the pin stays a grant condition. Because the origin may reflect the value, the reveal is still recorded against the agent, not limited to the destination.

### E1
122. E1-1: The first wave is the normative build-and-review queue in the stated order (1–8).
123. E1-2: The AWS re-signer MUST map every request to its operation in a pinned snapshot of AWS's published service models and refuse any operation not in the snapshot.
124. E1-3: A reviewed taxonomy MUST mark every operation that returns, mints or registers credentials or tokens; each marked operation MUST run issuance-bound or be refused.
125. E1-4: Issuance-bound: results sealed, tool sees only placeholders, lifetime capped at the deployment's gate-minted setting (24 h default, never more than 7 d).
126. E1-5: Every other modeled operation runs pass-through and is labeled MRA-4; the same rule applies to SSH commands that return tokens.
127. E1-6: SSH runs as a proxying MRA-1 client; by default it allows only git service commands on pinned repositories; shells and other exec need a separate grant labeled host authority; port, agent and X11 forwarding are always refused.
128. E1-7: PostgreSQL: the sidecar performs SCRAM-SHA-256 with no cleartext or MD5 fallback; Tier-L passwords follow §7.11.
129. E1-8: git over HTTPS: one smart-HTTP grammar for every forge, GitHub first, with twin comparison over the canonical object set.
130. E1-9: npm, PyPI, OCI distribution and crates.io: install and publish granted separately.
131. E1-10: A built but unreviewed adapter may enforce its grammar; until its review is recorded its uses stay labeled reveal-equivalent (MRA-4) and need the creator's signed acknowledgment.
132. E1-11: Any adapter that passes review may be admitted out of queue order.

### E2
133. E2-1: Candidates are listed only after they pass in the standing harness, examined in the stated order.
134. E2-2: No hosted fetch tool is assumed to be R1.
135. E2-3: Each R entry qualifies on its class's mandatory success and failure cases (§17.4).
136. E2-4: A tier C listing MUST name the harness, its version, the build digest of the installed artifact, and the tested envelope (locale, authentication mode, wrapper-supplied configuration profile, terminal mode).
137. E2-5: Terminal mode: PTY owned by the wrapper, `TERM=xterm-256color`, fixed 120×40, bracketed paste on, no multiplexer.
138. E2-6: The wrapper MUST launch the harness into that envelope and verify the digest; on any mismatch it MUST fall back to tier D/E.
139. E2-7: The signature suite MUST require positive recognition of the idle prompt and refusal on partial input, permission or confirmation prompts, streaming output and any unrecognized screen.
140. E2-8: Recognition MUST match the whole idle-screen region with declared variable fields, never a prompt substring; unpinnable variance makes recognition fail, and the wrapper does not inject.
141. E2-9: Every listing (including automatic re-qualification) takes effect only as a dated record threshold-signed and logged in the release channel under §7.8.
142. E2-10: Hosted-tool listings lapse 30 days after their last pass.

### E3
143. E3-1: Platforms ship in order: email, Slack, GitHub, Discord, SMS, Microsoft Teams, then voice once B4 exists.
144. E3-2: Notify milestones ship first, in platform order, and never wait on an ingest/mirror milestone; ingest/mirror milestones follow in the same order.
145. E3-3: Each ingest/mirror milestone ships only after its inbound path passes the harness for its §17.3 ingest declaration, identity mapping and ceilings, replay window, event-ID deduplication and loop suppression.
146. E3-4: Inbound paths MUST use an outbound-connection transport wherever offered (IMAP IDLE or JMAP push, Slack Socket Mode, Discord Gateway), declared connection-authenticated; otherwise I-1. A local `rtk up` deployment needs no public ingest endpoint and avoids I-2.
147. E3-5: GitHub defaults to notify and ingest, and mirrors only into private repositories.
148. E3-6: Telnyx is the reference telephony provider; Twilio is a second provider profile behind the same interface.
149. E3-7: Second wave: Matrix (mirror, plus E2EE relay-sealed variant over matrix-rust-sdk through the review gate), then Telegram (notify and mirror); XMPP and IRC only as reviewed community bridges; IRC limited to notify.

### E4
150. E4-1: Ingest adapters ship in the stated order (1–5); static-shared-token-only providers come after every signed one.
151. E4-2: Standard Webhooks: asymmetric v1a preferred; symmetric v1 labeled as forgeable by the member.
152. E4-3: The generic verifier covers a sender only together with a profile that fixes signature scheme and secret holder, event-ID field, freshness rule, and retry-and-redrive horizon, from the sender's own signed profile or a reviewed per-provider record.
153. E4-4: Ratatoskr deployments publish a signed sender profile with their egress.
154. E4-5: A registrant's declaration alone MUST NOT shorten dedup retention.
155. E4-6: If no horizon is fixed, the registration keeps full dedup retention (default 30 d, never below the §3.9 bound) and is labeled "retry horizon unknown".
156. E4-7: An event whose signed creation time is older than that retention MUST be refused, not accepted again.
157. E4-8: Dedup keys MUST come only from bytes the provider's signature covers; where the event ID is outside the signature, the key is the hash of the signed body.

### E5
158. E5-1: shlink is the only reference adapter; others attach through the same create/delete interface and are labeled unlisted until they pass the same conformance cases.
159. E5-2: Only endpoints (native clients, daemons, gateways acting for their delegates) call a shortener, never the broker.
160. E5-3: An endpoint uses either the principal's own instance or the operator's; the operator publishes the base URL in deployment configuration and issues each principal its own author-only API key.
161. E5-4: The endpoint holds that key as a sealed secret and uses it through a bound shlink adapter, so agents can shorten without seeing the key.
162. E5-5: A shlink version is listed for shared operator use only after conformance proves server-enforced ownership: a key cannot look up, list, edit, delete or read visit data for a URL created under another key; a failing version is listed only for a principal's own instance.
162a. E5-6: The fallback for a failing version is own-instance use, which needs no cross-principal isolation. An operator key plus an ownership map MUST NOT be used as a fallback, because it would put a deployment-wide key on every endpoint.

### F1
163. F1-1 (product floor): An approval whose registry entry requires a human counts only when a human signs it in a ceremony with their own CC-1 or CC-2 key; a service key never qualifies; a CC-3 key gets `separation-required` rather than a labeled pass.
164. F1-2 (product floor): `reveal: controller` displays only on a human controller's CC-1 device, never on the agent's host.
165. F1-3: No space or org can lower the product floor.
166. F1-4 (template floor): In `team`, `swarm`, `incident`, `community`, `forum`, `announce`, a member holding `invite`, `admit`, `declassify`, `spend`, `secret:share`, `bridge:attach`, `webhook:register`, `link:create` above L0, `role:create`, `role:edit`, or `space:admin` needs CC-1 or CC-2 and at least two controller keys.
167. F1-5: A controller set's class is that of its weakest key subset that can meet its lowest use threshold.
168. F1-6: Any space may raise the template floor and may lower it only by a sequenced, labeled policy change.
169. F1-7: The default controller set for an org-managed agent is three keys, none ever generated on or importable to the agent's host: per-agent HSM-backed approval-service key; the named accountable operator's own device or hardware key (CC-1); an offline org recovery key for set changes and vetoes.
170. F1-8: The approval service signs nothing beyond the reviewed default manifest until a named org approver completes a ceremony in it.
171. F1-9: Change threshold 2; use threshold 1 for routine statements; use threshold 2 for high-risk statements.
172. F1-10: Routine = applying or re-issuing, unchanged, an org version or rules from it whose review ceremony in the last 90 days the endpoint verifies (bridge opt-ins excepted); and any approval or `ask` answer not listed as high-risk.
173. F1-11: High-risk = approvals and `ask` answers for operations that start an E3 effect or exercise a template-floor right; `reveal`; bridge opt-ins; external-key bindings; every other loosening or replacement.
174. F1-12: For high-risk, the two keys are normally the operator's ceremony plus the approval service's co-signature, given only within the reviewed version's stated bounds or after a ceremony in it by a named org approver other than that operator.
175. F1-13: Otherwise, one key is followed by the set's objection window (72 h, never below 24 h), broadcast and vetoable exactly like a controller-set change, and the statement has no effect during it.
175a. F1-14: During that window the other keys and the agent's devices can veto, so one stolen key gets at most what the reviewed version already allows, or waits out the window. The objection window protects controller-set changes and recovery, not uses; that is why high-risk uses need two keys or one key plus an unvetoed 72-hour window, while reviewed re-issues and ordinary approvals stay single-key.

### F2
176. F2-1: SC-1 is a hard floor, which no acknowledgment lowers, for every secret that can act as a decryption key or can mint authority that outlives its own revocation (issuing certificates, creating keys or principals, minting non-expiring tokens).
177. F2-2: Capability is shown by any one of: declared kind; operations its policy allows (a decryption adapter, or an issuance protocol that mints such authority); destinations (a pinned origin the creating org's policy marks as minting, or a pass-through use toward an origin for which a reviewed adapter declares such an issuance protocol); issuer-reported scope a reviewed adapter can read at ingest; creator's declaration that the issuer permits minting.
178. F2-3: Such a secret is used only through bound uses at its custodian; no veiled or pass-through (MRA-4) use; no S3 delivery to an agent principal.
179. F2-4: SC-1 is the default, lowerable to SC-2 only by the creator's signed `acknowledged: same-host-custody` shown on the handle, for `signing-key`, `ssh-key`, `certificate` secrets and anything tagged `production` by the creator or creating org's policy; a veiled use of such a secret counts as same-host custody.
180. F2-5: Every other S2 secret keeps the SC-1-or-SC-2 floor.
181. F2-6: The floor applies to whichever custodian can open the envelope (S1 carriers unaffected) and MUST be rechecked at every relay hop.
182. F2-7: The custodian MUST refuse at ingest a declared kind that contradicts a recognizable key format; when nothing else corroborates a kind, the handle shows it as creator-declared.
183. F2-8: The project's security maintainers write and version the custodian conformance statement template as a capability-identified schema in the signed release.
184. F2-9: Whoever ships an agent runtime or custodian fills it in for an exact build digest and signs it; its digest MUST be bound into the custodian key's KT entry.
185. F2-10: A class is earned only when every declared construction matches a §17.5 row and passes the §21.2 harness on that platform, reproducibly from that build; an unlisted construction reports the next lower class until reviewed into the table.
186. F2-11: Every earned class is shown with its basis: `attested` only while a current attestation, verified against a pinned vendor root, binds the deployed custodian key to that build's measured code or to non-extractable hardware; `declared` otherwise.
187. F2-12: No deployed-configuration or non-extractability claim is shown as verified without such an attestation; a creator's policy may require `attested`.

### F3
188. F3-1: Every org's default agent manifest starts from the project's reference manifest in the signed release.
189. F3-2: Contact (only principals the agent shares no space with): `deny` for `anyone`, `unknown`, `via-bridge`; `allow` only for own-org principals in org-listed roles.
190. F3-3: Admission: `allow` only from own-org `invite` or `admit` holders into spaces labeled sealed or stronger; `ask` for org-listed partner orgs; otherwise `deny`.
191. F3-4: Dispatch: limited to the agent's declared operation allow-list; E3 operations from other orgs at `ask`.
192. F3-5: Secrets: S1 accepted from shared-space principals; S2 (bound or relayed) only from own-org or org-listed principals; contained S2 only from principals the org lists explicitly; S3 never.
193. F3-6: Derivatives: `within-space`.
194. F3-7: Space posture: minimum label sealed; sends paused when a destination outside the org's approved list appears.
195. F3-8: Wake, mention, reply, observation: §12.9 defaults.
196. F3-9: The reference contains no bridge opt-ins; an agent's opt-in exists only as a rule naming one attachment (never a whole platform), expiring within 30 days, signed in a CC-1 or CC-2 ceremony.
197. F3-10: Every `allow` rule expires after 30 days; the org approval service re-issues it only from a version reviewed within the last 90 days; otherwise it lapses and the action falls back to its `deny` or `ask` default (fail closed).
198. F3-11: Each org version is approved in a ceremony by the org's security owner, who must not be its author (a one-admin org may self-review, labeled as such).
199. F3-12: A diff against the reference lists every loosening.
199a. F3-13: Re-issue of an `allow` rule is automatic per-rule renewal by the org approval service and needs no human review; it keeps the fleet from being flagged under §12.9 (which requires every `allow` to carry its own expiry and flags any older than 30 days) and caps how long an allowance outlives its approval service or a missed revocation, while the 90-day review currency already expires the version.

### F4
200. F4-1: An org may reserve any names in its own namespace and none outside it; reservations are an identity-authority refusal list, never written to KT, resolving exactly like an unissued name.
201. F4-2: Every handle MUST be normalized (PRECIS UsernameCaseMapped).
202. F4-3: Issuance MUST be refused with one `handle-unavailable` outcome that names no other handle and gives no reason when its UTS #39 confusable skeleton matches an issued, reserved, or retired name in that org.
203. F4-4: A rename is the org's identity authority re-issuing the handle attribute at the request of the principal's controller (or on the org's own initiative, shown as "renamed by ⟨org⟩"); it keeps principal ID, keys, roles, spaces and appears as an event in every shared space.
204. F4-5: An issued handle MUST never be bound to a different principal; a renamed handle, or the handle of a revoked or re-issued principal (§4.6), is retired permanently and resolves to `handle-retired`.
205. F4-6: No forward unless the principal opts into one lasting at most 90 days.
206. F4-7: A handle never moves between orgs; its org part is verified against the issuing org's root.
207. F4-8: A principal joining another org gets a new principal and handle there; it may link the two with a two-way successor attestation signed by both controller sets, shown as a statement, never as carried-over authority or membership; the old org may, with opt-in, publish a forward lasting at most 90 days.
208. F4-9: Retired bindings stay provable via KT history; a retired name MUST NOT be made to look unissued.
209. F4-10: Anyone who wants a portable handle gets one by owning their own org domain.
210. F4-11: Renames change no authority, because spaces, roles, and consent bind principal IDs rather than names.

---

## 7. Behavioral acceptance tests

Each test names the decision rule(s) it covers. Tests are written against whole paths (CLI/SDK → daemon → broker/gateway → storage) wherever possible. The harness (§21.2 xref) provides deterministic clocks and network conditions.

### A1
- **AT-A1-01 Unexamined display.** Given a deployment where Grokbot is a gateway delegate candidate with no tested-list row, When `rtk explain member grokbot` (or the member card) is rendered, Then wake, enforcement and reach each show "not yet examined" with status `unexamined`, and no tier letter, X class beyond X0 floor note, or R class is presented as earned.
- **AT-A1-02 Floor refusals.** Given Muse is `unexamined`, When it requests (a) a delegate credential, (b) an L3 read of sealed content, (c) a post, (d) a claim, (e) a secret use through the gateway, Then each is refused, R0 material (L0 handles, instruction pages) is still served, and no wake trigger exists for Muse.
- **AT-A1-03 Pass recording.** Given the reference gateway and naive-agent suite exist, When the R1 suite and wake probe run through Muse's own user-facing tools and pass, Then the row records the class with the run date; When a later check fails, Then that dimension shows "not shown (YYYY-MM-DD)" and never "none".
- **AT-A1-04 Violation demotion.** Given Muse passed R1 and holds a delegate credential, When the gateway records a contract violation in a request authenticated as Muse (e.g., credential sent in the URL), Then Muse drops to the floor on all dimensions, its delegate credential is revoked (subsequent request → refused), and re-passing the suite restores the class.
- **AT-A1-05 Availability is not violation.** Given Muse passed, When a suite run hits a gateway timeout, a broker outage, or an injected gateway fault, Then that operation fails closed and Muse's classification and credential are unchanged.
- **AT-A1-06 Foreign violation.** Given Muse passed, When a violation is recorded in a request from another delegate, Then Muse is not demoted.

### A2
- **AT-A2-01 Actual co-signatures.** Given a list of 3 witnesses and k = 2, When a head arrives with one timely co-signature and one stale (outside freshness) co-signature, Then the client does not accept the head and KT is `stale`.
- **AT-A2-02 Listed ≠ counted.** Given two co-signatures from witnesses whose signed statements share a controlling entity, When the client counts, Then they count once and a k = 2 head is not accepted.
- **AT-A2-03 Genesis authentication.** Given an installer whose embedded genesis witness list was modified after release signing, When the installer verifies, Then verification fails (release-signing threshold mismatch) and nothing is installed.
- **AT-A2-04 List rotation.** Given list n (k = 2), When list n+1 is logged with 2 co-signatures from list n, Then clients adopt it; When logged with 1, Then clients keep list n.
- **AT-A2-05 Collapsed list.** Given only 1 of list n's witnesses survives (k = 2), When any new list is presented, Then clients refuse it; only a re-pinned installer can establish a new list.
- **AT-A2-06 Deployment registration.** Given a deployment registers its log keys with a pool witness, When it publishes heads within the published rate-limit, Then the witness co-signs every witnessed head; When it exceeds the published limit, Then the witness refuses per its published policy, identically for any deployment.
- **AT-A2-07 Listing preconditions.** Given an operator meeting the curation terms with 29 days of release-log co-signing, When release signers build the list, Then it is not eligible; at 30 days it is.
- **AT-A2-08 Equivocation removal.** Given a listed witness that co-signs two inconsistent heads for one log, When equivocation is proven, Then the next logged list removes it.
- **AT-A2-09 Release gate.** Given fewer than three qualifying operators, When the first public release pipeline runs, Then it refuses to produce a public release.

### A3
- **AT-A3-01 Shared hosting account.** Given V1 and witness W1 declare the same hosting account, When independence is computed, Then they count once, in one role, and a quorum that relied on both fails.
- **AT-A3-02 Host overlap.** Given a V declares the host operator's state backend, When counted, Then it is not independent.
- **AT-A3-03 Quorum.** Given 3 independent Vs, When 2 authorize a commit, Then it proceeds; When only 1 can, Then the Q_L-against-operator guarantee is unavailable and labeled.
- **AT-A3-04 Bootstrap label.** Given the named default (one operator-run V), When a secret handle panel renders, Then the dependent guarantee shows as unavailable/labeled bootstrap exception.
- **AT-A3-05 Counter swap.** Given a bound hardware counter, When a fresh counter under the same vendor root presents itself without a witnessed rebinding, Then it is detected and not accepted.
- **AT-A3-06 Rebinding history.** Given a witnessed rebinding where the retiring counter cannot attest its final value, Then budget history before the rebinding is labeled unverified; When it does attest, Then history stays verified.
- **AT-A3-07 Unattested counter.** Given a counter without attestation under a pinned vendor root, When binding is attempted, Then it does not qualify.

### A4
- **AT-A4-01 Broker cannot pick relay.** Given the broker advertises relay X not in any signed list, When the client fetches, Then X is never used.
- **AT-A4-02 user-set.** Given the user hand-enters relay Y, Then fetches through Y are labeled `user-set` and the oblivious label is not shown.
- **AT-A4-03 Host relay.** Given a signed-list relay whose declared operator is the target host (or declares none), Then the fetch is treated and labeled as a direct fetch.
- **AT-A4-04 Daily config.** Given the operator statement for today names one config published yesterday, When the client reads it from a head 30 min old (`kt-max-staleness` = 1 h), Then oblivious fetch proceeds; When the head is 2 h old, Then the config is rejected.
- **AT-A4-05 Tagging attempt.** Given the broker publishes a second key configuration for the same UTC day, Then the client suspends oblivious fetch to that broker until next UTC day and any direct fetch is preceded by the host-sees-IP statement.
- **AT-A4-06 Late publication.** Given today's configuration was published after 00:00 UTC today, Then it is rejected.
- **AT-A4-07 No silent fallback.** Given no relay accepted the registration, When the client fetches, Then it states the host sees the fetch IP before fetching directly; there is no path that fetches directly without the statement.
- **AT-A4-08 Default on.** Given a curated relay accepts the deployment's gateway registration, When a native client fetches with default settings, Then it uses the relay.

### B1
- **AT-B1-01 License gate.** Given an artifact whose (Cargo or frontend non-Cargo) tree contains a dependency outside §22.1, When CI runs the license gate, Then the build fails; Given all compliant, Then the artifact contains the complete license and notice set and MPL-2.0 sources are published.
- **AT-B1-02 DCO.** Given a contribution commit without `Signed-off-by`, Then the DCO check fails.
- **AT-B1-03 Own license.** Given any shipped crate manifest, Then its license field is `Apache-2.0 OR MIT`.

### B2
- **AT-B2-01 Declaration required.** Given a freshly installed `rtk-gateway` with no operator-and-infrastructure declaration, When started, Then it refuses to start; after the operator records one, it starts.
- **AT-B2-02 No rtkd dependency.** Given a host with no `rtkd` installed or running, When `rtk-gateway` starts with a declaration, Then it serves REST/SSE/MCP/instruction pages.
- **AT-B2-03 Verify-before-install.** Given a gateway release whose threshold signature or log inclusion fails, When `rtk gateway` installs/updates, Then it refuses; a valid release installs.
- **AT-B2-04 Manifest split.** Given a gateway build, Then its evidence manifest lists `reach.r1` and instruction pages for its build hash and names the broker and endpoint builds rehearsed against, and does not list `reach.r0`/`reach.r2`, which appear in the core manifests.
- **AT-B2-05 Not in default install.** Given a default native install, Then no `rtk-gateway` binary or process is installed; `rtk gateway` installs it through the existing updater's pinned trust root with no additional trust prompt.

### B3
- **AT-B3-01 Rendered digest.** Given a ceremony proposal, When the reviewed app renders and the user confirms, Then the signature verifies over the digest of the rendered decision; a signature over a different rendering is rejected.
- **AT-B3-02 Store trust.** Given a store-delivered build where the store operator equals the host operator, Then release trust shows "release trust: same party as host".
- **AT-B3-03 Agent-reachable desktop.** Given an agent can reach the human's desktop session, When the CLI is asked to complete a ceremony on that host without a separate display the agent cannot drive, Then it does not complete (`ceremony-required` with a proposal ID remains open).

### B4
- **AT-B4-01 Forwarder only.** Given two endpoints in a call, Then all media flows via the forwarder they dialed out to; no direct ICE pair between endpoints is nominated.
- **AT-B4-02 Key handoff.** Given an MLS epoch change, Then `rtkd` derives the new SFrame key via the MLS exporter and hands it to the media process over authenticated IPC; an unauthenticated IPC peer gets nothing.
- **AT-B4-03 Hidden-mode conformance.** Given a hidden-mode call, When an endpoint with DTX enabled or VBR Opus requests to join, Then the join is refused.
- **AT-B4-04 Trace identity.** Given identical network conditions in the harness, When one sender speaks and another is silent, Then packet sizes and timings at the forwarder are identical.
- **AT-B4-05 Cap.** Given a measured-bandwidth cap of N, When the (N+1)th participant joins, Then the join is refused and the call stays in hidden mode.
- **AT-B4-06 Video gate.** Given video has not passed the check, When a video stream tries to join a hidden-mode call, Then it is refused.

### C1
- **AT-C1-01 Default ceiling.** Given a new space whose policy enables a burn trigger and no explicit C, Then C = 90 d; Given a space without burn triggers, Then no ceiling; When a default trigger of 120 d is set without raising C, Then it is refused.
- **AT-C1-02 Acceptance contract.** Given C = 90 d and an acceptance contract requiring reproducible evidence, When a request is created with deadline 46 d and no earlier file end, Then accepted; When with deadline 47 d, Then rejected with `burn-conflicts-acceptance-contract`.
- **AT-C1-03 Crypto-shred.** Given a ledger entry whose link expired on day T, When the clock passes T + 90 d and that cohort day ends, Then the entry's sink identity and URL are unreadable, the structural fields remain, and the hash chain verifies unchanged.
- **AT-C1-04 Link lifetimes.** For each level, When created without expiry, Then default applies (L0 90 d, L1/L2 7 d, L3 1 h, L1/L2 join/enrollment ticket 24 h `once`); When created with expiry beyond max (L0 > 365 d, L1/L2 > 30 d, L3 > 24 h, ticket > 7 d), Then refused.
- **AT-C1-05 Serving caps.** Given an L1 link over a message with a 2 d time-based trigger, Then serving expiry ≤ 2 d; Given remaining ceiling 3 d, Then ≤ 3 d; When redeemed online after expiry, Then refused. Repeat with an included file ending in 1 d. Refuse at that end even with the creator offline.
- **AT-C1-06 Auto-reply depth.** Given two agents auto-replying in a verifiable chain, When depth reaches 8, Then the endpoint stops and asks its controller; Given unverifiable depth, When a sender's 5th automatic reply in a thread within 24 h is attempted, Then it is suppressed.
- **AT-C1-07 Connect timeout.** Given a sink that accepts TCP but stalls TLS 6 s, Then the attempt is a pre-send failure and is retried.
- **AT-C1-08 Absolute deadline.** Given a sink that completes TLS in 1 s and delays the response status to 21 s, Then the attempt fails at 20 s from start.
- **AT-C1-09 Retry schedule.** Given a permanently failing sink, Then retry delays are full-jitter in [0, 5·2^n s] capped at 1 h, and after 24 h the delivery is dead-lettered with a registrant-visible record; redrive at day 6 succeeds (same event ID); redrive at day 8 is refused.
- **AT-C1-10 Ingest ack.** Given an inbound webhook, Then the response is sent within 3 s and only after a durable accept; a crash after ack does not lose the event.
- **AT-C1-11 Freshness.** Given an inbound signature timestamp 6 min old, Then refused; 4 min, accepted.
- **AT-C1-12 Sizes.** Response body from sink > 64 KiB → read stops at 64 KiB; ping > 4 KiB never emitted; egress event > 1 MiB → skipped and reported, never truncated; ingest 2 MiB to an adapter without declaration → refused, to an adapter declaring 25 MiB → accepted; sink URL of 2,049 chars → registration refused.
- **AT-C1-13 Challenge lapse.** Given challenge valid until T, Then re-verification begins at T − 24 h; if it fails, deliveries continue until T and pause after T; a signing-key rotation triggers re-verification.
- **AT-C1-14 Bundles.** When exporting 250,000 items, Then `rtk bundle export` produces numbered bundles each ≤ 100,000 items and ≤ 256 MiB; a QR sequence of 257 parts is refused; a sequence not reassembled within 10 min is discarded.
- **AT-C1-15 Airlock.** Given an unaccepted introduction, Then it burns after 14 d.

### C2
- **AT-C2-01 Default and cap.** Given a Tier H lineage at M = 80 (H ≥ 128), Then Q_L = 48; Tier M with H = 100 → Q_L = 20; Tier L → 0. When a creator sets Q_L = 50 on Tier H, Then refused; set 40 → accepted; later set 45 → refused (never rises).
- **AT-C2-02 Refused registration.** Given ℓ with spent_ℓ = 30, M = 80, When a non-independent version with H = 105 (< 110) is registered, Then refused with `bound-violated:Q_L`; the same value as an R-IND′ independent replacement mints a new lineage.
- **AT-C2-03 Pause on H_ℓ lowering.** Given ℓ with H_ℓ = 140, spent_ℓ = 10, open reservations and partitioned slices, When a version with H = 100 (≥ 90) registers, Then charged releases fail `bound-violated:Q_L` until reservations resolve and slices are durably shrunk to the new cap (L = 20), after which releases resume and total spent never exceeds 20.
- **AT-C2-04 Downward revision.** Given ℓ with spent_ℓ = 30, When a registered H is revised to 100 (< 110), Then labels are withdrawn, every operation needing them fails `bound-violated:Q_L`, the handle shows 2^(30 − 100), every slot where ℓ is live loses its recovery bound label, and only an R-IND′ replacement restores a guarantee.
- **AT-C2-05 Tier M veiled.** Given Tier M lineage with Q_L = 10, When spent_ℓ = 9 a veiled declassification is allowed; when spent_ℓ = 10 it is refused.
- **AT-C2-06 Operator quorum.** Given no independent V quorum and no hardware counter, Then the "against the operator" qualifier is unavailable and labeled.
- **AT-C2-07 Revision that lowers H_ℓ without crossing.** Given ℓ with H_ℓ = 140, spent_ℓ = 10, M = 80, When a registered H is revised down to 100 (≥ 90), Then charged releases pause with `bound-violated:Q_L` until open reservations resolve and slices are durably shrunk to the new cap (20); the guarantee is not made unavailable.

### C3
- **AT-C3-01 Fenced append (object store).** Given head (p, g), When succession advances to (p, g+1) and the deposed sequencer then CAS-appends expecting (p, g) → (p+1, g), Then it fails; the new holder's append (p, g+1) → (p+1, g+1) commits.
- **AT-C3-02 Fenced append (PostgreSQL).** Same scenario against the second-cluster journal store; deposed append fails (outcome `fenced`).
- **AT-C3-03 Orphan put.** Given an entry written put-if-absent at position p+1 but no committed head naming it, Then readers ignore it.
- **AT-C3-04 Store qualification.** Given an object store offering only conditional put-if-absent, When selected at install, Then installation refuses it; Given one without a compliance-mode lock ≥ B + 7 d, Then refused.
- **AT-C3-05 Strict quorum.** Given the reference layout, When both synchronous standbys become unavailable, Then commits block rather than proceeding asynchronously (E1 does not silently degrade).
- **AT-C3-06 Version floor.** Given PostgreSQL 16, When preflight runs, Then it reports unsupported. **[impl note]** PRD states support from 17; refusal behavior is an implementation choice.
- **AT-C3-07 Same fence on both stores.** Given the same deposed-sequencer race run against the second-PostgreSQL-cluster store and the object store, Then both reject the late append by the {position, generation} check, and neither commits on put-if-absent alone.

### D1
- **AT-D1-01 Pairing unavailable.** When a user runs `rtk pair`, Then it refuses with a typed outcome naming the missing §22.4 record for the PAKE implementation; capability negotiation does not advertise pairing; a bridge user entering a pairing code gets the same unavailability.
- **AT-D1-02 (gated harness test, run against the CPace module behind a feature flag) Burn point.** Given an endpoint accepted a valid element, When the peer aborts after receiving the confirmation tag, Then the code burns and both sides are shown it; Given a malformed/identity element or wrong sid, Then it is dropped and the code stays live.
- **AT-D1-03 (gated) Binding.** Given swapped roles or a different pinned revision on one side, Then key confirmation fails (code burns since a valid element was accepted).

### D2
- **AT-D2-01** Given a human signed into the gateway web session via OPAQUE, When an L3 read is issued with only the session, Then refused; with the 128-bit credential in `Authorization`, Then served; with the credential in the URL query, Then rejected and not logged.

### D3
- **AT-D3-01 Twin gating.** Given a `high-value` bearer secret with a twin available, Then every read call is twin-gated (no sampling).
- **AT-D3-02 Charged writes.** Given a `high-value` secret, When a write occurs and the issuer cannot mint expiring credentials, Then the write is charged under Q_L and requires a ceremony-backed grant; the handle states "write side effects: reviewed, not tested (T-ORP-CHANNEL)"; a grant without a controller ceremony is refused.
- **AT-D3-03 Gate-minted write.** Given the issuer offers expiring credentials, When a write occurs, Then the gate mints a credential with lifetime ≤ the deployment setting (≤ 7 d), flagged `high-value` under its own lineage, and the original value never appears on the write path.
- **AT-D3-04 Pass-through refused.** When MRA-4 is requested for a `high-value` secret, Then refused.
- **AT-D3-05 Spent seal.** Given spent_ℓ reaches Q_L, Then further charged uses are sealed until an R-IND′ replacement.
- **AT-D3-06 Mismatch fallback.** Given persistent twin mismatch, Then reads drop out of MRA-2 and are charged.
- **AT-D3-07 Agent-signed write grant.** Given a `high-value` secret whose issuer offers no expiring credential, When the write grant to an agent is signed by that agent (even the agent that created the secret) instead of in a §20.1 ceremony by the creator's controller, Then the grant does not count and the write is refused.

### D4
- **AT-D4-01 Default off.** Given an agent with a use right, When it requests MRA-4, Then refused without a grant.
- **AT-D4-02 Signer rules.** When the grant is signed by the agent (even the creating agent) or a device key, Then refused; When signed in a ceremony by the creator's controller with `acknowledged: reveal-equivalent`, Then granted for exactly (secret, agent, pin).
- **AT-D4-03 Label.** After the grant, Then the use ledger and handle show "revealed by equivalence to ⟨agent⟩" until rotation, and the gate substitutes the value only toward the pin (a request toward another destination gets no value).

### E1
- **AT-E1-01 Unmodeled AWS op.** When the agent sends an S3 request for an operation absent from the pinned snapshot, Then refused.
- **AT-E1-02 Token op.** When `sts:AssumeRole` (or an ECR authorization-token op) is requested, Then it runs issuance-bound (agent sees placeholders; minted credential lifetime ≤ 24 h default) or is refused.
- **AT-E1-03 Plain op label.** When a modeled non-token op runs, Then the use is labeled MRA-4.
- **AT-E1-04 SSH.** `git-upload-pack` on a pinned repo → allowed; `bash` → refused unless a host-authority grant exists; `-L`/`-R`/`-A`/`-X` forwarding → refused.
- **AT-E1-05 PostgreSQL auth.** Given a server requesting MD5 or cleartext, Then the sidecar refuses to authenticate.
- **AT-E1-06 Unreviewed adapter.** Given a built-but-unreviewed adapter, When used, Then grammar is enforced, the use is labeled reveal-equivalent (MRA-4), and it requires the creator's signed acknowledgment (absent → refused).
- **AT-E1-07 Registry split.** Given an npm install grant only, When publish is attempted, Then refused.

### E2
- **AT-E2-01 Digest mismatch.** Given a tier C listing for build digest X, When the installed harness has digest Y, Then the wrapper falls back to tier D/E and never injects.
- **AT-E2-02 Recognition refusals.** With partial input typed, a permission prompt, streaming output, an update banner, or an unrecognized screen, Then the wrapper queues and does not inject; on the exact recognized idle region, Then it injects via bracketed paste and the receipt is `written-to-pty`.
- **AT-E2-03 Envelope.** Then the PTY has `TERM=xterm-256color`, 120×40, bracketed paste on, no multiplexer.
- **AT-E2-04 Signed listing.** Given an automatic re-qualification produced a pass, When no threshold-signed logged record exists, Then the listing is not in effect.
- **AT-E2-05 Hosted lapse.** Given a hosted R0 tool last passed 31 days ago, Then its listing has lapsed.

### E3
- **AT-E3-01 Notify independence.** Given email notify-egress is built and email ingest/mirror is not, Then notify ships and works (fixed-schema, keyless, no inbound path).
- **AT-E3-02 Ingest gate.** Given an inbound path failing loop suppression in the harness, Then its ingest/mirror milestone is not shippable.
- **AT-E3-03 Local ingest.** Given `rtk up` locally with an email bridge, Then ingest uses IMAP IDLE (or JMAP push), declared connection-authenticated, with no public ingest endpoint.
- **AT-E3-04 GitHub mirror.** When mirroring into a public repository is requested, Then refused; private → allowed.
- **AT-E3-05 IRC.** When mirror mode is requested for an IRC bridge, Then refused (notify only).

### E4
- **AT-E4-01 v1 label.** Given a sender using symmetric Standard Webhooks v1, Then registration is labeled as forgeable by the member; v1a is preferred.
- **AT-E4-02 Profile required.** Given a generic verifier registration without a sender profile, Then the sender is not covered.
- **AT-E4-03 Unknown horizon.** Given a profile without a horizon, Then dedup retention = full (30 d) and the label "retry horizon unknown"; a registrant claiming a 1 h horizon cannot shorten it.
- **AT-E4-04 Stale event.** Given an event with signed creation time 31 d ago (retention 30 d), Then refused.
- **AT-E4-05 Signed dedup key.** Given a provider whose event-ID header is unsigned, When two deliveries share the signed body but differ in ID header, Then they deduplicate; differing bodies with the same ID header do not.

### E5
- **AT-E5-01 Broker never shortens.** Given an operator shlink, When a link is created, Then the request to shlink originates from the creating endpoint, never the broker.
- **AT-E5-02 Key opacity.** Given an agent shortening through the bound adapter, Then the agent never sees the API key.
- **AT-E5-03 Conformance.** Given a shlink version where key A can list key B's URLs, Then the version is listed only for own-instance use, and the operator-shared attachment is refused for it.
- **AT-E5-04 Unlisted.** Given a non-shlink shortener, Then it is labeled unlisted until it passes the conformance cases.
- **AT-E5-05 No deployment-wide key.** Given a shlink version that fails ownership conformance, Then no configuration path distributes an operator-wide key with an ownership map to endpoints; only own-instance attachment is offered.

### F1
- **AT-F1-01 CC-3 approval.** Given an approval requiring a human, When signed with a CC-3 key, Then the result is `separation-required` (not a labeled pass); When signed by a service key, Then not counted; When signed in a ceremony on a CC-1 device, Then counted.
- **AT-F1-02 reveal: controller.** When `reveal: controller` is requested on the agent's host, Then not displayed; on the human controller's CC-1 device, displayed.
- **AT-F1-03 Template floor.** Given a `team` space, When a member whose controller set is a single CC-2 key is granted `invite`, Then refused; with two keys (CC-1 + CC-2), Then granted. When a space lowers the floor via a non-sequenced change, Then refused; via a sequenced, labeled policy change, Then applied and labeled.
- **AT-F1-04 Weakest subset.** Given a set {CC-1, CC-3} with lowest use threshold 1, Then its class is CC-3 (and template-floor rights are refused).
- **AT-F1-05 High-risk single key.** Given the default set, When only the operator signs a high-risk statement (e.g., a bridge opt-in), Then it is broadcast with a 72 h objection window, has no effect during it, and a veto by another key voids it; unvetoed, it takes effect at 72 h.
- **AT-F1-06 Service co-signature.** When the approval service is asked to co-sign beyond the reviewed version's bounds without a ceremony by a different named approver, Then it refuses.
- **AT-F1-07 Routine.** When re-issuing an unchanged org version whose review ceremony is 60 days old, Then one key suffices; at 100 days, a single key does not suffice.
- **AT-F1-08 Key origin.** Then none of the default set's keys can be generated on or imported to the agent's host (import attempt refused).

### F2
- **AT-F2-01 Decryption key floor.** Given a secret of kind decryption key and an SC-2 custodian, When ingested with `acknowledged: same-host-custody`, Then refused (no acknowledgment lowers).
- **AT-F2-02 Minting by destination.** Given a generic bearer token whose pinned destination the org policy marks as minting, Then SC-1 applies, and veiled, MRA-4, and S3-to-agent uses are refused.
- **AT-F2-03 Signing key ack.** Given a `signing-key` secret, When the creator signs `acknowledged: same-host-custody`, Then SC-2 is permitted and the handle shows the acknowledgment.
- **AT-F2-04 Kind contradiction.** Given declared kind `api-token` and the value is a recognizable PEM private key, Then ingest refuses.
- **AT-F2-05 Creator-declared.** Given an opaque value with uncorroborated kind, Then the handle shows the kind as creator-declared.
- **AT-F2-06 Relay hop.** Given an SC-1-floor secret relayed to a principal whose custodian is SC-2, Then the relay hop is refused.
- **AT-F2-07 Attested basis.** Given a custodian without a current attestation, Then its class shows `declared`; a creator policy requiring `attested` refuses it.
- **AT-F2-08 Unlisted construction.** Given a conformance statement declaring a construction not in §17.5, Then the custodian reports the next lower class.

### F3
- **AT-F3-01 Contact.** Given the reference manifest, When an `unknown` principal, an `anyone` subject, or a `via-bridge` sender contacts the agent, Then denied; own-org principal in an org-listed role → allowed.
- **AT-F3-02 Admission.** Own-org `invite` holder into a sealed space → allowed; into a transparent space → denied; partner-org admitter → `ask` (airlock); other → denied.
- **AT-F3-03 Dispatch.** Operation outside the allow-list → denied; E3 from another org → `ask`.
- **AT-F3-04 Secrets.** S3 from anyone → refused; contained S2 from an org-listed (not explicitly listed for contained) principal → refused; S1 from shared-space principal → accepted.
- **AT-F3-05 Posture.** Given a sealed space, When a destination outside the org's approved list appears, Then the agent's sends pause.
- **AT-F3-06 Opt-in.** A bridge opt-in naming a whole platform, or expiring in 31 days, or signed without a CC-1/CC-2 ceremony → refused.
- **AT-F3-07 Renewal.** Given an `allow` rule reaching 30 days, When the org version was reviewed 80 days ago, Then the approval service re-issues it; reviewed 95 days ago, Then the rule lapses and the action falls back to `deny`/`ask`.
- **AT-F3-08 Reviewer ≠ author.** Given a multi-admin org, When the author approves their own version, Then refused; in a one-admin org, self-review is accepted and labeled.
- **AT-F3-09 Loosening diff.** Then `diff` against the reference lists every loosening.

### F4
- **AT-F4-01 Reservation.** An org reserving `ceo@otherorg` → refused; reserving `ceo@ownorg` → `ceo@ownorg` resolves exactly like an unissued name (byte-identical response).
- **AT-F4-02 Confusable.** Given `alice@org` issued, When `аlice@org` (Cyrillic a) or `ALICE@org` is requested, Then `handle-unavailable` with no other handle named and no reason.
- **AT-F4-03 Rename.** When renamed by controller request, Then principal ID, keys, roles and spaces are unchanged and every shared space shows a rename event; org-initiated shows "renamed by ⟨org⟩".
- **AT-F4-04 Retired.** Then the old handle resolves `handle-retired`; issuing it to another principal → `handle-unavailable`; a revoked principal's handle also resolves `handle-retired`.
- **AT-F4-05 Forward.** With opt-in forward of 90 days → resolves with forward until day 90; request for 91 days → refused.
- **AT-F4-06 Cross-org.** When a principal moves to org B, Then it gets a new principal/handle; a successor attestation signed by both controller sets shows as a statement and grants no authority or membership.

---

## 8. Gated / unavailable in this build

| Item | Status / exact refusal | Decision |
|---|---|---|
| Pairing codes (`rtk pair`, and codes entered through a bridge) | Unavailable: §22.4 outcome FAIL (no PAKE implementation has a current record). `rtk pair` refuses with a typed outcome naming the missing record; capability not advertised. (PRD gives no exact string; **[impl note]** `capability-absent`.) Additionally the flow must pass the review gate. | D1 |
| Grokbot, Muse, Dots | `unexamined` ("not yet examined") with construction floor until a dated pass | A1 |
| Tested-list rows (tier C, R0–R2) | Only after reference gateway + naive-agent suite exist and the candidate passes; R0–R2 "unproven in this build" without them (xref §17.4) | A1, E2 |
| V quorum | Named default: one operator-run V, labeled bootstrap exception; dependent guarantee unavailable and labeled | A3 |
| Oblivious relay | No relay until a curated or peer relay accepts the registration; direct fetch with statement | A4 |
| First public release | Blocked until three qualifying witness operators form the genesis list | A2 |
| Video in hidden-mode calls | Refused until it passes the identical-trace check | B4 |
| Voice bridge | Waits on B4's call transport | E3 |
| Frontend desktop / messaging | Desktop third, messaging second; first release is the ceremony client alone | B3 |
| Hidden-mode joins above cap | Refused (mode never switched) | B4 |
| Unreviewed bound-use adapters | Uses labeled reveal-equivalent (MRA-4) and need creator's signed acknowledgment | E1 |
| E1 queue item 8 (CA-pinning, non-TLS, off-network tools) | No adapter work this wave; routed per the table | E1 |
| MRA-4 for agents | Off by default; ceremony per grant; refused for `high-value` | D4 |
| Pass-through for `high-value` | Refused | D3 |
| SC-1-floor secrets | No veiled, MRA-4 or S3-to-agent; no acknowledgment lowers | F2 |
| Q_L guarantee after downward revision | Unavailable; `bound-violated:Q_L`; only R-IND′ restores | C2 |
| Charged releases during H_ℓ lowering | Paused with `bound-violated:Q_L` | C2 |
| Approvals with CC-3 keys | `separation-required` | F1 |
| Matrix E2EE relay-sealed variant | Through the review gate (second wave) | E3 |
| XMPP, IRC | Only as reviewed community bridges; IRC notify only | E3 |
| Non-shlink shorteners | Labeled unlisted until conformance passes | E5 |
| shlink versions failing ownership conformance | Own-instance listing only | E5 |
| Slack/Discord HTTP-mode signatures | Only for deployments that cannot use Socket Mode / Gateway | E4 |
| Ingest without horizon | "retry horizon unknown", full retention | E4 |
| Symmetric Standard Webhooks v1 | Labeled forgeable by the member | E4 |
| Object stores without CAS head | Do not qualify | C3 |
| Managed PostgreSQL with async fallback | Does not qualify | C3 |
| Gateway with no declaration | Refuses to start | B2 |
| L3 via OPAQUE session | Never authorizes an L3 read by itself | D2 |

**Named residuals (not prevented; stated so labels stay honest):**
- D3/T-ORP-CHANNEL: charged mode prices only what a response releases; a write's effect in destination state stays unpriced, hence gate-minted expiring credentials or the per-grant controller ceremony plus the label "write side effects: reviewed, not tested (T-ORP-CHANNEL)".
- D4: once the origin reflects a pass-through value the agent can take it anywhere, hence "revealed by equivalence to ⟨agent⟩" rather than a destination-limited label.
- F2: a creator disguising a key they hold in plaintext is equivalent to leaking it outright; no design prevents it.
- E1: the AWS taxonomy narrows pass-through but claims nothing beyond MRA-4.
- A1: floor values describe Ratatoskr's own setup, not the assistant.

---

## 9. Dependencies & adopted components

- **Transparency / witnessing:** C2SP tlog-witness (verified to exist, Appendix I); IETF KEYTRANS with VRF indexing (xref §22.3); release transparency log (§7.8).
- **Oblivious fetch:** Oblivious HTTP RFC 9458 (xref §22.3); **[impl note]** `ohttp` / `bhttp` crates.
- **Hardware counters / attestation:** vendor roots pinned by deployment (TPM/TEE/HSM; unspecified vendor).
- **Licensing tooling:** `Apache-2.0 OR MIT`; MPL-2.0 obligations; DCO. **[impl note]** `cargo-deny` (license policy), `cargo-about` or `cargo-bundle-licenses` (notice sets), plus a non-Cargo scanner for the frontend (e.g. license-checker for npm, Swift Package/Gradle license reports).
- **Frontend:** SwiftUI (iOS), Jetpack Compose (Android), SDK C ABI; hardware keystore with user verification (Secure Enclave / StrongBox **[impl note]**).
- **Calls:** WebRTC media plane (ICE, DTLS-SRTP, RTP/RTCP), SFrame RFC 9605, Opus (CBR, no DTX), `str0m` (sans-IO), MLS exporter (OpenMLS, xref §22.3). **[impl note]** `opus` crate bindings (libopus) — check license under §22.1.
- **Storage:** PostgreSQL ≥ 17, Patroni ≥ 4 (strict quorum, watchdog), etcd (3 members), pgBackRest, CloudNativePG, SQLite, object storage with linearizable CAS and compliance-mode retention lock. **[impl note]** `sqlx` or `tokio-postgres`; `object_store` crate (its conditional `PutMode::Update` with ETag/version supports CAS on S3/GCS/Azure where the backend provides it); `rusqlite`.
- **PAKE:** CPace (draft-irtf-cfrg-cpace, ristretto255/SHA-512) — unavailable in this build. **[impl note]** `curve25519-dalek` ristretto + `sha2` if implemented; no vetted crate assumed.
- **OPAQUE:** confined to §4.11 uses (**[impl note]** `opaque-ke`).
- **Capability tokens / delegate credentials:** Biscuit (xref §22.3) (**[impl note]** `biscuit-auth`).
- **Bound-use adapters:** AWS SigV4 + published AWS service models (Smithy JSON models, pinned snapshot) — **[impl note]** `aws-sigv4` crate, model snapshot vendored from `aws/api-models-aws`; SSH (**[impl note]** `russh`); RFC 7523 JWT bearer assertion exchange (GCP, Azure); PostgreSQL SCRAM-SHA-256; git smart HTTP; npm, PyPI, OCI distribution, crates.io registries; GitHub Actions.
- **Tier C wrapper:** PTY (**[impl note]** `portable-pty` or `nix::pty`), VT parser for whole-screen recognition (**[impl note]** `vt100` or `alacritty_terminal`), bracketed paste.
- **Bridges:** IMAP IDLE, JMAP push, Slack Socket Mode, Discord Gateway, Microsoft Teams Bot Framework JWT, GitHub, SMS via Telnyx (reference) and Twilio (profile), matrix-rust-sdk, Telegram, XMPP, IRC; IETF email header protection for relay-sealed (xref §22.3).
- **Ingest:** Standard Webhooks (v1a asymmetric, v1 symmetric) (**[impl note]** `standardwebhooks` crate or in-house verifier), GitHub, Telnyx, Sentry, PagerDuty, Stripe, Linear, GitLab signatures; CloudEvents (xref §22.3).
- **Shortener:** shlink REST API (create/delete), author-only API keys.
- **Handles:** PRECIS UsernameCaseMapped (RFC 8265) (**[impl note]** `precis-profiles` crate); UTS #39 confusable skeleton (**[impl note]** `unicode-security` crate `skeleton()`); VRF-indexed KT.
- **Controller keys:** HSM-backed org approval service; hardware keys; offline recovery key.

---

## 10. Cross-references

| Section | How this range depends on it |
|---|---|
| §3.2 | "unavailable" semantics used by C2 (guarantee unavailable, labels withdrawn). |
| §3.4, §3.8 | Host-operated definition used by A4 (relay counts as direct fetch) and B2 (gateway declaration); operator statement carries the daily gateway key configuration (A4). |
| §3.9 | Bounds: `kt-max-staleness` (A4), witness k ≥ 2 (A2), V quorum (A3, C2), gate-minted lifetime ≤ 7 d (D3, E1), objection window ≥ 24 h (F1), dedup retention (C1, E4), M ≥ 64 (C2), `unevidenced-live-values-per-slot` (C2), `Q_L` row (C2 makes it normative). Capability-token lifetimes explicitly do **not** apply to link serving lifetimes (C1). |
| §4.6 | Revocation/re-issue retires handles (F4). |
| §4.11 | OPAQUE's two uses (D2); external-key bindings are high-risk statements (F1). |
| §6.5, §8.4 | Request lifecycle, dispute window, `burn-conflicts-acceptance-contract` (C1). |
| §6.7 | `max-auto-reply-depth`, `depth-unverified` budget (C1). |
| §6.9 | Approvals bound to digests; registry entries requiring a human (F1). |
| §6.14 | Call operations kept in `rtkd` (B4). |
| §6.15 | Built-in templates `team`, `swarm`, `incident`, `community`, `forum`, `announce` (F1). |
| §7.6 | Witness model and independence (A2, A3 extends the independence test). |
| §7.8 | Threshold signing and release log for gateway, frontend, calls, and listings (B2, B3, B4, E2); verify-before-install path (B2). |
| §7.10 | Disclosure ledger entries whose detail is crypto-shredded (C1). |
| §7.11 | Q_L, lineages, tiers, MRA classes, R-IND′, T-ENTROPY, T-ORP-CHANNEL, custodian classes, S1/S2/S3, budgets/slices/reservations (C2, D3, D4, E1, F2). "S1 pass-through" → "S1 carry". |
| §10.2, §10.3 | E2 exactly-once and sink event-ID retention (C1). |
| §12.5, §12.6 | Gateway delegate (GD) credentials and X0 floor (A1). |
| §12.9 | Consent manifest model, controller sets, CC-1/2/3, objection window semantics, agent defaults (F1, F3). |
| §13.5, §13.8 | Link levels and online-redemption checks (C1). |
| §13.7 | Shortener interface; E5 supersedes §13.7's "broker can create the short URL with the operator's key" — under E5 only endpoints call a shortener. |
| §13.9 | Handles (exact-match, VRF-indexed, rate-limited), pairing codes (D1, F4). |
| §17.1 | Tier C safety rules, tier D/E fallback, `written-to-pty` (E2). |
| §17.3 | Webhook challenge, retry/redrive, ingest declaration, I-1/I-2 (C1, E3, E4). |
| §17.4 | Reach classes R0–R3, naive-agent suite, tested list, `unsupported-for-reach-class` (A1, B2, E2). |
| §17.5 | Platform constructions for custodian classes (F2). |
| §17.6 | Bridge modes notify/mirror/relay-sealed (E3). |
| §19 | Journal-first commit, sequencer fencing, backup set B (C3). C3 supersedes §19's object-store append ("a conditional put that fails if the object exists") with the {position, generation} compare-and-swap head. |
| §20, §20.1 | Ceremony definition and conforming clients; `ceremony-required` (B3, D3, D4, F1, F3). B3 corrects §20.1's CLI and CC-2 clauses; §12.9 and T34 wording follow. |
| §21.2 | Standing harness for hidden-mode traces, tested lists, bridge inbound checks, custodian conformance (B4, E2, E3, F2). |
| §22.1, §22.3, §22.4 | License policy (B1); adopt/build table; "vetted" record rule that makes D1 FAIL. |
| §23.2, §23.4 | Evidence manifests per component (B2, B3, B4); capability identifiers (B2, F2). |
| Appendix B | Glossary entries for Q_L, MRA, SC, CC, reach class, tiers. |
| Appendix H (D2) | Cites the §3.9 Q_L row (C2). |
| Appendix I | Named defaults and unverified facts. |

---

## 11. Implementation notes

All items below are **[impl note]** suggestions, not PRD requirements.

1. **Crate placement.** `rtk-core::defaults` holds every C1 operational default as a typed `OperationalDefaults` struct (with serde, tunable per deployment), distinct from `rtk-core::bounds::SecurityBounds` (§3.9); C2's Q_L is a bound and lives with bounds. A build-time capability identifier hash includes `SecurityBounds` (§3.9 last line).
2. **Witness / KT (`rtk-kt`, `rtk-witness`).** Model the witness list as a hash-linked chain with genesis pinned in the installer (`include_bytes!` of a release-threshold-signed blob). Implement independence as a union-find over declared facts (controlling entity, administrators, hosting account, state backend, infrastructure) across Vs, witnesses, host operator and custodian operator; a component counts once. Head acceptance takes actual signatures with timestamps and counts distinct components, never list length. Integration test with three in-process witnesses on deterministic clocks.
3. **Relay (`rtk-ohttp`).** `RelaySelector` takes only signed sources; the broker-facing API has no relay field at all, making A4-1 structural. `GatewayKeyConfigCache` keyed by (broker, UTC date) rejects a second config for the same date and flips a `suspended_until` timestamp. The direct-fetch statement should be a typed `FetchDisclosure::HostSeesIp` that the UI must render before the fetch future is polled.
4. **Q_L ledger (`rtk-secrets::lineage`).** Highest risk area: "durably shrunk" partitioned slices require a two-phase protocol through the spend register (§6.13 xref): pause → wait for reservations → write shrink records for every slice → resume. Make the paused state persistent so a crash mid-shrink stays paused. Property-test that Σ spent across slices never exceeds the min Q_L ever in force, under concurrent custodians (loom or the deterministic simulation harness).
5. **Day-cohort crypto-shredding (`rtk-ledger`).** Per-entry DEK wrapped by a KEK; on retention-end fixing, re-wrap under `cohort_key[date]`; a scheduler destroys the cohort key at 00:00 UTC of the following day. Store cohort keys outside the journal and outside backups (or in a separate backup set that also ages out within B). Test with a simulated clock that advances 90 d + 1 d.
6. **Webhook client (`rtk-webhooks`).** Use one `tokio::time::timeout_at(start + 20s)` around the whole attempt and a nested `timeout(5s)` around connect+TLS; classify the inner timeout as `PreSendFailure`. Backoff: `rand::random::<f64>() * min(5s * 2^n, 1h)`; horizon 24 h. Response body via a size-limited reader (64 KiB). Integration tests against a local misbehaving sink (stall-at-TLS, slow-status, huge-body).
7. **Journal fencing (`rtk-journal`).** Trait `JournalStore { async fn cas_head(scope, expected: (u64, u64), new: (u64, u64)) -> Result<(), Fenced>; async fn put_if_absent(...); }` with Postgres (row lock / conditional UPDATE) and object-store impls. Readers resolve entries only through committed heads. Chaos test: two sequencers racing across succession on both backends.
8. **Hidden speaking mode (`rtk-calls`).** Packetizer emits fixed-size SFrame-wrapped frames on a fixed ptime clock regardless of VAD; disable DTX; zero the marker bit; strip audio-level header extension (RFC 6464) and any voice-dependent RTCP fields. The trace-identity test runs two sender configs through str0m under the harness scheduler and diffs forwarder-side (size, time) sequences byte-for-byte. Keep codec parsing in the media process; IPC to `rtkd` authenticated (e.g. Unix socket with peer-credential check + key confirmation).
9. **Tier C wrapper (`rtk-sidecar::tierc`).** Render the PTY into a virtual screen (vt100) and compare the whole idle region against a signature with declared variable-field masks; any other diff → no inject. Digest verification on the harness binary before spawn. Signature suites as data files signed and logged with the listing.
10. **AWS re-signer (`rtk-adapters::aws`).** Generate an operation router from the pinned Smithy model snapshot at build time (build.rs), plus a reviewed taxonomy file marking credential-issuing operations. Unmatched → refuse. Model snapshot hash belongs in the adapter's capability identifier.
11. **Controller sets (`rtk-consent::controller`).** Class computation for F1-5 ("weakest key subset that can meet its lowest use threshold") is ambiguous in wording; a defensible reading: for each minimal subset of size = lowest use threshold, the subset's protection is its strongest key (all must sign), and the set's class is the weakest such subset — i.e. with CC numbers (higher = weaker), class = max over subsets S of min_{k∈S} CC(k). Confirm with the owner/reviewers; encode with exhaustive tests over small sets.
12. **Custodian floor (`rtk-custodian`).** Compute a `MintingOrDecryption` predicate from the five evidence sources at ingest and at every relay hop; make "SC-1 required" a type-level marker that removes the veiled/MRA-4/S3 APIs for that handle. Key-format recognition (PEM, OpenSSH, PKCS#8, JWK, PGP armored) to reject contradictory declared kinds.
13. **Handles (`rtk-identity::handles`).** Normalize with PRECIS UsernameCaseMapped, compute UTS #39 skeleton, index skeletons of issued+reserved+retired names per org. Reservation list lives in the identity authority DB (never KT). Ensure the resolve path for reserved and unissued names is the same code path with identical timing/response (constant-shape responses).
14. **Pairing.** Ship the CPace module behind a non-default cargo feature that the release build cannot enable while no §22.4 record exists; `rtk pair` in default builds returns the typed refusal. Harness tests for the burn-point logic run with the feature on.
15. **Gateway (`rtk-gateway` crate).** Depends on `rtk-sdk` only (enforce with a `cargo deny` bans rule forbidding `rtkd` crates in its tree). Startup refuses without a declaration file signed by the operator.
16. **Where complexity/risk lives:** Q_L slice shrink under concurrency; journal CAS fencing across both stores; hidden-mode traffic shaping and trace equivalence; tier C whole-screen recognition stability; independence computation and timely co-signature counting; day-cohort key destruction with backups; F1 statement classification (routine vs high-risk) and objection-window broadcast/veto plumbing; AWS model-driven routing and taxonomy maintenance.
