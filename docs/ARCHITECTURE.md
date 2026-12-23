# Ratatoskr implementation architecture (v2)

This is the engineering contract every crate in this repository follows. Requirements live in `context/PRD.md`; the implementation-oriented extraction of every PRD section is in `context/spec/NN-*.md` (entities, typed operations with exact outcome strings, state machines, defaults and bounds, MUST rules, behavioral acceptance tests). `context/spec/00-feature-inventory.md` lists all 801 features and `docs/feature-map-{a,b}.md` maps each to an owning crate. When this document and the PRD disagree, the PRD wins and this document is fixed.

v2 incorporates an adversarial review by GPT-6 Astra and a Claude auditor. Recommendations that added layers without serving a PRD requirement were declined; see §11.

## 1. Runnable components

| Binary | Package | Role |
|---|---|---|
| `rtkd` | `rtkd` | Headless daemon. One binary, roles by subcommand: `run` (supervisor + endpoint), `custodian`, `broker` (embedded), `bridge <platform>`, `sandbox` (re-exec entry, runs before any async runtime starts), `ext-host`, `authority`, `witness`, `verifier`. Serves the local API. |
| `rtk` | `rtk-cli` | CLI over the local API. `--json` with a stable, capability-identified schema; exit codes from the single outcome→exit-code table in `rtk-api`. `rtk rehearse` links `rtk-harness` (feature `rehearse`, on by default). |
| `rtk-broker` | `rtk-broker` | Standalone broker/sequencer server (WSS + HTTPS, TLS 1.3). The same library runs embedded in `rtkd broker`. |
| `rtk-gateway` | `rtk-gateway` | Separate component for R1 agents: REST, SSE, MCP, instruction pages; built only on the public SDK (`rtk-sdk` and the crates it re-exports), with its own custodian (B2). Refuses to start without an operator-and-infrastructure declaration. |
| `rtk-calls-media`, `rtk-forwarder` | `rtk-calls` | Endpoint media process and reference forwarder (B4: WebRTC media plane via `str0m`, SFrame keyed from the MLS exporter, never peer to peer). |
| `rtk-mcp` | `rtk-mcp` | MCP server (stdio, and HTTP with OAuth at the edge) exposing the `rtk-api` operations as tools. |

No graphical frontend ships (P15). `rtk-ffi` provides the C ABI for frontends and other languages.

## 2. Crates, tiers, and dependency direction

A crate may depend only on crates in **lower tiers**, or on crates **earlier in its own tier's list**. `xtask tiers` enforces this order in CI.

Tier-1 crates depend only on tier 0, with two exceptions: `rtk-secrets` uses `rtk-policy`'s capability-token wrapper, and `rtk-explain` composes every tier-1 evaluator. A tier-1 machine that needs another domain's decision (delivery needs a burn decision, a wake grant, or an operation's effect class) takes that decision **as an input** computed by its driver, instead of calling the other crate. This keeps the machines independently buildable and replayable. Likewise tier-2 crates do not depend on each other except `rtk-store-pg` → `rtk-store`; a crate that needs persistence it cannot get from tier 0 defines the narrow trait it needs, and the tier-3 assembler (`rtk-sdk`, `rtk-broker`, `rtk-authority`) implements it.

| Tier | Crates (in order) | Nature |
|---|---|---|
| 0 Contracts | `rtk-types`, `rtk-codec`, `rtk-env`, `rtk-crypto`, `rtk-proto` | No I/O (except `rtk-env`'s system clock and failpoint config). |
| 1 Decisions | `rtk-identity`, `rtk-policy`, `rtk-secrets`, `rtk-retention`, `rtk-wake`, `rtk-delivery`, `rtk-labels`, `rtk-explain` | **Sans-I/O, deterministic.** The §15.4 deterministic domain. |
| 2 Infrastructure | `rtk-net`, `rtk-ipc`, `rtk-api`, `rtk-mls`, `rtk-store`, `rtk-store-pg`, `rtk-kt` | I/O adapters and adopted protocols. |
| 3 Services | `rtk-webhooks`, `rtk-links`, `rtk-broker`, `rtk-authority`, `rtk-custodian`, `rtk-calls`, `rtk-sdk`, `rtk-wasm`, `rtk-bridges`, `rtk-adapters` | Pure decision modules + thin async drivers. |
| 4 Surfaces | `rtkd-core`, `rtkd`, `rtk-cli`, `rtk-mcp`, `rtk-gateway`, `rtk-ffi` | Assembly, processes, user surfaces. |
| Dev | `rtk-harness`, `rtk-testkit`, `rtk-e2e`, `xtask` | `rtk-harness` may depend on tiers 0–3 (it drives their pure machines); `rtk-testkit`/`rtk-e2e` on anything; none of them is a dependency of a shipped crate except `rtk-harness` via `rtk-cli`'s `rehearse` feature. |

### Crate responsibilities

| Crate | Owns | Spec files |
|---|---|---|
| `rtk-types` | Newtype IDs (`PrincipalId`, `DeviceId`, `SpaceId`, `ThreadId`, `RequestId`, `MessageRef`, `Seq`, `Generation`, `OrgId`, `SecretHandleId`, `LinkId`, `RegistrationId`, `AttemptId`, `EffectId`, `ProposalId`, …); shared enums (message `Kind`, `OpClass`, `EffectClass`, `E3Stance`, `WakeLevel`, `BurnClass`, label kinds, the eight evidence statuses, X0–X2, SC-1–SC-3, CC-1–CC-3, D1/D2, wake tiers, reach R0–R2, link levels L0–L3, MRA-1–MRA-5, use classes); **`Outcome`** (§3.2); `Timestamp`, `DurationMs`; the **bounds registry** (`defaults` module: every §3.9 row and §25 C1 value, each with its default, its bound, and a `check()` that yields `bound-violated:<parameter>`); the **capability registry** (§4.1); the opaque non-secret **`SecretHandle`**. | all (catalog), 01, 03, 09, 17, 19 |
| `rtk-codec` | RCE, the canonical deterministic binary encoding (§4.2), as a serde `Serializer`/`Deserializer`. | 03 |
| `rtk-env` | The injection seam (§3.3): `Clock`, `SystemClock`, `ManualClock`; named failpoints; `TraceSink` and the trace record schema. | 16 |
| `rtk-crypto` | Typed wrappers over adopted primitives (P4/P16): Ed25519 with domain-separated `StatementClass`; X25519; HPKE **from the MLS provider (`hpke-rs`)**, not a second implementation; ChaCha20-Poly1305; STREAM AEAD for attachments; HKDF/HMAC-SHA-256; SHA-256; Argon2id within §3.9 bounds; effect derivations `effect_id`/`ext_key`/`args_commitment` (§10.3); franking commitments (§9.4); the `Rng` trait (`rand_core::CryptoRngCore`); `ComputePool` (bounded, std-thread based, no tokio); `KeyStore` trait with the Argon2id-wrapped key-file implementation (`0600`, machine-binding record, monotonic counter); zeroizing containers. OPAQUE (`opaque-ke`), sshsig, OpenPGP and WebAuthn (passkey assertion, `passkey-auth`) verification behind features. | 02, 05, 08, 09 |
| `rtk-proto` | Every **core** wire structure: `PublicHeader` (exactly the §6.3 fields), `SealedBody`, `DeliveryAnnotation`, receipts, `AttemptRecord`, `OutcomeRecord`, `DisclosureIntent`, `EvidenceEvent`, `AuthorityEvent`, journal entry envelope, device certificate, principal credential, consent manifest, controller statements, capability offer/selection, `Frame` and core frame bodies (§4.3), custodian protocol messages (use, ingest, relay, reserve), bundle format with freshness stamp (§5.1), ceremony proposal/decision types. Typestate: `UnvalidatedMessage` → `ValidatedMessage` → `DispatchableMessage`. `FrameTransport` trait. | 02, 03, 04, 08, 09, 15, 17 |
| `rtk-identity` | Principals, devices, device certificates, device sets, org roots and identity-authority keys, enrollment tickets, admission validation checks (a)–(f), join-consent (`VerifiedJoinConsent`), rotation, recovery, revocation scope, controller sets, statement classes, thresholds, objection windows, controller-set change evaluation, handle normalization (PRECIS UsernameCaseMapped, UTS #39 skeletons), workspace identity rules. | 02, 10, 11, 19 |
| `rtk-policy` | Roles, grants, rights, scoped/read grants, delegates; **capability tokens (Biscuit)** wrapped behind one function that adds time facts from the injected `now`, bounds evaluation by facts/iterations only (never the wall clock), and creates tokens with the injected RNG; effective authority (§12.1); **the operation registry** (`OperationDescriptor`: op name, args schema, required rights, `op_class`, effect class and E3 stance, approval and ceremony requirement); enforcement classes and map; consent manifests and evaluation (§12.9, F3 reference manifest); link rights ceiling and verdicts (§13.5–13.6); space templates (§6.15); join modes. | 10, 04, 11, 12, 19 |
| `rtk-secrets` | Pure §7.11 decisions: use policies and use classes, mediated/veiled rules, MRA-1–MRA-5 accounting, use passports, budgets (`none`/`partitioned`/`sequenced`), spend registers, the per-lineage leakage ledger, `Q_L`/`L_ℓ`/Λ, tiers H/M/L, twin comparison, relay policy intersection and budget transfer, issuance closures and quarantine, high-value rules (D3), pass-through rules (D4), custodian floors (F2), V-epoch and rollback-anchor rules. | 06, 07, 19, 20 |
| `rtk-retention` | Burn and retention: envelope and precedence, triggers, burn feed, burn-vs-delivery decisions, tombstones and chain verification, acceptance evidence after burn, derivatives and managed quotes, burn-sync gate staleness decision (§6.7, §8); chains, checkpoints, receipts, audit-log records, reporting and franking (§9). | 08, 04 |
| `rtk-wake` | Wake as a send mode, requested vs granted, wake rights, budgets, coalescing, hygiene, role-addressed wake, inbox write protection, activation decisions, notification levels (§11). Decisions only; file drop and activation I/O live in `rtk-adapters`. | 09 |
| `rtk-delivery` | Sequencer **machine** (acceptance, dedup, fencing decisions, generations, succession statements and anchors, §10.1, §18.2–18.4); request lifecycle (§6.5); claims and leases (§10.4, §14.2); the **effect machine** (effect classification, attempt-journal protocol PB1–PB5, E2 lookup, reconciler, `outcome-unknown`, §10.2–10.4); retry, poison, DLQ, redrive; registers (§6.13); budgets and cost model (§14.3); cancellation, andon, interrupts, notices, taint, inherited constraints (§14); approvals, reactions, progress (§6.9); derived patterns (§6.6); the **webhook egress and bridge/notify outbound machines** (authorize step and delivery state machine, §17.3, §17.6, §10.6). | 03, 04, 09, 12, 13, 14, 15 |
| `rtk-labels` | Confidentiality labels, label history, exposure marks, the four disclosure paths, host-confidential evaluation (§3.4–3.6); two inventories and egress declarations (§7.5); disclosure ledger entry state machine (§7.10, C1 day-cohort shredding decisions); evidence-status registry; the **prohibited and label-reducing combination registry** with stable rule IDs over a neutral `ConfigFacts` description (§23.3); security-UX typed answers (§20). | 01, 05, 16, 17, 18 |
| `rtk-explain` | Pure composition: `preflight::evaluate(&PolicySnapshot, &Action) -> PreflightReport` calling each tier-1 evaluator (the same functions execution calls); explain report types and Mermaid rendering (§21.1, §21.5). Data gathering for explain lives in `rtk-sdk`/`rtk-broker`. | 16 |
| `rtk-net` | The **only** constructor of outbound connections (HTTP, WebSocket, SMTP, IMAP): §17.3 network policy (normalize, resolve every record, validate, pin the address, no redirects, size and time caps, operator allowlist, `first_byte_written` for pre-call vs post-call failure typing); TLS 1.3 client and server configuration (rustls + aws-lc-rs, recorded suites, 0-RTT off, private-CA pinning, SPKI pins); HSTS helper; ACME client (feature `acme`); OHTTP client/relay/gateway (feature `ohttp`). Tests use the operator internal-destination allowlist and a pinned test CA, never a bypass. | 03, 13, 14 |
| `rtk-ipc` | Local IPC: framing over Unix sockets (named pipes on Windows, `cfg`-gated), peer credentials per OS (`SO_PEERCRED`, `getpeereid`), per-client tokens (each agent gets its own, §4.9), `PeerRequired` fail-closed guard. | 02, 14 |
| `rtk-api` | The surface operation registry: operation IDs, request/response DTOs (serde JSON), JSON Schemas, the outcome set per operation, and the single outcome→exit-code table; OpenAPI and MCP tool-schema generation; a typed local-API client. CLI, local API, MCP and gateway all use it, so every surface has the same operations and outcomes. | 14, 13 |
| `rtk-mls` | OpenMLS with a **Ratatoskr provider**: adopted crypto, RNG injected through `rtk-crypto::Rng`, and an `MlsStorage` trait that `rtk-sdk` implements over an endpoint-store transaction, so MLS state commits **inside the same SQLite transaction** as outbox and history writes. Staged API: process → `StagedCommit` → caller runs Ratatoskr checks (join-consent, membership locks, header-as-AAD, requirements extension) → merge in the caller's transaction. Profiles `standard` and `long-term-confidential` (hybrid HPKE where the provider offers it, else the profile is `capability-absent`), the required-capabilities GroupContext extension, membership locks, `VerifiedJoinConsent`-only Welcome construction, exporter secrets (locators, SFrame), history policy. | 05, 02 |
| `rtk-store` | Storage traits (§5) and the **single implementation of the commit protocol and restore** over them; the SQLite backend (per-shard writer thread with batched group commit and weighted fair queuing, reader pool, `journal_mode=WAL`, `synchronous=FULL`, `busy_timeout`, `BEGIN IMMEDIATE` for sequenced transactions); the SQLite journal store; the object-store journal (S3-compatible conditional writes, feature `object-journal`); the endpoint store; the **restore decision** as a pure module (a function of journal status and witnessed heads, §19) that `rtk-harness` can replay. | 15, 09 |
| `rtk-store-pg` | PostgreSQL backend of the same traits: the §19 fencing construction (`SELECT … FOR UPDATE` first, re-read under the lock, unique constraints, READ COMMITTED), the PostgreSQL journal store with `(scope, position)` uniqueness plus generation check, durability labeling (synchronous quorum vs `acknowledged writes may be lost on failover`). | 15 |
| `rtk-kt` | Key transparency log (VRF-indexed, exact-match lookups), witness co-signing (C2SP signed notes / tlog-witness) and the witness role, verification states and fork response, release transparency and operator statements (record and verification), relay lists and gateway key configs (A4), handle KT attributes. | 05, 11, 19 |
| `rtk-webhooks` | Standard Webhooks signing and verification, CloudEvents envelope, RFC 9421 holder-bound requests, the one connect-recheck-sign-send step every delivery goes through (`send`), an egress dispatcher over `rtk-delivery`'s machine, challenge verification, circuit breakers, ingest verifiers and the generic profile model (E4). Used by the broker (pings, member delivery) and endpoints (egress under `EffectRunner`, ingest). | 13 |
| `rtk-links` | Fixed notice schema with sealed locators (§17.6), links L0–L3, link boxes (`age`), verbs, lifecycle and revocation, redemption machine, pastes, locator pages (byte-identical static), instruction pages model, shortener client (shlink, E5), join requests and handles operations. Used by the broker (serving, redemption) and endpoints (creation). | 11 |
| `rtk-broker` | Broker library: session PoP authentication (§4.9), WSS/HTTPS/SSE/long-poll bindings, one single-writer actor per space feeding per-shard writers, sequencing through the `rtk-delivery` machine and `rtk-store` traits, fan-out (one ciphertext per space, per-recipient pointers), queue limits and catch-up, backpressure (`overloaded`), wake granting, receipts, directory (§13.1), link serving, ping and member-delivery webhooks, host-terminated ingest (I-2), KT serving, content-free push dispatch (APNs/FCM; `capability-absent` without credentials), lease coordinator (`LeaseCoordinator`: single-node, PostgreSQL lease row, openraft cluster), federation peering, journals and restore driver, operator statement serving. | 03, 09, 11, 15 |
| `rtk-authority` | Identity authority service: principal credential issuance and revocation feed, enrollment tickets and device-code rendezvous, org enrollment, handle namespace (F4), re-identification, external-key status monitor, the org approval service (F1), OPAQUE server (feature `opaque`), and the V verifier role (§7.11, bootstrap exception labeled). | 02, 07, 10, 11 |
| `rtk-custodian` | The only crate that can name the secret **value** type. Ingest and use APIs over `rtk-ipc`, HPKE envelopes, budgets and ledgers via `rtk-secrets`, relay, scrubbing, `BoundAdapter` trait with `CredentialPlacement` (header, basic auth, signer input such as SigV4, TLS client key, SASL step) — the custodian performs the injection or signature; adapters as feature-gated modules (`adapter-http`, `adapter-aws`, `adapter-ssh`, `adapter-postgres`, `adapter-git`, `adapter-registry`, `adapter-llm` for OpenAI- and Anthropic-style APIs); a custodian-terminated egress proxy with a local CA for long-lived platform sessions; a `verify-mac` operation for ingest; whole egress events signed and sent with a `compat-hmac` secret; the V client; veiled-use cell protocol. Refuses any E2/E3 use without a journaled `attempt_id`. | 06, 07, 20 |
| `rtk-sdk` | Endpoint library ("the library"): device identity and keys (`KeyStore`), enrollment and admission (via `rtk-identity`), MLS state (via `rtk-mls`), the validation pipeline (typestate) and dispatch gates, offline outbox, broker client over `FrameTransport`, every space/thread/message/request/reply/mention/locator/register/approval operation, the **`EffectRunner`** (§3.4), attachments (STREAM chunks, blob transfer), projections, archives, endpoint backups, bundles import/export, recovery and safe rejoin, the state a newly admitted device is handed and its confirmation by a second holder ([newcomer-state.md](notes/newcomer-state.md)), per-member capability issuance, the projection of sealed roles onto the rights the broker enforces, introductions and airlock, reputation signals, local search index, ceremony proposal rendering and digest (shared with `rtk-ffi`), explain/preflight data gathering, link/webhook/notify creation through `rtk-links`/`rtk-webhooks`, and, behind feature `calls`, sequenced call control and the per-epoch SFrame key handoff over `rtk-calls`. Re-exports the public SDK surface used by `rtk-gateway`. | 02–05, 08, 09, 11, 15, 16 |
| `rtk-wasm` | `ExtensionHost` trait; `wasmi` default, `wasmtime` feature; generation-tagged handle table; the eight-axis meter (§16.3); capability binding and lifecycle; hot swap (quiesce, revoke, migrate, rollback); high-risk extensions run in `rtkd ext-host`. | 12 |
| `rtk-bridges` | Notify-egress senders and ingest/mirror per platform, each behind its own feature (`email`, `slack`, `github`, `discord`, `sms`, `teams`, `matrix`, `telegram`, `voice`), identity mapping, loop suppression, author opt-ins, relay-sealed email (OpenPGP via `pgp`, feature `openpgp`), signed inbound mail (OpenPGP, and S/MIME via feature `smime`), and the durable inbox behind the platforms that call the bridge. | 14 |
| `rtk-adapters` | Member adapter tiers B–F (§17.1): lifecycle-hook installers (Claude Code, Codex), the Tier C PTY wrapper with whole-screen idle-prompt recognition (feature `pty`), activation and lazy activation under a concurrency cap, skill/MCP tier definitions, file drop. | 13, 09 |
| `rtk-calls` | Call operations support, SFrame keying from the MLS exporter, the endpoint media process and the reference forwarder (str0m), hidden speaking mode traffic shaping, IPC from `rtkd`. | 04, 19 |
| `rtkd-core` | Supervisor and process roles; launch per install type (user install: supervisor spawns custodian and launcher, classifier reports SC-3 for unconfined agents; system install: service-manager units under separate identities); the **platform classifier** (host evidence and D classes here, shared §17.5 table and SC/X/CC labels in `rtk-labels::platform`); local API server (axum over Unix socket, generated from `rtk-api`, SSE streams); opt-in loopback HTTP; TOML configuration; `rtk up`; sandbox launcher (Linux user/mount/PID/net namespaces, seccomp, Landlock via the `rtkd sandbox` re-exec entry); mDNS LAN discovery (feature); notify sender wiring; the bridge process and its I-1 callback; the endpoint's egress and ingest webhooks; the call driver that owns the media and forwarder processes (feature `calls`). | 14, 15, 02, 13 |
| `rtk-ffi` | C ABI over `rtk-sdk` (the only crate allowed `unsafe`; its own `[lints]` table). | 14 |
| `rtk-harness` | Standing rehearsal harness (§21.2): drives the tier-1 machines and the services' pure modules with `ManualClock`, seeded RNG, an in-memory store model, a simulated network and fault schedule; many seeds in parallel; the canonical acceptance scenario as a model run (`rehearsed`); the trace checker that replays real-runtime traces into the machines. | 16 |
| `rtk-testkit` | Test support: build-and-locate binaries, in-process broker/daemon, temporary PostgreSQL clusters including a primary with two synchronous standbys and separate journal clusters, conforming and non-conforming E2 fakes, webhook sinks, platform fakes, S3 fake with conditional writes, test CA. | — |
| `rtk-e2e` | End-to-end tests with real processes: every acceptance scenario that crosses a process boundary, the canonical scenario on SQLite and PostgreSQL with process kill at PB1–PB5 and PB-B, restore drills, surface parity (CLI vs local API vs MCP vs gateway). | 16 + all |
| `xtask` | `cargo xtask ci`: fmt, clippy, tests, `cargo deny`, tier-order check, `forbid(unsafe_code)` assertion, dependency-manifest coverage, minimal build (`rtkd --no-default-features`), evidence manifest generated only from real test/harness/drill results. | 17 |

## 3. Cross-cutting contracts (fixed by tier 0)

### 3.1 Rules
1. `#![forbid(unsafe_code)]` in every crate except `rtk-ffi`.
2. **Typed outcomes.** One trait: `pub trait HasOutcome { fn outcome(&self) -> Outcome; }`. Every public error type implements it. Never report success when the truth is unknown (P8).
3. **Newtype IDs** in every public signature.
4. **Secrets are typed.** Key material lives in zeroizing containers without `Debug`/`Display`/`Serialize`. Everything outside `rtk-custodian` holds a `SecretHandle`; the value type is private to the custodian. No raw sign/MAC/decrypt API is exposed for a secret.
5. **Sans-I/O decisions.** Tier-1 crates and every service's `machine` module are synchronous functions of explicit inputs, returning decisions/effects. They never read a clock, draw randomness, or do I/O: they take `now: Timestamp` and `&mut dyn Rng`.
6. **Async edges.** Tokio; one task per connection; one actor per space; **every channel bounded**; every task owned by a `JoinSet` or task tracker that cancels it; `select!` branches cancellation-safe or documented. CPU-bound crypto runs on `rtk_crypto::ComputePool`, never on the I/O executor.
7. **Logging** with `tracing`; never log secret values, sealed content, passphrases, tokens, `effect_key`.
8. **No panic reachable from untrusted input**; parsers bound sizes and return typed errors; property tests cover every untrusted parser.
9. **Dependencies.** Declared once in root `[workspace.dependencies]` with `default-features = false` and minimal features; recorded in `docs/DEPENDENCIES.md` (why, alternatives, attack surface, features); `cargo deny check` passes. Optional surfaces (PostgreSQL, bridges, calls, gateway, OpenPGP, bound-use adapters, ACME, OHTTP, wasmtime) sit behind features so `rtkd --no-default-features` carries none of them.
10. Configuration never holds a secret value.

### 3.2 `Outcome`
`rtk_types::Outcome` is a single non-exhaustive enum covering every typed outcome in the PRD catalog (`context/spec/00-feature-inventory.md`, last section, filtered to genuine outcomes; label and state names are separate enums). Parameterized outcomes carry data (`BoundViolated { parameter }` → `bound-violated:Q_L`; `UnsupportedRequirement { id }`; `OutcomeUnknown { reason: Option<UnknownReason> }` → `outcome-unknown` / `outcome-unknown: evidence-gap`; `TimedOut` → `timed-out (state unknown)`). `Display` and serde produce the PRD's exact strings, and `FromStr` parses them back. Adding a variant later is allowed; renaming one is not.

### 3.3 The injection seam (`rtk-env`)
- `trait Clock: Send + Sync { fn now(&self) -> Timestamp; }` with `SystemClock` and `ManualClock`. Drivers read time only through a `Clock`; they may use `tokio::time::sleep` for waiting, but every decision input comes from `clock.now()`.
- **Failpoints:** `rtk_env::failpoint!("executor.after_journal")` at every persistence boundary named by the PRD (PB1–PB5, PB-B, journal append/apply, import progress). Inert unless configured (`RTK_FAILPOINTS=name=crash|error|sleep(ms)`), compiled in always so the real binaries can be crashed by e2e tests.
- **Trace:** `trait TraceSink { fn record(&self, rec: TraceRecord); }`; `TraceRecord { machine, input_digest, input: Vec<u8> (RCE), decision: Vec<u8> (RCE), at: Timestamp }`. Real drivers record machine inputs and decisions; `rtk-harness` replays inputs into the machines and checks the decisions match.

### 3.4 Effects: one runner
Every E2/E3 boundary (secret uses, egress webhooks, bridge posts, notify notices, shortener calls, issuance) goes through `rtk_sdk::EffectRunner` (driving `rtk_delivery::effect` machine): sign the attempt record with the device key → wait for the broker's durable journal acknowledgment (`journal-unavailable`/`fenced` → no call) → call with `ext_key` → record the outcome (sealed details as a space message, coarse status appended) → keep the local attempt log → emit the sealed `attempt` control message. The attempt record and any disclosure intent are **one** `EvidenceEvent` append. For secret uses, the endpoint journals the attempt and passes `attempt_id` and `ext_key` in the custodian use request; the custodian refuses E2/E3 uses without them. Both sides persist enough to resume after each PB crash.

## 4. Wire protocol (§5, §23.4)

### 4.1 Capabilities
`CapabilityId` is a stable string naming **exactly one semantics, permanently, including its bounds** (for example `rtk.cap.send-idempotency.scoped/1`, `rtk.cap.webhook.egress.standard-webhooks-v1a/1`, `rtk.cap.burn.view-once/1`). It is not a product version; a changed semantics gets a new ID and the old one may be **withdrawn**. The registry (`rtk_types::capabilities`) lists each ID with its kind, parameters, bounds, and withdrawn status; a golden test fails if an existing ID's definition changes. Offers and selections are signed by both sides and bound to the session proof of possession; a space's required capabilities live in an authenticated MLS GroupContext extension; there is **no fallback** — a missing requirement yields `unsupported-requirement:<id>`, a withdrawn one its own outcome. Gated capabilities (e.g. pairing, D1) are never offered.

### 4.2 RCE encoding
Canonical and self-delimiting: unsigned/signed varints in minimal form; byte strings and UTF-8 strings length-prefixed; **structs encoded as maps keyed by field name, keys sorted bytewise, every field present** (no declaration-order dependence); enums as `(variant name, payload)`; `Option` as an explicit tag; maps (`BTreeMap`) with sorted unique keys; sequences length-prefixed. Decoding rejects non-minimal varints, unsorted or duplicate keys, unknown or missing fields, trailing bytes, and anything over the caller's size limits. Every signature covers `domain_tag ‖ RCE(value)`. Golden vectors are committed for every journal and wire type.

### 4.3 Frames
`Frame { cap: CapabilityId, op: String, corr: u64, body: Vec<u8> }` — `body` is the RCE encoding of an operation-specific type defined by the crate that owns the capability. Core frames (session, send, deliver, receipts, attempts, cursor) are defined in `rtk-proto`; domain frames (links, webhooks, directory, KT, federation) in their crates. The broker routes by `(cap, op)` to registered handlers, so no single enum is edited by every crate.

### 4.4 Bindings
WSS (primary), HTTPS (request/response, blobs, SSE and long-poll fallback), local IPC, member delivery webhooks, bundles, and call media (separate component). TLS 1.3 only via `rtk-net`. Endpoints only dial out. Every frame and request is signed with the session key (PoP); TLS early data is off. Sessions resume from a cursor; sends carry idempotency keys scoped per sender device, per space, per request.

## 5. Storage (§19, C3)

```text
enum Scope { Space(SpaceId), Principal(PrincipalId), Org(OrgId), Deployment }   // each has exactly one owning sequencer
trait JournalStore {
    async fn head(&self, scope) -> Result<JournalHead>;                       // {position, generation, hash}
    async fn read_from(&self, scope, position, max) -> Result<Vec<JournalEntry>>;
    async fn advance_generation(&self, scope, generation, holder) -> Result<()>;   // succession moves the fence first
    async fn append_cas(&self, scope, position, generation, prev_hash, dedup_key, body) -> Result<AppendOutcome>;
        // AppendOutcome = Committed(head) | Deduplicated(prior entry) ; errors: Fenced | Unavailable
    fn qualification(&self) -> Qualification;                                 // Independent { kind } | LocalOnly
}
trait PrimaryStore {
    async fn sequenced(&self, space, lease) -> Result<SequencedTxn>;         // locks the fence row first (FOR UPDATE / BEGIN IMMEDIATE); Fenced if lease mismatch
    // all sequenced writes are methods on SequencedTxn; there is no other write path for sequenced state
}
```
Traits use `async fn` (RPITIT) with `Send` futures; the broker is generic over `<P: PrimaryStore, J: JournalStore>` and the binary selects concrete types at startup. The commit protocol (validate under fence → `append_cas` at `applied_through + 1` → apply and advance `applied_through` in one transaction → act) and the restore procedure are implemented **once** in `rtk-store` over the traits. Restore outcomes: authority journal incomplete → full fail-closed (cursor reads only); evidence journal incomplete → `outcome-unknown: evidence-gap` for every E2/E3 request since the last witnessed head, new E2/E3 refused. A `LocalOnly` journal never qualifies as independent: restore over it is fail-closed for E2/E3 and authority, and labels say so. The independent store is never the primary database or its backups.

## 6. Process model (§17.5)

`rtkd run` is the endpoint and supervisor. On a user install it spawns `rtkd custodian` (and optionally `rtkd broker`, bridges, `rtkd ext-host`) as separate processes connected through `rtk-ipc` (peer credentials + per-client tokens); the classifier then reports SC-3 for unconfined same-user agents, and X2 only where the `rtkd sandbox` construction (unprivileged user namespaces + seccomp + Landlock) succeeds. A system install (`rtk install --system`) creates service-manager units under separate identities, one custodian per service under the `rtk-custodian` user, and earns SC-2 while the §17.5 table's construction, a release-signed conformance record for the build and the KT-published statement digest are all in place. Platforms whose constructions are not built report `capability-absent`, never a weaker mechanism under a stronger name. A process fails closed when a required peer is missing; the supervisor restarts crashed children with backoff. The endpoint process never receives a secret value: `rtk secret put` streams the value from the CLI straight to the custodian ingest socket.

## 7. Testing strategy

Behavior first, through the interfaces users and callers use.
1. **`rtk-e2e`**: real `rtk`, `rtkd`, `rtk-broker`, `rtk-gateway`, `rtk-mcp`, `rtk-calls` processes (built and located by `rtk-testkit`), real SQLite and PostgreSQL, real TLS on loopback, real IPC. Covers process separation (the secret value never reaches the endpoint process or its IPC), crash points via failpoints and `kill -9`, restore drills, and the canonical scenario (§21.3) on both backends (`implementation-tested`).
2. **Integration tests** in each service crate through its public API, against both store backends where storage is involved.
3. **`rtk-harness`**: seeds in parallel over the pure machines; canonical scenario as a model run (`rehearsed`); trace checking of real-runtime traces.
4. **Unit tests** only for pure functions with many edge cases (bounds, encodings, derivations, combination rules — one test per rule ID).
5. **Property tests** for every untrusted-input parser.
6. **PostgreSQL is required**: tests fail when PostgreSQL binaries are missing unless `RTK_ALLOW_SKIP_PG=1` is set, in which case the evidence manifest records the backend as `unproven in this build`. The Linux system install's proof (`rtk-e2e` `system_install`) likewise fails without KVM, QEMU and a readable kernel image unless `RTK_ALLOW_SKIP_GUEST=1` accepts a run that leaves SC-2 unproven.
7. **Live model tests** (opt-in, `RTK_LIVE_MODELS=1`): real Claude and GPT agents drive Ratatoskr through the CLI and MCP surfaces.

## 8. Conventions

- Edition 2024; toolchain pinned in `rust-toolchain.toml`. `[workspace.lints]` sets `unsafe_code = "forbid"`; `rtk-ffi` has its own `[lints]` table.
- Conventional commits, small and often (`feat(rtk-broker): …`, `fix(rtk-store): …`, `test(e2e): …`).
- Each crate's `lib.rs` opens with a module doc naming the PRD sections it implements.
- Every gated capability returns its exact typed refusal and is not offered in negotiation (e.g. `rtk pair` → D1).
- Ratatoskr-designed security protocols carry evidence status `unreviewed` (§22.3); no label claims `enforced` for them.

## 9. Build waves

0. Workspace skeleton, tier 0 (`rtk-types`, `rtk-codec`, `rtk-env`, `rtk-crypto`, `rtk-proto`), `rtk-testkit` basics, `xtask`.
1. Tier 1 and tier 2 crates in parallel.
2. Tier 3 services and `rtk-harness`.
3. Tier 4 surfaces, `rtk-e2e`, canonical scenario on both backends.
4. Adversarial review rounds and completeness passes against `docs/feature-map-*.md` until dry.

## 10. Honest gaps (decided up front)

- macOS and Windows SC-2/X2 constructions (dedicated role users, Virtualization framework VMs, Hyper-V) and platform keystores (Secure Enclave, TPM, DPAPI) are not built in this repository's first pass; those platforms report `capability-absent` for them. Linux user and system constructions are built.
- Pairing (D1) is unavailable in this build by decision, with its typed refusal.
- **Flagged for the owner: passkeys use `passkey-auth`, not the `webauthn-rs` that §22.6 names.** `webauthn-rs` 0.5 needs OpenSSL, for which no license decision exists, and is MPL-2.0, which §22.1 admits only case by case; its OpenSSL-free line is unreleased. `rtk-crypto`'s `webauthn` feature wraps the substitute (ES256 only, user verification always, a complete authenticator-data envelope) and the reasons, alternatives and attack surface are in docs/DEPENDENCIES.md. Neither has a §22.4 vetting record.
- Real third-party platforms (Slack, GitHub, Discord, Telnyx, Twilio, Teams, APNs/FCM, S3) are exercised against conforming fakes; live use needs operator credentials.
- External independent review records (§22.4) cannot be produced by the project itself; every Ratatoskr-designed protocol stays `unreviewed`.

## 11. Review recommendations declined

- Separate `rtk-evidence`/`rtk-combos`/`rtk-capabilities` crates: the registries are modules in `rtk-labels` and `rtk-types`; one owner each without more crates.
- One crate per bridge platform or per bound-use adapter: per-platform and per-adapter features give the same minimal-build property (§22.8's purpose) with less ceremony.
- Vendoring the dependency tree into git: `Cargo.lock` pins versions and checksums; `cargo vendor` is a release-pipeline step, not committed source.
- A simulated Tokio runtime for the async crates: the harness drives the sans-I/O machines directly; real-runtime behavior is tested with real processes, failpoints and kills (§15.4 separates the two on purpose).
