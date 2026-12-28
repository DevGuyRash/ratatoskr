# Spec 17: Dependencies, security components, licensing, engineering doctrine; obligations, evidence status, combinations, capability negotiation, definition of done

Source: `context/PRD.md` lines 4083–4471, covering §22 (§22.1 License policy, §22.2 Risk as maintained attack surface, §22.3 Where security protocols come from, §22.4 What "vetted" means, §22.5 What Ratatoskr builds, §22.6 What Ratatoskr adopts, §22.7 Ratatoskr's own license, §22.8 Engineering doctrine) and §23 (§23.1 The obligation set is fixed, §23.2 Evidence status, §23.3 Supported, label-reducing, and prohibited combinations, §23.4 Capability negotiation, §23.5 Definition of done). Definitions pulled from outside the range for resolution (§2 principles, §3.2, §3.9, §4.9, §4.10, §6.5, §15.1–§15.4, §16.7, §17.5, §20.1, §21, §25 B1/C3/D1) are cited by section and marked as cross-references. Suggestions that are not PRD text are marked **[impl note]**.

---

## 1. Scope

This range defines the rules that govern what Ratatoskr may link into its build and how it is engineered, and the rules that govern what any given build may claim about itself. §22 fixes the license policy (allowed / case-by-case / forbidden, checked transitively with `cargo-deny`, not applicable to external services and separately installed programs), defines risk as **maintained attack surface** over six dimensions applied to every dependency **and every first-party component**, extends the inventory beyond the Cargo tree (native libraries, build scripts, proc macros, generated bindings, toolchain, browser assets, WASM extensions, X2 base/VM images, the PostgreSQL server version and configuration), requires pinning + checksumming + vendoring plus an **emergency patch process**, states for 31 security components whether Ratatoskr **adopts**, **designs**, or **builds** each and which go through the **review gate** (a Ratatoskr-designed security protocol carries evidence status `unreviewed` until an independent review is recorded, and until then its claims cannot carry an enforced label), defines "vetted" as exactly "a current §22.4 record exists", lists what Ratatoskr builds and what it adopts (with licenses to be re-verified), constrains Ratatoskr's own license, and states the **engineering doctrine** (stable pinned Rust, `#![forbid(unsafe_code)]` except one named FFI crate, invariants carried by types, typed secrets that cannot be logged or serialized, typed bound-use adapters, typed errors mapping to typed outcomes, no panic reachable from untrusted input, fuzzed parsers, sans-I/O protocol core, Tokio with one task per connection and one single-writer actor per space, bounded channels, bounded compute pool, atomically swapped immutable snapshots, cancellation-safe `select!`, structured task ownership, minimal and justified dependencies with default features off, `cargo-deny`/`cargo-vet`/embedded dependency lists, optional surfaces as separate feature-gated crates, and tier-1 cross-OS support that reports classes truthfully). §23 fixes the **obligation set** (nothing leaves it for lack of evidence), defines **evidence status** (8 values, recorded per capability × build × configuration) and the **required evidence by kind of claim**, the per-build **evidence manifest**, what a build may claim ("unproven in this build"), the finite combination-coverage obligation over the **security-relevant capability set *E*** with **parameter partitions**, pairwise coverage, 21 **named high-risk groups**, and listed gaps, the 83 **prohibited combinations** rejected at configuration time with a typed error, the 23 **label-reducing combinations** that are allowed with a computed and shown label, **capability negotiation** (stable identifiers, three kinds of capability, signed offer/selection bound to session proof of possession, space requirements in an MLS GroupContext extension, `unsupported-requirement:<id>`, `capability-absent`, no fallback, signed withdrawal), and the seven-part **definition of done** for each capability.

---

## 2. Entities & data

### 2.1 License policy (§22.1)

| Entity | Fields / content | Invariants |
|---|---|---|
| **LicenseClass** | `Allowed` \| `CaseByCase` \| `Forbidden` | Applies to every component linked into the build, checked **transitively**. |
| **Allowed licenses** | MIT, Apache-2.0, BSD-2, BSD-3, ISC, Zlib, Unicode-3.0, public domain | Permissive licenses that permit free commercial deployment. |
| **Case-by-case licenses** | MPL-2.0 | File-level copyleft: modifications to those files must be shared. (Cross-ref §25 B1: every artifact "makes the source of any MPL-2.0 component available as that license requires".) |
| **Forbidden licenses** | GPL; LGPL **for static linking**; AGPL; SSPL; BSL; Commons Clause; any license that restricts use | This is why OpenPGP support uses a permissively licensed implementation **in-process** (§22.6) and talks to GnuPG only **as a separate program**. |
| **External service / separately installed program** | e.g. a shortener, a webhook sink, a PostgreSQL server, a GnuPG agent, a telephony provider, a bridge platform | **Not part of the build.** Ratatoskr talks to them over a protocol and does not link them; the license policy does **not** apply to them. Their trust placement is stated in §3.1. |
| **Policy independence** | — | The license policy is independent of Ratatoskr's own license (§22.7), so it is fully evaluable now. |

### 2.2 Attack-surface assessment (§22.2)

Applies to **every dependency and every first-party component**. "A count of crates is not a risk metric on its own terms."

| Dimension | Question |
|---|---|
| **Privileged position** | Does it parse untrusted input, hold keys, or run with elevated privilege? |
| **Unsafe and native code** | How much `unsafe` Rust or native code does it contain? |
| **Reachable code** | How much code can untrusted input reach? |
| **Publisher count** | How many parties can push code into the build? (The number of dependencies matters here as supply-chain exposure; the count is **one input** to the assessment, not the metric itself.) |
| **Maintenance health** | How active is maintenance, and how quickly do security updates land? |
| **Ownership** | Who is accountable for the component? |

**First-party untrusted-input surfaces** that carry the same fuzzing, conformance, and vulnerability-response obligations as an adopted parser: the **link**, **webhook**, **gateway**, **bridge**, **local API**, **bound-use adapter**, and **bundle** surfaces (they parse untrusted input from the internet, from platforms, and from files).

### 2.3 Supply inventory (§22.2) — "The inventory covers more than the Cargo tree"

| # | Inventory item |
|---|---|
| INV-1 | native libraries, such as aws-lc and SQLite's C core |
| INV-2 | build scripts and proc macros |
| INV-3 | generated bindings, including the C ABI |
| INV-4 | the toolchain, with a pinned `rustc` and reproducible builds |
| INV-5 | the browser assets of any web client |
| INV-6 | WASM extensions |
| INV-7 | the base images and virtual-machine images used for X2 confinement |
| INV-8 | the PostgreSQL server version and configuration a deployment runs, **recorded with its evidence** |

### 2.4 Emergency patch process (§22.2)

Dependencies are **pinned, checksummed, and vendored**. "Pinning is not security on its own." Alongside that:
- advisories are monitored (**RustSec**, **GHSA**);
- a **published patch window** applies to critical issues;
- a **single dependency can be bumped without unrelated changes**.

### 2.5 Replaceability (§22.2)

"Interfaces allow replacement, not interchangeability." Wrapping a dependency behind an internal interface makes it replaceable; it does not make providers interchangeable. **Security-relevant replacements** that require **rerunning the full evidence set**: the **MLS implementation**, the **persistence format or backend**, the **WASM runtime**. (Cross-ref §16.7: "Changing runtimes is a security-relevant change … requires rerunning the extension evidence set, including differential tests.")

### 2.6 Security component provenance (§22.3)

Decision kinds: **Adopt** (protocol + reviewed/maintained implementation), **Designed by Ratatoskr** (a Ratatoskr security protocol or composition), **Build** (platform code with explicit security invariants). "RG" = goes through the review gate.

| ID | Component | Decision | Review gate |
|---|---|---|---|
| SRC-01 | MLS and HPKE | **Adopt** the protocol and a reviewed implementation (OpenMLS and its provider), including validation and key-lifecycle behavior. | — |
| SRC-02 | TLS and its crypto provider | **Adopt** both: rustls plus a **recorded** provider (aws-lc-rs by default; ring is an alternative). Exact configuration: **TLS 1.3 only**, with the recorded suites, entered in §22.4. "Pure Rust" is **not** an assurance criterion. | — |
| SRC-03 | WebAuthn | **Adopt** the verification machinery. Enrollment, device admission, and recovery (§4.2–4.6) are Ratatoskr-designed security protocols. | RG (enrollment, admission, recovery) |
| SRC-04 | OpenPGP and SSH signature formats | **Adopt** maintained, permissively licensed implementations for parsing, verification, and OpenPGP encryption (§22.6); talk to `gpg-agent`, OpenPGP cards, and `ssh-agent` through their published protocols. The two-way identity binding, the role bindings and their lifecycle, and the use of these keys as controller keys (§4.11) are Ratatoskr-designed statements over adopted signatures. | RG (bindings, role bindings, controller-key use) |
| SRC-05 | Email header protection | **Adopt** the IETF header-protection profile for cryptographically protected email, with an implementation **verified against it**. The relay-sealed bridge's use of it is Ratatoskr's. | RG (relay-sealed bridge use) |
| SRC-06 | Password hashing | **Adopt** Argon2id (RFC 9106) with recorded parameters within the bounds of §3.9. **bcrypt is not used.** | — |
| SRC-07 | Augmented PAKE for server-held passphrase records | **Adopt** OPAQUE and a maintained implementation. Its **two uses** (§4.11: a human's sign-in to a bridge or gateway web session; passphrase-based retrieval of an encrypted backup). | RG (both uses) |
| SRC-08 | Pairing codes | **Adopt** a CFRG-specified **balanced** PAKE with a maintained implementation. **If none meets §22.4, pairing codes are unavailable in that build.** The pairing flow is Ratatoskr's. | RG (pairing flow) |
| SRC-09 | Capability tokens | **Adopt** the Biscuit specification and its reference implementation. Used by link tickets, consent filters, secret use policies, and delegate credentials. | — |
| SRC-10 | Controller-key separation, controller sets, and consent statements | **Designed by Ratatoskr** (domain-separated statement classes over adopted signatures, thresholds, and objection windows). | RG |
| SRC-11 | Secret custody | **Adopt** HPKE for envelopes. The custodian protocol (custodian keys in KT, use policies, use classes, substitution at the gate, budget modes and spend registers, relay with policy intersection and budget transfer, the ingest API, scrubbing) is **designed by Ratatoskr**. **Until reviewed, S2 carries evidence status `unreviewed` and cannot be labeled enforced-conditional.** | RG |
| SRC-12 | Bound-use adapters | **Designed by Ratatoskr per service**, over the service's published API and adopted signature, MAC, and AEAD schemes. **Each adapter, with its reflection declaration**, goes through the review gate, and **its uses cannot be labeled opaque until it does**. | RG (each adapter) |
| SRC-13 | Locators | **Adopt** the AEAD. The locator-key distribution and resolution rules are a Ratatoskr composition. | RG |
| SRC-14 | Franking | **Adopt** a published committing-encryption franking construction. Its integration with MLS is Ratatoskr's. | RG (MLS integration) |
| SRC-15 | Key transparency | **Adopt** the IETF KEYTRANS architecture and a reviewed construction, including its VRF-based indexing. Witness co-signing uses an established transparency-log witness protocol, under the witness model of §7.6. | — |
| SRC-16 | Release transparency and operator statements | **Adopt** an established transparency-log design with the same witnesses. | — |
| SRC-17 | Attachment and archive encryption | **Adopt** HPKE plus a STREAM-style streaming AEAD. The composition is Ratatoskr's. | RG (composition) |
| SRC-32 | File-use instructions | **Adopt** HPKE. Review hiding and binding, recipient verification, transit length, key authority and retirement, retry, succession and recovery confidentiality together. | RG (composition) |
| SRC-18 | Link boxes | **Adopt** the `age` format and a maintained implementation. The composition (an identity layer, an inner passphrase layer, and the signed provenance record) is Ratatoskr's. | RG (composition) |
| SRC-19 | Call media | **Adopt** SFrame (RFC 9605) keyed through the MLS exporter, and a maintained real-time media transport. The keying integration is Ratatoskr's. | RG (keying integration) |
| SRC-20 | Oblivious fetch | **Adopt** Oblivious HTTP (RFC 9458) and a maintained implementation. | — |
| SRC-21 | Attempt-journal commitments and effect-derived keys | **Adopt** HMAC-SHA-256 and HKDF. The construction (`args_commitment`, `ext_key`, `effect_id`) is a Ratatoskr-designed composition. | RG |
| SRC-22 | Journal-first commit protocol and storage fencing | **Designed by Ratatoskr** over PostgreSQL row locks, unique constraints, and conditional object writes (§19). | RG **and** operational drills |
| SRC-23 | Webhook signing and envelopes | **Adopt** Standard Webhooks for delivery headers and signatures, CloudEvents for the event envelope, and RFC 9421 HTTP message signatures for holder-bound requests, with the application replay policy of §4.9. | — |
| SRC-24 | Bridge platform authentication | **Adopt** each platform's published signing and token conventions, under the ingest adapter contract (§17.3). | — |
| SRC-25 | Device admission, linking, recovery, join-consent, join requests | Designed by Ratatoskr from published cross-signing and device-linking designs. | RG |
| SRC-26 | Ceremony clients | **Designed by Ratatoskr** (§20.1). The ceremony wording and its binding to signed digests go through the review gate, **together with a usability review**. | RG + usability review |
| SRC-27 | WASM runtime | **Adopt** a maintained sandbox (§16.7). Application capabilities remain Ratatoskr's responsibility. | — |
| SRC-28 | WebSocket framing | **Adopt** a maintained implementation behind the transport interface. Framing involves fragmentation, masking, interleaved control frames, close behavior, and limits. "It is parser attack surface, not a small task." | — |
| SRC-29 | ACME | **Adopt** a maintained client. Certificate lifecycle, account keys, challenge provisioning, and renewal-failure recovery are operational security, "not a small task". | — |
| SRC-30 | Database engines | **Adopt** SQLite and PostgreSQL. Ratatoskr builds its storage layer on them and **never its own storage engine**. | — |
| SRC-31 | Routing, delivery, policy orchestration, consent evaluation, link and webhook services, bridges, daemon, storage layer, harness, adapters, UX | **Build**, with explicit security invariants. | — |

**The review gate** (definition): a security protocol that Ratatoskr designs, **including any composition of adopted parts**, carries evidence status `unreviewed` until an independent security review has been recorded. Until then its claims cannot carry an enforced label (§23.2). (Cross-ref P4: capability tokens, franking, key transparency, archive encryption, link boxes, locators, secret custody, bound-use adapters, secret budgets, key-material bindings, device admission, recovery, controller-set changes, the authority-journal commit protocol, and the attempt-journal commitment all count as security protocols, even when assembled from adopted primitives.)

### 2.7 Vetting record (§22.4)

Each **security component** has a record containing:

| Field | Content |
|---|---|
| `component` + `release` | the exact component and release |
| `features_enabled` | the features enabled |
| `review` | the scope, date, and reviewer of its review |
| `open_findings` | any open findings |
| `update_policy` | its update policy |

**"Vetted" means exactly that a current record exists.** "A crate family is not an audit." (Cross-ref §3.2: "vetted" is never used as a guarantee on its own; it refers only to this record.)

### 2.8 What Ratatoskr builds (§22.5) — complete list

| # | First-party component |
|---|---|
| B-01 | the wire protocol and its canonical encoding |
| B-02 | the broker and its sequencers |
| B-03 | the storage layer, on SQLite and PostgreSQL, with the fencing construction and the journal-first commit protocol |
| B-04 | the policy and role engine, which embeds Biscuit evaluation, and the consent engine that runs on it |
| B-05 | the ledger |
| B-06 | the delivery and retry engine, including the attempt journal and the execution-evidence journal |
| B-07 | the rehearsal harness and simulated scheduler |
| B-08 | `rtk`, `rtkd` and its process separation per platform, the local API, the library and C ABI, along with all adapters and sidecars |
| B-09 | the secret custodian, its budgets and ingest API, the gate's substitution and scrubbing, and the bound-use adapters |
| B-10 | the ceremony client in `rtk` |
| B-11 | the gateway |
| B-12 | the bridges, their platform adapters, and the notify sender |
| B-13 | the link service, locators, pastes, and the webhook dispatcher |
| B-14 | registers, direct spaces, bridged pair spaces, join requests, and templates |
| B-15 | the bundle transport |
| B-16 | the X2 sandbox launcher |
| B-17 | the directory |
| B-18 | the extension host interface |
| B-19 | the audit log, the authority journal, and the disclosure ledger |
| B-20 | the integrations with KT, release transparency, operator statements, and the external-key status monitor |
| B-21 | the device admission, controller-set, and recovery flows, **which go through the review gate** |

### 2.9 What Ratatoskr adopts (§22.6) — complete table

*"Every license below must be re-verified transitively at integration. None of them is a settled fact."*

| ID | Need | Adopted | License (as stated; re-verify) |
|---|---|---|---|
| A-01 | Group E2EE | OpenMLS | MIT |
| A-02 | Primitives (AEAD, hashes, KDF, X25519/Ed25519, Argon2) | RustCrypto and dalek crates | MIT/Apache-2.0, some BSD-3 |
| A-03 | HPKE | The MLS provider's HPKE | Verify (may be MPL-2.0) |
| A-04 | TLS 1.3 | rustls plus aws-lc-rs or ring | Apache-2.0/MIT/ISC; provider-specific (aws-lc includes native code) |
| A-05 | Async runtime | tokio | MIT |
| A-06 | CPU-bound compute pool | rayon, or Tokio's blocking pool behind an interface | MIT/Apache-2.0 |
| A-07 | HTTP | hyper | MIT |
| A-08 | WebSocket | a maintained tungstenite-family implementation | MIT/Apache-2.0 (verify) |
| A-09 | Storage engines | SQLite through rusqlite; PostgreSQL through tokio-postgres and a maintained pool | Public domain, MIT; MIT/Apache-2.0 (the PostgreSQL server is an external service under the PostgreSQL License) |
| A-10 | Consensus for cluster leases | a maintained Raft implementation (e.g. openraft) | MIT/Apache-2.0 (verify) |
| A-11 | Capability tokens | biscuit-auth | Apache-2.0 (verify) |
| A-12 | Link boxes | a maintained `age` implementation (e.g. rage) | Verify |
| A-13 | OpenPGP | rPGP (the `pgp` crate) | MIT/Apache-2.0 (verify) |
| A-14 | Email header protection | an implementation of the IETF profile, or first-party code over rPGP and a MIME library | Verify |
| A-15 | SSH keys and signatures | RustCrypto `ssh-key` | Apache-2.0/MIT (verify) |
| A-16 | OPAQUE | opaque-ke | MIT/Apache-2.0 (verify) |
| A-17 | Balanced PAKE for pairing | a maintained CFRG PAKE implementation | Verify |
| A-18 | Oblivious HTTP | a maintained implementation | Verify |
| A-19 | SFrame and media transport | maintained implementations | Verify |
| A-20 | Secret-handling types | `zeroize` and `secrecy` | Apache-2.0/MIT |
| A-21 | Webhook conventions and envelopes | Standard Webhooks, CloudEvents, RFC 9421 (specifications; any library is verified separately) | Verify |
| A-22 | WASM | **wasmi (default)**, Wasmtime (option) | MIT/Apache-2.0; Apache-2.0 with LLVM exception |
| A-23 | Passkeys | webauthn-rs | MPL-2.0 (verify) — case-by-case under §22.1 |
| A-24 | ACME | a maintained ACME client crate | Verify |
| A-25 | KT and witness protocol | a reviewed implementation of the adopted designs | Verify |
| A-26 | Supply-chain tooling | cargo-deny, cargo-vet, cargo-auditable | MIT/Apache-2.0 (verify) |

### 2.10 Ratatoskr's own license (§22.7; resolved by §25 B1)

| Aspect | Content |
|---|---|
| **Fixed constraint** | An OSI-approved license that permits commercial deployment without a fee. The dependency policy (§22.1) applies whatever the choice; nothing else in the document depends on it. |
| **Open in §22.7** | Whether network-use copyleft is wanted. Apache-2.0/MIT dual licensing maximizes free commercial use. AGPL would deter closed hosted forks, but conflicts with the spirit of "free commercial deployment" and would bar AGPL-incompatible embedding. The license is Austin's choice (§25). |
| **Resolved (cross-ref §25 B1)** | All Ratatoskr-authored code, in every crate, binary and artifact (including `rtk-gateway`, `rtk-calls` and the first-party frontend), is `Apache-2.0 OR MIT`, no network-use copyleft; third-party code keeps its own license under §22.1, enforced on each artifact's **full dependency tree whether or not it comes from Cargo**; every artifact carries that tree's complete license and notice set and makes the source of any MPL-2.0 component available; contributions under the same terms with a **DCO sign-off**, no CLA, no copyright assignment. |

### 2.11 Dependency manifest entry (§22.8)

Every dependency has a **manifest entry** containing:
- **why** it is needed;
- **what was considered instead**;
- its **attack-surface assessment** (§22.2, the six dimensions of §2.2 above);
- the **features enabled**. **Default features are off.**

### 2.12 Type-level entities required by the doctrine (§22.8)

| Entity | Rule |
|---|---|
| **Identifier newtypes** | Identifiers are newtypes, so a space ID cannot be passed as a principal ID. |
| **State-machine types** | The request lifecycle, delivery states, link redemption, controller-set changes use types whose transitions are the **only** way to change state. |
| **Validated vs. unvalidated message types** | Distinct types, so unvalidated content cannot reach the injection path. |
| **Secret value container** | Secret values, keys, and passphrases live in **zeroizing** containers that implement **neither `Debug`, `Display`, nor serialization**. |
| **`SecretHandle`** | What everything outside the custodian holds. |
| **Secret value type** | Exists **only inside the custodian crate**, so no other crate can even name it. |
| **CLI ingest buffer** | The CLI's ingest path holds the value only in a **zeroizing buffer** it passes straight to the ingest API. |
| **Bound-use adapter types** | An adapter's parameters and projected responses are **generated types from its schema**; there is no untyped request builder that takes a credential. |
| **Error enums** | Every fallible operation returns a `Result` with an error enum that maps to a typed outcome (P8). |
| **FFI crate** | The single named exception to `#![forbid(unsafe_code)]`: a small FFI crate for the C ABI and platform keystores, fuzzed and reviewed as its own component. |

### 2.13 Obligation set (§23.1)

| Entity | Content | Invariants |
|---|---|---|
| **Obligation set** | Every requirement in the PRD, plus the security bounds of §3.9 | Fixed. Normative and stays normative. A capability never leaves it because evidence is missing. No "later" pile. **The operational defaults of §25 are not part of it.** |

### 2.14 Evidence status (§23.2)

Recorded **for each combination of capability, build, and configuration**. Takes **one or more** of these values (a set, not a single linear state):

| Value | Meaning |
|---|---|
| `unimplemented` | — |
| `implemented-unproven` | — |
| `unreviewed` | a Ratatoskr-designed security protocol without a recorded review |
| `rehearsed` | passes the harness |
| `implementation-tested` | passes real-runtime fault injection and trace checking |
| `interop-tested` | — |
| `reviewed` | passes independent security review |
| `operationally-tested` | passes drills |

**Required evidence by kind of claim:**

| ID | Kind of claim | Required evidence |
|---|---|---|
| RE-1 | Security guarantee (enforced or enforced-conditional) | `rehearsed` + `implementation-tested` + `reviewed` |
| RE-2 | Protocol interoperability | `interop-tested` with **every independent implementation that exists** |
| RE-3 | Storage, restore, failover, succession, recovery | `operationally-tested` |
| RE-4 | Verified (detection) claims | `rehearsed` + `implementation-tested`, **including detection-latency measurement** |
| RE-5 | Cross-OS support for a platform | The real-runtime suite passing on that platform, with its reported classes matching §17.5 |
| RE-6 | A bound-use adapter's opacity | `reviewed` for the adapter **and** its reflection declaration, plus `rehearsed` against a **reflecting fake** |
| RE-7 | A ceremony client | `reviewed`, plus a **recorded usability evaluation** of its wording and flows |

### 2.15 Evidence manifest (§23.2, §23.3)

| Field | Content | Invariants |
|---|---|---|
| `build_hash` | exact build hash | The manifest is tied to it. |
| `configuration` | the configuration | The manifest is tied to it. |
| `capabilities[]` | every capability, with its evidence status (set of §2.14 values) | Lists **every** capability. |
| `security_relevant_set` (*E*) | the mandatory-security and space-required capabilities (§23.4) and every optional capability whose label in §3.6 or §12.7 is enforced, enforced-conditional, or verified | Capabilities **outside *E*** are listed **as such**. |
| `parameter_partitions` | per capability in *E*: a small set of declared **parameter classes** that change its behavior (examples: backend SQLite or PostgreSQL; custodian SC-1 or SC-2; budget mode `partitioned` or `sequenced`; bridge mode) | Pairwise coverage = every pair of capabilities in *E*, each at every one of its declared classes. |
| `pairs[]` | every pair from §23.3 with what was and was not covered | A pair the build did not run appears **as not covered**. |
| `groups[]` | every named high-risk group (§2.17) and every scenario added after a real-world failure (§21.2), with what was and was not covered | A group the build did not run appears **as not covered**. |
| Labels per capability | the assurance label it may present, or "unproven in this build" | Derived from required evidence (§2.14). |

Cross-refs that add manifest entries: each **reach class** is a capability with its own manifest entry (§17.4: a build lacking the gateway or the suite labels R0 to R2 "unproven in this build"); a separately built frontend conforms as a ceremony client when its build passes the ceremony evidence in its own evidence manifest (§20.1); `rtk-gateway` and `rtk-calls` have their own manifests (§25 B2, B4); scale-target results name their build and configuration (§15.3).

### 2.16 Security-relevant capability set *E* and coverage (§23.3)

"Every pair of capabilities" is not a measurable promise over an extensible, configurable namespace, so the coverage obligation is stated over a **finite** set:

- *E* = mandatory-security capabilities ∪ space-required capabilities ∪ {optional capabilities whose §3.6/§12.7 label is enforced, enforced-conditional, or verified}.
- **Pairwise coverage** = for every pair (c₁, c₂) ∈ *E* × *E*, for every declared class of c₁ and every declared class of c₂.
- **Higher-order interactions** = only the named groups (§2.17) and every scenario added after a real-world failure (§21.2).

### 2.17 Named high-risk groups (§23.3) — complete list

| ID | Group |
|---|---|
| NG-01 | federation × burn × sequencer succession × key rotation (include file-use instructions) |
| NG-02 | recovery × archive × burn |
| NG-03 | delegates × revocation × durable workflows |
| NG-04 | extension hot-swap × E3 effects |
| NG-05 | host-confidential × federation × KT staleness × witness independence |
| NG-06 | links × burn × shorteners × browsers |
| NG-07 | webhooks × burn × retries × restore |
| NG-08 | consent × anycast × wake × federation |
| NG-09 | replies × burn × offline recipients × restore |
| NG-10 | bundles × stale authority × E2 and E3 effects |
| NG-11 | broker restore × attempt journal × authority journal × disclosure ledger (include lost file uses) |
| NG-12 | secrets × delegates × gateways × revocation × restore |
| NG-13 | secrets × budgets × relay × custodian restore × sequencer equivocation |
| NG-14 | bound-use adapters × reflecting destinations × redirects |
| NG-15 | bridges × burn × consent × linked identities × late-joining authors |
| NG-16 | notify × direct spaces × burn |
| NG-17 | direct spaces × bridged pair spaces × recovery × re-issue × succession |
| NG-18 | controller sets × external-key revocation × consent loosening |
| NG-19 | PostgreSQL failover × sequencer lease × duplicated sequencer × evidence journal |
| NG-20 | join requests × host-confidential × federation |
| NG-21 | each tier-1 platform × install type × custodian, enforcement, and controller classes |

### 2.18 Capability identifiers and kinds (§23.4)

| Entity | Fields / content | Invariants |
|---|---|---|
| **Capability identifier** | stable string ID | Names **exactly one semantics, permanently**, including its security bounds (§3.9). Any change in semantics gets a **new identifier**. Identifiers are **not product versions**. (Cross-ref §3.9: "a build that changes a bound changes the semantics, and the change gets a new identifier.") |
| **Example identifiers (PRD list)** | `link.l1`, `link.l3`, `webhook.ping`, `consent.manifest`, `consent.bridge-opt-in`, `reach.r1`, `space.direct`, `space.bridged-pair`, `locator`, `register`, `secret.s1`, `secret.s2.bound`, `secret.s2.contained`, `secret.budget.partitioned`, `secret.budget.sequenced`, `secret.adapter.<id>`, `controller.set`, `bridge.email.relay-sealed.hp`, `bridge.notify.fixed`, `journal.authority.first`, `call.sframe`, `store.postgres.fenced`, `template.team`, `cli.json.inbox`, `ceremony.cli` | (Cross-ref: `reach.r0`, `reach.r2` named in §25 B2.) |
| **Withdrawn identifiers** | `bridge.notify`, `bridge.email.relay-sealed`, `secret.s2` | Withdrawn **and refused** because notify, relay-sealed email, and S2 changed semantics. |
| **CapabilityKind** | `mandatory-security` \| `space-required` \| `optional` | see below |

**Mandatory-security capabilities** (every broker and endpoint must support; **cannot be negotiated away**). The PRD's list ("They include"):
1. signature and header-binding verification;
2. device admission validation (including membership locks and key custody);
3. verification states;
4. typed outcomes;
5. the dispatch gate that replaces secret envelopes with handles;
6. the attempt journal with its independent evidence journal;
7. the journal-first authority commit;
8. controller-set verification;
9. enforcement of the bounds of §3.9.

**Space-required**: listed in the space's policy. **Optional**: everything else.

### 2.19 Negotiation records (§23.4)

| Entity | Fields | Invariants |
|---|---|---|
| **Capability offer** | per session: set of capability IDs offered | **Signed by both sides** and **bound to the session's proof of possession** (§4.9). |
| **Capability selection** | per session: set of capability IDs selected | Same: signed by both sides, bound to session PoP. |
| **Space requirements** | set of required capability IDs | Live in an **MLS GroupContext extension**, which the group's key schedule authenticates, so **a broker cannot strip them**. |
| **Withdrawal statement** | signed policy statement naming a broken mechanism (capability/adapter) | Endpoints then refuse the mechanism. |

### 2.20 Definition of done record (§23.5)

Per capability per build, all seven conditions (see §6 DOD-1…DOD-7).

---

## 3. Typed operations

Outcome strings in backticks are exact PRD strings. Where the PRD specifies a typed error but not its string, this is stated and an **[impl note]** suggestion is given.

### 3.1 Supply-chain and build operations (CI / release gates)

| Operation | Inputs | Preconditions / rights | Outcomes |
|---|---|---|---|
| **License check** (`cargo-deny`) | full transitive dependency tree of each artifact (Cargo and non-Cargo, per §25 B1) | runs in CI on every change and at release | pass; fail on any Forbidden license; fail on MPL-2.0 without a recorded case-by-case approval **[impl note]**; fail on duplicates and on yanked crates ("`cargo-deny` enforces the license policy and bans duplicates and yanked crates"). |
| **Add dependency** | crate, version, features | a manifest entry (why / alternatives / attack-surface assessment / features) exists; default features off; not something std or a few lines of first-party code can do correctly — **unless** it is cryptography, protocols, complex formats (TLS, MLS, OpenPGP, `age`, WebSocket, HTTP), or database engines (P16), which are always adopted | accepted; rejected (missing manifest entry; default features on; trivial need). **[impl note]** CI check, not a runtime outcome. |
| **Audit record** (`cargo-vet`) | dependency release | — | records who audited each dependency release. |
| **Vetting record** (§22.4) | component, release, features, review scope/date/reviewer, open findings, update policy | security component only | component is "vetted" iff a current record exists. |
| **Record review** (review gate) | security protocol (Ratatoskr-designed or composition), independent reviewer, scope, date | an **independent** security review | protocol's evidence status gains `reviewed` and loses `unreviewed`; enforced labels become presentable subject to RE-1. |
| **Emergency bump** | one dependency, advisory (RustSec/GHSA) | critical issue within the published patch window | single dependency bumped without unrelated changes. |
| **Release build** | pinned toolchain, vendored deps | reproducible build | binary embeds its dependency list (`cargo-auditable`) "for later auditing"; tier-1 platforms build reproducibly. |
| **Replace security-relevant provider** | new MLS implementation / persistence format or backend / WASM runtime | — | requires **rerunning the full evidence set**; until rerun, the dependent capabilities lack their evidence in the new build. |

### 3.2 Evidence and claim operations

| Operation | Inputs | Preconditions | Outcomes |
|---|---|---|---|
| **Publish evidence manifest** | build hash, configuration, test/harness/drill/review/interop results | every build publishes one | manifest (§2.15). |
| **Present assurance label for capability** *c* | *c*, manifest | — | label presented iff required evidence for the claim kind (RE-1…RE-7) is present; otherwise label **"unproven in this build."** and the assurance label is **not** presented. Independent axis: if a §3.9 condition/bound does not hold, the guarantee is **unavailable** (label not shown; `rtk explain` names the reason; operations needing it fail with `bound-violated:⟨parameter⟩`) — cross-ref §3.2/§3.9. |
| **Satisfy a peer's or space's requirement naming *c* as proven** | requirement, manifest | — | satisfied only if *c* has its required evidence; a build where *c* is "unproven in this build" **may not** satisfy it. **[impl note]** surface as `unsupported-requirement:<id>` at join / negotiation time. |
| **Self-description** (`rtk --version`, broker hello, operator surfaces) | build | — | always together with its evidence manifest; "No partial subset is ever presented as Ratatoskr without that qualification." |
| **Claim combination proven** | pair/group, manifest | — | only if the manifest lists it as covered; otherwise the capabilities involved "cannot claim the combination as proven". |

### 3.3 Configuration validation (prohibited and label-reducing combinations)

| Operation | Inputs | Preconditions | Outcomes |
|---|---|---|---|
| **Validate configuration / space policy / template / registration** | declarative TOML or API operation producing a configuration, space policy, policy-generation change, registration (link, webhook, bridge, notify, secret, adapter, controller set, …), or template | — | **Prohibited combination** (§6, PC-01…PC-83): "rejected at configuration time with a **typed error**" — the PRD does not fix the string. **[impl note]** use `prohibited-combination:<rule-id>` (stable rule IDs PC-xx), and where the PRD fixes a more specific outcome emit that one (e.g. `bound-violated:⟨parameter⟩` for PC-08/§3.9 bounds; token issuance refused for PC-09 per §4.10; `burn-conflicts-retention-floor` for PC-10 sends per §8.3; `burn-conflicts-acceptance-contract` for PC-12 per §8.4; `unsupported-requirement` for PC-13 profile creation per §7.2; template "fails to load" for PC-81 per §6.15). **Label-reducing combination** (§6, LR-01…LR-23): allowed; the label is **computed and shown**. |
| **Template load** (cross-ref §6.15) | template | — | a template that would produce a prohibited combination, or a parameter outside its bound, **fails to load**. |

### 3.4 Capability negotiation (§23.4)

| Operation | Inputs | Preconditions / rights | Outcomes |
|---|---|---|---|
| **Session capability offer/selection** | offered IDs; selected IDs | session established with proof of possession (§4.9); both sides sign offer and selection; signatures bound to session PoP | session proceeds with the selected set; a mandatory-security capability absent from either side → explicit failure (cannot be negotiated away) **[impl note]** as `unsupported-requirement:<id>`; a withdrawn identifier offered → refused. |
| **Join space** | endpoint capability set; space's required set from the MLS GroupContext extension | — | success; or **`unsupported-requirement:<id>`** — "An endpoint that lacks a required capability cannot join, and it is told why". |
| **Use optional capability** | capability ID | — | proceed; or **`capability-absent`** "at the point it is used". |
| **Set space requirements** | required capability IDs | a policy change through MLS (GroupContext extension; authenticated by key schedule) | requirements in force; a broker cannot strip them. |
| **Create space with unavailable profile** (cross-ref §7.2) | `long-term-confidential` profile | build has no approved hybrid suite | `unsupported-requirement`; "never substitutes an experimental construction". |
| **Withdraw mechanism** | signed policy statement | signer authorized for the policy statement | endpoints refuse the mechanism thereafter. For a bound-use adapter whose destination violates its reflection declaration: adapter withdrawn; "secrets that allowed only that adapter become unusable until their creators re-issue them". |
| **Use withdrawn identifier** (`bridge.notify`, `bridge.email.relay-sealed`, `secret.s2`, or any later-withdrawn mechanism) | ID | — | refused. PRD gives no string. **[impl note]** `unsupported-requirement:<id>` when it appears as a requirement; `capability-absent` when it appears as an optional use. |

### 3.5 Definition-of-done check (§23.5)

| Operation | Inputs | Outcome |
|---|---|---|
| **Capability completeness check** | capability *c*, build | complete iff DOD-1…DOD-7 all hold; otherwise "unproven in this build" for the claims lacking evidence. **[impl note]** an `xtask` that reads the capability registry and the manifest and fails release if a capability is advertised as complete without all seven. |

### 3.6 Typed outcomes referenced in this range

- `unsupported-requirement:<id>` (§23.4)
- `capability-absent` (§23.4; also §17.5 for a class whose construction cannot be built)
- "unproven in this build" (label, §23.2)
- `unreviewed` (evidence status, §22.3)
- `bound-violated:⟨parameter⟩` (cross-ref §3.9, for bounds in the obligation set)
- `unsupported-requirement` (cross-ref §7.2)
- `ceremony-required` (cross-ref §20.1, required by DOD-6)
- `overloaded` (cross-ref §15.2, produced by bounded channels/backpressure under §22.8)
- typed error for prohibited combinations (string unspecified in PRD)

---

## 4. State machines

### 4.1 Evidence status per (capability, build, configuration)

Evidence status is a **set** of values. Typical accrual (not a strict linear order):

| From | Event | To (added / removed) |
|---|---|---|
| ∅ | capability named in obligation set, no code | {`unimplemented`} |
| {`unimplemented`} | code lands | {`implemented-unproven`} (+ `unreviewed` if a Ratatoskr-designed security protocol or composition) |
| any | harness passes | + `rehearsed` |
| any | real-runtime fault injection and trace checking pass | + `implementation-tested` |
| any | interop passes with every independent implementation that exists | + `interop-tested` |
| any (with `unreviewed`) | independent security review recorded (review gate) | − `unreviewed`, + `reviewed` |
| any | drills pass | + `operationally-tested` |
| any | security-relevant replacement (MLS implementation, persistence format/backend, WASM runtime) | evidence of the dependent capabilities must be re-established ("rerunning the full evidence set") |
| any | new build hash or configuration | status is recorded per build and configuration; nothing carries over implicitly **[impl note]** |

**Label projection** (per claim kind): `label_presentable(c) = required_evidence(kind(c)) ⊆ status(c)`; else "unproven in this build". Orthogonal: `available(c) = all §3.9 conditions/bounds hold` (else **unavailable**, label not shown).

### 4.2 Review gate for a Ratatoskr-designed security protocol

| State | Meaning | Allowed claims |
|---|---|---|
| `unreviewed` | no independent review recorded | no enforced label (enforced / enforced-conditional); S2 cannot be labeled enforced-conditional; bound use cannot be labeled opaque |
| `reviewed` | independent security review recorded (scope, date, reviewer, open findings in §22.4 record) | enforced labels allowed **if** also `rehearsed` + `implementation-tested` (RE-1) |

### 4.3 Bound-use adapter lifecycle (§22.3, §23.2, §23.4)

| State | Transition | Next |
|---|---|---|
| `unreviewed` | review of adapter **and** reflection declaration recorded | `reviewed` |
| `reviewed` | `rehearsed` against a reflecting fake | opacity label presentable (RE-6) |
| any active | destination found to violate its reflection declaration → signed policy statement | `withdrawn`: endpoints refuse it; secrets that allowed only that adapter become **unusable until their creators re-issue them** |

### 4.4 Capability identifier lifecycle

| State | Transition | Next |
|---|---|---|
| `active` (one semantics) | semantics change (including any change of a security bound) | the changed semantics gets a **new identifier** (`active`); the old identifier keeps naming exactly its old semantics, permanently, and is never re-used for the new one. The PRD withdraws and refuses three earlier identifiers **because** notify, relay-sealed email, and S2 changed semantics: `bridge.notify` (successor `bridge.notify.fixed`), `bridge.email.relay-sealed` (successor `bridge.email.relay-sealed.hp`), `secret.s2` (successors `secret.s2.bound` / `secret.s2.contained`). Withdrawal of any other identifier happens only through the signed-policy-statement path in the next row (the PRD does not state that every semantic change withdraws the old identifier). |
| `active` | mechanism found broken → signed policy statement | `withdrawn` |
| `withdrawn` | any offer, requirement, or use | refused |

### 4.5 Space join / session negotiation

```
Session start → PoP established (§4.9) → Offer(signed both sides, PoP-bound) → Selection(signed both sides, PoP-bound) → Session active
Join attempt → read space requirements (MLS GroupContext extension)
   ├─ all required supported (and, where required as proven, proven) → admitted (subject to §4.3)
   └─ some required <id> unsupported → reject `unsupported-requirement:<id>`
Use of optional capability:
   ├─ supported → proceed
   └─ absent → `capability-absent` at that point (never silent substitution)
```

### 4.6 Dependency lifecycle

`proposed` → (manifest entry: why, alternatives, assessment, features; default features off) → (`cargo-deny` license/dup/yank pass) → (`cargo-vet` audit recorded) → `pinned + checksummed + vendored` → [security component: `vetted` iff current §22.4 record] → on advisory: `emergency-bump` (single dependency, within published patch window) → `pinned`.

### 4.7 Configuration validation

`submitted config/policy/template` → deterministic validator → `rejected (typed error, PC-xx)` | `accepted with computed label (LR-xx contributions shown)` | `accepted`.

### 4.8 Types-as-state-machines (doctrine, §22.8)

The request lifecycle (cross-ref §6.5: Submitted → OperationallyClosed → Accepted/Lapsed/Disputed → DisputeClosed), delivery states, link redemption, and controller-set changes are implemented as types whose transitions are the only way to change state.

---

## 5. Defaults & bounds

| Item | Value | Bound / note |
|---|---|---|
| TLS version | TLS 1.3 only, with recorded suites | entered in §22.4 record; 0-RTT disabled (cross-ref §4.9) |
| TLS provider | aws-lc-rs by default; ring is an alternative | recorded |
| Password hashing | Argon2id (RFC 9106) with recorded parameters | within the bounds of §3.9: default 256 MiB, 3 passes; bound at least 64 MiB and 3 passes (cross-ref §3.9). bcrypt is not used. |
| WASM runtime | wasmi default; Wasmtime option | choice follows §22.2 assessment; change is security-relevant (§16.7) |
| Compute pool | rayon, or Tokio's blocking pool behind an interface | bounded |
| Channels | bounded everywhere | backpressure propagates (§15.2) |
| Default features of dependencies | off | — |
| `unsafe` | `#![forbid(unsafe_code)]` in first-party crates | exception: one small named FFI crate (C ABI + platform keystores) |
| Toolchain | stable Rust only, pinned `rustc` | reproducible builds |
| Tier-1 platforms | Linux, macOS, Windows × x86-64, AArch64 (6 targets) | each builds reproducibly, runs real-runtime suite, uses its own keystore, service manager, IPC, reports classes truthfully per §17.5 |
| Next tier | FreeBSD (cross-ref §17.5); mobile through the SDK | — |
| Emergency patch window | "a published patch window applies to critical issues" | value not fixed in this range (operational) |
| Pairing PAKE (cross-ref §25 D1) | CPace (draft-irtf-cfrg-cpace, ristretto255/SHA-512), pinned revision; codes ≥ 32 bits | §22.4 outcome FAIL → pairing unavailable in this build |
| PostgreSQL (cross-ref §25 C3) | PostgreSQL 17 and every later community-supported major | each passing the evidence set; dropped at community EOL; server version and configuration recorded with evidence (INV-8) |
| Capability token lifetime (cross-ref §3.9; PC-09) | 1 hour default | ≤ 24 h for any right; ≤ 1 h for rights that start E2 or E3 effects, use or relay secrets, spend, declassify, admit, invite, attach bridges, or register webhooks |
| KT witnesses (cross-ref §3.9; PC-04, LR-05) | 2 of 3 | *k* ≥ 2 independent |
| Prohibited combinations | 83 rows | all rejected |
| Label-reducing combinations | 23 rows | allowed, label computed and shown |
| Named high-risk groups | 21 | covered; uncovered listed |
| Required-evidence kinds | 7 | — |
| Evidence status values | 8 | set-valued |
| Definition of done | 7 conditions | all must hold |
| Obligation set | includes §3.9 security bounds | excludes §25 operational defaults |

---

## 6. Invariants & MUST rules

### 6.1 License (§22.1, §22.7)

- **LIC-1** Every component linked into a build MUST carry an Allowed license (MIT, Apache-2.0, BSD-2/3, ISC, Zlib, Unicode-3.0, public domain), or MPL-2.0 accepted case by case.
- **LIC-2** No GPL, no LGPL for static linking, no AGPL, no SSPL, no BSL, no Commons Clause, and no license that restricts use MAY appear in any build.
- **LIC-3** Licenses MUST be checked **transitively across the full tree** with `cargo-deny`.
- **LIC-4** OpenPGP support MUST use a permissively licensed implementation in-process and MUST talk to GnuPG only as a separate program.
- **LIC-5** External services and separately installed programs are not linked; the license policy does not apply to them.
- **LIC-6** Ratatoskr's own license MUST be OSI-approved and permit commercial deployment without a fee (resolved: `Apache-2.0 OR MIT`, §25 B1).
- **LIC-7** Every license in §22.6 MUST be re-verified transitively at integration; none is a settled fact.

### 6.2 Attack surface and inventory (§22.2)

- **AS-1** Every dependency **and every first-party component** MUST be assessed on the six dimensions (privileged position, unsafe/native code, reachable code, publisher count, maintenance health, ownership).
- **AS-2** First-party parsers (link, webhook, gateway, bridge, local API, bound-use adapter, bundle surfaces) MUST carry the same fuzzing, conformance, and vulnerability-response obligations as an adopted parser. "Writing code in-house moves the security burden onto Ratatoskr; it does not remove it."
- **AS-3** The inventory MUST include INV-1…INV-8 (native libraries, build scripts and proc macros, generated bindings including the C ABI, pinned toolchain with reproducible builds, browser assets of any web client, WASM extensions, X2 base/VM images, PostgreSQL server version and configuration recorded with evidence).
- **AS-4** Dependencies MUST be pinned, checksummed, and vendored.
- **AS-5** Advisories (RustSec, GHSA) MUST be monitored; critical issues MUST be patched within a published patch window; a single dependency MUST be bumpable without unrelated changes.
- **AS-6** Replacing the MLS implementation, the persistence format or backend, or the WASM runtime MUST trigger a rerun of the full evidence set.

### 6.3 Security protocol provenance (§22.3, §22.4)

- **SP-1** Each component in SRC-01…SRC-32 MUST be sourced per its decision (adopt / designed / build).
- **SP-2** TLS MUST be rustls with a recorded provider, TLS 1.3 only, with recorded suites in the §22.4 record. "Pure Rust" MUST NOT be used as an assurance criterion.
- **SP-3** Password hashing MUST be Argon2id with recorded parameters within §3.9 bounds; bcrypt MUST NOT be used.
- **SP-4** If no balanced CFRG PAKE implementation meets §22.4, pairing codes MUST be unavailable in that build.
- **SP-5** Link tickets, consent filters, secret use policies, and delegate credentials MUST use Biscuit.
- **SP-6** Until reviewed, S2 MUST carry evidence status `unreviewed` and MUST NOT be labeled enforced-conditional.
- **SP-7** A bound-use adapter's uses MUST NOT be labeled opaque until the adapter and its reflection declaration pass the review gate.
- **SP-8** Ratatoskr MUST build its storage layer on SQLite and PostgreSQL and MUST NOT build its own storage engine.
- **SP-9** Any security protocol Ratatoskr designs, including any composition of adopted parts, MUST carry evidence status `unreviewed` until an independent security review has been recorded, and until then its claims MUST NOT carry an enforced label.
- **SP-10** The journal-first commit protocol and storage fencing MUST go through the review gate **and** operational drills.
- **SP-11** Ceremony wording and its binding to signed digests MUST go through the review gate together with a usability review.
- **SP-12** "Vetted" MUST mean exactly that a current §22.4 record (component + release, features enabled, review scope/date/reviewer, open findings, update policy) exists; a crate family is not an audit.
- **SP-13** Webhook delivery headers and signatures MUST follow Standard Webhooks; the event envelope MUST be CloudEvents; holder-bound requests MUST use RFC 9421 HTTP message signatures with the application replay policy of §4.9.
- **SP-14** Bridge platform authentication MUST use each platform's published signing and token conventions under the ingest adapter contract (§17.3).
- **SP-15** WebSocket framing and ACME MUST be adopted (maintained implementations), not built.

### 6.4 Engineering doctrine (§22.8) — checked in review and in CI

Privacy and security come first, so the code is written to make the safe thing the easy thing and the dangerous thing hard to express. ED-1…ED-25 are **obligations on first-party code**, checked in review and in CI.

- **ED-1** Stable Rust only, with a pinned toolchain.
- **ED-2** Every first-party crate MUST declare `#![forbid(unsafe_code)]`, except one small, named FFI crate for the C ABI and platform keystores, which MUST be fuzzed and reviewed as its own component.
- **ED-3** Identifiers MUST be newtypes (a space ID cannot be passed as a principal ID).
- **ED-4** The request lifecycle, delivery states, link redemption, and controller-set changes MUST be types whose transitions are the only way to change state.
- **ED-5** Validated and unvalidated messages MUST be different types; unvalidated content MUST NOT be able to reach the injection path.
- **ED-6** Secret values, keys, and passphrases MUST live in zeroizing containers implementing neither `Debug`, `Display`, nor serialization.
- **ED-7** Everything outside the custodian MUST hold a `SecretHandle`; the secret value type MUST exist only inside the custodian crate so no other crate can name it.
- **ED-8** The CLI's ingest path MUST hold the value only in a zeroizing buffer passed straight to the ingest API.
- **ED-9** A bound-use adapter's parameters and projected responses MUST be generated types from its schema; there MUST be no untyped request builder that takes a credential.
- **ED-10** Every fallible operation MUST return a `Result` with an error enum that maps to a typed outcome (P8).
- **ED-11** A panic MUST NOT be reachable from untrusted input.
- **ED-12** Every parser of untrusted input MUST be fuzzed.
- **ED-13** Protocol logic MUST be sans-I/O: synchronous code over explicit inputs and outputs with no network, clock, or randomness of its own; asynchronous I/O lives at the edges.
- **ED-14** Tokio for I/O, one task per connection, one single-writer actor per space.
- **ED-15** Channels MUST be bounded everywhere, so backpressure propagates (§15.2).
- **ED-16** CPU-bound cryptography MUST run on a bounded compute pool, with batch verification where the scheme allows it (§15.1).
- **ED-17** Read-mostly state (policy snapshots, role tables) MUST be shared through immutable snapshots swapped atomically, not through locks held on the hot path.
- **ED-18** Every `select!` branch MUST be cancellation-safe by construction or documented.
- **ED-19** Every spawned task MUST belong to a structured owner that cancels it.
- **ED-20** Every dependency MUST have a manifest entry (why needed, what was considered instead, attack-surface assessment, features enabled); default features MUST be off.
- **ED-21** A dependency MUST NOT be added for something the standard library or a few lines of first-party code can do correctly; a dependency MUST always be added (adopted) for cryptography, protocols, complex formats (TLS, MLS, OpenPGP, `age`, WebSocket, HTTP), and database engines (P16).
- **ED-22** `cargo-deny` MUST enforce the license policy and ban duplicates and yanked crates; `cargo-vet` MUST record who audited each dependency release; release binaries MUST embed their dependency list.
- **ED-23** Optional surfaces (bridges, calls, the gateway, PostgreSQL, OpenPGP, bound-use adapters) MUST be separate crates behind features, so a minimal build of the daemon carries none of their code.
- **ED-24** Linux, macOS, and Windows on x86-64 and AArch64 are tier 1: each MUST build reproducibly, run the real-runtime suite, use the platform's own keystore, service manager, and IPC, and report its classes truthfully according to §17.5.
- **ED-25** Tier 1 MUST NOT be presented as every platform offering the same classes; e.g. a user install on macOS or Windows MUST report SC-3 for same-user agents and no X2.

### 6.5 Obligations and evidence (§23.1, §23.2)

- **OB-1** Every requirement in the PRD is normative and stays normative; a capability MUST NOT leave the obligation set because evidence is missing.
- **OB-2** Evidence status describes implementation status; it MUST NOT redefine what Ratatoskr is.
- **OB-3** The §3.9 security bounds are part of the obligation set; the §25 operational defaults are not.
- **EV-1** Evidence status MUST be recorded per capability × build × configuration, as one or more of the 8 values.
- **EV-2** A claim MUST present its label only with the required evidence for its kind (RE-1…RE-7).
- **EV-3** Each build MUST publish an evidence manifest tied to the exact build hash and configuration, listing every capability with its status and every pair and group from §23.3 with what was and was not covered.
- **EV-4** A build MAY ship a capability lacking its required evidence but MUST label it **"unproven in this build."**
- **EV-5** Such a build MUST NOT present the capability's assurance label.
- **EV-6** Such a build MUST NOT satisfy a peer's or a space's requirement that names the capability as proven.
- **EV-7** A build MUST always describe itself together with its evidence manifest; no partial subset MAY be presented as Ratatoskr without that qualification.
- **EV-8** Protocol interoperability claims require `interop-tested` with **every** independent implementation that exists.
- **EV-9** Verified (detection) claims require detection-latency measurement.
- **EV-10** Cross-OS support for a platform requires the real-runtime suite passing on that platform with reported classes matching §17.5.

### 6.6 Combination coverage (§23.3)

- **CC-COV-1** The manifest MUST list the security-relevant capability set *E* (mandatory-security, space-required, and every optional capability whose §3.6/§12.7 label is enforced, enforced-conditional, or verified); capabilities outside *E* MUST be listed as such.
- **CC-COV-2** Each capability in *E* MUST declare a small set of parameter classes that change its behavior.
- **CC-COV-3** Pairwise coverage MUST mean every pair of capabilities in *E*, each at every one of its declared classes.
- **CC-COV-4** Higher-order interactions are covered **only** by the 21 named groups (NG-01…NG-21) and by every scenario added after a real-world failure (§21.2); each of these MUST be run for coverage or listed as not covered (CC-COV-6). No other higher-order coverage MAY be claimed.
- **CC-COV-5** The manifest MUST NOT present pairwise coverage as coverage of higher-order interactions or of parameter values outside the declared classes.
- **CC-COV-6** A pair or group a build did not run MUST appear in the manifest as not covered, and the capabilities involved MUST NOT claim the combination as proven.

### 6.7 Prohibited combinations (§23.3) — each rejected at configuration time with a typed error

| ID | Combination (PRD wording) | Why (PRD) |
|---|---|---|
| PC-01 | A host-confidential label with admission that is not host-independent, or with a present member carrying `host-satisfiable-admission` | §3.4, path 2; §3.5 |
| PC-02 | A host-confidential space with host-trusting devices | Path 3 |
| PC-03 | A host-confidential space with any host-operated plaintext service, custodian, bridge, or OPAQUE server, or a gateway, bridge, or sink that declares no independent operator | Path 4 |
| PC-04 | A host-confidential label without *k* independent witnesses, or with any bound of §3.9 exceeded | §3.9, §7.6 |
| PC-05 | A host-readable disclosure from a space while it carries the host-confidential label | §3.5. The space first moves to a weaker label by a sequenced policy change. |
| PC-06 | Any mechanism that clears or weakens an exposure mark or label history | §3.5 |
| PC-07 | An operator statement that raises a label | §3.8 |
| PC-08 | A parameter outside its security bound presented with the guarantee that depends on it | §3.9 |
| PC-09 | A capability token whose lifetime exceeds the bound for its rights | §3.9, §4.10 |
| PC-10 | Floor *F* > 0 with a trigger that may fire before *F*, without `hide-until-floor` | §8.3 |
| PC-11 | An acknowledgment-based or request-based trigger with an infinite ceiling | §8.3 |
| PC-12 | An acceptance contract requiring reproducible evidence, with required evidence (including a file) that becomes unavailable before dispute closure | §8.4 |
| PC-13 | A `long-term-confidential` space with a member device that lacks the approved hybrid suite | That device cannot join (§7.2) |
| PC-14 | An E3 operation with automatic retry after an ambiguous outcome, unless declared `duplicate-tolerant` | §10.2, §17.3 |
| PC-15 | A journal record that carries a bare digest of arguments, or any argument value | §10.3 |
| PC-16 | An E2 or E3 attempt acknowledged before the record is durable in the independent journal | §10.3 |
| PC-17 | An authority event acknowledged or enforced before it is durable in the independent authority journal, or applied to the primary without a journal entry | §19 |
| PC-18 | A sequenced write that does not take the space's sequencer row lock, or that decides from cached rather than stored state | §19 |
| PC-19 | A claim of E1 on a replicated store whose acknowledgments do not wait for synchronous durability | §19 |
| PC-20 | A strict budget with an operation whose cost cannot be bounded | §14.3 |
| PC-21 | Tier C with wake level `interrupt` | §17 |
| PC-22 | A request for sender privacy from the broker | Not offered (§12.8) |
| PC-23 | A broker-side extension with access to sealed bodies | Impossible by construction |
| PC-24 | A quote whose header class is weaker than its target's | §6.7 |
| PC-25 | Rendering or injecting a quoted excerpt without a fresh burn feed | §6.7 |
| PC-26 | A commit that adds a leaf without the invitee's join-consent | §4.3 |
| PC-27 | A commit that adds a third principal, a gateway, or a bridge to a direct space, or any policy change that unlocks one | §6.11 |
| PC-28 | A bridged pair space labeled or described as direct, or one that admits a second bridge or a device of another principal | §6.11 |
| PC-29 | A mirror or relay-sealed bridge attached to a direct or solo space | §6.11, §17.6 |
| PC-30 | Consent loosening signed by an agent device key | §12.9 |
| PC-31 | A controller-set change accepted below the change threshold without an unvetoed objection window, or a one-key controller set shown without its takeover label | §12.9 |
| PC-32 | A controller or recovery statement accepted from an external key without a live role binding at a fresh KT head, or validated by its signer's own timestamp | §4.11 |
| PC-33 | An export outside the space, or a bridge mirror, on an unknown or stale consent projection | §12.9 |
| PC-34 | A message mirrored or relay-sealed to a platform without its author's opt-in naming that attachment, or that platform and operator | §12.9, §17.6 |
| PC-35 | Declassification that overrides an author's `derivative_policy` | §8.8 |
| PC-36 | A notify notice carrying any field outside the fixed schema, a string supplied by another principal, or sent without a ledger intent; a notify registration made for another principal | §17.6 |
| PC-37 | Relay-sealed email without mandatory header protection, or described as end to end without naming the bridge | §17.6, §3.2 |
| PC-38 | A secret value in any header, URL, log, journal record, ledger entry, audit record, `explain` output, preflight output, briefing, bundle in clear, webhook, bridge post, notify notice, or link | §7.11 |
| PC-39 | Any secret handle, display name, kind, or policy in a bridge post or notify notice | §7.11, §17.6 |
| PC-40 | Any managed derivative of a secret object | §7.11 |
| PC-41 | An S2 secret delivered to a member at X0 or with an SC-3 custodian | §7.11 |
| PC-42 | A secret use at a destination or in a form its policy does not name, or a relay that widens a policy or adds a contained use | §7.11 |
| PC-43 | A secret use policy with no expiry | §7.11 |
| PC-44 | A raw `sign`, `mac`, or `decrypt` over agent-supplied bytes; a key secret bound to more than one adapter domain; a decryption adapter over a format not secure against chosen-ciphertext attack, or with distinguishable errors | §7.11 |
| PC-45 | A contained use granted to an agent without the creator's `reveal-equivalent` acknowledgment, or a contained use without a rate | §7.11 |
| PC-46 | A bound use labeled opaque before its adapter and reflection declaration are reviewed | §7.11, §22.3 |
| PC-47 | A counted secret held by more than one custodian without explicit slices or `sequenced` mode; a relay that copies rather than transfers a partitioned allowance; a partitioned slice in a backup | §7.11, §7.9 |
| PC-48 | A secret value accepted as a command-line argument, or delivered to the endpoint process during creation | §7.11 |
| PC-49 | A locator that carries content, an excerpt, or authority, or whose resolution performs an operation | §6.12 |
| PC-50 | Listing a space or principal as a side effect of any other setting, or without the `list` right | §13.9, P14 |
| PC-51 | An API that answers differently for unknown and for private identifiers | §13.9 |
| PC-52 | A join request approved into a host-confidential space without the short-code comparison | §13.9 |
| PC-53 | A paste with no creator principal | §13.10 |
| PC-54 | Any secret in a URL query string, and any credential in a URL path | §13.4 |
| PC-55 | A passphrase-only link whose wrapped key the host stores, or a passphrase layer outside the identity layer | §13.6 |
| PC-56 | A server-checked passphrase for broker authentication, or any passphrase verifier other than an OPAQUE record | §4.8, §4.11 |
| PC-57 | An OpenPGP or SSH key used as a device key or MLS leaf key | §4.11 |
| PC-58 | A one-directional binding presented as an identity attestation | §4.11 |
| PC-59 | A link with no expiry, or a link that grants a right on the ceiling list | §13.5 |
| PC-60 | A snapshot link of a `view-once` or `after-n-reads` message, or of a secret | §13.6 |
| PC-61 | A join link without approve-on-redeem into a host-confidential space, or any join link into a direct, solo, or bridged pair space | §13.5, §6.11 |
| PC-62 | Plaintext served by the broker as a link level | §13.5 |
| PC-63 | A shortener holding any secret, or a shortened ticket | §13.7 |
| PC-64 | A `GET` that consumes a link, or a link whose fetch performs an operation | §13.4, §13.6 |
| PC-65 | Egress webhook content or bridge mirroring for `view-once` or `after-n-reads` messages | §17.3, §17.6 |
| PC-66 | A bridge-asserted identity holding a right on the ceiling list, counting toward an approval threshold, or acting as a controller | §17.6 |
| PC-67 | A typed operation from a bridge that runs without confirmation on the principal's device or by an approver | §17.6, P9 |
| PC-68 | A ceremony decision completed through an API caller that is not a conforming ceremony client, or presented as completed when it was not | §20.1 |
| PC-69 | A platform reporting SC-2, X2, CC-2, or D1 through a construction the platform table of §17.5 does not list | §17.5 |
| PC-70 | A media forwarder holding media keys | §6.14 |
| PC-71 | A sealed-space feed | §17.5 |
| PC-72 | A web interface served from a host origin presented as native | §3.4, path 3 |
| PC-73 | A broker-emitted webhook carrying sealed content | Impossible by construction (§17.3) |
| PC-74 | An inbound webhook that carries a typed operation | §17.3 |
| PC-75 | Host-terminated ingest in a host-confidential space | §17.3 |
| PC-76 | A webhook sink, bridge platform endpoint, secret-use destination, or challenge target at a private, loopback, link-local, or metadata address, unless it matches an operator-authorized internal destination | §17.3 |
| PC-77 | A retry that changes the payload under the same event ID | §17.3 |
| PC-78 | An approval of a mutable reference | §6.9 |
| PC-79 | A bundle import that exceeds the parser limits, or that rolls back a high-water mark | §5.1 |
| PC-80 | An E2 or E3 effect, or a secret use, started from stale authority or without journal reachability | §5.1 |
| PC-81 | A template that produces any prohibited combination, or a parameter outside its bound | §6.15 |
| PC-82 | Consent that grants a right | P11 |
| PC-83 | A user-chosen password as a server-checked link credential | §4.8 |

- **PC-RULE-1** Every PC-01…PC-83 MUST be rejected at configuration time with a typed error.
- **PC-RULE-2** Rows whose "why" is "Impossible by construction" (PC-23, PC-73) MUST be impossible to express (no configuration surface exists, and the code path cannot carry sealed bodies/content); a test asserts the absence. **[impl note]** Rows that describe runtime ordering (PC-15–PC-18, PC-25, PC-38, PC-48, PC-77, PC-80) are enforced both by configuration rejection where a knob exists and by type/code-path construction plus runtime refusal.

### 6.8 Label-reducing combinations (§23.3) — allowed; the label is computed and shown

| ID | Combination | Label effect stated in PRD |
|---|---|---|
| LR-01 | the release signer is the same party as the host | (cross-ref §7.8: host confidentiality depends on that party not shipping a malicious release; the label says "release trust: same party as host." This is label-reducing, not prohibiting.) |
| LR-02 | the org's enrollment service is the same party as the host | (cross-ref §3.4 path 1 residual: path 1 is open for those agents "and the space's label says so"; §4.2: the label shows "admitted by ⟨org⟩ enrollment") |
| LR-03 | the org escrow or archive key is held by the host's org | — |
| LR-04 | KT is stale | — |
| LR-05 | fewer than *k* independent witnesses | host-confidential unavailable |
| LR-06 | a member's declaration is missing | — |
| LR-07 | a live join link without approve-on-redeem | the space is open-sealed, and joiners stay marked |
| LR-08 | an L3 gateway link or a gateway delegate | the gateway operator and the delegate's own services are plaintext recipients |
| LR-09 | a gateway custodian for delegates | the gateway operator holds secret values |
| LR-10 | a mirror or relay-sealed bridge | the bridge operator, and for mirror the platform, are plaintext recipients; for relay-sealed, mail providers see the listed fields |
| LR-11 | a bridged pair space | the bridge operator and the platform read everything |
| LR-12 | a notify registration | fixed-schema activity metadata to the platform |
| LR-13 | contained secret uses | reveal-equivalent to the agents that hold them |
| LR-14 | host-terminated ingest | — |
| LR-15 | an attached shortener, and broker-enforced consent rules | shortener: click metadata; broker-enforced consent rules: disclosed to the host |
| LR-16 | passphrase backup retrieval through an OPAQUE server | — |
| LR-17 | calls with speaking activity visible to the forwarder | — |
| LR-18 | a member-embedded sequencer without independent witnesses | — |
| LR-19 | controller separation class CC-3, and custodian class SC-3 | S2 refused for that member |
| LR-20 | a one-key controller set | takeover by one key |
| LR-21 | an external-key role binding with stale external status | — |
| LR-22 | a PostgreSQL deployment with only asynchronous replication | E1 not claimed |
| LR-23 | a human whose only interface has no ceremony channel | decisions labeled as made without a separated confirmation |

- **LR-RULE-1** Each LR-01…LR-23 MUST be accepted (not rejected) and MUST produce a computed label that is shown, naming the reduction. (Parenthetical label effects in the table for LR-01/LR-02 are cross-references, not §23.3 text.)

### 6.9 Capability negotiation (§23.4)

- **CN-1** A capability identifier MUST name exactly one semantics, permanently, including its §3.9 security bounds; any change in semantics MUST get a new identifier; identifiers MUST NOT be product versions.
- **CN-2** `bridge.notify`, `bridge.email.relay-sealed`, and `secret.s2` are withdrawn and MUST be refused.
- **CN-3** Every broker and endpoint MUST support every mandatory-security capability, and these MUST NOT be negotiable away.
- **CN-4** Space-required capabilities MUST be listed in the space's policy.
- **CN-5** The capability offer and selection for a session MUST be signed by both sides and bound to the session's proof of possession (§4.9).
- **CN-6** A space's requirements MUST live in an MLS GroupContext extension authenticated by the group's key schedule, so a broker cannot strip them.
- **CN-7** An endpoint lacking a required capability MUST NOT join and MUST be told why: `unsupported-requirement:<id>`.
- **CN-8** An unsupported required capability MUST cause an explicit failure.
- **CN-9** An unsupported optional capability MUST return `capability-absent` at the point it is used.
- **CN-10** Nothing is ever silently substituted: no capability, mechanism, or construction MAY be silently substituted for an unsupported required or optional one.
- **CN-11** A mechanism found broken MUST be withdrawn through a signed policy statement, and endpoints MUST then refuse it.
- **CN-12** A bound-use adapter whose destination is found to violate its reflection declaration MUST be withdrawn that way, and secrets that allowed only that adapter MUST become unusable until their creators re-issue them.

### 6.10 Definition of done (§23.5) — a capability is complete in a build when all hold

- **DOD-1** Its guarantee is written in the terms of §3.2: its label, scope, issuer, failure mode, and any bound it depends on (§3.9).
- **DOD-2** Its state machine and failure outcomes are specified.
- **DOD-3** Its required evidence (§23.2) is present in that build's evidence manifest.
- **DOD-4** The canonical scenario (§21.3) still passes with the capability enabled, and so does the combination coverage over the enumerated set (§23.3).
- **DOD-5** `rtk explain` can account for the capability's behavior.
- **DOD-6** It is reachable through the CLI, the local API, and the library with typed outcomes (P15), and any human decision it needs is completed only through a ceremony (§20.1).
- **DOD-7** Its dependency footprint passes §22, including the doctrine of §22.8, and any security protocol it relies on passes the review gate.

---

## 7. Behavioral acceptance tests

Tests favor whole-path behavior (CI gates, `rtkd` + `rtk` + broker end to end, config load through the real API). "Typed error" means the PC-rule outcome of §3.3.

### 7.1 Supply chain and build (CI-level, run on every PR)

- **T-LIC-1** Given a workspace with a transitive dependency licensed GPL-3.0 (or AGPL, SSPL, BSL, Commons Clause, or LGPL statically linked), When `cargo deny check licenses` runs in CI, Then the check fails naming the crate and license.
- **T-LIC-2** Given a transitive MPL-2.0 dependency (e.g. webauthn-rs, possibly the MLS provider's HPKE) without a recorded case-by-case exception, When the license check runs, Then it fails; Given the exception is recorded, Then it passes. **[impl note]** exceptions recorded in `deny.toml` with a justification comment and linked to the dependency manifest entry.
- **T-LIC-3** Given two versions of the same crate or a yanked crate in `Cargo.lock`, When `cargo deny check bans` runs, Then it fails.
- **T-LIC-4** Given the release artifact for `rtkd`, `rtk`, `rtk-gateway`, `rtk-calls`, When built with `cargo auditable`, Then the binary carries an embedded dependency list that `cargo audit bin` (or equivalent) can read, and the artifact ships the complete license and notice set for its tree (§25 B1).
- **T-LIC-5** Given a PR adding a dependency without a manifest entry (why / alternatives / assessment / features) or with default features enabled, When CI runs, Then the dependency-manifest check fails.
- **T-UNSAFE-1** Given every first-party crate except the named FFI crate, When CI greps/compiles, Then each crate root declares `#![forbid(unsafe_code)]`; adding `unsafe` anywhere outside the FFI crate fails compilation.
- **T-TOOLCHAIN-1** Given `rust-toolchain.toml`, Then it pins a stable toolchain; a build on tier-1 targets twice from clean produces identical binaries (reproducible build check).
- **T-SECRET-TYPE-1** Given a crate outside the custodian that tries to name the secret value type, or calls `format!("{:?}", v)`, `Display`, or `serde::Serialize` on a secret container, When compiled (compile-fail test), Then compilation fails.
- **T-SECRET-TYPE-2** Given `rtk secret put` (the CLI ingest path) with a value supplied on stdin, When the full path runs to the custodian ingest API, Then the value never appears in any log, journal record, ledger entry, audit record, `rtk explain` output, preflight output, or crash dump; and Given the value supplied as a command-line argument, Then it is refused (PC-48).
- **T-MINIMAL-1** Given `rtkd` built with minimal features, When `cargo tree -e normal` is inspected, Then no crate for bridges, calls, the gateway, PostgreSQL, OpenPGP, or bound-use adapters is present.
- **T-FUZZ-1** Given each first-party untrusted-input parser (link, webhook, gateway, bridge, local API, bound-use adapter, bundle, wire protocol), When the fuzz targets run for the CI budget, Then no panic, abort, or unbounded allocation occurs (ED-11, ED-12, AS-2).
- **T-ADAPTER-TYPES-1** Given a bound-use adapter schema, When code generation runs, Then parameters and projected responses are generated types, and there exists no public API that accepts a credential plus a free-form request.

### 7.2 Concurrency doctrine (integration)

- **T-BACKPRESSURE-1** Given a broker whose per-space actor is saturated, When senders keep submitting, Then senders receive `overloaded` with retry-after, memory stays bounded, and no message is silently dropped (bounded channels everywhere).
- **T-SNAPSHOT-1** Given a role-table change during concurrent authorization checks, When checks run, Then each check observes either the old or the new immutable snapshot entirely, never a mix, and no hot-path lock is held (verified by trace or by a loom/shuttle model **[impl note]**).
- **T-CANCEL-1** Given a connection task cancelled mid-operation (client disconnect, shutdown), When the daemon shuts down, Then every spawned task is cancelled by its owner and no orphan task remains; no persisted state is half-applied.
- **T-SANSIO-1** Given a recorded input trace (time, randomness, I/O results, external outcomes), When the protocol core is replayed, Then decisions are bit-for-bit identical (cross-ref §15.4).

### 7.3 Evidence manifest and claims (end to end through `rtk` and the local API)

- **T-EV-1** Given a build, When `rtk evidence` (or the local API equivalent **[impl note]**) is queried, Then it returns a manifest tied to the exact build hash and configuration, listing every capability with its status set, *E* with parameter classes, capabilities outside *E* marked as such, every pair and named group (NG-01…NG-21) with covered / not covered.
- **T-EV-2** Given a capability whose required evidence is absent (e.g. any RE-1 security guarantee lacking `reviewed`), When its label is displayed via `rtk`, the local API, `rtk explain`, or `rtk preflight`, Then the assurance label is not presented and the capability is labeled "unproven in this build."
- **T-EV-3** Given a space whose policy requires capability *c* as proven and a joining endpoint whose build has *c* "unproven in this build", When it attempts to join, Then the join fails with `unsupported-requirement:<c>`.
- **T-EV-4** Given S2 (`secret.s2.bound`/`secret.s2.contained`) in a build with no recorded review of the custodian protocol, When the secret's label is shown, Then its evidence status includes `unreviewed` and it is never labeled enforced-conditional.
- **T-EV-5** Given a bound-use adapter with no recorded review, When a bound use is created or shown, Then its uses are not labeled opaque; Given an attempt to configure an opaque label for it, Then the configuration is rejected (PC-46).
- **T-EV-6** Given a pair (c₁ at class p, c₂ at class q) in *E* not exercised by the build's coverage run, When the manifest is generated, Then that pair is listed as not covered and neither capability claims it as proven.
- **T-EV-7** Given a build on macOS user install, When it reports classes, Then it reports SC-3 for same-user agents and no X2, S2 refused for those agents, and its manifest's cross-OS entry is proven only if the real-runtime suite passed with reported classes matching §17.5.
- **T-EV-8** Given the WASM runtime switched from wasmi to Wasmtime (or the store backend replaced), When the build is produced, Then the manifest shows the dependent capabilities' evidence as not re-established until the full evidence set is rerun.
- **T-EV-9** Given any way the build describes itself (CLI version output, broker hello, API discovery), Then the evidence manifest (or a reference to it bound to the build hash) accompanies it.

### 7.4 Prohibited combinations (table-driven; each runs through the real config/API path on both SQLite and PostgreSQL backends where storage is involved)

For each row: **Given** the setup, **When** the configuration/policy/registration/template/operation is submitted via `rtk` or the local API, **Then** it is rejected with a typed error (PC-xx) and no state changes.

| Test | Given / When (setup) | Then (in addition to typed rejection) |
|---|---|---|
| T-PC-01 | Set host-confidential label on a space with open admission, or with a present member marked `host-satisfiable-admission` | label stays as computed (open-sealed) |
| T-PC-02 | Host-confidential space; admit a `client-class: host-trusting` device | admission rejected |
| T-PC-03 | Host-confidential space; enlist a host-operated proxy/custodian/bridge/OPAQUE server, or a gateway/bridge/sink declaring no independent operator | rejected |
| T-PC-04 | Request host-confidential with 1 independent witness, or `kt-max-staleness` = 48 h | rejected; `bound-violated:kt-max-staleness` for the bound case |
| T-PC-05 | Host-confidential space; attempt cross-post to transparent space / delivery to host-operated sink | rejected until a sequenced policy change moves the label |
| T-PC-06 | Attempt any API that edits/clears label history or an exposure mark | rejected; history unchanged |
| T-PC-07 | Operator statement asserting a stronger label | rejected; label unchanged |
| T-PC-08 | Configure a §3.9 parameter outside its bound while requesting the dependent guarantee | rejected; guarantee unavailable; `bound-violated:⟨parameter⟩` |
| T-PC-09 | Issue a token with `spend` right and 2 h lifetime, or any right with 25 h | refused at issuance and at every boundary |
| T-PC-10 | Space with *F* > 0; send with view-once trigger without `hide-until-floor` | `burn-conflicts-retention-floor` |
| T-PC-11 | Space policy allowing after-ack trigger with no ceiling | rejected |
| T-PC-12 | Reproducible evidence required but a message burns or a required file ends before dispute close | rejected by the endpoint (`burn-conflicts-acceptance-contract`, §8.4) |
| T-PC-13 | `long-term-confidential` space; device without approved hybrid suite attempts join; or build without suite creates the space | device cannot join; creation returns `unsupported-requirement` |
| T-PC-14 | Register E3 operation with automatic retry after ambiguous outcome, not `duplicate-tolerant` | rejected |
| T-PC-15 | Journal writer given an argument value or bare digest | impossible by type; any attempt path rejected |
| T-PC-16 | Inject journal-store failure before E2/E3 attempt record durable | attempt not acknowledged (`journal-unavailable`) |
| T-PC-17 | Inject authority-journal failure; issue revocation | not acknowledged or enforced; primary not updated |
| T-PC-18 | (PostgreSQL) sequenced write path without row lock / from cache | no such code path; storage test: concurrent duplicated sequencer write fails or serializes |
| T-PC-19 | PostgreSQL with async replication only; request E1 claim | E1 claim rejected; label shows "E1 not claimed" (LR-22) |
| T-PC-20 | Strict budget on an operation with unboundable cost | rejected (`budget-unboundable`) |
| T-PC-21 | Tier C adapter with wake level `interrupt` | rejected |
| T-PC-22 | Request sender privacy from the broker | rejected (not offered) |
| T-PC-23 | Load broker-side extension requesting sealed-body access | no such capability exists; rejected |
| T-PC-24 | Quote whose header class weaker than target's | rejected |
| T-PC-25 | Render quoted excerpt with stale burn feed | not rendered/injected |
| T-PC-26 | Commit adding leaf without join-consent | endpoints reject commit |
| T-PC-27 | Direct space: add third principal / gateway / bridge, or a policy change unlocking one | rejected |
| T-PC-28 | Bridged pair space labeled direct, or admit second bridge / other principal's device | rejected |
| T-PC-29 | Attach mirror or relay-sealed bridge to a direct or solo space | rejected |
| T-PC-30 | Consent loosening signed by agent device key | rejected |
| T-PC-31 | Controller-set change below threshold without unvetoed objection window; one-key set displayed | rejected; one-key set shows takeover label |
| T-PC-32 | Controller/recovery statement from external key with expired role binding, or stale KT head, or self-timestamped | rejected |
| T-PC-33 | Export or bridge mirror while consent projection unknown/stale | rejected (`policy-input-stale`) |
| T-PC-34 | Mirror message whose author has no opt-in naming that attachment/platform+operator | message withheld |
| T-PC-35 | Declassify overriding author's `derivative_policy` | rejected |
| T-PC-36 | Notify notice with extra field / foreign string / no ledger intent; register notify for another principal | rejected |
| T-PC-37 | Relay-sealed email without header protection; or describing it as end to end without naming bridge | rejected |
| T-PC-38 | Attempt to place a secret value in each listed sink (header, URL, log, …, link) | refused; grep of all outputs finds no value |
| T-PC-39 | Bridge post / notify notice containing handle, display name, kind, or policy | rejected |
| T-PC-40 | Create managed derivative (quote, snapshot, mirror) of a secret object | rejected |
| T-PC-41 | Deliver S2 to X0 member or SC-3 custodian | refused |
| T-PC-42 | Secret use at unnamed destination/form; relay widening policy or adding contained use | refused (`secret-use-denied`) |
| T-PC-43 | Secret use policy with no expiry | rejected |
| T-PC-44 | Raw sign/mac/decrypt over agent bytes; key bound to two adapter domains; non-CCA decrypt adapter | rejected |
| T-PC-45 | Contained use without creator `reveal-equivalent` ack, or without rate | rejected |
| T-PC-46 | Opaque label on unreviewed adapter | rejected |
| T-PC-47 | Counted secret on two custodians without slices/`sequenced`; copying relay; slice in backup | rejected; backup excludes slices |
| T-PC-48 | `rtk secret put --value <v>`; value routed to endpoint process | refused |
| T-PC-49 | Locator with content/excerpt/authority or operation on resolve | rejected |
| T-PC-50 | Setting that lists a space implicitly; listing without `list` | rejected |
| T-PC-51 | Probe API with unknown vs private IDs | identical responses (byte-for-byte, timing-insensitive class) |
| T-PC-52 | Approve join request into host-confidential space without short-code comparison | rejected (`ceremony-required`) |
| T-PC-53 | Paste without creator principal | rejected |
| T-PC-54 | Link/webhook config with secret in query string or credential in path | rejected |
| T-PC-55 | Passphrase-only link whose wrapped key is host-stored; passphrase layer outside identity layer | rejected |
| T-PC-56 | Configure server-checked passphrase for broker auth or non-OPAQUE verifier | rejected |
| T-PC-57 | Use OpenPGP/SSH key as device key or MLS leaf key | rejected |
| T-PC-58 | Present one-directional binding as identity attestation | rejected |
| T-PC-59 | Link without expiry or granting a ceiling-list right | rejected |
| T-PC-60 | Snapshot link of view-once/after-n-reads message or secret | rejected |
| T-PC-61 | Join link without approve-on-redeem into host-confidential space; any join link into direct/solo/bridged pair space | rejected |
| T-PC-62 | Link level with broker-served plaintext | rejected |
| T-PC-63 | Shortener holding secret; shortened ticket | rejected |
| T-PC-64 | `GET` consuming a link; link fetch performing an operation | link not consumed; no operation |
| T-PC-65 | Egress webhook or bridge mirror for view-once/after-n-reads | withheld |
| T-PC-66 | Bridge-asserted identity granted ceiling-list right / counted toward threshold / as controller | rejected |
| T-PC-67 | Bridge-originated typed operation without confirmation | not run until ceremony confirmation |
| T-PC-68 | Complete ceremony via non-conforming API caller | `ceremony-required` with proposal ID; never shown completed |
| T-PC-69 | Platform build reporting SC-2/X2/CC-2/D1 via unlisted construction | refused; reports `capability-absent` / lower class |
| T-PC-70 | Media forwarder configured with media keys | rejected |
| T-PC-71 | Feed for a sealed space | rejected |
| T-PC-72 | Host-origin web interface presented as native | rejected; classified host-trusting |
| T-PC-73 | Broker-emitted webhook with sealed content | no code path; rejected |
| T-PC-74 | Inbound webhook carrying a typed operation | not executed as operation |
| T-PC-75 | Host-terminated ingest in host-confidential space | rejected |
| T-PC-76 | Sink/platform endpoint/secret destination/challenge at 127.0.0.1, 10.x, 169.254.169.254, fe80::, etc. | rejected unless operator-authorized internal destination |
| T-PC-77 | Retry with changed payload under same event ID | rejected |
| T-PC-78 | Approval of a mutable reference | rejected |
| T-PC-79 | Bundle import over parser limits or rolling back high-water mark | rejected |
| T-PC-80 | E2/E3 effect or secret use from stale authority or without journal reachability | refused (`policy-input-stale` / `journal-unavailable`) |
| T-PC-81 | Template producing any PC-xx or out-of-bound parameter | template fails to load |
| T-PC-82 | Consent rule that grants a right | rejected |
| T-PC-83 | User-chosen password as server-checked link credential | rejected |

(Outcome strings in parentheses other than the "typed error" are cross-references to the sections named in the PC "Why" column, not §23.3 text.)

### 7.5 Label-reducing combinations

- **T-LR-ALL** For each LR-01…LR-23: Given a space/deployment with that combination, When it is configured via `rtk`/the local API, Then it is accepted, and `rtk preflight`, the label display, and `rtk explain bound` show the computed reduced label naming the cause (e.g. LR-05: host-confidential unavailable; LR-07: open-sealed and joiners stay marked; LR-19: S2 refused for that member; LR-22: E1 not claimed; LR-23: decisions labeled as made without a separated confirmation).
- **T-LR-UP** Given `rtk up` with an embedded broker and no independent witnesses (LR-05, LR-18), When the note-to-self space is created, Then its label is *sealed*, never host-confidential (cross-ref §17.5).

### 7.6 Capability negotiation (end to end, two `rtkd` endpoints + broker)

- **T-CN-1** Given two endpoints establishing a session, When they negotiate, Then both offer and selection are signed by both sides and bound to the session PoP; a man-in-the-middle broker that alters the offer causes signature verification failure and session abort.
- **T-CN-2** Given a space whose GroupContext extension requires `call.sframe`, When an endpoint lacking it attempts to join, Then it is refused with `unsupported-requirement:call.sframe`.
- **T-CN-3** Given a broker that strips or modifies the required-capability extension in transit, When members process the commit/Welcome, Then the MLS key schedule mismatch makes the tampering detectable and the join/commit fails; requirements are never silently dropped.
- **T-CN-4** Given an endpoint missing optional `webhook.ping`, When a peer attempts to use it, Then the operation returns `capability-absent` at that point; no alternative mechanism is substituted.
- **T-CN-5** Given an endpoint that does not implement a mandatory-security capability (e.g. journal-first authority commit), When it negotiates, Then the session fails explicitly; it cannot be negotiated away.
- **T-CN-5a** On each file-bearing route including federation and bundles, remove support for protected file use. Require the applicable §23.4 refusal without sending a readable declaration.
- **T-CN-6** Given a peer offering withdrawn `bridge.notify`, `bridge.email.relay-sealed`, or `secret.s2`, When negotiation or a space requirement references it, Then it is refused.
- **T-CN-7** Given a signed withdrawal statement for a mechanism, When endpoints receive it, Then they refuse the mechanism thereafter (offer, requirement, and use).
- **T-CN-8** Given a bound-use adapter withdrawn after its destination violated its reflection declaration, and secret S whose policy allows only that adapter and secret T allowing it plus another adapter, When uses are attempted, Then S is unusable until its creator re-issues it, and T continues through its other adapter.
- **T-CN-9** Given a build that changes a §3.9 bound of a capability, Then the capability's identifier changes; the old identifier is not presented with the new semantics.

### 7.7 Gated capabilities (end to end)

- **T-GATE-PAIR** Given this build (§25 D1: §22.4 outcome FAIL), When `rtk pair` runs (directly or via a bridge-entered code), Then it refuses with a typed outcome naming the missing §22.4 record, and pairing is not advertised in negotiation.
- **T-GATE-CALL** Given no §22.4 record for the media transport, When a call is started, Then calls are labeled "unproven in this build".
- **T-GATE-REACH** Given a build lacking the gateway or suite, Then R0 to R2 are labeled "unproven in this build".

### 7.8 Definition of done (release gate)

- **T-DOD-1** Given the capability registry and the evidence manifest, When the release check runs, Then every capability marked complete satisfies DOD-1…DOD-7: guarantee documented with label/scope/issuer/failure mode/bound; state machine and outcomes documented; required evidence present; canonical scenario (§21.3) and combination coverage pass with it enabled; `rtk explain` covers it; it is reachable through CLI, local API, and library with typed outcomes and its human decisions route through ceremonies (non-conforming callers receive `ceremony-required`); its dependency footprint passes §22 and the review gate.
- **T-DOD-2** Given any capability, When invoked through `rtk --json`, the local API (`curl --unix-socket`), and the Rust library, Then all three return the same typed outcome for the same input (P15).

---

## 8. Gated / unavailable in this build

| Item | Gate | Exact refusal / label |
|---|---|---|
| Every Ratatoskr-designed security protocol or composition (SRC-03 enrollment/admission/recovery, SRC-04 bindings, SRC-05 relay-sealed use, SRC-07 OPAQUE uses, SRC-08 pairing flow, SRC-10, SRC-11, SRC-12, SRC-13, SRC-14, SRC-17, SRC-32, SRC-18, SRC-19 keying, SRC-21, SRC-22, SRC-25, SRC-26, B-21) | review gate | evidence status `unreviewed`; claims cannot carry an enforced label; label "unproven in this build" |
| S2 secrets | custodian protocol unreviewed | `unreviewed`; cannot be labeled enforced-conditional |
| Bound-use adapters | per-adapter review + reflection declaration | uses cannot be labeled opaque; configuring opaque → PC-46 typed error |
| Pairing codes (`rtk pair`, including bridge-entered codes) | no PAKE implementation with a current §22.4 record (§25 D1: FAIL) | unavailable in this build; `rtk pair` refuses with a typed outcome naming the missing record; capability not advertised. **[impl note]** `capability-absent` with reason `no-vetting-record:<component>` |
| Calls | media transport lacks §22.4 record (cross-ref §6.10, §6.14) | "unproven in this build" |
| R0–R2 reach classes | build lacks the gateway or the suite (cross-ref §17.4) | "unproven in this build" |
| `long-term-confidential` profile | no approved hybrid suite (cross-ref §7.2) | `unsupported-requirement` |
| Franking-based reporting claim | MLS integration unreviewed (cross-ref §9.4) | cannot be labeled enforced |
| Any capability lacking required evidence | §23.2 | "unproven in this build"; no assurance label; cannot satisfy a requirement naming it as proven |
| Any required capability the endpoint lacks | §23.4 | `unsupported-requirement:<id>` |
| Any optional capability absent | §23.4 | `capability-absent` |
| Withdrawn identifiers `bridge.notify`, `bridge.email.relay-sealed`, `secret.s2` | §23.4 | refused |
| Withdrawn mechanisms (signed policy statement) | §23.4 | refused; adapter-only secrets unusable until re-issue |
| Classes whose construction a platform cannot build (§17.5) | platform table | `capability-absent`; never reported under a stronger class's name |
| PC-01…PC-83 | §23.3 | typed error at configuration time |
| Pairwise/group combinations not run | §23.3 | listed as not covered; cannot be claimed as proven |

---

## 9. Dependencies & adopted components

**Protocols / standards:** MLS (RFC 9420) via OpenMLS; HPKE (MLS provider's); TLS 1.3 via rustls with aws-lc-rs (default) or ring; WebAuthn via webauthn-rs; OpenPGP via rPGP (`pgp` crate) and `gpg-agent`/OpenPGP cards protocols (GnuPG as separate program); SSH via RustCrypto `ssh-key` and `ssh-agent` protocol; IETF header-protection profile for cryptographically protected email (implementation or first-party over rPGP + a MIME library); Argon2id (RFC 9106); OPAQUE via opaque-ke; CFRG balanced PAKE (CPace per §25 D1); Biscuit via biscuit-auth; IETF KEYTRANS with VRF-based indexing; an established transparency-log witness protocol and transparency-log design; HPKE + STREAM-style streaming AEAD; `age` (e.g. rage); SFrame (RFC 9605) keyed through the MLS exporter; a maintained real-time media transport (§25 B4: `str0m`, WebRTC media plane); Oblivious HTTP (RFC 9458); HMAC-SHA-256 and HKDF; Standard Webhooks; CloudEvents; RFC 9421 HTTP message signatures; each bridge platform's published signing/token conventions; WebSocket (tungstenite family); ACME client crate; Raft (e.g. openraft).

**Runtime crates:** tokio; rayon or Tokio's blocking pool behind an interface; hyper; rusqlite (SQLite); tokio-postgres + a maintained pool; RustCrypto and dalek crates (AEAD, hashes, KDF, X25519/Ed25519, Argon2); `zeroize`, `secrecy`; wasmi (default), Wasmtime (option).

**External services (not linked, license policy does not apply):** PostgreSQL server (PostgreSQL License; 17+ per §25 C3), GnuPG agent, shorteners, webhook sinks, telephony providers, bridge platforms.

**Supply-chain tooling:** cargo-deny, cargo-vet, cargo-auditable; advisory sources RustSec and GHSA.

---

## 10. Cross-references

| Section | Dependency |
|---|---|
| §2 P4, P8, P9, P11, P14, P15, P16, P17 | P4 defines which items count as security protocols (review gate); P8 typed outcomes (ED-10); P15 machine-first reach (DOD-6); P16 adopt-the-proven (ED-21); P17 bounds are part of guarantees (CN-1). P9/P11/P14 are "why" references for PC-50, PC-67, PC-82. |
| §3.1 | Trust placement of external services (§22.1). |
| §3.2 | Assurance vocabulary (enforced, enforced-conditional, verified, advisory, unavailable); evidence status is a separate axis; "vetted" refers to §22.4; DOD-1 terms. |
| §3.4, §3.5, §3.8 | Host-confidentiality paths, labels, label history, exposure marks, operator statements (PC-01…PC-07, LR-01…LR-07). |
| §3.6, §12.7 | Labels used to define the security-relevant set *E*. |
| §3.9 | Security bounds: part of the obligation set; `bound-violated:⟨parameter⟩`; Argon2id bounds; token lifetimes (PC-09); witness *k* (PC-04); a bound is part of the capability identifier. |
| §4.3, §4.8, §4.9, §4.10, §4.11 | Join-consent (PC-26); passphrases (PC-56, PC-83); session PoP binding for negotiation (CN-5) and RFC 9421 replay policy (SP-13); Biscuit tokens and lifetimes; external keys and OPAQUE's two uses (PC-32, PC-57, PC-58). |
| §5.1 | Bundles (PC-79, PC-80). |
| §6.5 | Typed outcome vocabulary (`unsupported-requirement`, `capability-absent`, `overloaded`, …). |
| §6.7, §6.9, §6.11, §6.12, §6.14, §6.15 | Quotes, approvals, direct/bridged pair spaces, locators, calls, templates (template fails to load). |
| §7.2 | Approved profiles require a §22.4 review record + interop; `unsupported-requirement`. |
| §7.6, §7.9, §7.11 | Witness model; slices in backups; sealed secrets (PC-38…PC-48). |
| §8.3, §8.4, §8.8 | Burn envelope, acceptance evidence, declassification. |
| §10.2, §10.3 | Effect classes, attempt journal (PC-14…PC-16). |
| §12.8, §12.9 | Sender privacy; consent and controller sets (PC-30…PC-34). |
| §13.4–§13.10 | Links, shorteners, non-discoverability, pastes (PC-49…PC-64). |
| §14.3 | Budgets (PC-20). |
| §15.1, §15.2, §15.4 | Concurrency model, backpressure, deterministic domain (sans-I/O). |
| §16.7, §16.8 | WASM runtime choice and swap obligations. |
| §17, §17.3, §17.4, §17.5, §17.6 | Tiers, webhooks, gateways/reach classes as capabilities, platform table (ED-24/25, PC-69), bridges and notify. |
| §19 | Journal-first commit and fencing (PC-17…PC-19). |
| §20.1 | Ceremonies; conforming clients; `ceremony-required` (PC-68, DOD-6, RE-7). |
| §21.2, §21.3, §21.4, §21.1 | Harness (`rehearsed`), scenarios added after real-world failures, canonical scenario (DOD-4), evidence beyond harness, `rtk explain` (DOD-5). |
| §25 B1, B2, B4, C3, D1 | Own license resolved; gateway manifest; call transport `str0m`; PostgreSQL 17+; pairing PAKE FAIL → unavailable. |
| Appendix B | Glossary terms: evidence status, security bound, unavailable, custodian/controller/enforcement classes, etc. |

---

## 11. Implementation notes

All items below are **[impl note]**.

### 11.1 Suggested crate placement

- **`rtk-capabilities`** (core, no I/O): `CapabilityId` newtype (validated against a registry; parsed from stable strings like `secret.s2.bound`), `CapabilityKind` (`MandatorySecurity`/`SpaceRequired`/`Optional`), `ParameterClass` declarations per capability, the embedded §3.9 bounds each identifier carries, and the withdrawn list (`bridge.notify`, `bridge.email.relay-sealed`, `secret.s2`). A compile-time registry (const table or `build.rs`-generated) keeps identifiers stable; a test fails if an existing ID's bound or semantics descriptor changes without a new ID.
- **`rtk-evidence`**: `EvidenceStatus` as an `EnumSet`, `ClaimKind` → required set (RE-1…RE-7), `EvidenceManifest` (serde, canonical JSON, signed with the release key and bound to the build hash), `fn presentable_label(cap, manifest) -> LabelPresentation { Labeled(Assurance) | UnprovenInThisBuild | Unavailable(BoundViolation) }`. Manifest generation lives in an `xtask` that consumes **actual** test/harness/drill/interop result files (JUnit/JSON) — never hand-written status — and marks review/usability statuses only from committed review records under `supply-chain/reviews/`.
- **`rtk-combos`** (sans-I/O, inside the deterministic domain): the prohibited-combination validator as a pure function `validate(&ConfigSnapshot | &SpacePolicy | &Template | &Registration) -> Result<ComputedLabel, ProhibitedCombination { rule: PcId, detail }>`, plus the label-reducing contributions (LR-xx) feeding label computation. Called from config load, policy-generation changes, template load (§6.15), registration APIs, and `rtk preflight` (same evaluator, same snapshot). Each PC rule has a stable ID and a table-driven acceptance test (§7.4).
- **Negotiation** in the wire-protocol crate: `CapabilityOffer`/`CapabilitySelection` signed with the session key and bound to the TLS exporter / PoP transcript of §4.9. Space requirements as a **custom MLS GroupContext extension** in OpenMLS (register a private extension type; also list it in RFC 9420 `required_capabilities` so non-supporting MLS clients cannot join). Check at Welcome processing and on every commit that changes it.
- **Supply-chain files**: `rust-toolchain.toml` (pinned stable), `deny.toml` (allow-list exactly LIC-1, MPL-2.0 per-crate exceptions, `bans.multiple-versions = "deny"`, yanked = deny, advisories from RustSec), `supply-chain/` (cargo-vet `audits.toml`/`config.toml`), `deps/manifest.toml` (one entry per direct dependency: why, alternatives, six-dimension assessment, features; CI verifies coverage and `default-features = false`), `supply-chain/vetting/*.toml` for §22.4 records, `vendor/` via `cargo vendor` with checksums. Release via `cargo auditable build`.
- **FFI crate** `rtk-ffi` (C ABI + platform keystores) is the only crate without `#![forbid(unsafe_code)]`; a CI script asserts the attribute in every other `lib.rs`/`main.rs`.
- **Secret types**: the value type is `pub(crate)` inside `rtk-custodian`; other crates see only `SecretHandle`. Use `secrecy::SecretBox<Zeroizing<…>>`-style wrappers with no `Debug`/`Display`/`Serialize`; add `trybuild` compile-fail tests (T-SECRET-TYPE-1).
- **Feature gating**: optional crates (`rtk-bridge-*`, `rtk-calls`, `rtk-gateway`, `rtk-store-postgres`, `rtk-openpgp`, `rtk-adapter-*`) are separate workspace members pulled in by `rtkd` features; CI builds `rtkd --no-default-features` and asserts their absence with `cargo tree` (T-MINIMAL-1).

### 11.2 Where complexity and risk live

1. **Honesty of the evidence manifest.** The single biggest risk is a manifest that over-claims. Since no independent review records exist for Ratatoskr-designed protocols, RE-1 can never be met in an initial build: essentially every enforced / enforced-conditional security guarantee will be "unproven in this build" while still being implemented and tested. The UI/CLI/API must present both the assurance label's *promise* (§3.2) and "unproven in this build" without hiding the feature. Distinguish "space requires capability *c*" (supported) from "space requires *c* as proven" — the latter cannot be satisfied by this build.
2. **Prohibited-combination completeness.** 83 rules spread across every subsystem; many are enforced structurally (types, absent code paths) rather than by a config validator. Keep a single registry mapping PC-ID → enforcement points (validator rule, type-level guarantee, runtime refusal) and a test per ID; a CI check fails if a PC-ID has no test.
3. **Pairwise coverage generation.** *E* with parameter classes grows combinatorially; use a covering-array generator (pairwise) in the harness and record executed pairs into the manifest, listing uncovered pairs explicitly. The 21 named groups are dedicated harness scenarios.
4. **Negotiation binding.** Offer/selection signatures must be bound to the same PoP transcript as §4.9 or a broker could replay a stronger offer; space requirements must live inside the MLS GroupContext (not a broker-visible header) so they are key-schedule-authenticated.
5. **Cross-OS truthful reporting.** Class reporting must be derived from the platform table constructions actually established at runtime (e.g. probing for unprivileged user namespaces), never from build target alone; tier-1 CI must run the real-runtime suite on all six targets.
6. **Doctrine enforcement in CI.** `forbid(unsafe_code)`, no panics from untrusted input (fuzzing + `clippy::unwrap_used`/`expect_used`/`indexing_slicing` denies in parser crates), bounded channels (lint/grep for `unbounded_channel`), structured task ownership (`JoinSet`/`TaskTracker` + `CancellationToken`), cancellation-safe `select!`.
7. **Owner request vs. PRD.** The owner's task text mentions wasmtime; the PRD makes **wasmi the default** and Wasmtime an option behind the `ExtensionHost` interface (§16.7, §22.6). Swapping is security-relevant and reruns the extension evidence set.
8. **PRD gaps to resolve in code (not invented requirements):** the exact typed error string for prohibited combinations, for refusal of withdrawn identifiers, and for `rtk pair`'s "missing record" refusal are not fixed by the PRD; pick stable strings (suggested above) and document them in the capability-identified `--json` schema.
