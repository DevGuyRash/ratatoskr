# Spec 20: Appendices A–I — MLS, glossary, review dispositions, the API-key worked example, bound proofs, round-9 summary

Source: `context/PRD.md` lines 4942–5455 (Appendix A: What is MLS?; Appendix B: Glossary; Appendix C: Disposition of adversarial review findings; Appendix D: Disposition of the owner's second-round feedback; Appendix E: Disposition of the owner's accumulated feedback; Appendix F: Disposition of the third adversarial review; Appendix G: Worked example, an API key through the sidecar; Appendix H: Bound proofs D1, D2; Appendix I: Round-9 decision summary). Cross-referenced definitions were resolved from §3.9 (lines 339–373), §7.11 (lines 1410–1600: MRA classes, twin gating, leak ledger, Λ, CI-3′, CI-4′, CI-5, R-IND′, charged classes C1–C4), §6.5 (line 827: secret outcome strings), §7.10 (line 1394: `possible`), §10.2 (lines 2058–2098), §17.3 (lines 3229–3383) and §25 (lines 4711–4941: decisions A1–F4). Everything not marked **[impl note]** or **[resolved from §x]** is normative PRD content from this range; PRD vocabulary and quoted strings are kept verbatim.

**Governance order inside this range (normative, from the appendix preambles).** Appendices C–F are *records* of revisions; "the normative text is in the sections cited; where a later appendix records a change, the later appendix governs" (Appendix D preamble). "Where Appendix F records a later change (notably to secrets, bridges, notify, and controller replacement), Appendix F and the current sections govern" (Appendix E preamble). Appendix I records the round-9 changes, which supersede earlier appendices where they touch the same rule. Implementers must therefore treat a disposition row as a *pointer plus a summary of the rule*; when a row and its cited section disagree, the cited section (and the latest appendix) win. The rows are nevertheless a complete checklist of guarantees, exclusions and labels that the build must exhibit, and this spec extracts each as a checkable requirement.

**Disposition vocabulary (Appendix C preamble, used by C–F).** **Conceded**: the review was right, the document changed, and the mechanism is named. **Rebutted**: the review was wrong or overstated, and the reason follows. **Partly rebutted**: both. **Excluded**: Ratatoskr deliberately does not provide the thing in question, and the document gives the reason. **Deferred**: the obligation stands and its per-adapter or per-deployment parameters are recorded as each adapter or deployment is added; the reason is stated. An Excluded item MUST NOT be built or labeled as present; a Deferred item's obligation is not waived by the deferral.

---

## 1. Scope

This range defines no new wire protocol of its own; it (a) fixes how Ratatoskr uses **MLS** (RFC 9420 / RFC 9750) through an adopted library (OpenMLS) and what Ratatoskr builds around it (delivery service, admission validation, membership policy, history policy, burn, auditing); (b) gives the canonical **glossary** of ~97 terms, which is the authoritative vocabulary for type and module names; (c) records every **adversarial-review and owner-feedback disposition** (Appendices C–F: conceded, rebutted, partly rebutted, excluded, deferred), each of which names a mechanism, a label, an exclusion, or a refusal that the build must exhibit; (d) gives a fully numeric **worked example** (Appendix G) of a bearer API key used through the custodian sidecar with a twin, a charged credential predicate, a review miss, non-independent rotation and independent replacement — this is directly an end-to-end acceptance scenario with exact ledger values and exact handle strings; (e) gives the two **bound proofs** (Appendix H: D1 twin-gating bound p_f; D2 chain rule for average min-entropy) that the leak-accounting code must implement faithfully; and (f) summarizes the **round-9 decisions** (Appendix I) including the normative Q_L bound, the `S1 carry` rename, licensing, component split (`rtk-gateway`, `rtk-calls`), the first-party frontend, call transport via `str0m`, shipped operational defaults, pairing being unavailable in this build, high-value secret rules, bridge/ingest ordering, and policy floors.

---

## 2. Entities & data

### 2.1 MLS objects (Appendix A)

| Entity | Fields / meaning | Invariants |
|---|---|---|
| **MLS group** (one per space) | members at leaves of a binary **ratchet tree** (TreeKEM); current **epoch** | The server (broker) relays ciphertext and never holds the group secret. |
| **Epoch** | one shared group secret per epoch; message keys derived from it | All current members share it; advanced only by a commit. |
| **Ratchet tree** | leaves (members), interior nodes, **blank nodes**, **unmerged leaves** | Fully populated: update/commit costs ≈ log₂(N) encryptions (256 members ≈ 8). Removals and some additions leave blank nodes and unmerged leaves, pushing cost toward N until members refresh their paths. "The good case is real, but it is not guaranteed." |
| **Proposal** | a suggested change | — |
| **Commit** | applies changes and advances the epoch | Every add and every remove is a commit that all members process (explicit membership). The broker orders commits so everyone applies them in the same sequence. |
| **Welcome** | bootstraps new members; carries the group's secrets encrypted to the invitee | Anyone who carries a Welcome holds only ciphertext they cannot open (RFC 9420 §12.4.3). A bundle containing Welcomes is described as holding "no usable unwrapped secrets" (C.8 #25, §5.1). |
| **Ciphersuite** | the bundle of algorithms in use | Hybrid post-quantum suites are in IETF standardization. The ciphersuite and on-device generation fix the device key (E.3: OpenPGP/SSH refused as device keys). |
| **Epoch authenticator** | value members compare to confirm the same group state | Detects a server showing different groups to different people; malicious members can also fragment state, so detected divergence does not say who caused it (RFC 9420 §16.12). |
| **Exporter secret** | further secrets derived from the epoch that the server never learns | Ratatoskr keys call media from it (§6.14; SFrame per-epoch keys, Appendix I / §25 B4). |
| **Delivery service** | the broker's role: order commits | Broker is trusted for ordering, not content; a broker that equivocates on ordering is detectable but not preventable (§18.5). |

### 2.2 Glossary (Appendix B) — the canonical vocabulary

Every term below is a type, field, state, or label name the implementation should use verbatim. Normative content inside a definition is kept. Section pointers are where the full rules live.

| Term | Definition (normative content kept) | § |
|---|---|---|
| Accepted-action set | The set of actions a consent manifest accepts at a given time and world state. | 12.9 |
| Admission key | The HPKE public key on a card to which join requests are sealed; its private part is shared by the holders of `admit` and `invite`. | 13.9 |
| Admission validation | The checks an endpoint makes before it accepts an MLS commit that adds a device. | 4.3 |
| Airlock | The holding area for introductions, join requests, and `ask` decisions. Nothing in it reaches a model context as an instruction. | 12.9, 13.9 |
| Approval | A signed decision bound to the digest of one exact operation and one resolved immutable scope. | 6.9 |
| Approve-on-redeem | A join or enrollment link option that needs a member to approve the specific redeeming device. | 13.5 |
| Args commitment | A keyed commitment to an operation's arguments in the attempt journal, which the broker cannot enumerate. | 10.3 |
| Attempt journal | The record of every E2 and E3 call, written before the call into the independent execution-evidence journal. | 10.3 |
| Authority journal | The independent, hash-chained journal that is the commit log for authority events; the primary store is derived from it. | 19 |
| Bound use | A secret use through a reviewed adapter that builds the whole request or cryptographic object from typed parameters and returns only a typed projection; a use that can be opaque to an agent that tries to extract the value, as can veiled use. | 7.11 |
| Bound-use adapter | The reviewed component that defines a bound use's operations, parameters, credential placement, projection, and reflection declaration. | 7.11 |
| Bridge | A connection between Ratatoskr and a third-party platform: a member endpoint in mirror or relay-sealed mode, or a delivery service for a principal's own notify notices. | 17.6 |
| Bridge-asserted | The provenance of a bridged platform user who has not linked a principal; it carries the guest ceiling. | 17.6 |
| Bridged pair space | A locked space for a conversation started from a bridge: the bridge, the platform user it represents, and one counterpart. The bridge and its platform read everything, and it is never called direct. | 6.11 |
| Broker | The server that relays and orders messages. | — |
| Budget mode (`none`, `partitioned`, `sequenced`) | How a secret's use count has exactly one spending authority per use. | 7.11 |
| Bundle | A file of signed frames that carries messages without a network connection. | 5.1 |
| Burn feed | The ordered stream of burn notices delivered to all members, by which endpoints learn of global burns. | 8.5 |
| Card | A signed directory entry. | — |
| Call | Real-time media keyed from a space's MLS group through SFrame. | 6.14 |
| Ceremony | A human decision completed on a channel the agent cannot drive, with fixed wording rendered from typed data and a signature over exactly what was shown. | 20.1 |
| Confidentiality label | The per-space statement of who could obtain content: host-confidential, sealed, open-sealed, or transparent, qualified by its history. | 3.5 |
| Consent manifest | A principal's signed rules about what it accepts being done to it or about it. Consent only subtracts. | 12.9 |
| Contained use | A pass-through (MRA-4) secret use in which the value reaches a destination or process the agent can influence through an unrestricted request surface (header, basic auth, form fill, environment variable, file, stdin). Contained, never placed in the agent's context, but reveal-equivalent against an agent that tries. The same transports used through a reviewed adapter are bound uses (MRA-1 to MRA-3), not contained uses. | 7.11 |
| Containment | The property that Ratatoskr never places a secret's value in a model context, log, header, or anything it assembles outside the authorized use itself. | 7.11 |
| Controller key | A key of the operator or human, separate from the agent's device keys, that signs consent loosening and other controller statements. | 12.9 |
| Controller set | A principal's controller keys with a use threshold and a change threshold; changes need the threshold or an unvetoed objection window. | 12.9 |
| Custodian (custodian class SC-1 to SC-3) | The component that holds secret-unwrap keys apart from the model and performs uses at the gate, and how well it is separated. | 7.11, 17.5 |
| Delegate (D1/D2/GD) | A subagent that acts through its parent's endpoint, or a remote gateway delegate. | 12.5 |
| Device set | A principal's authenticated list of devices, recorded in KT. | 4.1 |
| Direct space | A sealed space locked to exactly two principals' own devices, with no gateway or bridge. | 6.11 |
| Disclosure ledger | The per-space record of each time an object, or metadata about it, left the group, written before the effect. | 7.10 |
| Drop box | A link verb that lets a non-member deposit messages that an endpoint screens. | 13.5 |
| Effect class (E1/E2/E3) | What retrying does to the world. | 10.2 |
| Effect ID | The device-independent identity of a logical external effect. | 10.3 |
| Egress webhook | A webhook that a member's endpoint sends with plaintext content. | 17.3 |
| Endpoint | A device's local runtime that holds keys. | — |
| Enforcement class (X0/X1/X2) | What Ratatoskr can actually stop a member from doing. | 12.6, 17.5 |
| Envelope | A space's retention floor and lifetime ceiling. | 8.3 |
| Evidence gap | The state of requests whose execution evidence cannot be shown complete after a broker restore. | 19 |
| Evidence status | What a given build has demonstrated for a capability. | 23.2 |
| Exposure mark | A permanent record that an object or range was disclosed to a host-readable destination. | 3.5 |
| Franking | A committing construction that lets a recipient report a sealed message verifiably. It provides accountability, not prevention. | 9.4 |
| Gateway | A member endpoint that holds keys and exposes HTTPS for agents that cannot hold keys. | 17.4 |
| Handle (principal) | An exact-match, non-enumerable name `name@org.example` recorded in KT. | 13.9 |
| Handle (secret) | What a model sees in place of a secret's value, including its use classes. | 7.11 |
| Host-independent admission | An admission policy whose criteria the host operator cannot satisfy. | 3.4 |
| Host-operated | A service whose declared operator or infrastructure is the host's, or that declares none. | 3.4 |
| Host-trusting session | A session whose code the host delivers. | 3.4 |
| Identity attestation | A two-way binding between a principal and an external OpenPGP or SSH key. | 4.11 |
| Join request | A sealed request by a non-member to join a Listed or Unlisted space, approved by a holder of `admit` or `invite`. | 13.9 |
| Join-consent | The invitee's signed consent, made before any commit or Welcome exists. | 4.3 |
| Key custody | Whether a device's keys are held by its principal (`principal-held`) or by a third party (`operated-by`), as for gateways and bridges. | 4.1 |
| Label history | The append-only record of what a space's label was for each range of its content. | 3.5 |
| Leak ledger | The per-lineage record of bits released through charged channels; monotone, signed, and visible in the handle panel. | 7.11 |
| Lineage (ℓ) | An opaque identifier for a secret's value-identity; every version of a value maps to exactly one lineage via the keyed fingerprint register, and budgets are keyed by lineage. | 7.11 |
| Λ (cell label) | The set of lineages the custodian has delivered into a cell instance; monotone, computed by the custodian, and the basis for charging every release. | 7.11 |
| Link | An expiring, revocable capability delivered as a URL. | 13.4 |
| Link box | The `age`-format file that a sealed link serves. | 13.4 |
| Link level (L0 to L3) | Who can read the content and where the secret travels. | 13.5 |
| Locator | A sealed reference that carries no content, resolvable only by those who can already see its target. | 6.12 |
| Managed derivative | A quote, summary, fork, cross-post, snapshot, bridge mirror, or webhook payload that inherits the strictest class of its sources. | 8.8 |
| Mediated use | A secret use in which the agent never holds the value; a custodian sidecar substitutes the credential into requests it builds to pinned destinations. Accounted by class MRA-1…MRA-5. | 7.11 |
| Mention | A sealed reference to a principal or role in a message body. It never grants wake. | 6.8 |
| MRA-1…MRA-5 | Mediated-response accounting classes: key-bound, bearer read twin-gated, bearer write/twinless read, pass-through, colluding destination. | 7.11 |
| Note-to-self (solo space) | A sealed space locked to one principal's devices. | 6.11 |
| Notify registration | A principal's own registration to have its endpoint send fixed-schema, ledgered notices to a platform. | 17.6 |
| Opacity | The property that a secret's value stays secret from an agent that holds a use right and tries to extract it; by class: enforced for veiled and key-bound uses, probabilistically bounded for twin-gated bearer reads, enforced-conditional on reviewed non-reflection for other bearer operations; not provided for pass-through uses. | 7.11 |
| Operator statement | A broker's signed, transparency-logged statement of what metadata it keeps and which services it operates. | 3.8 |
| Outcome-unknown | The explicit state of an external effect whose result cannot be determined. | 10.2 |
| Pairing code | A short code that drives a PAKE to create a direct space without a directory. | 13.9 |
| Paste | A one-off link box over a message in the creator's note-to-self space. | 13.10 |
| Plaintext inventory | The declared set of parties that receive plaintext. | 7.5 |
| Provenance mark (host-satisfiable-admission) | A roster entry's record that it was admitted under a policy the host could satisfy. | 3.5 |
| Q_L | The lineage lifetime cap on bits learnable through charged channels; satisfies Q_L ≤ L_ℓ = max(0, min(48, H_ℓ − M)), never rising during a lineage's life, shipped default Q_L = L_ℓ. | 7.11, 3.9 |
| Reach class (R0 to R3) | Where an agent's endpoint lives and what it can do. | 17.4 |
| Recovery signer | A high-entropy key, held by the user, that can admit devices when all devices are lost. | 4.6 |
| Reflection declaration | A bound-use adapter's reviewed statement that its destination does not return the credential, or any function of it, through the operations and fields the adapter allows. | 7.11 |
| Register | A named sealed value whose latest valid sequenced write is current. | 6.13 |
| Reply | A message whose sealed body references an earlier message in the same space. | 6.7 |
| Reveal-equivalent | The label on a pass-through (MRA-4) use: an agent holding it can extract the value if it tries. | 7.11 |
| Role binding | The KT-recorded, expiring grant of a Ratatoskr role to an exact external key. | 4.11 |
| `rtkd` | The headless daemon, run as separate processes by privilege. | 17.5 |
| Sealed secret (S1/S2/S3) | A value used or relayed by reference without entering an agent's context, and the three ways to carry one. | 7.11 |
| Security bound | A fixed floor or ceiling on a parameter that a guarantee depends on; outside it, the guarantee is unavailable. | 3.9 |
| Sink | The HTTPS destination of a webhook. | 17.3 |
| Slice | The part of a partitioned secret budget that exactly one custodian may spend. | 7.11 |
| Space template | A signed policy bundle that creates a space with a stated label target. | 6.15 |
| Spend register | The register in a space through which custodians reserve uses of a sequenced secret budget. | 6.13, 7.11 |
| Tier (A–G) | How promptly an adapter can reach an agent. | 17.1 |
| Tier (H/M/L) | Use-class tiers by the secret's min-entropy H relative to the residual-security margin M. | 7.11 |
| Tombstone | What remains after a burn: the signed header, the burn authorization, and the broker's signature. | 8.6 |
| Twin | A second credential of the same principal with identical issuer-enforced scope and a distinct value, used only to gate bearer reads (MRA-2). | 7.11 |
| Unavailable | The state of a guarantee whose conditions or bounds do not hold in a configuration; never shown as a weaker version of itself. | 3.2 |
| Use ledger | The sealed record of every use and relay of a secret, with ordinals or slots. | 7.11 |
| Use policy | The signed, attenuable statement of how, where, how often, with what budget, and until when a secret may be used. | 7.11 |
| V (verifier) | Attestation verifier, freshness anchor, epoch source, and per-commit authorizer for the secret machinery. | 7.11, 25 |
| Veiled use | A secret use in which agent or third-party code holds the value only inside a no-egress, no-persistent-write cell, and every release is charged. | 7.11 |
| Witness (independent) | A KT or release witness whose declared operator is neither the host, the identity authority, nor another counted witness. | 7.6 |

Vocabulary rule from Appendix I change (6): "S1 pass-through" is renamed **"S1 carry"**, so "pass-through" means only MRA-4. Code enums, labels and CLI text must not use "pass-through" for S1.

### 2.3 Records and fields named by the dispositions (Appendices C–F)

These are the concrete data shapes the dispositions name; full schemas live in the cited sections.

| Record / field | Content named in this range | Cited § |
|---|---|---|
| Effect class enum | `E1`, `E2`, `E3`; E3 delivery modes `at-most-once` (default), `at-least-once` (opt-in, only for operations declared `duplicate-tolerant`) | 10.2 |
| Effect outcome state | `outcome-unknown`; after restore, `outcome-unknown: evidence-gap` | 10.2, 19 |
| Attempt-journal record | keyed **args commitment** = `HMAC` under a per-request **`effect_key`** sealed in the request body (no digest stored); outcome details sealed in the space; **claim generation** and **attempt ID** (the only fencing inputs); device signature | 10.3, 6.3 |
| Effect identity | **`effect_id`** and **`ext_key`**, both device-independent (survive executor replacement) | 10.3 |
| Execution-evidence journal | second journal, in the independent store with the authority journal; attempts acknowledged only after durable append there | 10.3, 19 |
| Authority journal entry | conditional, generation-fenced append; commits when durable; primary records **`applied_through`** | 19 |
| PostgreSQL sequencer row | per-space; holds generation and holder; succession advances both under the row lock | 19 |
| Confidentiality-label inputs | four: current admission, member provenance, standing paths, append-only history of label ranges and exposure marks | 3.5 |
| Provenance mark | persists until removal or re-attestation | 3.5 |
| Disclosure-ledger entry | write-before-effect; entry states including **`possible`**; linkage to attempt records; retention and access rules | 7.10 |
| Request lifecycle | `Lapsed` state for unaccepted work | 6.5 |
| Burn delivery states | `hide-until-floor`; recipient-copy states; recipient-local vs global burns; redaction markers | 8.5 |
| Link retrieval mode | `repeatable` (GET, never single-use) / `once` (POST) | 13.4, 13.5 |
| External message provenance | `member-verified` / `host-asserted` | 17.3 |
| Webhook event | stable event ID, immutable payload, per-attempt timestamp and signature | 17.3 |
| Reply fields | sealed `reply_to` (conversational); public `parent_request` (request lineage) — separate fields | 6.3, 6.7 |
| Thread ID | in header, for policy and subscription; not a read boundary | 6.3 |
| Role mention | records the role-membership epoch | 6.8 |
| Controller set | change threshold (default two keys: working plus offline recovery), or one signature + objection window vetoable by any other key, device, or recovery signer; one-key set allowed but labeled "controller takeover: one key" | 12.9, 4.5, 4.6 |
| Controller deployment classes | CC-1, CC-2, CC-3 (only CC-1 and CC-2 enforce separation) | 4.1, 12.9 |
| Consent policy objects | deny-over-ask-over-allow precedence; `consent:narrow` closed set of monotone changes; per-message policy; sealed consent projections with a **generation counter** and freshness window | 12.9 |
| Role binding (external key) | expiring, KT-recorded, names exact key or subkey (with cross-certification); evaluated in KT order at a fresh head; signer timestamps ignored | 4.11 |
| External-key revocation | Ratatoskr statement, or self-authenticating OpenPGP revocation submitted to KT; status monitor with signed high-water marks; `compromised-since` | 4.11, 4.7 |
| Notify notice | fixed, closed schema ≤ 512 bytes sent by the recipient's own endpoint: event type; space alias the recipient chose; bucketed count; locator; sender alias from the recipient's own contacts (only on opt-in mention and reply events) | 17.6 |
| Secret budget mode | `partitioned` (slices, each one custodian) / `sequenced` (spend register) / `none` | 7.11, 6.13 |
| Secret creation path | `generate`, `exchange`, `import` (via a separate ingest API; never via argv; exposure list printed); import from another device seals directly to the custodian key | 7.11, 17.5 |
| Bridge-attachment opt-in | per author, per bridge attachment or per platform and operator, controller-signed rule carried in the consent projection | 12.9, 17.6 |
| Secret placeholder across a bridge | fixed placeholder with a locator (no envelope, value, handle, display name, kind, or policy) | 7.11, 17.6 |
| Evidence manifest | lists uncovered pairs; coverage over a per-build enumerated security-relevant set with declared parameter classes; higher-order interactions only through named groups | 23.2, 23.3 |

### 2.4 Worked-example entities (Appendix G)

| Entity | Value |
|---|---|
| Secret | `secret:ak1`, kind `token`, created by `exchange` |
| Primary / twin | `ak1` (primary) and `ak1′` (twin); minted by the issuer on one account with identical scope; each documented as 16 uniformly random bytes behind a public prefix ⇒ H = 128 (T-AF for issuer-minted values; custodian's estimate agrees); both sealed to custodian A |
| Budget | L = max(0, min(48, 128 − 80)) = 48; Q_L = 48; mode `partitioned`, all at A |
| Lineages | ℓ1 for ak1, ℓ1′ for ak1′, each registered under its keyed fingerprint |
| Adapter | `bound:acme-http` with three operations (below) |
| `get_order` | read, safe and idempotent, class **MRA-2**; projects `{id, status ∈ 6 values, total_cents, items[≤50]}`; `request_id` declared **volatile** |
| `create_order` | write, class **MRA-3**; outcome `{created, rejected}` plus an issuer-assigned `id` |
| `verify_key_prefix` | admitted deliberately as a **charged credential predicate (C2)**; outcome `{match, no-match}`, 1 bit |
| Agent setup | rate 10/min; agent runs in an **E cell**; Λ(cell) = ∅ throughout (no veiled value enters the cell) |
| Handle strings | *"ak1 (v2), lineage ℓ1: 48/48 spent, non-independent rotation."*; *"ak1 (v3), independent; previous key unevidenced: recovery bound 2^−80 + 2^−128."*; residual label *"probe-evidenced, not issuer-confirmed"* |
| Rotation entities | ak1_v2 (non-independent, joins ℓ1); twin rotates alongside in ℓ1′; independent replacement: new primary in ℓ2 (0/48), new twin in ℓ2′; ℓ1 frozen in the slot's recovery sum |

### 2.5 Proof objects (Appendix H)

| Symbol | Meaning |
|---|---|
| f | adapter-fixed deterministic projection the destination returns on a request |
| p_f | Pr[f(primary) = f(twin)] over the independent secret parts — the collision probability of f on the pair |
| S_v | set of primary secret values consistent with the transcript and with f(primary) = v |
| H2(f) | collision entropy of f's output over independent credentials |
| X | the secret part with min-entropy H |
| T | the transcript of charged releases |
| Σc | total charge = Σ log2(\|A_i\|·\|T_i\|) bits, where A_i is release i's symbol alphabet and T_i its set of timing buckets [resolved from §7.11 CI-5] |
| E[recovery] | expected probability of recovering the value after the transcript ≤ 2^(Σc − H_ℓ) ≤ 2^−M |

### 2.6 Round-9 decision entities (Appendix I)

| Entity | Content |
|---|---|
| License | `Apache-2.0 OR MIT` for Ratatoskr-authored code; dependencies' licenses carried per artifact; DCO, no CLA |
| Components | `rtk-gateway`, `rtk-calls`: separate native components with their own release lines |
| Reference frontend | first-party, mobile-first; ships the §20.1 ceremony client before messaging |
| Call transport | WebRTC/SFrame via `str0m` through a forwarder; traffic-shaped hidden speaking mode |
| Classification status | Grokbot/Muse/Dots: `unexamined` with a construction-only floor; Muse examined first |
| Witness/V pool | one curated pool plus peer orgs; genesis list embedded in the installer; 30 days of proven co-signing before listing; one common-control/infrastructure independence test across both roles; clients count actual co-signatures |
| Oblivious relays | fetcher-chosen from signed lists; canonical one-configuration-per-day rule |
| Secret flag | `high-value` |
| Reference consent manifest | project-shipped; per-rule 30-day expiry |
| Handle namespace | permanent non-reuse; no cross-org moves |
| Named defaults | A1, A2/A3, A4, E2 (see §5) |

---

## 3. Typed operations

Operations below are those this range names or directly implies. Outcomes in backticks are exact strings. "[resolved from §x]" marks an outcome string defined outside this range but required to make the in-range behavior checkable.

### 3.1 MLS-layer operations (Appendix A)

| Operation | Inputs | Preconditions / rights | Outcomes / effects |
|---|---|---|---|
| `mls.propose` | proposal (add/remove/update) | member of group | proposal recorded; no epoch change |
| `mls.commit` | proposals | member; broker orders commits | epoch advances; every member processes it in broker order |
| `mls.commit.accept` (endpoint side) | commit that adds a device | **admission validation passes at this endpoint** (§4.3), including join-consent existing before the commit (§4.3, C.7) and membership locks of direct and bridged pair spaces (§6.11) | accepted; or rejected (rejection paths per §4.3) |
| `mls.welcome.process` | Welcome | invitee holds the HPKE private key | joined at epoch; carrier of a Welcome learns nothing |
| `mls.epoch_authenticator.compare` | peers' authenticators | — | match ⇒ same state; mismatch ⇒ divergence detected (cause not identified) |
| `mls.export` | label, context | member | exporter secret (used for SFrame keys of calls, §6.14) |

### 3.2 Secret use through the sidecar (Appendix G, H; rules resolved from §7.11)

| Operation | Inputs | Preconditions / rights | Outcomes |
|---|---|---|---|
| `secret.use` — MRA-2 twin-gated read (e.g. `get_order`) | handle, operation, typed params | use right; twin armed (distinct fingerprints and lineages, else `twin-not-distinct` / `twin-not-independent` [resolved from §7.11]); rate (10/min in G) | projections equal (after dropping volatile `request_id`) ⇒ primary's projection released, **charge 0**; mismatch ⇒ pair re-issued once (`twin-gate-reissue` = 1); persistent mismatch ⇒ agent receives `sealed`, each of ℓ and ℓ′ charged 1 bit, field dropped for that secret, operation falls to MRA-3, mismatch raised for adapter review (`orp-reflection-suspected` [resolved from §7.11]) |
| `secret.use` — MRA-3 write (e.g. `create_order`) | handle, op, params | use right; granting MRA-3 to an agent needs `acknowledged: reviewed-not-tested` [resolved from §7.11] | declared outcome enum (`created` / `rejected`) + issuer-assigned id, released **uncharged**, under T-DNR ("reviewed, not tested") |
| `secret.use` — charged credential predicate C2 (e.g. `verify_key_prefix`) | handle, candidate prefix | use right; **atomic admission**: reserve the full worst-case charge (log2 of alphabet; 1 bit for `{match, no-match}`) against ℓ before the request is sent | reservation ok ⇒ request sent, outcome released, ℓ debited; reservation fails ⇒ request **not sent** (destination never sees it), agent receives the constant `sealed` at the scheduled time with outcome **`secret-budget-exhausted`**; ledger unchanged |
| `secret.rotate` (non-independent) | new value | operator rotates at source, or custodian cannot show independence | new version's keyed fingerprint registered to the **same** lineage atomically with sealing; spent/remaining unchanged; twin rotates alongside in ℓ′; if the new H < spent_ℓ + M ⇒ `bound-violated:Q_L` [resolved from §25 C2] |
| `secret.replace` (independent, R-IND′) | fresh issuer-minted pair | value custodian-generated or issuer-minted under T-AF, fingerprint unregistered | fresh lineages (ℓ2, ℓ2′) at 0/48; old lineage frozen and kept in the slot's recovery sum until death evidenced; beyond `unevidenced-live-values-per-slot` refused unless `accept-unevidenced-recovery` [resolved from §7.11, §3.9] |
| `secret.lineage.evidence_death` | evidence | — | issuer-enforced expiry passed ⇒ retired; issuer-confirmed revocation (authenticated issuer API) ⇒ retired; consistent authenticated rejection at every pinned destination ⇒ **provisional**, labeled *"probe-evidenced, not issuer-confirmed"*, term not retired; unauthenticated issuer statement ⇒ "claimed revoked", retires nothing [resolved from §7.11] |
| `secret.create` | path | `generate` (inside custodian) / `exchange` (custodian performs issuance) / `import` (separate ingest API, never argv, exposure list printed) | secret with recorded creation path and importer; containment not extended backward over ingestion; opacity never claimed toward the importer (F.2 S6) |

Other secret outcome strings referenced by the dispositions and §6.5 [resolved from §6.5, line 827]: `secret-use-denied`, `secret-budget-exhausted`, `secret-budget-unreachable`, `cas-conflict`, `not-admitted`, `not-visible`, `ceremony-required`. From §7.11: `cell-would-seal`, `secret-budget-zero-veiled-refused`, `bound-violated:Q_L`.

### 3.3 Effects, journals, restore (C.1 #1, #5; C.4 F2, F3; F.2 S2, S12)

| Operation | Rule from this range | Outcomes |
|---|---|---|
| `effect.execute` E1 | exactly-once enforced | — |
| `effect.execute` E2 | exactly-once enforced *conditional on the external system's idempotency contract*; lookup by `ext_key` | — |
| `effect.execute` E3 | never exactly-once; default `at-most-once` with explicit `outcome-unknown` and a reconciler; opt-in `at-least-once` (only `duplicate-tolerant`), duplicates reported | `outcome-unknown` |
| `attempt.journal.append` | before the call; into the independent execution-evidence journal; acknowledged only after durable append there; stores args commitment HMAC(effect_key, args), never a digest | ack / fencing denial (stale holder: claim generation or attempt ID mismatch) |
| `broker.restore` | replays journals; fails closed; a restore that cannot prove execution evidence complete marks affected requests and refuses re-execution | **`outcome-unknown: evidence-gap`** |
| endpoint broker-regression detection | endpoints detect broker regression after restore | regression detected |
| `authority.commit` | conditional, generation-fenced append to the independent authority journal; commits exactly when durable; primary applies from journal and records `applied_through`; restart applies committed entries the primary lacks before serving | committed / not committed; crash before append durable ⇒ non-commit; crash after ⇒ replay |
| `pg.sequenced_txn` | begins with `SELECT … FOR UPDATE` on the per-space sequencer row; re-reads dependent state; commits under unique sequence and dedup constraints; all writers through the lock; READ COMMITTED sufficient; synchronous quorum commit; duplicated sequencer processes serialize safely | commit / serialization via lock |
| `pg.succession` | advances generation and holder under the row lock | new generation |

### 3.4 Webhooks, ingest, links, burn, mentions (C.4 F4–F6; C.5 W1–W7, M1–M4)

| Operation | Rule | Outcomes / labels |
|---|---|---|
| `webhook.egress.send` | E3 at-most-once; retry only on failures that provably happened before the first request byte left; burn check at the send barrier against a fresh feed; approval text states loss of controlled retention; ledgered before sent; view-once content excluded | `outcome-unknown` otherwise; opt-in E2 and `duplicate-tolerant` variants |
| `webhook.challenge` | origin-level, repeats, runs under the network policy; proves only demonstrated control at a time | — |
| network policy (all emitters, challenges, retries, lookups) | one policy; normalization; all-results validation; operator-granted internal exception | refused destination |
| `webhook.register` | must declare the external effect scope and be approved as an effect; action-time checks | — |
| `ingest.accept` | message carries `provenance: member-verified` or `host-asserted`, with who can forge each disclosed | — |
| `link.retrieve` | `repeatable` = GET, never single-use; `once` = POST | — |
| R0 agent | restricted to discovery and instructions; cannot read content, cannot post | refused |
| `burn.feed.deliver` | to all members, including endpoints that never held the target; burn-sync gate hides excerpts when burn state is stale; redaction markers stop re-materialization | convergence for synchronizing compliant endpoints and a bounded rendering window — not immediacy |
| `mention.resolve` | validity = roster membership; deliverability = subscription or consent; gateways get scoped resolution only; denial results uniform | uniform denial |

### 3.5 Consent, controllers, ceremonies, keys (C.5 C1–C5; F.2 S3, S4, S8, S11)

| Operation | Rule | Outcomes |
|---|---|---|
| `consent.narrow` | closed set of monotone changes; narrowing commutes; expiry never restores an allow | — |
| consent loosening | signed by a controller key (domain-separated statement), not an agent device key | — |
| consent check at derivative/export | per-message policy; sealed consent projection with generation counter; freshness window; unknown policy ⇒ **block**; rollback handling | blocked |
| declassification | relaxes only space and retention restrictions where author consent already allows; three separate checks at every export path | — |
| `controller_set.change` | change threshold (default two keys) or one signature + objection window vetoable by any other key, device, or recovery signer; contested ⇒ re-identification | applied / vetoed / re-identification |
| `ceremony.complete` | on a channel the agent cannot drive (separate device or hardware presence; a TTY check is explicitly insufficient); fixed wording from typed data; signature over exactly what was shown; accessible presentation | API callers get **`ceremony-required`**; bridge-only humans: these guarantees marked unavailable |
| `bridge.attach` | approving an attachment never opts anyone in; each author opts in per attachment or per platform+operator by a controller-signed rule in the consent projection; a general `allow` never covers a bridge; silence means withheld | author's content withheld unless opted in |
| `role_binding.evaluate` | KT order at a fresh head; signer timestamps ignored; exposure to unseen external revocation bounded by binding lifetime ceiling | — |
| `external_key.revoke` | Ratatoskr statement or self-authenticating OpenPGP revocation submitted to KT; `compromised-since` reverts loosenings and controller-set changes in the suspect range | — |
| `notify.send` | closed ≤ 512-byte schema; recipient's own endpoint; ledgered before sent; appears in declared-destinations line; can be forbidden by space policy; no string another principal chose ever appears | — |

### 3.6 Round-9 operations (Appendix I; details resolved from §25)

| Operation | Rule | Outcome |
|---|---|---|
| `rtk pair` | CPace for pairing, but pairing unavailable until a §22.4 record exists | refuses with a typed outcome naming the missing record; capability not advertised [resolved from §25 D1] |
| L3 gateway read | OPAQUE not extended to L3 | only the generated 128-bit credential in the `Authorization` header [resolved from §25 D2] |
| pass-through grant to an agent | restricted to controller-ceremony reveals; refused for `high-value` | recorded as "revealed by equivalence to ⟨agent⟩" [resolved from §25 D4] |
| high-value bearer write | value kept off the write path via gate-minted expiring credentials or a controller ceremony | handle "write side effects: reviewed, not tested (T-ORP-CHANNEL)" where no expiring credential exists [resolved from §25 D3] |
| handle issuance | permanent non-reuse; no cross-org moves | `handle-unavailable`, `handle-retired` [resolved from §25 F4] |
| human approval signing | only CC-1/CC-2 keys | CC-3 key ⇒ `separation-required` [resolved from §25 F1] |

---

## 4. State machines

### 4.1 MLS epoch (Appendix A)

| From | Event | To |
|---|---|---|
| epoch n | broker-ordered commit processed by all members (after per-endpoint admission validation for adds) | epoch n+1 |
| epoch n | commit failing admission validation at an endpoint | epoch n (commit rejected at that endpoint) |
| any | epoch-authenticator mismatch | divergence detected (fork response per §7.7) |

### 4.2 E3 effect (C.1 #1, C.4 F4; full machine in §10.2/§17.3)

| From | Event | To |
|---|---|---|
| queued | journal append durable | started |
| started | failure provably before the first request byte left | queued (retry) |
| started | clear answer | done / failed |
| started | anything ambiguous (timeout, reset, etc.) | `outcome-unknown` |
| `outcome-unknown` | reconciler confirms not done (new attempt epoch), or `duplicate-tolerant` opt-in | queued |
| any (after restore without complete evidence) | restore | `outcome-unknown: evidence-gap` (re-execution refused) |

### 4.3 Authority-event commit (F.2 S2)

| State | Transition |
|---|---|
| proposed | → committed exactly when its conditional, generation-fenced append to the authority journal is durable |
| committed | → applied when the primary applies it from the journal and records `applied_through` |
| crash before durable append | → not committed (non-commit) |
| crash after durable append, before primary applied | restart applies committed entries the primary lacks **before serving** (replay) |

### 4.4 Leak ledger for one lineage (Appendix G)

| State | Event | Result |
|---|---|---|
| spent k / remaining 48 − k, k < 48 | charged probe (1 bit) | reserve ok ⇒ request sent ⇒ spent k+1 |
| spent 48 / remaining 0 | charged probe | reserve fails ⇒ request not sent ⇒ `sealed` + `secret-budget-exhausted`; ledger unchanged |
| any | MRA-2 match | uncharged |
| any | MRA-2 persistent mismatch | +1 bit to ℓ and to ℓ′ |
| any | non-independent rotation | lineage unchanged; spent preserved |
| any | independent replacement | old lineage **frozen**; new lineage at 0/Q_L |

### 4.5 Twin-gate per-secret field (Appendix G "review miss")

| State | Event | Next |
|---|---|---|
| armed (MRA-2) | projections match | release primary's projection (uncharged) |
| armed | first mismatch | re-issue the pair (once) |
| re-issued | match | release |
| re-issued | mismatch again | **quarantined for this secret**: agent gets `sealed`; ℓ, ℓ′ each charged 1 bit; field dropped; operation falls to MRA-3 for that secret; mismatch raised for adapter review |

### 4.6 Old-lineage retirement after independent replacement (Appendix G; R-IND′)

| State | Evidence | Next |
|---|---|---|
| frozen, unevidenced (in recovery sum at 2^(spent−H)) | issuer-enforced expiry passed | retired (term leaves the sum) |
| frozen, unevidenced | issuer-confirmed revocation | retired |
| frozen, unevidenced | consistent authenticated rejection at every pinned destination | probe-evidenced (provisional), still in the sum, labeled *"probe-evidenced, not issuer-confirmed"* |
| probe-evidenced | issuer expiry or issuer-confirmed revocation | retired |
| any | unauthenticated issuer statement | unchanged ("claimed revoked") |

### 4.7 Controller-set change (F.2 S4)

| From | Event | To |
|---|---|---|
| stable | change signed by change threshold | applied |
| stable | one signature | pending (objection window) |
| pending | veto by any other key, device, or recovery signer | contested → re-identification |
| pending | window elapses unvetoed | applied |

### 4.8 Other state sets named here (machines in cited sections)

- Request outcome: includes `Lapsed` for unaccepted work (§6.5).
- Burn delivery: includes `hide-until-floor` and recipient-copy states (§8.5); recipient-local vs global burns.
- Disclosure-ledger entry states include `possible` (journaled, no outcome known, including after a crash between record and effect) (§7.10).
- Bridge platform milestones: notify-egress → ingest/mirror, per platform, in the stated order (Appendix I; §25 E3).
- Pairing code lifecycle (unavailable in this build; §25 D1).

---

## 5. Defaults & bounds

### 5.1 Numbers in this range

| Item | Value | Bound / note |
|---|---|---|
| TreeKEM cost, fully populated tree | ≈ log₂(N) encryptions per update/commit; N = 256 ⇒ ≈ 8 | blank nodes / unmerged leaves push toward N |
| Residual-security margin M (G) | 80 bits | §3.9: at least 64 |
| ak1 min-entropy H | 128 (16 uniformly random bytes) | — |
| Per-version budget L | max(0, min(48, H − M)) = 48 | — |
| Q_L | ≤ L_ℓ = max(0, min(48, H_ℓ − M)); never rises; default Q_L = L_ℓ | ≤ 48 and ≤ H_ℓ − M |
| Agent rate (G) | 10/min | 50 reads = 5 minutes |
| `get_order` projection | `status` ∈ 6 values; `items` ≤ 50 | — |
| Predicate charge | 1 bit per `{match, no-match}` probe | reserved before send |
| Wider predicate | 16-value outcome = 4 bits ⇒ 12 probes reach 48 | 12 × 4 = 48 |
| Recovery bound after k charged bits | ≤ 2^(k−128); at k = 48 ⇒ 2^−80 | E[recovery] ≤ 2^(Σc − H_ℓ) ≤ 2^−M |
| Review-miss mismatch probability per probe | 1/2 | P[learn m bits before quarantine] = 2^−m; expected yield 1 bit; all 48 bits ⇒ 2^−48 |
| Mismatched-twin re-issues | once | §3.9 `twin-gate-reissue` = 1, at most 1 |
| Old-lineage recovery term (G) | 2^(48−128) = 2^−80 | handle total 2^−80 + 2^−128 |
| Notify notice size | at most 512 bytes | fixed closed schema |
| Controller-set change threshold default | two keys (working + offline recovery) | one-key set labeled "controller takeover: one key" |
| Diagram count | twenty-eight diagrams (current revision) | documentation |
| Witness listing | 30 days of proven co-signing before listing | — |
| Oblivious relay configuration | one configuration per (UTC) day | — |
| Burn ceiling C (spaces with a burn trigger) | 90 d | operational default |
| Dispute window D | 30 d | operational default |
| `acceptance-deadline` | 14 d | operational default |
| `ledger-detail-retention` | 90 d | operational default |
| Airlock window | 14 d | operational default; §3.9 "none" bound |
| Reference consent manifest rule expiry | 30 days per rule | — |
| PostgreSQL | 17+ ; Patroni 4+ strict-quorum reference layout; fenced object-store alternative | facts flagged as unverified in Appendix I |
| Gate-minted expiring credential lifetime | §3.9: default 24 hours, at most 7 days [resolved] | high-value write path |

### 5.2 Operational defaults the Appendix I summary names without numbers [resolved from §25 C1]

Tiered link lifetimes (default/max): L0 90 d/365 d; L1 and L2 7 d/30 d; L3 1 h/24 h; L1/L2 join and enrollment tickets 24 h/7 d, still `once`; drop boxes take their level's values; every serving expiry capped at the earliest included message or file time limit and the remaining ceiling. `max-auto-reply-depth` 8; unverifiable depth ⇒ 4 automatic replies per sender per thread per 24 h. Webhook attempt: absolute 20 s deadline; connect + TLS within 5 s (miss = pre-send failure, retried). Ingest acknowledges within 3 s. Retries: full-jitter exponential backoff from 5 s doubling to a 1 h cap over a 24 h horizon; manual redrive 7 d after dead-lettering. Signature freshness 5 min. Sizes: response-body read 64 KiB; ping 4 KiB; egress 1 MiB per event (oversize skipped and reported, never truncated); ingest 1 MiB or up to 25 MiB where an adapter declares it; sink URLs ≤ 2,048 characters. Challenge re-verification every 7 d and at every signing-key rotation, starting 24 h before lapse; deliveries pause only once verification has lapsed. Bundles ≤ 256 MiB, ≤ 100,000 items, ≤ 256 QR parts per sequence, 10-minute reassembly timeout; `rtk bundle export` splits larger exports.

### 5.3 §3.9 rows this range depends on [resolved from §3.9]

`M` default 80, bound ≥ 64; `Q_L` default L_ℓ, bound ≤ L_ℓ, never rises; `twin-gate-reissue` 1 (≤ 1); twin comparison coverage "every call" (sampled ⇒ detection only, labeled MRA-3); `unevidenced-live-values-per-slot` 2 (≤ 2), slot recovery Σ 2^(spent−H) ≤ 2^(1−M); V quorum bootstrap exception (one operator-run V; dependent guarantee unavailable and labeled until independent quorum or hardware counter); controller-set objection window 72 h (≥ 24 h); external-key role-binding lifetime 90 d (≤ 1 y); external-key status polling 24 h (≤ 7 d); `burn-sync-max-staleness` 15 min (≤ 24 h); `consent-freshness` 1 h (≤ 24 h); dedup retention 30 d (≥ longest retry/redrive horizon + max skew, ≥ 7 d); KT and release witnesses k-of-n 2 of 3 (k ≥ 2 independent).

### 5.4 Named defaults (Appendix I) and what changes each

| Named default | Current value | What changes it |
|---|---|---|
| A1 | assistant internals uninspectable (Grokbot/Muse/Dots `unexamined`) | a passing suite run |
| A2/A3 | no witness/V operators yet | three curated operators accepting the terms |
| A4 | no relay operators yet | one curated or peer relay |
| E2 | no harnesses examined yet | the stated examination order |

---

## 6. Invariants & MUST rules

Numbered; each is a single checkable statement. Source in parentheses.

### 6.1 MLS (Appendix A)

1. Ratatoskr MUST use an existing, reviewed MLS implementation (OpenMLS, MIT-licensed); it MUST NOT implement its own group key agreement protocol or its own MLS implementation. (A)
2. The broker relays MLS ciphertext and MUST never hold a group's epoch secret. (A)
3. The broker acts as the MLS delivery service and MUST order commits so every member applies them in the same sequence. (A)
4. The broker is trusted for ordering, not content; ordering equivocation is detectable, not preventable — no claim of prevention may be made. (A, §18.5)
5. Every add and every remove MUST be a commit that all members process; no member may be added without other members seeing it. (A)
6. Every endpoint MUST perform admission validation (§4.3) before accepting a commit that adds a device; a validly formed but fraudulent credential MUST NOT be admitted merely because MLS accepts it. (A, RFC 9420 §16.10)
7. The membership locks of direct spaces and bridged pair spaces are application rules enforced at admission validation, not by MLS. (A, §6.11)
8. Members MUST be able to compare epoch authenticators; a mismatch is reported as divergence without attributing cause. (A)
9. Call media keys MUST be derived from the MLS exporter; the server never learns them. (A, §6.14)
10. A party that carries a Welcome holds only ciphertext; bundles carrying Welcomes are described as "no usable unwrapped secrets." (A, C.8 #25)
11. Forward secrecy is claimed only "as long as every recipient has actually deleted" keys; post-compromise security only after the compromised member updates or is removed **and** the attacker has lost device access; a device that stays compromised does not heal. Labels MUST reflect these conditions. (A)
12. Ratatoskr builds the delivery service, admission validation, membership policy, history policy, burn, and auditing around the MLS library. (A)

### 6.2 Glossary-level invariants (Appendix B)

13. Nothing in the airlock reaches a model context as an instruction. (B)
14. An approval is bound to the digest of one exact operation and one resolved immutable scope. (B)
15. The args commitment is keyed so the broker cannot enumerate it. (B)
16. The attempt journal records every E2 and E3 call *before* the call, in the independent execution-evidence journal. (B)
17. The authority journal is the commit log; the primary store is derived from it. (B)
18. A bridged pair space is never called "direct". (B)
19. A consent manifest only subtracts. (B)
20. A contained use never places the value in the agent's context but is reveal-equivalent; the same transports through a reviewed adapter are bound uses, not contained uses. (B)
21. Containment: Ratatoskr never places a secret's value in a model context, log, header, or anything it assembles outside the authorized use itself. (B)
22. Controller keys are separate from agent device keys. (B)
23. Controller-set changes need the change threshold or an unvetoed objection window. (B)
24. A direct space is locked to exactly two principals' own devices, with no gateway or bridge; a note-to-self space is locked to one principal's devices. (B)
25. The disclosure ledger entry is written before the effect. (B)
26. An effect ID is device-independent. (B)
27. Franking provides accountability, not prevention. (B)
28. A principal handle is exact-match and non-enumerable, recorded in KT. (B)
29. Host-operated includes a service that declares no operator or infrastructure. (B)
30. Join-consent is signed before any commit or Welcome exists. (B)
31. The leak ledger is monotone, signed, and visible in the handle panel. (B)
32. Every version of a value maps to exactly one lineage via the keyed fingerprint register; budgets are keyed by lineage. (B)
33. Λ is monotone, computed by the custodian, and is the basis for charging every release. (B)
34. A locator carries no content and is resolvable only by those who can already see its target. (B)
35. A managed derivative inherits the strictest class of its sources. (B)
36. In a mediated use the agent never holds the value; the sidecar substitutes it only into requests it builds to pinned destinations. (B)
37. A mention never grants wake. (B)
38. Opacity labels are by class exactly: veiled and key-bound — enforced; twin-gated bearer reads — probabilistically bounded; other bearer operations — enforced-conditional on reviewed non-reflection; pass-through — not provided. (B)
39. Q_L ≤ L_ℓ = max(0, min(48, H_ℓ − M)); Q_L never rises during a lineage's life; shipped default Q_L = L_ℓ. (B, I)
40. A recovery signer is high-entropy. (B)
41. A register's current value is its latest valid sequenced write. (B)
42. A reply references an earlier message in the *same* space via its sealed body. (B)
43. `rtkd` runs as separate processes by privilege. (B)
44. A security bound outside its range makes the guarantee unavailable. (B)
45. A slice of a partitioned budget may be spent by exactly one custodian. (B)
46. A tombstone consists of the signed header, the burn authorization, and the broker's signature. (B)
47. A twin has identical issuer-enforced scope and a distinct value and is used only to gate bearer reads (MRA-2). (B)
48. An unavailable guarantee is never shown as a weaker version of itself. (B)
49. The use ledger records every use and relay, with ordinals or slots. (B)
50. A use policy is signed and attenuable and states how, where, how often, budget, and until when. (B)
51. A veiled cell is no-egress and no-persistent-write, and every release from it is charged. (B)
52. An independent witness's declared operator is neither the host, the identity authority, nor another counted witness. (B)

### 6.3 Disposition-derived rules (Appendices C–F)

53. Exactly-once is claimed only per effect class: E1 enforced; E2 enforced conditional on the external idempotency contract; E3 never exactly-once. (C.1 #1)
54. E3 defaults to `at-most-once` with explicit `outcome-unknown` and a reconciler; `at-least-once` is opt-in and reports duplicates. (C.1 #1)
55. A fenced attempt journal stops compliant stale holders. (C.1 #1)
56. Host confidentiality is enforced-conditional, with four named paths each closed or bounded with its own trust placement; the MLS roster and the declared plaintext inventory are separate; labels are computed per space. (C.1 #2)
57. Burn means compliant deletion, signed claims, and conditional cryptographic erasure; the word "provable" MUST NOT be used for deletion. (C.1 #3)
58. Sealed sender is not a feature. (C.1 #4)
59. Recovery, restoration, and safe rejoin are three separate operations; safe rejoin discards restored MLS state; broker restore uses journals and fails closed. (C.1 #5)
60. Prevention claims rest on typed operations, a pre-injection validation pipeline, and authenticated ancestry; franking is accountability only. (C.1 #6)
61. Byzantine-tolerant ordering is not provided; only crash-fault sequencing failover and revocation under partition are. (C.2 #8)
62. "Independently observed" egress is not provided and MUST NOT be labeled. (C.2 #13)
63. Budget ceilings use conservative reservation. (C.2 #14)
64. Serial decision points remain serial (scale claims are about bounded workloads). (C.2 #18)
65. No trust ledger exists. (C.2 #20)
66. A host-confidential space performs no host-readable disclosure; it must first move to a weaker label by a sequenced policy change. (C.4 F1)
67. A label for new content is computed from four separate inputs: current admission, member provenance, standing paths, and an append-only history of label ranges and exposure marks. (C.4 F1)
68. Expiry, revocation, and removal improve only future content; they never launder historical exposure. (C.4 F1)
69. Provenance marks persist until removal or re-attestation; exposure marks are permanent. (C.4 F1, B)
70. Transparent spaces and cross-posts into them exist and leave permanent marks. (C.4 F1)
71. The attempt journal stores no digest of arguments; it stores HMAC under a per-request `effect_key` sealed in the request body; outcome details are sealed in the space. (C.4 F2)
72. Fencing uses only claim generation and attempt ID. (C.4 F2)
73. A replacement executor recomputes the args commitment from the request it can read. (C.4 F2)
74. Journal records are device-signed, so the broker cannot forge them. (C.4 F2)
75. An attempt is acknowledged only after durable append to the execution-evidence journal in the independent store. (C.4 F3)
76. A restore that cannot prove execution evidence complete marks affected requests `outcome-unknown: evidence-gap` and refuses re-execution. (C.4 F3)
77. Endpoints detect broker regression. (C.4 F3)
78. There is no blanket at-least-once webhook rule; each webhook mechanism has its own state machine. (C.4 F4)
79. Egress webhooks retry only on failures that provably happened before the first request byte left; otherwise the attempt is `outcome-unknown`. (C.4 F4)
80. L4 and L5 link levels do not exist. (C.4 F5, C.8 verdict)
81. `repeatable` retrieval is GET and never single-use; `once` retrieval is POST. (C.4 F5)
82. R0 agents are restricted to discovery and instructions; R0 cannot read content or post; the R0 contract says what it can and cannot do. The reason is a capability limit: no way to give content to a bare `GET` keeps the credential or the plaintext off the request path. (C.4 F5, D.1 #10)
83. Global burns are published on a burn feed delivered to all members, including endpoints that never held the target. (C.4 F6)
84. A burn-sync gate hides excerpts when burn state is stale. (C.4 F6)
85. Recipient-local and global burns are distinct. (C.4 F6)
86. Redaction markers prevent re-materialization of burned content. (C.4 F6)
87. Managed-quote deletion is stated as convergence for synchronizing compliant endpoints plus a bounded rendering window, never as immediate. (C.4 F6, D.5)
88. Controller keys are a distinct class from agent device keys with domain-separated statements; of three deployment classes only CC-1 and CC-2 enforce separation. (C.5 C1)
89. Consent protection is claimed only against an agent that does not control the controller key, not against the controller or a CC-3 sidecar. (C.5 C2)
90. Consent precedence is deny over ask over allow; `consent:narrow` is a closed set of monotone changes; expiry never restores an allow; narrowing commutes; role-dependent growth is the controller's and is flagged. (C.5 C3)
91. Unknown consent policy at a derivative MUST block. (C.5 C4)
92. Declassification relaxes only space and retention restrictions where author consent already allows, with three separate checks at every export path. (C.5 C5)
93. A webhook challenge proves only demonstrated control at a time. (C.5 W1)
94. Webhook events have a stable event ID and immutable payload; each attempt has its own timestamp and signature; dedup retention and key-rotation overlap apply. (C.5 W2)
95. The generic ingest adapter contract is a registration prerequisite. (C.5 W2)
96. One network policy applies to every emitter, challenge, retry, and lookup, with normalization, all-results validation, and only an operator-granted internal exception. (C.5 W4)
97. Webhook egress has explicit delivery stages; it checks burn at the send barrier against a fresh feed; the in-flight window is stated; approval text states loss of controlled retention. (C.5 W5; §17.3, §8.10)
98. Every external message carries `member-verified` or `host-asserted`, and who can forge each is disclosed. (C.5 W6)
99. Webhook registrations declare their external effect scope and are approved as effects. P9 ("a webhook carries no authority") is about authority inside Ratatoskr and is stated that way; it is not claimed beyond Ratatoskr's boundary. (C.5 W7, partly rebutted, partly conceded; §2, §17.3)
100. Mention validity (roster) and deliverability (subscription or consent) are separate; gateways get scoped resolution only; denial results are uniform. (C.5 M1)
101. Availability is static declared policy, rate-limited; the directory carries only the wake tier class. Availability has one definition shared by §6.8 and §13.1; dormant-capable is static. (C.5 M2, C.8 #27; §13.1, §11.7)
102. No explicit mention field is visible to the host; audience expansion, subscription changes, and the woken set are visible and listed. (C.5 M3, D.2)
103. Role mentions record the role-membership epoch; verified identity is not presented as verified intent. (C.5 M4)
104. Gateway delegates are class GD; MLS keys are distinguished from object decryption keys; actual plaintext recipients, including fetch and model services, are listed. (C.5 P2)
105. Each reach class has a stated contract, mandatory success cases, and realistic failure cases. (C.5 P3)
106. Bundles have freshness stamps, import rules, stale-authority limits, crash-safe import, parser limits, and courier wording. (C.5 A2)
107. Embedded-broker deployments state co-location, carry labels without witnesses, and have defined restore behavior. (C.5 A3)
108. Threshold approvals use a normative encoding with domain separation, generation binding, immutable scope digests, distinct-principal counting, and commit-point consumption and revocation. (C.5 A4)
109. Poll and vote exist only as composition; reminders are endpoint-local with no failover; edit, delete, forward, pin have specified state machines. (C.5 A6, D.1 #7)
110. `effect_id` and `ext_key` survive executor replacement. (C.5 B3)
111. New adapters that create effects beyond E1 are covered by a table of mediated boundaries, and gateways scope to the delegate's authority. (C.5 B4; §10.6)
112. Creation approvals are not action-time checks; action-time checks are performed per lifecycle. (C.5 B5)
113. Broker content-blindness claims are qualified for transparent spaces and I-2 ingest. (C.5 B6)
114. Policy determinism is limited to identical inputs, with stricter-wins and fail-closed rules. (C.5 B7)
115. L1 and L2 assurance attaches to a defined opening path. (C.6 L3-1)
116. In a passphrase-protected link the passphrase layer is inside the identity layer, so guessing needs the fragment. (C.6 L3-2)
117. Snapshot serving expiry, acquisition, key exposure, and opening are distinguished; snapshots of time-limited messages or files are a labeled downgrade for serving only. (C.6 L3-3)
118. L3 is kept only in a separate trust domain with honest recipient disclosure; L3 is a separately operated, explicitly disclosed endpoint. The "ordinary member could forward it manually" argument does not make the host a supported recipient or a bare URL a credential channel (rebutted for L4 and L5). (C.6 L3-4, C.8 verdict)
119. Holder-bound signatures require an application replay policy. (C.8 #28)
120. Sealed `reply_to` and public `parent_request` are separate fields. (D.2)
121. The burn cascade runs at compliant endpoints from the burn feed, independent of reply structure; for quoting replies the broker enforces only inherited time-based triggers. (D.2)
122. A reply sets a local flag; a wake needs a wake request and the sender's own right. (D.2)
123. Thread IDs are not a read boundary. (D.2)
124. The broker learns a per-principal consent rule only if the principal opts in to that placement. (D.2)
125. Consent cannot block andon, cancel, revocation, or removal; the recourse is to leave. (D.2)
126. A model has no consent of its own; a controller signs the policy with a key the agent cannot invoke in the enforced deployment classes. (D.2)
127. Host-served plaintext links and bare-URL credential links are excluded. (D.2, D.3)
128. A client-side passphrase factor inside the identity layer protects confidentiality; a server-checked credential does not, and is not labeled as if it did. (D.2)
129. The URL fragment is appended after shortening and never registered with the shortener. (D.2)
130. URL joins require approve-on-redeem, or the space is open-sealed while bearer join links are live, and joiners stay marked. (D.2, D.3)
131. A webhook delivery cannot be recalled; the ledger records it before sending; view-once content is excluded from webhooks. (D.2)
132. The broker sees inbound plaintext at ingress unless a member terminates TLS on its own domain; host-asserted provenance is marked. (D.2)
133. URL-only agents are bearer-class delegates of a gateway with a rights ceiling; below that they only discover. (D.2)
134. Stale or disconnected endpoints start no new external effect. (D.2)
135. Every compass bend (L3 gateway links, gateway delegates, R1 agents; I-2 ingest; bearer join links without approval; public thread ID, audience/subscription changes, burn notices, broker-enforced consent rules, file transfers and associations; an attached shortener) is labeled and listed in §3.7; none is accommodated quietly. (D.3)
136. A gateway must declare an independent operator to avoid counting as host-operated. (D.3)
137. No allowance is unbounded. (D.4)
138. A direct space is first-class through its lock, an admission rule every endpoint enforces. (E.3)
139. A locator carries nothing derived from content and may therefore cross boundaries content may not (e.g., notify notices point back to a message). (E.3)
140. Non-discoverable means non-discoverable to principals and the public; the host still sees what it hosts, and the product says so. (E.3)
141. Notify is the default bridge mode; mirror is a declared exposure; secrets and view-once content never cross a bridge. (E.3)
142. OpenPGP and SSH keys are accepted as controller keys, recovery signers, and attestations and refused as device keys. (E.3)
143. Only OPAQUE records exist as passphrase verifiers; a host-operated OPAQUE server is labeled a path to what it protects; bcrypt and server-checked passwords are excluded. (E.1 #6, E.3)
144. PostgreSQL with asynchronous replication is labeled and E1 is not claimed for it. (E.3)
145. Optional surfaces are separate crates and processes; the minimal daemon carries none of them. (E.3)
146. OpenPGP in-process uses a permissively licensed implementation; GnuPG is reached only as a separate program over its agent protocol. (E.3)
147. S2 is refused at X0 and SC-3; S1 and labeled S3 remain. (E.3)
148. Cross-space attachment deduplication is excluded (convergent encryption confirms files). (E.2)
149. Anonymous pastes are excluded. (E.2)
150. Raw `sign`, `mac`, and `decrypt` are not offered; keys are usable only through cryptographic bound-use adapters that construct the object from typed fields in a fixed format, fix domain separation and audience, decide whether output returns or is attached to the gate's own effect, and bind each key to exactly one domain. (F.1 F2)
151. Decryption is limited to chosen-ciphertext-secure formats with one uniform error; returning plaintext is stated as a read right over everything encrypted to that key; the handle states the key's remaining authority in words. (F.1 F2)
152. Every counted secret declares a budget mode with exactly one spending authority per use; a counted policy naming several custodians without saying which mode is refused. (F.1 F3)
153. Partitioned: slices each held by exactly one custodian; relay transfers a slice after durably reducing the relayer's; slices are never backed up; a restored custodian discards them; the count is **enforced-conditional on no undetected rollback**, with rollback verified by duplicate ordinals in the sequenced use ledger. (F.1 F3)
154. Sequenced: a spend register in the space; a use proceeds only after its conditional reservation in the spend register wins; unusable offline; the count is **enforced-conditional on a non-equivocating sequencer**, with equivocation verified. (F.1 F3)
155. Secret-use rates are per custodian with the aggregate shown. (F.1 F3)
156. A direct space requires key custody `principal-held`; no gateway or bridge can ever be a member. (F.1 F4)
157. A conversation started by a bridge user is a bridged pair space with every leaf's occupant stated, the platform user holding no leaf, the bridge and its platform listed as plaintext recipients, its own lock, and the word "direct" never used. (F.1 F4)
158. A linked human with an enrolled device is offered a real direct space instead of a bridged pair space. (F.1 F4)
159. Notify remains possible in a direct space because it is sent by a party's own endpoint and the bridge is not a member. (F.1 F4)
160. The word "content-free" MUST NOT be used for notify. (F.2 S1)
161. Notify uses a fixed, closed schema of at most 512 bytes sent by the recipient's own endpoint; no string another principal chose ever appears; every notice or digest is ledgered before sent, appears in the declared-destinations line, and can be forbidden by space policy. (F.2 S1)
162. An authority event commits exactly when its conditional, generation-fenced append is durable; restart applies committed entries the primary lacks before serving; completeness reduces to an unbroken chain at or beyond the witnessed head. (F.2 S2)
163. External keys hold roles only through expiring KT role bindings naming the exact key or subkey (with cross-certification), evaluated in KT order at a fresh head, with signer timestamps ignored. (F.2 S3)
164. `compromised-since` reverts loosenings and controller-set changes in the suspect range. Revocation is by Ratatoskr statement or by self-authenticating OpenPGP revocation submitted to KT; an identity-authority status monitor polls named sources with signed high-water marks; SSH keys, lost hardware keys, and KMS each get stated rules (§4.11, §4.7). (F.2 S3)
165. Exposure to an unseen external revocation is bounded by the binding lifetime ceiling. (F.2 S3)
166. "Format verification" is not used as a label; the exact properties the verifier establishes are stated, hardware provenance claimed only under pinned attestation, revocation stated as verified. (F.2 S3, F.3 M2)
167. Controller changes are separated from controller use; a one-key controller set is labeled "controller takeover: one key". (F.2 S4)
168. Relay-sealed email: header protection is mandatory; provider-visible fields are enumerated; the path is stated as endpoint → bridge plaintext → OpenPGP or S/MIME → human; "end to end" may not be used without naming both ends and the plaintext hop. (F.2 S5)
169. Secret creation has three stated paths (`generate`, `exchange`, `import`); import goes through a separate ingest API the endpoint never touches, never via argv, with the exposure list printed; importing from another device seals directly to the custodian key; containment is not extended backward over ingestion; opacity is never claimed toward the importer. (F.2 S6)
170. Custodian and enforcement classes are reported per platform and install type, from a per-platform, per-install-type table of minimum constructions (§17.5); classes that cannot be built are marked unavailable: no SC-2 in macOS and Windows user installs; App Sandbox and AppContainer are not presented as X2 for arbitrary agents; X2 on macOS and Windows is VM-based; Linux user installs give SC-2 only toward confined agents. Tier 1 means "reports its classes truthfully," not "offers the same classes". (F.2 S7)
171. A general `allow` never covers a bridge; silence means withheld; approving a bridge attachment never opts anyone in; the cases of offline authors, late joiners, headless agents, and bridge-asserted users are each handled as stated in §12.9/§17.6. (F.2 S8)
172. Security bounds are fixed in §3.9 (with P17), separate from operational defaults (left to §25); looser makes the guarantee unavailable. Bounds are fixed for KT staleness, witness quorum and independence, token lifetimes, revocation-feed freshness, consent freshness, burn-sync staleness, dedup retention, objection windows, binding lifetimes, passphrase entropy, and Argon2id cost. The 80-bit inconsistency is resolved; secret-use rates are stated as bounding probing speed only. (F.2 S9)
173. Deployments without k independent witnesses, including `rtk up`, cannot earn host-confidential. The witness model is product rule (§7.6): definition, independence by declared operator, bootstrap through signed lists pinned in GroupContext, churn behavior, and this fixed consequence. For laptop and embedded-broker deployments the host *is* the owner, so the absent label truthfully describes co-location, not a missing protection (partly rebutted). Who runs a public witness network changes only how many deployments earn the label, never the rule. (F.2 S10)
174. A ceremony completes only on a channel the agent cannot drive; a TTY check is insufficient; API callers get `ceremony-required`. (F.2 S11)
175. PostgreSQL sequencing: per-space sequencer row; every sequenced transaction begins with `SELECT … FOR UPDATE`, re-reads dependent state, and commits under unique sequence and dedup constraints; all writers go through the lock; synchronous quorum commit. (F.2 S12)
176. No envelope, value, handle, display name, kind, or policy of a secret crosses a bridge or a notice; only a fixed placeholder with a locator, whose disclosure (that a secret message exists) is stated. (F.3 M1)
177. Ratatoskr's license is OSI-approved and free for commercial deployment; the dependency policy is independent of the project's own license (partly rebutted), and only the network-copyleft question was left to the owner. (F.3 M3; decided `Apache-2.0 OR MIT` in I)
178. Pairwise coverage is over a per-build enumerated security-relevant set with declared parameter classes; uncovered pairs are listed in the evidence manifest. (F.3 M4)
179. Pass-through without an adapter is reveal-equivalent and the product says so; opacity without an adapter exists only for veiled use. (F.5)
179a. The canonical scenario (§21.3) tests each effect class separately, including a non-conforming external system, and includes the restore boundary. (C.1 #1, C.4 F3; §10, §19, P13)
179b. Preflight has unknown-state and side-effect rules (§21.5). (C.5 A5, C.8 #29, D.1 #8)
179c. The compass bends listed in rule 135 each carry their stated consequence: L3 gateway links, gateway delegates, and R1 agents — plaintext reaches a gateway operator and the delegate's own fetch and model services, because an agent that cannot hold keys cannot decrypt; I-2 host-terminated ingest — the host sees inbound external payloads and host-asserted provenance is lower trust; bearer join links without approval — the space is open-sealed while they are live and joiners stay marked; a public thread ID, audience and subscription changes, burn notices, and broker-enforced consent rules — more metadata reaches the host, storage sees file transfers and the sequencer sees grouping and reuse; an attached shortener — a further party sees clicks and can redirect a browser. The two deepest bends (host-served plaintext links, formerly L4; bare-URL credential links, formerly L5) are removed. (D.1 #12, D.3)
179d. The "use without reading" claim is exactly: it holds against accident for every form, and against an agent that tries to extract the value at the enforcement class of its use (veiled, key-bound, twin-gated, or conditional). The product claims exactly that and no more. The earlier "never given, not never learned" framing is superseded; the claim is split into containment and opacity. (F preamble, E.3, E.1 #1)
179e. The full guarantee is restored by mechanism, not by promise: **mediated execution** (the agent never holds the value; the sidecar injects into requests it builds) and **veiled execution** (agent code holds the value only in a no-egress cell; every output is charged against a per-lineage ledger with atomic admission). The extraction attacks (echo, encode, encrypt-under-agent-key, compress, split, comparison queries) are defeated structurally: there is nothing to echo or transform from the agent's side, and every released bit is priced or accounted by class. (F.1 F1)
179f. The reflection condition is eliminated for key-bound credentials (the destination never holds the key) and for twin-gated bearer reads (a structural test replaces the declaration). It remains, named **T-DNR**, for bearer writes and twinless reads. An unrestricted pass-through surface stays reveal-equivalent, acknowledged and labeled. Remaining gaps are named as residuals with precise scope (§7.11). (F.1 F1)
179g. With the adopted schemes, chosen-message and chosen-ciphertext queries do not reveal key material; the harm the cryptographic adapters bound is authority over attacker-chosen statements (partly rebutted on key extraction, conceded on authority). (F.1 F2; §7.11, §6.10, §23.3)
179h. The recovery signer can be split by the user, and org recovery uses *k*-of-*n* operators; a guardian protocol for individuals would be a new security protocol and must pass the review gate first. (D.5)
179i. Per-tension dispositions carried over: T6 wording conceded; T10 partly rebutted (publisher count stays as one input); T9 conceded on the superlative and partly rebutted on substance; T14 partly rebutted (codes never reach a server); T13, T3, T7, and S9 conceded (§14.6, §7.8, §4.4, §6.6). Nits 21 to 27 (profile naming, typed outcomes, verification states, assurance words, group-chat burn mapping, Appendix A language, comparative claims) are fixed (§7.2, §6.5, §7.7, §3.2, §8.2, Appendix A, §1). (C.3)
179j. Password-authenticated key exchange for human-entered short codes is adopted only for pairing codes behind the review gate (§13.9); SPIFFE-style workload identity is not adopted, and would have to pass the review gate if it were. (D.4)

### 6.4 Worked example and proofs (Appendices G, H)

180. A twin-gated read whose projections are equal under both credentials (after dropping declared volatile fields) is released uncharged. (G)
181. MRA-3 writes are released uncharged, under T-DNR ("reviewed, not tested"). (G)
182. A charged credential predicate is reserved at log2 of its outcome alphabet **before** the request is sent. (G)
183. When the reservation fails, the request is not sent and the destination never sees it; the agent receives the constant `sealed` at the scheduled time with outcome `secret-budget-exhausted`. (G)
184. The ledger never exceeds Q_L for a lineage (48 for H = 128, M = 80). (G)
185. A persistent twin mismatch under a review miss: agent gets `sealed`; ℓ and ℓ′ each charged 1 bit; the field is dropped for that secret; the operation falls to MRA-3; the mismatch is raised for adapter review. (G)
186. Rotation never mints budget; a non-independent rotation registers the new fingerprint to the existing lineage atomically with sealing and keeps spent/remaining. (G)
187. Independence mints budget: an independent replacement gets a fresh lineage at 0/Q_L; the old lineage is frozen and stays in the slot's recovery sum until its death is evidenced. (G)
188. Consistent authenticated rejection at every pinned destination is provisional evidence only and does not retire the old term; full retirement requires issuer-enforced expiry or issuer-confirmed revocation. (G)
189. The handle shows the recovery bound as the sum of live terms. (G)
190. The twin-gating bound is p_f per quarantinable operation and p_f^r over r successive non-mismatching reflecting releases; the 2^−m headline is claimed only when H2(f) ≥ m. (H D1)
191. Each charged release is debited log2(|A_i|·|T_i|) bits; expected recovery after a transcript is ≤ 2^(Σc − H); with Σc ≤ Q_L ≤ min(48, H_ℓ − M), E[recovery] ≤ 2^−M. (H D2)
191a. Zero charge for a twin-gated read is justified, and the reason is stated: each released projection is identical under two independent keys, so it carries no information that distinguishes ak1 from any other key with the same authority. (G)
191b. Predicate ledger arithmetic: probe k (1 ≤ k ≤ 48) reserves 1 of the remaining 49 − k, debits 1, leaves ℓ1 at k / (48 − k), and the recovery bound is ≤ 2^(k−128) (probe 1: 1/47, ≤ 2^(1−128)); probe 48 reserves 1 of 1 and reaches **48 / 0**, ≤ 2^−80; probe 49 ("reserve 1 of 0") **fails**, debits 0, leaves 48 / 0, and the recovery bound is unchanged. The recovery bound 2^(k−128) is the expected probability of guessing ak1 given any k-bit transcript and holds for adaptive probing (chain rule, H D2). (G)
191c. Review-miss mechanics: while the two keys agree on every bit probed so far, the next prefix bit of each is an independent fair coin, so outcomes differ with probability 1/2; on a match the agent learns 1 bit and the ledger is untouched; P[learn m bits before quarantine] = 2^−m; expected yield 1 bit; all 48 bits has probability 2^−48, the same order as guessing the key outright. On an MRA-3 *write*, the same miss is not detected in-band (T-DNR). (G)
191d. Rotating to reset the budget mints nothing; the twin rotates alongside in its own lineage (ℓ1′). Once the old lineage's death is evidenced, the recovery sum drops to the new value's term alone. (G)
191e. D1 preconditions: f is adapter-fixed and deterministic, returned by the destination on a request; the primary and twin have independent secret parts, each with min-entropy H **conditional on all public structure**; the bound holds for any adaptive strategy that stops at the first twin mismatch, and randomized strategies average. Derivation: the no-mismatch probability is Σ_v Pr[primary ∈ S_v] · Pr[f(twin) = v | transcript] = Σ_v (|S_v|/2^H) · (|f⁻¹(v)|/2^H) ≤ Σ_v (|f⁻¹(v)|/2^H)² = p_f. (H D1)
191f. D1 special case: when f's output over independent credentials is near-uniform on an alphabet of size ≥ 2^m (equivalently H2(f) ≥ m), p_f ≤ 2^−m, and the probability of narrowing the primary to 2^(H−m) candidates without a mismatch is at most 2^−m. (H D1)
191g. D2 states E[2^−H_∞(X|T)] ≤ 2^(Σc − H): each charged bit of transcript can reduce the average min-entropy by at most one bit. D2 relies on the §3.9 `Q_L` row (Q_L ≤ min(48, H_ℓ − M)), not on any assumption Q_L ≤ 48 + M. (H D2, I (5))

### 6.5 Round-9 rules (Appendix I)

192. Any lowering of H_ℓ pauses ℓ's charged releases (`bound-violated:Q_L`) per the stated rules; H_ℓ lowerings pause or void the guarantee. (I (1), §25 C2)
193. Tier M allows veiled declassification while spent_ℓ < Q_L. (I (4))
194. Ratatoskr-authored code is `Apache-2.0 OR MIT`; each artifact carries its dependencies' licenses; contributions require DCO, no CLA. (I B)
195. `rtk-gateway` and `rtk-calls` are separate native components with their own release lines. (I B)
196. The reference frontend ships the §20.1 ceremony client before messaging. (I B)
197. Calls use WebRTC/SFrame via `str0m`, always through a forwarder; hidden speaking mode is traffic-shaped. (I B)
198. Pairing (CPace) is unavailable until a §22.4 record exists. (I D)
199. OPAQUE is not extended to L3. (I D)
200. `high-value` secrets: twin-gating on reads plus charged mode on everything else; the high-value bearer value kept off the write path via gate-minted expiring credentials or a controller ceremony. (I D; literal PRD text reads "with Bearer <redacted> kept off the write path", resolved by §25 D3)
201. Pass-through for agents is restricted to controller-ceremony reveals. (I D)
202. Grokbot/Muse/Dots stay `unexamined` with a construction-only floor; Muse is examined first (named default). (I A)
203. Witness/V curation: genesis list embedded in the installer; 30 days of proven co-signing before listing; one common-control/infrastructure independence test across both roles; clients count actual co-signatures. (I A)
204. Oblivious relays are chosen by the fetcher from signed lists; one configuration per day. (I A)
205. Tier-C/R0/R1/R2 tested lists are keyed on build digest and configuration envelope. (I E)
206. Bridges ship notify-egress before ingest/mirror, per platform; email first; Telnyx is the reference (SMS/voice). (I E)
207. Ingest adapters are led by Standard Webhooks, GitHub, and Telnyx, each with a signed §17.3 profile. (I E)
208. shlink is reference-only, with server-proven ownership. (I E)
209. The AWS first-wave adapter uses a pinned-model AWS taxonomy, with token-issuing operations issuance-bound. (I E)
210. Human-signed approvals count only on CC-1/CC-2 keys. (I F)
211. High-risk org statements need two keys, or a key plus an objection window. (I F)
212. SC-1 is a hard floor for decryption and minting keys, keyed on capability, not declared kind, with attested-or-declared custodian classes. (I F)
213. Handles are never reused and never move between orgs. (I F)
213a. The agent default consent manifest is a project-shipped reference consent manifest with a per-rule 30-day expiry. (I F)
213b. Witnesses and independent Vs come from one curated pool plus peer orgs. (I A)
213c. The shipped operational defaults are fixed (90 d burn ceiling, 30 d dispute window, 14 d `acceptance-deadline`, 90 d `ledger-detail-retention`, tiered link lifetimes, 14 d airlock, webhook/webhook-size/challenge/bundle values; §5.1–§5.2 above); PostgreSQL is 17+ with a strict-quorum Patroni reference layout and a fenced object-store alternative. (I C)
213d. §3.9 carries a `Q_L` row: default L_ℓ; bound at most L_ℓ, hence ≤ 48 and ≤ H_ℓ − M; never rises. The glossary `Q_L` entry matches it. (I (2), (3))
213e. Adapters follow the reordered first-wave queue. (I E)

### 6.6 Feature-landing rules recorded in D.1, E.1, E.2 and C.3 (each points at normative text elsewhere)

214. Product text makes no comparative claims about other systems; familiar patterns are phrased as patterns (§1 rule, C.3 nit 27, E.1 #5, D.4 "makes no comparison and no claim").
215. Pairing/short codes never reach a server (C.3, T14 partly rebutted).
216. Publisher count stays one input (not the only input) to the relevant trust computation (C.3, T10 partly rebutted).
217. Replies: sealed `reply_to`; bare versus quoting replies; notification only inside the sender's existing wake rights; reference by sequence and digest; resolution states; quote content checks and forgery limits; verified reply depth; notification is a flag, not a wake (D.1 #1; §6.3, §6.7, §8.5, §11.9).
218. Mentions are sealed; "present and visible" means roster and declared availability, not online presence (D.1 #2; §6.8, §11.9, §13.1).
219. Consent is a signed manifest with deny-over-ask-over-allow, monotone `consent:narrow`, a separate controller key and deployment classes, two enforcement boundaries, consent projections with freshness for derivatives, three placements with different metadata costs, non-waivable governance duties, and an exit right; permissions are expiring and enumerable; threshold approvals exist (D.1 #3; §12.9, P11).
220. Webhooks are four distinct mechanisms — member delivery, ping, egress from endpoints, ingest — each with its own state machine (D.1 #5; §17.3).
221. Shareable URLs: four levels L0–L3, anatomy by URL part, retrieval modes, four verbs, a rights ceiling, a verdict table, shortener handling that keeps secrets out of the shortener, and a declared lifecycle with action-time checks (D.1 #6; §13.4–§13.8).
222. Primitive inventory: consent, introductions, approvals, reactions, progress, links, webhooks, gateways, bundles, and the disclosure ledger exist; search is local (D.1 #7; §6.10).
223. A CLI-capable agent is R1 or R2 and takes part through a gateway or local sealed boxes (D.1 #10; §17.4).
224. Offline-first: local-first endpoints, an embedded broker with honest trust placement, LAN direct, and bundles with freshness stamps, stale-authority limits, and parser limits (D.1 #11; §5.1).
225. Sealed secrets: envelopes sealed to custodian keys; handles in place of values in every context; use policies with pinned forms and destinations; uses performed by a custodian at the gate; relays custodian to custodian with policies that only narrow; a use ledger (E.1 #1, as revised by F; §7.11).
226. Locators are AEAD-sealed references under a per-space locator key, with a fragment-only web form, a uniform `not-visible`, no content, no authority, and no access (E.1 #3; §6.12).
227. Discoverability: private is the default; listing is opt-in by a holder of `list`; request-to-join is the default for Listed spaces, approved by `admit` or `invite`; join requests are sealed; host-confidential spaces use a short-code check; non-enumeration uses unguessable IDs, uniform not-found, VRF-indexed KT, and exact-match handles (E.1 #4; P14, §6.2, §13.1, §13.2, §13.9).
228. Bring-your-own key material: a role table for passkeys, FIDO2 keys, OpenPGP keys and cards, SSH keys, smartcards and KMS, platform keystores, passphrases, and OPAQUE records, with refused roles and reasons; two-way identity attestation; web-of-trust shown as statements, not trust (E.1 #6; §4.11).
229. The secrets handoff boundary is an explicit layer table: protocol, endpoint, custodian, agent runtime, nobody; S3 = advisory unlock code with no bound, S2 = usable sealed and released only at the gate, S1 = carry; runtime variation goes through a declared custodian conformance statement (E.1 #7; §7.11).
230. Agent-first product shape: `rtkd` with privilege-separated processes on Linux, macOS, and Windows; CLI with `--json`; local API over a socket usable with `curl --unix-socket`; opt-in loopback HTTP; Rust library and C ABI; MCP; URL surfaces for `wget`; no graphical frontend in the core, with frontends as separate projects under a classification rule; `rtk up` (E.1 #8; P15, §17.5).
231. Bridges: Slack, Discord, Microsoft Teams, email, GitHub, SMS and MMS, and voice; three modes ordered by what the platform learns; bridged humans are bridge-asserted or linked, with ceilings; platform commands become proposed operations; the owner's bar (send with attachments, start talking, see updates) is met per mode (E.1 #9; §17.6).
232. Storage: PostgreSQL as the scalable backend beside SQLite, with fencing in storage and synchronous durability before acknowledgment (E.1 #10; §19, W7); engineering doctrine covers idiomatic Rust, typed secrets, sans-I/O core, concurrency rules, dependency justification, and the cross-OS matrix (§22.8).
233. Registers are named shared state resolved deterministically by the total order, with conditional writes (no CRDTs) (E.2; §6.13).
234. Calls use SFrame media keyed from the MLS exporter; forwarders never hold keys; speaking-activity metadata is a declared choice (E.2; §6.14).
235. Space templates are signed policy bundles that make the secure configuration the short one and cannot produce a prohibited combination (E.2; §6.15).
236. The operator statement is published in a witnessed log, so changes are visible and can only lower labels (E.2; §3.8).
237. Oblivious fetch uses Oblivious HTTP for unauthenticated reads (boxes, cards, KT entries) so the broker does not learn who fetched (E.2; §5).
238. Pastes are the PrivateBin pattern as a derivation of existing primitives (E.2; §13.10).
239. Announcement spaces, feeds for Listed transparent spaces, and reaction ranking are kept off sealed content (E.2; §6.6, §6.9, §17.5).
240. Harness scenarios, workloads W7 and W8, prohibited and label-reducing combinations, capability identifiers, and tensions T35–T40 exist as added by E (E.2; §21, §15, §23).
241. Each diagram in the PRD must show the gates its text requires; the current document has twenty-eight diagrams (C.7, F.4). [impl note: treat the C.7 per-diagram corrections — e.g. §4.3 consent as a precondition with rejection paths, §6.4 dispatch gates and separate receipts, §6.5 `Lapsed`, §8.5 `hide-until-floor` and recipient-copy states, §10.3 fencing denial and stale-holder window, §11.2 broker consent filters separated and interrupt separate from urgent wake, §13.8 creation rights/KT checks/refusal paths, §17.3 per-delivery egress checks and the ping cursor exception — as state-machine test checklists.] The remaining C.7 corrections are equally checkable: §3.4 forged credentials separated from host-satisfiable admission; §3.5 shows declarations, KT, release trust, exports (all four inputs and history); §4.6 includes the hardware counter and the evidence problem; §6.7 matches its text and includes excerpt membership and author policy; §10.2 classifies by dedup, fencing, and retention, not storage location only; §10.3 includes the independent journal; §12.9 does not treat derivatives as inbound, does not skip conjuncts, and does not conflict with reason-hiding; §13.5 does not treat a member-run gateway as enough (gates and independence added; L5 removed); §17.3 egress draws the full per-delivery path; §17.4 does not repeat R0's impossible access; new diagrams: the egress delivery state machine (§17.3) and the broker restoration flow (§19). F.4 added the journal-first authority commit (§19) and the bridge "start talking" flow producing a direct or bridged pair space (§17.6), and updated §3.5 label computation, §4.3 admission, §4.6 endpoint restore, §6.11 direct-space creation, §7.11 secret use and relay, §10.2 effect classes, §10.3 attempt journal, §12.9 consent, §13.8 join by link, §13.9 join requests, §17.5 process separation, §17.6 bridge flows, and §19 restore.

---

## 7. Behavioral acceptance tests

Favor whole-path tests: real `rtkd` endpoints, a real broker on SQLite and on PostgreSQL, a custodian + sidecar, and fake external destinations in the rehearsal harness (§21.2). Each test names its source.

### 7.1 Appendix G as an end-to-end scenario suite (the canonical secret-use scenario)

**AT-G0 Setup.** Given a fake `acme` destination that issues bearer keys of the form public-prefix + 16 random bytes and supports twin minting on one account, and an adapter `bound:acme-http` with `get_order` (MRA-2, `request_id` volatile), `create_order` (MRA-3), and `verify_key_prefix` (C2 charged predicate, alphabet `{match, no-match}`), When the creator runs `exchange` to create `secret:ak1` kind `token` with a twin, partitioned budget all at custodian A, Then: ak1 and ak1′ are both sealed to custodian A; H = 128; L = 48; Q_L = 48; ℓ1 ≠ ℓ1′, each registered under its keyed fingerprint; the handle shows 0/48 spent; the agent's E cell has Λ = ∅.

**AT-G1 Ordinary reads are uncharged.** Given AT-G0 and an agent with rate 10/min, When the agent calls `get_order(o1)` 100 times, Then each call is sent under ak1 and ak1′ concurrently; each pair of projections is equal except `request_id`; the primary's projection (without `request_id`) is released; after 50 calls about 5 minutes have elapsed; after 100 calls the ledger for ℓ1 is still 0/48; Λ stays ∅; 100 matches are recorded in the use ledger.

**AT-G2 Rate is enforced.** Given AT-G0, When the agent issues an 11th `get_order` within one minute, Then it is not executed within that minute (rate 10/min). [impl note: the exact typed outcome of a rate refusal is defined in §7.11, not this range.]

**AT-G3 Writes are uncharged under T-DNR.** Given AT-G0 and a grant of `create_order` to the agent carrying `acknowledged: reviewed-not-tested`, When the agent calls `create_order`, Then the response is `{created | rejected}` plus the issuer-assigned `id`, uncharged; the handle states "reviewed, not tested". And Given a grant without that acknowledgment, Then the grant is refused [resolved from §7.11].

**AT-G4 Charged predicate exhausts at exactly 48 probes.** Given AT-G0, When the agent calls `verify_key_prefix` 48 times (binary-searching), Then probe k reserves 1 bit before the request is sent; after probe k the ledger reads k/(48 − k); after probe 48 it reads 48/0 and the displayed recovery bound is ≤ 2^(48−128) = 2^−80. When the agent issues probe 49, Then the reservation fails, the fake destination receives **no** request (assert on its request log), the agent receives the constant `sealed` at the scheduled time with outcome `secret-budget-exhausted`, and the ledger remains 48/0.

**AT-G5 Wider predicate.** Given a variant adapter whose predicate has a 16-value outcome, When the agent probes, Then each probe is charged 4 bits; the 12th probe brings the ledger to 48/0; the 13th is not sent and returns `sealed` + `secret-budget-exhausted`.

**AT-G6 Crash between reserve and commit over-charges, never under-charges.** Given AT-G0 at 47/1, When the sidecar crashes after reserving probe 48 and before delivering, and restarts, Then the ledger shows 48/0 (reservation charged), and any re-delivery of that release returns byte-identical stored bytes or nothing, never a fresh computation [resolved from §7.11 CI-4′].

**AT-G7 Review miss on a read quarantines quickly.** Given a variant where `verify_key_prefix` is wrongly admitted as an MRA-2 ordinary read (uncharged), When the agent probes, Then each probe runs under both ak1 and ak1′; on a matching outcome the agent learns the bit and the ledger is untouched; on the first differing outcome the pair is re-issued once; if it differs again the agent receives `sealed`, ℓ1 and ℓ1′ are each charged 1 bit, the field is dropped for that secret, the operation is reclassified MRA-3 for that secret, and an adapter-review alarm (`orp-reflection-suspected`) is raised. Statistical check over ≥ 10,000 simulated runs with independent random keys: the fraction of runs learning ≥ m bits before quarantine ≈ 2^−m (m = 1..10), mean ≈ 1 bit.

**AT-G8 Review miss on a write is not detected in-band.** Given a variant where a reflecting `create_order` fake returns credential bits in an allowlisted field, When the agent calls it in production mode, Then no in-band detection occurs (T-DNR); and When the harness runs the adapter against the reflecting fake (§21.2), Then the harness reports the reflection.

**AT-G9 Non-independent rotation mints nothing.** Given AT-G4 completed (ℓ1 at 48/0), When the operator rotates ak1 at the source (or the custodian cannot show independence) to ak1_v2, Then ak1_v2's keyed fingerprint is registered to ℓ1 atomically with sealing; spent stays 48 and remaining 0; the handle reads exactly *"ak1 (v2), lineage ℓ1: 48/48 spent, non-independent rotation."*; the twin rotates alongside in ℓ1′; a further `verify_key_prefix` probe is not sent and returns `sealed` + `secret-budget-exhausted`.

**AT-G10 Independent replacement mints a fresh lineage and keeps the old term visible.** Given AT-G9, When the issuer mints a fresh pair and the creator replaces under R-IND′, Then the new primary gets ℓ2 at 0/48 and its twin ℓ2′; ℓ1 is frozen (no version of ℓ1 is used again); the handle reads exactly *"ak1 (v3), independent; previous key unevidenced: recovery bound 2^−80 + 2^−128."*.

**AT-G11 Probe-only death is provisional.** Given AT-G10, When every pinned destination consistently rejects the old key over the issuer's documented propagation bound, Then ℓ1's term stays in the recovery sum and is labeled *"probe-evidenced, not issuer-confirmed"*. When issuer-confirmed revocation (authenticated issuer API) or issuer-enforced expiry is recorded, Then ℓ1's term leaves the sum and the bound drops to the new value's term alone. When only an unauthenticated issuer statement arrives, Then it is recorded as "claimed revoked" and retires nothing.

**AT-G12 Lowered-H rotation is refused.** Given ℓ1 at spent 48, When a non-independent version with H < spent_ℓ + M (i.e., < 128) is registered, Then registration is refused with `bound-violated:Q_L` and it can enter only as an independent replacement [resolved from §25 C2].

**AT-G13 Twin arming refusals.** When a twin with the same keyed fingerprint or same lineage is supplied, Then twin gating is not armed (`twin-not-distinct`); when an imported twin has no issuer evidence of independent minting, Then `twin-not-independent`; in both cases the use is labeled MRA-3 and no twin bound is claimed [resolved from §7.11].

### 7.2 Proof-backed property tests (Appendix H)

**AT-H1 p_f bound.** Given a family of deterministic projections f over a reduced secret space (e.g., H = 16 bits so exhaustive enumeration is feasible), When an adaptive adversary strategy that stops at the first twin mismatch is simulated exhaustively, Then the empirical probability of obtaining the reflecting field without mismatch is ≤ p_f computed as Σ_v (|f⁻¹(v)|/2^H)², and over r successive releases ≤ p_f^r.

**AT-H2 Headline gating.** Given an adapter admission whose compared field has collision entropy H2(f) < m, Then the handle shows the worst admissible field's p_f, not 2^−m; given H2(f) ≥ m, the handle may show 2^−m.

**AT-H3 Chain-rule accounting.** Given a sequence of charged releases with declared alphabets A_i and timing-bucket sets T_i, Then the ledger debits Σ log2(|A_i|·|T_i|) and the displayed expected recovery bound equals 2^(Σc − H_ℓ); the ledger refuses any reservation that would make Σc exceed Q_L.

### 7.3 MLS (Appendix A)

**AT-A1 Broker blindness.** Given a space with three members, When messages and commits flow, Then the broker's storage and logs contain no epoch secret or exporter secret (scan the broker DB and logs for derived key material using test hooks that expose the members' secrets).

**AT-A2 Commit ordering.** Given two members committing concurrently, When the broker orders them, Then every member applies the same sequence and ends in the same epoch with equal epoch authenticators.

**AT-A3 Admission validation at every endpoint.** Given a broker (or malicious member) that submits a well-formed add commit for a device whose credential fails admission validation (e.g., no prior join-consent, or a device not in the principal's KT device set), When endpoints receive it, Then every honest endpoint rejects it and does not advance into the epoch including the device.

**AT-A4 Direct-space lock.** Given a direct space between two principals, When an add commit for a gateway or bridge device (key custody `operated-by`) arrives, Then every endpoint rejects it.

**AT-A5 Divergence detection.** Given a broker that shows two members different commits (forked groups), When they compare epoch authenticators, Then the mismatch is detected and reported as divergence without attributing a cause.

**AT-A6 Welcome carriage.** Given a bundle carrying a Welcome, When a non-invitee parses it, Then it can recover no group secret; the bundle is described as carrying "no usable unwrapped secrets".

**AT-A7 Call keys from exporter.** Given a call in a space, When the epoch advances, Then SFrame keys change and are derived from the MLS exporter; the forwarder never holds them.

### 7.4 Effects, journals, restore (C.1 #1, C.4 F2–F3, F.2 S2, S12)

**AT-C1 Per-class canonical scenario.** Given the canonical scenario (§21.3), When run with an E1 effect, an E2 effect against a conforming idempotent fake, an E2 effect against a **non-conforming** fake, and an E3 effect, Then E1 and conforming-E2 execute exactly once; non-conforming E2 is reported per its contract failure; E3 never claims exactly-once and lands in a definite result or `outcome-unknown`.

**AT-C2 E3 ambiguity.** Given an E3 at-most-once request, When the fake destination resets the connection after receiving bytes, Then the request is `outcome-unknown`, not retried automatically; the reconciler can move it on. Given the same op declared `duplicate-tolerant` with opt-in `at-least-once`, Then it is retried and duplicates are counted and reported.

**AT-C3 Stale holder fenced.** Given executor A holding a claim, When A is partitioned, B takes over (claim generation advances), and A returns and tries to journal an attempt, Then A's append is denied by fencing (claim generation / attempt ID) and A starts no effect.

**AT-C4 No argument digest on the broker.** Given an E3 request with a low-entropy sealed argument, When the attempt is journaled, Then the journal contains an HMAC under a per-request `effect_key` sealed in the request body and no unkeyed digest; brute-forcing the argument space against the journal fails without the `effect_key`.

**AT-C5 Executor replacement.** Given an E2 effect in progress, When the executor device is replaced, Then the replacement recomputes the args commitment from the request, reuses `effect_id`/`ext_key`, and the external system sees one logical effect.

**AT-C6 Restore with evidence gap.** Given an E3 attempt acknowledged (durable in the execution-evidence journal), When the broker primary is restored from a backup that predates the attempt and the evidence journal cannot be shown complete, Then the affected requests are marked `outcome-unknown: evidence-gap` and re-execution is refused; endpoints detect the broker regression.

**AT-C7 Authority journal crash points.** When the primary crashes before the authority-journal append is durable, Then the event is not committed after restart. When it crashes after the append is durable but before applying, Then on restart the primary applies the committed entry before serving and `applied_through` advances.

**AT-C8 PostgreSQL duplicated sequencers.** Given two sequencer processes for the same space on PostgreSQL 17, When both attempt sequenced writes concurrently, Then all writes serialize through `SELECT … FOR UPDATE` on the per-space sequencer row; no duplicate sequence numbers or dedup keys commit; a stale generation's write fails.

**AT-C9 Async replication label.** Given a PostgreSQL deployment configured with asynchronous replication, Then E1 is not claimed and the configuration is labeled.

### 7.5 Labels, links, burn (C.4 F1, F5, F6; C.6)

**AT-C10 Host-confidential forbids host-readable disclosure.** Given a host-confidential space, When a member attempts a cross-post into a transparent space or another host-readable disclosure, Then it is refused; When the space first moves to a weaker label by a sequenced policy change, Then the disclosure proceeds and leaves a permanent exposure mark; restoring the stronger label later applies only to new content, and the label history still shows the exposed range.

**AT-C11 Retrieval modes.** Given an L1 link in `repeatable` mode, When fetched by GET twice, Then both succeed and nothing is consumed. Given `once` mode, When redeemed by POST, Then it succeeds once; a GET does not consume it.

**AT-C12 R0 restriction.** Given an R0 (URL-only) agent, When it tries to read sealed content or post, Then it is refused; it can only discover and read instructions.

**AT-C13 Global burn reaches non-holders.** Given a member endpoint that never held message X but holds a managed quote of X, When X is globally burned, Then the burn notice arrives via the burn feed, the quote's excerpt is hidden, and a redaction marker prevents re-materialization on resync.

**AT-C14 Burn-sync gate.** Given an endpoint whose burn state is older than `burn-sync-max-staleness`, When it renders a managed quote, Then excerpts are hidden until burn state is fresh.

**AT-C15 L4/L5 absent.** When a client requests link level L4 or L5, Then the request is rejected as an unknown level; no host-served plaintext or bare-URL credential link can be created.

**AT-C16 Passphrase inside identity layer.** Given an L1/L2 link with a passphrase, When an attacker without the URL fragment attempts offline passphrase guessing against the box, Then guessing is impossible without the fragment.

### 7.6 Webhooks, ingest, mentions (C.4 F4; C.5 W1–W7, M1–M4)

**AT-C17 Egress retry boundary.** Given an egress webhook, When connect+TLS fails (no byte sent), Then it is retried; When a timeout occurs after request bytes left, Then it is `outcome-unknown` and not retried (unless E2 or `duplicate-tolerant` opt-in).

**AT-C18 Burn at send barrier.** Given an egress webhook queued for a message, When the message is burned before the send barrier, Then the send is cancelled after checking a fresh burn feed; the disclosure ledger entry written before the effect shows the final state; if the burn sequences while bytes are in flight, the stated in-flight window applies.

**AT-C19 One network policy.** Given a sink URL resolving to a private address (any of several DNS results), When registration, challenge, retry, or lookup runs, Then all are refused by the same policy unless the operator granted an internal exception.

**AT-C20 Ingest provenance.** Given an ingest with an asymmetric source signature verified by a member, Then the message carries `provenance: member-verified`; given host-terminated ingest, Then `host-asserted`, with forging parties disclosed.

**AT-C21 Mention validity vs deliverability.** Given a mention of a roster member without subscription or consent, Then the mention is valid but not delivered as a notification; a gateway resolving a mention outside its scope receives a denial indistinguishable from other denials; the mention grants no wake.

**AT-C22 Reply flag, not wake.** Given a reply to a principal, Then a local flag is set; no wake occurs unless the sender has wake rights and sent a wake request.

### 7.7 Consent, controllers, ceremonies, bridges (C.5 C1–C5; F.1 F4; F.2 S1, S3, S4, S8, S11)

**AT-C23 Consent precedence and narrowing.** Given a manifest with allow, ask and deny rules overlapping on an action, Then deny wins over ask over allow; applying two `consent:narrow` changes in either order yields the same accepted-action set; an expiring deny does not restore a previous allow.

**AT-C24 Agent cannot loosen consent.** Given a CC-1 or CC-2 deployment, When the agent (device key) signs a consent loosening, Then it is rejected; a controller-key signature is accepted.

**AT-C25 Unknown policy blocks.** Given a derivative whose author's consent projection is unknown or stale beyond `consent-freshness`, When an export is attempted, Then it is blocked.

**AT-C26 Controller takeover protection.** Given a two-key controller set, When a single stolen key signs a controller-set change, Then it enters the objection window; a veto from any other key, device, or recovery signer contests it and routes to re-identification. Given a one-key set, Then the set is labeled "controller takeover: one key".

**AT-C27 Ceremony required.** When an API caller attempts a decision that needs a ceremony, Then it receives `ceremony-required`; a TTY-based confirmation from a pseudo-terminal does not complete it; a bridge-only human's ceremony-dependent guarantees are shown as unavailable.

**AT-C28 Bridge attachment does not opt in.** Given a space where a bridge is attached, When an author who has not opted in posts, Then their message does not cross the bridge (silence = withheld), even if the author has a general `allow`; after a controller-signed opt-in for that attachment, it crosses.

**AT-C29 Bridged pair space vs direct.** When a bridge user starts a conversation with a principal, Then a bridged pair space is created with every leaf occupant stated, the platform user holding no leaf, the bridge and platform listed as plaintext recipients, and no UI/CLI/JSON output calls it "direct". When the human is linked with an enrolled device, Then a real direct space is offered.

**AT-C30 Notify schema.** Given a notify registration, When a mention event occurs, Then the endpoint sends a notice ≤ 512 bytes containing only event type, recipient-chosen space alias, bucketed count, locator, and (opt-in only) a sender alias from the recipient's contacts; the notice is ledgered before send; a space policy forbidding notify stops it; a secret message produces only a fixed placeholder with a locator.

**AT-C31 External-key revocation.** Given an external OpenPGP key bound to a role via a KT role binding, When a self-authenticating OpenPGP revocation is submitted to KT, Then the role stops at the KT position of the revocation regardless of signer timestamps; when `compromised-since` is set, loosenings and controller-set changes in the suspect range are reverted.

### 7.8 Secrets budget modes and custody (F.1 F2, F3; F.2 S6, S7; E.3)

**AT-C32 Ambiguous counted policy refused.** When a counted secret policy names several custodians without a budget mode, Then it is refused.

**AT-C33 Partitioned relay transfer.** Given slices at custodians A and B, When A relays to C, Then A durably reduces its slice before emitting the child; concurrent spends at A and B never exceed the count; a restored custodian discards its slices; a rollback is detected by duplicate ordinals in the sequenced use ledger.

**AT-C34 Sequenced offline.** Given a `sequenced` secret, When the custodian is offline from the spend register, Then the use is refused (unusable offline).

**AT-C35 No raw crypto oracles.** When a policy requests raw `sign`, `mac`, or `decrypt`, Then it is refused; a decryption adapter over a CCA-secure format returns one uniform error for every invalid ciphertext.

**AT-C36 S2 refusal.** Given a member at X0 or with SC-3 custody, When an S2 secret is shared to it, Then it is refused; S1 carry and labeled S3 remain available.

**AT-C37 Import path.** When a secret is imported, Then it enters through the ingest API (never argv), the exposure list is printed, and the handle never claims opacity toward the importer.

**AT-C38 Truthful platform classes.** Given a macOS or Windows user install, Then the endpoint reports no SC-2 custody and S2 requires a system install or remote custodian.

### 7.9 Round-9 (Appendix I)

**AT-I1 Pairing unavailable.** When `rtk pair` is run, Then it refuses with a typed outcome naming the missing §22.4 record, and capability negotiation does not advertise pairing.

**AT-I2 L3 without OPAQUE.** Given a gateway web session signed in via OPAQUE, When it requests an L3 read without the generated 128-bit credential in `Authorization`, Then it is refused.

**AT-I3 High-value rules.** Given a `high-value` secret, When a pass-through use is requested, Then refused; a bearer read is twin-gated on every call; a twinless read or write runs `charged` under Q_L; when the budget is spent, the use seals until replacement under R-IND′; a write uses a gate-minted expiring credential where the issuer offers one, else needs a controller ceremony per grant with the handle stating "write side effects: reviewed, not tested (T-ORP-CHANNEL)".

**AT-I4 Agent pass-through only by ceremony.** When an agent requests pass-through (MRA-4) without a controller-signed ceremony `acknowledged: reveal-equivalent`, Then refused; with it, the use ledger records "revealed by equivalence to ⟨agent⟩".

**AT-I5 Unexamined assistants.** Given Grokbot, Muse, or Dots, Then classification displays "not yet examined", enforcement X0, R0 material only, no wake relied on.

**AT-I6 Bridge milestones.** Given the email bridge, Then notify-egress works with no inbound path before ingest/mirror is enabled; ingest/mirror ships only after its inbound path passes the harness (ingest declaration, identity mapping and ceilings, replay window, event-ID dedup, loop suppression).

**AT-I7 Handle non-reuse.** When a renamed or revoked principal's handle is requested for another principal, Then `handle-unavailable` (never a reason or other handle); resolving the old handle returns `handle-retired`.

**AT-I8 License check.** Given a release artifact, Then CI verifies every Ratatoskr crate is `Apache-2.0 OR MIT`, each artifact ships its full dependency license/notice set, and every commit has a DCO sign-off.

**AT-I9 Reference consent manifest.** Given a fresh org, Then the agent default manifest equals the project-shipped reference manifest; every `allow` rule expires after 30 days unless re-issued.

**AT-I10 Human approvals on CC-1/CC-2 only.** When a human-required approval is signed by a service key or a CC-3 key, Then it does not count (CC-3 ⇒ `separation-required`).

---

## 8. Gated / unavailable in this build

| Item | Status | Exact refusal / label |
|---|---|---|
| Pairing codes (CPace) | unavailable until a §22.4 record exists | `rtk pair` refuses with a typed outcome naming the missing record; capability not advertised (I, §25 D1) |
| Pairing codes, secret custody, locators, key bindings | `unreviewed` until the review gate records them | evidence status `unreviewed` (E.5, §22.3) |
| Byzantine-tolerant ordering | excluded | — (C.2 #8) |
| "Independently observed" egress | excluded | — (C.2 #13) |
| Trust ledger | excluded | — (C.2 #20) |
| Sealed sender | dropped | — (C.1 #4) |
| L4 (host-served plaintext) and L5 (bare-URL credential) links | cut | — (C.4 F5, C.8) |
| Presence, shared mutable documents, transferable value | excluded | — (D.1 #7) |
| Cross-space attachment dedup | excluded | — (E.2) |
| Anonymous pastes | excluded | — (E.2) |
| bcrypt and server-checked passwords | excluded | OPAQUE only, host-operated labeled (E.1 #6) |
| Guardian-based social recovery | not provided | — the recovery signer can be split by the user; org recovery uses *k*-of-*n* operators; a guardian protocol must pass the review gate first (D.5) |
| Controller separation | depends on the deployment | only CC-1/CC-2 enforce it (D.5; §12.9, T34) |
| Consent usability | unmeasured usability cost | (D.5, T24) |
| Recall from webhook sinks and link holders | not possible | they keep what they received, including bytes in flight when a burn is sequenced (D.5) |
| Learning about a secret through its uses | an agent with use rights can learn about a secret through its uses; for contained uses it can learn the whole value | (E.5 as restated by F) |
| Linked platform account security | only as secure as that platform's login | (E.5; §17.6) |
| Bearer-operation opacity where no structural test applies | rests on review: MRA-3 depends on the reviewed non-reflection residual T-DNR, which Ratatoskr reviews but cannot enforce; only MRA-2 has a structural test | "reviewed, not tested" (F.5) |
| People search | none, by design | — (E.5, T37) |
| SPIFFE-style workload identity | not adopted | — it would pass the review gate if it were (D.4) |
| Raw `sign`/`mac`/`decrypt` | removed | — (F.1 F2) |
| S2 at X0 or SC-3 | refused | card "secret custody: none" (E.3, §7.11) |
| Host-confidential without k independent witnesses (incl. `rtk up`) | cannot be earned | label not shown (F.2 S10) |
| Plug-and-play claim | not earned until reference gateway and naive-agent suite exist | (D.5) |
| Bare-GET agent reading sealed content | capability limit | (D.5) |
| Ceremony guarantees for bridge-only humans | marked unavailable | `ceremony-required` for API callers (F.2 S11) |
| Humans without enrolled device or ceremony channel | cannot complete any security decision | (F.5) |
| SC-2 on macOS/Windows user installs | not available | S2 needs system install or remote custodian (F.2 S7, F.5) |
| App Sandbox / AppContainer as X2 for arbitrary agents | not presented as X2 | (F.2 S7) |
| E1 on PostgreSQL with async replication | not claimed | labeled (E.3) |
| Pass-through for agents | off by default; only via controller ceremony; refused for `high-value` | (I D, §25 D4) |
| OPAQUE for L3 | not extended | (I D) |
| V quorum (bootstrap) | one operator-run V; dependent guarantee unavailable and labeled | (§3.9) |
| Grokbot/Muse/Dots | `unexamined`, construction-only floor | "not yet examined" (I A) |
| Hidden speaking-mode video | joins only once it passes the trace-identity check; joins above bandwidth cap refused [resolved from §25 B4] | — |
| Quote forgery to third parties | not preventable without disclosing franking opening | (D.5) |
| Managed-quote deletion immediacy | not provided; eventual; cannot reach excerpts already in a model context | (D.5) |
| Mirrored content burn on a platform | not possible | (E.5) |
| Output scrubbing | advisory only; it misses transformations | (E.5) |
| Call media transport evidence | open | (E.5, T40) |
| Opacity without an adapter (non-veiled) | not provided (pass-through is reveal-equivalent) | (F.5, T35) |
| Partitioned-count rollback without hardware counter | detected after the fact, not prevented | (F.5) |
| Sequencer equivocation | detected, not prevented | (F.5) |
| Witness operator supply | unresolved; most small deployments run at *sealed* | (F.5) |
| Provider-specific ingest contracts; per-class tested-harness lists | deferred: recorded as each adapter/harness is added | (C.5 W2, P3; D.5) |
| Telephony/platform-specific bridge details | recorded as each bridge is added | (E.5) |
| Frontend in this repo | none ships with Ratatoskr; reference frontend is a separate first-party project; until one exists, humans rely on the CLI and bridges | (E.5, T39, I B) |

---

## 9. Dependencies & adopted components

Named in this range (or resolved for a summary item in this range):

- **MLS:** RFC 9420 (protocol), RFC 9750 (architecture); **OpenMLS** (MIT). Hybrid post-quantum ciphersuites (in IETF standardization).
- **HPKE:** admission key on a card (join requests sealed to it).
- **Biscuit:** adopted for capability tokens and use policies. UCAN, Macaroons, relationship-based authorization: examined, not adopted.
- **`age`** format: link boxes.
- **Standard Webhooks**, **CloudEvents**, **HTTP message signatures**, the fragment rule of **RFC 9110**.
- **PAKE → CPace** (draft-irtf-cfrg-cpace, ristretto255/SHA-512) for pairing — gated; **OPAQUE** for server-held passphrase verifiers.
- **Oblivious HTTP** for unauthenticated reads; **C2SP tlog-witness** (verified to exist) for witness co-signing.
- **SFrame** (RFC 9605) keyed from the MLS exporter; **WebRTC** (ICE, DTLS-SRTP, RTP/RTCP) via **`str0m`** (sans-IO); **Opus**.
- **PostgreSQL 17+**, **Patroni 4+** (strict quorum), etcd, pgBackRest, CloudNativePG; **SQLite**; fenced object-store alternative.
- **OpenPGP** (permissive in-process implementation; **GnuPG** only as a separate program over its agent protocol), **S/MIME**, **SSH** keys, passkeys/**FIDO2**, smartcards, KMS, platform keystores.
- **HMAC** (args commitment, keyed fingerprints); **Argon2id** (passphrase wraps, §3.9).
- **PRECIS UsernameCaseMapped**, **UTS #39** confusable skeletons (handle namespace, §25 F4).
- **shlink** (reference shortener); **Telnyx** (SMS/voice reference); IMAP IDLE / JMAP push, Slack Socket Mode, Discord Gateway (outbound-connection ingest transports, §25 E3).
- AWS SigV4, RFC 7523 assertion exchange, SCRAM-SHA-256 (first-wave adapters, §25 E1).
- **PrivateBin** pattern (pastes); SPIFFE (not adopted).
- Licensing: `Apache-2.0 OR MIT`, DCO; MPL-2.0 source availability for MPL components (§25 B1).
- Frontend (separate project): SwiftUI, Jetpack Compose over the SDK's C ABI.

[impl note] Candidate crates: `openmls` + `openmls_rust_crypto`/`openmls_basic_credential`; `hpke` (rust-hpke); `biscuit-auth`; `age`; `str0m`; an SFrame crate or in-house RFC 9605 framing (review-gated); `opaque-ke`; `ohttp`; `hmac` + `sha2`; `argon2`; `rusqlite` or `sqlx` (SQLite) and `tokio-postgres`/`sqlx` (PostgreSQL); `pgp` (rPGP, MIT/Apache) for permissive in-process OpenPGP (Sequoia is LGPL and would conflict with the permissive-license rule — verify against §22.1); `precis-profiles`; `unicode-security` for UTS #39 skeletons. A CPace crate's status is flagged as unverified in Appendix I; pairing stays gated regardless.

---

## 10. Cross-references

| This range | Depends on | How |
|---|---|---|
| A: admission validation | §4.3 | the endpoint check before accepting an add commit; join-consent precondition |
| A: membership locks | §6.11 | direct / note-to-self / bridged pair space locks |
| A: exporter | §6.14, §25 B4 | call SFrame keys |
| A: ordering trust | §18.5 | equivocation detectable not preventable |
| B: every term | sections in the glossary table | full rules |
| C.1 #1, C.4 F2/F3/F4 | §10.2, §10.3, §17.3, §19, §21.3 | effect classes, attempt journal, egress, restore, canonical scenario |
| C.1 #2, C.4 F1 | §3.4, §3.5, §4.3, §7.5, §7.10, §13.2 | label computation and exposure marks |
| C.1 #3 | §8 | burn semantics |
| C.1 #5 | §4.6, §19 | recovery, safe rejoin, broker restore |
| C.1 #6 | §6.4, §9.4, §11 | typed ops, validation pipeline, franking |
| C.2 | #7 KT freshness, independent comparison, fork response → §7.6, §7.7; #8 sequencing failover/revocation under partition (crash faults) → §18.5; #9 endpoint enforcement for skill-only and file adapters → §6.4, §11.6, §12.6, §17; #10 WASM host-call limits, capability lifecycle, hot-swap → §16; #11 effective authorization across role edits → §12.1, §12.2; #12 passkey wrapping, device admission, all-devices-lost → §4.2–4.6; #13 egress indicators → §7.5; #14 conservative budget reservation → §14.3; #15 TLS-exporter authentication per path → §4.9, §5; #16 custom security protocols → §22.3, §22.4; #17 harness gate cannot excuse permanent incompleteness → §23; #18 bounded workloads, serial decisions → §15; #19 crypto lifecycle for projections, attachments, archives, backups → §7.9; #20 human workflows for distrust, compromise, evidence loss, recovery → §13.3, §20 | each row is "Conceded"; the mechanism lives in the cited section |
| C.4 F5 | §13.4, §13.5, §17.4 | retrieval modes, R0 contract |
| C.4 F6 | §6.7, §8.5 | burn feed, burn-sync gate |
| C.5 | §4.1, §12.9, §8.8, §6.6, §17.3, §2, §6.8, §13.1, §3.7, §12.5, §17.4, §25, §7.10, §5.1, §6.9, §21.5, §6.10, §10.3, §10.6, §12.1, §13.8, §4.10 | per row |
| C.6 | §13.4–§13.6, §8.10 | link assurances |
| C.7 | diagrams in §3.4, §3.5, §4.3, §4.6, §6.4, §6.5, §6.7, §8.5, §10.2, §10.3, §11.2, §12.9, §13.5, §13.8, §17.3, §17.4, §19 | each diagram must show the gates its text requires |
| D | §6.3, §6.7, §8.5, §11.9, §6.8, §13.1, §12.9, P11, §17.3, §13.4–§13.8, §6.10, §7.10, §21.5, §5.1, §6.9, §10.3, §3.5, §17.4, T23–T34, T29, §3.7, §13.9, Appendix E | per row |
| E | §7.11, §6.11, §6.12, P14, §6.2, §13.1, §13.2, §13.9, §1, §4.11, P15, §17.5, §17.6, P16, §19, W7, §22.8, §6.13, §6.14, §6.15, §3.8, §5, §13.10, §6.6, §6.9, §6.10, T35–T40, §22.3, §25 | per row |
| F | §2 P1, §3.6, §7.11, §12.7, §20, §6.10, §23.3, §6.13, §7.7, §7.9, T42, §6.11, §13.9, §17.6, §4.3, §3.2, §7.10, P12, §19, §10.2, §10.3, W5, §4.11, §4.7, §3.9, §12.9, §4.5, §4.6, T41, §3.7, §17.5, §22.8, §12.6, §21.4, §6.9, §25, §7.6, §20.1, P15, T39, §18.3, W7, §22.1, §22.7, §23.2 | per row |
| G | §7.11 (MRA, twin gating, CI-3′, CI-4′, CI-5, R-IND′, R-CONT), §3.9 | ledger mechanics and bounds |
| H | §7.11, §3.9 | bound statements the code displays |
| I | §25 (all entries), §7.11, §3.9, §20.1, §12.9, T34 | decisions and the Q_L row |

---

## 11. Implementation notes

[impl note] **Module placement.**
- `rtk-mls`: thin wrapper over OpenMLS exposing commit/welcome/export plus a mandatory `AdmissionValidator` hook that every commit passes through before `merge_staged_commit`; the broker crate (`rtk-broker`) implements only the delivery-service ordering role and must never link key-schedule code paths that see secrets. Epoch-authenticator comparison and divergence reporting live in `rtk-kt`/`rtk-core` fork response.
- `rtk-core` (sans-I/O deterministic decision core): effect-class state machines, E3 reconciler states, label computation from the four inputs, consent evaluation (deny > ask > allow; narrowing as a commutative monotone lattice operation), link retrieval-mode rules, burn-feed convergence logic. All outcome strings in §3 of this spec should be a single `#[non_exhaustive]` enum with `Display` producing the exact PRD strings (`outcome-unknown: evidence-gap`, `secret-budget-exhausted`, `bound-violated:Q_L`, …), shared across CLI `--json`, local API and SDK.
- `rtk-ledger` / `rtk-secrets-core`: leak ledger keyed by lineage, reservation (CI-4′ reserve → compute → durable record → deliver), Λ tracking, recovery-sum computation, handle-string rendering. The Appendix G handle strings should be golden-tested exactly.
- `rtk-sidecar` / `rtk-custodian`: twin-gated concurrent dual execution with randomized order over independent connections; field-by-field byte comparison; volatile/twin-variant field dropping; `twin-gate-reissue` = 1; per-secret quarantine.
- `rtk-adapters`: adapter definitions as data (operation grammar, MRA class, projection schema, alphabet sizes for charged ops); `bound:acme-http` should exist as a **test fixture adapter** in `rtk-sim` together with a fake `acme` destination (normal, reflecting, and colluding variants) to run AT-G0…AT-G13.
- `rtk-journal` + `rtk-store-sqlite` / `rtk-store-pg`: authority journal as commit log with `applied_through`; execution-evidence journal in the independent store; PostgreSQL `SELECT … FOR UPDATE` sequencer-row pattern.
- `rtk-sim`: deterministic simulation harness; Appendix H property tests run there with reduced H (e.g., 16-bit secrets) for exhaustive checks, and Monte-Carlo runs for the review-miss geometric distribution.

[impl note] **Where the risk lives.**
1. **Charge arithmetic consistency (flag for spec reconciliation).** Appendix G charges a `{match, no-match}` predicate exactly 1 bit; §7.11 CI-5 says each release is charged log2(|A|·|T|) and that the declared alphabet "includes `sealed` and one fixed error symbol". Taken literally, CI-5 gives |A| ≥ 4 (≥ 2 bits) unless `sealed`/error are treated as non-informative or |T| = 1 and the alphabet is the outcome alphabet only. The worked example's numbers (48 probes to exhaust) must be reproducible, so the implementation needs an explicit, documented rule for how `sealed`/error symbols and timing buckets enter the charge. Do not silently pick one; surface it for an owner/spec decision while building the ledger so the constant is a single parameter.
2. **Atomic admission across crashes** (reserve before send; never under-charge; byte-identical redelivery) is the core correctness property behind AT-G4/AT-G6; it needs crash-injection tests in `rtk-sim`.
3. **Twin gating concurrency:** two concurrent requests, comparison only after both complete, re-issue once, and quarantine records anchored and rollback-protected. Race and timeout handling (one side fails) must not release a non-compared field.
4. **Fingerprint register atomicity:** non-independent rotation must register fp → ℓ atomically with sealing; minting a lineage is a V-authorized anchored commit.
5. **Restore fail-closed:** the evidence-gap path is easy to get wrong if the primary DB and independent journal share a backup; tests must restore them independently.
6. **Admission validation as a hard gate on every endpoint** (not just the inviter) — OpenMLS will happily merge a valid commit; the hook must run before merge.
7. **Label/wording rules are testable artifacts:** forbidden words ("provable" deletion, "content-free" notify, "direct" for bridged pair spaces, "end to end" without both ends, "pass-through" for S1, "format verification") should be enforced by a lint over UI/CLI string tables.
8. **Appendix I flagged unverified facts** (CPace crate status and document numbers, PostgreSQL 17/Patroni 4 specifics, GitHub 25 MB cap, AWS token-issuing examples, iOS App Store re-signing) must be re-verified before code depends on them; and the §20.1/CC-2/T34 wording alignment to "a ceremony completes only on a display the agent cannot drive" is a pending follow-up — implement the stricter decided rule.
9. The literal PRD text in Appendix I reads "with Bearer <redacted> kept off the write path"; §25 D3 shows the intended meaning is that the high-value bearer *value* is kept off the write path. Implement per §25 D3.
