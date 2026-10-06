# 06 — Sealed secrets, part 1 (PRD §7.11, lines 1410–1612)

Source: `context/PRD.md` lines 1410–1612. Covers §7.11 from its heading through the first three bullets of the use-policy list under **Shape** (bound uses, contained uses, veiled uses). The rest of the use-policy list (relay, budget, expiry, reveal, acknowledgment), the "no raw sign/mac/decrypt" rule, the S1/S2/S3 carry table, and later §7.11 material are part 2 and are referenced here only where this range depends on them. Items marked **[impl note]** are this document's suggestions, not PRD requirements. Items marked **[xref]** are quoted from outside the range to resolve a definition.

## 1. Scope

This range defines how Ratatoskr lets an agent **use** or **relay** a credential (API token, database password, login, signing key) without the value ever entering the agent's context. It fixes the two-part guarantee (**containment**, enforced; **opacity**, enforced at the class each use states), the two execution classes (**mediated** through an egress sidecar and **veiled** inside a no-egress, no-persistent-write cell), the **use passport**, the five **mediated-response accounting** classes MRA-1…MRA-5 (including twin gating with its p_f bound, issuer-identifier release, per-secret vs adapter-wide reflection handling), the cell label **Λ** and its over-charging rule, routing of credential-bearing tools through `rtk run --secret`, the **quantitative opacity** machinery (per-lineage leak ledger, per-version budget L, lifetime cap Q_L, min-entropy H and its sources, Tiers H/M/L), cell construction and lifecycle (T-CELL, CI-1′, CI-2), lineage identity and the keyed fingerprint register (CI-3′, K_fp, N_import), budget slices, the closed list of charged observation classes C1–C4 (CI-5), atomic reserve-before-release commit (CI-4′) with durable delivery barrier and custodian fencing, lineage accounting (R-CONT), independence-mints-budget and death evidence (R-IND′), issuance and authority confinement (IP, ORP, AF1–AF5, quarantine closures, issuance protocol instances), the epoch invariant E-INV and V-set transitions, and the shape of a secret message (envelope, custodian key, handle, use policy bound/contained/veiled uses).

## 2. Entities & data

### 2.1 Sealed secret (message of kind `secret`)
- A **sealed secret** is a value an agent can **use** at a gate, or **relay** to another principal, **without the value entering its context**.
- Is a message of kind `secret`. Sealed body carries:
  - **secret envelope**: the value, HPKE-encrypted with the adopted HPKE to the **custodian keys** of the named recipients;
  - **use policy**: signed by the creator (a Biscuit token, §4.10).
- MLS encrypts the whole message as usual. A member that is not a named recipient, and every member's model, sees only the **handle** and the policy's **display fields**.

### 2.2 Custodian key
- A key class distinct from device keys.
- Certified by the device and published in the principal's KT device set together with the **custodian class** (§4.1, §7.6).
- Held by the custodian, **never by the agent process**.

### 2.3 Custodian
- [xref glossary] The component that holds secret-unwrap keys apart from the model and performs uses at the gate; custodian class SC-1 to SC-3 states how well it is separated (§7.11, §17.5).
- Validates use passports against the owner-signed policy; computes Λ; holds ledgers, slices, register entries; performs delivery into cells; performs custodian-initiated cleanup (revocation, probes, reconciliation).
- Each cell has one **custodian of record** (fencing, §2.17).

### 2.4 Handle (secret)
What the model sees. Fields:
- `secret:<id>`;
- display name;
- kind, one of: `token`, `password`, `login`, `ssh-key`, `signing-key`, `mac-key`, `decryption-key`, `certificate`, `opaque`;
- allowed uses with their class (MRA-1 to MRA-5 for mediated uses; veiled);
- budget remaining **as the custodian last knew it**;
- expiry;
- when any pass-through (MRA-4) use is allowed, the words *"reveal-equivalent if your agent tries."*
- The MRA admission class of every mediated use is **shown on the handle** (fixed at policy creation).
- Additional handle-visible labels named in this range: *"reviewed, not tested."* (MRA-3); *"mediated writes/twinless reads: reviewed, not tested (T-DNR)"* (MRA-3 without `charged`); *"the destination holds the value."* (MRA-5); the twin bound as the worst admissible field's p_f when not 2^-m; the Tier-L recovery bound N_try · 2^−H; the recovery sum and the count of unevidenced live values; *"probe-evidenced, not issuer-confirmed"* residual; *"authority possibly live"* (on lineages); the actual bound 2^(spent_ℓ − H_ℓ) when a guarantee is unavailable after downward H revision; the leak ledger (visible in the **handle panel**).
- Handles are **not secret to members**, and they **never cross a bridge** (§17.6).

### 2.5 Use policy (Biscuit token, creator-signed)
States (in-range part):
- **bound uses**, each `bound:⟨adapter-id⟩:⟨operation⟩`, with any parameter constraints the creator adds; a bound use may carry:
  - `charged` (every response charged at log2 of its alphabet);
  - for bearer reads, `twin:⟨twin-id⟩` (twin gating, MRA-2).
- **contained uses**, each with its destinations (exact origins, or exact executable digests with argument constraints):
  - `http-header` — a named header to an exact origin, with optional method and path-prefix constraint;
  - `http-basic`;
  - `form-fill` — a named field on an exact origin, through a mediated browser tool;
  - `env` or `file` — for one launched process;
  - `stdin`.
- **veiled uses**: `env`, `file`, or `stdin` for a named executable digest with argument constraints, executed in a no-egress, no-persistent-write cell; every release charged per observation class (C1–C4).
- [xref part 2, lines 1613–1617] relay (exact principals/roles, max relay depth); budget (mode `none`/`partitioned`/`sequenced`, use count, **rate** required for every contained use); expiry (always required); reveal (`never` default, `controller`, `human-recipient`); acknowledgment (`acknowledged: reveal-equivalent`, `acknowledged: reviewed-not-tested`, `accept-unevidenced-recovery`).
- Policy-level settings named in this range: a creator may **require `charged` mode for a secret** (all mediated responses under the ≤ Q_L bound); a creator may select `charged` for an MRA-3 operation; a deployment or creator may set **Q_L lower**.

### 2.6 Execution classes
- **Mediated**: agent's process holds a **per-run placeholder**; sends **credential-less typed operation requests** to the **egress sidecar**.
- **Veiled**: agent or third-party code that genuinely needs the value (env, file, stdin) runs in a **no-egress, no-persistent-write cell**; agent sees only a handle; release goes through the **declassifier**.
- Every use is mediated or veiled; the agent is **never both the author of the computation touching the secret and the reader of its outputs**.

### 2.7 Use passport
- Every use carries **caller-bound proof**: the **attested cell key signs** (request, nonce, policy clause, attestation).
- Validated by the custodian against the **owner-signed policy**. No ambient authority.
- [xref zero-trust table] single-use passport per use; custodian re-derives admission, charge, and Λ every time; no cross-use caching beyond policy TTL.

### 2.8 Egress sidecar
- Builds each request from the operation's grammar.
- Pins destination identity (TLS, SNI, Host, IP; no redirects for mediated adapter uses).
- Injects the credential **only in declared positions**.
- Returns only allowlisted response fields.
- For E cells: provides a **local CA** the cell trusts for pinned origins; the cell's only route out.
- For twin gating: executes each request under both credentials concurrently, in randomized order, over independent connections, without metadata labelling which is primary; compares projections field by field.
- Scrubs the value and its listed encodings from responses (MRA-4).

### 2.9 Bound-use adapter and adapter admission record
- [xref glossary] Reviewed component that defines a bound use's operations, parameters, credential placement, projection, and **reflection declaration**.
- **Closed grammar** of method and path templates (for HTTP adapters); operations declared safe and idempotent or not.
- Each signing/MAC key bound to **one adapter domain**.
- Admission record may carry, per field:
  - **volatile** field declaration (server time, request identifiers);
  - **twin-variant** declaration (per-key metadata);
  - **declared identifier scheme**: reviewed, machine-checkable statement that the issuer assigns this field from a fixed value space structurally independent of the credential's secret part (e.g. "a monotonic integer", "one of <enumerated values>", "a server timestamp", "a UUIDv4"); plus the scheme's **secret-conditional capacity** (log2) where nonzero;
  - **compared** fields and their near-uniformity (collision entropy H2 ≥ m) status;
  - operation's p_f (worst admissible compared field) when not near-uniform.
- Declares enumerable authority types per issuer (for AF5).
- Declares issuance protocols for authority-minting operations.

### 2.10 MRA classes (fixed at policy creation, shown on handle)
| Class | Covers | Charging | Opacity |
|---|---|---|---|
| MRA-1 Key-bound | private key held by custodian; destination holds only public verification material (TLS client auth, asymmetric HTTP message signatures, SSH user auth, asymmetric JWT client assertions, DPoP) | not charged against key's lineage | **enforced**, by construction, no condition on destination |
| MRA-2 Bearer read, twin-gated | bearer/symmetric value destination holds (API keys, passwords, OAuth bearer tokens, HMAC keys e.g. AWS SigV4); closed-grammar adapter op declared safe and idempotent; distinct independent twin exists | match: released uncharged | **enforced, probabilistically bounded against a non-colluding, identity-blind destination** |
| MRA-3 Bearer write, or bearer read without a twin | closed-grammar op not safe to execute twice, or a read with no twin | projection released uncharged (unless `charged`) | **enforced-conditional** (T-DNR) |
| MRA-4 Pass-through | unchanged tool or the agent sends unrestricted method/path/query/body to a pinned origin; unprojected responses | — | containment **enforced**; opacity **not provided** |
| MRA-5 Colluding destination | destination whose operator acts against the secret, or is compromised; **not an admission class** — a condition any bearer use can enter | — | nothing local bounds it; empty for MRA-1 credentials |

Class notes (PRD wording, normative):
- PRD: "Every mediated use is admitted in one of five classes, fixed at policy creation and shown on the handle. MRA-5 is not an admission class: it is the condition a destination is in when it acts against the secret, and any bearer use can enter it." Responses are accounted by class (MRA-1 to MRA-5).
- **MRA-3 condition (T-DNR):** the destination computes no function of the credential beyond the authentication decision on that operation. **Assurance:** reviewed with the adapter and rehearsed against a reflecting fake (§21.2), but not tested in production; the handle says *"reviewed, not tested."* `charged` mode bounds the operation structurally but suits low-volume use only.
- **MRA-4:** a pass-through use is an unrestricted request surface at a pinned origin with unprojected responses; a destination that reflects, echoes, or compares the credential on any path the agent can reach gives the value to the agent. Pass-through is reveal-equivalent against an agent that tries.
- **MRA-5:** the destination holds any bearer or symmetric value it was sent and can disclose it to anyone, including the agent, by any channel.

### 2.11 Twin
- A second credential of the **same principal** with **identical issuer-enforced scope** and a **distinct value**.
- Its keyed fingerprint differs from the primary's; registered to its **own lineage** (CI-3′).
- Obtained at `generate`/`exchange` as an independently sampled value, or at `import` with issuer evidence of independent minting.
- Referenced from policy as `twin:⟨twin-id⟩`.
- **Projection f and p_f.** Let **f** be the adapter-fixed deterministic projection the destination returns on a request; for a credential pair, **p_f = Pr[f(primary) = f(twin)]**, over the credentials' independent secret parts. **H2(f)** is f's collision entropy over independent credentials. The always-valid bound is p_f; the **2^-m** headline is the near-uniform special case (H2(f) ≥ m, i.e. near-uniform on an alphabet of size ≥ 2^m, in which case p_f ≤ 2^-m) — in practice a verbatim echo or an injective/near-injective full-length transform of the secret part (Appendix H, D1).

### 2.12 Quarantine records
- Records of reflection quarantine (per-secret drops/reclassification, adapter-wide quarantine). Are **ledger state**, **anchored and rollback-protected** like the leak ledger.
- Hold ℓ, never fingerprints.

### 2.13 Lineage ℓ and leak ledger
- **Lineage ℓ**: opaque identifier; every secret version belongs to exactly one.
- **Per-lineage leak ledger**: records bits released; **monotone, signed, visible in the handle panel**.
- Per-lineage quantities:
  - **H_ℓ**: the lowest H of any version ever registered to ℓ.
  - **L_ℓ** = max(0, min(48, H_ℓ − M)).
  - **Q_L**: lineage lifetime cap, Q_L ≤ L_ℓ; settable lower, never higher; never rises during a lineage's life.
  - **spent_ℓ**: bits spent.
  - open reservations; unspent slices.
- Per version: **H** (lower bound on min-entropy of the secret part conditional on everything public: prefixes, embedded identifiers, checksums, documented format); per-version budget **L = max(0, min(48, H − M))**; fingerprint; authority slot (attribute of versions, not of lineage key); spent_v.

### 2.14 Keyed fingerprint and fingerprint register
- fp(v) = HMAC(K_fp, v). **K_fp** held only by the deployment's custodians, never exported.
- **Fingerprint register**: one per deployment; append-only; sequenced; maps fp → ℓ; a fingerprint maps to exactly one ℓ forever; rollback-protected exactly as the leak ledger (anchored to V's current epoch under V-at-commit, bound to hardware monotonic counter where one exists).
- **Import submission state**: every cross-register submission enters one uniform **imported, pending-activation** state with one uniform acknowledgment.
- **N_import** budget: deployment-global, per epoch.

### 2.15 Budget slices / spend register
- **partitioned** (default): slices, each held by exactly one custodian; a relay durably reduces the relayer's slice before it emits the child; the child version carries ℓ.
- **sequenced**: one ledger, spent through a **spend register**.

### 2.16 Cells
- **L cell** (veiled): fresh hardware-virtualized cell; no network device; no shared filesystem; no inherited descriptors; no memory shared with any other cell; fixed CPU and memory allotment; one channel to the custodian (veiled-value delivery in, declassification requests out); destroyed at end of its run budget; runs on cores not shared with E cells.
- **E cell**: runs an unchanged credential-bearing tool; env var holds a per-run placeholder; only route out is the sidecar; trusts the sidecar's local CA for pinned origins.
- **Cell label Λ(cell)**: set of lineages the custodian has delivered into that cell instance since its last clean start; monotone; clears only on full cell-state destruction; computed by the custodian, not tagged by the cell.
- **declared release need** of a cell (used in `cell-would-seal` checks).
- **completion symbol** from a declared set, emitted at the scheduled time (C4).
- **custodian of record** and **current fencing token** (in the anchored head).
- **open release transaction** record (durable, anchored): release id L, barrier flag, Λ snapshot at reserve, reservation, current fencing token.

### 2.17 Release record (S_C) and logical release L
- **Logical release identifier L**: stable; keys a single linearizable record.
- **S_C record** for L: CONSUMED, the debit, and the sealed observable bytes.
- **t_release**: the instant the observable for L is finalized.
- At most one CONSUME per L; one commitment per L enforced by V.

### 2.18 Charged observation classes (closed list)
- **C1** declassifier output.
- **C2** deliberately admitted credential-predicate results leaving the cell.
- **C3** issuance-bound phase enums.
- **C4** sidecar timing/error observables (bounded), including cell completion.
- Released observable (CI-5): symbol from declared alphabet **A** (which includes `sealed` and one fixed error symbol) plus its **timing bucket** from **T**.

### 2.19 Death evidence (for frozen lineages), decreasing strength
1. **issuer-enforced expiry has passed** (conclusive, destination-independent);
2. **issuer-confirmed revocation** via an authenticated issuer API attesting revocation at the issuer (conclusive);
3. **consistent authenticated rejection at every pinned destination over the issuer's documented propagation bound** (evidences death **only against non-colluding destinations** — a probe-distinguishing destination is colluding, MRA-5; **provisional**, held as residual labelled *"probe-evidenced, not issuer-confirmed"*, disclosed on the handle).
- Not evidence: an issuer's **unauthenticated** statement — recorded as "claimed revoked", retires nothing (T-REVOKE).

### 2.20 Slot recovery state
- **recovery sum** per slot: Σ_live 2^(spent_v − H_v).
- **count of unevidenced live values** per slot, capped by `unevidenced-live-values-per-slot`.

### 2.21 Issuance protocol (IP) and closures
- **Issuance protocol**: finite state machine declared by every operation that can create or deliver authority: states, terminal states, every handle type emitted, every operation capable of retrieving the authority (immediate, poll, pagination, artifact download, callback, recovery).
- **Creation record**: stays open until terminal completion.
- **Quarantine closure C(record)**: collects every handle the protocol emits; schema-unknown fields are handles by default; equivalence class (merge on consumption).
- **Permanent quarantine ledger**: holds closures until authority confirmed revoked.
- **Issuance protocol instance**: admitted by a passport; **intent record** naming the instance, the issuer, and a client-chosen idempotency key (where the issuer supports one).
- **Authority ceiling**: the credential's issuer-enforced scope, shown in the policy.

### 2.22 Epochs, leases, authorizations (E-INV)
- **Epoch**: pair **(config-id, counter)**; config-id names the exact V-set membership (collision-resistant hash of membership for successor); totally ordered lexicographically; no two configurations share a current epoch.
- **Lease**: names a V-epoch; valid while e_start ≤ e_current < e_start + TTL_epochs.
- **One-shot V authorization**: names V's (config-id, counter); redeemed at most once.
- **Freshness head**: names a V-epoch.
- **(epoch, time) beacons**: signed by V when a trusted clock exists.
- **`transition-begin`** record: names exact successor config-id and the digest it will hand over.
- **State digest**: leak-ledger, revocation, policy, S_C heads, complete authorization-redemption set, as of `transition-begin`.

### 2.23 V (verifier)
- [xref glossary] Attestation verifier, freshness anchor, epoch source, and per-commit authorizer for the secret machinery.

## 3. Typed operations

Outcome strings are exact PRD strings. "Refused" without a string means the PRD names no exact string; see §8 for [impl note] on choosing one from §6.5's vocabulary.

### 3.1 Secret creation / value arrival: `generate`, `exchange`, `import`
- Inputs: value source; for `import` the creator's H declaration; for twins, issuer evidence of independent minting.
- H assignment:
  - `generate`: the generator's output min-entropy, exactly.
  - `exchange`: issuer's documented format, checked against the custodian's estimate.
  - `import`: H = min(creator's declaration, custodian's estimate); creator can lower, never raise above estimate. Estimate conservative: human-chosen values dictionary- and pattern-based; tokens length × alphabet after stripping recognized public structure.
  - Unknown or unestimable: Tier L.
- Registration (CI-3′): version usable only after its registration is sequenced:
  - fp already registered → version joins that ℓ (whatever slot or custodian);
  - else if non-independent rotation of a version in ℓ → fp registered to ℓ atomically with sealing;
  - else → new ℓ minted (only through the anchored, V-authorized write that registers its fingerprint).
- `import` of Tier-L value (H < M) → **register-isolated**: mints per-principal lineage; never cross-matched; activates identically whether or not another principal holds the same value.
- `import` of H ≥ M value may join the cross-principal register; counts against **N_import**; enters **imported, pending-activation** with one uniform acknowledgment; usability only by a **separate authorization ceremony** gated on submitter's admission and entropy, not on the collision bit.
- Import and replacement are **creator-authenticated ceremonies**; a use-right holder cannot submit candidate values.
- Outcomes: registered/joined ℓ; minted ℓ; refused registration for a non-independent version with H < spent_ℓ + M (may enter only as an independent replacement, R-IND′); custodian **halts** if register state rolled back below anchored head.

### 3.2 Arm twin gating (policy `twin:⟨twin-id⟩` on a bearer read)
- Preconditions: twin is distinct and independent.
- Outcomes:
  - `twin-not-distinct` — pair's fingerprints equal, or their lineages coincide.
  - `twin-not-independent` — imported pair carries no issuer evidence of independent minting.
  - Without a distinct independent twin the use is never labeled twin-gated; it falls to MRA-3 and no twin bound is claimed.

### 3.3 Mediated use (bound use) — `bound:⟨adapter-id⟩:⟨operation⟩`
- Input: credential-less typed operation request from agent process (holding placeholder) + use passport.
- Preconditions: passport valid (caller-bound proof over request, nonce, policy clause, attestation; owner-signed policy); operation in adapter closed grammar; parameter constraints satisfied; destination pinned.
- Sidecar: builds request from grammar; pins TLS/SNI/Host/IP; no redirects; injects credential in declared positions only; returns allowlisted fields; accounts response by MRA class.
- MRA-1: gate constructs the entire signed object, binding audience, nonce, expiry, method, payload; no raw-signing or agent-controlled-serialization surface (such a surface is not MRA-1).
- Outcomes named: success projection; `secret-use-denied: outside adapter` (requests outside closed grammar, in E-cell routing context); `cell-would-seal` (non-certified output into a cell whose ℓ remaining budget < declared release need); `sealed` (insufficient budget for charged release; operation dropped to `sealed`/MRA-3 after persistent twin mismatch).

### 3.4 Twin-gated release (MRA-2)
- Execute request under primary and twin concurrently (randomized order, independent connections, no role metadata).
- Compare projections field by field.
- Field release rules:
  1. A field reaches the cell only if it was compared and matched byte-for-byte.
  2. Exempt-from-comparison ⇒ dropped from released projection; never returned.
  3. Volatile fields (adapter-declared: server time, request identifiers) — dropped.
  4. Twin-variant fields (per-key metadata) — dropped.
  5. A field derived from the secret (e.g. "last eight characters" hint) — always dropped.
  6. A field that legitimately differs between twins — dropped by default; released only with a **declared identifier scheme** in the adapter admission record and only if the value conforms to the scheme's form and value space (non-conforming → dropped).
  7. A scheme whose value space can still encode secret bits — released only if charged against ℓ at log2 of the scheme's secret-conditional capacity (refused when ℓ's budget cannot cover it).
  8. A field the sidecar can recompute independently from non-secret inputs, or a small enumeration — negligible capacity, released uncharged.
  9. A per-response identifier not covered by a declared reviewed scheme — dropped, or operation reclassified MRA-3.
  10. No per-response signature over the response body is ever accepted as a release condition.
- Match → primary's projection released, uncharged.
- Differ → pair re-issued once (`twin-gate-reissue` = 1). Persistent mismatch → automatic per-secret response (always):
  - reclassify that field twin-variant; drop it for that secret and its twin;
  - drop operation to `sealed`/MRA-3 for that secret;
  - record `orp-reflection-suspected`;
  - raise the operation for adapter review;
  - charge **one bit against both lineages**;
  - tell that secret's creator to rotate at the source.

### 3.5 Adapter-wide reflection escalation (`orp-reflection-detected`)
- Never automatic. Requires: per-secret mismatch reproduced across **at least two independent principals**, plus a **baseline control**: compare suspect field's divergence within the twin pair against its divergence across many independent principals' pairs.
- Outcomes:
  - divergence explained by a small recurring per-key alphabet seen across the baseline → **benign per-key variance**: field predeclared twin-variant and dropped on that adapter; no adapter-wide quarantine.
  - **value-rotation discriminator** (where custodian can mint a fresh independent value for the same identity): field changes when only the value changed → reflection → adapter-wide quarantine (`orp-reflection-detected`) correct; field unchanged → benign, dropped, no adapter-wide action.
  - no discriminating signal → per-secret outcome already taken + **human adapter-review alarm**; never automatic adapter-wide quarantine.
- The swap test (field follows primary/twin swap) does **not** prove reflection.

### 3.6 MRA-3 use
- Returns declared outcome enumeration and identifiers the issuer assigns independently of the secret; twinless reads also return allowlisted fields; released uncharged.
- `charged` alternative: every response charged at log2 of full projected alphabet.
- Granting MRA-3 use to an agent needs creator's `acknowledged: reviewed-not-tested`.

### 3.7 MRA-4 pass-through use
- Sidecar: substitutes credential only in declared positions, only toward pinned origin; strips placeholders and credentials from requests to any other origin, including redirect targets; scrubs value and listed encodings from responses.
- Granting to an agent requires creator's signed `acknowledged: reveal-equivalent`; labeled in those words.
- Upgrade: reviewed path allowlist + reviewed non-reflection declaration for that surface → MRA-3 for that surface; an adapter moves it to MRA-2 or MRA-3.

### 3.8 `rtk run --secret API_KEY=secret:<id>@<adapter|origin> -- <cmd> <args…>`
- Runs a credential-bearing tool unchanged in an E cell. Variable holds a per-run placeholder.
- Adapter present (MRA-1 to MRA-3): sidecar admits only adapter's closed grammar; requests outside fail `secret-use-denied: outside adapter`; responses projected to the schema the tool needs; opacity of the class.
- No adapter (MRA-4): credential substituted in declared position toward pinned origin; every other request allowed; responses unprojected after scrubbing; contained; reveal-equivalent; creator acknowledges; handle states it.
- Redirects: to pinned origin → followed with re-injection; to any other origin → returned to the tool; credential and placeholder stripped from every follow-up request.

### 3.9 Veiled run / deliver veiled value into a cell
- Precondition (pre-delivery check): refuse `cell-would-seal` if Λ after delivery would include a lineage whose remaining budget is below the cell's declared release need.
- Precondition: no open release transaction barrier on the cell (delivery requested during barrier is queued until after step 3).
- Precondition (fencing): delivery is a CAS that proceeds only if head's current token equals presented token.
- Tier-L lineage + veiled use whose output agent reads → `secret-budget-zero-veiled-refused`.
- Tier M at H = M (L = 0) → veiled declassification refused (string: same refusal [impl note]).
- Effect: Λ(cell) ∪= {ℓ}.

### 3.10 Charged release (C1 declassify, C2 predicate, C3 phase enum, C4 observable; `charged` mediated)
- CI-4′ steps for logical release L:
  1. reserve full worst-case charge against every lineage in Λ(t_release), durably (open release transaction: L, barrier flag, Λ snapshot, reservation, fencing token);
  2. compute the observable;
  3. one durable, anchored write: CONSUMED, debit, sealed observable bytes in L's S_C record;
  4. deliver.
- Any ledger lacking capacity → emit only the predeclared constant `sealed`; real observation never computed.
- Retry/adoption of L → exactly the stored bytes, never charged again.
- Retry recomputes against stored Λ snapshot; if actual Λ grew beyond snapshot → abort the reservation rather than commit.
- Rolled-back record below anchored head → custodian **halts** rather than recomputing.
- Charge per release = log2(|A|·|T|).

### 3.11 Custodian takeover (fencing)
- CAS advancing cell's current token t → t′ > t on the anchored, linearizable head. A lease token from V confers no authority until written into the head by CAS.
- Partitioned V → no takeover (fail-closed).

### 3.12 Rotation, resealing, relay, re-import (R-CONT)
- Never mint budget; non-independent rotation keeps lineage and spent bits.
- Relay (partitioned): durably reduce relayer's slice before emitting child; child carries ℓ.

### 3.13 Independent replacement (R-IND′)
- Fresh ℓ with fresh Q_L iff value is custodian-generated or issuer-minted under T-AF, and its fingerprint is unregistered. Revocation of old value not a precondition.
- Old lineage frozen (none of its versions used again); stays in slot recovery sum until death evidenced.
- Cap: if count of unevidenced live values would exceed `unevidenced-live-values-per-slot` → replacement refused unless creator acknowledges with `accept-unevidenced-recovery` (creator-signed).
- Use of the current value is never blocked.

### 3.14 Death-evidence probe / issuer revocation check
- Probes on same endpoints and usage patterns as ordinary traffic, randomized timing.
- Custodian-initiated cleanup: releases nothing to any cell; never charged; never blocked by exhausted ledger.

### 3.15 Lower H_ℓ / downward revision of registered H / lower Q_L
- Lowering H_ℓ → pauses ℓ's charged releases with `bound-violated:Q_L` until open reservations resolve and unspent slices shrink to the new cap.
- Downward revision of a registered H below spent_ℓ + M → ℓ's guarantee **unavailable** (§3.2), labels withdrawn, handle shows actual bound 2^(spent_ℓ − H_ℓ).
- Setting Q_L higher → not permitted (Q_L never rises).

### 3.16 Issuance protocol instance (authority-minting operation)
- Passport admits an instance, not a step.
- Before first step: durably write intent record (instance, issuer, idempotency key where supported).
- Continuation steps (polling, retrieval, sealing, confirmation) custodian-internal; no fresh passport.
- Each step re-checks policy freshness; cached evaluation expiry means "re-validate", not "revoked".
- Policy revoked or narrowed → **abort-and-revoke**: go only far enough to seal created authority into closure, revoke it, record `issuance-aborted` (one charged C3 symbol).
- Retry after unknown outcome → reconcile with issuer first (enumeration, or lookup by idempotency key); never re-issue blindly.
- Issuer with neither enumeration nor idempotency keys → protocol labeled *"orphan possible"*; **refused** if the minted authority does not expire.
- Agent-initiated operations targeting a closure are issuance-bound: response only to sidecar; cell sees a phase enum (C3, charged).

### 3.17 AF5 diff (amplification detection)
- Custodian diffs issuer-side authority sets (authenticators, grants, memberships) against what the gate created, at least every `orp-monitor-cadence`. Only adapter-declared enumerable authority types.

### 3.18 Adapter / operation admission (ORP review)
- Each operation reviewed against ORP (a) no-credential-predicate, (b) non-amplification (operation plus arguments), (c) exfiltration-relevant side effects. Review is verified, not enforced.
  - **(a) no-credential-predicate** — no observable outcome depends on credential bits beyond the authentication decision.
  - **(b) non-amplification** — no operation creates, registers, exports, broadens, or delegates authentication authority except gate-confined, judged on operation *plus arguments*.
  - **(c) exfiltration-relevant side effects** — the operation cannot cause the destination to send, store publicly, or execute anything carrying authenticated data to a party outside the gate.
- Operation review is fallible (T4); misclassification is handled per class, each class stating its detection mechanism, latency, and blast radius (the ORP misclassification table in §6); where no in-band detection exists, the residual is named.
- Identifier schemes and per-field declarations are fixed in the same admission review that admits the operation grammar.
- Unclassified operations refused by default (AF4).
- IP whose issuer offers only coarse account-wide authenticators → **refused**.
- IP that can mint non-enumerable or irrevocable authority → admitted only with a human ceremony per use.

### 3.19 Commit (V-at-commit)
- Valid only if authorization names V's current (config-id, counter) and is unredeemed; each authorization redeemed at most once.
- Partitioned V → no commits (fail closed, availability loss only).
- Without trusted clock → every commit requires V online.

### 3.20 V-set change (`transition-begin` → digest → adopt and resume)
1. Freeze: old quorum commits single `transition-begin` (successor config-id hash + digest), anchored under current (old-config-id, counter), co-signed by k-of-n release witnesses. After durable: old set authorizes no further commits; unredeemed old-config authorizations marked expired.
2. Equivocation detection: two conflicting `transition-begin`s or any old-config commit after `transition-begin` = equivocation; observer **halts** (fail-closed).
3. Digest: custodian signs state digest (leak-ledger, revocation, policy, S_C heads, complete authorization-redemption set), authorized by old quorum.
4. Adopt and resume: each new V adopts digest as genesis under successor config-id, countersigns; new epoch (successor-config-id, 0) strictly succeeds every old epoch; old-config authorizations never valid under new epoch.

## 4. State machines

### 4.1 Mediated use class assignment
| From | Event | To |
|---|---|---|
| bearer read, twin armed | match on every compared field | MRA-2 release (uncharged) |
| MRA-2 | first mismatch | re-issue pair once |
| re-issue | match | MRA-2 release |
| re-issue | persistent mismatch | field twin-variant + dropped; op `sealed`/MRA-3 for that secret; `orp-reflection-suspected`; adapter review; 1 bit charged both lineages; rotate notice |
| bearer read, no distinct independent twin | — | MRA-3 |
| MRA-3 | creator selects `charged` | MRA-3 `charged` (log2 full alphabet per response) |
| MRA-4 | reviewed path allowlist + non-reflection declaration | MRA-3 for that surface |
| MRA-4 | adapter admitted | MRA-2 or MRA-3 |
| any bearer use | destination acts against secret / compromised | MRA-5 (condition, not admission) |

### 4.2 Adapter-wide reflection review
`per-secret suspected` → (reproduced across ≥ 2 independent principals + baseline control) → one of: `benign per-key variance` (field predeclared twin-variant on adapter) | `reflection` via value-rotation discriminator (`orp-reflection-detected`, adapter-wide quarantine) | `undetermined` (per-secret outcome + human adapter-review alarm).

### 4.3 Lineage tier by H (per version / ℓ)
| Tier | Condition | L / Q_L | Allowed |
|---|---|---|---|
| H | H ≥ M + 48 | L = 48 | every use class |
| M | M ≤ H < M + 48 | L = H − M | veiled declassification while spent_ℓ < Q_L; at H = M, L = 0 → veiled declassification refused; crypto-adapter outputs available at any H in tier |
| L | H < M | L = Q_L = 0 | see §5 Tier-L rules |

### 4.4 Lineage lifecycle
`minted` (via anchored V-authorized register write) → `active` (charged releases against Q_L) → [H_ℓ lowered] `paused` (`bound-violated:Q_L`, until open reservations resolve and unspent slices shrink) → `active` | [registered H revised below spent_ℓ + M] `guarantee-unavailable` (labels withdrawn; handle shows 2^(spent_ℓ − H_ℓ)) | [independent replacement R-IND′] `frozen` (in recovery sum) → `provisionally-dead` (probe-evidenced, not issuer-confirmed; residual held) → `retired` (issuer expiry or issuer-confirmed revocation). An unauthenticated issuer statement → `claimed revoked`, no transition.

### 4.5 Import submission (cross-register)
`submitted` → `imported, pending-activation` (uniform ack, charges N_import) → `activated` (separate authorization ceremony gated on submitter's admission and entropy). Low-entropy (H < M) path: `submitted` → `register-isolated per-principal lineage`, no cross-match.

### 4.6 Cell lifecycle (CI-2, T-CELL)
`created` (fresh, one run) → `running` (Λ grows by deliveries) → `release barrier` (open release transaction; deliveries queued) → `running` → `destroyed` (end of run budget; Λ cleared only here). Never reused across Λ sets; never repurposed for a different lineage set.

### 4.7 Logical release L (CI-4′)
`(none)` → `RESERVED` (open release txn durable; barrier on) → `COMPUTED` → `CONSUMED` (debit + bytes durable, anchored) → `DELIVERED` (re-deliverable byte-identically, uncharged). Paths: `RESERVED` with insufficient capacity → emit `sealed`; crash between 1 and 3 → reservation stays charged, nothing delivered; retry with grown Λ → `ABORTED` (reservation aborted, not committed); record rolled back below anchor → custodian `HALTED`.

### 4.8 Custodian fencing token
`token t current` → CAS(t → t′ > t) → `token t′ current`. Delivery/commit: CAS(expected = presented token) succeeds only if equal; records naming the token head accepted.

### 4.9 Issuance protocol instance
`intent-written` → declared IP states … → `terminal`. Side paths: policy revoked/narrowed → `abort-and-revoke` (seal into closure, revoke, `issuance-aborted`); unknown outcome → `reconcile` (enumerate / idempotency lookup) → continue; issuer with neither → labeled *"orphan possible"* (refused if non-expiring authority).

### 4.10 Quarantine closure
`open` (records non-terminal or authority possibly live) → merges with any record consuming its handles → `terminal` when every record terminal and every emitted authority evidenced dead (revoked with evidence, or expired). Irrevocable and non-expiring → permanently `open`; lineages show *"authority possibly live."*

### 4.11 V regime
`regime(config-id C, counter n)` → `transition-begin` anchored → `frozen` (no further old commits; unredeemed authorizations expired) → `digest signed` → `adopted` under successor (C′, 0). Conflicting anchored records → `halt`.

## 5. Defaults & bounds

| Parameter | Default | Bound | Notes |
|---|---|---|---|
| M (residual-security margin) | 80 bits | [xref §3.9] at least 64 bits | security bound |
| L (per-version budget) | max(0, min(48, H − M)) | ≤ 48 | |
| L_ℓ | max(0, min(48, H_ℓ − M)) | ≤ 48 | H_ℓ = lowest H ever registered to ℓ |
| Q_L | L_ℓ (48 for Tier H at M = 80; H_ℓ − M for Tier M; 0 for Tier L) | ≤ L_ℓ; settable lower, never higher; never rises | |
| Tier H | H ≥ M + 48 | L = 48 | |
| Tier M | M ≤ H < M + 48 | L = H − M | |
| Tier L | H < M | L = Q_L = 0 | |
| N_try (whole-value candidate comparisons on Tier-L secret) | 5 | [xref §3.9] at most 10; per lineage lifetime | handle states recovery bound N_try · 2^−H |
| N_import | 20 per epoch | at most 100 | deployment-global; recovery ≤ N_import · 2^−H ≤ N_import · 2^−M |
| `unevidenced-live-values-per-slot` | 2 | at most 2 | slot recovery Σ 2^(spent−H) ≤ 2^(1−M) |
| `orp-monitor-cadence` | 5 minutes | at most 15 minutes | AF5 diff latency |
| twin re-issue on mismatch (`twin-gate-reissue`) | 1 (re-issued once) | [xref §3.9] at most 1 | |
| Twin comparison coverage | [xref §3.9] every call | every call; sampled = detection only, labeled MRA-3 | |
| Gate-minted authority lifetime (issuer supports expiry) | 24 hours | at most 7 days | §3.9 |
| Twin persistent-mismatch charge | 1 bit against both lineages | — | |
| Adapter-wide escalation threshold | per-secret mismatch reproduced across at least 2 independent principals + baseline control | — | |
| Issuer-identifier release charge | log2 of scheme's secret-conditional capacity | refused if ℓ budget cannot cover | |
| C1/C3/C4/predicates/`charged` charge | log2 of declared alphabet per release | — | CI-5: log2(\|A\|·\|T\|) |
| MRA-3 T-DNR breach | up to log2 of projected alphabet per call | — | |
| Twin bound | p_f per quarantinable operation; p_f^r over r successive releases; 2^-m iff H2(f) ≥ m | — | Appendix H D1 |
| Charged-channel recovery | expected ≤ 2^(Σc − H) ≤ 2^(Q_L − H_ℓ) ≤ 2^−M | — | Appendix H D2 |
| Per-lineage recovery via C1 | at most 2^(Q_L − H) | — | |
| Slot recovery | Σ_live 2^(spent − H) | — | |
| Recovery for Tier-L whole-value comparisons | N_try · 2^−H | — | |
| Aggregate cross-deployment exposure | ≤ n·Q_L | — | T-DEPLOY-FORK |
| Lease validity | e_start ≤ e_current < e_start + TTL_epochs | stricter of epoch and wall-time expiry when trusted clock | |
| New epoch after V-set change | (successor-config-id, 0) | strictly succeeds every old epoch | |
| Secret-use rate | [xref §3.9] none (creator states one) | required on every contained use; no upper bound | |
| Security-bound violation | [xref §3.9] guarantee unavailable; ops fail `bound-violated:⟨parameter⟩` | | |

## 6. Invariants & MUST rules

**Guarantee and execution classes**
1. A sealed secret's value never enters the agent's context by accident (**containment**, enforced).
2. An agent holding a use right that tries to extract a live credential learns at most a bounded number of bits (**opacity**), at the enforcement class each use class states.
3. No use form (header, basic credentials, form field, env var, file, stdin) is inherently reveal-equivalent; each can be used opaquely, mediated through an adapter or veiled.
4. A **pass-through** use is reveal-equivalent against an agent that tries, needs the creator's signed acknowledgment, and is labeled (MRA-4).
5. Every use is mediated or veiled.
6. The agent is never both the author of the computation touching the secret and the reader of its outputs.
7. In mediated use the agent's process holds only a per-run placeholder and sends credential-less typed operation requests.
8. The sidecar builds each request from the operation's grammar, pins destination identity (TLS, SNI, Host, IP), follows no redirects, injects the credential only in declared positions, and returns only allowlisted response fields.
9. Signing and MAC credentials have no raw oracle; the gate constructs each object from typed fields; each key is bound to one adapter domain.
10. In veiled use, code needing the value runs in a no-egress, no-persistent-write cell; the agent sees only a handle; release goes through the declassifier and is charged per observation class against every lineage in Λ.
11. No cell ever holds a network-usable credential (**I-NOCRED**).
12. Every use carries a use passport (attested cell key signs request, nonce, policy clause, attestation) validated by the custodian against the owner-signed policy; there is no ambient authority.

**MRA**
13. Every mediated use is admitted in exactly one of MRA-1…MRA-4 admission classes, fixed at policy creation and shown on the handle; MRA-5 is not an admission class.
14. MRA-1 responses are not charged against the key's lineage.
15. For MRA-1 the gate constructs the entire signed object and binds audience, nonce, expiry, method, and payload; no raw-signing or agent-controlled-serialization surface is offered; a use offering one is not MRA-1.
16. A twin has identical issuer-enforced scope, a distinct value, a distinct keyed fingerprint, and its own lineage.
17. The custodian refuses to arm twin gating with `twin-not-distinct` when the fingerprints are equal or lineages coincide.
18. The custodian refuses to arm twin gating with `twin-not-independent` when an imported pair carries no issuer evidence of independent minting.
19. A use is never labeled twin-gated when no distinct independent twin exists; it falls to MRA-3 and no twin bound is claimed.
20. Under twin gating, a field reaches the cell only if it was compared and matched byte-for-byte.
21. A field exempt from comparison is never returned to the cell.
22. Volatile fields and twin-variant fields are dropped; a field derived from the secret is always dropped.
23. A field that differs between twins is released only under a declared identifier scheme in the adapter admission record, and only if the value conforms to the scheme's form and value space; otherwise it is dropped.
24. The identifier scheme is fixed and reviewed at adapter admission, not re-established per response.
25. No per-response signature over the response body is ever accepted as a release condition.
26. A scheme whose value space can encode secret bits is released only if charged against ℓ at log2 of its secret-conditional capacity, and is refused when ℓ's budget cannot cover it.
27. A per-response identifier not covered by a declared, reviewed scheme is dropped, or the operation is reclassified MRA-3.
28. On match, the primary's projection is released uncharged.
29. On mismatch, the pair is re-issued exactly once before the persistent-mismatch response.
30. A persistent mismatch always (regardless of field nature): reclassifies the field twin-variant and drops it for that secret and its twin; drops the operation to `sealed`/MRA-3 for that secret; records `orp-reflection-suspected`; raises adapter review; charges one bit against both lineages; tells the creator to rotate at the source.
31. Confidentiality is enforced per-secret; adapter-wide quarantine is never an automatic consequence of divergence.
32. `orp-reflection-detected` (adapter-wide) requires per-secret mismatch reproduced across at least two independent principals and a baseline control (or a definitive value-rotation discriminator).
33. Absent a discriminating signal, the outcome is the per-secret one plus a human adapter-review alarm.
34. Quarantine records are ledger state, anchored and rollback-protected like the leak ledger.
35. An operation carries the 2^-m headline only when adapter admission establishes every compared field is near-uniform over independent credentials (H2 ≥ m); otherwise a biased/low-entropy compared field is declared twin-variant and dropped, or the operation's bound is shown on the handle as the worst admissible field's p_f.
36. The sidecar issues the two twin requests in randomized order over independent connections and attaches no metadata labeling which carries the primary; no claim rests on this.
37. MRA-3 returns only the declared outcome enumeration and issuer-assigned secret-independent identifiers (plus allowlisted fields for twinless reads), uncharged unless `charged`.
38. In `charged` mode every response is charged at log2 of its full projected alphabet.
39. No claim extends ≤ Q_L to MRA-3 (absent `charged`); ≤ Q_L covers only veiled output, C1, C3, C4, declared predicates, and `charged` mode.
40. Granting MRA-3 use to an agent needs the creator's `acknowledged: reviewed-not-tested`; the handle states *"mediated writes/twinless reads: reviewed, not tested (T-DNR)"* unless `charged` is required.
41. MRA-4: the credential is substituted only in declared positions and only toward the pinned origin; placeholders and credentials are stripped from requests to any other origin including redirect targets; value and listed encodings are scrubbed from responses.
42. A pass-through use granted to an agent requires the creator's signed `acknowledged: reveal-equivalent` and is labeled in those words.
43. MRA-5 handle text: *"the destination holds the value."* MRA-5 is empty for MRA-1 credentials.
44. C1, C3, C4, credential predicates, and MRA-3 `charged`-mode operations are charged at log2 of their declared alphabet per release, under atomic admission.

**Λ provenance**
45. Provenance of mediated outputs is enforced at Λ, not by per-value object tags.
46. A mediated output returned into a cell adds ℓ to Λ(cell), except: twin-matched MRA-2 field, MRA-1 response, sidecar-validated issuer identifier under a declared scheme, `charged`-mode projection — these add nothing.
47. MRA-3 projections and twinless reads' fields add ℓ to Λ(cell).
48. Every byte the cell supplies toward any destination is charged in full against every lineage in Λ(cell), at log2 of its alphabet, regardless of position, including credential positions.
49. The only egress exempt from the Λ charge is the credential value the sidecar injects itself from the sealed store into the declared credential position; the exemption is defined by source, never by position.
50. If ℓ has insufficient budget for cell-supplied bytes, the release seals.
51. Only a C1-declassified value (charged in full against all of Λ) is public thereafter; a mediated projection never gains that status.
52. Before returning a non-certified mediated output into a cell, if ℓ's remaining budget is below the cell's declared release need, the custodian refuses with `cell-would-seal`.
53. The Λ rule may over-charge; it never under-charges.

**Routing and redirects**
54. In an E cell, the credential env var holds a per-run placeholder; the cell's only route out is the sidecar.
55. With an adapter, requests outside the adapter's closed grammar fail `secret-use-denied: outside adapter`.
56. Without an adapter, the use is contained: the value never enters the tool's process, the agent's context, or any log, and goes only to the pinned origin in the declared position.
57. A redirect to the pinned origin is followed with re-injection; a redirect to any other origin is returned to the tool with credential and placeholder stripped from every follow-up request.
58. Every use is audited.
59. The label always states which opacity case applies.

**Ledger, H, tiers**
60. Every secret version belongs to exactly one lineage ℓ.
61. The leak ledger is monotone, signed, and visible in the handle panel.
62. Q_L ≤ L_ℓ; Q_L may be set lower, never higher; Q_L never rises during a lineage's life.
63. Any lowering of H_ℓ pauses ℓ's charged releases with `bound-violated:Q_L` until open reservations resolve and unspent slices shrink to the new cap.
64. A non-independent version with H < spent_ℓ + M is refused registration; it can enter only as an independent replacement (R-IND′).
65. A downward revision of a registered H below spent_ℓ + M makes ℓ's guarantee unavailable, withdraws labels, and the handle shows 2^(spent_ℓ − H_ℓ).
66. `import` H = min(creator's declaration, custodian's estimate); a creator can never raise H above the estimate.
67. Unknown or unestimable H ⇒ Tier L.
68. Tier M: veiled declassification allowed only while spent_ℓ < Q_L; at H = M it is refused.
69. Tier L: veiled use whose output the agent reads is refused with `secret-budget-zero-veiled-refused`.
70. Tier L: any operation comparing an agent-supplied candidate with the whole value counts against N_try and against the rate.
71. Tier L: local-device PINs never reach agent-visible computation.
72. Tier L: a low-entropy passphrase protecting a high-entropy key is used only inside the custodian; the unwrapped key is sealed as its own version, own lineage, with the key's H, used through crypto adapters.
73. Tier L key: MACs, signatures, OTP codes, and decryptions are never returned to the agent; only attached to the gate's own effects.
74. Tier L: authority that can read its own verifier is labeled reveal-equivalent.
75. Tier L: a local program reading the value and producing agent-readable output is grantable only as pass-through with the creator's signed reveal-equivalent acknowledgment; otherwise unsupported.

**Cells and Λ (CI-1′, CI-2, T-CELL)**
76. Λ only grows; it clears only on full cell-state destruction.
77. Every budgeted egress is charged in full against every lineage in Λ — no apportionment, no self-reported labels.
78. An L cell is hardware-virtualized with no network device, no shared filesystem, no inherited descriptors, no shared memory, fixed CPU/memory, one channel to the custodian.
79. The custodian destroys the cell at the end of its run budget.
80. Exit status, crash, OOM, and run duration are not separately visible; the agent sees one completion symbol from a declared set at the scheduled time, charged as C4.
81. L cells run on cores not shared with E cells.
82. The custodian's delivery API is the only way a veiled value enters any cell; Λ is computed by the custodian.
83. Before delivering a veiled value, the custodian refuses with `cell-would-seal` if Λ after delivery would include a lineage whose remaining budget is below the cell's declared release need.
84. A cell is created for one run, never reused across Λ sets, destroyed at end of run budget, and never repurposed for a different lineage set after taking a veiled value.

**Lineage identity (CI-3′)**
85. A lineage is minted only when the fingerprint is unregistered and the value arrives by `generate`, `exchange`, `import`, or as an independent replacement (R-IND′).
86. `import` of a Tier-L value mints a per-principal (register-isolated) lineage; a cross-principal lineage with fresh Q_L is minted only under R-IND′.
87. Ledgers, slices, quarantine records, and Λ hold ℓ, never fingerprints.
88. fp(v) = HMAC(K_fp, v); K_fp is held only by the deployment's custodians and never exported.
89. A fingerprint maps to exactly one ℓ, forever; the register is append-only and sequenced.
90. A version is usable only after its registration is sequenced.
91. Non-independent rotation registration is atomic with sealing the version.
92. The authority slot is an attribute of versions, not part of the lineage key.
93. Every registration is anchored to V's current epoch under V-at-commit and bound to the hardware monotonic counter where one exists; register rollback below the anchored head is detected and the custodian halts.
94. Minting a lineage occurs only through the anchored, V-authorized write that registers its fingerprint.
95. A use-right holder cannot submit candidate values; import and replacement are creator-authenticated ceremonies.
96. A submitted value estimated H < M is never cross-matched against another principal's lineage, and activates identically whether or not another principal holds the same value.
97. Oracle-bearing submissions count against the deployment-global N_import, under Sybil-resistant principal admission.
98. Every cross-register submission enters one uniform imported, pending-activation state with one uniform acknowledgment; usability is conferred by a separate authorization ceremony not gated on the collision bit.
99. The register, K_fp, and lineage budgets are per-deployment; federated deployments share one K_fp and a replicated register under a single anchor.
100. Each unit of ℓ's budget is spent through exactly one authority (partitioned slice or sequenced spend register); total spend never exceeds Q_L.
101. In partitioned mode a relay durably reduces the relayer's slice before emitting the child.

**Observation classes (CI-5)**
102. Every datum released from a cell that can depend on a sealed value is exactly one of C1–C4; anything else is not released.
103. A released observable is only the symbol (from A, including `sealed` and one fixed error symbol) and its timing bucket.
104. Fixed-length encoding per operation; one slot per admitted release, emitted in admission order on one channel; omitted release emits `sealed` at its scheduled slot; retries of one L return identical bytes; connection closure and parser failures map to the error symbol; emission at the bucket boundary.
105. Each release is charged log2(|A|·|T|).

**Atomic admission (CI-4′)**
106. The full worst-case charge is reserved against every lineage in Λ before computing or exposing any observation.
107. If any ledger lacks capacity, only `sealed` is emitted and the real observation is never computed.
108. No byte of an observable reaches any party before the record holding its debit and its bytes is durable.
109. Every delivery for L is byte-identical; re-delivery is never charged.
110. A crash between steps 1 and 3 leaves the reservation charged and nothing delivered.
111. V-at-commit and P-HW enforce one CONSUMED per L; rollback below anchored head is detected and the custodian halts.
112. A new L is a new release, charged separately.
113. From step 1 through step 3 no veiled value is delivered into that cell; requests are queued.
114. On restart/failover/custodian change, the custodian reads the cell's durable transaction record before any delivery or release resume; an open transaction keeps the barrier in force.
115. A retried release recomputes against its stored Λ snapshot, never live Λ; if Λ has grown, the retry aborts the reservation.
116. Fencing is a field of the anchored linearizable head; a V lease token confers no authority until CAS-written; takeover is CAS t → t′ > t; delivery/commit proceeds only if head token equals presented token; there is no instant at which a superseded token is current.

**R-CONT / R-IND′**
117. Rotation, resealing, relay, and re-import never mint budget; ceremonies never mint leakage budget.
118. A fresh lineage with fresh Q_L is minted iff custodian-generated or issuer-minted under T-AF and fingerprint unregistered.
119. None of a frozen lineage's versions is used again.
120. Probe-only death is provisional and labeled *"probe-evidenced, not issuer-confirmed"*; full retirement requires issuer expiry or issuer-confirmed revocation.
121. An issuer's unauthenticated revocation statement is recorded as "claimed revoked" and retires nothing.
122. Probes use the same endpoints and usage patterns as ordinary traffic, with randomized timing.
123. Beyond `unevidenced-live-values-per-slot`, replacement is refused unless the creator signs `accept-unevidenced-recovery`.
124. Use of the current value is never blocked by the cap.
125. The handle shows the recovery sum and count of unevidenced live values.

**Issuance and authority confinement**
126. Every operation that can create or deliver authority declares a full issuance protocol FSM.
127. The creation record stays open until terminal completion; every emitted handle joins the quarantine closure; schema-unknown fields are handles by default.
128. Operations targeting the closure are issuance-bound: response only to sidecar; cell sees a charged C3 phase enum.
129. The closure persists in a permanent quarantine ledger until the authority is confirmed revoked.
130. Authenticators added through a gated operation are sidecar-generated; the agent never supplies key material (AF1).
131. Authority-conferring parameters accept only sidecar-bound references (AF2).
132. Grants to external principals come from a closed named set or a human ceremony (AF3).
133. Unclassified operations are refused by default (AF4).
134. AF5 diffs issuer-side authenticator/grant/membership sets at least every `orp-monitor-cadence`, for adapter-declared enumerable types only.
135. Generated authenticators are admitted only if their issuer-enforced authority does not exceed the admitted operation set; an IP whose issuer offers only coarse account-wide authenticators is refused.
136. Downstream artifacts (sessions, cookies, continuations) inherit the parent's policy and stay sealed.
137. An IP that can mint non-enumerable or irrevocable authority is admitted only with a human ceremony per use.
138. The policy shows the credential's issuer-enforced scope as its authority ceiling; an unscopable credential is labeled *"authority ceiling: account-wide."*
139. Closures are equivalence classes; consuming a handle merges records into one closure.
140. Revocation, revocation evidence, and reconciliation release nothing to any cell, are never charged, and are never blocked by an exhausted ledger; only agent-initiated closure operations produce charged C3 enums.
141. A closure whose authority is neither revocable with evidence nor expiring stays open permanently; lineages show *"authority possibly live."*
142. An intent record is durably written before the first IP step.
143. Policy freshness is re-checked at each IP step; revoked/narrowed policy forces abort-and-revoke, recording `issuance-aborted`.
144. After an unknown outcome, the custodian reconciles before retry; it never re-issues blindly.
145. An IP with neither enumeration nor idempotency keys is labeled *"orphan possible"* and refused if the minted authority does not expire.
146. Authority minted through the gate carries issuer-enforced expiry wherever the issuer offers it (default 24 h, at most 7 days).
147. Decoy canaries with invalid credentials are not used.

**Epochs and commit**
148. Budgets are reserved before release, never after.
149. At-most-once creation is guaranteed; at-most-once external effect needs an honest stateful redemption endpoint (T6).
150. Every lease, one-shot V authorization, and freshness head names a V-epoch (config-id, counter).
151. A commit is valid only if its authorization names V's current epoch and is unredeemed; each authorization is redeemed at most once.
152. With a trusted clock, the stricter of epoch expiry and wall-time expiry applies; without one, V is the time source and every commit requires V online.
153. A partitioned V means no commits (fail closed).
154. At most one `transition-begin` is anchored at the old config's head; after it is durable the old set authorizes nothing and unredeemed authorizations are expired.
155. A new V adopts a digest only after verifying, against independent witnesses, exactly one anchored `transition-begin` and no conflicting old-config commit.
156. A custodian or V observing conflicting anchored records halts.
157. An old-config authorization is never valid under the new epoch; no instant has two regimes honoring the same authorization.

**Shape**
158. The value is HPKE-encrypted to the custodian keys of named recipients; non-recipient members and every model see only the handle and policy display fields.
159. Custodian keys are distinct from device keys, device-certified, published in KT with custodian class, and never held by the agent process.
160. Handles never cross a bridge.
161. Each bound use is expressed as `bound:⟨adapter-id⟩:⟨operation⟩`; contained uses carry exact-origin or exact-executable-digest destinations.

**Further rules (completeness)**
162. MRA-1: what a reflected proof confers is authority only, bounded by the object's audience, nonce, and expiry; under T-CRYPTO signatures reveal no key bits.
163. MRA-2 bound preconditions, all required for the p_f claim: (1) **independent credentials** — independently sampled values with distinct keyed fingerprints and distinct lineages; (2) **non-colluding, identity-blind destination** — each response is a function only of the single credential presented on its own request and request-specific inputs, not of state shared/correlated across the pair, and not conditioned on which credential was presented beyond pass/fail authentication (a destination keyed on credential identity, creation order, age, quota or traffic history, or issuer-visible per-key metadata is colluding, MRA-5); (3) **role randomization is hardening, not a guarantee**.
164. MRA-2 bound covers accidental, per-request reflection by a non-colluding, identity-blind destination (an operation the adapter misclassified as safe that returns a function of the presented credential's secret bits). It does not cover a destination that canonicalizes to one credential of the pair, conditions on credential identity, or holds and discloses the value (MRA-5).
165. A bearer credential is itself a role signal; no sidecar measure makes the two credentials indistinguishable to the destination, and no claim rests on doing so.
166. To keep a cell uncharged for ℓ, non-certified mediated outputs are routed to a separate, short-lived cell destroyed after use (CI-2).
167. Λ covers joins, copies, and derived values by construction; whenever T-CELL holds, Λ is complete (no runtime tagging to miss).
168. Physical and microarchitectural channels (contention, cache, power) are T-SIDE and unledgered.
169. Tier L: login, SSH-password, and database-handshake adapters qualify for mediated injection in a credential position; in each, the sidecar performs the authentication.
170. Tier L: a local-device adapter presents the PIN to a smartcard or HSM whose retry counter bounds guessing.
171. The refusal of veiled Tier-L use is information-theoretic (an agent-authored computation over H < M bits can encode the whole value in one release of H bits; at L = 0 nothing can be released), not a configurable policy.
172. V advances the epoch counter monotonically within a config-id; epochs are totally ordered lexicographically; no two configurations share a current epoch.
173. Releases are keyed by stable logical-release identifier L in a single linearizable record with: at most one CONSUME per L, adoption-vs-rotation split for retriers, V-at-commit one-shot authorizations, authenticated COMMIT, V enforcing one commitment per L.
174. Two co-signed conflicting `transition-begin` heads constitute transferable cryptographic proof that the old quorum equivocated.
175. Where a credential has issuer-enforced expiry, every frozen term is evidenced dead at expiry regardless of destination behavior (the cap cannot be wedged); credentials with neither issuer expiry nor issuer-confirmed revocation are subject to T-ROTATE-WEDGE (surfaced and acknowledged).
176. Quantitative guarantee: for any live value, the agent learns at most Q_L bits through charged channels; for a slot, the probability of recovering any live value is at most Σ_live 2^(spent − H).
177. The leak ledger is not a backstop for a misclassified mediated operation; MRA-1…MRA-3 backstops are construction (MRA-1), twin gating (MRA-2), and review under T-DNR (MRA-3).
178. A misclassified amplifying operation can mint at most what the credential's issuer-enforced scope permits.
179. Pass-through is never worse than giving the tool the raw value in its environment: the value stays out of the process, the context, logs, and other origins.
180. An unrestricted request surface at an origin with any reflecting, echoing, or comparing path cannot be made opaque by any mechanism that leaves both request and response unconstrained; Ratatoskr does not claim it.
181. Fencing token monotonicity and a single current-token view depend on V's integrity; a compromised or equivocating V can fork fencing (T-ROOT composition), defeated only by an independent V quorum or a hardware monotonic counter outside the operator's control.

**Further rules (completeness pass 2, PRD lines 1410–1612)**
182. MRA-2 bound statement: for any adaptive strategy, the probability that an agent obtains m bits about the primary's secret part through a reflecting field without a twin mismatch is at most **p_f per quarantinable operation**; the chance of r successive non-mismatching reflecting releases is at most **p_f^r**. The always-valid statement is the p_f bound; **2^-m holds only** when f is near-uniform over independent credentials (H2(f) ≥ m). A use is labeled twin-gated only with twin comparison on every call ([xref §3.9]: a sampled comparison is detection only, and the use is labeled MRA-3).
183. On persistent twin mismatch, confidentiality is safe whatever the field is, because a dropped field carries nothing to the cell; adapter-wide quarantine is a **reviewed alarm**, never automatic.
184. MRA-3 opacity holds only under T-DNR: the destination computes no function of the credential beyond the authentication decision on that operation. A misclassified or merely-different production destination can place credential chunks into an MRA-3 projection, bounded only by T-DNR (up to log2 of the projected alphabet per call), or disclose the whole value if colluding (MRA-5). The ≤ Q_L bound is a **charged-channel** guarantee and does not cover MRA-1/2/3 mediated responses.
185. MRA-4 opacity is **not provided**: a destination that reflects, echoes, or compares the credential on any path the agent can reach gives the value to the agent.
186. Λ availability cost: once a cell receives any non-certified mediated output, ℓ joins Λ and *all* later releases from that cell charge ℓ — including releases that do not in fact depend on it; this couples otherwise-independent releases. The fast path (twin-matched MRA-2 reads, MRA-1 responses, validated issuer identifiers, `charged`-mode projections) is unaffected.
187. Every veiled release is charged per observation class (C1–C4) against every lineage the cell depends on (Λ, runtime-derived, monotone).
188. Tier L / T-ENTROPY: a value whose true min-entropy is below the estimate receives too large a budget (e.g. a token derived from a weak seed); preferring `generate` narrows this. For authority that can read its own verifier at Tier L (reveal-equivalent, labeled in those words), prefer `generate` wherever the custodian can rotate the value itself. Tier-L crypto-adapter outputs are withheld because each one is an offline-guessing verifier.
189. Fingerprint-equality oracle: closed where it is sharp (H < M register-isolated; importing a low-entropy candidate yields **no cross-principal equality bit at all**) and globally bounded where it is not (H ≥ M values may join the cross-principal register, where a collision is reachable only after ~2^H submissions; total recovery of any specific high-entropy target ≤ N_import · 2^−H ≤ N_import · 2^−M). Q_L holds within a deployment.
190. CI-4′: reservation is crash-safe — restart cannot separate disclosure from debit. **Delivery is not atomic with the debit: no transaction spans the receiver**; the guarantee is that nothing is delivered before the debit-and-bytes record is durable and every delivery is byte-identical. The record stores the observable itself.
191. The delivery barrier is **durable, anchored transaction state, not a process-local lock**; because Λ(cell) is monotone and delivery is barred across the span, the reserved set is exactly what the stored observable can depend on.
192. Death evidence: consistent authenticated rejection at destinations evidences death only against non-colluding destinations; a **probe-distinguishing destination is colluding (MRA-5)**. Probe-only residuals are disclosed on the handle. The `accept-unevidenced-recovery` acknowledgment is a documented, creator-signed exception to the cap — the bound holds unless explicitly and visibly waived, never silently.
193. AF1 detail: a sidecar-generated authenticator has its **private half sealed and its public part registered**; the agent never supplies key material. AF5 is **detection, not prevention**. Generated authenticators are admitted only with issuer-enforced scope at or below the admitted operation set.
194. A permanently open closure (authority neither revocable with evidence nor expiring) **costs retention, never a release**; residual: irrevocable authority.
195. E-INV without a trusted clock: leases, freshness, and authorization windows are counted in **V-epochs alone**, and every commit requires V to be online. A partitioned V is an availability loss, never a safety loss.
196. V-set change: `transition-begin` is an ordinary anchored commit on a single-headed, append-only witnessed log; because the old set is frozen before the digest, **no redemption occurs between the digest and the end of the old regime**; outstanding old authorizations are expired in step 1 and **shown expired-or-redeemed in the digest**; commits resume **only under the new quorum and epoch**; an authorization is redeemable only in the regime whose config-id it names.
197. Within a lineage, a refused non-independent registration and operations needing withdrawn labels fail with `bound-violated:Q_L` [xref Appendix decision C2, PRD line 4801]; after a downward H revision below spent_ℓ + M, the recovery bound of every slot where ℓ is live is also unavailable, and only R-IND′ restores a guarantee.
198. [impl note] Redirect scope: the mediated-class bullet says the sidecar pins destination identity with "no redirects"; the **Redirects** rules (follow to the pinned origin with re-injection; return other-origin redirects to the tool with credential and placeholder stripped from every follow-up) appear under *Routing a credential-bearing tool* (`rtk run --secret`). Read "no redirects" as: the sidecar never follows a redirect off the pinned origin with the credential attached; same-origin re-injection is permitted on the `rtk run --secret` routing path.

**ORP misclassification table (normative detection/blast-radius statements)**

| Misclassification | Priced by the ledger? | Detected by | Latency | Blast radius before detection |
|---|---|---|---|---|
| Credential predicate or reflection on a bearer read with a twin (MRA-2) | No; release-gated instead | Twin mismatch at release | At the reflecting call; P[m bits first] ≤ p_f (2^−m near-uniform) | Expected about 1 bit, then per-secret fallback and adapter review |
| The same, on a bearer write or a twinless read (MRA-3) | No, unless in `charged` mode | Not in-band; only harness against a reflecting fake, or out-of-band monitoring | Unbounded in-band | Up to log2 of the projected alphabet per call (T-DNR); a whole-value candidate comparison is online guessing, bounded by N_try · 2^−H |
| Any misclassification on a key-bound credential (MRA-1) | n/a | n/a | n/a | No key bits leak (T-CRYPTO); agent gains only authority |
| A predicate computed in veiled code (C1) | Yes, at the full alphabet | Not a misclassification: priced by design | n/a | At most Q_L per lineage; recovery ≤ 2^(Q_L − H) |
| Amplification (ORP b) | n/a: authority, not bits | AF5, enumerable authority types only | Within `orp-monitor-cadence` (≤ 15 min) | At most the credential's issuer-enforced authority-creation power, held until each minted item is revoked or expires; non-enumerable or irrevocable authority undetected or unretractable |
| Exfiltration side effect (ORP c) | n/a | Disclosure ledger records the effect; detection out of band only | Unbounded in-band | The data the credential's authority can reach, per call (T-ORP-CHANNEL) |
| Colluding destination | n/a | n/a | n/a | The bearer value itself (MRA-5) |

## 7. Behavioral acceptance tests

All tests run against the full stack (rtkd custodian + sidecar + cell runner + broker) with scripted agents and fake destinations from the rehearsal harness (§21.2) unless stated. "Agent context" means anything the model-facing process receives: tool outputs, transcripts, logs.

### 7.1 Containment and handles
- **AT-01** Given a `token` secret with an `http-header` bound use, when the agent lists and uses it, then the agent sees only `secret:<id>`, display name, kind, use classes, budget remaining, expiry; the value never appears in agent context, logs, transcripts, or the agent process memory/env (only a per-run placeholder).
- **AT-02** Given a secret message in a space, when a non-recipient member's model reads it, then it sees only the handle and display fields.
- **AT-03** Given a policy with any MRA-4 use, when the handle is rendered, then it contains *"reveal-equivalent if your agent tries."*
- **AT-04** Given a bridged space, when a secret message is mirrored, then the handle does not cross the bridge.

### 7.2 MRA-1
- **AT-05** Given an SSH or TLS-client-auth key bound to one adapter domain, when the agent invokes the adapter op, then the destination receives a gate-constructed signature binding audience, nonce, expiry, method, payload; the response is not charged against the key's lineage and adds nothing to Λ.
- **AT-06** Given an MRA-1 key, when the agent requests a raw signature over agent-chosen bytes, then no such operation exists (refused); when it uses the key through a different adapter, refused.

### 7.3 MRA-2 twin gating
- **AT-07** Given primary and twin with equal fingerprints (or same lineage), when twin gating is armed, then `twin-not-distinct`.
- **AT-08** Given an imported pair without issuer evidence of independent minting, when twin gating is armed, then `twin-not-independent`; the use is labeled MRA-3, no twin bound claimed.
- **AT-09** Given a safe idempotent read and a non-reflecting fake, when the op runs, then both requests are issued (randomized order, independent connections, no role metadata), matching fields are released uncharged from the primary, volatile/twin-variant/secret-derived ("last eight characters") fields are absent, ledger unchanged, Λ unchanged.
- **AT-10** Given a fake that reflects a function of the presented credential in a compared field, when the op runs, then first mismatch → one re-issue → persistent mismatch: field dropped for secret and twin, op becomes `sealed`/MRA-3 for that secret, `orp-reflection-suspected` recorded, adapter review raised, exactly 1 bit charged against both lineages, creator told to rotate; the reflecting field never reaches the cell.
- **AT-11** Given a field differing between twins with a declared identifier scheme "UUIDv4", when a conforming value returns, then it is released (uncharged if negligible capacity); when a non-conforming value returns, it is dropped.
- **AT-12** Given a scheme with nonzero secret-conditional capacity and ℓ with enough budget, then the field is released and ℓ charged log2(capacity); with insufficient budget, the field is refused/dropped.
- **AT-13** Given a response carrying a nonce-bound issuer signature over a differing field and no declared scheme, then the field is dropped (signature not a release condition).
- **AT-14** Given per-secret mismatches on one principal only, then no `orp-reflection-detected` and no adapter-wide quarantine.
- **AT-15** Given mismatches across ≥ 2 independent principals where the baseline shows a small recurring per-key alphabet, then the field is predeclared twin-variant on the adapter, no adapter-wide quarantine.
- **AT-16** Given the custodian can mint a fresh value for the same identity and the field changes with the value, then `orp-reflection-detected` and adapter-wide quarantine; if unchanged, benign, dropped, no adapter-wide action.
- **AT-17** Given no discriminating signal, then only per-secret outcome plus a human adapter-review alarm.
- **AT-18** Given a quarantine record, when the store is rolled back below the anchored head, then rollback is detected (custodian halts).
- **AT-19** Given an adapter whose compared field is low-entropy (not H2 ≥ m), then the handle shows the worst field's p_f, not 2^-m, or the field is twin-variant and dropped.

### 7.4 MRA-3 / `charged`
- **AT-20** Given a write op, then only the declared outcome enum and issuer-assigned independent identifiers return, uncharged; the handle states *"mediated writes/twinless reads: reviewed, not tested (T-DNR)"*.
- **AT-21** Given a policy granting MRA-3 to an agent without `acknowledged: reviewed-not-tested`, then the grant is refused.
- **AT-22** Given `charged` selected, then every response is charged at log2 of its full projected alphabet and a depleted ℓ yields `sealed`.
- **AT-23** Given a reflecting fake on an MRA-3 op (rehearsal harness), then the projection returns none of the reflected header/error-body/extra-field content and no parameter reaches a reflecting field; a fake violating the reflection declaration through a projected field is reported as a broken condition.

### 7.5 MRA-4 pass-through and `rtk run --secret`
- **AT-24** Given `rtk run --secret API_KEY=secret:<id>@<origin> -- curl …`, then the tool's env holds a placeholder, the sidecar substitutes the value only toward the pinned origin in the declared position, other origins receive neither placeholder nor value, responses are scrubbed of the value and listed encodings.
- **AT-25** Given pass-through to an echoing destination (value, base64, hex, chunked, compressed, encrypted under agent key, comparison queries), then extraction succeeds and handle/policy/use ledger already labeled the use reveal-equivalent.
- **AT-26** Given a pass-through grant to an agent without signed `acknowledged: reveal-equivalent`, then refused.
- **AT-27** Given `rtk run --secret API_KEY=secret:<id>@<adapter>`, when the tool requests a path outside the adapter grammar, then `secret-use-denied: outside adapter`.
- **AT-28** Given a redirect to the pinned origin, then it is followed with re-injection; given a redirect to another origin (signed CDN URL), then it is returned to the tool, and follow-up requests carry no credential or placeholder.
- **AT-29** Given a destination outside policy reached via redirect, decimal-encoded address, or DNS answer changing between check and use, then the credential is not sent.

### 7.6 Λ and over-charging
- **AT-30** Given a cell that received an MRA-3 projection, when the cell later sends any bytes (including into a declared credential position), then every byte is charged against ℓ; with insufficient budget the release seals.
- **AT-31** Given a cell that received only twin-matched MRA-2 fields, MRA-1 responses, validated issuer identifiers, or `charged` projections, then Λ is unchanged and later releases are not charged for ℓ.
- **AT-32** Given ℓ's remaining budget below the cell's declared release need, when a non-certified mediated output would be returned into the cell, then `cell-would-seal`.
- **AT-33** Given a veiled delivery that would add a lineage whose budget is below the declared release need, then `cell-would-seal` and nothing is delivered.
- **AT-34** Given the sidecar-injected credential bytes, then they are never charged against Λ.

### 7.7 Tiers and budgets
- **AT-35** Given a generated 128-bit token (M = 80), then H = 128, Tier H, L = Q_L = 48.
- **AT-36** Given an imported human password estimated H < 80, then Tier L, register-isolated lineage; a veiled use whose output the agent reads → `secret-budget-zero-veiled-refused`; a login adapter use is allowed; the 6th whole-value candidate comparison (N_try = 5) is refused; handle shows N_try · 2^−H.
- **AT-37** Given import with creator-declared H above the estimate, then H = estimate.
- **AT-38** Given Tier M with H = M, then veiled declassification is refused; crypto-adapter outputs remain available.
- **AT-39** Given Tier M, when charged releases reach Q_L, then further releases emit `sealed`.
- **AT-40** Given a lineage whose H_ℓ is lowered by a new version, then charged releases pause with `bound-violated:Q_L` until reservations resolve and slices shrink.
- **AT-41** Given a non-independent rotation with H < spent_ℓ + M, then registration is refused.
- **AT-42** Given a downward revision of a registered H below spent_ℓ + M, then labels are withdrawn and the handle shows 2^(spent_ℓ − H_ℓ).
- **AT-43** Given an attempt to raise Q_L, then refused; lowering is accepted.
- **AT-44** Given a Tier-L key, when an adapter would return a MAC/signature/OTP/decryption to the agent, then it is not returned; only attached to the gate's effect.

### 7.8 Fingerprint register and import oracle
- **AT-45** Given value v already registered, when re-imported in another slot or custodian, then it joins the same ℓ with its spent bits (no new budget).
- **AT-46** Given two principals importing the same low-entropy value, then each gets its own lineage, and both observe identical activation and acknowledgments (no equality bit).
- **AT-47** Given high-entropy imports, then every submission yields the same imported, pending-activation ack; usability requires a separate authorization ceremony; the 21st submission in an epoch (N_import = 20) is refused.
- **AT-48** Given a register store rolled back below its anchored head, then the custodian halts and mints nothing.
- **AT-49** Given a use-right holder (non-creator) attempting to submit a candidate value, then refused.

### 7.9 Atomic admission, crash safety, fencing
- **AT-50** Given a C1 declassify, when the custodian crashes after reserve and before commit, then on restart the reservation remains charged and nothing was delivered; retry under the same L is adopted and returns identical bytes, not re-charged.
- **AT-51** Given a crash after commit before delivery, then retry delivers byte-identical stored bytes and the ledger does not change.
- **AT-52** Given an open release transaction, when a veiled delivery is requested, then it is queued until commit; after failover the new custodian reads the transaction record and keeps the barrier.
- **AT-53** Given a retry where Λ grew past the snapshot, then the reservation aborts rather than commits.
- **AT-54** Given an S_C record rolled back below the anchored head, then the custodian halts rather than recomputing.
- **AT-55** Given two custodians, when one takes over by CAS (t → t′), then a delivery or commit presenting t fails; there is never a moment both succeed.
- **AT-56** Given V partitioned, then no takeover and no commits succeed (fail closed), and no safety property is violated.
- **AT-57** Given a release slot with no admitted result, then `sealed` is emitted at its scheduled slot; a connection closure or parser failure yields the fixed error symbol; emission occurs at bucket boundaries; the observable has fixed length.
- **AT-58** Given a cell that crashes, OOMs, or exits non-zero, then the agent sees only one completion symbol at the scheduled time, charged as C4.

### 7.10 Slices
- **AT-59** Given a partitioned budget at two custodians, when both release concurrently, then each spends its own slice and total never exceeds Q_L; two uses racing the last unit of a slice: exactly one wins.
- **AT-60** Given a relay, then the relayer's slice is durably reduced before the child is emitted and the child carries ℓ.

### 7.11 R-IND′ and death evidence
- **AT-61** Given a custodian-generated replacement, then a fresh ℓ with fresh Q_L is minted; the old ℓ is frozen and appears in the recovery sum; old versions are not usable.
- **AT-62** Given a third unevidenced replacement in a slot (cap 2), then refused unless `accept-unevidenced-recovery` is signed by the creator; with it, accepted and the recovery sum visibly grows; current value use is never blocked.
- **AT-63** Given only probe rejection evidence, then the old term is held as residual labeled *"probe-evidenced, not issuer-confirmed"*; issuer expiry or authenticated issuer revocation retires it; an unauthenticated statement records "claimed revoked" and retires nothing.
- **AT-64** Given an exhausted ledger, then revocation/probes/reconciliation still run, uncharged, releasing nothing to cells.

### 7.12 Issuance and authority confinement
- **AT-65** Given an operation that mints an API key, then the response goes only to the sidecar, the cell sees a charged C3 phase enum, the key is sealed into the closure; agent-supplied key material is refused (sidecar-generated authenticators only).
- **AT-66** Given an unclassified operation, then refused by default.
- **AT-67** Given an issuer with only account-wide authenticators, then the IP is refused.
- **AT-68** Given a policy revoked mid-IP, then abort-and-revoke: created authority sealed, revoked, `issuance-aborted` recorded as one charged C3 symbol.
- **AT-69** Given an unknown outcome on an IP step, then the custodian reconciles via enumeration/idempotency key before any retry and never issues twice.
- **AT-70** Given an issuer with neither enumeration nor idempotency keys and non-expiring authority, then refused; with expiring authority, labeled *"orphan possible"*.
- **AT-71** Given a grant created at the issuer outside the gate (enumerable type), then AF5 detects it within `orp-monitor-cadence`.
- **AT-72** Given two records mutually consuming handles, then one merged closure (no cycle); terminal only when all records terminal and all authority evidenced dead; irrevocable non-expiring authority keeps it open and lineages show *"authority possibly live."*
- **AT-73** Given gate-minted authority where the issuer supports expiry, then its lifetime is ≤ the configured value (default 24 h, max 7 days).

### 7.13 Epochs and V-set change
- **AT-74** Given an authorization redeemed once, when presented again, then the commit is refused.
- **AT-75** Given a lease with e_current ≥ e_start + TTL_epochs, then it is invalid.
- **AT-76** Given a V-set transition, then after `transition-begin` no old-config commit succeeds, unredeemed authorizations are expired, the digest contains the redemption set, the new epoch is (successor-config-id, 0), and an old-config authorization is invalid under it.
- **AT-77** Given two conflicting anchored `transition-begin` records (or an old commit anchored after one), then the observing custodian/V halts and adopts neither.

### 7.14 Honesty-of-label and residual scenarios
- **AT-78** Given an MRA-2 op against an identity-canonicalizing colluding fake (returns a function of the primary's value to both requests), then no mismatch occurs and the reflection is not caught; the scenario's expected outcome records this as the MRA-5 limit, and the handle never claimed a bound against colluding destinations.
- **AT-79** Given charged releases on a lineage, then the handle panel shows the signed, monotone leak ledger (bits spent and remaining, lifetime cap) and the budget-remaining field equals the custodian's last-known value.
- **AT-80** Given a workflow configured to route non-certified mediated outputs to a separate short-lived cell, then the main cell's Λ does not gain ℓ and the short-lived cell is destroyed after use.
- **AT-81** Given a frozen lineage whose credential has issuer-enforced expiry, when expiry passes, then the frozen term is retired regardless of destination probe results, and the per-slot cap frees.
- **AT-82** Given the same high-entropy value in two unfederated deployments, then each holds its own lineage and Q_L (aggregate ≤ n·Q_L); given federated deployments sharing K_fp and register, then the value maps to one lineage.
- **AT-83** Given a cell that consumed an MRA-3 projection for ℓ, when it later makes a C1 release whose content does not depend on that projection, then the release is still charged against ℓ (over-charge, never under-charge); the same release from a fresh cell that never received the projection does not charge ℓ.
- **AT-84** Given a frozen lineage whose only death evidence is destination rejection, when a probe-distinguishing (colluding) fake rejects probes but accepts ordinary traffic, then the term remains a provisional residual labeled *"probe-evidenced, not issuer-confirmed"* on the handle and is never fully retired without issuer expiry or issuer-confirmed revocation.
- **AT-85** Given a non-independent rotation with H < spent_ℓ + M, then registration is refused with `bound-violated:Q_L` [xref C2]; given a downward H revision below spent_ℓ + M, then operations needing the withdrawn labels fail with `bound-violated:Q_L` until an R-IND′ replacement.

## 8. Gated / unavailable in this build

Refusals, labels, and unavailability named in this range (exact strings where the PRD gives them):
- `twin-not-distinct`; `twin-not-independent`.
- `secret-use-denied: outside adapter`.
- `cell-would-seal` (pre-delivery and non-certified-mediated-output paths).
- `secret-budget-zero-veiled-refused` (Tier L veiled output).
- `bound-violated:Q_L` (H_ℓ lowered; charged releases paused).
- `sealed` (constant observable on insufficient capacity; per-secret operation fallback `sealed`/MRA-3).
- `orp-reflection-suspected` (per-secret, automatic), `orp-reflection-detected` (adapter-wide, never automatic).
- `issuance-aborted` (C3 symbol).
- Acknowledgment tokens gating grants: `acknowledged: reveal-equivalent`, `acknowledged: reviewed-not-tested`, `accept-unevidenced-recovery`.
- Unavailable: ℓ's guarantee after downward H revision below spent_ℓ + M (§3.2), labels withdrawn.
- Refused without exact string (PRD names none in range): registration of non-independent version with H < spent_ℓ + M (but see the C2 xref below: `bound-violated:Q_L`); replacement beyond `unevidenced-live-values-per-slot` without acknowledgment; IP with only coarse account-wide authenticators; unclassified operations (AF4); IP with no enumeration/idempotency and non-expiring authority; scheme field whose capacity ℓ cannot cover; veiled declassification at Tier M with H = M; Tier-L local program with agent-readable output without reveal-equivalent ack ("unsupported"); MRA-3 grant without ack; MRA-4 grant without ack; raw sign/MAC/decrypt (no such operation). [impl note] Map these to §6.5 outcomes: `secret-use-denied` with a reason detail, `policy-denied` for policy-creation refusals, `ceremony-required` where a ceremony is the missing input, and `bound-violated:⟨parameter⟩` for bound crossings (e.g. `bound-violated:N_try`, `bound-violated:N_import`, `bound-violated:unevidenced-live-values-per-slot`); keep the exact in-range strings verbatim.
- [xref Appendix decision C2, PRD line 4801] The registration refusal for a non-independent version with H < spent_ℓ + M uses `bound-violated:Q_L`, and after a downward H revision below spent_ℓ + M operations that need the withdrawn labels fail with `bound-violated:Q_L`; use that string rather than a generic one.
- Halts (fail-closed): register/ledger/S_C/quarantine rollback below anchored head; conflicting anchored V-transition records.
- Fail-closed availability loss: partitioned V (no commits, no takeover).
- Labels: *"reveal-equivalent if your agent tries."*; *"reviewed, not tested."*; *"mediated writes/twinless reads: reviewed, not tested (T-DNR)"*; *"the destination holds the value."*; *"probe-evidenced, not issuer-confirmed"*; "claimed revoked"; *"authority possibly live."*; *"authority ceiling: account-wide."*; *"orphan possible"*.
- Claims Ratatoskr explicitly does not make: opacity for an unrestricted request surface at an origin with any reflecting/echoing/comparing path; ≤ Q_L for MRA-1/2/3 mediated responses; local bound against MRA-5.
- [xref §22/adoption table ~line 4140] Until the custodian protocol passes the review gate, S2 carries evidence status `unreviewed` and cannot be labeled enforced-conditional.
- [xref §3.9 V quorum] With 1 operator-run V (bootstrap), the dependent guarantee (Q_L against the operator; commit ordering, anchor integrity) is unavailable and labeled until an independent quorum or hardware counter is present.
- [impl note] T-CELL requires a hardware-virtualized cell. If the build host lacks a supported hypervisor, veiled use should be refused/labeled unavailable rather than run in a weaker sandbox; PRD does not name a string here.

## 9. Dependencies & adopted components

- **HPKE** (adopted HPKE, RFC 9180) for the secret envelope to custodian keys. [impl note] `hpke` or `hpke-rs` crate with the suite recorded in §22.4.
- **MLS** (openmls) — encrypts the whole `secret` message.
- **Biscuit** (`biscuit-auth`, reference implementation) — use policy token (§4.10), attenuable.
- **KT** (§4.1, §7.6) — custodian keys published in the principal's device set with custodian class.
- **HMAC** — keyed fingerprints fp(v) = HMAC(K_fp, v). [impl note] `hmac` + `sha2` (HMAC-SHA-256).
- **TLS** — rustls with aws-lc-rs provider (adopted, §22); destination pinning (TLS, SNI, Host, IP); sidecar local CA for E cells [impl note: `rcgen` for the per-run local CA; `hyper`/`reqwest` built on rustls with custom verifier for pinning].
- **Credential mechanisms named for MRA-1/2**: TLS client authentication; asymmetric HTTP message signatures (RFC 9421); SSH user authentication [impl note: `russh`, `ssh-key`]; asymmetric JWT client assertions (RFC 7523) [impl note: `jsonwebtoken`]; DPoP (RFC 9449); OAuth bearer tokens; AWS SigV4 (HMAC).
- **UUIDv4** as an example identifier scheme.
- **Hardware-virtualized cells** (T-CELL). [impl note] Firecracker / cloud-hypervisor via KVM for L cells; E cells may use a lighter namespace sandbox with forced egress to the sidecar.
- **Hardware monotonic counter** (P-HW) where available. [impl note] TPM 2.0 NV counter via `tss-esapi`.
- **Attestation** of the custodian and cell keys (TEE/attested measured code; T-ROOT).
- **Smartcard/HSM** for local-device adapters (PIN retry counter). [impl note] PKCS#11 via `cryptoki`.
- **Witness-anchored log** with k-of-n release witnesses (§7.6) for `transition-begin` and anchoring.

## 10. Cross-references

- **§3.2** Unavailable guarantees — downward H revision; labels withdrawn.
- **§3.9** Security bounds table — M, N_try, N_import, `unevidenced-live-values-per-slot`, `orp-monitor-cadence`, Q_L, V quorum, `twin-gate-reissue`, twin coverage, gate-minted authority lifetime, secret-use rate; violation semantics `bound-violated:⟨parameter⟩`.
- **§4.1, §7.6** KT device set — custodian key publication; witnesses.
- **§4.10** Biscuit — use policy encoding.
- **§6.5** Typed outcomes vocabulary — `secret-use-denied`, `secret-budget-exhausted`, `secret-budget-unreachable`, `bound-violated`, `ceremony-required`.
- **§17.5** Custodian classes SC-1…SC-3 and enforcement classes X0–X2 (S2 assurance conditional on SC-1/SC-2 and X1/X2 — part 2 table).
- **§17.6** Bridges — handles never cross a bridge.
- **§20.1** Ceremonies — human ceremony per use for non-enumerable/irrevocable authority IPs; authorization ceremony for import activation; reveal `controller`.
- **§21.2** Standing rehearsal harness — reflecting fake for MRA-3/adapter assurance; adversarial extraction suite for MRA-4.
- **§7.11 part 2 (lines 1613+)** — remaining use-policy fields (relay, budget mode, rate, expiry, reveal, acknowledgment), no raw `sign`/`mac`/`decrypt`, S1/S2/S3 carry table, use ledger, zero-trust analysis and residual assumptions (T-DNR, T-ROOT, T-SIDE, T-CRYPTO, T-CELL, T-ENTROPY, T-AF, T-REVOKE, T-ORP-CHANNEL, T-DEPLOY-FORK, T-ROTATE-WEDGE, T-ROLE-SIGNAL, T-TWIN-DOS, T-SWAP-HEURISTIC, T-PROJ-ENTROPY, T-IMPORT-ORACLE, T-VSET-EQUIV, T-PROV-COARSE, T-DEATH-PROBE, T6, T4).
- **Appendix H D1** twin-gating bound proof (p_f, 2^-m special case); **D2** chain rule for average min-entropy (2^(Σc − H)).
- **Appendix decision D3 (~line 4829)** high-value secrets: twin on every call where mintable; every other bearer use `charged`; pass-through refused; spent budget seals until R-IND′ replacement; high-value writes under expiring gate-minted credentials or a §20.1 controller ceremony with label "write side effects: reviewed, not tested (T-ORP-CHANNEL)".
- **Appendix decision C2 (~line 4799)** Q_L bound decision.
- **§10** effect classes / outcome-unknown — IP retry after unknown outcome; at-most-once external effect (T6).
- **§25** V (verifier) open choices.

## 11. Implementation notes

- [impl note] Crate layout: `rtk-secrets-core` (pure, deterministic: MRA classification, twin comparison/release rules, Λ algebra, tier/budget math, CI-5 encoding, closure merging, IP FSM, E-INV checks) so it plugs into the deterministic decision core and simulation harness; `rtk-custodian` (key custody, passport validation, ledger/register/S_C stores, fencing CAS, V client, delivery API); `rtk-sidecar` (egress proxy: grammar enforcement, pinning, injection, scrubbing, twin concurrent execution, redirect handling, local CA); `rtk-cells` (L/E cell runners behind a trait; hypervisor backend + test backend); `rtk-adapters-secret` (bound-use adapter definitions, admission records, identifier schemes); `rtk-verifier` (V: epochs, authorizations, beacons, transitions); CLI glue in `rtk` for `rtk run --secret`.
- [impl note] Model the ledger/register/S_C/quarantine/closure stores as one storage trait with SQLite and PostgreSQL backends; every mutation is an anchored, V-authorized, CAS-on-head write. Use a single "anchored head" row per cell/lineage with `(fencing_token, epoch, seq)` and enforce CAS in SQL (`UPDATE … WHERE token = $presented`).
- [impl note] Highest risk: CI-4′ crash safety and the durable delivery barrier. Build a fault-injection integration test that kills the custodian between each of steps 1–4 and on failover, asserting the invariants of §6 items 106–116. Use the simulation harness for deterministic interleavings of two custodians racing slices and takeovers.
- [impl note] Twin gating must be executed concurrently (`tokio::join!` over two independent connections with shuffled order) and compared on canonicalized projections; comparison and release logic should be pure and property-tested (match ⇒ release; exempt ⇒ dropped).
- [impl note] Λ should be a custodian-side `BTreeSet<LineageId>` per cell instance persisted with the open release transaction snapshot; never derive Λ from cell-reported data.
- [impl note] Make every charged release go through one function `admit_release(cell, L, alphabet, buckets) -> Observable` that performs reserve → compute closure → commit → deliver; the compute closure is not invoked when reservation fails (guarantees "real observation never computed").
- [impl note] Fingerprints: compute HMAC inside the custodian only; never log fp. Low-entropy (H < M) imports must take a branch that never queries the cross-principal index, and the response timing/shape must be identical to the high-entropy path (uniform ack).
- [impl note] Entropy estimator (T-ENTROPY is load-bearing at the Tier-L boundary): implement a conservative estimator (zxcvbn-style for human values via `zxcvbn` crate; length × alphabet after stripping known public prefixes/checksums for tokens); err toward Tier L.
- [impl note] For tests, the "reflecting fake" destinations (echo headers, error bodies, extra fields, credential-function fields, identity-canonicalizing colluder) belong in a shared test-support crate used by both e2e tests and the rehearsal harness.
- [impl note] PRD typo at line 1485: "l joins L" should be read as "ℓ joins Λ".
- [impl note] Real hypervisor cells may be unavailable in CI; provide a test backend that enforces the same channel contract (single custodian channel, completion symbol at scheduled slot) and mark builds without the hypervisor backend as T-CELL-unavailable for veiled use.
