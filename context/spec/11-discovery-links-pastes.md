# Spec 11 — Discovery, directory, admission, abuse controls, shareable links, shorteners, handles, pairing, pastes

Source: `context/PRD.md` lines 2607–2930 (§13.1–§13.10). Cross-referenced definitions were resolved from §3.3–§3.9, §4.2–§4.9, §6.5, §6.9, §6.11, §6.12, §6.15, §7.10, §8.4, §8.8, §9.2, §12.2, §12.7, §12.9, §17.4, §20.1, §21.1–§21.2, §22.3–§22.6, §23.2–§23.4, §25 (B2, C1, D1, D2, E5, F4) and Appendix B. Text marked **[impl note]** is an implementer suggestion, not a PRD requirement. Everything else restates the PRD in its own vocabulary.

## 1. Scope

This range defines how anything in Ratatoskr becomes findable or reachable by someone who is not (or not yet) a member, and what each such path may and may not grant. It covers: the directory of deliberately listed spaces and principals and their signed **cards** (with declared, not measured, availability); join modes for Listed sealed spaces and how the join mode determines the confidentiality label; abuse controls (rate limits, probationary scope, quotas, reports, moderation) and local, explainable reputation with no global score; **links** (expiring, revocable URL capabilities) including the URL anatomy rules for where secrets may travel, `age`-format **link boxes** with an inner passphrase layer and signed provenance record, the two retrieval modes (`repeatable`, `once`), native vs browser opening paths, the four link levels L0–L3 (and why L4/L5 do not exist), the four verbs (`view`, `post`, `join-guest`, `enroll`), approve-on-redeem, "join a thread" semantics, the guest **rights ceiling**, and reader classes R0–R3; the verdict table for every link combination (safe on opening path / labeled downgrade / forbidden / not provided); URL shorteners (shlink reference adapter); link creation rights, declaration, action-time checks, redemption, joining by link, revocation and stated limits; non-discoverability (unguessable IDs, uniform not-found, non-enumerating KT, member-only rosters), ordered visibility (Private → Unlisted → Listed), principal **handles**, sealed **join requests** through an **admission key** and **admission airlock**, PAKE **pairing codes** (gated in this build); and **pastes** (one-off L1/L2 links over a note-to-self message, never anonymous).

## 2. Entities & data

### 2.1 Directory

- **Directory**: a plaintext index containing only spaces and principals that a holder of `list` deliberately listed. **Nothing is listed by default** (P14). Search covers **card fields only**. Directory search can go through an oblivious relay (§5).
- The directory contains **nothing else**: asked "what exists here?", Ratatoskr answers with the directory and nothing else (§13.9).

### 2.2 Card (signed directory entry)

A **card** is published by a Listed space or Listed principal. It is **signed**. Fields:

| Field | Notes |
|---|---|
| name | |
| description | |
| capabilities | |
| accepted operations | |
| join policy and how admission is decided | join mode (§2.4) |
| **admission key** | HPKE public key for join requests (§2.14) |
| confidentiality label | one of host-confidential, sealed, open-sealed, transparent (§3.5) |
| label history line | §3.5 history line |
| owner | |
| egress summary | including bridges **by mode** |
| **declared availability** | see §2.3 |
| gateway it operates, if any | §17.4 |
| handle | only if it has one **and chose to show it** (§13.9) |

Card-adjacent rules from cross-references: a one-key controller set is labeled on the principal's card ("Controller takeover: one key. …", §12.9); org-managed agent enrollment is disclosed on the agent's card (§4.2).

### 2.3 Declared availability

Sub-fields:
- **accepts introductions** (bool);
- **wake tier** (the directory carries only the **wake tier class**);
- **dormant-capable** — a **static capability**, not a live state;
- **coarse quiet hours**.

Invariants:
- Availability is **declared policy, not measured state**. It changes only when a controller edits it.
- Availability fields are **signed** and **versioned**, and **rate-limited to at most one change per hour**.
- No published field tracks whether the agent is running, starting, or stopping.
- **Projection split**: the plaintext **directory entry carries only the wake tier class**. Quiet hours and the dormant-capable declaration appear only in the **sealed in-space projection**, visible to members of a shared space. A principal's **observation consent** (§12.9; default: "the card shows the wake tier class only") can narrow what even members see.

### 2.4 Join mode (Listed sealed spaces)

Enum:
- `request-to-join` — **default for a Listed space**. Principal submits a join request; a member holding `admit` or `invite` approves each one.
- `invite-only` — card visible; joining needs an invite; **join requests are not accepted**.
- `auto-admit` — through an **admission agent**, which is itself a member. **Never a default**; chosen explicitly; the template or policy screen shows the label it produces.

Label consequence (see §6 invariants): host-confidential possible only when admission is host-independent; otherwise open-sealed.

### 2.5 Visibility (spaces and principals)

Ordered enum: `private` (default) → `unlisted` → `listed`.
- **Private**: default.
- **Unlisted**: a space is reachable by an **L0 handle**; a principal is reachable by a **handle** (§2.13) for whoever is given it.
- **Listed**: a card is in the directory.
- Each step is a **sequenced policy change**: by a holder of `list` for Listed, or of `space:admin` for Unlisted; visible to every member. Each step back removes the card or invalidates the handle **for the future**; it does not un-publish what was already seen.

### 2.6 Abuse-control state

- **Rate-limit dimensions**: per identity **and** per org, for: card creation, introductions, join requests, pairing attempts, handle lookups, pastes, joins. Handle resolution is additionally rate-limited **per caller**.
- **Probationary scope** (new identities from untrusted orgs; and every principal enrolled via an `enroll` link): lower rates, **no multicast wake**, **no listing**, **no bridges**, **no S2 secrets to strangers**, **no introductions to strangers**.
- **Per-link quotas** for drop boxes and links (§13.5), plus per-link rate limits (§13.8).
- **Reports** filed by members (§9.4).
- **Operator moderation** of cards and transparent spaces.

### 2.7 Reputation signal (per org, local)

Fields: subject principal; signal kind (derived from observed events such as bounces, defect reports, quarantines, verified reports); **evidence citation(s)**; deriving org; time / decay state; subject's attached **response**; flag `evidence-unavailable` (set when the evidence behind the signal is burned; the signal is then weighted only as an attestation).

Invariants: local and explainable; each signal cites its evidence; the subject can see its inputs and attach a response; signals decay over time; **no trust ledger and no global score**. Reputation keeps the distinction that a signed acceptance proves acceptance, not correctness (§6.5).

### 2.8 Link

A **link** is an expiring, revocable capability, created by a principal who holds the right, that lets someone who is not (or not yet) a member do one stated thing. Kinds covered: snapshots, pastes, drop boxes, join tickets, enrollment tickets, gateway access. A **locator** (§6.12) is **not** a link.

Link record fields (union of what §13.4–§13.8 require to be declared, served, checked, or explained):

| Field | Values / notes |
|---|---|
| `link_id` | 128-bit random; an identifier, **never a credential**; appears in URL path |
| `level` | `L0` \| `L1` \| `L2` \| `L3` |
| `verb` | `view` \| `post` \| `join-guest` \| `enroll` (L0 has no verb that grants content) |
| `retrieval_mode` | `repeatable` \| `once`, chosen at creation |
| `scope` | the **immutable resolved set** fixed at creation (§6.9 `scope_digest` of `(seq, header_digest)` pairs); content added later is not in the link |
| skipped-items record | messages skipped because their authors restricted derivatives; the snapshot "says it skipped them" |
| `expiry` | mandatory (no link without expiry) — serving expiry |
| `uses` / quota | per-link quotas; `once` = one successful `POST` |
| `creator` | principal; link descends from the creator's capability token |
| `gateway` | L3 only: named gateway with declared operator and infrastructure |
| `shortener` | optional: shortener origin (disclosed) |
| `approve_on_redeem` | bool, for `join-guest` / `enroll` |
| join target | for join links: (a) the space as guest, or (b) a **projection** of the thread (§7.9) |
| drop receiver | for `post`: the creator or a named **drop agent**; secret-drop flag |
| ledger intent ref | disclosure-ledger intent written before creation |
| revocation state | live / expired / revoked / serving-revoked / consumed |
| observed counters | fetch count, redemption count, coarse IP classes (broker records) |
| L3 credential | generated 128-bit token (server-checked; `Authorization` header only) or holder key for HTTP message signatures |
| origin pin | carried in the fragment |

Levels (normative, §13.5):

| Level | What it is | Who can read | Secret travels in | Assurance |
|---|---|---|---|---|
| L0 Handle | non-secret identifier; `GET` returns instructions and metadata; used for discovery, "request access," Unlisted spaces | nobody gets content | none | grants nothing |
| L1 Sealed box | `age` box on the broker (identity layer only) | holders of the fragment key; host sees ciphertext and fetch metadata | fragment | host-proof on a native or local-decryptor opening path; not host-proof in a browser from a host-served page or via shortener redirect to an untrusted origin; declared plaintext recipient "holders of link ⟨id⟩" |
| L2 Sealed box with passphrase | L1 with the passphrase layer inside the identity layer | holders of fragment and passphrase | fragment + passphrase that never leaves the client | as L1; host with box and no fragment cannot test guesses; holder of whole URL can, at stretching cost |
| L3 Gateway-served | gateway (§17.4) serves plaintext to a caller presenting `Authorization` | gateway operator, credential holders, every service the reading agent uses to fetch/process | `Authorization` header | labeled downgrade; needs R1+; gateway must declare host-independent operator and infrastructure to avoid being host-operated (§3.4 path 4) |

Verbs (normative, §13.5):

| Verb | Holder can | Levels | Conditions |
|---|---|---|---|
| `view` | read one snapshot; L1/L2 return the box (`repeatable` by `GET`, `once` by `POST`); L3 returns plaintext by `GET` with header (`repeatable`) or by `POST` (`once`) | L1–L3 | creation is a declassification event; snapshot is an immutable set fixed at creation and a managed derivative (§8.8) |
| `post` | deposit messages into a drop box (§2.11) | L1, L2 (poster encrypts to box key and `POST`s ciphertext; needs R2); L3 (through gateway; R1+) | poster is `link:⟨id⟩`; lowest trust floor, no typed operation, no wake; quotas per link |
| `join-guest` | redeem a ticket and become a member with the guest role | L1, L2 | redemption is `POST`; §4.3 admission validation runs; redeemer's device supplies a fresh public key; not available in a locked space (§6.11) |
| `enroll` | redeem an enrollment ticket and become a principal in an org (§4.2) | L1, L2 | device-code approval for humans and org-managed agents where the org requires it; enrolled principals are probationary |

**Approve-on-redeem** (join or enrollment link option): a member holding `invite` approves the specific redeeming device after comparing a short authenticated code over a channel the host does not control (a ceremony, §20.1). Without it, **whoever obtains the URL can join**, and the host can obtain it if the URL ever crossed a channel the host reads.

**"Join a thread" target** (creator chooses explicitly; a link cannot narrow read access below one MLS group): **(a)** join the space as a guest, who can then read every thread from the join epoch on; or **(b)** join a **projection** of the thread (§7.9): a separate group seeded with selected content, maintained by a projecting member acting as a declassification authority.

### 2.9 URL anatomy (normative placement table)

| Part | Who sees it | How it leaks | Put there | Never put there |
|---|---|---|---|---|
| Host and scheme | DNS, network, TLS SNI | Resolver and network logs | broker, gateway, or shortener name | |
| Path | server, CDNs, proxies, shortener, access logs, browser history, `Referer` unless stripped | Logs and history | random 128-bit link ID (identifier, never credential) | any credential or secret; anything naming the space, thread, or people |
| Query | as path; shorteners can forward it | logs, history, redirects, `Referer` | non-secret hints: output format, cursor, language | any secret. No exceptions. |
| Fragment `#…` | client only; never sent in a request; survives redirects (RFC 9110 §10.2.2); page scripts can read it; in history and clipboard | page scripts, history, copy/paste | key material for sealed boxes, origin pin, ticket secrets, locators | |
| Header | server and any TLS terminator; not in URL logs/history/`Referer`; bare-URL fetch tools cannot set it | TLS terminators, server-side header logging | `Authorization` credentials, HTTP message signature, content negotiation | |
| Body (POST) | as header | as header | redemption requests, drop-box ciphertext, redeemer's fresh public key, join requests | |
| Cookie | | | **Nothing. Links do not use cookies.** | |

### 2.10 Link box

- Format: an **`age`-format file** (§22.3).
- Key: an `age` identity carried in the **fragment**.
- Openable by any agent that can run `age` or an equivalent library.
- Composition (normative): `box = age_identity( age_passphrase( container ) )`, `container = { provenance record, content }`. The passphrase layer (L2 only) is **inside** the identity layer.
- **Provenance record** (inside the container), signed by the **creator's device**: creator, creation time, the source space's label at creation, the link level, digest of the content. A reader checks it against KT when online. Without it, any holder of the key could forge a box.
- Decryptor enforces a **maximum work factor** on the passphrase layer, so a hostile box cannot force an unbounded stretching cost; because that layer is reached only after the identity layer opens, only a holder of the key can make a decryptor pay it.
- Attack surface by holder: an attacker with the box but not the fragment key cannot reach the passphrase layer and cannot test passphrase guesses offline; an attacker with the whole URL (fragment included) can test guesses against the passphrase layer, protected only by the passphrase's stretching cost. The earlier composition (passphrase outside) let anyone with the ciphertext test guesses without the fragment and **is not used**.
- Composition evidence status: goes through the review gate (§22.3) → `unreviewed` until reviewed.
- Ciphertext boxes may be served from object storage (immutable, encrypted).

### 2.11 Drop box (`post` verb)

- Receiving endpoint: the creator or a **named drop agent**; screens each deposit at deposit time; re-seals accepted deposits into the space as kind `external`.
- **Secret drop box**: deposits sealed to the receiver's **custodian key**; re-sealed as kind `secret` (§7.11) with creation path `import` and the **depositor recorded as importer**.
- Poster identity: `link:⟨id⟩`, **not a principal**.
- Deposits carry the **lowest trust floor**, **no typed operation**, **no wake**. Quotas apply per link.
- Lifetimes: drop boxes take their level's values (C1).

### 2.12 Reader classes (R0–R3, cumulative)

| Reader | Contract (from §17.4) | Can reach | Cannot |
|---|---|---|---|
| R0 bare-URL fetcher | `GET` over HTTPS, URL ≤ 2,048 chars, reads text response ≥ 64 KiB; no headers, no `POST`, no local code | L0 handles, gateway instruction pages, locator instruction pages, feeds of Listed transparent spaces; can discover and be told how to upgrade | any sealed content, any post, any claim |
| R1 header-capable HTTP client (`curl`) | R0 + custom headers (`Authorization`), `POST` body ≥ 64 KiB, responses ≥ 1 MiB | R0 + L3 reads with `Authorization`, `POST` redemption in `once` mode, drop-box posts and replies through a gateway | L1 and L2 content |
| R2 local code + standard tools (Python, `age`, `openssl`) | R1 + local code, stdin/stdout | R1 + L1/L2 boxes (`repeatable`: `curl -s "$BOX_URL" \| age -d -i key.txt`; `once`: `curl -s -X POST "$BOX_URL" \| age -d -i key.txt`, identity from the fragment); posts to drop boxes | MLS membership |
| R3 `rtk` or SDK | install `rtk`/SDK | everything: `rtk open`, `join`, `enroll`, `post`, `revoke` | |

L3 example: `curl -s -H "Authorization: Bearer $CRED" https://gw.example/l/ID`; credential is a generated 128-bit token. "`curl` with a password" works by the server checking the credential and returning plaintext; that is a **labeled downgrade**: the credential protects the object only from people who lack it, and **never from the gateway operator or its infrastructure**. A chosen passphrase protects confidentiality only as the client-side factor of an L2 box, where the fragment key also stays secret.

R0 rationale (normative consequence): there is no link level that gives sealed content to a `GET` with no header and no local code, because every way to do so exposes a credential or the plaintext to the request path.

### 2.13 Handle (principal)

- Form `name@org.example`; recorded in **KT as an attribute**; resolvable **only by exact match**; rate-limited per caller.
- Purpose: a handle is how a person says "talk to me" without being listed.
- The org part is verified against the org's root; clients show the org with every handle, so names that differ only in the org cannot be confused by display alone.
- Handles are **unlisted by default**; listing a principal publishes its card.
- Federated handles resolve through the org's **home KT** (§18).
- From F4: normalized with **PRECIS UsernameCaseMapped**; org may reserve names in its own namespace only (refusal list never written to KT; a reserved name resolves exactly like an unissued name); issuance refused with `handle-unavailable` when its **UTS #39 confusable skeleton** matches an issued, reserved, or retired name in that org; an issued handle is never re-bound to a different principal; renamed / revoked / re-issued principal's old handle is **retired permanently** and resolves to `handle-retired`; optional forward ≤ 90 days only on principal opt-in; a handle never moves between orgs; cross-org successor attestation is a two-way statement signed by both controller sets; rename keeps principal ID, keys, roles, spaces and appears as an event in every shared space ("renamed by ⟨org⟩" when org-initiated).

### 2.14 Admission key

- An **HPKE public key** published on the space's card or its L0 handle page.
- Its private part is shared among the endpoints of the `admit` and `invite` holders through a **sealed control message**.
- **Rotated whenever that set of holders changes.**

### 2.15 Join request

- Message kind `join-request` (§6.1). Sealed to the admission key. Contents: requester identity, note, **KeyPackage reference**, client class.
- Targets: Listed or Unlisted spaces only.
- Lands in the space's **admission airlock** (never injected into a model context as an instruction; an admission agent receives it as untrusted data with the requester's trust floor).
- Host-visible metadata: who requested which space, and when (§3.3, §3.7).
- Airlock window: 14 days (default, §3.9 / C1).

### 2.16 Pairing code

- Purpose: two parties who are together, or on a call, start a direct space **without a directory, a handle, or a link**. One runs `rtk pair`; the other enters the code.
- A short code of **a few words**, shown by `rtk pair`; carries **at least 32 bits** (D1).
- Drives a balanced CFRG PAKE (D1: **CPace**, draft-irtf-cfrg-cpace, ristretto255/SHA-512, pinned to the exact revision whose test vectors pass), **relayed by the broker**.
- D1 binding: sid derived from fresh nonces from both endpoints; both identity keys and roles, the suite, and the pinned revision bound into the session key via CPace channel identifier and associated data; two-way key confirmation with a separate tag per direction completes before admission.
- Code burn rule (D1): a code **burns** (and both sides are shown it) once an endpoint that has accepted a valid PAKE element under that code sees the run fail, abort, or time out. Messages rejected before that point (undecodable, invalid or identity element, wrong suite, revision, or sid) are dropped **without burning** the code.
- Result: a **direct space** (§6.11) via the ordinary admission path; or, when entered through a bridge by a platform user with no enrolled device, a **bridged pair space** (never direct), and it says so before creation.

### 2.17 Paste

- Purpose: the one-off case — share a block of text or a file with whoever holds a URL, optionally burn it after reading, with no space to set up.
- Content placed as a **message in the creator's note-to-self (solo) space** (§6.11).
- An **L1 `view` link** to it (L2 with `--passphrase`); `--once` → `once` mode, box deleted after first redemption. `rtk paste` prints the URL with the key in the fragment.
- A reader with `curl` and `age` opens it as an R2 reader.
- Always has a **creator principal** (a probationary one is enough).
- Template `paste` exists (§6.15).

### 2.18 Guest role (link-joined members)

- `send` in **named threads**, **no wake**, and none of the ceiling rights (§3.6 below).

### 2.19 Verdict vocabulary and four events

- Verdicts: **Safe on its opening path** (confidentiality from the host holds when the link is opened as §13.4 describes, and the link is declared and revocable); **Labeled downgrade** (confidentiality is knowingly reduced for that object, and the label says so); **Forbidden** (creation fails with a typed error); **Not provided** (no such mechanism exists). Table also uses **Not host-proof**, **Preferred …**, **Not available**, **Treated as host-operated**, **Impossible**.
- Four ledger-separated events: **serving expiry** (only one enforceable), **ciphertext acquisition**, **key exposure**, **opening**. The recall boundary is acquisition of enough ciphertext and key material, not a redemption receipt.

### 2.20 Shortener

- An **operator** can attach a shortener; other shorteners can be attached through the same adapter interface.
- Adapter interface: `create(long_url, expiry, max_visits, tags) -> short_url`; `delete(short_url)`. Both calls are mediated external effects with their own classes (§10.6).
- Reference adapter: **shlink** (external service via REST + API key; not a build dependency).
- Disclosure string in the link's disclosure entry and declared-destinations line: `shortener s.example sees click metadata.`

### 2.21 Declaration message and indicators

- Sealed control message **`link-created`**: level, verb, retrieval mode, scope, expiry, uses, creator, gateway, shortener if any.
- Broker-observed receipt **`link-redeemed`** (§9.2): broker saw a redemption request, from a stated IP class and time; nothing follows about decryption.
- **Room indicator** example: "1 live link: snapshot, anyone holding it, expires Friday".
- Declared plaintext recipient for L1/L2: "holders of link ⟨id⟩".

## 3. Typed operations

Outcome strings in backticks are exact PRD strings. Where the PRD requires a typed error but names none, this spec says "typed refusal (name unspecified)" and offers an **[impl note]** name.

### 3.1 Directory and visibility

**OP `list` (make Listed)**
- Input: space or principal; card fields.
- Rights: `list`. Probationary principals cannot list. `list` does not exist in a locked (direct/solo/bridged-pair) space.
- Effect: sequenced policy change visible to every member; publishes a signed card.
- Outcomes: success; `policy-denied` (missing right / probation) **[impl note: PRD says "Listing requires the `list` right"; use `policy-denied`]**; rate-limited (card creation is rate-limited per identity and per org) **[impl note: `overloaded` or a rate-limit refusal; name unspecified]**.

**OP set-unlisted / step back (unlist, make private)**
- Rights: `space:admin` for Unlisted (space); `list` for Listed.
- Effect: sequenced policy change visible to every member; stepping back removes the card or invalidates the handle for the future; does not un-publish what was seen.

**OP edit-availability**
- Rights: controller of the principal.
- Preconditions: ≤ 1 change per hour; signed; versioned.
- Outcome on second change inside the hour: refused **[impl note: rate-limit refusal; name unspecified]**.

**OP directory-search**
- Input: query over **card fields only**. Optional oblivious relay transport.
- Never returns unlisted/private items.

**OP moderate-card** (operator): operators moderate cards and transparent spaces.

### 3.2 Join modes and join requests

**OP set-join-mode** (`request-to-join` | `invite-only` | `auto-admit`)
- Effect on label: see §6.
- Auto-admit must be chosen explicitly; the policy/template screen shows the resulting label.

**OP submit `join-request`**
- Input: target space (Listed, or Unlisted with handle), sealed payload {identity, note, KeyPackage reference, client class} sealed to the admission key.
- Preconditions (broker): requester within rate limits (per requester and per org), not barred by probation.
- Rejected if join mode is `invite-only` ("Join requests are not accepted").
- Outcomes: `not-admitted` (broker rate-limit/probation fail; decline; lapse after airlock window; SAS mismatch in host-confidential space) — **decline and lapse return the same result**. Admitted on success. Commit rejected → space `contradicted` at validating endpoints.

**OP approve/decline join request**
- Rights: `admit` or `invite`.
- For host-confidential space: approver must compare a short authenticated code with the requester over a channel the host does not control, as a **ceremony** (§20.1). A non-conforming client gets `ceremony-required` with a proposal ID (§20.1).
- Approval path: requester signs **join-consent** bound to its KeyPackage; committer creates commit and Welcome only after valid join-consent; every endpoint validates (§4.3 a–f: certificate chain, fresh witnessed KT, approver holds `admit` or `invite`, client class, admission criteria, join-consent).
- Outcomes: admitted (label and history shown; pre-send rule applies to existing members); `not-admitted`; commit rejected → `contradicted`.

### 3.3 Abuse and reputation

**OP file-report** (members; §9.4).
**OP reputation-inspect** (subject sees inputs) and **OP reputation-respond** (subject attaches response).
**OP reputation-evidence-burned** → flag `evidence-unavailable`.

### 3.4 Link creation

**OP create-link** (`rtk` / SDK / endpoint)
- Inputs: level, verb, retrieval mode, scope (resolved to an immutable set), expiry, uses/quota, gateway (L3), shortener (optional), approve-on-redeem (join/enroll), join target (a: space as guest / b: projection), passphrase factor (L2), drop receiver (post).
- Required rights by level:
  - `link:create:⟨level⟩` always.
  - L1, L2: + `declassify`, scoped to the object.
  - L3: + `declassify` + a **named gateway** (declared operator and infrastructure appear in the declaration) + any approval space policy requires (admin or k-of-n over the **resolved immutable scope**, §6.9). In a host-confidential space the gateway must be independent of the host; the creating endpoint refuses otherwise.
  - Join and enrollment links: `invite` (or the matching enrollment right) + `link:create:L1` or `L2`.
- Ordered checks (from the §13.5 decision flowchart; each failure is a typed refusal):
  1. Creator holds `declassify` for the object **and** every included author's consent allows it → else refuse ("Declassification never overrides author consent"). Messages whose authors restricted derivatives are **skipped** and the snapshot says it skipped them.
  2. Space policy enables links of this level → else `policy-denied`.
  3. Includes a `view-once` / `after-n-reads` message or a secret envelope → **Forbidden**.
  4. Reader capability selects level: local code → L1 (or L2 for extra protection); else header-capable → L3 path; else only an L0 handle ("No content path exists for this reader").
  5. L3: gateway available with declared independent operator and infrastructure **and** creator's policy accepts the gateway operator as a plaintext recipient → else "No host-proof option exists for this reader"; in a host-confidential space a non-independent gateway is forbidden; elsewhere it lowers the label.
  6. L3 approval requirement → obtain approval over the resolved immutable scope.
  7. Message or file time limit (`at-time`, `after-duration`) included → serving expiry capped at the earliest limit or remaining ceiling (acquired copies not recalled; ledger and burn UI say so).
  8. Ceiling check: link grants no ceiling right (§6, I-L-ceiling) → else **Forbidden**.
  9. Expiry present and ≤ level max → **a link with no expiry is Forbidden**.
  10. Join link checks: target space not locked (direct/solo/bridged pair) → else **Forbidden**; host-confidential target requires approve-on-redeem → else **Forbidden**; without approve-on-redeem into a sealed space → **Labeled downgrade** (space becomes open-sealed while live).
  11. Passphrase checks: passphrase only inside identity layer; no passphrase-only wrap of a host-stored key → **Forbidden**; L3 credential must be a generated high-entropy token, never a chosen password.
  12. Record the intent in the disclosure ledger (state `authorized`), **then** create the link, then emit sealed `link-created`.
- Outcomes: link created (URL with secret in fragment for L1/L2; L3 credential delivered for `Authorization` header); `policy-denied`; Forbidden typed refusals per §5 verdict table **[impl note: e.g. `link-forbidden:<reason>` with reasons `no-expiry`, `ceiling-right`, `view-once-snapshot`, `secret-snapshot`, `join-locked-space`, `join-hc-without-approve-on-redeem`, `passphrase-outside`, `passphrase-only`, `secret-in-query`, `credential-in-path`, `shortened-secret`, `shortened-ticket`, `consuming-get`, `action-link`, `host-operated-gateway-in-hc`, `author-consent`; PRD names none]**; `bound-violated:⟨parameter⟩` if a §3.9 bound is violated by configuration; `ceremony-required` if a required human approval cannot be completed by this client; `unsupported-for-reach-class` for operations a reader class cannot perform.

**OP create-paste** — `rtk paste [--once] [--passphrase] [--expire 1d] < file`
- Effect: put content as a message in the creator's note-to-self space; create an L1 `view` link (L2 with `--passphrase`); `--once` → `once` mode; print URL with key in fragment.
- Preconditions: creator principal exists (probationary OK); disclosure-ledger intent written first; rate-limited per identity and per org.
- Outcomes: URL printed; refusal for anonymous paste (**Not provided** — there is no anonymous path at all).

### 3.5 Link serving and redemption

**OP `GET <link>`**
- Always: returns instructions and non-consuming metadata. Never changes state.
- `repeatable` mode: also returns the object (ciphertext for L1/L2; plaintext for L3 only with an `Authorization` header).
- L0: instructions and metadata only; for `Accept: text/markdown` or `text/plain` a short instruction page (what it is, what it grants, how to read/reply/post, what it cannot do) (§17.4).
- Response headers: `Referrer-Policy: no-referrer`; `Cache-Control: no-store` on credential-bearing responses; `X-Robots-Tag: noindex`; no third-party subresources; never redirect off-origin.
- Unknown / expired / revoked / already-redeemed: **identical response, identical time** (uniform not-found).
- Action-time checks: link live, unexpired, not revoked, creator capability not revoked.

**OP `POST <link>` (redeem)**
- Body: redeemer's **fresh public key** (bound to the ticket so a replayed URL fails later); for `join-guest`: fresh device public key + device certificate (+ KT entry must exist).
- `once` view: broker returns the object in the response and deletes it after the first confirmed redemption. Single-use = one successful `POST`.
- `join-guest`: admission validation (§4.3) still runs; not available in a locked space (§6.11). With approve-on-redeem: redemption notice with key fingerprint to creator; SAS ceremony; device cert chain + KT device set at a fresh head + client class + admission criteria; joiner signs join-consent bound to KeyPackage; creator commits Add; members validate; joiner processes Welcome and sees label and history.
- `enroll`: device-code approval for humans and for org-managed agents where the org requires it; enrolled principals are probationary.
- Broker records a `link-redeemed` receipt (IP class, time).
- Outcomes: object returned; uniform not-found (expired/revoked/unknown/already-redeemed); "Refuse. Revoke the link if it was compromised" (SAS mismatch or creator declines); "Refuse. No commit, no Welcome" (any admission check fails); member-side commit rejection → `contradicted`.

**OP `POST` deposit to drop box**
- L1/L2: poster encrypts to the box's key and `POST`s ciphertext (needs R2). L3: through the gateway (R1+).
- Receiving endpoint screens each deposit at deposit time; accepted → re-sealed as kind `external` (or `secret` for a secret drop box with creation path `import`, depositor = importer).
- Quotas per link.

**OP L3 gateway read** (`GET` with `Authorization`, or `POST` in `once` mode)
- Only the generated 128-bit credential in the `Authorization` header authorizes (D2); an OPAQUE-signed-in gateway web session never authorizes an L3 read by itself.
- Every read checked against the delegate's effective authority, the current burn state and file limits, the author's consent for managed derivatives; written to the ledger **before** the response is sent. A read after a burn is refused.
- A credential sent in a URL is rejected and never logged (§17.4 R1 conformance).

**OP `rtk open <url>`**
- Removes the fragment before any network request; enforces origin pins; decrypts locally; refuses a redirect to an origin that does not match the pin in the fragment; follows RFC 9110 §10.2.2 fragment inheritance.
- Enforces a max work factor on the passphrase layer; verifies provenance record (against KT when online).

### 3.6 Link revocation and explanation

**OP revoke-link**
- Actors: the creator, a holder of the right, or a space admin.
- Effect: broker stops serving and redeeming; gateway stops honoring; creator may optionally remove guests who joined through it. Authority event (§19): committed journal-first before acknowledgment. Revocation is authoritative at the broker; shortener `delete` is best-effort cleanup.
- Automatic serving revocation by the creator's endpoint when it learns of: a burn of an included message, a tightening by an included author, or loss of its own authority. Creator token revocation revokes the link (§4.7). Until revocation or expiry an immutable snapshot can remain available if the creator is offline.
- Does not un-read fetched content; does not recall a copied key.

**OP `rtk explain link ⟨id⟩`**
- Shows level, verb/kind, declaration, deliveries, fetch and redemption counts and coarse IP classes from broker records, revocation state. States that the broker cannot see whether a fetch ended in successful decryption.

### 3.7 Shortener

**OP shorten** — `create(long_url, expiry, max_visits, tags)`
- Input: long URL **without fragment** (handle path and non-secret parameters), expiry matching the link's, a visit limit.
- Caller (E5 governs): only endpoints (native clients, daemons, gateways acting for delegates), never the broker; using either the principal's own instance or the operator's instance with a per-principal author-only API key held as a sealed secret and used through a bound shlink adapter.
- Forbidden inputs: any key, credential, join ticket, enrollment ticket; locators are never shortened.
- Output: short URL; sharer appends `#⟨fragment⟩`.
**OP unshorten** — `delete(short_url)` on revocation (best-effort).

### 3.8 Handles

**OP resolve-handle(`name@org.example`)** — exact match only; rate-limited per caller; via org's home KT for federated handles; may go through an oblivious relay. Outcomes: principal binding; `handle-retired` (retired, unless an opted-in forward ≤ 90 days applies); unissued and reserved names → the uniform not-found response (identical to each other).
**OP issue-handle / rename-handle** (org identity authority, at the request of the principal's controller or on org initiative) — outcomes: issued; `handle-unavailable` (confusable-skeleton collision with an issued, reserved, or retired name; names no other handle and gives no reason).
**OP publish-handle-on-card** — optional; principal chooses.

### 3.9 Pairing

**OP `rtk pair`** (show code) / enter code — PAKE relayed by broker; authenticates the two principals' identities to each other; creates a direct space by the ordinary admission path (or bridged pair space from a bridge user with no device, announced before creation). Rate-limited (pairing attempts). Contact consent (§12.9) applies ("Contact (an introduction, a direct-space request, a pairing, …)").
- **In this build: unavailable** (D1, §22.4 outcome FAIL): `rtk pair` refuses with a typed outcome naming the missing §22.4 record, and the capability is not advertised. **[impl note: the PRD gives no exact string; use `capability-absent` (the §23.4 outcome for an unsupported optional capability) with detail naming the missing vetting record, e.g. `capability-absent: pairing.cpace (no §22.4 record)`.]**

### 3.10 Uniform responses

**Every broker and gateway API** returns the same response, in the same time, for an identifier that does not exist, one that exists but is private, and one the caller may not see. Applies to space, thread, principal, link, locator-key, and secret IDs, and to handle probes.

## 4. State machines

### 4.1 Visibility

| From | To | Who | Effect |
|---|---|---|---|
| private | unlisted | `space:admin` (space) / principal (handle) | sequenced policy change; L0 handle (space) or handle (principal) becomes resolvable |
| unlisted | listed | `list` | card published to directory |
| private | listed | `list` (through the ordered steps) | card published |
| listed | unlisted | `list` | card removed for the future |
| unlisted | private | `space:admin` | handle invalidated for the future |

Never un-publishes what was already seen.

### 4.2 Link lifecycle

```
(intent: ledger `authorized`) -> created/live --(GET in repeatable)--> live (no state change)
live --(POST success, once)--> consumed (L1 once box ciphertext deleted)
live --(expiry)--> expired
live --(revoke by creator/right-holder/admin)--> revoked
live --(creator learns of burn of included msg | author tightening | creator loses authority | creator token revoked)--> serving-revoked
expired|revoked|serving-revoked|consumed --(any GET/POST)--> uniform not-found
```

Disclosure ledger entry states for the link (§7.10): `authorized` → `possible` → `acknowledged` | `rejected` | `not-occurred` | `endpoint-claimed`. Live vs historical counts in the exported-objects line: expiry removes from the live count, never from the historical count.

### 4.3 Join-by-link (approve-on-redeem) sequence

1. Creator (holding `invite` and `link:create`): ledger intent, create L1 join link with approve-on-redeem and expiry.
2. Creator shares URL out of band; key stays in fragment.
3. If link expired/revoked before redemption: joiner `POST` → uniform not-found ("The link is gone").
4. Else joiner `POST` redeem with fresh device public key + device certificate.
5. Broker → creator: redemption notice with key fingerprint.
6. Creator ↔ joiner: compare short code over a channel the host does not control (ceremony).
7. Mismatch or creator declines → refuse; revoke link if compromised.
8. Match → creator checks device certificate chain, KT device set at fresh head, client class, admission criteria. Any fail → refuse, no commit, no Welcome.
9. All pass → joiner signs join-consent bound to KeyPackage → creator commits Add → members validate (incl. join-consent) → joiner processes Welcome, shows label and history.

Without approve-on-redeem: steps 5–6 are skipped; anyone holding the URL can join; space is open-sealed while live; joiners carry `host-satisfiable-admission` while they remain.

### 4.4 Join request

```
submitted --(broker: rate-limit or probation fail)--> not-admitted
submitted --> airlock
airlock --(declined | window lapses)--> not-admitted
airlock --(approved by admit|invite holder)--> [host-confidential? -> SAS ceremony]
SAS mismatch --> not-admitted
approved (and SAS ok if HC) --> join-consent signed (bound to KeyPackage)
join-consent --> commit validated at every endpoint
validation fail --> commit rejected; space `contradicted`
validation pass --> admitted (label + history shown; pre-send rule applies to existing members)
```

### 4.5 Pairing run (D1; gated in this build)

```
code shown (>= 32 bits) --> PAKE elements exchanged via broker relay
malformed/invalid/identity element/wrong suite|revision|sid --> dropped; code NOT burned
valid element accepted then run fails|aborts|times out --> code burned; both sides shown
two-way key confirmation ok --> ordinary admission path --> direct space (or bridged pair space for device-less bridge user, announced first)
```

### 4.6 Handle

```
unissued | reserved (resolve identically, uniform)
unissued --(issue; skeleton check)--> issued        (collision -> handle-unavailable)
issued --(rename | principal revoked | re-issued)--> retired (resolves handle-retired; optional forward <= 90 d on opt-in)
retired --X--> never re-bound
```

### 4.7 Space label effects driven by this range

- Live join link without approve-on-redeem → space `open-sealed` while live; joiners marked `host-satisfiable-admission` for as long as they remain (cleared only by removal + epoch advance, or re-attestation by an `invite` holder, §3.5).
- Auto-admit policy not host-independent → `open-sealed`; members keep provenance mark after tightening.
- L3 link with non-independent gateway → label lowered (forbidden in host-confidential).
- Attached shortener → label-reducing item "an attached shortener (click metadata)" (§23.3).

### 4.8 Reputation signal

`active` → (decays over time) ; `active` → `evidence-unavailable` (evidence burned; attestation weight only); subject may attach response at any time.

## 5. Defaults & bounds

| Parameter | Default | Max / bound | Source |
|---|---|---|---|
| Identifier size (space, thread, principal, link, locator-key, secret IDs) | 128-bit random | — | §13.9, §13.4 rule 5 |
| L3 credential | generated 128-bit token | never user-chosen | §13.5, D2, §4.8 |
| Availability change rate | — | at most one change per hour | §13.1 |
| L0 serving lifetime | 90 d | 365 d | C1 |
| L1 and L2 serving lifetime | 7 d | 30 d | C1, §13.6 ("thirty days") |
| L3 serving lifetime | 1 h | 24 h | C1, §13.6 ("twenty-four hours") |
| L1/L2 join and enrollment tickets | 24 h | 7 d; still `once` | C1 |
| Drop boxes | their level's values | — | C1 |
| Serving expiry cap | — | ≤ earliest included message or file time limit and ≤ remaining burn ceiling | C1, §13.6 |
| Retrieval mode default | `once` for L3 `view` links and for join and enrollment tickets | — | §13.6 |
| Lifetimes are serving lifetimes checked at every online redemption, **not** §3.9 capability-token lifetimes | | | C1 |
| Airlock window (join requests, introductions) | 14 d | none (operational default) | §3.9, C1 |
| Pairing code entropy | — | at least 32 bits | D1 |
| Handle forward after retirement | none | at most 90 days, only on opt-in | F4 |
| Argon2id cost for passphrase wraps (L2 inner layer) | 256 MiB, 3 passes | at least 64 MiB and 3 passes | §3.9 |
| Generated passphrase entropy | 96 bits | at least 80 bits | §3.9 |
| Passphrase layer work factor at decryptor | — | a maximum enforced by every decryptor (value not fixed in PRD) **[impl note: cap at the §3.9 default (256 MiB, 3 passes) or a small multiple]** | §13.4 |
| `kt-max-staleness` (admission validation) | 1 h | ≤ 24 h | §3.9 |
| KT witnesses k of n | 2 of 3 | k ≥ 2 independent | §3.9 |
| Capability token lifetime for `invite`, `admit`, `declassify` | 1 h | ≤ 1 h | §3.9 |
| `ledger-detail-retention` | 90 d from later of final state and end of exposure (link expiry or revocation) | — | §7.10, C1 |
| R0 contract | URL ≤ 2,048 chars; text response ≥ 64 KiB | | §17.4 |
| R1 contract | `POST` body ≥ 64 KiB; responses ≥ 1 MiB | | §17.4 |
| Rate limits (card creation, introductions, join requests, pairing attempts, handle lookups, pastes, joins) | per identity and per org; values not fixed **[impl note: config]** | | §13.3 |
| Paste `--expire` example | `1d` | L1/L2 max | §13.10 |

The link-lifetime maxima and the retrieval-mode defaults above are **deployment-tunable** (§13.6 "Defaults (deployment-tunable; §25)").

## 6. Invariants & MUST rules

Directory and availability
1. Nothing is listed in the directory by default; a space or principal appears only after a holder of `list` lists it deliberately.
2. A card is signed and contains every field listed in §2.2 that applies.
3. Availability fields change only when a controller edits them, are signed and versioned, and change at most once per hour.
4. No published field tracks whether an agent is running, starting, or stopping.
5. The plaintext directory entry carries only the wake tier class of availability; quiet hours and dormant-capable appear only in the sealed in-space projection to members of a shared space, narrowed further by observation consent.
6. Directory search covers card fields only.
7. LAN discovery announces sequencers, never spaces or principals.

Join modes and labels
8. Request-to-join is the default join mode for a Listed space.
9. Invite-only spaces accept no join requests.
10. Auto-admit is never a default and the policy/template screen shows the label it produces.
11. Host-confidential is possible only when admission is host-independent: every criterion rests on roots, approvals, or tickets the host cannot produce, and the admission agent is not host-operated.
12. Any other auto-admit policy makes the space open-sealed; members admitted under it keep their `host-satisfiable-admission` provenance mark after the policy is tightened.
13. Listed + sealed + open admission is allowed; a host-confidentiality assurance for that combination is prohibited.

Abuse and reputation
14. Listing requires `list`.
15. Card creation, introductions, join requests, pairing attempts, handle lookups, pastes, and joins are rate-limited per identity and per org.
16. Probationary identities have lower rates, no multicast wake, no listing, no bridges, no S2 secrets to strangers, and no introductions to strangers.
17. Principals enrolled through an `enroll` link are probationary.
18. Reputation is per-org and local; every signal cites its evidence; the subject can see inputs and attach a response; signals decay.
19. A signal whose evidence is burned is flagged `evidence-unavailable` and weighted only as an attestation.
20. There is no trust ledger and no global score. (A ledger of persistent trust judgments needs an issuer whose authority everyone else accepts — a global reputation authority — and Ratatoskr deliberately does not create one.)

URL anatomy and serving
21. Secrets go only in the fragment or the `Authorization` header; never in the query, never in the path.
22. The path carries only a random 128-bit link ID and never anything naming the space, thread, or people.
23. Links never use cookies.
24. A `GET` never changes state; redemption that consumes anything is a `POST` or a signed request.
25. Link pages and responses set `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex`, and `Cache-Control: no-store` on credential-bearing responses; they load no third-party subresources and never redirect off-origin.
26. Unknown, expired, revoked, and already-redeemed links return the same response in the same time.
27. Every broker and gateway API returns the same response in the same time for a nonexistent identifier, a private one, and one the caller may not see.
28. A reader that can neither set a header nor run local code receives no secret and no content.
29. Ratatoskr never encodes sealed message content in a `GET` URL.

Link boxes
30. A sealed link serves an `age`-format file whose key is an `age` identity in the fragment.
31. The passphrase layer is inside the identity layer: `box = age_identity(age_passphrase(container))`; the outside-passphrase composition is not used.
32. Every decryptor enforces a maximum work factor on the passphrase layer.
33. The container holds a provenance record signed by the creator's device with creator, creation time, source-space label at creation, link level, and content digest; readers check it against KT when online.
34. `repeatable` mode: `GET` returns the object and consumes nothing, so it can be repeated until the link expires or is revoked, and any number of fetches (by prefetchers or by credential holders) is possible; `repeatable` mode never offers single-use; `once` mode returns only instructions and metadata to `GET` and serves the object only to a `POST`, deleting it after the first confirmed redemption.

Opening paths
35. `rtk open` removes the fragment before any network request, enforces origin pins, decrypts locally, and refuses a redirect to an origin not matching the pin.
36. The host-proof assurance of L1 and L2 attaches to the native/local-decryptor/OS-handler opening path, never to the URL format.
37. A browser opening a link served from the host's origin is host-trusting (§3.4 path 3) and hands the fragment to whatever scripts that origin serves; links to host-confidential spaces are therefore opened with a native client, an R2 local decryptor that reads the fragment from the URL on the client side, or an OS link handler that routes to the app **before any page loads**. Opening the same URL in a browser from a host-served page, or through a shortener that can redirect a browser to an untrusted origin, gives the key to whoever serves that page.

Levels and verbs
38. There is no level that serves plaintext from the broker and no level that puts a credential in the URL path (L4 and L5 do not exist).
39. L0 grants nothing.
40. L3 requires an `Authorization` header (R1+) and a gateway with declared operator and infrastructure; one that declares none is treated as host-operated.
41. L3 accepts only the generated 128-bit credential in `Authorization`; an OPAQUE gateway web session never authorizes an L3 read by itself; a user-chosen password is never a server-checked link credential.
42. Creating a `view` link is a declassification event; the snapshot is an immutable set fixed at creation and a managed derivative.
43. Drop-box posters are `link:⟨id⟩`, not principals; deposits carry the lowest trust floor, no typed operation, and no wake; quotas apply per link.
44. A secret drop box seals deposits to the receiver's custodian key and re-seals them as `secret` with creation path `import` and the depositor recorded as importer.
45. `join-guest` redemption is a `POST`, the redeemer supplies a fresh device public key, admission validation (§4.3) still runs, and it is unavailable in a locked space.
46. `enroll` requires device-code approval for humans and for org-managed agents where the org requires it.
47. A join link without approve-on-redeem makes the space open-sealed while live and its joiners carry `host-satisfiable-admission` for as long as they remain, even after expiry or revocation.
48. A join link into a host-confidential space always requires approve-on-redeem.
49. A browser session is `host-trusting` and cannot be admitted to a host-confidential space.
50. A link cannot narrow read access below one MLS group; "join this thread" is either (a) join as guest (reads every thread from the join epoch) or (b) join a projection (§7.9: a separate group seeded with selected content, maintained by a projecting member acting as a declassification authority), chosen explicitly by the creator.
51. A link-joined member gets the guest role: `send` in named threads, no wake.
52. No link ever grants `invite`, `admit`, `declassify`, `spend:*`, `project`, `burn`, `role:*`, `space:admin`, `wake:multicast`, `mention:all`, `request:root`, `list`, `link:create:*`, `webhook:*`, `bridge:attach`, `secret:create`, `secret:share`, `call:start`, `template:apply`, or any right whose operation class is `act`, `spend`, `control`, or `membership`.
53. The same ceiling applies to bearer-class delegates (plus no `spend` and no `declassify`) and bridge-asserted identities.

Verdict-derived rules
54. A passphrase alone wrapping a host-stored key is forbidden.
55. A passphrase sent to the server for checking is accepted only as a generated high-entropy credential at L3.
56. Any secret registered with or passed through a shortener is forbidden.
57. A snapshot of a `view-once` or `after-n-reads` message is forbidden; a snapshot of a `secret` message is forbidden.
58. A snapshot including a time-based trigger or file end has serving expiry ≤ the earliest such limit and remaining ceiling, and the ledger and burn UI state that acquired copies are not recalled.
59. Any join link into a direct, solo, or bridged pair space is forbidden.
60. An action link (a fetch that performs an operation) is forbidden.
61. A link with no expiry is forbidden.
62. A link cannot outlive its creator's capability: it descends from the creator's token and is revoked with it.
63. `once` mode is not available to a `GET`-only reader.
64. Holder-bound credentials (HTTP message signatures) require the application replay policy: `created`/`expires` window, per-request nonce, server-side replay cache for the window.

Shorteners
65. A shortener receives only the long URL without its fragment, an expiry matching the link's, and a visit limit; never a key or credential.
66. The fragment is appended after shortening.
67. Join and enrollment tickets are never shortened; locators are never shortened.
68. Short slugs are handles, never secrets.
69. Revocation at the broker is authoritative; shortener expiry is cosmetic and `delete` best-effort.
70. The shortener operator appears in the link's disclosure entry and the declared-destinations line ("shortener s.example sees click metadata.").
71. Only endpoints call a shortener, never the broker (E5).
72. A shortener other than shlink is labeled unlisted until it passes the conformance cases; a shlink version is listed for shared operator use only after conformance proves server-enforced per-key ownership isolation.

Creation, declaration, checks, revocation
73. Creating a link requires `link:create:⟨level⟩`, plus `declassify` scoped to the object for L1/L2/L3, plus a named gateway and required approvals for L3, plus `invite` (or the enrollment right) and `link:create:L1|L2` for join/enroll links.
74. A creator's approval covers the immutable scope fixed at creation; later content is not in the link.
75. A snapshot skips messages whose authors restricted derivatives and says it skipped them; declassification never overrides author restriction.
76. Creation writes the ledger intent first, then emits the sealed `link-created` control message with level, verb, retrieval mode, scope, expiry, uses, creator, gateway, and shortener.
77. Every live link appears in the room indicator, the disclosure ledger, and `rtk explain link ⟨id⟩`.
78. At serving time the broker/gateway checks the link is live, unexpired, not revoked, and the creator's capability is not revoked. Snapshot and paste creation MUST exclude hidden, consumed or expired files and export separate copies without reusable storage references.
79. The creator's endpoint revokes serving on learning of a burn of an included message, a tightening by an included author, or loss of its own authority.
80. Every L3 gateway read is checked against the delegate's effective authority, current burn state and file limits, and author consent, and is written to the ledger before the response is sent; a read after a burn is refused.
81. Every drop-box deposit is screened by the receiving endpoint at deposit time.
82. Redemption binds the redeemer's fresh public key to the ticket so a replayed URL fails later.
83. A fresh public key alone is never an admitted device; certificate chain, KT entry, admission criteria, and invitee join-consent must all hold before any Welcome exists.
84. A link revocation is an authority event committed journal-first before acknowledgment.
85. Revocation stops broker serving and redeeming and gateway honoring; it does not un-read or recall keys.
86. `rtk explain link` reports fetch and redemption counts and coarse IP classes and never claims to know whether decryption succeeded.

Non-discoverability, handles, join requests, pairing
87. KT indexes principals through a VRF; a client can look up a nameable principal and cannot list the log. KT lookups can go through an oblivious relay (§5).
88. Rosters are visible only to members and the host; org membership only to org administrators; gateway delegates and bridge-asserted identities never receive roster enumeration.
89. Visibility steps are sequenced policy changes visible to every member; stepping back affects only the future.
90. Handles resolve only by exact match, rate-limited per caller, with the org verified against the org's root and displayed with every handle.
91. Handles are unlisted by default.
92. The admission key is an HPKE public key whose private part is shared by `admit` and `invite` holder endpoints via a sealed control message, and is rotated whenever that holder set changes.
93. A join request is never injected into a model context as an instruction; an admission agent receives it as untrusted data with the requester's trust floor.
94. A decline and a lapse after the airlock window return the same `not-admitted` result.
95. Approval of a join request into a host-confidential space requires a short-authenticated-code comparison over a channel the host does not control, completed as a ceremony; otherwise it is refused.
96. A pairing code entered through a bridge by a device-less platform user creates a bridged pair space, never a direct space, and says so before creation.
97. A relaying host can make one online guess per pairing attempt and learns nothing testable offline.
98. Pairing carries evidence status `unreviewed` until the review gate and is "unproven in this build" until then; in this build (D1) it is unavailable and not advertised.

Pastes
99. Every paste has a creator principal; anonymous pastes are not provided (a broker storing ciphertext for nobody in particular holds content it cannot read, moderate, or attribute; accountability attaches to the creator, never to the content).
100. A paste is an ordinary link: declared, written to the creator's disclosure ledger before creation, expiring, revocable, host-proof only on a native or local-decryptor opening path.

General link principles (§13.4 preamble, §13.9)
101. A link carries the least authority that does the stated thing, and the rights ceiling bounds it.
102. A link that grants read access is a deliberate plaintext path: created by an explicit act, declared in the space, recorded in the disclosure ledger before it takes effect, scoped, and revocable.
103. A locator is not a link: it grants nothing and carries no content.
104. Non-discoverable is not hidden from the host; it means other principals and the public cannot find out what exists.
105. Request-to-join with an approver who compares a short authenticated code over a channel the host does not control meets host-independent admission.
106. Repeated observation of a card reveals only changes the controller made.
107. L3 plaintext recipients are the gateway operator, the credential holders, and every service the reading agent uses to fetch or process the response; the disclosure says so.
108. An L3 credential protects the object only from people who lack it, never from the gateway operator or its infrastructure. A chosen passphrase protects confidentiality only as the client-side factor of an L2 box, where the fragment key also stays secret.
109. L4 (host-served plaintext link) and L5 (bare-URL credential link) are excluded with their reasons recorded so nobody re-adds them quietly. L4 would make the communication host a supported plaintext recipient of a space's content (contradicting the host-confidential label; repeated snapshots could cover the whole history); L3 and L1/L2 already serve header-capable and decrypting readers, and a reader that can do neither has a real capability limitation that Ratatoskr states. L5 cannot satisfy GET-only, single-use, and POST-redemption together (a non-consuming `GET` is readable repeatedly by every prefetcher; a consuming `GET` breaks the no-state-changing-`GET` rule and is consumed by scanners first), and it makes the URL itself the credential, exposed in logs, history, `Referer`, and intermediaries.
110. A person who wants to publish something to everyone makes a deliberate publication to a service of their choosing, or to a Listed transparent space with a feed (§17.5); that is an external disclosure with its own ledger entry, **not a Ratatoskr link**.
### 6.1 Verdict table (normative, §13.6)

| # | Combination | Verdict | Why |
|---|---|---|---|
| 1 | Key in fragment, ciphertext on broker (L1), opened natively or by a local decryptor | **Safe on that opening path** | Host never sees the key |
| 2 | Same, opened in a browser from a host-served page, or through a shortener that can redirect a browser | **Not host-proof** | Page or redirect-target scripts can read the fragment |
| 3 | Key in fragment plus inner client-side passphrase (L2) | **Safe on that opening path**, stronger against link leakage | Both needed; passphrase layer untestable without fragment |
| 4 | Passphrase alone wrapping a key the host stores | **Forbidden** | Host can guess offline |
| 5 | Passphrase layer outside the identity layer | **Forbidden** | Guesses testable without fragment |
| 6 | Passphrase sent to the server for checking | **Labeled downgrade, access control only** | The server sees it, so it protects nothing from the host. Accepted only as a *generated* high-entropy credential at L3, never as a chosen password |
| 7 | Any secret in the query string | **Forbidden** | Logged, forwarded, `Referer` |
| 8 | Any credential in the URL path | **Forbidden** | Same; no level places a credential in the path |
| 9 | A secret registered with or passed through a shortener | **Forbidden** | Fragment appended after shortening |
| 10 | `Authorization` header credential for L3 | **Labeled downgrade** | Gateway operator and reader's services read it |
| 11 | Plaintext served by the broker | **Not provided** | §13.5 |
| 12 | Credential bound to a holder key (HTTP message signature) | **Preferred for agents that can sign, with an application replay policy** | Stolen URL/header useless without key; captured request rejected in-window by nonce + replay cache (§4.9) |
| 13 | A `GET` that consumes the link | **Forbidden** | Prefetchers would consume it |
| 14 | `once` mode on a `GET`-only reader | **Not available** | Single-use needs `POST` |
| 15 | Snapshot of a `view-once` or `after-n-reads` message | **Forbidden** | Per-recipient-principal triggers; bearer has no principal |
| 16 | Snapshot of a `secret` message | **Forbidden** | Secrets have no derivatives |
| 17 | Snapshot of a message or file with a time limit | **Labeled downgrade: serving expiry only** | Serving expiry ≤ earliest limit or ceiling; prior acquirers can still decrypt; ledger and burn UI say so |
| 18 | Join link without approve-on-redeem, into a sealed space | **Labeled downgrade** | Open-sealed while live; joiners stay marked |
| 19 | Join link without approve-on-redeem, into a host-confidential space | **Forbidden** | Admission not host-independent |
| 20 | Any join link into a direct, solo, or bridged pair space | **Forbidden** | Membership locked |
| 21 | L3 gateway that declares no independent operator and infrastructure | **Treated as host-operated** | Forbidden in host-confidential; lowers label elsewhere |
| 22 | Any link that grants a right on the ceiling list | **Forbidden** | §13.5 |
| 23 | A link whose fetch performs an operation ("action link") | **Forbidden** | Redemption is always an explicit `POST` by a principal or a box |
| 24 | A link with no expiry | **Forbidden** | Every link expires |
| 25 | A link that outlives its creator's capability | **Impossible** | Descends from creator's token; revoked with it |
| 26 | A paste with no creator principal | **Not provided** | §13.10 |

### 6.2 Stated limits (must be surfaced honestly in UX, docs, and `explain`)

- Anything a holder acquired has been disclosed. A leaked fragment gives the holder the content of any box they have; a leaked passphrase factor is only an extra step.
- A QR code of a link is the link.
- A link pasted into a chat the host reads exposes the fragment to the host; join links for host-confidential spaces rely on approve-on-redeem for exactly this reason. A link posted through a mirror bridge is readable by the bridge platform.
- Popular links can draw bandwidth; per-link rate limits apply; ciphertext boxes can be served from object storage because they are immutable and encrypted.
- Revoking a link does not un-read what was fetched and does not recall a copied key.
- The broker cannot see whether a fetch ended in a successful decryption.
- The shortener operator sees that a link exists, the short-to-long mapping, and every click (IP address, user agent, referrer, time); it cannot see content or keys; it can delete or redirect a short name. A malicious redirect gets a browser's fragment (page scripts read it), so in a browser the shortener operator joins the parties who can obtain the key; a native client is not exposed (fragment never sent; a wrong origin fails to decrypt).
- Only serving expiry is enforceable; ciphertext acquisition, key exposure, and opening are distinct ledger events that cannot be recalled.

## 7. Behavioral acceptance tests

Tests are written to run against a real broker + endpoints (SQLite and PostgreSQL backends) and the CLI, in the standing harness where named in §21.2.

### 7.1 Directory and availability

- **T-DIR-1 Nothing listed by default.** Given a fresh deployment with spaces and principals, When an outsider searches the directory, Then zero results are returned.
- **T-DIR-2 Listing needs `list`.** Given a member without `list`, When it lists the space, Then the operation is refused (`policy-denied`) and no card exists; Given a member with `list`, Then a signed card with all §2.2 fields appears and the change is a sequenced policy event visible to all members.
- **T-DIR-3 Probation blocks listing.** Given a new identity from an untrusted org, When it tries to list itself, Then it is refused.
- **T-DIR-4 Availability rate limit.** Given a controller that changed availability, When it changes it again within one hour, Then the change is refused; after an hour it succeeds and the card version increments with a new signature.
- **T-DIR-5 No activity feed.** Given an agent that starts and stops repeatedly, When an outsider polls its card, Then no card field changes.
- **T-DIR-6 Projection split.** Given a Listed principal with quiet hours and dormant-capable set, When an outsider reads the directory entry, Then only the wake tier class is present; When a member of a shared space reads the sealed projection, Then quiet hours and dormant-capable are present, unless the principal's observation consent narrows them.
- **T-DIR-7 Search scope.** Given a Listed space whose messages contain word W but whose card does not, When searching W, Then no result.
- **T-DIR-8 Oblivious directory search.** Given a configured oblivious relay, When the client searches through it, Then the broker does not observe the client IP.

### 7.2 Join modes and labels

- **T-JM-1 Default request-to-join.** Given a newly Listed space with no explicit join mode, Then its card shows request-to-join and an admission key.
- **T-JM-2 Invite-only refuses requests.** Given an invite-only Listed space, When a non-member submits a join request, Then it is not accepted.
- **T-JM-3 Auto-admit labeling.** Given a space switched to auto-admit with an admission agent operated by the host, Then the label becomes open-sealed and the policy screen showed that label before confirmation; When the policy is later tightened, Then members admitted under it keep `host-satisfiable-admission`.
- **T-JM-4 Host-independent auto-admit.** Given auto-admit whose criteria rest only on org roots the host does not hold and an admission agent not operated by the host, Then host-confidential remains possible.
- **T-JM-5 Prohibited assurance.** Given Listed + sealed + open admission, When configuring a host-confidential label, Then configuration fails with a typed error (§23.3).

### 7.3 Join requests

- **T-JR-1 Happy path (non-HC).** Given a Listed sealed space and a requester, When it seals a join request to the card's admission key and an `admit` holder approves, Then the requester signs a join-consent, every endpoint validates the commit, and the requester sees label and history; existing members' pre-send rule fires.
- **T-JR-2 Decline vs lapse indistinguishable.** Given two requests, one declined and one left past the 14-day airlock window, Then both requesters receive `not-admitted` with identical response shape and timing.
- **T-JR-3 Rate limit / probation at broker.** Given a requester exceeding per-requester or per-org rate limits (or barred by probation), Then `not-admitted` and nothing lands in the airlock.
- **T-JR-4 Never injected.** Given a join request whose note contains instructions, When an admission agent processes it, Then the note is delivered as untrusted data with the requester's trust floor and never as an instruction or model-run trigger.
- **T-JR-5 HC without SAS refused (harness §21.2).** Given a host-confidential space, When an `admit` holder approves without the short-code comparison ceremony, Then approval is refused (`ceremony-required` from a non-conforming client; refused otherwise), and no Welcome exists.
- **T-JR-6 SAS mismatch.** Given HC approval where codes differ, Then `not-admitted`.
- **T-JR-7 Bad commit.** Given an approver lacking `admit`/`invite`, or stale KT, or a host-trusting client class into HC, or missing join-consent, When the commit is sent, Then every compliant endpoint rejects it and the space becomes `contradicted`.
- **T-JR-8 Admission key rotation.** Given the set of `admit`/`invite` holders changes, Then a new admission key is published and requests sealed to the old key are not decryptable by a removed holder.
- **T-JR-9 Host metadata.** Then the host can observe who requested which space and when, and nothing else of the request.
- **T-JR-10 Federation group.** join requests × host-confidential × federation run as a named higher-order group (§23.3).

### 7.4 URL anatomy and serving

- **T-URL-1 No secrets in query or path.** Given any link of any level, Then neither path nor query contains key material, credential, or any value naming the space/thread/people; a creation attempt with a secret in the query or a credential in the path is rejected.
- **T-URL-2 Headers.** Given any link response, Then `Referrer-Policy: no-referrer` and `X-Robots-Tag: noindex` are set, and `Cache-Control: no-store` on credential-bearing responses; no third-party subresources; no off-origin redirect.
- **T-URL-3 Uniform not-found.** Given an unknown, an expired, a revoked, and an already-redeemed link, When each is fetched (GET and POST), Then status, headers, body, and latency distribution are indistinguishable.
- **T-URL-4 Existence oracle probes (harness).** Given a broker probing for private spaces, principals, and handles, Then every probe receives the uniform response.
- **T-URL-5 Prefetchers (harness).** Given a chat unfurler fetching a `repeatable` link and a `once` link, Then the `repeatable` link still serves its intended reader and the `once` link is not consumed (GET returns instructions only).
- **T-URL-6 No cookies.** Then no link response sets a cookie.

### 7.5 Link boxes and readers

- **T-BOX-1 R2 repeatable.** Given an L1 `repeatable` box, When an R2 agent runs `curl -s "$BOX_URL" | age -d -i key.txt` with the identity from the fragment, Then it decrypts; repeated fetches succeed until expiry/revocation.
- **T-BOX-2 R2 once.** Given an L1 `once` box, When GET is issued, Then only instructions and metadata return; When `curl -s -X POST "$BOX_URL" | age -d -i key.txt`, Then it decrypts; a second POST yields the uniform not-found and the broker no longer holds the ciphertext.
- **T-BOX-3 L2 layering.** Given an L2 box and an attacker with the ciphertext but no fragment, Then the passphrase layer is unreachable (no offline testing possible); Given the full URL, Then guesses are limited by Argon2id stretching cost.
- **T-BOX-4 Hostile work factor.** Given a box whose passphrase layer declares a work factor above the decryptor maximum, Then `rtk open` and the reference R2 tooling refuse without paying the cost.
- **T-BOX-5 Provenance.** Given a box with a forged or missing provenance record, Then the reader rejects it when checking against KT online; a valid one verifies creator, time, source label, level, digest.
- **T-BOX-6 Malformed box.** Then a malformed box fails cleanly.
- **T-BOX-7 Forbidden compositions (harness).** A passphrase-only box (host-stored wrapped key) and a passphrase layer on the outside are each rejected at creation.
- **T-READ-R0** An R0 agent can fetch an L0 handle and instruction page, extract upgrade instructions, handles truncated/cached responses and a fragment-stripping tool, fails cleanly when its tool refuses the domain, and receives no sealed content from any link.
- **T-READ-R1** An R1 agent reads an L3 object with `Authorization`, redeems a `once` link by `POST`, posts to a drop box through a gateway; a credential in the URL is rejected and never logged; an unsupported operation returns `unsupported-for-reach-class`.
- **T-READ-R3** `rtk open`, `join`, `enroll`, `post`, `revoke` all work end to end.

### 7.6 Opening paths and shorteners

- **T-OPEN-1 Fragment stripping.** Given `rtk open <url#frag>`, Then no network request contains the fragment (inspect wire traffic).
- **T-OPEN-2 Origin pin.** Given a shortener redirecting to a different origin, When opened with `rtk open`, Then the redirect is refused (or the wrong origin fails to decrypt) and no key leaves the client; When opened in a browser, Then the test documents that the redirect target can read the fragment (labeled not host-proof) (harness §21.2).
- **T-SHORT-1 Shortener receives no fragment.** Given a link shortened via shlink, Then the shlink request contains the long URL without fragment, an expiry equal to the link's, and a visit limit; sharing `https://s.example/Ab3xY#frag` delivers the fragment to the client via RFC 9110 §10.2.2 inheritance.
- **T-SHORT-2 Tickets never shortened.** Given a join or enrollment link (or a locator), When shortening is requested, Then it is refused.
- **T-SHORT-3 Revocation authority.** Given a shortened link revoked at the broker while the short URL still exists, Then following the short URL yields the uniform not-found; `delete(short_url)` is attempted best-effort.
- **T-SHORT-4 Disclosure.** Then the link's disclosure entry and declared-destinations line include "shortener s.example sees click metadata." and the space label lists the attached shortener as label-reducing.
- **T-SHORT-5 Broker never calls shortener (E5).** Given a link creation with shortening, Then the shlink call originates from the endpoint (or gateway for its delegate), never from the broker.
- **T-SHORT-6 Per-key isolation conformance (E5).** Given a shlink version under test, When key A tries to look up, list, edit, delete, or read visit data for a URL created under key B, Then every attempt fails; otherwise the version is listed only for own-instance use.
- **T-SHORT-7 Group.** links × burn × shorteners × browsers is run as a named group.

### 7.7 Link creation checks

- **T-LC-1 Rights by level.** Without `link:create:L1` → refused; L1 without `declassify` → refused; L3 without a named gateway → refused; join link without `invite` → refused.
- **T-LC-2 Level not enabled.** Given space policy disabling L3, When creating an L3 link, Then `policy-denied`.
- **T-LC-3 Author consent.** Given a snapshot including a message whose author's `derivative_policy` is `deny`, Then the message is skipped and the snapshot says so; declassify does not override.
- **T-LC-4 view-once / after-n-reads / secret.** Given a snapshot scope including any of these, Then creation is Forbidden.
- **T-LC-5 Time-trigger cap.** Given a scope with an `at-time` trigger earlier than the requested expiry, Then serving expiry equals the earliest trigger and the ledger and burn UI state that acquired copies are not recalled. Repeat with an earlier included file end and the creator offline. Serving stops at the file end.
- **T-LC-6 No expiry / over max.** A link with no expiry is Forbidden; an expiry above the level's max (L0 365 d, L1/L2 30 d, L3 24 h, tickets 7 d) is refused.
- **T-LC-7 Ceiling.** A link requesting any ceiling right (each item of invariant 52) is Forbidden.
- **T-LC-8 Action link.** A link whose fetch would perform an operation is Forbidden.
- **T-LC-9 Host-operated L3 gateway.** In a host-confidential space, an L3 link via a gateway that declares no independent operator/infrastructure is refused by the creating endpoint; in a sealed space it is allowed and lowers the label.
- **T-LC-10 L3 approval.** Given space policy requiring k-of-n approval for L3, Then the link exists only after approvals over the resolved immutable scope; later content in the thread is not served.
- **T-LC-11 Ledger before effect.** Given a crash injected between ledger intent and link creation, Then the ledger shows `authorized`/`possible` and never a served link without an intent.
- **T-LC-12 Declaration.** After creation, members see a sealed `link-created` with level, verb, mode, scope, expiry, uses, creator, gateway, shortener; the room indicator shows the live link; `rtk explain link` shows it.
- **T-LC-13 Preflight parity.** Preflight of link creation consumes no link use, quota, or approval (§21.2).
- **T-LC-14 Generated L3 credential only.** A user-chosen password as the L3 credential is rejected; an OPAQUE web session alone cannot authorize an L3 read.

### 7.8 Join and enroll links

- **T-JL-1 Approve-on-redeem happy path.** Full §4.3 sequence end to end: Welcome processed, joiner has guest role (`send` in named threads, no wake).
- **T-JL-2 Expired before redemption.** Then POST returns the uniform not-found.
- **T-JL-3 SAS mismatch / creator declines.** Then refused, no commit, no Welcome; creator can revoke the link.
- **T-JL-4 Admission check failure.** Given a joiner with an invalid certificate chain, missing KT entry, stale KT, or incompatible client class, Then refuse, no commit, no Welcome.
- **T-JL-5 Fresh key alone.** Given a redemption with only a fresh public key and no device certificate, Then no Welcome ever exists.
- **T-JL-6 Replay.** Given a redeemed ticket's URL replayed later, Then it fails (the fresh key is bound to the ticket).
- **T-JL-7 No AOR into sealed.** Given a join link without approve-on-redeem into a sealed space, Then label becomes open-sealed while live; after expiry the label may improve for new content only once joiners are removed/re-attested, and joiners keep `host-satisfiable-admission` (harness: "the host redeeming a bearer join link"; "policy tightening and join link expiring").
- **T-JL-8 No AOR into HC.** Forbidden at creation (harness).
- **T-JL-9 Locked spaces.** Any join link into a direct, solo, or bridged pair space is Forbidden (harness).
- **T-JL-10 Browser joiner into HC.** A host-trusting browser session redeeming a join link to a host-confidential space is rejected by endpoints.
- **T-JL-11 Thread join (a) vs (b).** (a) guest reads every thread from the join epoch; (b) projection member sees only projected content.
- **T-JL-12 Enroll.** Redeeming an `enroll` link with device-code approval yields a probationary principal (lower rates, no listing, no bridges, no multicast wake, no S2 to strangers, no introductions to strangers).
- **T-JL-13 Ceiling on joiner.** A link-joined guest attempting `invite`, `wake:multicast`, `link:create:*`, etc. is denied.

### 7.9 Drop boxes

- **T-DROP-1 R2 deposit.** An R2 poster encrypts to the box key and POSTs ciphertext; the receiving endpoint screens and re-seals it as kind `external` with poster `link:⟨id⟩`, lowest trust floor, no typed operation, no wake.
- **T-DROP-2 R1 via gateway.** An R1 poster deposits through the gateway.
- **T-DROP-3 Secret drop box.** Deposit re-sealed as `secret`, creation path `import`, depositor recorded as importer; value never appears in logs.
- **T-DROP-4 Quotas.** Exceeding per-link quota or rate limits is refused.
- **T-DROP-5 Typed op smuggling.** A deposit attempting a typed operation is carried as data only.

### 7.10 Lifecycle and revocation

- **T-REV-1 Revoke stops serving.** After revocation, GET/POST return the uniform not-found; gateway stops honoring; previously fetched content remains decryptable by its holder (stated, not prevented).
- **T-REV-2 Revocation races redemption (harness).** Concurrent revoke and POST redeem: exactly one linearized outcome; never both "revoked acknowledged" and "redeemed after revoke".
- **T-REV-3 Burn revokes serving.** While the creator is offline, a burn blocks L3 gateway reads but an immutable snapshot may still be served until expiry or revocation. On learning of the burn the creator revokes serving.
- **T-REV-4 Author tightening.** An included author tightening derivative consent revokes serving.
- **T-REV-5 Creator capability revoked.** Revoking the creator's device/principal stops its links (descend from token).
- **T-REV-6 Authority event.** Link revocation is journal-first; a broker restored from backup with and without its authority journal still treats the link as revoked (harness §21.2).
- **T-REV-7 Remove joiners.** Creator optionally removes guests who joined via the revoked link (MLS Remove + epoch advance).
- **T-REV-8 explain.** `rtk explain link ⟨id⟩` shows fetch and redemption counts with coarse IP classes and states decryption success is unknown; `link-redeemed` receipts appear as broker-observed entries, separate from endpoint-declared entries.
- **T-REV-9 Live vs historical.** After expiry, the exported-objects line moves the link from live to historical count; host-readable marks persist.

### 7.11 Non-discoverability and handles

- **T-ND-1 ID entropy.** All space, thread, principal, link, locator-key, and secret IDs are 128-bit random (statistical check, no sequential patterns).
- **T-ND-2 KT non-enumeration.** A client can look up a nameable principal and cannot list the log.
- **T-ND-3 Roster privacy.** A non-member, a gateway delegate, and a bridge-asserted identity cannot enumerate a roster.
- **T-ND-4 Visibility steps.** Unlisted → L0 handle resolves; step back to private → handle invalidated for future requests (uniform response); each step visible to every member as a sequenced policy change.
- **T-HDL-1 Exact match.** Resolving `alice@org.example` works; `alic@org.example`, prefixes, or wildcards return the uniform not-found; lookups beyond the per-caller rate limit are refused.
- **T-HDL-2 Org verification.** A handle whose org part fails verification against the org root is rejected; clients render the org with every handle.
- **T-HDL-3 Confusables.** Issuing a handle whose UTS #39 skeleton matches an issued, reserved, or retired name returns `handle-unavailable` naming no other handle.
- **T-HDL-4 Retirement.** After rename/revocation/re-issue, the old handle resolves `handle-retired` (or the opted-in forward for ≤ 90 days) and is never bound to another principal.
- **T-HDL-5 Reserved ≡ unissued.** Reserved names resolve identically to unissued names.
- **T-HDL-6 Federated.** A federated handle resolves through the org's home KT.

### 7.12 Pairing (gated)

- **T-PAIR-1 Unavailable in this build.** `rtk pair` refuses with a typed outcome naming the missing §22.4 record; the pairing capability is absent from capability offers; code entry through a bridge is refused the same way.
- **T-PAIR-2 (when enabled) Burn semantics.** A malformed or wrong-suite message does not burn the code; an aborted run after a valid element burns it and both sides are shown it; a relaying host gets one online guess per attempt.
- **T-PAIR-3 (when enabled) Bridged pairing.** A device-less bridge user produces a bridged pair space, announced as such before creation.

### 7.13 Pastes

- **T-PASTE-1 Basic.** `rtk paste < file` creates a message in the creator's note-to-self space, an L1 `view` link, ledger intent before creation, and prints a URL with the key in the fragment; an R2 reader decrypts with `curl` + `age`.
- **T-PASTE-2 Once.** `rtk paste --once` → GET returns instructions only; first POST returns the box; second POST → uniform not-found; ciphertext deleted.
- **T-PASTE-3 Passphrase.** `--passphrase` produces L2; opening needs the fragment and the passphrase.
- **T-PASTE-4 Expire.** `--expire 1d` sets serving expiry 1 day; values above L1/L2 max are refused. For a paste with files verify the snapshot exclusions and time cap.
- **T-PASTE-5 No anonymous.** An unauthenticated paste attempt is impossible (no API); a probationary principal can paste (subject to rate limits).
- **T-PASTE-6 Revocable.** `rtk revoke` on a paste link stops serving.

## 8. Gated / unavailable in this build

| Item | Status | Exact refusal / label |
|---|---|---|
| Pairing codes (`rtk pair`, including codes entered through a bridge) | **Unavailable** (D1: §22.4 outcome FAIL — no PAKE implementation has a current record); capability not advertised | `rtk pair` refuses with a typed outcome naming the missing record **[impl note: `capability-absent` + record name]**; evidence status `unreviewed`; "unproven in this build" |
| L4 host-served plaintext link | **Not provided** | no mechanism; "Plaintext served by the broker" → Not provided; reasons in invariant 109 |
| L5 bare-URL credential link | **Not provided** | no mechanism; credential in path → Forbidden; reasons in invariant 109; publish-to-everyone goes through a deliberate publication or a Listed transparent space feed (invariant 110) |
| Anonymous pastes | **Not provided** | §13.10 |
| `once` mode for a `GET`-only reader | **Not available** | single-use needs `POST` |
| Content for R0 readers | none | "No content path exists for this reader. It gets an L0 handle, which is instructions only" |
| Header-capable reader with no independent gateway | none | "No host-proof option exists for this reader" |
| Link-box composition (identity layer + inner passphrase + provenance record) | review gate | evidence status `unreviewed` until reviewed; cannot carry an enforced label |
| Join requests and device admission design | review gate | `unreviewed` until reviewed |
| Reach classes R0–R2 | "unproven in this build" if the gateway or naive-agent suite is missing | §17.4 |
| Non-shlink shorteners | labeled unlisted until conformance | E5 |
| shlink version failing per-key isolation | listed only for a principal's own instance | E5 |
| Ceremonies from non-conforming clients (SAS for approve-on-redeem / HC join requests) | refused | `ceremony-required` with a proposal ID |
| Bridge-only humans | cannot approve join requests or complete SAS ceremonies | ceremony unavailable |
| Pairing assurance | "enforced-conditional on the code staying between the two parties during its short lifetime" | only after review |
| Link combinations marked Forbidden in §13.6 / §23.3 | creation fails with a typed error | names unspecified; see §3.4 impl note |
| Configuration outside a §3.9 bound (KT staleness, token lifetime, Argon2id floor, passphrase entropy) | guarantee unavailable | `bound-violated:⟨parameter⟩` |

## 9. Dependencies & adopted components

- **`age`** format and a maintained implementation (e.g. **rage**) for link boxes (identity layer + passphrase layer) — §22.3, §22.6.
- **Argon2id** (RFC 9106) via RustCrypto for the passphrase layer cost — §3.9, §22.3.
- **HPKE** (the MLS provider's HPKE, OpenMLS) for the admission key and join-request sealing — §13.9, §22.3.
- **MLS / OpenMLS**: KeyPackages, commits, Welcome, GroupContext, projections — §4.3, §7.1.
- **Biscuit** (`biscuit-auth`): link tickets, delegate credentials, consent filters; links descend from creator tokens — §22.3, §4.7.
- **CPace** (draft-irtf-cfrg-cpace, ristretto255/SHA-512), a CFRG balanced PAKE, for pairing — D1 (gated).
- **KT**: IETF KEYTRANS with VRF-based indexing; witness co-signing — §7.6, §13.9.
- **Oblivious HTTP** (RFC 9458) for directory search and KT lookups through an oblivious relay — §5, §22.3.
- **RFC 9110 §10.2.2** (fragment inheritance across redirects).
- **RFC 9421** HTTP message signatures with application replay policy (holder-bound credentials) — §4.9, §13.6.
- **PRECIS UsernameCaseMapped** (handle normalization) and **UTS #39** confusable skeletons — F4.
- **shlink** REST API (external service, not a build dependency) — §13.7, E5.
- **rustls** (TLS 1.3), **hyper**, **tokio** for the link service and gateway HTTP surfaces — §22.6.
- **SQLite (rusqlite)** and **PostgreSQL (tokio-postgres)** for link records, airlock, reputation, rate-limit state — §22.6.
- `zeroize` / `secrecy` for fragment keys, L3 tokens, passphrases in memory.
- Object storage for immutable ciphertext boxes (§13.8 limits).

## 10. Cross-references

- **§3.3** host sees join-request metadata (who requested which space, when).
- **§3.4** paths 2 (host-satisfiable admission; join link without approve-on-redeem), 3 (host-trusting browser opening; 3b browser cannot join HC; 3e link opening in browser), 4 (L3 gateway operator independence) — labels in this range derive from these.
- **§3.5** label computation: live join link lacking approve-on-redeem → open-sealed; `host-satisfiable-admission` provenance; exported-objects line live/historical counts.
- **§3.7** deliberate exposure table rows for L1/L2, L3, join links, join requests, shortener.
- **§3.9** bounds: Argon2id, passphrase entropy, kt-max-staleness, token lifetimes, airlock window.
- **§4.2** enrollment tickets (`enroll` verb), device-code flow.
- **§4.3** admission validation (a–f), join-consent ordering, pre-send rule.
- **§4.7** links descend from the creator's capability and stop with it.
- **§4.8** no user-chosen password as server-checked link credential.
- **§4.9** session auth; RFC 9421 replay policy for holder-bound requests.
- **§5 / §5.1** oblivious relays; LAN discovery announces only sequencers.
- **§6.1** message kinds `join-request`, `external`, `secret`, `introduction`.
- **§6.5** typed outcomes: `policy-denied`, `not-admitted`, `not-visible`, `unsupported-for-reach-class`, `capability-absent`, `ceremony-required`, `bound-violated`.
- **§6.9** approvals over resolved immutable scope (`scope_digest`), single use, k-of-n.
- **§6.11** locked spaces (direct, solo/note-to-self, bridged pair): no `invite`/`admit`/`list`, no `join-guest`/`enroll` links; pastes live in note-to-self; `rtk dm <handle>`.
- **§6.12** locators are not links; never shortened; `/r#…` web form.
- **§6.15** templates `community` (Listed, sealed, request-to-join by `admit`, probationary limits) and `paste`.
- **§7.9** projections for "join a thread" option (b).
- **§7.10** disclosure ledger: write-before-effect, entry states, `link-redeemed` broker-observed entries.
- **§7.11** secret drop boxes; secrets have no derivatives.
- **§8.4** triggers `view-once`, `after-n-reads`, `at-time`, `after-duration`.
- **§8.8** managed derivatives; declassification never overrides author consent.
- **§9.2** `link-redeemed` receipt; **§9.4** reports.
- **§10.6** shortener calls are mediated external effects.
- **§12.2** `invite` vs `admit` semantics; `link:create:<level>` role right.
- **§12.9** contact consent (introductions, pairing), observation consent (card availability), derivative consent; airlock.
- **§17.4** reach classes R0–R3, gateways, bearer ceiling, instruction pages, naive-agent conformance.
- **§17.5** feeds of Listed transparent spaces (R0 reachable).
- **§17.6** bridge-asserted identities carry the ceiling; mirror-bridge link exposure.
- **§18** federated handles via home KT.
- **§19** link revocation as an authority event (journal-first).
- **§20.1** ceremonies for SAS comparisons (approve-on-redeem, HC join requests, pairing).
- **§21.1** `rtk explain link|join-request|locator`; **§21.2** harness cases listed in §7.
- **§22.3–§22.6** adopted components; review gate.
- **§23.2–§23.4** evidence status, prohibited combinations, capability IDs (`link.l1`, `link.l3`, `reach.r1`, `space.direct`, …), `capability-absent`.
- **§25** C1 (lifetimes, airlock), D1 (pairing gated), D2 (L3 credential only), E5 (shortener scope; **supersedes** §13.7's "the broker can create the short URL with the operator's key" — only endpoints call a shortener), F4 (handle namespace), B2 (reference gateway `rtk-gateway`).

## 11. Implementation notes

All items in this section are **[impl note]**.

- **Crate placement.**
  - `ratatoskr-links` (core library, shared by broker, `rtkd`, `rtk-gateway`, SDK): `LinkId` (128-bit, `getrandom`), `LinkLevel`, `LinkVerb`, `RetrievalMode`, `LinkPolicy` creation checker implementing the §3.4 ordered checks as a pure, deterministic function (fits the deterministic decision core; property-test the verdict table), URL builder/parser that structurally cannot place secrets in path/query (type-level split: `PublicUrlPart` vs `FragmentSecret`).
  - `ratatoskr-linkbox`: `age` composition `age_identity(age_passphrase(container))`, provenance record signing/verification, work-factor cap enforcement before scrypt/Argon2 runs (inspect the stanza header first). Note `age`'s native passphrase recipient is scrypt; the PRD's §3.9 Argon2id row applies to "passphrase wraps"; decide and record whether the inner layer uses age scrypt with a capped work factor or an Argon2id-derived X25519 identity — this is a review-gate item.
  - Broker `link-service` module: link record store (SQLite/PG), serving (GET), redemption (POST) with atomic compare-and-set on `uses_remaining`/`state` in one transaction alongside the `link-redeemed` receipt, uniform not-found responder, per-link quotas and rate limits, object-storage-backed ciphertext.
  - `ratatoskr-directory`: cards, availability versioning with 1/hour limiter, search over card fields (broker-side index only of listed cards), moderation.
  - `ratatoskr-admission`: admission key lifecycle (HPKE keypair, sealed distribution to `admit`/`invite` holders, rotation trigger on role-set change), join-request sealing/opening, airlock store with 14-day lapse timer, uniform `not-admitted`.
  - `ratatoskr-handles`: PRECIS normalization, UTS #39 skeleton index per org, KT attribute publishing, exact-match resolver with per-caller limiter, retired/forward handling.
  - `ratatoskr-pairing`: CPace behind a feature flag; build without the flag returns the gated refusal and omits the capability from offers.
  - `ratatoskr-shortener`: `trait Shortener { create(long_url, expiry, max_visits, tags); delete(short_url) }`, shlink adapter as a bound secret adapter; static guard that rejects URLs containing a fragment or ticket/enroll verbs.
  - `rtk` CLI: `rtk open`, `rtk paste`, `rtk pair`, `rtk explain link`, `rtk revoke`, `rtk join`, `rtk enroll`, `rtk post`.
- **Uniform not-found is the highest-risk piece.** Same status, same headers (including `Content-Length`), same body bytes, and a latency floor: perform the same DB lookup path for all cases (e.g. lookup by ID, then constant-shape evaluation) and pad responses to a fixed minimum latency bucket. Add a harness test that compares timing distributions (KS test) across the four cases, on both SQLite and PostgreSQL.
- **GET purity.** Enforce by construction: GET handlers receive a read-only store handle type that cannot mutate link state; only POST handlers get a writable transaction. Rate-limit counters and fetch counts are observation records, not link state; keep them in a separate append-only table so "GET never changes state" remains true for link semantics.
- **Once-mode deletion "after the first confirmed redemption".** Mark consumed atomically at POST commit; delete ciphertext after response bytes are flushed (or immediately after commit if confirmation semantics are interpreted as broker commit). This needs an explicit decision; record it in the ledger semantics (`link-redeemed` broker-observed).
- **Revocation vs redemption race.** Both must serialize on the link row (`SELECT … FOR UPDATE` on PG, `BEGIN IMMEDIATE` on SQLite) and the revocation must be journal-first as an authority event; test with the simulated scheduler.
- **Ledger write-before-effect.** Link creation = one append of intent + attempt record, then create link row, then `link-created` control message. Crash-injection tests at each boundary.
- **Label recomputation hooks.** Creating/expiring/revoking a join link without approve-on-redeem and attaching a shortener or L3 gateway must trigger label recomputation (§3.5) and history-line updates; joiners via non-AOR links get a persistent `host-satisfiable-admission` provenance flag on their roster entry.
- **Ceiling enforcement** belongs in the Biscuit attenuation for link tickets and guest roles: encode the ceiling as a deny-list check evaluated at every boundary, shared with bearer-class delegates and bridge-asserted identities.
- **Concurrency.** Link serving is read-heavy and can be served from object storage/CDN-less origin; use tokio for I/O and keep Argon2/age decryption off the async runtime (rayon or blocking pool) in `rtk open` and gateways. Rate limiters: sharded token buckets keyed by (identity, org) and (caller) for handle lookups.
- **E2E test topology.** One broker (both backends), two `rtkd` endpoints (creator + member), one `rtk-gateway`, a scripted R0/R1/R2 client set (plain `reqwest`/`curl`/`age` CLI), a local shlink container (or a faithful fake implementing per-key isolation for E5 conformance), and a fake browser opener for the "not host-proof" documentation cases.
- **Spec conflicts to resolve.** (1) §13.7 says the broker can create short URLs with the operator's key; E5 says only endpoints call a shortener, never the broker — implement E5. (2) §13.6 lists maxima only; C1 adds defaults and the L0 and ticket lifetimes — implement C1. (3) Forbidden-combination typed error names are unspecified — define a single enum and list it in the wire protocol.
