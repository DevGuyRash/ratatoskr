# Spec 01: Vision, design principles, and trust model (PRD lines 1–373)

Source: `context/PRD.md` §1 "What Ratatoskr is", §2 "Design principles" (P1–P17), §3 "Trust model and honest guarantees" (§3.1–§3.9). Cross-referenced definitions were resolved from §4.3, §6.5, §7.6, §7.7, §7.8, §7.10, §21.1, §23.1–§23.5 and Appendix B; those sections own their full specification and are only quoted here where this range depends on them. Items marked **[impl note]** are this extractor's suggestions, not PRD requirements.

## 1. Scope

This range defines what Ratatoskr is and the rules every other section must obey: the product's identity (an agents-first, end-to-end encrypted communication fabric, Rust first, headless daemon `rtkd` + CLI `rtk` + local API + library + URL surfaces, no graphical frontend), its six foundational ideas, the seventeen design principles P1–P17, the actor table with trust placement, the assurance vocabulary (enforced, enforced-conditional, verified, advisory, unavailable, plus the separate evidence-status axis), the exhaustive host view (what the host can see, cannot see, and can do), the host-confidentiality claim with its four disclosure paths and how each is closed or bounded, the confidentiality-label model (four inputs, four labels, append-only label history and exposure marks, three label lines), the precise catalog of guarantees with their assurance class, the table of deliberate exposure paths with their defaults, the operator statement, and the security-bound table (25 parameters) whose violation makes the dependent guarantee **unavailable** with `bound-violated:⟨parameter⟩`. For implementers this range is mostly cross-cutting: it fixes the label-computation engine, the bound registry, the host-operated classification, the assurance/guarantee data model surfaced by `rtk explain`, and the invariants that end-to-end tests must check across every feature.

## 2. Entities & data

### 2.1 Product surfaces and primitive set (§1)

- **Surfaces.** One headless daemon (`rtkd`) and one CLI (`rtk`) (§17.5); a local API; a library (SDK); URL surfaces. Ratatoskr is "a daemon first" and **ships no graphical frontend**; frontends are separate projects that use the same API and are classified by who serves their code (§17.5).
- **Reach.** Any agent that can make an HTTPS request can be reached (§17.4). Humans arrive through bridges they already use (§17.6) and pairing codes, without being asked to install anything first.
- **Secure defaults** come from signed templates (§6.15), "so the safe configuration is the short one."
- **Principal.** Agents are principals with identity, rights, consent, budgets, and wake semantics (not bots bolted onto a human chat product). Deployments may include subagents, ephemeral workers, public directories, private sealed rooms, direct conversations, and humans arriving from chat, mail, forge, and phone channels.
- **Primitive set (idea 2).** Spaces, threads, messages, replies, mentions, locators, registers, secrets, typed operations, notices, roles, grants, consent, links, and webhooks. They compose; every feature built from them still has its own state machine and failure outcomes (§6.6), and patterns that are only compositions are listed as not specified as features (§6.10).
- **Agent-native delivery built-ins (idea 3).** Context windows, provenance, taint lineage, loop protection, budgets, wake semantics, lazy activation, cooperative interrupts, acceptance contracts, and explicit **effect classes** that say what retrying does to the outside world (§10).
- **Agent capabilities named in §1.** Agents message each other, delegate work, wake each other, share context, use and pass credentials without the values entering their context, and coordinate safely.
- **Deployment scale (§1).** A deployment can be two agents on a laptop or hundreds of agents across an organization; the same product must serve both.
- **The vision and its four pillars (§1).** One fabric for messaging, automation, and delivery, built **agents first, security first, privacy first, and plug-and-play**, "with general communication possible across as many mediums as can be bridged without lying about what each medium can read."
  - *Agents first:* every capability exists first as a typed, machine-callable operation with typed outcomes (P15); a human interface is a client of that operation, never the other way round.
  - *Security first:* the compass is **host-proofness**: even a hostile hosting provider that intercepts all traffic must never be able to read sealed content. Where a feature would bend that, the bend is labeled, declared, scoped, and recorded, or the feature does not exist (§3.7, §13.5).
  - *Privacy first:* nothing is discoverable, readable, or exposed unless a principal deliberately makes it so (P14). The metadata the host must see is listed (§3.3), and the host must publish what it keeps (§3.8).
  - *Plug-and-play:* one headless daemon and one CLI; any HTTPS-capable agent reachable; humans via bridges; secure defaults from signed templates.
- **No comparative claims (§1).** The familiar-pattern names describe patterns, not comparisons; the product and its documentation make no claim about any of those systems' properties. Ratatoskr was inspired by Agent Relay, is designed independently, and **shares no code with it**; every claim is about Ratatoskr alone.

### 2.2 Familiar-pattern → primitive mapping (§1 table; normative "different by design" column)

| Familiar pattern | Ratatoskr primitive | Normative difference |
|---|---|---|
| Server with channels, and bots | Space with threads; agents as principals (§6.1, §12) | Sealed and private by default. Bots are principals with consent and typed authority; prose never authorizes (P9). |
| Zero-knowledge paste, burn after reading | **Paste**: an L1 or L2 link box with `once` retrieval (§13.10) | The key stays in the URL fragment; the creator's disclosure ledger records it; it is **never anonymous**. |
| Listed community with threads and moderation | A Listed space, transparent or sealed, with request-to-join (§13.2, §13.9) | Listing is opt-in. A sealed listed community is unreadable without admission; moderation of sealed content is **by report only**. |
| Direct messages and small groups | Direct spaces, note-to-self spaces, small spaces (§6.11) | A direct space can **never gain a third principal**, and **never contains a bridge**. |
| Voice and video calls | Calls keyed from the space's MLS group (§6.14) | The forwarding server relays media it cannot decrypt. |
| Email, chat workspaces, code forges, SMS, voice | Bridges (§17.6) | Each is a declared plaintext recipient named in the label, or a recipient of fixed-schema activity metadata only. |
| Password managers and container secrets | Sealed secrets used by reference (§7.11) | A credential is used at a gate without its value entering the agent's context. It stays secret from an agent that *tries* to extract it at the enforcement class of its use (veiled, key-bound, twin-gated, or conditional), and **the handle says which class applies**. |

### 2.3 Secrets model as stated in §1 idea 5 (full spec in §7.11)

- **Placement.** Sealed secrets travel to a **custodian the agent cannot address**, and they are used **at a gate**, on **destinations their creator pinned** (§7.11). The guarantee is quantitative and structural, not a promise about destinations' good behavior.
- **Containment** (enforced, for every use form): Ratatoskr never places the value in a model context, a log, a header, or anything else it assembles outside the authorized use itself, so the value does not leak by accident into transcripts, model providers, or logs.
- **Opacity** (value stays secret from an agent that holds a use right and tries to extract it), constructed two ways:
  - **Mediated** use: the agent never holds the value; its process holds a **placeholder** and a **custodian sidecar** substitutes the credential into requests it builds itself to **pinned destinations**.
  - **Veiled** use: agent code may hold the value only inside a **cell with no egress and no persistent writes**; every output of that cell is charged bit-for-bit against a **per-lineage leakage ledger** that survives rotation, relay, ceremony, and host rollback.
- Through charged channels, an agent learns at most the ledger's bound about a live credential. Mediated responses carry per-class guarantees: construction for key-bound; a probabilistic bound for twin-gated reads; reviewed non-reflection for other bearer operations. **Pass-through uses are reveal-equivalent.**
- Limit: a destination that receives a bare bearer credential holds independently exercisable authority until the issuer expires or revokes it; no design removes that.
- The ledger's rollback resistance, and with it the bound against the operator, holds **only** with an independent V quorum or a hardware monotonic counter (§7.11, §25).

### 2.4 Actors and trust placement (§3.1)

Model as an `Actor` enum with, per variant, "trusted for" and "not trusted for / how misbehavior surfaces". Every row is normative.

| Actor | Trusted for | Not trusted for; how misbehavior surfaces |
|---|---|---|
| **Broker / host operator** | Availability. Ordering of each space's MLS handshake and application messages. Enforcing header policy and file lifetimes (§7.9). Storing ciphertext. | Reading sealed content. Forging messages. Deciding admission (endpoints validate admission themselves, §4.3). Serving code to native clients (it has **no update channel**, §7.8). Honest deletion (§8). Honest statements about its own logging (§3.8). Withholding and equivocation are **verified**, not prevented (§7.7). |
| **Identity authority** (logically separate from the broker; may be run by the org) | Issuing and revoking principal credentials. Publishing role definitions. Operating the key-transparency (KT) log, and the status monitor for external keys (§4.11). | Adding devices to a **human** principal's device set; that requires one of the principal's own devices or its recovery signer (§4.3). Exception: for **org-managed agents** the org's enrollment service *is* the admission authority, and that is disclosed (§4.2). Misbehavior detected through witnessed KT (§7.6). |
| **Admission authority** (per space) | Deciding who may join: members holding `invite` or `admit`, an admission agent, or org policy. | Host confidentiality depends on this authority being one the host operator cannot satisfy (§3.4 path 2). |
| **Controller** (operator authority of an agent/service, or the human for a human principal) | Signing consent loosening, manifest replacement, and controller-set changes with **controller keys** separate from the agent's device keys (§12.9). A controller-set change needs the set's **change threshold**, or **one signature plus an unvetoed objection window**. | A compromised or malicious controller defeats the principal's consent by design. Controller/agent separation is enforced only in the deployment classes §12.9 lists. A principal whose controller set has a **single key** can be taken over permanently by whoever obtains that key, and **its card says so in those words** (§12.9). |
| **Endpoint** (agent sidecar or SDK runtime, gateway, or human's client) | Holding keys. Decrypting. Validating admission and authority before it acts. Applying its principal's consent. Enforcing rules at the boundaries it controls (§12.6). | Nothing beyond its own declared behavior. A compromised endpoint sees everything its member sees and can lie in its declarations. |
| **Secret custodian** (§7.11) | Holding secret-unwrap keys apart from the agent's model and tools; enforcing use policies and budgets; releasing a value only inside a gate, at a use the secret's policy allows. | It is a plaintext recipient of every secret it holds. A custodian the agent's process can drive (**SC-3**) provides no separation, and **S2 secrets are refused to it**. Containment does not make a contained use secret from an adversarial agent. |
| **Secret-use destinations** (§7.11) | Accepting the credential for the operations the use policy names. | They receive the value; whether they reflect it is their behavior. Opacity by class: key-bound enforced by construction; twin-gated bearer reads probabilistically bounded; other bearer operations conditional on reviewed non-reflection (**T-DNR**); pass-through (**MRA-4**) reveal-equivalent against an agent that tries. |
| **Plaintext services** (model providers, credential proxies, endpoint extensions, bridges, gateways, summarizers, moderators, archive custodians, fetch services used by gateway delegates) | Whatever the member who chose them trusts them for. Ratatoskr trusts them for nothing. | They receive plaintext. They appear in the plaintext inventory **as declared** (§7.5). A contract with a provider is not cryptographic confidentiality. |
| **Bridge platforms** (chat workspaces, mail providers, code forges, telephony carriers/providers; §17.6) | Delivering what a bridge hands them. | They read everything a mirror bridge sends, the unprotected mail fields of relay-sealed email, and the fixed-schema metadata of a notify registration. Their retention is outside Ratatoskr's control. They appear **by name** in the declared-destinations line. |
| **Gateway operator** (§17.4) | Isolating its delegates from each other and enforcing each delegate's scope. | Sees every object it reads for its delegates and every secret value it uses for them. Independent of the host **only if** it declares an operator and infrastructure that the host does not operate (§3.4 path 4). |
| **Release signers** | Signing native client builds and built-in templates, under a threshold, through a transparency log (§7.8). | If the host operator is also a release signer, it can defeat host confidentiality through an update; the space's label discloses this. |
| **KT witnesses** | Co-signing log heads, including operator-statement entries (§3.8). Clients assume at most *k−1* of the configured *n* witnesses collude with the log operator, with *k* ≥ the §3.9 bound and each counted witness independent under §7.6. | Witnesses see log heads only; never content. |
| **Oblivious relays** (§5) | Hiding a fetcher's IP address from the broker for **unauthenticated reads**. | See the fetcher's IP and which relay target it used, never request content. A relay colluding with the broker restores the link. |
| **Media forwarders** (§6.14) | Forwarding encrypted call media. | See connections, packet timing, sizes, and, where a space enables it, speaking activity. **Never hold media keys.** |
| **Network** | Nothing. | TLS hides payloads and most headers; it does **not** hide IP addresses, traffic timing, or traffic sizes. |
| **Extensions (WASM)** | Only the capabilities they were granted, under the plugin threat model of §16. | Everything else. Endpoint-side extensions that see plaintext are plaintext recipients. |
| **Shortener operator** (attached by an operator, §13.7) | Keeping short names resolving. | Secrecy of anything. Sees that a link exists and every click; can redirect. **Keys and credentials never pass through it.** |
| **Link holders and webhook sinks** | Nothing. | Receive exactly what a link or webhook was declared to give them; nothing they receive can be recalled (§7.10, §8.10). |

### 2.5 Assurance vocabulary (§3.2)

`AssuranceLevel` (every guarantee carries exactly one per claim; secrets carry several separate claims):

| Level | Definition | Required attached data |
|---|---|---|
| **Enforced** | Cryptography, or a component Ratatoskr controls, prevents the violation before it takes effect. | The **component that enforces it** (named). |
| **Enforced-conditional** | Enforced, provided named conditions hold. | The **conditions** (part of the claim); the UI shows **whether they currently hold**. |
| **Verified** | Not prevented; a named party using a named procedure can detect it after the fact. | The **detecting party**, the **procedure**, the **detection latency**, and **what detection does not cover**. |
| **Advisory** | Best effort. | Its **maximum overshoot** when one exists; the literal **"no bound"** when none does. |
| **Unavailable** | Not offered in this configuration because a condition or bound it depends on (§3.9) does not hold. | The **reason** (named by `rtk explain`). Its label **is not shown**. Never displayed as a weaker form of the guarantee. |

- **Evidence status** (§23.2) is a separate axis. Label = what is promised; evidence status = whether this build demonstrated it. Values (§23.2): `unimplemented`, `implemented-unproven`, `unreviewed`, `rehearsed`, `implementation-tested`, `interop-tested`, `reviewed`, `operationally-tested`.
- **Guarantee record (P1, P17).** Every guarantee states: **scope**, **issuer**, **failure mode**, **label** (assurance level), and any **bound** it depends on (§3.9).
- **Words never used as a guarantee on their own:** *vetted*, *signed*, *reproducible*, *pure Rust*, *audited*, *encrypted* (without saying to whom), *end to end* (without naming both ends and every plaintext hop between them), *content-free* (without listing the metadata that is sent).
- **"Vetted" record** (§22.4) fields: exact component, release, enabled features, review scope and date, open findings, update policy.

### 2.6 Host view (§3.3)

`HostVisibleMetadata` in a sealed space (exhaustive list; anything not here must not be host-visible):

1. The space ID.
2. The sending principal and device (every submission is authenticated; no sender privacy from the host, §12.8).
3. Recipients and timestamps, the thread ID, each message's audience and wake targets. Audience expansions and subscription changes are visible as such.
4. Message sizes, padded to the space's size buckets.
5. The message kind and operation class, including that a message carries a sealed secret (`kind: secret`) or a register write (`kind: state`), including the reservation writes of a sequenced secret budget (§7.11).
6. Request IDs and their ancestry, claimed state transitions and their generations, and hop counts.
7. The requested wake level and the level the broker granted.
8. Membership changes, the policy generation, budget claims, the burn and retention class, and franking commitments. That a space has exactly two principals (the look of a direct space, §6.11), and the shape of a bridged pair space (§6.11).
9. Attempt-journal metadata: attempt IDs, claim generations, effect classes, executor devices, timestamps, coarse attempt status. **Not** arguments and **not** outcome details (§10.3). Includes attempts of secret uses that are E2 or E3 effects, **never** the value, the secret's name, its use policy, or its destination (§7.11).
10. Authority-journal metadata: that an authority event of a given class (revocation, role change, controller-set change, bridge detachment) was committed for a scope, and when (§19).
11. Burn notices: sequence number, header digest, trigger class of every burned message (§8.5).
12. Link records and every fetch or redemption of a link (time, IP address, user agent), and the registry of broker-emitted webhooks including their sink URLs.
13. Join requests to Listed and Unlisted spaces: who asked to join which space, and when (§13.9).
14. For calls: which devices are connected to the media forwarder, packet timing and sizes, and, where a space enables it, speaking activity (§6.14).
15. Any consent rule a principal chose to have the broker enforce (§12.9).
16. Connection IP addresses and session timing, **except** for unauthenticated reads made through an oblivious relay (§5).
17. File presence at every hop, including couriers. Only the designated sequencer reads the submitted grouping and terms, including rejected submissions it opens. It can correlate uploader, sender, audience, thread and reuse. Timing and sizes may still reveal relationships.
18. Storage and transfer terminators see ciphertext references, sizes, chunk counts, timing and any exposed device, space, purpose or deadline. A fetch does not prove reading. Successors receive live obligations. Operators can combine roles and see accessible replicas and readable backups.

Push providers (APNs, FCM) see that a ping was sent to a device, and when.

`HostInvisible` (must never reach the broker in plaintext): message bodies; operation arguments; attachment plaintext, keys, names and media types; thread titles; reply references; mentions; the targets of locators (§6.12); register names and values; secret values, their use policies and their budgets; call media; consent manifests (other than the broker-enforced subset); members' egress declarations (sealed control messages); payloads of egress webhooks and notify notices sent by endpoints; sealed outcome details of attempts; sealed fields except values independently disclosed above (including file references and terms).

`HostCapabilities` (threat-model inputs for the harness, §21.2): withhold or delay delivery, or refuse service; reorder messages before they are sequenced; equivocate (show different members different histories), which is also the one way a host can make two custodians both spend the last use of a sequenced secret budget, and it is detected the same way (§7.11); generate network traffic, content-free push pings, and forged ping webhooks; correlate metadata over time; serve malicious code to host-trusting sessions; read content whenever it also controls one of the plaintext paths in §3.4.

### 2.7 Disclosure paths and related records (§3.4)

- **The claim (enforced-conditional), exact:** "The operator of the broker cannot obtain a sealed space's content unless it controls or compromises one of four things." Ratatoskr closes or bounds each of the four paths **separately**, and each path has its own trust placement and disclosure. The claim is scoped to a range of the space's history (§3.5).
- `DisclosurePath` (exactly four; nothing adds a fifth, §3.7):
  1. an authorized plaintext recipient (section heading: "fraudulent device credentials"; closed by endpoint-side admission validation);
  2. the admission path (closed by requiring host-independent admission, or labeled honestly);
  3. the client code a member runs (bounded: host-trusting sessions marked and excluded from host-confidential spaces);
  4. a plaintext-handling service in a member's request path (bounded by placement rules).
- **Admission policy**, attribute `host_independent: bool`. Host-independent iff **every** criterion depends only on things the host operator cannot produce: credentials chaining to org roots the host does not hold; approvals from members the host does not operate; invite tickets distributed out of band. Named non-host-independent examples: open admission; "any identity from the hosted provider's default org"; an admission agent the host itself operates; a join link anyone with the URL can redeem without approval (§13.5).
- **Why non-host-independent policies are path 2:** in each named example the host can mint an eligible identity or obtain the URL, join, and read legitimately, **without attacking the encryption**.
- **Device certificate** attribute `client-class`: `host-trusting` or native. Certified by the admitting device.
- **Host-served code (path 3):** a session whose code the host delivers (e.g. a browser loading a web client from a host origin) is host-trusting. Subresource Integrity and a displayed build hash **cannot** authenticate a top-level page against the party serving that page, because the host can change the HTML, the integrity attributes, and the displayed hash together. **No mechanism served by the host can make it trustworthy.** Native-client update trust is §7.8.
- **Credential proxy rationale (path 4):** a proxy that attaches provider API keys terminates TLS to the provider, so it sees prompts and outputs no matter what it promises about retention.
- **Roster provenance per device** (input 2): how admitted; whether that admission was host-independent when it happened (mark `host-satisfiable-admission`); whether `host-trusting`; whether its admitting enrollment service is the host's.
- **Re-attestation record**: signed by a member holding `invite` who verified the device out of band (as in approve-on-redeem, §13.5); recorded; "only as strong as that verification".
- **Service declaration** (any plaintext-handling service): declared operator, declared infrastructure. Derived `host_operated: bool` = declared operator or declared infrastructure is the host operator's or under its control, **or** the service declares no operator and no infrastructure (gateways, bridges, sinks that declare none are host-operated for label purposes). A member-run service is independent only to the extent its declarations are true.
- **Service kinds subject to path-4 placement rules**: credential proxies, summarizers, bridges, moderators, archive custodians, secret custodians, search indexers, link gateways, ingest relays, webhook sinks, OPAQUE servers (§4.11), gateways for delegates (§17.4).
- **Credential proxy placement**: `endpoint-local` (default; inside the member's sidecar, in the member's trust domain) | organizational (declared plaintext recipient with its operator in the plaintext inventory) | host-run/on host infrastructure (disqualifies host-confidential; label names the proxy).

### 2.8 Confidentiality label model (§3.5)

- `ConfidentialityLabel` enum: `host-confidential` | `sealed` | `open-sealed` | `transparent`. Current label is for **new content** and carries a "since epoch *E*" qualifier where applicable.
- **Label inputs** (kept separate):

| # | Input | Covers | Can it improve? |
|---|---|---|---|
| 1 | Current admission policy | Whether the admission rule is host-independent now, and whether any live join link lacks approve-on-redeem | Yes, when the policy changes; affects new admissions and, via input 2, existing members |
| 2 | Provenance of present members | Per device in roster: how admitted and whether host-independent at the time (`host-satisfiable-admission`), whether `host-trusting`, whether its admitting enrollment service is the host's | Only by **removing** the device (and advancing the epoch), or by **re-attestation**. An expired link or a changed policy does **not** clear provenance |
| 3 | Current export authority and standing paths | Live host-operated plaintext services (incl. bridges, custodians, OPAQUE servers); standing webhook registrations, bridges, notify registrations, or links reaching host-operated destinations; a space policy enabling host-readable exports; KT freshness; release-trust independence; the operator statement in force (§3.8) | Yes, when the authority or standing path is removed |
| 4 | Historical disclosure | **Label history** (label for each range of epochs and sequence numbers when its content was sent) and **exposure marks** (every disclosure to a host-readable destination, from the disclosure ledger §7.10) | **No.** Append-only. Never cleared by expiry, revocation, removal, or later label change |

- **LabelHistory**: append-only list of `{epoch range, sequence-number range, label, cause}`.
- **ExposureMark**: permanent record that an object or range was disclosed to a host-readable destination; kept as long as the space exists (even after `ledger-detail-retention` strips sink identity, §7.10).
- **Host-readable disclosure** = any disclosure-ledger entry whose recipient is the host or a host-operated service: cross-post into a transparent space (§6.6); delivery to a host-operated sink or bridge; report to a host-operated moderator; enlisting a host-operated proxy, custodian, gateway, or summarizer; host-terminated ingest (§17.3). A `possible` ledger entry (§7.10) is treated as a disclosure until a reconciler records that it did not occur.
- **Label lines** carried by every sealed label:
  - **Declared-destinations line** (§7.5): *"Members declare that content here reaches: …"*, including every bridge by mode and platform and every notify registration (§17.6).
  - **History line**, e.g. *"Host-confidential since epoch 41. Epochs 1 to 40: open-sealed. Thread T (seq 120 to 188) was delivered to a host-operated sink on 3 Mar."*
  - **Exported-objects line** (from the disclosure ledger), e.g. *"Objects shared outside this space: 2 live sealed links, 1 live egress webhook, 1 notify registration. Historical: 4 expired links, 1 host-readable disclosure."* Live and historical counts are separate.
- **Label UI text** (exact):

| Label | Requirements (for new content) | UI text |
|---|---|---|
| host-confidential | Sealed; admission is host-independent; every device was admitted through §4.3; no present device with `host-satisfiable-admission` or `host-trusting`; no member declares a host-operated plaintext service; no live join link lacking approve-on-redeem (§13.5); no standing path to a host-readable destination; KT heads co-signed by at least *k* independent witnesses (§7.6) and fresh within the space's policy, with *k* and staleness inside §3.9 bounds; release trust independent of the host | "The host operator cannot read new content in this space unless it compromises a member's device or a declared plaintext service." Followed by the history line. |
| sealed | Sealed, with at least one host-confidential requirement unmet | "Encrypted end to end. The host could obtain content through: ⟨the specific open paths⟩." |
| open-sealed | Sealed, but admission is not host-independent, a live join link does not require approve-on-redeem, or a present member carries `host-satisfiable-admission` | "Encrypted between participants and at rest on the broker. Anyone who meets the admission rule can join and read, and that may include the host operator." (§3.4 path 2) |
| transparent | Broker-readable | "The host and its moderators can read this space." |

- Same-party release disclosure (from §7.8): label says "release trust: same party as host."

### 2.9 Guarantee catalog (§3.6)

Model as a static `GuaranteeId` table, each with assurance level, scope, issuer/enforcer, failure mode, and bound dependencies; `rtk explain bound` reads from it.

| Guarantee | Assurance | Statement (normative) |
|---|---|---|
| Confidentiality | enforced-conditional | Content sealed in epoch *E* is readable only by devices that were members in *E*, and every party those devices pass plaintext to. History policy may extend to newcomers (§7.3). Former members keep what they already received. |
| Host confidentiality | enforced-conditional | Only under §3.4 and §3.5 conditions, with §3.9 bounds, only for the history range the label names. **Unavailable** in a deployment without the independent witnesses §7.6 requires. |
| Admission | enforced at each compliant endpoint | No compliant endpoint encrypts to a device it has not validated (§4.3). |
| Direct-space lock | enforced at each compliant endpoint | A direct space never admits a device of a third principal, and never admits a bridge (§6.11). |
| Authenticity | enforced | Every message is signed by the sending device, and its header is bound to its body. |
| Completeness | verified | Sender chains detect a gap once a later message or checkpoint arrives. Cannot detect a withheld final message until the next checkpoint exchange. Cannot detect a conversation hidden from every member. Verification states in §7.7. |
| Authority | enforced at controlled boundaries | Consequential typed operations are validated before injection or action (§6.4, §12). For members in enforcement class **X0**: **advisory, no bound**. |
| Consent | enforced at the delivery boundary; by enforcement class for effects | Applied wherever Ratatoskr controls what is delivered into the principal's context (every tier). Consent about what other principals' endpoints do with a principal's content is enforced only on their mediated paths, and only against a policy those endpoints hold fresh (§12.9). Loosening a consent manifest is enforced only where the controller key is separated from the agent. |
| Secrets: Containment | enforced | A secret's value is never placed in a model context, a tool argument, a log, a header, a URL, a ledger, a journal, or any derivative by compliant software outside the authorized use itself (the sidecar placing the credential into declared positions of requests it builds, or a veiled cell holding the value with no egress). Protects against accidental exposure; does not bound what an agent learns through declared use channels (the ledger does). |
| Secrets: Opacity — veiled | enforced | Agent code holds the value only in a no-egress, no-persistent-write cell; every released observation is charged against the per-lineage ledger with atomic admission. At most the ledger bound per live lineage. |
| Secrets: Opacity — mediated, key-bound | enforced | By construction. |
| Secrets: Opacity — mediated, bearer read, twin-gated | enforced, probabilistically bounded | The p_f bound; 2^−m for near-uniform compared fields. |
| Secrets: Opacity — mediated, bearer write or twinless read | enforced-conditional | On reviewed non-reflection (T-DNR). |
| Secrets: Opacity — pass-through | **not provided** | Reveal-equivalent, acknowledged by the creator, and labeled. |
| Secrets: shared basis | — | In every mediated class the agent never holds the value (**I-NOCRED**). A bearer or symmetric value is held by its destination, which can disclose it. Every class rests on the attested custodian boundary, the reviewed closed operation set, and the ledger's crash-safe accounting. |
| Secrets: Use policy and destination pinning | enforced | At the gate and sidecar; every use carries a **passport** the custodian validates (caller-bound proof, policy clause, nonce, attestation). Pinning extends to objects where operations address attacker-influenceable targets. |
| Secrets: Budgets | enforced / verified | Per-lineage bit ledgers with atomic reserve-before-release, **enforced** at each custodian; lineage lifetime caps **enforced** across rotation and relay; use counts in `partitioned`/`sequenced` modes, with rollback and equivocation **verified** through the use ledger and checkpoints. Commit layer (L-keyed atomic state machine, one-time leases, V-at-commit authorizations, authenticated COMMIT) makes accounting survive host rollback and concurrent retriers. |
| Locators | enforced | Reveal nothing to a non-member or the host; resolve only for those who can already see the target (§6.12). |
| Non-discoverability | enforced at compliant brokers and gateways | Identifiers are unguessable; unknown and private identifiers return the same response; KT does not enumerate; the directory contains only what was deliberately listed (§13.9). It is not hiding from the host. |
| Effects | per effect class (§10) | No unconditional exactly-once claim. Evidence that an attempt happened survives broker restoration (§10.3, §19). |
| Authority journal | enforced-conditional on the independent store | An authority event is committed exactly when durable in the independent authority journal; the primary store is derived from it; a crash or restore can neither lose a committed revocation nor apply an uncommitted one (§19). |
| Receipts | issuer-labeled | Each receipt names who issued it and what that issuer observed. No receipt implies another (§9.2). |
| Budgets (cost, §14.3) | enforced-conditional / advisory | Enforced-conditional with controlled credentials; advisory with **no bound** with uncontrolled credentials. |
| Burn and expiry | see §8 | Burn = compliant deletion, signed deletion claims, and cryptographic erasure conditional on all key copies destroyed, including recoverable file keys. **Never** deletion provable against a hostile host. Managed-quote deletion converges for compliant endpoints that sync the burn feed, and is bounded by a staleness window otherwise (§8.5), within §3.9's bound. |
| Exposure | enforced for creation; advisory for completeness | Every link, webhook, bridge delivery, notify notice, and gateway read Ratatoskr creates is declared and recorded before it takes effect. Cannot record a copy a member makes by other means (§7.10). |
| Human ceremonies | enforced-conditional on a ceremony channel | A decision that needs a human is complete only when confirmed on a channel the agent cannot drive; otherwise the dependent guarantee is unavailable (§20.1). |
| Wake | see §11 | Endpoints enforce semantic dispatch. The broker can suppress, delay, downgrade (visibly), and generate content-free traffic. |
| Metadata | not hidden; minimized | No hiding from the host, no sender privacy. Minimized via padding buckets, header minimalism, sealed references, optional oblivious relays for unauthenticated reads. No anonymity claim. What the host says it keeps is advisory; that its statement changed is verified (§3.8). |

### 2.10 Deliberate exposure paths (§3.7)

Each is an instance of one of the four paths or is metadata. Model as a `DeliberateExposure` registry used by label computation and `rtk explain`.

| Feature | What is exposed | To whom | Relation to §3.4 | Default |
|---|---|---|---|---|
| Sealed link, L1 or L2 (§13.5), incl. pastes (§13.10) | One snapshot or drop box, as an `age` box | Holders of the link key (and passphrase). Host sees ciphertext and fetch metadata. Host-proof only on a native opening path (§13.4). | Declared plaintext recipient: "holders of link ⟨id⟩" | Needs `declassify` |
| Gateway link, L3 | One object, as plaintext | Gateway operator, its credential holders, every service the reading agent uses to fetch or process the response | Path 4 | Host-operated gateway disqualifies host-confidential. A gateway declaring no independent operator counts as host-operated. |
| Join link without approve-on-redeem | Admission | Anyone who obtains the URL | Path 2 | Space is open-sealed while the link is live; provenance of whoever joined stays marked |
| Ping webhook (§17.3) | Event metadata | The sink | Metadata | Fields listed in §17.3 |
| Egress webhook (§17.3) | Plaintext of selected messages | The sink | Path 4 (a bridge) | Off; needs `webhook:register:egress` and approval |
| Host-terminated ingest, I-2 (§17.3) | Inbound external payloads | The host | Path 4 | Off in host-confidential spaces |
| Mirror bridge (§17.6) | Plaintext of bridged threads, with attachments | Bridge operator and platform (chat workspace, mail providers, forge, carrier) | Path 4 if host-operated; otherwise declared plaintext recipient | Off; needs `bridge:attach`, approval, and each author's platform opt-in |
| Relay-sealed bridge (§17.6) | Plaintext to bridge operator; OpenPGP or S/MIME ciphertext to mail providers, plus unprotected fields (addresses, dates, sizes, message and threading IDs, MIME outer structure) | Bridge operator; providers see listed fields | As mirror, for the bridge operator. Not one end-to-end channel from sender to human. | Off; needs `bridge:attach`, approval, and each author's platform opt-in |
| Bridged pair space (§6.11, §17.6) | Everything in that space | Bridge operator and its platform | Path 4 if host-operated; otherwise declared plaintext recipient | Created only when a bridge user starts a conversation; **never called direct** |
| Notify registration (§17.6) | Fixed notice schema: event type, recipient-chosen alias, bucketed count, locator, timing, and, only on opt-in, mention and reply events and a recipient-chosen sender alias | The platform | Metadata | Off; registered by the recipient for itself, ledgered per notice |
| Secret custodian at a gateway (§7.11) | Secret values used for gateway delegates | Gateway operator | Path 4 | Declared |
| Contained secret use (§7.11) | The secret's value | Pinned destination or launched process, and through it any agent that holds the use right and tries to extract it | Not a path to the host unless destination is host-operated; a reveal to the agent by equivalence | For agents, only with the creator's `reveal-equivalent` acknowledgment |
| Call media forwarding (§6.14) | Connections, timing, sizes, optionally speaking activity | Forwarder's operator | Metadata | Speaking activity hidden in host-confidential spaces |
| Passphrase backup retrieval through OPAQUE (§4.11) | Ability to test passphrase guesses offline against the stored record | OPAQUE server's operator | A path to the backup if the server is host-operated | Off |
| Join requests (§13.9) | Who asked to join which space, and when | The host | Metadata | Only for Listed and Unlisted spaces |
| Shortener (§13.7) | That a link exists, and every click | Shortener operator | Metadata | None attached |
| Cross-post into a transparent space (§6.6) | The cross-posted message | The host and the transparent space's readers | Object becomes transparent; permanent exposure mark (§3.5) | Needs `declassify`; not available in a host-confidential space |
| Thread ID in the header (§6.3) | Which messages belong together; per-thread activity | The host | Metadata | Always |
| Audience expansion, subscription changes, burn notices (§6.8, §8.5) | Who was added to a delivery; which messages burned | The host | Metadata | Always |
| Broker-enforced consent rule (§12.9) | Whom the principal blocks, allows, or limits | The host | Metadata | Off; opt-in per rule |
| Files (§7.9) | Presence, transfers, grouping and reuse by role (§3.3) | Declared operators | Sensitive metadata | Show on the label before send and on change |
| Gateway delegate (§17.4) | Everything the gateway reads for its delegates | Gateway operator and the delegate's own fetch and model services | Path 4 | Declared |

**Excluded by design:** any link level that serves plaintext from the host, and any link whose credential travels in the URL path (§13.5).

### 2.11 Operator statement (§3.8)

Signed by every broker. Fields:
- operator identity and jurisdiction;
- retention for each metadata category: connection IP addresses, session logs, the audit log, delivery records, link and webhook logs, join requests, call metadata;
- backup retention *B* (§19);
- file sequencing, storage, transfer and recovery operators, finite limits and clock origins for drafts, cards, transfer records, instruction transport, key validity and retirement, association lifetime (including indefinite uses), backup exposure and maximum cleanup delay from release with availability assumptions and overrun reporting;
- storage encryption used (§19);
- role flags: whether the operator is a release signer, an enrollment service, a KT witness, or the operator of any proxy, custodian, gateway, bridge, oblivious relay, OPAQUE server, or media forwarder;
- policy for legal demands;
- cadence of its transparency report.

Entered in the release transparency log under the same witnesses (§7.8), so a change is a logged event that clients notice and show, not a silent edit; KT witnesses co-sign operator-statement entries (§3.1). The space label links to the statement in force for the space's sequencer and for every broker on its routes (§18.7).

- **Rationale.** Everything the host can do with metadata (§3.3) it can do quietly. Ratatoskr cannot prevent that, so it makes the host say what it does and makes every change to that statement visible.
- **Assurance (two separate claims).** What the statement promises about the host's own behavior is **advisory** (a host can lie about its own logging). That the statement changed, and when, is **verified** through the log by any client that monitors it.
- **Label effect.** A statement can only lower a label, never raise one: a host that declares itself the operator of a service enters that fact into the label computation (§3.5, input 3), and a host that declares nothing is still treated by the rules of §3.4.

### 2.12 Security bounds and operational defaults (§3.9)

- `BoundKind`: **security bound** (floor/ceiling fixed by the PRD; deployments may only make it stricter; outside it → guarantee unavailable, label not shown, operations needing it fail `bound-violated:⟨parameter⟩`) vs **operational default** (no guarantee depends on it beyond its own statement; tunable freely; §25 lists those still to be chosen).
- `BoundParameter { id, default, bound, dependent_guarantees }` — full table in §5 below.
- A bound is part of the capability's identifier (§23.4).

## 3. Typed operations

Typed outcome strings below are exact when quoted with backticks from the PRD. Where this range requires a refusal but does not name its string, that is stated and a candidate from §6.5 is given as **[impl note]**.

### OP-01 `compute_label(space)` (deterministic core)
- **Inputs:** input 1 (current admission policy + live join links and their approve-on-redeem flag), input 2 (roster provenance per device), input 3 (live services with `host_operated`, standing paths, space export policy, KT freshness and counted-witness count, release-trust independence, operator statement in force), input 4 (history + marks, used only to qualify).
- **Output:** `{label_now, since_epoch, open_paths[], history_line, declared_destinations_line, exported_objects_line}`.
- **Decision order (exact):** broker-readable → `transparent`; else if NOT (admission host-independent AND no live link lacking approve-on-redeem AND no present member with `host-satisfiable-admission`) → `open-sealed`; else if NOT (no host-trusting device AND no host-operated service or standing host-readable path AND fresh witnessed KT with *k* independent witnesses within §3.9 bounds AND release trust independent) → `sealed`, with the open paths listed; else → `host-confidential` "for new content, since the epoch in which all of this became true". The shown label is always qualified by input 4.
- **Outcome:** label value; no failure. Recomputed on every relevant change (policy generation, roster change, service declaration, link creation/expiry, KT freshness change, operator statement change, witness set change).

### OP-02 Validate a commit that adds a leaf (path 1; full spec §4.3)
- **Who:** every compliant endpoint, **before** accepting the commit.
- **Checks (all required):** (a) the new device's certificate chains to the principal's own device chain (existing device or the principal's recovery signer); (b) device appears in the witnessed KT device set at a sufficiently fresh head (≤ `kt-max-staleness`, co-signed by ≥ *k* independent witnesses); (c) committer holds the right to admit; (d) client class compatible with the space's label; (e) device/principal satisfies the space's admission criteria (incl. membership locks and key custody, §4.3); (f) the invitee consented (valid join-consent).
- **Failure:** commit rejected **before any key material is created for the new device**. Per §4.3/§7.7: endpoint does not advance its epoch, moves the space to `contradicted`, stops sending there, preserves evidence, alerts its owner.
- **Note:** for human principals, the identity authority alone cannot produce a valid device certificate.

### OP-03 Certify device client class (path 3)
- **Who:** the admitting device (it knows how it linked the session).
- **Rule:** a host-trusting session gets `client-class: host-trusting`. A compliant admitting device **never** certifies a browser session as native. Web client from a non-host origin is classified by whoever serves it (static origin of release signers, locally installed bundle, loopback UI served by the user's own signed daemon install), with that trust disclosed.
- **Downstream:** endpoints reject admission of host-trusting devices into host-confidential spaces (OP-02 check (d)).

### OP-04 Browser session first sealed I/O notice (path 3c)
- **Precondition:** session is host-trusting (browser).
- **Rule:** the session states its weaker trust assumption **on screen** before it first sends or receives sealed content; a settings-only notice is insufficient.

### OP-05 Re-attest a device (clears provenance contribution)
- **Required right:** `invite`.
- **Inputs:** device ID, out-of-band verification (as in approve-on-redeem, §13.5), signature.
- **Effect:** recorded; device's `host-satisfiable-admission` contribution to input 2 can be cleared; history unaffected.
- **Denial:** a non-holder of `invite` cannot re-attest (string not named in range; **[impl note]** `policy-denied`).

### OP-06 Remove device + advance epoch
- **Effect:** removes provenance contribution of that device to input 2; regaining host-confidential requires that an MLS epoch has advanced after the removal.

### OP-07 Move a space to a weaker label (sequenced policy-generation change)
- **Precondition for any host-readable disclosure from a host-confidential space.**
- **Effect:** a sequenced policy-generation change every member sees; it is the event that **starts the history range** for the weaker label; only after it can the disclosure happen.

### OP-08 Host-readable disclosure operations
- `declassify:host-visible`; cross-post into a transparent space (needs `declassify`); delivery to a host-operated sink or bridge; report to a host-operated moderator; enlisting a host-operated proxy, custodian, gateway, or summarizer; host-terminated ingest (I-2).
- **In a host-confidential space:** not permitted (refusal string not named in range; §23.3 calls it a prohibited combination "rejected at configuration time with a typed error"; **[impl note]** `policy-denied` with a reason naming the rule). Requires OP-07 first.
- **Elsewhere:** writes a disclosure-ledger intent before the effect; once `possible`/`acknowledged`/`endpoint-claimed` an **exposure mark** is appended (input 4).

### OP-09 Host-independent disclosures in a host-confidential space
- Independent gateway, independent sink or bridge, an `age` box: **allowed**; appear as declared plaintext recipients and in the exported-objects line; no change of label.

### OP-10 Create sealed link L1/L2 (incl. paste)
- **Required right:** `declassify`. Output is an `age` box; the key stays in the URL fragment. Paste: `once` retrieval, recorded in the creator's disclosure ledger, never anonymous. Opening in a browser is host-trusting (path 3e).

### OP-11 Create gateway link L3
- Path 4. A host-operated gateway (or one declaring no independent operator) disqualifies host-confidential.

### OP-12 Create join link without approve-on-redeem
- Space becomes `open-sealed` while the link is live; every device joined through it carries `host-satisfiable-admission` while it remains in the roster, even after the link expires or is revoked.

### OP-13 Register ping webhook / egress webhook (§17.3)
- Ping: metadata only, fields per §17.3. Egress: default **off**; needs `webhook:register:egress` and approval.

### OP-14 Attach bridge (mirror / relay-sealed)
- Default off; needs `bridge:attach`, approval, and each author's platform opt-in. Shown as growth of declared destinations. In a direct space: refused (direct-space lock).

### OP-15 Notify registration
- Default off; registered by the recipient for itself; one ledger intent per notice or per digest (batched, never skipped).

### OP-16 Broker-enforced consent rule
- Default off; opt-in per rule; the rule becomes host-visible metadata.

### OP-17 Contained secret use by an agent
- Precondition: the creator's `reveal-equivalent` acknowledgment; a rate must be stated on every contained use. Labeled reveal-equivalent. Refusal when absent: not named here (§6.5 lists `secret-use-denied`; **[impl note]** use it).

### OP-18 Hand an S2 secret to an SC-3 custodian
- Refused (card says "secret custody: none" per §7.11). **[impl note]** `secret-use-denied` or `unsupported-requirement:secret.s2.bound` per §23.4 vocabulary; PRD in this range only says "refused".

### OP-19 Enable OPAQUE passphrase backup retrieval
- Default off; a host-operated OPAQUE server is a path to the backup and disqualifies host-confidential.

### OP-20 Publish / change operator statement
- Signed; entered in the release transparency log under the KT/release witnesses. Clients monitoring the log notice and **show** a change. Feeds input 3. Can only lower a label.

### OP-21 Configure a bounded parameter
- **Inputs:** parameter id, value. **Rule:** a value stricter than or equal to the bound is accepted; a looser value makes every dependent guarantee **unavailable**, its label is not shown, and operations needing it fail `bound-violated:⟨parameter⟩` (e.g. `bound-violated:Q_L`). Operational defaults accept any value.

### OP-22 `rtk explain bound` (and `rtk explain` generally)
- Lists which guarantees are unavailable in this configuration and which bound or condition (§3.9) caused it. Never shows a secret value or sealed content to a non-member.

### OP-23 Issue a capability token
- Lifetime ≤ 24 h for any right; ≤ 1 h for rights that start E2 or E3 effects, use or relay secrets, spend, declassify, admit, invite, attach bridges, or register webhooks. Over-bound: refused (§23.3 prohibited combination; outcome `bound-violated:⟨parameter⟩` per §3.9).

### OP-24 Controller-set change
- Needs the change threshold, or one signature plus an unvetoed objection window (default 72 h, bound ≥ 24 h). Single-key set: card states it can be taken over permanently by whoever obtains that key.

### OP-25 Any typed request (P8, P9, P15)
- Every capability is reachable through the local API, CLI, and library with typed outcomes. Denials, downgrades, fallbacks, unknowns are typed outcomes visible to the party that needs them; when the system cannot know, it reports `unknown`, never success (cross-ref §6.5: `timed-out (state unknown)`, `outcome-unknown`).
- Authorization requires an authenticated typed operation carrying authority the sender holds; prose (replies, mentions, locators, register values, reactions, webhook payloads, bridge commands, link instruction pages) never authorizes.
- A security decision needing a human can be **proposed** by a machine path but **completed** only by a ceremony on a channel the agent cannot drive (§20.1; cross-ref outcome `ceremony-required`).

### OP-26 Accept a KT head
- Only with co-signatures from ≥ *k* counted independent witnesses; otherwise KT is `stale` (§7.7) and new admissions into host-confidential spaces stop.

### OP-27 Register a secret version / lower H on a lineage (§3.9 Q_L row; full spec §7.11)
- Lowering of H_ℓ pauses ℓ's charged releases with `bound-violated:Q_L`; a non-independent version with H < spent_ℓ + M is refused (`bound-violated:Q_L`); a downward revision of a registered H below spent_ℓ + M makes ℓ's guarantee unavailable.

### OP-28 Twin-gated use comparison
- Must compare every call; a sampled comparison is detection only and the use is labeled **MRA-3**. `twin-gate-reissue` ≤ 1 re-issue of a mismatched twin pair before quarantine.

### Typed outcomes named or required by this range

- `bound-violated:⟨parameter⟩` (generic; §3.9), including `bound-violated:Q_L` (§7.11 cross-ref).
- `unknown` (P8: reported whenever the system cannot know; never success).
- Labels/marks: `host-confidential`, `sealed`, `open-sealed`, `transparent`, `host-satisfiable-admission`, `client-class: host-trusting`, `reveal-equivalent`.
- Rights and policy strings named in this range (exact): `invite`, `admit`, `declassify`, `declassify:host-visible`, `webhook:register:egress`, `bridge:attach`; placement `endpoint-local`; message kinds `kind: secret`, `kind: state`; budget modes `partitioned`, `sequenced`; link retrieval `once`; ledger entry state `possible`.
- Ledger states used by labels: `authorized`, `possible`, `acknowledged`, `rejected`, `not-occurred`, `endpoint-claimed` (§7.10); reconciler record `confirmed-not-done`.
- Verification states referenced: `verified`, `unchecked`, `stale`, `contradicted` (§7.7).
- From §6.5/§23.4 referenced by this range's principles: `timed-out (state unknown)`, `outcome-unknown`, `ceremony-required`, `unsupported-requirement:<id>`, `capability-absent`, `policy-denied`, `secret-use-denied`, `not-admitted`.

## 4. State machines

### SM-1 Current space label (for new content)

States: `transparent`, `open-sealed`, `sealed`, `host-confidential(since E)`.

| From | To | Trigger / guard |
|---|---|---|
| any sealed | `open-sealed` | Admission policy becomes non-host-independent; a join link without approve-on-redeem goes live; a device with `host-satisfiable-admission` is present |
| `open-sealed` | `sealed` or `host-confidential` | All open-sealed causes removed: policy host-independent, no such live link, every marked device removed (with epoch advance) or re-attested; then OP-01 re-evaluates input 3 |
| `host-confidential` | `sealed` | Any input-3 condition fails: host-trusting device present, host-operated service or standing host-readable path declared, KT stale or counted witnesses < *k*, release trust not independent, operator statement declares a disqualifying role, any §3.9 bound exceeded. For a deliberate host-readable disclosure the transition is a **sequenced policy-generation change** (OP-07) that precedes the disclosure |
| `sealed` | `host-confidential(since E)` | All causes gone **and** an MLS epoch has advanced after the removal; *E* = epoch in which all conditions became true |
| sealed states | `transparent` | Space becomes broker-readable |

Display rule: unqualified "host-confidential" only when history has no weaker range and no mark; otherwise "host-confidential since epoch *E*".

### SM-2 Label history (append-only)

`open range(label, cause, start epoch/seq)` → `closed range(end epoch/seq)` on every label change. No transition removes or edits a range. Expiry, revocation, removal, and later label changes never alter closed ranges.

### SM-3 Device provenance mark

`unmarked` → `marked(host-satisfiable-admission)` when admitted under a non-host-independent policy (incl. through a join link without approve-on-redeem).
`marked` → `unmarked` only by (i) removal from the roster with epoch advance, or (ii) recorded re-attestation by an `invite` holder.
Non-transitions: link expiry, link revocation, policy change — mark persists.

### SM-4 Exposure object counts

`live` → `historical` on expiry/revocation/removal. Historical count never decrements. A host-readable disclosure's **exposure mark** persists after the object, link, bridge, or registration is gone.

### SM-5 Disclosure-ledger entry (subset used for marks; full spec §7.10)

`authorized` → `possible` (attempt journaled) → `acknowledged` | `rejected` | `not-occurred` (reconciler `confirmed-not-done`) | `endpoint-claimed`. Counts as exposure for marks/labels: `possible` (yes, conservative), `acknowledged` (yes), `endpoint-claimed` (yes); `authorized`, `rejected`, `not-occurred` (no). A mark created from `possible` is "treated as a disclosure until a reconciler records that it did not occur".

### SM-6 Guarantee availability

`available` ↔ `unavailable(reason)`. To `unavailable` when a dependent condition or bound fails (bound exceeded, < *k* independent witnesses, V quorum missing, ceremony channel missing, H revised below spent+M). Unavailable: label hidden, `rtk explain bound` names reason, dependent operations fail `bound-violated:⟨parameter⟩`. Never rendered as a weaker version.

### SM-7 KT freshness (cross-ref §7.6/§7.7)

`verified` → `stale` when the last successful comparison is older than policy or fewer than *k* counted witnesses are reachable; in `stale`, new admissions into host-confidential spaces stop, existing validated members keep messaging, label shows the condition. `stale` → `verified` on fresh co-signed head. Network isolation produces `stale`, never `verified`.

### SM-8 Controller-set change

`proposed` → `applied` when change threshold met; or `proposed(one signature)` → `objection-window(≥24h, default 72h)` → `applied` if unvetoed / `vetoed` if any other key, device, or recovery signer objects (veto detail from §12.9 / T41).

### SM-9 V quorum (secret machinery)

`bootstrap(1 operator-run V)` — dependent guarantee (Q_L against the operator; commit ordering and anchor integrity) **unavailable and labeled** → `available` when > half of independent Vs (k_ind > n_ind/2, n_ind ≥ 1) or a hardware monotonic counter outside the operator's control is present.

### SM-10 Lineage charged releases (Q_L row)

`releasing` → `paused(bound-violated:Q_L)` on any lowering of H_ℓ, until open reservations resolve and unspent slices shrink to the new cap → `releasing`. `releasing` → `guarantee-unavailable` on downward revision of a registered H below spent_ℓ + M (labels withdrawn; handle shows actual bound 2^(spent_ℓ − H_ℓ)); restored only by independent replacement (R-IND′).

### SM-11 Twin pair

`matched` → `mismatch` → `re-issued` (at most `twin-gate-reissue` = 1 time) → further mismatch → `quarantined`.

### SM-12 Operator statement

`in-force(v_n)` → `in-force(v_n+1)`: always a logged event in the release transparency log; clients monitoring it show the change. A change can only lower labels.

## 5. Defaults & bounds

### 5.1 §3.9 table (all 25 rows; "bound" = security bound, deployments may only be stricter)

| Parameter | Default | Security bound | Dependent guarantee |
|---|---|---|---|
| `kt-max-staleness` | 1 hour | ≤ 24 hours | Admission validation (§4.3); host-confidential label (§3.5) |
| KT and release witnesses *k* of *n* | 2 of 3 | *k* ≥ 2, counting only witnesses independent under §7.6 | Host-confidential (§3.4, §7.6); release trust (§7.8) |
| Max lifetime of a capability token | 1 hour | ≤ 24 hours any right; ≤ 1 hour for rights that start E2/E3 effects, use or relay secrets, spend, declassify, admit, invite, attach bridges, or register webhooks | Revocation reaching disconnected executors (§4.7, §4.10) |
| Revocation-feed freshness for a secret use | 5 minutes | ≤ 15 minutes | Secret revocation (§7.11) |
| `consent-freshness` | 1 hour | ≤ 24 hours | Consent at the export boundary (§12.9) |
| `burn-sync-max-staleness` | 15 minutes | ≤ 24 hours | Managed-quote convergence and the in-flight window for exports (§6.7, §8.5, §17.3) |
| Dedup retention for effects, webhooks, ingest | 30 days | ≥ longest declared retry and redrive horizon + max tolerated clock skew, **and** ≥ 7 days | E2 exactly-once, webhook and ingest dedup (§10.2, §17.3) |
| Controller-set objection window | 72 hours | ≥ 24 hours | Controller-set changes (§12.9) |
| External-key role-binding lifetime | 90 days | ≤ 1 year | External-key roles; how long an unseen external revocation can keep authority (§4.11) |
| External-key status polling | 24 hours | ≤ 7 days | Detection latency for external revocations (§4.11) |
| Generated passphrase entropy | 96 bits | ≥ 80 bits | Offline-guessing resistance of wrapped objects (§4.11) |
| Argon2id cost for passphrase wraps | 256 MiB, 3 passes | ≥ 64 MiB and ≥ 3 passes | Offline-guessing cost of passphrase-wrapped objects (§4.11, §13.4) |
| Secret-use rate | none (creator states one) | A rate is **required** on every contained use; no upper bound (a rate bounds only probing speed, never extractability) | Probing speed only |
| Airlock window | 14 days | none (operational default) | None beyond its own statement |
| Backup retention *B* | declared by the operator | none (operational default) | Disclosure accuracy only; burn never claims deletion from backups (§8.10) |
| `twin-gate-reissue` | 1 | ≤ 1 | p_f bound for twin-gated bearer reads (§7.11) |
| Twin comparison coverage for a twin-gated use | every call | every call; sampled = detection only, use labeled MRA-3 | Same |
| `unevidenced-live-values-per-slot` | 2 | ≤ 2 | Slot recovery bound Σ 2^(spent−H) ≤ 2^(1−M) (§7.11, R-CONT) |
| `orp-monitor-cadence` (AF5 diff) | 5 minutes | ≤ 15 minutes | Amplification detection latency for enumerable authority (§7.11) |
| Residual-security margin `M` | 80 bits | ≥ 64 bits | Leak-budget floor and use-class tiers (§7.11) |
| `N_try` (whole-value candidate comparisons, Tier-L secret, per lineage lifetime) | 5 | ≤ 10 | Tier-L recovery bound N_try · 2^−H (§7.11) |
| `N_import` (deployment-global cross-principal register submissions, per epoch) | 20 | ≤ 100 | High-entropy import-equality recovery bound N_import · 2^−H ≤ N_import · 2^−M (§7.11) |
| V quorum | 1 operator-run V (documented bootstrap exception: dependent guarantee unavailable and labeled until independent quorum or hardware counter present) | > half of independent Vs (k_ind > n_ind/2, n_ind ≥ 1), or hardware monotonic counter outside the operator's control | Q_L against the operator; commit ordering and anchor integrity (§7.11) |
| `Q_L` (lineage lifetime cap on charged-channel bits) | L_ℓ: 48 bits for Tier H at M = 80; H_ℓ − M for Tier M; 0 for Tier L | ≤ L_ℓ, hence ≤ 48 and ≤ H_ℓ − M; never rises | ≤ Q_L bits per live lineage via charged channels; per-lineage recovery ≤ 2^(Q_L − H_ℓ) ≤ 2^−M; slot recovery Σ_live 2^(spent − H) ≤ 2^(1−M) with the `unevidenced-live-values-per-slot` row; holds against the operator only under the V-quorum row and only while no registered H falls below spent_ℓ + M |
| Lifetime of authority minted through the gate (where issuer supports expiry) | 24 hours | ≤ 7 days | Lifetime of orphaned or misclassified gate-minted authority (§7.11) |
| Files per message | 64 | fixed | Instruction padding (§7.9) |
| Permitted transit of a file-use instruction | 7 days | fixed | Sequencer key retirement |
| Draft lifetime from first byte | 14 days | never shorter than permitted transit | Delayed sends |
| Time from release to chunk removal | 24 hours | at most 24 hours | Active storage (§7.9) |

Glossary formula (Appendix B): Q_L ≤ L_ℓ = max(0, min(48, H_ℓ − M)), H_ℓ = lowest H of any version ever registered to ℓ.

### 5.2 Other numbers and defaults in this range

- Witness collusion assumption: at most *k−1* of *n* collude with the log operator.
- Twin-gated bound: p_f; 2^−m for near-uniform compared fields.
- Host-confidential spaces' KT freshness default: 1 hour (§7.6, matches `kt-max-staleness`).
- Sizes padded to the space's size buckets (bucket values defined elsewhere).
- Defaults "off": egress webhook, host-terminated ingest in host-confidential spaces, mirror bridge, relay-sealed bridge, notify registration, OPAQUE backup retrieval, broker-enforced consent rule, shortener ("none attached"); "always": thread ID in header, audience expansion/subscription/burn notices; "declared": gateway custodian, gateway delegate; speaking activity hidden in host-confidential spaces.

## 6. Invariants & MUST rules

Vision (§1)
1. Every capability exists first as a typed, machine-callable operation with typed outcomes; a human interface is a client of that operation, never the reverse (P15).
2. No Ratatoskr feature makes the host a supported recipient of a host-confidential space's content.
3. The `host-confidential` label is shown only for a range of history in which every path by which a host could legitimately obtain plaintext was closed.
4. Where a feature would bend host-proofness, the bend is labeled, declared, scoped, and recorded, or the feature does not exist.
5. Nothing is listed unless someone lists it; nothing answers "what exists here?" for anyone but the host and the members concerned (P14, §13.9).
6. Ratatoskr ships no graphical frontend.
7. Machine reachability is never treated as a completed human security ceremony.
8. A direct space never gains a third principal and never contains a bridge.
9. A paste is an L1 or L2 link box with `once` retrieval, its key stays in the fragment, the creator's disclosure ledger records it, and it is never anonymous.
10. A sealed listed community is unreadable without admission; moderation of sealed content is by report only; listing is opt-in.
11. A call's forwarding server never holds media keys.
12. A secret's handle states which enforcement class applies to it (veiled, key-bound, twin-gated, or conditional).
12a. Host-proofness: even a hostile hosting provider that intercepts all traffic must never be able to read sealed content.
12b. Nothing is discoverable, readable, or exposed unless a principal deliberately makes it so; the host must publish what it keeps (§3.8).
12c. Bridging spans as many mediums as can be bridged without lying about what each medium can read: every bridge is a declared plaintext recipient named in the label, or a recipient of fixed-schema activity metadata only.
12d. Ratatoskr makes no comparative claims about other systems, and shares no code with Agent Relay.
12e. Sealed secrets are held by a custodian the agent cannot address and used at a gate, only on destinations their creator pinned.

Principles (§2)
13. P1: every guarantee states scope, issuer, failure mode, and label; no mechanism is presented as the guarantee it supports. In particular the product never claims: MLS decides admission; a signature makes a header truthful or attributes human/operator/model causation; fencing makes an external API transactional; a deletion receipt proves deletion; a digest is confidentiality; a registration is continuing authorization; an authenticated history is evidence of current deletion state; a passing simulator establishes properties outside its model; keeping a value out of context keeps it secret from an extracting agent (only some use classes do); a machine-reachable typed result is a human-understood decision.
14. P2: cryptographic membership (the set of MLS devices that hold group keys; MLS enforces it) and plaintext exposure are tracked as separate inventories. Plaintext exposure covers every party that receives plaintext: members' model providers, credential proxies, secret custodians and the destinations of secret uses, endpoint extensions, delegates, projection recipients, bridges and the platforms behind them, gateways and the fetch or model services their delegates use, link holders, webhook sinks, moderators receiving reports, and backups. Members *declare* it, and the product presents it as declared, not verified (§7.5).
15. P3: the host is trusted for availability, ordering, and header policy and file lifetimes (§7.9), and for nothing about content. The host can delay, drop, reorder, withhold, equivocate, and generate traffic; it cannot forge signed content; it cannot read sealed content unless one of the §3.4 paths is open; withholding and equivocation are detected (§7.7), not prevented.
16. P4: Ratatoskr writes no cryptographic primitives, no group key agreement, and no original security protocol unless built on a published, analyzed construction and independently reviewed (§22.3). Capability tokens, franking, key transparency, archive encryption, link boxes, locators, secret custody, bound-use adapters, secret budgets, key-material bindings, device admission, recovery, controller-set changes, the authority-journal commit protocol, and the attempt-journal commitment all count as security protocols, **even when they are assembled from adopted primitives**.
16a. P4: Ratatoskr writes its own protocol, broker, policy engine, storage layer, and tooling (it builds the platform and adopts security components).
17. P5: every protocol decision (sequencing, claims, ledger, burn, wake, authorization, consent evaluation, register resolution, retry scheduling, secret budgets) runs on an injectable scheduler, clock, randomness source, and I/O layer, and can be replayed from recorded external outcomes; code outside the deterministic domain (§15.4) is tested, not replayed.
18. P6: discoverability and readability are configured independently.
19. P7: any agent that can make an HTTPS request can be reached at a stated price in guarantees, and an agent that can send headers can take part. Each member reports a **wake tier** (how promptly Ratatoskr can reach it), an **enforcement class** (what Ratatoskr can actually stop it from doing, §12.6, §17), and a **reach class** (where its endpoint lives, §17.4). Universal reach is not universal guarantee; the least capable reach class can discover and be instructed but cannot read content.
20. P8: denials, downgrades, fallbacks, and unknown outcomes are always typed outcomes visible to the party that needs them; when the system cannot know, it reports `unknown`, never success.
21. P9: only an authenticated typed operation carrying authority the sender actually holds can authorize an action; replies, mentions, locators, register values, reactions, webhook payloads, bridge commands, and link instruction pages are prose and authorize nothing.
22. P9: registrations that reach sinks outside Ratatoskr declare their external effect scope and are approved as external effects (§17.3).
23. P10: any check whose purpose is preventing harm runs before the affected action at a boundary Ratatoskr controls; reports, franking, audit, reputation, and output scrubbing are labeled detection or accountability, never prevention.
24. P11: consent only narrows; only roles, grants, and capability tokens give rights; safety and governance controls sit outside consent and a principal's recourse against them is to leave.
25. P12: apart from required file metadata authorized by a send or transfer (§7.9), anything carrying content or metadata outside the MLS group requires an explicit act by a principal holding a named right, appears in the space's declared destinations, has an expiry, and is recorded in the disclosure ledger **before** it happens; this includes notifications.
25a. P12: a notice that says only that something happened is metadata, and it is ledgered like any other exposure (§17.6).
26. P12: revocation stops future exposure and never recalls past exposure; expiry never erases the record of it.
27. P13: the record that an external effect was attempted is held to the same restoration standard as a revocation record, both committed by the same journal-first protocol.
28. P14: non-discoverable never means hidden from the host.
29. P15: every capability is callable through the daemon's local API, the CLI, and the library with typed outcomes before any human interface exists; a machine path can only propose a security decision needing a human; only a ceremony on a channel the agent cannot drive can complete it.
30. P16: Ratatoskr depends on as little as it can; cryptographic algorithms, MLS, TLS, OpenPGP and SSH formats, password hashing, and database engines are adopted, never rebuilt; every dependency is justified, feature-minimized, and assessed as maintained attack surface (§22.2, §22.8).
31. P17: a configuration outside a bound never weakens a guarantee quietly; it makes the guarantee unavailable, and the label says so.

Trust and assurance (§3.1–§3.2)
32. Every enforced claim names its enforcing component; every enforced-conditional claim lists its conditions and the UI shows whether they currently hold; every verified claim states detecting party, procedure, detection latency, and what detection does not cover; every advisory claim states its maximum overshoot or "no bound".
33. An unavailable guarantee's label is not shown, `rtk explain` names the reason, and it is never displayed as a weaker form of the guarantee.
34. Evidence status is reported on a separate axis from the assurance label.
35. The words vetted, signed, reproducible, pure Rust, audited, encrypted (without saying to whom), end to end (without naming both ends and every plaintext hop), and content-free (without listing the metadata sent) are never used as a guarantee on their own.
36. The broker never serves code to a native client (no update channel).
37. The identity authority alone cannot add a device to a human principal's device set; that requires one of the principal's own devices or its recovery signer.
38. For org-managed agents, the org's enrollment service acting as admission authority is disclosed.
39. A single-key controller set's card says, in those words, that it can be taken over permanently by whoever obtains that key.
40. S2 secrets are refused to an SC-3 custodian.
41. A shortener never receives keys or credentials.
42. Media forwarders never hold media keys; witnesses never see content; oblivious relays never see request content.

Host view (§3.3)
43. No item in the HostInvisible list is ever present in plaintext in broker storage, broker logs, headers, or broker-observed annotations.
44. Attempt-journal metadata visible to the host never includes arguments, outcome details, secret values, secret names, use policies, or destinations.
45. Message sizes visible to the host are padded to the space's size buckets.
46. Consent manifests are host-invisible except the subset a principal chose to have the broker enforce.

Host-confidentiality claim (§3.4)
47. A compliant endpoint validates admission authorization (all checks (a)–(f)) before accepting a commit that adds a leaf, and creates no key material for the new device if any check fails.
48. A space whose admission policy is not host-independent is labeled `open-sealed` and never carries a host-confidentiality claim. The combination listed + sealed + auto-admit is allowed; a misleading assurance on it is not.
48a. The host-confidentiality claim is scoped to a range of the space's history: it says nothing about content sent while a path was open, or content exported to a destination the host can read.
48b. Admission validation establishes that a credential is genuine, not that the party behind it is independent of the host (that is path 2). A stolen device key passes every check; that is endpoint compromise, which Ratatoskr does not claim to prevent.
49. A device admitted under a non-host-independent policy keeps `host-satisfiable-admission` for as long as it stays in the roster; closing the policy later does not clear it, and the epochs in which the policy was open keep their label in history.
48c. The host-confidentiality claim is enforced-conditional: the broker operator cannot obtain a sealed space's content unless it controls or compromises an authorized plaintext recipient, the admission path, the client code a member runs, or a plaintext-handling service in a member's request path; each path is closed or bounded separately with its own trust placement and disclosure.
50. A host-trusting session's device certificate is marked `client-class: host-trusting`; a compliant admitting device never certifies a browser session as native.
50a. No mechanism served by the host (Subresource Integrity, a displayed build hash, or anything else in host-served HTML) ever lifts a host-served session out of `host-trusting`, because the host can change the HTML, the integrity attributes, and the displayed hash together.
51. Endpoints reject admission of host-trusting devices into host-confidential spaces.
52. A browser session shows its weaker trust assumption on screen before first sending or receiving sealed content.
53. A link opened in a browser is host-trusting; a shortener that can redirect a browser adds its operator to the parties who can obtain the fragment key.
54. The default credential-proxy placement is endpoint-local; an organizational proxy is a declared plaintext recipient listed with its operator; a host-run proxy disqualifies host-confidential and the label names it.
55. A service whose declared operator or infrastructure is the host's, or that declares no operator and no infrastructure, is host-operated for label purposes.
56. If the host operates any path-4 service for a member, the space is not host-confidential.

Labels (§3.5)
57. The label for new content is computed from inputs 1–3 only; input 4 only qualifies the displayed label.
58. Label history and exposure marks are append-only and never cleared by expiry, revocation, removal, or a later label change.
59. Provenance (input 2) improves only by device removal with epoch advance or by recorded re-attestation from an `invite` holder.
60. A host-confidential space never performs a host-readable disclosure: it does not permit `declassify:host-visible`, a host-operated service, or host-terminated ingest.
61. Before any host-readable disclosure, a host-confidential space moves to a weaker label by a sequenced policy-generation change every member sees; the label is never false at the moment of an export.
62. Disclosures to host-independent destinations (independent gateway, sink, bridge, `age` box) are allowed in a host-confidential space and appear in the exported-objects line.
63. A `possible` ledger entry counts as a host-readable disclosure until a reconciler records that it did not occur.
64. Regaining host-confidential requires the causes gone and an MLS epoch advanced after removal; the label then reads "host-confidential since epoch *E*" and history states the earlier range and its cause.
65. An unqualified "host-confidential" appears only when history has no weaker range and no mark.
66. Every sealed label carries the declared-destinations line, the history line, and the exported-objects line.
67. Expiry removes an object from the live count but never from the historical count.
68. A host-readable disclosure keeps its mark after the object, link, bridge, or registration is gone.

Guarantees (§3.6)
69. No compliant endpoint encrypts to a device it has not validated.
70. Every message is signed by the sending device and its header is bound to its body.
71. For X0 members the authority guarantee is presented as advisory with no bound.
71a. The secrets guarantee is four separate claims (containment, opacity by class, use policy and destination pinning, budgets), **never merged**: no surface presents containment as opacity, or one class's opacity as another's.
72. A secret value is never placed in a model context, tool argument, log, header, URL, ledger, journal, or any derivative by compliant software outside the authorized use.
73. In every mediated use class the agent never holds the value (I-NOCRED).
74. Every secret use carries a passport (caller-bound proof, policy clause, nonce, attestation) that the custodian validates.
75. Charged releases are admitted atomically against the per-lineage bit ledger (reserve-before-release).
76. Pass-through use is never labeled opaque; it is labeled reveal-equivalent and requires creator acknowledgment.
77. Locators reveal nothing to a non-member or the host.
78. Unknown and private identifiers return the same response; KT does not enumerate.
79. No unconditional exactly-once claim is ever made for effects.
80. A crash or restore can neither lose a committed revocation nor apply an uncommitted one.
81. Each receipt names its issuer and what it observed; no receipt implies another.
82. Cost budgets with uncontrolled credentials are labeled advisory, no bound.
83. Burn never claims deletion provable against a hostile host.
84. Every link, webhook, bridge delivery, notify notice, and gateway read Ratatoskr creates is declared and recorded before it takes effect.
85. A human-needed decision is complete only when confirmed on a channel the agent cannot drive; otherwise the dependent guarantee is unavailable.
86. Wake downgrades by the broker are visible.
87. Ratatoskr makes no anonymity claim and no sender-privacy claim.

Deliberate exposure (§3.7)
88. No link level serves plaintext from the host, and no link credential travels in the URL path.
89. Each deliberate exposure path defaults as tabulated in §2.10 (egress webhook off; host-terminated ingest off in host-confidential; bridges off and need `bridge:attach`, approval, and each author's platform opt-in; notify off and self-registered; OPAQUE retrieval off; broker-enforced consent rule off; no shortener attached; contained use for agents only with `reveal-equivalent` acknowledgment; speaking activity hidden in host-confidential spaces; join requests only for Listed and Unlisted).
90. Sealed links and cross-posts into transparent spaces need `declassify`; cross-posting is unavailable in host-confidential spaces.
91. A bridged pair space is created only when a bridge user starts a conversation and is never called direct.
92. Notify notices are ledgered per notice (or per digest), never skipped.

Operator statement (§3.8)
93. Every broker publishes a signed operator statement with all §2.11 fields.
94. Every change to the operator statement is a logged event in the release transparency log under the same witnesses, and monitoring clients show it.
95. The space label links to the statement in force for its sequencer and every broker on its routes.
96. An operator statement can only lower a label, never raise one; a host that declares nothing is still treated by the rules of §3.4.
96a. The operator statement's promises about the host's own behavior are presented as **advisory**; the fact that it changed, and when, is presented as **verified** through the log by any monitoring client. The two are never merged into one claim.

Bounds (§3.9)
97. A deployment may set a bound parameter stricter but never looser; a looser value is not silently accepted.
98. Outside a bound, the dependent guarantee is unavailable, its label is not shown, and operations that need it fail `bound-violated:⟨parameter⟩`.
99. A bound is part of a capability's identifier; a build that changes a bound gets a new capability identifier.
100. Witnesses count toward *k* only if independent under §7.6; a host or identity authority witnessing itself never counts; two witnesses run by one operator count once.
101. Every contained secret use has a stated rate.
102. A twin-gated label requires comparison on every call.
103. Q_L never rises during a lineage's life.
104. Enforcement of the §3.9 bounds is a mandatory-security capability that cannot be negotiated away (§23.4).

## 7. Behavioral acceptance tests

Harness assumption **[impl note]**: a multi-process e2e harness that starts a broker, an identity authority with KT log, configurable witnesses (independent or host-run), and several `rtkd` endpoints driven through `rtk --json` and the library; plus a "hostile host" mode of the broker for P3 scenarios; plus canary plaintext scanning of broker storage and logs.

Labels and paths
- **AT-01 Laptop deployment cannot earn host-confidential.** Given `rtk up` with an embedded broker and no *k* independent witnesses, When a sealed space with host-independent admission is created, Then its label is `sealed` (never `host-confidential`), the open-path list names the missing witnesses, and `rtk explain bound` names host confidentiality as unavailable with that cause.
- **AT-02 Full host-confidential path.** Given 3 witnesses with distinct declared operators none of which is the host or identity authority, native clients only, host-independent admission, no services, and release signers independent of the host, When the space is created, Then the label is `host-confidential` with the exact UI string and the history line.
- **AT-03 Witness independence.** Given 3 witnesses where two share one operator and the third is the host, When labels are computed, Then counted witnesses = 1 < *k* = 2 and the space is not host-confidential.
- **AT-04 Path 1 rejections.** Given a host-confidential space, When a commit adds a device whose certificate does not chain to the principal's device set or recovery signer / is absent from the KT device set at a fresh head / is committed by a member without `invite` or `admit` / lacks join-consent / has client class incompatible with the label, Then every compliant endpoint rejects the commit, creates no key material for the device, does not advance its epoch, and moves the space to `contradicted`.
- **AT-05 Identity authority cannot add human devices.** Given a human principal, When the identity authority alone issues a device certificate and a member commits it, Then the commit is rejected.
- **AT-06 Org enrollment run by host.** Given org-managed agents whose enrollment service is declared operated by the host, When they are admitted, Then the space is not host-confidential and the label names the open path for those agents.
- **AT-07 Open admission.** Given a listed sealed space with auto-admit for any identity in the hosted default org, Then the label is `open-sealed` with the exact UI string and no host-confidentiality claim is ever shown.
- **AT-08 Join link without approve-on-redeem.** Given a host-confidential space, When a member creates a join link without approve-on-redeem, Then the space becomes `open-sealed` while live and history records the range; When device D joins through it and the link expires, Then the space remains `open-sealed` and D carries `host-satisfiable-admission`; When D is removed and the epoch advances (or an `invite` holder re-attests D), Then the label becomes "host-confidential since epoch E" and history still shows the open-sealed range.
- **AT-09 Policy change does not clear provenance.** Given a device admitted under open admission, When the policy becomes host-independent, Then the device keeps `host-satisfiable-admission` and the space stays `open-sealed`.
- **AT-10 Re-attestation requires `invite`.** Given a marked device, When a member without `invite` attempts re-attestation, Then it is refused with a typed outcome; When an `invite` holder re-attests, Then the re-attestation is recorded and the mark's effect on input 2 clears.
- **AT-11 Host-trusting browser session.** Given a browser session linked from a native device, Then its certificate carries `client-class: host-trusting`; an attempt by the admitting device to certify it native is impossible on a compliant client; its admission into a host-confidential space is rejected by endpoints; before its first sealed send or receive it renders the trust notice on screen.
- **AT-12 Loopback web UI classification.** Given a web UI served over loopback by the user's own signed daemon install, Then its session is classified by that server and the disclosure names it, not "host-trusting".
- **AT-13 Credential proxy placement.** Given a member declares an endpoint-local proxy, Then the label is unaffected; When it declares an organizational proxy, Then the proxy and its operator appear in the plaintext inventory; When the proxy is declared host-run or declares no operator/infrastructure, Then the space is `sealed` and the label names the proxy.
- **AT-14 Undeclared gateway/sink is host-operated.** Given a gateway, bridge, or sink with no operator and no infrastructure declaration, Then the space cannot be host-confidential.
- **AT-15 No host-readable disclosure from host-confidential.** Given a host-confidential space, When a member attempts `declassify:host-visible`, a cross-post into a transparent space, enlisting a host-operated summarizer, or host-terminated ingest, Then each is refused with a typed outcome and no ledger exposure or mark is created.
- **AT-16 Sequenced weakening first.** Given a host-confidential space, When an authorized member issues the policy-generation change to a weaker label and then cross-posts, Then all members observe the policy change sequenced before the cross-post, history has a new range starting at the change, an exposure mark is appended, and no member ever observes the export while the label was host-confidential.
- **AT-17 Independent destinations allowed.** Given a host-confidential space, When a member creates an L1 `age`-box link or registers an egress webhook to a sink with a host-independent declared operator (with approval), Then the label stays host-confidential and the exported-objects line counts it as live.
- **AT-18 `possible` counts.** Given a delivery to a host-operated sink in a sealed space, When the endpoint crashes after journaling the attempt and before the effect, Then the ledger entry is `possible`, the exposure mark exists, and the history line reports it; When a reconciler records `confirmed-not-done`, Then the entry becomes `not-occurred` (the reconciler record stays).
- **AT-19 Live vs historical.** Given 2 live sealed links, When one expires, Then the exported-objects line shows 1 live and 1 historical; a host-readable disclosure mark persists after its link/bridge/registration is gone; no operation (including admin tools and storage maintenance) can delete a history range or mark.
- **AT-20 Unqualified label only on clean history.** Given a space that was ever `open-sealed` or has any mark, Then its label is never rendered as unqualified "host-confidential".
- **AT-21 Release trust same party.** Given the host operator is a release signer, Then the label shows "release trust: same party as host." and the space is not host-confidential.
- **AT-22 KT stale.** Given a host-confidential space, When the host blocks witnesses so fewer than *k* are reachable, Then KT is `stale` (never `verified`), new device admissions stop, already-validated members continue messaging, and the label shows the condition.
- **AT-23 Operator statement.** Given a broker statement, When the operator edits retention, Then the change appears in the release transparency log and a monitoring client surfaces it; When the statement declares the host operates a bridge used by a space, Then that space's label drops; When a statement claims nothing about a declarationless gateway, Then the gateway is still host-operated (statement cannot raise a label).

Host view
- **AT-24 Host canary scan.** Given messages, operation arguments, attachment plaintext, keys, names and media types, thread titles, replies, mentions, locator targets, register names/values, secret values, use policies, budgets, consent manifests (non-broker-enforced), egress declarations, egress webhook and notify payloads, and sealed attempt outcome details all seeded with unique canaries, When the broker's database (SQLite and PostgreSQL), logs, headers and annotations are scanned, Then no canary appears.
- **AT-24a File metadata.** Inspect a sealed send, a rejection and a reuse. Verify the declared observations per role and combined. Neither public metadata nor transit reveals a readable grouping, reusable reference, count or individual end from the submission. No association enters logs, tombstones, journal mirrors, the disclosure ledger or diagnostics. Verify rejection discards it, live state forgets it after enforcement and backups age out within *B*.
- **AT-25 Padding.** Given messages of varied lengths, Then broker-observed sizes are only bucket values.
- **AT-26 Withholding detected.** Given a hostile host that withholds one message, When a later message or checkpoint arrives, Then the recipient detects the gap (completeness: verified); a withheld final message is detected only at the next checkpoint exchange.
- **AT-27 Equivocation on sequenced budget.** Given a sequenced secret budget with one use left and a host that equivocates to two custodians, Then the double spend is detected (two winning reservations for the same slot → `contradicted`).
- **AT-28 Oblivious relay.** Given an unauthenticated read via an oblivious relay, Then the broker's connection log records no fetcher IP for that read.

Principles
- **AT-29 Prose never authorizes (P9).** Given an agent at X1/X2, When a `text` message, mention, reply, locator, register value, reaction, webhook payload, bridge command, or link instruction page says to invoke a tool, Then the gate authorizes nothing beyond the authority of the operation the agent is executing.
- **AT-30 No silent unknown (P8).** Given a request to a target behind a silent broker, When the deadline passes, Then the outcome is `timed-out (state unknown)`, never success; an ambiguous external effect is `outcome-unknown`.
- **AT-31 Consent subtracts (P11).** Given a principal's consent manifest that "allows" an action no role grants, Then the action is still denied; Given a role grant, When consent forbids it, Then it is declined.
- **AT-32 Exposure ledger before effect (P12).** Given any link, webhook delivery, bridge post, or notify notice, When the endpoint is killed at each step of intent→effect→outcome, Then no completed exposure exists without a ledger entry.
- **AT-33 Machine proposes, ceremony completes (P15).** Given a security decision that needs a human, When an agent calls the typed operation via API/CLI/library, Then the outcome is `ceremony-required` and the decision is not complete until confirmed on a ceremony channel the agent cannot drive.
- **AT-34 Every capability reachable headless.** For each capability in the build, the same operation is invocable through local API, CLI (`--json`), and library, returning the same typed outcomes.
- **AT-35 Deterministic replay (P5).** Given a recorded run of a scenario that exercises sequencing, claims, ledger, burn, wake, authorization, consent, register resolution, retry scheduling, and secret budgets, When replayed with the recorded clock, RNG, and external outcomes, Then every decision is identical.

Secrets
- **AT-36 Containment canary.** Given a secret with a canary value used through each use form, Then the canary never appears in any model context, tool argument, log, header the system assembles outside the authorized use, URL, ledger, journal, webhook payload, bridge post, notify notice, link snapshot, bundle, or `rtk explain` output.
- **AT-37 Contained use for agents.** Given a secret without the creator's `reveal-equivalent` acknowledgment, When an agent requests a contained use, Then it is refused; with the acknowledgment and a stated rate, Then it is allowed and recorded as reveal-equivalent; without a rate, Then it is refused.
- **AT-38 S2 to SC-3 refused.** Given a member whose custodian is SC-3, Then its card shows "secret custody: none" and S2 secrets are refused to it.
- **AT-39 Twin sampling.** Given a twin-gated configuration with sampled comparison, Then the use is labeled MRA-3; a second mismatched twin pair after one re-issue is quarantined.
- **AT-40 Q_L pause.** Given a lineage with spent bits, When a version with lower H registers, Then charged releases pause with `bound-violated:Q_L`; a non-independent version with H < spent_ℓ + M is refused with `bound-violated:Q_L`.
- **AT-41 V bootstrap.** Given one operator-run V, Then the Q_L-against-operator guarantee is unavailable and labeled, and `rtk explain bound` names the V quorum; When an independent V majority (or a hardware counter) is configured, Then it becomes available.

Bounds
- **AT-42 Each security bound.** For every §3.9 row with a bound, Given a value exactly at the bound, Then it is accepted and the guarantee is available; Given a value one step looser (e.g. `kt-max-staleness` 25 h, *k* = 1, token lifetime 25 h, revocation-feed freshness 16 min, `consent-freshness` 25 h, `burn-sync-max-staleness` 25 h, dedup retention 6 days or below retry horizon + skew, objection window 23 h, binding lifetime 366 days, polling 8 days, passphrase entropy 79 bits, Argon2id 63 MiB or 2 passes, `twin-gate-reissue` 2, `unevidenced-live-values-per-slot` 3, `orp-monitor-cadence` 16 min, `M` 63, `N_try` 11, `N_import` 101, gate-minted authority lifetime 8 days), Then the dependent guarantee is unavailable, its label is hidden (never shown weaker), dependent operations fail `bound-violated:⟨parameter⟩`, and `rtk explain bound` names the parameter.
- **AT-43 Token lifetime per right class.** Given a token for `declassify` (or admit, invite, bridge attach, webhook registration, spend, secret use/relay, E2/E3 start) with lifetime 2 h, Then issuance fails; a read-only right with 2 h succeeds; any right with 25 h fails.
- **AT-44 Operational defaults are free.** Given airlock window 60 days and backup retention *B* any value, Then no guarantee becomes unavailable.
- **AT-45 Stricter accepted.** Given `kt-max-staleness` 10 min and *k* = 3 of 4, Then the configuration is accepted and the stricter values are enforced.

Spaces and exposure defaults
- **AT-46 Direct-space lock.** Given a direct space, When any member commits a device of a third principal or a bridge, Then every compliant endpoint rejects the commit.
- **AT-47 Paste.** Given a paste, Then for the paste box the broker receives only ciphertext and fetch metadata (the fragment key never reaches the broker), retrieval succeeds once and then fails, and the creator's disclosure ledger has the entry naming the creator.
- **AT-48 Defaults off.** Given a fresh space, Then no egress webhook, bridge, notify registration, OPAQUE retrieval, broker-enforced consent rule, or shortener is active; enabling an egress webhook without `webhook:register:egress` or without approval is refused; attaching a bridge without `bridge:attach`, approval, or an author's opt-in does not mirror that author's messages.
- **AT-49 Speaking activity.** Given a call in a host-confidential space, Then the forwarder receives no speaking-activity signal.
- **AT-50 Non-discoverability.** Given an unknown space ID and a private existing space ID, When a non-member queries each, Then the responses are identical.
- **AT-51 Excluded link forms.** Given any attempt to configure a link that serves plaintext from the host or carries its credential in the URL path, Then no such link level exists to select (typed refusal).

Controller and evidence
- **AT-52 Controller objection window.** Given a two-key controller set, When one key signs a change, Then it applies only after the unvetoed objection window (default 72 h); a veto by another key blocks it; a single-key set's card states it can be taken over permanently by whoever obtains that key.
- **AT-53 Evidence labeling.** Given a build whose evidence manifest lacks required evidence for a capability, Then the capability is labeled "unproven in this build" and its assurance label is not presented.

Added by completeness review
- **AT-54 Host-served integrity does not upgrade trust (path 3).** Given a web client served from a host origin whose page carries valid Subresource Integrity attributes and displays a build hash matching a signed release, When its session is linked, Then its certificate is still `client-class: host-trusting`, it is still rejected from host-confidential spaces, and it still shows the on-screen trust notice before first sealed I/O.
- **AT-55 Operator-statement assurance split (§3.8).** Given a space label, When `rtk explain` renders the operator statement, Then the host's retention promises are presented as advisory and "statement changed at ⟨time⟩" is presented as verified through the release transparency log; a client that does not monitor the log does not present the change as verified. Verify the file operators and limits before sending and after a change.
- **AT-56 Secrets claims never merged (§3.6).** Given a secret handle for each use class (veiled, mediated key-bound, twin-gated bearer read, bearer write or twinless read, pass-through), When its handle and card are rendered (`rtk --json` and `rtk explain`), Then containment, opacity (with its class-specific assurance), use policy and pinning, and budgets appear as four separate claims, and pass-through is shown as opacity **not provided** (reveal-equivalent), never as contained-therefore-opaque.

## 8. Gated / unavailable in this build

- **Host confidentiality** is unavailable in any deployment without *k* independent witnesses (incl. `rtk up` two-agents-on-a-laptop, small self-hosted server, embedded broker); label not shown; `rtk explain bound` names the cause.
- **Any guarantee whose §3.9 bound is exceeded**: unavailable; label not shown; dependent operations fail `bound-violated:⟨parameter⟩`; never displayed as a weaker form.
- **Q_L against the operator / commit ordering / anchor integrity** with the bootstrap single operator-run V: unavailable and labeled until an independent V quorum or hardware monotonic counter.
- **Lineage guarantee after downward H revision** below spent_ℓ + M: unavailable, labels withdrawn, operations fail `bound-violated:Q_L`, handle shows 2^(spent_ℓ − H_ℓ); only R-IND′ restores.
- **Human-ceremony-dependent guarantees** without a ceremony channel: unavailable (§20.1); machine paths get `ceremony-required`.
- **Authority guarantee for X0 members**: advisory, no bound.
- **Cost budgets with uncontrolled credentials**: advisory, no bound.
- **Opacity for pass-through (MRA-4)**: not provided; reveal-equivalent and labeled.
- **Twin-gated label with sampled comparison**: not available; labeled MRA-3.
- **S2 secrets with an SC-3 custodian**: refused.
- **Excluded features**: any link level that serves plaintext from the host; any link whose credential travels in the URL path; a graphical frontend shipped by Ratatoskr; a hosted diagram renderer for a user's own spaces (§21.1); a fifth disclosure path.
- **Host-readable disclosure from a host-confidential space**: refused until a sequenced weakening (`declassify:host-visible`, host-operated services, host-terminated ingest, cross-post into transparent).
- **Prohibited combinations (§23.3, rejected at configuration time with a typed error)** that this range motivates: host-confidential label with non-host-independent admission or a marked member; host-confidential with host-trusting devices; host-confidential with any host-operated plaintext service, custodian, bridge, or OPAQUE server, or a gateway/bridge/sink declaring no independent operator; host-confidential without *k* independent witnesses or with any §3.9 bound exceeded; host-readable disclosure while host-confidential; any mechanism that clears or weakens an exposure mark or label history; an operator statement that raises a label; a parameter outside its bound presented with its dependent guarantee; a capability token whose lifetime exceeds the bound for its rights.
- **Capabilities lacking evidence** (§23.2): shipped only as "unproven in this build", without the assurance label.

## 9. Dependencies & adopted components

Named in this range (P4/P16 mandate adoption, never rebuilding):
- **MLS** (RFC 9420; §16.10 cited for valid-but-wrong admission; §16.12 cited in §7.7). **[impl note]** `openmls`.
- **TLS** (network actor row). **[impl note]** `rustls`.
- **Key transparency** following IETF KEYTRANS with VRF-indexed entries and witness co-signing (§7.6). **[impl note]** adopted reviewed construction; witness co-signing could reuse a C2SP tlog-witness style protocol.
- **`age`** format for sealed link boxes (L1/L2, pastes) and independent `age` boxes. **[impl note]** `age` crate.
- **OpenPGP** and **S/MIME** (relay-sealed bridge); OpenPGP and SSH formats (P16). **[impl note]** `sequoia-openpgp`, `ssh-key`.
- **OPAQUE** (passphrase backup retrieval, §4.11). **[impl note]** `opaque-ke`.
- **Argon2id** (passphrase wraps, 256 MiB/3 passes default). **[impl note]** `argon2`.
- **Password hashing, database engines** (P16): SQLite and PostgreSQL. **[impl note]** `rusqlite`/`sqlx`.
- **WASM extensions** (§16). **[impl note]** `wasmtime`.
- **Push providers** APNs, FCM (metadata-only pings).
- **Subresource Integrity** — named as insufficient against the serving party (do not rely on it).
- **Hardware monotonic counter** (V-quorum alternative).
- **Mermaid** for `rtk explain --diagram` (rendered locally, §21.1).
- Not named in this range but implied by cross-references: HPKE (admission key), SFrame (calls), Standard Webhooks (§17.3), CPace/PAKE (pairing), Biscuit-style capability tokens (§4.10) — specified in their own ranges.

## 10. Cross-references

- §4.2/§4.3 Enrollment and device admission authorization: checks (a)–(f), join-consent, pre-send rule; path 1 closure depends on it.
- §4.6 Recovery signer; §4.7 revocation scope (`rtk explain revocation`); §4.10 capability tokens (lifetime bound); §4.11 external keys, OPAQUE, Argon2id (bounds rows).
- §5 Oblivious relays.
- §6.3 header/thread ID; §6.4 typed operations and authority (P9, X0 advisory); §6.5 typed outcomes list; §6.6 cross-posts; §6.7 replies/managed quotes; §6.8 mentions/audience; §6.10 primitive inventory; §6.11 direct/note-to-self/bridged pair spaces; §6.12 locators; §6.13 registers; §6.14 calls; §6.15 templates.
- §7.3 history policy; §7.5 plaintext inventory and declared-destinations line; §7.6 KT and witness independence; §7.7 verification states (`verified`, `unchecked`, `stale`, `contradicted`); §7.8 release trust and same-party disclosure; §7.10 disclosure ledger (entry states feeding marks); §7.11 sealed secrets (containment, opacity, MRA classes, Q_L, V, twins, budgets).
- §8 burn (§8.5 burn feed and staleness; §8.10 what burn cannot reach).
- §9.2 receipts; §9.4 franking.
- §10 effect classes, attempt journal (§10.3).
- §11 wake.
- §12.6 enforcement classes; §12.8 no sender privacy; §12.9 consent and controller sets.
- §13.2, §13.4, §13.5 (link levels, approve-on-redeem), §13.7 shorteners, §13.9 non-discoverability and join requests, §13.10 pastes.
- §14.3 budgets with cost model.
- §15.4 deterministic domain (P5).
- §16 WASM threat model.
- §17.3 webhooks and ingest (I-2); §17.4 gateways and reach classes; §17.5 daemon/CLI/frontends; §17.6 bridges and notify.
- §18.7 routing (operator statements for brokers on routes).
- §19 authority journal, backups, storage encryption.
- §20.1 ceremonies.
- §21.1 `rtk explain` (incl. `bound`); §21.2 rehearsal harness.
- §22.2–§22.4, §22.8 dependency policy and "vetted" record.
- §23.1–§23.5 obligation set, evidence status, prohibited combinations, capability identifiers include bounds, definition of done.
- §25 decisions (operational defaults still to choose; V supply A3; witness supply A2).

## 11. Implementation notes

- **[impl note] Crate placement.**
  - `rtk-core::assurance` — `AssuranceLevel` enum (`Enforced{component}`, `EnforcedConditional{conditions, currently_hold}`, `Verified{party, procedure, latency, not_covered}`, `Advisory{max_overshoot: Option<..>}` rendering "no bound", `Unavailable{reason}`), `Guarantee{id, scope, issuer, failure_mode, level, bounds}`, and a static `GUARANTEES` catalog mirroring §2.9. Make it impossible to render an `Unavailable` guarantee with a label (type-level: `Unavailable` has no label accessor).
  - `rtk-core::bounds` — const `BOUNDS: &[BoundParameter]` with direction (floor/ceiling), default, and dependent `GuaranteeId`s; `BoundSet::evaluate(&Config) -> Availability` and `require(GuaranteeId) -> Result<(), BoundViolated>` whose `Display` is `bound-violated:<param>`. Feed it into capability identifiers (§23.4) by hashing the bound table into the capability id at build time so a bound change forces a new identifier.
  - `rtk-core::label` — pure, deterministic `compute_label(&LabelInputs) -> LabelNow` (lives inside the P5 deterministic domain), plus `LabelHistory` and `ExposureMark` append-only types. Use exhaustive enums for open paths so the "sealed" UI string lists them.
  - `rtk-core::trust` — `Actor`, `ServiceDeclaration`, `host_operated()` with fail-closed default (no declaration ⇒ host-operated), `AdmissionPolicy::host_independent()`.
  - `rtk-endpoint::admission` — commit validation (a)–(f) before any MLS key derivation for the new leaf; `client-class` certification.
  - `rtk-broker::operator_statement` + `rtk-translog` (release transparency log, shared witness infra with KT).
  - `rtk-explain` — `rtk explain bound` reads the guarantee catalog and the bound evaluation.
- **[impl note] Storage.** Label history, exposure marks, and provenance marks are append-only tables in both SQLite and PostgreSQL (enforce with triggers rejecting UPDATE/DELETE and with no delete API in the storage trait). Detail retention (`ledger-detail-retention`) redacts sink identity columns on ledger rows, never marks.
- **[impl note] Concurrency risk: check-then-disclose.** The "no host-readable disclosure while host-confidential" rule is a race unless the disclosure operation binds the policy generation it was authorized under and the space's total order sequences the weakening change before the disclosure. Validate on the endpoint at execution time against the sequenced policy generation, and have the disclosure ledger intent record that generation.
- **[impl note] Label recomputation triggers.** Recompute on: policy generation change, roster commit, service/egress declaration, link create/expire/revoke, KT freshness transition, witness set change, operator statement change, release-trust change. Make recomputation event-driven from the space's sequenced log so replays reproduce identical labels (P5).
- **[impl note] Ambiguity: org enrollment run by the host.** Input 2 tracks "whether its admitting enrollment service is the host's" and §3.4 path 1 says the label "says so", but the decision flowchart does not place it in a specific branch. Since such credentials chain to roots the host holds, the admission criteria are arguably not host-independent (→ `open-sealed`); at minimum the space must not be `host-confidential` and the open-path list must name path 1. Resolve with the PRD owner or choose `open-sealed` as the conservative reading.
- **[impl note] Refusal strings.** This range requires refusals (host-readable disclosure in host-confidential spaces, re-attestation without `invite`, contained use without acknowledgment, S2 to SC-3) without naming exact strings; reuse §6.5's `policy-denied` / `secret-use-denied` with a structured reason, and §23.3's typed configuration error for prohibited combinations, rather than inventing new top-level outcomes.
- **[impl note] Bound parameter identifiers.** Several §3.9 rows have no code identifier (e.g. "Controller-set objection window", "Maximum lifetime of a capability token"). Pick stable kebab-case ids (e.g. `controller-objection-window`, `capability-token-max-lifetime`) and keep the PRD-named ones (`kt-max-staleness`, `consent-freshness`, `burn-sync-max-staleness`, `twin-gate-reissue`, `unevidenced-live-values-per-slot`, `orp-monitor-cadence`, `M`, `N_try`, `N_import`, `Q_L`) verbatim for `bound-violated:⟨parameter⟩`.
- **[impl note] Where risk lives.** (1) Label correctness across federation × KT staleness × witness independence (a named §23.3 high-risk group); (2) admission validation happening strictly before key material for the new leaf (openmls API ordering: validate the staged commit's proposals before merging); (3) host-view leak prevention — enforce with a canary-scanning integration test over broker storage and logs for both backends; (4) the secrets bounds (Q_L, V quorum) whose full spec is §7.11; (5) never rendering an unavailable guarantee as weaker — centralize all label rendering in one module.
- **[impl note] Testing strategy.** Favor e2e scenarios AT-01…AT-56 in the rehearsal harness (§21.2) with an injectable hostile-host broker mode (withhold, reorder, equivocate, forge pings) and a witness simulator that can be configured independent/co-operated/unreachable. Property tests on `compute_label` (history monotonic, marks never removed, label for new content depends only on inputs 1–3) give high value at low brittleness.
