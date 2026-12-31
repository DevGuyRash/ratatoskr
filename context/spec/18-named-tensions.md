# Spec 18: Named tensions (T1 to T42)

Source: `context/PRD.md` lines 4472-4710 (§24). Cross-referenced definitions were resolved from §2 (P1, P2, P4, P8, P9, P11, P12, P14, P15, P16, P17), §3.4, §3.5, §3.9, §4.3, §4.6, §5.1, §6.14, §7.2, §7.7, §10.2, §10.3, §12.1, §12.2, §12.5, §12.9, §13.5, §15.1, §15.3, §15.4, §16.7, §17.1, §17.4, §18.5, §22.3, §22.6, §22.8, §23.3, §23.4, §25 (B2, B3, B4, C3, D1, E2, F1, F3) and Appendix B. Anything marked **[impl note]** is a suggestion of this spec, not a PRD requirement. Exact PRD terms, labels and outcome strings are in backticks or quotation marks. Where a typed outcome is not written inside §24 itself but is the outcome §24 points to, it is marked "(resolved from §X)".

## 1. Scope

§24 names 42 tensions where two of Ratatoskr's goals pull against each other, and for each one fixes the position taken, the residual cost, and (for Open tensions) what remains for deployment experience or the owner to decide. It defines no new wire formats, but it is normative in three ways that implementers must honor: (a) every **position** is a behavior the product must exhibit (for example "Listed + sealed + open admission is labeled **open-sealed**", "Tier C reports `written-to-pty`", "an unreachable journal fails closed with `journal-unavailable`", "`long-term-confidential` never substitutes an experimental suite", "host-served plaintext links and bare-URL credential links are not provided"); (b) every **cost** is a limitation the product must state honestly in labels, `rtk explain`, and typed data rather than hide (P1, P8); and (c) every **Open** item is a measurement, label, or policy knob that must exist and be observable (W2, W5, W7 measurements, CC class display, at-least-once vs at-most-once per operation, D2 label, "unproven in this build" for R0 to R2), because §24 says these are decided by deployment experience or by the owner, not by silently picking a side. The section's status vocabulary is: **Settled** (position fixed, residual cost stated; a settled tension can still have a cost) and **Open** (a real tradeoff remains that deployment experience or the owner must decide), plus compound statuses listed per tension below.

## 2. Entities & data

### 2.1 Tension register

Every tension has: an identifier `T<n>`, a title "X vs. Y", a status, the pull in both directions, the current handling (position), and its cost/residual and open question where stated.

| ID | Title (exact) | Status (exact) | Status class |
|---|---|---|---|
| T1 | Building our own vs. trustworthy E2EE | *Settled.* | Settled |
| T2 | "No one can read it" vs. agents whose brains are hosted models | *Settled in framing, open in experience.* | Mixed |
| T3 | The PrivateBin trust model vs. host-served clients | *Settled.* | Settled |
| T4 | Burn vs. chains, audit, evidence, retries, archives, and backups | *Settled.* | Settled |
| T5 | Enforcing rules without reading content | *Settled.* | Settled |
| T6 | Scoped grants vs. all-or-nothing cryptography | *Settled.* | Settled |
| T7 | Hundreds of ephemeral subagents vs. MLS churn | *Settled, with an open isolation cost.* | Mixed |
| T8 | Public discovery vs. sealing | *Settled.* | Settled |
| T9 | WASM vs. dependencies vs. building our own | *Settled.* | Settled |
| T10 | Few dependencies vs. least risk | *Settled.* | Settled |
| T11 | Concurrency vs. determinism | *Settled for design. Open for measurement.* | Mixed |
| T12 | A timeless final specification vs. honesty about evidence | *Settled.* | Settled |
| T13 | Universal wake vs. harness reality | *Settled.* | Settled |
| T14 | Passwordless vs. recovery and passphrases | *Settled, with stated costs.* | Settled |
| T15 | Editable roles vs. add-only constraints | *Settled.* | Settled |
| T16 | Federation vs. one authoritative order | *Settled for crash faults. Byzantine faults are excluded, with the reason stated.* | Settled (scoped) |
| T17 | Very strong encryption vs. library maturity | *Settled.* | Settled |
| T18 | Strict admission vs. onboarding friction | *Open.* | Open |
| T19 | Fail-closed vs. availability | *Open.* | Open |
| T20 | At-most-once E3 vs. liveness | *Open.* | Open |
| T21 | Burn vs. tombstone metadata | *Open.* | Open |
| T22 | Accountability vs. deniability | *Settled, with the cost stated.* | Settled |
| T23 | Sealed conversation structure vs. broker-side enforcement | *Settled, with the cost stated.* | Settled |
| T24 | Per-principal granularity vs. usability and metadata | *Open.* | Open |
| T25 | Per-principal consent vs. governance and safety | *Settled.* | Settled |
| T26 | Shareable URLs vs. host-proof | *Settled.* | Settled |
| T27 | URL-only agents vs. proof of possession | *Open.* | Open |
| T28 | Webhooks vs. burn | *Settled, with the cost stated.* | Settled |
| T29 | Plug-and-play vs. guarantees | *Open.* | Open |
| T30 | A public thread ID vs. metadata minimization | *Settled, with the cost stated.* | Settled |
| T31 | Offline operation vs. a single order and fresh authority | *Settled.* | Settled |
| T32 | Host-readable export vs. a host-confidential label | *Settled, with the cost stated.* | Settled |
| T33 | Evidence durability vs. latency | *Open.* | Open |
| T34 | Operator-only consent loosening vs. a single-host deployment | *Open.* | Open |
| T35 | Usable-but-unreadable secrets vs. an agent that can use them | *Settled in mechanism, open in coverage.* | Mixed |
| T36 | Bridges as the human on-ramp vs. host-proof | *Settled, with the cost stated.* | Settled |
| T37 | Non-discoverability vs. "start talking to people" | *Settled, with the cost stated.* | Settled |
| T38 | Few dependencies vs. a broad surface | *Settled.* | Settled |
| T39 | Headless first vs. human usability | *Open.* | Open |
| T40 | Real-time media vs. metadata | *Open.* | Open |
| T41 | Controller takeover resistance vs. single-key simplicity | *Settled, with the cost stated.* | Settled |
| T42 | Counted secret uses vs. offline and multi-custodian operation | *Settled, with the cost stated.* | Settled |

[impl note] Encode the register as a static table in the evidence crate (`TensionId`, `TensionStatus`) so `rtk explain` can cite the tension behind a label or refusal (for example a D2 label cites T7, a `journal-unavailable` refusal cites T33), and so the evidence manifest can attach each Open item's measurement (T11 W2/W7, T33 W5 latency) to a build.

### 2.2 Entities named in §24 (with fields and invariants resolved from their home sections)

**Confidentiality label** (T2, T3, T8, T18, T26, T32, T36; §3.5). Values: `host-confidential`, `sealed`, `open-sealed`, `transparent`. Fields that §24 relies on: current label for new content (computed from inputs 1 to 3: current admission policy and live links; provenance of present members; standing paths, services, bridges, KT freshness, release trust, operator statement); **label history** (append-only, per range of epochs and sequence numbers); **exposure marks** (append-only, never cleared); the "since" qualifier ("host-confidential since epoch *E*"); the declared-destinations line ("members declare"); the exported-objects line. Invariants: open-sealed never carries a host-confidentiality claim (T8); a host-confidential space performs no host-readable disclosure (T32); a space that once exposed content to the host can regain the strong label only for later content, with a "since" qualifier (T32); an unqualified label is rarer (T32); the plaintext indicator says "members declare", with staleness, unknown paths, and no implied observation (T2).

**Session classification** (T3; §3.4 path 3). Values: native client; **host-trusting** browser session (code delivered by the host). Invariants: browser sessions are marked host-trusting, shown in the UI, and excluded from host-confidential spaces; a hosted user who uses only a browser gets the *sealed* label, never *host-confidential*.

**Release** (T3; §7.8). Native clients are distributed as independent, threshold-signed, transparency-logged releases.

**Paste** (T3; §13.10). Keeps the PrivateBin pattern: key in the URL fragment. Field: per opening path, whether it is host-proof ("say on which opening paths it is host-proof").

**Burn machinery** (T4, T21, T23, T28; §8). Elements named: precedence order `ceiling > floor > trigger > delivery`; `view-once` (at most one attempt, loss possible); recipient-copy burn (local behavior only, does not cascade); archive eligibility (decided at send time); late burn (goes through key rotation); **tombstone** (keeps the sender-signed header and a checkable authorization); request-based burn split into **operational close** and **dispute close**, with unaccepted requests lapsing; managed-quote deletion (converges through the **burn feed** and a **staleness gate**); `compact-tombstones` space option; burned headers' digests are shown to all members via the burn feed; `burn-by` hint on webhook deliveries (no bound).

**Typed operation / authority** (T5; §6.4). Authority comes only from typed operations validated **before** injection or action. Requested wake and granted wake have separate authenticated representations (§11.2). Franking is accountability only (§9.4). Sealed sender: **dropped** (§12.8). File enforcement adds no content authority (§7.9).

**Projection** (T6). A separate key boundary; the **projecting member** is an explicit, scoped declassification authority with a **signed manifest**. Invariant (cost): recipients cannot verify what the projector should have withheld. Other finer boundaries: per-object keys; secret envelopes sealed to custodian keys. One MLS group = one boundary.

**Delegate classes** (T7; §12.5): `D1` (scoped-plaintext delegate; requires separate OS user or sandbox), `D2` (parent-state delegate; attribution only), `D3` (member; own device and MLS leaf), `GD` (gateway delegate). Invariants: compromise radius is stated; copying a workspace never clones a device; a delegate without the required isolation is D2 and "the label will say so".

**Listed sealed space admission** (T8; §13.2). Combination Listed + sealed + open admission is allowed and labeled **open-sealed**; members admitted under it stay marked (`host-satisfiable-admission` provenance); request-to-join is the default for Listed spaces.

**Endpoint-side WASM extension** (T9; §16). Budgets for: host calls, allocation, handles, output, concurrency, requests. Capability generations. Hot-swap with quiescence, migration, and rollback. Process isolation for high-risk extensions. A homemade interpreter is a permanent maintenance obligation with a named owner.

**Dependency entry** (T10, T38; §22.2, §22.8). Every dependency has a justification entry; risk is measured as maintained attack surface with publisher count as one input; pinning comes with an emergency patch process.

**Deterministic domain** (T11; §15.4). Preparation concurrent, decisions serial; protocol core sans-I/O; real runtime tested separately with trace checking. Workloads W2, W5, W7 (§15.3).

**Evidence status / capability identifier** (T12, T29; §23). Obligation set fixed; evidence status describes implementation status; claims gated by evidence per build and configuration and by §3.9 bounds; combinations tested over an enumerated set with listed gaps; prohibited combinations rejected; capability identifiers stable; negotiation authenticated; unsupported requirement causes explicit failure; label "unproven in this build".

**Wake tier / enforcement class** (T13; §17.1). Tier A (native; interrupts preemptive only at runtime boundaries), Tier C (process wrapper; bounded support for listed configurations; fails closed; sanitizes input; reports `written-to-pty`), Tier E (skill/tool only; promises no unattended progress). Wake tier and enforcement class are separate axes.

**Recovery** (T14; §4.6, §4.11). Recovery codes (bearer secrets, labeled as such, high-entropy, single-use, never sent to a server); three separate recovery operations (identity re-issuance; MLS state restore, never performed; content recovery), each with its own authorization per loss case; cool-down = objection window, not authorization; restored endpoints rejoin with fresh leaves; passphrases protect keys locally and never log anyone in to the broker; a server-held record exists only as OPAQUE; a host-operated OPAQUE server is labeled a path to what it protects.

**Role / authority generation** (T15; §12.1, §12.2). Effective authority = intersection checked at every boundary. Tightening immediate for everything; loosening only for new grants; emergency loosening issues replacement authority under a new generation.

**Sequencer generation / succession** (T16; §18). Generations; quorum-signed succession statement; checkpoint anchors; the side of a partition without quorum stops; a malicious sequencer is detected, not prevented, including over-spending a sequenced secret budget.

**Cryptographic profile** (T17; §7.2). Named, approved profiles; `long-term-confidential` requires an approved hybrid suite or fails; never substitutes an experimental suite; upgrading does not protect ciphertext already captured.

**Admission requirements for host-confidential** (T18; §4.3, §13.9). Every device linked through an existing device or a recovery signer; fresh witnessed KT; pre-send holds (`expansion: hold`, §4.3); join consent; short-code comparison for join links and join requests. Direct spaces and pairing codes (§6.11, §13.9) make the strong label natural for one-to-one between enrolled parties, not for open communities or bridge-only humans.

**Verification state `contradicted`** (T19; §7.7). Stops sending and pauses automation. Reinitializing without the equivocating member restores service; someone has to decide; how much to automate is a per-deployment policy choice.

**Effect class E3 delivery stance** (T20, T33; §10.2, §10.3). Default at-most-once: ambiguous external effects wait for a reconciler, including after a broker restore with an evidence gap. Alternative `at-least-once` accepts duplicates. Choice explicit per operation. E3 `duplicate-tolerant` option (T33).

**Franking / reporting setting** (T22; §9.4). Franking makes a reported message non-deniable to the moderator. A space may disable reporting (keeps deniability, gives up accountability). The label shows which applies.

**Sealed conversation structure** (T23; §6.7, §6.8, §6.12, §6.13). Replies, mentions, locators, register names live in the sealed body. Request lineage stays public (hop counts and fencing need it). Routing and file reuse may suggest relationships.

**Consent manifest** (T24, T25, T34; §12.9). Manifest at the endpoint by default; broker rules opt-in and marked; allowances expire and are enumerable; defaults conservative; silence on a bridge means withheld; consent subtracts and never grants; Andon, cancel, revocation, removal, and declared audit duties sit outside consent; controller key that the agent cannot invoke; controller separation classes CC-1, CC-2, CC-3.

**Link levels** (T26, T29; §13.5). L1 and L2 keep host-proofness on a native or local-decryptor opening path; L3 bends it, for the object it exposes, to a separately operated gateway. Every bend: declared, scoped, expiring, recorded in the disclosure ledger before it happens, and forbidden in the combinations §13.6 lists. Not provided: host-served plaintext links; bare-URL credential links. Shortener: adds a party that sees clicks and can redirect a browser (§13.7).

**Bearer-class delegate** (T27; §17.4). No key; stealing its credential steals its identity. Mitigations: rights ceiling, short lifetimes, holder-bound signatures with a replay policy where the agent can sign.

**Egress webhook delivery** (T28; §17.3, §7.10). Cannot be recalled; bytes in flight when a burn is sequenced stand; egress needs an endpoint; view-once content excluded; every delivery in the disclosure ledger before it is sent; approval states the loss of control; `burn-by` hint has no bound.

**Reach classes R0 to R2** (T29; §17.4). Labeled "unproven in this build" until the gateway and naive-agent suite exist and pass.

**Thread ID** (T30). Public to the broker; enables per-thread retention, burn, subscription; host sees thread partitioning and per-thread activity, never titles or content.

**Offline machinery** (T31; §5.1, §18). Bundles, LAN, embedded broker; one sequencer orders each space; stale-authority rules.

**Attempt journal / authority journal** (T33; §10.3, §19). Attempt record must survive in an independent store before the call (E2 and E3); authority events need the same before they are acknowledged.

**Secret use classes** (T35, T42; §7.11). Veiled use; mediated use (bound / key-bound, twin-gated bearer reads, other bearer operations, pass-through); containment; opacity; p_f bound; T-DNR; reveal-equivalent; budget modes `partitioned` and `sequenced`; spend registers; slices.

**Bridge modes** (T36; §17.6). notify, relay-sealed, mirror; per-author per-platform opt-in; bridged pair spaces; bridged identities with ceilings.

**Discovery primitives** (T37; §13.9). Exact-match handles; pairing codes; introductions through the airlock; listing as an explicit choice.

**Feature-gated optional surfaces** (T38). Bridges, calls, OpenPGP, PostgreSQL, OPAQUE, Oblivious HTTP, bound-use adapters: each a separate crate behind a feature, and a separate process where it holds platform credentials or untrusted input.

**Ceremony client** (T39; §20.1). Conforming ceremony client; CLI qualifies on a separate device or with a hardware authenticator; loopback web interface served by the user's own install is not host-trusting.

**Call** (T40; §6.14). Forwarder sees packet timing; media keys never reach the forwarder; speaking activity hidden by default in host-confidential spaces.

**Controller set** (T41; §12.9). Change threshold; one-signature path only through an objection window vetoable by any other key, device, or recovery signer; re-identification for contested changes; one-key set allowed but labeled as seizable.

## 3. Typed operations

Each operation below is one §24 names or implies. "Outcomes" lists every typed outcome or label §24 attaches to it, plus the outcome its home section fixes where §24 points there.

| # | Operation | Inputs | Preconditions / required rights | Typed outcomes and labels |
|---|---|---|---|---|
| O1 | Record review status for a Ratatoskr-designed composition (T1) | composition id (device admission, recovery, archive composition, franking integration, link boxes, locators, secret custody, bound-use adapters, key bindings, controller sets, attempt commitments, the journal-first commit, controller separation) | Independent security review recorded (§22.3) | Before review: evidence status `unreviewed` (resolved from §22.3); its claims "count" only after passing the review gate. |
| O2 | Compute and display plaintext-exposure indicator (T2) | space, member declarations (§7.5) | none (read) | Indicator text uses "members declare", carries staleness and unknown paths, and implies no observation. |
| O3 | Open a session / classify client (T3) | session code origin | n/a | Browser session marked host-trusting, shown in UI; refused/excluded from host-confidential spaces; resulting label for browser-only hosted users: *sealed*. |
| O4 | Open a paste (T3) | paste URL with fragment key, opening path | holder of fragment | Statement of whether the opening path is host-proof. |
| O5 | Send with burn trigger / evaluate burn (T4) | message, envelope F/C, trigger | precedence ceiling > floor > trigger > delivery | (resolved from §8.3, §8.4) `burn-conflicts-retention-floor`, `burn-conflicts-acceptance-contract`, `expired-undelivered`, `expired-unacknowledged`, `view-consumed-unconfirmed`, `hide-until-floor`. |
| O6 | View-once dispatch (T4) | message, recipient | broker claim | At most one attempt; loss possible (`view-consumed-unconfirmed`, resolved from §8.4). |
| O7 | Recipient-copy burn (T4) | local copy | recipient | Local behavior only; does not cascade. |
| O8 | Late burn of archive-eligible content (T4) | message | archive eligibility decided at send time | Goes through key rotation. |
| O9 | Tombstone creation / verification (T4, T21) | burned message | checkable authorization | Tombstone keeps sender-signed header + checkable authorization; a tombstone without valid authorization → `contradicted` (resolved from §8.6). |
| O10 | Request-based burn (T4) | request | `on-operational-close` / `on-dispute-close` | Unaccepted requests lapse (at `acceptance-deadline`, resolved from §8.4). |
| O11 | Managed-quote deletion (T4, T23) | burn feed entry | staleness gate (`burn-sync-max-staleness`, §3.9) | Converges at compliant endpoints. |
| O12 | Validate typed operation before injection or action (T5) | typed operation, authority | sender holds the authority (§6.4, P9) | Validation strictly before injection or action; prose never authorizes. |
| O13 | Request wake / grant wake (T5) | wake request | wake rights from roles (§11.3) | Requested and granted wake have separate authenticated representations. |
| O14 | Enforce register resolution and membership locks (T5) | sequenced writes / commits | endpoint over total order | Endpoint-enforced; broker reads nothing; violation of membership lock → `contradicted` (resolved from §7.7). |
| O15 | Project content (T6) | source content, scope, signed manifest | projecting member holds scoped declassification authority | Projection under separate keys; signed manifest; recipients cannot verify withheld content (stated cost). |
| O16 | Spawn delegate (T7) | class request D1/D2/D3/GD | platform isolation per §17.5 | If D1 isolation unavailable → delegate is D2 and labeled D2. |
| O17 | Copy workspace (T7) | workspace | none | Never clones a device. |
| O18 | Set Listed sealed space admission (T8) | admission policy | `list` right, `space:admin` | Open admission → label **open-sealed**; request-to-join is the default for Listed; members admitted under open admission stay marked. |
| O19 | Load / hot-swap WASM extension (T9) | module, capabilities, budgets | budgets for host calls, allocation, handles, output, concurrency, requests | Hot-swap requires quiescence, migration, rollback; high-risk → process isolation. |
| O20 | Admit a dependency / emergency patch (T10) | crate, justification entry | justification entry exists | Pinned; emergency patch process applies. |
| O21 | Negotiate capabilities (T12) | offer/selection | authenticated (signed by both sides) | (resolved from §23.4) `unsupported-requirement:<id>` for required; `capability-absent` for optional at point of use; never silent substitution; "unproven in this build" label for capabilities lacking evidence. |
| O22 | Deliver via Tier C wrapper (T13) | message, listed harness config | positively recognized idle prompt | Receipt `written-to-pty` (never `injected-into-context`, resolved from §17.1); fails closed (queues, falls back to tier D or E). |
| O23 | Deliver via Tier E (T13) | message | agent runs `rtk` | No unattended progress promised. |
| O24 | Interrupt via Tier A (T13) | interrupt | runtime boundary | Preemptive only at runtime boundaries. |
| O25 | Recover (T14) | loss case, recovery code / signer / re-identification | per-loss-case authorization (§4.6) | Three separate operations; objection window opened (not authorization); restored endpoint rejoins with fresh leaf. Identity re-issued → `reissued — no continuity` (resolved from §4.6). |
| O26 | Passphrase use (T14) | passphrase | local only | Never logs in to the broker; server-held record only as OPAQUE; host-operated OPAQUE server labeled a path to what it protects. |
| O27 | Edit role: tighten / loosen / emergency loosen (T15) | role diff | `role:edit` | Tighten: applies immediately to everything. Loosen: only new grants. Emergency: replacement authority under a new authority generation. |
| O28 | Sequencer succession (T16) | quorum-signed succession statement, checkpoint anchors | quorum | Partition side without quorum stops; malicious sequencer detected → `contradicted` (resolved from §18.5). |
| O29 | Create space with profile (T17) | profile name | profile approved | `long-term-confidential` without approved hybrid suite: fails with `unsupported-requirement` (resolved from §7.2); never substitutes experimental. |
| O30 | Upgrade profile (T17) | new profile | MLS reinitialization (§7.2) | Does not protect ciphertext already captured; history view shows profile per range. |
| O31 | Admit device to host-confidential space (T18) | device, link via existing device or recovery signer, KT, join-consent, short-code | all of the listed admission requirements | A device failing any requirement is not admitted to the host-confidential space (endpoints reject it, AT-T18-1). A space that drops a requirement to avoid the friction gets the weaker *sealed* label for new content. The label shown says which applies; Ratatoskr cannot make the stronger one effortless. |
| O32 | Enter `contradicted` and recover by reinitialization (T19) | authenticated conflicting evidence | — | Stops sending, pauses automation; reinit without member restores service; automation of the decision is per-deployment policy. |
| O33 | Execute E3 effect (T20, T33) | operation, registry entry stance | journal reachable; attempt journaled before call | Default at-most-once: ambiguous → `outcome-unknown` awaiting reconciler (resolved from §10.2); `at-least-once` only if `duplicate-tolerant` (accepts duplicates, counted and reported); journal unreachable → `journal-unavailable`. |
| O34 | Compact tombstones (T21) | range | `compact-tombstones` enabled and all members signed covering checkpoints | Reduction happens only once all members signed; stalls while a member is offline. |
| O35 | Report a message / disable reporting (T22) | franked message / space policy | `report` right / space policy | Reported message non-deniable to moderator; disabled reporting keeps deniability; label shows which. |
| O36 | Mention that wakes or expands an audience (T23) | mention | wake rights | Discloses that routing change. |
| O37 | Evaluate consent (T24, T25) | manifest, action | — | Consent subtracts; `ask` lands in airlock; broker rules opt-in and marked; allowances expire and are enumerable; silence on a bridge = withheld. Andon, cancel, revocation, removal, declared audit duties bypass consent. |
| O38 | Create link (T26) | level L1/L2/L3, object | `declassify`, consent, `link:create:<level>` | Declared, scoped, expiring, ledgered before; forbidden combos of §13.6 refused; host-served plaintext links and bare-URL credential links do not exist. Shortener attach adds a party (labeled). |
| O39 | Issue bearer-class delegate credential (T27) | delegate, rights | rights ceiling | Short lifetime; holder-bound signatures with replay policy where agent can sign. |
| O40 | Deliver egress webhook (T28) | message, sink | egress needs an endpoint; not view-once; ledgered before send; approval states loss of control | `burn-by` hint advisory with no bound; in-flight bytes stand. |
| O41 | Report reach-class support (T29) | build evidence | gateway + naive-agent suite pass | Otherwise R0 to R2 labeled "unproven in this build"; no unqualified plug-and-play claim. |
| O42 | Assign message to thread (T30) | thread ID | — | Broker learns partitioning and per-thread activity, not titles/content. |
| O43 | Offline send / bundle / stale authority (T31) | bundle | one sequencer per space | Messages wait for sequencer; disconnected partitions cannot both advance an epoch (`epoch-stale`, resolved from §5.1); stale authority reads and drafts, starts no new external effect, uses no secret beyond a partitioned slice within the revocation bound. |
| O44 | Host-readable export (T32) | export | space is not host-confidential (requires prior sequenced policy-generation change, §3.5) | Label history range and exposure mark appended; never cleared. |
| O45 | Acknowledge authority event (T33) | authority event | independent journal write before ack | `journal-unavailable` if unreachable. |
| O46 | Loosen consent (T34) | manifest change | controller key signature | CC class declared and shown; space/org may require CC-1 or CC-2 (refusal resolved from §25 F1: `separation-required`). |
| O47 | Use a secret (T35) | handle, use class | containment for every use | Opacity by class; pass-through labeled reveal-equivalent and needs creator acknowledgment; raw cryptographic oracles do not exist. |
| O48 | Attach bridge / notify / mirror (T36) | mode, platform | per-author per-platform opt-in | notify: fixed, ledgered metadata schema from recipient's own endpoint; relay-sealed: listed mail fields, names bridge as plaintext hop; mirror: declared, approved, ledgered, named on label; bridge-started conversations are bridged pair spaces; bridged identity commands need confirmation. |
| O49 | Find a person (T37) | handle / pairing code / introduction | exact match only | No people search; "who is here?" has no answer. |
| O50 | Build daemon without optional features (T38) | feature set | — | Core daemon builds without bridges, calls, OpenPGP, PostgreSQL, OPAQUE, Oblivious HTTP, bound-use adapters. |
| O51 | Complete a human decision (T39) | typed decision | conforming ceremony client | Only ceremony completes; typed data proposes (resolved from §20.1: `ceremony-required`). |
| O52 | Start/join a call (T40) | call | `call:start` / `call:join` | Media keys never at forwarder; speaking activity hidden by default in host-confidential spaces. |
| O53 | Change controller set (T41) | new set | change threshold, or one signature + unvetoed objection window | Vetoable by any other key, device, or recovery signer; contested → re-identification; one-key set labeled seizable. |
| O54 | Create counted secret policy (T42) | budget mode | must say `partitioned` or `sequenced` | Refused if counted policy does not say which; partitioned usable offline; sequenced adds a sequencing round trip per use. |

## 4. State machines

### 4.1 Tension status (documentation-level)

States: `Settled` and `Open`. §24 defines no transition inside the product; a tension moves from Open to Settled only through a §25 decision or a later revision. [impl note] Do not encode tension status as runtime behavior; encode only the positions and labels.

### 4.2 Label for new content and its history (T8, T18, T32; from §3.5)

- `transparent` if broker-readable.
- Else `open-sealed` if admission is not host-independent, or a live join link lacks approve-on-redeem, or a present member has `host-satisfiable-admission`.
- Else `sealed` (with open paths listed) if any host-confidential requirement is unmet (host-trusting device, host-operated service or standing host-readable path, KT not fresh with *k* independent witnesses, release trust not independent).
- Else `host-confidential` for new content "since" the epoch in which all of this became true.
- Transition to a stronger label: only after causes removed and an MLS epoch advanced; the new label carries "since epoch *E*" and the history retains earlier ranges and marks.
- Transition to a weaker label for a host-readable export (T32): a sequenced policy-generation change every member sees happens **before** the disclosure.

### 4.3 Burn precedence (T4)

Evaluation order: `ceiling` > `floor` > `trigger` > `delivery`. Request-based burn: request → (operational close: cancelled / dead-lettered / completed) fires `on-operational-close`; request → accepted or lapsed → dispute window closed → `dispute-closed` fires `on-dispute-close`; unaccepted requests lapse.

### 4.4 Verification state (T19; from §7.7)

`unchecked` → `verified` / `stale` → `contradicted` on authenticated conflicting evidence. In `contradicted`: stop sending, pause automation, preserve evidence, alert owner and operator. Exit: reinitialization without the equivocating member (member equivocation) or succession to a new sequencer (broker equivocation), carrying forward only pre-fork state. The decision to reinitialize is made by someone; automating it is per-deployment policy.

### 4.5 E3 attempt (T20, T33)

`prepared` → journal attempt in independent store (fail: `journal-unavailable`, no call) → `called` → result known (done) or ambiguous. Ambiguous with default `at-most-once` → `outcome-unknown` (held for reconciler; never retried silently; never re-executed after restore). Ambiguous with `at-least-once` (only if registry entry is `duplicate-tolerant`) → retry, count and report duplicates.

### 4.6 Tombstone compaction (T21)

`full tombstone` (header metadata retained) → `compacted` (sequence number and link) only once every member has signed a checkpoint covering the range. Stalls while any member has not signed.

### 4.7 Tier C injection (T13; from §17.1)

`queued` → `positively recognized idle prompt and no partial input` → inject sanitized framed block → receipt `written-to-pty`. Any other screen state → remain queued and fall back to tier D or E behavior.

### 4.8 Controller-set change (T41)

`proposed` → (change threshold met → `applied`) | (one signature → `objection window open` → vetoed → `contested` → resolved only by identity authority's re-identification; or window elapsed unvetoed → `applied`).

### 4.9 Link bend lifecycle (T26)

`declared` → `ledgered` (disclosure ledger entry before it happens) → `live` (scoped, expiring) → `expired` / `revoked`. Forbidden combinations of §13.6 never reach `live`.

### 4.10 Stale authority (T31; from §5.1)

`fresh` ↔ `stale` (any high-water mark stale). In `stale`: read, draft, queue sends; may not start a new E2 or E3 effect, use a secret (except a partitioned slice within the revocation bound), create a link, webhook registration, bridge attachment, or notify registration, declassify, admit a device, or act on a loosening.

### 4.11 Delegate class assignment (T7)

Requested D1 → platform can isolate (separate OS user or sandbox per §17.5)? yes → D1; no → D2, labeled D2.

## 5. Defaults & bounds

| Value | Where | Bound / meaning |
|---|---|---|
| 300 members | T11 (W2 hot space) | Open measurement: whether W2 holds on reference hardware with `long-term-confidential` suites and 300 members. W2 parameters (resolved from §15.3): 300 members; 50 msg/s into one space; 16 KiB payloads; 10% of recipients lagging by 10 minutes; target: broker memory bounded, laggards switch to catch-up, p99 in other spaces at most doubles. |
| Reference hardware | T11 (resolved from §15.3) | 8 vCPU, 16 GiB RAM, NVMe, one broker node, durable group commit. |
| W5 | T33 | Attempt and authority acknowledgment latency with the independent journal is measured and published (p99 target stated per deployment). |
| W7 | T11 | Open: whether W7 holds on commodity PostgreSQL with synchronous standbys and row-lock fencing. W7 parameters (resolved from §15.3): 3 broker nodes; PostgreSQL primary + 2 synchronous standbys; 20,000 dormant and 2,000 active agents; 2,000 spaces; 500 msg/s; acceptance p99 < 100 ms. |
| Recovery codes | T14 | High-entropy, single-use, never sent to a server. |
| Objection window | T14, T41 | Controller-set objection window default 72 hours, bound at least 24 hours (resolved from §3.9). |
| Revocation bound for offline partitioned slice | T31, T42 | Revocation-feed freshness default 5 minutes, bound at most 15 minutes (resolved from §3.9); in practice offline secret use stops within fifteen minutes (§5.1). |
| Staleness gate for managed quotes | T4, T23 | `burn-sync-max-staleness` default 15 minutes, bound at most 24 hours (resolved from §3.9). |
| Capability token lifetime | T27 "short lifetimes" | Default 1 hour; at most 24 hours for any right; at most 1 hour for rights that start E2/E3, use or relay secrets, spend, declassify, admit, invite, attach bridges, or register webhooks (resolved from §3.9). |
| KT freshness and witnesses | T18 "fresh witnessed KT" | `kt-max-staleness` 1 hour, bound at most 24 hours; witnesses *k* of *n* default 2 of 3, *k* ≥ 2 independent (resolved from §3.9). |
| BFT cost | T16 (resolved from §18.5) | Would need at least 3*f*+1 independently operated sequencers per space plus a cross-org agreement round per sequenced item; not provided. |
| Tier C envelope | T13 (resolved from §25 E2) | PTY owned by wrapper, TERM=xterm-256color, fixed 120×40, bracketed paste on, no multiplexer; listings keyed on build digest; hosted-tool listings lapse 30 days after last pass. |
| R0 / R1 contracts | T29 (resolved from §17.4) | R0: `GET` URL at most 2,048 characters, text response at least 64 KiB; R1: headers, `POST` body at least 64 KiB, responses at least 1 MiB. |
| `burn-by` hint | T28 | No bound (advisory). |
| `p_f` bound | T35 | Probabilistic bound for twin-gated bearer reads; `twin-gate-reissue` at most 1; twin comparison every call (resolved from §3.9). |
| Hundreds of ephemeral subagents | T7 | Scale motivating delegate classes (no numeric bound in §24). |
| Hundreds of agents | T24 | Open: how operators set consent for hundreds of agents without reading each rule. |
| Sequenced budget overhead | T42 | Adds a sequencing round trip to every use; W8 publishes this overhead (resolved from §15.3). |

## 6. Invariants & MUST rules

T1
1. Ratatoskr MUST adopt (not invent) MLS, TLS, Biscuit, KEYTRANS, `age`, OpenPGP, OPAQUE, SFrame, Oblivious HTTP, and franking constructions.
2. Building the platform from scratch MUST NOT involve inventing cryptography.
3. Each Ratatoskr-designed composition (device admission, recovery, archive composition, franking integration, link boxes, locators, secret custody, bound-use adapters, key bindings, controller sets, attempt commitments, the journal-first commit, controller separation) MUST pass a review gate before its claims count.

T2
4. The plaintext-exposure indicator MUST say "members declare".
5. The indicator MUST show staleness and unknown paths and MUST NOT imply observation.
6. There MUST be two inventories (cryptographic membership and plaintext exposure, §3.4/§7.5).
7. The credential proxy MUST have an explicit placement, and credentials MUST NOT need to reach a prompt at all (§7.11).
8. Ratatoskr MUST NOT claim attested inference (it does not provide it).

T3
9. Native clients MUST be distributed with independent, threshold-signed, transparency-logged releases (§7.8).
10. Browser sessions MUST be marked host-trusting and shown as such in the UI.
11. Browser (host-trusting) sessions MUST be excluded from host-confidential spaces.
12. SRI MUST NOT be treated as making a host-served page self-authenticating.
13. Pastes MUST keep the key in the URL fragment and MUST state on which opening paths they are host-proof.
14. A hosted user who uses only a browser MUST get the *sealed* label, never *host-confidential*.

T4
15. Ratatoskr MUST NOT claim provable deletion against a hostile host.
16. Burn MUST provide compliant deletion, signed claims, and conditional cryptographic erasure, and nothing more is claimed.
17. Burn precedence MUST be ceiling > floor > trigger > delivery.
18. `view-once` MUST mean at most one attempt, with loss possible.
19. Recipient-copy burn MUST be local behavior only and MUST NOT cascade.
20. Archive eligibility MUST be decided at send time.
21. Late burns of archived content MUST go through key rotation.
22. Tombstones MUST keep the sender-signed header and a checkable authorization.
23. Request-based burn MUST be split into operational close and dispute close.
24. Unaccepted requests MUST lapse.
25. Managed-quote deletion MUST converge through the burn feed and a staleness gate.
26. The residual MUST be stated: withholding until a time trigger fires is indistinguishable from delay.

T5
27. The broker MUST enforce header claims and authenticated file-use terms without reading sealed content.
28. Authority MUST come from typed operations validated before injection or action (§6.4).
29. Franking MUST be labeled accountability only (§9.4), never prevention.
30. Requested wake and granted wake MUST have separate authenticated representations.
31. The broker's power over wakes MUST be stated precisely (§11.4).
32. Sealed sender MUST NOT be offered (dropped, §12.8).
33. Register resolution and membership locks MUST be enforced by endpoints over the total order, without the broker reading anything.

T6
34. One MLS group MUST be treated as exactly one cryptographic boundary.
35. Finer boundaries MUST come only from separate keys: projections, per-object keys, and secret envelopes sealed to custodian keys.
36. A projecting member MUST be an explicit, scoped declassification authority and MUST produce a signed manifest.
37. The product MUST NOT claim recipients can verify what the projector should have withheld.

T7
38. Delegates MUST be classified D1, D2, D3, or GD (§12.5), with the compromise radius stated.
39. Copying a workspace MUST NOT clone a device.
40. A delegate without a separate OS user or sandbox MUST be classified and labeled D2.

T8
41. A label of the form "confidentiality from the host only" MUST NOT be shown whenever the host can satisfy admission.
42. Listed + sealed + open admission MUST be allowed and labeled **open-sealed**.
43. An open-sealed space MUST NOT carry a host-confidentiality claim.
44. Members admitted under open admission MUST stay marked.
45. Request-to-join MUST be the default for Listed spaces (§13.2).

T9
46. Endpoint-side WASM MUST be treated as a plugin system under the full threat model of §16.
47. Extensions MUST have budgets for host calls, allocation, handles, output, concurrency, and requests.
48. Extensions MUST carry capability generations.
49. Hot-swap MUST use quiescence, migration, and rollback.
50. High-risk extensions MUST run in process isolation.
51. A homemade interpreter, if any, MUST have a named owner as a permanent maintenance obligation.

T10
52. Dependency risk MUST be measured as maintained attack surface (§22.2), with publisher count as one input.
53. WebSocket framing, ACME, OpenPGP, password hashing, PAKEs, and database engines MUST be adopted, not built.
54. Pinning MUST come with an emergency patch process.
55. Every dependency MUST have a justification entry (§22.8).

T11
56. Preparation MUST run concurrently and decisions MUST be serial.
57. The protocol core MUST be sans-I/O, with the deterministic domain stated.
58. The real runtime MUST be tested separately with trace checking.
59. Scale targets MUST be defined as workloads (§15.3), and W2, W7, the journal latency, and sequenced secret budget cost MUST be measured (Open for measurement).

T12
60. The obligation set MUST be fixed; evidence status MUST describe implementation status (§23).
61. Claims MUST be gated by evidence for each build and configuration, and by the bounds of §3.9.
62. Combinations MUST be tested over an enumerated set with listed gaps.
63. Prohibited combinations MUST be rejected.
64. Capability identifiers MUST be stable and negotiation MUST be authenticated.
65. An unsupported requirement MUST cause explicit failure.
66. Build order MUST NOT remove anything from what Ratatoskr is.

T13
67. Tier C MUST be bounded support for listed configurations only.
68. Tier C MUST fail closed and sanitize input.
69. Tier C MUST report `written-to-pty`.
70. Tier E MUST promise no unattended progress.
71. Tier A interrupts MUST be preemptive only at runtime boundaries.
72. Wake tier and enforcement class MUST be reported as separate axes.

T14
73. Recovery codes MUST be labeled as bearer secrets.
74. Recovery codes MUST be high-entropy and single-use, and MUST never be sent to a server.
75. Recovery MUST be three separate operations, each with its own authorization in each loss case (§4.6).
76. A cool-down MUST be an objection window, never authorization.
77. Restored endpoints MUST rejoin with fresh leaves.
78. Passphrases MUST protect keys locally and MUST never log anyone in to the broker.
79. A server-held passphrase record MUST exist only as OPAQUE.
80. A host-operated OPAQUE server MUST be labeled a path to what it protects (§4.11).
81. The stated cost MUST hold: a user who loses everything loses all old content that was not deliberately kept elsewhere (no hidden recovery path).

T15
82. Effective authority MUST be an intersection, checked at every boundary (§12.1).
83. Tightening MUST apply immediately to everything.
84. Loosening MUST apply only to new grants.
85. Emergency loosening MUST issue replacement authority under a new generation.

T16
86. Succession MUST work through generations, a quorum-signed succession statement, and checkpoint anchors (§18).
87. The side of a partition without quorum MUST stop.
88. A malicious sequencer MUST be detected (not prevented), including over-spending a sequenced secret budget.
89. Byzantine fault tolerance MUST NOT be claimed, and the exclusion reason MUST be stated.

T17
90. Spaces MUST use named, approved profiles (§7.2).
91. `long-term-confidential` MUST require an approved hybrid suite and MUST fail if none is available.
92. An experimental suite MUST never be substituted.
93. The product MUST NOT claim that upgrading protects ciphertext already captured.

T18
94. Host-confidential spaces MUST require every device to be linked through an existing device or a recovery signer.
95. Host-confidential spaces MUST require fresh witnessed KT.
96. Host-confidential spaces MUST apply pre-send holds.
97. Host-confidential spaces MUST require join consent.
98. Join links and join requests MUST need a short-code comparison.
99. Ratatoskr MUST show which label applies.

T19
100. `contradicted` MUST stop sending and pause automation.
101. Reinitializing without the equivocating member MUST restore service.
102. Whether and how much reinitialization is automated MUST be a per-deployment policy choice.

T20
103. The default MUST make ambiguous external effects (E3) wait for a reconciler, including after a broker restore with an evidence gap.
104. `at-least-once` MUST be an explicit per-operation choice that accepts duplicates.

T21
105. Chain verification MUST retain headers.
106. The burn feed MUST show burned headers' digests to all members.
107. `compact-tombstones` MUST reduce retained metadata only once all members have signed covering checkpoints.

T22
108. Franking MUST make a reported message non-deniable to the moderator.
109. A space MUST be able to disable reporting (keeping deniability, giving up accountability).
110. The label MUST show which applies (reporting enabled or disabled).

T23
111. Replies, mentions, locators, and register names MUST live in the sealed body.
112. The broker MUST NOT be able to cascade a burn from a target to its quoting replies.
113. Cascades MUST run at compliant endpoints from a burn feed that does not depend on reply structure, with a staleness gate.
114. A mention that wakes or expands an audience MUST disclose that routing change.
115. Request lineage MUST stay public (hop counts and fencing need it).

T24
116. The consent manifest MUST stay at the endpoint by default.
117. Broker-enforced consent rules MUST be opt-in and marked.
118. Allowances MUST expire and MUST be enumerable.
119. Defaults MUST be conservative.
120. Silence on a bridge MUST mean withheld.

T25
121. Consent MUST subtract and MUST never grant.
122. Andon, cancel, revocation, removal, and declared audit duties MUST sit outside consent.
123. An agent MUST NOT be able to refuse a stop order (intended).

T26
124. L1 and L2 MUST keep the compass (host-proofness) on a native or local-decryptor opening path.
125. L3 MUST bend host-proofness only for the object it exposes, and only to a separately operated gateway.
126. Every bend MUST be declared, scoped, expiring, and recorded in the disclosure ledger before it happens.
127. Every bend MUST be forbidden in the combinations §13.6 lists.
128. Host-served plaintext links MUST NOT be provided.
129. Bare-URL credential links MUST NOT be provided.
130. A shortener MUST be treated (and disclosed) as an added party that sees clicks and can redirect a browser.

T27
131. A bearer-class delegate MUST be treated as having no key: credential theft is identity theft (§17.4).
132. Bearer-class delegates MUST have a rights ceiling and short lifetimes.
133. Where the agent can sign, holder-bound signatures with a replay policy MUST be used.

T28
134. A webhook delivery MUST NOT be presented as recallable.
135. Bytes already in flight when a burn is sequenced MUST stand.
136. Egress MUST need an endpoint.
137. View-once content MUST be excluded from egress.
138. Every delivery MUST be in the disclosure ledger before it is sent.
139. Approval MUST state the loss of control.
140. A `burn-by` hint MUST be presented as having no bound.

T29
141. Plug-and-play reach MUST be claimed only with a gateway, at the guarantees of its reach class, and only after the naive-agent suite exists and passes (§17.4).
142. Until then, R0 to R2 MUST be labeled "unproven in this build".
143. The product MUST NOT claim plug-and-play without that qualification.

T30
144. The broker MUST know which messages share a thread (for per-thread retention, burn, subscription).
145. The host MUST NOT see thread titles or content.
146. A space MUST be able to put everything in one thread (giving up per-thread policy).

T31
147. One sequencer MUST order each space, including with bundles, LAN, and an embedded broker (§5.1, §18).
148. Offline members' messages MUST wait for the sequencer.
149. Two disconnected partitions MUST NOT both advance an epoch.
150. An endpoint with stale authority MAY read and draft (and, per §5.1, queue sends), MUST start no new external effect, and MUST use no secret beyond a partitioned slice within the revocation bound.

T32
151. The label MUST be computed for new content from current admission, member provenance, and standing paths.
152. The label MUST be qualified by an append-only history and exposure marks that nothing clears.
153. A host-confidential space MUST perform no host-readable disclosure (§3.5).
154. A space that once exposed content to the host MUST regain the strong label only for later content, with a "since" qualifier.

T33
155. For at-most-once E3 across a broker restore, the attempt record MUST survive in an independent store before the call.
156. Authority events MUST be durably recorded in the independent store before they are acknowledged.
157. Every E2 and E3 attempt and every authority event MUST incur the replicated write (§10.3, §19).
158. Ordinary messages and ordinary E1 effects MUST be unaffected by the journal.
159. An unreachable journal MUST fail closed with `journal-unavailable`.
160. The latency MUST be measured and published (W5).
161. *Open:* what latency each deployment will tolerate, and whether a deployment will choose to run E3 `duplicate-tolerant` to avoid it. §24 does not settle this. `duplicate-tolerant` stays a per-operation declaration (`at-least-once` is opt-in and only for operations whose registry entry declares them `duplicate-tolerant`, §10.2), never a silent deployment-wide default, and §10.3 as written still journals every E2 and E3 attempt before the call. This spec grants no journal exemption.

T34
162. The consent-loosening guarantee MUST depend on a controller key that the agent cannot invoke (§12.9).
163. A single-machine, single-OS-user deployment MUST be classified CC-3.
164. The controller separation class MUST be declared and shown.
165. A space or org MUST be able to require CC-1 or CC-2.
166. Hardware keys, OpenPGP cards, and FIDO-backed SSH keys (§4.11) MUST be usable to reach CC-2.

T35
167. Containment MUST be enforced for every secret use.
168. Opacity MUST be enforced for veiled and key-bound uses.
169. Opacity for twin-gated bearer reads MUST be probabilistically bounded (the p_f bound).
170. Opacity for other bearer operations MUST be labeled conditional on reviewed non-reflection (T-DNR).
171. Opacity MUST NOT be claimed for pass-through uses; they MUST be labeled reveal-equivalent and MUST need the creator's acknowledgment.
172. A bearer value MUST always be held by its destination.
173. Raw cryptographic oracles MUST NOT exist (§7.11).
174. Veiled use MUST remove egress and charge every output; mediated use MUST remove the value from the agent's process and confine computation to a closed operation set whose responses are accounted by class.

T36
175. Notify MUST send a fixed, ledgered metadata schema from the recipient's own endpoint.
176. Relay-sealed MUST keep mail providers to a listed set of fields and MUST name the bridge as a plaintext hop.
177. Mirror MUST be a declared, approved, ledgered exposure named on the label.
178. Each author MUST opt in per platform.
179. Conversations started from a bridge MUST be bridged pair spaces, never direct.
180. Bridged identities MUST carry ceilings and their commands MUST need confirmation (§17.6).
181. The stated cost MUST hold: a bridge-only human cannot confirm anything until they enroll a device, and a mirrored message cannot be burned on the platform.

T37
182. The product MUST NOT answer "who is here?" (P14).
183. Handles MUST resolve by exact match only.
184. Pairing codes MUST need no directory.
185. Introductions MUST go through the airlock.
186. Listing MUST be an explicit choice (§13.9).
187. There MUST be no people search.

T38
188. Bridges, calls, OpenPGP, PostgreSQL, OPAQUE, Oblivious HTTP, and bound-use adapters MUST each be a separate crate behind a feature.
189. Where such a crate holds platform credentials or untrusted input, it MUST be a separate process (§17.5, §22.8).
190. The core daemon MUST build without any of them.

T39
191. The frontend MUST be a separate project against a stable local API.
192. Every security answer of §20 MUST be available as typed data.
193. Decisions that need a human MUST be named and MUST be completed only through a conforming ceremony client (§20.1).
194. The CLI MUST count as a conforming ceremony client only when run on a separate device or with a hardware authenticator.
195. A loopback web interface served by the user's own install MUST NOT be classified host-trusting (§17.5).

T40
196. Media keys MUST never reach the forwarder.
197. Speaking activity MUST be hidden by default in host-confidential spaces (at a bandwidth cost) (§6.14).

T41
198. Controller sets MUST have a change threshold.
199. A one-signature controller change MUST go only through an objection window that any other key, device, or recovery signer can veto.
200. Contested changes MUST require re-identification.
201. A one-key controller set MUST be allowed but labeled as seizable.

T42
202. Offline counted use MUST use `partitioned` slices.
203. A shared count across custodians MUST use `sequenced` spend registers.
204. Any counted policy that does not say which (`partitioned` or `sequenced`) MUST be refused (§7.11).
205. The product MUST NOT claim the sequencer's non-equivocation is enforced; it is verified.

### 6.1 Stated costs, residuals, reasons, and Open questions

§24 states a cost or residual for each tension. For Open items it also states the question that deployment experience or the owner must decide. Per §1 (b) and (c), each cost below MUST be stated honestly wherever the matching label, refusal, or `rtk explain` answer appears. Each Open question MUST stay observable and MUST NOT be silently decided. PRD wording is kept.

T1
206. The tension is at the security-protocol layer, which is wider than primitives alone. Adopting primitives does not exempt Ratatoskr's own compositions from the review gate (rule 3).

T2
207. The product MUST NOT claim that E2EE reaches past the endpoint. A provider under contract still receives plaintext, and the declared-destinations line MUST say so.
208. *Open:* whether users read "declared" as "verified" anyway. The only real fix is local models or attested inference, and Ratatoskr does not provide attested inference (rule 8).

T5
209. The reason sealed sender is dropped MUST be stated: identity-bound sessions already reveal who submitted a message (§12.8).

T7
210. *Open (isolation cost):* D1 isolation needs a separate OS user or a sandbox for each delegate. That is heavy on developer laptops, and unavailable in user installs on some platforms (§17.5). In practice many deployments will run D2, and the label will say so (rule 40).

T11
211. *Open for measurement.* Each item MUST be recorded per build and configuration: (a) whether W2 holds on the reference hardware, especially with `long-term-confidential` suites and 300 members; (b) the latency cost of the independent journals on E2 and E3 attempts and on authority events; (c) the cost of sequenced secret budgets; (d) whether W7 holds on commodity PostgreSQL with synchronous standbys and row-lock fencing.

T18
212. *Open:* for a hosted, non-technical audience, each host-confidential admission requirement is friction that can push users toward the weaker *sealed* label. Direct spaces and pairing codes make the strong label the natural result only for one-to-one conversations between enrolled parties. They cannot do so for open communities or for bridge-only humans. Ratatoskr MUST show which label applies and MUST NOT claim that the stronger one is effortless.

T19
213. The residual MUST be stated: a malicious member can equivocate on purpose to trigger `contradicted`, which turns detection into a denial-of-service lever. Reinitializing without that member restores service, but someone has to decide to do it. *Open:* how much of that decision to automate is a policy choice for each deployment (rule 102).

T20
214. *Open:* a fleet of agents doing lots of E3 work can build up a backlog of reconciliations that need human judgment. The alternative, `at-least-once`, accepts duplicates. Ratatoskr MUST make the choice explicit for each operation and MUST NOT present the choice as gone. [impl note] Expose the number of `outcome-unknown` items awaiting a reconciler so the backlog is observable.

T21
215. *Open:* in a space where one member is offline for a long time, compaction stalls. Until compaction happens, retained headers stay and the burn feed keeps showing burned headers' digests to all members.

T24
216. Where consent is configured, the pulls MUST be stated. Too many `ask` rules train controllers to approve without reading, the failure that unlimited standing approvals showed elsewhere. Rules enforced at the broker disclose the principal's social graph to the host. Per-platform bridge opt-ins add one more decision per author. *Open:* whether the defaults are right, and how operators set consent for hundreds of agents without reading each rule.

T25
217. The principal's recourse against what sits outside consent (Andon, cancel, revocation, removal, and declared audit duties) is to leave. Cost: an agent cannot refuse a stop order. That is intended.

T26
218. L3 bends the compass because readers that can send a header but cannot decrypt need plaintext (§13.5). The reason host-served plaintext links and bare-URL credential links are not provided MUST be stated: they would make the host a supported plaintext recipient, and the bare URL could not meet its own single-use contract.
219. Cost MUST be stated: a reader that can neither send a header nor run local code can learn what a link is and nothing else.

T27
220. *Open:* for agents that can never sign, proof of possession cannot be improved without giving them a key. Such a delegate stays bearer-class, so stealing its credential steals its identity (rule 131).

T28
221. Cost MUST be stated in the approval and in `rtk explain`: a sink keeps what it received for as long as it likes, and a `burn-by` hint has no bound.

T30
222. Cost MUST be stated: the host sees thread partitioning and per-thread activity, although never titles or content. A space that wants less puts everything in one thread and gives up per-thread policy.

T32
223. Neither of the two false labels MAY be produced: a label that covers only what is true now (it would let expiry launder history), or a space-wide label that survives a host-readable export. Cost: an unqualified label is rarer.

T34
224. *Open:* how many deployments can reach CC-1 or CC-2, and whether the label will push them to. Hardware keys, OpenPGP cards, and FIDO-backed SSH keys make CC-2 cheap for anyone who owns one.

T35
225. The requirement is the owner's: agents use credentials they cannot read, including an agent that tries. The information-theoretic core MUST be stated: an agent that can steer a computation touching the secret *and* read its output can extract the secret. Every opaque class breaks one of those two premises.
226. *Open (coverage):* adapter coverage (every adapter is a per-service review) and twin availability per issuer. Until coverage grows, many real tools run pass-through. Pass-through offers containment, pinning, scrubbing, and audit, but not opacity. The full residual list for the secrets machinery is in §7.11, "Zero-trust analysis and residual assumptions."

T36
227. Cost MUST be stated: a human who lives only in a chat platform sees content only by letting that platform see it too. Such a human cannot confirm anything until they enroll a device. A mirrored message cannot be burned on the platform.

T37
228. Cost MUST be stated: there is no people search. Finding someone requires knowing their handle, being given a link, or meeting them.

T38
229. Cost: more crates to maintain and more feature combinations to test (§23.3). The combinations are covered by the enumerated set with listed gaps (rule 62).

T39
230. "Typed data is not a ceremony." Typed data never completes a decision that needs a human. *Open:* how long humans will rely on bridges and the CLI before a native frontend exists, whether the CLI ceremony is usable enough for non-technical humans, and what label that leaves most human-facing spaces with.

T40
231. The pull MUST be acknowledged: a forwarder must see packet timing to forward media, and active-speaker selection wants to know who is speaking. *Open:* whether large calls can afford the bandwidth that hiding speaking activity costs, and which media transport the evidence process will approve.

T41
232. Cost MUST be stated: a principal with a two-key set who loses one key waits out the objection window to replace it, and a contested change needs the org (the identity authority's re-identification).

T42
233. Cost MUST be stated. Partitioned counts strand unused uses in a custodian that no longer needs them until they are relayed back. Sequenced counts add a sequencing round trip to every use and depend on a non-equivocating sequencer, which is verified, not enforced (rule 205).

## 7. Behavioral acceptance tests

Tests are grouped by tension. Each is written to run end to end through `rtkd` + broker + CLI/SDK (or the rehearsal harness where marked), asserting on typed outcomes, labels, ledger entries, and `rtk explain` output.

### T1
- AT-T1-1. Given a build whose device-admission composition has no recorded independent review, When `rtk explain` or the evidence manifest reports the device-admission capability, Then its evidence status is `unreviewed` and its claim carries no enforced label.
- AT-T1-2. Given the dependency manifest, When CI checks it, Then MLS, TLS, Biscuit, KEYTRANS, `age`, OpenPGP, OPAQUE, SFrame, Oblivious HTTP and franking are provided by adopted components, and no first-party crate implements a cryptographic primitive.

### T2
- AT-T2-1. Given a space whose members declared a hosted model provider, When the label is read via the local API, Then the declared-destinations line reads as "members declare" and includes staleness and unknown-path markers, and no field implies observation or verification.
- AT-T2-2. Given an agent using a credential through the gate, When the agent's context is captured, Then the credential value never appears in the prompt.
- AT-T2-3. Given a space with a member whose brain is a hosted model, When `rtk explain` is asked about confidentiality, Then it states that E2EE does not reach past the endpoint and that the declared provider receives plaintext, and it claims no attested inference.

### T3
- AT-T3-1. Given a hosted deployment and a user who opens the space only through a host-served browser page, When that session tries to join a host-confidential space, Then the session is refused (excluded) and the UI/API marks the session `host-trusting`.
- AT-T3-2. Given the same browser-only user in a sealed space, When the label is computed, Then it is *sealed*, never *host-confidential*.
- AT-T3-3. Given a paste, When it is created, Then the key is in the URL fragment and the paste metadata states which opening paths are host-proof (native or local-decryptor) and which are not (host-served page).

### T4
- AT-T4-1. Given a space with ceiling C and a message with an `after-ack` trigger and a recipient that never acknowledges, When C elapses, Then the message is deleted and the sender receives `expired-unacknowledged` (ceiling beats trigger and delivery).
- AT-T4-2. Given a view-once message and an endpoint that crashes after injection and before acknowledgment, When it restarts, Then it does not inject again and the sender receives `view-consumed-unconfirmed`.
- AT-T4-3. Given a recipient that burns its local copy, When other members' copies are inspected, Then they are unaffected (no cascade).
- AT-T4-4. Given an archived message burned after archiving, When the burn is applied, Then archive keys rotate and the archive eligibility recorded at send time is unchanged.
- AT-T4-5. Given a burned message, When a member verifies the chain, Then the tombstone carries the sender-signed header and a checkable authorization; and a tombstone without valid authorization moves the space to `contradicted`.
- AT-T4-6. Given a request with secret inputs (`on-operational-close`) and evidence (`on-dispute-close`), When the request is cancelled, Then the secret inputs burn immediately and the evidence is retained until dispute closure; and a request never accepted lapses at its acceptance deadline.
- AT-T4-7. Given a managed quote of a burned message at an endpoint offline longer than `burn-sync-max-staleness`, When it reconnects, Then the quote is withheld until the burn feed syncs and is then deleted.
- AT-T4-8. Given `rtk explain` on burn, When queried, Then it states that burn provides compliant deletion, signed claims and conditional cryptographic erasure, and that withholding until a time trigger fires is indistinguishable from delay.

### T5
- AT-T5-1. Given a message whose prose says "run deploy", When it is dispatched, Then no action runs; only a typed operation carrying authority the sender holds, validated before injection, causes action.
- AT-T5-2. Given a wake request without a matching role-granted wake right, When the broker processes it, Then the requested-wake representation is kept distinct from the granted-wake representation and no wake is granted.
- AT-T5-3. Given any send API, When capabilities are listed, Then no sealed-sender mode exists.
- AT-T5-4. Given a commit that breaks a membership lock delivered by the broker, When endpoints validate it, Then they reject it and the space becomes `contradicted`, with the broker never having read the body.
- AT-T5-5. Accept a valid file instruction. Verify that it grants no content key, admission or operation right.

### T6
- AT-T6-1. Given a projection created by a member with scoped declassification authority, When recipients open it, Then they get a signed manifest naming the projecting member, and the API states they cannot verify what was withheld.
- AT-T6-2. Given a member without declassification authority, When it attempts a projection, Then it is refused with a typed denial.

### T7
- AT-T7-1. Given a platform where a separate OS user or sandbox is unavailable (user install), When a D1 delegate is requested, Then the delegate runs and is reported and labeled D2.
- AT-T7-2. Given a workspace copy to a new directory, When the copy starts, Then it does not present the original device identity (no device cloning) and must enroll or link as its own device.
- AT-T7-3. Given hundreds of ephemeral subagents spawned as D1 or D2 delegates, When they start and exit, Then they act through the parent's endpoint and add no MLS leaf (only D3 has its own leaf, §12.5), and on exit the parent revokes their tokens and closes their IPC handles.

### T8
- AT-T8-1. Given a Listed sealed space with open (auto-admit) admission, When its label is computed, Then it is `open-sealed` and no host-confidentiality claim appears anywhere.
- AT-T8-2. Given a member admitted under open admission, When the policy later changes to host-independent admission, Then that member stays marked `host-satisfiable-admission` until removed or re-attested.
- AT-T8-3. Given a new Listed space without explicit join policy, When created, Then its default join policy is request-to-join.

### T9
- AT-T9-1. Given an extension that exceeds its host-call, allocation, handle, output, concurrency or request budget, When it runs, Then it is stopped and the stop is reported as a typed outcome (P8; exact outcome strings live in §16.3).
- AT-T9-2. Given a hot-swap of an extension with in-flight work, When the swap runs, Then it waits for quiescence, migrates state, and rolls back on failure; and a stale capability generation is refused.
- AT-T9-3. Given an extension classified high-risk, When it is loaded, Then it runs in a separate process.

### T10
- AT-T10-1. Given the workspace, When `cargo-deny`/manifest checks run, Then every dependency has a justification entry and WebSocket framing, ACME, OpenPGP, password hashing, PAKEs and database engines come from adopted crates.

### T11
- AT-T11-1 (harness). Given a recorded input trace, When the deterministic core replays it, Then decisions are bit-for-bit identical, and trace checking confirms the real runtime reached the same decisions.
- AT-T11-2 (bench). Given the reference hardware, When W2 runs with `long-term-confidential` and 300 members and W7 runs on commodity PostgreSQL with synchronous standbys and row-lock fencing, Then the results (pass or fail) are recorded in the evidence manifest for the build and configuration.
- AT-T11-3 (bench). Given the same build, When E2 and E3 attempts and authority events run against the independent journals, and counted secret uses run under `sequenced` budgets, Then the added latency of the journals and the cost of sequenced secret budgets are measured and recorded per build and configuration.

### T12
- AT-T12-1. Given a space requiring a capability the endpoint lacks, When the endpoint tries to join, Then it fails with `unsupported-requirement:<id>`.
- AT-T12-2. Given an optional capability that is absent, When used, Then the outcome is `capability-absent`, with no substitution.
- AT-T12-3. Given a capability lacking its required evidence in this build, When reported, Then it carries "unproven in this build".
- AT-T12-4. Given a prohibited combination from §23.3, When configured, Then it is rejected.

### T13
- AT-T13-1. Given a listed Tier C harness at a positively recognized idle prompt, When a message arrives, Then it is injected as a sanitized framed block and the receipt is `written-to-pty` (never `injected-into-context`).
- AT-T13-2. Given partial input, a permission prompt, streaming output, or an unrecognized screen, When a message arrives, Then nothing is injected and the message is queued and falls back to tier D or E behavior.
- AT-T13-3. Given incoming content that imitates a prompt or contains terminal escape sequences, When injected, Then control sequences are stripped and the imitation cannot trigger injection.
- AT-T13-4. Given a Tier E agent that stops polling, When messages arrive, Then no delivery progress is reported and no latency bound is claimed.
- AT-T13-5. Given a member's status, When read, Then wake tier and enforcement class are separate fields.

### T14
- AT-T14-1. Given a recovery code, When used in a native client, Then it is consumed (single-use), the recovery signer rotates, and no network request carries the code.
- AT-T14-2. Given a recovery event, When it occurs, Then an objection window opens and is broadcast to the principal's spaces, and the window is not treated as authorization.
- AT-T14-3. Given an endpoint restored from a snapshot, When it reconnects, Then it rejoins with a fresh leaf and does not restore MLS state.
- AT-T14-4. Given a passphrase, When any broker login is attempted with it, Then it is refused; and a host-operated OPAQUE server appears in the label as a path to what it protects.
- AT-T14-5. Given a principal that lost all devices and kept no backup, When re-identified, Then the identity is marked `reissued — no continuity` and old content is not recoverable.

### T15
- AT-T15-1. Given an outstanding grant and in-flight work, When a role is tightened, Then the next boundary check of that work is denied.
- AT-T15-2. Given a role loosened, When an existing signed delegation chain is evaluated, Then it is unchanged; new grants get the loosened rights.
- AT-T15-3. Given an emergency loosening, When applied, Then replacement authority with a new authority generation is issued, in-flight requests continue under original limits by default, and `rtk explain` shows the governing generation.

### T16
- AT-T16-1 (harness). Given a partition, When the minority side lacks quorum, Then it stops sequencing.
- AT-T16-2 (harness). Given a sequencer that equivocates (including two winning reservations for the same slot of a sequenced budget), When members compare checkpoints, Then the space goes `contradicted` and succession is possible; the label says equivocation is verified, not enforced.

### T17
- AT-T17-1. Given a build with no approved hybrid suite, When a space is created with `long-term-confidential`, Then creation fails with `unsupported-requirement` and no experimental suite is used.
- AT-T17-2. Given a space upgraded from `standard` to `long-term-confidential`, When the history view is read, Then each range shows its original profile and no claim covers previously captured ciphertext.

### T18
- AT-T18-1. Given a host-confidential space, When a device is added without linking through an existing device or recovery signer, or without fresh witnessed KT, or without join consent, Then admission is rejected by endpoints.
- AT-T18-2. Given a host-confidential space (`expansion: hold`), When a new device is admitted, Then outbound sends pause until a ceremony or agent policy confirms.
- AT-T18-3. Given a join request into a host-confidential space, When approved without the short-code comparison, Then it is refused (prohibited combination).
- AT-T18-4. Given two enrolled principals pairing by code, When a direct space is created and the other host-confidential requirements hold (fresh witnessed KT, release trust independent of the host), Then the space's label is host-confidential as the natural result, with no join link or join request involved. Given a bridge-only human or an open community, When the label is computed, Then the strong label is not reached by this route, and the label shown says which applies.

### T19
- AT-T19-1. Given conflicting member-signed commits, When detected, Then the space enters `contradicted`, sending stops, automation pauses, evidence is preserved, and owner and operator are alerted.
- AT-T19-2. Given that state, When an authorized party reinitializes without the equivocating member, Then service resumes, carrying forward only pre-fork state; and the deployment policy determines whether this was automatic.

### T20
- AT-T20-1. Given an E3 operation without `duplicate-tolerant`, When the call outcome is ambiguous (crash after call), Then the step is `outcome-unknown`, is not retried, and waits for a reconciler.
- AT-T20-2. Given a broker restored from an older backup after an E3 attempt (evidence gap), When the executor resumes, Then the attempt is not re-executed and surfaces as `outcome-unknown`.
- AT-T20-3. Given an E3 operation whose registry entry is `duplicate-tolerant` with `at-least-once`, When the outcome is ambiguous, Then it retries and reports the possible duplicate.
- AT-T20-4. Given a request for `at-least-once` on an operation not declared `duplicate-tolerant`, When configured, Then it is refused.

### T21
- AT-T21-1. Given `compact-tombstones` and one long-offline member, When others sign covering checkpoints, Then tombstones in the range stay uncompacted until that member signs.
- AT-T21-2. Given all members signed, When compaction runs, Then tombstones are reduced to sequence number and link and chain verification still succeeds.

### T22
- AT-T22-1. Given reporting enabled, When a member reports a franked message, Then the moderator can verify it (non-deniable to the moderator), and the label says reporting is enabled.
- AT-T22-2. Given a space that disabled reporting, When its label is read, Then the label says reporting is disabled (deniability kept, accountability given up). [impl note] A report attempt in such a space should return a typed denial; the PRD states only that the space may disable reporting and that the label says so (§9.4).

### T23
- AT-T23-1. Given a burned target with quoting replies, When the burn is sequenced, Then the broker performs no cascade; compliant endpoints delete managed quotes from the burn feed within the staleness gate.
- AT-T23-2. Given a mention that wakes a principal or expands the delivery audience, When sent, Then the broker sees the woken set (`wake_targets`) or the audience expansion and its timing, and the header carries no explicit mention field, so the broker does not learn that a mention caused the change (resolved from §6.8). A mention that needs no routing change adds nothing the host can attribute to it.
- AT-T23-3. Given a request chain, When the broker inspects headers, Then request lineage (hop counts, fencing) is visible but reply and mention targets remain sealed even when reuse of a file suggests a relationship.

### T24
- AT-T24-1. Given a default agent consent manifest, When inspected, Then it is held at the endpoint, its allowances have expiries and are enumerable, and no broker-enforced rule exists unless opted in (and then it is marked as disclosed to the host).
- AT-T24-2. Given an author with no opt-in for a bridge platform, When their message would be bridged, Then it is withheld (silence = withheld).

### T25
- AT-T25-1. Given an agent whose consent manifest denies "stop", When andon or cancel is issued, Then the agent is stopped regardless.
- AT-T25-2. Given a consent rule that tries to grant a right, When validated, Then it is rejected (consent only subtracts).
- AT-T25-3. Given a principal whose consent manifest objects to a declared audit duty or to removal, When the duty is exercised, Then it proceeds regardless, `rtk explain` states that it sits outside consent and that the principal's recourse is to leave, and a leave by that principal succeeds.

### T26
- AT-T26-1. Given any link API, When levels are enumerated, Then there is no host-served plaintext level and no bare-URL credential level.
- AT-T26-2. Given an L3 link creation, When it succeeds, Then a disclosure-ledger entry exists before the link is live, it has an expiry, a scope, and the gateway operator is named as a plaintext recipient.
- AT-T26-3. Given an L3 link requested for a combination §13.6 forbids (e.g. snapshot of a view-once message), When created, Then it is refused.
- AT-T26-4. Given a shortener attached, When a link is shortened, Then the label/disclosure adds the shortener as a party that sees clicks and can redirect.
- AT-T26-5. Given a reader that can neither send a header nor run local code, When it opens an L1, L2, or L3 link by bare URL, Then it learns what the link is and nothing else: no plaintext is served to it by the host or by the gateway.

### T27
- AT-T27-1. Given a bearer-class GD delegate, When it requests a right above the ceiling, Then it is refused; its token lifetime is within §3.9 bounds.
- AT-T27-2. Given a delegate able to sign, When it replays a signed request, Then the replay policy rejects it.

### T28
- AT-T28-1. Given an egress webhook registration, When approved, Then the approval text states the loss of control and a `burn-by` hint is advisory with no bound.
- AT-T28-2. Given a view-once message, When it would be delivered to an egress webhook, Then it is excluded.
- AT-T28-3. Given a delivery, When sent, Then a disclosure-ledger entry existed before sending; and a burn sequenced while bytes are in flight does not claim recall.
- AT-T28-4. Given an egress webhook approval or `rtk explain` on a delivered message, When read, Then it states that the sink keeps what it received for as long as it likes.

### T29
- AT-T29-1. Given a build without the reference gateway or naive-agent suite, When reach-class capabilities are reported, Then R0, R1, and R2 are labeled "unproven in this build" and no unqualified plug-and-play claim appears.
- AT-T29-2. Given an R1 agent requesting an operation beyond its class, When it calls the gateway, Then it receives `unsupported-for-reach-class` (resolved from §17.4).

### T30
- AT-T30-1. Given messages in two threads, When the broker's stored view is inspected, Then thread IDs and per-thread activity are visible but titles and content are not.
- AT-T30-2. Given a space configured to use one thread, When per-thread retention is requested, Then it is unavailable (policy applies space-wide).

### T31
- AT-T31-1. Given an offline member that writes a bundle, When it is imported, Then messages wait for sequencing; a message from a stale epoch yields `epoch-stale` and is re-sent.
- AT-T31-2. Given two disconnected partitions, When both attempt an MLS epoch commit, Then only one advances.
- AT-T31-3. Given an endpoint with a stale high-water mark, When it attempts an E2/E3 effect, a link creation, a declassify, or a device admission, Then each is refused; reading and drafting succeed; a partitioned-slice secret use succeeds only within the revocation-feed freshness bound.

### T32
- AT-T32-1. Given a host-confidential space, When a host-readable export is attempted, Then it is refused until a sequenced policy-generation change moves the space to a weaker label; after the export, an exposure mark exists.
- AT-T32-2. Given that space after the host-readable path is removed and an epoch advances, When the label is computed, Then it reads "host-confidential since epoch E", and the history keeps the weaker range and the mark forever.

### T33
- AT-T33-1. Given the independent journal unreachable, When an E2 or E3 attempt or an authority event is submitted, Then it fails with `journal-unavailable` and no external call is made; ordinary messages and E1 effects still succeed.
- AT-T33-2 (bench). Given W5, When run, Then attempt and authority acknowledgment latency is measured and published.

### T34
- AT-T34-1. Given a single-host, single-OS-user deployment, When the consent panel is read, Then controller separation class is CC-3 ("controller separation: none").
- AT-T34-2. Given a space requiring CC-1 or CC-2 for a right, When a CC-3 member attempts to exercise it, Then it is refused (`separation-required` per §25 F1 for human-required approvals).
- AT-T34-3. Given a FIDO-backed SSH key or OpenPGP card as controller key, When used for loosening, Then the class is CC-2.

### T35
- AT-T35-1. Given a pass-through use for an agent without the creator's `reveal-equivalent` acknowledgment, When granted, Then it is refused.
- AT-T35-2. Given any secret use, When logs, headers, journals, `explain` output and the agent context are scanned, Then the value appears in none (containment).
- AT-T35-3. Given an attempt to perform a raw `sign`/`mac`/`decrypt` over agent-supplied bytes, When requested, Then it is refused (no raw oracles).
- AT-T35-4. Given a bearer secret used by twin-gated read vs. bearer write, When the handle is inspected, Then opacity labels are "probabilistically bounded" and "conditional on reviewed non-reflection (T-DNR)" respectively.
- AT-T35-5. Given a tool with no adapter that runs pass-through, When its handle is inspected, Then it shows containment, pinning, scrubbing, and audit, carries the reveal-equivalent label, and makes no opacity claim.

### T36
- AT-T36-1. Given a notify registration, When a notice is sent, Then it carries only the fixed schema fields, is sent from the recipient's own endpoint, and is ledgered.
- AT-T36-2. Given an author without a per-platform opt-in, When a mirror bridge is attached, Then that author's messages are not mirrored.
- AT-T36-3. Given a conversation started from a bridge, When created, Then it is a bridged pair space, never direct.
- AT-T36-4. Given a typed operation from a bridged identity, When received, Then it runs only after confirmation on the principal's device or by an approver.

### T37
- AT-T37-1. Given an unknown handle and a private handle, When resolved, Then the API answers identically (no enumeration), and no "list people" endpoint exists.
- AT-T37-2. Given two principals with a pairing code, When paired, Then a direct space is created without any directory lookup.

### T38
- AT-T38-1. Given `cargo build -p rtkd --no-default-features`, When built, Then it succeeds without bridges, calls, OpenPGP, PostgreSQL, OPAQUE, Oblivious HTTP, or bound-use adapter code.
- AT-T38-2. Given a bridge enabled, When it runs, Then it runs as a separate process holding the platform credentials.

### T39
- AT-T39-1. Given a decision that requires a human, When completed through the local API without a ceremony channel, Then it returns `ceremony-required` (resolved from §21.2/§20.1).
- AT-T39-2. Given the CLI on the agent's host with no hardware authenticator, When a ceremony is attempted, Then it is labeled as made "without a separated confirmation" or refused where a space requires CC-1/CC-2.
- AT-T39-3. Given a loopback web UI served by the user's own install, When it connects, Then the session is not classified host-trusting.

### T40
- AT-T40-1. Given a call in a host-confidential space, When the forwarder's state is inspected, Then it holds no media keys and speaking activity is hidden (every participant receives every audio stream).

### T41
- AT-T41-1. Given a two-key controller set, When one key alone proposes replacing the set, Then the change takes effect only after an unvetoed objection window; a veto by the other key, a device, or the recovery signer blocks it.
- AT-T41-2. Given a mutual veto (contested), When resolved, Then only the identity authority's re-identification resolves it.
- AT-T41-3. Given a one-key controller set, When displayed, Then it is labeled as seizable by one key.
- AT-T41-4. Given a two-key controller set that lost one key, When the remaining key proposes a replacement, Then the replacement applies only after the objection window elapses unvetoed, and not before.

### T42
- AT-T42-1. Given a counted secret sealed to two custodians without slices or `sequenced`, When created, Then it is refused.
- AT-T42-2. Given a sequenced budget, When a custodian is offline, Then use is refused; with a partitioned slice, offline use succeeds within the revocation-feed bound.
- AT-T42-3. Given two custodians racing for the last sequenced use, When both reserve, Then exactly one wins; two winners make the space `contradicted`.
- AT-T42-4. Given a custodian that holds unused uses in a `partitioned` slice it no longer needs, When another custodian runs out, Then those uses stay unavailable to the other custodian until they are relayed back, and become available after the relay.

## 8. Gated / unavailable in this build

| Item | Tension | Typed refusal / label |
|---|---|---|
| Attested inference | T2 | Not provided; only "members declare" framing is offered. |
| Host-confidential for browser-only hosted users | T3 | Label *sealed*, never *host-confidential*; browser sessions excluded from host-confidential spaces. |
| Provable deletion against a hostile host | T4 | Not claimed (§8.1). |
| Sealed sender | T5 | **Dropped** (§12.8). |
| D1 isolation on some platforms (user installs) | T7 | Delegate is D2 "and the label will say so". |
| Host-confidentiality claim for open admission | T8 | Label `open-sealed`. |
| Byzantine-fault-tolerant ordering | T16 | Not provided; equivocation is verified, not enforced. |
| `long-term-confidential` without an approved hybrid suite | T17 | Fails: `unsupported-requirement` (resolved from §7.2). |
| Protection of already-captured ciphertext by upgrade | T17 | Not provided. |
| Tier C beyond listed configurations | T13 | Not supported; falls back to tier D or E; receipt is `written-to-pty`. |
| Unattended progress at Tier E | T13 | Not promised. |
| Burn on a sink / mirrored platform | T28, T36 | Not possible; `burn-by` hint advisory with no bound. |
| Plug-and-play R0 to R2 without gateway + naive-agent suite | T29 | "unproven in this build". |
| Host-served plaintext links; bare-URL credential links | T26 | Not provided. |
| Compaction with a long-offline member | T21 | Stalls. |
| Opacity for pass-through uses | T35 | Not provided; labeled reveal-equivalent, requires creator acknowledgment. |
| Raw cryptographic oracles | T35 | Do not exist. |
| E2/E3 attempts and authority events with unreachable journal | T33 | `journal-unavailable`. |
| Consent-loosening protection on CC-3 | T34 | "controller separation: none". |
| People search | T37 | Not provided. |
| Graphical frontend in the core | T39 | Not shipped; separate project. |
| Speaking activity visible in host-confidential spaces by default | T40 | Hidden by default. Calls themselves are "unproven in this build" until the media transport has a §22.4 record (resolved from §6.14). |
| Counted secret policy without a budget mode | T42 | Refused. |
| Sequenced budget offline | T42 | Refused (resolved from §5.1). |
| Stale-authority external effects | T31 | Refused (resolved from §5.1 and §23.3). |
| Any designed composition before review | T1 | Evidence status `unreviewed`; claims do not count. |
| Content for a reader that can neither send a header nor run local code | T26 | Not provided; it learns what a link is and nothing else. |
| Proof of possession for bearer-class agents that can never sign | T27 | Not improvable without giving them a key; stays bearer-class. |
| An agent refusing a stop order | T25 | Not possible (intended); the principal's recourse is to leave. |
| Recall of a webhook delivery from a sink | T28 | Not possible; the sink keeps what it received for as long as it likes. |

## 9. Dependencies & adopted components

Named in §24: MLS, TLS, Biscuit, KEYTRANS, `age`, OpenPGP, OPAQUE, SFrame, Oblivious HTTP, franking constructions (T1); SRI (as an insufficient mechanism, T3); WebSocket framing, ACME, OpenPGP, password hashing, PAKEs, database engines (T10); PostgreSQL with synchronous standbys and row-lock fencing (T11, T38); hybrid post-quantum suites (T17); hardware keys, OpenPGP cards, FIDO-backed SSH keys (T34); WASM (T9).

Resolved crate choices from §22.6, §16.7, §25: OpenMLS (MLS), rustls with aws-lc-rs or ring (TLS 1.3), biscuit-auth (Biscuit), rage or another maintained `age` implementation, rPGP (`pgp` crate), opaque-ke (OPAQUE), a CFRG balanced PAKE (CPace per §25 D1), Oblivious HTTP (RFC 9458) implementation, SFrame (RFC 9605) via `str0m` media plane in `rtk-calls` (§25 B4), wasmi default and Wasmtime option (§16.7), tokio, hyper, tungstenite family, rusqlite and tokio-postgres, openraft (cluster leases), Argon2id (RFC 9106) via RustCrypto, `zeroize`/`secrecy`, Standard Webhooks, CloudEvents, RFC 9421, webauthn-rs, an ACME client crate, cargo-deny, cargo-vet, cargo-auditable, ML-KEM hybrid MLS ciphersuite per IETF MLS PQ work (§7.2), PostgreSQL 17+ with Patroni (§25 C3), shlink as the reference shortener (§25 E5).

## 10. Cross-references

| Tension | Depends on | How |
|---|---|---|
| T1 | P4, P16, §22.3 | Review gate and adopt list. |
| T2 | §3.4, §7.5, §7.11 | Two inventories; declarations; credential proxy placement. |
| T3 | §7.8, §13.10, §3.4 path 3 | Release trust; pastes; host-trusting sessions. |
| T4 | §8.1, §8.3 to §8.6 | Burn semantics and precedence. |
| T5 | §6.4, §7.9, §9.4, §11.2, §11.4, §12.8, §6.11, §6.13 | Typed ops; franking; wake; sealed sender; locks; registers. |
| T6 | §7.9, §7.11 | Projections, per-object keys, custodian envelopes. |
| T7 | §12.5, §17.5 | Delegate classes, platform isolation table. |
| T8 | §13.2, §3.4, §3.5 | Join policy, open-sealed. |
| T9 | §16 | Extension threat model. |
| T10 | §22.2, §22.8, P16 | Risk metric, doctrine. |
| T11 | §15.1, §15.3, §15.4 | Concurrency, workloads, deterministic domain. |
| T12 | §23, §3.9 | Evidence and negotiation. |
| T13 | §17.1, §14.6, §25 E2 | Tiers and tested lists. |
| T14 | §4.6, §4.11 | Recovery; OPAQUE. |
| T15 | §12.1, §12.2 | Authority intersection; role edits. |
| T16 | §18, §18.5, §7.11 | Succession; byzantine detection; sequenced budgets. |
| T17 | §7.2 | Profiles. |
| T18 | §4.3, §6.11, §13.9 | Admission; direct spaces; pairing. |
| T19 | §7.7 | Verification states. |
| T20 | §10.2, §10.3, §19 | Effect classes; evidence gap. |
| T21 | §8.6 | Tombstones and compaction. |
| T22 | §9.4 | Franking. |
| T23 | §6.7, §6.8, §6.12, §6.13, §8.5 | Sealed structure; burn feed. |
| T24 | §12.9, §25 F3 | Consent manifest and defaults. |
| T25 | §12.9, §14.5 | Consent scope; andon. |
| T26 | §13.4 to §13.7 | Link levels, verdicts, shorteners. |
| T27 | §17.4, §4.9 | Bearer delegates; holder-bound signatures. |
| T28 | §17.3, §7.10 | Webhooks; disclosure ledger. |
| T29 | §17.4, §25 B2, §25 E2 | Reach classes; reference gateway; tested lists. |
| T30 | §6.3 | Public header (thread ID). |
| T31 | §5.1, §18 | Offline and sequencing. |
| T32 | §3.5 | Label history. |
| T33 | §10.3, §19, §15.3 W5 | Journals and measurement. |
| T34 | §12.9, §4.11, §25 F1 | Controller classes, floors. |
| T35 | §7.11 | Secrets machinery and residual list. |
| T36 | §17.6 | Bridges. |
| T37 | §13.9, P14 | Handles, pairing, listing. |
| T38 | §17.5, §22.8, §23.3 | Process split; feature combos. |
| T39 | §17.5, §20, §20.1, §25 B3 | Frontend, ceremonies. |
| T40 | §6.14, §25 B4 | Calls. |
| T41 | §12.9 | Controller sets. |
| T42 | §7.11, §6.13 | Budget modes; spend registers. |

## 11. Implementation notes

- [impl note] §24 is a cross-cutting acceptance layer: implement no new subsystem for it, but add a `tensions` acceptance suite in the rehearsal harness (`rtk-harness`) that runs the AT-T* scenarios above against a real `rtkd` + broker pair, with SQLite and PostgreSQL backends as parameter classes.
- [impl note] Label computation (T2, T3, T8, T18, T32, T36) belongs in the deterministic core (`rtk-core::label`) as a pure function over (admission policy, roster provenance, standing paths, KT state, release trust, history). Make history and exposure marks an append-only type with no delete method.
- [impl note] `journal-unavailable` (T33) and `outcome-unknown` (T20) should be variants of a single `EffectOutcome` enum in `rtk-proto`, with the E3 stance (`AtMostOnce`, `AtLeastOnce { duplicate_tolerant: true }`) encoded so `AtLeastOnce` cannot be constructed for a non-duplicate-tolerant registry entry.
- [impl note] Tier C (`rtk-adapters::pty`) receipts: make `WrittenToPty` the only receipt constructor the PTY wrapper module can produce.
- [impl note] Delegate class (T7) and CC class (T34) must be computed from the platform table (`rtkd::platform`) and never from configuration intent; expose them in `rtk explain`.
- [impl note] Feature gating (T38): workspace with `rtk-bridge-*`, `rtk-calls`, `rtk-store-postgres`, `rtk-openpgp`, `rtk-opaque`, `rtk-ohttp`, `rtk-adapter-*` crates; a CI job builds `rtkd` with no optional features.
- [impl note] Risk concentrates in: label correctness under history (T32), E3 at-most-once across restore (T20/T33), sequenced-budget equivocation detection (T16/T42), Tier C fail-closed recognition (T13), and keeping secret values out of every surface (T35). These deserve whole-path harness scenarios with fault injection rather than unit tests.
- [impl note] Open tensions requiring measurement (T11 W2/W7, T33 W5, T40 bandwidth) should produce benchmark records in the evidence manifest per build and configuration, not pass/fail gates on the build.
