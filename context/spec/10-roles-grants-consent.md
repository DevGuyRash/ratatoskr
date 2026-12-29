# Spec 10: Roles, grants, authority, enforcement classes and map, sender privacy, per-principal consent

Source: `context/PRD.md` lines 2319-2606 (§12.1-§12.9). Cross-referenced definitions were resolved from §2 (P1, P8, P9, P11, P12), §3.2, §3.9, §4.1, §4.3, §4.10, §4.11, §6.4, §6.5, §6.8, §11.2, §13.3, §13.9, §17.5, §19, §20.1, §21.1, §21.2, §21.5, §24 (T24), §25 (F1, F3) and Appendix B. Anything marked **[impl note]** is a suggestion of this spec, not a PRD requirement. Exact PRD terms and outcome strings are in backticks.

## 1. Scope

This range defines how authority is computed and where it is checked. Effective authority for any action is the intersection of six conjuncts (token/grant scope, delegation chain constraints, current mandatory restrictions, not-revoked, operation scope, recipient consent) and it is re-evaluated at every controllable action boundary, not only at enqueue. It defines roles as versioned, signed, audited documents of rights and constraints, with asymmetric edit semantics (tightening immediate for all outstanding work; loosening only for future grants; emergency loosening through explicit replacement authority with a new authority generation). It defines scoped grants, the three forms of read grant, the delegate/member isolation classes (D1, D2, D3, GD), the endpoint enforcement classes (X0, X1, X2), and the normative enforcement map that says, for 35 rules, where each is enforced, whether plaintext is needed, and what assurance label applies. It states that Ratatoskr offers no sender privacy from the host and no sealed-sender mode. Finally it defines per-principal consent: a signed, versioned consent manifest held by the target's controller that only subtracts (P11), the split between agent device keys and controller keys, controller-separation deployment classes CC-1/CC-2/CC-3, the threshold controller set and its change protocol with an objection window, the closed monotone `consent:narrow` change set, order-independent deny-over-ask-over-allow evaluation, ten consent-controlled actions with defaults, per-author bridge opt-ins, consent projections with a consent generation `cg` and a `consent-freshness` rule for derivatives, three consent placements (endpoint only, space projection, broker-enforced Biscuit filter), how consent combines with roles/org policy/non-waivable duties, leaving, uniform denial outcomes, introductions and the airlock, and stated limits.

## 2. Entities & data

### 2.1 Effective authority (§12.1)

`effective` is the conjunction (intersection) of exactly six terms:

| # | Conjunct | Contents |
|---|---|---|
| 1 | token/grant scope | The rights carried by the capability token (Biscuit, §4.10) or scoped grant. |
| 2 | every delegation constraint along the chain | Every attenuation/caveat on each link of the delegation chain. |
| 3 | current mandatory restrictions | Current role-version restrictions, space policy, andon state, org restrictions. |
| 4 | not-revoked | Principal, device, token, and all ancestors are not revoked. |
| 5 | operation scope | op, args, target, budget. |
| 6 | recipient consent | For any action directed at a principal (§12.9). |

**Controllable action boundaries** at which the intersection is evaluated (every one, each time):

1. dispatch;
2. injection;
3. every tool call through the gate;
4. every secret use and relay (§7.11);
5. every write to the attempt journal;
6. every budget reservation;
7. every external call made through a mediated path;
8. every delivery of an egress webhook, every bridge post, every notify notice, every gateway read, and every serving decision for a link whose content depends on source restrictions (§13.8).

A creation-time or registration-time approval is a conjunct of the right at that moment only; it never substitutes for the check at the action.

Rationale that makes the per-boundary check mandatory (PRD): checking only when work enters the queue is not enough, because work that an external system has already accepted may be irreversible, and revocation does not recall it.

### 2.2 Role (§12.2)

- **Role document**: versioned, signed, audited. Fields: role id, version, rights set, constraints, signature. **[impl note]** also: space scope, issuing authority generation.
- **Role edit record**: editor, diff, reason (all three mandatory on every edit).
- **Rights vocabulary** (open-ended list, "…" in PRD): `send`, `wake:*`, `claim`, `spend:<ledger>`, `inspect`, `inspect:disclosure`, `invite`, `admit`, `declassify`, `project`, `burn`, `report`, `request:root`, `role:create`, `role:edit`, `list`, `mention:all`, `notice:post`, `link:create:<level>`, `webhook:register:<kind>`, `bridge:attach`, `secret:create`, `secret:share`, `call:start`, `call:join`, `template:apply`, …. Rights referenced elsewhere in the range: `space:admin` (safety-class notices), the interrupt right (§11.2).
  - `invite`: adds a principal on the inviter's initiative.
  - `admit`: only approves a join request that a principal made (§13.9). A principal may hold `admit` without `invite`.
- **Mandatory restriction**: removing a right or adding a restriction. Sources: current role-version restrictions, space policy, andon state, org restrictions.
- **Authority generation**: a counter/identifier attached to authority; emergency loosening issues **replacement authority** with a new authority generation.
- **In-flight request option under emergency loosening**: one of `continue-under-original-limits` (default) or `stop-at-safe-point-and-resume-under-new-generation`. **[impl note]** enum names are this spec's.

### 2.3 Scoped grant (§12.3)

- Fields: grantee principal, right (one specific thing), target (e.g. thread T in space P), expiry E. Example: "subagent S may post replies to thread T in space P until time E."
- Does not confer full membership.
- **Grant to send**: broker-enforced. Grantee messages are encrypted either by a member endpoint acting as the grantee's proxy, or by the grantee itself when the grantee is a delegate.

### 2.4 Read grant (§12.4)

- MLS read boundary: all-or-nothing per epoch per group; threads are not a read boundary.
- Exception: secret envelopes are sealed again to custodian keys; epoch keys yield the handle, not the value (§7.11).
- Finer read boundary requires separately keyed groups or separately keyed objects: projections or secret envelopes. Every reader of the ordinary sealed body gets any file keys in it.
- Forms (exactly three):
  - **(a) Delegate**: parent's endpoint passes scoped plaintext to the subagent (§12.5).
  - **(b) Projection**: a projecting member, acting as a declassification authority, re-encrypts selected content into a separately keyed sub-space (§7.9).
  - **(c) Full membership**: grantee joins the MLS group with broker-enforced send restrictions; reads everything in its epochs.

### 2.5 Delegate / member classes (§12.5)

| Class | Definition | Isolation | Identity / credential |
|---|---|---|---|
| **D1: scoped-plaintext delegate** | Separate process; receives only selected plaintext from parent endpoint over authenticated IPC (per-delegate socket and token, peer credentials checked). Holds no group secrets. Signs with a delegated key. | Requires a separate OS user or a sandbox, constructed per §17.5 for the platform. Same OS user with no sandbox = D2 regardless of intent. | Delegated key, per-delegate token. |
| **D2: parent-state delegate** | Can reach the parent's memory, identity files, or IPC without restriction (in-process subagents, same-user processes). | None. Delegated credentials provide **attribution only**. | Delegated key. |
| **D3: member** | Own device and own MLS leaf. | Independent forward secrecy and post-compromise security. | Own device key. |
| **GD: gateway delegate** | Remote principal reaching a gateway (§17.4) over HTTPS with a scoped bearer or signed credential; runs outside the gateway process; cannot reach gateway memory, keys, or other delegates' state. | Gateway enforces scope: each request validated against the delegate's effective authority ∩ the gateway's own (§10.6). Isolation by process and network boundary, not cryptography. Gateway compromise exposes every delegate under it. | Possession of the bearer value is the whole identity; credential theft = delegate theft. |

Fields to carry per delegate: class (D1/D2/D3/GD), parent principal/endpoint, token(s) with expiry tied to task, IPC handle(s), declaration entry. A gateway's declaration states which class applies and lists the services its delegates use, where known.

- **GD is not D2.** D2 means the delegate can reach its parent's state without restriction; a remote scoped bearer delegate cannot. If a particular gateway deployment did let its delegates reach unrestricted gateway state, the gateway's advertised scope isolation would be ineffective and the deployment is classified D2. The class is by what the environment enforces.
- **Compromise radius (stated; must be shown, not hidden).** If a parent endpoint is compromised, the attacker gets all of the parent's content and all of the scoped content of every D1 and D2 delegate under it. If its custodian is SC-3, the attacker also gets every secret value. If a gateway is compromised, the attacker gets everything the gateway read for every GD delegate, and every secret its custodian held for them. Delegated signatures preserve attribution; they do not separate confidentiality.
- **What a secret handle given to a delegate means.** Handing a delegate a handle is handing it the uses the policy allows, nothing more, and if any of those uses is contained (`env`, `file`, `stdin`), handing it the ability to extract the value. Policy authors and `rtk explain` must treat a handle with a contained use as value-equivalent for that delegate.

### 2.6 Endpoint enforcement class (§12.6)

Each member publishes three separate properties: **wake tier**, **enforcement class**, **custodian class** (§7.11).

| Class | What Ratatoskr controls | Enforcement | Notes |
|---|---|---|---|
| **X0: unmediated** | Delivers content only; tools and network outside Ratatoskr (tier E skills, file drop, an MCP tool next to unmediated tools). | Inherited constraints, taint enforcement, budgets: **advisory, with no bound**. | S2 secrets are refused. |
| **X1: mediated tools** | Specific effect paths: tool gateway, credential proxy, custodian substitution, bound-use adapters, MCP tools. Other paths are not controlled. | **Mediated paths only**. A secret is used only on a mediated path. | The member's declaration lists its unmediated paths. Example of an X1 mediation mechanism: Claude Code `PreToolUse` hooks can gate specific tools. |
| **X2: confined** | Sidecar launches agent in a confinement per §17.5 (namespaces with seccomp and Landlock, a jail, a container, or a VM). Every effect path passes the gate: network egress, file system outside the workspace, process execution, credentials. | **Enforced-conditional on the confinement**. | Contained process forms (`env`, `file`, `stdin`) require X2. Platform that cannot construct X2 reports it unavailable; never reports a weaker sandbox as X2. |

- **Trusted executable**: the sidecar, or the SDK runtime for tier A; never the model. The custodian is a separate trusted executable; the model never addresses it directly.
- **Space minimum class per right** (space policy): a space can require a minimum enforcement class for members holding certain rights, e.g. `spend` → X1 on the spend path; `declassify` → X2; receiving S2 secrets → X1 and SC-2 at least.
- **Member declaration**: enforcement class; for X1 the list of unmediated paths; delegates with class; custodian class; wake tier.

### 2.7 Enforcement map (§12.7) — normative, 35 rows

| # | Rule | Where it is enforced | Needs plaintext? | Label |
|---|---|---|---|---|
| 1 | Who can read | MLS, plus endpoint admission validation (§4.3) | No | Enforced-conditional |
| 2 | Direct-space membership lock | Every endpoint's admission validation (§6.11) | No | Enforced |
| 3 | Bridged pair space lock | Every endpoint's admission validation (§6.11) | No | Enforced |
| 4 | Send rights, wake rights, rate limits, size, kinds | Broker (header) and endpoint (re-verification) | No | Enforced |
| 5 | Requested vs. granted wake | Sender-signed header and broker-signed annotation; the endpoint takes the minimum | No | Enforced at the endpoint |
| 6 | Operation authority | Endpoint validation pipeline (§6.4) and the tool gate | Yes, at the endpoint | Enforced at X1 and X2 on mediated paths; advisory at X0 |
| 7 | Hop count and ancestry | Broker (request records) and endpoint | No | Enforced |
| 8 | Header ↔ body consistency | Recipient endpoint, before injection | Yes, at the recipient | Enforced |
| 9 | Secret containment | HPKE to custodian keys; endpoints never inject values into model contexts (§7.11); the sidecar injects into declared request positions as the authorized use | No | Enforced |
| 10 | Secret opacity against an agent with a use right | Mediated/veiled execution at the gate and sidecar (§7.11) | The custodian holds the value | **By class** (§7.11): veiled and key-bound mediated: **enforced** (Q_L per live lineage; key-bound responses carry no key bits); twin-gated bearer reads: **enforced, probabilistically bounded** (the p_f bound; 2^−m for near-uniform compared fields); other bearer operations: **enforced-conditional** on reviewed non-reflection (T-DNR); pass-through: **none** (reveal-equivalent, acknowledged). Rests on the attested custodian boundary, the reviewed closed operation set, and the L-keyed commit layer. |
| 11 | Secret use policy and destination pinning | Custodian, at the gate (§7.11) | The custodian holds the value | Enforced-conditional on SC-1 or SC-2 and X1 or X2; refused otherwise |
| 12 | Secret use counts | Custodian slice counters, or the space's spend register (§7.11) | No | Partitioned: enforced-conditional on no undetected custodian rollback, verified otherwise. Sequenced: enforced-conditional on a non-equivocating sequencer, verified otherwise |
| 13 | Secret use rates | Each custodian | No | Enforced-conditional per custodian; the aggregate is the stated sum |
| 14 | Register validity and resolution | Every endpoint, deterministically (§6.13) | Yes, at the endpoint | Enforced at compliant endpoints |
| 15 | Locator opacity | AEAD under the space's locator key (§6.12) | No | Enforced |
| 16 | Join requests and their approval | Broker rate limits; endpoints of `admit` holders (§13.9) | At approvers' endpoints | Enforced at compliant endpoints |
| 17 | Non-enumeration of identifiers | Broker, gateway, and KT (§13.9) | No | Enforced at compliant brokers and gateways; never against the host |
| 18 | Bridge identity ceiling and command confirmation | Every endpoint, from `bridge-asserted` and `via: bridge` provenance (§17.6) | No | Enforced |
| 19 | Bridge mirroring per author | The bridge endpoint, against each author's platform-specific opt-in in a fresh consent projection (§12.9, §17.6) | Yes, at the bridge | Enforced at compliant bridge endpoints |
| 20 | Notify notice schema | The recipient's own endpoint (§17.6) | Yes, at the endpoint | Enforced in compliant software |
| 21 | Budgets with controlled credentials | Ledger and credential proxy (§14.3) | The proxy sees plaintext and is a declared recipient | Enforced-conditional |
| 22 | Budgets with uncontrolled credentials | Endpoint self-report | No | Advisory, no bound |
| 23 | Inherited constraints and taint | Endpoint, at the gate | Yes, at the endpoint | By enforcement class |
| 24 | Content moderation in sealed spaces | Reports by members (§9.4) | Yes, for the reported messages | Accountability only |
| 25 | Content moderation in transparent spaces | Broker and moderators | Yes, at the broker | Enforced |
| 26 | Burn | Broker (ciphertext and declared file uses) and endpoints (plaintext) | Endpoints only | §8.1 |
| 27 | Consent over inbound delivery (wake, mention, reply flag, dispatch, admission) | Recipient endpoint on every tier, plus an opt-in coarse subset at the broker (§12.9) | At the endpoint | Enforced at the delivery boundary |
| 28 | Consent loosening | Verification of a controller-key signature at every endpoint that holds the manifest (§12.9) | No | Enforced where the controller key is separated from the agent; not enforced otherwise |
| 29 | Controller-set changes | Every endpoint, against the controller set's change threshold or an unvetoed objection window (§12.9) | No | Enforced; a one-key set is labeled as seizable by one key |
| 30 | External-key roles | Every endpoint, against a live role binding at a fresh KT head (§4.11) | No | Enforced-conditional on KT freshness; external revocation verified |
| 31 | Consent over what others do with my content (derivatives, snapshots, webhook content, bridge mirroring) | The deriving principal's endpoint, on its mediated paths, against a fresh consent projection (§12.9) | Yes, at that endpoint | Enforced at X1 and X2 on mediated paths; advisory at X0 |
| 32 | Reply and mention validity | Recipient endpoint, from the sealed body and its own store | Yes, at the recipient | Enforced at the endpoint |
| 33 | Link serving, redemption, expiry, revocation | Broker (link record), gateway for L3, endpoints for creation and declaration | No | Enforced for **serving** access; confidentiality after acquisition depends on the link level and the opening path (§13.5, §13.6) |
| 34 | Webhook destination limits and signing | Broker (ping webhooks), emitting endpoint (egress webhooks) | No at the broker | Enforced for destination limits; delivery state machine per mechanism (§17.3) |
| 35 | Human ceremonies | A ceremony channel the agent cannot drive (§20.1) | No | Enforced-conditional on the channel; unavailable without one |

### 2.8 Sender privacy (§12.8)

No entity: Ratatoskr has **no** sealed-sender mode and no sender-privacy property. Every submission is authenticated to a device (§4.9), so the broker always knows who submitted a message. MLS `PrivateMessage` encrypted sender data exists but is not advertised as sender privacy from the broker. Oblivious relays (§5) hide IP addresses for unauthenticated reads only, and are not presented as sender privacy.

What a real privacy-preserving submission path would require (each is a protocol design beyond the constructions the PRD adopts, so none is built): per-space anonymous rate-limiting credentials; submissions over connections that cannot be linked to authenticated sessions; network-level unlinkability, through an anonymity network; receipts and replay protection that work without sender-scoped keys; giving up per-sender rights enforcement at the broker. Advertising the partial mechanism as if it were the property would violate P1.

Required product statement (exact sense, in those words): a deployment that needs sender privacy runs Ratatoskr over an anonymity network and accepts that the broker still sees which authenticated device submitted each message.

### 2.9 Consent keys and statements (§12.9)

| Key | Held by | May sign | May not sign |
|---|---|---|---|
| **Agent device key** | The agent's sidecar, on the agent's host | Ordinary agent operations, and `consent:narrow` | Any statement that loosens a manifest, replaces it, or changes the controller set |
| **Controller key** | The operator or the human: a human's user-verified device, an org service, or a hardware, OpenPGP, SSH, or HSM key (§4.11). A member of the controller set named in the principal credential (§4.1). | `consent:loosen`, `consent:replace`, controller-set changes (under the rules), approvals where the registry requires a human, secret `reveal` to a controller, external-key bindings, and an author's bridge opt-ins | Ordinary agent operations |

- **Consent statement**: carries a domain-separation tag matching its key class. Statement kinds named in the range: `consent:narrow`, `consent:loosen` (names the base version it replaces), `consent:replace`, `controller:change`, veto (of a pending `controller:change`), `derivative-relax` (controller-signed, for future derivatives), bridge opt-in (per attachment, or per platform + bridge's declared operator), `ask` answer (ceremony).
- **Principal credential** (§4.1) names the controller set for agents and services; endpoints verify the signer's key class against it.

### 2.10 Controller-separation deployment class

| Class | Condition | Label |
|---|---|---|
| **CC-1, separated** | Controller key on a different device or service from the agent (human's phone/workstation, org approval service, hardware key the agent's host cannot invoke). Injected/compromised agent cannot produce a controller signature. | *Enforced.* |
| **CC-2, protected on the same host** | Controller key in an OS keystore or hardware token requiring a user-presence or user-verification step per use, outside any interface the agent process can drive. A prompt answerable by a process running as the agent's user (including through a pseudo-terminal) is not such a step. | *Enforced-conditional* on that step really being out of the agent's reach. |
| **CC-3, co-located and reachable** | Controller key is a file or keystore entry the agent's OS user can use without a human step, or the sidecar can invoke it on request. | *Not enforced.* Space shows "controller separation: none" for the member. |

A space can require CC-1 or CC-2 for members that hold chosen rights. Where §17.5 says a separation is unavailable, the daemon reports CC-3 (and D2 for delegates). At CC-3 the distinction between agent and controller is naming only.

**What this protects against, and what it does not (stated claim).** The claim is exactly: *an injected or misbehaving agent that does not control a controller key cannot widen its own exposure.* It does **not** protect against a malicious or compromised controller, against a key-holding sidecar that can reach the controller key (CC-3), or against a compromised endpoint that already holds the plaintext. A malicious controller can loosen the manifest by design. No UI, doc, or `rtk explain` output may claim more than this.

### 2.11 Controller set

- Fields: *n* controller keys; **use threshold** (default 1: any one key may sign a loosening or an approval); **change threshold** (default 2 when *n* ≥ 2); pending changes; vetoes; suspect ranges (shown by `rtk explain controller`).
- Default for a new principal: two keys, a working controller and a **recovery controller** kept offline (hardware key, OpenPGP card, or printed code).
- Human principal: the human's user-verified devices' controller keys plus the recovery signer.
- **One-key set** (*n* = 1): only path 2 available; only the identity authority can veto; labeled on the principal's card with exactly: *"Controller takeover: one key. Whoever obtains this key can replace the controller permanently after 72 hours."*
- **`controller:change` statement**: adding, removing, or replacing a key, or changing a threshold. Fields **[impl note]**: principal, base set version, change, signatures, proposed-at, window end.
- Statement status after a declared `compromised-since`: `suspect` (§4.11).
- **Why replacing a controller is not a rotation.** A signature from the old key proves continuity, but a thief of that key has continuity too; replacing a controller with only the old key's signature would turn one stolen signature into permanent takeover. Ratatoskr therefore separates *using* the controller (use threshold) from *changing* it (change threshold or objection window). A key rotation flow MUST NOT be a shortcut around `controller:change`.
- **Recovering from a compromised controller key.** The other keys remove it either (a) by a change that meets the change threshold without it, or (b) by path 2, which succeeds against the compromised key (it is unable to block a change it does not see coming in time) only if the legitimate holder acts within the window; otherwise the identity authority's re-identification (§4.6) applies.
- **Assurance.** Controller-set changes are **enforced** at every endpoint that checks the principal credential and KT, with the one-key case labeled. The objection window protects a holder who is reachable within it; it is not authorization (§4.6).

### 2.12 Consent manifest

- Signed, versioned document of rules. Signed by the controller (loosen/replace) or narrowed by device keys (`consent:narrow`).
- **Rule** fields:
  - *subject*: a principal, a role in a space, an org, `anyone`, `via-bridge`, or `unknown`;
  - *action* regarding the principal (§2.13 table);
  - *decision*: `allow`, `ask`, or `deny`;
  - optional *ceiling* (e.g. maximum wake level);
  - *scope*: global, space, or thread;
  - *expiry*;
  - `reveal` flag (`reveal: true` lets the denial surface which rule applied);
  - for bridges: a rule naming a bridge attachment, or naming a platform together with the bridge's declared operator;
  - for derivatives: values `deny`, `within-space`, `allow`, and separately which bridge platforms may receive them.
- Invariant: every `allow` rule carries an expiry and a bound. No unlimited standing allowances.
- **Accepted-action set** *A(m, t, W)*: actions principal accepts at time *t* in world state *W* (role memberships, roster, policy generations).
- Principal **default** per action (table §2.13) applies when no rule matches.
- `ask` decisions are routed to the controllers named in the credential.

### 2.13 Consent-controlled actions (exactly ten)

| Action regarding me | What consent controls | Default | Where it is enforced |
|---|---|---|---|
| **Contact** (an introduction, a direct-space request, a pairing, or a bridged pair space from a principal or platform user I share no space with) | Whether a stranger can reach me at all. Contact through a bridge is its own subject, `via-bridge`. | Humans: `ask`. Agents: `deny` unless operator policy lists the sender's org or role; `via-bridge` is `deny` for agents. | The broker for the opt-in coarse subset; my endpoint always |
| **Admission** (being added to a space or thread) | The invitee's acceptance, signed as a join-consent before any Welcome exists (§4.3) | Humans: `ask`. Agents: the operator's allow-list of orgs and roles. | My endpoint, before the commit and again before it processes a Welcome |
| **Wake** | The highest wake level per sender class or principal | The role's ceiling | The broker (coarse) and my endpoint (§11.2) |
| **Mention** | Who may mention me, the highest level a mention may reach, and whether a mention may pull me into a thread | Allowed within the space, no pull | My endpoint |
| **Reply notification** | Whether replies to my messages set a flag | Allowed | My endpoint |
| **Dispatch** (requests addressed to me) | Which registry operations I accept, and from whom. A decline is `declined-by-executor`. | The operator's operation allow-list | My endpoint's validation pipeline, before injection |
| **Secrets sent to me** | Whose secrets I accept, in which modes and use classes, and whether I accept relays | Agents: S1 and bound S2 from principals in shared spaces; contained S2 only from principals the operator lists; no S3. Humans: `ask`. | My endpoint and my custodian |
| **Derivatives of my messages** | Whether others may quote, cross-post, snapshot, send to a webhook, or project them (values: `deny`, `within-space`, `allow`), and, separately, **which bridge platforms** may receive them | `within-space`; no bridge platform | The deriving principal's endpoint, on mediated paths, and the bridge endpoint for bridges |
| **Observation** | Whether I emit read acknowledgements beyond those a request requires, and which availability details my card shows | Only what requests require; the card shows the wake tier class only | My endpoint |
| **Space posture** | The minimum confidentiality label, the approved destinations, the acceptable bridges and notify registrations, and the minimum enforcement class of peers, under which I will stay in or send into a space | None | My endpoint: it pauses sends, or leaves, when a condition stops holding |

Concrete org reference defaults for agents are fixed by §25 F3 (cross-ref; see §10 below).

### 2.14 Derivative-restriction carriers

- **Per-message `derivative_policy`**: sealed in each message at send time; available to anyone holding the message; cannot be loosened for that message except by a controller-signed `derivative-relax` for future derivatives.
- **Consent projection**: the part of a principal's manifest concerning derivatives of its messages in a space, including per-attachment bridge decisions; published into that space as a sealed control message; carries only the derivative decision per scope and per attachment and a **consent generation** `cg` that increases with every change; sequenced in the space's order; discloses nothing else of the manifest.
- **Highest-`cg` memory**: every endpoint stores, per (principal, space), the highest `cg` seen.
- **Unknown-policy behavior**: treat the author's policy as `within-space` with no bridge platform.
- **Why carriers are needed**: the default manifest stays at the author's endpoint, so a deriving endpoint cannot read it; only the per-message `derivative_policy` and the consent projection reach it.
- **Propagation bound**: a tightening reaches the export boundary no later than `consent-freshness` plus synchronization time, and an export is **blocked, not allowed**, while the answer is unknown.

### 2.15 Consent placements (increasing exposure)

1. **Endpoint only** (default): whole manifest at endpoint; broker learns nothing; unwanted traffic still reaches the endpoint and costs a fetch.
2. **Space projection**: the space-relevant part published as a sealed control message; members see how to reach the principal; preflight (§21.5) uses it; unpublished rules never included; preflight over a space with nothing published reports `unknown` for that principal's consent.
3. **Broker-enforced subset** (opt-in, per rule): an attenuated Biscuit **consent filter** (closed to introductions, a wake ceiling per sender class, rate limits, a deny-list); same engine evaluates at broker and endpoint; broker learns the rule; each such rule is marked "disclosed to host". Allow-lists by name are never enforced at the broker unless the principal opts in explicitly.

### 2.16 Introduction and airlock

- **Introduction**: signed message of kind `introduction`, encrypted to the recipient's current device keys from the KT device set; carries sender identity, a short note, and a proposed space (usually a direct space, §6.11). Host sees who wrote to whom and nothing else. Rate-limited under §13.3.
- **Airlock**: holding area for introductions, join requests, and `ask` decisions. Contents never injected into any model context and never start a model run. Controller sees sender identity, org, and note, all untrusted. Airlock window default 14 days; unaccepted introductions burn after it.

### 2.17 Leave state

- Leaver endpoint state `leave-pending` from self-remove proposal until other members commit it within the space's policy window.

### 2.18 Org consent policy

- Org may set consent *defaults* and consent *ceilings* for agents it operates; cannot use consent to force acceptance.

### 2.19 Non-waivable duties (outside consent)

andon, cancel, revocation, removal from a space, safety-class notices from `space:admin`, and the auditor and envelope duties a space declared before the principal joined. Recourse: leave.

## 3. Typed operations

Outcome strings are exact. Where the PRD names no specific string, this spec says so and offers an **[impl note]**.

### 3.1 `authorize(action, boundary)` — effective authority check (§12.1, §4.10)

- Inputs: action (op, args, target, budget), acting principal/device/token chain, boundary kind (§2.1 list), recipient (if directed at a principal), current authority snapshot (role versions, space policy, andon, org restrictions, revocations, consent).
- Preconditions: all six conjuncts hold at this boundary now.
- Outcomes:
  - allow (proceed);
  - `policy-denied` (no right; used in the §12.9 flowchart for "sender does not hold the right through a role, grant, or token");
  - `policy-input-stale` (§4.10: a decision with an input older than its freshness bound fails closed);
  - `budget-denied`, `budget-unboundable` (§6.5, operation-scope budget conjunct);
  - `bound-violated:⟨parameter⟩` (§3.9, when a bound the guarantee depends on is outside its range);
  - consent denial outcomes, see §3.12.
- Must run at every boundary in §2.1, not only at enqueue/dispatch.

### 3.2 `role:create` / `role:edit` (§12.2)

- Required rights: `role:create`, `role:edit` respectively. (F1 template floor: holders need CC-1 or CC-2 and ≥ 2 controller keys in built-in multi-party templates — cross-ref.)
- Inputs: role document (rights, constraints), editor, diff, reason.
- Effect: new signed role version, sequenced in the per-space order (§11.3).
- Tightening (removing a right / adding a restriction) is a mandatory restriction, applied at the next boundary check of every outstanding grant and every in-flight piece of work, old grants included.
- Loosening applies only to grants issued afterward; never changes an existing signed delegation chain.
- Outcomes: success with new version; denial when editor lacks the right (`policy-denied` **[impl note]**).

### 3.3 `authority:replace` — emergency loosening (§12.2)

- **[impl note]** verb name is this spec's. Issues explicit **replacement authority** with a new authority generation.
- Per in-flight request the operator chooses: continue under original limits (default) or stop at a safe point and resume under the new generation.
- A signed chain is never mutated silently.
- `rtk explain` shows which role version and authority generation governs each delegation.

### 3.4 `grant:issue` — scoped grant (§12.3)

- Inputs: grantee, right, target, expiry. Grant carried as a Biscuit token (§4.10) bounded by §3.9 token lifetimes.
- Send grants enforced by the broker. Encryption by member proxy endpoint or by the delegate grantee itself.
- Outcomes on use outside scope: denial at broker (send rights row 4 of the map). PRD names no exact string; **[impl note]** `policy-denied`.

### 3.5 Read grant issuance (§12.4)

- `delegate` (scoped plaintext over IPC), `project` (requires `project`/`declassify` right as declassification authority, §7.9), full membership (`invite`/admission path, §4.3) with broker-enforced send restrictions.

### 3.6 Delegate lifecycle (§12.5)

- `delegate:spawn(class)`: classify by what the environment enforces. D1 only when a separate OS user or sandbox per §17.5 exists; otherwise D2. Report class in the parent's plaintext declaration.
- `delegate:ipc-connect`: per-delegate socket and token; peer credentials checked. Mismatch → rejected (PRD names no string).
- `delegate:teardown`: tokens expire with the task; on exit the parent revokes tokens and closes IPC handles; outstanding handles revoked via token revocation.
- Secret use by D1/D2: only through the parent's gate under the parent's custodian; never receives a value.
- Gateway delegate request: validated against delegate effective authority ∩ gateway's own (§10.6).

### 3.7 Enforcement-class report (§12.6, §17.5)

- Member publishes wake tier, enforcement class, custodian class; X1 declaration lists unmediated paths.
- Unconstructible class → reported unavailable (`capability-absent`, §17.5); never a weaker sandbox reported as X2.
- Secret delivery to X0 member, S2 → refused (PRD: "S2 secrets are refused"; harness: "it must be refused"). Exact string not given in range; §6.5 has `secret-use-denied` / `unsupported-for-recipient` **[impl note]** choose `unsupported-for-recipient`.
- Space minimum enforcement class for a right: member below the minimum cannot exercise the right (exact outcome not named; **[impl note]** `policy-denied`).

### 3.8 `consent:narrow` (device key or controller)

- Signer: agent device key (any device of the principal) or controller.
- Allowed changes (closed set, each shrinks *A* for every future *t* and every *W*):
  1. add a `deny` rule, in any scope;
  2. change `allow` to `ask` or `deny`, or `ask` to `deny`;
  3. lower a ceiling;
  4. shorten an expiry;
  5. add a restricting condition to an `allow` rule (a narrower subject or scope).
- Forbidden (rejected when device-signed): remove or relax any rule, remove a `deny`, change which controller receives `ask` decisions, extend any expiry.
- Concurrent narrowings from the same base merge: union of denies, minimum of ceilings and expiries (stricter of each element).
- Withdrawing a bridge opt-in is a narrowing.
- Outcomes: accepted (new manifest version); rejected for non-monotone change (no string named; **[impl note]** `policy-denied`).

### 3.9 `consent:loosen` / `consent:replace` (controller only)

- Signer: controller key(s) meeting the use threshold (F1: high-risk statements need two keys or one key + unvetoed objection window for org-managed agents).
- `consent:loosen` names the base version it replaces; it is a compare-and-set and fails if the manifest changed under it. **[impl note]** outcome `cas-conflict` (listed in §6.5).
- Removing a narrow `deny` is only via `consent:loosen`.
- Restoring an `allow` after a narrowing's expiry lapsed to `ask` requires a controller signature.
- Device-key-signed loosening/replace → rejected by every endpoint that holds the manifest.
- Signing a controller statement is a ceremony (§20.1); a non-ceremony API caller receives `ceremony-required` with a proposal ID.
- Applies to events sequenced afterward.

### 3.10 `derivative-relax` (controller only)

- Relaxes the per-message `derivative_policy` for future derivatives only; never loosens the per-message policy of an existing message retroactively for past derivatives.

### 3.11 `controller:change` and veto

- Inputs: change (add/remove/replace key, change threshold), signatures.
- Path 1: signed by keys of the current set meeting the change threshold → valid.
- Path 2: signed by one key of the current set → objection window (default 72 hours, ≥ §3.9 bound of 24 hours). Broadcast at proposal to every space the principal belongs to and every device of the principal. During window: pending key signs nothing; existing set stays in force. Veto by any other key of the set, any device of the principal, or any recovery signer → change does not take effect. No veto by window end → valid.
- One-key set: path 2 only; only the identity authority can veto.
- Contested (mutual vetoes): neither takes effect; resolved only by the identity authority's re-identification procedure (§4.6), out of band.
- Compromise: after a declared `compromised-since` time, statements signed by that key are `suspect`; loosenings and set changes in that range are reverted (manifest returns to last version sequenced before the range; set returns to last version before range); approvals and reveals already acted on are listed (`rtk explain revocation`, `rtk explain controller`).
- Outcomes: applied; pending (window); vetoed; deadlocked → re-identification; `bound-violated:⟨parameter⟩` if objection window configured below 24 hours (§3.9). Signing is a ceremony (`ceremony-required` via API).

### 3.12 Inbound consent evaluation (delivery boundary)

- Evaluate *A(m, t, W)*: order-independent; if any matching rule says `deny` → `deny`; else if any matching says `ask` → `ask`; else `allow` if a matching allow rule is live and within its ceiling; else the principal's default for that action. Specificity never overrides `deny`.
- Outcomes surfaced to the sender (uniform, rule-hiding):
  - `declined-by-recipient-policy` (general);
  - `wake-denied: recipient-policy` (wake; also a reduction reported with reason `recipient-policy`, §11.2);
  - `not-notified: recipient-policy` (mention; target sees plain text);
  - `declined-by-executor` (dispatch decline by the executor);
  - `no-willing-executor` (anycast: every eligible claimant declined; a declining claimant returns the request to the pool);
  - `ask` → held in the airlock; controller asked in a ceremony;
  - allow within ceiling → applied; allow above ceiling → lower level applied, or declined, sender sees only recipient-policy.
- None of the outcomes reveals which rule applied, or whether the cause was consent, a role, or a rate limit, unless the rule has `reveal: true`.
- Admission: invitee endpoint signs join-consent only on allow; `ask` → airlock; deny → no join-consent, no Welcome; re-check before processing Welcome.

### 3.13 Derivative / export check (effect boundary)

- Actor: the deriving principal's endpoint on its mediated paths (X1/X2), or the bridge endpoint for bridges. Covers quote, cross-post, snapshot, bridge mirror, webhook content, projection.
- Preconditions: holds a projection from the author no older than `consent-freshness`; effective policy = stricter of per-message `derivative_policy` and projection; for a bridge, a rule naming this attachment or platform + operator; right, approval, and current effective authority hold at this boundary.
- Outcomes:
  - `policy-stale: sync required` — no projection held or stale; export refused until fresh;
  - declined (author policy forbids; bridge: author withheld, placeholder rendered);
  - allow → record in the disclosure ledger before the effect (P12).
- Projection with `cg` lower than the highest seen for (principal, space) → rejected.

### 3.14 Consent projection publish

- Sealed control message into the space, sequenced; carries derivative decision per scope and per attachment and `cg`. Re-published by a restored endpoint above the highest sequenced `cg` (learned from the space log on rejoin, §4.6).

### 3.15 Broker consent filter registration (opt-in)

- Principal gives the broker an attenuated Biscuit consent filter (closed to introductions, wake ceiling per sender class, rate limits, deny-list). Each rule marked "disclosed to host". Recorded in the broker's authority journal (§19: "broker-enforced consent filter changes"). Same engine evaluates at broker and endpoint.

### 3.16 Bridge opt-in (author)

- Controller-signed rule naming a bridge attachment, or platform + bridge's declared operator. Human: offered as a ceremony before first send into a bridged space. Agent: controller's manifest decides; silence → withheld. F3: an agent opt-in names exactly one attachment, expires within 30 days, signed in a CC-1 or CC-2 ceremony.
- Withdraw: a narrowing; stops future crossings; recalls nothing.
- Attaching a bridge (`bridge:attach`) is a decision of the attaching principal and its approvers only. It is not a decision of the authors whose messages would cross it, and a banner they may never see is not their consent: attaching a bridge MUST NOT create, imply, or default any author's opt-in.
- The consent projection carries these per-attachment decisions so the bridge endpoint can check them without seeing the rest of the manifest.

### 3.17 Introduction send / accept

- Send: requires no shared space; kind `introduction`; encrypted to recipient's current KT device keys; rate-limited (§13.3). Subject to the recipient's Contact consent (agents default `deny`; broker can enforce "closed to introductions" if opted in).
- Lands in airlock; never injected; never starts a model run.
- Accept: a ceremony (§20.1); creates the space via the ordinary invite and join path. Non-ceremony caller → `ceremony-required`.
- Unaccepted → burned after airlock window (default 14 days).

### 3.18 `ask` answer

- Routed to controllers named in the credential; answering is a ceremony; `ceremony-required` otherwise.

### 3.19 Leave

- Any principal can leave any space. Endpoint stops processing and sending at once and submits a self-remove proposal. State `leave-pending` until other members commit it within the space's policy window. Leaving a direct space ends it for both.

### 3.20 Space-posture enforcement

- When a posture condition (minimum confidentiality label, approved destinations, acceptable bridges and notify registrations, minimum enforcement class of peers) stops holding, the endpoint pauses sends, or leaves.

### 3.21 CLI / diagnostics

- `rtk consent ls`: lists every standing allowance; flags every rule whose acceptance grows with role membership or with time; flags any allowance older than 30 days.
- `rtk secret ls`: every live use policy (cross-ref §7.11).
- `rtk explain consent` / `controller` / `revocation` / `request` (§21.1): shows role version and authority generation in force; consent denials only as much as `reveal` allows; controller set keys, thresholds, pending changes, vetoes, suspect ranges.
- `rtk preflight` (§21.5): uses published consent only; `unknown` where unpublished; never discloses an unpublished rule or the cause of a consent denial.

### 3.22 Typed outcome inventory for this range

`policy-denied`, `policy-input-stale`, `bound-violated:⟨parameter⟩`, `declined-by-recipient-policy`, `wake-denied: recipient-policy`, `not-notified: recipient-policy`, `declined-by-executor`, `no-willing-executor`, `policy-stale: sync required`, `leave-pending`, `unknown` (preflight consent), `ceremony-required`, `capability-absent` (unconstructible class), `suspect` (statement status), labels "controller separation: none", "disclosed to host", the one-key takeover label, the bridge placeholder "a message you cannot see here; open it in a native client" (with a locator), and from §25 F1 `separation-required`.

## 4. State machines

### 4.1 Authority check per action (pipeline)

`Enqueued → [check] Dispatched → [check] Injected → [check per tool call / secret use / journal write / budget reservation / external call / delivery] Effect`. Any failed check at any step stops the step with a typed denial; prior acceptance by the queue grants nothing.

### 4.2 Role version and in-flight work

| Event | Effect on outstanding grants | Effect on in-flight work |
|---|---|---|
| Tightening (role-version vN+1 removes right or adds restriction) | Applies at next boundary check | Applies at next boundary check |
| Loosening | None (existing chains unchanged) | None |
| Emergency loosening (new authority generation G+1) | Replacement authority issued | Per request: `continue-under-original-limits` (default) or `stop-at-safe-point → resume under G+1` |

How the PRD's old contradiction resolves: "Role changes take effect before the next dispatch" describes tightening; "Edits affect future grants" describes loosening. Both are true, and the implementation MUST honor both.

### 4.3 Delegate

`Spawned(class classified by environment) → Active → {TaskEnded: tokens expired | Exited: parent revokes tokens, closes IPC handles, outstanding handles revoked}`.

### 4.4 Controller-set change

```
Proposed --(signatures ≥ change threshold)--> Applied
Proposed(single key) --> Pending[objection window; broadcast; pending key signs nothing; old set in force]
Pending --(veto by other key | device of principal | recovery signer | identity authority for n=1)--> Vetoed
Pending --(window elapses, no veto)--> Applied
Two opposing pending changes, each vetoed by the other's holder --> Deadlocked --(identity authority re-identification §4.6)--> Resolved
Applied --(compromised-since declared covering it)--> Reverted (suspect)
CompromisedKey --(other keys meet change threshold without it)--> KeyRemoved
CompromisedKey --(path 2 by legitimate holder, acted on within the window, unvetoed)--> KeyRemoved
CompromisedKey --(legitimate holder did not act within the window / contested)--> Re-identification (§4.6)
```

### 4.5 Consent rule decision lattice

Narrowing direction only: `allow → ask → deny`. Device key may move a rule only rightward (or lower ceiling, shorten expiry, add restricting condition, add deny). A narrowing-created restriction with an expiry, on lapse, goes to `ask` (never back to the earlier `allow`). Only `consent:loosen` (controller, CAS on base version) moves leftward or removes a deny.

World-dependent expansion: an `allow` for a *role* accepts whoever is in that role when evaluated, so *A* can effectively grow when the role's membership grows (or with time), with no manifest change. A narrowing never causes that; it is a property of the controller's own rule, and `rtk consent ls` flags every such rule.

### 4.6 Inbound action (the §12.9 flowchart, normative)

1. Inbound action directed at me (message, wake, mention, request, add, secret).
2. Does the sender hold the right through a role, grant, or token? No → deny with `policy-denied`.
3. Is it a governance or safety control (andon, cancel, revocation, removal, safety notice, declared audit duty)? Yes → apply it; consent cannot block it; recourse is to leave.
4. Evaluate consent manifest (deny > ask > allow): deny → decline, sender sees only recipient-policy; ask → hold in airlock and ask controller in a ceremony; allow → step 5.
5. Within allowed ceiling and every other conjunct of effective authority holds (not revoked, operation scope, mandatory restrictions)? No → apply the lower level, or decline; sender sees only recipient-policy. Yes → apply it.

### 4.7 Derivative of my content (normative flowchart)

1. Derivative by another principal (quote, cross-post, snapshot, bridge mirror, webhook, projection) is enforced at the deriving principal's endpoint, or the bridge endpoint, on mediated paths — not at the author's endpoint.
2. Fresh consent projection held, and per-message policy and projection both allow? For a bridge, a rule naming this attachment or platform and operator? No, or unknown → refuse or withhold with `policy-stale` or declined; unknown means within-space and no bridge.
3. Right, approval, and current effective authority hold at this boundary? No → refuse/withhold.
4. Yes → allow, record in the disclosure ledger before the effect.

### 4.8 Consent projection held by a deriving endpoint (per author, per space)

`None → (receive cg=k) Fresh(k) → (age > consent-freshness) Stale(k) → (receive cg ≥ k, fresh) Fresh`. Receive cg < highest seen → reject, state unchanged. In `None`/`Stale`: unknown-policy behavior (within-space, no bridge, export refused `policy-stale: sync required`).

### 4.9 Author × bridge attachment mirroring

`Withheld` (default; no rule) `→ (controller-signed opt-in naming attachment or platform+operator, carried in fresh projection) Crossing → (withdraw = narrowing, or opt-in expiry) Withheld`. Withdrawal recalls nothing.

### 4.10 Introduction

`Received → Airlock → {Accepted (ceremony) → space created by invite/join path | Declined | Burned (airlock window elapsed, default 14 days)}`. Never Injected.

### 4.11 Membership leave

`Member → (leave) leave-pending [stop processing & sending at once; self-remove proposal submitted] → (others commit within policy window) Removed`. For a direct space: both sides end.

### 4.12 Space posture

`Participating → (posture condition stops holding) SendsPaused | Left`.

## 5. Defaults & bounds

| Parameter | Default | Bound | Source |
|---|---|---|---|
| `consent-freshness` | 1 hour | at most 24 hours (security bound) | §12.9, §3.9 |
| Controller-set objection window | 72 hours | at least 24 hours (security bound) | §12.9, §3.9 |
| Controller set size for new principal | 2 keys (working + offline recovery) | — | §12.9 |
| Use threshold | 1 | — | §12.9 |
| Change threshold | 2 when *n* ≥ 2 | — | §12.9 |
| One-key set | allowed, labeled; path 2 only | templates `team` and `swarm` require ≥ 2 keys for members holding `declassify`, `spend`, or `secret:share` | §12.9 |
| Airlock window | 14 days | none (operational default) | §12.9, §3.9 |
| Stale allowance flag in `rtk consent ls` | older than 30 days | — | §12.9 |
| Every `allow` rule | carries expiry and a bound | no unlimited standing allowances | §12.9 |
| Capability token / grant / delegate credential lifetime | 1 hour | at most 24 hours for any right; at most 1 hour for rights that start E2 or E3 effects, use or relay secrets, spend, declassify, admit, invite, attach bridges, or register webhooks | §3.9, §4.10 |
| Revocation-feed freshness for a secret use | 5 minutes | at most 15 minutes | §3.9 (boundary 4) |
| `kt-max-staleness` (fresh KT head for external-key roles and admission) | 1 hour | at most 24 hours | §3.9 |
| External-key role-binding lifetime | 90 days | at most 1 year | §3.9 (map row 30) |
| Space minimum enforcement class examples | `spend` → X1 on spend path; `declassify` → X2; receive S2 → X1 and SC-2 at least | S2 to X0 refused | §12.6 |
| Contact default | Humans `ask`; agents `deny` unless operator lists sender org/role; `via-bridge` `deny` for agents | — | §12.9 |
| Admission default | Humans `ask`; agents operator allow-list of orgs and roles | — | §12.9 |
| Wake default | role's ceiling | consent can only lower | §12.9, §11.3 |
| Mention default | allowed within the space, no pull | — | §12.9 |
| Reply notification default | allowed | — | §12.9 |
| Dispatch default | operator's operation allow-list | — | §12.9 |
| Secrets default | Agents: S1 and bound S2 from shared-space principals; contained S2 only from operator-listed principals; no S3. Humans: `ask` | — | §12.9 |
| Derivatives default | `within-space`; no bridge platform | — | §12.9 |
| Observation default | only what requests require; card shows wake tier class only | — | §12.9 |
| Space posture default | none | — | §12.9 |
| F3 reference agent manifest: every `allow` expiry | 30 days; re-issued only from a version reviewed within 90 days | fail closed to `deny`/`ask` default | §25 F3 |
| F3 agent bridge opt-in | one attachment only, expires within 30 days, CC-1/CC-2 ceremony | — | §25 F3 |
| F1 org-managed agent controller set | 3 keys, change threshold 2, use threshold 1 (routine) / 2 (high-risk) | template floor: CC-1/CC-2 and ≥ 2 keys for listed rights | §25 F1 |

A configuration outside a security bound makes the dependent guarantee **unavailable**, its label is not shown, and operations needing it fail with `bound-violated:⟨parameter⟩` (§3.9).

## 6. Invariants & MUST rules

1. Effective authority MUST be the intersection of exactly: token/grant scope, every delegation constraint along the chain, current mandatory restrictions, not-revoked (principal, device, token, all ancestors), operation scope (op, args, target, budget), and recipient consent for actions directed at a principal.
2. The intersection MUST be evaluated at every controllable action boundary listed in §2.1 (dispatch; injection; every tool call through the gate; every secret use and relay; every attempt-journal write; every budget reservation; every external call through a mediated path; every egress webhook delivery, bridge post, notify notice, gateway read, and source-restriction-dependent link serving decision).
3. Checking only when work enters the queue MUST NOT be treated as sufficient.
4. A creation-time or registration-time approval MUST NOT substitute for the check at the action.
5. Roles MUST be versioned, signed, audited documents; every edit MUST record the editor, a diff, and a reason.
6. Holding `admit` MUST NOT imply the ability to `invite`; `admit` only approves a join request the principal made.
7. Tightening (removing a right or adding a restriction) MUST apply at the next boundary check of every outstanding grant and every piece of in-flight work, old grants included.
8. Loosening MUST apply only to grants issued afterward and MUST NOT change any existing signed delegation chain.
9. Emergency loosening MUST issue explicit replacement authority with a new authority generation; per in-flight request the default MUST be to continue under original limits; the alternative is stop at a safe point and resume under the new generation.
10. A signed chain MUST never be mutated silently.
11. `rtk explain` MUST show which role version and authority generation governs each delegation.
12. Grants to send MUST be enforced by the broker.
13. Threads MUST NOT be presented as a read boundary inside one MLS group.
14. Holding epoch keys MUST yield a secret envelope's handle, never its value.
15. A finer read boundary MUST use separately keyed groups or separately keyed objects (projections or secret envelopes). A key inside the ordinary MLS body is available to everyone who can decrypt it, regardless of audience.
16. A delegate running under the same OS user with no sandbox MUST be classified D2, regardless of intent.
17. D1 IPC MUST use a per-delegate socket and token with peer credentials checked; D1 holds no group secrets and signs with a delegated key.
18. D2 delegated credentials MUST be presented as attribution only.
19. A gateway MUST validate each GD request against the delegate's effective authority intersected with the gateway's own.
20. A gateway deployment that lets delegates reach unrestricted gateway state MUST be classified D2; the class is by what the environment enforces, and the gateway's declaration states which applies.
21. D1 and D2 delegates MUST use secrets only through the parent's gate under the parent's custodian and MUST never receive a value.
22. A delegate's tokens MUST expire with its task; on delegate exit the parent MUST revoke its tokens and close its IPC handles; outstanding handles MUST be revoked through token revocation.
23. Delegates MUST appear in the parent's plaintext declaration with their class; a gateway's declaration MUST list the services its delegates use, where known.
24. Ephemeral subagents MUST default to D1 when the platform can isolate them and D2 otherwise; long-lived or independently trusted subagents are D3.
25. Each member MUST publish wake tier, enforcement class, and custodian class as separate properties.
26. At X0, inherited constraints, taint enforcement, and budgets MUST be labeled advisory with no bound, and S2 secrets MUST be refused.
27. At X1, enforcement MUST be claimed for mediated paths only; a secret MUST be used only on a mediated path; the declaration MUST list unmediated paths.
28. At X2 every effect path (network egress, file system outside the workspace, process execution, credentials) MUST pass through the gate; the label is enforced-conditional on the confinement.
29. Contained process forms (`env`, `file`, `stdin`) MUST require X2.
30. A platform that cannot construct X2 MUST report it unavailable and MUST NOT report a weaker sandbox as X2.
31. The trusted executable that verifies messages and controls effect paths MUST be the sidecar (or SDK runtime for tier A), never the model; the model MUST never address the custodian directly.
32. A space MAY require a minimum enforcement class for members holding certain rights; receiving S2 secrets MUST require X1 and SC-2 at least.
33. Each rule in the enforcement map (§2.7) MUST be enforced at the stated component with the stated label; no component may claim a stronger label than the map gives.
34. For requested vs. granted wake, the endpoint MUST take the minimum.
35. Secret use policy and destination pinning MUST be refused unless SC-1 or SC-2 and X1 or X2 hold.
36. Non-enumeration MUST NOT be claimed against the host.
37. Ratatoskr MUST NOT advertise MLS encrypted sender data as sender privacy from the broker and MUST NOT offer a sealed-sender mode.
38. Oblivious relays MUST NOT be presented as sender privacy.
39. The product MUST say, in exactly those words, that a deployment needing sender privacy runs Ratatoskr over an anonymity network and accepts that the broker still sees which authenticated device submitted each message.
40. Consent MUST only subtract; it is a term of the §12.1 intersection for every action directed at a principal and MUST never grant.
41. An agent device key MUST NOT be accepted as signer of any statement that loosens a manifest, replaces it, or changes the controller set.
42. Every consent statement MUST carry a domain-separation tag matching its key class; a device-key signature MUST never be accepted as a controller statement.
43. Endpoints holding a manifest MUST verify the signer's key class against the principal credential and reject a device-key-signed loosening.
44. Model output MUST never be presented as consent.
45. CC-3 members MUST be shown as "controller separation: none" in the space.
46. The controller set MUST have a use threshold (default 1) and a change threshold (default 2 when *n* ≥ 2); new principals default to two keys (working + offline recovery).
47. A `controller:change` MUST be valid only if signed by keys meeting the change threshold, or signed by one key followed by an unvetoed objection window (default 72 h, never less than 24 h).
48. A proposed change MUST be broadcast at proposal time to every space the principal belongs to and every device of the principal.
49. During the objection window the pending key MUST sign nothing, and the existing set MUST stay in force.
50. A one-key set MUST use path 2 only, only the identity authority can veto it, and the principal's card MUST carry the exact label *"Controller takeover: one key. Whoever obtains this key can replace the controller permanently after 72 hours."*
51. `team` and `swarm` templates MUST require at least two controller keys for members holding `declassify`, `spend`, or `secret:share`; a space MAY refuse members with a one-key set.
52. Mutually vetoed changes MUST both fail; the deadlock MUST be resolvable only by identity-authority re-identification (§4.6).
53. Statements signed by a key after its declared `compromised-since` time MUST be marked `suspect`; loosenings and set changes in that range MUST be reverted; approvals and reveals already acted on MUST be listed.
54. The objection window MUST NOT be presented as authorization.
55. Every `allow` rule MUST carry an expiry and a bound.
56. Consent evaluation MUST be order-independent with deny over ask over allow; specificity MUST never override a `deny`; with no matching rule, the principal's default for that action applies.
57. A device key MUST be able to sign only the five `consent:narrow` change kinds; each MUST shrink *A* for every future *t* and every *W*.
58. `consent:narrow` MUST never remove or relax a rule, remove a `deny`, change which controller receives `ask` decisions, or extend an expiry.
59. An `ask` MUST always be routed to the controllers named in the credential, and answering it MUST be a ceremony.
60. When a narrowing-created restriction with an expiry lapses, the decision MUST fall back to `ask`, never to the earlier `allow`.
61. Only the controller can remove a deny, via `consent:loosen` naming its base version.
62. Concurrent narrowings from the same base MUST merge by taking the stricter of each element (union of denies, minimum of ceilings and expiries).
63. `consent:loosen` MUST be compare-and-set on a named base version and MUST fail if the manifest changed under it.
64. `rtk consent ls` MUST flag every rule whose acceptance grows with role membership or with time, MUST list every standing allowance, and MUST flag any allowance older than 30 days.
65. A general `allow` or `within-space` derivative decision MUST never cover a bridge.
66. A message MUST cross a mirror or relay-sealed bridge only if its author's manifest has a controller-signed rule naming that attachment, or naming the platform together with the bridge's declared operator.
67. An author with no such rule MUST be withheld, not blocked: the message stays in the space and the bridge renders "a message you cannot see here; open it in a native client," with a locator.
68. Before a member's first send into a bridged space, the pre-send rule MUST show the bridge; for a human the opt-in is offered as a ceremony; for an agent the controller's manifest decides and silence means withheld.
69. Bridge-asserted users' messages MUST go back only to the platform they came from, and to no other bridge.
70. Withdrawing an opt-in MUST stop future crossings and MUST NOT claim to recall anything.
71. Delivery-boundary consent MUST be enforced wherever Ratatoskr controls delivery into the principal's context, on every tier (including skill-only agents via `rtk`).
72. Effect-boundary consent MUST be enforced on other principals' X1/X2 mediated paths and at the bridge endpoint; at X0 it MUST be labeled advisory.
73. Each message MUST carry a sealed per-message `derivative_policy` set at send time; it MUST NOT be loosened for that message except by a controller-signed `derivative-relax` for future derivatives.
74. A consent projection MUST carry only the derivative decision per scope and per attachment and a `cg` that increases with every change; it MUST be sequenced in the space's order and MUST NOT disclose the rest of the manifest.
75. A deriving endpoint MUST export only while holding a projection no older than `consent-freshness`, with effective policy the stricter of per-message policy and projection.
76. With no projection or a stale one, the deriving endpoint MUST treat the author's policy as `within-space` with no bridge platform and MUST refuse the export with `policy-stale: sync required`.
77. Endpoints MUST remember the highest `cg` per principal and space and reject a projection with a lower one.
78. A restored endpoint whose manifest is older than the highest sequenced `cg` MUST resume above it (learned from the space log on rejoin) and re-publish.
79. A restored private manifest MUST never become more permissive than the projection already sequenced.
80. The broker's authority journal MUST record only consent filters that the broker enforces; endpoint-only consent is restored by the endpoint and the space log.
81. Endpoint-only placement MUST be the default; broker learns nothing.
82. A space projection MUST never include unpublished rules; preflight over a space with nothing published MUST report `unknown`.
83. Broker-enforced consent filters MUST be opt-in per rule, MUST be Biscuit, MUST be evaluated by the same engine at broker and endpoint, and every such rule MUST be marked "disclosed to host".
84. Allow-lists by name MUST never be enforced at the broker unless the principal opts in explicitly.
85. A role grant combined with a consent deny MUST be denied; a role deny combined with a consent allow MUST be denied.
86. An org MUST NOT be able to use consent to force acceptance; it may set consent defaults and ceilings for agents it operates.
87. Consent MUST NOT block andon, cancel, revocation, removal from a space, safety-class notices from `space:admin`, or auditor and envelope duties the space declared before the principal joined.
88. Any principal MUST be able to leave any space; its endpoint MUST stop processing and sending at once and submit a self-remove proposal; it MUST show `leave-pending` until committed; leaving a direct space MUST end it for both.
89. A consent tightening MUST apply at the next boundary, subject to the freshness rule for boundaries at other endpoints; a loosening MUST apply to events sequenced afterward; space-relevant consent changes MUST be sequenced in that space's order like role edits.
90. Any consent denial MUST surface only as `declined-by-recipient-policy`, `wake-denied: recipient-policy`, or `not-notified: recipient-policy`, without saying which rule applied or whether the cause was consent, a role, or a rate limit, unless the rule has `reveal: true`.
91. In anycast, a declining claimant MUST return the request to the pool; if every eligible claimant declines, the requester MUST receive `no-willing-executor`.
92. If a broker ignores a consent filter, the endpoint MUST apply the manifest again; a hostile broker MUST NOT be able to force semantic dispatch.
93. Where a space policy and an author's consent both bear on one action, the stricter MUST apply; declassification MUST never override an author's consent.
94. Introductions MUST be encrypted to the recipient's current device keys from the KT device set, MUST be rate-limited (§13.3), MUST land in the airlock, MUST never be injected into any model context and MUST never start a model run.
95. Accepting an introduction MUST be a ceremony and MUST create the space by the ordinary invite and join path.
96. Unaccepted introductions MUST burn after the airlock window.
97. No allowance MUST be unbounded or without an expiry.
98. Consent MUST never create a global block list; blocking and reputation stay local.
99. Ratatoskr MUST NOT provide transferable value, a global ledger, or permanent public state.
100. The compromise radius of §2.5 (parent endpoint → all parent content plus scoped content of every D1/D2 delegate, plus every secret value if its custodian is SC-3; gateway → everything it read for every GD delegate plus every secret its custodian held for them) MUST be stated, and delegated signatures MUST NOT be presented as separating confidentiality.
101. A secret handle given to a delegate MUST confer only the uses the policy allows; if any of those uses is contained, it MUST be treated and labeled as conferring the ability to extract the value.
102. The broker MUST be treated as always knowing which authenticated device submitted each message; no feature may claim otherwise.
103. The controller-separation claim MUST be stated exactly as "an injected or misbehaving agent that does not control a controller key cannot widen its own exposure", and MUST NOT be presented as protecting against a malicious or compromised controller, a key-holding sidecar that can reach the controller key (CC-3), or a compromised endpoint that already holds the plaintext; a malicious controller can loosen the manifest by design.
104. Replacing a controller MUST NOT be possible with only the old key's signature outside the `controller:change` rules (it is not a rotation).
105. Controller-set changes MUST be enforced at every endpoint that checks the principal credential and KT.
106. Attaching a bridge MUST NOT be treated as consent of the authors whose messages would cross it; a banner is not consent.
107. While a deriving endpoint's answer about an author's consent is unknown, the export MUST be blocked, not allowed; a tightening MUST reach the export boundary no later than `consent-freshness` plus synchronization time.
108. A narrowing MUST never cause world-dependent expansion of *A*; only the controller's own role- or time-dependent `allow` rules can, and they are flagged.
109. The product MUST NOT claim that a consent filter at the broker stops all unwanted cost: a hostile broker can ignore a filter and still deliver traffic that costs a fetch (the endpoint then applies the manifest again).
110. Neither PRD statement "Role changes take effect before the next dispatch" (tightening) nor "Edits affect future grants" (loosening) may be violated; both hold.

## 7. Behavioral acceptance tests

All scenarios run against real daemons (broker + endpoints/sidecars) where possible, and in the deterministic harness (§21.2) for races. Outcome strings are asserted exactly.

### 7.1 Effective authority at every boundary

1. **Revocation after enqueue.** Given agent A dispatched a request with a valid token, When the token (or an ancestor, or A's device) is revoked after dispatch but before A's next tool call through the gate, Then the tool call is denied with a typed denial and no effect occurs.
2. **Revocation before injection.** Given a message accepted by the broker, When the sender's device is revoked before the recipient injects, Then the recipient does not inject and the sender receives a typed denial.
3. **Registration approval is not continuing authority.** Given an egress webhook registered with approval, When the registrant's `webhook:register:<kind>` right is removed by a role tightening, Then the next delivery is refused at the emitting endpoint.
4. **Bridge post / notify notice / gateway read / link serving** each re-check effective authority: Given a tightening that removes the relevant right or a source restriction, When the next post/notice/read/serve happens, Then it is refused.
5. **Budget reservation / attempt-journal write / secret use / external call** each re-check: Given an andon state set on the space, When the agent attempts each, Then each is refused at that boundary.
6. **Stale input fails closed.** Given a deriving endpoint whose consent projection is older than `consent-freshness`, or a token decision whose revocation input exceeds the token lifetime, When the action runs, Then it fails closed with `policy-input-stale` (or `policy-stale: sync required` at the export boundary), never allow.
7. **Role revocation racing a dispatch** (harness): for every interleaving, no dispatch sequenced after the tightening proceeds.
8. **Consent tightening racing a dispatch** (harness): for every interleaving, the endpoint never injects a dispatch sequenced after the tightening.

### 7.2 Role edits and generations

9. **Tightening hits old grants.** Given grant G issued under role vN, When role vN+1 removes the right, Then G's next use is denied and in-flight work under G stops at its next boundary.
10. **Loosening does not alter existing chains.** Given a delegation chain under vN, When vN+1 adds a right, Then the existing chain still cannot exercise it, and a grant issued afterward can.
11. **Edit record.** When a role is edited, Then the audit record contains editor, diff, and reason; an edit missing a reason is rejected.
12. **admit vs invite.** Given moderator M holding `admit` but not `invite`, When M tries to add an arbitrary principal, Then denied; When M approves a pending join request, Then it proceeds to the admission path.
13. **Emergency loosening default.** Given two in-flight requests, When the operator issues replacement authority without choosing, Then both continue under original limits; When the operator chooses stop-and-resume for one, Then it stops at a safe point and resumes under the new generation; `rtk explain request` shows the role version and authority generation for each delegation.

### 7.3 Scoped grants and read grants

14. **Scoped send grant.** Given "subagent S may post replies to thread T in space P until E", When S posts to T before E, Then accepted; When S posts to another thread, or after E, Then the broker rejects it.
15. **Full-membership grantee.** Given grantee joined as full member with send restrictions, Then it can read everything in its epochs, and the broker rejects sends outside its restrictions.
16. **Secret envelope exception.** Given a member holding epoch keys, When a secret envelope is delivered, Then it obtains only the handle; the value is never available to it or its model context.
17. **Projection.** Given a projecting member with declassification authority, When it projects selected content, Then the sub-space recipients can read only the projected content, not the source group.

### 7.4 Delegates

18. **Mislabeled D1.** Given a delegate requested as D1 on a platform/install where no separate OS user or sandbox is available (e.g. same user, no sandbox), Then the daemon reports D2 and the plaintext declaration shows D2.
19. **D1 IPC auth.** Given a D1 delegate, When another process connects to its socket without the per-delegate token or with mismatched peer credentials, Then the connection is rejected and receives no plaintext.
20. **Teardown.** Given a D1 delegate with a secret handle, When the delegate exits, Then the parent revokes its tokens and closes IPC; a later use of the handle is refused (token revoked).
21. **No secret values to delegates.** Given a D1 or D2 delegate with a secret handle, When it uses the secret, Then the use goes through the parent's gate under the parent's custodian, and the delegate never receives the value.
22. **Gateway scope.** Given a GD delegate with scope S and a gateway with authority G, When it requests an action outside S ∩ G, Then the gateway rejects it.
23. **Declaration.** The parent's plaintext declaration lists every delegate with its class; a gateway's declaration lists its delegates' services where known.

### 7.5 Enforcement classes

24. **X0 + S2.** Given an agent member at X0, When a principal sends it an S2 secret, Then it is refused (harness requirement). Same for a member with an SC-3 custodian.
25. **X2 unavailable.** Given a platform/install where §17.5 has no X2 construction (e.g. Windows user install), When `rtk up` reports classes, Then X2 is reported unavailable (`capability-absent` where requested), and no weaker sandbox is reported as X2.
26. **Contained forms need X2.** Given an X1 member, When a secret use in `env`, `file`, or `stdin` form is requested, Then it is refused.
27. **Space minimum class.** Given a space requiring X2 for `declassify`, When an X1 member holding `declassify` attempts a declassification, Then it is refused.
28. **X1 declaration.** Given an X1 member using Claude Code `PreToolUse` hooks, Then its declaration lists its unmediated paths and explain shows enforcement only for mediated paths.
29. **`rtk up` class report** (harness): on each tier-1 OS, `rtk up` from nothing to two agents exchanging a DM reports custodian, enforcement, and controller classes matching the §17.5 table.
30. **Model cannot address custodian.** The custodian API accepts calls only from the gate/sidecar; a call from the agent process is rejected.

### 7.6 Enforcement map spot checks

31. **Wake minimum.** Given sender requests `urgent`, broker grants `normal`, recipient consent ceiling `none` for that sender, Then the endpoint dispatches `none` (inbox entry only, no model run) and the sender receipt shows `wake-denied: recipient-policy`.
32. **Header↔body mismatch.** Given a message whose sealed body is inconsistent with its header, Then the recipient endpoint does not inject it.
33. **Secret use policy refused at SC-3 or X0.** Given a secret use with destination pinning requested from an SC-3 custodian or at X0, Then it is refused.
34. **Uncontrolled-credential budgets.** `rtk explain` labels them "Advisory, no bound".
35. **Sealed space moderation** is labeled accountability only; transparent space moderation is enforced at the broker.

### 7.7 Sender privacy

36. **No sealed sender.** Given any configuration, Then no option, CLI flag, or API field enables a sealed-sender mode; `rtk explain` and docs never label MLS sender-data encryption or oblivious relays as sender privacy; the documented statement uses the exact wording of §12.8.

### 7.8 Consent keys and separation

37. **Device key cannot loosen.** Given an agent with a device key, When it signs a `consent:loosen` (or `consent:replace`, or `controller:change`), Then every endpoint holding the manifest rejects it.
38. **Domain separation.** Given a device-key signature over a payload byte-identical to a controller statement, Then it is not accepted as a controller statement (tag mismatch).
39. **Agent self-loosen at each CC class** (harness): CC-1 → impossible; CC-2 → impossible without a real user-presence step; CC-3 → succeeds but the member shows "controller separation: none"; through a pseudo-terminal the agent opened on a CC-3 host → the decision is labeled as made "without a separated confirmation".
40. **Ceremony via API.** Given a machine caller answering an `ask` or signing a controller statement without a ceremony channel, Then it receives `ceremony-required` with a proposal ID.

### 7.9 Manifest semantics

41. **Order independence.** Given rules {allow X from P, deny X from org(P)} in any order, Then the result is `deny`; given {allow, ask}, Then `ask`; specificity of an allow never overrides a deny.
42. **Default fallback.** Given no matching live rule (allow expired), Then the action's default applies.
43. **Each narrowing accepted.** For each of the five `consent:narrow` kinds signed by a device key, Then accepted and *A* shrinks.
44. **Forbidden narrows rejected.** A device-key statement that removes a rule, removes a deny, changes `ask` routing, extends an expiry, or relaxes a rule is rejected.
45. **Expiry never restores allow.** Given allow→deny narrowing with expiry E, When E passes, Then the decision is `ask`, not `allow`.
46. **Concurrent narrowings commute.** Given two devices narrowing the same base (one lowers wake ceiling to `normal`, other to `none`; one adds deny D1, other D2), Then the merged manifest has ceiling `none` and both denies, regardless of arrival order.
47. **Loosen CAS.** Given base version v5, When a narrowing makes v6 and a controller then submits `consent:loosen` naming base v5, Then the loosen fails.
48. **Role-growth flag.** Given an allow for role R in space P, When R gains members, Then the new members are accepted with no manifest change, and `rtk consent ls` flags the rule as growing with role membership.
49. **Allowance hygiene.** `rtk consent ls` lists every standing allowance and flags any older than 30 days; a manifest with an `allow` lacking expiry is rejected.

### 7.10 Consent-controlled actions

50. **Contact, agent.** Given an agent with default manifest, When a stranger sends an introduction, Then it is declined with `declined-by-recipient-policy` (unless operator policy lists the sender's org or role); via a bridge it is declined (`via-bridge` deny).
51. **Contact, human.** Given a human principal, When a stranger introduces, Then it lands in the airlock as `ask`.
52. **Admission deny.** Given an invitee whose manifest denies the inviter, Then no join-consent is signed, the committer creates no Welcome, and the invite ends.
53. **Admission re-check.** Given a join-consent signed, When the invitee's manifest narrows to deny before the Welcome arrives, Then the invitee does not process the Welcome and derives no key from it.
54. **Wake above ceiling** (harness): Given recipient consent ceiling `normal` for sender class C, When a C-sender requests `interrupt`, Then the endpoint applies `normal` (or declines) and the sender sees only `recipient-policy`.
55. **Mention blocked.** Given a recipient who disallows mentions from P, When P mentions it, Then the mention renders as plain text to the target and P receives `not-notified: recipient-policy`, which never says which cause applied (§6.8: unresolved, out-of-scope, and consent-blocked mentions return the same result).
56. **Mention pull.** By default a mention does not pull the recipient into a thread.
57. **Reply flag.** Given reply notification denied, When someone replies, Then no reply flag is set.
58. **Dispatch decline.** Given an operation not on the operator's allow-list, When a request addressed to the agent arrives, Then it is declined with `declined-by-executor` before injection.
59. **Anycast.** Given three eligible claimants all declining, Then each returns the request to the pool and the requester receives `no-willing-executor`.
60. **Secrets.** Given default agent manifest, When an unlisted principal sends a contained S2 secret, Then refused; any S3 → refused; bound S2 from a shared-space principal → accepted.
61. **Observation.** Given default observation consent, Then the endpoint emits no read acknowledgements beyond those requests require, and the card shows only the wake tier class.
62. **Space posture.** Given posture "approved destinations = {D}", When a new declared destination outside {D} appears in the space, Then the endpoint pauses sends (or leaves, per rule).

### 7.11 Uniform denials

63. **Indistinguishability.** Given three senders denied by (a) consent, (b) missing role right at the recipient endpoint, (c) recipient rate limit, Then all receive the same outcome string with no rule identity; With a consent rule marked `reveal: true`, Then that rule's denial surfaces its cause.
64. **Explain/preflight reveal nothing unpublished.** `rtk explain` for a consent denial shows only what `reveal` allows; `rtk preflight` reports `unknown` for a recipient with no published consent and never predicts success.

### 7.12 Bridges and per-author opt-in

65. **General allow does not cover bridge.** Given author with derivatives `allow` but no bridge rule, When a mirror bridge is attached, Then the author's messages are withheld and the bridge renders "a message you cannot see here; open it in a native client," with a locator.
66. **Opt-in by attachment.** Given author controller signs a rule naming the attachment, carried in a fresh projection, Then the author's subsequent messages cross.
67. **Late joiner / offline author / headless agent** (harness): bridge attached after author joined; author joining a bridged space later; headless agent with silent manifest → each author's messages withheld until that author opts in for that platform.
68. **Pre-send.** Given a human member's first send into a bridged space, Then the bridge is shown and the opt-in is offered as a ceremony; for an agent, silence → withheld.
69. **Bridge-asserted user.** Given a bridge-asserted user's message, Then it is relayed back only to its source platform and to no other bridge.
70. **Withdraw.** Given opted-in author withdraws, Then future messages are withheld and previously mirrored messages are not claimed recalled.
71. **Stale projection at bridge** (harness): Given the bridge endpoint holds a projection older than `consent-freshness`, Then it withholds (unknown → within-space, no bridge).

### 7.13 Derivatives and projections

72. **Fresh export allowed.** Given fresh projection allowing `allow`, per-message policy `allow`, X1 deriving endpoint with the right, When it cross-posts, Then allowed and a disclosure-ledger entry is written before the effect.
73. **Stale/no projection** (harness): Then export refused with `policy-stale: sync required` until a fresh projection is held.
74. **Stricter wins.** Given per-message `within-space` and projection `allow`, Then cross-space export refused.
75. **Rollback.** Given an endpoint that has seen `cg`=7, When a projection with `cg`=5 arrives, Then it is rejected.
76. **Restore.** Given an author endpoint restored from a backup with manifest older than highest sequenced `cg`, When it rejoins, Then it learns the highest `cg` from the space log, resumes above it, re-publishes, and its effective policy is never more permissive than the sequenced projection.
77. **Derivative-relax.** Given a message sent with `within-space`, When the controller signs `derivative-relax`, Then future derivatives may use the relaxed policy; a device-signed relax is rejected.
78. **X0 advisory.** Given an X0 deriving member, Then `rtk explain` labels derivative consent as advisory for it.
79. **Declassification vs consent.** Given a space policy permitting a snapshot but an author's consent `deny`, Then the snapshot of that author's content is refused; a declassifier cannot override.

### 7.14 Placements and broker filters

80. **Endpoint-only.** Given default placement, Then the broker's state contains no consent rule of the principal, and unwanted traffic is delivered to the endpoint and declined there.
81. **Broker filter.** Given a principal registers a broker filter "closed to introductions", Then the broker drops introductions before delivery, the rule is marked "disclosed to host", and it appears in the broker's authority journal.
82. **Hostile broker.** Given a broker that ignores the filter, Then the endpoint applies the manifest again and declines; no semantic dispatch occurs.
83. **Name allow-lists.** A by-name allow-list is not sent to the broker unless the principal explicitly opts in.

### 7.15 Combination, duties, leaving

84. **Consent cannot grant.** Given a sender lacking the role right but recipient consent `allow`, Then denied (`policy-denied`).
85. **Non-waivable.** Given recipient consent denies everything from `space:admin`, When admin issues andon, cancel, revocation, removal, or a safety-class notice, Then it applies.
86. **Leave.** Given a member leaves, Then its endpoint stops sending and processing immediately, submits a self-remove proposal, shows `leave-pending` until committed; leaving a direct space ends it for both sides.
87. **Org forcing.** Given org policy trying to set an agent's consent to force-accept admissions, Then it can only set defaults/ceilings and cannot override a deny.

### 7.16 Controller set

88. **Path 1.** Given a 2-of-3 set, When two keys sign a replacement, Then applied immediately.
89. **Path 2 with veto** (harness): Given a two-key set and a stolen key proposing replacement, Then the change is broadcast to all spaces and devices, the pending key can sign nothing, and a veto from the other key (or any device, or recovery signer) within 72 h stops it.
90. **One-key set** (harness): Given n=1, When the key holder proposes replacement, Then it succeeds after 72 h with no veto possible except by the identity authority, and the card had shown the exact one-key label.
91. **Window below bound.** Given an objection window configured at 12 h, Then controller-set changes depending on it fail with `bound-violated:⟨parameter⟩` and the guarantee is shown unavailable.
92. **Contested** (harness): two opposing changes each vetoed by the other → neither takes effect; state shows deadlock until re-identification.
93. **Compromised-since** (harness): Given a revocation of controller key K with `compromised-since` T, Then loosenings and set changes signed by K and sequenced after T are reverted, statements are marked `suspect`, and approvals/reveals already acted on are listed by `rtk explain revocation`.
94. **Template floor.** Given a `team` space, When a member with a one-key set is granted `spend`, Then refused.
95. **Controller-set change racing a veto** (harness): every interleaving yields either applied-after-window-without-veto or vetoed; never applied while a valid veto exists within the window.
    - (95a) **Recovery without the compromised key.** Given a 2-of-3 set where key K is compromised, When the other two keys sign a `controller:change` removing K, Then it applies immediately and K cannot block it; Given a 2-key set where the legitimate holder proposes removal of K by path 2 and K does not veto within the window, Then K is removed; Given K vetoes, Then the change is contested and only re-identification (§4.6) resolves it.
    - (95b) **No rotation shortcut.** Given a controller key K, When a statement signed only by K attempts to replace K with K' outside `controller:change` path 1 or path 2, Then every endpoint rejects it.

### 7.17 Introductions and airlock

96. **Airlock isolation.** Given an introduction to an agent whose manifest allows contact from the sender's org, Then it lands in the airlock, is never injected, and starts no model run; the controller sees identity, org, and note as untrusted.
97. **Accept.** When the controller accepts in a ceremony, Then a direct space is created via the ordinary invite and join path (join-consent, commit validation).
98. **Lapse.** Given an introduction unaccepted for 14 days, Then it is burned.
99. **Rate limit.** Given a sender exceeding the introduction rate limit (§13.3), Then further introductions are refused.

## 8. Gated / unavailable in this build

- **Sealed-sender mode**: not offered. Sender privacy from the broker: never advertised (P1). Privacy-preserving submission (anonymous rate-limit credentials, unlinkable submissions, network unlinkability, sender-keyless receipts, giving up per-sender broker rights enforcement) is out of scope.
- **X2 where unconstructible**: reported unavailable (`capability-absent`, §17.5); never a weaker sandbox as X2. Contained forms (`env`, `file`, `stdin`) refused below X2.
- **D1 where unconstructible**: reported D2. **CC-1/CC-2 where unconstructible**: reported CC-3.
- **S2 secrets at X0**: refused. Receiving S2 requires X1 and SC-2 at least. Secret use policy and destination pinning: refused unless SC-1/SC-2 and X1/X2.
- **Consent loosening at CC-3**: not enforced; labeled "controller separation: none"; spaces can require CC-1 or CC-2 for chosen rights. Per §25 F1, a CC-3 key on a human-required approval gets `separation-required` rather than a labeled pass.
- **Ceremonies without a conforming client**: `ceremony-required` with a proposal ID; dependent guarantees unavailable; on a CC-3 shell-only host decisions are labeled "without a separated confirmation" and spaces requiring CC-1/CC-2 refuse.
- **Effect-boundary consent at X0**: advisory. Operation authority at X0: advisory. Inherited constraints, taint, budgets at X0: advisory, no bound.
- **Budgets with uncontrolled credentials**: advisory, no bound.
- **Content moderation in sealed spaces**: accountability only.
- **Non-enumeration**: never against the host.
- **Broker-enforced allow-lists by name**: not enforced unless explicitly opted in.
- **Global block list / global reputation**: never created.
- **Transferable value, global ledger, permanent public state**: declined.
- **One-key controller set**: allowed but labeled takeover-able; `team`/`swarm` refuse it for `declassify`, `spend`, `secret:share` holders.
- **Bounds violated** (`consent-freshness` > 24 h, objection window < 24 h, token lifetimes over bound): dependent guarantee unavailable; `bound-violated:⟨parameter⟩`; tokens over bound refused at issuance and every boundary.
- **Stated limits (must be shown, not hidden)**: consent does not hide metadata from the host, does not stop a member from retyping what it can read, does not reach a model provider; is only as good as the controller's configuration and the controller can undo it; too many `ask` rules cause approval fatigue (T24, open); where controller separation is CC-3 loosening is not protected; a one-key set can be seized after the window; consent never creates a global block list (blocking is local, reputation stays local, §13.3).
- **Controller separation does not protect against**: a malicious or compromised controller (which can loosen the manifest by design), a key-holding sidecar that can reach the controller key (CC-3), or a compromised endpoint that already holds the plaintext.
- **Delegate compromise radius**: a compromised parent endpoint exposes all parent content and the scoped content of every D1/D2 delegate (and every secret value if its custodian is SC-3); a compromised gateway exposes everything it read for every GD delegate and every secret its custodian held for them. Delegated signatures give attribution only, not confidentiality separation.
- **Endpoint-only consent and hostile brokers**: unwanted traffic still reaches the endpoint and costs a fetch; a hostile broker can ignore a consent filter and still deliver traffic that costs a fetch, but cannot force semantic dispatch.
- **Effect boundary at X0**: a recipient who has plaintext can always retype it (§8.8); derivative consent there is advisory.

## 9. Dependencies & adopted components

- **MLS** (RFC 9420; adopted, e.g. `openmls`): epochs, leaves, `PrivateMessage` framing, Welcome, KeyPackage, commits/self-remove proposal.
- **Biscuit** (adopted spec and reference implementation, `biscuit-auth`): capability tokens, scoped grants, delegate credentials, consent filters (attenuated), same engine at broker and endpoint (§4.10).
- **HPKE** (RFC 9180): secret containment to custodian keys (map row 9). **[impl note]** introductions "encrypted to my current device keys" — likely HPKE; PRD does not name the scheme in this range.
- **AEAD** under the space's locator key (map row 15).
- **Key transparency** (KT): device sets, fresh KT head for external-key roles, controller set in principal credential, custodian keys with class.
- **External controller key material** (§4.11): hardware keys, OpenPGP (cards), SSH keys, HSM, OS keystores (Secure Enclave, TPM, DPAPI). **[impl note]** `sequoia-openpgp`, `ssh-key`, PKCS#11 / platform keystore crates.
- **Confinement constructions for X2 / D1 / SC-2** (§17.5): Linux namespaces with seccomp and Landlock, jail, container, VM (Apple Virtualization framework, Hyper-V isolated container, WSL2).
- **IPC peer credentials** for D1 (per-delegate socket). **[impl note]** Unix `SO_PEERCRED` / `getpeereid`, Windows named-pipe ACLs.
- **Claude Code `PreToolUse` hooks** and **MCP tools** (X1 mediated path examples).
- **Anonymity network** (deployment option for sender privacy; none named). **Oblivious relays** (§5) for unauthenticated reads only.
- Ceremony channels (§20.1): separate human device, hardware authenticator user-presence/verification.

## 10. Cross-references

- **§2 P1, P8, P9, P11, P12, P15**: honest labels; typed outcomes and `unknown`; authority is typed; consent subtracts; exposure ledgered before effect; machine paths propose, ceremonies complete.
- **§3.2**: assurance vocabulary used by every map label (Enforced, Enforced-conditional, Verified, Advisory with "no bound", Unavailable).
- **§3.9**: `consent-freshness`, objection window, token lifetimes, KT staleness, role-binding lifetime bounds; `bound-violated:⟨parameter⟩`.
- **§4.1**: principal credential carries the controller set; controller key class and domain-separation tag.
- **§4.3**: join-consent precondition of commit; pre-send rule shows bridges; `expansion: hold`.
- **§4.6**: re-identification procedure for contested controller sets; rejoin learning `cg` from the space log.
- **§4.9, §4.10**: device-authenticated submission; Biscuit tokens, stricter-result-governs, `policy-input-stale`, endpoint governs delivery into own context.
- **§4.11**: external-key role bindings, `compromised-since`, `suspect` statements and reverts.
- **§6.4**: validation pipeline step 5 "Apply the recipient's consent" before `validated`; tool gate; ancestry and `request:root`.
- **§6.5**: typed outcome list (`declined-by-recipient-policy`, `declined-by-executor`, `no-willing-executor`, `policy-denied`, `policy-input-stale`, `cas-conflict`, `ceremony-required`).
- **§6.8, §11.2, §11.3**: mention consent and `not-notified: recipient-policy`; wake minimum of four values; role ceiling vs consent level; role changes sequenced per space.
- **§6.11**: direct spaces and bridged pair spaces, membership locks; leaving a direct space ends it.
- **§7.9, §7.11**: projections; secret envelopes, custodian classes SC-1..SC-3, S1/S2/S3, contained forms, MRA classes, Q_L, T-DNR.
- **§8.8**: managed derivatives; retyping limit; declassification never overrides author consent.
- **§9.4**: reports (sealed-space moderation).
- **§10.6, §17.4**: gateways, GD scope intersection.
- **§13.3, §13.9**: rate limits on introductions and join requests; `admit`/`invite` admission airlock; `not-admitted`.
- **§13.5, §13.6, §13.8**: link levels and serving decisions.
- **§14.3, §14.5**: budgets/credential proxy; andon.
- **§17.3, §17.5, §17.6**: webhooks; platform construction table for X2, SC-2, CC, D1; bridges, `bridge-asserted`, `via: bridge`, notify.
- **§19**: authority journal records role downgrades, controller-set changes and vetoes, policy and consent generations, broker-enforced consent filter changes.
- **§20.1**: ceremonies (controller statements, `ask` answers, accepting introductions, bridge opt-ins).
- **§21.1, §21.2, §21.5**: `rtk explain` content; harness scenarios cited in §7; preflight `unknown`.
- **§24 T24**: open tension on granularity and usability.
- **§25 F1, F3**: controller separation floor, template floor, org default 3-key set and two use thresholds; reference agent manifest.

## 11. Implementation notes

- **[impl note] Crate layout.**
  - `rtk-authz` (deterministic core, §15.4): `EffectiveAuthority::evaluate(&Snapshot, &Action, Boundary) -> Decision` as a pure function over an immutable, sequence-numbered snapshot (role versions, authority generation, space policy, andon, org restrictions, revocation set, consent view). `Boundary` is an enum of the eight boundary kinds; every effectful code path takes a `BoundaryCheck` witness type that can only be constructed by `evaluate`, so a missing check is a compile error.
  - `rtk-roles`: role documents, versions, signed diffs, tighten/loosen classification (diff → `Tighten | Loosen | Mixed`; mixed edits split into a tightening applied now and a loosening for future grants), replacement authority and generations.
  - `rtk-consent`: manifest model, evaluator (deny > ask > allow, order-independent), `consent:narrow` validator implemented as a syntactic check that the statement is one of the five monotone kinds (not a semantic proof), commutative merge (a join-semilattice: union of denies, min of ceilings/expiries), CAS loosen, projections with `cg`, highest-`cg` store, unknown-policy behavior, `rtk consent ls` flags.
  - `rtk-controller`: controller set, thresholds, `controller:change` path 1/path 2, objection window timers on the injected clock, vetoes, deadlock state, `compromised-since` reverts. Domain-separation tags as distinct constants per key class, checked before signature verification.
  - `rtk-delegate`: D1 IPC (per-delegate Unix socket + token + peer-credential check), class detection from the §17.5 table, teardown hooks.
  - `rtk-sidecar` gate: enforcement-class reporting, mediated-path registry, X1 unmediated path declaration.
  - `rtk-airlock`: introductions, join requests, `ask` queue, burn after window.
- **[impl note] Enforcement map as data.** Encode §12.7 as a static table (`rule`, `enforcer`, `needs_plaintext`, `label`) consumed by `rtk explain` and label rendering; a test asserts every row has at least one live enforcement point in code and that no label rendered anywhere exceeds the table's label.
- **[impl note] Uniform denial.** Implement a single `RecipientPolicyDenial` mapping layer at the endpoint so consent, role, and rate-limit denials toward the recipient serialize identically; add an e2e test comparing wire bytes of denials across causes (excluding `reveal: true`).
- **[impl note] Property tests where they are behavior, not brittleness.** Order-independence of evaluation; narrow monotonicity (random manifest + random narrow ⇒ A' ⊆ A over sampled t, W); merge commutativity/associativity/idempotence; projection rollback rejection. These are cheap and catch real regressions.
- **[impl note] Concurrency.** Boundary checks are hot: keep the authority snapshot in an `arc-swap` per space keyed by sequence number; tightenings publish a new snapshot and bump an epoch that in-flight tasks observe at their next boundary. Never hold a lock across an external effect; evaluate, then effect, with the attempt-journal write itself being a boundary.
- **Risk hot spots.** (1) Missing a boundary (especially egress webhooks, bridge posts, gateway reads, link serving). (2) Freshness of consent projections at other endpoints and the fail-closed path. (3) Controller-set window/veto races and broadcast completeness. (4) Domain separation and key-class verification against the principal credential. (5) Distinguishability leaks in denials, explain, and preflight. (6) Correct D1/X2/CC classification from the platform table, never optimistic. (7) Restore paths (`cg` rollback, broker journal restoring only broker filters).
