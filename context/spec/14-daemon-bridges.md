# 14 — Headless daemon (`rtkd`), interaction surfaces, CLI; Bridges

Source: `context/PRD.md` lines 3429–3630 (§17.5 "The headless daemon and its interaction surfaces", §17.6 "Bridges: the human on-ramp"). Cross-referenced definitions were resolved from §3.9, §4.3, §4.9, §6.5, §6.9, §6.11, §6.12, §6.15, §7.5, §7.10, §7.11, §10.2, §10.6, §11.5, §12.5, §12.6, §12.9, §13.5, §17.2, §17.3, §20.1, §21.2, §22.3, §22.6, decisions B3/B4/D4/E1/E3/E4/F2/F3, and Appendix B. Anything marked **[impl note]** is a suggestion of this spec's author, not a PRD requirement. Text in quotation marks or `code` is the PRD's exact wording and MUST be preserved verbatim by implementations (UI strings, typed outcomes, field names).

## 1. Scope

This range defines how Ratatoskr is packaged and reached on a single machine, and how humans on third-party platforms are brought in. §17.5 specifies the headless-first daemon `rtkd` (a single signed binary run as several privilege-separated processes: Endpoint, Custodian, optional Embedded broker, optional Gateway, optional Bridges, Sandbox launcher), how credential-bearing tool calls route through the §7.11 custodian/sidecar machinery (bound adapters MRA-1..MRA-3 versus labeled pass-through MRA-4), the per-platform/per-install **minimum construction** table that decides which custodian class (SC-1/SC-2/SC-3), enforcement class (X1/X2), controller class (CC-1..CC-3) and delegate class (D1/D2) the daemon may honestly report, the eight interaction surfaces (CLI `rtk`, Local API, opt-in Loopback HTTP, Library/C ABI, MCP, Gateway HTTPS, URLs, Webhooks and bridges) that all reach the same typed operations and typed outcomes, the local web frontend classification, the `rtk up` plug-and-play bootstrap, and declarative TOML configuration that holds only handles. §17.6 specifies bridges: three modes (**notify**, **relay-sealed**, **mirror**) ordered by what the platform learns; the closed fixed notice schema (≤512 bytes) sent by the recipient's own endpoint; relay-sealed email with mandatory IETF header protection and its enumerated unprotected fields; the seven platforms (Slack, Discord, Microsoft Teams, Email, GitHub and other forges, SMS/MMS, voice) with their transports and inbound authentication; identity of bridged humans (`bridge-asserted` versus linked with `via: bridge` and `on_behalf_of`); typed operations from a bridge becoming ceremony-confirmed **proposed operations**; what a human can do through a bridge (send with attachments, start talking → bridged pair space or direct space, see updates via digests, answer approvals via locator only); the outbound, notify and inbound decision pipelines; burn, per-author per-platform consent, ledger, secrets exclusion, outbound effect class, loop suppression; and the assurance statement for each property.

## 2. Entities & data

### 2.1 `rtkd` install

| Field | Values / invariant |
|---|---|
| binary | One **signed** binary, `rtkd`. "One install, separated by privilege." |
| service host | Linux: systemd. macOS: launchd. Windows: a Windows service. |
| architectures | x86-64 and AArch64. |
| platform tier | Tier 1: Linux, macOS, Windows. Next tier: FreeBSD. Mobile platforms: only through the SDK (not `rtkd`). |
| install type | `system` (privileges at install time: `rtk install --system`), `user` (`rtk up`, no privileges), `container`, plus orthogonal `remote custodian` (SC-1 on any platform). |
| frontend | None. "Ratatoskr is headless first (P15)." A frontend is a separate project using the same Local API; nothing depends on one existing (B3: reference frontend is a separate first-party project). |

### 2.2 Processes (privilege separation)

Each process holds only what its job needs. Processes talk over authenticated local IPC (§4.9) and **fail closed** when a peer they need is missing.

| Process | Holds | Exposes | Never |
|---|---|---|---|
| **Endpoint** | Device keys, MLS state, the local store | The local API | Loads network-capable extension code (§16.6), holds a custodian key, or receives a secret value, including during creation |
| **Custodian** | Custodian keys, secret envelopes, budget slices, and bound-use adapters (§7.11) | The use API, to the gate only; the ingest API, to a local creator only | Returns a value to any caller, except a `reveal` that a ceremony authorized (§20.1) |
| **Embedded broker** (optional, §5.1) | Ciphertext, headers, journals | The wire protocol | Holds an endpoint key |
| **Gateway** (optional, §17.4) | MLS keys for its delegates' scope, and its own custodian | REST, SSE, MCP, instruction pages | Shares memory with the endpoint |
| **Bridges** (optional, §17.6) | Platform credentials, as handles used through the custodian's bound adapters; MLS keys only for mirror and relay-sealed attachments | Platform connections | Receives a secret envelope |
| **Sandbox launcher** (X2, §12.6) | Nothing persistent | Launches confined agent runs, with per-process secret mounts | Runs agent code with access to any key |

Process-to-process edges from the PRD's diagram (normative data flow):

- `rtk` CLI, SDK and C ABI, MCP adapter, separate frontend project → **Local API** (socket or pipe with peer credentials) → Endpoint process.
- Endpoint process contains: device keys, MLS, store, validation pipeline and dispatch gates, and the **Notify sender** ("fixed schema, ledger before every notice"). Notify is sent from the Endpoint process, not from a Bridge process.
- CLI → Custodian: "secret put: value goes to the ingest API only".
- Endpoint → Custodian: "use requests only, after the gate checks authority and policy". Custodian holds custodian keys, use policy, budgets, bound-use adapters, destination pinning, scrubbing.
- Endpoint → Sandbox launcher: "X2 runs where the platform table provides them, network and file gate".
- Custodian → Sandbox launcher: "bound adapters build requests; contained uses substitute inside the gate, mounts per process".
- Endpoint → Gateway (optional): "delegate scope checks, ledger before every reply".
- Endpoint → Bridge processes (optional): "declared plaintext recipients for mirror and relay-sealed, ledger before every post".
- Endpoint → Embedded broker (optional): "ciphertext and headers only".
- Endpoint ⇒ Remote broker: "wire protocol over TLS, endpoints dial out".
- Gateway ⇒ R1 agents: "HTTPS with delegate credentials".
- Bridges ⇒ chat, mail, forge, and phone platforms: "platform APIs, under the network policy".
- Notify sender ⇒ platforms: "fixed-schema notices, under the network policy".

### 2.3 Credential-bearing tool call routing

| Case | Behavior | Label |
|---|---|---|
| Reviewed adapter exists for the service | Sidecar admits only the adapter's closed grammar; projects responses to the schema the tool needs (MRA-1 to MRA-3). Outside grammar: `secret-use-denied: outside adapter` (§7.11). | Opacity of the MRA class |
| No adapter | **Pass-through**: credential substituted only toward the pinned origin; everything else the tool does is allowed; responses return unprojected after scrubbing. | "contained but reveal-equivalent, labeled as such" (MRA-4) |

Adapter coverage priority (§17.5 order; E1 gives the normative build queue): (1) cloud CLIs and SDKs (SigV4 re-signing, token exchange); (2) git over HTTPS and SSH ("the sidecar as SSH client, never an agent socket"); (3) package registries ("injection with the redirect rule"); (4) CI runners ("mostly pass-through until per-step adapters exist"). Until an adapter exists, pass-through keeps "the value ... out of the process, context, logs, and other origins, and every use is audited."

### 2.4 Platform separation (minimum construction) table

Classes reported: SC-1/SC-2/SC-3 (custodian, §7.11), X0/X1/X2 (enforcement, §12.6), CC-1/CC-2/CC-3 (controller, §12.9), D1/D2 (delegate, §12.5). "Unavailable" is reported as `capability-absent`.

Why the table exists (PRD rationale, binding on how rows are read): the processes are not equally separated everywhere. "a user-mode service cannot create durable OS identities without installation privileges", macOS App Sandbox "is applied through entitlements to signed applications and does not wrap arbitrary agent programs", and Windows AppContainers and restricted tokens "differ from Linux namespaces in their network, child-process, and file-system behavior". Ratatoskr therefore fixes, per platform and install type, the **minimum construction** for each class, reports a class as **unavailable** (`capability-absent`) where the construction cannot be built, and "never reports a weaker mechanism under a stronger class's name." Controller separation (CC-1 to CC-3, §12.9) and delegate isolation (D1, §12.5) follow the same table.

| Platform and install | SC-2 (custodian separation) | X2 (agent confinement) | Reported otherwise |
|---|---|---|---|
| **Linux, system install** (privileges at install time) | Custodian runs as a dedicated system user created at install. Keys in a file readable only by that user, or sealed to the TPM. Its sockets accept peers by `SO_PEERCRED`. | Agents launched by the sandbox launcher in user, mount, PID, and network namespaces, with seccomp (denying `ptrace` and `process_vm_*`) and Landlock; the only network route is the gate's proxy. | — |
| **Linux, user install** (`rtk up`, no privileges) | Only toward agents the launcher confines: custodian runs as the user outside the agent's namespaces; Landlock and the mount namespace hide its keys and sockets; seccomp denies process inspection. An unconfined agent running as the same user gets **SC-3**. | As above, where the kernel allows unprivileged user namespaces; otherwise unavailable. | SC-3 and X1 at most for unconfined agents |
| **macOS, system install** (administrator at install) | Custodian runs as a dedicated role user under a launchd daemon, keys in a file or keychain item readable only by that user. | A Linux VM started through Apple's Virtualization framework, whose only network path is the gate. App Sandbox is used for Ratatoskr's own signed processes and is **not** presented as X2 for third-party agents. | X1 at most where no VM is configured |
| **macOS, user install** | **Unavailable.** Agents running as the same user get SC-3. | The VM construction, if the user can run one; otherwise unavailable. | SC-3, X1 |
| **Windows, system install** (administrator) | Custodian runs as a dedicated virtual service account, keys under that account's DPAPI scope or in the TPM, and a named pipe whose ACL admits only the gate. | A Hyper-V isolated container or a WSL2 VM started by the launcher, whose only network path is the gate. AppContainer and restricted tokens confine Ratatoskr's own processes and are **not** presented as X2 for arbitrary agents. | X1 at most where neither is available |
| **Windows, user install** | **Unavailable.** SC-3. | Unavailable. | SC-3, X1 |
| **Containers** | Only when the custodian runs in a separate container with a distinct UID, no shared PID namespace, and no shared volume with the agent. | Only when the runtime lets the launcher create nested namespaces, or the agent runs in its own sibling container whose only network is the gate. | SC-3, X1 |
| **FreeBSD** (next tier) | A separate user, with Capsicum for Ratatoskr's own processes. | A jail with a VNET whose only route is the gate. | — |
| **Any platform, remote custodian** | **SC-1**: custodian on another machine, an HSM, or a credential service, reached only through the use API. | Unaffected | — |

Class report record **[impl note]**: `{platform, install_type, sc_class, x_class, cc_class, d_class, basis: attested|declared (F2), construction_id}`; F2 requires every earned class to be shown with its basis (`attested` or `declared`).

### 2.5 Interaction surfaces

| Surface | For | Authentication | Notes |
|---|---|---|---|
| **CLI** `rtk` | Agents with a shell, humans, scripts | Local IPC to the daemon | `--json` output with a stable, capability-identified schema; exit codes map to typed outcomes (§17.2). Interactive ceremony mode only as §20.1 allows. |
| **Local API** | Frontends, SDKs, any local program | Unix socket or named pipe with peer credentials (§4.9) | HTTP/1.1 and JSON over the socket, described by OpenAPI, so `curl --unix-socket` works; server-sent events for streams |
| **Loopback HTTP** (opt-in) | Tools that cannot use a socket | A per-client token in the `Authorization` header, a `Host` check, and an Origin allowlist (§4.9) | Off by default |
| **Library** | Rust programs and other languages | In-process, as the caller's device | The Rust crate is the reference. A C ABI and generated bindings serve other languages. Secret values are typed so that they cannot be printed or serialized (§22.8). |
| **MCP** | Agent harnesses | stdio, or HTTP with OAuth at the edge (§4.8) | The same operations, as tools |
| **Gateway HTTPS** | R1 agents with `curl` | Delegate credentials (§17.4) | Remote |
| **URLs** | R0 agents with `wget` or a fetch tool, and humans | None | L0 handles, instruction pages, locator pages, and Atom and JSON Feed feeds of Listed **transparent** spaces only. Sealed content is never in a feed. |
| **Webhooks and bridges** | External systems and humans | §17.3, §17.6 | |

Local IPC details (from §4.9): Unix socket inside a directory with mode 0700 owned by the user, or a named pipe with a restrictive ACL; peer credentials (`SO_PEERCRED`, or the named-pipe client token) checked against the allowed user ID; each agent gets its own token on hosts that run several agents. Loopback HTTP: per-client token in `Authorization`, a check that `Host` names the loopback address, and an Origin allowlist, against DNS rebinding.

### 2.6 Local web frontend classification

A web interface served by the user's own daemon over loopback = **locally installed bundle** (§3.4, path 3d): code comes from the user's own signed install. A web interface served from a host origin = **host-trusting**.

### 2.7 `rtk up` result

Creates: an identity, a recovery code, a note-to-self space; starts an embedded broker when no broker is configured. Default templates: `solo` and `direct` (§6.15). Install type: user install. Label shown before first use of each space; with embedded broker and no independent witnesses the label is *sealed*, never host-confidential (§7.6).

### 2.8 Configuration

Declarative files in TOML plus the same operations through the API. Configuration holds **handles** (§7.11), never a secret value.

### 2.9 Bridge (mirror / relay-sealed attachment)

| Field | Invariant |
|---|---|
| bridge principal B, devices | An endpoint and member that holds keys and runs in its own process. Device certificates carry key custody `operated-by ⟨bridge operator⟩`. |
| mode | `mirror` or `relay-sealed`. |
| platform | Named platform receiving plaintext (declared plaintext recipient, §7.5). |
| declared operator | Operator and infrastructure. A host-operated bridge, or one that declares no operator, counts as host-operated (§3.4, path 4). |
| attachment capability | Descends from attaching principal's `bridge:attach` capability; revoking the registrant stops it (§4.7). |
| approval | Whatever the space requires (§6.9). For a mirror bridge: a `standing-scope` approval naming the platform and stating "this platform keeps what it receives." |
| outbound effect stance | E3; declared on the attachment: chat platforms default `duplicate-tolerant`; email and SMS (and phone, §10.6) `at-most-once`. |
| platform generation | Component of the post `effect_id` per `(attachment, message, platform generation)` (§10.6). |
| own post IDs | Kept to suppress re-ingest of its own posts (§11.5). |

### 2.10 Notify registration

| Field | Invariant |
|---|---|
| registrant | The recipient principal itself (`rtk notify add`). Nobody can register notify on another principal's behalf. |
| sender | The recipient principal's own endpoint. |
| platform | Delivery service; not a member of any space; holds no keys. |
| space(s) and per-space `space_alias` | Alias chosen by the recipient in its own configuration, ≤32 characters. |
| event opt-ins | Base events always eligible: `new-message`, `new-member`, `request`, `decision-pending`, `digest`. Opt-in each: `mention`, `reply`. |
| sender_alias opt-in | Off unless opted in; then only aliases from the recipient's own contact list. |
| digest choice | "every message", "mentions and replies only", or "a periodic summary of new members, new messages, and open requests". |
| digest cadence | immediate, hourly, or daily. |
| `effect_id` | Per `(registration, digest or notice)` (§10.6). |

### 2.11 Notice (fixed schema; closed; total size ≤ 512 bytes)

| Field | Type / rule |
|---|---|
| `event` | One of `new-message`, `new-member`, `request`, `decision-pending`, `digest`, and, only if the recipient opted in to each, `mention` and `reply`. |
| `space_alias` | ≤32 chars, recipient-chosen. Never the space's name, a thread title, or any string another principal supplied. |
| `count` | Bucketed: `1`, `2–5`, `6–20`, or "more". |
| `locator` | §6.12 locator (native `ratatoskr:loc/<key-id>.<sealed>` or web `https://<home-broker>/r#<key-id>.<sealed>`). |
| `sender_alias` | Only if opted in; only an alias from the recipient's own contact list. Never a display name another principal chose. |

Nothing else is sent. Timing is disclosed by the act of sending; digests coarsen it.

### 2.12 Relay-sealed email message

- Path: sender's endpoint → MLS → **bridge decrypts to plaintext** → OpenPGP or S/MIME encryption to the human's bound key (bound to their principal, §4.11) → mail providers → human's mail client.
- Encrypted part contains: the real Subject, any thread title, attachment names, MIME structure.
- Outer Subject: a fixed placeholder.
- Unprotected fields (visible to mail providers; listed on every relay-sealed attachment approval and every label): envelope and header sender and recipient addresses (the bridge's address and the human's), the Date, the message size, the outer MIME structure (one encrypted part), `Message-ID`, `In-Reply-To`, `References` (random per message: reveal reply structure, no content), the transport path, and timing.

### 2.13 Platform catalogue

| Platform | Transport | Inbound authentication (ingest contract, §17.3) | What the platform sees in mirror mode | Notes |
|---|---|---|---|---|
| **Slack** | Bot and events APIs | The platform's request-signing secret (HMAC) | Everything mirrored | Threads map to threads. Mentions map only for linked accounts. |
| **Discord** | Bot gateway and interactions | Ed25519 signatures on interactions | Everything mirrored | Channels map to threads. Slash commands become proposed operations. |
| **Microsoft Teams** | Bot framework and Graph APIs | The platform's signed bearer tokens, verified against its published keys | Everything mirrored | The customer tenant's own retention and compliance rules also apply there |
| **Email** | SMTP, and IMAP or JMAP | OpenPGP or S/MIME signatures from a key bound to the principal give `member-verified`, if made within `mail-signature-window` (§3.9) and, where the signature covers the recipients, addressed to the bridge. Any other signature gives `bridge-asserted`, with the reason shown. DKIM authenticates a domain, not a person, and gives `bridge-asserted`. | Mirror: every provider on the path sees everything. Relay-sealed: the listed fields. | Relay-sealed is the default for a human with a bound OpenPGP or S/MIME key |
| **GitHub and other forges** | App webhooks and APIs | The forge's webhook HMAC | Everything mirrored into issues or comments | Usually notify or ingest-only, because forge content is often public |
| **Phone: SMS and MMS** | A telephony provider's messaging API | The provider's request signature | The carrier and the provider see every message | Short replies; attachments by MMS |
| **Phone: voice** | A telephony provider's voice API, into a call (§6.14) | The provider's request signature | The carrier, the provider, and any speech-to-text service hear everything | Speech recognition is a declared plaintext recipient |

Ship order and milestones (E3): email, Slack, GitHub, Discord, SMS, Microsoft Teams, then voice once B4's call transport exists. Each platform: `notify-egress` milestone (keyless fixed-schema sender, no inbound path) and `ingest/mirror` milestone (member bridge in mirror mode, plus relay-sealed for email, with its inbound path). Telnyx is the reference telephony provider; Twilio a second provider profile behind the same interface.

### 2.14 Bridged identities

| Kind | Representation | Rights |
|---|---|---|
| **Bridge-asserted** | `bridge-asserted: slack:T123/U456` (platform:workspace/user form) | Lowest trust floor above `external`. Only the bridge vouches for the mapping. Guest rights ceiling (§13.5). Cannot be a controller, cannot approve, never counts toward a threshold, holds no MLS leaf. Has no manifest. |
| **Linked** | Principal identity with `via: bridge`, the bridge's signature, and `on_behalf_of` | "still only as authentic as the platform account". Never more than the guest ceiling unless space policy allows a named higher ceiling for linked accounts. Typed operations always confirmed. |

Guest ceiling (§13.5): `send` in named threads, no wake, and none of `invite`, `admit`, `declassify`, `spend:*`, `project`, `burn`, `role:*`, `space:admin`, `wake:multicast`, `mention:all`, `request:root`, `list`, `link:create:*`, `webhook:*`, `bridge:attach`, `secret:create`, `secret:share`, `call:start`, `template:apply`, or any right whose operation class is `act`, `spend`, `control`, or `membership`.

### 2.15 Platform link

Two-sided ceremony record: bridge-posted one-time code → human enters it on a device of their principal → that device signs the link (§20.1). Fields **[impl note]**: `{principal, platform, platform_account_id, bridge, code_digest, signed_at, device_signature}`.

### 2.16 Proposed operation

Created from a typed operation arriving through a bridge (a slash command, a button, an email subject keyword). It is prose until confirmed. Resolved by: the linked principal confirming in a ceremony on one of its own devices, or the space's policy routing it to an approver (§6.9). A human with no enrolled device cannot confirm; their proposed operations go to an approver or lapse.

### 2.17 Bridged pair space (§6.11, used by §17.6)

`membership: bridged(B, u, Q)`: bridge principal B (operated devices), platform identity u (bridge-asserted or linked to P), counterpart Q; plus P's devices if u is linked to P and P has enrolled devices. u holds no leaf. Locked: no device of any other principal, no second bridge. Label: computed with B and its platform as declared plaintext recipients; never host-confidential when B is host-operated; at most *sealed* otherwise. Never called direct. Wording on every surface: "Bridged conversation with ⟨u⟩ through ⟨bridge⟩ on ⟨platform⟩. The bridge operator and ⟨platform⟩ read everything here." The words "direct" and "just the two of you" never appear.

### 2.18 Rendered placeholders (exact strings)

| Situation | Rendering |
|---|---|
| Author has no per-platform opt-in, or projection stale/missing | "a message you cannot see here; open it in a native client," with a locator |
| Secret message | "A sealed secret was shared here. Open it in a native client," with a locator |
| `view-once` / `after-n-reads` message | Placeholder with a locator only (never mirrored or relay-sealed); notify carries only `new-message` |
| Burn after mirror post | "copied to Slack at 14:02; deletion requested, not guaranteed." (platform name and time vary) |
| Relay-sealed UX | "encrypted from the bridge to your key; the bridge operator can read it," and never "end to end" alone |
| Mirror declared-destinations line | "content here reaches Slack workspace ⟨name⟩." |
| Notify declared-destinations line | "Activity of this space is reported to ⟨platform⟩ for 1 member (notify)." |
| Mirror attachment approval | "this platform keeps what it receives." |
| Bridged pair offer | "the bridge operator and the platform read everything here" |

### 2.19 Bridge modes, by how much the platform learns

| Mode | What reaches the platform | Label effect | Bridge is |
|---|---|---|---|
| **notify** (the default way for a human to hear about activity) | Only the fixed notice schema (§2.11), sent by the recipient's own endpoint | "Metadata, exactly as listed." Shown to other members as a declared destination. | Not a member; holds no keys; a delivery service that one principal's own endpoint sends fixed-schema notices to |
| **relay-sealed** (email with OpenPGP or S/MIME) | OpenPGP or S/MIME ciphertext addressed to the human's own key, bound to their principal (§4.11), plus the unprotected mail fields (§2.12) | "The bridge operator is a plaintext recipient. Mail providers see the listed fields." | A member endpoint holding keys, in its own process; a declared plaintext recipient |
| **mirror** | Plaintext of the bridged threads, attachments included | "The platform and its operator are plaintext recipients", named in the declared-destinations line: "content here reaches Slack workspace ⟨name⟩." | A member endpoint holding keys, in its own process; a declared plaintext recipient naming the platform |

Relay-sealed "is not one end-to-end channel from the sender to the human": the bridge decrypts to plaintext, and "The bridge operator reads everything."

Notify is not "content-free": the PRD states that calling a notification "content-free" would be false, "because names, counts, and timing are information, and a name chosen by another person can carry a message." Notify mode therefore "sends exactly this, and nothing else" (§2.11).

### 2.20 The bridge bar (acceptance criterion for §17.6 as a whole)

Bridges bring humans in "without asking them to install anything first." The bar: "**a human can send a message with attachments, start a conversation with a person or an agent, and see what is new (new people, new messages, new activity) from a channel they already use**, and is told plainly what that channel can read."

## 3. Typed operations

All operations are reachable from every surface (§2.5) with identical typed outcomes. Every CLI command accepts `--json` with a capability-identified schema and maps its typed outcome to a documented exit code (§17.2). Any ceremony-requiring decision invoked without a ceremony channel returns `ceremony-required` with a proposal ID (§20.1).

### 3.1 `rtkd` / `rtk daemon` — start and supervise processes

- Inputs: install type, config (TOML), which optional processes to run (embedded broker, gateway, bridges).
- Preconditions: signed binary; per-platform construction available for each process role.
- Behavior: spawn Endpoint, Custodian, Sandbox launcher, and enabled optional processes; establish authenticated local IPC (§4.9); a process missing a needed peer fails closed.
- Outcomes: `capability-absent` for any class whose construction cannot be built on this platform/install (reported, never downgraded under a stronger name).

### 3.2 Class report (part of `rtk daemon`, `rtk up`, `rtk explain`, `rtk preflight` **[impl note]** placement)

- Output: SC, X, CC, D classes per §2.4 and the CC/D mapping rule (unavailable → CC-3 and D2), each with basis `attested` or `declared` (F2).
- Outcome for unavailable class: `capability-absent`.

### 3.3 Credential-bearing tool call

- Inputs: tool request needing a credential handle; target service.
- Preconditions: §7.11 (custodian SC-1 or SC-2, X1 or X2 on the path; use policy; etc.).
- Adapter present: closed grammar; outside it → `secret-use-denied: outside adapter`; responses projected.
- No adapter: pass-through toward pinned origin, labeled reveal-equivalent (MRA-4). For agent principals, MRA-4 is off by default and granted only per (secret, agent, pinned destination) via a ceremony (D4) — else refused (outcome per §7.11).

### 3.4 Local API request

- Transport: HTTP/1.1 + JSON over Unix socket/named pipe; OpenAPI; SSE for streams.
- Preconditions: peer credentials match allowed user ID; per-agent token on multi-agent hosts.
- Outcomes: the operation's typed outcome; connection refused for wrong peer **[impl note]: reject before HTTP parsing**.

### 3.5 Loopback HTTP request (opt-in)

- Preconditions: loopback HTTP enabled (off by default); valid per-client token in `Authorization`; `Host` header names loopback address; `Origin` in allowlist.
- Outcomes: operation's typed outcome; otherwise rejected **[impl note]: HTTP 401/403/421**.

### 3.6 `rtk up`

- Inputs: none required.
- Behavior: create identity, recovery code, note-to-self space (`solo` template); start embedded broker when none is configured; enable `rtk dm` between two local agents (`direct` template); show the label each space earns before first use.
- Outputs: label *sealed* (embedded broker, no independent witnesses); class report; on macOS and Windows: SC-3 for agents running as the same user, S2 secrets refused to them, and a statement that `rtk install --system` or a remote custodian (SC-1) provides S2.

### 3.7 `rtk install --system`

- Requires OS privileges at install (Linux root, macOS administrator, Windows administrator). Elevation is via the platform's own consent surface **[impl note]**.
- Creates the dedicated custodian identity (system user / role user / virtual service account) per §2.4, enabling SC-2.

### 3.8 `rtk dm` (bridge-relevant forms)

- `rtk dm <principal or handle>`: opens or creates a direct space (§6.11). Outcomes include `declined-by-recipient-policy`.
- `rtk dm --from-bridged <space>`: once u is linked to P and P has an enrolled device, creates a new direct space between P and Q by the ordinary path. History does not move automatically.

### 3.9 `rtk bridge attach` (mirror | relay-sealed) **[impl note: verb names under `rtk bridge`]**

- Inputs: space, mode, platform, bridge principal, declared operator, effect stance (chat default `duplicate-tolerant`; email/SMS `at-most-once`).
- Required rights: `bridge:attach`; approval the space requires (§6.9); for mirror, a `standing-scope` approval naming the platform with the text "this platform keeps what it receives."; capability token lifetime ≤ 1 hour (§3.9); fresh authority (§5.1: stale authority may not create a bridge attachment); template floor: holder of `bridge:attach` needs CC-1 or CC-2 and ≥2 controller keys in built-in multi-party templates (F1).
- Preconditions: space is not locked (direct, solo, bridged pair): `bridge:attach` does not exist there.
- Effects: grows declared destinations → pre-send rule (§4.3) at every member; does **not** opt any author in.
- Outcomes: approved/attached; `ceremony-required` (when approval needs a human ceremony); refused for locked spaces (any commit adding a bridge device to a locked space is rejected and the space becomes `contradicted`); `policy-input-stale` when acting on stale inputs (§4.10); `bound-violated:⟨parameter⟩` when a bound is violated (§3.9).

### 3.10 `rtk bridge detach`

- An **authority event** (§19): E1 committed when durable in the independent authority journal. Stops future crossings.

### 3.11 `rtk bridge link` — link a platform account to a principal

- Two-sided ceremony: bridge posts one-time code to the platform account; human enters it on a device of the principal; the device signs the link (§20.1).
- Outcomes: linked; `ceremony-required` when no ceremony channel; unavailable for a principal with no enrolled device.

### 3.12 Author bridge opt-in / withdraw (`rtk consent` **[impl note]**)

- Opt-in: a rule in the author's manifest naming the bridge attachment, or naming the platform together with the bridge's declared operator, signed by the author's controller; for a human offered as a ceremony before first send; for an agent decided by its controller's manifest (silence = withheld). F3: an agent's opt-in can exist only as a rule naming one attachment (never a whole platform), expiring within 30 days, signed in a CC-1 or CC-2 ceremony; bridge opt-ins are high-risk statements needing two controller keys (F1).
- Withdraw: a narrowing; stops future crossings; recalls nothing.
- Outcomes: `ceremony-required` without a ceremony channel.

### 3.13 `rtk notify add` / remove / list

- Inputs: platform, spaces, per-space `space_alias` (≤32 chars), event opt-ins (`mention`, `reply`), `sender_alias` opt-in, digest choice and cadence.
- Required: the caller is the recipient principal itself; space policy allows notify; fresh authority (stale authority may not create a notify registration, §5.1). Mention/reply opt-in screen states that these events are derived from sealed content.
- Effects: registration appears in the space's declared-destinations line; growth of declared destinations → pre-send rule (§4.3) for others; egress declaration updated and sequenced before any notice (§7.5).
- Outcomes: registered; refused when the space policy forbids notify **[impl note: `policy-denied`]**; refused when registering for another principal **[impl note: `policy-denied`]**; registration removal is an authority event (§19).

### 3.14 Send notice / digest (endpoint-internal)

- Trigger: activity in a space where this principal registered notify.
- Gates: space policy allows notify; registration live; burn feed fresh. Else: no notice.
- Steps: build the fixed schema → write ledger intent (§7.10) → send (E3 `duplicate-tolerant`).
- Outcomes: ledger entry states `authorized` → `possible` → `acknowledged` | `rejected`; retried within horizon; duplicates counted. An oversized notice (>512 bytes) is refused.

### 3.15 Outbound bridge post (mirror / relay-sealed)

- Trigger: message sequenced in a bridged thread.
- Gates (in order; see §4.3 below). Outcomes: "Not bridged"; placeholder-with-locator; withhold (placeholder + locator); ledger intent + attempt record; send. E3: `duplicate-tolerant` (chat) retries and counts duplicates; `at-most-once` (email, SMS, phone) → `outcome-unknown` on ambiguity, resolved by a reconciler with `confirmed-done`, `confirmed-not-done`, or `abandoned`.

### 3.16 Inbound platform event

- Gates: platform signature valid; inside its replay window; deduplicated by event ID; not the bridge's own post. Else: Reject.
- Sealing: unlinked → bridge-asserted (lowest trust floor, guest ceiling); linked → principal, `via: bridge`, `on_behalf_of`, bridge's signature.
- Typed content (command, button, keyword) → proposed operation only; else ordinary message with no wake beyond the bridge's role.
- Ingest sealing effect: E1 deduplicated acceptance keyed `H(source, provider event ID)` (§10.6); dedup keys come only from signed bytes; if the event ID lies outside the signature, the key is the hash of the signed body (E4).

### 3.17 Confirm proposed operation

- Who: the linked principal in a ceremony on one of its own devices; or an approver to whom space policy routes it.
- Outcomes: confirmed → runs under the principal's effective authority (validated against it, never the bridge's own, §10.6); lapsed; `ceremony-required` without a ceremony channel.

### 3.18 Start talking (platform user → bridge)

- Inputs: a handle or pairing code (§13.9) sent to the bridge's own account.
- Bridge states which outcome it will create before creating anything.
- Outcomes: bridged pair space live; direct space opened natively on the user's own device with notify for updates; `declined-by-recipient-policy`; airlock hold (ask) decided in a ceremony; reject with `contradicted` when the lock check fails.

### 3.19 Answer an approval or `ask` via a bridge

- The bridge carries only a locator to the decision. The decision is a ceremony on the human's own device (§20.1). Without an enrolled device the human cannot approve; decisions go to an approver or lapse.

### 3.20 Burn of a mirrored message → platform deletion request

- E3 `duplicate-tolerant`, advisory with no bound; `effect_id` of the burn per attachment; retried within the horizon; the burn stands regardless.

### 3.21 `rtk preflight bridge|notify` (§21.5 cross-ref)

- Submits no action; reports mode, who could read, the disclosure it would add, which authors would be withheld for lack of a platform opt-in, and which rule forbids it.

### 3.22 Feed/URL surface reads

- `GET` of L0 handles, instruction pages, locator pages (`/r` static page), and Atom and JSON Feed feeds of Listed transparent spaces only. Requesting a feed of a sealed space returns nothing sealed **[impl note: 404/`not-visible`]**.

### 3.23 Typed outcome strings used in this range (exact)

`capability-absent`, `ceremony-required`, `declined-by-recipient-policy`, `contradicted`, `outcome-unknown`, `confirmed-done`, `confirmed-not-done`, `abandoned`, `secret-use-denied: outside adapter`, `policy-input-stale`, `policy-stale: sync required` (unknown-policy export refusal, §12.9), `bound-violated:⟨parameter⟩`, `separation-required` (CC-3 key on a human-required approval, F1), `not-visible` (locator), provenance values `member-verified`, `bridge-asserted`, `host-asserted`, and disclosure-ledger states `authorized`, `possible`, `acknowledged`, `rejected`, `not-occurred`, `endpoint-claimed`.

## 4. State machines

### 4.1 Process lifecycle (per `rtkd` role)

| State | Transition |
|---|---|
| starting | → `running` when all needed peers authenticate over IPC |
| starting | → `failed-closed` when a needed peer is missing |
| running | → `failed-closed` when a needed peer disappears (no degraded operation that bypasses the missing peer) |
| failed-closed | → `starting` on supervisor restart **[impl note]** |

### 4.2 Bridge attachment

| From | Event | To |
|---|---|---|
| — | `bridge:attach` request in a non-locked space | `pending-approval` |
| pending-approval | approval in force (`standing-scope` for mirror) | `attached` (declared destinations grown; pre-send rule triggered) |
| pending-approval | approval refused/expired | `refused` |
| attached | detach (authority event) | `detached` |
| attached | attaching principal revoked (§4.7) | `detached` (stops with the capability) |
| attached | standing-scope approval expires | not-in-force (gate G1 fails → "Not bridged") |
| — | any commit adding a bridge device to a locked space | rejected; space → `contradicted` |

### 4.3 Outbound pipeline (mirror / relay-sealed), ordered gates

1. **G1** Mirror or relay-sealed bridge attached by a holder of `bridge:attach`, approval in force, operator declared, and the space not direct? No → **Not bridged**.
2. **G2** `view-once`, `after-n-reads`, or a secret? Yes → **Placeholder with a locator only**.
3. **G3** Author's fresh consent projection names this attachment, or this platform and operator, and the per-message policy allows; burn feed fresh; message not burned? No → **Withhold. Render a placeholder and a locator**.
4. **G4** Bridge's current effective authority holds and the platform passes the network policy? No → **Withhold. Render a placeholder and a locator** (the same withhold node as G3).
5. **G5** Write the disclosure-ledger intent and the attempt record (one append to the execution-evidence journal; cross-linked by `disclosure_ref` / attempt ID).
6. **G6** Send: plaintext for mirror; for relay-sealed, OpenPGP or S/MIME with mandatory header protection.
7. Record outcome → ledger final state.

### 4.4 Notify pipeline

1. **N1** Space policy allows notify, registration live, burn feed fresh? No → **No notice**.
2. **N2** Build the fixed schema: event, own space alias, bucketed count, locator, opted-in sender alias only.
3. **N3** Write the ledger intent.
4. **N4** Send the notice or digest.

### 4.5 Inbound pipeline

1. **I1** Platform signature valid, inside its replay window, deduplicated by event ID, and not the bridge's own post? No → **Reject**.
2. **I2** Sender linked to a principal? No → **Seal as bridge-asserted: lowest trust floor, guest ceiling**. Yes → **Seal with the principal, via bridge, on_behalf_of**.
3. **I3** Carries a command, button, or keyword? No → **Ordinary message. No wake beyond the bridge's role**. Yes → **Proposed operation only. Confirmed in a ceremony on the principal's own device, or by an approver, before it runs**.

### 4.6 Start talking

| Step | Condition | Next |
|---|---|---|
| S0 | Platform user messages the bridge with a handle or pairing code | S1 |
| S1 | Linked to a principal with an enrolled device? | no → S2 (offer bridged pair space, stating "the bridge operator and the platform read everything here"); yes → S1b |
| S1b | User chooses native or platform | native → open `rtk dm` on the user's own device; direct space by ordinary path; notify for updates. platform → S2 |
| S2 | Counterpart's contact consent for `via-bridge` | deny → `declined-by-recipient-policy`; ask → counterpart's airlock, decided in a ceremony → not accepted → `declined-by-recipient-policy`, accepted → S3; allow → S3 |
| S3 | Create the space with membership bridged: bridge B, platform user u, counterpart Q, plus u's linked devices if any | S4 |
| S4 | Every endpoint: lock satisfied, no device of another principal, no second bridge? | no → Reject, `contradicted`; yes → bridged pair space live: label sealed at most, never host-confidential if B is host-operated, never called direct |

### 4.7 Proposed operation

`proposed` → (`confirmed` by linked principal's ceremony on own device | `approved` by routed approver) → `executing` under the principal's (or delegate's) effective authority. `proposed` → `lapsed` when nobody can or does confirm. Never `executing` without confirmation.

### 4.8 Platform link

`code-posted` (bridge posts one-time code to platform account) → `code-entered` on a principal device → `linked` (device signs link) → optionally `unlinked` **[impl note]**. Code expiry → `expired` **[impl note: TTL not specified in range]**.

### 4.9 Notify registration

`registered` (live) → `removed` (authority event); `registered` → `suspended` while space policy forbids notify **[impl note]**; revocation of principal stops it (§4.7).

### 4.10 Disclosure ledger entry (cross-ref §7.10)

`authorized` → `possible` (attempt journaled) → `acknowledged` | `rejected` | `endpoint-claimed`; `possible` → `not-occurred` via reconciler `confirmed-not-done`.

### 4.11 E3 posting stances (cross-ref §10.2)

- `duplicate-tolerant` (chat, notify, deletion requests): ambiguous → retry automatically within horizon; duplicates counted and reported.
- `at-most-once` (email, SMS, phone): ambiguous → `outcome-unknown`, no automatic retry; reconciler records `confirmed-done`, `confirmed-not-done`, or `abandoned`. A failure provably before the call left the executor is retried.

## 5. Defaults & bounds

| Parameter | Value | Bound / note |
|---|---|---|
| Notice total size | ≤ 512 bytes | Hard; oversized notice refused |
| `space_alias` | ≤ 32 characters | Hard |
| `count` buckets | `1`, `2–5`, `6–20`, more | Closed |
| Notify event types | `new-message`, `new-member`, `request`, `decision-pending`, `digest`; `mention`, `reply` opt-in only | Closed |
| Digest cadence | immediate, hourly, daily | — |
| `sender_alias` | Off by default | Only from recipient's own contact list |
| Loopback HTTP | Off by default | Opt-in |
| Chat platform post stance | `duplicate-tolerant` | Declared on the attachment |
| Email, SMS (and phone) post stance | `at-most-once` | — |
| Notify notice stance | E3 `duplicate-tolerant` | Ledger intent first |
| Bridge deletion request | E3 `duplicate-tolerant`, advisory | No bound |
| Email default mode for human with bound OpenPGP/S/MIME key | relay-sealed | — |
| Default way for a human to hear about activity | notify | Fixed schema only (§2.11) |
| GitHub default | notify and ingest; mirrors only into private repositories | E3 decision |
| `via-bridge` contact consent default | humans `ask`, agents `deny` | §12.9 |
| Agent reference manifest | no bridge opt-ins; agent opt-in only naming one attachment, expiring within 30 days, CC-1/CC-2 ceremony | F3 |
| `rtk up` templates | `solo`, `direct` | — |
| `rtk up` label with embedded broker, no independent witnesses | *sealed* | Never host-confidential |
| Capability token lifetime for attaching bridges | default 1 hour | ≤ 1 hour (§3.9) |
| Dedup retention (ingest) | 30 days | ≥ max(declared retry/redrive horizon + max clock skew, 7 days) (§3.9) |
| `consent-freshness` (projection "fresh") | 1 hour | ≤ 24 hours |
| `burn-sync-max-staleness` (burn feed "fresh") | 15 minutes | ≤ 24 hours |
| Network policy | port 443 only; connect/read timeout 10 s; response size 64 KiB | No redirects; every resolved address public (§17.3) |
| `ledger-detail-retention` | 90 days | Sink identities and URLs removed after |
| Local IPC socket directory | mode 0700, owned by the user | §4.9 |
| Webhook timestamp skew (Standard Webhooks, for webhook-style platform deliveries) | 5 minutes | §17.3 |
| Platform replay window | Platform-specific ("inside its replay window") | **[impl note]** configure per platform profile, default to platform docs (e.g. Slack 5 min) |
| Architectures | x86-64, AArch64 | — |

## 6. Invariants & MUST rules

1. `rtkd` MUST ship as one signed binary that runs as a service on Linux (systemd), macOS (launchd), and Windows (a Windows service), on x86-64 and AArch64.
2. The product MUST NOT require a graphical frontend; every capability MUST be reachable through the CLI, Local API, library, and network/URL surfaces.
3. Every credential-bearing tool call MUST route through the §7.11 machinery.
4. When a reviewed adapter exists, the sidecar MUST admit only the adapter's closed grammar and MUST project responses to the schema the tool needs.
5. When no adapter exists, pass-through MUST substitute the credential only toward the pinned origin, return responses unprojected after scrubbing, and MUST be labeled reveal-equivalent.
6. The git-over-SSH path MUST use the sidecar as SSH client, never an agent socket.
7. The Endpoint process MUST NOT load network-capable extension code, hold a custodian key, or receive a secret value (including during creation).
8. The Custodian MUST NOT return a value to any caller except a `reveal` that a ceremony authorized; its use API MUST be exposed to the gate only and its ingest API to a local creator only.
9. The Embedded broker MUST NOT hold an endpoint key; it holds only ciphertext, headers, journals.
10. The Gateway MUST NOT share memory with the Endpoint.
11. A Bridge process MUST NOT receive a secret envelope; it holds platform credentials only as handles used through the custodian's bound adapters, and MLS keys only for mirror and relay-sealed attachments.
12. The Sandbox launcher MUST hold nothing persistent and MUST NOT run agent code with access to any key; secret mounts are per process.
13. Processes MUST talk over authenticated local IPC (§4.9) and MUST fail closed when a needed peer is missing.
14. For each class the daemon MUST use the table's minimum construction for the platform and install type, and MUST report a class as unavailable (`capability-absent`) where the construction cannot be built.
15. The daemon MUST NEVER report a weaker mechanism under a stronger class's name (App Sandbox and AppContainer/restricted tokens are never presented as X2 for third-party agents).
16. Where the table says a separation is unavailable, the daemon MUST report CC-3 and D2 for controller and delegate separation.
17. An unconfined agent running as the same user as a user-install custodian MUST be reported SC-3 (and X1 at most).
18. Passing the test suite MUST NOT be treated as evidence that a construction not listed in the table is equivalent; an unlisted construction reports the next lower class (F2).
19. Every surface MUST reach the same typed operations with the same typed outcomes.
20. CLI `--json` output MUST have a stable, capability-identified schema, and exit codes MUST map to typed outcomes.
21. The CLI MUST offer interactive ceremony mode only as §20.1 allows; otherwise ceremony decisions return `ceremony-required` with a proposal ID.
22. The Local API MUST be HTTP/1.1 + JSON over a Unix socket or named pipe with peer-credential checks, described by OpenAPI, usable with `curl --unix-socket`, with SSE for streams.
23. Loopback HTTP MUST be off by default and, when enabled, MUST require a per-client `Authorization` token, a `Host` check naming loopback, and an Origin allowlist.
24. Library secret values MUST be typed so they cannot be printed or serialized.
25. MCP MUST expose the same operations as tools, over stdio or HTTP with OAuth at the edge.
26. URL surfaces MUST serve only L0 handles, instruction pages, locator pages, and Atom/JSON Feed feeds of Listed transparent spaces; sealed content MUST NEVER be in a feed.
27. A web UI served by the user's own daemon over loopback MUST be classified as a locally installed bundle (path 3d); one served from a host origin MUST be classified host-trusting.
28. `rtk up` MUST, in one command, create an identity, a recovery code, and a note-to-self space, and start an embedded broker when no broker is configured.
29. `rtk up` MUST show the label each space earns before its first use; with an embedded broker and no independent witnesses that label MUST be *sealed*, never host-confidential.
30. On macOS and Windows, `rtk up` MUST report SC-3 for same-user agents, MUST refuse S2 secrets to them, and MUST say that `rtk install --system` or a remote custodian (SC-1) provides S2.
31. Configuration files MUST NEVER hold a secret value; they hold handles.
32. In mirror and relay-sealed modes, a bridge MUST be a member endpoint in its own process and a declared plaintext recipient naming the platform.
33. Bridge device certificates MUST carry key custody `operated-by ⟨bridge operator⟩`; a bridge MUST NEVER be a member of a direct space.
34. Attaching a mirror or relay-sealed bridge MUST require `bridge:attach` and whatever approval the space requires; for mirror the approval MUST be a `standing-scope` approval naming the platform and stating "this platform keeps what it receives."
35. Attaching a bridge MUST NOT opt any author in.
36. A host-operated bridge, or one that declares no operator, MUST count as host-operated (path 4).
37. Attaching a bridge MUST trigger the pre-send rule (§4.3) as a growth of declared destinations.
38. Detaching a bridge MUST be an authority event (§19).
39. In notify mode the bridge MUST NOT be a member and MUST hold no keys.
40. A notify notice MUST be sent only by the recipient principal's own endpoint under a registration it made for itself; nobody can register notify on another principal's behalf.
41. A notice MUST contain only the closed schema fields (`event`, `space_alias`, `count`, `locator`, optional `sender_alias`) and MUST be at most 512 bytes total.
42. `mention` and `reply` events MUST be sent only if the recipient opted in to each; the opt-in screen MUST say they are derived from sealed content.
43. `space_alias` MUST be the recipient's own ≤32-character alias and MUST NEVER be the space's name, a thread title, or any string another principal supplied.
44. `count` MUST be bucketed as 1, 2–5, 6–20, or more.
45. `sender_alias` MUST be present only if opted in, and only from the recipient's own contact list; NEVER a display name another principal chose.
46. Each notice or digest MUST be a disclosure-ledger entry written by the recipient's endpoint before it is sent; notices are batched, never skipped; sending is E3 `duplicate-tolerant`.
47. A notify registration MUST appear in the space's declared-destinations line as "Activity of this space is reported to ⟨platform⟩ for 1 member (notify)."
48. A space's policy MUST be able to forbid notify registrations; a member's space-posture consent MUST be able to refuse spaces that allow them.
49. Notify MUST be allowed in a direct space, and the other party MUST see the registration.
50. A notice about a `view-once` or `after-n-reads` message MUST carry only `new-message`; no notice is sent for a message burned before the notice is authorized.
51. Relay-sealed UX MUST say "encrypted from the bridge to your key; the bridge operator can read it," and NEVER "end to end" alone.
52. Relay-sealed MUST use the IETF header-protection profile: real Subject and thread title only inside the encrypted part; outer Subject a fixed placeholder; attachment names and MIME structure inside the encrypted part.
53. The bridge MUST NOT fall back to a cleartext subject for a client that lacks header protection.
54. Every relay-sealed attachment approval and every label MUST list the unprotected fields (addresses, Date, size, outer MIME structure, `Message-ID`, `In-Reply-To`, `References`, transport path, timing).
55. `Message-ID`, `In-Reply-To`, and `References` MUST be random per message.
56. Email inbound: an OpenPGP or S/MIME signature from a key bound to the principal gives `member-verified` when it was made within `mail-signature-window` (§3.9) and does not name other recipients; otherwise it gives `bridge-asserted` with the reason. DKIM gives only `bridge-asserted`.
57. Slack mentions MUST map only for linked accounts.
58. Discord slash commands MUST become proposed operations.
59. Voice: any speech-recognition service MUST be a declared plaintext recipient.
60. An unlinked platform user MUST appear as `bridge-asserted: <platform>:<workspace>/<user>` with the lowest trust floor above `external`, the guest ceiling, no controller role, no approvals, never counted toward a threshold, and no MLS leaf.
61. Platform-account linking MUST be a two-sided ceremony: bridge-posted one-time code entered on a device of the principal, which signs the link.
62. Messages from a linked account MUST carry the principal's identity with `via: bridge`, the bridge's signature, and `on_behalf_of`.
63. A message via a bridge MUST NEVER carry more than the guest ceiling unless the space's policy allows a named higher ceiling for linked accounts.
64. Typed operations from a bridge (slash command, button, email subject keyword) MUST be prose until confirmed; they become proposed operations confirmed in a ceremony on one of the linked principal's own devices, or routed by space policy to an approver.
65. A human with no enrolled device MUST NOT be able to confirm anything; their proposed operations go to an approver or lapse (P9 holds).
66. Mirror and relay-sealed modes MUST carry attachments in both directions, re-encrypted under §7.9 on entry.
67. Before creating anything from a "start talking" request, the bridge MUST say which kind of space it will create.
68. A platform-only human, or one whose linked principal has no enrolled device, MUST get a bridged pair space: locked, labeled with the bridge and platform as plaintext recipients, never called direct.
69. A human whose linked principal has an enrolled device MUST be offered a real direct space on that device with notify for updates, or a bridged pair space labeled as such.
70. Contact from a bridge MUST be the `via-bridge` subject of the counterpart's contact consent; introductions and consent apply unchanged.
71. Summaries with content MUST be produced by a declared member agent, never by the broker, and reach the platform only through a mirror or relay-sealed attachment under its rules; notify sends digests only in the fixed schema.
72. For approvals and `ask`, the bridge MUST carry only a locator; the decision MUST be a ceremony on the human's own device.
73. A mirrored-message burn MUST request platform deletion as an E3 `duplicate-tolerant` effect, advisory with no bound, and the burn UI MUST say e.g. "copied to Slack at 14:02; deletion requested, not guaranteed."
74. `view-once` and `after-n-reads` content MUST NEVER be mirrored or relay-sealed.
75. An author's message MUST cross a mirror or relay-sealed bridge only if the author's consent projection has a rule naming that attachment, or that platform together with the bridge's declared operator; a general derivative `allow` MUST NOT count.
76. An author with no such rule, a stale projection, or a missing projection MUST be withheld and rendered as "a message you cannot see here; open it in a native client," with a locator.
77. Bridge-asserted users' own messages MUST go back only to their own platform (and to no other bridge).
78. Every mirrored or relay-sealed delivery and every notify notice MUST be a disclosure-ledger entry written before it is sent.
79. No secret envelope, value, handle, display name, kind, or policy MUST cross a bridge; a secret message MUST be rendered as "A sealed secret was shared here. Open it in a native client," with a locator.
80. Posting to a platform MUST be E3; chat default `duplicate-tolerant` declared on the attachment; email and SMS `at-most-once`.
81. A bridge MUST NEVER re-ingest its own posts (recognized by the platform event's origin and the bridge's own post IDs).
82. Inbound events MUST be rejected unless the platform signature is valid, inside its replay window, deduplicated by event ID, and not the bridge's own post.
83. An inbound message without a command/button/keyword MUST NOT wake beyond the bridge's role.
84. Outbound gate G1 MUST require: attached by a holder of `bridge:attach`, approval in force, operator declared, space not direct.
85. Outbound gate G4 MUST require the bridge's current effective authority and that the platform passes the network policy; otherwise withhold.
86. A bridge acting for a bridged human MUST NEVER raise that human's authority: operations are validated against the human's effective authority, not the bridge's (§10.6).
87. A bridged pair space MUST reject (and become `contradicted` on) any commit adding a device of another principal or a second bridge.
88. Notify assurance: what the platform receives MUST be enforced to be no more than the fixed schema; relay-sealed: no more than ciphertext plus listed unprotected fields, in compliant software.
89. Per-author platform opt-in, identity ceilings, and command confirmation MUST be enforced at every compliant endpoint and bridge endpoint.
90. Inbound bridge paths MUST prefer an outbound-connection transport (IMAP IDLE or JMAP push, Slack Socket Mode, Discord Gateway), declared connection-authenticated; otherwise I-1 (E3 decision), so local `rtk up` needs no public ingest endpoint and avoids I-2.
91. Notify milestones MUST NOT depend on ingest/mirror milestones; an ingest/mirror milestone ships only after its inbound path passes the harness for its §17.3 ingest declaration, identity mapping and ceilings, replay window, event-ID deduplication and loop suppression (E3).
92. Under pass-through (no adapter), everything else the tool does is allowed, but the credential value MUST stay out of the agent process, context, logs, and other origins, and every use MUST be audited (§7.11, §25). Pass-through exists so operators are not pushed to route around the system until an adapter exists.
93. The product MUST NOT describe a notify notice as "content-free"; notify MUST send exactly the fixed schema and nothing else, and its label effect is "Metadata, exactly as listed."
94. Bridges MUST meet the bar of §2.20: from a channel they already use, and without installing anything first, a human can send a message with attachments, start a conversation with a person or an agent, and see what is new (new people, new messages, new activity), and the human MUST be told plainly what that channel can read.
95. Relay-sealed MUST NOT be presented as one end-to-end channel from the sender to the human: its label MUST state that the bridge operator is a plaintext recipient and that mail providers see the listed fields.
96. A mirror label MUST name the platform and its operator as plaintext recipients in the declared-destinations line ("content here reaches Slack workspace ⟨name⟩."); a notify registration MUST be shown to other members as a declared destination.
97. A mirrored message cannot be recalled from the platform; the burn UI MUST NOT claim the platform copy was deleted, only that deletion was requested and is "not guaranteed."
98. Each platform's inbound events MUST be authenticated by the mechanism in its §2.13 row (ingest contract, §17.3): Slack request-signing HMAC; Discord Ed25519 signatures on interactions; Teams signed bearer tokens verified against the platform's published keys; Email OpenPGP or S/MIME signature from a key bound to the principal (`member-verified`), DKIM only `bridge-asserted`; forge webhook HMAC; SMS/MMS and voice the provider's request signature.

### 6.1 Assurance (the PRD's exact levels for §17.6)

| Property | Level |
|---|---|
| What the platform receives, notify | **enforced** to be no more than the fixed schema, in compliant software |
| What the platform receives, relay-sealed | **enforced** to be no more than ciphertext plus the listed unprotected fields, in compliant software |
| What the platform receives, mirror | A declared exposure with no confidentiality from the platform |
| Confidentiality from the bridge operator | **none** in relay-sealed and mirror modes |
| Per-author platform opt-in, identity ceilings, and command confirmation | **enforced** at every compliant endpoint and bridge endpoint |
| Deletion on a platform | **advisory, no bound** |

## 7. Behavioral acceptance tests

Tests marked **(harness)** are listed in §21.2 and exercise this range.

### 7.1 Daemon, processes, classes

- **T-D1 Fail closed on missing peer.** Given `rtkd` running with Endpoint and Custodian, when the Custodian process is killed, then any secret use returns a typed failure and the Endpoint never falls back to using a value itself; when the Custodian restarts and re-authenticates, uses resume.
- **T-D2 Endpoint never holds secret values.** Given `rtk secret put` from the CLI, when the value is ingested, then it travels only to the Custodian ingest API (process-level trace shows no value bytes in Endpoint memory/IPC; **[impl note]** assert with a canary value scanned in Endpoint IPC logs and core).
- **T-D3 Custodian never returns a value.** Given any caller on the use API, when it requests a value without a ceremony-authorized `reveal`, then it is refused.
- **T-D4 Bridge never receives a secret envelope.** Given a bridged thread containing a secret message, when the bridge processes it, then the bridge receives only the placeholder with locator, and the platform post reads "A sealed secret was shared here. Open it in a native client," **(harness)**.
- **T-D5 Linux system install classes.** Given `rtk install --system` on Linux, when an agent is launched by the sandbox launcher, then the report shows SC-2 and X2 (namespaces + seccomp denying `ptrace`/`process_vm_*` + Landlock, network only via the gate proxy); an attempt by the agent to `ptrace` the custodian fails.
- **T-D6 Linux user install, unconfined agent.** Given `rtk up` on Linux and an agent started outside the launcher as the same user, then it is reported SC-3 and X1 at most, and S2 secrets are refused to it.
- **T-D7 Linux user install, no unprivileged userns.** Given a kernel disallowing unprivileged user namespaces, when X2 is requested, then the outcome is `capability-absent`.
- **T-D8 macOS/Windows user install.** Given `rtk up` on macOS or Windows, then SC-2 is reported unavailable, same-user agents get SC-3, S2 secrets are refused to them, and the output says `rtk install --system` or a remote custodian (SC-1) provides S2.
- **T-D9 No weaker mechanism under a stronger name.** Given macOS with App Sandbox and no VM configured, then third-party agents are reported X1 at most, never X2; given Windows with AppContainer only, then X1 at most.
- **T-D10 CC/D mapping.** Given a platform/install where the table says separation is unavailable, then controller class reports CC-3 and delegate class D2.
- **T-D11 Remote custodian.** Given a remote custodian configured, then SC-1 is reported on any platform and X class is unaffected.
- **T-D12 Cross-OS matrix (harness).** Given each tier-1 OS, when `rtk up` runs from nothing to two agents exchanging a direct message, then reported custodian, enforcement, and controller classes match the §17.5 table for that platform and install type.
- **T-D13 Containers.** Given custodian and agent in the same container (shared PID namespace or volume), then SC-3 and X1 are reported; given a separate custodian container with distinct UID, no shared PID namespace and no shared volume, then SC-2.

### 7.2 Credential routing

- **T-R1 Adapter grammar.** Given a reviewed adapter, when the tool sends a request outside the grammar, then `secret-use-denied: outside adapter`; responses inside the grammar are projected.
- **T-R2 Pass-through.** Given no adapter and a granted pass-through use, when the tool calls the pinned origin, then the credential is substituted only toward that origin, responses come back unprojected after scrubbing, and the use is labeled reveal-equivalent; a request to another origin receives no credential.
- **T-R3 SSH.** Given git over SSH, then the sidecar acts as SSH client and no agent socket is exposed to the tool.

### 7.3 Surfaces

- **T-S1 Same outcome everywhere.** Given an operation that yields `declined-by-recipient-policy`, when invoked via CLI `--json`, Local API, MCP tool, and library, then all return the same typed outcome, and the CLI exits with the documented code.
- **T-S2 Local API with curl.** Given the daemon running, when `curl --unix-socket <sock> http://x/<path>` is run as the owning user, then JSON is returned; an OpenAPI document is served; streams use SSE.
- **T-S3 Peer credentials.** Given a process running as a different OS user, when it connects to the socket, then it is rejected.
- **T-S4 Loopback HTTP off by default.** Given a fresh install, then no loopback HTTP listener exists; when enabled, a request without the per-client token, with a non-loopback `Host`, or with a non-allowlisted `Origin` is rejected (DNS-rebinding test).
- **T-S5 Ceremony via API.** Given a ceremony decision driven through the API without a ceremony channel, then `ceremony-required` with a proposal ID is returned **(harness)**.
- **T-S6 Feeds.** Given a Listed transparent space and a sealed space, when feeds are fetched, then Atom and JSON Feed exist only for the transparent one and never contain sealed content.
- **T-S7 Library secret typing.** Given a secret value type in the Rust crate, then `Debug`/`Display`/`Serialize` do not reveal it (compile-time or redaction test).
- **T-S8 Config holds handles.** Given a TOML config containing a literal secret value, then it is refused **[impl note]**; configs with handles load.

### 7.4 `rtk up`

- **T-U1 One-command bootstrap.** Given an empty machine, when `rtk up` runs, then an identity, recovery code, and note-to-self space exist, an embedded broker is started (no broker configured), and a second local agent can `rtk dm` the first.
- **T-U2 Label honesty.** Given `rtk up` with embedded broker and no independent witnesses, then the label shown before first use is *sealed*, never host-confidential.

### 7.5 Bridge attachment

- **T-B1 Attach requires right and approval.** Given a member without `bridge:attach`, when it attaches a mirror bridge, then refused; given the right but no standing-scope approval, then not attached; with approval naming the platform and stating "this platform keeps what it receives.", then attached.
- **T-B2 Attach does not opt authors in.** Given a newly attached mirror bridge, when any member's message is sequenced, then it is withheld until that author opts in for that platform.
- **T-B3 Mirror bridge into a direct space refused (harness).** Given a direct space, when a mirror bridge attach or a commit adding a bridge device is attempted, then it is refused/rejected and the commit makes the space `contradicted`.
- **T-B4 Host-operated and undeclared operator (harness).** Given a bridge that declares no operator, then it is labeled host-operated (path 4) and the space cannot be host-confidential.
- **T-B5 Pre-send rule.** Given a space with `expansion: hold`, when a bridge is attached, then members' outbound sends pause until confirmed (human ceremony / agent policy), and the banner lists the bridge and asks whether the user's own messages may cross it (silence = no).
- **T-B6 Detach is authority event.** Given an attached bridge, when detached, then an authority-journal entry exists and subsequent posts are "Not bridged"; after a broker restore from backup, a detached bridge stays detached **(harness)**.
- **T-B7 Revocation.** Given the attaching principal is revoked, then the attachment stops.

### 7.6 Notify

- **T-N1 Self-only registration.** Given principal A, when A registers notify for principal B, then refused; A registering for itself succeeds.
- **T-N2 Fixed schema.** Given a registration, when a message arrives, then the notice contains only `event`, `space_alias`, `count`, `locator`, and (if opted in) `sender_alias`, and is ≤512 bytes.
- **T-N3 Name injection (harness).** Given another member sets a space name or display name that encodes a message, then that string appears in no notice.
- **T-N4 Oversized notice (harness).** Given a constructed notice >512 bytes, then it is refused.
- **T-N5 Ledger first (harness).** Given notify sending, then a notice without a ledger intent is impossible by construction; crash between intent and send leaves `possible`.
- **T-N6 Mention/reply opt-in.** Given no opt-in, when the user is mentioned, then no `mention` event is sent (a `new-message` may be); after opt-in, `mention` is sent.
- **T-N7 Count buckets.** Given 1, 3, 10, 50 new messages in a digest, then counts are `1`, `2–5`, `6–20`, more.
- **T-N8 Burned / view-once.** Given a `view-once` message, then the notice carries only `new-message`; given a message burned before the notice is authorized, then no notice is sent; given burn racing a notify notice between the burn check and the first byte **(harness)**, then the outcome is consistent with the ledger.
- **T-N9 Visibility.** Given A registers notify in a direct space with B, then B sees "Activity of this space is reported to ⟨platform⟩ for 1 member (notify)." and B's posture consent can refuse the space.
- **T-N10 Space policy forbids notify.** Given a space policy forbidding notify, then registration is refused and/or no notice is sent.
- **T-N11 Duplicate tolerance.** Given a platform fake that times out after accepting, then the notice is retried within the horizon and the duplicate is counted.
- **T-N12 W6 scale (harness).** Given 200 notify registrations and 20 mirror bridges to a rate-limiting platform fake, then circuit breakers trip without delaying sequencing; space p99 acceptance latency unchanged within noise.

### 7.7 Relay-sealed email

- **T-E1 Header protection.** Given a relay-sealed message with Subject "Q3 plan" and attachment "plan.pdf", when the outgoing MIME is inspected, then the outer Subject is the fixed placeholder, the outer structure is one encrypted part, and "Q3 plan" and "plan.pdf" appear only inside the encrypted part.
- **T-E2 No cleartext fallback.** Given a recipient client without header-protection support, then the bridge still sends only the placeholder outer Subject.
- **T-E3 Random threading IDs.** Given two messages in one thread, then `Message-ID`, `In-Reply-To`, `References` are random per message and reveal only reply structure.
- **T-E4 Wording.** Given the relay-sealed UI and label, then they say "encrypted from the bridge to your key; the bridge operator can read it," never "end to end" alone, and list the unprotected fields.
- **T-E5 Inbound email provenance.** Given an inbound email signed with OpenPGP from a key bound to the principal, then provenance is `member-verified`; given only DKIM, then `bridge-asserted`.
- **T-E6 At-most-once.** Given an SMTP send with ambiguous outcome, then the post is `outcome-unknown`, not retried automatically, and resolvable by a reconciler.

### 7.8 Inbound and identity

- **T-I1 Forged event (harness).** Given a platform event with an invalid signature, then rejected.
- **T-I2 Replay.** Given a valid event outside the replay window, or a duplicate event ID, then rejected/deduplicated.
- **T-I3 Loop (harness).** Given the bridge's own post echoed back by the platform, then it is not re-ingested.
- **T-I4 Bridge-asserted ceiling.** Given an unlinked Slack user, then their message is sealed as `bridge-asserted: slack:T…/U…`, guest ceiling, cannot approve, does not count toward a threshold **(harness: threshold satisfied by a bridge-asserted identity must fail)**, and cannot probe the roster **(harness)**.
- **T-I5 Slash command without confirmation (harness).** Given a Discord slash command or Slack button mapped to an operation, then it becomes a proposed operation and does not run until confirmed in a ceremony on the linked principal's device or by an approver.
- **T-I6 Hijacked linked account (harness).** Given an attacker controlling a linked Slack account, then messages carry at most the guest ceiling (unless policy names a higher ceiling) and every typed operation still requires confirmation on the principal's own device.
- **T-I7 Bridge-only human cannot confirm.** Given a linked principal with no enrolled device, when a proposed operation is created, then it routes to an approver or lapses.
- **T-I8 Linking ceremony.** Given a link request, then the bridge posts a one-time code; entering it on the principal's device signs the link; entering through the API without a ceremony channel returns `ceremony-required`.
- **T-I9 No wake beyond role.** Given an ordinary inbound message, then it wakes nobody beyond the bridge's role.

### 7.9 Start talking

- **T-T1 Bridge-only user (harness).** Given a platform user with no linked principal messaging the bridge with Q's handle, then the bridge first states it will create a bridged pair space where "the bridge operator and the platform read everything here", and the resulting space is labeled bridged, never direct.
- **T-T2 Consent deny / ask / allow.** Given Q's `via-bridge` contact consent `deny`, then `declined-by-recipient-policy`; `ask`, then held in Q's airlock and decided in a ceremony (reject → `declined-by-recipient-policy`); `allow`, then created with membership bridged(B, u, Q).
- **T-T3 Agent default.** Given Q is an agent with default consent, then `via-bridge` contact is denied.
- **T-T4 Linked with enrolled device.** Given u linked to P with an enrolled device, then u is offered a native direct space (opened on P's device, with notify) or a bridged pair space.
- **T-T5 Lock check.** Given a bridged pair space, when a commit adds a device of another principal or a second bridge, then reject and the space becomes `contradicted`.
- **T-T6 Pairing code via bridge.** Given a pairing code entered through a bridge by a user with no enrolled device, then a bridged pair space is created (never direct), and this is said before creation.
- **T-T7 Move to direct.** Given u later linked to P with an enrolled device, when `rtk dm --from-bridged <space>` runs, then a new direct space is created by the ordinary path and no history moves automatically.
- **T-T8 The bridge bar.** Given a human who has installed nothing and uses only a platform account, when they go through each supported platform's bridge, then they can send a message with an attachment, start a conversation with a person and with an agent, and see what is new (new people, new messages, new activity), and before each of these they are told plainly what that channel can read (mode label per §2.19); no surface describes notify as "content-free" or relay-sealed as "end to end" alone.

### 7.10 Outbound consent, burn, secrets, ledger

- **T-O1 Per-author opt-in (harness).** Given a bridge attached after an author joined, an author who joins later, and a headless agent with a silent manifest, then each author's messages are withheld ("a message you cannot see here; open it in a native client," + locator) until that author opts in for that platform.
- **T-O2 General allow does not count.** Given an author with a general derivative `allow` and no bridge rule, then withheld.
- **T-O3 Stale projection (harness).** Given an author's consent projection older than `consent-freshness`, then withheld.
- **T-O4 Operator-scoped rule.** Given a rule naming the platform together with the bridge's declared operator, then the message crosses; with a different operator, withheld.
- **T-O5 Bridge-asserted messages.** Given a bridge-asserted user's message in a space with two bridges, then it goes back only to its own platform.
- **T-O6 View-once never mirrored.** Given a `view-once` or `after-n-reads` message, then the platform gets only a placeholder with a locator.
- **T-O7 Burn after mirror (harness).** Given a mirrored message later burned, then a deletion request is sent (E3 duplicate-tolerant, advisory) and the burn UI says "copied to Slack at 14:02; deletion requested, not guaranteed."
- **T-O8 Burn race (harness).** Given a burn between the burn check and the first byte of a bridge post, then the ledger shows the attempt as `possible` or `rejected` consistently; no post occurs after the burn is known.
- **T-O9 Secret leak scan (harness).** Given secret messages in a bridged space, then bridge posts and notify notices contain only the placeholder (no handle, display name, kind, or policy).
- **T-O10 Ledger before post.** Given a crash after writing intent and before sending, then the ledger entry is `possible`; no post exists without an intent; the message's disclosure line reads e.g. "Slack mirror (posted 14:03)".
- **T-O11 Effective authority and network policy.** Given a bridge whose effective authority was revoked, or a platform URL failing the network policy (private address), then withhold.
- **T-O12 Withdraw opt-in.** Given an author withdraws their opt-in, then future messages are withheld and earlier posts are not recalled.
- **T-O13 Host-operated bridge label (harness).** Given a host-operated bridge, then the space is never host-confidential.

### 7.11 Platform-specific

- **T-P1 Slack mentions.** Given a mention of an unlinked Slack user, then it is not mapped to a principal mention; linked → mapped.
- **T-P2 GitHub mirror only to private repos.** Given a public repository target, then mirror mode is refused; notify and ingest allowed.
- **T-P3 SMS/MMS.** Given an attachment over SMS, then it is carried by MMS; the post stance is `at-most-once`.
- **T-P4 Voice STT.** Given a voice bridge using speech-to-text, then the STT service appears as a declared plaintext recipient.
- **T-P5 Teams token verification.** Given a Teams activity with a bearer token not verifiable against the published keys, then rejected.
- **T-P6 Discord interaction signature.** Given an interaction with an invalid Ed25519 signature, then rejected.

## 8. Gated / unavailable in this build

| Item | Status / refusal |
|---|---|
| Any SC/X class whose minimum construction cannot be built on this platform/install | `capability-absent` (reported unavailable, never as a weaker class) |
| SC-2 on macOS user install and Windows user install | **Unavailable**; SC-3 for same-user agents; S2 secrets refused |
| X2 on Windows user install | Unavailable |
| X2 on Linux user install without unprivileged user namespaces | Unavailable |
| X2 on macOS without a configured VM; Windows without Hyper-V/WSL2 | X1 at most |
| Containers without separate custodian container / nested namespaces / sibling container | SC-3, X1 |
| FreeBSD | Next tier (separate user + Capsicum; jail with VNET) |
| Mobile | Only through the SDK |
| Graphical frontend | Not part of this product (separate project, B3) |
| Pass-through (MRA-4) | Labeled "reveal-equivalent"; for agents off by default, granted only by ceremony (D4); refused for `high-value` secrets |
| Built-but-unreviewed adapter | May enforce its grammar but uses stay labeled reveal-equivalent (MRA-4) and need creator acknowledgment (E1) |
| Ceremonies for bridge-only humans | Unavailable: cannot approve, be a controller, answer `ask`, confirm a proposed operation, or opt in to a bridge; decisions go to an approver or lapse |
| Ceremony from a CC-3 host shell | Labeled "without a separated confirmation"; spaces requiring CC-1/CC-2 refuse; `ceremony-required` via API |
| Relay-sealed use of header protection | Through the review gate; evidence status `unreviewed` until reviewed |
| `rtk pair` (incl. via a bridge) | "unproven in this build" until the PAKE passes the review gate |
| Voice bridge | Only once B4's call transport (`rtk-calls`) exists |
| Second wave: Matrix (mirror + E2EE relay-sealed via matrix-rust-sdk through review gate), Telegram (notify + mirror) | Deferred |
| XMPP, IRC | Only as reviewed community bridges; IRC limited to notify |
| Platform deletion | Advisory, no bound |
| Confidentiality from the bridge operator (relay-sealed, mirror) | None |
| Mirror confidentiality from the platform | None (declared exposure) |
| Egress assurance "independently observed" | Not provided |
| Loopback HTTP | Off by default (opt-in) |
| Feeds of sealed or unlisted spaces | Never served |

## 9. Dependencies & adopted components

- Service managers: systemd, launchd, Windows Service Control Manager.
- OS isolation: `SO_PEERCRED`, Unix sockets (dir mode 0700), Windows named pipes with ACLs and client tokens, TPM sealing, Windows DPAPI, virtual service accounts, Linux user/mount/PID/network namespaces, seccomp, Landlock, Apple Virtualization framework (Linux VM), macOS App Sandbox and keychain (own processes only), Windows Hyper-V isolated containers, WSL2, AppContainer and restricted tokens (own processes only), FreeBSD Capsicum and jails with VNET.
- Local API: HTTP/1.1 + JSON (hyper), OpenAPI, server-sent events; tokio.
- MCP (stdio and HTTP with OAuth at the edge, §4.8).
- Library: Rust crate (reference), C ABI with generated bindings; `secrecy` and `zeroize` for secret types (§22.6, §22.8).
- Config: TOML.
- Feeds: Atom, JSON Feed.
- MLS: OpenMLS (bridges hold MLS keys for mirror/relay-sealed).
- Email: SMTP, IMAP (IDLE), JMAP (push); OpenPGP via rPGP (`pgp` crate); S/MIME; IETF header-protection profile for cryptographically protected email (adopted; implementation over rPGP and a MIME library); DKIM (domain auth only).
- Slack: Bot and Events APIs, Socket Mode, request-signing HMAC.
- Discord: Bot Gateway and interactions, Ed25519 signatures.
- Microsoft Teams: Bot Framework and Graph APIs, Bot Framework JWT verified against published keys.
- GitHub and forges: App webhooks (HMAC) and APIs.
- Telephony: Telnyx (reference), Twilio (second profile); SMS/MMS messaging API; voice API into a call (§6.14); provider request signatures; voice depends on `rtk-calls` (WebRTC media via `str0m`, SFrame RFC 9605, B4).
- Webhook conventions: Standard Webhooks (generic verifier, v1a asymmetric preferred), CloudEvents, RFC 9421 (§17.3, E4).
- Network policy (§17.3), rustls TLS 1.3.
- Credential routing: SigV4 re-signing, token exchange (RFC 7523), SSH client in sidecar (RustCrypto `ssh-key`), package registries, CI runners (E1).
- Second wave: matrix-rust-sdk (Matrix), Telegram Bot API.

## 10. Cross-references

| Section | Dependency |
|---|---|
| §3.4 path 3d / path 4 | Local web frontend classification; host-operated bridges |
| §3.9 | Token lifetime ≤1h for attaching bridges; dedup retention; consent-freshness; burn-sync staleness |
| §4.3 | Pre-send rule on bridge attach and notify registration; admission criterion (e) for locked spaces |
| §4.7 | Attachments and notify registrations descend from capabilities and stop on revocation |
| §4.8, §4.9 | OAuth at MCP edge; local IPC, loopback HTTP authentication |
| §4.11 | Human's bound OpenPGP/S/MIME key for relay-sealed |
| §5.1 | Embedded broker; stale authority may not create bridge attachments or notify registrations |
| §6.9 | `standing-scope` approval for mirror bridges; approver routing for proposed operations |
| §6.11 | Direct spaces (no bridges), bridged pair spaces, `rtk dm --from-bridged` |
| §6.12 | Locators in notices and placeholders |
| §6.14, B4 | Calls; voice bridge |
| §6.15 | `solo`, `direct` templates for `rtk up` |
| §7.5 | Declared plaintext recipients; egress declaration lists bridges and notify registrations |
| §7.6 | Label *sealed* without independent witnesses |
| §7.9 | Attachment re-encryption on entry |
| §7.10 | Disclosure ledger, write-before-effect, notify batching |
| §7.11 | Custodian, sidecar, MRA classes, handles, secrets never cross a bridge |
| §10.2, §10.6 | E3 stances; bridge post, notify, deletion `effect_id`s; ingest sealing E1 |
| §11.5 | Bridges as loop participants |
| §12.5, §12.6 | D1/D2, X0/X1/X2 |
| §12.9 | `via-bridge` contact subject; per-author per-platform opt-in; consent projection freshness; CC classes |
| §13.5 | Guest ceiling |
| §13.9 | Handles and pairing codes |
| §16.6 | Network-capable extensions out of the key-holding process |
| §17.2 | CLI command list, `--json`, exit codes, `ceremony-required` |
| §17.3 | Ingest contract (I-1, I-2), replay window, dedup, network policy |
| §17.4 | Gateway process |
| §19 | Authority events (detach, registration removal) |
| §20.1 | Ceremonies (linking, proposed-op confirmation, opt-in, approvals) |
| §21.2, §21.5 | Harness scenarios; `rtk preflight bridge|notify` |
| §22.3, §22.6 | Adopted header protection, OpenPGP, Standard Webhooks |
| E1, E3, E4, F1, F2, F3, D4 | Adapter queue; bridge order; ingest adapters; controller floors; custodian conformance; agent consent defaults; MRA-4 for agents |

## 11. Implementation notes

- **[impl note] Crate layout.**
  - `rtkd` binary with one subcommand per role (`rtkd endpoint|custodian|broker|gateway|bridge --platform X|launcher`) and a supervisor (`rtkd run`) that spawns roles under distinct OS identities per the platform table. Keep the role entry points small; libraries hold logic.
  - `rtk-ipc`: authenticated local IPC (Unix socket/named pipe, peer-credential check, per-agent tokens, framing), with a `PeerRequired` guard that makes every role fail closed.
  - `rtk-platform`: per-OS construction modules (`linux::{system,user}`, `macos`, `windows`, `container`, `freebsd`) each returning a `ConstructionReport { sc, x, cc, d, basis }`; a single table-driven `classify()` that can only return classes the table lists (encode the table as data and test exhaustively). This is a high-risk area: never let a fallback path label X2/SC-2.
  - `rtk-localapi`: hyper over `UnixListener`/named pipe, OpenAPI via a schema generator, SSE streams; loopback listener behind a feature flag with token/Host/Origin middleware.
  - `rtk-cli`: clap-based; every command returns a `TypedOutcome`; a single `outcome → exit code` table published in docs; `--json` schemas keyed by capability ID (§23.4).
  - `rtk-sdk` (+ `rtk-ffi` C ABI via cbindgen); secret types wrap `secrecy::SecretBox` with no `Serialize`/`Display`.
  - `rtk-mcp`: thin tool adapter over the same operation registry.
  - `rtk-bridge-core`: `trait PlatformBridge { fn verify_inbound(..); fn post(..); fn delete(..); fn own_post_ids(..) }`, outbound gate pipeline (G1–G6) as a pure deterministic function over (attachment, message metadata, consent projection, burn feed state, authority) so it runs inside the deterministic decision core and the rehearsal harness; inbound pipeline (I1–I3) likewise.
  - `rtk-notify` (lives in the Endpoint process): `Notice` struct with a constructor that only accepts typed enums/alias newtypes and a `serialize_bounded()` that errors above 512 bytes; `SpaceAlias(String)` newtype validated ≤32 chars and sourced only from local config; `CountBucket` enum; digest scheduler.
  - Per-platform crates: `rtk-bridge-email` (SMTP/IMAP IDLE/JMAP, rPGP, S/MIME, header protection), `rtk-bridge-slack` (Socket Mode), `rtk-bridge-github`, `rtk-bridge-discord` (Gateway), `rtk-bridge-sms` (Telnyx/Twilio profile), `rtk-bridge-teams`, `rtk-bridge-voice` (depends on `rtk-calls`).
- **[impl note] Testing.** Build platform fakes (in-process HTTP/WebSocket servers emulating Slack/Discord/Teams/GitHub/Telnyx signing and rate limiting, a local SMTP/IMAP server) so all §7 scenarios run end-to-end in CI without real accounts; live smoke tests behind env flags. The W6 scale workload needs a rate-limiting platform fake.
- **[impl note] Where risk lives.**
  1. Platform separation honesty (§2.4): the classifier and its tests are the guarantee; treat every row as an acceptance test on that OS.
  2. Notice schema enforcement: make the type system prevent foreign strings (space names, display names) from reaching `Notice` at all.
  3. Per-author consent gating at the bridge with projection freshness and `cg` rollback protection; stale/missing must withhold.
  4. Write-before-effect ledger + attempt journal atomic append before every post/notice; crash-injection tests.
  5. Header protection MIME construction (no subject leak, no attachment-name leak) — fuzz and snapshot the outer structure.
  6. Inbound replay/dedup keyed on signed bytes only (E4) and loop suppression via own post IDs.
  7. Proposed-operation confirmation must never execute under the bridge's authority.
- **[impl note] Ambiguities to resolve.** (a) G1 requires "operator declared" while §17.6 also says a bridge with no declared operator counts as host-operated; implement both: an undeclared-operator bridge is labeled host-operated and fails G1 (not bridged). (b) The exact typed outcome for an attempted `bridge:attach` in a locked space and for a forbidden notify registration is not named in this range; use `policy-denied` (from §6.5's list) consistently and document it. (c) Platform replay windows are platform-specific; carry them in per-platform signed profiles (E4 pattern). (d) One-time link code TTL is unspecified; choose a short operational default and document it.
