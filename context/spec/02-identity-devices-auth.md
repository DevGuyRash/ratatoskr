# Spec 02: Identity, devices, and authentication (PRD §4, lines 374–635)

Source: `/home/rashino/repos/ratatoskr/context/PRD.md` §4.1–§4.11. Cross-referenced definitions come from §3.2, §3.4, §3.7, §3.9, §6.5, §6.11, §7.6, §7.7, §7.9, §7.11, §12.1, §12.5, §12.9, §13.4–§13.9, §17.4, §17.5, §18.6, §19, §20, §20.1, §21.1, §21.2, §22.3, §22.6, §25 (C1, D1, D2, F1, F4) and Appendix B. Text marked **[impl note]** is a suggestion by the extractor, not a PRD requirement. Everything else is normative PRD content.

## 1. Scope

This range defines who acts in Ratatoskr and how they prove it: the principal, its devices, and the key classes (device key, custodian key, controller key, recovery signer, org root, identity-authority signing keys); how agents, humans, subagents, and keyless agents are enrolled; the two-level device admission authorization (device set in KT, then space admission through a validated MLS commit gated by invitee join-consent, checks (a)–(f), and the pre-send rule); how a workspace directory binds an agent identity without holding secrets and why copying it never yields a live clone; rotation and continuity rules for device, principal, controller-set, custodian, and external-key bindings; the three separate recovery operations, the per-loss-case authorization table, recovery codes, objection windows, and the safe-rejoin procedure for restored or cloned endpoints; the scope of revocation; the ban on passwords in the protocol and the narrow edges where passphrases, OPAQUE, and OAuth appear; session authentication by proof of possession of a device-certified session key with per-path channel bindings and edge hardening; Biscuit capability tokens with stricter-wins and fail-closed disagreement rules; and "bring your own key material" (passkeys, FIDO2, OpenPGP, SSH, smartcards/HSM/KMS, platform keystores, passphrases, OPAQUE records, recovery codes) with allowed and refused roles, two-way identity attestation, the external-key role-binding lifecycle, and the named assurance properties.

## 2. Entities & data

### 2.1 Principal

- Kinds: **human**, **agent**, **service**, **extension host**.
- Has exactly one current **principal credential** and one **device set**.
- Identified by a principal ID (128-bit random, unguessable, §13.9).
- A principal re-issued without continuity (§4.6 "Everything lost") is a **new principal** with the marking `reissued — no continuity`; existing direct spaces with the old identity are closed to it (§6.11).

### 2.2 Principal credential

Issued by the **identity authority**. Binds:

| Field | Notes |
|---|---|
| `principal_id` | |
| `org` | |
| `attributes` | Includes a **handle** (`name@org.example`, §13.9, F4) and **external-key role bindings** (§4.11). Recorded in KT (§7.6). |
| `expiry` | |
| `controller_set` | For **agents and services** (§12.9). For a human, the controller is the human acting through a user-verified device; the human's set is "the human's user-verified devices' controller keys plus the recovery signer" (§12.9). |

### 2.3 Device

One endpoint instance (laptop client, sidecar on a VM, gateway, browser session). Each device has:

- **device key**: generated on the device; non-exportable wherever the platform allows (Secure Enclave, TPM, OS keystore). Signs MLS leaves and sessions.
- its own **MLS leaf** in every space it belongs to.
- a **device certificate** (below).
- optionally a **custodian key** (§7.11).
- a **monotonic state generation** (safe rejoin, §4.6), registered with the broker in signed form at every commit and every send.

### 2.4 Device certificate

| Field | Values / invariant |
|---|---|
| `principal` | the principal it belongs to |
| `client_class` | `native` or `host-trusting` (§3.4 path 3: a compliant admitting device never certifies a browser session as `native`) |
| `key_custody` | `principal-held`, or `operated-by ⟨party⟩` (gateways and bridges, whose keys a third party holds) |
| `admitted_by` | the device or the recovery signer that admitted it (for org-managed agents, the org's enrollment service) |

### 2.5 Custodian key

- A key class distinct from device keys (§7.11).
- **Certified by the device key.**
- Held by the device's secret custodian, **never by the agent process**.
- Published with the device in KT, together with its **custodian class** (SC-1…SC-3, §7.11, §17.5).

### 2.6 Controller key and controller set

- **Controller key**: a different key class from a device key. Human: the human acting through a user-verified device. Agent/service: the operator's key, held where the agent cannot invoke it (§12.9). Signs **only** the statements §12.9 lists, under a **domain-separation tag no device key can use**. May be any material §4.11 allows for the controller role.
- **Controller set**: the principal's controller keys, with a **use threshold** and a **change threshold** (§12.9: use threshold default 1; change threshold default 2 when *n* ≥ 2; default new principal = 2 keys, a working controller and an offline **recovery controller**; F1: org-managed agent default = 3 keys, change threshold 2).

### 2.7 Device set

- Authenticated, **append-only** state recorded in the KT log (§7.6).
- A change is valid **only** if signed by a device already in the set or by the principal's **recovery signer**.
- The chain of signatures defines which keys *should* exist for a principal (an issuance log alone cannot answer that).

### 2.8 Org root keys and identity-authority signing keys

- **Org root keys**: kept offline or in hardware; **pinned by clients**.
- Identity authority's **online signing keys**: certified by the org root; rotated routinely.
- (§18.6 cross-ref) Org root rotates only with a signature from the old root plus a threshold of the org's signers; a compromised root requires re-pinning out of band, and until then spaces with members from that org treat its admissions as `stale`.

### 2.9 Enrollment ticket

- Issued by an operator or parent principal.
- **Short-lived, single-use.**
- Presented by the agent together with a **proof of possession** of its locally generated key.
- Can travel as a link (§13.5 verb `enroll`, levels L1/L2; C1 lifetimes 24 h default / 7 d max, `once` retrieval).

### 2.10 Recovery signer

- A **high-entropy key generated at enrollment** (on the human's first device).
- Kept as a printed code, on a hardware key, or on an OpenPGP card (§4.11).
- Has **the same authority as a device** (can sign device-set changes, admit devices).
- A recovery code is used to derive the signer; using one **rotates** the recovery signer.

### 2.11 Backup key (portable encrypted state)

- Wraps the human's portable encrypted state (§7.9).
- Wrapped by the **recovery key**, and, where the authenticator supports it, by the **WebAuthn PRF** output; optionally under a passphrase (locally, or through OPAQUE retrieval).

### 2.12 Join-consent

Signed by the **invitee's endpoint** before any commit or Welcome exists. Fields:

| Field |
|---|
| `space` |
| `key_package_ref` (KeyPackage reference) |
| `inviter_principal` |
| `expiry` |

### 2.13 Space admission context (inputs to validation)

- `kt-max-staleness` (per space; within §3.9 bound).
- witness set *k* of *n* (recorded in GroupContext at space creation, §7.6).
- the space's **label** (host-confidential / sealed / open-sealed / transparent, §3.5).
- the space's **admission criteria**, including membership lock: `pair(P, Q)` / `solo(P)` (direct/solo) or the three locked parties of a bridged pair space (§6.11).
- declared **auto-admit rule** (optional).
- policy `expansion: hold` (default for host-confidential spaces) or not.

### 2.14 Workspace identity

- File `.ratatoskr/identity`, found by walking up from the current directory.
- Holds a **reference** to the device, not the private key.
- Private key location: OS keystore, or sealed to the TPM; else a **key file**:
  - mode `0600`;
  - wrapped under a passphrase or a machine-bound key, with **Argon2id** stretching (parameters recorded beside the file, within §3.9 bounds);
  - carries a **machine-binding record**;
  - carries a **monotonic state counter**.
- Never holds a secret value; configuration refers to secrets by **handle** (§7.11).

### 2.15 Recovery / re-issuance event

- Type: one of (a) identity re-issuance, recovery-signer recovery, device replacement, controller-set re-establishment.
- Broadcast to every space the principal belongs to.
- Opens an **objection window**.
- §20 requires four distinct member-visible event types: *new principal*; *new device (approved by D2)*; *recovered with recovery key*; *identity re-issued by ⟨org⟩, no continuity*.

### 2.16 Revocation record

- Target: device, principal, or external-key role binding.
- Is an **authority event** (journal-first, §19).
- Optional `compromised-since` time (external-key bindings; §12.9 for controller keys). Sources (§4.11): OpenPGP's reason "key compromised" with a creation time, or a Ratatoskr revocation that states one.
- Has a revocation ID used by `rtk explain revocation <id>`.

### 2.17 Session key

- Ephemeral; **certified by the device** at session start.
- Signs every frame batch (WSS) and every request (HTTPS).
- In browsers: a **non-extractable WebCrypto key**.

### 2.18 Capability token (Biscuit)

| Field | Invariant |
|---|---|
| `issuer` | required |
| `audience` | required |
| `expiry` | required; ≤ per-right maximum lifetime (§3.9) |
| holder binding | bound to the holder's **session key** |
| revocation identifiers | required |
| caveats / attenuation blocks | attenuable offline |

Link tickets, consent filters, secret use policies, and delegate credentials are Biscuit tokens too.

### 2.19 Role binding (external key)

| Field | Invariant |
|---|---|
| `principal` | |
| `role` | `controller` or `recovery signer` |
| `key` | the exact key that will sign. For OpenPGP: exact signing-capable key or subkey by fingerprint **together with its primary key**; a signing subkey is accepted only with a valid primary-key binding signature and the subkey's own back-signature (cross-certification) |
| `validity_start` | |
| `expiry` | never later than the §3.9 bound (90 d default, ≤ 1 year) **and** never later than the external key's own expiry |
| signatures | both directions (as an identity attestation), and, for controller and recovery roles, by the principal's controller set at its change threshold **or** by a device and the recovery signer |
| status sources | the sources the binding names for the status monitor (Web Key Directory, a named keyserver, or a published revocation certificate) |
| status high-water mark | signed record of the monitor's last successful poll |
| state overlays | `external-status-stale`; `suspect` range after `compromised-since` |

Recorded in KT as an attribute of the principal (§7.6).

### 2.20 Identity attestation (two-way binding)

- Principal's controller signs "key K belongs to me"; key K signs "I belong to principal P".
- Each over a **domain-separated canonical statement with an expiry**.
- Recorded in KT as an attribute of the principal.
- Proves control of both keys at signing time, **nothing about who the person is**.
- Purpose: lets someone who already knows a person's OpenPGP fingerprint confirm that a Ratatoskr principal is the holder of that key.

### 2.21 Key material catalog (roles)

Roles a key can play: *device key*; *controller key*; *recovery signer*; *identity attestation*; *wrap* (backup, key file, custodian state); *org root or release signer*. Materials and allowed/refused roles are in §5.3 below.

### 2.22 OPAQUE record

Server-held passphrase verifier, only as an OPAQUE record, for exactly two uses: a human's sign-in to a bridge or gateway web session, and passphrase-based retrieval of an encrypted backup.

### 2.23 Space verification state (cross-ref §7.7)

`verified`, `unchecked`, `stale`, `contradicted`. Admission failure moves the space to `contradicted`.

### 2.24 Markings and labels produced by this range

| Marking | Where |
|---|---|
| `reissued — no continuity` | re-issued identity |
| `suspect` | statements by a key sequenced after its `compromised-since` |
| `external-status-stale` | role binding whose status high-water mark is older than its polling bound |
| `client-class: host-trusting` | device certificate |
| `operated-by ⟨party⟩` | device certificate key custody |
| "admitted by ⟨org⟩ enrollment" | space label for org-managed agents |
| "⟨org⟩ can read archived content." | label of every space affected by org escrow |
| controller one-key label | "Controller takeover: one key. Whoever obtains this key can replace the controller permanently after 72 hours." (§12.9) |
| KMS card | "the KMS operator can sign whenever its policy allows." |
| synced vs device-bound passkey | card says which kind is enrolled |
| weak passphrase | the client says, in those words, that **anyone who obtains the wrapped object can guess it offline** |

## 3. Typed operations

Typed outcomes from the global vocabulary (§6.5) that this range uses: `policy-input-stale`, `bound-violated` (as `bound-violated:⟨parameter⟩`, §3.9), `capability-absent`, `unsupported-for-reach-class`, `not-admitted`, `ceremony-required`, `fenced`, `timed-out (state unknown)`, `outcome-unknown`. Typed outcomes introduced in this range: `device-duplicate`, `broker-record-regressed`, `outcome-unknown: evidence-gap`, `external-status-stale`, `suspect`, `reissued — no continuity`. Space state: `contradicted`, `stale`.

### 3.1 Enrollment

| Op | Inputs | Preconditions | Rights / authority | Outcomes |
|---|---|---|---|---|
| `enrollment-ticket.issue` | target org/principal attributes, optional link level (L1/L2) | issuer is an operator or parent principal | operator/parent authority; link creation per §13.5 | ticket (short-lived, single-use); as link: verb `enroll` |
| `enroll` (agent, ticket) | ticket, locally generated public key, proof of possession | ticket unexpired and unused; key generated locally | ticket | device certificate + principal credential; device-set entry in KT. Reuse/expiry → refused **[impl note: map to `not-admitted` or a link-redemption refusal per §13.8]** |
| `rtk enroll` (headless device-code) | — | headless machine | a human's trusted device approves | shows a short code; a human approves on a trusted device; **that human's device signs the agent's device certificate as the admitting device**. Approval is a **ceremony** (§20.1); a non-conforming caller receives `ceremony-required` with a proposal ID |
| `enroll` (org-managed agent) | — | org enrollment service configured | the org's enrollment service is the admitting device | device certificate admitted by org enrollment; disclosed on the agent's card; space label shows "admitted by ⟨org⟩ enrollment" (§3.4 path 1) |
| `enroll` (human first device) | org OIDC assertion **or** invite; plus a passkey or another §4.11-allowed authenticator | — | OIDC vouches only; result is still a Ratatoskr device credential | first device enrolled; **device generates the human's recovery signer**; recovery-key setup and the second controller key of the default controller set are part of enrollment (§20.1); enrollment screen states recovery codes can be phished; client shows exactly what becomes unrecoverable and requires acknowledgment (§20) |
| `enroll --bind-external` (during human enrollment) | OpenPGP or SSH key | key held by the human | two-way binding per §4.11 | identity attestation / role binding recorded in KT |
| `rtk up` | — | no broker configured | local | local enrollment against an **embedded broker** in one step; also creates an identity, a recovery code, and a note-to-self space (§17.5); label shown is *sealed*, never host-confidential, absent *k* independent witnesses |
| `rtk enroll --new-device` | — | offered when machine binding mismatches | as device admission | new device enrolled |

Subagents are delegates or members (§12.5). An agent that can only make HTTPS requests is **not** enrolled as a device; it acts as a delegate of a gateway (§17.4).

### 3.2 Device admission

| Op | Inputs | Preconditions | Rights | Outcomes |
|---|---|---|---|---|
| `device.link` | new device public key/cert request; out-of-band channel (QR code or a short authenticated string compared by the user) | channel does **not** pass through the broker | signature by an existing device in the set or by the recovery signer; comparison is a ceremony | device-set change recorded in KT; visible in every space the principal belongs to, with which device approved it |
| `device-set.change` (add/remove) | signed change | signer is a device already in the set, or the recovery signer | — | appended to KT device set; otherwise invalid |
| `join-consent.sign` | space, KeyPackage ref, inviter principal, label | invitee's consent manifest evaluated for this space, inviter, and label | invitee endpoint | manifest `allow` → signed join-consent; `ask` → held in invitee **airlock** until controller decides in a ceremony; `deny` → no join-consent, committer creates no Welcome, invite ends |
| `space.add` (MLS commit + Welcome) | KeyPackage, join-consent | committer holds valid join-consent | committer holds `invite`, or `admit` for an approved join request (§13.9), or the space's declared auto-admit rule is satisfied | commit + Welcome; **no Welcome material** created or delivered before a valid join-consent is held |
| `commit.validate` (every member endpoint) | commit that adds a leaf | — | — | accept and advance epoch, or reject: no epoch advance, space → `contradicted`, stop sending, preserve evidence, alert owner (§7.7) |
| `welcome.process` (invitee) | Welcome | invitee re-checks manifest | — | manifest still allows → process Welcome, show space label and history; else **discard Welcome unprocessed and ask for a Remove** |
| `pre-send.check` | space, last-send snapshot | membership or declared destinations grew since member's last send | — | human: show exactly what changed; agent: apply its policy; under `expansion: hold`: pause outbound sends until a human confirms in a ceremony or agent policy validates |

### 3.3 Workspace

| Op | Inputs | Preconditions | Outcomes |
|---|---|---|---|
| `workspace.resolve` | cwd | — | walks up to `.ratatoskr/identity` and loads it **before doing anything else** |
| `workspace.load` | identity reference | machine binding matches | runs; on mismatch: **refuses to run** and offers `rtk enroll --new-device` |
| `session.start` with a device key already live elsewhere | — | — | broker reports `device-duplicate` **to both** sessions; endpoints fail closed for that device until its owner revokes one copy |

### 3.4 Rotation and continuity

| Op | Required signatures | Outcomes / visibility |
|---|---|---|
| `device-key.rotate` | old device key | accepted; shown as a **low-key event**, never silent; proves continuity only |
| `device.add` | per §4.3 | always visible in every space the principal belongs to, with the approving device |
| egress-declaration change | §7.5 | always visible |
| `principal-key.rotate` | old principal key **and** one existing device | missing either → rejected |
| `controller:change` (§12.9) | change threshold, **or** one signature from the set + unvetoed objection window | not a rotation; one-key set labeled seizable |
| `custodian-key.rotate` | the device that certifies it | custodians re-seal held secrets to the new key locally and destroy the old key; partitioned budget slices move with the envelope and keep their spent counters (§7.11) |
| `external-binding.renew` | re-signs both directions before the binding expires | an expired binding confers nothing |

### 3.5 Recovery and restoration

| Op | Authorization | Recovered | Member-visible text |
|---|---|---|---|
| `recover.replace-device` (one device lost, ≥1 remains) | possession of a remaining device + user verification on it; that device approves the replacement through device linking and signs the removal of the lost device | identity continuity; content only through endpoint-to-endpoint transfer from the remaining device, or from the user's backup | "Alice added device D3 (approved by D2) and removed D1." |
| `recover.recovery-signer` (all devices lost, recovery material kept) | the recovery signer | whatever the user-held encrypted backup contains (§7.9), nothing more | "Alice recovered using a recovery key. No device survived." |
| `recover.reissue` (everything lost) | org's **re-identification procedure** by the identity authority (e.g. *k* of *n* operators + out-of-band identity check; for agents, re-enrollment by the operator) | new identity marked `reissued — no continuity`; old content unrecoverable unless an archive exists or members re-share | "Alice's identity was re-issued by ⟨org⟩. There is no cryptographic continuity." Spaces treat Alice as a new principal: a member holding `invite` must readmit explicitly; host-confidential spaces **never** readmit automatically; a direct space with Alice is not reopened, a new one is created |
| org escrow | org escrow or archive key | archived content the org can reach | label of every affected space: "⟨org⟩ can read archived content." |
| `recover.controller-set` (controller key stolen and contested) | identity authority's re-identification procedure for the controller set (§12.9), only when thief and holder veto each other | the controller set | "⟨principal⟩'s controller set was re-established by ⟨org⟩ after a contested change." |
| `recovery-code.use` | possession of code; native client only | derives signer locally; never sent to any server | code consumed (single-use); recovery signer rotated |
| `objection.veto` | any surviving device or recovery signer | — | recovery/re-issuance event vetoed |
| `endpoint.safe-rejoin` | see §4.5 | — | `broker-record-regressed`; `outcome-unknown`; `outcome-unknown: evidence-gap` |

### 3.6 Revocation

| Op | Inputs | Authority | Outcomes |
|---|---|---|---|
| `revoke.device` / `revoke.principal` | target | (authority per role rules; authority event) | sessions end; delegated credentials and descended tokens invalid; claims fenced; MLS Removes; broker denies sends until Removes land; custodian key revoked. Acknowledged only after journal-first commit (§19) |
| `revoke.external-binding` | binding, optional `compromised-since` | controller set at change threshold, **or** a device of the principal + the recovery signer, **or** the identity authority's re-identification procedure | role ends at the KT head where recorded; authority event |
| `external-revocation.submit` | OpenPGP revocation signature over bound key or its primary key; or other evidence | any party may submit | a valid OpenPGP revocation signature is **self-authenticating**: revokes the binding at that KT head with no further authorization |
| `status-monitor.poll` | binding sources | identity authority | signed high-water mark per binding; stale → `external-status-stale` |
| `rtk explain revocation <id>` | revocation ID | — | three lists: stopped immediately; stops when outstanding tokens expire at time *T*; already escaped (spaces and epochs the revoked party could read, secrets its custodian held, contained secret uses it could have driven, disclosure-ledger entries that left the group, §7.10); plus approvals/reveals/effects in a `suspect` range already acted on |

### 3.7 Session authentication

| Op | Inputs | Outcomes |
|---|---|---|
| `session.establish` | device cert, ephemeral session key, broker challenge, (native direct TLS) TLS exporter value | session bound to session key; device signs challenge + exporter on direct TLS |
| `frame-batch.sign` (WSS) / `request.sign` (HTTPS) | session key | unsigned or wrongly signed → rejected |
| Request behind a TLS-terminating reverse proxy | session-key PoP (baseline carries authentication; exporter binds only to the proxy); forwarded client-binding values | forwarded values accepted only from the configured mTLS-authenticated proxy, never from arbitrary forwarded headers; proxy trusted for availability only |
| Browser session | non-extractable WebCrypto session key; `Origin` (no TLS exporter available) | disallowed Origin → rejected; session classed `host-trusting` when the host serves its code |
| HTTPS fallback request (long-poll, SSE, blob) | PoP signature over method, path, body hash, timestamp, nonce | outside bounded replay window or reused nonce → rejected |
| Local IPC connect | peer creds (`SO_PEERCRED` / named-pipe client token), per-agent token | wrong UID/token → rejected |
| Loopback HTTP request (opt-in) | per-client token in `Authorization`, `Host` header, `Origin` | wrong `Host`, disallowed Origin, missing/wrong token → rejected |
| Gateway delegate request | bearer capability token in `Authorization`, or RFC 9421 signature with delegate key | signature path requires `created` + `expires`, per-request nonce, server replay cache lasting the window; bearer-class rights ceiling applies |

### 3.8 Capability tokens

| Op | Rules | Outcomes |
|---|---|---|
| `token.issue` | issuer, audience, expiry, holder binding, revocation IDs; lifetime ≤ bound for its rights | lifetime exceeding the bound → **refused at issuance** (§3.9 maps to `bound-violated:⟨parameter⟩`) |
| `token.attenuate` | offline attenuation (Biscuit) | narrower token |
| `token.verify` (every action boundary, §12.1) | same engine and policy language at broker and endpoints | allow/deny; stale input → `policy-input-stale`; lifetime over bound → refused at every boundary; revoked ancestor → denied |
| preflight (§21.5) | — | names the policy snapshot used |

### 3.9 Passwords, passphrases, OAuth

| Op | Rules | Outcomes |
|---|---|---|
| broker login with password | does not exist | refused (no password verifier stored) |
| L3 link read | generated high-entropy (128-bit, §13.5) token in `Authorization` only | user-chosen password never accepted; OPAQUE web session never authorizes an L3 read by itself (D2) |
| `opaque.register` / `opaque.login` | only for bridge/gateway web session sign-in and backup retrieval | broker authentication via OPAQUE refused; host-operated OPAQUE server labeled a host path (§3.7) |
| `passphrase.wrap` / `unwrap` | Argon2id within bounds; generated 96 bits default, ≥ 80 | weaker user-chosen → warning in exact words |
| inbound MCP OAuth 2.1 | adapter translates into **narrower, short-lived** Ratatoskr capability tokens | — |
| federated human login (OIDC) | vouches during enrollment | result is a Ratatoskr device credential |
| outbound OAuth | OAuth tokens are sealed secrets held by a custodian, obtained where possible by the custodian's `exchange` creation path | token never passes through an agent's process |

### 3.10 BYOK

| Op | Authorization | Outcomes |
|---|---|---|
| `attestation.bind` | controller signs "K belongs to me"; K signs "I belong to P"; each domain-separated, with expiry | recorded in KT; one-direction binding never shown as a binding |
| `role-binding.create` | both directions + controller set at change threshold, or device + recovery signer | live binding at KT head |
| `controller-statement.verify` (external key) | binding live at a fresh KT head (≤ `kt-max-staleness`) | accept; stale head → `policy-input-stale`; sequenced after revocation/expiry → rejected; after `compromised-since` → `suspect` |
| passkey as controller | digest of the domain-separated statement is the WebAuthn challenge | verifier checks WebAuthn envelope + embedded digest + UP/UV flags |
| SSH as controller | `sshsig` signature, namespace `ratatoskr-controller` | — |
| OpenPGP as controller | detached signature over the domain-separated canonical statement | — |
| any material as a refused role | — | refused (e.g. passkey/FIDO2/OpenPGP/SSH as device key; OpenPGP as org root; passphrase as broker login) |

## 4. State machines

### 4.1 Invitee join flow (§4.3; enforced order)

| # | State | Event | Next |
|---|---|---|---|
| 1 | `invited` | manifest evaluates `deny` | `ended` (no join-consent; no Welcome) |
| 2 | `invited` | manifest evaluates `ask` | `airlock-held` |
| 3 | `airlock-held` | controller allows in a ceremony | `consented` |
| 3b | `airlock-held` | airlock window (14 d) lapses / controller declines | `ended` |
| 4 | `invited` | manifest `allow` | `consented` (join-consent signed: space, KeyPackage ref, inviter, expiry) |
| 5 | `consented` | committer creates commit + Welcome | `committed` |
| 6 | `committed` | any member check (a)–(f) fails | that member: reject, no epoch advance, space `contradicted` |
| 7 | `committed` | all checks pass | members accept, advance epoch → `welcome-pending` |
| 8 | `welcome-pending` | invitee manifest no longer allows | `welcome-discarded` (unprocessed; invitee asks for a Remove) |
| 9 | `welcome-pending` | manifest still allows | `joined` (shows space label and history) |
| 10 | `joined` / any member | next send after growth | pre-send rule |

### 4.2 Commit validation (every compliant endpoint, before accepting any commit that adds a leaf)

Sequential checks; any failure → `reject`:
(a) certificate chain → (b) KT device-set inclusion at fresh head with *k* independent witness co-signatures → (c) committer right to admit → (d) client class compatible with label → (e) admission criteria (incl. lock and `principal-held` custody for direct/solo; three locked parties for bridged pair) → (f) valid join-consent → `accept`.

`reject` → no epoch advance; space state → `contradicted`; stop sending in that space; preserve evidence; alert owner (§7.7); recovery follows §7.7.

### 4.3 Pre-send / expansion hold

| State | Event | Next |
|---|---|---|
| `sending` | membership or declared destinations grew since last send | `pending-review` |
| `pending-review` (human, no hold) | changes shown | `sending` |
| `pending-review` (agent, no hold) | policy applied | `sending` or policy-refused |
| `pending-review` (`expansion: hold`) | human confirms in a ceremony / agent policy validates | `sending` |
| `pending-review` (`expansion: hold`) | not confirmed | `paused` (outbound sends paused) |

Growth events: new member; **new device for an existing principal (always its own event, even with a valid chain)**; bridge attach; a member registering notify.

### 4.4 Workspace / device-copy

| State | Event | Next |
|---|---|---|
| `loading` | machine binding matches | `running` |
| `loading` | machine binding mismatch | `refused` (offer `rtk enroll --new-device`) |
| `running` | broker sees two live sessions with same device key | both get `device-duplicate`; device `fail-closed` |
| `fail-closed` | owner revokes one copy | survivor resumes **[impl note: survivor re-establishes a session]** |

### 4.5 Endpoint startup and safe rejoin (§4.6)

| # | State | Condition | Next |
|---|---|---|---|
| 1 | `start` | local generation < broker record, OR hardware counter ahead of local state, OR MLS epoch behind by more than queued handshakes explain | `restored` |
| 2 | `start` | none of the above, AND broker record older than hardware counter or other members' checkpoints | `broker-regressed`: report `broker-record-regressed`, treat broker as restored (§19), **no new E2 or E3 work** |
| 3 | `start` | none of the above | `normal` (broker record is one of three evidence sources) |
| 4 | `restored` | — | `discarded`: zeroize all restored MLS group state; custodian discards every partitioned budget slice |
| 5 | `discarded` | device key revoked or suspected compromised | `readmission` (device admission §4.3 again) |
| 6 | `discarded` | key not revoked and not suspected | reuse device certificate |
| 7 | → | — | `rejoining`: each space with a fresh leaf + new HPKE keys; Remove(old)+Add(new) by an `invite` holder, or external commit where policy allows for verified devices of same principal |
| 8 | `rejoining` | — | `resyncing`: fetch execution-evidence journal, local attempt log, policy, burn feed, revocation feed; **no new E2/E3 attempt, no file access or secret use** |
| 9 | `resyncing` | journal complete for every request this endpoint touched, no evidence gap | mark E3 attempts with no outcome `outcome-unknown`; E2 attempts looked up by key → `resumed` |
| 10 | `resyncing` | journal incomplete / evidence gap | mark every affected E3 request `outcome-unknown` with `evidence-gap` (`outcome-unknown: evidence-gap`), hand to reconciler → `resumed` |
| 11 | `resumed` | — | accept the content gap |

### 4.6 Objection window (recovery and re-issuance events)

| State | Event | Next |
|---|---|---|
| `proposed` | broadcast to every space the principal belongs to | `window-open` |
| `window-open` | veto by any surviving device or recovery signer | `vetoed` |
| `window-open` | window closes with no veto | `closed` (high-risk rights released) |

While `window-open`: high-risk rights `invite`, `admit`, `declassify`, `secret:share`, and spending above a threshold are **withheld**.

### 4.7 Controller-set change (§4.5 + §12.9)

| State | Event | Next |
|---|---|---|
| `current` | change signed at change threshold | `current'` (new set) |
| `current` | change signed by one key | `pending` (broadcast to every space and every device; pending key signs nothing; existing set in force) |
| `pending` | veto by another set key, a device of the principal, or a recovery signer | `current` (unchanged) |
| `pending` | window (72 h default, ≥ 24 h) elapses unvetoed | `current'` |
| two `pending` changes veto each other | — | `deadlocked` → only identity authority re-identification resolves → `re-established` |
| one-key set | only path 2; only identity authority can veto | labeled seizable |

### 4.8 External-key role binding

| State | Event | Next |
|---|---|---|
| `proposed` | both directions + required authorization signed, recorded in KT | `live` |
| `proposed` | only one direction signed | never shown as a binding |
| `live` | renewal re-signs both directions before expiry | `live` (new expiry) |
| `live` | expiry reached | `expired` (confers nothing) |
| `live` | Ratatoskr revocation statement sequenced | `revoked` at that KT head |
| `live` | valid OpenPGP revocation signature submitted to KT | `revoked` at that KT head |
| `live` | monitor high-water mark older than polling bound | `live` + overlay `external-status-stale` (statements still accepted only within the binding's expiry; card says an external revocation could be unseen) |
| `revoked` with `compromised-since` | — | statements sequenced after that time marked `suspect`; consent loosenings and controller-set changes in the range reverted |

### 4.9 Identity continuity

`active` → (all lost, re-identification) → `reissued — no continuity` (new principal ID; handle of old principal retired per F4).

### 4.10 Revocation commit (journal-first, §19)

`requested` → `validated` → `journal-appended (committed)` → `applied` → `acknowledged + enforced`. Crash before commit: not committed, requester retries with same dedup key. Crash between commit and apply: applied at restart before serving.

## 5. Defaults & bounds

### 5.1 §3.9 security bounds used by this range

| Parameter | Default | Bound | Used for |
|---|---|---|---|
| `kt-max-staleness` | 1 hour (host-confidential default 1 h) | ≤ 24 hours | admission check (b); role-binding liveness |
| KT witnesses *k* of *n* | 2 of 3 | *k* ≥ 2, independent witnesses only | admission check (b) |
| Max capability-token lifetime | 1 hour | ≤ 24 h any right; ≤ 1 h for rights that start E2 or E3 effects, use or relay secrets, spend, declassify, admit, invite, attach bridges, or register webhooks | revocation reach to disconnected executors (§4.7, §4.10) |
| Revocation-feed freshness for a secret use | 5 minutes | ≤ 15 minutes | secret revocation resync (safe rejoin) |
| `consent-freshness` | 1 hour | ≤ 24 hours | `policy-input-stale` freshness bound for consent projections |
| `burn-sync-max-staleness` | 15 minutes | ≤ 24 hours | burn feed resync |
| Controller-set objection window | 72 hours | ≥ 24 hours | controller-set changes |
| External-key role-binding lifetime | 90 days | ≤ 1 year (and ≤ external key's own expiry) | external-key roles |
| External-key status polling | 24 hours | ≤ 7 days | external revocation detection latency |
| Generated passphrase entropy | 96 bits | ≥ 80 bits | offline-guessing resistance |
| Argon2id cost for passphrase wraps | 256 MiB, 3 passes | ≥ 64 MiB and ≥ 3 passes | key file wraps, backup wraps, L2 factor |
| Airlock window (operational default) | 14 days | none | `ask` join held in airlock |

A configuration outside a bound makes the dependent guarantee **unavailable**; its label is not shown; operations that need it fail with `bound-violated:⟨parameter⟩` (§3.9). A bound is part of the capability identifier (§23.4).

### 5.2 Other numbers in or referenced by this range

| Item | Value |
|---|---|
| Key file mode (no keystore/TPM) | `0600` |
| Local IPC socket directory | mode `0700`, owned by the user |
| L3 server-checked credential | generated 128-bit token (§13.5), `Authorization` header only |
| Certificate renewal | when one-third of lifetime remains |
| Enrollment ticket link lifetime (C1) | 24 h default / 7 d max, `once` |
| Default controller set (new principal, §12.9) | 2 keys; use threshold 1; change threshold 2 when *n* ≥ 2 |
| Org-managed agent default controller set (F1) | 3 keys; change threshold 2 |
| Recovery codes | high-entropy, single-use |
| Pairing code (D1, gated) | ≥ 32 bits |
| TLS | 1.3 only; 0-RTT disabled |
| Native pins | SPKI pins with backup pins |

## 6. Invariants & MUST rules

### 6.1 Principals, devices, keys (§4.1)

1. Every principal has a principal credential issued by the identity authority binding principal ID, org, attributes (handle, external-key role bindings), expiry, and, for agents and services, its controller set.
2. Every principal has a device set.
3. Every device has its own device key, generated on the device and non-exportable wherever the platform allows (Secure Enclave, TPM, or OS keystore).
4. Every device has its own MLS leaf in every space it belongs to.
5. Every device certificate names its principal, its client class (`native` or `host-trusting`), its key custody (`principal-held` or `operated-by ⟨party⟩`), and the device or recovery signer that admitted it.
6. Gateways and bridges have key custody `operated-by ⟨party⟩`.
7. A custodian key, if present, is certified by the device key, held by the device's secret custodian and never by the agent process, and published with the device in KT together with its custodian class.
8. A controller key is a different key class from a device key.
9. For an agent or service, the controller key is held where the agent cannot invoke it.
10. Controller keys sign only the statements §12.9 lists, under a domain-separation tag that no device key can use.
11. A device-key signature is never accepted as a controller statement.
12. The device set is authenticated, append-only, and recorded in the KT log.
13. A device-set change is valid only if signed by a device already in the set or by the principal's recovery signer.
14. Org root keys are kept offline or in hardware and are pinned by clients.
15. The identity authority's online signing keys are certified by the org root and rotated routinely.
16. For human principals, the identity authority alone cannot produce a valid device certificate (§3.4).

### 6.2 Enrollment (§4.2)

17. An agent enrollment ticket is short-lived and single-use.
18. The agent generates its key locally and presents the ticket together with a proof of possession.
19. In the headless device-code flow (`rtk enroll` shows a short code; a human approves it on a trusted device), the approving human's device signs the agent's device certificate as the admitting device, so the approval itself is the authorization; the approval is a ceremony (§20.1).
20. For org-managed agents, the org's enrollment service is the admitting device, this is disclosed on the agent's card, and the space's label shows "admitted by ⟨org⟩ enrollment".
21. A human's first device is enrolled through org OIDC or an invite, plus a passkey or another authenticator §4.11 allows.
22. During human enrollment, the first device generates the human's recovery signer.
23. Passkeys (WebAuthn) authenticate the human to the identity authority **and to web sessions**. A WebAuthn assertion does not release any secret to the application.
24. Where the authenticator supports the WebAuthn PRF extension, the PRF output wraps the human's portable encrypted state (backup key).
25. Where PRF is unavailable, device keys stay in the platform keystore behind OS user verification, and portable state is wrapped only by the recovery key.
26. Nothing in the design depends on PRF being available.
27. An agent that can only make HTTPS requests is not enrolled as a device; it acts as a delegate of a gateway.
28. `rtk up` performs a local enrollment against an embedded broker in one step when no broker is configured.

### 6.3 Device admission (§4.3)

29. Every device addition is authorized before the device can receive content.
30. A new device's certificate must be signed by an existing device in the set or by the recovery signer.
31. Linking between two devices runs over a channel that does not pass through the broker (QR code, or a short authenticated string compared by the user).
32. Every device-set admission is recorded in KT.
33. The MLS commit that adds a leaf must come from a member holding `invite` (or `admit` for an approved join request), or satisfy the space's declared auto-admit rule.
34. The invitee's endpoint signs a join-consent (space, KeyPackage reference, inviter principal, expiry) only if its consent manifest allows it for this space, inviter, and label.
35. If the manifest says `ask`, the join waits in the invitee's airlock.
36. The committer's endpoint creates the commit and the Welcome only after it holds a valid join-consent, and creates and delivers no Welcome material before that.
37. Every other member's endpoint checks for the join-consent as part of commit validation.
38. The invitee's endpoint checks its manifest again before it processes the Welcome.
39. An endpoint that did not consent never processes a Welcome and derives no key from it.
40. Publishing a KeyPackage is not consent to be added to any particular space.
41. Before accepting any commit that adds a leaf, a compliant endpoint validates (a) the new device's certificate chain.
42. … (b) that the device is in the KT device set at a head no older than the space's `kt-max-staleness` (within §3.9), with co-signatures from at least *k* independent witnesses.
43. … (c) that the committer holds the role right to admit.
44. … (d) that the device's client class is compatible with the space's label (host-trusting devices are rejected from host-confidential spaces, §3.4).
45. … (e) that the device and principal satisfy the space's admission criteria: for a direct or solo space, belonging to one of its locked principals with key custody `principal-held`; for a bridged pair space, belonging to one of its three locked parties.
46. … (f) that a valid join-consent from the invitee is present.
47. If any check fails, the endpoint rejects the commit, does not advance its epoch, moves the space to `contradicted`, stops sending in that space, preserves the evidence, and alerts its owner.
48. A commit that fails any check is rejected before any key material is created for the new device (§3.4).
49. Whenever membership or declared destinations have grown since a member's last send in a space, its compliant endpoint acts before the next send: a human's endpoint shows exactly what changed; an agent's endpoint applies its policy.
50. In spaces with `expansion: hold` (default for host-confidential spaces), the endpoint pauses outbound sends until a human confirms the change in a ceremony or an agent's policy validates it.
51. Adding a new device for an existing principal is always shown as its own event, even when the device chain is valid.
52. Attaching a bridge, or a member registering notify, is a growth of declared destinations and is shown the same way.
53. Showing a bridge is not consent to it; whether an author's messages cross a bridge is decided only by that author's per-platform opt-in, never by having seen a banner.

### 6.4 Workspace (§4.4)

54. An agent's identity is bound to a workspace directory. `rtk` resolves `.ratatoskr/identity` by walking up from the current directory and loads it before doing anything else (the AIPass pattern).
55. The workspace holds a reference to the device, never the device's private key.
56. The private key lives in the OS keystore or is sealed to the TPM where one exists.
57. Where neither exists, the key file is mode 0600, wrapped under a passphrase or a machine-bound key with Argon2id stretching within §3.9 bounds, and carries a machine-binding record and a monotonic state counter.
58. Copying a workspace never produces a live clone.
59. If the machine binding does not match, `rtk` refuses to run and offers `rtk enroll --new-device`.
60. If two live sessions present the same device key, the broker reports `device-duplicate` to both, and endpoints fail closed for that device until its owner revokes one copy.
61. The workspace never holds a secret value; configuration refers to secrets by handle.
61a. **Non-claim.** A party with root on the machine can copy the key and its binding together. That is endpoint compromise, and Ratatoskr does not claim to prevent it (no label, test, or doc may claim clone prevention against a root-level party).

### 6.5 Rotation (§4.5)

62. Rotating a device key requires a signature from the old key. That signature proves continuity (the same holder as before), not legitimacy, because an attacker who holds the old key can sign a rotation too.
63. Device-key rotations are shown as a low-key event and are never treated as silent.
64. Adding a device is always visible in every space the principal belongs to, along with which device approved it.
65. Changes to egress declarations are always visible.
66. Rotating a principal key requires the old principal key and one existing device.
67. A controller-set change is not a rotation; it needs the set's change threshold, or one signature from the set followed by an objection window in which no other key of the set, no device of the principal, and no recovery signer vetoes it.
68. A principal with a one-key controller set is labeled as one whose controller can be seized by one key.
69. Rotating a custodian key requires a signature from the device that certifies it.
70. On custodian-key rotation, custodians re-seal held secrets to the new key locally and destroy the old key; partitioned budget slices move with the envelope and keep their spent counters.
71. Renewing an external-key role binding re-signs both directions before the binding expires.
72. An expired binding confers nothing.

### 6.6 Recovery (§4.6)

73. Identity re-issuance, MLS state restore, and content recovery are kept separate and are never combined implicitly.
74. MLS state restore is never performed; a restored endpoint rejoins.
75. Content recovery is possible only from a user-held encrypted backup, an archive, or a re-share by another member.
76. Each loss case is authorized only by the authority in its row of the recovery table (remaining device + user verification; recovery signer; org re-identification; org escrow key; re-identification for contested controller set).
77. The recovery signer has the same authority as a device.
78. A re-issued identity is marked `reissued — no continuity` and spaces treat it as a new principal.
79. Re-admission of a re-issued principal requires a member holding `invite` to readmit explicitly; host-confidential spaces never readmit automatically.
80. A direct space with a re-issued principal is not reopened; a new one is created.
81. Org escrow configuration labels every affected space "⟨org⟩ can read archived content."
82. Recovery codes are **bearer secrets**: anyone who holds them can recover, and Ratatoskr does not pretend otherwise. They are high-entropy and single-use; using one rotates the recovery signer.
83. Recovery codes are entered only into a native client, used locally to derive the signer, and never sent to any server.
84. The enrollment screen states that recovery codes can be phished by a malicious client or through social engineering.
85. Recovery and re-issuance events open an objection window, broadcast to every space the principal belongs to.
86. Any surviving device or recovery signer can veto a recovery or re-issuance event during its window.
87. High-risk rights (`invite`, `admit`, `declassify`, `secret:share`, spending above a threshold) are withheld until the window closes.
88. The objection window never makes an attacker's key legitimate; authorization comes only from the loss-case table.
89. Each device keeps a monotonic state generation and registers it with the broker in signed form at every commit and every send.
90. At startup the endpoint compares its local generation with the broker's record and with a hardware monotonic counter where one exists, and checks whether its MLS epoch lag is explained by queued handshake messages.
91. The endpoint is treated as restored if its local generation is lower than the recorded one, the hardware counter is ahead of local state, or its epoch cannot be explained.
92. A broker record alone is not trusted: if it is older than the hardware counter or the state in other members' checkpoints, the endpoint reports `broker-record-regressed`, treats the broker as restored, and does not resume E2 or E3 work.
93. A restored endpoint discards and zeroizes all restored MLS group state and never decrypts with, sends from, or merges it (resuming old state would reuse outbound ratchet keys and nonces and would bring back secrets that had been deleted).
94. A restored endpoint's custodian discards every partitioned budget slice it holds (a restored spent counter could re-spend uses).
95. A restored endpoint reuses its device certificate only if the key is not revoked and not suspected compromised; otherwise it runs device admission again.
96. A restored endpoint rejoins every space with a new leaf node and new HPKE keys (Remove(old)+Add(new) by an `invite` holder, or an external commit where the space policy allows external joins by verified devices of the same principal).
97. A restored endpoint starts no new E2 or E3 attempt until per-request outcomes and attempt records are restored from the broker's execution-evidence journal and the surviving local attempt log.
98. Any E3 attempt with no recorded outcome in either source, and any request whose evidence has a gap, becomes `outcome-unknown`.
99. Burn state, policy and secret revocations are resynchronized from their feeds before any quoted excerpt is shown, any file opened or any secret is used.
100. Content sent between the backup and the present is unavailable unless re-shared or held by the user's backup.
100a. Restoring a **broker** is a separate procedure (§19), never this endpoint safe-rejoin procedure.

### 6.7 Revocation (§4.7)

101. Revoking a device or principal ends its sessions.
102. It invalidates delegated credentials and all descended capability tokens, which executors check at every boundary.
103. Links, webhook registrations, bridge attachments, notify registrations, and secret use policies the principal created stop with it.
104. It fences outstanding claims by advancing their generation.
105. It triggers MLS Remove commits in every affected space, and the broker denies sends from the revoked party until those commits land.
106. It revokes the device's custodian key so no envelope sealed to it can be used again by compliant software.
107. Revoking an external-key role binding ends that key's role at the KT head where the revocation is recorded; controller and recovery statements it signed that are sequenced afterward are rejected.
108. Every revocation is an authority event committed journal-first before it is acknowledged; no crash or restore can lose it after it was reported done.
108a. Statements by a revoked external-key binding's key that are sequenced after a declared `compromised-since` time are handled as §4.11 states (see 172).
108b. **Non-claim.** Revocation does **not** retract plaintext already received, and it does not erase what the revoked device already holds, including secret values its custodian held.
109. A disconnected executor that has not yet learned of a revocation can act until its tokens expire; revocation therefore reaches disconnected executors within the tokens' lifetime (≤ 1 h for high-risk rights, ≤ 24 h for any right, §3.9).
110. `rtk explain revocation <id>` lists what stopped immediately, what stops at token expiry time *T*, and what already escaped.

### 6.8 Passwords, OAuth (§4.8)

111. No principal authenticates to the broker with a password, and no broker stores a password verifier.
112. Passphrases are allowed only for: local unlock of file-held keys, the L2 link factor, backup wrapping, and, only through OPAQUE, sign-in to a bridge or gateway session and backup retrieval.
113. Server-checked link credentials (L3) are generated high-entropy tokens that travel only in the `Authorization` header.
114. Ratatoskr never accepts a user-chosen password as a server-checked credential.
114a. Passphrases protect keys; they never log anyone in to the broker. Recovery codes (§4.6) are bearer secrets and are disclosed as such.
115. Inbound MCP: OAuth 2.1 for HTTP MCP servers; the adapter translates the tokens into narrower, short-lived Ratatoskr capability tokens.
116. OIDC can vouch for a human during enrollment; the result is still a Ratatoskr device credential.
117. Outbound OAuth tokens are sealed secrets held by a custodian, obtained where possible by the custodian's `exchange` creation path, so the token never passes through an agent's process.
118. OAuth is never the root of identity.

### 6.9 Session authentication (§4.9)

119. A session is authenticated by proof of possession of the device key; at session start the device certifies an ephemeral session key.
120. Every WSS frame batch and every HTTPS request is signed with the session key; a stolen bearer value is useless without that key. Each path adds its own channel binding on top of this baseline.
121. On native direct TLS, the device signs the broker's challenge together with the TLS exporter value.
122. Behind a TLS-terminating proxy, the TLS exporter binds only to the proxy, so the baseline proof of possession (session-key signatures) carries the authentication; the broker accepts forwarded client-binding values only from a configured proxy authenticated with mTLS, never from arbitrary forwarded headers; the proxy is trusted for availability only.
123. The browser WebSocket API exposes no TLS exporter, so browser sessions rely on the baseline: browser session keys are non-extractable WebCrypto keys; the broker checks Origin against an allowlist; the session is `host-trusting` when the host serves its code (§3.4 path 3).
124. HTTPS fallback requests are signed over method, path, body hash, timestamp, and a nonce, with bounded replay windows.
125. Local IPC (sidecar ↔ agent, daemon processes, local API) uses a Unix socket in a 0700 user-owned directory or a named pipe with a restrictive ACL; peer credentials (`SO_PEERCRED`, or the named-pipe client token) are checked against the allowed user ID; each agent gets its own token on multi-agent hosts.
125a. **Non-claim.** Local IPC peer checks distinguish OS users. They do not distinguish an operator's intent from an agent process running as the same user; that is why controller keys and custodians are separate (§12.9, §7.11), and why §17.5 states per platform what separation is actually available. No local-IPC check may be presented as operator/agent separation.
126. Loopback HTTP (opt-in, §17.5) requires a per-client token in `Authorization`, a `Host` check naming the loopback address, and an Origin allowlist, against DNS rebinding.
127. Gateway delegates (§17.4) use a **bearer-class** credential (scoped capability token in `Authorization`) or, where the delegate can sign, an RFC 9421 HTTP message signature with a delegate key. Possession of a bearer value is the delegate's whole identity, so bearer-class members carry a rights ceiling (§17.4).
128. A holder-bound RFC 9421 signature is replay-resistant only together with an application replay policy: a required `created` and `expires` window, a per-request nonce, and a server-side replay cache that lasts for the window. Without it a captured valid request is replayable, so the broker refuses RFC 9421 requests lacking any of these.
129. TLS 0-RTT early data is disabled.
130. Frames have size limits and reassembly limits.
131. Each connection has a send window with backpressure.
132. Handshakes have deadlines; idle and slow-client timeouts apply.
133. Certificates renew when one-third of their lifetime remains; renewal failures raise an alert, and the broker keeps serving the valid current certificate until it expires.
134. Native pins are SPKI pins with backup pins, never pins on a single certificate.

### 6.10 Capability tokens (§4.10)

135. Authority to act (send, wake, claim, spend, inspect, use a secret, and so on) is carried by holder-bound, expiring, attenuable capability tokens.
136. The token format is the Biscuit specification and its reference implementation; Ratatoskr defines no own encoding.
137. Every token carries an issuer, an audience, an expiry, and is bound to its holder's session key.
138. Link tickets, consent filters, secret use policies, and delegate credentials are Biscuit tokens.
139. The broker and endpoints evaluate tokens with the same engine and the same policy language ("one engine, not one view"); identical authenticated inputs always produce the same decision. They do not always hold identical inputs (roles, consent, revocations, time, and policy generations reach them at different moments, and some rules are endpoint-only by design), so Ratatoskr states the disagreement rules (140–143) and **does not claim the two cannot disagree**.
140. For a right enforced at both places, the stricter result governs.
141. A decision made with an input older than its freshness bound (revocations: token lifetime; consent projections: `consent-freshness`; policy generation: the generation in the message header) fails closed at the acting boundary with `policy-input-stale`, never defaulting to allow.
142. Where the broker's and endpoint's decisions differ because the endpoint holds an input the broker does not (private consent, sealed role proof), the endpoint's decision governs delivery into its own context.
143. Every advisory prediction (preflight) names the policy snapshot it used.
144. Executors check the token at every action boundary, not only at dispatch.
145. Tokens carry revocation identifiers.
146. A token whose lifetime exceeds the bound for its rights is refused at issuance and at every boundary.

### 6.11 BYOK (§4.11)

147. Every key format is parsed and verified by an adopted implementation; Ratatoskr writes no OpenPGP, SSH, WebAuthn, or password-hashing code of its own.
148. Each material is accepted only for the roles in its "Allowed roles" column and refused for the others (table §8.2 below).
149. A passkey or FIDO2 key is never a device key.
150. A passkey used as a controller key signs with the digest of the domain-separated statement as the WebAuthn challenge; the verifier checks the WebAuthn envelope and embedded digest.
151. Enrolling a FIDO2 key as recovery signer requires a second recovery method, or the user acknowledges what becomes unrecoverable.
152. OpenPGP keys are refused as device keys, MLS leaf keys, and org roots.
153. A third party's certification of an OpenPGP key (web of trust) is shown as that party's statement and satisfies an admission criterion only if a space's policy names the certifier's key.
154. SSH controller signatures are `sshsig` with namespace `ratatoskr-controller`.
155. A forge attestation of an SSH key is advisory and never creates or sustains a role.
156. A cloud KMS key is disclosed on the card as a party that can sign whenever its access policy allows.
157. Passphrases are refused for broker login and any server-checked credential.
158. Generated passphrases are 96 bits by default and never fewer than 80; a weaker user-chosen one triggers the statement that anyone who obtains the wrapped object can guess it offline.
159. Server-held passphrase verifiers exist only as OPAQUE records, only for bridge/gateway web-session sign-in and passphrase backup retrieval; bcrypt and any verifier checked by receiving the password are refused.
160. A host-operated OPAQUE server is labeled a host path to the backup it protects, unless the record is held by an independently operated, guess-limiting service the operator statement names.
161. An identity attestation is a two-way binding; a binding signed in only one direction is never shown as a binding.
162. An external key (OpenPGP, SSH, FIDO2, smartcard, HSM, or KMS) holds a Ratatoskr role only through a live role binding recorded in KT, never through the key's own existence, a forge's listing, or a historic signature.
163. A role binding's expiry is never later than the §3.9 bound and never later than the external key's own expiry.
164. A controller or recovery role binding is signed in both directions and by the controller set at its change threshold or by a device and the recovery signer.
165. A controller or recovery statement is accepted only if its binding is live at the KT head the verifier uses, and that head is fresh within `kt-max-staleness`; a verifier that cannot obtain a fresh head fails closed with `policy-input-stale`.
166. A statement takes effect when it is sequenced (in a space or in KT); a signer-supplied timestamp is informational and never extends validity.
167. A statement sequenced after its binding's revocation or expiry is rejected.
168. A binding is revoked by a Ratatoskr revocation statement signed by the controller set at its change threshold, by a device plus the recovery signer, or by re-identification; it is an authority event.
169. A valid OpenPGP revocation signature over the bound key or its primary key, once submitted to KT, revokes the binding at that head with no further authorization.
170. The identity authority's status monitor polls each binding's named sources at least as often as §3.9 requires and records a signed high-water mark per binding.
171. A binding whose high-water mark is older than its polling bound is shown `external-status-stale`; its controller statements are still accepted only within the binding's expiry, and the card says an external revocation could be unseen.
172. A revocation can carry `compromised-since` (OpenPGP's reason "key compromised" with a creation time, or a Ratatoskr revocation that states one). Statements by a key sequenced after its `compromised-since` are marked `suspect`; consent loosenings and controller-set changes in the suspect range are reverted (the manifest returns to the last version sequenced before the range, which can only narrow it (P11); the controller set returns to its last version before the range); approvals, reveals, and effects already acted on cannot be undone and are listed by `rtk explain revocation`.
172a. Ratatoskr cannot act on a revocation it has not seen. The binding lifetime bounds that exposure: an external revocation that nobody submits keeps the key's role for at most the remaining binding lifetime, which is why that lifetime has a ceiling (§3.9: 90 days default, ≤ 1 year).
173. SSH-key roles end only by binding expiry or Ratatoskr revocation; removal from a forge is advisory evidence, never an automatic revocation.
174. Lost hardware keys are revoked by the controller set or by a device plus the recovery signer.
175. The adopted verifier establishes exactly: signature validity over the domain-separated canonical statement; algorithm and key size on the profile's allowed list; for OpenPGP subkeys, valid binding and back-signatures; for WebAuthn/FIDO2, user-presence and (where the role requires it) user-verification flags set in signed authenticator data; and role-binding liveness at a fresh KT head — and nothing else (no "format verification" claim). These properties are **enforced** at every endpoint that checks the principal credential and KT.
176. Hardware provenance is claimed only where an attestation chains to a vendor root the deployment pins; otherwise it is not claimed.
177. External revocation is labeled **verified**, with detection latency ≤ polling bound + submission and exposure window bounded by the binding lifetime.
178. Statements about people (web-of-trust certifications, forge-published keys) are **advisory** and labeled with their issuer.

## 7. Behavioral acceptance tests

Tests are written as whole-path scenarios against a real broker (embedded or standalone) plus real endpoints, ideally driven by the deterministic rehearsal harness (§21.2) with fault injection. Each names the failure path it covers.

### 7.1 Enrollment

- **T-ENR-1 agent ticket happy path.** Given an operator issues an enrollment ticket, When an agent generates a key locally and presents the ticket with proof of possession, Then a device certificate is issued naming the agent principal, `client_class: native`, `key_custody: principal-held`, and the admitting signer, and the device appears in the principal's KT device set.
- **T-ENR-2 ticket reuse.** Given a ticket already redeemed, When a second agent presents it, Then enrollment is refused and no device-set entry is created.
- **T-ENR-3 ticket expiry.** Given a ticket past its expiry, When presented, Then enrollment is refused.
- **T-ENR-4 missing proof of possession.** Given a valid ticket, When presented with a public key but an invalid PoP signature, Then enrollment is refused.
- **T-ENR-5 headless device code.** Given `rtk enroll` on a headless machine, When a human approves the shown code on a trusted device through a conforming ceremony client, Then the agent's device certificate is signed by that human's device as the admitting device; When an API caller that is not a conforming ceremony client attempts to approve, Then it receives `ceremony-required` with a proposal ID.
- **T-ENR-6 org-managed agent disclosure.** Given an org enrollment service, When it enrolls an agent and the agent joins a space, Then the agent's card discloses the org enrollment service as admitting device and the space label shows "admitted by ⟨org⟩ enrollment".
- **T-ENR-7 human first device.** Given an OIDC-vouched human with a passkey, When enrolling the first device, Then a recovery signer is generated on that device, recovery-key setup and the second controller key are part of the same flow, the screen warns that recovery codes can be phished, and the client requires acknowledgment of what becomes unrecoverable.
- **T-ENR-8 PRF vs no PRF.** Given an authenticator with PRF, Then the backup key is wrapped by both PRF output and recovery key; Given one without PRF, Then the backup key is wrapped only by the recovery key and enrollment still succeeds.
- **T-ENR-9 bind OpenPGP/SSH during enrollment.** Given a human with an OpenPGP key, When binding during enrollment, Then a two-way identity attestation appears in KT; When only one direction is signed, Then no binding is shown.
- **T-ENR-10 keyless HTTPS agent.** Given an R1 agent, When it attempts device enrollment without the ability to hold keys, Then it is not enrolled as a device and must act as a gateway delegate; operations it cannot perform return `unsupported-for-reach-class`.
- **T-ENR-11 `rtk up`.** Given no broker configured, When `rtk up` runs, Then it creates an identity, a recovery code, a note-to-self space, and an embedded broker in one command, and the label shown is *sealed*, never host-confidential.
- **T-ENR-12 enroll link.** Given an enrollment ticket delivered as an L1 link with verb `enroll`, When redeemed once, Then enrollment completes; When redeemed again, Then refused (`once`).

### 7.2 Device admission and join-consent

- **T-ADM-1 linking off-broker.** Given an existing device D2, When a new device D3 links by QR or compared short string, Then D2 signs the device-set change, it is recorded in KT, and every space Alice belongs to shows "new device (approved by D2)" as its own event.
- **T-ADM-2 fraudulent device credential.** Given a commit adding a device whose certificate is signed by neither a device in the set nor the recovery signer (e.g. only by the identity authority), When members validate, Then every compliant endpoint rejects, does not advance its epoch, moves the space to `contradicted`, stops sending, preserves evidence, and alerts its owner.
- **T-ADM-3 stale KT.** Given the newest obtainable KT head is older than the space's `kt-max-staleness`, When a commit adds a device, Then it is rejected (check b) and the space → `contradicted`.
- **T-ADM-4 insufficient witnesses.** Given heads co-signed by fewer than *k* independent witnesses (including two witnesses with one operator, or the host witnessing itself), When a commit adds a device, Then it is rejected; with witnesses unreachable, KT is `stale` and new admissions into host-confidential spaces stop.
- **T-ADM-5 committer lacks right.** Given a committer without `invite`/`admit` and no satisfied auto-admit rule, When it commits an Add, Then members reject it.
- **T-ADM-6 host-trusting into host-confidential.** Given a browser session device (`client-class: host-trusting`), When added to a host-confidential space, Then rejected (check d).
- **T-ADM-7 locked direct space.** Given a direct space `pair(P,Q)`, When a commit adds a third principal's device, a gateway, or a bridge (`operated-by`), Then rejected (check e) and `contradicted`.
- **T-ADM-8 missing join-consent.** Given a committer adds without a join-consent, Then members reject (check f); and the committer's compliant endpoint must not have produced a Welcome at all.
- **T-ADM-9 manifest deny.** Given the invitee manifest denies this inviter/space/label, When invited, Then no join-consent is signed, no Welcome is created, and the invite ends.
- **T-ADM-10 manifest ask.** Given `ask`, When invited, Then the join waits in the invitee's airlock and nothing is injected into a model context; When the controller allows in a ceremony, Then join-consent is signed and the flow continues; When the airlock window lapses, Then the invite ends.
- **T-ADM-11 manifest changes before Welcome.** Given a valid join-consent and an accepted commit, When the invitee's manifest is narrowed before the Welcome arrives, Then the invitee discards the Welcome unprocessed, derives no key from it, and asks for a Remove.
- **T-ADM-12 KeyPackage is not consent.** Given a published KeyPackage and no join-consent, When anyone commits an Add with it, Then it is rejected.
- **T-ADM-13 pre-send human.** Given a human member and a new device for another principal admitted since its last send, When it next sends, Then the endpoint first shows exactly what changed (the new device as its own event).
- **T-ADM-14 expansion hold.** Given a host-confidential space (default `expansion: hold`) and membership growth, When a member tries to send, Then outbound sends pause until a human confirms in a ceremony (or agent policy validates).
- **T-ADM-15 bridge growth.** Given a bridge attached, When a member next sends, Then the bridge is shown as a destination growth, and the member's messages do not cross it unless that author has a per-platform opt-in.
- **T-ADM-16 notify registration growth.** Given a member registers notify, Then other members see a destination growth event before their next send.

### 7.3 Workspace and clones

- **T-WS-1 resolution.** Given `.ratatoskr/identity` in an ancestor directory, When `rtk` runs in a subdirectory, Then it loads that identity before any other action.
- **T-WS-2 no secrets in workspace.** Given any workspace, Then it contains no private key bytes and no secret values; configuration holds handles.
- **T-WS-3 key file fallback.** Given no keystore and no TPM, Then the key file is mode 0600, Argon2id-wrapped with parameters recorded beside it (≥ 64 MiB, ≥ 3 passes), with a machine-binding record and a monotonic state counter.
- **T-WS-4 copied workspace.** Given a workspace copied to another machine, When `rtk` runs, Then it refuses to run and offers `rtk enroll --new-device`.
- **T-WS-5 duplicate live sessions.** Given the same device key presented by two live sessions, Then the broker reports `device-duplicate` to both, both endpoints fail closed for that device, and they stay closed until the owner revokes one copy.

### 7.4 Rotation

- **T-ROT-1 device key rotation.** Given a device, When it rotates its key signed by the old key, Then accepted and members see a low-key rotation event (never silent); When not signed by the old key, Then rejected.
- **T-ROT-2 principal key rotation.** When signed by old principal key and one existing device, Then accepted; When missing either, Then rejected.
- **T-ROT-3 controller change with only old key.** Given a two-key controller set, When a stolen key signs a `controller:change`, Then it is pending, broadcast to every space and device, the pending key signs nothing, and a veto by the other key, any device, or the recovery signer cancels it; unvetoed after 72 h it takes effect.
- **T-ROT-4 one-key set.** Given a one-key set, Then its card shows the one-key takeover label, and a change by that key takes effect after the window unless the identity authority vetoes.
- **T-ROT-5 contested change.** Given two pending changes that veto each other, Then neither takes effect until the identity authority's re-identification establishes the set, and members see "⟨principal⟩'s controller set was re-established by ⟨org⟩ after a contested change."
- **T-ROT-6 custodian rotation.** Given a custodian key with a partitioned slice, When rotated with the certifying device's signature, Then held secrets are re-sealed locally to the new key, the old key is destroyed, and spent counters are preserved; When signed by any other device, Then rejected.
- **T-ROT-7 binding renewal.** Given a binding near expiry, When both directions are re-signed before expiry, Then it stays live; When it expires, Then statements under it are rejected.

### 7.5 Recovery

- **T-REC-1 one device lost.** Given Alice has D1 (lost) and D2, When D2 (with user verification) approves D3 through linking and signs removal of D1, Then members see "Alice added device D3 (approved by D2) and removed D1."
- **T-REC-2 all devices lost, recovery signer.** Given only the recovery code, When entered in a native client, Then the signer is derived locally (no server receives the code), a new device is admitted, the code is consumed and the recovery signer rotated, the backup contents are restored and nothing more, and members see "Alice recovered using a recovery key. No device survived."
- **T-REC-3 recovery code reuse.** Given a used code, When entered again, Then it fails.
- **T-REC-4 everything lost.** Given re-identification by the org, Then Alice gets a new principal marked `reissued — no continuity`; members see the re-issue text; she is not readmitted automatically (host-confidential spaces never readmit automatically; an `invite` holder must readmit); old direct spaces stay closed and `rtk dm` creates a new one.
- **T-REC-5 objection window veto.** Given a recovery event, When a surviving device vetoes within the window, Then the recovery does not take effect.
- **T-REC-6 high-risk rights withheld.** Given a recovery event with the window open, When the recovered device attempts `invite`, `admit`, `declassify`, `secret:share`, or spending above the threshold, Then denied until the window closes.
- **T-REC-7 org escrow label.** Given org escrow configured, Then every affected space's label says "⟨org⟩ can read archived content."

### 7.6 Safe rejoin

- **T-SR-1 snapshot restore.** Given an endpoint restored from a snapshot whose local generation is below the broker's signed record, When it starts, Then it zeroizes restored MLS state, never decrypts or sends with it, its custodian discards partitioned slices, it rejoins every space with a fresh leaf and new HPKE keys (Remove+Add by an `invite` holder or external commit where allowed), and starts no E2/E3 attempt and no secret use until journals and feeds are resynced.
- **T-SR-2 hardware counter ahead.** Given the hardware counter is ahead of local state, Then the endpoint is treated as restored as in T-SR-1.
- **T-SR-3 epoch unexplained.** Given the endpoint's MLS epoch is behind by more than queued handshakes explain, Then restored as in T-SR-1.
- **T-SR-4 broker regressed.** Given the broker's record is older than the hardware counter or other members' checkpoints, Then the endpoint reports `broker-record-regressed`, treats the broker as restored, and takes no new E2 or E3 work from it.
- **T-SR-5 revoked key on restore.** Given a restored endpoint whose device key is revoked or suspected compromised, Then it must run device admission again before rejoining.
- **T-SR-6 E3 without outcome.** Given an E3 attempt recorded locally but with no outcome in either source, Then it becomes `outcome-unknown` and is never re-executed.
- **T-SR-7 evidence gap.** Given the journal cannot be shown complete, Then every affected E3 request becomes `outcome-unknown: evidence-gap` and goes to the reconciler; E2 attempts are resolved by lookup by key.
- **T-SR-8 burn/revocation resync.** Given a burn and a secret revocation occurred while the endpoint was restored, Then no quoted excerpt of the burned message is shown and no revoked secret is used before resync completes. Restored files remain withheld until burn and policy resync and the burned file stays inaccessible.

### 7.7 Revocation

- **T-RVK-1 device revocation effects.** Given a device with an active session, tokens, a claim, and membership in three spaces, When revoked, Then its sessions end; its tokens and descendants fail at the next action boundary; its claim's generation advances (a stale result is `fenced`); MLS Removes are committed in all three spaces; the broker denies its sends until those land; its custodian key is revoked.
- **T-RVK-2 descendant artifacts.** Given links, webhook registrations, bridge attachments, notify registrations, and secret use policies created by a principal, When the principal is revoked, Then all stop.
- **T-RVK-3 crash durability.** Given a revocation acknowledged, When the broker crashes and is restored from backup (with authority journal intact), Then the revocation is still in force.
- **T-RVK-4 disconnected executor.** Given an executor disconnected with a high-risk token, When the issuer revokes, Then the executor can act at most until token expiry (≤ 1 h).
- **T-RVK-5 explain.** Given a revocation, When `rtk explain revocation <id>` runs, Then it lists stopped-now, stops-at-*T*, and already-escaped (spaces/epochs readable, secrets the custodian held, contained uses possible, disclosure-ledger entries).
- **T-RVK-5a no retraction claimed.** Given a revoked device whose custodian held secrets and which had read epochs in a space, When `rtk explain revocation <id>` runs, Then those secrets and epochs are listed as already escaped, and no surface claims the revocation retracted received plaintext or erased what the device holds.
- **T-RVK-6 binding revocation and sequencing.** Given a role binding revoked at KT head H, When a controller statement signed with a signer timestamp before revocation is sequenced after H, Then rejected.

### 7.8 Passwords, OAuth

- **T-PW-1 no broker password.** When a client attempts any password-based broker authentication, Then refused; the broker has no password verifier store.
- **T-PW-2 L3 rejects chosen password.** When an L3 read presents a user-chosen password, or a credential in the URL, Then refused; only the generated token in `Authorization` works; an OPAQUE web session alone does not authorize an L3 read.
- **T-PW-3 OPAQUE scope.** Given OPAQUE configured, Then it is usable only for bridge/gateway web-session sign-in and backup retrieval; broker authentication through OPAQUE is refused; a host-operated OPAQUE server is labeled as a host path.
- **T-PW-4 weak passphrase.** When a user chooses a passphrase below 80 bits, Then the client states that anyone who obtains the wrapped object can guess it offline.
- **T-PW-5 MCP OAuth translation.** Given an inbound MCP OAuth 2.1 token, Then the adapter issues a narrower, shorter-lived Ratatoskr capability token, and the OAuth token itself never authorizes Ratatoskr operations directly.
- **T-PW-6 outbound OAuth custody.** Given an agent's outbound OAuth credential, Then it is held as a sealed secret by a custodian and never appears in the agent process.

### 7.9 Session authentication and edge hardening

- **T-SES-1 stolen bearer.** Given a captured session cookie/bearer value without the session key, When replayed, Then every request is rejected.
- **T-SES-2 exporter binding.** Given native direct TLS, When the challenge signature's exporter value does not match the connection, Then rejected.
- **T-SES-3 forged forwarded header.** Given a reverse proxy, When a client injects forwarded client-binding headers through a non-mTLS path, Then ignored; only the configured mTLS proxy's values are accepted.
- **T-SES-4 browser origin.** Given a browser WebSocket from a disallowed Origin, Then rejected; an allowed browser session is `host-trusting`.
- **T-SES-5 HTTPS replay.** Given a signed HTTPS fallback request, When replayed with the same nonce or outside the window, Then rejected.
- **T-SES-6 local IPC peer creds.** Given a process under another UID, When it connects to the local API socket, Then rejected; with several agents, each agent's token is distinct.
- **T-SES-7 loopback DNS rebinding.** Given loopback HTTP enabled, When a request arrives with a wrong `Host` header, disallowed Origin, or no token, Then rejected.
- **T-SES-8 RFC 9421 replay.** Given a gateway delegate signing requests, When a captured valid request is replayed within its window, Then the replay cache rejects it; requests missing `created`/`expires` or nonce are rejected.
- **T-SES-9 0-RTT.** When a client sends TLS early data, Then it is not accepted.
- **T-SES-10 limits.** Given oversized frames, unbounded reassembly, slow handshakes, or idle/slow clients, Then the connection is limited, timed out, or closed, and a slow receiver experiences backpressure.
- **T-SES-11 cert renewal.** Given a certificate at two-thirds of its lifetime, Then renewal starts; on renewal failure an alert fires and the current valid certificate keeps serving until expiry.
- **T-SES-12 proxy path still needs PoP.** Given the broker behind a configured mTLS-authenticated TLS-terminating proxy, When a request arrives through that proxy with valid forwarded client-binding values but no valid session-key signature, Then it is rejected (the baseline proof of possession carries the authentication on this path).

### 7.10 Capability tokens

- **T-CAP-1 lifetime bound at issuance.** When a token with `invite` or `spend` is requested with a 2 h lifetime, Then issuance is refused; When any right is requested with a 25 h lifetime, Then refused.
- **T-CAP-2 lifetime bound at boundary.** Given a token (e.g. foreign-issued) whose lifetime exceeds its bound, When presented at an action boundary, Then refused.
- **T-CAP-3 attenuation never widens.** Given a token, When attenuated offline, Then the attenuated token never authorizes anything the parent does not.
- **T-CAP-4 stricter wins.** Given broker allows and endpoint denies a right enforced at both, Then denied.
- **T-CAP-5 stale input.** Given an endpoint whose consent projection is older than `consent-freshness`, or revocation data older than the token lifetime, or a policy generation older than the message header's, When deciding, Then `policy-input-stale` and no action.
- **T-CAP-6 endpoint-only input.** Given the broker delivers a message the endpoint's private consent denies, Then the endpoint's decision governs delivery into its own context.
- **T-CAP-7 every boundary.** Given a token revoked after dispatch, When the executor reaches the next tool call through the gate, Then denied.
- **T-CAP-8 holder binding.** Given a token bound to session key A, When presented on a session with key B, Then refused.
- **T-CAP-9 preflight snapshot.** When a preflight runs, Then its result names the policy snapshot used.

### 7.11 BYOK

- **T-BYO-1 refused roles.** When registering a passkey, FIDO2 key, OpenPGP key, or SSH key as a device key, Then refused; When an OpenPGP key as org root, Then refused; When a passphrase as broker login, Then refused.
- **T-BYO-2 passkey controller statement.** Given a passkey controller, When it signs a statement, Then the WebAuthn challenge is the digest of the domain-separated statement and the verifier checks envelope, digest, UP and (where required) UV flags; a mismatched digest is rejected.
- **T-BYO-3 SSH namespace.** Given an SSH controller, When the `sshsig` namespace is not `ratatoskr-controller`, Then rejected.
- **T-BYO-4 OpenPGP subkey.** Given an OpenPGP signing subkey without a valid back-signature or primary-key binding, Then the role binding is refused.
- **T-BYO-5 FIDO2 only-key recovery.** Given a FIDO2 key as sole recovery signer, When enrolling, Then the user must add a second recovery method or acknowledge what becomes unrecoverable.
- **T-BYO-6 unseen then submitted revocation.** Given an OpenPGP role binding whose revocation is published but not submitted, Then the role remains live until the binding expires; When the revocation signature is submitted to KT, Then the binding is revoked at that head without further authorization.
- **T-BYO-7 external status stale.** Given the monitor fails to poll beyond the polling bound, Then the binding shows `external-status-stale`, controller statements are accepted only within expiry, and the card states an external revocation could be unseen.
- **T-BYO-8 stale KT head.** Given the verifier cannot obtain a head within `kt-max-staleness`, When verifying a controller statement from an external key, Then `policy-input-stale`.
- **T-BYO-9 compromised-since.** Given a revocation with `compromised-since` t0, Then statements sequenced after t0 are `suspect`, consent loosenings and controller-set changes in that range are reverted to the last pre-range versions, and `rtk explain revocation` lists approvals, reveals, and effects already acted on.
- **T-BYO-10 SSH forge removal.** Given an SSH key removed from a forge, Then the monitor reports advisory evidence and the role is not revoked automatically.
- **T-BYO-11 web of trust.** Given a third-party OpenPGP certification, Then it is shown as that party's statement and satisfies admission only if the space policy names the certifier's key.
- **T-BYO-12 binding expiry ceiling.** When creating a binding with expiry > 1 year, or later than the external key's expiry, Then refused.
- **T-BYO-13 KMS disclosure.** Given a cloud KMS controller key, Then the card states "the KMS operator can sign whenever its policy allows."
- **T-BYO-14 hardware provenance.** Given a hardware key without an attestation chaining to a pinned vendor root, Then hardware provenance is not claimed.
- **T-BYO-15 OpenPGP "key compromised" reason.** Given an OpenPGP role binding, When a valid OpenPGP revocation signature with reason "key compromised" and creation time t0 is submitted to KT, Then the binding is revoked at that head without further authorization, `compromised-since` = t0, statements by that key sequenced after t0 are `suspect`, and a consent loosening in the range is reverted so the manifest only narrows (P11).
- **T-BYO-16 unsubmitted revocation exposure ceiling.** Given an external revocation published but never submitted, Then the key's role ends no later than the binding's expiry (≤ 1 year), and statements sequenced after that expiry are rejected.

### 7.12 Harness scenarios named by §21.2 that exercise this range

A fraudulent device credential; an invitee that never consented and a committer that adds without a join-consent; a commit adding a third principal, gateway, or bridge to a direct space; witnesses unreachable, fewer than *k* independent witnesses, two witnesses sharing an operator; a parameter set outside its bound; an endpoint restored from snapshot including a broker record older than the hardware counter and a custodian that must discard partitioned slices; a cloned workspace; a broker restored from backup after a revocation with and without its authority journal (including replaced controller keys); a controller-set change racing a veto and two contested changes; a stolen controller key against two-key and one-key sets; a declared `compromised-since` reverting loosenings; an OpenPGP role binding revocation published-not-seen then submitted, a binding going external-status-stale, and a pre-revocation-timestamped statement sequenced after revocation (rejected); an agent trying to loosen its own consent at each controller separation class, including through a pseudo-terminal; the loopback HTTP surface under DNS rebinding and wrong `Host`; `rtk up` on each tier-1 OS from nothing to two agents exchanging a direct message, with reported custodian, enforcement, and controller classes checked against §17.5.

## 8. Gated / unavailable in this build

### 8.1 Refused or unavailable

| Item | Refusal / labeling |
|---|---|
| Any §3.9 parameter outside its bound (e.g. `kt-max-staleness` > 24 h, *k* < 2, token lifetime over bound, Argon2id < 64 MiB/3 passes, generated passphrase < 80 bits, binding lifetime > 1 year, polling > 7 days, objection window < 24 h) | dependent guarantee **unavailable**, label not shown, operations needing it fail `bound-violated:⟨parameter⟩`; `rtk explain bound` names the cause |
| Host-confidential with fewer than *k* independent witnesses (including `rtk up`, embedded broker, small self-hosted server) | label cannot be earned; shown as *sealed* |
| Witnesses unreachable | KT `stale`; new admissions into host-confidential spaces stop |
| Token lifetime over bound | refused at issuance and at every boundary |
| Stale policy inputs | `policy-input-stale` |
| Machine binding mismatch | `rtk` refuses to run; offers `rtk enroll --new-device` |
| Duplicate device key | `device-duplicate`, fail closed |
| Restored broker detected by endpoint | `broker-record-regressed`; no E2/E3 work |
| Evidence gap | `outcome-unknown: evidence-gap`; no re-execution |
| Ceremony decisions from non-conforming callers (device-code approval, linking SAS, controller statements, `ask`, recovery/re-issue acknowledgment, expansion confirm) | `ceremony-required` with a proposal ID |
| Bridge-only human (no enrolled device) | cannot approve, be a controller, answer `ask`, or opt in (§20.1) |
| CC-3-only human | decisions labeled "without a separated confirmation"; spaces requiring CC-1/CC-2 refuse; F1: CC-3 key gets `separation-required` for human-required approvals |
| Pairing codes (`rtk pair`, D1) | **unavailable in this build**: §22.4 outcome FAIL (no PAKE implementation has a current record); `rtk pair` refuses with a typed outcome naming the missing record; capability not advertised |
| L3 via OPAQUE (D2) | not accepted; OPAQUE web session never authorizes an L3 read |
| Guardian-based social recovery (Appendix C) | not provided |
| SC-2 on macOS/Windows user installs (`rtk up`) | unavailable (`capability-absent`), reports SC-3; S2 secrets refused to same-user agents |
| Platform separation constructions not in §17.5 | reported as next lower class, never under a stronger name |
| PRF unavailable | fallback: keystore + recovery-key wrap only (not a refusal) |
| Hardware provenance without pinned vendor attestation | **not claimed** |
| One-key controller set | allowed but labeled seizable; spaces may refuse such members; `team`/`swarm` templates require ≥ 2 keys for members holding `declassify`, `spend`, or `secret:share` (F1 widens the template floor) |

### 8.2 Material/role refusals (§4.11 table)

| Material | Allowed roles | Refused roles (reason) | Notes / failure modes |
|---|---|---|---|
| Platform keystore, TPM 2.0, Secure Enclave | device key, custodian key, local wrap | — | non-exportable where possible; else §4.4 file rules |
| Passkey (WebAuthn platform/roaming) | human authentication to identity authority; controller key (digest of domain-separated statement as challenge); backup wrap through PRF | device key (assertion signs a challenge inside client data, not protocol frames; cannot be an MLS signature key) | verifier checks envelope + embedded digest; synced passkey only as strong as sync provider's account recovery; card says which kind |
| FIDO2 security key (roaming, `hmac-secret` or PRF) | as passkey, plus recovery signer (key wraps the signer) | device key | loss of the only key = loss of that role; enrollment requires a second recovery method or acknowledgment (§20) |
| OpenPGP key (`gpg-agent` or OpenPGP card) | controller key (detached signature over domain-separated canonical statement); recovery signer; identity attestation; E2E encryption to the human by the email bridge (§17.6); source authentication of signed inbound email | device key and MLS leaf key (ciphersuite fixes signature scheme; device keys generated on device); org root (expiry/subkey/revocation semantics do not match §18.6 root rotation) | web-of-trust signatures are not trust; lifecycle per External-key lifecycle |
| SSH key (`ssh-agent`, incl. FIDO `sk-` keys) | controller key (`sshsig`, namespace `ratatoskr-controller`); identity attestation | device key | no revocation format; role ends only by binding expiry or Ratatoskr revocation; forge attestation (a code forge publishing this SSH key for a named account) is **advisory**: the forge's statement, fetched at a time; never creates or sustains a role |
| Smartcard, PKCS#11 HSM, cloud KMS | controller key, recovery signer, org root, release signer, custodian key for org services | — | KMS operator can use the key whenever its access policy allows; changes invisible; card discloses |
| Passphrase | local unlock of file-held keys without keystore (Argon2id, params recorded beside file); L2 link factor; backup wrap | broker login; any server-checked credential | **offline-guessable by anyone who obtains the wrapped object**; only as strong as its entropy and its stretching cost; 96-bit default, ≥ 80; weak-choice warning in those words |
| Server-held passphrase verifier | only as OPAQUE record, for bridge/gateway web session sign-in and passphrase backup retrieval | broker authentication; bcrypt; any verifier checked by receiving the password | server never sees the passphrase; network attacker cannot test offline; **holder of the server record can test offline**; host-operated OPAQUE server is a host path (§3.7) unless independently operated guess-limiting service named in the operator statement (§3.8) |
| Recovery code | recovery signer derivation | — | bearer secret |

### 8.3 Review gate (§22.3)

Enrollment, device admission, device linking, recovery, join-consent, and join requests are Ratatoskr-designed security protocols; the two-way identity binding, role bindings and their lifecycle, and use of OpenPGP/SSH keys as controller keys are Ratatoskr-designed statements; controller sets and consent statements are Ratatoskr-designed. Each carries evidence status `unreviewed` until an independent security review is recorded, and until then its claims cannot carry an enforced label (§23.2). OPAQUE's two uses also go through the review gate.

## 9. Dependencies & adopted components

| Need | Adopted (PRD §22.3/§22.6) |
|---|---|
| MLS group E2EE, HPKE | OpenMLS (`openmls`) and its provider's HPKE (RFC 9420) |
| TLS 1.3 | `rustls` + `aws-lc-rs` (default) or `ring`; TLS exporter for channel binding; 0-RTT disabled |
| Primitives (Ed25519/X25519, AEAD, hashes, KDF, Argon2) | RustCrypto and dalek crates (`argon2`, `ed25519-dalek`, `x25519-dalek`, `hkdf`, `sha2`) |
| Password hashing | Argon2id (RFC 9106); bcrypt not used |
| WebAuthn/passkeys (incl. PRF extension, FIDO2 `hmac-secret`) | `webauthn-rs` (MPL-2.0, verify) |
| OpenPGP | rPGP (`pgp` crate); talk to `gpg-agent` and OpenPGP cards via published protocols; WKD, keyserver, revocation certificates for status monitor |
| SSH keys and `sshsig` | RustCrypto `ssh-key`; talk to `ssh-agent` via its protocol |
| Augmented PAKE | OPAQUE via `opaque-ke` |
| Capability tokens | Biscuit spec + `biscuit-auth` |
| Key transparency | IETF KEYTRANS architecture with VRF indexing and a reviewed implementation; transparency-log witness co-signing protocol |
| HTTP message signatures | RFC 9421 (gateway delegates) |
| OAuth / OIDC | OAuth 2.1 (inbound MCP, outbound via custodian `exchange`), OIDC (federated human login) |
| Secret-handling types | `zeroize`, `secrecy` (zeroize restored MLS state, key material) |
| Async/HTTP/WebSocket | `tokio`, `hyper`, tungstenite-family WebSocket |
| ACME | a maintained ACME client crate (cert renewal at ⅓ lifetime) |
| Hardware/OS keystores | TPM 2.0, Secure Enclave, OS keystore (Keychain, DPAPI/Windows, Secret Service/kernel keyring), PKCS#11, cloud KMS |
| Local IPC | Unix socket + `SO_PEERCRED`; Windows named pipe + client token/ACL |
| Browser | WebCrypto non-extractable keys |
| Pairing (gated) | CPace (draft-irtf-cfrg-cpace, ristretto255/SHA-512) — unavailable in this build (D1) |
| Handles (cross-ref F4) | PRECIS UsernameCaseMapped, UTS #39 confusable skeletons |
| Link boxes (enroll links) | `age` format (e.g. `rage`) |

## 10. Cross-references

| Section | How this range depends on it |
|---|---|
| §3.2 | Assurance vocabulary (enforced, enforced-conditional, verified, advisory, unavailable, not claimed) for §4.11 assurance statements |
| §3.4 | Path 1 (admission validation closes fraudulent credentials; org enrollment residual), path 3 (host-trusting class), path 4 (OPAQUE servers, gateways as host-operated) |
| §3.5 | Labels (host-confidential, sealed, open-sealed, transparent) for check (d) and label text |
| §3.7, §3.8 | OPAQUE backup retrieval as a deliberate exposure path; operator statement naming independent OPAQUE service |
| §3.9 | Every bound in §5.1; `bound-violated:⟨parameter⟩` |
| §6.5 | Global typed-outcome vocabulary |
| §6.11 | Membership locks `pair(P,Q)`, `solo(P)`, bridged pair; criterion (e); re-issued principals and direct spaces |
| §7.3, §7.9 | Archives and endpoint backups (content recovery sources; backup key wrapping; backups never contain MLS state; custodian keys only on opt-in; partitioned slices never) |
| §7.5 | Egress declaration change visibility; declared destinations for pre-send rule |
| §7.6 | KT device set, controller set, custodian keys, attributes; witness independence; freshness; non-enumeration |
| §7.7 | `contradicted` response and fork recovery |
| §7.10 | Disclosure ledger entries listed by `rtk explain revocation` |
| §7.11 | Custodian keys, custodian classes, partitioned slices, revocation feed, `exchange` creation path, re-seal |
| §8.5 | Burn feed resync before showing quotes |
| §10.2, §10.3 | E2/E3 effect classes, attempt journal, outcome lookup by key, `outcome-unknown` |
| §12.1 | Action boundaries where tokens are checked |
| §12.5 | Subagents as delegates/members (D1, D2, D3, GD) |
| §12.9 | Consent manifest (`allow`/`ask`/`deny`), controller key class, CC-1..CC-3, controller set thresholds, objection window, contested changes, `compromised-since` for controller keys, bridge opt-in |
| §13.3 | Probationary scope for enrolled principals from untrusted orgs |
| §13.4, §13.5 | L2 passphrase factor; L3 header credential; `enroll` link verb; approve-on-redeem; rights ceiling for bearer-class members |
| §13.8 | Link revocation descending from principal capabilities |
| §13.9 | `admit` right, join requests, handles (`handle-unavailable`, `handle-retired` per F4) |
| §17.3, §17.6 | Webhook registrations, bridge attachments, notify registrations stopping on revocation; bridge opt-in |
| §17.4 | Gateways, bearer-class delegates, rights ceiling, `operated-by` custody |
| §17.5 | `rtk up`, local IPC, loopback HTTP, per-platform separation, `rtkd` processes |
| §18.6 | Org root rotation and compromise; federation revocation propagation |
| §19 | Journal-first authority events (revocations, controller-set changes and vetoes, device removals, custodian-key revocations, external-key binding revocations); broker restore; evidence gap |
| §20, §20.1 | Ceremonies (device-code approval, linking SAS, controller statements, `ask` answers, expansion confirmation, recovery/re-issue acknowledgment); four distinct identity event types; unrecoverable-loss acknowledgment |
| §21.1 | `rtk explain revocation|device|controller|key|bound` |
| §21.2 | Rehearsal harness scenarios |
| §21.5 | Preflight names its policy snapshot |
| §22.3, §22.4, §22.6 | Adopted components; review gate |
| §23.2, §23.4 | Evidence status; bounds as part of capability identifiers |
| §25 C1, D1, D2, F1, F4 | Enrollment ticket lifetimes; pairing gated; L3 never via OPAQUE; controller separation floor and org-agent 3-key default; handle namespace |

## 11. Implementation notes

All items in this section are **[impl note]**.

- **Crate layout.**
  - `rtk-identity`: `Principal`, `PrincipalCredential`, `DeviceCertificate` (`ClientClass::{Native, HostTrusting}`, `KeyCustody::{PrincipalHeld, OperatedBy(Party)}`), `DeviceSet` (append-only, signed-change validation), `ControllerSet`, `RecoverySigner`, domain-separation tags as a closed `enum StatementClass` so a device signature cannot be constructed for a controller class at the type level.
  - `rtk-kt`: KEYTRANS client, head verification, witness independence counting (dedupe by declared operator; exclude host, identity authority, release-signer-host), freshness checks against `kt-max-staleness`.
  - `rtk-admission`: pure, deterministic validator `validate_add_commit(inputs) -> Result<(), AdmissionReject{check: A..F}>` plus join-consent creation/verification and Welcome gating. Keep it a pure function over authenticated inputs and the clock so the rehearsal harness can drive it deterministically.
  - `rtk-auth`: session-key certification, frame-batch and HTTP request signing, TLS exporter binding, mTLS-proxy forwarded binding, HTTPS replay window/nonce cache, local IPC peer-credential checks (Linux `SO_PEERCRED`, macOS `LOCAL_PEERCRED`/`getpeereid`, Windows `GetNamedPipeClientProcessId` + token), loopback Host/Origin/token check, RFC 9421 verifier with replay cache.
  - `rtk-captoken`: wrapper around `biscuit-auth` that enforces per-right maximum lifetimes at mint and verify, carries revocation IDs, holder-binds to session keys, and implements the freshness/stricter-wins rules returning `policy-input-stale`.
  - `rtk-byok`: one adapter per material (webauthn-rs, rPGP + gpg-agent/card, ssh-key + ssh-agent, PKCS#11, KMS, keystore/TPM/Secure Enclave, Argon2id passphrase wrap, opaque-ke). A `RoleMatrix` table encodes §8.2 so refusals are data-driven and testable in one place.
  - `rtk-recovery`: recovery signer derivation from codes, objection windows (shared machinery with controller-set objection windows), safe-rejoin state machine, state-generation registration.
  - `rtk-workspace`: `.ratatoskr/identity` resolution, machine binding record, monotonic counter, keystore/TPM/file fallback.
  - `rtk-revocation`: authority-event construction, effect fan-out (sessions, tokens, claims fence, MLS Removes, custodian key), `explain revocation` report builder.
  - Broker side: `rtk-broker::auth` (session verification, `device-duplicate` detection keyed by device key across live sessions), `rtk-broker::authority` (journal-first commit of revocations and controller-set events).
- **Determinism.** Admission validation, token evaluation, controller-set change resolution (threshold vs objection window vs veto vs contested), role-binding liveness in KT order, and `compromised-since` reversion should all be pure decision-core functions over (authenticated inputs, sequenced positions, injected clock). That lets the §21.2 harness run races like "controller-set change racing a veto" and "statement timestamped before revocation, sequenced after" reproducibly.
- **Highest-risk areas.**
  1. Join-consent ordering: the committer must be structurally unable to create a Welcome without a verified join-consent (make `Welcome` construction take a `VerifiedJoinConsent` value).
  2. KT freshness and witness independence: easy to get subtly wrong (two witnesses one operator; host witnessing itself).
  3. Safe rejoin: zeroization of restored MLS state, discarding partitioned slices, and blocking E2/E3 and secret use until resync; also detecting broker regression from three independent sources.
  4. Journal-first revocation: acknowledgment strictly after durable append; crash tests at each step.
  5. Controller-set objection windows and contested changes: race handling and the "pending key signs nothing" rule.
  6. External-key lifecycle: OpenPGP subkey cross-certification, self-authenticating revocation submission, sequencing-time semantics (ignore signer timestamps), suspect-range reversion that only narrows.
  7. Platform keystore integration across Linux/macOS/Windows plus file fallback with machine binding.
  8. Browser `host-trusting` classification must be decided by the admitting device, never self-declared.
- **Test strategy.** Favor whole-path integration tests (two or three real endpoints + embedded broker in-process, SQLite and PostgreSQL storage) driven through the CLI/local API for the scenarios in §7; keep unit tests to the role matrix, domain separation, and token lifetime bounds. Use the harness's fault injection for crash points around revocation commit and for restore/clone scenarios.
- **Typed outcomes.** Define a single `Outcome` enum shared across CLI exit codes, local API JSON, and SDK, including `DeviceDuplicate`, `BrokerRecordRegressed`, `OutcomeUnknown { evidence_gap: bool }`, `PolicyInputStale`, `BoundViolated(Parameter)`, `CeremonyRequired { proposal_id }`, `NotAdmitted`, `CapabilityAbsent`, `UnsupportedForReachClass`, `Fenced`. The PRD does not name a dedicated outcome for a refused enrollment ticket or for a refused key-material role; reuse existing outcomes (`policy-denied` / `not-admitted`) rather than inventing new strings unless the spec owner decides otherwise.
