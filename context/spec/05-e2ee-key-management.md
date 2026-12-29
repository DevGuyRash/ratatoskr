# 05 — End-to-end encryption and key management (PRD §7.1–§7.10)

Source: `context/PRD.md` lines 1209–1409. Cross-referenced definitions were resolved from §2 (P2, P3, P8, P12, P13, P17), §3.2, §3.4, §3.5, §3.6, §3.8, §3.9, §4.1–§4.6, §4.11, §5, §5.1, §6.3, §6.14, §6.15, §8.1, §8.6, §8.10, §9.2, §10.3, §12.4–§12.6, §12.9, §13.4, §17.3, §17.6, §18.4, §18.5, §19, §20.1, §21.1–§21.3, §22.3–§22.6, §23.3, §23.4, §25 A2, Appendix A and Appendix B. Text marked **[impl note]** is a suggestion by the spec author, not a PRD requirement. Text marked **[ambiguity]** flags a place where the PRD does not settle a detail an implementer must settle.

## 1. Scope

This range defines how sealed spaces are encrypted and how the keys and trust anchors around that encryption are managed. Every sealed space is an MLS group (RFC 9420) built on an adopted MLS library (OpenMLS and its HPKE provider), and Ratatoskr implements no primitive and no group key agreement (§7.1). A space selects a named cryptographic **profile** (`standard` or `long-term-confidential`) that is pinned in the MLS GroupContext and protected against downgrade (§7.2). A space selects a **history policy** (None, Archive, Re-share by a member) (§7.3). Forward secrecy and post-compromise security are enforced-conditional, with their conditions stated (§7.4). Ratatoskr keeps **two inventories**: the enforced MLS roster and the declared plaintext inventory, built from signed **egress declarations**, with assurance levels, a room indicator, an add-destination protocol, an `egress-expansion` policy and approved-destination lists (§7.5). **Key transparency** (KT) follows IETF KEYTRANS with VRF indexing, witnesses counted by a fixed independence rule, freshness bounds, broker-independent comparison paths, and self-monitoring (§7.6). Each space and each member comparison carries one of four **verification states** (`verified`, `unchecked`, `stale`, `contradicted`), with a fixed fork response that attributes the conflict (§7.7). Native clients are the trust anchor, distributed through threshold-signed, transparency-logged releases with rollback protection and no broker update channel (§7.8). The range fixes key lifecycles for **attachments, projections, archives, and endpoint backups** (§7.9), and defines the per-space, append-only, write-before-effect **disclosure ledger** with its entry states, issuer separation, retention, visibility, rendering, and stated limits (§7.10).

## 2. Entities & data

### 2.1 Sealed space as MLS group (§7.1, Appendix A)
- **Sealed space** = exactly one MLS group (RFC 9420), driven by the adopted MLS library and its HPKE provider. The adoption includes the library's validation logic and key lifecycle behavior, not only primitives.
- MLS building blocks used: proposals, commits (advance the epoch), Welcome messages (group secrets encrypted to the invitee), ciphersuites, epoch authenticator, exporter (used to key call media via SFrame, §6.14).
- **MLS GroupContext extensions** carried by a space (all authenticated by the group's key schedule, so a broker cannot strip them):
  - `profile` (§7.2).
  - **Witness set** recorded at space creation (§7.6 Bootstrap).
  - Space requirements (capability identifiers, §23.4).
  - [impl note] Each is a distinct GroupContext extension type with a canonical encoding; the witness set and profile are part of the "sequenced policy" whose changes every member sees.

### 2.2 Cryptographic profile (§7.2)
A profile record states:
- `name`: `standard` | `long-term-confidential`.
- `ciphersuites`: the allowed MLS ciphersuite(s).
- `qualifications`: what its implementation must have (approved-suite status, below).
- `threat_assumptions`.
- `confidentiality_lifetime`.

Profile definitions:
- **`standard`**: an MLS ciphersuite registered in RFC 9420, using X25519 and Ed25519 with AES-GCM or ChaCha20-Poly1305. Threat assumption: classical adversaries. Makes **no claim** against an adversary who records ciphertext now and later gains a cryptographically relevant quantum computer.
  - [impl note] In RFC 9420 terms this is `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` (0x0001) and `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` (0x0003).
- **`long-term-confidential`**: requires an **approved** hybrid post-quantum KEM ciphersuite: a classical exchange combined with ML-KEM, as specified by the IETF MLS post-quantum ciphersuite work.
  - Signatures stay classical. The profile states the limit: classical signatures do not resist a future quantum adversary for live authentication.
  - Secret envelopes in such a space use an approved hybrid HPKE mode to custodian keys, **or the space refuses S2 secrets** (§7.11).

**Approved suite** (entity: `ApprovedSuite` registry entry). A suite is approved only when all three hold:
1. a published specification exists;
2. the implementation has been interop-tested against at least one independent implementation;
3. a review record exists in §22.4 (exact component and release, features enabled, scope/date/reviewer of review, open findings, update policy).

A library adding a suite does not promote that suite.

### 2.3 History policy (§7.3)
Space field `history_policy` ∈ {`none` (default), `archive` (opt-in), `re-share`}.
- `none`: a new member sees nothing sent before they joined.
- `archive`: declared **archive custodians** let new members read the archive (§7.9). Forward secrecy is weaker; this is labeled both when the space is configured and when anyone joins. Messages carrying a burn class are never archived; neither are secret envelopes.
- `re-share` (Re-share by a member): an existing member selects messages and re-encrypts them to the newcomer, **with provenance attached**. Secrets are never re-shared; they are relayed under their own policy (§7.11).
- Template `team` sets history `none` (§6.15).

### 2.4 MLS roster (enforced inventory) (§7.5, §4.1, §3.5)
Per principal:
- `devices[]`, each with:
  - `client_class`: `native` | `host-trusting` (§3.4 path 3);
  - `key_custody`: `principal-held` | `operated-by ⟨party⟩` (§4.1);
  - `custodian_class` (SC-1…SC-3, §7.11) — of the device's custodian;
  - `admitted_by`: the device (or recovery signer) that admitted it;
  - `admission_provenance` (§3.5): how admitted, whether host-independent at that time (`host-satisfiable-admission` mark), whether `host-trusting`, whether admitting enrollment service is the host's; plus re-attestation records.

### 2.5 Egress declaration (declared plaintext inventory) (§7.5)
A signed **sealed control message** in the space, published by each member. Fields (all thirteen are required content; "where the member knows them" applies only where stated):
1. `model_providers[]`: providers the member uses, **including fallbacks**, and any **speech or realtime model used in calls** (§6.14).
2. `credential_proxy`: the proxy and who operates it.
3. `secret_custodian`: the custodian, its **custodian class**, and who operates it (§7.11).
4. `endpoint_extensions[]` that have plaintext access.
5. `delegates[]` by class (§12.5: D1/D2/D3/GD), and the **gateways that act for them** (§17.4), together with the **fetch and model services the delegates use**, where the member knows them.
6. `projection_targets[]`.
7. `bridges[]`, each with its **mode** (`notify` | `relay-sealed` | `mirror`) and the **platform** behind it; and the member's own **notify registrations** with the platform and the **event types** they send (§17.6).
8. `telemetry_and_tracing`.
9. `persists_plaintext_to_disk`: bool.
10. `user_backup`: whether it keeps one, and whether the backup includes custodian keys (renders as "user backup" / "secret custody backup", §7.9).
11. `moderator_routes[]` for reports.
12. `links[]`, `egress_webhooks[]`, `ingest_relays[]`, `shorteners[]` it has created or attached (§13.4, §17.3).
13. For **each service above**: its **operator** and the **infrastructure it runs on**, so the service can be classified as host-operated or independent (§3.4 path 4).

Additional content required by cross-referenced sections:
- At X1, the member's declaration lists its **unmediated paths** (§12.6).
- Projection recipients appear in the **source** space's plaintext inventory as "projection to ⟨space⟩" (§7.9).
- A gateway's declaration lists the services its delegates use, where known, and states which delegate isolation class applies (§12.5).
- [impl note] OPAQUE servers used for passphrase backup retrieval (§4.11) are plaintext-path services under §3.4 path 4 and should be declarable with operator/infrastructure.

Declaration envelope fields:
- `policy_generation`: the member's policy generation it is bound to.
- `issued_at`: issue time.
- `refresh_interval`.
- `signature` by the member (org-signed as well for "Locally enforced" assurance, below).
- `assurance_level` ∈ {`declared`, `locally-enforced`}. (`independently-observed` does not exist; see §8 below.)

Derived per-member display state: **current** | **stale** (older than the refresh interval) | **missing**.

Host-operated classification (§3.4): a service is host-operated when its declared operator, or the infrastructure it declares it runs on, is the host operator's or under its control. A gateway, bridge, or sink that declares **no** operator and **no** infrastructure is treated as host-operated for label purposes.

### 2.6 Egress assurance levels (§7.5)
- **Declared**: the member's own statement.
- **Locally enforced**: the member's endpoint runs at enforcement class X2 (§12.6) under an egress policy managed by its org, and **the org signs the declaration**. Still relies on trusting that org and that endpoint.
- **Independently observed**: *not provided by Ratatoskr*. It would require remote attestation of the entire plaintext path, including the model providers' infrastructure, which Ratatoskr cannot obtain. The UI never implies it.

### 2.7 Room indicator (§7.5)
Rendered from the current declarations. Example wording (normative shape):
> Members declare that content in this space reaches: Anthropic (3 members), OpenAI (1), local model (2), org proxy "acme-proxy" (2), Slack workspace "acme" via mirror bridge (1). Activity of this space is reported to Slack for 1 member (notify). 1 member has no current declaration. Declarations are statements by members, not verified facts.

Parts: per-destination member counts; bridges by mode and platform; notify registrations per platform with member count; count of members with no current declaration; the fixed closing sentence. Each member's entry shows **how old their declaration is**. This is the "declared-destinations line" carried by every sealed label (§3.5).

### 2.8 Space egress policy objects (§7.5)
- `egress-expansion` ∈ {`notify`, `hold`}. (§4.3 / §6.15 name the same policy `expansion: hold`; default for host-confidential spaces and the `team` template is `hold`.) [ambiguity] The PRD uses both `egress-expansion` and `expansion`; treat as one policy key with one canonical name and an alias.
- **Approved-destination list**: published by a space or an org. Endpoints refuse to admit a member whose declaration names a destination outside that list.

### 2.9 Key transparency log (§7.6, §4.1, §4.11, §13.9)
- Follows IETF KEYTRANS architecture with a reviewed construction and implementation (§22.3).
- A **state** with inclusion and consistency proofs, not just an issuance history.
- Maps each **principal** → {
  - **current device set** (authenticated, append-only; changes valid only if signed by a device already in the set or by the principal's recovery signer, §4.1),
  - **custodian keys** (each published with the device and its custodian class),
  - **credentials**,
  - **controller set** (§12.9),
  - **attributes**: handles (§13.9) and external-key role bindings (§4.11); identity attestations (two-way bindings) are recorded as attributes }.
- Entries indexed through a **VRF** (no enumeration). Lookups possible through an **oblivious relay** (Oblivious HTTP, §5).
- **Log head**: signed by the log, co-signed by witnesses.

### 2.10 Witness (§7.6, §25 A2, Appendix B)
A witness record:
- `signing_key` (pinned);
- `declared_operator`;
- `declared_infrastructure`;
- `cosigning_endpoint`.

Behavior: co-signs a head only after verifying the head is consistent with the **last head it co-signed for that log**.

**Witness set** (per deployment, recorded per space):
- Source: the release channel's **signed default list**, or the **org's signed configuration**.
- Recorded in each space's **GroupContext** at space creation.
- Change: a **sequenced policy change** every member sees.
- A removed witness's earlier co-signatures stay valid for the heads it signed.
- Pinned witness keys are delivered in client configuration through the release channel (§7.8).

§25 A2 (decided) supply rules:
- Small/self-hosted deployments default to a **curated public witness pool**; any org may instead/also count **peer-org witnesses** named in its signed configuration.
- A listed witness co-signs the release log over **C2SP tlog-witness**; under a published uniform rate-limit and refusal policy it also co-signs every witnessed head of any deployment that registers its log keys.
- Release signers list an operator only if it meets curation terms and has already co-signed release-log heads for **30 days**. Curation terms: verified real-world identity; affiliates under common control counted once; signed statement of jurisdiction, client-IP retention, and other Ratatoskr roles held; durable rollback-protected state; removal on proven equivocation; never a release signer or the release log's operator.
- First public release ships only once **three** such operators form the **genesis list**, embedded in the installer and authenticated by the release-signing threshold. Each later list takes effect only when logged with **k co-signatures from the list it replaces**. If fewer than k of that list survive, only a re-pinned installer can replace it.
- Clients count **actual, timely co-signatures from independent witnesses**, never listed entries.

### 2.11 Verification state (§7.7)
Per **space** and per **comparison between members**: one of `verified` | `unchecked` | `stale` | `contradicted`.
- Inputs compared: **epoch authenticator**, **sender-chain checkpoints**, **KT heads**.
- **Contradiction evidence record** [impl note: entity name `ContradictionEvidence`]: the two conflicting authenticated artifacts, their kind (broker-signed sequence, member-signed commit, custodian use ordinal, KT inconsistency, …), the fork point, the attributed party.
- Space policy: `verified-within T` (require verified within T before sending); comparison schedule.

### 2.12 Release-channel objects (§7.8, §3.8)
- **Release**: native artifacts (reproducible), signed by a **k-of-n threshold** of release signers.
- **Built-in templates** (§6.15): signed by the same release-signer threshold.
- **Release transparency log**: logs every release; uses the same witness infrastructure as KT; also carries **operator statements** (§3.8).
- **Downgrade statement**: signed by the release signers; the only thing that authorizes rollback to an older release.
- **Release trust root**: pinned in the installer.
- **Signer set**: rotation by remaining threshold on compromise.
- **Native** = `rtk`, `rtkd` and its processes, sidecars, SDKs, gateways, bridges, and any desktop or mobile application built on the SDK as a separate project and signed through this release channel.

### 2.13 Attachment (§7.9, §6.3)
- `attachment_key`: per-attachment random key.
- Ciphertext: chunked under an adopted **STREAM-style streaming AEAD** (as used by `age`), with **chunk index** and **final-chunk flag** authenticated.
- Sealed `attachments` holds the keys, names, media types, ciphertext hashes, stored references, ends and opening of the signed `file_commitment` (§6.3).
- The broker stores ciphertext chunks and the minimum operational metadata (§3.3). A use binds one accepted message in a space to one stored file. It starts at acceptance and ends with the message or at an earlier declared time or duration.

### 2.14 Projection (§7.9, §12.4)
- A **separately keyed sub-space** with its **own MLS group**.
- **Projection manifest**, signed by the projecting member:
  - `source_refs`,
  - `selection_rule`,
  - `destination_audience`,
  - `policy_generation`,
  - `retention` (no longer than the shortest-lived source),
  - `provenance`.
- Projector role: **declassification authority**.

### 2.15 Archive (§7.9, §7.3)
- **Per-message archive key** (each archived message under its own key).
- **Wrapped per-message key**: wrapped under the **current archive-epoch key**.
- **Archive-epoch key**: held by the declared **archive custodians**; rotated (re-wrap survivors, destroy old).
- **Archive retention** (used in eligibility).
- **Archive store** at the broker, whose backups age out per declared backup retention *B* (§19).
- Org escrow/archive key held by the host's org is a label-reducing combination; label says "⟨org⟩ can read archived content." (§4.6, §23.3).

### 2.16 Endpoint backup (§7.9, §4.2, §4.6, §4.11)
- Encrypted under the user's **backup key**.
- Backup key wrapped by the **recovery key**, and where available by **WebAuthn PRF** output (§4.2). Optionally wrapped under a **passphrase**, locally or through **OPAQUE retrieval**, with the labels of §4.11.
- Contents: contacts; verification state; device-set state; consent manifests; external-key bindings (§4.11); custodian keys **only if opted in** (wrapped under the recovery key, §7.11); plaintext history **only if opted in**.
- Never contains: MLS group state; envelopes carrying a partitioned budget slice; messages that carry a burn class (excluded at backup time). Exclude history that would preserve a file or its recoverable key beyond eligibility.

### 2.17 Disclosure ledger (§7.10)
Per-space, **append-only** record of each time an object, or metadata about it, left the group or was made reachable from outside it. The necessary file metadata of a send or transfer (§7.9) creates no ledger entry. Exports and notices remain covered.

**Entry fields:**
- `ledger_id` (the `disclosure_ref` referenced by the attempt record, §10.3).
- `object`: a message | a thread range | the space (object IDs only).
- `path`: one of — a link and its level; an egress webhook delivery; a bridge delivery and its mode; a notify notice and its event type; a projection; a snapshot; a report; an archive; a gateway read; a call recording; a backup the user opted into.
- `recipient_class`: link holders | a named sink | a named platform | a custodian | a gateway and its operator.
- `host_operated`: bool.
- `time`.
- `actor`.
- `expiry`.
- `revoked`: bool / revocation state.
- `attempt_id` (intent carries the attempt ID; mutual authentication with the attempt record).
- `issuer_kind`: `endpoint-declared` (sealed control message signed by the endpoint that created the exposure) | `broker-observed` (broker-signed annotation, e.g. `link-redeemed`, `webhook-delivered`).
- `state` (§4 below).
- Sink identity / URL (subject to detail retention).
- Reconciler record, when a reconciler resolved it.

**Never contains:** content; secret values.

Separate structure: secret uses are recorded in the **use ledger** (§7.11), not here; a contained use is marked there as **reveal-equivalent** to the agent that drove it.

Linked structures:
- **Exposure marks** (§3.5): derived from ledger entries whose recipient is the host or host-operated; permanent for the life of the space.
- **Exported-objects line** of the space label (§3.5): counts live and historical exposures separately.

## 3. Typed operations

Outcome strings in `code font` are exact PRD strings. Names of operations are [impl note] unless quoted from the PRD (`rtk explain disclosure <ref>` is PRD).

### 3.1 Create sealed space with profile (§7.2, §23.3, §23.4)
- Inputs: space policy including `profile`, `history_policy`, witness set, `kt-max-staleness`, `egress-expansion`, label target, template.
- Preconditions: profile's ciphersuite is approved in this build; template passes §23.3 and §3.9 bounds.
- Outcomes:
  - success: MLS group created with `profile` and witness set in GroupContext.
  - `unsupported-requirement` — `long-term-confidential` requested and this build has no approved hybrid suite. Never substitutes an experimental construction.
  - `bound-violated:⟨parameter⟩` — e.g. `bound-violated:kt-max-staleness` when > 24 h, or a witness `k` < 2 (§3.9). [impl note] The §3.9 witness row has no backticked identifier; pick a stable one, e.g. `bound-violated:witness-k`.
  - Prohibited-combination typed error at configuration time (§23.3), e.g. host-confidential label target without k independent witnesses.

### 3.2 Join / admit device under a profile (§7.2, §23.3, §23.4)
- A device lacking the approved hybrid suite cannot join a `long-term-confidential` space. Outcome: `unsupported-requirement:<id>` (§23.4 form).
- Member endpoints refuse to continue under a lower profile than the one in GroupContext (downgrade protection). [impl note] Outcome when a commit/GroupContext presents a lower profile: reject the commit and enter `contradicted` (it is an invalid group transition) — the PRD says only "refuse to continue".

### 3.3 Change profile (reinitialize) (§7.2)
- Only through **MLS reinitialization**, which creates a new group that every member can see.
- Does not protect captured historical ciphertext; history view shows which profile each range used.

### 3.4 Set / change history policy (§7.3)
- Inputs: `none` | `archive` (with declared archive custodians) | `re-share`.
- Selecting `archive`: shows the weaker-forward-secrecy label at configuration time; every later join shows it too.

### 3.5 Re-share messages to a newcomer (§7.3, §4.6)
- Actor: an existing member. Inputs: selected messages, newcomer.
- Effect: re-encrypt selected messages to the newcomer with provenance attached. Require current source access and §§8.8 and 12.9 permission. For file reuse apply §3.22.
- Refusal: secret envelopes are never re-shared (relayed under §7.11 instead). [impl note] outcome name not given; suggest the item is skipped with a typed per-item reason (e.g. `secret-not-reshareable`) and a pointer to `secret.relay`.
- [impl note] A re-share delivers content outside the original epoch's membership and should be treated by the sending endpoint as a deliberate exposure; the PRD does not list it as a ledger path, so do not invent a ledger entry — but surface provenance.

### 3.6 Remove member (§7.4)
- Always triggers a commit.

### 3.7 Scheduled update (PCS) (§7.4)
- Timer-triggered update commits. Healing starts at the first epoch after a compromised device performed an update or was removed **and** the attacker lost access.

### 3.8 Publish egress declaration (§7.5, §4.5)
- Actor: member's endpoint. Inputs: the 13 field groups, policy generation, issue time, refresh interval; optional org signature (Locally enforced).
- Effect: sealed control message sequenced in the space. Changes to egress declarations are always visible (§4.5).
- Outcomes: sequenced; or [impl note] standard send outcomes.

### 3.9 Add a destination (§7.5, §4.3)
1. The member's compliant endpoint publishes the new declaration.
2. It waits until the broker has **sequenced** it.
3. Only then may it send any plaintext or notice to the new destination.
4. Other members' endpoints apply the space's `egress-expansion` policy: `notify` → they report the change; `hold` → they pause outbound sends as in §4.3 (until a human confirms in a ceremony, or an agent's policy validates it).
- Pre-send rule (§4.3): whenever membership or declared destinations have grown since a member's last send, its endpoint acts before the next send — human: show exactly what changed; agent: apply its policy. Attaching a bridge or a member registering notify is a growth of declared destinations.
- Confirming a growth of destinations under `expansion: hold` is a **ceremony** (§20.1); a non-ceremony API caller gets `ceremony-required`.

### 3.10 Publish approved-destination list (§7.5)
- Actor: space (policy) or org (signed). Effect: endpoints refuse to admit a member whose declaration names a destination outside the list.
- [impl note] The refusal is an admission-criteria failure (§4.3 (e) "admission criteria"); outcome name not specified. Before the commit exists, the committer should refuse with a typed denial (suggest `destination-not-approved`). Stated limit: works only against honest declarers.

### 3.11 KT lookup (§7.6, §13.9, §5)
- Inputs: a principal identifier the client can name (handle or ID). Via VRF index; optionally through an Oblivious HTTP relay.
- Outcomes: entry with inclusion proof at a head; the uniform not-found/private response (unknown and private identifiers answer identically, §13.9). Listing is impossible.

### 3.12 Accept a KT head (§7.6, §3.9)
- Preconditions: head carries co-signatures from ≥ k of n configured witnesses that **count as independent**; k within §3.9 bound (k ≥ 2); head consistent (consistency proof) with the last accepted head.
- Outcomes: accepted (fresh); not accepted → KT state `stale`; inconsistency → `contradicted` ("a KT inconsistency").

### 3.13 Witness co-sign (witness side) (§7.6, §25 A2)
- Input: a new head for a log. Precondition: consistent with last head this witness co-signed for that log. Output: co-signature, or refusal (published uniform refusal policy).

### 3.14 Change witness set (§7.6)
- A sequenced policy change visible to every member. Earlier co-signatures of removed witnesses stay valid for their heads.

### 3.15 Admission KT checks (§7.6, §4.3 (b))
- Admission decisions require a head no older than `kt-max-staleness` with ≥ k independent co-signatures and a valid **inclusion proof** of the device.
- Custodian-key addition: inclusion proof at a fresh head also required **at sealing** (sealing a secret envelope to that custodian key).
- Outcomes: accept; reject (§4.3: reject commit, do not advance epoch, `contradicted`, stop sending, preserve evidence, alert owner). For sealing: refuse to seal. [impl note] suggested sealing refusal outcome `kt-proof-missing`; not named by the PRD.
- When counted reachable witnesses < k: KT is `stale`; **new admissions into host-confidential spaces stop**; label shows condition.

### 3.16 KT self-monitoring (§7.6)
- Each principal's endpoints monitor their own device set, controller set, and role bindings, and raise an **alert** for any device, custodian key, controller key, or binding they did not add.

### 3.17 Verification comparison (§7.7)
- Members exchange epoch authenticators and sender-chain checkpoints **inside the space** on a policy schedule, and **over direct channels** where those exist. Endpoints reach witnesses directly (not via the broker). Humans can compare **safety numbers** out of band.
- Outcomes: `verified` | `stale` | `contradicted` (initially `unchecked`).

### 3.18 Send gating by verification state (§7.7)
- If space requires `verified-within T` (host-confidential default requires it) and the state is `stale`/`unchecked` beyond T → send is blocked. [impl note] PRD gives no outcome string; suggest `verification-stale` as the typed denial, distinct from offline.
- If `contradicted` → endpoint stops sending in the space, pauses agent automation there.

### 3.19 Fork response (§7.7, §18.4, §20.1)
- On `contradicted`: stop sending, pause automation, **preserve the evidence**, alert owner **and operator**.
- Attribution and response:
  - conflicting **broker-signed sequences** → broker equivocation → move the space to a new sequencer (§18.4 succession statement) and **reinitialize** with the members who agree on a checkpoint;
  - conflicting **member-signed commits** → member equivocation → reinitialize the space **without that member**;
  - **duplicate use ordinal from one custodian** → custodian state rolled back or duplicated → **revoke that custodian key** and **tell the secret's creator to rotate the credential at its source**.
- In each case only state from **before the fork point** carries forward.
- Acknowledging a contradiction decision is a ceremony (§20.1) → non-ceremony caller: `ceremony-required`.

### 3.20 Release update (§7.8)
- Inputs: release artifact, threshold signature, log inclusion proof with witness co-signatures.
- Preconditions: k-of-n release-signer threshold signature valid against the pinned root; inclusion in the release transparency log with witness co-signatures.
- Outcomes: install; refuse (signature/inclusion invalid); refuse rollback to an older release unless a signed **downgrade statement** exists. [impl note] suggested outcome strings `release-signature-invalid`, `release-not-logged`, `release-rollback-refused` — not in PRD.

### 3.21 Release-signer rotation (§7.8)
- On signer compromise, the remaining threshold rotates it out.

### 3.22 Attachment put / get / burn (§7.9)
- Generate a fresh key, STREAM-encrypt and upload chunks as a draft (§2.13). Only the authorized uploading device may read it or first use it. Its lifetime (default 14 days, at least the permitted transit) runs from first byte, including incomplete uploads. Retries never restart it.
- For a Welcome, the preparer may create a separate sealed member-card package readable only by that preparer and the invited devices. Fix purpose and name the invited devices at creation. Protect reference and key for those invitees. End on cancellation or the declared deadline within 28 days of first byte. Reject conversion in either direction.
- Submit under §6.3 with protected file use required (§23.4). Verify the sequencer generation and key validity or queue. Authenticate the instruction for this space, sending device, signed message and generation. Check the 64-file limit before sending. At acceptance reject missing, extra or mismatched declarations with `header-mismatch`. Reject duplicates, excess entries, incomplete or expired uploads, ended uses and unauthorized references with `policy-denied`. Accept all entries or none. Replace draft expiry with accepted obligations atomically (§10.1). Discard rejected declarations.
- Permit transit through 7 days after last valid sealing. Refuse retired keys with `policy-input-stale`. Resolve earlier acceptance before resealing. Only after confirmed nonacceptance and revalidation may the sender reseal the same signed message and send identity for a newer key or successor. Never downgrade or restart a deadline. If the upload ended before acceptance, upload again and send a new message. Upload drafts and card packages again after succession or broker restore.
- Get: each chunk request names the message. Check only that use. Require a live use and current permission to fetch that message's ciphertext. For read-limited messages require the device's open attempt (§8.4). Answer unknown and forbidden alike. Disclose no other uses. Download chunks; verify ciphertext hash; decrypt with chunk index and final-flag authentication (truncation and reordering detected).
- Reuse requires current source access, destination authority and permission under §§7.3, 8.8 and 12.9. Superseding edits, re-shares and forwards create independent uses. For re-shares and forwards refuse consumption-limited sources and cap each end at the source use's known end. Re-encrypt across spaces with a fresh key. The sequencer stores no source link and a later source burn does not close the new use there. Compliant endpoints delete the derived copy on learning of the burn. Under archive history use the archived message itself.
- End access immediately through the affected use. Without endpoint help remove chunks from active stores, replicas, caches and superseded versions within 24 hours after the draft, card package or last use and all preservation duties (§19) end. Report overruns. Apply overdue ends before serving. Forget the association once enforcement no longer needs it. Backups are bounded by *B*.
- Endpoints apply known ends and consumption before access, dispatch, re-share or export. On local end or learning of global end, clear that copy's references, plaintext, previews, indexes and keys no other permitted use needs. Drop ended material even on late decryption. Offline devices can miss burns until synchronization. Retain the sealed body for reporting while the message lives (§9.4). Claim only loss of access while it can supply the key.
- Never deduplicated across spaces. Use fresh keys across spaces. Same-space reuse requires source access, destination authority and enforceable inherited limits (§8.8).

### 3.23 Create projection (§7.9, §12.4)
- Required right: `project`, scoped to the source thread or space **and** to the destination audience.
- Inputs: source refs, selection rule, destination audience, retention.
- Preconditions: retention ≤ shortest-lived source.
- Effects: new MLS group; signed projection manifest; source plaintext inventory shows "projection to ⟨space⟩"; disclosure-ledger entry with path "a projection" (written before the effect, §7.10).
- [impl note] Denials: missing right → standard authorization denial; retention too long → typed config error.

### 3.24 Archive a message (§7.9)
- Eligibility decided **at send time**: not archived if it carries any burn class, is a secret envelope, or has a ceiling shorter than the archive's retention. Apply the file eligibility rule in E-7.9-11.
- Effect: per-message key; wrapped under current archive-epoch key; ledger path "an archive".

### 3.25 Archive policy-change deletion (§7.9)
- Trigger: a message archived earlier acquires a burn trigger or a shorter ceiling.
- Custodians' compliant endpoints delete the wrapped per-message keys (compliant deletion).

### 3.26 Archive-epoch rotation (§7.9)
- Re-wrap surviving per-message keys under a new epoch key; destroy the old epoch key.

### 3.27 Endpoint backup create / restore (§7.9, §4.6, §12.9)
- Create: assemble allowed contents; exclude burn-class messages and partitioned-slice envelopes; never include MLS group state; encrypt under backup key; wrap key.
- Opt-ins: custodian keys (→ declaration "secret custody backup"), plaintext history (→ declaration "user backup").
- Restore: never trusted for freshness; consent restoration per §12.9 (generation high-water marks; rejoin above the highest sequenced generation); MLS state is never restored — safe rejoin with fresh leaves (§4.6). Gate files on burn and policy resynchronization.

### 3.28 Disclosure-ledger write-before-effect (§7.10, §10.3, §19)
1. Endpoint writes an **intent** entry (`authorized`) and the **attempt record** as **one append** to the execution-evidence journal. Attempt record carries `disclosure_ref`; intent carries the attempt ID.
2. Endpoint makes the exposure.
3. Endpoint records the outcome; entry moves to a final state.
- Outcomes of step 1: durable ack; `journal-unavailable` (independent store unreachable — no exposure is made); `fenced` / denied for stale claim generation (§10.3, §19).

### 3.29 Notify notice ledgering (§7.10, §17.6)
- A notify registration writes **one intent per digest or per notice**, whichever it sends, **before** sending it. Notices are batched, never skipped.

### 3.30 Broker-observed annotation (§7.10, §9.2)
- Broker signs annotations such as `link-redeemed` (broker saw a redemption request, from a stated IP class and time) and `webhook-delivered` (sink returned 2xx). Kept as separate entries from endpoint claims; never merged.

### 3.31 Reconciler resolution (§7.10, §10.2, §17.3)
- Reconciler records `confirmed-done`, `confirmed-not-done`, or `abandoned`. `confirmed-not-done` → ledger state `not-occurred`; the entry stays and so does the reconciler's record.
- [ambiguity] The PRD does not say which ledger state `confirmed-done` or `abandoned` produce. [impl note] `confirmed-done` → keep counted as exposure (`endpoint-claimed` unless an issuer observed acceptance); `abandoned` → remain `possible` (conservative).

### 3.32 Read ledger / explain (§7.10, §21.1)
- Visible to: members who can see the object itself; holders of `inspect:disclosure`. The broker sees only what it observed.
- `rtk explain disclosure <ref>` traces the entry. Never shows content or secret values.

### 3.33 Detail-retention scrub (§7.10)
- After `ledger-detail-retention` (default 90 days): remove sink identities and URLs; keep object ID, path, recipient class, host-operated flag, time. Never clears an exposure mark.

## 4. State machines

### 4.1 Profile lifecycle (§7.2)
| From | Event | To |
|---|---|---|
| (none) | create with approved suite | group@profile P |
| (none) | create `long-term-confidential` without approved hybrid suite | refused: `unsupported-requirement` |
| group@P | commit/GroupContext with lower profile | refused by member endpoints (cannot continue) |
| group@P | MLS reinitialization to P' | new group@P' (visible to every member); history view records ranges per profile |

### 4.2 Declaration freshness (per member, per space) (§7.5)
| State | Condition |
|---|---|
| `missing` | no declaration from this member |
| `current` | declaration age ≤ its refresh interval |
| `stale` | declaration age > its refresh interval |
Transitions: `missing`→`current` on first sequenced declaration; `current`→`stale` when the refresh interval elapses; `stale`→`current` on a newly sequenced declaration. A missing declaration is a label-reducing combination (§23.3). [impl note] Also re-evaluate when the member's policy generation advances past the one the declaration is bound to.

### 4.3 Destination addition (§7.5)
`declaration-drafted` → `declaration-published` → `declaration-sequenced` → (only now) `destination-usable`. Other members: on observing the sequenced growth → `notify` (report) or `hold` (`sends-paused` until ceremony confirmation or agent-policy validation → `sends-resumed`).

### 4.4 KT freshness (per endpoint view, per space) (§7.6)
| State | Condition | Effects |
|---|---|---|
| fresh | accepted head with ≥ k independent co-signatures, age ≤ `kt-max-staleness` | admissions may be validated |
| `stale` | no such head (witnesses unreachable, fewer than k counted reachable, or network isolation) | new admissions into host-confidential spaces stop; label shows the condition; messaging among already-validated members continues; never shown as `verified` |
| `contradicted` | KT inconsistency (e.g. failed consistency proof, two heads for one size) | §7.7 response |

### 4.5 Verification state (per space and per member comparison) (§7.7)
| State | Meaning | Response |
|---|---|---|
| `verified` | fresh agreement on epoch authenticator, sender-chain checkpoints, and KT heads | normal operation |
| `unchecked` | no comparison has happened yet | shown; agents continue according to their policy |
| `stale` | last successful comparison older than policy allows | shown; spaces can require `verified-within T` before sending; host-confidential spaces default to requiring it |
| `contradicted` | authenticated evidence conflicts | stop sending in the space; pause agent automation there; preserve evidence; alert owner and operator |

Transitions:
- `unchecked` → `verified` on first successful comparison.
- `verified` → `stale` when last success age exceeds policy.
- `stale` → `verified` on a fresh successful comparison.
- any → `contradicted` on any of the nine listed evidence kinds (§6 rule E-7.7-3) or an admission failure (§4.3) or an `args_commitment` mismatch (§10.3).
- `contradicted` exits only via the fork response: succession + reinit, reinit without a member, or custodian-key revocation; only pre-fork state carries forward. [impl note] The PRD never describes a transition from `contradicted` back to `verified` within the same group; model exit as "new group (reinit) starts at `unchecked`", plus the custodian case where the space itself continues after revocation — [ambiguity] whether the space stays `contradicted` after a custodian-key revocation is not stated; suggest a ceremony-acknowledged resolution record.
- A contradiction is never displayed the same way as an offline or stale state.

### 4.6 Release install (§7.8)
`downloaded` → `threshold-verified` → `log-inclusion-verified (with witness co-signatures)` → `installed`. Refuse if version < installed unless signed downgrade statement present.

### 4.7 Archive key lifecycle (§7.9)
- Per message: `ineligible` (decided at send) | `archived(wrapped under epoch e)` → `wrapped-key-deleted` (policy change; compliant deletion) | `re-wrapped(epoch e+1)` at rotation.
- Archive epoch: `epoch e active` → rotation → `epoch e+1 active`, `epoch e key destroyed`. Retained copies of epoch-e wrapped keys are crypto-erased once every copy of the epoch-e key is destroyed.

### 4.8 Disclosure-ledger entry (§7.10)
| State | Meaning | Counts as exposure for marks and labels? |
|---|---|---|
| `authorized` | Intent recorded. The attempt has not started. | No (records authority only) |
| `possible` | Attempt started (record journaled) and no outcome known, including after a crash between the record and the effect | **Yes** (conservative) |
| `acknowledged` | Sink/recipient returned acceptance (e.g. 2xx), as observed by the issuer named on the entry | Yes |
| `rejected` | Sink definitively refused, or it never left (failure before first byte) | No |
| `not-occurred` | A reconciler recorded `confirmed-not-done`; entry and reconciler record stay | No |
| `endpoint-claimed` | Endpoint claims the exposure happened; no other issuer observed it | Yes |

Transitions:
- (none) → `authorized` (journal append of intent + attempt record).
- `authorized` → `possible` when the attempt starts. On crash recovery, an entry whose attempt record is journaled and whose effect may have begun is `possible`.
- `authorized` → `rejected` when the exposure never left (pre-send failure).
- `possible` → `acknowledged` | `rejected` | `endpoint-claimed` on outcome.
- `possible` → `not-occurred` on reconciler `confirmed-not-done`.
- A `possible` entry is treated as a host-readable disclosure (when its recipient is host-operated) until a reconciler records it did not occur (§3.5).
- Mapping to egress delivery states (§17.3): webhook `journaled` ↔ ledger `authorized`; `started` ↔ `possible`; `acknowledged` ↔ `acknowledged`; `rejected` ↔ `rejected`; `outcome-unknown` ↔ `possible` until resolved.

### 4.9 Ledger entry detail retention (§7.10)
`full-detail` → (after `ledger-detail-retention`) → `reduced` (object ID, path, recipient class, host-operated flag, time). Exposure marks unaffected.

## 5. Defaults & bounds

| Parameter | Default | Bound | Source |
|---|---|---|---|
| `kt-max-staleness` | 1 hour (host-confidential spaces default to one hour) | at most 24 hours; deployment may be stricter, never looser | §7.6, §3.9 |
| KT and release witnesses *k* of *n* | 2 of 3 | *k* ≥ 2, counted only for witnesses independent under §7.6 | §7.6, §3.9 |
| Witness listing prerequisite | 30 days of co-signing release-log heads | — | §25 A2 |
| Genesis witness list | three operators | first public release ships only once three exist | §25 A2 |
| Later witness list takes effect | when logged with *k* co-signatures from the list it replaces | if < *k* of that list survive, only a re-pinned installer can replace it | §25 A2 |
| `ledger-detail-retention` | 90 days | — (operational default) | §7.10 |
| Exposure marks | for as long as the space exists | never cleared | §7.10, §3.5 |
| History policy | `none` | — | §7.3 |
| `egress-expansion` | `hold` for host-confidential spaces and `team` template | — | §4.3, §6.15 |
| `verified-within T` | required by default in host-confidential spaces | T value not specified | §7.7 |
| Projection retention | — | ≤ shortest-lived source | §7.9 |
| Archive eligibility | — | message ceiling must not be shorter than archive retention | §7.9 |
| Release signing | *k-of-n* threshold of release signers | keys held by parties separate from any broker operator | §7.8 |
| Declaration refresh interval | set per declaration | — (not given) | §7.5 |
| Comparison schedule | set by policy | — (not given) | §7.7 |
| Broker backup retention *B* | declared by the operator | none; disclosure accuracy only | §3.9, §19 |
| Argon2id for passphrase backup wraps | 256 MiB, 3 passes | ≥ 64 MiB and 3 passes | §3.9, §4.11 |
| Generated passphrase entropy | 96 bits | ≥ 80 bits | §3.9, §4.11 |
| Notify notice size | — | ≤ 512 bytes, closed schema | §17.6 |
| Revocation-feed freshness for a secret use | 5 minutes | ≤ 15 minutes | §3.9 (relevant to backup/restore of custodians) |

Any configuration outside a security bound makes the dependent guarantee **unavailable** (label not shown) and operations that need it fail with `bound-violated:⟨parameter⟩` (§3.9). A bound is part of the capability identifier (§23.4).

[impl note] Unspecified operational defaults needing a chosen value (document as operational defaults, not bounds): declaration refresh interval (suggest 24 h), comparison schedule (suggest every epoch change plus 1 h), `verified-within T` for host-confidential (suggest equal to `kt-max-staleness`), PCS update timer (suggest 24 h or 100 messages), STREAM chunk size (suggest 64 KiB, as `age`).

## 6. Invariants & MUST rules

### §7.1 Group cryptography
- E-7.1-1. Every sealed space MUST be an MLS group (RFC 9420) using the adopted MLS library and its HPKE provider.
- E-7.1-2. The adopted library's validation logic and key lifecycle behavior MUST be used (not only its primitives).
- E-7.1-3. Ratatoskr MUST NOT implement any cryptographic primitive or any group key agreement.

### §7.2 Profiles
- E-7.2-1. A space MUST select a named profile; it MUST NOT select "the strongest available suite".
- E-7.2-2. Each profile MUST state its ciphersuites, implementation qualifications, threat assumptions, and confidentiality lifetime.
- E-7.2-3. `standard` MUST use an RFC 9420-registered ciphersuite with X25519 and Ed25519 and AES-GCM or ChaCha20-Poly1305.
- E-7.2-4. `standard` MUST make no claim against harvest-now-decrypt-later quantum adversaries.
- E-7.2-5. `long-term-confidential` MUST require an approved hybrid PQ KEM suite (classical + ML-KEM per IETF MLS PQ ciphersuite work).
- E-7.2-6. In `long-term-confidential`, signatures stay classical. Forging a signature after the fact cannot reveal past content, so signatures do not need to resist a future quantum adversary for this profile's purpose; they do need to resist one for live authentication, and the profile MUST state that limit.
- E-7.2-7. A build with no approved hybrid suite MUST NOT create a `long-term-confidential` space and MUST return `unsupported-requirement`.
- E-7.2-8. A build MUST NEVER substitute an experimental construction for an approved hybrid suite.
- E-7.2-9. Secret envelopes in a `long-term-confidential` space MUST use an approved hybrid HPKE mode to custodian keys, or the space MUST refuse S2 secrets.
- E-7.2-10. A suite is approved only when (a) a published spec exists, (b) the implementation was interop-tested against ≥ 1 independent implementation, and (c) a §22.4 review record exists. All three MUST hold.
- E-7.2-11. A library adding a suite MUST NOT promote it to approved.
- E-7.2-12. The profile MUST be stored in the MLS GroupContext.
- E-7.2-13. Member endpoints MUST refuse to continue under a lower profile.
- E-7.2-14. A profile MUST change only through MLS reinitialization, creating a new group every member can see.
- E-7.2-15. Old ciphertext MUST keep the confidentiality lifetime of the profile it was encrypted under; the space history view MUST show which profile each range used.
- E-7.2-16. The product MUST NOT claim that upgrading protects already-captured ciphertext, nor that hybrid TLS protects against a broker holding inner MLS ciphertext.
- E-7.2-17. Link boxes MUST be encrypted with the adopted `age` format, not the space profile; the link's disclosure entry MUST say that its confidentiality is that of `age` and the source space's profile does not extend to it.
- E-7.2-18. A `long-term-confidential` space with a member device lacking the approved hybrid suite is a prohibited combination: that device cannot join (§23.3).

### §7.3 History
- E-7.3-1. Each space MUST set exactly one history policy: None (default), Archive (opt-in), or Re-share by a member.
- E-7.3-2. Under None, a new member MUST see nothing sent before they joined.
- E-7.3-3. Under Archive, weaker forward secrecy MUST be labeled when the space is configured and when anyone joins.
- E-7.3-4. Messages carrying a burn class MUST never be archived; secret envelopes MUST never be archived.
- E-7.3-5. A re-share MUST be re-encrypted to the newcomer by an existing member and MUST carry provenance.
- E-7.3-6. Secrets MUST never be re-shared; they are relayed under their own policy (§7.11).

### §7.4 FS/PCS (enforced-conditional)
- E-7.4-1. Endpoints MUST delete each message key as soon as it is used.
- E-7.4-2. Endpoints MUST delete each epoch's secrets once the epoch has advanced.
- E-7.4-3. The FS claim MUST be stated as conditional on **every** recipient device having deleted the keys the message depended on.
- E-7.4-4. The PCS claim MUST be stated as starting at the first epoch after the compromised device updated or was removed **and** the attacker lost access; a device that stays compromised does not heal; scheduled updates are no remedy against a present attacker.
- E-7.4-5. Removing a member MUST always trigger a commit.
- E-7.4-6. The product MUST state that secret envelopes are not forward-secret by epoch: an envelope sealed to a custodian key stays openable by that key until the custodian destroys it or rotates its key (§4.5); burning, revoking, or rotating the secret is what ends it (§7.11).

### §7.5 Inventories and declarations
- E-7.5-1. The MLS roster MUST list, per principal, its devices with client class, key custody, custodian class, admitting device, and admission provenance.
- E-7.5-2. Each member MUST publish a signed egress declaration as a sealed control message in the space, listing all 13 field groups of §2.5.
- E-7.5-3. Each declaration MUST be bound to the member's policy generation and carry an issue time and a refresh interval.
- E-7.5-4. The UI MUST show each member's declaration as `current`, `stale`, or `missing`.
- E-7.5-5. "Locally enforced" MUST require X2 under an org-managed egress policy and an org signature on the declaration.
- E-7.5-6. Ratatoskr MUST NOT provide and the UI MUST NEVER imply "Independently observed".
- E-7.5-7. The room indicator MUST say "Members declare…", give per-destination member counts, name bridges by mode and platform, report notify registrations, count members with no current declaration, end with "Declarations are statements by members, not verified facts.", and show each member's declaration age.
- E-7.5-8. When a member adds a destination, its compliant endpoint MUST publish the new declaration and wait until the broker has sequenced it before sending any plaintext or notice to the new destination.
- E-7.5-9. On a sequenced destination addition, other members' endpoints MUST apply `egress-expansion`: `notify` → report the change; `hold` → pause outbound sends as in §4.3.
- E-7.5-10. Endpoints MUST refuse to admit a member whose declaration names a destination outside a published approved-destination list (space or org).
- E-7.5-11. The product MUST state the limits: a malicious member can lie in its declaration; an approved provider can still receive a secret hidden inside an ordinary-looking prompt (sealed secrets, §7.11, exist so that real credentials never need to be in a prompt at all); the approved-destination list only works against members who declare honestly.
- E-7.5-12. A service declaring no operator and no infrastructure (gateway, bridge, sink) MUST be treated as host-operated for labels (§3.4).
- E-7.5-13. Changes to egress declarations MUST always be visible (§4.5).

### §7.6 Key transparency
- E-7.6-1. The KT log MUST map each principal to its current device set, custodian keys, credentials, controller set, and attributes (handles, external-key role bindings), with inclusion and consistency proofs.
- E-7.6-2. Entries MUST be VRF-indexed so a client can look up a principal it can name and cannot list the log.
- E-7.6-3. Lookups MUST be possible through an oblivious relay.
- E-7.6-4. A client MUST accept a log head only with co-signatures from ≥ k of n configured witnesses that count as independent, with k ≥ 2.
- E-7.6-5. Witness keys MUST be pinned in client configuration delivered through the release channel.
- E-7.6-6. A witness MUST co-sign a head only after verifying consistency with the last head it co-signed for that log.
- E-7.6-7. A witness MUST NOT count toward k if its declared operator is the host operator, the identity authority's operator, a release signer that is the host, or the operator of any already-counted witness.
- E-7.6-8. A host or identity authority witnessing itself MUST never count; two witnesses with one operator MUST count once.
- E-7.6-9. The witness set MUST come from the release channel's signed default list or the org's signed configuration, and MUST be recorded in the space's GroupContext at creation.
- E-7.6-10. Changing the witness set MUST be a sequenced policy change every member sees; a removed witness's earlier co-signatures MUST stay valid for heads it signed.
- E-7.6-11. If fewer than k counted witnesses are reachable, KT MUST be `stale`, new admissions into host-confidential spaces MUST stop, and the label MUST show the condition.
- E-7.6-12. A deployment without k independent witnesses MUST NOT earn host-confidential, whatever else it does (including, as `rtk up` configures them, two agents on a laptop, a small self-hosted server, and an embedded broker). This is a fixed rule. For an embedded broker or a self-hosted server whose host is the owner, the missing label describes co-location truthfully (the owner was never protected from themselves). Who operates a public witness network (§25) changes how many deployments can earn the label, never the rule.
- E-7.6-22. The witness model (what a witness is, what counts as independent, bootstrap, churn/outage) is fixed by product rule and MUST NOT be left to implementation choice.
- E-7.6-13. Admission decisions MUST require a head no older than the space's `kt-max-staleness` (≤ 24 h; host-confidential default 1 h).
- E-7.6-14. Endpoints MUST keep monitoring KT between admission decisions.
- E-7.6-15. Endpoints MUST reach witnesses directly over connections that do not pass through the broker; broker-relayed gossip alone MUST NOT suffice.
- E-7.6-16. A device or custodian-key addition without a valid inclusion proof at a fresh head MUST be rejected at admission and at sealing.
- E-7.6-17. Each principal's endpoints MUST monitor their own device set, controller set, and role bindings, and MUST alert on any device, custodian key, controller key, or binding they did not add.
- E-7.6-18. Blocked witness access MUST produce `stale`, never `verified`.
- E-7.6-19. A host-confidential space with stale KT MUST stop accepting new devices while messaging among already-validated members continues, with the condition shown in the label.
- E-7.6-20. Clients MUST count actual, timely co-signatures from independent witnesses, never listed entries (§25 A2).
- E-7.6-21. An embedded-broker space with no reachable independent witnesses MUST carry the label "sealed. Sequencer: member-embedded. No remote operator. No independent witnesses." (§5.1).

### §7.7 Verification and forks
- E-7.7-1. Each space and each member comparison MUST be in exactly one of `verified`, `unchecked`, `stale`, `contradicted`.
- E-7.7-2. `verified` MUST require fresh agreement on the epoch authenticator, the sender-chain checkpoints, **and** the KT heads.
- E-7.7-3. `contradicted` MUST be entered on authenticated conflicting evidence, including: (1) two signed checkpoints for the same position; (2) two epoch authenticators for the same epoch; (3) a KT inconsistency; (4) an invalid admission (§4.3); (5) a commit that breaks a membership lock (§6.11); (6) a gap in the burn feed or the execution-evidence journal that the broker cannot explain; (7) a tombstone without authorization (§8.6); (8) two winning reservations for the same slot of a sequenced secret budget; (9) a duplicate use ordinal in a partitioned slice (§7.11).
- E-7.7-4. On `contradicted`, the endpoint MUST stop sending in the space, pause agent automation there, preserve the evidence, and alert its owner and operator.
- E-7.7-5. A contradiction MUST never be displayed the same way as an offline or stale state.
- E-7.7-6. `stale` and `unchecked` MUST be shown; under `unchecked`, agents continue according to their policy; spaces can require `verified-within T` before sending, and host-confidential spaces MUST default to requiring it.
- E-7.7-7. The evidence MUST identify who conflicted: broker-signed sequence conflict → broker equivocation; member-signed commit conflict → member equivocation; duplicate use ordinal from one custodian → custodian rollback/duplication.
- E-7.7-8. Broker equivocation response MUST be: move to a new sequencer (§18.4) and reinitialize with members who agree on a checkpoint.
- E-7.7-9. Member equivocation response MUST be: reinitialize without that member.
- E-7.7-10. Custodian duplicate-ordinal response MUST be: revoke that custodian key and tell the secret's creator to rotate the credential at its source.
- E-7.7-11. In each fork case only state from before the fork point MUST carry forward.
- E-7.7-12. Members MUST exchange epoch authenticators and sender-chain checkpoints inside the space on a policy schedule, and also over direct channels where those exist.
- E-7.7-13. Detecting divergence MUST NOT by itself be presented as broker equivocation (RFC 9420 §16.12).

### §7.8 Distribution and release trust
- E-7.8-1. Native clients are the trust anchor. They MUST be built reproducibly and MUST never load code served by the host.
- E-7.8-2. The product MUST NOT present reproducibility as making source benign or as proving anyone checked the delivered artifact.
- E-7.8-3. Releases and built-in templates MUST be signed by a k-of-n threshold of release signers whose keys are held by parties separate from any broker operator.
- E-7.8-4. Every release MUST be logged in a release transparency log using the same witness infrastructure as KT; the log also carries operator statements.
- E-7.8-5. Before installing an update, a client MUST verify the threshold signature and the release's log inclusion with witness co-signatures.
- E-7.8-6. Clients MUST refuse to roll back to an older release unless the release signers signed a downgrade statement.
- E-7.8-7. A compromised signer MUST be rotated out by the remaining threshold; the release trust root MUST be pinned in the installer.
- E-7.8-8. A broker MUST NEVER serve code to a native client (brokers have no update channel).
- E-7.8-9. When the host operator is also a release signer (for example a vendor hosting its own product), host confidentiality depends on that vendor not shipping a malicious release, and the label MUST say "release trust: same party as host." (label-reducing; host-confidential requires release trust independent of the host, §3.5).
- E-7.8-10. Ordinary onboarding MUST be a signed installer or a signed package for the platform's package manager. (The PRD states the hard user-experience problems are first-device enrollment, device linking, and recovery (§20), not the installer itself.)
- E-7.8-11. Web clients MUST follow §3.4 path 3 (host-trusting unless served from an origin the host does not control).

### §7.9 Key lifecycles
- E-7.9-1. Each attachment MUST have its own random key and be chunked under an adopted STREAM-style streaming AEAD with chunk index and final-chunk flag authenticated.
- E-7.9-2. The sequencer and recipient MUST independently verify their respective openings (§6.3). Only the submission includes the sealed instruction. Its length MUST hide the count up to the published maximum.
- E-7.9-3. Enforce §3.22 on every file path. No readable association may enter delivery metadata, tombstones, journals, logs, audit, extensions or diagnostics. An ended use MUST never revive or affect an independent use.
- E-7.9-4. Attachments MUST never be deduplicated across spaces.
- E-7.9-5. A projection MUST be a separately keyed sub-space with its own MLS group.
- E-7.9-6. The projecting member MUST sign a projection manifest with source references, selection rule, destination audience, policy generation, retention (≤ shortest-lived source), and provenance.
- E-7.9-7. Projecting MUST require a `project` right scoped to the source thread or space and to the destination audience.
- E-7.9-8. Projection recipients MUST appear in the source space's plaintext inventory as "projection to ⟨space⟩".
- E-7.9-9. Projection isolation MUST come from separate keys, not from instructions given to the projector. The product MUST state the limit that the projector is a declassification authority who can still leak excluded content through quotes or summaries, and recipients cannot detect that.
- E-7.9-10. Each archived message MUST be encrypted under its own key, wrapped under the current archive-epoch key held by the declared archive custodians.
- E-7.9-11. Archive eligibility MUST be decided at send time; a message with any burn class, a secret envelope, or a ceiling shorter than the archive's retention MUST never be archived. A message with a file that ends before the archive's retention MUST never be archived, and a message with any file that has its own end MUST never enter an endpoint history backup. Apply later restrictions to custodians too.
- E-7.9-12. When a policy change after archival adds a burn trigger or shortens a ceiling or makes an included file ineligible, custodians' compliant endpoints MUST delete the wrapped per-message keys.
- E-7.9-13. At the next archive-epoch rotation, surviving keys MUST be re-wrapped and the old epoch key destroyed; crypto-erasure of retained old wrapped keys MUST be claimed only conditional on every copy of the old epoch key being destroyed.
- E-7.9-14. Broker backups of the archive store MUST age out according to the declared backup retention.
- E-7.9-15. An endpoint backup MUST be encrypted under the user's backup key, wrapped by the recovery key and, where available, PRF; optional passphrase wrap locally or via OPAQUE retrieval with §4.11 labels.
- E-7.9-16. Custodian keys MUST be in a backup only on user opt-in; then the backup MUST appear in the declaration as "secret custody backup".
- E-7.9-17. Envelopes carrying a partitioned budget slice MUST never be backed up.
- E-7.9-18. Plaintext history MUST be in a backup only on user opt-in; then the backup MUST appear in the declaration as "user backup".
- E-7.9-19. A backup MUST never contain MLS group state.
- E-7.9-20. A backup MUST never be trusted for freshness; consent restoration MUST follow §12.9.
- E-7.9-21. Messages carrying a burn class MUST be excluded when the backup is taken; the product MUST state that a backup taken before a burn trigger was added keeps its copy until the backup expires (§8.10).

### §7.10 Disclosure ledger
- E-7.10-1. Every space MUST keep an append-only disclosure ledger recording each time an object, or metadata about it, left the group or was made reachable from outside it. The necessary file metadata of a send or transfer (§7.9) creates no ledger entry. Exports and notices remain covered.
- E-7.10-2. Each entry MUST record object, path, recipient class, host-operated flag, time, actor, expiry, and revocation state.
- E-7.10-3. Secret uses MUST be recorded in the use ledger (§7.11), not in the disclosure ledger, because the recipient of a use is its intended destination, not an exposure; a contained use MUST be marked in the use ledger as reveal-equivalent to the agent that drove it.
- E-7.10-4. Endpoint-declared entries MUST be sealed control messages signed by the creating endpoint; broker-observed entries MUST be broker-signed annotations.
- E-7.10-5. The ledger MUST never merge an endpoint claim and a broker observation into one entry; issuer labels MUST be kept.
- E-7.10-6. A broker-observed 2xx MUST be presented as "the broker saw a response" and nothing about what the sink did afterward.
- E-7.10-7. The intent entry (`authorized`) and the attempt record MUST be written as one append to the execution-evidence journal, before the exposure; the attempt record MUST carry `disclosure_ref`, and the intent MUST carry the attempt ID.
- E-7.10-8. No mediated exposure MUST happen without a durable intent (a crash MUST NOT leave a completed exposure unrecorded).
- E-7.10-9. Notify registrations MUST write one intent per digest or per notice, whichever is sent, before sending; notices are batched, never skipped (a notice is metadata, and P12 covers metadata).
- E-7.10-10. `possible`, `acknowledged`, and `endpoint-claimed` MUST count as exposures for marks and labels; `authorized`, `rejected`, `not-occurred` MUST NOT.
- E-7.10-11. A `not-occurred` entry MUST retain the entry and the reconciler's record.
- E-7.10-12. The ledger MAY over-report a possible exposure; for a mediated path following write-before-effect it MUST NOT under-report. Stated limit: a non-compliant endpoint can skip the rule, and a member's copy-paste is outside it.
- E-7.10-13. The ledger MUST never contain content or secret values; entries carry object IDs, so the ledger survives burn.
- E-7.10-14. Entries MUST be visible only to members who can see the object itself and to holders of `inspect:disclosure`; the broker sees only what it observed. The product MUST state that the retained metadata (entries relate objects to sinks, platforms, gateways, archives, recipient classes, and times) is information even without content.
- E-7.10-15. After `ledger-detail-retention` (default 90 days), sink identities and URLs MUST be removed; the entry MUST keep object ID, path, recipient class, host-operated flag, and time.
- E-7.10-16. Exposure marks MUST stay as long as the space exists; removing a sink's identity MUST never clear a mark.
- E-7.10-17. The ledger MUST be shown on each message, at burn time (making §8.10 specific instead of general), in the exported-objects line of the space's label (live and historical exposures counted separately, §3.5), and in `rtk explain disclosure <ref>` (§21.1). PRD example renderings (normative shape):
  - On each message: *"This message has left the group via: link L (opened 3 times), webhook W (delivered 14:02), Slack mirror (posted 14:03). Its arrival was reported to Slack for 1 member (notify, 14:01)."*
  - At burn time, where deletion applies: *"Deleted from compliant copies. Already left via: webhook W at 14:02. That copy cannot be recalled."*
- E-7.10-18. The product MUST state the limits: no record of copy-paste, screenshots, or re-shared links; **an empty ledger does not mean nothing was disclosed.**
- E-7.10-19. Every disclosure intent and its state MUST be in the execution-evidence journal, which lives outside the backup set and is restored under the journal-first rule (§19).

## 7. Behavioral acceptance tests

Scenarios favor whole-path tests (CLI/daemon/local API against a real broker on SQLite and PostgreSQL, or the deterministic rehearsal harness for adversarial and crash cases). Test IDs are [impl note].

### Profiles and history
- T-7.2-01 standard space: Given a build with the RFC 9420 X25519/Ed25519 suites, When `rtk space create --profile standard`, Then the space's GroupContext carries profile `standard` and `rtk explain` shows threat assumption "classical adversaries" and no harvest-now claim.
- T-7.2-02 no hybrid suite: Given a build whose approved-suite registry has no hybrid suite (default until a §22.4 record exists), When creating a `long-term-confidential` space, Then the outcome is `unsupported-requirement` and no group is created; and no experimental suite is used even if the MLS library exposes one.
- T-7.2-03 library suite not promoted: Given the MLS library exposes a hybrid suite with no review record, When listing approved suites, Then it is absent and `long-term-confidential` still returns `unsupported-requirement`.
- T-7.2-04 device lacks hybrid suite: Given a `long-term-confidential` space (test build with a stubbed approved hybrid suite), When a device whose KeyPackage lacks the suite is invited, Then join fails with `unsupported-requirement:<id>`.
- T-7.2-05 downgrade refused: Given a space at profile P, When a commit (or a reinit presented without being a new visible group) would lower the profile, Then every member endpoint refuses to continue and does not advance.
- T-7.2-06 reinit upgrade: Given a `standard` space with history, When the profile is changed, Then a new MLS group is created visible to every member, and the history view labels the earlier range `standard` and the new range with the new profile; the UI does not claim earlier captured ciphertext is protected.
- T-7.2-07 S2 in long-term-confidential without hybrid HPKE: Given a `long-term-confidential` space in a build without an approved hybrid HPKE mode, When a member creates an S2 secret, Then it is refused.
- T-7.2-08 link box profile disclosure: Given a `long-term-confidential` space, When a sealed link is created, Then the box is `age` format and the link's disclosure entry states its confidentiality is that of `age`.
- T-7.3-01 history none: Given history `none`, When a new member joins, Then it can decrypt nothing sequenced before its join epoch.
- T-7.3-02 archive labeling: When a space is configured with `archive`, Then the weaker-forward-secrecy label is shown at configuration; and When anyone joins, Then the joiner sees the same label.
- T-7.3-03 archive exclusions: Given an `archive` space, When a burn-classed message and a secret envelope are sent, Then neither appears in the archive and a newcomer cannot read them.
- T-7.3-04 re-share: Given history `re-share`, When member A re-shares three messages and one secret to newcomer N, Then N receives the three messages with provenance attached and the secret is not re-shared (relay path offered instead).

### FS/PCS
- T-7.4-01 key deletion: Given a recipient that decrypted message m in epoch e, When the epoch advances, Then the endpoint holds neither m's message key nor epoch-e secrets (inspect key store via test hook).
- T-7.4-02 remove triggers commit: When a member is removed, Then a commit is sequenced and the epoch advances.
- T-7.4-03 PCS labeling: `rtk explain` for a space after a compromised device's update states healing is conditional on the attacker having lost access.
- T-7.4-04 envelope not FS: Given an S2 envelope sealed to custodian key K, When the epoch advances, Then K can still open it; When the custodian rotates K, Then the old key cannot.

### Inventories and declarations
- T-7.5-01 roster: `rtk explain device` / roster listing shows per device client class, key custody, custodian class, admitting device, and admission provenance (including `host-satisfiable-admission` when applicable).
- T-7.5-02 declaration states: Given members A (fresh declaration), B (declaration older than its refresh interval), C (none), Then the room indicator shows A `current`, B `stale`, C `missing`, each with age, and "1 member has no current declaration".
- T-7.5-03 indicator wording: Given declarations naming Anthropic×3, OpenAI×1, local×2, org proxy "acme-proxy"×2, Slack mirror bridge×1, and one Slack notify registration, Then the indicator text matches the §7.5 shape including "Declarations are statements by members, not verified facts."
- T-7.5-04 add destination ordering: Given member A adds egress webhook W, When A's endpoint tries to deliver to W, Then no byte reaches W until A's new declaration is sequenced (fake broker delays sequencing; assert sink saw nothing).
- T-7.5-05 egress-expansion notify: Given policy `notify`, When A's declaration grows, Then B's endpoint reports the change and continues sending.
- T-7.5-06 egress-expansion hold: Given policy `hold`, When A's declaration grows, Then B's outbound sends pause; an API attempt to confirm returns `ceremony-required`; after ceremony confirmation sends resume.
- T-7.5-07 approved-destination list: Given an org list {Anthropic, local}, When a member whose declaration names OpenAI is invited, Then compliant endpoints refuse to admit it.
- T-7.5-08 locally enforced: Given an X2 endpoint with an org-signed declaration, Then assurance shows "Locally enforced"; Given an unsigned declaration, Then "Declared"; there is no code path producing "Independently observed".
- T-7.5-09 undeclared operator: Given a bridge declaration with no operator and no infrastructure, Then the label computation treats it as host-operated (space cannot be host-confidential).

### Key transparency and witnesses
- T-7.6-01 k independent: Given witnesses W1 (operator X), W2 (operator Y), W3 (host operator), k=2, When a head carries W1+W3 co-signatures, Then it is not accepted (W3 does not count) and KT is `stale`; with W1+W2 it is accepted.
- T-7.6-02 shared operator: Given W1 and W2 both declared by operator X, k=2, When a head carries only W1+W2, Then it counts once and is not accepted; host-confidential is not earned.
- T-7.6-03 identity authority self-witness: A witness operated by the identity authority's operator never counts.
- T-7.6-04 witnesses unreachable: Given witnesses blocked by the broker/network, Then KT is `stale` (never `verified`), new admissions into a host-confidential space stop, existing members keep messaging, and the label shows the condition.
- T-7.6-05 fewer than k configured: Given a deployment with one independent witness, Then no space earns host-confidential; `rtk explain bound` names the condition; an `rtk up` laptop deployment reads "sealed. Sequencer: member-embedded. No remote operator. No independent witnesses."
- T-7.6-06 staleness bound: When `kt-max-staleness` is set to 25 h, Then the dependent guarantee is unavailable and operations needing it fail `bound-violated:kt-max-staleness`; 24 h is accepted.
- T-7.6-07 fresh head required at admission: Given the newest accepted head is 2 h old and the space's `kt-max-staleness` is 1 h, When a device-add commit arrives, Then admission validation check (b) fails per §4.3.
- T-7.6-08 missing inclusion proof: Given a device not present in the KT device set, When a commit adds it, Then every compliant endpoint rejects the commit, does not advance, enters `contradicted`, preserves evidence, and alerts.
- T-7.6-09 custodian key at sealing: Given a custodian key without an inclusion proof at a fresh head, When sealing a secret to it, Then sealing is refused.
- T-7.6-10 self-monitoring: Given the log adds a device to principal P that none of P's devices signed, Then P's endpoints raise an alert naming the device; same for an unknown custodian key, controller key, or role binding.
- T-7.6-11 witness consistency: Given a log presents witness W a head inconsistent with W's last co-signed head, Then W refuses to co-sign.
- T-7.6-12 split view: Given the host shows victim V a consistent-looking alternate KT view through broker-relayed gossip, When V's endpoint queries witnesses directly (bypassing the broker), Then the inconsistency is detected and V enters `contradicted`.
- T-7.6-13 no enumeration: KT exposes no list operation; lookups of unknown and private principals return the same response; a lookup through the OHTTP relay succeeds.
- T-7.6-14 witness set change: When the witness set changes, Then it is sequenced as a policy change visible to every member; heads co-signed earlier by a removed witness still verify.

### Verification and forks (rehearsal harness)
- T-7.7-01 unchecked → verified → stale: new space shows `unchecked`; after comparison `verified`; after the policy window without comparison `stale`; each rendered distinctly from offline.
- T-7.7-02 verified-within: Given a host-confidential space (default requires `verified-within T`) in `stale`, When an agent sends, Then the send is blocked with a typed denial; after a fresh comparison the send proceeds.
- T-7.7-03 broker equivocation: Given the broker shows two members different sequences (two signed checkpoints for one position), Then both endpoints enter `contradicted`, stop sending, pause automation, preserve both checkpoints, alert owner and operator; evidence attributes broker equivocation; response flow performs succession to a new sequencer and reinit with members agreeing on a checkpoint; only pre-fork state carries forward.
- T-7.7-04 epoch authenticator conflict: two epoch authenticators for one epoch → `contradicted`.
- T-7.7-05 member equivocation: a member sends conflicting signed commits to two subsets → `contradicted`, attributed to that member; reinit excludes it.
- T-7.7-06 custodian rollback: a custodian VM snapshot rollback re-spends a partitioned slice ordinal → duplicate use ordinal → `contradicted`; response revokes the custodian key and notifies the creator to rotate at source.
- T-7.7-07 sequenced budget double win: equivocation showing two custodians the last slot as won → `contradicted`.
- T-7.7-08 unauthorized tombstone, burn-feed gap, evidence-journal gap the broker cannot explain, membership-lock-breaking commit: each → `contradicted`.
- T-7.7-09 contradiction acknowledgment via API: returns `ceremony-required`.
- T-7.7-10 display: `contradicted` is rendered differently from `stale` and offline in CLI/JSON output (distinct typed value).

### Release trust
- T-7.8-01 valid update: Given a release signed by k of n signers and logged with witness co-signatures, Then the client installs it.
- T-7.8-02 below threshold: Given k−1 signatures, Then refused.
- T-7.8-03 not logged: Given a valid threshold signature but no inclusion proof (or proof without witness co-signatures), Then refused.
- T-7.8-04 rollback: Given installed v2, When offered v1 without a downgrade statement, Then refused; with a signed downgrade statement, Then accepted.
- T-7.8-05 broker cannot serve code: no broker API returns executable code or update payloads to native clients (protocol-level check).
- T-7.8-06 same-party label: Given the operator statement declares the host is a release signer, Then the label shows "release trust: same party as host." and the space is not host-confidential.
- T-7.8-07 operator statement change unlogged: a broker that changes its operator statement without logging is flagged by clients (§21.2).

### Attachments, projections, archives, backups
- T-7.9-01 attachment roundtrip. Verify encrypted chunks and allowed metadata at the broker, matching openings at acceptance and delivery, and recipient decryption. Compare instruction lengths for 1 and 64 files. Reject 65, a duplicate, an incomplete or expired upload, an ended use and an unauthorized reference with `policy-denied`. No partial acceptance.
- T-7.9-01a chunk access. Check each device against current message ciphertext access, including a device outside the addressed audience with that access and one that loses access. For a live ordinary use the answers match. Compare forbidden, unknown and wrong-message requests for indistinguishable refusals.
- T-7.9-02 truncation/reorder: dropping the final chunk or swapping chunks causes decryption failure.
- T-7.9-03 attachment end. Expire the file before the message. Late decryption yields no usable file. The next chunk is refused and active chunks disappear by the cleanup bound. Do not claim erasure while a retained body can supply the key.
- T-7.9-04 no cross-space dedup: the same file attached in two spaces produces different ciphertexts and separate chunk storage.
- T-7.9-05 projection: Given member A with `project` scoped to thread T and audience Z, When A projects T, Then a new MLS group exists, the manifest is signed with all six fields, the source inventory shows "projection to ⟨space⟩", and a disclosure-ledger entry with path projection precedes the first projected message.
- T-7.9-06 projection denied: without `project` (or scope not covering the audience) → denied; retention longer than the shortest-lived source → refused.
- T-7.9-07 archive eligibility at send: messages with a burn class, a secret envelope, or a ceiling shorter than archive retention are not archived. A message with a file that ends before the archive's retention is in no archive, and one with any file end of its own is in no history backup. A newcomer can fetch a file with no end of its own through the archived message.
- T-7.9-08 burn after archival (harness "a burn applied after archival"): a message archived, then a burn trigger added → custodians' endpoints delete the wrapped per-message key; after the next archive-epoch rotation the old epoch key is destroyed and survivors re-wrapped; a retained copy of the old wrapped key cannot be opened once all old-epoch key copies are gone.
- T-7.9-09 backup contents: a backup created without opt-ins contains contacts, verification state, device-set state, consent manifests, external-key bindings, and nothing else; never MLS group state; never partitioned-slice envelopes; never burn-class messages.
- T-7.9-10 backup opt-ins: opting into custodian keys makes the declaration show "secret custody backup"; opting into history makes it show "user backup".
- T-7.9-11 restore freshness: restore an endpoint from a backup whose consent manifest is older than the space's sequenced generation → the endpoint resumes above the highest sequenced `cg`; it never becomes more permissive; MLS state is rejoined with fresh leaves.
- T-7.9-12 passphrase wrap: a user-chosen weak passphrase triggers the offline-guessing warning; OPAQUE retrieval through a host-operated server is labeled a host path.
- T-7.9-13 drafts and cards. Without a ceiling, retry an incomplete upload. At defaults it expires 14 days from first byte. Reject a draft lifetime below 7 days. Delay a completed upload past expiry before acceptance. Require a fresh upload and new signed message. Check removal within 24 hours of release. Refuse a different device and both purpose conversions. Only preparer and invited devices can read the cards. Test cancellation, day 28 and an excessive deadline.
- T-7.9-14 reuse. Supersede a message and check independent clocks. Re-share and forward eligible history with provenance. Check the original deadline even for a relative duration. Refuse a hidden or consumption-limited source even during an open view. Burn the source early. Verify compliant endpoint deletion on sync, no broker source link and no early closure of the new use at the broker.

### Disclosure ledger (harness + integration)
- T-7.10-01 write-before-effect crash (harness "a crash between the ledger intent and the send"): crash after the intent append and before the send → on recovery the entry is `possible` (or `rejected` if provably not started), never missing.
- T-7.10-02 crash between send and outcome: → entry `possible` until a reconciler resolves; `confirmed-not-done` → `not-occurred` with the reconciler record retained.
- T-7.10-03 journal unavailable: independent store unreachable → `journal-unavailable`, and the sink receives nothing.
- T-7.10-04 linkage: the attempt record's `disclosure_ref` equals the intent's ledger ID and the intent carries the attempt ID; tampering with either fails verification.
- T-7.10-05 issuer separation: a webhook delivery produces an endpoint-declared entry and a separate broker-observed `webhook-delivered` annotation; a link redemption produces broker-observed `link-redeemed`; they are never merged.
- T-7.10-06 notify batching: a digest of 5 events writes exactly one intent before the digest is sent; per-notice mode writes one intent per notice; a notice without an intent is impossible.
- T-7.10-07 exposure counting: a `possible` entry to a host-operated sink creates an exposure mark; `authorized`, `rejected`, `not-occurred` do not.
- T-7.10-08 no content: entries and `rtk explain disclosure` contain no content and no secret value (scan for planted canary strings).
- T-7.10-09 visibility: a member who cannot see the object, and lacks `inspect:disclosure`, cannot read the entry; a holder of `inspect:disclosure` can.
- T-7.10-10 detail retention: after 90 days (simulated clock) sink identities and URLs are removed; object ID, path, recipient class, host-operated flag, and time remain; the exposure mark remains.
- T-7.10-11 burn rendering: burning a message that left via webhook W at 14:02 renders "Deleted from compliant copies. Already left via: webhook W at 14:02. That copy cannot be recalled." For a shared file identify the ended access without claiming deletion of all copies.
- T-7.10-12 message rendering: "This message has left the group via: …" lists link opens, webhook delivery time, bridge post time, and notify reports.
- T-7.10-13 exported-objects line: live vs historical counts are separate; expiry moves an item from live to historical, never removes it.
- T-7.10-14 broker restore (harness "broker restore × attempt journal × authority journal × disclosure ledger"): after restoring from an older backup, every disclosure intent and its state is reapplied from the journal before serving; with the journal lost the broker fails closed (no links, webhooks, bridge posts, notices).
- T-7.10-15 secret use: a secret use is recorded in the use ledger, not the disclosure ledger; a contained use is marked reveal-equivalent there.

## 8. Gated / unavailable in this build

| Item | Refusal / label |
|---|---|
| `long-term-confidential` without an approved hybrid suite | cannot create; `unsupported-requirement` |
| Device without the approved hybrid suite in a `long-term-confidential` space | cannot join; `unsupported-requirement:<id>` (§23.3 prohibited) |
| Experimental hybrid construction as a substitute | never used |
| A suite added by the library without the three approval conditions | not approved |
| S2 secrets in `long-term-confidential` without an approved hybrid HPKE mode | space refuses S2 secrets |
| Protection of already-captured ciphertext by upgrade | not provided; stated |
| Hybrid TLS against a broker holding inner MLS ciphertext | not provided; stated |
| Egress assurance "Independently observed" | not provided; never implied |
| Host-confidential without *k* independent witnesses | cannot be earned (guarantee unavailable; prohibited combination at configuration) |
| `kt-max-staleness` > 24 h or *k* < 2 | `bound-violated:⟨parameter⟩`; dependent guarantee unavailable |
| New admissions into host-confidential spaces while KT is `stale` | stopped; label shows condition |
| Byzantine-fault-tolerant ordering | not provided; equivocation is verified, not enforced (§18.5) |
| Broker update channel | does not exist |
| Release rollback without signed downgrade statement | refused |
| Projector leakage via quotes/summaries | not detectable; stated limit |
| Cross-space attachment dedup | excluded |
| MLS state in backups / MLS state restore | never |
| Partitioned-slice envelopes in backups | never (§23.3 prohibited) |
| Ledger completeness for copy-paste, screenshots, re-shared links | not recorded; "An empty ledger does not mean nothing was disclosed." |
| Security-protocol compositions (file-use instructions, attachment/archive encryption composition, KT integration, device admission) | evidence status `unreviewed` until an independent review is recorded; claims cannot carry an enforced label (§22.3) |
| Contradiction acknowledgment / growth-of-destinations confirmation via non-ceremony API | `ceremony-required` |
| Ledger intent when the independent journal is unreachable | `journal-unavailable` (no exposure made) |

## 9. Dependencies & adopted components

- **MLS**: RFC 9420 protocol, RFC 9750 architecture; **OpenMLS** (MIT) with its provider and HPKE (license to verify; may be MPL-2.0). Includes validation and key-lifecycle behavior, exporter (SFrame keying, §6.14), reinitialization, GroupContext extensions, epoch authenticator.
- **Ciphersuites**: X25519, Ed25519, AES-GCM, ChaCha20-Poly1305 (RFC 9420 registered); hybrid PQ KEM (classical + **ML-KEM**) per the IETF MLS post-quantum ciphersuite work — only once approved.
- **HPKE** (RFC 9180) for file-use instructions, envelopes and attachment/archive key wrapping; approved hybrid HPKE mode for `long-term-confidential` custodian envelopes.
- **Streaming AEAD**: STREAM-style construction as used by `age` (chunk index + final flag). [impl note] RustCrypto `aead::stream` (`StreamBE32`) or the `age` crate's STREAM, recorded in §22.4.
- **`age`** format (maintained implementation, e.g. `rage`/`age` crate) for link boxes.
- **Key transparency**: IETF **KEYTRANS** architecture, a reviewed construction including **VRF**-based indexing; witness co-signing over an established transparency-log witness protocol — **C2SP tlog-witness** (§25 A2).
- **Release transparency** and **operator statements**: an established transparency-log design with the same witnesses.
- **Oblivious HTTP** (RFC 9458) for KT lookups.
- **WebAuthn PRF** (webauthn-rs, MPL-2.0) for backup-key wrapping.
- **OPAQUE** (opaque-ke) for passphrase-based backup retrieval.
- **Argon2id** (RFC 9106) for passphrase wraps.
- **rustls** + aws-lc-rs/ring (hybrid TLS mentioned only as network-recorder protection).
- **HMAC-SHA-256 / HKDF** (attempt-journal commitments that carry `disclosure_ref`, §10.3).
- **zeroize**, **secrecy** for key material handling (epoch secrets, message keys, backup keys).
- **RustCrypto / dalek** primitives through the adopted libraries only.
- **Biscuit** (biscuit-auth) for capability tokens that may carry `project` / `inspect:disclosure` scoped rights (§4.10, §12).
- **CloudEvents / Standard Webhooks** payloads carry a disclosure-ledger ID (§17.3).
- **SQLite (rusqlite)** and **PostgreSQL (tokio-postgres)**; the independent journal store (PostgreSQL cluster with synchronous quorum commit or object store with conditional writes) for disclosure intents.

## 10. Cross-references

- §2 P2 (two inventories), P3 (equivocation detected not prevented), P8 (typed outcomes, `unknown`), P12 (write ledger before exposure, includes notifications), P13 (evidence survives like authority), P17 (bounds).
- §3.2 assurance vocabulary: "enforced-conditional" (§7.4), "verified" (equivocation), "unavailable".
- §3.4 four disclosure paths; host-operated classification; path 3 web clients; path 4 placement rules that declarations feed.
- §3.5 label inputs: roster provenance (input 2), KT freshness / release-trust independence / declared services (input 3), exposure marks and label history from the ledger (input 4); declared-destinations line, history line, exported-objects line.
- §3.8 operator statement logged in the release transparency log.
- §3.9 bounds: `kt-max-staleness`, witness *k* of *n*, Argon2id, passphrase entropy, backup retention *B*.
- §4.1 device certificate fields (client class, key custody, admitting device), custodian key in KT, device set in KT.
- §4.2 PRF wrap of backup key.
- §4.3 admission validation (KT check (b)), pre-send rule, `expansion: hold`, contradiction on failed admission.
- §4.5 rotation visibility; custodian-key rotation ends envelope openability (§7.4).
- §4.6 recovery: content recovery only from backup/archive/re-share; safe rejoin (no MLS state restore); org escrow label.
- §4.11 passphrase/OPAQUE labels; external-key role bindings recorded in KT; `policy-input-stale` when no fresh KT head.
- §5 Oblivious HTTP relay; §5.1 embedded broker label without witnesses; bundle KT-head high-water marks.
- §6.3 `attachments` body field; §6.10 no cross-space dedup; §6.11 membership locks (contradiction source); §6.14 calls (speech models declared; recordings ledgered; MLS exporter); §6.15 templates signed by release signers, `team` defaults.
- §7.11 S2 refusal, custodian classes, use ledger, partitioned slices and ordinals, sequenced budgets, secret relay.
- §8.1/§8.10 crypto-erasure conditions incl. archive wrapping key and backup key; burn cannot reach earlier backups/archives.
- §8.6 tombstones without authorization → `contradicted`.
- §9.2 receipts `link-redeemed`, `webhook-delivered`, `notice-sent`, `bridge-posted`.
- §10.3 attempt record with `disclosure_ref`; `journal-unavailable`; `args_commitment` mismatch → `contradicted`.
- §12.4 projection as a read grant; §12.5 delegates disclosure; §12.6 X2 for "Locally enforced", X1 unmediated paths; §12.9 consent high-water marks on restore.
- §13.4 link boxes (`age`); §13.9 KT non-enumeration, handles.
- §17.3 webhook delivery state machine mapping to ledger states; §17.4 gateways; §17.6 notify fixed schema and per-notice/digest ledger intents.
- §18.4 succession statement (broker-equivocation response); §18.5 Byzantine sequencers detected not prevented.
- §19 execution-evidence journal holds disclosure intents; broker restore fail-closed; backup retention.
- §20.1 ceremonies for contradiction acknowledgment and destination growth under hold.
- §21.1 `rtk explain disclosure|device|key|bound`; §21.2 harness scenarios listed in §7; §21.3 canonical scenario requires no secret value in any ledger entry.
- §22.3/§22.4/§22.6 adoption decisions and the review gate; §23.3 prohibited and label-reducing combinations; §23.4 `unsupported-requirement:<id>`, GroupContext requirements; §25 A2 witness supply.

## 11. Implementation notes

[impl note] All items below are suggestions.

**Crate placement.**
- `rtk-mls` (in the SDK core): thin, audited wrapper over `openmls` — profile registry (`Profile`, `ApprovedSuite` with the three approval predicates as data loaded from a signed, release-channel-delivered registry, default empty for hybrid), GroupContext extensions (profile, witness set, requirements), downgrade check on every commit/Welcome, reinit flow, epoch-authenticator export, key-deletion policy (configure OpenMLS to not retain past-epoch secrets; `max_past_epochs = 0` where application semantics allow, and explicit zeroization of decrypted message keys).
- `rtk-kt` (client) and `rtk-kt-log` (identity-authority service): trait `KtLog { lookup(vrf_input) -> (entry, inclusion_proof, head); consistency(old, new) }`, `WitnessPolicy::count_independent(head, witness_set, operator_registry) -> usize` as a pure function in the deterministic core, `KtFreshness` evaluator against injected clock. Direct-to-witness HTTPS client that never routes through the broker connection. Self-monitor task that diffs the principal's own KT entry against the locally known device/controller/binding set.
- `rtk-witness` (binary): C2SP tlog-witness co-signer with durable, rollback-protected last-head state (SQLite with a monotonic counter).
- `rtk-release`: threshold-signature verification against the installer-pinned root, release-log inclusion + witness co-signature verification, monotonic installed-version store, downgrade-statement handling; shared transparency-log verification code with `rtk-kt`.
- `rtk-core` (deterministic decision domain, §15.4): `VerificationState` machine (per space and per pair), `ContradictionEvidence` classification and attribution, `DeclarationFreshness`, `egress-expansion` gating, `LedgerEntryState` transitions, archive eligibility predicate, label-input derivation from ledger entries (exposure marks). All take injected clock/randomness so the harness can replay them.
- `rtk-egress`: egress-declaration schema (canonical encoding, signing, org co-signing), room-indicator renderer (text in the CLI with exact wording; structured JSON for the API), approved-destination list evaluation.
- `rtk-blob`: attachment STREAM encryption/decryption, chunk upload/download, ciphertext hash verification; broker side enforces §3.22 and stores opaque chunks keyed per space (no content-addressed cross-space keys).
- `rtk-archive`: per-message key generation, HPKE wrap to archive-epoch key, custodian-side compliant deletion, epoch rotation job.
- `rtk-backup`: backup assembly with an allow-list of content types (so new state types are excluded by default), wrap layers (recovery key, PRF, passphrase/OPAQUE), restore that refuses to import any MLS state.
- `rtk-ledger`: disclosure ledger on the endpoint (sealed control messages) plus broker-side annotations; the single journal append of intent + attempt record lives in the shared `rtk-journal` crate with the attempt journal (§10.3, §19).

**Where risk and complexity live.**
1. **KT construction availability.** A reviewed Rust KEYTRANS implementation with VRF indexing may not exist. Keep KT behind a trait with evidence status `unreviewed` until a §22.4 record exists; without it, host-confidential cannot be claimed (correct, honest failure). Do not hand-roll a VRF; adopt one (e.g. ECVRF per RFC 9381) inside the adopted construction.
2. **Independence counting** is security-critical and must be a pure, exhaustively tested function: operator equality after affiliate normalization (§25 A2 "affiliates under common control counted once"), exclusion of host operator, identity-authority operator, and host-as-release-signer.
3. **Stale vs contradicted at admission.** [ambiguity] §4.3 says a failed check (b) rejects the commit and makes the space `contradicted`; §7.6 says network isolation produces `stale` and messaging continues. Recommended reconciliation for owner confirmation: committers refuse to create an add-commit without a fresh head (so honest stale states produce no commit); a receiving endpoint whose own KT view is stale holds the add-commit pending and shows `stale` rather than rejecting, and rejects (→ `contradicted`) only when a fresh head shows the device absent or the proof invalid. This keeps "network isolation produces `stale`, never `verified`" and avoids converting a DoS into a fork.
4. **Write-before-effect atomicity.** The intent and the attempt record must be one conditional append in the independent journal; implement as a single journal record type containing both, with the ledger ID derived deterministically (e.g. hash of attempt ID) so the mutual reference needs no second write.
5. **Fork response orchestration.** Reinit with "members who agree on a checkpoint" needs a protocol for collecting signed checkpoint agreements; reuse the succession-statement quorum machinery (§18.4). Evidence preservation should write both conflicting artifacts to an append-only local evidence store that survives restarts and is exportable via `rtk explain`.
6. **Downgrade protection** must be checked on commits, Welcomes, external commits, and reinit proposals; easy to miss one path.
7. **Archive crypto-erasure** depends on destroying every copy of an epoch key, including custodian backups; ensure custodians never back up archive-epoch keys unless declared.
8. **Declaration sequencing gate.** The "wait until sequenced before first byte to the new destination" rule spans webhook, bridge, notify, link, projection, and gateway code paths; enforce it in one egress gate component rather than per feature.
9. **Ledger detail retention** is a scheduled mutation of an append-only structure; implement as a redaction overlay (tombstone the detail fields) under the sequencer's fence, never as deletion of entries, and keep exposure-mark derivation independent of the redacted fields.
10. **Testing.** Most §7 behaviors are adversarial; put them in the deterministic harness with a scriptable malicious broker (equivocation, gossip split view, witness blocking) and a fake witness set with configurable operators; run the whole-path versions against both storage backends.
