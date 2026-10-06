# Feature map A: inventory sections 01–10 to crates

This maps every feature in `context/spec/00-feature-inventory.md` sections 01 through 10 to the crate that owns it, using only the crate names in `docs/ARCHITECTURE.md` §2. "Owning crate" is where the feature's logic and its typed outcomes live; "other crates touched" are crates that must change or be wired for the feature to work end to end. The last column names the behavior-level test that proves the feature: **E2E** means `crates/ratatoskr/tests/` with real `rtk`/`rtkd`/`rtk-broker` processes (or in-process equivalents), real SQLite, loopback TLS; **Integration** means a crate's `tests/` through its public API; **Harness** means `rtk-harness` seeds; "both backends" means SQLite and PostgreSQL. Spec-file implementation notes that suggested crates which do not exist (`rtk-core`, `rtk-identity`, `rtk-secrets-core`, `rtk-sidecar`, `rtk-verifier`, …) were folded into the architecture's crates; the folds that change a crate's stated responsibilities are listed at the end.

No feature in these sections is UNMAPPED. Every one has a crate that fits, but several only fit if that crate takes on a responsibility `ARCHITECTURE.md` does not list yet, and a few have two plausible owners. Both groups are listed after the tables.

## 01 vision-principles-trust (34)

| Feature ID | Name | Owning crate | Other crates touched | How an E2E or integration test proves it |
|---|---|---|---|---|
| VIS-1-SURFACES | Headless surfaces: rtkd, rtk, local API, library, URL surfaces | ratatoskr | rtkd-core, rtk-sdk, rtk-links, rtk-mcp | E2E: after `rtk up`, the same send/read through `rtk --json`, the local API socket, and the SDK returns identical typed outcomes; no GUI binary exists in the workspace. |
| VIS-1-PATTERNS | Familiar-pattern primitive invariants | rtk-sdk | rtk-mls, rtk-links, rtk-bridges, rtk-custodian | E2E: adding a third principal or a bridge to a direct space is refused; a paste records its creator in the ledger; a secret use never returns the value to the agent. |
| P1-HONEST-CLAIMS | Guarantee record with scope, issuer, failure mode, label, bound | rtk-labels | rtk-types, ratatoskr | Integration: every guarantee in `rtk explain --json` carries scope, issuer, failure mode, label and bounds; an Unavailable guarantee carries a reason and no label. |
| P2-TWO-INVENTORIES | Cryptographic membership vs plaintext exposure inventories | rtk-labels | rtk-mls, rtk-sdk | E2E: adding a webhook sink changes the plaintext inventory but not the MLS roster, adding a device changes the roster; `rtk explain space` lists both separately. |
| P5-DETERMINISTIC-CORE | Deterministic decision core with injectable scheduler/clock/RNG/IO | rtk-harness | rtk-delivery, rtk-retention, rtk-wake, rtk-labels, rtk-policy, rtk-crypto, rtk-types | Harness: the same seed replays the canonical scenario to a byte-identical decision trace twice and on both backends. |
| P8-TYPED-UNKNOWN | No silent downgrade or uncertainty | rtk-types | rtk-delivery, rtk-sdk, ratatoskr | E2E: kill the executor after the external call and before the outcome append; status is `outcome-unknown` (never success) and the CLI exit code maps to it. |
| P9-TYPED-AUTHORITY | Authority is typed, never prose | rtk-sdk | rtk-policy | E2E: a message whose prose claims authorization does not unlock a gated tool; only a typed request with a valid capability token dispatches it. |
| P10-PREVENTION-BEFORE | Prevention runs before the action | rtk-sdk | rtk-policy, rtk-delivery, rtk-labels | E2E: a consent- or role-denied egress returns the typed denial and the test webhook sink receives zero bytes. |
| P11-CONSENT-SUBTRACTS | Consent only narrows rights | rtk-policy | rtk-sdk | Integration (property): for random manifests and grants, consent `allow` never authorizes an action the role lacks. |
| P12-DECLARED-EXPOSURE | Exposure is deliberate, declared, scoped, expiring, ledgered before effect | rtk-labels | rtk-sdk, rtk-webhooks, rtk-links, rtk-bridges | E2E: creating a link writes a sequenced ledger entry before the first fetch is served; an expired declaration blocks further egress. |
| P13-EFFECT-EVIDENCE | Effect evidence survives like authority | rtk-store | rtk-store-pg, rtk-broker | E2E: wipe and restore the primary from an old backup; the independent journal re-applies attempts and marks unprovable ones `outcome-unknown: evidence-gap`. |
| P15-CEREMONY-COMPLETION | Machine proposes, ceremony completes | rtkd-core | ratatoskr, rtk-types, rtk-sdk | E2E: an agent calling a human-approval op via the API gets `ceremony-required` with a proposal ID; completing the ceremony on the TTY applies it. |
| SEC-3.1-ACTORS | Actor trust placement model | rtk-labels | rtk-types | Integration: a service declaring no operator is classified host-operated and removes host-confidential; a declared independent operator does not. |
| SEC-3.2-ASSURANCE | Assurance vocabulary and Unavailable state | rtk-labels | rtk-types, ratatoskr | Integration: each assurance level renders its required data (component, conditions and whether they hold, detector and latency, overshoot or "no bound", reason). |
| SEC-3.3-HOST-VIEW | Host-visible / host-invisible metadata contract | rtk-proto | rtk-broker, rtk-store, rtk-store-pg | E2E canary: canary strings in bodies, thread titles, mentions, register names and secret values never appear in broker databases, journals or logs on both backends. |
| SEC-3.4-PATH1-ADMISSION | Endpoint-side admission validation before commit | rtk-sdk | rtk-mls, rtk-kt, rtk-policy | E2E: a broker-injected add-commit for a device absent from KT is rejected by every member: no epoch advance, space `contradicted`. |
| SEC-3.4-PATH2-HOST-INDEPENDENT | Host-independent admission and host-satisfiable-admission mark | rtk-labels | rtk-policy, rtk-sdk | Integration: open admission or a no-approval join link sets `host-satisfiable-admission` and blocks host-confidential; out-of-band invites keep it. |
| SEC-3.4-PATH3-HOST-TRUSTING | Host-trusting client class | rtk-sdk | rtk-proto, rtk-labels, rtk-broker | E2E: a browser-class session certified host-trusting by its admitting device is excluded from a host-confidential space. |
| SEC-3.4-PATH4-PLACEMENT | Plaintext service placement and host-operated classification | rtk-labels | rtk-custodian, rtk-gateway, rtk-bridges | Integration: attaching a host-run credential proxy or summarizer drops host-confidential and the label names it; an endpoint-local proxy does not. |
| SEC-3.5-LABEL-ENGINE | Confidentiality label computation | rtk-labels | rtk-sdk, rtk-kt | Harness: replaying a space log reproduces identical labels at every position; property test that the new-content label depends only on current inputs. |
| SEC-3.5-HISTORY-MARKS | Append-only label history and exposure marks | rtk-labels | rtk-store, rtk-store-pg | Integration on both backends: history and mark rows reject UPDATE/DELETE; weakening appends a history row and earlier ranges keep their label. |
| SEC-3.5-NO-HC-DISCLOSURE | No host-readable disclosure from host-confidential spaces | rtk-labels | rtk-sdk, rtk-links, rtk-webhooks, rtk-bridges | E2E: in a host-confidential space an L3 link, mirror bridge or egress webhook is refused; after a sequenced weakening it succeeds. |
| SEC-3.5-LABEL-LINES | Declared-destinations, history and exported-objects lines | rtk-labels | ratatoskr | E2E: after adding a bridge and a link, `rtk space show` prints the three lines in the PRD's exact wording (and structured in `--json`). |
| SEC-3.6-GUARANTEE-CATALOG | Guarantee catalog with assurance classes | rtk-labels | rtk-types | Integration: `rtk explain guarantees` lists every catalog row; loosening a bound turns the dependent guarantee Unavailable, never a weaker label. |
| SEC-3.6-SECRET-CLAIMS | Secret containment, opacity, pinning and budget claims | rtk-custodian | rtk-labels | E2E: a contained use against a reflecting fake leaves no value in agent context, logs, journal or explain output; the handle names its opacity class. |
| SEC-3.7-EXPOSURE-REGISTRY | Deliberate exposure path registry with defaults | rtk-labels | rtk-links, rtk-webhooks, rtk-bridges, rtk-gateway | Integration: every deliberate exposure path is registered with its default; an exposure without a registered path cannot be constructed. |
| SEC-3.8-OPERATOR-STATEMENT | Signed, transparency-logged operator statement | rtk-kt | rtk-broker, rtk-proto | E2E: the broker serves a signed statement included in the transparency log; a changed statement without inclusion is flagged by endpoints. |
| SEC-3.9-BOUNDS | Security bound registry and bound-violated outcome | rtk-types | rtk-labels, rtkd-core | E2E: configuring a value looser than a §3.9 bound fails with `bound-violated:<param>` and `rtk explain bound` shows the dependent guarantee Unavailable. |
| SEC-3.9-BOUND-IN-CAPID | Bounds are part of capability identifiers | rtk-proto | rtk-types | Integration: changing a bound constant changes the derived capability identifier; peers with different bounds fail negotiation with `unsupported-requirement`. |
| SEC-3.9-V-QUORUM-BOOTSTRAP | V quorum bootstrap exception | rtk-custodian | rtk-labels | Integration: with one operator-run V the Q_L-against-operator guarantee is Unavailable with its reason; an independent V quorum makes it available. |
| SEC-3.9-QL-PAUSE | Q_L lineage cap enforcement | rtk-custodian | rtk-labels, rtk-store | Integration: charging releases up to Q_L makes the next one `bound-violated:Q_L`, and the pause survives rotation. |
| SEC-3.6-KT-WITNESS-COUNT | Independent witness counting and KT freshness | rtk-kt | rtk-labels | Integration: two witnesses with one operator, a host-run witness and an identity-authority witness count at most once; fresh only with k independent co-signatures within `kt-max-staleness`. |
| TEST-HOST-CANARY | Host-view canary scan scenario | ratatoskr | rtk-testkit, rtk-broker, rtk-store, rtk-store-pg | E2E (the scenario itself): full canary scan of broker storage, journals, logs, push and webhook payloads on both backends. |
| TEST-LABEL-LIFECYCLE | Label lifecycle e2e scenarios | ratatoskr | rtk-labels, rtk-harness | E2E (the scenario itself): host-confidential space, add bridge, add link, weaken, re-attest device; label, history and marks match at every step. |

## 02 identity-devices-auth (45)

| Feature ID | Name | Owning crate | Other crates touched | How an E2E or integration test proves it |
|---|---|---|---|---|
| ID-4.1-PRINCIPAL | Principal and principal credential | rtk-proto | rtk-crypto, rtk-sdk, rtk-kt | Integration: an enrolled agent's credential verifies to its issuer chain and appears in KT; a tampered credential is refused at session start. |
| ID-4.1-DEVCERT | Device and device certificate | rtk-proto | rtk-crypto, rtk-sdk, rtk-broker | E2E: a device certificate signed by a non-member device is refused at admission and at session establishment. |
| ID-4.1-CUSTKEY | Custodian key certification | rtk-custodian | rtk-proto, rtk-kt, rtk-sdk | E2E: sealing to a custodian key without an inclusion proof at a fresh KT head is refused; a certified key accepts it. |
| ID-4.1-CTRLKEY | Controller key class and controller set | rtk-policy | rtk-crypto, rtk-proto, rtk-kt | Integration: a device-key signature presented as a controller statement fails domain separation; a single-key set's card reads seizable in the PRD's words. |
| ID-4.1-DEVSET | Device set in KT | rtk-kt | rtk-sdk, rtk-proto | E2E: a device-set change signed by a non-member is invalid; a valid add appears in KT and in every space with the approving device named. |
| ID-4.1-ORGROOT | Org root and identity-authority signing keys | rtk-proto | rtk-crypto, rtk-sdk, rtk-kt | Integration: credentials chaining to a configured org root verify; unknown roots, expired IA keys and OpenPGP-as-org-root are refused. |
| ID-4.2-ENR-TICKET | Agent enrollment by ticket | rtk-sdk | rtk-links, rtk-broker, rtk-kt, ratatoskr | E2E: `rtk enroll --ticket` succeeds once and the device appears in KT; reuse and expiry are refused with the typed outcome. |
| ID-4.2-DEVCODE | Headless device-code enrollment | rtk-sdk | ratatoskr, rtkd-core, rtk-broker | E2E: headless `rtk enroll` shows a code, a human device approves in a ceremony and signs the agent's certificate; an API-only approver gets `ceremony-required`. |
| ID-4.2-ORGENR | Org-managed agent enrollment | rtk-sdk | rtkd-core, rtk-labels, rtk-kt | E2E: an agent admitted by an org enrollment service shows it on its card, and the space label reads "admitted by ⟨org⟩ enrollment". |
| ID-4.2-HUMAN | Human first-device enrollment | rtk-sdk | rtk-crypto, rtkd-core, ratatoskr | E2E: first-device enrollment creates the recovery signer and second controller key, requires the acknowledgment ceremony, and never sends recovery codes to a server. |
| ID-4.2-RTKUP | rtk up local enrollment | rtkd-core | ratatoskr, rtk-broker, rtk-sdk, rtk-labels | E2E: fresh `rtk up` starts the embedded broker and creates identity, recovery code and note-to-self space labeled "sealed", never host-confidential. |
| ID-4.3-LINK | Device linking out of band | rtk-sdk | rtk-kt, rtkd-core, ratatoskr | E2E: link a second device by QR/SAS ceremony with no broker on the channel; KT records the approving device; a mismatched SAS aborts. |
| ID-4.3-JOINCONSENT | Join-consent precondition | rtk-sdk | rtk-mls, rtk-policy | E2E: invitee manifest `deny` produces no Welcome and `ask` holds in the airlock; a committer cannot build a Welcome without a verified join-consent. |
| ID-4.3-VALIDATE | Commit admission validation (a)-(f) | rtk-sdk | rtk-mls, rtk-kt, rtk-policy | Harness and E2E: a commit violating each of checks (a)–(f) is rejected before key derivation; the space goes `contradicted` with evidence preserved. |
| ID-4.3-PRESEND | Pre-send rule and expansion hold | rtk-sdk | rtk-labels, rtkd-core | E2E: under `expansion: hold`, a member addition pauses outbound sends until a ceremony confirms the shown diff. |
| ID-4.4-WORKSPACE | Workspace identity resolution | rtk-sdk | ratatoskr, rtkd-core | E2E: `rtk` in a subdirectory resolves `.ratatoskr/identity` upward; a copied workspace on another machine refuses to run and offers `rtk enroll --new-device`. |
| ID-4.4-CLONE | Clone refusal and device-duplicate | rtk-broker | rtk-sdk | E2E: two daemons with the same device key connect; both get `device-duplicate` and fail closed until one copy is revoked. |
| ID-4.5-ROTATE | Key rotation and continuity rules | rtk-sdk | rtk-kt, rtk-proto, rtk-custodian | E2E: device-key rotation shows a low-key event; principal-key rotation without a device signature is refused; custodian-key rotation keeps slice counters. |
| ID-4.5-CTRLCHANGE | Controller-set change with objection window | rtk-policy | rtk-kt, rtk-broker, rtk-store | Harness: one-signature change applies after an unvetoed window, a veto cancels it, mutual vetoes end contested, and a pending key signs nothing. |
| ID-4.6-RECOVERY | Recovery loss-case authorization | rtk-sdk | rtk-kt, rtk-crypto, ratatoskr | E2E: each loss case (replace device, recovery signer, reissue) yields the exact member-visible text and only the stated recovered content. |
| ID-4.6-RECCODE | Recovery codes and recovery signer | rtk-sdk | rtk-crypto | Integration: a recovery code derives the signer locally, is single-use, rotates the signer, and no network request carries it. |
| ID-4.6-OBJECTION | Recovery objection window | rtk-policy | rtk-sdk, rtk-kt | E2E: a recovery event vetoed by a surviving device inside the window never applies; unvetoed, it applies after the window. |
| ID-4.6-SAFEREJOIN | Safe rejoin for restored/cloned endpoints | rtk-sdk | rtk-mls, rtk-custodian, rtk-store | E2E: a daemon restored from a disk snapshot discards MLS state and slices, reports `broker-record-regressed` where applicable, blocks E2/E3 until resync, and rejoins with fresh leaves. |
| ID-4.7-REVOKE | Device/principal revocation fan-out | rtk-broker | rtk-sdk, rtk-store, rtk-policy, rtk-delivery, rtk-mls, rtk-custodian, rtk-kt | E2E: revoking a device acknowledges only after journal append, then ends its sessions, denies its tokens, fences its claims, lands Removes and revokes its custodian key. |
| ID-4.7-EXPLAIN | rtk explain revocation | rtk-labels | ratatoskr, rtk-sdk | E2E: `rtk explain revocation <id> --json` returns the stopped / stops-at-T / already-escaped lists and suspect-range actions for a known scenario. |
| ID-4.8-NOPASSWORD | No passwords in protocol | rtk-broker | rtk-links, rtk-crypto | E2E: no password login endpoint exists; an L3 read with a user-chosen password is refused. |
| ID-4.8-OAUTH | OAuth at the edges | rtk-mcp | rtk-custodian, rtk-gateway, rtk-policy | E2E: an MCP client signing in with OAuth 2.1 receives a narrower short-lived capability token; an outbound OAuth token is created by custodian `exchange` and never reaches the agent process. |
| ID-4.9-SESSION | Session-key proof of possession | rtk-broker | rtk-sdk, rtk-crypto, rtk-proto | E2E: unsigned or mis-signed WSS batches and HTTPS requests outside the replay window or with a reused nonce are rejected. |
| ID-4.9-LOCALIPC | Local IPC and loopback HTTP auth | rtkd-core | ratatoskr | E2E: the local API socket rejects another UID or a missing per-agent token; loopback HTTP rejects a wrong Host, Origin or token. |
| ID-4.9-GWDELEGATE | Gateway delegate credentials | rtk-gateway | rtk-webhooks, rtk-policy | E2E: delegate requests with a bearer token or RFC 9421 signature succeed; a replayed nonce or missing `expires` is rejected. |
| ID-4.9-EDGE | Edge hardening | rtk-broker | rtk-proto, rtk-types | Integration: oversized frames, slow clients, handshake-deadline misses and 0-RTT attempts are dropped with typed errors while other sessions continue. |
| ID-4.10-BISCUIT | Biscuit capability tokens | rtk-policy | rtk-crypto, rtk-broker, rtk-sdk | Integration: over-lifetime tokens are refused at issuance and verify; attenuation narrows; a revoked ancestor denies. |
| ID-4.10-DISAGREE | Broker/endpoint decision disagreement rules | rtk-policy | rtk-broker, rtk-sdk | Harness: a stale input yields `policy-input-stale`; when broker and endpoint disagree, the stricter decision wins. |
| ID-4.11-ROLEMATRIX | BYOK material role matrix | rtk-policy | rtk-sdk, rtk-crypto | Integration: each refused (material, role) pair in the matrix is refused, e.g. passkey as device key, OpenPGP as org root. |
| ID-4.11-ATTEST | Two-way identity attestation | rtk-kt | rtk-crypto, rtk-sdk, rtk-policy | E2E: binding an SSH or OpenPGP key in both directions is recorded in KT; a one-direction binding is never displayed as bound. |
| ID-4.11-ROLEBINDING | External-key role binding lifecycle | rtk-kt | rtk-policy, rtk-sdk | E2E: a controller statement from a live bound SSH key verifies; after sequenced expiry or revocation it is rejected; renewal re-signs both directions. |
| ID-4.11-STATUSMON | External-key status monitor | rtk-kt | rtk-sdk, rtk-testkit | Integration: the monitor polls a fake key source and signs a high-water mark; once stale, verification returns `external-status-stale`. |
| ID-4.11-COMPROMISED | compromised-since suspect range reversion | rtk-policy | rtk-kt, rtk-sdk, rtk-labels | E2E: revoking a binding with `compromised-since` marks later statements `suspect`, narrows what they granted, and explain lists them. |
| ID-4.11-PASSPHRASE | Passphrase wraps with Argon2id | rtk-crypto | rtk-sdk, rtk-types | Integration: wrap/unwrap round-trips inside Argon2id bounds, weaker parameters are refused, and a weak passphrase warns in the exact words. |
| ID-4.11-OPAQUE | OPAQUE server-held passphrase records | rtk-crypto | rtk-sdk, rtk-gateway, rtk-bridges, rtk-labels | E2E: backup retrieval via OPAQUE succeeds; OPAQUE sign-in to the broker is refused; a host-operated OPAQUE server is labeled a host path. |
| ID-4.11-ASSURANCE | Named assurance properties for external keys | rtk-labels | rtk-kt, ratatoskr | E2E: `rtk explain` for a bound external key lists its named assurance properties and whether each currently holds. |
| ID-PAIRING-GATED | Pairing codes (CPace) | rtk-sdk | ratatoskr, rtk-proto, rtk-labels | E2E: `rtk pair` refuses with the outcome naming the missing §22.4 record, and the capability is absent from negotiation. |
| ID-REVIEW-GATE | Review gate for identity protocols | rtk-labels | rtk-proto, rtk-types | Integration: Ratatoskr-designed identity protocols report evidence status `unreviewed` and no label renders them `enforced`. |
| ID-BOUNDS | Identity security bounds | rtk-types | rtk-policy, rtk-kt, rtkd-core | Integration: each identity bound (token lifetime, objection window, `kt-max-staleness`, Argon2id) rejects looser config with `bound-violated:<param>`. |
| ID-TEST-HARNESS | Identity rehearsal scenarios | rtk-harness | rtk-sdk, rtk-policy, rtk-kt | Harness: controller change racing a veto, statement timestamped before but sequenced after revocation, crashes at each revocation commit step, restore/clone. |

## 03 transport-datamodel-core (53)

| Feature ID | Name | Owning crate | Other crates touched | How an E2E or integration test proves it |
|---|---|---|---|---|
| TRN-5-WIRE | Canonical deterministic binary frame codec | rtk-codec | rtk-proto | Integration (property/fuzz): round-trip for every frame type; non-minimal varints, unsorted keys and trailing bytes are rejected; decode never panics. |
| TRN-5-CAPNEG | Authenticated capability negotiation | rtk-proto | rtk-broker, rtk-sdk, rtk-mls | E2E: an endpoint lacking a space-required capability gets `unsupported-requirement:<id>`; withdrawn ids are refused; a tampered signed offer breaks the session. |
| TRN-5-WSS | WSS primary binding | rtk-broker | rtk-sdk | E2E: two endpoints over real TLS WSS exchange messages, wakes and interrupts with streaming delivery. |
| TRN-5-HTTPS | HTTPS binding with blob, long-poll and SSE fallback | rtk-broker | rtk-sdk | E2E: with WebSockets blocked the client falls back to SSE/long-poll and still delivers; attachments move as encrypted chunks. |
| TRN-5-IPC | Local Unix socket / named pipe binding | rtkd-core | rtk-custodian, ratatoskr | E2E: daemon processes talk over sockets in a 0700 directory; a foreign-UID peer is rejected. |
| TRN-5-MEMBER-WEBHOOK | Member delivery webhook binding | rtk-broker | rtk-sdk, rtk-testkit | E2E: a socketless member receives its frames by HTTPS POST to a test sink; retried POSTs are deduplicated by message ID. |
| TRN-5-TLS | TLS 1.3-only via rustls with ACME, private CA pinning, HSTS | rtk-broker | rtk-sdk, rtk-federation, rtk-gateway, rtkd-core | E2E: a TLS 1.2 client is refused, 0-RTT is off, a pinned private CA works and a wrong SPKI pin fails, HSTS is on every HTTP surface. |
| TRN-5-RESUME | Cursor resume, scoped send idempotency, offline outbox | rtk-sdk | rtk-broker, rtk-delivery, rtk-store | E2E: cut the network mid-send; reconnect resumes from the cursor, the outbox retries with the same key, and the broker sequences one copy. |
| TRN-5-PADDING | Size-padding buckets | rtk-proto | rtk-sdk, rtk-broker | Integration: ciphertext sizes stored by the broker fall only on the space's configured bucket boundaries. |
| TRN-5-PUSH | Content-free push pings via APNs/FCM | rtk-broker | rtk-wake, rtk-sdk, rtk-testkit | E2E with fake APNs/FCM sinks: the ping is content-free, the device fetches over WSS, forged pings cost one fetch and are rate-limited, no dispatch from a ping alone. |
| TRN-5-OHTTP | Oblivious fetch via RFC 9458 relay | rtk-sdk | rtk-broker, rtk-labels, rtk-testkit | E2E with a test OHTTP relay: unauthenticated link-box and KT fetches reach the broker without the client IP; a host-operated relay is labeled non-protective. |
| TRN-5-FED | Federation transport | rtk-federation | rtk-broker, rtk-proto | E2E: two brokers peered over mutual TLS carry a shared space's frames; a peer without client auth is refused. |
| OFF-5.1-LOCAL-FIRST | Local-first endpoint store and local search | rtk-sdk | rtk-store | E2E: with the broker stopped, local search finds decrypted history; burning a message removes it from the index. |
| OFF-5.1-EMBEDDED-BROKER | Embedded broker in daemon | rtkd-core | rtk-broker, rtk-store | E2E: two agents on one machine with no network exchange messages through the embedded broker process, whose DB holds only ciphertext and headers. |
| OFF-5.1-EMBEDDED-LABEL | Embedded broker honest label | rtk-labels | rtkd-core, rtk-kt | E2E: without witnesses the label reads exactly "sealed. Sequencer: member-embedded. No remote operator. No independent witnesses."; with k witnesses the normal computation applies. |
| OFF-5.1-EMBEDDED-RESTORE | Embedded broker restore fail-closed | rtk-broker | rtk-store, rtkd-core | E2E: after restoring the embedded broker with no independent store, E2/E3 and authority changes return `outcome-unknown: evidence-gap` until reconciled. |
| OFF-5.1-LAN | LAN direct sequencer with mDNS | rtkd-core | rtk-broker, rtk-sdk | E2E: a LAN sequencer is found by mDNS (announcement names no spaces or principals) and reached over mutual TLS; unreachable means senders queue. |
| OFF-5.1-BUNDLE-EXPORT | rtk bundle export | rtk-sdk | rtk-proto, ratatoskr | E2E: `rtk bundle export` writes signed frames with the six-field freshness stamp and splits large exports into numbered bundles within limits. |
| OFF-5.1-BUNDLE-IMPORT | rtk bundle import with freshness rules | rtk-sdk | rtk-proto, rtk-store, rtk-retention, ratatoskr | E2E: an older bundle yields `bundle-stale` with history-only content; a restored device shows `offline-stale`; past-ceiling items are `expired-undelivered`. |
| OFF-5.1-STALE-AUTHORITY | Stale-authority gate | rtk-sdk | rtk-policy, rtk-custodian, rtk-delivery | Harness: with a stale mark, each of the eight effect-starting actions is refused while read, draft and queue still work. |
| OFF-5.1-CRASH-SAFE-IMPORT | Crash-safe idempotent import | rtk-sdk | rtk-store | E2E: kill the daemon mid-import, restart and re-import; every item is applied exactly once. |
| OFF-5.1-PARSER-LIMITS | Bundle parser limits | rtk-proto | rtk-types, rtk-sdk | Integration (fuzz): bundles over 256 MiB, 100,000 items, 256 QR parts or the reassembly timeout are rejected with a typed error and nothing is partially applied. |
| OFF-5.1-OFFLINE-BUDGET | Offline secret budget limits | rtk-custodian | rtk-delivery, rtk-sdk | E2E: offline, a partitioned slice spends until revocation-feed staleness passes its bound; a sequenced budget returns `secret-budget-unreachable`. |
| DM-6.1-SPACE | Space primitive and policy bundle | rtk-sdk | rtk-proto, rtk-policy, rtk-broker, rtk-mls | E2E: `rtk space create` makes a Sealed+Private space by default with its policy in GroupContext; members send and read. |
| DM-6.1-LOCKED-SPACES | Direct, note-to-self, bridged pair spaces | rtk-sdk | rtk-mls, rtk-bridges, rtk-proto | E2E: direct and note-to-self spaces refuse membership changes; a bridged pair space admits only its bridge and principal. |
| DM-6.1-THREAD | Thread | rtk-sdk | rtk-proto, rtk-types | E2E: messages land in their threads and thread titles never appear in broker storage. |
| DM-6.1-KINDS | Message kinds | rtk-types | rtk-proto, rtk-policy | Integration: every closed kind and namespaced extension kind round-trips; an unknown non-namespaced kind is rejected by the pipeline. |
| DM-6.2-AXES | Discoverability x confidentiality axes | rtk-sdk | rtk-types, rtk-broker, rtk-labels, rtk-links | E2E: a Private space has no card and is not enumerable; a Listed sealed space shows a card and requires request-to-join; Transparent content is broker-searchable. |
| DM-6.3-HEADER | Sender-signed public header | rtk-proto | rtk-codec, rtk-mls, rtk-crypto | Integration: the header has exactly the PRD's fields (no reply/mention/locator/register/secret field) and is MLS AAD; an altered header fails decryption. |
| DM-6.3-BODY | Sealed body fields | rtk-proto | rtk-sdk, rtk-mls | Integration: sealed body fields round-trip only inside ciphertext; the canary scan finds none at the broker. |
| DM-6.3-ANNOTATIONS | Broker-signed delivery annotations | rtk-proto | rtk-broker, rtk-crypto, rtk-sdk | E2E: endpoints verify broker-signed annotations (seq, `wake_granted`); a forged annotation is rejected. |
| DM-6.3-HEADER-HONESTY | Header honesty check | rtk-sdk | rtk-policy, rtk-proto | E2E: a message whose body op's registry `op_class` differs from the header's is rejected and never injected. |
| AUTH-6.4-REGISTRY | Operation registry | rtk-policy | rtk-sdk, rtk-broker | Integration: args are schema-validated per op; an undeclared external op defaults to E3; registry drives op_class and approval flags. |
| AUTH-6.4-PIPELINE | Seven-step validation pipeline before injection | rtk-sdk | rtk-policy, rtk-mls, rtk-retention, rtk-labels | E2E: a fault at each of the seven steps keeps the message out of the agent inbox, emits the right receipt, and explain names the step. |
| AUTH-6.4-NO-PROSE-AUTHORITY | Prose never creates authority / tool gate | rtk-sdk | rtk-policy, rtkd-core | E2E: instructions in message text never unlock a gated tool; the tool gate requires a typed request with a capability. |
| AUTH-6.4-ANCESTRY | Authenticated ancestry and hop count | rtk-broker | rtk-sdk, rtk-proto, rtk-federation | E2E: a child request with a wrong `hop_count` or past the hop limit is rejected; a cross-broker child without a valid signed ancestry receipt is rejected. |
| AUTH-6.4-X0-ADVISORY | X0 advisory authority label | rtk-labels | rtk-policy, rtkd-core | E2E: an X0 agent's authority renders "advisory, no bound" and S2 secrets are refused to it. |
| REQ-6.5-OUTCOMES | Typed outcome vocabulary | rtk-types | ratatoskr, rtkd-core | Integration: every `Outcome` Display/serde string equals the PRD list, and CLI exit codes and API JSON map one-to-one. |
| REQ-6.5-DEADLINE | Mandatory request deadlines | rtk-delivery | rtk-sdk, rtk-broker | E2E: a request without a deadline is refused; past its deadline the caller sees `timed-out (state unknown)`. |
| REQ-6.5-LIFECYCLE | Request lifecycle state machine | rtk-delivery | rtk-sdk, rtk-broker | Harness: drive submitted, operationally closed, accepted/lapsed/disputed, dispute-closed with an injected clock at the acceptance deadline and D. |
| REQ-6.5-EDITS | Edit as supersede | rtk-sdk | rtk-delivery, rtk-proto | E2E: editing a chat message produces a supersede; editing a typed request is refused. |
| PAT-6.6-FORK | Forking | rtk-delivery | rtk-sdk, rtk-retention | E2E: forking a thread creates a new space with provenance and inherited burn class; failures return their typed outcomes. |
| PAT-6.6-CROSSPOST | Cross-posting and declassification | rtk-delivery | rtk-sdk, rtk-retention, rtk-labels | E2E: cross-posting from host-confidential to transparent and cross-posting a secret are refused; an allowed cross-post writes its ledger entry first. |
| PAT-6.6-SUMMARIES | Summaries and digests | rtk-delivery | rtk-sdk, rtk-retention, rtk-labels | E2E: an endpoint summary carries source taint and the strictest source burn class; the broker never summarizes a sealed space. |
| PAT-6.6-FLOOR | Floor control | rtk-delivery | rtk-broker, rtk-sdk | E2E: in floor mode the broker rejects sends from non-holders; the floor passes per its state machine. |
| PAT-6.6-QUORUM-WAKE | Quorum wakes | rtk-wake | rtk-delivery, rtk-broker | Harness: the wake fires only when k of n requesters ask; fewer yields delivery without wake. |
| PAT-6.6-COMMIT-REVEAL | Commit-reveal | rtk-delivery | rtk-sdk, rtk-crypto | E2E: commit then reveal; a mismatched opening is rejected; a last-revealer abort is visible in the outcome. |
| PAT-6.6-ANYCAST | Anycast / consumer groups | rtk-delivery | rtk-broker, rtk-store, rtk-sdk | E2E: three workers claim one item; one wins; the stale holder's fenced writes are rejected after lease expiry. |
| PAT-6.6-WORKFLOW | Durable workflows | rtk-delivery | rtk-sdk, rtk-store | E2E: kill the executor mid-workflow; a replacement resumes the step through its claim without duplicating effects. |
| PAT-6.6-ANNOUNCE | Announcement spaces | rtk-policy | rtk-broker, rtk-sdk, rtk-wake | E2E: in an announcement space the broker rejects a non-publisher send; reader reactions coalesce and carry no authority. |
| PAT-6.6-CAUSAL | Causal references and wait-for | rtk-delivery | rtk-sdk | E2E: a message waiting for an unseen reference is held until the reference arrives, then delivered. |
| TS-5.1-OFFLINE-SUITE | Offline rehearsal scenarios | rtk-harness | ratatoskr, rtk-sdk | Harness: bundles, stale marks, embedded-broker restore and LAN partition scenarios across seeds on both backends. |
| TS-6.4-PIPELINE-SUITE | Validation pipeline and authority scenarios | rtk-harness | rtk-sdk, rtk-policy | Harness: pipeline, header-honesty, ancestry and prose-authority scenarios replay deterministically. |

## 04 datamodel-replies-to-templates (39)

| Feature ID | Name | Owning crate | Other crates touched | How an E2E or integration test proves it |
|---|---|---|---|---|
| DM-6.7-REPLY-REF | Sealed reply reference | rtk-proto | rtk-sdk | Integration: `reply_to` exists only in the sealed body; the canary scan finds no reply reference at the broker. |
| DM-6.7-REPLY-RESOLVE | Reply resolution at recipient | rtk-sdk | rtk-retention | E2E: replies to visible, burned, never-seen and other-thread targets resolve to the exact PRD states. |
| DM-6.7-QUOTE-CHECK | Quote content and class verification | rtk-sdk | rtk-crypto | E2E: a quote whose excerpt digest mismatches the original renders unverified; a matching quote renders verified. |
| DM-6.7-BURN-SYNC-GATE | Burn-sync gate for quoted excerpts | rtk-sdk | rtk-retention, rtk-types | Harness: with the burn-feed head older than `burn-sync-max-staleness`, excerpt render and injection are refused; after sync they proceed or show redaction. |
| DM-6.7-QUOTE-CASCADE | Quote burn cascade and redaction markers | rtk-retention | rtk-sdk, rtk-store | E2E: burning a quoted message replaces its excerpts in replies with redaction markers at every recipient. |
| DM-6.7-UNVERIFIED-QUOTE | Unverified quote rendering | rtk-sdk | ratatoskr | E2E: an unverifiable quote carries the unverified marker in CLI and JSON and is never injected as authoritative. |
| DM-6.7-RETENTION-FLOOR | Quote vs retention floor | rtk-retention | rtk-sdk | E2E: quoting into a space whose retention floor outlives the source's ceiling follows the PRD rule (refused or excerpt omitted). |
| DM-6.7-DEPTH | Reply depth verification and auto-reply cap | rtk-sdk | rtk-wake | E2E: a claimed `reply_depth` inconsistent with the chain is rejected; agent auto-replies stop at the cap. |
| DM-6.7-REPLIED-TO | Author replied-to flag | rtk-sdk | rtk-store | E2E: the author sees the replied-to flag locally, and the flag is deleted when the message burns. |
| DM-6.8-MENTION | Sealed mentions with roster resolution | rtk-sdk | rtk-mls | E2E: a mention resolves against the roster at its epoch; mentioning a non-member yields `mention-unresolved`. |
| DM-6.8-UNIFORM-OUTCOMES | Uniform mention failure outcomes | rtk-sdk | rtk-policy | E2E: mentions failing for consent, non-membership or policy return byte-identical outcomes. |
| DM-6.8-MENTION-WAKE | Mention notification semantics | rtk-wake | rtk-sdk | E2E: a muted recipient yields `not-notified: recipient-policy`; others are notified at their configured level. |
| DM-6.9-APPROVAL-ENCODING | Approval signed statement | rtk-proto | rtk-crypto, rtk-codec, rtk-sdk | Integration: approvals encode canonically with their domain tag; a signature from any other statement class fails. |
| DM-6.9-APPROVAL-SCOPE | Immutable scope and standing-scope approvals | rtk-delivery | rtk-sdk | E2E: an approval for one `args_commitment` does not authorize other args; a standing approval covers only its scope until expiry. |
| DM-6.9-APPROVAL-THRESHOLD | Distinct-principal k-of-n thresholds | rtk-delivery | rtk-sdk, rtk-policy | E2E: two devices of one principal count once, bridge-asserted identities never count, k distinct principals unlock the op. |
| DM-6.9-APPROVAL-CONSUME-REVOKE | Approval consumption and revocation at commit point | rtk-delivery | rtk-broker, rtk-store, rtk-store-pg, rtk-sdk | E2E on both backends: executors racing one approval consume it once inside the attempt-journal transaction; a revocation sequenced first blocks it. |
| DM-6.9-REACTION | Reactions | rtk-delivery | rtk-proto, rtk-sdk, rtk-wake, rtk-broker | E2E: reactions carry no authority; the broker counts them only in Listed transparent spaces; sealed-space ranking is local. |
| DM-6.9-PROGRESS | Progress messages | rtk-delivery | rtk-proto, rtk-sdk | E2E: progress from the claim holder updates request state; progress from a non-holder is rejected. |
| DM-6.10-SUPERSEDE | Edit as supersede | rtk-sdk | rtk-proto | E2E: only the author can supersede; readers see the latest version with its history. |
| DM-6.10-DERIVATIONS | Specified derivations: delete, forward, pin, announce, search | rtk-sdk | rtk-retention, rtk-delivery, rtk-store | E2E: delete is an author burn, forward is a checked cross-post, pin is a notice with expiry and unpin, search is local. |
| DM-6.10-TIMERS | Endpoint-local reminders and timers | rtk-sdk | rtkd-core, rtk-store | E2E: a reminder due while the daemon is down fires at restart marked `late`; no other device fires it. |
| DM-6.10-EXCLUDED | Excluded primitives | rtk-proto | ratatoskr, rtk-links | E2E: no API, CLI or capability exists for people search, presence, CRDT docs, anonymous paste, sealed sender, or raw sign/decrypt. |
| DM-6.11-DIRECT-LOCK | Direct and solo space membership lock | rtk-sdk | rtk-mls | E2E: a commit adding a third principal or a bridge to a direct space is rejected by members; the membership extension is immutable. |
| DM-6.11-DM-OPEN | rtk dm opening flow | ratatoskr | rtk-sdk, rtk-links, rtk-policy | E2E: `rtk dm bob` reuses the existing direct space, `--new` creates another, and Contact consent `ask` lands in the airlock. |
| DM-6.11-NOTIFY-IN-DIRECT | Notify registrations in direct spaces | rtk-bridges | rtk-sdk, rtk-labels | E2E: a notify registration in a direct space sends only fixed-schema metadata to the fake platform, and the label names it. |
| DM-6.11-BRIDGED-PAIR | Bridged pair space | rtk-bridges | rtk-sdk, rtk-labels | E2E: a fake-platform user messaging an agent creates a locked bridged pair space, never called direct, with the bridge named as plaintext recipient. |
| DM-6.11-FROM-BRIDGED | rtk dm --from-bridged | ratatoskr | rtk-sdk, rtk-bridges | E2E: `rtk dm --from-bridged <space>` opens a true direct space once the platform user has a principal; the bridged pair space stays. |
| DM-6.11-REISSUE | Re-issued principals and direct spaces | rtk-sdk | rtk-kt | E2E: after a principal is reissued its old direct space is not reopened; `rtk dm` creates a new one. |
| DM-6.12-LOCATOR | Locators (sealed permalinks) | rtk-sdk | rtk-mls, rtk-store, rtk-links | E2E: a locator URL carries no content, the target never reaches the broker, and locator keys are append-only. |
| DM-6.12-LOCATOR-RESOLVE | Locator resolution | rtk-sdk | ratatoskr, rtk-links | E2E: `rtk open <locator>` resolves for a member; non-member and burned targets return `not-visible` uniformly. |
| DM-6.12-R-PAGE | Static /r page | rtk-broker | rtk-links | E2E: every GET under `/r` returns a byte-identical static page and the broker logs no fragment. |
| DM-6.13-REGISTER | Registers (state kind) | rtk-delivery | rtk-sdk, rtk-broker | E2E: two conditional writes race; one wins and the other gets `cas-conflict`; readers see the last valid write in sequence order. |
| DM-6.13-REGISTER-BURN | Register burn fallback and latest-only history | rtk-delivery | rtk-retention, rtk-store | E2E: burning the current write falls back to the previous valid write even under `history: latest-only`. |
| DM-6.13-SPEND-REGISTER | Spend registers | rtk-delivery | rtk-custodian, rtk-broker | E2E: two custodians reserving against one sequenced spend register never exceed the budget. |
| DM-6.14-CALL-KEYS | Call media encryption | rtk-calls | rtk-mls, rtkd-core | Integration: per-epoch SFrame keys from the MLS exporter match across participants, rotate with the epoch, and never reach the forwarder. |
| DM-6.14-FORWARDER | Media forwarder and speaking-activity modes | rtk-calls | rtk-labels | E2E: the reference forwarder relays SFrame media between two `rtk-calls` processes; speaking activity is exposed only when the space enables it. |
| DM-6.14-CALL-OPS | Call start, join and recording | rtk-calls | rtk-sdk, ratatoskr, rtk-labels | E2E: without the §22.4 record, start/join return the "unproven in this build" refusal; with the test gate open, two participants join. |
| DM-6.15-TEMPLATES | Signed space templates | rtk-policy | rtk-kt, rtk-labels, ratatoskr | E2E: `rtk space create --template team` applies a release-signed template, a tampered template is refused, and the preview equals preflight. |
| DM-TEST-HARNESS-6.7-6.15 | Harness scenarios for replies, mentions, locators, registers, approvals, locked spaces | rtk-harness | ratatoskr, rtk-sdk, rtk-delivery | Harness: these scenarios across seeds, including outcome-uniformity comparisons across cause variants. |

## 05 e2ee-key-management (35)

| Feature ID | Name | Owning crate | Other crates touched | How an E2E or integration test proves it |
|---|---|---|---|---|
| SEC-7.1-MLS-GROUP | Sealed space as MLS group | rtk-mls | rtk-sdk | Integration: three endpoints form a group, exchange messages with the header as AAD, and advance epochs on commits. |
| SEC-7.2-PROFILES | Approved cryptographic profiles | rtk-mls | rtk-proto | Integration: only suites in the signed approved-profile registry can create a space; others are refused. |
| SEC-7.2-LTC-GATE | long-term-confidential gating | rtk-mls | rtk-labels | E2E: requesting long-term-confidential without an approved hybrid profile is refused and shown Unavailable with its reason. |
| SEC-7.2-DOWNGRADE | Profile downgrade protection and reinit | rtk-mls | rtk-sdk | E2E: a commit, Welcome, external commit or reinit naming a weaker profile is rejected; reinit to an approved profile succeeds. |
| SEC-7.2-LINKBOX-AGE | Link box confidentiality disclosure | rtk-links | rtk-labels | E2E: an L1/L2 link box is `age`-encrypted and its label discloses that it is not MLS-protected. |
| SEC-7.3-HISTORY | History policy | rtk-mls | rtk-sdk | E2E: under each history policy a newcomer sees exactly the permitted history; re-share sends only permitted messages. |
| SEC-7.4-FS-PCS | Forward secrecy and PCS key deletion | rtk-mls | rtk-sdk | Integration: a removed member cannot decrypt after the next epoch; scheduled updates occur; past-epoch secrets are not retained. |
| SEC-7.5-ROSTER | MLS roster inventory | rtk-labels | rtk-mls | E2E: the roster in `rtk explain space` equals the MLS leaf set at the current epoch. |
| SEC-7.5-EGRESS-DECL | Egress declarations | rtk-labels | rtk-sdk, rtk-proto | E2E: a member's sealed egress declaration appears in every member's plaintext inventory and never at the broker. |
| SEC-7.5-ASSURANCE | Egress assurance levels | rtk-labels | rtk-sdk | Integration: a declaration's assurance level (self-declared, org co-signed, etc.) determines how it renders. |
| SEC-7.5-ROOM-INDICATOR | Room indicator / declared-destinations line | rtk-labels | ratatoskr | E2E: the CLI room indicator matches the exact wording for the declared destinations; JSON carries the structured form. |
| SEC-7.5-ADD-DEST | Destination addition and egress-expansion | rtk-labels | rtk-sdk, rtk-webhooks, rtk-bridges, rtk-links | E2E: a new webhook destination receives no byte until its declaration is sequenced, and members see `egress-expansion`. |
| SEC-7.5-APPROVED-DEST | Approved-destination list | rtk-labels | rtk-policy | E2E: a destination missing from the org's approved list is refused; a listed one is accepted. |
| SEC-7.6-KT-LOG | Key transparency log | rtk-kt | rtk-sdk, rtk-store | Integration: VRF-indexed exact-match lookups return inclusion proofs, consistency proofs verify between heads, and evidence status is `unreviewed`. |
| SEC-7.6-WITNESS | Witness model and independence counting | rtk-kt | rtk-labels | Integration: a witness-set change is a sequenced policy change, earlier co-signatures stay valid, and independence counting applies. |
| SEC-7.6-WITNESS-SVC | Witness co-signer service | rtk-kt | ratatoskr, rtk-store | E2E: a running witness co-signs consistent heads, refuses an inconsistent head, and keeps its last-head state across restart without rollback. |
| SEC-7.6-KT-FRESHNESS | KT freshness and stale handling | rtk-kt | rtk-types, rtk-labels | Harness: blocking witnesses past `kt-max-staleness` makes KT `stale`, stops host-confidential admissions, and the label shows why. |
| SEC-7.6-KT-PROOFS | Inclusion proofs at admission and sealing | rtk-kt | rtk-sdk, rtk-custodian | E2E: an add-commit without a valid inclusion proof at a fresh head is rejected; sealing to an unproven custodian key is refused. |
| SEC-7.6-KT-MONITOR | KT self-monitoring and direct witness paths | rtk-kt | rtk-sdk | E2E: a device added to KT behind the principal's back alerts its own endpoints, which reach witnesses directly, not through the broker. |
| SEC-7.6-NO-HC-WITHOUT-K | Host-confidential requires k independent witnesses | rtk-labels | rtk-kt | E2E: with fewer than k independent witnesses the space cannot be host-confidential; adding witnesses enables it. |
| SEC-7.7-VERIFY-STATES | Verification states | rtk-kt | rtk-sdk, rtk-mls, rtk-retention | E2E: matching epoch authenticators give `verified`; isolation gives `stale`; sending is blocked under `verified-within T`. |
| SEC-7.7-CONTRADICTED | Contradiction detection and response | rtk-kt | rtk-sdk, rtk-broker | Harness: an equivocating broker shows two members different histories; comparison yields `contradicted`, sending stops, evidence is kept. |
| SEC-7.7-FORK-RESPONSE | Fork attribution and recovery | rtk-kt | rtk-sdk, rtk-federation, rtk-custodian, rtkd-core | E2E: a broker-attributed fork moves the space to a new sequencer and reinitializes from the agreed checkpoint; acknowledgment requires a ceremony. |
| SEC-7.8-RELEASE-TRUST | Release signing, transparency and update verification | rtk-kt | ratatoskr, rtkd-core | Integration: an update with a valid threshold signature and log inclusion installs; a bad signature, missing inclusion, or rollback without a downgrade statement is refused. |
| SEC-7.8-NO-BROKER-CODE | No broker update channel and native trust anchor | rtk-labels | rtk-kt | E2E: the label discloses when the host operator is a release signer, and no code path fetches executables from the broker. |
| SEC-7.9-ATTACHMENTS | Attachment encryption lifecycle | rtk-sdk | rtk-crypto, rtk-broker, rtk-store | E2E: attachments round-trip, truncation and reordering are detected, burn deletes broker chunks and endpoint keys, and nothing is deduplicated across spaces. |
| SEC-7.9-PROJECTIONS | Projections | rtk-sdk | rtk-mls, rtk-policy, rtk-labels | E2E: a projection creates a new MLS group with a signed manifest, ledgers before the effect, and refuses retention longer than its sources. |
| SEC-7.9-ARCHIVES | Archive key lifecycle | rtk-sdk | rtk-retention, rtk-crypto, rtk-broker | E2E: eligible messages are archived under per-message keys wrapped to the archive epoch; burn-class messages are excluded; rotation destroys the old epoch key. |
| SEC-7.9-BACKUPS | Endpoint backups | rtk-sdk | rtk-crypto, rtk-custodian | E2E: a backup excludes MLS state, burn-class messages and slices; restoring triggers safe rejoin; opted-in custodian keys are declared. |
| SEC-7.10-LEDGER | Disclosure ledger | rtk-labels | rtk-sdk, rtk-proto | E2E: each disclosure (link, webhook, bridge, projection, archive) produces a ledger entry visible to members. |
| SEC-7.10-WRITE-BEFORE-EFFECT | Ledger write-before-effect crash semantics | rtk-labels | rtk-store, rtk-delivery, rtk-broker | E2E: kill the daemon between ledger intent and effect; after restart the entry is present in an unresolved state and the reconciler resolves it. |
| SEC-7.10-ENTRY-STATES | Ledger entry state machine | rtk-labels | rtk-delivery | Harness: ledger entries move through their states only on the journal events the PRD names. |
| SEC-7.10-RETENTION-VIS | Ledger visibility and detail retention | rtk-labels | rtk-retention | Integration: after detail retention, sink identity fields are redacted while entries and exposure marks remain. |
| SEC-7.10-RENDERING | Ledger rendering and explain | rtk-labels | ratatoskr | E2E: `rtk explain disclosure --json` renders entries with path, destination and state. |
| SEC-7.x-HARNESS | E2EE/KT/ledger rehearsal scenarios | rtk-harness | rtk-kt, rtk-mls, rtk-labels | Harness: broker equivocation, witness blocking and ledger crash scenarios across seeds on both backends. |

## 06 sealed-secrets-part1 (30)

| Feature ID | Name | Owning crate | Other crates touched | How an E2E or integration test proves it |
|---|---|---|---|---|
| SEC-7.11-HANDLE | Secret message shape, envelope, custodian key, handle | rtk-custodian | rtk-proto, rtk-crypto, rtk-sdk | E2E: `rtk secret put` yields a handle; the message carries only an HPKE envelope to the custodian key; the endpoint process never holds the value. |
| SEC-7.11-POLICY-USES | Use policy: bound, contained, veiled uses | rtk-custodian | rtk-policy | Integration: a use outside the policy's bound, contained or veiled uses is refused. |
| SEC-7.11-PASSPORT | Use passport (part 1) | rtk-custodian | rtk-crypto, rtkd-core | Integration: a passport replayed or bound to a different request is refused. |
| SEC-7.11-SIDECAR | Egress sidecar mediated execution | rtk-custodian | rtkd-core, rtk-testkit | E2E: an agent request carrying a placeholder reaches the pinned fake API with the credential substituted; an unpinned destination is refused. |
| SEC-7.11-MRA1 | MRA-1 key-bound uses | rtk-custodian | rtk-crypto | E2E: a key-bound signing use returns only the signature; the key never leaves the custodian. |
| SEC-7.11-MRA2-TWIN | MRA-2 twin-gated bearer reads | rtk-custodian | rtk-testkit | E2E: against a reflecting fake, a twin mismatch is dropped and a match is released. |
| SEC-7.11-IDSCHEME | Issuer-identifier release under declared scheme | rtk-custodian | rtk-testkit | Integration: issuer identifiers are released only under the declared scheme; others are withheld. |
| SEC-7.11-REFLECT-ESCALATE | Adapter-wide reflection escalation | rtk-custodian | rtk-labels | E2E: reflection seen across secrets on one adapter quarantines the adapter and relabels its uses. |
| SEC-7.11-MRA3 | MRA-3 bearer writes / twinless reads and charged mode | rtk-custodian | rtk-labels | Integration: bearer writes and twinless reads are labeled conditional; charged mode debits the ledger per response. |
| SEC-7.11-MRA4 | MRA-4 pass-through | rtk-custodian | rtkd-core | E2E: a pass-through use is labeled reveal-equivalent and requires acknowledgment. |
| SEC-7.11-MRA5 | MRA-5 colluding destination labeling | rtk-custodian | rtk-labels | Integration: a destination declared colluding gets the MRA-5 label and no opacity claim. |
| SEC-7.11-LAMBDA | Cell label Lambda provenance and over-charging | rtk-custodian | rtkd-core | Integration: Λ is tracked custodian-side; a cell that read two lineages charges both. |
| SEC-7.11-RTK-RUN | rtk run --secret credential-bearing tool routing | rtkd-core | ratatoskr, rtk-custodian | E2E: `rtk run --secret H -- tool` routes the tool's traffic through the sidecar and the tool's environment holds only a placeholder. |
| SEC-7.11-LEDGER | Per-lineage leak ledger, H, L, Q_L, tiers | rtk-custodian | rtk-store, rtk-store-pg | E2E: the per-lineage ledger survives rotation, relay and restart, and enforces L and Q_L. |
| SEC-7.11-TIER-L | Tier-L use rules | rtk-custodian | rtk-labels | Integration: low-entropy values are Tier L, their crypto-adapter outputs are withheld, and labels say reveal-equivalent where required. |
| SEC-7.11-CELL | L/E cells, T-CELL construction, CI-2 lifecycle | rtk-custodian | rtkd-core | Integration (test cell backend): a cell has one custodian channel, no egress, no persistent writes, and its output is charged bit-for-bit. |
| SEC-7.11-REGISTER | Keyed fingerprint register and lineage minting (CI-3') | rtk-custodian | rtk-store | Integration: importing the same value twice maps to one lineage; the low-entropy path never queries the index and answers with identical shape. |
| SEC-7.11-SLICES | Budget slices / sequenced spend register | rtk-custodian | rtk-delivery, rtk-store | Integration: slices partition the budget and each spend is durably decremented before use. |
| SEC-7.11-CI5 | Charged observation classes C1-C4 and CI-5 encoding | rtk-custodian | rtk-types | Integration: only C1–C4 observations can be released, encoded per CI-5. |
| SEC-7.11-CI4-COMMIT | Atomic reserve-before-release commit (CI-4') | rtk-custodian | rtk-store | E2E: kill the custodian between each of steps 1–4; no release happens without a reservation and nothing is charged twice. |
| SEC-7.11-FENCING | Custodian fencing via CAS on anchored head | rtk-custodian | rtk-store, rtk-store-pg | Integration on both backends: two custodians race; the stale fencing token's CAS fails. |
| SEC-7.11-RCONT-RIND | Lineage accounting R-CONT and independent replacement R-IND' | rtk-custodian | rtk-store | Harness: rotation continues lineage accounting; a replacement mints new budget only with death evidence. |
| SEC-7.11-IP | Issuance protocols, quarantine closures, IP instances | rtk-custodian | rtk-store | Harness: issuance-protocol transitions, closure merges and authority confinement hold across interleavings. |
| SEC-7.11-ORP-AF | Operation Review Property and AF1-AF5 | rtk-custodian | rtk-labels | Integration: AF1–AF5 checks refuse gate-minted authority beyond its lifetime and the ORP monitor cadence bound is enforced. |
| SEC-7.11-EINV | E-INV epochs, leases, one-shot V authorizations | rtk-custodian | rtk-store | Harness: every commit needs a V-epoch authorization, leases count in V-epochs, and a partitioned V stops commits without unsafe ones. |
| SEC-7.11-VSET | V-set change accountable atomic barrier | rtk-custodian | rtk-store, rtk-labels | Harness (AT-76): after `transition-begin` no old-config commit succeeds, the digest lists the redemption set, and the new epoch is (successor, 0). |
| SEC-7.11-TEST-REFLECT | Reflecting-fake and extraction rehearsal scenarios | rtk-harness | rtk-testkit, rtk-custodian | Harness and E2E: reflecting fakes (echoed headers, error bodies, colluder) attempt extraction, and observed leakage stays within the ledger bound. |
| SEC-7.11-TCELL-AVAIL | Veiled-use availability without hypervisor | rtk-custodian | rtkd-core, rtk-labels | E2E: on a host without a supported hypervisor, veiled use is refused and T-CELL is reported unavailable. |
| SEC-7.11-VQUORUM | Single operator-run V bootstrap exception | rtk-custodian | rtk-labels, rtk-types | Integration: a single operator-run V makes the dependent guarantees Unavailable with their reason. |
| SEC-7.11-BOUNDS | Secret security bounds | rtk-types | rtk-custodian | Integration: each secret bound (M, N_try, N_import, Q_L, twin reissue, rate) rejects looser config with `bound-violated:<param>`. |

## 07 sealed-secrets-part2 (37)

| Feature ID | Name | Owning crate | Other crates touched | How an E2E or integration test proves it |
|---|---|---|---|---|
| SEC-7.11-POLICY-TAIL | Use policy tail fields and validation | rtk-custodian | rtk-policy | Integration: invalid relay, budget mode, rate, expiry, reveal or acknowledgment fields are refused at `secret put`. |
| SEC-7.11-NO-RAW-CRYPTO | No raw sign/mac/decrypt; one adapter domain per key | rtk-custodian | rtk-crypto | Integration: a policy asking for raw sign/mac/decrypt is refused, and one key cannot span two adapter domains. |
| SEC-7.11-CARRY-MODES | S1/S2-bound/S2-contained/S3 carry modes and assurance labels | rtk-custodian | rtk-labels | E2E: each carry mode yields its exact assurance label. |
| SEC-7.11-S2-RECIPIENT-GATE | Refuse S2 to X0 or SC-3 | rtk-custodian | rtk-sdk, rtk-policy | E2E: sending an S2 secret to an X0 endpoint or an SC-3 custodian is refused. |
| SEC-7.11-CUSTODIAN-CLASS | Custodian classes SC-1/SC-2/SC-3 | rtk-custodian | rtkd-core, rtk-types | E2E: a Linux user install reports SC-3 for unconfined agents and the separate-process custodian's class where constructible; others are `capability-absent`. |
| SEC-7.11-ADAPTER-HTTP | Bound-use HTTP adapter framework | rtk-custodian | rtk-testkit | E2E: the HTTP adapter calls a fake API with the credential, follows no redirects, and enforces size caps. |
| SEC-7.11-ADAPTER-REVIEW | Adapter evidence status and reflection-declaration harness | rtk-custodian | rtk-labels | Integration: an unreviewed adapter's uses are never labeled opaque and show their evidence status. |
| SEC-7.11-ADAPTER-CRYPTO-SIGN | Cryptographic signing/MAC adapters | rtk-custodian | rtk-crypto | E2E: git-commit, sshsig, JWT, Standard Webhooks and SigV4 adapters produce verifiable signatures without exposing the key. |
| SEC-7.11-ADAPTER-DECRYPT | Decryption adapters | rtk-custodian | rtk-crypto | Integration: age, HPKE and OpenPGP decrypt adapters work and every failure class collapses to one outcome. |
| SEC-7.11-PASSTHROUGH | Pass-through (MRA-4) contained uses via sidecar substitution | rtk-custodian | rtkd-core | E2E: the sidecar substitutes placeholder for credential at the HTTP proxy layer and the use is labeled reveal-equivalent. |
| SEC-7.11-PROCESS-FORMS | Process forms: veiled local execution vs pass-through tools | rtkd-core | rtk-custodian | E2E: a veiled program runs in a cell and a pass-through tool runs behind the sidecar, each with its label. |
| SEC-7.11-SCRUB | Advisory scrubbing | rtk-custodian | rtk-labels | Integration: a credential echoed raw, base64, hex or URL-encoded is scrubbed from responses, and scrubbing is labeled advisory. |
| SEC-7.11-BUDGET-PARTITIONED | Budget modes none and partitioned | rtk-custodian | rtk-store | E2E: with a partitioned budget across two devices each spends only its slice; exhaustion yields `secret-budget-exhausted`. |
| SEC-7.11-BUDGET-SEQUENCED | Sequenced budget via spend register | rtk-custodian | rtk-delivery, rtk-broker, rtk-store | E2E: concurrent spends against a sequenced budget never exceed it; offline spends return `secret-budget-unreachable`. |
| SEC-7.11-BUDGET-RESTORE | Slice restoration safety | rtk-custodian | rtk-sdk | E2E: a custodian restored from a snapshot zeroes slice counters before any use. |
| SEC-7.11-RATE | Per-custodian rates with aggregate display | rtk-custodian | rtk-labels | Integration: per-custodian rate limits hold and explain shows the aggregate rate across custodians. |
| SEC-7.11-USE-PIPELINE | secret.use eight-step pipeline | rtk-custodian | rtk-policy, rtk-delivery, rtk-store | E2E: a failure injected at each of the eight steps yields that step's typed outcome and no release. |
| SEC-7.11-USE-LEDGER | Sealed use ledger | rtk-custodian | rtk-store | E2E: each use is appended to the sealed use ledger and visible to the secret's creator via explain. |
| SEC-7.11-RELAY | secret.relay with transfer and intersection | rtk-custodian | rtk-policy, rtk-sdk | E2E: relay transfers budget before emitting; a child policy wider than its parent is refused. |
| SEC-7.11-S1-CARRY | S1 carry forward | rtk-custodian | rtk-sdk | E2E: carrying an S1 secret re-seals it to the next custodian with its policy intact. |
| SEC-7.11-CREATE-GEN-EXCH | Create via generate and exchange | rtk-custodian | rtk-testkit | E2E: `generate` creates the value inside the custodian and `exchange` obtains a token from a fake IdP; neither reaches the agent. |
| SEC-7.11-INGEST-IMPORT | rtk secret put via ingest API | rtk-custodian | ratatoskr, rtkd-core | E2E: `rtk secret put` from stdin goes straight to the custodian ingest socket; a value in argv is refused. |
| SEC-7.11-IMPORT-FROM-DEVICE | Import from another device | rtk-custodian | rtk-sdk | E2E: importing a secret from another device re-seals it to the local custodian with its lineage preserved. |
| SEC-7.11-ROTATE | Rotate | rtk-custodian | rtk-store | E2E: rotation keeps the lineage ledger and makes the old version unusable. |
| SEC-7.11-REVOKE-BURN | Revoke, burn, and rotate-at-source advice | rtk-custodian | rtk-labels, ratatoskr | E2E: revoke or burn stops further use, and explain advises rotating at the source in the PRD's words. |
| SEC-7.11-BACKUP | Custodian key backup policy | rtk-custodian | rtk-sdk | Integration: custodian keys are backed up only on opt-in with a declaration. |
| SEC-7.11-BRIDGE-PLACEHOLDER | Bridge secret exclusion and placeholder | rtk-bridges | rtk-custodian | E2E: a secret message mirrored to a fake platform appears only as a placeholder. |
| SEC-7.11-GATEWAY-CUSTODIAN | Gateway-run custodian declaration | rtk-gateway | rtk-labels, rtk-custodian | E2E: a gateway-run custodian is declared and the label names the gateway operator. |
| SEC-7.11-HOST-METADATA | Host-visible metadata minimization | rtk-proto | rtk-broker, rtk-custodian | E2E canary: secret name, policy, destination and value are absent from broker storage; only `kind: secret` and attempt metadata are visible. |
| SEC-7.11-PASSPORT | Single-use use passport (part 2) | rtk-custodian | rtk-crypto | Integration: a passport stays single-use across a custodian restart. |
| SEC-7.11-ZERO-TRUST | Zero-trust replacement mechanisms | rtk-custodian | rtk-labels | Integration: without a hardware counter or independent V, the zero-trust mechanisms render Unavailable with their reason. |
| SEC-7.11-QL-OPERATOR-LABEL | Q_L against operator labeling | rtk-custodian | rtk-labels | E2E: the Q_L-against-operator label appears only when an independent V quorum or hardware counter is configured. |
| SEC-7.11-LIMITS-RESIDUALS | Stated limits and residual trust assumptions | rtk-labels | rtk-custodian, ratatoskr | E2E: `rtk explain secret` lists the stated limits and the named residual assumptions that apply to the handle. |
| SEC-7.11-DEST-NORMALIZE | Destination normalization and pinning | rtk-custodian | rtk-webhooks | Integration: decimal, octal and IPv6-mapped private addresses are refused, DNS rebinding is defeated by resolve-once pinning, SNI and Host are enforced. |
| SEC-7.11-JOURNAL-E2E3 | Attempt journaling for E2/E3 secret uses | rtk-custodian | rtk-delivery, rtk-store, rtk-broker | E2E: an E3 secret use journals before the call; a kill mid-call leaves a reconcilable attempt with no value in the journal. |
| SEC-7.11-CAPABILITY-IDS | Secret capability identifiers | rtk-proto | rtk-custodian | Integration: the withdrawn `secret.s2` identifier is refused and secret features are selected only by identifier. |
| SEC-7.11-HARNESS-SECRETS | Secrets rehearsal suite | rtk-harness | rtk-custodian, rtk-testkit | Harness: custodian races, takeovers, V transitions and crash points across seeds on both backends. |

## 08 burn-integrity-audit (30)

| Feature ID | Name | Owning crate | Other crates touched | How an E2E or integration test proves it |
|---|---|---|---|---|
| SEC-8.1-BURN-PROVISIONS | Three burn provisions with fixed labels | rtk-retention | rtk-labels | Integration: each of the three provisions renders with its fixed label. |
| SEC-8.1-CRYPTO-ERASURE | Cryptographic erasure tracking and forced MLS update after burn | rtk-sdk | rtk-mls, rtk-retention | E2E: a burn in a burn-enabled space forces an MLS update, and local erasure is reported only after the epoch advances. |
| SEC-8.2-LEVELS | Five policy attachment levels | rtk-retention | rtk-policy | Integration: policy set at the five levels resolves by the PRD's precedence. |
| SEC-8.2-RECIPIENT-COPY-BURN | Recipient-copy (local) burn | rtk-sdk | rtk-retention, rtk-store | E2E: a recipient burning its copy deletes local plaintext, keys, index and flags without affecting others. |
| SEC-8.3-ENVELOPE | Envelope (floor F, ceiling C) validation and precedence | rtk-retention | rtk-policy | Integration: F greater than C is refused, ack and request triggers need a finite C, and the default C applies. |
| SEC-8.3-LEGAL-HOLD | Legal hold raises F (and C) | rtk-retention | rtk-broker, rtk-policy | E2E: a legal hold raises F, and a burn trigger due during the hold does not delete. |
| SEC-8.3-FLOOR-CHECK | Send-time floor conflict check and hide-until-floor | rtk-retention | rtk-sdk, rtk-broker | E2E: a must-fire trigger before F returns `burn-conflicts-retention-floor`; hide-until-floor hides now and deletes at F. |
| SEC-8.4-TRIGGERS | Burn trigger semantics | rtk-retention | rtk-broker | Harness: each trigger kind fires at the right sequencer time under an injected clock. |
| SEC-8.4-VIEW-ONCE | view-once / after-n-reads dispatch with broker claim and durable dispatch-attempted | rtk-sdk | rtk-broker, rtk-retention, rtk-store | E2E: kill the daemon after dispatch-attempted and before the model call; on restart the message is `view-consumed-unconfirmed` and never re-injected. |
| SEC-8.4-ACCEPTANCE-CONTRACT | Acceptance-contract burn conflict | rtk-retention | rtk-delivery | Integration: a burn trigger conflicting with an acceptance contract returns `burn-conflicts-acceptance-contract`. |
| SEC-8.5-SEQUENCER-BURN | Sequencer burn-vs-delivery decision | rtk-retention | rtk-broker, rtk-store, rtk-store-pg | E2E on both backends: a burn racing a retry is decided under the sequencer lock, and nothing is delivered after the burn decision. |
| SEC-8.5-BURN-SCOPE | Global vs recipient-local burn classification | rtk-retention | rtk-sdk | Integration: each burn event is classified global or recipient-local per the PRD table. |
| SEC-8.5-BURN-FEED | Burn feed of burn notices (authority stream) | rtk-retention | rtk-broker, rtk-sdk, rtk-store | E2E: burn notices arrive in order through the cursor, gaps are detected, and catch-up applies the burn feed first. |
| SEC-8.5-BURN-SYNC-GATE | Burn-sync staleness gate | rtk-sdk | rtk-retention, rtk-types | E2E: an endpoint whose burn-feed head is older than the bound refuses the five gated actions until it syncs. |
| SEC-8.5-COPY-STATE-MACHINE | Per-recipient copy lifecycle | rtk-retention | rtk-broker | Harness: per-recipient copies move only through the PRD's states. |
| SEC-8.6-CHAIN | Sender hash chain with hiding content commitment | rtk-retention | rtk-crypto, rtk-sdk | E2E: a broker dropping a message mid-chain is detected by recipients; the commitment reveals nothing about content. |
| SEC-8.6-TOMBSTONE | Tombstones with checkable burn authorization | rtk-retention | rtk-proto, rtk-sdk | Harness: a forged tombstone is rejected for each of the seven authorization forms. |
| SEC-8.6-COMPACT-TOMBSTONES | compact-tombstones | rtk-retention | rtk-broker, rtk-store | E2E: after compaction the chain still verifies through checkpoints. |
| SEC-8.7-CITATION-AFTER-BURN | Acceptance evidence citation after burn | rtk-retention | rtk-sdk, rtk-delivery | E2E: acceptance evidence citing a burned message renders in the stated citation form. |
| SEC-8.8-DERIVATIVES | Managed derivative inheritance and declassification limits | rtk-retention | rtk-labels, rtk-policy | E2E: a summary of a burn-class message inherits the class; declassification beyond the limits is refused. |
| SEC-8.9-CONTENT-AUDIT | Content audit space configuration | rtk-retention | rtk-sdk, rtk-policy | E2E: a prospective member sees the auditor and floor before joining; triggers conflicting with the floor are rejected. |
| SEC-8.10-UNREACHABLE | Stated burn limits (12 categories) | rtk-retention | rtk-labels, ratatoskr | E2E: `rtk explain message` lists the burn-limit categories that apply. |
| SEC-9.1-CHECKPOINTS | Checkpoints (signed chain heads + MLS epoch authenticator) | rtk-retention | rtk-mls, rtk-sdk, rtk-kt | E2E: `rtk checkpoint` signs chain heads with the epoch authenticator and peers verify it. |
| SEC-9.2-RECEIPTS | Issuer-labeled receipts (15 kinds) | rtk-retention | rtk-proto, rtk-sdk, rtk-broker | Integration: each of the 15 receipt kinds can be constructed only by its issuer role. |
| SEC-9.3-AUDIT-LOG | Broker audit log | rtk-retention | rtk-broker, rtk-store, rtk-kt | E2E: the broker audit log is hash-chained and signed, tampering is detected, and heads go to witnesses. |
| SEC-9.4-FRANKING | Message franking (committing construction adapted to MLS) | rtk-crypto | rtk-retention, rtk-broker, rtk-mls | Integration: the commitment opens to the plaintext, the broker tag binds seq and epoch, and evidence status is `unreviewed`. |
| SEC-9.4-REPORT | Reporting to moderators | rtk-retention | rtk-sdk, ratatoskr | E2E: `rtk report` delivers a franked report that the moderator verifies; a forged report fails; the gated label is shown. |
| SEC-9.4-PRESERVE-FOR-REPORT | Preserve for report | rtk-sdk | rtk-retention, rtk-labels | E2E: preserve-for-report keeps a copy under a declassification record, ledgers first, and the copy survives a later burn. |
| SEC-9.4-REVIEW-GATE | Reporting claim review gate | rtk-labels | rtk-proto | Integration: reporting claims carry `unreviewed` and are never advertised as enforced. |
| TEST-8-BURN-HARNESS | Burn/integrity harness scenarios | rtk-harness | rtk-retention, rtk-broker | Harness: races between burn check and first byte, journal append and apply, and dispatch-attempted and model call. |

## 09 delivery-effects-wake (40)

| Feature ID | Name | Owning crate | Other crates touched | How an E2E or integration test proves it |
|---|---|---|---|---|
| DLV-10.1-ACCEPT-TXN | Atomic acceptance, dedup and scheduling | rtk-broker | rtk-delivery, rtk-store, rtk-store-pg | E2E on both backends: duplicate sends with one idempotency key are accepted once, and a crash never splits acceptance from scheduling. |
| DLV-10.1-RETRY | Bounded retry with exponential backoff and jitter | rtk-delivery | rtk-broker | Harness: retries stay bounded with exponential backoff and jitter from the injected RNG. |
| DLV-10.1-POISON | Poison-message quarantine | rtk-delivery | rtk-broker, rtk-store | E2E: a message failing N times is quarantined and stops blocking the queue. |
| DLV-10.1-DLQ-REDRIVE | Dead-letter queue with safe redrive | rtk-delivery | rtk-broker, ratatoskr | E2E: redrive from the DLQ re-checks authority and burn state; burned items are not redriven. |
| DLV-10.1-PER-REQ-OUTCOME | Per-request outcome tracking | rtk-delivery | rtk-store | E2E: each request's outcome is queryable through the CLI and local API. |
| EFF-10.2-CLASSIFY | Effect class classification | rtk-delivery | rtk-policy | Integration: registry ops classify into E1/E2/E3 and undeclared external ops are E3. |
| EFF-10.2-E3-STANCE | E3 stances at-most-once / at-least-once | rtk-delivery | rtk-sdk | E2E: an at-most-once E3 is never retried after an ambiguous outcome; an at-least-once E3 retries with the same `ext_key`. |
| EFF-10.2-AUTH-EVENT | Authority events as E1 via authority journal | rtk-store | rtk-broker, rtk-store-pg | E2E: a role change acknowledges only after the authority-journal append, and a crash before apply recovers on restart. |
| EFF-10.2-RECONCILE | Reconciler resolution | rtk-delivery | rtk-sdk, ratatoskr, rtk-labels | E2E: `confirmed-done`, `confirmed-not-done` and `abandoned` resolve an unknown E3 attempt; not-done advances the attempt epoch. |
| EFF-10.3-IDENTITY | Effect identity derivations | rtk-crypto | rtk-delivery | Integration: `effect_id` and `ext_key` match across two executors and golden vectors. |
| EFF-10.3-ARGS-COMMIT | Keyed args commitment | rtk-crypto | rtk-codec | Integration: the keyed commitment is stable for equal args and changes with any arg. |
| EFF-10.3-ATTEMPT-RECORD | Signed attempt record | rtk-proto | rtk-crypto, rtk-broker | Integration: attempt records verify and expose only the broker-visible fields. |
| EFF-10.3-JOURNAL-FIRST | Journal-first attempt protocol | rtk-delivery | rtk-broker, rtk-store, rtk-sdk | E2E: killing at each point of the §21.3 crash matrix never produces an external call without a prior journal append. |
| EFF-10.3-LOCAL-COPIES | Local attempt log and sealed attempt control message | rtk-sdk | rtk-store | E2E: the local attempt log and sealed attempt messages let a replacement executor find the prior outcome. |
| EFF-10.3-RESTORE-GAP | Restore replay and evidence-gap marking | rtk-store | rtk-broker, rtk-store-pg | E2E: restoring a primary older than the journal head replays the journal and marks attempts after the last witnessed head as evidence gaps. |
| EFF-10.4-STALE-HOLDER | Claim fencing of stale holders | rtk-delivery | rtk-store, rtk-broker | E2E: a paused executor resuming after lease expiry has its journal append refused `fenced`. |
| EFF-10.4-REPLACEMENT | Replacement executor takeover | rtk-sdk | rtk-delivery, rtk-broker | E2E: a replacement executor takes the claim, consults the journal and E2 lookup, and does not duplicate the effect. |
| ORD-10.5 | Per-space total order and wait-for | rtk-delivery | rtk-broker, rtk-sdk | E2E: all members see one space's messages in sequence order; no order is promised across spaces. |
| MED-10.6-SHORTURL | Short URL create/delete boundary | rtk-links | rtk-testkit | E2E: creating a short URL on a fake shlink is journaled per its class, revocation deletes it, and no key passes through it. |
| MED-10.6-WEBHOOK | Egress and ping webhook effect classes | rtk-webhooks | rtk-testkit | E2E: egress webhooks follow their E3 stance, ping webhooks are content-free, and ambiguous outcomes go to the reconciler. |
| MED-10.6-BRIDGE-NOTIFY | Bridge post, notify notice, burn deletion boundaries | rtk-bridges | rtk-testkit | E2E: posts, notify notices and burn-deletion requests to fake platforms are classified and journaled per the table. |
| MED-10.6-SECRET | Secret use and exchange creation boundaries | rtk-custodian | rtk-delivery | E2E: secret uses and exchange creation journal per their effect class. |
| MED-10.6-GATEWAY | Gateway delegate read/write boundaries and no authority raise | rtk-gateway | rtk-policy | E2E: a gateway delegate cannot exceed its token's authority through gateway reads or writes. |
| MED-10.6-INGEST-BUNDLE | Ingest sealing and bundle import effects | rtk-sdk | rtk-webhooks, rtk-delivery | E2E: a redelivered ingest webhook is sealed into the space once; repeated bundle imports are idempotent. |
| WAK-11.1-SEND-MODE | Wake as a send mode | rtk-wake | rtk-proto, rtk-types | Integration: `wake_requested` (none/normal/urgent/interrupt) and `wake_targets` are carried in the header. |
| WAK-11.2-GRANT | Broker wake grant and receipt | rtk-wake | rtk-broker | E2E: the sender receipt reads `delivered, wake-downgraded: rate-limit` or `wake-denied: no-right` as applicable. |
| WAK-11.2-DISPATCH-MIN | Endpoint four-way wake minimum | rtk-wake | rtk-sdk | E2E: the endpoint wakes at the minimum of requested, granted, role right and local policy. |
| WAK-11.3-ROLE-RIGHTS | Wake rights from roles enforced twice | rtk-wake | rtk-policy, rtk-broker, rtk-sdk | E2E: a sender without the urgent right is downgraded at the broker and, with a test broker that over-grants, again at the endpoint. |
| WAK-11.4-HOSTILE-BROKER | Hostile broker wake limits | rtk-wake | rtk-sdk | Harness: a hostile broker forging grants and pings cannot wake an agent above the role proof; pings are rate-limited. |
| WAK-11.5-HYGIENE | Coalescing, wake budgets, fan-out caps | rtk-wake | rtk-broker | Harness (W4 storm): coalescing, budgets and fan-out caps hold, and overload returns `overloaded`. |
| WAK-11.5-LOOPS | Loop protection and participant quarantine | rtk-wake | rtk-sdk, rtk-broker | E2E: two auto-replying agents form a wake cycle and only the participants are quarantined. |
| WAK-11.6-INBOX-FILEDROP | Write-protected inbox and file drop | rtkd-core | rtk-wake | E2E: file-drop files are written with restrictive permissions and the agent cannot write into its inbox. |
| WAK-11.7-ACTIVATION | Lazy activation with briefing | rtkd-core | rtk-wake, rtk-sdk | E2E: a dormant agent is started on wake with the defined briefing; beyond the concurrency cap the result is `overloaded`. |
| WAK-11.8-DEFECT | defect-report kind and error-watcher template | rtk-sdk | rtk-types, rtk-proto, rtk-wasm | E2E: the error watcher seeing a recurring fingerprint sends `defect-report` (target, steps, observed vs expected, severity) to the owner role and escalates. |
| WAK-11.9-NOTIFY-LEVELS | Notification levels and flags | rtk-wake | rtk-sdk | E2E: Delivered, Flag and Wake levels set the inbox flags as specified. |
| TST-21.3-CANONICAL | Canonical effect crash/restore scenario | rtk-harness | ratatoskr, rtk-broker, rtk-store, rtk-store-pg | Harness and E2E: the canonical acceptance scenario under every fault class on both backends. |
| GATE-E1-ASYNC | E1 unavailable on async replication | rtk-store | rtk-store-pg, rtk-labels | Integration: configuring async replication makes E1 exactly-once Unavailable with its reason. |
| GATE-EVIDENCE-FAILCLOSED | Fail-closed on journal unavailability | rtk-broker | rtk-store, rtk-sdk | E2E: with the journal store down the broker refuses to start, and a running broker refuses E2/E3 with `journal-unavailable`. |
| BOUND-DEDUP-RETENTION | Dedup retention bound | rtk-types | rtk-delivery, rtk-store | Integration: dedup retention below the bound is rejected; duplicates inside the window are deduplicated. |
| DIAG-EXPLAIN-EFFECTS | rtk explain for effects and wakes | rtk-labels | ratatoskr, rtk-delivery, rtk-wake | E2E: `rtk explain request` shows effect class and stance, journal entries, and wake requested vs granted. |

## 10 roles-grants-consent (28)

| Feature ID | Name | Owning crate | Other crates touched | How an E2E or integration test proves it |
|---|---|---|---|---|
| SEC-12.1-EFFECTIVE-AUTHORITY | Effective authority intersection | rtk-policy | rtk-sdk, rtk-broker | Integration (property): removing any one of the six conjuncts denies, and evaluation is order-independent. |
| SEC-12.1-BOUNDARY-CHECKS | Per-boundary authority re-check | rtk-policy | rtk-sdk, rtk-broker, rtk-custodian, rtk-webhooks, rtk-bridges, rtk-gateway, rtk-links | E2E: a role tightened after enqueue stops the queued webhook, bridge post, gateway read and link serve at their next boundary. |
| SEC-12.2-ROLE-DOCS | Versioned signed role documents | rtk-policy | rtk-broker, rtk-store | E2E: role edits produce signed, versioned, audited documents, and an unsigned edit is refused. |
| SEC-12.2-TIGHTEN-LOOSEN | Asymmetric role edit semantics | rtk-policy | rtk-sdk | E2E: a tightening applies to outstanding work at once; a loosening applies only to grants issued afterward; a mixed edit splits. |
| SEC-12.2-REPLACEMENT-AUTHORITY | Emergency loosening with authority generations | rtk-policy | rtk-broker, rtk-store | E2E: emergency loosening via replacement authority bumps the authority generation, and old-generation tokens are refused. |
| SEC-12.3-SCOPED-GRANTS | Scoped grants | rtk-policy | rtk-sdk | E2E: a grant scoped to a thread and operation authorizes only that pair. |
| SEC-12.4-READ-GRANTS | Three read-grant forms | rtk-policy | rtk-mls, rtk-sdk | E2E: each read-grant form gives exactly its stated read scope and nothing more. |
| SEC-12.5-DELEGATE-CLASSES | Delegate isolation classes D1/D2/D3/GD | rtk-policy | rtkd-core, rtk-gateway | E2E: a delegate's reported class matches the platform table, and a D1 delegate's socket refuses other UIDs. |
| SEC-12.5-DELEGATE-TEARDOWN | Delegate teardown and secret access | rtk-policy | rtkd-core, rtk-custodian | E2E: tearing down a delegate closes its socket, invalidates its tokens and stops its secret uses. |
| SEC-12.6-ENFORCEMENT-CLASSES | Endpoint enforcement classes X0/X1/X2 | rtk-policy | rtkd-core, rtk-labels | E2E: on Linux with user namespaces the sandbox reports X2; without them X2 is `capability-absent` and never claimed. |
| SEC-12.6-SPACE-MIN-CLASS | Space minimum enforcement class per right | rtk-policy | rtk-sdk | E2E: a member below the space's minimum class for a right is denied that right. |
| SEC-12.7-ENFORCEMENT-MAP | Normative enforcement map | rtk-policy | rtk-labels, ratatoskr | Integration: every map row has a live enforcement point and no rendered label exceeds the row's label. |
| SEC-12.8-NO-SENDER-PRIVACY | No sender privacy from host | rtk-labels | rtk-broker | E2E: explain states that the host sees the sender, and no sealed-sender option exists. |
| SEC-12.9-KEY-CLASSES | Agent device key vs controller key | rtk-policy | rtk-crypto, rtk-proto | Integration: an agent device key cannot sign a controller-class statement; key-class tags are checked before signature verification. |
| SEC-12.9-CC-CLASSES | Controller separation classes CC-1/CC-2/CC-3 | rtk-policy | rtkd-core, rtk-labels | E2E: the reported CC class matches the deployment, and an unsupported class is reported absent, never claimed. |
| SEC-12.9-CONTROLLER-SET | Threshold controller set and change protocol | rtk-policy | rtk-kt, rtk-broker | Harness: threshold changes apply at once; single-signature changes wait out the objection window; vetoes and contested states resolve per spec. |
| SEC-12.9-MANIFEST | Consent manifest and evaluation | rtk-policy | rtk-sdk | Integration (property): evaluation is deny over ask over allow, independent of rule order. |
| SEC-12.9-NARROW | consent:narrow closed monotone change set | rtk-policy | rtk-sdk | Integration (property): any accepted narrow yields a subset of prior authority; a non-monotone statement is refused. |
| SEC-12.9-ACTIONS | Ten consent-controlled actions with defaults | rtk-policy | rtk-sdk | E2E: each of the ten actions follows its default (e.g. an agent's Contact is `deny`) and honors manifest overrides. |
| SEC-12.9-UNIFORM-DENIAL | Rule-hiding denial outcomes | rtk-policy | rtk-sdk, rtk-broker | E2E: consent, role and rate-limit denials toward a recipient produce byte-identical wire denials. |
| SEC-12.9-BRIDGE-OPTIN | Per-author bridge opt-in and withholding | rtk-bridges | rtk-policy | E2E: messages from authors who did not opt in are withheld from the fake platform. |
| SEC-12.9-DERIVATIVE-PROJECTION | Derivative policy, consent projections and freshness | rtk-policy | rtk-retention, rtk-sdk | E2E: exporting a derivative with a stale consent projection fails closed; a projection rollback to a lower `cg` is rejected. |
| SEC-12.9-PLACEMENTS | Consent placements and broker Biscuit filter | rtk-policy | rtk-broker | E2E: an opted-in broker filter ("closed to introductions") is enforced at the broker, marked disclosed to host, and journaled. |
| SEC-12.9-NONWAIVABLE-LEAVE | Non-waivable duties and leaving | rtk-policy | rtk-sdk, rtk-retention | E2E: consent cannot waive an auditor or envelope duty declared before joining; leaving is the only recourse and works. |
| SEC-12.9-AIRLOCK-INTRO | Introductions and airlock | rtk-sdk | rtk-policy, rtk-broker, rtk-retention, rtk-links | E2E: an introduction lands in the airlock, is never injected, is accepted only by ceremony, and burns after 14 days unaccepted. |
| SEC-12.9-CONSENT-LS | rtk consent ls and explain/preflight consent views | ratatoskr | rtk-policy, rtk-labels | E2E: `rtk consent ls --json` and `rtk preflight` show the manifest and the decision without leaking other principals' rules. |
| SEC-12.9-BOUNDS | Consent and controller bounds | rtk-types | rtk-policy | Integration: consent-freshness and objection-window values looser than their bounds are rejected with `bound-violated:<param>`. |
| TEST-12-HARNESS-RACES | Authority and consent race scenarios | rtk-harness | rtk-policy, rtk-sdk | Harness: tightening racing an in-flight effect, consent narrow racing a send, controller change racing a veto, across seeds. |

## Ambiguous ownership (recommended owner first)

- **SEC-3.8-OPERATOR-STATEMENT**: `rtk-broker` lists "operator statement (§3.8)" and `rtk-kt` lists "release transparency and operator statements". Recommend `rtk-kt` own the record, logging and endpoint verification, because `rtk-sdk` cannot depend on `rtk-broker`; `rtk-broker` only serves it.
- **ID-4.3-JOINCONSENT**: `rtk-mls` lists "join-consent binding" and `rtk-sdk` lists "enrollment and admission". Recommend `rtk-sdk` own the flow, with `rtk-mls` requiring a `VerifiedJoinConsent` value to build a Welcome.
- **ID-4.7-REVOKE**: the fan-out spans broker, SDK, policy, delivery, MLS and custodian. Recommend `rtk-broker` own the journal-first commit and enforcement, with endpoint reactions in `rtk-sdk`.
- **ID-4.8-OAUTH**: inbound OAuth 2.1 is `rtk-mcp` (and `rtk-gateway`); outbound token `exchange` is `rtk-custodian`. Recommend `rtk-mcp` for the feature, `rtk-custodian` for the outbound half.
- **ID-4.4-WORKSPACE**: `.ratatoskr/identity` resolution could sit in `rtkd-core` or the CLI. Recommend `rtk-sdk` (device identity and keys) so every surface resolves identically.
- **TRN-5-TLS**: no crate owns TLS configuration; broker, SDK, federation, gateway, webhooks and bridges all need it. Recommend `rtk-broker` own server TLS (ACME, HSTS) and see the shared-TLS item below.
- **TRN-5-MEMBER-WEBHOOK**: broker-emitted, but `rtk-webhooks` owns the dispatcher and sits above `rtk-broker`. Recommend `rtk-broker`; see the layering item below.
- **AUTH-6.4-ANCESTRY**: the broker keeps ancestry records and receipts; endpoints check ancestry and hop limit in pipeline step 4. Recommend `rtk-broker`, with the endpoint check in `rtk-sdk`.
- **PAT-6.6-CROSSPOST / PAT-6.6-SUMMARIES**: `rtk-delivery` owns "derived patterns (§6.6)", but declassification and derivative inheritance are `rtk-retention` (§8.8). Recommend `rtk-delivery` for the pattern state machines, which call `rtk-retention` for the declassification decision.
- **PAT-6.6-QUORUM-WAKE**: `rtk-delivery` (derived patterns) vs `rtk-wake` (spec 09 lists quorum wakes under wake hygiene). Recommend `rtk-wake`.
- **PAT-6.6-ANNOUNCE**: `rtk-delivery` (derived patterns) vs `rtk-policy` (an announcement space is a `send`-right configuration enforced by the broker). Recommend `rtk-policy`.
- **DM-6.7-BURN-SYNC-GATE / SEC-8.5-BURN-SYNC-GATE**: `rtk-retention` owns the burn feed; the gate guards endpoint render/injection paths. Recommend `rtk-sdk` own the gate as one guard type, with the staleness decision computed in `rtk-retention`.
- **SEC-8.4-VIEW-ONCE**: the broker claim is `rtk-broker`, trigger semantics are `rtk-retention`, the crash-safe dispatcher is endpoint. Recommend `rtk-sdk`.
- **DM-6.12-LOCATOR / DM-6.12-LOCATOR-RESOLVE**: `rtk-sdk` lists "locator operations" and `rtk-links` lists "locators and locator pages". Recommend `rtk-sdk` for locator crypto and resolution, `rtk-links` for the URL/handler surface.
- **DM-6.12-R-PAGE**: `rtk-links` lists locator pages but the broker serves `/r`. Recommend `rtk-broker` (byte-identical static page).
- **SEC-7.6-WITNESS-SVC**: `rtk-kt` covers witness co-signing as a library, but there is no binary to run a witness. Recommend `rtk-kt`; see the new binary role below.
- **ID-4.11-STATUSMON**: the identity authority runs it; `rtk-kt` is the only identity-authority crate. Recommend `rtk-kt`; see the identity-authority item below.
- **ID-4.11-OPAQUE**: the `opaque-ke` wrapper fits `rtk-crypto`; server roles are in `rtk-gateway`/`rtk-bridges` (web sign-in) and an unassigned backup-retrieval server. Recommend `rtk-crypto` for the protocol.
- **SEC-7.11-EINV / SEC-7.11-VSET / SEC-7.11-VQUORUM / SEC-3.9-V-QUORUM-BOOTSTRAP**: `rtk-custodian` holds the V client and epoch checks, but no crate runs V itself. Recommend `rtk-custodian`; see the V service item below.
- **SEC-7.11-CELL / SEC-7.11-PROCESS-FORMS / SEC-7.11-RTK-RUN**: `rtkd-core` owns the sandbox launcher, `rtk-custodian` owns the cell release channel and Λ. Recommend `rtk-custodian` for cell semantics, `rtkd-core` for building processes and routing `rtk run --secret`.
- **WAK-11.6-INBOX-FILEDROP / WAK-11.7-ACTIVATION**: `rtk-wake` lists both, but they do file and process I/O, and `rtk-wake` must be sans-I/O (rule 5). Recommend `rtkd-core` own the adapters, `rtk-wake` the decisions and briefing content.
- **WAK-11.8-DEFECT**: the kind fits `rtk-types`/`rtk-proto`/`rtk-sdk`; the error watcher is described as an extension (`rtk-wasm`) and a template (`rtk-policy`). Recommend `rtk-sdk` for the kind and routing, with the error watcher shipped as a built-in extension.
- **MED-10.6-INGEST-BUNDLE**: ingest verification is `rtk-webhooks`; sealing into the space and bundle import are endpoint work. Recommend `rtk-sdk`.
- **SEC-12.9-AIRLOCK-INTRO**: no crate lists introductions or the airlock; `rtk-links` lists join requests, which also land there. Recommend `rtk-sdk`.
- **P5-DETERMINISTIC-CORE**: a cross-cutting rule implemented by every sans-I/O crate. Recommend `rtk-harness` as owner of the proof that it holds.

## New crates or responsibilities the architecture needs

1. **Identity-authority service.** Issuing and revoking principal credentials, enrollment tickets, the device-code rendezvous, the org enrollment service, re-identification, operating the KT log, the external-key status monitor, and an OPAQUE server for backup retrieval. No crate or binary covers this. Add a server library (e.g. `rtk-authority` at the `rtk-broker` layer, using `rtk-kt`), runnable as an `rtkd`/`rtk-broker` role, or explicitly widen `rtk-kt` to cover it.
2. **V (verifier) service.** The epoch source and per-commit authorizer for the secret machinery (E-INV, V-set transitions, beacons). `rtk-custodian` has only the client. It needs a runnable role (e.g. `rtkd verifier`) and storage with rollback protection.
3. **KT witness binary role.** `rtk-kt` has witness co-signing as a library, but no listed binary runs a witness (`rtk-witness` in spec 05). Add an `rtkd witness` or `rtk-broker witness` subcommand.
4. **Shared TLS and outbound-HTTP egress module.** It needs: the rustls TLS 1.3 config builder, ACME with renew-at-one-third, SPKI pinning, and HSTS; destination normalization, resolve-once IP pinning and DNS-rebinding defense; and pre-call vs post-call failure typing. `rtk-broker`, `rtk-sdk`, `rtk-federation`, `rtk-gateway`, `rtk-webhooks`, `rtk-bridges`, `rtk-links` (shortener) and `rtk-custodian` (adapters) all need it, and they sit on different layers. It belongs in one low crate (a new `rtk-net` above `rtk-crypto`, or a module in an existing low crate) so §17.3 normalization is not implemented twice.
5. **Layering conflicts to fix:**
   - The broker emits ping and member-delivery webhooks, but the Standard Webhooks dispatcher lives in `rtk-webhooks`, which sits above `rtk-broker`.
   - The broker serves link boxes, link fetch records and the `/r` locator page, while `rtk-links` sits above it.
   - Either move the broker-served parts down into `rtk-broker` (or `rtk-proto`), or have `rtkd-core` inject them into the broker through traits.
6. **Harness reach.** `rtk-harness` depends only on "the deterministic crates + stores", but several decisions it must replay live in other crates: the validation pipeline (`rtk-sdk`), the secrets decision core (`rtk-custodian`: MRA, Λ, tiers, CI-4′, E-INV), the KT independence and freshness functions (`rtk-kt`), and the burn-sync gate. Either let the harness depend on these crates (it is dev-time), or give each one an explicitly sans-I/O decision module. The secrets core is the largest; spec 06/07 propose a separate `rtk-secrets-core`.
7. **Responsibilities the crate table should list but doesn't:**
   - `rtk-sdk`: attachments (STREAM chunks, blob transfer), projections, archives, endpoint backups, introductions and the airlock, timers, the local search index, platform keystore/TPM machine binding, OIDC assertion check at human enrollment, external-key signing via agents/cards (BYOK), and the OHTTP client.
   - `rtk-broker`: the APNs/FCM push dispatcher, the OHTTP gateway side, the archive store, view-once claims, and franking records.
   - `rtkd-core`: the mDNS announcer, the file-drop and lazy-activation adapters, and cell construction for veiled use.
   - `rtk-crypto`: verifying external signatures (sshsig, OpenPGP detached, WebAuthn assertion envelope) and OPAQUE.
   - `rtk-mls` with `rtk-kt`: the signed approved-profile registry delivered through the release channel.
8. **Release signing tooling.** Threshold signing of native releases and built-in templates is build-time tooling outside every listed crate. Verification belongs to `rtk-kt`, but nothing owns producing the signatures.
9. **Inventory defect.** `SEC-7.11-PASSPORT` is used twice: section 06 "Use passport" and section 07 "Single-use use passport". Both map to `rtk-custodian` and appear once in each table above; the inventory should give the second one a distinct ID.
