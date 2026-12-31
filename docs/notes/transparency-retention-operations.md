# Native transparency and retention drivers

This note describes the native assembly for PRD §3.8, §7.6–§7.8, §8 and §19. The trust documents below are canonical RCE values of the named public Rust types. Private keys and credential values do not belong in any of these documents.

## Witness role

`rtkd witness-key --state-dir <directory> --name <C2SP-name>` provisions the encrypted role key and emits its public C2SP key. The operator signs a `rtk_kt::WitnessRecord` for that key and writes a `rtkd_core::roles::WitnessConfiguration` to `<directory>/witness/configuration.rce`. Its `initial_log` pins a log origin and public signing key. The TLS certificate chain is public configuration; the role reads its PKCS#8 DER private key from `<directory>/witness/tls-key.der`, which must be a regular file with mode `0600`.

Run `rtkd witness --state-dir <directory>`. The supervisor owns the witness child and its authenticated IPC lifetime. The witness exposes `add-checkpoint`, `register`, `policy` and `<SHA-256-origin-in-lowercase-hex>/checkpoint` below the configured HTTPS endpoint path. Registrations pin the first key for each origin, and changing a pin is refused. Pins and co-signed high-water marks survive a restart. The declared operator and infrastructure still determine whether a witness counts as independent; running multiple witnesses on one host does not create independence.

## Endpoint monitoring

Write a release- or org-provisioned `rtkd_core::monitoring::MonitoringConfiguration` to `<endpoint-state>/monitoring.rce` before starting the daemon. It supplies the pinned KT trust, broker HTTPS origin, optional release-log trust/endpoint, CA roots and explicit private-destination allowlist. Admission, explicit checkpoint refresh and monitoring retain one monotonic log anchor, and authenticated conflicting admission facts preserve evidence without replacing the prior device facts. The endpoint owns a bounded cycle every minute. It fetches its exact-match principal state and reaches configured witnesses directly through `rtk-net`, independently of the broker session. Witness failure clears freshness; authenticated conflicts preserve evidence and stop sending. Unexpected self keys and attributes remain owner alerts until the expected state is explicitly updated through `Endpoint::expect_kt_entry`.

`rtkd transparency-status --state-dir <endpoint-state>` prints the persisted monitoring state, unexpected-key alerts and observed operator-statement changes. Logged operator declarations enter the SDK's existing label evaluator. A later omission cannot remove an earlier adverse operator declaration from the label inputs.

## Journal witnessing and mirrors

The broker TOML's `[journal]` section accepts `witnessing = "<configuration.rce>"`. That file is a `rtk_broker::witnessing::JournalWitnessing`: the selected log origin, pinned witness policy, public TLS/network configuration and an absolute `retained_heads` path outside primary state and its backup set. The driver retains its durable record log beside the external heads with a `log.db` extension, reads both journals' real heads, requests consistency-checked C2SP co-signatures and atomically retains the verified `rtk_broker::WitnessedHeads` every minute. It also checkpoints signed audit heads, retained beside the journal heads with an `audit.rce` extension, and refreshes the hosted KT checkpoint's witness signatures. Unchanged heads reuse their existing log leaves, unchanged snapshots are not rewritten and unacknowledged offers are retried on the same link, and audit collection resumes at durable source cursors. A legacy primary-state record log is copied with its SQLite WAL into external retention before use, and an external log behind its retained anchor refuses startup. A missing witness quorum is an unavailable publication, never a manufactured signature.

Startup loads the external retained-head file automatically when witnessing is configured. An invalid trust binding, missing restore anchor or regressed journal fails closed. At startup, audit storage is replayed through its owning chain verifier and compared with every external audit anchor; keeping a signed head while deleting its records cannot pass. Publication authenticates the current signed heads and rechecks retained anchors by indexed position, while collection validates and appends only new source records. A failed restore cannot overwrite the external anchor. Federation peers receive witnessed-head snapshots over their existing authenticated links, check the sender's independently pinned log key and witness policy, reject regressions and changes to a retained key or witness policy, and durably retain the snapshots in their peer-head directory. An origin change requires a broker-signed succession and continued journal positions. Each partner pulls signed, sealed entries from its durable prefix through those positions. Only a verified copy checked against the owner's independently retained heads can supply a [partner recovery](../operations.md#get-both-journals-back-from-a-partner). A local SQLite journal remains `LocalOnly`; witnessing does not change its store qualification.

## Release acceptance

`rtkd release-update --state-dir <installer-state> --channel <configuration.rce> --install <artifact-path>` fetches a `rtkd_core::release::ReleasePackage` from the independently pinned HTTPS channel in `ReleaseConfiguration`. Before replacing the destination, it verifies the exact delivered artifact bytes, release threshold, inclusion, independent witness quorum and consistency with the previously accepted release head. The installer state pins its original trust configuration, records signer rotations and persists acceptance before the atomic file replacement. An installation failure can retry the same accepted artifact while its log is freshly witnessed; an unsigned downgrade cannot reset the accepted version. Before the first update of an existing installation, the signed installer supplies the public `installer_artifact` descriptor; its digest must match the destination and its version becomes an immutable initial floor. An existing destination without either accepted update state or that installer pin is refused. The broker is not the update channel. Downloads have a 35-minute absolute deadline and a 512 MiB response cap, allowing a full package at 256 KiB/s with connection overhead.

The release channel follows a logged change of its log or witnesses (`rtk_kt::TrustChange`, spec 05 §25 A2; [how one is made](../RELEASING.md#change-the-log-or-the-witnesses)) and keeps its accepted rollback floor. Do not erase an updater database to change trust: that erases the floor. The operator monitor does not follow such a change: it keeps the trust of its first observation, and replacing `monitoring.rce` alone does not authorize another. No broker or channel response can re-pin trust without the release signers and the witnesses that are replaced.

## Retention and accountability surfaces

An incident space starts with a 30-day evidence floor. When creating a space with a declared auditor, keep the template floor or choose a positive floor. A zero floor is refused even in the creation preview.

Enabling burn triggers uses the configured ceiling (normally 90 days). If your floor is longer, set an explicit ceiling at least as long as the floor, lower the floor or disable triggers. Otherwise the change returns `burn-conflicts-retention-floor`. A legal hold raises an existing ceiling to cover the hold.

The native `message.send` API accepts message retention overrides and inline attachment bytes through the SDK's existing encrypted blob transport. Inner retention levels raise floors or shorten ceilings; the native policy update carries its current envelope in the same journal-first policy-generation append. Automatic time and ceiling expiry use the existing copy decision machine, snapshot committed transport handoffs, retain signed tombstones and remove controlled broker copies under the space fence. Ordered `burn.sync` pages carry broker-signed metadata projections, keyed chain anchors and available tombstone proofs; delivery histories stay private, including for journal entries written before the projection existed. Proofless legacy notices advance synchronization without authorizing content deletion. The endpoint retains authenticated envelope generations and minimal verified-proof references. It resolves historical signer keys for an already authenticated held header's automatic expiry and for an exact previously verified proof; new explicit burns still require active authority. Later holds, rights withdrawal or device retirement cannot invalidate a committed burn (PRD §8.3, §8.6). An error in one space is recorded without preventing the other spaces from synchronizing; `BrokerClient::refresh_authority` applies them before refreshing authority state.

Member-facing burn and authority-feed anchors use HMAC-SHA-256 under a separate key derived from the broker seed. Removing delivery fields alone would still let a member test small delivery-set guesses against an original journal hash. The keyed anchors protect old entries too, while the authority/evidence journal bytes and witness roots stay unchanged. The signed member-feed documents use version 2 domains, so the broker and SDK must be upgraded together.

An endpoint moving from raw burn-feed anchors replays the native stream once into the private namespace. Verified tombstones, erasure facts and authenticated policy history remain intact. The old position, generation, coverage and time floors survive restart until migration completes, so a restored broker cannot refresh the feed from an older head during the transition. Aggregate authority hashes likewise rebind once under the version 2 signature while retaining position/time floors; subsequent hash forks remain refused.

`request.submit` accepts `independently_reproducible_evidence`. The request is refused with `burn-conflicts-acceptance-contract` when the configured evidence class expires before the acceptance and dispute deadlines. This requirement travels in the sealed, signed request and survives restart separately from its erasable content. Ordinary requests keep their existing wire and stored-record formats. The native `accept` operation checks each managed citation against its original sequencing time and applicable retention, and records a device-signed acceptance. `rtkd acceptance-evidence --state-dir <endpoint-state> --space <space> --request <request>` renders retained acceptance evidence, including the PRD's attestation after a cited message burns.

Native composed quotes use the same SDK checks as `Endpoint::reply`: the excerpt must occur in the referenced source, its digest must match, and current author restrictions apply. Quotes inherit absolute trigger and ceiling deadlines from their source, so waiting in an outbox or restarting does not renew the source lifetime. Native cross-posts use the existing SDK attachment re-encryption adapter.

`rtkd audit-log --database <broker-audit.db> --space <space> --from <position>` opens an existing database read-only and returns up to 256 broker-signed metadata records starting at that position (default 1). A file without the audit table is refused. The broker uses `rtk_retention::audit::AuditLog`, stable source identities and durable replay to avoid repeating records after restart. No body, plaintext hash or secret value is an audit subject.

`rtkd compact-tombstones --state-dir <endpoint-state> --space <space> --checkpoints <checkpoints.rce>` invokes the existing all-member covering-checkpoint verifier and atomically saves the proof with compact endpoint tombstones. Missing member signatures, a different epoch or mismatching sender chains leave the full tombstones intact. The server and any journal partners keep the deleted messages’ signed headers and burn authorizations in the append-only authority journal for restoration. These records contain no message text. The saved covering checkpoint also preserves chain state for still-live messages, so a later range can be compacted without reconstructing removed headers. Historical tombstone verification inputs and acceptance metadata survive the removal of content.

## Burns that wait for an event

The sequencer reads signed headers and receipts, never a body, so each event burn (§8.4) rests on something it can see and every member can check (§8.6). The evidence is in the space's log before the burn.

| Trigger | What fires it | What authorizes the tombstone | How a member checks it |
|---|---|---|---|
| `on-space-close` | A control message whose header claims `CloseSpace`, from an administrator, or from a party of a locked space, which has no administrator (§6.11) | The digest of that header | It applied the same statement itself |
| `after-ack` | A signed acknowledgment from every device that was a member when the message was sequenced, still is one, is in its audience and is not its sender's | The digests of those receipts, which the log publishes first (`Notice::Acknowledged`) | It works out the recipients from its own roster. Evidence that leaves one out contradicts the space |
| `on-operational-close` | The first `Complete`, `Cancel` or `DeadLetter` that a header claims for the request | The digest of that header | `RequestTimeline`, from its own log |
| `on-dispute-close` | The end of the dispute window after acceptance or lapse, or the resolution of a dispute | The digests of the statements that lead there, and the end of the window | `RequestTimeline`, from its own log |

A member decides what it still shows by the same events, without waiting for the tombstone. For a request it uses the request's own lifecycle, which knows more than the headers say: a named acceptance authority, or an operator's force-close. Where the sequencer cannot see such a statement, members burn their copies and the broker's ciphertext stays until the ceiling.

With `hide-until-floor`, a trigger that fires inside the floor hides the message everywhere at once, and the broker deletes it when the floor passes (§8.3).

## Closing a space

A closed space takes nothing new. The broker refuses messages, admissions, policy changes, join requests, registrations and new effect attempts. Links to the space stop serving, a call in it ends, its secrets are not used, and bridges, webhooks and agents act only in open spaces. A note-to-self space is not closed. Its members stay on the roster. They can read, search, export, report and burn what they hold, under the retention policy that was in force, and record the outcome of an effect that was under way. The one commit a closed space still takes is one that adds nobody, because it erases the keys of what burned (§8.1). Nothing reopens a closed space.

## Sharing history with a newcomer

A re-shared message (§7.3) carries the author's signed header, the sequencer's annotation and the exact body the header commits to, so the newcomer checks the author's words against the author's own commitment. It is addressed to the newcomers only and burns with the original. When the original burns, every member drops its copy; the broker's ciphertext of the copy stays until the copy's own deadline.

## Who opens, changes and closes a request, and what burns by it

A message belongs to a request when its signed header names it: the request itself, or a message whose header carries the request's ID or names it as its parent. `on-operational-close` and `on-dispute-close` wait for that request. The sequencer and a member that does not hold the request read signed headers and nothing else. A member that holds the request also reads the sealed statements, and its own lifecycle of the request decides what it still shows.

| Change | Who may make it | At the sequencer | At a member, from the header | At a member that holds the request |
|---|---|---|---|---|
| Submit | A member that may send requests | Records the requester's device | Records the requester | The request is open |
| Claim | A member with `claim`, while no other claim runs and the request is open | Fences it by generation | The same rule. A holder that left or was revoked no longer counts | The latest generation holds it |
| Renew, decline | The holder, at its generation, within its lease | Fenced | The same rule | Lease longer, or claim gone |
| Complete (a result) | The holder, at its generation, within its lease | Operational close | The same rule | Operational close, if it accepts the result |
| Cancel | The holder, as above, or the requester's device | Operational close | The same rule | The requester cancels; a claimed request closes once its holder stopped |
| Dead-letter | The holder, as above | Operational close. The holder may redrive it | The same rule | Operational close until it is redriven |
| Redrive | The holder | Not stated in the header | Unknown | Open again. What burned stays burned |
| Accept | The requester, or the acceptance authority the sealed request names | Counts from the requester only | The same rule | Counts from both |
| Dispute | The requester or that authority | Counts from anybody, because the broker cannot see whom the sealed request names | The same rule, for the same reason | Counts from those two only |
| Resolve a dispute | The requester or that authority | Counts from the requester only | The same rule | Counts from both |
| Lapse | Time: no acceptance, or the end of the dispute window | Follows from the times above | The same rule | The same |
| Force-close | A holder of `space:admin` | Not a close for burns | Unknown without the request | Operational close |

The operational close burns `on-operational-close`: the inputs. A result never carries that trigger, because it is what the close brings. The end of the dispute burns `on-dispute-close`: the evidence. `RequestParties` in `rtk-retention` holds the rule for headers, so a member never deletes on a statement of somebody who may not make it, also when the sequencer let it through.

A dispute by anybody else therefore keeps something only where the request cannot be read: the ciphertext at the broker, and the copy of a member that does not hold the request. It never deletes anything. It lasts until the requester resolves it, and at most until the space's retention ceiling. There always is one, because a space without a finite ceiling takes no trigger that waits for a request (§8.1). A member that holds the request deletes when its own lifecycle says so.

A member deletes when a closure happens, not when somebody reads. For a closure by time alone the daemon looks once a minute.

## Size padding

Every sealed message and attachment is padded to the space's size buckets (§5), or to 256, 1024, 4096, 16384 and 65536 bytes in a space that chose none. Anything larger is padded to a multiple of the largest bucket.

## Integration boundaries

[Direct succession](succession.md) requires an intact common tip. Broker equivocation still needs a new group and a handoff from before the fork (§7.7, §18.4). Broker-side tombstone compaction, per-attachment overrides and complete link/webhook/bridge export assembly still need their remaining production integration; the existing pure verifiers do not establish those paths by themselves. Operator-statement inclusion also remains optional at broker startup, and protected identity lifecycle owners must call `Endpoint::expect_kt_entry` after an authorized self change. Historical envelope provenance is needed to distinguish a message override from the former space default when a later policy extends the ceiling; the native hold regression currently covers a raised floor that crosses the earlier ceiling. The implementation report records these boundaries as partial, rather than as a PRD refusal or as completed behavior.

## Checking retention and external copies

A bridge that leaves a space stops carrying messages. While the bridge service still runs, it checks for global burns of its earlier posts using their exact message references. It can request deletion of those platform objects without rejoining. The burn answer lists the platforms attached when the message was sent. A detached bridge cannot send a new report into the space, so the answer can remain unknown even after a successful deletion request. A platform can retain a copy.

Use `space.get` or `space.list` to check the current `retention` floor and ceiling, `auditor` and `default_burn`. Each device records `retention_changes` in generation order, including changes received while catching up. A legal hold raises the floor and raises the ceiling if necessary.

Ordinary edits to `space.policy.set_envelope` change the default for future sends. To shorten existing chat lifetimes too, choose an at-time or after-duration default and set `existing_messages` to `preview` for a warning without a change. Use `confirm-irreversible` to apply it. This cannot be undone. It covers messages through the editor's applied position when confirming. An after-duration timer counts from each message's original sequencing time. A later edit cannot lengthen it. State controls, checkpoints and messages with read, acknowledgment or closure triggers keep their signed rules. Floors still apply. Custodians retire archived keys for affected messages even before the new timer expires. New snapshot links cannot outlive the shortened source lifetime. A backup made earlier keeps its own expiry. An endpoint that knows the timer excludes those messages on restore.

Burn and message explanations include exact-message exports from the private delivery spaces this device can read. A webhook executor sends the original audience a signed declaration of the possible exposure. This carries no private request or sink URL. The executor can see the outcome and, during detail retention, the named sink. Use `rtk explain disclosure` with the ledger ID for the authorized destination and revocation time. A reduced entry still records that an exposure may have occurred.

`rtk security guarantee SPACE --guarantee burn-and-expiry` shows compliant deletion, signed claims and conditional key erasure separately. The evidence status and checks say which claims this build can establish. A valid chain cannot establish deletion. A recipient who gets a valid time-based tombstone cannot tell whether the broker deliberately withheld the message or delivery was slow. Delivery latency monitoring can reveal patterns.

## PostgreSQL clusters for the primary and the journals

Read on 2026-12-30 for the layout in [operations](../operations.md#several-brokers-over-one-postgresql-database) (PRD §25 C3).

- **PostgreSQL** ([versioning policy](https://www.postgresql.org/support/versioning/)): community support ends for 17 on 8 November 2029, for 18 on 14 November 2030, for 19 on 19 November 2031. A release after such a day no longer supports that major. `rtk-store-pg` refuses anything older than 17. The test suite runs on 18 only.
- **Patroni 5.0** ([replication modes](https://patroni.github.io/latest/replication_modes.html), [YAML](https://patroni.github.io/latest/yaml_configuration.html), [watchdog](https://patroni.github.io/latest/watchdog.html)): `synchronous_mode: quorum` keeps `synchronous_standby_names` at `ANY N (…)`, with N from `synchronous_node_count`. With `synchronous_mode_strict` and no standby it names the last known voters, or a placeholder that nobody matches, so writes wait. A client may still set `synchronous_commit` lower for itself. `rtk-store-pg` sets it to `on` in each session. A commit whose wait is cancelled is visible and may be lost, which is why the store treats an interrupted commit as unknown. `watchdog.mode: required` keeps a node without a working watchdog from leading.
- **CloudNativePG** ([replication](https://github.com/cloudnative-pg/cloudnative-pg/blob/main/docs/src/replication.md), main branch): `postgresql.synchronous` with `method: any`, `number: 1` gives `ANY 1 ("foo-1","foo-2","foo-3")`. `dataDurability` is `required` unless set. `preferred` shrinks the list and at last turns synchronous replication off.
