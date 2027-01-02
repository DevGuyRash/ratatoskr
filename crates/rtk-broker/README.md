# Broker and sequencer

`rtk-broker [--restore] CONFIG.toml` runs the standalone server. `rtkd broker --config CONFIG.toml [--restored] [--announce-lan]` runs the same library. `rtk up` runs it embedded, with a configuration the daemon writes. [`config.rs`](src/config.rs) documents every setting. The configuration holds no secret: keys and credentials are owner-only files that it names, and relative paths are resolved against `state.dir`.

## Journals in an object store

The authority and execution-evidence journals are the broker's commit log (PRD §19). On the same disk as the primary they are lost with it, and a restore from a backup then fails closed for authority changes and E2/E3 effects. An S3-compatible object store keeps both elsewhere. In place of `[journal.authority]` and `[journal.evidence]`:

```toml
[journal.object_store]
endpoint = "https://s3.eu-central-1.amazonaws.com/my-bucket/broker"
region = "eu-central-1"
credentials = "object-store.credentials"
retention_days = 37
synchronous_ack_domains = ["eu-central-1a", "eu-central-1b"]

[journal.object_store.primary]
storage = ["broker-host-disk"]
credentials = ["broker-host-user"]
backup_repositories = ["backup-bucket"]

[journal.object_store.journal]
storage = ["my-bucket"]
credentials = ["journal-writer-role"]
```

- **Credentials:** the file holds the access-key ID, the secret access key and an optional session token, one per line, with mode 0600. It is read for every request, so replacing it rotates the credential without a restart.
- **What the store is trusted with:** keeping the objects, nothing else. Each object carries a code made with a key that is never in the bucket. A single broker derives that key from `state.dir/broker.seed`. The brokers of a cluster share their journals, so they need a key file, which `key = "journal.key"` in `[journal.object_store]` names on each node. A node of a cluster does not start without it. Which file depends on the journals: when a single broker already wrote them, export the key they carry with `rtk-broker --export-journal-key STATE_DIR journal.key`; for new journals make one with `(umask 077; openssl rand -hex 32 > journal.key)`. When an object was changed, moved or written by somebody else, the broker starts with `mode FailClosed`, serves only cursor reads, and names the object in a line that starts with `journal-failure`.
- **Keep the key:** without `broker.seed`, or the key file of a cluster, the journals cannot be read again. Keep a copy apart from the disk, and never in the bucket. A restore without the seed is refused. The key cannot be replaced: objects under a retention lock cannot be written again, and with another key the broker starts with `mode FailClosed` until the old one is back. If the key leaks, protect the bucket's write credential, because the two together are enough to forge a record.
- **When somebody puts older objects back:** the broker numbers each version of what it changes in the bucket and refuses an older one, so it starts with `mode FailClosed` and names the object. Do not give its credential `s3:DeleteObject`; it deletes nothing. Whoever runs the store itself could still withhold the newest objects. The primary shows that, and after a restore from an older backup only the last witnessed heads do. So after such a restore compare the removals of members and devices made since the last witness cycle, normally the last minute, with the list you have, and repeat what is missing.
- **What the bucket needs:** versioning, object lock, and conditional writes (`If-Match` and `If-None-Match`). On AWS the credential needs `s3:GetObject`, `s3:PutObject`, `s3:GetObjectRetention` and `s3:PutObjectRetention` on the prefix, and `s3:ListBucket` on the bucket: without that one, S3 refuses a read of a missing object instead of reporting it missing. The broker tests the conditional writes and the lock at every start and refuses to start without them.

If a journal store cannot be reached at startup, a broker with a readable primary starts in `FailClosed`. Existing members can use cursor reads. Restore connectivity and restart to check and replay both journals before resuming writes. An unavailable evidence journal leaves uncertain attempts marked `outcome-unknown: evidence-gap`. A configuration error or incompatible primary still prevents startup.
- **What you declare:** the broker cannot see what the primary shares with the store, or where the store keeps a write before acknowledging it. State it truthfully. `retention_days` must be at least `operator.backup_retention_days` + 7.
- **Private stores:** `ca` names the CA certificate (PEM), and `addresses` lists the store's private addresses, which are refused otherwise.
- **Choose before the first start.** Journals are not moved from one store to another.
- **Cost:** a journaled event takes about twelve requests, each over its own TLS connection. A start reads both journals from the beginning, one entry at a time.

Cluster members can start together. Each start leaves two small probe objects per journal under names beginning with `_rtk_`. Allow conditional writes and reads there. When brokers add different scopes together, each checks that the retained registry contains its scope before writing the head. Witnessing checks up to 16 heads at once and shares the authority heads with audit collection. A failed check leaves the previous checkpoint in place.

If the store stops answering after startup has checked the journals and taken the key log’s generation, members can still read with a verified local log. The broker matches the latest applied publication to the exact journal hash and checks its authentication and the log it continues. A change that needs the unavailable journal can return `journal-unavailable`. Retry the same request when the store answers. If the log needs more history to establish who may connect, the broker retries one second after each failed rebuild. It cannot safely admit devices from an older list. A failed initial journal inspection still follows the restore rules below.

When a Raft member falls behind, a batch of up to 64 entries may exceed the time available before the next heartbeat. The leader retries smaller batches without extending the lease.

For the embedded broker, put the same `[journal…]` tables in `broker/journal.toml` under the daemon's state directory before the first `rtk up`. Set `backup_retention_days` in `broker/storage.toml` to the actual upper bound after deletion. An object store requires it. Set `encryption_layer` to "volume", "storage-layer" or "none" and give the actual method in `at_rest_encryption`. All three are top-level TOML settings. Omitted facts are unknown. The journal lock alone says nothing about how long copies survive.

## Restoring from a backup

The journals prove themselves complete only against heads that independent witnesses co-signed and that are kept apart from the broker. `journal.witnessing` names the witness policy: a `.json` file with the fields of [`JournalWitnessing`](src/witnessing.rs), whose `retained_heads` is an absolute path outside `state.dir` and its backups. The broker publishes heads there once a minute. The witness log and the audit log are kept beside them, because a restore must not rewind either: keep that directory on another disk than `state.dir`.

To restore, stop the broker, put back `state.dir` and every database, and start once with `--restore`. With `journal.witnessing` the broker finds the retained heads by itself; otherwise set `journal.witnessed_heads` to a file of heads. The start line says `mode Serving` when everything committed since the backup was applied. Without those heads it says `mode FailClosed`, and only cursor reads are served. Then a session reads the messages stored for it and nothing else: somebody removed since the backup may still be on the old roster, so attachments and everything about other people come back only when the journals are complete. A space or principal that is newer than the last published heads is restored too, and named in a line that starts with `unwitnessed`: its chain is unbroken, but only the journal says that it is whole.

When federating, read [what partners learn and retain](../../docs/operations.md#share-spaces-with-another-organizations-server). Witnessed journals travel as sealed, signed entries in the background. A partner checks the retained chains with `rtk-broker --mirror-status OWNER config.toml` and can return a sealed file with `rtk-broker --export-mirror OWNER NEW_FILE config.toml`. Use the federation DNS names from the configuration. Send a successful export privately to the verified owner.

After losing the journals, make a new verified copy into empty journal stores. **Never start a newer database on an older image of the journals.** A rollback of the entire pair can erase the evidence of later work. Keep both journals outside the primary backup set. Restore all SQLite shards together from one consistent backup, including relocated spaces.

On a stopped backup copy with its original seed, `journal.witnessing` and the latest independent heads, use `rtk-broker --recover-journals PEER config.toml` or `rtk-broker --import-journals FILE config.toml`. A failed download leaves the stores untouched. A record beside the evidence journal pins the verified target before the first copied entry. While that record says copying is in progress, no member starts on these stores, even with a genuine earlier `state.dir/partner-recovery.rce`. Repeat an interrupted import with the same verified target. A matching prefix can be extended. If the importer stopped after taking a generation needed by the next entry, resume on that machine or preserve the stores and use empty ones for a new verified copy.

If the broker cannot read the record or the primary names a finished recovery missing from the journals, it starts in `FailClosed` and serves only cursor reads. Look for `journal-failure evidence scope=Deployment` and the affected object, normally `recovery/head`. The broker marks and lists uncertain requests, leaves the note in place and records no completion.

Follow with the usual `--restore` and inspect the failure, evidence-gap and unwitnessed reports. Import cannot make local journals independent. The broker replays the journals, lists uncertain requests in `state.dir/partner-gaps.txt`, journals outstanding marks, then records completion in the primary. A backup from before completion goes through this check against its own requests. A backup from after completion just replays later entries. A mirror accounts only for the witnessed positions. See [the recovery procedure](../../docs/operations.md#get-both-journals-back-from-a-partner).

**A member of a Raft cluster** returns in the same way, with its `[lease]` table as it is. Never take that table out to get a member started: it would serve without the majority.

1. Stop every member, and keep all of them off during the import. The program does not check this.
2. Before you put a backup back, copy each member's latest Raft state away from what the backup overwrites: the file that `lease.path` names, with its `-wal` and `-shm` files. A relative path lies in `state.dir`. Put the copy back afterwards. An older Raft state from the backup can lose leases that the majority granted since.
3. If a member's latest Raft state is lost, that member stays off, and an empty Raft state is no replacement: the broker refuses to start with one. The others finish the return without it, also when it is the member that has to import: import there, leave it off afterwards and start the others. Then [give it a new identity](#a-member-that-lost-its-raft-state).
4. Import on the member whose copy the partner holds, and start it with `--restore`. When no request needs a new mark, it can start before a majority is available. Start the other members with their intact Raft states. Wait for a majority and the returned member's log line `authority journal accepted this server's generation` for this start (enable info logging). The member retries about every ten seconds. The line confirms that the journal accepted the generation granted by the majority. The presence of `state.dir/generation` proves no takeover. It can contain an older grant, and the broker writes a new grant there before fencing the journal. If stopped early, a file covering the journal's generation can allow an ordinary restart. If the file is behind, confirm that the original is off and repeat `--restore`.
5. When a request still needs a mark, a member that starts serves nothing until the mark is in the journal, and that needs the majority. Meanwhile it links only the other members, and only for what they agree on: clients, publishers, partners and the ordinary work between members stay shut out. So start the members together. The first one that gets the majority writes the marks and records the return as finished, and the others go on from there. A start that is given up loses nothing and can be repeated.

#### A member that lost its Raft state

A member that forgot what it had voted for could vote twice in one term, so it comes back only as another member. Its place goes to a new identity, and the majority of the others agrees to that.

1. Stop the member. Keep its `state.dir`, and move `broker.seed` in it away to a safe place. Its partners know the member by that key, so if it still has to bring journals back from one, do that first.
2. Start it once. It makes a new `broker.seed`, refuses to start because `members` does not name it, and says its new member ID and key.
3. In the configuration of every member, put the new ID in the place of the old one in `members`, name the old one in `former = ["OLD-ID"]` beside it, and put the new key in the place of the old one under `[[federation.peers]]`. Partners pin the new key too.
4. Stop the other members and start all of them. Whichever leads hands the new one the state, and then both the old majority and the new one agree to the change. No lease is granted by a member that `former` names, and nothing it says is heard.
5. When the change is through, the log says `the majority gave the places of former members to others`. Take `former` out again at the next restart of all members.

The same steps replace a member whose machine is gone, with a new `state.dir` that has the cluster's `cluster.seed`.

If a restored standalone broker needs a new journal log origin, first complete `--restore`, verify serving mode and stop it. Run `rtk-broker --continue-journal-log NEW_ORIGIN config.toml` with the old witnessing configuration to sign the transition. Then set its origin to NEW_ORIGIN and its retained heads path to a fresh absolute path outside broker state. Preserve the old directory, copy its audit database to the new audit database path while stopped, and register the new origin with the witnesses before restarting. Keep the same broker seed, signing key and witness policy.

The broker also recognizes a copy that nobody announced. The file `state.dir/place` names the machine, the path and the file itself for which it was written. A state whose `place` is missing or does not fit starts as if `--restore` had been given, at every start until its journals prove complete; then it claims its new place. So a changed disk or machine counts as a restore too. `rtkd server backup --final` and `rtkd server restore` move a server with its claim. A snapshot of the whole machine, or files written back over the existing ones, cannot be told from the original by this file: start once with `--restore` after that.

Each start also takes the next generation of the log's own scope in the authority journal and notes it in `state.dir/generation`. If the journal is further than the note, another broker went on from a copy of this state, or this state is an older copy itself. Then the broker does not start and says so. One that runs looks every ten seconds, ends its sessions and serves only cursor reads from then on. This works where the journals are kept apart from the state, and only as long as the broker can read them. One process at a time runs on a `state.dir`.

The key transparency log is completed from the authority journal, to the same heads that members and witnesses saw. It needs the broker's own seed for that. `state.dir/broker.seed` never changes, so keep a copy of it apart from the disk: with the seed, the journals and the witnessed heads, a broker comes back even when `state.dir` is lost completely. The journals hold no messages and no attachments, so of those a restore has what the last backup had. Each record of the log in the journal also carries a code made with a key derived from that seed, whatever store the journal is in, so somebody who can write to the journal cannot put a device into the log. While the log cannot be completed, or the journal holds a record that this broker did not write, the broker serves no part of it, opens no sessions except for cursor reads in `FailClosed`, and says `key-transparency incomplete`. Journals on the broker's own disk come back from the same backup as the log and cannot show that it is current, so after such a restore the log is not served either; who may connect is then decided by the entries it holds. The audit log does not record messages sent after a restore until their sequence numbers pass those it had recorded before.

## Hot spaces

While a journal request waits for storage, other spaces can still use the SQLite writer. Leave the empty `<database>.rtk-*` lock files beside each primary database in place while any process uses it. The operating system releases the locks when the process exits. No lock file carries recovery state. During catch-up, allow room beside the database for an anonymous temporary file up to the size of the missing journal suffix.

On PostgreSQL use the same `[[store.spaces]]` and `weight` settings below, omitting `database`. Each broker admits one sequenced writer per space before checking out a primary connection. Other spaces can use the remaining connections. When all writer slots are busy, continuously queued spaces share admissions by weight (default 1). A weight of 4 buys four turns for each turn of an equally backlogged default space. The shares apply within this broker, across sequenced transactions, independently of the time a transaction takes.

On SQLite, one database has one writer. `[[store.spaces]]` gives a space its own database, a larger share of its database's writer, or both (PRD §15.2):

```toml
[store]
backend = "sqlite"
path = "primary.db"

[[store.spaces]]
space = "space:…"
database = "hot.db"
weight = 4
```

The space moves when the broker next acquires its lease, which is at its first use after a restart. It stays there when the entry is removed, and is never moved back into a database it left. An interrupted move is finished at the next start. Back up all databases together, and restore them to the same paths: a copy of a moved database elsewhere is refused.

## On a local network

`server.client_ca` admits only clients with a certificate from that CA, which makes TLS mutual (PRD §5.1). `rtkd broker --announce-lan`, which requires it, announces over mDNS that a sequencer is present, its port and its addresses. A daemon follows the announcement when its `lan.json` approves the network; see [the daemon's README](../rtkd-core/README.md#a-sequencer-on-the-lan).

## Push

`[push]` names the provider credentials: `fcm_credentials`, or `apns_credentials` with `apns_topic`. Without them a registration answers `capability-absent`. Devices register through the SDK or the [C ABI](../rtk-ffi/README.md) and present their token at every connection, because the broker keeps it only in memory. An empty token withdraws it.

### Public KT lookup and relay limits (§5, §13.3, §13.9)

A public handle lookup needs no login. Direct callers and undeclared OHTTP senders share `rate.lookups` at each source IP, including unsuccessful lookups. An authenticated introduction card read also spends the caller's identity and organization allowances. Before enabling a relay, disclose that the relay sees and limits client addresses while the broker sees a common egress address and limits its aggregate traffic. The relay and broker must be independent for oblivious fetch protection.

In the gateway's TOML, declare each dedicated relay egress address with its own allowance. For example, two thousand lookups per minute on one relay would use the following table.

```toml
[oblivious_gateway.relay_lookups."192.0.2.1"]
count = 2000
per_ms = 60000
```

Use the socket peer the broker actually sees. Never list a general reverse proxy or a shared NAT as a dedicated relay. Each listed address has an independent KT counter for OHTTP. A zero global lookup count disables all lookups. The separate envelope work limit still applies. HTTP 429 inside the response names the spent allowance with `kt-lookup-address-limit` or `kt-lookup-relay-limit`.

The same table selects which OHTTP senders get 50 times the configured counts for envelopes (`rate.oblivious_requests`), directory searches (`rate.directory_searches`), link fetches (`rate.link_fetches`) and feeds (`rate.feeds`). The gateway currently rejects feed paths before they reach the feed limiter. An unlisted relay shares the ordinary limits for its source address across all its clients, including the envelope limit of 120 per minute by default. IPv4 and its IPv4-mapped IPv6 form count as one address. An exhausted envelope allowance returns HTTP 429 before the gateway opens the request.

This repository supplies a ciphertext forwarder without an inbound relay server. Relay operators must count every incoming envelope by the connecting client's address before forwarding, including requests that will miss. Because the relay cannot inspect the request, apply this limit to all envelopes. Return an outer HTTP 429 when the client address limit is reached. Never forward client addresses, cookies or identifiers to the gateway.

### Concurrent sends (§15.1)

Connections prepare a message's recipient pointers, burn candidates and acknowledgment audience on the bounded compute pool. A slow preparation reserves no log position. The space writer checks the roster under the same fence that protects acceptance and queue limits. A membership change invalidates the proposal. After three attempts with a changing roster, the sender receives `overloaded` with a retry delay. Retry the same signed request and idempotency key.
