# Reference gateway

`rtk-gateway` is a separately versioned HTTPS endpoint built through `rtk-sdk` and its public service re-exports. It holds its own MLS device state and starts its own custodian process over authenticated Unix IPC. It has no dependency on a running daemon or on the `rtkd-core` crate. `tests/dependency_boundary.rs` checks the shipped dependency graph.

Encryption ends at the declared gateway operator. Responses can also be read by the delegate's fetch service, model provider and their logs. These services are outside Ratatoskr's control. Delegates are GD and their external tools are X0; the gateway does not wake them. The current process construction earns SC-3 and refuses S2 secret use with `unsupported-for-recipient`. The complete R1 contract remains **unproven in this build**; see the limitations below.

## Installing it

Under a daemon, the gateway is installed from its own release channel. The `ratatoskr` package brings that channel's trust as `share/ratatoskr/channels/rtk-gateway.rce`, and no caller can name another. `rtk install` keeps a copy at `gateway/channel.rce` under the daemon's state directory, because the installed daemon does not run from the package. A copy that is there already is used first and never replaced. Under a system install an administrator still has to put the copy there, because its daemon runs outside the package too. `rtk gateway install` downloads the current release, checks its threshold signatures, release-log inclusion and witnesses, and writes the program only if all of them hold. Running it again updates the gateway and refuses a rollback. `rtk gateway start` runs only a program that still is the accepted release, and an update takes effect at the next start. For development, build it with `cargo build -p rtk-gateway`.

## Bringing a gateway into service

An operator does this with the shipped programs alone. `crates/rtk-e2e/tests/gateway.rs` walks the same path.

1. **Get the organization's connection file.** Whoever runs the organization's server has `connection.toml` (`rtkd server init` writes it). It is public. It names the broker, the organization and the key-transparency log this gateway will trust, so compare its fingerprint with the server's operator over another channel. `declare` prints it.
2. **Write `gateway.json`.** It holds paths and names, never a credential or a key.

   ```json
   {
     "state": "/var/lib/rtk-gateway",
     "listen": "0.0.0.0:8443",
     "origin": "https://gateway.example.org:8443",
     "tls_certificate": "/etc/rtk-gateway/tls.crt",
     "tls_key": "/etc/rtk-gateway/tls.key",
     "connection": "/etc/rtk-gateway/connection.toml"
   }
   ```

3. **Declare who operates it.** `rtk-gateway declare gateway.json "Acme Gateways" "Acme hosting account"` records the operator and the infrastructure, signed with a key that is made on this machine. There is no default. Without the declaration `run` ends with `policy-denied` before it opens anything. The operator is part of the gateway's certificate and cannot change after enrollment. The infrastructure can: stop the gateway, declare again and start it.
4. **Enroll it as a principal of its own.** The organization's operator runs `rtk enroll --issue-ticket --operated-by "Acme Gateways"` and hands the ticket over. `rtk-gateway enroll gateway.json @ticket` prints a claim. The organization's operator redeems it with `rtk --json enroll --redeem CLAIM > reply`, and `rtk-gateway install gateway.json @reply` installs the answer. A ticket that names another operator, or none, is refused. Members see the principal as a service with key custody `operated-by Acme Gateways`, so it can never be in a direct space.
5. **Run it.** `rtk-gateway run gateway.json`, or `rtk gateway start` under a daemon. It reads revocations and burns from the broker every five seconds, and the transparency log, the broker's operator statement and the members' identity journals every minute. If it cannot, it says so once on stderr and the SDK refuses operations when the inputs pass their bounds (PRD §3.9). It needs no feed files.
6. **Join a space.** `rtk-gateway join gateway.json SPACE "what it is for"` asks for ordinary membership of a space that takes requests to join. Whoever approves sees with `rtk join list` that a service asks, who holds its keys, where it runs and whether that is on the host's side. Into a host-confidential space they first compare the `code` that `join` printed with you, on a call or in person. After `rtk join approve` the gateway finishes the join by itself, also across a restart, and every member finds it among the space's plaintext recipients.
7. **Create a delegate.** `rtk delegate create --args '{"class": "GD", …}'`, or `rtk-gateway call gateway.json delegate.create '{"class": "GD", …}'`, takes the space, the threads, the rights and an expiry of at most one hour (PRD §3.9). Name the agent by a principal ID of its own; a member's is refused, because members read this name beside what the agent writes. `services` lists who else receives what it reads, such as its model provider: `[{"name": "…", "operator": "…"}]`. While a delegate names none, the members are told that nobody named them. The members are told first. The credential is a private file under `delegate-handoffs` in the state directory, named by the answer's `credential_proposal`. It holds exactly what follows `Authorization: Bearer `. Give it to the agent and delete it. It is removed when it expires.
8. **Members open their words to it.** A delegate reads what an author wrote only if that author allows it (PRD §13.5, §12.9). In the space, each author runs `rtk consent publish-derivatives --args '{"space": "SPACE", "value": "allow"}'` once. It holds for what they send from then on, unless a message says otherwise, and also lets members quote, cross-post and snapshot it elsewhere. Who decided less there before is refused, and opens it again with `rtk consent widen SPACE`: it shows what that means, and a code to repeat it with. Their daemon keeps the decision in force: it counts for an hour and is renewed while the daemon runs and is connected. To an agent, a message whose author did not allow it does not exist: `not-found`. The operator sees whose messages are closed, and in which space, under `closed` in `rtk-gateway status`.

   When an author's permission lapses, `inbox` and `inbox.watch` keep reading later messages. A `withheld.` prefix on `next_cursor` means some mail is waiting for permission. The gateway keeps the positions private. Pass the entire cursor back unchanged with the same delegate, threads and filters, even after an empty page. Save it only after processing the whole page. This acknowledges that page for this reader. Starting over or replaying an older cursor can repeat messages. Use the message reference to recognize repeats after an interrupted response.

   New mail arrives in space sequence order. Each poll checks up to 128 earlier waits before scanning new mail. A permission update restarts that check at the oldest outstanding position. Messages released together arrive in sequence order across pages, possibly after newer mail. A gateway restart preserves the cursor in `gateway.db`. Two readers can advance independently. Revocation removes the delegate's checkpoints.

**Requests for work.** The gateway declines what members request until a delegate with the right `claim` exists; from then on it takes in requests for the operation `send`, which such a delegate can claim and answer. A request whose author did not open their words (step 8) is `not-found` to it. Taking in requests holds for every space of the gateway and is not withdrawn: once the last such delegate has ended, after at most an hour, requests are still taken in, but nobody claims them until you create another.

`rtk-gateway status` shows the gateway, `stop` ends it, and `call` also takes `request.get`, `delegate.revoke` and `space.leave`. These commands use a private socket in the state directory that only the gateway's own user can open. SIGTERM and SIGINT stop it cleanly.

**Taking it out of service.** `delegate.revoke` ends a delegate at once, with everything it had queued, and for good: give its agent a new principal ID to let it in again. When a member removes the gateway from a space, or its device is revoked, its delegates there are refused as soon as the gateway learns of it, and in any case once its revocation feed is older than five minutes.

**Moving it.** A gateway that is declared to run on the host's side, and that a space does not permit there, leaves that space by itself, before it fetches or serves anything there again, if the host must not read the space or its members were told something else. What it stored before the move stays in its state directory: delete that if the host must not have it. A request to join that was made under another declaration ends as `not-admitted`; ask again.

**When the organization's root changes.** A gateway follows a rotation that the old root and the organization's signers approved: it asks its broker at start and every minute, and keeps the new root across restarts. Nothing has to be done. A root that was declared compromised is not followed, and every operation that depends on the organization is refused from then on. After the organization replaced such a root, bring the gateway into service again: a new state directory, the new connection file with its fingerprint compared, a new ticket, and a request to join each space. The organization may have had to replace its members' credentials too, and a gateway takes none from elsewhere.

**A gateway on the host's side.** The broker's signed operator statement names who operates the host. A gateway whose operator or infrastructure is one of those parties is host-operated (PRD §3.4, path 4). A host-confidential space does not admit it, even if an approver says yes. The same holds for a service that declares nothing. Elsewhere it lowers the space's label, and publishing it needs the space's permission for host exports.

Under a daemon the gateway is a separate program with its own state and custodian. `rtk gateway start` takes the declared operator and infrastructure, the listen address and, as `custodian`, the device that `declare` printed. All four have to match.

## Examined assistants

An assistant leaves `not yet examined` through an examination record: a JSON `ExaminationRecord` that holds the dated classification and the release authority's signatures and log evidence over it. `release_trust` in the configuration pins that authority. List record files under `examinations` to import them at start, before the delegates that need them, or send one to the running gateway with `rtk gateway examine --args '{"assistant":"muse","record":{…}}'`. A null `record` records this operator's own failed check, which needs no signature and closes the assistant's access. The gate applies to delegates that are created with `"assistant": "muse"` or its like. The gateway cannot recognize an assistant that its operator does not name. Producing a record takes a real examination of the assistant through its own user-facing tools and the release signers. This repository contains none.

## Delegates that sign, links and TLS

A delegate that can sign is provisioned in the configuration: `delegates` lists its registration, with its Ed25519 key as holder and signature key, and a private file with its capability. `links` lists L3 links: the signed creation and the `Authorization` value that `rtk link create` gave their creator, each in a file (`{"creation": "link.json", "credential": "link.credential"}`; the second must be private). They are taken up at the next start. An entry that has expired or was revoked is skipped with a warning; the others are served. Grokbot, Muse and Dots registrations need a current, release-verified classification pass. All three begin `not yet examined` at the R0/X0/no-wake construction floor.

TLS is mandatory and uses `rtk-net`'s TLS 1.3 configuration. There is no TLS verification bypass towards the broker either. The listener bounds connections, HTTP bodies, handshake/header/body waits, and long polls. Losing the required custodian stops the gateway. The child also exits when its inherited parent pipe closes.

## HTTP contracts

| Route | Contract |
|---|---|
| `GET /`, `GET /l0/...` | Plain-text, untrusted instruction pages with the R0 upgrade path and operator disclosure. No sealed content. |
| `GET /openapi.json` | `rtk-api` request, response and outcome schemas with gateway bearer security. |
| `POST /v1/operations/{operation}` | `rtk-api` JSON arguments and capability-identified response envelopes. Supports message read/send/reply, inbox, explicit request submission, claims and results. |
| `POST /v1/operations/inbox.watch` | Bounded SSE pages with `event: response` and an explicit `event: end`. Ordinary inbox requests support waits up to 30 seconds. |
| `POST /mcp` | JSON-RPC initialization, tool discovery and tool calls using the shared `rtk-api` schemas. |
| `GET /.well-known/agent-card.json`, `POST /a2a` | A2A card and `message/send` containing one explicit typed data operation. Prose cannot become an operation under gateway authority. |
| `GET /classification/{grokbot,muse,dots}` | Examined evidence and construction floor reported separately. |
| `GET /l/{id}`, `POST /l/{id}` | Installed L3 links through `rtk-links::GatewayStore`. View links: once-mode GET supplies instructions and POST consumes the read. Drop boxes: GET supplies instructions; POST deposits its body as content. 200 means the receiver took it, 404 that nothing was left, 503 that this request did nothing and 202 that it may still be taken. The last two name an `Idempotency-Key`: the same body sent again with it is never left twice. |

REST/MCP/A2A delegates send the base64url encoding of their Biscuit in `Authorization: Bearer …`. Signed delegates also supply the RFC 9421 headers produced by `rtk-sdk::services::http_signatures`, binding the effective HTTPS URI, method, body digest, timestamps and a unique nonce. Nonces persist across restart. Credentials in URL queries or paths are rejected, recognized bearer delegates are revoked, and no credential or supplied URL is logged. Use fresh signature nonces when retrying; preserve the operation's idempotency key so the durable SDK operation is deduplicated.

L3 links use a separate generated 128-bit credential issued by `rtk-links`, also exclusively in `Authorization`. Provision the signed creation document and credential with `LinkFile`; import confirms the broker's installed declaration and credential hash before constructing `GatewayStore`. A drop box (`verb: post`) takes `POST /l/{id}` with that credential and the content as its body, up to 690 KiB, in the clear to this gateway. The gateway seals it to the box's receiver, and answers `{"status":"accepted"}` once the receiver took it; it then stands in the space as `external`, with the lowest trust. An `Idempotency-Key` header makes a repeated request the same deposit. Every release of a view link rechecks current gateway authority, author consent and a fresh burn feed, durably records the disclosure, and obtains a broker-signed permit. A cookie, OPAQUE web session or chosen password alone authorizes nothing. Revoked, expired, consumed, invisible and incorrectly authenticated links use the link service's hidden response. Plaintext may already have left during an in-flight burn window; recipients' retention cannot be controlled.

## Current limits and evidence

`tests/process.rs` drives real gateway and custodian processes against a real TLS broker on SQLite and PostgreSQL. It exercises generated L3 credentials, once reads, ordinary bearer reads/posts, signed claims/results, delegation isolation, replay across restart, SSE, MCP, A2A, the S2 custody floor and URL credential rejection. Public-interface tests cover classification, authentication, declaration and custodian behavior. These are partial contract tests, not qualification of a hosted assistant's tools. Core manifests continue to own R0/R2 evidence; no Grokbot, Muse or Dots pass is asserted.

A bearer credential carries `read`, `send` and `claim`; the ceiling of §13.5 closes everything else. A deposit in an L3 drop box is in the clear to this gateway, which seals it to the box's receiver; a box for secrets is refused at L3. Positive S2 use requires a qualifying custody/use construction, beyond this SC-3 user process. This gap prevents a full R1 success claim. Message-send attachments, quotes, mentions, references and custom retention/burn settings are not exposed by this gateway binding and return `unsupported-for-reach-class`. Joining needs a space that takes requests to join.

Release threshold signatures, release-log inclusion and an independent §22.4 review record require the release authority. This implementation does not manufacture those records or upgrade evidence status from partial tests. Its interfaces are public: `Gateway`, `AuthStore`, `DelegateRegistration`, `Declaration`, `CustodianProcess`, classification records, `Gateway::install_link`, and the configuration/launcher module. All authorization, encryption, retention, link lifecycle and custodian decisions remain in their owning services.

The daemon talks to the gateway over private inherited pipes with the same requests as the local socket. This introduces no daemon dependency and no management HTTP endpoint.
