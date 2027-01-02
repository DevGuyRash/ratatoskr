# Reference gateway

`rtk-gateway` is a separately versioned HTTPS endpoint built through `rtk-sdk` and its public service re-exports. It holds its own MLS device state and uses its own custodian through authenticated local IPC or a pinned remote connection. It has no dependency on a running daemon or on the `rtkd-core` crate. `tests/dependency_boundary.rs` checks the shipped dependency graph.

Encryption ends at the declared gateway operator. Responses can also be read by the delegate's fetch service, model provider and their logs. These services are outside Ratatoskr's control. Delegates are GD and their external tools are X0; the gateway does not wake them. The local child earns SC-3 and refuses S2 secret use with `unsupported-for-recipient`. The complete R1 contract remains **unproven in this build**; see the limitations below.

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
5. **Run it.** `rtk-gateway run gateway.json`, or `rtk gateway start` under a daemon. It reads revocations and burns from the broker every five seconds, and the broker's operator statement and key transparency every minute. Identity journals run independently at startup and one minute after each round. A slow journal does not delay feed refresh or shutdown. If it cannot, it says so once on stderr and the SDK refuses operations when the inputs pass their bounds (PRD §3.9). It needs no feed files.
6. **Join a space.** `rtk-gateway join gateway.json SPACE "what it is for"` asks for ordinary membership of a space that takes requests to join. Whoever approves sees with `rtk join list` that a service asks, who holds its keys, where it runs and whether that is on the host's side. Into a host-confidential space they first compare the `code` that `join` printed with you, on a call or in person. After `rtk join approve` the gateway finishes the join by itself, also across a restart, and every member finds it among the space's plaintext recipients.
7. **Create a delegate.** `rtk delegate create --args '{"class": "GD", …}'`, or `rtk-gateway call gateway.json delegate.create '{"class": "GD", …}'`, takes the space, the threads, the rights and an expiry of at most one hour (PRD §3.9). Name the agent by a principal ID of its own; a member's is refused, because members read this name beside what the agent writes. `services` lists who else receives what it reads, such as its model provider: `[{"name": "…", "operator": "…"}]`. While a delegate names none, the members are told that nobody named them. The members are told first. The credential is a private file under `delegate-handoffs` in the state directory, named by the answer's `credential_proposal`. It holds exactly what follows `Authorization: Bearer `. Give it to the agent and delete it. It is removed when it expires.
8. **Members open their words to it.** A delegate reads what an author wrote only if that author allows it (PRD §13.5, §12.9). In the space, each author runs `rtk consent publish-derivatives --args '{"space": "SPACE", "value": "allow"}'` once. It holds for what they send from then on, unless a message says otherwise, and also lets members quote, cross-post and snapshot it elsewhere. Who decided less there before is refused, and opens it again with `rtk consent widen SPACE`: it shows what that means, and a code to repeat it with. Their daemon keeps the decision in force: it counts for an hour and is renewed while the daemon runs and is connected. To an agent, a message whose author did not allow it does not exist: `not-found`. The operator sees whose messages are closed, and in which space, under `closed` in `rtk-gateway status`.

   When an author's permission lapses, `inbox` and `inbox.watch` keep reading later messages. A `withheld.` prefix on `next_cursor` means some mail is waiting for permission. The gateway keeps the positions private. Pass the entire cursor back unchanged with the same delegate, threads and filters, even after an empty page. Save it only after processing the whole page. This acknowledges that page for this reader. Starting over or replaying an older cursor can repeat messages. Use the message reference to recognize repeats after an interrupted response.

   New mail arrives in space sequence order. Each poll checks up to 128 earlier waits before scanning new mail. A change to a permission the reader is waiting for restarts that check at the oldest outstanding position. Other renewals leave progress intact. Messages released together arrive in sequence order across pages, possibly after newer mail. A gateway restart preserves the cursor in `gateway.db`. Two readers can advance independently. Revocation removes the delegate's checkpoints. The gateway also removes them when it clears the last expired registration for that delegate in the space. Overlapping registrations preserve the reader's place. All the delegate's readers, spaces and filters share a cache of 64 pending checkpoints and 16 MiB of encoded snapshots, whichever fills first. A single snapshot over 8 MiB returns `overloaded`. Using a checkpoint refreshes its place in the cache. A displaced cursor returns `not-found`. Resume from another saved cursor or scan again and deduplicate by message reference.

**Requests for work.** The gateway declines what members request until a delegate with the right `claim` exists; from then on it takes in requests for the operation `send`, which such a delegate can claim and answer. A request whose author did not open their words (step 8) is `not-found` to it. Taking in requests holds for every space of the gateway and is not withdrawn: once the last such delegate has ended, after at most an hour, requests are still taken in, but nobody claims them until you create another.

`rtk-gateway status` shows the gateway, `stop` ends it, and `call` also takes `request.get`, `delegate.revoke` and `space.leave`. These commands use a private socket in the state directory that only the gateway's own user can open. SIGTERM and SIGINT stop it cleanly.

**Taking it out of service.** `delegate.revoke` ends a delegate at once, with everything it had queued, and for good: give its agent a new principal ID to let it in again. When a member removes the gateway from a space, or its device is revoked, its delegates there are refused as soon as the gateway learns of it, and in any case once its revocation feed is older than five minutes.

**Moving it.** A gateway that is declared to run on the host's side, and that a space does not permit there, leaves that space by itself, before it fetches or serves anything there again, if the host must not read the space or its members were told something else. What it stored before the move stays in its state directory: delete that if the host must not have it. A request to join that was made under another declaration ends as `not-admitted`; ask again.

**When the organization's root changes.** A gateway follows a rotation that the old root and the organization's signers approved: it asks its broker at start and every minute, and keeps the new root across restarts. Nothing has to be done. A root that was declared compromised is not followed, and every operation that depends on the organization is refused from then on. After the organization replaced such a root, bring the gateway into service again: a new state directory, the new connection file with its fingerprint compared, a new ticket, and a request to join each space. The organization may have had to replace its members' credentials too, and a gateway takes none from elsewhere.

**A gateway on the host's side.** The broker's signed operator statement names who operates the host. A gateway whose operator or infrastructure is one of those parties is host-operated (PRD §3.4, path 4). A host-confidential space does not admit it, even if an approver says yes. The same holds for a service that declares nothing. Elsewhere it lowers the space's label, and publishing it needs the space's permission for host exports.

For remote custody, provision a dedicated [remote use API connection](../rtkd-core/README.md#custodian-on-another-machine) for the gateway. Put the fields of its `[custodian]` section in the optional `custodian` object of `gateway.json`. Use absolute paths for `ca`, `client_certificate` and `client_key`. The gateway operator holds all secret values used for delegates. The declaration must cover the custodian's operator and infrastructure too.

The gateway checks the peer's signed statement, pinned keys and machine marks, certifies the custodian in the device's identity journal and waits for publication in key transparency before reporting SC-1. The startup line and the space inventory show the class. The delegate's external tools remain X0. No setting selects a class.

Under a daemon the gateway is a separate program with its own state and custodian. `rtk gateway start` takes the declared operator and infrastructure, the listen address and, as `custodian`, the device that `declare` printed. All four have to match.

## Examined assistants

An assistant leaves `not yet examined` through an examination record: a JSON `ExaminationRecord` that holds the dated classification and the release authority's signatures and log evidence over it. `release_trust` in the configuration pins that authority. List record files under `examinations` to import them at start, before the delegates that need them, or send one to the running gateway with `rtk gateway examine --args '{"assistant":"muse","record":{…}}'`. A null `record` records this operator's own failed check, which needs no signature and closes the assistant's access. The gate applies to delegates that are created with `"assistant": "muse"` or its like. The gateway cannot recognize an assistant that its operator does not name. Producing a record takes a real examination of the assistant through its own user-facing tools and the release signers. This repository contains none.

## Same-machine custody

On Linux, macOS and Windows, add `--broker gateway=FILE --kt-trust gateway=TRUST_FILE --gateway-executable FILE --gateway-release RECORD --gateway-release-trust TRUST` to the system install. For the broker file use the gateway’s own `RemoteBrokerProvision` with the broker address, trust pins and organization anchor. Supply the matching key-transparency log and witness pins in a separate `KtTrust` file. Encode both files in RCE. Use the gateway's own executable, witnessed release record and release trust. Subsequent installs keep it unless you supply another gateway release. Its version history and signer changes are independent of the daemon's. The ordinary system uninstall removes both.

The installer sets up `rtk-gateway` and `rtk-gateway-custodian` (on Windows, `rtk-custodian-gateway`). The supervisor and custodian receive the link seed. The gateway runs under the supervisor’s account and shares its access. The supervisor verifies the gateway program against the installation receipt before launching it and accepts calls only from its own service account on the private use socket. The gateway needs no daemon library. Service separation, installation integrity, the signed construction record and publication of the statement in key transparency must all hold for SC-2.

The service waits for provisioning on a fresh installation. On Linux and macOS, as administrator, run the declaration and enrollment commands above under the gateway service account with the installed program `/opt/ratatoskr/rtk-gateway`. Prepare the configuration under a temporary name. Set `state` to `/var/lib/rtk-gateway`, use absolute paths readable by that account and omit `custodian`. Run `rtk-gateway installed-evidence` under that account to check the public recipient identity and verified digest before publication. It refuses when service evidence is missing. After enrollment rename the file to `/var/lib/rtk-gateway/gateway.json`. Run management commands under that account too. Give agents only their own delegated credentials. Keep the configuration, TLS key and handoff directory private to the service account.

On Windows, open an elevated terminal and use the installed program in `%ProgramFiles%\Ratatoskr`. In the commands below, `STATE` is `%ProgramData%\Ratatoskr\services\rtk-gateway\state`. The service admits administrators on its private management pipe. The client checks the service account before sending any data.

1. Run `rtk-gateway service STATE evidence` to obtain the keys and verified digest for certification. Publish the statement in the key log.
2. Use `declare`, `enroll` and `install` on this computer with a fresh private staging directory and private files. Use absolute paths, static TLS and no configured custodian, links, delegates, examinations or release trust. Leave this copy stopped.
3. Run `rtk-gateway service STATE provision CONFIG` once. The service receives the enrollment, declaration, connection and TLS files and activates them together under its own account. A second enrollment cannot overwrite the active one. Remove the private staging copy after successful transfer.
4. Use `rtk-gateway service STATE call OPERATION JSON` for management. For a successful `delegate.create`, direct `rtk-gateway service STATE handoff PROPOSAL` to the intended recipient over a private channel. It consumes the file named by `credential_proposal` and writes the bearer credential to standard output. Keep it out of terminal logs.

## Using a granted handle

After a member gives the gateway a sealed secret, name its handle in `delegate.create` under `secrets`. Give the credential only ordinary rights such as `read`. The gateway checks the parent's authority separately. A withdrawal uses `delegate.revoke`. Only the operator can list registrations.

Use `tools/list` at `/mcp` to discover `secret_use` with a credential that has a handle grant. Call that tool or send `POST /v1/operations/secret.use` with the bearer header. Both take the same JSON object containing `space`, `request`, `handle`, `use_name`, `args` and `deadline`. Put the bound adapter's parameters in `args.parameters` and a document, if required, in `args.content_base64`. The agent receives the adapter's projection.

### Looking up an earlier call

Keep the original request body. If the reply is lost, repeat the same POST with that body and the same bearer credential. The gateway scopes the request ID to the credential, delegate and space. A new credential or ID can cause a second call. Once a journaled action binds the ID, a different handle, use name or argument object gets `cas-conflict` even after a loss of custody. The deadline does not change the action. Direct E1 reads check any existing binding but create none and can run again. If the use began but its output can no longer be released, expect `outcome-unknown` or a recorded destination failure. Treat `outcome-unknown` as a possible completed action.

A transport failure proved to precede the first request byte gets one automatic retry. If both attempts fail before sending, repeat the same request after the destination recovers. A reset after sending gets no automatic retry. A confirmed action whose output is withheld returns no projection. Check the reason before deciding what to do.

An expired or withdrawn credential gets `policy-denied` even on replay. The earlier of the registration and signed credential expiries controls access. That answers whether the agent has access now. It says nothing about the earlier call. Give the operator the handle, delegate, use name, time and any attempt ID you received. Keep the bearer private.

The operator can check the custodian’s signed use ledger through its authenticated gate with `GateCall::Ledger { handle, after: 0 }`. Find the `Use` entry by `on_behalf_of`, `use_name`, `at` and `attempt`. The ledger records the attempt ID separately from the agent’s request ID. There is no delegate REST route for this lookup. If the record is missing or ambiguous, reconcile with the destination before authorizing another call.

### Enforcement

The agent’s tools remain X0, shown in the `X-Ratatoskr-Agent-Enforcement` response header. The gateway mediates the use at X1. The `X-Ratatoskr-Custodian` header reports the current class. If service separation fails, a fresh use of even a previously granted handle is refused at SC-3. Restoring permissions alone does not establish the class until the evidence and publication check succeeds again. A GD cannot request a contained use or spend the parent's monetary budget.

## Delegates that sign, links and TLS

A delegate that can sign is provisioned in the configuration: `delegates` lists its registration, with its Ed25519 key as holder and signature key, and a private file with its capability. `links` lists L3 links: the signed creation and the `Authorization` value that `rtk link create` gave their creator, each in a file (`{"creation": "link.json", "credential": "link.credential"}`; the second must be private). They are taken up at the next start. An entry that has expired or was revoked is skipped with a warning; the others are served. A registration that names an assistant needs a current, release-verified classification pass for it. All of them begin `not yet examined` at the R0/X0/no-wake construction floor.

TLS is mandatory and uses `rtk-net`'s TLS 1.3 configuration. There is no TLS verification bypass towards the broker either. The listener bounds connections, HTTP bodies, handshake/header/body waits, and long polls. Losing the local child stops the gateway. The child exits when its inherited parent pipe closes. When a configured remote peer cannot be reached, operations that require it fail closed. There is no fallback to a local custodian.

## Connectors that sign in with OAuth

An MCP connector that can only sign in with OAuth uses `/mcp` too, once the configuration names its issuer:

```json
"oauth": {
  "issuer": "https://login.example.com",
  "introspection": "https://login.example.com/oauth2/introspect",
  "credential": "/private/issuer.authorization",
  "clients": [{
    "client": "connector-client-id",
    "principal": "principal:…",
    "space": "space:…",
    "rights": ["read", "send"],
    "services": [{"name": "Example connector", "operator": "Example AI"}]
  }]
}
```

`credential` is a private file with the `Authorization` value the gateway shows to the issuer. `ca` lists DER roots for an issuer of your own. `subject` narrows an entry to one person of that client, `threads` to some threads and `assistant` names an examined tool. The issuer has to give `<origin>/mcp` as the token's audience, the gateway's tool names (`message_read`, `message_send`, `inbox`, `request_submit`, `claim`, `result`) as scopes, and its `client_id`. The connector finds the issuer through `/.well-known/oauth-protected-resource/mcp`, which every 401 names.

Each entry is a delegate like any other: the members see it, `rtk gateway status` lists it and `delegate revoke` ends it. The gateway makes and renews its capability itself, and asks the issuer about the token with each request. A token never allows more than the entry does. Such a delegate gets no secrets.

## HTTP contracts

| Route | Contract |
|---|---|
| `GET /`, `GET /l0/...` | Untrusted instruction pages with the R0 upgrade path and operator disclosure, as plain text or, for `Accept: text/markdown`, as Markdown. No sealed content. |
| `GET /openapi.json` | The operations this gateway serves, with their `rtk-api` schemas, and `/l/{id}`. |
| `GET /.well-known/oauth-protected-resource[/mcp]` | Where a connector signs in, if the configuration names an issuer. |
| `POST /v1/operations/{operation}` | `rtk-api` JSON arguments and capability-identified response envelopes. Supports message read/send/reply, inbox, explicit request submission, claims and results. |
| `POST /v1/operations/inbox.watch` | Bounded SSE pages with `event: response` and an explicit `event: end`. Ordinary inbox requests support waits up to 30 seconds. |
| `POST /mcp` | JSON-RPC initialization, tool discovery and tool calls using the shared `rtk-api` schemas. |
| `GET /.well-known/agent-card.json`, `POST /a2a` | A2A card and `message/send` containing one explicit typed data operation. Prose cannot become an operation under gateway authority. |
| `GET /classification/{name}` | Examined evidence with its date, whether it still counts, and the construction floor. The names are `grokbot`, `muse`, `dots`, `claude-connector`, `chatgpt-connector`, `openapi-actions` and `n8n-http`. A pass counts for 30 days and then reads as lapsed. |
| `GET /l/{id}`, `POST /l/{id}` | Installed L3 links through `rtk-links::GatewayStore`. View links: once-mode GET supplies instructions and POST consumes the read. Drop boxes: GET supplies instructions; POST deposits its body as content. 200 means the receiver took it, 404 that nothing was left, 503 that this request did nothing and 202 that it may still be taken. The last two name an `Idempotency-Key`: the same body sent again with it is never left twice. |

`rtk gateway status` says for each delegate whether it signs its requests or holds a bearer credential, which tool it was registered for and what that tool was examined for. The members read the first two in the delegate's name.

Arguments that do not fit are answered with `malformed`, the place of the wrong one as a JSON Pointer, and what belongs there.

REST/MCP/A2A delegates send the base64url encoding of their Biscuit in `Authorization: Bearer …`. Signed delegates also supply the RFC 9421 headers produced by `rtk-sdk::services::http_signatures`, binding the effective HTTPS URI, method, body digest, timestamps and a unique nonce. Nonces persist across restart. Credentials in URL queries or paths are rejected, recognized bearer delegates are revoked, and no credential or supplied URL is logged. Use fresh signature nonces when retrying; preserve the operation's idempotency key so the durable SDK operation is deduplicated.

L3 links use a separate generated 128-bit credential issued by `rtk-links`, also exclusively in `Authorization`. Provision the signed creation document and credential with `LinkFile`; import confirms the broker's installed declaration and credential hash before constructing `GatewayStore`. A drop box (`verb: post`) takes `POST /l/{id}` with that credential and the content as its body, up to 690 KiB, in the clear to this gateway. The gateway seals it to the box's receiver, and answers `{"status":"accepted"}` once the receiver took it; it then stands in the space as `external`, with the lowest trust. An `Idempotency-Key` header makes a repeated request the same deposit. Every release of a view link rechecks current gateway authority, author consent and a fresh burn feed, durably records the disclosure, and obtains a broker-signed permit. A cookie, OPAQUE web session or chosen password alone authorizes nothing. Revoked, expired, consumed, invisible and incorrectly authenticated links use the link service's hidden response. Plaintext may already have left during an in-flight burn window; recipients' retention cannot be controlled.

## Current limits and evidence

Evidence for how an agent reaches a space is recorded per class: `reach.r0`, `reach.r1` and `reach.r2` (PRD §17.4, §25 B2). R3, an agent with `rtk` or the SDK installed and a device of its own, has no record of its own under these names. It is not a way through a gateway, and no result of the other three counts for it. What an installed agent has been shown to do is in `rtk adapter status`, by the tier of its adapter.

`tests/process.rs` drives real gateway and custodian processes against a real TLS broker on SQLite and PostgreSQL. It exercises generated L3 credentials, once reads, ordinary bearer reads/posts, signed claims/results, delegation isolation, replay across restart, SSE, MCP, A2A, the S2 custody floor, URL credential rejection and MCP and REST bound uses via curl with a test SC-1 peer. The peer runs in the test harness with distinct machine marks and an explicit fixture review for the CI adapter. The destination is local. Public-interface tests cover classification, authentication, declaration and custodian behavior. These are partial contract tests, not qualification of a hosted assistant's tools. Core manifests continue to own R0/R2 evidence; no Grokbot, Muse or Dots pass is asserted.

A bearer credential carries `read`, `send` and `claim`; the ceiling of §13.5 closes everything else. A deposit in an L3 drop box is in the clear to this gateway, which seals it to the box's receiver; a box for secrets is refused at L3. With an SC-1 or SC-2 custodian, the operator can name accepted handles in the `secrets` field of `delegate.create`. Each grant covers only the generation then held and ends with its credential, including on withdrawal. A gift that somebody carried here from a space this gateway is not in is used in the space it was carried into, and only by delegates there. Message-send attachments, quotes, mentions, references and custom retention/burn settings are not exposed by this gateway binding and return `unsupported-for-reach-class`. Joining needs a space that takes requests to join.

Release threshold signatures, release-log inclusion and an independent §22.4 review record require the release authority. This implementation does not manufacture those records or upgrade evidence status from partial tests. Its interfaces are public: `Gateway`, `AuthStore`, `DelegateRegistration`, `Declaration`, `CustodianProcess`, classification records, `Gateway::install_link`, and the configuration/launcher module. All authorization, encryption, retention, link lifecycle and custodian decisions remain in their owning services.

The daemon talks to the gateway over private inherited pipes with the same requests as the local socket. This introduces no daemon dependency and no management HTTP endpoint.
