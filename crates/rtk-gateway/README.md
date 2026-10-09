# Reference gateway

`rtk-gateway` is a separately versioned HTTPS endpoint built through `rtk-sdk` and its public service re-exports. It holds its own MLS device state and starts its own custodian process over authenticated Unix IPC. It has no dependency on a running daemon or on the `rtkd-core` crate. `tests/dependency_boundary.rs` checks the shipped dependency graph.

Encryption ends at the declared gateway operator. Responses can also be read by the delegate's fetch service, model provider and their logs. These services are outside Ratatoskr's control. Delegates are GD and their external tools are X0; the gateway does not wake them. The current process construction earns SC-3 and refuses S2 secret use with `unsupported-for-recipient`. The complete R1 contract remains **unproven in this build**; see the limitations below.

## Provisioning and operation

Build with `cargo build -p rtk-gateway`. The standalone commands are `rtk-gateway init CONFIG.json` and `rtk-gateway run CONFIG.json`. `init` creates protected SDK device keys and prints the public device identity for enrollment. `run` requires an enrolled device, current signed identity and policy evidence, existing SDK space membership, and a controller-signed operator-and-infrastructure declaration. Missing declarations return `policy-denied` with reason `operator-and-infrastructure declaration required`, before opening a listener. There is no implicit operator.

`launch::GatewayConfig` is the serde configuration contract. It names the state directory, HTTPS listen address and public origin, TLS certificate and PKCS#8 key paths, broker WSS address and CA, pinned org/KT/witness/release/broker trust, signed identity and principal artifacts, authority and burn feed files, and delegate/link provisioning files. Configuration contains public documents and paths; bearer credentials and private keys are separate files with mode 0600. State directories must have mode 0700. The device certificate must declare `operated-by` custody matching the signed operator; ordinary SDK admission rules therefore exclude direct spaces.

Complete enrollment and membership through the public identity authority and SDK APIs before serving. Operators provision `DelegateFile` records with a principal, a space and thread, a holder key, an optional HTTP signature key, declared fetch/model services, and the private token path. The SDK validates the token and intersects its rights with the endpoint's current authority on each operation. Bearer registrations must bind to the gateway device and satisfy the policy crate's bearer ceiling. Signed registrations bind to their own Ed25519 holder key. Named Grokbot/Muse/Dots registrations require a current, release-verified classification pass; all three begin `not yet examined` at the R0/X0/no-wake construction floor.

Supply `Signed<AuthorityFeeds>` at `feeds`. Each `burn_heads` file contains either a signed burn head or a `BurnFeedDocument::Batch` with authenticated entries and its signed head. The process refreshes these files once per second. Publish replacements atomically; an unreadable or invalid feed cannot advance freshness, and operations close under the SDK's normal staleness outcomes. Restart requires the broker's challenge-bound device-state comparison and authenticated evidence replay before serving.

TLS is mandatory and uses `rtk-net`'s TLS 1.3 configuration. Private broker addresses need an explicit operator allowlist and a trusted CA; there is no TLS verification bypass. The listener bounds connections, HTTP bodies, handshake/header/body waits, and long polls. SIGINT stops and joins the owned HTTP/feed tasks, broker client and custodian. Losing the required custodian stops the gateway. The child also exits when its inherited parent pipe closes.

## HTTP contracts

| Route | Contract |
|---|---|
| `GET /`, `GET /l0/...` | Plain-text, untrusted instruction pages with the R0 upgrade path and operator disclosure. No sealed content. |
| `GET /openapi.json` | `rtk-api` request, response and outcome schemas with gateway bearer security. |
| `POST /v1/operations/{operation}` | `rtk-api` JSON arguments and capability-identified response envelopes. Supports message read/send/reply, inbox, explicit request submission, signed-delegate claims and results. |
| `POST /v1/operations/inbox.watch` | Bounded SSE pages with `event: response` and an explicit `event: end`. Ordinary inbox requests support waits up to 30 seconds. |
| `POST /mcp` | JSON-RPC initialization, tool discovery and tool calls using the shared `rtk-api` schemas. |
| `GET /.well-known/agent-card.json`, `POST /a2a` | A2A card and `message/send` containing one explicit typed data operation. Prose cannot become an operation under gateway authority. |
| `GET /classification/{grokbot,muse,dots}` | Examined evidence and construction floor reported separately. |
| `GET /l/{id}`, `POST /l/{id}` | Installed L3 view links through `rtk-links::GatewayStore`; once-mode GET supplies instructions and POST consumes the read. |

REST/MCP/A2A delegates send the base64url encoding of their Biscuit in `Authorization: Bearer …`. Signed delegates also supply the RFC 9421 headers produced by `rtk-sdk::services::http_signatures`, binding the effective HTTPS URI, method, body digest, timestamps and a unique nonce. Nonces persist across restart. Credentials in URL queries or paths are rejected, recognized bearer delegates are revoked, and no credential or supplied URL is logged. Use fresh signature nonces when retrying; preserve the operation's idempotency key so the durable SDK operation is deduplicated.

L3 links use a separate generated 128-bit credential issued by `rtk-links`, also exclusively in `Authorization`. Provision the signed creation document and credential with `LinkFile`; import confirms the broker's installed declaration and credential hash before constructing `GatewayStore`. Every release rechecks current delegate and gateway authority, author consent and a fresh burn feed, durably records the disclosure, and obtains a broker-signed permit. A cookie, OPAQUE web session or chosen password alone authorizes nothing. Revoked, expired, consumed, invisible and incorrectly authenticated links use the link service's hidden response. Plaintext may already have left during an in-flight burn window; recipients' retention cannot be controlled.

## Current limits and evidence

`tests/process.rs` drives real gateway and custodian processes against a real TLS broker on SQLite and PostgreSQL. It exercises generated L3 credentials, once reads, ordinary bearer reads/posts, signed claims/results, delegation isolation, replay across restart, SSE, MCP, A2A, the S2 custody floor and URL credential rejection. Public-interface tests cover classification, authentication, declaration and custodian behavior. These are partial contract tests, not qualification of a hosted assistant's tools. Core manifests continue to own R0/R2 evidence; no Grokbot, Muse or Dots pass is asserted.

The existing `rtk-policy` bearer ceiling also excludes `claim` and `secret:use` as `act` rights; reconciling that behavior with §17.4's R1 contract requires the policy owner's change. L3 drop-box posting still needs an integration seam for `rtk-links::dropbox::PreparedDeposit` into the SDK's transactional outbox; the current L3 routes serve view links only. Positive S2 use requires a qualifying custody/use construction, beyond this SC-3 user process. These gaps prevent a full R1 success claim. Message-send attachments, quotes, mentions, references and custom retention/burn settings are not exposed by this gateway binding and return `unsupported-for-reach-class`. Native installation, membership management and release installation belong to the CLI/SDK surfaces.

Release threshold signatures, release-log inclusion and an independent §22.4 review record require the release authority. This implementation does not manufacture those records or upgrade evidence status from partial tests. Its interfaces are public: `Gateway`, `AuthStore`, `DelegateRegistration`, `Declaration`, `CustodianProcess`, classification records, `Gateway::install_link`, and the configuration/launcher module. All authorization, encryption, retention, link lifecycle and custodian decisions remain in their owning services.
