# Ratatoskr C ABI

`rtk-ffi` implements PRD §17.5's C library surface over `rtk-sdk`. Build `cargo build -p rtk-ffi`; link `librtk_ffi.so`/`.dylib`/`.dll` or `librtk_ffi.a` and include `include/rtk.h`. The checked C11/C++11 header is handwritten to avoid adding a build-time parser dependency. It exposes every operation of the registry, as the CLI, the local API and MCP do, and a small grammar of its own for embedded frontends. The Rust SDK remains the domain implementation.

The `ratatoskr-library` package places the dynamic library in `lib`, the header in `include`, and the generated language bindings in `share/ratatoskr/bindings`. On Windows the import library sits beside the DLL. See the [release procedure](../../docs/RELEASING.md).

## Provisioning and ownership

`rtk_endpoint_open(path, length)` is the standalone C bootstrap. It accepts only a UTF-8 state-directory path, creates or opens the endpoint with `rtkd-core`'s platform keystore and trust assembly, and returns a configuration handle for `rtk_client_create`; no key, credential, recovery code or secret value crosses the ABI. The endpoint assembly also creates the initial local identity, so a C caller can use `device`, `identity`, `spaces` and the other operations without a Rust provisioning fixture. On a target without the daemon's platform keystore construction it returns `capability-absent`.

`rtk_connector_wss(document, length)` accepts a closed JSON document with `endpoint` (exact `wss://…/v1/ws`), `ca` (a JSON array of integers 0–255 encoding a DER private-CA certificate) and `addresses` (the operator's IP allowlist). Both arrays may be empty: without a CA the public ones vouch for the broker, and without addresses it is reached at the public addresses of its name. It returns a connector handle for `rtk_client_connect`; DNS is pinned to those addresses and the CA is the only trust root. The document contains public network trust configuration only.

The Rust host may still call `prepare(EndpointStore, EndpointConfig, reopen)` and give C the returned configuration handle. `rtk_client_create` consumes that configuration once, returning a client handle. The host can instead call `prepare_existing(Endpoint)` for an already running endpoint; C then owns a clone. The configuration handle must be freed after creation, including failed creation. The host supplies the existing SDK key store, approved release profiles, injected clock/RNG, bounded compute pool and trust anchors; the FFI neither creates alternate trust rules nor exports keys. Key-store unlock stays in the host. Reopening uses `Endpoint::open` and preserves its startup comparison gates. The host continues supplying authenticated KT, revocation, burn, posture, consent and safe-rejoin evidence through its SDK endpoint clone; unprovisioned evidence receives the SDK's exact refusal.

The host provisions WSS through `prepare_connector(WssConnector)` using `rtk-net`'s network policy and pinned TLS roots, then C calls `rtk_client_connect`. Other SDK `Connector` implementations, including authenticated IPC, can be attached by the host with `rtk_ffi::connect`. One broker driver belongs to each client. Offline sends remain in the SDK's durable outbox. Driver creation does not promise broker authentication or message acceptance. The host's existing clones and independently started drivers remain the host's responsibility.

`prepare_enrollment_token(Arc<EnrollmentToken>)` produces a handle usable only in `enrollment-proof`; the zeroizing token cannot be read through `rtk_buffer_copy` or serialized. Free it when enrollment completes; the host can retain its `Arc` until the authority has redeemed the ticket. Enrollment proof, device certificate and identity are public signed records. Secret messages returned by `receive` use the SDK's `SealedBodyView`, which carries the non-secret handle and removes secret envelopes, policy bytes and attachment keys. The FFI emits only `secret.handle` for secrets and `kind` and `name` for internal domain controls, redacting their opaque body bytes because they can carry key-distribution artifacts. Cancel, andon, attempt and outcome-details controls retain their public fields. The small grammar has no secret import/export, arbitrary signing, recovery-code or raw-key operation.

Handles are process-local `uint64_t` IDs, never raw addresses, never reused. The table accepts at most 1024 live resources; callers must free input resources, clients, streams and response buffers. A wrong kind, stale handle or double free returns `malformed`. Zero free is a no-op. Returned buffers are immutable, length delimited UTF-8 JSON, copied into caller-owned memory; the library never frees a caller allocation. Requests and responses are bounded by `rtk-api`'s 8 MiB limit. Bad UTF-8, trailing JSON, unknown operation fields/operations, oversized lengths and null nonempty inputs are refused. Signed records inside requests use their owning SDK types' decoding and validation. C remains responsible for readable/writable allocations; arbitrary invalid addresses cannot be made safe by an FFI library.

## Every operation

`rtk_client_call` takes the registry's own request, `{"operation": "bridge.attach", "arguments": {…}}`, and returns the registry's whole answer, also for a refusal. The fixed `outcome` repeats what the answer reports. Two kinds of client answer it:

- `rtk_daemon_open` returns a client of the daemon that runs for an installation: `{"state_dir": …, "agent": …}`, both optional. Without a directory the environment names the daemon and its credential, as for `rtk`. The library starts no daemon. Everything `rtk` can ask is available here, secrets included.
- `rtk_endpoint_open` carries the endpoint in this process. It holds no custodian and starts no other process, so operations that need one are refused. This program's executable is never started as `rtkd`.

An endpoint the Rust host provisioned itself has no installation, so registry requests answer `capability-absent` there. A daemon client answers the small grammar below the same way.

`rtk_client_secret` carries out `secret.put` and `secret.restore` with the value. The library passes it to the custodian's ingest API alone and wipes its copy. `rtk_answers_open` and `rtk_answers_next` read the answers of streaming operations such as `inbox.watch`. Cancel with `rtk_stream_cancel`, release with `rtk_free`.

## Other languages

`cargo run -p rtk-ffi --example bindings -- DIRECTORY` writes bindings for Python (`ctypes`), Swift (with a module map) and Kotlin (JNA), with one method for every operation, and the header they need. They are generated from the registry and aren't kept in the repository. A release carries them with the library and the header in the package `ratatoskr-library`: `usr/lib`, `usr/include` and `usr/share/ratatoskr/bindings`.

## Calls and outcomes

`rtk_client_call(client, bytes, length)` accepts a closed JSON object with an `op` field. ID and signed-record encodings are the public SDK's serde encodings. Success returns an owned JSON buffer in `value`, including JSON `null` for operations without data. The fixed `outcome` array carries the exact PRD spelling, with `outcome_len` bytes and no implied terminator. `code` is calculated by `rtk_api::outcomes::exit_code`; the numeric code groups outcomes and does not replace the exact spelling. No error includes request content, credentials, panic text or key material.

| Operation | Other fields | Result |
|---|---|---|
| `device` | none | `device`, `public_key` |
| `enrollment-proof` | `ticket`, `token` (opaque handle) | SDK enrollment proof |
| `certify-device` | `certificate` | Device-signed certificate |
| `enroll` | `identity` | `null`; SDK checks and installs identity |
| `identity` | none | Installed public identity |
| `spaces` | none | Space IDs |
| `open-space` | `space` | Space metadata, current label, main thread and cursor |
| `create-space` | `template` (signed SDK document), `kind` | Space ID |
| `open-direct` | `template`, `peer`, `new`, optional `note` | `state: existing` and `space`, or `state: proposed`, `space`, `invitation` |
| `create-thread` | `space`, `title` | Thread ID |
| `invite` | `space`, `invitee` | Signed invitation |
| `consider-invitation` | `invitation` | `state: offer` with `offer`, or `state: held` with `until`; denial reports `declined-by-recipient-policy` |
| `admit` | `offer` | `space`, `admission_data`, `commit` (pending admission) |
| `welcome` | `space`, `admission_data`, `commit` | SDK Welcome after commit; otherwise `durably-queued` |
| `accept-welcome` | `welcome` | Space ID |
| `send` | `space`, `thread`, `text` | Outbox ID; **`durably-queued`, code 8**, until broker acceptance |
| `outbox-status` | `id` | SDK `OutboxStatus` |
| `sent-ref` | `id` | Accepted message reference |
| `inbox` | optional `limit` (1–256), optional `after` message reference | At most one bounded page of SDK inbox metadata entries, oldest first |
| `receive` | `message` | SDK public body projection with `lineage` (sources and trust floor) and `shared` (original reference, author, time and verification status for a re-share, otherwise `null`) after its retention gate; `state: awaiting-view` alone for a message whose views are counted |
| `take-view` | `message` | The same body projection; of a message whose views are counted it takes one view |
| `acknowledge` | `message` | `null`; closes a view that was taken |
| `proposal` | `id` | SDK `proposal`, rendered `text`, `digest` |
| `register-push` | `platform` (`apns` or `fcm`), `token` (the token the platform issued; hexadecimal for APNs) | `null`; stored and presented to the broker on every connection |
| `withdraw-push` | none | `null`; the broker forgets the token at the current or next connection |
| `receive-push-ping` | none | Call once per platform ping before connecting. On `state: connect`, call `rtk_client_connect` and let normal sync fetch the messages. On `fetched`, the connected client already refreshed its cursors. On `rate-limited`, return without connecting or fetching. The budget survives restart. No ping dispatches a message. |
| `push-status` | none | `state`: `absent`, `pending`, `registered`, or `refused` with `outcome`; every state but `absent` names the `platform` |
| `pair` | none | `capability-absent` (D1 review gate, delegated to SDK) |

A `ceremony-required` error returns a buffer containing `proposal_id` when the SDK supplied one. Confirmation remains the SDK's release-verified ceremony channel; this small frontend ABI cannot turn a JSON assertion into user presence. Pending introductions can be completed by the host's existing ceremony integration. A nonzero outcome code may have a result buffer: always free a nonzero `value` returned by `client_call`, even for code 8 or code 7. Do not repeat a send merely because it returned code 8.

Space, thread, principal and device IDs are the SDK's prefixed base32 strings (`space:…`, `thread:…`, `principal:…`, `device:…`). A message reference is the complete `{space, seq, header_digest}` object returned by the SDK; retain its header digest when requesting a body. An outbox ID is an array of 16 byte integers; return that JSON value unchanged in `outbox-status` or `sent-ref`. SDK enum encodings also remain unchanged: space kinds include `"Solo"`, `"Group"` and `{"Direct":{"peer":"principal:…"}}`; outbox status is `"Queued"`, `{"Accepted":{"seq":…}}` or `{"Failed":"<exact outcome>"}`.

**Counted views** (PRD §8.4). `receive` never spends a view, so an app can read ahead: of a `view-once` or `after-n-reads` message it says only that it waits. Call `take-view` when the person is about to see it, show the result, then call `acknowledge`. Each view is recorded before the content is returned. After acknowledgement, an `after-n-reads` message can be viewed again if any reads remain. Once the allowance is exhausted the content is gone. An app that ends before `acknowledge` has used the view: both operations then answer `view-consumed-unconfirmed`, and so do they between `take-view` and `acknowledge`. Two apps that open one state directory share the count. A store put back from an older copy gives up its content, because it cannot know what was viewed since; a copy taken together with its keys and never connected cannot tell. If the person has the message on several devices, the broker counts for all of them. `take-view` then needs the client's connection, waits for the broker's answer, and reports `target-unavailable` without a connector. If another device spent the last view, the result is `target-burned`. When no answer came, repeat `take-view`: the same view is granted again.

| Code | Meaning (source: `rtk-api`) |
|---|---|
| 0 | Completed without a reported failure, or `fired` |
| 1 | Failed |
| 2 | Malformed input, signature/header mismatch, violated bound |
| 3 | Policy/visibility refusal |
| 4 | Missing capability or unavailable target/dependency |
| 5 | Conflict, stale epoch or fenced generation |
| 6 | Uncertain outcome |
| 7 | Ceremony required |
| 8 | Queued, stale inputs or overloaded |
| 9 | Wake/notification outcome |
| 10 | Burned or expired |
| 11 | Extension meter exceeded |

## Threads, callbacks and shutdown

C calls that drive the SDK are synchronous and run outside Tokio runtime contexts; an attempted call from inside Tokio returns `failed`, so use a frontend worker thread when necessary. Each client owns a one-worker Tokio runtime and the SDK's bounded broker driver. There is at most one admitted client operation at a time; another call returns `overloaded` without waiting. Operations are completed through the SDK and are not abandoned by an arbitrary local timeout. Dropping a reply is not proof that a send did not commit.

A stream watches the SDK's bounded coalescing change signal. Its first poll immediately reports the current revision so the caller can read an initial snapshot. Subsequent polls report inbox/outbox/space changes; events can coalesce, and revisions can wrap. Reload state through `inbox`, `outbox-status` and `open-space`; a revision is not a durable message cursor. A poll waits at most 60 seconds; timeout returns success without a callback. `watch::Receiver::changed` is cancellation-safe, so timing out does not consume a pending change.

Callbacks run synchronously on the polling thread. No context is retained. They may read client state and cancel their stream. Recursively polling or freeing that stream returns `overloaded`; calls on different streams may run concurrently. Callback code must not throw C++ exceptions, panic, `longjmp` or otherwise unwind through Rust. `rtk_stream_cancel` is callable from any thread and wakes a pending poll; an already admitted callback may finish. Join the polling thread, free the stream, then release its context or callback code. Successful stream free proves callback quiescence. Free every stream before its client: client free returns `overloaded` while streams or an operation are live and leaves the handle owned by the caller. Successful client free cancels pending connection and transport waits, then closes and joins its SDK driver before dropping the endpoint and runtime.

Every exported call contains Rust unwinds with `catch_unwind`. A caught panic reports `outcome-unknown`, since an operation might already have committed. The exceptional panic payload is deliberately forgotten to prevent a second panic in its destructor; request content and panic text are not returned. Builds must retain Rust's unwinding panic strategy; process aborts, allocation failure, invalid C memory and foreign exceptions cannot be recovered by `catch_unwind`.

## Verification

`cargo test -p rtk-ffi --all-features` compiles and runs `tests/support/client.c` as a separate process on Linux, statically linked to this ABI and a Rust provisioning fixture. It exchanges encrypted messages over real TLS and peer-checked Unix IPC using SQLite and PostgreSQL, checks the C layout and ownership contract, and compiles the header as C++11. The fixture reuses the SDK's public-interface PKI, admission and broker test support. Rust integration tests cover fresh enrollment, reopening SQLite, SDK outcome parity, secret-handle projection, callback cancellation, resource pressure and panic containment; property tests exercise untrusted input. `cargo +nightly miri test -p rtk-ffi --lib` checks input/output memory operations without executing SQLite or native TLS. Callback threading is exercised by the native C and Rust tests. Other target architectures and operating systems require their own ABI runs.
