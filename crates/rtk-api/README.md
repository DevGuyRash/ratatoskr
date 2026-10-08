# rtk-api

The tier-2 surface contract for PRD §6.5, §17.2–17.5, §21.1, §21.5 and §23.4. `operations()` is the single catalogue; each entry defines its stable `OperationId`, request and response schemas, outcome families, streaming contract and JSON capability ID. `Request` is the exhaustive daemon dispatch enum. `ops::*` markers pair request and result types through the sealed `Operation` trait. No operation executes here.

DTO fields reuse `rtk-types` IDs, timestamps, classes and outcomes. `Rce<T>` transports existing canonical non-secret protocol records as JSON byte arrays and validates their canonical encoding on decode. It is used where signed bytes must be preserved and for foreign domain records that already own their serialization. This validation is structural; the daemon still verifies signatures, authority, freshness and all policy decisions. Extension arguments and projected bound-adapter outputs are explicitly JSON values because their declared schemas belong to their registered operations.

All surfaces return `Response<T> { operation, schema, reply }`. A `completed` reply contains a typed result; a `reported` reply contains the exact `rtk_types::Outcome` string and optional typed result, proposal ID, retry delay and reason. `ceremony-required` requires a proposal ID; `overloaded` requires `retry_after`. Serialization always validates the envelope against its operation, even if constructed with public fields. Response objects accept additive fields so an older client preserves a succeeded mutation. `OperationSpec::decode_request` and `Request::from_json` enforce the 8 MiB envelope limit, native IDs and structural bounds; domain validation follows in the daemon.

Schema identifiers name each operation's semantic revision: `cli.json.<operation-id>/<revision>`. The catalogue stores revisions per operation, so a semantic change can receive a new ID without renaming the operation. Tier-0 registration of these IDs is still required at integration: this branch owns `rtk-api`, and the existing `rtk-types` registry contains only the old unversioned inbox ID. Do not advertise the new schema capabilities until that coordinated registry change lands. Pairing (D1) returns `capability-absent` with `reason: no-vetting-record:cpace`; call operations reach the executor and keep their assurance labeled “unproven in this build” until reviewed.

The endpoint API contains no secret value, recovery code, private key or bearer credential field. `secret.put` prepares a custodian ingestion plan; the CLI must stream the zeroizing value directly to that custodian. A completed plan does not mean ingestion completed. Reveal, enrollment, recovery and generated link/delegate credentials use separated ceremony or credential handoffs. A proposal ID never proves approval, and a signed confirmation still requires the daemon to authenticate the ceremony channel.

`outcomes::exit_code_table()` publishes every current outcome family and its exact spellings. `outcomes::exit_code()` is the only mapping surfaces should use; `Reply::exit_code()` also handles completed replies. Codes are categories, so recovering an exact outcome requires parsing the JSON outcome string, not reversing a code. Parameterized forms retain the same code as their family. An unknown future variant maps to 6 and is refused by the current operation schema until its contract is added.

| Code | Meaning |
| --- | --- |
| 0 | Completed result or fired condition |
| 1 | Definite failure |
| 2 | Malformed input, invalid binding, violated bound |
| 3 | Policy, consent, authority or recipient refusal |
| 4 | Target, capability, dependency or journal unavailable |
| 5 | Conflict, stale epoch/generation, regression |
| 6 | Unknown or unconfirmed; never success or definite failure |
| 7 | Ceremony required, with proposal ID |
| 8 | Pending, queued, overloaded or stale input; inspect the exact outcome |
| 9 | Wake or notification denied/downgraded |
| 10 | Burned or expired |
| 11 | Extension meter exhausted |

Production executors live in `rtkd-core` and the service/SDK crates. They authenticate the caller, map surface operations to `rtk-policy` descriptors, and execute the shared domain decisions. This registry does not duplicate rights, effect classification or policy evaluation. Local API, CLI, MCP and gateway adapters must preserve the response envelope and use the same registry; end-to-end execution parity belongs to the assembled surfaces and `rtk-e2e`.

`openapi()` produces the OpenAPI 3.1 document with shared component schemas and one HTTP POST route per operation at `/v1/operations/<id>`. `mcp_tools()` produces tool names, descriptions, input/output schemas and read-only hints from those same entries. MCP tool names replace dots and hyphens with underscores; tests ensure uniqueness. Use `operation_for_tool(name)` to resolve the exact emitted name into its operation and decode its arguments; do not guess the inverse name transformation. Domain denials use the same typed response as completed operations, with HTTP 200. HTTP 400/401/403/413 describe framing, authentication or size rejection before execution. Streaming routes negotiate `text/event-stream`; each `response` event carries one JSON response envelope, followed by an `end` event with `{}`. Unexpected EOF leaves the stream outcome unknown.

The complete OpenAPI, MCP and outcome-to-exit-code tables are committed under `tests/golden/`. `cargo test -p rtk-api --test schemas` checks byte-for-byte determinism and validates every documented outcome against every applicable operation schema. To intentionally regenerate after a reviewed contract change, run `RTK_BLESS_GOLDEN=1 cargo test -p rtk-api --test schemas`; review the changed identifiers and fixture diff before committing.

On Unix, construct `LocalClient::new(socket_path, expected_server_uid)` from trusted installation configuration and optionally install a per-client token with `set_token(Zeroizing<String>)`. `call::<ops::Inbox>(&arguments, deadline)` returns the operation's typed `Response`; The client verifies the server UID before writing HTTP or credentials. The daemon must separately verify the client UID and token, and protect its socket directory. The client has no TCP fallback. Other platforms have no Unix client API; the named-pipe binding belongs to a later platform implementation.

`subscribe::<ops::InboxWatch>` return an owned `LocalStream`. Call `next(deadline)` for each typed response. `SseDecoder` handles fragmented UTF-8, LF/CRLF, comments and multiline data with bounded storage; `encode_sse_response` and `SSE_END` provide the matching server framing. Stream reads are cancellation-safe because partial framing stays with the stream. Dropping a call or stream closes its owned socket without leaving a task. Timeouts close an active exchange; a cancelled operation may still have executed remotely. There are no automatic retries or reconnections. Reconcile uncertain mutations using their request identity before trying again.

Transport/protocol errors implement `HasOutcome` and do not retain response bodies or credentials. Failures after submission become `outcome-unknown` or `timed-out (state unknown)`; connection failure before submission is `target-unavailable`; peer/token rejection is `policy-denied`. The HTTP deadline covers connect through body completion; each stream wait has a fresh absolute deadline that heartbeats do not extend. Unary bodies and SSE event blocks are limited to 8 MiB. HTTP header buffers necessarily hold short-lived credential copies; the retained credential and formatting buffer are zeroizing, header values are marked sensitive, and the client emits no logs.
