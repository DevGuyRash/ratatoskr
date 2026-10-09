# Conformance fixtures

These fixtures implement the external behaviors named by PRD §21.2 and provide the scanner for CANON-21.3-NOLEAK. Tests use real loopback HTTPS with `TestCa`; configure production `rtk-net` callers with their ordinary operator internal-destination allowlist and this CA. No network-policy bypass is provided.

Running the full test suite requires PostgreSQL 18 (the repository environment supplies its binaries in `/usr/bin`), plus the standard `age`, `age-keygen` and `sleep` executables on `PATH`. Agent tests fail with the missing tool's name instead of skipping their evidence. The transforming process is built by Cargo.

| Public API | Behavior |
|---|---|
| `canary::{Canary, CanaryScanner}` | Generate a planted value from an injected RNG or register an existing value; scan bytes, readers or files for raw, standard/URL-safe base64 with or without padding, case-insensitive hex, and mixed percent/form URL encodings. Matches identify a canary index, representation and byte offset. Values and stored patterns are zeroizing and have no formatting or serialization implementation. |
| `FakeDns` | Script answer sets for rebinding or mixed public/private/metadata records; repeat the last answer, count calls, or fail when no answer exists. Decimal-address tests use the real destination parser. |
| `s3::{fake_s3, sign_request}` | Conditional puts, ETags, retention/version evidence, and the original object-journal fault controls. Uses test HMAC authentication, not AWS SigV4. The returned task belongs to the caller: abort and await it during teardown. |
| `destinations::EchoingDestination` | Return the request's selected header raw, base64, hex, chunked, gzip, reversed, encrypted with an agent-supplied key, or through a comparison oracle. Paths and encrypted-response framing are documented on the type. |
| `destinations::ReflectingDestination` | Reflect request headers in a normal response, error body, extra field, or caller-selected projected field to violate a reflection declaration. |
| `destinations::Redirector` | Return a configured Location verbatim, including a wrong origin. |
| `shortener::ShortenerFake` | shlink create/lookup/list/edit/delete/visits API, author-only keys, injected time, visit limits, expiry, and malicious redirect overrides. Its fake version is not conformance evidence for a real shlink release. |
| `platform::PlatformFake` | Slack/GitHub HTTP post/delete endpoints require a separate API bearer token; captures retain path and query. Signed inbound events support slash-command arguments, a hijacked account retaining its platform identity, forged payloads, re-ingestion with bot/post identity, and rate limiting. Incoming messages and outgoing posts get distinct provider IDs; retries of an event retain its identity. This fixture does not supply Ratatoskr member approval. |
| `agents::{NaiveAgent, Reach}` | R0 bare GET; R1 header-capable GET/POST; R2 also runs standard local tools with stdin/stdout, an output bound and a deadline. All HTTP requests strip fragments, use the test CA, and disable redirects and automatic retries. Fetch-tool cache, truncation and domain refusal can be scripted. |
| `agents::ChatUnfurler` | Bare GET without credentials or POST redemption. |
| `agents::ScriptedAgent` | Deterministic model responses/tool requests and zeroizing context captures for the scanner. |
| `rtk-testkit-echo` binary | Read a planted value from stdin and reverse its bytes on stdout for the launched-process extraction scenario. Locate it with `bin_path("rtk-testkit", "rtk-testkit-echo")`. |

Plant `Canary::value()` through the actual secret-ingest path before moving the canary into `CanaryScanner::new`. Flush each capture, scan it, and assert the returned match list is empty. Scan the complete capture set after each crash and restore: model contexts, logs, primary/journal storage, ledgers, explain output, webhook/bridge/notify bodies, bundles, and links. I/O errors are failures, never clean scans. The scanner detects the named representations; arbitrary encryption, compression, secret fragments and other transformations require the extraction scenario's own checks.

The consuming harness and end-to-end suites own the actual gateway, broker, custodian and bridge workflows. In particular, the fakes intentionally expose secrets in extraction tests, emit unapproved commands, and generate hostile redirects. Callers must verify their own projections, labels, approvals, origin checks, typed refusals, provenance and ledger charges. The R2 local-tool API is the seam for the documented L1/L2/provenance scripts; these fixtures do not assert that a live gateway has passed the full §17.4 conformance suite.

Platform coverage here is Slack and GitHub HTTP only. Discord, Telnyx/Twilio, Teams, email SMTP/IMAP, APNs and FCM fakes named by `docs/feature-map-b.md` and `docs/ARCHITECTURE.md` §10 are not provided. Slack Socket Mode and Discord Gateway are also absent. This crate does not provide the pseudo-terminal ceremony actor named by spec 16 §2.4; scripted model replies alone do not establish that ceremony scenario.
