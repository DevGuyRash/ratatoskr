# Dependency manifest

Every dependency has an entry (§22.8): why it is needed, what was considered instead, its attack-surface assessment over the six dimensions of §22.2 (privileged position, unsafe and native code, reachable code, publisher count, maintenance health, ownership), and the features enabled. Versions and features are declared once in the root `[workspace.dependencies]`.

## serde

- **Used by:** `rtk-types`, `rtk-env`.
- **Why:** the one serialization interface; RCE (`rtk-codec`) and JSON surfaces both plug into it, so every contract type is defined once.
- **Considered:** hand-written per-format encoders (duplicated per type and per format, more parser code to fuzz).
- **Attack surface:** derive-generated code; untrusted input reaches it only through a format crate, which owns the parsing. Contains no `unsafe` in the paths used here. Maintained by the serde-rs organization (dtolnay), very active.
- **Features:** `default-features = false`; `derive`, `std`.

## serde_json

- **Used by:** `rtk-env` (JSON-lines trace files); dev-dependency of `rtk-types`.
- **Why:** trace files and the local API speak JSON; a maintained, fuzzed parser is required (P16).
- **Considered:** writing a JSON parser (a parser of untrusted input is exactly what P16 says to adopt).
- **Attack surface:** parses trace files that the runtime itself wrote; records are digest-checked after parsing. Small amount of `unsafe` for UTF-8 fast paths. serde-rs organization, very active.
- **Features:** `default-features = false`; `std`.

## thiserror

- **Used by:** `rtk-types`, `rtk-env`.
- **Why:** derives `Display` and `Error` for the typed error enums every crate exposes (§3.1 rule 2).
- **Considered:** hand-written impls (more boilerplate, no behavioral difference).
- **Attack surface:** compile-time proc macro only; no runtime code beyond the generated impls; never sees input. dtolnay, very active.
- **Features:** `default-features = false`; `std`.

## data-encoding

- **Used by:** `rtk-types` (base32 identifiers), `rtk-env` (hex in trace files).
- **Why:** canonical RFC 4648 base32 and hex with strict decoding (non-zero trailing bits rejected), so every accepted identifier string is canonical.
- **Considered:** `base32` and `hex` crates (two crates instead of one, looser canonical checks); a hand-written codec (more parser surface to test).
- **Attack surface:** decodes untrusted identifier text; no `unsafe`; no dependencies; single maintainer (ia0), maintained, small.
- **Features:** `default-features = false`; `alloc` (encoding to `String`, decoding to `Vec`).

## sha2

- **Used by:** `rtk-env` (the `input_digest` of a trace record).
- **Why:** SHA-256 is the adopted hash (§22.3); RustCrypto is the adopted primitive family, already in the tree through the crypto stack.
- **Considered:** routing through `rtk-crypto` (a tier-0 crate later in the order, so `rtk-env` cannot depend on it); a second hash (needless).
- **Attack surface:** hashes bytes the runtime itself produced; no secret material passes through this use. RustCrypto organization, active, audited family.
- **Features:** `default-features = false`; none (the default `alloc` and `oid` are unused).

## proptest (dev)

- **Used by:** tests of `rtk-types`, `rtk-env`.
- **Why:** property tests for every parser of untrusted input (§3.1 rule 8).
- **Considered:** `quickcheck` (weaker shrinking and strategy combinators); fuzzing alone (kept for the wire codec, not a replacement for in-suite properties).
- **Attack surface:** test-only; never in a shipped artifact.
- **Features:** `default-features = false`; `std` (strategies from regular expressions). The default `fork`, `timeout`, and `bit-set` are unused.

## tempfile (dev)

- **Used by:** tests of `rtk-env`.
- **Why:** isolated, self-cleaning directories for trace-file tests.
- **Considered:** fixed paths under `target/` (collide across parallel runs and leave files behind).
- **Attack surface:** test-only; never in a shipped artifact.
- **Features:** `default-features = false`; none (the default `getrandom` seeding is unneeded for test directories).

## tokio

- **Used by:** `rtk-net` for sockets, deadlines, and asynchronous I/O; test utilities only in dev dependencies.
- **Why:** the architecture's single async runtime. Alternatives: other runtimes would duplicate scheduling and I/O contracts.
- **Attack surface:** privileged socket and timer implementation, including platform unsafe code; tokio-rs organization, actively maintained. rtk-net owns its futures and does not spawn detached connection tasks.
- **Features:** existing workspace runtime, net, I/O, time and synchronization features; `test-util` in tests.

## futures

- **Used by:** `rtk-net` for the adopted WebSocket sink/stream API.
- **Why:** the standard futures ecosystem's extension methods; alternatives are manual polling of the same traits.
- **Attack surface:** generic asynchronous coordination, some unsafe internals; rust-lang futures organization, maintained. No executor is started by rtk-net.
- **Features:** inherited workspace features; no additional feature requests.

## bytes

- **Used by:** `rtk-net` HTTP bodies and ACME transport.
- **Why:** the common adopted HTTP buffer type. `Bytes::from_owner` retains zeroizing request storage without another body copy.
- **Attack surface:** reference-counted buffers with unsafe internals, no parser; tokio-rs organization, active. Alternative: repeated Vec copies into the same HTTP stack.
- **Features:** inherited workspace features.

## http

- **Used by:** `rtk-net` methods, headers, status codes and ACME transport records.
- **Why:** one HTTP vocabulary shared by Hyper, reqwest and instant-acme; avoids incompatible private header types.
- **Attack surface:** untrusted header/URI parsers; hyperium organization, active; bounded by rtk-net. Alternative: hand-written HTTP grammar, rejected by P16.
- **Features:** defaults off; `std`.

## http-body-util

- **Used by:** `rtk-net` bounded HTTP body consumption and full outbound bodies.
- **Why:** interoperable HTTP body combinators. Alternative: duplicating the body trait's frame handling.
- **Attack surface:** body flow and buffering; hyperium organization, active. rtk-net bounds bodies before allocation grows.
- **Features:** defaults off.

## hyper

- **Used by:** `rtk-net` for effect-bearing HTTP over a tracked TLS stream.
- **Why:** reqwest's public connector layer cannot observe socket writes; the effect machine requires the first application-write boundary. Hyper's connection API accepts the tracked stream and keeps the driver owned by the request future. Reqwest remains the read-only fetch client.
- **Attack surface:** untrusted HTTP parsing and framing, including httparse unsafe optimizations; hyperium organization, active and broadly exercised. Alternative: guessing write progress from reqwest errors would misclassify ambiguous effects.
- **Features:** workspace version; `client`, `http1`. No HTTP/2 or HTTP/3 is selected by rtk-net.

## hyper-util

- **Used by:** `rtk-net` for the Tokio I/O adapter used by Hyper.
- **Why:** the adopted adapter avoids unsafe buffer translation in first-party code. Alternative: maintaining the adapter ourselves.
- **Attack surface:** buffer adaptation and runtime glue; hyperium organization, active.
- **Features:** workspace version with `tokio`.

## reqwest

- **Used by:** `rtk-net` read-only HTTPS GETs.
- **Why:** maintained HTTP client with a custom pinned resolver. Redirects, automatic retries, proxy discovery, cookies and referer propagation are disabled; a fresh client prevents stale pooled connections.
- **Attack surface:** network/HTTP client and TLS configuration, transitive native crypto; seanmonstar/hyperium ecosystem, active. Alternative: only Hyper (would omit the requested reqwest adapter). Ambiguous errors are explicitly marked `possibly_sent`, never asserted to be pre-send.
- **Features:** existing workspace `rustls`, `json`, `stream`, defaults off. Supplied TLS configuration replaces default root/provider configuration.

## tokio-tungstenite

- **Used by:** `rtk-net` WebSocket framing over its already validated TLS stream.
- **Why:** fragmentation, masking, control frames and close behavior must be adopted (P16). Alternative: another tungstenite-family wrapper adds no benefit.
- **Attack surface:** hostile WebSocket/upgrade parser; snapview/tungstenite maintainers, active. Message/frame limits, wire budgets and deadlines are enforced. No library URL-dialing function is used.
- **Features:** inherited workspace features; the existing native-root TLS connector is never called by rtk-net.

## rustls

- **Used by:** `rtk-net` client/server TLS, private CA validation, mutual TLS and SPKI pinning.
- **Why:** mandated TLS implementation. Alternative: ring provider is permitted by the PRD, but this implementation records aws-lc-rs only.
- **Attack surface:** privileged TLS parser, certificate verification and session keys; rustls organization, active. aws-lc-rs brings maintained native AWS-LC code and its licenses. No unsafe first-party code.
- **Features:** existing workspace defaults off with `aws_lc_rs`, `std`, `logging`; `tls12` is enabled only by a dev dependency to prove refusal. Runtime configurations explicitly allow TLS 1.3 only. Recorded suites, in order: TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256. Client early data, server early data and session tickets are disabled; no key logger. Certificate validation reads the injected rtk-env Clock.

## tokio-rustls

- **Used by:** `rtk-net` TLS stream handshakes.
- **Why:** adopted rustls/Tokio adapter; alternatives duplicate delicate asynchronous TLS state handling.
- **Attack surface:** cryptographic I/O coordination; rustls organization, active. Connect plus handshake run under one deadline.
- **Features:** existing defaults-off `aws_lc_rs` configuration.

## webpki-roots

- **Used by:** `rtk-net` public trust-root set.
- **Why:** explicitly selected Mozilla roots, independent of ambient machine root modification. Private deployments replace this set entirely with their pinned CA roots.
- **Attack surface:** trust decisions from root data; rustls organization and Mozilla root program, maintained. Alternative: ambient OS roots with less reproducible trust.
- **Features:** defaults off.

## x509-parser

- **Used by:** `rtk-net` bounded DER parsing for SPKI hashes and certificate validity periods.
- **Why:** X.509 is a complex format and must be adopted. Signature/chain/name validation remains rustls/webpki's job.
- **Attack surface:** hostile certificate ASN.1 parser and nom/der-parser dependencies; rusticata organization, maintained. Input is bounded to 64 KiB per certificate. Alternative: hand-parsed DER, rejected by P16.
- **Features:** defaults off; no verification backend or second TLS verifier.

## url

- **Used by:** `rtk-net` URI syntax and WHATWG IPv4 spelling detection.
- **Why:** standardized URL grammar after raw authority checks reject credentials, case/dot tricks and numeric obfuscation. Alternative: hand-written general URL parsing.
- **Attack surface:** untrusted strings and IDNA machinery; servo/rust-url maintainers, active. The raw URL and normalized identity are checked before DNS.
- **Features:** defaults off; `std`.

## idna

- **Used by:** `rtk-net` strict canonical IDNA A-label validation.
- **Why:** international domain normalization is adopted, not approximated with ASCII filtering. Alternative: accepting library normalization silently would hide a noncanonical policy input.
- **Attack surface:** Unicode/ICU tables and normalization; rust-url/ICU4X maintainers, active. Inputs capped at the shared sink URL limit.
- **Features:** defaults off; `std`, `compiled_data`.

## hickory-resolver

- **Used by:** `rtk-net` system-configured DNS resolution.
- **Why:** explicitly queries both A and AAAA and checks each query outcome; libc/getaddrinfo may suppress a family. DNS cache is disabled and names are absolute, so retries validate new answers without search-domain substitutions.
- **Attack surface:** hostile DNS parser, resolver configuration and DNS sockets; Hickory organization, actively maintained. Only definitive no-data is accepted for an absent family; timeout/SERVFAIL fails the entire lookup. Alternative: reqwest's default resolver cannot implement this policy.
- **Features:** defaults off; `tokio`, `system-config`. No DoH, QUIC, recursion or independent TLS connector.

## zeroize

- **Used by:** `rtk-net` TLS PKCS#8 input, HTTP bodies, ACME credential export and OHTTP gateway IKM.
- **Why:** adopted erasure containers; no Debug/Display/Serialize is exposed on first-party secret wrappers. Alternative: ordinary Vec drop does not erase memory.
- **Attack surface:** memory-erasure primitive with platform internals; RustCrypto organization, active. Protocol libraries retain their own key representations, governed by their upstream implementations.
- **Features:** inherited workspace `derive`.

## instant-acme

- **Used by:** `rtk-net`, optional `acme` feature.
- **Why:** maintained RFC 8555 implementation for account custody, challenge workflow, CSR finalization and issuance. Apache-2.0 is allowed by deny.toml. Alternative: writing ACME would violate P16; a full automatic listener manager would duplicate rtk-broker's lifecycle ownership.
- **Attack surface:** CA JSON/JWS, account private keys and aws-lc-rs signing; djc/instant-acme, maintained (0.8.5). All CA URLs go through rtk-net, including URLs learned from the directory. Challenge provisioning and persistence belong to the assembly, exposed as explicit steps rather than hidden DNS writes.
- **Features:** defaults off; `aws-lc-rs` only. In particular, no default `hyper-rustls` HTTP connector. The wrapper does not use upstream wall-clock polling/ARI scheduling; renewal decisions take injected timestamps.

## ohttp

- **Used by:** `rtk-net`, optional `ohttp` feature.
- **Why:** adopted RFC 9458 encapsulation; alternatives require implementing HPKE protocol details. MIT OR Apache-2.0 is allowed by deny.toml.
- **Attack surface:** hostile encrypted requests/configurations and private HPKE state; martinthomson/ohttp, maintained. The component internally uses rust-hpke 0.14 and its own RustCrypto stack, distinct from the project's MLS hpke-rs provider; this duplication is confined to the adopted optional component. No independent interoperability or security-review claim is made.
- **Features:** existing defaults-off `rust-hpke`, `server`, `client`; never `unsafe-print-secrets`, NSS or streaming. Constant known-supported suites prevent upstream constructor assertions on untrusted input.

## bhttp

- **Used by:** `rtk-net`, optional `ohttp` feature.
- **Why:** adopted RFC 9292 binary HTTP inner messages. Alternative: custom framing would harm RFC 9458 interoperability.
- **Attack surface:** hostile binary HTTP lengths, fields and control data; same maintained project as ohttp. Outer size is capped before parsing; only unauthenticated HTTPS GETs without headers/body/trailers reach the gateway API.
- **Features:** defaults off, no textual HTTP parser or streaming feature.

## ed25519-dalek

- **Used by:** `rtk-net`, optional `ohttp` feature, for release/org relay-list signature verification.
- **Why:** adopted Ed25519 primitive, reused at the existing workspace version while rtk-crypto is unavailable on this branch. Strict verification covers a domain tag and the exact byte payload; trust anchors are supplied out of band.
- **Attack surface:** untrusted signatures and keys; dalek maintainers, active, with constant-time primitive implementation. Alternative: introducing another signature implementation.
- **Features:** existing workspace `rand_core`, `zeroize`; this crate uses no production signing API.

## rand_core

- **Used by:** `rtk-net`'s optional OHTTP gateway-seed generation API.
- **Why:** uses the same injected `&mut dyn CryptoRngCore` 0.6 contract as rtk-crypto. The adopted OHTTP and TLS implementations have their own internal RNGs.
- **Attack surface:** RNG interface and existing OS entropy support; rust-random organization, maintained. Alternative: a second first-party RNG abstraction.
- **Features:** inherited workspace `getrandom`.

## rcgen (dev)

- **Used by:** `rtk-net` integration tests for an actual private CA, matching leaf keys and CSR creation.
- **Why:** rtk-testkit is a stub on this branch and outside the assignment; the fixture lives in the owned crate. Production has no test bypass or invalid-certificate switch.
- **Attack surface:** test-only certificate generator, rustls organization, active. Alternative: fixed checked-in secret test keys or skipped TLS checks.
- **Features:** inherited workspace features. instant-acme also uses rcgen internally under its aws-lc-rs feature.

## rand_chacha (dev)

- **Used by:** `rtk-net` deterministic injected-RNG tests.
- **Why:** existing workspace RNG implementation, no new algorithm or production RNG path.
- **Attack surface:** test-only; rust-random organization, maintained. Alternative: hand-written fake entropy would not satisfy the actual CryptoRngCore API.
- **Features:** inherited workspace features.

The existing `sha2`, `serde`, `serde_json`, `thiserror`, and `proptest` entries also cover rtk-net. SHA-256 computes SPKI/configuration hashes; serde JSON decodes signed relay metadata and persists ACME credentials; thiserror exposes bounded typed errors; proptest exercises untrusted destination, certificate and OHTTP parsers. Their versions and features are reused unchanged.
