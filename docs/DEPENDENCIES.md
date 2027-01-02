# Dependency manifest

### `syn`

- **Version · license:** 2.0.119 · MIT OR Apache-2.0 (existing lockfile version).
- **Why:** xtask parses Rust source for the tier-1 sans-I/O gate, resolving import aliases and excluding test-only items without matching comments or strings. The e2e wording lint visits shipped string literals while excluding documentation comments.
- **Alternatives considered:** text matching misses aliases and matches documentation; compiler-private APIs require nightly and do not cover inactive platform code.
- **Attack surface:** privileged position — build-time source parsing only; unsafe/native — no native code; reachable code — syntax parser over repository files, property tested; publisher count — the existing dtolnay macro ecosystem; maintenance health — actively maintained; ownership — dtolnay.
- **Features:** default features disabled; full, parsing, visit. Tooling only, not a shipped dependency.

### `proc-macro2`

- **Version · license:** 1.0.107 · MIT OR Apache-2.0 (existing lockfile version).
- **Why:** xtask inspects macro token trees so ambient I/O hidden in declarative macros is also checked by the sans-I/O gate. The e2e wording lint also visits literals inside presentation macros.
- **Alternatives considered:** scanning macro text confuses string literals with calls; declining to inspect macros misses executable code.
- **Attack surface:** privileged position — build-time token parsing only; unsafe/native — compiler bridge code, no native library; reachable code — repository tokens; publisher count — the existing dtolnay macro ecosystem; maintenance health — actively maintained; ownership — dtolnay.
- **Features:** default features disabled; span-locations reports source lines in gate findings. Tooling only.
The SDK's optional `gateway` feature exposes the existing API, IPC, links, custodian and HTTP-signature implementations to the separately built gateway, together with the contracts already used by the SDK. It adds no external dependency or version. Keeping these service dependencies optional preserves the SDK's default dependency surface; the gateway does not link the daemon.

The SDK's optional `calls` feature links `rtk-calls` so the endpoint can keep sequenced call state and derive per-epoch SFrame keys from the MLS exporter inside its own transaction (§6.14, B4). It adds no external dependency or version beyond those `rtk-calls` already declares: `str0m`, `sframe` and `opus-pure`, and `rcgen`, `tokio-rustls` and `data-encoding` for a forwarder that somebody else runs. The default SDK build, the gateway and `rtkd --no-default-features` do not link it.

### `bech32`

- **Version · license:** 0.9 · MIT.
- **Why:** encode the Argon2id-derived X25519 identity for the adopted age implementation, which has no public raw-key constructor. The encoded identity is held in a zeroizing buffer.
- **Alternatives considered:** age's scrypt recipient does not satisfy the required Argon2id floor; a custom age stanza would break standard-tool interoperability.
- **Attack surface:** privileged position — encodes secret key material; unsafe/native — none in this path; reachable code — bounded 32-byte encoding; publishers — the existing age dependency family; maintenance — maintained Rust Bitcoin component; ownership — rust-bitcoin.
- **Features:** default features disabled; shares age 0.11’s encoder version. The streaming writer encodes directly into a zeroizing string, avoiding an intermediate key-bearing five-bit vector.

rtk-links uses the existing age 0.11.5 pin with armor. The age 0.12.0/0.12.1 recommendation in `docs/notes/age-linkbox.md` was attempted, but its ml-kem 0.2 dependency requires kem 0.3.0-pre.0 while the adopted hpke-rs-rust-crypto 0.7 requires the incompatible kem 0.3 release API. Cargo cannot resolve both semver-compatible versions; the older ml-kem 0.2.1 resolves but does not compile with kem 0.3.0. Updating another owner's HPKE implementation or vendoring cryptography is outside this crate's scope. Consequently the existing age pin retains the build-time, unmaintained proc-macro-error2 advisory RUSTSEC-2026-0173. The exception in `deny.toml` applies to the required age localization macros. Its localization macros also require unmaintained basic-toml through i18n-config 0.4.8, covered by the maintenance-only RUSTSEC-2026-0374 exception documented under age below. The direct bech32 encoder uses age’s 0.9 version. Exact-version duplicate exceptions cover rustc-hash 1.1.0 (required by Fluent at runtime) and toml 0.5.11 (find-crate at build time); these mandatory age 0.11 dependencies cannot converge with current consumers. The exceptions do not permit a third version. The age X25519 plus inner Argon2id composition remains unreviewed. rtk-links calls the existing checked `rtk_crypto::Argon2Params::derive_key` wrapper for the inner identity. It has no direct Argon2 dependency or duplicate primitive implementation. All large serving/deposit/ticket digests and signature checks run on the bounded ComputePool.

[COMPONENTS.md](COMPONENTS.md) assesses the first-party crates on the same dimensions.

Every external entry of the root `[workspace.dependencies]` has one section here (PRD §22.2, §22.8 ED-20; docs/ARCHITECTURE.md §3.1 rule 9): why it is needed, what was considered instead, its attack-surface assessment on the six §22.2 dimensions, the features enabled, and its license as resolved by `cargo-deny`. `cargo xtask deps` fails when an entry has no section, or a section names a crate that is no longer an entry. A section is a heading whose whole text is the crate name in backticks.

## How the facts were gathered

- **Versions and licenses.** A probe crate depending on every entry, with the features declared in the root `Cargo.toml`, was resolved on 2026-10-06 and checked with `cargo deny check licenses bans sources` under this repository's `deny.toml`; all three passed for the whole tree (596 crates). The license shown is the crate's SPDX expression; `cargo-deny` accepted each one under §22.1 (dual-licensed crates pass on an allowed alternative). Re-verify at integration: §22.6 says none of these is a settled fact.
- **Crates beneath it** counts the distinct crates reachable through normal and build edges on `x86_64-unknown-linux-gnu` in that unified graph. It is the "publisher count" input of §22.2, not a risk metric, and it is inflated where other entries enable extra features of shared crates.
- **`unsafe` sites** counts `unsafe {`, `unsafe fn`, `unsafe impl`, `unsafe trait` and `unsafe extern` in the crate's own `src/` at that version. It is an indicator for review, not an audit.
- **The packages beneath these** have no section, because nobody here chose them. `cargo xtask inventory` measures every one of them and names each resolved version’s normal and build dependents, unified features, license, repository and authors, Rust lines and `unsafe` sites under `src/`, and whether it has native code, a build script or a macro. For review, follow the versioned dependents to their [first-party consumers](COMPONENTS.md) and assume exposure to all the inputs and privileges of those consumers until the call sites narrow it. Build scripts and procedural macros have the builder’s privileges. Count distinct upstream packages as a proxy for publishing exposure. Authors listed in a manifest do not establish who can publish. Treat maintenance and response times as unknown wherever no assessment is recorded. Each release publishes the result as `inventory.json`. A new one also needs an entry in `xtask/supply-chain`, so it can't enter unseen.
- **Maintenance and ownership** are assessments of the upstream project as of these versions; no §22.4 vetting record exists yet for any security component, so none is "vetted".

## Policy notes

`rtk-bridges` reuses the workspace pins for the SDK, delivery and policy evaluators, endpoint SQLite store, webhook verification, network TLS, and custodian IPC. Its optional `openpgp` feature uses `pgp` for protected MIME encryption; `teams` enables `rsa`’s SHA-256 support for Bot Framework RS256 verification. These provider inputs are bounded before parsing and cryptographic verification uses the shared compute pool. No platform credential is accepted as a value. Test-only TLS/PKI fixtures use the existing testkit, broker, PostgreSQL and SDK dependencies.

- **MPL-2.0 exception (§22.1 case by case).** `hpke-rs`, `hpke-rs-crypto` and `hpke-rs-rust-crypto` are MPL-2.0. They are the MLS provider's own HPKE (§22.6 row "HPKE: the MLS provider's HPKE — verify, may be MPL-2.0"), and Ratatoskr uses them instead of a second HPKE implementation (docs/ARCHITECTURE.md, `rtk-crypto`). MPL-2.0 is file-level copyleft: Ratatoskr does not modify those files, any modification would have to be published under MPL-2.0, and every artifact carries their license text and states where their source is available (decision B1). The exception is recorded per crate in `deny.toml`; no other MPL-2.0 crate is allowed in an artifact for a tier-one system. [`capsicum`](#capsicum) is the one for FreeBSD.
- **`pgp` without `bzip2`.** `pgp`'s default `bzip2` feature pulls `bzip2` 0.6 and through it `libbz2-rs-sys`, licensed `bzip2-1.0.6`, which is not in §22.1's allowed set. The entry sets `default-features = false`, so OpenPGP packets compressed with BZip2 are not supported.
- **Default features (ED-20).** §22.8 requires default features off. `cargo xtask deps` checks that members inherit external crates from the workspace with defaults disabled. Individual members enable extra features only where needed.
- **Identity verifier gap.** The adopted-verifier requirements and current `rtk-identity` capability boundary are recorded in [the identity verifier note](notes/misc-protocols.md#rtk-identity-external-controller-verifier-gap).
- **Native code (§22.2 inventory INV-1).** aws-lc (`aws-lc-sys`, C and assembly) through `rustls`/`tokio-rustls` and every TLS-using entry; `ring` (C and assembly) wherever other dependents enable `rustls-webpki`'s `ring` features (the `rcgen` entry no longer does); SQLite's C core through `rusqlite`'s `bundled` feature. Build scripts and proc macros (INV-2) are named per section where the crate has them.
- **Duplicates (ED-22).** `cargo deny check bans` rejects duplicate versions on tier-1 targets. Each accepted version and its cause is recorded in the [bans table](../deny.toml). Entries apply to the specified version only, so an additional version still fails. The Biscuit 7 changes are summarized in [its record](#biscuit-auth).

## Serialization, errors, logging

### `sfv`

- **Version · license:** 0.16.0 · `MIT OR Apache-2.0`
- **Why:** parses and re-serializes RFC 9421 `Signature-Input` and `Signature` structured fields without accepting a second, subtly different HTTP signature grammar.
- **Alternatives considered:** a hand-written structured-field parser (rejected: RFC 9651 escaping and parameter rules are easy to get wrong); `httpsig` (rejected in `docs/notes/webhooks.md` because it uses a second Ed25519 implementation and reads the wall clock).
- **Attack surface:** parses attacker-controlled signature headers; the first-party verifier bounds header length and rejects unsupported component parameters before using parsed values; pure Rust, no native code; small maintained parser; ownership: `sfv` contributors.
- **Features:** `default-features = false`; `parsed-types` for owned `Dictionary`, `List` and `InnerList` values.

### `time`

- **Version · license:** 0.3.55 · `MIT OR Apache-2.0`
- **Why:** formats and parses CloudEvents RFC 3339 timestamps and renders burned-evidence attestation times in `rtk-retention`, while keeping the injected `rtk_types::Timestamp` as the only source of time. The shortener client in `rtk-links` uses it to format shlink RFC 3339 validUntil values and parse returned expiry for reconciliation. The `rtk-store/object-journal` I/O adapter also uses it for S3 compliance-retention deadlines and verification of returned retention timestamps; the shared S3 fixture uses it in `rtk-store-pg` tests to emit retention and Last-Modified timestamps. `rtk-net`’s `sigv4` feature, which the custodian’s `adapter-aws` and the broker’s object-store journal use, converts the injected timestamp to the UTC calendar date of an AWS SigV4 signing scope, without wall-clock access or secret parsing.
- **Alternatives considered:** `chrono` (larger dependency surface); hand-written RFC 3339 parsing (rejected: standards-compliant offsets and fractional seconds need a maintained parser); a local Gregorian calendar implementation or a second date library for SigV4 (unnecessary protocol risk or dependency surface).
- **Attack surface:** parses untrusted timestamp strings under the CloudEvents field-size bound and bounded S3 response headers and shortener responses; pure Rust with no network or native code; actively maintained; ownership: time-rs project.
- **Features:** `default-features = false`; `formatting`, `parsing`, `std`. Optional in `rtk-net`, enabled only by `sigv4`.

### `serde`

- **Version · license:** 1.0.230 · `MIT OR Apache-2.0`
- **Why:** the RCE canonical encoding is a serde `Serializer`/`Deserializer` (`rtk-codec`, §4.2 of the architecture), and DTOs, configuration and `cargo metadata` parsing derive through it.
- **Alternatives considered:** hand-written encoders per type (rejected: every wire and journal type would need two hand-kept codecs); `bincode`/`postcard` (rejected: their formats are not the canonical sorted-map RCE the protocol signs).
- **Attack surface:** privileged position — it drives the parsing of untrusted bytes, but the format logic that bounds sizes lives in first-party `rtk-codec` and `serde_json`; unsafe/native — 2 `unsafe` sites, a build script, and the `serde_derive` proc macro (INV-2); reachable code — the derive-generated visitors for every wire type; publishers — 6 crates beneath it, one maintainer group (dtolnay); maintenance — very active, ubiquitous; ownership — serde-rs project.
- **Features:** `default-features = false`; `derive`, `std`.

### `serde_json`

- **Version · license:** 1.0.157 · `MIT OR Apache-2.0`
- **Why:** the local API, CLI `--json`, MCP and gateway DTOs are JSON (`rtk-api`); `rtk-net` persists local gateway-key checkpoints and ACME credentials as JSON; `rtk-broker` renders the JSON Feed of a Listed transparent space (§17.5; it only writes JSON); `xtask` reads `cargo metadata`. The notification sender and custodian share the fixed JSON format in `rtk-links`.
- **Alternatives considered:** `simd-json` (more `unsafe`, no need for its speed); a first-party JSON parser (rejected by P16: a complex format).
- **Attack surface:** privileged position — parses untrusted JSON on the gateway, local API and MCP surfaces; unsafe/native — 14 `unsafe` sites and a build script; reachable code — the whole parser, fuzzed upstream; recursion is limited by default (keep `unbounded_depth` off); publishers — 4 crates beneath it, dtolnay; maintenance — very active; ownership — serde-rs project.
- **Features:** `default-features = false`; `std`. `rtk-adapters` adds `preserve_order` in its own manifest to retain the key order of unrelated entries in the harness dotfiles it edits. `rtk-api` adds `raw_value` to preserve argument JSON and duplicate fields until the operation-specific decoder handles them.

### `serde_bytes`

- **Version · license:** 0.11.19 · `MIT OR Apache-2.0`
- **Why:** `rtk-proto`'s wire types mark their byte blobs (ciphertexts, tokens, frame bodies, bundle items) `#[serde(with = "serde_bytes")]`, so RCE reads each as one length-prefixed byte string instead of visiting it byte by byte, and the decoder's element-count limit bounds real sequences (a bundle's item list) rather than blob lengths; `rtk-codec`'s tests prove the encoding is the same as a plain `Vec<u8>`. The calls IPC uses this for bounded I420 playback planes.
- **Alternatives considered:** a hand-written byte-buffer newtype with its own `Serialize`/`Deserialize` in `rtk-proto` (the same few lines `serde_bytes` already provides, kept by the serde project).
- **Attack surface:** privileged position — it deserializes byte strings out of untrusted frames, but the length checks and size limits are first-party `rtk-codec`'s; unsafe/native — 5 `unsafe` sites, no build script; reachable code — byte-string serialize/deserialize helpers; publishers — `serde` beneath it, dtolnay; maintenance — active; ownership — serde-rs project.
- **Features:** `default-features = false`; `std` (the `Vec<u8>` and `ByteBuf` implementations).

### `thiserror`

- **Version · license:** 2.0.21 · `MIT OR Apache-2.0`
- **Why:** typed error enums that implement `HasOutcome` (architecture §3.1 rule 2) without boilerplate `Display`/`Error` impls.
- **Alternatives considered:** hand-written `impl Display` and `impl Error` (viable but noisy across about 40 crates); `snafu` (heavier API).
- **Attack surface:** privileged position — none (compile-time code generation); unsafe/native — none in the runtime crate; a build script and the `thiserror-impl` proc macro run at build time (INV-2); reachable code — only generated `Display`; publishers — 5 crates beneath it, dtolnay; maintenance — active; ownership — dtolnay.
- **Features:** `default-features = false`; `std`.

### `tracing`

- **Version · license:** 0.1.44 · `MIT`
- **Why:** legacy instrumentation awaiting migration in `xtask/logging-legacy.txt`. The shipped programs install no general field subscriber. Architecture §3.1 rule 7 uses a closed event schema in `rtk-env`, existing `serde_json` and a bounded standard-library channel.
- **Alternatives considered:** `log` (no spans or structured fields); `slog` (smaller ecosystem around tokio).
- **Attack surface:** privileged position — none directly; the risk is what callers log, which the secret types' missing `Debug`/`Display` prevents; unsafe/native — 7 `unsafe` sites, `tracing-attributes` proc macro; reachable code — event dispatch only; publishers — 9 crates beneath it; maintenance — active; ownership — tokio-rs organization.
- **Features:** `default-features = false`; `std`. `rtk-custodian`, `rtk-broker`, `rtk-sdk`, `rtkd-core` and `rtkd` use event and span macros, so the `attributes` default and its `tracing-attributes` proc macro are not built. The daemon records only typed outcomes when an authenticated operator-statement refresh fails.

### `tracing-subscriber`

- **Version · license:** 0.3.23 · `MIT`
- **Why:** test-only observation of legacy tracing events while those sites are migrated.
- **Alternatives considered:** a first-party subscriber (rejected: filtering and formatting are not a few lines); `env_logger` (no spans).
- **Attack surface:** privileged position — parses the log filter from the environment or configuration (operator-controlled, not remote input); unsafe/native — 27 `unsafe` sites; reachable code — formatting and filter matching (`matchers`/`regex` for `env-filter`); publishers — 32 crates beneath it; maintenance — active; ownership — tokio-rs organization.
- **Features:** `std`, `fmt`, `env-filter` with default features off. Shipped diagnostics ignore `RUST_LOG`.

## MLS and the cryptographic stack

The lockfile keeps transitive `ctutils` at 0.4.4, which fixes RUSTSEC-2026-0385's non-constant-time mask generation and 32-bit `u128` comparisons. This patch retains the adopted cryptographic APIs and features.

### `openmls`

- **Version · license:** 0.9.0 · `MIT`
- **Why:** group E2EE (§22.6 A-01, `rtk-mls`): RFC 9420 MLS with a staged-commit API that lets Ratatoskr run its own checks before merging.
- **Alternatives considered:** `mls-rs` (AWS; also mature, Apache-2.0/MIT — OpenMLS was chosen for its provider/storage traits that the endpoint store implements inside one SQLite transaction); a first-party MLS (rejected by P16).
- **Attack surface:** privileged position — parses MLS messages relayed by the untrusted broker and holds group secrets; unsafe/native — no `unsafe` sites in its own source; `rayon` is reachable for parallel tree hashing; reachable code — the full TLS-presentation decoder and tree validation; publishers — 23 crates beneath it; maintenance — active, with protocol interop testing; ownership — OpenMLS project (Phoenix R&D and Cryspen maintainers).
- **Features:** none (its defaults are empty). `rtk-mls` enables no draft, debug, test-utils, or SQLite-storage features. The PQ feature on `openmls` conflicts with the workspace SQLite version and is not enabled; no hybrid suite is selectable.
- **Integration:** `rtk-mls` implements `StorageProvider<1>` over its three-method `MlsKv` transaction trait; OpenMLS state is reloaded for each operation and excluded from endpoint backups. The wrapper fixes `max_past_epochs = 0` and keeps no resumption PSKs. An OpenMLS upgrade requires storage migration and rerunning the integration evidence.

### `openmls_rust_crypto`

- **Version · license:** 0.6.0 · `MIT`
- **Why:** OpenMLS's RustCrypto-based crypto provider; `rtk-mls` wraps it so OpenMLS core randomness is injected through `rtk-crypto::Rng`. HPKE encapsulation still draws OS entropy inside hpke-rs; MLS is outside the deterministic harness domain. Upstream lifetime checks also use system time; the wrapper constructs lifetimes with `Lifetime::init` and makes its own admission expiry checks with injected `Timestamp`.
- **Alternatives considered:** `openmls_libcrux_crypto` (formally verified primitives, but a younger provider); a first-party provider over `rtk-crypto` (rejected for now: the provider is security-relevant glue better taken from the MLS project).
- **Attack surface:** privileged position — performs every MLS cryptographic operation and holds keys; unsafe/native — none in its own source; RustCrypto and libcrux code beneath; reachable code — AEAD, HPKE, signatures on attacker-supplied ciphertexts; publishers — 129 crates beneath it in the unified graph; maintenance — released with OpenMLS; ownership — OpenMLS project.
- **Features:** none.

The pinned provider forces duplicate crate versions that cannot converge within the adopted releases: ML-DSA 0.1 in `openmls_rust_crypto` requires the newer PKCS#8 0.11, SPKI 0.8, DER 0.8 and `signature` 3 generation beside the 0.10, 0.7, 0.7 and 2 that `ed25519-dalek` 2 and the adopted classical curve crates use; X-Wing 0.1 under its HPKE provider requires `x25519-dalek` 3, `curve25519-dalek` 5 and SHA3 0.12, while ML-KEM 0.3 uses SHA3 0.11 and PGP uses 0.10. `deny.toml` skips the older version of each pair with its reason (`pkcs8`, `signature` and `spki` for ML-DSA; the others are shared with the `rtk-net` entries), so a third version still fails; the deny policy, licenses and advisories are unchanged. None of these is a selectable hybrid profile in `rtk-mls`.

### `openmls_traits`

- **Version · license:** 0.6.0 · `MIT`
- **Why:** the provider, storage and crypto traits that `rtk-mls` implements (the generic `StorageProvider<1>` implementation over `MlsKv` inside the endpoint's SQLite transaction).
- **Alternatives considered:** none; it is the interface of the adopted MLS library.
- **Attack surface:** privileged position — none (traits); unsafe/native — none; reachable code — type definitions; publishers — 12 crates beneath it; maintenance — released with OpenMLS; ownership — OpenMLS project.
- **Features:** none (its defaults are empty).

### `hpke-rs`

- **Version · license:** 0.7.0 · `MPL-2.0` (allowed by the recorded exception)
- **Why:** HPKE (RFC 9180) from the MLS provider (§22.6 A-03), used by `rtk-crypto` for custodian envelopes and link-adjacent sealing so there is one HPKE implementation in the tree, and directly by `rtk-custodian`'s HPKE decryption adapter (feature `adapter-decrypt`).
- **Alternatives considered:** the `hpke` crate (MIT/Apache, used by `ohttp`, but a second HPKE implementation beside the MLS one); a first-party HPKE (rejected by P16).
- **Attack surface:** privileged position — opens attacker-supplied encapsulations and holds private keys; unsafe/native — none in its own source (`#![forbid(unsafe_code)]`); `libcrux-sha3` beneath it; reachable code — KEM decapsulation and AEAD open; publishers — 121 crates beneath it in the unified graph; maintenance — active (Cryspen); ownership — Cryspen (libcrux repository).
- **Features:** `default-features = false`; none (its defaults are empty). OpenMLS's provider enables `serialization`, `std` and `rustcrypto` when `rtk-mls` lands.

### `hpke-rs-crypto`

- **Version · license:** 0.7.0 · `MPL-2.0` (allowed by the recorded exception)
- **Why:** the crypto-provider trait of `hpke-rs`, needed to name the provider types that `rtk-crypto` wraps.
- **Alternatives considered:** none; it comes with `hpke-rs`.
- **Attack surface:** privileged position — none (traits and algorithm identifiers); unsafe/native — none; reachable code — small; publishers — 22 crates beneath it; maintenance — Cryspen; ownership — Cryspen.
- **Features:** `default-features = false`; none.

### `hpke-rs-rust-crypto`

- **Version · license:** 0.7.0 · `MPL-2.0` (allowed by the recorded exception)
- **Why:** the RustCrypto backend of `hpke-rs`, the same one `openmls_rust_crypto` uses.
- **Alternatives considered:** the libcrux backend (`hpke-rs-libcrux`), kept as an option when the hybrid post-quantum profile needs it.
- **Attack surface:** privileged position — runs the HPKE primitives on attacker-supplied input; unsafe/native — none in its own source; reachable code — X25519/P-256 KEMs, AES-GCM and ChaCha20-Poly1305; publishers — 94 crates beneath it; maintenance — Cryspen; ownership — Cryspen.
- **Features:** `default-features = false`; none. OpenMLS enables `std` and `experimental` (X-Wing) when `rtk-mls` lands.

### `ed25519-dalek`

- **Version · license:** 2.2.0 · `BSD-3-Clause`
- **Why:** Ed25519 signatures with domain-separated statement classes (`rtk-crypto`), the same major version OpenMLS's provider uses. `rtk-identity` also uses the pinned implementation to sign locally derived recovery statements because `rtk-crypto` intentionally keeps seed reconstruction private.
- **Alternatives considered:** `ring` (no batch verification, opaque key handling); `ed25519-zebra` (consensus-oriented validation rules).
- **Attack surface:** privileged position — holds device and controller signing keys, verifies attacker-supplied signatures; unsafe/native — no `unsafe` sites in its own source; `curve25519-dalek` beneath uses SIMD backends; reachable code — verification of untrusted signatures (strict verification available); publishers — 36 crates beneath it; maintenance — active; ownership — dalek-cryptography organization.
- **Features:** `default-features = false`; `rand_core`, `zeroize`. The default `fast` (precomputed tables) and `std` are unused.

### `x25519-dalek`

- **Version · license:** 2.0.1 · `BSD-3-Clause`
- **Why:** X25519 key agreement in `rtk-crypto` (e.g., ephemeral exchanges outside HPKE), aligned with the MLS provider's version.
- **Alternatives considered:** `ring`'s agreement API (ephemeral-only keys; Ratatoskr needs static secrets).
- **Attack surface:** privileged position — holds static Diffie-Hellman secrets; unsafe/native — none in its own source; reachable code — scalar multiplication on attacker-chosen points; publishers — 26 crates beneath it; maintenance — active; ownership — dalek-cryptography organization.
- **Features:** `default-features = false`; `static_secrets`, `zeroize`. The default `alloc` and `precomputed-tables` are unused.

### `chacha20poly1305`

- **Version · license:** 0.10.1 · `Apache-2.0 OR MIT`
- **Why:** the AEAD for sealed content and the STREAM construction for chunked attachments (`rtk-crypto`).
- **Alternatives considered:** AES-GCM (hardware-dependent constant time; ChaCha20 is constant-time in software everywhere); `ring`'s AEAD (no STREAM helper).
- **Attack surface:** privileged position — decrypts attacker-supplied ciphertext under held keys; unsafe/native — none in its own source; SIMD backends in `chacha20`; reachable code — tag verification before plaintext release; publishers — 27 crates beneath it; maintenance — active; ownership — RustCrypto organization.
- **Features:** `default-features = false`; `alloc` (the `Aead` trait and `Payload` that `AeadKey` seals and opens through, and the STREAM `encrypt_next`/`decrypt_next` methods that return a `Vec`), `stream` (STREAM chunks). The default `getrandom` is unused: `rtk-crypto` draws nonces and keys from its injected RNG.

### `hkdf`

- **Version · license:** 0.13.0 · `MIT OR Apache-2.0`
- **Why:** HKDF-SHA-256 for key derivations (`rtk-crypto`), the version OpenMLS's provider uses.
- **Alternatives considered:** a first-party HKDF over `hmac` (a few lines, but cryptography is adopted under P16).
- **Attack surface:** privileged position — handles key material; unsafe/native — none; reachable code — small; publishers — 20 crates beneath it; maintenance — active; ownership — RustCrypto organization.
- **Features:** `default-features = false`; none (its defaults are empty).

### `hmac`

- **Version · license:** 0.13.0 · `MIT OR Apache-2.0`
- **Why:** HMAC-SHA-256 for `ext_key` and `args_commitment` (§10.3) and franking commitments.
- **Alternatives considered:** `ring::hmac` (would add a second crypto library for one primitive).
- **Attack surface:** privileged position — keyed with `effect_key` and other secrets; unsafe/native — none; reachable code — small; publishers — 19 crates beneath it; maintenance — active; ownership — RustCrypto organization.
- **Features:** Default features are disabled. The workspace enables `zeroize` for the HMAC block buffer and the SHA-256 cores. The HMAC wrapper has no `ZeroizeOnDrop` marker.

### `sha2`

- **Version · license:** 0.11.3 · `MIT OR Apache-2.0`
- **Why:** SHA-256 for hashes, hash chains and `effect_id` (§10.3), `rtk-net`'s SPKI and OHTTP configuration hashes, and `rtk-broker`'s streaming check that an attachment's stored chunks hash to its name (§7.9).
- **Alternatives considered:** `ring::digest` (second crypto library); `aws-lc-rs` digest (native code for a pure-Rust-available primitive).
- **Attack surface:** privileged position — hashes untrusted input; unsafe/native — 53 `unsafe` sites (CPU-feature-dispatched assembly-like intrinsics); reachable code — compression function; publishers — 20 crates beneath it; maintenance — active; ownership — RustCrypto organization.
- **Features:** Default features are disabled. The workspace enables `zeroize` for the SHA-256 state used by HMAC and HKDF.

### `argon2`

- **Version · license:** 0.6.0 · `MIT OR Apache-2.0`
- **Why:** Argon2id for passphrase wraps within the §3.9 bounds (default 256 MiB, 3 passes; at least 64 MiB and 3 passes) and the key-file KeyStore (SP-3).
- **Alternatives considered:** `rust-argon2` (less maintained); scrypt/bcrypt (bcrypt is excluded by SP-3).
- **Attack surface:** privileged position — derives keys from passphrases, with parameters read from wrapped key files that callers must bound to §3.9 before use; unsafe/native — 13 `unsafe` sites, in its block memory and its AVX2 path; reachable code — memory-hard loop sized by parameters; publishers — 25 crates beneath it; maintenance — active; ownership — RustCrypto organization.
- **Features:** `default-features = false`; `zeroize`. `rtk-crypto` hashes with `hash_password_into_with_memory` in its own zeroized block buffer, so the default `alloc`, `password-hash` and `getrandom` are unused.

### `zeroize`

- **Version · license:** 1.9.2 · `Apache-2.0 OR MIT`
- **Why:** zeroizing containers for keys, passphrases and secret values (ED-6, §22.6 A-20), including `rtk-net`'s TLS PKCS#8 input, HTTP bodies, ACME credential export and OHTTP gateway key material and `rtk-ipc`'s token and bearer values (the protocol libraries keep their own key representations, governed upstream).
- **Alternatives considered:** `secrecy` (named in §22.6 A-20; it wraps `zeroize` with a `Debug`-redacting box — Ratatoskr's own secret types already refuse `Debug`/`Display`/`Serialize`, so the extra wrapper adds nothing yet); hand-written volatile writes (would need `unsafe`).
- **Attack surface:** privileged position — touches every secret buffer; unsafe/native — 18 `unsafe` sites (volatile writes and fences, its purpose); reachable code — small; publishers — 5 crates beneath it (`zeroize_derive` proc macro); maintenance — active; ownership — RustCrypto organization.
- **Features:** `default-features = false`; `alloc` (the `Zeroize` implementations for `Vec` and `String`, so `Zeroizing<Vec<u8>>` and `Zeroizing<String>` hold decrypted payloads, key-file contents and passphrases), `derive`. `rtk-ipc` also names `alloc` in its own manifest so it builds on its own.

### `subtle`

- **Version · license:** 2.6.1 · `BSD-3-Clause`
- **Why:** constant-time comparisons of MACs, tokens and commitments.
- **Alternatives considered:** `constant_time_eq` (narrower API); first-party comparison loops (easy to get optimized into early exits).
- **Attack surface:** privileged position — compares secret-dependent values; unsafe/native — 2 `unsafe` sites (optimization barriers); reachable code — tiny; publishers — no crates beneath it; maintenance — stable, low churn; ownership — dalek-cryptography organization.
- **Features:** `default-features = false`; none (the defaults `std` and `i128` are unused).

### `rand_core`

- **Version · license:** 0.6.4 · `MIT OR Apache-2.0`
- **Why:** the `CryptoRngCore` trait behind `rtk-crypto::Rng` (injected randomness, architecture §3.1 rule 5), `rtk-ipc`'s client-token minting and `rtk-net`'s optional OHTTP gateway-seed generation, which take the same injected `&mut dyn CryptoRngCore`, and `OsRng` through `getrandom` at the edges.
- **Alternatives considered:** `rand` (larger; only the core traits and the OS source are needed).
- **Attack surface:** privileged position — the source of all key material at the edges; unsafe/native — 2 `unsafe` sites; `getrandom` calls the OS; reachable code — small; publishers — 3 crates beneath it; maintenance — active (0.6 is the previous generation, kept for OpenMLS compatibility); ownership — rust-random organization.
- **Features:** `default-features = false`; `getrandom` (the OS generator behind `OsRng`).

### `rand_core_10`

- **Version · license:** `rand_core` 0.10.1 · `MIT OR Apache-2.0`
- **Why:** rPGP 0.23 and RSA 0.10 require the 0.10 random generator traits. The implementations in `rtk-crypto` forward requests to the existing injected stream.
- **Alternatives considered:** replacing the workspace generator would break the 0.6 trait contracts of existing callers.
- **Attack surface:** Rust Random project traits over the existing generator. No new entropy source or native backend.
- **Features:** defaults disabled. No extra features.

### `rand_chacha`

- **Version · license:** 0.3.1 · `MIT OR Apache-2.0`
- **Why:** the seeded deterministic RNG for the rehearsal harness and replay (§15.4: randomness is injected and recorded), and the injected RNG in `rtk-ipc`'s and `rtk-net`'s tests, which prove token minting and gateway-seed generation deterministically without giving production code its own randomness source.
- **Alternatives considered:** a first-party ChaCha RNG (not worth re-implementing); `rand_pcg` (not cryptographic, and harness seeds also drive key generation).
- **Attack surface:** privileged position — none in production (tests and harness); unsafe/native — 1 `unsafe` site; reachable code — small; publishers — 6 crates beneath it; maintenance — previous generation of rust-random, kept aligned with OpenMLS's provider; ownership — rust-random organization.
- **Features:** `default-features = false`; none (the default `std` is unused).

### `biscuit-auth`

- **Version · license:** 7.0.0 · `Apache-2.0`
- **Why:** The policy crate owns capability tokens (§22.6 A-11, SP-5), including sealing a bearer for SDK transport. This keeps the parser, verification and proof removal together. A sealed transport token has a different credential hash.
- **Alternatives considered:** Macaroons lack Datalog, and P16 rules out a first-party token format.
- **Attack surface:** Eclipse Biscuit maintains this crate. Its own source has no unsafe sites. The 7.0.0 normal and build tree includes 90 transitive packages, a build script and prost-derive. This crate parses untrusted protobuf, verifies signatures and evaluates Datalog. The issuer uses Ed25519 and injects each next key. The library also compiles P-256 and P-384. Authorizers have fact, iteration and step limits.
- **Features:** All defaults off. The builder works without `datalog-macro`, `regex-full` or `pem`.
- **Compatibility:** Version 7 removes the old parser and macro dependencies recorded for Biscuit 6. The existing MLS and OpenPGP providers still require older versions of `ecdsa`, `rfc6979` and `serdect` listed in `deny.toml`.

### `age`

- **Version · license:** 0.11.5 · `MIT OR Apache-2.0`
- **Why:** link boxes (§22.6 A-12, `rtk-links`): L1/L2 boxes are `age` files that R2 readers open with stock tools. `rtk-webhooks` encrypts the complete CloudEvents envelope to a sink's X25519 age recipient before freezing and signing the resulting ciphertext (§17.3). The `rtk-custodian` decryption adapter (`adapter-decrypt`) opens X25519-recipient files with a sealed identity and refuses passphrase (scrypt) files.
- **Alternatives considered:** `age-core` alone plus first-party recipient code (smaller tree, but the recipient and passphrase handling is the security-relevant part); a custom box format (breaks the R2 reach contract).
- **Attack surface:** privileged position — parses boxes fetched from the internet and derives keys from passphrases (hostile scrypt work factors must be refused before use, H-LNK-3); unsafe/native — none in its own source; reachable code — header parsing, STREAM decryption; publishers — 122 crates beneath it, including the localization stack (`i18n-embed`, `fluent`) that the library always pulls; maintenance — age is active, but its build-time `proc-macro-error2` 2.0.1 dependency is unmaintained (RUSTSEC-2026-0173); ownership — str4d (rage).
- **Features:** `default-features = false`; none (its defaults are empty).
- **Integration:** age 0.11.5's unavoidable localization dependencies introduce `rustc-hash` 1.1.0 beside 2.1.3 and build-time `toml` 0.5.11 beside 0.9.12. `deny.toml` records these two exact-version exceptions with their age/i18n-embed cause; additional versions still fail the duplicate-version policy.
- **Advisory exception:** RUSTSEC-2026-0173 has no patched release. The only active path is `age 0.11.5 → i18n-embed-fl 0.9.4 → proc-macro-error2 2.0.1`; both localization dependencies are mandatory, so disabling optional age features cannot remove it. The exception accepts this build-time maintenance risk for the adopted age format, not a runtime security finding. Remove it when age drops or updates the path; other advisories remain enforced.
- **Localization maintenance exception:** RUSTSEC-2026-0374 marks `basic-toml` 0.1.10 unmaintained, with no patched release. Age's mandatory `i18n-embed-fl` and `i18n-embed-impl` macros use `i18n-config` 0.4.8, whose latest published version still requires `basic-toml`. These macros parse dependency-owned localization configuration during compilation; this parser is not linked into the shipped runtime. `deny.toml` accepts this exact maintenance advisory until `i18n-config` replaces the parser. Runtime vulnerability advisories remain enforced.

### `pgp`

- **Version · license:** 0.23.1 · `MIT OR Apache-2.0`
- **Pre-release dependencies accepted for this upgrade.** Moving OpenPGP to the patched `rsa` 0.10.0 brings in `ed448-goldilocks` 0.14.0-pre.15, `x448` 0.14.0-pre.12 and `sha1-checked` 0.11.0-rc.0 through `pgp`. We accept these locked versions to remove the vulnerable RSA dependency. Review stable replacements on the next OpenPGP update. The signing and recipient algorithm lists are unchanged.
- **Why:** in-process OpenPGP (§22.6 A-13, LIC-4) for relay-sealed email, signed replies and role-binding verification (`rtk-bridges` feature `openpgp`, `rtk-crypto` verification). `rtk-identity` enables its default `openpgp` feature explicitly at the package boundary; workspace consumers disable defaults and opt in through `rtk-sdk/openpgp` or `rtk-authority/openpgp`; the shipped `rtkd` enables `rtkd/openpgp` by default so its authority role polls OpenPGP status sources, and `rtkd --no-default-features` carries no `pgp`. With the feature disabled, OpenPGP input returns `capability-absent` and native identity remains available. `rtk-identity` uses `rtk-crypto`’s OpenPGP wrapper for bounded parsing, key/subkey revocation verification and monotone certificate metadata (§4.11); packet handling stays behind `rtk-crypto`’s `openpgp` feature. `rtk-authority` also enables it only through `openpgp` to verify self-authenticating primary/subkey revocation signatures and their compromise timestamps; the crypto wrapper's signing-key check deliberately does not distinguish revocation from other invalidity. This reuses the adopted packet verifier and adds no version or algorithm implementation. The `rtk-custodian` decryption adapter (`adapter-decrypt`) accepts integrity-protected messages only, and only a key block whose every key is X25519 or Ed25519; relay-sealed mail is encrypted only to X25519 subkeys and RSA ones of at least 3072 bits.
- **Alternatives considered:** Sequoia (LGPL-2.0+, excluded by §22.1 for static linking); talking to GnuPG as a separate program (kept as the only way GnuPG is ever used).
- **Attack surface:** privileged position — parses OpenPGP packets from email (fully untrusted) and processes decryption keys; unsafe/native — none in its own source (`#![forbid(unsafe_code)]`); reachable code — the packet parser and every supported algorithm; publishers — transitive RustCrypto dependencies; maintenance — active, with independent audits in its history; ownership — rPGP project (Delta Chat/chatmail maintainers).
- **Features:** none: `default-features = false` drops `bzip2` (see the policy notes).

### `ssh-key`

- **Version · license:** 0.6.7 · `Apache-2.0 OR MIT`
- **Why:** SSH keys and `sshsig` signatures (§22.6 A-15) for external-key role bindings and the bound-use SSH adapter; `rtk-custodian`'s signing adapters (feature `adapter-crypto`) produce `sshsig` signatures and git commit signatures with it, and `rtkd-core`'s identity tests sign the external direction of an SSH key's attestation with it (dev-dependency).
- **Alternatives considered:** `osshkeys`/`thrussh-keys` (less maintained); shelling out to `ssh-keygen -Y verify` (a process boundary for every verification).
- **Attack surface:** privileged position — parses keys and signatures supplied by users and platforms, may hold private keys; unsafe/native — none in its own source; reachable code — OpenSSH key and signature encodings; publishers — 82 crates beneath it (the `ecdsa` default pulls the NIST curves); maintenance — active; ownership — RustCrypto organization.
- **Features:** `default-features = false`; `alloc`, `ed25519`, `ecdsa`, `encryption`. `encryption` opens an imported key that a passphrase protects (bcrypt-pbkdf and the ciphers of `ssh-keygen`), only inside the custodian. `ecdsa` only lets an ECDSA key line parse so that `rtk-crypto` refuses it as `UnsupportedAlgorithm` instead of `Malformed`; no ECDSA verification code is enabled (that needs `p256`, `p384` or `p521`). The default `rand_core` and `std` are unused.

### `opaque-ke`

- **Version · license:** 3.0.0 · `Apache-2.0 OR MIT`
- **Why:** OPAQUE (§22.6 A-16) for the two §4.11 uses; `rtk-authority` feature `opaque` and `rtk-crypto`; the shipped `rtkd` enables `rtkd/opaque` by default so its authority role serves backup retrieval and bridge or gateway web sessions.
- **Alternatives considered:** SRP (weaker, leaks verifier to precomputation); server-side password hashing (the server sees the password).
- **Attack surface:** privileged position — runs a PAKE with unauthenticated clients and stores password files; unsafe/native — 2 `unsafe` sites; reachable code — message deserialization and VOPRF; publishers — 59 crates beneath it; maintenance — active, audited upstream; ownership — Meta (facebook/opaque-ke).
- **Features:** `default-features = false`; `ristretto255-voprf` (the Ristretto255 group and its VOPRF suite). The default `serde` is unused: records are serialized through `opaque-ke`'s own byte encoding.

### `passkey-auth`

- **Version · license:** 0.1.3 · `MIT OR Apache-2.0`; new crates beneath it: `ciborium` 0.2.2, `ciborium-io` 0.2.2 and `ciborium-ll` 0.2.2 (`Apache-2.0`), `half` 2.7.1 (`MIT OR Apache-2.0`) and `crunchy` 0.2.4 (`MIT`).
- **Why:** the adopted WebAuthn verifier (§4.11, §22.6 "Passkeys") that authenticates a human to the identity authority for first-device enrollment (§4.2): `rtk-crypto` feature `webauthn` wraps it as `WebAuthnRelyingParty`, which checks a passkey assertion's client data (type, challenge, exact origin), relying-party ID hash, user-presence and user-verification flags, COSE key and ES256 signature; `rtkd-core` installs it for the relying party in the daemon configuration's `[webauthn]` table. The wrapper keeps the profile's allowed list to ES256 keys in their canonical COSE encoding, always requires user verification, refuses authenticator data that is not a complete assertion envelope (its extension map is read with `ciborium`, below; `passkey-auth` reads the extension data only when bytes follow the fixed part) and passes no ceremony state or clock in (the challenge is the enrollment statement's digest).
- **Approval pending** under §22.6. Before accepting this substitution, require independent review of the integration and interoperability evidence from real authenticators, including user verification, origin and relying-party checks, replay and malformed assertion refusals. The vectors in `rtk-crypto/tests/webauthn.rs` are part of that evidence. They cannot establish hardware interoperability or provide an independent review.
- **Substitution:** §22.6 names `webauthn-rs` for passkeys. This build adopts `passkey-auth` in its place for the reasons below; the substitution is a flagged decision for the owner, recorded with the adopted components in docs/ARCHITECTURE.md and docs/notes/misc-protocols.md.
- **Alternatives considered:** `webauthn-rs` 0.5, which §22.6 names, needs OpenSSL through `webauthn-rs-core` (no OpenSSL license decision exists, `deny.toml`) and is MPL-2.0, which §22.1 admits only case by case; its OpenSSL-free 0.6 line is unreleased. `webauthn_rp` 0.3 has `unsafe` code of its own and brings `rsa` and `p384`. A first-party verifier is excluded by §4.11 ("Ratatoskr writes no ... WebAuthn ... code of its own").
- **Attack surface:** privileged position — verifies attacker-supplied assertions for the identity authority, holds no secret; unsafe/native — `#![forbid(unsafe_code)]` in its own source; `half` beneath it has 84 `unsafe` sites (bit-level float conversions, used by `ciborium` for CBOR half floats); no native code; reachable code — base64url and JSON client data, the binary authenticator data, CBOR COSE keys (the wrapper accepts only the canonical ES256 encoding before CBOR parsing), DER ECDSA signatures through `p256`; publishers — 104 crates beneath it, nearly all already in the tree (`p256` and `ed25519-dalek`, `x509-cert`, `url`, `serde_json`, `base64`, `rand` 0.8, `sha2` 0.10); maintenance — a young single-author project in its 0.1 series, small and focused; ownership — Sriram (marirs). It is unvetted under §22.4.
- **Features:** `default-features = false` (it declares none). Its `x509-cert` (default features) and attestation-statement code are compiled but unused: the wrapper verifies assertions only, never registrations or attestation. Its relaxed base64 decoding and its clock-based ceremony expiry are not used (`strict_base64`, no `created_at`). `Cargo.lock` also records `tls_codec` 0.4.2 and `tls_codec_derive` 0.4.2 beside OpenMLS's 0.5: Cargo's resolver lists them for `x509-cert`'s weak `tls_codec?/std` feature, but no feature enables `x509-cert`'s `sct`, so they are never built and are not in `cargo-deny`'s graph; `cargo vet` exempts them with the other new crates.

### `ciborium`

- **Version · license:** 0.2.2 · `Apache-2.0` (with `ciborium-io` and `ciborium-ll` 0.2.2, `Apache-2.0`); already in the tree beneath `passkey-auth`, so the entry adds no crate.
- **Why:** `rtk-crypto`'s `webauthn` wrapper checks that a passkey assertion's authenticator data is a complete envelope (W3C WebAuthn §6.1) before it delegates to `passkey-auth`, which reads the extension data only when bytes follow the fixed part: when the extension-data flag is set, exactly one CBOR map must follow and run to the end. The wrapper reads that map with the CBOR implementation `passkey-auth` itself uses, with a nesting limit of 16, and parses no CBOR of its own (§4.11).
- **Alternatives considered:** checking the flag and the presence of bytes only (does not refuse a truncated or trailing-byte map); a first-party CBOR reader (excluded: §4.11, "Ratatoskr writes no ... WebAuthn ... code of its own"); `serde_cbor` (unmaintained).
- **Attack surface:** privileged position — reads attacker-supplied extension bytes, bounded at 64 KiB by the wrapper, before any signature check; unsafe/native — no `unsafe` in its own source or `ciborium-io`/`ciborium-ll`, `half` beneath it as recorded for `passkey-auth`; reachable code — the CBOR item decoder into `ciborium::value::Value`, which grows byte strings and containers as it reads them instead of reserving their declared lengths; publishers — the crates beneath `passkey-auth`; maintenance — stable 0.2 series, infrequent releases; ownership — the Enarx project (Profian). It is unvetted under §22.4.
- **Features:** `default-features = false`; `std`, for reading from `std::io::Cursor`, whose position shows that the map runs to the end. It is the feature `passkey-auth` already enables.

### `rsa`

- **Version · license:** 0.10.0 · `MIT OR Apache-2.0`
- **Why:** `rtk-crypto`'s `openpgp` feature reads an OpenPGP RSA key's modulus size (`PublicKeyParts`) to enforce the §4.11 allowed list (RSA of at least 3072 bits). The Teams bridge also imports public keys and verifies Bot Framework RS256 signatures.
- **Alternatives considered:** parsing the modulus length out of the re-serialized key packet's MPI header (works, but depends on wire layout instead of a typed accessor); refusing RSA keys outright (would refuse most existing OpenPGP controller keys).
- **Attack surface:** public keys and signatures supplied by peers, Teams key documents and tokens, and relay-sealed session key encryption. RustCrypto maintains this crate. Version 0.10 replaces the old private-key implementation. Ratatoskr uses only public operations in production.
- **Features:** defaults disabled. The Teams bridge and rPGP enable `pkcs1v15`.

## Advisory review: RUSTSEC-2026-0387 and RUSTSEC-2026-0620

The remaining affected paths were reviewed on 2026-12-23. The OpenPGP upgrade removes its dependency on the affected integer implementation. Both advisories still apply to other locked packages.

### Findings on RUSTSEC-2026-0387 (`crypto-bigint` before 0.7.6)

The advisory is about secret integers: the compiler can turn subtraction, zero counting, division and Montgomery multiplication into code that branches on their operands. The other locked version, 0.7.12, is patched and serves the newer curve crates (under `ohttp`'s `hpke` and `biscuit-auth`); 0.5.5 is not. Only `elliptic-curve` 0.13 depends on 0.5.5, through the paths below. OpenPGP and RSA use 0.7.12.

The NIST curves and secp256k1 (`p256`, `p384`, `k256` 0.13) have field multiplication of their own; they use its subtraction to check that a private or random scalar is in range each time one is loaded or drawn, to decode coordinates, and in scalar reduction and subtraction. Curve25519 (`curve25519-dalek`) does not use it.

| Path | What runs on 0.5.5 | On which value | Secret? | Who could time it |
|---|---|---|---|---|
| MLS and HPKE (`rtk-mls`, `rtk_crypto::hpke_*`, custodian `hpke-decrypt`) | Nothing on our keys. The suite is fixed in our source: MLS suite 0x0001 (X25519, Ed25519) and DHKEM(X25519). A Welcome of another suite is refused before it is processed, and a KeyPackage of another suite after its signature is checked | A foreign KeyPackage's P-256 or P-384 public key and signature | No | |
| Passkeys (`rtk_crypto::webauthn`) | P-256 ECDSA verification (`passkey-auth` `finish_authentication`; registration and attestation are not called) | Public key, signature, hash of the authenticator and client data | No | |
| SSH keys (`ssh-key` 0.6) | Nothing. `ecdsa` without `p256`, `p384` or `p521` only decodes bytes, and only Ed25519 keys are used to verify or sign | | | |
| OPAQUE (`opaque-ke`, `voprf`) | Nothing. Both groups are Ristretto255; from `elliptic-curve` it takes only the hash expansion of `hash2curve`, which does no integer arithmetic. The generic implementation over the NIST curves is never instantiated | | | |

**What would make this false:** a new dependant of these crates; an MLS or HPKE suite other than X25519; passkey registration or attestation with a key of ours; a feature `p256`, `p384` or `p521` on `ssh-key` 0.6; another OPAQUE group. `cargo deny check bans` fails when a crate starts to depend on any package on these paths, up to the crates of ours that choose the algorithm, and on another affected version, pre-releases included (`[bans].deny` in `deny.toml`, checked by `xtask/tests/deny.rs`). It does not see a new call inside a crate that is already listed. The other conditions, and new calls, are for review.

### Findings on RUSTSEC-2026-0620 (`curve25519-dalek` 1.1.0 to 5.0.0)

The AVX-512 backend gives wrong results for scalar multiplication of attacker-chosen points on x86-64. The lockfile has 4.1.3, which is affected, and 5.1.0, which is patched. 4.1.3 compiles that backend only under `cfg(nightly)`, which its build script sets when `$RUSTC` is a nightly. The pinned 1.98.1 is stable, so the backend is not compiled and cannot be chosen at run time; this is the advisory's own workaround.

`rtk-crypto`'s build script enforces it. Every program links that crate, and it refuses to build with a nightly compiler, with `--cfg nightly`, or with a `curve25519_dalek_backend` that names AVX-512. `xtask/tests/toolchain.rs` checks each refusal, and `[bans].deny` refuses 4.2.0 to 5.0.0. Of those, 4.2.0 to 5.0.0-rc.1 need a nightly and a flag for the backend; 5.0.0 can select it on a stable compiler, by a flag or by the target features.

**What would make this false:** a program that does not link `rtk-crypto`, or a build that skips its build script.

### When to look again

At the upgrade in docs/FOLLOWUPS.md, which removes both versions and with them this section, the bans and the build-script check. Before that: whenever one of the conditions above changes, when either advisory is amended, and before the first release.

## Async runtime, HTTP, WebSocket, TLS

### `aws-lc-rs`

- **Version · license:** 1.18.1 · `ISC AND (Apache-2.0 OR ISC)` (existing lockfile version, beneath `rustls`).
- **Why:** `rtk-crypto`'s `smime` feature encrypts relay-sealed mail to an S/MIME key with it (§17.6): AES-256-GCM, ephemeral-static ECDH on P-256, P-384 and P-521 with AES key wrap, and RSAES-OAEP. `rtk-testkit` reads such mail with it. The custodian uses the same library to generate P-256 keys and sign DPoP proofs for issuer-bound tokens (RFC 9449).
- **Alternatives considered:** RustCrypto's `p256`, `p384`, `p521`, `aes-gcm` and `aes-kw` (five more direct dependencies for what the TLS provider here already does); `cms`'s own builder (RSA with PKCS #1 v1.5 and CBC, which this mail must not use). For DPoP, the `rustls` signer produces ASN.1 signatures where JWS needs fixed-width fields.
- **Attack surface:** as `rustls`, whose provider it is; reachable code — public-key operations on the attacher's own certificate, which the bridge accepts only for the key a live binding names. The custodian generates and parses its own PKCS#8 keys and signs with them.
- **Features:** `default-features = false`; `alloc`, `aws-lc-sys`.

### `cms`

- **Version · license:** 0.2.3 · `Apache-2.0 OR MIT`
- **Why:** `rtk-crypto`'s `smime` feature reads the CMS `SignedData` of an S/MIME signature (RFC 5652) for the role bindings of §4.11 and signed mail (§17.6), and writes the message types of mail encrypted to such a key. It decodes and encodes only; signatures are verified by `rustls-webpki`, and `aws-lc-rs` encrypts.
- **Alternatives considered:** hand-parsed ASN.1 (rejected by P16); `cryptographic-message-syntax` (brings its own network client, certificate store and `ring`); calling OpenSSL (an external program over attacker-supplied files).
- **Attack surface:** privileged position — parses signatures from received mail, holds no secret; unsafe/native — `#![forbid(unsafe_code)]`, no native code; reachable code — DER decoding of one bounded (256 KiB) signature after its lengths are made definite, property tested against damage; publishers — the RustCrypto family already present; maintenance — maintained; ownership — RustCrypto organization.
- **Features:** `default-features = false`; none, so no builder, no PBE decryption and no signature code.

### `der`

- **Version · license:** 0.7.10 · `Apache-2.0 OR MIT` (existing lockfile version, beneath the `elliptic-curve` family).
- **Why:** the decoding traits `cms` and `x509-cert` are written in, and the RSA modulus size check of the §4.11 allowed list. The 0.7 line is the one those crates use. The OIDC feature also uses it to convert RSA JWK public components into PKCS#1 for the existing verifier.
- **Alternatives considered:** `x509-parser` (already adopted for certificates in `rtk-net`, but reads no CMS).
- **Attack surface:** as `cms`; `#![forbid(unsafe_code)]`; RustCrypto organization.
- **Features:** `default-features = false`; `alloc`, `derive`, `oid`, `std`.

### `x509-cert`

- **Version · license:** 0.2.5 · `Apache-2.0 OR MIT` (existing lockfile version, beneath `passkey-auth`).
- **Why:** the certificate a CMS signature carries, in the types `cms` decodes it to: its signing key, validity period and key usages. No chain is built and no issuer is trusted.
- **Alternatives considered:** `x509-parser` (a second decoding of bytes `cms` has already decoded).
- **Attack surface:** as `cms`; `#![forbid(unsafe_code)]`; RustCrypto organization.
- **Features:** `default-features = false`; `std`.

### `tokio`

- **Version · license:** 1.54.1 · `MIT`
- **Security floor:** 1.53.3 fixes RUSTSEC-2026-0386's `AsyncFd` I/O-safety defect; descriptor-owning pipe APIs keep first-party code safe without changing runtime features.
- **Why:** the async runtime for every I/O edge (§22.6 A-05, ED-14): one task per connection, one actor per space, bounded channels, processes and signals.
- **Alternatives considered:** `async-std` (discontinued); `smol` (smaller ecosystem for hyper/axum/tokio-postgres).
- **Attack surface:** privileged position — owns sockets, files, child processes and signals; unsafe/native — 1,035 `unsafe` sites (I/O drivers, schedulers, `mio`, `libc`); reachable code — the network and process I/O paths; publishers — 13 crates beneath it; maintenance — very active, security policy and fast releases; ownership — tokio-rs organization.
- **Features:** `default-features = false` (its defaults are empty); `rt-multi-thread`, `macros`, `net`, `io-util`, `time`, `sync`, `signal`, `fs`, `process`; `io-std` in `rtkd-core` for the guest of an agent's virtual machine; `test-util` in `rtk-net`'s dev-dependencies and the dev-only `rtk-testkit` for controlled-time tests with real I/O. `rtk-net` runs its connection futures under the caller's task and spawns no detached connection tasks. `rtk-store` uses it for bounded shard and session channels, asynchronous responses and bounded WAL-reader work; `rtk-store-pg` uses its timer to keep a transaction alive during journal I/O.

### `tokio-util`

- **Version · license:** 0.7.19 · `MIT`
- **Why:** `CancellationToken` and `TaskTracker` for structured task ownership (ED-19), codecs for framed IPC, and cancellation of the rtk-net ACME renewal owner and its HTTP-01 connections.
- **Alternatives considered:** hand-rolled cancellation over `watch` channels (repeated in every service).
- **Attack surface:** privileged position — framing codecs parse IPC bytes; unsafe/native — 29 `unsafe` sites; reachable code — codecs and synchronization helpers; publishers — 23 crates beneath it; maintenance — active; ownership — tokio-rs organization.
- **Features:** `default-features = false`; `rt` (its defaults are empty). The `rtk-ffi` C integration fixture additionally enables `codec` as a dev-dependency for cancellation-safe framed Unix transport; shipped FFI code does not enable it.

### `futures`

- **Version · license:** 0.3.34 · `MIT OR Apache-2.0`
- **Why:** stream and future combinators (`StreamExt`, `unfold`, `select_all`) used with tokio and axum bodies, and the `SinkExt`/`StreamExt` methods `rtk-net` calls on the WebSocket stream (it starts no executor); the runtime-agnostic bounded channel (`channel::mpsc`) behind `rtk-proto`'s in-memory `FrameTransport`, which tier 0 cannot take from tokio.
- **Alternatives considered:** `futures-util` alone (a narrower import; worth switching to when narrowing defaults); a hand-written waker-based queue in `rtk-proto` (a first-party async primitive to maintain instead of an adopted one); tokio's `mpsc` (would put the async runtime into a tier-0 contract crate).
- **Attack surface:** privileged position — none; unsafe/native — no `unsafe` sites in the facade, some in `futures-util` and `futures-channel` beneath; reachable code — combinators and the bounded channel; publishers — 15 crates beneath it; maintenance — maintained by the Rust project; ownership — rust-lang.
- **Features:** `default-features = false`; `std` in `rtk-proto` (for `channel::mpsc`; it also enables `futures-util`'s `io` and `channel` modules), `std` and `executor` in `rtk-proto`'s dev-dependencies (`block_on` in its tests); none in `rtk-testkit` (only `stream::unfold`) and none in `rtk-net`'s library (only `SinkExt` and `StreamExt`); `async-await` in `rtk-net`'s dev-dependencies (`futures::poll!` in its tests). The default `async-await` is otherwise unused.

### `bytes`

- **Version · license:** 1.12.1 · `MIT`
- **Why:** shared byte buffers across hyper, axum, tokio codecs and frames; `Bytes::from_owner` lets `rtk-net` keep zeroizing request storage as an HTTP body without another copy.
- **Alternatives considered:** `Vec<u8>` everywhere (copies at every HTTP boundary).
- **Attack surface:** privileged position — holds untrusted payloads; unsafe/native — 150 `unsafe` sites (reference-counted buffer internals); reachable code — buffer slicing; publishers — none beneath it; maintenance — active; ownership — tokio-rs organization.
- **Features:** `default-features = false`; `std` (its only default; `hyper` and `http-body-util` enable it too). `rtk-ipc` uses it in its HTTP integration tests.

### `http`

- **Version · license:** 1.6.0 · `MIT OR Apache-2.0`
- **Why:** the one HTTP vocabulary (methods, headers, status codes, URIs) that `hyper` and `instant-acme` share, which `rtk-net` also uses for its request and ACME transport records, so no private header types that fail to interoperate.
- **Alternatives considered:** a hand-written HTTP grammar (rejected by P16); private header and status types (they would not interoperate with `hyper` and `instant-acme`).
- **Attack surface:** privileged position — holds untrusted header and URI bytes that `hyper` hands it; unsafe/native — 64 `unsafe` sites (header-value and byte-string handling), no build script; reachable code — header, method, status and URI parsing, bounded by `rtk-net` before it gets here; publishers — 2 crates beneath it; maintenance — active; ownership — hyperium.
- **Features:** `default-features = false`; `std`.

### `http-body-util`

- **Version · license:** 0.1.5 · `MIT`
- **Why:** `rtk-net`'s bounded body consumption (a body is collected only up to its limit, before allocation grows) and its full outbound bodies, plus the local API HTTP test service in `rtk-ipc`; the body combinators `hyper` interoperates with.
- **Alternatives considered:** duplicating the body trait's frame handling in `rtk-net`.
- **Attack surface:** privileged position — buffers untrusted bodies; unsafe/native — 1 `unsafe` site, no build script; reachable code — body collection and combinators; publishers — 6 crates beneath it; maintenance — active; ownership — hyperium.
- **Features:** `default-features = false`; none. `rtk-ipc` uses it only as a dev-dependency for its HTTP integration tests.

### `axum`

- **Version · license:** 0.8.9 · `MIT`
- **Why:** HTTP routing for the local API (over a Unix socket), the broker's HTTPS bindings, SSE, WebSocket upgrade, the gateway, and the test fakes.
- **Alternatives considered:** bare `hyper` services (fine for the fakes' two routes, verbose for the API surface); `actix-web` (its own runtime); `warp` (filter types that are hard to keep readable).
- **Attack surface:** privileged position — routes and extracts untrusted requests; unsafe/native — no `unsafe` sites in its own source; reachable code — routing, extractors (JSON, form, query), WebSocket upgrade; body limits must be set per route; publishers — 82 crates beneath it; maintenance — very active; ownership — tokio-rs organization.
- **Features:** `default-features = false`; none (`rtk-testkit` and `rtkd-core` route with it and serve through owned `hyper` connection tasks directly). The default `form`, `http1`, `json`, `matched-path`, `original-uri`, `query`, `tokio`, `tower-log` and `tracing` are unused; a member that needs one, or `ws`, adds it (`ws` brings `tokio-tungstenite` 0.29, a duplicate of the 0.30 entry that `deny.toml` refuses until they are aligned).

### `h2`

- **Version · license:** 0.4.20 · `MIT`
- **Why:** HTTP/2 for APNs through `rtk-net`'s pinned TLS 1.3 connections, with an explicitly owned connection future and bounded headers, bodies and deadlines; already used transitively by hyper. `rtk-broker` also uses it in tests for a local APNs sink that checks ALPN, authentication and content-free payloads.
- **Alternatives considered:** hyper's HTTP/2 executor interface (requires ownership of internally spawned tasks); a first-party HTTP/2 parser (rejected by P16).
- **Attack surface:** parses untrusted HTTP/2 frames and HPACK headers from policy-approved servers; bounds are enforced by the client builder and bounded response reads. Maintained by hyperium.
- **Features:** `default-features = false`; none. Server support is used by local protocol tests.

### `hyper`

- **Version · license:** 1.12.0 · `MIT`
- **Why:** HTTP/1.1 (and HTTP/2 where enabled) for servers and the pinned-address outbound client in `rtk-net` (§22.6 A-07): its connection API takes `rtk-net`'s tracked TLS stream and keeps the driver owned by the request future, so GETs and effect-bearing requests share one first-application-write boundary.
- **Alternatives considered:** a first-party HTTP parser (rejected by P16); `reqwest` for outbound effects (guessing write progress from its errors would misclassify ambiguous effects).
- **Attack surface:** privileged position — parses HTTP from the internet; unsafe/native — 63 `unsafe` sites; `httparse` beneath; reachable code — request/response parsing and body framing; publishers — 24 crates beneath it; maintenance — very active, with a security policy; ownership — hyperium (Sean McArthur).
- **Features:** `default-features = false` (its defaults are empty); members add `server`, `client`, `http1` as needed (`rtk-net` takes `client` and `http1`: no HTTP/2 or HTTP/3; `rtk-ipc` takes `server` and `http1` in dev-dependencies; `rtkd-core` takes `server` and `http1` for its bounded Unix and opt-in loopback API listeners).

### `hyper-util`

- **Version · license:** 0.1.21 · `MIT`
- **Why:** the tokio I/O adapter (`TokioIo`) and tower glue (`TowerToHyperService`) to serve axum over a custom TLS accept loop (`rtk-testkit`, the broker), and the adapter `rtk-net` hands `hyper` its stream through, so no first-party unsafe buffer translation.
- **Alternatives considered:** copying the small adapters (they track hyper's traits closely).
- **Attack surface:** privileged position — sits on the same untrusted connections as hyper; unsafe/native — 17 `unsafe` sites; reachable code — adapters, and the legacy client when enabled; publishers — 41 crates beneath it; maintenance — active; ownership — hyperium.
- **Features:** `default-features = false` (its defaults are empty); members add `tokio`, `service`, `server`, `client` as needed (`rtk-net` takes `tokio`; `rtk-ipc` takes `tokio` in dev-dependencies; `rtkd-core` takes `tokio` and `service` for custom peer-checked HTTP serving).

### `tokio-tungstenite`

- **Version · license:** 0.30.0 · `MIT`
- **Why:** WebSocket framing (§22.6 A-08, SP-15), the broker's primary binding and the endpoint client. `rtk-net` runs the handshake over its own already validated TLS stream, with message and frame limits, wire budgets and deadlines enforced; no library URL-dialing function is used. `rtkd-core` (feature `voice`) serves a telephony provider's audio stream with it, after it has verified the provider's signature on the upgrade request.
- **Alternatives considered:** `fastwebsockets` (fewer users, more `unsafe`); axum's `ws` alone (server side only; endpoints also dial out).
- **Attack surface:** privileged position — parses WebSocket frames from the network; unsafe/native — none in its own source; `tungstenite` beneath; message and frame size limits must be configured; reachable code — handshake and frame parsing; publishers — 69 crates beneath it; maintenance — active; ownership — Snapview.
- **Features:** `default-features = false`; `handshake` only. The default `connect` (the library's own dialing and TLS connector) and `rustls-tls-native-roots` are off: `rtk-net` dials through its validated destination policy and its own `rustls` configuration, and private deployments pin a CA there instead of trusting native roots. `axum`'s `ws` feature would compile its own `tokio-tungstenite` 0.29 beside this 0.30 entry; aligning the entry with axum's version avoids the second WebSocket parser (and the duplicate `cargo deny` refuses).

### `rustls`

- **Version · license:** 0.23.46 · `Apache-2.0 OR ISC OR MIT`
- **Security floor:** 0.23.46 fixes RUSTSEC-2026-0346 through RUSTSEC-2026-0349; older releases in this series are refused by the advisory gate.
- **Certificate verification:** the lockfile resolves `rustls-webpki` 0.103.16, which rejects the distrusted emSign intermediate public keys described by RUSTSEC-2026-0382.
- **Why:** TLS 1.3 for every connection (§22.6 A-04, SP-2), with aws-lc-rs as the recorded provider. The optional custodian RFC 7523 adapter also uses this provider’s RSA signer on ComputePool for its internally constructed assertions; it never uses the `rsa` crate for private operations.
- **Alternatives considered:** OpenSSL bindings (large native surface, `unsafe` FFI); `ring` as provider (an alternative §22.3 allows; aws-lc-rs is the default for its FIPS lineage and post-quantum key exchange).
- **Attack surface:** privileged position — terminates TLS from the internet and holds server keys; unsafe/native — none in its own source (`#![forbid(unsafe_code)]`), but aws-lc (C and assembly) beneath (INV-1); reachable code — handshake and record layer, certificate validation via `rustls-webpki`; publishers — 26 crates beneath it; maintenance — very active, audited, with a security policy; ownership — rustls project (ISRG/Prossimo funded).
- **Features:** `default-features = false`; `aws_lc_rs`, `std`, `logging`. Other dependents (`tokio-tungstenite`, `reqwest`) compile in `tls12`; Ratatoskr's configurations pin TLS 1.3 with `with_protocol_versions(&[&TLS13])` (as `rtk-testkit` does), which is what keeps TLS 1.2 off. `rtk-net`'s dev-dependencies enable `tls12` only to prove that refusal. Its runtime configurations allow TLS 1.3 only, in the order TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256, with client early data, server early data and session tickets disabled and no key logger; certificate validity reads the injected `rtk-env` clock.

### `tokio-rustls`

- **Version · license:** 0.26.6 · `MIT OR Apache-2.0`
- **Why:** async TLS streams over tokio for servers, clients and the test fakes.
- **Alternatives considered:** `hyper-rustls` (HTTP-specific; the broker and IPC also need raw TLS streams).
- **Attack surface:** privileged position — wraps untrusted TLS streams; unsafe/native — none in its own source; reachable code — thin adapter; publishers — 35 crates beneath it; maintenance — active; ownership — rustls project.
- **Features:** `default-features = false`; `aws_lc_rs`. `rtk-net` runs connect plus handshake under one deadline.

### `rustls-webpki`

- **Version · license:** 0.103.16 · `ISC` (existing lockfile version, beneath `rustls`).
- **Why:** verifies an OIDC ID token with the pinned RS256 public key (`rtk-crypto` feature `oidc`) or an S/MIME signature under its certificate's key (`rtk-crypto` feature `smime`) with the same implementation TLS uses, instead of a second set of RSA and ECDSA verifiers.
- **Alternatives considered:** the `rsa`, `p256`, `p384` and `p521` crates directly (four verifiers and their encodings to select between); `ring` (a second native library).
- **Attack surface:** privileged position — signature verification over untrusted keys and signatures; unsafe/native — no `unsafe` of its own, aws-lc beneath, which every TLS connection already runs; reachable code — one certificate's key and one signature, no path building; maintenance — maintained; ownership — the rustls organization.
- **Features:** `default-features = false`; `aws-lc-rs` (the provider `rustls` uses) and `std`.

### `rustls-pki-types`

- **Version · license:** 1.15.1 · `MIT OR Apache-2.0` (existing lockfile version, beneath `rustls`).
- **Why:** the certificate and algorithm types `rustls-webpki` takes, which it does not re-export.
- **Alternatives considered:** `rustls`'s re-export (a TLS stack as a dependency of the cryptography crate).
- **Attack surface:** data types only; ownership — the rustls organization.
- **Features:** `default-features = false`; `std`.

### `webpki-roots`

- **Version · license:** 1.0.10 · `CDLA-Permissive-2.0`
- **Security floor:** 1.0.10 removes the emSign ECC Root CA - G3 trust anchor implicated by RUSTSEC-2026-0381. The version-specific license allowance in `deny.toml` follows this patched release.
- **Why:** the Mozilla root set `rtk-net` uses as its public trust anchors, selected explicitly so trust does not depend on the machine's ambient roots; private deployments replace this set entirely with their pinned CA roots.
- **Alternatives considered:** the operating system's roots through `rustls-native-certs` (less reproducible trust decisions, and they change under the machine).
- **Attack surface:** privileged position — supplies the trust decisions for public TLS; unsafe/native — no `unsafe`, it is data; reachable code — a static array of trust anchors; publishers — 7 crates beneath it; maintenance — maintained alongside the Mozilla root program; ownership — rustls project.
- **Features:** `default-features = false`; none.

### `x509-parser`

- **Version · license:** 0.18.1 · `MIT OR Apache-2.0`
- **Why:** bounded DER parsing in `rtk-net` of a peer certificate's SPKI (for pinning hashes) and validity period. X.509 is a complex format and is adopted (P16); signature, chain and name validation stay with `rustls` and its webpki.
- **Alternatives considered:** hand-parsed DER (rejected by P16).
- **Attack surface:** privileged position — parses hostile certificate ASN.1 from the network; unsafe/native — no `unsafe` of its own, `nom` and `der-parser` beneath; reachable code — certificate parsing, with `rtk-net` bounding the input to 64 KiB per certificate; publishers — 29 crates beneath it; maintenance — maintained; ownership — rusticata organization.
- **Features:** `default-features = false`; none, so no verification backend and no second TLS verifier.

### `url`

- **Version · license:** 2.5.9 · `MIT OR Apache-2.0`
- **Why:** URI syntax and WHATWG IPv4-spelling detection in `rtk-net`, applied after its own raw-authority checks reject credentials, case and dot tricks and numeric obfuscation; the standardized grammar is adopted instead of a hand-written general URL parser. The fixed notification schema in `rtk-links` uses the same locator parser.
- **Alternatives considered:** hand-written general URL parsing (rejected by P16).
- **Attack surface:** privileged position — parses untrusted URL strings; unsafe/native — 1 `unsafe` site, no build script, and `idna` beneath it; reachable code — URL parsing, with the raw URL and the normalized identity both checked before DNS; publishers — 31 crates beneath it; maintenance — active; ownership — servo/rust-url.
- **Features:** `default-features = false`; `std`.

### `idna`

- **Version · license:** 1.1.0 · `MIT OR Apache-2.0`
- **Why:** strict canonical IDNA A-label validation in `rtk-net`. International domain normalization is adopted, not approximated by ASCII filtering, and a non-canonical spelling is rejected instead of silently normalized, so policy inputs stay canonical.
- **Alternatives considered:** accepting the library's normalization silently (it would hide a non-canonical policy input); ASCII filtering (not IDNA).
- **Attack surface:** privileged position — normalizes untrusted domain names; unsafe/native — 16 `unsafe` sites, no build script; reachable code — Unicode mapping and normalization with the ICU4X tables beneath it, inputs capped at the shared sink URL limit; publishers — 28 crates beneath it; maintenance — active; ownership — servo/rust-url with ICU4X.
- **Features:** `default-features = false`; `std`, `compiled_data`.

### `hickory-resolver`

- **Version · license:** 0.26.3 · `MIT OR Apache-2.0`
- **Why:** `rtk-net`'s system-configured DNS resolution, which queries A and AAAA explicitly and checks each query's outcome (libc `getaddrinfo` may suppress a family). Its DNS cache is off and names are absolute, so a retry validates fresh answers without search-domain substitution.
- **Alternatives considered:** `reqwest`'s default resolver (it cannot implement this policy); libc `getaddrinfo` (it can suppress a family and hides per-query outcomes).
- **Attack surface:** privileged position — parses DNS responses and reads the resolver configuration; unsafe/native — 4 `unsafe` sites; reachable code — resolution and DNS socket I/O, where only a definitive no-data is accepted for an absent family and a timeout or SERVFAIL fails the whole lookup; publishers — 98 crates beneath it; maintenance — active; ownership — Hickory DNS organization.
- **Features:** `default-features = false`; `tokio`, `system-config`. No DoH, QUIC, recursion or independent TLS connector.

### `rcgen`

- **Version · license:** 0.14.10 · `MIT OR Apache-2.0`
- **Why:** CSR generation for `rtk-net`'s optional ACME renewal owner, X.509 generation for the test CA (`rtk-testkit`), the certificate of a call forwarder that serves others (`rtk-calls`), the custodian egress proxy's local CA, and private-CA deployments; `rtk-broker`'s tests issue broker peer certificates valid for both TLS server and client authentication (federation's mutual TLS), which the testkit's server-only CA does not.
- **Alternatives considered:** OpenSSL CLI at test time (an external program and files); `x509-cert` builder (lower level).
- **Attack surface:** privileged position — creates CA keys (in production, the custodian's local CA); unsafe/native — none in its own source (`#![forbid(unsafe_code)]`); its `aws_lc_rs` backend reuses the aws-lc already in the tree (the default `ring` backend is off); reachable code — DER encoding of locally chosen parameters only; publishers — 59 crates beneath it; maintenance — active; ownership — rustls project.
- **Features:** `default-features = false`; `aws_lc_rs` (the provider `rustls` already uses; implies `crypto`) and `pem`; `rtk-net`'s dev-dependencies add `x509-parser`, to verify and sign the ACME test CSR. The default `ring` is dropped, so `ring` is not in the tree. `rtk-net`'s integration tests use it for a real private CA and matching leaf keys; production has no test bypass and no invalid-certificate switch.

### `instant-acme`

- **Version · license:** 0.8.5 · `Apache-2.0`
- **Why:** RFC 8555 account custody, challenge workflow, CSR finalization and issuance for `rtk-net`'s optional `acme` feature. The wrapper takes injected timestamps for renewal decisions instead of the upstream wall-clock polling and ARI scheduling, and supplies one bounded HTTP-01 owner shared by broker and gateway assembly. Account/order/CSR state is encrypted with the existing `rtk-crypto` AEAD and HKDF implementations; the owner performs no DNS writes.
- **Alternatives considered:** writing ACME ourselves (rejected by P16); a full automatic listener manager (it would duplicate `rtk-broker`'s lifecycle ownership).
- **Attack surface:** privileged position — handles CA JSON and JWS and holds ACME account private keys; unsafe/native — no `unsafe` of its own, aws-lc-rs signing beneath; reachable code — directory, order, challenge and finalization flows, with every CA URL (including those learned from the directory) fetched through `rtk-net`; publishers — 46 crates beneath it; maintenance — active; ownership — djc/instant-acme.
- **Features:** `default-features = false`; `aws-lc-rs` only, so the default `hyper-rustls` HTTP connector is not compiled in. `Apache-2.0` is allowed by `deny.toml`.

### `reqwest`

- **Version · license:** 0.13.5 · `MIT OR Apache-2.0`
- **Why:** the test fixtures and load clients use it. No shipped crate does: every outbound connection, the object-store journal's included, goes through `rtk-net`, which uses `hyper` directly.
- **Alternatives considered:** `hyper` client with a custom connector (more code, full control of the pinned address); `ureq` (blocking).
- **Attack surface:** privileged position — talks to arbitrary external servers and carries injected credentials; unsafe/native — 5 `unsafe` sites, aws-lc beneath; reachable code — response parsing (no decompression features are enabled); `rtk-net` must also disable environment proxies (`no_proxy()`) so the pinned address is the one dialed; publishers — 127 crates beneath it; maintenance — very active; ownership — Sean McArthur.
- **Features:** `default-features = false`; `rustls`. Only `rtk-testkit` enables `stream` for streaming responses. The W8 load client in `rtk-e2e` enables `blocking` so its isolated build can run without Tokio signal handling in X2.

### `ohttp`

- **Version · license:** 0.8.0 · `MIT OR Apache-2.0`
- **Why:** Oblivious HTTP (RFC 9458, §22.6 A-18) client, relay and gateway (`rtk-net` feature `ohttp`).
- **Alternatives considered:** `ohttp-gateway`-style services (not a library); first-party OHTTP (a protocol, adopted under P16).
- **Attack surface:** privileged position — decapsulates requests from anonymous clients at the gateway; unsafe/native — 63 `unsafe` sites and a build script; it brings its own `hpke` crate (a second HPKE beside `hpke-rs`, accepted because OHTTP's key configuration format is tied to it); reachable code — encapsulation parsing and HPKE open; publishers — 86 crates beneath it; maintenance — maintained by its author (Mozilla); ownership — Martin Thomson.
- **Features:** `default-features = false`; `rust-hpke`, `server`, `client`; never `unsafe-print-secrets`, NSS or streaming. `rtk-net` passes constant known-supported suites, so untrusted input cannot reach the upstream constructor assertions, and makes no independent interoperability or security-review claim.

### `bhttp`

- **Version · license:** 0.8.0 · `MIT OR Apache-2.0`
- **Why:** RFC 9292 Binary HTTP inner messages for `rtk-net`'s optional `ohttp` feature; custom framing would harm RFC 9458 interoperability.
- **Alternatives considered:** a first-party Binary HTTP framer (it would diverge from the format `ohttp` peers expect).
- **Attack surface:** privileged position — parses hostile lengths, fields and control data out of decapsulated requests; unsafe/native — 1 `unsafe` site; reachable code — the Binary HTTP request parser, with the outer size capped before parsing and only unauthenticated HTTPS GETs without headers, body or trailers reaching the gateway API; publishers — 6 crates beneath it; maintenance — the same project as `ohttp`; ownership — Martin Thomson.
- **Features:** `default-features = false`; none, so no textual HTTP parser and no streaming feature.

### `str0m`

- **Version · license:** 0.24.1 · `MIT OR Apache-2.0`
- **Why:** the sans-I/O WebRTC media stack for calls (§22.6 A-19, decision B4): ICE, DTLS-SRTP, RTP/RTCP, in `rtk-calls`.
- **Alternatives considered:** `webrtc-rs` (async-coupled, larger); libwebrtc bindings (huge native surface).
- **Attack surface:** privileged position — parses STUN, DTLS and RTP from the network; unsafe/native — none in its own source (`#![forbid(unsafe_code)]`), aws-lc beneath for DTLS crypto; reachable code — every media-plane parser; publishers — 111 crates beneath it; maintenance — active; ownership — Martin Algesten.
- **Features:** `default-features = false`; `aws-lc-rs` only. `rtk-calls` uses the ICE-lite SFU pattern with Opus pass-through, fingerprint verification and voice-independent RTP headers. Visible calls also negotiate VP8. Direct RTP carries opaque SFrame fragments. No example server, RED or SCTP channel is negotiated.
- **Version convergence:** `dimpl` 0.7.5 and `sctp-proto` 0.10.5 require the rand 0.9 family, while the MLS provider requires rand 0.10. The resulting runtime duplicates are `rand` 0.9.5, `rand_core` 0.9.5, `rand_chacha` 0.9.0 and `getrandom` 0.3.4. Cargo cannot unify these incompatible upstream requirements; the exact intermediate versions need documented entries in `deny.toml`, following its existing duplicate-version policy. Neither the adopted transport nor the MLS provider is replaced to hide the duplication.

### `sframe`

- **Version · license:** 2.0.0 · `MIT OR Apache-2.0`
- **Why:** adopted RFC 9605 frame encryption and end-to-end replay protection in `rtk-calls`; keys come only from `rtk-mls`'s Ratatoskr SFrame exporter.
- **Alternatives considered:** implementing SFrame locally (unnecessary cryptographic protocol code); per-hop SRTP alone (does not hide media from the forwarder).
- **Attack surface:** parses bounded encrypted media at endpoints, never at the forwarder; uses RustCrypto AEAD/HKDF and zeroizing key storage. Its RFC vectors and API were exercised in `docs/notes/calls-media.md`; this is not an independent §22.4 record. The composition remains unreviewed.
- **Features:** `default-features = false`; `rust-crypto` only; the default `ring` backend and optional OpenMLS integration are off. MLS state stays in the daemon.

#### Separately installed FFmpeg with libvpx for visible calls

- **Placement and license.** Under §22.1 the endpoint talks to an independently installed program over rawvideo and IVF pipes. Ratatoskr neither links nor ships FFmpeg. Its [license depends on build options](https://ffmpeg.org/legal.html), including LGPL or GPL. [libvpx](https://chromium.googlesource.com/webm/libvpx/+/refs/heads/main/LICENSE) is BSD-3-Clause. Use patched builds from a trusted distributor on Linux, macOS and Windows. See [FFmpeg platform builds](https://ffmpeg.org/download.html), [libvpx build targets](https://chromium.googlesource.com/webm/libvpx/+/refs/heads/main/README) and [maintenance history](https://chromium.googlesource.com/webm/libvpx/+/refs/heads/main/CHANGELOG). No new linked codec, native build step or runtime download.
- **Why.** [libvpx via FFmpeg](https://ffmpeg.org/ffmpeg-codecs.html#libvpx) provides VP8 real-time deadlines, explicit bitrate and key intervals, zero lookahead and predictive coding. This avoids encoding each picture independently. [rav1e](https://github.com/xiph/rav1e) describes its fastest preset as near real time. That does not establish desktop latency with concurrent voice and decoding. The cached [rav1d](https://github.com/memorysafety/rav1d) 1.1.0 decoder presents unsafe C entry points. Using it directly would require an additional safe wrapper. The choice is based on the interfaces and isolation available, with speed and quality still to be measured.
- **Exposure.** The media component owns fixed-argument native codec subprocesses. Only the encoder sees local camera planes. A decoder sees one authenticated remote stream, never an arbitrary file, URL, MLS state or key. The endpoint checks dimensions and frame sizes before decoding, supplies its own IVF headers, limits queues, decoder count, threads, allocation size, frame rates and time, and retires a failing worker. These process boundaries contain ordinary crashes. A worker runs with the local account's rights and is not an OS sandbox. The operator maintains the external installation and Ratatoskr owns the adapter and its verification. See [media limits and pending evidence](notes/calls-media.md).

### `opus-pure`

- **Version · license:** 0.2.2 (exact pin) · `BSD-3-Clause`.
- **Why:** B4's real Opus encoder and decoder in `rtk-calls-media`: 48 kHz mono PCM16, 20 ms, 32 kbit/s CBR, DTX and in-band FEC disabled. No C compiler, FFI, system libopus or runtime dependencies.
- **Alternatives considered:** `opus` 0.4 (permissive safe bindings, but adds native libopus); `opus-rs` 0.1.37 and `rusty-opus` 1.0.1 (also permissive pure Rust codecs). This API provides explicit CBR/DTX controls, packet-duration validation and PCM16 encode/decode without an extra conversion layer. The selection is not a §22.4 review record; the call release gate remains closed.
- **Attack surface:** authenticated group members can supply hostile compressed audio; only the media process decodes it, after SFrame authentication, with fixed packet/sample bounds and a per-sender decode budget. The decoder runs unsafe SIMD code over group-member-controlled bytes: `catch_unwind` in `audio.rs` contains Rust unwinding, not memory-safety defects or undefined behavior. The process holds SFrame epoch keys but neither device signing keys nor MLS state. No first-party unsafe, native code, build script or runtime dependency is added. Packet parsing has public-interface property coverage in `rtk-calls`.
- **Unsafe quantity:** 132 sites by this manifest's source-count method in the pinned 0.2.2 `src/`: `celt/bands.rs` (15), `celt/kiss_fft.rs` (11), `celt/lpc.rs` (4), `celt/mdct.rs` (8), `celt/mod.rs` (15), `celt/pitch.rs` (28), `celt/pvq.rs` (23), `silk/nsq_del_dec.rs` (9), `silk/resampler.rs` (2) and `silk/sigproc_fix.rs` (17). These include AVX, SSE and NEON kernels; the crate sets `#![allow(unsafe_op_in_unsafe_fn)]`. The count is an inventory indicator, not a safety audit.
- **Maintenance, publishers and lineage:** Stephen Berry is the sole listed crates.io owner as checked on 2026-10-09. The [release metadata](https://crates.io/api/v1/crates/opus-pure) dates 0.1.0 to 2026-08-27 02:44 UTC (August 26 in America/Phoenix), 0.2.0 and 0.2.1 to August 31, and 0.2.2 to September 28: four releases in about five weeks, a public history only 43 days old at this check, with no established security-response track record. The packaged `ATTRIBUTION.md` identifies `rusty-opus` 0.9.1 as its source, itself a fork of `opus-rs`; both port reference libopus. It describes a long list of inherited defects fixed. Upstream's README and interoperability notes claim comparisons with libopus 1.6.1, byte-exactness where applicable, and robustness tests; these claims have not been independently verified as a §22.4 record. Ratatoskr owns the integration and keeps the release gate closed.
- **Features:** `default-features = false`; no optional features. Ogg helpers are unused. Tests exercise real-process PCM round trips, CBR silence/mute traces, malformed packets and the unchanged production refusal.

### `mdns-sd`

- **Version · license:** 0.21.5 · `Apache-2.0 OR MIT`
- **Why:** mDNS LAN discovery (`rtkd-core` feature `lan`, on by default in `rtkd`).
- **Alternatives considered:** `libmdns` (responder only); system Avahi/Bonjour over D-Bus or FFI (platform-specific, native).
- **Attack surface:** privileged position — parses multicast DNS packets from anyone on the LAN; unsafe/native — none in its own source (`#![forbid(unsafe_code)]`); reachable code — DNS message parsing; publishers — 12 crates beneath it; maintenance — active, single main maintainer; ownership — keepsimple1.
- **Features:** `default-features = false`; synchronous, bounded discovery channels only. `rtkd-core` owns the daemon shutdown acknowledgment; multicast announcements carry an opaque fresh hostname and the fixed `rtk/1` protocol marker.
- **Why 0.21.5:** a single short multicast packet from anybody on the network ended the discovery of 0.13.11 ([what was measured](notes/misc-protocols.md#6-mdns-lan-discovery-mdns-sd-0215-not-013)). `if-addrs`, `socket2` and `windows-sys` are the versions the rest of the build uses. `socket-pktinfo` 0.4.1 is new beneath it: it asks the system which interface a packet came in on, with `unsafe` calls of the socket interface.

## Storage

### `matrix-sdk-crypto`

- **Version and license** 0.21.0, Apache-2.0. Matrix Rust SDK implements §25 E3 with vodozemac 0.12.0 (Apache-2.0). Its QR sign-in, which Ratatoskr does not call, takes `hpke` 0.15.3 (MIT OR Apache-2.0) beside the 0.14.1 of `ohttp`. No optional features in production. The SDK enables vodozemac defaults, libolm compatibility, precomputed tables, experimental session configuration and legacy PK encryption. No key backup or forwarding service is configured.
- **Why** The SDK crypto machine handles Olm, Megolm, signatures, device queries, and encrypted attachments. The full client would bring a separate network path. The SDK SQLite backend in 0.21.0 requires rusqlite 0.43 which cannot link beside 0.44. The custodian instead provides CryptoStore on its existing SQLite connection.
- **Advisories** 0.20.1 is the first release with the fixes for RUSTSEC-2026-0699 to 0702. 0.21.0 has them too and compiles dehydrated devices only on request. Emoji and QR verification (0700, 0701) and the import of cross-signing keys (0702) are never called. Of 0699 one trace was possible: an older build could store an identity into which a homeserver had put a second key. It granted no trust, because delivery and the "pinned device" mark rest on the pinned device keys. The SDK no longer reads such a row, so the device opens without it. The impersonation feature (`experimental-msc4350`) stays off.
- **Review record (§22.4)** See [the compiled record](../crates/rtk-custodian/src/adapter/platform/matrix-review.json). Independent reviewer and date remain empty. Open items include the review of custody, device verification, key lifetime, logging, cross-platform behavior and interoperability. Track RustSec and Matrix security releases under the emergency update window. Require a renewed record and rerun store, interoperability and teardown checks for changes. The record names 0.21.0 because the build uses it. For this update the changelogs, the advisories and the differences in the SDK source that the custodian reaches were read. The composition was not reviewed again, and the store suite and the two-client journey have not run with it yet. The local RustSec entries for Matrix crypto, vodozemac, Ruma identifier validation, rmp-serde and imbl-sized-chunks list these selected releases as patched. No claim of an independent audit.
- **Transitive licensing** as_variant 1.3.0 (enum matching), eyeball 0.8.8, eyeball-im 0.9.1 and readlock 0.1.11 (observable state), imbl 7.1.0 and imbl-sized-chunks 0.2.0 (persistent collections) are unmodified MPL-2.0 dependencies. Include each notice and source location in the distribution. No SDK SQLite, xxhash-rust or Boost license exception remains. Exact duplicate versions and their callers are in deny.toml.

### `matrix-sdk-common`

Apache-2.0, 0.21.0, no default features. SDK response types and store lease generation are required by the SDK interface. Same Matrix maintainers and release schedule as the machine. Both handle remote data inside the custodian.

### `ruma`

MIT, 0.18.0, client-api-c plus SDK compatibility features. Ruma provides Matrix protocol types for key requests, raw events and identifiers, avoiding independent wire parsers. Keep the SDK-compatible version and patched ruma-identifiers-validation 0.14.1 or newer. Ruma maintainers own the parser surface.

### `async-trait`

MIT or Apache-2.0, 0.1.92, defaults off. The SDK CryptoStore interface requires this macro's boxed future signatures. It expands at build time and receives no runtime secrets.

### `matrix-sdk-test`

Apache-2.0, 0.21.0, defaults off, development only. SDK-maintained fixtures for the published CryptoStore suites, together with the crypto crate's testing feature. They do not qualify a deployment.

### `assert_matches`

MIT or Apache-2.0, 1.5.0, defaults off, development only. Assertion macros used by the SDK store suite. No production input or runtime access.

### `rusqlite`

- **Version · license:** 0.44.0 · `MIT` (SQLite itself is public domain)
- **Why:** SQLite (§22.6 A-09) for endpoint state, embedded brokers and the SQLite journal store (`rtk-store`), WAL with `synchronous=FULL`. `rtk-store` runs one writer thread per shard and answers over Tokio channels, with bounded WAL-reader work.
- **Alternatives considered:** `sqlx` (async facade over a single-writer engine adds nothing; Ratatoskr runs a writer thread per shard); `libsql`/`limbo` (forks, younger).
- **Attack surface:** privileged position — reads and writes all local state; files can be planted by a local attacker (bundles are parsed elsewhere); unsafe/native — 377 `unsafe` sites (FFI) and SQLite's C core compiled by `libsqlite3-sys` (INV-1, a build script with a C compiler); reachable code — SQL execution of first-party statements only; publishers — 12 crates beneath it; maintenance — active; ownership — rusqlite organization (SQLite by Hipp et al.).
- **Features:** `default-features = false`; `bundled` (a pinned SQLite instead of the system library). `rtk-harness` adds `backup` for SQLite snapshots in commit/replay restore tests; this calls SQLite’s online backup API rather than copying a live WAL database. The default `cache` (a prepared-statement cache) is off: `rtk-store` prepares its first-party statements itself and uses no cache.

### `tokio-postgres`

- **Version · license:** 0.7.18 · `MIT OR Apache-2.0`
- **Why:** the PostgreSQL client (§22.6 A-09) for `rtk-store-pg` and `rtk-testkit`'s temporary clusters. The `rtk-store-pg` tests connect to those clusters over TLS with `rtk-testkit`'s pinned CA, through the workspace's existing `rustls` and `tokio-rustls`.
- **Alternatives considered:** `sqlx` (compile-time query checking needs a database at build time; more layers); `diesel-async` (an ORM where the §19 fencing statements are hand-written SQL anyway).
- **Attack surface:** privileged position — speaks to the database with the broker's credentials; server responses are trusted infrastructure, but a hostile server or MITM is possible without TLS; unsafe/native — none in its own source; reachable code — the PostgreSQL wire protocol; publishers — 70 crates beneath it; maintenance — maintained, slower cadence; ownership — Steven Fackler (rust-postgres).
- **Features:** `default-features = false`; `runtime` (connecting over Tokio TCP).

### `deadpool-postgres`

- **Version · license:** 0.14.2 · `MIT OR Apache-2.0`
- **Why:** the "maintained pool" of §22.6 A-09 for `rtk-store-pg`, which takes an already built `Pool` from its caller; the broker assembler (and the `rtk-store-pg` tests) build it with the Tokio runtime for pool timeouts.
- **Alternatives considered:** `bb8-postgres` (equivalent; deadpool's simpler recycling model was preferred); a first-party pool (a few dozen lines, but pool correctness under cancellation is subtle).
- **Attack surface:** privileged position — holds connection credentials; unsafe/native — none in its own source (`#![forbid(unsafe_code)]`); reachable code — pool bookkeeping; publishers — 77 crates beneath it (mostly `tokio-postgres`); maintenance — active; ownership — deadpool-rs (bikeshedder).
- **Features:** `default-features = false`; `rt_tokio_1` (the Tokio runtime for pool timeouts, the crate's whole default set).

## WASM

### `wasmi`

- **Version · license:** 2.0.6 · `MIT/Apache-2.0`
- **Why:** the default WASM runtime for extensions (§22.6 A-22, `rtk-wasm`), with fuel metering for the eight-axis meter.
- **Alternatives considered:** Wasmtime (the feature-gated option: faster, JIT, much larger native-code surface); `wasm3` bindings (C interpreter).
- **Attack surface:** privileged position — executes untrusted extension code inside the endpoint (high-risk extensions run in `rtkd ext-host`); unsafe/native — 290 `unsafe` sites and a build script; reachable code — module validation and the interpreter; publishers — 28 crates beneath it; maintenance — active, funded, audited releases; ownership — wasmi-labs (Robin Freyler).
- **Features:** `default-features = false`; `std`, `validate`, `auto-dispatch`, `deterministic`. WAT parsing, SIMD and memory64 are absent from production.

## Platform, CLI, formats, tests

### `landlock`

- **Version · license:** 0.4.7 · `MIT OR Apache-2.0`
- **Why:** Landlock filesystem and network restrictions for the `rtkd sandbox` construction (X2 on Linux, §17.5).
- **Alternatives considered:** raw syscalls through `nix`/`libc` (would need `unsafe` in first-party code).
- **Attack surface:** privileged position — sets up confinement; a bug weakens the sandbox rather than exposing data directly; unsafe/native — 36 `unsafe` sites (syscalls); reachable code — ruleset construction from first-party policy; publishers — 9 crates beneath it; maintenance — maintained by the Landlock kernel author; ownership — landlock-lsm (Mickaël Salaün).
- **Features:** `default-features = false` (its defaults are empty); `rtkd-core` requests ABI V5 and checks `FullyEnforced`, with namespace construction and private mounts supplied separately.

### `seccompiler`

- **Version · license:** 0.5.0 · `Apache-2.0 OR BSD-3-Clause`
- **Why:** seccomp-BPF filters for the sandbox construction; `rtk-wasm` installs an all-thread filter in a distinct ext-host before minting its isolation proof.
- **Alternatives considered:** `libseccomp` bindings (native C library); hand-assembled BPF (error-prone).
- **Attack surface:** privileged position — installs the syscall filter; unsafe/native — 4 `unsafe` sites; reachable code — filter compilation from first-party rules; publishers — 1 crate beneath it; maintenance — maintained by rust-vmm (Firecracker's filter compiler); ownership — rust-vmm.
- **Features:** none (its defaults are empty).

### `capsicum`

- **Version · license:** 0.4.5 · `MPL-2.0`, which §22.1 admits case by case. It is used unmodified, on FreeBSD only, on the same terms as the MPL-2.0 crates above. The owner decided this case: the library may be used under that license, for FreeBSD only. `deny.toml` names this version alone and checks the packages of a FreeBSD build too. Its license text stands among the third-party notices of every release, with the address of its source.
- **Why:** `cap_enter(2)` and `cap_sandboxed(2)` without `unsafe` code of our own: a process of a FreeBSD system install gives up every global name, and then observes that it did (PRD §17.5 "FreeBSD").
- **Alternatives considered:** `nix` and `rustix` have no wrapper for it; `libc` directly needs `unsafe`, which only `rtk-ffi` may hold, and that crate depends on `rtkd-core`; `cap-std` resolves paths in the process and does not make the kernel refuse them.
- **Attack surface:** privileged position — called by processes that hold keys, and only gives rights up; unsafe/native — one libc call behind each function used; reachable code — `enter` and `sandboxed`; build — a script that refuses other systems and asks for the compiler's version (`version_check`); maintenance — active, release of June 2026; ownership — one author.
- **Features:** none. `casper` stays off, and with it the only use of `ctor` 0.2.9 (`Apache-2.0 OR MIT`), the one package that comes along, so nothing of it runs at the start of a program.

### `rustix`

- **Why:** Safe ownership of `SCM_RIGHTS` listener descriptors passed from a confined Linux network namespace to the custodian. The sandbox also uses `open` and `statx` to check the mount ID of a pinned directory or file before changing its mount flags. `rtk-env` reads `CLOCK_BOOTTIME`, which nobody can set back, for how old an answer of the server is.
- **Alternatives considered:** `nix` exposes received raw descriptors that require unsafe ownership conversion; a separate forwarding proxy would duplicate the custodian sidecar and its lifecycle.
- **Attack surface:** Unix ancillary-message parsing and descriptor ownership, bounded to one loopback listener on authenticated local channels; upstream wraps OS calls and owns the unsafe implementation. Existing transitive version 1.1.5 is reused.
- **Features:** `default-features = false` with `std`, `net` and `fs` on Linux in `rtkd-core`, `fs` and `process` there on FreeBSD (`procctl(2)` keeps other processes from tracing one that holds keys), and `time` on Linux in `rtk-env`.

### `nix`

- **Version · license:** 0.31.3 · `MIT`
- **Why:** safe wrappers for user/mount/PID/network namespaces, signals, sockets and process control in the supervisor and sandbox (`rtkd-core`), and for the peer credentials (`SO_PEERCRED`, `getpeereid`) and effective-uid checks `rtk-ipc` authenticates local peers with, so first-party code stays `#![forbid(unsafe_code)]`; the standard library does not yet expose peer credentials on the pinned toolchain (`docs/notes/linux-sandbox.md`). Unix private-file readers use the existing no-follow and nonblocking open flags to check the same descriptor they read.
- **Alternatives considered:** `rustix` (no namespace and mount coverage comparable for this use); `libc` directly (would need `unsafe`).
- **Attack surface:** privileged position — performs privileged process and namespace operations; unsafe/native — 878 `unsafe` sites (it is the FFI layer) and a build script; reachable code — only the wrappers called; publishers — 6 crates beneath it; maintenance — active; ownership — nix-rust organization.
- **Features:** `default-features = false` (its defaults are empty); `user` and `socket`, the two `rtk-ipc` uses. `rtk-adapters` uses `user` for directory ownership and adds `fs` in its own manifest for no-follow opens and per-directory writer locking, and `signal` for the process group of an activated agent. `rtkd-core` adds `sched`, `process`, `signal`, `fs`, `mount` and `resource` on supported targets; `ptrace` and `uio` are test-only probes. Its namespace keeper creates PID 1 with a second safe `Command` re-exec, never a first-party unsafe fork. `/usr/bin/ip` (iproute2) is the documented external helper for bringing loopback up before confinement; no veth or default route is created.
- **T-CELL:** `rtk-custodian`'s `cell-hypervisor` feature adds `sched`, to keep each veiled cell's QEMU process on the hardware threads of one reserved physical core, and `term`, for the cell init (`rtk-cell-init`) to put its serial channel in raw mode inside the virtual machine.
- **Gateway process ownership:** Tokio's owned pipe receiver sets the custodian's inherited parent pipe nonblocking, observes EOF and stops the custodian if the gateway dies. This avoids a detached blocking stdin reader or first-party unsafe descriptor handling; it does not claim process isolation above SC-3.

### `clap`

- **Version · license:** 4.6.7 · `MIT OR Apache-2.0`
- **Why:** argument parsing for `rtk`, `rtkd` and the other binaries, with derive and environment fallbacks.
- **Alternatives considered:** `lexopt`/`pico-args` (smaller, but the CLI has many subcommands and needs generated help); `argh`.
- **Attack surface:** privileged position — parses local command-line input (`rtk secret put` must refuse a value argument, PC-48); unsafe/native — none in its own source; `clap_derive` proc macro; reachable code — argument parsing; publishers — 16 crates beneath it; maintenance — very active; ownership — clap-rs organization.
- **Features:** `default-features = false`; `std`, `derive`, `env`, `help`, `usage` and `error-context`. The daemon uses generated plain-text help and validated arguments; color and spelling suggestions are not needed.

### `toml`

- **Version · license:** 0.9.12 · `MIT OR Apache-2.0`
- **Why:** the TOML configuration of `rtkd` (`rtkd-core`), reading manifests in `xtask`, and reading whether Codex's own `config.toml` turns its hooks off (`rtk-adapters`, which never writes that file).
- **Alternatives considered:** `toml_edit` (preserves formatting, not needed); JSON or YAML configuration (TOML is the Rust ecosystem's norm and has no implicit typing traps).
- **Attack surface:** privileged position — parses operator-written configuration (never secrets, architecture §3.1 rule 10); unsafe/native — none (`#![forbid(unsafe_code)]`); reachable code — the parser; publishers — 10 crates beneath it; maintenance — active; ownership — toml-rs (Ed Page).
- **Features:** `default-features = false`; `std`, `parse`, `serde` (parsing manifests into `toml::Table`). `rtkd-core` also enables `display` for validated handle-only TOML round trips.

### `data-encoding`

- **Version · license:** 2.11.1 · `MIT`
- **Why:** base64url, base32 and hex for links, locators, QR payloads, a forwarder's access and display strings, with strict canonical decoding; `rtk-net`'s ACME test fixture decodes RFC 8555 base64url CSR payloads with it instead of a second base64 implementation.
- **Alternatives considered:** `base64` (base64 only, and its strictness options are easier to get wrong); first-party encoders (few lines each, but non-canonical decodings are a known parser pitfall).
- **Attack surface:** privileged position — decodes untrusted strings from links and fragments; unsafe/native — 6 `unsafe` sites; reachable code — decoders; publishers — none beneath it; maintenance — maintained, low churn; ownership — Julien Cretin (ia0).
- **Features:** `default-features = false`; `alloc` (encoding to `String`, decoding to `Vec`).

### `proptest`

- **Version · license:** 1.11.0 · `MIT OR Apache-2.0`
- **Why:** property tests for every parser of untrusted input (architecture §3.1 rule 8, ED-12), including `rtk-net`'s destination, certificate and OHTTP parsers; dev-dependency only.
- **Alternatives considered:** `quickcheck` (weaker shrinking); `arbitrary` with `cargo-fuzz` (needs a nightly toolchain and links libFuzzer, whose NCSA license the project does not allow; campaigns use AFL++ from outside instead, see `docs/FUZZING.md`).
- **Attack surface:** privileged position — none (tests only, never in a shipped binary); unsafe/native — 7 `unsafe` sites; reachable code — test-time only; publishers — 27 crates beneath it; maintenance — active; ownership — proptest-rs organization.
- **Features:** `default-features = false`; `std` (strategies from regular expressions). The default `fork`, `timeout` and `bit-set` are unused.

### `tempfile`

- **Version · license:** 3.27.0 · `MIT OR Apache-2.0`
- **Why:** atomic, no-clobber KT pin installation in `rtk-cli`, scratch directories for tests (the PostgreSQL clusters of `rtk-testkit`), each T-CELL run's private initramfs file (`rtk-custodian` feature `cell-hypervisor`; it holds the cell init and the veiled program, never a value), atomic write-then-rename of local files (`rtk-adapters` writes its file drops, skills and hook configuration through restrictive unique temporary files), atomic encrypted ACME account/order/identity state replacement in rtk-net, owned anonymous ciphertext spools for bounded SDK STREAM attachment uploads, anonymous staging of long journal suffixes beside the SQLite primary in rtk-store (§19), and private, lifetime-owned authenticated component IPC socket directories in `rtk-calls` (§6.14/B4). Attachment spools contain neither plaintext nor attachment keys.
- **Alternatives considered:** first-party temporary directories (secure creation with `O_EXCL` and cleanup on drop is a few dozen careful lines).
- **Attack surface:** privileged position — creates files in shared temporary directories (race-safe creation is its purpose); unsafe/native — 3 `unsafe` sites; `rustix` beneath; reachable code — small; publishers — 10 crates beneath it; maintenance — active; ownership — Steven Allen (Stebalien).
- **Features:** `default-features = false`; none (the default `getrandom` seeding is unneeded for test directories).

### `portable-pty`

- **Version · license:** 0.9.0 · `MIT`
- **Why:** the optional `rtk-adapters/pty` Tier C wrapper owns the harness PTY, fixed 120×40 terminal geometry, child launch and byte injection. The wrapper supplies the tested environment and performs whole-screen recognition before writing anything.
- **Alternatives considered:** `pty-process` (Unix-only and less suitable for the Windows target set); direct libc/ConPTY bindings (platform-specific and would put unsafe process and terminal code in Ratatoskr).
- **Attack surface:** privileged position — starts the selected harness and transports its terminal bytes; unsafe/native — the upstream Unix and Windows PTY implementations use platform bindings; reachable code — PTY setup, child lifecycle, terminal reads and writes; publishers — its small WezTerm-maintained dependency set; maintenance — active and used by WezTerm; ownership — WezTerm project.
- **Features:** `default-features = false`; the crate has no default runtime features. It is compiled only for the `pty` feature, which `rtkd` turns on for Linux and macOS; no terminal parser or shell is enabled by the dependency itself.

### `signed_note`

- **Why:** Adopted C2SP signed-note parsing and serialization for tlog checkpoints and witness signatures (§7.6, docs/notes/kt-witness.md). The crate validates note text and canonical base64; `rtk-kt` verifies each witness separately so one forged cosignature cannot discard valid independent signatures.
- **Alternatives considered:** a first-party port of Go `x/mod/sumdb/note` (rejected while the frozen permissively licensed crate remains available).
- **Attack surface:** parses attacker-supplied signed notes and verifies Ed25519 signatures; no native code; upstream is small and frozen, so the format is pinned and covered by integration tests.
- **Features:** `default-features = false`.
- **License:** BSD-3-Clause.
- **Duplicate versions:** thiserror 1 and base64 0.21 are forced by this frozen C2SP implementation; `deny.toml` records those exact paths.

### `ct-merkle`

- **Why:** RFC 6962/9162 Merkle roots, inclusion proofs, and consistency proofs for the append-only KT and release logs.
- **Alternatives considered:** hand-written tree arithmetic (rejected because the adopted implementation has cross-implementation vectors and bounded proof verification).
- **Attack surface:** pure Rust proof arithmetic over hostile sizes; `rtk-kt` rejects sizes at the documented panic boundary before verification and uses fallible proof constructors.
- **Features:** `default-features = false` (serde disabled; leaves are persisted by the crate).
- **License:** MIT OR Apache-2.0.

### `vrf-rfc9381`

- **Why:** RFC 9381 ECVRF-EDWARDS25519-SHA512-TAI for non-enumerable exact-match KT indexing (§13.9 and docs/notes/kt-witness.md).
- **Alternatives considered:** `akd_core` (different construction and no public output bytes), KEYTRANS crates without an acceptable license, or a first-party VRF (rejected by P16).
- **Attack surface:** verifies attacker-supplied VRF proofs; the upstream crate is unaudited and 0.0.x, so `rtk-kt` enforces decode/re-encode canonicality and marks the construction `unreviewed`.
- **Features:** `default-features = false`, `edwards25519`.
- **License:** MIT OR Apache-2.0.

### `wasmtime`

- **Version · license:** 51.0.2 · `Apache-2.0 WITH LLVM-exception`.
- **Security floor:** 51.0.2. The advisory gate retains the checks for RUSTSEC-2026-0353 through 0364, 0378, 0379 and 0691 through 0693.
- **Why:** optional heavy-workload extension runtime (§16.7), selected only with `rtk-wasm/wasmtime`.
- **Alternatives considered:** wasmi remains the default; a homemade interpreter is refused until the §16.8 evidence gate is met.
- **Attack surface:** privileged position — untrusted modules and host calls; unsafe/native — JIT code generation, executable memory and native stack transitions; reachable code — Cranelift, validator and runtime (no WASI, component model, cache, profiling or WAT); publishers — Bytecode Alliance and the Cranelift dependency tree, substantially larger than wasmi; maintenance — active upstream security response; ownership — Bytecode Alliance. Enabling it requires rerunning the extension conformance and differential suite; tests do not constitute independent sandbox review.
- **Features:** `default-features = false`; `runtime`, `cranelift`, `std`, optional in `rtk-wasm`.

### `wasmparser`

- **Version · license:** 0.228 · `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`.
- **Why:** validate and inspect untrusted modules before instantiation, with the same bounded proposal set in both runtimes.
- **Alternatives considered:** first-party binary parsing rejected; runtime-only limits do not enforce the shared import and start-function policy before compilation.
- **Attack surface:** privileged position — module admission; unsafe/native — upstream parser/validator implementation; reachable code — core module parser and validator; publishers — Bytecode Alliance, already transitive via wasmi; maintenance — active wasm-tools project; ownership — Bytecode Alliance. The production version matches wasmi's dependency. With `rtk-wasm/wasmtime`, Wasmtime 51 brings wasmparser 0.263 beside this 0.228, and `gimli` 0.33 brings `hashbrown` 0.16 beside Cranelift's 0.17; `deny.toml` skips the older version of each (`wasmparser@0.228.0`, `hashbrown@0.16.1`).
- **Features:** `default-features = false`; `std`, `validate`, `features`.

### `wat`

- **Version · license:** 1.263.0 · `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`.
- **Why:** readable WASM fixtures in extension integration tests and CLI rehearsals. This version shares wasm-encoder with Wasmtime 51.
- **Alternatives considered:** opaque binary fixtures obscure the behavior under test; a homemade assembler is unnecessary.
- **Attack surface:** privileged position — test and rehearsal input conversion only, using the upstream parser; reachable code — text parser and encoder; publishers — wasm-tools; maintenance — active; ownership — Bytecode Alliance.
- **Features:** `default-features = false`.

### `wasmi_core`

- **Version · license:** 2 · `MIT OR Apache-2.0`.
- **Why:** names the `LimiterError` return type required by wasmi's public `ResourceLimiter` trait, which wasmi 2 does not re-export; the limiter meters instance-wide memory before growth.
- **Alternatives considered:** StoreLimits alone covers a store but cannot account for aggregate live memory across concurrent invocations.
- **Attack surface:** privileged position, unsafe/native, maintenance and ownership are the same interpreter core already brought by wasmi; no additional engine or publisher; reachable code — existing value and limiter primitives.
- **Features:** `default-features = false`; `std`.

### `precis-profiles`

- **Version · license:** 0.2.0 · `MIT/Apache-2.0`
- **Why:** PRECIS UsernameCaseMapped enforcement for F4 handles (§13.9, §25 F4), including width mapping, case mapping, normalization and prohibited-code-point checks before a handle enters an org namespace.
- **Alternatives considered:** hand-maintained Unicode tables (rejected: protocol correctness depends on the IANA PRECIS profile); `idna` (DNS labels are a different profile and permit a different character set).
- **Attack surface:** parses caller-supplied Unicode handle strings; the crate is pure Rust and first-party code bounds the surrounding handle and namespace state. It uses generated Unicode tables and has no network or secret handling.
- **Features:** `default-features = false`; the profile and its `precis-core` re-export only.

### `unicode-security`

- **Version · license:** 0.1.2 · `MIT/Apache-2.0`
- **Why:** UTS #39 confusable skeleton computation over the normalized PRECIS local part. `rtk-identity` indexes this skeleton across issued, reserved and retired names and returns the single `handle-unavailable` outcome on collision.
- **Alternatives considered:** a local confusables table (rejected: it would drift from UTS #39); Unicode normalization alone (does not detect cross-script confusables).
- **Attack surface:** consumes untrusted Unicode but is a `no_std`, `unsafe_code`-free table lookup with no I/O; namespace code limits the input through PRECIS and stores only the normalized form/skeleton.
- **Features:** `default-features = false`; skeleton and security-profile modules only.

### `openraft`

- **Version · license:** 0.9.25 · `MIT OR Apache-2.0`.
- **Why:** adopted Raft for the majority-backed sequencer lease coordinator required by PRD §18.3 and §22.6. SQLite persists each node's vote, log, state machine and snapshots; the primary and journal fences remain separate write-safety checks.
- **Alternatives considered:** PostgreSQL lease rows alone do not provide the specified broker-majority behavior; a local Raft implementation would duplicate a security-critical adopted protocol.
- **Attack surface:** parses authenticated cluster RPCs, owns election/replication tasks and touches durable metadata. Broker admission bounds client writes, RPC sizes and snapshot offsets; outbound connections use rtk-net and pinned mutual TLS. The upstream dependency tree includes serialization, Tokio and command-configuration helpers; the broker does not expose an unauthenticated administrative API. No independent review status is claimed.
- **Features:** `default-features = false`, `serde`, `storage-v2`; optional through rtk-broker's `raft` feature, absent from its minimal build.
- **Version convergence:** OpenRaft 0.9.25 requires `derive_more` 1.0, which pins `derive_more-impl` exactly to 1.0.0; the adopted `pgp` 0.23 requires `derive_more` 2. Cargo cannot unify those upstream major-version requirements. `deny.toml` records only the exact older pair (`derive_more@1.0.0`, `derive_more-impl@1.0.0`), so additional versions still fail the duplicate-version policy.

### `vt100`

- **Why:** the Tier C wrapper needs a 120×40 terminal screen, cursor redraws, incremental UTF-8 decoding and bracketed-paste mode tracking (spec 13 §11, decision E2).
- **Alternatives considered:** stripping ANSI sequences loses cursor semantics; `alacritty_terminal` is substantially larger for this fixed terminal region.
- **Attack surface:** untrusted terminal bytes parsed by `vte`; screen and scrollback memory are bounded. Maintained by the vt100 Rust project; MIT licensed.
- **Features:** `default-features = false`; optional with `pty`.

### `filedescriptor`

- **Why:** safely duplicates the portable-pty master and provides nonblocking reads and bounded writable-readiness waits, avoiding a reader thread that can hang on inherited slave handles.
- **Alternatives considered:** raw fd borrowing requires first-party unsafe code; a blocking reader cannot be cancelled portably by killing only the direct child.
- **Attack surface:** OS descriptor duplication, flags and poll wrappers from the WezTerm dependency already used by `portable-pty`; MIT licensed.
- **Features:** `default-features = false`; Unix only, optional with `pty`.

### `schemars`

- **Version · license:** 1.2.2 · `MIT`.
- **Why:** derive deterministic JSON Schema 2020-12 from the local API DTOs; the operation registry feeds CLI JSON, OpenAPI 3.1 and MCP contracts without hand-maintained copies.
- **Alternatives considered:** utoipa (centers OpenAPI rather than shared standalone JSON schemas); handwritten schemas (drift from serde DTOs).
- **Attack surface:** schema generation from static Rust types; no network, credentials or dynamic plugins. The derive runs during compilation; generated schema data is public. Unsafe/native — 0 executable unsafe sites in schemars and schemars_derive source; the derive is a proc macro. Publisher footprint — 16 unique transitive normal/build packages in the workspace-resolved graph (shared dependencies included), maintained by the schemars project. The implementation reuses serde metadata and adds no protocol or cryptographic primitive.
- **Features:** `default-features = false`; `derive`, `std`.

### `jsonschema`

- **Version · license:** 0.58.6 · `MIT`.
- **Why:** the SDK checks module argument schemas at registration and request processing. API tests validate the generated schemas against real serialized requests, outcomes and responses, including schema references and refusal constraints.
- **Alternatives considered:** snapshot comparison alone (cannot prove validity); writing a schema interpreter (unnecessary parser and standards work).
- **Attack surface:** JSON Schema and regular-expression evaluation of module schemas and request values in the SDK, including the cost of compiling a schema. Unsafe/native — 0 executable unsafe sites in its source (the two unsafe examples are documentation for optional PostgreSQL integration). Publisher footprint — 90 unique transitive normal/build packages in the workspace-resolved graph (shared dependencies included), maintained by the jsonschema project. The validator accounts for approximately 24 of the original 30 newly locked packages; it remains justified by schema/serde agreement and official OpenAPI meta-schema tests. External file/HTTP resolution is disabled, and no test schema retrieves external resources.
- **Features:** `default-features = false`. The SDK uses it at runtime and the API crate in tests. Through `referencing` and `fluent-uri` it brings in `borrow-or-share` 0.2.4. Its MIT-0 license grants the MIT permissions without the attribution condition. The §22.1 allowance is limited to this version.

### Broker linked-code inspection (test helper)

Broker tests also require binutils `nm` to inspect the unstripped broker executable for the absence of MLS group and key-schedule code. The L3 broker service uses `rtk-links`, whose package graph includes endpoint-only MLS APIs; the executable check verifies that those APIs remain unlinked. This is a local, read-only test helper with no production reachability; a package-name assertion alone cannot distinguish compiled dependencies from linked code.

### Custodian git object helper (runtime programs)

The `adapter-git` feature uses the installed `/usr/bin/git` to decode and validate Git pack objects, including deltas. `/usr/bin/bwrap` confines every helper invocation in new user, PID, mount, network, IPC, UTS and cgroup namespaces, with all capabilities dropped, a new session, no host process visibility, and only read-only runtime binaries/libraries plus its private object directory mounted. The object directory is 0700 under `/dev/shm`, independent of inherited `TMPDIR`, and is deleted after use; no repository data is written to persistent storage. `/usr/bin/prlimit` bounds address space to 256 MiB, CPU to 5 seconds and file size to 16 MiB; the parent enforces a 10-second deadline and bounded pipes, kills and reaps failures. Hooks, credential helpers, network protocols, inherited configuration and inherited environment are disabled. Neither program receives a credential, and no shell is used. Missing helpers or unavailable confinement fail closed; this construction is Linux-only. The reviewed helper uses bubblewrap independently of the `rtkd-core` sandbox launcher. The alternatives were an in-process Git pack implementation or the full `gix` pack/object stack. The installed Git parser and bubblewrap remain adopted native attack surfaces and must be kept patched. Bubblewrap's namespaces and capability removal are the helper's isolation boundary; no seccomp claim is made.

### Custodian T-CELL cells (runtime programs)

The `cell-hypervisor` feature constructs T-CELL (§7.11) on Linux x86-64 hosts with a usable `/dev/kvm`: each veiled run starts `/usr/bin/qemu-system-x86_64` with KVM acceleration, the `q35` machine, one vCPU, 256 MiB, `-nodefaults`, no network device, no display, no monitor, no shared filesystem, `-no-reboot` and QEMU's own seccomp sandbox (`-sandbox on` denying obsolete calls, privilege elevation, spawning and resource control). The guest kernel is the host's own image (`/usr/lib/modules/<release>/vmlinuz` or `/boot/vmlinuz-<release>`); its root filesystem is an in-memory initramfs holding only `rtk-cell-init` with its shared libraries and the operator-provisioned veiled program directory whose `program` matches the policy's SHA-256. The value crosses only the machine's serial line, once; one symbol returns; the process is killed at the run budget. `/usr/bin/ldd` lists the cell init's own libraries once when the backend is set up; it is never run on a veiled program. QEMU, the guest kernel and KVM are adopted native attack surfaces and must be kept patched; the alternatives were a separate VMM such as Firecracker or Cloud Hypervisor (not installed here) or a namespace sandbox, which is not hardware virtualization and so not T-CELL. A host without these reports T-CELL unavailable.

### `russh`

- **Version · license:** 0.66.1 · `Apache-2.0`.
- **Why:** adopted SSH transport, host-key verification and channel framing for the custodian's proxying MRA-1 client (DEC-E1-SSH), with no agent socket or forwarding interface.
- **Alternatives considered:** launching OpenSSH with a credential file or agent socket would expand the credential boundary; a local SSH protocol implementation would be less reviewable.
- **Attack surface:** remote SSH packets and unencrypted Ed25519 private-key parsing. The custodian pins the host key before authentication, caps channel buffers and bytes, owns the transport bridge, and signs the user-authentication transcript on ComputePool. Russh's own protocol task terminates when that bridge closes. Maintained by the russh project; adopted native crypto is aws-lc-rs, already used by rtk-net.
- **Features:** `default-features = false`; `aws-lc-rs`. Optional under `adapter-ssh`; no RSA, DSA or legacy cipher feature. Russh 0.66 requires ssh-key 0.7 and its RustCrypto generation; exact unavoidable older-version exceptions are recorded in `deny.toml`.

### `pbkdf2`

- **Version · license:** 0.13 · `MIT OR Apache-2.0`.
- **Why:** PostgreSQL SCRAM-SHA-256 salted password derivation, using the same SHA-256/HMAC generation as rtk-crypto.
- **Alternatives considered:** reimplementing PBKDF2 or using the general PostgreSQL client (which accepts weaker password methods) would enlarge the reviewed authentication boundary.
- **Attack surface:** a server-supplied salt and iteration count, bounded to 8–64 bytes and 4,096–100,000 iterations before ComputePool. RustCrypto implementation with no I/O; derived values remain zeroizing.
- **Features:** `default-features = false`; `hmac`. Optional under `adapter-postgres`.

### `stringprep`

- **Version · license:** 0.1 · `MIT OR Apache-2.0`.
- **Why:** PostgreSQL's SASLprep password normalization, including its specified original-byte fallback when normalization fails.
- **Alternatives considered:** handwritten Unicode tables or omitting normalization would break real PostgreSQL credentials.
- **Attack surface:** bounded in-custodian password text; no I/O, logging or serialization. The normalized result is immediately held in a zeroizing buffer. Maintained within the rust-postgres ecosystem, already transitive through postgres-protocol.
- **Features:** `default-features = false`. Optional under `adapter-postgres`.

### `flate2`

- **Version · license:** 1.1.10 · `MIT OR Apache-2.0`.
- **Why:** The §21.2 echoing destination returns gzip-compressed planted values so the extraction suite can prove reveal-equivalent behavior. `xtask` compresses release packages with it, so that every signer gets the same bytes whatever `gzip` they have. Reuses the version already present in Cargo.lock.
- **Alternatives considered:** A handcrafted gzip encoder would duplicate a standard implementation; launching gzip for each response would add a process dependency to an HTTPS fixture.
- **Attack surface:** Dev-only compression of bounded request-header bytes and of the packages this repository builds; no production decompressor or compression negotiation is added.
- **Features:** No defaults; `rust_backend` uses flate2’s pure Rust miniz backend and adds `miniz_oxide`, `adler2` and `simd-adler32` to Cargo.lock.

The workspace declaration of `rtk-broker` disables its default features so embedding surfaces choose PostgreSQL and Raft explicitly. The broker package itself keeps its own default features. `rtkd` enables its optional broker process by default and forwards PostgreSQL/Raft explicitly; its minimal build omits the broker and bound-adapter surfaces. Before the SDK is made an unconditional daemon dependency, `rtk-identity` must gate its currently unconditional OpenPGP verifier dependency to preserve the minimal-build contract.

### `memchr`

- **Version · license:** 2.8.3 · `MIT OR Unlicense`
- **Why:** test-only bounded byte searches in the daemon's process-memory canary proof. Reuses the locked transitive version; no shipped daemon code or new parser is added.
- **Alternatives considered:** `slice::windows` (correct, but a complete debug-build memory scan held the custodian upload for roughly 28 seconds); shell searches would copy secret bytes into additional processes.
- **Attack surface:** test harness only; searches bounded read buffers without interpreting their contents. SIMD internals remain in the adopted crate; no first-party unsafe code is added. Publisher and maintainer: BurntSushi and contributors; actively maintained.
- **Features:** `default-features = false`, `std` for runtime CPU dispatch.

### `sha1`

- **Version · license:** 0.11 · `MIT OR Apache-2.0`.
- **Why:** Twilio's specified HMAC-SHA1 request-signature verifier inside the custodian; the existing workspace `hmac` supplies HMAC. SHA-1 is not used for signatures, object identities, password storage or any new protocol.
- **Alternatives considered:** reimplementing the provider's MAC or substituting SHA-256 would violate the provider protocol. The selected RustCrypto version is already in Cargo.lock through adopted SSH dependencies.
- **Attack surface:** bounded webhook URL/form bytes and a custodian-owned secret. Only the verification verdict leaves custody; no raw MAC oracle is exposed.
- **Features:** `default-features = false`; optional under `rtk-custodian/adapter-platform-twilio`.

### `mailparse`

- **Version · license:** 0.16.1 · `0BSD`.
- **Why:** adopted RFC 5322/MIME parsing and transfer decoding for mailbox ingress and attachments. Only `rtk-bridges/email` enables it.
- **Alternatives considered:** a local MIME parser would duplicate folded-header, multipart and transfer-encoding rules; an SMTP delivery library does not supply the needed parser.
- **Attack surface:** untrusted MIME, capped before parsing, with bounded recursion, part count and aggregate decoded bytes. Parser errors become `malformed`; header identities remain bridge-asserted unless a currently bound signature verifies.
- **Features:** `default-features = false`.

### `pulldown-cmark`

- **Version · license:** 0.13 · `MIT`.
- **Why:** parse GitHub's issue/comment Markdown attachment links and images so authenticated files can enter through the SDK's STREAM attachment path.
- **Alternatives considered:** a hand-written Markdown recognizer would mishandle escaped and nested link syntax. The adopted parser is used without an HTML renderer.
- **Attack surface:** at most 32 KiB of authenticated but untrusted comment text; only HTTPS URLs on GitHub's attachment paths become files, and transfers still pass the custodian/network policy. No HTML or script is executed.
- **Features:** `default-features = false`; optional under `rtk-bridges/github`.

### `rtk-ffi` surface reuse

The C ABI reuses the workspace's `serde`/`serde_json` for a closed, size-bounded frontend grammar and `tokio` with `rt-multi-thread` for one owned runtime per endpoint. Operation outcomes come directly from `rtk-api`; cryptography, key custody, storage, identity, network policy and protocol decisions remain in their existing crates. No additional external dependency is introduced. `examples/bindings.rs` generates the Python, Swift and Kotlin bindings from the registry. `include/rtk.h` is handwritten and checked by a compiled C client and a C++ header compilation; using the installed C compiler in tests avoids shipping a binding generator or C build dependency. The FFI's unsafe surface is limited to exported symbols, borrowed input/output byte ranges and synchronous callbacks; it does not construct handles from raw pointers or expose Rust allocation ownership.

## Windows local transport (§4.9 and §17.5)

### `interprocess`

- **Version · license:** 2.4.11 · 0BSD OR Apache-2.0.
- **Why:** Creates local named pipes with an explicit security descriptor at creation, exposes peer process IDs and integrates with Tokio.
- **Alternatives considered:** Direct calls to the Windows pipe creation API would require unsafe Rust in the IPC crate. Tokio's safe listener constructor lacks an ACL parameter.
- **Attack surface:** Windows handle ownership, security descriptor conversion and overlapped I/O. The listener rejects remote clients. The client opens its handle with identification-only impersonation rights.
- **Features:** Only `tokio`, on Windows. Defaults disabled.

### `winapi-util`

- **Version · license:** 0.1.11 · Unlicense OR MIT.
- **Why:** Switches off the echo of a Windows console while a person types a secret value, and puts the former mode back. Other packages already bring it in.
- **Alternatives considered:** A direct `windows-sys` call needs `unsafe`, which the workspace forbids. `rpassword` and `crossterm` keep the typed value in memory that they do not clear.
- **Attack surface:** Two calls, `GetConsoleMode` and `SetConsoleMode`, on the process's own standard input ([Microsoft's description](https://learn.microsoft.com/en-us/windows/console/setconsolemode), read on 2026-12-31).
- **Features:** Windows only. It has none.

### `win-custody`

- **Version · license** — exactly 0.1.7 · MIT OR Apache-2.0.
- **Why** — Windows service supervision needs a job that kills its members on close, explicit handle inheritance, an AppContainer profile and queries of actual process tokens.
- **Alternatives considered** — Direct Win32 calls require unsafe code. The standard process builder alone cannot create this container and assign the job at creation.
- **Attack surface** — This young project has a single maintainer. Its unsafe Windows bindings handle process creation, token queries, capabilities and profile storage. Review those paths again before changing the exact pin. The launch supplies the installed executable and fixed capability names.
- **Features** — Windows only, defaults disabled.

### `windows-permissions`

- **Version · license:** 0.2.4 · MIT.
- **Why:** Reads the current process user SID and the security descriptor on an already open handle.
- **Alternatives considered:** Looking up a process owner by process ID can race exit and reuse. Looking up a pipe by name could inspect a replacement instance.
- **Attack surface:** Windows access-token and ACL bindings through the existing winapi and bitflags 1 packages. Owner, DACL and length accessors expect a well-formed OS descriptor and can panic if the OS breaks that contract. Use the full SID and reject unreadable or unexpected descriptors before sending credentials.
- **Features:** Windows only. Defaults disabled.

### `widestring`

- **Version · license:** 1.2.1 · MIT OR Apache-2.0.
- **Why:** Supplies the checked NUL-terminated UTF-16 security descriptor accepted by `interprocess`.
- **Alternatives considered:** A manual terminator and pointer conversion would duplicate validation.
- **Attack surface:** Encodes the locally built access policy. OS-provided SID text is the only variable part.
- **Features:** Only `alloc`, on Windows. Defaults disabled.

### `windows-sys`

- **Version · license:** 0.61.2 · MIT OR Apache-2.0.
- **Why:** Supplies the Windows file flags and pipe error constants for the standard library's open options.
- **Alternatives considered:** Literal numeric flags obscure which impersonation level, I/O mode and retry condition apply.
- **Attack surface:** The IPC crate imports constants only. No direct foreign function calls.
- **Features:** `Win32_Foundation` and `Win32_Storage_FileSystem` on Windows, with defaults disabled.

### `windows-registry`

- **Version · license:** 0.6.1 · MIT OR Apache-2.0, already locked.
- **Why:** Read the Windows installation identifier used to bind the encrypted key file to the machine.
- **Alternatives considered:** Host names can change or recur on another device. Invoking a command-line utility introduces output parsing and a child process.
- **Attack surface:** Read-only registry access to the local installation identifier. A missing identifier prevents enrollment. The identifier is not a credential.
- **Features:** `std` on Windows. Defaults disabled.

### `windows-service`

- **Version · license:** 0.8.1 · MIT OR Apache-2.0.
- **Why:** A Windows service has to answer the service manager through callbacks, and the installer registers, starts and stops services with their own virtual accounts (PRD §17.5, Windows system install).
- **Alternatives considered:** The service manager's functions need unsafe Rust, which the workspace forbids outside `rtk-ffi`. `sc.exe` can register a service and cannot answer as one; it is used for the one setting this crate lacks, the privileges a service keeps.
- **Attack surface:** Runs elevated in the installer, and in every installed service for its state and its stop. It takes local names and arguments the installer built. Its callback macro expands to one unsafe block that reads the arguments the service manager passes.
- **Features:** None, on Windows only.

### `windows-dpapi`

- **Version · license:** 0.2.0 · MIT OR Apache-2.0.
- **Why:** Puts the machine key of an installed custodian under its account's data protection, as the PRD's Windows row asks (§17.5).
- **Alternatives considered:** The two system functions need unsafe Rust. A key that only file permissions protect opens for whoever gets the disk or a backup.
- **Attack surface:** Two calls, `CryptProtectData` and `CryptUnprotectData`, with 32 bytes of ours. The whole source was read. It does not erase the copy of the opened key that Windows allocates before freeing it; that copy is in the custodian's own memory, which holds the key anyway.
- **Features:** Defaults disabled, on Windows only.

### `rustc-demangle`

- **Version · license:** 0.1.28 · MIT OR Apache-2.0 (already locked).
- **Why:** The MSVC broker integration test reads Rust symbol names from the MSVC linker's map and checks the MLS group and key schedule boundary in the linked program.
- **Alternatives considered:** MSVC stores private symbols outside the PE executable, so Unix nm cannot verify this boundary. Matching mangled names by hand would depend on the compiler's encoding.
- **Attack surface:** privileged position — none, test only. Unsafe/native — no native dependency. Reachable code — demangling the local build's link map. Publisher count — existing Rust project dependency. Maintenance health and ownership — maintained in the rust-lang project.
- **Features:** default features disabled, test builds on MSVC only.

### `qrcodegen`

- **Version · license:** 1.8.0 · MIT.
- **Why:** Encode the CLI’s bounded scanner text into a QR matrix for offline bundles (§5.1). The same matrix supplies Unicode terminal output and printable SVG.
- **Alternatives considered:** No encoder was locked. An external encoder requires users to install a platform-specific executable. A raster image library adds unnecessary dependencies for a two-color grid.
- **Attack surface:** privileged position — local CLI export, sees only encoded transport parts. Unsafe/native — forbids unsafe Rust, no build script or native code. Reachable code — byte-mode encoding with at least medium error correction, no decoding. Publishers — zero crates beneath it. Maintenance and ownership — Project Nayuki, latest published Rust release April 2022, infrequent releases, small standalone implementation. The 1.8.0 archive matches the registry checksum.
- **Features:** defaults disabled, no optional features. The Linux integration test uses rsvg-convert and zbarimg as independent programs. Neither ships with the CLI.

### Linux remote custodian unlock (§7.11, §17.5)

The optional PKCS#11 and Secret Service sources run the system OpenSC `/usr/bin/pkcs11-tool` and libsecret `/usr/bin/secret-tool` directly on the custodian's machine. Using the installed clients keeps native token modules and session-bus code outside the Rust process. Trust the installed tools, the operator-selected module and the custodian's account and session. Only startup uses these clients. Their replies are bounded and their diagnostics discarded. The PKCS#11 client reads the PIN on standard input, requires a terminal for the prompt (`nix` feature `term`) and writes the MAC into a private FIFO. SoftHSM and GNOME Keyring implement the two interfaces in the Linux guest tests.

### CPU-bound compute pool (§22.6)

The implementation uses a fixed set of dedicated standard-library threads and a bounded queue in `rtk_crypto::ComputePool`. This differs from the Rayon or Tokio blocking pool listed in §22.6. The SDK and broker can reject excess work before it competes with I/O. Run the broker `sessions` tests filtered to `verification_and_new_connections_make_progress_together` with `--nocapture` to see verified signed batches per second and the slowest group of four concurrent TLS handshakes under that load on each backend. The timeout checks progress on the test host. It does not establish a reference latency target.
