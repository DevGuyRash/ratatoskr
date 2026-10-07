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

## Entries added with `rtk-codec` and `rtk-crypto`

### `serde_bytes`

- **Version · license:** 0.11.19 · `MIT OR Apache-2.0`
- **Why:** a dev-dependency of `rtk-codec` only: its tests prove that a `#[serde(with = "serde_bytes")]` byte buffer and a plain `Vec<u8>` produce the same RCE bytes, so wire types may use either.
- **Alternatives considered:** a hand-written byte-buffer newtype in the tests (would test the newtype, not the serde convention other crates will actually use).
- **Attack surface:** privileged position — none (tests only, never linked into a shipped artifact); unsafe/native — 5 `unsafe` sites, no build script; reachable code — byte-string serialize/deserialize helpers; publishers — `serde` beneath it, dtolnay; maintenance — active; ownership — serde-rs project.
- **Features:** defaults (`std`).

### `rsa`

- **Version · license:** 0.9.10 · `MIT OR Apache-2.0`
- **Why:** `rtk-crypto`'s `openpgp` feature reads an OpenPGP RSA key's modulus size (`PublicKeyParts`) to enforce the §4.11 allowed list (RSA of at least 3072 bits). The key object comes from `pgp`, which already depends on this exact crate, so the entry adds no crate to the tree; it only names the trait.
- **Alternatives considered:** parsing the modulus length out of the re-serialized key packet's MPI header (works, but depends on wire layout instead of a typed accessor); refusing RSA keys outright (would refuse most existing OpenPGP controller keys).
- **Attack surface:** privileged position — none of its own beyond what `pgp` already exercises (signature verification over untrusted keys and signatures); only the modulus-size accessor is called directly; unsafe/native — no `unsafe` sites; reachable code — the RSA public-key operations `pgp` uses; publishers — RustCrypto; maintenance — active (0.9 line, Marvin timing advisory applies to decryption, which Ratatoskr never performs with it); ownership — RustCrypto organization.
- **Features:** `default-features = false`; nothing else is enabled by `rtk-crypto` (`pgp` enables what it needs).
