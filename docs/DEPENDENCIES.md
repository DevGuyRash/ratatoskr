# Dependency manifest

Every external entry of the root `[workspace.dependencies]` has one section here (PRD §22.2, §22.8 ED-20; docs/ARCHITECTURE.md §3.1 rule 9): why it is needed, what was considered instead, its attack-surface assessment on the six §22.2 dimensions, the features enabled, and its license as resolved by `cargo-deny`. A section is a heading whose whole text is the crate name in backticks.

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
