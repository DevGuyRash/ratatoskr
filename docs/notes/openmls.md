# OpenMLS 0.9 for `rtk-mls`: verified note

The probe below describes earlier releases. See [the dependency record](../DEPENDENCIES.md) for current versions and integration decisions.

Everything below was compiled and run on rustc 1.98.1 against the registry sources. Probe: `scratchpad/probes/openmls/`. It contains `src/storage.rs` (StorageProvider over a byte KV), `src/provider.rs` (provider, injected RNG, rusqlite KV, device Signer) and `src/main.rs` (scenario). Run it with `cargo run`, or with `cargo run --features pq` to include the X-Wing suite. Saved outputs are `scratchpad/run-default.txt` and `scratchpad/run-pq.txt`; both runs exit 0. The scenario covers suites 0x0001, 0x0003 and 0x004F. Alice creates the group with a custom GroupContext extension and RequiredCapabilities, adds Bob through a Welcome, and Bob adds Carol through a Welcome. Then come an AAD message, a tampered AAD, a self-update, a requirements change, a stale-epoch message, removing Bob, and a commit rolled back and reloaded. Exporters are equal at every epoch. Negative cases: missing capability, expired KeyPackage, rejected commit.

## Versions, features, licenses

- `openmls 0.9.0` (MIT, MSRV 1.91), `openmls_traits 0.6.0`, `openmls_rust_crypto 0.6.0` (MIT). Through the provider comes `hpke-rs`/`hpke-rs-crypto`/`hpke-rs-rust-crypto 0.7.0` (MPL-2.0, already excepted in `deny.toml`), plus `tls_codec 0.5`. `cargo deny check licenses` with the repo's `deny.toml` passes on the probe, including `--all-features`.
- Use no default features (there are none anyway). Leave every draft feature off (`extensions-draft`, `virtual-clients-draft`, `targeted-messages-draft`): they add methods to `StorageProvider` and change API signatures (feature unification would break our impl). Never enable `crypto-debug` or `content-debug`, which log secrets and plaintext.
- `openmls_basic_credential` is not needed. `BasicCredential` lives in `openmls` itself. That crate's `SignatureKeyPair::new` draws from `OsRng` and serializes the private key. Remove it from the workspace deps or keep it dev-only.
- `openmls_rust_crypto` always pulls in `rayon`, `x-wing 0.1.1`, `ml-kem 0.3.2`, `ml-dsa 0.1.1`, `p256`/`p384`, and `rand`/`rand_core 0.10` (a second rand_core next to the workspace's 0.6, which triggers the multiple-versions warning).
- **Pitfall:** enabling `openmls/draft-ietf-mls-pq-ciphersuites` breaks resolution. Its `openmls_sqlite_storage?/…` entry pulls `rusqlite 0.37` into the graph, which conflicts with the workspace's `rusqlite 0.40` (`links = "sqlite3"`), and Cargo reports "failed to select a version for `libsqlite3-sys`". Enable the PQ suites with `openmls_traits/draft-ietf-mls-pq-ciphersuites` plus `openmls_rust_crypto/draft-ietf-mls-pq-ciphersuites` instead (verified). For the same reason `openmls_sqlite_storage` (rusqlite 0.37 + refinery) is unusable here.

## Provider with injected RNG

```rust
pub struct RtkProvider<'a, K: MlsKv> { pub crypto: &'a RustCrypto, pub rand: &'a InjectedRand, pub storage: KvStorage<K> }
impl<K: MlsKv> OpenMlsProvider for RtkProvider<'_, K> {
    type CryptoProvider = RustCrypto; type RandProvider = InjectedRand; type StorageProvider = KvStorage<K>;
    fn storage(&self) -> &KvStorage<K> { &self.storage } fn crypto(&self) -> &RustCrypto { self.crypto } fn rand(&self) -> &InjectedRand { self.rand }
}
pub struct InjectedRand(Mutex<Box<dyn rand_core::CryptoRngCore + Send>>); // OpenMlsRand: random_array / random_vec (&self)
pub struct DeviceSigner(ed25519_dalek::SigningKey);                       // openmls_traits::signatures::Signer: sign(), signature_scheme() = ED25519
```

- Build the provider per transaction; it borrows the long-lived `RustCrypto` and RNG. Storage needs neither `Send` nor `Sync`: a `&rusqlite::Transaction` works. Only `OpenMlsCrypto` is `Send + Sync`, because OpenMLS runs it on rayon.
- **RNG coverage is partial (verified).** With the same seed, KeyPackages come out byte-identical, but Welcomes differ. `RustCrypto::hpke_seal` and `hpke_setup_sender_and_export` use hpke-rs's own ChaCha20, seeded from the OS (`SysRng`). HPKE encapsulation (Welcome, UpdatePath) therefore never sees the injected RNG. That is fine in production, but MLS output is not replayable from a seed. `RustCrypto`'s internal RNG feeds only `signature_key_gen`, which OpenMLS core never calls.
- The device key is the leaf signer: implement `Signer` on the device-key wrapper. Ed25519 signing is deterministic, so no RNG is involved.

## Storage over our own transaction (yes, it works)

- The trait is `StorageProvider<1>` (`CURRENT_VERSION`): about 53 synchronous `&self` methods (write_*, getters, delete_*, list append/remove), generic over serde `Serialize`/`DeserializeOwned` keys and values, plus `type Error: std::error::Error`. Every method reduces to get/put/delete on bytes. `probe/src/storage.rs` (about 260 lines, mirroring `openmls_memory_storage`'s label+key layout with serde_json values) implements it over:

```rust
pub trait MlsKv { fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, KvError>; fn put(&self, k: &[u8], v: &[u8]) -> Result<(), KvError>; fn delete(&self, k: &[u8]) -> Result<(), KvError>; }
```

`rtk-mls` should own this trait and the impl, and `rtk-sdk` implements `MlsKv` over the endpoint-store transaction. The probe's `SqlKv(&tx)` uses one table, `mls_kv(k BLOB PRIMARY KEY, v BLOB) WITHOUT ROWID`.
- **Reload rule (verified):** the in-memory `MlsGroup` mutates even when storage does not commit. After a rollback, or after any error from `process_message` and friends, discard the group and reload it with `MlsGroup::load(&storage, &group_id)`. Without the reload, a tampered copy that failed to decrypt made the genuine message fail with `SecretReuseError`; with the reload it decrypts.
- To reject a commit: drop the `StagedCommit`, roll back, reload. If the transaction is committed instead, re-processing that commit gives `SecretReuseError`. Per spec the space goes `contradicted` anyway.
- `ProcessedWelcome::new_from_welcome` deletes the consumed (non-last-resort) KeyPackage, so run it inside the same transaction.
- Values are serde_json of OpenMLS internals, and the storage format changed between 0.8 and 0.9 (there is a `0-8-1-storage-format` feature). Treat an `openmls` bump as a storage migration. MLS state is never restored from backups anyway (spec 02 #74).
- The SDK prepares independent application openings on the compute pool (§15.1). `opening.rs` captures one group's provider reads and buffers its writes. The delivery transaction compares the exact item and every input, including absent keys, before installing the writes inside the MLS savepoint. A mismatch, an extra key or a failed opening takes the ordinary transactional path. Membership processing stays in that transaction.

## Group, GroupContext extension, RequiredCapabilities

```rust
const RTK_REQS: u16 = 0xF0A1; // RFC 9420 private use (0xF000–0xFFFF), not a GREASE value
let gce = Extensions::from_vec(vec![
    Extension::Unknown(RTK_REQS, UnknownExtension(rce_bytes)),
    Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(&[ExtensionType::Unknown(RTK_REQS)], &[], &[CredentialType::Basic])),
])?;
let caps = Capabilities::builder().ciphersuites(vec![cs]).extensions(vec![ExtensionType::Unknown(RTK_REQS)]).build();
let group = MlsGroup::builder().with_group_id(GroupId::from_slice(space_id)).ciphersuite(cs)
    .with_capabilities(caps).with_group_context_extensions(gce).use_ratchet_tree_extension(true)
    .build(&provider, &signer, credential_with_key)?;
```

- Read the extension with `group.extensions().unknown(RTK_REQS)`, `staged_commit.group_context().extensions()…`, or `staged_welcome.group_context()…`. Encode the payload in RCE. If profile and witness set should be separate extensions, give each its own private-use type and list it in both the capabilities and RequiredCapabilities.
- OpenMLS enforces the following: adding a KeyPackage whose leaf lacks the capability fails with `AddMembersError::CreateCommitError(ProposalValidationError(InsufficientCapabilities))`, and the Welcome is checked against the joiner's own KeyPackage. It does **not** check the creator's own leaf: creating the group without the capability succeeded. Build `Capabilities` in exactly one function and use it for both groups and KeyPackages.
- To change requirements, call `group.update_group_context_extensions(&p, exts, &signer)`. It **replaces the whole list**, so include `RequiredCapabilities` again (verified: the receiver sees the new value). Downgrade protection is our job: compare `staged.group_context().extensions()` with the current extensions before merging.

## KeyPackages and lifetimes

```rust
let kpb = KeyPackage::builder().key_package_lifetime(Lifetime::init(now - 60, now + ttl))
    .leaf_node_capabilities(caps).build(cs, &provider, &signer, cred)?;           // private parts written to storage
let wire = MlsMessageOut::from(kpb.key_package().clone()).to_bytes()?;
// inviter: MlsMessageIn::tls_deserialize_exact(b)?.extract() == MlsMessageBodyIn::KeyPackage(kpi); kpi.validate(crypto, ProtocolVersion::Mls10)?
let kp_ref = kp.hash_ref(crypto)?;                                                 // 32 bytes; the join-consent `key_package_ref`
```

- **Pitfall:** `Lifetime::new`/`Default` and the plain calls (`validate`, `process_message`, `add_members`, `swap_members`) use `SystemTime::now()`, not the injected `Clock`. Create lifetimes with `Lifetime::init` from `clock.now()`. Since 0.10 the checks take `LeafNodeLifetimePolicy::VerifyAt(seconds)`: `KeyPackageIn::validate_with_lifetime_policy`, `MlsGroup::process_message_with_lifetime_policy` and `commit_builder().leaf_node_lifetime_policy(..)`. `rtk-mls` always passes `Validation::now`, which is the time the broker sequenced an item when a member reads it, so a member that was away for longer than a KeyPackage lasts still follows the Adds it missed. The default lifetime is 12 weeks, and `mark_as_last_resort()` keeps a KeyPackage from being consumed.

## Add and Welcome (consent-gated)

- `group.add_members(&p, &signer, &[kp]) -> (commit, welcome, Option<GroupInfo>)` creates the Welcome **immediately**, so expose it only behind `VerifiedJoinConsent`. The group stays at the old epoch with a pending commit: call `merge_pending_commit(&p)` after the broker sequences it, or `clear_pending_commit(storage)` if the broker rejects it.
- The returned `GroupInfo` carries `ExternalPub` (verified). Never publish it.
- Invitee: re-check the consent manifest **before** touching any Welcome API, because `new_from_welcome` already decrypts the group secrets. Then: `ProcessedWelcome::new_from_welcome(&p, &MlsGroupJoinConfig::builder().use_ratchet_tree_extension(true).build(), welcome)?` → `.into_staged_welcome(&p, None)?` → inspect `group_context()`, `members()` and `welcome_sender()` → `.into_group(&p)?`.

## process → StagedCommit → Ratatoskr checks → merge

```rust
let processed = group.process_message(&p, mls_message_in.try_into_protocol_message()?)?;
let Sender::Member(committer) = processed.sender() else { /* NewMemberCommit = external commit: reject */ };
let header = processed.aad();
match processed.into_content() {
    ProcessedMessageContent::StagedCommitMessage(sc) => {
        // sc.add_proposals() / remove_proposals() (LeafNodeIndex → group.member(idx) before merge) / update_proposals()
        // sc.queued_proposals(), sc.update_path_leaf_node(), sc.credentials_to_verify(), sc.group_context(), sc.self_removed(), sc.epoch()
        group.merge_staged_commit(&p, *sc)?;
    }
    ProcessedMessageContent::ApplicationMessage(m) => m.into_bytes(),
    _ => /* proposals: store_pending_proposal only if allowed; else reject */,
}
```

- OpenMLS never validates credentials: it only checks that signatures match the leaf key. Check (a), the device certificate chain **and** the certificate key equal to the leaf `signature_key`, for every `credentials_to_verify()` (adds, updates, path leaf) and every `StagedWelcome::members()`. Credential: `BasicCredential::new(rce(device_cert)).into()` with `signature_key` = the device Ed25519 public key.

## Header as AAD, epochs, exporter, remove, self-update

- `group.set_aad(rce(header)); group.create_message(&p, &signer, body)?`. The AAD applies to the next outgoing message only and is cleared afterwards (verified); commit paths call `reset_aad()` too. Receivers read `processed.aad()`. The broker can read it without keys: `MlsMessageIn::extract()` gives `PrivateMessage(pm)`, then `pm.aad()`. Tampering yields `ValidationError(UnableToDecrypt(AeadError))` (verified).
- The default `max_past_epochs` is 0. An app message from epoch N processed after merging N+1 fails with `UnableToDecrypt(SecretTreeError(TooDistantInThePast))` (verified). Simplest fix: the broker refuses sends whose `ProtocolMessage::epoch()` is not the space's current epoch, and the sender re-encrypts.
- The default wire format is `PURE_CIPHERTEXT`, so commits are encrypted and the broker cannot see who was removed. If the broker must know that a Remove landed, carry that in the signed header (AAD).
- `group.epoch().as_u64()`. `group.export_secret(crypto, "label", ctx, len)?` gives equal values across members in each epoch and a new value after every commit (verified). `StagedCommit::export_secret` gives the next epoch's value before merge. `group.epoch_authenticator()` (32 bytes) serves verification comparison.
- `group.remove_members(&p, &signer, &[leaf_index])` takes an index from `group.members().find(..).index`. The removed member's `process_message` shows `self_removed()`; after merge, `is_active() == false` and sending fails with `GroupStateError(UseAfterEviction)`.
- Scheduled PCS update: `group.self_update(&p, &signer, LeafNodeParameters::default())?.into_commit()`, then `merge_pending_commit`.
- External commits: never publish a GroupInfo, never call `join_by_external_commit`, and reject `Sender::NewMemberCommit`. Safe rejoin is Remove + Add by an `invite` holder.

## Ciphersuites

- In the default build `RustCrypto` supports 0x0001, 0x0003 and 0x0002 (P-256). The `standard` profile maps to 0x0001/0x0003.
- With the PQ features enabled on traits and rust_crypto, it adds the hybrids, including `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (0x004F: X-Wing KEM, Ed25519 signatures). The full scenario passes on it. KeyPackage size is 2663 B and Welcome size 5487 B, against 293/843 B classically. The enum's `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` (0x004D) is **not** supported by `RustCrypto`. The code points are provisional ("TBD") values from an IETF draft.
- **Honest fallback:** these suites fail the PRD's "approved" test: no published spec, no interop with an independent implementation, no §22.4 review record. In this build `long-term-confidential` must return `unsupported-requirement`. If wanted, compile the suite behind a non-default feature for interop work only, never selectable by the profile. The same applies to X-Wing HPKE for custodian envelopes (`hpke-rs` `KemAlgorithm::XWingDraft06`, present via `experimental`), which means S2 is refused in such spaces.

## Errors

Every public call returns its own enum, most of them generic over the storage error: `NewGroupError`, `AddMembersError`, `RemoveMembersError`, `SelfUpdateError`, `CreateGroupContextExtProposalError`, `ProcessMessageError`, `MergeCommitError`, `MergePendingCommitError`, `WelcomeError`, `KeyPackageNewError`, `KeyPackageVerifyError`, `CreateMessageError`, `ExportSecretError`. They are not `#[non_exhaustive]`, but match with wildcard arms anyway. `LibraryError` means an OpenMLS bug, so map it to an internal outcome. Map everything to `Outcome` in one function in `rtk-mls`. Leaves observed: `InsufficientCapabilities`, `LifetimeError::Expired`, `UnableToDecrypt(AeadError)`, `SecretReuseError`, `TooDistantInThePast`, `UseAfterEviction`.

## What the PRD needs that OpenMLS 0.9 cannot do

1. **MLS reinitialization** (spec 05 §3.3) has no public API: `ReInitProposal` fields are `pub(crate)` and there is a "TODO #751". Fallback: a profile change creates a new group (new GroupId, new profile), sends Welcomes to the current members, posts a signed link control message in the old group, then retires the old group. Every member can see it, but no resumption-PSK binding is possible.
2. **Approved hybrid PQ suite:** none exists, so `unsupported-requirement` (above).
3. **Full RNG injection:** HPKE encapsulation uses OS entropy. Accept it; tier-2 MLS is not in the harness's deterministic domain.
4. **Clock injection:** possible since 0.10 with `LeafNodeLifetimePolicy::VerifyAt` (above).
5. **Credential/AS validation, consent gating, downgrade checks, external-commit refusal:** all ours (OpenMLS treats credentials as opaque).
6. **Thread use:** OpenMLS runs UpdatePath work on rayon's global pool, not on `ComputePool`. If that needs bounding, cap it once at process start (`RAYON_NUM_THREADS` or `rayon::ThreadPoolBuilder::build_global`).
