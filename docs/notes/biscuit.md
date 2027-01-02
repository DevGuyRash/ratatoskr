# Biscuit integration for rtk-policy

The workspace now uses `biscuit-auth` 7 with all default features off. See [the dependency record](../DEPENDENCIES.md#biscuit-auth) and [the policy implementation](../../crates/rtk-policy/src/token.rs). Version 7 removed `KeyPair`. Use `PrivateKey` and the injected next key with `build_with_key_pair` and `append_third_party_with_key`. The SDK requests sealed transport bytes from the policy crate. Each claim query and the final authorization have a separate limit of 1,000 matching steps, enough to visit a full fact set. Holder discovery cannot consume the final check’s allowance.

## Historical probe for version 6

The following results and snippets apply to the original probe only.

Scope: the rtk-policy capability-token wrapper (ARCHITECTURE §2 `rtk-policy`, §3.1 rule 5). It covers spec 02 §2.18/§6.10 (135–146), spec 10 §2.1, spec 12 §3.1, spec 06 §2.5 and 07 §2.1/§11 item 6 (use policies), and spec 11 §935 (link-ticket ceiling). Every claim below is asserted by the probe at `scratchpad/probes/biscuit/src/main.rs` (`cargo run` prints `ALL PROBES PASSED`; clippy is clean). The probe ran on rustc 1.98.1.

## Dependency

```toml
biscuit-auth = { version = "6.0.0", default-features = false, features = ["datalog-macro"] }
```

- 6.0.0 is the latest release on crates.io (as of 2026-10-06). It is Apache-2.0, and so are `biscuit-parser` 0.2 and `biscuit-quote` 0.3.
- **`default-features = false` alone does not compile.** `builder::ToAnyParam` is gated behind `datalog-macro`, but non-macro modules import it, which gives E0432. So `datalog-macro` is effectively mandatory. `pem` and `regex-full` can stay off: `.matches()` still works without `regex-full`.
- It uses `rand_core` 0.6 and `ed25519-dalek` 2, the same as the workspace, so the workspace `ChaCha20Rng` and `rtk-crypto`'s `CryptoRngCore` plug in directly.
- I ran `cargo deny` with the repo's `deny.toml` against the probe. Licenses, bans and sources pass, with only duplicate-version warnings (sha2 0.9 alongside 0.10, digest, der, pkcs8, spki, block-buffer, syn). **Advisories FAIL** on RUSTSEC-2026-0173: `proc-macro-error2` is unmaintained. It comes in via `biscuit-quote`, a compile-time proc-macro that the mandatory feature pulls in, and no newer biscuit-auth exists. The honest fix is an `ignore` entry with that reason in `deny.toml`, recorded in `docs/DEPENDENCIES.md`; that is a policy call for whoever adds the dependency.
- Attack surface for `DEPENDENCIES.md`: the crate also compiles P-256 (`p256`/`ecdsa`) even if you only use Ed25519. It also brings in `prost` 0.10 (protobuf), `nom` 7 (the Datalog parser), `regex`, `time` and `serde_json`.

## API to use (all injected; none of these read the clock or OS RNG)

| Need | Call |
|---|---|
| Root key from KeyStore bytes | `KeyPair::from(&PrivateKey::from_bytes(&b, Algorithm::Ed25519)?)` |
| Mint | `Biscuit::builder().code_with_params(src, params, HashMap::new())?.build_with_rng(&root, SymbolTable::default(), &mut rng)` |
| Attenuate | `tok.append_with_keypair(&KeyPair::new_with_rng(Algorithm::Ed25519, &mut rng), block)` |
| Third-party block | `tok.third_party_request()?` (serializable) → `req.create_block(&signer_private, block)?` → `tok.append_third_party_with_keypair(signer_pub, tp, KeyPair::new_with_rng(..))` |
| Serialize / parse+verify | `to_vec()` / `to_base64()` (URL-safe); `Biscuit::from(bytes, root_pub)`. Key rotation: `.root_key_id(n)` at mint, then pass a closure `\|id: Option<u32>\| -> Result<PublicKey, error::Format>` as the provider |
| Seal | `tok.seal()?` |
| Revocation IDs | `tok.revocation_identifiers()` returns one 64-byte Ed25519 signature per block, authority first |
| Authorize | `AuthorizerBuilder::new().code_with_params(..)?.set_limits(L).build(&tok)?.authorize()`. It returns `Ok(policy_index)` or `Err(error::Token::FailedLogic(Unauthorized{..} \| NoMatchingPolicy{..}))` |

Passing `rtk-crypto`'s `&mut dyn CryptoRngCore`: `build_with_rng<R>` needs a `Sized` R, so pass `&mut &mut *rng`. `&mut dyn CryptoRngCore` satisfies `RngCore + CryptoRng`.

Minting and expiry, as probed:

```rust
// mint (issuer side)
Biscuit::builder().code_with_params(r#"
    right("send"); holder({holder}); issued_at({iat}); expires({exp});
    check if time($t), expires($e), $t <= $e;"#,
    params(&[("holder", Term::Bytes(k)), ("iat", Term::Date(iat_s)), ("exp", Term::Date(exp_s))]),
    HashMap::new())?
  .build_with_rng(&root, SymbolTable::default(), &mut &mut *rng)?;
// authorize (same function at broker and endpoint)
AuthorizerBuilder::new().code_with_params(r#"
    time({now}); operation({op});
    allow if operation($op), right($op);"#,
    params(&[("now", Term::Date(now_ms / 1000)), ("op", Term::Str(op.into()))]), HashMap::new())?
  .set_limits(RunLimits { max_facts: 1000, max_iterations: 100, max_time: NO_DEADLINE })
  .build(&token)?.authorize()
```

Probe result: with `exp` fixed, `now = exp - 10` gives `Ok(0)`. `now = exp + 1` gives `Unauthorized { checks: [Block{block_id:0, check_id:0}] }`. `now == exp` is allowed (`<=`). The snippet's `expires($e)` form behaves the same: allowed at `exp`, denied at `exp + 1`, even with a forged later `expires` appended (probe s7d). The `authorizer!`/`block!` macros also work, taking `{SystemTime}` parameters built as `UNIX_EPOCH + Duration::from_secs(s)`, which builds a value without reading a clock. Either form is fine. The macros check constant Datalog at compile time.

## RunLimits and determinism (the max_time question)

- **Yes, max_time can be made effectively unbounded, but not with `Duration::MAX`.** The crate computes `Instant::now() + max_time`, which panics on overflow (probe: `time.rs:83` unwrap on `None`). Use a large finite constant: `const NO_DEADLINE: Duration = Duration::from_secs(100 * 365 * 24 * 3600);`.
- With that constant, only `max_facts` and `max_iterations` can stop evaluation: `TooManyFacts` (1600 derived facts against a 1000 cap) and `TooManyIterations` (a 29-step chain against cap 10; it passes with 100). 50 repeated runs gave one identical outcome.
- The crate still reads the monotonic `Instant` internally; nothing can switch that off. With a 100-year deadline it cannot change a decision.
- `RunLimits::default()` is 1000 facts, 100 iterations and **1 ms**, and is used whenever you don't call `set_limits`, including `Biscuit::authorizer()`. That turns decisions into load-dependent `Timeout`s, so always call `set_limits`. Keep 1000/100 as starting values and register them in the `rtk-types` bounds registry.
- `Authorizer::query` returns results in HashSet order: 20 authorizers gave 20 different orders. Sort them or collect into a `BTreeSet` before any decision or trace record. Map every `Err` to an `Outcome` without depending on its detail text.

## Avoid (wall clock or OS RNG inside the crate)

`AuthorizerBuilder::time()` (reads `SystemTime::now`), `Biscuit::append`, `append_third_party`, `BiscuitBuilder::build`/`build_with_symbols`, and `KeyPair::new()` (all use `OsRng`). Also avoid `builder_ext` helpers fed `SystemTime::now()`. A `clippy.toml` `disallowed-methods` list for these five is a cheap guard.

## Verified properties the wrapper can rely on

- **Attenuation only narrows.** Facts in appended blocks, including third-party blocks signed by the holder, are invisible to authorizer policies under the default scope (authority + authorizer). An appended `right("wake")` gives `NoMatchingPolicy`. Every block's checks must pass, so an appended `check if operation("read")` or a tighter expiry narrows the token. Spec 07 §11 item 6's "subset checker" is therefore unnecessary for evaluation; the engine already enforces it.
- **Ceiling as deny-list** (spec 11): `reject if operation($o), ["wake","admin","declassify"].contains($o);` in the ticket's block denies even when the authorizer says `allow if true`.
- **Revocation IDs.** The parent's IDs are an exact prefix of every descendant's IDs, so revoking an ancestor ID revokes all descendants. Check `ids.iter().any(|i| revoked.contains(i))` before `authorize`. Sealing keeps the IDs unchanged.
- **Sealing.** On a sealed token, `append`/`append_with_keypair` return `error::Token::AlreadySealed`, not `AppendOnSealed`, and the Display text misleadingly reads "tried to seal an already sealed token". `third_party_request()` also errors. A sealed token round-trips, verifies and authorizes.
- **Reproducibility.** The same seed and inputs give byte-identical tokens and revocation IDs, because Ed25519 signing is deterministic.
- **Verification errors.** A wrong root key gives `Format(Signature(InvalidSignature(..)))`. Garbage input gives `Format(DeserializationError(..))`.
- **Lifetime bound at every boundary** (spec 02 #146). Put `issued_at`/`expires` facts in the authority block. The wrapper reads them back with `authz.query("x($i,$e) <- issued_at($i), expires($e)")` as `(SystemTime, SystemTime)` and compares the difference to the per-right maximum. A forged `expires` in an appended block is not visible to that query.

## What the PRD needs that the crate does not do, and the honest fallback

1. **Holder binding to a session key** (02 §2.18, 12 §3.1). Biscuit is a bearer token with no PoP. The binding is Datalog over an authorizer-supplied, PoP-verified session key. A token is never usable by a second key unless something authorizes it, because a block's checks can only narrow.
   - Rebinding to a target holder offline cannot be expressed in Datalog. `trusting` scopes name only static public keys, never a key held in a fact.
   - Fallback (probed): the current holder signs a third-party block containing `delegate_to(K')`. The wrapper computes the holder set as a fixed point: start from the authority's `holder(K)`, then each round queries `h($k) <- delegate_to($k) trusting {k0},{k1},…` with `Rule::set_scope` over the keys proven so far, for at most `block_count()` rounds. It then requires the session key to be in the set.
   - Probe result: a k1-signed rebinding gives {k1, k2}, and an attacker-signed block gives {k1} only.
   - If offline rebinding is dropped, the whole mechanism is one query, `holder($k)`. The alternative to the walk is re-minting by the issuer, which is online.
2. **Signing needs the private key in process.** Mint, `seal` and `create_block` take a biscuit `KeyPair`/`PrivateKey`; there is no external-signer trait. They must therefore run inside the component that holds the key (the KeyStore/custodian side under §3.1 rule 4), never behind a `SecretHandle`.
3. **No input size cap.** `Biscuit::from` decodes protobuf with no limit, so the wrapper must cap the byte length first (rule 8) and needs a bound in the registry. Tokens in the probe were about 270 B.
4. **No state.** Use counts, budgets, rates, `once` redemption, revocation lists and their freshness (`policy-input-stale`), the replay cache, issuer/audience matching and the "stricter of broker/endpoint" rule all sit in the wrapper or the store. Issuer and audience are just authority facts plus an authorizer check such as `check if audience({me})`.
5. **Time is in whole seconds.** `Term::Date(u64)` is seconds since the Unix epoch, so convert `Timestamp` ms with `/ 1000` (floor).

## Admission tickets (§13.5)

Checked 2026-12-30 against the [biscuit-auth 7.0.0 source and API comments](https://docs.rs/crate/biscuit-auth/7.0.0/source/src/token/mod.rs) in the locked source distribution, including the block and authorizer builders. The issuer creates one root per link and pins its public key in the signed creation record. The encrypted box holds the appendable ticket. Only a sealed two-block presentation leaves the endpoint. The authority block fixes the issuing principal, link audience and exact millisecond deadline. The second block binds the digest of the device-signed redemption and claim. The verifier queries all blocks only for that binding and checks the authority separately. The reservation transaction enforces expiry and the existing consumed enrollment recovery rule. The ticket grants no general operation rights.
