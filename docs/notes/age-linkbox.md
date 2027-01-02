# age for link boxes (spec 11 §2.10, PRD §13.4–13.10)

The probe below describes earlier releases. See [the dependency record](../DEPENDENCIES.md) for current versions and integration decisions.

Every claim below was compiled and run unless it is marked *(source)*. Probes:

- `probes/age-linkbox/`: age 0.11.5. `src/main.rs`, recorded run in `probe-output.txt`, the R2 opener `r2-open-l2.sh`, and the repo's `deny.toml`.
- `probes/age-linkbox-012/`: the same code on age 0.12.1. The only change is the bech32 0.11 call.

Both paths are under `/tmp/claude-1000/-home-rashino-repos-ratatoskr/3b99c5cb-af17-4e4e-a29d-229e4c1103dd/scratchpad/`.

## 1. Version, features, license

- The advice after the probe, not what is in use: the workspace has `age` 0.11, and `Cargo.toml` and [DEPENDENCIES](../DEPENDENCIES.md) say why. **Use `age = { version = "0.12", default-features = false, features = ["armor"] }`**, together with `bech32 = "0.11"` (see §3).
  - With the current pin (`age = "0.11"`, which resolves to 0.11.5), adding `age` to `rtk-links` makes `cargo deny check advisories` fail on **RUSTSEC-2026-0173**. That advisory is `proc-macro-error2` being unmaintained, pulled in through `i18n-embed-fl 0.9` as a build-time proc-macro.
  - I checked this on a scratch copy of the repo: advisories pass today, fail once 0.11 is added, and pass again with 0.12.1. ARCHITECTURE §3.1 rule 9 requires `cargo deny check` to pass.
  - Every age API used below compiles and behaves the same on 0.11.5 and 0.12.1.
  - If the workspace stays on 0.11, keep `bech32 = "0.9"` and add a justified `ignore` for RUSTSEC-2026-0173.
- **Licenses:** `age` is MIT OR Apache-2.0. `cargo deny check licenses` passes with the repo's `deny.toml` on both versions. MSRV is 1.65 (0.11) or 1.74 (0.12), both below the toolchain's 1.98.
- **Features:** `default = []`.
  - `armor` adds no dependencies.
  - Do not enable `async` (it uses futures-io), `plugin`, `ssh` or `cli-common`.
- **Dependency footprint:**
  - Always pulled in: `i18n-embed` with fluent and rust-embed (for localized error strings), plus `nom`, `cookie-factory` and `scrypt`. The `rtk-links` tree is about 180 crates.
  - The RustCrypto generation differs from the workspace: age uses `hmac 0.12` and `sha2 0.10`, the workspace pins 0.13 and 0.11. This produces duplicate-version warnings only.
  - `chacha20poly1305 0.10` and `x25519-dalek 2` are shared with the workspace.

## 2. L1 box: identity layer only

```rust
let frag = age::x25519::Identity::generate();                        // OsRng inside age
let frag_str = frag.to_string();          // SecretString "AGE-SECRET-KEY-1…", 74 chars, URL-fragment-safe
let boxed = age::encrypt(&frag.to_public(), &container)?;            // Vec<u8>, binary
let id: age::x25519::Identity = frag_str.expose_secret().parse()?;   // reader side
let container = age::decrypt(&id, &boxed)?;          // handles armored or binary input (armor feature)
```

- **Overhead:** about 220–300 bytes of header (it includes a random "grease" stanza), a 16-byte nonce, and 16 bytes per 64 KiB chunk. A 200,000-byte container became about 200,300 bytes.
- **R2 interop is verified:** Go `age` 1.3.2 decrypts it with `age -d -i key.txt`.
- **No sender authentication:** anyone holding the fragment can mint a valid box. That is why the provenance record exists (§5).

## 3. L2 box and the §3.9 conflict

**The conflict.**

- age's only passphrase mode is the `scrypt` stanza (`age::scrypt::{Recipient, Identity}`, with N = 2^log_n, r = 8, p = 1).
- Several PRD requirements name Argon2id for this layer instead:
  - §3.9 (spec 01 §5.1) sets "Argon2id cost for passphrase wraps: 256 MiB, 3 passes; bound ≥ 64 MiB and ≥ 3 passes" and cites §13.4.
  - §22.3 adopts Argon2id for password hashing.
  - §4.11 lists "the L2 link factor" as a passphrase use.
  - AT-42 requires 63 MiB or 2 passes to fail with `bound-violated`.
  - T-BOX-3 says guesses are limited by Argon2id cost.
- An scrypt stanza cannot carry or satisfy those parameters.

**PRD-faithful resolution: keep both layers as standard age X25519 files, and derive the inner key with Argon2id.**

```
box   = age_x25519(fragment_recipient)( line || inner )
line  = "rtk-linkbox-pw/1 argon2id m=<KiB> t=<passes> p=<lanes> s=<32 hex salt>\n"
inner = age_x25519( pub(sk) )( container ),   sk = Argon2id_v0x13(passphrase, salt16, m, t, p, len 32)
```

What this satisfies:

- §3.9, §22.3 and AT-42: the parameters are Argon2id parameters and are checked against the bounds.
- §13.4 composition: the passphrase layer is inside the identity layer. The salt and parameters are only readable after the fragment layer opens, so a host without the fragment cannot test guesses.
- T-BOX-4: the decryptor's maximum work factor is a plain comparison done before any hashing.

The code. It lives in `rtk-links` and should call `rtk-crypto`'s Argon2id wrapper.

```rust
// Must be fallible: on open, (m, t, p) come from the box. m < 8p, t = 0 and p = 0 are argon2::Error.
// With expect() a hostile line panics (verified).
fn derive_identity(pass: &SecretString, k: &Kdf) -> Result<age::x25519::Identity, argon2::Error> {
    let mut sk = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(k.m_kib, k.t, k.p, Some(32))?)
        .hash_password_into(pass.expose_secret().as_bytes(), &k.salt, &mut *sk)?;
    // age (0.11 and 0.12) has no from-bytes constructor for x25519::Identity (source) -> bech32 string.
    let s = Zeroizing::new(bech32::encode::<Bech32>(Hrp::parse("age-secret-key-").unwrap(), &sk[..])
        .unwrap().to_uppercase());                       // bech32 0.11 (age 0.12)
    // bech32 0.9 (age 0.11): bech32::encode("age-secret-key-", sk.to_base32(), Variant::Bech32)
    Ok(s.parse().expect("valid encoding"))
}
// seal: mid = line || age::encrypt(&derive_identity(pass,&k)?.to_public(), container)?;  box = age::encrypt(&frag_rcpt, &mid)?
// open: header check; mid = age::decrypt(&frag_id, box)?; parse line (<= 256 B); over cap -> refuse;
//       header check on &mid[nl+1..]; age::decrypt(&derive_identity(pass,&k)?, &mid[nl+1..])
```

- **Creation:** use p = 1 and a 16-byte salt from the injected RNG. Enforce the §3.9 floor yourself. `argon2::Params` accepts 63 MiB and 2 passes without complaint (verified), so `bound-violated:<parameter>` has to come from Ratatoskr's own check.
- **Opening:** refuse when m, t or p exceeds the decryptor cap. The PRD fixes no value; the probe used 4× the default for m and t and p ≤ 4. A 4 GiB claim was refused in about 0.15 ms.
- **Measured cost on this machine:** 256 MiB with 3 passes took about 0.6–0.75 s per seal or open.
- **Errors:**
  - A wrong passphrase gives `NoMatchingKeys` at the inner layer.
  - A wrong fragment key gives `NoMatchingKeys` at the outer layer.
- **R2 (verified):**
  - `r2-open-l2.sh` opens the inner layer with `openssl kdf … ARGON2ID` (needs OpenSSL ≥ 3.2), about 15 lines of stdlib-Python bech32, and stock `age -d -i`. `openssl` takes `memcost` in KiB, and its output matched the crate's.
  - This is the "documented format, a few lines" that §17.4 asks for.
  - Caveat for R2 documentation: the passphrase ends up in openssl's argv.
- **Why the scrypt route has no R2 advantage for agents:** Go `age` 1.3.2 refuses passphrase decryption without a TTY ("standard input is not a terminal"; verified). Through a pty it does refuse a hostile log_n of 30.

**Alternative, not PRD-faithful: an age scrypt inner layer.** Adopting it needs a PRD change to §3.9 and §22.3, not an implementation decision.

```rust
let mut r = age::scrypt::Recipient::new(pass.clone()); r.set_work_factor(18);    // 256 MiB; 16 = 64 MiB
let mut i = age::scrypt::Identity::new(pass);          i.set_max_work_factor(18);
```

Pitfalls of this route:

- `new()` runs a timing benchmark (about 2–8 ms) and picks a machine-dependent work factor.
- The default maximum is the measured target plus 4. Here the target was 19–20, so the default maximum was 23–24, which means 8–16 GiB of memory. Always set the maximum explicitly.
- `set_work_factor` asserts `0 < log_n < 64`, so it panics outside that range.
- An scrypt stanza cannot be mixed with other recipients (`EncryptError::MixedRecipientAndPassphrase`).
- A hostile log_n of 30 is refused with `ExcessiveWork` in about 2 ms, before any scrypt or MAC work.

Either way, record the chosen composition at the §22.3 review gate. Its status stays `unreviewed` until then.

## 4. Untrusted input: limits and errors

**Cap the ciphertext, never the plaintext.**

- Hold boxes in memory under a byte cap (`rtk-net` caps the fetch).
- If you do stream, wrap the *input* in `.take(MAX)`. A cut-off box then fails with `Io(InvalidData)`.
- `.take()` on the *plaintext* `StreamReader` silently truncates and skips authentication of the last chunk (verified).

**Cap the header separately. This is mandatory.**

- age's header parser has no size limit and is **quadratic**. Measured on 0.11 and 0.12:

  | Header size | `Decryptor::new_buffered` | `Decryptor::new` (unbuffered) |
  |---|---|---|
  | 98 KB | 0.2 s | 10 s |
  | 196 KB | 0.8 s | 40 s |
  | 392 KB | 3.3–3.9 s | 170–190 s |

- A box made of stanzas could therefore pin a core for a long time.
- Real link-box headers are 224–282 bytes. Before age sees any bytes, require `b.starts_with(b"age-encryption.org/v1\n")` and `"\n--- "` within the first 4 KiB, for both the outer and the inner file.
- Never use the unbuffered `Decryptor::new`.
- Armored input has to be de-armored into a bounded `Vec` before this check (`ArmoredReader` was verified to yield the identical binary, and to pass binary through unchanged).

**`DecryptError` cases observed:**

| Input | Error |
|---|---|
| random bytes | `InvalidHeader` |
| empty input, or `…/v2` magic | `Io(UnexpectedEof)` |
| header byte edited | `InvalidMac` |
| X25519 stanza edited, or wrong key | `NoMatchingKeys` |
| payload bit flip, trailing bytes, or truncation by 1 byte | `Io(InvalidData "decryption error")` |
| truncation at a chunk boundary | `Io(UnexpectedEof "age file is truncated")` |
| scrypt with wrong passphrase | `DecryptionFailed` |
| scrypt over the cap | `ExcessiveWork{required,target}` |

How to use the errors:

- Map them to `Outcome` with a wildcard arm. The `plugin` feature adds variants, and the enum is not `#[non_exhaustive]` *(source)*.
- Never surface age's `Display` text. It is Fluent-localized, contains Unicode isolation marks, and `ExcessiveWork` prints nonsense such as "⁨1073741824⁩ seconds".
- A plain age payload yields plaintext before the stream is fully authenticated. Act on the container (provenance, then content) only after `read_to_end` succeeds. The in-memory `age::decrypt` does this for you.

## 5. What age does not provide, and the fallback

| Need | age | Fallback |
|---|---|---|
| Argon2id passphrase layer | none | §3: Argon2id-derived X25519 identity |
| Size or header limits | none | §4 caps applied by Ratatoskr |
| Provenance or sender authentication | none | signed record (rtk-crypto Ed25519 over RCE) inside the container |
| Injected RNG | uses OsRng internally (file key, nonce, ephemeral key, grease) *(source)* | keep age calls in the `rtk-links` driver, not the sans-I/O machine; test with round-trips and committed decrypt vectors |
| tokio async | futures-io only *(source)* | run age and Argon2id on `rtk_crypto::ComputePool` or a blocking pool |

## 6. Streaming and armor (verified, rarely needed)

- **Nested streaming:**

  ```rust
  let mut o = Encryptor::with_recipients(iter::once(&frag_rcpt as &dyn age::Recipient))?.wrap_output(out)?;
  o.write_all(line)?;
  let mut i = Encryptor::with_recipients(iter::once(&inner_rcpt as &dyn age::Recipient))?.wrap_output(o)?;
  i.write_all(container)?;
  i.finish()?.finish()?;
  ```

  `finish()` writes the final chunk and is required. The inner one returns the outer writer.
- **Nested read:**

  ```rust
  let mid = BufReader::new(Decryptor::new_buffered(r)?.decrypt(iter::once(&id as &dyn age::Identity))?);
  // read the line through (&mut mid).take(256)
  Decryptor::new_buffered(mid)?.decrypt(…)
  ```

- **Interop:** the streaming and in-memory forms read each other's output (verified).
- **Armor:** `ArmoredWriter::wrap_output(w, Format::AsciiArmor)` and `ArmoredReader::new(r)`, which auto-detects armored versus binary.
  - Serve binary; armor adds about 36%.
  - Accept armored input for drop-box deposits made with `age -a`.
- **Secrets:** use `age::secrecy` (re-exported) for `SecretString` rather than a separate `secrecy` dependency. `x25519::Identity` has no `Debug`.
- **Residual:** bech32 0.9's intermediate `Vec<u5>` is not zeroized.
