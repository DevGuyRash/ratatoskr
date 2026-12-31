# Webhooks: Standard Webhooks, CloudEvents, RFC 9421 (for `rtk-webhooks`)

Scope: spec 13 §2.6–2.13, §4.9 gateway delegates, spec 19 E4, PRD §17.3. Every claim marked "probe" was compiled and run under rustc 1.98.1 in `scratchpad/probes/webhooks` (`cargo run` prints `ALL PASS`). Spec sources: Standard Webhooks spec 1.0.0 (`standard-webhooks/standard-webhooks` `spec/standard-webhooks.md`), CloudEvents 1.0.2 (`spec.md`, `formats/json-format.md`, `bindings/http-protocol-binding.md`), RFC 9421 text from rfc-editor.org.

## Verdict

Adopt **no webhook-specific crate**. All three standards are small enough that first-party code over crates the workspace already declares is shorter than the adapter code a crate would need. It is also the only way to satisfy ARCHITECTURE §3.1 rules 4 and 5 (sealed HMAC secrets, injected `now`).

| Need | Use | Version / features | License |
|---|---|---|---|
| v1 HMAC | `hmac` + `sha2` (already in workspace) | `0.13.0`, `0.11.0` | MIT OR Apache-2.0 |
| v1a, RFC 9421 ed25519 | `ed25519-dalek` (already in workspace) | `2.2.0` | BSD-3-Clause |
| base64 (std, padded) | `data-encoding` (already in workspace), `BASE64` | `2.11.1` | MIT |
| JSON envelopes | `serde` + `serde_json` (already in workspace) | `1` | MIT OR Apache-2.0 |
| RFC 9421 field parsing | **new** `sfv = "0.16"` (default feature `parsed-types`, adds `indexmap`) | `0.16.0`, MSRV 1.95 | MIT OR Apache-2.0 |
| CloudEvents `time` (RFC 3339) | **new direct dep** `time = { version = "0.3", default-features = false, features = ["formatting", "parsing"] }`. It is already in the tree via `rcgen`. Skip it if `rtk-types` formats `Timestamp` itself. | `0.3.55` | MIT OR Apache-2.0 |

Rejected after reading the source:
- **`standardwebhooks` 1.0.1** (MIT, last release 2024-03) supports only `v1`; it has no `v1a` (probe). The published `verify()` reads `OffsetDateTime::now_utc()` and has no injectable `now`. `verify_with_timestamp` exists only on git main, and the probe got a compile error trying to call it. `sign()` rejects non-UTF-8 bodies such as age ciphertext (probe). It also pulls `hmac-sha256` and `base64 0.21` alongside the workspace's RustCrypto stack, and holds the secret in a plain `Box<[u8]>`.
- **`cloudevents-sdk` 0.9.0** is Apache-2.0, but declared only via `license-file`, so crates.io reports "non-standard" and cargo-deny may need a `[[licenses.clarify]]`. It always pulls `chrono`, `uuid`(v4), `url`, `hostname`, `snafu` and `delegate-attr`, and its v1.0 builder defaults `source` to the hostname. The PRD fixes the exact field list, so a serde struct is simpler and easier to audit.
- **`httpsig` 0.0.26** (MIT, pre-1.0, one maintainer) has these problems:
  - It always pulls `ed25519-compact` (a second Ed25519 implementation) plus `p256`, `p384`, `ecdsa`, `rand 0.10`, `pkcs8`/`spki`/`sec1` and `sfv 0.15`.
  - `HttpSignatureParams::try_new` reads `SystemTime::now()` with `unwrap()`, and `verify_signature_headers` checks `expires` against the wall clock (probe: it rejects a valid signature under a `ManualClock`-style time).
  - The core crate does not derive component values from a request. Callers hand-build `"@method": POST` lines anyway, and `httpsig-hyper` does that at the cost of more deps.
  - Probe: its signature base and `Signature-Input` match ours byte-for-byte. It signs with hedged (random-noise) Ed25519, so signature bytes differ, but they verify with our code.
- **`web-bot-auth` 0.7.0** (Apache-2.0, Cloudflare) is a Web Bot Auth profile library (sfv 0.13, regex, time). I only skimmed it; it is not a general fit.
- **`http-signature-normalization`** is AGPL-3.0, which the policy bans.

## 1. Standard Webhooks (spec 1.0.0)

**Headers**, exact lowercase names:
- `webhook-id`: the event ID. It is the same on every retry and is the receiver's idempotency key.
- `webhook-timestamp`: integer Unix seconds of **this attempt**.
- `webhook-signature`: a **space-delimited** list of `<version>,<base64>` entries.

**Signed bytes** are `{webhook-id}.{webhook-timestamp}.{raw body bytes}`. The ID and timestamp must not contain `.`. Ratatoskr's `H(registration ‖ message ref ‖ sink generation)` must therefore be encoded as hex, base32 or base64url, never with `.`, `,` or a space.

| | v1 (`compat-hmac`) | v1a (default) |
|---|---|---|
| Algorithm | HMAC-SHA256 | Ed25519 (64-byte signature) |
| Signature entry | `v1,` + base64(32-byte tag) | `v1a,` + base64(64-byte sig) |
| Key text | `whsec_` + base64(random 24–64 bytes). The HMAC key is the **decoded bytes**. | `whpk_` + base64(32-byte public key). `whsk_` + base64(seed‖pk, 64 bytes) is Svix's layout; the spec does not define the inner layout. |

Base64 is the standard alphabet with padding (`data_encoding::BASE64`).

**Rules for verifying:**
- Check the **raw body before any JSON parsing**.
- Ignore entries with unknown versions. Accept if any entry verifies against a key the receiver **trusts out of band**; never take a key from the request.
- Compare HMAC tags in constant time (`Mac::verify_slice`). Use `verify_strict` for Ed25519.
- **Timestamp tolerance:** the spec says only "some allowable tolerance". Both reference libraries use 300 s in both directions (too old, and too far in the future), and the PRD fixes 5 minutes.
- **Rotation:** sign with the old and new key and send both entries in one header.
- **Deduplication:** a fresh timestamp does not stop somebody from sending a captured request again within its five minutes, and a retry has a fresh timestamp of its own. The sink keeps each `webhook-id` for at least the retry horizon plus the freshness window (24 hours and five minutes, `registration::SINK_KEEPS_IDS`) and acts once per ID. A redriven event comes under its old ID up to seven days after its horizon.
- **Scope:** `webhook-id` belongs to webhook events (ping and egress). A member delivery is transport: each attempt carries the broker's own request proof (PRD §4.9) and no Standard Webhooks header, and the member deduplicates the frames by message ID.
- Svix-powered senders use the same scheme under `svix-id`, `svix-timestamp` and `svix-signature` (verified in svix-server source). The ingest sender profile should name the header set.

Core code (probe `src/sw.rs`, about 80 lines with parsing):
```rust
fn signed_content(id: &str, ts: i64, body: &[u8]) -> Vec<u8> {
    let mut v = format!("{id}.{ts}.").into_bytes(); v.extend_from_slice(body); v
}
// v1  (only inside the custodian's webhook-signing / verify-mac adapter; see §4)
let mut mac = Hmac::<Sha256>::new_from_slice(secret)?; mac.update(&content);
format!("v1,{}", BASE64.encode(&mac.finalize().into_bytes()));        // sign
mac.verify_slice(&tag).is_ok()                                         // verify, constant time
// v1a
format!("v1a,{}", BASE64.encode(&sk.sign(&content).to_bytes()));       // sign
vk.verify_strict(&content, &Signature::from_slice(&raw)?).is_ok()      // verify
// freshness, `now` injected:  now - ts <= 300 && ts - now <= 300
```

**Test vectors** (probe reproduces all of them):

| Source | Key (prefix and body split so secret scanners do not flag published test vectors) | id / ts / body | Expected |
|---|---|---|---|
| standard-webhooks Rust lib `test_sign` | `whsec_` + `C2FVsBQIhrscChlQIMV+b5sSYspob7oD` | `msg_27UH4WbU6Z5A5EzD8u03UvzRbpk` / `1649367553` / `{"email":"test@example.com","username":"test_user"}` | `v1,tZ1I4/hDygAJgO5TYxiSd6Sd0kDW6hPenDe+bTa3Kkw=` |
| svix-server `worker.rs` | `whsec_` + `MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw` | `msg_p5jXN8AQM9LWM0D4loKWxJek` / `1614265330` / `{"test": 2432232314}` | `v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=` |
| svix-server `worker.rs` (v1a) | `whsk_` + `6Xb/dCcHpPea21PS1N9VY/NZW723CEc77N4rJCubMbfVKIDij2HKpMKkioLlX0dRqSKJp4AJ6p9lMicMFs6Kvg==`, pk `whpk_` + `1SiA4o9hyqTCpIqC5V9HUakiiaeACeqfZTInDBbOir4=` | same as the row above | `v1a,hnO3f9T8Ytu9HwrXslvumlUpqtNVqkhqw/enGzPCXe5BdqzCInXqYXFymVJaA7AZdpXwVLPo3mNl8EM+m7TBAg==` (also the spec's example header) |

## 2. CloudEvents 1.0 structured JSON

**Attributes:**
- Required: `specversion` (`"1.0"`), `id` (non-empty; `source`+`id` unique), `source` (non-empty URI-reference; absolute recommended) and `type` (non-empty).
- Optional: `datacontenttype`, `dataschema`, `subject`, `time` (RFC 3339), and then `data` **or** `data_base64`, never both.
- If `datacontenttype` is absent, `data` is treated as JSON, so omit it for JSON data.
- Extension attribute names **must be lowercase `a-z0-9` only**, and values are limited to CE types.

**HTTP:** send `Content-Type: application/cloudevents+json; charset=utf-8`. Serialize the body once, journal its digest (PRD "payload immutability"), and sign exactly those bytes.

Ping envelope (probe; 15-line serde struct, no SDK):
```rust
#[derive(Serialize)]
struct CloudEvent<'a, D: Serialize> {
    specversion: &'static str, id: &'a str, source: &'a str,
    #[serde(rename = "type")] ty: &'a str, time: &'a str, data: D,
}
// {"specversion":"1.0","id":"evt_…","source":"https://broker…/","type":"ratatoskr.activity",
//  "time":"2021-02-25T15:02:10.123Z","data":{"subscription":…,"space":…,"cursor":42,"wake_granted":true}}
```
`time`: `OffsetDateTime::from_unix_timestamp_nanos(ms as i128 * 1_000_000)?.format(&Rfc3339)?` gives `…10.123Z`, and `…10Z` when there are no milliseconds (probe).

**PRD vs CloudEvents:**
- The PRD's "fields, exactly" list for pings omits `specversion`, which CloudEvents requires. Include it; it discloses nothing.
- The registrant-added `wake_granted` is **not a legal top-level CloudEvents attribute name** (underscore). Put `kind` and `wake_granted` inside `data`, as the probe does, or rename the extension to `wakegranted`. This needs a decision recorded in the spec.
- **What a ping allows:** nothing. A sink that is no member treats it as a signal. A member that pulls afterwards does so with its own authorization, and a pull through a gateway needs that delegate's own capability. A forged ping therefore starts a look, never a model.
- **Pings about burn-classed messages** leave out `cursor`, `kind` and `wake_granted`, so that the sink learns only that there was activity (PRD §17.3 "Burn and webhooks", 4).
- **Age-encrypted egress:** the PRD says intermediaries see only ciphertext, so encrypt the whole CloudEvents JSON body. The Standard Webhooks signature then covers the ciphertext bytes, which first-party code handles (probe: v1a over a non-UTF-8 body). `data_base64` would leave the envelope in clear.

## 3. RFC 9421 HTTP Message Signatures (gateway delegates, §4.9)

**Fields:** two SF Dictionaries keyed by label:
- `Signature-Input: rtk=("@method" "@authority" "@path" "@query" "content-digest");created=…;expires=…;nonce="…";keyid="…"`
- `Signature: rtk=:<base64 64-byte sig>:`

Combine repeated field lines with `, ` before parsing. Other labels may be present; ignore them (probe).

**Signature base** (§2.5): one line per covered component, `"<name>": <value>\n`, in the listed order, with no duplicates. The last line is `"@signature-params": <inner list>` with **no trailing LF**. When verifying, the params line is the received inner list **re-serialized with `sfv`**. In `sfv` 0.16, serialize a `ListSerializer` with `members([entry])`.

**Component values:**

| Component | Value |
|---|---|
| `@method` | As sent; case-sensitive |
| `@authority` | Lowercased, default port removed |
| `@path` | Empty path becomes `/` |
| `@query` | `?` + raw query, or just `?` when there is none |
| HTTP fields | Lowercased name; each value trimmed; multiple values joined with `, ` |

Reject component parameters (`;sf`, `;key`, `;bs`, `;req`, `;name`) unless you implement them; the RFC says unknown parameters are an error.

**Algorithm:** take it from the pinned key (Ed25519). If `alg` is present it must equal `"ed25519"`.

**Body:** only covered via `content-digest` (RFC 9530, `sha-256=:<b64>:`). The verifier must **also recompute the digest over the received body**, because the signature covers only the header (probe).

**PRD replay policy** (spec 02 #128, AT-80, T-SES-8): require `created`, `expires`, `nonce` and `keyid`, and enforce:
- `expires > created`, and `expires - created <= max_window`;
- reject when `created > now + skew` or `now > expires + skew`;
- then insert `(keyid, nonce)` into a replay cache kept until `expires + skew`, and reject duplicates.

**Gap:** the PRD sets **no number** for `max_window` or skew. Choose one, for example the 5-minute webhook freshness, and register it in the `rtk-types` bounds registry. That is a decision for the PRD, not something this note settles.

**Test vector** (RFC 9421 B.2.6, test-key-ed25519; JWK `d=n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU`, `x=JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs`). The request is `POST /foo?param=Value&Pet=dog`, Host `example.com`, with B.2's Date, Content-Type and Content-Length. Covered components are `date @method @path @authority content-type content-length` with `created=1618884473;keyid="test-key-ed25519"`, and the expected header is `Signature: sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:`. Ed25519 is deterministic, so `ed25519-dalek` reproduces it byte-for-byte (probe). The vector has no `expires`/`nonce`, so the PRD policy correctly rejects it (probe).

The first-party verifier is about 150 lines (probe `src/rfc9421.rs`): `sign`, `verify(req, sig_input, sig, &Policy, key_lookup, now) -> Verified{keyid, nonce, created, expires}`, `content_digest`, `check_content_digest`. Run it on the **original** authority and path the client targeted; behind a TLS-terminating proxy, use the received Host / `:authority`, not an internal rewrite.

## 4. Ratatoskr-specific pitfalls

- **Domain separation vs raw bytes.** `rtk-crypto` signs `domain_tag ‖ RCE(value)`, but `v1a` must sign the raw external bytes `id.ts.body`. Use a **dedicated webhook signing key type**, per registration (spec 13 §2.6 `signing_key_id`; Standard Webhooks also recommends unique keys per endpoint). Its only sign function should take `(id, ts, body)`. Never sign with the device or identity key (cross-protocol signature reuse).
- **`compat-hmac` and v1 ingest secrets are sealed secrets** (PRD §17.3, §7.11).
  - The HMAC computation lives in the custodian: the webhook-signing bound adapter on egress, and `verify-mac` on ingest. Do not expose a raw HMAC API (rule 4).
  - `rtk-webhooks` keeps the pure parts: `signed_content`, header formatting and parsing, the freshness check, v1a verification with a pinned public key, and the RFC 9421 verifier.
- **E4-8 dedup key.** `webhook-id` is inside the signed bytes, so `H(source, webhook-id)` satisfies "from signed bytes only" for Standard Webhooks senders.
- **E4-7 "signed creation time"** is not `webhook-timestamp`, which is the attempt time. It must come from a field in the signed body named by the sender profile, such as Standard Webhooks' payload `timestamp` or CloudEvents' `time`.
- **Injected clock.** Every `verify` takes `now`; none reads `SystemTime`. The rejected crates violate this.
- **Hostile input.** Parse the timestamp as `i64`. Base64 decode failures and wrong signature lengths mean "skip this entry", never a panic. Bound the `webhook-signature` length before splitting.

## Probe

`/tmp/claude-1000/-home-rashino-repos-ratatoskr/3b99c5cb-af17-4e4e-a29d-229e4c1103dd/scratchpad/probes/webhooks/`. `src/sw.rs` holds Standard Webhooks, `src/rfc9421.rs` holds RFC 9421, and `src/main.rs` holds the vectors, CloudEvents and cross-checks against `standardwebhooks` 1.0.1 and `httpsig` 0.0.26, which are probe-only deps. Run it with `cargo run -q`; the result is 11 PASS lines and `ALL PASS`.

## Senders with a convention of their own (PRD §25 E4, read 30 Dec 2026)

| Sender | What it signs | What names the event | How long it can come again | Source |
|---|---|---|---|---|
| Sentry | HMAC-SHA256 of the raw body with the integration's client secret, hexadecimal, in `Sentry-Hook-Signature` | Nothing in the signed body, so the body's hash | **Not found.** The page could not be opened from here. This line rests on search extracts of it and on two other guides that agree | [Webhooks](https://docs.sentry.io/integrations/integration-platform/webhooks/) |
| PagerDuty V3 | HMAC-SHA256 of the raw body, hexadecimal, `v1=` entries separated by commas, one for each secret in use. No time | `event.id`. The page asks to know duplicates by `X-Webhook-Id`, which is not signed | 48 hours | [Signatures](https://docs.pagerduty.com/developer/verifying-webhook-signatures), [Overview](https://docs.pagerduty.com/developer/webhooks-overview), [Behavior](https://docs.pagerduty.com/developer/webhook-behavior) |
| Stripe | HMAC-SHA256 of `t.body` with the whole text of the secret, hexadecimal, `v1` entries of `Stripe-Signature`. Every attempt has its own `t` | `id`, the same on each attempt. `created` is a number in snapshot events and a text in thin ones | 3 days by itself, 30 days by hand | [Webhooks](https://docs.stripe.com/webhooks) |
| Linear | HMAC-SHA256 of the raw body, hexadecimal, in `Linear-Signature`. `webhookTimestamp` in the body says when it was sent, in milliseconds | `Linear-Delivery`, which is not signed, so the body's hash. Whether an attempt changes `webhookTimestamp` is **not documented**. If it does, a repeated event is taken twice | After 1 minute, 1 hour and 6 hours | [Webhooks](https://linear.app/developers/webhooks) |
| GitLab | As Standard Webhooks `v1`, with the signing token of 19.1. The older `X-Gitlab-Token` signs nothing and is not taken | `webhook-id`, the same on each attempt | **Not documented** | [Webhooks](https://docs.gitlab.com/user/project/integrations/webhooks/) |
