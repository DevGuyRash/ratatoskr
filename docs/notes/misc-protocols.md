# misc-protocols: OHTTP, PRECIS/UTS #39, OPAQUE, CPace, SMTP/IMAP, mDNS

Verified 2026-10-06 with rustc 1.98.1. Probes live in `scratchpad/probes/misc-protocols/` (one bin crate per topic, all built and run). `cargo deny check licenses advisories` passed on the probe graph using a copy of the repo's `deny.toml` (cargo-deny 0.20.2). Every claim below was either exercised by a probe or read in the crate source, and each one says which.

## Decisions at a glance

| Need | Crate @ version | License | Change vs root `[workspace.dependencies]` |
|---|---|---|---|
| OHTTP (RFC 9458) | `ohttp` 0.8.0 + `bhttp` 0.8.0 | MIT OR Apache-2.0 | Keep the `ohttp` line. Add `bhttp = { version = "0.8", default-features = false }`. |
| Handles | `precis-profiles` 0.2.0, `unicode-security` 0.1.2 | MIT/Apache-2.0 | Add both. `precis-core` is reached through the `precis_profiles::precis_core` re-export, so it needs no dependency line. |
| OPAQUE | `opaque-ke` **4.0.1** | Apache-2.0 OR MIT | **Change from `"3"`** to `{ version = "4.0", default-features = false, features = ["ristretto255", "argon2"] }`, and add `sha2_010 = { package = "sha2", version = "0.10" }` (see §3). |
| CPace | none | — | No dependency. D1 stands (§4). |
| SMTP | `lettre` 0.11.23 | MIT | Trim the features to `["smtp-transport", "tokio1", "builder"]` when rtk-net supplies the TLS stream (§5). |
| IMAP IDLE | `async-imap` 0.12.0 | MIT OR Apache-2.0 | Add `{ version = "0.12", default-features = false, features = ["runtime-tokio"] }`. |
| mDNS | `mdns-sd` **0.21.5** | Apache-2.0 OR MIT | **Change from `"0.13"`**. 0.13 has a remotely triggerable panic (§6). |

Every MSRV is at or below 1.98: async-imap 1.88, ohttp 1.86, lettre/precis/opaque-ke 4 1.85, mdns-sd 1.71. The "MIT/Apache-2.0" slash spelling is accepted by cargo-deny. One license needs a recorded election: async-imap pulls in `self_cell` 1.3, licensed `Apache-2.0 OR GPL-2.0-only`. It passes because the Apache-2.0 branch is allowed, so record that choice in DEPENDENCIES.md.

## 1. OHTTP: `ohttp` 0.8 (`rust-hpke`, `server`, `client`; no `stream`)

```rust
use ohttp::{ClientRequest, KeyConfig, Server, SymmetricSuite, hpke::{Aead, Kdf, Kem}};
let suites = vec![SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305),
                  SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm)];
// Gateway (broker): one config per UTC day, rebuilt from a stored random 32-byte IKM.
let cfg = KeyConfig::derive(key_id, Kem::X25519Sha256, suites, &ikm)?;
let published = cfg.encode()?;                 // 45 bytes; this goes into the operator statement
let server = Server::new(cfg)?;
let (req_bhttp, ctx) = server.decapsulate(&body)?;     // body = message/ohttp-req
let res = ctx.encapsulate(&resp_bhttp)?;               // message/ohttp-res
// Client: use exactly the witnessed config bytes.
let (enc_req, ctx) = ClientRequest::from_encoded_config(&published)?.encapsulate(&req_bhttp)?;
let resp_bhttp = ctx.decapsulate(&enc_res)?;
// Inner messages: bhttp::Message::request(method, scheme, authority, path).write_bhttp(Mode::KnownLength, &mut buf)
//                 bhttp::Message::read_bhttp(&mut Cursor::new(&bytes[..]))
```

What the probe showed:

- **Round trip and determinism.** The full client → gateway → client round trip works with bhttp inside. `derive` with the same IKM gives byte-identical configs, and `encode_list` produces `application/ohttp-keys` (a 2-byte length prefix before each config).
- **Errors, no panics.** Each failure returns `Err`:

  | Input | Error |
  |---|---|
  | Wrong key | `Hpke(OpenError)` |
  | Tampered request | `Hpke(OpenError)` |
  | Truncated request | `Truncated` |
  | Garbage config | `Io(UnexpectedEof)` |

Pitfalls:

- **The private key cannot be exported.** `KeyConfig` has no accessor for it, so persist the IKM and call `derive`.
- **Supported suites are narrow.** The rust-hpke backend supports:
  - KEM: X25519, P-256 and X-Wing.
  - KDF: HKDF-SHA256 only.
  - AEAD: AES-128-GCM and ChaCha20-Poly1305 only.

  Unsupported suites are dropped without warning; the probe showed AES-256-GCM being stripped. `KeyConfig::new` and `KeyConfig::derive` **panic** (`assert!`) if no suite survives, and `Server::new` asserts that a private key is present. Pass constants only, never untrusted input.
- **Suite and config selection.** `ClientRequest::from_config` uses the *first* suite, and `from_encoded_config_list` uses the *last* config in the list. Use `from_encoded_config` with the single config for the day (per OP-A4-2).
- **One key per `Server`.** `decapsulate` rejects any other `key_id` with `Error::KeyId`. If you want to tolerate clock skew around UTC midnight, use a day-derived `key_id` and keep yesterday's `Server` for a few minutes. This is optional.
- **Second HPKE implementation.** ohttp brings its own HPKE (`hpke` 0.14, from the rust-hpke project) plus chacha20poly1305 0.11 and rand 0.10. That duplicates crate versions in the workspace (cargo-deny reports this as a warning only) and adds a second HPKE implementation alongside hpke-rs. Record it in DEPENDENCIES.md as internal to the adopted component.
- **Features to avoid.** Never enable `unsafe-print-secrets`. `nss` and `rust-hpke` are mutually exclusive.
- **Allocation is bounded by input length.** `bhttp::read_bhttp` checks the remaining input before allocating, so capping the HTTP body size is enough.

What the PRD needs that the crate does not provide:

- **The A4 config rules.** These are all app logic for rtk-kt and rtk-net (OP-A4-2 and A4-7):
  - Accept only the current UTC day's config, published before that day began.
  - Exactly one config per day, read from a witnessed head no older than `kt-max-staleness`.
  - Suspend oblivious fetch until the next day on a revocation or a second config.
- **There is no relay in the crate.** A relay is just a POST forwarder for `message/ohttp-req` and `message/ohttp-res` bodies: cap the size, and forward no client headers.
- **Interop (AT-EVD-02).** The crate tests only a golden vector for `derive`, not RFC 9458 Appendix A, and the public API cannot inject a secret key or ephemeral key. Interop therefore has to be tested against an independent implementation. The `nss` backend is the same codebase and does not count.

## 2. Handles: PRECIS UsernameCaseMapped (RFC 8265) and UTS #39 skeleton

```rust
use precis_profiles::{UsernameCaseMapped, precis_core::profile::Profile};
let (local, org) = handle.rsplit_once('@').ok_or(Invalid)?;    // the profile itself accepts '@'
let norm = UsernameCaseMapped::new().enforce(local)?.into_owned();
let skel: String = unicode_security::skeleton(&norm).collect(); // index per org (issued+reserved+retired)
```

The probe checked AT-F4-02 and a set of edge cases:

| Input | Result |
|---|---|
| `ALICE` | Normalizes to `alice` |
| `ａｌice` (fullwidth) | Normalizes to `alice` |
| `аlice` (Cyrillic а) | Stays Cyrillic; its skeleton is `alice`, so it collides |
| `alıce` (dotless i) | Skeleton collides with `alice` |
| `modern` / `modem` | Skeletons collide |
| `paypal` / `paypa1` | Skeletons collide |
| `bob0` / `bobo` | Do **not** collide: UTS #39 maps `0` to uppercase `O` and the stored form is lowercase. That is the standard's behaviour. |
| Space, emoji, ZWJ (ContextJ), `ﬁ` ligature, titlecase `ǅ` | Rejected with `BadCodepoint` |
| Empty string | Rejected with `Invalid` |
| `a@b` | **Accepted**, so splitting on `@` is the caller's job |

`enforce` was idempotent for every accepted input.

Pitfalls:

- **Different Unicode versions.** precis-core builds its tables from **Unicode 6.3** (the IANA PRECIS tables), so newer letters are rejected as `Unassigned` (the probe confirmed this for U+A7C1). unicode-security uses **Unicode 16.0** confusables. That conservative mismatch is fine.
- **Compute the skeleton on the normalized form.** Store `norm` and `skel` together.
- **Versions.** precis-profiles 0.1.14 was yanked, so use 0.2.0. The build does not touch the network unless the `networking` feature is enabled.

What the PRD needs that the crates do not provide: the per-org skeleton index, reserved names resolving like unissued ones, and the uniform `handle-unavailable` response. All of that is rtk-identity and rtk-authority logic.

## 3. OPAQUE: `opaque-ke` (ristretto255, TripleDH, Argon2id KSF)

**Use 4.0.1 rather than the pinned `3`.** Version 3.0.0 implements draft-irtf-cfrg-opaque-16. Version 4.0.0 is synced to RFC 9807 with no core protocol changes, and it always builds the dummy record. In 3.0.0, `ServerLogin::start` builds the dummy only on the unknown-user path (`None`), which creates a timing difference that can reveal whether an account exists. Version 4 also changes the `ServerSetup` serialization, so switching now, before anything is persisted, avoids a migration later. Both versions use argon2 0.5, curve25519-dalek 4 and rand_core 0.6, the same as the workspace. Version 4's `TripleDh` needs a digest-0.10 `Sha512`, hence the `sha2_010` rename; the workspace's sha2 0.11 type does not fit.

```rust
struct Suite;
impl opaque_ke::CipherSuite for Suite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2_010::Sha512>;
    type Ksf = argon2::Argon2<'static>;
}
// PRD §3.9: default 256 MiB / 3 passes, bound >= 64 MiB and >= 3 passes. Argon2::default() is 19 MiB / t=2: never rely on it.
let ksf = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(256 * 1024, 3, 1, None)?);
let setup = ServerSetup::<Suite>::new(rng);                 // 128 B secret: OPRF seed and server key, goes in the KeyStore
// Registration: 32 B, 64 B, 192 B messages; record = 192 B
let c1 = ClientRegistration::<Suite>::start(rng, pw)?;
let s1 = ServerRegistration::<Suite>::start(&setup, c1.message, cred_id)?;
let c2 = c1.state.finish(rng, pw, s1.message,
    ClientRegistrationFinishParameters::new(Identifiers::default(), Some(&ksf)))?;
let record = ServerRegistration::<Suite>::finish(c2.message);       // store record.serialize()
// Login
let c1 = ClientLogin::<Suite>::start(rng, pw)?;
let s1 = ServerLogin::start(rng, &setup, maybe_record /* None => dummy */, c1.message, cred_id,
    ServerLoginParameters::default())?;
let c2 = c1.state.finish(rng, pw, s1.message,
    ClientLoginFinishParameters::new(None, Identifiers::default(), Some(&ksf)))?;
let s2 = s1.state.finish(c2.message, ServerLoginParameters::default())?;  // s2.session_key == c2.session_key
```

The same flow in v3:

- The CipherSuite also has `type KeGroup = Ristretto255`, and `KeyExchange = key_exchange::tripledh::TripleDh`.
- The server-side parameter type is `ServerLoginStartParameters`.
- `ClientLogin::finish` takes no `rng`, and `ServerLogin::finish(msg)` takes no parameters.

Both versions were probed with identical results.

What the probe showed:

- **Session and export keys.** Session keys are 64 bytes and match on both sides. `export_key` is 64 bytes and identical at registration and every login, so derive the backup-wrap key from it with HKDF in rtk-crypto.
- **Wrong password.** Fails with `InvalidLoginError`.
- **Different KSF parameters at login.** Fail with `InvalidLoginError`, so registration and login must use identical parameters.
- **Unknown user.** Passing `None` makes the client fail with `InvalidLoginError`, the same as a wrong password.
- **Malformed message.** Returns a typed deserialization error.

Pitfalls:

- **The KSF runs only on the client.** For a web-gateway sign-in, the browser-side OPAQUE client must use the identical suite and the same Argon2 parameters. 256 MiB is heavy in a browser.
- **Failures are seen by the client.** The server learns of a failed login only when KE3 is missing or invalid, so count guesses at `ServerLogin::start` for guess limiting.
- **`cred_id` must be a stable account id.** Use the principal ID, not a renameable handle, because it keys the per-user OPRF.

What the PRD needs that the crate does not provide: the usage scope (gateway or bridge web session and backup retrieval only), the "host-operated OPAQUE server" label, and the review gate. These are policy and labeling, not crypto.

## 4. CPace (draft-irtf-cfrg-cpace): no vetted crate, so D1's FAIL stands

| Crate | Latest | Status |
|---|---|---|
| `pake-cpace` | 0.1.7, 2023-12, ISC | A libsodium port of **draft-haase-cpace-01** (pre-CFRG, DSI `CPaceRistretto255-1`), not the CFRG draft. Stale. |
| `cpace` | 0.1.0, 2020-05 | Pre-draft and abandoned. |
| `pake-cpace-embedded` | 0.2.2 | A fork of pake-cpace. |
| `pakery-cpace` | 0.6.0, 2026-09-22, MIT/Apache | Targets the CFRG draft. Details below. |
| `cerulion_pairing` | — | An application bundle, not a library to adopt. |

`pakery-cpace` is the only candidate that targets the current CFRG draft, and it has gaps:

- It is maintained by one person (about 470 downloads) and has no recorded independent review.
- Its README claims it passes the draft-21 ristretto255 vectors, but its `lib.rs` documentation still says draft-18.
- It has **no key confirmation**, and D1 requires two per-direction tags.
- The caller supplies the DSI constant.
- It uses rand_core 0.10, while the workspace uses 0.6.

No candidate has a §22.4 record. **Recommendation:** add no dependency. `rtk pair` returns `capability-absent` with the detail `pairing.cpace: no §22.4 record`, and the capability is never offered (OP-D1-1, AT-D1-01). Not probed, because none of these crates can be adopted under D1.

## 5. SMTP: `lettre` 0.11, and IMAP IDLE: `async-imap` 0.12

rtk-net owns the socket: it resolves, validates and pins the address, then wraps it in its own rustls (TLS 1.3, pins). For STARTTLS, `Network::connect_smtp` consumes the cleartext negotiation and replays the original SMTP `220` greeting on the TLS stream, so lettre can use the same low-level handoff without a synthetic greeting; lettre then sends EHLO inside TLS. Use the low-level calls so that an ambiguous failure can be told apart from a definite rejection (T-E6):

```rust
// stream: any AsyncTokioStream. A tokio TcpStream works directly; a tokio-rustls TlsStream needs a
// local newtype (orphan rule) with delegated AsyncRead/AsyncWrite and peer_addr(); verified with TLS 1.3 and a private CA.
let mut c = AsyncSmtpConnection::connect_with_transport(Box::new(stream), &ClientId::Domain("rtk.invalid".into())).await?;
let env = msg.envelope();
c.command(Mail::new(env.from().cloned(), vec![])).await?;           // any error up to here = not sent
for to in env.to() { c.command(Rcpt::new(to.clone(), vec![])).await?; }
c.command(Data).await?;
match c.message(&msg.formatted()).await {                            // past this point only an SMTP reply is definitive
    Ok(_) => sent,
    Err(e) if e.is_permanent() || e.is_transient() => rejected(e.status()),
    Err(_) => outcome_unknown,   // never auto-retry
}
```

The probe ran these paths against a scripted local SMTP server (the kind rtk-testkit needs):

| Case | Result |
|---|---|
| Happy path, plain TCP | Sent |
| Happy path, implicit TLS through the rtk-net stream | Sent |
| `550` on RCPT | Definite rejection, `is_permanent()` |
| Connection dropped after the message body | `response error: incomplete response`, so `outcome_unknown` |
| The same drop through the high-level `AsyncSmtpTransport::send` | Neither permanent nor transient, and the error does not say which stage failed. Use the high-level transport only in tests. |

All paths also worked with only the `smtp-transport`, `tokio1` and `builder` features, which pulls in no lettre TLS dependencies.

Pitfalls:

- **Use rtk-net for STARTTLS.** lettre's `c.starttls(TlsParameters, ..)` accepts only lettre's builder (roots, minimum TLS 1.3, identity), with no custom `ClientConfig` or verifier. Call `Network::connect_smtp` for the pinned TLS 1.3 upgrade and pass its `Connection` to `connect_with_transport`; the returned stream replays the original `220` greeting, and lettre sends a fresh EHLO inside TLS before AUTH or MAIL. Prefer implicit TLS (465) when the server supports it.
- **The EHLO name.** With `hostname` off, `ClientId::default()` is `localhost`. Set a neutral name explicitly.
- **`AsyncNetworkStream` is deprecated as public API.** Use `connect_with_transport`.

IMAP (`async-imap`, tokio, bring-your-own stream; it has no TLS of its own). Probed against a scripted server that pushes `* 1 EXISTS` during IDLE:

```rust
let mut client = async_imap::Client::new(stream);           // rtk-net's TLS stream
client.read_response().await?;                               // greeting; optional, since login tolerates it unread
let mut session = client.login(user, pass).await.map_err(|(e, _)| e)?;
session.select("INBOX").await?;
let mut idle = session.idle();
idle.init().await?;
let (wait, _stop) = idle.wait_with_timeout(Duration::from_secs(29 * 60)); // re-IDLE before the 30-minute server timeout
if let IdleResponse::NewData(d) = wait.await? { /* fetch new mail */ }
let session = idle.done().await?;
```

- **Panics.** `wait*` and `done` assert that `init` was called (a programmer error).
- **Other options checked.** `imap-next` and `imap-codec` (MIT/Apache), `imap-client` (MIT) and `imap` 3.0-alpha are all permissively licensed. async-imap is the simplest fit: tokio, IDLE built in, and an external stream.

What the PRD needs that the crates cannot do:

- **The plaintext secret must be in-process.** Both crates authenticate only that way: lettre through `Credentials`, async-imap through `login` or the synchronous `Authenticator::process`. A precomputed SASL response such as base64 `AUTH PLAIN` is equivalent to the secret. Under §3.1 rule 4, the authenticated SMTP or IMAP session therefore has to run inside rtk-custodian (the `CredentialPlacement` SASL step, or its egress proxy). This is an architecture call to flag, not something a crate can solve.
- **Reconciliation.** The reconciler for `outcome-unknown` is app logic.

## 6. mDNS LAN discovery: `mdns-sd` 0.21.5 (not 0.13)

**Verified security fix.** A single 31-byte multicast packet from any LAN host panics the 0.13.11 daemon thread (`dns_parser.rs:2073`, a truncated HINFO record, index out of bounds), after which `status()` reports `Shutdown`. 0.21.2 fixed it (upstream #499, found by fuzzing), and the same packet leaves 0.21.5 `Running`.

```rust
let d = ServiceDaemon::new()?;            // runs its own thread; no tokio
// Optional: d.disable_interface(IfKind::All)?; d.enable_interface(IfKind::Name(lan_if))?;
let info = ServiceInfo::new("_ratatoskr._tcp.local.", "rtk-7f3a", "rtk-7f3a.local.", lan_ip, port, None::<HashMap<String, String>>)?;
d.register(info)?;
let rx = d.browse("_ratatoskr._tcp.local.")?;
while let Ok(ev) = rx.recv_timeout(t) {
    if let ServiceEvent::ServiceResolved(s) = ev { /* s.fullname, s.host, s.addresses (ScopedIp), s.port, s.txt_properties */ }
}
```

The probe stayed on loopback (`IfKind::LoopbackV4`; loopback is off by default), and register, resolve and unregister worked on both 0.13.11 and 0.21.5.

- **API difference.** 0.21 delivers `ServiceResolved(Box<ResolvedService>)` with public fields. 0.13 delivered a `ServiceInfo` read through getters.
- **Features.** The defaults are `async` and `logging`. `default-features = false` works with synchronous `recv_timeout`. Keep `async` if you want `recv_async()` under tokio.
- **P14 / T-LAN-1.** The instance name, host name and TXT records are all broadcast. Use neutral random labels, never the machine hostname or a principal, and leave TXT empty.

What the PRD needs that the crate does not provide: authenticating the discovered sequencer. That is not mDNS's job. Connect only over the mutually authenticated TLS in rtk-net; a spoofed announcement then just produces a failed handshake.

## rtk-identity external-controller verifier gap

PRD §4.11 and spec 02 §3.10/T-BYO-2 require an adopted WebAuthn/COSE verifier that checks the statement-digest challenge, allowed algorithm, and signed user-presence/user-verification flags. *Update:* `rtk-crypto`'s `webauthn` feature now supplies it as `WebAuthnRelyingParty`, wrapping `passkey-auth` 0.1.3 in place of the `webauthn-rs` that PRD §22.6 names (a substitution flagged for the owner; reasons in docs/DEPENDENCIES.md and docs/ARCHITECTURE.md §10). Read in its source: `passkey-auth` checks the client data's type, challenge and exact origin, the RP ID hash, the UP/UV flags and the ES256 signature over the authenticator data and the client-data hash, but reads extension data only when bytes follow the fixed 37-byte part (`auth_data.rs`, `AuthenticatorData::parse`) and does not check `crossOrigin`/`topOrigin` or signature counters. The wrapper therefore refuses authenticator data that is not a complete envelope (a flagged extension map must be present and run to the end, read with `ciborium`; no trailing bytes; no attested credential data in an assertion) and keys other than canonical ES256. The rest of this section describes the state before that verifier existed. OpenPGP controller verification also needs the authenticated full certificate and exact signing-key/subkey input at the evaluation boundary; `KeyMaterial::OpenPgp` currently carries fingerprints only. Until those inputs and verifiers are available, `rtk-identity` refuses these controller operations as `capability-absent`. SSH controller verification and SSH/OpenPGP identity attestations are exercised with reference-tool signatures in `crates/rtk-identity/tests/fixtures`.

The remaining OpenPGP dependency request is a verifier for a submitted self-authenticating revocation signature, including its reason and creation time, for spec 02 T-BYO-15. Rejecting a certificate that already contains a revocation, as the current adopted wrapper does, is not that operation. These are requests for the existing `rtk-crypto`/protocol owners; no second cryptographic implementation is introduced in the identity decision crate.
