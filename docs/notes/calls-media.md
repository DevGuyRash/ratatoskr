# calls-media: str0m forwarder + SFrame keyed from the MLS exporter

Scope: `rtk-calls` (spec 04 §2.10/§3.17/§4.7, spec 19 B4-1..B4-10). Everything marked **verified** was compiled and run in the probe at `scratchpad/probes/calls-media` (rustc 1.98.1): three str0m endpoints and one ICE-lite str0m forwarder over loopback UDP in one process, SFrame base keys from a real openmls 0.9 group, a mid-call commit (epoch 1 to 2), and an end-to-end replay test. Run it with `cargo run` in that directory; the probe covers the historical measurements only.

## 1. Crates, versions, features, licenses

| Crate | Version | Cargo line | License |
|---|---|---|---|
| `str0m` | 0.24.1 (pulls `str0m-proto` 0.7, `str0m-aws-lc-rs` 0.6, `dimpl` 0.7.5, `is` 0.11, `sctp-proto` 0.10) | `str0m = { version = "0.24", default-features = false, features = ["aws-lc-rs"] }` | MIT OR Apache-2.0 (all of them) |
| `sframe` | 2.0.0 (released 2026-09-13; maintained fork of goto-opensource/secure-frame-rs) | `sframe = { version = "2", default-features = false, features = ["rust-crypto"] }` | MIT/Apache-2.0 |
| `openmls` | 0.9.0 (already in the workspace) | unchanged | MIT |

- **Verified:** `cargo deny check licenses bans` with the repo's `deny.toml` passes on the probe tree. Bans give only duplicate warnings: `openmls_rust_crypto` 0.6 pulls the older RustCrypto line (hkdf 0.12, aes-gcm 0.10), while `sframe` uses hkdf 0.13, sha2 0.11 and aes-gcm 0.11, which match the workspace.
- The root entry follows the line in the table, without default features (§3.1 rule 9). The `examples` default feature only touches a dev-dependency (rouille), so nothing is lost. Choose `aws-lc-rs` because rustls already brings aws-lc-rs into the tree. With that feature enabled, `Rtc::builder().build(now)` needs no provider call: it falls back to `from_feature_flags()`. This is **verified**.
- `sframe`'s backends are mutually exclusive (enabling two fails to compile), and the default backend is `ring`, so disable defaults. The `key::EncryptionKey` and `key::DecryptionKey` aliases exist only while a backend feature is enabled. **Verified:** the crate's own suite (174 unit tests, including the RFC 9605 Appendix C vectors, which I spot-checked against the RFC text) passes with `--no-default-features --features rust-crypto`.
- Both crates are MSRV-compatible: sframe needs 1.85 and openmls needs 1.91.

## 2. Forwarder pattern (simplest correct)

These notes describe the original audio probe. The current component uses sealed call controls and direct RTP for both media. The probe does not verify the new transport.

- **Shape:** the forwarder creates one `Rtc` per participant (a "leg") with `set_ice_lite(true)`. All legs share one UDP socket and are demultiplexed with `leg.rtc.accepts(&input)`. Endpoints are full-ICE offerers that dial out. The forwarder never needs endpoint addresses, because it learns them from incoming STUN. Each endpoint `Rtc` has exactly one remote, the forwarder, so peer-to-peer connections (B4-2) are impossible by construction.
- **Signaling:** the endpoint sends `offer.to_sdp_string()`, the forwarder answers with `leg.sdp_api().accept_offer(SdpOffer::from_sdp_string(..)?)`, and the endpoint calls `accept_answer(pending, answer)`. str0m verifies the DTLS fingerprint against the SDP by default (`fingerprint_verification` is true), so the offer/answer must travel over an authenticated channel: an HTTPS POST via `rtk-net` that also carries the `call:join` token and roster check.
- **No renegotiation for N parties:** each endpoint offers one `SendOnly` audio m-line plus `cap - 1` `RecvOnly` m-lines, where `cap` is the hidden-mode participant cap. On the forwarder these arrive as `Event::MediaAdded` with the direction seen from the forwarder: `RecvOnly` is that participant's uplink and `SendOnly` lines are the downlink slots. The forwarder pins each sender to a fixed slot. Receivers identify the sender from the **authenticated SFrame KID**, never from the slot (RFC 9605 §6.1.1). The probe verified this with 3 parties.
- **Frame-level forwarding is enough for Opus.** str0m's Opus depacketizer and packetizer are pass-through, so the SFrame ciphertext is delivered byte-for-byte. The probe did not need RTP mode. Its frame forwarding example follows.

```rust
// on leg `from`: Event::MediaData(data)
let w = legs[to].rtc.writer(slot_mid).unwrap();          // Option
let pt = w.match_params(data.params).unwrap();           // Option<Pt>
w.write(pt, data.network_time, data.time, data.data.clone())?;
// then drain legs[to] (single-mutation invariant)
```

- **Run-loop rule:** after *every* mutation (`handle_input`, `Writer::write`, SDP apply, `add_local_candidate`), drain `poll_output()` until it returns `Output::Timeout` before making the next mutation on that `Rtc`. `Output::Transmit` goes out with `sock.send_to(&t.contents, t.destination)`.
- `Writer::write` drops media written before `Event::Connected`, so start the frame clock at that event.
- str0m never calls `Instant::now()`, so time is always an input. The probe polls non-blocking sockets every 1 ms. Production code should block until the earliest `Output::Timeout` across legs, as in the README run loop. For the B4-7 harness, drive the `Rtc`s with virtual `Instant`s and an in-memory network, as str0m's own `tests/common.rs::progress()` does.
- The str0m README recommends `catch_unwind` around each `Rtc` in an SFU, so a str0m bug panics only that leg. Doing so costs one line (§3.1 rule 8).

## 3. SFrame on the endpoint (media process)

These calls are **verified**:

```rust
use sframe::{CipherSuite, frame::{MediaFrame, EncryptedFrame, MonotonicCounter},
             frame::validation::{ReplayAttackProtectionStore, Tolerance},
             key::{EncryptionKey, DecryptionKey}, mls::{MlsKeyId, MlsKeyIdBitRange}};
const SUITE: CipherSuite = CipherSuite::AesGcm128Sha256;
let bits = MlsKeyIdBitRange::new(4, 16);                 // E=4 epoch bits, S=16 leaf bits
// send
let kid = MlsKeyId::try_new(0u64, epoch, own_leaf, bits)?;
let enc = EncryptionKey::derive_from(SUITE, kid, &base_key)?;
let ct = MediaFrame::try_new(&mut counter, opus_frame)?.encrypt(&enc)?; // counter: MonotonicCounter::default()
writer.write(pt, now, MediaTime::new(n * 960, Frequency::FORTY_EIGHT_KHZ), ct.as_ref().to_vec())?;
// receive (dec: HashMap<KeyId, DecryptionKey>, one per other member leaf for the epoch)
let ef = EncryptedFrame::try_from(&data.data[..])?;
let sender = MlsKeyId::from_key_id(ef.header().key_id(), bits).member_index();
let pt = ef.validated_decrypt(&dec, &mut replay)?;     // replay: ReplayAttackProtectionStore::new(Tolerance::new(64))
```

- **Verified:** a replay injected by the forwarder is rejected end to end with `SframeError::FrameValidationFailed(_)`. SRTP replay protection is per hop and does not cover a malicious forwarder, so use `validated_decrypt`, not plain `decrypt`.
- **Verified:** the forwarder can parse the SFrame header but cannot decrypt. A guessed key with the right KID fails, and silent (all-zero) plaintext never appears in forwarded bytes.
- Keep one `MonotonicCounter` per sender for the whole call and never reset it on re-key. This is the simplest way to keep nonces unique.
- Key `Debug` output redacts the secret (`secret: Secret { .. }`, **verified**), and the secret type is `ZeroizeOnDrop` (source).

## 4. MLS exporter and epoch transitions in this build

Checked 2026-12-30 against [RFC 9605](https://www.rfc-editor.org/rfc/rfc9605), [the MLS wrapper](../../crates/rtk-mls/src/group.rs) and [the media implementation](../../crates/rtk-calls/src/keys.rs). The §3 probe used a different exporter and KID layout. For interoperability use this profile.

After each committed epoch, the daemon asks the active group for 32 bytes with label `ratatoskr.sframe.v1` and the RCE encoding of (space ID, epoch as u64, call ID as a byte slice). It sends the zeroizing root and `KeyContext` over authenticated IPC only to a participating device's media process. The context carries the call, space, epoch, local device, sorted MLS device IDs and reserved stream instance. Where two members have one device ID, the second holder stands under an ID derived from person and device, so each has an ordinal and keys of its own.

The AES-GCM-128/SHA-256 keys use `derive_from` with that root and the KID `(1u64 << 56) | (epoch << 16) | ordinal`. Ordinals start at zero in the full sorted device roster for that epoch. The epoch must fit 40 bits. The receiver checks the complete KID and validates replay before releasing plaintext.

Installation requires a strictly newer epoch in the same call, space, device and stream. It immediately drops the previous keys and clears replay state. The sender counter continues across rotations. A restarted sender needs a fresh stream reservation. Late packets from replaced epochs and early packets from uninstalled epochs are dropped.

## 5. Hidden speaking mode (B4-5..B4-8): what was measured

- Configuration: `Rtc::builder().clear_codecs().enable_opus(true, false)` (no RED, no CN), and an extension map built from `ExtensionMap::empty()` plus `set(4, Extension::RtpMid)`. Use the same config on both sides. The standard map includes `AudioLevel`, which varies with voice. BWE stays off, which is the default. Never call `.audio_level(..)` or `.start_of_talkspurt(true)` on the `Writer`. The Opus packetizer then never sets the marker bit (source and **verified**: marker=0 on all uplink packets, and no audio-level extension at the forwarder).
- **Verified (sizes):** with 80-byte frames (20 ms Opus at 32 kbit/s CBR), endpoint A's 600 uplink SRTP datagram sizes at the forwarder were **identical** between a run where A "speaks" and one where A is silent. SRTCP sizes were identical too.
- Uplink size still changes, but only at points set by the call clock, the key, or network feedback, never by voice:
  - +1 byte when the SFrame CTR reaches 8, 256 and 65,536 frames.
  - −4 bytes once an RTCP receiver report arrives, because str0m then stops sending the MID extension.
  - +1 byte or more when the KID is ≥ 8, which depends on the leaf index and the epoch.

  So **different senders have different sizes** (leaf 0 sent 133→134→130→131 bytes, leaves 1 and 2 sent one byte more). The B4-7 evidence must compare speaking against silent **for the same sender identity, epoch and network conditions**. A comparison across senders would fail.
- Per-stream wire cost: SRTP datagrams of about 131 bytes plus 28 bytes of IPv4/UDP headers, giving about 64 kbit/s per stream. Each participant downloads N−1 streams, so `cap = floor(measured_downlink / 64 kbit/s) + 1`. SFrame overhead is 18 bytes on an 80-byte frame (16-byte tag plus header).
- Muted endpoints must keep sending same-size frames. The media process should check `encoded.len() == FRAME_BYTES` for every frame and leave the call on a mismatch (fail closed). That is simpler and stronger than trusting the encoder.

## 6. What the crates cannot do, and the honest fallback

- **Opus encoding:** str0m has no codec; the original probe used synthetic constant-size frames. `rtk-calls-media` now uses pinned `opus-pure` 0.2.2 for real 48 kHz mono PCM16 encode/decode at 20 ms and 32 kbit/s CBR, with DTX and in-band FEC off. Public-interface tests cover real-process waveform round trips, fixed-size silence/mute traffic and hostile packets; every encoded frame must still be exactly 80 bytes or the call fails closed. The driver holds outgoing datagrams until a fixed 2 ms offset from the media job's wake so normal encode-cost variation does not set the send instant; an amplified real-process timing test covers this, subject to overload and OS-scheduling limits documented in `crates/rtk-calls/README.md`. The dependency's unsafe SIMD surface and lineage are recorded in `docs/DEPENDENCIES.md`. This evidence is not an independent §22.4 review record: the call views report unreviewed media as unproven in this build.
- **Visible video (§6.14, B4).** The component uses [str0m direct RTP](https://docs.rs/str0m/0.24.1/str0m/rtp/struct.RtpWrite.html) so the SFU never runs a video depacketizer over encrypted data. In visible mode the shipped offer adds a send-only VP8/90000 mid and a receive-only mid per remote slot. This is a private SFrame payload mapping, incompatible with an ordinary clear VP8 RTP endpoint. Opus keeps its 80-byte input to SFrame. A video plaintext contains a four-byte picture sequence, eight-byte 90 kHz timestamp and two-byte VP8 length (big endian), followed by 1 to 49152 coded bytes and zero padding to a minimum plaintext size of 81. The lengths separate the two media. Both use one epoch key and a single monotonic [RFC 9605](https://www.rfc-editor.org/rfc/rfc9605) counter per sending device. Encryption precedes fragmentation. Two clear octets carry fragment index from zero and count from one. Each chunk except the last carries 1060 ciphertext bytes. All share the RTP time and only the final chunk has a marker. Hop sequence numbers are local to each sending mid. Receivers track one incomplete frame per negotiated mid and require the complete authenticated frame and matching timestamp before handing off any payload.
- **Recovery and limits.** VP8 uses predictive frames with a key at least every 25, 16 or 10 encoded frames depending on the [selected rate](../../crates/rtk-calls/README.md#visible-video). Joining waits for a key. A gap invalidates the dependent chain, as does an overloaded decoder. Rekey clears both codecs, all partial and queued pictures and the old keys. Sender and receiver use RTCP receiver reports and the SFU sends REMB upstream for congested downlinks. The SFU and endpoint cap a video input at 250 packets and 160000 payload bytes per second. The endpoint checks [VP8 headers](https://www.rfc-editor.org/rfc/rfc6386#section-9.1), dimensions and visibility. Up to eight sender slots each admit 30 decoder submissions per second, three queued frames and at most one restart per half second. A worker gets one second per frame and is killed on cancellation. Idle slots expire after three seconds. No compressed data reaches the daemon.
- **Evidence pending.** Run the public transport and process tests, the daemon API tests and the two-daemon outside-forwarder journey. On Linux, macOS and Windows measure encode/decode delay, camera-to-display latency, actual fps, CPU, peak memory, uplink and downlink including RTCP, and voice loss and latency with video on and off. Cover moving faces, late joins, rekeys, uplink and downlink loss, recovery and pressure from simultaneous participants. Recheck hidden audio timing on the direct RTP path.
- **Hidden mode (§25 B4).** Audio only. Both video operations refuse with `capability-absent`. No current evidence supports hidden video. Any future profile requires constant clocked traffic independent of voice and camera state, equal forwarder traces under identical feedback and a measured bandwidth reservation and join cap.
- **Participant cap from "measured bandwidth":** neither crate provides it. Use the arithmetic in §5 with a measured or tested downlink figure, then refuse joins above the cap (never switch modes).
- **Join conformance (B4-6):** str0m has no join policy. The forwarder's signaling handler checks the token and roster, and should refuse offers containing `ssrc-audio-level` or `usedtx=1`. The forwarder's own config already omits `AudioLevel`, so that extension cannot be negotiated.

## 7. Metadata the forwarder learns (state it in the label and the operator statement)

The plaintext SFrame header reveals the sender's sorted device ordinal, the epoch, and the frame counter (RFC 9605 §7.1). SFrame has **no per-sender authentication** (RFC 9605 §7.2): any call member holds the epoch base key and can forge another member's KID. Media confidentiality from the forwarder holds, which matches the PRD's claim. Media authenticity between members is not provided and must not be claimed.

## Telephone provider profiles (§6.14, §17.6 and §25 E3)

Checked on 2026-12-30 against Twilio’s [Call Resource](https://www.twilio.com/docs/voice/api/call-resource), [Stream](https://www.twilio.com/docs/voice/twiml/stream), [WebSocket messages](https://www.twilio.com/docs/voice/media-streams/websocket-messages), [signature validation](https://www.twilio.com/docs/usage/security) and [Media Streams configuration](https://www.twilio.com/docs/global-infrastructure/firewall-configurations/media-streams-configuration). An incoming signed form is checked against its account. Custody reads back the inbound leg before ending it and calling the configured telephone back. The bridge uses the provider’s bidirectional Connect stream. It accepts mono 8 kHz mu-law and inbound DTMF, checks the call and stream identifiers and sends media tagged with that stream. A live call update speaks the warning and connects to a new single-use stream path. The signed start of the expected leg on that path acknowledges the preceding warning. This interpretation and the exact public HTTPS upgrade URL used for signature verification need a live provider check.

A notice uses the same closed fields as other notify destinations. Twilio accepts inline TwiML via the Calls resource. Telnyx uses the [connection-scoped TeXML call](https://developers.telnyx.com/api-reference/texml-rest-commands/create-a-connection-scoped-texml-call), checked on 2026-12-30, with case-sensitive JSON fields and inline TeXML. The existing Telnyx [Call Control dial](https://developers.telnyx.com/api-reference/call-commands/dial) carries live calls. Both notice profiles escape text before wrapping it in Say and Hangup. The recipient’s aliases are data even if they contain XML.
