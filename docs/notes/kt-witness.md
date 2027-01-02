# kt-witness: C2SP witnessing, Merkle proofs, VRF, KEYTRANS (verified 2026-10-06)

The probe below describes earlier releases. See [the dependency record](../DEPENDENCIES.md) for current versions and integration decisions.

Scope: spec 05 §7.6–7.8, spec 19 A2/A4, spec 11 handles (VRF-indexed exact match). Every API claim below was compiled and run in `probes/kt-witness` and `probes/kt-vrf` (paths at the end), cross-checked against the Go reference implementations and RFC test vectors.

## Verdict

| Need | Use | Status |
|---|---|---|
| C2SP signed note (parse, sign, verify) | `signed_note =0.2.0` | Adopt. Frozen upstream (see pitfalls). |
| tlog-checkpoint body | ~20 lines in `rtk-kt` | Three text lines, no crate needed. |
| Witness cosignature (cosignature/v1, Ed25519) | ~40 lines over `ed25519-dalek` as a `signed_note::Signer`/`Verifier` | No published Rust crate. Byte-compatible with Go in both directions. |
| tlog-witness `add-checkpoint` (log client and witness server) | ~60 lines in `rtk-kt` + axum/reqwest | No crate. Probe implements the witness side. |
| RFC 6962/9162 tree, inclusion and consistency proofs | `ct-merkle 0.3` | Adopt. Byte-identical to Go `x/mod/sumdb/tlog`. |
| RFC 9381 ECVRF-EDWARDS25519-SHA512-TAI | `vrf-rfc9381 =0.0.7`, feature `edwards25519` | The only usable permissive crate. Passes the RFC vectors, but it is unaudited and at 0.0.x. Needs one strictness guard. |
| IETF KEYTRANS | none | No adoptable crate. KEYTRANS's log tree also cannot be witnessed by tlog-witness. This needs an owner decision (§6). |

## Versions, features, licenses

```toml
# root [workspace.dependencies]
signed_note = "=0.2.0"                 # BSD-3-Clause; deps: ed25519-dalek 2, sha2 0.10, base64 0.21, thiserror 1
ct-merkle = "0.3"                      # MIT OR Apache-2.0; digest 0.11 (matches workspace sha2 0.11); no default features; skip `serde`
vrf-rfc9381 = { version = "=0.0.7", features = ["edwards25519"] }  # MIT OR Apache-2.0; pulls curve25519-dalek 5, signature 3, rand_core 0.10
```

Both probes pass `cargo deny check licenses bans sources` against the repo's `deny.toml`. The duplicate crypto versions they add (sha2 0.10/0.11, curve25519-dalek 4/5) only warn, because `multiple-versions = "warn"`. The probes already rely on `ed25519-dalek 2.2`, `sha2 0.11` and `data-encoding 2` from the workspace.

Rejected options:
- `tlog_tiles 0.2.0` is stale, pulls serde_json and url, and replaces a three-line parse.
- `sigsum 0.3` handles only Sigsum's own proof format.
- `akd_core` VRF: `Output` has no public byte accessor (compile error verified), and the crate runs protobuf codegen at build time.
- `libsignal` `keytrans` and Go `katie` are AGPL-3.0, which `deny.toml` blocks.
- `RuKT` (Rust, KEYTRANS draft-05) has no license and is not on crates.io.

## 1. Formats: pin the stable C2SP tags

Pin signed-note v1.0.0, tlog-checkpoint v1.0.0, tlog-cosignature v1.0.1 and tlog-witness v1.0.0. Those tags are Ed25519-only. The editor's copies now say witnesses and logs SHOULD use ML-DSA-44 (signature type 0x06), add `sign-subtree`, and change a same-size root mismatch from 409 to 422. The RustCrypto `ml-dsa` crate would be the later upgrade path; do not build it now.

```
<origin>\n                      ≤255 bytes, no spaces or '+'; Ratatoskr: rtk.<deployment>/kt/<n>
<tree size>\n                   ASCII decimal, no leading zeros
<base64 RFC 6962 root>\n        canonical base64, 32 bytes
\n
— <key name> <base64(key_id_be32 ‖ signature)>\n     one line per signature; "— " is U+2014 then a space
```

- Key ID = `SHA-256(name ‖ 0x0A ‖ type ‖ pubkey)[:4]`. Type `0x01` is the log's Ed25519 signature over the note text. Type `0x04` is an Ed25519 cosignature/v1.
- A vkey is `name+<8 hex key id>+base64(type ‖ pk32)`. `StandardVerifier::new` accepts only type `0x01`, so parse `0x04` vkeys yourself (8 lines in the probe).
- A cosignature/v1 signature is 72 bytes: a big-endian u64 Unix timestamp, then an Ed25519 signature over `"cosignature/v1\ntime <t>\n" ‖ note text`. The timestamp must be ≤ 2^63−1.
- Reject checkpoint extension lines. The spec marks them NOT RECOMMENDED, and witnesses make no statement about them.

## 2. Notes and cosignatures: minimal code (from the probe)

```rust
use signed_note::{key_id, Note, Signer, Verifier, StandardVerifier, VerifierList};
use ed25519_dalek::Signer as _;

struct LogSigner { name: String, id: u32, sk: SigningKey }   // id = key_id(name, &[0x01, pk..])
impl Signer for LogSigner {
    fn name(&self) -> &str { &self.name }
    fn key_id(&self) -> u32 { self.id }
    fn sign(&self, text: &[u8]) -> Result<Vec<u8>, ed25519_dalek::SignatureError> {
        Ok(self.sk.sign(text).to_bytes().to_vec())
    }
}
let mut note = Note::new(&checkpoint_text, &[])?;   // text must end in '\n'
note.add_sigs(&[&log])?;
let wire = note.to_bytes();

let note = Note::from_bytes(&wire)?;                  // rejects non-canonical base64 and control chars
note.verify(&VerifierList::new(vec![Box::new(StandardVerifier::new(&log_vkey)?)]))?;
let cp = Checkpoint::parse(note.text())?;             // own 20-line parser

fn cosig_v1_message(t: u64, text: &[u8]) -> Vec<u8> {
    [format!("cosignature/v1\ntime {t}\n").as_bytes(), text].concat()
}
// Cosigner::sign  -> [t.to_be_bytes(), sk.sign(&cosig_v1_message(t, text)).to_bytes()].concat()
// Verifier::verify -> len == 72, t <= i64::MAX, (now - t) <= kt-max-staleness,
//                     vk.verify_strict(&cosig_v1_message(t, text), &sig[8..])
```

The current reader follows [C2SP signed-note v1.0.0](https://github.com/C2SP/C2SP/blob/signed-note/v1.0.0/signed-note.md). It verifies every line matching a pinned name and key ID before counting a quorum. A bad line rejects the entire note, even alongside a valid signature from the same key. A broker can therefore spoil the note it supplies. Direct observations are checked separately, so a spoiled response cannot discard another witness’s independently supplied note. A valid but stale signature contributes nothing to a fresh quorum.

## 3. tlog-witness `add-checkpoint`

`POST <submission prefix>/add-checkpoint`. The body is `old <N>\n`, then up to 63 consistency-proof lines (base64, 32 bytes each, RFC 6962 §2.1.2 order), then `\n`, then the checkpoint note. A 200 response body is one or more `— name base64(...)\n` cosignature lines. The client appends them to its note and verifies as in §2.

The witness checks run in this order (all exercised in the probe):

| Check | Status |
|---|---|
| Unknown origin | 404 |
| No valid signature from a trusted log key | 403 |
| `old` > size, or malformed body | 400 |
| `old` ≠ stored size | 409, body `"<stored>\n"`, `Content-Type: text/x.tlog.size` |
| Size is 0 and root ≠ SHA-256("") | 422 |
| `old` = 0 with a non-empty proof | 422 |
| `old` = size and root ≠ stored root | 409 under v1.0.0 (422 in the editor's copy) |
| Consistency proof fails | 422 |

The witness must compare-and-swap `(origin → size, root)` and persist it before responding. In `rtkd witness`, that is one `BEGIN IMMEDIATE` SQLite transaction, which meets A2's "durable, rollback-protected state". The cosignature timestamp comes from the injected `Clock`.

Gap: E-7.6-15 requires endpoints to read witnesses directly. tlog-witness v1.0.0 has no read API ("TBD Monitor Retrieval Mechanism"). The editor's copy adds `GET <monitoring prefix>/<hex sha256(origin)>/checkpoint`. Ratatoskr's own witness role should serve it. Pool witnesses may not, and §7.6 already says that case is `stale`.

## 4. Merkle tree and proofs: `ct-merkle`

```rust
use ct_merkle::{mem_backed_tree::MemoryBackedTree, RootHash, InclusionProof, ConsistencyProof};
let mut t = MemoryBackedTree::<Sha256, Vec<u8>>::new();
t.push(leaf_bytes);                                     // leaf hash = SHA-256(0x00 ‖ bytes)
let root = t.root();                                    // root.as_bytes(), root.num_leaves()
let incl = t.prove_inclusion(idx);                      // incl.as_bytes() = concatenated 32-byte hashes
let cons = t.prove_consistency((new_size - old_size) as usize);   // only when old_size > 0

let head = RootHash::<Sha256>::new(cp.root.into(), cp.size);
head.verify_inclusion(&leaf_bytes, idx, &InclusionProof::try_from_bytes(bytes)?)?;
head.verify_consistency(&RootHash::new(old.root.into(), old.size), &ConsistencyProof::try_from_bytes(bytes)?)?;
```

The probe checked these against Go `x/mod/sumdb/tlog`:
- Roots at sizes 7 and 13, the inclusion proof for index 5 of 13, and the consistency proof from 7 to 13 are byte-identical.
- Proofs generated by Go verify under ct-merkle.
- The empty-tree root equals SHA-256("").

Pitfalls:
- **Panic on hostile sizes.** `verify_inclusion` panics when the tree size exceeds 2^63 and the index exceeds 2^63−1, even though its docs say it does not panic. Reject `size > 1 << 63` in the checkpoint parser (ARCHITECTURE §3.1 rule 8). Up to 2^63, verification returns errors without panicking.
- **Old size 0.** `verify_consistency` returns `Err(OldTreeEmpty)`, and `prove_consistency(len)` panics. Treat old = 0 as an empty proof, matching tlog-witness.
- **Old size = new size.** `verify_consistency` returns `Ok` with an empty proof. Compare the roots yourself.
- **Memory.** `MemoryBackedTree` keeps all leaves plus about 2n hashes in RAM. Store leaves in `rtk-store` and rebuild the tree at startup. Do not persist internal nodes by index, because right-edge nodes change as the tree grows.

## 5. VRF: `vrf-rfc9381`

```rust
use vrf_rfc9381::{Proof as _, Prover as _, Verifier as _};
use vrf_rfc9381::ec::edwards25519::{EdVrfProof, tai::{EdVrfEdwards25519TaiSecretKey as VrfSk, EdVrfEdwards25519TaiPublicKey as VrfPk}};
let sk = VrfSk::from_slice(&secret32)?;                 // ZeroizeOnDrop; separate key from any signing key
let pi = sk.prove(alpha)?.encode_to_pi();               // 80 bytes
let pk = VrfPk::from_slice(&pk32)?;                     // rejects small-order points
let proof = EdVrfProof::decode_pi(&pi)?;
if proof.encode_to_pi() != pi { return Err(..) }        // REQUIRED: RFC 9381 decode_proof rejects s >= q
let beta = pk.verify(alpha, proof)?.to_vec();           // 64-byte VRF output = KT index
```

The probe checked RFC 9381 Appendix B.3 examples 16–18. `pi` and `beta` match exactly, and a wrong alpha is rejected.

Pitfalls:
- **Malleable proofs.** Both `vrf-rfc9381` and `akd_core` accept a malleated proof with s+L, which RFC 9381 rejects. The decode-then-re-encode check above fixes this; the probe verifies it.
- **Unaudited.** The crate's README says it is unaudited. It has one author (OtaK, who also works on openmls) and is at 0.0.x. Wrap it behind one function in `rtk-crypto`, commit the B.3 vectors as golden tests, and carry evidence status `unreviewed`. That matches spec 05's KT note 1.

## 6. KEYTRANS: no adoptable crate, and an incompatibility to decide

Status: draft-ietf-keytrans-protocol-05 (2026-07-06) is still an I-D. Its suite `KT_128_SHA256_Ed25519` uses SHA-256, Ed25519 and ECVRF-EDWARDS25519-SHA512-TAI. The architecture draft (-08) has working-group consensus. The only permissive Rust KT crate is `akd` (Meta, MIT/Apache). It implements a different published construction (SEEMless/Parakeet), not KEYTRANS.

The incompatibility (KEYTRANS draft-05 §11.8):
- KEYTRANS log tree: leaf = `Hash(LogEntry{u64 timestamp_ms, prefix_tree_root})`, parent = `Hash(tag(left) ‖ left.value ‖ tag(right) ‖ right.value)` with tag 0x00 for a leaf child and 0x01 for a parent child.
- RFC 6962 tree: leaf = `H(0x00 ‖ data)`, parent = `H(0x01 ‖ L ‖ R)`.
- tlog-witness verifies only RFC 6962 consistency proofs. KEYTRANS's own witness role is the Third-Party Auditor (`AuditorTreeHead`), not C2SP. PRD A2 mandates C2SP tlog-witness, so a KEYTRANS-exact log cannot be witnessed as specified.

Simplest honest fallback (owner decision):
- Build one RFC 6962 tree (`ct-merkle`) whose leaves are KEYTRANS-shaped `LogEntry` bytes (timestamp ‖ prefix-tree root), checkpointed and witnessed over C2SP.
- Write the prefix tree, commitments and VRF index in `rtk-kt` following draft-05's constructions.
- This follows the KEYTRANS architecture (which is what spec 05 §2.9 requires) but not its wire format. Being Ratatoskr-composed, it stays `unreviewed`, so host-confidential cannot be claimed until a §22.4 review, which the spec already accepts.
- The KEYTRANS-exact alternative is a second RFC 6962 log of KEYTRANS heads. It is more code, and gains nothing until KEYTRANS becomes an RFC.

## 7. Other pitfalls

- **Key separation instead of a domain tag.** Note signatures cover the raw note text, not `domain_tag ‖ RCE(value)` (ARCHITECTURE §4.2), so use separate keys. A log checkpoint key and a witness cosigning key each sign nothing else. `rtk-crypto` should expose `sign_checkpoint(&Checkpoint)` and `cosign_checkpoint(&Checkpoint, t)`, which render the text internally. That keeps §3.1 rule 4 (no raw sign API).
- **`signed_note` is frozen.** Last published 2025-04-18. The upstream `cloudflare/azul` repo has `release = false` and has moved on, and git dependencies are denied. It is a direct port of Go `x/mod/sumdb/note`. If it becomes a problem, the format is about 150 lines over `ed25519-dalek`, and the Go cross-check vectors (`go_vectors.json`) are the regression test. It verifies log signatures with `verify`, not `verify_strict`; that is harmless for pinned keys.
- **"Timely" counting (A2-10).** Compute it inside the cosignature verifier from the injected `now` and `kt-max-staleness`, so a stale cosignature is simply not counted. Never read the system clock in `rtk-kt` decision code.

## Evidence

- `probes/kt-witness` (run with `cargo run`; 10 `[ok]` checks; the hostile-size checks print their results as `[info]` lines):
  - Signed-note spec example.
  - Live `sum.golang.org` checkpoint, fetched 2026-10-06, against Go's pinned vkey.
  - Sign/round-trip/tamper/unknown-key/non-canonical-base64 cases.
  - ct-merkle against Go vectors.
  - Go cosigned checkpoint verified in Rust, and the Rust cosigned checkpoint verified by Go `note.Open` with transparency-dev/formats v0.1.1 (`probes/go-verify`).
  - The witness `add-checkpoint` status matrix.
  - Per-witness counting.
  - Hostile-size panics.
- `probes/kt-vrf`: RFC 9381 B.3 vectors on both crates, the malleability check, and the `cargo tree -d` duplicates. `akd_core` `Output` inaccessibility was confirmed by a compile error.
- `probes/go-vectors`: generator for `go_vectors.json` (`golang.org/x/mod` v0.41.0, `transparency-dev/formats` v0.1.1).
- `specs/`: snapshots of the C2SP editor's copies, tlog-witness v1.0.0, tlog-cosignature v1.0.1, RFC 9381 and draft-ietf-keytrans-protocol-05.

## Resolving a witnessed fork (§7.6–7.7, 2026-12-30)

The SDK keeps both signed checkpoints. Device alerts name their origin, size and roots. A later monitoring cycle can resume new admissions only on a history continuous with the pinned head, after direct independent witnesses cover the fork position and the consistency proof identifies one branch. A second independently co-signed branch prevents automatic selection even after its signatures expire. An operator witnessing itself cannot resolve the conflict. The evidence and the stop on each affected space survive selection. The checks use the existing Ratatoskr checkpoint, consistency and direct observation interfaces in `rtk-kt/src/policy.rs` and `rtk-sdk/src/transparency.rs`.
