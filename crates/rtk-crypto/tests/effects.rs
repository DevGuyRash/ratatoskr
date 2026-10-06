//! Effect identity derivations (§10.3; EFF-10.3-IDENTITY, EFF-10.3-ARGS-COMMIT,
//! CANON-21.3-OPACITY).

use rtk_crypto::{EffectKey, SeededRng, args_commitment, effect_id, ext_key, hmac_sha256, sha256};
use serde::Serialize;

const SPACE: &[u8] = &[0x11; 16];
const REQUEST: &[u8] = &[0x22; 16];
const STEP: &[u8] = b"step-1";

#[derive(Serialize)]
struct Args {
    url: String,
    amount: u64,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn effect_id_hashes_the_length_prefixed_inputs() {
    let mut framed = vec![16];
    framed.extend_from_slice(b"ratatoskr.effect");
    framed.push(16);
    framed.extend_from_slice(SPACE);
    framed.push(16);
    framed.extend_from_slice(REQUEST);
    framed.push(6);
    framed.extend_from_slice(STEP);
    assert_eq!(effect_id(SPACE, REQUEST, STEP), sha256(&framed));
    // Golden vector (also computed independently): a change here changes every journaled
    // effect identity.
    assert_eq!(
        hex(&effect_id(SPACE, REQUEST, STEP)),
        "d0d3dca5f0bfb72c1417c45ad5ea4e37304b57d8928cf450525fdbaacbc87b29"
    );
}

#[test]
fn ext_key_golden_vectors() {
    // Computed independently (Python hmac/hashlib) from the §10.3 definition with RCE framing.
    let key = EffectKey::from_bytes([7; 32]);
    let id = effect_id(SPACE, REQUEST, STEP);
    assert_eq!(
        hex(&ext_key(&key, &id, 0)),
        "c4b5ad6ff2d77393395bcab17e89cc488cabbb2ac2aa5e97957e33140d2c3a63"
    );
    assert_eq!(
        hex(&ext_key(&key, &id, 300)),
        "f55c1aafc0691a0b32840133a184c4f888c549101c128f513637d6c9fb0cff6d"
    );
}

#[test]
fn concatenation_is_unambiguous() {
    assert_ne!(effect_id(b"ab", b"c", b""), effect_id(b"a", b"bc", b""));
    assert_ne!(effect_id(b"", b"", b"x"), effect_id(b"x", b"", b""));
}

#[test]
fn every_executor_derives_the_same_ext_key_and_epochs_differ() {
    let mut rng = SeededRng::from_u64(40);
    let original = EffectKey::generate(&mut rng);
    // A replacement or restored executor reads the same effect_key from the request's body.
    let replacement = EffectKey::from_bytes(*original.expose_secret());
    let id = effect_id(SPACE, REQUEST, STEP);

    assert_eq!(ext_key(&original, &id, 0), ext_key(&replacement, &id, 0));
    assert_ne!(ext_key(&original, &id, 0), ext_key(&original, &id, 1));
    let other_key = EffectKey::generate(&mut rng);
    assert_ne!(ext_key(&original, &id, 0), ext_key(&other_key, &id, 0));
    let other_id = effect_id(SPACE, REQUEST, b"step-2");
    assert_ne!(ext_key(&original, &id, 0), ext_key(&original, &other_id, 0));

    let mut framed = vec![13];
    framed.extend_from_slice(b"ratatoskr.ext");
    framed.push(32);
    framed.extend_from_slice(&id);
    framed.push(1);
    assert_eq!(
        ext_key(&original, &id, 1),
        hmac_sha256(original.expose_secret(), &framed)
    );
}

#[test]
fn args_commitment_is_stable_for_equal_args_and_changes_with_any_input() {
    let key = EffectKey::from_bytes([7; 32]);
    let id = effect_id(SPACE, REQUEST, STEP);
    let args = Args {
        url: "https://example.test/pay".into(),
        amount: 5,
    };
    let base = args_commitment(&key, "webhook.send", &args, "sink-1", &id).unwrap();
    assert_eq!(
        base,
        args_commitment(&key, "webhook.send", &args, "sink-1", &id).unwrap()
    );

    let changed_amount = Args { amount: 6, ..args };
    let args = Args {
        url: "https://example.test/pay".into(),
        amount: 5,
    };
    let variants = [
        args_commitment(&key, "webhook.send", &changed_amount, "sink-1", &id).unwrap(),
        args_commitment(&key, "webhook.post", &args, "sink-1", &id).unwrap(),
        args_commitment(&key, "webhook.send", &args, "sink-2", &id).unwrap(),
        args_commitment(
            &key,
            "webhook.send",
            &args,
            "sink-1",
            &effect_id(SPACE, REQUEST, b"s"),
        )
        .unwrap(),
        args_commitment(
            &EffectKey::from_bytes([8; 32]),
            "webhook.send",
            &args,
            "sink-1",
            &id,
        )
        .unwrap(),
    ];
    for variant in variants {
        assert_ne!(variant, base);
    }
}

#[test]
fn args_commitment_is_keyed_so_keyless_digests_never_match() {
    let key = EffectKey::from_bytes([7; 32]);
    let id = effect_id(SPACE, REQUEST, STEP);
    // A broker enumerating low-entropy candidates without effect_key computes keyless digests;
    // none of them equals the stored commitment.
    for amount in 0..64u64 {
        let args = Args {
            url: "https://example.test/pay".into(),
            amount,
        };
        let commitment = args_commitment(&key, "webhook.send", &args, "sink-1", &id).unwrap();
        let canonical = rtk_codec::to_vec(&("webhook.send", &args, "sink-1", &id[..])).unwrap();
        let mut tagged = vec![14];
        tagged.extend_from_slice(b"ratatoskr.args");
        tagged.extend_from_slice(&canonical);
        assert_ne!(commitment, sha256(&canonical));
        assert_ne!(commitment, sha256(&tagged));
        assert_eq!(commitment, hmac_sha256(key.expose_secret(), &tagged));
    }
}
