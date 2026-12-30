//! PRD §§6.3, 7.9. Exercise the wire encodings, both signatures and HPKE.
mod common;

use common::{T0, at, broker_id, header, keys, space};
use rtk_crypto::{FileOpening, SeededRng, X25519Secret};
use rtk_proto::{Signed, files::*};
use rtk_types::{DurationMs, Generation, HasOutcome, Kind, OpClass, Outcome, Timestamp};

fn files(n: u8) -> Vec<FileUse> {
    (0..n)
        .map(|i| FileUse {
            ciphertext_hash: [i; 32],
            end: FileEnd::After(DurationMs::from_millis(u64::MAX)),
        })
        .collect()
}

#[test]
fn commitment_binds_order_ends_and_fresh_opening() {
    let mut rng = SeededRng::from_u64(32);
    let opening = FileOpening::generate(&mut rng);
    let mut uses = files(2);
    let digest = commitment(&opening, &uses).unwrap();
    let mut expected = b"ratatoskr.file-commitment/1".to_vec();
    expected.extend(rtk_codec::to_vec(&(opening.expose_secret(), &uses)).unwrap());
    assert_eq!(digest, rtk_crypto::sha256(&expected));
    assert_ne!(
        digest,
        commitment(&FileOpening::generate(&mut rng), &uses).unwrap()
    );
    uses.reverse();
    assert_ne!(digest, commitment(&opening, &uses).unwrap());
    uses.reverse();
    uses[0].end = FileEnd::Message;
    assert_ne!(digest, commitment(&opening, &uses).unwrap());
    uses[0].ciphertext_hash = uses[1].ciphertext_hash;
    for invalid in [uses, files(65)] {
        assert_eq!(
            commitment(&opening, &invalid).unwrap_err().outcome(),
            Outcome::PolicyDenied
        );
    }
}

#[test]
fn padded_signed_attempt_is_bound_to_one_message_and_one_sequencer() {
    let keys = keys();
    let mut rng = SeededRng::from_u64(33);
    let secret = X25519Secret::generate(&mut rng);
    let opening = FileOpening::generate(&mut rng);
    let key = SequencerKey {
        space: space(),
        generation: Generation(1),
        broker: broker_id(&keys),
        public: secret.public_key(),
        starts: T0,
        expires: at(1000),
    };
    let publication = Signed::sign(key, &keys.broker).unwrap();
    let verify = |last, now| {
        SequencerKey::verify_for_sealing(
            &publication,
            &keys.broker.verifying_key(),
            space(),
            Generation(1),
            last,
            now,
        )
    };
    assert_eq!(verify(None, T0).unwrap(), key);
    assert_eq!(
        verify(None, key.expires).unwrap_err().outcome(),
        Outcome::PolicyInputStale
    );
    let newer = SequencerKey {
        starts: at(1),
        ..key
    };
    assert!(verify(Some(&newer), at(2)).is_err());
    let mut lengths = Vec::new();
    for count in [1, 64] {
        let uses = files(count);
        let mut h = header(Kind::Text, OpClass::Inform);
        h.file_commitment = Some(commitment(&opening, &uses).unwrap());
        let signed = Signed::sign(h, &keys.device).unwrap();
        let mls = b"opaque";
        let instruction =
            FileInstruction::seal(&key, &signed, mls, &opening, &uses, T0, &keys.device).unwrap();
        let wire = rtk_codec::to_vec(&instruction).unwrap();
        lengths.push(wire.len());
        assert!(
            !wire
                .windows(32)
                .any(|w| w == opening.expose_secret() || w == [0; 32])
        );
        let attempt = rtk_codec::from_slice(&wire).unwrap();
        let open = |attempt, key, body: &[u8], now: Timestamp| {
            FileInstruction::open(
                attempt,
                key,
                &secret,
                &signed,
                body,
                &keys.device.verifying_key(),
                now,
            )
        };
        assert!(open(Some(&attempt), &key, mls, key.expires).unwrap() == uses);
        let changed = SequencerKey {
            generation: Generation(2),
            ..key
        };
        for error in [
            open(None, &key, mls, T0),
            open(Some(&attempt), &changed, mls, T0),
            open(Some(&attempt), &key, b"other", T0),
        ] {
            assert_eq!(error.err().unwrap().outcome(), Outcome::HeaderMismatch);
        }
        assert_eq!(
            open(Some(&attempt), &key, mls, key.retirement())
                .err()
                .unwrap()
                .outcome(),
            Outcome::PolicyInputStale
        );
    }
    assert_eq!(lengths[0], lengths[1]);
}

proptest::proptest! {
    #[test]
    fn canonical_envelope(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..9000)) {
        if let Ok(attempt) = rtk_codec::from_slice::<Signed<FileInstruction>>(&bytes) {
            proptest::prop_assert_eq!(rtk_codec::to_vec(&attempt).unwrap(), bytes);
        }
    }
}
