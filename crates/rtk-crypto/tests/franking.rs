//! Message franking (§9.4; T-FRK-1 to T-FRK-4, T-TMB-2).

use rtk_crypto::{
    BrokerFrankingKey, CryptoError, FrankingContext, FrankingKey, FrankingTag, SeededRng,
    broker_tag, commit, sha256, verify_broker_tag, verify_opening,
};
use rtk_types::{DeviceId, Seq, SpaceId};

const HEADER: &[u8] = b"canonical header without content_commitment";

fn context() -> FrankingContext {
    FrankingContext {
        sender: DeviceId::from_bytes([0xaa; 16]),
        space: SpaceId::from_bytes([0x11; 16]),
        epoch: 7,
        seq: Seq(42),
    }
}

#[test]
fn a_valid_report_verifies_opening_and_tag() {
    let mut rng = SeededRng::from_u64(50);
    let franking_key = FrankingKey::generate(&mut rng);
    let broker = BrokerFrankingKey::generate(&mut rng);
    let commitment = commit(&franking_key, HEADER, b"abusive text");
    let tag = broker_tag(&broker, &commitment, &context());

    // The reporter sends plaintext, k_f (from the sealed body), header and t.
    let reported_key = FrankingKey::from_bytes(*franking_key.expose_secret());
    assert_eq!(
        verify_opening(&commitment, &reported_key, HEADER, b"abusive text"),
        Ok(())
    );
    assert_eq!(
        verify_broker_tag(&broker, &commitment, &context(), &tag),
        Ok(())
    );
}

#[test]
fn golden_vectors() {
    // Computed independently (Python hmac/hashlib) from the §9.4 construction with RCE framing.
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let commitment = commit(&FrankingKey::from_bytes([1; 32]), b"h", b"p");
    assert_eq!(
        hex(&commitment.0),
        "ff08bfa22055b43f425658be2f405e30cb9601871408a58b6d4407010d0cd89c"
    );
    let tag = broker_tag(
        &BrokerFrankingKey::from_bytes([2; 32]),
        &commitment,
        &context(),
    );
    assert_eq!(
        hex(&tag.0),
        "6deae015614fceb3e7d3a078001e1e7433a3e007fa8a083d0350b3e895fb4688"
    );
}

#[test]
fn forged_plaintext_or_header_fails_the_opening() {
    let mut rng = SeededRng::from_u64(51);
    let key = FrankingKey::generate(&mut rng);
    let commitment = commit(&key, HEADER, b"original");
    let refused = Err(CryptoError::VerificationFailed);
    assert_eq!(
        verify_opening(&commitment, &key, HEADER, b"forged"),
        refused
    );
    assert_eq!(
        verify_opening(&commitment, &key, b"other header", b"original"),
        refused
    );
    // Moving bytes between header and plaintext does not open either.
    assert_eq!(
        verify_opening(
            &commitment,
            &key,
            &HEADER[..10],
            &[&HEADER[10..], b"original"].concat()
        ),
        refused
    );
}

#[test]
fn forged_context_or_tag_fails_the_tag_check() {
    let mut rng = SeededRng::from_u64(52);
    let key = FrankingKey::generate(&mut rng);
    let broker = BrokerFrankingKey::generate(&mut rng);
    let commitment = commit(&key, HEADER, b"m");
    let tag = broker_tag(&broker, &commitment, &context());
    let refused = Err(CryptoError::VerificationFailed);

    let altered = [
        FrankingContext {
            seq: Seq(43),
            ..context()
        },
        FrankingContext {
            epoch: 8,
            ..context()
        },
        FrankingContext {
            space: SpaceId::from_bytes([0x12; 16]),
            ..context()
        },
        FrankingContext {
            sender: DeviceId::from_bytes([0xab; 16]),
            ..context()
        },
    ];
    for context in altered {
        assert_eq!(
            verify_broker_tag(&broker, &commitment, &context, &tag),
            refused
        );
    }
    assert_eq!(
        verify_broker_tag(&broker, &commitment, &context(), &FrankingTag([0; 32])),
        refused
    );
    let other_broker = BrokerFrankingKey::generate(&mut rng);
    assert_eq!(
        verify_broker_tag(&other_broker, &commitment, &context(), &tag),
        refused
    );
    let other_commitment = commit(&key, HEADER, b"n");
    assert_eq!(
        verify_broker_tag(&broker, &other_commitment, &context(), &tag),
        refused
    );
}

#[test]
fn a_commitment_opens_to_at_most_one_message() {
    // Invisible salamander: the sender tries keys for a second plaintext; none opens.
    let mut rng = SeededRng::from_u64(53);
    let key = FrankingKey::generate(&mut rng);
    let commitment = commit(&key, HEADER, b"benign");
    for attempt in 0..256 {
        let candidate = FrankingKey::generate(&mut rng);
        assert!(
            verify_opening(&commitment, &candidate, HEADER, b"malicious").is_err(),
            "attempt {attempt}"
        );
    }
    let other = FrankingKey::from_bytes([0; 32]);
    assert!(verify_opening(&commitment, &other, HEADER, b"benign").is_err());
}

#[test]
fn commitments_hide_low_entropy_plaintexts() {
    let mut rng = SeededRng::from_u64(54);
    let first = commit(&FrankingKey::generate(&mut rng), HEADER, b"yes");
    let second = commit(&FrankingKey::generate(&mut rng), HEADER, b"yes");
    assert_ne!(first, second);
    assert_ne!(first.0, sha256(b"yes"));
    assert_ne!(first.0, sha256(&[HEADER, b"yes"].concat()));
}
