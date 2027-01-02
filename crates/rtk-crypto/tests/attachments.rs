//! Attachment encryption (§7.9; T-7.9-01, T-7.9-02, T-7.9-04).

use proptest::prelude::*;
use rtk_crypto::{
    AttachmentKey, AttachmentOpener, AttachmentSealer, CHUNK_SIZE, CryptoError, SEALED_CHUNK_SIZE,
    SeededRng, open_attachment, seal_attachment, sha256,
};

#[test]
fn attachment_cipher_zeroizes_its_key_on_drop() {
    fn requires_wipe<T: zeroize::ZeroizeOnDrop>() {}
    requires_wipe::<chacha20poly1305::ChaCha20Poly1305>();
}

#[test]
fn indexed_chunks_preserve_stream_positions_and_the_final_flag() {
    let mut rng = SeededRng::from_u64(25);
    let bytes = file(3 * CHUNK_SIZE);
    let (chunks, sealed) = seal_attachment(&mut rng, &bytes).unwrap();
    for (index, chunk) in chunks.iter().enumerate() {
        let last = index + 1 == chunks.len();
        assert_eq!(
            rtk_crypto::open_attachment_chunk(&sealed.key, index as u32, last, chunk).unwrap(),
            bytes[index * CHUNK_SIZE..(index + 1) * CHUNK_SIZE]
        );
        assert_eq!(
            rtk_crypto::open_attachment_chunk(&sealed.key, index as u32, !last, chunk),
            Err(CryptoError::DecryptionFailed)
        );
    }
    assert_eq!(
        rtk_crypto::open_attachment_chunk(&sealed.key, 0, false, &chunks[1]),
        Err(CryptoError::DecryptionFailed)
    );
}

fn file(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn reopen(key: &AttachmentKey) -> AttachmentKey {
    AttachmentKey::from_bytes(*key.expose_secret())
}

#[test]
fn attachments_round_trip_and_the_body_records_key_and_ciphertext_hash() {
    let mut rng = SeededRng::from_u64(20);
    for len in [
        0,
        1,
        CHUNK_SIZE - 1,
        CHUNK_SIZE,
        CHUNK_SIZE + 1,
        3 * CHUNK_SIZE + 7,
    ] {
        let plaintext = file(len);
        let (chunks, sealed) = seal_attachment(&mut rng, &plaintext).unwrap();
        assert!(
            chunks[..chunks.len() - 1]
                .iter()
                .all(|chunk| chunk.len() == SEALED_CHUNK_SIZE)
        );
        assert_eq!(sealed.ciphertext_hash, sha256(&chunks.concat()));
        // The recipient rebuilds the key from the body bytes.
        let key = reopen(&sealed.key);
        assert_eq!(
            open_attachment(&key, sealed.ciphertext_hash, &chunks).unwrap(),
            plaintext,
            "length {len}"
        );
    }
}

#[test]
fn dropped_reordered_truncated_or_altered_chunks_are_detected() {
    let mut rng = SeededRng::from_u64(21);
    let (chunks, sealed) = seal_attachment(&mut rng, &file(3 * CHUNK_SIZE + 10)).unwrap();
    let key = &sealed.key;
    let refused = Err(CryptoError::DecryptionFailed);

    // Each attack is checked against an attacker who also recomputes the ciphertext hash, so
    // the chunk authentication alone must catch it.
    let attacks: Vec<Vec<Vec<u8>>> = vec![
        chunks[..3].to_vec(), // final chunk dropped
        vec![
            chunks[1].clone(),
            chunks[0].clone(),
            chunks[2].clone(),
            chunks[3].clone(),
        ], // swap
        vec![chunks[0].clone(), chunks[1].clone(), chunks[3].clone()], // middle chunk dropped
        {
            let mut cut = chunks.clone();
            let shorter = cut[3].len() - 1;
            cut[3].truncate(shorter);
            cut
        },
        {
            let mut flipped = chunks.clone();
            flipped[2][100] ^= 1;
            flipped
        },
    ];
    for attack in &attacks {
        let rehashed = sha256(&attack.concat());
        assert_eq!(open_attachment(key, rehashed, attack), refused);
        assert_eq!(
            open_attachment(key, sealed.ciphertext_hash, attack),
            refused
        );
    }
    // A wrong key fails even with the right hash.
    let mut other = AttachmentSealer::new(&mut rng);
    let _ = other.seal_chunk(&file(CHUNK_SIZE)).unwrap();
    let (_, other_sealed) = other.seal_final(b"x").unwrap();
    assert_eq!(
        open_attachment(&other_sealed.key, sealed.ciphertext_hash, &chunks),
        refused
    );
}

#[test]
fn the_same_file_never_deduplicates_across_spaces() {
    let mut rng = SeededRng::from_u64(22);
    let plaintext = file(1000);
    let (chunks_a, a) = seal_attachment(&mut rng, &plaintext).unwrap();
    let (chunks_b, b) = seal_attachment(&mut rng, &plaintext).unwrap();
    assert_ne!(a.key.expose_secret(), b.key.expose_secret());
    assert_ne!(a.ciphertext_hash, b.ciphertext_hash);
    assert_ne!(chunks_a, chunks_b);
}

#[test]
fn streaming_sealer_and_opener_agree_and_check_the_hash_at_the_end() {
    let mut rng = SeededRng::from_u64(23);
    let mut sealer = AttachmentSealer::new(&mut rng);
    assert_eq!(
        sealer.seal_chunk(&file(10)).unwrap_err(),
        CryptoError::InvalidLength
    );
    let first = sealer.seal_chunk(&file(CHUNK_SIZE)).unwrap();
    let (last, sealed) = sealer.seal_final(b"tail").unwrap();

    let mut opener = AttachmentOpener::new(&sealed.key, sealed.ciphertext_hash);
    assert_eq!(opener.open_chunk(&first).unwrap(), file(CHUNK_SIZE));
    assert_eq!(opener.open_final(&last).unwrap(), b"tail");

    let mut wrong_hash = AttachmentOpener::new(&sealed.key, [0; 32]);
    wrong_hash.open_chunk(&first).unwrap();
    assert_eq!(
        wrong_hash.open_final(&last),
        Err(CryptoError::DecryptionFailed)
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn hostile_chunk_lists_never_panic(
        key in any::<[u8; 32]>(),
        hash in any::<[u8; 32]>(),
        chunks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 0..4),
    ) {
        let key = AttachmentKey::from_bytes(key);
        prop_assert!(open_attachment(&key, hash, &chunks).is_err());
        prop_assert!(open_attachment(&key, sha256(&chunks.concat()), &chunks).is_err());
    }
}
