//! Messages in a transparent space (§6.2): readable by the broker, and still bound to their
//! sender, space, epoch, header and body.

mod common;

use common::*;
use proptest::prelude::*;
use rtk_crypto::{SigningKey, commit};
use rtk_proto::*;
use rtk_types::{HeaderDigest, Kind, OpClass, SpaceId};

/// A signed header over `body`, and the padded body.
fn signed(
    key: &SigningKey,
    body: &SealedBody,
    change: impl FnOnce(&mut PublicHeader),
) -> (SignedHeader, Vec<u8>) {
    let (bucket, plaintext) = body.to_plaintext(&[1024]).unwrap();
    let mut header = header(body.payload.kind(), OpClass::Inform);
    header.size_bucket = bucket;
    header.effect_class = None;
    header.content_commitment = commit(
        &body.franking_key,
        &header.commitment_input().unwrap(),
        &body.encode().unwrap(),
    );
    change(&mut header);
    (Signed::sign(header, key).unwrap(), plaintext.to_vec())
}

#[test]
fn a_clear_message_travels_and_opens_under_its_senders_key() {
    let keys = keys();
    let (header, plaintext) = signed(&keys.device, &full_body(), |_| {});
    let sent = ClearMessage::sign(&header, 9, plaintext, &keys.device).unwrap();
    let bytes = sent.encode().unwrap();
    let received = ClearMessage::decode(&bytes).unwrap();
    let body = received
        .open(&header, &keys.device.verifying_key())
        .unwrap();
    assert_eq!(received.epoch(), 9);
    assert_eq!(body.payload, full_body().payload);
    assert_eq!(body.reply_to, Some(message_ref()));
}

/// Each case changes one thing the sender signed.
#[test]
fn nothing_the_sender_bound_can_be_changed() {
    let keys = keys();
    let key = keys.device.verifying_key();
    let (header, plaintext) = signed(&keys.device, &text_body("ship it"), |_| {});
    let (other, other_text) = signed(&keys.device, &text_body("do not ship it"), |_| {});
    let genuine = ClearMessage::sign(&header, 9, plaintext.clone(), &keys.device).unwrap();
    genuine.open(&header, &key).unwrap();

    // Another body, although it is one the same device wrote.
    let swapped = ClearMessage::sign(&header, 9, other_text, &keys.device).unwrap();
    assert!(swapped.open(&header, &key).is_err(), "another body");
    // The same content under another of its headers.
    assert!(genuine.open(&other, &key).is_err(), "another header");
    // Another device's signature on the frame, or on everything.
    let framed = ClearMessage::sign(&header, 9, plaintext, &keys.other_device).unwrap();
    assert!(
        framed.open(&header, &key).is_err(),
        "another device's frame"
    );
    assert!(
        genuine
            .open(&header, &keys.other_device.verifying_key())
            .is_err(),
        "another device"
    );
    // The epoch: every byte that travels is signed or committed to.
    let bytes = genuine.encode().unwrap();
    for at in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[at] ^= 1;
        assert!(
            ClearMessage::decode(&changed)
                .and_then(|message| message.open(&header, &key))
                .is_err(),
            "byte {at}"
        );
    }
}

#[test]
fn a_frame_names_the_space_of_its_header() {
    let keys = keys();
    let (header, plaintext) = signed(&keys.device, &text_body("here"), |_| {});
    let elsewhere = ClearFrame {
        space: SpaceId::from_bytes([99; 16]),
        epoch: 9,
        header: header.digest().unwrap(),
    };
    let elsewhere = Signed::sign(elsewhere, &keys.device).unwrap();
    let of_another = Signed::sign(
        ClearFrame {
            space: space(),
            epoch: 9,
            header: HeaderDigest::from_bytes([1; 32]),
        },
        &keys.device,
    )
    .unwrap();
    #[derive(serde::Serialize)]
    struct Wire {
        frame: Signed<ClearFrame>,
        #[serde(with = "serde_bytes")]
        plaintext: Vec<u8>,
    }
    for frame in [elsewhere, of_another] {
        let mut bytes = b"ratatoskr.clear/1\0".to_vec();
        bytes.extend(
            rtk_codec::to_vec(&Wire {
                frame,
                plaintext: plaintext.clone(),
            })
            .unwrap(),
        );
        let message = ClearMessage::decode(&bytes).unwrap();
        assert!(message.open(&header, &keys.device.verifying_key()).is_err());
    }
}

#[test]
fn a_clear_frame_cannot_carry_a_timed_attachment_even_with_an_ordinary_header() {
    let keys = keys();
    let mut body = full_body();
    body.attachments[0].expires_at = Some(at(10_000));
    let (header, plaintext) = signed(&keys.device, &body, |_| {});
    let message = ClearMessage::sign(&header, 1, plaintext, &keys.device).unwrap();
    assert!(matches!(
        message.open(&header, &keys.device.verifying_key()),
        Err(ProtoError::HeaderMismatch(
            "timed attachment in clear frame"
        ))
    ));
}

/// Keys, the space's state and secrets stay in MLS, whoever would send them otherwise.
#[test]
fn what_must_stay_sealed_never_opens_as_a_clear_message() {
    let keys = keys();
    for (name, payload) in payloads(&keys) {
        let kind = payload.kind();
        let (header, plaintext) = signed(
            &keys.device,
            &SealedBody::new(payload, franking_key()),
            |_| {},
        );
        let message = ClearMessage::sign(&header, 1, plaintext, &keys.device).unwrap();
        let opened = message.open(&header, &keys.device.verifying_key());
        let sealed = matches!(
            kind,
            Kind::Control | Kind::Checkpoint | Kind::Secret | Kind::State
        );
        assert_eq!(opened.is_err(), sealed, "{name}");
        assert_eq!(travels_clear(&kind), !sealed, "{name}");
    }
}

/// A header that says less than its body is refused, as in a sealed space (§6.3).
#[test]
fn a_header_that_misstates_the_body_is_refused() {
    let keys = keys();
    let body = text_body("hello");
    for change in [
        |h: &mut PublicHeader| h.kind = Kind::Reaction,
        |h: &mut PublicHeader| h.size_bucket = SizeBucket(2048),
    ] {
        let (_, plaintext) = signed(&keys.device, &body, |_| {});
        let mut header = signed(&keys.device, &body, |_| {}).0.statement;
        change(&mut header);
        header.content_commitment = commit(
            &body.franking_key,
            &header.commitment_input().unwrap(),
            &body.encode().unwrap(),
        );
        let header = Signed::sign(header, &keys.device).unwrap();
        let message = ClearMessage::sign(&header, 1, plaintext, &keys.device).unwrap();
        assert!(message.open(&header, &keys.device.verifying_key()).is_err());
    }
}

proptest! {
    /// The broker and every member read these bytes before anything about them is known.
    #[test]
    fn arbitrary_content_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let mut prefixed = b"ratatoskr.clear/1\0".to_vec();
        prefixed.extend_from_slice(&bytes);
        for input in [&bytes, &prefixed] {
            if let Ok(message) = ClearMessage::decode(input) {
                prop_assert_eq!(&message.encode().unwrap(), input);
            }
        }
    }
}
