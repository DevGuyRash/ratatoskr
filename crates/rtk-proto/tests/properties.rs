//! Property tests for every decoder of untrusted input (architecture §3.1 rule 8, §22.8): random
//! bytes and mutations of valid encodings never panic, every refusal is a typed error, and
//! anything accepted is its own canonical encoding, so a decoded value has exactly one encoding.

mod common;

use common::*;
use proptest::prelude::*;
use rtk_proto::*;
use rtk_types::{HasOutcome, Kind, OpClass, Outcome};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Decode as `T`; an accepted value must re-encode to exactly the input.
fn canonical<T: Serialize + DeserializeOwned>(bytes: &[u8]) -> Result<(), Outcome> {
    match rtk_codec::from_slice::<T>(bytes) {
        Ok(value) => {
            assert_eq!(
                rtk_codec::to_vec(&value).unwrap(),
                bytes,
                "non-canonical accept"
            );
            Ok(())
        }
        Err(error) => Err(error.outcome()),
    }
}

type Decoder = fn(&[u8]) -> Result<(), Outcome>;

fn decode_frame(bytes: &[u8]) -> Result<(), Outcome> {
    let frame = Frame::decode(bytes, MAX_FRAME_LEN).map_err(|e| e.outcome())?;
    assert_eq!(frame.encode().unwrap(), bytes);
    // Opening the body as any core type is also untrusted input.
    let _ = frame.open::<SendMessage>();
    let _ = frame.open::<Deliver>();
    let _ = frame.open::<AttemptAppend>();
    let _ = frame.open::<SessionProve>();
    Ok(())
}

fn decode_body(bytes: &[u8]) -> Result<(), Outcome> {
    let body = SealedBody::from_plaintext(bytes).map_err(|e| e.outcome())?;
    let _ = body.encode().unwrap();
    let _ = format!("{body:?}");
    Ok(())
}

fn decode_entry(bytes: &[u8]) -> Result<(), Outcome> {
    let entry: JournalEntry = rtk_codec::from_slice(bytes).map_err(|e| e.outcome())?;
    assert_eq!(rtk_codec::to_vec(&entry).unwrap(), bytes);
    let _ = AuthorityEvent::from_body(entry.body());
    let _ = EvidenceEvent::from_body(entry.body());
    Ok(())
}

fn decode_evidence(bytes: &[u8]) -> Result<(), Outcome> {
    EvidenceEvent::from_body(bytes)
        .map(|_| ())
        .map_err(|e| e.outcome())
}

fn decode_authority(bytes: &[u8]) -> Result<(), Outcome> {
    AuthorityEvent::from_body(bytes)
        .map(|_| ())
        .map_err(|e| e.outcome())
}

fn decode_bundle(bytes: &[u8]) -> Result<(), Outcome> {
    let unverified = UnverifiedBundle::decode(bytes).map_err(|e| e.outcome())?;
    // A mutation that survives decoding but changes what the exporter signed does not verify.
    let bundle = unverified
        .verify(&keys().device.verifying_key())
        .map_err(|e| e.outcome())?;
    assert_eq!(bundle.encode().unwrap(), bytes);
    Ok(())
}

fn decode_qr(bytes: &[u8]) -> Result<(), Outcome> {
    let part = QrPart::decode(bytes).map_err(|e| e.outcome())?;
    assert_eq!(part.encode().unwrap(), bytes);
    let mut reassembly = QrReassembly::start(&part, T0);
    let _ = reassembly.add(&part, T0);
    Ok(())
}

fn decode_header(bytes: &[u8]) -> Result<(), Outcome> {
    let header: PublicHeader = rtk_codec::from_slice(bytes).map_err(|e| e.outcome())?;
    assert_eq!(header.validate(), Ok(()), "a decoded header is valid");
    Ok(())
}

fn decode_receipt(bytes: &[u8]) -> Result<(), Outcome> {
    let receipt: Signed<Receipt> = rtk_codec::from_slice(bytes).map_err(|e| e.outcome())?;
    let r = &receipt.statement;
    assert!(Receipt::new(r.kind(), r.subject().clone(), r.issuer(), r.observed_at()).is_ok());
    Ok(())
}

/// Every decoder, with a valid encoding to mutate.
fn decoders() -> Vec<(&'static str, Vec<u8>, Decoder)> {
    let keys = keys();
    let sent = send(
        &keys,
        header(Kind::Text, OpClass::Inform),
        &full_body(),
        &[1024],
    );
    let first_entry = JournalEntry::after(
        &JournalHead::genesis(Scope::Space(space())),
        rtk_types::Generation(1),
        DedupKey([0; 32]),
        authority_events(&keys)[0].1.to_body().unwrap(),
    )
    .unwrap();
    let handshake = handshake(&keys, Some([1; 32]));
    let enc = |v: &dyn erased::Encode| v.encode();
    vec![
        (
            "frame",
            Frame::wrap(1, &sent.deliver).unwrap().encode().unwrap(),
            decode_frame as Decoder,
        ),
        (
            "frame-batch",
            enc(&Signed::sign(
                FrameBatch {
                    session: SessionId([1; 16]),
                    batch: 1,
                    frames: vec![Frame::wrap(1, &handshake.hello).unwrap()],
                },
                &keys.session,
            )
            .unwrap()),
            canonical::<Signed<FrameBatch>>,
        ),
        ("deliver", enc(&sent.deliver), canonical::<Deliver>),
        ("header", enc(&sent.deliver.header.statement), decode_header),
        ("sealed-body", sent.plaintext.to_vec(), decode_body),
        ("journal-entry", enc(&first_entry), decode_entry),
        (
            "evidence-event",
            evidence_events(&keys)[1].1.to_body().unwrap(),
            decode_evidence,
        ),
        (
            "authority-event",
            authority_events(&keys)[2].1.to_body().unwrap(),
            decode_authority,
        ),
        ("bundle", bundle(&keys).encode().unwrap(), decode_bundle),
        (
            "qr-part",
            QrPart::new([1; 16], 0, 3, vec![7; 20])
                .unwrap()
                .encode()
                .unwrap(),
            decode_qr,
        ),
        (
            "receipt",
            enc(&Signed::sign(device_receipt(), &keys.device).unwrap()),
            decode_receipt,
        ),
        (
            "client-hello",
            enc(&handshake.hello),
            canonical::<ClientHello>,
        ),
        (
            "broker-challenge",
            enc(&handshake.challenge),
            canonical::<Signed<BrokerChallenge>>,
        ),
        (
            "session-prove",
            enc(&handshake.prove),
            canonical::<SessionProve>,
        ),
        (
            "http-request-proof",
            enc(&Signed::sign(
                HttpRequestProof {
                    session: SessionId([1; 16]),
                    method: "GET".to_owned(),
                    path: "/".to_owned(),
                    body_hash: [0; 32],
                    timestamp: T0,
                    nonce: [0; 16],
                },
                &keys.session,
            )
            .unwrap()),
            canonical::<Signed<HttpRequestProof>>,
        ),
        (
            "device-certificate",
            enc(&Signed::sign(
                device_certificate(&keys, Admitter::RecoverySigner(principal())),
                &keys.recovery,
            )
            .unwrap()),
            canonical::<Signed<DeviceCertificate>>,
        ),
        (
            "principal-credential",
            enc(&Signed::sign(principal_credential(&keys), &keys.authority).unwrap()),
            canonical::<Signed<PrincipalCredential>>,
        ),
        (
            "join-consent",
            enc(&Signed::sign(join_consent(), &keys.device).unwrap()),
            canonical::<Signed<JoinConsent>>,
        ),
        (
            "custodian-key-certificate",
            enc(&Signed::sign(custodian_key_certificate(), &keys.device).unwrap()),
            canonical::<Signed<CustodianKeyCertificate>>,
        ),
        (
            "broker-consent-filter",
            enc(&BrokerConsentFilter {
                manifest: consent_manifest(),
                token: vec![1, 2, 3],
                root: [4; 32],
                holder: [5; 32],
                audience: "broker".into(),
            }),
            canonical::<BrokerConsentFilter>,
        ),
        (
            "consent-narrowing",
            enc(&Signed::sign(consent_manifest(), &keys.device).unwrap()),
            canonical::<Signed<ConsentManifest>>,
        ),
        (
            "controller-statement",
            enc(&SignedControllerStatement::sign_ed25519(
                controller_statement(controller_bodies().remove(1).1),
                &[&keys.controller],
            )
            .unwrap()),
            canonical::<SignedControllerStatement>,
        ),
        (
            "tombstone",
            enc(&Signed::sign(tombstone(&keys), &keys.broker).unwrap()),
            canonical::<Signed<Tombstone>>,
        ),
        (
            "checkpoint",
            enc(&Signed::sign(checkpoint(), &keys.device).unwrap()),
            canonical::<Signed<Checkpoint>>,
        ),
        (
            "approval",
            enc(&Signed::sign(approval(), &keys.device).unwrap()),
            canonical::<Signed<Approval>>,
        ),
        (
            "card",
            enc(&Signed::sign(card(), &keys.device).unwrap()),
            canonical::<Signed<Card>>,
        ),
        ("proposal", enc(&proposal()), canonical::<Proposal>),
        (
            "use-request",
            enc(&Signed::sign(use_request(&keys), &keys.session).unwrap()),
            canonical::<Signed<UseRequest>>,
        ),
        (
            "use-result",
            enc(&UseResult::Refused(Outcome::SecretBudgetExhausted)),
            canonical::<UseResult>,
        ),
        (
            "ingest-result",
            enc(&IngestResult::Sealed {
                payload: secret_payload(),
                exposure: Vec::new(),
            }),
            canonical::<IngestResult>,
        ),
        (
            "relay-result",
            enc(&RelayResult::Refused(Outcome::UnsupportedForRecipient)),
            canonical::<RelayResult>,
        ),
        (
            "reserve-result",
            enc(&ReserveResult::Won {
                seq: rtk_types::Seq(4),
            }),
            canonical::<ReserveResult>,
        ),
    ]
}

/// Type-erased encoding for the sample table.
mod erased {
    pub trait Encode {
        fn encode(&self) -> Vec<u8>;
    }

    impl<T: serde::Serialize> Encode for T {
        fn encode(&self) -> Vec<u8> {
            rtk_codec::to_vec(self).unwrap()
        }
    }
}

#[derive(Debug, Clone)]
enum Mutation {
    Flip(prop::sample::Index, u8),
    Truncate(prop::sample::Index),
    Insert(prop::sample::Index, u8),
    Delete(prop::sample::Index),
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        (any::<prop::sample::Index>(), 1..=255u8).prop_map(|(i, b)| Mutation::Flip(i, b)),
        any::<prop::sample::Index>().prop_map(Mutation::Truncate),
        (any::<prop::sample::Index>(), any::<u8>()).prop_map(|(i, b)| Mutation::Insert(i, b)),
        any::<prop::sample::Index>().prop_map(Mutation::Delete),
    ]
}

fn apply(bytes: &mut Vec<u8>, mutation: &Mutation) {
    if bytes.is_empty() {
        return;
    }
    match mutation {
        Mutation::Flip(i, mask) => {
            let i = i.index(bytes.len());
            bytes[i] ^= mask;
        }
        Mutation::Truncate(i) => bytes.truncate(i.index(bytes.len())),
        Mutation::Insert(i, byte) => bytes.insert(i.index(bytes.len() + 1), *byte),
        Mutation::Delete(i) => {
            bytes.remove(i.index(bytes.len()));
        }
    }
}

#[test]
fn every_sample_decodes() {
    for (name, bytes, decode) in decoders() {
        assert_eq!(decode(&bytes), Ok(()), "{name}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn random_bytes_never_panic_and_are_refused_with_a_typed_outcome(
        bytes in prop::collection::vec(any::<u8>(), 0..512)
    ) {
        for (_, _, decode) in decoders() {
            if let Err(outcome) = decode(&bytes) {
                prop_assert!(!outcome.to_string().is_empty());
            }
        }
    }

    #[test]
    fn mutated_encodings_never_panic_and_accepted_ones_stay_canonical(
        which in any::<prop::sample::Index>(),
        mutations in prop::collection::vec(mutation(), 1..4),
    ) {
        let decoders = decoders();
        let (_, sample, decode) = &decoders[which.index(decoders.len())];
        let mut bytes = sample.clone();
        for m in &mutations {
            apply(&mut bytes, m);
        }
        let _ = decode(&bytes);
    }

    #[test]
    fn opening_arbitrary_ciphertext_output_never_panics(
        aad in prop::collection::vec(any::<u8>(), 0..64),
        plaintext in prop::collection::vec(any::<u8>(), 0..256),
        use_real_aad in any::<bool>(),
    ) {
        let keys = keys();
        let sent = send(&keys, header(Kind::Text, OpClass::Inform), &text_body("x"), &[]);
        let aad = if use_real_aad { sent.aad.clone() } else { aad };
        let result = UnvalidatedMessage::from(sent.deliver).open(
            &keys.broker.verifying_key(),
            &keys.device.verifying_key(),
            &aad,
            &plaintext,
        );
        if let Err(error) = result {
            prop_assert!(!error.outcome().to_string().is_empty());
        }
    }

    #[test]
    fn qr_reassembly_of_arbitrary_parts_never_panics(
        parts in prop::collection::vec(
            (0u16..4, 1u16..4, prop::collection::vec(any::<u8>(), 0..8), 0u64..1_200_000),
            1..12,
        )
    ) {
        let mut reassembly: Option<QrReassembly> = None;
        for (index, total, data, offset) in parts {
            let Ok(part) = QrPart::new([9; 16], index, total, data) else { continue };
            let state = reassembly.get_or_insert_with(|| QrReassembly::start(&part, T0));
            let _ = state.add(&part, at(offset));
        }
    }
}
