//! What a broker, a peer broker and a member of a space send: frames, records, groups, bundles.
#[path = "../../../rtk-proto/tests/common/mod.rs"]
mod samples;

use super::{Target, choice};
use rtk_proto::*;
use rtk_types::{Kind, OpClass};
use samples::*;
use serde::{Serialize, de::DeserializeOwned};

pub fn targets() -> Vec<Target> {
    vec![
        Target {
            name: "wire-frame",
            seeds: frames,
            run: frame,
        },
        Target {
            name: "wire-record",
            seeds: || records().into_iter().map(|record| record.1).collect(),
            run: record,
        },
        Target {
            name: "message-body",
            seeds: bodies,
            run: body,
        },
        Target {
            name: "group-message",
            seeds: groups,
            run: group,
        },
        Target {
            name: "bundle",
            seeds: bundles,
            run: bundle,
        },
        Target {
            name: "session-event",
            seeds: || {
                vec![
                    b"\x07event: message\nid: 7\ndata: {\"status\":\"completed\"}\n\n".to_vec(),
                    b"\x01: keep-alive\r\n\r\ndata: a\r\ndata: b\r\n\r\n".to_vec(),
                ]
            },
            run: events,
        },
        Target {
            name: "json-value",
            seeds: || {
                let value = serde_json::json!({"a":[1,-2.5,"x",null,true],"b":{"c":1e300}});
                vec![rtk_sdk::encode_json(&value).unwrap(), b"7.250".to_vec()]
            },
            run: |input| {
                if let Some(value) = rtk_sdk::decode_json(input) {
                    // What one member accepts, every member reads again.
                    assert_eq!(rtk_sdk::canonical_json(&value).unwrap(), value);
                }
                let _ = rtk_sdk::OutboundEvent::decode_arguments(input);
                let _ = Decimal::parse(&String::from_utf8_lossy(input));
            },
        },
    ]
}

fn encoded<T: Serialize>(value: &T) -> Vec<u8> {
    rtk_codec::to_vec(value).unwrap()
}

/// Decode as `T`. What is accepted is what its author signed, byte for byte.
fn canonical<T: Serialize + DeserializeOwned>(input: &[u8]) {
    if let Ok(value) = rtk_codec::from_slice::<T>(input) {
        assert_eq!(encoded(&value), input, "a second encoding was accepted");
    }
}

fn sent() -> Sent {
    send(
        &keys(),
        header(Kind::Text, OpClass::Inform),
        &full_body(),
        &[1024],
    )
}

fn frames() -> Vec<Vec<u8>> {
    let deliver = Frame::wrap(1, &sent().deliver).unwrap();
    let peer = rtk_broker::federation::PeerMessage::Deliver {
        route: rtk_broker::federation::Route {
            message: [1; 32],
            path: vec![BrokerId([2; 32])],
            hops_left: 3,
        },
        device: (principal(), device()),
        frame: deliver.clone(),
    };
    vec![deliver.encode().unwrap(), peer.encode().unwrap()]
}

fn frame(input: &[u8]) {
    if let Ok(frame) = Frame::decode(input, MAX_FRAME_LEN) {
        assert_eq!(frame.encode().unwrap(), input);
        let _ = frame.open::<SendMessage>();
        let _ = frame.open::<Deliver>();
        let _ = frame.open::<AttemptAppend>();
        let _ = frame.open::<SessionProve>();
        let _ = frame.open::<ClientHello>();
    }
    let _ = rtk_broker::federation::PeerMessage::decode(input);
}

type Parser = fn(&[u8]);
type Record = (Parser, Vec<u8>);

/// The signed records a stranger can send first: certificates, consent, statements, use.
fn records() -> Vec<Record> {
    let keys = keys();
    let records: Vec<Record> = vec![
        (
            canonical::<Signed<ConsentManifest>>,
            encoded(&Signed::sign(consent_manifest(), &keys.device).unwrap()),
        ),
        (
            canonical::<Signed<Checkpoint>>,
            encoded(&Signed::sign(checkpoint(), &keys.device).unwrap()),
        ),
        (
            canonical::<Signed<Approval>>,
            encoded(&Signed::sign(approval(), &keys.device).unwrap()),
        ),
        (
            canonical::<Signed<Receipt>>,
            encoded(&Signed::sign(device_receipt(), &keys.device).unwrap()),
        ),
        (
            canonical::<Signed<Tombstone>>,
            encoded(&Signed::sign(tombstone(&keys), &keys.broker).unwrap()),
        ),
        (
            canonical::<SignedControllerStatement>,
            encoded(
                &SignedControllerStatement::sign_ed25519(
                    controller_statement(consent_reset()),
                    &[&keys.controller],
                )
                .unwrap(),
            ),
        ),
        (
            canonical::<PublicHeader>,
            encoded(&header(Kind::Text, OpClass::Inform)),
        ),
        (
            |input| {
                let _ = AuthorityEvent::from_body(input);
                let _ = EvidenceEvent::from_body(input);
                let _ = rtk_identity::IdentityRecord::decode(input);
                let _ = rtk_retention::feed::decode_entry(input);
                let _ = rtk_retention::audit::decode_record(input);
            },
            evidence_events(&keys)[1].1.to_body().unwrap(),
        ),
        (
            |input| {
                let _ = rtk_delivery::decode_succession(input);
            },
            vec![0],
        ),
    ];
    records
        .into_iter()
        .enumerate()
        .map(|(index, (parser, seed))| (parser, [vec![index as u8], seed].concat()))
        .collect()
}

fn record(input: &[u8]) {
    static PARSERS: std::sync::OnceLock<Vec<Parser>> = std::sync::OnceLock::new();
    let parsers = PARSERS.get_or_init(|| records().into_iter().map(|record| record.0).collect());
    let (index, rest) = choice(input, parsers.len());
    parsers[index](rest);
}

fn bodies() -> Vec<Vec<u8>> {
    vec![
        sent().plaintext.to_vec(),
        text_body("x").encode().unwrap().to_vec(),
    ]
}

fn body(input: &[u8]) {
    if let Ok(body) = SealedBody::from_plaintext(input) {
        let _ = body.encode().unwrap();
    }
    let _ = ClearMessage::decode(input);
    let _ = rtk_delivery::DerivedContent::decode(input);
    let _ = rtk_retention::report::FrankedReport::decode(input);
    let _ = rtk_webhooks::ingest::Sealed::open(input);
    // A member's sealed text reaches the parser only after the frame around it was checked.
    let sent = sent();
    let _ = UnvalidatedMessage::from(sent.deliver).open(
        &keys().broker.verifying_key(),
        &keys().device.verifying_key(),
        &sent.aad,
        input,
    );
}

fn groups() -> Vec<Vec<u8>> {
    // RFC 9420 §6: version, wire format, group, epoch, content type, then three vectors.
    let mut message = vec![0, 1, 0, 2, 16];
    message.extend([1; 16]);
    message.extend(7_u64.to_be_bytes());
    message.push(1);
    for vector in [&b"aad"[..], &[1; 12], &[2; 40]] {
        message.push(vector.len() as u8);
        message.extend(vector);
    }
    vec![
        message,
        rtk_mls::GroupPolicy::default().encode().unwrap(),
        // A Welcome of cipher suite 1 with no recipient.
        vec![0, 1, 0, 3, 0, 1, 0, 0],
    ]
}

fn group(input: &[u8]) {
    let _ = rtk_mls::Envelope::decode(input);
    let _ = rtk_mls::Group::welcome_recipient(input);
    if let Ok(policy) = rtk_mls::GroupPolicy::decode(input) {
        assert_eq!(policy.encode().unwrap(), input);
    }
    let _ = rtk_broker::mls::read_envelope(input);
    let _ = rtk_broker::mls::check_welcome(input);
    let _ = rtk_broker::mls::welcome_references(input);
}

fn bundles() -> Vec<Vec<u8>> {
    let part = QrPart::new([1; 16], 0, 3, vec![7; 20]).unwrap();
    vec![
        part.encode().unwrap(),
        samples::bundle(&keys()).encode().unwrap(),
    ]
}

fn bundle(input: &[u8]) {
    if let Ok(bundle) = UnverifiedBundle::decode(input) {
        let _ = bundle.verify(&keys().device.verifying_key());
    }
    if let Ok(part) = QrPart::decode(input) {
        let mut parts = QrReassembly::start(&part, T0);
        let _ = parts.add(&part, T0);
    }
}

fn events(input: &[u8]) {
    let (width, rest) = choice(input, 64);
    let mut parser = rtk_api::SseDecoder::new();
    for chunk in rest.chunks(width + 1) {
        if parser.push(chunk).is_err() {
            return;
        }
    }
}
