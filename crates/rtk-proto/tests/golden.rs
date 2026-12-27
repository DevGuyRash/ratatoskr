//! Golden vectors (architecture §4.2): the exact RCE bytes of a fixed sample of every wire and
//! journal type, committed in `tests/golden/vectors.txt`. Each sample also decodes back to an
//! equal value. A changed vector is a wire-protocol change; regenerate the file deliberately with
//! `RTK_BLESS_GOLDEN=1 cargo test -p rtk-proto --test golden`.

mod common;

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::fs;
use std::path::PathBuf;

use common::*;
use rtk_proto::*;
use rtk_types::{DurationMs, Generation, Kind, OpClass, Outcome, SpaceId};
use serde::Serialize;
use serde::de::DeserializeOwned;

#[derive(Default)]
struct Vectors {
    list: Vec<(String, Vec<u8>)>,
}

impl Vectors {
    #[track_caller]
    fn add<T>(&mut self, name: &str, value: &T)
    where
        T: Serialize + DeserializeOwned + PartialEq + Debug,
    {
        let bytes = rtk_codec::to_vec(value).unwrap_or_else(|e| panic!("{name}: {e}"));
        let back: T = rtk_codec::from_slice(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(&back, value, "{name} does not round-trip");
        self.bytes(name, bytes);
    }

    fn bytes(&mut self, name: &str, bytes: Vec<u8>) {
        assert!(
            !self.list.iter().any(|(n, _)| n == name),
            "duplicate vector {name}"
        );
        self.list.push((name.to_owned(), bytes));
    }

    fn render(&self) -> String {
        let mut out = String::new();
        for (name, bytes) in &self.list {
            out.push_str(name);
            out.push(' ');
            for byte in bytes {
                out.push_str(&format!("{byte:02x}"));
            }
            out.push('\n');
        }
        out
    }
}

fn all_vectors() -> Vectors {
    let keys = keys();
    let mut v = Vectors::default();

    // Message: header, annotation, sealed bodies.
    let sent = send(
        &keys,
        header(Kind::Text, OpClass::Inform),
        &full_body(),
        &[256, 1024],
    );
    v.add("header", &sent.deliver.header.statement);
    v.add("signed-header", &sent.deliver.header);
    let mut timed = full_body();
    timed.attachments[0].expires_at = Some(at(5_000));
    let mut timed_header = header(Kind::Text, OpClass::Inform);
    timed_header.retention_class = timed_header
        .retention_class
        .with_attachment_deadline(timed.attachment_deadline());
    let timed_send = send(&keys, timed_header, &timed, &[4096]);
    v.add(
        "timed-send-v2",
        &SendMessage {
            ordinary_blobs: Vec::new(),
            timed_blobs: vec![timed.attachments[0].sealed.ciphertext_hash],
            header: timed_send.deliver.header,
            mls: vec![0xee; 8],
            device_generation: 12,
        },
    );
    v.add("signed-annotation", &sent.deliver.annotation);
    v.bytes("sealed-body-plaintext", sent.plaintext.to_vec());
    let reopened = SealedBody::from_plaintext(&sent.plaintext).unwrap();
    assert_eq!(
        reopened.encode().unwrap().as_slice(),
        full_body().encode().unwrap().as_slice()
    );
    v.add(
        "introduction-payload",
        &IntroductionPayload {
            subject: principal(),
            note: "a known principal".into(),
            proposed_space: space(),
        },
    );
    for (name, payload) in payloads(&keys) {
        v.add(&format!("payload-{name}"), &payload);
        let mut body = SealedBody::new(payload, franking_key());
        if name == "request" {
            body.effect_key = Some(rtk_crypto::EffectKey::from_bytes([15; 32]));
        }
        let encoded = body.encode().unwrap();
        let (_, plaintext) = body.to_plaintext(&[]).unwrap();
        let back = SealedBody::from_plaintext(&plaintext).unwrap();
        assert_eq!(
            back.encode().unwrap().as_slice(),
            encoded.as_slice(),
            "{name}"
        );
        v.bytes(&format!("sealed-body-{name}"), encoded.to_vec());
    }
    let mut child = header(Kind::Request, OpClass::Act);
    child.parent_request = Some(other_request());
    child.hop_count = 1;
    child.claimed_state_change = Some(StateChange::Claim);
    child.audience = Audience::Principals(BTreeSet::from([other_principal()]));
    child.budget_claim = Some(BudgetClaim {
        ledger: "llm".to_owned(),
        amount: 500,
    });
    child.burn_class = burn_class_view_once();
    v.add("header-request", &child);

    // Receipts, burn records, checkpoints.
    v.add(
        "receipt-broker",
        &Signed::sign(broker_receipt(&keys), &keys.broker).unwrap(),
    );
    v.add(
        "receipt-device",
        &Signed::sign(device_receipt(), &keys.device).unwrap(),
    );
    for (index, authorization) in burn_authorizations(&keys).into_iter().enumerate() {
        v.add(&format!("burn-authorization-{index}"), &authorization);
    }
    let tombstone = tombstone(&keys);
    v.add("burn-notice", &tombstone.notice().unwrap());
    v.add(
        "signed-tombstone",
        &Signed::sign(tombstone, &keys.broker).unwrap(),
    );
    v.add(
        "compact-tombstone",
        &CompactTombstone {
            seq: rtk_types::Seq(42),
            link: ChainLink([1; 32]),
        },
    );
    v.add(
        "signed-checkpoint",
        &Signed::sign(checkpoint(), &keys.device).unwrap(),
    );

    // Approvals.
    v.add(
        "signed-approval",
        &Signed::sign(approval(), &keys.device).unwrap(),
    );

    // Effect records and the evidence journal.
    v.add(
        "signed-attempt-record",
        &Signed::sign(attempt_record(), &keys.device).unwrap(),
    );
    v.add(
        "signed-outcome-record",
        &Signed::sign(outcome_record(), &keys.device).unwrap(),
    );
    v.add(
        "signed-reconciliation-record",
        &Signed::sign(reconciliation_record(), &keys.other_device).unwrap(),
    );
    v.add(
        "signed-disclosure-intent",
        &Signed::sign(disclosure_intent(), &keys.device).unwrap(),
    );
    for (name, event) in evidence_events(&keys) {
        v.add(&format!("evidence-{name}"), &event);
    }

    // Authority journal.
    v.add(
        "authority-request-force-close",
        &AuthorityEvent::RequestForceClose {
            space: space(),
            request: request(),
            operator: principal(),
            device: device(),
            report: vec![1, 2, 3],
        },
    );
    for (name, event) in authority_events(&keys) {
        v.add(&format!("authority-{name}"), &event);
    }

    // Journal envelope.
    let scope = Scope::Space(space());
    let event = &authority_events(&keys)[0].1;
    let first = JournalEntry::after(
        &JournalHead::genesis(scope),
        Generation(1),
        event.dedup_key().unwrap(),
        event.to_body().unwrap(),
    )
    .unwrap();
    let (_, evidence) = &evidence_events(&keys)[0];
    let second = JournalEntry::after(
        &first.head(),
        Generation(1),
        evidence.dedup_key().unwrap(),
        evidence.to_body().unwrap(),
    )
    .unwrap();
    v.add("journal-entry-1", &first);
    v.add("journal-entry-2", &second);
    v.add("journal-head", &second.head());
    for (name, scope) in [
        ("principal", Scope::Principal(principal())),
        ("org", Scope::Org(org())),
        ("deployment", Scope::Deployment),
    ] {
        v.add(&format!("scope-{name}"), &scope);
    }

    // Identity.
    for (name, admitter, key) in [
        (
            "device",
            Admitter::Device(other_device()),
            &keys.other_device,
        ),
        (
            "recovery",
            Admitter::RecoverySigner(principal()),
            &keys.recovery,
        ),
        ("org", Admitter::OrgEnrollment(org()), &keys.authority),
    ] {
        v.add(
            &format!("device-certificate-{name}"),
            &Signed::sign(device_certificate(&keys, admitter), key).unwrap(),
        );
    }
    v.add(
        "custodian-key-certificate",
        &Signed::sign(custodian_key_certificate(), &keys.device).unwrap(),
    );
    v.add(
        "principal-credential",
        &Signed::sign(principal_credential(&keys), &keys.authority).unwrap(),
    );
    v.add(
        "join-consent",
        &Signed::sign(join_consent(), &keys.device).unwrap(),
    );

    // Consent and controller statements.
    v.add(
        "consent-narrowing-device",
        &Signed::sign(consent_manifest(), &keys.device).unwrap(),
    );
    for (name, body) in controller_bodies() {
        v.add(
            &format!("controller-{name}"),
            &SignedControllerStatement::sign_ed25519(
                controller_statement(body),
                &[&keys.controller],
            )
            .unwrap(),
        );
    }

    // Negotiation and session.
    let handshake = handshake(&keys, Some([64; 32]));
    v.add("client-hello", &handshake.hello);
    v.add("signed-broker-challenge", &handshake.challenge);
    v.add("session-prove", &handshake.prove);
    v.add(
        "session-ready",
        &SessionReady {
            session: SessionId([50; 16]),
            expires: at(3_600_000),
        },
    );
    v.add(
        "session-resume",
        &SessionResume {
            cursors: vec![Cursor {
                space: space(),
                after: rtk_types::Seq(40),
            }],
        },
    );
    v.add(
        "session-close",
        &SessionClose {
            reason: Some(Outcome::DeviceDuplicate),
        },
    );
    let ping = Frame::wrap(
        1,
        &CursorRead {
            space: space(),
            after: rtk_types::Seq(0),
            max: 100,
        },
    )
    .unwrap();
    v.add(
        "signed-frame-batch",
        &Signed::sign(
            FrameBatch {
                session: SessionId([50; 16]),
                batch: 1,
                frames: vec![ping],
            },
            &keys.session,
        )
        .unwrap(),
    );
    v.add(
        "signed-http-request-proof",
        &Signed::sign(
            HttpRequestProof {
                session: SessionId([50; 16]),
                method: "POST".to_owned(),
                path: "/v1/send".to_owned(),
                body_hash: [65; 32],
                timestamp: T0,
                nonce: [66; 16],
            },
            &keys.session,
        )
        .unwrap(),
    );

    // Frames and the core frame bodies.
    let accepted = SendAccepted {
        receipt: Signed::sign(broker_receipt(&keys), &keys.broker).unwrap(),
        annotation: sent.deliver.annotation.clone(),
        wake: Some(Outcome::WakeDowngraded {
            reason: Some(rtk_types::WakeReason::RateLimit),
        }),
        deduplicated: false,
    };
    let frames: Vec<(&str, Frame)> = vec![
        (
            "send",
            Frame::wrap(
                2,
                &SendMessage {
                    ordinary_blobs: Vec::new(),
                    timed_blobs: Vec::new(),
                    header: sent.deliver.header.clone(),
                    mls: vec![0xee; 8],
                    device_generation: 12,
                },
            )
            .unwrap(),
        ),
        ("send-accepted", Frame::wrap(2, &accepted).unwrap()),
        ("deliver", Frame::wrap(0, &sent.deliver).unwrap()),
        (
            "receipts",
            Frame::wrap(
                3,
                &Receipts {
                    receipts: vec![Signed::sign(device_receipt(), &keys.device).unwrap()],
                },
            )
            .unwrap(),
        ),
        (
            "denial",
            Frame::wrap(
                4,
                &Denial {
                    message: message_ref(),
                    outcome: Outcome::HeaderMismatch,
                },
            )
            .unwrap(),
        ),
        (
            "cursor-end",
            Frame::wrap(
                5,
                &CursorEnd {
                    e1_available: None,
                    space: space(),
                    through: rtk_types::Seq(42),
                },
            )
            .unwrap(),
        ),
        (
            "attempt-append",
            Frame::wrap(
                6,
                &AttemptAppend {
                    space: space(),
                    event: evidence_events(&keys).remove(1).1,
                },
            )
            .unwrap(),
        ),
        (
            "attempt-ack",
            Frame::wrap(
                6,
                &AttemptAck {
                    reconciliation: None,
                    attempt_id: attempt(),
                    position: 7,
                    deduplicated: false,
                },
            )
            .unwrap(),
        ),
        (
            "refused",
            Frame::wrap(
                7,
                &Refused {
                    outcome: Outcome::JournalUnavailable,
                },
            )
            .unwrap(),
        ),
        (
            "overloaded",
            Frame::wrap(
                8,
                &Overloaded {
                    retry_after: DurationMs::from_secs(5),
                },
            )
            .unwrap(),
        ),
        ("session-hello", Frame::wrap(9, &handshake.hello).unwrap()),
    ];
    for (name, frame) in frames {
        v.add(&format!("frame-{name}"), &frame);
    }

    v.add(
        "broker-consent-filter",
        &BrokerConsentFilter {
            manifest: ConsentManifest {
                principal: principal(),
                version: 1,
                base_version: None,
                rules: Vec::new(),
                issued_at: rtk_types::Timestamp::UNIX_EPOCH,
            },
            token: vec![1, 2, 3],
            root: [4; 32],
            holder: [5; 32],
            audience: "broker".into(),
        },
    );

    // Custodian protocol.
    v.add(
        "use-request",
        &Signed::sign(use_request(&keys), &keys.session).unwrap(),
    );
    v.add(
        "use-result",
        &UseResult::Done {
            output: vec![67],
            echo_detected: false,
            ledger_ordinal: 3,
        },
    );
    let recipient = CustodianRecipient {
        principal: other_principal(),
        device: other_device(),
        custodian_key: rtk_crypto::X25519Public::from_bytes([68; 32]),
    };
    v.add(
        "ingest-request",
        &IngestRequest {
            space: space(),
            display_name: "deploy token".to_owned(),
            kind: rtk_types::SecretKind::Token,
            origin: IngestOrigin::Import,
            declared_entropy_bits: Some(128),
            policy: vec![69],
            recipients: vec![recipient.clone()],
            value_len: 40,
        },
    );
    v.add(
        "ingest-result",
        &IngestResult::Sealed {
            payload: secret_payload(),
            exposure: vec!["the rtk process (zeroizing buffer)".to_owned()],
        },
    );
    v.add(
        "relay-request",
        &RelayRequest {
            handle: handle_id(),
            to: RelayTarget::Principal(other_principal()),
            recipient,
            uses: Some(2),
            narrowing: vec![70],
            request_id: request(),
        },
    );
    v.add(
        "relay-result",
        &RelayResult::Relayed {
            child: secret_payload(),
            transferred: 2,
        },
    );
    v.add(
        "custody-backup",
        &rtk_proto::CustodyBackup {
            custodian: rtk_crypto::X25519Public::from_bytes([68; 32]),
            recovery_key: rtk_crypto::X25519Public::from_bytes([71; 32]),
            backup_key: rtk_crypto::HpkeEnvelope {
                enc: [76; 32],
                ciphertext: vec![77; 48],
            },
            declaration: "opted in".to_owned(),
            keys: rtk_crypto::HpkeEnvelope {
                enc: [72; 32],
                ciphertext: vec![73; 16],
            },
            secrets: rtk_crypto::HpkeEnvelope {
                enc: [74; 32],
                ciphertext: vec![75; 16],
            },
        },
    );
    v.add(
        "reserve-request",
        &ReserveRequest {
            space: space(),
            register: "budget:deploy".to_owned(),
            handle: handle_id(),
            slot: 3,
            uses: 1,
            if_seq: Some(rtk_types::Seq(40)),
        },
    );
    v.add(
        "reserve-result",
        &ReserveResult::Won {
            seq: rtk_types::Seq(44),
        },
    );

    // Bundles.
    let bundle = bundle(&keys);
    let file = bundle.encode().unwrap();
    assert_eq!(
        UnverifiedBundle::decode(&file)
            .unwrap()
            .verify(&keys.device.verifying_key())
            .unwrap(),
        bundle
    );
    v.bytes("bundle-file", file);
    v.add("bundle-stamp", &stamp());
    let part = QrPart::new([71; 16], 0, 2, vec![72; 8]).unwrap();
    assert_eq!(QrPart::decode(&part.encode().unwrap()).unwrap(), part);
    v.add("qr-part", &part);

    // Ceremonies and cards.
    let proposal = proposal();
    v.add("ceremony-proposal", &proposal);
    v.add(
        "ceremony-confirmation",
        &Signed::sign(
            CeremonyConfirmation {
                proposal: proposal.id,
                class: proposal.class,
                decision: CeremonyDecision::Confirm,
                rendered: rendered_digest(&proposal, "Approve bridge.attach?").unwrap(),
                channel: CeremonyChannel::SeparateDevice,
                device: device(),
                confirmed_at: at(9_000),
            },
            &keys.device,
        )
        .unwrap(),
    );
    v.add("signed-card", &Signed::sign(card(), &keys.device).unwrap());

    v
}

/// Bytes pinned at ca52d187: restore must open every original sealed payload (§19).
#[test]
fn original_sealed_bodies_remain_readable() {
    for line in include_str!("golden/sealed-v1.txt").lines() {
        let (name, hex) = line.split_once(' ').unwrap();
        let bytes: Vec<u8> = hex
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let mut framed = Vec::new();
        if name == "sealed-body-plaintext" {
            framed = bytes;
        } else {
            rtk_codec::write_bytes(&mut framed, &bytes);
        }
        let body = SealedBody::from_plaintext(&framed).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(body.lineage.derived_from.is_empty(), "{name}");
        assert_eq!(
            body.lineage.trust_floor,
            if matches!(body.payload, Payload::External(_)) {
                TrustFloor::External
            } else {
                TrustFloor::MemberVerified
            },
            "{name}"
        );
        let (_, current) = body.to_plaintext(&[]).unwrap();
        let back = SealedBody::from_plaintext(&current).unwrap();
        assert_eq!(
            body.encode().unwrap().as_slice(),
            back.encode().unwrap().as_slice(),
            "{name}"
        );
        if name == "sealed-body-plaintext" {
            let hex = include_str!("golden/signed-text-v1.hex").trim();
            let bytes: Vec<u8> = hex
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect();
            let header: SignedHeader = rtk_codec::from_slice(&bytes).unwrap();
            rtk_crypto::verify_opening(
                &header.statement.content_commitment,
                &body.franking_key,
                &header.statement.commitment_input().unwrap(),
                &body.encode().unwrap(),
            )
            .unwrap();
            assert_eq!(body.payload, full_body().payload);
        }
    }
}

fn other_request() -> rtk_types::RequestId {
    rtk_types::RequestId::from_bytes([99; 16])
}

#[test]
fn every_wire_and_journal_type_matches_its_golden_vector() {
    let rendered = all_vectors().render();
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/vectors.txt");
    if std::env::var_os("RTK_BLESS_GOLDEN").is_some() {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, &rendered).unwrap();
        return;
    }
    let committed = fs::read_to_string(&path).expect("tests/golden/vectors.txt is committed");
    let committed: Vec<&str> = committed.lines().collect();
    let current: Vec<&str> = rendered.lines().collect();
    for line in &current {
        let name = line.split(' ').next().unwrap_or_default();
        let golden = committed
            .iter()
            .find(|l| l.split(' ').next() == Some(name))
            .unwrap_or_else(|| panic!("no golden vector for {name}: {line}"));
        assert_eq!(line, golden, "vector {name} changed");
    }
    assert_eq!(
        current.len(),
        committed.len(),
        "a golden vector was removed"
    );
}

#[test]
fn the_space_fixture_is_stable() {
    // Guards the fixtures the vectors are built from.
    assert_eq!(space(), SpaceId::from_bytes([1; 16]));
}
