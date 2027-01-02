//! The validation pipeline and dispatch gates (§6.4, §8.4, §8.5): a header that disagrees with
//! its body is refused before injection, a message burned before dispatch is never injected,
//! and a view-once message is dispatched at most once, even across a crash.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use common::raw::RawDevice;
use common::{Member, Pki, WAIT, direct_space, eventually, introduce, join};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    AncestryDigest, Audience, HeaderBurnClass, IdempotencyKey, Payload, PrincipalKind,
    PublicHeader, RequestPayload, SealedBody, SizeBucket, TextPayload,
};
use rtk_sdk::{BrokerClient, Compose, HistoryStatus, InboxState, SdkError, SpaceKind};
use rtk_types::{
    BurnClass, BurnTrigger, DurationMs, Generation, HasOutcome, Kind, MessageRef, OpClass, Outcome,
    RequestId, RetentionClass, WakeLevel,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_header_that_disagrees_with_its_body_is_refused_before_injection() {
    // Keep the source and raw derivatives at one sequenced time so the one-hour
    // retention class does not restart a source's lifetime (PRD §8.8).
    let clock = ManualClock::new(SystemClock.now());
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    mismatched_header(pki, broker, clock).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mismatched_header_is_refused_on_postgresql() {
    let clock = ManualClock::new(SystemClock.now());
    let pki = Pki::new(Arc::new(clock.clone()));
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    mismatched_header(pki, broker, clock).await;
}

async fn mismatched_header<P, J>(pki: Pki, broker: common::TestBroker<P, J>, clock: ManualClock)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let mut alice = Member::enroll(&pki, 11, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 12, PrincipalKind::Human).await;
    let mut raw = RawDevice::new(&pki, 13);
    introduce(&alice, &bob).await;
    for member in [&alice, &bob] {
        member
            .endpoint
            .record_principal(raw.facts.clone())
            .await
            .unwrap();
        raw.know(&member.facts);
    }
    broker.register_device(raw.device, raw.signer.verifying_key().unwrap());
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();

    let space = alice
        .endpoint
        .create_named_space(
            pki.template(SpaceTemplate::Team),
            SpaceKind::Group,
            rtk_sdk::space_management::CreationOptions {
                name: "bounded pipeline evidence".into(),
                policy: None,
                confidentiality: rtk_types::Confidentiality::Sealed,
                discoverability: rtk_types::Discoverability::Private,
                default_burn: None,
                retention: RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_hours(1))),
                group: Default::default(),
                witness_k: None,
                kt_max_staleness: None,
                verified_within: None,
            },
        )
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    // The hostile device joins through the ordinary consent-gated path.
    let invitation = alice.endpoint.invite(space, raw.principal).await.unwrap();
    let offer = raw.offer(&pki, invitation);
    let pending = alice.endpoint.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    raw.join(&pki, &welcome);
    let info = alice.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.members.len(), 3);
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().epoch == info.epoch
    })
    .await;

    let recipient = bob
        .endpoint
        .accept_reports(
            false,
            DurationMs::from_mins(30),
            pki.now().saturating_add(DurationMs::from_hours(1)),
            "no onward disclosure".into(),
        )
        .await
        .unwrap();
    let declaration = alice
        .endpoint
        .declare_reporting(rtk_sdk::ReportingPolicy {
            space,
            recipient: Some(recipient),
        })
        .await
        .unwrap();
    a.wait_accepted(declaration, WAIT).await.unwrap();

    // Header says text; the sealed body is a typed request (T-HON-2).
    let request = RequestId::from_bytes([3; 16]);
    let header = PublicHeader {
        space,
        thread: info.main_thread,
        sender_device: raw.device,
        kind: Kind::Text,
        op_class: OpClass::Inform,
        request_id: request,
        parent_request: None,
        ancestry_digest: AncestryDigest::root(&space, &request),
        hop_count: 0,
        claimed_state_change: None,
        claim_generation: Generation(0),
        size_bucket: SizeBucket(0),
        audience: Audience::ThreadSubscribers,
        wake_requested: WakeLevel::None,
        wake_targets: BTreeSet::new(),
        budget_claim: None,
        burn_class: HeaderBurnClass::default(),
        retention_class: RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_hours(1)))
            .unwrap(),
        effect_class: None,
        idempotency_key: IdempotencyKey([9; 16]),
        file_commitment: None,
        content_commitment: rtk_crypto::ContentCommitment([0; 32]),
        policy_generation: Generation(1),
        capability_ref: None,
        prev_link: rtk_proto::ChainLink::GENESIS,
    };
    let header_template = header.clone();
    let body = SealedBody::new(
        Payload::Request(RequestPayload {
            feedback_key: None,
            independently_reproducible_evidence: false,
            op: "send".into(),
            args: Vec::new(),
            deadline: pki.now().saturating_add(DurationMs::from_hours(1)),
        }),
        raw.franking(),
    );
    let send = raw.seal(&pki, space, header, &body);
    let answer = broker.sequence_raw(raw.device, send).await;
    let accepted: rtk_proto::SendAccepted = answer.open().unwrap();
    let message = accepted.annotation.statement.message_ref();

    for member in [&alice, &bob] {
        eventually(&member.endpoint, || async {
            member
                .endpoint
                .history(space)
                .await
                .unwrap()
                .iter()
                .any(|entry| entry.message == message)
        })
        .await;
        let history = member.endpoint.history(space).await.unwrap();
        let entry = history
            .iter()
            .find(|entry| entry.message == message)
            .unwrap();
        assert_eq!(entry.status, HistoryStatus::Denied(Outcome::HeaderMismatch));
        assert!(
            member
                .endpoint
                .inbox_entry(message)
                .await
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            member.endpoint.dispatch(message).await,
            Err(SdkError::Outcome(Outcome::NotFound))
        ));
    }

    let lie = message;
    assert!(matches!(
        alice.endpoint.body(lie).await,
        Err(SdkError::Outcome(Outcome::NotVisible))
    ));
    assert_eq!(
        alice.endpoint.preservable(lie).await.unwrap(),
        Some(bob.principal)
    );

    // An authenticated sender can still supply a range ending inside a character.
    // It must not produce a badge or an injectable message.
    let request = RequestId::from_bytes([112; 16]);
    let header = PublicHeader {
        request_id: request,
        ancestry_digest: AncestryDigest::root(&space, &request),
        idempotency_key: IdempotencyKey([112; 16]),
        ..header_template.clone()
    };
    let mut body = SealedBody::new(
        Payload::Text(TextPayload {
            text: "é".into(),
            supersedes: None,
        }),
        raw.franking(),
    );
    body.mentions.push(rtk_proto::Mention {
        target: rtk_proto::MentionTarget::Principal(bob.principal),
        start: 0,
        end: 1,
    });
    let send = raw.seal(&pki, space, header, &body);
    let accepted: rtk_proto::SendAccepted =
        broker.sequence_raw(raw.device, send).await.open().unwrap();
    let malformed = accepted.annotation.statement.message_ref();
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .history_entry(malformed)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    assert_eq!(
        bob.endpoint
            .history_entry(malformed)
            .await
            .unwrap()
            .unwrap()
            .status,
        HistoryStatus::Denied(Outcome::Malformed)
    );
    assert!(bob.endpoint.inbox_entry(malformed).await.unwrap().is_none());

    // A sealed note cannot displace the latest report for a different request.
    let header = PublicHeader {
        kind: Kind::Progress,
        claim_generation: Generation(1),
        idempotency_key: IdempotencyKey([113; 16]),
        ..header_template.clone()
    };
    let body = SealedBody::new(
        Payload::Progress(rtk_proto::ProgressPayload {
            request,
            note: "other work".into(),
        }),
        raw.franking(),
    );
    let send = raw.seal(&pki, space, header, &body);
    let accepted: rtk_proto::SendAccepted =
        broker.sequence_raw(raw.device, send).await.open().unwrap();
    let misplaced = accepted.annotation.statement.message_ref();
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .history_entry(misplaced)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    assert_eq!(
        bob.endpoint
            .history_entry(misplaced)
            .await
            .unwrap()
            .unwrap()
            .status,
        HistoryStatus::Denied(Outcome::HeaderMismatch)
    );
    assert!(bob.endpoint.inbox_entry(misplaced).await.unwrap().is_none());

    // T-HON-1: a request whose registry `op_class` is `act` under a header saying `inform`.
    let request = RequestId::from_bytes([4; 16]);
    let header = PublicHeader {
        kind: Kind::Request,
        op_class: OpClass::Inform,
        request_id: request,
        ancestry_digest: AncestryDigest::root(&space, &request),
        effect_class: Some(rtk_types::EffectClass::E2),
        idempotency_key: IdempotencyKey([10; 16]),
        ..header_template.clone()
    };
    let mut body = SealedBody::new(
        Payload::Request(RequestPayload {
            feedback_key: None,
            independently_reproducible_evidence: false,
            op: common::CHARGE_E2.into(),
            args: Vec::new(),
            deadline: pki.now().saturating_add(DurationMs::from_hours(1)),
        }),
        raw.franking(),
    );
    body.effect_key = Some(rtk_crypto::EffectKey::from_bytes([3; 32]));
    let send = raw.seal(&pki, space, header, &body);
    let answer = broker.sequence_raw(raw.device, send).await;
    let accepted: rtk_proto::SendAccepted = answer.open().unwrap();
    let message = accepted.annotation.statement.message_ref();
    for member in [&alice, &bob] {
        eventually(&member.endpoint, || async {
            member
                .endpoint
                .history(space)
                .await
                .unwrap()
                .iter()
                .any(|entry| entry.message == message)
        })
        .await;
        let history = member.endpoint.history(space).await.unwrap();
        let entry = history
            .iter()
            .find(|entry| entry.message == message)
            .unwrap();
        assert_eq!(entry.status, HistoryStatus::Denied(Outcome::HeaderMismatch));
        assert!(
            member
                .endpoint
                .inbox_entry(message)
                .await
                .unwrap()
                .is_none()
        );
    }
    let class_lie = message;
    assert_eq!(
        alice.endpoint.preservable(class_lie).await.unwrap(),
        Some(bob.principal)
    );
    // A missing declaration is reportable even for an individually timed file.
    let request = RequestId::from_bytes([97; 16]);
    let timed_header = PublicHeader {
        request_id: request,
        ancestry_digest: AncestryDigest::root(&space, &request),
        idempotency_key: IdempotencyKey([97; 16]),
        ..header_template.clone()
    };
    let mut timed = SealedBody::new(
        Payload::Text(TextPayload {
            text: "unreported".into(),
            supersedes: None,
        }),
        raw.franking(),
    );
    let (_, sealed) = rtk_crypto::seal_attachment(&mut rtk_crypto::OsRng, b"brief").unwrap();
    timed.attachments.push(rtk_proto::Attachment {
        expires_after: None,
        expires_at: Some(pki.now().saturating_add(DurationMs::from_mins(1))),
        sealed,
        size: 5,
        name: "brief.txt".into(),
        media_type: "text/plain".into(),
    });
    let send = raw.seal(&pki, space, timed_header, &timed);
    let accepted: rtk_proto::SendAccepted =
        broker.sequence_raw(raw.device, send).await.open().unwrap();
    let rejected = accepted.annotation.statement.message_ref();
    eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .history_entry(rejected)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    assert_eq!(
        alice
            .endpoint
            .history_entry(rejected)
            .await
            .unwrap()
            .unwrap()
            .status,
        HistoryStatus::Denied(Outcome::HeaderMismatch)
    );
    assert_eq!(
        alice.endpoint.preservable(rejected).await.unwrap(),
        Some(bob.principal)
    );
    assert_eq!(
        alice.endpoint.preservable(lie).await.unwrap(),
        Some(bob.principal)
    );

    timed.file_opening = Some(rtk_crypto::FileOpening::from_bytes([53; 32]));
    // T-HON-4. The submission opens the declaration in the signed header,
    // but the authenticated MLS plaintext changes exactly one field.
    let declaration = timed.file_uses().unwrap();
    let add_instruction = |raw: &RawDevice,
                           send: &mut rtk_proto::SendMessage,
                           body: &SealedBody| {
        use rtk_proto::files::{FileInstruction, SequencerKey};
        let secret = rtk_crypto::X25519Secret::generate(&mut rtk_crypto::OsRng);
        let key = SequencerKey {
            space,
            broker: rtk_proto::BrokerId::from_key(&pki.broker.verifying_key()),
            generation: Generation(1),
            public: secret.public_key(),
            starts: pki.now(),
            expires: pki.now().saturating_add(DurationMs::from_days(1)),
        };
        // RawDevice signs via the MLS signer. Sign the exact attempt with
        // that device and verify it as the sequencer before delivery.
        let attempt = FileInstruction::seal(
            &key,
            &send.header,
            &send.mls,
            body.file_opening.as_ref().unwrap(),
            &declaration,
            pki.now(),
            &rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Device),
        )
        .unwrap();
        send.file_instruction = Some(raw.signer.sign_statement(attempt.statement).unwrap());
        let opened = FileInstruction::open(
            send.file_instruction.as_ref(),
            &key,
            &secret,
            &send.header,
            &send.mls,
            &raw.signer.verifying_key().unwrap(),
            pki.now(),
        )
        .unwrap();
        assert!(opened == declaration);
    };
    for salt in [94, 95] {
        let request = RequestId::from_bytes([salt; 16]);
        let header = PublicHeader {
            request_id: request,
            ancestry_digest: AncestryDigest::root(&space, &request),
            idempotency_key: IdempotencyKey([salt; 16]),
            file_commitment: timed.file_commitment().unwrap(),
            ..header_template.clone()
        };
        let old = timed.attachments[0].expires_at;
        if salt == 94 {
            timed.attachments[0].sealed.ciphertext_hash[0] ^= 1;
        } else {
            timed.attachments[0].expires_at =
                Some(pki.now().saturating_add(DurationMs::from_secs(59)));
        }
        let mut send = raw.seal(&pki, space, header, &timed);
        add_instruction(&raw, &mut send, &timed);
        timed.attachments[0].sealed.ciphertext_hash = declaration[0].ciphertext_hash;
        timed.attachments[0].expires_at = old;
        let accepted: rtk_proto::SendAccepted =
            broker.sequence_raw(raw.device, send).await.open().unwrap();
        let reference = accepted.annotation.statement.message_ref();
        for member in [&alice, &bob] {
            eventually(&member.endpoint, || async {
                member.endpoint.space_info(space).await.unwrap().cursor >= reference.seq
            })
            .await;
            assert_eq!(
                member
                    .endpoint
                    .history_entry(reference)
                    .await
                    .unwrap()
                    .unwrap()
                    .status,
                HistoryStatus::Denied(Outcome::HeaderMismatch)
            );
            assert!(member.endpoint.body(reference).await.is_err());
            assert!(member.endpoint.dispatch(reference).await.is_err());
            assert!(
                member
                    .endpoint
                    .inbox_entry(reference)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(
            alice.endpoint.preservable(reference).await.unwrap(),
            Some(bob.principal)
        );
    }
    // A timed opening with the right deadline can still prove a kind lie.
    // Quarantine stores the exact opening for the moderator.
    let request = RequestId::from_bytes([98; 16]);
    let header = PublicHeader {
        request_id: request,
        ancestry_digest: AncestryDigest::root(&space, &request),
        idempotency_key: IdempotencyKey([98; 16]),
        file_commitment: timed.file_commitment().unwrap(),
        ..header_template.clone()
    };
    let original = std::mem::replace(
        &mut timed.payload,
        Payload::Request(RequestPayload {
            feedback_key: None,
            independently_reproducible_evidence: false,
            op: "send".into(),
            args: Vec::new(),
            deadline: pki.now().saturating_add(DurationMs::from_hours(1)),
        }),
    );
    let mut send = raw.seal(&pki, space, header, &timed);
    add_instruction(&raw, &mut send, &timed);
    timed.payload = original;
    let accepted: rtk_proto::SendAccepted =
        broker.sequence_raw(raw.device, send).await.open().unwrap();
    let mismatch = accepted.annotation.statement.message_ref();
    eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .history_entry(mismatch)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    assert_eq!(
        alice.endpoint.preservable(mismatch).await.unwrap(),
        Some(bob.principal)
    );
    let index = [space.as_bytes().as_slice(), &mismatch.seq.0.to_be_bytes()].concat();
    let proof: zeroize::Zeroizing<Vec<u8>> = zeroize::Zeroizing::new(
        rusqlite::Connection::open(&alice.db)
            .unwrap()
            .query_row(
                "SELECT secret FROM sdk_records WHERE kind='header-mismatch-evidence' AND key=?1",
                [index],
                |row| row.get(0),
            )
            .unwrap(),
    );
    let file_key = timed.attachments[0].sealed.key.expose_secret();
    assert!(proof.windows(32).any(|bytes| bytes == file_key));

    // Sender-authenticated source lineage may lower trust or tighten read limits,
    // never erase inherited sources or raise their provenance (§14.8, §8.8).
    let mut compose = Compose::new(
        space,
        info.main_thread,
        Payload::External(rtk_proto::ExternalPayload {
            source: "mail:fixture".into(),
            event_id: "lineage-source".into(),
            content: b"untrusted input".to_vec(),
            received_at: pki.now(),
        }),
    );
    compose.burn = Some(HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::AfterNReads { n: 3 }]),
        ..Default::default()
    });
    let outbox = alice.endpoint.send(compose).await.unwrap();
    a.wait_accepted(outbox, WAIT).await.unwrap();
    let source = alice.endpoint.sent_ref(outbox).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= source.seq
    })
    .await;
    let mut intermediate = source;
    for variant in 0..3u8 {
        let id = RequestId::from_bytes([60 + variant; 16]);
        let header = PublicHeader {
            request_id: id,
            ancestry_digest: AncestryDigest::root(&space, &id),
            idempotency_key: IdempotencyKey([60 + variant; 16]),
            burn_class: HeaderBurnClass {
                triggers: BurnClass::new([BurnTrigger::AfterNReads { n: 1 }]),
                ..Default::default()
            },
            ..header_template.clone()
        };
        let mut body = SealedBody::new(
            Payload::Text(TextPayload {
                text: "derived input".into(),
                supersedes: None,
            }),
            raw.franking(),
        );
        body.lineage
            .derived_from
            .insert(if variant == 2 { intermediate } else { source });
        body.lineage.trust_floor = if variant == 0 {
            rtk_proto::TrustFloor::MemberVerified
        } else {
            rtk_proto::TrustFloor::External
        };
        let send = raw.seal(&pki, space, header, &body);
        let accepted: rtk_proto::SendAccepted =
            broker.sequence_raw(raw.device, send).await.open().unwrap();
        let reference = accepted.annotation.statement.message_ref();
        for member in [&alice, &bob] {
            eventually(&member.endpoint, || async {
                member.endpoint.space_info(space).await.unwrap().cursor >= reference.seq
            })
            .await;
            let status = member
                .endpoint
                .history(space)
                .await
                .unwrap()
                .into_iter()
                .find(|m| m.message == reference)
                .unwrap()
                .status;
            assert_eq!(
                status,
                if variant == 1 {
                    HistoryStatus::Validated
                } else {
                    HistoryStatus::Denied(Outcome::HeaderMismatch)
                }
            );
        }
        if variant == 1 {
            intermediate = reference;
        }
    }
    // PRD §8.4: neither a generic SDK send nor a signed hostile request can promise
    // independently reproducible evidence under this one-hour space ceiling. In particular,
    // claiming an infinite message class cannot escape the enclosing space policy.
    let deadline = pki.now().saturating_add(DurationMs::from_mins(1));
    let args = rtk_codec::to_vec(&std::collections::BTreeMap::from([(
        "text",
        "retained evidence",
    )]))
    .unwrap();
    let own_capability = alice
        .endpoint
        .request_capability(space, "send".into(), DurationMs::from_mins(5))
        .await
        .unwrap();
    let send_class = common::operations().resolve("send").op_class;
    let mut compose = Compose::new(
        space,
        info.main_thread,
        Payload::Request(RequestPayload {
            feedback_key: None,
            op: "send".into(),
            args: args.clone(),
            deadline,
            independently_reproducible_evidence: true,
        }),
    );
    compose.request = Some(rtk_sdk::RequestHeader {
        request_id: RequestId::from_bytes([47; 16]),
        parent: None,
        op_class: send_class,
        effect_class: Some(rtk_types::EffectClass::E1),
        capability: Some(own_capability),
        effect_key: None,
    });
    assert_eq!(
        rtk_types::HasOutcome::outcome(&alice.endpoint.send(compose).await.unwrap_err()),
        Outcome::BurnConflictsAcceptanceContract
    );
    let capability = alice
        .endpoint
        .issue_grant(
            space,
            raw.principal,
            raw.signer.verifying_key().unwrap(),
            BTreeSet::from([rtk_policy::Right::new("send").unwrap()]),
            pki.now().saturating_add(DurationMs::from_mins(5)),
            None,
        )
        .await
        .unwrap();
    for (salt, retention) in [
        (45, RetentionClass::default()),
        (
            46,
            RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_secs(1))).unwrap(),
        ),
    ] {
        let request = RequestId::from_bytes([salt; 16]);
        let header = PublicHeader {
            kind: Kind::Request,
            op_class: send_class,
            request_id: request,
            ancestry_digest: AncestryDigest::root(&space, &request),
            effect_class: Some(rtk_types::EffectClass::E1),
            capability_ref: Some(capability.clone()),
            retention_class: retention,
            idempotency_key: IdempotencyKey([salt; 16]),
            ..header_template.clone()
        };
        let body = SealedBody::new(
            Payload::Request(RequestPayload {
                feedback_key: None,
                op: "send".into(),
                args: args.clone(),
                deadline,
                independently_reproducible_evidence: true,
            }),
            raw.franking(),
        );
        let send = raw.seal(&pki, space, header, &body);
        let accepted: rtk_proto::SendAccepted =
            broker.sequence_raw(raw.device, send).await.open().unwrap();
        let reference = accepted.annotation.statement.message_ref();
        for member in [&alice, &bob] {
            eventually(&member.endpoint, || async {
                member.endpoint.refusal(reference).await.unwrap().is_some()
            })
            .await;
            assert_eq!(
                member
                    .endpoint
                    .refusal(reference)
                    .await
                    .unwrap()
                    .unwrap()
                    .outcome,
                Outcome::BurnConflictsAcceptanceContract
            );
            assert!(
                member
                    .endpoint
                    .request_snapshot(space, request)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                member
                    .endpoint
                    .inbox_entry(reference)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    // The public sender API refuses fabricated quotes. A hostile member can still seal one
    // directly; the recipient must independently check it before issuing validation receipts.
    let source_id = alice
        .endpoint
        .send_text(space, info.main_thread, "actual source words".into())
        .await
        .unwrap();
    a.wait_accepted(source_id, WAIT).await.unwrap();
    let source = alice.endpoint.sent_ref(source_id).await.unwrap();
    let quote_request = RequestId::from_bytes([44; 16]);
    let quote_header = PublicHeader {
        request_id: quote_request,
        ancestry_digest: AncestryDigest::root(&space, &quote_request),
        idempotency_key: IdempotencyKey([44; 16]),
        ..header_template.clone()
    };
    let mut quote_body = SealedBody::new(
        Payload::Text(TextPayload {
            text: "forged quote".into(),
            supersedes: None,
        }),
        raw.franking(),
    );
    quote_body.reply_to = Some(source);
    let excerpt = rtk_proto::Excerpt::Text("fabricated source words".into());
    quote_body.quote = Some(rtk_proto::Quote {
        excerpt_digest: rtk_sdk::excerpt_digest(&excerpt).unwrap(),
        excerpt,
    });
    let send = raw.seal(&pki, space, quote_header, &quote_body);
    let accepted: rtk_proto::SendAccepted =
        broker.sequence_raw(raw.device, send).await.open().unwrap();
    let quote_ref = accepted.annotation.statement.message_ref();
    for member in [&alice, &bob] {
        eventually(&member.endpoint, || async {
            member.endpoint.refusal(quote_ref).await.unwrap().is_some()
        })
        .await;
        assert_eq!(
            member
                .endpoint
                .refusal(quote_ref)
                .await
                .unwrap()
                .unwrap()
                .outcome,
            Outcome::QuoteNotInTarget
        );
        assert!(
            member
                .endpoint
                .inbox_entry(quote_ref)
                .await
                .unwrap()
                .is_none()
        );
    }
    // PC-24 (§6.7 rule 8): the words are the target's own, and the reply would keep them for an hour
    // although the target ends after ten minutes. The sender's own endpoint inherits the class, so
    // only a device that does not can send this.
    let mut short = Compose::new(
        space,
        info.main_thread,
        Payload::Text(TextPayload {
            text: "gone in ten minutes".into(),
            supersedes: None,
        }),
    );
    short.burn = Some(HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::AfterDuration {
            after: DurationMs::from_mins(10),
        }]),
        hide_until_floor: false,
    });
    let short = alice.endpoint.send(short).await.unwrap();
    a.wait_accepted(short, WAIT).await.unwrap();
    let short = alice.endpoint.sent_ref(short).await.unwrap();
    for (key, burn_class, refused) in [
        (47, HeaderBurnClass::default(), true),
        (
            48,
            HeaderBurnClass {
                triggers: BurnClass::new([BurnTrigger::AfterDuration {
                    after: DurationMs::from_mins(10),
                }]),
                hide_until_floor: false,
            },
            false,
        ),
    ] {
        let request_id = RequestId::from_bytes([key; 16]);
        let header = PublicHeader {
            request_id,
            ancestry_digest: AncestryDigest::root(&space, &request_id),
            idempotency_key: IdempotencyKey([key; 16]),
            burn_class,
            ..header_template.clone()
        };
        let mut body = SealedBody::new(
            Payload::Text(TextPayload {
                text: "a quoting reply".into(),
                supersedes: None,
            }),
            raw.franking(),
        );
        body.reply_to = Some(short);
        let excerpt = rtk_proto::Excerpt::Text("ten minutes".into());
        body.quote = Some(rtk_proto::Quote {
            excerpt_digest: rtk_sdk::excerpt_digest(&excerpt).unwrap(),
            excerpt,
        });
        let send = raw.seal(&pki, space, header, &body);
        let accepted: rtk_proto::SendAccepted =
            broker.sequence_raw(raw.device, send).await.open().unwrap();
        let reply = accepted.annotation.statement.message_ref();
        for member in [&alice, &bob] {
            eventually(&member.endpoint, || async {
                member.endpoint.refusal(reply).await.unwrap().is_some()
                    || member.endpoint.inbox_entry(reply).await.unwrap().is_some()
            })
            .await;
            let refusal = member.endpoint.refusal(reply).await.unwrap();
            assert_eq!(
                refusal.map(|refusal| refusal.outcome),
                refused.then_some(Outcome::QuoteWeakensClass)
            );
            let shown = member.endpoint.inbox_entry(reply).await.unwrap();
            assert_eq!(shown.is_none(), refused);
        }
    }
    // A reference to another message than the one at that position, or to one that comes later:
    // the reply arrives, flagged, and its excerpt is not shown although the held message holds
    // those words (§6.7 rule 7).
    let elsewhere = MessageRef {
        header_digest: message.header_digest,
        ..source
    };
    let later = MessageRef {
        seq: rtk_types::Seq(source.seq.0 + 1_000),
        ..source
    };
    // 45 and 46 already identify the two evidence contracts above.
    for (key, target) in [(49, elsewhere), (50, later)] {
        let request_id = RequestId::from_bytes([key; 16]);
        let header = PublicHeader {
            request_id,
            ancestry_digest: AncestryDigest::root(&space, &request_id),
            idempotency_key: IdempotencyKey([key; 16]),
            ..header_template.clone()
        };
        let mut body = SealedBody::new(
            Payload::Text(TextPayload {
                text: "pointed at another message".into(),
                supersedes: None,
            }),
            raw.franking(),
        );
        body.reply_to = Some(target);
        let excerpt = rtk_proto::Excerpt::Text("actual source words".into());
        body.quote = Some(rtk_proto::Quote {
            excerpt_digest: rtk_sdk::excerpt_digest(&excerpt).unwrap(),
            excerpt,
        });
        let send = raw.seal(&pki, space, header, &body);
        let accepted: rtk_proto::SendAccepted =
            broker.sequence_raw(raw.device, send).await.open().unwrap();
        let reply = accepted.annotation.statement.message_ref();
        for member in [&alice, &bob] {
            eventually(&member.endpoint, || async {
                member.endpoint.inbox_entry(reply).await.unwrap().is_some()
            })
            .await;
            assert_eq!(
                member.endpoint.reply_state(reply).await.unwrap(),
                rtk_sdk::ReplyState::TargetMismatch
            );
        }
    }
    // A malicious member bypasses the sender's projection checks. The receiver must
    // bound even a validly signed manifest before writing its per-source indexes.
    for variant in 0..7u8 {
        let payloads = vec![Payload::Text(TextPayload {
            text: "projection bound probe".into(),
            supersedes: None,
        })];
        let mut manifest = rtk_sdk::ProjectionManifest {
            binding: Some(rtk_proto::ProjectionBinding {
                salt: [3; 16],
                opening: [6; 16],
                sequencer: pki.broker.verifying_key(),
            }),
            selection: rtk_sdk::ExportSelection {
                separate_export: false,
                sources: vec![message],
                destination: space,
                thread: info.main_thread,
                selection_rule: "explicit selection".into(),
                audience: [alice.principal].into_iter().collect(),
                projection: true,
            },
            projector: raw.device,
            source_policy: Generation(1),
            destination_policy: Generation(1),
            retention: RetentionClass::default(),
            burn: HeaderBurnClass::default(),
            at: pki.now(),
            content_digest: rtk_proto::tagged_digest("ratatoskr.sdk.derivative-content", &payloads)
                .unwrap(),
            attachments: Vec::new(),
            declassified: true,
            host_operated: false,
            limitation: String::new(),
        };
        match variant {
            0 => manifest.selection.sources.clear(),
            1 => manifest.selection.sources = vec![message; 65],
            2 => manifest.selection.selection_rule = "x".repeat(1025),
            3 => {
                manifest.selection.audience = (0..1025u128)
                    .map(|id| rtk_types::PrincipalId::from_bytes(id.to_be_bytes()))
                    .collect()
            }
            // Well-formed content without a grant, or with an unrelated one.
            5 | 6 => {}
            _ => {
                manifest.attachments = vec![
                    rtk_sdk::AttachmentInfo {
                        expires_at: None,
                        erased: false,
                        name: "file".into(),
                        media_type: "text/plain".into(),
                        size: 1,
                        ciphertext_hash: [71; 32],
                    };
                    65
                ]
            }
        }
        let content = rtk_sdk::DerivedContent {
            manifest: raw.signer.sign_statement(manifest).unwrap(),
            payloads,
        };
        let body = SealedBody::new(
            Payload::External(rtk_proto::ExternalPayload {
                source: format!("ratatoskr:space/{space}"),
                event_id: format!("bound-{variant}"),
                content: rtk_codec::to_vec(&content).unwrap(),
                received_at: pki.now(),
            }),
            raw.franking(),
        );
        let request = RequestId::from_bytes([20 + variant; 16]);
        let header = PublicHeader {
            kind: Kind::External,
            claimed_state_change: (variant == 6)
                .then_some(rtk_proto::StateChange::FollowBurn { grant: [4; 32] }),
            request_id: request,
            ancestry_digest: AncestryDigest::root(&space, &request),
            idempotency_key: IdempotencyKey([20 + variant; 16]),
            ..header_template.clone()
        };
        let send = raw.seal(&pki, space, header, &body);
        let accepted: rtk_proto::SendAccepted =
            broker.sequence_raw(raw.device, send).await.open().unwrap();
        let reference = accepted.annotation.statement.message_ref();
        for member in [&alice, &bob] {
            eventually(&member.endpoint, || async {
                member.endpoint.space_info(space).await.unwrap().cursor >= reference.seq
            })
            .await;
            assert_eq!(
                member
                    .endpoint
                    .history(space)
                    .await
                    .unwrap()
                    .into_iter()
                    .find(|m| m.message == reference)
                    .unwrap()
                    .status,
                HistoryStatus::Denied(Outcome::Malformed)
            );
            assert!(
                member
                    .endpoint
                    .projection_manifest(reference)
                    .await
                    .is_err()
            );
        }
    }
    // T-FRK-13. No preservation before the individual file end.
    clock.advance(DurationMs::from_mins(1));
    alice
        .endpoint
        .verify_client_release(
            common::release::reviewed(3),
            common::release::update(3, pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    let plan = rtk_sdk::ReportPlan {
        source: mismatch,
        preserve: false,
    };
    let system = alice.endpoint.report_system(plan.clone()).await.unwrap();
    let lifetime = DurationMs::from_mins(10);
    let capability = alice
        .endpoint
        .request_capability(space, rtk_sdk::REPORT_OPERATION.into(), lifetime)
        .await
        .unwrap();
    let (id, request) = alice
        .endpoint
        .request(rtk_sdk::RequestSpec {
            space,
            thread: info.main_thread,
            op: rtk_sdk::REPORT_OPERATION.into(),
            args: rtk_codec::to_vec(&plan).unwrap(),
            capability,
            deadline: pki.now().saturating_add(lifetime),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: BTreeSet::new(),
        })
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let runner = rtk_sdk::EffectRunner::new(alice.endpoint.clone());
    runner
        .claim(&a, space, request, Generation(1))
        .await
        .unwrap();
    let rtk_sdk::EffectOutcome::Done { response, .. } =
        runner.run(&a, space, request, &system).await.unwrap()
    else {
        panic!("report was refused");
    };
    let draft = rtk_sdk::ReportDraft {
        reason: "request labeled as text".into(),
        reported: vec![rtk_codec::from_slice(&response.body).unwrap()],
        context: vec![],
    };
    let id = alice
        .endpoint
        .send_report_packets(
            space,
            bob.principal,
            draft,
            RequestId::from_bytes([77; 16]),
            [78; 32],
        )
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    let reference = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let report = b.read_report(reference).await.unwrap();
    let verified = report.items[0].verified.as_ref().unwrap();
    assert_eq!(verified.entry.message, mismatch);
    assert!(verified.body.as_ref().unwrap().attachments[0].erased);
    assert_eq!(verified.sender_device, raw.device);
    assert_eq!(verified.entry.kind, Kind::Text);
    assert!(
        matches!(&verified.body.as_ref().unwrap().payload, Payload::Request(r) if r.op == "send")
    );
    alice.endpoint.burn_local(class_lie).await.unwrap();
    assert_eq!(alice.endpoint.preservable(class_lie).await.unwrap(), None);
    a.close().await;
    b.close().await;

    // The file end does not destroy report evidence, even across a restart.
    let key = [space.as_bytes().as_slice(), &rejected.seq.0.to_be_bytes()].concat();
    let evidence = |member: &Member, key: &[u8]| -> bool {
        rusqlite::Connection::open(&member.db).unwrap().query_row(
            "SELECT EXISTS(SELECT 1 FROM sdk_records WHERE kind='header-mismatch-evidence' AND key=?1 AND secret IS NOT NULL)",
            [key], |row| row.get(0),
        ).unwrap()
    };
    assert!(evidence(&alice, &key));
    alice.reopen(&pki).await;
    assert!(evidence(&alice, &key));
    let original = [space.as_bytes().as_slice(), &lie.seq.0.to_be_bytes()].concat();
    assert!(evidence(&alice, &original));
}

/// §8.4. The message outlasts the dispute, and only its file would end before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_incoming_request_is_refused_for_its_short_lived_evidence() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 14, PrincipalKind::Human).await;
    let mut raw = RawDevice::new(&pki, 15);
    alice
        .endpoint
        .record_principal(raw.facts.clone())
        .await
        .unwrap();
    raw.know(&alice.facts);
    broker.register_device(raw.device, raw.signer.verifying_key().unwrap());
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let invitation = alice.endpoint.invite(space, raw.principal).await.unwrap();
    let offer = raw.offer(&pki, invitation);
    let pending = alice.endpoint.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    raw.join(&pki, &welcome);
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let capability = alice
        .endpoint
        .issue_grant(
            space,
            raw.principal,
            raw.signer.verifying_key().unwrap(),
            BTreeSet::from([rtk_policy::Right::new("send").unwrap()]),
            pki.now().saturating_add(DurationMs::from_mins(5)),
            None,
        )
        .await
        .unwrap();
    let args = std::collections::BTreeMap::from([("text", "evidence")]);
    for (salt, life) in [
        (1, None),
        (2, Some(DurationMs::from_hours(1))),
        (3, Some(DurationMs::from_days(90))),
    ] {
        let request = RequestId::from_bytes([salt; 16]);
        let mut body = SealedBody::new(
            Payload::Request(RequestPayload {
                feedback_key: None,
                op: "send".into(),
                args: rtk_codec::to_vec(&args).unwrap(),
                deadline: pki.now().saturating_add(DurationMs::from_mins(1)),
                independently_reproducible_evidence: true,
            }),
            raw.franking(),
        );
        if life.is_some() {
            let (_, sealed) =
                rtk_crypto::seal_attachment(&mut rtk_crypto::OsRng, b"proof").unwrap();
            body.attachments.push(rtk_proto::Attachment {
                expires_after: life,
                expires_at: None,
                sealed,
                size: 5,
                name: "proof.txt".into(),
                media_type: "text/plain".into(),
            });
            body.file_opening = Some(rtk_crypto::FileOpening::from_bytes([salt; 32]));
        }
        let header = PublicHeader {
            space,
            thread,
            sender_device: raw.device,
            kind: Kind::Request,
            op_class: common::operations().resolve("send").op_class,
            request_id: request,
            parent_request: None,
            ancestry_digest: AncestryDigest::root(&space, &request),
            hop_count: 0,
            claimed_state_change: None,
            claim_generation: Generation(0),
            size_bucket: SizeBucket(0),
            audience: Audience::ThreadSubscribers,
            wake_requested: WakeLevel::None,
            wake_targets: BTreeSet::new(),
            budget_claim: None,
            burn_class: HeaderBurnClass::default(),
            retention_class: RetentionClass::default(),
            effect_class: Some(rtk_types::EffectClass::E1),
            idempotency_key: IdempotencyKey([salt; 16]),
            file_commitment: body.file_commitment().unwrap(),
            content_commitment: rtk_crypto::ContentCommitment([0; 32]),
            policy_generation: Generation(1),
            capability_ref: Some(capability.clone()),
            prev_link: rtk_proto::ChainLink::GENESIS,
        };
        let send = raw.seal(&pki, space, header, &body);
        let accepted: rtk_proto::SendAccepted =
            broker.sequence_raw(raw.device, send).await.open().unwrap();
        let reference = accepted.annotation.statement.message_ref();
        eventually(&alice.endpoint, || async {
            alice.endpoint.space_info(space).await.unwrap().cursor >= reference.seq
        })
        .await;
        let short = salt == 2;
        let refusal = alice.endpoint.refusal(reference).await.unwrap();
        assert_eq!(
            refusal.map(|refusal| refusal.outcome),
            short.then_some(Outcome::BurnConflictsAcceptanceContract)
        );
        let snapshot = alice.endpoint.request_snapshot(space, request).await;
        assert_eq!(snapshot.unwrap().is_none(), short);
    }
    a.close().await;
}

async fn burning_pair(
    clock: Arc<dyn Clock>,
) -> (
    Pki,
    Member,
    Member,
    BrokerClient,
    BrokerClient,
    rtk_types::SpaceId,
    common::SqliteBroker,
) {
    let pki = Pki::new(clock);
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 21, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 22, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;
    (pki, alice, bob, a, b, space, broker)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_burned_before_dispatch_is_never_injected() {
    let clock = ManualClock::new(SystemClock.now());
    let (pki, alice, bob, a, b, space, _broker) = burning_pair(Arc::new(clock.clone())).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "read this within a minute".into(),
            supersedes: None,
        }),
    );
    compose.burn = Some(HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::AfterDuration {
            after: DurationMs::from_mins(1),
        }]),
        hide_until_floor: false,
    });
    let id = alice.endpoint.send(compose).await.unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .inbox()
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.message.seq == seq)
    })
    .await;
    let message = bob
        .endpoint
        .inbox()
        .await
        .unwrap()
        .into_iter()
        .find(|entry| entry.message.seq == seq)
        .unwrap()
        .message;
    let later = alice
        .endpoint
        .send_text(space, thread, "needs the first".into())
        .await
        .unwrap();
    a.wait_accepted(later, WAIT).await.unwrap();
    let dependent = alice.endpoint.sent_ref(later).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(dependent).await.unwrap().is_some()
    })
    .await;
    assert!(
        bob.endpoint
            .wait_for(
                dependent,
                vec![message],
                pki.now().saturating_add(DurationMs::from_mins(5))
            )
            .await
            .unwrap()
    );
    // Validated and pending; the trigger fires before anyone dispatches it.
    clock.advance(DurationMs::from_mins(2));
    let refused = bob.endpoint.dispatch(message).await.unwrap_err();
    assert_eq!(
        refused.to_string(),
        Outcome::BurnedBeforeDelivery.to_string()
    );
    let entry = bob.endpoint.inbox_entry(message).await.unwrap().unwrap();
    assert_eq!(entry.state, InboxState::BurnedBeforeDelivery);
    eventually(&alice.endpoint, || async {
        alice.endpoint.denial(message).await.unwrap() == Some(Outcome::BurnedBeforeDelivery)
    })
    .await;
    assert!(bob.endpoint.body(message).await.is_err());
    let history = bob.endpoint.history(space).await.unwrap();
    assert_eq!(
        history
            .iter()
            .find(|e| e.message == message)
            .unwrap()
            .status,
        HistoryStatus::Burned
    );
    assert_eq!(
        bob.endpoint
            .dispatch(dependent)
            .await
            .unwrap_err()
            .to_string(),
        Outcome::DependencyBurned.to_string()
    );
    eventually(&alice.endpoint, || async {
        alice.endpoint.denial(dependent).await.unwrap() == Some(Outcome::DependencyBurned)
    })
    .await;
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_view_once_message_is_dispatched_at_most_once_even_across_a_crash() {
    let (pki, alice, mut bob, a, b, space, broker) = burning_pair(Arc::new(SystemClock)).await;
    broker.forward_receipts();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut first = None;
    for text in ["once", "once more"] {
        let mut compose = Compose::new(
            space,
            thread,
            Payload::Text(TextPayload {
                text: text.into(),
                supersedes: None,
            }),
        );
        compose.burn = Some(HeaderBurnClass {
            triggers: BurnClass::new([BurnTrigger::ViewOnce]),
            hide_until_floor: false,
        });
        let id = alice.endpoint.send(compose).await.unwrap();
        let seq = a.wait_accepted(id, WAIT).await.unwrap();
        first.get_or_insert(seq);
    }
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox().await.unwrap().len() >= 2
    })
    .await;
    let inbox = bob.endpoint.inbox().await.unwrap();
    let (one, two) = (inbox[0].message, inbox[1].message);

    // Establish the broker's confirmed generation before working offline.
    // Recovery of the second view will itself advance the local generation.
    b.close().await;
    bob.reopen(&pki).await;

    // The first is dispatched once and acknowledged: its copy burns.
    let dispatched = bob.endpoint.dispatch(one).await.unwrap();
    assert!(dispatched.message_value.requires_dispatch_record());
    bob.endpoint.acknowledge(one).await.unwrap();
    assert!(bob.endpoint.dispatch(one).await.is_err());

    // The second is dispatched, and the endpoint dies before the agent confirms it.
    let _lost = bob.endpoint.dispatch(two).await.unwrap();
    bob.reopen(&pki).await;
    let entry = bob.endpoint.inbox_entry(two).await.unwrap().unwrap();
    assert_eq!(entry.state, InboxState::ViewConsumedUnconfirmed);
    let refused = bob.endpoint.dispatch(two).await.unwrap_err();
    assert_eq!(
        refused.to_string(),
        Outcome::ViewConsumedUnconfirmed.to_string()
    );
    for message in [one, two] {
        let proof = bob.endpoint.view_tombstone(message).await.unwrap().unwrap();
        assert_eq!(proof.views.len(), 1);
        assert_eq!(proof.tombstone.message_ref().unwrap(), message);
        assert_eq!(
            bob.endpoint.body(message).await.unwrap_err().outcome(),
            Outcome::TargetBurned
        );
    }
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.denial(two).await.unwrap() == Some(Outcome::ViewConsumedUnconfirmed)
    })
    .await;
    assert_eq!(
        bob.endpoint
            .history_entry(two)
            .await
            .unwrap()
            .unwrap()
            .status,
        HistoryStatus::Burned
    );
    b.close().await;
    a.close().await;
}

/// Alice sends `op` under a token for `token_op`; returns the request's reference once Bob has
/// processed it.
async fn typed_request(
    alice: &Member,
    bob: &Member,
    a: &BrokerClient,
    space: rtk_types::SpaceId,
    op: &str,
    token_op: &str,
) -> rtk_types::MessageRef {
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let capability = alice
        .endpoint
        .grant_capability(
            space,
            alice.endpoint.device_key(),
            BTreeSet::from([rtk_policy::Right::new(token_op).unwrap()]),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let (id, _) = alice
        .endpoint
        .request(rtk_sdk::RequestSpec {
            space,
            thread,
            op: op.into(),
            args: vec![9],
            capability,
            deadline: alice
                .endpoint
                .now()
                .saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: Audience::Principals([bob.principal].into()),
            wake: WakeLevel::None,
            wake_targets: BTreeSet::new(),
        })
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .history(space)
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.message == message)
    })
    .await;
    message
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authority_and_consent_failures_are_refused_before_injection_and_the_sender_told() {
    let (pki, alice, bob, a, b, space, _broker) = burning_pair(Arc::new(SystemClock)).await;
    let _ = rtk_testkit::logged();
    let refused = |message: rtk_types::MessageRef, step: u8| {
        let space = serde_json::to_value(message.space).unwrap();
        assert!(rtk_testkit::logged().iter().any(|row| {
            row["event"] == "refused"
                && row["fields"]["space"] == space
                && row["fields"]["seq"]["seq"] == message.seq.0
                && row["fields"]["check"] == step
        }));
    };
    // Step 4: the token does not cover the operation.
    let message = typed_request(
        &alice,
        &bob,
        &a,
        space,
        common::NOTIFY_E3,
        common::CHARGE_E2,
    )
    .await;
    let history = bob.endpoint.history(space).await.unwrap();
    let entry = history.iter().find(|e| e.message == message).unwrap();
    assert_eq!(entry.status, HistoryStatus::Denied(Outcome::PolicyDenied));
    assert!(bob.endpoint.inbox_entry(message).await.unwrap().is_none());
    eventually(&alice.endpoint, || async {
        alice.endpoint.denial(message).await.unwrap() == Some(Outcome::PolicyDenied)
    })
    .await;

    refused(message, 4);
    // Step 5: the recipient's consent declines dispatch from Alice.
    let now = pki.now();
    let deny = rtk_proto::ConsentRule::new(
        rtk_proto::ConsentSubject::Principal(alice.principal),
        rtk_proto::ConsentAction::Dispatch,
        rtk_proto::ConsentDecision::Deny,
        None,
        rtk_proto::ConsentScope::Global,
        None,
        false,
        None,
        None,
    )
    .unwrap();
    let allow = |action| {
        rtk_proto::ConsentRule::new(
            rtk_proto::ConsentSubject::Anyone,
            action,
            rtk_proto::ConsentDecision::Allow,
            None,
            rtk_proto::ConsentScope::Global,
            // No later than the rules it replaces: a narrowing never extends an allowance.
            Some(now.saturating_add(DurationMs::from_days(29))),
            false,
            None,
            None,
        )
        .unwrap()
    };
    bob.endpoint
        .configure_consent(
            Some(rtk_proto::ConsentManifest {
                principal: bob.principal,
                version: 2,
                base_version: Some(1),
                rules: vec![
                    deny,
                    allow(rtk_proto::ConsentAction::Contact),
                    allow(rtk_proto::ConsentAction::Admission),
                    allow(rtk_proto::ConsentAction::Dispatch),
                    allow(rtk_proto::ConsentAction::Wake),
                    allow(rtk_proto::ConsentAction::Secrets),
                    allow(rtk_proto::ConsentAction::Mention),
                    allow(rtk_proto::ConsentAction::ReplyNotification),
                    allow(rtk_proto::ConsentAction::SpacePosture),
                    allow(rtk_proto::ConsentAction::Derivatives),
                ],
                issued_at: now,
            }),
            None,
        )
        .await
        .unwrap();
    let message = typed_request(
        &alice,
        &bob,
        &a,
        space,
        common::NOTIFY_E3,
        common::NOTIFY_E3,
    )
    .await;
    let history = bob.endpoint.history(space).await.unwrap();
    let entry = history.iter().find(|e| e.message == message).unwrap();
    assert_eq!(
        entry.status,
        HistoryStatus::Denied(Outcome::DeclinedByExecutor)
    );
    refused(message, 5);
    eventually(&alice.endpoint, || async {
        alice.endpoint.denial(message).await.unwrap() == Some(Outcome::DeclinedByRecipientPolicy)
    })
    .await;
    assert!(
        alice
            .endpoint
            .message_trace(message)
            .await
            .unwrap()
            .refusal_rule
            .is_none()
    );
    let local = bob.endpoint.message_trace(message).await.unwrap();
    assert!(local.private_refusal && local.refusal_rule.is_none());
    assert!(
        !alice
            .endpoint
            .message_trace(message)
            .await
            .unwrap()
            .private_refusal
    );
    // The bounce is a local signal that cites the refused message, and its sender sees it (§13.3).
    for endpoint in [&bob.endpoint, &alice.endpoint] {
        eventually(endpoint, || async {
            let views = endpoint.reputation_observations(None).await.unwrap();
            views.iter().any(|view| {
                view.signal.subject == alice.principal
                    && view.signal.kind == rtk_sdk::SignalKind::Bounce
                    && view.signal.evidence == message
                    && !view.evidence_unavailable
            })
        })
        .await;
    }
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_sequenced_items_at_one_position_contradict_the_space() {
    let (pki, alice, bob, a, b, space, broker) = burning_pair(Arc::new(SystemClock)).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "the real one".into())
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    // The sequencer signs a different item at the same position for Bob (AT-BYZ-1).
    let mut other = broker
        .log(space)
        .await
        .into_iter()
        .find(|item| item.annotation.statement.seq == seq)
        .unwrap();
    let mut statement = other.annotation.statement.clone();
    statement.header_digest = rtk_types::HeaderDigest::from_bytes([0x5A; 32]);
    other.annotation = rtk_proto::Signed::sign(statement, &pki.broker).unwrap();
    bob.endpoint.process_delivery(other).await.unwrap();
    let info = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.state, rtk_sdk::SpaceState::Contradicted);
    // Sending stops and automation pauses there.
    assert!(
        bob.endpoint
            .send_text(space, thread, "x".into())
            .await
            .is_err()
    );
    assert!(bob.endpoint.automation_paused(space).await.unwrap());
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_reaches_a_model_context_only_as_its_handle() {
    let (pki, alice, bob, a, b, space, _broker) = burning_pair(Arc::new(SystemClock)).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    // The envelope is sealed to a custodian key (§7.11); the value never travels in the clear.
    let mut rng = rtk_crypto::SeededRng::from_u64(9);
    let custodian = rtk_crypto::X25519Secret::generate(&mut rng);
    let value = ["s3cr", "et-value-", "for-the-test"].concat();
    let envelope =
        rtk_crypto::hpke_seal(&custodian.public_key(), b"envelope", b"", value.as_bytes()).unwrap();
    let handle = rtk_types::SecretHandle::new(
        rtk_types::SecretHandleId::from_bytes([5; 16]),
        "deploy token".into(),
        rtk_types::SecretKind::Token,
        Vec::new(),
        None,
        pki.now().saturating_add(DurationMs::from_days(1)),
        Vec::new(),
    );
    let id = alice
        .endpoint
        .send(Compose::new(
            space,
            thread,
            Payload::Secret(rtk_proto::SecretPayload {
                handle: handle.clone(),
                envelopes: vec![rtk_proto::SecretEnvelope {
                    device: bob.device,
                    custodian_key: custodian.public_key(),
                    envelope,
                }],
                policy: vec![1, 2, 3],
                authority: None,
            }),
        ))
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    // T-PIPE-8: the model context gets the handle, never an envelope or the policy.
    let dispatched = bob.endpoint.dispatch(message).await.unwrap();
    match dispatched.message_value.payload() {
        rtk_proto::DispatchPayload::Secret(given) => assert_eq!(given.id(), handle.id()),
        other => panic!("expected the handle only, got {other:?}"),
    }
    let rtk_proto::Payload::Secret(inner) = &dispatched.message_value.message().body().payload
    else {
        panic!("a secret payload");
    };
    assert!(inner.envelopes.is_empty() && inner.policy.is_empty());
    // The local view shows the handle only as well.
    let view = bob.endpoint.body(message).await.unwrap();
    let rtk_proto::Payload::Secret(shown) = view.payload else {
        panic!("a secret payload");
    };
    assert!(shown.envelopes.is_empty() && shown.policy.is_empty());
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawn_manifest_cannot_authorize_dispatch() {
    let (pki, alice, bob, a, b, space, _broker) = burning_pair(Arc::new(SystemClock)).await;
    bob.withdraw_manifest(&pki).await;
    let message = typed_request(
        &alice,
        &bob,
        &a,
        space,
        common::NOTIFY_E3,
        common::NOTIFY_E3,
    )
    .await;
    let history = bob.endpoint.history(space).await.unwrap();
    let entry = history.iter().find(|e| e.message == message).unwrap();
    assert_eq!(
        entry.status,
        HistoryStatus::Denied(Outcome::DeclinedByExecutor)
    );
    assert!(bob.endpoint.inbox_entry(message).await.unwrap().is_none());
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_operators_operation_list_caps_a_blanket_dispatch_allow() {
    operation_list_and_explanation(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recipient_with_the_senders_device_number_explains_its_own_revealed_denial() {
    operation_list_and_explanation(true).await;
}

async fn operation_list_and_explanation(same_number: bool) {
    let mut pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let sender = Member::enroll(&pki, 2931, PrincipalKind::Human).await;
    if same_number {
        pki.same_number = Some(*sender.device.as_bytes());
    }
    let agent = Member::enroll(&pki, 2932, PrincipalKind::Agent).await;
    assert_eq!(sender.device == agent.device, same_number);
    assert_ne!(sender.principal, agent.principal);
    introduce(&sender, &agent).await;
    let mut policy = agent.endpoint.agent_policy().await.unwrap().unwrap();
    policy.operation_allow_list = ["send".into()].into();
    agent.endpoint.set_agent_policy(policy).await.unwrap();
    let a = common::consent::online(&broker, &sender).await;
    let b = common::consent::online(&broker, &agent).await;
    let space = sender
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &sender, &a, &agent, space).await;
    common::confirm_growth(&sender, space).await;
    let op = common::NOTIFY_E3;
    let rejected = typed_request(&sender, &agent, &a, space, op, op).await;
    assert!(
        agent
            .endpoint
            .inbox_entry(rejected)
            .await
            .unwrap()
            .is_none()
    );
    let permitted = typed_request(&sender, &agent, &a, space, "send", "send").await;
    assert!(
        agent
            .endpoint
            .inbox_entry(permitted)
            .await
            .unwrap()
            .is_some()
    );
    let mut next = common::consent::manifest(&agent).await;
    next.base_version = Some(next.version);
    next.version += 1;
    let reveal = rtk_proto::ConsentRule::new(
        rtk_proto::ConsentSubject::Operation {
            name: "send".into(),
            principal: Some(sender.principal),
        },
        rtk_proto::ConsentAction::Dispatch,
        rtk_proto::ConsentDecision::Deny,
        None,
        rtk_proto::ConsentScope::Global,
        None,
        true,
        None,
        None,
    )
    .unwrap();
    next.rules.push(reveal.clone());
    agent.endpoint.narrow_consent(next).await.unwrap();
    let refused = typed_request(&sender, &agent, &a, space, "send", "send").await;
    assert!(agent.endpoint.inbox_entry(refused).await.unwrap().is_none());
    assert_eq!(
        agent
            .endpoint
            .message_trace(refused)
            .await
            .unwrap()
            .refusal_rule,
        Some(rtk_policy::RuleRef::from_rule(&reveal))
    );
    eventually(&sender.endpoint, || async {
        sender
            .endpoint
            .message_trace(refused)
            .await
            .unwrap()
            .refusal_rule
            == Some(rtk_policy::RuleRef::from_rule(&reveal))
    })
    .await;
    a.close().await;
    b.close().await;
}
