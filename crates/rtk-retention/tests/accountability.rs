mod common;
use common::*;
use rtk_crypto::{BrokerFrankingKey, FrankingKey, FrankingTag, SeededRng, commit};
use rtk_proto::*;
use rtk_retention::{Error, audit::*, receipts::*, report::*};
use rtk_types::{EvidenceStatus, Generation, HasOutcome, Outcome, Seq};
use zeroize::Zeroizing;

#[test]
fn receipts_are_issuer_labeled_and_never_imply_later_observations() {
    let f = Fixture::new([]);
    let roles = [
        IssuerRole::Broker,
        IssuerRole::Endpoint,
        IssuerRole::TierCWrapper,
        IssuerRole::Agent,
        IssuerRole::Executor,
        IssuerRole::Reconciler,
        IssuerRole::BridgeEndpoint,
        IssuerRole::Custodian,
    ];
    for kind in ReceiptKind::ALL {
        for role in roles {
            let (issuer, key) = if role == IssuerRole::Broker {
                (
                    Issuer::Broker(BrokerId::from_key(&f.broker_public)),
                    &f.broker,
                )
            } else {
                (Issuer::Device(device(1)), &f.sender)
            };
            let result = issue(
                role,
                kind,
                ReceiptSubject::Message(reference(1)),
                issuer,
                time(1),
                key,
                &f.devices,
            );
            // Independent expected role table from §9.2 (not may_issue's result).
            let allowed = match kind {
                ReceiptKind::AcceptedByBroker | ReceiptKind::LinkRedeemed => {
                    role == IssuerRole::Broker
                }
                ReceiptKind::DeliveredToEndpoint
                | ReceiptKind::Validated
                | ReceiptKind::DispatchAttempted
                | ReceiptKind::InjectedIntoContext
                | ReceiptKind::AcknowledgedByEndpoint
                | ReceiptKind::NoticeSent => role == IssuerRole::Endpoint,
                ReceiptKind::WrittenToPty => role == IssuerRole::TierCWrapper,
                ReceiptKind::AcknowledgedByAgent | ReceiptKind::ActedUpon => {
                    role == IssuerRole::Agent
                }
                ReceiptKind::OutcomeUnknown => {
                    matches!(role, IssuerRole::Executor | IssuerRole::Reconciler)
                }
                ReceiptKind::Burned => true,
                ReceiptKind::WebhookDelivered => {
                    matches!(role, IssuerRole::Broker | IssuerRole::Endpoint)
                }
                ReceiptKind::BridgePosted => role == IssuerRole::BridgeEndpoint,
                ReceiptKind::SecretUsed => role == IssuerRole::Custodian,
            };
            if allowed {
                let r = result.unwrap();
                verify(&r, role, issuer, &key.verifying_key(), &f.devices).unwrap();
                assert_eq!(r.statement.kind(), kind);
            } else {
                assert_eq!(result.unwrap_err().outcome(), Outcome::PolicyDenied);
            }
        }
        assert!(!meaning(kind).is_empty());
    }
    assert!(meaning(ReceiptKind::WrittenToPty).contains("not injection"));
    assert!(meaning(ReceiptKind::WebhookDelivered).contains("nothing follows"));
    assert!(meaning(ReceiptKind::LinkRedeemed).contains("does not claim decryption"));
    assert!(ReceiptKind::Burned.is_claim());
    assert!(!ReceiptKind::DeliveredToEndpoint.is_claim());
}

#[test]
fn audit_all_metadata_events_are_signed_chained_and_witness_checked() {
    let f = Fixture::new([]);
    let mut log = AuditLog::new(Scope::Space(space()));
    let canary = "PLAINTEXT_CANARY_FROM_AN_ACTUAL_MESSAGE";
    let report = report_fixture(&f, canary, 13, &BrokerFrankingKey::from_bytes([9; 32]));
    assert!(
        report
            .plaintext()
            .windows(canary.len())
            .any(|b| b == canary.as_bytes())
    );
    let mut records = Vec::new();
    for (i, kind) in AuditKind::ALL.into_iter().enumerate() {
        let signed = log
            .prepare(
                AuditEvent {
                    kind,
                    subject: AuditSubject::Message(report.annotation().statement.message_ref()),
                    actor: Some(device(1)),
                    at: time(i as u64),
                    recorded_after_move: false,
                },
                Generation(1),
                &f.broker,
            )
            .unwrap();
        assert_eq!(log.apply(&signed, &f.broker_public).unwrap().kind, kind);
        let bytes = rtk_codec::to_vec(&signed).unwrap();
        assert_eq!(decode_record(&bytes).unwrap(), signed);
        assert!(!bytes.windows(canary.len()).any(|s| s == canary.as_bytes()));
        records.push(signed);
    }
    log = AuditLog::from_head(
        rtk_codec::from_slice(&rtk_codec::to_vec(&log.head()).unwrap()).unwrap(),
    );
    let older = records[4].statement.entry.head();
    log.check_witnessed_head(&older, &records[5..], &f.broker_public)
        .unwrap();
    assert!(matches!(
        log.check_witnessed_head(&older, &[], &f.broker_public),
        Err(Error::Unverifiable(_))
    ));
    let mut wrong = older;
    wrong.hash.0[0] ^= 1;
    assert!(matches!(
        log.check_witnessed_head(&wrong, &records[5..], &f.broker_public),
        Err(Error::Contradicted(_))
    ));
    let head = log.signed_head(&f.broker).unwrap();
    head.verify(&f.broker_public).unwrap();
    let witnessed = head.statement.head;
    let mut replay = AuditLog::new(Scope::Space(space()));
    for record in &records {
        replay.apply(record, &f.broker_public).unwrap();
    }
    replay
        .check_witnessed_head(&witnessed, &[], &f.broker_public)
        .unwrap();
    assert!(matches!(
        replay.apply(&records[0], &f.broker_public),
        Err(Error::Contradicted(_))
    ));
    let mut rewrite = AuditLog::new(Scope::Space(space()));
    for (i, record) in records.iter().enumerate() {
        let old: AuditEvent = rtk_codec::from_slice(record.statement.entry.body()).unwrap();
        let changed = AuditEvent {
            at: time(i as u64 + 1),
            ..old
        };
        let record = rewrite.prepare(changed, Generation(1), &f.broker).unwrap();
        rewrite.apply(&record, &f.broker_public).unwrap();
    }
    assert!(matches!(
        rewrite.check_witnessed_head(&witnessed, &[], &f.broker_public),
        Err(Error::Contradicted(_))
    ));
    let mut corrupt = records[0].clone();
    corrupt.statement.broker = BrokerId::from_key(&f.sender.verifying_key());
    assert!(
        AuditLog::new(Scope::Space(space()))
            .apply(&corrupt, &f.broker_public)
            .is_err()
    );
}

fn report_fixture(f: &Fixture, text: &str, seed: u64, key: &BrokerFrankingKey) -> FrankedReport {
    let body = SealedBody::new(
        Payload::Text(TextPayload {
            text: text.into(),
            supersedes: None,
        }),
        FrankingKey::generate(&mut SeededRng::from_u64(seed)),
    );
    let mut h = header([]);
    h.content_commitment = commit(
        &body.franking_key,
        &h.commitment_input().unwrap(),
        &body.encode().unwrap(),
    );
    let h = Signed::sign(h, &f.sender).unwrap();
    let record = frank_at_broker(&h, &f.devices, 1, Seq(1), time(0), key).unwrap();
    let mut a = annotation(&h, Seq(1), time(0), &f.broker).statement;
    a.franking_tag = record.tag;
    FrankedReport::from_body(body, h, Signed::sign(a, &f.broker).unwrap()).unwrap()
}

#[test]
fn reports_verify_opening_signature_tag_context_and_independent_adjacent_messages() {
    let f = Fixture::new([]);
    let key = BrokerFrankingKey::from_bytes([9; 32]);
    let report = report_fixture(&f, "yes", 1, &key);
    let same_content = report_fixture(&f, "yes", 2, &key);
    assert_ne!(
        report.header().statement.content_commitment,
        same_content.header().statement.content_commitment
    );
    for adjacent in [&report, &same_content] {
        let verified = verify_report(adjacent, &f.devices, &f.broker_public, &key).unwrap();
        assert_eq!(verified.sender, device(1));
        assert_eq!(verified.evidence, EvidenceStatus::Unreviewed);
        let encoded = adjacent.encode().unwrap();
        let decoded = FrankedReport::decode(&encoded).unwrap();
        assert_eq!(decoded.encode().unwrap(), encoded);
        verify_report(&decoded, &f.devices, &f.broker_public, &key).unwrap();
    }
    let forged = FrankedReport::from_parts(
        Zeroizing::new(b"different content".to_vec()),
        FrankingKey::from_bytes(*report.opening().expose_secret()),
        report.header().clone(),
        report.annotation().clone(),
    )
    .unwrap();
    assert_eq!(
        verify_report(&forged, &f.devices, &f.broker_public, &key)
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    let wrong_key = FrankedReport::from_parts(
        Zeroizing::new(report.plaintext().to_vec()),
        FrankingKey::from_bytes([0; 32]),
        report.header().clone(),
        report.annotation().clone(),
    )
    .unwrap();
    assert!(verify_report(&wrong_key, &f.devices, &f.broker_public, &key).is_err());
    for field in 0..4 {
        let mut a = report.annotation().statement.clone();
        match field {
            0 => a.seq = Seq(2),
            1 => a.epoch += 1,
            2 => a.space = rtk_types::SpaceId::from_bytes([9; 16]),
            _ => a.franking_tag = FrankingTag([0; 32]),
        }
        let altered = FrankedReport::from_parts(
            Zeroizing::new(report.plaintext().to_vec()),
            FrankingKey::from_bytes(*report.opening().expose_secret()),
            report.header().clone(),
            Signed::sign(a, &f.broker).unwrap(),
        )
        .unwrap();
        assert_eq!(
            verify_report(&altered, &f.devices, &f.broker_public, &key)
                .unwrap_err()
                .outcome(),
            Outcome::SignatureInvalid
        );
    }
    let mut wrong_roster = f.devices.clone();
    wrong_roster.get_mut(&device(1)).unwrap().key = f.recipient.verifying_key();
    assert!(verify_report(&report, &wrong_roster, &f.broker_public, &key).is_err());
    assert!(verify_report(&report, &f.devices, &f.sender.verifying_key(), &key).is_err());
    assert!(REPORTING_LABEL.contains("unreviewed"));
    assert!(REPORTING_LIMITS.contains("cannot reverse"));
}

fn report_policy() -> ReportPolicy {
    ReportPolicy {
        enabled: true,
        moderator: Some(ModeratorOperator::Independent),
        label: rtk_types::ConfidentialityLabel::HostConfidential,
    }
}
fn report_intent(
    f: &Fixture,
    target: rtk_types::MessageRef,
    host: bool,
) -> Signed<DisclosureIntent> {
    Signed::sign(
        DisclosureIntent {
            webhook: None,
            ledger_id: LedgerId::from_bytes([5; 16]),
            attempt_id: rtk_types::AttemptId::from_bytes([6; 16]),
            space: target.space,
            object: DisclosedObject::Message(target),
            path: DisclosurePath::Report,
            recipient_class: RecipientClass::NamedSink,
            host_operated: host,
            actor: device(2),
            time: time(1),
            expiry: None,
        },
        &f.recipient,
    )
    .unwrap()
}
#[test]
fn report_preservation_is_before_burn_authorized_logged_and_disclosed() {
    let f = Fixture::new([rtk_types::BurnTrigger::AtTime { at: day(1) }]);
    let target = f.annotation.statement.message_ref();
    let mut r = Reportability::new(target, principal(2));
    let mut policy = report_policy();
    let send = report_intent(&f, target, false);
    let mut preservation = send.statement.clone();
    preservation.path = DisclosurePath::ReportPreserve;
    let intent = Signed::sign(preservation, &f.recipient).unwrap();
    assert_eq!(
        r.preserve(
            Err(Outcome::PolicyDenied),
            &policy,
            Some(&intent),
            &f.devices
        )
        .unwrap_err()
        .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        r.preserve(Ok(()), &policy, None, &f.devices)
            .unwrap_err()
            .outcome(),
        Outcome::JournalUnavailable
    );
    policy.enabled = false;
    assert!(matches!(
        r.preserve(Ok(()), &policy, Some(&intent), &f.devices),
        Err(Error::ReportingDisabled)
    ));
    policy.enabled = true;
    let wrong = report_intent(&f, reference(99), false);
    assert_eq!(
        r.preserve(Ok(()), &policy, Some(&wrong), &f.devices)
            .unwrap_err()
            .outcome(),
        Outcome::TargetMismatch
    );
    let mut missing_actor = f.devices.clone();
    missing_actor.remove(&device(2));
    assert_eq!(
        r.preserve(Ok(()), &policy, Some(&intent), &missing_actor)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    assert_eq!(
        Reportability::new(target, principal(1))
            .preserve(Ok(()), &policy, Some(&intent), &f.devices)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied,
        "another principal's disclosure preserves nothing here"
    );
    assert!(
        r.preserve(Ok(()), &policy, Some(&intent), &f.devices)
            .unwrap()
            .declassification
    );
    let t = rtk_retention::integrity::verify_tombstone(
        &f.tombstone(
            BurnAuthorization::TimeBased {
                sequenced_at: time(0),
                fired_at: day(1),
            },
            day(1),
        ),
        &f.context(),
    )
    .unwrap();
    r.burn(&t).unwrap();
    let r: Reportability = rtk_codec::from_slice(&rtk_codec::to_vec(&r).unwrap()).unwrap();
    assert_eq!(
        r.authorize(&policy, Some(&intent), &f.devices)
            .unwrap_err()
            .outcome(),
        Outcome::TargetMismatch
    );
    let intent = send;
    r.authorize(&policy, Some(&intent), &f.devices).unwrap();
    let wrong_intent = report_intent(&f, reference(99), false);
    assert_eq!(
        r.authorize(&policy, Some(&wrong_intent), &f.devices)
            .unwrap_err()
            .outcome(),
        Outcome::TargetMismatch
    );
    let mut forged = intent.clone();
    forged.statement.actor = device(1);
    assert_eq!(
        r.authorize(&policy, Some(&forged), &f.devices)
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    assert_eq!(
        r.authorize(&policy, None, &f.devices)
            .unwrap_err()
            .outcome(),
        Outcome::JournalUnavailable
    );
    policy.moderator = None;
    assert_eq!(
        r.authorize(&policy, Some(&intent), &f.devices)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    policy.moderator = Some(ModeratorOperator::Host);
    assert_eq!(
        r.authorize(&policy, Some(&intent), &f.devices)
            .unwrap_err()
            .outcome()
            .to_string(),
        "prohibited-combination:PC-05"
    );
    policy.label = rtk_types::ConfidentialityLabel::Sealed;
    assert!(
        r.authorize(&policy, Some(&report_intent(&f, target, true)), &f.devices)
            .unwrap()
            .host_exposure_mark
    );
    let mut unpreserved = Reportability::new(target, principal(2));
    unpreserved.burn(&t).unwrap();
    assert_eq!(
        unpreserved
            .authorize(&policy, Some(&intent), &f.devices)
            .unwrap_err()
            .outcome(),
        Outcome::TargetBurned
    );
    assert_eq!(
        unpreserved
            .preserve(Ok(()), &policy, Some(&intent), &f.devices)
            .unwrap_err()
            .outcome(),
        Outcome::TargetBurned
    );
    policy.enabled = false;
    assert!(matches!(
        r.authorize(&policy, Some(&intent), &f.devices),
        Err(Error::ReportingDisabled)
    ));
}

#[test]
fn secret_report_contains_handle_policy_and_only_opaque_custodian_ciphertext() {
    use rtk_crypto::{X25519Secret, hpke_seal};
    use rtk_types::{SecretHandle, SecretHandleId, SecretKind};
    let f = Fixture::new([]);
    let key = BrokerFrankingKey::from_bytes([9; 32]);
    let mut rng = SeededRng::from_u64(77);
    let custodian = X25519Secret::generate(&mut rng);
    let canary = b"SECRET_VALUE_ONLY_THE_CUSTODIAN_MAY_SEE";
    let handle = SecretHandle::new(
        SecretHandleId::from_bytes([5; 16]),
        "test credential".into(),
        SecretKind::Token,
        vec![],
        None,
        day(1),
        vec![],
    );
    let envelope = SecretEnvelope {
        device: device(2),
        custodian_key: custodian.public_key(),
        envelope: hpke_seal(
            &custodian.public_key(),
            b"test secret",
            b"test policy",
            canary,
        )
        .unwrap(),
    };
    let body = SealedBody::new(
        Payload::Secret(SecretPayload {
            handle,
            envelopes: vec![envelope],
            policy: b"signed use policy".to_vec(),
            authority: None,
        }),
        FrankingKey::generate(&mut rng),
    );
    let mut h = header([]);
    h.kind = rtk_types::Kind::Secret;
    h.content_commitment = commit(
        &body.franking_key,
        &h.commitment_input().unwrap(),
        &body.encode().unwrap(),
    );
    let h = Signed::sign(h, &f.sender).unwrap();
    let record = frank_at_broker(&h, &f.devices, 1, Seq(1), time(0), &key).unwrap();
    let mut a = annotation(&h, Seq(1), time(0), &f.broker).statement;
    a.franking_tag = record.tag;
    let report = FrankedReport::from_body(body, h, Signed::sign(a, &f.broker).unwrap()).unwrap();
    verify_report(&report, &f.devices, &f.broker_public, &key).unwrap();
    let audit = AuditLog::new(Scope::Space(space()))
        .prepare(
            AuditEvent {
                kind: AuditKind::Sent,
                subject: AuditSubject::Message(report.annotation().statement.message_ref()),
                actor: Some(device(1)),
                at: time(0),
                recorded_after_move: false,
            },
            Generation(1),
            &f.broker,
        )
        .unwrap();
    assert!(
        !rtk_codec::to_vec(&audit)
            .unwrap()
            .windows(canary.len())
            .any(|b| b == canary)
    );
    assert!(
        !report
            .plaintext()
            .windows(canary.len())
            .any(|b| b == canary)
    );
    assert!(
        report
            .plaintext()
            .windows(b"signed use policy".len())
            .any(|b| b == b"signed use policy")
    );
}

#[test]
fn report_and_chain_cannot_claim_another_devices_identity() {
    let f = Fixture::new([]);
    let key = BrokerFrankingKey::from_bytes([9; 32]);
    let mut impersonated = header([]);
    impersonated.sender_device = device(2);
    let signed = Signed::sign(impersonated, &f.sender).unwrap();
    assert_eq!(
        frank_at_broker(&signed, &f.devices, 1, Seq(1), time(0), &key)
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    let mut chain = rtk_retention::integrity::SenderChain::new(space(), device(2));
    assert_eq!(
        append_chain(&mut chain, Seq(1), &signed, &f)
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    assert_eq!(chain.head().position, 0);
    let mut missing = f.devices.clone();
    missing.remove(&device(2));
    assert_eq!(
        frank_at_broker(&signed, &missing, 1, Seq(1), time(0), &key)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
}

#[test]
fn identical_audit_events_at_different_positions_are_not_deduplicated() {
    let f = Fixture::new([]);
    let mut log = AuditLog::new(Scope::Space(space()));
    let event = AuditEvent {
        kind: AuditKind::Delivered,
        subject: AuditSubject::Message(reference(1)),
        actor: Some(device(1)),
        at: time(1),
        recorded_after_move: false,
    };
    let first = log
        .prepare(event.clone(), Generation(1), &f.broker)
        .unwrap();
    assert_eq!(
        log.prepare(event.clone(), Generation(1), &f.broker)
            .unwrap(),
        first
    );
    log.apply(&first, &f.broker_public).unwrap();
    let second = log.prepare(event, Generation(1), &f.broker).unwrap();
    assert_ne!(
        first.statement.entry.dedup_key(),
        second.statement.entry.dedup_key()
    );
}

#[test]
fn retention_statement_tags_are_unique_including_all_core_classes() {
    let f = Fixture::new([]);
    let audit = AuditLog::new(Scope::Space(space()));
    let record = audit
        .prepare(
            AuditEvent {
                kind: AuditKind::Sent,
                subject: AuditSubject::Space(space()),
                actor: None,
                at: time(0),
                recorded_after_move: false,
            },
            Generation(1),
            &f.broker,
        )
        .unwrap();
    let head = audit.signed_head(&f.broker).unwrap();
    let feed = rtk_retention::feed::BurnFeedHead {
        space: space(),
        journal: FeedHead {
            position: 0,
            hash: [0; 32],
        },
        through: Seq(0),
        at: time(0),
    };
    let mut tags = std::collections::BTreeSet::new();
    for class in rtk_proto::sign::classes::ALL.iter().copied().chain([
        record.statement.statement_class(),
        head.statement.statement_class(),
        feed.statement_class(),
    ]) {
        assert!(tags.insert(class.tag()), "duplicate {}", class.tag());
    }
}

#[test]
fn device_receipts_cannot_be_signed_as_another_device() {
    let f = Fixture::new([]);
    assert!(
        issue(
            IssuerRole::Endpoint,
            ReceiptKind::Validated,
            ReceiptSubject::Message(reference(1)),
            Issuer::Device(device(2)),
            time(0),
            &f.sender,
            &f.devices
        )
        .is_err()
    );
}

#[test]
fn audit_preparation_refuses_a_record_from_a_retired_generation() {
    let f = Fixture::new([]);
    let mut log = AuditLog::new(Scope::Space(space()));
    let event = AuditEvent {
        kind: AuditKind::Sent,
        subject: AuditSubject::Space(space()),
        actor: None,
        at: time(0),
        recorded_after_move: false,
    };
    let first = log
        .prepare(event.clone(), Generation(2), &f.broker)
        .unwrap();
    log.apply(&first, &f.broker_public).unwrap();
    assert_eq!(
        log.prepare(event, Generation(1), &f.broker)
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );
}

#[test]
fn a_signed_full_key_opening_cannot_be_relabelled_as_a_timed_digest_report() {
    let f = Fixture::new([]);
    let mut body = SealedBody::new(
        Payload::Text(TextPayload {
            text: "before expiry".into(),
            supersedes: None,
        }),
        FrankingKey::from_bytes([7; 32]),
    );
    let (_, sealed) = rtk_crypto::seal_attachment(&mut SeededRng::from_u64(8), b"brief").unwrap();
    body.attachments.push(Attachment {
        expires_after: None,
        expires_at: Some(time(5000)),
        sealed,
        size: 5,
        name: "brief".into(),
        media_type: "text/plain".into(),
    });
    let mut h = header([]);
    body.file_opening = Some(rtk_crypto::FileOpening::from_bytes([31; 32]));
    h.file_commitment = body.file_commitment().unwrap();
    let input = h.commitment_input().unwrap();
    // The old header input was the bare RCE map, and the opening
    // included the live key. Even a fresh envelope must not validate it.
    let mut old_input = input.as_slice();
    assert_eq!(
        rtk_codec::read_bytes(&mut old_input).unwrap(),
        b"rtk.franking/2"
    );
    let old_body = body.encode().unwrap();
    h.content_commitment = commit(&body.franking_key, old_input, &old_body);
    let h = Signed::sign(h, &f.sender).unwrap();
    let a = annotation(&h, Seq(1), time(0), &f.broker);
    let old = FrankedReport::from_parts(old_body, body.franking_key, h, a).unwrap();
    assert!(verify_signed_report(&old, &f.devices, &f.broker_public).is_err());
}
