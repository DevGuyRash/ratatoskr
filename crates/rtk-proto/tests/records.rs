//! Signed records: receipts (§9.2), evidence and authority events (§10.3, §19), approvals
//! (§6.9), identity statements (§4.1, §4.3), consent and controller statements (§12.9), burn
//! records (§8.6), cards (§13.1), and ceremonies (§20.1).

mod common;

use std::collections::BTreeSet;

use common::*;
use rtk_crypto::{CryptoError, signed_bytes};
use rtk_proto::sign::classes;
use rtk_proto::*;
use rtk_types::{Generation, HasOutcome, Outcome, Timestamp, WakeTier};

#[test]
fn every_receipt_kind_is_built_only_by_its_issuer_role() {
    let keys = keys();
    let broker = Issuer::Broker(broker_id(&keys));
    let device = Issuer::Device(device());
    let subject = ReceiptSubject::Message(message_ref());
    for kind in ReceiptKind::ALL {
        let by_broker = Receipt::new(kind, subject.clone(), broker, T0);
        let by_device = Receipt::new(kind, subject.clone(), device, T0);
        match kind.issuer() {
            ReceiptIssuer::Broker => {
                assert!(by_broker.is_ok(), "{kind:?}");
                assert_eq!(by_device.unwrap_err(), ProtoError::WrongIssuer, "{kind:?}");
            }
            ReceiptIssuer::Device => {
                assert_eq!(by_broker.unwrap_err().outcome(), Outcome::PolicyDenied);
                assert!(by_device.is_ok(), "{kind:?}");
            }
            ReceiptIssuer::Either => {
                assert!(by_broker.is_ok() && by_device.is_ok(), "{kind:?}");
            }
        }
    }
    let claims: Vec<_> = ReceiptKind::ALL.iter().filter(|k| k.is_claim()).collect();
    assert_eq!(claims.len(), 4);
    assert_eq!(ReceiptKind::ALL.len(), 16);
}

#[test]
fn a_receipt_is_signed_with_its_issuers_key_class_and_decoding_checks_the_role() {
    let keys = keys();
    let broker = broker_receipt(&keys);
    assert!(Signed::sign(broker.clone(), &keys.device).is_err());
    let signed = Signed::sign(broker, &keys.broker).unwrap();
    assert!(signed.verify(&keys.broker.verifying_key()).is_ok());

    // An `accepted-by-broker` claiming a device issuer does not decode.
    let mut bytes = rtk_codec::to_vec(&signed.statement).unwrap();
    let device_issuer = rtk_codec::to_vec(&Issuer::Device(device())).unwrap();
    let broker_issuer = rtk_codec::to_vec(&Issuer::Broker(broker_id(&keys))).unwrap();
    let at = bytes
        .windows(broker_issuer.len())
        .position(|w| w == broker_issuer.as_slice())
        .unwrap();
    bytes.splice(at..at + broker_issuer.len(), device_issuer);
    assert!(rtk_codec::from_slice::<Receipt>(&bytes).is_err());
}

/// PRD §19, §17.1: receipts existed before they named a wake tier. Those bytes are still read, and
/// written again as they were, so their signatures and commitments hold.
#[test]
fn a_receipt_names_its_tier_without_changing_the_receipts_that_name_none() {
    #[derive(serde::Serialize)]
    struct Original {
        kind: ReceiptKind,
        subject: ReceiptSubject,
        issuer: Issuer,
        observed_at: Timestamp,
    }
    let keys = keys();
    let receipt = |kind| {
        Receipt::new(
            kind,
            ReceiptSubject::Message(message_ref()),
            Issuer::Device(device()),
            T0,
        )
        .unwrap()
    };
    let original = rtk_codec::to_vec(&Original {
        kind: ReceiptKind::DispatchAttempted,
        subject: ReceiptSubject::Message(message_ref()),
        issuer: Issuer::Device(device()),
        observed_at: T0,
    })
    .unwrap();
    let read: Receipt = rtk_codec::from_slice(&original).unwrap();
    assert_eq!(read, receipt(ReceiptKind::DispatchAttempted));
    assert_eq!(read.tier(), None);
    assert_eq!(rtk_codec::to_vec(&read).unwrap(), original);

    let named = receipt(ReceiptKind::DispatchAttempted)
        .delivered_by(WakeTier::D)
        .unwrap();
    let signed = Signed::sign(named, &keys.device).unwrap();
    let back: Signed<Receipt> =
        rtk_codec::from_slice(&rtk_codec::to_vec(&signed).unwrap()).unwrap();
    assert_eq!(back.statement.tier(), Some(WakeTier::D));
    back.verify(&keys.device.verifying_key()).unwrap();

    // One receipt has one encoding, and decoding holds a tier to the rule building does.
    let mut json = serde_json::to_value(receipt(ReceiptKind::InjectedIntoContext)).unwrap();
    assert!(json.get("tier").is_none());
    json["tier"] = serde_json::json!("B");
    assert!(serde_json::from_value::<Receipt>(json.clone()).is_ok());
    for refused in [serde_json::Value::Null, serde_json::json!("C")] {
        json["tier"] = refused;
        assert!(serde_json::from_value::<Receipt>(json.clone()).is_err());
    }
}

/// PRD §19, §7.11: secrets were sealed before their creator's statement travelled with them. The
/// golden bodies hold such bytes; here the statement is carried, and a payload has one encoding.
#[test]
fn a_secret_carries_its_creators_statement_and_one_without_it_keeps_its_encoding() {
    let mut payload = secret_payload();
    payload.authority = None;
    let without = rtk_codec::to_vec(&payload).unwrap();
    assert_eq!(
        rtk_codec::from_slice::<SecretPayload>(&without).unwrap(),
        payload
    );
    let mut json = serde_json::to_value(&payload).unwrap();
    assert!(json.get("authority").is_none());
    json["authority"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<SecretPayload>(json).is_err());

    let keys = keys();
    payload.authority = Some(
        Signed::sign(
            SecretAuthority {
                forward_signature: None,
                onward: None,
                creator: principal(),
                device: device(),
                nonce: [31; 32],
                generation: Generation(1),
                after: rtk_types::Seq(4),
                space: space(),
                origin: IngestOrigin::Import,
                root: [32; 32],
            },
            &keys.device,
        )
        .unwrap(),
    );
    let with = rtk_codec::to_vec(&payload).unwrap();
    assert_ne!(with, without);
    let back: SecretPayload = rtk_codec::from_slice(&with).unwrap();
    assert_eq!(back, payload);
    back.authority
        .unwrap()
        .verify(&keys.device.verifying_key())
        .unwrap();
}

#[test]
fn an_attempt_and_its_disclosure_intent_are_one_append_that_names_each_other() {
    let keys = keys();
    let record = Signed::sign(disclosing_attempt_record(), &keys.device).unwrap();
    let intent = Signed::sign(disclosure_intent(), &keys.device).unwrap();
    assert!(AttemptEvent::new(record.clone(), Some(intent.clone()), BTreeSet::new()).is_ok());

    // A disclosure without its intent, or an intent for another attempt, is refused.
    assert!(AttemptEvent::new(record.clone(), None, BTreeSet::new()).is_err());
    let mut other = disclosure_intent();
    other.attempt_id = rtk_types::AttemptId::from_bytes([77; 16]);
    let other = Signed::sign(other, &keys.device).unwrap();
    assert!(AttemptEvent::new(record, Some(other), BTreeSet::new()).is_err());
    let plain = Signed::sign(attempt_record(), &keys.device).unwrap();
    assert!(AttemptEvent::new(plain, Some(intent), BTreeSet::new()).is_err());
}

#[test]
fn attempt_records_carry_only_broker_visible_metadata() {
    let record = attempt_record();
    let json = serde_json::to_value(&record).unwrap();
    let fields: BTreeSet<_> = json.as_object().unwrap().keys().cloned().collect();
    let expected: BTreeSet<String> = [
        "attempt_id",
        "effect_id",
        "request_id",
        "claim_generation",
        "effect_class",
        "executor",
        "time",
        "disclosure_ref",
        "args_commitment",
    ]
    .iter()
    .map(|f| f.to_string())
    .collect();
    assert_eq!(fields, expected);
}

/// An evidence event that must be refused where it is decoded and where it would be encoded.
fn assert_refused_as_a_journal_body(event: EvidenceEvent, what: &str) {
    assert!(event.to_body().is_err(), "{what}: encoded");
    let bytes = rtk_codec::to_vec(&event).unwrap();
    assert_eq!(
        EvidenceEvent::from_body(&bytes).unwrap_err().outcome(),
        Outcome::Malformed,
        "{what}: decoded"
    );
}

#[test]
fn an_outcome_record_cannot_state_an_impossible_combination() {
    use DisclosureState::*;
    use OutcomeStatus::*;
    let keys = keys();
    let outcome = |status, details: bool, state| OutcomeRecord {
        status,
        details_seq: details.then_some(rtk_types::Seq(43)),
        disclosure_state: state,
        ..outcome_record()
    };
    let cases = [
        // (status, has details, disclosure state, valid)
        (Done, true, None, true),
        (Done, true, Some(Acknowledged), true),
        (Done, true, Some(EndpointClaimed), true),
        (FailedDefinite, true, None, true),
        (FailedDefinite, true, Some(Rejected), true),
        (Unknown, true, None, true),
        (Unknown, true, Some(Possible), true),
        // Every recorded outcome names its sealed details sequence, `unknown` included: an
        // attempt left without an outcome is the absence of a record, not a record without them.
        (Done, false, None, false),
        (Done, false, Some(Acknowledged), false),
        (FailedDefinite, false, None, false),
        (FailedDefinite, false, Some(Rejected), false),
        (Unknown, false, None, false),
        (Unknown, false, Some(Possible), false),
        // The disclosure state is the one the status moves a ledger entry to.
        (Done, true, Some(Rejected), false),
        (Done, true, Some(Possible), false),
        (Done, true, Some(Authorized), false),
        (FailedDefinite, true, Some(Acknowledged), false),
        (Unknown, false, Some(Acknowledged), false),
        (Unknown, false, Some(Rejected), false),
        // Authorized is the intent's state and not-occurred a reconciler's.
        (Unknown, false, Some(Authorized), false),
        (Unknown, false, Some(NotOccurred), false),
        (Done, true, Some(NotOccurred), false),
    ];
    for (status, details, state, valid) in cases {
        let record = outcome(status, details, state);
        let what = format!("{status:?} details={details} state={state:?}");
        assert_eq!(record.validate().is_ok(), valid, "{what}");
        let event = EvidenceEvent::Outcome(Signed::sign(record, &keys.device).unwrap());
        if valid {
            assert_eq!(
                EvidenceEvent::from_body(&event.to_body().unwrap()).unwrap(),
                event,
                "{what}"
            );
        } else {
            assert_refused_as_a_journal_body(event, &what);
        }
    }
}

#[test]
fn only_a_confirmed_not_done_reconciliation_names_a_next_attempt_epoch() {
    use Resolution::*;
    let keys = keys();
    let cases = [
        // (resolution, next epoch, valid)
        (ConfirmedNotDone, Some(1), true),
        (ConfirmedNotDone, Some(7), true),
        (ConfirmedNotDone, None, false),
        // The first attempt's epoch is 0; a re-run uses a higher one.
        (ConfirmedNotDone, Some(0), false),
        (ConfirmedDone, None, true),
        (Abandoned, None, true),
        (ConfirmedDone, Some(1), false),
        (Abandoned, Some(1), false),
        (Abandoned, Some(0), false),
    ];
    for (resolution, epoch, valid) in cases {
        let record = ReconciliationRecord {
            resolution,
            next_attempt_epoch: epoch,
            ..reconciliation_record()
        };
        let what = format!("{resolution:?} epoch={epoch:?}");
        assert_eq!(record.validate().is_ok(), valid, "{what}");
        let event = EvidenceEvent::Reconciliation(Signed::sign(record, &keys.device).unwrap());
        if valid {
            assert_eq!(
                EvidenceEvent::from_body(&event.to_body().unwrap()).unwrap(),
                event,
                "{what}"
            );
        } else {
            assert_refused_as_a_journal_body(event, &what);
        }
    }
}

/// PRD §17.3: an external message cannot carry a typed operation. Its content is data whatever it
/// says, so text shaped like an operation arrives as text, and an operation set beside the content
/// makes the message one that no member reads.
#[test]
fn an_external_message_with_an_operation_is_refused_and_one_that_talks_of_one_is_data() {
    #[derive(serde::Serialize)]
    struct Attempt<'a> {
        source: &'a str,
        event_id: &'a str,
        content: serde_bytes::ByteBuf,
        received_at: Timestamp,
        #[serde(skip_serializing_if = "Option::is_none")]
        operation: Option<&'a str>,
    }
    let content = br#"{"operation":"space.update","input":{"name":"mine"}}"#;
    let mut attempt = Attempt {
        source: "ci",
        event_id: "evt_1",
        content: serde_bytes::ByteBuf::from(content.to_vec()),
        received_at: Timestamp::from_millis(1),
        operation: None,
    };
    let sent = rtk_codec::to_vec(&attempt).unwrap();
    let read: rtk_proto::ExternalPayload = rtk_codec::from_slice(&sent).unwrap();
    assert_eq!(read.content, content);
    assert_eq!(
        rtk_proto::Payload::External(read).kind(),
        rtk_types::Kind::External
    );
    attempt.operation = Some("space.update");
    let sent = rtk_codec::to_vec(&attempt).unwrap();
    assert!(rtk_codec::from_slice::<rtk_proto::ExternalPayload>(&sent).is_err());
}

#[test]
fn journal_dedup_keys_recognize_retries() {
    let keys = keys();
    for (name, event) in evidence_events(&keys) {
        let again = evidence_events(&keys)
            .into_iter()
            .find(|(n, _)| *n == name)
            .unwrap()
            .1;
        assert_eq!(
            event.dedup_key().unwrap(),
            again.dedup_key().unwrap(),
            "{name}"
        );
        assert_eq!(
            EvidenceEvent::from_body(&event.to_body().unwrap()).unwrap(),
            event
        );
    }
    let keys_of: BTreeSet<_> = evidence_events(&keys)
        .iter()
        .map(|(_, e)| e.dedup_key().unwrap())
        .collect();
    assert_eq!(keys_of.len(), evidence_events(&keys).len());
    for (_, event) in authority_events(&keys) {
        assert_eq!(
            AuthorityEvent::from_body(&event.to_body().unwrap()).unwrap(),
            event
        );
    }
}

#[test]
fn the_authority_journal_covers_section_19_and_operator_force_close() {
    let keys = keys();
    let mut categories: BTreeSet<_> = authority_events(&keys)
        .iter()
        .map(|(_, e)| e.category())
        .collect();
    assert_eq!(categories.len(), 12);
    // §14.4 adds the operator escape hatch to the twelve §19 categories.
    let force_close = AuthorityEvent::RequestForceClose {
        space: space(),
        request: rtk_types::RequestId::from_bytes([3; 16]),
        operator: principal(),
        device: device(),
        report: vec![1, 2, 3],
    };
    assert_eq!(force_close.category(), AuthorityCategory::RequestForceClose);
    assert!(categories.insert(force_close.category()));
    assert_eq!(categories.len(), 13);
    assert_eq!(force_close.scope(), Scope::Space(space()));
    for (name, event) in authority_events(&keys) {
        let expected = match name {
            "controller-set-change"
            | "consent-change"
            | "controller-veto"
            | "device-removal"
            | "custodian-key-revocation"
            | "consent-filter-change"
            | "quiet-hours-change"
            | "revocation" => Scope::Principal(principal()),
            "kt-head" => Scope::Org(org()),
            _ => Scope::Space(space()),
        };
        assert_eq!(event.scope(), expected, "{name}");
    }
}

#[test]
fn identity_records_are_controller_set_events_of_the_principal() {
    // A device, recovery-signer or authority veto, or a recovery event: not a controller-signed
    // statement, but journaled with the principal's controller-set events (§4.6, §12.9, §19).
    let record = AuthorityEvent::IdentityRecord {
        principal: principal(),
        record: vec![1, 2, 3],
    };
    assert_eq!(record.category(), AuthorityCategory::ControllerSet);
    assert_eq!(record.scope(), Scope::Principal(principal()));
    assert_eq!(
        AuthorityEvent::from_body(&record.to_body().unwrap()).unwrap(),
        record
    );
    // A retry is the same event; another record is another event.
    assert_eq!(
        record.dedup_key().unwrap(),
        record.clone().dedup_key().unwrap()
    );
    let other = AuthorityEvent::IdentityRecord {
        principal: principal(),
        record: vec![1, 2, 4],
    };
    assert_ne!(record.dedup_key().unwrap(), other.dedup_key().unwrap());
}

#[test]
fn an_approval_signature_never_verifies_as_another_statement() {
    let keys = keys();
    let signed = Signed::sign(approval(), &keys.device).unwrap();
    let key = keys.device.verifying_key();
    assert!(signed.verify(&key).is_ok());
    assert_eq!(
        signed_bytes(classes::APPROVAL, &approval()).unwrap()[..19],
        *b"\x12ratatoskr.approval"
    );
    for class in classes::ALL
        .iter()
        .filter(|c| c.tag() != "ratatoskr.approval")
    {
        assert!(key.verify(*class, &approval(), &signed.signature).is_err());
    }
    // `request_generation` is in the signed bytes.
    let mut other = signed.clone();
    other.statement.request_generation = Generation(2);
    assert_eq!(
        other.verify(&key).unwrap_err(),
        ProtoError::Crypto(CryptoError::VerificationFailed)
    );
    // A mutable scope resolved to a different set has a different digest.
    let first = ApprovalScope::Resolved(vec![(rtk_types::Seq(1), message_ref().header_digest)]);
    let grown = ApprovalScope::Resolved(vec![
        (rtk_types::Seq(1), message_ref().header_digest),
        (rtk_types::Seq(2), message_ref().header_digest),
    ]);
    assert_ne!(first.digest().unwrap(), grown.digest().unwrap());
}

#[test]
fn statement_tags_are_unique() {
    let tags: BTreeSet<_> = classes::ALL.iter().map(|c| c.tag()).collect();
    assert_eq!(tags.len(), classes::ALL.len());
}

#[test]
fn a_device_certificate_is_signed_by_its_admitter_class() {
    let keys = keys();
    for (admitter, signer, wrong) in [
        (
            Admitter::Device(other_device()),
            &keys.other_device,
            &keys.recovery,
        ),
        (
            Admitter::RecoverySigner(principal()),
            &keys.recovery,
            &keys.device,
        ),
        (
            Admitter::OrgEnrollment(org()),
            &keys.authority,
            &keys.device,
        ),
    ] {
        let certificate = device_certificate(&keys, admitter);
        assert_eq!(
            Signed::sign(certificate.clone(), wrong)
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
        let signed = Signed::sign(certificate, signer).unwrap();
        assert!(signed.verify(&signer.verifying_key()).is_ok());
    }
}

#[test]
fn controller_sets_and_credentials_keep_their_invariants() {
    let keys = keys();
    let key = KeyMaterial::Ed25519(keys.controller.verifying_key());
    assert!(ControllerSet::new(1, vec![key.clone()], 0, 1).is_err());
    assert!(ControllerSet::new(1, vec![key.clone()], 1, 2).is_err());
    let single = ControllerSet::new(1, vec![key], 1, 1).unwrap();
    assert!(single.is_single_key());
    let credential = Signed::sign(principal_credential(&keys), &keys.authority).unwrap();
    assert!(credential.verify(&keys.authority.verifying_key()).is_ok());
    assert!(Signed::sign(principal_credential(&keys), &keys.device).is_err());
    let consent = Signed::sign(join_consent(), &keys.device).unwrap();
    assert!(consent.verify(&keys.device.verifying_key()).is_ok());
}

#[test]
fn only_controller_keys_sign_controller_statements() {
    let keys = keys();
    for (name, body) in controller_bodies() {
        let statement = controller_statement(body);
        let refused = SignedControllerStatement::sign_ed25519(statement.clone(), &[&keys.device])
            .unwrap_err();
        assert_eq!(refused.outcome(), Outcome::PolicyDenied, "{name}");

        let signed =
            SignedControllerStatement::sign_ed25519(statement.clone(), &[&keys.controller])
                .unwrap();
        assert!(
            signed
                .verify_ed25519(&keys.controller.verifying_key())
                .unwrap()
        );
        assert!(
            !signed
                .verify_ed25519(&keys.second_controller.verifying_key())
                .unwrap()
        );
        // External signers sign the same bytes a native key signs.
        assert_eq!(
            signed.signed_bytes().unwrap(),
            signed_bytes(
                rtk_proto::Statement::statement_class(&statement),
                &*statement.closed()
            )
            .unwrap()
        );
    }
    // A loosening signature does not verify as a narrowing of the same manifest.
    let loosen = SignedControllerStatement::sign_ed25519(
        controller_statement(ControllerStatementBody::ConsentLoosen(consent_manifest())),
        &[&keys.controller],
    )
    .unwrap();
    let mut as_narrow = loosen.clone();
    as_narrow.statement.body = ControllerStatementBody::ConsentNarrow(consent_manifest());
    assert!(
        !as_narrow
            .verify_ed25519(&keys.controller.verifying_key())
            .unwrap()
    );
    // A device may sign a manifest only as a narrowing; a controller key may not use that tag.
    let narrowing = Signed::sign(consent_manifest(), &keys.device).unwrap();
    assert!(narrowing.verify(&keys.device.verifying_key()).is_ok());
    assert!(Signed::sign(consent_manifest(), &keys.controller).is_err());
}

/// §12.9, §3.3: what is signed and journaled of a consent statement says nothing of what it is about,
/// not by its length either, and nobody finds out by trying: the same rules sealed twice look
/// different.
#[test]
fn a_sealed_consent_says_only_that_there_is_one() {
    let keys = keys();
    let signed = |body| {
        let statement = controller_statement(body);
        SignedControllerStatement::sign_ed25519(statement, &[&keys.controller]).unwrap()
    };
    let private: Vec<_> = controller_bodies()
        .into_iter()
        .map(|(_, body)| body)
        .filter(|body| body.is_readable_consent())
        .collect();
    assert_eq!(private.len(), 6);
    let mut lengths = std::collections::BTreeSet::new();
    let mut seen = std::collections::BTreeSet::new();
    for (seed, body) in (0..).zip(private.iter().chain(&private)) {
        let statement = signed(sealed(body.clone(), seed));
        let journaled = statement.closed();
        let bytes = rtk_codec::to_vec(&journaled).unwrap();
        lengths.insert(bytes.len());
        assert!(seen.insert(bytes), "one content, one commitment");
        assert_eq!(statement.statement.body.opened(), body);
        assert_eq!(journaled.statement.body.next_manifest(), None);
        // Whoever verifies the statement, or names it in a veto, needs no more.
        let key = keys.controller.verifying_key();
        assert!(journaled.verify_ed25519(&key).unwrap());
        assert_eq!(journaled.digest().unwrap(), statement.digest().unwrap());
        // What says it travels beside it, for whoever is given both, and no log shows it.
        let carried = rtk_codec::to_vec(&statement).unwrap();
        let read: SignedControllerStatement = rtk_codec::from_slice(&carried).unwrap();
        assert_eq!(read, statement);
        assert!(!format!("{statement:?}").contains("rules"));
    }
    assert_eq!(lengths.len(), 1);
}

/// An opening counts for the one statement that was signed over it.
#[test]
fn an_opening_that_does_not_fit_is_refused() {
    let opening = |body: &ControllerStatementBody| match body {
        ControllerStatementBody::ConsentSealed(sealed) => sealed.opening().unwrap().clone(),
        _ => unreachable!(),
    };
    let [one, other] = [1, 2].map(|seed| sealed(consent_reset(), seed));
    let closed = controller_statement(one.clone()).closed().into_owned();
    let ControllerStatementBody::ConsentSealed(mut held) = closed.body else {
        unreachable!()
    };
    assert!(!held.open(opening(&other)));
    assert!(held.opening().is_none(), "the wrong one does not stick");
    assert!(
        held.open(opening(&one)),
        "nor does it keep out the right one"
    );

    // Nor is a text read that puts the wrong one beside a commitment.
    let json = serde_json::to_value(&one).unwrap();
    let mut mixed = json.clone();
    mixed["consent-sealed"]["opening"] =
        serde_json::to_value(&other).unwrap()["consent-sealed"]["opening"].clone();
    assert!(serde_json::from_value::<ControllerStatementBody>(json.clone()).is_ok());
    assert!(serde_json::from_value::<ControllerStatementBody>(mixed).is_err());
    // What everybody has to read cannot be sealed, and neither can a sealed one again.
    for (name, body) in controller_bodies() {
        let mut inner = json["consent-sealed"]["opening"].clone();
        inner["body"] = serde_json::to_value(&body).unwrap();
        let read = serde_json::from_value::<rtk_proto::ConsentOpening>(inner);
        assert_eq!(read.is_ok(), body.is_readable_consent(), "{name}");
    }
}

#[test]
fn an_allow_rule_always_carries_an_expiry() {
    let refused = ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Dispatch,
        ConsentDecision::Allow,
        None,
        ConsentScope::Global,
        None,
        false,
        None,
        None,
    );
    assert_eq!(
        refused.unwrap_err(),
        ProtoError::Invalid("consent rule: allow without expiry")
    );
    // A manifest whose allow rule lost its expiry does not decode.
    let manifest = consent_manifest();
    let bytes = rtk_codec::to_vec(&manifest).unwrap();
    let expiry = rtk_codec::to_vec(&Some(at(86_400_000))).unwrap();
    let at = bytes
        .windows(expiry.len())
        .position(|w| w == expiry.as_slice())
        .unwrap();
    let mut stripped = bytes.clone();
    stripped.splice(at..at + expiry.len(), [0u8]);
    assert!(rtk_codec::from_slice::<ConsentManifest>(&stripped).is_err());
    assert_eq!(
        DerivativePolicy::default().quote,
        DerivativeValue::WithinSpace
    );
    assert!(DerivativePolicy::default().bridge_platforms.is_empty());
}

#[test]
fn a_tombstone_keeps_the_signed_header_and_names_its_authorization() {
    let keys = keys();
    let tombstone = tombstone(&keys);
    let notice = tombstone.notice().unwrap();
    assert_eq!(notice.seq, tombstone.seq);
    assert_eq!(
        notice.header_digest,
        tombstone.signed_header.digest().unwrap()
    );
    assert_eq!(notice.trigger_class, BurnTriggerClass::TimeBased);
    assert_eq!(
        notice.authorization_ref,
        tombstone.burn_authorization.digest().unwrap()
    );
    let classes: BTreeSet<_> = burn_authorizations(&keys)
        .iter()
        .map(BurnAuthorization::trigger_class)
        .collect();
    assert_eq!(classes.len(), 7, "one authorization form per trigger class");
    let signed = Signed::sign(tombstone, &keys.broker).unwrap();
    assert!(signed.verify(&keys.broker.verifying_key()).is_ok());
    assert!(Signed::sign(signed.statement.clone(), &keys.device).is_err());
}

#[test]
fn a_tampered_card_is_rejected() {
    let keys = keys();
    let signed = Signed::sign(card(), &keys.device).unwrap();
    assert!(signed.verify(&keys.device.verifying_key()).is_ok());
    let mut changed = signed.clone();
    changed
        .statement
        .availability
        .as_mut()
        .unwrap()
        .declared_enforcement = Some(rtk_types::EnforcementClass::X2);
    assert!(changed.verify(&keys.device.verifying_key()).is_err());
    let mut tampered = signed.clone();
    tampered.statement.label = Some(rtk_types::ConfidentialityLabel::HostConfidential);
    assert!(tampered.verify(&keys.device.verifying_key()).is_err());
}

#[test]
fn a_ceremony_signature_covers_exactly_the_rendered_decision() {
    let keys = keys();
    let proposal = proposal();
    let shown = rendered_digest(
        &proposal,
        "Approve bridge.attach for thread ops until 12:00?",
    )
    .unwrap();
    let other = rendered_digest(&proposal, "Approve bridge.attach?").unwrap();
    assert_ne!(shown, other);
    let mut later = proposal.clone();
    later.id = rtk_types::ProposalId::from_bytes([1; 16]);
    assert_ne!(
        rendered_digest(&later, "Approve bridge.attach for thread ops until 12:00?").unwrap(),
        shown
    );
    let confirmation = CeremonyConfirmation {
        proposal: proposal.id,
        class: proposal.class,
        decision: CeremonyDecision::Confirm,
        rendered: shown,
        channel: CeremonyChannel::SeparateDevice,
        device: device(),
        confirmed_at: Timestamp::from_millis(1),
    };
    let signed = Signed::sign(confirmation, &keys.device).unwrap();
    let mut swapped = signed.clone();
    swapped.statement.rendered = other;
    assert!(signed.verify(&keys.device.verifying_key()).is_ok());
    assert!(swapped.verify(&keys.device.verifying_key()).is_err());
}

#[test]
fn a_use_request_for_an_external_effect_carries_its_journal_evidence() {
    let keys = keys();
    let request = use_request(&keys);
    match request.effect {
        UseEffect::Journaled {
            attempt_id,
            ext_key,
            ..
        } => {
            assert_eq!(attempt_id, attempt());
            assert_eq!(ext_key, ExtKey([60; 32]));
        }
        UseEffect::Internal => panic!("expected a journaled use"),
    }
    let passport = Signed::sign(request, &keys.session).unwrap();
    assert!(passport.verify(&keys.session.verifying_key()).is_ok());
    assert!(Signed::sign(passport.statement.clone(), &keys.device).is_err());
}

/// A reader who holds only a copy follows its original from one server to the next (§8.8, §18.4).
#[test]
fn a_deletion_reaches_a_copy_only_through_every_former_sequencer() {
    let mut rng = rtk_crypto::SeededRng::from_u64(8);
    let [old, next, last, stranger] =
        [(); 4].map(|()| rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Broker));
    let sources = [message_ref()];
    let source = sources[0].space;
    let binding = ProjectionBinding {
        salt: [21; 16],
        opening: [22; 16],
        sequencer: old.verifying_key(),
    };
    let mut copy = header(rtk_types::Kind::External, rtk_types::OpClass::Act);
    copy.space = rtk_types::SpaceId::from_bytes([23; 16]);
    copy.claimed_state_change = Some(StateChange::FollowBurn {
        grant: ProjectionEnd::for_copy(
            binding.grant(&sources).unwrap(),
            copy.space,
            copy.sender_device,
            copy.request_id,
            copy.idempotency_key,
        )
        .unwrap(),
    });
    let copy = Signed::sign(copy, &keys().device).unwrap();
    let step = |from: &rtk_crypto::SigningKey, to: &rtk_crypto::SigningKey, space, generation| {
        Signed::sign(
            SequencerHandover {
                source: SequencerHandover::source(space).unwrap(),
                former: from.verifying_key(),
                successor: to.verifying_key(),
                generation: Generation(generation),
            },
            from,
        )
        .unwrap()
    };
    let answer = |key: &rtk_crypto::SigningKey| {
        Signed::sign(
            ProjectionEnd {
                selection: ProjectionEnd::selection(binding.salt, &sources).unwrap(),
                sequencer: key.verifying_key(),
                checked_at: T0,
                burned: true,
            },
            key,
        )
        .unwrap()
    };
    let follow = |key, steps| {
        ProjectionProof::following(
            answer(key),
            steps,
            binding.opening,
            &binding.sequencer,
            source,
        )
    };
    let whole = vec![step(&old, &next, source, 2), step(&next, &last, source, 3)];
    let proof = follow(&last, whole.clone()).unwrap();
    proof.authorizes(&copy).unwrap();
    // Changes from before the copy was made say nothing about it and are left out.
    let mut earlier = vec![step(&stranger, &old, source, 1)];
    earlier.extend(whole.clone());
    assert_eq!(follow(&last, earlier).unwrap(), proof);
    // Without a move the proof is what it always was.
    let unmoved = follow(&old, Vec::new()).unwrap();
    unmoved.authorizes(&copy).unwrap();
    let bytes = rtk_codec::to_vec(&unmoved).unwrap();
    assert!(!bytes.windows(9).any(|part| part == b"handovers"));

    let elsewhere = rtk_types::SpaceId::from_bytes([24; 16]);
    let mut forged = step(&stranger, &last, source, 3);
    forged.statement.former = next.verifying_key();
    let broken = [
        ("no link", Vec::new()),
        ("the first link is missing", vec![whole[1].clone()]),
        ("the last link is missing", vec![whole[0].clone()]),
        (
            "out of order",
            whole.iter().rev().cloned().collect::<Vec<_>>(),
        ),
        ("another signer", vec![whole[0].clone(), forged]),
        (
            "another space",
            vec![whole[0].clone(), step(&next, &last, elsewhere, 3)],
        ),
        (
            "only about another space",
            vec![
                step(&old, &next, elsewhere, 2),
                step(&next, &last, elsewhere, 3),
            ],
        ),
    ];
    for (what, steps) in broken {
        assert!(follow(&last, steps).is_err(), "{what}");
    }
    // The server of the copy cannot know the space, and still accepts no gap.
    for handovers in [Vec::new(), vec![whole[1].clone()], vec![whole[0].clone()]] {
        let proof = ProjectionProof {
            answer: answer(&last),
            opening: binding.opening,
            handovers,
        };
        assert!(proof.authorizes(&copy).is_err());
    }
}
