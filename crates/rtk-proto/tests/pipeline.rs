//! The receive pipeline's typestate (§6.4): nothing becomes dispatchable without evidence of
//! every step, evidence is bound to one message, and a secret reaches dispatch only as a handle.

mod common;

use common::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_proto::*;
use rtk_types::{
    BurnClass, BurnTrigger, EffectClass, HasOutcome, Kind, OpClass, Outcome, SecretHandle,
    SecretHandleId, SecretKind, WakeLevel,
};

/// Run step 1 for a sent message with the fixture keys.
fn open(keys: &Keys, sent: &Sent) -> Result<Opened, ProtoError> {
    UnvalidatedMessage::from(sent.deliver.clone()).open(
        &keys.broker.verifying_key(),
        &keys.device.verifying_key(),
        &sent.aad,
        &sent.plaintext,
    )
}

/// Steps 2–5 for a message that is not a request.
fn validate(opened: Opened) -> ValidatedMessage {
    let admission = AdmissionChecked::attest(&opened);
    let honesty = HeaderHonest::check(&opened, None, false).unwrap();
    let request = RequestChecked::not_a_request(&opened).unwrap();
    let consent = ConsentApplied::attest(&opened);
    ValidatedMessage::new(opened, admission, honesty, request, consent).unwrap()
}

#[test]
fn a_valid_message_passes_every_step_in_order() {
    let keys = keys();
    let sent = send(
        &keys,
        header(Kind::Text, OpClass::Inform),
        &full_body(),
        &[1024],
    );
    let opened = open(&keys, &sent).unwrap();
    assert_eq!(opened.digest(), sent.deliver.header.digest().unwrap());
    let validated = validate(opened);
    let gates = GatesPassed::attest(&validated, WakeLevel::Normal);
    let dispatchable = DispatchableMessage::new(validated, gates, None, None).unwrap();
    assert_eq!(dispatchable.level(), WakeLevel::Normal);
    assert!(!dispatchable.requires_dispatch_record());
    match dispatchable.payload() {
        DispatchPayload::Content(Payload::Text(text)) => {
            assert_eq!(text.text, "see the plan, @planner")
        }
        other => panic!("unexpected payload {other:?}"),
    }
    assert_eq!(dispatchable.message().body().reply_to, Some(message_ref()));
}

#[test]
fn a_forged_or_misplaced_annotation_is_rejected() {
    let keys = keys();
    let sent = send(
        &keys,
        header(Kind::Text, OpClass::Inform),
        &text_body("x"),
        &[],
    );

    // Signed by a broker key that is not the sequencer's.
    let impostor = SigningKey::generate(&mut SeededRng::from_u64(99), KeyClass::Broker);
    let mut forged = sent.deliver.clone();
    forged.annotation = Signed::sign(forged.annotation.statement.clone(), &impostor).unwrap();
    let error = UnvalidatedMessage::from(forged)
        .open(
            &keys.broker.verifying_key(),
            &keys.device.verifying_key(),
            &sent.aad,
            &sent.plaintext,
        )
        .unwrap_err();
    assert_eq!(error.outcome(), Outcome::SignatureInvalid);

    // A genuine annotation of another message.
    let other = send(
        &keys,
        header(Kind::Text, OpClass::Inform),
        &text_body("y"),
        &[],
    );
    let mut moved = sent.deliver.clone();
    moved.annotation = other.deliver.annotation.clone();
    let error = UnvalidatedMessage::from(moved)
        .open(
            &keys.broker.verifying_key(),
            &keys.device.verifying_key(),
            &sent.aad,
            &sent.plaintext,
        )
        .unwrap_err();
    assert_eq!(
        error,
        ProtoError::Invalid("annotation names another message")
    );

    // A raised wake grant re-signed by the right broker still dispatches at most the request.
    let mut raised = sent.deliver.clone();
    raised.annotation.statement.wake_granted = WakeLevel::Interrupt;
    raised.annotation = Signed::sign(raised.annotation.statement, &keys.broker).unwrap();
    let opened = UnvalidatedMessage::from(raised)
        .open(
            &keys.broker.verifying_key(),
            &keys.device.verifying_key(),
            &sent.aad,
            &sent.plaintext,
        )
        .unwrap();
    let validated = validate(opened);
    let gates = GatesPassed::attest(&validated, WakeLevel::Interrupt);
    assert_eq!(gates.level(), WakeLevel::Normal);
}

/// PRD §11.5: only a signed join for this message and recipient replaces a missing grant.
#[test]
fn only_a_signed_join_stands_in_for_a_missing_grant() {
    let keys = keys();
    let mut request = header(Kind::Text, OpClass::Inform);
    request.wake_requested = WakeLevel::Urgent;
    let sent = send(&keys, request, &text_body("x"), &[]);
    let mut deliver = sent.deliver.clone();
    deliver.annotation.statement.wake_granted = WakeLevel::None;
    deliver.annotation = Signed::sign(deliver.annotation.statement, &keys.broker).unwrap();
    let own = deliver.annotation.statement.clone();
    let opened = UnvalidatedMessage::from(deliver)
        .open(
            &keys.broker.verifying_key(),
            &keys.device.verifying_key(),
            &sent.aad,
            &sent.plaintext,
        )
        .unwrap();
    let validated = validate(opened);
    let level = |join: &Signed<WakeJoin>| {
        GatesPassed::attest_joined(
            &validated,
            WakeLevel::Interrupt,
            other_principal(),
            join,
            &keys.broker.verifying_key(),
        )
        .level()
    };
    let mut decision = WakeJoin {
        message: own.message_ref(),
        recipient: other_principal(),
        level: WakeLevel::Interrupt,
    };
    let proof = Signed::sign(decision.clone(), &keys.broker).unwrap();
    assert_eq!(level(&proof), WakeLevel::Urgent, "capped at the request");
    decision.level = WakeLevel::Normal;
    let mut proof = Signed::sign(decision.clone(), &keys.broker).unwrap();
    assert_eq!(
        level(&proof),
        WakeLevel::Normal,
        "capped at the signed join"
    );
    proof.statement.level = WakeLevel::Urgent;
    assert_eq!(level(&proof), WakeLevel::None, "altered decision");
    decision.recipient = principal();
    assert_eq!(
        level(&Signed::sign(decision.clone(), &keys.broker).unwrap()),
        WakeLevel::None
    );
    decision.recipient = other_principal();
    decision.message.seq.0 += 1;
    assert_eq!(
        level(&Signed::sign(decision, &keys.broker).unwrap()),
        WakeLevel::None
    );
}

#[test]
fn an_altered_header_or_a_foreign_aad_never_opens() {
    let keys = keys();
    let sent = send(
        &keys,
        header(Kind::Text, OpClass::Inform),
        &text_body("x"),
        &[],
    );

    let mut altered = sent.deliver.clone();
    altered.header.statement.hop_count = 0;
    altered.header.statement.wake_requested = WakeLevel::Urgent;
    let error = UnvalidatedMessage::from(altered)
        .open(
            &keys.broker.verifying_key(),
            &keys.device.verifying_key(),
            &sent.aad,
            &sent.plaintext,
        )
        .unwrap_err();
    assert_eq!(error.outcome(), Outcome::SignatureInvalid);

    let other = send(
        &keys,
        header(Kind::Text, OpClass::Inform),
        &text_body("y"),
        &[],
    );
    let error = UnvalidatedMessage::from(sent.deliver.clone())
        .open(
            &keys.broker.verifying_key(),
            &keys.device.verifying_key(),
            &other.aad,
            &sent.plaintext,
        )
        .unwrap_err();
    assert_eq!(
        error,
        ProtoError::Invalid("header is not bound to the ciphertext")
    );

    // Another body than the one the sender committed to (§9.4), genuine as its own header is.
    let error = UnvalidatedMessage::from(sent.deliver.clone())
        .open(
            &keys.broker.verifying_key(),
            &keys.device.verifying_key(),
            &sent.aad,
            &other.plaintext,
        )
        .unwrap_err();
    assert_eq!(error, ProtoError::HeaderMismatch("content_commitment"));

    // A sender key other than the header's device.
    let error = UnvalidatedMessage::from(sent.deliver.clone())
        .open(
            &keys.broker.verifying_key(),
            &keys.other_device.verifying_key(),
            &sent.aad,
            &sent.plaintext,
        )
        .unwrap_err();
    assert_eq!(error.outcome(), Outcome::SignatureInvalid);
}

/// The registry's entry for `webhook.deliver`-like operations: `act`, with `effect_class`.
fn registered(effect_class: EffectClass) -> Option<OperationClasses> {
    Some(OperationClasses {
        op_class: OpClass::Act,
        effect_class,
    })
}

/// A request header claiming `effect_class`, and a request body with or without its key.
fn request_with(effect_class: EffectClass, effect_key: bool) -> (PublicHeader, SealedBody) {
    let mut header = header(Kind::Request, OpClass::Act);
    header.effect_class = Some(effect_class);
    let mut body = request_body();
    if !effect_key {
        body.effect_key = None;
    }
    (header, body)
}

#[test]
fn header_honesty_checks_kind_size_op_class_and_effect_key() {
    let keys = keys();

    // Header says text, body is a request (T-HON-2).
    let sent = send(
        &keys,
        header(Kind::Text, OpClass::Inform),
        &request_body(),
        &[],
    );
    let opened = open(&keys, &sent).unwrap();
    assert_eq!(
        HeaderHonest::check(&opened, registered(EffectClass::E3), false).unwrap_err(),
        ProtoError::HeaderMismatch("kind")
    );

    // Registry op_class is act, header says inform (T-HON-1).
    let sent = send(
        &keys,
        header(Kind::Request, OpClass::Inform),
        &request_body(),
        &[],
    );
    let opened = open(&keys, &sent).unwrap();
    let error = HeaderHonest::check(&opened, registered(EffectClass::E3), false).unwrap_err();
    assert_eq!(error, ProtoError::HeaderMismatch("op_class"));
    assert_eq!(error.outcome(), Outcome::HeaderMismatch);

    // An operation the registry does not know cannot be honest about its class.
    let (e3, body) = request_with(EffectClass::E3, true);
    let opened = open(&keys, &send(&keys, e3, &body, &[])).unwrap();
    assert_eq!(
        HeaderHonest::check(&opened, None, false).unwrap_err(),
        ProtoError::HeaderMismatch("op_class")
    );

    // An E3 request without its effect_key.
    let (e3, body) = request_with(EffectClass::E3, false);
    let opened = open(&keys, &send(&keys, e3, &body, &[])).unwrap();
    assert_eq!(
        HeaderHonest::check(&opened, registered(EffectClass::E3), false).unwrap_err(),
        ProtoError::HeaderMismatch("effect_key missing")
    );
    // E1 requests need none.
    let (e1, body) = request_with(EffectClass::E1, false);
    let opened = open(&keys, &send(&keys, e1, &body, &[])).unwrap();
    assert!(HeaderHonest::check(&opened, registered(EffectClass::E1), false).is_ok());

    // A size bucket that is not the padded size.
    let mut sent = send(
        &keys,
        header(Kind::Text, OpClass::Inform),
        &text_body("x"),
        &[1024],
    );
    let (_, small) = text_body("x").to_plaintext(&[]).unwrap();
    sent.plaintext = small;
    let opened = open(&keys, &sent).unwrap();
    assert_eq!(
        HeaderHonest::check(&opened, None, false).unwrap_err(),
        ProtoError::HeaderMismatch("size bucket")
    );

    // A quote that weakens its target's class (T-HON-3).
    let sent = send(
        &keys,
        header(Kind::Text, OpClass::Inform),
        &full_body(),
        &[],
    );
    let opened = open(&keys, &sent).unwrap();
    assert_eq!(
        HeaderHonest::check(&opened, None, true)
            .unwrap_err()
            .outcome(),
        Outcome::QuoteWeakensClass
    );
}

#[test]
fn a_header_cannot_misstate_the_registrys_effect_class() {
    let keys = keys();
    let check = |claimed: EffectClass, key: bool, registry: EffectClass| {
        let (header, body) = request_with(claimed, key);
        let opened = open(&keys, &send(&keys, header, &body, &[])).unwrap();
        HeaderHonest::check(&opened, registered(registry), false)
    };

    // An E3 operation labeled E1 would let an executor skip the attempt journal (§10.3).
    assert_eq!(
        check(EffectClass::E1, true, EffectClass::E3).unwrap_err(),
        ProtoError::HeaderMismatch("effect_class")
    );
    assert_eq!(
        check(EffectClass::E1, false, EffectClass::E3).unwrap_err(),
        ProtoError::HeaderMismatch("effect_class")
    );
    // An E1 operation labeled E3 or E2, and E2 labeled E3, are as dishonest.
    for (claimed, registry) in [
        (EffectClass::E3, EffectClass::E1),
        (EffectClass::E2, EffectClass::E1),
        (EffectClass::E3, EffectClass::E2),
        (EffectClass::E2, EffectClass::E3),
    ] {
        assert_eq!(
            check(claimed, true, registry).unwrap_err(),
            ProtoError::HeaderMismatch("effect_class"),
            "{claimed:?} claimed for a registered {registry:?}"
        );
    }

    // The effect key travels with exactly the external classes.
    assert!(check(EffectClass::E2, true, EffectClass::E2).is_ok());
    assert!(check(EffectClass::E3, true, EffectClass::E3).is_ok());
    assert!(check(EffectClass::E1, false, EffectClass::E1).is_ok());
    assert_eq!(
        check(EffectClass::E2, false, EffectClass::E2).unwrap_err(),
        ProtoError::HeaderMismatch("effect_key missing")
    );
    assert_eq!(
        check(EffectClass::E1, true, EffectClass::E1).unwrap_err(),
        ProtoError::HeaderMismatch("effect_key on an E1 operation")
    );

    // No other kind of message carries one.
    let mut stray = text_body("x");
    stray.effect_key = request_body().effect_key;
    let sent = send(&keys, header(Kind::Text, OpClass::Inform), &stray, &[]);
    let opened = open(&keys, &sent).unwrap();
    assert_eq!(
        HeaderHonest::check(&opened, None, false).unwrap_err(),
        ProtoError::HeaderMismatch("effect_key outside a request")
    );
}

#[test]
fn step_four_cannot_be_skipped_for_a_request() {
    let keys = keys();
    let sent = send(
        &keys,
        header(Kind::Request, OpClass::Act),
        &request_body(),
        &[],
    );
    let opened = open(&keys, &sent).unwrap();
    assert!(RequestChecked::not_a_request(&opened).is_err());
    let admission = AdmissionChecked::attest(&opened);
    let honesty = HeaderHonest::check(&opened, registered(EffectClass::E3), false).unwrap();
    let request = RequestChecked::attest(&opened);
    let consent = ConsentApplied::attest(&opened);
    let validated = ValidatedMessage::new(opened, admission, honesty, request, consent).unwrap();
    assert!(validated.body().effect_key.is_some());
}

#[test]
fn evidence_about_one_message_cannot_validate_another() {
    let keys = keys();
    let first = open(
        &keys,
        &send(
            &keys,
            header(Kind::Text, OpClass::Inform),
            &text_body("a"),
            &[],
        ),
    )
    .unwrap();
    let second = open(
        &keys,
        &send(
            &keys,
            header(Kind::Text, OpClass::Inform),
            &text_body("b"),
            &[],
        ),
    )
    .unwrap();
    let admission = AdmissionChecked::attest(&first);
    let honesty = HeaderHonest::check(&second, None, false).unwrap();
    let request = RequestChecked::not_a_request(&second).unwrap();
    let consent = ConsentApplied::attest(&second);
    assert_eq!(
        ValidatedMessage::new(second, admission, honesty, request, consent).unwrap_err(),
        ProtoError::EvidenceMismatch
    );

    let validated_first = validate(first);
    let validated_other = validate(
        open(
            &keys,
            &send(
                &keys,
                header(Kind::Text, OpClass::Inform),
                &text_body("c"),
                &[],
            ),
        )
        .unwrap(),
    );
    let gates = GatesPassed::attest(&validated_first, WakeLevel::Normal);
    assert_eq!(
        DispatchableMessage::new(validated_other, gates, None, None).unwrap_err(),
        ProtoError::EvidenceMismatch
    );
}

#[test]
fn a_secret_is_dispatched_only_as_its_handle() {
    let keys = keys();
    let body = rtk_proto::SealedBody::new(Payload::Secret(secret_payload()), franking_key());
    let sent = send(&keys, header(Kind::Secret, OpClass::Inform), &body, &[]);
    let make = || validate(open(&keys, &sent).unwrap());

    let validated = make();
    let gates = GatesPassed::attest(&validated, WakeLevel::Normal);
    assert!(DispatchableMessage::new(validated, gates, None, None).is_err());

    let validated = make();
    let gates = GatesPassed::attest(&validated, WakeLevel::Normal);
    let stranger = SecretHandle::new(
        SecretHandleId::from_bytes([200; 16]),
        "other".to_owned(),
        SecretKind::Opaque,
        Vec::new(),
        None,
        T0,
        Vec::new(),
    );
    assert!(DispatchableMessage::new(validated, gates, Some(stranger), None).is_err());

    let validated = make();
    let gates = GatesPassed::attest(&validated, WakeLevel::Normal);
    let dispatchable =
        DispatchableMessage::new(validated, gates, Some(secret_handle()), None).unwrap();
    match dispatchable.payload() {
        DispatchPayload::Secret(handle) => assert_eq!(handle.id(), handle_id()),
        other => panic!("a secret dispatched as {other:?}"),
    }
    match &dispatchable.message().body().payload {
        Payload::Secret(secret) => {
            assert!(secret.envelopes.is_empty());
            assert!(secret.policy.is_empty());
        }
        other => panic!("unexpected payload {other:?}"),
    }
}

#[test]
fn per_principal_triggers_need_a_durable_dispatch_record_before_the_payload_is_reachable() {
    let keys = keys();
    for trigger in [BurnTrigger::ViewOnce, BurnTrigger::AfterNReads { n: 2 }] {
        let mut header = header(Kind::Text, OpClass::Inform);
        header.burn_class = HeaderBurnClass {
            triggers: BurnClass::new([trigger]),
            hide_until_floor: false,
        };
        let sent = send(&keys, header, &text_body("once"), &[]);
        let make = || validate(open(&keys, &sent).unwrap());

        let validated = make();
        assert!(validated.requires_dispatch_record());
        let gates = GatesPassed::attest(&validated, WakeLevel::Normal);
        assert_eq!(
            DispatchableMessage::new(validated, gates, None, None).unwrap_err(),
            ProtoError::Invalid("dispatch-attempted is not recorded"),
            "{trigger:?} without its record"
        );

        // A record of another message is no record of this one.
        let validated = make();
        let gates = GatesPassed::attest(&validated, WakeLevel::Normal);
        let other = validate(
            open(
                &keys,
                &send(
                    &keys,
                    self::header(Kind::Text, OpClass::Inform),
                    &text_body("another"),
                    &[],
                ),
            )
            .unwrap(),
        );
        assert_eq!(
            DispatchableMessage::new(
                validated,
                gates,
                None,
                Some(DispatchRecorded::attest(&other))
            )
            .unwrap_err(),
            ProtoError::EvidenceMismatch
        );

        // With the record the message is dispatchable at the gates' level, inbox entry or not.
        for level in [WakeLevel::None, WakeLevel::Normal] {
            let validated = make();
            let gates = GatesPassed::attest(&validated, level);
            let recorded = DispatchRecorded::attest(&validated);
            let dispatchable =
                DispatchableMessage::new(validated, gates, None, Some(recorded)).unwrap();
            assert!(dispatchable.requires_dispatch_record());
            assert_eq!(dispatchable.level(), level.min(WakeLevel::Normal));
            assert!(matches!(
                dispatchable.payload(),
                DispatchPayload::Content(Payload::Text(_))
            ));
        }
    }

    // A message without such a trigger needs no record, and a spare one does no harm.
    let sent = send(
        &keys,
        header(Kind::Text, OpClass::Inform),
        &text_body("plain"),
        &[],
    );
    let validated = validate(open(&keys, &sent).unwrap());
    assert!(!validated.requires_dispatch_record());
    let gates = GatesPassed::attest(&validated, WakeLevel::Normal);
    let recorded = DispatchRecorded::attest(&validated);
    assert!(DispatchableMessage::new(validated, gates, None, Some(recorded)).is_ok());
}

/// Its holder takes the excerpt out of a stored reply when the quoted message burns. That copy
/// opens the author's commitment no more, and only the holder's own storage may say so.
#[test]
fn a_copy_without_its_burned_excerpt_opens_only_as_a_redacted_one() {
    let keys = keys();
    let mut sent = send(
        &keys,
        header(Kind::Text, OpClass::Inform),
        &full_body(),
        &[1024],
    );
    let open_redacted = |sent: &Sent| {
        UnvalidatedMessage::from(sent.deliver.clone()).open_redacted(
            &keys.broker.verifying_key(),
            &keys.device.verifying_key(),
            &sent.aad,
            &sent.plaintext,
        )
    };
    assert!(open_redacted(&sent).is_err(), "it still quotes");
    let mut body = full_body();
    assert!(body.quote.take().is_some());
    sent.plaintext = body.to_plaintext(&[1024]).unwrap().1;
    let error = open(&keys, &sent).unwrap_err();
    assert_eq!(error, ProtoError::HeaderMismatch("content_commitment"));
    let opened = open_redacted(&sent).unwrap();
    assert!(validate(opened).body().quote.is_none());
    sent.aad.push(0);
    assert!(open_redacted(&sent).is_err(), "everything else is checked");
}

#[test]
fn attachment_deadline_is_committed_and_key_erasure_is_local_only() {
    let keys = keys();
    let mut body = full_body();
    body.attachments[0].expires_at = Some(at(5000));
    let mut timed_header = header(Kind::Text, OpClass::Inform);
    timed_header.retention_class = timed_header
        .retention_class
        .with_attachment_deadline(body.attachment_deadline());
    let mut sent = send(&keys, timed_header, &body, &[4096]);
    let local = |sent: &Sent| {
        UnvalidatedMessage::from(sent.deliver.clone()).open_after_attachment_erasure(
            &keys.broker.verifying_key(),
            &keys.device.verifying_key(),
            &sent.aad,
            &sent.plaintext,
        )
    };
    assert_eq!(
        open(&keys, &sent).unwrap().body().attachments[0].expires_at,
        Some(at(5000))
    );
    assert!(local(&sent).is_err());
    body.attachments[0].expires_at = Some(at(6000));
    sent.plaintext = body.to_plaintext(&[4096]).unwrap().1;
    assert_eq!(
        open(&keys, &sent).unwrap_err(),
        ProtoError::HeaderMismatch("content_commitment")
    );
    body.attachments[0].expires_at = Some(at(5000));
    body.attachments[0].sealed.key = rtk_crypto::AttachmentKey::from_bytes([0; 32]);
    sent.plaintext = body.to_plaintext(&[4096]).unwrap().1;
    assert_eq!(
        open(&keys, &sent).unwrap_err(),
        ProtoError::HeaderMismatch("content_commitment")
    );
    let opened = local(&sent).unwrap();
    assert!(opened.body().attachments[0].erased());
    assert!(opened.body().quote.is_some());
    assert_eq!(opened.body().payload, body.payload);
}
