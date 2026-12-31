mod common;
use common::*;
use rtk_retention::{Error, copy::*, limits::*, policy::*};
use rtk_types::{BurnClass, BurnTrigger::*, DurationMs, Generation, HasOutcome, Outcome, defaults};

#[test]
fn endpoint_clock_behind_sequencer_does_not_refuse_live_delivery() {
    let mut copy = RecipientCopy::new(reference(1), principal(1), time(1000));
    assert!(
        copy.deliver(
            &envelope(0, Some(1)),
            &class([]),
            time(999),
            TriggerFacts::default(),
        )
        .unwrap()
        .refusal
        .is_none()
    );
    assert_eq!(copy.state(), CopyState::Delivered);
}

#[test]
fn envelope_defaults_prohibited_infinite_ceiling_and_default_trigger() {
    let e = Envelope::new(DurationMs::ZERO, Ceiling::Default, true, Generation(1)).unwrap();
    assert_eq!(e.retention.ceiling(), Some(defaults::BURN_CEILING));
    assert_eq!(
        Envelope::new(
            DurationMs::from_days(91),
            Ceiling::Default,
            true,
            Generation(1),
        )
        .unwrap_err()
        .outcome(),
        Outcome::BurnConflictsRetentionFloor
    );
    assert_eq!(
        e.legal_hold(DurationMs::from_days(91))
            .unwrap()
            .retention
            .ceiling(),
        Some(DurationMs::from_days(91))
    );
    assert_eq!(
        default_ceiling(DurationMs::from_days(12), DurationMs::from_days(12)).unwrap(),
        DurationMs::from_days(12)
    );
    assert_eq!(
        Envelope::new(DurationMs::ZERO, Ceiling::Default, false, Generation(1))
            .unwrap()
            .retention
            .ceiling(),
        None
    );
    assert!(
        Envelope::new(
            DurationMs::from_days(30),
            Ceiling::Finite(DurationMs::from_days(7)),
            true,
            Generation(1)
        )
        .is_err()
    );
    for trigger in [AfterAck, OnOperationalClose, OnDisputeClose] {
        assert_eq!(
            envelope(0, None)
                .validate_allowed(&BurnClass::new([trigger]))
                .unwrap_err()
                .outcome()
                .to_string(),
            "prohibited-combination:PC-11"
        );
    }
    assert!(
        e.validate_default(
            &class([AfterDuration {
                after: DurationMs::from_days(91)
            }]),
            time(0)
        )
        .is_err()
    );
    assert!(check_send(&e, &class([AfterNReads { n: 0 }]), time(0)).is_err());
}

#[test]
fn five_policy_levels_and_later_tightening_preserve_restrictions() {
    let space = class([AfterDuration {
        after: DurationMs::from_days(20),
    }]);
    let thread = class([AfterDuration {
        after: DurationMs::from_days(10),
    }]);
    let message = class([AfterDuration {
        after: DurationMs::from_days(7),
    }]);
    let copy = class([ViewOnce]);
    let attachment = class([AfterDuration {
        after: DurationMs::from_days(2),
    }]);
    let resolved = resolve_policy(&space, Some(&thread), &message, &copy, &attachment);
    assert!(
        !resolved
            .message
            .triggers
            .triggers()
            .contains(&space.triggers.triggers()[0])
    );
    assert!(resolved.recipient_copy.is_per_principal());
    assert!(
        resolved
            .attachment
            .triggers
            .triggers()
            .contains(&AfterDuration {
                after: DurationMs::from_days(2)
            })
    );
    let tightened = tighten(&message, &attachment);
    let loosened = tighten(&tightened, &space);
    assert_eq!(
        evaluate(
            &envelope(0, Some(90)),
            &loosened,
            time(0),
            day(2),
            TriggerFacts::default(),
            None
        )
        .unwrap(),
        BurnDecision::Delete(BurnCause::Trigger(AfterDuration {
            after: DurationMs::from_days(2)
        }))
    );
}

#[test]
fn floor_conflicts_hide_until_floor_legal_hold_and_content_audit() {
    let e = envelope(7, Some(30));
    for trigger in [
        ViewOnce,
        AfterNReads { n: 2 },
        AfterAck,
        OnOperationalClose,
        OnDisputeClose,
        OnSpaceClose,
    ] {
        let mut c = class([trigger]);
        assert_eq!(
            check_send(&e, &c, time(0)).unwrap_err().outcome(),
            Outcome::BurnConflictsRetentionFloor
        );
        c.hide_until_floor = true;
        check_send(&e, &c, time(0)).unwrap();
    }
    let mut time_class = class([AfterDuration {
        after: DurationMs::from_days(1),
    }]);
    time_class.hide_until_floor = true;
    assert_eq!(
        check_send(&e, &time_class, time(0)).unwrap_err().outcome(),
        Outcome::BurnConflictsRetentionFloor
    );
    let mut c = class([ViewOnce]);
    c.hide_until_floor = true;
    let mut copy = RecipientCopy::new(reference(1), principal(1), time(0));
    assert!(
        copy.deliver(&e, &c, time(0), TriggerFacts::default())
            .unwrap()
            .refusal
            .is_none()
    );
    let facts = read_facts(1);
    assert_eq!(
        copy.evaluate(&e, &c, day(1), facts).unwrap().state,
        CopyState::Hidden
    );
    let held = e.legal_hold(DurationMs::from_days(60)).unwrap();
    assert_eq!(held.generation, Generation(2));
    assert_eq!(held.retention.ceiling(), Some(DurationMs::from_days(60)));
    assert_eq!(
        copy.evaluate(&held, &c, day(7), TriggerFacts::default())
            .unwrap()
            .state,
        CopyState::Hidden
    );
    assert_eq!(
        copy.evaluate(&held, &c, day(60), TriggerFacts::default())
            .unwrap()
            .state,
        CopyState::Burned
    );
    assert_eq!(
        copy.evaluate(
            &held.legal_hold(DurationMs::from_days(70)).unwrap(),
            &c,
            day(61),
            TriggerFacts::default()
        )
        .unwrap()
        .state,
        CopyState::Burned
    );
    let disclosure = RetentionDisclosure {
        envelope: held,
        auditor: Some(principal(1)),
        compact_tombstones: false,
        force_mls_update_after_burn: true,
        reporting_enabled: true,
    };
    let members = std::collections::BTreeSet::from([principal(1)]);
    disclosure.validate_content_audit(&members).unwrap();
    assert!(
        disclosure
            .validate_content_audit(&Default::default())
            .is_err()
    );
    let without_floor = RetentionDisclosure {
        envelope: envelope(0, Some(90)),
        ..disclosure
    };
    assert!(without_floor.validate_content_audit(&members).is_err());
}

#[test]
fn every_trigger_scope_and_ceiling_precedence() {
    let e = envelope(0, Some(90));
    let cases = [
        (ViewOnce, read_facts(1)),
        (AfterNReads { n: 3 }, read_facts(3)),
        (AtTime { at: day(1) }, TriggerFacts::default()),
        (
            AfterDuration {
                after: DurationMs::from_days(1),
            },
            TriggerFacts::default(),
        ),
        (AfterAck, event_facts(AfterAck)),
        (OnOperationalClose, event_facts(OnOperationalClose)),
        (OnDisputeClose, event_facts(OnDisputeClose)),
        (OnSpaceClose, event_facts(OnSpaceClose)),
    ];
    for (trigger, facts) in cases {
        let c = class([trigger]);
        assert_eq!(
            evaluate(&e, &c, time(0), day(1), facts, None).unwrap(),
            BurnDecision::Delete(BurnCause::Trigger(trigger))
        );
        assert_eq!(
            BurnCause::Trigger(trigger).scope(),
            if trigger.is_per_principal() {
                BurnScope::RecipientLocal
            } else {
                BurnScope::Global
            }
        );
        assert_eq!(
            evaluate(&e, &c, time(0), day(90), facts, None).unwrap(),
            BurnDecision::Delete(BurnCause::Ceiling)
        );
    }
    let no_triggers = class([]);
    for (facts, cause) in [
        (secret_facts(), BurnCause::SecretExpiry),
        (explicit_facts(false), BurnCause::Explicit),
        (explicit_facts(true), BurnCause::OwnCopy),
    ] {
        assert_eq!(
            evaluate(&e, &no_triggers, time(0), day(1), facts, None).unwrap(),
            BurnDecision::Delete(cause)
        );
    }
    assert_eq!(BurnCause::OwnCopy.scope(), BurnScope::RecipientLocal);
    assert_eq!(
        evaluate(
            &envelope(7, Some(90)),
            &no_triggers,
            time(0),
            day(1),
            explicit_facts(false),
            None
        )
        .unwrap_err()
        .outcome(),
        Outcome::BurnConflictsRetentionFloor
    );
}

#[test]
fn acceptance_deadline_46_days_and_cancelled_evidence_window() {
    let e = envelope(0, Some(90));
    let c = class([OnDisputeClose]);
    AcceptanceContract::evidence(day(46), rtk_types::ClosingWindows::default())
        .check(&e, &c, time(0))
        .unwrap();
    assert_eq!(
        AcceptanceContract::evidence(day(47), rtk_types::ClosingWindows::default())
            .check(&e, &c, time(0))
            .unwrap_err()
            .outcome(),
        Outcome::BurnConflictsAcceptanceContract
    );
    for trigger in [
        ViewOnce,
        AfterAck,
        OnOperationalClose,
        OnSpaceClose,
        AtTime { at: day(89) },
    ] {
        assert_eq!(
            AcceptanceContract::evidence(day(46), rtk_types::ClosingWindows::default())
                .check(&e, &class([trigger]), time(0))
                .unwrap_err()
                .outcome(),
            Outcome::BurnConflictsAcceptanceContract
        );
    }
    assert_eq!(
        dispute_window_end(
            day(2),
            None,
            defaults::ACCEPTANCE_DEADLINE,
            defaults::DISPUTE_WINDOW
        )
        .unwrap(),
        day(46)
    );
    assert_eq!(
        dispute_window_end(
            day(2),
            Some(day(3)),
            defaults::ACCEPTANCE_DEADLINE,
            defaults::DISPUTE_WINDOW
        )
        .unwrap(),
        day(33)
    );
    let cancelled = event_facts(OnOperationalClose);
    assert_eq!(
        evaluate(&e, &c, time(0), day(2), cancelled, None).unwrap(),
        BurnDecision::Keep
    );
    assert!(matches!(
        evaluate(
            &e,
            &class([OnOperationalClose]),
            time(0),
            day(2),
            cancelled,
            None
        )
        .unwrap(),
        BurnDecision::Delete(_)
    ));
}

#[test]
fn sequencer_ordering_expiry_outcomes_and_no_retry_or_resurrection() {
    let e = envelope(0, Some(1));
    let c = class([AfterAck]);
    for delivered in [false, true] {
        let mut copy = RecipientCopy::new(reference(1), principal(1), time(0));
        if delivered {
            assert!(
                copy.deliver(&e, &c, time(0), TriggerFacts::default())
                    .unwrap()
                    .refusal
                    .is_none()
            );
        }
        let result = copy
            .evaluate(&e, &c, day(1), TriggerFacts::default())
            .unwrap();
        assert_eq!(
            result.state,
            if delivered {
                CopyState::Burned
            } else {
                CopyState::BurnedBeforeDelivery
            }
        );
        assert_eq!(
            result.sender_outcome,
            Some(if delivered {
                Outcome::ExpiredUnacknowledged
            } else {
                Outcome::ExpiredUndelivered
            })
        );
        assert!(result.stop_retries);
        assert_eq!(
            copy.deliver(&e, &c, day(1), TriggerFacts::default())
                .unwrap()
                .refusal,
            Some(Outcome::BurnedBeforeDelivery)
        );
        assert_eq!(
            copy.dispatch(&e, &c, day(1), TriggerFacts::default(), None)
                .unwrap()
                .refusal,
            Some(Outcome::BurnedBeforeDelivery)
        );
    }
    let mut acknowledged = RecipientCopy::new(reference(1), principal(1), time(0));
    assert!(
        acknowledged
            .deliver(&e, &c, time(0), TriggerFacts::default())
            .unwrap()
            .refusal
            .is_none()
    );
    ack_copy(&mut acknowledged).unwrap();
    assert_eq!(
        acknowledged
            .evaluate(&e, &c, day(1), TriggerFacts::default())
            .unwrap()
            .sender_outcome,
        None
    );
    let mut offline = RecipientCopy::new(reference(1), principal(1), time(0));
    let decision = offline
        .deliver(&e, &c, day(2), TriggerFacts::default())
        .unwrap();
    assert_eq!(decision.refusal, Some(Outcome::BurnedBeforeDelivery));
    assert_eq!(decision.sender_outcome, Some(Outcome::ExpiredUndelivered));
    assert_eq!(decision.burn, BurnDecision::Delete(BurnCause::Ceiling));
    assert_eq!(offline.state(), CopyState::BurnedBeforeDelivery);
}

#[test]
fn view_once_multiple_devices_and_crash_consumes_attempt() {
    let mut reads = ReadClaims::new(reference(1), principal(1), &class([ViewOnce])).unwrap();
    reads.claim(device(1)).unwrap();
    assert!(reads.claim(device(2)).is_err());
    assert!(attempt(&mut reads, device(2)).is_err());
    let permit = attempt(&mut reads, device(1)).unwrap();
    assert_eq!(permit.ordinal(), 1);
    // Save the actual public state, simulate restart after durable attempt before the call.
    let bytes = rtk_codec::to_vec(&reads).unwrap();
    let mut recovered: ReadClaims = rtk_codec::from_slice(&bytes).unwrap();
    assert_eq!(
        recovered.recover_unconfirmed(),
        Some(Outcome::ViewConsumedUnconfirmed)
    );
    assert!(recovered.claim(device(1)).is_err());
    assert!(recovered.claim(device(2)).is_err());
    assert!(attempt(&mut recovered, device(1)).is_err());
    assert!(recovered.consumed());
}

#[test]
fn after_n_reads_counts_attempts_and_does_not_replay_crashed_ordinal() {
    let mut reads =
        ReadClaims::new(reference(1), principal(1), &class([AfterNReads { n: 3 }])).unwrap();
    reads.claim(device(1)).unwrap();
    reads.abandon_unattempted(device(1)).unwrap();
    for ordinal in 1..=3 {
        reads.claim(device(2)).unwrap();
        assert_eq!(attempt(&mut reads, device(2)).unwrap().ordinal(), ordinal);
        assert!(attempt(&mut reads, device(2)).is_err());
        if ordinal == 2 {
            assert_eq!(
                reads.recover_unconfirmed(),
                Some(Outcome::ViewConsumedUnconfirmed)
            );
        } else {
            assert_eq!(ack_reads(&mut reads, device(2)).unwrap(), ordinal == 3);
        }
    }
    assert!(reads.claim(device(1)).is_err());
}

#[test]
fn erasure_requires_epoch_advance_and_all_five_local_key_categories() {
    let e = envelope(0, Some(1));
    let c = class([]);
    for delivered in [false, true] {
        let mut copy = RecipientCopy::new(reference(1), principal(1), time(0));
        assert!(copy.erase(&[], 1, 2).is_err());
        if delivered {
            assert!(
                copy.deliver(&e, &c, time(0), TriggerFacts::default())
                    .unwrap()
                    .refusal
                    .is_none()
            );
        }
        assert!(
            copy.evaluate(&e, &c, day(1), TriggerFacts::default())
                .unwrap()
                .refusal
                .is_none()
        );
        assert!(!copy.erase(&[], 1, 1).unwrap());
        for key in [
            KeyCopy::Message,
            KeyCopy::PastEpoch,
            KeyCopy::ArchiveWrapping,
            KeyCopy::Backup,
            KeyCopy::Custodian,
        ] {
            assert!(!copy.erase(&[key], 1, 2).unwrap());
        }
        assert!(copy.erase(&[], 1, 2).unwrap());
        assert_eq!(
            copy.state(),
            if delivered {
                CopyState::Erased
            } else {
                CopyState::BurnedBeforeDeliveryErased
            }
        );
    }
}

#[test]
fn labels_limits_and_checked_overflow_are_honest() {
    assert_eq!(
        BurnProvision::ALL.map(BurnProvision::label),
        [
            "enforced within compliant software; advisory against hostile parties",
            "advisory",
            "enforced-conditional"
        ]
    );
    assert_eq!(BURN_LIMITS.len(), 12);
    assert!(WITHHOLDING_LIMIT.contains("indistinguishable"));
    assert!(CHAIN_LIMIT.contains("does not show deletion"));
    let now = time(u64::MAX);
    assert!(matches!(
        check_send(&envelope(0, Some(1)), &class([]), now),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn view_once_cannot_dispatch_without_a_durable_read_permit() {
    let e = envelope(0, Some(90));
    let c = class([ViewOnce]);
    let mut copy = RecipientCopy::new(reference(1), principal(1), time(0));
    assert!(
        copy.deliver(&e, &c, time(0), TriggerFacts::default())
            .unwrap()
            .refusal
            .is_none()
    );
    assert_eq!(
        copy.dispatch(&e, &c, time(0), TriggerFacts::default(), None)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
}

#[test]
fn dispatch_permits_bind_message_principal_and_count_at_the_public_boundary() {
    let e = envelope(0, Some(90));
    let c = class([ViewOnce]);
    let mut copy = RecipientCopy::new(reference(1), principal(1), time(0));
    assert!(
        copy.deliver(&e, &c, time(0), TriggerFacts::default())
            .unwrap()
            .refusal
            .is_none()
    );
    for (message, recipient) in [(reference(2), principal(1)), (reference(1), principal(2))] {
        let mut wrong = ReadClaims::new(message, recipient, &c).unwrap();
        wrong.claim(device(1)).unwrap();
        assert_eq!(
            copy.dispatch(
                &e,
                &c,
                time(0),
                TriggerFacts::default(),
                Some(attempt(&mut wrong, device(1)).unwrap())
            )
            .unwrap_err()
            .outcome(),
            Outcome::PolicyDenied
        );
    }
    let mut reads = ReadClaims::new(reference(1), principal(1), &c).unwrap();
    reads.claim(device(1)).unwrap();
    let permit = attempt(&mut reads, device(1)).unwrap();
    assert!(
        copy.dispatch(&e, &c, time(0), reads.facts(), Some(permit))
            .unwrap()
            .refusal
            .is_none()
    );
    assert_eq!(copy.state(), CopyState::Dispatched);
    ack_reads(&mut reads, device(1)).unwrap();
    ack_copy(&mut copy).unwrap();
    let decision = copy.evaluate(&e, &c, time(1), reads.facts()).unwrap();
    assert_eq!(decision.state, CopyState::Burned);
}

#[test]
fn effective_message_retention_distinguishes_default_ceiling_from_stricter_class() {
    let original = envelope(0, Some(90));
    let mut h = header([]);
    let held = original.legal_hold(DurationMs::from_days(100)).unwrap();
    assert_eq!(
        effective_envelope(&held, &original, &h)
            .unwrap()
            .retention
            .ceiling(),
        Some(DurationMs::from_days(100))
    );
    h.retention_class =
        rtk_types::RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(2))).unwrap();
    let effective = effective_envelope(&original, &original, &h).unwrap();
    assert_eq!(
        effective.retention.ceiling(),
        Some(DurationMs::from_days(2))
    );
    let mut copy = RecipientCopy::new(reference(1), principal(1), time(0));
    assert_eq!(
        copy.evaluate(&effective, &h.burn_class, day(2), TriggerFacts::default())
            .unwrap()
            .sender_outcome,
        Some(Outcome::ExpiredUndelivered)
    );
    assert_eq!(
        next_deadline(&effective, &h.burn_class, time(0), None, None).unwrap(),
        Some(day(2))
    );
    assert_eq!(
        check_secret_expiry(&envelope(7, Some(90)), time(0), day(1))
            .unwrap_err()
            .outcome(),
        Outcome::BurnConflictsRetentionFloor
    );
    assert_eq!(
        next_deadline(
            &envelope(7, Some(90)),
            &class([AtTime { at: day(1) }]),
            time(0),
            None,
            None
        )
        .unwrap(),
        Some(day(7))
    );
    h.policy_generation = Generation(99);
    assert_eq!(
        effective_envelope(&original, &original, &h)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
}

#[test]
fn a_recorded_final_read_permit_can_dispatch_before_its_copy_is_burned() {
    let e = envelope(0, Some(90));
    let c = class([ViewOnce]);
    let mut copy = RecipientCopy::new(reference(1), principal(1), time(0));
    assert!(
        copy.deliver(&e, &c, time(0), TriggerFacts::default())
            .unwrap()
            .refusal
            .is_none()
    );
    let mut reads = ReadClaims::new(reference(1), principal(1), &c).unwrap();
    reads.claim(device(1)).unwrap();
    let permit = attempt(&mut reads, device(1)).unwrap();
    assert!(
        copy.dispatch(&e, &c, time(0), reads.facts(), Some(permit),)
            .unwrap()
            .refusal
            .is_none()
    );
    assert_eq!(copy.state(), CopyState::Dispatched);
    assert_eq!(
        reads.recover_unconfirmed(),
        Some(Outcome::ViewConsumedUnconfirmed)
    );
    assert_eq!(
        copy.evaluate(&e, &c, time(0), reads.facts()).unwrap().state,
        CopyState::Burned
    );
}

#[test]
fn delivery_and_dispatch_return_the_first_burn_and_sender_outcome() {
    for dispatch in [false, true] {
        for timed in [false, true] {
            let mut copy = RecipientCopy::new(reference(1), principal(1), time(0));
            let e = envelope(0, Some(if timed { 90 } else { 1 }));
            let c = if timed {
                class([AtTime { at: day(1) }])
            } else {
                class([])
            };
            if dispatch {
                assert!(
                    copy.deliver(&e, &c, time(0), TriggerFacts::default())
                        .unwrap()
                        .refusal
                        .is_none()
                );
            }
            let decision = if dispatch {
                copy.dispatch(&e, &c, day(1), TriggerFacts::default(), None)
            } else {
                copy.deliver(&e, &c, day(1), TriggerFacts::default())
            }
            .unwrap();
            assert_eq!(decision.refusal, Some(Outcome::BurnedBeforeDelivery));
            assert_eq!(
                decision.burn,
                BurnDecision::Delete(if timed {
                    BurnCause::Trigger(AtTime { at: day(1) })
                } else {
                    BurnCause::Ceiling
                })
            );
            assert_eq!(
                decision.sender_outcome,
                if timed {
                    None
                } else {
                    Some(if dispatch {
                        Outcome::ExpiredUnacknowledged
                    } else {
                        Outcome::ExpiredUndelivered
                    })
                }
            );
            assert!(decision.stop_retries);
            assert_eq!(
                copy.evaluate(&e, &c, day(1), TriggerFacts::default())
                    .unwrap()
                    .burn,
                BurnDecision::Keep
            );
        }
    }
}

#[test]
fn exhausted_read_claim_reports_target_burned() {
    let mut reads = ReadClaims::new(reference(1), principal(1), &class([ViewOnce])).unwrap();
    reads.claim(device(1)).unwrap();
    let _permit = attempt(&mut reads, device(1)).unwrap();
    ack_reads(&mut reads, device(1)).unwrap();
    assert_eq!(
        reads.claim(device(2)).unwrap_err().outcome(),
        Outcome::TargetBurned
    );
}

#[test]
fn broker_can_release_a_dead_devices_claim_only_before_an_attempt() {
    let mut reads = ReadClaims::new(reference(1), principal(1), &class([ViewOnce])).unwrap();
    reads.claim(device(1)).unwrap();
    reads.release_unattempted().unwrap();
    reads.claim(device(2)).unwrap();
    let _permit = attempt(&mut reads, device(2)).unwrap();
    assert_eq!(
        reads.release_unattempted().unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        reads.recover_unconfirmed(),
        Some(Outcome::ViewConsumedUnconfirmed)
    );
    reads.release_unattempted().unwrap();
    assert_eq!(
        reads.claim(device(1)).unwrap_err().outcome(),
        Outcome::TargetBurned
    );
}

#[test]
fn reads_require_signed_bound_receipts_and_reject_a_replayed_attempt() {
    use rtk_proto::{Issuer, Receipt, ReceiptKind, ReceiptSubject, Signed};
    let f = Fixture::new([AfterNReads { n: 2 }]);
    let target = f.annotation.statement.message_ref();
    let mut reads = ReadClaims::new(target, principal(2), &f.header.statement.burn_class).unwrap();
    reads.claim(device(2)).unwrap();
    let valid = f.receipt(ReceiptKind::DispatchAttempted, time(1));
    let mut forged = valid.clone();
    forged.statement = Receipt::new(
        ReceiptKind::DispatchAttempted,
        ReceiptSubject::Message(reference(9)),
        Issuer::Device(device(2)),
        time(1),
    )
    .unwrap();
    assert_eq!(
        reads
            .record_attempt(&forged, &f.devices)
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    let wrong_target = Signed::sign(forged.statement.clone(), &f.recipient).unwrap();
    assert_eq!(
        reads
            .record_attempt(&wrong_target, &f.devices)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let mut wrong_principal = f.devices.clone();
    wrong_principal.get_mut(&device(2)).unwrap().principal = principal(3);
    assert_eq!(
        reads
            .record_attempt(&valid, &wrong_principal)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(reads.attempts(), 0);
    let _permit = reads.record_attempt(&valid, &f.devices).unwrap();
    reads
        .acknowledge(
            &f.receipt(ReceiptKind::AcknowledgedByAgent, time(2)),
            &f.devices,
        )
        .unwrap();
    reads.claim(device(2)).unwrap();
    assert_eq!(
        reads
            .record_attempt(&valid, &f.devices)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(reads.attempts(), 1);
}

#[test]
fn recovered_read_state_invalidates_a_precrash_dispatch_permit() {
    let e = envelope(0, Some(90));
    let c = class([ViewOnce]);
    let mut copy = RecipientCopy::new(reference(1), principal(1), time(0));
    assert!(
        copy.deliver(&e, &c, time(0), TriggerFacts::default())
            .unwrap()
            .refusal
            .is_none()
    );
    let mut reads = ReadClaims::new(reference(1), principal(1), &c).unwrap();
    reads.claim(device(1)).unwrap();
    let permit = attempt(&mut reads, device(1)).unwrap();
    reads.recover_unconfirmed();
    let decision = copy
        .dispatch(&e, &c, time(0), reads.facts(), Some(permit))
        .unwrap();
    assert_eq!(decision.refusal, Some(Outcome::BurnedBeforeDelivery));
    assert_eq!(copy.state(), CopyState::Burned);
}

#[test]
fn local_consumption_does_not_swallow_a_later_global_burn() {
    let e = envelope(0, Some(90));
    let c = class([ViewOnce, AtTime { at: day(1) }]);
    let mut copy = RecipientCopy::new(reference(1), principal(1), time(0));
    assert!(
        copy.deliver(&e, &c, time(0), TriggerFacts::default())
            .unwrap()
            .refusal
            .is_none()
    );
    assert_eq!(
        copy.evaluate(&e, &c, time(1), read_facts(1)).unwrap().burn,
        BurnDecision::Delete(BurnCause::Trigger(ViewOnce))
    );
    assert_eq!(
        copy.evaluate(&e, &c, day(1), TriggerFacts::default())
            .unwrap()
            .burn,
        BurnDecision::Delete(BurnCause::Trigger(AtTime { at: day(1) }))
    );
}

#[test]
fn ceiling_does_not_wait_for_obsolete_trigger_evidence_to_refresh() {
    let mut f = Fixture::new([AfterAck]);
    f.receipts
        .push(f.receipt(rtk_proto::ReceiptKind::AcknowledgedByAgent, time(1)));
    let authorization = rtk_proto::BurnAuthorization::AcknowledgmentBased {
        acknowledgments: vec![rtk_retention::integrity::receipt_digest(&f.receipts[0]).unwrap()],
    };
    let old_facts = rtk_retention::integrity::verify_trigger_authorization(
        &f.header,
        &authorization,
        &f.context(),
        time(1),
    )
    .unwrap();
    let current = f.envelope.legal_hold(DurationMs::from_days(1)).unwrap();
    let mut copy = RecipientCopy::new(f.annotation.statement.message_ref(), principal(2), time(0));
    let decision = copy
        .deliver(&current, &f.header.statement.burn_class, day(90), old_facts)
        .unwrap();
    assert_eq!(decision.burn, BurnDecision::Delete(BurnCause::Ceiling));
    assert_eq!(decision.sender_outcome, Some(Outcome::ExpiredUndelivered));
    assert_eq!(decision.refusal, Some(Outcome::BurnedBeforeDelivery));
}

#[test]
fn burn_limits_distinguish_acquired_boxes_from_handles_and_gateway_access() {
    use rtk_proto::DisclosurePath::*;
    use rtk_types::{Kind, LinkLevel::*};
    let ordinary = applicable(&Kind::Text, false, &[Link(L0), Link(L3), Snapshot]);
    assert_eq!(ordinary.len(), 6);
    for word in [
        "Model providers",
        "screenshots",
        "compromised",
        "host that copied",
        "Broker backups",
        "search indexes",
    ] {
        assert!(ordinary.iter().any(|line| line.contains(word)), "{word}");
    }
    let paths = [
        Link(L2),
        Webhook,
        Webhook,
        Bridge("mirror".into()),
        Notify("reply".into()),
        Backup,
        Archive,
    ];
    let all = applicable(&Kind::Secret, true, &paths);
    assert_eq!(all.len(), 12);
    assert!(BURN_LIMITS.iter().all(|limit| all.contains(limit)));
    for (path, phrase) in [
        (Link(L1), "Acquisition"),
        (Link(L2), "Acquisition"),
        (Notify("reply".into()), "notices"),
        (Webhook, "in flight"),
        (Archive, "archive copies"),
    ] {
        let limits = applicable(&Kind::Text, false, &[path]);
        assert_eq!(limits.len(), 7);
        assert!(limits.iter().any(|line| line.contains(phrase)), "{phrase}");
    }
}

#[test]
fn a_lower_ceiling_caps_the_signed_floor_and_deadline() {
    let seconds = DurationMs::from_secs;
    let original = Envelope::new(
        DurationMs::ZERO,
        Ceiling::Finite(seconds(120)),
        true,
        Generation(1),
    )
    .unwrap();
    let current = Envelope::new(
        DurationMs::ZERO,
        Ceiling::Finite(seconds(60)),
        true,
        Generation(2),
    )
    .unwrap();
    let mut h = header([]);
    h.retention_class = rtk_types::RetentionClass::new(seconds(80), Some(seconds(120))).unwrap();
    let effective = effective_envelope(&current, &original, &h).unwrap();
    assert_eq!(effective.retention.floor(), seconds(60));
    assert_eq!(effective.retention.ceiling(), Some(seconds(60)));
    assert_eq!(
        next_deadline(&effective, &h.burn_class, time(0), None, None).unwrap(),
        Some(time(0).saturating_add(seconds(60)))
    );
}
