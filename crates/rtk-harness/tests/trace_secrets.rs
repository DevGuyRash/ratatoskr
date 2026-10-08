use proptest::prelude::*;
use rtk_crypto::{EffectKey, KeyClass, SeededRng, SigningKey};
use rtk_env::TraceRecord;
use rtk_harness::{Error, TraceFailure, check_trace, secrets::*, trace::*};
use rtk_proto::*;
use rtk_types::*;
fn d(n: u8) -> DeviceId {
    DeviceId::from_bytes([n; 16])
}
fn effect_trace() -> (Vec<TraceRecord>, ReplaySecrets) {
    let effect = EffectId::from_bytes([1; 32]);
    let request = RequestId::from_bytes([1; 16]);
    let key = EffectKey::from_bytes([2; 32]);
    let signer = SigningKey::generate(&mut SeededRng::from_u64(1), KeyClass::Device);
    let args = (false, SecretHandleId::from_bytes([4; 16]));
    let target = "https://acme.invalid/use".to_owned();
    let binding = Binding {
        device: d(1),
        key: signer.verifying_key(),
    };
    let event = AttemptEvent::new(
        Signed::sign(
            AttemptRecord {
                attempt_id: AttemptId::from_bytes([5; 16]),
                effect_id: effect,
                request_id: request,
                claim_generation: Generation(1),
                effect_class: EffectClass::E3,
                executor: d(1),
                time: Timestamp::UNIX_EPOCH,
                disclosure_ref: None,
                args_commitment: ArgsCommitment(
                    rtk_crypto::args_commitment(&key, "use", &args, &target, &effect).unwrap(),
                ),
            },
            &signer,
        )
        .unwrap(),
        None,
        Default::default(),
    )
    .unwrap();
    let checks = Checks::allowed(
        rtk_delivery::Claim {
            request_id: request,
            holder: d(1),
            claim_generation: Generation(1),
            lease_expires_at: Timestamp::from_millis(1000),
        },
        Timestamp::from_millis(1000),
    );
    let mut secrets = ReplaySecrets::new();
    secrets
        .insert_effect(effect, key, "use".into(), args, target)
        .unwrap();
    let mut driver = TraceDriver::new();
    driver
        .apply(
            Input::Effect {
                effect,
                input: Box::new(EffectInput::Init {
                    request,
                    contract: Contract::rehearsal(EffectClass::E3, E3Stance::AtMostOnce),
                }),
            },
            Timestamp::UNIX_EPOCH,
            &secrets,
        )
        .unwrap();
    let Decision::Event(prepared) = driver
        .apply(
            Input::Effect {
                effect,
                input: Box::new(EffectInput::Prepare {
                    event,
                    binding,
                    checks: checks.clone(),
                }),
            },
            Timestamp::UNIX_EPOCH,
            &secrets,
        )
        .unwrap()
    else {
        panic!("attempt")
    };
    // A real driver supplies the durable journal acknowledgement. Unavailable cannot enable a call.
    let Decision::Refused(Outcome::JournalUnavailable) = driver
        .apply(
            Input::Effect {
                effect,
                input: Box::new(EffectInput::Journal {
                    dedup: prepared.dedup_key().unwrap(),
                    refusal: Some(Outcome::JournalUnavailable),
                }),
            },
            Timestamp::UNIX_EPOCH,
            &secrets,
        )
        .unwrap()
    else {
        panic!("unavailable")
    };
    assert!(matches!(
        driver
            .apply(
                Input::Effect {
                    effect,
                    input: Box::new(EffectInput::Start {
                        checks: checks.clone()
                    })
                },
                Timestamp::UNIX_EPOCH,
                &secrets
            )
            .unwrap(),
        Decision::Refused(Outcome::OutcomeUnknown { .. })
    ));
    driver
        .apply(
            Input::Effect {
                effect,
                input: Box::new(EffectInput::Journal {
                    dedup: prepared.dedup_key().unwrap(),
                    refusal: None,
                }),
            },
            Timestamp::UNIX_EPOCH,
            &secrets,
        )
        .unwrap();
    assert!(matches!(
        driver
            .apply(
                Input::Effect {
                    effect,
                    input: Box::new(EffectInput::Start { checks })
                },
                Timestamp::UNIX_EPOCH,
                &secrets
            )
            .unwrap(),
        Decision::Permit { .. }
    ));
    (driver.into_records(), secrets)
}
#[test]
fn replay_uses_original_typed_arguments_without_recording_private_material() {
    let (trace, secrets) = effect_trace();
    assert_eq!(check_trace(&trace, &secrets).unwrap().records, trace.len());
    assert_eq!(
        trace_digest(&trace).unwrap(),
        trace_digest(&effect_trace().0).unwrap()
    );
    assert!(matches!(
        check_trace(&trace, &ReplaySecrets::new()),
        Err(Error::Trace {
            kind: TraceFailure::Material,
            ..
        })
    ));
    for record in &trace {
        assert!(!record.input.windows(32).any(|w| w == [2; 32]));
    }
}
#[test]
fn divergence_digest_schema_and_input_corruption_are_reported_at_record() {
    let (trace, private) = effect_trace();
    for (variant, kind) in [
        (0, TraceFailure::Decision),
        (1, TraceFailure::Digest),
        (2, TraceFailure::Machine),
        (3, TraceFailure::Input),
    ] {
        let mut altered = trace.clone();
        match variant {
            0 => altered[0].decision.push(1),
            1 => altered[0].input_digest[0] ^= 1,
            2 => altered[0].machine = "unknown/1".into(),
            _ => {
                altered[0].input = vec![255];
                altered[0].input_digest = rtk_crypto::sha256(&altered[0].input);
            }
        }
        assert!(
            matches!(check_trace(&altered,&private),Err(Error::Trace{index:0,kind:k}) if k==kind)
        );
    }
}

#[test]
fn independent_driver_sink_records_replay_and_time_divergence_is_reported() {
    use rtk_delivery::{ClaimCoordinator, QuorumStatus};
    use rtk_env::{Clock, ManualClock, MemorySink, TraceSink};
    use std::collections::BTreeSet;
    let request = RequestId::from_bytes([33; 16]);
    let clock = ManualClock::new(Timestamp::from_millis(100));
    let sink = MemorySink::new();
    let record = |input: Input, decision: Decision| {
        sink.record(TraceRecord::new(
            input.machine(),
            rtk_codec::to_vec(&input).unwrap(),
            rtk_codec::to_vec(&decision).unwrap(),
            clock.now(),
        ));
    };
    // This driver calls the production machine directly; it does not use TraceDriver.
    let mut claims = ClaimCoordinator::from_stored(
        request,
        Generation(0),
        None,
        BTreeSet::new(),
        BTreeSet::new(),
    )
    .unwrap();
    claims.set_quorum(QuorumStatus::Established);
    record(
        Input::Claim {
            request,
            input: ClaimInput::Init {
                last: Generation(0),
                claim: None,
                eligible: BTreeSet::new(),
                declined: BTreeSet::new(),
                quorum: true,
            },
        },
        Decision::Unit,
    );
    let lease = DurationMs::from_millis(20);
    let first = claims.acquire(d(1), clock.now(), lease).unwrap();
    record(
        Input::Claim {
            request,
            input: ClaimInput::Acquire {
                holder: d(1),
                lease,
            },
        },
        Decision::Claim(first),
    );
    clock.advance(lease);
    let second = claims.acquire(d(2), clock.now(), lease).unwrap();
    record(
        Input::Claim {
            request,
            input: ClaimInput::Acquire {
                holder: d(2),
                lease,
            },
        },
        Decision::Claim(second),
    );
    let records: Vec<_> = sink
        .records()
        .iter()
        .enumerate()
        .map(|(line, r)| rtk_env::parse_line(&serde_json::to_string(r).unwrap(), line + 1).unwrap())
        .collect();
    assert_eq!(
        check_trace(&records, &ReplaySecrets::new())
            .unwrap()
            .records,
        3
    );
    let mut altered = records;
    altered[2].at = Timestamp::from_millis(119);
    assert!(matches!(
        check_trace(&altered, &ReplaySecrets::new()),
        Err(Error::Trace {
            index: 2,
            kind: TraceFailure::Decision
        })
    ));
}

#[test]
fn oversized_trace_fields_are_refused_before_digest_or_decode() {
    let record = TraceRecord {
        machine: "delivery.claim".into(),
        input: vec![0; rtk_proto::MAX_FRAME_LEN + 1],
        input_digest: [0; 32],
        decision: vec![],
        at: Timestamp::UNIX_EPOCH,
    };
    assert!(matches!(
        check_trace(&[record], &ReplaySecrets::new()),
        Err(Error::Trace {
            index: 0,
            kind: TraceFailure::Input
        })
    ));
    assert!(Canary::from_bytes(vec![0; 65_537]).is_err());
}
#[test]
fn slice_transfer_survives_lost_envelope_ack_and_never_copies_count() {
    let mut budget = PartitionedBudget::new(d(1), 7);
    let transfer = DedupKey([1; 32]);
    budget
        .spend(d(1), Timestamp::UNIX_EPOCH, Timestamp::UNIX_EPOCH)
        .unwrap();
    budget.transfer(transfer, d(1), d(2), 3).unwrap();
    assert!(budget.conserves_count());
    assert!(budget.slice(d(2)).is_none());
    budget.transfer(transfer, d(1), d(2), 3).unwrap();
    budget.deliver_transfer(transfer).unwrap();
    budget.deliver_transfer(transfer).unwrap();
    for holder in [d(1), d(2)] {
        for _ in 0..3 {
            budget
                .spend(holder, Timestamp::UNIX_EPOCH, Timestamp::UNIX_EPOCH)
                .unwrap();
        }
        assert_eq!(
            budget
                .spend(holder, Timestamp::UNIX_EPOCH, Timestamp::UNIX_EPOCH)
                .unwrap_err()
                .outcome(),
            Outcome::SecretBudgetExhausted
        );
    }
    assert_eq!(budget.spent(), 7);
    assert!(budget.conserves_count());
    let mut other = PartitionedBudget::new(d(1), 5);
    other.transfer(transfer, d(1), d(2), 2).unwrap();
    other.discard_after_restore(d(2));
    other.deliver_transfer(transfer).unwrap();
    assert!(other.conserves_count());
    assert!(other.slice(d(2)).is_none());
    assert_eq!(
        other
            .spend(d(1), Timestamp::from_millis(300001), Timestamp::UNIX_EPOCH)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
}
#[test]
fn canary_scan_detects_raw_and_encoded_leaks_without_echoing_them() {
    let value = b"rehearsal-value-that-must-not-leak".to_vec();
    let canary = Canary::from_bytes(value.clone()).unwrap();
    for bytes in [
        value.clone(),
        data_encoding::BASE64.encode(&value).into_bytes(),
        data_encoding::HEXLOWER.encode(&value).into_bytes(),
        data_encoding::HEXUPPER.encode(&value).into_bytes(),
        value
            .iter()
            .map(|b| format!("%{b:02X}"))
            .collect::<String>()
            .into_bytes(),
    ] {
        assert!(canary.scan(&bytes).is_err());
    }
    canary.scan(b"only a secret handle is captured").unwrap();
}
proptest! {
    #[test]
    fn hostile_replay_input_never_panics(bytes in prop::collection::vec(any::<u8>(),0..4096)) {
        let record=TraceRecord::new("delivery.effect",bytes,vec![],Timestamp::UNIX_EPOCH);
        prop_assert!(check_trace(&[record],&ReplaySecrets::new()).is_err());
    }
}
