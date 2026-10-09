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
fn canary_scan_detects_raw_and_encoded_leaks_without_echoing_them() {
    // Independent Python stdlib reference outputs shared with the canonical scanner.
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../rtk-testkit/tests/canary-vectors.json")).unwrap();
    for case in cases {
        let value = data_encoding::HEXLOWER
            .decode(case["value_hex"].as_str().unwrap().as_bytes())
            .unwrap();
        let canary = Canary::from_bytes(value).unwrap();
        for capture in case["captures"].as_array().unwrap() {
            let bytes = data_encoding::HEXLOWER
                .decode(capture["hex"].as_str().unwrap().as_bytes())
                .unwrap();
            assert!(
                canary.scan(&bytes).is_err(),
                "reference {} capture was missed",
                capture["encoding"]
            );
        }
        canary.scan(b"only a secret handle is captured").unwrap();
    }
}
proptest! {
    #[test]
    fn canary_scan_accepts_arbitrary_capture_bytes(value in prop::collection::vec(any::<u8>(),16..80), bytes in prop::collection::vec(any::<u8>(),0..1024)) {
        let canary = Canary::from_bytes(value).unwrap();
        let _ = canary.scan(&bytes);
    }

    #[test]
    fn hostile_replay_input_never_panics(bytes in prop::collection::vec(any::<u8>(),0..4096)) {
        let record=TraceRecord::new("delivery.effect",bytes,vec![],Timestamp::UNIX_EPOCH);
        prop_assert!(check_trace(&[record],&ReplaySecrets::new()).is_err());
    }
}

#[test]
fn restore_trace_uses_explicit_stable_failure_codes() {
    use rtk_harness::store::{JournalImage, RestoreInput};
    let lease = rtk_store::SequencerLease::new(Generation(1), BrokerId([3; 32]));
    let mut authority =
        JournalImage::empty(Scope::Principal(PrincipalId::from_bytes([3; 16])), lease);
    authority.available = false;
    let evidence = JournalImage::empty(Scope::Space(SpaceId::from_bytes([3; 16])), lease);
    let input = Input::Restore(Box::new(RestoreInput {
        authority,
        evidence,
        authority_applied: 0,
        evidence_applied: 0,
        authority_witness: None,
        evidence_witness: None,
        claims: vec![],
        witnessed_at: Timestamp::UNIX_EPOCH,
    }));
    let answer = TraceDriver::new()
        .apply(input, Timestamp::UNIX_EPOCH, &ReplaySecrets::new())
        .unwrap();
    let Decision::Restore { failures, .. } = answer else {
        panic!("restore decision");
    };
    assert_eq!(
        failures,
        vec![("authority".to_owned(), "unavailable".to_owned())]
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    #[test]
    fn structurally_valid_extreme_machine_inputs_reach_the_evaluator(
        n in prop_oneof![Just(0u64), Just(1), Just(u64::MAX), any::<u64>()],
        which in 0u8..4,
    ) {
        let input = match which {
            0 => Input::Claim { request: RequestId::from_bytes([5;16]), input: ClaimInput::Init { last: Generation(n), claim: None, eligible: Default::default(), declined: Default::default(), quorum: true } },
            1 => Input::Sequencer(SequencerInput::Init { space: SpaceId::from_bytes([5;16]), generation: Generation(n), holder: d(1), next: Seq(n), config: rtk_delivery::SequencerConfig::default(), rows: vec![], quorum: true }),
            2 => Input::WakeInit { capacity: u32::MAX, window: DurationMs::from_millis(n), coalesce: DurationMs::from_millis(n) },
            _ => {
                let mut contract = Contract::rehearsal(EffectClass::E2, E3Stance::AtMostOnce);
                contract.retry_horizon = DurationMs::from_millis(n);
                contract.redrive_horizon = DurationMs::from_millis(n);
                Input::Effect { effect: EffectId::from_bytes([5;32]), input: Box::new(EffectInput::Init { request: RequestId::from_bytes([5;16]), contract }) }
            }
        };
        let bytes = rtk_codec::to_vec(&input).unwrap();
        prop_assert!(rtk_codec::from_slice::<Input>(&bytes).is_ok());
        let record = TraceRecord::new(input.machine(), bytes, vec![], Timestamp::from_millis(n));
        // An intentionally absent decision must diverge after evaluation, not just fail decoding.
        let result = check_trace(&[record], &ReplaySecrets::new());
        prop_assert!(matches!(result, Err(Error::Trace { kind: TraceFailure::Decision, .. })), "structured input reached evaluator: {:?}", result);
    }
}

#[test]
fn structured_restore_positions_and_large_row_vectors_are_bounded() {
    use rtk_harness::store::{JournalImage, RestoreInput};
    let lease = rtk_store::SequencerLease::new(Generation(u64::MAX), BrokerId([7; 32]));
    let mut authority =
        JournalImage::empty(Scope::Principal(PrincipalId::from_bytes([7; 16])), lease);
    authority.head.position = u64::MAX;
    let evidence = JournalImage::empty(Scope::Space(SpaceId::from_bytes([7; 16])), lease);
    let input = Input::Restore(Box::new(RestoreInput {
        authority,
        evidence,
        authority_applied: u64::MAX,
        evidence_applied: u64::MAX,
        authority_witness: None,
        evidence_witness: None,
        claims: vec![],
        witnessed_at: Timestamp::from_millis(u64::MAX),
    }));
    let record = TraceRecord::new(
        input.machine(),
        rtk_codec::to_vec(&input).unwrap(),
        vec![],
        Timestamp::UNIX_EPOCH,
    );
    assert!(matches!(
        check_trace(&[record], &ReplaySecrets::new()),
        Err(Error::Trace {
            kind: TraceFailure::Decision,
            ..
        })
    ));
    let rows = (0..65_536u64)
        .map(|n| StoredSend {
            key: rtk_delivery::SendKey {
                sender_device: d(1),
                space: SpaceId::from_bytes([7; 16]),
                request: RequestId::from_bytes((n as u128).to_be_bytes()),
                idempotency_key: IdempotencyKey((n as u128).to_be_bytes()),
            },
            accepted: rtk_delivery::Acceptance {
                seq: Seq(n),
                generation: Generation(1),
                header_digest: HeaderDigest::from_bytes([1; 32]),
                accepted_at: Timestamp::UNIX_EPOCH,
            },
            scheduled: true,
        })
        .collect();
    let input = Input::Sequencer(SequencerInput::Init {
        space: SpaceId::from_bytes([7; 16]),
        generation: Generation(1),
        holder: d(1),
        next: Seq(u64::MAX),
        config: rtk_delivery::SequencerConfig::default(),
        rows,
        quorum: true,
    });
    let record = TraceRecord::new(
        input.machine(),
        rtk_codec::to_vec(&input).unwrap(),
        vec![],
        Timestamp::UNIX_EPOCH,
    );
    assert!(record.input.len() > rtk_proto::MAX_FRAME_LEN);
    assert!(matches!(
        check_trace(&[record], &ReplaySecrets::new()),
        Err(Error::Trace {
            kind: TraceFailure::Input,
            ..
        })
    ));
}
