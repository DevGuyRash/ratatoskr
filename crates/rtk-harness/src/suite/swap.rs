//! §§16.5, 21.2. Quiesce an extension during a metered host call, then recover from the journal.
use super::{Error, Results, check, d, p, refused, request, space};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_proto::{BrokerId, EvidenceEvent, Scope};
use rtk_store::{JournalKind, SequencerLease};
use rtk_types::{
    DurationMs, E3Stance, EffectClass, Generation, OpClass, Outcome, RegistrationId, Timestamp,
};
use rtk_wasm::*;

fn swap(
    rng: &mut SeededRng,
    class: EffectClass,
    start: impl FnOnce() -> std::result::Result<rtk_delivery::CallPermit, Error>,
) -> std::result::Result<(bool, rtk_delivery::CallPermit), Error> {
    let id = RegistrationId::from_bytes([4; 16]);
    let signer = SigningKey::generate(rng, KeyClass::ReleaseSigner);
    let scope = InvocationScope {
        space: space(),
        principal: p(2),
        request: request(),
        operation: "test.example.run".parse().map_err(|_| Error::Malformed)?,
    };
    let compile = |old: bool| -> std::result::Result<_, Error> {
        let mut caps = std::collections::BTreeSet::from([Capability::Resources, Capability::State]);
        if old {
            caps.insert(Capability::Timer);
        }
        let manifest = Manifest {
            namespace: "test.example".into(),
            side: Side::Endpoint,
            capabilities: caps.clone(),
            kinds: Default::default(),
            operations: vec![OperationDescriptor {
                name: scope.operation.clone(),
                export: "run".into(),
                arguments_schema: "{}".into(),
                required_rights: Default::default(),
                op_class: OpClass::Act,
                effect_class: Some(class),
                e3_stance: E3Stance::AtMostOnce,
                duplicate_tolerant: false,
                external_retention: Some(DurationMs::from_days(30)),
                outcome_lookup: (class == EffectClass::E2)
                    .then(|| "https://sink.example/outcome/".to_owned()),
                approval_required: false,
                human_ceremony: false,
                completion: Default::default(),
            }],
            state: Some(StateSchema {
                name: "test.example.state-v1"
                    .parse()
                    .map_err(|_| Error::Malformed)?,
                max_bytes: 64,
            }),
            reentrant: false,
            output_destinations: Default::default(),
            log_destinations: Default::default(),
        };
        let extra = if old {
            r#"(import "rtk" "timer_new" (func $timer (param i64 i64 i64) (result i64)))
            (import "rtk" "timer_wait" (func $wait (param i64 i64 i64) (result i64)))"#
        } else {
            ""
        };
        let body = if old {
            "
            i64.const 0 i64.const 0 i64.const 0 call $len i64.eqz
            if
              i32.const 0 i64.const 1 i64.const 0 i64.const 0 call $new i64.store
              i64.const 0 i64.const 8 i64.const 0 call $write drop
            else
              i64.const 1000 i64.const 0 i64.const 0 call $timer i64.const 0 i64.const 0 call $wait drop
            end"
        } else {
            "
            i64.const 1 i64.const 0 i64.const 0 call $new drop
            i64.const 0 i64.const 0 i64.const 8 call $read drop
            i32.const 0 i64.load i64.const 16 i64.const 1 call $get drop"
        };
        let wasm = wat::parse_str(format!(
            r#"(module {extra}
            (import "rtk" "buffer_new" (func $new (param i64 i64 i64) (result i64)))
            (import "rtk" "buffer_read" (func $get (param i64 i64 i64) (result i64)))
            (import "rtk" "state_len" (func $len (param i64 i64 i64) (result i64)))
            (import "rtk" "state_read" (func $read (param i64 i64 i64) (result i64)))
            (import "rtk" "state_write" (func $write (param i64 i64 i64) (result i64)))
            (memory (export "memory") 1)
            (func (export "run") (result i32) {body} i32.const 0)
            (func (export "export_state") (result i32) i32.const 0)
            (func (export "migrate") (result i32) i32.const 0)
            (func (export "health_check") (result i32) i32.const 0))"#
        ))
        .map_err(|_| Error::Malformed)?;
        let hash = rtk_crypto::sha256(&wasm);
        let package = ExtensionPackage::sign(manifest, wasm, &signer)?;
        let module = WasmiHost::new().compile(
            &package,
            &signer.verifying_key(),
            hash,
            Placement::Endpoint,
        )?;
        let authority = GrantAuthority {
            space: space(),
            principal: p(2),
            operations: [scope.operation.clone()].into(),
            capabilities: caps.clone(),
            expires_at: Timestamp::from_millis(u64::MAX),
        };
        let grants = caps
            .into_iter()
            .map(|capability| {
                (
                    authority.clone(),
                    Grant {
                        instance: id,
                        generation: Generation(if old { 1 } else { 2 }),
                        space: space(),
                        principal: p(2),
                        operation: scope.operation.clone(),
                        capability,
                        invocation: None,
                        expires_at: authority.expires_at,
                    },
                )
            })
            .collect::<Vec<_>>();
        Ok((module, grants))
    };
    let (module, grants) = compile(true)?;
    let (new, next) = compile(false)?;
    let mut budgets = Budgets::default();
    budgets.instance.concurrency = 2;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .map_err(|_| Error::Worker)?;
    let instance = ExtensionInstance::install(
        id,
        module,
        Placement::Endpoint,
        budgets,
        HostServices {
            async_runtime: Some(runtime.handle().clone()),
            ..Default::default()
        },
    )?;
    instance.acknowledge_declaration(instance.declaration()?)?;
    for (a, g) in grants {
        instance.grant(&a, g)?;
    }
    instance.invoke(scope.clone(), InvocationInput::Empty)?;
    let caller = instance.clone();
    let in_flight = scope.clone();
    let thread = std::thread::spawn(move || caller.invoke(in_flight, InvocationInput::Empty));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut seen = false;
    while std::time::Instant::now() < deadline && !thread.is_finished() {
        if instance.usage().is_ok_and(|u| u.concurrency == 2) {
            seen = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    // Start the external attempt only while this guest is outstanding.
    let permit = if seen { start() } else { Err(Error::Worker) };
    let change = instance.hot_swap(new, next, None, DurationMs::ZERO);
    let interrupted = thread.join().map_err(|_| Error::Worker)?;
    let change = change?;
    Ok((
        matches!(interrupted, Err(rtk_wasm::Error::Cancelled))
            && change.generation == Generation(2)
            && matches!(change.status, SwapStatus::Activated)
            && change.old_generation == Generation(1)
            && refused(
                instance.invoke(scope, InvocationInput::Empty),
                Outcome::Fenced,
            ),
        permit?,
    ))
}

pub(super) fn run(
    results: &mut Results,
    rng: &mut SeededRng,
    now: Timestamp,
    signer: &SigningKey,
    checks: &rtk_delivery::EffectChecks,
) -> std::result::Result<(), Error> {
    use crate::store::{CommitFault, SqliteHarnessStore};
    use rtk_delivery::{
        AttemptState, EffectMachine, JournalResult, LookupResult, RecoveredOutcome, RecoveryAction,
        SignerBinding,
    };
    use rtk_proto::{ArgsCommitment, AttemptEvent, AttemptRecord, Signed};
    use rtk_types::{AttemptId, EffectId};
    let lease = SequencerLease::new(Generation(1), BrokerId([1; 32]));
    let binding = SignerBinding {
        device: d(1),
        key: signer.verifying_key(),
    };
    let key = rtk_crypto::EffectKey::generate(rng);
    let op = "test.example.run";
    for class in [EffectClass::E2, EffectClass::E3] {
        let scope = Scope::Space(space());
        let mut store = SqliteHarnessStore::new(scope, scope, lease, d(1))?;
        store.admit(d(1), binding.key)?;
        let claim = store.acquire_claim(request(), d(1), class, now, DurationMs::from_secs(60))?;
        let id = EffectId::from_bytes([7; 32]);
        let record = Signed::sign(
            AttemptRecord {
                attempt_id: AttemptId::from_bytes([4; 16]),
                effect_id: id,
                request_id: request(),
                claim_generation: claim.claim_generation,
                effect_class: class,
                executor: d(1),
                time: now,
                disclosure_ref: None,
                args_commitment: ArgsCommitment(rtk_crypto::args_commitment(
                    &key,
                    op,
                    &false,
                    &space(),
                    &id,
                )?),
            },
            signer,
        )?;
        let contract =
            crate::trace::Contract::rehearsal(class, E3Stance::AtMostOnce).classification()?;
        let mut machine = EffectMachine::new(id, request(), contract)?;
        let event = machine.prepare(
            AttemptEvent::new(record.clone(), None, Default::default())?,
            &binding,
            &key,
            op,
            &false,
            &space(),
            checks,
            now,
        )?;
        let mut sink = crate::canonical::External::default();
        let started = swap(rng, class, || {
            store.commit_evidence(lease, &event, claim, now, CommitFault::None)?;
            machine.journal_result(event.dedup_key()?, JournalResult::DurableApplied)?;
            let permit = machine.start_call(&key, checks, now)?;
            sink.call(permit.ext_key, class == EffectClass::E2);
            Ok(permit)
        });
        let (swapped, permit) = match started {
            Ok(result) => result,
            Err(error) => {
                results.entry("H-FED-2").or_default().push(check(
                    &format!("{class:?} mid-call swap failed ({error})"),
                    false,
                ));
                continue;
            }
        };
        let persisted = store.applied(JournalKind::Evidence)?;
        let Some(row) = persisted.first() else {
            return Err(Error::Malformed);
        };
        let EvidenceEvent::Attempt(saved) = EvidenceEvent::from_body(row.body())? else {
            return Err(Error::Malformed);
        };
        let mut restored = EffectMachine::new(id, request(), contract)?;
        let action = restored.recover(
            saved.record().clone(),
            None,
            &binding,
            op,
            &false,
            &space(),
            true,
            &key,
        )?;
        let retry = restored.start_call(&key, checks, now);
        if let Ok(next) = &retry {
            sink.call(next.ext_key, class == EffectClass::E2);
        }
        let observations = results.entry("H-FED-2").or_default();
        if class == EffectClass::E3 {
            observations.push(check(
                crate::coverage::SWAP_EFFECT,
                swapped
                    && action == RecoveryAction::Reconcile
                    && retry.is_err()
                    && sink.effects == [permit.ext_key],
            ));
        } else {
            observations.push(check(
                "E2 swap forbids a second call while lookup is pending",
                refused(retry, Outcome::OutcomeUnknown { reason: None })
                    && sink.calls == [permit.ext_key],
            ));
            let RecoveryAction::Lookup(k) = action else {
                return Err(Error::Malformed);
            };
            if !sink.lookup(k, true) {
                return Err(Error::Malformed);
            }
            // As in the canonical model, sequence the sealed details before signing their reference.
            let details = rtk_codec::to_vec(&("sealed outcome", id))?;
            let send = rtk_delivery::SendRequest {
                sender_device: d(1),
                space: space(),
                request: request(),
                idempotency_key: rtk_proto::IdempotencyKey([1; 16]),
                generation: lease.generation,
                holder: d(1),
                header_digest: rtk_types::HeaderDigest::from_bytes(rtk_crypto::sha256(&details)),
            };
            let rtk_delivery::SequencerDecision::Accepted(accepted) =
                store.send(send, details.clone(), now)?
            else {
                return Err(Error::Malformed);
            };
            let outcome =
                restored.record_lookup(LookupResult::Found, Some(accepted.seq), checks, now)?;
            let event =
                restored.record_outcome(Signed::sign(outcome, signer)?, &binding, checks, now)?;
            let head = store.commit_evidence(lease, &event, claim, now, CommitFault::None)?;
            let state =
                restored.journal_result(event.dedup_key()?, JournalResult::DurableApplied)?;

            // Recover again from just the signed rows, without consulting the sink.
            store.crash();
            let input = store.restore_input(
                Some(store.journal(JournalKind::Authority).head),
                Some(head),
                now,
            )?;
            store.restart(&input)?;
            let rows = store.applied(JournalKind::Evidence)?;
            let [attempt, outcome] = rows.as_slice() else {
                return Err(Error::Malformed);
            };
            let EvidenceEvent::Attempt(attempt) = EvidenceEvent::from_body(attempt.body())? else {
                return Err(Error::Malformed);
            };
            let EvidenceEvent::Outcome(record) = EvidenceEvent::from_body(outcome.body())? else {
                return Err(Error::Malformed);
            };
            let messages = store.messages()?;
            let original_result = messages.iter().any(|item| {
                Some(item.seq) == record.statement.details_seq && item.ciphertext == details
            });
            let mut reopened = EffectMachine::new(id, request(), contract)?;
            let recovered = reopened.recover(
                attempt.record().clone(),
                Some(RecoveredOutcome {
                    record,
                    binding: binding.clone(),
                }),
                &binding,
                op,
                &false,
                &space(),
                true,
                &key,
            )?;
            observations.push(check(
                "E2 swap recovers the original sink result",
                original_result
                    && store.serving()
                    && state == AttemptState::Done
                    && recovered == RecoveryAction::Complete
                    && reopened.state() == AttemptState::Done
                    && sink.effects == [permit.ext_key],
            ));
        }
        observations.push(check(
            &format!("{class:?} mid-call swap interrupts the guest and fences the persisted buffer handle"),
            swapped,
        ));
        observations.push(check(
            &format!("{class:?} signed attempt survives swap for lookup or reconciliation"),
            persisted.len() == 1
                && saved.record() == &record
                && saved.record().statement.attempt_id == permit.attempt_id
                && action
                    == if class == EffectClass::E2 {
                        RecoveryAction::Lookup(permit.ext_key)
                    } else {
                        RecoveryAction::Reconcile
                    },
        ));
    }
    Ok(())
}
