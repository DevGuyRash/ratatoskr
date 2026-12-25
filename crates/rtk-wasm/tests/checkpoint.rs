//! State recovery into a fresh generation after a restart (PRD §16.4–16.5; spec 12).
mod common;
use common::*;
use rtk_types::{Generation, HasOutcome, Outcome, RegistrationId};
use rtk_wasm::*;

fn stateful(host: &dyn ExtensionHost) -> CompiledExtension {
    let mut definition = manifest([Capability::State]);
    definition.state = Some(StateSchema {
        name: "test.example.state".parse().unwrap(),
        max_bytes: 16,
    });
    compiled(
        host,
        definition,
        r#"(module
      (import "rtk" "state_len" (func $len (param i64 i64 i64) (result i64)))
      (import "rtk" "state_read" (func $read (param i64 i64 i64) (result i64)))
      (import "rtk" "state_write" (func $write (param i64 i64 i64) (result i64)))
      (memory (export "memory") 1)
      (func (export "run") (result i32)
        i64.const 0 i64.const 0 i64.const 0 call $len i64.eqz
        if else i64.const 0 i64.const 0 i64.const 1 call $read drop end
        i32.const 0 i32.const 0 i32.load8_u i32.const 1 i32.add i32.store8
        i64.const 0 i64.const 1 i64.const 0 call $write drop i32.const 0 i32.load8_u)
      (func (export "health_check") (result i32) i32.const 0)
      (func (export "export_state") (result i32) i32.const 0)
      (func (export "migrate") (result i32) i32.const 0))"#,
    )
}
#[test]
fn state_recovers_only_in_a_fresh_unused_generation_of_the_exact_package_and_instance() {
    for host in runtimes() {
        let module = stateful(&*host);
        let id = RegistrationId::from_bytes([4; 16]);
        let first = ExtensionInstance::install(
            id,
            module.clone(),
            Placement::Endpoint,
            Budgets::default(),
            HostServices::default(),
        )
        .unwrap();
        authorize(&first, [Capability::State]);
        assert_eq!(
            first.invoke(scope(), InvocationInput::Empty).unwrap().value,
            1
        );
        let snapshot = first.checkpoint().unwrap();
        assert_eq!(
            first
                .restore_checkpoint(snapshot.clone())
                .unwrap_err()
                .outcome(),
            Outcome::Fenced
        );
        let other = ExtensionInstance::install_at_generation(
            RegistrationId::from_bytes([5; 16]),
            module.clone(),
            Placement::Endpoint,
            Budgets::default(),
            HostServices::default(),
            Generation(2),
        )
        .unwrap();
        assert_eq!(
            other
                .restore_checkpoint(snapshot.clone())
                .unwrap_err()
                .outcome(),
            Outcome::Fenced
        );
        let restored = ExtensionInstance::install_at_generation(
            id,
            module.clone(),
            Placement::Endpoint,
            Budgets::default(),
            HostServices::default(),
            Generation(2),
        )
        .unwrap();
        let mut wrong_hash = snapshot.clone();
        let InstanceCheckpoint::V1 { module_hash, .. } = &mut wrong_hash;
        module_hash[0] ^= 1;
        assert_eq!(
            restored
                .restore_checkpoint(wrong_hash)
                .unwrap_err()
                .outcome(),
            Outcome::Fenced
        );
        let bytes = rtk_codec::to_vec(&snapshot).unwrap();
        restored
            .restore_checkpoint(rtk_codec::from_slice(&bytes).unwrap())
            .unwrap();
        assert_eq!(
            restored.restore_checkpoint(snapshot).unwrap_err().outcome(),
            Outcome::PolicyDenied
        );
        assert_eq!(
            restored
                .invoke(scope(), InvocationInput::Empty)
                .err()
                .unwrap()
                .outcome(),
            Outcome::CapabilityAbsent
        );
        authorize(&restored, [Capability::State]);
        assert_eq!(
            restored
                .invoke(scope(), InvocationInput::Empty)
                .unwrap()
                .value,
            2
        );
    }
}

/// A checkpoint is a snapshot of what has been committed: an invocation that is still running
/// has committed nothing yet, and must not turn another invocation's successful result into a
/// refusal when the owner persists its state (PRD §16.3: concurrency is metered, not forbidden).
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_checkpoint_is_taken_while_another_invocation_is_still_running() {
    use rtk_types::{PrincipalId, RequestId, SpaceId, Timestamp};
    for host in runtimes() {
        let mut definition = manifest([Capability::State, Capability::Timer]);
        definition.state = Some(StateSchema {
            name: "test.example.state".parse().unwrap(),
            max_bytes: 16,
        });
        let mut slow = definition.operations[0].clone();
        slow.name = "test.example.slow".parse().unwrap();
        slow.export = "slow".into();
        definition.operations.push(slow);
        let module = compiled(
            &*host,
            definition,
            r#"(module
      (import "rtk" "timer_new" (func $new (param i64 i64 i64) (result i64)))
      (import "rtk" "timer_wait" (func $wait (param i64 i64 i64) (result i64)))
      (import "rtk" "state_write" (func $write (param i64 i64 i64) (result i64)))
      (memory (export "memory") 1)
      (func (export "run") (result i32)
        i32.const 0 i32.const 7 i32.store8
        i64.const 0 i64.const 1 i64.const 0 call $write drop i32.const 0)
      (func (export "slow") (result i32)
        i64.const 700 i64.const 0 i64.const 0 call $new i64.const 0 i64.const 0 call $wait drop
        i32.const 0)
      (func (export "health_check") (result i32) i32.const 0)
      (func (export "export_state") (result i32) i32.const 0)
      (func (export "migrate") (result i32) i32.const 0))"#,
        );
        let id = RegistrationId::from_bytes([4; 16]);
        let instance = ExtensionInstance::install(
            id,
            module,
            Placement::Endpoint,
            Budgets::default(),
            HostServices {
                async_runtime: Some(tokio::runtime::Handle::current()),
                ..HostServices::default()
            },
        )
        .unwrap();
        let (space, principal) = (
            SpaceId::from_bytes([1; 16]),
            PrincipalId::from_bytes([2; 16]),
        );
        let operations =
            ["test.example.run", "test.example.slow"].map(|name| name.parse().unwrap());
        let authority = GrantAuthority {
            space,
            principal,
            operations: operations.iter().cloned().collect(),
            capabilities: [Capability::State, Capability::Timer].into(),
            expires_at: Timestamp::from_millis(u64::MAX),
        };
        for (operation, capability) in [
            (&operations[0], Capability::State),
            (&operations[1], Capability::Timer),
        ] {
            instance
                .grant(
                    &authority,
                    Grant {
                        instance: id,
                        generation: instance.generation().unwrap(),
                        space,
                        principal,
                        operation: operation.clone(),
                        capability,
                        invocation: None,
                        expires_at: authority.expires_at,
                    },
                )
                .unwrap();
        }
        let scope_of = |tag: u8, operation: &rtk_types::ExtensionKind| InvocationScope {
            space,
            principal,
            request: RequestId::from_bytes([tag; 16]),
            operation: operation.clone(),
        };
        let running = instance.clone();
        let slow_scope = scope_of(10, &operations[1]);
        let slow =
            tokio::task::spawn_blocking(move || running.invoke(slow_scope, InvocationInput::Empty));
        while instance.active_invocations().unwrap() == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let fast = instance.clone();
        let fast_scope = scope_of(11, &operations[0]);
        tokio::task::spawn_blocking(move || fast.invoke(fast_scope, InvocationInput::Empty))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            instance.active_invocations().unwrap(),
            1,
            "the slow one is still running"
        );
        let snapshot = instance.checkpoint();
        // Let the running invocation finish before judging, so a failure here is a failure
        // of the assertion and not of a runtime torn down under a blocked host call.
        slow.await.unwrap().unwrap();
        let InstanceCheckpoint::V1 { state, .. } = snapshot.unwrap();
        assert_eq!(
            state.as_slice(),
            [7],
            "what the finished invocation committed"
        );
    }
}

/// PRD §16.5: effects the old generation already started stay in the attempt journal and the
/// swap report lists them. An effect whose outcome is still unknown is as unfinished after
/// several swaps as after one, so it stays reported until it is acknowledged as reconciled.
#[test]
fn an_unreconciled_effect_is_reported_by_every_later_swap_until_it_is_acknowledged() {
    use rtk_types::{AttemptId, DeviceId, DurationMs, EffectClass, EffectId, RequestId, Timestamp};
    for host in runtimes() {
        let first = compiled(&*host, manifest([]), &module(&[], "i32.const 0"));
        let second = compiled(&*host, manifest([]), &module(&[], "i32.const 1"));
        let id = RegistrationId::from_bytes([4; 16]);
        let started = ExtensionInstance::install(
            id,
            first.clone(),
            Placement::Endpoint,
            Budgets::default(),
            HostServices::default(),
        )
        .unwrap();
        let mut snapshot = started.checkpoint().unwrap();
        let attempt = AttemptId::from_bytes([6; 16]);
        let InstanceCheckpoint::V1 { effects, .. } = &mut snapshot;
        effects.push(EffectReport {
            generation: Generation(1),
            attempt: rtk_proto::AttemptRecord {
                attempt_id: attempt,
                effect_id: EffectId::from_bytes([7; 32]),
                request_id: RequestId::from_bytes([8; 16]),
                claim_generation: Generation(1),
                effect_class: EffectClass::E3,
                executor: DeviceId::from_bytes([9; 16]),
                time: Timestamp::UNIX_EPOCH,
                disclosure_ref: None,
                args_commitment: rtk_proto::ArgsCommitment([8; 32]),
            },
            status: rtk_proto::OutcomeStatus::Unknown,
            outcome: Some(Outcome::OutcomeUnknown { reason: None }),
        });
        // It was started under generation 1; the instance is back under generation 3 and swaps
        // twice, so the effect is two generations old when the second swap reports.
        let restored = ExtensionInstance::install_at_generation(
            id,
            first.clone(),
            Placement::Endpoint,
            Budgets::default(),
            HostServices::default(),
            Generation(3),
        )
        .unwrap();
        restored.restore_checkpoint(snapshot).unwrap();
        for (target, label) in [(&second, "first swap"), (&first, "second swap")] {
            let report = restored
                .hot_swap(target.clone(), Vec::new(), None, DurationMs::ZERO)
                .unwrap();
            assert!(matches!(report.status, SwapStatus::Activated), "{label}");
            assert_eq!(
                report
                    .effects
                    .iter()
                    .map(|effect| effect.attempt.attempt_id)
                    .collect::<Vec<_>>(),
                [attempt],
                "{label} lists the effect an earlier generation started"
            );
        }
        restored.acknowledge_effect(attempt).unwrap();
        let report = restored
            .hot_swap(second.clone(), Vec::new(), None, DurationMs::ZERO)
            .unwrap();
        assert!(
            report.effects.is_empty(),
            "a reconciled effect is no longer reported"
        );
    }
}
