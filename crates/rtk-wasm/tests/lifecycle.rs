mod common;
use common::*;
use rtk_types::{DurationMs, Generation, HasOutcome, MeterAxis, Outcome, RegistrationId};
use rtk_wasm::*;

fn state_manifest() -> Manifest {
    let mut m = manifest([Capability::State]);
    m.state = Some(StateSchema {
        name: "test.example.state-v1".parse().unwrap(),
        max_bytes: 64,
    });
    m
}
fn state_module(migrate: &str, health: &str) -> String {
    format!(
        r#"(module
      (import "rtk" "state_len" (func $len (param i64 i64 i64) (result i64)))
      (import "rtk" "state_read" (func $read (param i64 i64 i64) (result i64)))
      (import "rtk" "state_write" (func $write (param i64 i64 i64) (result i64)))
      (memory (export "memory") 1) (data (i32.const 0) "\2a")
      (func (export "run") (result i32)
        i64.const 0 i64.const 0 i64.const 0 call $len i64.eqz
        if i64.const 0 i64.const 1 i64.const 0 call $write drop end
        i64.const 0 i64.const 0 i64.const 1 call $read drop i32.const 0 i32.load8_u)
      (func (export "export_state") (result i32) i32.const 0)
      (func (export "migrate") (result i32) {migrate})
      (func (export "health_check") (result i32) {health}))"#
    )
}
#[test]
fn hot_swap_migrates_and_rollback_restores_snapshot_under_fresh_generation() {
    for host in runtimes() {
        let instance = install(
            &*host,
            state_manifest(),
            &state_module("i32.const 0", "i32.const 0"),
            Budgets::default(),
        );
        authorize(&instance, [Capability::State]);
        assert_eq!(
            instance
                .invoke(scope(), InvocationInput::Empty)
                .unwrap()
                .value,
            42
        );
        let new = compiled(
            &*host,
            state_manifest(),
            &state_module(
                "i32.const 0 i32.const 99 i32.store8 i64.const 0 i64.const 1 i64.const 0 call $write drop i32.const 0",
                "i32.const 0",
            ),
        );
        let (a, g) = grant_set(Generation(2), [Capability::State]);
        let report = instance
            .hot_swap(
                new,
                g.into_iter().map(|g| (a.clone(), g)).collect(),
                None,
                DurationMs::from_secs(1),
            )
            .unwrap();
        assert!(matches!(report.status, SwapStatus::Activated));
        assert_eq!(report.generation, Generation(2));
        assert_eq!(
            instance
                .invoke(scope(), InvocationInput::Empty)
                .unwrap()
                .value,
            99
        );
        for (migrate, health) in [
            ("i32.const 1", "i32.const 0"),
            (
                "i32.const 0 i32.const 17 i32.store8 i64.const 0 i64.const 1 i64.const 0 call $write drop i32.const 0",
                "i32.const 1",
            ),
        ] {
            let old = instance.generation().unwrap();
            let new = compiled(&*host, state_manifest(), &state_module(migrate, health));
            let report = instance
                .hot_swap(new, vec![], None, DurationMs::from_secs(1))
                .unwrap();
            assert!(matches!(report.status, SwapStatus::RolledBack { .. }));
            assert_eq!(report.generation, Generation(old.0 + 2));
            assert_eq!(
                instance
                    .invoke(scope(), InvocationInput::Empty)
                    .err()
                    .unwrap()
                    .outcome(),
                Outcome::CapabilityAbsent
            );
            authorize(&instance, [Capability::State]);
            assert_eq!(
                instance
                    .invoke(scope(), InvocationInput::Empty)
                    .unwrap()
                    .value,
                99
            );
        }
    }
}
#[test]
fn failed_invocation_does_not_commit_partial_state() {
    let host = WasmiHost::new();
    let instance = install(
        &host,
        state_manifest(),
        &state_module("i32.const 0", "i32.const 0"),
        Budgets::default(),
    );
    authorize(&instance, [Capability::State]);
    assert_eq!(
        instance
            .invoke(scope(), InvocationInput::Empty)
            .unwrap()
            .value,
        42
    );
    let trapped=state_module("i32.const 0","i32.const 0").replace("i32.const 0 i32.load8_u)","i32.const 0 i32.const 17 i32.store8 i64.const 0 i64.const 1 i64.const 0 call $write drop unreachable)");
    let new = compiled(&host, state_manifest(), &trapped);
    let (a, g) = grant_set(Generation(2), [Capability::State]);
    instance
        .hot_swap(
            new,
            g.into_iter().map(|g| (a.clone(), g)).collect(),
            None,
            DurationMs::from_secs(1),
        )
        .unwrap();
    assert!(instance.invoke(scope(), InvocationInput::Empty).is_err());
    let new = compiled(
        &host,
        state_manifest(),
        &state_module("i32.const 0", "i32.const 0"),
    );
    let (a, g) = grant_set(Generation(3), [Capability::State]);
    instance
        .hot_swap(
            new,
            g.into_iter().map(|g| (a.clone(), g)).collect(),
            None,
            DurationMs::from_secs(1),
        )
        .unwrap();
    assert_eq!(
        instance
            .invoke(scope(), InvocationInput::Empty)
            .unwrap()
            .value,
        42
    );
}
#[test]
fn expansion_requires_separate_authorization_before_quiescing() {
    let host = WasmiHost::new();
    let instance = install(
        &host,
        manifest([]),
        &module(&[], "i32.const 7"),
        Budgets::default(),
    );
    let new = compiled(
        &host,
        manifest([Capability::Output]),
        &module(
            &["emit"],
            "i64.const 0 i64.const 1 i64.const 0 call $emit drop i32.const 8",
        ),
    );
    assert_eq!(
        instance
            .hot_swap(new.clone(), vec![], None, DurationMs::ZERO)
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(instance.generation().unwrap(), Generation(1));
    assert_eq!(
        instance
            .invoke(scope(), InvocationInput::Empty)
            .unwrap()
            .value,
        7
    );
    let (a, g) = grant_set(Generation(2), [Capability::Output]);
    instance
        .hot_swap(
            new,
            g.into_iter().map(|g| (a.clone(), g)).collect(),
            None,
            DurationMs::ZERO,
        )
        .unwrap();
    assert_eq!(
        instance
            .invoke(scope(), InvocationInput::Empty)
            .unwrap()
            .value,
        8
    );
}
#[test]
fn reentry_requires_declaration_and_is_metered() {
    let w = r#"(module (import "rtk" "reenter" (func $r (param i64 i64 i64) (result i64))) (func (export "callback") (result i32) i32.const 7) (func (export "run") (result i32) i64.const 0 i64.const 0 i64.const 0 call $r i32.wrap_i64))"#;
    for host in runtimes() {
        for reentrant in [false, true] {
            let mut m = manifest([Capability::Resources]);
            m.reentrant = reentrant;
            let instance = install(&*host, m, w, Budgets::default());
            authorize(&instance, [Capability::Resources]);
            let result = instance.invoke(scope(), InvocationInput::Empty);
            if reentrant {
                assert_eq!(result.unwrap().value, 7);
            } else {
                assert_eq!(result.err().unwrap().outcome(), Outcome::PolicyDenied);
            }
        }
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_host_call_obeys_deadline_and_swap_cancels_it() {
    for host in runtimes() {
        let w = module(
            &["timer_new", "timer_wait"],
            "i64.const 10000 i64.const 0 i64.const 0 call $timer_new i64.const 0 i64.const 0 call $timer_wait drop i32.const 1",
        );
        let mut budgets = Budgets::default();
        budgets.invocation.wall_clock = DurationMs::from_millis(40);
        let services = HostServices {
            async_runtime: Some(tokio::runtime::Handle::current()),
            ..HostServices::default()
        };
        let instance = ExtensionInstance::install(
            RegistrationId::from_bytes([4; 16]),
            compiled(&*host, manifest([Capability::Timer]), &w),
            Placement::Endpoint,
            budgets,
            services.clone(),
        )
        .unwrap();
        authorize(&instance, [Capability::Timer]);
        let start = std::time::Instant::now();
        let old = instance.clone();
        let result =
            tokio::task::spawn_blocking(move || old.invoke(scope(), InvocationInput::Empty))
                .await
                .unwrap();
        assert_eq!(
            result.err().unwrap().outcome(),
            Outcome::ExtensionBudgetExceeded {
                axis: MeterAxis::WallClock
            }
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(instance.active_invocations().unwrap(), 0);
        let instance = ExtensionInstance::install(
            RegistrationId::from_bytes([4; 16]),
            compiled(&*host, manifest([Capability::Timer]), &w),
            Placement::Endpoint,
            Budgets::default(),
            services,
        )
        .unwrap();
        authorize(&instance, [Capability::Timer]);
        let old = instance.clone();
        let running =
            tokio::task::spawn_blocking(move || old.invoke(scope(), InvocationInput::Empty));
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while instance.usage().unwrap().concurrency < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let replacement = compiled(&*host, manifest([]), &module(&[], "i32.const 22"));
        let swapper = instance.clone();
        let report = tokio::task::spawn_blocking(move || {
            swapper.hot_swap(replacement, vec![], None, DurationMs::from_millis(1))
        })
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(report.status, SwapStatus::Activated));
        assert!(matches!(running.await.unwrap(), Err(Error::Cancelled)));
        assert_eq!(
            instance
                .invoke(scope(), InvocationInput::Empty)
                .unwrap()
                .value,
            22
        );
    }
}
#[test]
fn instance_output_budget_survives_invocation_cleanup() {
    let mut b = Budgets::default();
    // Each run spends five bytes that it emits and the four of the value it returns (§16.3): both
    // runs' emissions fit, and the second value does not.
    b.instance.output = 16;
    let clock = rtk_env::ManualClock::new(rtk_types::Timestamp::from_millis(1_000_000));
    let instance = ExtensionInstance::install(
        RegistrationId::from_bytes([4; 16]),
        compiled(
            &WasmiHost::new(),
            manifest([Capability::Output]),
            &module(
                &["emit"],
                "i64.const 0 i64.const 5 i64.const 0 call $emit drop i32.const 0",
            ),
        ),
        Placement::Endpoint,
        b,
        HostServices {
            clock: std::sync::Arc::new(clock.clone()),
            ..HostServices::default()
        },
    )
    .unwrap();
    authorize(&instance, [Capability::Output]);
    let runs = || {
        instance
            .invoke(scope(), InvocationInput::Empty)
            .map_err(|error| error.outcome())
    };
    let spent = Outcome::ExtensionBudgetExceeded {
        axis: MeterAxis::Output,
    };
    runs().unwrap();
    assert_eq!(runs().err(), Some(spent.clone()));
    clock.advance(BUDGET_WINDOW.saturating_sub(DurationMs::from_millis(1)));
    assert_eq!(runs().err(), Some(spent));
    // An endpoint's extension serves for as long as the daemon runs, not for a fixed number of calls.
    clock.advance(DurationMs::from_millis(1));
    runs().unwrap();
}

#[test]
fn invocation_grants_expire_on_return_and_state_stays_accounted() {
    let host = WasmiHost::new();
    let w = module(
        &["emit"],
        "i64.const 0 i64.const 1 i64.const 0 call $emit drop i32.const 0",
    );
    let instance = install(
        &host,
        manifest([Capability::Output]),
        &w,
        Budgets::default(),
    );
    let (a, mut grants) = grant_set(Generation(1), [Capability::Output]);
    grants[0].invocation = Some(scope().request);
    instance.grant(&a, grants.remove(0)).unwrap();
    instance.invoke(scope(), InvocationInput::Empty).unwrap();
    assert_eq!(
        instance
            .invoke(scope(), InvocationInput::Empty)
            .err()
            .unwrap()
            .outcome(),
        Outcome::CapabilityAbsent
    );
    let instance = install(
        &host,
        state_manifest(),
        &state_module("i32.const 0", "i32.const 0"),
        Budgets::default(),
    );
    authorize(&instance, [Capability::State]);
    instance.invoke(scope(), InvocationInput::Empty).unwrap();
    assert_eq!(instance.usage().unwrap().host_allocation, 1);
    instance.invoke(scope(), InvocationInput::Empty).unwrap();
    assert_eq!(instance.usage().unwrap().host_allocation, 1);
}
#[test]
fn maintenance_cannot_use_user_capabilities() {
    let host = WasmiHost::new();
    let mut m = state_manifest();
    m.capabilities.insert(Capability::Output);
    let old = state_module("i32.const 0", "i32.const 0").replacen(
        "(module",
        "(module (import \"rtk\" \"emit\" (func $emit (param i64 i64 i64) (result i64)))",
        1,
    );
    let instance = install(&host, m.clone(), &old, Budgets::default());
    authorize(&instance, [Capability::State, Capability::Output]);
    instance.invoke(scope(), InvocationInput::Empty).unwrap();
    let new=old.replace("(export \"migrate\") (result i32) i32.const 0","(export \"migrate\") (result i32) i64.const 0 i64.const 1 i64.const 0 call $emit drop i32.const 0");
    let report = instance
        .hot_swap(compiled(&host, m, &new), vec![], None, DurationMs::ZERO)
        .unwrap();
    assert!(matches!(
        report.status,
        SwapStatus::RolledBack {
            cause: Error::Refused(Outcome::CapabilityAbsent)
        }
    ));
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn synchronous_invoke_on_tokio_worker_does_not_panic() {
    let w = module(
        &["timer_new", "timer_wait"],
        "i64.const 1 i64.const 0 i64.const 0 call $timer_new i64.const 0 i64.const 0 call $timer_wait drop i32.const 3",
    );
    let services = HostServices {
        async_runtime: Some(tokio::runtime::Handle::current()),
        ..HostServices::default()
    };
    let instance = ExtensionInstance::install(
        RegistrationId::from_bytes([4; 16]),
        compiled(&WasmiHost::new(), manifest([Capability::Timer]), &w),
        Placement::Endpoint,
        Budgets::default(),
        services,
    )
    .unwrap();
    authorize(&instance, [Capability::Timer]);
    assert_eq!(
        instance
            .invoke(scope(), InvocationInput::Empty)
            .unwrap()
            .value,
        3
    );
}

#[test]
fn stateless_swap_also_requires_a_healthy_candidate() {
    let host = WasmiHost::new();
    let instance = install(
        &host,
        manifest([]),
        &module(&[], "i32.const 7"),
        Budgets::default(),
    );
    let w = module(&[], "i32.const 8").replace(
        "(export \"health_check\") (result i32) i32.const 0",
        "(export \"health_check\") (result i32) i32.const 1",
    );
    let report = instance
        .hot_swap(
            compiled(&host, manifest([]), &w),
            vec![],
            None,
            DurationMs::ZERO,
        )
        .unwrap();
    assert!(matches!(report.status, SwapStatus::RolledBack { .. }));
    assert_eq!(instance.generation().unwrap(), Generation(3));
    assert_eq!(
        instance
            .invoke(scope(), InvocationInput::Empty)
            .unwrap()
            .value,
        7
    );
}

#[test]
fn handle_serials_restart_after_activation_and_rollback() {
    for host in runtimes() {
        for (create, cap) in [
            ("buffer_new", Capability::Resources),
            ("timer_new", Capability::Timer),
        ] {
            let wat = |health| {
                format!(
                    r#"(module
                    (import "rtk" "{create}" (func $new (param i64 i64 i64) (result i64)))
                    (import "rtk" "close" (func $close (param i64 i64 i64) (result i64)))
                    (func (export "run") (result i32) (local $handle i64)
                        i64.const 1 i64.const 0 i64.const 0 call $new local.tee $handle
                        i64.const 0 i64.const 0 call $close drop
                        local.get $handle i32.wrap_i64)
                    (func (export "health_check") (result i32) i32.const {health}))"#
                )
            };
            let m = manifest([cap.clone()]);
            let instance = install(&*host, m.clone(), &wat(0), Budgets::default());
            // Serials remain monotonic across invocations within each generation,
            // even when resources are closed, and become reusable only after a swap.
            for health in [0, 1] {
                authorize(&instance, [cap.clone()]);
                for serial in 1..=3 {
                    assert_eq!(
                        instance
                            .invoke(scope(), InvocationInput::Empty)
                            .unwrap()
                            .value,
                        serial
                    );
                }
                let generation = instance.generation().unwrap();
                let report = instance
                    .hot_swap(
                        compiled(&*host, m.clone(), &wat(health)),
                        vec![],
                        None,
                        DurationMs::ZERO,
                    )
                    .unwrap();
                assert_eq!(
                    report.generation,
                    Generation(generation.0 + if health == 0 { 1 } else { 2 })
                );
                assert!(matches!(
                    (health, report.status),
                    (0, SwapStatus::Activated) | (1, SwapStatus::RolledBack { .. })
                ));
            }
            authorize(&instance, [cap]);
            assert_eq!(
                instance
                    .invoke(scope(), InvocationInput::Empty)
                    .unwrap()
                    .value,
                1
            );
        }
    }
}

#[test]
fn swapped_guest_cannot_reuse_buffer_or_timer_handles_from_state() {
    for host in runtimes() {
        for (create, consume, cap) in [
            ("buffer_new", "buffer_read", Capability::Resources),
            ("timer_new", "timer_wait", Capability::Timer),
        ] {
            let mut m = state_manifest();
            m.capabilities.insert(cap.clone());
            let wat = format!(
                r#"(module
                (import "rtk" "{create}" (func $new (param i64 i64 i64) (result i64)))
                (import "rtk" "{consume}" (func $use (param i64 i64 i64) (result i64)))
                (import "rtk" "state_len" (func $len (param i64 i64 i64) (result i64)))
                (import "rtk" "state_read" (func $read (param i64 i64 i64) (result i64)))
                (import "rtk" "state_write" (func $write (param i64 i64 i64) (result i64)))
                (memory (export "memory") 1)
                (func (export "run") (result i32)
                    i64.const 0 i64.const 0 i64.const 0 call $len i64.eqz
                    if
                        i32.const 0 i64.const 1 i64.const 0 i64.const 0 call $new i64.store
                        i64.const 0 i64.const 8 i64.const 0 call $write drop
                    else
                        i64.const 1 i64.const 0 i64.const 0 call $new drop
                        i64.const 0 i64.const 0 i64.const 8 call $read drop
                        i32.const 0 i64.load i64.const 16 i64.const 1 call $use drop
                    end i32.const 0)
                (func (export "export_state") (result i32) i32.const 0)
                (func (export "migrate") (result i32) i32.const 0)
                (func (export "health_check") (result i32) i32.const 0))"#
            );
            let instance = install(&*host, m.clone(), &wat, Budgets::default());
            authorize(&instance, [Capability::State, cap.clone()]);
            instance.invoke(scope(), InvocationInput::Empty).unwrap();
            let (a, grants) = grant_set(Generation(2), [Capability::State, cap]);
            instance
                .hot_swap(
                    compiled(&*host, m, &wat),
                    grants.into_iter().map(|g| (a.clone(), g)).collect(),
                    None,
                    DurationMs::ZERO,
                )
                .unwrap();
            assert_eq!(
                instance
                    .invoke(scope(), InvocationInput::Empty)
                    .err()
                    .unwrap()
                    .outcome(),
                Outcome::Fenced
            );
        }
    }
}

#[test]
fn exhausted_instance_can_swap_with_separate_maintenance_budget() {
    for host in runtimes() {
        let mut b = Budgets::default();
        b.invocation.fuel = 1000;
        b.instance.fuel = 1000;
        let i = install(
            &*host,
            manifest([]),
            &module(&[], "(loop $l br $l) i32.const 0"),
            b,
        );
        assert_eq!(
            i.invoke(scope(), InvocationInput::Empty)
                .err()
                .unwrap()
                .outcome(),
            Outcome::ExtensionBudgetExceeded {
                axis: MeterAxis::Fuel
            }
        );
        let report = i
            .hot_swap(
                compiled(&*host, manifest([]), &module(&[], "i32.const 17")),
                vec![],
                None,
                DurationMs::ZERO,
            )
            .unwrap();
        assert!(matches!(report.status, SwapStatus::Activated));
        assert_eq!(i.invoke(scope(), InvocationInput::Empty).unwrap().value, 17);
    }
}

#[test]
fn grants_scale_prune_expiry_and_preserve_request_binding() {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_types::Timestamp::UNIX_EPOCH));
    let budgets = Budgets {
        grants: 300,
        ..Budgets::default()
    };
    let host = WasmiHost::new();
    let i = ExtensionInstance::install(
        RegistrationId::from_bytes([4; 16]),
        compiled(
            &host,
            manifest([Capability::Output]),
            &module(
                &["emit"],
                "i64.const 0 i64.const 1 i64.const 0 call $emit drop i32.const 0",
            ),
        ),
        Placement::Endpoint,
        budgets,
        HostServices {
            clock: clock.clone(),
            ..HostServices::default()
        },
    )
    .unwrap();
    let (authority, grants) = grant_set(Generation(1), [Capability::Output]);
    for n in 0u128..300 {
        let mut grant = grants[0].clone();
        grant.invocation = Some(rtk_types::RequestId::from_bytes(n.to_be_bytes()));
        grant.expires_at = rtk_types::Timestamp::from_millis(100);
        i.grant(&authority, grant).unwrap();
    }
    assert_eq!(
        i.grant(&authority, grants[0].clone())
            .unwrap_err()
            .outcome(),
        Outcome::Overloaded
    );
    clock.advance(DurationMs::from_millis(100));
    i.grant(&authority, grants[0].clone()).unwrap();
    i.invoke(scope(), InvocationInput::Empty).unwrap();
    // Updating one tuple replaces it, even at capacity; request grants never merge.
    i.grant(&authority, grants[0].clone()).unwrap();
    i.revoke(&Capability::Output).unwrap();
    assert_eq!(
        i.invoke(scope(), InvocationInput::Empty)
            .err()
            .unwrap()
            .outcome(),
        Outcome::CapabilityAbsent
    );
}

#[test]
fn reentrant_callback_can_use_more_than_one_fuel_slice() {
    for host in runtimes() {
        let mut manifest = manifest([Capability::Resources]);
        manifest.reentrant = true;
        let w = r#"(module (import "rtk" "reenter" (func $r (param i64 i64 i64) (result i64)))
        (func (export "callback") (result i32) (local $n i32)
            i32.const 60000 local.set $n
            (loop $loop local.get $n i32.const 1 i32.sub local.tee $n br_if $loop)
            i32.const 17)
        (func (export "run") (result i32) i64.const 0 i64.const 0 i64.const 0 call $r i32.wrap_i64))"#;
        let inst = install(&*host, manifest, w, Budgets::default());
        authorize(&inst, [Capability::Resources]);
        assert_eq!(
            inst.invoke(scope(), InvocationInput::Empty).unwrap().value,
            17
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outstanding_host_call_bounds_overlap_without_affecting_another_extension() {
    for host in runtimes() {
        let w = module(
            &["timer_new", "timer_wait"],
            "i64.const 100 i64.const 0 i64.const 0 call $timer_new i64.const 0 i64.const 0 call $timer_wait drop i32.const 12",
        );
        let mut budgets = Budgets::default();
        budgets.instance.concurrency = 2;
        let instance = ExtensionInstance::install(
            RegistrationId::from_bytes([4; 16]),
            compiled(&*host, manifest([Capability::Timer]), &w),
            Placement::Endpoint,
            budgets,
            HostServices {
                async_runtime: Some(tokio::runtime::Handle::current()),
                ..HostServices::default()
            },
        )
        .unwrap();
        authorize(&instance, [Capability::Timer]);
        let other = ExtensionInstance::install(
            RegistrationId::from_bytes([5; 16]),
            compiled(&*host, manifest([]), &module(&[], "i32.const 33")),
            Placement::Endpoint,
            Budgets::default(),
            HostServices::default(),
        )
        .unwrap();
        let active = instance.clone();
        let worker =
            tokio::task::spawn_blocking(move || active.invoke(scope(), InvocationInput::Empty));
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while instance.usage().unwrap().concurrency < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            instance
                .invoke(scope(), InvocationInput::Empty)
                .err()
                .unwrap()
                .outcome(),
            Outcome::ExtensionBudgetExceeded {
                axis: MeterAxis::Concurrency
            }
        );
        assert_eq!(
            other.invoke(scope(), InvocationInput::Empty).unwrap().value,
            33
        );
        let replacement = compiled(&*host, manifest([]), &module(&[], "i32.const 22"));
        let swapper = instance.clone();
        let report = tokio::task::spawn_blocking(move || {
            swapper.hot_swap(replacement, vec![], None, DurationMs::from_secs(1))
        })
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(report.status, SwapStatus::Activated));
        assert_eq!(
            worker.await.unwrap().unwrap().value,
            12,
            "quiesce must let in-flight work finish within its deadline"
        );
        assert_eq!(
            instance
                .invoke(scope(), InvocationInput::Empty)
                .unwrap()
                .value,
            22
        );
    }
}
