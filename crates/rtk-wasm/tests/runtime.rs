mod common;
use common::*;
use proptest::prelude::*;
use rtk_types::{HasOutcome, MeterAxis, Outcome};
use rtk_wasm::*;

#[test]
fn same_modules_run_on_each_runtime_and_install_grants_no_authority() {
    for host in runtimes() {
        let w = module(
            &["emit"],
            "i64.const 0 i64.const 5 i64.const 0 call $emit drop i32.const 42",
        );
        let instance = install(
            &*host,
            manifest([Capability::Output]),
            &w,
            Budgets::default(),
        );
        assert_eq!(
            instance
                .invoke(scope(), InvocationInput::Empty)
                .err()
                .unwrap()
                .outcome(),
            Outcome::CapabilityAbsent
        );
        authorize(&instance, [Capability::Output]);
        let out = instance.invoke(scope(), InvocationInput::Empty).unwrap();
        assert_eq!(out.value, 42);
        assert_eq!(&*out.output[0].bytes, b"hello");
        assert_eq!(out.output[0].trust_floor, TrustFloor::External);
        assert_eq!(
            out.output[0].provenance.instance,
            instance.declaration().unwrap().instance
        );
        let usage = instance.usage().unwrap();
        assert_eq!(usage.handles, 0);
        assert_eq!(usage.memory, 0);
        assert_eq!(usage.host_allocation, 0);
        assert_eq!(usage.concurrency, 0);
    }
}
#[test]
fn each_non_network_budget_traps_and_releases_resources() {
    let cases = [
        (
            MeterAxis::Fuel,
            module(&[], "(loop $l br $l) i32.const 0"),
            vec![],
        ),
        (
            MeterAxis::WallClock,
            module(&[], "(loop $l br $l) i32.const 0"),
            vec![],
        ),
        (
            MeterAxis::LinearMemory,
            module(&[], "i32.const 2 memory.grow drop i32.const 0"),
            vec![],
        ),
        (
            MeterAxis::HostAllocation,
            module(
                &["buffer_new"],
                "i64.const 2000000 i64.const 0 i64.const 0 call $buffer_new drop i32.const 0",
            ),
            vec![Capability::Resources],
        ),
        (
            MeterAxis::Handles,
            module(
                &["buffer_new"],
                "i64.const 1 i64.const 0 i64.const 0 call $buffer_new drop i64.const 1 i64.const 0 i64.const 0 call $buffer_new drop i32.const 0",
            ),
            vec![Capability::Resources],
        ),
        (
            MeterAxis::Output,
            module(
                &["emit"],
                "i64.const 0 i64.const 7 i64.const 0 call $emit drop i32.const 0",
            ),
            vec![Capability::Output],
        ),
        (MeterAxis::Concurrency, module(&[], "i32.const 0"), vec![]),
    ];
    for host in runtimes() {
        for (axis, w, caps) in &cases {
            let mut budgets = Budgets::default();
            match axis {
                MeterAxis::Fuel => budgets.invocation.fuel = 1000,
                MeterAxis::WallClock => {
                    budgets.invocation.fuel = u64::MAX;
                    budgets.instance.fuel = u64::MAX;
                    budgets.invocation.wall_clock = rtk_types::DurationMs::from_millis(20);
                }
                MeterAxis::LinearMemory => budgets.invocation.memory = 65536,
                MeterAxis::HostAllocation => budgets.invocation.host_allocation = 256 * 1024,
                MeterAxis::Handles => budgets.invocation.handles = 1,
                MeterAxis::Output => budgets.invocation.output = 3,
                MeterAxis::Concurrency => budgets.instance.concurrency = 0,
                _ => unreachable!(),
            }
            let instance = install(&*host, manifest(caps.clone()), w, budgets);
            authorize(&instance, caps.clone());
            let err = instance
                .invoke(scope(), InvocationInput::Empty)
                .err()
                .unwrap();
            assert_eq!(
                err.outcome(),
                Outcome::ExtensionBudgetExceeded { axis: *axis },
                "{:?} {axis:?}: {err}",
                host.runtime()
            );
            let usage = instance.usage().unwrap();
            assert_eq!(usage.memory, 0);
            assert_eq!(usage.handles, 0);
            assert_eq!(usage.host_allocation, 0);
            assert_eq!(usage.concurrency, 0);
            assert_eq!(instance.active_invocations().unwrap(), 0);
            let healthy = ExtensionInstance::install(
                rtk_types::RegistrationId::from_bytes([6; 16]),
                compiled(&*host, manifest([]), &module(&[], "i32.const 19")),
                Placement::Endpoint,
                Budgets::default(),
                HostServices::default(),
            )
            .unwrap();
            assert_eq!(
                healthy
                    .invoke(scope(), InvocationInput::Empty)
                    .unwrap()
                    .value,
                19
            );
        }
    }
}
#[test]
fn handles_close_on_trap_and_logs_are_sanitized() {
    for host in runtimes() {
        let w = module(
            &["buffer_new"],
            "i64.const 100 i64.const 0 i64.const 0 call $buffer_new drop unreachable",
        );
        let instance = install(
            &*host,
            manifest([Capability::Resources]),
            &w,
            Budgets::default(),
        );
        authorize(&instance, [Capability::Resources]);
        assert!(instance.invoke(scope(), InvocationInput::Empty).is_err());
        assert_eq!(instance.usage().unwrap().handles, 0);
        let w = module(
            &["log"],
            "i64.const 0 i64.const 2000 i64.const 0 call $log drop i32.const 0",
        );
        let instance = install(&*host, manifest([Capability::Log]), &w, Budgets::default());
        authorize(&instance, [Capability::Log]);
        let out = instance.invoke(scope(), InvocationInput::Empty).unwrap();
        assert_eq!(out.logs()[0].len(), 1024);
        let mut declared = manifest([Capability::Log]);
        assert_eq!(
            out.logs_for_export(&declared, "logs.example", u64::MAX)
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
        // Exported only where the exporter's own manifest declares it, and within its limit.
        declared.log_destinations.insert("logs.example".into());
        assert_eq!(
            out.logs_for_export(&declared, "logs.example", 1024)
                .unwrap(),
            out.logs()
        );
        assert!(
            out.logs_for_export(&declared, "logs.example", 1023)
                .unwrap()
                .is_empty()
        );
        assert!(!out.logs()[0].chars().any(char::is_control));
        assert!(out.logs()[0].starts_with("hello??"));
    }
}
#[test]
fn binding_checks_space_principal_operation_invocation_expiry_and_revocation() {
    let w = module(
        &["emit"],
        "i64.const 0 i64.const 5 i64.const 0 call $emit drop i32.const 0",
    );
    let instance = install(
        &WasmiHost::new(),
        manifest([Capability::Output]),
        &w,
        Budgets::default(),
    );
    authorize(&instance, [Capability::Output]);
    let mut wrong = scope();
    wrong.space = rtk_types::SpaceId::from_bytes([9; 16]);
    assert_eq!(
        instance
            .invoke(wrong, InvocationInput::Empty)
            .err()
            .unwrap()
            .outcome(),
        Outcome::CapabilityAbsent
    );
    let mut wrong = scope();
    wrong.principal = rtk_types::PrincipalId::from_bytes([9; 16]);
    assert!(instance.invoke(wrong, InvocationInput::Empty).is_err());
    instance.revoke(&Capability::Output).unwrap();
    assert!(instance.invoke(scope(), InvocationInput::Empty).is_err());
    let (a, mut g) = grant_set(instance.generation().unwrap(), [Capability::Output]);
    g[0].expires_at = rtk_types::Timestamp::UNIX_EPOCH;
    assert!(instance.grant(&a, g[0].clone()).is_err());
    g[0].expires_at = a.expires_at;
    g[0].invocation = Some(rtk_types::RequestId::from_bytes([8; 16]));
    instance.grant(&a, g[0].clone()).unwrap();
    assert!(instance.invoke(scope(), InvocationInput::Empty).is_err());
}
#[test]
fn plaintext_requires_inventory_and_broker_never_imports_body() {
    let host = WasmiHost::new();
    let w = module(
        &["plaintext_len"],
        "i64.const 0 i64.const 0 i64.const 0 call $plaintext_len i32.wrap_i64",
    );
    let instance = install(
        &host,
        manifest([Capability::Plaintext]),
        &w,
        Budgets::default(),
    );
    authorize(&instance, [Capability::Plaintext]);
    let input = || InvocationInput::Endpoint {
        header: None,
        plaintext: zeroize::Zeroizing::new(b"body".to_vec()),
    };
    assert!(instance.invoke(scope(), input()).is_err());
    instance
        .acknowledge_declaration(instance.declaration().unwrap())
        .unwrap();
    assert_eq!(instance.invoke(scope(), input()).unwrap().value, 4);
    let mut m = manifest([Capability::Plaintext]);
    m.side = Side::Broker;
    assert!(m.validate().is_err());
    let m = manifest([Capability::Network {
        origin: "https://example.com".into(),
    }]);
    let key = signer();
    // Even deliberately invalid WASM is refused for placement BEFORE the VM parser.
    let package = ExtensionPackage::sign(m, vec![1, 2, 3], &key).unwrap();
    for host in runtimes() {
        assert_eq!(
            host.compile(
                &package,
                &key.verifying_key(),
                rtk_crypto::sha256(&package.wasm),
                Placement::Endpoint
            )
            .err()
            .unwrap()
            .outcome(),
            Outcome::CapabilityAbsent
        );
    }
}
#[test]
fn modules_are_validated_before_instantiation() {
    for w in [
        "(module (func $s (loop $l br $l)) (start $s))",
        "(module (import \"wasi_snapshot_preview1\" \"fd_write\" (func)) (func (export \"run\") (result i32) i32.const 0))",
        "(module (memory 5000) (func (export \"run\") (result i32) i32.const 0))",
    ] {
        let bytes = wat::parse_str(w).unwrap();
        assert!(compile_bytes(bytes).is_err());
    }
    assert!(compile_bytes(b"(module)".to_vec()).is_err());
    assert!(compile_bytes(vec![0; MAX_MODULE_BYTES + 1]).is_err());
}
proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]
    #[test]
    fn arbitrary_modules_and_host_offsets_never_panic(bytes in proptest::collection::vec(any::<u8>(),0..4096),ptr in any::<i64>(),len in any::<i64>(),kind in any::<i64>()){
        let _=compile_bytes(bytes);
        let w=module(&["emit"],&format!("i64.const {ptr} i64.const {len} i64.const {kind} call $emit drop i32.const 0"));
        let instance=install(&WasmiHost::new(),manifest([Capability::Output]),&w,Budgets::default());authorize(&instance,[Capability::Output]);let _=instance.invoke(scope(),InvocationInput::Empty);
    }
}

#[test]
fn unknown_or_unbuilt_runtime_is_absent() {
    let error = select_runtime("first-party").err().unwrap();
    assert_eq!(error, Error::InterpreterGate);
    for condition in [
        "spec-suite",
        "differential-fuzzing",
        "independent review",
        "named owner",
    ] {
        assert!(error.to_string().contains(condition));
    }
    assert_eq!(
        select_runtime("unknown").err().unwrap().outcome(),
        Outcome::CapabilityAbsent
    );
    assert_eq!(
        select_runtime("homemade").err().unwrap().outcome(),
        Outcome::CapabilityAbsent
    );
    #[cfg(not(feature = "wasmtime"))]
    assert_eq!(
        select_runtime("wasmtime").err().unwrap().outcome(),
        Outcome::CapabilityAbsent
    );
}
#[test]
fn differential_numeric_results_and_traps() {
    for body in [
        "i32.const 2147483647 i32.const 1 i32.add",
        "f32.const nan:0x1234 f32.const 1 f32.add i32.reinterpret_f32",
        "i32.const 10 i32.const 0 i32.div_s",
        "i32.const 65536 i32.load",
    ] {
        let mut expected = None;
        for host in runtimes() {
            let inst = install(&*host, manifest([]), &module(&[], body), Budgets::default());
            let result = inst
                .invoke(scope(), InvocationInput::Empty)
                .map(|v| v.value)
                .map_err(|e| e.outcome());
            if let Some(expected) = &expected {
                assert_eq!(&result, expected, "{body}");
            } else {
                expected = Some(result);
            }
        }
    }
}
#[test]
fn minimum_integer_kind_is_refused_without_panicking() {
    let inst = install(
        &WasmiHost::new(),
        manifest([Capability::Output]),
        &module(
            &["emit"],
            "i64.const 0 i64.const 1 i64.const -9223372036854775808 call $emit drop i32.const 0",
        ),
        Budgets::default(),
    );
    authorize(&inst, [Capability::Output]);
    assert!(inst.invoke(scope(), InvocationInput::Empty).is_err());
}

#[test]
fn concurrent_invocations_cannot_overspend_instance_fuel() {
    for host in runtimes() {
        let mut budgets = Budgets::default();
        budgets.invocation.fuel = 1000;
        budgets.instance.fuel = 5000;
        let instance = install(
            &*host,
            manifest([]),
            &module(&[], "(loop $loop br $loop) i32.const 0"),
            budgets,
        );
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        std::thread::scope(|threads| {
            let mut workers = vec![];
            for _ in 0..8 {
                let instance = instance.clone();
                let barrier = barrier.clone();
                workers.push(threads.spawn(move || {
                    barrier.wait();
                    instance
                        .invoke(scope(), InvocationInput::Empty)
                        .err()
                        .unwrap()
                        .outcome()
                }));
            }
            for w in workers {
                assert!(matches!(
                    w.join().unwrap(),
                    Outcome::ExtensionBudgetExceeded {
                        axis: MeterAxis::Fuel | MeterAxis::Concurrency
                    }
                ));
            }
        });
        assert!(instance.usage().unwrap().fuel <= 5000);
        assert_eq!(instance.active_invocations().unwrap(), 0);
    }
}

#[test]
fn broker_input_contains_only_scoped_public_metadata() {
    use rtk_proto::*;
    use rtk_types::*;
    let s = scope();
    let mut header = PublicHeader {
        space: s.space,
        thread: ThreadId::from_bytes([5; 16]),
        sender_device: DeviceId::from_bytes([6; 16]),
        kind: Kind::Text,
        op_class: OpClass::Inform,
        request_id: s.request,
        parent_request: None,
        ancestry_digest: AncestryDigest::root(&s.space, &s.request),
        hop_count: 0,
        claimed_state_change: None,
        claim_generation: Generation(1),
        size_bucket: SizeBucket(1024),
        audience: Audience::ThreadSubscribers,
        wake_requested: WakeLevel::None,
        wake_targets: Default::default(),
        budget_claim: None,
        burn_class: HeaderBurnClass::default(),
        retention_class: RetentionClass::default(),
        effect_class: None,
        idempotency_key: IdempotencyKey([0; 16]),
        file_commitment: None,
        content_commitment: rtk_crypto::ContentCommitment([0; 32]),
        policy_generation: Generation(1),
        capability_ref: None,
        prev_link: ChainLink::GENESIS,
    };
    let mut m = manifest([Capability::Metadata]);
    m.side = Side::Broker;
    let w = module(
        &["metadata_len"],
        "i64.const 0 i64.const 0 i64.const 0 call $metadata_len i32.wrap_i64",
    );
    let instance = ExtensionInstance::install(
        RegistrationId::from_bytes([4; 16]),
        compiled(&WasmiHost::new(), m, &w),
        Placement::Broker,
        Budgets::default(),
        HostServices::default(),
    )
    .unwrap();
    authorize(&instance, [Capability::Metadata]);
    assert_eq!(
        instance
            .invoke(s.clone(), InvocationInput::Broker(header.clone()))
            .unwrap()
            .value as usize,
        rtk_codec::to_vec(&header).unwrap().len()
    );
    header.space = SpaceId::from_bytes([9; 16]);
    assert_eq!(
        instance
            .invoke(s, InvocationInput::Broker(header))
            .err()
            .unwrap()
            .outcome(),
        Outcome::TargetMismatch
    );
}

fn compile_bytes(bytes: Vec<u8>) -> Result<CompiledExtension> {
    let key = signer();
    let pin = rtk_crypto::sha256(&bytes);
    let p = ExtensionPackage::sign(manifest([]), bytes, &key)?;
    WasmiHost::new().compile(&p, &key.verifying_key(), pin, Placement::Endpoint)
}

#[test]
fn differential_structural_and_resource_corpus() {
    let cases = [
        (
            r#"(module (func $f (param i32) (result i32) local.get 0 i32.eqz if (result i32) i32.const 7 else local.get 0 i32.const 1 i32.sub call $f end) (func (export "run") (result i32) i32.const 16 call $f))"#,
            Ok(7),
        ),
        (
            r#"(module (func $f (result i32) call $f) (func (export "run") (result i32) call $f))"#,
            Err(Outcome::Failed),
        ),
        (
            r#"(module (memory (export "memory") 1 2) (func (export "run") (result i32) i32.const 1 memory.grow drop memory.size))"#,
            Ok(2),
        ),
        (
            r#"(module (memory (export "memory") 1) (func (export "run") (result i32) i32.const 0 i32.const 42 i32.const 8 memory.fill i32.const 16 i32.const 0 i32.const 8 memory.copy i32.const 16 i32.load8_u))"#,
            Ok(42),
        ),
        (
            r#"(module (type $t (func (result i32))) (table 1 2 funcref) (func $f (result i32) i32.const 9) (elem (i32.const 0) $f) (func (export "run") (result i32) i32.const 1 ref.null func i32.const 1 table.fill i32.const 0 call_indirect (type $t)))"#,
            Err(Outcome::Failed),
        ),
        (
            r#"(module (type $t (func (result i32))) (table 1 funcref) (func $f (param i32) (result i32) local.get 0) (elem (i32.const 0) $f) (func (export "run") (result i32) i32.const 0 call_indirect (type $t)))"#,
            Err(Outcome::Failed),
        ),
        (
            r#"(module (table 1 2 funcref) (func (export "run") (result i32) ref.null func i32.const 1 table.grow drop table.size))"#,
            Ok(2),
        ),
        (
            r#"(module (func (export "run") (result i32) (loop $l br $l) i32.const 0))"#,
            Err(Outcome::ExtensionBudgetExceeded {
                axis: MeterAxis::Fuel,
            }),
        ),
    ];
    for host in runtimes() {
        for (wat, expected) in &cases {
            let instance = install(&*host, manifest([]), wat, Budgets::default());
            let actual = instance
                .invoke(scope(), InvocationInput::Empty)
                .map(|v| v.value)
                .map_err(|e| e.outcome());
            assert_eq!(&actual, expected, "{:?}: {wat}", host.runtime());
        }
    }
}
