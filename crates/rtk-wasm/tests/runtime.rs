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
        assert_eq!(out.logs[0].len(), 1024);
        assert!(!out.logs[0].chars().any(char::is_control));
        assert!(out.logs[0].starts_with("hello??"));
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
    let module = compiled(
        &host,
        m,
        "(module (func (export \"run\") (result i32) i32.const 0))",
    );
    assert_eq!(
        ExtensionInstance::install(
            rtk_types::RegistrationId::from_bytes([1; 16]),
            module,
            Placement::Endpoint,
            Budgets::default(),
            HostServices::default()
        )
        .err()
        .unwrap()
        .outcome(),
        Outcome::CapabilityAbsent
    );
}
#[test]
fn modules_are_validated_before_instantiation() {
    for w in [
        "(module (func $s (loop $l br $l)) (start $s))",
        "(module (import \"wasi_snapshot_preview1\" \"fd_write\" (func)) (func (export \"run\") (result i32) i32.const 0))",
        "(module (memory 5000) (func (export \"run\") (result i32) i32.const 0))",
    ] {
        let bytes = wat::parse_str(w).unwrap();
        assert!(validate_module(&bytes, &manifest([])).is_err());
    }
    assert!(validate_module(b"(module)", &manifest([])).is_err());
    assert!(validate_module(&vec![0; MAX_MODULE_BYTES + 1], &manifest([])).is_err());
}
proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]
    #[test]
    fn arbitrary_modules_and_host_offsets_never_panic(bytes in proptest::collection::vec(any::<u8>(),0..4096),ptr in any::<i64>(),len in any::<i64>()){
        let _=validate_module(&bytes,&manifest([]));
        let w=module(&["emit"],&format!("i64.const {ptr} i64.const {len} i64.const 0 call $emit drop i32.const 0"));
        let instance=install(&WasmiHost::new(),manifest([Capability::Output]),&w,Budgets::default());authorize(&instance,[Capability::Output]);let _=instance.invoke(scope(),InvocationInput::Empty);
    }
}
