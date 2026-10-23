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
