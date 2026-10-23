//! The broker-side host: header-only policy modules (PRD §16.1, §16.3, §16.4).
mod common;
use common::*;
use rtk_types::{HasOutcome, MeterAxis, Outcome, PrincipalId, RegistrationId, SpaceId};
use rtk_wasm::*;

fn broker_manifest() -> Manifest {
    let mut m = manifest([Capability::Metadata]);
    m.side = Side::Broker;
    m
}
fn policy_host(host: &dyn ExtensionHost, body: &str, budgets: Budgets) -> BrokerMetadataHost {
    let s = scope();
    BrokerMetadataHost::install(
        compiled(host, broker_manifest(), &module(&["metadata_len"], body)),
        RegistrationId::from_bytes([7; 16]),
        budgets,
        HostServices::default(),
        BrokerPolicy {
            operation: s.operation,
            principal: PrincipalId::from_bytes([8; 16]),
            spaces: [s.space].into(),
        },
    )
    .unwrap()
}

#[test]
fn the_verdict_is_the_modules_and_only_covered_spaces_are_judged() {
    let s = scope();
    for host in runtimes() {
        let admits = policy_host(&*host, "i32.const 0", Budgets::default());
        let refuses = policy_host(&*host, "i32.const 1", Budgets::default());
        let covered = public_header(s.space, s.request);
        assert!(admits.admit(&covered).is_ok());
        assert_eq!(
            refuses.admit(&covered).unwrap_err().outcome(),
            Outcome::PolicyDenied
        );
        // A message in a space the operator did not list is never shown to the module.
        let elsewhere = public_header(SpaceId::from_bytes([9; 16]), s.request);
        assert!(refuses.admit(&elsewhere).is_ok());
    }
}

#[test]
fn a_policy_that_cannot_be_evaluated_never_admits() {
    let s = scope();
    for host in runtimes() {
        let mut budgets = Budgets::default();
        budgets.invocation.fuel = 1000;
        let looping = policy_host(&*host, "(loop $l br $l) i32.const 0", budgets);
        assert_eq!(
            looping
                .admit(&public_header(s.space, s.request))
                .unwrap_err()
                .outcome(),
            Outcome::ExtensionBudgetExceeded {
                axis: MeterAxis::Fuel
            }
        );
        // The same instance judges the next message: a trap releases everything it held.
        assert!(
            looping
                .admit(&public_header(s.space, s.request))
                .is_err_and(|e| e.outcome()
                    == Outcome::ExtensionBudgetExceeded {
                        axis: MeterAxis::Fuel
                    })
        );
    }
}

#[test]
fn the_deciding_operation_must_be_one_the_module_declares() {
    let s = scope();
    let host = WasmiHost::new();
    let result = BrokerMetadataHost::install(
        compiled(
            &host,
            broker_manifest(),
            &module(&["metadata_len"], "i32.const 0"),
        ),
        RegistrationId::from_bytes([7; 16]),
        Budgets::default(),
        HostServices::default(),
        BrokerPolicy {
            operation: "test.example.other".parse().unwrap(),
            principal: PrincipalId::from_bytes([8; 16]),
            spaces: [s.space].into(),
        },
    );
    assert!(result.is_err());
}
