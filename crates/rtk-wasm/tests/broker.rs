//! The broker-side host: header-only policy modules (PRD §16.1, §16.3, §16.4).
mod common;
use common::*;
use rtk_types::{HasOutcome, MeterAxis, Outcome, PrincipalId, RegistrationId, RequestId, SpaceId};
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

/// PRD §16.3 meters a module so it cannot overrun, not so a broker stops sequencing after a fixed
/// number of messages: the instance-wide budget of a policy that runs for the broker's life is
/// spent per window. Within a window it still refuses with the typed axis.
#[test]
fn a_spent_instance_budget_is_renewed_by_the_next_window() {
    let s = scope();
    for host in runtimes() {
        let clock = rtk_env::ManualClock::new(rtk_types::Timestamp::from_millis(1_000_000));
        let mut budgets = Budgets::default();
        budgets.instance.wall_clock = rtk_types::DurationMs::from_millis(20);
        let policy = BrokerMetadataHost::install(
            compiled(
                &*host,
                broker_manifest(),
                &module(&["metadata_len"], "i32.const 0"),
            ),
            RegistrationId::from_bytes([7; 16]),
            budgets,
            HostServices {
                clock: std::sync::Arc::new(clock.clone()),
                ..HostServices::default()
            },
            BrokerPolicy {
                operation: s.operation.clone(),
                principal: PrincipalId::from_bytes([8; 16]),
                spaces: [s.space].into(),
            },
        )
        .unwrap();
        let header = public_header(s.space, s.request);
        let spent = (0..1000)
            .map(|_| policy.admit(&header))
            .find_map(Result::err)
            .expect("each admission costs at least a millisecond of the instance's wall clock");
        assert_eq!(
            spent.outcome(),
            Outcome::ExtensionBudgetExceeded {
                axis: MeterAxis::WallClock
            }
        );
        clock.advance(BROKER_BUDGET_WINDOW);
        assert!(
            policy.admit(&header).is_ok(),
            "the next window admits again"
        );
    }
}

/// Each message's grant is consumed at admission and never ambient: a message refused before its
/// module runs leaves no grant behind to count against the grants later messages need.
#[test]
fn a_message_refused_at_admission_leaves_no_grant_behind() {
    let s = scope();
    for host in runtimes() {
        let mut budgets = Budgets {
            grants: 4,
            ..Budgets::default()
        };
        // Too small for the runtime's reservation: every invocation is refused at admission.
        budgets.invocation.host_allocation = 1024;
        let policy = policy_host(&*host, "i32.const 0", budgets);
        for message in 0..10u8 {
            let header = public_header(s.space, RequestId::from_bytes([message; 16]));
            assert_eq!(
                policy.admit(&header).unwrap_err().outcome(),
                Outcome::ExtensionBudgetExceeded {
                    axis: MeterAxis::HostAllocation
                },
                "refused for its own reason, not for grants earlier refusals left behind"
            );
        }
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
