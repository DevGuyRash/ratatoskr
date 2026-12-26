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
            options: None,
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
                options: None,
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
            options: None,
            operation: "test.example.other".parse().unwrap(),
            principal: PrincipalId::from_bytes([8; 16]),
            spaces: [s.space].into(),
        },
    );
    assert!(result.is_err());
}

fn configured(
    host: &dyn ExtensionHost,
    manifest: Manifest,
    wat: &str,
    options: BrokerOptions,
) -> Result<BrokerMetadataHost> {
    let s = scope();
    BrokerMetadataHost::install(
        compiled(host, manifest, wat),
        RegistrationId::from_bytes([7; 16]),
        Budgets::default(),
        HostServices::default(),
        BrokerPolicy {
            operation: s.operation,
            principal: s.principal,
            spaces: [s.space].into(),
            options: Some(options),
        },
    )
}

#[test]
fn structured_results_need_authority_and_reserved_bits_refuse() {
    let s = scope();
    let header = public_header(s.space, s.request);
    for host in runtimes() {
        // Three per minute, normal at most, unwoken subscribers use cursors.
        let options = BrokerOptions {
            decisions: true,
            ..Default::default()
        };
        let legacy = policy_host(&*host, "i32.const 58", Budgets::default());
        assert_eq!(
            legacy.admit(&header).unwrap_err().outcome(),
            Outcome::PolicyDenied
        );
        for value in [58, 59, -1, 1 << 20] {
            let policy = configured(
                &*host,
                broker_manifest(),
                &module(&[], &format!("i32.const {value}")),
                options.clone(),
            )
            .unwrap();
            if value == 58 {
                assert_eq!(
                    policy.decide(&header).unwrap(),
                    BrokerDecision {
                        wake_ceiling: Some(rtk_types::WakeLevel::Normal),
                        per_minute: Some(3),
                        cursor_unwoken: true
                    }
                );
            } else {
                assert_eq!(
                    policy.decide(&header).unwrap_err().outcome(),
                    Outcome::PolicyDenied
                );
            }
        }
    }
}

fn reducer_manifest() -> Manifest {
    let mut m = broker_manifest();
    m.capabilities.insert(Capability::State);
    m.state = Some(StateSchema {
        name: "test.example.counter".parse().unwrap(),
        max_bytes: 16,
    });
    m
}

fn reducer(migrate: &str, health: &str) -> String {
    format!(
        r#"(module
        (import "rtk" "state_len" (func $len (param i64 i64 i64) (result i64)))
        (import "rtk" "state_write" (func $write (param i64 i64 i64) (result i64)))
        (memory (export "memory") 1)
        (func (export "run") (result i32)
            i64.const 0 i64.const 0 i64.const 0 call $len i64.eqz
            if (result i32)
                i64.const 0 i64.const 1 i64.const 0 call $write drop i32.const 0
            else
                i64.const 0 i64.const 0 i64.const 0 call $len i32.wrap_i64 i32.const 4 i32.shl
            end)
        (func (export "export_state") (result i32) i32.const 0)
        (func (export "migrate") (result i32) {migrate})
        (func (export "health_check") (result i32) {health}))"#
    )
}

#[test]
fn reducer_requires_its_own_grant_and_remembers_only_covered_submissions() {
    let s = scope();
    let header = public_header(s.space, s.request);
    for host in runtimes() {
        let wat = reducer("i32.const 0", "i32.const 0");
        assert!(configured(&*host, reducer_manifest(), &wat, BrokerOptions::default()).is_err());
        let policy = configured(
            &*host,
            reducer_manifest(),
            &wat,
            BrokerOptions {
                decisions: true,
                reducer: true,
                rank: None,
            },
        )
        .unwrap();
        policy
            .admit(&public_header(SpaceId::from_bytes([9; 16]), s.request))
            .unwrap();
        assert_eq!(policy.decide(&header).unwrap().per_minute, None);
        assert_eq!(policy.decide(&header).unwrap().per_minute, Some(1));
    }
}

#[test]
fn ranking_input_is_the_listed_card_of_the_granted_space() {
    let s = scope();
    let mut manifest = broker_manifest();
    let mut rank = manifest.operations[0].clone();
    rank.name = "test.example.rank".parse().unwrap();
    rank.export = "rank".into();
    let options = BrokerOptions {
        rank: Some(rank.name.clone()),
        ..Default::default()
    };
    manifest.operations.push(rank);
    let mut card = rtk_proto::Card {
        subject: rtk_proto::CardSubject::Space(s.space),
        version: 1,
        name: "Listed".into(),
        description: "description".into(),
        capabilities: vec![],
        accepted_operations: vec![],
        join_mode: None,
        admission_key: None,
        label: Some(rtk_types::ConfidentialityLabel::OpenSealed),
        label_history: String::new(),
        owner: s.principal,
        egress: Some(rtk_proto::EgressSummary::default()),
        availability: None,
        gateway: None,
        handle: None,
        issued_at: rtk_types::Timestamp::from_millis(100),
    };
    let wat = r#"(module
        (import "rtk" "metadata_len" (func $len (param i64 i64 i64) (result i64)))
        (memory (export "memory") 1)
        (func (export "run") (result i32) unreachable)
        (func (export "rank") (result i32) i64.const 0 i64.const 0 i64.const 0 call $len i32.wrap_i64))"#;
    for host in runtimes() {
        let policy = configured(&*host, manifest.clone(), wat, options.clone()).unwrap();
        card.subject = rtk_proto::CardSubject::Space(s.space);
        assert_eq!(
            policy.score(&card).unwrap() as usize,
            rtk_codec::to_vec(&card).unwrap().len()
        );
        card.subject = rtk_proto::CardSubject::Principal(s.principal);
        assert_eq!(
            policy.score(&card).unwrap_err().outcome(),
            Outcome::PolicyDenied
        );
    }
}

#[test]
fn live_reducer_migrates_and_each_failed_step_restores_the_snapshot() {
    use rtk_types::{DurationMs, Generation};
    let s = scope();
    let header = public_header(s.space, s.request);
    for host in runtimes() {
        let policy = configured(
            &*host,
            reducer_manifest(),
            &reducer("i32.const 0", "i32.const 0"),
            BrokerOptions {
                decisions: true,
                reducer: true,
                rank: None,
            },
        )
        .unwrap();
        policy.admit(&header).unwrap();
        let candidate = |migration: &str, health: &str| {
            compiled(&*host, reducer_manifest(), &reducer(migration, health))
        };
        let write_two = "i64.const 0 i64.const 2 i64.const 0 call $write drop i32.const 0";
        let check_one = "i64.const 0 i64.const 0 i64.const 0 call $len i64.const 1 i64.ne";
        let mut generation = 1;
        for (migration, health, publishes) in [
            ("i32.const 1", "i32.const 0", false),
            (write_two, check_one, false),
            (write_two, "i32.const 0", true),
        ] {
            let mut attempted = false;
            let report = policy
                .hot_swap(candidate(migration, health), DurationMs::ZERO, || {
                    attempted = true;
                    Err(Error::Host)
                })
                .unwrap();
            assert_eq!(attempted, publishes);
            assert!(matches!(report.status, SwapStatus::RolledBack { .. }));
            assert_eq!(report.old_generation, Generation(generation));
            generation += 2;
            assert_eq!(report.generation, Generation(generation));
            assert!(report.effects.is_empty());
            assert_eq!(policy.decide(&header).unwrap().per_minute, Some(1));
        }
        let migrate = format!("{check_one} if i32.const 1 return end {write_two}");
        let report = policy
            .hot_swap(candidate(&migrate, "i32.const 0"), DurationMs::ZERO, || {
                Ok(())
            })
            .unwrap();
        assert!(matches!(report.status, SwapStatus::Activated));
        assert_eq!(report.generation, Generation(generation + 1));
        assert_eq!(policy.decide(&header).unwrap().per_minute, Some(2));
    }
}
