//! §15.4 actual endpoint transactions and broker decisions against the rehearsal.
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-sdk/tests/common/world.rs"]
mod world;

use common::WAIT;
use rtk_delivery::{BudgetCommand, BudgetId, BudgetMode, CostInput, CredentialControl, PriceTable};
use rtk_env::MemorySink;
use rtk_harness::{Error, TraceFailure, secrets::Canary, trace::*};
use rtk_types::{DurationMs, Generation, HasOutcome, Outcome, PrincipalId, Timestamp, WakeLevel};
use std::sync::Arc;

fn verify_each(records: &[rtk_env::TraceRecord], expected: &[&str]) -> Result<(), Error> {
    check_runtime_trace(records, expected)?;
    let mut altered = records.to_vec();
    for index in 0..records.len() {
        altered[index].decision.push(0);
        assert!(matches!(check_runtime_trace(&altered, expected),
            Err(Error::Trace {index: at, kind: TraceFailure::Decision}) if at == index));
        altered[index].decision.pop();
    }
    Ok(())
}

fn about_devices(record: &rtk_env::TraceRecord) -> bool {
    [
        rtk_sdk::controller_trace::MACHINE,
        rtk_broker::identity_trace::MACHINE,
    ]
    .contains(&record.machine.as_str())
}

/// The other records, once those about devices and controllers, which any step can need, replayed.
fn without_devices(records: Vec<rtk_env::TraceRecord>) -> Vec<rtk_env::TraceRecord> {
    let (about, others): (Vec<_>, Vec<_>) = records.into_iter().partition(about_devices);
    if !about.is_empty() {
        let expected: Vec<_> = about.iter().map(|record| record.machine.as_str()).collect();
        verify_each(&about, &expected).unwrap();
    }
    others
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_posture_is_replayed_only_with_explicit_memory_capture() {
    let w = world::world().await;
    let space = world::bare_space(&w).await;
    let endpoint = &w.alice.endpoint;
    let public = Arc::new(MemorySink::new());
    let private = Arc::new(MemorySink::new());
    assert!(endpoint.trace_decisions(public.clone()));
    assert!(endpoint.trace_private_consent(private.clone()));
    endpoint
        .check_notify_registration(space, "slack".into())
        .await
        .unwrap();
    use rtk_proto::{ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject};
    let deny = ConsentRule::new(
        ConsentSubject::Principal(w.alice.principal),
        ConsentAction::SpacePosture,
        ConsentDecision::Deny,
        None,
        ConsentScope::Space(space),
        None,
        false,
        None,
        None,
    )
    .unwrap();
    // Preserve every existing allowance exactly. Only add the new denial.
    let mut manifest = endpoint
        .consent_manifest(w.alice.principal)
        .await
        .unwrap()
        .unwrap()
        .statement;
    manifest.base_version = Some(manifest.version);
    manifest.version += 1;
    manifest.rules.push(deny);
    endpoint
        .configure_consent(Some(manifest), None)
        .await
        .unwrap();
    assert!(
        endpoint
            .check_notify_registration(space, "slack".into())
            .await
            .is_err()
    );
    let mut records = private.take();
    assert!(
        public
            .take()
            .iter()
            .all(|r| r.machine != "runtime.consent.private")
    );
    world::shutdown(w).await;
    let expected = ["runtime.consent.private"; 4];
    verify_each(&records, &expected).unwrap();
    for (row, allow) in records.iter().zip([true, true, false, false]) {
        assert_eq!(
            rtk_codec::from_slice::<rtk_policy::ConsentResult>(&row.decision)
                .unwrap()
                .is_allow(),
            allow
        );
    }
    records[2].decision = records[0].decision.clone();
    assert!(matches!(
        check_runtime_trace(&records, &expected),
        Err(Error::Trace {
            index: 2,
            kind: TraceFailure::Decision
        })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wss_register_falls_back_without_recording_names_or_values() {
    let w = world::world().await;
    let broker = Arc::new(MemorySink::new());
    let local = Arc::new(MemorySink::new());
    assert!(w.broker.trace_decisions(broker.clone()));
    let space = world::bare_space(&w).await;
    let endpoint = &w.alice.endpoint;
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    assert!(endpoint.trace_decisions(local.clone()));
    let name = "private register canary";
    let first = b"first sealed value canary";
    let last = b"last sealed value canary";
    let mut prior = None;
    let mut writes = Vec::new();
    for value in [first.as_slice(), last.as_slice()] {
        let id = endpoint
            .write_register(space, thread, name.into(), value.to_vec(), prior)
            .await
            .unwrap();
        let seq = w.client.wait_accepted(id, WAIT).await.unwrap();
        let current = endpoint
            .register(space, name.into())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.seq, seq);
        assert_eq!(current.value, value);
        prior = Some(seq);
        writes.push(endpoint.sent_ref(id).await.unwrap());
    }
    endpoint.burn_local(writes[1]).await.unwrap();
    // The burn ends the epoch (§8.1), and this device sends the commit for it by itself. Read only
    // once the broker has that commit, so that its attempt has one place in the record.
    let deadline = tokio::time::Instant::now() + WAIT;
    let sequenced = || {
        broker
            .records()
            .iter()
            .filter(|r| !about_devices(r))
            .count()
    };
    while sequenced() < 4 {
        assert!(tokio::time::Instant::now() < deadline, "the epoch's end");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let fallback = endpoint
        .register(space, name.into())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fallback.seq, writes[0].seq);
    assert_eq!(fallback.value, first);
    let mut records = without_devices(local.take());
    let remote = without_devices(broker.take());
    world::shutdown(w).await;
    for marker in [name.as_bytes(), first.as_slice(), last.as_slice()] {
        let canary = Canary::from_bytes(marker.to_vec()).unwrap();
        for record in records.iter().chain(&remote) {
            canary.scan(&rtk_codec::to_vec(record).unwrap()).unwrap();
        }
    }
    verify_each(
        &remote,
        &[
            "runtime.wake.start",
            "runtime.sequence",
            "runtime.sequence",
            "runtime.sequence",
        ],
    )
    .unwrap();
    let expected = [
        "runtime.retry",
        "runtime.register",
        "runtime.burn",
        "runtime.retry",
        "runtime.register",
        "runtime.burn",
        "runtime.retry",
        "runtime.register",
        "runtime.burn",
    ];
    verify_each(&records, &expected).unwrap();
    records.pop();
    assert!(matches!(
        check_runtime_trace(&records, &expected),
        Err(Error::Trace {
            index: 8,
            kind: TraceFailure::Missing
        })
    ));
    records[1].decision.clear();
    assert!(matches!(
        check_runtime_trace(&records, &expected),
        Err(Error::Trace {
            index: 1,
            kind: TraceFailure::Decision
        })
    ));
    assert!(check_runtime_trace(&[], &[]).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_request_claim_and_strict_reservation_including_refusal() {
    let w = world::world().await;
    let space = world::bare_space(&w).await;
    common::permit_spend(&w.alice, &w.client, space).await;
    let endpoint = &w.alice.endpoint;
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let capability = endpoint
        .request_capability(space, "send".into(), DurationMs::from_mins(30))
        .await
        .unwrap();
    let (id, request) = endpoint
        .request(rtk_sdk::RequestSpec {
            space,
            thread,
            op: "send".into(),
            args: Vec::new(),
            capability,
            deadline: endpoint.now().saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: rtk_proto::Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    w.client.wait_accepted(id, WAIT).await.unwrap();
    let local = Arc::new(MemorySink::new());
    assert!(endpoint.trace_decisions(local.clone()));
    let parent = BudgetId([30; 16]);
    endpoint
        .monetary_budget(BudgetCommand::Create {
            ledger: parent,
            mode: BudgetMode::Strict,
            control: CredentialControl::Controlled,
            ceiling: 100,
            concurrency: 1,
        })
        .await
        .unwrap();
    for ceiling in [31, 32, 33] {
        let ledger = BudgetId([ceiling; 16]);
        endpoint
            .monetary_budget(BudgetCommand::Delegate {
                parent,
                child: ledger,
                amount: u64::from(ceiling),
                concurrency: 1,
            })
            .await
            .unwrap();
        endpoint
            .monetary_budget(BudgetCommand::Prices {
                ledger,
                prices: PriceTable {
                    version: Generation(1),
                    input_price: 5,
                    output_price: 7,
                },
            })
            .await
            .unwrap();
        let result = endpoint
            .monetary_budget(BudgetCommand::Reserve {
                ledger,
                space,
                request,
                input: CostInput {
                    max_input: Some(2),
                    max_output: Some(3),
                    provider_output_cap: true,
                    tool_cost: Some(1),
                },
            })
            .await;
        // 2 × 5 + 3 × 7 + 1 = 32.
        // 31 lacks money. 33 has money but 32 holds the only parent slot.
        if ceiling != 32 {
            assert_eq!(result.unwrap_err().outcome(), Outcome::BudgetDenied);
        } else {
            assert_eq!(result.unwrap().reserved, 32);
        }
    }
    let mut records = without_devices(local.take());
    let expected = [
        "runtime.burn",
        "runtime.maximum",
        "runtime.reserve",
        "runtime.burn",
        "runtime.maximum",
        "runtime.reserve",
        "runtime.burn",
        "runtime.maximum",
        "runtime.reserve",
    ];
    verify_each(&records, &expected).unwrap();
    assert_eq!(records[8].decision, records[2].decision);
    assert_ne!(records[8].decision, records[5].decision);
    // Replacing the parent refusal with the successful local decision must fail replay.
    records[8].decision = records[5].decision.clone();
    assert!(matches!(
        check_runtime_trace(&records, &expected),
        Err(Error::Trace {
            index: 8,
            kind: TraceFailure::Decision
        })
    ));
    let broker = Arc::new(MemorySink::new());
    assert!(w.broker.trace_decisions(broker.clone()));
    rtk_sdk::EffectRunner::new(endpoint.clone())
        .claim(&w.client, space, request, Generation(1))
        .await
        .unwrap();
    let records = without_devices(broker.take());
    world::shutdown(w).await;
    verify_each(
        &records,
        &[
            "runtime.authorize.claim",
            "runtime.claim",
            "runtime.sequence",
        ],
    )
    .unwrap();
}

#[test]
fn only_granted_edges_build_a_wake_cycle() {
    let mut driver = TraceDriver::new();
    let private = ReplaySecrets::new();
    let at = Timestamp::UNIX_EPOCH;
    driver
        .apply(
            Input::WakeInit {
                capacity: 100,
                window: DurationMs::from_mins(2),
                coalesce: DurationMs::from_millis(1),
            },
            at,
            &private,
        )
        .unwrap();
    let [a, b] = [1, 2].map(|n| PrincipalId::from_bytes([n; 16]));
    for step in 0..=22 {
        let (sender, recipient) = if step % 2 == 0 { (a, b) } else { (b, a) };
        let decision = driver
            .apply(
                Input::Wake(WakeInput {
                    sender,
                    recipient,
                    request: rtk_wake::WakeRequest::new(WakeLevel::Normal, [recipient]).unwrap(),
                    right_ceiling: WakeLevel::Normal,
                    interrupt: false,
                    right_targets: [recipient].into(),
                    valid_from: None,
                    valid_until: None,
                    consent: if step < 2 {
                        WakeLevel::None
                    } else {
                        WakeLevel::Normal
                    },
                    quiet: WakeLevel::Normal,
                    message_seq: None,
                }),
                Timestamp::from_millis(step * 10),
                &private,
            )
            .unwrap();
        let Decision::Wake(grant) = decision else {
            panic!("expected grant")
        };
        // Two denied edges, then ten traversals in each direction. The next send is blocked.
        assert_eq!(
            grant.granted,
            if (2..22).contains(&step) {
                WakeLevel::Normal
            } else {
                WakeLevel::None
            }
        );
    }
    rtk_harness::check_trace(driver.records(), &private).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broker_wake_uses_the_space_budget_and_recipient_history() {
    use rtk_env::{Clock, ManualClock, SystemClock};
    let pki = world::broker_pki_at(Arc::new(ManualClock::new(SystemClock.now())));
    let owner = common::Member::enroll(&pki, 311, rtk_proto::PrincipalKind::Human).await;
    let w = world::connect_world(pki, owner).await;
    let sink = Arc::new(MemorySink::new());
    let space = world::bare_space(&w).await;
    let (recipient, client) = world::second_member(&w, space, 751).await;
    let endpoint = &w.alice.endpoint;
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let marker = "wake message content canary";
    for index in 0..3 {
        // Attach to a running actor with a covering grant at this same instant.
        if index == 1 {
            assert!(w.broker.trace_decisions(sink.clone()));
        }
        let mut compose = rtk_sdk::Compose::new(
            space,
            thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: marker.into(),
                supersedes: None,
            }),
        );
        compose.wake = WakeLevel::Normal;
        compose.wake_targets = [recipient.principal].into();
        let id = endpoint.send(compose).await.unwrap();
        w.client.wait_accepted(id, WAIT).await.unwrap();
    }
    let wakes: Vec<_> = sink
        .take()
        .into_iter()
        .filter(|r| r.machine.starts_with("runtime.wake"))
        .collect();
    client.stop().await.unwrap();
    world::shutdown(w).await;
    verify_each(
        &wakes,
        &["runtime.wake.start", "runtime.wake", "runtime.wake"],
    )
    .unwrap();
    let first: rtk_wake::WakeGrant = rtk_codec::from_slice(&wakes[1].decision).unwrap();
    assert!(first.coalesced);
    Canary::from_bytes(marker.as_bytes().to_vec())
        .unwrap()
        .scan(&rtk_codec::to_vec(&wakes).unwrap())
        .unwrap();
}

#[test]
fn activation_recovery_matches_the_recorded_keeper_events() {
    use rtk_adapters::activation::{Recovered, RunEnd, recover_traced};
    let sink = MemorySink::new();
    // Feed the same observations to the keeper's filesystem and the §17.1 model.
    // No command, briefing, process identifier or exit diagnostic enters the trace.
    enum Event {
        Recover,
        Exit,
    }
    let dir = tempfile::tempdir().unwrap();
    let mut started = false;
    let mut exited = false;
    for event in [Event::Recover, Event::Recover, Event::Exit, Event::Recover] {
        if matches!(event, Event::Exit) {
            std::fs::write(
                dir.path().join("exit"),
                serde_json::to_vec(&RunEnd::Completed).unwrap(),
            )
            .unwrap();
            exited = true;
        }
        let expected = if exited {
            Recovered::Ended(RunEnd::Completed)
        } else if started {
            Recovered::Ended(RunEnd::Interrupted)
        } else {
            started = true;
            Recovered::NotStarted
        };
        assert_eq!(
            recover_traced(dir.path(), &sink, Timestamp::UNIX_EPOCH).unwrap(),
            expected
        );
    }
    verify_each(&sink.take(), &["runtime.activation"; 4]).unwrap();
}

#[test]
fn retry_rejects_a_missing_draw_or_an_unused_suffix() {
    let policy = rtk_delivery::RetryPolicy::webhook(4, 3).unwrap();
    let record = |samples| {
        let input = rtk_delivery::trace::Input::Retry {
            policy,
            failures: 1,
            started: Timestamp::UNIX_EPOCH,
            samples,
        };
        // First delay spans 0..=5000. Zero falls in the rejection interval,
        // 5008 gives a seven millisecond delay.
        let answer = Ok(rtk_delivery::RetryDecision::RetryAt(
            Timestamp::from_millis(7),
        ));
        rtk_env::TraceRecord::new(
            input.machine(),
            rtk_codec::to_vec(&input).unwrap(),
            rtk_delivery::trace::encode(&answer).unwrap(),
            Timestamp::UNIX_EPOCH,
        )
    };
    let expected = ["runtime.retry"];
    check_runtime_trace(&[record(vec![0, 5008])], &expected).unwrap();
    assert!(check_runtime_trace(&[record(vec![0])], &expected).is_err());
    // With this valid policy and clock the live RNG cannot run out.
    let mut short = record(vec![0]);
    let malformed: rtk_delivery::Result<rtk_delivery::RetryDecision> =
        Err(Outcome::Malformed.into());
    short.decision = rtk_delivery::trace::encode(&malformed).unwrap();
    assert!(matches!(
        check_runtime_trace(&[short], &expected),
        Err(Error::Trace {
            index: 0,
            kind: TraceFailure::Input
        })
    ));
    // A clock preceding the start really does refuse without drawing.
    let early = rtk_delivery::trace::Input::Retry {
        policy,
        failures: 1,
        started: Timestamp::from_millis(1),
        samples: vec![],
    };
    let refused = rtk_env::TraceRecord::new(
        early.machine(),
        rtk_codec::to_vec(&early).unwrap(),
        rtk_delivery::trace::encode(&malformed).unwrap(),
        Timestamp::UNIX_EPOCH,
    );
    check_runtime_trace(&[refused], &expected).unwrap();
    assert!(check_runtime_trace(&[record(vec![5008, 1])], &expected).is_err());
}

#[test]
fn egress_record_replays_a_per_principal_burn_refusal() {
    let allow = Ok::<(), Outcome>(());
    let record = rtk_env::TraceRecord::new(
        "webhook.egress.authorize",
        rtk_codec::to_vec(&(&allow, &allow, true, &allow, &allow, &allow, &allow, &allow)).unwrap(),
        rtk_codec::to_vec(&("rejected", Some(Outcome::PolicyDenied))).unwrap(),
        Timestamp::UNIX_EPOCH,
    );
    check_runtime_trace(&[record], &["webhook.egress.authorize"]).unwrap();
}

proptest::proptest! {
    #[test]
    fn malformed_runtime_records_fail_closed(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(),0..1024)) {
        for name in [rtk_adapters::activation::WakeBatch::MACHINE, rtk_adapters::pty::Injection::MACHINE, rtk_bridges::trace::GATE, rtk_bridges::trace::CROSSING, rtk_bridges::trace::START, rtk_bridges::trace::CHOICE, "runtime.maximum", "runtime.consent.private", "runtime.activation", "runtime.bridge.live", "runtime.wake.start", "runtime.wake", "runtime.burn", "runtime.register", "runtime.authorize.claim", "webhook.egress.authorize"] {
            let record = rtk_env::TraceRecord::new(name, bytes.clone(), vec![255], Timestamp::UNIX_EPOCH);
            proptest::prop_assert!(check_runtime_trace(&[record], &[name]).is_err());
        }
    }
}

#[path = "../../rtk-authority/tests/support/fixture.rs"]
mod authority_fixture;

/// §15.4. The separate authority changes a controller, then sees the
/// same journal through the deployment's binding evaluator.
#[tokio::test]
async fn authority_controller_history_replays_from_signed_changes() {
    use rtk_env::Clock;
    use rtk_identity::{IdentityEvent, JournaledIdentity};
    use rtk_proto::{
        ControllerSetChange, ControllerStatement, ControllerStatementBody, KeyMaterial,
        PrincipalKind, SignedControllerStatement,
    };
    let mut fixture = authority_fixture::Fixture::new();
    let service = fixture
        .open(
            Arc::new(rtk_store::SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(rtk_store::SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (person, _) = fixture.enroll(&service, 2, PrincipalKind::Human).await;
    let principal = person.credential.statement.principal_id;
    let initial = person.credential.statement.controller_set.unwrap();
    let old = fixture.controllers.remove(&principal).unwrap();
    let next = rtk_crypto::SigningKey::generate(&mut fixture.rng, rtk_crypto::KeyClass::Controller);
    let new = KeyMaterial::Ed25519(next.verifying_key());
    let now = fixture.clock.now();
    let change = ControllerStatement {
        principal,
        signed_at: now,
        body: ControllerStatementBody::ControllerChange {
            base_version: initial.version(),
            proposed_at: now,
            change: ControllerSetChange::ReplaceKey {
                old: KeyMaterial::Ed25519(old[0].verifying_key()).id().unwrap(),
                new: new.clone(),
            },
        },
    };
    let signed = SignedControllerStatement::sign_ed25519(change, &[&old[0], &old[1]]).unwrap();
    let journal = [JournaledIdentity {
        position: 1,
        sequenced_at: now,
        event: IdentityEvent::Statement(signed),
    }];
    let sink = Arc::new(MemorySink::new());
    assert!(service.trace_decisions(sink.clone()));
    let standing = service
        .follow_journal(principal, &journal)
        .await
        .unwrap()
        .unwrap();
    assert!(standing.controllers.unwrap().keys().contains(&new));
    service
        .follow_journal_with(principal, &journal, |entries, context, at| {
            rtk_sdk::replay_authority(entries, context, at)
                .map_err(|e| rtk_authority::Error::Refused(e.outcome()))
        })
        .await
        .unwrap()
        .unwrap();
    let mut records = sink.take();
    let expected = [rtk_authority::CONTROLLER_MACHINE; 2];
    check_runtime_trace(&records, &expected).unwrap();
    records[1].decision.clear();
    assert!(check_runtime_trace(&records, &expected).is_err());
}
