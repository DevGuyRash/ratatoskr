//! The EffectRunner (§10.3, architecture §3.4): an E2 effect against a conforming external
//! system, crashed at each persistence boundary PB1–PB5 in turn and resumed after a restart,
//! is carried out exactly once, on both broker storage backends; an E3 `at-most-once` effect is
//! never retried silently (AT-CAN-04); a replacement executor takes over a crashed executor's
//! claim from its sealed attempt copy without duplicating the effect (§10.4).
//!
//! Failpoints are process-wide, so the tests in this binary take one lock.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use common::{
    CHARGE_E2, Member, NOTIFY_E3, Pki, WAIT, direct_space, eventually, introduce, loopback_network,
    port_of,
};
use rtk_env::failpoints::{self, Action};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_net::Limits;
use rtk_policy::Right;
use rtk_policy::SpaceTemplate;
use rtk_proto::{Audience, PrincipalKind, ResultStatus};
use rtk_sdk::{
    BrokerClient, Connector, EffectOutcome, EffectRunner, EffectTarget, ExternalDeclaration,
    RequestSpec, SpaceKind,
};
use rtk_testkit::{ExternalFake, ExternalMode, TestCa};
use rtk_types::{DurationMs, Generation, RequestId, SpaceId, Timestamp, WakeLevel};

static FAILPOINTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const BOUNDARIES: [&str; 5] = [
    "executor.pb1",
    "executor.pb2",
    "executor.pb3",
    "executor.pb4",
    "executor.pb5",
];

fn e2_target(fake: &ExternalFake) -> EffectTarget {
    EffectTarget {
        effect_url: fake.effect_url(),
        lookup_url: Some(fake.outcome_url("")),
        declaration: ExternalDeclaration {
            durable_external_keys: true,
            external_lookup: true,
            external_retention: DurationMs::from_days(30),
            duplicate_tolerant: false,
        },
    }
}

/// Alice asks for one charge; Bob holds the request once it passed his validation pipeline.
async fn charge_request(
    alice: &Member,
    bob: &Member,
    a: &BrokerClient,
    space: SpaceId,
    amount: u32,
) -> RequestId {
    effect_request(alice, &[bob], a, space, CHARGE_E2, amount).await
}

/// Alice asks for one `op` effect; every member of `holders` holds the request once it passed
/// their validation pipeline.
async fn effect_request(
    alice: &Member,
    holders: &[&Member],
    a: &BrokerClient,
    space: SpaceId,
    op: &str,
    amount: u32,
) -> RequestId {
    let info = alice.endpoint.space_info(space).await.unwrap();
    let capability = alice
        .endpoint
        .grant_capability(
            space,
            alice.endpoint.device_key(),
            BTreeSet::from([Right::new(op).unwrap()]),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let (id, request) = alice
        .endpoint
        .request(RequestSpec {
            space,
            thread: info.main_thread,
            op: op.into(),
            args: rtk_codec::to_vec(&amount).unwrap(),
            capability,
            deadline: alice
                .endpoint
                .now()
                .saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::Normal,
            wake_targets: holders.iter().map(|m| m.principal).collect(),
        })
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    for holder in holders {
        eventually(&holder.endpoint, || async {
            holder
                .endpoint
                .inbox()
                .await
                .unwrap()
                .iter()
                .any(|entry| entry.message.seq == seq && entry.kind == rtk_types::Kind::Request)
        })
        .await;
    }
    request
}

/// The PB1–PB5 schedule against one broker: for each boundary a fresh request, a crash there
/// (the failpoint fires, the client goes away and the endpoint is reopened from its database),
/// then the same run resumes from the local attempt log.
async fn crash_at_each_boundary<C, F>(pki: &Pki, connect: F)
where
    C: Connector,
    F: Fn() -> C,
{
    let ca = TestCa::new();
    let fake = ExternalFake::start(
        &ca,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 24 * 3600),
        },
    )
    .await;
    let network = loopback_network(&ca, pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let target = e2_target(&fake);
    let alice = Member::enroll(pki, 41, PrincipalKind::Human).await;
    let mut bob = Member::enroll(pki, 42, PrincipalKind::Agent).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), connect());
    let mut b = BrokerClient::start(bob.endpoint.clone(), connect());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(pki, &alice, &a, &bob).await;

    for (index, boundary) in BOUNDARIES.iter().enumerate() {
        let request = charge_request(&alice, &bob, &a, space, 100 + index as u32).await;
        let runner = EffectRunner::new(bob.endpoint.clone(), network.clone(), Limits::default());
        runner.claim(&b, request, Generation(1)).await.unwrap();
        let before = fake.counts();

        failpoints::set(boundary, Action::Error);
        let crashed = runner.run(&b, request, &target).await;
        failpoints::remove(boundary);
        assert!(
            crashed.is_err(),
            "{boundary}: the run stops at the boundary"
        );

        // Restart: the process state is gone; the database and key store remain.
        b.close().await;
        bob.reopen(pki).await;
        b = BrokerClient::start(bob.endpoint.clone(), connect());
        b.connected(WAIT).await.unwrap();
        let runner = EffectRunner::new(bob.endpoint.clone(), network.clone(), Limits::default());
        let outcome = runner.run(&b, request, &target).await.unwrap();
        let EffectOutcome::Done { result, .. } = outcome else {
            panic!("{boundary}: the effect completes, got {outcome:?}");
        };
        let after = fake.counts();
        assert_eq!(
            after.performed - before.performed,
            1,
            "{boundary}: exactly one effect"
        );
        assert_eq!(after.duplicates, 0, "{boundary}: no duplicate");
        // The requester sees the sequenced result.
        eventually(&alice.endpoint, || async {
            alice.endpoint.request_result(request).await.unwrap() == Some(ResultStatus::Completed)
        })
        .await;
        assert_eq!(result.space, space);
        // Running it again changes nothing.
        let again = runner.run(&b, request, &target).await.unwrap();
        assert!(matches!(again, EffectOutcome::Done { .. }));
        assert_eq!(fake.counts().performed, after.performed);
    }
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_e2_effect_crashed_at_each_boundary_happens_exactly_once_on_sqlite() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    crash_at_each_boundary(&pki, || broker.connector()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_e2_effect_crashed_at_each_boundary_happens_exactly_once_on_postgresql() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    crash_at_each_boundary(&pki, || broker.connector()).await;
}

fn e3_target(fake: &ExternalFake) -> EffectTarget {
    EffectTarget {
        effect_url: fake.effect_url(),
        lookup_url: None,
        declaration: ExternalDeclaration {
            durable_external_keys: false,
            external_lookup: false,
            external_retention: DurationMs::ZERO,
            duplicate_tolerant: false,
        },
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_e3_at_most_once_effect_is_never_retried_silently_after_a_crash() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let target = e3_target(&fake);
    let alice = Member::enroll(&pki, 51, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 52, PrincipalKind::Agent).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let mut b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;

    // AT-CAN-04: at PB1 the attempt was never journaled, so it proceeds; at PB2 and PB3 the
    // call is not provably absent, so the step is `outcome-unknown` for the reconciler and the
    // external system sees no second call; at PB4 and PB5 the outcome was recorded.
    let expected = [
        ("executor.pb1", true, 1),
        ("executor.pb2", false, 0),
        ("executor.pb3", false, 1),
        ("executor.pb4", true, 1),
        ("executor.pb5", true, 1),
    ];
    for (index, (boundary, done, calls)) in expected.into_iter().enumerate() {
        let request =
            effect_request(&alice, &[&bob], &a, space, NOTIFY_E3, 200 + index as u32).await;
        let runner = EffectRunner::new(bob.endpoint.clone(), network.clone(), Limits::default());
        runner.claim(&b, request, Generation(1)).await.unwrap();
        let before = fake.counts().requests;
        failpoints::set(boundary, Action::Error);
        assert!(runner.run(&b, request, &target).await.is_err());
        failpoints::remove(boundary);
        b.close().await;
        bob.reopen(&pki).await;
        b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        b.connected(WAIT).await.unwrap();
        let runner = EffectRunner::new(bob.endpoint.clone(), network.clone(), Limits::default());
        let outcome = runner.run(&b, request, &target).await.unwrap();
        assert_eq!(
            matches!(outcome, EffectOutcome::Done { .. }),
            done,
            "{boundary}: {outcome:?}"
        );
        if !done {
            assert_eq!(outcome, EffectOutcome::OutcomeUnknown);
            // Asking again never re-executes it.
            assert_eq!(
                runner.run(&b, request, &target).await.unwrap(),
                EffectOutcome::OutcomeUnknown
            );
        }
        assert_eq!(fake.counts().requests - before, calls, "{boundary}");
    }
    assert_eq!(fake.counts().duplicates, 0);
    a.close().await;
    b.close().await;
}

/// A team space where Bob and Carol both hold Alice's requests; Carol is the replacement.
async fn takeover(op: &str, target: impl Fn(&ExternalFake) -> EffectTarget, mode: ExternalMode) {
    // The clock starts behind real time so leases can expire without running ahead of the
    // system clock OpenMLS checks lifetimes against.
    let start = SystemClock.now().as_millis() - DurationMs::from_mins(30).as_millis();
    let clock = ManualClock::new(Timestamp::from_millis(start));
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, mode).await;
    let network = loopback_network(&ca, pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let target = target(&fake);
    let alice = Member::enroll(&pki, 55, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 56, PrincipalKind::Agent).await;
    let carol = Member::enroll(&pki, 57, PrincipalKind::Agent).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    let admission = pki.committer_admission(space, carol.principal, &alice);
    bob.endpoint
        .record_committer_admission(admission)
        .await
        .unwrap();
    common::join(&pki, &alice, &a, &carol, space).await;
    // Bob saw Carol join; his agent policy acknowledges the growth before he sends again.
    let epoch = alice.endpoint.space_info(space).await.unwrap().epoch;
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().epoch == epoch
    })
    .await;
    bob.endpoint
        .acknowledge_membership(space, None)
        .await
        .unwrap();
    let request = effect_request(&alice, &[&bob, &carol], &a, space, op, 7).await;

    // Bob claims and runs; he dies after the call and before recording its outcome.
    let runner = EffectRunner::new(bob.endpoint.clone(), network.clone(), Limits::default());
    runner.claim(&b, request, Generation(1)).await.unwrap();
    failpoints::set("executor.pb3", Action::Error);
    assert!(runner.run(&b, request, &target).await.is_err());
    failpoints::remove("executor.pb3");
    assert_eq!(fake.counts().performed, 1);
    let replacement = EffectRunner::new(carol.endpoint.clone(), network, Limits::default());
    // Carol has Bob's sealed attempt copy.
    eventually(&carol.endpoint, || async {
        replacement.known_attempts(request).await.unwrap().len() == 1
    })
    .await;
    b.close().await;

    // Bob's lease runs out; Carol takes the claim at the next fencing generation.
    clock.advance(DurationMs::from_mins(11));
    carol.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    replacement.claim(&c, request, Generation(2)).await.unwrap();
    let outcome = replacement.run(&c, request, &target).await.unwrap();
    assert_eq!(fake.counts().performed, 1, "the effect is not duplicated");
    match op {
        CHARGE_E2 => {
            // E2: the same `ext_key` finds the outcome by lookup, and Carol completes it.
            assert!(matches!(outcome, EffectOutcome::Done { .. }));
            assert_eq!(fake.counts().lookups, 1);
            eventually(&alice.endpoint, || async {
                alice.endpoint.request_result(request).await.unwrap()
                    == Some(ResultStatus::Completed)
            })
            .await;
        }
        _ => {
            // E3 `at-most-once`: Bob's journaled attempt has no outcome, so the step is
            // `outcome-unknown` for the reconciler; Carol never calls again.
            assert_eq!(outcome, EffectOutcome::OutcomeUnknown);
            assert_eq!(fake.counts().requests, 1);
        }
    }
    a.close().await;
    c.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_executor_finds_an_e2_outcome_by_lookup_without_duplicating_it() {
    let _serial = FAILPOINTS.lock().await;
    takeover(
        CHARGE_E2,
        e2_target,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 24 * 3600),
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_executor_hands_an_unknown_e3_outcome_to_the_reconciler() {
    let _serial = FAILPOINTS.lock().await;
    takeover(NOTIFY_E3, e3_target, ExternalMode::NonConforming).await;
}
