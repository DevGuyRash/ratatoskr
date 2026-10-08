//! The EffectRunner (§10.3, architecture §3.4): an E2 effect against a conforming external
//! system, crashed at each persistence boundary PB1–PB5 in turn and resumed after a restart,
//! is carried out exactly once; on both broker storage backends.
//!
//! Failpoints are process-wide, so the tests in this binary take one lock.

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use common::{
    CHARGE_E2, Member, Pki, WAIT, direct_space, eventually, introduce, loopback_network, port_of,
};
use rtk_env::failpoints::{self, Action};
use rtk_net::Limits;
use rtk_policy::Right;
use rtk_proto::{Audience, PrincipalKind, ResultStatus};
use rtk_sdk::{
    BrokerClient, Connector, EffectOutcome, EffectRunner, EffectTarget, ExternalDeclaration,
    RequestSpec,
};
use rtk_testkit::{ExternalFake, ExternalMode, TestCa};
use rtk_types::{DurationMs, Generation, RequestId, SpaceId, WakeLevel};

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
    let info = alice.endpoint.space_info(space).await.unwrap();
    let capability = alice
        .endpoint
        .grant_capability(
            space,
            alice.endpoint.device_key(),
            BTreeSet::from([Right::new(CHARGE_E2).unwrap()]),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let (id, request) = alice
        .endpoint
        .request(RequestSpec {
            space,
            thread: info.main_thread,
            op: CHARGE_E2.into(),
            args: rtk_codec::to_vec(&amount).unwrap(),
            capability,
            deadline: alice
                .endpoint
                .now()
                .saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::Normal,
            wake_targets: BTreeSet::from([bob.principal]),
        })
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .inbox()
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.message.seq == seq && entry.kind == rtk_types::Kind::Request)
    })
    .await;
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
