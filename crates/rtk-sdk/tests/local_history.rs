//! Local-first search and explainable reputation (§5.1, §13.3), including burn and time.
mod common;
use common::{Member, Pki, WAIT, direct_space, eventually, introduce};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_proto::PrincipalKind;
use rtk_sdk::BrokerClient;
use rtk_types::{DurationMs, Timestamp};
use std::sync::Arc;

async fn history<P, J>(pki: &Pki, clock: &ManualClock, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 4601, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 4602, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(pki, &alice, &a, &bob).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "Engine readiness evidence".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    assert_eq!(
        bob.endpoint
            .search(space, "ENGINE readiness".into(), 10)
            .await
            .unwrap(),
        vec![message]
    );
    assert!(
        bob.endpoint
            .search(space, "engine absent".into(), 10)
            .await
            .unwrap()
            .is_empty()
    );
    for trigger in [
        rtk_types::BurnTrigger::ViewOnce,
        rtk_types::BurnTrigger::AfterNReads { n: 2 },
    ] {
        let mut compose = rtk_sdk::Compose::new(
            space,
            thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: "unsearchableword".into(),
                supersedes: None,
            }),
        );
        compose.burn = Some(rtk_proto::HeaderBurnClass {
            triggers: rtk_types::BurnClass::new([trigger]),
            hide_until_floor: false,
        });
        let id = alice.endpoint.send(compose).await.unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        let hidden = alice.endpoint.sent_ref(id).await.unwrap();
        eventually(&bob.endpoint, || async {
            bob.endpoint.inbox_entry(hidden).await.unwrap().is_some()
        })
        .await;
        assert!(
            bob.endpoint
                .search(space, "unsearchableword".into(), 10)
                .await
                .unwrap()
                .is_empty()
        );
        let epoch_before_read = bob.endpoint.space_info(space).await.unwrap().epoch;
        bob.endpoint.dispatch(hidden).await.unwrap();
        assert!(
            bob.endpoint
                .search(space, "unsearchableword".into(), 10)
                .await
                .unwrap()
                .is_empty()
        );
        bob.endpoint.acknowledge(hidden).await.unwrap();
        if trigger == rtk_types::BurnTrigger::ViewOnce {
            // §8.5 rotates the epoch after this burn. This search test uses a frozen
            // decision clock, so finish that observable maintenance before its next send.
            eventually(&alice.endpoint, || async {
                alice.endpoint.space_info(space).await.unwrap().epoch > epoch_before_read
                    && bob.endpoint.space_info(space).await.unwrap().epoch > epoch_before_read
            })
            .await;
        }
    }
    let signal = bob
        .endpoint
        .observe_reputation(alice.principal, message, DurationMs::from_hours(1))
        .await
        .unwrap();
    let inputs = bob
        .endpoint
        .reputation_inputs(alice.principal, None, 128)
        .await
        .unwrap();
    assert_eq!(inputs.len(), 1);
    let input = alice
        .endpoint
        .inspect_reputation_input(inputs[0].clone())
        .await
        .unwrap();
    assert_eq!(input.signal.id, signal);
    assert_eq!(input.signal.evidence, message);
    assert_eq!(input.signal.observer, bob.device);
    assert!(!input.evidence_unavailable);
    let mut altered = inputs[0].clone();
    altered.statement.kind = rtk_sdk::SignalKind::DefectReport;
    assert!(
        alice
            .endpoint
            .inspect_reputation_input(altered)
            .await
            .is_err()
    );
    assert!(
        bob.endpoint
            .inspect_reputation_input(inputs[0].clone())
            .await
            .is_err(),
        "only the subject accepts the exported inputs"
    );
    let bad = bob
        .endpoint
        .respond_reputation(signal, "not my signal".into())
        .await
        .unwrap();
    assert!(bob.endpoint.attach_reputation_response(bad).await.is_err());
    let response = alice
        .endpoint
        .respond_reputation(signal, "The observation has additional context.".into())
        .await
        .unwrap();
    bob.endpoint
        .attach_reputation_response(response)
        .await
        .unwrap();
    let before = bob.endpoint.reputation(alice.principal).await.unwrap();
    assert_eq!(before[0].half_lives, 0);
    assert!(!before[0].evidence_unavailable);
    assert!(before[0].signal.response.is_some());
    let answered = bob
        .endpoint
        .reputation_inputs(alice.principal, None, 128)
        .await
        .unwrap();
    assert!(
        alice
            .endpoint
            .inspect_reputation_input(answered[0].clone())
            .await
            .unwrap()
            .signal
            .response
            .is_some()
    );
    clock.advance(DurationMs::from_hours(2));
    assert_eq!(
        bob.endpoint.reputation(alice.principal).await.unwrap()[0].half_lives,
        2
    );
    bob.endpoint.burn_local(message).await.unwrap();
    assert!(
        bob.endpoint
            .search(space, "engine".into(), 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(bob.endpoint.reputation(alice.principal).await.unwrap()[0].evidence_unavailable);
    assert_eq!(
        alice
            .endpoint
            .search(space, "engine".into(), 10)
            .await
            .unwrap(),
        vec![message],
        "local burn does not erase another principal's copy"
    );
    a.close().await;
    b.close().await;
}
fn clock() -> ManualClock {
    ManualClock::new(Timestamp::from_millis(
        SystemClock.now().as_millis() - DurationMs::from_mins(30).as_millis(),
    ))
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_search_and_reputation_on_sqlite() {
    let clock = clock();
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    history(&pki, &clock, &broker).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_search_and_reputation_on_postgresql() {
    let clock = clock();
    let pki = Pki::new(Arc::new(clock.clone()));
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    history(&pki, &clock, &broker).await;
}
