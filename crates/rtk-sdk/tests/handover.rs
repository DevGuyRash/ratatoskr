//! PRD §6.5–6.6, §6.9, §8.4, §10.4 and §12.9. Real WSS sessions and the broker's log.
mod common;
#[path = "common/world.rs"]
mod world;

use common::{WAIT, eventually};
use rtk_broker::wire::LogRecord;
use rtk_delivery::RequestState;
use rtk_proto::{
    Audience, BurnAuthorization, ConsentAction, ConsentDecision, ConsentRule, ConsentScope,
    ConsentSubject,
};
use rtk_sdk::{BrokerClient, RequestSpec};
use rtk_store::PrimaryStore;
use rtk_types::{DurationMs, Generation, HasOutcome, Outcome, RequestId, SpaceId, WakeLevel};

async fn submit(
    sender: &common::Member,
    client: &BrokerClient,
    space: SpaceId,
    targets: &[rtk_types::PrincipalId],
) -> RequestId {
    let endpoint = &sender.endpoint;
    let lifetime = DurationMs::from_mins(10);
    let capability = endpoint
        .request_capability(space, "send".into(), lifetime)
        .await
        .unwrap();
    let (id, request) = endpoint
        .request(RequestSpec {
            space,
            thread: endpoint.space_info(space).await.unwrap().main_thread,
            op: "send".into(),
            args: Vec::new(),
            capability,
            deadline: endpoint.now().saturating_add(lifetime),
            parent: None,
            audience: Audience::Principals(targets.iter().copied().collect()),
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    request
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn last_decline_burns_progress_before_the_requester_reconnects() {
    let w = world::world().await;
    let space = world::bare_space(&w).await;
    let (first, first_client) = world::second_member(&w, space, 4200).await;
    let bob = common::Member::enroll(&w.pki, 4201, rtk_proto::PrincipalKind::Human).await;
    let client = world::session(&w, &bob).await;
    common::introduce(&w.alice, &bob).await;
    common::introduce(&first, &bob).await;
    common::join(&w.pki, &w.alice, &w.client, &bob, space).await;
    let epoch = w.alice.endpoint.space_info(space).await.unwrap().epoch;
    eventually(&first.endpoint, || async {
        first.endpoint.space_info(space).await.unwrap().epoch == epoch
    })
    .await;
    common::confirm_growth(&first, space).await;
    common::confirm_growth(&w.alice, space).await;
    let worker = &w.alice.endpoint;
    let thread = worker.space_info(space).await.unwrap().main_thread;
    let request = submit(&bob, &client, space, &[first.principal, w.alice.principal]).await;
    eventually(&first.endpoint, || async {
        first
            .endpoint
            .request_snapshot(space, request)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    let take = first
        .endpoint
        .claim(space, thread, request, Generation(1))
        .await
        .unwrap();
    first_client.wait_accepted(take, WAIT).await.unwrap();
    let release = first
        .endpoint
        .release_claim(space, thread, request, Generation(1))
        .await
        .unwrap();
    let seq = first_client.wait_accepted(release, WAIT).await.unwrap();
    eventually(worker, || async {
        worker.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let open = worker
        .request_snapshot(space, request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(open.state, RequestState::Submitted);
    assert_eq!(open.outcome, Some(Outcome::DeclinedByExecutor));
    let take = worker
        .claim(space, thread, request, Generation(2))
        .await
        .unwrap();
    w.client.wait_accepted(take, WAIT).await.unwrap();
    let note = worker
        .progress_for_request(space, request, "half done".into())
        .await
        .unwrap();
    w.client.wait_accepted(note, WAIT).await.unwrap();
    let progress = worker.sent_ref(note).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.body(progress).await.is_ok()
    })
    .await;
    assert!(worker.body(progress).await.is_ok());
    assert_eq!(
        w.primary
            .read_space_from(space, progress.seq, 1)
            .await
            .unwrap()[0]
            .seq,
        progress.seq
    );
    client.close().await;

    let release = worker
        .release_claim(space, thread, request, Generation(2))
        .await
        .unwrap();
    w.client.wait_accepted(release, WAIT).await.unwrap();
    let decline = worker.sent_ref(release).await.unwrap();
    let check = async |endpoint: &rtk_sdk::Endpoint| {
        let state = endpoint
            .request_snapshot(space, request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.state, RequestState::OperationallyClosed);
        assert_eq!(state.last_generation, Generation(2));
        assert_eq!(state.outcome, Some(Outcome::NoWillingExecutor));
        assert!(!state.accepted && state.result.is_none() && state.claim.is_none());
        assert_eq!(
            endpoint.body(progress).await.unwrap_err().outcome(),
            Outcome::TargetBurned
        );
        assert!(endpoint.inbox_entry(progress).await.unwrap().is_none());
    };
    check(worker).await;
    // The broker's retained log must lose the ciphertext and gain a proof bound to
    // the final signed decline, while the requester still has no session.
    eventually(worker, || async {
        let log = w
            .primary
            .read_space_from(space, progress.seq, 128)
            .await
            .unwrap();
        if log
            .iter()
            .any(|row| row.seq == progress.seq || row.seq == decline.seq)
        {
            return false;
        }
        log.iter().any(|row| {
            let LogRecord::Notice(record) = LogRecord::decode(&row.ciphertext).unwrap() else {
                return false;
            };
            let Some((proof, _)) = record.burn_proof.as_deref() else {
                return false;
            };
            proof.statement.seq == progress.seq
                && matches!(
                    &proof.statement.burn_authorization,
                    BurnAuthorization::RequestClose { transitions, .. }
                        if transitions.as_slice() == [decline.header_digest]
                )
        })
    })
    .await;
    let log = w
        .primary
        .read_space_from(space, progress.seq, 128)
        .await
        .unwrap();
    let through = log.last().unwrap().seq;
    assert!(through > decline.seq);
    let client = world::connect(&w, &bob);
    client.connected(WAIT).await.unwrap();
    for endpoint in [worker, &first.endpoint, &bob.endpoint] {
        eventually(endpoint, || async {
            endpoint.space_info(space).await.unwrap().cursor >= through
        })
        .await;
        assert_eq!(
            endpoint.space_info(space).await.unwrap().state,
            rtk_sdk::SpaceState::Active
        );
        check(endpoint).await;
    }
    first_client.close().await;
    client.close().await;
    world::shutdown(w).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dispatch_consent_refusal_is_not_a_fenced_decline() {
    let w = world::world().await;
    let space = world::bare_space(&w).await;
    let (bob, client) = world::second_member(&w, space, 4202).await;
    common::confirm_growth(&w.alice, space).await;
    let deny = ConsentRule::new(
        ConsentSubject::Principal(bob.principal),
        ConsentAction::Dispatch,
        ConsentDecision::Deny,
        None,
        ConsentScope::Global,
        None,
        false,
        None,
        None,
    )
    .unwrap();
    w.alice
        .narrow_consent(
            &w.pki,
            vec![deny],
            &[
                ConsentAction::Contact,
                ConsentAction::Admission,
                ConsentAction::Wake,
            ],
        )
        .await;
    let request = submit(&bob, &client, space, &[w.alice.principal]).await;
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .request_snapshot(space, request)
            .await
            .unwrap()
            .unwrap()
            .outcome
            == Some(Outcome::DeclinedByExecutor)
    })
    .await;
    let state = bob
        .endpoint
        .request_snapshot(space, request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state.state, RequestState::Submitted);
    assert_eq!(state.last_generation, Generation(0));
    assert!(state.claim.is_none() && state.result.is_none());
    assert!(
        w.alice
            .endpoint
            .inbox_entry(state.message)
            .await
            .unwrap()
            .is_none()
    );
    client.close().await;
    world::shutdown(w).await;
}
