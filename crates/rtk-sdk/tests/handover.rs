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

struct BetweenWorkers {
    first: common::Member,
    first_client: BrokerClient,
    bob: common::Member,
    client: BrokerClient,
    request: RequestId,
}

async fn after_first_claim(w: &world::World, space: SpaceId) -> BetweenWorkers {
    let (first, first_client) = world::second_member(w, space, 4200).await;
    let bob = common::Member::enroll(&w.pki, 4201, rtk_proto::PrincipalKind::Human).await;
    let client = world::session(w, &bob).await;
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
    BetweenWorkers {
        first,
        first_client,
        bob,
        client,
        request,
    }
}

async fn after_first_decline(w: &world::World, space: SpaceId) -> BetweenWorkers {
    let BetweenWorkers {
        first,
        first_client,
        bob,
        client,
        request,
    } = after_first_claim(w, space).await;
    let worker = &w.alice.endpoint;
    let thread = worker.space_info(space).await.unwrap().main_thread;
    let release = first
        .endpoint
        .release_claim(space, thread, request, Generation(1))
        .await
        .unwrap();
    let seq = first_client.wait_accepted(release, WAIT).await.unwrap();
    for endpoint in [worker, &bob.endpoint] {
        eventually(endpoint, || async {
            endpoint.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        let open = endpoint
            .request_snapshot(space, request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(open.state, RequestState::Submitted);
        assert_eq!(open.outcome, Some(Outcome::DeclinedByExecutor));
        assert!(open.claim.is_none());
        assert_eq!(open.last_generation, Generation(1));
    }
    BetweenWorkers {
        first,
        first_client,
        bob,
        client,
        request,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requester_cancels_after_one_worker_declines() {
    let w = world::world().await;
    let space = world::bare_space(&w).await;
    let BetweenWorkers {
        first,
        first_client,
        bob,
        client,
        request,
    } = after_first_decline(&w, space).await;
    let id = bob
        .endpoint
        .safety_control(
            space,
            rtk_delivery::SafetyCommand::Cancel {
                request,
                cleanup: Vec::new(),
                reason: "stop before takeover".into(),
            },
        )
        .await
        .unwrap();
    let seq = client.wait_accepted(id, WAIT).await.unwrap();
    for endpoint in [&bob.endpoint, &first.endpoint, &w.alice.endpoint] {
        eventually(endpoint, || async {
            endpoint.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        let closed = endpoint
            .request_snapshot(space, request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(closed.state, RequestState::OperationallyClosed);
        assert_eq!(closed.last_generation, Generation(1));
        assert!(!closed.accepted && closed.result.is_none() && closed.claim.is_none());
    }
    first_client.close().await;
    client.close().await;
    world::shutdown(w).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn last_decline_burns_progress_before_the_requester_reconnects() {
    last_decline(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn last_decline_after_revocation_before_a_roster_change() {
    last_decline(true).await;
}

async fn last_decline(revoked: bool) {
    let w = world::world().await;
    let space = world::bare_space(&w).await;
    let BetweenWorkers {
        first,
        first_client,
        bob,
        client,
        request,
    } = if revoked {
        let team = after_first_claim(&w, space).await;
        // Revocation ends the caller's session, possibly before its reply.
        // The grant of generation two below proves the broker released this lease.
        let revoke = rtk_broker::wire::RevokeSubmit {
            id: rtk_proto::RevocationId::from_bytes([93; 16]),
            target: rtk_proto::RevocationTarget::Device {
                principal: team.first.principal,
                device: team.first.device,
            },
            compromised_since: None,
            requested_at: w.pki.now(),
        };
        let _ = team
            .first_client
            .request::<_, rtk_broker::wire::AuthorityAck>(&revoke, WAIT)
            .await;
        assert!(
            w.alice
                .endpoint
                .space_info(space)
                .await
                .unwrap()
                .devices
                .contains(&team.first.device)
        );
        team
    } else {
        after_first_decline(&w, space).await
    };
    let worker = &w.alice.endpoint;
    let thread = worker.space_info(space).await.unwrap().main_thread;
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
    let mut readers = vec![worker, &bob.endpoint];
    if !revoked {
        readers.push(&first.endpoint);
    }
    for endpoint in readers {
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
    #[cfg(feature = "test-support")]
    if !revoked {
        let before = worker.false_anchor(space).await.unwrap();
        let cancel = bob
            .endpoint
            .safety_control(
                space,
                rtk_delivery::SafetyCommand::Cancel {
                    request,
                    cleanup: vec![],
                    reason: "already exhausted".into(),
                },
            )
            .await
            .unwrap();
        let seq = client.wait_accepted(cancel, WAIT).await.unwrap();
        eventually(worker, || async {
            worker.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        assert_eq!(
            before,
            worker.false_anchor(space).await.unwrap(),
            "cancellation reopened an exhausted timeline"
        );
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
                ConsentAction::Dispatch,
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
            .inbox_entry(state.message.unwrap())
            .await
            .unwrap()
            .is_none()
    );
    client.close().await;
    world::shutdown(w).await;
}

/// §5.1, §6.9, §10.4. The requester's first copy of the claim and its
/// renewal is a pair of headers. Only the broker can account for the bodies.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bundled_result_waits_for_erased_claim_proofs_and_survives_replay_once() {
    use rtk_proto::{BundleItem, Payload, ResultStatus, UnverifiedBundle};
    use rtk_sdk::{HistoryStatus, InboxState};

    let w = world::world().await;
    let space = world::bare_space(&w).await;
    let (bob, client) = world::second_member(&w, space, 4203).await;
    common::confirm_growth(&w.alice, space).await;
    let worker = &w.alice.endpoint;
    let reader = &bob.endpoint;
    let thread = worker.space_info(space).await.unwrap().main_thread;
    let request = submit(&bob, &client, space, &[w.alice.principal]).await;
    eventually(worker, || async {
        worker
            .request_snapshot(space, request)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    client.close().await;
    let before = reader.space_info(space).await.unwrap().cursor;
    let take = worker
        .claim(space, thread, request, Generation(1))
        .await
        .unwrap();
    w.client.wait_accepted(take, WAIT).await.unwrap();
    let claim = worker.sent_ref(take).await.unwrap();
    let note = worker
        .progress_for_request(space, request, "private work in progress".into())
        .await
        .unwrap();
    w.client.wait_accepted(note, WAIT).await.unwrap();
    let progress = worker.sent_ref(note).await.unwrap();
    let done = worker
        .send_result(
            space,
            thread,
            request,
            ResultStatus::Completed,
            b"finished".to_vec(),
        )
        .await
        .unwrap();
    w.client.wait_accepted(done, WAIT).await.unwrap();
    let result = worker.sent_ref(done).await.unwrap();
    let text = worker
        .send_text(space, thread, "unrelated conversation".into())
        .await
        .unwrap();
    w.client.wait_accepted(text, WAIT).await.unwrap();
    let later = worker.sent_ref(text).await.unwrap();

    // Check the real log has replaced both bodies before handing the file over.
    eventually(worker, || async {
        let rows = w
            .primary
            .read_space_from(space, claim.seq, 128)
            .await
            .unwrap();
        [claim, progress].iter().all(|target| {
            !rows.iter().any(|row| row.seq == target.seq)
                && rows.iter().any(|row| {
                    let LogRecord::Notice(notice) = LogRecord::decode(&row.ciphertext).unwrap()
                    else {
                        return false;
                    };
                    notice
                        .burn_proof
                        .as_deref()
                        .is_some_and(|(proof, _)| proof.statement.message_ref().unwrap() == *target)
                })
        })
    })
    .await;
    let files = worker
        .export_bundle_with_options(
            space,
            before,
            rtk_proto::MAX_BUNDLE_LEN,
            rtk_proto::MAX_BUNDLE_ITEMS,
            false,
        )
        .await
        .unwrap();
    let [file] = files.as_slice() else {
        panic!("one small bundle")
    };
    let verified = UnverifiedBundle::decode(file)
        .unwrap()
        .verify(&worker.device_key())
        .unwrap();
    for target in [claim, progress, result, later] {
        let delivery = verified
            .items()
            .iter()
            .find_map(|item| match item {
                BundleItem::Sequenced(d) if d.annotation.statement.message_ref() == target => {
                    Some(d)
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(
            delivery.mls.is_empty(),
            target == claim || target == progress
        );
    }

    let imported = reader.import_bundle(file.clone()).await.unwrap();
    assert!(
        imported
            .items
            .iter()
            .any(|i| i.outcome == Some(Outcome::DependencyMissing))
    );
    let later_index = verified.items().iter().position(|item|
        matches!(item, BundleItem::Sequenced(d) if d.annotation.statement.message_ref()==later)).unwrap();
    assert_eq!(
        imported.items[later_index].waiting_for,
        Some((space, claim.seq))
    );
    assert!(reader.body(later).await.is_err());
    let pending = reader
        .request_snapshot(space, request)
        .await
        .unwrap()
        .unwrap();
    assert!(pending.claim.is_none() && pending.result.is_none());
    assert!(reader.space_info(space).await.unwrap().cursor < claim.seq);
    assert!(reader.refusal(result).await.unwrap().is_none());
    assert!(reader.body(progress).await.is_err());
    assert!(reader.prepare_activation(16).await.unwrap().is_none());

    let client = world::connect(&w, &bob);
    client.connected(WAIT).await.unwrap();
    eventually(reader, || async {
        reader.space_info(space).await.unwrap().cursor >= later.seq
            && reader.request_result(space, request).await.unwrap() == Some(ResultStatus::Completed)
            && reader
                .body(progress)
                .await
                .is_err_and(|e| e.outcome() == Outcome::BurnedBeforeDelivery)
    })
    .await;
    let check = async || {
        let state = reader
            .request_snapshot(space, request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.result, Some((ResultStatus::Completed, result)));
        assert_eq!(state.last_generation, Generation(1));
        let history = reader.history(space).await.unwrap();
        let results: Vec<_> = history
            .iter()
            .filter(|row| row.kind == rtk_types::Kind::Result)
            .collect();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].message, result);
        assert_eq!(results[0].status, HistoryStatus::Validated);
        let Payload::Result(body) = reader.body(result).await.unwrap().payload else {
            panic!("result")
        };
        assert_eq!(body.output, b"finished");
        assert!(
            matches!(reader.body(later).await.unwrap().payload,Payload::Text(t) if t.text=="unrelated conversation")
        );
        assert_eq!(
            reader.inbox_entry(result).await.unwrap().unwrap().state,
            InboxState::InboxOnly
        );
        for erased in [claim, progress] {
            assert_eq!(
                reader.body(erased).await.unwrap_err().outcome(),
                Outcome::BurnedBeforeDelivery
            );
            assert!(reader.inbox_entry(erased).await.unwrap().is_none());
        }
        assert!(reader.prepare_activation(16).await.unwrap().is_none());
        assert!(reader.take_wakes(16).await.unwrap().is_empty());
    };
    check().await;
    let replay = reader.import_bundle(file.clone()).await.unwrap();
    assert_eq!(replay.items, imported.items);
    check().await;
    client.close().await;
    world::shutdown(w).await;
}

enum WorkerAction {
    ClaimBefore,
    DeclineBefore,
    DeclineAfter,
    LeaseExpires,
    WindDown,
    Force,
}

/// The requester queues its signed cancellation offline. The broker's order,
/// including intervening claims and declines, decides when work stopped.
async fn queued_cancel(action: WorkerAction) {
    use rtk_delivery::{CancellationState, CleanupStep, SafetyCommand, SafetyView};
    let expires = matches!(action, WorkerAction::LeaseExpires);
    let renewing = matches!(action, WorkerAction::WindDown | WorkerAction::Force);
    let forced = matches!(action, WorkerAction::Force);
    let claim_first = matches!(action, WorkerAction::ClaimBefore) || expires || renewing;
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let expiry_clock = std::sync::Arc::new(common::OffClock::default());
    let w = if expires || renewing {
        // Freeze the short lease only when the holder must beat it.
        let pki = world::broker_pki_at(if expires {
            expiry_clock.clone()
        } else {
            clock.clone()
        });
        let alice = common::Member::enroll(&pki, 311, rtk_proto::PrincipalKind::Human).await;
        world::connect_world(pki, alice).await
    } else {
        world::world().await
    };
    let space = world::bare_space(&w).await;
    let BetweenWorkers {
        first,
        first_client,
        bob,
        client,
        request,
    } = if claim_first {
        after_first_decline(&w, space).await
    } else {
        after_first_claim(&w, space).await
    };
    let worker = &w.alice.endpoint;
    let thread = worker.space_info(space).await.unwrap().main_thread;
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .request_snapshot(space, request)
            .await
            .unwrap()
            .is_some_and(|r| r.claim.is_none() == claim_first)
    })
    .await;
    let target = send_input(
        &bob,
        &client,
        space,
        thread,
        request,
        rtk_types::BurnTrigger::OnOperationalClose,
    )
    .await;
    eventually(worker, || async { worker.body(target).await.is_ok() }).await;
    client.close().await;
    let step = RequestId::from_bytes([119; 16]);
    let cancel = bob
        .endpoint
        .safety_control(
            space,
            SafetyCommand::Cancel {
                request,
                cleanup: if expires || forced {
                    vec![CleanupStep {
                        request: step,
                        deadline: w.pki.now().saturating_add(DurationMs::from_mins(5)),
                        completed_at: None,
                    }]
                } else {
                    vec![]
                },
                reason: "stop".into(),
            },
        )
        .await
        .unwrap();
    let decline = async || {
        let id = first
            .endpoint
            .release_claim(space, thread, request, Generation(1))
            .await
            .unwrap();
        first_client.wait_accepted(id, WAIT).await.unwrap();
    };
    let generation = Generation(2);
    if expires || renewing {
        let lease = DurationMs::from_secs(2);
        let id = worker
            .claim_for(space, thread, request, generation, lease)
            .await
            .unwrap();
        w.client.wait_accepted(id, WAIT).await.unwrap();
        if expires {
            expiry_clock.advance(lease);
        }
    } else if claim_first {
        let id = worker
            .claim(space, thread, request, generation)
            .await
            .unwrap();
        w.client.wait_accepted(id, WAIT).await.unwrap();
    } else if matches!(action, WorkerAction::DeclineBefore) {
        decline().await;
    }
    let client = world::connect(&w, &bob);
    client.connected(WAIT).await.unwrap();
    let at = client.wait_accepted(cancel, WAIT).await.unwrap();
    eventually(worker, || async {
        worker.space_info(space).await.unwrap().cursor >= at
    })
    .await;
    let stored = async || {
        w.primary
            .read_space_from(space, target.seq, 1)
            .await
            .unwrap()
            .first()
            .is_some_and(|row| row.seq == target.seq)
    };
    if renewing {
        let renew = worker
            .renew_for(
                space,
                thread,
                request,
                "winding down".into(),
                generation,
                DurationMs::from_secs(30),
            )
            .await
            .unwrap();
        let seq = w.client.wait_accepted(renew, WAIT).await.unwrap();
        eventually(worker, || async {
            worker.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        clock.advance(DurationMs::from_secs(3));
        let progress = worker
            .progress(space, thread, request, "finishing".into(), generation)
            .await
            .unwrap();
        let seq = w.client.wait_accepted(progress, WAIT).await.unwrap();
        eventually(&bob.endpoint, || async {
            bob.endpoint.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        let matches = bob
            .endpoint
            .search(space, "finishing".into(), 10)
            .await
            .unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].seq, seq);
        assert!(stored().await && worker.body(target).await.is_ok());
    }
    if forced {
        let cancel = bob
            .endpoint
            .safety_control(
                space,
                SafetyCommand::Cancel {
                    request,
                    cleanup: vec![],
                    reason: "still waiting".into(),
                },
            )
            .await
            .unwrap();
        let seq = client.wait_accepted(cancel, WAIT).await.unwrap();
        eventually(worker, || async {
            worker.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        assert!(stored().await && worker.body(target).await.is_ok());
        let Some(SafetyView::Cancellation(pending)) =
            worker.cancellation(space, request).await.unwrap()
        else {
            panic!("missing stop request")
        };
        assert_eq!(pending.state(), CancellationState::Requested);
        assert_eq!(
            worker
                .request_snapshot(space, request)
                .await
                .unwrap()
                .unwrap()
                .state,
            RequestState::Submitted
        );
        assert_eq!(
            bob.endpoint
                .force_close_request(&client, space, request)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
        let report = worker
            .force_close_request(&w.client, space, request)
            .await
            .unwrap();
        assert_eq!(report.outstanding_cleanup, [step]);
        let Some(SafetyView::Cancellation(end)) =
            worker.cancellation(space, request).await.unwrap()
        else {
            panic!("missing forced end")
        };
        assert_eq!(end.state(), CancellationState::ForceClosed);
        assert_eq!(
            end.force_close_record().unwrap().outstanding_cleanup,
            [step]
        );
    } else if matches!(action, WorkerAction::ClaimBefore | WorkerAction::WindDown) {
        assert!(worker.cancellation(space, request).await.unwrap().is_some());
        assert!(
            worker.body(target).await.is_ok(),
            "a request to stop is not a stop"
        );
        assert!(stored().await);
        for command in [
            SafetyCommand::AcknowledgeCancellation {
                request,
                generation,
            },
            SafetyCommand::Stopped {
                request,
                generation,
            },
        ] {
            let acknowledging = matches!(command, SafetyCommand::AcknowledgeCancellation { .. });
            let id = worker.safety_control(space, command).await.unwrap();
            let seq = w.client.wait_accepted(id, WAIT).await.unwrap();
            if acknowledging {
                eventually(worker, || async {
                    worker.space_info(space).await.unwrap().cursor >= seq
                })
                .await;
                assert!(
                    worker.body(target).await.is_ok(),
                    "acknowledging only confirms receipt"
                );
                assert!(stored().await);
            }
        }
    } else if matches!(action, WorkerAction::DeclineAfter) {
        assert!(worker.body(target).await.is_ok());
        assert!(stored().await);
        decline().await;
    }
    eventually(worker, || async {
        !stored().await && !worker.message_tombstones(target).await.unwrap().is_empty()
    })
    .await;
    assert_eq!(
        worker.body(target).await.unwrap_err().outcome(),
        Outcome::TargetBurned
    );
    assert_eq!(
        worker
            .request_snapshot(space, request)
            .await
            .unwrap()
            .unwrap()
            .state,
        RequestState::OperationallyClosed
    );
    let Some(SafetyView::Cancellation(cancellation)) =
        worker.cancellation(space, request).await.unwrap()
    else {
        panic!("missing cancellation")
    };
    if expires {
        assert_eq!(cancellation.state(), CancellationState::Stopped);
        let generation = Generation(0);
        for command in [
            SafetyCommand::Cleanup {
                request,
                step,
                generation,
            },
            SafetyCommand::CleanedUp {
                request,
                generation,
            },
        ] {
            let id = bob.endpoint.safety_control(space, command).await.unwrap();
            let seq = client.wait_accepted(id, WAIT).await.unwrap();
            eventually(worker, || async {
                worker.space_info(space).await.unwrap().cursor >= seq
            })
            .await;
        }
        let Some(SafetyView::Cancellation(done)) =
            worker.cancellation(space, request).await.unwrap()
        else {
            panic!("missing cleanup")
        };
        assert_eq!(done.state(), CancellationState::CleanedUp);
    } else if forced {
        assert_eq!(cancellation.state(), CancellationState::ForceClosed);
        eventually(&bob.endpoint, || async {
            bob.endpoint
                .force_close_report(space, request)
                .await
                .is_ok_and(|report| report.outstanding_cleanup == [step])
        })
        .await;
    } else if claim_first {
        assert_eq!(cancellation.state(), CancellationState::Stopped);
    } else {
        assert_eq!(cancellation.state(), CancellationState::CleanedUp);
    }
    first_client.close().await;
    client.close().await;
    world::shutdown(w).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queued_cancellation_waits_for_the_intervening_holder_to_stop() {
    queued_cancel(WorkerAction::ClaimBefore).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queued_cancellation_closes_after_an_intervening_decline() {
    queued_cancel(WorkerAction::DeclineBefore).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queued_cancellation_closes_when_the_holder_declines() {
    queued_cancel(WorkerAction::DeclineAfter).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queued_cancellation_after_lease_expiry_allows_requester_cleanup() {
    queued_cancel(WorkerAction::LeaseExpires).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopping_holder_renews_reports_progress_and_stops() {
    queued_cancel(WorkerAction::WindDown).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_cancellation_waits_until_an_operator_forces_the_end() {
    queued_cancel(WorkerAction::Force).await;
}

async fn send_input(
    bob: &common::Member,
    client: &BrokerClient,
    space: SpaceId,
    thread: rtk_types::ThreadId,
    request: RequestId,
    trigger: rtk_types::BurnTrigger,
) -> rtk_types::MessageRef {
    let mut input = rtk_sdk::Compose::new(
        space,
        thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "working input".into(),
            supersedes: None,
        }),
    );
    input.request = Some(rtk_sdk::RequestHeader {
        request_id: request,
        parent: None,
        op_class: rtk_types::OpClass::Inform,
        effect_class: None,
        capability: None,
        effect_key: None,
    });
    input.retention =
        rtk_types::RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(90)));
    input.burn = Some(rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([trigger]),
        hide_until_floor: false,
    });
    let input = bob.endpoint.send(input).await.unwrap();
    client.wait_accepted(input, WAIT).await.unwrap();
    bob.endpoint.sent_ref(input).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dispute_outlasts_the_lapse_even_when_the_appointment_burned() {
    let clock = std::sync::Arc::new(common::OffClock::default());
    let pki = world::broker_pki_at(clock.clone());
    let alice = common::Member::enroll(&pki, 311, rtk_proto::PrincipalKind::Human).await;
    let w = world::connect_world(pki, alice).await;
    let space = world::bare_space(&w).await;
    let BetweenWorkers {
        first,
        first_client,
        bob,
        client,
        request,
    } = after_first_claim(&w, space).await;
    let reader = &w.alice.endpoint;
    let thread = reader.space_info(space).await.unwrap().main_thread;
    let ordinary = submit(&bob, &client, space, &[first.principal, w.alice.principal]).await;
    let trigger = rtk_types::BurnTrigger::OnDisputeClose;
    let evidence = send_input(&bob, &client, space, thread, request, trigger).await;
    let control = send_input(&bob, &client, space, thread, ordinary, trigger).await;
    let cancel = bob
        .endpoint
        .safety_control(
            space,
            rtk_delivery::SafetyCommand::Cancel {
                request: ordinary,
                cleanup: vec![],
                reason: "done".into(),
            },
        )
        .await
        .unwrap();
    client.wait_accepted(cancel, WAIT).await.unwrap();
    let done = first
        .endpoint
        .send_result(
            space,
            thread,
            request,
            rtk_proto::ResultStatus::Completed,
            b"complete".to_vec(),
        )
        .await
        .unwrap();
    let seq = first_client.wait_accepted(done, WAIT).await.unwrap();
    eventually(reader, || async {
        reader.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    assert!(reader.body(evidence).await.is_ok() && reader.body(control).await.is_ok());
    // The appointment and dispute expire on their own. The reader can
    // verify their headers but has never held either sealed statement.
    let (policy, _) = reader
        .change_space_policy(
            space,
            reader.space_info(space).await.unwrap().policy_generation,
            rtk_sdk::space_management::PolicyChange {
                retention: rtk_types::RetentionClass::new(
                    DurationMs::ZERO,
                    Some(DurationMs::from_days(90)),
                ),
                default_burn: Some(rtk_proto::HeaderBurnClass {
                    triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::AfterDuration {
                        after: DurationMs::from_secs(3),
                    }]),
                    hide_until_floor: false,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let seq = w.client.wait_accepted(policy, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    reader
        .publish_managed_policy(&w.client, space)
        .await
        .unwrap();
    w.client.stop().await.unwrap();
    let id = bob
        .endpoint
        .coordinate(
            space,
            rtk_delivery::CoordinationCommand::AcceptanceAuthority {
                request,
                authority: first.principal,
            },
        )
        .await
        .unwrap();
    let seq = client.wait_accepted(id, WAIT).await.unwrap();
    eventually(&first.endpoint, || async {
        first.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let appointment = bob.endpoint.sent_ref(id).await.unwrap();
    let dispute = first
        .endpoint
        .dispute_request(space, request, "review".into(), false)
        .await
        .unwrap();
    let through = first_client.wait_accepted(dispute, WAIT).await.unwrap();
    clock.advance(DurationMs::from_secs(4));
    eventually(&first.endpoint, || async {
        w.primary
            .read_space_from(space, appointment.seq, 1)
            .await
            .unwrap()
            .first()
            .is_none_or(|row| row.seq != appointment.seq)
    })
    .await;
    let back = world::connect(&w, &w.alice);
    back.connected(WAIT).await.unwrap();
    eventually(reader, || async {
        reader.space_info(space).await.unwrap().cursor >= through
            && !reader
                .message_tombstones(appointment)
                .await
                .unwrap()
                .is_empty()
    })
    .await;
    back.close().await;
    clock.advance(DurationMs::from_days(45));
    reader.settle_due_burns().await.unwrap();
    assert_ne!(
        reader.erasure(control).await.unwrap(),
        rtk_sdk::Erasure::Held,
        "undisputed window elapsed"
    );
    assert_eq!(
        reader.erasure(evidence).await.unwrap(),
        rtk_sdk::Erasure::Held,
        "dispute still open"
    );
    first_client.close().await;
    client.close().await;
    world::shutdown(w).await;
}
