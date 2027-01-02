//! Local-first search and explainable reputation (§5.1, §13.3), including burn and time.
mod common;
use common::{Member, Pki, WAIT, direct_space, eventually, introduce};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_proto::PrincipalKind;
use rtk_sdk::BrokerClient;
use rtk_types::{DurationMs, Timestamp};
use std::sync::Arc;

/// Wire fields of a private observation, for the dishonest sibling below.
#[derive(serde::Serialize, serde::Deserialize)]
struct Observation {
    signal: rtk_sdk::ReputationSignal,
    header: rtk_proto::SignedHeader,
    annotation: rtk_proto::SignedAnnotation,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    answered: bool,
    answer: Option<(
        rtk_proto::Signed<rtk_sdk::ReputationResponse>,
        rtk_proto::SignedHeader,
        rtk_proto::SignedAnnotation,
    )>,
}

async fn history<P, J>(pki: &Pki, clock: &ManualClock, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 4601, PrincipalKind::Human).await;
    let mut bob = Member::enroll(pki, 4602, PrincipalKind::Human).await;
    let phone = bob.link_device(pki, 4603).await;
    introduce(&bob, &phone).await;
    introduce(&alice, &phone).await;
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
    // Bob reports a defect in what Alice owns: his endpoint derives a signal about her from the
    // report itself, and shows it to her (§13.3).
    let file = async |key: u8| {
        let id = bob
            .endpoint
            .report_defect(
                space,
                Some(thread),
                rtk_proto::DefectReport {
                    target: "engine".into(),
                    steps: vec!["start it".into()],
                    observed: "it stalls".into(),
                    expected: "it runs".into(),
                    severity: rtk_proto::Severity::High,
                    fingerprint: format!("stall-{key}"),
                },
                false,
                rtk_types::RequestId::from_bytes([key; 16]),
                [key; 32],
            )
            .await
            .unwrap();
        b.wait_accepted(id, WAIT).await.unwrap();
        bob.endpoint.sent_ref(id).await.unwrap()
    };
    let report = file(77).await;
    let signals = async |endpoint: &rtk_sdk::Endpoint| {
        endpoint.reputation_observations(Some(space)).await.unwrap()
    };
    let observed = signals(&bob.endpoint).await;
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].signal.subject, alice.principal);
    assert_eq!(observed[0].signal.observer, bob.device);
    assert_eq!(observed[0].signal.kind, rtk_sdk::SignalKind::DefectReport);
    assert_eq!(observed[0].signal.evidence, report);
    assert_eq!(observed[0].half_lives, 0);
    assert!(!observed[0].evidence_unavailable);
    eventually(&alice.endpoint, || async {
        !signals(&alice.endpoint).await.is_empty()
    })
    .await;
    assert_eq!(signals(&alice.endpoint).await[0].signal, observed[0].signal);
    // The phone never joined the original space. It learns earlier observations only
    // when it joins the owner's note, without getting a copy of the report.
    let online = || BrokerClient::start(phone.endpoint.clone(), broker.connector());
    let p = online();
    p.connected(WAIT).await.unwrap();
    assert!(signals(&phone.endpoint).await.is_empty());
    let notes = bob
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            rtk_sdk::SpaceKind::Solo,
        )
        .await
        .unwrap();
    common::join(pki, &bob, &b, &phone, notes).await;
    eventually(&phone.endpoint, || async {
        !signals(&phone.endpoint).await.is_empty()
    })
    .await;
    let shared = signals(&phone.endpoint).await;
    assert_eq!(shared.len(), 1);
    assert_eq!(shared[0].signal, observed[0].signal);
    assert!(shared[0].evidence_unavailable);
    assert!(shared[0].response.is_none());
    p.close().await;
    // Only the subject can answer, and the answer reaches the observer.
    assert_eq!(
        rtk_types::HasOutcome::outcome(
            &bob.endpoint
                .respond_reputation_evidence(report, "not about me".into())
                .await
                .unwrap_err()
        ),
        rtk_types::Outcome::NotFound
    );
    alice
        .endpoint
        .respond_reputation_evidence(report, "Fixed in the next build.".into())
        .await
        .unwrap();
    a.flush();
    eventually(&bob.endpoint, || async {
        signals(&bob.endpoint).await[0]
            .response
            .as_ref()
            .is_some_and(|answer| answer.statement.text == "Fixed in the next build.")
    })
    .await;
    // Alice's own device takes in what she sent only at the server's word, maybe after Bob's.
    eventually(&alice.endpoint, || async {
        signals(&alice.endpoint).await[0].response.is_some()
    })
    .await;
    let p = online();
    p.connected(WAIT).await.unwrap();
    eventually(&phone.endpoint, || async {
        signals(&phone.endpoint)
            .await
            .iter()
            .any(|view| view.response.is_some())
    })
    .await;
    let caught_up = signals(&phone.endpoint).await;
    assert_eq!(caught_up.len(), 1, "the answer did not add a second vote");
    assert_eq!(
        caught_up[0].response,
        signals(&alice.endpoint).await[0].response
    );
    assert_eq!(
        phone
            .endpoint
            .reputation_response_ref(report)
            .await
            .unwrap(),
        alice
            .endpoint
            .reputation_response_ref(report)
            .await
            .unwrap()
    );

    // A sibling cannot claim the desk's report as its own or speak for the desk.
    let mut copies = Vec::new();
    for row in phone.endpoint.history(notes).await.unwrap() {
        if let Ok(body) = phone.endpoint.body(row.message).await
            && let rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain { name, body }) =
                body.payload
            && name == "rtk-sdk.observation/1"
        {
            copies.push(body);
        }
    }
    let original = copies.first().unwrap();
    let copy = || {
        rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
            name: "rtk-sdk.observation/1".into(),
            body: original.clone(),
        })
    };
    let outside = bob
        .endpoint
        .send(rtk_sdk::Compose::new(space, thread, copy()))
        .await;
    assert_eq!(
        rtk_types::HasOutcome::outcome(&outside.unwrap_err()),
        rtk_types::Outcome::PolicyDenied
    );
    let mut forged: Observation = rtk_codec::from_slice(original).unwrap();
    forged.signal.observer = phone.device;
    let thread = phone.endpoint.space_info(notes).await.unwrap().main_thread;
    for (body, expected) in [
        (original.clone(), rtk_types::Outcome::PolicyDenied),
        (
            rtk_codec::to_vec(&forged).unwrap(),
            rtk_types::Outcome::TargetMismatch,
        ),
    ] {
        let payload = rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
            name: "rtk-sdk.observation/1".into(),
            body,
        });
        let id = phone
            .endpoint
            .send(rtk_sdk::Compose::new(notes, thread, payload))
            .await
            .unwrap();
        let seq = p.wait_accepted(id, WAIT).await.unwrap();
        eventually(&bob.endpoint, || async {
            bob.endpoint.space_info(notes).await.unwrap().cursor >= seq
        })
        .await;
        let row = bob
            .endpoint
            .history(notes)
            .await
            .unwrap()
            .into_iter()
            .find(|row| row.message.seq == seq)
            .unwrap();
        assert_eq!(row.status, rtk_sdk::HistoryStatus::Denied(expected));
    }
    assert_eq!(signals(&bob.endpoint).await.len(), 1);
    // A fresh observation travels immediately, without another join or an answer.
    let second = file(78).await;
    eventually(&phone.endpoint, || async {
        let views = signals(&phone.endpoint).await;
        views.len() == 2
            && views.iter().any(|view| {
                view.signal.evidence == second
                    && view.signal.observer == bob.device
                    && view.response.is_none()
            })
    })
    .await;
    p.close().await;
    // A device removed from the owner's active set no longer contributes to its view.
    let key = rtk_crypto::KeyStore::signing_key(&*bob.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let removal = rtk_proto::Signed::sign(
        rtk_identity::DeviceSetRemoval {
            ground: None,
            principal: bob.principal,
            device: bob.device,
            removed_at: pki.now(),
        },
        &key,
    )
    .unwrap();
    phone
        .endpoint
        .record_device_removal(removal, key.verifying_key())
        .await
        .unwrap();
    assert!(signals(&phone.endpoint).await.is_empty());
    let stale = phone
        .endpoint
        .send(rtk_sdk::Compose::new(notes, thread, copy()))
        .await;
    assert_eq!(
        rtk_types::HasOutcome::outcome(&stale.unwrap_err()),
        rtk_types::Outcome::PolicyDenied
    );
    bob.endpoint.burn_local(report).await.unwrap();
    assert!(
        signals(&bob.endpoint)
            .await
            .iter()
            .any(|view| view.signal.evidence == report && view.evidence_unavailable)
    );
    assert!(
        signals(&alice.endpoint)
            .await
            .iter()
            .any(|view| view.signal.evidence == report && !view.evidence_unavailable),
        "Alice still holds the report she was sent"
    );
    bob.endpoint.burn_local(message).await.unwrap();
    assert!(
        bob.endpoint
            .search(space, "engine".into(), 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        alice
            .endpoint
            .search(space, "engine".into(), 10)
            .await
            .unwrap(),
        vec![message],
        "local burn does not erase another principal's copy"
    );
    clock.advance(rtk_sdk::REPUTATION_HALF_LIFE);
    clock.advance(rtk_sdk::REPUTATION_HALF_LIFE);
    let aged = signals(&bob.endpoint).await;
    assert_eq!(aged[0].half_lives, 2);
    assert!(
        aged.iter()
            .any(|view| view.signal.evidence == report && view.weight_permille() == 125)
    );
    for _ in 0..8 {
        clock.advance(rtk_sdk::REPUTATION_HALF_LIFE);
    }
    assert!(signals(&bob.endpoint).await.is_empty(), "it has faded");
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

/// There is one setting for quiet hours (§11.2). Members see it only where the principal chose to
/// show it, and what they see follows it at the pace of a declaration (§13.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quiet_hours_are_shown_by_choice_and_follow_the_setting() {
    let clock = clock();
    let pki = Pki::new(Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 4603, PrincipalKind::Human).await;
    let endpoint = &alice.endpoint;
    let hours = |from_minute| rtk_types::QuietHours {
        from_minute,
        until_minute: 7 * 60,
        utc_offset_minutes: 60,
        ceiling: rtk_types::WakeLevel::None,
    };
    endpoint
        .set_quiet_hours(Some(hours(22 * 60)))
        .await
        .unwrap();
    let silent = endpoint
        .declare_availability(true, false, None)
        .await
        .unwrap();
    assert_eq!(
        silent.quiet_hours, None,
        "setting them shows them to nobody"
    );
    clock.advance(DurationMs::from_hours(1));
    let shown = endpoint
        .declare_availability(true, true, None)
        .await
        .unwrap();
    let at = |from, until| Some(rtk_sdk::QuietHoursShown { from, until });
    assert_eq!(shown.quiet_hours, at(21, 6));

    // Within the hour a new setting holds, but what members see waits.
    endpoint
        .set_quiet_hours(Some(hours(20 * 60)))
        .await
        .unwrap();
    assert_eq!(
        endpoint.quiet_hours().await.unwrap().hours,
        Some(hours(20 * 60))
    );
    endpoint.refresh_availability().await.unwrap();
    clock.advance(DurationMs::from_hours(1));
    let due = clock.now();
    endpoint.refresh_availability().await.unwrap();
    clock.advance(DurationMs::from_mins(1));
    let current = endpoint
        .declare_availability(true, true, None)
        .await
        .unwrap();
    assert_eq!(current.quiet_hours, at(19, 6));
    assert_eq!(
        (current.version, current.declared_at),
        (shown.version + 1, due),
        "the refresh declared it, once"
    );
}

/// §13.3. A shared space alone, a DM alone and even a partner in both are insufficient.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn observations_use_only_existing_direct_spaces_with_current_colleagues() {
    use rtk_proto::{ControlPayload, Payload};
    use rtk_sdk::{Compose, SpaceKind};
    use rtk_types::{HasOutcome, Outcome};
    let mut pki = common::system_pki();
    let mut partner = pki.peer_org(9);
    partner.broker = pki.broker.clone();
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, 4651, PrincipalKind::Human).await;
    let observer = Member::enroll(&pki, 4652, PrincipalKind::Human).await;
    let peer = Member::enroll(&pki, 4653, PrincipalKind::Human).await;
    let foreign = Member::enroll(&partner, 4654, PrincipalKind::Human).await;
    let outside = Member::enroll(&pki, 4655, PrincipalKind::Human).await;
    let members = [&owner, &observer, &peer, &foreign, &outside];
    for (index, member) in members.iter().enumerate() {
        for other in &members[..index] {
            introduce(member, other).await;
        }
    }
    let [a, b, c, d, e] =
        members.map(|m| BrokerClient::start(m.endpoint.clone(), broker.connector()));
    for client in [&a, &b, &c, &d, &e] {
        client.connected(WAIT).await.unwrap();
    }
    let space = owner
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    for member in [&foreign, &peer, &observer] {
        common::join(&pki, &owner, &a, member, space).await;
    }
    let epoch = owner.endpoint.space_info(space).await.unwrap().epoch;
    for member in [&foreign, &peer, &observer] {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(space).await.unwrap().epoch == epoch
        })
        .await;
        common::confirm_growth(member, space).await;
    }
    let other_org = direct_space(&pki, &observer, &b, &foreign).await;
    let other_space = direct_space(&pki, &observer, &b, &outside).await;
    let report = async |key: u8| {
        let id = observer
            .endpoint
            .report_defect(
                space,
                None,
                rtk_proto::DefectReport {
                    target: "engine".into(),
                    steps: vec!["start".into()],
                    observed: "stopped".into(),
                    expected: "running".into(),
                    severity: rtk_proto::Severity::High,
                    fingerprint: format!("engine-{key}"),
                },
                false,
                rtk_types::RequestId::from_bytes([key; 16]),
                [key; 32],
            )
            .await
            .unwrap();
        b.wait_accepted(id, WAIT).await.unwrap();
        observer.endpoint.sent_ref(id).await.unwrap()
    };
    let first = report(1).await;
    let views = async |m: &Member| {
        m.endpoint
            .reputation_observations(Some(space))
            .await
            .unwrap()
    };
    eventually(&owner.endpoint, || async {
        views(&owner)
            .await
            .iter()
            .any(|v| v.signal.evidence == first)
    })
    .await;
    assert_eq!(
        observer
            .endpoint
            .direct_space(peer.principal)
            .await
            .unwrap(),
        None
    );
    assert!(views(&peer).await.is_empty());

    // The colleague opened this pair, so the creator's policy names the observer as peer.
    let pair = direct_space(&pki, &peer, &c, &observer).await;
    let second = report(2).await;
    eventually(&peer.endpoint, || async { !views(&peer).await.is_empty() }).await;
    let learned = views(&peer).await;
    assert_eq!(learned.len(), 1);
    assert_eq!(learned[0].signal.evidence, second);
    assert_eq!(learned[0].signal.subject, owner.principal);
    assert_eq!(learned[0].observer_principal, observer.principal);
    assert_eq!(learned[0].signal.observer, observer.device);
    assert!(
        learned[0].evidence_unavailable,
        "only the owner got the report body"
    );
    eventually(&owner.endpoint, || async {
        views(&owner)
            .await
            .iter()
            .any(|v| v.signal.evidence == second)
    })
    .await;
    let reply = owner
        .endpoint
        .respond_reputation_evidence(second, "Repaired".into())
        .await
        .unwrap();
    a.wait_accepted(reply, WAIT).await.unwrap();
    eventually(&peer.endpoint, || async {
        views(&peer).await.iter().any(|v| v.answered)
    })
    .await;
    let updated = views(&peer).await;
    assert_eq!(updated.len(), 1);
    assert!(updated[0].response.is_none());
    assert_eq!(
        peer.endpoint.reputation_response_ref(second).await.unwrap(),
        None
    );
    assert!(views(&observer).await.iter().any(|v| {
        v.signal.evidence == second
            && v.response
                .as_ref()
                .is_some_and(|r| r.statement.text == "Repaired")
    }));
    let mut copies = vec![];
    for row in peer.endpoint.history(pair).await.unwrap() {
        if let Ok(body) = peer.endpoint.body(row.message).await
            && let Payload::Control(ControlPayload::Domain { name, body: bytes }) = &body.payload
            && name == "rtk-sdk.observation/1"
        {
            let copy: Observation = rtk_codec::from_slice(bytes).unwrap();
            assert!(
                copy.answer.is_none(),
                "no answer text or header in the pair"
            );
            assert!(!row.host_readable);
            assert!(
                peer.endpoint
                    .inbox_entry(row.message)
                    .await
                    .unwrap()
                    .is_none()
            );
            copies.push(body.payload);
        }
    }
    assert_eq!(copies.len(), 2);
    let replay = async |channel| {
        let thread = observer
            .endpoint
            .space_info(channel)
            .await
            .unwrap()
            .main_thread;
        observer
            .endpoint
            .send(Compose::new(channel, thread, copies[0].clone()))
            .await
    };
    for (member, channel) in [(&foreign, other_org), (&outside, other_space)] {
        assert_eq!(
            replay(channel).await.unwrap_err().outcome(),
            Outcome::PolicyDenied
        );
        assert!(views(member).await.is_empty());
    }

    // Hold a valid encrypted copy. Removal in the source space does not remove the DM.
    b.close().await;
    let id = replay(pair).await.unwrap();
    let (_, send) = observer
        .endpoint
        .outbox_batch(128)
        .await
        .unwrap()
        .into_iter()
        .find(|(queued, _)| *queued == id)
        .unwrap();
    assert_eq!(
        send.header.statement.wake_requested,
        rtk_types::WakeLevel::None
    );
    let remove = owner
        .endpoint
        .remove_device(space, observer.device)
        .await
        .unwrap();
    let seq = a.wait_accepted(remove, WAIT).await.unwrap();
    eventually(&peer.endpoint, || async {
        peer.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    assert!(
        views(&peer).await.is_empty(),
        "removed observers stop counting"
    );
    let accepted: rtk_proto::SendAccepted = broker
        .sequence_raw(observer.device, send)
        .await
        .open()
        .unwrap();
    let late = accepted.annotation.statement.message_ref();
    eventually(&peer.endpoint, || async {
        peer.endpoint.space_info(pair).await.unwrap().cursor >= late.seq
    })
    .await;
    let row = peer
        .endpoint
        .history(pair)
        .await
        .unwrap()
        .into_iter()
        .find(|row| row.message == late)
        .unwrap();
    assert_eq!(
        row.status,
        rtk_sdk::HistoryStatus::Denied(Outcome::PolicyDenied)
    );

    // The disconnected observer learns of a device removal after preparation.
    let key = rtk_crypto::KeyStore::signing_key(&*peer.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let removal = rtk_proto::Signed::sign(
        rtk_identity::DeviceSetRemoval {
            ground: None,
            principal: peer.principal,
            device: peer.device,
            removed_at: pki.now(),
        },
        &key,
    )
    .unwrap();
    observer
        .endpoint
        .record_device_removal(removal, key.verifying_key())
        .await
        .unwrap();
    let released = observer.endpoint.outbox_batch(128).await.unwrap();
    assert!(!released.iter().any(|(queued, _)| *queued == id));
    // sequence_raw already accepted the exported header. A local refusal
    // must withhold it without declaring that sender position reusable.
    assert_eq!(
        observer.endpoint.outbox_status(id).await.unwrap(),
        rtk_sdk::OutboxStatus::Queued
    );
    assert_eq!(
        replay(pair).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    for client in [a, c, d, e] {
        client.close().await;
    }
}
