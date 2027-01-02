//! Two enrolled endpoints, a direct space, and messages through the validation pipeline.

mod common;

use common::{Member, WAIT, direct_space, eventually, introduce, system_pki};
use rtk_proto::{DispatchPayload, Payload, PrincipalKind};
use rtk_sdk::{BrokerClient, InboxState, SdkError, SpaceKind, SpaceState};
use rtk_types::{Confidentiality, ConfidentialityLabel, Discoverability, Outcome};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_endpoints_exchange_validated_messages_in_a_direct_space() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 1, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 2, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();

    let space = direct_space(&pki, &alice, &a, &bob).await;
    let info = alice.endpoint.space_info(space).await.unwrap();
    assert_eq!(
        info.kind,
        SpaceKind::Direct {
            peer: bob.principal
        }
    );
    assert_eq!(info.state, SpaceState::Active);
    assert_eq!(info.discoverability, Discoverability::Private);
    assert_eq!(info.confidentiality, Confidentiality::Sealed);
    assert_eq!(info.label, ConfidentialityLabel::Sealed);
    assert_eq!(info.members.len(), 2);
    let bob_info = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(bob_info.epoch, info.epoch);

    let thread = info.main_thread;
    let sent = alice
        .endpoint
        .send_text(space, thread, "hello bob".into())
        .await
        .unwrap();
    let seq = a.wait_accepted(sent, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .inbox()
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.message.seq == seq)
    })
    .await;
    let entry = bob
        .endpoint
        .inbox()
        .await
        .unwrap()
        .into_iter()
        .find(|entry| entry.message.seq == seq)
        .unwrap();
    assert_eq!(entry.sender, alice.principal);
    assert_eq!(entry.state, InboxState::Pending);
    let dispatched = bob.endpoint.dispatch(entry.message).await.unwrap();
    match dispatched.message_value.payload() {
        DispatchPayload::Content(Payload::Text(text)) => assert_eq!(text.text, "hello bob"),
        other => panic!("unexpected payload {other:?}"),
    }
    bob.endpoint.injected(entry.message).await.unwrap();

    // And back the other way.
    let reply = bob
        .endpoint
        .send_text(space, thread, "hello alice".into())
        .await
        .unwrap();
    let reply_seq = b.wait_accepted(reply, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .inbox()
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.message.seq == reply_seq)
    })
    .await;
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_conditional_register_writes_resolve_alike_and_the_loser_learns_cas_conflict() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 3, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 4, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let name = || "owner".to_string();

    let first = alice
        .endpoint
        .write_register(space, thread, name(), b"alice".to_vec(), None)
        .await
        .unwrap();
    let base = a.wait_accepted(first, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .register(space, name())
            .await
            .unwrap()
            .is_some_and(|value| value.seq == base)
    })
    .await;

    // Both write against the same current write; the sequencer orders them.
    let (from_alice, from_bob) = tokio::join!(
        alice
            .endpoint
            .write_register(space, thread, name(), b"alice again".to_vec(), Some(base)),
        bob.endpoint
            .write_register(space, thread, name(), b"bob".to_vec(), Some(base)),
    );
    let (alice_result, bob_result) = tokio::join!(
        a.wait_accepted(from_alice.unwrap(), WAIT),
        b.wait_accepted(from_bob.unwrap(), WAIT),
    );
    let (winner, value) = match (alice_result, bob_result) {
        (Ok(seq), Err(SdkError::Outcome(Outcome::CasConflict))) => (seq, b"alice again".to_vec()),
        (Err(SdkError::Outcome(Outcome::CasConflict)), Ok(seq)) => (seq, b"bob".to_vec()),
        other => panic!("exactly one conditional write wins: {other:?}"),
    };
    for member in [&alice, &bob] {
        eventually(&member.endpoint, || async {
            member
                .endpoint
                .register(space, name())
                .await
                .unwrap()
                .is_some_and(|current| current.seq == winner)
        })
        .await;
        let current = member
            .endpoint
            .register(space, name())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.value, value);
        let history = member
            .endpoint
            .register_history_refs(space, name(), None, 10)
            .await
            .unwrap();
        assert_eq!(
            history.iter().map(|item| item.seq).collect::<Vec<_>>(),
            [base, winner]
        );
    }
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn newcomer_checks_conditional_register_writes_without_reading_the_old_value() {
    use rtk_env::{Clock, ManualClock, SystemClock};
    use rtk_types::{BurnTrigger, DurationMs};
    let clock = std::sync::Arc::new(ManualClock::new(SystemClock.now()));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 3, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 4, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let write = async |value: &str, expected| {
        let id = alice
            .endpoint
            .write_register(
                space,
                thread,
                "plan".into(),
                value.as_bytes().to_vec(),
                expected,
            )
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap()
    };
    let old = write("old", None).await;
    let intermediate = write("private", Some(old)).await;
    let declaration = alice
        .endpoint
        .coordinate(
            space,
            rtk_delivery::CoordinationCommand::RegisterHistory {
                register: "plan".into(),
                history: rtk_delivery::RegisterHistory::LatestOnly(BurnTrigger::AfterDuration {
                    after: DurationMs::from_secs(10),
                }),
            },
        )
        .await
        .unwrap();
    a.wait_accepted(declaration, WAIT).await.unwrap();
    let base = write("also private", Some(intermediate)).await;
    common::join(&pki, &alice, &a, &bob, space).await;
    assert!(
        bob.endpoint
            .register(space, "plan".into())
            .await
            .unwrap()
            .is_none()
    );
    let stale = bob
        .endpoint
        .write_register(space, thread, "plan".into(), vec![1], Some(old))
        .await
        .unwrap();
    assert!(matches!(
        b.wait_accepted(stale, WAIT).await,
        Err(SdkError::Outcome(Outcome::CasConflict))
    ));
    let first = write("shared", Some(base)).await;
    let last = write("later", Some(first)).await;
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .register(space, "plan".into())
            .await
            .unwrap()
            .is_some_and(|v| v.seq == last && v.value == b"later")
    })
    .await;
    // Bob did not receive the declaration as history. Both devices still
    // retire the shared write, even when its replacement has already burned.
    for member in [&alice, &bob] {
        let endpoint = &member.endpoint;
        let refs = endpoint
            .register_history_refs(space, "plan".into(), Some(first), 1)
            .await
            .unwrap();
        assert_eq!(refs[0].seq, last);
        endpoint.burn_local(refs[0]).await.unwrap();
        assert_eq!(
            endpoint
                .register(space, "plan".into())
                .await
                .unwrap()
                .unwrap()
                .seq,
            first
        );
    }
    clock.advance(DurationMs::from_secs(11));
    assert!(
        bob.endpoint
            .register(space, "plan".into())
            .await
            .unwrap()
            .is_none()
    );
    // The earlier write predates the declaration and remains Alice's fallback.
    // Only Alice has its payload. Bob must still agree about the CAS base.
    // Alice makes the comparison without first refreshing her projection.
    let next = write("after expiry", Some(old)).await;
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .register(space, "plan".into())
            .await
            .unwrap()
            .is_some_and(|value| value.seq == next)
    })
    .await;
    a.close().await;
    b.close().await;
}
