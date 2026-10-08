//! The validation pipeline and dispatch gates (§6.4, §8.4, §8.5): a header that disagrees with
//! its body is refused before injection, a message burned before dispatch is never injected,
//! and a view-once message is dispatched at most once, even across a crash.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use common::raw::RawDevice;
use common::{Member, Pki, WAIT, direct_space, eventually, introduce, join};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    AncestryDigest, Audience, HeaderBurnClass, IdempotencyKey, Payload, PrincipalKind,
    PublicHeader, RequestPayload, SealedBody, SizeBucket, TextPayload,
};
use rtk_sdk::{BrokerClient, Compose, HistoryStatus, InboxState, SdkError, SpaceKind};
use rtk_types::{
    BurnClass, BurnTrigger, DurationMs, Generation, Kind, OpClass, Outcome, RequestId,
    RetentionClass, WakeLevel,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_header_that_disagrees_with_its_body_is_refused_before_injection() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 11, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 12, PrincipalKind::Human).await;
    let mut raw = RawDevice::new(&pki, 13);
    introduce(&alice, &bob).await;
    for member in [&alice, &bob] {
        member
            .endpoint
            .record_principal(raw.facts.clone())
            .await
            .unwrap();
        raw.know(&member.facts);
    }
    broker.register_device(raw.device, raw.signer.verifying_key().unwrap());
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();

    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    // The hostile device joins through the ordinary consent-gated path.
    let admission = pki.committer_admission(space, raw.principal, &alice);
    alice
        .endpoint
        .record_committer_admission(admission.clone())
        .await
        .unwrap();
    bob.endpoint
        .record_committer_admission(admission)
        .await
        .unwrap();
    let invitation = alice.endpoint.invite(space, raw.principal).await.unwrap();
    let offer = raw.offer(&pki, invitation);
    let pending = alice.endpoint.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    raw.join(&pki, &welcome);
    let info = alice.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.members.len(), 3);
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().epoch == info.epoch
    })
    .await;

    // Header says text; the sealed body is a typed request (T-HON-2).
    let request = RequestId::from_bytes([3; 16]);
    let header = PublicHeader {
        space,
        thread: info.main_thread,
        sender_device: raw.device,
        kind: Kind::Text,
        op_class: OpClass::Inform,
        request_id: request,
        parent_request: None,
        ancestry_digest: AncestryDigest::root(&space, &request),
        hop_count: 0,
        claimed_state_change: None,
        claim_generation: Generation(0),
        size_bucket: SizeBucket(0),
        audience: Audience::ThreadSubscribers,
        wake_requested: WakeLevel::None,
        wake_targets: BTreeSet::new(),
        budget_claim: None,
        burn_class: HeaderBurnClass::default(),
        retention_class: RetentionClass::default(),
        effect_class: None,
        idempotency_key: IdempotencyKey([9; 16]),
        content_commitment: rtk_crypto::ContentCommitment([0; 32]),
        policy_generation: Generation(1),
        capability_ref: None,
        prev_link: rtk_proto::ChainLink::GENESIS,
    };
    let body = SealedBody::new(
        Payload::Request(RequestPayload {
            op: "send".into(),
            args: Vec::new(),
            deadline: pki.now().saturating_add(DurationMs::from_hours(1)),
        }),
        raw.franking(),
    );
    let send = raw.seal(&pki, space, header, &body);
    let answer = broker.sequence_raw(raw.device, send).await;
    let accepted: rtk_proto::SendAccepted = answer.open().unwrap();
    let message = accepted.annotation.statement.message_ref();

    for member in [&alice, &bob] {
        eventually(&member.endpoint, || async {
            member
                .endpoint
                .history(space)
                .await
                .unwrap()
                .iter()
                .any(|entry| entry.message == message)
        })
        .await;
        let history = member.endpoint.history(space).await.unwrap();
        let entry = history
            .iter()
            .find(|entry| entry.message == message)
            .unwrap();
        assert_eq!(entry.status, HistoryStatus::Denied(Outcome::HeaderMismatch));
        assert!(
            member
                .endpoint
                .inbox_entry(message)
                .await
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            member.endpoint.dispatch(message).await,
            Err(SdkError::Outcome(Outcome::NotFound))
        ));
    }
    a.close().await;
    b.close().await;
}

async fn burning_pair(
    clock: Arc<dyn Clock>,
) -> (
    Pki,
    Member,
    Member,
    BrokerClient,
    BrokerClient,
    rtk_types::SpaceId,
    common::SqliteBroker,
) {
    let pki = Pki::new(clock);
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 21, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 22, PrincipalKind::Agent).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;
    (pki, alice, bob, a, b, space, broker)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_burned_before_dispatch_is_never_injected() {
    let clock = ManualClock::new(SystemClock.now());
    let (pki, alice, bob, a, b, space, _broker) = burning_pair(Arc::new(clock.clone())).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "read this within a minute".into(),
            supersedes: None,
        }),
    );
    compose.burn = Some(HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::AfterDuration {
            after: DurationMs::from_mins(1),
        }]),
        hide_until_floor: false,
    });
    let id = alice.endpoint.send(compose).await.unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .inbox()
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.message.seq == seq)
    })
    .await;
    let message = bob
        .endpoint
        .inbox()
        .await
        .unwrap()
        .into_iter()
        .find(|entry| entry.message.seq == seq)
        .unwrap()
        .message;
    // Validated and pending; the trigger fires before anyone dispatches it.
    clock.advance(DurationMs::from_mins(2));
    let refused = bob.endpoint.dispatch(message).await.unwrap_err();
    assert_eq!(
        refused.to_string(),
        Outcome::BurnedBeforeDelivery.to_string()
    );
    let entry = bob.endpoint.inbox_entry(message).await.unwrap().unwrap();
    assert_eq!(entry.state, InboxState::BurnedBeforeDelivery);
    assert!(bob.endpoint.body(message).await.is_err());
    let history = bob.endpoint.history(space).await.unwrap();
    assert_eq!(
        history
            .iter()
            .find(|e| e.message == message)
            .unwrap()
            .status,
        HistoryStatus::Burned
    );
    let _ = pki;
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_view_once_message_is_dispatched_at_most_once_even_across_a_crash() {
    let (pki, alice, mut bob, a, b, space, _broker) = burning_pair(Arc::new(SystemClock)).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut first = None;
    for text in ["once", "once more"] {
        let mut compose = Compose::new(
            space,
            thread,
            Payload::Text(TextPayload {
                text: text.into(),
                supersedes: None,
            }),
        );
        compose.burn = Some(HeaderBurnClass {
            triggers: BurnClass::new([BurnTrigger::ViewOnce]),
            hide_until_floor: false,
        });
        let id = alice.endpoint.send(compose).await.unwrap();
        let seq = a.wait_accepted(id, WAIT).await.unwrap();
        first.get_or_insert(seq);
    }
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox().await.unwrap().len() >= 2
    })
    .await;
    let inbox = bob.endpoint.inbox().await.unwrap();
    let (one, two) = (inbox[0].message, inbox[1].message);

    // The first is dispatched once and acknowledged: its copy burns.
    let dispatched = bob.endpoint.dispatch(one).await.unwrap();
    assert!(dispatched.message_value.requires_dispatch_record());
    bob.endpoint.acknowledge(one).await.unwrap();
    assert!(bob.endpoint.dispatch(one).await.is_err());

    // The second is dispatched, and the endpoint dies before the agent confirms it.
    let _lost = bob.endpoint.dispatch(two).await.unwrap();
    b.close().await;
    bob.reopen(&pki).await;
    let entry = bob.endpoint.inbox_entry(two).await.unwrap().unwrap();
    assert_eq!(entry.state, InboxState::ViewConsumedUnconfirmed);
    let refused = bob.endpoint.dispatch(two).await.unwrap_err();
    assert_eq!(
        refused.to_string(),
        Outcome::ViewConsumedUnconfirmed.to_string()
    );
    a.close().await;
}
