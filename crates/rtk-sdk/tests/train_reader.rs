//! Own posture and derivative decisions after withdrawal of `consent.manifest` (PRD §12.9, §23.4).
mod common;
use common::{Member, WAIT, eventually, introduce, join, system_pki};
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    BridgeTarget, ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject,
    DerivativeValue, PrincipalKind,
};
use rtk_sdk::{BrokerClient, SpaceKind};
use rtk_types::{DurationMs, HasOutcome, RegistrationId, SpaceId};

/// An agent whose own rule accepts a space the host can read goes on writing there after growth.
async fn agent_in_a_forum(withdraw: bool, seed: u64) {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let agent = Member::enroll(&pki, seed + 1, PrincipalKind::Agent).await;
    let carol = Member::enroll(&pki, seed + 2, PrincipalKind::Human).await;
    introduce(&alice, &agent).await;
    introduce(&alice, &carol).await;
    introduce(&agent, &carol).await;
    let ask = ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Admission,
        ConsentDecision::Ask,
        None,
        ConsentScope::Global,
        Some(pki.now().saturating_add(DurationMs::from_days(29))),
        false,
        None,
        None,
    );
    let keep = [
        ConsentAction::Contact,
        ConsentAction::Dispatch,
        ConsentAction::Wake,
    ];
    // `narrow_consent` keeps the allowance for the space posture by itself.
    agent.narrow_consent(&pki, vec![ask.unwrap()], &keep).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(agent.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Forum), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &agent, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    // The first attempt tells an agent the forum is public (§6.2).
    let warning = agent
        .endpoint
        .send_text(space, thread, "first attempt".into())
        .await;
    assert!(matches!(warning, Err(rtk_sdk::SdkError::SpaceIsPublic)));
    let id = agent
        .endpoint
        .send_text(space, thread, "before".into())
        .await
        .unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    if withdraw {
        agent.withdraw_manifest(&pki).await;
    }
    join(&pki, &alice, &a, &carol, space).await;
    eventually(&agent.endpoint, || async {
        let info = agent.endpoint.space_info(space).await.unwrap();
        info.members.contains(&carol.principal)
    })
    .await;
    let sent = agent
        .endpoint
        .send_text(space, thread, "after growth".into())
        .await;
    let sent = match sent {
        Ok(id) => b.wait_accepted(id, WAIT).await.map(drop),
        Err(error) => Err(error),
    };
    assert_eq!(sent.map_err(|error| error.outcome()), Ok(()));
    for client in [a, b, c] {
        client.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_agent_in_a_forum() {
    agent_in_a_forum(false, 9701).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawn_agent_in_a_forum() {
    agent_in_a_forum(true, 9711).await;
}

#[tokio::test]
async fn withdrawn_agent_keeps_its_own_notice_destination() {
    let pki = system_pki();
    let agent = Member::enroll(&pki, 9741, PrincipalKind::Agent).await;
    let space = agent
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let check = || {
        agent
            .endpoint
            .check_notify_registration(space, "email".into())
    };
    check().await.unwrap();
    agent.withdraw_manifest(&pki).await;
    check().await.unwrap();
}

const BRIDGE: RegistrationId = RegistrationId::from_bytes([9; 16]);

async fn bridge_author(pki: &common::Pki, seed: u64) -> Member {
    let opts_in = ConsentRule::new(
        ConsentSubject::ViaBridge,
        ConsentAction::Derivatives,
        ConsentDecision::Allow,
        None,
        ConsentScope::Global,
        Some(pki.now().saturating_add(DurationMs::from_days(7))),
        false,
        Some(BridgeTarget::Attachment(BRIDGE)),
        None,
    );
    Member::enroll_with_rule(pki, seed, PrincipalKind::Human, opts_in.unwrap()).await
}

async fn opt_in(endpoint: &rtk_sdk::Endpoint, client: &BrokerClient, space: SpaceId) {
    let allowed = endpoint
        .publish_derivative_consent(space, DerivativeValue::Allow)
        .await
        .unwrap();
    client.wait_accepted(allowed, WAIT).await.unwrap();
    let candidates = vec![rtk_sdk::BridgeCandidate::new(
        BRIDGE,
        "slack".into(),
        "acme",
    )];
    let opted = endpoint
        .sync_bridge_consent(space, candidates)
        .await
        .unwrap()
        .expect("the opt-in");
    client.wait_accepted(opted, WAIT).await.unwrap();
}

async fn opted_in(
    pki: &common::Pki,
    broker: &common::SqliteBroker,
    seed: u64,
) -> (Member, SpaceId) {
    let bob = bridge_author(pki, seed).await;
    let endpoint = &bob.endpoint;
    let space = endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();

    let client = BrokerClient::start(endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    opt_in(endpoint, &client, space).await;
    client.close().await;
    (bob, space)
}

/// An author who opted in to a bridge writes `deny` while away. It still has to go out.
async fn queued_refusal(withdraw: bool, seed: u64) {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let (bob, space) = opted_in(&pki, &broker, seed).await;
    let endpoint = &bob.endpoint;
    let refusal = endpoint
        .publish_derivative_consent(space, DerivativeValue::Deny)
        .await
        .unwrap();
    if withdraw {
        bob.withdraw_manifest(&pki).await;
    }
    let client = BrokerClient::start(endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let sent = client.wait_accepted(refusal, WAIT).await;
    let value = endpoint
        .consent_projections(space, [bob.principal].into())
        .await
        .unwrap()
        .fresh(
            bob.principal,
            space,
            endpoint.now(),
            DurationMs::from_days(1),
        )
        .map(|held| held.value);
    assert_eq!(
        (sent.map(drop).map_err(|error| error.outcome()), value),
        (Ok(()), Some(DerivativeValue::Deny))
    );
    // A reader that has not heard of the withdrawal sees the actual publication.
    let records = endpoint
        .control_records(
            space,
            "rtk-sdk.derivative-consent".into(),
            rtk_types::Seq(0),
            8,
        )
        .await
        .unwrap();
    let sent: rtk_policy::ConsentProjection =
        rtk_codec::from_slice(&records.last().unwrap().body).unwrap();
    assert_eq!(sent.value, DerivativeValue::Deny);
    assert_eq!(sent.bridge_attachments.contains(&BRIDGE), !withdraw);
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_queued_refusal() {
    queued_refusal(false, 9721).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawn_queued_refusal() {
    queued_refusal(true, 9731).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawn_author_can_reopen_quoting_without_renewing_a_bridge() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    broker.serve_journal_pages(common::broker::JournalPage::Kept);
    let (bob, space) = opted_in(&pki, &broker, 9751).await;
    let alice = Member::enroll(&pki, 9752, PrincipalKind::Human).await;
    introduce(&bob, &alice).await;
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    a.connected(WAIT).await.unwrap();
    join(&pki, &bob, &b, &alice, space).await;
    let deny = bob
        .endpoint
        .publish_derivative_consent(space, DerivativeValue::Deny)
        .await
        .unwrap();
    b.wait_accepted(deny, WAIT).await.unwrap();
    let sees = async |value, attached| {
        let held = alice
            .endpoint
            .consent_projections(space, [bob.principal].into())
            .await
            .unwrap();
        held.fresh(
            bob.principal,
            space,
            alice.endpoint.now(),
            DurationMs::from_days(1),
        )
        .is_some_and(|p| p.value == value && p.bridge_attachments.contains(&BRIDGE) == attached)
    };
    eventually(&alice.endpoint, || sees(DerivativeValue::Deny, true)).await;
    bob.withdraw_manifest(&pki).await;
    let id = widens(&bob, space).await;
    b.wait_accepted(id, WAIT).await.unwrap();
    eventually(&alice.endpoint, || {
        sees(DerivativeValue::WithinSpace, false)
    })
    .await;
    a.close().await;
    b.close().await;
}

/// The controllers of `author`, who said `deny`, let its words be quoted in `space`.
async fn widens(author: &Member, space: SpaceId) -> rtk_sdk::OutboxId {
    let signed = signs(author, space).await;
    let queued = author.endpoint.widen_derivative_consent(signed).await;
    queued.unwrap()
}
async fn signs(author: &Member, space: SpaceId) -> rtk_proto::SignedControllerStatement {
    let endpoint = &author.endpoint;
    let widening = endpoint.derivative_widening(space, DerivativeValue::WithinSpace);
    let statement = rtk_proto::ControllerStatement {
        principal: author.principal,
        body: widening.await.unwrap(),
        signed_at: endpoint.now(),
    };
    let keys = common::controller_keys(author.principal);
    let keys: Vec<_> = keys.iter().collect();
    rtk_proto::SignedControllerStatement::sign_ed25519(statement, &keys).unwrap()
}

/// What travels when an author widens their decision, written down here on its own.
#[derive(serde::Serialize)]
struct Widening {
    projection: rtk_policy::ConsentProjection,
    decision: rtk_proto::SignedControllerStatement,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    takes_back: bool,
}
/// `author` puts together what [`widens`] sends, without the bridge and published at `at`. It is refused.
/// Its header says that it takes something away only if `says` is set.
async fn drops_by_hand(
    (author, client): (&Member, &BrokerClient),
    space: SpaceId,
    at: rtk_types::Timestamp,
    says: bool,
) {
    let endpoint = &author.endpoint;
    let held = endpoint.consent_projections(space, [author.principal].into());
    let held = held.await.unwrap();
    let day = DurationMs::from_days(1);
    let held = held.fresh(author.principal, space, endpoint.now(), day);
    let widening = Widening {
        projection: rtk_policy::ConsentProjection {
            principal: author.principal,
            space,
            cg: held.unwrap().cg + 1,
            value: DerivativeValue::WithinSpace,
            bridge_attachments: Default::default(),
            published_at: at,
            bridge_threads: Default::default(),
        },
        decision: signs(author, space).await,
        takes_back: says,
    };
    let control = rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
        name: "rtk-sdk.derivative-widening".into(),
        body: rtk_codec::to_vec(&widening).unwrap(),
    });
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let compose = rtk_sdk::Compose::new(space, thread, control);
    let sent = endpoint.send(compose).await.unwrap();
    client.wait_accepted(sent, WAIT).await.unwrap_err();
}

/// Bob, who opted in to the bridge and then said `deny`, is in a space with the member whose device
/// carries it.
async fn mirrored(seed: u64) -> (common::Pki, common::SqliteBroker, Member, Member, SpaceId) {
    mirrored_by(system_pki(), seed).await
}
async fn mirrored_by(
    pki: common::Pki,
    seed: u64,
) -> (common::Pki, common::SqliteBroker, Member, Member, SpaceId) {
    let broker = pki.sqlite_broker();
    broker.serve_journal_pages(common::broker::JournalPage::Kept);
    let (bob, space) = opted_in(&pki, &broker, seed).await;
    let mirror = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
    introduce(&bob, &mirror).await;
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let m = BrokerClient::start(mirror.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    m.connected(WAIT).await.unwrap();
    join(&pki, &bob, &b, &mirror, space).await;
    let deny = bob
        .endpoint
        .publish_derivative_consent(space, DerivativeValue::Deny)
        .await
        .unwrap();
    b.wait_accepted(deny, WAIT).await.unwrap();
    m.read_through(space, WAIT).await.unwrap();
    b.close().await;
    m.close().await;
    (pki, broker, bob, mirror, space)
}
/// Whether the bridge may carry a message of `author` that names its platform (§17.6 G3), by what
/// `mirror` holds.
async fn crosses(mirror: &Member, author: &Member, space: SpaceId) -> bool {
    let held = mirror
        .endpoint
        .consent_projections(space, [author.principal].into())
        .await
        .unwrap();
    let policy = rtk_proto::DerivativePolicy {
        cross_post: DerivativeValue::Allow,
        bridge_platforms: ["slack".to_owned()].into(),
        ..Default::default()
    };
    let decision = rtk_policy::evaluate_derivative_export_kind(
        mirror.endpoint.now(),
        author.principal,
        space,
        &policy,
        &held,
        rtk_policy::DerivativeKind::Bridge {
            platform: "slack".into(),
            thread: None,
        },
        Some(BRIDGE),
        rtk_types::defaults::CONSENT_FRESHNESS,
    );
    decision == Ok(rtk_policy::DerivativeExportDecision::Allowed)
}

/// What `author` permits in general, by what `member` holds.
async fn says(member: &Member, author: &Member, space: SpaceId) -> DerivativeValue {
    let endpoint = &member.endpoint;
    let held = endpoint.consent_projections(space, [author.principal].into());
    let held = held.await.unwrap();
    let day = DurationMs::from_days(1);
    let held = held.fresh(author.principal, space, endpoint.now(), day);
    held.unwrap().value
}

/// PRD §12.9, §3.6: a wider decision in general can take the permission from a bridge. The host kept
/// one from the bridge's device, and the notice that the author's `consent.manifest` is withdrawn, which
/// took the bridge's part. Its header says whether it took something, and then nothing leaves. One that
/// took nothing holds nothing up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withheld_widening_stops_a_bridge_only_if_it_took_something() {
    for (seed, drops) in [(9771, true), (9775, false)] {
        let (pki, broker, bob, mirror, space) = mirrored(seed).await;
        assert!(crosses(&mirror, &bob, space).await);
        if drops {
            bob.withdraw_manifest(&pki).await;
        }
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        b.connected(WAIT).await.unwrap();
        let widened = widens(&bob, space).await;
        b.wait_accepted(widened, WAIT).await.unwrap();
        let from = mirror.endpoint.space_info(space).await.unwrap().cursor;
        for mut item in broker.log(space).await {
            if item.annotation.statement.seq > from {
                item.mls.clear();
                mirror.endpoint.process_delivery(item).await.unwrap();
            }
        }
        assert_eq!(crosses(&mirror, &bob, space).await, !drops);
        b.close().await;
    }
}

/// The same decision waits while the author's `consent.manifest` is withdrawn. It leaves without the
/// bridge then, and its header has to say so, or the members would not take it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_widening_that_loses_its_bridge_still_counts() {
    let (pki, broker, bob, mirror, space) = mirrored(9781).await;
    let widened = widens(&bob, space).await;
    bob.withdraw_manifest(&pki).await;
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let m = BrokerClient::start(mirror.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    m.connected(WAIT).await.unwrap();
    let widened = b.wait_accepted(widened, WAIT).await.unwrap();
    m.read_through(space, WAIT).await.unwrap();
    let mut log = broker.log(space).await.into_iter();
    let sent = log.find(|item| item.annotation.statement.seq == widened);
    let class = sent.unwrap().header.statement.op_class;
    assert_eq!(class, rtk_types::OpClass::Control);
    let held = mirror
        .endpoint
        .consent_projections(space, [bob.principal].into())
        .await
        .unwrap();
    let (now, day) = (mirror.endpoint.now(), DurationMs::from_days(1));
    let held = held.fresh(bob.principal, space, now, day).unwrap();
    assert_eq!(held.value, DerivativeValue::WithinSpace);
    assert!(held.bridge_attachments.is_empty());
    m.close().await;
    b.close().await;
}

/// A real epoch change invalidates the first export. A second one may
/// still arrive after withdrawal, so there must be no replacement for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawal_cannot_replace_a_fresh_export_during_epoch_backoff() {
    let clock = rtk_env::ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
    let pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, 9791, PrincipalKind::Human).await;
    let bob = bridge_author(&pki, 9792).await;
    let other = Member::enroll(&pki, 9793, PrincipalKind::Human).await;
    introduce(&owner, &bob).await;
    introduce(&owner, &other).await;
    introduce(&bob, &other).await;
    let ep = &bob.endpoint;
    let a = BrokerClient::start(owner.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(ep.clone(), broker.connector());
    let c = BrokerClient::start(other.endpoint.clone(), broker.connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let space = owner
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &owner, &a, &other, space).await;
    join(&pki, &owner, &a, &bob, space).await;
    opt_in(ep, &b, space).await;
    b.close().await;
    let deny = ep
        .publish_derivative_consent(space, DerivativeValue::Deny)
        .await
        .unwrap();
    let old = ep.outbox_batch(1).await.unwrap().pop().unwrap();
    assert_eq!(old.0, deny);
    let remove = owner
        .endpoint
        .remove_device(space, other.device)
        .await
        .unwrap();
    a.wait_accepted(remove, WAIT).await.unwrap();
    let b = BrokerClient::start(ep.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    eventually(ep, || async {
        common::exported_messages(&bob, space)
            .await
            .iter()
            .any(|m| m.header == old.1.header && m.device_generation > old.1.device_generation)
    })
    .await;
    b.close().await;
    bob.withdraw_manifest(&pki).await;
    clock.advance(DurationMs::from_mins(1));
    // One pass could put the entry back in the queue and the next sign it.
    for _ in 0..2 {
        assert!(ep.outbox_batch(1).await.unwrap().is_empty());
    }
    assert_eq!(
        ep.outbox_status(deny).await.unwrap(),
        rtk_sdk::OutboxStatus::Queued
    );
    c.close().await;
    a.close().await;
}

/// A definite epoch refusal ends uncertainty about the exported copy. The same
/// denial and the next message must reach another member after withdrawal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_export_does_not_block_a_queued_refusal_after_withdrawal() {
    let clock = rtk_env::ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
    let pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let (bob, space) = opted_in(&pki, &broker, 9761).await;
    let alice = Member::enroll(&pki, 9762, PrincipalKind::Human).await;
    introduce(&bob, &alice).await;
    let ep = &bob.endpoint;
    let b = BrokerClient::start(ep.clone(), broker.connector());
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    a.connected(WAIT).await.unwrap();
    join(&pki, &bob, &b, &alice, space).await;
    let thread = ep.space_info(space).await.unwrap().main_thread;
    let ready = ep.send_text(space, thread, "ready".into()).await.unwrap();
    b.wait_accepted(ready, WAIT).await.unwrap();
    a.read_through(space, WAIT).await.unwrap();
    a.close().await;
    b.close().await;

    let deny = ep
        .publish_derivative_consent(space, DerivativeValue::Deny)
        .await
        .unwrap();
    assert_eq!(ep.outbox_batch(1).await.unwrap()[0].0, deny);
    let before = broker.send_attempts();
    broker.refuse_sends(1, rtk_types::Outcome::EpochStale);
    let b = BrokerClient::start(ep.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    eventually(ep, || async { broker.send_attempts() > before }).await;
    // The read answers behind the refusal, while the retry clock is stopped.
    b.read_through(space, WAIT).await.unwrap();
    bob.withdraw_manifest(&pki).await;
    let later = ep
        .send_text(space, thread, "after refusal".into())
        .await
        .unwrap();
    clock.advance(DurationMs::from_mins(1));
    b.wait_accepted(deny, WAIT).await.unwrap();
    b.wait_accepted(later, WAIT).await.unwrap();
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    a.read_through(space, WAIT).await.unwrap();
    let records = alice
        .endpoint
        .control_records(
            space,
            "rtk-sdk.derivative-consent".into(),
            rtk_types::Seq(0),
            8,
        )
        .await
        .unwrap();
    let seen: rtk_policy::ConsentProjection =
        rtk_codec::from_slice(&records.last().unwrap().body).unwrap();
    assert_eq!(seen.value, DerivativeValue::Deny);
    assert!(seen.bridge_attachments.is_empty());
    let message = ep.sent_ref(later).await.unwrap();
    assert!(
        alice
            .endpoint
            .history_entry(message)
            .await
            .unwrap()
            .is_some()
    );
    a.close().await;
    b.close().await;
}

/// A widening leaves the bridge out, and its header doesn't say that it takes something away. Then it
/// takes nothing away for anybody: whoever read it holds what somebody holds that has only its header.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_widening_that_hides_that_it_takes_a_bridge_takes_it_from_nobody() {
    for (seed, reads) in [(9785, true), (9789, false)] {
        let (_pki, broker, bob, mirror, space) = mirrored(seed).await;
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        b.connected(WAIT).await.unwrap();
        let from = mirror.endpoint.space_info(space).await.unwrap().cursor;
        drops_by_hand((&bob, &b), space, bob.endpoint.now(), false).await;
        for mut item in broker.log(space).await {
            if item.annotation.statement.seq > from {
                if !reads {
                    item.mls.clear();
                }
                mirror.endpoint.process_delivery(item).await.unwrap();
            }
        }
        assert!(crosses(&mirror, &bob, space).await, "read: {reads}");
        assert!(crosses(&bob, &bob, space).await, "its author agrees");
        b.close().await;
    }
}

/// A widening says that it takes the bridge and is dated too far ahead. Taking back needs no right moment,
/// so the bridge is gone for whoever read it. What it opens counts for nobody, also once that time has come
/// and a member that lacked something before it judges it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_dated_too_far_ahead_takes_away_and_never_opens() {
    let clock = common::OffClock::default();
    let pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
    let (_pki, broker, bob, mirror, space) = mirrored_by(pki, 9793).await;
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let mut lacks = std::collections::BTreeSet::new();
    for set in [true, false] {
        let (scope, stop) = (
            rtk_sdk::AndonScope::Space,
            rtk_proto::AndonControl::StopExecution,
        );
        let id = bob.endpoint.andon(space, scope, stop, set).await.unwrap();
        lacks.insert(b.wait_accepted(id, WAIT).await.unwrap());
    }
    let from = mirror.endpoint.space_info(space).await.unwrap().cursor;
    let ahead = bob.endpoint.now().saturating_add(DurationMs::from_mins(10));
    drops_by_hand((&bob, &b), space, ahead, true).await;
    for mut item in broker.log(space).await {
        let seq = item.annotation.statement.seq;
        if lacks.contains(&seq) {
            item.mls.clear();
        }
        if seq > from {
            mirror.endpoint.process_delivery(item).await.unwrap();
        }
    }
    clock.advance(DurationMs::from_mins(20));
    let m = BrokerClient::start(mirror.endpoint.clone(), broker.connector());
    m.connected(WAIT).await.unwrap();
    let lacking = async || mirror.endpoint.space_info(space).await.unwrap().agents_held;
    assert!(lacking().await);
    let asked = mirror.endpoint.request_state_confirmations().await.unwrap();
    assert!(!asked.is_empty());
    eventually(&mirror.endpoint, || async { !lacking().await }).await;
    for member in [&mirror, &bob] {
        assert!(!crosses(member, &bob, space).await);
        assert_eq!(says(member, &bob, space).await, DerivativeValue::Deny);
    }
    b.close().await;
    m.close().await;
}

/// The same of a decision for the space in general: Bob, whose words may go anywhere, says `deny` under a
/// date too far ahead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_dated_too_far_ahead_still_refuses() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let (bob, space) = opted_in(&pki, &broker, 9797).await;
    let mirror = Member::enroll(&pki, 9798, PrincipalKind::Human).await;
    introduce(&bob, &mirror).await;
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let m = BrokerClient::start(mirror.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    m.connected(WAIT).await.unwrap();
    join(&pki, &bob, &b, &mirror, space).await;
    assert_eq!(says(&mirror, &bob, space).await, DerivativeValue::Allow);
    let endpoint = &bob.endpoint;
    let held = endpoint.consent_projections(space, [bob.principal].into());
    let day = DurationMs::from_days(1);
    let held = held.await.unwrap();
    let held = held.fresh(bob.principal, space, endpoint.now(), day);
    let mut refusal = held.unwrap().clone();
    refusal.cg += 1;
    refusal.value = DerivativeValue::Deny;
    refusal.published_at = endpoint.now().saturating_add(DurationMs::from_mins(10));
    let control = rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
        name: "rtk-sdk.derivative-consent".into(),
        body: rtk_codec::to_vec(&refusal).unwrap(),
    });
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let compose = rtk_sdk::Compose::new(space, thread, control);
    let sent = endpoint.send(compose).await.unwrap();
    b.wait_accepted(sent, WAIT).await.unwrap_err();
    m.read_through(space, WAIT).await.unwrap();
    for member in [&mirror, &bob] {
        assert_eq!(says(member, &bob, space).await, DerivativeValue::Deny);
    }
    b.close().await;
    m.close().await;
}

/// A control that names a retention ceiling is void for everybody by its header. So a decision about
/// derivatives in one takes nothing away and renews nothing, and who read it ends like who has only the
/// header, whether the bridge's permission still stands or ran out.
#[cfg(feature = "test-support")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decision_that_is_void_by_its_header_changes_nothing() {
    let cases = [(false, true), (false, false), (true, true), (true, false)];
    for ((ran_out, reads), seed) in cases.into_iter().zip((9801..).step_by(4)) {
        let clock = common::OffClock::default();
        let pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
        let (_pki, broker, bob, mirror, space) = mirrored_by(pki, seed).await;
        if ran_out {
            clock.advance(DurationMs::from_hours(2));
        }
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        b.connected(WAIT).await.unwrap();
        let from = mirror.endpoint.space_info(space).await.unwrap().cursor;
        let endpoint = &bob.endpoint;
        let held = async |member: &Member| {
            let held = member
                .endpoint
                .consent_projections(space, [bob.principal].into());
            let day = DurationMs::from_days(1);
            let held = held.await.unwrap();
            held.fresh(bob.principal, space, endpoint.now(), day)
                .cloned()
        };
        let before = held(&mirror).await.unwrap();
        let mut said = before.clone();
        said.cg += 1;
        said.published_at = endpoint.now();
        if !ran_out {
            said.bridge_attachments.clear();
        }
        let control = rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
            name: "rtk-sdk.derivative-consent".into(),
            body: rtk_codec::to_vec(&said).unwrap(),
        });
        let thread = endpoint.space_info(space).await.unwrap().main_thread;
        let compose = rtk_sdk::Compose::new(space, thread, control);
        let kept = Some(DurationMs::from_hours(2));
        let kept = rtk_types::RetentionClass::new(DurationMs::ZERO, kept).unwrap();
        let sent = endpoint.send_under(compose, (kept, Default::default()));
        let void = b.wait_accepted(sent.await.unwrap(), WAIT).await;
        let void = void.unwrap_err().outcome();
        assert_eq!(void, rtk_types::Outcome::HeaderMismatch);
        for mut item in broker.log(space).await {
            if item.annotation.statement.seq > from {
                if !reads {
                    item.mls.clear();
                }
                mirror.endpoint.process_delivery(item).await.unwrap();
            }
        }
        for member in [&mirror, &bob] {
            assert_eq!(held(member).await.as_ref(), Some(&before), "read: {reads}");
            assert_eq!(crosses(member, &bob, space).await, !ran_out);
        }
        b.close().await;
    }
}

/// A withdrawal carries an effect key, which no control may. The members refuse it for its form before they
/// look at what it says, and its author's device, which refuses it later, holds the same afterwards. So
/// whoever is admitted next is told one state by both.
#[cfg(feature = "test-support")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decision_that_is_refused_for_its_form_changes_nothing_for_its_author_either() {
    let (pki, broker, bob, mirror, space) = mirrored(9821).await;
    let carol = Member::enroll(&pki, 9823, PrincipalKind::Human).await;
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let m = BrokerClient::start(mirror.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    m.connected(WAIT).await.unwrap();
    let endpoint = &bob.endpoint;
    let held = async |member: &Member| {
        let held = member
            .endpoint
            .consent_projections(space, [bob.principal].into());
        let day = DurationMs::from_days(1);
        let held = held.await.unwrap();
        held.fresh(bob.principal, space, endpoint.now(), day)
            .cloned()
    };
    let before = held(&mirror).await.unwrap();
    let mut said = before.clone();
    said.cg += 1;
    said.bridge_attachments.clear();
    let control = rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
        name: "rtk-sdk.derivative-consent".into(),
        body: rtk_codec::to_vec(&said).unwrap(),
    });
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let compose = rtk_sdk::Compose::new(space, thread, control);
    let sent = endpoint.send_altered(compose, |body| {
        body.effect_key = Some(rtk_crypto::EffectKey::from_bytes([3; 32]));
    });
    let refused = b.wait_accepted(sent.await.unwrap(), WAIT).await;
    let refused = refused.unwrap_err().outcome();
    assert_eq!(refused, rtk_types::Outcome::HeaderMismatch);
    m.read_through(space, WAIT).await.unwrap();
    for member in [&mirror, &bob] {
        assert_eq!(held(member).await.as_ref(), Some(&before));
    }

    for member in [&bob, &mirror] {
        introduce(member, &carol).await;
    }
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    c.connected(WAIT).await.unwrap();
    join(&pki, &bob, &b, &carol, space).await;
    eventually(&carol.endpoint, || async {
        let info = carol.endpoint.space_info(space).await.unwrap();
        info.confirmation == rtk_sdk::StateConfirmation::Confirmed
    })
    .await;
    assert_eq!(held(&carol).await.as_ref(), Some(&before));
    for member in [&bob, &mirror, &carol] {
        assert!(crosses(member, &bob, space).await);
    }
    for client in [b, m, c] {
        client.close().await;
    }
}

/// What a refused decision names is not renewed by it, and one that is refused for its form does not take the number either.
#[cfg(feature = "test-support")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_renewal_renews_nothing() {
    let clock = common::OffClock::default();
    let pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
    let (_pki, broker, bob, mirror, space) = mirrored_by(pki, 9831).await;
    clock.advance(DurationMs::from_hours(2));
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let m = BrokerClient::start(mirror.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    m.connected(WAIT).await.unwrap();
    let endpoint = &bob.endpoint;
    let held = async |member: &Member| {
        let held = member
            .endpoint
            .consent_projections(space, [bob.principal].into());
        let day = DurationMs::from_days(1);
        let held = held.await.unwrap();
        held.fresh(bob.principal, space, endpoint.now(), day)
            .cloned()
            .unwrap()
    };
    let expected = held(&mirror).await;
    let mut again = expected.clone();
    again.cg += 1;
    again.published_at = endpoint.now();
    let control = rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
        name: "rtk-sdk.derivative-consent".into(),
        body: rtk_codec::to_vec(&again).unwrap(),
    });
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let compose = rtk_sdk::Compose::new(space, thread, control);
    let sent = endpoint.send_altered(compose, |body| body.reply_depth = 1);
    let refused = b.wait_accepted(sent.await.unwrap(), WAIT).await;
    assert_eq!(
        refused.unwrap_err().outcome(),
        rtk_types::Outcome::HeaderMismatch
    );
    m.read_through(space, WAIT).await.unwrap();
    for member in [&mirror, &bob] {
        assert_eq!(held(member).await, expected);
        assert!(!crosses(member, &bob, space).await);
    }
    b.close().await;
    m.close().await;
}
