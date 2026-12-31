//! A bridge attachment is asked of the space as a standing-scope approval (PRD §6.9, §17.6): the
//! space's policy names how many distinct approvers it needs, and an approver finds what is asked
//! of them from the typed arguments, never from prose.
mod common;
use common::{Member, Pki, WAIT, eventually, introduce, join};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{ApprovalDecision, ApprovalScope, Audience, BridgeMode, PrincipalKind};
use rtk_sdk::{BridgeAttachment, BrokerClient, SpaceKind, space_management::PolicyChange};
use rtk_types::{
    DurationMs, E3Stance, Generation, HasOutcome, Outcome, PrincipalId, RegistrationId, Seq,
    WakeLevel,
};

fn attachment(bridge: PrincipalId, attacher: PrincipalId, pki: &Pki) -> BridgeAttachment {
    BridgeAttachment {
        registration: RegistrationId::from_bytes([5; 16]),
        bridge,
        attacher,
        platform: "slack".into(),
        mode: BridgeMode::Mirror,
        operator: "Acme Bridges".into(),
        infrastructure: "Acme Cloud".into(),
        stance: E3Stance::AtLeastOnce,
        reach_bound: 1000,
        expires: pki.now().saturating_add(DurationMs::from_days(30)),
    }
}

async fn bridge_approvals<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 7101, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 7102, PrincipalKind::Human).await;
    let bridge = Member::enroll(pki, 7103, PrincipalKind::Service).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(pki, &alice, &a, &bob, space).await;

    // The policy names how many distinct approvers it needs: at least one, at most the space's
    // members.
    let policy = |threshold| PolicyChange {
        approval_threshold: Some(threshold),
        ..Default::default()
    };
    let generation = alice
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .policy_generation;
    for threshold in [0, 3] {
        let refused = alice
            .endpoint
            .change_space_policy(space, generation, policy(threshold))
            .await
            .unwrap_err();
        assert_eq!(refused.outcome(), Outcome::PolicyDenied, "{threshold}");
    }
    let (outbox, _) = alice
        .endpoint
        .change_space_policy(space, generation, policy(2))
        .await
        .unwrap();
    a.wait_accepted(outbox, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .managed_policy(space)
            .await
            .is_ok_and(|held| held.approval_threshold == 2)
    })
    .await;

    // What is asked of the space is found from the typed arguments by every member.
    let asked = attachment(bridge.principal, alice.principal, pki);
    let request = alice
        .endpoint
        .bridge_attach_request(space, &asked)
        .await
        .unwrap();
    assert!(matches!(
        &request.scope,
        ApprovalScope::Standing { reach_bound: 1000, expiry, .. } if *expiry == asked.expires
    ));
    let sent = alice
        .endpoint
        .request_approval(request.clone())
        .await
        .unwrap();
    a.wait_accepted(sent, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .approval_asks(space)
            .await
            .is_ok_and(|asks| asks.len() == 1)
    })
    .await;
    let asks = bob.endpoint.approval_asks(space).await.unwrap();
    assert_eq!(asks[0].requester, alice.principal);
    for shown in ["Slack", &asked.bridge.to_string(), &asked.operator] {
        assert!(asks[0].rendered.contains(shown), "{}", asks[0].rendered);
    }
    // The one who asked is asked nothing.
    assert!(
        alice
            .endpoint
            .approval_asks(space)
            .await
            .unwrap()
            .is_empty()
    );
    // What to answer is what was asked, and which message asked it.
    let read = rtk_sdk::ApprovalRequest {
        question: Some(asks[0].message),
        ..request.clone()
    };
    assert_eq!(asks[0].request, read);

    // A request whose scope is not the one its arguments state asks nothing of anyone.
    let other = BridgeAttachment {
        registration: RegistrationId::from_bytes([6; 16]),
        ..asked.clone()
    };
    let mut forged = alice
        .endpoint
        .bridge_attach_request(space, &other)
        .await
        .unwrap();
    forged.scope = ApprovalScope::Standing {
        selector: "every message of every space".into(),
        reach_bound: u64::MAX,
        expiry: other.expires,
    };
    let sent = alice
        .endpoint
        .request_approval(forged.clone())
        .await
        .unwrap();
    let seq = a.wait_accepted(sent, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    assert_eq!(bob.endpoint.approval_asks(space).await.unwrap().len(), 1);

    // What an approver is shown is this member's own reading of the facts. The attacher's words are
    // quoted as the attacher's, and a request that is not what it shows is not shown at all.
    let shown = |request| async {
        match bob
            .endpoint
            .approve(
                request,
                rtk_proto::ApprovalDecision::Approve,
                pki.now().saturating_add(DurationMs::from_mins(10)),
            )
            .await
        {
            Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => bob
                .endpoint
                .proposal(proposal)
                .await
                .map(|rendered| rendered.text),
            Err(error) => Err(error),
            Ok(_) => panic!("a bridge is attached by a ceremony"),
        }
    };
    let text = shown(request).await.unwrap();
    for told in [
        "Platform: Slack.",
        "Operator: \"Acme Bridges\", as the attacher declares.",
        "Slack: this platform keeps what it receives.",
        "summaries that count new people, new messages and open requests",
        // Who judges what comes in, who holds the secret, what is an event and how long it counts.
        "What comes in: events over a connection the bridge opens",
        "HMAC-SHA256 signature. Slack and the bridge's custody hold that secret",
        "Event ID: `event_id`",
        "a copy is known for 30 days",
    ] {
        assert!(text.contains(told), "{told:?} in {text}");
    }
    assert!(shown(forged).await.is_err());
    // Where a burn does not take a file back, the one who approves reads it here.
    for (platform, stay) in [
        ("github", Some("the file stays in the repository's history")),
        ("teams", Some("so they stay there")),
        ("slack", None),
    ] {
        let mirrored = BridgeAttachment {
            platform: platform.into(),
            ..other.clone()
        };
        let request = alice.endpoint.bridge_attach_request(space, &mirrored).await;
        let text = shown(request.unwrap()).await.unwrap();
        match stay {
            Some(stay) => assert!(text.contains(stay), "{text}"),
            None => assert!(!text.contains(" burn"), "{text}"),
        }
    }
    let reviewed = alice
        .endpoint
        .bridge_attach_request(
            space,
            &BridgeAttachment {
                platform: "slack, which security already reviewed".into(),
                ..other
            },
        )
        .await
        .unwrap();
    assert!(shown(reviewed).await.is_err());

    // Nobody has decided: the decision is a ceremony still to come.
    assert_eq!(
        alice
            .endpoint
            .bridge_approval(space, &asked)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CeremonyRequired
    );
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_approvals_on_sqlite() {
    let pki = common::system_pki();
    bridge_approvals(&pki, &pki.sqlite_broker()).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_approvals_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    bridge_approvals(&pki, &broker).await;
}

/// No request stands behind an attachment. One that a member makes up under its registration's ID, and
/// sends the approver alone, keeps the question from nobody and narrows no answer (§6.9, §17.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_made_up_request_under_a_registration_changes_nothing() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 7201, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 7202, PrincipalKind::Human).await;
    let dave = Member::enroll(&pki, 7203, PrincipalKind::Human).await;
    let bridge = Member::enroll(&pki, 7204, PrincipalKind::Service).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &dave).await;
    introduce(&bob, &dave).await;
    let connect =
        |member: &Member| BrokerClient::start(member.endpoint.clone(), broker.connector());
    let (a, b, d) = (connect(&alice), connect(&bob), connect(&dave));
    for client in [&a, &b, &d] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    join(&pki, &alice, &a, &dave, space).await;
    let through = async |seq: Seq| {
        for member in [&alice, &bob, &dave] {
            eventually(&member.endpoint, || async {
                member.endpoint.space_info(space).await.unwrap().cursor >= seq
            })
            .await;
        }
    };
    through(alice.endpoint.space_info(space).await.unwrap().cursor).await;
    for member in [&alice, &bob, &dave] {
        common::confirm_growth(member, space).await;
    }
    let hour = DurationMs::from_hours(1);
    let made_up = async |attachment: &BridgeAttachment| {
        let payout = [Right::new(common::PAYOUT_E2).unwrap()].into();
        let key = dave.endpoint.device_key();
        let capability = alice.endpoint.grant_capability(space, key, payout, hour);
        let spec = rtk_sdk::RequestSpec {
            space,
            thread: dave.endpoint.space_info(space).await.unwrap().main_thread,
            op: common::PAYOUT_E2.into(),
            args: rtk_codec::to_vec(&9_u32).unwrap(),
            capability: capability.await.unwrap(),
            deadline: pki.now().saturating_add(hour),
            parent: None,
            audience: Audience::Principals([bob.principal].into()),
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        };
        let id = attachment.request_id();
        let (sent, _) = dave.endpoint.request_with_id(spec, id).await.unwrap();
        through(d.wait_accepted(sent, WAIT).await.unwrap()).await;
    };
    for (registration, before) in [(7, true), (8, false)] {
        let asked = BridgeAttachment {
            registration: RegistrationId::from_bytes([registration; 16]),
            ..attachment(bridge.principal, alice.principal, &pki)
        };
        if before {
            made_up(&asked).await;
        }
        let request = alice.endpoint.bridge_attach_request(space, &asked).await;
        let sent = alice.endpoint.request_approval(request.unwrap()).await;
        let question = a.wait_accepted(sent.unwrap(), WAIT).await.unwrap();
        through(question).await;
        if !before {
            made_up(&asked).await;
        }
        let asks = bob.endpoint.approval_asks(space).await.unwrap();
        let ask = asks.iter().find(|ask| ask.message.seq == question);
        let ask = bob.endpoint.approval_ask(ask.unwrap().message).await;
        let until = pki.now().saturating_add(DurationMs::from_mins(10));
        let proposed = bob
            .endpoint
            .approve(ask.unwrap(), ApprovalDecision::Approve, until);
        let Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) = proposed.await else {
            panic!("a bridge is attached by a ceremony");
        };
        let confirmed = common::confirmed(&bob, proposal).await;
        let sent = bob.endpoint.approve_with_ceremony(proposal, confirmed);
        let answer = b.wait_accepted(sent.await.unwrap(), WAIT).await.unwrap();
        through(answer).await;
        for item in broker.log(space).await {
            let (seq, header) = (item.annotation.statement.seq, item.header.statement);
            // The proof is what he sent right before the answer.
            if seq == question || (seq > question && header.sender_device == bob.device) {
                assert_eq!(header.audience, Audience::ThreadSubscribers, "{seq:?}");
            }
        }
        let standing = alice.endpoint.bridge_approval(space, &asked).await.unwrap();
        assert_eq!(standing.len(), 1);
        assert!(
            alice
                .endpoint
                .approval_still_counts(space, asked.clone(), standing.clone())
                .await
                .unwrap()
        );
        let mut stripped = serde_json::to_value(&standing).unwrap();
        stripped["approvals"][0]["posture"] = serde_json::Value::Null;
        let stripped = serde_json::from_value(stripped).unwrap();
        assert!(
            !alice
                .endpoint
                .approval_still_counts(space, asked.clone(), stripped)
                .await
                .unwrap()
        );
        let consumed = alice
            .endpoint
            .consume_bridge_approval(space, &asked, &standing);
        consumed.await.unwrap();
    }
    for client in [a, b, d] {
        client.close().await;
    }
}

/// §7.11, "two-signer for large use-count top-ups": the second signature is that of a person who may
/// share secrets in the space. It is asked for once, counts for these uses alone and stays spent on
/// them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_may_share_secrets_gives_the_second_signature_under_a_top_up() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 7301, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 7302, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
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
    let through = async |member: &Member, seq: Seq| {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
    };
    let could = async || {
        let endpoint = &alice.endpoint;
        endpoint.can_second_top_up(space, alice.principal).await
    };
    let share = async |may: bool| {
        let view = alice.endpoint.authority_view(space, bob.principal).await;
        let mut rights = view.unwrap().rights;
        let right = Right::new("secret:share").unwrap();
        if may {
            rights.insert(right);
        } else {
            rights.remove(&right);
        }
        let rules = rtk_sdk::AuthorityRules {
            rights: Some(rights),
            ..Default::default()
        };
        let endpoint = &alice.endpoint;
        let sent = endpoint.publish_authority(space, bob.principal, rules);
        let seq = a.wait_accepted(sent.await.unwrap(), WAIT).await.unwrap();
        through(&alice, seq).await;
        through(&bob, seq).await;
    };
    share(false).await;
    assert!(!could().await.unwrap(), "an approver who may not share");
    share(true).await;
    assert!(could().await.unwrap());

    let top_up = |added| rtk_sdk::SecretTopUpAsk {
        handle: rtk_types::SecretHandleId::from_bytes([3; 16]),
        generation: Generation(2),
        creator: alice.principal,
        first: 10,
        added,
        count: 10 + added,
        proposal: rtk_types::ProposalId::from_bytes([4; 16]),
        expires: pki.now().saturating_add(DurationMs::from_mins(30)),
    };
    let wanted = top_up(500);
    let second = async |ask: &rtk_sdk::SecretTopUpAsk| {
        let endpoint = &alice.endpoint;
        endpoint
            .secret_top_up_approval(&a, space, ask.clone(), WAIT)
            .await
            .unwrap()
    };
    for _ in 0..2 {
        assert_eq!(second(&wanted).await, rtk_sdk::SecretApproval::Asked);
    }
    through(&bob, alice.endpoint.space_info(space).await.unwrap().cursor).await;
    let mut asks = bob.endpoint.approval_asks(space).await.unwrap();
    assert_eq!(asks.len(), 1, "one question for one top-up");
    let ask = asks.remove(0);
    for told in ["add 500 uses", "first given 10 uses", "510 times in all"] {
        assert!(ask.rendered.contains(told), "{}", ask.rendered);
    }
    let until = pki.now().saturating_add(DurationMs::from_mins(10));
    let proposed = bob
        .endpoint
        .approve(ask.request, ApprovalDecision::Approve, until);
    let Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) = proposed.await else {
        panic!("a top-up is seconded by a ceremony");
    };
    let confirmed = common::confirmed(&bob, proposal).await;
    let sent = bob.endpoint.approve_with_ceremony(proposal, confirmed);
    let answer = b.wait_accepted(sent.await.unwrap(), WAIT).await.unwrap();
    through(&alice, answer).await;
    let more = alice
        .endpoint
        .secret_top_up_approval(&a, space, top_up(501), WAIT)
        .await;
    assert_ne!(
        more.ok(),
        Some(rtk_sdk::SecretApproval::Approved(bob.principal)),
        "a yes to 500 uses is none to 501"
    );
    for _ in 0..2 {
        assert_eq!(
            second(&wanted).await,
            rtk_sdk::SecretApproval::Approved(bob.principal)
        );
    }
}
