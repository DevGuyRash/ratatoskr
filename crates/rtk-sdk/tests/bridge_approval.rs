//! A bridge attachment is asked of the space as a standing-scope approval (PRD §6.9, §17.6): the
//! space's policy names how many distinct approvers it needs, and an approver finds what is asked
//! of them from the typed arguments, never from prose.
mod common;
use common::{Member, Pki, WAIT, eventually, introduce, join};
use rtk_policy::SpaceTemplate;
use rtk_proto::{ApprovalScope, BridgeMode, PrincipalKind};
use rtk_sdk::{BridgeAttachment, BrokerClient, SpaceKind, space_management::PolicyChange};
use rtk_types::{DurationMs, E3Stance, HasOutcome, Outcome, PrincipalId, RegistrationId};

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
    assert_eq!(asks[0].request, request);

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
