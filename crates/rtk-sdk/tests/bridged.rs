//! The bridge is an explicit plaintext recipient and is excluded from from-bridged direct DMs.
mod common;
use common::{Member, Pki, WAIT, introduce, join};
use rtk_policy::SpaceTemplate;
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, DirectSpace, SpaceKind};
use rtk_types::{ConfidentialityLabel, HasOutcome, Outcome};

async fn bridge<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let bridge = Member::enroll(pki, 5001, PrincipalKind::Human).await;
    let alice = Member::enroll(pki, 5002, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 5003, PrincipalKind::Human).await;
    let stranger = Member::enroll(pki, 5004, PrincipalKind::Human).await;
    introduce(&bridge, &alice).await;
    introduce(&bridge, &bob).await;
    introduce(&alice, &bob).await;
    let c = BrokerClient::start(bridge.endpoint.clone(), broker.connector());
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    c.connected(WAIT).await.unwrap();
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let kind = SpaceKind::BridgedPair {
        bridge: bridge.principal,
        platform: "Example Chat".into(),
        platform_user: "user-42".into(),
        linked_principal: Some(alice.principal),
        counterpart: bob.principal,
    };
    let space = bridge
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), kind.clone())
        .await
        .unwrap();
    join(pki, &bridge, &c, &alice, space).await;
    join(pki, &bridge, &c, &bob, space).await;
    let unlinked = bridge
        .endpoint
        .create_space(
            pki.template(SpaceTemplate::Team),
            SpaceKind::BridgedPair {
                bridge: bridge.principal,
                platform: "Example Chat".into(),
                platform_user: "platform-only".into(),
                linked_principal: None,
                counterpart: bob.principal,
            },
        )
        .await
        .unwrap();
    // The inviter's own signature cannot substitute a direct or unlocked
    // conversation for the bridged pair named in the creator's policy.
    use rtk_crypto::KeyStore;
    let signed = bridge
        .endpoint
        .invite(unlinked, bob.principal)
        .await
        .unwrap();
    let required: rtk_types::CapabilityId = "space.bridged-pair".parse().unwrap();
    assert!(signed.statement.group.required.contains(&required));
    let key = bridge
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let mut stripped = signed.statement.clone();
    stripped.group.required.remove(&required);
    let invitation = rtk_proto::Signed::sign(stripped, &key).unwrap();
    assert!(
        matches!(bob.endpoint.consider_invitation(invitation).await, Err(e) if e.outcome() == Outcome::HeaderMismatch)
    );
    for lock in [
        rtk_mls::MembershipLock::Pair(bridge.principal, bob.principal),
        rtk_mls::MembershipLock::Unlocked,
    ] {
        let mut changed = signed.statement.clone();
        changed.group.membership = lock;
        let invitation = rtk_proto::Signed::sign(changed, &key).unwrap();
        assert!(
            matches!(bob.endpoint.consider_invitation(invitation).await,Err(e) if e.outcome()==Outcome::HeaderMismatch)
        );
    }
    join(pki, &bridge, &c, &bob, unlinked).await;
    let unlinked_info = bob.endpoint.space_info(unlinked).await.unwrap();
    assert!(!unlinked_info.label_text.contains("direct"));
    assert_eq!(
        bridge
            .endpoint
            .invite(unlinked, stranger.principal)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let info = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.kind, kind);
    assert_eq!(info.label, ConfidentialityLabel::Sealed);
    assert!(
        info.label_text
            .contains("The bridge operator and Example Chat read everything here.")
    );
    assert_eq!(
        bridge
            .endpoint
            .invite(space, stranger.principal)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        bridge
            .endpoint
            .open_direct_from_bridged(space, pki.template(SpaceTemplate::Direct))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let direct = bob
        .endpoint
        .open_direct_from_bridged(space, pki.template(SpaceTemplate::Direct))
        .await
        .unwrap();
    let DirectSpace::Proposed {
        space: new,
        invitation,
    } = direct
    else {
        panic!("new direct space")
    };
    assert_ne!(new, space);
    assert_eq!(invitation.statement.invitee, alice.principal);
    assert!(
        matches!(invitation.statement.group.membership, rtk_mls::MembershipLock::Pair(p,q) if p == bob.principal && q == alice.principal)
    );
    assert!(
        !bob.endpoint.spaces().await.unwrap().contains(&new),
        "ordinary consent is still required"
    );
    // A reply from Alice's linked account remains readable, but cannot
    // raise a flag Bob refused. Other platform replies still notify him.
    bob.narrow_consent(
        pki,
        [
            rtk_proto::ConsentAction::ReplyNotification,
            rtk_proto::ConsentAction::Contact,
        ]
        .into_iter()
        .map(|action| {
            rtk_proto::ConsentRule::new(
                rtk_proto::ConsentSubject::Principal(alice.principal),
                action,
                rtk_proto::ConsentDecision::Deny,
                None,
                rtk_proto::ConsentScope::Global,
                None,
                false,
                None,
                None,
            )
            .unwrap()
        })
        .collect(),
        // Of the rest nothing changes: to leave an allowance out would not narrow it.
        &[
            rtk_proto::ConsentAction::Contact,
            rtk_proto::ConsentAction::Admission,
            rtk_proto::ConsentAction::Dispatch,
            rtk_proto::ConsentAction::Wake,
        ],
    )
    .await;
    for linked in [false, true] {
        let question = rtk_sdk::Compose::new(
            space,
            info.main_thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: "question".into(),
                supersedes: None,
            }),
        );
        let sent = bob.endpoint.send(question).await.unwrap();
        b.wait_accepted(sent, WAIT).await.unwrap();
        let target = bob.endpoint.sent_ref(sent).await.unwrap();
        common::eventually(&bridge.endpoint, || async {
            bridge.endpoint.inbox_entry(target).await.unwrap().is_some()
        })
        .await;
        let trust = if linked {
            serde_json::json!({"Linked":{"principal":alice.principal,"via":"bridge","on_behalf_of":alice.principal}})
        } else {
            serde_json::json!("BridgeAsserted")
        };
        let mut answer = rtk_sdk::Compose::new(
            space,
            info.main_thread,
            rtk_proto::Payload::External(rtk_proto::ExternalPayload {
                source: "Example Chat".into(),
                event_id: format!("reply-{linked}"),
                received_at: pki.now(),
                content: serde_json::to_vec(
                    &serde_json::json!({"account":{"user":"user-42"},"text":"reply","trust":trust}),
                )
                .unwrap(),
            }),
        );
        answer.reply_to = Some(target);
        let id = bridge.endpoint.send(answer).await.unwrap();
        c.wait_accepted(id, WAIT).await.unwrap();
        let reply = bridge.endpoint.sent_ref(id).await.unwrap();
        common::eventually(&bob.endpoint, || async {
            bob.endpoint.inbox_entry(reply).await.unwrap().is_some()
        })
        .await;
        assert_eq!(
            bob.endpoint
                .inbox_entry(reply)
                .await
                .unwrap()
                .unwrap()
                .replied_to,
            !linked
        );
        // What a bridge vouches for is one step above `external`, and so is what a member makes of
        // it (PRD §14.8).
        let floor = rtk_proto::TrustFloor::BridgeAsserted;
        assert_eq!(
            bob.endpoint.body(reply).await.unwrap().lineage.trust_floor,
            floor
        );
        let mut made = rtk_sdk::Compose::new(
            space,
            info.main_thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: "what they answered".into(),
                supersedes: None,
            }),
        );
        made.derived_from.insert(reply);
        let sent = bob.endpoint.send(made).await.unwrap();
        b.wait_accepted(sent, WAIT).await.unwrap();
        let made = bob.endpoint.sent_ref(sent).await.unwrap();
        common::eventually(&bridge.endpoint, || async {
            bridge.endpoint.inbox_entry(made).await.unwrap().is_some()
        })
        .await;
        let read = bridge.endpoint.body(made).await.unwrap();
        assert_eq!(read.lineage.trust_floor, floor);
        assert!(read.lineage.derived_from.contains(&reply));
    }
    let next = bridge
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), kind)
        .await
        .unwrap();
    let invitation = bridge.endpoint.invite(next, bob.principal).await.unwrap();
    assert!(matches!(
        bob.endpoint.consider_invitation(invitation).await.unwrap(),
        rtk_sdk::JoinDecision::Declined
    ));
    c.close().await;
    a.close().await;
    b.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridged_pairs_on_sqlite() {
    let pki = common::system_pki();
    bridge(&pki, &pki.sqlite_broker()).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridged_pairs_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    bridge(&pki, &broker).await;
}
