//! §8.4: two devices share one durable principal-wide attempt, on both broker backends.
mod common;
#[path = "common/damage.rs"]
mod damage;
use common::{Member, Pki, WAIT, direct_space, eventually, introduce, join};
use rtk_proto::{HeaderBurnClass, Payload, PrincipalKind, TextPayload};
use rtk_sdk::{BrokerClient, Compose};
use rtk_types::{BurnClass, BurnTrigger, HasOutcome, Outcome};

async fn shared_claim<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 4101, PrincipalKind::Human).await;
    let mut bob = Member::enroll(pki, 4102, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(pki, &alice, &a, &bob).await;
    let phone = bob.link_device(pki, 4103).await;
    alice
        .endpoint
        .record_principal(bob.facts.clone())
        .await
        .unwrap();
    phone
        .endpoint
        .record_principal(alice.facts.clone())
        .await
        .unwrap();
    let c = BrokerClient::start(phone.endpoint.clone(), broker.connector());
    c.connected(WAIT).await.unwrap();
    join(pki, &alice, &a, &phone, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "one shared attempt".into(),
            supersedes: None,
        }),
    );
    compose.burn = Some(HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::ViewOnce]),
        hide_until_floor: false,
    });
    let id = alice.endpoint.send(compose).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    for endpoint in [&bob.endpoint, &phone.endpoint] {
        eventually(endpoint, || async {
            endpoint.inbox_entry(message).await.unwrap().is_some()
        })
        .await;
        assert_eq!(
            endpoint.dispatch(message).await.unwrap_err().outcome(),
            Outcome::CapabilityAbsent
        );
    }
    let left = bob.endpoint.request_read_claim(message).await.unwrap();
    let right = phone.endpoint.request_read_claim(message).await.unwrap();
    let (left, right) = tokio::join!(broker.read_claim(left), broker.read_claim(right));
    let (winner, loser, grant) = match (left, right) {
        (Ok(grant), Err(error)) => {
            assert_eq!(error.outcome(), Outcome::TargetBurned);
            (&bob.endpoint, &phone.endpoint, grant)
        }
        (Err(error), Ok(grant)) => {
            assert_eq!(error.outcome(), Outcome::TargetBurned);
            (&phone.endpoint, &bob.endpoint, grant)
        }
        _ => panic!("exactly one principal-wide grant"),
    };
    assert!(loser.apply_read_claim(grant.clone()).await.is_err());
    let owner = if winner.device() == bob.device {
        &bob
    } else {
        &phone
    };
    let damage = damage::DamagedBody::record_changed(
        owner,
        "read-intent",
        damage::DamagedBody::message_key(message),
        damage::alter_signature::<rtk_proto::Receipt>,
    );
    let error = winner.apply_read_claim(grant.clone()).await.unwrap_err();
    assert!(matches!(error, rtk_sdk::SdkError::Store(_)), "{error:?}");
    damage.lift();
    winner.apply_read_claim(grant.clone()).await.unwrap();
    let damage = damage::DamagedBody::record_changed(
        owner,
        "read-grant",
        damage::DamagedBody::message_key(message),
        |bytes| {
            let mut grant: rtk_sdk::ReadClaimGrant = rtk_codec::from_slice(bytes).unwrap();
            let mut receipt = rtk_codec::to_vec(&grant.receipt).unwrap();
            damage::alter_signature::<rtk_proto::Receipt>(&mut receipt);
            grant.receipt = rtk_codec::from_slice(&receipt).unwrap();
            *bytes = rtk_codec::to_vec(&grant).unwrap();
        },
    );
    let error = winner.dispatch(message).await.unwrap_err();
    assert!(matches!(error, rtk_sdk::SdkError::Store(_)), "{error:?}");
    damage.lift();
    winner.dispatch(message).await.unwrap();
    assert!(
        winner.apply_read_claim(grant).await.is_err(),
        "grant replay never mints another permit"
    );
    assert!(winner.dispatch(message).await.is_err());
    assert!(loser.dispatch(message).await.is_err());
    // The grant itself is a recorded attempt at the broker. A process dying before it uses
    // that grant must not reconstruct a permit on restart or free the ordinal for its peer.
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "lost before rendering".into(),
            supersedes: None,
        }),
    );
    compose.burn = Some(HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::ViewOnce]),
        hide_until_floor: false,
    });
    let id = alice.endpoint.send(compose).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let lost = alice.endpoint.sent_ref(id).await.unwrap();
    for endpoint in [&bob.endpoint, &phone.endpoint] {
        eventually(endpoint, || async {
            endpoint.inbox_entry(lost).await.unwrap().is_some()
        })
        .await;
    }
    let grant = broker
        .read_claim(bob.endpoint.request_read_claim(lost).await.unwrap())
        .await
        .unwrap();
    bob.endpoint.apply_read_claim(grant).await.unwrap();
    bob.reopen(pki).await;
    assert_eq!(
        bob.endpoint.dispatch(lost).await.unwrap_err().outcome(),
        Outcome::ViewConsumedUnconfirmed
    );
    assert_eq!(
        broker
            .read_claim(phone.endpoint.request_read_claim(lost).await.unwrap())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetBurned
    );
    a.close().await;
    b.close().await;
    c.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn principal_wide_claim_on_sqlite() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    shared_claim(&pki, &broker).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn principal_wide_claim_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    shared_claim(&pki, &broker).await;
}
