mod common;
use common::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_links::{machine::*, serving::*, *};
use rtk_proto::{BrokerId, Signed};
use rtk_store::*;
use rtk_types::*;

async fn hidden_facts() -> Result<ActionFacts> {
    // Simulate a per-link authenticated projection lookup inside the response floor.
    tokio::time::sleep(std::time::Duration::from_millis(7)).await;
    Err(Error::new(Outcome::NotFound, "hidden link"))
}
fn assert_floor(start: tokio::time::Instant) {
    assert_eq!(start.elapsed(), std::time::Duration::from_millis(25));
}
#[tokio::test(start_paused = true)]
async fn every_get_and_post_path_includes_fact_lookup_in_the_uniform_floor() {
    let primary = SqlitePrimaryStore::in_memory().unwrap();
    let journal = SqliteJournalStore::in_memory().unwrap();
    let clock = rtk_env::ManualClock::new(NOW);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([3; 32]));
    let store = LinkStore {
        primary: &primary,
        authority: &journal,
        space: space(),
        lease,
        restore: &RestoreDecision::Serve,
        clock: &clock,
        apply: apply_authority::<<SqlitePrimaryStore as JournalApplier>::ApplyTxn>,
    };
    let key = SigningKey::generate(&mut SeededRng::from_u64(3), KeyClass::Broker);
    let broker = BrokerSigner {
        id: lease.holder,
        key: &key,
        compute: pool(),
    };
    let request = |method| ServeRequest {
        link: id(90),
        method,
        authorization: None,
        gateway: None,
        ip: IpClass::Unknown,
    };
    for method in [Method::Get, Method::Post] {
        let start = tokio::time::Instant::now();
        assert_eq!(
            store
                .serve(request(method), hidden_facts(), &broker)
                .await
                .unwrap()
                .status(),
            404
        );
        assert_floor(start);
    }
    // Neither a negative answer that arrives after the deadline nor a stalled
    // projection may delay the response or start a later redemption.
    for method in [Method::Get, Method::Post] {
        let start = tokio::time::Instant::now();
        let late = async {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            panic!("lookup continued past the release boundary")
        };
        let reply = store.serve(request(method), late, &broker).await.unwrap();
        assert_eq!(reply.status(), 404);
        assert_floor(start);
    }
    let redemption = ticket::Redemption::sign(
        id(90),
        creator(),
        device(),
        None,
        NOW,
        &signer(),
        &mut SeededRng::from_u64(50),
    )
    .unwrap();
    let credential = ticket::TicketCredential::issue(
        activate(spec(90, LinkLevel::L1, LinkVerb::JoinGuest))
            .0
            .declaration(),
        &mut SeededRng::from_u64(90),
    )
    .unwrap();
    let start = tokio::time::Instant::now();
    assert!(
        store
            .reserve_ticket(
                rtk_links::tickets::TicketSubmission::new(
                    &credential,
                    redemption.clone(),
                    Vec::new(),
                    &mut SeededRng::from_u64(73)
                )
                .unwrap(),
                IpClass::Unknown,
                hidden_facts(),
                &pool()
            )
            .await
            .is_err()
    );
    assert_floor(start);
    let grant = Signed::sign(
        wire::ConsumeTicket {
            device: device(),
            space: space(),
            redemption: redemption.statement,
            expiry: NOW,
            declaration_digest: [0; 32],
            turn: 0,
        },
        &signer(),
    )
    .unwrap();
    let start = tokio::time::Instant::now();
    assert!(
        store
            .consume_ticket(
                rtk_links::tickets::TicketConsume {
                    check_only: false,
                    consume: grant,
                    reply: None
                },
                certificate(),
                hidden_facts(),
                &broker
            )
            .await
            .is_err()
    );
    assert_floor(start);
    let (live, _) = activate(spec(90, LinkLevel::L1, LinkVerb::Post));
    let d = live.declaration();
    let deposit = dropbox::Deposit::seal_external(d, b"data").unwrap();
    let start = tokio::time::Instant::now();
    let claim = rtk_links::gateway::PostRequest {
        request: RequestId::from_bytes([90; 16]),
        link: d.link,
        space: d.space,
        deposit_digest: deposit.digest().unwrap(),
        expiry: d.expiry,
        ip: IpClass::Unknown,
    };
    assert!(
        store
            .post_through_gateway(
                Signed::sign(claim, &signer()).unwrap(),
                certificate(),
                deposit,
                &facts(),
                &broker
            )
            .await
            .is_err()
    );
    assert_floor(start);
}
