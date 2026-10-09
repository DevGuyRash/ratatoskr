mod common;
use common::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_links::{machine::*, serving::*, *};
use rtk_proto::{BrokerId, Scope};
use rtk_store::*;
use rtk_types::*;

#[tokio::test]
async fn broker_hides_every_l3_route_without_authenticating_a_reader_bearer() {
    let primary = SqlitePrimaryStore::in_memory().unwrap();
    let authority = SqliteJournalStore::in_memory().unwrap();
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([3; 32]));
    primary
        .advance_generation(space(), lease.generation, lease.holder)
        .await
        .unwrap();
    authority
        .advance_generation(Scope::Space(space()), lease.generation, lease.holder)
        .await
        .unwrap();
    let clock = rtk_env::ManualClock::new(NOW);
    let store = LinkStore {
        primary: &primary,
        authority: &authority,
        space: space(),
        lease,
        restore: &RestoreDecision::Serve,
        clock: &clock,
        pending_deposits: &Default::default(),
        apply: apply_authority,
    };
    let key = SigningKey::generate(&mut SeededRng::from_u64(3), KeyClass::Broker);
    let broker = BrokerSigner {
        id: lease.holder,
        key: &key,
        compute: pool(),
    };
    for (n, verb, mode) in [
        (90, LinkVerb::View, RetrievalMode::Once),
        (91, LinkVerb::View, RetrievalMode::Repeatable),
        (92, LinkVerb::Post, RetrievalMode::Once),
        (93, LinkVerb::Post, RetrievalMode::Repeatable),
    ] {
        let mut s = spec(n, LinkLevel::L3, verb);
        s.mode = Some(mode);
        let live = activate(s).0;
        let gateway = live.declaration().gateway.as_ref().unwrap().principal;
        let credential = GatewayCredential::generate(&mut SeededRng::from_u64(n.into()));
        let header = credential.authorization();
        let wrong = GatewayCredential::generate(&mut SeededRng::from_u64(999)).authorization();
        store
            .create(
                NewLink::new(live, None, Some(credential.verifier())).unwrap(),
                vec![1],
            )
            .await
            .unwrap();
        for authorization in [None, Some(wrong.as_str()), Some(header.as_str())] {
            for method in [Method::Get, Method::Post] {
                let request = ServeRequest {
                    link: id(n),
                    method,
                    authorization,
                    gateway: Some(gateway),
                    ip: IpClass::Public,
                };
                let response = store
                    .serve(request, ready_facts(&facts()), &broker)
                    .await
                    .unwrap();
                assert_eq!(response.status(), 404);
                assert_eq!(response.body().as_slice(), pages::NOT_FOUND);
            }
        }
        let row = store.inspect(id(n)).await.unwrap();
        assert_eq!(row.fetches(), 0);
        assert_eq!(row.redemptions(), 0);
    }
}
