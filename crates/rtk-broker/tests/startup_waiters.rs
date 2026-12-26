//! PRD §§4.6, 19. Startup observes a committed roster without queuing on its writer.
#![cfg(feature = "postgres")]
mod common;
use common::counting::Counting;
use common::*;
use rtk_broker::endpoint_state::{DeviceState, StartupEvidence, StartupQuery};
use rtk_broker::wire::{AuthorityAck, PolicyChange};
use rtk_proto::{Frame, Signed, caps};
use rtk_store::PrimaryStore;
use rtk_types::{Generation, SpaceId};
use std::time::Duration;

fn query(id: &Identity, space: SpaceId) -> Frame {
    let local = Signed::sign(
        DeviceState {
            device: id.device,
            generation: 1,
            epochs: vec![(space, 1)],
        },
        &id.key,
    )
    .unwrap();
    let request = Signed::sign(
        StartupQuery {
            nonce: [7; 32],
            local,
        },
        &id.key,
    )
    .unwrap();
    Frame {
        cap: caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "endpoint.startup".into(),
        corr: 74,
        body: rtk_codec::to_vec(&request).unwrap(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn startup_does_not_hold_the_principal_or_wait_on_the_space_writer() {
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let Some(env) = Env::new(backend).await else {
            continue;
        };
        match backend {
            Backend::Sqlite => {
                let (broker, primary, _) = counting::start(&env, Start::default()).await;
                exercise(&env, broker, primary).await;
            }
            Backend::Postgres => {
                let (broker, primary, _) = counting::start_pg(&env, Start::default(), 4).await;
                exercise(&env, broker, primary).await;
            }
        }
    }
}

async fn exercise<P: PrimaryStore>(env: &Env, broker: TestBroker, primary: Counting<P>) {
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut owner).await;
    let members = [(); 4].map(|_| env.org.identity());
    add_members(&mut owner, space, 0, &members.iter().collect::<Vec<_>>()).await;
    let mut readers = Vec::new();
    for id in &members {
        readers.push(Client::connect(broker.addr, &env.ca, id).await);
    }
    let sibling = env.org.device_of(members[0].principal);
    let mut sender = Client::connect(broker.addr, &env.ca, &sibling).await;
    let quiet = create_space(&mut sender).await;
    let mut policy = rtk_broker::SpacePolicy::new_private(owner.id.principal);
    policy.generation = Generation(2);
    policy.max_hops = 3;
    let pause = rtk_env::failpoints::pause("journal.append");
    let change = owner.frame(&PolicyChange { space, policy });
    let corr = owner.send_frames(vec![change]).await[0];
    tokio::time::timeout(WAIT, async {
        while !pause.entered() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let progress = tokio::time::timeout(Duration::from_secs(8), async {
        for (reader, id) in readers.iter_mut().zip(&members) {
            reader.send_frames(vec![query(id, space)]).await;
        }
        for reader in &mut readers {
            let response = reader.response(74).await.unwrap();
            let signed: Signed<StartupEvidence> = rtk_codec::from_slice(&response.body).unwrap();
            let evidence = signed.verify(&broker.key).unwrap();
            assert_eq!(evidence.epochs[0].epoch, 1);
        }
        send_text(&mut sender, quiet, 0, b"other space").await;
    })
    .await;
    drop(pause);
    progress.expect("all four startup readers complete during the append");
    open_or_refusal::<AuthorityAck>(&owner.response(corr).await.unwrap()).unwrap();

    // Hold a roster read after the device snapshot. A different device of
    // the same principal must still be able to record its send generation.
    let (entered, release) = primary.hold_next_register_read(space);
    let frame = readers[0].corr_frame(query(&members[0], space));
    let corr = readers[0].send_frames(vec![frame]).await[0];
    tokio::time::timeout(WAIT, entered).await.unwrap().unwrap();
    let sent = tokio::time::timeout(
        Duration::from_secs(5),
        send_text(&mut sender, quiet, 0, b"same principal"),
    )
    .await;
    release.send(()).unwrap();
    sent.expect("startup retained the principal lock");
    let reply = readers[0].response(corr).await.unwrap();
    let signed: Signed<StartupEvidence> = rtk_codec::from_slice(&reply.body).unwrap();
    signed.verify(&broker.key).unwrap();
    for reader in readers {
        reader.close().await;
    }
    sender.close().await;
    owner.close().await;
    broker.stop().await;
}
