//! PRD §§4.9, 10.1. Losing the transport ends the session at the sequencer's admission boundary.
#![cfg(feature = "postgres")]

mod common;

use common::*;
use rtk_broker::wire::{SpaceCreate, SpaceCreated};
use rtk_env::failpoints;
use rtk_proto::SendAccepted;
use rtk_store::{PrimaryStore, SequencerLease};
use tokio::sync::oneshot;
// A separate transaction owns the fence that the send is about to ask for.
async fn hold_fence(env: &Env, broker: &TestBroker, made: &SpaceCreated) -> Box<dyn Send> {
    let lease = SequencerLease {
        generation: made.generation,
        holder: broker.id,
    };
    let db = Stores::main(env).primary;
    match env.backend {
        Backend::Sqlite => {
            let primary = rtk_store::SqlitePrimaryStore::open(env.path(&db)).unwrap();
            Box::new(primary.sequenced(made.space, lease).await.unwrap())
        }
        Backend::Postgres => {
            let pg = env.pg.as_ref().unwrap();
            let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&db, 4))
                .await
                .unwrap();
            Box::new(primary.sequenced(made.space, lease).await.unwrap())
        }
    }
}

async fn logged(env: &Env, space: rtk_types::SpaceId) -> i64 {
    env.query_count(
        Db::Primary,
        "SELECT count(*) FROM space_log WHERE space_id = $1",
        &[SqlParam::Bytes(space.as_bytes().to_vec())],
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_loss_cancels_only_sends_not_yet_admitted() {
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let Some(env) = Env::new(backend).await else {
            continue;
        };
        let broker = env.start(Start::default()).await;
        for (point, admitted) in [
            ("broker.send_fence", false),
            ("broker.checking_send_session", false),
            ("broker.send_admitted", true),
        ] {
            let id = env.org.identity();
            let mut client = Client::connect(broker.addr, &env.ca, &id).await;
            let space = rtk_types::SpaceId::from_bytes(random16());
            let create = SpaceCreate {
                space,
                epoch: 0,
                policy: rtk_broker::SpacePolicy::new_private(id.principal),
                retention: None,
            };
            let made = open_or_refusal::<SpaceCreated>(&client.call(&create).await).unwrap();
            let created = logged(&env, space).await;
            let send = message(&id, space, 0, &Spec::text(), b"once");
            let frame = client.frame(&send);
            let (entered, waiting) = oneshot::channel();
            let (proceed, release) = oneshot::channel();
            // Only the space actor waits, with the actual transaction open.
            failpoints::pause_once(point, async move {
                entered.send(()).unwrap();
                let _ = release.await;
            });
            client.send_frames(vec![frame]).await;
            tokio::time::timeout(WAIT, waiting).await.unwrap().unwrap();
            // SQLite has one writer, which the send also needs on its way to this point.
            let (held, proceed) = if point == "broker.send_fence" {
                let fence = hold_fence(&env, &broker, &made).await;
                proceed.send(()).unwrap();
                (Some(fence), None)
            } else {
                (None, Some(proceed))
            };

            let ended = failpoints::pause("broker.wss_ended");
            client.abort();
            tokio::time::timeout(WAIT, async {
                while !ended.entered() {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            drop(ended);
            drop(held);
            if let Some(proceed) = proceed {
                proceed.send(()).unwrap();
            }

            // The subscription queues behind the original at this actor.
            let mut next = Client::connect(broker.addr, &env.ca, &id).await;
            resume(&mut next, space, 0).await;
            let stored = logged(&env, space).await - created;
            assert_eq!(stored, i64::from(admitted), "{point}");
            let accepted = open_or_refusal::<SendAccepted>(&next.call(&send).await).unwrap();
            assert_eq!(accepted.deduplicated, admitted, "{point}");
            next.close().await;
        }
        broker.stop().await;
    }
}
