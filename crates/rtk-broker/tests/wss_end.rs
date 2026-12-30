//! PRD §§4.9, 10.1. Losing the transport ends the session at the sequencer's admission boundary.
#![cfg(feature = "postgres")]

mod common;

use common::*;
use rtk_broker::wire::{SpaceCreate, SpaceCreated};
use rtk_proto::SendAccepted;
use rtk_store::{PrimaryStore, SequencerLease};
use std::sync::{Arc, Mutex, mpsc};
use tokio::sync::oneshot;
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

// One process-wide subscriber. Only the space actor waits, with the actual transaction open.
struct Pause {
    point: &'static str,
    entered: oneshot::Sender<()>,
    release: mpsc::Receiver<()>,
}

#[derive(Clone, Default)]
struct Gates {
    pause: Arc<Mutex<Option<Pause>>>,
    ended: Arc<Mutex<Option<oneshot::Sender<()>>>>,
}

impl<S: tracing::Subscriber> Layer<S> for Gates {
    fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
        let name = event.metadata().name();
        if name == "broker.wss_ended" {
            if let Some(ended) = self.ended.lock().unwrap().take() {
                let _ = ended.send(());
            }
            return;
        }
        let pause = self.pause.lock().unwrap().take_if(|p| p.point == name);
        if let Some(pause) = pause {
            pause.entered.send(()).unwrap();
            tokio::task::block_in_place(|| pause.release.recv_timeout(WAIT).unwrap());
        }
    }
}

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
    let gates = Gates::default();
    tracing::subscriber::set_global_default(tracing_subscriber::registry().with(gates.clone()))
        .unwrap();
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
            let (proceed, release) = mpsc::sync_channel(1);
            *gates.pause.lock().unwrap() = Some(Pause {
                point,
                entered,
                release,
            });
            client.send_frames(vec![frame]).await;
            tokio::time::timeout(WAIT, waiting).await.unwrap().unwrap();
            // SQLite has one writer, which the send also needs on its way to this point.
            let held = if point == "broker.send_fence" {
                let fence = hold_fence(&env, &broker, &made).await;
                proceed.send(()).unwrap();
                Some(fence)
            } else {
                None
            };

            let (ended, deregistered) = oneshot::channel();
            *gates.ended.lock().unwrap() = Some(ended);
            client.abort();
            tokio::time::timeout(WAIT, deregistered)
                .await
                .unwrap()
                .unwrap();
            if let Some(fence) = held {
                drop(fence);
            } else {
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
