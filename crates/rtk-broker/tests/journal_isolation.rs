//! PRD §19. A stopped execution-evidence journal in one space must not stop ordinary
//! messages sharing its SQLite shard. Exercise both an append and the restore observation.
mod common;
use common::counting::Counting;
use common::*;
use rtk_proto::{AttemptAck, Scope, SendAccepted, StateChange};
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::{EffectClass, Generation};

#[tokio::test]
async fn another_space_delivers_while_evidence_or_closure_waits_for_the_head() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let evidence = Counting::new(SqliteJournalStore::open(env.path("evidence.db")).unwrap());
    let broker = env
        .run(
            SqlitePrimaryStore::open(env.path("primary.db")).unwrap(),
            Counting::new(SqliteJournalStore::open(env.path("authority.db")).unwrap()),
            evidence.clone(),
            Start::default(),
            false,
            env.seed,
            "state",
            None,
        )
        .await
        .unwrap();
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut executor = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut sender = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut recipient = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (busy, _) = space_with(&mut owner, &mut [&mut executor]).await;
    let (quiet, joined) = space_with(&mut sender, &mut [&mut recipient]).await;
    let request = request_and_claim(&mut executor, busy, EffectClass::E3).await;
    let first = attempt(&executor.id, busy, request, Generation(1), EffectClass::E3);
    let done = Spec::claim(request, StateChange::Complete, Generation(1));
    let second = message(&executor.id, busy, 1, &done, b"done");
    for (index, frame) in [executor.frame(&first), executor.frame(&second)]
        .into_iter()
        .enumerate()
    {
        let (seen, release) = evidence.hold_head(Scope::Space(busy));
        let corr = frame.corr;
        executor.send_frames(vec![frame]).await;
        tokio::time::timeout(WAIT, seen).await.unwrap().unwrap();
        let body = [index as u8 + 1];
        let seq = joined + 1 + index as u64;
        let accepted = send_text(&mut sender, quiet, 1, &body).await;
        assert_eq!(accepted.annotation.statement.seq.0, seq);
        let got = items_through(&mut recipient, seq, WAIT).await;
        assert_eq!(got.last().and_then(Item::body), Some(body.to_vec()));
        release.send(()).unwrap();
        let response = executor.response(corr).await.unwrap();
        if index == 0 {
            assert_eq!(
                open_or_refusal::<AttemptAck>(&response).unwrap().position,
                1
            );
        } else {
            assert!(
                !open_or_refusal::<SendAccepted>(&response)
                    .unwrap()
                    .deduplicated
            );
        }
    }
    owner.close().await;
    executor.close().await;
    sender.close().await;
    recipient.close().await;
    broker.stop().await;
}
