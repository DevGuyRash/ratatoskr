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

/// §13.4, §19. Serving a link first compares the applied authority head with
/// the independent journal, even when the requested link turns out to be absent.
#[cfg(feature = "gateway-links")]
#[tokio::test]
async fn a_link_head_check_keeps_the_scope_but_releases_the_sqlite_writer() {
    use rtk_store::{JournalStore, PrimaryStore, RestoreDecision, SequencedTxn, SequencerLease};
    use rtk_types::{LinkId, Seq, SpaceId};
    let primary = SqlitePrimaryStore::in_memory().unwrap();
    let journal = Counting::new(SqliteJournalStore::in_memory().unwrap());
    let busy = SpaceId::from_bytes([1; 16]);
    let quiet = SpaceId::from_bytes([2; 16]);
    let lease = SequencerLease::new(Generation(1), rtk_proto::BrokerId::from_bytes([3; 32]));
    for space in [busy, quiet] {
        primary
            .advance_generation(space, lease.generation, lease.holder)
            .await
            .unwrap();
    }
    journal
        .advance_generation(Scope::Space(busy), lease.generation, lease.holder)
        .await
        .unwrap();
    let store = rtk_links::serving::LinkStore {
        primary: &primary,
        authority: &journal,
        space: busy,
        lease,
        restore: &RestoreDecision::Serve,
        clock: &rtk_env::SystemClock,
        apply: rtk_links::serving::apply_authority,
    };
    let (entered, release) = journal.hold_head(Scope::Space(busy));
    let send = async {
        entered.await.unwrap();
        let mut tx = primary.sequenced(quiet, lease).await.unwrap();
        tx.append_ciphertext(rtk_proto::DedupKey([4; 32]), vec![5])
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(
            primary.read_space_from(quiet, Seq(1), 1).await.unwrap()[0].ciphertext,
            [5]
        );
        release.send(()).unwrap();
    };
    let (found, ()) = tokio::time::timeout(WAIT, async {
        tokio::join!(store.find(LinkId::from_bytes([6; 16])), send)
    })
    .await
    .unwrap();
    assert!(found.unwrap().is_none());
}
