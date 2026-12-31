//! PRD §19. A stopped execution-evidence journal in one space must not stop ordinary
//! messages in another space on either backend. Exercise both an append and the restore observation.
mod common;
use common::counting::Counting;
use common::*;
use rtk_proto::{AttemptAck, Scope, SendAccepted, StateChange};
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::{EffectClass, Generation};

on_both! {
    another_space_delivers_while_evidence_or_closure_waits_for_the_head => isolation;
}

async fn isolation(env: Env) {
    if let Some(pg) = &env.pg {
        use rtk_store_pg::{PostgresJournalStore, PostgresPrimaryStore};
        let primary = PostgresPrimaryStore::from_pool(pg.pool(&pg.primary, 8))
            .await
            .unwrap();
        let journal = async |name: &str| {
            PostgresJournalStore::from_pool(pg.pool(name, 8), &primary)
                .await
                .unwrap()
        };
        let authority = journal(&pg.authority).await;
        let evidence = journal(&pg.evidence).await;
        delivery(&env, primary, authority, evidence).await;
    } else {
        delivery(
            &env,
            SqlitePrimaryStore::open(env.path("primary.db")).unwrap(),
            SqliteJournalStore::open(env.path("authority.db")).unwrap(),
            SqliteJournalStore::open(env.path("evidence.db")).unwrap(),
        )
        .await;
    }
}

async fn delivery<P, J>(env: &Env, primary: P, authority: J, evidence: J)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
    J: rtk_store::JournalStore + Clone + 'static,
{
    let evidence = Counting::new(evidence);
    let broker = env
        .run(
            primary,
            Counting::new(authority),
            evidence.clone(),
            Start::default(),
            env.pg.is_some(),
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

/// In-memory SQLite has no WAL readers. Even a plain primary lookup queues
/// behind the current writer if it goes through the pool a second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_memory_card_publication_and_wake_do_not_queue_behind_their_own_writer() {
    use rtk_broker::wire::{
        Accepted, IntroductionCardPublish, IntroductionCardRead, IntroductionCards,
    };
    use rtk_types::WakeLevel;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let broker = env
        .run(
            SqlitePrimaryStore::in_memory().unwrap(),
            SqliteJournalStore::in_memory().unwrap(),
            SqliteJournalStore::in_memory().unwrap(),
            Start::default(),
            false,
            env.seed,
            "state",
            None,
        )
        .await
        .unwrap();
    let first = env.org.identity();
    let second = env.org.device_of(first.principal);
    let mut sender = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    for id in [&first, &second] {
        let mut device = Client::connect(broker.addr, &env.ca, id).await;
        let publish = IntroductionCardPublish {
            card: id.device.as_bytes().to_vec(),
        };
        open_or_refusal::<Accepted>(&device.call(&publish).await).unwrap();
        device.close().await;
    }
    let read = IntroductionCardRead {
        principal: first.principal,
    };
    let cards: IntroductionCards = open_or_refusal(&sender.call(&read).await).unwrap();
    assert_eq!(cards.cards.len(), 2);
    for id in [&first, &second] {
        assert!(cards.cards.iter().any(|(device, card)| *device == id.device && card.as_ref() == id.device.as_bytes()));
    }
    let mut recipient = Client::connect(broker.addr, &env.ca, &first).await;
    let (space, joined) = space_with(&mut sender, &mut [&mut recipient]).await;
    let spec = Spec::text().wake(WakeLevel::Normal, [first.principal]);
    let message = message(&sender.id, space, 1, &spec, b"wake");
    let accepted: SendAccepted = open_or_refusal(&sender.call(&message).await).unwrap();
    assert_eq!(accepted.annotation.statement.seq.0, joined + 1);
    let got = items_through(&mut recipient, joined + 1, WAIT).await;
    assert_eq!(
        got.last().unwrap().annotation().statement.wake_granted,
        WakeLevel::Normal
    );
    recipient.close().await;
    sender.close().await;
    broker.stop().await;
}

/// Lose access to KT journal entries after startup verified both chains and
/// took the new generation. The latest device set must still decide admission.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn temporary_outage_preserves_verified_reads_and_recovers_publication() {
    use rtk_types::{HasOutcome, Outcome};
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let id = env.org.identity();
    let removed = env.org.device_of(id.principal);
    let broker = env.start(Start::default()).await;
    let name = rtk_kt::LookupIdentifier::Principal(id.principal);
    let listing = kt_entry_of(id.principal, &id.credential, &[&id.certificate]);
    broker
        .running
        .kt_append(
            name.clone(),
            kt_entry_of(
                id.principal,
                &id.credential,
                &[&id.certificate, &removed.certificate],
            ),
        )
        .await;
    broker
        .running
        .kt_append(name.clone(), listing.clone())
        .await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let sent = send_text(&mut owner, space, 0, b"saved").await;
    owner.close().await;
    let digest = rtk_proto::tagged_digest("ratatoskr.broker.kt-log", &broker.kt_log).unwrap();
    let scope = Scope::Org(rtk_types::OrgId::from_bytes(
        digest[..16].try_into().unwrap(),
    ));
    broker.stop().await;

    let restart = || async {
        let authority = Counting::new(SqliteJournalStore::open(env.path("authority.db")).unwrap());
        authority.withhold_after_fence(scope);
        let broker = env
            .run(
                SqlitePrimaryStore::open(env.path("primary.db")).unwrap(),
                authority.clone(),
                Counting::new(SqliteJournalStore::open(env.path("evidence.db")).unwrap()),
                Start::default(),
                false,
                env.seed,
                "state",
                None,
            )
            .await
            .unwrap();
        (broker, authority)
    };
    let (broker, authority) = restart().await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    resume(&mut owner, space, 0).await;
    let items = items_through(&mut owner, sent.annotation.statement.seq.0, WAIT).await;
    assert_eq!(items.last().and_then(Item::body), Some(b"saved".to_vec()));
    assert_eq!(
        Client::establish(broker.addr, &env.ca, &removed, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::NotAdmitted)
    );
    let another = env.org.identity();
    let publish = || {
        broker.running.try_kt_append(
            rtk_kt::LookupIdentifier::Principal(another.principal),
            kt_entry_of(
                another.principal,
                &another.credential,
                &[&another.certificate],
            ),
        )
    };
    assert_eq!(
        publish().await.unwrap_err().outcome(),
        Outcome::JournalUnavailable
    );
    authority.restore_reads();
    publish().await.unwrap();
    owner.close().await;
    broker.stop().await;

    // With no local log the server must first recover the missing records.
    std::fs::remove_file(env.path("state/kt.db")).unwrap();
    let (broker, authority) = restart().await;
    assert!(!broker.report.kt_complete);
    assert_eq!(
        Client::establish(broker.addr, &env.ca, &removed, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::JournalUnavailable)
    );
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    authority.restore_reads();
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        loop {
            if broker
                .running
                .try_kt_append(name.clone(), listing.clone())
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("publication resumes before the next witness cycle");
    assert_eq!(
        Client::establish(broker.addr, &env.ca, &removed, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::NotAdmitted)
    );
    broker.stop().await;
}

/// The audit pass of a witness cycle should ask for other heads while the
/// first one is outstanding and skip empty suffixes.
#[tokio::test]
async fn temporary_outage_does_not_serialize_the_other_head_reads() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, _, authority) = common::counting::start(&env, Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut spaces = [
        create_space(&mut owner).await,
        create_space(&mut owner).await,
    ];
    spaces.sort();
    broker.audited(spaces[0]).await;
    authority.take_heads();
    authority.take_reads();
    let (seen, release) = authority.hold_head(Scope::Space(spaces[0]));
    let check = async {
        seen.await.unwrap();
        loop {
            if authority.take_heads().contains(&Scope::Space(spaces[1])) {
                break;
            }
            tokio::task::yield_now().await;
        }
        release.send(()).unwrap();
    };
    tokio::time::timeout(WAIT, async {
        tokio::join!(check, broker.audited(spaces[0]));
    })
    .await
    .unwrap();
    assert!(
        !authority
            .take_reads()
            .iter()
            .any(|(scope, _)| matches!(scope, Scope::Space(_)))
    );
    owner.close().await;
    broker.stop().await;
}
