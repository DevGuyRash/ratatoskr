//! PRD §§14.2, 15 and 19. Recheck acceptance after principal repair and isolate its waiters.
#![cfg(feature = "postgres")]
mod common;
use common::counting::Counting;
use common::*;
use rtk_broker::wire::{CommitBasis, QuietHoursSubmit};
use rtk_env::failpoints::{self, Action};
use rtk_proto::{CursorRead, Frame, Scope, SendAccepted, StateChange};
use rtk_store::{JournalApplier, JournalKind, JournalStore, PrimaryStore};
use rtk_types::{DurationMs, EffectClass, Generation, Outcome, Seq, SpaceId, WakeLevel};
use std::sync::Arc;
use std::time::Duration;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// Leave exactly one durable principal event unapplied. A request-only
// connection has no idle delivery pump that could start repair on its own.
async fn interrupt_choice(member: &Https) {
    let choice = QuietHoursSubmit {
        at: now(),
        hours: None,
        tighten: false,
    };
    failpoints::set("journal.after_domain_write", Action::Error);
    let result = member.frames(vec![Frame::wrap(1, &choice).unwrap()]).await;
    failpoints::remove("journal.after_domain_write");
    assert_eq!(refused(&result[0]), Outcome::JournalUnavailable);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claim_is_checked_at_the_final_fence() {
    let _guard = SERIAL.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let options = Start {
        clock: Some(clock.clone()),
        ..Start::default()
    };
    let (broker, primary, journal) = counting::start(&env, options).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let id = env.org.identity();
    let mut member = Https::new(broker.addr, &env.ca);
    member.establish(&id).await.unwrap();
    let space = create_space(&mut owner).await;
    let joined = add_members(&mut owner, space, 0, &[&id]).await;
    let request = request_and_claim(&mut owner, space, EffectClass::E1).await;
    interrupt_choice(&member).await;
    let scope = Scope::Principal(id.principal);
    let before = primary
        .applied_head(JournalKind::Authority, scope)
        .await
        .unwrap();
    assert_eq!(
        journal.head(scope).await.unwrap().position,
        before.position + 1
    );
    let (entered, release) = journal.hold_head(scope);
    let finish = Spec::claim(request, StateChange::Complete, Generation(1))
        .wake(WakeLevel::Normal, [id.principal]);
    let send = message(&owner.id, space, 1, &finish, b"late");
    let frame = owner.frame(&send);
    let corr = owner.send_frames(vec![frame]).await[0];
    tokio::time::timeout(WAIT, entered).await.unwrap().unwrap();
    // The ten-minute lease ends exactly as the final fence becomes available.
    clock.advance(DurationMs::from_mins(10));
    release.send(()).unwrap();
    let response = owner.response(corr).await.unwrap();
    let next = send_text(&mut owner, space, 1, b"after expiry").await;
    owner.close().await;
    broker.stop().await;
    assert_eq!(refused(&response), Outcome::Fenced);
    assert_eq!(next.annotation.statement.seq, Seq(joined + 3));
}

/// The background check of what the journal has and the primary lacks (PRD §19) has four workers.
/// When all of them wait for scopes that do not answer, each gives up after its time, and the scope
/// behind them gets its turn without anybody's request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_scopes_that_do_not_answer_leave_a_turn_for_the_fifth() {
    let _guard = SERIAL.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, primary, journal) = counting::start(&env, Start::default()).await;
    let mut ids: Vec<_> = (0..5).map(|_| env.org.identity()).collect();
    // The check goes through the scopes in the order of their encoding.
    ids.sort_by_key(|id| rtk_codec::to_vec(&Scope::Principal(id.principal)).unwrap());
    let mut members = Vec::new();
    for id in &ids {
        let mut member = Https::new(broker.addr, &env.ca);
        member.establish(id).await.unwrap();
        members.push(member);
    }
    // Nothing can be applied, by the check neither, until all five are behind and four are held.
    failpoints::set("journal.after_domain_write", Action::Error);
    for member in &members {
        let choice = QuietHoursSubmit {
            at: now(),
            hours: None,
            tighten: false,
        };
        let result = member.frames(vec![Frame::wrap(1, &choice).unwrap()]).await;
        assert_eq!(refused(&result[0]), Outcome::JournalUnavailable);
    }
    // Whoever reads the head of one of these scopes now waits until it gives up.
    let held: Vec<_> = ids[..4]
        .iter()
        .map(|id| journal.hold_head(Scope::Principal(id.principal)))
        .collect();
    failpoints::remove("journal.after_domain_write");
    let last = Scope::Principal(ids[4].principal);
    let behind = async || {
        let applied = primary.applied_head(JournalKind::Authority, last);
        applied.await.unwrap().position < journal.head(last).await.unwrap().position
    };
    let mut releases = Vec::new();
    for (entered, release) in held {
        tokio::time::timeout(WAIT, entered).await.unwrap().unwrap();
        releases.push(release);
    }
    let caught_up = tokio::time::timeout(WAIT, async {
        while behind().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    caught_up.await.expect("the fifth scope gets its turn");
    // At least one of the four was given up and not answered.
    assert!(
        releases
            .into_iter()
            .filter(|release| release.is_closed())
            .count()
            > 0
    );
    broker.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn membership_rechecks_the_session_and_the_commit_basis_after_repair() {
    let _guard = SERIAL.lock().await;
    for expire_session in [false, true] {
        let env = Env::new(Backend::Sqlite).await.unwrap();
        let start = now();
        let clock = Arc::new(rtk_env::ManualClock::new(start));
        let wait = DurationMs::from_mins(1);
        let mut options = Start {
            clock: Some(clock.clone()),
            ..Start::default()
        };
        if expire_session {
            options.limits.session_ttl_ms = wait.as_millis();
        }
        let (broker, primary, journal) = counting::start(&env, options).await;
        let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
        let space = create_space(&mut owner).await;
        let before = primary.read_space_from(space, Seq(1), 32).await.unwrap();
        let id = env.org.identity();
        let mut member = Https::new(broker.addr, &env.ca);
        member.establish(&id).await.unwrap();
        interrupt_choice(&member).await;
        let (entered, release) = journal.hold_head(Scope::Principal(id.principal));
        let mut add = commit(&owner.id, space, 0, Generation(1), &[&id], &[]);
        if !expire_session {
            add.rests_on = Some(CommitBasis {
                after: before.last().map_or(Seq(0), |item| item.seq),
                until: Some(start.saturating_add(wait)),
            });
        }
        let frame = owner.frame(&add);
        let corr = owner.send_frames(vec![frame]).await[0];
        tokio::time::timeout(WAIT, entered).await.unwrap().unwrap();
        clock.advance(wait);
        release.send(()).unwrap();
        let answer = owner.response(corr).await;
        if expire_session {
            // Expiry may close the connection before any correlated answer.
            assert!(answer.is_none_or(|frame| frame.open::<SendAccepted>().is_err()));
        } else {
            assert_eq!(refused(&answer.unwrap()), Outcome::EpochStale);
        }
        owner.close().await;
        broker.stop().await;
        // The actor can outlive its caller. Check the committed log after it drains.
        assert_eq!(
            primary.read_space_from(space, Seq(1), 32).await.unwrap(),
            before
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_principal_repair_does_not_fill_the_postgres_pool() {
    let _guard = SERIAL.lock().await;
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let pg = env.pg.as_ref().unwrap();
    let pool = pg.pool(&pg.primary, 4);
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pool.clone())
        .await
        .unwrap();
    let journal = Counting::new(
        rtk_store_pg::PostgresJournalStore::from_pool(pg.pool(&pg.authority, 4), &primary)
            .await
            .unwrap(),
    );
    let evidence = Counting::new(
        rtk_store_pg::PostgresJournalStore::from_pool(pg.pool(&pg.evidence, 4), &primary)
            .await
            .unwrap(),
    );
    let primary = Counting::new(primary);
    let broker = env
        .run(
            primary.clone(),
            journal.clone(),
            evidence,
            Start::default(),
            true,
            env.seed,
            "state",
            None,
        )
        .await
        .unwrap();
    let mut other = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let quiet = create_space(&mut other).await;
    let id = env.org.identity();
    let mut member = Https::new(broker.addr, &env.ca);
    member.establish(&id).await.unwrap();
    interrupt_choice(&member).await;
    let scope = Scope::Principal(id.principal);
    let calls = primary.apply_calls(scope);
    let committed = journal.head(scope).await.unwrap();
    assert_eq!(
        primary
            .applied_head(JournalKind::Authority, scope)
            .await
            .unwrap()
            .position
            + 1,
        committed.position
    );
    let (entered, release) = journal.hold_head(scope);
    let requests = (2..=12)
        .map(|corr| {
            Frame::wrap(
                corr,
                &CursorRead {
                    space: SpaceId::from_bytes(random16()),
                    after: Seq(0),
                    max: 0,
                },
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let reply = member
        .authed(
            "POST",
            "/v1/frames?live=1",
            rtk_codec::to_vec(&requests).unwrap(),
        )
        .await;
    assert_eq!(reply.status, 200);
    assert!(
        rtk_codec::from_slice::<Vec<Frame>>(&reply.body)
            .unwrap()
            .is_empty()
    );
    tokio::time::timeout(WAIT, entered).await.unwrap().unwrap();
    // Give the other reads a chance to enter. A repair shared among waiters
    // should never need the rest of the primary pool.
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while pool.status().waiting == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let sent = tokio::time::timeout(
        Duration::from_secs(5),
        send_text(&mut other, quiet, 0, b"unrelated"),
    )
    .await;
    release.send(()).unwrap();
    let mut pending: std::collections::BTreeSet<_> =
        requests.iter().map(|frame| frame.corr).collect();
    tokio::time::timeout(WAIT, async {
        while !pending.is_empty() {
            for frame in member.poll(500).await {
                pending.remove(&frame.corr);
            }
        }
    })
    .await
    .expect("all queued reads finish after repair");
    assert_eq!(
        primary
            .applied_head(JournalKind::Authority, scope)
            .await
            .unwrap(),
        committed
    );
    assert_eq!(
        primary.apply_calls(scope),
        calls + 1,
        "one replay serves all waiters"
    );
    other.close().await;
    broker.stop().await;
    assert_eq!(
        sent.expect("unrelated primary work stalled")
            .annotation
            .statement
            .space,
        quiet
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_principals_card_repair_leaves_the_socket_running() {
    let _guard = SERIAL.lock().await;
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let Some(env) = Env::new(backend).await else {
            continue;
        };
        match backend {
            Backend::Sqlite => {
                let (broker, _, journal) = counting::start(&env, Start::default()).await;
                card_wait(&env, broker, journal).await;
            }
            Backend::Postgres => {
                let (broker, _, journal) = counting::start_pg(&env, Start::default(), 8).await;
                card_wait(&env, broker, journal).await;
            }
        }
    }
}

async fn card_wait<J: JournalStore>(env: &Env, broker: TestBroker, journal: Counting<J>) {
    let id = env.org.identity();
    let mut reader = Client::connect(broker.addr, &env.ca, &id).await;
    let quiet = create_space(&mut reader).await;
    let other = env.org.identity();
    let mut target = Https::new(broker.addr, &env.ca);
    target.establish(&other).await.unwrap();
    interrupt_choice(&target).await;
    let (seen, release) = journal.hold_head(Scope::Principal(other.principal));
    let card = reader.frame(&rtk_broker::wire::IntroductionCardRead {
        principal: other.principal,
    });
    let lookup = reader.send_frames(vec![card]).await[0];
    tokio::time::timeout(WAIT, seen).await.unwrap().unwrap();
    let post = reader.frame(&message(&id, quiet, 0, &Spec::text(), b"independent"));
    let sent = reader.send_frames(vec![post.clone()]).await[0];
    let early = tokio::time::timeout(Duration::from_secs(3), reader.response(sent)).await;
    release.send(()).unwrap();
    let answer = reader.response(lookup).await.unwrap();
    reader.close().await;
    assert_eq!(refused(&answer), Outcome::NotFound);
    let frame = early.expect("unrelated send stalled").unwrap();
    let accepted: SendAccepted = open_or_refusal(&frame).unwrap();
    accepted_header(&post, &frame);
    assert_eq!(accepted.annotation.statement.space, quiet);

    // A signed live batch should admit its second request before the first
    // lookup finishes. Use a fresh target to force a separate repair.
    let other = env.org.identity();
    let mut target = Https::new(broker.addr, &env.ca);
    target.establish(&other).await.unwrap();
    interrupt_choice(&target).await;
    let (seen, release) = journal.hold_head(Scope::Principal(other.principal));
    let mut live = Https::new(broker.addr, &env.ca);
    live.establish(&id).await.unwrap();
    let batch = vec![
        Frame::wrap(
            2,
            &rtk_broker::wire::IntroductionCardRead {
                principal: other.principal,
            },
        )
        .unwrap(),
        Frame::wrap(3, &message(&id, quiet, 0, &Spec::text(), b"live")).unwrap(),
    ];
    let post = live.authed(
        "POST",
        "/v1/frames?live=1",
        rtk_codec::to_vec(&batch).unwrap(),
    );
    let early = tokio::time::timeout(Duration::from_secs(5), async {
        let (response, entered) = tokio::join!(post, seen);
        entered.unwrap();
        assert_eq!(response.status, 200);
        assert!(
            rtk_codec::from_slice::<Vec<Frame>>(&response.body)
                .unwrap()
                .is_empty()
        );
        loop {
            for frame in live.poll(500).await {
                if frame.corr == 3 {
                    return open_or_refusal::<SendAccepted>(&frame).unwrap();
                }
            }
        }
    })
    .await;
    release.send(()).unwrap();
    let second = early.expect("live batch stalled behind its first lookup");
    assert_eq!(
        second.annotation.statement.seq.0,
        accepted.annotation.statement.seq.0 + 1
    );
    tokio::time::timeout(WAIT, async {
        loop {
            for frame in live.poll(500).await {
                if frame.corr == 2 {
                    assert_eq!(refused(&frame), Outcome::NotFound);
                    return;
                }
            }
        }
    })
    .await
    .unwrap();
    broker.stop().await;
}

on_both! {
    a_first_proxy_repair_leaves_other_partners_running => proxy_repair;
}

async fn proxy_repair(env: Env) {
    let _guard = SERIAL.lock().await;
    match env.backend {
        Backend::Sqlite => {
            Box::pin(proxies(
                &env,
                rtk_store::SqlitePrimaryStore::open(env.path("primary.db")).unwrap(),
                rtk_store::SqliteJournalStore::open(env.path("authority.db")).unwrap(),
                rtk_store::SqliteJournalStore::open(env.path("evidence.db")).unwrap(),
            ))
            .await
        }
        Backend::Postgres => {
            let pg = env.pg.as_ref().unwrap();
            let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&pg.primary, 16))
                .await
                .unwrap();
            let authority =
                rtk_store_pg::PostgresJournalStore::from_pool(pg.pool(&pg.authority, 8), &primary)
                    .await
                    .unwrap();
            let evidence =
                rtk_store_pg::PostgresJournalStore::from_pool(pg.pool(&pg.evidence, 8), &primary)
                    .await
                    .unwrap();
            Box::pin(proxies(&env, primary, authority, evidence)).await;
        }
    }
}

async fn proxies<P: JournalApplier + Clone + 'static, J: JournalStore + Clone + 'static>(
    env: &Env,
    primary: P,
    authority: J,
    evidence: J,
) {
    use common::peers::{FakePeer, PeerCa, Site, wait_peered};
    use rtk_broker::federation::{FederationSettings, MAX_HOPS, Origin, PeerMessage, Route};
    use rtk_broker::wire::{QuietHoursCurrent, QuietHoursRead};
    use rtk_proto::SessionId;

    async fn reply(peer: &mut FakePeer, id: u64) -> Frame {
        loop {
            if let PeerMessage::Response {
                id: answered,
                mut frames,
            } = peer.recv(WAIT).await.unwrap()
                && answered == id
            {
                assert_eq!(frames.len(), 1);
                return frames.pop().unwrap();
            }
        }
    }

    let ca = PeerCa::new();
    let site = Site::main(env, &ca, "r.peers.test", env.org.id, "r.example");
    let left = Org::new(false);
    let right = Org::new(false);
    let pin = |name, org, domain| {
        let remote = Site::main(env, &ca, name, org, domain);
        let mut peer = remote.as_peer(&ca);
        let key = FakePeer::key_below(site.id());
        peer.key = key.verifying_key();
        (peer, remote.cert, key)
    };
    let (a, cert_a, key_a) = pin("a.peers.test", left.id, "a.example");
    let (b, cert_b, key_b) = pin("b.peers.test", right.id, "b.example");
    let settings = FederationSettings {
        listen: site.address(),
        identity: site.cert.identity(),
        peers: vec![a, b],
    };
    let trust = [&env.org, &left, &right].map(|org| org.anchor.clone());
    let journal = Counting::new(authority);
    let broker = env
        .run(
            primary.clone(),
            journal.clone(),
            Counting::new(evidence),
            Start {
                trust: Some(trust.into()),
                ..Start::default()
            },
            matches!(env.backend, Backend::Postgres),
            env.seed,
            "state",
            Some(settings),
        )
        .await
        .unwrap();
    let mut a = FakePeer::connect(&site, &ca, &cert_a, key_a, None).await;
    let mut b = FakePeer::connect(&site, &ca, &cert_b, key_b, None).await;
    wait_peered(&broker, a.id).await;
    wait_peered(&broker, b.id).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut owner).await;
    let request = |peer, n: u8, who: &Identity, session, frame| PeerMessage::Request {
        id: n.into(),
        space,
        session,
        frame,
        route: Route {
            message: [n; 32],
            path: vec![peer],
            hops_left: MAX_HOPS,
        },
        origin: Box::new(Origin {
            forwarders: Vec::new(),
            certificate: who.certificate.clone(),
            credential: who.credential.clone(),
            probationary: false,
            authorities: Vec::new(),
        }),
    };
    let read = Frame::wrap(1, &QuietHoursRead {}).unwrap();
    let other = right.identity();
    let home = SessionId::from_bytes(random16());
    b.send(&request(b.id, 1, &other, home, read.clone())).await;
    assert!(
        reply(&mut b, 1)
            .await
            .open::<QuietHoursCurrent>()
            .unwrap()
            .choice
            .is_none()
    );

    // Leave a durable but unapplied choice. A different device of this principal
    // has never had a proxy. Its first standing check must replay the suffix.
    let writer = left.identity();
    let first = left.device_of(writer.principal);
    let choice = QuietHoursSubmit {
        at: now(),
        hours: None,
        tighten: false,
    };
    let write = Frame::wrap(2, &choice).unwrap();
    failpoints::set("journal.after_domain_write", Action::Error);
    a.send(&request(
        a.id,
        2,
        &writer,
        SessionId::from_bytes(random16()),
        write,
    ))
    .await;
    let refused_write = reply(&mut a, 2).await;
    failpoints::remove("journal.after_domain_write");
    assert_eq!(refused(&refused_write), Outcome::JournalUnavailable);
    let scope = Scope::Principal(first.principal);
    let committed = journal.head(scope).await.unwrap();
    assert_eq!(
        committed.position,
        primary
            .applied_head(JournalKind::Authority, scope)
            .await
            .unwrap()
            .position
            + 1
    );
    let (entered, release) = journal.hold_head(scope);
    a.send(&request(
        a.id,
        3,
        &first,
        SessionId::from_bytes(random16()),
        read.clone(),
    ))
    .await;
    tokio::time::timeout(WAIT, entered).await.unwrap().unwrap();
    b.send(&request(b.id, 4, &other, home, read)).await;
    let answer = tokio::time::timeout(Duration::from_secs(5), reply(&mut b, 4)).await;
    release.send(()).unwrap();
    assert!(
        answer
            .expect("the established proxy answers during repair")
            .open::<QuietHoursCurrent>()
            .unwrap()
            .choice
            .is_none()
    );
    let repaired = reply(&mut a, 3).await.open::<QuietHoursCurrent>().unwrap();
    assert_eq!(repaired.choice.unwrap().at, choice.at);
    owner.close().await;
    drop((a, b));
    broker.stop().await;
}
