//! PRD §§14.2, 15 and 19. Recheck acceptance after principal repair and isolate its waiters.
#![cfg(feature = "postgres")]
mod common;
use common::*;
use rtk_broker::wire::{CommitBasis, QuietHoursSubmit};
use rtk_env::failpoints::{self, Action};
use rtk_proto::{Frame, Scope, SendAccepted, StateChange};
use rtk_store::{JournalApplier, JournalKind, JournalStore, PrimaryStore};
use rtk_types::{DurationMs, EffectClass, Generation, Outcome, Seq, WakeLevel};
use std::sync::Arc;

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
