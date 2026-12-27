//! §12.9, §19. A recipient's consent change landed, but applying it and the first
//! repair both failed. A send has to repair that recipient before it may act.
//! The failpoint is process-wide, so exercise both stores serially.
mod common;

use common::counting::Counting;
use common::*;
use rtk_broker::wire::ConsentFilterSubmit;
use rtk_env::failpoints::{self, Action};
use rtk_proto::{
    Audience, ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope,
    ConsentSubject, CursorRead, Deliver, Frame, Scope, SendAccepted,
};
use rtk_store::{ApplyTxn, JournalApplier, JournalKind, JournalStore};
use rtk_types::{EffectClass, Outcome, Seq, WakeLevel};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_dispatch_and_wake_repair_without_owning_the_space_writer() {
    let _serial = SERIAL.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    Box::pin(exercise(
        &env,
        rtk_store::SqlitePrimaryStore::open(env.path("primary.db")).unwrap(),
        rtk_store::SqliteJournalStore::open(env.path("authority.db")).unwrap(),
        rtk_store::SqliteJournalStore::open(env.path("evidence.db")).unwrap(),
    ))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_dispatch_and_wake_repair_without_owning_the_space_writer() {
    let _serial = SERIAL.lock().await;
    if let Some(env) = Env::new(Backend::Postgres).await {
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
        Box::pin(exercise(&env, primary, authority, evidence)).await;
    }
}

async fn exercise<P: JournalApplier + Clone + 'static, J: JournalStore + Clone + 'static>(
    env: &Env,
    primary: P,
    authority: J,
    evidence: J,
) {
    let authority = Counting::new(authority);
    let broker = env
        .run(
            primary.clone(),
            authority.clone(),
            Counting::new(evidence),
            Start::default(),
            matches!(env.backend, Backend::Postgres),
            env.seed,
            "state",
            None,
        )
        .await
        .unwrap();
    for action in [ConsentAction::Dispatch, ConsentAction::Wake] {
        let owner_id = env.org.identity();
        let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
        let member_id = env.org.identity();
        let principal = member_id.principal;
        // A live subscriber checks standing in the background and can repair
        // its own interrupted write before the sender reaches the gate.
        let mut member = Https::new(broker.addr, &env.ca);
        member.establish(&member_id).await.unwrap();
        let space = create_space(&mut owner).await;
        let joined = add_members(&mut owner, space, 0, &[&member_id]).await;
        let wake = action == ConsentAction::Wake;
        let rule = ConsentRule::new(
            ConsentSubject::Principal(owner_id.principal),
            action,
            if wake {
                ConsentDecision::Allow
            } else {
                ConsentDecision::Deny
            },
            wake.then_some(WakeLevel::Normal),
            ConsentScope::Global,
            wake.then_some(FAR),
            false,
            None,
            None,
        )
        .unwrap();
        let manifest = ConsentManifest {
            principal,
            version: 1,
            base_version: None,
            rules: vec![rule],
            issued_at: now(),
        };
        let change = ConsentFilterSubmit {
            version: 1,
            projection: consent_filter(&member_id, broker.id, manifest),
        };
        let spec = if wake {
            Spec::text().wake(WakeLevel::Urgent, [principal])
        } else {
            let mut request = Spec::request(EffectClass::E1);
            request.audience = Audience::Principals([principal].into());
            request
        };
        let send = message(&owner_id, space, 1, &spec, b"controlled by the recipient");
        failpoints::set("journal.after_domain_write", Action::Error);
        let refused_change = member.frames(vec![Frame::wrap(1, &change).unwrap()]).await;
        failpoints::remove("journal.after_domain_write");
        assert_eq!(refused(&refused_change[0]), Outcome::JournalUnavailable);
        let scope = Scope::Principal(principal);
        let committed = authority.head(scope).await.unwrap();
        let before = primary
            .applied_head(JournalKind::Authority, scope)
            .await
            .unwrap();
        assert_eq!(committed.position, before.position + 1);

        // Old SQLite could never even enter this read. PostgreSQL could, but
        // held the space's sequencer row while it waited for the principal.
        let (entered, release) = authority.hold_head(scope);
        let frame = owner.frame(&send);
        let corr = frame.corr;
        owner.send_frames(vec![frame]).await;
        tokio::time::timeout(WAIT, entered)
            .await
            .expect("repair must reach the journal")
            .unwrap();
        tokio::time::timeout(WAIT, async {
            let probe = primary
                .begin_apply(JournalKind::Authority, Scope::Space(space), None)
                .await
                .unwrap();
            probe.commit().await.unwrap();
        })
        .await
        .expect("another writer can take the same space fence during repair");
        if !wake {
            failpoints::set("journal.after_domain_write", Action::Error);
        }
        release.send(()).unwrap();
        let mut response = owner.response(corr).await.unwrap();
        if !wake {
            failpoints::remove("journal.after_domain_write");
            assert_eq!(refused(&response), Outcome::JournalUnavailable);
            assert_eq!(
                primary
                    .applied_head(JournalKind::Authority, scope)
                    .await
                    .unwrap(),
                before
            );
            response = owner.call(&send).await;
        }
        assert_eq!(
            primary
                .applied_head(JournalKind::Authority, scope)
                .await
                .unwrap(),
            committed
        );
        if wake {
            let accepted: SendAccepted = open_or_refusal(&response).unwrap();
            assert_eq!(accepted.annotation.statement.seq.0, joined + 1);
            let read = CursorRead {
                space,
                after: Seq(joined),
                max: 1,
            };
            let got = member.frames(vec![Frame::wrap(2, &read).unwrap()]).await;
            let delivery: Deliver = open_or_refusal(&got[0]).unwrap();
            assert_eq!(
                delivery.annotation.statement.message_ref(),
                accepted.annotation.statement.message_ref()
            );
            assert_eq!(
                delivery.annotation.statement.wake_granted,
                WakeLevel::Normal
            );
        } else {
            assert_eq!(refused(&response), Outcome::DeclinedByRecipientPolicy);
            let accepted = send_text(&mut owner, space, 1, b"still usable").await;
            assert_eq!(accepted.annotation.statement.seq.0, joined + 1);
        }
        owner.close().await;
    }
    broker.stop().await;
}
