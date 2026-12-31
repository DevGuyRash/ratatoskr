//! Introductions between two endpoints that share no space, over a real broker (PRD §12.9, §6.11),
//! where a reply is lost or a process stops between the broker's word and this endpoint's own.
#[path = "../../rtk-bridges/tests/support/deployment.rs"]
mod deployment;
mod enrollment {
    //! What the deployment enrolls its members with.
    use super::sdk::{Member, Pki};
    pub async fn enroll_custody(
        pki: &Pki,
        seed: u64,
        kind: rtk_proto::PrincipalKind,
        custody: rtk_types::KeyCustody,
    ) -> Member {
        Member::enroll_with_custody(pki, seed, kind, pki.feeds(1), custody).await
    }
}
#[path = "common/mod.rs"]
mod sdk;

use deployment::Deployment;
use rtk_env::failpoints::{self, Action};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject, PrincipalKind,
};
use rtk_sdk::{BrokerClient, DirectSpace, IntroductionStatus};
use rtk_types::{DurationMs, KeyCustody, SpaceId, Timestamp};
use sdk::{Member, WAIT, close_broker_client};
use std::sync::Arc;

static FAILPOINTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const STEP: &str = "introduction.after_step";

/// Alice's open introduction to Bob, whose manifest answers a stranger with `answer`.
struct Pair {
    world: Deployment,
    alice: Member,
    bob: Member,
    a: Arc<BrokerClient>,
    b: Arc<BrokerClient>,
    space: SpaceId,
}
async fn pair(seed: u64, answer: ConsentDecision) -> Pair {
    pair_on(Arc::new(SystemClock), seed, answer).await
}
async fn pair_on(clock: Arc<dyn Clock>, seed: u64, answer: ConsentDecision) -> Pair {
    let world = Deployment::start_on(clock).await;
    let custody = KeyCustody::PrincipalHeld;
    let alice = world
        .member(seed, PrincipalKind::Human, custody.clone())
        .await;
    let bob = world.member(seed + 1, PrincipalKind::Human, custody).await;
    if answer != ConsentDecision::Allow {
        let held = bob.endpoint.consent_manifest(bob.principal).await;
        let mut next = held.unwrap().unwrap().statement;
        let contact = |rule: &ConsentRule| rule.action() == ConsentAction::Contact;
        let expiry = next.rules.iter().find(|r| contact(r)).unwrap().expiry();
        next.rules.retain(|rule| !contact(rule));
        let (anyone, action) = (ConsentSubject::Anyone, ConsentAction::Contact);
        let global = ConsentScope::Global;
        let rule = ConsentRule::new(
            anyone, action, answer, None, global, expiry, false, None, None,
        );
        next.rules.push(rule.unwrap());
        next.base_version = Some(next.version);
        next.version += 1;
        next.issued_at = bob.endpoint.now();
        bob.endpoint.narrow_consent(next).await.unwrap();
    }
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    // Bob publishes how to reach him before Alice asks.
    bob.endpoint.drive_introductions(&b, None).await.unwrap();
    let template = world.pki.template(SpaceTemplate::Direct);
    let opened = alice
        .endpoint
        .open_direct(template, bob.principal, false, None)
        .await
        .unwrap();
    let DirectSpace::Proposed { space, invitation } = opened else {
        panic!("they share no space")
    };
    alice.endpoint.introduce(*invitation).await.unwrap();
    Pair {
        world,
        alice,
        bob,
        a,
        b,
        space,
    }
}
impl Pair {
    async fn status(&self) -> IntroductionStatus {
        let sent = self.alice.endpoint.sent_introductions().await.unwrap();
        sent.into_iter()
            .find(|sent| sent.space == self.space)
            .unwrap()
            .status
    }
    /// Take passes on both sides until Alice's introduction is over.
    async fn settle(&self) -> IntroductionStatus {
        for _ in 0..60 {
            let _ = self.alice.endpoint.drive_introductions(&self.a, None).await;
            let _ = self.bob.endpoint.drive_introductions(&self.b, None).await;
            let status = self.status().await;
            if status != IntroductionStatus::Pending {
                // What the other side still has to do with it.
                let _ = self.bob.endpoint.drive_introductions(&self.b, None).await;
                return status;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        IntroductionStatus::Pending
    }
    async fn live(&self) -> [bool; 2] {
        let mut live = [false; 2];
        for (live, member) in live.iter_mut().zip([&self.alice, &self.bob]) {
            *live = member.endpoint.space_info(self.space).await.is_ok();
        }
        live
    }
    async fn close(self) {
        close_broker_client(self.a).await;
        close_broker_client(self.b).await;
        self.world.broker.shutdown().await;
    }
}

/// Bob's controller accepted. Whatever reply is lost on the way, and also when his process ends
/// right after the broker took his answer, both are in the space when Alice reads `accepted`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_reply_costs_neither_side_the_space() {
    let _serial = FAILPOINTS.lock().await;
    let mut pair = pair(7201, ConsentDecision::Ask).await;
    let _ = pair.alice.endpoint.drive_introductions(&pair.a, None).await;
    let _ = pair.alice.endpoint.drive_introductions(&pair.a, None).await;
    pair.bob
        .endpoint
        .drive_introductions(&pair.b, None)
        .await
        .unwrap();
    let confirmation = sdk::confirm_airlock(&pair.bob, pair.space).await;
    pair.bob
        .endpoint
        .accept_from_airlock(pair.space, confirmation)
        .await
        .unwrap();
    failpoints::set(STEP, Action::Error);
    pair.bob
        .endpoint
        .drive_introductions(&pair.b, None)
        .await
        .unwrap_err();
    failpoints::remove(STEP);
    close_broker_client(pair.b).await;
    pair.bob.reopen(&pair.world.pki).await;
    pair.b = pair.world.client(&pair.bob).await;
    assert_eq!(pair.settle().await, IntroductionStatus::Accepted);
    assert_eq!(pair.live().await, [true, true]);
    pair.close().await;
}

/// The space's terms change, and nothing of that concerns the broker, which says nothing to anybody:
/// Bob still writes under the number the broker gives its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_other_person_still_writes_after_the_terms_of_the_space_changed() {
    let _serial = FAILPOINTS.lock().await;
    let pair = pair(7211, ConsentDecision::Ask).await;
    let _ = pair.settle().await;
    let confirmation = sdk::confirm_airlock(&pair.bob, pair.space).await;
    pair.bob
        .endpoint
        .accept_from_airlock(pair.space, confirmation)
        .await
        .unwrap();
    assert_eq!(pair.settle().await, IntroductionStatus::Accepted);
    // As every program does once it is attached: from here on both read and send.
    pair.a.flush();
    pair.b.flush();
    let (alice, bob) = (&pair.alice.endpoint, &pair.bob.endpoint);
    let changed = alice
        .publish_authority(pair.space, pair.alice.principal, Default::default())
        .await
        .unwrap();
    pair.a.wait_accepted(changed, WAIT).await.unwrap();
    let terms = alice.space_info(pair.space).await.unwrap();
    sdk::eventually(bob, || async {
        let held = bob.space_info(pair.space).await.unwrap();
        held.policy_generation == terms.policy_generation
    })
    .await;
    let written = bob
        .send_text(pair.space, terms.main_thread, "still here".into())
        .await
        .unwrap();
    pair.b.wait_accepted(written, WAIT).await.unwrap();
    pair.close().await;
}

/// Alice's Welcome arrived and Bob is done with it before she hears that it did.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_welcome_taken_before_its_reply_arrives_is_not_reported_as_refused() {
    let _serial = FAILPOINTS.lock().await;
    let pair = pair(7211, ConsentDecision::Ask).await;
    for _ in 0..2 {
        let _ = pair.alice.endpoint.drive_introductions(&pair.a, None).await;
    }
    pair.bob
        .endpoint
        .drive_introductions(&pair.b, None)
        .await
        .unwrap();
    sdk::accept_from_airlock(&pair.bob, pair.space).await;
    pair.bob
        .endpoint
        .drive_introductions(&pair.b, None)
        .await
        .unwrap();
    // Her passes until the Welcome is ready to go, each of which submits nothing.
    failpoints::set(STEP, Action::Error);
    let mut lost = false;
    for _ in 0..40 {
        lost |= pair
            .alice
            .endpoint
            .drive_introductions(&pair.a, None)
            .await
            .is_err_and(|error| matches!(error, rtk_sdk::SdkError::Failpoint(_)));
        if lost {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    failpoints::remove(STEP);
    assert!(lost, "the Welcome was submitted");
    sdk::eventually(&pair.bob.endpoint, || async {
        let _ = pair.bob.endpoint.drive_introductions(&pair.b, None).await;
        pair.live().await[1]
    })
    .await;
    assert_eq!(pair.settle().await, IntroductionStatus::Accepted);
    pair.close().await;
}

/// Bob accepts and goes away. Alice admits him while his consent stands, and he reads her Welcome
/// only after it lapsed: he is a member since her commit, and finds the space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_acceptance_holds_for_a_welcome_that_is_read_late() {
    let _serial = FAILPOINTS.lock().await;
    let away = DurationMs::from_mins(61);
    let start = SystemClock.now().as_millis() - away.as_millis();
    let clock = Arc::new(ManualClock::new(Timestamp::from_millis(start)));
    let pair = pair_on(clock.clone(), 7231, ConsentDecision::Ask).await;
    for _ in 0..2 {
        let _ = pair.alice.endpoint.drive_introductions(&pair.a, None).await;
    }
    let bob = &pair.bob.endpoint;
    bob.drive_introductions(&pair.b, None).await.unwrap();
    let confirmation = sdk::confirm_airlock(&pair.bob, pair.space).await;
    let accepted = bob.accept_from_airlock(pair.space, confirmation).await;
    accepted.unwrap();
    bob.drive_introductions(&pair.b, None).await.unwrap();
    sdk::eventually(&pair.alice.endpoint, || async {
        let _ = pair.alice.endpoint.drive_introductions(&pair.a, None).await;
        pair.status().await == IntroductionStatus::Accepted
    })
    .await;
    let sent = pair.alice.endpoint.sent_introductions().await.unwrap();
    assert!(
        sent.iter()
            .any(|s| s.space == pair.space && s.direct && !s.unheard.is_empty())
    );
    clock.advance(away);
    sdk::eventually(bob, || async {
        let _ = bob.drive_introductions(&pair.b, None).await;
        pair.live().await == [true, true]
    })
    .await;
    pair.close().await;
}

/// What the manifest declines ends at the broker too: it gives up its place there, and leaves
/// no row behind once the broker forgets it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_declined_introduction_gives_up_its_place() {
    let _serial = FAILPOINTS.lock().await;
    let window = DurationMs::from_days(15);
    let start = SystemClock.now().as_millis() - window.as_millis();
    let clock = Arc::new(ManualClock::new(Timestamp::from_millis(start)));
    let pair = pair_on(clock.clone(), 7221, ConsentDecision::Deny).await;
    assert!(matches!(pair.settle().await, IntroductionStatus::Ended(_)));
    assert_eq!(pair.live().await, [false, false]);
    let listed: rtk_broker::wire::Introductions = pair
        .b
        .request(&rtk_broker::wire::IntroductionList {}, WAIT)
        .await
        .unwrap();
    let read = rtk_broker::wire::IntroductionRead {
        recipient: pair.bob.principal,
        id: listed.introductions[0].id,
    };
    let held: rtk_broker::wire::IntroductionContent = pair.b.request(&read, WAIT).await.unwrap();
    assert!(held.ended && held.introduction.is_none());
    let rows = |db: &std::path::Path| -> i64 {
        rusqlite::Connection::open(db)
            .unwrap()
            .query_row(
                "SELECT count(*) FROM sdk_records WHERE kind = 'introduction-received'",
                [],
                |row| row.get(0),
            )
            .unwrap()
    };
    assert_eq!(rows(&pair.bob.db), 1);
    clock.advance(window);
    sdk::eventually(&pair.bob.endpoint, || async {
        let _ = pair.bob.endpoint.drive_introductions(&pair.b, None).await;
        rows(&pair.bob.db) == 0
    })
    .await;
    pair.close().await;
}
