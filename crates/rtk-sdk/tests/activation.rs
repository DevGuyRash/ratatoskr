//! Wakes handed to an agent run (§10.1, §11.5, §11.7, §17.1): one run takes every wake that is
//! due, a run that failed is a failed handling attempt, a run that never started costs nothing,
//! and neither a crash nor a second launcher loses a wake or runs one twice. The sender learns
//! which tier delivered.

mod common;
#[path = "common/retry.rs"]
mod retry;

use std::collections::BTreeSet;
use std::sync::Arc;

use common::{Member, Pki, WAIT, eventually, introduce, join};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    AndonControl, Audience, ConsentAction, ConsentDecision, ConsentRule, ConsentScope,
    ConsentSubject, HeaderBurnClass, Issuer, Payload, PrincipalKind, Receipt, ReceiptKind,
    ReceiptSubject, Signed, TextPayload,
};
use rtk_sdk::{
    ActivationEnd, AndonScope, BrokerClient, Compose, InboxState, RequestSpec, SpaceKind,
};
use rtk_types::{
    BurnClass, BurnTrigger, DurationMs, HasOutcome, MessageRef, Outcome, RequestId, SpaceId,
    ThreadId, WakeLevel, WakeTier,
};

struct Pair {
    pki: Pki,
    clock: ManualClock,
    broker: common::SqliteBroker,
    alice: Member,
    bob: Member,
    a: BrokerClient,
    b: BrokerClient,
    space: SpaceId,
    thread: ThreadId,
}

impl Pair {
    async fn new(seed: u64) -> Self {
        Self::with_joins(seed, true).await
    }

    async fn with_joins(seed: u64, joins: bool) -> Self {
        let clock = ManualClock::new(SystemClock.now());
        let pki = Pki::new(Arc::new(clock.clone()));
        let broker = pki.sqlite_broker();
        broker.forward_receipts();
        if joins {
            broker.offer_joins();
        }
        let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
        introduce(&alice, &bob).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        let space = alice
            .endpoint
            .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
            .await
            .unwrap();
        join(&pki, &alice, &a, &bob, space).await;
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        Pair {
            pki,
            clock,
            broker,
            alice,
            bob,
            a,
            b,
            space,
            thread,
        }
    }

    fn text(&self, text: &str, wake: WakeLevel) -> Compose {
        let mut compose = Compose::new(
            self.space,
            self.thread,
            Payload::Text(TextPayload {
                text: text.into(),
                supersedes: None,
            }),
        );
        compose.wake = wake;
        if wake != WakeLevel::None {
            compose.wake_targets = BTreeSet::from([self.bob.principal]);
        }
        compose
    }

    async fn sends(&self, compose: Compose) -> MessageRef {
        let id = self.alice.endpoint.send(compose).await.unwrap();
        self.a.wait_accepted(id, WAIT).await.unwrap();
        let message = self.alice.endpoint.sent_ref(id).await.unwrap();
        self.held(message).await;
        message
    }

    async fn held(&self, message: MessageRef) {
        eventually(&self.bob.endpoint, || async {
            self.bob
                .endpoint
                .inbox_entry(message)
                .await
                .unwrap()
                .is_some()
        })
        .await;
    }

    async fn wakes(&self, text: &str) -> MessageRef {
        self.sends(self.text(text, WakeLevel::Normal)).await
    }

    /// Alice asks Bob to do something, with a wake.
    async fn asks(&self) -> (RequestId, MessageRef) {
        self.asks_under(None).await
    }

    async fn asks_under(&self, parent: Option<RequestId>) -> (RequestId, MessageRef) {
        let alice = &self.alice.endpoint;
        let capability = alice
            .grant_capability(
                self.space,
                alice.device_key(),
                [rtk_policy::Right::new("send").unwrap()].into(),
                DurationMs::from_hours(2),
            )
            .await
            .unwrap();
        let (outbox, request) = alice
            .request(RequestSpec {
                space: self.space,
                thread: self.thread,
                op: "send".into(),
                args: Vec::new(),
                capability,
                deadline: self.pki.now().saturating_add(DurationMs::from_hours(2)),
                parent,
                audience: Audience::ThreadSubscribers,
                wake: WakeLevel::Normal,
                wake_targets: [self.bob.principal].into(),
            })
            .await
            .unwrap();
        self.a.wait_accepted(outbox, WAIT).await.unwrap();
        let message = alice.request_trace_message(request).await.unwrap();
        (request, message)
    }

    /// Bob's process stops and starts again on the same store.
    async fn restart(mut self) -> Self {
        self.b.close().await;
        self.bob.reopen(&self.pki).await;
        self.b = BrokerClient::start(self.bob.endpoint.clone(), self.broker.connector());
        self.b.connected(WAIT).await.unwrap();
        self
    }

    async fn state(&self, message: MessageRef) -> InboxState {
        self.bob
            .endpoint
            .inbox_entry(message)
            .await
            .unwrap()
            .unwrap()
            .state
    }

    /// The dispatches of `message` Alice has been told about, with the tier each names.
    /// Wait until the sender has been told exactly `expected` about dispatches of `message`.
    async fn tells(&self, message: MessageRef, expected: &[(ReceiptKind, WakeTier)]) {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let told = self.told(message).await;
            if told == expected {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "told {told:?}, all receipts {:?}, issued {:?}",
                self.alice.endpoint.receipts(message).await.unwrap(),
                self.bob.endpoint.receipts(message).await.unwrap(),
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    async fn told(&self, message: MessageRef) -> Vec<(ReceiptKind, WakeTier)> {
        self.b.flush();
        self.alice
            .endpoint
            .receipts(message)
            .await
            .unwrap()
            .iter()
            .filter_map(|receipt| Some((receipt.kind(), receipt.tier()?)))
            .collect()
    }

    async fn close(self) {
        self.a.close().await;
        self.b.close().await;
    }
}

fn messages(wakes: &[rtk_sdk::WokenMessage]) -> Vec<MessageRef> {
    wakes.iter().map(|wake| wake.message).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_omitted_request_accounts_for_its_constraints() {
    let t = Pair::new(9961).await;
    let (request, message) = t.asks().await;
    t.held(message).await;
    let id = t
        .alice
        .endpoint
        .add_request_constraints(
            t.space,
            request,
            [rtk_policy::Constraint::NoExternalEffects].into(),
        )
        .await
        .unwrap();
    t.a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&t.bob.endpoint, || async {
        t.bob
            .endpoint
            .inherited_constraints(t.space, request)
            .await
            .unwrap()
            .as_set()
            .contains(&rtk_policy::Constraint::NoExternalEffects)
    })
    .await;
    let page = t.bob.endpoint.open_request_page(0).await.unwrap();
    assert!(page.items.is_empty());
    assert_eq!(
        (page.omitted, page.omitted_constraints, page.unreadable),
        (1, 1, 0)
    );
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slot_pressure_leaves_a_request_pending_and_never_reports_quiet_mail() {
    let t = Pair::new(9500).await;
    let quiet = t.sends(t.text("quiet", WakeLevel::None)).await;
    let (request, message) = t.asks().await;
    t.held(message).await;
    let bob = &t.bob.endpoint;
    let alice = &t.alice.endpoint;
    bob.report_activation_overload().await.unwrap();
    eventually(alice, || async {
        alice.activation_overload(message).await.unwrap().is_some()
    })
    .await;
    assert_eq!(alice.activation_overload(quiet).await.unwrap(), None);
    let pending = alice
        .request_snapshot(t.space, request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.outcome, Some(Outcome::DurablyQueued));
    assert!(!pending.accepted);
    assert_eq!(pending.result, None);
    assert_eq!(t.state(message).await, InboxState::Pending);
    let (run, wakes) = bob.prepare_activation(16).await.unwrap().unwrap();
    assert_eq!(messages(&wakes), vec![message]);
    bob.finish_activation(run, ActivationEnd::NotStarted)
        .await
        .unwrap();
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_run_takes_every_due_wake_and_the_sender_learns_the_tier() {
    let t = Pair::new(9100).await;
    let mut sent = Vec::new();
    for index in 0..3 {
        sent.push(t.wakes(&format!("wake {index}")).await);
    }
    let quiet = t.sends(t.text("no wake", WakeLevel::None)).await;

    let bob = &t.bob.endpoint;
    let (run, wakes) = bob.prepare_activation(16).await.unwrap().unwrap();
    assert_eq!(messages(&wakes), sent, "N wakes make one run");
    assert_eq!(t.state(quiet).await, InboxState::InboxOnly);
    // One agent has one run: a second launcher takes nothing.
    let late = t.wakes("while it runs").await;
    assert_eq!(
        bob.prepare_activation(16).await.unwrap_err().outcome(),
        Outcome::CasConflict
    );

    // Nothing is reported before the launch is authorized.
    assert!(t.told(sent[0]).await.is_empty());
    // The briefing had no room for the third wake.
    let unread = bob.unread(16).await.unwrap();
    assert_eq!(unread.messages.len(), 2, "the run's own wakes are its own");
    bob.start_activation(run, vec![sent[0], sent[1], quiet])
        .await
        .unwrap();
    assert_eq!(
        bob.start_activation(run, Vec::new())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict,
        "one authorization launches once"
    );
    // A hook that fires inside the run is not given what the run already has.
    let unread = bob.unread(16).await.unwrap();
    assert_eq!(unread.messages.len(), 1);
    assert_eq!(unread.messages[0].entry.message, late);
    bob.finish_activation(run, ActivationEnd::Completed)
        .await
        .unwrap();
    assert_eq!(
        bob.finish_activation(run, ActivationEnd::NotStarted)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotFound,
        "a run ends once"
    );
    t.tells(
        sent[0],
        &[
            (ReceiptKind::DispatchAttempted, WakeTier::D),
            (ReceiptKind::InjectedIntoContext, WakeTier::D),
        ],
    )
    .await;
    // What the briefing showed besides the wakes was injected, not dispatched.
    t.tells(quiet, &[(ReceiptKind::InjectedIntoContext, WakeTier::D)])
        .await;

    // The wake the briefing could not show was dispatched and not injected.
    t.tells(sent[2], &[(ReceiptKind::DispatchAttempted, WakeTier::D)])
        .await;

    // Shown once: what was not shown is still new. Acknowledging removes a message for good.
    let unread = bob.unread(16).await.unwrap();
    assert_eq!(
        unread
            .messages
            .iter()
            .map(|unread| unread.entry.message)
            .collect::<Vec<_>>(),
        [sent[2], late]
    );
    assert_eq!(unread.presented, 3);
    bob.acknowledge(sent[0]).await.unwrap();
    assert_eq!(bob.unread(16).await.unwrap().presented, 2);

    // The late wake was not lost to the run that was open when it arrived.
    let (_, wakes) = bob.prepare_activation(16).await.unwrap().unwrap();
    assert_eq!(messages(&wakes), [late]);
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failing_agent_is_retried_with_backoff_and_then_quarantined() {
    let t = Pair::new(9110).await;
    const POISON_AFTER: u32 = 3;
    retry::set_retry_policy(
        &t.bob,
        rtk_delivery::RetryPolicy::webhook(4, POISON_AFTER).unwrap(),
    );
    let message = t.wakes("work").await;
    let bob = &t.bob.endpoint;
    t.broker.refuse_two_denials(message);
    for failed in 1..=POISON_AFTER {
        let (run, wakes) = bob.prepare_activation(16).await.unwrap().unwrap();
        assert_eq!(messages(&wakes), [message], "attempt {failed}");
        bob.start_activation(run, Vec::new()).await.unwrap();
        bob.finish_activation(run, ActivationEnd::Failed(Outcome::Failed))
            .await
            .unwrap();
        if failed < POISON_AFTER {
            assert_eq!(t.state(message).await, InboxState::Pending);
            t.clock.advance(DurationMs::from_secs(5 << (failed - 1)));
        }
    }
    assert_eq!(t.state(message).await, InboxState::Held(Outcome::Failed));
    // Past every retry, and within the hour for which authority stays fresh.
    t.clock.advance(DurationMs::from_mins(30));
    assert!(bob.prepare_activation(16).await.unwrap().is_none());
    // The sender is told, although the broker was busy at first; the message is still there to read.
    t.b.flush();
    eventually(&t.alice.endpoint, || async {
        t.alice.endpoint.denial(message).await.unwrap() == Some(Outcome::Failed)
    })
    .await;
    assert_eq!(t.broker.denials_refused(message), 2);
    assert_eq!(bob.unread(16).await.unwrap().messages.len(), 1);
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_that_never_started_costs_its_wake_nothing() {
    let mut t = Pair::new(9120).await;
    // One failure would quarantine: a counted attempt could not hide.
    retry::set_retry_policy(&t.bob, rtk_delivery::RetryPolicy::webhook(1, 1).unwrap());
    let message = t.wakes("work").await;
    // The same process gives the wake back and takes it again; it is not a replay to itself.
    let (run, _) = t
        .bob
        .endpoint
        .prepare_activation(16)
        .await
        .unwrap()
        .unwrap();
    t.bob
        .endpoint
        .finish_activation(run, ActivationEnd::NotStarted)
        .await
        .unwrap();
    let (run, wakes) = t
        .bob
        .endpoint
        .prepare_activation(16)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(messages(&wakes), [message]);

    // A crash between taking the wake and launching: the run is found again and given back.
    t = t.restart().await;
    let open = t.bob.endpoint.open_activation().await.unwrap().unwrap();
    assert_eq!((open.id, open.started), (run, false));
    assert_eq!(open.messages, [message]);
    t.bob
        .endpoint
        .finish_activation(run, ActivationEnd::NotStarted)
        .await
        .unwrap();
    let (_, wakes) = t
        .bob
        .endpoint
        .prepare_activation(16)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(messages(&wakes), [message]);
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_handled_by_a_run_is_settled_by_that_run_alone_after_a_restart() {
    let mut t = Pair::new(9130).await;
    let (request, message) = t.asks().await;
    t.held(message).await;
    let open = t.bob.endpoint.open_requests(16).await.unwrap();
    assert_eq!(
        t.bob.endpoint.open_request_page(0).await.unwrap().omitted,
        1
    );
    assert_eq!(open.len(), 1);
    assert_eq!((open[0].request, open[0].op.as_str()), (request, "send"));

    let (run, wakes) = t
        .bob
        .endpoint
        .prepare_activation(16)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(messages(&wakes), [message]);
    t.bob
        .endpoint
        .start_activation(run, Vec::new())
        .await
        .unwrap();
    // The daemon dies while the agent runs. Startup leaves the request to the run's end, so
    // the interruption is one failed attempt and not two.
    t = t.restart().await;
    let row = async |t: &Pair| {
        t.bob
            .endpoint
            .request_delivery(t.space, request)
            .await
            .unwrap()
            .unwrap()
    };
    assert_eq!(row(&t).await.failed_attempts(), 0);
    t.bob
        .endpoint
        .finish_activation(run, ActivationEnd::Failed(Outcome::Failed))
        .await
        .unwrap();
    let failed = row(&t).await;
    assert_eq!(failed.failed_attempts(), 1);
    assert_eq!(failed.state(), rtk_delivery::DeliveryState::RetryPending);
    assert_eq!(t.state(message).await, InboxState::Pending);

    t.clock.advance(DurationMs::from_secs(5));
    let (run, wakes) = t
        .bob
        .endpoint
        .prepare_activation(16)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(messages(&wakes), [message]);
    t.bob
        .endpoint
        .start_activation(run, Vec::new())
        .await
        .unwrap();
    t.bob
        .endpoint
        .finish_activation(run, ActivationEnd::Completed)
        .await
        .unwrap();
    assert_eq!(row(&t).await.state(), rtk_delivery::DeliveryState::Handled);
    t.close().await;
}

/// PRD §8.4: a wake spends no view, so none is lost to a run that fails or a briefing without
/// room. The agent takes the view itself, and one it took is given to nobody else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_view_once_wake_leaves_the_view_to_the_agent() {
    let t = Pair::new(9140).await;
    let bob = &t.bob.endpoint;
    let once = |text: &str| {
        let mut compose = t.text(text, WakeLevel::Normal);
        compose.burn = Some(HeaderBurnClass {
            triggers: BurnClass::new([BurnTrigger::ViewOnce]),
            hide_until_floor: false,
        });
        compose
    };
    let message = t.sends(once("once")).await;
    let failed = ActivationEnd::Failed(Outcome::Failed);

    // The first agent fails before it looked. The next one can still read all of it.
    let (run, wakes) = bob.prepare_activation(16).await.unwrap().unwrap();
    assert_eq!(messages(&wakes), [message]);
    assert!(wakes[0].limited_views);
    bob.start_activation(run, Vec::new()).await.unwrap();
    bob.finish_activation(run, failed.clone()).await.unwrap();
    assert_eq!(t.state(message).await, InboxState::Pending);
    t.clock.advance(DurationMs::from_secs(6));
    let (run, wakes) = bob.prepare_activation(16).await.unwrap().unwrap();
    assert_eq!(messages(&wakes), [message]);
    bob.start_activation(run, Vec::new()).await.unwrap();
    let view = bob.take_view(message).await.unwrap();
    assert_eq!(view.text.as_deref(), Some("once"));

    // It took the view and failed: nobody is shown the message again, and its sender is told.
    bob.finish_activation(run, failed).await.unwrap();
    assert_eq!(t.state(message).await, InboxState::ViewConsumedUnconfirmed);
    assert_eq!(
        bob.history_entry(message).await.unwrap().unwrap().status,
        rtk_sdk::HistoryStatus::Burned
    );
    t.clock.advance(DurationMs::from_mins(30));
    assert!(bob.prepare_activation(16).await.unwrap().is_none());
    assert!(bob.unread(16).await.unwrap().messages.is_empty());
    t.b.flush();
    eventually(&t.alice.endpoint, || async {
        t.alice.endpoint.denial(message).await.unwrap() == Some(Outcome::ViewConsumedUnconfirmed)
    })
    .await;

    // A hook names it once. Told of it, the agent is not woken for it again.
    let named = t.sends(once("again")).await;
    assert_eq!(messages(&bob.take_wakes(16).await.unwrap()), [named]);
    bob.presented(vec![], vec![named], WakeTier::B)
        .await
        .unwrap();
    t.clock.advance(DurationMs::from_secs(61));
    assert!(bob.take_wakes(16).await.unwrap().is_empty());
    assert!(t.told(named).await.is_empty(), "nothing was read yet");
    let view = bob.take_view(named).await.unwrap();
    assert_eq!(view.text.as_deref(), Some("again"));
    t.close().await;
}

/// PRD §8.4–5: a lost attempt spends exactly one view. On the last one the
/// sender still learns of the loss, but no opening remains for a new report.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_erases_only_the_last_view_and_its_report_opening() {
    let t = Pair::new(9144).await;
    let alice = &t.alice.endpoint;
    let recipient = alice
        .accept_reports(
            false,
            DurationMs::from_mins(30),
            t.pki.now().saturating_add(DurationMs::from_hours(1)),
            "no onward disclosure".into(),
        )
        .await
        .unwrap();
    let declaration = alice
        .declare_reporting(rtk_sdk::ReportingPolicy {
            space: t.space,
            recipient: Some(recipient),
        })
        .await
        .unwrap();
    t.a.wait_accepted(declaration, WAIT).await.unwrap();
    let mut compose = t.text("two attempts", WakeLevel::None);
    compose.burn = Some(HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::AfterNReads { n: 2 }]),
        hide_until_floor: false,
    });
    let message = t.sends(compose).await;
    let has_opening = |member: &Member| -> bool {
        let key = [
            message.space.as_bytes().as_slice(),
            &message.seq.0.to_be_bytes(),
        ]
        .concat();
        rusqlite::Connection::open(&member.db)
            .unwrap()
            .query_row(
                "SELECT secret IS NOT NULL FROM sdk_records WHERE kind='message' AND key=?1",
                [key],
                |row| row.get(0),
            )
            .unwrap()
    };
    t.bob.endpoint.take_view(message).await.unwrap();
    let t = t.restart().await;
    assert!(has_opening(&t.bob));
    assert_eq!(
        t.bob.endpoint.preservable(message).await.unwrap(),
        Some(t.alice.principal)
    );
    t.b.flush();
    eventually(&t.alice.endpoint, || async {
        t.alice.endpoint.denial(message).await.unwrap() == Some(Outcome::ViewConsumedUnconfirmed)
    })
    .await;
    // A second attempt must sign a distinct receipt, even on the manual clock.
    t.clock.advance(DurationMs::from_secs(1));
    let last = t.bob.endpoint.take_view(message).await.unwrap();
    assert_eq!(last.text.as_deref(), Some("two attempts"));
    let t = t.restart().await;
    let bob = &t.bob.endpoint;
    assert_eq!(t.state(message).await, InboxState::ViewConsumedUnconfirmed);
    assert_eq!(
        bob.dispatch(message).await.unwrap_err().outcome(),
        Outcome::ViewConsumedUnconfirmed
    );
    assert_eq!(
        (bob.preservable(message).await.unwrap(), has_opening(&t.bob)),
        (None, false)
    );
    assert_eq!(
        bob.history_entry(message).await.unwrap().unwrap().status,
        rtk_sdk::HistoryStatus::Burned
    );
    assert!(has_opening(&t.alice));
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_operators_ceiling_turns_a_wake_into_an_inbox_entry() {
    let t = Pair::new(9150).await;
    let bob = &t.bob.endpoint;
    bob.set_wake_ceiling(WakeLevel::None);
    let refused = t.wakes("not now").await;
    assert!(bob.prepare_activation(16).await.unwrap().is_none());
    assert_eq!(t.state(refused).await, InboxState::InboxOnly);

    // It lowers a wake and never raises one.
    bob.set_wake_ceiling(WakeLevel::Interrupt);
    let quiet = t.sends(t.text("quiet", WakeLevel::None)).await;
    let wake = t.wakes("now").await;
    let wakes = bob.take_wakes(16).await.unwrap();
    assert_eq!(messages(&wakes), [wake]);
    assert_eq!(wakes[0].evidence.level(), WakeLevel::Normal);
    assert_eq!(t.state(quiet).await, InboxState::InboxOnly);
    bob.presented(vec![wake], vec![], WakeTier::B)
        .await
        .unwrap();
    t.tells(
        wake,
        &[
            (ReceiptKind::DispatchAttempted, WakeTier::B),
            (ReceiptKind::InjectedIntoContext, WakeTier::B),
        ],
    )
    .await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wake_a_hook_took_and_never_delivered_is_due_again() {
    let t = Pair::new(9170).await;
    let bob = &t.bob.endpoint;
    let (lost, shown) = (t.wakes("lost").await, t.wakes("shown").await);
    assert_eq!(messages(&bob.take_wakes(16).await.unwrap()), [lost, shown]);
    bob.presented(vec![shown], vec![], WakeTier::B)
        .await
        .unwrap();
    // The hook may still be on its way to the harness.
    assert!(bob.prepare_activation(16).await.unwrap().is_none());
    t.clock.advance(DurationMs::from_secs(61));
    assert!(bob.dispatch_waiting().await.unwrap());
    let (_, wakes) = bob.prepare_activation(16).await.unwrap().unwrap();
    assert_eq!(messages(&wakes), [lost]);
    t.close().await;
}

/// An explicit cursor read must apply the joined delivery and its signed wake (§11.5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_through_applies_a_joined_wake_before_the_page_end() {
    let mut t = Pair::new(9185).await;
    let bob = &t.bob.endpoint;
    let first = t.wakes("first").await;
    assert_eq!(messages(&bob.take_wakes(16).await.unwrap()), [first]);

    // No live subscription or automatic resume can deliver the second message.
    t.b.close().await;
    t.b = BrokerClient::start_bootstrap(bob.clone(), t.broker.connector());
    t.b.connected(WAIT).await.unwrap();
    t.broker.join_wakes(1);
    let id = t
        .alice
        .endpoint
        .send(t.text("joined", WakeLevel::Normal))
        .await
        .unwrap();
    t.a.wait_accepted(id, WAIT).await.unwrap();
    let joined = t.alice.endpoint.sent_ref(id).await.unwrap();
    assert!(bob.inbox_entry(joined).await.unwrap().is_none());

    t.b.read_through(t.space, WAIT).await.unwrap();
    assert!(bob.inbox_entry(joined).await.unwrap().is_some());
    assert_eq!(messages(&bob.take_wakes(16).await.unwrap()), [joined]);
    t.close().await;
}

/// PRD §11.5: messages within the wake window make one wake with one briefing. One that comes
/// after the agent took that wake is in no briefing yet, so it is due itself, once for all of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wake_that_joined_one_the_agent_already_took_is_due_itself() {
    let t = Pair::new(9180).await;
    let bob = &t.bob.endpoint;
    let first = t.wakes("first").await;
    t.broker.join_wakes(1);
    let along = t.wakes("in the same briefing").await;
    let (run, wakes) = bob.prepare_activation(16).await.unwrap().unwrap();
    assert_eq!(messages(&wakes), [first], "one wake for both");
    assert_eq!(t.state(along).await, InboxState::InboxOnly);
    let unread = bob.unread(16).await.unwrap().messages;
    assert_eq!(
        unread.iter().map(|m| m.entry.message).collect::<Vec<_>>(),
        [along],
        "its briefing lists the other"
    );

    t.clock.advance(DurationMs::from_secs(3));
    t.broker.join_wakes(2);
    let (late, later) = (t.wakes("late").await, t.wakes("later").await);
    bob.start_activation(run, vec![first, along]).await.unwrap();
    bob.finish_activation(run, ActivationEnd::Completed)
        .await
        .unwrap();
    let wakes = bob.take_wakes(16).await.unwrap();
    assert_eq!(messages(&wakes), [late], "one more wake for both");
    assert_eq!(wakes[0].evidence.level(), WakeLevel::Normal);
    assert_eq!(t.state(later).await, InboxState::InboxOnly);
    assert!(bob.take_wakes(16).await.unwrap().is_empty());
    // It is a wake like any other: what the hook never delivered is due again.
    t.clock.advance(DurationMs::from_secs(61));
    assert_eq!(messages(&bob.take_wakes(16).await.unwrap()), [late]);
    bob.presented(vec![late, later], vec![], WakeTier::B)
        .await
        .unwrap();
    assert!(bob.take_wakes(16).await.unwrap().is_empty());
    t.close().await;
}

/// PRD §11.5: a briefing assembled after a wake was taken may already show a message that came
/// meanwhile. The agent is not started or held up for it once more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_wake_a_briefing_already_showed_starts_nothing() {
    let t = Pair::new(9200).await;
    let bob = &t.bob.endpoint;
    let first = t.wakes("first").await;
    assert_eq!(messages(&bob.take_wakes(16).await.unwrap()), [first]);
    t.broker.join_wakes(1);
    let along = t.wakes("came before the briefing").await;
    bob.presented(vec![first, along], vec![], WakeTier::B)
        .await
        .unwrap();
    assert!(bob.take_wakes(16).await.unwrap().is_empty());
    assert_eq!(t.state(along).await, InboxState::InboxOnly);

    // The same for a run, which has shown nothing for certain until it ends.
    t.clock.advance(DurationMs::from_secs(3));
    let next = t.wakes("next").await;
    let (run, wakes) = bob.prepare_activation(16).await.unwrap().unwrap();
    assert_eq!(messages(&wakes), [next]);
    t.broker.join_wakes(1);
    let along = t.wakes("came before the run").await;
    bob.start_activation(run, vec![next, along]).await.unwrap();
    assert!(bob.take_wakes(16).await.unwrap().is_empty());
    bob.finish_activation(run, ActivationEnd::Completed)
        .await
        .unwrap();
    assert!(bob.prepare_activation(16).await.unwrap().is_none());
    t.close().await;
}

/// The briefing of a wake says nothing of a space that is paused (PRD §14.5), so a joined wake
/// waiting there is still due when the pause ends, whatever the agent was woken for meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_wake_outlasts_a_pause_of_its_space() {
    let t = Pair::new(9210).await;
    let (alice, bob) = (&t.alice.endpoint, &t.bob.endpoint);
    let other = alice
        .create_space(t.pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&t.pki, &t.alice, &t.a, &t.bob, other).await;
    let first = t.wakes("first").await;
    assert_eq!(messages(&bob.take_wakes(16).await.unwrap()), [first]);
    t.broker.join_wakes(1);
    let waits = t.wakes("waits").await;
    let pause = async |raised: bool| {
        let (scope, control) = (AndonScope::Space, AndonControl::PauseDispatch);
        let id = alice.andon(t.space, scope, control, raised).await.unwrap();
        t.a.wait_accepted(id, WAIT).await.unwrap();
        eventually(bob, || async {
            bob.andons(t.space).await.unwrap().is_empty() != raised
        })
        .await;
    };
    pause(true).await;
    let mut elsewhere = t.text("elsewhere", WakeLevel::Normal);
    elsewhere.space = other;
    elsewhere.thread = alice.space_info(other).await.unwrap().main_thread;
    let elsewhere = t.sends(elsewhere).await;
    assert_eq!(messages(&bob.take_wakes(16).await.unwrap()), [elsewhere]);
    assert_eq!(t.state(waits).await, InboxState::Pending);
    pause(false).await;
    assert_eq!(messages(&bob.take_wakes(16).await.unwrap()), [waits]);
    t.close().await;
}

/// The broker does not know that a message will be refused here, and joins later wakes to its
/// grant all the same. What joined it is due (PRD §11.5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wake_that_joined_a_refused_message_is_due() {
    let t = Pair::new(9220).await;
    let bob = &t.bob.endpoint;
    let refuse = ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Dispatch,
        ConsentDecision::Deny,
        None,
        ConsentScope::Global,
        None,
        false,
        None,
        None,
    )
    .unwrap();
    let keep = [
        ConsentAction::Contact,
        ConsentAction::Admission,
        ConsentAction::Dispatch,
        ConsentAction::Wake,
    ];
    t.bob.narrow_consent(&t.pki, vec![refuse], &keep).await;
    let (_, refused) = t.asks().await;
    t.broker.join_wakes(1);
    let joined = t.wakes("joined").await;
    assert!(bob.inbox_entry(refused).await.unwrap().is_none());
    assert_eq!(messages(&bob.take_wakes(16).await.unwrap()), [joined]);
    t.close().await;
}

/// An organization limits how its agents are woken, whatever a controller allowed (PRD §12.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_operators_ceiling_holds_for_every_wake() {
    let t = Pair::new(9196).await;
    let bob = &t.bob.endpoint;
    let first = t.wakes("first").await;
    assert_eq!(messages(&bob.take_wakes(16).await.unwrap()), [first]);
    let mut policy = bob.agent_policy().await.unwrap().unwrap_or_default();
    policy.wake_ceiling = Some(WakeLevel::None);
    bob.set_agent_policy(policy).await.unwrap();
    let after = t.wakes("after").await;
    assert!(bob.take_wakes(16).await.unwrap().is_empty());
    assert_eq!(t.state(after).await, InboxState::InboxOnly);
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stored_join_cannot_start_a_wake_after_withdrawal() {
    let t = Pair::new(9194).await;
    let bob = &t.bob.endpoint;
    let first = t.wakes("first").await;
    assert_eq!(messages(&bob.take_wakes(16).await.unwrap()), [first]);
    t.broker.join_wakes(1);
    let along = t.wakes("joined").await;
    bob.withdraw_capability(
        Signed::sign(
            rtk_policy::CapabilityWithdrawal {
                capability: "wake.join".parse().unwrap(),
                withdrawn_at: t.pki.now(),
                reason: "stop joining".into(),
            },
            &t.pki.release,
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(bob.take_wakes(16).await.unwrap().is_empty());
    assert!(bob.inbox_entry(along).await.unwrap().is_some());
    t.close().await;
}

/// Even at the same instant a refusal is not a join (§11.2, §11.5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_wake_joins_none() {
    for joins in [false, true] {
        let t = Pair::with_joins(9190, joins).await;
        let bob = &t.bob.endpoint;
        let first = t.wakes("first").await;
        assert_eq!(messages(&bob.take_wakes(16).await.unwrap()), [first]);
        t.broker.grant_no_wake(1);
        let after = t.wakes("after").await;
        assert!(bob.take_wakes(16).await.unwrap().is_empty());
        assert_eq!(t.state(after).await, InboxState::InboxOnly);
        t.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn followed_registers_follow_the_threads_the_agent_follows() {
    let t = Pair::new(9160).await;
    let other = t
        .alice
        .endpoint
        .create_thread(t.space, "side".into())
        .await
        .unwrap();
    for (thread, name, value) in [
        (t.thread, "plan", b"one".to_vec()),
        (t.thread, "plan", b"two".to_vec()),
        (other, "side-plan", b"elsewhere".to_vec()),
    ] {
        let id = t
            .alice
            .endpoint
            .write_register(t.space, thread, name.into(), value, None)
            .await
            .unwrap();
        t.a.wait_accepted(id, WAIT).await.unwrap();
    }
    let bob = &t.bob.endpoint;
    let values = async || {
        bob.followed_registers(16)
            .await
            .unwrap()
            .into_iter()
            .map(|register| (register.register, register.value))
            .collect::<Vec<_>>()
    };
    let both = [
        ("plan".to_owned(), b"two".to_vec()),
        ("side-plan".to_owned(), b"elsewhere".to_vec()),
    ];
    eventually(bob, || async { values().await == both }).await;
    assert_eq!(bob.followed_register_page(1).await.unwrap().1, 1);
    bob.set_subscription(t.space, other, false).await.unwrap();
    assert_eq!(values().await, both[..1]);
    t.close().await;
}

/// Bob was removed. What he signed of a message from before that still counts (§9.2). Of one that
/// was sent after it nothing does, although the signature is his and the server passes it on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_former_member_answers_only_for_what_was_sent_before_it_left() {
    let mut t = Pair::new(9190).await;
    let alice = &t.alice.endpoint;
    t.space = alice
        .create_space(t.pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    t.thread = alice.space_info(t.space).await.unwrap().main_thread;
    let early = alice.send(t.text("early", WakeLevel::None)).await.unwrap();
    t.a.wait_accepted(early, WAIT).await.unwrap();
    let early = alice.sent_ref(early).await.unwrap();
    join(&t.pki, &t.alice, &t.a, &t.bob, t.space).await;
    let before = t.sends(t.text("before", WakeLevel::None)).await;
    let removal = alice.remove_device(t.space, t.bob.device).await.unwrap();
    t.a.wait_accepted(removal, WAIT).await.unwrap();
    // A second admission must neither erase the first interval nor cover the gap.
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.space_info(t.space).await.unwrap().state == rtk_sdk::SpaceState::Removed
    })
    .await;
    // Drop the old test-broker subscription before the gap and fresh Welcome.
    t.b.close().await;
    t.b = BrokerClient::start(t.bob.endpoint.clone(), t.broker.connector());
    t.b.connected(WAIT).await.unwrap();
    t.clock.advance(DurationMs::from_secs(1));
    let after = alice.send(t.text("after", WakeLevel::None)).await.unwrap();
    t.a.wait_accepted(after, WAIT).await.unwrap();
    let after = alice.sent_ref(after).await.unwrap();

    join(&t.pki, &t.alice, &t.a, &t.bob, t.space).await;
    let again = t.sends(t.text("again", WakeLevel::None)).await;
    let removal = alice.remove_device(t.space, t.bob.device).await.unwrap();
    t.a.wait_accepted(removal, WAIT).await.unwrap();

    let key = rtk_crypto::KeyStore::signing_key(&*t.bob.keystore, rtk_sdk::DEVICE_KEY);
    let key = key.unwrap().unwrap();
    let signed = |message| {
        let receipt = Receipt::new(
            ReceiptKind::AcknowledgedByEndpoint,
            ReceiptSubject::Message(message),
            Issuer::Device(t.bob.device),
            t.clock.now(),
        );
        Signed::sign(receipt.unwrap(), &key).unwrap()
    };
    // Send the valid one last so its arrival proves that both refusals were processed.
    let receipts = vec![signed(early), signed(after), signed(again), signed(before)];
    t.broker.hand_receipts(t.alice.device, receipts).await;
    let acknowledged = async |message| {
        let receipts = alice.receipts(message).await.unwrap();
        receipts
            .iter()
            .any(|receipt| receipt.kind() == ReceiptKind::AcknowledgedByEndpoint)
    };
    eventually(alice, || async { acknowledged(before).await }).await;
    assert!(!acknowledged(after).await);
    assert!(!acknowledged(early).await);
    assert!(acknowledged(again).await);
    t.close().await;
}

/// §3.9, §9.2: the answer about wakes rests on what recipients report. One that reports a dispatch
/// from before its validation fails it, and one that never reported the validation leaves it open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reported_dispatch_before_its_validation_fails_the_answer() {
    let t = Pair::new(9195).await;
    let alice = &t.alice.endpoint;
    let key = rtk_crypto::KeyStore::signing_key(&*t.bob.keystore, rtk_sdk::DEVICE_KEY);
    let key = key.unwrap().unwrap();
    let signed = |kind, message, at| {
        let subject = ReceiptSubject::Message(message);
        let receipt = Receipt::new(kind, subject, Issuer::Device(t.bob.device), at);
        Signed::sign(receipt.unwrap(), &key).unwrap()
    };
    let answer = async || {
        let checked = alice.checked_conditions(t.space).await.unwrap();
        let wake = checked.view("wake", None).unwrap();
        wake.states()[rtk_labels::basis::VALIDATED_FIRST]
    };
    // Bob's own endpoint reports each validation, and it dispatches nothing here.
    let first = t.sends(t.text("first", WakeLevel::None)).await;
    let second = t.sends(t.text("second", WakeLevel::None)).await;
    let validated = async |message| {
        let receipts = alice.receipts(message).await.unwrap();
        let found = receipts
            .iter()
            .find(|receipt| receipt.kind() == ReceiptKind::Validated);
        found.map(|receipt| receipt.observed_at())
    };
    for message in [first, second] {
        eventually(alice, || async { validated(message).await.is_some() }).await;
    }
    assert_eq!(answer().await, None);

    t.clock.advance(DurationMs::from_secs(2));
    let after = signed(ReceiptKind::DispatchAttempted, first, t.clock.now());
    t.broker.hand_receipts(t.alice.device, vec![after]).await;
    eventually(alice, || async { answer().await == Some(true) }).await;

    let before = validated(second).await.unwrap().as_millis() - 1;
    let before = signed(
        ReceiptKind::DispatchAttempted,
        second,
        rtk_types::Timestamp::from_millis(before),
    );
    t.broker.hand_receipts(t.alice.device, vec![before]).await;
    eventually(alice, || async { answer().await == Some(false) }).await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_urgent_grant_overtakes_ordinary_work_without_losing_it() {
    let t = Pair::new(9291).await;
    let sdk = &t.alice.endpoint;
    let mut rights = sdk
        .authority_view(t.space, t.alice.principal)
        .await
        .unwrap()
        .rights;
    rights.insert(rtk_policy::Right::new("wake:urgent").unwrap());
    let id = sdk
        .publish_authority(
            t.space,
            t.alice.principal,
            rtk_sdk::AuthorityRules {
                rights: Some(rights),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    t.a.wait_accepted(id, WAIT).await.unwrap();
    let ordinary = t.wakes("ordinary").await;
    let bob = &t.bob.endpoint;
    assert!(!bob.priority_waiting().await.unwrap());
    let urgent = t.sends(t.text("urgent", WakeLevel::Urgent)).await;
    assert!(bob.priority_waiting().await.unwrap());
    let (run, wakes) = bob.prepare_activation(1).await.unwrap().unwrap();
    assert_eq!(messages(&wakes), [urgent]);
    assert_eq!(wakes[0].evidence.level(), WakeLevel::Urgent);
    bob.start_activation(run, vec![]).await.unwrap();
    bob.finish_activation(run, ActivationEnd::Completed)
        .await
        .unwrap();
    assert!(!bob.priority_waiting().await.unwrap());
    assert_eq!(messages(&bob.take_wakes(1).await.unwrap()), [ordinary]);
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn incoming_pings_spend_local_fetch_budget_even_when_a_read_fails() {
    use rtk_sdk::{PingDecision, WakeLimits};
    let mut t = Pair::new(9293).await;
    // Put the departed space first, then a temporarily unavailable one,
    // then the space with mail. The endpoint scans in space ID order.
    let mut spaces = [t.space; 3];
    for space in &mut spaces[1..] {
        *space = t
            .alice
            .endpoint
            .create_space(t.pki.template(SpaceTemplate::Team), SpaceKind::Group)
            .await
            .unwrap();
        join(&t.pki, &t.alice, &t.a, &t.bob, *space).await;
    }
    spaces.sort();
    let [left, unavailable, healthy] = spaces;
    let removal = t
        .alice
        .endpoint
        .remove_device(left, t.bob.device)
        .await
        .unwrap();
    t.a.wait_accepted(removal, WAIT).await.unwrap();
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.space_info(left).await.unwrap().state == rtk_sdk::SpaceState::Removed
    })
    .await;
    t.space = healthy;
    t.thread = t
        .alice
        .endpoint
        .space_position(healthy)
        .await
        .unwrap()
        .main_thread;

    t.b.close().await;
    let window = DurationMs::from_secs(60);
    t.bob
        .reopen_with_wake(
            &t.pki,
            WakeLimits {
                per_sender: 1,
                per_recipient: 1,
                window,
            },
        )
        .await;
    // Bootstrap holds subscription and automatic resume until flush. Only
    // the admitted ping can bring these messages to Bob.
    t.b = BrokerClient::start_bootstrap(t.bob.endpoint.clone(), t.broker.connector());
    t.b.connected(WAIT).await.unwrap();
    let device = t.bob.device;
    let bob = &t.bob.endpoint;
    assert!(bob.spaces().await.unwrap().contains(&left));
    let send = async |text: &str| {
        let id = t
            .alice
            .endpoint
            .send(t.text(text, WakeLevel::Normal))
            .await
            .unwrap();
        t.a.wait_accepted(id, WAIT).await.unwrap();
        let message = t.alice.endpoint.sent_ref(id).await.unwrap();
        assert!(bob.inbox_entry(message).await.unwrap().is_none());
        message
    };
    let first = send("during outage").await;
    let expected_reads = BTreeSet::from([unavailable, healthy]);
    let _ = t.broker.take_cursor_reads(device).await;
    t.broker.refuse_reads(unavailable, 1);
    assert_eq!(
        t.b.receive_push_ping(WAIT).await.unwrap_err().outcome(),
        Outcome::TargetUnavailable
    );
    assert_eq!(t.broker.take_cursor_reads(device).await, expected_reads);
    assert_eq!(t.state(first).await, InboxState::Pending);

    let second = send("after refill").await;
    assert_eq!(
        t.b.receive_push_ping(WAIT).await.unwrap(),
        PingDecision::RateLimited
    );
    assert!(t.broker.take_cursor_reads(device).await.is_empty());
    assert!(bob.inbox_entry(second).await.unwrap().is_none());
    t.clock.advance(window);
    assert_eq!(
        t.b.receive_push_ping(WAIT).await.unwrap(),
        PingDecision::Fetch
    );
    assert_eq!(t.broker.take_cursor_reads(device).await, expected_reads);
    assert_eq!(t.state(second).await, InboxState::Pending);

    // The first eligible space never answers. The same admitted ping must
    // still fetch the later space's mail before returning the timeout.
    t.clock.advance(window);
    let third = send("while another space is silent").await;
    t.broker.silence_reads(unavailable);
    assert_eq!(
        t.b.receive_push_ping(std::time::Duration::from_secs(6))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TimedOut
    );
    assert_eq!(t.broker.take_cursor_reads(device).await, expected_reads);
    assert_eq!(t.state(third).await, InboxState::Pending);
    t.close().await;
}

/// A delayed copy of the first dispatch arrives after the second one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_receipt_does_not_replace_a_newer_attempt() {
    let t = Pair::new(9230).await;
    let alice = &t.alice.endpoint;
    let message = t.sends(t.text("twice", WakeLevel::None)).await;
    let key = rtk_crypto::KeyStore::signing_key(&*t.bob.keystore, rtk_sdk::DEVICE_KEY);
    let key = key.unwrap().unwrap();
    let signed = |kind, at, tier| {
        let receipt = Receipt::new(
            kind,
            ReceiptSubject::Message(message),
            Issuer::Device(t.bob.device),
            at,
        )
        .unwrap();
        let receipt = match tier {
            Some(tier) => receipt.delivered_by(tier).unwrap(),
            None => receipt,
        };
        Signed::sign(receipt, &key).unwrap()
    };
    let first = t.clock.now();
    t.clock.advance(DurationMs::from_secs(61));
    let last = t.clock.now();
    let dispatch = ReceiptKind::DispatchAttempted;
    let earlier = signed(dispatch, first, Some(WakeTier::B));
    let receipts = vec![
        signed(ReceiptKind::BridgePosted, last, None),
        signed(ReceiptKind::WrittenToPty, last, Some(WakeTier::C)),
        signed(ReceiptKind::SecretUsed, last, None),
        signed(ReceiptKind::AcknowledgedByAgent, last, None),
        signed(ReceiptKind::ActedUpon, last, None),
        earlier.clone(),
        signed(dispatch, last, Some(WakeTier::D)),
        signed(dispatch, last, Some(WakeTier::B)),
        earlier,
        // A different kind at the end confirms the entire batch has been processed.
        signed(ReceiptKind::InjectedIntoContext, last, Some(WakeTier::A)),
    ];
    t.broker.hand_receipts(t.alice.device, receipts).await;
    eventually(alice, || async {
        alice
            .receipts(message)
            .await
            .unwrap()
            .iter()
            .any(|r| r.kind() == ReceiptKind::InjectedIntoContext)
    })
    .await;
    for receipt in alice.receipts(message).await.unwrap() {
        assert!(!matches!(
            receipt.kind(),
            ReceiptKind::BridgePosted
                | ReceiptKind::WrittenToPty
                | ReceiptKind::SecretUsed
                | ReceiptKind::AcknowledgedByAgent
                | ReceiptKind::ActedUpon
        ));
    }
    let attempts: Vec<_> = alice
        .receipts(message)
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.kind() == dispatch)
        .map(|r| (r.observed_at(), r.tier()))
        .collect();
    assert_eq!(attempts, [(last, Some(WakeTier::D))]);
    let report = alice.explain_message(message, false, None).await.unwrap();
    let times: Vec<_> = report
        .trace()
        .lifecycle
        .iter()
        .filter(|event| event.stage == rtk_explain::explain::Stage::Dispatched)
        .map(|event| event.at)
        .collect();
    assert_eq!(times, [last]);
    t.close().await;
}

/// The broker grants the same addressed request that wakes a live subscriber.
/// A file keeps the signed grant for validation but never starts a run (§5.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn current_bundle_request_is_readable_without_waking_even_after_restart_and_replay() {
    let mut t = Pair::new(9640).await;
    common::stopped(&t.b).await;
    let (request, message) = t.asks().await;
    let bytes = t
        .alice
        .endpoint
        .export_bundle_with_options(
            t.space,
            rtk_types::Seq(message.seq.0 - 1),
            rtk_proto::MAX_BUNDLE_LEN,
            1,
            false,
        )
        .await
        .unwrap()
        .remove(0);
    let signed = rtk_proto::UnverifiedBundle::decode(&bytes)
        .unwrap()
        .verify(&t.alice.endpoint.device_key())
        .unwrap();
    let [rtk_proto::BundleItem::Sequenced(delivery)] = signed.items() else {
        panic!("expected one request")
    };
    assert!(
        delivery
            .header
            .statement
            .wake_targets
            .contains(&t.bob.principal)
    );
    assert_eq!(
        delivery.annotation.statement.wake_granted,
        WakeLevel::Normal
    );
    let report = t.bob.endpoint.import_bundle(bytes.clone()).await.unwrap();
    assert_eq!(report.freshness, None);
    assert_eq!(report.items[0].outcome, None);
    let readable_without_wake = async |t: &Pair| {
        let bob = &t.bob.endpoint;
        assert!(bob.prepare_activation(16).await.unwrap().is_none());
        assert!(bob.take_wakes(16).await.unwrap().is_empty());
        assert!(bob.next_dispatch().await.unwrap().is_none());
        assert_eq!(t.state(message).await, InboxState::InboxOnly);
        assert!(
            bob.open_requests(16)
                .await
                .unwrap()
                .iter()
                .any(|entry| entry.request == request)
        );
        assert!(bob.body(message).await.is_ok());
    };
    readable_without_wake(&t).await;
    t.bob.reopen(&t.pki).await;
    readable_without_wake(&t).await;
    let replay = t.bob.endpoint.import_bundle(bytes).await.unwrap();
    assert_eq!(replay.items, report.items);
    readable_without_wake(&t).await;
    assert_eq!(
        t.bob.endpoint.dispatch(message).await.unwrap().level,
        WakeLevel::None
    );
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_request_watch_counts_a_sequenced_claim() {
    let t = Pair::new(9960).await;
    let (request, message) = t.asks().await;
    t.held(message).await;
    let watch = rtk_sdk::QuorumWakeSpec {
        space: t.space,
        id: RequestId::from_bytes([8; 16]),
        target: rtk_sdk::QuorumTarget::Request(request),
        required: 1,
        participants: [t.bob.principal].into(),
        deadline: t.pki.now().saturating_add(DurationMs::from_hours(1)),
        wake_targets: [t.bob.principal].into(),
        wake: WakeLevel::Normal,
        text: "claimed".into(),
    };
    let children = rtk_sdk::QuorumWakeSpec {
        id: RequestId::from_bytes([9; 16]),
        target: rtk_sdk::QuorumTarget::Children(request),
        ..watch.clone()
    };
    let pending = t
        .alice
        .endpoint
        .arrange_private_quorum(watch)
        .await
        .unwrap();
    assert_eq!(pending.progress, rtk_sdk::QuorumProgress::Pending);
    let id = t
        .bob
        .endpoint
        .claim(t.space, t.thread, request, rtk_types::Generation(1))
        .await
        .unwrap();
    t.b.wait_accepted(id, WAIT).await.unwrap();
    eventually(&t.alice.endpoint, || async {
        let records = t.alice.endpoint.quorums(Some(t.space)).await.unwrap();
        records[0].arrived == [t.bob.principal].into()
            && matches!(records[0].progress, rtk_sdk::QuorumProgress::Fired(_))
    })
    .await;
    let pending = t
        .alice
        .endpoint
        .arrange_private_quorum(children)
        .await
        .unwrap();
    assert_eq!(pending.progress, rtk_sdk::QuorumProgress::Pending);
    let (child, message) = t.asks_under(Some(request)).await;
    t.held(message).await;
    let id = t
        .bob
        .endpoint
        .claim(t.space, t.thread, child, rtk_types::Generation(1))
        .await
        .unwrap();
    t.b.wait_accepted(id, WAIT).await.unwrap();
    eventually(&t.alice.endpoint, || async {
        let records = t.alice.endpoint.quorums(Some(t.space)).await.unwrap();
        records.len() == 2
            && records
                .iter()
                .all(|r| matches!(r.progress, rtk_sdk::QuorumProgress::Fired(_)))
    })
    .await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dispatch_denial_between_preparation_and_launch_stops_the_briefing() {
    let t = Pair::new(9521).await;
    let bob = &t.bob.endpoint;
    let (_, message) = t.asks().await;
    t.held(message).await;
    let (run, wakes) = bob.prepare_activation(16).await.unwrap().unwrap();
    assert_eq!(messages(&wakes), [message]);
    let mut next = common::consent::manifest(&t.bob).await;
    next.base_version = Some(next.version);
    next.version += 1;
    next.rules.push(common::consent::rule(
        ConsentSubject::Principal(t.alice.principal),
        ConsentAction::Dispatch,
        ConsentDecision::Deny,
    ));
    bob.narrow_consent(next).await.unwrap();
    let hook = bob
        .authorize_briefing(None, Vec::new(), vec![message])
        .await;
    assert_eq!(hook.unwrap_err().outcome(), Outcome::DeclinedByExecutor);
    let stopped = bob.start_activation(run, vec![message]).await;
    assert_eq!(stopped.unwrap_err().outcome(), Outcome::DeclinedByExecutor);
    assert!(!bob.open_activation().await.unwrap().unwrap().started);
    bob.finish_activation(run, ActivationEnd::NotStarted)
        .await
        .unwrap();
    assert!(bob.prepare_activation(16).await.unwrap().is_none());
    assert!(bob.open_requests(16).await.unwrap().is_empty());
    assert!(
        !bob.unacknowledged(16)
            .await
            .unwrap()
            .iter()
            .any(|row| row.entry.message == message)
    );
    t.close().await;
}

/// Both requests and the change have the same clock reading. Only space order separates them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_allowance_does_not_accept_an_older_request_first_fetched_after_the_change() {
    let mut t = Pair::new(9524).await;
    let bob = &t.bob.endpoint;
    let mut held = common::consent::manifest(&t.bob).await;
    held.base_version = Some(held.version);
    held.version += 1;
    let dispatch = held
        .rules
        .iter_mut()
        .find(|r| r.action() == ConsentAction::Dispatch)
        .unwrap();
    *dispatch = ConsentRule::new(
        ConsentSubject::Principal(t.bob.principal),
        ConsentAction::Dispatch,
        ConsentDecision::Allow,
        None,
        ConsentScope::Global,
        dispatch.expiry(),
        false,
        None,
        None,
    )
    .unwrap();
    bob.narrow_consent(held).await.unwrap();
    t.b.close().await;
    let alice = &t.alice.endpoint;
    let capability = alice
        .grant_capability(
            t.space,
            alice.device_key(),
            [rtk_policy::Right::new("send").unwrap()].into(),
            DurationMs::from_hours(2),
        )
        .await
        .unwrap();
    let (id, _) = alice
        .request(RequestSpec {
            space: t.space,
            thread: t.thread,
            op: "send".into(),
            args: Vec::new(),
            capability,
            deadline: t.pki.now().saturating_add(DurationMs::from_hours(2)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::Normal,
            wake_targets: [t.bob.principal].into(),
        })
        .await
        .unwrap();
    t.a.wait_accepted(id, WAIT).await.unwrap();
    let old = alice.sent_ref(id).await.unwrap();
    let mut policy = bob.agent_policy().await.unwrap().unwrap();
    policy.operation_allow_list.insert("send".into());
    bob.set_agent_policy(policy).await.unwrap();
    t.b = common::consent::online(&t.broker, &t.bob).await;
    let fence = bob
        .send_text(t.space, t.thread, "ready".into())
        .await
        .unwrap();
    t.b.wait_accepted(fence, WAIT).await.unwrap();
    assert!(bob.inbox_entry(old).await.unwrap().is_none());
    let (_, new) = t.asks().await;
    t.held(new).await;
    assert_eq!(messages(&bob.take_wakes(16).await.unwrap()), [new]);
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_optional_ack_is_local_by_default_but_a_request_can_be_acknowledged() {
    let t = Pair::new(5921).await;
    let note = t.sends(t.text("private read", WakeLevel::None)).await;
    let (_, request) = t.asks().await;
    t.held(request).await;
    let bob = &t.bob.endpoint;
    bob.acknowledge(note).await.unwrap();
    bob.acknowledge(request).await.unwrap();
    let ack = |receipt: &Receipt| receipt.kind() == ReceiptKind::AcknowledgedByAgent;
    assert!(!bob.receipts(note).await.unwrap().iter().any(ack));
    assert!(bob.receipts(request).await.unwrap().iter().any(ack));
    eventually(&t.alice.endpoint, || async {
        t.alice
            .endpoint
            .receipts(request)
            .await
            .unwrap()
            .iter()
            .any(ack)
    })
    .await;
    assert!(
        !t.alice
            .endpoint
            .receipts(note)
            .await
            .unwrap()
            .iter()
            .any(ack)
    );
    t.close().await;
}
