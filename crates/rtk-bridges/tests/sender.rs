#![cfg(all(feature = "email", feature = "slack", feature = "github"))]
//! The notify sender against a real in-process broker (PRD §17.6 notify, §25 E3, §7.10).
#[path = "support/deployment.rs"]
mod deployment;
#[path = "support/enrollment.rs"]
mod enrollment;
#[path = "support/platform.rs"]
mod platform;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
use platform::{FakeTransport, HttpsFake};
use rtk_bridges::{
    Platform,
    notice::{LocalAliases, OptIns},
    outbound::operation_descriptors,
    platform::{Milestone, Milestones, Stage},
    registration::{
        Cadence, Config, DigestChoice, Mode, NotifyJournal, Registration, RegistrationChecks,
    },
    sender::{Pass, Sender},
    store::BridgeStore,
};
use rtk_proto::PrincipalKind;
use rtk_sdk::BrokerClient;
use rtk_types::{
    DurationMs, Generation, KeyCustody, RegistrationId, SecretHandleId, SpaceId, Timestamp,
};
use rtk_webhooks::workers::{WorkerLimits, Workers};
use std::sync::Arc;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn milestones() -> Milestones {
    let mut milestones = Milestones::default();
    for stage in [Stage::NotifyEgress, Stage::IngestMirror] {
        for platform in Platform::ORDER {
            milestones
                .record(Milestone {
                    platform,
                    stage,
                    test_record: "test fixture: public-interface conformance".into(),
                    at: Timestamp::from_millis(0),
                })
                .unwrap();
        }
    }
    milestones
}
fn workers() -> Workers {
    Workers::new(WorkerLimits {
        total: 8,
        per_sink: 1,
        per_registrant: 2,
        max_sinks: 8,
        requests_per_minute: 100,
        breaker_failures: 2,
        breaker_cooldown: DurationMs::from_secs(10),
    })
    .unwrap()
}

struct Scenario<P = rtk_store::SqlitePrimaryStore, J = rtk_store::SqliteJournalStore> {
    world: deployment::Deployment<P, J>,
    bob: sdk::Member,
    alice: sdk::Member,
    b: Arc<BrokerClient>,
    a: Arc<BrokerClient>,
    space: SpaceId,
    carrier: SpaceId,
    registration: Registration,
    journal_id: RegistrationId,
    fake: HttpsFake,
    transport_ca: rtk_testkit::TestCa,
    aliases: LocalAliases,
    store: BridgeStore,
    _bridge_dir: tempfile::TempDir,
}
impl Scenario {
    /// `registrant_is_creator` selects who created the space: the registrant (bob) or alice.
    async fn new(mode: Mode, registrant_is_creator: bool) -> Self {
        Self::on(Platform::Slack, mode, registrant_is_creator).await
    }
    /// As [`Self::new`], notifying through `platform`'s registration.
    async fn on(platform: Platform, mode: Mode, registrant_is_creator: bool) -> Self {
        Self::with_clock(platform, mode, registrant_is_creator, clock()).await
    }
    async fn with_clock(
        platform: Platform,
        mode: Mode,
        registrant_is_creator: bool,
        time: Arc<dyn rtk_env::Clock>,
    ) -> Self {
        Self::in_world(
            deployment::Deployment::start_on(time).await,
            platform,
            mode,
            registrant_is_creator,
        )
        .await
    }
}
impl<P, J> Scenario<P, J>
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
    J: rtk_store::JournalStore + Clone + 'static,
{
    async fn in_world(
        world: deployment::Deployment<P, J>,
        platform: Platform,
        mode: Mode,
        registrant_is_creator: bool,
    ) -> Self {
        let bob = world
            .member(9101, PrincipalKind::Human, KeyCustody::PrincipalHeld)
            .await;
        let alice = world
            .member(9102, PrincipalKind::Human, KeyCustody::PrincipalHeld)
            .await;
        sdk::introduce(&bob, &alice).await;
        let b = world.client(&bob).await;
        let a = world.client(&alice).await;
        let (owner, owner_client, other) = if registrant_is_creator {
            (&bob, &b, &alice)
        } else {
            (&alice, &a, &bob)
        };
        let space = owner
            .endpoint
            .create_space(
                world.pki.template(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
        world.publish(owner, owner_client, space).await;
        a.flush();
        b.flush();
        world.join(owner, owner_client, other, space).await;
        // The registrant's note-to-self space carries its notice requests and attempts.
        let carrier = bob
            .endpoint
            .create_space(
                world.pki.template(rtk_policy::SpaceTemplate::Solo),
                rtk_sdk::SpaceKind::Solo,
            )
            .await
            .unwrap();
        world.publish(&bob, &b, carrier).await;
        let transport_ca = rtk_testkit::TestCa::new();
        let fake = HttpsFake::start(&transport_ca).await;
        let dir = tempfile::tempdir().unwrap();
        let store = BridgeStore::new(
            rtk_store::EndpointStore::open(dir.path().join("bridge.db")).unwrap(),
            world.pki.pool.clone(),
        );
        let id = RegistrationId::from_bytes([11; 16]);
        let now = world.pki.now();
        // The workspace or mailbox the credential serves, and where its notices go.
        let (namespace, target) = match platform {
            Platform::Email => ("bridge@example.test", "owner@example.test"),
            Platform::Github => ("owner-repo", "issue-1"),
            Platform::Sms => ("15550100000", "15550100001"),
            _ => ("team", "channel"),
        };
        // Same boundary as notify.add, before publishing the destination.
        let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
        let registration = Registration::create(
            Config {
                id,
                generation: Generation(1),
                space,
                registrant: bob.principal,
                device: bob.device,
                platform,
                mode,
                credential: Some(SecretHandleId::from_bytes([8; 16])),
                destination_name: "Team workspace".into(),
                namespace: namespace.into(),
                target: target.into(),
                placement: rtk_labels::inventory::Placement::EndpointLocal,
                expires: now.saturating_add(DurationMs::from_days(2)),
            },
            RegistrationChecks {
                caller: bob.principal,
                authority: Ok(()),
                space_policy: Ok(()),
                approval: Ok(()),
                approved_text: None,
                locked: false,
                private_repository: platform == Platform::Github,
            },
            &milestones(),
            store.clone(),
            &NotifyJournal::new(&bob.endpoint, &b, space, id),
            now,
        )
        .await
        .unwrap();
        registration.set_cursor(cursor).await.unwrap();
        // Notify publishes a destination even though it carries no message body.
        deployment::catch_up(&alice, space, &bob).await;
        deployment::review_destinations(&alice, space).await;
        let mut aliases = LocalAliases::default();
        aliases.set_space(space, "local alias".into()).unwrap();
        Self {
            world,
            bob,
            alice,
            b,
            a,
            space,
            carrier,
            registration,
            journal_id: id,
            fake,
            transport_ca,
            aliases,
            store,
            _bridge_dir: dir,
        }
    }
    fn sender(&self, clock: Arc<dyn rtk_env::Clock>) -> Sender<FakeTransport> {
        Sender::new(
            self.bob.endpoint.clone(),
            self.b.clone(),
            self.carrier,
            FakeTransport::new(&self.transport_ca, &self.fake, &self.world.pki, &self.bob),
            workers(),
            clock,
        )
    }
    /// A member other than the registrant posts, and the registrant holds it.
    async fn peer_says(&self, text: &str) {
        self.peer_sends(text, None).await;
    }
    async fn peer_sends(&self, text: &str, burn: Option<rtk_proto::HeaderBurnClass>) {
        let (poster, client, holder) = (&self.alice, &self.a, &self.bob);
        let thread = poster
            .endpoint
            .space_info(self.space)
            .await
            .unwrap()
            .main_thread;
        let mut compose = rtk_sdk::Compose::new(
            self.space,
            thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: text.into(),
                supersedes: None,
            }),
        );
        compose.burn = burn;
        let id = poster.endpoint.send(compose).await.unwrap();
        let seq = client.wait_accepted(id, sdk::WAIT).await.unwrap();
        sdk::eventually(&holder.endpoint, || async {
            holder
                .endpoint
                .history(self.space)
                .await
                .unwrap()
                .iter()
                .any(|row| row.message.seq == seq)
        })
        .await;
    }
    fn notices(&self) -> Vec<serde_json::Value> {
        self.fake
            .bodies()
            .iter()
            .map(|body| {
                let json: serde_json::Value = serde_json::from_slice(body).unwrap();
                serde_json::from_str(json["text"].as_str().unwrap()).unwrap()
            })
            .collect()
    }
}
fn immediate() -> Mode {
    Mode::Notify {
        opt_ins: OptIns::default(),
        cadence: Cadence::Immediate,
        choice: DigestChoice::EveryMessage,
    }
}
fn clock() -> Arc<dyn rtk_env::Clock> {
    Arc::new(rtk_env::SystemClock)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_fixed_schema_notice_is_ledgered_before_it_is_sent_and_released_once_delivered() {
    let _serial = SERIAL.lock().await;
    // The notice is the same closed schema through every platform's registration (PRD §17.6);
    // each platform's own wire grammar is the custodian adapter's.
    for platform in [
        Platform::Email,
        Platform::Slack,
        Platform::Github,
        Platform::Discord,
        Platform::Sms,
        Platform::Teams,
    ] {
        Box::pin(one_notice(platform)).await;
    }
}

async fn one_notice(platform: Platform) {
    let s = Scenario::on(platform, immediate(), true).await;
    s.peer_says("peer-supplied text must stay sealed").await;
    let sender = s.sender(clock());
    let pass = sender.pass(&s.registration, &s.aliases).await.unwrap();
    assert_eq!(pass.observed, 1);
    assert!(pass.delivered, "{platform:?}: {pass:?}");
    let notices = s.notices();
    assert_eq!(notices.len(), 1);
    let notice = notices[0].as_object().unwrap();
    // Compare the field set: whether `Value` keeps wire order depends on serde_json's
    // `preserve_order` feature, which workspace feature unification turns on.
    let mut keys = notice.keys().map(String::as_str).collect::<Vec<_>>();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["count", "event", "locator", "space_alias"],
        "the closed schema, and nothing else"
    );
    assert_eq!(notice["event"], "new-message");
    assert_eq!(notice["count"], "1");
    assert_eq!(notice["space_alias"], "local alias");
    assert!(
        !String::from_utf8_lossy(&s.fake.bodies()[0]).contains("peer-supplied"),
        "no peer-supplied string reaches the platform"
    );
    assert!(s.fake.bodies()[0].len() <= 512 + 64);
    // It goes to the conversation the registration names, and only there.
    let sent: serde_json::Value = serde_json::from_slice(&s.fake.bodies()[0]).unwrap();
    assert_eq!(
        sent["channel"],
        s.registration.config().target,
        "{platform:?}"
    );
    // The activity is released: nothing new, nothing sent.
    let again = sender.pass(&s.registration, &s.aliases).await.unwrap();
    assert_eq!(
        again,
        Pass {
            observed: 0,
            delivered: false,
            deferred: None
        }
    );
    assert_eq!(s.fake.count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_digest_waits_for_its_cadence_and_reports_only_a_bucketed_count() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new(
        Mode::Notify {
            opt_ins: OptIns::default(),
            cadence: Cadence::Hourly,
            choice: DigestChoice::Summary,
        },
        true,
    )
    .await;
    for n in 0..6 {
        s.peer_says(&format!("activity {n}")).await;
    }
    let manual = rtk_env::ManualClock::new(s.world.pki.now());
    let sender = s.sender(Arc::new(manual.clone()));
    let first = sender.pass(&s.registration, &s.aliases).await.unwrap();
    assert_eq!((first.observed, first.delivered), (6, false));
    assert_eq!(s.fake.count(), 0, "timing is coarsened by the cadence");
    manual.advance(DurationMs::from_hours(1));
    let due = sender.pass(&s.registration, &s.aliases).await.unwrap();
    assert!(due.delivered, "{due:?}");
    let notices = s.notices();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0]["event"], "digest");
    assert_eq!(notices[0]["count"], "6–20");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_digest_flushes_the_handled_prefix_and_resumes_at_the_first_unheld_row() {
    use rtk_bridges::{
        digest::Activity,
        notice::{Event, Locator},
    };

    let _serial = SERIAL.lock().await;
    let s = Scenario::new(
        Mode::Notify {
            opt_ins: OptIns::default(),
            cadence: Cadence::Hourly,
            choice: DigestChoice::Summary,
        },
        true,
    )
    .await;
    let now = s.world.pki.now();
    let manual = rtk_env::ManualClock::new(now);
    let sender = s.sender(Arc::new(manual.clone()));
    sender.pass(&s.registration, &s.aliases).await.unwrap();
    let cursor = s.registration.cursor().await.unwrap();
    s.peer_says("fits").await;
    s.peer_says("next digest").await;
    let rows = s
        .bob
        .endpoint
        .deliverable_after(s.space, cursor, 2)
        .await
        .unwrap();
    let first = rows[0].message;
    let next = rows[1].message;

    // Fill all but one slot with references no longer visible at delivery. The sender
    // must reach the eligibility check even though the last real row cannot fit.
    let locator = Locator::parse(s.bob.endpoint.create_locator(first).await.unwrap()).unwrap();
    let authorization = rtk_delivery::NotifyAuthorization {
        registration: Ok(()),
        space_policy: Ok(()),
        event_opted_in: true,
        burn: Ok(()),
    };
    for i in 0..1023 {
        let activity = Activity {
            message: rtk_types::MessageRef {
                seq: rtk_types::Seq(10000 + i),
                ..first
            },
            event: Event::NewMessage,
            locator: locator.clone(),
            sender: None,
            per_principal_burn: false,
        };
        s.registration
            .accumulate(activity, &authorization, now)
            .await
            .unwrap();
    }
    manual.advance(DurationMs::from_hours(1));
    let due = sender.pass(&s.registration, &s.aliases).await.unwrap();
    assert_eq!((due.observed, due.delivered), (1, true));
    assert_eq!(s.registration.cursor().await.unwrap(), first.seq);
    assert!(s.registration.pending().await.unwrap().is_empty());
    assert_eq!(s.notices()[0]["count"], "1");
    let later = sender.pass(&s.registration, &s.aliases).await.unwrap();
    assert_eq!((later.observed, later.delivered), (1, false));
    assert_eq!(s.registration.pending().await.unwrap(), vec![next]);
    manual.advance(DurationMs::from_hours(1));
    assert!(
        sender
            .pass(&s.registration, &s.aliases)
            .await
            .unwrap()
            .delivered
    );
    assert_eq!(s.fake.count(), 2);
    assert!(s.registration.pending().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_view_once_message_reports_only_new_message_even_when_mentions_are_opted_in() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new(
        Mode::Notify {
            opt_ins: OptIns {
                mention: true,
                reply: true,
                sender_alias: true,
            },
            cadence: Cadence::Immediate,
            choice: DigestChoice::EveryMessage,
        },
        true,
    )
    .await;
    s.peer_sends(
        "burn me after one view",
        Some(rtk_proto::HeaderBurnClass {
            triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::ViewOnce]),
            hide_until_floor: false,
        }),
    )
    .await;
    let pass = s
        .sender(clock())
        .pass(&s.registration, &s.aliases)
        .await
        .unwrap();
    assert!(pass.delivered, "{pass:?}");
    let notices = s.notices();
    assert_eq!(notices[0]["event"], "new-message");
    assert!(notices[0].get("sender_alias").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registrant_who_did_not_create_the_space_is_notified_under_its_own_authority() {
    let _serial = SERIAL.lock().await;
    // Alice created the space; Bob only joined it, yet his endpoint authors and journals the
    // notice in his own note-to-self space.
    let s = Scenario::new(immediate(), false).await;
    s.peer_says("posted in a space the registrant did not create")
        .await;
    let pass = s
        .sender(clock())
        .pass(&s.registration, &s.aliases)
        .await
        .unwrap();
    assert!(pass.delivered, "{pass:?}");
    assert_eq!(s.notices().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removal_is_an_authority_event_and_stops_queued_work() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new(immediate(), true).await;
    s.peer_says("before removal").await;
    let sender = s.sender(clock());
    assert!(
        sender
            .pass(&s.registration, &s.aliases)
            .await
            .unwrap()
            .delivered
    );
    s.peer_says("queued while the registration is live").await;
    s.registration
        .remove(&NotifyJournal::new(
            &s.bob.endpoint,
            &s.b,
            s.space,
            s.journal_id,
        ))
        .await
        .unwrap();
    assert!(sender.pass(&s.registration, &s.aliases).await.is_err());
    assert_eq!(
        s.fake.count(),
        1,
        "nothing reaches the platform after removal"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crash_after_the_attempt_record_resumes_the_same_notice_without_a_duplicate() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new(immediate(), true).await;
    s.peer_says("crash window").await;
    let sender = s.sender(clock());
    rtk_env::failpoints::set("executor.pb2", rtk_env::failpoints::Action::Error);
    let interrupted = sender.pass(&s.registration, &s.aliases).await.unwrap();
    rtk_env::failpoints::remove("executor.pb2");
    assert!(!interrupted.delivered);
    assert_eq!(
        s.fake.count(),
        0,
        "the ledger entry exists but nothing was sent"
    );
    // Retry is held back by the backoff; the next due pass resumes the interrupted notice.
    let manual = rtk_env::ManualClock::new(s.world.pki.now());
    let later = s.sender(Arc::new(manual.clone()));
    manual.advance(DurationMs::from_hours(2));
    let resumed = later.pass(&s.registration, &s.aliases).await.unwrap();
    assert!(resumed.delivered, "{resumed:?}");
    assert_eq!(s.fake.count(), 1);
    assert_eq!(s.notices()[0]["event"], "new-message");
    let requests = s
        .bob
        .endpoint
        .history(s.carrier)
        .await
        .unwrap()
        .into_iter()
        .filter(|row| row.kind == rtk_types::Kind::Request)
        .count();
    assert_eq!(requests, 1, "the interrupted request itself was resumed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confirmed_notice_releases_its_batch_after_the_carrier_expires() {
    let _serial = SERIAL.lock().await;
    delayed_notice("executor.pb4").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_an_unsent_expired_notice_is_planned_again() {
    let _serial = SERIAL.lock().await;
    for boundary in [
        "bridge.outbound.planned",
        "outbound.queued",
        "outbound.accepted",
        "bridge.outbound.submitted",
        "executor.pb2",
        "executor.pb3",
    ] {
        delayed_notice(boundary).await;
    }
}

async fn delayed_notice(boundary: &'static str) {
    // Time passes, so that what is sent again later goes out.
    let time = Arc::new(deployment::OffsetClock::default());
    let s = Scenario::with_clock(Platform::Slack, immediate(), true, time.clone()).await;
    s.peer_says("first batch").await;
    if boundary == "outbound.queued" {
        s.world.held.send_replace(deployment::Held {
            spaces: vec![s.carrier],
            ..Default::default()
        });
    }
    rtk_env::failpoints::set(boundary, rtk_env::failpoints::Action::Error);
    let first = s
        .sender(time.clone())
        .pass(&s.registration, &s.aliases)
        .await;
    rtk_env::failpoints::remove(boundary);
    assert!(!first.unwrap().delivered);
    let called = matches!(boundary, "executor.pb3" | "executor.pb4");
    assert_eq!(s.fake.count(), usize::from(called));
    let old = s.registration.flight().await.unwrap().unwrap();
    if boundary == "outbound.queued" {
        let due = s.registration.retry().await.unwrap().until;
        let worker = s.sender(Arc::new(rtk_env::ManualClock::new(due)));
        let waiting = worker.pass(&s.registration, &s.aliases).await;
        s.world.held.send_replace(Default::default());
        assert_eq!(
            waiting.unwrap().deferred,
            Some(rtk_types::Outcome::DurablyQueued)
        );
        assert_eq!(s.registration.flight().await.unwrap().as_ref(), Some(&old));
        assert_eq!(s.fake.count(), 0);
        sdk::eventually(&s.bob.endpoint, || async {
            s.bob
                .endpoint
                .request_message(s.carrier, old.request)
                .await
                .is_ok()
        })
        .await;
    }
    time.advance(DurationMs::from_mins(61));
    for client in [&s.a, &s.b] {
        sdk::eventually(&s.bob.endpoint, || async {
            client.refresh_authority().await.is_ok()
        })
        .await;
    }
    let later = s.sender(time);
    let recovered = later.pass(&s.registration, &s.aliases).await.unwrap();
    if boundary == "executor.pb3" {
        assert!(!recovered.delivered);
        assert_eq!(
            s.registration.flight().await.unwrap().unwrap().request,
            old.request
        );
        assert_eq!(s.fake.count(), 1);
        return;
    }
    assert!(recovered.delivered, "{boundary}: {recovered:?}");
    assert!(s.registration.flight().await.unwrap().is_none());
    assert!(s.registration.pending().await.unwrap().is_empty());
    assert_eq!(s.fake.count(), 1);
    s.peer_says("next batch").await;
    assert!(
        later
            .pass(&s.registration, &s.aliases)
            .await
            .unwrap()
            .delivered
    );
    assert_eq!(s.fake.count(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_repeat_keeps_the_original_notice_in_flight() {
    let _serial = SERIAL.lock().await;
    let mut s = Scenario::new(immediate(), true).await;
    s.fake = HttpsFake::with(
        &s.transport_ca,
        Arc::new(|_, n| match n {
            1 => (503, Vec::new()),
            2 => (422, Vec::new()),
            _ => (200, br#"{"ok":true,"ts":"next"}"#.to_vec()),
        }),
    )
    .await;
    s.peer_says("the first post may have arrived").await;
    let sender = s.sender(clock());
    let report = sender.pass(&s.registration, &s.aliases).await.unwrap();
    assert_eq!(s.fake.count(), 2, "{report:?}");
    assert_eq!(
        report.deferred,
        Some(rtk_types::Outcome::OutcomeUnknown { reason: None })
    );
    let flight = s.registration.flight().await.unwrap().unwrap();
    let endpoint = &s.bob.endpoint;
    let in_inbox = async || {
        let open = endpoint.unknown_effects(Some(s.carrier)).await.unwrap();
        open.effects.iter().any(|e| e.request == flight.request)
    };
    assert!(in_inbox().await, "missing after the refused repeat");
    s.peer_says("waiting behind the first post").await;
    let later = s.sender(Arc::new(rtk_env::ManualClock::new(
        s.world.pki.now().saturating_add(DurationMs::from_mins(10)),
    )));
    let again = later.pass(&s.registration, &s.aliases).await.unwrap();
    assert!(!again.delivered);
    assert_eq!(
        s.registration.flight().await.unwrap().as_ref(),
        Some(&flight)
    );
    assert_eq!(s.fake.count(), 2);
    assert!(in_inbox().await, "missing after resuming the flight");

    // The earlier post arrived. Confirm separately because the last attempt was refused.
    let runner = rtk_sdk::EffectRunner::new(endpoint.clone());
    let decision = runner
        .reconcile(
            &s.b,
            s.carrier,
            flight.request,
            rtk_proto::Resolution::ConfirmedDone,
            String::new(),
        )
        .await;
    let Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) = decision else {
        panic!("{decision:?}");
    };
    runner
        .reconcile_evidence_gap(&s.b, proposal, sdk::confirmed(&s.bob, proposal).await)
        .await
        .unwrap();
    assert!(!in_inbox().await);
    s.b.synchronize_evidence(s.carrier).await.unwrap();
    assert!(!in_inbox().await);
    let disclosures = endpoint.disclosures(s.carrier, None, 128).await.unwrap();
    let states: Vec<_> = disclosures
        .iter()
        .filter_map(|e| e.outcome.as_ref()?.statement.disclosure_state)
        .collect();
    assert_eq!(states.len(), 2);
    assert!(states.contains(&rtk_proto::DisclosureState::Possible));
    assert!(states.contains(&rtk_proto::DisclosureState::Rejected));
    let settled = later.pass(&s.registration, &s.aliases).await.unwrap();
    assert!(settled.delivered, "{settled:?}");
    assert!(s.registration.flight().await.unwrap().is_none());
    assert_eq!(s.fake.count(), 2);

    let next = later.pass(&s.registration, &s.aliases).await.unwrap();
    assert!(next.delivered, "{next:?}");
    assert_eq!(s.fake.count(), 3);
    assert_ne!(s.notices()[0]["locator"], s.notices()[2]["locator"]);
    assert!(s.registration.pending().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resumed_digest_rechecks_even_the_message_without_the_locator() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new(
        Mode::Notify {
            opt_ins: OptIns::default(),
            cadence: Cadence::Hourly,
            choice: DigestChoice::Summary,
        },
        true,
    )
    .await;
    s.peer_says("first").await;
    s.peer_says("last").await;
    let time = rtk_env::ManualClock::new(s.world.pki.now());
    let sender = s.sender(Arc::new(time.clone()));
    sender.pass(&s.registration, &s.aliases).await.unwrap();
    time.advance(DurationMs::from_hours(1));
    rtk_env::failpoints::set("executor.pb2", rtk_env::failpoints::Action::Error);
    let interrupted = sender.pass(&s.registration, &s.aliases).await;
    rtk_env::failpoints::remove("executor.pb2");
    assert!(!interrupted.unwrap().delivered);
    let flight = s.registration.flight().await.unwrap().unwrap();
    assert_eq!(flight.ids().len(), 2);
    let first = s.registration.pending().await.unwrap()[0];
    assert_ne!(first, flight.source);
    let request = s.alice.endpoint.request_burn(first).await.unwrap();
    s.a.burn(request).await.unwrap();
    sdk::eventually(&s.bob.endpoint, || async {
        s.bob.endpoint.message_facts(first).await.is_err()
    })
    .await;

    for _ in 0..3 {
        time.advance(DurationMs::from_mins(5));
        if sender
            .pass(&s.registration, &s.aliases)
            .await
            .unwrap()
            .delivered
        {
            break;
        }
    }
    assert_eq!(s.fake.count(), 1);
    assert_eq!(s.notices()[0]["count"], "1");
    assert!(s.registration.pending().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn notify_cannot_outlive_the_destination_visible_to_other_members() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new(immediate(), true).await;
    let destination = s.registration.destination().unwrap();
    let id = s
        .bob
        .endpoint
        .publish_notify_destination(s.space, destination, true)
        .await
        .unwrap();
    s.b.wait_accepted(id, sdk::WAIT).await.unwrap();
    s.peer_says("after the destination was withdrawn").await;
    let report = s
        .sender(clock())
        .pass(&s.registration, &s.aliases)
        .await
        .unwrap();
    assert!(!report.delivered);
    assert_eq!(s.fake.count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookup_failures_preserve_the_cursor_and_the_already_queued_notice() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new(immediate(), true).await;
    let sender = s.sender(clock());
    sender.pass(&s.registration, &s.aliases).await.unwrap();
    let before = s.registration.cursor().await.unwrap();
    s.peer_says("try again").await;
    for cut in ["locator.create", "bridge.message_facts"] {
        rtk_env::failpoints::set(cut, rtk_env::failpoints::Action::Error);
        let pass = sender.pass(&s.registration, &s.aliases).await;
        rtk_env::failpoints::remove(cut);
        assert!(pass.is_err(), "{cut}: {pass:?}");
        if cut == "locator.create" {
            assert_eq!(s.registration.cursor().await.unwrap(), before);
        } else {
            assert_eq!(s.registration.pending().await.unwrap().len(), 1);
        }
        assert_eq!(s.fake.count(), 0);
    }
    assert!(
        sender
            .pass(&s.registration, &s.aliases)
            .await
            .unwrap()
            .delivered
    );
    assert_eq!(s.fake.count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_new_principal_between_registration_and_the_first_scan_counts() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new(
        Mode::Notify {
            opt_ins: OptIns::default(),
            choice: DigestChoice::Summary,
            cadence: Cadence::Hourly,
        },
        true,
    )
    .await;
    let mut joined = Vec::new();
    for n in [9103, 9104] {
        let new = s
            .world
            .member(n, PrincipalKind::Human, KeyCustody::PrincipalHeld)
            .await;
        sdk::introduce(&s.bob, &new).await;
        sdk::introduce(&s.alice, &new).await;
        for (prior, _) in &joined {
            sdk::introduce(prior, &new).await;
        }
        let client = s.world.client(&new).await;
        client.flush();
        s.world.join(&s.bob, &s.b, &new, s.space).await;
        joined.push((new, client));
    }
    let manual = rtk_env::ManualClock::new(s.world.pki.now());
    let sender = s.sender(Arc::new(manual.clone()));
    assert_eq!(
        sender
            .pass(&s.registration, &s.aliases)
            .await
            .unwrap()
            .observed,
        2
    );
    manual.advance(DurationMs::from_hours(1));
    assert!(
        sender
            .pass(&s.registration, &s.aliases)
            .await
            .unwrap()
            .delivered
    );
    assert_eq!(s.notices()[0]["count"], "2–5");
    assert_eq!(s.notices()[0]["event"], "new-member");
    assert_eq!(
        sender
            .pass(&s.registration, &s.aliases)
            .await
            .unwrap()
            .observed,
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_platform_refusal_does_not_renew_the_original_retry_horizon() {
    let _serial = SERIAL.lock().await;
    let mut s = Scenario::new(immediate(), true).await;
    s.fake = HttpsFake::with(&s.transport_ca, Arc::new(|_, _| (403, Vec::new()))).await;
    s.peer_says("long lived").await;
    let time = rtk_env::ManualClock::new(s.world.pki.now());
    for _ in 0..2 {
        let pass = s
            .sender(Arc::new(time.clone()))
            .pass(&s.registration, &s.aliases)
            .await
            .unwrap();
        assert_eq!(pass.deferred, Some(rtk_types::Outcome::Failed));
        time.advance(DurationMs::from_mins(1));
    }
    assert_eq!(s.fake.count(), 2);
    time.advance(DurationMs::from_hours(24));
    let expired = s
        .sender(Arc::new(time))
        .pass(&s.registration, &s.aliases)
        .await
        .unwrap();
    assert_eq!(expired.deferred, Some(rtk_types::Outcome::TimedOut));
    assert!(s.registration.pending().await.unwrap().is_empty());
    assert_eq!(s.fake.count(), 2);
    assert!(s.registration.delivered_notices().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_message_preserves_each_locator_when_several_messages_are_waiting() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new(immediate(), true).await;
    s.peer_says("one").await;
    s.peer_says("two").await;
    let sender = s.sender(clock());
    for _ in 0..2 {
        assert!(
            sender
                .pass(&s.registration, &s.aliases)
                .await
                .unwrap()
                .delivered
        );
    }
    let notices = s.notices();
    assert_eq!(notices.len(), 2);
    assert_ne!(notices[0]["locator"], notices[1]["locator"]);
    assert!(
        notices
            .iter()
            .all(|n| n["event"] == "new-message" && n["count"] == "1")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_open_request_summary_expires_without_recording_delivery() {
    let _serial = SERIAL.lock().await;
    let mut s = Scenario::new(
        Mode::Notify {
            opt_ins: OptIns::default(),
            choice: DigestChoice::Summary,
            cadence: Cadence::Hourly,
        },
        false,
    )
    .await;
    s.fake = HttpsFake::with(&s.transport_ca, Arc::new(|_, _| (403, Vec::new()))).await;
    peer_request(&s).await;
    let time = rtk_env::ManualClock::new(s.world.pki.now());
    let sender = s.sender(Arc::new(time.clone()));
    let pass = || sender.pass(&s.registration, &s.aliases);
    assert!(!pass().await.unwrap().delivered);
    time.advance(DurationMs::from_hours(1));
    assert_eq!(
        pass().await.unwrap().deferred,
        Some(rtk_types::Outcome::Failed)
    );
    time.advance(DurationMs::from_hours(24));
    assert_eq!(
        pass().await.unwrap().deferred,
        Some(rtk_types::Outcome::TimedOut)
    );
    assert!(!pass().await.unwrap().delivered);
    assert_eq!(s.fake.count(), 1);
    assert!(s.registration.delivered_notices().await.unwrap().is_empty());
}

async fn peer_request(s: &Scenario) -> rtk_types::RequestId {
    let peer = &s.alice.endpoint;
    let lifetime = DurationMs::from_hours(3);
    let capability = peer
        .request_capability(s.space, "send".into(), lifetime)
        .await
        .unwrap();
    let (id, request) = peer
        .request(rtk_sdk::RequestSpec {
            space: s.space,
            thread: peer.space_info(s.space).await.unwrap().main_thread,
            op: "send".into(),
            args: Vec::new(),
            capability,
            deadline: peer.now().saturating_add(lifetime),
            parent: None,
            audience: rtk_proto::Audience::Principals([s.bob.principal].into()),
            wake: rtk_types::WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    s.a.wait_accepted(id, sdk::WAIT).await.unwrap();
    sdk::eventually(&s.bob.endpoint, || async {
        s.bob
            .endpoint
            .request_message(s.space, request)
            .await
            .is_ok()
    })
    .await;
    request
}

async fn withdraw(s: &Scenario, request: rtk_types::RequestId) {
    let id = s
        .alice
        .endpoint
        .safety_control(
            s.space,
            rtk_delivery::SafetyCommand::Cancel {
                request,
                cleanup: Vec::new(),
                reason: "withdraw unclaimed work".into(),
            },
        )
        .await
        .unwrap();
    s.a.wait_accepted(id, sdk::WAIT).await.unwrap();
    sdk::eventually(&s.bob.endpoint, || async {
        s.bob
            .endpoint
            .cancellation(s.space, request)
            .await
            .unwrap()
            .is_some()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hourly_summary_rechecks_cancellations_even_on_a_request_without_the_locator() {
    let _serial = SERIAL.lock().await;
    for cancel_count in [1, 2] {
        Box::pin(cancel_before_resume(cancel_count)).await;
    }
}

async fn cancel_before_resume(cancel_count: usize) {
    let s = Scenario::new(
        Mode::Notify {
            opt_ins: OptIns::default(),
            choice: DigestChoice::Summary,
            cadence: Cadence::Hourly,
        },
        false,
    )
    .await;
    // Start with the two contributions of an already prepared open-work
    // snapshot. A request arrival by itself is not an activity digest item.
    let requests = [peer_request(&s).await, peer_request(&s).await];
    let now = s.world.pki.now();
    let time = rtk_env::ManualClock::new(now);
    let sender = s.sender(Arc::new(time.clone()));
    assert!(
        !sender
            .pass(&s.registration, &s.aliases)
            .await
            .unwrap()
            .delivered
    );
    time.advance(DurationMs::from_hours(1));
    rtk_env::failpoints::set("executor.pb2", rtk_env::failpoints::Action::Error);
    let interrupted = sender.pass(&s.registration, &s.aliases).await;
    rtk_env::failpoints::remove("executor.pb2");
    assert!(!interrupted.unwrap().delivered);
    let flight = s.registration.flight().await.unwrap().unwrap();
    assert_eq!(flight.ids().len(), 2);
    for request in requests.into_iter().take(cancel_count) {
        withdraw(&s, request).await;
        let retained = s
            .bob
            .endpoint
            .request_message(s.space, request)
            .await
            .unwrap();
        if cancel_count == 1 {
            assert_ne!(retained, flight.source);
        }
        s.bob.endpoint.message_facts(retained).await.unwrap();
        assert!(
            s.bob
                .endpoint
                .request_result(s.space, request)
                .await
                .unwrap()
                .is_none()
        );
    }
    for _ in 0..3 {
        time.advance(DurationMs::from_mins(1));
        sender.pass(&s.registration, &s.aliases).await.unwrap();
    }
    assert!(s.registration.pending().await.unwrap().is_empty());
    assert_eq!(s.fake.count(), 2 - cancel_count);
    if cancel_count == 1 {
        assert_eq!(s.notices()[0]["count"], "1");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hourly_summary_counts_only_messages_in_the_activity_digest() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new(
        Mode::Notify {
            opt_ins: OptIns::default(),
            choice: DigestChoice::Summary,
            cadence: Cadence::Hourly,
        },
        false,
    )
    .await;
    s.peer_says("progress").await;
    let request = peer_request(&s).await;
    let time = rtk_env::ManualClock::new(s.world.pki.now());
    let sender = s.sender(Arc::new(time.clone()));
    let collected = sender.pass(&s.registration, &s.aliases).await.unwrap();
    assert_eq!(collected.observed, 1);
    assert!(!collected.delivered);
    withdraw(&s, request).await;
    time.advance(DurationMs::from_hours(1));
    assert!(
        sender
            .pass(&s.registration, &s.aliases)
            .await
            .unwrap()
            .delivered
    );
    let notices = s.notices();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0]["event"], "digest");
    assert_eq!(notices[0]["count"], "1");
    assert!(s.registration.pending().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_notice_has_only_the_fixed_words_and_a_resolvable_locator() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new(immediate(), true).await;
    let thread = s
        .alice
        .endpoint
        .space_info(s.space)
        .await
        .unwrap()
        .main_thread;
    let handle = rtk_types::SecretHandle::new(
        SecretHandleId::from_bytes([19; 16]),
        "production deploy token".into(),
        rtk_types::SecretKind::Token,
        Vec::new(),
        None,
        s.world.pki.now().saturating_add(DurationMs::from_days(1)),
        Vec::new(),
    );
    let compose = rtk_sdk::Compose::new(
        s.space,
        thread,
        rtk_proto::Payload::Secret(rtk_proto::SecretPayload {
            handle,
            envelopes: vec![rtk_proto::SecretEnvelope {
                device: s.bob.endpoint.device(),
                custodian_key: rtk_crypto::X25519Secret::generate(
                    &mut rtk_crypto::SeededRng::from_u64(9),
                )
                .public_key(),
                envelope: rtk_crypto::HpkeEnvelope {
                    enc: [5; 32],
                    ciphertext: vec![6; 48],
                },
            }],
            policy: vec![1, 2, 3],
            authority: None,
        }),
    );
    let id = s.alice.endpoint.send(compose).await.unwrap();
    let seq = s.a.wait_accepted(id, sdk::WAIT).await.unwrap();
    sdk::eventually(&s.bob.endpoint, || async {
        s.bob.endpoint.space_info(s.space).await.unwrap().cursor >= seq
    })
    .await;
    assert!(
        s.sender(clock())
            .pass(&s.registration, &s.aliases)
            .await
            .unwrap()
            .delivered
    );
    let mut notices = s.notices();
    assert_eq!(notices.len(), 1);
    let notice = &mut notices[0];
    let locator = notice["locator"].as_str().unwrap().to_owned();
    assert_eq!(
        *notice,
        serde_json::json!({
            "placeholder":"A sealed secret was shared here. Open it in a native client,",
            "locator":locator
        })
    );
    assert!(
        matches!(s.bob.endpoint.resolve_locator(locator).await.unwrap(),
        rtk_sdk::LocatorResolution::Resolved(m) if m.seq == seq && m.space == s.space)
    );
    notice["placeholder"] = "untrusted text".into();
    assert!(rtk_bridges::notice::validate(&serde_json::to_vec(notice).unwrap()).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn losing_the_platform_reply_retries_the_notice_and_counts_the_duplicate() {
    let _serial = SERIAL.lock().await;
    lost_reply(Scenario::new(immediate(), true).await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_reply_rechecks_each_notice_gate_on_postgres() {
    let _serial = SERIAL.lock().await;
    let Some((primary, authority, evidence, _cluster)) = sdk::pg::broker_stores().await else {
        return;
    };
    let world = deployment::Deployment::with_stores(
        clock(),
        deployment::SEED,
        primary,
        authority,
        evidence,
        tempfile::tempdir().unwrap(),
    )
    .await;
    lost_reply(Scenario::in_world(world, Platform::Slack, immediate(), true).await).await;
}

async fn lost_reply<P, J>(mut s: Scenario<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
    J: rtk_store::JournalStore + Clone + 'static,
{
    let sink = Arc::new(rtk_env::MemorySink::new());
    s.registration = s.registration.with_trace(sink.clone());
    s.peer_says("heard twice").await;
    s.fake.lose_next_reply();
    let sender = s.sender(clock());
    let pass = sender.pass(&s.registration, &s.aliases).await.unwrap();
    assert!(pass.delivered, "{pass:?}");
    assert_eq!(s.fake.count(), 2);
    assert_eq!(s.notices()[0], s.notices()[1]);
    // Digest assembly has its own live checks. From notice creation on,
    // expect admission, kind, registration and flight per transport call.
    use rtk_bridges::trace::{GATE, replay};
    let live = "runtime.bridge.live";
    let records = sink.take();
    assert_eq!(
        records
            .iter()
            .map(|row| row.machine.as_str())
            .skip_while(|machine| *machine == live)
            .collect::<Vec<_>>(),
        [GATE, live, GATE, GATE, GATE, live, GATE, GATE, GATE]
    );
    for row in records.iter().filter(|row| row.machine == GATE) {
        assert_eq!(row.decision, replay(row, Default::default()).unwrap());
        assert!(
            rtk_codec::from_slice::<Result<(), rtk_types::Outcome>>(&row.decision)
                .unwrap()
                .is_ok()
        );
    }
    s.b.synchronize_evidence(s.carrier).await.unwrap();
    let ledger = s
        .bob
        .endpoint
        .disclosures(s.carrier, None, 10)
        .await
        .unwrap();
    assert_eq!(ledger.len(), 2);
    let request = ledger
        .iter()
        .find_map(|row| row.outcome.as_ref())
        .unwrap()
        .statement
        .request_id;
    let runner = rtk_sdk::EffectRunner::new(s.bob.endpoint.clone());
    assert_eq!(runner.duplicates(s.carrier, request).await.unwrap(), 1);
    assert_eq!(runner.attempts(s.carrier, request).await.unwrap().len(), 2);
    assert!(
        !sender
            .pass(&s.registration, &s.aliases)
            .await
            .unwrap()
            .delivered
    );
    assert_eq!(s.fake.count(), 2);
    let counted = s.store.possible_duplicates(s.registration.config().id);
    assert_eq!(counted.await.unwrap(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn periodic_summary_counts_only_work_still_open_and_repeats_it_until_closed() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new(
        Mode::Notify {
            opt_ins: OptIns::default(),
            cadence: Cadence::Hourly,
            choice: DigestChoice::Summary,
        },
        false,
    )
    .await;
    let poster = &s.alice.endpoint;
    let thread = poster.space_info(s.space).await.unwrap().main_thread;
    let ask = async || {
        let lifetime = DurationMs::from_hours(4);
        let capability = poster
            .request_capability(s.space, "send".into(), lifetime)
            .await
            .unwrap();
        let (id, request) = poster
            .request(rtk_sdk::RequestSpec {
                space: s.space,
                thread,
                op: "send".into(),
                args: Vec::new(),
                capability,
                deadline: poster.now().saturating_add(lifetime),
                parent: None,
                audience: rtk_proto::Audience::Principals([s.bob.principal].into()),
                wake: rtk_types::WakeLevel::None,
                wake_targets: Default::default(),
            })
            .await
            .unwrap();
        let seq = s.a.wait_accepted(id, sdk::WAIT).await.unwrap();
        sdk::eventually(&s.bob.endpoint, || async {
            s.bob.endpoint.space_info(s.space).await.unwrap().cursor >= seq
        })
        .await;
        request
    };
    let cancel = async |request| {
        let id = poster
            .safety_control(
                s.space,
                rtk_delivery::SafetyCommand::Cancel {
                    request,
                    cleanup: Vec::new(),
                    reason: "no longer needed".into(),
                },
            )
            .await
            .unwrap();
        let seq = s.a.wait_accepted(id, sdk::WAIT).await.unwrap();
        sdk::eventually(&s.bob.endpoint, || async {
            s.bob.endpoint.space_info(s.space).await.unwrap().cursor >= seq
        })
        .await;
    };
    s.peer_says("initial message").await;
    let first = ask().await;
    let second = ask().await;
    let manual = rtk_env::ManualClock::new(s.world.pki.now());
    let sender = s.sender(Arc::new(manual.clone()));
    let pass = || sender.pass(&s.registration, &s.aliases);
    assert!(!pass().await.unwrap().delivered);
    cancel(first).await;
    for n in 1..=2 {
        manual.advance(DurationMs::from_hours(1));
        let report = pass().await.unwrap();
        assert!(report.delivered, "{report:?}");
        let notices = s.notices();
        assert_eq!(notices.len(), n * 2 - 1);
        assert_eq!(notices.last().unwrap()["event"], "request");
        assert_eq!(notices.last().unwrap()["count"], "1");
        assert!(pass().await.unwrap().delivered);
        let notices = s.notices();
        assert_eq!(notices.len(), n * 2);
        assert_eq!(notices.last().unwrap()["event"], "digest");
        assert_eq!(notices.last().unwrap()["count"], "1");
        assert!(!pass().await.unwrap().delivered);
        s.peer_says("next interval").await;
        assert!(!pass().await.unwrap().delivered);
    }
    manual.advance(DurationMs::from_hours(1));
    rtk_env::failpoints::set("executor.pb2", rtk_env::failpoints::Action::Error);
    let interrupted = pass().await;
    rtk_env::failpoints::remove("executor.pb2");
    assert!(!interrupted.unwrap().delivered);
    assert!(s.registration.flight().await.unwrap().is_some());
    cancel(second).await;
    // Resume the recorded attempt after backoff. No stale request count may escape,
    // and the independent ordinary message still goes out exactly once.
    for _ in 0..3 {
        manual.advance(DurationMs::from_mins(3));
        if pass().await.unwrap().delivered {
            break;
        }
    }
    assert_eq!(s.fake.count(), 5);
    assert_eq!(s.notices()[4]["event"], "digest");
    assert!(!pass().await.unwrap().delivered);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removal_after_backup_stops_a_sender_with_a_live_local_copy() {
    use rtk_broker::wire::{NotifyRemove, NotifyRemoved};
    use rtk_types::{HasOutcome, Outcome};

    let _serial = SERIAL.lock().await;
    let mut s = Scenario::new(immediate(), true).await;
    s.peer_says("before backup").await;
    assert!(
        s.sender(clock())
            .pass(&s.registration, &s.aliases)
            .await
            .unwrap()
            .delivered
    );
    s.peer_says("still pending at backup").await;
    let backup = s.world.dir.path().join("backup.db");
    rusqlite::Connection::open(s.world.dir.path().join("primary.db"))
        .unwrap()
        .execute("VACUUM INTO ?1", [backup.to_str().unwrap()])
        .unwrap();

    // The broker acknowledges removal but this sender has not learned of it.
    let _: NotifyRemoved =
        s.b.request(
            &NotifyRemove {
                space: s.space,
                registration: s.journal_id,
            },
            sdk::WAIT,
        )
        .await
        .unwrap();
    sdk::stopped(&s.a).await;
    sdk::stopped(&s.b).await;
    s.world.restart_on(&backup).await;
    s.b = s.world.client(&s.bob).await;
    assert!(s.registration.is_live(s.world.pki.now()).await);
    let error = s
        .sender(clock())
        .pass(&s.registration, &s.aliases)
        .await
        .unwrap_err();
    assert_eq!(error.outcome(), Outcome::PolicyDenied);
    assert!(!s.registration.is_live(s.world.pki.now()).await);
    assert_eq!(s.fake.count(), 1);
}
