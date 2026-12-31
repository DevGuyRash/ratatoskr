//! PRD §15.3 W6. Real broker, SDK, SQLite journals and HTTPS on loopback.
//! HTTPS receivers and platform policy inputs are fixtures.
#![cfg(target_os = "linux")]

#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-bridges/tests/support/enrollment.rs"]
mod enrollment;
#[path = "../../rtk-broker/tests/support/live_links.rs"]
mod live_links;
#[path = "support/ping_scale.rs"]
mod ping_scale;
#[path = "support/broker_pki.rs"]
mod pki;
#[path = "../../rtk-bridges/tests/support/registrations.rs"]
mod registrations;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
mod support;

use common::{
    Backend, Client, Env, Https, Start, Stores, TestBroker, WAIT, create_space, send_text,
};
use futures::{StreamExt, stream};
use rtk_bridges::{
    Platform,
    outbound::*,
    registration::{Mode, Registration},
    store::BridgeStore,
};
use rtk_delivery::OutboundKind;
use rtk_links::{LinkLevel, RetrievalMode};
use rtk_proto::{PrincipalKind, RegistrationKind, Scope};
use rtk_sdk::{BrokerClient, EffectRunner};
use rtk_store::JournalStore;
use rtk_types::*;
use rtk_webhooks::workers::Workers;
use std::{collections::BTreeSet, net::SocketAddr, time::Duration};
use tokio::time::{Instant, sleep_until};

async fn make_links(env: &Env, address: SocketAddr, count: usize) -> Vec<live_links::Made> {
    let id = env.org.identity();
    let offers = ["link.l1".parse().unwrap()];
    let mut owner = Client::connect_offering(address, &env.ca, &id, &offers).await;
    let space = create_space(&mut owner).await;
    let evidence =
        rtk_store::SqliteJournalStore::open(env.path(&Stores::main(env).evidence)).unwrap();
    let broker = rtk_broker::BrokerKeys::from_seed(&env.seed, "rtk.broker.kt")
        .unwrap()
        .broker_id();
    evidence
        .advance_generation(Scope::Space(space), Generation(1), broker)
        .await
        .unwrap();
    let mut links = Vec::new();
    for _ in 0..count {
        let made = live_links::make(
            &evidence,
            space,
            &id,
            broker,
            LinkLevel::L1,
            RetrievalMode::Repeatable,
            true,
        )
        .await;
        let created = live_links::call::<LinkId>(
            &mut owner,
            LinkLevel::L1,
            rtk_links::endpoint::CREATE,
            rtk_codec::to_vec(&made.creation).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(created, made.declaration.link);
        links.push(made);
    }
    owner.close().await;
    links
}

async fn fetch(env: &Env, address: SocketAddr, links: &[live_links::Made], reference: bool) {
    // The broker also holds ordinary misses until its LINK_LOOKUP deadline.
    // Only the smoke workload tolerates a transient miss after that long.
    const LINK_LOOKUP: Duration = Duration::from_millis(250);
    let start = Instant::now();
    // Ten independent readers, each below the ordinary 120/min per-address limit.
    let clients: Vec<_> = (1..=10)
        .map(|n| {
            let mut client = Https::new(address, &env.ca);
            client.local_address = Some([127, 0, 0, n].into());
            client
        })
        .collect();
    let requests = links.len() * 50;
    stream::iter(0..requests)
        .for_each_concurrent(16, |i| {
            let client = &clients[i % clients.len()];
            let made = &links[i % links.len()];
            async move {
                sleep_until(start + Duration::from_millis(60 * i as u64)).await;
                let path = live_links::url(made.declaration.link);
                let mut retries = if reference { 0 } else { 3 };
                let response = loop {
                    let sent = Instant::now();
                    let response = client.request("GET", &path, Vec::new(), &[]).await;
                    let elapsed = sent.elapsed();
                    if !reference || response.status != 200 {
                        eprintln!("W6 fetch {i} returned {} in {elapsed:?}", response.status);
                    }
                    if response.status != 404 || elapsed < LINK_LOOKUP || retries == 0 {
                        break response;
                    }
                    retries -= 1;
                };
                assert_eq!(
                    response.status,
                    200,
                    "W6 link expired at response time: {}",
                    common::now() >= made.declaration.expiry
                );
                assert_eq!(response.body, made.ciphertext);
            }
        })
        .await;
    eprintln!(
        "W6 fetched and compared {requests} ciphertexts across {} live links in {:?}",
        links.len(),
        start.elapsed()
    );
    if reference {
        assert!(start.elapsed() < Duration::from_secs(61));
    }
}

async fn check_rate_limit(env: &Env, address: SocketAddr, link: &live_links::Made) {
    let mut burst = Https::new(address, &env.ca);
    burst.local_address = Some([127, 0, 0, 11].into());
    let path = live_links::url(link.declaration.link);
    let start = Instant::now();
    for _ in 0..120 {
        assert_eq!(
            burst.request("GET", &path, Vec::new(), &[]).await.status,
            200
        );
    }
    assert_eq!(
        burst.request("GET", &path, Vec::new(), &[]).await.status,
        429
    );
    assert!(start.elapsed() < Duration::from_secs(60));
}

// Keep the sender on a runtime worker in every phase. Otherwise only the loaded
// samples include the change from the test thread to the worker scheduler.
async fn probe(
    mut client: Client,
    space: SpaceId,
    phase: u8,
    added: u64,
    count: u32,
) -> (Client, Vec<Duration>) {
    let start = Instant::now();
    let mut samples = Vec::new();
    for n in 0..count {
        let due = start + Duration::from_millis(50) * n;
        sleep_until(due).await;
        let mut bytes = [phase; 4096];
        bytes[..4].copy_from_slice(&n.to_be_bytes());
        let accepted = send_text(&mut client, space, 1, &bytes).await;
        assert_eq!(
            accepted.annotation.statement.seq.0,
            added + 1 + u64::from(count) * u64::from(phase - 1) + u64::from(n)
        );
        samples.push(due.elapsed());
    }
    if count == 1200 {
        support::measure("W6 scheduled to accepted", &mut samples);
    }
    (client, samples)
}

struct RateLimited {
    network: rtk_net::Network,
    origin: String,
}
impl PlatformTransport for RateLimited {
    fn origin(&self) -> &str {
        &self.origin
    }
    fn request(
        &self,
        delivery: &Delivery,
        registration: &Registration,
    ) -> rtk_bridges::Result<PlatformRequest> {
        registrations::slack_request(delivery, registration)
    }
    async fn send(
        &self,
        _: SecretHandleId,
        request: PlatformRequest,
        permit: &rtk_sdk::EffectPermit,
    ) -> rtk_sdk::CallResult {
        assert!(permit.disclosure.is_some());
        assert_eq!(request.path, "/api/chat.postMessage");
        let sent = rtk_net::HttpRequest::new(
            http::Method::POST,
            rtk_net::Destination::parse(&format!("{}{}", self.origin, request.path)).unwrap(),
            zeroize::Zeroizing::new(request.body),
        );
        let response = self
            .network
            .send(
                sent,
                rtk_net::Limits::default(),
                rtk_net::SendProgress::default(),
            )
            .await
            .unwrap();
        assert_eq!(response.status, http::StatusCode::TOO_MANY_REQUESTS);
        rtk_sdk::CallResult::Ambiguous(rtk_sdk::ExternalResponse {
            status: Some(429),
            body: Vec::new(),
        })
    }
}
impl BoundaryChecks for RateLimited {
    async fn check(
        &self,
        registration: &Registration,
        message: MessageRef,
        _: OutboundKind,
    ) -> rtk_bridges::Result<()> {
        if registration.config().space != message.space
            || registration.config().platform != Platform::Slack
        {
            return Err(Outcome::TargetMismatch.into());
        }
        Ok(())
    }
}

struct Mirrors {
    origin: rtk_testkit::WebhookSink,
    platform: RateLimited,
    owner: sdk::Member,
    executor: sdk::Member,
    author: BrokerClient,
    worker: BrokerClient,
    space: SpaceId,
    mirrors: Vec<Registration>,
    notify: Vec<Registration>,
    platform_workers: Workers,
}

// As in the bridge service, the operator chooses the space and discloses its placement.
async fn join_mirror(
    owner: &sdk::Member,
    author: &BrokerClient,
    executor: &sdk::Member,
    space: SpaceId,
) {
    let KeyCustody::OperatedBy(operator) = executor
        .endpoint
        .identity()
        .await
        .unwrap()
        .certificate
        .statement
        .key_custody
    else {
        panic!("mirror has an operator");
    };
    use rtk_labels::inventory::{
        Destination, DestinationId, DestinationKind, EgressDeclaration, Placement,
    };
    let mut destination = Destination {
        id: DestinationId([0; 16]),
        name: Platform::Slack.display_name().into(),
        kind: DestinationKind::Bridge {
            platform: Platform::Slack.name().into(),
            mode: rtk_proto::BridgeMode::Mirror,
        },
        placement: Placement::Service {
            operator: Some(operator),
            infrastructure: None,
        },
    };
    destination.id = destination.expected_id().unwrap();
    let bridge = &executor.endpoint;
    let declaration = EgressDeclaration {
        space,
        member: executor.principal,
        device: executor.device,
        policy_generation: rtk_types::Generation(0),
        issued_at: bridge.now(),
        refresh_interval: rtk_types::DurationMs::from_days(1),
        destinations: vec![destination],
        persists_plaintext_to_disk: true,
        user_backup: false,
        backup_includes_custodian_keys: false,
        unmediated_paths: Vec::new(),
        unknown_paths: Vec::new(),
    };
    bridge.prepare_join_egress(declaration).await.unwrap();
    let handoff = owner
        .endpoint
        .invite_handoff(None, space, executor.principal)
        .await
        .unwrap();
    let rtk_sdk::JoinDecision::Offer(offer) =
        bridge.consider_handoff(None, space, handoff).await.unwrap()
    else {
        panic!("the operator named this space");
    };
    owner
        .endpoint
        .prepare_introductions(author, None, space, executor.principal)
        .await
        .unwrap();
    let pending = owner.endpoint.admit(*offer).await.unwrap();
    author.wait_accepted(pending.commit, WAIT).await.unwrap();
    bridge
        .accept_handoff(space, owner.endpoint.welcome(pending).await.unwrap())
        .await
        .unwrap();
    sdk::eventually(bridge, || async {
        bridge.create_space_locator(space).await.is_ok()
    })
    .await;
    sdk::confirm_growth(owner, space).await;
}

impl Mirrors {
    async fn prepare(
        pki: &sdk::Pki,
        env: &Env,
        broker: &TestBroker,
        owner: sdk::Member,
        executor: sdk::Member,
        channels: u8,
    ) -> Self {
        let address = broker.addr;
        let start = |member: &sdk::Member| {
            BrokerClient::start_bootstrap(
                member.endpoint.clone(),
                pki::connector(
                    sdk::loopback_network(&env.ca, pki.clock.clone(), &[address.port()]),
                    address,
                ),
            )
        };
        sdk::introduce(&owner, &executor).await;
        for member in [&owner, &executor] {
            member.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
        }
        let author = start(&owner);
        let worker = start(&executor);
        author.connected(WAIT).await.unwrap();
        worker.connected(WAIT).await.unwrap();
        let space = owner
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
        owner.endpoint.publish_space(&author, space).await.unwrap();
        author.flush();
        worker.flush();
        join_mirror(&owner, &author, &executor, space).await;
        for member in [&owner, &executor] {
            member
                .endpoint
                .acknowledge_membership(space, None)
                .await
                .unwrap();
        }

        let store = BridgeStore::new(
            rtk_store::EndpointStore::open(env.path("bridges.db")).unwrap(),
            pki.pool.clone(),
        );
        let mut mirrors = Vec::new();
        let mut notify = Vec::new();
        let now = pki.now();
        let milestones = registrations::milestones();
        for n in 1..=channels * 11 {
            let mode = if n <= channels * 10 {
                registrations::notify_mode()
            } else {
                Mode::Mirror
            };
            let mut config =
                registrations::config(n, space, executor.principal, executor.device, mode, now);
            config.target = format!("channel-{n}");
            let authority = broker.running.authority();
            let kind = if n <= channels * 10 {
                let _: rtk_broker::wire::AuthorityAck = worker
                    .request(
                        &rtk_broker::wire::NotifyDeclare {
                            space,
                            registration: config.id,
                        },
                        WAIT,
                    )
                    .await
                    .unwrap();
                RegistrationKind::Notify
            } else {
                authority
                    .declare_registration(
                        space,
                        config.id,
                        RegistrationKind::Bridge,
                        executor.principal,
                    )
                    .await
                    .unwrap();
                RegistrationKind::Bridge
            };
            let journal = rtk_broker::registration::RegistrationJournal::new(
                authority,
                space,
                config.id,
                kind,
                rtk_bridges::registration::EndpointPublisher {
                    endpoint: &executor.endpoint,
                    client: &worker,
                },
            );
            let registration = Registration::create(
                config,
                registrations::checks(executor.principal, false),
                &milestones,
                store.clone(),
                &journal,
                now,
            )
            .await
            .unwrap();
            let registration = Registration::open(store.clone(), registration.config().id)
                .await
                .unwrap();
            if n <= channels * 10 {
                notify.push(registration);
            } else {
                mirrors.push(registration);
            }
        }
        let origin = rtk_testkit::WebhookSink::start(&env.ca).await;
        origin.set_reply(rtk_testkit::Reply::Fail(429));
        let dest = rtk_net::Destination::parse(&origin.url()).unwrap();
        let platform = RateLimited {
            network: sdk::loopback_network(&env.ca, pki.clock.clone(), &[dest.port()]),
            origin: dest.origin().as_str().to_owned(),
        };
        let platform_workers =
            Workers::new(rtkd_core::bridge_role::worker_limits(Platform::Slack)).unwrap();
        Self {
            origin,
            platform,
            owner,
            executor,
            author,
            worker,
            space,
            mirrors,
            notify,
            platform_workers,
        }
    }

    async fn rate_limited(&self, pki: &sdk::Pki, authority: rtk_broker::Authority, start: Instant) {
        let space = self.space;
        let thread = self
            .owner
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .main_thread;
        let runner = EffectRunner::new(self.executor.endpoint.clone());
        let policy = rtk_proto::DerivativePolicy {
            cross_post: rtk_proto::DerivativeValue::Allow,
            bridge_platforms: BTreeSet::from(["slack".into()]),
            ..Default::default()
        };
        let mut projections = rtk_policy::ProjectionStore::default();
        projections
            .accept(rtk_policy::ConsentProjection {
                principal: self.owner.principal,
                space,
                cg: 1,
                value: rtk_proto::DerivativeValue::Allow,
                bridge_attachments: self.mirrors.iter().map(|r| r.config().id).collect(),
                published_at: pki.now(),
                bridge_threads: Default::default(),
            })
            .unwrap();
        let text = "author approved mirror".to_owned();
        let source = self
            .owner
            .endpoint
            .send_text(space, thread, text.clone())
            .await
            .unwrap();
        self.author.wait_accepted(source, WAIT).await.unwrap();
        let message = self.owner.endpoint.sent_ref(source).await.unwrap();
        for (i, registration) in self.mirrors.iter().enumerate() {
            sleep_until(start + Duration::from_secs(i as u64 * 3)).await;
            for notice in &self.notify[i * 10..(i + 1) * 10] {
                let id = notice.config().id;
                assert_eq!(
                    authority.registration_owner(space, id).await.unwrap(),
                    Some((self.executor.principal, RegistrationKind::Notify))
                );
                assert!(
                    authority
                        .registration_removed(space, id)
                        .await
                        .unwrap()
                        .is_none()
                );
                assert!(matches!(notice.config().mode, Mode::Notify { .. }));
                assert!(notice.config().expires > pki.now());
            }
            let dispatch = Delivery::mirror(
                registration,
                MirrorInput {
                    message,
                    author: self.owner.principal,
                    policy: policy.clone(),
                    per_principal_burn: false,
                    origin: MessageOrigin::Native,
                    content: Content::Text {
                        text: text.clone(),
                        files: vec![],
                    },
                    locator: registrations::locator(),
                    thread: rtk_types::ThreadId::from_bytes([7; 16]),
                },
                registrations::bridge_auth(),
                &projections,
                pki.now(),
                rtk_types::defaults::CONSENT_FRESHNESS,
            )
            .unwrap();
            let op = dispatch.operation(Platform::Slack);
            let capability = self
                .owner
                .endpoint
                .grant_capability(
                    space,
                    self.owner.endpoint.device_key(),
                    [rtk_policy::Right::new(&op).unwrap()].into(),
                    DurationMs::from_mins(30),
                )
                .await
                .unwrap();
            let (outbox, request) = self
                .owner
                .endpoint
                .request(rtk_sdk::RequestSpec {
                    space,
                    thread,
                    op,
                    args: dispatch.arguments().unwrap(),
                    capability,
                    deadline: pki.now().saturating_add(DurationMs::from_hours(1)),
                    parent: None,
                    audience: rtk_proto::Audience::ThreadSubscribers,
                    wake: WakeLevel::Normal,
                    wake_targets: [self.executor.principal].into(),
                })
                .await
                .unwrap();
            let seq = self.author.wait_accepted(outbox, WAIT).await.unwrap();
            sdk::eventually(&self.executor.endpoint, || async {
                self.executor
                    .endpoint
                    .inbox()
                    .await
                    .unwrap()
                    .iter()
                    .any(|entry| entry.message.seq == seq)
            })
            .await;
            runner
                .claim(&self.worker, space, request, Generation(1))
                .await
                .unwrap();
            // Bridge chat is at-least-once. Three ambiguous calls open the
            // breaker. Its next permit is refused before any fourth POST.
            let error = dispatch
                .run(
                    registration,
                    &runner,
                    &self.worker,
                    request,
                    &self.platform,
                    &self.platform,
                    &self.platform_workers,
                    pki.clock.clone(),
                )
                .await
                .expect_err("the open breaker stops redelivery");
            assert_eq!(error.outcome(), Outcome::TargetUnavailable);
            assert!(
                self.platform_workers
                    .breaker_open(registration.config().id, pki.now())
            );
        }
        let deliveries = self.origin.deliveries();
        assert_eq!(deliveries.len(), self.mirrors.len() * 3);
        for reg in &self.mirrors {
            let cfg = reg.config();
            let posts = deliveries
                .iter()
                .filter(|sent| {
                    serde_json::from_slice::<serde_json::Value>(&sent.body).unwrap()["channel"]
                        == cfg.target
                })
                .count();
            assert_eq!(posts, 3);
        }
        eprintln!(
            "W6 {} active notify registrations, {} mirror breakers open after three HTTP 429 responses each over {:?}",
            self.notify.len(),
            self.mirrors.len(),
            start.elapsed()
        );
        if self.mirrors.len() == 20 {
            assert!(
                start.elapsed() >= Duration::from_secs(57)
                    && start.elapsed() < Duration::from_secs(61)
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "PRD §15.3 W6 requires a dedicated host, TLS sinks and a timed minute"]
async fn w6_webhooks_bridges_links() {
    workload(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w6_sinks_smoke() {
    workload(false).await;
}

async fn workload(reference: bool) {
    let (count, channels, registrations) = if reference {
        (1200, 20, 200)
    } else {
        (4, 1, 4)
    };
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (pki, anchor) = pki::broker_pki(&env);
    let owner = enrollment::enroll(&pki, 7801, PrincipalKind::Human).await;
    let executor = enrollment::enroll_bridge(&pki, 7802).await;
    // A service executes only what its operator lists.
    executor
        .endpoint
        .configure_consent(
            None,
            Some(rtk_policy::AgentConsentPolicy {
                own_org: Some(pki.org),
                operation_allow_list: ["rtk.bridges.slack.post".to_owned()].into(),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    let mut options = Start {
        trust: Some(vec![env.org.anchor.clone(), anchor]),
        ..Default::default()
    };
    options.limits.idle_timeout_ms = 1_800_000;
    let pings = ping_scale::Pings::new(&env, &mut options, registrations).await;
    let broker = env.start(options).await;
    let address = broker.addr;
    for member in [&owner, &executor] {
        let identity = member.endpoint.identity().await.unwrap();
        let entry = rtk_kt::KtEntry {
            principal: member.principal,
            devices: vec![identity.certificate.statement],
            custodian_keys: Vec::new(),
            controller_set: identity.credential.statement.controller_set.clone(),
            credentials: vec![identity.credential.statement],
            attributes: Vec::new(),
        };
        broker
            .running
            .kt_append(rtk_kt::LookupIdentifier::Principal(member.principal), entry)
            .await;
    }
    let mirrors = Mirrors::prepare(&pki, &env, &broker, owner, executor, channels).await;
    let mut sender = Client::connect(address, &env.ca, &env.org.identity()).await;
    let (space, added) = pings.space(&mut sender).await;
    let (sender, mut idle) = tokio::spawn(probe(sender, space, 1, added, count))
        .await
        .unwrap();
    let ids = pings.register(&env, &broker, space).await;
    let before = env
        .journal_head(common::Db::Evidence, Scope::Space(space))
        .await
        .position;
    let links = make_links(&env, address, channels.into()).await;
    let start = Instant::now();
    let traffic = tokio::spawn(probe(sender, space, 2, added, count));
    let load = async {
        let (timed, (), ()) = tokio::join!(
            traffic,
            fetch(&env, address, &links, reference),
            mirrors.rate_limited(&pki, broker.running.authority(), start),
        );
        if reference {
            assert!(start.elapsed() < Duration::from_secs(61));
            pings.check_active();
        }
        assert!(
            common::now() < links[0].declaration.expiry,
            "W6 link expired before the rate-limit probe"
        );
        check_rate_limit(&env, address, &links[0]).await;

        timed.unwrap()
    };
    // Cooldowns can start and end during the minute. Observe without
    // acquiring permits, and keep failures enabled throughout the load.
    let ((sender, loaded), ()) = tokio::join!(load, async {
        tokio::time::timeout(Duration::from_secs(600), pings.breakers(&broker, &ids))
            .await
            .expect("all failing receivers trip their breakers");
    });
    let cursors = added + u64::from(count) + 1..=added + 2 * u64::from(count);
    tokio::time::timeout(
        Duration::from_secs(1200),
        pings.drain(&env, &broker, space, &ids, cursors, before),
    )
    .await
    .expect("all pings catch up after recovery");
    let (sender, after) = tokio::spawn(probe(sender, space, 3, added, count))
        .await
        .unwrap();
    idle.extend(after);
    mirrors.author.close().await;
    mirrors.worker.close().await;
    sender.close().await;
    broker.stop().await;
    if !reference {
        return;
    }
    idle.sort_unstable();
    // Each binomial tail is at most 1.25% under independent sampling.
    // For exceedances above p99, use [14,36] of 2400 and [5,20] of 1200.
    let baseline = (idle[2363], idle[2386]);
    let traffic = (loaded[1179], loaded[1195]);
    eprintln!(
        "W6 pooled idle p99={:?} {baseline:?}, loaded p99={:?} {traffic:?}",
        idle[2375], loaded[1187]
    );
    if let Err(reason) = compare_p99(baseline, traffic) {
        panic!("W6: {reason}");
    }
}

fn compare_p99(
    (idle_low, idle_high): (Duration, Duration),
    (low, high): (Duration, Duration),
) -> Result<(), &'static str> {
    let minimum = low.as_nanos() * 100;
    let maximum = high.as_nanos() * 100;
    if minimum > idle_high.as_nanos() * 105 || maximum < idle_low.as_nanos() * 95 {
        Err("p99 changed")
    } else if idle_low.is_zero()
        || minimum < idle_high.as_nanos() * 95
        || maximum > idle_low.as_nanos() * 105
    {
        Err("not precise enough")
    } else {
        Ok(())
    }
}

#[test]
fn w6_requires_precision_even_when_the_point_estimates_match() {
    let ms = Duration::from_millis;
    let idle = (ms(100), ms(100));
    assert_eq!(compare_p99(idle, (ms(95), ms(105))), Ok(()));
    assert_eq!(
        compare_p99(idle, (ms(80), ms(120))),
        Err("not precise enough")
    );
    assert_eq!(
        compare_p99((ms(80), ms(120)), idle),
        Err("not precise enough")
    );
    assert_eq!(compare_p99(idle, (ms(106), ms(110))), Err("p99 changed"));
    assert_eq!(compare_p99(idle, (ms(80), ms(94))), Err("p99 changed"));
}
