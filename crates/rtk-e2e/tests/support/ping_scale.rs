//! PRD §§15.3 W6, 17.3. Consume real broker worker deliveries. TestHost
//! supplies the policy decisions, evidence journals and a controllable retry clock.
//!
//! What this measures: 200 sinks fed from the broker's own `Webhooks` worker pool, through
//! `rtk_webhooks::dispatcher`, beside a space that sequences 1,200 messages. The ping webhooks a
//! broker ships with run elsewhere, one loop for each registration (`rtk-broker/src/ping_hook.rs`),
//! and nothing in production calls this dispatcher. So the run bounds what that pool costs
//! sequencing, and says nothing of 200 shipped ping workers (docs/FOLLOWUPS.md, "Webhooks").
use super::{
    common::{Identity, Item, TestBroker},
    hooks,
};
use rtk_broker::{Authority, FrameSink, PoolClass, SinkSession};
use rtk_env::Clock;
use rtk_proto::{Cursor, Frame, RegistrationKind};
use rtk_types::*;
use rtk_webhooks::{
    WebhookSigner,
    cloudevents::PingData,
    dispatcher::DeliveryJob,
    event::{EventId, FrozenEvent},
    registration::{Kind, Registration, Stance},
    rotation::SigningKeys,
    signing::NoMac,
    workers::Workers,
};
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::time::Instant;

pub struct Pings {
    fixture: hooks::driver::Fixture,
    registrations: Vec<Registration>,
    fail: bool,
    after: u64,
    done: AtomicUsize,
    source: String,
}

impl Pings {
    pub async fn prepare(
        broker: &TestBroker,
        space: SpaceId,
        member: &Identity,
        workers: Workers,
        after: u64,
        fail: bool,
    ) -> Arc<Self> {
        let mut fixture = hooks::driver::Fixture::at(space, member.device).await;
        fixture.dispatcher.workers = workers;
        let mut registrations = Vec::new();
        let authority = broker.running.authority();
        for n in if fail { 151..=200 } else { 1..=150 } {
            let mut config = hooks::driver::config(&fixture.origin.url, Kind::Ping, n);
            config.registrant = member.principal;
            config.space = space;
            config.device = member.device;
            config.stance = Stance::DuplicateTolerant;
            config.selector = "coalesced activity".into();
            authority
                .declare_registration(
                    space,
                    config.id,
                    RegistrationKind::Webhook,
                    member.principal,
                )
                .await
                .unwrap();
            registrations.push(fixture.with_config(config).await);
        }
        if fail {
            fixture
                .origin
                .sink
                .set_reply(rtk_testkit::Reply::DelayedFailure(Duration::from_millis(
                    125,
                )));
        }
        Arc::new(Self {
            fixture,
            registrations,
            fail,
            after,
            done: AtomicUsize::new(0),
            source: format!("https://{}/", broker.addr),
        })
    }

    pub async fn attach(self: &Arc<Self>, broker: &TestBroker, member: &Identity) -> SinkSession {
        let cursor = Cursor {
            space: self.registrations[0].config().space,
            after: Seq(self.after),
        };
        broker
            .running
            .attach_sink(PoolClass::Webhooks, member, vec![cursor], self.clone())
            .await
            .unwrap()
    }

    async fn dispatch(&self, authority: &Authority, device: DeviceId, index: usize, cursor: u64) {
        let fixture = &self.fixture;
        let registration = &self.registrations[index];
        let config = registration.config();
        assert_eq!(config.device, device);
        assert_eq!(
            authority
                .registration_owner(config.space, config.id)
                .await
                .unwrap(),
            Some((config.registrant, RegistrationKind::Webhook))
        );
        let id = EventId::new(format!("ping_{}_{cursor}", config.id)).unwrap();
        let event = FrozenEvent::ping(
            id,
            &self.source,
            fixture.clock.now(),
            PingData {
                subscription: config.id.to_string(),
                space: config.space_handle.clone(),
                cursor: Some(cursor),
                kind: None,
                wake_granted: None,
            },
            false,
        )
        .unwrap();
        let mut keys =
            SigningKeys::new(Generation(1), WebhookSigner::Ed25519(hooks::key()), 100).unwrap();
        let generation = keys.queue(event.id().clone()).unwrap();
        let mut job = DeliveryJob::new(
            registration,
            event,
            RequestId::from_bytes(*config.id.as_bytes()),
            generation,
            fixture.clock.now(),
        )
        .unwrap();
        fixture.host.admit(&job, &fixture.executor).await;
        let attempts = if self.fail { 2 } else { 1 };
        for n in 0..=attempts {
            let result = fixture
                .dispatcher
                .attempt(
                    &mut job,
                    registration,
                    &keys,
                    &fixture.executor,
                    &fixture.host,
                    &NoMac,
                    &mut rtk_crypto::rand_core::OsRng,
                )
                .await;
            if !self.fail {
                result.unwrap();
                assert_eq!(
                    job.machine().state(),
                    rtk_delivery::OutboundState::Acknowledged
                );
                break;
            }
            if n == attempts {
                assert_eq!(result.unwrap_err().outcome(), Outcome::Overloaded);
                break;
            }
            result.unwrap();
            assert_eq!(job.machine().state(), rtk_delivery::OutboundState::Queued);
            fixture.clock.set(job.machine().next_attempt_at().unwrap());
        }
        self.done.fetch_add(1, Ordering::Release);
    }

    pub async fn verify(&self, start: Instant) {
        tokio::time::timeout_at(start + Duration::from_secs(61), async {
            while self.done.load(Ordering::Acquire) < self.registrations.len() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("broker worker did not dispatch every ping");
        let elapsed = start.elapsed();
        let posts = self.fixture.origin.sink.deliveries();
        let copies = if self.fail { 2 } else { 1 };
        assert_eq!(posts.len(), copies * self.registrations.len());
        for (i, delivery) in posts.chunks(copies).enumerate() {
            let json: serde_json::Value = serde_json::from_slice(&delivery[0].body).unwrap();
            let config = self.registrations[i].config();
            assert_eq!(json["type"], "ratatoskr.activity");
            assert_eq!(json["source"], self.source);
            assert_eq!(json["data"]["subscription"], config.id.to_string());
            assert_eq!(
                json["data"]["cursor"],
                self.after + 1 + (1200 * i / self.registrations.len()) as u64
            );
            assert!(delivery.iter().all(|post| post.body == delivery[0].body));
        }
        eprintln!(
            "W6 {} {} registration callbacks, {} POSTs over {elapsed:?}",
            self.registrations.len(),
            if self.fail { "slow failing" } else { "healthy" },
            posts.len()
        );
        assert!(elapsed >= Duration::from_secs(58) && elapsed <= Duration::from_secs(61));
    }
}

impl FrameSink for Pings {
    fn key(&self) -> Vec<u8> {
        self.fixture.origin.url.as_bytes().to_vec()
    }
    fn deliver(
        &self,
        device: DeviceId,
        frames: Vec<Frame>,
        authority: Authority,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(async move {
            for item in frames.iter().filter_map(Item::from_frame) {
                let index = self.done.load(Ordering::Acquire);
                // Each subscription gets an actual accepted cursor from inside
                // the minute. No application frame is sent to the webhook.
                if index < self.registrations.len()
                    && item.seq()
                        == self.after + 1 + (1200 * index / self.registrations.len()) as u64
                {
                    self.dispatch(&authority, device, index, item.seq()).await;
                }
            }
            true
        })
    }
}
