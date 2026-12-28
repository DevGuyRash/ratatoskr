//! PRD §§15.3 W6, 17.3. Only the remote HTTPS receivers are fakes.
use super::{common::*, sdk};
use rtk_broker::wire::{PingHook, PingHookAction, PingHookStatus, SpaceCreate, SpaceCreated};
use rtk_proto::{ReceiptSubject, RegistrationKind, Scope};
use rtk_testkit::{Reply, WebhookSink};
use rtk_types::{DurationMs, RegistrationId, SpaceId};
use std::{sync::Arc, time::Duration};

pub struct Pings {
    sinks: Vec<WebhookSink>,
    owners: Vec<Identity>,
}

impl Pings {
    pub async fn new(env: &Env, options: &mut Start, count: usize) -> Self {
        let mut sinks = Vec::new();
        for _ in 0..count {
            sinks.push(WebhookSink::start(&env.ca).await);
        }
        let ports: Vec<_> = sinks.iter().map(|sink| sdk::port_of(&sink.url())).collect();
        options.member_network = Some(sdk::loopback_network(
            &env.ca,
            Arc::new(rtk_env::SystemClock),
            &ports,
        ));
        // Ten registrations per principal, below the per-space limit of sixteen.
        let owners = (0..count.div_ceil(10))
            .map(|_| env.org.identity())
            .collect();
        Self { sinks, owners }
    }

    pub async fn space(&self, sender: &mut Client) -> (SpaceId, u64) {
        let space = SpaceId::from_bytes(random16());
        let mut policy = rtk_broker::SpacePolicy::new_private(sender.id.principal);
        policy
            .roles
            .get_mut("member")
            .unwrap()
            .insert(rtk_policy::Right::new("webhook:register:ping").unwrap());
        open_or_refusal::<SpaceCreated>(
            &sender
                .call(&SpaceCreate {
                    space,
                    epoch: 0,
                    policy,
                    retention: None,
                })
                .await,
        )
        .unwrap();
        let added = add_members(sender, space, 0, &self.owners.iter().collect::<Vec<_>>()).await;
        (space, added)
    }

    pub async fn register(
        &self,
        env: &Env,
        broker: &TestBroker,
        space: SpaceId,
    ) -> Vec<RegistrationId> {
        let mut ids = Vec::new();
        for (owner, sinks) in self.owners.iter().zip(self.sinks.chunks(10)) {
            let mut client = Client::connect(broker.addr, &env.ca, owner).await;
            for sink in sinks {
                let registration = RegistrationId::from_bytes(random16());
                let declare = PingHook {
                    space,
                    action: PingHookAction::Declare {
                        registration,
                        sink_url: sink.url(),
                        expires: now().saturating_add(DurationMs::from_hours(2)),
                        signing: Default::default(),
                        kind: false,
                        wake_granted: false,
                    },
                };
                let status: PingHookStatus = open_or_refusal(&client.call(&declare).await).unwrap();
                let proof = status.challenge.unwrap();
                let uri: http::Uri = proof.url.parse().unwrap();
                sink.install_challenge(uri.path().to_owned(), proof.token);
                let verify = PingHook {
                    space,
                    action: PingHookAction::Verify(registration),
                };
                let status: PingHookStatus = open_or_refusal(&client.call(&verify).await).unwrap();
                assert_eq!(status.state, rtk_webhooks::registration::State::Verified);
                if ids.len().is_multiple_of(4) {
                    sink.set_reply(Reply::Fail(503));
                }
                ids.push(registration);
            }
            client.close().await;
        }
        ids
    }

    pub fn check_active(&self) {
        for sink in &self.sinks {
            assert!(
                !sink.deliveries().is_empty(),
                "no ping during the load minute"
            );
        }
    }

    pub async fn breakers(&self, broker: &TestBroker, ids: &[RegistrationId]) {
        let mut waiting: Vec<_> = ids.iter().enumerate().step_by(4).collect();
        while !waiting.is_empty() {
            waiting.retain(|&(i, id)| {
                if !broker.running.webhook_breaker_open(*id) {
                    return true;
                }
                let posts = self.sinks[i].deliveries();
                assert_eq!(posts.len(), 5);
                assert!(posts.iter().all(|post| post.body == posts[0].body));
                false
            });
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    pub async fn drain(
        &self,
        env: &Env,
        broker: &TestBroker,
        space: SpaceId,
        ids: &[RegistrationId],
        cursors: std::ops::RangeInclusive<u64>,
        before: u64,
    ) {
        let last = *cursors.end();
        for sink in &self.sinks {
            sink.set_reply(Reply::Ok);
        }
        assert_eq!(ids.len(), self.sinks.len());
        let mut sinks = self.sinks.iter();
        for (owner, chunk) in self.owners.iter().zip(ids.chunks(10)) {
            let mut client = Client::connect(broker.addr, &env.ca, owner).await;
            for &registration in chunk {
                let sink = sinks.next().unwrap();
                let inspect = PingHook {
                    space,
                    action: PingHookAction::Inspect(registration),
                };
                loop {
                    let posts = sink.deliveries();
                    if let Some(post) = posts.last() {
                        let event: serde_json::Value = serde_json::from_slice(&post.body).unwrap();
                        assert_eq!(event["type"], "ratatoskr.activity");
                        assert_eq!(
                            event["source"],
                            format!(
                                "ratatoskr:broker/{}",
                                data_encoding::HEXLOWER.encode(&broker.id.0)
                            )
                        );
                        assert_eq!(event["data"]["subscription"], registration.to_string());
                        assert!(cursors.contains(&event["data"]["cursor"].as_u64().unwrap()));
                        if event["data"]["cursor"] == last {
                            let status: PingHookStatus =
                                open_or_refusal(&client.call(&inspect).await).unwrap();
                            if let Some(receipt) = status.last_delivery
                                && let ReceiptSubject::Ping {
                                    registration: owner,
                                    event,
                                    ..
                                } = receipt.verify(&broker.key).unwrap().subject()
                                && *owner == registration
                                && event == post.headers["webhook-id"].to_str().unwrap()
                            {
                                break;
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
            client.close().await;
        }
        assert!(sinks.next().is_none());
        let posts: usize = self.sinks.iter().map(|sink| sink.deliveries().len()).sum();
        let entries = env
            .journal_head(Db::Evidence, Scope::Space(space))
            .await
            .position
            - before;
        eprintln!("W6 through cursor {last}: {posts} POSTs, {entries} evidence entries");
        assert_eq!(entries % 2, 0);
        // Each registration covers the whole stream, in pages of at most 64.
        // Five failed POSTs per fourth receiver precede successful catch-up.
        let messages = cursors.count();
        assert!(posts >= ids.len() * messages.div_ceil(64) + 5 * (ids.len() / 4));
        assert!(entries >= 2 * posts as u64);
        for &id in ids {
            broker
                .running
                .authority()
                .remove_registration(space, id, RegistrationKind::Webhook)
                .await
                .unwrap();
        }
    }
}
