//! PRD §15.3 W3. Hold a real SDK application frame until a concurrent
//! membership change commits. The broker and MLS endpoints handle recovery.
use super::{common::*, sdk, support};
use rtk_proto::{
    Frame, FrameTransport, Payload, PrincipalKind, Refused, SendAccepted, SendMessage,
    TransportError,
};
use rtk_sdk::{BrokerClient, Connector, SessionBatch, SpaceKind, WssConnector, WssTransport};
use rtk_types::{Kind, Outcome, SpaceId};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, watch};
use tokio::time::{Instant, sleep_until};

const CHANGES: u32 = 50;

#[derive(Default)]
struct Deliveries {
    delayed: BTreeSet<[u8; 16]>,
    rejected: BTreeSet<[u8; 16]>,
    accepted: BTreeSet<[u8; 16]>,
}

struct Gate {
    rotation: watch::Sender<u32>,
    first: Notify,
    deliveries: Mutex<Deliveries>,
}

struct Observed<T>(T, Arc<Gate>, BTreeMap<u64, [u8; 16]>);

impl Connector for Observed<WssConnector> {
    type Transport = Observed<WssTransport>;
    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let (wire, exporter) = self.0.connect().await?;
        Ok((Observed(wire, self.1.clone(), BTreeMap::new()), exporter))
    }
}

impl FrameTransport for Observed<WssTransport> {
    fn max_frame_len(&self) -> usize {
        self.0.max_frame_len()
    }
    async fn send(&mut self, frame: Frame) -> Result<(), TransportError> {
        if SessionBatch::is(&frame) {
            for attempt in SessionBatch::open(&frame).unwrap().statement.frames {
                if let Ok(request) = attempt.open::<SendMessage>()
                    && request.header.statement.kind == Kind::Text
                {
                    let key = request.header.statement.idempotency_key.0;
                    self.2.insert(attempt.corr, key);
                    let mut changes = self.1.rotation.subscribe();
                    let round = *changes.borrow_and_update();
                    if round < CHANGES && self.1.deliveries.lock().unwrap().delayed.insert(key) {
                        self.1.first.notify_one();
                        changes
                            .changed()
                            .await
                            .map_err(|_| TransportError::Closed)?;
                    }
                }
            }
        }
        self.0.send(frame).await
    }
    async fn recv(&mut self) -> Result<Frame, TransportError> {
        let frame = self.0.recv().await?;
        if let Some(key) = self.2.remove(&frame.corr) {
            let mut observed = self.1.deliveries.lock().unwrap();
            if frame
                .open::<Refused>()
                .is_ok_and(|reply| reply.outcome == Outcome::EpochStale)
            {
                observed.rejected.insert(key);
            } else if frame.open::<SendAccepted>().is_ok() {
                observed.accepted.insert(key);
            }
        }
        Ok(frame)
    }
}

async fn admit(
    pki: &sdk::Pki,
    owner: &sdk::Member,
    client: &BrokerClient,
    space: SpaceId,
    offline: &mut sdk::raw::RawDevice,
) {
    let invitation = owner
        .endpoint
        .invite(space, offline.principal)
        .await
        .unwrap();
    let offer = offline.offer(pki, invitation);
    let pending = owner.endpoint.admit(offer).await.unwrap();
    client.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = owner.endpoint.welcome(pending).await.unwrap();
    offline.join(pki, &welcome);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "PRD §15.3 W3 enrolls 225 devices and rotates a real 200-member MLS space"]
async fn w3_churn() {
    support::binary("rtk-broker", "rtk-broker").await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (pki, anchor) = super::broker_pki(&env);
    let state = env.path("broker");
    std::fs::create_dir_all(&state).unwrap();
    support::private(&state.join("broker.seed"), &env.seed);
    let owner = sdk::Member::enroll(&pki, 8201, PrincipalKind::Agent).await;
    let sender = sdk::Member::enroll(&pki, 8202, PrincipalKind::Agent).await;
    sdk::introduce(&owner, &sender).await;
    let mut offline: Vec<_> = (1..=223)
        .map(|i| sdk::raw::RawDevice::new(&pki, i))
        .collect();
    for (index, facts) in [&owner.facts, &sender.facts]
        .into_iter()
        .chain(offline.iter().map(|d| &d.facts))
        .enumerate()
    {
        let entry = rtk_kt::KtEntry {
            principal: facts.credential.statement.principal_id,
            devices: vec![facts.chain[0].certificate.statement.clone()],
            custodian_keys: Vec::new(),
            controller_set: facts.credential.statement.controller_set.clone(),
            credentials: vec![facts.credential.statement.clone()],
            attributes: Vec::new(),
        };
        std::fs::write(
            state.join(format!("kt-bootstrap-{index}.rce")),
            rtk_codec::to_vec(&entry).unwrap(),
        )
        .unwrap();
    }
    for (index, device) in offline.iter().enumerate() {
        for member in [&owner, &sender] {
            member
                .endpoint
                .record_principal(device.facts.clone())
                .await
                .unwrap();
        }
        if index % 50 == 49 {
            eprintln!("W3 provisioned {} offline identities", index + 1);
        }
    }
    let config = write_config_for(
        &env,
        &state,
        &Stores::main(&env),
        &[&anchor],
        "idle_timeout_ms = 1800000\n",
    );
    let (_server, address, mode) =
        support::Process::broker(&config, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    let network = sdk::loopback_network(&env.ca, pki.clock.clone(), &[address.port()]);
    let connector = || super::pki::connector(network.clone(), address);
    let refresh = async |position| {
        for member in [&owner, &sender] {
            member
                .endpoint
                .apply_feeds(pki.feeds(position))
                .await
                .unwrap();
        }
    };
    refresh(2).await;
    let gate = Arc::new(Gate {
        rotation: watch::channel(0).0,
        first: Notify::new(),
        deliveries: Mutex::default(),
    });
    let a = BrokerClient::start_bootstrap(owner.endpoint.clone(), connector());
    let b = BrokerClient::start_bootstrap(
        sender.endpoint.clone(),
        Observed(connector(), gate.clone(), BTreeMap::new()),
    );
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = owner
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Swarm),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    owner.endpoint.publish_space(&a, space).await.unwrap();
    a.flush();
    b.flush();
    sdk::join(&pki, &owner, &a, &sender, space).await;
    let mut roster = vec![&owner.facts, &sender.facts];
    for (index, member) in offline.iter_mut().enumerate() {
        for facts in &roster {
            member.know(facts);
        }
        if index < 198 {
            admit(&pki, &owner, &a, space, member).await;
            roster.push(&member.facts);
            if index % 25 == 24 {
                refresh(index as u64 + 3).await;
                eprintln!("W3 MLS membership={}", roster.len());
            }
        } else {
            // The first 197 offline devices remain throughout the measurement.
            roster.truncate(199);
        }
    }
    let info = owner.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.members.len(), 200);
    sdk::eventually(&sender.endpoint, || async {
        sender.endpoint.space_info(space).await.unwrap().epoch == info.epoch
    })
    .await;
    refresh(300).await;
    // A sender's exponential retry delay (§10.1) must not pace other members'
    // joins and leaves. Keep submitting during churn, then drain the outbox.
    let mut pending = Vec::new();
    let start = Instant::now();
    for i in 0..CHANGES {
        sleep_until(start + Duration::from_millis(1200) * i).await;
        sender
            .endpoint
            .acknowledge_membership(space, None)
            .await
            .unwrap();
        let text = format!("churn {i}");
        let id = sender
            .endpoint
            .send_text(space, info.main_thread, text.clone())
            .await
            .unwrap();
        pending.push((id, text));
        if i == 0 {
            tokio::time::timeout(WAIT, gate.first.notified())
                .await
                .unwrap();
        }
        let index = 197 + (i as usize).div_ceil(2);
        if i.is_multiple_of(2) {
            let removed = owner
                .endpoint
                .remove_device(space, offline[index].device)
                .await
                .unwrap();
            a.wait_accepted(removed, WAIT).await.unwrap();
        } else {
            admit(&pki, &owner, &a, space, &mut offline[index]).await;
        }
        gate.rotation.send_replace(i + 1);
        if i % 10 == 9 {
            eprintln!("W3 changes={} elapsed={:?}", i + 1, start.elapsed());
        }
    }
    let elapsed = start.elapsed();
    let mut sent = Vec::new();
    for (id, text) in pending {
        b.wait_accepted(id, Duration::from_secs(180)).await.unwrap();
        let reference = sender.endpoint.sent_ref(id).await.unwrap();
        sdk::eventually(&owner.endpoint, || async {
            owner.endpoint.space_info(space).await.unwrap().cursor >= reference.seq
        })
        .await;
        let received = owner.endpoint.visible_message(reference).await.unwrap();
        assert_eq!(received.author, sender.principal);
        assert!(matches!(received.payload,Payload::Text(body) if body.text==text));
        sent.push(reference);
    }
    let received: Vec<_> = owner
        .endpoint
        .history(space)
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| entry.sender == sender.principal && entry.kind == Kind::Text)
        .map(|entry| entry.message)
        .collect();
    assert_eq!(sent, received);
    assert_eq!(
        owner
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .members
            .len(),
        200
    );
    {
        let observed = gate.deliveries.lock().unwrap();
        assert!(!observed.delayed.is_empty());
        assert!(observed.delayed.is_subset(&observed.rejected));
        assert!(observed.rejected.is_subset(&observed.accepted));
        assert_eq!(observed.accepted.len(), CHANGES as usize);
        eprintln!(
            "W3 stale sends={} readable={} churn={elapsed:?} including retry drain={:?}",
            observed.rejected.len(),
            sent.len(),
            start.elapsed()
        );
    }
    a.close().await;
    b.close().await;
    assert!(elapsed <= Duration::from_secs(60));
}
