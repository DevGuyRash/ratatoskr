//! Operator metadata policy at the broker's network boundary (PRD §16.1).
mod common;
use common::*;
use rtk_broker::{
    MetadataExtension, SpacePolicy,
    metadata::Decision,
    wire::{Accepted, SpaceCreate, SpaceCreated},
};
use rtk_proto::{Card, Cursor, Frame, JoinMode, PublicHeader, SendAccepted, SessionResume, Signed};
use rtk_types::{Discoverability, Outcome, Seq, SpaceId, WakeLevel};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::oneshot;

on_both! {
    policy_isolation_delivery_and_retry => delivery;
    live_https_progress_without_federation => https_delivery;
    only_listed_covered_slots_move => ranking;
    coalesced_wakes_respect_the_second_ceiling => joined;
}

#[derive(Default)]
struct Policy {
    spaces: Vec<SpaceId>,
    fail: AtomicBool,
    urgent: Option<rtk_types::RequestId>,
    gate: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
}
impl MetadataExtension for Policy {
    fn covers(&self, space: SpaceId) -> bool {
        self.spaces.contains(&space)
    }
    fn generation(&self) -> Result<rtk_types::Generation, Outcome> {
        Ok(rtk_types::Generation(1))
    }
    fn ranks(&self, space: SpaceId) -> bool {
        self.covers(space)
    }
    fn decide(&self, header: &PublicHeader) -> Result<Decision, Outcome> {
        assert!(self.covers(header.space));
        if let Some((entered, resume)) = self.gate.lock().unwrap().take() {
            entered.send(()).unwrap();
            resume.blocking_recv().unwrap();
        }
        if let Some(first) = self.urgent {
            return Ok(Decision {
                wake_ceiling: (header.request_id != first).then_some(WakeLevel::Normal),
                ..Default::default()
            });
        }
        if self.fail.load(Ordering::Acquire) {
            return Err(Outcome::PolicyDenied);
        }
        Ok(Decision {
            wake_ceiling: Some(WakeLevel::None),
            per_minute: Some(1),
            cursor_unwoken: true,
        })
    }
    fn score(&self, card: &Card) -> Result<i32, Outcome> {
        match card.name.as_str() {
            "first" => Ok(-5),
            "last" if self.fail.load(Ordering::Acquire) => Err(Outcome::Failed),
            "last" => Ok(5),
            _ => panic!("outside the grant"),
        }
    }
}

async fn gated_broker(
    env: &Env,
    space: SpaceId,
) -> (
    TestBroker,
    Arc<Policy>,
    oneshot::Receiver<()>,
    oneshot::Sender<()>,
) {
    let (entered, running) = oneshot::channel();
    let (release, resume_policy) = oneshot::channel();
    let policy = Arc::new(Policy {
        spaces: vec![space],
        gate: Mutex::new(Some((entered, resume_policy))),
        ..Default::default()
    });
    let mut start = Start {
        metadata: Some(policy.clone()),
        ..Default::default()
    };
    start.limits.compute_threads = 1;
    let broker = env.start(start).await;
    assert!(broker.federation_addr.is_none());
    (broker, policy, running, release)
}

async fn delivery(env: Env) {
    let space = SpaceId::from_bytes(random16());
    let (broker, policy, running, release) = gated_broker(&env, space).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut member = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let reply = owner
        .call(&SpaceCreate {
            space,
            epoch: 0,
            policy: SpacePolicy::new_private(owner.id.principal),
            retention: None,
        })
        .await;
    open_or_refusal::<SpaceCreated>(&reply).unwrap();
    let seq = add_members(&mut owner, space, 0, &[&member.id]).await;
    resume(&mut member, space, 0).await;
    items_through(&mut member, seq, WAIT).await;
    resume(&mut owner, space, 0).await;
    items_through(&mut owner, seq, WAIT).await;
    let (elsewhere, added) = space_with(&mut owner, &mut []).await;
    let spec = Spec::text().wake(WakeLevel::Urgent, [member.id.principal]);
    let send = message(&owner.id, space, 1, &spec, b"routed");
    let frame = owner.frame(&send);
    let corr = frame.corr;
    owner.send_frames(vec![frame]).await;
    tokio::time::timeout(WAIT, running).await.unwrap().unwrap();
    // The same socket must still carry both requests and deliveries while
    // the only policy worker is occupied.
    let independent = tokio::time::timeout(WAIT, send_text(&mut owner, elsewhere, 1, b"other"))
        .await
        .unwrap();
    assert_eq!(independent.annotation.statement.seq.0, added + 1);
    assert_eq!(
        items(&mut owner, 1, WAIT).await[0].body().unwrap(),
        b"other"
    );
    release.send(()).unwrap();
    let reply = owner.response(corr).await.unwrap();
    let first: SendAccepted = open_or_refusal(&reply).unwrap();
    assert!(first.wake.is_some());
    let got = items(&mut member, 1, WAIT).await;
    assert_seqs(&got, &broker.key, &[seq + 1]);
    assert_eq!(got[0].body().unwrap(), b"routed");
    assert_eq!(got[0].annotation().statement.wake_granted, WakeLevel::None);
    let next = message(&owner.id, space, 1, &Spec::text(), b"again");
    assert_eq!(refused(&owner.call(&next).await), Outcome::Overloaded);
    policy.fail.store(true, Ordering::Release);
    assert_eq!(refused(&owner.call(&next).await), Outcome::PolicyDenied);
    let retry: SendAccepted = open_or_refusal(&owner.call(&send).await).unwrap();
    assert!(retry.deduplicated);
    assert_eq!(first.annotation, retry.annotation);
    broker.stop().await;
}

async fn https_delivery(env: Env) {
    let space = SpaceId::from_bytes(random16());
    let elsewhere = SpaceId::from_bytes(random16());
    let (broker, _, running, release) = gated_broker(&env, space).await;
    let id = env.org.identity();
    let mut client = Https::new(broker.addr, &env.ca);
    client.establish(&id).await.unwrap();
    let create = |space| SpaceCreate {
        space,
        epoch: 0,
        policy: SpacePolicy::new_private(id.principal),
        retention: None,
    };
    let subscribe = SessionResume {
        cursors: vec![
            Cursor {
                space,
                after: Seq(0),
            },
            Cursor {
                space: elsewhere,
                after: Seq(0),
            },
        ],
    };
    let setup = client
        .frames(vec![
            Frame::wrap(1, &create(space)).unwrap(),
            Frame::wrap(2, &create(elsewhere)).unwrap(),
            Frame::wrap(3, &subscribe).unwrap(),
        ])
        .await;
    open_or_refusal::<SpaceCreated>(&setup[0]).unwrap();
    open_or_refusal::<SpaceCreated>(&setup[1]).unwrap();
    open_or_refusal::<Accepted>(&setup[2]).unwrap();

    // Put the covered space first in the same signed POST. Its policy cannot
    // finish until the other send has been acknowledged and delivered.
    let slow = message(&id, space, 0, &Spec::text(), b"routed");
    let fast = message(&id, elsewhere, 0, &Spec::text(), b"other");
    let requests = vec![
        Frame::wrap(11, &slow).unwrap(),
        Frame::wrap(12, &fast).unwrap(),
    ];
    let independent = tokio::time::timeout(WAIT, async {
        let reply = client
            .authed(
                "POST",
                "/v1/frames?live=1",
                rtk_codec::to_vec(&requests).unwrap(),
            )
            .await;
        assert_eq!(reply.status, 200);
        let answers: Vec<Frame> = rtk_codec::from_slice(&reply.body).unwrap();
        running.await.unwrap();
        assert!(answers.is_empty());
        let (mut accepted, mut delivered) = (None, None);
        loop {
            for frame in client.poll(500).await {
                if frame.corr == 12 {
                    accepted = Some(open_or_refusal::<SendAccepted>(&frame).unwrap());
                } else if let Some(item @ Item::Message(_)) = Item::from_frame(&frame) {
                    item.annotation().verify(&broker.key).unwrap();
                    assert_eq!(item.space(), elsewhere);
                    assert_eq!(item.body().unwrap(), b"other");
                    delivered = Some(item.annotation().statement.message_ref());
                }
            }
            if let Some(reference) = &delivered
                && let Some(ack) = accepted.take()
            {
                assert_eq!(&ack.annotation.statement.message_ref(), reference);
                return ack;
            }
        }
    })
    .await
    .expect("the unrelated space progressed while the guest was blocked");
    release.send(()).unwrap();
    let deferred: SendAccepted = tokio::time::timeout(WAIT, async {
        loop {
            for frame in client.poll(500).await {
                if frame.corr == 11 {
                    return open_or_refusal(&frame).unwrap();
                }
            }
        }
    })
    .await
    .expect("the live session received the deferred answer");
    assert_eq!(deferred.annotation.statement.space, space);

    // Omitting the opt-in restores ordered answers even on this same session.
    let ordered = client
        .frames(vec![
            Frame::wrap(21, &slow).unwrap(),
            Frame::wrap(22, &fast).unwrap(),
        ])
        .await;
    assert_eq!(ordered.len(), 2);
    for (frame, corr, original) in [(&ordered[0], 21, deferred), (&ordered[1], 22, independent)] {
        assert_eq!(frame.corr, corr);
        let retry: SendAccepted = open_or_refusal(frame).unwrap();
        assert!(retry.deduplicated);
        assert_eq!(retry.receipt, original.receipt);
    }
    broker.stop().await;
}

async fn ranking(env: Env) {
    let spaces = [1, 2, 3].map(|i| SpaceId::from_bytes([i; 16]));
    let policy = Arc::new(Policy {
        spaces: vec![spaces[0], spaces[2]],
        ..Default::default()
    });
    let broker = env
        .start(Start {
            metadata: Some(policy.clone()),
            ..Default::default()
        })
        .await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    for (space, name) in spaces.into_iter().zip(["first", "middle", "last"]) {
        let mut policy = SpacePolicy::new_private(owner.id.principal);
        policy.visibility = Discoverability::Listed;
        policy.join_mode = JoinMode::RequestToJoin;
        policy.card = Some(space_card(&owner.id, space, name, "public"));
        let reply = owner
            .call(&SpaceCreate {
                space,
                epoch: 0,
                policy,
                retention: None,
            })
            .await;
        open_or_refusal::<SpaceCreated>(&reply).unwrap();
    }
    let https = Https::new(broker.addr, &env.ca);
    for (fail, names) in [
        (false, ["last", "middle", "first"]),
        (true, ["first", "middle", "last"]),
    ] {
        policy.fail.store(fail, Ordering::Release);
        let response = https
            .request("GET", "/v1/directory?q=public", Vec::new(), &[])
            .await;
        let cards: Vec<Signed<Card>> = rtk_codec::from_slice(&response.body).unwrap();
        assert_eq!(
            cards
                .iter()
                .map(|c| c.statement.name.as_str())
                .collect::<Vec<_>>(),
            names
        );
    }
    broker.stop().await;
}

async fn joined(env: Env) {
    let target = env.org.identity();
    let space = SpaceId::from_bytes(random16());
    let urgent = || Spec::text().wake(WakeLevel::Urgent, [target.principal]);
    let first = urgent();
    let mut start = Start {
        metadata: Some(Arc::new(Policy {
            spaces: vec![space],
            urgent: Some(first.request),
            ..Default::default()
        })),
        ..Default::default()
    };
    start.limits.wake_window_ms = 60_000;
    let broker = env.start(start).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let extra: Vec<_> = rtk_types::capabilities::lookup("wake.join")
        .map(|d| d.capability_id())
        .into_iter()
        .collect();
    let mut member = Client::connect_offering(broker.addr, &env.ca, &target, &extra).await;
    let reply = owner
        .call(&SpaceCreate {
            space,
            epoch: 0,
            policy: SpacePolicy::new_private(owner.id.principal),
            retention: None,
        })
        .await;
    open_or_refusal::<SpaceCreated>(&reply).unwrap();
    let seq = add_members(&mut owner, space, 0, &[&target]).await;
    resume(&mut member, space, 0).await;
    items_through(&mut member, seq, WAIT).await;
    let send = message(&owner.id, space, 1, &first, b"first");
    let accepted: SendAccepted = open_or_refusal(&owner.call(&send).await).unwrap();
    assert_eq!(accepted.wake, None);
    let got = items(&mut member, 1, WAIT).await;
    assert_eq!(
        got[0].annotation().statement.wake_granted,
        WakeLevel::Urgent
    );
    let send = message(&owner.id, space, 1, &urgent(), b"second");
    let accepted: SendAccepted = open_or_refusal(&owner.call(&send).await).unwrap();
    assert_eq!(
        accepted.wake,
        Some(Outcome::WakeDowngraded {
            reason: Some(rtk_types::WakeReason::RecipientPolicy)
        })
    );
    let frame = member.next(WAIT).await.unwrap();
    let delivery = if extra.is_empty() {
        frame.open::<rtk_proto::Deliver>().unwrap()
    } else {
        // Decode the optional wire contract independently so this test also
        // runs on builds whose protocol crate only knows ordinary Deliver.
        #[derive(serde::Serialize, serde::Deserialize)]
        struct Join {
            message: rtk_types::MessageRef,
            recipient: rtk_types::PrincipalId,
            level: WakeLevel,
        }
        #[derive(serde::Serialize, serde::Deserialize)]
        struct Joined {
            delivery: rtk_proto::Deliver,
            join: Signed<Join>,
        }
        assert_eq!(frame.op, "deliver.joined");
        let joined: Joined = rtk_codec::from_slice(&frame.body).unwrap();
        broker
            .key
            .verify(
                rtk_crypto::StatementClass::new(
                    "ratatoskr.wake-join",
                    rtk_crypto::KeyClass::Broker,
                ),
                &joined.join.statement,
                &joined.join.signature,
            )
            .unwrap();
        assert_eq!(joined.join.statement.level, WakeLevel::Normal);
        assert_eq!(joined.join.statement.recipient, target.principal);
        assert_eq!(
            joined.join.statement.message,
            joined.delivery.annotation.statement.message_ref()
        );
        joined.delivery
    };
    delivery.annotation.verify(&broker.key).unwrap();
    assert_eq!(delivery.annotation.statement.wake_granted, WakeLevel::None);
    assert_eq!(delivery.header.statement.wake_requested, WakeLevel::Urgent);
    broker.stop().await;
}
