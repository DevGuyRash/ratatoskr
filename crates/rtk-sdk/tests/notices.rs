//! Ordered broker notices and untrusted admission payloads (PRD §5, §8.5, §13.9).

mod common;

use common::{Member, WAIT, eventually};
use rtk_broker::wire::{Notice, NoticeDeliver};
use rtk_proto::{DeliveryAnnotation, Frame, FrameTransport, Signed, TransportError};
use rtk_sdk::{BrokerClient, Connector};
use rtk_types::{Generation, PrincipalId, RequestId, Seq, SpaceId, WakeLevel};
use tokio::sync::mpsc;

struct InjectConnector<C> {
    inner: C,
    frames: Option<mpsc::Receiver<Frame>>,
}

struct InjectTransport<T> {
    inner: T,
    frames: mpsc::Receiver<Frame>,
}

impl<C: Connector> Connector for InjectConnector<C> {
    type Transport = InjectTransport<C::Transport>;

    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let frames = self
            .frames
            .take()
            .ok_or(rtk_types::Outcome::TargetUnavailable)?;
        let (inner, exporter) = self.inner.connect().await?;
        Ok((InjectTransport { inner, frames }, exporter))
    }
}

impl<T: FrameTransport> FrameTransport for InjectTransport<T> {
    fn max_frame_len(&self) -> usize {
        self.inner.max_frame_len()
    }

    async fn send(&mut self, frame: Frame) -> Result<(), TransportError> {
        self.inner.send(frame).await
    }

    async fn recv(&mut self) -> Result<Frame, TransportError> {
        tokio::select! {
            Some(frame) = self.frames.recv() => Ok(frame),
            result = self.inner.recv() => result,
        }
    }
}

fn notice(pki: &common::Pki, space: SpaceId, seq: u64, notice: Notice) -> Frame {
    let annotation = Signed::sign(
        DeliveryAnnotation {
            space,
            seq: Seq(seq),
            generation: Generation(1),
            delivered_at: pki.now(),
            wake_granted: WakeLevel::None,
            header_digest: notice.digest().unwrap(),
            epoch: 0,
            franking_tag: rtk_crypto::FrankingTag([0; 32]),
        },
        &pki.broker,
    )
    .unwrap();
    Frame::wrap(0, &NoticeDeliver { annotation, notice }).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_sessions_apply_notices_in_order_and_skip_bad_join_payloads() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 171, rtk_proto::PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    let (frames, receiver) = mpsc::channel(8);
    let client = BrokerClient::start(
        member.endpoint.clone(),
        InjectConnector {
            inner: broker.connector(),
            frames: Some(receiver),
        },
    );
    client.connected(WAIT).await.unwrap();
    let session = client.status().borrow().clone();
    let info = member.endpoint.space_info(space).await.unwrap();
    let id = member
        .endpoint
        .send_text(space, info.main_thread, "before notices".into())
        .await
        .unwrap();
    assert_eq!(client.wait_accepted(id, WAIT).await.unwrap(), Seq(1));
    let mut policy = rtk_broker::SpacePolicy::new_private(member.principal);
    policy.generation = Generation(2);
    let later = notice(&pki, space, 4, Notice::Policy(Box::new(policy)));
    // A notice past a gap cannot acknowledge missing deliveries.
    member
        .endpoint
        .apply_initial_broker_notice(later.open().unwrap())
        .await
        .unwrap();
    assert_eq!(
        member.endpoint.space_info(space).await.unwrap().cursor,
        Seq(1)
    );
    frames.send(later).await.unwrap();
    frames
        .send(notice(
            &pki,
            space,
            2,
            Notice::JoinRequest {
                requester: PrincipalId::from_bytes([172; 16]),
                request: RequestId::from_bytes([173; 16]),
                sealed: vec![0xff],
            },
        ))
        .await
        .unwrap();
    frames
        .send(notice(
            &pki,
            space,
            3,
            Notice::BudgetSettled {
                request: RequestId::from_bytes([174; 16]),
                ledger: "notice-test".into(),
                settlement: rtk_broker::budget::Settlement::Usage { actual: 0 },
            },
        ))
        .await
        .unwrap();
    eventually(&member.endpoint, || async {
        member.endpoint.space_info(space).await.unwrap().cursor == Seq(4)
    })
    .await;
    assert!(
        member
            .endpoint
            .join_requests(space)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        client.status().borrow().clone(),
        session,
        "notices keep the original session live"
    );
    client.close().await;
}
