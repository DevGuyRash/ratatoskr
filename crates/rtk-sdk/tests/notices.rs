//! Ordered broker notices and untrusted admission payloads (PRD §5, §8.5, §13.9).

mod common;

use common::{Member, WAIT, eventually};
use rtk_broker::wire::{AuthorityAck, BurnSubmit, Notice, NoticeDeliver};
use rtk_crypto::KeyStore;
use rtk_proto::{DeliveryAnnotation, Frame, FrameTransport, Signed, TransportError};
use rtk_sdk::{BrokerClient, Connector, SessionBatch};
use rtk_types::{Generation, HasOutcome, Outcome, PrincipalId, RequestId, Seq, SpaceId, WakeLevel};
use tokio::sync::mpsc;

struct InjectConnector<C> {
    inner: C,
    frames: Option<mpsc::Receiver<Frame>>,
    acknowledge_burn: bool,
}

struct InjectTransport<T> {
    inner: T,
    frames: mpsc::Receiver<Frame>,
    acknowledge_burn: bool,
    reply: Option<Frame>,
}

impl<C: Connector> Connector for InjectConnector<C> {
    type Transport = InjectTransport<C::Transport>;

    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let frames = self
            .frames
            .take()
            .ok_or(rtk_types::Outcome::TargetUnavailable)?;
        let (inner, exporter) = self.inner.connect().await?;
        Ok((
            InjectTransport {
                inner,
                frames,
                acknowledge_burn: self.acknowledge_burn,
                reply: None,
            },
            exporter,
        ))
    }
}

impl<T: FrameTransport> FrameTransport for InjectTransport<T> {
    fn max_frame_len(&self) -> usize {
        self.inner.max_frame_len()
    }

    async fn send(&mut self, frame: Frame) -> Result<(), TransportError> {
        if self.acknowledge_burn && SessionBatch::is(&frame) {
            let batch = SessionBatch::open(&frame).unwrap();
            if let Some(burn) = batch.statement.frames.iter().find(|f| f.is::<BurnSubmit>()) {
                // Model a committed request with a missing correlated notice. The underlying
                // fixture still authenticates the session and sequences ordinary messages.
                assert_eq!(batch.statement.frames.len(), 1);
                assert!(self.reply.is_none());
                self.reply = Some(
                    Frame::wrap(
                        burn.corr,
                        &AuthorityAck {
                            position: 1,
                            deduplicated: false,
                        },
                    )
                    .unwrap(),
                );
                return Ok(());
            }
        }
        self.inner.send(frame).await
    }

    async fn recv(&mut self) -> Result<Frame, TransportError> {
        if let Some(reply) = self.reply.take() {
            return Ok(reply);
        }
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
    Frame::wrap(
        0,
        &NoticeDeliver {
            annotation,
            notice,
            burn_proof: None,
        },
    )
    .unwrap()
}

#[tokio::test]
async fn notices_authenticate_initial_policy_epoch_and_sequencer_generation() {
    let pki = common::system_pki();
    let member = Member::enroll(&pki, 170, rtk_proto::PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    let info = member.endpoint.space_info(space).await.unwrap();
    let mut policy = rtk_broker::SpacePolicy::new_private(member.principal);
    policy.confidentiality = info.confidentiality;
    policy.visibility = info.discoverability;
    let mut initial: NoticeDeliver = notice(&pki, space, 1, Notice::Policy(Box::new(policy)))
        .open()
        .unwrap();
    initial.annotation.statement.epoch = info.epoch;
    initial.annotation.statement.generation = Generation(7);
    initial.annotation = Signed::sign(initial.annotation.statement.clone(), &pki.broker).unwrap();

    let mut changed_policy = initial.clone();
    let Notice::Policy(policy) = &mut changed_policy.notice else {
        unreachable!()
    };
    policy.visibility = rtk_types::Discoverability::Unlisted;
    changed_policy.annotation.statement.header_digest = changed_policy.notice.digest().unwrap();
    changed_policy.annotation =
        Signed::sign(changed_policy.annotation.statement, &pki.broker).unwrap();
    assert_eq!(
        member
            .endpoint
            .apply_initial_broker_notice(changed_policy)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let mut changed_epoch = initial.clone();
    changed_epoch.annotation.statement.epoch = info.epoch + 1;
    changed_epoch.annotation =
        Signed::sign(changed_epoch.annotation.statement, &pki.broker).unwrap();
    assert_eq!(
        member
            .endpoint
            .apply_initial_broker_notice(changed_epoch)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::EpochStale
    );
    assert_eq!(
        member.endpoint.space_info(space).await.unwrap().cursor,
        Seq(0)
    );
    member
        .endpoint
        .apply_initial_broker_notice(initial)
        .await
        .unwrap();
    let stale: NoticeDeliver = notice(
        &pki,
        space,
        2,
        Notice::BudgetSettled {
            request: RequestId::from_bytes([169; 16]),
            ledger: "generation-fence".into(),
            settlement: rtk_broker::budget::Settlement::Usage { actual: 0 },
        },
    )
    .open()
    .unwrap();
    assert_eq!(
        member
            .endpoint
            .apply_initial_broker_notice(stale.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );
    assert_eq!(
        member.endpoint.space_info(space).await.unwrap().cursor,
        Seq(1)
    );
    let mut current = stale;
    current.annotation.statement.generation = Generation(8);
    current.annotation = Signed::sign(current.annotation.statement, &pki.broker).unwrap();
    member
        .endpoint
        .apply_initial_broker_notice(current)
        .await
        .unwrap();
    assert_eq!(
        member.endpoint.space_info(space).await.unwrap().cursor,
        Seq(2)
    );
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
            acknowledge_burn: false,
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

async fn check_burn_correlation(
    header_matches: bool,
    authorization_matches: bool,
    authorized: bool,
) {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 175, rtk_proto::PrincipalKind::Human).await;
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
            acknowledge_burn: true,
        },
    );
    client.connected(WAIT).await.unwrap();
    let info = member.endpoint.space_info(space).await.unwrap();
    let id = member
        .endpoint
        .send_text(space, info.main_thread, "burn correlation target".into())
        .await
        .unwrap();
    assert_eq!(client.wait_accepted(id, WAIT).await.unwrap(), Seq(1));
    let target = member.endpoint.sent_ref(id).await.unwrap();
    let mut request = member.endpoint.request_burn(target).await.unwrap();
    let proof_request = if authorized {
        request.clone()
    } else {
        let stranger = Member::enroll(&pki, 176, rtk_proto::PrincipalKind::Human).await;
        member
            .endpoint
            .record_principal(stranger.facts.clone())
            .await
            .unwrap();
        Signed::sign(
            rtk_proto::BurnRequest {
                target,
                requester: stranger.device,
                requested_at: pki.now(),
            },
            &stranger
                .keystore
                .signing_key(rtk_sdk::DEVICE_KEY)
                .unwrap()
                .unwrap(),
        )
        .unwrap()
    };
    if !authorization_matches {
        // Both authorizations are valid, but only the submitted one can complete this call.
        // Distinct signed timestamps keep this test independent of apply-time validation.
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        request = member.endpoint.request_burn(target).await.unwrap();
        assert_ne!(request, proof_request);
    }
    let delivery = broker
        .log(space)
        .await
        .into_iter()
        .find(|delivery| delivery.annotation.statement.message_ref() == target)
        .unwrap();
    let tombstone = Signed::sign(
        rtk_proto::Tombstone {
            seq: target.seq,
            signed_header: delivery.header,
            burn_authorization: rtk_proto::BurnAuthorization::Explicit(proof_request),
            time: pki.now(),
        },
        &pki.broker,
    )
    .unwrap();
    let mut header_digest = target.header_digest;
    let authorization_ref = tombstone.statement.burn_authorization.digest().unwrap();
    if !header_matches {
        let mut bytes = *header_digest.as_bytes();
        bytes[0] ^= 1;
        header_digest = rtk_types::HeaderDigest::from_bytes(bytes);
    }
    let mut delivered: NoticeDeliver = notice(
        &pki,
        space,
        2,
        Notice::Burn(rtk_proto::BurnNotice {
            space,
            seq: target.seq,
            header_digest,
            trigger_class: rtk_proto::BurnTriggerClass::Explicit,
            authorization_ref,
        }),
    )
    .open()
    .unwrap();
    delivered.burn_proof = Some(Box::new((tombstone, delivery.annotation)));
    frames
        .send(Frame::wrap(0, &delivered).unwrap())
        .await
        .unwrap();
    // Establish that the signed notice was consumed before starting the request:
    // there is no race in which a later, matching notice can hide a missing correlation check.
    eventually(&member.endpoint, || async {
        member.endpoint.space_info(space).await.unwrap().cursor >= Seq(2)
    })
    .await;
    let erasure = member.endpoint.erasure(target).await.unwrap();
    if header_matches && authorized {
        assert!(
            matches!(erasure, rtk_sdk::Erasure::Burned | rtk_sdk::Erasure::Erased),
            "a global notice erases proactively, before any read or local burn request"
        );
    } else {
        assert_eq!(erasure, rtk_sdk::Erasure::Held);
        assert_eq!(
            member.endpoint.space_info(space).await.unwrap().state,
            rtk_sdk::SpaceState::Contradicted
        );
        assert_eq!(
            member
                .endpoint
                .send_text(space, info.main_thread, "must stop sending".into())
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
    }
    let result = client.burn(request).await;
    if header_matches && authorization_matches && authorized {
        assert_eq!(result.unwrap().statement.seq, Seq(2));
        assert_eq!(
            member.endpoint.body(target).await.unwrap_err().outcome(),
            Outcome::TargetBurned
        );
    } else {
        assert_eq!(
            result.unwrap_err().outcome(),
            Outcome::OutcomeUnknown { reason: None }
        );
    }
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn burn_does_not_accept_a_notice_for_another_authorization() {
    check_burn_correlation(true, false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn burn_does_not_accept_a_notice_for_another_header() {
    check_burn_correlation(false, true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_session_burn_completes_after_its_correlated_notice() {
    check_burn_correlation(true, true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unauthorized_burn_notice_preserves_the_copy_and_contradicts_the_space() {
    check_burn_correlation(true, true, false).await;
}
