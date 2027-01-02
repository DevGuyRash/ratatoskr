//! Ordered broker notices, authorized burns and admission payloads (PRD §5, §8.5–§8.6, §13.9).

mod common;
#[path = "common/damage.rs"]
mod damage;

use common::{Member, WAIT, eventually};
use rtk_broker::wire::{AuthorityAck, BurnSubmit, Notice, NoticeDeliver};
use rtk_crypto::KeyStore;
use rtk_proto::{DeliveryAnnotation, Frame, FrameTransport, Signed, TransportError};
use rtk_sdk::{BrokerClient, Connector, SessionBatch};
use rtk_types::{Generation, HasOutcome, Outcome, PrincipalId, RequestId, Seq, SpaceId, WakeLevel};
use tokio::sync::{mpsc, watch};

struct InjectConnector<C> {
    inner: C,
    frames: Option<mpsc::Receiver<Frame>>,
    acknowledge_burn: bool,
    connect_calls: Option<watch::Sender<usize>>,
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
        if let Some(calls) = &self.connect_calls {
            calls.send_modify(|count| *count += 1);
        }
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
            wake_window: None,
            readmitted: None,
            proven_parent: None,
            request_hop_limit: None,
            claim_exhausted: false,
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
    Frame::wrap(0, &NoticeDeliver::new(annotation, notice, None)).unwrap()
}

/// The creator of a space may disclose links of it (§13.5), so the policy an endpoint publishes
/// for its own space names those rights for the owner.
fn grant_link_rights(policy: &mut rtk_broker::SpacePolicy) {
    policy.roles.get_mut("owner").unwrap().extend(
        [
            "declassify",
            "link:create:L0",
            "link:create:L1",
            "link:create:L2",
        ]
        .map(|right| rtk_policy::Right::new(right).unwrap()),
    );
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
    grant_link_rights(&mut policy);
    policy = common::as_published(&policy, member.principal);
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
    let request = RequestId::from_bytes([169; 16]);
    let stale: NoticeDeliver = notice(
        &pki,
        space,
        2,
        Notice::BudgetSettled {
            request,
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
    // §5.1, §18.4. The carrier can sign an old stamp or alter the notice
    // inside its own signed bundle. Neither supplies the missing position.
    let signed = member
        .endpoint
        .export_bundle(space, Seq(1), rtk_proto::MAX_BUNDLE_LEN, 100)
        .await
        .unwrap();
    let stamp = rtk_proto::UnverifiedBundle::decode(&signed[0])
        .unwrap()
        .verify(&member.endpoint.device_key())
        .unwrap()
        .manifest()
        .stamp;
    let exporter = member
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let file = |item: &NoticeDeliver, generation| {
        let stamp = rtk_proto::FreshnessStamp {
            sequencer_generation: Generation(generation),
            ..stamp
        };
        let item = rtk_proto::BundleItem::BrokerNotice(rtk_codec::to_vec(item).unwrap());
        rtk_proto::Bundle::seal(&exporter, member.device, space, stamp, 1, 1, vec![item])
            .unwrap()
            .encode()
            .unwrap()
    };
    let mut forged = current.clone();
    let Notice::BudgetSettled { ledger, .. } = &mut forged.notice else {
        unreachable!()
    };
    ledger.push('!');
    for (bytes, expected) in [
        (file(&current, 6), Outcome::BundleStale),
        (file(&forged, 8), Outcome::SignatureInvalid),
    ] {
        let report = member.endpoint.import_bundle(bytes).await.unwrap();
        assert_eq!(report.items[0].outcome, Some(expected));
        assert_eq!(
            member.endpoint.space_info(space).await.unwrap().cursor,
            Seq(1)
        );
        assert_eq!(
            member
                .endpoint
                .request_budget_settlement(space, request)
                .await
                .unwrap(),
            None
        );
    }
    let genuine = file(&current, 8);
    for _ in 0..2 {
        let report = member
            .endpoint
            .import_bundle(genuine.clone())
            .await
            .unwrap();
        assert_eq!(report.items[0].outcome, None);
    }
    assert_eq!(
        member.endpoint.space_info(space).await.unwrap().cursor,
        Seq(2)
    );
    let key = [space.as_bytes().as_slice(), request.as_bytes().as_slice()].concat();
    let expected = member
        .endpoint
        .request_budget_settlement(space, request)
        .await
        .unwrap();
    assert_eq!(
        expected,
        Some((
            "generation-fence".into(),
            rtk_broker::budget::Settlement::Usage { actual: 0 }
        ))
    );
    // P8: failed signatures, broken signed bindings and a record under the wrong request key
    // are faults of this endpoint's own storage.
    for mutation in 0..3 {
        let damage = damage::DamagedBody::record_changed(
            &member,
            "budget-settlement",
            key.clone(),
            |bytes| {
                let mut notice: NoticeDeliver = rtk_codec::from_slice(bytes).unwrap();
                if mutation == 1 {
                    notice.annotation.statement.epoch += 1;
                } else if let Notice::BudgetSettled {
                    request, ledger, ..
                } = &mut notice.notice
                {
                    if mutation == 0 {
                        ledger.push('!');
                    } else {
                        *request = RequestId::from_bytes([168; 16]);
                        notice.annotation.statement.header_digest = notice.notice.digest().unwrap();
                        notice.annotation =
                            Signed::sign(notice.annotation.statement, &pki.broker).unwrap();
                    }
                } else {
                    panic!("stored budget notice");
                }
                *bytes = rtk_codec::to_vec(&notice).unwrap();
            },
        );
        let error = member
            .endpoint
            .request_budget_settlement(space, request)
            .await
            .unwrap_err();
        assert!(matches!(error, rtk_sdk::SdkError::Store(_)), "{error:?}");
        damage.lift();
    }
    assert_eq!(
        member
            .endpoint
            .request_budget_settlement(space, request)
            .await
            .unwrap(),
        expected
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
            connect_calls: None,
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
    grant_link_rights(&mut policy);
    policy.generation = Generation(2);
    // The broker dates what it sequences in order (§18.5), whatever order it arrives in.
    let second = notice(
        &pki,
        space,
        2,
        Notice::JoinRequest {
            requester: PrincipalId::from_bytes([172; 16]),
            request: RequestId::from_bytes([173; 16]),
            sealed: vec![0xff],
        },
    );
    let third = notice(
        &pki,
        space,
        3,
        Notice::BudgetSettled {
            request: RequestId::from_bytes([174; 16]),
            ledger: "notice-test".into(),
            settlement: rtk_broker::budget::Settlement::Usage { actual: 0 },
        },
    );
    #[derive(serde::Serialize)]
    enum FutureNotice {
        NewKind(Vec<u8>),
    }
    #[derive(serde::Serialize)]
    struct Envelope {
        notice: FutureNotice,
        annotation: rtk_proto::SignedAnnotation,
        burn_proof: Option<()>,
    }
    let mut future = third.clone();
    let payload = FutureNotice::NewKind(b"opaque payload".to_vec());
    let mut statement = third.open::<NoticeDeliver>().unwrap().annotation.statement;
    statement.seq = Seq(4);
    statement.header_digest = rtk_types::HeaderDigest::from_bytes(
        rtk_proto::tagged_digest("ratatoskr.broker.notice", &payload).unwrap(),
    );
    let mut envelope = Envelope {
        notice: payload,
        annotation: Signed::sign(statement, &pki.broker).unwrap(),
        burn_proof: None,
    };
    future.body = rtk_codec::to_vec(&envelope).unwrap();
    assert_eq!(
        NoticeDeliver::unknown_position(&future),
        Some(envelope.annotation.clone())
    );
    envelope.notice = FutureNotice::NewKind(vec![0]);
    let mut damaged = future.clone();
    damaged.body = rtk_codec::to_vec(&envelope).unwrap();
    assert!(NoticeDeliver::unknown_position(&damaged).is_none());
    let later = notice(&pki, space, 5, Notice::Policy(Box::new(policy)));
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
    frames.send(future.clone()).await.unwrap();
    frames.send(second).await.unwrap();
    frames.send(third).await.unwrap();
    frames.send(future).await.unwrap();
    eventually(&member.endpoint, || async {
        member.endpoint.space_info(space).await.unwrap().cursor == Seq(5)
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

/// Position 3 waits behind a gap. `unknown`: the version before an update kept it, and did not know its kind.
#[cfg(feature = "test-support")]
async fn reader_kept_ahead(seed: u64, unknown: bool) {
    let pki = common::system_pki();
    let member = Member::enroll(&pki, seed, rtk_proto::PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    let settled = |seq| {
        let settled = Notice::BudgetSettled {
            request: RequestId::from_bytes([174; 16]),
            ledger: "notice-test".into(),
            settlement: rtk_broker::budget::Settlement::Usage { actual: 0 },
        };
        notice(&pki, space, seq, settled)
    };
    let apply = |frame: Frame| {
        member
            .endpoint
            .apply_initial_broker_notice(frame.open().unwrap())
    };
    let cursor = || async { member.endpoint.space_info(space).await.unwrap().cursor };
    let start = cursor().await.0;
    // Dated in the order of their positions.
    let second = settled(start + 1);
    let third = settled(start + 2);
    if unknown {
        member
            .endpoint
            .keep_as_unknown_notice(third.clone())
            .await
            .unwrap();
    } else {
        apply(third.clone()).await.unwrap();
    }
    assert_eq!(cursor().await.0, start, "it waits behind the gap");
    let filled = apply(second).await;
    let again = apply(third).await;
    assert_eq!(
        cursor().await.0,
        start + 2,
        "the gap was filled ({filled:?}), and the notice came again ({again:?})"
    );
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn reader_a_notice_kept_before_an_update_applies_after_it() {
    reader_kept_ahead(176, true).await;
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn reader_a_known_notice_kept_ahead_applies() {
    reader_kept_ahead(177, false).await;
}

/// From now on `member`'s card shows that the log does not list its device, so whoever does not know
/// the member already does not get to know it from a request either (§7.6).
async fn not_in_the_log(pki: &common::Pki, member: &Member) {
    let mut facts = member.facts.clone();
    facts.kt.push(pki.kt_entry(rtk_kt::KtEntry {
        principal: member.principal,
        devices: Vec::new(),
        custodian_keys: Vec::new(),
        credentials: Vec::new(),
        controller_set: None,
        attributes: Vec::new(),
    }));
    member.endpoint.record_principal(facts).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_notice_retries_recover_inputs_and_bound_attempts_without_holding_the_cursor() {
    let clock = rtk_env::ManualClock::new(rtk_types::Timestamp::from_millis(1_800_000_000_000));
    let pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, 177, rtk_proto::PrincipalKind::Human).await;
    let requester = Member::enroll(&pki, 178, rtk_proto::PrincipalKind::Human).await;
    not_in_the_log(&pki, &requester).await;
    let space = owner
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    let client = BrokerClient::start(owner.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let receiver = owner
        .endpoint
        .publish_admission_receiver(space)
        .await
        .unwrap();
    client.wait_accepted(receiver, WAIT).await.unwrap();
    let rotation = owner.endpoint.rotate_admission_key(space).await.unwrap();
    let mut seq = client.wait_accepted(rotation, WAIT).await.unwrap().0 + 1;
    let key = owner.endpoint.admission_public_key(space).await.unwrap();
    let request = RequestId::from_bytes([179; 16]);
    let sealed = requester
        .endpoint
        .prepare_join_request_with_key(
            space,
            request,
            key.clone(),
            "retry after identity and freshness recover".into(),
        )
        .await
        .unwrap();
    owner
        .endpoint
        .apply_initial_broker_notice(
            notice(
                &pki,
                space,
                seq,
                Notice::JoinRequest {
                    requester: requester.principal,
                    request,
                    sealed,
                },
            )
            .open()
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        owner.endpoint.space_info(space).await.unwrap().cursor,
        Seq(seq)
    );
    assert!(
        owner
            .endpoint
            .join_requests(space)
            .await
            .unwrap()
            .is_empty()
    );
    // Identity recovery alone is insufficient once the five-minute revocation head lapses.
    clock.advance(rtk_types::DurationMs::from_mins(6));
    owner
        .endpoint
        .record_principal(requester.facts.clone())
        .await
        .unwrap();
    assert!(
        owner
            .endpoint
            .join_requests(space)
            .await
            .unwrap()
            .is_empty()
    );
    owner.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    assert_eq!(
        owner
            .endpoint
            .join_request_info(request)
            .await
            .unwrap()
            .note,
        "retry after identity and freshness recover"
    );
    client.close().await;

    let lapsed = RequestId::from_bytes([180; 16]);
    let sealed = requester
        .endpoint
        .prepare_join_request_with_key(space, lapsed, key.clone(), "expired airlock request".into())
        .await
        .unwrap();
    clock.advance(rtk_types::defaults::AIRLOCK_WINDOW);
    owner.endpoint.apply_feeds(pki.feeds(3)).await.unwrap();
    assert_eq!(
        owner
            .endpoint
            .receive_join_request(sealed.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    seq += 1;
    owner
        .endpoint
        .apply_initial_broker_notice(
            notice(
                &pki,
                space,
                seq,
                Notice::JoinRequest {
                    requester: requester.principal,
                    request: lapsed,
                    sealed,
                },
            )
            .open()
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        owner.endpoint.space_info(space).await.unwrap().cursor,
        Seq(seq)
    );
    assert!(
        owner
            .endpoint
            .join_requests(space)
            .await
            .unwrap()
            .is_empty()
    );

    let valid = RequestId::from_bytes([181; 16]);
    let sealed = requester
        .endpoint
        .prepare_join_request_with_key(
            space,
            valid,
            key.clone(),
            "valid after the lapsed notice".into(),
        )
        .await
        .unwrap();
    seq += 1;
    owner
        .endpoint
        .apply_initial_broker_notice(
            notice(
                &pki,
                space,
                seq,
                Notice::JoinRequest {
                    requester: requester.principal,
                    request: valid,
                    sealed,
                },
            )
            .open()
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        owner
            .endpoint
            .join_request_info(valid)
            .await
            .unwrap()
            .request,
        valid
    );

    // Repeated refreshes cannot keep an unknown requester in the retry set indefinitely.
    let unknown = Member::enroll(&pki, 179, rtk_proto::PrincipalKind::Human).await;
    not_in_the_log(&pki, &unknown).await;
    let exhausted = RequestId::from_bytes([182; 16]);
    let sealed = unknown
        .endpoint
        .prepare_join_request_with_key(space, exhausted, key, "bounded transient failure".into())
        .await
        .unwrap();
    seq += 1;
    owner
        .endpoint
        .apply_initial_broker_notice(
            notice(
                &pki,
                space,
                seq,
                Notice::JoinRequest {
                    requester: unknown.principal,
                    request: exhausted,
                    sealed,
                },
            )
            .open()
            .unwrap(),
        )
        .await
        .unwrap();
    for position in 4..14 {
        owner
            .endpoint
            .apply_feeds(pki.feeds(position))
            .await
            .unwrap();
    }
    owner
        .endpoint
        .record_principal(unknown.facts)
        .await
        .unwrap();
    assert_eq!(
        owner
            .endpoint
            .join_request_info(exhausted)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotFound
    );
    assert_eq!(owner.endpoint.join_requests(space).await.unwrap().len(), 1);
    seq += 1;
    owner
        .endpoint
        .apply_initial_broker_notice(
            notice(
                &pki,
                space,
                seq,
                Notice::BudgetSettled {
                    request: RequestId::from_bytes([183; 16]),
                    ledger: "after join retries".into(),
                    settlement: rtk_broker::budget::Settlement::Usage { actual: 0 },
                },
            )
            .open()
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        owner.endpoint.space_info(space).await.unwrap().cursor,
        Seq(seq)
    );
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
            connect_calls: None,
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
        // They differ in the date, which any time between the message and the burn may be.
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        let key = member.keystore.signing_key(rtk_sdk::DEVICE_KEY);
        let later = rtk_proto::BurnRequest {
            requested_at: pki.now(),
            ..request.statement
        };
        request = Signed::sign(later, &key.unwrap().unwrap()).unwrap();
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recipient_notice_erases_proactively_without_queuing_an_epoch_update() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 184, rtk_proto::PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 185, rtk_proto::PrincipalKind::Human).await;
    common::introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let (frames, receiver) = mpsc::channel(8);
    let b = BrokerClient::start(
        bob.endpoint.clone(),
        InjectConnector {
            inner: broker.connector(),
            frames: Some(receiver),
            acknowledge_burn: false,
            connect_calls: None,
        },
    );
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = common::direct_space(&pki, &alice, &a, &bob).await;
    let info = alice.endpoint.space_info(space).await.unwrap();
    let id = alice
        .endpoint
        .send_text(space, info.main_thread, "erase without a read".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let target = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.history_entry(target).await.unwrap().is_some()
    })
    .await;
    let delivery = broker
        .log(space)
        .await
        .into_iter()
        .find(|delivery| delivery.annotation.statement.message_ref() == target)
        .unwrap();
    let request = alice.endpoint.request_burn(target).await.unwrap();
    let tombstone = Signed::sign(
        rtk_proto::Tombstone {
            seq: target.seq,
            signed_header: delivery.header,
            burn_authorization: rtk_proto::BurnAuthorization::Explicit(request),
            time: pki.now(),
        },
        &pki.broker,
    )
    .unwrap();
    let seq = target.seq.0 + 1;
    let mut delivered: NoticeDeliver = notice(
        &pki,
        space,
        seq,
        Notice::Burn(tombstone.statement.notice().unwrap()),
    )
    .open()
    .unwrap();
    delivered.burn_proof = Some(Box::new((tombstone, delivery.annotation)));
    frames
        .send(Frame::wrap(0, &delivered).unwrap())
        .await
        .unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor == Seq(seq)
    })
    .await;
    // Metadata inspection cannot invoke retention_gate's lazy erasure. Only notice handling
    // can have deleted this recipient's copy, and the owner has not proposed its update yet.
    assert_eq!(
        bob.endpoint.erasure(target).await.unwrap(),
        rtk_sdk::Erasure::Burned
    );
    assert!(bob.endpoint.outbox_batch(128).await.unwrap().is_empty());
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().epoch,
        info.epoch
    );
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn burn_notices_retry_unknown_devices_but_exhaust_after_three_refreshes() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let mut alice = Member::enroll(&pki, 186, rtk_proto::PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 187, rtk_proto::PrincipalKind::Human).await;
    common::introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = common::direct_space(&pki, &alice, &a, &bob).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut notices = Vec::new();
    let mut targets = Vec::new();
    for i in 0..2 {
        let id = alice
            .endpoint
            .send_text(space, thread, format!("retry burn {i}"))
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        let target = alice.endpoint.sent_ref(id).await.unwrap();
        eventually(&bob.endpoint, || async {
            bob.endpoint.history_entry(target).await.unwrap().is_some()
        })
        .await;
        targets.push(target);
    }
    // No session or feed can erase these copies while only notice retries are exercised.
    a.close().await;
    b.close().await;
    let last = bob.endpoint.space_info(space).await.unwrap().cursor.0;
    for (i, target) in targets.iter().enumerate() {
        let device = alice.link_device(&pki, 188 + i as u64).await;
        let delivery = broker
            .log(space)
            .await
            .into_iter()
            .find(|d| d.annotation.statement.message_ref() == *target)
            .unwrap();
        let request = Signed::sign(
            rtk_proto::BurnRequest {
                target: *target,
                requester: device.device,
                requested_at: pki.now(),
            },
            &device
                .keystore
                .signing_key(rtk_sdk::DEVICE_KEY)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let tombstone = Signed::sign(
            rtk_proto::Tombstone {
                seq: target.seq,
                signed_header: delivery.header,
                burn_authorization: rtk_proto::BurnAuthorization::Explicit(request),
                time: pki.now(),
            },
            &pki.broker,
        )
        .unwrap();
        let mut delivered: NoticeDeliver = notice(
            &pki,
            space,
            last + i as u64 + 1,
            Notice::Burn(tombstone.statement.notice().unwrap()),
        )
        .open()
        .unwrap();
        delivered.annotation.statement.epoch = bob.endpoint.space_info(space).await.unwrap().epoch;
        delivered.annotation = Signed::sign(delivered.annotation.statement, &pki.broker).unwrap();
        delivered.burn_proof = Some(Box::new((tombstone, delivery.annotation)));
        bob.endpoint
            .apply_initial_broker_notice(delivered.clone())
            .await
            .unwrap();
        assert_eq!(
            bob.endpoint.erasure(*target).await.unwrap(),
            rtk_sdk::Erasure::Held
        );
        assert_eq!(
            bob.endpoint.space_info(space).await.unwrap().state,
            rtk_sdk::SpaceState::Active
        );
        if i == 1 {
            for position in 2..=4 {
                bob.endpoint.apply_feeds(pki.feeds(position)).await.unwrap();
            }
        }
        bob.endpoint
            .record_principal(alice.facts.clone())
            .await
            .unwrap();
        assert_eq!(
            bob.endpoint.erasure(*target).await.unwrap(),
            if i == 0 {
                rtk_sdk::Erasure::Burned
            } else {
                rtk_sdk::Erasure::Held
            }
        );
        notices.push(delivered);
    }
    assert!(bob.endpoint.outbox_batch(128).await.unwrap().is_empty());
    // Exhaustion drops only the retry work; a later valid notice still applies normally.
    let mut later = notices.pop().unwrap();
    later.annotation.statement.seq = Seq(last + 3);
    later.annotation = Signed::sign(later.annotation.statement, &pki.broker).unwrap();
    bob.endpoint
        .apply_initial_broker_notice(later)
        .await
        .unwrap();
    assert_eq!(
        bob.endpoint.erasure(targets[1]).await.unwrap(),
        rtk_sdk::Erasure::Burned
    );
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().cursor,
        Seq(last + 3)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retried_burn_notice_contradiction_stops_sending_without_erasing() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let mut alice = Member::enroll(&pki, 198, rtk_proto::PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 199, rtk_proto::PrincipalKind::Human).await;
    common::introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = common::direct_space(&pki, &alice, &a, &bob).await;
    let info = alice.endpoint.space_info(space).await.unwrap();
    let sent = alice
        .endpoint
        .send_text(
            space,
            info.main_thread,
            "retry contradiction evidence".into(),
        )
        .await
        .unwrap();
    a.wait_accepted(sent, WAIT).await.unwrap();
    let target = alice.endpoint.sent_ref(sent).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.history_entry(target).await.unwrap().is_some()
    })
    .await;
    a.close().await;
    b.close().await;
    let device = alice.link_device(&pki, 200).await;
    let delivery = broker
        .log(space)
        .await
        .into_iter()
        .find(|delivery| delivery.annotation.statement.message_ref() == target)
        .unwrap();
    let request = Signed::sign(
        rtk_proto::BurnRequest {
            target,
            requester: device.device,
            requested_at: pki.now(),
        },
        &device
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let tombstone = Signed::sign(
        rtk_proto::Tombstone {
            seq: target.seq,
            signed_header: delivery.header,
            burn_authorization: rtk_proto::BurnAuthorization::Explicit(request),
            time: pki.now(),
        },
        &pki.broker,
    )
    .unwrap();
    let mut burn = tombstone.statement.notice().unwrap();
    // The broker signs a notice that disagrees with its proof (§8.6). The unknown
    // requester's device delays detection until identity synchronization retries the notice.
    burn.authorization_ref[0] ^= 1;
    let seq = bob.endpoint.space_info(space).await.unwrap().cursor.0 + 1;
    let mut delivered: NoticeDeliver = notice(&pki, space, seq, Notice::Burn(burn)).open().unwrap();
    delivered.burn_proof = Some(Box::new((tombstone, delivery.annotation)));
    bob.endpoint
        .apply_initial_broker_notice(delivered)
        .await
        .unwrap();
    assert_eq!(
        bob.endpoint.erasure(target).await.unwrap(),
        rtk_sdk::Erasure::Held
    );
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    bob.endpoint.record_principal(alice.facts).await.unwrap();
    let info = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.cursor, Seq(seq));
    assert_eq!(info.state, rtk_sdk::SpaceState::Contradicted);
    assert_eq!(
        bob.endpoint.erasure(target).await.unwrap(),
        rtk_sdk::Erasure::Held
    );
    assert_eq!(
        bob.endpoint
            .send_text(space, info.main_thread, "must stop sending".into())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert!(bob.endpoint.outbox_batch(128).await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn burn_proof_conflicts_missing_proofs_and_forged_signatures_never_erase() {
    for case in ["notice conflict", "missing proof", "forged signature"] {
        let pki = common::system_pki();
        let broker = pki.sqlite_broker();
        let member = Member::enroll(&pki, 190, rtk_proto::PrincipalKind::Human).await;
        let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
        client.connected(WAIT).await.unwrap();
        let space = member
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
        let info = member.endpoint.space_info(space).await.unwrap();
        let id = member
            .endpoint
            .send_text(space, info.main_thread, case.into())
            .await
            .unwrap();
        client.wait_accepted(id, WAIT).await.unwrap();
        let target = member.endpoint.sent_ref(id).await.unwrap();
        client.close().await;
        let delivery = broker
            .log(space)
            .await
            .into_iter()
            .find(|d| d.annotation.statement.message_ref() == target)
            .unwrap();
        let request = member.endpoint.request_burn(target).await.unwrap();
        let tombstone = rtk_proto::Tombstone {
            seq: target.seq,
            signed_header: delivery.header,
            burn_authorization: rtk_proto::BurnAuthorization::Explicit(request),
            time: pki.now(),
        };
        let mut burn = tombstone.notice().unwrap();
        if case == "notice conflict" {
            // Same target and valid authorization, but a different authorization reference.
            // This can only be detected by comparing the verified proof with the notice.
            burn.authorization_ref[0] ^= 1;
        }
        let foreign_key = rtk_crypto::SigningKey::generate(
            &mut rtk_crypto::SeededRng::from_u64(195),
            rtk_crypto::KeyClass::Broker,
        );
        let tombstone = Signed::sign(
            tombstone,
            if case == "forged signature" {
                &foreign_key
            } else {
                &pki.broker
            },
        )
        .unwrap();
        let mut delivered: NoticeDeliver =
            notice(&pki, space, target.seq.0 + 1, Notice::Burn(burn))
                .open()
                .unwrap();
        if case != "missing proof" {
            delivered.burn_proof = Some(Box::new((tombstone, delivery.annotation)));
        }
        member
            .endpoint
            .apply_initial_broker_notice(delivered)
            .await
            .unwrap();
        assert_eq!(
            member.endpoint.space_info(space).await.unwrap().cursor,
            Seq(target.seq.0 + 1),
            "{case}"
        );
        assert_eq!(
            member.endpoint.erasure(target).await.unwrap(),
            rtk_sdk::Erasure::Held,
            "{case}"
        );
        let contradicted = case == "notice conflict";
        assert_eq!(
            member.endpoint.space_info(space).await.unwrap().state,
            if contradicted {
                rtk_sdk::SpaceState::Contradicted
            } else {
                rtk_sdk::SpaceState::Active
            },
            "{case}"
        );
        assert!(
            member.endpoint.outbox_batch(128).await.unwrap().is_empty(),
            "{case}"
        );
        if contradicted {
            assert_eq!(
                member
                    .endpoint
                    .send_text(space, info.main_thread, "blocked".into())
                    .await
                    .unwrap_err()
                    .outcome(),
                Outcome::PolicyDenied
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transient_join_flood_preserves_the_burn_retry_budget() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, 191, rtk_proto::PrincipalKind::Human).await;
    let requester = Member::enroll(&pki, 192, rtk_proto::PrincipalKind::Human).await;
    not_in_the_log(&pki, &requester).await;
    let mut author = Member::enroll(&pki, 196, rtk_proto::PrincipalKind::Human).await;
    common::introduce(&owner, &author).await;
    let space = owner
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    let client = BrokerClient::start(owner.endpoint.clone(), broker.connector());
    let author_client = BrokerClient::start(author.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    author_client.connected(WAIT).await.unwrap();
    common::join(&pki, &owner, &client, &author, space).await;
    let receiver = owner
        .endpoint
        .publish_admission_receiver(space)
        .await
        .unwrap();
    client.wait_accepted(receiver, WAIT).await.unwrap();
    let rotation = owner.endpoint.rotate_admission_key(space).await.unwrap();
    client.wait_accepted(rotation, WAIT).await.unwrap();
    let info = author.endpoint.space_info(space).await.unwrap();
    let sent = author
        .endpoint
        .send_text(space, info.main_thread, "burn survives join flood".into())
        .await
        .unwrap();
    author_client.wait_accepted(sent, WAIT).await.unwrap();
    let target = author.endpoint.sent_ref(sent).await.unwrap();
    eventually(&owner.endpoint, || async {
        owner
            .endpoint
            .history_entry(target)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    client.close().await;
    author_client.close().await;
    let key = owner.endpoint.admission_public_key(space).await.unwrap();
    let last = owner.endpoint.space_info(space).await.unwrap().cursor.0;
    let mut requests = Vec::new();
    for i in 0..66u128 {
        let request = RequestId::from_bytes((9_000 + i).to_be_bytes());
        let sealed = requester
            .endpoint
            .prepare_join_request_with_key(space, request, key.clone(), "bounded recovery".into())
            .await
            .unwrap();
        owner
            .endpoint
            .apply_initial_broker_notice(
                notice(
                    &pki,
                    space,
                    last + i as u64 + 1,
                    Notice::JoinRequest {
                        requester: requester.principal,
                        request,
                        sealed,
                    },
                )
                .open()
                .unwrap(),
            )
            .await
            .unwrap();
        requests.push(request);
    }
    assert_eq!(
        owner.endpoint.space_info(space).await.unwrap().cursor,
        Seq(last + 66)
    );
    assert!(
        owner
            .endpoint
            .join_requests(space)
            .await
            .unwrap()
            .is_empty()
    );
    // The burn is initially unverifiable too: its author's new device is not known here.
    let device = author.link_device(&pki, 197).await;
    let delivery = broker
        .log(space)
        .await
        .into_iter()
        .find(|delivery| delivery.annotation.statement.message_ref() == target)
        .unwrap();
    let request = Signed::sign(
        rtk_proto::BurnRequest {
            target,
            requester: device.device,
            requested_at: pki.now(),
        },
        &device
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let tombstone = Signed::sign(
        rtk_proto::Tombstone {
            seq: target.seq,
            signed_header: delivery.header,
            burn_authorization: rtk_proto::BurnAuthorization::Explicit(request),
            time: pki.now(),
        },
        &pki.broker,
    )
    .unwrap();
    let mut burn: NoticeDeliver = notice(
        &pki,
        space,
        last + 67,
        Notice::Burn(tombstone.statement.notice().unwrap()),
    )
    .open()
    .unwrap();
    burn.burn_proof = Some(Box::new((tombstone, delivery.annotation)));
    owner
        .endpoint
        .apply_initial_broker_notice(burn)
        .await
        .unwrap();
    assert_eq!(
        owner.endpoint.erasure(target).await.unwrap(),
        rtk_sdk::Erasure::Held
    );
    owner.endpoint.record_principal(author.facts).await.unwrap();
    // There is no session or feed refresh that could erase the copy outside notice retry.
    assert_eq!(
        owner.endpoint.erasure(target).await.unwrap(),
        rtk_sdk::Erasure::Burned
    );
    owner
        .endpoint
        .record_principal(requester.facts)
        .await
        .unwrap();
    let recovered = owner.endpoint.join_requests(space).await.unwrap();
    assert_eq!(recovered.len(), 32);
    for (i, request) in requests.into_iter().enumerate() {
        assert_eq!(
            owner.endpoint.join_request_info(request).await.is_ok(),
            i < 32
        );
    }
    let info = owner.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.cursor, Seq(last + 67));
    assert_eq!(info.state, rtk_sdk::SpaceState::Active);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_sessions_refuse_initial_policy_epoch_and_lower_generations() {
    for outcome in [Outcome::PolicyDenied, Outcome::EpochStale, Outcome::Fenced] {
        let pki = common::system_pki();
        let broker = pki.sqlite_broker();
        let member = Member::enroll(&pki, 193, rtk_proto::PrincipalKind::Human).await;
        let space = member
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
        let info = member.endpoint.space_info(space).await.unwrap();
        let (frames, receiver) = mpsc::channel(8);
        let (connect_calls, mut calls) = watch::channel(0);
        let client = BrokerClient::start(
            member.endpoint.clone(),
            InjectConnector {
                inner: broker.connector(),
                frames: Some(receiver),
                acknowledge_burn: false,
                connect_calls: Some(connect_calls),
            },
        );
        client.connected(WAIT).await.unwrap();
        let mut policy = rtk_broker::SpacePolicy::new_private(member.principal);
        grant_link_rights(&mut policy);
        policy = common::as_published(&policy, member.principal);
        policy.visibility = info.discoverability;
        policy.confidentiality = info.confidentiality;
        if outcome == Outcome::PolicyDenied {
            policy.visibility = rtk_types::Discoverability::Unlisted;
        }
        let mut initial: NoticeDeliver = notice(&pki, space, 1, Notice::Policy(Box::new(policy)))
            .open()
            .unwrap();
        initial.annotation.statement.generation = Generation(7);
        initial.annotation.statement.epoch = info.epoch + u64::from(outcome == Outcome::EpochStale);
        initial.annotation = Signed::sign(initial.annotation.statement, &pki.broker).unwrap();
        frames
            .send(Frame::wrap(0, &initial).unwrap())
            .await
            .unwrap();
        if outcome == Outcome::Fenced {
            eventually(&member.endpoint, || async {
                member.endpoint.space_info(space).await.unwrap().cursor == Seq(1)
            })
            .await;
            frames
                .send(notice(
                    &pki,
                    space,
                    2,
                    Notice::BudgetSettled {
                        request: RequestId::from_bytes([194; 16]),
                        ledger: "stale-generation".into(),
                        settlement: rtk_broker::budget::Settlement::Usage { actual: 0 },
                    },
                ))
                .await
                .unwrap();
        }
        // The refusal status can be replaced before this task is polled. A second connect
        // persists as evidence that the driver ended the refused session and tried again.
        tokio::time::timeout(WAIT, calls.wait_for(|count| *count >= 2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            member.endpoint.space_info(space).await.unwrap().cursor,
            if outcome == Outcome::Fenced {
                Seq(1)
            } else {
                Seq(0)
            }
        );
        client.close().await;
    }
}

/// PRD §8.5, §8.6: a message that burned before this endpoint received it leaves a hole in the
/// log. Only a proof that names exactly that position fills it, the notice that carries it is
/// still judged on its own, and a genuine notice sent again replaces one that proved nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_matching_proof_carries_a_member_past_a_burned_position() {
    for (seed, authorized) in [(194, true), (197, false)] {
        let pki = common::system_pki();
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, seed, rtk_proto::PrincipalKind::Human).await;
        let bob = Member::enroll(&pki, seed + 1, rtk_proto::PrincipalKind::Human).await;
        common::introduce(&alice, &bob).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        let space = common::direct_space(&pki, &alice, &a, &bob).await;
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let at = async || bob.endpoint.space_info(space).await.unwrap().cursor;
        let head = alice.endpoint.space_info(space).await.unwrap().cursor;
        eventually(&bob.endpoint, || async { at().await == head }).await;
        b.close().await;
        let mut sent = Vec::new();
        for text in ["burned while Bob was away", "still there"] {
            let id = alice
                .endpoint
                .send_text(space, thread, text.into())
                .await
                .unwrap();
            a.wait_accepted(id, WAIT).await.unwrap();
            sent.push(alice.endpoint.sent_ref(id).await.unwrap());
        }
        let (target, later) = (sent[0], sent[1]);
        let log = broker.log(space).await;
        let find = |reference| {
            log.iter()
                .find(|item| item.annotation.statement.message_ref() == reference)
                .unwrap()
                .clone()
        };
        let request = if authorized {
            alice.endpoint.request_burn(target).await.unwrap()
        } else {
            let stranger = Member::enroll(&pki, seed + 2, rtk_proto::PrincipalKind::Human).await;
            bob.endpoint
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
        let tombstone = |seq, header| {
            Signed::sign(
                rtk_proto::Tombstone {
                    seq,
                    signed_header: header,
                    burn_authorization: rtk_proto::BurnAuthorization::Explicit(request.clone()),
                    time: pki.now(),
                },
                &pki.broker,
            )
            .unwrap()
        };
        let burned = find(target);
        let genuine = tombstone(target.seq, burned.header.clone());
        let noticed = Seq(later.seq.0 + 1);
        // One notice, signed once: another time for it would be another history.
        let delivered: NoticeDeliver = notice(
            &pki,
            space,
            noticed.0,
            Notice::Burn(genuine.statement.notice().unwrap()),
        )
        .open()
        .unwrap();
        let with = |proof| {
            let mut delivered = delivered.clone();
            delivered.burn_proof = proof;
            delivered
        };
        // The broker has nothing to send for the burned position, only what follows it.
        bob.endpoint.process_delivery(find(later)).await.unwrap();
        let mut forged = burned.header.clone();
        forged.signature = find(later).header.signature;
        let other = find(later);
        // Its digest covers the signature or it does not; either way the header is not the sender's.
        let forged_reason = if forged.digest().unwrap() == target.header_digest {
            Outcome::SignatureInvalid
        } else {
            Outcome::HeaderMismatch
        };
        assert_eq!(bob.endpoint.unproven_burn().await.unwrap(), None);
        for (proof, reason) in [
            (None, Outcome::SignatureInvalid),
            (
                Some((
                    tombstone(later.seq, other.header.clone()),
                    other.annotation.clone(),
                )),
                Outcome::HeaderMismatch,
            ),
            (
                Some((genuine.clone(), other.annotation.clone())),
                Outcome::HeaderMismatch,
            ),
            (
                Some((tombstone(target.seq, forged), burned.annotation.clone())),
                forged_reason,
            ),
        ] {
            bob.endpoint
                .apply_initial_broker_notice(with(proof.map(Box::new)))
                .await
                .unwrap();
            assert_eq!(at().await, head, "a hole stays a hole");
            assert_eq!(
                bob.endpoint.unproven_burn().await.unwrap(),
                Some((space, target.seq, reason))
            );
        }
        bob.endpoint
            .apply_initial_broker_notice(with(Some(Box::new((
                genuine.clone(),
                burned.annotation.clone(),
            )))))
            .await
            .unwrap();
        assert_eq!(at().await, noticed);
        assert_eq!(bob.endpoint.unproven_burn().await.unwrap(), None);
        let info = bob.endpoint.space_info(space).await.unwrap();
        let status = bob
            .endpoint
            .history_entry(target)
            .await
            .unwrap()
            .unwrap()
            .status;
        if authorized {
            assert_eq!(info.state, rtk_sdk::SpaceState::Active);
            assert_eq!(status, rtk_sdk::HistoryStatus::Burned);
            bob.endpoint.body(later).await.unwrap();
        } else {
            // Nobody who may burn asked for it: the sequencer kept a message from Bob.
            assert_eq!(info.state, rtk_sdk::SpaceState::Contradicted);
            assert_eq!(status, rtk_sdk::HistoryStatus::Withheld);
        }
        a.close().await;
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Claim {
    /// A header its sender never signed, beside a notice in the log.
    Forged,
    /// The genuine header without content, beside a notice in the log.
    Log,
    /// The same after a notice in the burn feed.
    Feed,
    /// The whole message after a notice in the burn feed.
    FeedThenContent,
}

/// A burn feed of one entry, with the proof the broker gives for it, if any.
fn feed_page(
    pki: &common::Pki,
    space: SpaceId,
    notice: rtk_proto::BurnNotice,
    proof: Option<(Signed<rtk_proto::Tombstone>, rtk_proto::SignedAnnotation)>,
) -> rtk_broker::burn_feed::Page {
    let event = rtk_proto::AuthorityEvent::Burn(notice.clone());
    let entry = rtk_proto::JournalEntry::after(
        &rtk_proto::JournalHead::genesis(rtk_proto::Scope::Space(space)),
        Generation(1),
        event.dedup_key().unwrap(),
        rtk_codec::to_vec(&event).unwrap(),
    )
    .unwrap();
    let sign = |statement| Signed::sign(statement, &pki.broker).unwrap();
    rtk_broker::burn_feed::Page {
        query: rtk_broker::burn_feed::Query {
            witnessed: None,
            space,
            after: 0,
            nonce: [0; 32],
        },
        head: Signed::sign(
            rtk_retention::feed::BurnFeedHead {
                space,
                journal: rtk_proto::FeedHead {
                    position: entry.position(),
                    hash: entry.hash().0,
                },
                through: notice.seq,
                at: pki.now(),
            },
            &pki.broker,
        )
        .unwrap(),
        entries: vec![sign(rtk_retention::feed::BurnFeedRecord {
            head: entry.head(),
            prev_hash: entry.prev_hash(),
            notice: Some(notice),
            proof,
            compacted: None,
        })],
    }
}

/// PRD §8.6, §18.5: what the broker alone says about a burn hides nothing. A made-up header beside
/// a notice without a proof leaves the member knowing that it may miss a change of the space's
/// state, and a message kept from it stays withheld, never burned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claimed_burn_hides_neither_a_control_nor_a_withheld_message() {
    for (index, route) in [
        Claim::Forged,
        Claim::Log,
        Claim::Feed,
        Claim::FeedThenContent,
    ]
    .into_iter()
    .enumerate()
    {
        let forged = route == Claim::Forged;
        let pki = common::system_pki();
        let broker = pki.sqlite_broker();
        let seed = 200 + 2 * index as u64;
        let alice = Member::enroll(&pki, seed, rtk_proto::PrincipalKind::Human).await;
        let bob = Member::enroll(&pki, seed + 1, rtk_proto::PrincipalKind::Human).await;
        common::introduce(&alice, &bob).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        let space = common::direct_space(&pki, &alice, &a, &bob).await;
        let info = alice.endpoint.space_info(space).await.unwrap();
        let at = async || bob.endpoint.space_info(space).await.unwrap().cursor;
        eventually(&bob.endpoint, || async { at().await == info.cursor }).await;
        b.close().await;
        let id = alice
            .endpoint
            .send_text(space, info.main_thread, "kept from Bob".into())
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        let target = alice.endpoint.sent_ref(id).await.unwrap();
        let mut delivery = broker
            .log(space)
            .await
            .into_iter()
            .find(|item| item.annotation.statement.message_ref() == target)
            .unwrap();
        if route != Claim::FeedThenContent {
            delivery.mls.clear();
        }
        if forged {
            // Not what Alice signed, with a trigger that no control of the space's state carries.
            delivery.header.statement.burn_class.triggers =
                rtk_types::BurnClass::new([rtk_types::BurnTrigger::OnSpaceClose]);
            let mut statement = delivery.annotation.statement.clone();
            statement.header_digest = delivery.header.digest().unwrap();
            delivery.annotation = Signed::sign(statement, &pki.broker).unwrap();
        }
        let reference = delivery.annotation.statement.message_ref();
        let claim = |seq| -> NoticeDeliver {
            notice(
                &pki,
                space,
                seq,
                Notice::Burn(rtk_proto::BurnNotice {
                    space,
                    seq: reference.seq,
                    header_digest: reference.header_digest,
                    trigger_class: rtk_proto::BurnTriggerClass::Explicit,
                    authorization_ref: [7; 32],
                }),
            )
            .open()
            .unwrap()
        };
        if matches!(route, Claim::Feed | Claim::FeedThenContent) {
            // As the daemon does when it returns: the feed first, before any cursor moves.
            let notice = claim(target.seq.0 + 1).notice;
            let Notice::Burn(notice) = notice else {
                unreachable!()
            };
            broker.burn_sync_page(space, Ok(feed_page(&pki, space, notice, None)));
            let feed = BrokerClient::start_bootstrap(bob.endpoint.clone(), broker.connector());
            feed.connected(WAIT).await.unwrap();
            let _ = feed.synchronize_burns().await;
            feed.close().await;
            assert_eq!(at().await, info.cursor);
        } else {
            // The notice stands far ahead, where the member never gets to judge it.
            bob.endpoint
                .apply_initial_broker_notice(claim(target.seq.0 + 50))
                .await
                .unwrap();
        }
        bob.endpoint.process_delivery(delivery).await.unwrap();
        assert_eq!(at().await, target.seq);
        if forged {
            assert!(matches!(
                bob.endpoint.state_confirmation(space).await.unwrap(),
                rtk_sdk::StateConfirmation::Unchecked { source, since }
                    if source == bob.principal && since == target.seq
            ));
        } else {
            // Nor does the notice, once it is judged, make a burn of it.
            bob.endpoint
                .apply_initial_broker_notice(claim(target.seq.0 + 1))
                .await
                .unwrap();
            assert_eq!(at().await, Seq(target.seq.0 + 1));
            let entry = bob.endpoint.history_entry(target).await.unwrap().unwrap();
            if route == Claim::FeedThenContent {
                bob.endpoint.body(target).await.unwrap();
                assert_ne!(entry.status, rtk_sdk::HistoryStatus::Burned);
            } else {
                assert_eq!(entry.status, rtk_sdk::HistoryStatus::Withheld);
                assert_ne!(
                    bob.endpoint.body(target).await.unwrap_err().outcome(),
                    Outcome::BurnedBeforeDelivery
                );
            }
        }
        a.close().await;
    }
}

/// PRD §8.6, §18.5: a broker and somebody who lost the right to burn while a member was away. The
/// member reads the feed first and cannot know yet, so it hides the message and keeps it. When its
/// log reaches the burn it knows: the space says so, and the message is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burn_by_somebody_who_lost_the_right_shows_once_the_log_catches_up() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 210, rtk_proto::PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 211, rtk_proto::PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 212, rtk_proto::PrincipalKind::Human).await;
    for (left, right) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
        common::introduce(left, right).await;
    }
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    for member in [&bob, &carol] {
        common::join(&pki, &alice, &a, member, space).await;
        common::confirm_growth(&alice, space).await;
    }
    let moderators = async |mutation, expected, holders: &[PrincipalId]| {
        let write = rtk_sdk::RoleWrite {
            role: "moderator".into(),
            expected: Generation(expected),
            rights: [rtk_policy::Right::new("burn").unwrap()].into(),
            constraints: Default::default(),
            holders: holders.iter().copied().collect(),
            parents: Vec::new(),
            expires: None,
            reason: "who keeps order".into(),
            stop: Default::default(),
        };
        let id = alice
            .endpoint
            .write_role(space, write, mutation)
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
    };
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let say = async |text: &str| {
        let id = alice
            .endpoint
            .send_text(space, thread, text.into())
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        alice.endpoint.sent_ref(id).await.unwrap()
    };
    moderators(rtk_sdk::RoleMutation::Create, 0, &[carol.principal]).await;
    let target = say("Bob holds this").await;
    eventually(&bob.endpoint, || async {
        bob.endpoint.body(target).await.is_ok()
    })
    .await;
    b.close().await;
    let held_at = bob.endpoint.space_info(space).await.unwrap().cursor;
    moderators(rtk_sdk::RoleMutation::Edit, 1, &[]).await;
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;

    let find = async |reference| {
        broker
            .log(space)
            .await
            .into_iter()
            .find(|item| item.annotation.statement.message_ref() == reference)
            .unwrap()
    };
    let burned = find(target).await;
    let request = Signed::sign(
        rtk_proto::BurnRequest {
            target,
            requester: carol.device,
            requested_at: pki.now(),
        },
        &carol
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let tombstone = Signed::sign(
        rtk_proto::Tombstone {
            seq: target.seq,
            signed_header: burned.header,
            burn_authorization: rtk_proto::BurnAuthorization::Explicit(request),
            time: pki.now(),
        },
        &pki.broker,
    )
    .unwrap();
    let notice = tombstone.statement.notice().unwrap();
    let page = feed_page(&pki, space, notice, Some((tombstone, burned.annotation)));
    broker.burn_sync_page(space, Ok(page));
    let feed = BrokerClient::start_bootstrap(bob.endpoint.clone(), broker.connector());
    feed.connected(WAIT).await.unwrap();
    feed.synchronize_burns().await.unwrap();
    feed.close().await;
    let info = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(
        (info.cursor, info.state),
        (held_at, rtk_sdk::SpaceState::Active)
    );
    assert_eq!(
        bob.endpoint.body(target).await.unwrap_err().outcome(),
        Outcome::NotVisible
    );
    assert_eq!(
        bob.endpoint.erasure(target).await.unwrap(),
        rtk_sdk::Erasure::Held
    );

    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    say("sequenced after the burn").await;
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().state == rtk_sdk::SpaceState::Contradicted
    })
    .await;
    bob.endpoint.body(target).await.unwrap();
    a.close().await;
    b.close().await;
}

/// PRD §8.6: a moderator burned from a device the member did not know yet, and lost the role before
/// the member learned of the device. The log has the burn before the loss, so it counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burn_that_waited_counts_although_its_author_lost_the_right_since() {
    delayed_authority(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_later_grant_cannot_validate_a_burn_that_waited() {
    delayed_authority(false).await;
}

async fn delayed_authority(authorized: bool) {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 213, rtk_proto::PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 214, rtk_proto::PrincipalKind::Human).await;
    let mut carol = Member::enroll(&pki, 215, rtk_proto::PrincipalKind::Human).await;
    for (left, right) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
        common::introduce(left, right).await;
    }
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    for member in [&bob, &carol] {
        common::join(&pki, &alice, &a, member, space).await;
        common::confirm_growth(&alice, space).await;
    }
    let burn = rtk_policy::Right::new("burn").unwrap();
    let moderators = async |mutation, expected, holders: &[PrincipalId]| {
        let write = rtk_sdk::RoleWrite {
            role: "moderator".into(),
            expected: Generation(expected),
            rights: [burn.clone()].into(),
            constraints: Default::default(),
            holders: holders.iter().copied().collect(),
            parents: Vec::new(),
            expires: None,
            reason: "who keeps order".into(),
            stop: Default::default(),
        };
        let id = alice
            .endpoint
            .write_role(space, write, mutation)
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
    };
    let holder = [carol.principal];
    moderators(
        rtk_sdk::RoleMutation::Create,
        0,
        if authorized { &holder } else { &[] },
    )
    .await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "Bob holds this".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let target = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.body(target).await.is_ok()
    })
    .await;
    b.close().await;
    c.close().await;

    let device = carol.link_device(&pki, 216).await;
    let burned = broker
        .log(space)
        .await
        .into_iter()
        .find(|item| item.annotation.statement.message_ref() == target)
        .unwrap();
    let request = Signed::sign(
        rtk_proto::BurnRequest {
            target,
            requester: device.device,
            requested_at: pki.now(),
        },
        &device
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let tombstone = Signed::sign(
        rtk_proto::Tombstone {
            seq: target.seq,
            signed_header: burned.header,
            burn_authorization: rtk_proto::BurnAuthorization::Explicit(request),
            time: pki.now(),
        },
        &pki.broker,
    )
    .unwrap();
    let noticed = Seq(bob.endpoint.space_info(space).await.unwrap().cursor.0 + 1);
    let mut delivered: NoticeDeliver = notice(
        &pki,
        space,
        noticed.0,
        Notice::Burn(tombstone.statement.notice().unwrap()),
    )
    .open()
    .unwrap();
    delivered.burn_proof = Some(Box::new((tombstone, burned.annotation)));
    bob.endpoint
        .apply_initial_broker_notice(delivered)
        .await
        .unwrap();
    let state = async || {
        (
            bob.endpoint.erasure(target).await.unwrap(),
            bob.endpoint.space_info(space).await.unwrap().state,
        )
    };
    let waits = (rtk_sdk::Erasure::Held, rtk_sdk::SpaceState::Active);
    assert_eq!(state().await, waits);

    // This broker's log does not have the notice, so what follows it stands one position later.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    moderators(
        rtk_sdk::RoleMutation::Edit,
        1,
        if authorized { &[] } else { &holder },
    )
    .await;
    if authorized {
        // The later floor would forbid a new burn, but cannot undo this one.
        let policy = alice.endpoint.managed_policy(space).await.unwrap();
        let floor = rtk_types::DurationMs::from_secs(60);
        let (hold, _) = alice
            .endpoint
            .change_space_policy(
                space,
                policy.generation,
                rtk_sdk::space_management::PolicyChange {
                    retention: rtk_types::RetentionClass::new(
                        floor,
                        Some(rtk_types::DurationMs::from_secs(3600)),
                    ),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        a.wait_accepted(hold, WAIT).await.unwrap();
    }
    for mut item in broker.log(space).await {
        if item.annotation.statement.seq >= noticed {
            item.annotation.statement.seq.0 += 1;
            item.annotation = Signed::sign(item.annotation.statement, &pki.broker).unwrap();
            bob.endpoint.process_delivery(item).await.unwrap();
        }
    }
    let rights = bob
        .endpoint
        .authority_view(space, carol.principal)
        .await
        .unwrap()
        .rights;
    if authorized {
        assert_eq!(
            bob.endpoint
                .managed_policy(space)
                .await
                .unwrap()
                .retention_floor,
            rtk_types::DurationMs::from_secs(60)
        );
    }
    assert_eq!(rights.contains(&burn), !authorized);
    assert_eq!(state().await, waits);

    bob.endpoint
        .record_principal(carol.facts.clone())
        .await
        .unwrap();
    assert_eq!(
        state().await,
        if authorized {
            (rtk_sdk::Erasure::Burned, rtk_sdk::SpaceState::Active)
        } else {
            (rtk_sdk::Erasure::Held, rtk_sdk::SpaceState::Contradicted)
        }
    );
    a.close().await;
}

/// Bob holds a message of Alice's and is offline, on a clock that the test moves.
struct Ahead {
    clock: std::sync::Arc<rtk_env::ManualClock>,
    pki: common::Pki,
    broker: common::SqliteBroker,
    alice: Member,
    bob: Member,
    a: BrokerClient,
    space: SpaceId,
    thread: rtk_types::ThreadId,
    target: rtk_types::MessageRef,
    /// Something Bob wrote himself before.
    own: rtk_types::MessageRef,
}

impl Ahead {
    async fn new(seed: u64) -> Self {
        let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
            &rtk_env::SystemClock,
        )));
        let pki = common::Pki::new(clock.clone());
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, seed, rtk_proto::PrincipalKind::Human).await;
        let bob = Member::enroll(&pki, seed + 1, rtk_proto::PrincipalKind::Human).await;
        common::introduce(&alice, &bob).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        let space = common::direct_space(&pki, &alice, &a, &bob).await;
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let say = async |member: &Member, client: &BrokerClient, words: &str| {
            let endpoint = &member.endpoint;
            let id = endpoint.send_text(space, thread, words.into()).await;
            let id = id.unwrap();
            client.wait_accepted(id, WAIT).await.unwrap();
            endpoint.sent_ref(id).await.unwrap()
        };
        let own = say(&bob, &b, "Bob's own").await;
        let target = say(&alice, &a, "one day").await;
        eventually(&bob.endpoint, || async {
            bob.endpoint.body(target).await.is_ok()
        })
        .await;
        b.close().await;
        Ahead {
            clock,
            pki,
            broker,
            alice,
            bob,
            a,
            space,
            thread,
            target,
            own,
        }
    }

    /// The burn feed tells Bob that Alice burned her message, before the log gets there.
    async fn burn(&self) {
        self.clock.advance(rtk_types::DurationMs::from_secs(1));
        let burn = self
            .pki
            .global_burn(&self.broker, &self.alice, self.target, 2);
        let proof = burn.await.statement.tombstones.remove(0);
        let log = self.broker.log(self.space).await;
        let annotation = log
            .into_iter()
            .find(|delivery| delivery.annotation.statement.message_ref() == self.target)
            .unwrap()
            .annotation;
        self.clock.advance(rtk_types::DurationMs::from_secs(30));
        let burned = proof.statement.notice().unwrap();
        let page = feed_page(&self.pki, self.space, burned, Some((proof, annotation)));
        self.broker.burn_sync_page(self.space, Ok(page));
        let feed =
            BrokerClient::start_bootstrap(self.bob.endpoint.clone(), self.broker.connector());
        feed.connected(WAIT).await.unwrap();
        feed.synchronize_burns().await.unwrap();
        feed.close().await;
        let shown = self.bob.endpoint.body(self.target).await;
        assert_eq!(shown.unwrap_err().outcome(), Outcome::NotVisible);
    }

    /// Bob writes `words`, made of Alice's message or not, as an edit of what he wrote before or not.
    async fn write(&self, words: &str, made: bool, edit: bool) -> rtk_sdk::OutboxId {
        let payload = rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: words.into(),
            supersedes: edit.then_some(self.own),
        });
        let mut text = rtk_sdk::Compose::new(self.space, self.thread, payload);
        text.derived_from.extend(made.then_some(self.target));
        self.bob.endpoint.send(text).await.unwrap()
    }

    /// Seal what waits, into a file that nobody is given.
    async fn seal(&self) {
        let (space, after) = (self.space, self.target.seq);
        let endpoint = &self.bob.endpoint;
        let staged = endpoint.stage_bundle_files(space, after, 1 << 20, 128, true);
        let _ = staged.await.unwrap();
    }
}

/// §8.5: the authority feed can outrun the space log. A verified burn waits at most
/// one day from observation, even if this endpoint never sees the next log position.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_authorized_burn_ahead_of_the_log_waits_exactly_one_day() {
    use rtk_types::DurationMs;
    let ahead = Ahead::new(220).await;
    // Bob made two texts of it, of which one is sealed already.
    let sealed = ahead.write("the sealed text", true, false).await;
    ahead.seal().await;
    let queued = ahead.write("the queued text", true, false).await;
    let (bob, clock) = (&ahead.bob, &ahead.clock);
    let (space, target) = (ahead.space, ahead.target);
    let words_kept = || {
        let snapshot = bob.snapshot();
        [b"the sealed text", b"the queued text"].map(|words| {
            let mut places = snapshot.windows(words.len());
            places.any(|bytes| bytes == words)
        })
    };
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    ahead.burn().await;
    // Whether the burn counts is open, so what Bob made of the message neither leaves nor ends.
    assert!(bob.endpoint.outbox_batch(16).await.unwrap().is_empty());
    assert!(common::exported_messages(bob, space).await.is_empty());
    for id in [sealed, queued] {
        let status = bob.endpoint.outbox_status(id).await.unwrap();
        assert_eq!(status, rtk_sdk::OutboxStatus::Queued);
    }
    assert_eq!(words_kept(), [true, true]);
    clock.advance(DurationMs::from_millis(86_399_999));
    bob.endpoint.settle_due_burns().await.unwrap();
    assert_eq!(
        bob.endpoint.erasure(target).await.unwrap(),
        rtk_sdk::Erasure::Held
    );
    clock.advance(DurationMs::from_millis(1));
    bob.endpoint.settle_due_burns().await.unwrap();
    assert_eq!(
        bob.endpoint.erasure(target).await.unwrap(),
        rtk_sdk::Erasure::Burned
    );
    assert_eq!(words_kept(), [false, false]);
    assert!(bob.endpoint.outbox_batch(16).await.unwrap().is_empty());
    for id in [sealed, queued] {
        let status = bob.endpoint.outbox_status(id).await.unwrap();
        assert_eq!(status, rtk_sdk::OutboxStatus::Failed(Outcome::TargetBurned));
    }
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().cursor, cursor);
    ahead.a.close().await;
}

/// A burn ahead of the log holds back what Bob made of the message, and nothing else he wrote: that goes
/// ahead in its order, through a file and through the broker. A later version of the same message keeps
/// its place behind the one that waits (§8.5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_does_not_depend_on_a_hidden_message_goes_ahead() {
    for (seed, in_a_file) in [(222, true), (224, false)] {
        let ahead = Ahead::new(seed).await;
        let endpoint = &ahead.bob.endpoint;
        let made = ahead.write("made of it", true, false).await;
        let edit = ahead.write("an edit made of it", true, true).await;
        ahead.seal().await;
        ahead.burn().await;
        let one = ahead.write("one", false, false).await;
        let second = ahead.write("a second edit", false, true).await;
        let two = ahead.write("two", false, false).await;
        let key = |id: rtk_sdk::OutboxId| rtk_proto::IdempotencyKey(id.0);
        if in_a_file {
            let sent = common::exported_messages(&ahead.bob, ahead.space).await;
            let sent = sent.iter().map(|sent| &sent.header.statement);
            let sent: Vec<_> = sent.map(|header| header.idempotency_key).collect();
            assert_eq!(sent, [key(one), key(two)]);
            for id in [made, edit, second] {
                let status = endpoint.outbox_status(id).await.unwrap();
                assert_eq!(status, rtk_sdk::OutboxStatus::Queued);
            }
        }
        // What the broker takes now shows Bob that the burn counts, and that ends the wait.
        let b = BrokerClient::start(endpoint.clone(), ahead.broker.connector());
        for id in [one, two, second] {
            b.wait_accepted(id, WAIT).await.unwrap();
        }
        for id in [made, edit] {
            let gone = b.wait_accepted(id, WAIT).await.unwrap_err();
            assert_eq!(gone.outcome(), Outcome::TargetBurned);
        }
        let log = ahead.broker.log(ahead.space).await;
        let place = |id| {
            let mut log = log.iter();
            log.position(|item| item.header.statement.idempotency_key == key(id))
        };
        assert!(place(one) < place(two) && place(two) < place(second));
        assert_eq!((place(made), place(edit)), (None, None));
        b.close().await;
        ahead.a.close().await;
    }
}

/// A copy of what waits left before the burn was known. It may be sequenced yet, and then stands where
/// it was signed for, so nothing is signed for that place (§8.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_passes_a_hidden_message_that_left_already() {
    let ahead = Ahead::new(226).await;
    let endpoint = &ahead.bob.endpoint;
    let made = ahead.write("made of it", true, false).await;
    assert_eq!(endpoint.outbox_batch(16).await.unwrap()[0].0, made);
    ahead.burn().await;
    ahead.write("one", false, false).await;
    assert!(endpoint.outbox_batch(16).await.unwrap().is_empty());
    let sent = common::exported_messages(&ahead.bob, ahead.space).await;
    assert!(sent.is_empty());
    ahead.a.close().await;
}

/// Bob deletes something for himself while a burn ahead of the log holds back what he wrote. The keys
/// that sealed what he deleted are renewed at once (§8.1), whether or not the text was sealed already,
/// and the text keeps waiting. It would otherwise hold the renewal up for as long as a day.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keys_are_renewed_ahead_of_a_hidden_message() {
    for (seed, sealed) in [(232, true), (234, false)] {
        let ahead = Ahead::new(seed).await;
        let endpoint = &ahead.bob.endpoint;
        let made = ahead.write("made of it", true, false).await;
        if sealed {
            ahead.seal().await;
        }
        ahead.burn().await;
        assert!(endpoint.outbox_batch(16).await.unwrap().is_empty());
        endpoint.burn_local(ahead.own).await.unwrap();
        endpoint.outbox_batch(16).await.unwrap();
        let exported = common::exported_items(&ahead.bob, ahead.space).await;
        assert!(matches!(
            &exported[..],
            [rtk_proto::BundleItem::SignedCommit(_)]
        ));
        let status = endpoint.outbox_status(made).await.unwrap();
        assert_eq!(status, rtk_sdk::OutboxStatus::Queued);
        ahead.a.close().await;
    }
}

/// Bob quotes a message and then closes the space, while a burn of that message is ahead of the log. The
/// close takes effect after what he wrote before, so it waits too, with what he wrote after it. Once the
/// log shows the burn, the reply leaves without the quote, and then the close.
async fn a_close_follows_what_waits(seed: u64, in_a_file: bool) {
    let ahead = Ahead::new(seed).await;
    let (endpoint, space) = (&ahead.bob.endpoint, ahead.space);
    let reply = endpoint.reply(
        ahead.target,
        ahead.thread,
        "I agree".into(),
        Some("one day".into()),
    );
    let reply = reply.await.unwrap();
    ahead.burn().await;
    let close = endpoint.close_space(space).await.unwrap();
    let too_late = endpoint.send_text(space, ahead.thread, "too late".into());
    too_late.await.unwrap();
    if in_a_file {
        assert!(
            common::exported_messages(&ahead.bob, space)
                .await
                .is_empty()
        );
    } else {
        assert!(endpoint.outbox_batch(16).await.unwrap().is_empty());
    }
    let alice = &ahead.alice.endpoint;
    let words = alice.send_text(space, ahead.thread, "go on".into()).await;
    ahead.a.wait_accepted(words.unwrap(), WAIT).await.unwrap();
    let b = BrokerClient::start(endpoint.clone(), ahead.broker.connector());
    let replied = b.wait_accepted(reply, WAIT).await.unwrap();
    let closed = b.wait_accepted(close, WAIT).await.unwrap();
    assert!(replied < closed);
    let reply = endpoint.sent_ref(reply).await.unwrap();
    eventually(alice, || async { alice.body(reply).await.is_ok() }).await;
    let came = alice.body(reply).await.unwrap();
    assert!(matches!(came.payload, rtk_proto::Payload::Text(t) if t.text == "I agree"));
    b.close().await;
    ahead.a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_close_does_not_pass_a_hidden_reply() {
    a_close_follows_what_waits(228, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_close_does_not_pass_a_hidden_reply_in_a_file() {
    a_close_follows_what_waits(230, true).await;
}
