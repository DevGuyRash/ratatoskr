mod common;
use common::driver::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_env::Clock;
use rtk_proto::{Frame, FrameBatch, FrameBody, SessionId, Signed};
use rtk_types::{DurationMs, Seq};
use rtk_webhooks::{http_signatures::ReplayCache, member::*, registration};

#[tokio::test]
async fn own_member_frames_are_identical_to_wss_and_cursor_controls_retry() {
    let f = Fixture::new().await;
    let reg = f.registration(registration::Kind::MemberDelivery, 1).await;
    let broker_key = std::sync::Arc::new(SigningKey::generate(
        &mut SeededRng::from_u64(8),
        KeyClass::Broker,
    ));
    let binding = || SessionBinding {
        principal: principal(),
        device: device(),
        session: SessionId([1; 16]),
        broker_key: broker_key.verifying_key(),
        expires: f.clock.now().saturating_add(DurationMs::from_hours(1)),
    };
    let batch = FrameBatch {
        session: SessionId([1; 16]),
        batch: 1,
        frames: vec![Frame {
            cap: rtk_proto::Deliver::CAP.parse().unwrap(),
            op: "deliver".into(),
            corr: 1,
            body: vec![0, 255, 12, 34],
        }],
    };
    let wss = rtk_codec::to_vec(&batch).unwrap();
    let delivery = MemberDelivery::new(
        &reg,
        batch,
        binding(),
        Seq(10),
        f.clock.now().saturating_add(DurationMs::from_days(1)),
    )
    .unwrap();
    assert_eq!(delivery.bytes(), wss);
    assert_eq!(
        delivery
            .send(
                &reg,
                &f.dispatcher.network,
                &f.dispatcher.workers,
                &broker_key,
                Seq(9),
                false,
                Ok(()),
                f.clock.as_ref(),
                &f.dispatcher.compute,
                [2; 16]
            )
            .await
            .unwrap(),
        MemberStatus::Received
    );
    let received = f.origin.sink.deliveries();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].body.as_ref(), wss);
    let proof_bytes = data_encoding::BASE64
        .decode(received[0].headers["ratatoskr-request-proof"].as_bytes())
        .unwrap();
    let proof: Signed<DeliveryProof> = rtk_codec::from_slice(&proof_bytes).unwrap();
    let member_session_key = SigningKey::generate(&mut SeededRng::from_u64(91), KeyClass::Session);
    assert!(Signed::sign(proof.statement.clone(), &member_session_key).is_err());
    let mut wrong_broker = binding();
    wrong_broker.broker_key =
        SigningKey::generate(&mut SeededRng::from_u64(92), KeyClass::Broker).verifying_key();
    assert!(
        verify_request(
            &proof,
            &wrong_broker,
            "POST",
            "/hook",
            &wss,
            f.clock.now(),
            &mut ReplayCache::new(10).unwrap()
        )
        .is_err()
    );
    // Each recipient field is independently bound under the same pinned broker key. Keep
    // request bytes/path and every other binding field valid so another check cannot mask it.
    for field in ["principal", "device", "session"] {
        let mut other = binding();
        match field {
            "principal" => other.principal = rtk_types::PrincipalId::from_bytes([9; 16]),
            "device" => other.device = rtk_types::DeviceId::from_bytes([9; 16]),
            "session" => other.session = SessionId([9; 16]),
            _ => unreachable!(),
        }
        let mut cache = ReplayCache::new(10).unwrap();
        assert_eq!(
            verify_request(
                &proof,
                &other,
                "POST",
                "/hook",
                &wss,
                f.clock.now(),
                &mut cache
            )
            .unwrap_err()
            .outcome(),
            rtk_types::Outcome::SignatureInvalid,
            "wrong {field} must reject the proof",
        );
        verify_request(
            &proof,
            &binding(),
            "POST",
            "/hook",
            &wss,
            f.clock.now(),
            &mut cache,
        )
        .unwrap();
    }
    let mut cache = ReplayCache::new(10).unwrap();
    verify_request(
        &proof,
        &binding(),
        "POST",
        "/hook",
        &wss,
        f.clock.now(),
        &mut cache,
    )
    .unwrap();
    assert!(
        verify_request(
            &proof,
            &binding(),
            "POST",
            "/hook",
            &wss,
            f.clock.now(),
            &mut cache
        )
        .is_err()
    );
    assert_eq!(
        delivery
            .send(
                &reg,
                &f.dispatcher.network,
                &f.dispatcher.workers,
                &broker_key,
                Seq(10),
                false,
                Ok(()),
                f.clock.as_ref(),
                &f.dispatcher.compute,
                [3; 16]
            )
            .await
            .unwrap(),
        MemberStatus::CursorAdvanced
    );
    assert_eq!(
        delivery
            .send(
                &reg,
                &f.dispatcher.network,
                &f.dispatcher.workers,
                &broker_key,
                Seq(9),
                true,
                Ok(()),
                f.clock.as_ref(),
                &f.dispatcher.compute,
                [4; 16]
            )
            .await
            .unwrap(),
        MemberStatus::Burned
    );
    assert_eq!(f.origin.sink.deliveries().len(), 1);
    let mut wrong = binding();
    wrong.device = rtk_types::DeviceId::from_bytes([4; 16]);
    assert!(
        verify_request(
            &proof,
            &wrong,
            "POST",
            "/wrong",
            &wss,
            f.clock.now(),
            &mut ReplayCache::new(5).unwrap()
        )
        .is_err()
    );
}

#[test]
fn worker_limits_and_cancellation_keep_sink_failure_isolated() {
    use rtk_webhooks::workers::Workers;
    let workers = Workers::new(worker_limits()).unwrap();
    let a = rtk_types::RegistrationId::from_bytes([1; 16]);
    let b = rtk_types::RegistrationId::from_bytes([2; 16]);
    let one = workers.acquire(a, principal(), common::now()).unwrap();
    let two = workers.acquire(a, principal(), common::now()).unwrap();
    assert!(workers.acquire(a, principal(), common::now()).is_err());
    let other = workers.acquire(b, principal(), common::now()).unwrap();
    drop(one);
    drop(two);
    workers
        .acquire(a, principal(), common::now())
        .unwrap()
        .complete(false, common::now());
    workers
        .acquire(a, principal(), common::now())
        .unwrap()
        .complete(false, common::now());
    assert!(workers.acquire(a, principal(), common::now()).is_err());
    other.complete(true, common::now());
    workers
        .acquire(b, principal(), common::now())
        .unwrap()
        .complete(true, common::now());
    let later = common::now().saturating_add(DurationMs::from_mins(1));
    let probe = workers.acquire(a, principal(), later).unwrap();
    assert!(workers.acquire(a, principal(), later).is_err());
    probe.complete(true, later);
    assert!(workers.acquire(a, principal(), later).is_ok());
}

#[tokio::test]
async fn session_expiry_while_signing_is_queued_prevents_member_delivery() {
    use std::{
        future::{Future, poll_fn},
        num::NonZeroUsize,
        sync::Arc,
        task::Poll,
    };
    let f = Fixture::new().await;
    let reg = f.registration(registration::Kind::MemberDelivery, 1).await;
    let key = Arc::new(SigningKey::generate(
        &mut SeededRng::from_u64(8),
        KeyClass::Broker,
    ));
    let batch = FrameBatch {
        session: SessionId([1; 16]),
        batch: 1,
        frames: vec![],
    };
    let delivery = MemberDelivery::new(
        &reg,
        batch,
        SessionBinding {
            principal: principal(),
            device: device(),
            session: SessionId([1; 16]),
            broker_key: key.verifying_key(),
            expires: f.clock.now().saturating_add(DurationMs::from_secs(1)),
        },
        Seq(10),
        f.clock.now().saturating_add(DurationMs::from_days(1)),
    )
    .unwrap();
    let pool =
        rtk_crypto::ComputePool::new(NonZeroUsize::new(1).unwrap(), NonZeroUsize::new(4).unwrap())
            .unwrap();
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let blocker = pool
        .submit(move || {
            entered.send(()).unwrap();
            blocked.recv().unwrap();
        })
        .unwrap();
    waiting.await.unwrap();
    let send = delivery.send(
        &reg,
        &f.dispatcher.network,
        &f.dispatcher.workers,
        &key,
        Seq(0),
        false,
        Ok(()),
        f.clock.as_ref(),
        &pool,
        [1; 16],
    );
    tokio::pin!(send);
    poll_fn(|cx| {
        assert!(send.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    f.clock.advance(DurationMs::from_secs(2));
    release.send(()).unwrap();
    blocker.await.unwrap();
    assert_eq!(
        send.await.unwrap_err().outcome(),
        rtk_types::Outcome::PolicyDenied
    );
    assert!(f.origin.sink.deliveries().is_empty());
}

#[test]
fn sink_reclamation_preserves_active_requests_rate_windows_and_open_breakers() {
    use rtk_webhooks::workers::Workers;
    let mut limits = worker_limits();
    limits.max_sinks = 1;
    limits.requests_per_minute = 1;
    limits.breaker_failures = 1;
    limits.breaker_cooldown = DurationMs::from_mins(2);
    let a = rtk_types::RegistrationId::from_bytes([1; 16]);
    let b = rtk_types::RegistrationId::from_bytes([2; 16]);
    let now = common::now();
    let later = now.saturating_add(DurationMs::from_mins(1));
    let workers = Workers::new(limits).unwrap();
    let active = workers.acquire(a, principal(), now).unwrap();
    assert!(workers.acquire(b, principal(), later).is_err());
    active.complete(true, now);
    assert!(workers.acquire(b, principal(), now).is_err());
    assert!(workers.acquire(a, principal(), now).is_err());
    workers
        .acquire(b, principal(), later)
        .unwrap()
        .complete(false, later);
    let closed = later.saturating_add(limits.breaker_cooldown);
    assert!(
        workers
            .acquire(
                a,
                principal(),
                later.saturating_add(DurationMs::from_mins(1))
            )
            .is_err()
    );
    assert!(workers.acquire(a, principal(), closed).is_ok());
}
