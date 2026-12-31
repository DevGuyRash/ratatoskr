mod common;
use common::driver::*;
use rtk_delivery::OutboundState;
use rtk_env::Clock;
use rtk_store::{JournalStore, PrimaryStore, Scope, SequencedTxn};
use rtk_testkit::{assert_pending, with_paused_time};
use rtk_types::*;
use rtk_webhooks::{
    dispatcher::Dispatch,
    registration::{self, EffectScope, Stance, State},
    rotation::SigningKeys,
    signing::{NoMac, TrustedKey},
    *,
};
use std::{sync::atomic::Ordering, time::Duration};

fn keys() -> SigningKeys {
    SigningKeys::new(Generation(1), WebhookSigner::Ed25519(common::key()), 100).unwrap()
}

async fn advance_attempt_time(f: &Fixture, millis: u64) {
    // A registered timer just before the target witnesses timer-driver progress. Advancing
    // alone does not guarantee that expired timers have been processed before the next poll.
    let processed = tokio::time::sleep(Duration::from_millis(millis - 1));
    tokio::pin!(processed);
    assert_pending(&mut processed).await;
    f.clock.advance(DurationMs::from_millis(millis));
    tokio::time::advance(Duration::from_millis(millis)).await;
    processed.await;
}

fn assert_response_time(f: &Fixture) {
    let response = f
        .trace
        .records()
        .into_iter()
        .find(|record| record.machine == "webhook.outbound.response")
        .expect("the observed response is traced");
    // The response's timestamp is captured before persistence. A slow save must not hide
    // an early timeout by leaving the overall dispatch future pending until the later step.
    assert_eq!(
        response.at,
        f.clock.now(),
        "response observed before its deadline"
    );
}

#[tokio::test]
async fn terminal_receipts_survive_failed_saves_and_are_published_once() {
    for kind in [registration::Kind::Ping, registration::Kind::Egress] {
        let f = Fixture::new().await;
        let reg = f.registration(kind, 1).await;
        let mut signing = keys();
        let mut job = f.job(&reg, 1, &mut signing).await;
        let mut rng = rtk_crypto::SeededRng::from_u64(1);
        f.host.reports_unavailable.store(true, Ordering::SeqCst);
        assert_eq!(
            f.dispatcher
                .attempt(
                    &mut job,
                    &reg,
                    &signing,
                    &f.executor,
                    &f.host,
                    &NoMac,
                    &mut rng
                )
                .await
                .unwrap_err()
                .outcome(),
            Outcome::JournalUnavailable
        );
        assert_eq!(job.machine().state(), OutboundState::Acknowledged);
        assert!(f.host.receipts.lock().unwrap().is_empty());
        let stored = job.snapshot().unwrap();
        job = dispatcher::DeliveryJob::restore(&reg, &stored, job.event().digest()).unwrap();
        f.host.reports_unavailable.store(false, Ordering::SeqCst);
        for _ in 0..2 {
            assert_eq!(
                f.dispatcher
                    .attempt(
                        &mut job,
                        &reg,
                        &signing,
                        &f.executor,
                        &f.host,
                        &NoMac,
                        &mut rng
                    )
                    .await
                    .unwrap(),
                Dispatch::Finished(OutboundState::Acknowledged)
            );
        }
        assert_eq!(f.origin.sink.deliveries().len(), 1);
        assert_eq!(
            *f.host.receipts.lock().unwrap(),
            vec![rtk_proto::ReceiptKind::WebhookDelivered]
        );
    }
}

#[tokio::test]
async fn another_registrations_failed_challenges_do_not_trip_this_sink() {
    let f = Fixture::new().await;
    let victim = f.registration(registration::Kind::Egress, 1).await;
    let mut bad = registration::Registration::propose(
        config(&f.origin.url, registration::Kind::Egress, 2),
        checks(),
        &f.dispatcher.network,
        f.clock.now(),
    )
    .await
    .unwrap();
    bad.publish(&f.host, f.clock.now()).await.unwrap();
    bad.challenge(
        &f.executor.signer,
        None,
        &mut rtk_crypto::SeededRng::from_u64(1),
        f.clock.now(),
    )
    .unwrap();
    for _ in 0..2 {
        assert!(
            bad.verify_challenge(
                &f.dispatcher.network,
                &f.dispatcher.workers,
                f.clock.as_ref()
            )
            .await
            .is_err()
        );
    }
    let mut signing = keys();
    let mut job = f.job(&victim, 1, &mut signing).await;
    f.dispatcher
        .attempt(
            &mut job,
            &victim,
            &signing,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rtk_crypto::SeededRng::from_u64(1),
        )
        .await
        .unwrap();
    assert_eq!(job.machine().state(), OutboundState::Acknowledged);
}

#[tokio::test]
async fn short_e2_window_is_registered_as_e3_at_most_once() {
    let f = Fixture::new().await;
    let mut cfg = config(&f.origin.url, registration::Kind::Egress, 1);
    cfg.stance = Stance::E2 {
        lookup_url: f.origin.url.clone(),
        idempotency_window: DurationMs::from_days(8),
    };
    let reg = f.with_config(cfg).await;
    assert!(matches!(reg.config().stance, Stance::ShortWindow { .. }));
    let mut signing = keys();
    let job = f.job(&reg, 1, &mut signing).await;
    assert_eq!(
        job.machine().effect().classification().class(),
        EffectClass::E3
    );
}

#[tokio::test]
async fn approval_discloses_compat_forgeability_and_human_expiry() {
    let f = Fixture::new().await;
    let mut cfg = config(&f.origin.url, registration::Kind::Egress, 1);
    for suffix in [
        "?token=value",
        "/token/value",
        "/%73ecret/value",
        "/credential=value",
    ] {
        let mut invalid = cfg.clone();
        invalid.sink_url.push_str(suffix);
        assert!(invalid.approval_text().is_err());
        assert!(
            registration::Registration::propose(
                invalid,
                checks(),
                &f.dispatcher.network,
                f.clock.now()
            )
            .await
            .is_err()
        );
    }
    cfg.stance = Stance::E2 {
        lookup_url: format!("{}?key=value", cfg.sink_url),
        idempotency_window: DurationMs::from_days(10),
    };
    assert!(cfg.approval_text().is_err());
    cfg.stance = Stance::AtMostOnce;
    cfg.signing_mode = SigningMode::CompatHmac;
    let reg = f.with_config(cfg).await;
    assert!(
        reg.approval_text()
            .unwrap()
            .contains("staleness bound plus transmission time")
    );
    assert!(
        reg.approval_text()
            .unwrap()
            .contains("compat-hmac: both sides can forge it")
    );
    assert!(
        reg.approval_text()
            .unwrap()
            .contains(&cloudevents::format_timestamp(reg.config().expires).unwrap())
    );
}

#[tokio::test]
async fn removed_registrations_release_worker_slots_after_the_rate_window() {
    // Verifier P4: challenge/remove churn must not fill a lifetime sink table.
    let f = Fixture::new().await;
    for n in 1..=worker_limits().max_sinks as u8 {
        let mut reg = f.registration(registration::Kind::Ping, n).await;
        reg.remove(&f.host).await.unwrap();
    }
    f.clock.advance(DurationMs::from_mins(1));
    let reg = f.registration(registration::Kind::Ping, 11).await;
    let mut signing = keys();
    let mut job = f.job(&reg, 11, &mut signing).await;
    assert_eq!(
        f.dispatcher
            .attempt(
                &mut job,
                &reg,
                &signing,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rtk_crypto::SeededRng::from_u64(1),
            )
            .await
            .unwrap(),
        Dispatch::Finished(OutboundState::Acknowledged)
    );
    assert_eq!(f.origin.sink.deliveries().len(), 1);
}

#[tokio::test]
async fn removed_and_expired_registrations_release_quota() {
    let f = Fixture::new().await;
    let reg = f.registration(registration::Kind::Ping, 1).await;
    let mut registry = registration::Registry::new(1, 1).unwrap();
    registry.insert(reg, f.clock.now()).unwrap();
    registry.apply_authority(&rtk_proto::AuthorityEvent::RegistrationRemoved {
        space: space(),
        registration: RegistrationId::from_bytes([1; 16]),
        kind: rtk_proto::RegistrationKind::Webhook,
    });
    let second = f.registration(registration::Kind::Ping, 2).await;
    let expires = second.config().expires;
    registry.insert(second, f.clock.now()).unwrap();
    f.clock.set(expires);
    let mut next = config(&f.origin.url, registration::Kind::Ping, 3);
    next.expires = expires.saturating_add(DurationMs::from_days(1));
    registry
        .insert(f.with_config(next).await, f.clock.now())
        .unwrap();
}

#[tokio::test]
async fn queued_delivery_after_rotation_verifies_with_both_pinned_generations() {
    let f = Fixture::new().await;
    let mut reg = f.registration(registration::Kind::Egress, 1).await;
    let mut keys = keys();
    let mut job = f.job(&reg, 1, &mut keys).await;
    let old_pin = common::key().verifying_key();
    let new_key = Ed25519SigningKey::generate(&mut rtk_crypto::SeededRng::from_u64(19));
    let new_pin = new_key.verifying_key();
    keys.rotate(
        Generation(2),
        WebhookSigner::Ed25519(new_key),
        &mut reg,
        f.clock.now(),
    )
    .unwrap();
    assert!(reg.challenge_due(f.clock.now()));
    keys.sink_pinned(Generation(2)).unwrap();
    f.challenge(&mut reg).await;
    assert!(!reg.challenge_due(f.clock.now()));
    f.dispatcher
        .attempt(
            &mut job,
            &reg,
            &keys,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rtk_crypto::SeededRng::from_u64(2),
        )
        .await
        .unwrap();
    assert_eq!(job.machine().state(), OutboundState::Acknowledged);
    let deliveries = f.origin.sink.deliveries();
    assert_eq!(deliveries.len(), 1);
    let delivery = &deliveries[0];
    assert_eq!(delivery.body.as_ref(), job.event().bytes());
    for pin in [old_pin, new_pin] {
        signing::verify(
            delivery.headers["webhook-id"].to_str().unwrap(),
            delivery.headers["webhook-timestamp"].to_str().unwrap(),
            delivery.headers["webhook-signature"].to_str().unwrap(),
            &delivery.body,
            &[TrustedKey::Ed25519(pin)],
            f.clock.now(),
            &NoMac,
            &f.dispatcher.compute,
        )
        .await
        .unwrap();
    }
    let later = f.clock.now().saturating_add(defaults::RETRY_HORIZON);
    assert!(keys.retire_ready(later).is_empty());
    keys.finalized(job.event().id());
    assert_eq!(keys.retire_ready(later), vec![Generation(1)]);
}

#[tokio::test]
async fn signing_preflight_failure_leaves_the_unjournaled_job_retryable() {
    let f = Fixture::new().await;
    let reg = f.registration(registration::Kind::Egress, 1).await;
    let mut correct_keys = keys();
    let mut job = f.job(&reg, 1, &mut correct_keys).await;
    let missing_keys = keys();
    let mut rng = rtk_crypto::SeededRng::from_u64(2);
    assert!(
        f.dispatcher
            .attempt(
                &mut job,
                &reg,
                &missing_keys,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rng
            )
            .await
            .is_err()
    );
    assert_eq!(job.machine().state(), OutboundState::Queued);
    assert_eq!(f.host.record_count().await, 0);
    assert!(f.origin.sink.deliveries().is_empty());
    f.dispatcher
        .attempt(
            &mut job,
            &reg,
            &correct_keys,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rng,
        )
        .await
        .unwrap();
    assert_eq!(job.machine().state(), OutboundState::Acknowledged);
}

#[tokio::test]
async fn verified_egress_journals_before_send_and_preserves_payload() {
    let f = Fixture::new().await;
    let reg = f.registration(registration::Kind::Egress, 1).await;
    let public = common::key().verifying_key();
    let mut keys = keys();
    let mut job = f.job(&reg, 1, &mut keys).await;
    assert_eq!(
        f.dispatcher
            .attempt(
                &mut job,
                &reg,
                &keys,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rtk_crypto::SeededRng::from_u64(2)
            )
            .await
            .unwrap(),
        Dispatch::Finished(OutboundState::Acknowledged)
    );
    assert_eq!(f.host.record_count().await, 2);
    assert_eq!(
        *f.host.receipts.lock().unwrap(),
        vec![rtk_proto::ReceiptKind::WebhookDelivered]
    );
    let declarations = f.host.declarations.lock().unwrap().clone();
    let rtk_proto::ControlPayload::Domain { name, body } = &declarations[0] else {
        panic!("missing declaration")
    };
    assert_eq!(name, "webhook-declared");
    let declared: records::Declared = rtk_codec::from_slice(body).unwrap();
    assert_eq!(declared.registration.id, reg.config().id);
    let mut tx = f
        .host
        .primary
        .sequenced(space(), f.host.lease)
        .await
        .unwrap();
    let sealed = tx
        .get(
            rtk_store::StateTable::Registers,
            rtk_proto::DedupKey(rtk_crypto::sha256(reg.config().id.as_bytes())),
        )
        .await
        .unwrap()
        .unwrap();
    assert!(
        !sealed
            .windows(reg.config().sink_url.len())
            .any(|w| w == reg.config().sink_url.as_bytes())
    );
    let payload_key = rtk_proto::DedupKey(rtk_crypto::sha256(job.event().id().as_str().as_bytes()));
    assert!(
        tx.get(rtk_store::StateTable::LedgerSlices, payload_key)
            .await
            .unwrap()
            .is_none()
    );
    tx.commit().await.unwrap();
    let entries = f
        .host
        .evidence
        .read_from(Scope::Space(space()), 0, 100)
        .await
        .unwrap();
    for entry in entries {
        assert!(
            !entry
                .body()
                .windows(reg.config().sink_url.len())
                .any(|w| w == reg.config().sink_url.as_bytes())
        );
        assert!(
            !entry
                .body()
                .windows(b"message text".len())
                .any(|w| w == b"message text")
        );
    }
    let traces = f.trace.records();
    assert!(traces.iter().all(rtk_env::TraceRecord::digest_matches));
    assert!(
        traces
            .iter()
            .any(|t| t.machine == "webhook.egress.authorize")
    );
    assert!(
        traces
            .iter()
            .any(|t| t.machine == "webhook.outbound.response")
    );
    let deliveries = f.origin.sink.deliveries();
    assert_eq!(deliveries.len(), 1);
    let delivery = &deliveries[0];
    assert_eq!(delivery.body.as_ref(), job.event().bytes());
    signing::verify(
        delivery.headers["webhook-id"].to_str().unwrap(),
        delivery.headers["webhook-timestamp"].to_str().unwrap(),
        delivery.headers["webhook-signature"].to_str().unwrap(),
        &delivery.body,
        &[TrustedKey::Ed25519(public)],
        f.clock.now(),
        &NoMac,
        &f.dispatcher.compute,
    )
    .await
    .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&delivery.body).unwrap();
    assert_eq!(json["data"]["trust"], "untrusted");
    assert!(json["data"]["disclosure_ledger_id"].is_array());
    assert_eq!(
        job.machine().disclosure_state(),
        Some(rtk_proto::DisclosureState::Acknowledged)
    );
}

#[tokio::test]
async fn unavailable_journal_and_freshness_denials_send_nothing() {
    let f = Fixture::new().await;
    let reg = f.registration(registration::Kind::Egress, 1).await;
    let mut keys = keys();
    for outcome in [
        Outcome::PolicyStaleSyncRequired,
        Outcome::PolicyInputStale,
        Outcome::BurnedBeforeDelivery,
        Outcome::PolicyDenied,
    ] {
        *f.host.consent.lock().unwrap() = Some(outcome.clone());
        let mut job = f
            .job(
                &reg,
                10 + keys.active_generation().0 as u8
                    + (if outcome == Outcome::PolicyDenied {
                        3
                    } else if outcome == Outcome::BurnedBeforeDelivery {
                        2
                    } else if outcome == Outcome::PolicyInputStale {
                        1
                    } else {
                        0
                    }),
                &mut keys,
            )
            .await;
        let result = f
            .dispatcher
            .attempt(
                &mut job,
                &reg,
                &keys,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rtk_crypto::SeededRng::from_u64(1),
            )
            .await
            .unwrap();
        assert!(matches!(
            result,
            Dispatch::Deferred(_) | Dispatch::Rejected(_)
        ));
    }
    *f.host.consent.lock().unwrap() = None;
    let mut job = f.job(&reg, 1, &mut keys).await;
    f.host.unavailable.store(true, Ordering::SeqCst);
    let error = f
        .dispatcher
        .attempt(
            &mut job,
            &reg,
            &keys,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rtk_crypto::SeededRng::from_u64(2),
        )
        .await
        .unwrap_err();
    assert_eq!(error.outcome(), Outcome::JournalUnavailable);
    assert!(f.origin.sink.deliveries().is_empty());
}

#[tokio::test]
async fn definite_refusals_and_ambiguous_statuses_use_delivery_machine() {
    let f = Fixture::new().await;
    let reg = f.registration(registration::Kind::Egress, 1).await;
    let mut keys = keys();
    for (i, status) in [
        400, 401, 403, 404, 405, 410, 413, 415, 422, 408, 425, 429, 500, 503,
    ]
    .into_iter()
    .enumerate()
    {
        f.clock.advance(DurationMs::from_mins(1));
        f.origin.sink.set_reply(rtk_testkit::Reply::Fail(status));
        let mut job = f.job(&reg, (i + 1) as u8, &mut keys).await;
        f.dispatcher
            .attempt(
                &mut job,
                &reg,
                &keys,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rtk_crypto::SeededRng::from_u64(i as u64),
            )
            .await
            .unwrap();
        let expected = if (400..500).contains(&status) && ![408, 425, 429].contains(&status) {
            OutboundState::Rejected
        } else {
            OutboundState::OutcomeUnknown
        };
        assert_eq!(job.machine().state(), expected);
        let before = f.origin.sink.deliveries().len();
        assert!(
            f.dispatcher
                .attempt(
                    &mut job,
                    &reg,
                    &keys,
                    &f.executor,
                    &f.host,
                    &NoMac,
                    &mut rtk_crypto::SeededRng::from_u64(i as u64)
                )
                .await
                .is_err()
        );
        assert_eq!(f.origin.sink.deliveries().len(), before);
    }
}

#[tokio::test]
async fn ping_retries_same_event_breaker_trips_and_manual_redrive_is_bounded() {
    let f = Fixture::new().await;
    let reg = f.registration(registration::Kind::Ping, 1).await;
    let mut keys = keys();
    let mut job = f.job(&reg, 1, &mut keys).await;
    f.origin.sink.set_reply(rtk_testkit::Reply::Fail(429));
    let mut rng = rtk_crypto::SeededRng::from_u64(3);
    for _ in 0..2 {
        f.dispatcher
            .attempt(
                &mut job,
                &reg,
                &keys,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rng,
            )
            .await
            .unwrap();
        assert_eq!(job.machine().state(), OutboundState::Queued);
        let due = job.machine().next_attempt_at().unwrap();
        assert!(due.saturating_since(f.clock.now()) <= DurationMs::from_secs(10));
        f.clock.set(due.saturating_add(DurationMs::from_secs(1)));
    }
    let before = f.origin.sink.deliveries();
    assert_eq!(before.len(), 2);
    assert_eq!(
        before[0].headers["webhook-id"],
        before[1].headers["webhook-id"]
    );
    assert_eq!(before[0].body, before[1].body);
    assert_ne!(
        before[0].headers["webhook-timestamp"],
        before[1].headers["webhook-timestamp"]
    );
    assert_eq!(
        f.dispatcher
            .attempt(
                &mut job,
                &reg,
                &keys,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rng
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Overloaded
    );
    assert_eq!(job.machine().state(), OutboundState::Queued);
    f.clock
        .set(common::now().saturating_add(defaults::RETRY_HORIZON));
    assert_eq!(
        f.dispatcher
            .attempt(
                &mut job,
                &reg,
                &keys,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rng
            )
            .await
            .unwrap(),
        Dispatch::DeadLettered
    );
    let controls = f.host.controls.lock().unwrap().clone();
    let rtk_proto::ControlPayload::Domain { name, body } = controls.last().unwrap() else {
        panic!("missing dead letter")
    };
    assert_eq!(name, "webhook-dead-lettered");
    let report: records::DeadLettered = rtk_codec::from_slice(body).unwrap();
    assert_eq!(report.event, *job.event().id());
    f.dispatcher.redrive(&mut job, &reg, &f.host).await.unwrap();
    f.origin.sink.set_reply(rtk_testkit::Reply::Ok);
    f.dispatcher
        .attempt(
            &mut job,
            &reg,
            &keys,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rng,
        )
        .await
        .unwrap();
    assert_eq!(job.machine().state(), OutboundState::Acknowledged);
    assert_eq!(f.origin.sink.deliveries()[2].body, before[0].body);
}

#[tokio::test]
async fn ping_transport_failures_retry_even_for_refusing_http_statuses() {
    let f = Fixture::new().await;
    let reg = f.registration(registration::Kind::Ping, 1).await;
    let mut keys = keys();
    let mut job = f.job(&reg, 1, &mut keys).await;
    f.origin.sink.set_reply(rtk_testkit::Reply::Fail(404));
    let mut rng = rtk_crypto::SeededRng::from_u64(3);
    f.dispatcher
        .attempt(
            &mut job,
            &reg,
            &keys,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rng,
        )
        .await
        .unwrap();
    assert_eq!(job.machine().state(), OutboundState::Queued);
    f.clock.set(job.machine().next_attempt_at().unwrap());
    f.origin.sink.set_reply(rtk_testkit::Reply::Ok);
    f.dispatcher
        .attempt(
            &mut job,
            &reg,
            &keys,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rng,
        )
        .await
        .unwrap();
    assert_eq!(job.machine().state(), OutboundState::Acknowledged);
    let deliveries = f.origin.sink.deliveries();
    assert_eq!(deliveries.len(), 2);
    assert_eq!(deliveries[0].body, deliveries[1].body);
}

#[tokio::test]
async fn challenge_lapse_rotation_and_journaled_removal() {
    let f = Fixture::new().await;
    let mut reg = registration::Registration::propose(
        config(&f.origin.url, registration::Kind::Egress, 1),
        checks(),
        &f.dispatcher.network,
        f.clock.now(),
    )
    .await
    .unwrap();
    assert_eq!(reg.state(f.clock.now()), State::Proposed);
    reg.publish(&f.host, f.clock.now()).await.unwrap();
    assert!(reg.may_deliver(f.clock.now()).is_err());
    let signer = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_u64(4),
        rtk_crypto::KeyClass::Device,
    );
    reg.challenge(
        &signer,
        None,
        &mut rtk_crypto::SeededRng::from_u64(3),
        f.clock.now(),
    )
    .unwrap();
    assert!(
        reg.verify_challenge(
            &f.dispatcher.network,
            &f.dispatcher.workers,
            f.clock.as_ref()
        )
        .await
        .is_err()
    );
    f.challenge(&mut reg).await;
    f.clock.advance(DurationMs::from_days(6));
    assert!(reg.challenge_due(f.clock.now()));
    reg.may_deliver(f.clock.now()).unwrap();
    reg.signing_key_rotated();
    reg.may_deliver(f.clock.now()).unwrap();
    f.clock.advance(DurationMs::from_days(1));
    assert_eq!(reg.state(f.clock.now()), State::Lapsed);
    let mut keys = keys();
    let mut job = f.job(&reg, 2, &mut keys).await;
    assert!(matches!(
        f.dispatcher
            .attempt(
                &mut job,
                &reg,
                &keys,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rtk_crypto::SeededRng::from_u64(1)
            )
            .await
            .unwrap(),
        Dispatch::Deferred(_)
    ));
    assert!(f.origin.sink.deliveries().is_empty());
    f.challenge(&mut reg).await;
    reg.may_deliver(f.clock.now()).unwrap();
    let mut backup = reg.clone();
    f.host.unavailable.store(true, Ordering::SeqCst);
    assert!(reg.remove(&f.host).await.is_err());
    reg.may_deliver(f.clock.now()).unwrap();
    f.host.unavailable.store(false, Ordering::SeqCst);
    reg.remove(&f.host).await.unwrap();
    for entry in f
        .host
        .authority
        .read_from(Scope::Space(space()), 1, 10)
        .await
        .unwrap()
    {
        backup.apply_authority(&rtk_proto::AuthorityEvent::from_body(entry.body()).unwrap());
    }
    assert_eq!(backup.state(f.clock.now()), State::Removed);
}

#[tokio::test]
async fn slow_response_body_does_not_erase_2xx_or_block_sequencing() {
    with_paused_time(async {
        let f = Fixture::new().await;
        let reg = f.registration(registration::Kind::Egress, 1).await;
        let mut keys = keys();
        let mut job = f.job(&reg, 1, &mut keys).await;
        f.origin.hold_response_body.store(true, Ordering::SeqCst);
        let started = tokio::time::Instant::now();
        f.dispatcher
            .attempt(
                &mut job,
                &reg,
                &keys,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rtk_crypto::SeededRng::from_u64(4),
            )
            .await
            .unwrap();
        assert_eq!(job.machine().state(), OutboundState::Acknowledged);
        let mut tx = f
            .host
            .primary
            .sequenced(space(), f.host.lease)
            .await
            .unwrap();
        tx.append_ciphertext(rtk_proto::DedupKey([99; 32]), vec![4, 5])
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(
            started.elapsed(),
            Duration::ZERO,
            "2xx and sequencing must not wait for the body or deadline"
        );
    })
    .await;
}

#[tokio::test]
async fn a_burn_after_journal_prevents_first_byte() {
    let f = Fixture::new().await;
    let reg = f.registration(registration::Kind::Egress, 1).await;
    let mut keys = keys();
    let mut job = f.job(&reg, 1, &mut keys).await;
    f.host.deny_after_journal.store(true, Ordering::SeqCst);
    f.dispatcher
        .attempt(
            &mut job,
            &reg,
            &keys,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rtk_crypto::SeededRng::from_u64(1),
        )
        .await
        .unwrap();
    assert!(f.origin.sink.deliveries().is_empty());
    assert_eq!(
        job.machine().disclosure_state(),
        Some(rtk_proto::DisclosureState::Rejected)
    );
}

#[tokio::test]
async fn registration_rights_effect_scope_and_quotas_are_enforced() {
    let f = Fixture::new().await;
    let mut denied = checks();
    denied.right = Err(Outcome::PolicyDenied);
    assert!(
        registration::Registration::propose(
            config(&f.origin.url, registration::Kind::Egress, 1),
            denied,
            &f.dispatcher.network,
            f.clock.now()
        )
        .await
        .is_err()
    );
    let mut act = config(&f.origin.url, registration::Kind::Egress, 2);
    act.scope = EffectScope::Deploy;
    let mut denied = checks();
    denied.scope_right_and_approval = Err(Outcome::PolicyDenied);
    assert!(
        registration::Registration::propose(act, denied, &f.dispatcher.network, f.clock.now())
            .await
            .is_err()
    );
    let reg = f.registration(registration::Kind::Egress, 1).await;
    assert!(
        reg.approval_text()
            .unwrap()
            .contains(registration::LOSS_OF_CONTROL)
    );
    let destination = reg.inventory_destination().unwrap();
    assert!(destination.name.contains("Notify"));
    assert_eq!(destination.id, destination.expected_id().unwrap());
    let original = event(&reg, 1);
    let outside = event::FrozenEvent::egress(
        event::Egress {
            id: original.id().clone(),
            source: "https://endpoint.example/",
            created: f.clock.now(),
            message: MessageRef {
                space: SpaceId::from_bytes([99; 16]),
                ..original.message().unwrap()
            },
            ledger: original.ledger().unwrap(),
            provenance: "member",
            kind: &rtk_types::Kind::Text,
            content: event::Content::Text("outside scope"),
            attachment_handles: &[],
            burn: &BurnClass::none(),
            burn_by: None,
        },
        None,
    )
    .unwrap();
    assert_eq!(
        dispatcher::DeliveryJob::new(
            &reg,
            outside,
            RequestId::from_bytes([1; 16]),
            Generation(1),
            f.clock.now()
        )
        .err()
        .unwrap()
        .outcome(),
        Outcome::PolicyDenied
    );
    let mut revoked = reg.clone();
    revoked.apply_authority(&rtk_proto::AuthorityEvent::Revocation {
        id: rtk_proto::RevocationId([1; 16]),
        target: rtk_proto::RevocationTarget::Principal(principal()),
        compromised_since: None,
        at: f.clock.now(),
    });
    assert_eq!(revoked.state(f.clock.now()), State::Removed);
    let mut registry = registration::Registry::new(2, 1).unwrap();
    registry.insert(reg, f.clock.now()).unwrap();
    assert_eq!(
        registry
            .insert(
                f.registration(registration::Kind::Ping, 2).await,
                f.clock.now()
            )
            .unwrap_err()
            .outcome(),
        Outcome::Overloaded
    );
}

#[tokio::test]
async fn e2_lookup_and_named_reconciliation_preserve_identity() {
    let f = Fixture::new().await;
    let mut c = config(&f.origin.url, registration::Kind::Egress, 1);
    let origin = rtk_net::Destination::parse(&f.origin.url).unwrap();
    c.stance = Stance::E2 {
        lookup_url: format!("{}/lookup", origin.origin().as_str()),
        idempotency_window: DurationMs::from_days(30),
    };
    let reg = f.with_config(c).await;
    let mut keys = keys();
    let mut job = f.job(&reg, 20, &mut keys).await;
    f.origin.sink.set_reply(rtk_testkit::Reply::Fail(503));
    let mut rng = rtk_crypto::SeededRng::from_u64(44);
    f.dispatcher
        .attempt(
            &mut job,
            &reg,
            &keys,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rng,
        )
        .await
        .unwrap();
    assert_eq!(job.machine().state(), OutboundState::OutcomeUnknown);
    *f.origin.lookup.lock().unwrap() =
        Some(serde_json::json!({"webhook-id": job.event().id().as_str(), "status":"not-found"}));
    f.dispatcher
        .lookup(&mut job, &reg, &f.executor, &f.host, &mut rng)
        .await
        .unwrap();
    assert_eq!(job.machine().state(), OutboundState::Queued);
    f.clock.set(job.machine().next_attempt_at().unwrap());
    f.dispatcher
        .attempt(
            &mut job,
            &reg,
            &keys,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rng,
        )
        .await
        .unwrap();
    *f.origin.lookup.lock().unwrap() =
        Some(serde_json::json!({"webhook-id": job.event().id().as_str(), "status":"acknowledged"}));
    f.clock.advance(DurationMs::from_mins(1));
    f.dispatcher
        .lookup(&mut job, &reg, &f.executor, &f.host, &mut rng)
        .await
        .unwrap();
    assert_eq!(job.machine().state(), OutboundState::Acknowledged);
    let deliveries = f.origin.sink.deliveries();
    assert_eq!(deliveries.len(), 2);
    assert_eq!(deliveries[0].body, deliveries[1].body);

    for (number, resolution, state) in [
        (
            30,
            rtk_proto::Resolution::ConfirmedDone,
            OutboundState::Acknowledged,
        ),
        (
            31,
            rtk_proto::Resolution::Abandoned,
            OutboundState::Abandoned,
        ),
        (
            32,
            rtk_proto::Resolution::ConfirmedNotDone,
            OutboundState::Queued,
        ),
    ] {
        f.clock.advance(DurationMs::from_mins(1));
        let reg = f.registration(registration::Kind::Egress, number).await;
        let mut job = f.job(&reg, number, &mut keys).await;
        f.dispatcher
            .attempt(
                &mut job,
                &reg,
                &keys,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rng,
            )
            .await
            .unwrap();
        let attempt = &job.machine().effect().record().unwrap().statement;
        let record = rtk_proto::Signed::sign(
            rtk_proto::ReconciliationRecord {
                attempt_id: attempt.attempt_id,
                effect_id: attempt.effect_id,
                request_id: attempt.request_id,
                resolution,
                reconciler: device(),
                time: f.clock.now(),
                ceremony: None,
                next_attempt_epoch: (resolution == rtk_proto::Resolution::ConfirmedNotDone)
                    .then_some(1),
            },
            &f.executor.signer,
        )
        .unwrap();
        let binding = rtk_delivery::SignerBinding {
            device: device(),
            key: f.executor.signer.verifying_key(),
        };
        assert!(
            f.dispatcher
                .reconcile(
                    &mut job,
                    record.clone(),
                    &binding,
                    rtk_delivery::ReconcilerDecision::NotAuthorized,
                    &f.host
                )
                .await
                .is_err()
        );
        f.dispatcher
            .reconcile(
                &mut job,
                record.clone(),
                &binding,
                rtk_delivery::ReconcilerDecision::Authorized,
                &f.host,
            )
            .await
            .unwrap();
        assert_eq!(job.machine().state(), state);
        let snapshot = job.snapshot().unwrap();
        let epochs = if resolution == rtk_proto::Resolution::ConfirmedNotDone {
            assert!(
                dispatcher::DeliveryJob::restore(&reg, &snapshot, job.event().digest()).is_err()
            );
            vec![rtk_delivery::EpochResolution {
                record,
                binding,
                decision: rtk_delivery::ReconcilerDecision::Authorized,
            }]
        } else {
            vec![]
        };
        job = dispatcher::DeliveryJob::restore_with_epochs(
            &reg,
            &snapshot,
            job.event().digest(),
            &epochs,
        )
        .unwrap();
        assert_eq!(job.machine().state(), state);
        if state == OutboundState::Queued {
            assert_eq!(job.machine().effect().attempt_epoch(), 1);
            let original = job.event().bytes().to_vec();
            f.origin.sink.set_reply(rtk_testkit::Reply::Ok);
            f.clock.advance(DurationMs::from_mins(1));
            f.dispatcher
                .attempt(
                    &mut job,
                    &reg,
                    &keys,
                    &f.executor,
                    &f.host,
                    &NoMac,
                    &mut rng,
                )
                .await
                .unwrap();
            assert_eq!(job.machine().effect().attempt_epoch(), 1);
            assert_eq!(job.event().bytes(), original);
        }
    }
}

#[tokio::test]
async fn lookup_horizon_expiry_is_a_timeout_and_sends_nothing() {
    let f = Fixture::new().await;
    let mut c = config(&f.origin.url, registration::Kind::Egress, 1);
    let origin = rtk_net::Destination::parse(&f.origin.url).unwrap();
    c.stance = Stance::E2 {
        lookup_url: format!("{}/lookup", origin.origin().as_str()),
        idempotency_window: DurationMs::from_days(30),
    };
    let reg = f.with_config(c).await;
    let mut job = f.job(&reg, 1, &mut keys()).await;
    f.clock.advance(defaults::RETRY_HORIZON);
    assert_eq!(
        f.dispatcher
            .lookup(
                &mut job,
                &reg,
                &f.executor,
                &f.host,
                &mut rtk_crypto::SeededRng::from_u64(1)
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TimedOut
    );
    assert_eq!(job.machine().state(), OutboundState::DeadLettered);
    assert!(f.origin.sink.deliveries().is_empty());
}

#[tokio::test]
async fn twenty_second_absolute_deadline_and_unrelated_sequence_progress() {
    with_paused_time(async {
        let f = Fixture::new().await;
        let reg = f.registration(registration::Kind::Egress, 1).await;
        let mut keys = keys();
        let mut job = f.job(&reg, 1, &mut keys).await;
        f.origin
            .sink
            .set_reply(rtk_testkit::Reply::Delay(Duration::from_secs(60)));
        let started = tokio::time::Instant::now();
        let mut rng = rtk_crypto::SeededRng::from_u64(8);
        {
            let dispatch = f.dispatcher.attempt(
                &mut job,
                &reg,
                &keys,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rng,
            );
            tokio::pin!(dispatch);
            tokio::select! {
                _ = &mut dispatch => panic!("stalled sink returned early"),
                _ = f.origin.sink.wait_for(1, Duration::from_secs(300)) => {}
            }
            let mut tx = f
                .host
                .primary
                .sequenced(space(), f.host.lease)
                .await
                .unwrap();
            tx.append_ciphertext(rtk_proto::DedupKey([90; 32]), vec![9])
                .await
                .unwrap();
            tx.commit().await.unwrap();
            assert_eq!(
                started.elapsed(),
                Duration::ZERO,
                "unrelated sequencing completes while HTTP is pending"
            );
            advance_attempt_time(&f, 19_999).await;
            assert_pending(&mut dispatch).await;
            // Strictly cross the deadline, including Tokio's millisecond rounding.
            advance_attempt_time(&f, 2).await;
            dispatch.await.unwrap();
        }
        assert_eq!(started.elapsed(), Duration::from_millis(20_001));
        assert_response_time(&f);
        assert_eq!(job.machine().state(), OutboundState::OutcomeUnknown);
    })
    .await;
}

#[tokio::test]
async fn cancelled_in_flight_attempt_recovers_as_unknown_without_resending() {
    with_paused_time(async {
        let f = Fixture::new().await;
        let reg = f.registration(registration::Kind::Egress, 1).await;
        let mut keys = keys();
        let mut job = f.job(&reg, 1, &mut keys).await;
        f.origin
            .sink
            .set_reply(rtk_testkit::Reply::Delay(Duration::from_secs(60)));
        let mut rng = rtk_crypto::SeededRng::from_u64(7);
        let started = tokio::time::Instant::now();
        {
            let attempt = f.dispatcher.attempt(
                &mut job,
                &reg,
                &keys,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rng,
            );
            tokio::pin!(attempt);
            tokio::select! {
                _ = &mut attempt => panic!("stalled sink returned early"),
                _ = f.origin.sink.wait_for(1, Duration::from_secs(300)) => {}
            }
        }
        assert_eq!(
            tokio::time::Instant::now(),
            started,
            "cancellation precedes every deadline"
        );
        assert_eq!(f.host.record_count().await, 1);
        let record = job.machine().effect().record().unwrap().clone();
        let snapshot = job.event().snapshot().unwrap();
        let event = event::FrozenEvent::restore(&snapshot, job.event().digest()).unwrap();
        let mut restored = dispatcher::DeliveryJob::new(
            &reg,
            event,
            job.request(),
            job.signing_generation(),
            job.queued_at(),
        )
        .unwrap();
        assert_eq!(
            restored
                .recover(
                    record,
                    None,
                    &rtk_delivery::SignerBinding {
                        device: device(),
                        key: f.executor.signer.verifying_key()
                    },
                    true,
                    &f.executor.effect_key,
                    None,
                )
                .unwrap(),
            rtk_delivery::RecoveryAction::Reconcile
        );
        assert!(
            f.dispatcher
                .attempt(
                    &mut restored,
                    &reg,
                    &keys,
                    &f.executor,
                    &f.host,
                    &NoMac,
                    &mut rng
                )
                .await
                .is_err()
        );
        assert_eq!(f.origin.sink.deliveries().len(), 1);
    })
    .await;
}

#[tokio::test]
async fn five_second_tls_miss_is_a_retryable_presend_failure() {
    with_paused_time(async {
        let f = Fixture::new().await;
        let reg = f.registration(registration::Kind::Egress, 1).await;
        let mut keys = keys();
        let mut job = f.job(&reg, 1, &mut keys).await;
        f.origin.stall_tls.store(true, Ordering::SeqCst);
        let started = tokio::time::Instant::now();
        let mut rng = rtk_crypto::SeededRng::from_u64(9);
        {
            let attempt = f.dispatcher.attempt(
                &mut job,
                &reg,
                &keys,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rng,
            );
            tokio::pin!(attempt);
            tokio::select! {
                _ = &mut attempt => panic!("attempt ended before TLS stalled"),
                _ = f.origin.tls_stalled.notified() => {}
            }
            advance_attempt_time(&f, 4_999).await;
            assert_pending(&mut attempt).await;
            advance_attempt_time(&f, 2).await;
            attempt.await.unwrap();
        }
        assert_eq!(started.elapsed(), Duration::from_millis(5_001));
        assert_response_time(&f);
        assert!(f.origin.sink.deliveries().is_empty());
        assert_eq!(job.machine().state(), OutboundState::Queued);
        assert_eq!(
            job.machine().disclosure_state(),
            Some(rtk_proto::DisclosureState::Rejected)
        );
    })
    .await;
}

#[tokio::test]
async fn approved_duplicate_tolerant_egress_retries_and_counts_duplicate_count() {
    let f = Fixture::new().await;
    let mut config = config(&f.origin.url, registration::Kind::Egress, 1);
    config.stance = registration::Stance::DuplicateTolerant;
    let reg = f.with_config(config).await;
    assert!(reg.approval_text().unwrap().contains("duplicates possible"));
    let mut keys = keys();
    let mut job = f.job(&reg, 1, &mut keys).await;
    let mut rng = rtk_crypto::SeededRng::from_u64(3);
    f.origin.sink.set_reply(rtk_testkit::Reply::Fail(503));
    f.dispatcher
        .attempt(
            &mut job,
            &reg,
            &keys,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rng,
        )
        .await
        .unwrap();
    assert_eq!(job.machine().state(), OutboundState::Queued);
    assert_eq!(job.machine().effect().duplicate_count(), 1);
    f.clock.set(job.machine().next_attempt_at().unwrap());
    f.origin.sink.set_reply(rtk_testkit::Reply::Ok);
    f.dispatcher
        .attempt(
            &mut job,
            &reg,
            &keys,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rng,
        )
        .await
        .unwrap();
    assert_eq!(job.machine().state(), OutboundState::Acknowledged);
    let sent = f.origin.sink.deliveries();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].body, sent[1].body);
    assert_eq!(sent[0].headers["webhook-id"], sent[1].headers["webhook-id"]);
}

#[tokio::test]
async fn observed_success_survives_local_outcome_failures_without_resending() {
    let f = Fixture::new().await;
    let reg = f.registration(registration::Kind::Egress, 1).await;
    let mut keys = keys();
    let mut job = f.job(&reg, 1, &mut keys).await;
    let mut rng = rtk_crypto::SeededRng::from_u64(3);
    f.host.details_unavailable.store(true, Ordering::SeqCst);
    assert!(
        f.dispatcher
            .attempt(
                &mut job,
                &reg,
                &keys,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rng
            )
            .await
            .is_err()
    );
    let snapshot = job.snapshot().unwrap();
    job = dispatcher::DeliveryJob::restore(&reg, &snapshot, job.event().digest()).unwrap();
    f.host.details_unavailable.store(false, Ordering::SeqCst);
    f.host
        .fail_current_after_details
        .store(true, Ordering::SeqCst);
    f.dispatcher
        .attempt(
            &mut job,
            &reg,
            &keys,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rng,
        )
        .await
        .unwrap();
    assert_eq!(job.machine().state(), OutboundState::Acknowledged);
    assert_eq!(f.origin.sink.deliveries().len(), 1);
    assert_eq!(f.host.record_count().await, 2);
}

#[tokio::test]
async fn observed_success_can_be_recorded_after_the_same_claim_lease_is_renewed() {
    let f = Fixture::new().await;
    let reg = f.registration(registration::Kind::Egress, 1).await;
    let mut signing = keys();
    let mut job = f.job(&reg, 1, &mut signing).await;
    let mut rng = rtk_crypto::SeededRng::from_u64(3);
    *f.host.lease_expires.lock().unwrap() = f.clock.now().saturating_add(DurationMs::from_mins(1));
    f.host.details_unavailable.store(true, Ordering::SeqCst);
    assert!(
        f.dispatcher
            .attempt(
                &mut job,
                &reg,
                &signing,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rng
            )
            .await
            .is_err()
    );
    f.clock.advance(DurationMs::from_mins(2));
    f.host.details_unavailable.store(false, Ordering::SeqCst);
    assert_eq!(
        f.dispatcher
            .attempt(
                &mut job,
                &reg,
                &signing,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rng
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );
    assert_eq!(f.host.record_count().await, 1);
    *f.host.lease_expires.lock().unwrap() = f.clock.now().saturating_add(DurationMs::from_mins(1));
    // Current authority may have been revoked; the already-observed result still belongs in
    // the ledger when the original executor's claim fence is valid again.
    *f.host.consent.lock().unwrap() = Some(Outcome::PolicyDenied);
    f.dispatcher
        .attempt(
            &mut job,
            &reg,
            &signing,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rng,
        )
        .await
        .unwrap();
    assert_eq!(job.machine().state(), OutboundState::Acknowledged);
    assert_eq!(f.host.record_count().await, 2);
    assert_eq!(f.origin.sink.deliveries().len(), 1);
}

#[tokio::test]
async fn resumed_journaled_attempt_resolves_burn_staleness_deadline_and_evidence_gap() {
    for refusal in 0..4 {
        let f = Fixture::new().await;
        let reg = f.registration(registration::Kind::Egress, 1).await;
        let mut keys = keys();
        let mut job = f.job(&reg, 1, &mut keys).await;
        let mut rng = rtk_crypto::SeededRng::from_u64(3);
        f.host.unavailable.store(true, Ordering::SeqCst);
        assert!(
            f.dispatcher
                .attempt(
                    &mut job,
                    &reg,
                    &keys,
                    &f.executor,
                    &f.host,
                    &NoMac,
                    &mut rng
                )
                .await
                .is_err()
        );
        f.host.unavailable.store(false, Ordering::SeqCst);
        f.dispatcher
            .retry_pending_journal(&mut job, &reg, &f.host, &mut rng)
            .await
            .unwrap();
        match refusal {
            0 => *f.host.burn.lock().unwrap() = Some(Outcome::BurnedBeforeDelivery),
            1 => *f.host.consent.lock().unwrap() = Some(Outcome::PolicyStaleSyncRequired),
            2 => f.host.expired_deadline.store(true, Ordering::SeqCst),
            _ => f.host.evidence_gap.store(true, Ordering::SeqCst),
        }
        f.dispatcher
            .attempt(
                &mut job,
                &reg,
                &keys,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rng,
            )
            .await
            .unwrap();
        assert_eq!(
            job.machine().disclosure_state(),
            Some(rtk_proto::DisclosureState::Rejected)
        );
        assert!(f.origin.sink.deliveries().is_empty());
        assert_eq!(f.host.record_count().await, 2);
        assert!(job.expire(common::now().saturating_add(DurationMs::from_days(1))));
    }
}

#[tokio::test]
async fn burn_after_connect_prevents_the_first_request_byte() {
    let f = Fixture::new().await;
    let reg = f.registration(registration::Kind::Egress, 1).await;
    let mut keys = keys();
    let mut job = f.job(&reg, 1, &mut keys).await;
    f.host.burn_on_current.store(3, Ordering::SeqCst);
    f.dispatcher
        .attempt(
            &mut job,
            &reg,
            &keys,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rtk_crypto::SeededRng::from_u64(3),
        )
        .await
        .unwrap();
    assert!(f.origin.sink.deliveries().is_empty());
    assert_eq!(
        job.machine().disclosure_state(),
        Some(rtk_proto::DisclosureState::Rejected)
    );
}

#[tokio::test]
async fn restart_preserves_backoff_and_the_original_redrive_deadline() {
    let f = Fixture::new().await;
    let mut reg = f.registration(registration::Kind::Ping, 1).await;
    let mut signing = keys();
    let mut job = f.job(&reg, 1, &mut signing).await;
    let original = job.event().bytes().to_vec();
    let mut rng = rtk_crypto::SeededRng::from_u64(7);
    f.origin.sink.set_reply(rtk_testkit::Reply::Fail(503));
    let mut grew = false;
    let mut below_half = false;
    for failure in 1..=12 {
        f.dispatcher
            .attempt(
                &mut job,
                &reg,
                &signing,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rng,
            )
            .await
            .unwrap();
        let due = job.machine().next_attempt_at();
        let delay = due.unwrap().saturating_since(f.clock.now()).as_millis();
        let cap = (5_000 * (1u64 << (failure - 1))).min(3_600_000);
        assert!(
            delay <= cap,
            "failure {failure}: delay {delay} exceeds {cap}"
        );
        grew |= failure > 1 && delay > cap / 2;
        below_half |= delay < cap / 2;
        let mut tx = f
            .host
            .outbox
            .sequenced(space(), f.host.lease)
            .await
            .unwrap();
        let stored = tx
            .get(
                rtk_store::StateTable::Registers,
                rtk_proto::DedupKey(*job.machine().event_id().as_bytes()),
            )
            .await
            .unwrap()
            .unwrap();
        tx.commit().await.unwrap();
        job = dispatcher::DeliveryJob::restore(&reg, &stored, job.event().digest()).unwrap();
        assert_eq!(job.machine().failures(), failure);
        assert_eq!(job.machine().next_attempt_at(), due);
        assert_eq!(job.event().bytes(), original);
        f.clock.set(
            due.unwrap()
                .max(f.clock.now().saturating_add(DurationMs::from_mins(1))),
        );
    }
    assert!(
        grew,
        "later retries must exercise the increasing backoff bound"
    );
    assert!(
        below_half,
        "full jitter must allow delays in the lower half of the bound"
    );
    f.clock
        .set(common::now().saturating_add(defaults::RETRY_HORIZON));
    f.dispatcher
        .attempt(
            &mut job,
            &reg,
            &signing,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rng,
        )
        .await
        .unwrap();
    let dlq = job.machine().dead_lettered_at().unwrap();
    let snapshot = job.snapshot().unwrap();
    f.clock.set(dlq.saturating_add(DurationMs::from_days(6)));
    f.challenge(&mut reg).await;
    let mut day6 = dispatcher::DeliveryJob::restore(&reg, &snapshot, job.event().digest()).unwrap();
    f.dispatcher
        .redrive(&mut day6, &reg, &f.host)
        .await
        .unwrap();
    assert_eq!(day6.event().id(), job.event().id());
    assert_eq!(day6.machine().dead_lettered_at(), Some(dlq));
    f.clock.set(dlq.saturating_add(DurationMs::from_days(8)));
    let mut day8 = dispatcher::DeliveryJob::restore(&reg, &snapshot, job.event().digest()).unwrap();
    assert_eq!(
        f.dispatcher
            .redrive(&mut day8, &reg, &f.host)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TimedOut
    );
}

#[tokio::test]
async fn registration_selector_is_rechecked_before_retry() {
    let f = Fixture::new().await;
    let mut cfg = config(&f.origin.url, registration::Kind::Egress, 1);
    cfg.scope = EffectScope::Deploy;
    cfg.stance = Stance::DuplicateTolerant;
    let reg = f.with_config(cfg).await;
    let mut signing = keys();
    let mut job = f.job(&reg, 1, &mut signing).await;
    f.origin.sink.set_reply(rtk_testkit::Reply::Fail(503));
    let mut rng = rtk_crypto::SeededRng::from_u64(12);
    f.dispatcher
        .attempt(
            &mut job,
            &reg,
            &signing,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rng,
        )
        .await
        .unwrap();
    f.clock.set(job.machine().next_attempt_at().unwrap());
    f.host.selector_matches.store(false, Ordering::SeqCst);
    assert_eq!(
        f.dispatcher
            .attempt(
                &mut job,
                &reg,
                &signing,
                &f.executor,
                &f.host,
                &NoMac,
                &mut rng
            )
            .await
            .unwrap(),
        Dispatch::Rejected(Outcome::PolicyDenied)
    );
    assert_eq!(f.origin.sink.deliveries().len(), 1);
}

#[tokio::test]
async fn denied_derivatives_and_burned_messages_publish_durable_skip_reports() {
    for reason in [Outcome::PolicyDenied, Outcome::BurnedBeforeDelivery] {
        let f = Fixture::new().await;
        let reg = f.registration(registration::Kind::Egress, 1).await;
        let mut keys = keys();
        let mut job = f.job(&reg, 1, &mut keys).await;
        if reason == Outcome::PolicyDenied {
            *f.host.consent.lock().unwrap() = Some(reason.clone());
        } else {
            *f.host.burn.lock().unwrap() = Some(reason.clone());
        }
        f.host.reports_unavailable.store(true, Ordering::SeqCst);
        let mut rng = rtk_crypto::SeededRng::from_u64(11);
        assert_eq!(
            f.dispatcher
                .attempt(
                    &mut job,
                    &reg,
                    &keys,
                    &f.executor,
                    &f.host,
                    &NoMac,
                    &mut rng
                )
                .await
                .unwrap_err()
                .outcome(),
            Outcome::JournalUnavailable
        );
        let snapshot = job.snapshot().unwrap();
        job = dispatcher::DeliveryJob::restore(&reg, &snapshot, job.event().digest()).unwrap();
        f.host.reports_unavailable.store(false, Ordering::SeqCst);
        for _ in 0..2 {
            assert_eq!(
                f.dispatcher
                    .attempt(
                        &mut job,
                        &reg,
                        &keys,
                        &f.executor,
                        &f.host,
                        &NoMac,
                        &mut rng
                    )
                    .await
                    .unwrap(),
                Dispatch::Rejected(reason.clone())
            );
        }
        assert_eq!(f.host.record_count().await, 0);
        let reports = f.host.controls.lock().unwrap();
        assert_eq!(reports.len(), 1);
        let rtk_proto::ControlPayload::Domain { name, body } = &reports[0] else {
            panic!("skip control")
        };
        assert_eq!(name, "webhook-skipped");
        let skipped: records::Skipped = rtk_codec::from_slice(body).unwrap();
        assert_eq!(skipped.event, *job.event().id());
        assert_eq!(skipped.message, job.event().message());
        assert_eq!(skipped.reason, reason);
        assert!(f.origin.sink.deliveries().is_empty());
    }
}

#[tokio::test]
async fn stale_consent_and_burn_feed_defer_without_skip_reports() {
    for consent in [true, false] {
        let f = Fixture::new().await;
        let reg = f.registration(registration::Kind::Egress, 1).await;
        let mut keys = keys();
        let mut job = f.job(&reg, 1, &mut keys).await;
        if consent {
            *f.host.consent.lock().unwrap() = Some(Outcome::PolicyStaleSyncRequired);
        } else {
            *f.host.burn.lock().unwrap() = Some(Outcome::PolicyStaleSyncRequired);
        }
        assert!(matches!(
            f.dispatcher
                .attempt(
                    &mut job,
                    &reg,
                    &keys,
                    &f.executor,
                    &f.host,
                    &NoMac,
                    &mut rtk_crypto::SeededRng::from_u64(11)
                )
                .await
                .unwrap(),
            Dispatch::Deferred(_)
        ));
        assert!(f.host.controls.lock().unwrap().is_empty());
        assert!(f.origin.sink.deliveries().is_empty());
    }
}

#[tokio::test]
async fn configured_challenge_lapse_and_retry_backoff_survive_registration_storage() {
    let f = Fixture::new().await;
    let settings = OperationalDefaults {
        challenge_reverify_interval: DurationMs::from_hours(2),
        challenge_reverify_lead: DurationMs::from_mins(30),
        retry_backoff_base: DurationMs::from_millis(1),
        retry_backoff_cap: DurationMs::from_millis(1),
        ..Default::default()
    };
    let mut reg = registration::Registration::propose_with_defaults(
        config(&f.origin.url, registration::Kind::Ping, 1),
        checks(),
        &f.dispatcher.network,
        f.clock.now(),
        settings.clone(),
    )
    .await
    .unwrap();
    reg.publish(&f.host, f.clock.now()).await.unwrap();
    f.challenge(&mut reg).await;
    let stored = rtk_codec::to_vec(&reg).unwrap();
    let reg: registration::Registration = rtk_codec::from_slice(&stored).unwrap();
    assert_eq!(reg.operational_defaults(), &settings);
    assert!(!reg.challenge_due(common::now().saturating_add(DurationMs::from_mins(89))));
    assert!(reg.challenge_due(common::now().saturating_add(DurationMs::from_mins(90))));
    assert_eq!(
        reg.state(common::now().saturating_add(DurationMs::from_mins(119))),
        State::Verified
    );
    assert_eq!(
        reg.state(common::now().saturating_add(DurationMs::from_hours(2))),
        State::Lapsed
    );
    let mut keys = keys();
    let mut job = f.job(&reg, 1, &mut keys).await;
    f.origin.sink.set_reply(rtk_testkit::Reply::Fail(429));
    f.dispatcher
        .attempt(
            &mut job,
            &reg,
            &keys,
            &f.executor,
            &f.host,
            &NoMac,
            &mut rtk_crypto::SeededRng::from_u64(3),
        )
        .await
        .unwrap();
    assert_eq!(job.machine().state(), OutboundState::Queued);
    assert!(
        job.machine()
            .next_attempt_at()
            .unwrap()
            .saturating_since(f.clock.now())
            <= DurationMs::from_millis(1)
    );
    assert_eq!(f.origin.sink.deliveries().len(), 1);
}

#[tokio::test]
async fn configured_webhook_retention_covers_implemented_and_requested_horizons() {
    let f = Fixture::new().await;
    let mut conf = config(&f.origin.url, registration::Kind::Egress, 1);
    conf.stance = Stance::E2 {
        lookup_url: format!("{}/lookup", f.origin.url),
        idempotency_window: DurationMs::from_days(7),
    };
    let settings = OperationalDefaults {
        retry_horizon: DurationMs::from_hours(1),
        redrive_window: DurationMs::from_hours(1),
        egress_event_max_size: 1,
        ..Default::default()
    };
    let reg = registration::Registration::propose_with_defaults(
        conf,
        checks(),
        &f.dispatcher.network,
        f.clock.now(),
        settings,
    )
    .await
    .unwrap();
    // C1's still-implemented 24-hour retry plus 7-day redrive window exceeds
    // this sink's seven days. Requesting two hours cannot silently strengthen E3 to E2.
    assert!(matches!(reg.config().stance, Stance::ShortWindow { .. }));
    let payload = event(&reg, 1);
    let error = dispatcher::DeliveryJob::new(
        &reg,
        payload,
        RequestId::from_bytes([1; 16]),
        Generation(1),
        common::now(),
    )
    .err()
    .unwrap();
    assert_eq!(
        error.outcome(),
        Outcome::BoundViolated {
            parameter: Param::EgressEventMaxSize
        }
    );
    assert!(
        error.skipped().is_some(),
        "oversize events must be reported, never truncated"
    );
    for (retention_days, qualifies) in [(11, false), (14, true)] {
        let mut config = config(&f.origin.url, registration::Kind::Egress, 2);
        config.stance = Stance::E2 {
            lookup_url: format!("{}/lookup", f.origin.url),
            idempotency_window: DurationMs::from_days(retention_days),
        };
        // The requested 2-day retry plus 10-day redrive window is 12 days.
        let reg = registration::Registration::propose_with_defaults(
            config,
            checks(),
            &f.dispatcher.network,
            f.clock.now(),
            OperationalDefaults {
                retry_horizon: DurationMs::from_days(2),
                redrive_window: DurationMs::from_days(10),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(matches!(reg.config().stance, Stance::E2 { .. }), qualifies);
        let job = dispatcher::DeliveryJob::new(
            &reg,
            event(&reg, 2),
            RequestId::from_bytes([2; 16]),
            Generation(1),
            common::now(),
        )
        .unwrap();
        assert_eq!(
            job.machine().effect().classification().class(),
            if qualifies {
                EffectClass::E2
            } else {
                EffectClass::E3
            }
        );
    }
}

#[tokio::test]
async fn configured_egress_size_allows_a_larger_complete_event_and_preserves_its_exact_outbox_bytes()
 {
    use rtk_webhooks::event::{Content, Egress, EventId, FrozenEvent};
    let text = "a".repeat(2 * 1024 * 1024 + 1);
    let settings = OperationalDefaults {
        egress_event_max_size: 3 * 1024 * 1024,
        ..Default::default()
    };
    let f = Fixture::new().await;
    let reg = registration::Registration::propose_with_defaults(
        config(&f.origin.url, registration::Kind::Egress, 1),
        checks(),
        &f.dispatcher.network,
        f.clock.now(),
        settings.clone(),
    )
    .await
    .unwrap();
    let message = MessageRef {
        space: space(),
        seq: Seq(1),
        header_digest: HeaderDigest::from_bytes([1; 32]),
    };
    let event = FrozenEvent::egress_with_defaults(
        Egress {
            id: EventId::egress(reg.config().id, message, Generation(1)).unwrap(),
            source: "https://endpoint.example/",
            created: common::now(),
            message: MessageRef {
                space: space(),
                seq: Seq(1),
                header_digest: HeaderDigest::from_bytes([1; 32]),
            },
            ledger: rtk_proto::LedgerId([1; 16]),
            provenance: "member",
            kind: &rtk_types::Kind::Text,
            content: Content::Text(&text),
            attachment_handles: &[],
            burn: &BurnClass::none(),
            burn_by: None,
        },
        None,
        &settings,
    )
    .unwrap();
    let json: serde_json::Value = serde_json::from_slice(event.bytes()).unwrap();
    assert_eq!(json["data"]["text"].as_str(), Some(text.as_str()));
    let restored =
        FrozenEvent::restore_with_defaults(&event.snapshot().unwrap(), event.digest(), &settings)
            .unwrap();
    assert_eq!(restored.bytes(), event.bytes());
    assert_eq!(restored.digest(), event.digest());
    let job = dispatcher::DeliveryJob::new(
        &reg,
        event,
        RequestId::from_bytes([1; 16]),
        Generation(1),
        common::now(),
    )
    .unwrap();
    let restored =
        dispatcher::DeliveryJob::restore(&reg, &job.snapshot().unwrap(), job.event().digest())
            .unwrap();
    assert_eq!(restored.event().bytes(), job.event().bytes());
}

#[test]
fn changing_paths_or_registration_ids_cannot_bypass_the_sink_breaker() {
    let pool = workers::Workers::new(worker_limits()).unwrap();
    let one = config(
        "https://sink.example.org/one",
        registration::Kind::Egress,
        1,
    );
    let two = config(
        "https://sink.example.org/two",
        registration::Kind::Egress,
        2,
    );
    let other = config(
        "https://elsewhere.example.org/two",
        registration::Kind::Egress,
        3,
    );
    for _ in 0..2 {
        pool.acquire_sink(&one, common::now())
            .unwrap()
            .complete(false, common::now());
    }
    assert!(pool.acquire_sink(&two, common::now()).is_err());
    assert!(pool.acquire_sink(&other, common::now()).is_ok());
}
