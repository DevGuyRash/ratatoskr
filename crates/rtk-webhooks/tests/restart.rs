//! Restarts at the verifier P3 boundary: durable outcome append before the final outbox save.
mod common;
use common::driver::*;
use rtk_crypto::SeededRng;
use rtk_delivery::{OutboundState, RecoveredOutcome, RecoveryAction, SignerBinding};
use rtk_env::Clock;
use rtk_proto::{EvidenceEvent, Resolution, Signed};
use rtk_store::{JournalStore, PrimaryStore, SequencedTxn};
use rtk_types::*;
use rtk_webhooks::{
    WebhookSigner, dispatcher::*, registration, rotation::SigningKeys, signing::NoMac,
};
use std::sync::atomic::Ordering;

fn keys() -> SigningKeys {
    SigningKeys::new(Generation(1), WebhookSigner::Ed25519(common::key()), 100).unwrap()
}
async fn durable_snapshot(f: &Fixture, job: &DeliveryJob) -> Vec<u8> {
    let mut tx = f
        .host
        .outbox
        .sequenced(space(), f.host.lease)
        .await
        .unwrap();
    let snapshot = tx
        .get(
            rtk_store::StateTable::Registers,
            rtk_proto::DedupKey(*job.machine().event_id().as_bytes()),
        )
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    snapshot
}
async fn attempt(
    f: &Fixture,
    job: &mut DeliveryJob,
    reg: &registration::Registration,
    keys: &SigningKeys,
) -> rtk_webhooks::Result<Dispatch> {
    f.dispatcher
        .attempt(
            job,
            reg,
            keys,
            &f.executor,
            &f.host,
            &NoMac,
            &mut SeededRng::from_u64(9 + f.host.record_count().await),
        )
        .await
}

#[tokio::test]
async fn replay_after_outcome_append_clears_stale_observation() {
    for status in [Some(200), Some(503), None] {
        let f = Fixture::new().await;
        let reg = f.registration(registration::Kind::Egress, 1).await;
        let mut keys = keys();
        let mut job = f.job(&reg, 1, &mut keys).await;
        if let Some(status) = status {
            f.origin.sink.set_reply(rtk_testkit::Reply::Fail(status));
        } else {
            f.origin.stall_tls.store(true, Ordering::SeqCst);
        }
        f.host
            .fail_saves_after_outcome
            .store(true, Ordering::SeqCst);
        assert_eq!(
            attempt(&f, &mut job, &reg, &keys)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::JournalUnavailable
        );
        assert_eq!(f.host.record_count().await, 2);
        let snapshot = durable_snapshot(&f, &job).await;
        let digest = job.event().digest();
        drop(job);
        let entries = f
            .host
            .evidence
            .read_from(rtk_proto::Scope::Space(space()), 0, 10)
            .await
            .unwrap();
        let EvidenceEvent::Attempt(attempt_record) =
            EvidenceEvent::from_body(entries[0].body()).unwrap()
        else {
            panic!("attempt")
        };
        let EvidenceEvent::Outcome(outcome_record) =
            EvidenceEvent::from_body(entries[1].body()).unwrap()
        else {
            panic!("outcome")
        };
        let observation = f
            .host
            .observation(outcome_record.statement.details_seq.unwrap())
            .await;
        assert_eq!(observation.first_byte_written, status.is_some());
        let binding = SignerBinding {
            device: device(),
            key: f.executor.signer.verifying_key(),
        };
        let mut restored = DeliveryJob::restore(&reg, &snapshot, digest).unwrap();
        let action = restored
            .recover(
                attempt_record.record().clone(),
                Some(RecoveredOutcome {
                    record: outcome_record,
                    binding: binding.clone(),
                }),
                &binding,
                true,
                &f.executor.effect_key,
                Some(&observation),
            )
            .unwrap();
        assert_eq!(
            action,
            match status {
                Some(200) => RecoveryAction::Complete,
                None => RecoveryAction::RetrySameKey,
                _ => RecoveryAction::Reconcile,
            }
        );
        f.host
            .fail_saves_after_outcome
            .store(false, Ordering::SeqCst);
        f.origin.stall_tls.store(false, Ordering::SeqCst);
        f.origin.sink.set_reply(rtk_testkit::Reply::Ok);
        if status == Some(503) {
            let a = &attempt_record.record().statement;
            let resolution = Signed::sign(
                rtk_proto::ReconciliationRecord {
                    attempt_id: a.attempt_id,
                    effect_id: a.effect_id,
                    request_id: a.request_id,
                    resolution: Resolution::ConfirmedNotDone,
                    reconciler: device(),
                    time: f.clock.now(),
                    next_attempt_epoch: Some(1),
                },
                &f.executor.signer,
            )
            .unwrap();
            f.dispatcher
                .reconcile(
                    &mut restored,
                    resolution,
                    &binding,
                    rtk_delivery::ReconcilerDecision::Authorized,
                    &f.host,
                )
                .await
                .unwrap();
        }
        assert_eq!(
            attempt(&f, &mut restored, &reg, &keys).await.unwrap(),
            Dispatch::Finished(OutboundState::Acknowledged)
        );
        assert_eq!(
            f.origin.sink.deliveries().len(),
            if status == Some(503) { 2 } else { 1 }
        );
        assert_eq!(
            f.host.record_count().await,
            match status {
                Some(200) => 2,
                None => 4,
                _ => 5,
            }
        );
    }
}

#[tokio::test]
async fn restored_observation_reuses_its_record_with_a_non_idempotent_sealer() {
    let f = Fixture::new().await;
    let reg = f.registration(registration::Kind::Egress, 1).await;
    let mut keys = keys();
    let mut job = f.job(&reg, 1, &mut keys).await;
    f.host
        .fail_saves_after_outcome
        .store(true, Ordering::SeqCst);
    assert_eq!(
        attempt(&f, &mut job, &reg, &keys)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::JournalUnavailable
    );
    let snapshot = durable_snapshot(&f, &job).await;
    let digest = job.event().digest();
    drop(job);
    let mut restored = DeliveryJob::restore(&reg, &snapshot, digest).unwrap();
    f.host
        .fail_saves_after_outcome
        .store(false, Ordering::SeqCst);
    assert_eq!(
        attempt(&f, &mut restored, &reg, &keys).await.unwrap(),
        Dispatch::Finished(OutboundState::Acknowledged)
    );
    assert_eq!(f.origin.sink.deliveries().len(), 1);
    assert_eq!(
        f.host.record_count().await,
        2,
        "one outcome for the attempt"
    );
    assert_eq!(f.host.details_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn checkpoint_replays_a_newer_committed_reconciliation_before_retry() {
    let f = Fixture::new().await;
    let reg = f.registration(registration::Kind::Egress, 1).await;
    let mut keys = keys();
    let mut job = f.job(&reg, 1, &mut keys).await;
    f.origin.sink.set_reply(rtk_testkit::Reply::Fail(503));
    assert_eq!(
        attempt(&f, &mut job, &reg, &keys).await.unwrap(),
        Dispatch::Finished(OutboundState::OutcomeUnknown)
    );
    let snapshot = job.snapshot().unwrap();
    let old_key = job.machine().effect().external_key(&f.executor.effect_key);
    let binding = SignerBinding {
        device: device(),
        key: f.executor.signer.verifying_key(),
    };
    let a = &job.machine().effect().record().unwrap().statement;
    let resolution = Signed::sign(
        rtk_proto::ReconciliationRecord {
            attempt_id: a.attempt_id,
            effect_id: a.effect_id,
            request_id: a.request_id,
            resolution: Resolution::ConfirmedNotDone,
            reconciler: device(),
            time: f.clock.now(),
            next_attempt_epoch: Some(1),
        },
        &f.executor.signer,
    )
    .unwrap();
    f.dispatcher
        .reconcile(
            &mut job,
            resolution,
            &binding,
            rtk_delivery::ReconcilerDecision::Authorized,
            &f.host,
        )
        .await
        .unwrap();
    assert_eq!(f.host.record_count().await, 3);
    let entries = f
        .host
        .evidence
        .read_from(rtk_proto::Scope::Space(space()), 0, 10)
        .await
        .unwrap();
    let EvidenceEvent::Reconciliation(resolution) =
        EvidenceEvent::from_body(entries[2].body()).unwrap()
    else {
        panic!("reconciliation")
    };
    let mut restored = DeliveryJob::restore(&reg, &snapshot, job.event().digest()).unwrap();
    f.dispatcher
        .reconcile(
            &mut restored,
            resolution,
            &binding,
            rtk_delivery::ReconcilerDecision::Authorized,
            &f.host,
        )
        .await
        .unwrap();
    assert_eq!(
        f.host.record_count().await,
        3,
        "replayed append deduplicates"
    );
    assert_eq!(restored.machine().effect().attempt_epoch(), 1);
    assert_ne!(
        restored
            .machine()
            .effect()
            .external_key(&f.executor.effect_key),
        old_key
    );
    f.origin.sink.set_reply(rtk_testkit::Reply::Ok);
    assert_eq!(
        attempt(&f, &mut restored, &reg, &keys).await.unwrap(),
        Dispatch::Finished(OutboundState::Acknowledged)
    );
    let sent = f.origin.sink.deliveries();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].headers["webhook-id"], sent[1].headers["webhook-id"]);
}

#[tokio::test]
async fn reconciliation_supersedes_an_observation_without_a_journaled_outcome() {
    for unavailable in [false, true] {
        let f = Fixture::new().await;
        let reg = f.registration(registration::Kind::Egress, 1).await;
        let mut keys = keys();
        let mut job = f.job(&reg, 1, &mut keys).await;
        f.origin.sink.set_reply(rtk_testkit::Reply::Fail(503));
        f.host.details_unavailable.store(true, Ordering::SeqCst);
        assert_eq!(
            attempt(&f, &mut job, &reg, &keys)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::JournalUnavailable
        );
        let snapshot = durable_snapshot(&f, &job).await;
        let binding = SignerBinding {
            device: device(),
            key: f.executor.signer.verifying_key(),
        };
        let mut restored = DeliveryJob::restore(&reg, &snapshot, job.event().digest()).unwrap();
        let record = restored.machine().effect().record().unwrap().clone();
        assert_eq!(
            restored
                .recover(
                    record.clone(),
                    None,
                    &binding,
                    true,
                    &f.executor.effect_key,
                    None
                )
                .unwrap(),
            RecoveryAction::Reconcile
        );
        assert_eq!(f.host.record_count().await, 1);
        let resolution = Signed::sign(
            rtk_proto::ReconciliationRecord {
                attempt_id: record.statement.attempt_id,
                effect_id: record.statement.effect_id,
                request_id: record.statement.request_id,
                resolution: Resolution::ConfirmedNotDone,
                reconciler: device(),
                time: f.clock.now(),
                next_attempt_epoch: Some(1),
            },
            &f.executor.signer,
        )
        .unwrap();
        f.host.unavailable.store(unavailable, Ordering::SeqCst);
        let result = f
            .dispatcher
            .reconcile(
                &mut restored,
                resolution,
                &binding,
                rtk_delivery::ReconcilerDecision::Authorized,
                &f.host,
            )
            .await;
        if unavailable {
            assert_eq!(result.unwrap_err().outcome(), Outcome::JournalUnavailable);
            f.host.unavailable.store(false, Ordering::SeqCst);
            f.dispatcher
                .retry_pending_journal(&mut restored, &reg, &f.host, &mut SeededRng::from_u64(10))
                .await
                .unwrap();
        } else {
            result.unwrap();
        }
        f.host.details_unavailable.store(false, Ordering::SeqCst);
        f.origin.sink.set_reply(rtk_testkit::Reply::Ok);
        if let Some(due) = restored.machine().next_attempt_at() {
            f.clock.set(due);
        }
        assert_eq!(
            attempt(&f, &mut restored, &reg, &keys).await.unwrap(),
            Dispatch::Finished(OutboundState::Acknowledged)
        );
        assert_eq!(restored.machine().effect().attempt_epoch(), 1);
        assert_eq!(f.origin.sink.deliveries().len(), 2);
        assert_eq!(
            f.host.record_count().await,
            4,
            "two attempts, one reconciliation, one outcome"
        );
    }
}
