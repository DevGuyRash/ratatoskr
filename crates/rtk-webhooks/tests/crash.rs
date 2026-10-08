mod common;
use common::driver::*;
use rtk_delivery::{OutboundState, RecoveryAction, SignerBinding};
use rtk_types::Generation;
use rtk_webhooks::{WebhookSigner, registration::Kind, rotation::SigningKeys, signing::NoMac};

#[tokio::test]
async fn crash_window_after_first_byte_requires_reconciliation() {
    let f = Fixture::new().await;
    let reg = f.registration(Kind::Egress, 1).await;
    let mut keys =
        SigningKeys::new(Generation(1), WebhookSigner::Ed25519(common::key()), 10).unwrap();
    let mut job = f.job(&reg, 1, &mut keys).await;
    rtk_env::failpoints::set(
        "webhook.after_first_byte",
        rtk_env::failpoints::Action::Error,
    );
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
        .await;
    rtk_env::failpoints::remove("webhook.after_first_byte");
    assert!(result.is_err());
    assert_eq!(f.origin.sink.deliveries().len(), 1);
    assert_eq!(f.host.record_count().await, 1);
    let record = job.machine().effect().record().unwrap().clone();
    assert_eq!(
        job.recover(
            record,
            None,
            &SignerBinding {
                device: device(),
                key: f.executor.signer.verifying_key()
            },
            true,
            &f.executor.effect_key,
            None,
        )
        .unwrap(),
        RecoveryAction::Reconcile
    );
    assert_eq!(job.machine().state(), OutboundState::OutcomeUnknown);
}
