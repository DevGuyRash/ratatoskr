use rtk_delivery::{EffectDeclaration, OutboundKind, OutboundMachine, classify_operation};
use rtk_types::{DurationMs, E3Stance, EffectClass, EffectId, RequestId, Timestamp, defaults};
#[test]
fn explicitly_approved_duplicate_tolerant_egress_can_use_the_owned_machine() {
    let classification = classify_operation(Some(EffectDeclaration {
        class: Some(EffectClass::E3),
        stance: E3Stance::AtLeastOnce,
        duplicate_tolerant: true,
        internal_transaction_dedup_fence: false,
        synchronous_durability: false,
        durable_external_keys: false,
        external_lookup: false,
        external_retention: DurationMs::ZERO,
        retry_horizon: defaults::RETRY_HORIZON,
        redrive_horizon: defaults::REDRIVE_WINDOW,
        clock_skew: defaults::SIGNATURE_FRESHNESS,
    }))
    .unwrap();
    assert!(
        OutboundMachine::new(
            OutboundKind::EgressWebhook,
            EffectId::from_bytes([1; 32]),
            RequestId::from_bytes([1; 16]),
            classification,
            Timestamp::UNIX_EPOCH
        )
        .is_ok()
    );
}
