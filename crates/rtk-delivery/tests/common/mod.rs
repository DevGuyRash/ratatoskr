#![allow(dead_code)]
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_delivery::*;
use rtk_proto::{ApprovalDigest, AttemptEvent, AttemptRecord, LedgerId, Signed};
use rtk_types::*;
use std::collections::BTreeSet;
pub fn t(n: u64) -> Timestamp {
    Timestamp::from_millis(n)
}
pub fn d(n: u8) -> DeviceId {
    DeviceId::from_bytes([n; 16])
}
pub fn p(n: u8) -> PrincipalId {
    PrincipalId::from_bytes([n; 16])
}
pub fn r(n: u8) -> RequestId {
    RequestId::from_bytes([n; 16])
}
pub fn s(n: u8) -> SpaceId {
    SpaceId::from_bytes([n; 16])
}
pub fn a(n: u8) -> AttemptId {
    AttemptId::from_bytes([n; 16])
}
pub fn ledger(n: u8) -> LedgerId {
    LedgerId([n; 16])
}
pub fn effect(n: u8) -> EffectId {
    EffectId::from_bytes([n; 32])
}
pub fn m(n: u64) -> MessageRef {
    MessageRef {
        space: s(1),
        seq: Seq(n),
        header_digest: HeaderDigest::from_bytes([n as u8; 32]),
    }
}
pub fn signer(seed: u64) -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_u64(seed), KeyClass::Device)
}
pub fn binding(key: &SigningKey, device: DeviceId) -> SignerBinding {
    SignerBinding {
        device,
        key: key.verifying_key(),
    }
}
pub fn contract(class: EffectClass, stance: E3Stance) -> EffectClassification {
    classify_operation(Some(declaration(class, stance))).unwrap()
}
pub fn declaration(class: EffectClass, stance: E3Stance) -> EffectDeclaration {
    EffectDeclaration {
        class: Some(class),
        stance,
        duplicate_tolerant: stance == E3Stance::AtLeastOnce,
        internal_transaction_dedup_fence: true,
        synchronous_durability: true,
        durable_external_keys: true,
        external_lookup: true,
        external_retention: DurationMs::from_days(30),
        retry_horizon: DurationMs::from_days(1),
        redrive_horizon: DurationMs::from_days(7),
        clock_skew: DurationMs::from_secs(30),
    }
}
pub fn checks() -> EffectChecks {
    EffectChecks {
        authority: Ok(()),
        budget: Ok(()),
        burn: Ok(()),
        consent: Ok(()),
        current_holder: d(1),
        claim_generation: Generation(1),
        lease_expires: t(u64::MAX - 1),
        deadline: t(u64::MAX - 1),
        evidence_complete: true,
        broker_regressed: false,
    }
}
pub fn attempt(
    key: &SigningKey,
    id: AttemptId,
    class: EffectClass,
    disclosure: bool,
    approvals: BTreeSet<ApprovalDigest>,
) -> AttemptEvent {
    let effect_key = EffectKey::from_bytes([1; 32]);
    let args = [1u8];
    let record = AttemptRecord {
        attempt_id: id,
        effect_id: effect(1),
        request_id: r(1),
        claim_generation: Generation(1),
        effect_class: class,
        executor: d(1),
        time: t(1),
        disclosure_ref: disclosure.then_some(ledger(1)),
        args_commitment: ArgsCommitment(
            args_commitment(&effect_key, "op", &args, &r(1), &effect(1)).unwrap(),
        ),
    };
    let intent = disclosure.then(|| {
        Signed::sign(
            rtk_proto::DisclosureIntent {
                ledger_id: ledger(1),
                attempt_id: id,
                space: s(1),
                object: rtk_proto::DisclosedObject::Message(m(1)),
                path: rtk_proto::DisclosurePath::Webhook,
                recipient_class: rtk_proto::RecipientClass::NamedSink,
                host_operated: false,
                actor: d(1),
                time: t(1),
                expiry: None,
            },
            key,
        )
        .unwrap()
    });
    AttemptEvent::new(Signed::sign(record, key).unwrap(), intent, approvals).unwrap()
}
pub fn start_machine(
    class: EffectClass,
    stance: E3Stance,
) -> (EffectMachine, SigningKey, EffectKey) {
    let key = signer(1);
    let effect_key = EffectKey::from_bytes([1; 32]);
    let mut machine = EffectMachine::new(effect(1), r(1), contract(class, stance)).unwrap();
    let event = machine
        .prepare(
            attempt(&key, a(1), class, false, BTreeSet::new()),
            &binding(&key, d(1)),
            &effect_key,
            "op",
            &[1u8],
            &r(1),
            &checks(),
            t(1),
        )
        .unwrap();
    machine
        .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
        .unwrap();
    (machine, key, effect_key)
}
pub fn record_result(machine: &mut EffectMachine, key: &SigningKey, result: ExternalResult) {
    let record = machine
        .observe(
            result,
            (result != ExternalResult::PreCallFailure).then_some(Seq(2)),
            t(2),
        )
        .unwrap();
    let event = machine
        .record_outcome(
            Signed::sign(record, key).unwrap(),
            &binding(key, d(1)),
            &checks(),
            t(2),
        )
        .unwrap();
    machine
        .journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
        .unwrap();
}

pub fn budget(n: u8) -> BudgetId {
    BudgetId([n; 16])
}
