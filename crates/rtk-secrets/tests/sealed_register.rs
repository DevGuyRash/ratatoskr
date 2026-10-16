//! Public sealed-register proof behavior: exact ordered prefixes, private openings and CAS races.
mod common;
use common::*;
use rtk_crypto::{KeyClass, OsRng, SigningKey};
use rtk_proto::{Signed, UseEffect};
use rtk_secrets::sealed_register::{SealedRegisterItem, SealedSpendLog, SpendProposal};
use rtk_types::{Outcome, Seq};
use std::collections::BTreeMap;

struct Item {
    header: rtk_proto::SignedHeader,
    annotation: rtk_proto::SignedAnnotation,
    plaintext: zeroize::Zeroizing<Vec<u8>>,
}
impl Item {
    fn proof(&self, opened: bool) -> SealedRegisterItem<'_> {
        SealedRegisterItem {
            header: &self.header,
            annotation: &self.annotation,
            plaintext: opened.then_some(self.plaintext.as_slice()),
        }
    }
}
fn item(p: &Signed<SpendProposal>, broker: &SigningKey, seq: u64) -> Item {
    use rtk_proto::*;
    use rtk_types::*;
    use std::collections::BTreeSet;
    let space = SpaceId::from_bytes([9; 16]);
    let request = RequestId::from_bytes([1; 16]);
    let body = SealedBody::new(
        Payload::State(RegisterWrite {
            register: rtk_secrets::sealed_register::register_name(p.statement.handle),
            value: rtk_codec::to_vec(p).unwrap(),
            if_seq: p.statement.if_seq,
        }),
        rtk_crypto::FrankingKey::from_bytes([17; 32]),
    );
    let (size_bucket, plaintext) = body.to_plaintext(&[4096]).unwrap();
    let mut header = PublicHeader {
        space,
        thread: ThreadId::from_bytes([8; 16]),
        sender_device: DeviceId::from_bytes([7; 16]),
        kind: Kind::State,
        op_class: OpClass::None,
        request_id: request,
        parent_request: None,
        ancestry_digest: AncestryDigest::root(&space, &request),
        hop_count: 0,
        claimed_state_change: None,
        claim_generation: Generation(0),
        size_bucket,
        audience: Audience::ThreadSubscribers,
        wake_requested: WakeLevel::None,
        wake_targets: BTreeSet::new(),
        budget_claim: None,
        burn_class: HeaderBurnClass::default(),
        retention_class: RetentionClass::default(),
        effect_class: None,
        idempotency_key: IdempotencyKey([4; 16]),
        content_commitment: rtk_crypto::ContentCommitment([0; 32]),
        policy_generation: Generation(1),
        capability_ref: None,
        prev_link: ChainLink::GENESIS,
    };
    header.content_commitment = rtk_crypto::commit(
        &body.franking_key,
        &header.commitment_input().unwrap(),
        &body.encode().unwrap(),
    );
    let header = Signed::sign(header, &SigningKey::generate(&mut OsRng, KeyClass::Device)).unwrap();
    let annotation = Signed::sign(
        DeliveryAnnotation {
            space,
            seq: Seq(seq),
            generation: Generation(1),
            delivered_at: now(),
            wake_granted: WakeLevel::None,
            header_digest: header.digest().unwrap(),
            epoch: 1,
            franking_tag: rtk_crypto::FrankingTag([0; 32]),
        },
        broker,
    )
    .unwrap();
    Item {
        header,
        annotation,
        plaintext,
    }
}
fn setup() -> (
    rtk_secrets::policy::UsePolicy,
    SigningKey,
    SigningKey,
    BTreeMap<rtk_secrets::CustodianId, rtk_crypto::VerifyingKey>,
) {
    let mut policy = policy();
    policy.budget = rtk_secrets::budget::BudgetPolicy {
        mode: rtk_secrets::budget::BudgetMode::Sequenced,
        count: Some(1),
        slices: Vec::new(),
        carry: None,
    };
    let signer = SigningKey::generate(&mut OsRng, KeyClass::Device);
    let broker = SigningKey::generate(&mut OsRng, KeyClass::Broker);
    let signers = BTreeMap::from([(policy.recipients[0].custodian, signer.verifying_key())]);
    (policy, signer, broker, signers)
}
#[test]
fn exact_gap_free_prefix_proves_only_one_cas_winner_and_never_skips_a_private_state() {
    let (policy, signer, broker, signers) = setup();
    let space = rtk_types::SpaceId::from_bytes([9; 16]);
    let mut log = SealedSpendLog::new(space, &policy).unwrap();
    let custodian = policy.recipients[0].custodian;
    let first = Signed::sign(log.proposal(custodian, [1; 32], 1).unwrap(), &signer).unwrap();
    let rival = Signed::sign(log.proposal(custodian, [2; 32], 1).unwrap(), &signer).unwrap();
    let first = item(&first, &broker, 1);
    let rival = item(&rival, &broker, 2);
    assert_eq!(
        log.replay_page(
            &policy,
            &broker.verifying_key(),
            &signers,
            Seq(2),
            &[rival.proof(true)]
        )
        .unwrap_err()
        .outcome,
        Outcome::SecretBudgetUnreachable
    );
    assert_eq!(log.through(), Seq(0));
    assert_eq!(
        log.replay_page(
            &policy,
            &broker.verifying_key(),
            &signers,
            Seq(1),
            &[first.proof(false)]
        )
        .unwrap_err()
        .outcome,
        Outcome::SecretBudgetUnreachable
    );
    assert_eq!(log.through(), Seq(0));
    // Ending beyond the own accepted sequence must fail without retaining the earlier winner.
    assert!(
        log.replay_page(
            &policy,
            &broker.verifying_key(),
            &signers,
            Seq(1),
            &[first.proof(true), rival.proof(true)]
        )
        .is_err()
    );
    assert!(log.winner(&[1; 32]).is_none());
    log.replay_page(
        &policy,
        &broker.verifying_key(),
        &signers,
        Seq(1),
        &[first.proof(true)],
    )
    .unwrap();
    assert!(log.winner(&[1; 32]).is_some());
    log.replay_page(
        &policy,
        &broker.verifying_key(),
        &signers,
        Seq(2),
        &[rival.proof(true)],
    )
    .unwrap();
    assert!(log.winner(&[2; 32]).is_none());
    assert_eq!(
        log.proposal(custodian, [3; 32], 1).unwrap_err().outcome,
        Outcome::SecretBudgetExhausted
    );
}
#[test]
fn a_signed_annotation_does_not_authenticate_a_replaced_private_opening() {
    let (policy, signer, broker, signers) = setup();
    let mut log = SealedSpendLog::new(rtk_types::SpaceId::from_bytes([9; 16]), &policy).unwrap();
    let proposal = Signed::sign(
        log.proposal(policy.recipients[0].custodian, [1; 32], 1)
            .unwrap(),
        &signer,
    )
    .unwrap();
    let mut message = item(&proposal, &broker, 1);
    message.plaintext[12] ^= 1;
    assert!(
        log.replay_page(
            &policy,
            &broker.verifying_key(),
            &signers,
            Seq(1),
            &[message.proof(true)]
        )
        .is_err()
    );
    assert_eq!(log.through(), Seq(0));
    assert!(log.winner(&[1; 32]).is_none());
}

#[test]
fn effect_command_stays_stable_across_fresh_retry_passports() {
    let (policy, _, _, _) = setup();
    let key = SigningKey::generate(&mut OsRng, KeyClass::Session);
    let mut first = request(&policy, &key, 1).statement;
    first.effect = UseEffect::Journaled {
        class: rtk_proto::ExternalClass::E2,
        attempt_id: rtk_types::AttemptId::from_bytes([1; 16]),
        ext_key: rtk_proto::ExtKey([7; 32]),
    };
    let mut retry = first.clone();
    retry.nonce = [2; 32];
    retry.cell_key = SigningKey::generate(&mut OsRng, KeyClass::Session).verifying_key();
    retry.effect = UseEffect::Journaled {
        class: rtk_proto::ExternalClass::E2,
        attempt_id: rtk_types::AttemptId::from_bytes([2; 16]),
        ext_key: rtk_proto::ExtKey([7; 32]),
    };
    assert_eq!(
        rtk_secrets::budget::use_count_command(&first).unwrap(),
        rtk_secrets::budget::use_count_command(&retry).unwrap()
    );
    retry.parameters.push(1);
    assert_ne!(
        rtk_secrets::budget::use_count_command(&first).unwrap(),
        rtk_secrets::budget::use_count_command(&retry).unwrap()
    );
}
