//! Stored signature integrity (PRD P8, §6.15, §7.5, §7.9–§7.10, §8.4, §10.1,
//! §12.9, §13.1, §13.9, §14.3, §17.4 and §21.1): local damage
//! holds an honest repeat for retry instead of recording a peer or authority refusal.
mod common;
#[path = "common/damage.rs"]
mod damage;

use common::{Member, Pki, SqliteBroker, WAIT};
use damage::{DamagedBody, alter_signature as altered};
use rtk_crypto::{KeyClass, KeyStore, StatementClass};
use rtk_proto::{ControlPayload, Payload, PrincipalKind, Signed, Statement};
use rtk_sdk::{BrokerClient, Compose, SdkError, SpaceKind};
use rtk_types::SpaceId;

async fn holder(seed: u64) -> (Pki, SqliteBroker, Member, SpaceId) {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    let id = member
        .endpoint
        .publish_admission_receiver(space)
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let id = member.endpoint.rotate_admission_key(space).await.unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    client.close().await;
    (pki, broker, member, space)
}

fn row(member: &Member, kind: &str) -> (Vec<u8>, Vec<u8>) {
    rusqlite::Connection::open(&member.db)
        .unwrap()
        .query_row(
            "SELECT key,value FROM sdk_records WHERE kind=?1",
            [kind],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}

fn storage(error: SdkError) {
    assert!(matches!(error, SdkError::Store(_)), "{error:?}");
}

async fn repeat(
    member: &Member,
    broker: &SqliteBroker,
    space: SpaceId,
    name: &str,
    bytes: Vec<u8>,
) -> rtk_proto::Deliver {
    let control = Payload::Control(ControlPayload::Domain {
        name: name.into(),
        body: bytes,
    });
    sequenced(member, broker, space, control).await
}

/// What `member` sends to `space`, as the broker sequenced it.
async fn sequenced(
    member: &Member,
    broker: &SqliteBroker,
    space: SpaceId,
    payload: Payload,
) -> rtk_proto::Deliver {
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let id = member
        .endpoint
        .send(Compose::new(space, thread, payload))
        .await
        .unwrap();
    let (_, send) = member
        .endpoint
        .outbox_batch(128)
        .await
        .unwrap()
        .into_iter()
        .find(|(outbox, _)| *outbox == id)
        .unwrap();
    let accepted: rtk_proto::SendAccepted = broker
        .sequence_raw(member.device, send)
        .await
        .open()
        .unwrap();
    broker
        .log(space)
        .await
        .into_iter()
        .find(|d| d.annotation == accepted.annotation)
        .unwrap()
}

async fn applies(member: &Member, delivery: rtk_proto::Deliver) {
    let seq = delivery.annotation.statement.seq;
    let reports = member.endpoint.process_delivery(delivery).await.unwrap();
    assert!(
        reports
            .iter()
            .any(|r| r.message.seq == seq && r.denial.is_none()),
        "{reports:?}"
    );
    assert_eq!(
        member
            .endpoint
            .space_info(reports[0].message.space)
            .await
            .unwrap()
            .cursor,
        seq
    );
}

// Independent wire shape of the sealed §13.9 control, not a product export.
#[derive(serde::Serialize, serde::Deserialize)]
struct Distribution {
    public: rtk_sdk::AdmissionPublicKey,
    holders: [u8; 32],
    issuer: rtk_types::DeviceId,
    shares: std::collections::BTreeMap<rtk_types::DeviceId, rtk_crypto::HpkeEnvelope>,
}
impl Statement for Distribution {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.admission-key", KeyClass::Device)
    }
}

#[tokio::test]
async fn admission_receiver_repeat_checks_the_stored_signature() {
    let (_pki, broker, member, space) = holder(8101).await;
    let (key, bytes) = row(&member, "admission-receiver");
    let delivery = repeat(&member, &broker, space, "rtk-sdk.admission-receiver", bytes).await;
    let damage = DamagedBody::record_changed(
        &member,
        "admission-receiver",
        key,
        altered::<rtk_sdk::AdmissionReceiver>,
    );
    storage(
        member
            .endpoint
            .process_delivery(delivery.clone())
            .await
            .unwrap_err(),
    );
    damage.lift();
    applies(&member, delivery).await;
}

#[tokio::test]
async fn admission_distribution_repeat_checks_the_stored_signature() {
    let (_pki, broker, member, space) = holder(8102).await;
    let (key, bytes) = row(&member, "admission-shared-key");
    let delivery = repeat(&member, &broker, space, "rtk-sdk.admission-key", bytes).await;
    let damage = DamagedBody::record_changed(
        &member,
        "admission-shared-key",
        key,
        altered::<Distribution>,
    );
    storage(
        member
            .endpoint
            .process_delivery(delivery.clone())
            .await
            .unwrap_err(),
    );
    damage.lift();
    applies(&member, delivery).await;
}

#[tokio::test]
async fn admission_publication_checks_the_stored_distribution_signature() {
    let (_pki, _broker, member, space) = holder(8103).await;
    let honest = member.endpoint.admission_public_key(space).await.unwrap();
    let (key, _) = row(&member, "admission-shared-key");
    let damage = DamagedBody::record_changed(
        &member,
        "admission-shared-key",
        key,
        altered::<Distribution>,
    );
    storage(
        member
            .endpoint
            .admission_public_key(space)
            .await
            .unwrap_err(),
    );
    damage.lift();
    assert_eq!(
        member.endpoint.admission_public_key(space).await.unwrap(),
        honest
    );
}

#[tokio::test]
async fn admission_rotation_checks_the_stored_distribution_signature() {
    let (_pki, _broker, member, space) = holder(8104).await;
    let (key, _) = row(&member, "admission-shared-key");
    let damage = DamagedBody::record_changed(
        &member,
        "admission-shared-key",
        key,
        altered::<Distribution>,
    );
    storage(
        member
            .endpoint
            .rotate_admission_key(space)
            .await
            .unwrap_err(),
    );
    damage.lift();
    member.endpoint.rotate_admission_key(space).await.unwrap();
}

#[tokio::test]
async fn admission_rotation_checks_the_stored_receiver_signature() {
    let (_pki, _broker, member, space) = holder(8105).await;
    let (key, _) = row(&member, "admission-receiver");
    let damage = DamagedBody::record_changed(
        &member,
        "admission-receiver",
        key,
        altered::<rtk_sdk::AdmissionReceiver>,
    );
    storage(
        member
            .endpoint
            .rotate_admission_key(space)
            .await
            .unwrap_err(),
    );
    damage.lift();
    member.endpoint.rotate_admission_key(space).await.unwrap();
}

async fn attribution(
    member: &Member,
    broker: &SqliteBroker,
    space: SpaceId,
) -> (Vec<u8>, Vec<u8>, rtk_proto::Deliver) {
    let signed = Signed::sign(
        rtk_sdk::DelegateAttribution {
            // A delegate, which is no member.
            principal: rtk_types::PrincipalId::from_bytes([88; 16]),
            gateway: member.principal,
            device: member.device,
            space,
            message: rtk_proto::IdempotencyKey([89; 16]),
            holder: member.endpoint.device_key(),
            bearer: true,
            capability_digest: [17; 32],
            operation: "send".into(),
        },
        &member
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let bytes = rtk_codec::to_vec(&signed).unwrap();
    let delivery = repeat(member, broker, space, "rtk-sdk.on-behalf-of", bytes.clone()).await;
    applies(member, delivery).await;
    let (key, _) = row(member, "delegate-attribution");
    let delivery = repeat(member, broker, space, "rtk-sdk.on-behalf-of", bytes.clone()).await;
    (key, bytes, delivery)
}

#[tokio::test]
async fn attribution_repeat_checks_the_stored_signature() {
    let (_pki, broker, member, space) = holder(8106).await;
    let (key, _, delivery) = attribution(&member, &broker, space).await;
    let damage = DamagedBody::record_changed(
        &member,
        "delegate-attribution",
        key,
        altered::<rtk_sdk::DelegateAttribution>,
    );
    storage(
        member
            .endpoint
            .process_delivery(delivery.clone())
            .await
            .unwrap_err(),
    );
    damage.lift();
    applies(&member, delivery).await;
}

#[tokio::test]
async fn attribution_lookup_checks_the_stored_signature() {
    let (_pki, broker, member, space) = holder(8107).await;
    let token = member
        .endpoint
        .grant_capability(
            space,
            member.endpoint.device_key(),
            [rtk_policy::Right::new("send").unwrap()].into(),
            rtk_types::DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let delegate = member.endpoint.delegate(rtk_sdk::DelegateContext::new(
        member.principal,
        rtk_policy::CapabilityToken::from_bytes(token.0).unwrap(),
        member.endpoint.device_key(),
        true,
        rtk_types::RequestId::from_bytes([90; 16]),
    ));
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let id = delegate
        .send_text(space, thread, "attributed".into())
        .await
        .unwrap();
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let message = member.endpoint.sent_ref(id).await.unwrap();
    client.close().await;
    let honest = member
        .endpoint
        .delegate_attribution(message)
        .await
        .unwrap()
        .unwrap();
    let (key, _) = row(&member, "delegate-attribution");
    let damage = DamagedBody::record_changed(
        &member,
        "delegate-attribution",
        key,
        altered::<rtk_sdk::DelegateAttribution>,
    );
    storage(
        member
            .endpoint
            .delegate_attribution(message)
            .await
            .unwrap_err(),
    );
    damage.lift();
    assert_eq!(
        member.endpoint.delegate_attribution(message).await.unwrap(),
        Some(honest)
    );
}

fn notice(
    pki: &Pki,
    space: SpaceId,
    seq: rtk_types::Seq,
    payload: rtk_broker::wire::Notice,
) -> rtk_broker::wire::NoticeDeliver {
    rtk_broker::wire::NoticeDeliver::new(
        Signed::sign(
            rtk_proto::DeliveryAnnotation {
                wake_window: None,
                readmitted: None,
                proven_parent: None,
                request_hop_limit: None,
                claim_exhausted: false,
                space,
                seq,
                generation: rtk_types::Generation(1),
                delivered_at: pki.now(),
                wake_granted: rtk_types::WakeLevel::None,
                header_digest: payload.digest().unwrap(),
                epoch: 0,
                franking_tag: rtk_crypto::FrankingTag([0; 32]),
            },
            &pki.broker,
        )
        .unwrap(),
        payload,
        None,
    )
}

fn alter_notice(bytes: &mut Vec<u8>, signature: bool) {
    let mut notice: rtk_broker::wire::NoticeDeliver = rtk_codec::from_slice(bytes).unwrap();
    if signature {
        let mut sig = notice.annotation.signature.to_bytes();
        sig[0] ^= 1;
        notice.annotation.signature = rtk_crypto::Signature::from_bytes(&sig);
    } else {
        match &mut notice.notice {
            rtk_broker::wire::Notice::BudgetSettled { ledger, .. } => ledger.push('!'),
            rtk_broker::wire::Notice::Burn(burn) => burn.authorization_ref[0] ^= 1,
            _ => panic!("notice fixture"),
        }
    }
    *bytes = rtk_codec::to_vec(&notice).unwrap();
    let _: rtk_broker::wire::NoticeDeliver = rtk_codec::from_slice(bytes).unwrap();
}

/// A notice that comes again is compared with the broker's annotation of the first one. If that
/// was damaged here, the difference is this device's fault and no evidence against the broker.
#[tokio::test]
async fn a_repeated_broker_notice_is_compared_with_the_signed_annotation_kept() {
    let (pki, _broker, member, space) = holder(8110).await;
    let cursor = member.endpoint.space_info(space).await.unwrap().cursor;
    let original = notice(
        &pki,
        space,
        rtk_types::Seq(cursor.0 + 1),
        rtk_broker::wire::Notice::BudgetSettled {
            request: rtk_types::RequestId::from_bytes([68; 16]),
            ledger: "tokens".into(),
            settlement: rtk_broker::budget::Settlement::Usage { actual: 0 },
        },
    );
    member
        .endpoint
        .apply_initial_broker_notice(original.clone())
        .await
        .unwrap();
    let key = damage::DamagedBody::message_key(original.annotation.statement.message_ref());
    let damage = DamagedBody::record_changed(&member, "sequenced-annotation", key, |b| {
        let mut kept: rtk_proto::SignedAnnotation = rtk_codec::from_slice(b).unwrap();
        kept.statement.header_digest = rtk_types::HeaderDigest::from_bytes([1; 32]);
        *b = rtk_codec::to_vec(&kept).unwrap();
    });
    storage(
        member
            .endpoint
            .apply_initial_broker_notice(original.clone())
            .await
            .unwrap_err(),
    );
    damage.lift();
    member
        .endpoint
        .apply_initial_broker_notice(original)
        .await
        .unwrap();
    assert_eq!(
        member.endpoint.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
}

/// The burns of `count` messages, asked for by a device nobody here knows: each waits for facts about
/// it once its notice came.
async fn waiting_burns(
    pki: &Pki,
    broker: &SqliteBroker,
    member: &Member,
    space: SpaceId,
    count: u64,
) -> Vec<rtk_broker::wire::NoticeDeliver> {
    let stranger = Member::enroll(pki, 8113, PrincipalKind::Human).await;
    let key = stranger.keystore.signing_key(rtk_sdk::DEVICE_KEY);
    let key = key.unwrap().unwrap();
    let mut burned = Vec::new();
    for number in 0..count {
        let text = Payload::Text(rtk_proto::TextPayload {
            text: format!("message {number}"),
            supersedes: None,
        });
        let delivery = sequenced(member, broker, space, text).await;
        applies(member, delivery.clone()).await;
        burned.push(delivery);
    }
    let last = member.endpoint.space_info(space).await.unwrap().cursor.0;
    let mut notices = Vec::new();
    for (number, delivery) in burned.into_iter().enumerate() {
        let target = delivery.annotation.statement.message_ref();
        let request = rtk_proto::BurnRequest {
            target,
            requester: stranger.device,
            requested_at: pki.now(),
        };
        let request = Signed::sign(request, &key).unwrap();
        let tombstone = rtk_proto::Tombstone {
            seq: target.seq,
            signed_header: delivery.header,
            burn_authorization: rtk_proto::BurnAuthorization::Explicit(request),
            time: pki.now(),
        };
        let tombstone = Signed::sign(tombstone, &pki.broker).unwrap();
        let burn = rtk_broker::wire::Notice::Burn(tombstone.statement.notice().unwrap());
        let seq = rtk_types::Seq(last + 1 + number as u64);
        let mut noticed = notice(pki, space, seq, burn);
        noticed.burn_proof = Some(Box::new((tombstone, delivery.annotation)));
        notices.push(noticed);
    }
    notices
}

#[tokio::test]
async fn pending_notice_comparison_checks_the_stored_signature() {
    for signature in [true, false] {
        let (pki, broker, member, space) = holder(8112).await;
        let mut burns = waiting_burns(&pki, &broker, &member, space, 2).await;
        let (next, first) = (burns.remove(1), burns.remove(0));
        member
            .endpoint
            .apply_initial_broker_notice(first.clone())
            .await
            .unwrap();
        let key = damage::DamagedBody::message_key(first.annotation.statement.message_ref());
        let damage = DamagedBody::record_changed(&member, "native-broker-notice", key, |b| {
            alter_notice(b, signature)
        });
        storage(
            member
                .endpoint
                .apply_initial_broker_notice(next.clone())
                .await
                .unwrap_err(),
        );
        damage.lift();
        member
            .endpoint
            .apply_initial_broker_notice(next)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn pending_notice_retry_checks_the_stored_signature() {
    for signature in [true, false] {
        let (pki, broker, member, space) = holder(8114).await;
        let mut burns = waiting_burns(&pki, &broker, &member, space, 1).await;
        let pending = burns.remove(0);
        member
            .endpoint
            .apply_initial_broker_notice(pending.clone())
            .await
            .unwrap();
        let key = damage::DamagedBody::message_key(pending.annotation.statement.message_ref());
        let damage = DamagedBody::record_changed(&member, "native-broker-notice", key, |b| {
            alter_notice(b, signature)
        });
        storage(member.endpoint.apply_feeds(pki.feeds(2)).await.unwrap_err());
        damage.lift();
        member.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    }
}

async fn disclosure(
    pki: &Pki,
    member: &Member,
    broker: &SqliteBroker,
    space: SpaceId,
) -> Signed<rtk_proto::DisclosureIntent> {
    let signed = Signed::sign(
        rtk_proto::DisclosureIntent {
            webhook: None,
            ledger_id: rtk_proto::LedgerId::from_bytes([53; 16]),
            attempt_id: rtk_types::AttemptId::from_bytes([54; 16]),
            space,
            object: rtk_proto::DisclosedObject::Space,
            path: rtk_proto::DisclosurePath::Projection,
            recipient_class: rtk_proto::RecipientClass::NamedSink,
            host_operated: false,
            actor: member.device,
            time: pki.now(),
            expiry: None,
        },
        &member
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let delivery = repeat(
        member,
        broker,
        space,
        "rtk-sdk.disclosure",
        rtk_codec::to_vec(&signed).unwrap(),
    )
    .await;
    applies(member, delivery).await;
    signed
}

#[tokio::test]
async fn a_space_reader_cannot_explain_or_list_an_unheld_range() {
    let (pki, broker, member, space) = holder(8217).await;
    let visible = disclosure(&pki, &member, &broker, space).await;
    let hidden = rtk_proto::LedgerId::from_bytes([12; 16]);
    let intent = Signed::sign(
        rtk_proto::DisclosureIntent {
            ledger_id: hidden,
            attempt_id: rtk_types::AttemptId::from_bytes([13; 16]),
            object: rtk_proto::DisclosedObject::ThreadRange {
                thread: member.endpoint.space_info(space).await.unwrap().main_thread,
                from: rtk_types::Seq(1),
                to: rtk_types::Seq(100),
            },
            ..visible.statement.clone()
        },
        &member
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    applies(
        &member,
        repeat(
            &member,
            &broker,
            space,
            "rtk-sdk.disclosure",
            rtk_codec::to_vec(&intent).unwrap(),
        )
        .await,
    )
    .await;
    assert!(matches!(
        member
            .endpoint
            .explain_metadata(rtk_explain::explain::Target::Disclosure(hidden))
            .await,
        Err(SdkError::Outcome(rtk_types::Outcome::NotFound))
    ));
    let page = member.endpoint.disclosures(space, None, 1).await.unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].intent, visible);
}

#[tokio::test]
async fn disclosure_repeat_checks_the_stored_signature() {
    let (_pki, broker, member, space) = holder(8116).await;
    let intent = disclosure(&_pki, &member, &broker, space).await;
    let delivery = repeat(
        &member,
        &broker,
        space,
        "rtk-sdk.disclosure",
        rtk_codec::to_vec(&intent).unwrap(),
    )
    .await;
    let (key, _) = row(&member, "disclosure-intent");
    let damage = DamagedBody::record_changed(
        &member,
        "disclosure-intent",
        key,
        altered::<rtk_proto::DisclosureIntent>,
    );
    storage(
        member
            .endpoint
            .process_delivery(delivery.clone())
            .await
            .unwrap_err(),
    );
    damage.lift();
    applies(&member, delivery).await;
}

#[tokio::test]
async fn disclosure_listing_checks_the_stored_signature() {
    let (_pki, broker, member, space) = holder(8117).await;
    let intent = disclosure(&_pki, &member, &broker, space).await;
    let (key, _) = row(&member, "disclosure-intent");
    let damage = DamagedBody::record_changed(
        &member,
        "disclosure-intent",
        key,
        altered::<rtk_proto::DisclosureIntent>,
    );
    storage(
        member
            .endpoint
            .disclosures(space, None, 10)
            .await
            .unwrap_err(),
    );
    damage.lift();
    assert_eq!(
        member.endpoint.disclosures(space, None, 10).await.unwrap()[0].intent,
        intent
    );
}

/// PRD §4.5/P8: rotation preserves old signatures and authenticates new ones through the
/// previous key's continuity signature; neither a damaged signature nor an unrelated old key
/// can authenticate a kept disclosure.
#[tokio::test]
async fn stored_disclosures_keep_both_sides_of_an_authenticated_device_rotation() {
    let (pki, broker, member, space) = holder(8129).await;
    let old = disclosure(&pki, &member, &broker, space).await;
    let previous = member
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let mut rng = rtk_crypto::SeededRng::from_u64(8129);
    let next = rtk_crypto::SigningKey::generate(&mut rng, KeyClass::Device);
    let mut facts = member
        .endpoint
        .identity_facts(member.principal)
        .await
        .unwrap();
    let rotated_at = pki.now();
    facts.rotations.push(rtk_sdk::KeyRotationRecord {
        after_certificates: facts.chain.len(),
        rotation: rtk_identity::DeviceKeyRotation::sign(
            member.principal,
            member.device,
            &previous,
            &next,
            rotated_at,
        )
        .unwrap(),
    });
    member.endpoint.record_principal(facts).await.unwrap();
    let new = Signed::sign(
        rtk_proto::DisclosureIntent {
            ledger_id: rtk_proto::LedgerId::from_bytes([99; 16]),
            attempt_id: rtk_types::AttemptId::from_bytes([99; 16]),
            ..old.statement.clone()
        },
        &next,
    )
    .unwrap();
    let key = [
        space.as_bytes().as_slice(),
        new.statement.ledger_id.as_bytes(),
    ]
    .concat();
    rusqlite::Connection::open(&member.db)
        .unwrap()
        .execute(
            "INSERT INTO sdk_records(kind,key,value) VALUES ('disclosure-intent',?1,?2)",
            rusqlite::params![key, rtk_codec::to_vec(&new).unwrap()],
        )
        .unwrap();
    let listed = member.endpoint.disclosures(space, None, 10).await.unwrap();
    assert!(listed.iter().any(|entry| entry.intent == old));
    assert!(listed.iter().any(|entry| entry.intent == new));

    let damage = DamagedBody::record_changed(
        &member,
        "disclosure-intent",
        key,
        altered::<rtk_proto::DisclosureIntent>,
    );
    storage(
        member
            .endpoint
            .disclosures(space, None, 10)
            .await
            .unwrap_err(),
    );
    damage.lift();

    let unrelated = rtk_crypto::SigningKey::generate(&mut rng, KeyClass::Device);
    for unrelated_key in [false, true] {
        let damage = DamagedBody::record_changed(
            &member,
            "peer",
            member.principal.as_bytes().to_vec(),
            |bytes| {
                let mut facts: rtk_sdk::PrincipalFacts = rtk_codec::from_slice(bytes).unwrap();
                if unrelated_key {
                    facts.rotations[0].rotation = rtk_identity::DeviceKeyRotation::sign(
                        member.principal,
                        member.device,
                        &unrelated,
                        &next,
                        rotated_at,
                    )
                    .unwrap();
                } else {
                    let mut signature = facts.rotations[0].rotation.old_signature.to_bytes();
                    signature[0] ^= 1;
                    facts.rotations[0].rotation.old_signature =
                        rtk_crypto::Signature::from_bytes(&signature);
                }
                *bytes = rtk_codec::to_vec(&facts).unwrap();
            },
        );
        storage(
            member
                .endpoint
                .disclosures(space, None, 10)
                .await
                .unwrap_err(),
        );
        damage.lift();
    }
    assert_eq!(
        member
            .endpoint
            .disclosures(space, None, 10)
            .await
            .unwrap()
            .len(),
        2
    );
}

fn outcome(
    pki: &Pki,
    member: &Member,
    intent: &Signed<rtk_proto::DisclosureIntent>,
) -> Signed<rtk_proto::OutcomeRecord> {
    let outcome = Signed::sign(
        rtk_proto::OutcomeRecord {
            attempt_id: intent.statement.attempt_id,
            effect_id: rtk_types::EffectId::from_bytes([55; 32]),
            request_id: rtk_types::RequestId::from_bytes([56; 16]),
            claim_generation: rtk_types::Generation(1),
            executor: member.device,
            time: pki.now(),
            status: rtk_proto::OutcomeStatus::Done,
            details_seq: Some(rtk_types::Seq(1)),
            disclosure_state: Some(rtk_proto::DisclosureState::Acknowledged),
        },
        &member
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    outcome.statement.validate().unwrap();
    let key = [
        intent.statement.space.as_bytes().as_slice(),
        intent.statement.attempt_id.as_bytes(),
    ]
    .concat();
    rusqlite::Connection::open(&member.db)
        .unwrap()
        .execute(
            "INSERT INTO sdk_records(kind,key,value) VALUES ('recovered-outcome',?1,?2)",
            rusqlite::params![key, rtk_codec::to_vec(&outcome).unwrap()],
        )
        .unwrap();
    outcome
}

#[tokio::test]
async fn disclosure_listing_checks_the_stored_outcome_signature() {
    let (pki, broker, member, space) = holder(8118).await;
    let intent = disclosure(&pki, &member, &broker, space).await;
    let honest = outcome(&pki, &member, &intent);
    assert_eq!(
        member.endpoint.disclosures(space, None, 10).await.unwrap()[0].outcome,
        Some(honest.clone())
    );
    let (key, _) = row(&member, "recovered-outcome");
    let damage = DamagedBody::record_changed(
        &member,
        "recovered-outcome",
        key,
        altered::<rtk_proto::OutcomeRecord>,
    );
    storage(
        member
            .endpoint
            .disclosures(space, None, 10)
            .await
            .unwrap_err(),
    );
    damage.lift();
    assert_eq!(
        member.endpoint.disclosures(space, None, 10).await.unwrap()[0].outcome,
        Some(honest)
    );
}

#[tokio::test]
async fn budget_repeat_checks_the_stored_signature_and_preserves_valid_conflicts() {
    use rtk_types::HasOutcome;
    let (pki, _broker, member, space) = holder(8120).await;
    let signed = Signed::sign(
        rtk_sdk::BudgetReservation {
            space,
            request: rtk_types::RequestId::from_bytes([62; 16]),
            ledger: "tokens".into(),
            maximum: 1,
            commitment: rtk_crypto::ContentCommitment([63; 32]),
            policy_generation: member
                .endpoint
                .space_info(space)
                .await
                .unwrap()
                .policy_generation,
            reserved_at: pki
                .now()
                .saturating_add(rtk_types::DurationMs::from_millis(500)),
            expires: pki
                .now()
                .saturating_add(rtk_types::DurationMs::from_mins(10)),
        },
        &pki.broker,
    )
    .unwrap();
    member
        .endpoint
        .record_budget_reservation(signed.clone())
        .await
        .unwrap();
    let (key, _) = row(&member, "budget-reservation");
    let damage = DamagedBody::record_changed(
        &member,
        "budget-reservation",
        key,
        altered::<rtk_sdk::BudgetReservation>,
    );
    storage(
        member
            .endpoint
            .record_budget_reservation(signed.clone())
            .await
            .unwrap_err(),
    );
    damage.lift();
    member
        .endpoint
        .record_budget_reservation(signed.clone())
        .await
        .unwrap();
    let mut conflicting = signed.statement;
    conflicting.maximum = 2;
    let error = member
        .endpoint
        .record_budget_reservation(Signed::sign(conflicting, &pki.broker).unwrap())
        .await
        .unwrap_err();
    assert_eq!(error.outcome(), rtk_types::Outcome::CasConflict);
}

#[tokio::test]
async fn posture_repeat_checks_the_stored_signature() {
    let (_pki, _broker, member, _space) = holder(8121).await;
    let honest = member
        .endpoint
        .posture(member.device)
        .await
        .unwrap()
        .unwrap();
    let (key, _) = row(&member, "member-posture");
    let damage = DamagedBody::record_changed(
        &member,
        "member-posture",
        key,
        altered::<rtk_sdk::MemberPosture>,
    );
    storage(
        member
            .endpoint
            .record_posture(honest.clone())
            .await
            .unwrap_err(),
    );
    damage.lift();
    member.endpoint.record_posture(honest).await.unwrap();
}

#[tokio::test]
async fn posture_lookup_checks_the_stored_signature() {
    let (_pki, _broker, member, _space) = holder(8122).await;
    let honest = member
        .endpoint
        .posture(member.device)
        .await
        .unwrap()
        .unwrap();
    let (key, _) = row(&member, "member-posture");
    let damage = DamagedBody::record_changed(
        &member,
        "member-posture",
        key,
        altered::<rtk_sdk::MemberPosture>,
    );
    storage(member.endpoint.posture(member.device).await.unwrap_err());
    damage.lift();
    assert_eq!(
        member.endpoint.posture(member.device).await.unwrap(),
        Some(honest)
    );
}

#[tokio::test]
async fn posture_floor_checks_the_stored_signature() {
    let (pki, _broker, member, _space) = holder(8123).await;
    let (key, _) = row(&member, "member-posture");
    let damage = DamagedBody::record_changed(
        &member,
        "member-posture",
        key,
        altered::<rtk_sdk::MemberPosture>,
    );
    storage(
        member
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Team),
                SpaceKind::Group,
            )
            .await
            .unwrap_err(),
    );
    damage.lift();
    member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
}

async fn inventory_lookup(inner: bool) {
    let (_pki, broker, member, space) = holder(8124 + u64::from(inner)).await;
    let id = member
        .endpoint
        .publish_gateway_inventory(space, Vec::new(), Default::default())
        .await
        .unwrap();
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    client.close().await;
    let (key, _) = row(&member, "gateway-inventory");
    let damage = DamagedBody::record_changed(&member, "gateway-inventory", key, |bytes| {
        if inner {
            let mut signed: Signed<rtk_sdk::GatewayInventory> =
                rtk_codec::from_slice(bytes).unwrap();
            let mut value = rtk_codec::to_vec(&signed.statement.declaration).unwrap();
            altered::<rtk_labels::inventory::EgressDeclaration>(&mut value);
            signed.statement.declaration = rtk_codec::from_slice(&value).unwrap();
            signed = Signed::sign(
                signed.statement,
                &member
                    .keystore
                    .signing_key(rtk_sdk::DEVICE_KEY)
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
            *bytes = rtk_codec::to_vec(&signed).unwrap();
        } else {
            altered::<rtk_sdk::GatewayInventory>(bytes);
        }
    });
    storage(
        member
            .endpoint
            .gateway_inventories(space)
            .await
            .unwrap_err(),
    );
    damage.lift();
    assert_eq!(
        member
            .endpoint
            .gateway_inventories(space)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn inventory_lookup_checks_the_stored_signature() {
    inventory_lookup(false).await;
}
#[tokio::test]
async fn inventory_lookup_checks_the_stored_declaration_signature() {
    inventory_lookup(true).await;
}

/// PRD §7.5/P8: a retained declaration's named principal must own its signing device, even
/// when both nested signatures still verify under that device's key.
#[tokio::test]
async fn inventory_lookup_checks_the_stored_principal_device_binding() {
    let (pki, broker, member, space) = holder(8130).await;
    let other = Member::enroll(&pki, 8131, PrincipalKind::Human).await;
    member
        .endpoint
        .record_principal(other.facts.clone())
        .await
        .unwrap();
    let id = member
        .endpoint
        .publish_gateway_inventory(space, Vec::new(), Default::default())
        .await
        .unwrap();
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    client.close().await;
    let (key, _) = row(&member, "gateway-inventory");
    let signer = member
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    for principal in [
        other.principal,
        rtk_types::PrincipalId::from_bytes([91; 16]),
    ] {
        let damage =
            DamagedBody::record_changed(&member, "gateway-inventory", key.clone(), |bytes| {
                let mut signed: Signed<rtk_sdk::GatewayInventory> =
                    rtk_codec::from_slice(bytes).unwrap();
                let mut declaration = signed.statement.declaration.statement;
                declaration.member = principal;
                signed.statement.declaration = Signed::sign(declaration, &signer).unwrap();
                *bytes =
                    rtk_codec::to_vec(&Signed::sign(signed.statement, &signer).unwrap()).unwrap();
            });
        storage(
            member
                .endpoint
                .gateway_inventories(space)
                .await
                .unwrap_err(),
        );
        damage.lift();
    }
    assert_eq!(
        member
            .endpoint
            .gateway_inventories(space)
            .await
            .unwrap()
            .len(),
        1
    );
}

async fn narrowing(
    pki: &Pki,
    member: &Member,
    broker: &SqliteBroker,
    space: SpaceId,
) -> Signed<rtk_proto::ConsentManifest> {
    let signed = Signed::sign(
        rtk_proto::ConsentManifest {
            principal: member.principal,
            version: 1,
            base_version: None,
            rules: Vec::new(),
            issued_at: pki.now(),
        },
        &member
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let delivery = repeat(
        member,
        broker,
        space,
        "rtk-sdk.derivative-narrowing",
        rtk_codec::to_vec(&signed).unwrap(),
    )
    .await;
    applies(member, delivery).await;
    signed
}

#[tokio::test]
async fn narrowing_repeat_checks_the_stored_signature() {
    let (pki, broker, member, space) = holder(8126).await;
    let signed = narrowing(&pki, &member, &broker, space).await;
    let delivery = repeat(
        &member,
        &broker,
        space,
        "rtk-sdk.derivative-narrowing",
        rtk_codec::to_vec(&signed).unwrap(),
    )
    .await;
    let (key, _) = row(&member, "derivative-narrowing-projection");
    let damage = DamagedBody::record_changed(
        &member,
        "derivative-narrowing-projection",
        key,
        altered::<rtk_proto::ConsentManifest>,
    );
    storage(
        member
            .endpoint
            .process_delivery(delivery.clone())
            .await
            .unwrap_err(),
    );
    damage.lift();
    applies(&member, delivery).await;
}

#[tokio::test]
async fn narrowing_lookup_checks_the_stored_signature() {
    let (pki, broker, member, space) = holder(8127).await;
    let signed = narrowing(&pki, &member, &broker, space).await;
    let (key, _) = row(&member, "derivative-narrowing-projection");
    let damage = DamagedBody::record_changed(
        &member,
        "derivative-narrowing-projection",
        key,
        altered::<rtk_proto::ConsentManifest>,
    );
    storage(
        member
            .endpoint
            .derivative_narrowing(space, member.principal)
            .await
            .unwrap_err(),
    );
    damage.lift();
    assert_eq!(
        member
            .endpoint
            .derivative_narrowing(space, member.principal)
            .await
            .unwrap(),
        Some(signed)
    );
}

#[tokio::test]
async fn narrowing_export_gate_checks_the_stored_signature() {
    let (pki, broker, member, space) = holder(8128).await;
    narrowing(&pki, &member, &broker, space).await;
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let destination = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let consent = member
        .endpoint
        .publish_derivative_consent(space, rtk_proto::DerivativeValue::Allow)
        .await
        .unwrap();
    client.wait_accepted(consent, WAIT).await.unwrap();
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(rtk_proto::TextPayload {
            text: "selected source".into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy.project = rtk_proto::DerivativeValue::Allow;
    let id = member.endpoint.send(compose).await.unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let source = member.endpoint.sent_ref(id).await.unwrap();
    let id = member
        .endpoint
        .publish_authority(
            space,
            member.principal,
            rtk_sdk::AuthorityRules {
                export_grants: ["project", "declassify"]
                    .into_iter()
                    .map(|right| rtk_sdk::ExportGrant {
                        right: rtk_policy::Right::new(right).unwrap(),
                        source_thread: Some(thread),
                        destination,
                        audience: [member.principal].into(),
                        issued_at: pki.now(),
                        expiry: pki
                            .now()
                            .saturating_add(rtk_types::DurationMs::from_mins(30)),
                    })
                    .collect(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    client.close().await;
    let selection = rtk_sdk::ExportSelection {
        separate_export: false,
        sources: vec![source],
        destination,
        thread: member
            .endpoint
            .space_info(destination)
            .await
            .unwrap()
            .main_thread,
        selection_rule: "explicit".into(),
        audience: [member.principal].into(),
        projection: true,
    };
    member
        .endpoint
        .export_system(selection.clone())
        .await
        .unwrap();
    let (key, _) = row(&member, "derivative-narrowing-projection");
    let damage = DamagedBody::record_changed(
        &member,
        "derivative-narrowing-projection",
        key,
        altered::<rtk_proto::ConsentManifest>,
    );
    let error = match member.endpoint.export_system(selection.clone()).await {
        Ok(_) => panic!("damaged narrowing accepted"),
        Err(error) => error,
    };
    storage(error);
    damage.lift();
    member.endpoint.export_system(selection).await.unwrap();
}

#[tokio::test]
async fn disclosure_explanation_checks_the_stored_signature() {
    let (pki, broker, member, space) = holder(8129).await;
    let intent = disclosure(&pki, &member, &broker, space).await;
    let target = rtk_explain::explain::Target::Disclosure(intent.statement.ledger_id);
    let (key, _) = row(&member, "disclosure-intent");
    let damage = DamagedBody::record_changed(
        &member,
        "disclosure-intent",
        key,
        altered::<rtk_proto::DisclosureIntent>,
    );
    storage(
        member
            .endpoint
            .explain_metadata(target.clone())
            .await
            .unwrap_err(),
    );
    damage.lift();
    member.endpoint.explain_metadata(target).await.unwrap();
}

#[tokio::test]
async fn disclosure_explanation_checks_the_stored_outcome_signature() {
    let (pki, broker, member, space) = holder(8130).await;
    let intent = disclosure(&pki, &member, &broker, space).await;
    outcome(&pki, &member, &intent);
    let target = rtk_explain::explain::Target::Disclosure(intent.statement.ledger_id);
    let (key, _) = row(&member, "recovered-outcome");
    let damage = DamagedBody::record_changed(
        &member,
        "recovered-outcome",
        key,
        altered::<rtk_proto::OutcomeRecord>,
    );
    storage(
        member
            .endpoint
            .explain_metadata(target.clone())
            .await
            .unwrap_err(),
    );
    damage.lift();
    member.endpoint.explain_metadata(target).await.unwrap();
}

#[tokio::test]
async fn posture_lookup_checks_the_stored_device_binding() {
    let (pki, _broker, member, _space) = holder(8131).await;
    let (key, _) = row(&member, "member-posture");
    let damage = DamagedBody::record_changed(&member, "member-posture", key, |bytes| {
        let mut signed: Signed<rtk_sdk::MemberPosture> = rtk_codec::from_slice(bytes).unwrap();
        signed.statement.device = rtk_types::DeviceId::from_bytes([97; 16]);
        *bytes = rtk_codec::to_vec(&Signed::sign(signed.statement, &pki.root).unwrap()).unwrap();
    });
    storage(member.endpoint.posture(member.device).await.unwrap_err());
    damage.lift();
    assert_eq!(
        member
            .endpoint
            .posture(member.device)
            .await
            .unwrap()
            .unwrap()
            .statement
            .device,
        member.device
    );
}

/// §4.5 and §12.3. An inner signature made with a different device key
/// cannot authorize a grant under the current leaf. It must not stall the queue.
#[tokio::test]
async fn a_grant_with_a_stale_signing_key_does_not_block_the_outbox() {
    #[derive(serde::Serialize)]
    struct Conferral {
        statement: Signed<rtk_sdk::GrantIssuance>,
        postures: Vec<Signed<rtk_sdk::MemberPosture>>,
    }
    let (_, _broker, member, space) = holder(8151).await;
    let endpoint = &member.endpoint;
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let old = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_u64(8152),
        KeyClass::Device,
    );
    let grant = rtk_sdk::GrantIssuance {
        space,
        issuer: member.principal,
        device: member.device,
        grants: vec![],
        capability: rtk_proto::CapabilityRef(Vec::new()),
        wake_bounds: None,
        revocation: vec![],
        constraints: Default::default(),
    };
    let queued = endpoint
        .send(Compose::new(
            space,
            thread,
            Payload::Control(ControlPayload::Domain {
                name: "rtk-sdk.grant/2".into(),
                body: rtk_codec::to_vec(&Conferral {
                    statement: Signed::sign(grant, &old).unwrap(),
                    postures: vec![],
                })
                .unwrap(),
            }),
        ))
        .await
        .unwrap();
    let next = endpoint
        .send(Compose::new(
            space,
            thread,
            Payload::Text(rtk_proto::TextPayload {
                text: "after rotation".into(),
                supersedes: None,
            }),
        ))
        .await
        .unwrap();
    let mut batch = endpoint.outbox_batch(128).await.unwrap();
    assert_eq!(
        endpoint.outbox_status(queued).await.unwrap(),
        rtk_sdk::OutboxStatus::Failed(rtk_types::Outcome::SignatureInvalid)
    );
    batch.extend(endpoint.outbox_batch(128).await.unwrap());
    assert!(
        batch
            .iter()
            .any(|(id, send)| *id == next && send.audit.is_none())
    );
}
