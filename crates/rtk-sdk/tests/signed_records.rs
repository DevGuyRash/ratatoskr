//! Stored signature integrity (PRD P8, §7.10, §10.1, §13.9 and §17.4): local damage
//! holds an honest repeat for retry instead of recording a peer or authority refusal.
mod common;
#[path = "common/damage.rs"]
mod damage;

use common::{Member, Pki, SqliteBroker, WAIT};
use damage::DamagedBody;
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

fn altered<T: Statement + serde::de::DeserializeOwned>(bytes: &mut Vec<u8>) {
    let mut signed: Signed<T> = rtk_codec::from_slice(bytes).unwrap();
    let mut signature = signed.signature.to_bytes();
    signature[0] ^= 1;
    signed.signature = rtk_crypto::Signature::from_bytes(&signature);
    *bytes = rtk_codec::to_vec(&signed).unwrap();
    let _: Signed<T> = rtk_codec::from_slice(bytes).unwrap();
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
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let id = member
        .endpoint
        .send(Compose::new(
            space,
            thread,
            Payload::Control(ControlPayload::Domain {
                name: name.into(),
                body: bytes,
            }),
        ))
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
            principal: member.principal,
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
