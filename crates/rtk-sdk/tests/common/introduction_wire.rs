//! Sealed introduction steps for independent wire fixtures (PRD §12.9, §23.4).
use rtk_types::DeviceId;
use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize)]
pub struct Card {
    pub key: rtk_proto::Signed<rtk_sdk::IntroductionKey>,
    principal: rtk_sdk::IdentityCard,
}
#[derive(Serialize)]
pub struct Step {
    pub card: Card,
    pub handoff: rtk_sdk::JoinHandoff,
}
#[derive(Serialize)]
pub struct Sealed {
    pub shares: std::collections::BTreeMap<DeviceId, rtk_crypto::HpkeEnvelope>,
    pub nonce: [u8; 12],
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
}
