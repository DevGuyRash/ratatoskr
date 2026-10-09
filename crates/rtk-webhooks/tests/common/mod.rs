#![allow(dead_code)]
use hmac::{KeyInit, Mac};
use rtk_types::SecretHandleId;
use rtk_webhooks::{
    Result,
    signing::{MacAdapter, MacInput},
};
use zeroize::Zeroizing;

/// In-process custodian fake; key bytes occur only on this side of the adapter boundary.
pub struct Custodian(pub Zeroizing<Vec<u8>>);
impl Custodian {
    pub fn vector(body: &str) -> Self {
        let encoded = Zeroizing::new(["whsec_", body].concat());
        Self(Zeroizing::new(
            data_encoding::BASE64
                .decode(encoded.strip_prefix("whsec_").unwrap().as_bytes())
                .unwrap(),
        ))
    }
    pub fn tag(&self, input: MacInput<'_>) -> [u8; 32] {
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&self.0).unwrap();
        mac.update(&input.signed_bytes().unwrap());
        mac.finalize().into_bytes().into()
    }
}
impl MacAdapter for Custodian {
    async fn sign_webhook(
        &self,
        _: SecretHandleId,
        id: &str,
        timestamp: &str,
        body: &[u8],
        _: rtk_delivery::CallPermit,
    ) -> Result<[u8; 32]> {
        Ok(self.tag(MacInput::Standard {
            id,
            timestamp,
            body,
        }))
    }
    async fn verify(&self, _: SecretHandleId, input: MacInput<'_>, tag: &[u8]) -> Result<bool> {
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&self.0).unwrap();
        mac.update(&input.signed_bytes()?);
        Ok(mac.verify_slice(tag).is_ok())
    }
}
pub fn now() -> rtk_types::Timestamp {
    rtk_types::Timestamp::from_millis(1_614_265_330_000)
}
pub fn key() -> rtk_webhooks::Ed25519SigningKey {
    rtk_webhooks::Ed25519SigningKey::generate(&mut rtk_crypto::SeededRng::from_u64(1))
}

pub mod driver;
pub mod network;

pub fn call_permit() -> rtk_delivery::CallPermit {
    rtk_delivery::CallPermit {
        attempt_id: rtk_types::AttemptId::from_bytes([1; 16]),
        ext_key: rtk_proto::ExtKey([1; 32]),
        claim_generation: rtk_types::Generation(1),
    }
}

pub fn compute() -> std::sync::Arc<rtk_crypto::ComputePool> {
    std::sync::Arc::new(
        rtk_crypto::ComputePool::new(
            std::num::NonZeroUsize::new(2).unwrap(),
            std::num::NonZeroUsize::new(16).unwrap(),
        )
        .unwrap(),
    )
}
