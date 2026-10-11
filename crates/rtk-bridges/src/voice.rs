//! Authenticated telephony events (§6.14, §17.6, B4/E3). Voice registration remains
//! capability-absent until the daemon has a working telephony-to-rtk-calls media path.
use crate::{Error, Result};
use rtk_types::{Outcome, Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
pub struct Call {
    pub event_id: String,
    pub call_id: String,
    pub from: String,
    pub to: String,
}
pub struct VerifiedCall {
    call: Call,
}
impl VerifiedCall {
    pub fn call(&self) -> &Call {
        &self.call
    }
    /// Provider authentication and signed-body dedup identity are owned by rtk-webhooks.
    pub async fn verify(
        registration: &rtk_webhooks::ingest::IngestRegistration,
        headers: &http::HeaderMap,
        body: zeroize::Zeroizing<Vec<u8>>,
        now: Timestamp,
        mac: &impl rtk_webhooks::signing::MacAdapter,
        pool: &rtk_crypto::ComputePool,
    ) -> Result<Self> {
        let verified = registration
            .verify(headers, body.clone(), now, mac, pool)
            .await
            .map_err(crate::error::mapped)?;
        let json: serde_json::Value =
            serde_json::from_slice(&body).map_err(crate::error::malformed)?;
        if json.pointer("/data/event_type").and_then(|v| v.as_str()) != Some("call.initiated")
            || json
                .pointer("/data/payload/direction")
                .and_then(|v| v.as_str())
                != Some("incoming")
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let field = |path: &str| -> Result<String> {
            let s = json
                .pointer(path)
                .and_then(|v| v.as_str())
                .ok_or(Error(Outcome::Malformed))?;
            crate::store::check_id(s)?;
            Ok(s.into())
        };
        Ok(Self {
            call: Call {
                event_id: verified.payload().event_id.clone(),
                call_id: field("/data/payload/call_control_id")?,
                from: field("/data/payload/from")?,
                to: field("/data/payload/to")?,
            },
        })
    }
}
