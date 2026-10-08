//! Member delivery is the WSS frame binding over HTTPS, not an external-effect job. A 2xx
//! is transport receipt; only the authenticated member cursor finishes a delivery.
use crate::{
    Error, Result,
    registration::{Kind, Registration},
    workers::Workers,
};
use rtk_crypto::{ComputePool, SigningKey, VerifyingKey};
use rtk_net::{HttpRequest, Limits, Network, SendProgress};
use rtk_proto::{FrameBatch, HttpRequestProof, SessionId, Signed};
use rtk_types::{DeviceId, Outcome, PrincipalId, Seq, Timestamp, defaults};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Authenticated session admission from the broker; never accepted from the registration form.
pub struct SessionBinding {
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub session: SessionId,
    pub key: VerifyingKey,
    pub expires: Timestamp,
}
pub struct MemberDelivery {
    bytes: Zeroizing<Vec<u8>>,
    cursor: Seq,
    ceiling: Timestamp,
    binding: SessionBinding,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberStatus {
    CursorAdvanced,
    Burned,
    Ceiling,
    Received,
    Retry,
}
impl MemberDelivery {
    /// Call on the bounded compute pool in async hosts; verifies the signed WSS batch.
    pub fn new(
        registration: &Registration,
        batch: Signed<FrameBatch>,
        binding: SessionBinding,
        cursor: Seq,
        ceiling: Timestamp,
    ) -> Result<Self> {
        if registration.config().kind != Kind::MemberDelivery
            || registration.config().registrant != binding.principal
            || registration.config().device != binding.device
            || batch.statement.session != binding.session
        {
            return Err(Error::policy("member delivery session binding"));
        }
        batch
            .verify(&binding.key)
            .map_err(|_| Error::signature("member frame batch"))?;
        let bytes = Zeroizing::new(
            rtk_codec::to_vec(&batch).map_err(|_| Error::malformed("member frame batch"))?,
        );
        if bytes.len() > rtk_proto::MAX_FRAME_LEN {
            return Err(Error::malformed("member frame limit"));
        }
        Ok(Self {
            bytes,
            cursor,
            ceiling,
            binding,
        })
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn send(
        &self,
        registration: &Registration,
        network: &Network,
        workers: &Workers,
        session_key: &Arc<SigningKey>,
        observed_cursor: Seq,
        burned: bool,
        authority: core::result::Result<(), Outcome>,
        clock: &dyn rtk_env::Clock,
        compute: &ComputePool,
        nonce: [u8; 16],
    ) -> Result<MemberStatus> {
        let now = clock.now();
        authority.map_err(|o| Error::new(o, "member authorization"))?;
        if observed_cursor >= self.cursor {
            return Ok(MemberStatus::CursorAdvanced);
        }
        if burned {
            return Ok(MemberStatus::Burned);
        }
        if now >= self.ceiling {
            return Ok(MemberStatus::Ceiling);
        }
        registration.may_deliver(now)?;
        if registration.config().kind != Kind::MemberDelivery
            || registration.config().device != self.binding.device
            || registration.config().registrant != self.binding.principal
            || session_key.verifying_key() != self.binding.key
            || now >= self.binding.expires
        {
            return Err(Error::policy("member session lapsed or changed"));
        }
        let destination = crate::registration::https(&registration.config().sink_url)?;
        let uri: http::Uri = destination
            .url()
            .parse()
            .map_err(|_| Error::malformed("member URI"))?;
        let proof = HttpRequestProof {
            session: self.binding.session,
            method: "POST".into(),
            path: uri.path_and_query().map_or("/", |p| p.as_str()).into(),
            body_hash: rtk_crypto::sha256(&self.bytes),
            timestamp: now,
            nonce,
        };
        let key = Arc::clone(session_key);
        let proof = compute
            .submit(move || Signed::sign(proof, &key))?
            .await?
            .map_err(|_| Error::signature("member request proof"))?;
        let now = clock.now();
        registration.may_deliver(now)?;
        if now >= self.binding.expires || now >= self.ceiling {
            return Err(Error::policy("member delivery expired during preparation"));
        }
        let mut request =
            HttpRequest::new(http::Method::POST, destination.clone(), self.bytes.clone());
        let proof = data_encoding::BASE64.encode(
            &rtk_codec::to_vec(&proof).map_err(|_| Error::malformed("member proof encoding"))?,
        );
        request.headers.insert(
            "ratatoskr-request-proof",
            proof
                .parse()
                .map_err(|_| Error::malformed("member proof header"))?,
        );
        request.headers.insert(
            "content-type",
            http::HeaderValue::from_static("application/vnd.ratatoskr.rce"),
        );
        let permit = workers.acquire(destination.origin(), self.binding.principal, now)?;
        let limits = Limits {
            request_bytes: rtk_proto::MAX_FRAME_LEN,
            ..Limits::webhook()
        };
        let result = network.send(request, limits, SendProgress::default()).await;
        let received = result.as_ref().is_ok_and(|r| r.status.is_success())
            || result
                .as_ref()
                .is_err_and(|e| e.response_status.is_some_and(|s| (200..300).contains(&s)));
        permit.complete(received, clock.now());
        Ok(if received {
            MemberStatus::Received
        } else {
            MemberStatus::Retry
        })
    }
}
/// Sink-side §4.9 proof and replay verification. The `SessionBinding` comes from admission and
/// fixes the device, public key and session; each replay nonce is kept for the freshness window.
/// Batch-number/message-id deduplication remains the same member cursor logic used by WSS.
pub fn verify_request(
    proof: &Signed<HttpRequestProof>,
    binding: &SessionBinding,
    method: &str,
    path: &str,
    body: &[u8],
    now: Timestamp,
    replay: &mut crate::http_signatures::ReplayCache,
) -> Result<()> {
    let p = proof
        .verify(&binding.key)
        .map_err(|_| Error::signature("member request proof"))?;
    if body.len() > rtk_proto::MAX_FRAME_LEN
        || p.session != binding.session
        || p.method != method
        || p.path != path
        || p.body_hash != rtk_crypto::sha256(body)
        || now >= binding.expires
        || p.timestamp.as_millis().abs_diff(now.as_millis())
            > defaults::SIGNATURE_FRESHNESS.as_millis()
    {
        return Err(Error::signature("member request binding"));
    }
    let verified = crate::http_signatures::Verified {
        key_id: format!(
            "{}:{}",
            data_encoding::HEXLOWER.encode(binding.session.as_bytes()),
            binding.device
        ),
        nonce: data_encoding::HEXLOWER.encode(&p.nonce),
        created: p.timestamp,
        expires: p
            .timestamp
            .checked_add(defaults::SIGNATURE_FRESHNESS)
            .ok_or_else(|| Error::malformed("member replay window"))?,
    };
    replay.accept(&verified, crate::http_signatures::Policy::default(), now)
}
