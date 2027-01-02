//! Standard Webhooks: sign exactly `id.timestamp.raw-body`, before JSON parsing.
//! Symmetric operations cross the custodian boundary by handle, never by secret value.
use crate::{Error, Result};
use data_encoding::BASE64;
use ed25519_dalek::{Signature, Signer};
use rtk_types::{SecretHandleId, Timestamp, defaults};
use std::future::Future;
use zeroize::Zeroizing;

pub const WEBHOOK_ID_HEADER: &str = "webhook-id";
pub const WEBHOOK_TIMESTAMP_HEADER: &str = "webhook-timestamp";
pub const WEBHOOK_SIGNATURE_HEADER: &str = "webhook-signature";
pub const MAX_SIGNATURE_HEADER: usize = 16 * 1024;
pub const MAX_SIGNATURE_ENTRIES: usize = 8;

/// Narrow protocol grammar accepted by the custodian's bound verification adapter.
#[derive(Clone, Copy)]
pub enum MacInput<'a> {
    Standard {
        id: &'a str,
        timestamp: &'a str,
        body: &'a [u8],
    },
    /// GitHub, Sentry, PagerDuty and Linear sign the body alone.
    Body { body: &'a [u8] },
    /// Stripe signs the time and the body.
    Stripe { timestamp: &'a str, body: &'a [u8] },
    /// Slack signs its version, the time and the body together.
    Slack { timestamp: &'a str, body: &'a [u8] },
}
impl MacInput<'_> {
    /// Called inside the custodian; not an unrestricted signing operation.
    pub fn signed_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            Self::Standard {
                id,
                timestamp,
                body,
            } => signed_content(id, timestamp, body),
            Self::Body { body } => Ok(Zeroizing::new(body.to_vec())),
            Self::Stripe { timestamp, body } => {
                let mut signed = Zeroizing::new(format!("{timestamp}.").into_bytes());
                signed.extend_from_slice(body);
                Ok(signed)
            }
            Self::Slack { timestamp, body } => {
                let mut signed = Zeroizing::new(format!("v0:{timestamp}:").into_bytes());
                signed.extend_from_slice(body);
                Ok(signed)
            }
        }
    }
}

/// Whoever holds a shared secret computes with it here, and this crate never sees one. A member's
/// secrets are in a custodian, which verifies for the member and signs only what it sends itself
/// (§7.11 "Where the output goes"), so `sign_webhook` serves a broker's own ping keys.
pub trait MacAdapter: Send + Sync {
    fn sign_webhook(
        &self,
        handle: SecretHandleId,
        id: &str,
        timestamp: &str,
        body: &[u8],
    ) -> impl Future<Output = Result<[u8; 32]>> + Send;
    fn verify(
        &self,
        handle: SecretHandleId,
        input: MacInput<'_>,
        tag: &[u8],
    ) -> impl Future<Output = Result<bool>> + Send;
}

/// Explicit adapter for deployments without compatibility HMAC configured.
pub struct NoMac;
impl MacAdapter for NoMac {
    async fn sign_webhook(
        &self,
        _: SecretHandleId,
        _: &str,
        _: &str,
        _: &[u8],
    ) -> Result<[u8; 32]> {
        Err(Error::new(
            rtk_types::Outcome::CapabilityAbsent,
            "custodian webhook-signing adapter",
        ))
    }
    async fn verify(&self, _: SecretHandleId, _: MacInput<'_>, _: &[u8]) -> Result<bool> {
        Err(Error::new(
            rtk_types::Outcome::CapabilityAbsent,
            "custodian verify-mac adapter",
        ))
    }
}

/// A per-registration key, separate from device/controller keys; zeroized by dalek on drop.
pub struct Ed25519SigningKey(Box<ed25519_dalek::SigningKey>);
impl Ed25519SigningKey {
    pub fn generate(rng: &mut dyn rtk_crypto::Rng) -> Self {
        let mut seed = Zeroizing::new([0; 32]);
        rng.fill_bytes(seed.as_mut());
        Self(Box::new(ed25519_dalek::SigningKey::from_bytes(&seed)))
    }
    pub fn verifying_key(&self) -> Ed25519VerifyingKey {
        Ed25519VerifyingKey(self.0.verifying_key())
    }
    pub fn sign(&self, id: &str, timestamp: &str, body: &[u8]) -> Result<String> {
        Ok(format!(
            "v1a,{}",
            BASE64.encode(
                &self
                    .0
                    .sign(&signed_content(id, timestamp, body)?)
                    .to_bytes()
            )
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ed25519VerifyingKey(pub(crate) ed25519_dalek::VerifyingKey);
impl Ed25519VerifyingKey {
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        let key = ed25519_dalek::VerifyingKey::from_bytes(bytes)
            .map_err(|_| Error::malformed("public key"))?;
        if key.is_weak() {
            return Err(Error::malformed("weak public key"));
        }
        Ok(Self(key))
    }
    pub fn from_prefixed(text: &str) -> Result<Self> {
        let encoded = text
            .strip_prefix("whpk_")
            .ok_or_else(|| Error::malformed("public key prefix"))?;
        if encoded.len() != 44 {
            return Err(Error::malformed("public key length"));
        }
        let bytes = BASE64
            .decode(encoded.as_bytes())
            .map_err(|_| Error::malformed("public key encoding"))?;
        Self::from_bytes(
            &bytes
                .try_into()
                .map_err(|_| Error::malformed("public key length"))?,
        )
    }
    pub fn to_bytes(self) -> [u8; 32] {
        self.0.to_bytes()
    }
    pub fn to_prefixed(self) -> String {
        format!("whpk_{}", BASE64.encode(&self.to_bytes()))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SigningMode {
    #[default]
    Ed25519,
    CompatHmac,
}
impl SigningMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::CompatHmac => "compat-hmac: both sides can forge it",
        }
    }
}

pub enum WebhookSigner {
    Ed25519(Ed25519SigningKey),
    CompatHmac(SecretHandleId),
}
impl WebhookSigner {
    pub const fn mode(&self) -> SigningMode {
        match self {
            Self::Ed25519(_) => SigningMode::Ed25519,
            Self::CompatHmac(_) => SigningMode::CompatHmac,
        }
    }
    pub async fn sign(
        &self,
        id: &str,
        timestamp: &str,
        body: &[u8],
        mac: &impl MacAdapter,
        compute: &rtk_crypto::ComputePool,
    ) -> Result<String> {
        validate_event_id(id)?;
        parse_timestamp(timestamp)?;
        if body.len() > defaults::INGEST_BODY_DECLARED_MAX as usize {
            return Err(Error::bound(rtk_types::Param::IngestBodyMaxSize));
        }
        match self {
            Self::Ed25519(key) => {
                let key = Ed25519SigningKey(key.0.clone());
                let id = id.to_owned();
                let timestamp = timestamp.to_owned();
                let body = Zeroizing::new(body.to_vec());
                compute
                    .submit(move || key.sign(&id, &timestamp, &body))
                    .map_err(Error::from)?
                    .await
                    .map_err(Error::from)?
            }
            Self::CompatHmac(handle) => Ok(format!(
                "v1,{}",
                BASE64.encode(&mac.sign_webhook(*handle, id, timestamp, body).await?)
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedWebhookHeaders {
    pub webhook_id: String,
    pub webhook_timestamp: String,
    pub webhook_signature: String,
}
impl SignedWebhookHeaders {
    /// Multiple old/new signatures during rotation, with one fresh attempt timestamp.
    pub async fn sign(
        keys: &[&WebhookSigner],
        id: &str,
        now: Timestamp,
        body: &[u8],
        mac: &impl MacAdapter,
        compute: &rtk_crypto::ComputePool,
    ) -> Result<Self> {
        if keys.is_empty() || keys.len() > MAX_SIGNATURE_ENTRIES {
            return Err(Error::malformed("signing key count"));
        }
        let timestamp = (now.as_millis() / 1000).to_string();
        let mut signatures = Vec::with_capacity(keys.len());
        for key in keys {
            signatures.push(key.sign(id, &timestamp, body, mac, compute).await?);
        }
        Ok(Self {
            webhook_id: id.to_owned(),
            webhook_timestamp: timestamp,
            webhook_signature: signatures.join(" "),
        })
    }
    pub fn insert_into(&self, headers: &mut http::HeaderMap) -> Result<()> {
        for (name, value) in [
            (WEBHOOK_ID_HEADER, &self.webhook_id),
            (WEBHOOK_TIMESTAMP_HEADER, &self.webhook_timestamp),
            (WEBHOOK_SIGNATURE_HEADER, &self.webhook_signature),
        ] {
            headers.insert(
                name,
                value
                    .parse()
                    .map_err(|_| Error::malformed("webhook header"))?,
            );
        }
        Ok(())
    }
}

#[derive(Clone)]
pub enum TrustedKey {
    Ed25519(Ed25519VerifyingKey),
    CompatHmac(SecretHandleId),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedWebhook {
    pub webhook_id: String,
    pub timestamp: i64,
    pub mode: SigningMode,
}

/// Malformed/unknown entries are ignored, as required for forward-compatible rotations.
/// A wholly invalid header still cannot verify. Decoded signatures and header size are bounded.
pub fn parse_signature_header(header: &str) -> Result<Vec<(SigningMode, Vec<u8>)>> {
    if header.is_empty() || header.len() > MAX_SIGNATURE_HEADER {
        return Err(Error::malformed("signature header length"));
    }
    if header.split(' ').filter(|entry| !entry.is_empty()).count() > MAX_SIGNATURE_ENTRIES {
        return Err(Error::malformed("signature entry count"));
    }
    Ok(header
        .split(' ')
        .filter_map(|entry| {
            let (version, b64) = entry.split_once(',')?;
            let (mode, length) = match version {
                "v1" => (SigningMode::CompatHmac, 32),
                "v1a" => (SigningMode::Ed25519, 64),
                _ => return None,
            };
            let bytes = BASE64.decode(b64.as_bytes()).ok()?;
            (bytes.len() == length).then_some((mode, bytes))
        })
        .collect())
}

#[allow(clippy::too_many_arguments)]
pub async fn verify(
    id: &str,
    timestamp: &str,
    signature: &str,
    body: &[u8],
    keys: &[TrustedKey],
    now: Timestamp,
    mac: &impl MacAdapter,
    compute: &rtk_crypto::ComputePool,
) -> Result<VerifiedWebhook> {
    verify_with_freshness(
        id,
        timestamp,
        signature,
        body,
        keys,
        now,
        defaults::SIGNATURE_FRESHNESS,
        mac,
        compute,
    )
    .await
}
/// PRD §25 C1: verify the signed attempt under the deployment's replay window.
#[allow(clippy::too_many_arguments)]
pub async fn verify_with_freshness(
    id: &str,
    timestamp: &str,
    signature: &str,
    body: &[u8],
    keys: &[TrustedKey],
    now: Timestamp,
    freshness: rtk_types::DurationMs,
    mac: &impl MacAdapter,
    compute: &rtk_crypto::ComputePool,
) -> Result<VerifiedWebhook> {
    let ts = parse_timestamp(timestamp)?;
    if !fresh_for(ts, now, freshness) {
        return Err(Error::signature("timestamp outside freshness window"));
    }
    let content = signed_content(id, timestamp, body)?;
    let entries = parse_signature_header(signature)?;
    if keys.len() > 16 {
        return Err(Error::malformed("verification key count"));
    }
    let ed_keys: Vec<_> = keys
        .iter()
        .filter_map(|key| match key {
            TrustedKey::Ed25519(k) => Some(*k),
            _ => None,
        })
        .collect();
    let ed_signatures: Vec<_> = entries
        .iter()
        .filter(|(m, _)| *m == SigningMode::Ed25519)
        .filter_map(|(_, b)| Signature::from_slice(b).ok())
        .collect();
    if !ed_keys.is_empty() && !ed_signatures.is_empty() {
        let valid = compute
            .submit(move || {
                ed_signatures.iter().any(|sig| {
                    ed_keys
                        .iter()
                        .any(|key| key.0.verify_strict(&content, sig).is_ok())
                })
            })
            .map_err(Error::from)?
            .await
            .map_err(Error::from)?;
        if valid {
            return Ok(VerifiedWebhook {
                webhook_id: id.to_owned(),
                timestamp: ts,
                mode: SigningMode::Ed25519,
            });
        }
    }
    for (mode, bytes) in entries {
        if mode != SigningMode::CompatHmac {
            continue;
        }
        for key in keys {
            if let TrustedKey::CompatHmac(handle) = key
                && mac
                    .verify(
                        *handle,
                        MacInput::Standard {
                            id,
                            timestamp,
                            body,
                        },
                        &bytes,
                    )
                    .await?
            {
                return Ok(VerifiedWebhook {
                    webhook_id: id.to_owned(),
                    timestamp: ts,
                    mode,
                });
            }
        }
    }
    Err(Error::signature("no trusted signature verified"))
}

pub fn signed_content(id: &str, timestamp: &str, body: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    validate_event_id(id)?;
    parse_timestamp(timestamp)?;
    if body.len() > defaults::INGEST_BODY_DECLARED_MAX as usize {
        return Err(Error::bound(rtk_types::Param::IngestBodyMaxSize));
    }
    let mut out = Zeroizing::new(format!("{id}.{timestamp}.").into_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

pub fn parse_timestamp(text: &str) -> Result<i64> {
    if text.is_empty() || text.len() > 19 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::malformed("timestamp"));
    }
    text.parse().map_err(|_| Error::malformed("timestamp"))
}
pub fn fresh(timestamp: i64, now: Timestamp) -> bool {
    fresh_for(timestamp, now, defaults::SIGNATURE_FRESHNESS)
}
pub fn fresh_for(timestamp: i64, now: Timestamp, freshness: rtk_types::DurationMs) -> bool {
    timestamp >= 0
        && (i128::from(timestamp) * 1000 - i128::from(now.as_millis())).unsigned_abs()
            <= u128::from(freshness.as_millis())
}
pub fn validate_event_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 512
        || !id.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'/' | b'+' | b'=')
        })
    {
        return Err(Error::malformed("event id"));
    }
    Ok(())
}

/// Singleton headers cannot be joined: accepting duplicates creates proxy/verifier ambiguity.
pub fn header<'a>(headers: &'a http::HeaderMap, name: &str) -> Result<&'a str> {
    let mut values = headers.get_all(name).iter();
    let first = values
        .next()
        .ok_or_else(|| Error::malformed("missing header"))?;
    if values.next().is_some() || first.len() > MAX_SIGNATURE_HEADER {
        return Err(Error::malformed("duplicate or oversized header"));
    }
    first
        .to_str()
        .map_err(|_| Error::malformed("header encoding"))
}
