//! PRD §17.3 I-1 and §17.6. Verify Teams activities against the configured Bot Framework issuer.
use super::text_at;
use crate::{
    Error, Result,
    error::{malformed, mapped},
};
use rtk_crypto::ComputePool;
use rtk_net::{Destination, HttpRequest, Limits, Network, Origin, Protocol, SendProgress};
use rtk_types::{DurationMs, Outcome, Timestamp};
use std::collections::BTreeMap;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

type KeySet = BTreeMap<String, rsa::PublicKey>;
const MAX_KEYS_BYTES: usize = 2 * 1024 * 1024;
const ISSUER: &str = "https://api.botframework.com";

/// A deployment may pin a snapshot offline or use the connector's discovery service.
/// Incoming activities cannot choose the discovery origin or the reply destination.
pub struct TeamsKeys {
    issuer: String,
    audience: String,
    source: Source,
}

enum Source {
    Fixed(KeySet),
    Live(Box<Provider>),
}

struct Provider {
    network: Network,
    discovery: Destination,
    cache: Mutex<Cache>,
    refresh: Mutex<()>,
}

struct Cache {
    keys: KeySet,
    loaded: Timestamp,
    failed_at: Option<Timestamp>,
}

impl Cache {
    fn fresh(&self, now: Timestamp) -> bool {
        self.loaded <= now && now.saturating_since(self.loaded) < DurationMs::from_days(1)
    }
}

async fn get(
    network: &Network,
    destination: Destination,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let response = network
        .send(
            HttpRequest::new(http::Method::GET, destination, Zeroizing::new(Vec::new())),
            Limits {
                response_bytes: limit,
                ..Limits::default()
            },
            SendProgress::default(),
        )
        .await
        .map_err(mapped)?;
    if response.status != http::StatusCode::OK {
        return Err(Outcome::TargetUnavailable.into());
    }
    Ok(response.body)
}

async fn published(
    network: &Network,
    discovery: &Destination,
    pool: &ComputePool,
) -> Result<KeySet> {
    let metadata = get(network, discovery.clone(), 16 * 1024).await?;
    let keys = key_destination(&metadata, discovery)?;
    let jwks = get(network, keys, MAX_KEYS_BYTES).await?;
    pool.submit(move || parse(&jwks))
        .map_err(mapped)?
        .await
        .map_err(mapped)?
}

fn key_destination(metadata: &[u8], discovery: &Destination) -> Result<Destination> {
    let metadata: serde_json::Value = serde_json::from_slice(metadata).map_err(malformed)?;
    if text_at(&metadata, "/issuer")? != ISSUER
        || !metadata
            .get("id_token_signing_alg_values_supported")
            .and_then(|v| v.as_array())
            .is_some_and(|values| values.iter().any(|v| v == "RS256"))
    {
        return Err(Outcome::SignatureInvalid.into());
    }
    let keys = Destination::parse(text_at(&metadata, "/jwks_uri")?).map_err(mapped)?;
    if keys.origin() != discovery.origin() {
        return Err(Outcome::TargetMismatch.into());
    }
    Ok(keys)
}

fn parse(jwks: &[u8]) -> Result<KeySet> {
    // The published multichannel key set exceeds 200 entries with certificate chains.
    if jwks.len() > MAX_KEYS_BYTES {
        return Err(Outcome::Malformed.into());
    }
    let json: serde_json::Value = serde_json::from_slice(jwks).map_err(malformed)?;
    let items = json
        .get("keys")
        .and_then(|v| v.as_array())
        .ok_or(Error(Outcome::Malformed))?;
    if items.len() > 512 {
        return Err(Outcome::Malformed.into());
    }
    let mut keys = std::collections::BTreeMap::new();
    let mut seen = std::collections::BTreeSet::new();
    for k in items {
        let lists = |name: &str, value: &str| {
            k.get(name)
                .and_then(|v| v.as_array())
                .is_some_and(|values| values.iter().any(|v| v == value))
        };
        if k.get("kty").and_then(|v| v.as_str()) != Some("RSA")
            || k.get("use").is_some_and(|v| v != "sig")
            || k.get("alg").is_some_and(|v| v != "RS256")
            || (k.get("key_ops").is_some() && !lists("key_ops", "verify"))
            || !lists("endorsements", "msteams")
        {
            continue;
        }
        let Ok(kid) = text_at(k, "/kid") else {
            continue;
        };
        if !seen.insert(kid) {
            keys.remove(kid);
            continue;
        }
        let decode = |name: &str| {
            let encoded = k.get(name)?.as_str().filter(|s| s.len() <= 1400)?;
            data_encoding::BASE64URL_NOPAD
                .decode(encoded.as_bytes())
                .ok()
        };
        let (Some(n), Some(e)) = (decode("n"), decode("e")) else {
            continue;
        };
        if !(256..=1024).contains(&n.len()) || n[0] == 0 || e.len() > 8 {
            continue;
        }
        if let Ok(key) = rsa::PublicKey::new_with_size_limits(
            rsa::BoxedUint::from_be_slice_vartime(&n),
            rsa::BoxedUint::from_be_slice_vartime(&e),
            1024..=4096,
        ) {
            keys.insert(kid.to_owned(), key);
        }
    }
    if keys.is_empty() {
        return Err(Outcome::SignatureInvalid.into());
    }
    Ok(keys)
}

impl TeamsKeys {
    /// Use the commercial Bot Framework issuer. Only trusted operator
    /// provisioning can select the HTTPS discovery origin.
    pub async fn discover(
        audience: String,
        network: Network,
        origin: Origin,
        now: Timestamp,
        pool: &ComputePool,
    ) -> Result<Self> {
        let discovery = Destination::parse(&format!(
            "{}/v1/.well-known/openidconfiguration",
            origin.as_str()
        ))
        .map_err(mapped)?;
        if discovery.protocol() != Protocol::Https || audience.is_empty() || audience.len() > 512 {
            return Err(Outcome::Malformed.into());
        }
        let keys = published(&network, &discovery, pool).await?;
        Ok(Self {
            issuer: ISSUER.into(),
            audience,
            source: Source::Live(Box::new(Provider {
                network,
                discovery,
                refresh: Mutex::new(()),
                cache: Mutex::new(Cache {
                    keys,
                    loaded: now,
                    failed_at: None,
                }),
            })),
        })
    }

    /// Use a previously authenticated offline snapshot. This mode does not fetch URLs.
    pub fn from_published_keys(issuer: String, audience: String, jwks: &[u8]) -> Result<Self> {
        if issuer.is_empty() || audience.is_empty() {
            return Err(Outcome::Malformed.into());
        }
        Ok(Self {
            issuer,
            audience,
            source: Source::Fixed(parse(jwks)?),
        })
    }

    async fn key(&self, kid: &str, now: Timestamp, pool: &ComputePool) -> Result<rsa::PublicKey> {
        let lookup = |keys: &KeySet| {
            keys.get(kid)
                .cloned()
                .ok_or(Error(Outcome::SignatureInvalid))
        };
        match &self.source {
            Source::Fixed(keys) => lookup(keys),
            Source::Live(provider) => {
                {
                    let current = provider.cache.lock().await;
                    if current.fresh(now)
                        && let Some(key) = current.keys.get(kid)
                    {
                        return Ok(key.clone());
                    }
                }
                // Only misses wait on discovery. Recheck after any concurrent refresh.
                let _guard = provider.refresh.lock().await;
                {
                    let mut current = provider.cache.lock().await;
                    let fresh = current.fresh(now);
                    if fresh && current.keys.contains_key(kid) {
                        return lookup(&current.keys);
                    }
                    let last = current.failed_at.unwrap_or(current.loaded);
                    if now >= last && now.saturating_since(last) < DurationMs::from_mins(1) {
                        return Err(if fresh && current.failed_at.is_none() {
                            Outcome::SignatureInvalid
                        } else {
                            Outcome::TargetUnavailable
                        }
                        .into());
                    }
                    // Cancelled and failed fetches are both inconclusive.
                    current.failed_at = Some(now);
                }
                let keys = published(&provider.network, &provider.discovery, pool).await?;
                let mut current = provider.cache.lock().await;
                *current = Cache {
                    keys,
                    loaded: now,
                    failed_at: None,
                };
                lookup(&current.keys)
            }
        }
    }
    pub(super) async fn verify(
        &self,
        authorization: &str,
        activity: &serde_json::Value,
        now: Timestamp,
        pool: &ComputePool,
    ) -> Result<()> {
        use rsa::signature::Verifier;
        let token = authorization
            .strip_prefix("Bearer ")
            .ok_or(Error(Outcome::SignatureInvalid))?;
        if token.len() > 16 * 1024 {
            return Err(Outcome::Malformed.into());
        }
        let pieces: Vec<_> = token.split('.').collect();
        if pieces.len() != 3 {
            return Err(Outcome::Malformed.into());
        }
        let decode = |v: &str| {
            data_encoding::BASE64URL_NOPAD
                .decode(v.as_bytes())
                .map_err(malformed)
        };
        let header: serde_json::Value =
            serde_json::from_slice(&decode(pieces[0])?).map_err(malformed)?;
        if header.get("alg").and_then(|v| v.as_str()) != Some("RS256") {
            return Err(Outcome::SignatureInvalid.into());
        }
        let key = self.key(text_at(&header, "/kid")?, now, pool).await?;
        let signature =
            rsa::pkcs1v15::Signature::try_from(decode(pieces[2])?.as_slice()).map_err(malformed)?;
        let signed = format!("{}.{}", pieces[0], pieces[1]);
        pool.submit(move || {
            rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha256>::new(key)
                .verify(signed.as_bytes(), &signature)
        })
        .map_err(mapped)?
        .await
        .map_err(mapped)?
        .map_err(|_| Error(Outcome::SignatureInvalid))?;
        let claims: serde_json::Value =
            serde_json::from_slice(&decode(pieces[1])?).map_err(malformed)?;
        let sec = now.as_millis() / 1000;
        let skew = rtk_types::defaults::SIGNATURE_FRESHNESS.as_millis() / 1000;
        let service = activity
            .get("serviceUrl")
            .and_then(|v| v.as_str())
            .ok_or(Error(Outcome::SignatureInvalid))?;
        let url = url::Url::parse(service).map_err(|_| Error(Outcome::SignatureInvalid))?;
        let mut signed_urls = ["serviceurl", "serviceUrl"]
            .into_iter()
            .filter_map(|name| claims.get(name))
            .peekable();
        if claims.get("iss").and_then(|v| v.as_str()) != Some(&self.issuer)
            || claims.get("aud").and_then(|v| v.as_str()) != Some(&self.audience)
            || activity.get("channelId").and_then(|v| v.as_str()) != Some("msteams")
            || signed_urls.peek().is_none()
            || signed_urls.any(|value| value.as_str() != Some(service))
            || url.scheme() != "https"
            || !url.has_host()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || claims
                .get("exp")
                .and_then(|v| v.as_u64())
                .is_none_or(|t| t.saturating_add(skew) <= sec)
            || claims
                .get("nbf")
                .is_some_and(|value| value.as_u64().is_none_or(|t| t > sec.saturating_add(skew)))
        {
            return Err(Outcome::SignatureInvalid.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn discovery_can_only_return_a_same_origin_destination(uri in ".{0,512}", body in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let discovery = Destination::parse("https://login.botframework.com/v1/.well-known/openidconfiguration").unwrap();
            let metadata = serde_json::json!({"issuer":ISSUER, "id_token_signing_alg_values_supported":["RS256"], "jwks_uri":uri});
            for candidate in [body, metadata.to_string().into_bytes()] {
                if let Ok(keys) = key_destination(&candidate, &discovery) {
                    prop_assert_eq!(keys.origin(), discovery.origin());
                }
            }
        }
    }
}
