//! Sender-constrained access tokens (§7.11 "Sender-constrained credentials", RFC 9449).
//!
//! A code redemption always offers a key of the custodian's own. An issuer that supports DPoP
//! binds the token it issues to that key and says so with `token_type: DPoP`; the key is then
//! sealed beside the token, and every request that carries the token carries a fresh proof by the
//! key. Whoever reads the token somewhere cannot use it. Any other issuer ignores the proof.
use crate::value::SecretValue;
use crate::{Error, Result};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use data_encoding::BASE64URL_NOPAD;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use rtk_types::{Outcome, Timestamp};
use zeroize::Zeroizing;

const PROOF: HeaderName = HeaderName::from_static("dpop");
const NONCE: HeaderName = HeaderName::from_static("dpop-nonce");

/// The private key a token is bound to, as PKCS#8.
pub(crate) struct ProofKey(Zeroizing<Vec<u8>>);

impl ProofKey {
    pub(crate) fn generate() -> Result<Self> {
        let failed = |_| Error::failed("proof key generation");
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).map_err(failed)?;
        let document = pair.to_pkcs8v1().map_err(failed)?;
        Ok(Self(Zeroizing::new(document.as_ref().to_vec())))
    }

    pub(crate) fn from_pkcs8(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }

    pub(crate) fn expose(&self) -> &[u8] {
        &self.0
    }

    /// A proof for one request (RFC 9449 §4.2), and for one with a token, of that token.
    pub(crate) fn proof(
        &self,
        method: &Method,
        url: &str,
        token: Option<&[u8]>,
        nonce: Option<&HeaderValue>,
        now: Timestamp,
    ) -> Result<HeaderValue> {
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &self.0)
            .map_err(|_| Error::failed("proof key format"))?;
        // An uncompressed point: a tag, then both coordinates.
        let (x, y) = pair
            .public_key()
            .as_ref()
            .strip_prefix(&[4])
            .filter(|point| point.len() == 64)
            .map(|point| point.split_at(32))
            .ok_or_else(|| Error::failed("proof key point"))?;
        let header = serde_json::json!({
            "typ": "dpop+jwt",
            "alg": "ES256",
            "jwk": {
                "kty": "EC",
                "crv": "P-256",
                "x": BASE64URL_NOPAD.encode(x),
                "y": BASE64URL_NOPAD.encode(y),
            },
        });
        let mut id = [0; 16];
        aws_lc_rs::rand::fill(&mut id).map_err(|_| Error::failed("proof identifier"))?;
        let mut claims = serde_json::json!({
            "jti": BASE64URL_NOPAD.encode(&id),
            "htm": method.as_str(),
            "htu": url.split(['?', '#']).next().unwrap_or(url),
            "iat": now.as_millis() / 1000,
        });
        if let Some(token) = token {
            claims["ath"] = BASE64URL_NOPAD.encode(&rtk_crypto::sha256(token)).into();
        }
        if let Some(nonce) = nonce {
            claims["nonce"] = nonce
                .to_str()
                .map_err(|_| Error::malformed("proof nonce"))?
                .into();
        }
        let mut proof = format!(
            "{}.{}",
            BASE64URL_NOPAD.encode(header.to_string().as_bytes()),
            BASE64URL_NOPAD.encode(claims.to_string().as_bytes())
        );
        let signature = pair
            .sign(&SystemRandom::new(), proof.as_bytes())
            .map_err(|_| Error::failed("proof signing"))?;
        proof.push('.');
        proof.push_str(&BASE64URL_NOPAD.encode(signature.as_ref()));
        HeaderValue::from_str(&proof).map_err(|_| Error::failed("proof encoding"))
    }
}

/// Put `key`'s proof for a request without a token, a code redemption, into `headers`.
pub(crate) fn offer(
    headers: &mut HeaderMap,
    key: &ProofKey,
    method: &Method,
    url: &str,
    nonce: Option<&HeaderValue>,
    now: Timestamp,
) -> Result<()> {
    headers.insert(PROOF, key.proof(method, url, None, nonce, now)?);
    Ok(())
}

/// Turn the bearer credential `headers` carry into the bound token's own scheme with a proof for
/// exactly this request (RFC 9449 §7.1). A token without a key stays as it is. A bound token
/// placed any other way is refused before anything is sent: no server would take it there.
pub(crate) fn bind(
    headers: &mut HeaderMap,
    value: &SecretValue,
    method: &Method,
    url: &str,
    nonce: Option<&HeaderValue>,
    now: Timestamp,
) -> Result<()> {
    let Some(key) = value.proof_key() else {
        return Ok(());
    };
    let carried = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|header| header.as_bytes().strip_suffix(value.expose()))
        .is_some_and(|scheme| {
            scheme.eq_ignore_ascii_case(b"Bearer ") || scheme.eq_ignore_ascii_case(b"DPoP ")
        });
    if !carried {
        return Err(Error::new(
            Outcome::CapabilityAbsent,
            "a token bound to a key is sent only as the Authorization header's bearer credential",
        ));
    }
    let mut credential = Zeroizing::new(b"DPoP ".to_vec());
    credential.extend_from_slice(value.expose());
    let mut credential = HeaderValue::from_bytes(&credential)
        .map_err(|_| Error::denied("credential is not a valid header value"))?;
    credential.set_sensitive(true);
    headers.insert(http::header::AUTHORIZATION, credential);
    headers.insert(
        PROOF,
        key.proof(method, url, Some(value.expose()), nonce, now)?,
    );
    Ok(())
}

/// The nonce a server asks the next proof to hold (RFC 9449 §8 and §9). Its refusal, 400 from an
/// issuer and 401 from a destination, did nothing with the request.
pub(crate) fn asked_nonce(status: StatusCode, headers: &HeaderMap) -> Option<HeaderValue> {
    matches!(status, StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED)
        .then(|| headers.get(NONCE).cloned())
        .flatten()
}

/// Whether every use of `policy` can carry a proof beside its token. The key is offered only
/// then: a bound token would leave the policy's other uses without one that works.
pub(crate) fn carried_by(
    policy: &rtk_secrets::policy::UsePolicy,
    installed: impl Fn(&str) -> Option<crate::adapter::CredentialPlacement>,
) -> bool {
    use rtk_secrets::policy::{ContainedForm, UseForm};
    policy.uses.iter().all(|clause| match &clause.form {
        UseForm::Bound { adapter, .. } => matches!(
            installed(adapter),
            Some(crate::adapter::CredentialPlacement::Header { name, prefix })
                if name == http::header::AUTHORIZATION.as_str() && prefix == "Bearer "
        ),
        UseForm::Contained {
            form: ContainedForm::HttpHeader,
            position,
            ..
        } => position.eq_ignore_ascii_case(http::header::AUTHORIZATION.as_str()),
        _ => false,
    })
}
