//! PRD §§4.8, 4.10 and 17.2. One authenticated IPC connection exchanges the
//! adapter's local identity for one holder-bound, argument-bound tool invocation.
//! The adapter checks OAuth scopes. The daemon authenticates the adapter, then
//! verifies its proof of possession of the short-lived grant for this call.
use super::{
    ApiCaller, ApiExecutor, Connection, authorize, one_header, private_response, read_private,
};
use axum::{
    extract::{Path, Request, State},
    response::Response,
};
use http::{HeaderMap, StatusCode, header};
use rtk_crypto::{
    ComputePool, KeyClass, OsRng, Signature, SigningKey, StatementClass, VerifyingKey,
    rand_core::RngCore,
};
use rtk_env::{Clock, SystemClock};
use rtk_policy::{
    CapabilityClaims, CapabilityIssuer, CapabilityRoot, CapabilityToken, OperationRegistry,
    OperationRequest, Right, verify_capability,
};
use rtk_types::{DurationMs, Timestamp};
use std::{num::NonZeroUsize, time::Duration};
use zeroize::Zeroizing;

pub const PREFIX: &str = "/v1/mcp/grants";
pub const SCHEME: &str = "Biscuit ";
pub const MAX_HEADER: usize = 8 * 1024;
pub const REQUEST_LEN: usize = 8 + 32 + 32;
const PROOF: StatementClass = StatementClass::new("ratatoskr.mcp.invocation", KeyClass::Session);

/// The public session key crosses IPC. Only its owner can present the grant.
pub struct Holder(SigningKey);

impl Holder {
    pub fn prepare(arguments: &[u8], expires: Timestamp) -> (Self, Vec<u8>) {
        let key = SigningKey::generate(&mut OsRng, KeyClass::Session);
        let mut payload = Vec::with_capacity(REQUEST_LEN);
        payload.extend_from_slice(&expires.as_millis().to_be_bytes());
        payload.extend_from_slice(&rtk_crypto::sha256(arguments));
        payload.extend_from_slice(&key.verifying_key().to_bytes());
        (Self(key), payload)
    }

    pub fn present(self, mut grant: Zeroizing<Vec<u8>>) -> Option<http::HeaderValue> {
        if !grant.starts_with(SCHEME.as_bytes())
            || grant.len() <= SCHEME.len()
            || grant.len() > MAX_HEADER
        {
            return None;
        }
        let signature = self.0.sign(PROOF, &rtk_crypto::sha256(&grant)).ok()?;
        grant.push(b'.');
        grant.extend_from_slice(
            data_encoding::BASE64URL_NOPAD
                .encode(&signature.to_bytes())
                .as_bytes(),
        );
        let mut value = http::HeaderValue::from_bytes(&grant).ok()?;
        value.set_sensitive(true);
        Some(value)
    }
}

pub(super) struct Grant {
    pub caller: (ApiCaller, [u8; 32]),
    holder: VerifyingKey,
    root: CapabilityRoot,
}

fn operation(name: &str) -> String {
    format!("mcp.{name}")
}

fn audience(digest: &[u8]) -> String {
    format!("rtk-mcp/local/{}", data_encoding::HEXLOWER.encode(digest))
}

fn pool<E>(state: &Connection<E>) -> Result<&ComputePool, StatusCode> {
    state
        .shared
        .mcp_pool
        .get_or_init(|| {
            ComputePool::new(
                NonZeroUsize::MIN,
                NonZeroUsize::new(super::MAX_CONNECTIONS).expect("bounded connections"),
            )
            .ok()
        })
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
}

fn exchange_fields(input: &[u8]) -> Result<(Timestamp, VerifyingKey, String), StatusCode> {
    let Some((expiry, rest)) = input.split_first_chunk::<8>() else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let Some((digest, key)) = rest.split_first_chunk::<32>() else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let holder = VerifyingKey::from_bytes(key.try_into().map_err(|_| StatusCode::BAD_REQUEST)?)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let expires = Timestamp::from_millis(u64::from_be_bytes(*expiry).saturating_sub(1000));
    let audience = audience(digest);
    Ok((expires, holder, audience))
}

pub(super) async fn issue<E: ApiExecutor>(
    State(state): State<Connection<E>>,
    Path(name): Path<String>,
    request: Request,
) -> Result<Response, StatusCode> {
    let caller = authorize(&state, request.headers())?;
    if state.guard.is_some() || caller.0.frontend.is_some() {
        return Err(StatusCode::FORBIDDEN);
    }
    let spec = rtk_api::operation(&name).map_err(|_| StatusCode::NOT_FOUND)?;
    let input = tokio::time::timeout(
        Duration::from_secs(10),
        read_private(request.into_body(), REQUEST_LEN, None),
    )
    .await
    .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
    .ok_or(StatusCode::BAD_REQUEST)?;
    let (expires, holder, audience) = exchange_fields(&input)?;
    let (grant, bytes) = pool(&state)?
        .submit(move || {
            let now = SystemClock.now();
            let expires = expires.min(now.saturating_add(DurationMs::from_secs(75)));
            if expires <= now {
                return Err(StatusCode::FORBIDDEN);
            }
            let mut seed = Zeroizing::new([0; 32]);
            OsRng
                .try_fill_bytes(&mut *seed)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            let issuer = CapabilityIssuer::from_bytes(&seed);
            let op = operation(spec.id.as_str());
            let right = Right::new(&op).map_err(|_| StatusCode::BAD_REQUEST)?;
            let mut claims = CapabilityClaims::new(
                "rtkd-mcp",
                audience,
                holder.to_bytes(),
                [right],
                now,
                expires,
            );
            claims.scopes.insert(format!("op:{op}"));
            let root = issuer
                .root()
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            let token = issuer
                .mint(&OperationRegistry::default(), now, &claims, &mut OsRng)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            let sealed = Zeroizing::new(
                token
                    .sealed_bytes(root)
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
            );
            let encoded = Zeroizing::new(data_encoding::BASE64URL_NOPAD.encode(&sealed));
            let mut bytes = Zeroizing::new(SCHEME.as_bytes().to_vec());
            bytes.extend_from_slice(encoded.as_bytes());
            if bytes.len() > MAX_HEADER {
                return Err(StatusCode::INTERNAL_SERVER_ERROR);
            }
            Ok((
                Grant {
                    caller,
                    holder,
                    root,
                },
                bytes,
            ))
        })
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)??;
    if !state.shared.tokens.is_active(caller.0.token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    *state.mcp.lock().await = Some(grant);
    Ok(private_response(bytes))
}

pub(super) struct Invocation {
    grant: Grant,
    token: CapabilityToken,
    digest: [u8; 32],
    signature: Signature,
}

impl Invocation {
    pub(super) async fn take<E>(
        state: &Connection<E>,
        headers: &HeaderMap,
    ) -> Result<Option<Self>, StatusCode> {
        let Some(value) = one_header(headers, "authorization")?.filter(|v| v.starts_with(SCHEME))
        else {
            return Ok(None);
        };
        if state.guard.is_some()
            || headers.contains_key(header::ORIGIN)
            || value.len() > MAX_HEADER + 87
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let grant = state
            .mcp
            .lock()
            .await
            .take()
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let (wire, proof) = value.rsplit_once('.').ok_or(StatusCode::UNAUTHORIZED)?;
        let encoded = wire.strip_prefix(SCHEME).ok_or(StatusCode::UNAUTHORIZED)?;
        let signature = data_encoding::BASE64URL_NOPAD
            .decode(proof.as_bytes())
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let bytes = data_encoding::BASE64URL_NOPAD
            .decode(encoded.as_bytes())
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        let token = CapabilityToken::from_bytes(bytes).map_err(|_| StatusCode::UNAUTHORIZED)?;
        Ok(Some(Self {
            grant,
            token,
            digest: rtk_crypto::sha256(wire.as_bytes()),
            signature: Signature::from_bytes(&signature),
        }))
    }

    pub(super) fn caller(&self) -> (ApiCaller, [u8; 32]) {
        self.grant.caller
    }

    pub(super) async fn verify<E>(
        self,
        state: &Connection<E>,
        name: String,
        arguments: bytes::Bytes,
    ) -> Result<Timestamp, StatusCode> {
        pool(state)?
            .submit(move || {
                self.grant
                    .holder
                    .verify(PROOF, &self.digest, &self.signature)
                    .map_err(|_| StatusCode::FORBIDDEN)?;
                let expected = audience(&rtk_crypto::sha256(&arguments));
                let now = SystemClock.now();
                let checked = verify_capability(
                    &OperationRegistry::default(),
                    &self.token,
                    self.grant.root,
                    now,
                    &OperationRequest::new(operation(&name), vec![]),
                    &expected,
                    self.grant.holder.to_bytes(),
                    &[],
                    now,
                )
                .map_err(|_| StatusCode::FORBIDDEN)?;
                if checked.expires <= SystemClock.now() {
                    return Err(StatusCode::FORBIDDEN);
                }
                Ok(checked.expires)
            })
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn only_complete_exchanges_can_be_signed(data in proptest::collection::vec(any::<u8>(),0..160)) {
            let result=exchange_fields(&data);
            if data.len()!=REQUEST_LEN {prop_assert!(result.is_err());}
        }
    }
}
