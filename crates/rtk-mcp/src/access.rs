//! PRD §§4.8 and 17.2. Prevalidated local grants or RFC 7662 introspection.
//! Only the intersection with the operator's tool allowlist reaches private IPC.
use http::{HeaderMap, Method, StatusCode, header};
use rtk_env::{Clock, SystemClock};
use rtk_net::{Destination, HttpRequest, Limits, Network, SendProgress};
use rtk_types::Timestamp;
use serde_json::Value;
use std::{collections::BTreeSet, io, sync::Arc, time::Duration};
use url::Url;
use zeroize::Zeroizing;

pub(super) struct Scope {
    pub tools: BTreeSet<String>,
    pub expires: Option<Timestamp>,
    pub binding: [u8; 32],
    // Only a WebSocket upgrade has no later HTTP headers to authenticate.
    renewal: Option<(Arc<Introspection>, Zeroizing<String>)>,
}

impl Scope {
    pub fn narrowed(&self, latest: &Self) -> Result<Arc<Self>, StatusCode> {
        let tools = self
            .tools
            .intersection(&latest.tools)
            .cloned()
            .collect::<BTreeSet<_>>();
        if self.binding != latest.binding || (!self.tools.is_empty() && tools.is_empty()) {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(Arc::new(Self {
            tools,
            expires: self.expires.into_iter().chain(latest.expires).min(),
            binding: self.binding,
            renewal: None,
        }))
    }

    pub async fn current(self: &Arc<Self>) -> Result<Arc<Self>, StatusCode> {
        let Some((issuer, token)) = &self.renewal else {
            return Ok(self.clone());
        };
        let (tools, expires) = issuer.check(token, &self.tools).await?;
        Ok(Arc::new(Self {
            tools,
            expires: Some(self.expires.unwrap_or(expires).min(expires)),
            binding: self.binding,
            renewal: None,
        }))
    }

    pub fn permits(&self, tool: &str) -> bool {
        self.tools.contains(tool) && self.expires.is_some_and(|end| SystemClock.now() < end)
    }

    pub fn remaining(&self) -> Duration {
        let limit = Duration::from_secs(1800);
        self.expires
            .map(|t| {
                Duration::from_millis(t.saturating_since(SystemClock.now()).as_millis()).min(limit)
            })
            .unwrap_or(limit)
    }
}

pub struct Access {
    pub(super) tools: BTreeSet<String>,
    mode: Mode,
}

enum Mode {
    Local {
        token: Zeroizing<String>,
        expires: Option<Timestamp>,
    },
    OAuth(Arc<Introspection>),
}

struct Introspection {
    issuer: String,
    resource: Url,
    endpoint: Destination,
    credential: Zeroizing<String>,
    network: Network,
}

fn tools(names: Vec<String>) -> io::Result<BTreeSet<String>> {
    if names
        .iter()
        .any(|name| rtk_api::operation_for_tool(name).is_err())
    {
        return Err(io::Error::other("unknown MCP tool in the OAuth grant"));
    }
    Ok(names.into_iter().collect())
}

fn valid_url(url: &Url) -> bool {
    url.scheme() == "https"
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

fn bearer(value: &str) -> Option<&str> {
    let (scheme, token) = value.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("Bearer")
        && !token.is_empty()
        && token.len() <= 8192
        && token.bytes().all(|b| b.is_ascii_graphic()))
    .then_some(token)
}

pub(super) fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    let mut difference = left.len() ^ right.len();
    for index in 0..left.len().max(right.len()) {
        difference |= (left.get(index).copied().unwrap_or_default() as usize)
            ^ right.get(index).copied().unwrap_or_default() as usize;
    }
    difference == 0
}

impl Access {
    /// Local-only prevalidated grant. Omitting the tool list permits discovery only.
    pub fn local(
        token: Zeroizing<String>,
        allowed: Vec<String>,
        expires: Option<u64>,
    ) -> io::Result<Self> {
        if bearer(&token).is_none() {
            return Err(io::Error::other(
                "a nonempty OAuth bearer token is required",
            ));
        }
        let expires = expires
            .map(|s| {
                s.checked_mul(1000)
                    .map(Timestamp::from_millis)
                    .ok_or_else(|| io::Error::other("OAuth grant expiration is out of range"))
            })
            .transpose()?;
        if !allowed.is_empty() && expires.is_none() {
            return Err(io::Error::other(
                "tool delegation requires --oauth-expires-at (Unix seconds)",
            ));
        }
        if expires.is_some_and(|end| end <= SystemClock.now()) {
            return Err(io::Error::other("the MCP OAuth grant has expired"));
        }
        Ok(Self {
            tools: tools(allowed)?,
            mode: Mode::Local { token, expires },
        })
    }

    /// Resource-server configuration. A private CA is scoped to this one
    /// introspection origin, including an explicit IP exception for local issuers.
    pub fn oauth(
        issuer: String,
        resource: Url,
        introspection: Url,
        credential: Zeroizing<String>,
        allowed: Vec<String>,
        ca: &[Vec<u8>],
    ) -> io::Result<Self> {
        // Issuer identifiers compare as exact strings, including any trailing slash.
        if !Url::parse(&issuer).is_ok_and(|url| valid_url(&url))
            || !valid_url(&introspection)
            || !valid_url(&resource)
            || resource.path() != "/mcp"
        {
            return Err(io::Error::other(
                "OAuth requires HTTPS issuer, introspection and /mcp resource URLs",
            ));
        }
        if credential.is_empty()
            || header::HeaderValue::from_str(&credential).is_err()
            || allowed.is_empty()
        {
            return Err(io::Error::other(
                "OAuth requires an introspection credential and tool allowlist",
            ));
        }
        let endpoint = Destination::parse(introspection.as_str()).map_err(io::Error::other)?;
        let mut internal = vec![];
        if !ca.is_empty()
            && let Some(ip) = introspection
                .host_str()
                .and_then(|s| s.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok())
            && !rtk_net::is_public_address(ip)
        {
            internal.push((introspection.origin().ascii_serialization(), vec![ip]));
        }
        let network = Network::https(
            &[introspection.into()],
            ca,
            &internal,
            Arc::new(SystemClock),
        )
        .map_err(io::Error::other)?;
        Ok(Self {
            tools: tools(allowed)?,
            mode: Mode::OAuth(Arc::new(Introspection {
                issuer,
                resource,
                endpoint,
                credential,
                network,
            })),
        })
    }

    pub(super) fn remote(&self) -> Option<(&Url, &str)> {
        match &self.mode {
            Mode::OAuth(auth) => Some((&auth.resource, &auth.issuer)),
            Mode::Local { .. } => None,
        }
    }

    pub(super) async fn authenticate(
        &self,
        headers: &HeaderMap,
        websocket: bool,
    ) -> Result<Arc<Scope>, StatusCode> {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let token = values
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(bearer)
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if values.next().is_some() {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let (tools, expires, renewal) = match &self.mode {
            Mode::Local {
                token: expected,
                expires,
            } => {
                if !constant_time_equal(
                    token.as_bytes(),
                    bearer(expected).unwrap_or_default().as_bytes(),
                ) {
                    return Err(StatusCode::UNAUTHORIZED);
                }
                (self.tools.clone(), *expires, None)
            }
            Mode::OAuth(auth) => {
                let (selected, expires) = auth.check(token, &self.tools).await?;
                (
                    selected,
                    Some(expires),
                    websocket.then(|| (auth.clone(), Zeroizing::new(token.to_owned()))),
                )
            }
        };
        if expires.is_some_and(|t| t <= SystemClock.now()) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(Arc::new(Scope {
            tools,
            expires,
            binding: rtk_crypto::sha256(token.as_bytes()),
            renewal,
        }))
    }
}

impl Introspection {
    async fn check(
        &self,
        token: &str,
        allowed: &BTreeSet<String>,
    ) -> Result<(BTreeSet<String>, Timestamp), StatusCode> {
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("token", token)
            .append_pair("token_type_hint", "access_token")
            .finish();
        let mut request = HttpRequest::new(
            Method::POST,
            self.endpoint.clone(),
            Zeroizing::new(form.into_bytes()),
        );
        let mut authorization = header::HeaderValue::from_str(&self.credential)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        authorization.set_sensitive(true);
        request.headers.insert(header::AUTHORIZATION, authorization);
        request.headers.insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        request.headers.insert(
            header::ACCEPT,
            header::HeaderValue::from_static("application/json"),
        );
        let limits = Limits {
            request_bytes: 32 * 1024,
            response_bytes: 64 * 1024,
            ..Default::default()
        };
        let response = self
            .network
            .send(request, limits, SendProgress::default())
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if response.status != StatusCode::OK {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        check_claims(
            &response.body,
            &self.issuer,
            self.resource.as_str(),
            allowed,
            SystemClock.now(),
        )
    }
}

fn check_claims(
    body: &[u8],
    issuer: &str,
    expected: &str,
    allowed: &BTreeSet<String>,
    now: Timestamp,
) -> Result<(BTreeSet<String>, Timestamp), StatusCode> {
    let claims: Value =
        serde_json::from_slice(body).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let audience = &claims["aud"];
    if claims["active"] != true
        || claims["iss"].as_str() != Some(issuer)
        || !(audience.as_str() == Some(expected)
            || audience
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(expected))))
        || claims
            .get("nbf")
            .is_some_and(|v| v.as_u64().is_none_or(|s| s > now.as_millis() / 1000))
        || claims
            .get("token_type")
            .is_some_and(|v| !v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("bearer")))
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let expires = claims["exp"]
        .as_u64()
        .and_then(|s| s.checked_mul(1000))
        .map(Timestamp::from_millis)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if expires <= now {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let scopes = claims["scope"].as_str().ok_or(StatusCode::FORBIDDEN)?;
    let tools = scopes
        .split_ascii_whitespace()
        .filter(|s| allowed.contains(*s))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    if tools.is_empty() {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok((tools, expires))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn introspection_never_adds_an_ungranted_tool_or_accepts_an_expired_grant(
            body in proptest::collection::vec(any::<u8>(),0..2048),
            expiry in any::<u64>(), active in any::<bool>(), allowed in any::<bool>(),
        ) {
            let permitted = BTreeSet::from(["daemon_status".to_owned()]);
            let now = Timestamp::from_millis(10_000);
            let _=check_claims(&body,"issuer","aud",&permitted,now);
            let claims=serde_json::json!({"active":active, "iss":"issuer","aud":["aud"],"exp":expiry,
                "scope":if allowed {"daemon_status other"} else {"other"}});
            let result=check_claims(claims.to_string().as_bytes(),"issuer","aud",&permitted,now);
            prop_assert_eq!(result.is_ok(),active && allowed && expiry>10 && expiry <= u64::MAX/1000);
            if let Ok((tools,_))=result { prop_assert_eq!(tools,permitted); }
        }
    }
}
