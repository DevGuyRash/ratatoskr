//! PRD §§4.8 and 17.2. Prevalidated local grants or RFC 7662 introspection.
//! Only the intersection with the operator's tool allowlist reaches private IPC.
use http::{HeaderMap, StatusCode, header};
use rtk_env::{Clock, SystemClock};
use rtk_net::introspection::{Introspection, bearer};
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
        let (tools, expires) = granted(issuer, token, &self.tools).await?;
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

fn tools(names: Vec<String>) -> io::Result<BTreeSet<String>> {
    if names
        .iter()
        .any(|name| rtk_api::operation_for_tool(name).is_err())
    {
        return Err(io::Error::other("unknown MCP tool in the OAuth grant"));
    }
    Ok(names.into_iter().collect())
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
        if allowed.is_empty() {
            return Err(io::Error::other("OAuth requires a tool allowlist"));
        }
        let auth = Introspection::new(
            issuer,
            resource,
            introspection,
            credential,
            ca,
            Arc::new(SystemClock),
        )
        .map_err(io::Error::other)?
        .ok_or_else(|| {
            io::Error::other(
                "OAuth requires HTTPS issuer, introspection and /mcp resource URLs, and an introspection credential",
            )
        })?;
        Ok(Self {
            tools: tools(allowed)?,
            mode: Mode::OAuth(Arc::new(auth)),
        })
    }

    pub(super) fn remote(&self) -> Option<(&Url, &str)> {
        match &self.mode {
            Mode::OAuth(auth) => Some((auth.resource(), auth.issuer())),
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
                let (selected, expires) = granted(auth, token, &self.tools).await?;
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

/// The tools a token is good for here: those its issuer named and this server allows.
async fn granted(
    issuer: &Introspection,
    token: &str,
    allowed: &BTreeSet<String>,
) -> Result<(BTreeSet<String>, Timestamp), StatusCode> {
    let grant = issuer.check(token).await?;
    let tools = &grant.scopes & allowed;
    if tools.is_empty() {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok((tools, grant.expires))
}
