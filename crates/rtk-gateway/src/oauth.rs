//! MCP clients that sign in with OAuth (§4.8, §17.2). Their issuer says whose token it is and what
//! it is for. The operator's configuration says which delegate that client is here. The gateway
//! keeps that delegate's own short capability, and a token's scopes only take tools away from it.
use crate::{Error, Result, launch::OAuthConfig, server::Gateway};
use http::StatusCode;
use rtk_sdk::services::{
    api::dto,
    env::Clock,
    net::introspection::{Introspection, bearer},
    types::{DelegateClass, DurationMs, HasOutcome, Outcome, PrincipalId, Timestamp},
};
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

/// Where a client learns which issuer to sign in at (RFC 9728), beside the same words at the root.
pub(crate) const METADATA: &str = "/.well-known/oauth-protected-resource/mcp";
pub(crate) const ROOT_METADATA: &str = "/.well-known/oauth-protected-resource";
/// What a delegate's capability here lasts, and how long before its end the next one is made.
const LIFETIME: DurationMs = DurationMs::from_mins(50);
const RENEW: DurationMs = DurationMs::from_mins(10);
/// How many tokens are asked about at once. Anybody can send one.
const ASKING: usize = 16;

/// One client of the issuer and the delegate it is here.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthClient {
    /// The `client_id` the issuer reports.
    pub client: String,
    /// The `sub` it reports, if the client acts for several people. Omit to take any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub principal: PrincipalId,
    pub space: rtk_sdk::services::types::SpaceId,
    /// Omit for the space's main thread.
    #[serde(default)]
    pub threads: Vec<rtk_sdk::services::types::ThreadId>,
    pub rights: Vec<rtk_sdk::services::policy::Right>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assistant: Option<dto::HostedAssistant>,
    /// Who reads along behind this client.
    #[serde(default)]
    pub services: Vec<dto::DelegateService>,
}

struct Client {
    is: OAuthClient,
    /// The credential this gateway made for the delegate. It never leaves the gateway.
    held: Mutex<Option<(Zeroizing<String>, Timestamp)>>,
}

pub(crate) struct OAuth {
    issuer: Introspection,
    clients: Vec<Client>,
    asking: tokio::sync::Semaphore,
}

/// A client that signed in: the headers its delegate would have sent, and the tools it may use.
pub(crate) struct SignedIn {
    pub(crate) headers: http::HeaderMap,
    pub(crate) scopes: BTreeSet<String>,
}

impl OAuth {
    pub(crate) fn open(config: &OAuthConfig, origin: &str, clock: Arc<dyn Clock>) -> Result<Self> {
        let unusable = || {
            Error::new(
                Outcome::Malformed,
                "oauth needs HTTPS issuer and introspection addresses, a private credential file and clients that are each named once",
            )
        };
        let credential = crate::launch::private_file(&config.credential)?;
        let credential = Zeroizing::new(
            std::str::from_utf8(&credential)
                .map_err(|_| unusable())?
                .trim()
                .to_owned(),
        );
        let roots = config
            .ca
            .iter()
            .map(|path| std::fs::read(path).map_err(|_| unusable()))
            .collect::<Result<Vec<_>>>()?;
        let named: BTreeSet<_> = config
            .clients
            .iter()
            .map(|client| (&client.client, &client.subject))
            .collect();
        if config.clients.is_empty() || named.len() != config.clients.len() {
            return Err(unusable());
        }
        let url = |text: &str| url::Url::parse(text).map_err(|_| unusable());
        let issuer = Introspection::new(
            config.issuer.clone(),
            url(&format!("{origin}/mcp"))?,
            url(&config.introspection)?,
            credential,
            &roots,
            clock,
        )
        .map_err(|error| Error::from(error.outcome()))?
        .ok_or_else(unusable)?;
        Ok(Self {
            issuer,
            clients: config
                .clients
                .iter()
                .map(|client| Client {
                    is: client.clone(),
                    held: Mutex::new(None),
                })
                .collect(),
            asking: tokio::sync::Semaphore::new(ASKING),
        })
    }

    /// Whose token this is here, asked at its issuer each time, so that what is withdrawn there
    /// ends here with the next request.
    pub(crate) async fn sign_in(
        &self,
        headers: &http::HeaderMap,
        now: Timestamp,
    ) -> std::result::Result<SignedIn, StatusCode> {
        let mut values = headers.get_all(http::header::AUTHORIZATION).iter();
        let token = values
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(bearer)
            .filter(|_| values.next().is_none())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let grant = {
            let _turn = self
                .asking
                .try_acquire()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            self.issuer.check(token).await?
        };
        let is = |client: &&Client| Some(&client.is.client) == grant.client.as_ref();
        // The entry that names the person goes before the one for anybody.
        let client = self
            .clients
            .iter()
            .filter(is)
            .find(|client| client.is.subject.is_some() && client.is.subject == grant.subject)
            .or_else(|| {
                self.clients
                    .iter()
                    .filter(is)
                    .find(|client| client.is.subject.is_none())
            })
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let offered: BTreeSet<_> = tools().collect();
        let scopes = &grant.scopes & &offered;
        if scopes.is_empty() {
            return Err(StatusCode::FORBIDDEN);
        }
        let held = client
            .held
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .clone()
            .filter(|(_, expires)| *expires > now)
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let mut authorization =
            http::HeaderValue::from_str(&Zeroizing::new(format!("Bearer {}", *held.0)))
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        authorization.set_sensitive(true);
        let mut headers = headers.clone();
        headers.insert(http::header::AUTHORIZATION, authorization);
        Ok(SignedIn { headers, scopes })
    }

    pub(crate) fn metadata(&self) -> serde_json::Value {
        serde_json::json!({
            "resource": self.issuer.resource().as_str(),
            "authorization_servers": [self.issuer.issuer()],
            "scopes_supported": tools().collect::<Vec<_>>(),
            "bearer_methods_supported": ["header"],
        })
    }

    /// What a client is told that has no token, one that does not count, or one that does not
    /// cover what it asked for (RFC 6750, RFC 9728).
    pub(crate) fn challenge(&self, status: StatusCode, needed: Option<&str>) -> http::HeaderValue {
        let scopes = needed.map_or_else(|| tools().collect::<Vec<_>>().join(" "), str::to_owned);
        let error = if status == StatusCode::FORBIDDEN {
            r#"error="insufficient_scope", "#
        } else {
            ""
        };
        http::HeaderValue::from_str(&format!(
            r#"Bearer {error}scope="{scopes}", resource_metadata="{}{METADATA}""#,
            self.issuer.resource().origin().ascii_serialization()
        ))
        .unwrap_or_else(|_| http::HeaderValue::from_static("Bearer"))
    }

    /// Make the next capability of each client's delegate before the one it has ends. A delegate
    /// the operator revoked gets none.
    pub(crate) async fn renew(&self, gateway: &Gateway) -> Result<()> {
        rtk_sdk::services::env::failpoints::rendezvous("gateway.oauth_renewal").await;
        let mut failure = None;
        for client in &self.clients {
            let now = gateway.endpoint.now();
            let current = client.held.lock().is_ok_and(|held| {
                held.as_ref()
                    .is_some_and(|(_, expires)| *expires > now.saturating_add(RENEW))
            });
            if current {
                continue;
            }
            let expiry = now.saturating_add(LIFETIME);
            let made = crate::management::provision(
                gateway,
                dto::DelegateCreateRequest {
                    class: Some(DelegateClass::Gd),
                    principal: Some(client.is.principal),
                    space: client.is.space,
                    threads: client.is.threads.clone(),
                    rights: client.is.rights.clone(),
                    secrets: Vec::new(),
                    expiry,
                    program: None,
                    assistant: client.is.assistant,
                    services: client.is.services.clone(),
                },
            )
            .await;
            match made {
                Ok((_, bearer)) => {
                    if let Ok(mut held) = client.held.lock() {
                        *held = Some((bearer, expiry));
                    }
                }
                Err(error) => {
                    failure.get_or_insert(error);
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

/// A scope is the name of one of the tools here.
fn tools() -> impl Iterator<Item = String> {
    crate::server::OPERATIONS
        .into_iter()
        .map(|id| id.spec().mcp_name())
}

/// The configuration is only usable as a whole, so what is wrong is said before anything starts.
pub(crate) fn open(
    config: Option<&OAuthConfig>,
    origin: &str,
    clock: Arc<dyn Clock>,
) -> Result<Option<OAuth>> {
    config
        .map(|config| OAuth::open(config, origin, clock))
        .transpose()
}
