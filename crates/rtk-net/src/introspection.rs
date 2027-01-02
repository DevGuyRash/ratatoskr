//! Checking somebody's OAuth access token at its issuer (RFC 7662), for the resource servers of
//! this project: the MCP edge of a daemon and the gateway (PRD §4.8, §17.2).
use crate::{Destination, Error, HttpRequest, Limits, Network, SendProgress};
use http::{Method, StatusCode, header};
use rtk_env::Clock;
use rtk_types::Timestamp;
use std::{collections::BTreeSet, sync::Arc};
use url::Url;
use zeroize::Zeroizing;

/// What an issuer says a live token was given for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub scopes: BTreeSet<String>,
    pub expires: Timestamp,
    pub client: Option<String>,
    pub subject: Option<String>,
}

pub struct Introspection {
    issuer: String,
    resource: Url,
    endpoint: Destination,
    credential: Zeroizing<String>,
    network: Network,
    clock: Arc<dyn Clock>,
}

fn valid_url(url: &Url) -> bool {
    url.scheme() == "https"
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

/// The token of a `Bearer` credential, if it is one that can be sent on to its issuer.
pub fn bearer(value: &str) -> Option<&str> {
    let (scheme, token) = value.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("Bearer")
        && !token.is_empty()
        && token.len() <= 8192
        && token.bytes().all(|b| b.is_ascii_graphic()))
    .then_some(token)
}

impl Introspection {
    /// `credential` is the `Authorization` value this resource server shows the issuer. A private
    /// CA counts for this one introspection origin, and allows a literal private address there.
    /// `None` if an address or the credential cannot be used.
    pub fn new(
        issuer: String,
        resource: Url,
        introspection: Url,
        credential: Zeroizing<String>,
        ca: &[Vec<u8>],
        clock: Arc<dyn Clock>,
    ) -> Result<Option<Self>, Error> {
        // Issuer identifiers compare as exact strings, including any trailing slash.
        if !Url::parse(&issuer).is_ok_and(|url| valid_url(&url))
            || !valid_url(&introspection)
            || !valid_url(&resource)
            || resource.path() != "/mcp"
            || credential.is_empty()
            || header::HeaderValue::from_str(&credential).is_err()
        {
            return Ok(None);
        }
        let endpoint = Destination::parse(introspection.as_str())?;
        let mut internal = vec![];
        if !ca.is_empty()
            && let Some(ip) = introspection
                .host_str()
                .and_then(|s| s.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok())
            && !crate::is_public_address(ip)
        {
            internal.push((introspection.origin().ascii_serialization(), vec![ip]));
        }
        let network = Network::https(&[introspection.into()], ca, &internal, clock.clone())?;
        Ok(Some(Self {
            issuer,
            resource,
            endpoint,
            credential,
            network,
            clock,
        }))
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The resource whose tokens count here.
    pub fn resource(&self) -> &Url {
        &self.resource
    }

    /// What `token` is good for now. `UNAUTHORIZED` for a token that is not good here, and
    /// `SERVICE_UNAVAILABLE` if its issuer could not be asked.
    pub async fn check(&self, token: &str) -> Result<Grant, StatusCode> {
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
        granted(
            &response.body,
            &self.issuer,
            self.resource.as_str(),
            self.clock.now(),
        )
    }
}

fn granted(body: &[u8], issuer: &str, expected: &str, now: Timestamp) -> Result<Grant, StatusCode> {
    let claims: serde_json::Value =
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
        .filter(|expires| *expires > now)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let text = |name: &str| claims[name].as_str().map(str::to_owned);
    Ok(Grant {
        scopes: claims["scope"]
            .as_str()
            .unwrap_or_default()
            .split_ascii_whitespace()
            .map(str::to_owned)
            .collect(),
        expires,
        client: text("client_id"),
        subject: text("sub"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn no_answer_of_an_issuer_adds_a_scope_or_revives_a_token(
            body in proptest::collection::vec(any::<u8>(), 0..2048),
            expiry in any::<u64>(), active in any::<bool>(),
        ) {
            let now = Timestamp::from_millis(10_000);
            let _ = granted(&body, "issuer", "here", now);
            let claims = serde_json::json!({"active": active, "iss": "issuer", "aud": ["here"],
                "exp": expiry, "scope": "inbox"});
            let grant = granted(claims.to_string().as_bytes(), "issuer", "here", now);
            prop_assert_eq!(grant.is_ok(), active && expiry > 10 && expiry <= u64::MAX / 1000);
            if let Ok(grant) = grant {
                prop_assert_eq!(grant.scopes, BTreeSet::from(["inbox".to_owned()]));
            }
        }
    }

    #[test]
    fn only_a_live_token_for_this_resource_and_issuer_counts() {
        let now = Timestamp::from_millis(10_000);
        let good = serde_json::json!({"active": true, "iss": "issuer", "aud": ["other", "here"],
            "exp": 11, "scope": "inbox claim", "client_id": "app", "sub": "somebody"});
        let read = |claims: &serde_json::Value| {
            granted(claims.to_string().as_bytes(), "issuer", "here", now)
        };
        let grant = read(&good).unwrap();
        assert_eq!(grant.scopes, ["claim".to_owned(), "inbox".into()].into());
        assert_eq!(grant.client.as_deref(), Some("app"));
        assert_eq!(grant.subject.as_deref(), Some("somebody"));
        for (field, wrong) in [
            ("active", serde_json::json!(false)),
            ("iss", serde_json::json!("another")),
            ("aud", serde_json::json!("elsewhere")),
            ("exp", serde_json::json!(10)),
            ("exp", serde_json::json!(u64::MAX)),
            ("nbf", serde_json::json!(11)),
            ("token_type", serde_json::json!("dpop")),
        ] {
            let mut claims = good.clone();
            claims[field] = wrong;
            assert_eq!(read(&claims), Err(StatusCode::UNAUTHORIZED), "{field}");
        }
        assert_eq!(
            granted(b"<html>", "issuer", "here", now),
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
    }
}
