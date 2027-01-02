//! A GitHub App as the bridge's account (§17.6, §25 E3). Its credential is the App's private key,
//! which never leaves custody: it signs a short assertion, GitHub answers with an installation
//! access token for the one repository the creator fixed, and that token of an hour is what the
//! API sees (§7.11). An ordinary access token is used as it is.
use super::*;
#[cfg(feature = "adapter-platform-github")]
use rtk_types::DurationMs;

/// Whether a policy clause with these parameters makes a credential the key of a GitHub App. The
/// secret of its webhooks (`verify`) is none.
pub(in crate::adapter) fn is_app_key(
    operation: &str,
    parameters: &BTreeMap<String, rtk_secrets::policy::ParameterRule>,
) -> bool {
    let any = |name: &str, test: fn(&str) -> bool| {
        matches!(
            parameters.get(name),
            Some(rtk_secrets::policy::ParameterRule::Enumeration(values))
                if values.iter().any(|value| test(value))
        )
    };
    operation != "verify"
        && any("platform", |platform| platform == "github")
        && any("account", |account| account.contains('#'))
}

/// The repository and, after a `#`, the client ID or number of the App that acts there.
pub(super) fn account(account: &str) -> Result<(&str, Option<&str>)> {
    let Some((repository, app)) = account.split_once('#') else {
        return Ok((account, None));
    };
    if app.is_empty()
        || !app
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(outside());
    }
    Ok((repository, Some(app)))
}

/// GitHub ends an installation token after an hour.
#[cfg(feature = "adapter-platform-github")]
const TOKEN: DurationMs = DurationMs::from_mins(60);

/// What the bridge does in a repository: comments, on pull requests too, and the files of messages.
#[cfg(feature = "adapter-platform-github")]
const NEEDED: [&str; 3] = ["contents", "issues", "pull_requests"];

/// GitHub's names for what an App may do, each with `read`, `write` or `admin`.
#[cfg(feature = "adapter-platform-github")]
type Permissions = BTreeMap<String, String>;

/// Whether an App with these permissions may be able to create keys, members or other authority
/// that stays when its own key is revoked (§25 F2). Whoever holds its key could ask for all of
/// them. What this build does not know counts.
#[cfg(feature = "adapter-platform-github")]
fn mints_lasting(permissions: &Permissions) -> bool {
    permissions
        .iter()
        .any(|(name, level)| level != "read" && !NEEDED.contains(&name.as_str()))
}

#[cfg(feature = "adapter-platform-github")]
#[derive(Deserialize)]
struct Registration {
    permissions: Permissions,
}
#[cfg(feature = "adapter-platform-github")]
#[derive(Deserialize)]
struct Installation {
    id: u64,
    permissions: Permissions,
}
#[cfg(feature = "adapter-platform-github")]
#[derive(Deserialize)]
struct Granted {
    token: String,
}

#[cfg(feature = "adapter-platform-github")]
impl Custodian {
    /// What authorizes a request when the account is a GitHub App's, and `None` for any other.
    pub(super) async fn github_token(
        &self,
        plan: &PlatformPlan,
        api: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
    ) -> Result<Option<SecretValue>> {
        // A webhook's secret is no App key, and judging a delivery asks GitHub nothing.
        if plan.platform != "github" || !plan.uses_network() {
            return Ok(None);
        }
        let (_, Some(app)) = account(&plan.account)? else {
            return Ok(None);
        };
        let repository = transfer::repo(&plan.account)?;
        let asked = rtk_net::SendProgress::default();
        let minting = asked.clone();
        let exchange = async {
            let assertion = self.app_assertion(app, value).await?;
            let app: Registration = self
                .as_app(api, &assertion, received, "/app", None, Default::default())
                .await?;
            let path = format!("/repos/{repository}/installation");
            let Installation {
                id,
                mut permissions,
            } = self
                .as_app(api, &assertion, received, &path, None, Default::default())
                .await?;
            if self.custody().class != rtk_types::CustodianClass::Sc1
                && (mints_lasting(&app.permissions) || mints_lasting(&permissions))
            {
                return Err(Error::new(Outcome::UnsupportedForRecipient, BEYOND));
            }
            // Whether the repository is still private is read under "metadata". GitHub does not say
            // that a narrowed token keeps it, so it is asked for by name.
            let metadata = permissions.remove_entry("metadata");
            permissions.retain(|name, _| NEEDED.contains(&name.as_str()));
            if permissions.is_empty() {
                return Err(Error::denied(
                    "the GitHub App has no permission for issues in this repository",
                ));
            }
            permissions.extend(metadata);
            let (_, name) = repository.split_once('/').ok_or_else(outside)?;
            let path = format!("/app/installations/{id}/access_tokens");
            let only = serde_json::json!({ "repositories": [name], "permissions": permissions });
            let Granted { token } = self
                .as_app(api, &assertion, received, &path, Some(&only), minting)
                .await?;
            let token = Zeroizing::new(token);
            if token.is_empty() || token.len() > 16 * 1024 {
                return Err(unanswered());
            }
            Ok::<_, Error>((token, TOKEN))
        };
        let Destination::Origin { origin, .. } = api else {
            return Err(outside());
        };
        let kind = minted::Kind {
            issuer: origin.clone(),
            name: "installation-token",
            longest: TOKEN,
            ends_at: Some(api.clone()),
        };
        let token = self.minted(plan, api, value, kind, asked, exchange).await?;
        Ok(Some(SecretValue::new(Zeroizing::new(
            token.as_bytes().to_vec(),
        ))))
    }

    /// The App's own claim to be itself. GitHub accepts at most ten minutes, and advises to begin
    /// one minute in the past because clocks differ.
    async fn app_assertion(&self, app: &str, value: &SecretValue) -> Result<Zeroizing<String>> {
        use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
        let now = self.now().as_millis() / 1000;
        let claims = serde_json::json!({
            "iss": app,
            "iat": now.saturating_sub(60),
            "exp": now.saturating_add(9 * 60),
        });
        let pem = Zeroizing::new(value.expose().to_vec());
        self.compute(move || {
            let key = Zeroizing::new(PrivateKeyDer::from_pem_slice(&pem).map_err(|_| {
                Error::denied("a GitHub App's credential is the private key file GitHub gave it")
            })?);
            crate::adapter::rs256_jwt(
                &key,
                &serde_json::json!({"alg": "RS256", "typ": "JWT"}),
                &claims,
            )
        })
        .await?
    }

    /// Read `path` as the App, or post `body` there. Whatever goes wrong, nothing reached the
    /// conversation.
    async fn as_app<T: serde::de::DeserializeOwned>(
        &self,
        api: &Destination,
        assertion: &str,
        received: &crate::usepath::Received,
        path: &str,
        body: Option<&serde_json::Value>,
        progress: rtk_net::SendProgress,
    ) -> Result<T> {
        let (method, body) = match body {
            Some(body) => (http::Method::POST, transfer::json_bytes(body)?),
            None => (http::Method::GET, Vec::new()),
        };
        let response = self
            .github_api(api, assertion, method, path, body, progress)
            .await?;
        received.keep_reply(&response.headers, &response.body);
        let status = response.status.as_u16();
        if response.status.is_client_error()
            && status != 429
            && !transfer::github_rate_limited(status, &response.headers)
        {
            return Err(Error::denied(
                "GitHub refused the App: its key, its ID, or its installation on the repository",
            ));
        }
        if !response.status.is_success() {
            return Err(unanswered());
        }
        serde_json::from_slice(&response.body).map_err(|_| unanswered())
    }

    /// An installation token ends itself: `DELETE /installation/token` answers 204.
    pub(super) async fn end_token(&self, api: &Destination, token: &str) -> Result<()> {
        let response = self
            .github_api(
                api,
                token,
                http::Method::DELETE,
                "/installation/token",
                Vec::new(),
                Default::default(),
            )
            .await?;
        if response.status == http::StatusCode::NO_CONTENT {
            Ok(())
        } else {
            Err(unanswered())
        }
    }

    async fn github_api(
        &self,
        api: &Destination,
        credential: &str,
        method: http::Method,
        path: &str,
        body: Vec<u8>,
        progress: rtk_net::SendProgress,
    ) -> Result<rtk_net::HttpResponse> {
        let Destination::Origin {
            origin,
            identity_pin,
        } = api
        else {
            return Err(outside());
        };
        let destination =
            rtk_net::Destination::parse(&format!("{}{path}", origin.trim_end_matches('/')))?;
        if destination.protocol() != rtk_net::Protocol::Https {
            return Err(outside());
        }
        let mut request = rtk_net::HttpRequest::new(method, destination, Zeroizing::new(body));
        let mut bearer =
            http::HeaderValue::from_str(&Zeroizing::new(format!("Bearer {credential}")))
                .map_err(|_| outside())?;
        bearer.set_sensitive(true);
        request.headers.insert(http::header::AUTHORIZATION, bearer);
        request.headers.insert(
            http::header::ACCEPT,
            http::HeaderValue::from_static("application/vnd.github+json"),
        );
        request.headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
        self.network(Some(*identity_pin))
            .ok_or(Error::from(Outcome::CapabilityAbsent))?
            .send(request, rtk_net::Limits::default(), progress)
            .await
            .map_err(|e| Error::new(rtk_types::HasOutcome::outcome(&e), crate::net::NOT_SENT))
    }
}

#[cfg(feature = "adapter-platform-github")]
const BEYOND: &str = "the GitHub App may do more than write issues, pull requests and contents: \
     its key needs a custodian on another machine";

#[cfg(feature = "adapter-platform-github")]
fn unanswered() -> Error {
    Error::new(Outcome::TargetUnavailable, crate::net::NOT_SENT)
}
