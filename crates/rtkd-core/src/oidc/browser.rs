//! Native public client (PRD §4.2, §4.8; RFC 8252). The browser carries a
//! short-lived code. Only this process has the PKCE verifier to redeem it.
use super::*;
use axum::{
    Router,
    http::{HeaderMap, StatusCode, Uri, header},
    routing::get,
};
use rtk_crypto::rand_core::RngCore;
use std::time::Duration;

fn random() -> String {
    let mut bytes = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(bytes.as_mut());
    URL.encode(bytes.as_ref())
}

fn callback(uri: &Uri, state: &str, issuer: &str) -> Option<Result<Zeroizing<String>>> {
    let mut matched = false;
    let mut code = None;
    let mut returned_issuer = false;
    for (name, value) in url::form_urlencoded::parse(uri.query()?.as_bytes()) {
        match name.as_ref() {
            "state" if !matched && value == state => matched = true,
            "code" if code.is_none() && !value.is_empty() && value.len() <= 4096 => {
                code = Some(Ok(Zeroizing::new(value.into_owned())))
            }
            "error" if code.is_none() && value == "access_denied" => {
                code = Some(Err(Error::refused(
                    Outcome::NotAdmitted,
                    "sign-in was declined",
                )))
            }
            "state" | "code" | "error" => return None,
            "iss" if !returned_issuer && value == issuer => returned_issuer = true,
            "iss" => return None,
            _ => {}
        }
    }
    if matched { code } else { None }
}

async fn authorize(
    provider: &Provider,
    nonce: &str,
    verifier: &str,
) -> Result<(String, Zeroizing<String>)> {
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let host = listener.local_addr()?.to_string();
    let redirect = format!("http://{host}/oidc");
    let state = random();
    let mut url = url::Url::parse(&provider.authorization_endpoint).map_err(|_| disabled())?;
    url.query_pairs_mut().extend_pairs([
        ("client_id", provider.client_id.as_str()),
        ("redirect_uri", &redirect),
        ("scope", "openid"),
        ("prompt", "login"),
        ("max_age", "0"),
        ("response_type", "code"),
        ("nonce", nonce),
        ("state", &state),
        ("code_challenge_method", "S256"),
        (
            "code_challenge",
            &URL.encode(&rtk_crypto::sha256(verifier.as_bytes())),
        ),
    ]);
    let (send, mut received) = tokio::sync::mpsc::channel(1);
    let issuer = provider.issuer.clone();
    let router = Router::new().route(
        "/oidc",
        get(move |headers: HeaderMap, uri: Uri| {
            let accepted = headers
                .get(header::HOST)
                .is_some_and(|h| h == host.as_str())
                && callback(&uri, &state, &issuer).is_some_and(|code| {
                    let granted = code.is_ok();
                    send.try_send(code).is_ok() && granted
                });
            async move {
                let (status, message) = if accepted {
                    (
                        StatusCode::OK,
                        "Return to the terminal to finish enrollment.",
                    )
                } else {
                    (
                        StatusCode::BAD_REQUEST,
                        "Sign-in was not accepted. Check the terminal or start again.",
                    )
                };
                (
                    status,
                    [
                        (header::CACHE_CONTROL, "no-store"),
                        (header::REFERRER_POLICY, "no-referrer"),
                    ],
                    message,
                )
            }
        }),
    );
    println!(
        "{NOTICE}\nUse your own browser on this computer. Check the organization's sign-in address before continuing. Never forward this URL. If the page does not load, stop with Ctrl-C and try again.\nSign in here: {url}"
    );
    let mut servers = tokio::task::JoinSet::new();
    servers.spawn(async move { axum::serve(listener, router).await });
    let code = tokio::select! {
        _ = servers.join_next() => return Err(unavailable()),
        result = tokio::time::timeout(Duration::from_millis(WINDOW.as_millis()),received.recv()) => result.ok().flatten().ok_or_else(unavailable)?,
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    Ok((redirect, code?))
}

// Internal network exceptions come from the local operator alone, bound to
// exactly one token origin. A signed provider URL cannot enable them.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    origin: String,
    ca: String,
    addresses: Vec<std::net::IpAddr>,
}
pub(super) fn network(
    runtime: &EndpointRuntime,
    destination: &rtk_net::Destination,
) -> Result<rtk_net::Network> {
    let file = runtime.state_directory().join("oidc-route.json");
    let (ca, addresses) = if file.try_exists()? {
        let route: Route = serde_json::from_slice(&std::fs::read(file)?)
            .map_err(|_| Error::malformed("oidc-route.json"))?;
        if destination.origin().as_str() != route.origin {
            return Err(Error::denied(
                "the token endpoint does not match oidc-route.json",
            ));
        }
        (
            BASE64
                .decode(route.ca.as_bytes())
                .map_err(|_| Error::malformed("provider CA"))?,
            route.addresses,
        )
    } else {
        (vec![], vec![])
    };
    crate::endpoint::pinned_network(destination, ca, addresses, None)
}

#[derive(Deserialize)]
struct Tokens<'a> {
    id_token: &'a str,
}

pub(super) async fn authenticate(
    runtime: &EndpointRuntime,
    provider: &Provider,
    key: X25519Public,
    recipient: X25519Public,
) -> Result<String> {
    let destination =
        rtk_net::Destination::parse(&provider.token_endpoint).map_err(|_| disabled())?;
    let network = network(runtime, &destination)?;
    let verifier = Zeroizing::new(random());
    let (redirect, code) = authorize(provider, &nonce(key, recipient), &verifier).await?;
    let form = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "authorization_code"),
            ("client_id", &provider.client_id),
            ("code", &code),
            ("redirect_uri", &redirect),
            ("code_verifier", &verifier),
        ])
        .finish();
    let mut request = rtk_net::HttpRequest::new(
        http::Method::POST,
        destination,
        Zeroizing::new(form.into_bytes()),
    );
    request.headers.insert(
        header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    let limits = rtk_net::Limits {
        response_bytes: 64 * 1024,
        ..Default::default()
    };
    let response = network
        .send(request, limits, rtk_net::SendProgress::default())
        .await
        .map_err(|_| unavailable())?;
    if response.status.is_server_error() {
        return Err(unavailable());
    }
    if response.status != StatusCode::OK {
        return Err(rejected());
    }
    let tokens: Tokens<'_> = serde_json::from_slice(&response.body).map_err(|_| rejected())?;
    if tokens.id_token.len() > 16384 {
        return Err(rejected());
    }
    let sealed = rtk_crypto::hpke_seal(
        &key,
        TOKEN,
        &recipient.to_bytes(),
        tokens.id_token.as_bytes(),
    )
    .map_err(domain)?;
    encode(&sealed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn one_state_and_one_code_only(value in "[A-Za-z0-9._~-]{1,128}") {
            for extra in ["&state=expected", "&code=again", "&iss=other", "&error=denied", "&error=access_denied"] {
                let uri = format!("/oidc?state=expected&code={value}{extra}").parse().unwrap();
                prop_assert!(callback(&uri,"expected","provider").is_none());
            }
            let uri = format!("/oidc?code={value}&state=expected").parse().unwrap();
            let returned = callback(&uri,"expected","provider").unwrap().unwrap();
            prop_assert_eq!(returned.as_str(),value.as_str());
        }
    }
}
