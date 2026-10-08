//! A conforming FCM fake (architecture §10): an HTTPS server on loopback serving the OAuth token
//! endpoint for service accounts (RFC 7523 JWT bearer grants, RS256-checked against the
//! account's key, claims checked as Google does) and the FCM HTTP v1 send endpoint (only for
//! tokens it issued; `UNREGISTERED` for a registration it was told is gone), recording every
//! message it accepts.

use std::collections::HashSet;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use rustls::SignatureScheme;
use serde_json::{Value, json};

use super::{ServerCert, now};

/// The fake's service account identity.
const PROJECT: &str = "ratatoskr-test";
const CLIENT_EMAIL: &str = "broker@ratatoskr-test.iam.gserviceaccount.com";
const KEY_ID: &str = "key-1";

struct State {
    origin: String,
    public_key: Vec<u8>,
    issued: Mutex<HashSet<String>>,
    token_requests: AtomicUsize,
    messages: Mutex<Vec<Value>>,
    gone: Mutex<HashSet<String>>,
}

pub struct FcmFake {
    pub port: u16,
    state: Arc<State>,
    key_pem: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FcmFake {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Resolves `localhost` to the loopback address only.
struct Loopback;

impl rtk_net::Dns for Loopback {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, rtk_net::Error>> + Send + 'a>> {
        Box::pin(async move {
            if host == "localhost" {
                Ok(vec![IpAddr::from([127, 0, 0, 1])])
            } else {
                Err(rtk_net::Error::new(rtk_net::ErrorKind::Dns))
            }
        })
    }
}

fn reply(status: u16, body: Value) -> http::Response<Full<Bytes>> {
    let mut response = http::Response::new(Full::new(Bytes::from(body.to_string())));
    *response.status_mut() = http::StatusCode::from_u16(status).unwrap();
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    response
}

fn url_decode(text: &str) -> String {
    text.replace("%3A", ":").replace("%3a", ":")
}

impl State {
    /// A JWT bearer grant: the assertion is RS256 under the account's key, from the account, for
    /// this token endpoint, for the FCM scope, issued now and for at most an hour.
    fn grant(&self, form: &str) -> Option<String> {
        let mut grant_type = None;
        let mut assertion = None;
        for pair in form.split('&') {
            match pair.split_once('=')? {
                ("grant_type", value) => grant_type = Some(url_decode(value)),
                ("assertion", value) => assertion = Some(value.to_owned()),
                _ => {}
            }
        }
        if grant_type.as_deref() != Some("urn:ietf:params:oauth:grant-type:jwt-bearer") {
            return None;
        }
        let assertion = assertion?;
        let mut parts = assertion.split('.');
        let (header, claims, signature) = (parts.next()?, parts.next()?, parts.next()?);
        let decode = |part: &str| data_encoding::BASE64URL_NOPAD.decode(part.as_bytes()).ok();
        let header: Value = serde_json::from_slice(&decode(header)?).ok()?;
        let claims_value: Value = serde_json::from_slice(&decode(claims)?).ok()?;
        let signature = decode(signature)?;
        let verifier = rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .mapping
            .iter()
            .find(|(scheme, _)| *scheme == SignatureScheme::RSA_PKCS1_SHA256)?
            .1[0];
        let signed = format!("{}.{}", assertion.split('.').next()?, claims);
        verifier
            .verify_signature(&self.public_key, signed.as_bytes(), &signature)
            .ok()?;
        let issued = claims_value["iat"].as_u64()?;
        let expires = claims_value["exp"].as_u64()?;
        let current = now().as_millis() / 1_000;
        let valid = header["alg"] == "RS256"
            && header["kid"] == KEY_ID
            && claims_value["iss"] == CLIENT_EMAIL
            && claims_value["aud"] == format!("{}/token", self.origin)
            && claims_value["scope"] == "https://www.googleapis.com/auth/firebase.messaging"
            && issued.abs_diff(current) < 300
            && expires > issued
            && expires - issued <= 3_600;
        if !valid {
            return None;
        }
        let token = format!(
            "fake-access-{}",
            data_encoding::HEXLOWER.encode(&super::random16())
        );
        self.issued.lock().unwrap().insert(token.clone());
        Some(token)
    }

    fn handle(
        &self,
        path: &str,
        authorization: Option<&str>,
        body: &[u8],
    ) -> http::Response<Full<Bytes>> {
        if path == "/token" {
            self.token_requests.fetch_add(1, Ordering::SeqCst);
            return match self.grant(std::str::from_utf8(body).unwrap_or("")) {
                Some(token) => reply(
                    200,
                    json!({ "access_token": token, "expires_in": 3_599, "token_type": "Bearer" }),
                ),
                None => reply(400, json!({ "error": "invalid_grant" })),
            };
        }
        if path != format!("/v1/projects/{PROJECT}/messages:send") {
            return reply(
                404,
                json!({ "error": { "code": 404, "status": "NOT_FOUND" } }),
            );
        }
        let authorized = authorization
            .and_then(|value| value.strip_prefix("Bearer "))
            .is_some_and(|token| self.issued.lock().unwrap().contains(token));
        if !authorized {
            return reply(
                401,
                json!({ "error": { "code": 401, "status": "UNAUTHENTICATED" } }),
            );
        }
        let Ok(message) = serde_json::from_slice::<Value>(body) else {
            return reply(
                400,
                json!({ "error": { "code": 400, "status": "INVALID_ARGUMENT" } }),
            );
        };
        let registration = message["message"]["token"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        if self.gone.lock().unwrap().contains(&registration) {
            return reply(
                404,
                json!({ "error": { "code": 404, "status": "NOT_FOUND", "details": [
                    { "@type": "type.googleapis.com/google.firebase.fcm.v1.FcmError",
                      "errorCode": "UNREGISTERED" }
                ] } }),
            );
        }
        let mut messages = self.messages.lock().unwrap();
        messages.push(message);
        reply(
            200,
            json!({ "name": format!("projects/{PROJECT}/messages/{}", messages.len()) }),
        )
    }
}

impl FcmFake {
    /// Serve on a loopback port with `cert` (issued for `localhost`).
    pub async fn start(cert: &ServerCert) -> Self {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(State {
            origin: format!("https://localhost:{port}"),
            public_key: key.public_key_raw().to_vec(),
            issued: Mutex::new(HashSet::new()),
            token_requests: AtomicUsize::new(0),
            messages: Mutex::new(Vec::new()),
            gone: Mutex::new(HashSet::new()),
        });
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cert.server_config()));
        let served = state.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let state = served.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let service = hyper::service::service_fn(
                        move |request: http::Request<hyper::body::Incoming>| {
                            let state = state.clone();
                            async move {
                                let path = request.uri().path().to_owned();
                                let authorization = request
                                    .headers()
                                    .get(http::header::AUTHORIZATION)
                                    .and_then(|value| value.to_str().ok())
                                    .map(str::to_owned);
                                let body = request
                                    .into_body()
                                    .collect()
                                    .await
                                    .map(|collected| collected.to_bytes())
                                    .unwrap_or_default();
                                Ok::<_, Infallible>(state.handle(
                                    &path,
                                    authorization.as_deref(),
                                    &body,
                                ))
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                        .await;
                });
            }
        });
        Self {
            port,
            state,
            key_pem: key.serialize_pem(),
            task,
        }
    }

    /// Its origin.
    pub fn origin(&self) -> String {
        self.state.origin.clone()
    }

    /// The service account key the broker is given, naming this fake's token endpoint.
    pub fn service_account(&self) -> Vec<u8> {
        json!({
            "type": "service_account",
            "project_id": PROJECT,
            "private_key_id": KEY_ID,
            "private_key": self.key_pem,
            "client_email": CLIENT_EMAIL,
            "token_uri": format!("{}/token", self.state.origin),
        })
        .to_string()
        .into_bytes()
    }

    /// A network that reaches this fake (and nothing else) and trusts `root`.
    pub fn network(&self, root: rustls::pki_types::CertificateDer<'static>) -> rtk_net::Network {
        let destination = rtk_net::Destination::parse(&self.origin()).unwrap();
        let mut policy = rtk_net::NetworkPolicy::default();
        policy
            .allowed_ports
            .insert((rtk_net::Protocol::Https, self.port));
        policy
            .internal_destinations
            .push(rtk_net::InternalDestination {
                origin: destination.origin().clone(),
                addresses: [IpAddr::from([127, 0, 0, 1])].into(),
            });
        let tls = rtk_net::tls::ClientTls::new(
            rtk_net::tls::TrustRoots::Private(vec![root]),
            None,
            None,
            Arc::new(rtk_env::SystemClock),
        )
        .unwrap();
        rtk_net::Network::new(policy, Arc::new(Loopback), tls)
    }

    /// Every message accepted so far.
    pub fn messages(&self) -> Vec<Value> {
        self.state.messages.lock().unwrap().clone()
    }

    /// How many token grants were asked for.
    pub fn token_requests(&self) -> usize {
        self.state.token_requests.load(Ordering::SeqCst)
    }

    /// From now on, `registration` is unregistered.
    pub fn forget(&self, registration: &str) {
        self.state
            .gone
            .lock()
            .unwrap()
            .insert(registration.to_owned());
    }

    /// The address it serves on.
    pub fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }
}
