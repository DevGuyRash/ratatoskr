//! PRD §4.9/§5 test CA: adopted ACME requests, actual HTTP-01 probes and signed CSRs.
#![allow(dead_code)]
use super::common::*;
use std::sync::Arc;
use std::{
    net::SocketAddr,
    sync::{
        Mutex,
        atomic::{AtomicU8, AtomicUsize, Ordering},
    },
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

pub const FAIL: u8 = 0;
pub const ISSUE: u8 = 1;
pub const HOLD: u8 = 2;
pub const WRONG_NAME: u8 = 3;
pub const SHORT_LIVED: u8 = 4;

pub struct AcmeCa {
    pub directory: String,
    pub mode: Arc<AtomicU8>,
    pub orders: Arc<AtomicUsize>,
    pub issued: Arc<Mutex<Vec<u8>>>,
    pub events: tokio::sync::mpsc::Receiver<&'static str>,
    /// Each connection and request, and how long after the start it came by the machine's clock.
    asked: Arc<Mutex<Vec<(std::time::Duration, String)>>>,
    stop: CancellationToken,
    task: Option<tokio::task::JoinHandle<()>>,
}
impl AcmeCa {
    pub async fn start(ca: &Ca, challenge_address: SocketAddr, mode: u8) -> Self {
        let listener = listener().await;
        let origin = format!("https://{}", listener.local_addr().unwrap());
        let directory = format!("{origin}/directory");
        let mode = Arc::new(AtomicU8::new(mode));
        let orders = Arc::new(AtomicUsize::new(0));
        let issued = Arc::new(Mutex::new(Vec::new()));
        let stop = CancellationToken::new();
        let (tx, events) = tokio::sync::mpsc::channel(32);
        let asked = Arc::new(Mutex::new(Vec::new()));
        let task = {
            let mode = mode.clone();
            let orders = orders.clone();
            let issued = issued.clone();
            let log = asked.clone();
            let begun = std::time::Instant::now();
            let stopped = stop.clone();
            let acceptor = tokio_rustls::TlsAcceptor::from(ca.server());
            let issuer = ca.issuer.clone();
            let clock = ca.clock.clone();
            tokio::spawn(async move {
                let mut ready = false;
                let mut pem = String::new();
                let mut identifiers = std::collections::BTreeSet::new();
                loop {
                    let socket = tokio::select! { () = stopped.cancelled() => break, value = listener.accept() => value.unwrap().0 };
                    let note =
                        |what: &str| log.lock().unwrap().push((begun.elapsed(), what.to_owned()));
                    note("connection");
                    let operation = async {
                        let Ok(mut tls) = acceptor.accept(socket).await else {
                            return;
                        };
                        let Ok((headers, body)) = try_read_http(&mut tls).await else {
                            return;
                        };
                        let path = headers.split_whitespace().nth(1).unwrap();
                        note(path);
                        let mut status = 200;
                        let mut location = None;
                        let value = match path {
                            "/directory" => {
                                serde_json::json!({"newNonce":format!("{origin}/nonce"),"newAccount":format!("{origin}/account"),"newOrder":format!("{origin}/new-order")})
                            }
                            "/nonce" => serde_json::json!({}),
                            "/account" => {
                                status = 201;
                                location = Some(format!("{origin}/account/1"));
                                serde_json::json!({"status":"valid"})
                            }
                            "/new-order" | "/order" | "/finalize" => {
                                let payload = || {
                                    let jws: serde_json::Value =
                                        serde_json::from_slice(&body).unwrap();
                                    let bytes = data_encoding::BASE64URL_NOPAD
                                        .decode(jws["payload"].as_str().unwrap().as_bytes())
                                        .unwrap();
                                    serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
                                };
                                if path == "/new-order" {
                                    orders.fetch_add(1, Ordering::SeqCst);
                                    if mode.load(Ordering::SeqCst) == FAIL {
                                        let _ = tx.send("failed").await;
                                        let _ = try_write_http(&mut tls, 503, &[("content-type","application/problem+json"),("replay-nonce","nonce")], br#"{"type":"urn:ietf:params:acme:error:serverInternal","detail":"CA unavailable"}"#).await;
                                        return;
                                    }
                                    ready = false;
                                    pem.clear();
                                    identifiers = payload()["identifiers"]
                                        .as_array()
                                        .unwrap()
                                        .iter()
                                        .map(|id| id["value"].as_str().unwrap().to_owned())
                                        .collect();
                                    status = 201;
                                    location = Some(format!("{origin}/order"));
                                }
                                if path == "/finalize" {
                                    let payload = payload();
                                    let csr = data_encoding::BASE64URL_NOPAD
                                        .decode(payload["csr"].as_str().unwrap().as_bytes())
                                        .unwrap();
                                    let mut csr = rcgen::CertificateSigningRequestParams::from_der(
                                        &csr.into(),
                                    )
                                    .unwrap();
                                    let mut requested: std::collections::BTreeSet<_> = csr
                                        .params
                                        .subject_alt_names
                                        .iter()
                                        .map(|name| match name {
                                            rcgen::SanType::DnsName(name) => {
                                                name.as_str().to_owned()
                                            }
                                            _ => panic!(
                                                "HTTP-01 owner requested a non-DNS identifier"
                                            ),
                                        })
                                        .collect();
                                    if let Some(name) = csr
                                        .params
                                        .distinguished_name
                                        .get(&rcgen::DnType::CommonName)
                                    {
                                        let rcgen::DnValue::Utf8String(name) = name else {
                                            panic!("unexpected CN encoding")
                                        };
                                        requested.insert(name.clone());
                                    }
                                    if requested != identifiers {
                                        let _ = try_write_http(&mut tls, 403, &[("content-type", "application/problem+json"), ("replay-nonce", "nonce")], br#"{"type":"urn:ietf:params:acme:error:unauthorized","detail":"CSR identifiers differ from order"}"#).await;
                                        return;
                                    }
                                    let at = rcgen::date_time_ymd(1970, 1, 1)
                                        + std::time::Duration::from_millis(
                                            rtk_env::Clock::now(clock.as_ref()).as_millis(),
                                        );
                                    csr.params.not_before = at - std::time::Duration::from_secs(60);
                                    let lifetime = if mode.load(Ordering::SeqCst) == SHORT_LIVED {
                                        90 * 60
                                    } else {
                                        365 * 86_400
                                    };
                                    csr.params.not_after =
                                        at + std::time::Duration::from_secs(lifetime);
                                    if mode.load(Ordering::SeqCst) == WRONG_NAME {
                                        csr.params.subject_alt_names =
                                            vec![rcgen::SanType::DnsName(
                                                "wrong.invalid".try_into().unwrap(),
                                            )];
                                    }
                                    let cert = csr.signed_by(&issuer).unwrap();
                                    pem = cert.pem();
                                    *issued.lock().unwrap() = cert.der().to_vec();
                                    let _ = tx.send("issued").await;
                                }
                                let phase = if !pem.is_empty() {
                                    "valid"
                                } else if ready && mode.load(Ordering::SeqCst) != HOLD {
                                    "ready"
                                } else {
                                    "pending"
                                };
                                serde_json::json!({"status":phase,"authorizations":[format!("{origin}/authz")],"finalize":format!("{origin}/finalize"),"certificate":format!("{origin}/certificate")})
                            }
                            "/authz" => {
                                serde_json::json!({"identifier":{"type":"dns","value":"sink.test"},"status":"pending","challenges":[{"type":"http-01","url":format!("{origin}/challenge"),"token":"probe-token","status":"pending"}]})
                            }
                            "/challenge" => {
                                let mut probe = tokio::net::TcpStream::connect(challenge_address)
                                    .await
                                    .unwrap();
                                probe.write_all(b"GET /.well-known/acme-challenge/probe-token HTTP/1.1\r\nHost: sink.test\r\nConnection: close\r\n\r\n").await.unwrap();
                                let mut response = Vec::new();
                                probe.read_to_end(&mut response).await.unwrap();
                                let response = String::from_utf8(response).unwrap();
                                assert!(response.starts_with("HTTP/1.1 200"));
                                assert!(
                                    response
                                        .split("\r\n\r\n")
                                        .nth(1)
                                        .unwrap()
                                        .starts_with("probe-token.")
                                );
                                ready = true;
                                let _ = tx.send("challenged").await;
                                serde_json::json!({"type":"http-01","url":format!("{origin}/challenge"),"token":"probe-token","status":"valid"})
                            }
                            "/certificate" => {
                                let _ = try_write_http(
                                    &mut tls,
                                    200,
                                    &[("replay-nonce", "nonce")],
                                    pem.as_bytes(),
                                )
                                .await;
                                return;
                            }
                            _ => panic!("unexpected ACME resource"),
                        };
                        let body = if path == "/nonce" {
                            Vec::new()
                        } else {
                            serde_json::to_vec(&value).unwrap()
                        };
                        let mut headers = vec![
                            ("replay-nonce", "nonce"),
                            ("content-type", "application/json"),
                        ];
                        if let Some(location) = &location {
                            headers.push(("location", location));
                        }
                        let _ = try_write_http(&mut tls, status, &headers, &body).await;
                    };
                    tokio::select! { () = stopped.cancelled() => break, () = operation => {} }
                }
            })
        };
        Self {
            directory,
            mode,
            orders,
            issued,
            events,
            asked,
            stop,
            task: Some(task),
        }
    }
    pub async fn event(&mut self, expected: &str) {
        let event = tokio::time::timeout(std::time::Duration::from_secs(90), async {
            loop {
                if self.events.recv().await.expect("CA remains running") == expected {
                    break;
                }
            }
        });
        if event.await.is_err() {
            let asked = self.asked.lock().unwrap();
            let last = &asked[asked.len().saturating_sub(20)..];
            panic!("ACME event deadline: no {expected:?}, the CA was last asked {last:?}");
        }
    }
    pub async fn shutdown(mut self) {
        self.stop.cancel();
        self.task.take().unwrap().await.unwrap();
    }
}
impl Drop for AcmeCa {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub fn config(
    ca: &AcmeCa,
    state: &std::path::Path,
    challenge_address: SocketAddr,
    pki: &Ca,
) -> rtk_net::renewal::AcmeConfig {
    let ca_path = state.join("acme-root.pem");
    std::fs::write(&ca_path, pki.issuer.pem()).unwrap();
    rtk_net::renewal::AcmeConfig {
        directory: ca.directory.clone(),
        domains: vec!["sink.test".into()],
        contacts: Vec::new(),
        accept_terms: true,
        state_dir: state.join("renewal"),
        http_listen: challenge_address,
        ca_file: Some(ca_path),
        internal_addresses: vec!["127.0.0.1".parse().unwrap()],
    }
}
