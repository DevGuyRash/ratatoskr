//! A minimal HTTPS/1.1 client for exercising the fakes (pins the test CA, TLS 1.3 only).

#![allow(dead_code)] // each test binary uses part of this module

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, Uri};
use hyper_util::rt::TokioIo;
use rtk_testkit::TestCa;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub struct Response {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
    /// Time from sending the request to receiving the response head.
    pub head_after: Duration,
    /// Time from sending the request to receiving the whole body.
    pub body_after: Duration,
}

impl Response {
    pub fn text(&self) -> &str {
        std::str::from_utf8(&self.body).expect("UTF-8 body")
    }
}

pub async fn get(ca: &TestCa, url: &str) -> Response {
    request(ca, "GET", url, &[], b"").await
}

pub async fn post(ca: &TestCa, url: &str, headers: &[(&str, &str)], body: &[u8]) -> Response {
    request(ca, "POST", url, headers, body).await
}

pub async fn request(
    ca: &TestCa,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Response {
    try_request(ca, method, url, headers, body)
        .await
        .expect("response")
}

/// Like [`request`], but returns the error when the server closes the connection without
/// answering (or the response body breaks off).
pub async fn try_request(
    ca: &TestCa,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<Response, String> {
    let uri: Uri = url.parse().expect("valid URL");
    let host = uri.host().expect("URL host").to_owned();
    let port = uri.port_u16().expect("URL port");
    let tcp = TcpStream::connect((host.as_str(), port))
        .await
        .expect("TCP connect");
    let tls = TlsConnector::from(Arc::new(ca.client_config()))
        .connect(
            ServerName::try_from(host.clone()).expect("server name"),
            tcp,
        )
        .await
        .expect("TLS handshake");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("HTTP handshake");
    tokio::spawn(connection);

    let mut builder = Request::builder()
        .method(method)
        .uri(uri.path_and_query().expect("path").as_str())
        .header("host", format!("{host}:{port}"));
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let started = Instant::now();
    let response = sender
        .send_request(builder.body(Body::from(body.to_vec())).expect("request"))
        .await
        .map_err(|e| e.to_string())?;
    let head_after = started.elapsed();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(Body::new(response.into_body()), usize::MAX)
        .await
        .map_err(|e| e.to_string())?;
    Ok(Response {
        status,
        headers,
        body,
        head_after,
        body_after: started.elapsed(),
    })
}
