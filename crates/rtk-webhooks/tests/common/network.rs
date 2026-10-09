use rtk_env::ManualClock;
use rtk_net::{
    Destination, HttpRequest, InternalDestination, Limits, Network, NetworkPolicy, SendProgress,
    tls::{ClientTls, TrustRoots},
};
use rtk_testkit::{TestCa, WebhookSink};
use std::{
    collections::BTreeMap,
    future::{Future, poll_fn},
    sync::{Arc, Mutex},
    task::Poll,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

pub fn network(ca: &TestCa, urls: &[&str], clock: Arc<ManualClock>) -> Network {
    let mut policy = NetworkPolicy::default();
    for url in urls {
        let d = Destination::parse(url).unwrap();
        policy.allowed_ports.insert((d.protocol(), d.port()));
        policy.internal_destinations.push(InternalDestination {
            origin: d.origin().clone(),
            addresses: ["127.0.0.1".parse().unwrap()].into(),
        });
    }
    Network::new(
        policy,
        Arc::new(NeverDns),
        ClientTls::new(TrustRoots::Private(vec![ca.cert_der()]), None, None, clock).unwrap(),
    )
}
struct NeverDns;
impl rtk_net::Dns for NeverDns {
    fn resolve<'a>(
        &'a self,
        _: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn Future<Output = std::result::Result<Vec<std::net::IpAddr>, rtk_net::Error>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async { Err(rtk_net::Error::new(rtk_net::ErrorKind::Dns)) })
    }
}
/// Real TLS origin frontend, with a challenge path and an rtk-testkit webhook sink behind it.
/// Forwarding also uses rtk-net, and no redirects or certificate bypasses are involved.
pub struct Origin {
    pub url: String,
    pub sink: WebhookSink,
    pub tokens: Arc<Mutex<BTreeMap<String, String>>>,
    pub lookup: Arc<Mutex<Option<serde_json::Value>>>,
    pub stall_tls: Arc<std::sync::atomic::AtomicBool>,
    pub tls_stalled: Arc<tokio::sync::Notify>,
    pub hold_response_body: Arc<std::sync::atomic::AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Origin {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Origin {
    pub async fn start(ca: &TestCa, clock: Arc<ManualClock>) -> Self {
        let sink = WebhookSink::start(ca).await;
        let destination = Destination::parse(&sink.url()).unwrap();
        let client = network(ca, &[&sink.url()], clock);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "https://127.0.0.1:{}/hook",
            listener.local_addr().unwrap().port()
        );
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(ca.issue_localhost().server_config()));
        let tokens = Arc::new(Mutex::new(BTreeMap::<String, String>::new()));
        let lookup = Arc::new(Mutex::new(None::<serde_json::Value>));
        let t = tokens.clone();
        let l = lookup.clone();
        let stall_tls = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stall = stall_tls.clone();
        let tls_stalled = Arc::new(tokio::sync::Notify::new());
        let stalled = tls_stalled.clone();
        let hold_response_body = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hold_body = hold_response_body.clone();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { break; };
                        let tls = tls.clone(); let client = client.clone(); let destination = destination.clone(); let tokens = t.clone(); let lookup = l.clone(); let stall = stall.clone(); let stalled = stalled.clone(); let hold_body = hold_body.clone();
                        connections.spawn(async move {
                            if stall.load(std::sync::atomic::Ordering::SeqCst) { stalled.notify_one(); let _tcp = tcp; std::future::pending::<()>().await; return; }
                            let Ok(mut stream) = tls.accept(tcp).await else { return; };
                            let mut bytes = Vec::new();
                            let head = loop {
                                if let Some(index) = bytes.windows(4).position(|w| w == b"\r\n\r\n") { break index + 4; }
                                let mut b = [0; 4096];
                                let Ok(n) = stream.read(&mut b).await else { return; };
                                if n == 0 || bytes.len() > 2 * 1024 * 1024 { return; }
                                bytes.extend_from_slice(&b[..n]);
                            };
                            let header = String::from_utf8_lossy(&bytes[..head]);
                            let mut lines = header.split("\r\n");
                            let path = lines.next().unwrap().split_whitespace().nth(1).unwrap().to_owned();
                            let mut headers = http::HeaderMap::new();
                            let mut size = 0;
                            for line in lines {
                                if let Some((name, value)) = line.split_once(':') {
                                    if name.eq_ignore_ascii_case("content-length") { size = value.trim().parse::<usize>().unwrap(); }
                                    if name.to_ascii_lowercase().starts_with("webhook-") || (name.eq_ignore_ascii_case("content-type") || name.eq_ignore_ascii_case("ratatoskr-request-proof")) { headers.insert(http::header::HeaderName::from_bytes(name.as_bytes()).unwrap(), value.trim().parse().unwrap()); }
                                }
                            }
                            if size > 2 * 1024 * 1024 { return; }
                            while bytes.len() < head + size {
                                let mut b = [0; 8192]; let Ok(n) = stream.read(&mut b).await else { return; }; if n == 0 { return; } bytes.extend_from_slice(&b[..n]);
                            }
                            let (status, body) = if path.starts_with("/.well-known/") {
                                match tokens.lock().unwrap().get(&path).cloned() { Some(token) => (200, token.into_bytes()), None => (404, vec![]) }
                            } else if path.starts_with("/lookup") {
                                (200, serde_json::to_vec(&*lookup.lock().unwrap()).unwrap())
                            } else {
                                let mut request = HttpRequest::new(http::Method::POST, destination, Zeroizing::new(bytes[head..head+size].to_vec())); request.headers = headers;
                                // The forwarding fixture must outlive the dispatcher's 20s
                                // budget; otherwise its own 503 would mask a broken deadline.
                                let limits = Limits { absolute: rtk_types::DurationMs::from_secs(120), ..Limits::webhook() };
                                let progress = SendProgress::default(); let send = client.send(request, limits, progress.clone()); tokio::pin!(send);
                                let status = poll_fn(|cx| {
                                    let polled = send.as_mut().poll(cx);
                                    if let Some(status) = progress.response_status() { return Poll::Ready(status); }
                                    match polled { Poll::Ready(Ok(r)) => Poll::Ready(r.status.as_u16()), Poll::Ready(Err(_)) => Poll::Ready(503), Poll::Pending => Poll::Pending }
                                }).await;
                                (status, vec![])
                            };
                            // Hold the dispatcher-facing body, not merely the upstream sink's
                            // body (the proxy only forwards the upstream status).
                            if hold_body.load(std::sync::atomic::Ordering::SeqCst) {
                                let header = format!("HTTP/1.1 {status} Result\r\nContent-Length: 1\r\nConnection: close\r\n\r\n");
                                stream.write_all(header.as_bytes()).await.unwrap();
                                stream.flush().await.unwrap();
                                std::future::pending::<()>().await;
                            }
                            let header = format!("HTTP/1.1 {status} Result\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                            let _ = stream.write_all(header.as_bytes()).await; let _ = stream.write_all(&body).await; let _ = stream.shutdown().await;
                        });
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Self {
            url,
            sink,
            tokens,
            lookup,
            stall_tls,
            tls_stalled,
            hold_response_body,
            task,
        }
    }
    pub fn install(&self, challenge: &rtk_webhooks::registration::Challenge) {
        let uri: http::Uri = challenge.url().parse().unwrap();
        self.tokens
            .lock()
            .unwrap()
            .insert(uri.path().to_owned(), challenge.token().to_owned());
    }
}
