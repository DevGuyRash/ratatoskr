//! A bounded TLS 1.3 / h2 APNs sink. It checks provider authorization, routing headers and
//! the exact content-free payload; every connection and stream is joined on shutdown.
use super::{ServerCert, WAIT};
use bytes::Bytes;
use serde_json::{Value, json};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub struct Observed {
    pub path: String,
    pub body: Value,
    pub status: u16,
}
struct State {
    token: Mutex<String>,
    gone: Mutex<bool>,
    sent: mpsc::Sender<Observed>,
}
pub struct ApnsFake {
    port: u16,
    state: Arc<State>,
    received: mpsc::Receiver<Observed>,
    cancel: CancellationToken,
    task: Option<tokio::task::JoinHandle<()>>,
}
struct Loopback;
impl rtk_net::Dns for Loopback {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<IpAddr>, rtk_net::Error>> + Send + 'a>,
    > {
        Box::pin(async move {
            if host == "localhost" {
                Ok(vec![IpAddr::from([127, 0, 0, 1])])
            } else {
                Err(rtk_net::Error::new(rtk_net::ErrorKind::Dns))
            }
        })
    }
}
async fn exchange(
    request: http::Request<h2::RecvStream>,
    mut response: h2::server::SendResponse<Bytes>,
    state: Arc<State>,
) {
    assert_eq!(request.version(), http::Version::HTTP_2);
    assert_eq!(request.method(), http::Method::POST);
    let path = request.uri().path().to_owned();
    assert!(path.starts_with("/3/device/"));
    for (name, expected) in [
        ("apns-topic", "test.app"),
        ("apns-push-type", "background"),
        ("apns-priority", "5"),
        ("apns-expiration", "0"),
    ] {
        assert_eq!(request.headers().get(name).unwrap(), expected);
    }
    let authorized = request.headers().get("authorization").is_some_and(|h| {
        h.to_str()
            .ok()
            .is_some_and(|h| h == format!("bearer {}", state.token.lock().unwrap()))
    });
    let mut incoming = request.into_body();
    let mut bytes = Vec::new();
    while let Some(chunk) = incoming.data().await {
        let chunk = chunk.unwrap();
        assert!(bytes.len() + chunk.len() <= 4096);
        bytes.extend_from_slice(&chunk);
        incoming
            .flow_control()
            .release_capacity(chunk.len())
            .unwrap();
    }
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    let status = if !authorized {
        403
    } else if *state.gone.lock().unwrap() {
        410
    } else {
        200
    };
    let reply = if status == 200 {
        Vec::new()
    } else {
        json!({"reason": if status==410 {"Unregistered"} else {"InvalidProviderToken"}})
            .to_string()
            .into_bytes()
    };
    let mut stream = response
        .send_response(
            http::Response::builder().status(status).body(()).unwrap(),
            reply.is_empty(),
        )
        .unwrap();
    if !reply.is_empty() {
        stream.send_data(Bytes::from(reply), true).unwrap();
    }
    state
        .sent
        .send(Observed { path, body, status })
        .await
        .unwrap();
}
impl ApnsFake {
    pub async fn start(cert: &ServerCert, token: String) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (sent, received) = mpsc::channel(16);
        let state = Arc::new(State {
            token: Mutex::new(token),
            gone: Mutex::new(false),
            sent,
        });
        let mut tls = cert.server_config();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let served = state.clone();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = stop.cancelled() => break,
                    Some(joined) = connections.join_next() => { joined.unwrap(); }
                    accepted = listener.accept(), if connections.len() < 16 => {
                        let (tcp,_) = accepted.unwrap();
                        let acceptor = acceptor.clone(); let state = served.clone(); let stop = stop.clone();
                        connections.spawn(async move {
                            let tls = tokio::select! { _ = stop.cancelled() => return, tls = acceptor.accept(tcp) => tls.unwrap() };
                            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                            assert_eq!(tls.get_ref().1.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
                            let mut connection = h2::server::handshake(tls).await.unwrap();
                            let mut streams = tokio::task::JoinSet::new();
                            loop {
                                tokio::select! {
                                    _ = stop.cancelled() => break,
                                    Some(joined) = streams.join_next() => { joined.unwrap(); }
                                    request = connection.accept(), if streams.len() < 8 => {
                                        match request { Some(Ok((request,response))) => { streams.spawn(exchange(request,response,state.clone())); }, _ => break }
                                    }
                                }
                            }
                            streams.abort_all(); while streams.join_next().await.is_some() {}
                        });
                    }
                }
            }
            while let Some(joined) = connections.join_next().await {
                joined.unwrap();
            }
        });
        Self {
            port,
            state,
            received,
            cancel,
            task: Some(task),
        }
    }
    pub fn origin(&self) -> String {
        format!("https://localhost:{}", self.port)
    }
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
    pub async fn next(&mut self) -> Observed {
        tokio::time::timeout(WAIT, self.received.recv())
            .await
            .unwrap()
            .unwrap()
    }
    pub fn rotate(&self, token: String) {
        *self.state.token.lock().unwrap() = token;
    }
    pub fn forget(&self) {
        *self.state.gone.lock().unwrap() = true;
    }
    pub async fn stop(mut self) {
        self.cancel.cancel();
        self.task.take().unwrap().await.unwrap();
    }
}
impl Drop for ApnsFake {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}
