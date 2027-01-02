//! A conforming HTTPS platform fake and the credential-free transport that reaches it. The
//! transport asserts the protocol obligation under test: a durable disclosure intent exists
//! before any byte of a content-bearing or notice request leaves.
#![allow(dead_code)]
use super::sdk;
use rtk_bridges::{
    outbound::{Delivery, PlatformRequest, PlatformTransport},
    registration::Registration,
};
use rtk_testkit::TestCa;
use rtk_types::SecretHandleId;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Debug)]
pub struct Seen {
    pub path: String,
    pub body: Vec<u8>,
}
pub type Reply = Arc<dyn Fn(&Seen, usize) -> (u16, Vec<u8>) + Send + Sync>;

pub struct HttpsFake {
    pub port: u16,
    pub seen: Arc<std::sync::Mutex<Vec<Seen>>>,
    task: tokio::task::JoinHandle<()>,
    lose_reply: Arc<std::sync::atomic::AtomicBool>,
}
impl Drop for HttpsFake {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl HttpsFake {
    /// Answers every request with a success carrying a fresh post id in each shape the
    /// platforms use: Slack's `ts`, a forge or chat `id`, an SMS provider's `sid` or `data.id`.
    pub async fn start(ca: &TestCa) -> Self {
        Self::with(
            ca,
            Arc::new(|_, n| {
                (
                    200,
                    format!(
                        r#"{{"ok":true,"ts":"post-{n}","id":{n},"sid":"post-{n}","data":{{"id":"post-{n}"}}}}"#
                    )
                    .into_bytes(),
                )
            }),
        )
        .await
    }
    pub async fn with(ca: &TestCa, reply: Reply) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let tls = Arc::new(ca.issue_localhost().server_config());
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let lose_reply = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let lose = lose_reply.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let Ok(tls) = tokio_rustls::TlsAcceptor::from(tls.clone())
                    .accept(tcp)
                    .await
                else {
                    continue;
                };
                let log = log.clone();
                let lose_reply = lose.clone();
                let reply = reply.clone();
                tokio::spawn(async move {
                    let mut stream = tokio::io::BufReader::new(tls);
                    let mut first = String::new();
                    if stream.read_line(&mut first).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let path = first.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    let mut length = 0;
                    for _ in 0..64 {
                        let mut line = String::new();
                        stream.read_line(&mut line).await.unwrap();
                        if line == "\r\n" {
                            break;
                        }
                        if let Some((name, value)) = line.split_once(':')
                            && name.eq_ignore_ascii_case("content-length")
                        {
                            length = value.trim().parse().unwrap();
                        }
                    }
                    let mut body = vec![0; length];
                    stream.read_exact(&mut body).await.unwrap();
                    let seen = Seen { path, body };
                    let n = {
                        let mut log = log.lock().unwrap();
                        log.push(seen.clone());
                        log.len()
                    };
                    let (status, response) = reply(&seen, n);
                    if lose_reply.swap(false, std::sync::atomic::Ordering::SeqCst) {
                        return;
                    }
                    let headers = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        response.len()
                    );
                    let _ = stream.get_mut().write_all(headers.as_bytes()).await;
                    let _ = stream.get_mut().write_all(&response).await;
                    let _ = stream.get_mut().shutdown().await;
                });
            }
        });
        Self {
            port,
            seen,
            task,
            lose_reply,
        }
    }
    /// Accept the next post and close the connection before returning its status.
    pub fn lose_next_reply(&self) {
        self.lose_reply
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    pub fn origin(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }
    pub fn bodies(&self) -> Vec<Vec<u8>> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|seen| seen.body.clone())
            .collect()
    }
    pub fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

/// Reaches an `HttpsFake` over rtk-net. The platform grammar is Slack's; the credential is
/// never present (the production transport leaves it to the custodian).
pub struct FakeTransport {
    pub network: rtk_net::Network,
    pub origin: String,
    db: std::path::PathBuf,
    pub sends: Arc<std::sync::atomic::AtomicUsize>,
}
impl FakeTransport {
    pub fn new(ca: &TestCa, fake: &HttpsFake, pki: &sdk::Pki, member: &sdk::Member) -> Self {
        Self {
            network: sdk::loopback_network(ca, pki.clock.clone(), &[fake.port]),
            origin: fake.origin(),
            db: member.db.clone(),
            sends: Default::default(),
        }
    }
}
impl PlatformTransport for FakeTransport {
    fn origin(&self) -> &str {
        &self.origin
    }
    fn request(
        &self,
        delivery: &Delivery,
        registration: &Registration,
    ) -> rtk_bridges::Result<PlatformRequest> {
        slack_request(delivery, registration)
    }
    async fn send(
        &self,
        _: SecretHandleId,
        request: PlatformRequest,
        permit: &rtk_sdk::EffectPermit,
    ) -> rtk_sdk::CallResult {
        if rtk_env::failpoint!("bridge.test.hold").is_err() {
            return rtk_sdk::CallResult::Refused(rtk_sdk::ExternalResponse {
                status: Some(403),
                body: rtk_types::Outcome::VerificationStale
                    .to_string()
                    .into_bytes(),
            });
        }
        if let Some(ledger) = permit.disclosure {
            // The member-facing disclosures list hides objects the reader cannot
            // see, including generated statements without a source message.
            // Check the committed intent from a separate reader before sending.
            let key = [permit.space.as_bytes().as_slice(), ledger.as_bytes()].concat();
            let bytes: Vec<u8> = rusqlite::Connection::open_with_flags(
                &self.db,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap()
            .query_row(
                "SELECT value FROM sdk_records WHERE kind='disclosure-intent' AND key=?1",
                [key],
                |row| row.get(0),
            )
            .expect("the disclosure intent is durable before the platform sees a byte");
            let intent: rtk_proto::Signed<rtk_proto::DisclosureIntent> =
                rtk_codec::from_slice(&bytes).unwrap();
            assert_eq!(intent.statement.ledger_id, ledger);
            assert_eq!(intent.statement.attempt_id, permit.attempt);
        }
        self.sends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let Ok(response) = self
            .network
            .send(
                rtk_net::HttpRequest::new(
                    request.method.parse().unwrap(),
                    rtk_net::Destination::parse(&format!("{}{}", self.origin, request.path))
                        .unwrap(),
                    zeroize::Zeroizing::new(request.body),
                ),
                rtk_net::Limits::default(),
                rtk_net::SendProgress::default(),
            )
            .await
        else {
            return rtk_sdk::CallResult::Ambiguous(rtk_sdk::ExternalResponse {
                status: None,
                body: Vec::new(),
            });
        };
        let observed = rtk_sdk::ExternalResponse {
            status: Some(response.status.as_u16()),
            body: response.body.to_vec(),
        };
        if response.status.is_success() {
            rtk_sdk::CallResult::Done(observed)
        } else if rtk_delivery::definite_refusal(response.status.as_u16()) {
            rtk_sdk::CallResult::Refused(observed)
        } else {
            rtk_sdk::CallResult::Ambiguous(observed)
        }
    }
}

pub fn slack_request(
    delivery: &Delivery,
    registration: &Registration,
) -> rtk_bridges::Result<PlatformRequest> {
    use rtk_custodian::adapter::platform::Request;
    // A mailbox account is its address; a chat workspace is its team.
    let account = match registration.config().platform {
        rtk_bridges::Platform::Email => registration.config().namespace.clone(),
        _ => "team".to_owned(),
    };
    let native = delivery.bound_request(registration, &account)?;
    let (path, body) = match Request::decode(&native.body).unwrap() {
        Request::Mail { from, to, mime } => (
            "/smtp/send",
            serde_json::json!({"from":from,"to":to,"mime":data_encoding::BASE64.encode(&mime)}),
        ),
        Request::Delete { target, post } => (
            "/api/chat.delete",
            serde_json::json!({"channel":target,"ts":post}),
        ),
        Request::Notify { target, notice } => (
            "/api/chat.postMessage",
            serde_json::json!({"channel":target,"text":std::str::from_utf8(&notice).unwrap()}),
        ),
        Request::Post {
            thread: None,
            target,
            text,
            files,
        } => {
            let mut post = serde_json::json!({"channel":target,"text":text});
            if !files.is_empty() {
                post["files"] = serde_json::json!(files);
            }
            ("/api/chat.postMessage", post)
        }
        _ => panic!("the fixture accepts only chat deliveries"),
    };
    Ok(PlatformRequest {
        method: "POST".into(),
        path: path.into(),
        content_type: "application/json".into(),
        body: serde_json::to_vec(&body).unwrap(),
    })
}
