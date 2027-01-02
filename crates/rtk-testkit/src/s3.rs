//! S3-compatible conditional-write fake migrated from rtk-store's journal tests.
//! It models CAS, retention/version evidence, S3's checksum rule for locked uploads, and lost
//! acknowledgments. Requests are authenticated with the test-only HMAC signer below or, for
//! shipped programs, with AWS SigV4; anything else receives HTTP 401.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type ObjectRecord = (Vec<u8>, String);
type Objects = HashMap<String, ObjectRecord>;
type RetentionRecords = HashMap<String, (String, String, String)>;

#[derive(Clone, Default)]
pub struct FakeStore {
    pub objects: Arc<Mutex<Objects>>,
    pub requests: Arc<std::sync::atomic::AtomicUsize>,
    next_tag: Arc<Mutex<u64>>,
    pub ignore_cas: Arc<std::sync::atomic::AtomicBool>,
    pub ignore_absence: Arc<std::sync::atomic::AtomicBool>,
    pub ignore_retention: Arc<std::sync::atomic::AtomicBool>,
    pub omit_head_put_tag: Arc<std::sync::atomic::AtomicBool>,
    pub lose_head_ack: Arc<std::sync::atomic::AtomicBool>,
    /// The next head write's connection closes at once; the write is decided half a second later.
    pub delay_head_write: Arc<std::sync::atomic::AtomicBool>,
    /// Objects hidden behind a delete marker: their locked versions stay, a read finds nothing.
    pub hidden: Arc<Mutex<std::collections::HashSet<String>>>,
    /// The next read of the object at this path fails, and only that one.
    pub fail_read: Arc<Mutex<Option<String>>>,
    pub retention_override: Arc<Mutex<Option<String>>>,
    retention: Arc<Mutex<RetentionRecords>>,
    requested_retention: Arc<Mutex<HashMap<String, String>>>,
    pub last_modified: Arc<Mutex<HashMap<String, String>>>,
    /// Independent server clock; zero uses the actual clock for ordinary fixture tests.
    pub server_time: Arc<std::sync::atomic::AtomicI64>,
    /// Simulates time spent between request construction and a head version being written.
    pub head_write_delay_seconds: Arc<std::sync::atomic::AtomicI64>,
    pub same_etag_head_successor: Arc<std::sync::atomic::AtomicBool>,
    pub same_etag_head_successor_seen: Arc<std::sync::atomic::AtomicBool>,
    head_put_seen: Arc<std::sync::atomic::AtomicBool>,
}

impl FakeStore {
    /// Copy every object under the path `from` to the same place under `to`, with its lock, but not
    /// those under `except`.
    pub fn copy(&self, from: &str, to: &str, except: &str) {
        fn copy<T: Clone>(map: &Mutex<HashMap<String, T>>, [from, to, except]: [&str; 3]) {
            let mut map = map.lock().unwrap();
            let copies: Vec<_> = map
                .iter()
                .filter(|(path, _)| !path.starts_with(except))
                .filter_map(|(path, value)| {
                    let rest = path.strip_prefix(from)?;
                    Some((format!("{to}{rest}"), value.clone()))
                })
                .collect();
            map.extend(copies);
        }
        let paths = [from, to, except];
        copy(&self.objects, paths);
        copy(&self.retention, paths);
        copy(&self.requested_retention, paths);
        copy(&self.last_modified, paths);
    }

    /// Hold what `other` holds now, with its versions, locks and dates, as a copied bucket would.
    pub fn copy_from(&self, other: &Self) {
        fn copy<T: Clone>(to: &Mutex<T>, from: &Mutex<T>) {
            let value = from.lock().unwrap().clone();
            *to.lock().unwrap() = value;
        }
        copy(&self.objects, &other.objects);
        copy(&self.next_tag, &other.next_tag);
        copy(&self.retention, &other.retention);
        copy(&self.requested_retention, &other.requested_retention);
        copy(&self.last_modified, &other.last_modified);
    }

    pub fn retention_dates(&self) -> Vec<String> {
        self.retention
            .lock()
            .unwrap()
            .values()
            .map(|(_, until, _)| until.clone())
            .collect()
    }
}

/// How the fake authenticates requests.
#[derive(Clone)]
pub enum Authentication {
    /// [`sign_request`].
    TestHmac,
    /// AWS SigV4 under this secret access key, over the received body's digest.
    SigV4(String),
}
impl Authentication {
    fn accepts(
        &self,
        method: &str,
        path: &str,
        authorization: &str,
        headers: &axum::http::HeaderMap,
        body: &[u8],
    ) -> bool {
        match self {
            Self::TestHmac => authorization == auth(method, path, body),
            Self::SigV4(secret) => {
                let digest: String = rtk_crypto::sha256(body)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                headers
                    .get("x-amz-content-sha256")
                    .is_some_and(|value| value.as_bytes() == digest.as_bytes())
                    && method.parse().is_ok_and(|method| {
                        path.parse().is_ok_and(|uri| {
                            crate::credential_api::sigv4_valid(
                                secret.as_bytes(),
                                &method,
                                &uri,
                                headers,
                            )
                        })
                    })
            }
        }
    }
}

pub async fn fake_s3() -> (
    String,
    FakeStore,
    tokio::task::JoinHandle<()>,
    reqwest::Client,
) {
    let ca = crate::TestCa::new();
    let (endpoint, store, task) = serve_s3(&ca, Authentication::TestHmac).await;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(ca.client_config())
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    (endpoint, store, task, client)
}

/// The fake behind a certificate of `ca`, for programs that configure that CA themselves.
pub async fn serve_s3(
    ca: &crate::TestCa,
    authentication: Authentication,
) -> (String, FakeStore, tokio::task::JoinHandle<()>) {
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(ca.issue_localhost().server_config()));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let store = FakeStore::default();
    let state = store.clone();
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            while connections.try_join_next().is_some() {}
            if connections.len() >= 64 {
                let _ = connections.join_next().await;
            }
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let state = state.clone();
            let authentication = authentication.clone();
            let acceptor = acceptor.clone();
            connections.spawn(async move {
                let Ok(Ok(mut socket)) = tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(socket)).await else {
                    return;
                };
                let mut request = Vec::new();
                let mut buffer = [0_u8; 4096];
                let (head, body_prefix) = loop {
                    let count = tokio::time::timeout(std::time::Duration::from_secs(10), socket.read(&mut buffer)).await.ok().and_then(Result::ok).unwrap_or(0);
                    if count == 0 {
                        return;
                    }
                    request.extend_from_slice(&buffer[..count]);
                    if let Some(index) = request.windows(4).position(|window| window == b"\r\n\r\n")
                    {
                        break (request[..index].to_vec(), request[index + 4..].to_vec());
                    }
                    if request.len() > 64 * 1024 {
                        return;
                    }
                };
                let text = String::from_utf8_lossy(&head);
                let mut lines = text.lines();
                let Some(request_line) = lines.next() else {
                    return;
                };
                let mut fields = request_line.split_whitespace();
                let method = fields.next().unwrap_or("");
                let path = fields.next().unwrap_or("").to_owned();
                state.requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut authorization = String::new();
                let mut content_length = 0_usize;
                let mut if_match = None;
                let mut if_none_match = false;
                let mut lock_mode = None;
                let mut lock_until = None;
                let mut requested_until = None;
                let mut checksum = false;
                let mut headers = axum::http::HeaderMap::new();
                for line in lines {
                    if let Some((name, value)) = line.split_once(':') {
                        if let (Ok(name), Ok(value)) = (name.parse::<axum::http::HeaderName>(), value.trim().parse::<axum::http::HeaderValue>()) {
                            checksum |= name == "x-amz-checksum-sha256";
                            headers.insert(name, value);
                        }
                        if name.eq_ignore_ascii_case("x-amz-object-lock-mode") {
                            lock_mode = Some(value.trim().to_owned());
                        } else if name.eq_ignore_ascii_case("x-amz-object-lock-retain-until-date") {
                            lock_until = Some(value.trim().to_owned());
                        } else if name.eq_ignore_ascii_case("x-amz-meta-rtk-retain-until") {
                            requested_until = Some(value.trim().to_owned());
                        } else if name.eq_ignore_ascii_case("authorization") {
                            authorization = value.trim().to_owned();
                        } else if name.eq_ignore_ascii_case("content-length") {
                            let Ok(length) = value.trim().parse::<usize>() else { return; };
                            if length > 2 * 1024 * 1024 { return; }
                            content_length = length;
                        } else if name.eq_ignore_ascii_case("if-match") {
                            if_match = Some(value.trim().to_owned());
                        } else if name.eq_ignore_ascii_case("if-none-match") {
                            if_none_match = value.trim() == "*";
                        }
                    }
                }
                let mut body = body_prefix;
                while body.len() < content_length {
                    let count = tokio::time::timeout(std::time::Duration::from_secs(10), socket.read(&mut buffer)).await.ok().and_then(Result::ok).unwrap_or(0);
                    if count == 0 {
                        return;
                    }
                    body.extend_from_slice(&buffer[..count]);
                }
                body.truncate(content_length);
                if !authentication.accepts(method, &path, &authorization, &headers, &body) {
                    let _ = socket.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    return;
                }
                if lock_mode.is_some() && !checksum {
                    let _ = socket.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    return;
                }
                if method == "PUT" && path.ends_with("/head") && state.delay_head_write.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    let _ = socket.shutdown().await;
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
                let hidden = method == "GET" && state.hidden.lock().unwrap().contains(&path);
                let failed = method == "GET"
                    && state.fail_read.lock().unwrap().take_if(|failing| *failing == path).is_some();
                let (status, response_body, tag) = {
                    let mut objects = state.objects.lock().unwrap();
                    let mut response_body = Vec::new();
                    let mut tag = None;
                    let status = match method {
                        "GET" if failed => "503 Service Unavailable",
                        "GET" => {
                            if path.ends_with("/head")
                                && state.head_put_seen.swap(
                                    false,
                                    std::sync::atomic::Ordering::SeqCst,
                                )
                            {
                                state.same_etag_head_successor_seen.store(
                                    true,
                                    std::sync::atomic::Ordering::SeqCst,
                                );
                                if let Some((_, _, version)) =
                                    state.retention.lock().unwrap().get_mut(&path)
                                {
                                    *version = "successor-version".into();
                                }
                            }
                            if let Some((value, current_tag)) = objects.get(&path).filter(|_| !hidden) {
                                response_body = value.clone();
                                tag = Some(current_tag.clone());
                                "200 OK"
                            } else {
                                "404 Not Found"
                            }
                        }
                        "PUT" => {
                            let existing = objects.get(&path).cloned();
                            let allowed = if if_none_match {
                                existing.is_none()
                            } else {
                                if_match.as_deref()
                                    == existing.as_ref().map(|(_, tag)| tag.as_str())
                            };
                            let allowed = allowed
                                || (if_match.is_some()
                                    && state.ignore_cas.load(std::sync::atomic::Ordering::SeqCst));
                            let allowed =
                                allowed && !(path.contains("/dedup/") && if_match.is_some());
                            let allowed = allowed
                                || (if_none_match
                                    && state
                                        .ignore_absence
                                        .load(std::sync::atomic::Ordering::SeqCst));
                            if !allowed {
                                "412 Precondition Failed"
                            } else {
                                let mut counter = state.next_tag.lock().unwrap();
                                *counter += 1;
                                let new_tag = format!("\"{}\"", *counter);
                                objects.insert(path.clone(), (body, new_tag.clone()));
                                let server_time = state.server_time.load(std::sync::atomic::Ordering::SeqCst);
                                let mut written = if server_time == 0 { time::OffsetDateTime::now_utc() } else { time::OffsetDateTime::from_unix_timestamp(server_time).unwrap() };
                                if path.ends_with("/head") {
                                    written += time::Duration::seconds(state.head_write_delay_seconds.load(std::sync::atomic::Ordering::SeqCst));
                                }
                                state.last_modified.lock().unwrap().insert(path.clone(), written.format(&time::format_description::well_known::Rfc2822).unwrap());
                                if let Some(until) = requested_until {
                                    state.requested_retention.lock().unwrap().insert(path.clone(), until);
                                } else {
                                    state.requested_retention.lock().unwrap().remove(&path);
                                }
                                state.retention.lock().unwrap().remove(&path);
                                if !state.ignore_retention.load(std::sync::atomic::Ordering::SeqCst) && let (Some(mode),Some(until)) = (lock_mode,lock_until) {
                                    state.retention.lock().unwrap().insert(path.clone(), (mode,until,new_tag.clone()));
                                    if path.ends_with("/head") && state.same_etag_head_successor.load(std::sync::atomic::Ordering::SeqCst) {
                                        state.head_put_seen.store(true, std::sync::atomic::Ordering::SeqCst);
                                    }
                                }
                                tag = Some(new_tag);
                                "200 OK"
                            }
                        }
                        // Only the one version there is, by its number, and only without a lock.
                        "DELETE" => {
                            let (path, version) = path.split_once("?versionId=").unwrap_or((&path, ""));
                            let named = objects.get(path).is_some_and(|(_, tag)| {
                                version.is_empty() || version == tag.trim_matches('"')
                            });
                            if state.retention.lock().unwrap().contains_key(path) || !named {
                                "403 Forbidden"
                            } else {
                                objects.remove(path);
                                "204 No Content"
                            }
                        }
                        _ => "405 Method Not Allowed",
                    };
                    (status, response_body, tag)
                };
                if method=="PUT" && path.ends_with("/head") && state.lose_head_ack.swap(false,std::sync::atomic::Ordering::SeqCst) { return; }
                let mut response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    response_body.len()
                );
                if let Some(tag) = tag.filter(|_| !(method == "PUT" && path.ends_with("/head") && state.omit_head_put_tag.load(std::sync::atomic::Ordering::SeqCst))) {
                    response.push_str(&format!("ETag: {tag}\r\n"));
                }
                if let Some((mode,until,version)) = state.retention.lock().unwrap().get(&path) {
                    let replacement=state.retention_override.lock().unwrap();
                    let until=replacement.as_deref().unwrap_or(until);
                    response.push_str(&format!("x-amz-version-id: {version}\r\nx-amz-object-lock-mode: {mode}\r\nx-amz-object-lock-retain-until-date: {until}\r\n"));
                }
                if let Some(modified) = state.last_modified.lock().unwrap().get(&path) {
                    response.push_str(&format!("Last-Modified: {modified}\r\n"));
                }
                if let Some(until) = state.requested_retention.lock().unwrap().get(&path) {
                    response.push_str(&format!("x-amz-meta-rtk-retain-until: {until}\r\n"));
                }
                if hidden {
                    response.push_str("x-amz-delete-marker: true\r\n");
                }
                response.push_str("\r\n");
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.write_all(&response_body).await;
            });
        }
    });
    (format!("https://{address}"), store, task)
}

fn auth(method: &str, path: &str, body: &[u8]) -> String {
    let mut bytes = method.as_bytes().to_vec();
    bytes.extend_from_slice(path.as_bytes());
    bytes.extend_from_slice(body);
    let mac = rtk_crypto::hmac_sha256(b"test-only-custodian-key", &bytes);
    format!(
        "RTK-Test-HMAC {}",
        mac.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}
pub fn sign_request(mut request: reqwest::Request) -> reqwest::Request {
    let signature = auth(
        request.method().as_str(),
        request.url().path(),
        request
            .body()
            .and_then(|b| b.as_bytes())
            .unwrap_or_default(),
    );
    request
        .headers_mut()
        .insert(reqwest::header::AUTHORIZATION, signature.parse().unwrap());
    request
}
