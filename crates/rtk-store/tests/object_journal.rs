#![cfg(feature = "object-journal")]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rtk_proto::{BrokerId, DedupKey, EntryHash, Scope};
use rtk_store::{AppendOutcome, JournalStore, ObjectJournalStore, StoreError};
use rtk_types::{Generation, SpaceId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type ObjectRecord = (Vec<u8>, String);
type Objects = HashMap<String, ObjectRecord>;

#[derive(Clone, Default)]
struct FakeStore {
    objects: Arc<Mutex<Objects>>,
    next_tag: Arc<Mutex<u64>>,
    ignore_cas: Arc<std::sync::atomic::AtomicBool>,
    ignore_absence: Arc<std::sync::atomic::AtomicBool>,
}

async fn fake_s3() -> (
    String,
    FakeStore,
    tokio::task::JoinHandle<()>,
    reqwest::Client,
) {
    let ca = rtk_testkit::TestCa::new();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(ca.issue_localhost().server_config()));
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(ca.client_config())
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let store = FakeStore::default();
    let state = store.clone();
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            while connections.try_join_next().is_some() {}
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let state = state.clone();
            let acceptor = acceptor.clone();
            connections.spawn(async move {
                let Ok(mut socket) = acceptor.accept(socket).await else {
                    return;
                };
                let mut request = Vec::new();
                let mut buffer = [0_u8; 4096];
                let (head, body_prefix) = loop {
                    let count = socket.read(&mut buffer).await.unwrap_or(0);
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
                let mut authorization = String::new();
                let mut content_length = 0_usize;
                let mut if_match = None;
                let mut if_none_match = false;
                for line in lines {
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("authorization") {
                            authorization = value.trim().to_owned();
                        } else if name.eq_ignore_ascii_case("content-length") {
                            content_length = value.trim().parse().unwrap_or(0);
                        } else if name.eq_ignore_ascii_case("if-match") {
                            if_match = Some(value.trim().to_owned());
                        } else if name.eq_ignore_ascii_case("if-none-match") {
                            if_none_match = value.trim() == "*";
                        }
                    }
                }
                let mut body = body_prefix;
                while body.len() < content_length {
                    let count = socket.read(&mut buffer).await.unwrap_or(0);
                    if count == 0 {
                        return;
                    }
                    body.extend_from_slice(&buffer[..count]);
                }
                assert_eq!(
                    authorization,
                    auth(method, &path, &body),
                    "authenticated request bytes"
                );
                let (status, response_body, tag) = {
                    let mut objects = state.objects.lock().unwrap();
                    let mut response_body = Vec::new();
                    let mut tag = None;
                    let status = match method {
                        "GET" => {
                            if let Some((value, current_tag)) = objects.get(&path) {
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
                                objects.insert(path, (body, new_tag.clone()));
                                tag = Some(new_tag);
                                "200 OK"
                            }
                        }
                        _ => "405 Method Not Allowed",
                    };
                    (status, response_body, tag)
                };
                let mut response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    response_body.len()
                );
                if let Some(tag) = tag {
                    response.push_str(&format!("ETag: {tag}\r\n"));
                }
                response.push_str("\r\n");
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.write_all(&response_body).await;
            });
        }
    });
    (format!("https://{}", address), store, task, client)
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
fn sign(
    mut request: reqwest::Request,
) -> std::future::Ready<rtk_store::StoreResult<reqwest::Request>> {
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
    std::future::ready(Ok(request))
}
#[tokio::test]
async fn object_cas_orphans_dedup_fences_and_zero_cursor() {
    let (endpoint, _state, task, client) = fake_s3().await;
    let journal = ObjectJournalStore::new(client.clone(), &endpoint, sign)
        .await
        .unwrap();
    let scope = Scope::Space(SpaceId::from_bytes([9; 16]));
    let lease = rtk_store::SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    rtk_env::failpoints::set("object.after_entry_put", rtk_env::failpoints::Action::Error);
    let orphan = journal
        .append_cas(
            scope,
            1,
            lease,
            EntryHash::GENESIS,
            DedupKey([1; 32]),
            b"deposed event".to_vec(),
        )
        .await;
    rtk_env::failpoints::remove("object.after_entry_put");
    assert!(orphan.is_err());
    assert_eq!(journal.head(scope).await.unwrap().position, 0);
    let next = rtk_store::SequencerLease::new(Generation(2), BrokerId::from_bytes([2; 32]));
    journal
        .advance_generation(scope, next.generation, next.holder)
        .await
        .unwrap();
    let append = journal
        .append_cas(
            scope,
            1,
            next,
            EntryHash::GENESIS,
            DedupKey([2; 32]),
            b"successor".to_vec(),
        )
        .await
        .unwrap();
    assert!(matches!(append, AppendOutcome::Committed(_)));
    let head = journal.head(scope).await.unwrap();
    let retry = journal
        .append_cas(
            scope,
            2,
            next,
            head.hash,
            DedupKey([2; 32]),
            b"retry".to_vec(),
        )
        .await
        .unwrap();
    assert!(matches!(retry, AppendOutcome::Deduplicated(_)));
    assert_eq!(journal.head(scope).await.unwrap().position, 1);
    let entries = journal.read_from(scope, 0, 10).await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].body(), b"successor");
    assert_eq!(entries[0].hash(), head.hash);
    assert!(journal.read_from(scope, 0, 0).await.unwrap().is_empty());
    assert!(matches!(
        journal
            .append_cas(scope, 2, lease, head.hash, DedupKey([2; 32]), vec![])
            .await,
        Err(StoreError::Fenced)
    ));
    assert_eq!(journal.scopes().await.unwrap(), vec![scope]);
    assert_eq!(journal.qualification(), rtk_store::Qualification::LocalOnly);
    assert!(
        ObjectJournalStore::new(client.clone(), "http://localhost", sign)
            .await
            .is_err()
    );
    let repaired = journal
        .append_cas(
            scope,
            2,
            next,
            head.hash,
            DedupKey([1; 32]),
            b"retried uncommitted event".to_vec(),
        )
        .await
        .unwrap();
    assert!(
        matches!(repaired, AppendOutcome::Committed(_)),
        "orphan index must not count as committed dedup evidence"
    );
    cas::conformance(journal).await;
    let authority = ObjectJournalStore::new(client.clone(), &format!("{endpoint}/authority"), sign)
        .await
        .unwrap();
    let evidence = ObjectJournalStore::new(client, &format!("{endpoint}/evidence"), sign)
        .await
        .unwrap();
    journals::protocol(
        &rtk_store::SqlitePrimaryStore::in_memory().unwrap(),
        &rtk_store::SqlitePrimaryStore::in_memory().unwrap(),
        &authority,
        &evidence,
    )
    .await;
    task.abort();
    let _ = task.await;
    let (endpoint, state, task, client) = fake_s3().await;
    state
        .ignore_cas
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(
        matches!(ObjectJournalStore::new(client,&endpoint,sign).await,Err(StoreError::Invalid(reason)) if reason.contains("conditional head writes"))
    );
    task.abort();
    let _ = task.await;
    let (endpoint, state, task, client) = fake_s3().await;
    state
        .ignore_absence
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(
        matches!(ObjectJournalStore::new(client,&endpoint,sign).await,Err(StoreError::Invalid(reason)) if reason.contains("put-if-absent"))
    );
    task.abort();
    let _ = task.await;
}

#[path = "common/cas.rs"]
mod cas;

#[path = "common/journals.rs"]
mod journals;
