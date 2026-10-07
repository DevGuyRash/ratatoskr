#![cfg(feature = "object-journal")]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rtk_proto::{BrokerId, DedupKey, EntryHash, Scope};
use rtk_store::{AppendOutcome, JournalStore, ObjectJournalConfig, ObjectJournalStore, StoreError};
use rtk_types::{Generation, SpaceId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type ObjectRecord = (Vec<u8>, String);
type Objects = HashMap<String, ObjectRecord>;

#[derive(Clone, Default)]
struct FakeStore {
    objects: Arc<Mutex<Objects>>,
    next_tag: Arc<Mutex<u64>>,
}

async fn fake_s3() -> (String, FakeStore, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let store = FakeStore::default();
    let state = store.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let state = state.clone();
            tokio::spawn(async move {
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
                let mut content_length = 0_usize;
                let mut if_match = None;
                let mut if_none_match = false;
                for line in lines {
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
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
    (format!("http://{}", address), store, task)
}

#[tokio::test]
async fn object_journal_requires_and_enforces_head_cas() {
    let (endpoint, _store, task) = fake_s3().await;
    let journal = ObjectJournalStore::new(ObjectJournalConfig::new(endpoint).conforming()).unwrap();
    let scope = Scope::Space(SpaceId::from_bytes([9; 16]));
    let first_holder = BrokerId::from_bytes([1; 32]);
    let second_holder = BrokerId::from_bytes([2; 32]);
    journal
        .advance_generation(scope, Generation(1), first_holder)
        .await
        .unwrap();
    let committed = journal
        .append_cas(
            scope,
            1,
            Generation(1),
            EntryHash::GENESIS,
            DedupKey([1; 32]),
            b"one".to_vec(),
        )
        .await
        .unwrap();
    assert!(matches!(committed, AppendOutcome::Committed(_)));
    journal
        .advance_generation(scope, Generation(2), second_holder)
        .await
        .unwrap();
    assert!(matches!(
        journal
            .append_cas(
                scope,
                2,
                Generation(1),
                EntryHash::GENESIS,
                DedupKey([2; 32]),
                b"late".to_vec()
            )
            .await,
        Err(StoreError::Fenced)
    ));
    task.abort();
}
