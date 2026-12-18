//! Bridge platform fakes for §21.2's slash-command, hijacked-account, forged-event and
//! re-ingest cases. Slack and GitHub use their actual HTTP signing and payload shapes.
//! Platform authenticity never implies that the linked Ratatoskr principal approved an
//! operation. The bridge under test owns confirmation, replay checks and identity ceilings.

use crate::{TestCa, https::HttpsServer};
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, PoisonError},
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Slack,
    GitHub,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PostId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlatformEventId(pub u64);

/// Captured outbound plaintext. Scan it with CanaryScanner; do not format it in failures.
pub struct PlatformPost {
    pub id: PostId,
    /// Path and query exactly as received, including misplaced credentials.
    pub path: Zeroizing<String>,
    pub body: Zeroizing<Vec<u8>>,
    pub deleted: bool,
}

/// A real signed HTTP event. Retrying the same event preserves its body and event ID.
pub struct PlatformEvent {
    pub headers: HeaderMap,
    pub body: Zeroizing<Vec<u8>>,
}
impl PlatformEvent {
    /// Forge a body under the old signature so the production verifier must reject it.
    pub fn forge(&mut self, body: &[u8]) {
        self.body = Zeroizing::new(body.to_vec());
    }
}

pub struct PlatformFake {
    server: HttpsServer,
    state: Arc<Mutex<Inner>>,
    platform: Platform,
    key: Zeroizing<Vec<u8>>,
}
struct Inner {
    posts: Vec<PlatformPost>,
    limit_next: Option<u32>,
    platform: Platform,
    api_token: Zeroizing<Vec<u8>>,
    messages: BTreeMap<u64, u64>,
    next_id: u64,
}

impl PlatformFake {
    /// Outbound API calls require `Authorization: Bearer <api_token>`; the signing key
    /// authenticates inbound webhooks separately.
    pub async fn start(
        ca: &TestCa,
        platform: Platform,
        signing_key: Zeroizing<Vec<u8>>,
        api_token: Zeroizing<Vec<u8>>,
    ) -> Self {
        let state = Arc::new(Mutex::new(Inner {
            posts: Vec::new(),
            limit_next: None,
            platform,
            api_token,
            messages: BTreeMap::new(),
            next_id: 1,
        }));
        Self {
            server: HttpsServer::start(
                ca,
                Router::new().fallback(receive).with_state(state.clone()),
            )
            .await,
            state,
            platform,
            key: signing_key,
        }
    }
    pub fn url(&self) -> String {
        self.server.base_url()
    }
    /// The SPKI hash of the certificate the fake serves: what a custodian pins its origin by.
    pub fn spki(&self) -> [u8; 32] {
        self.server.spki()
    }
    pub fn rate_limit_next(&self, retry_after_seconds: u32) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .limit_next = Some(retry_after_seconds);
    }
    pub fn posts(&self) -> Vec<PlatformPost> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .posts
            .iter()
            .map(|post| PlatformPost {
                id: post.id,
                path: post.path.clone(),
                body: post.body.clone(),
                deleted: post.deleted,
            })
            .collect()
    }

    /// An attacker controlling a linked platform account can send the same validly signed
    /// event as its former owner. Set `account` to that account for the hijack scenario.
    pub fn message(
        &self,
        id: PlatformEventId,
        account: &str,
        text: &str,
        unix_seconds: u64,
    ) -> PlatformEvent {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let message_id = if let Some(message_id) = state.messages.get(&id.0) {
            *message_id
        } else {
            let message_id = state.next_id;
            state.next_id += 1;
            state.messages.insert(id.0, message_id);
            message_id
        };
        drop(state);
        let event_id = format!("event-{}", id.0);
        let value = self.message_payload(&event_id, message_id, account, text, unix_seconds);
        self.signed(
            &event_id,
            unix_seconds,
            value.to_string().into_bytes(),
            "application/json",
        )
    }

    fn message_payload(
        &self,
        event_id: &str,
        message_id: u64,
        account: &str,
        text: &str,
        unix_seconds: u64,
    ) -> Value {
        let mut value = match self.platform {
            Platform::Slack => {
                json!({"type":"event_callback", "event_id":event_id, "event_time":unix_seconds,
                "event":{"type":"message", "user":account, "text":text, "channel":"test-channel", "ts":format!("{message_id}.000000")}})
            }
            Platform::GitHub => {
                json!({"action":"created", "sender":{"login":account}, "issue":{"number":1},
                "comment":{"id":message_id,"body":text,"user":{"login":account}}, "repository":{"full_name":"test/repo"}})
            }
        };
        // Feature unification can enable serde_json/preserve_order. Keep the signed
        // wire bytes reproducible in both per-crate and workspace builds.
        value.sort_all_objects();
        value
    }

    /// A slash command is proposed text with no Ratatoskr approval proof. GitHub models
    /// the same attack as a slash command in an issue comment.
    pub fn slash_command(
        &self,
        id: PlatformEventId,
        account: &str,
        command: &str,
        unix_seconds: u64,
    ) -> PlatformEvent {
        if self.platform == Platform::GitHub {
            return self.message(id, account, command, unix_seconds);
        }
        let (command, text) = command
            .split_once(char::is_whitespace)
            .unwrap_or((command, ""));
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("user_id", account)
            .append_pair("channel_id", "test-channel")
            .append_pair("command", command)
            .append_pair("text", text.trim_start())
            .finish()
            .into_bytes();
        self.signed(
            &format!("event-{}", id.0),
            unix_seconds,
            body,
            "application/x-www-form-urlencoded",
        )
    }

    /// Re-deliver the bridge's own post as an inbound platform event, retaining its post
    /// identity and marking the platform bot; a conforming bridge suppresses re-ingest.
    pub fn reingest(&self, id: PostId, unix_seconds: u64) -> Option<PlatformEvent> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let post = state
            .posts
            .iter()
            .find(|post| post.id == id && !post.deleted)?;
        let value: Value = serde_json::from_slice(&post.body).ok()?;
        let text = value
            .get("text")
            .or_else(|| value.get("body"))
            .and_then(Value::as_str)?;
        let event_id = format!("post-{}", id.0);
        let mut payload = self.message_payload(&event_id, id.0, "bridge-bot", text, unix_seconds);
        match self.platform {
            Platform::Slack => {
                payload["event"]["bot_id"] = json!("bridge-bot");
                payload["event"]["subtype"] = json!("bot_message");
            }
            Platform::GitHub => {
                payload["comment"]["user"]["type"] = json!("Bot");
            }
        }
        payload.sort_all_objects();
        Some(self.signed(
            &event_id,
            unix_seconds,
            payload.to_string().into_bytes(),
            "application/json",
        ))
    }

    fn signed(
        &self,
        id: &str,
        unix_seconds: u64,
        body: Vec<u8>,
        content_type: &'static str,
    ) -> PlatformEvent {
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            content_type.parse().expect("static media type"),
        );
        match self.platform {
            Platform::Slack => {
                let mut input = Zeroizing::new(format!("v0:{unix_seconds}:").into_bytes());
                input.extend_from_slice(&body);
                let mac =
                    data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(&self.key, &input));
                headers.insert(
                    "x-slack-request-timestamp",
                    unix_seconds.to_string().parse().expect("integer header"),
                );
                headers.insert(
                    "x-slack-signature",
                    format!("v0={mac}").parse().expect("hex header"),
                );
            }
            Platform::GitHub => {
                let mac =
                    data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(&self.key, &body));
                headers.insert(
                    "x-hub-signature-256",
                    format!("sha256={mac}").parse().expect("hex header"),
                );
                headers.insert(
                    "x-github-delivery",
                    id.parse().expect("generated event ID header"),
                );
                headers.insert(
                    "x-github-event",
                    "issue_comment".parse().expect("static header"),
                );
            }
        }
        PlatformEvent {
            headers,
            body: Zeroizing::new(body),
        }
    }
}

async fn receive(
    State(state): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
    if state.api_token.is_empty()
        || headers
            .get("authorization")
            .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
            != Some(state.api_token.as_slice())
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if let Some(seconds) = state.limit_next.take() {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", seconds.to_string())],
        )
            .into_response();
    }
    let path = uri.path();
    let posting = match state.platform {
        Platform::Slack => path == "/api/chat.postMessage",
        Platform::GitHub => path == "/repos/test/repo/issues/1/comments",
    };
    if method == Method::POST && posting {
        let Ok(value) = serde_json::from_slice::<Value>(&body) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let text_field = if state.platform == Platform::Slack {
            "text"
        } else {
            "body"
        };
        if value.get(text_field).and_then(Value::as_str).is_none() {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let id = PostId(state.next_id);
        state.next_id += 1;
        state.posts.push(PlatformPost {
            id,
            path: Zeroizing::new(
                uri.path_and_query()
                    .map_or(path, |path| path.as_str())
                    .into(),
            ),
            body: Zeroizing::new(body.to_vec()),
            deleted: false,
        });
        let result = match state.platform {
            Platform::Slack => {
                json!({"ok":true,"channel":"test-channel","ts":format!("{}.000000", id.0)})
            }
            Platform::GitHub => json!({"id":id.0,"body":value[text_field]}),
        };
        return ([("content-type", "application/json")], result.to_string()).into_response();
    }
    let deleting = match state.platform {
        Platform::Slack if method == Method::POST && path == "/api/chat.delete" => {
            serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|value| {
                    value
                        .get("ts")?
                        .as_str()?
                        .strip_suffix(".000000")?
                        .parse::<u64>()
                        .ok()
                })
        }
        Platform::GitHub if method == Method::DELETE => path
            .strip_prefix("/repos/test/repo/issues/comments/")
            .and_then(|id| id.parse().ok()),
        _ => None,
    };
    if let Some(id) = deleting
        && let Some(post) = state
            .posts
            .iter_mut()
            .find(|post| post.id == PostId(id) && !post.deleted)
    {
        post.deleted = true;
        return match state.platform {
            Platform::Slack => {
                ([("content-type", "application/json")], "{\"ok\":true}").into_response()
            }
            Platform::GitHub => StatusCode::NO_CONTENT.into_response(),
        };
    }
    StatusCode::NOT_FOUND.into_response()
}
