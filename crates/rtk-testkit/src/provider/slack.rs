//! Slack's Web API and Socket Mode. A bot token posts and moves files, an app-level token opens the
//! socket, and each is refused where the other belongs. Every call that Slack understood is
//! answered `200`, with `ok` false where it refused. The socket's address is good for one
//! connection, and an envelope nobody acknowledged comes again.
use super::*;
use std::time::Instant;
use tokio_tungstenite::tungstenite::handshake::server;

#[derive(Default)]
pub(super) struct Slack {
    app_token: Zeroizing<Vec<u8>>,
    /// Where its files are served and uploaded, and where its socket is, in turn.
    files: String,
    sockets: Vec<String>,
    opened: usize,
    tickets: Vec<String>,
    waiting: Vec<Envelope>,
    last: Option<Envelope>,
    /// How long each acknowledged envelope waited for it.
    acknowledged: Vec<std::time::Duration>,
    uploads: BTreeMap<String, Upload>,
}
#[derive(Clone)]
struct Envelope {
    id: String,
    sent: Instant,
    frame: Value,
}
struct Upload {
    length: usize,
    received: bool,
}

fn refused(error: &str) -> Response {
    json_reply(200, json!({"ok": false, "error": error}))
}
fn done(mut result: Value) -> Response {
    result["ok"] = true.into();
    json_reply(200, result)
}
/// A message's timestamp, which is also its ID.
fn stamp(number: u64) -> String {
    format!("{}.{number:06}", seconds())
}
fn seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs()
}
/// The conversation the bot has with `user` alone.
fn direct(user: &str) -> String {
    format!("D{}", &user[1..])
}
/// Slack's own encoding of the three characters its markup is made of.
fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
fn shown(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

impl Inner {
    pub(super) fn slack_starts(&mut self, files: String, sockets: Vec<String>) {
        self.slack.app_token = Zeroizing::new(random_hex().into_bytes());
        self.slack.files = files;
        self.slack.sockets = sockets;
    }

    /// `None` loses the answer to what was taken.
    pub(super) fn slack(
        &mut self,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Option<Response> {
        // Whoever holds an upload's address may send that one file.
        if let Some(id) = path.strip_prefix("/upload/v1/") {
            assert!(
                headers.get("authorization").is_none(),
                "an upload's address is not sent the token"
            );
            return Some(match self.slack.uploads.get_mut(id) {
                Some(upload) if upload.length == body.len() => {
                    upload.received = true;
                    StatusCode::OK.into_response()
                }
                _ => StatusCode::BAD_REQUEST.into_response(),
            });
        }
        let token = headers
            .get("authorization")
            .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "));
        let app = match token {
            None => return Some(refused("not_authed")),
            Some(token) if token == &self.slack.app_token[..] => true,
            Some(token) if token == &self.credential[..] => false,
            Some(_) => return Some(refused("invalid_auth")),
        };
        if method == Method::GET {
            return Some(match self.media.get(path) {
                Some(bytes) if !app => bytes.clone().into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            });
        }
        let call = path.strip_prefix("/api/").unwrap_or("");
        if app != (call == "apps.connections.open") {
            return Some(refused("not_allowed_token_type"));
        }
        if app {
            let ticket = random_hex();
            let socket = &self.slack.sockets[self.slack.opened % self.slack.sockets.len()];
            let url = format!("{socket}/link/?ticket={ticket}");
            self.slack.opened += 1;
            self.slack.tickets.push(ticket);
            return Some(done(json!({"url": url})));
        }
        let fault = if self.spared > 0 {
            self.spared -= 1;
            None
        } else {
            self.faults.pop_front()
        };
        match fault {
            Some(Fault::RateLimited) => Some(self.limited()),
            Some(Fault::Refused) => Some(refused("not_in_channel")),
            Some(Fault::LostAnswer) => {
                let _ = self.slack_call(call, body);
                None
            }
            None => Some(self.slack_call(call, body)),
        }
    }

    fn slack_call(&mut self, call: &str, body: &[u8]) -> Response {
        let json: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        self.next += 1;
        match call {
            "chat.postMessage" => {
                let (Some(channel), Some(text)) = (json["channel"].as_str(), json["text"].as_str())
                else {
                    return refused("invalid_arguments");
                };
                assert!(
                    json["parse"] == "none" && json["link_names"] == false,
                    "mirrored text mentions nobody"
                );
                let to = if channel.starts_with('U') {
                    direct(channel)
                } else {
                    channel.to_owned()
                };
                let id = stamp(self.next);
                self.posts.push(Posted {
                    id: id.clone(),
                    to: to.clone(),
                    text: shown(text),
                    files: 0,
                    deleted: false,
                    thread: json["thread_ts"].as_str().map(str::to_owned),
                });
                done(json!({"channel": to, "ts": id}))
            }
            "chat.delete" => {
                let (channel, ts) = (json["channel"].as_str(), json["ts"].as_str());
                match self.posts.iter_mut().find(|post| {
                    Some(post.id.as_str()) == ts
                        && Some(post.to.as_str()) == channel
                        && !post.deleted
                }) {
                    Some(post) => {
                        post.deleted = true;
                        done(json!({"channel": channel, "ts": ts}))
                    }
                    None => refused("message_not_found"),
                }
            }
            "files.getUploadURLExternal" => {
                let form: BTreeMap<String, String> =
                    url::form_urlencoded::parse(body).into_owned().collect();
                let length = form.get("length").and_then(|length| length.parse().ok());
                let (Some(_), Some(length @ 1..)) = (form.get("filename"), length) else {
                    return refused("invalid_arguments");
                };
                let id = format!("F{:010}", self.next);
                self.slack.uploads.insert(
                    id.clone(),
                    Upload {
                        length,
                        received: false,
                    },
                );
                done(
                    json!({"upload_url": format!("{}/upload/v1/{id}", self.slack.files), "file_id": id}),
                )
            }
            "files.completeUploadExternal" => {
                let file = &json["files"][0];
                let (Some(id), Some(channel)) = (file["id"].as_str(), json["channel_id"].as_str())
                else {
                    return refused("invalid_arguments");
                };
                if self
                    .slack
                    .uploads
                    .remove(id)
                    .is_none_or(|upload| !upload.received)
                {
                    return refused("file_not_found");
                }
                self.posts.push(Posted {
                    id: id.to_owned(),
                    to: channel.to_owned(),
                    text: file["title"].as_str().unwrap_or(id).to_owned(),
                    files: 1,
                    deleted: false,
                    thread: json["thread_ts"].as_str().map(str::to_owned),
                });
                done(json!({"files": [{"id": id, "title": file["title"]}]}))
            }
            "files.delete" => {
                let id = json["file"].as_str();
                match self
                    .posts
                    .iter_mut()
                    .find(|post| Some(post.id.as_str()) == id && post.files > 0)
                {
                    Some(post) if post.deleted => refused("file_deleted"),
                    Some(post) => {
                        post.deleted = true;
                        done(json!({}))
                    }
                    None => refused("file_not_found"),
                }
            }
            _ => refused("unknown_method"),
        }
    }

    fn slack_envelope(&mut self, kind: &str, payload: Value) -> String {
        let id = random_hex();
        let envelope = Envelope {
            id: id.clone(),
            sent: Instant::now(),
            frame: json!({
                "envelope_id": id, "type": kind, "payload": payload,
                "accepts_response_payload": kind != "events_api",
            }),
        };
        self.slack.last = Some(envelope.clone());
        self.slack.waiting.push(envelope);
        id
    }
    fn slack_event(&mut self, event: Value) {
        let event_id = format!("Ev{}", random_hex());
        self.slack_envelope(
            "events_api",
            json!({
                "team_id": known::TEAM, "api_app_id": known::APP, "type": "event_callback",
                "event_id": event_id, "event_time": seconds(), "event": event,
            }),
        );
    }
}

impl ProviderFake {
    /// The app-level token, which opens Slack's socket and nothing else.
    pub fn app_token(&self) -> Vec<u8> {
        lock(&self.state).slack.app_token.to_vec()
    }
    /// `user` writes in the channel, or to the bot alone. Returns the message's timestamp.
    pub fn slack_says(&self, user: &str, text: &str, private: bool) -> String {
        self.slack_sends(user, text, private, None)
    }
    /// `user` answers in the channel, in the thread that the message of `parent` starts.
    pub fn slack_replies(&self, user: &str, text: &str, parent: &str) -> String {
        let mut state = lock(&self.state);
        state.next += 1;
        let ts = stamp(state.next);
        state.slack_event(json!({
            "type": "message", "user": user, "text": escaped(text), "ts": ts, "event_ts": ts,
            "thread_ts": parent, "channel": known::SLACK_CHANNEL, "channel_type": "channel",
        }));
        drop(state);
        self.slack_wakes();
        ts
    }
    /// The same, with a file: its name, media type and bytes.
    pub fn slack_sends(
        &self,
        user: &str,
        text: &str,
        private: bool,
        file: Option<(&str, &str, &[u8])>,
    ) -> String {
        let mut state = lock(&self.state);
        state.next += 1;
        let ts = stamp(state.next);
        let mut event = json!({
            "type": "message", "user": user, "text": escaped(text), "ts": ts, "event_ts": ts,
            "channel": if private { direct(user) } else { known::SLACK_CHANNEL.into() },
            "channel_type": if private { "im" } else { "channel" },
        });
        if let Some((name, media_type, bytes)) = file {
            let path = format!("/files-pri/{}-F{:010}/{name}", known::TEAM, state.next);
            event["subtype"] = "file_share".into();
            event["files"] = json!([{
                "id": format!("F{:010}", state.next), "name": name, "mimetype": media_type,
                "size": bytes.len(), "url_private": format!("{}{path}", state.slack.files),
            }]);
            state.media.insert(path, bytes.to_vec());
        }
        state.slack_event(event);
        drop(state);
        self.slack_wakes();
        ts
    }
    /// Slack tells the app of a message its own bot posted.
    pub fn slack_echoes(&self, post: &Posted) {
        lock(&self.state).slack_event(json!({
            "type": "message", "user": "U0BRIDGE", "bot_id": "B0BRIDGE", "app_id": known::APP,
            "text": escaped(&post.text), "ts": post.id, "event_ts": post.id, "channel": post.to,
            "channel_type": "channel",
        }));
        self.slack_wakes();
    }
    /// `user` uses a slash command in the channel.
    pub fn slack_command(&self, user: &str, command: &str, text: &str) {
        lock(&self.state).slack_envelope(
            "slash_commands",
            json!({
                "team_id": known::TEAM, "team_domain": "acme", "channel_id": known::SLACK_CHANNEL,
                "channel_name": "ops", "user_id": user, "user_name": user, "command": command,
                "text": text, "api_app_id": known::APP,
            }),
        );
        self.slack_wakes();
    }
    /// The last envelope comes again as if its acknowledgment had been lost.
    pub fn slack_repeats(&self) {
        {
            let mut state = lock(&self.state);
            let mut again = state.slack.last.clone().expect("something was sent");
            again.id = random_hex();
            again.sent = Instant::now();
            again.frame["envelope_id"] = again.id.clone().into();
            again.frame["retry_attempt"] = 1.into();
            again.frame["retry_reason"] = "timeout".into();
            state.slack.waiting.push(again);
        }
        self.slack_wakes();
    }
    /// How long each acknowledged envelope waited, and how many still wait.
    pub fn slack_acknowledged(&self) -> (Vec<std::time::Duration>, usize) {
        let state = lock(&self.state);
        (state.slack.acknowledged.clone(), state.slack.waiting.len())
    }
    fn slack_wakes(&self) {
        let gateway = self.gateway.as_ref().expect("Slack has a socket");
        let _ = gateway.dispatch.send((0, Value::Null));
    }
}

/// One connection: a ticket used once, a greeting, then envelopes and what acknowledges them, until
/// Slack asks for a new one.
pub(super) async fn converse(
    tcp: tokio::net::TcpStream,
    acceptor: tokio_rustls::TlsAcceptor,
    state: Arc<Mutex<Inner>>,
    mut events: broadcast::Receiver<(u64, Value)>,
    mut dropped: watch::Receiver<u64>,
) -> Option<()> {
    let tls = acceptor.accept(tcp).await.ok()?;
    let admits = state.clone();
    // The library fixes the type of a refusal.
    #[allow(clippy::result_large_err)]
    let admit = move |request: &server::Request, response: server::Response| {
        let ticket = request.uri().query().and_then(|query| {
            url::form_urlencoded::parse(query.as_bytes())
                .find(|(name, _)| name == "ticket")
                .map(|(_, ticket)| ticket.into_owned())
        });
        let mut state = lock(&admits);
        let held = state
            .slack
            .tickets
            .iter()
            .position(|held| Some(held) == ticket.as_ref());
        let Some(held) = held else {
            let mut refusal = server::ErrorResponse::new(None);
            *refusal.status_mut() = StatusCode::UNAUTHORIZED;
            return Err(refusal);
        };
        state.slack.tickets.remove(held);
        state.identified += 1;
        Ok(response)
    };
    let mut socket = tokio_tungstenite::accept_hdr_async(tls, admit).await.ok()?;
    let text = |value: &Value| Message::Text(value.to_string().into());
    socket
        .send(text(&json!({
            "type": "hello", "num_connections": 1, "connection_info": {"app_id": known::APP},
        })))
        .await
        .ok()?;
    let mut sent = std::collections::BTreeSet::new();
    loop {
        let unsent: Vec<Envelope> = lock(&state)
            .slack
            .waiting
            .iter()
            .filter(|envelope| !sent.contains(&envelope.id))
            .cloned()
            .collect();
        // Check after taking the snapshot. A wake for a later message can
        // race the disconnect, but that message belongs to the next socket.
        if dropped.has_changed().unwrap_or(true) {
            break;
        }
        for envelope in unsent {
            socket.send(text(&envelope.frame)).await.ok()?;
            sent.insert(envelope.id);
        }
        tokio::select! {
            _ = dropped.changed() => break,
            event = events.recv() => {
                event.ok()?;
            }
            frame = socket.next() => {
                let frame: Value = serde_json::from_slice(&frame?.ok()?.into_data()).ok()?;
                let mut state = lock(&state);
                let slack = &mut state.slack;
                if let Some(at) = slack
                    .waiting
                    .iter()
                    .position(|envelope| frame["envelope_id"] == envelope.id)
                {
                    let envelope = slack.waiting.remove(at);
                    slack.acknowledged.push(envelope.sent.elapsed());
                }
            }
        }
    }
    let goodbye = json!({"type": "disconnect", "reason": "refresh_requested"});
    let _ = socket.send(text(&goodbye)).await;
    let _ = socket.close(None).await;
    None
}
