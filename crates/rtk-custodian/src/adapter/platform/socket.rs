use super::*;
use crate::adapter::slack_sockets;
use rtk_env::log::{Step, note};
use rtk_net::{HttpRequest, Limits, SendProgress, WebSocket, WebSocketMessage};
use serde_json::{Value, json};

/// One queued event: the frame as it was received, then the event a use returns, or why the
/// session ended.
type Queued = (Vec<u8>, Result<Vec<u8>>);

/// What a session read that no queued event carries (control frames, ping and pong payloads),
/// each frame as it arrived, while its uses keep what they receive for a Tier L release's check
/// (§7.11 Tier L). The next use of the session takes it all, whatever that use returns.
#[derive(Default)]
struct Unqueued {
    frames: Vec<Vec<u8>>,
    bytes: usize,
}
type Held = Arc<std::sync::Mutex<Unqueued>>;

/// The most a session holds outside its queued events before a use takes it: four of its
/// largest messages. Past it the session fails, and the use that takes the failure takes what
/// it held.
const MAX_UNQUEUED: usize = 4 * 256 * 1024;

/// Hold `frame` for the session's next use, when its uses keep what they receive.
fn hold(held: Option<&Held>, frame: Vec<u8>) -> Result<()> {
    let Some(held) = held else {
        return Ok(());
    };
    let mut held = held
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    held.bytes = held.bytes.saturating_add(frame.len());
    held.frames.push(frame);
    if held.bytes > MAX_UNQUEUED {
        return Err(Outcome::Overloaded.into());
    }
    Ok(())
}

/// Keep everything `held` holds, as it arrived, with the use that takes it (§7.11 Tier L).
fn keep_held(held: Option<&Held>, received: &crate::usepath::Received) {
    if let Some(held) = held {
        let taken = std::mem::take(
            &mut *held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for frame in &taken.frames {
            received.keep(frame);
        }
    }
}

pub(super) struct Session {
    events: tokio::sync::mpsc::Receiver<Queued>,
    acknowledgments: tokio::sync::mpsc::Sender<String>,
    /// A Slack event awaiting acknowledgment: its envelope, event and frame.
    pending: Option<(String, Vec<u8>, Vec<u8>)>,
    /// The last Discord event delivered: its cursor, event and frame.
    delivered: Option<(Cursor, Vec<u8>, Vec<u8>)>,
    /// What the session read and holds for its next use, when its uses keep what they receive.
    held: Option<Held>,
    /// The gateway ended the session for good; the next use opens another.
    over: bool,
    tasks: tokio::task::JoinSet<()>,
}
impl Session {
    pub(super) async fn shutdown(&mut self) {
        self.tasks.shutdown().await;
    }
    /// Keep everything the session holds, as it arrived, with this use (§7.11 Tier L).
    fn keep_held(&self, received: &crate::usepath::Received) {
        keep_held(self.held.as_ref(), received);
    }
    /// End a session that fails its use: stop its driver, so that nothing more is held, and keep
    /// with the use everything the session read and never handed over (§7.11 Tier L), the held
    /// frames and the frames of the events and failure it queued.
    async fn end(mut self, received: &crate::usepath::Received) {
        self.shutdown().await;
        self.keep_held(received);
        while let Ok((frame, _)) = self.events.try_recv() {
            received.keep(&frame);
        }
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.tasks.abort_all();
    }
}
struct Connected {
    socket: WebSocket,
    cursor: Option<Cursor>,
    heartbeat: Option<tokio::time::Interval>,
    awaiting_heartbeat: bool,
}
async fn send(socket: &mut WebSocket, value: &Value) -> Result<()> {
    let text = serde_json::to_string(value).map_err(|_| fixed_error())?;
    socket
        .send(WebSocketMessage::Text(text.into()), SendProgress::default())
        .await?;
    Ok(())
}
/// The next data frame as it was received, and what it says. Ping and pong payloads read on the
/// way, and the payload of a close frame that ends the session, are held for the session's next
/// use.
async fn receive(socket: &mut WebSocket, held: Option<&Held>) -> Result<(Vec<u8>, Result<Value>)> {
    for _ in 0..16 {
        let frame = match socket.receive().await? {
            Some(WebSocketMessage::Text(s)) => s.as_bytes().to_vec(),
            Some(WebSocketMessage::Binary(s)) => s.to_vec(),
            Some(WebSocketMessage::Ping(bytes)) => {
                hold(held, bytes.to_vec())?;
                socket
                    .send(WebSocketMessage::Pong(bytes), SendProgress::default())
                    .await?;
                continue;
            }
            Some(WebSocketMessage::Pong(bytes)) => {
                hold(held, bytes.to_vec())?;
                continue;
            }
            Some(WebSocketMessage::Close(close)) => {
                if let Some(close) = close {
                    let mut payload = u16::from(close.code).to_be_bytes().to_vec();
                    payload.extend_from_slice(close.reason.as_bytes());
                    hold(held, payload)?;
                }
                return Err(fixed_error());
            }
            Some(WebSocketMessage::Frame(_)) | None => return Err(fixed_error()),
        };
        let parsed = serde_json::from_slice(&frame).map_err(|_| fixed_error());
        return Ok((frame, parsed));
    }
    Err(fixed_error())
}
/// Discord's opening: read the gateway's hello, identify (or resume) with the token and start
/// the heartbeat it asks for.
async fn open_discord(
    socket: &mut WebSocket,
    value: &SecretValue,
    resume: Option<&Cursor>,
    received: &crate::usepath::Received,
    held: Option<&Held>,
) -> Result<tokio::time::Interval> {
    let (frame, hello) = receive(socket, held).await?;
    received.keep(&frame);
    let hello = hello?;
    if hello.get("op").and_then(Value::as_u64) != Some(10) {
        return Err(fixed_error());
    }
    let ms = hello
        .pointer("/d/heartbeat_interval")
        .and_then(Value::as_u64)
        .filter(|ms| (100..=120_000).contains(ms))
        .ok_or_else(fixed_error)?;
    let token = std::str::from_utf8(value.expose()).map_err(|_| outside())?;
    // Serialize the borrowed token straight into a zeroizing frame; do not first
    // clone it into a serde_json::Value or a second ordinary String.
    // JSON can expand each token byte to six bytes. Reserve the complete bounded
    // frame so reallocations cannot free a token-bearing intermediate allocation.
    let capacity = token
        .len()
        .checked_mul(6)
        .and_then(|n| n.checked_add(2048))
        .ok_or_else(outside)?;
    let mut identify = Zeroizing::new(Vec::with_capacity(capacity));
    identify.extend_from_slice(if resume.is_some() {
        b"{\"op\":6,\"d\":{\"token\":"
    } else {
        b"{\"op\":2,\"d\":{\"token\":"
    });
    serde_json::to_writer(&mut *identify, token).map_err(|_| fixed_error())?;
    if let Some(cursor) = resume {
        identify.extend_from_slice(b",\"session_id\":");
        serde_json::to_writer(&mut *identify, &cursor.session).map_err(|_| fixed_error())?;
        identify.extend_from_slice(format!(",\"seq\":{}}}}}", cursor.sequence).as_bytes());
    } else {
        identify.extend_from_slice(b",\"intents\":37377,\"properties\":{\"os\":\"linux\",\"browser\":\"ratatoskr\",\"device\":\"ratatoskr\"}}}");
    }
    let text = std::str::from_utf8(&identify).map_err(|_| fixed_error())?;
    // tungstenite owns a non-zeroizing frame copy (documented adapter limitation).
    socket
        .send(WebSocketMessage::Text(text.into()), SendProgress::default())
        .await?;
    drop(identify);
    let mut interval = tokio::time::interval(std::time::Duration::from_millis(ms));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    Ok(interval)
}
/// Discord shows a command as failed unless it is answered within three seconds, over its API and
/// not its gateway. The interaction's own short-lived token authorizes the answer, so the bot's
/// credential takes no part. It carries fixed words about the sender's own action and nothing of a
/// space, as a session's other acknowledgments do.
#[derive(Clone)]
struct Answers {
    network: rtk_net::Network,
    origin: String,
}
/// Answers being sent at once. More than this in three seconds is not people typing commands.
const ANSWERING: usize = 16;
impl Answers {
    /// The callback path and body of an interaction that needs one.
    fn to(&self, event: &Value) -> Option<(rtk_net::Destination, Vec<u8>)> {
        let field = |pointer: &str| {
            event
                .pointer(pointer)
                .and_then(Value::as_str)
                .filter(|value| {
                    !value.is_empty()
                        && value.len() <= 1024
                        && value
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_.=".contains(&b))
                })
        };
        let body = match event.pointer("/d/type").and_then(Value::as_u64)? {
            // A command, a component or a submitted form: a message only its sender sees.
            2 | 3 | 5 => json!({"type": 4, "data": {"content": PROPOSED, "flags": 64}}),
            // Autocomplete asks for choices while someone types, and there are none to offer.
            4 => json!({"type": 8, "data": {"choices": []}}),
            _ => return None,
        };
        let url = format!(
            "{}/api/v10/interactions/{}/{}/callback",
            self.origin,
            field("/d/id")?,
            field("/d/token")?
        );
        Some((
            rtk_net::Destination::parse(&url).ok()?,
            serde_json::to_vec(&body).ok()?,
        ))
    }
    /// Send it, once more if Discord was busy. A refusal is final: the interaction was answered
    /// before, or its three seconds are over.
    async fn send(self, destination: rtk_net::Destination, body: Vec<u8>) {
        let answer = async {
            for attempt in 1..=2_u32 {
                let mut request = HttpRequest::new(
                    http::Method::POST,
                    destination.clone(),
                    Zeroizing::new(body.clone()),
                );
                request.headers.insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/json"),
                );
                let sent = self
                    .network
                    .send(request, Limits::default(), SendProgress::default())
                    .await;
                match sent {
                    Ok(response) if response.status.is_success() => return,
                    Ok(response)
                        if response.status.is_server_error()
                            || response.status == http::StatusCode::TOO_MANY_REQUESTS =>
                    {
                        note!(
                            Warn,
                            Step::Bridge,
                            "Discord took no answer to an interaction now",
                            attempt,
                            status = response.status.as_u16()
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    }
                    Ok(response) => {
                        note!(
                            Refused,
                            Step::Bridge,
                            "Discord refused the answer to an interaction",
                            attempt,
                            status = response.status.as_u16()
                        );
                        return;
                    }
                    Err(error) => {
                        note!(
                            Warn,
                            Step::Bridge,
                            "the answer to a Discord interaction did not go out",
                            attempt,
                            outcome = rtk_types::HasOutcome::outcome(&error)
                        );
                    }
                }
            }
            note!(
                Error,
                Step::Bridge,
                "a Discord interaction was not answered; its sender sees it as failed"
            );
        };
        const LIMIT: std::time::Duration = std::time::Duration::from_secs(3);
        if tokio::time::timeout(LIMIT, answer).await.is_err() {
            note!(
                Error,
                Step::Bridge,
                "a Discord interaction was not answered in time",
                limit = LIMIT
            );
        }
    }
}
const NO_EVENT: &[u8] = br#"{"event":null,"acknowledge":null,"cursor":null}"#;
/// The gateway ended the session for good (Discord op 9, not resumable).
const INVALID_SESSION: &[u8] =
    br#"{"event":null,"acknowledge":null,"cursor":null,"invalid_session":true}"#;
fn json_cursor(cursor: &Option<Cursor>) -> Result<Vec<u8>> {
    serde_json::to_vec(&json!({"event":null,"acknowledge":null,"cursor":cursor}))
        .map_err(|_| fixed_error())
}
impl Custodian {
    pub(super) async fn platform_socket(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        session: Option<super::Session>,
    ) -> Result<(super::Session, Vec<u8>)> {
        let Request::Socket {
            acknowledge,
            resume,
        } = &plan.request
        else {
            return Err(outside());
        };
        let session = match session {
            // A session opened for uses that kept nothing, or one a Discord resume rewinds,
            // is replaced; what it held is kept with this use.
            Some(super::Session::Socket(s))
                if s.over
                    || s.held.is_some() != received.keeps()
                    || plan.platform == "discord"
                        && s.delivered.as_ref().is_some_and(|(last, _, _)| {
                            resume.as_ref().is_some_and(|cursor| {
                                cursor.session != last.session || cursor.sequence < last.sequence
                            })
                        }) =>
            {
                s.keep_held(received);
                drop(s);
                None
            }
            other => other,
        };
        let mut session = match session {
            Some(super::Session::Socket(s)) => s,
            _ => {
                self.socket_open(plan, dest, value, received, resume.as_ref())
                    .await?
            }
        };
        if plan.platform == "discord"
            && resume.is_none()
            && let Some((_, body, frame)) = &session.delivered
        {
            received.keep(frame);
            session.keep_held(received);
            let body = body.clone();
            return Ok((super::Session::Socket(session), body));
        }
        if let Some((id, body, frame)) = &session.pending {
            if acknowledge.as_ref() != Some(id) {
                received.keep(frame);
                session.keep_held(received);
                let body = body.clone();
                return Ok((super::Session::Socket(session), body));
            }
            if session.acknowledgments.try_send(id.clone()).is_err() {
                // The session ended before the acknowledgment: what it read since, and why it
                // ended, go with the failure (§7.11 Tier L).
                session.end(received).await;
                return Err(fixed_error());
            }
            session.pending = None;
        }
        let next =
            tokio::time::timeout(std::time::Duration::from_secs(15), session.events.recv()).await;
        // What the session held while this use waited is kept with it, whatever it returns, and
        // so is the frame of the event or failure it takes, before the event is read (§7.11
        // Tier L).
        session.keep_held(received);
        let (frame, body) = match next {
            Ok(Some((frame, body))) => {
                received.keep(&frame);
                (frame, body?)
            }
            Ok(None) => return Err(fixed_error()),
            Err(_) => (Vec::new(), NO_EVENT.to_vec()),
        };
        if body.as_slice() == INVALID_SESSION {
            session.over = true;
            return Ok((super::Session::Socket(session), body));
        }
        if body.as_slice() == NO_EVENT {
            return Ok((super::Session::Socket(session), body));
        }
        if plan.platform == "slack" {
            let json: Value = serde_json::from_slice(&body).map_err(|_| fixed_error())?;
            let id = json
                .get("acknowledge")
                .and_then(Value::as_str)
                .ok_or_else(fixed_error)?;
            session.pending = Some((id.into(), body.clone(), frame));
        } else {
            let json: Value = serde_json::from_slice(&body).map_err(|_| fixed_error())?;
            let cursor =
                serde_json::from_value(json.get("cursor").cloned().ok_or_else(fixed_error)?)
                    .map_err(|_| fixed_error())?;
            session.delivered = Some((cursor, body.clone(), frame));
        }
        Ok((super::Session::Socket(session), body))
    }
    async fn socket_open(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        resume: Option<&Cursor>,
    ) -> Result<Session> {
        // The one address the policy names, or none where Slack may name any host of its own. That
        // host is good only under a certificate valid for its name.
        let gateway = if plan.platform == "slack" && plan.gateway == slack_sockets::SLACK_SOCKETS {
            if plan.gateway_pin != [0; 32] {
                return Err(outside());
            }
            None
        } else {
            let gateway = rtk_net::Destination::parse(&plan.gateway)?;
            if gateway.protocol() != rtk_net::Protocol::Wss {
                return Err(outside());
            }
            Some(gateway)
        };
        let url = if plan.platform == "slack" {
            let (status, body) = self
                .platform_http(
                    plan,
                    dest,
                    value,
                    received,
                    "POST",
                    "/api/apps.connections.open",
                    "application/x-www-form-urlencoded",
                    Vec::new(),
                )
                .await?;
            if status != 200 {
                return Err(fixed_error());
            }
            let reply: Value = serde_json::from_slice(&body).map_err(|_| fixed_error())?;
            if reply.get("ok") != Some(&Value::Bool(true)) {
                return Err(fixed_error());
            }
            let url = reply
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(fixed_error)?;
            let actual = rtk_net::Destination::parse(url)?;
            let allowed = match &gateway {
                Some(gateway) => {
                    actual.origin() == gateway.origin()
                        && actual.protocol() == rtk_net::Protocol::Wss
                }
                None => slack_sockets::named(&actual),
            };
            if !allowed {
                return Err(outside());
            }
            url.to_owned()
        } else {
            plan.gateway.clone()
        };
        let network = self
            .network(Some(plan.gateway_pin))
            .ok_or(Error::from(Outcome::CapabilityAbsent))?;
        let mut socket = network
            .connect_websocket(
                rtk_net::Destination::parse(&url)?,
                Limits {
                    absolute: rtk_types::DurationMs::from_mins(3),
                    request_bytes: 16 * 1024,
                    response_bytes: 256 * 1024,
                    ..Default::default()
                },
                SendProgress::default(),
            )
            .await?;
        let held = received.keeps().then(Held::default);
        let mut heartbeat = None;
        if plan.platform == "discord" {
            match open_discord(&mut socket, value, resume, received, held.as_ref()).await {
                Ok(interval) => heartbeat = Some(interval),
                Err(error) => {
                    // What the gateway sent before the opening failed goes with the failure
                    // (§7.11 Tier L).
                    keep_held(held.as_ref(), received);
                    return Err(error);
                }
            }
        }
        let resume_cursor = resume.cloned();
        let (events_tx, events) = tokio::sync::mpsc::channel(4);
        let (acknowledgments, acknowledgments_rx) = tokio::sync::mpsc::channel(4);
        let mut tasks = tokio::task::JoinSet::new();
        let slack = plan.platform == "slack";
        let answers = match dest {
            Destination::Origin {
                origin,
                identity_pin,
            } if !slack => self.network(Some(*identity_pin)).map(|network| Answers {
                network,
                origin: origin.trim_end_matches('/').to_owned(),
            }),
            _ => None,
        };
        let driver_held = held.clone();
        tasks.spawn(async move {
            let connected = Connected {
                socket,
                cursor: resume_cursor,
                heartbeat,
                awaiting_heartbeat: false,
            };
            // The frame being read when the session failed goes with the failure. When the
            // queue is full, the failure cannot go, and the session holds the frame instead.
            let mut frame = Vec::new();
            if let Err(error) = drive(
                connected,
                slack,
                answers,
                &events_tx,
                acknowledgments_rx,
                &mut frame,
                driver_held.as_ref(),
            )
            .await
                && let Err(full) = events_tx.try_send((frame, Err(error)))
            {
                let _ = hold(driver_held.as_ref(), full.into_inner().0);
            }
        });
        Ok(Session {
            events,
            acknowledgments,
            pending: None,
            delivered: None,
            held,
            over: false,
            tasks,
        })
    }
}

// The session owns this task. Heartbeats continue while its client seals an event or uploads
// an attachment. Full queues close the session; the caller resumes from its committed cursor.
// An event is scrubbed, or kept for a Tier L release's check, when a use returns it; a frame
// that queues no event is held for the session's next use (`held`) while its uses keep what
// they receive.
async fn drive(
    mut state: Connected,
    slack: bool,
    answers: Option<Answers>,
    events: &tokio::sync::mpsc::Sender<Queued>,
    mut acks: tokio::sync::mpsc::Receiver<String>,
    frame: &mut Vec<u8>,
    held: Option<&Held>,
) -> Result<()> {
    let mut outstanding = std::collections::BTreeSet::new();
    // Dropped with the session, so an answer never outlives it.
    let mut answering = tokio::task::JoinSet::new();
    loop {
        while answering.try_join_next().is_some() {}
        let json = tokio::select! {
            acknowledgment=acks.recv() => {
                let id=acknowledgment.ok_or_else(fixed_error)?;
                if !outstanding.remove(&id) {return Err(fixed_error());}
                send(&mut state.socket,&json!({"envelope_id":id})).await?;
                continue;
            }
            event=receive(&mut state.socket, held) => {
                let (received, parsed) = event?;
                *frame = received;
                parsed?
            }
            _=async {match &mut state.heartbeat {Some(tick)=>{tick.tick().await;},None=>std::future::pending::<()>().await}} => {
                if state.awaiting_heartbeat {return Err(fixed_error());}
                send(&mut state.socket,&json!({"op":1,"d":state.cursor.as_ref().map(|c|c.sequence)})).await?;
                state.awaiting_heartbeat=true;
                continue;
            }
        };
        let body = if slack {
            match json.get("type").and_then(Value::as_str) {
                Some("hello") => {
                    hold(held, std::mem::take(frame))?;
                    continue;
                }
                Some("events_api" | "slash_commands" | "interactive") => {}
                _ => return Err(fixed_error()),
            }
            let id = json
                .get("envelope_id")
                .and_then(Value::as_str)
                .ok_or_else(fixed_error)?;
            atom(id, 256)?;
            if outstanding.len() >= 4 {
                return Err(Outcome::Overloaded.into());
            }
            outstanding.insert(id.to_owned());
            serde_json::to_vec(&json!({"event":json.get("payload").ok_or_else(fixed_error)?,"acknowledge":id,"cursor":null})).map_err(|_|fixed_error())?
        } else {
            match json.get("op").and_then(Value::as_u64) {
                Some(11) => {
                    state.awaiting_heartbeat = false;
                    hold(held, std::mem::take(frame))?;
                    continue;
                }
                Some(1) => {
                    hold(held, std::mem::take(frame))?;
                    send(
                        &mut state.socket,
                        &json!({"op":1,"d":state.cursor.as_ref().map(|c|c.sequence)}),
                    )
                    .await?;
                    continue;
                }
                Some(9) if json.get("d") == Some(&Value::Bool(false)) => {
                    // The session is gone for good: a resume would be refused every time. The
                    // caller forgets the cursor, and the next session identifies anew.
                    hold(held, std::mem::take(frame))?;
                    let _ = events.try_send((Vec::new(), Ok(INVALID_SESSION.to_vec())));
                    return Ok(());
                }
                Some(0) => {
                    let sequence = json
                        .get("s")
                        .and_then(Value::as_u64)
                        .ok_or_else(fixed_error)?;
                    let kind = json
                        .get("t")
                        .and_then(Value::as_str)
                        .ok_or_else(fixed_error)?;
                    if kind == "READY" {
                        let id = json
                            .pointer("/d/session_id")
                            .and_then(Value::as_str)
                            .ok_or_else(fixed_error)?;
                        atom(id, 256)?;
                        state.cursor = Some(Cursor {
                            session: id.into(),
                            sequence,
                        });
                    } else if let Some(cursor) = &mut state.cursor {
                        if sequence <= cursor.sequence {
                            return Err(fixed_error());
                        }
                        cursor.sequence = sequence;
                    } else {
                        return Err(fixed_error());
                    }
                    if kind == "READY" {
                        // Handed over before any message, so a session that ends while its
                        // channel is quiet still resumes and misses nothing said in between.
                        json_cursor(&state.cursor)?
                    } else if !matches!(kind, "MESSAGE_CREATE" | "INTERACTION_CREATE") {
                        hold(held, std::mem::take(frame))?;
                        continue;
                    } else {
                        let interaction = kind == "INTERACTION_CREATE";
                        if interaction
                            && answering.len() < ANSWERING
                            && let Some(answers) = &answers
                            && let Some((destination, body)) = answers.to(&json)
                        {
                            answering.spawn(answers.clone().send(destination, body));
                        }
                        // Someone still typing has asked for nothing.
                        if interaction && json.pointer("/d/type").and_then(Value::as_u64) == Some(4)
                        {
                            hold(held, std::mem::take(frame))?;
                            continue;
                        }
                        serde_json::to_vec(
                            &json!({"event":json,"acknowledge":null,"cursor":state.cursor}),
                        )
                        .map_err(|_| fixed_error())?
                    }
                }
                // The gateway asks for a new connection (7), or refuses a resume it may accept
                // later (9 with `true`): the next session resumes from the committed cursor.
                _ => return Err(fixed_error()),
            }
        };
        if let Err(full) = events.try_send((std::mem::take(frame), Ok(body))) {
            // The full queue refuses the event: its frame goes with the failure.
            *frame = full.into_inner().0;
            return Err(Outcome::Overloaded.into());
        }
    }
}
