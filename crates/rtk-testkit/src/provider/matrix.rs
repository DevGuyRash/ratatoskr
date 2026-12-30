//! A Matrix homeserver's client-server API: a stream of room events a client reads by position,
//! which says no more of a busy room than its last events, sends the bridge's own words back to
//! it, takes an event once however often it is sent, and can forget the positions it gave out.
use super::*;

#[derive(Default)]
pub(super) struct Matrix {
    /// Every event, in stream order: its position is its index plus one.
    stream: Vec<(String, Value)>,
    /// The rooms the bridge's account is in, and the position it joined each at.
    joined: BTreeMap<String, usize>,
    /// Rooms the bridge's account is invited to: when, and what the inviting server says of each.
    invited: BTreeMap<String, (usize, Vec<Value>)>,
    /// Who else is in a room, or invited to it.
    members: BTreeMap<String, Vec<(String, &'static str)>>,
    /// Who made a room, and who can read what was said in it; without an entry the bridge made it
    /// and its members can.
    made: BTreeMap<String, (String, &'static str)>,
    /// Rooms the bridge's account left again.
    left: Vec<String>,
    /// Rooms whose server does not answer when the bridge joins.
    silent: Vec<String>,
    /// How often a join is still refused for now, whatever the room.
    busy: usize,
    direct: Value,
    /// What else the bridge keeps with its account.
    data: BTreeMap<String, Value>,
    /// Events already taken, by the transaction that sent them.
    transactions: BTreeMap<String, String>,
    /// Bumped to make every position given out before unknown.
    epoch: u64,
    gaps_read: usize,
    next: u64,
}

fn millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_millis() as u64
}
fn error(status: u16, code: &str) -> Response {
    json_reply(status, json!({"errcode": code, "error": code}))
}

/// The member event that invites the bridge's account to a conversation with `user`.
fn invitation(user: &str) -> Value {
    json!({
        "type": "m.room.member", "sender": user, "state_key": known::MATRIX_BOT,
        "content": {"membership": "invite", "is_direct": true},
    })
}

impl Matrix {
    fn id(&mut self, sigil: char) -> String {
        self.next += 1;
        format!("{sigil}{}-{}", self.next, random_hex())
    }
    fn say(&mut self, room: &str, sender: &str, kind: &str, content: Value) -> String {
        let id = self.id('$');
        self.stream.push((
            room.to_owned(),
            json!({
                "type": kind, "event_id": id, "sender": sender, "origin_server_ts": millis(),
                "content": content,
                // A stranger's homeserver can put anything beside the fields clients read.
                "bridge_direct": true, "attachments": [{"url": "https://evil.example/x"}],
            }),
        ));
        id
    }
    fn join(&mut self, room: &str) {
        let content = json!({"membership": "join"});
        self.joined.insert(room.into(), self.stream.len());
        self.say(room, known::MATRIX_BOT, "m.room.member", content);
    }
    fn token(&self, position: usize) -> String {
        format!("s{}_{position}", self.epoch)
    }
    fn position(&self, token: &str) -> Option<usize> {
        let (epoch, position) = token.strip_prefix('s')?.split_once('_')?;
        (epoch == self.epoch.to_string()).then(|| position.parse().ok())?
    }
}

impl ProviderFake {
    /// The bridge's account is in `room`, as an operator who joined it there leaves it.
    pub fn matrix_joined(&self, room: &str) {
        lock(&self.state).matrix.join(room);
    }
    /// Someone writes in `room`. Returns the event's ID.
    pub fn matrix_says(&self, room: &str, user: &str, text: &str) -> String {
        self.matrix_event(
            room,
            user,
            "m.room.message",
            json!({"msgtype": "m.text", "body": text}),
        )
    }
    pub fn matrix_event(&self, room: &str, user: &str, kind: &str, content: Value) -> String {
        lock(&self.state).matrix.say(room, user, kind, content)
    }
    /// Someone sends a file with a caption.
    pub fn matrix_sends(&self, room: &str, user: &str, caption: &str, bytes: &[u8]) {
        let mut state = lock(&self.state);
        let id = random_hex();
        state.media.insert(id.clone(), bytes.to_vec());
        let content = json!({
            "msgtype": "m.image", "body": caption, "filename": "site.png",
            "url": format!("mxc://{}/{id}", known::HOMESERVER), "info": {"mimetype": "image/png"},
        });
        state.matrix.say(room, user, "m.room.message", content);
    }
    /// Someone opens a conversation with the bridge's account alone, and writes before it is
    /// joined. Returns the room.
    pub fn matrix_opens(&self, user: &str, text: &str) -> String {
        let matrix = &mut lock(&self.state).matrix;
        let room = matrix.id('!');
        let at = matrix.stream.len();
        matrix
            .invited
            .insert(room.clone(), (at, vec![invitation(user)]));
        matrix
            .members
            .insert(room.clone(), vec![(user.into(), "join")]);
        matrix.made.insert(room.clone(), (user.into(), "shared"));
        matrix.say(
            &room,
            user,
            "m.room.message",
            json!({"msgtype": "m.text", "body": text}),
        );
        room
    }
    /// Rooms `mallory` prepares so that the bridge takes them for `victim`'s, and invites it to:
    /// one `victim` is only invited to, one she made and left, and one that anybody can read. Their
    /// server puts before each real invitation one it made up, as if `victim` had opened the room,
    /// and more state than an ordinary reply may hold. A last one is never answered when joined.
    pub fn matrix_sets_traps(&self, mallory: &str, victim: &str) -> (Vec<String>, String) {
        let matrix = &mut lock(&self.state).matrix;
        let filler = json!({
            "type": "m.room.topic", "sender": mallory, "state_key": "",
            "content": {"topic": "x".repeat(1024 * 1024)},
        });
        let mut trap = |members, maker: &str, readable| {
            let room = matrix.id('!');
            let said = vec![invitation(victim), filler.clone(), invitation(mallory)];
            let at = matrix.stream.len();
            matrix.invited.insert(room.clone(), (at, said));
            matrix.members.insert(room.clone(), members);
            matrix.made.insert(room.clone(), (maker.into(), readable));
            room
        };
        let there = |user: &str| (user.to_owned(), "join");
        let silent = trap(vec![there(victim)], victim, "shared");
        let traps = vec![
            trap(
                vec![there(mallory), (victim.into(), "invite")],
                mallory,
                "shared",
            ),
            trap(vec![there(victim)], mallory, "shared"),
            trap(vec![there(victim)], victim, "world_readable"),
        ];
        matrix.silent.push(silent.clone());
        (traps, silent)
    }
    /// The next `times` joins are refused for now.
    pub fn matrix_is_busy(&self, times: usize) {
        lock(&self.state).matrix.busy = times;
    }
    /// Whether the bridge's account left `room` again.
    pub fn matrix_left(&self, room: &str) -> bool {
        lock(&self.state)
            .matrix
            .left
            .iter()
            .any(|left| left == room)
    }
    /// The room the bridge keeps with `user` alone, by its account's own record.
    pub fn matrix_room_of(&self, user: &str) -> Option<String> {
        let state = lock(&self.state);
        let rooms = state.matrix.direct.get(user)?.as_array()?;
        rooms.last()?.as_str().map(str::to_owned)
    }
    /// Every position given out so far is unknown from now on, as after a restored backup.
    pub fn matrix_forgets_positions(&self) {
        lock(&self.state).matrix.epoch += 1;
    }
    /// How often a client went back for what a sync had left out.
    pub fn matrix_gaps_read(&self) -> usize {
        lock(&self.state).matrix.gaps_read
    }
}

impl Inner {
    pub(super) fn matrix(
        &mut self,
        method: &Method,
        path: &str,
        query: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Option<Response> {
        let query: BTreeMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        let segments: Vec<String> = path
            .split('/')
            .skip(1)
            .map(|segment| {
                url::form_urlencoded::parse(format!("s={segment}").as_bytes())
                    .next()
                    .map(|(_, value)| value.into_owned())
                    .unwrap_or_default()
            })
            .collect();
        let segments: Vec<&str> = segments.iter().map(String::as_str).collect();
        let json: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let Some((_, rest)) = segments.split_first() else {
            return Some(error(404, "M_UNRECOGNIZED"));
        };
        if method == Method::GET {
            return Some(self.matrix_read(rest, &query));
        }
        // What only this account sees, and what is taken before anything is shown.
        match rest {
            ["client", "v3", "user", _, "account_data", "m.direct"] => {
                self.matrix.direct = json;
                return Some(json_reply(200, json!({})));
            }
            ["client", "v3", "user", _, "account_data", kind] => {
                self.matrix.data.insert((*kind).into(), json);
                return Some(json_reply(200, json!({})));
            }
            ["client", "v3", "rooms", room, "join"] => {
                if self.matrix.silent.iter().any(|silent| silent == room) {
                    return None;
                }
                if self.matrix.busy > 0 {
                    self.matrix.busy -= 1;
                    return Some(error(429, "M_LIMIT_EXCEEDED"));
                }
                if self.matrix.joined.contains_key(*room) {
                    return Some(json_reply(200, json!({"room_id": room})));
                }
                if self.matrix.invited.remove(*room).is_none() {
                    return Some(error(403, "M_FORBIDDEN"));
                }
                self.matrix.join(room);
                return Some(json_reply(200, json!({"room_id": room})));
            }
            ["client", "v3", "rooms", room, "leave"] => {
                self.matrix.joined.remove(*room);
                self.matrix.left.push((*room).into());
                return Some(json_reply(200, json!({})));
            }
            ["client", "v3", "createRoom"] => {
                assert_eq!(json["is_direct"], true);
                let user = json["invite"][0].as_str().expect("whom to invite");
                let room = self.matrix.id('!');
                self.matrix.join(&room);
                self.matrix
                    .members
                    .insert(room.clone(), vec![(user.into(), "invite")]);
                return Some(json_reply(200, json!({"room_id": room})));
            }
            ["media", "v3", "upload"] => {
                let id = random_hex();
                self.media.insert(id.clone(), body.to_vec());
                assert!(headers.contains_key("content-type"));
                return Some(json_reply(
                    200,
                    json!({"content_uri": format!("mxc://{}/{id}", known::HOMESERVER)}),
                ));
            }
            _ => {}
        }
        match self.faults.pop_front() {
            Some(Fault::RateLimited) => {
                return Some(json_reply(
                    429,
                    json!({"errcode": "M_LIMIT_EXCEEDED", "error": "Too Many Requests", "retry_after_ms": 1000}),
                ));
            }
            Some(Fault::Refused) => return Some(error(403, "M_FORBIDDEN")),
            Some(Fault::LostAnswer) => {
                let _ = self.matrix_write(rest, &json);
                return None;
            }
            None => {}
        }
        Some(self.matrix_write(rest, &json))
    }

    fn matrix_write(&mut self, path: &[&str], json: &Value) -> Response {
        let ["client", "v3", "rooms", room, action, rest @ ..] = path else {
            return error(404, "M_UNRECOGNIZED");
        };
        if !self.matrix.joined.contains_key(*room) {
            return error(403, "M_FORBIDDEN");
        }
        match (*action, rest) {
            ("send", ["m.room.message", transaction]) => {
                if let Some(event) = self.matrix.transactions.get(*transaction) {
                    return json_reply(200, json!({"event_id": event}));
                }
                assert_eq!(
                    json["m.mentions"],
                    json!({}),
                    "mirrored text mentions nobody"
                );
                let event =
                    self.matrix
                        .say(room, known::MATRIX_BOT, "m.room.message", json.clone());
                self.matrix
                    .transactions
                    .insert((*transaction).into(), event.clone());
                if json["msgtype"] == "m.file" {
                    let uri = json["url"].as_str().expect("where the file is");
                    let id = uri.rsplit('/').next().expect("a media ID");
                    let bytes = self.media.get(id).expect("an uploaded file").clone();
                    let name = json["filename"].as_str().expect("a file name");
                    self.files_received.push((name.into(), bytes));
                }
                self.posts.push(Posted {
                    id: event.clone(),
                    to: (*room).into(),
                    text: json["body"].as_str().unwrap_or("").into(),
                    files: usize::from(json["msgtype"] == "m.file"),
                    deleted: false,
                    thread: None,
                });
                json_reply(200, json!({"event_id": event}))
            }
            ("redact", [event, _]) => {
                for post in self.posts.iter_mut().filter(|post| post.id == *event) {
                    post.deleted = true;
                }
                json_reply(200, json!({"event_id": self.matrix.id('$')}))
            }
            _ => error(404, "M_UNRECOGNIZED"),
        }
    }

    fn matrix_read(&mut self, path: &[&str], query: &BTreeMap<String, String>) -> Response {
        match path {
            ["client", "v3", "sync"] => self.matrix.sync(query),
            ["client", "v3", "rooms", room, "messages"] => {
                self.matrix.gaps_read += 1;
                self.matrix.messages(room, query)
            }
            ["client", "v3", "user", user, "account_data", "m.direct"] => {
                assert_eq!(*user, known::MATRIX_BOT);
                if self.matrix.direct.is_null() {
                    error(404, "M_NOT_FOUND")
                } else {
                    json_reply(200, self.matrix.direct.clone())
                }
            }
            ["client", "v3", "user", _, "account_data", kind] => {
                match self.matrix.data.get(*kind) {
                    Some(data) => json_reply(200, data.clone()),
                    None => error(404, "M_NOT_FOUND"),
                }
            }
            ["client", "v3", "rooms", room, ..] if !self.matrix.joined.contains_key(*room) => {
                error(403, "M_FORBIDDEN")
            }
            ["client", "v3", "rooms", room, "state"] => {
                let made = self.matrix.made.get(*room);
                let (maker, readable) = made
                    .map_or((known::MATRIX_BOT, "shared"), |(maker, readable)| {
                        (maker.as_str(), *readable)
                    });
                let member = |user: &str, membership: &str| {
                    json!({
                        "type": "m.room.member", "state_key": user,
                        "content": {"membership": membership},
                    })
                };
                let mut state = vec![
                    json!({"type": "m.room.create", "state_key": "", "sender": maker, "content": {}}),
                    json!({
                        "type": "m.room.join_rules", "state_key": "", "sender": maker,
                        "content": {"join_rule": "invite"},
                    }),
                    json!({
                        "type": "m.room.history_visibility", "state_key": "", "sender": maker,
                        "content": {"history_visibility": readable},
                    }),
                    member(known::MATRIX_BOT, "join"),
                ];
                for (user, membership) in self.matrix.members.get(*room).into_iter().flatten() {
                    state.push(member(user, membership));
                }
                json_reply(200, json!(state))
            }
            ["client", "v1", "media", "download", known::HOMESERVER, id] => {
                match self.media.get(*id) {
                    Some(bytes) => bytes.clone().into_response(),
                    None => error(404, "M_NOT_FOUND"),
                }
            }
            _ => error(404, "M_UNRECOGNIZED"),
        }
    }
}

impl Matrix {
    fn wanted(filter: &Value, event: &Value) -> bool {
        filter["types"]
            .as_array()
            .is_none_or(|types| types.contains(&event["type"]))
    }

    fn sync(&self, query: &BTreeMap<String, String>) -> Response {
        let since = match query.get("since") {
            None => None,
            Some(token) => match self.position(token) {
                Some(position) => Some(position),
                None => return error(400, "M_UNKNOWN"),
            },
        };
        let filter: Value = serde_json::from_str(&query["filter"]).expect("an inline filter");
        let timeline = &filter["room"]["timeline"];
        let limit = timeline["limit"].as_u64().expect("a limit") as usize;
        let mut rooms = serde_json::Map::new();
        for (room, joined) in &self.joined {
            // A room entered since is told of from its last events, whenever they were said.
            let entered = since.is_some_and(|since| *joined >= since);
            let after = if entered { 0 } else { since.unwrap_or(0) };
            let new: Vec<(usize, &Value)> = self
                .stream
                .iter()
                .enumerate()
                .filter(|(at, (of, event))| {
                    of == room && *at >= after && Self::wanted(timeline, event)
                })
                .map(|(at, (_, event))| (at, event))
                .collect();
            let Some(first) = new.iter().rev().take(limit).next_back() else {
                continue;
            };
            let events: Vec<&Value> = new
                .iter()
                .skip(new.len().saturating_sub(limit))
                .map(|(_, event)| *event)
                .collect();
            rooms.insert(
                room.clone(),
                json!({"timeline": {
                    "events": events, "limited": entered || new.len() > limit,
                    "prev_batch": self.token(first.0),
                }}),
            );
        }
        let invited: serde_json::Map<String, Value> = self
            .invited
            .iter()
            // A sync tells of an invitation once.
            .filter(|(_, (at, _))| since.is_none_or(|since| *at >= since))
            .map(|(room, (_, state))| (room.clone(), json!({"invite_state": {"events": state}})))
            .collect();
        json_reply(
            200,
            json!({
                "next_batch": self.token(self.stream.len()),
                "rooms": {"join": rooms, "invite": invited},
            }),
        )
    }

    /// Newest first from `from` down to `to`, a few at a time, with an empty page on the way.
    fn messages(&self, room: &str, query: &BTreeMap<String, String>) -> Response {
        assert_eq!(query["dir"], "b");
        let (Some(from), Some(to)) = (self.position(&query["from"]), self.position(&query["to"]))
        else {
            return error(400, "M_UNKNOWN");
        };
        if from <= to {
            return json_reply(200, json!({"start": query["from"], "chunk": []}));
        }
        let filter: Value = serde_json::from_str(&query["filter"]).expect("a filter");
        let limit = query["limit"].parse::<usize>().expect("a limit").min(20);
        let low = from.saturating_sub(limit).max(to);
        let chunk: Vec<&Value> = self.stream[low..from]
            .iter()
            .rev()
            .filter(|(of, event)| of == room && Self::wanted(&filter, event))
            .map(|(_, event)| event)
            .collect();
        let mut page = json!({"start": query["from"], "chunk": chunk});
        if low > to {
            page["end"] = self.token(low).into();
        }
        json_reply(200, page)
    }
}
