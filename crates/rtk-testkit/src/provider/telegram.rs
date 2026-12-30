//! Telegram's Bot API: updates that wait until a later offset confirms them, messages numbered
//! within their chat, groups that change number, and people a bot may not write to first.
use super::*;

#[derive(Default)]
pub(super) struct Telegram {
    /// Updates no offset has confirmed.
    waiting: Vec<(u64, Value)>,
    update: u64,
    /// Set once the count of updates went on from below what was confirmed.
    restarted: bool,
    last: Option<Value>,
    /// An update sent once more after it was confirmed.
    again: Option<Value>,
    /// The last message number of each chat.
    numbers: BTreeMap<i64, u64>,
    /// Groups that became supergroups, and their new numbers.
    moved: BTreeMap<i64, i64>,
    /// People who have opened the bot, whom it may write to.
    opened: Vec<i64>,
    /// What people who pressed a button were told.
    answered: BTreeMap<String, String>,
    /// The next read is refused because another reader holds the bot.
    conflict: bool,
    reads: usize,
}

fn refused(status: u16, description: &str, parameters: Value) -> Response {
    let mut body = json!({"ok": false, "error_code": status, "description": description});
    if !parameters.is_null() {
        body["parameters"] = parameters;
    }
    json_reply(status, body)
}
fn done(result: Value) -> Response {
    json_reply(200, json!({"ok": true, "result": result}))
}
fn seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs()
}

impl Telegram {
    fn number(&mut self, chat: i64) -> u64 {
        let number = self.numbers.entry(chat).or_default();
        *number += 1;
        *number
    }
    fn update(&mut self, kind: &str, what: Value) -> u64 {
        self.update += 1;
        let id = self.update + if self.restarted { 1_000 } else { 700_000 };
        let update = json!({"update_id": id, kind: what});
        self.last = Some(update.clone());
        self.waiting.push((id, update));
        id
    }
    fn message(&mut self, chat: i64, user: i64, more: Value) -> Value {
        let mut message = json!({
            "message_id": self.number(chat), "date": seconds(),
            "chat": {
                "id": chat,
                "type": if chat > 0 { "private" } else { "supergroup" },
            },
            "from": {"id": user, "is_bot": false, "first_name": format!("user-{user}")},
        });
        for (name, value) in more.as_object().into_iter().flatten() {
            message[name] = value.clone();
        }
        message
    }
}

impl ProviderFake {
    /// Someone writes in `chat`; a private chat has its user's own number. Returns the message's.
    pub fn telegram_says(&self, chat: i64, user: i64, text: &str) -> u64 {
        let telegram = &mut lock(&self.state).telegram;
        if chat == user && !telegram.opened.contains(&user) {
            telegram.opened.push(user);
        }
        let message = telegram.message(chat, user, json!({"text": text}));
        let number = message["message_id"].as_u64().expect("a number");
        telegram.update("message", message);
        number
    }
    /// Someone sends a file, as a photo in two sizes or as a document, with a caption.
    pub fn telegram_sends(&self, chat: i64, user: i64, photo: bool, caption: &str, bytes: &[u8]) {
        let mut state = lock(&self.state);
        let id = format!("file-{}", random_hex());
        state.media.insert(id.clone(), bytes.to_vec());
        let file = if photo {
            json!({"photo": [
                {"file_id": "thumbnail", "width": 90, "height": 90},
                {"file_id": id, "width": 1280, "height": 720},
            ], "caption": caption})
        } else {
            json!({"document": {"file_id": id, "file_name": "plan.pdf", "mime_type": "application/pdf"}, "caption": caption})
        };
        let message = state.telegram.message(chat, user, file);
        state.telegram.update("message", message);
    }
    /// Someone presses a button under one of the bot's messages. Returns the press's ID.
    pub fn telegram_presses(&self, post: &Posted, user: i64, data: &str) -> String {
        let telegram = &mut lock(&self.state).telegram;
        let id = random_hex();
        let (chat, number) = post.id.split_once('/').expect("a chat and a number");
        telegram.update(
            "callback_query",
            json!({
                "id": id, "data": data, "from": {"id": user, "is_bot": false},
                "message": {
                    "message_id": number.parse::<u64>().expect("a number"), "date": 0,
                    "chat": {"id": chat.parse::<i64>().expect("a chat"), "type": "supergroup"},
                    "from": {"id": 1, "is_bot": true}, "text": post.text,
                },
            }),
        );
        id
    }
    /// What the person who pressed `press` was told.
    pub fn telegram_told(&self, press: &str) -> Option<String> {
        lock(&self.state).telegram.answered.get(press).cloned()
    }
    /// A group becomes a supergroup under another number, which Telegram says in both.
    pub fn telegram_moves(&self, chat: i64, now: i64) {
        let telegram = &mut lock(&self.state).telegram;
        telegram.moved.insert(chat, now);
        let left = telegram.message(chat, 5, json!({"migrate_to_chat_id": now}));
        telegram.update("message", left);
        let entered = telegram.message(now, 5, json!({"migrate_from_chat_id": chat}));
        telegram.update("message", entered);
    }
    /// The next read has the last update once more, though it was confirmed.
    pub fn telegram_repeats_last(&self) {
        let telegram = &mut lock(&self.state).telegram;
        telegram.again = telegram.last.clone();
    }
    /// After a quiet week the updates are counted on from anywhere, here from below.
    pub fn telegram_counts_anew(&self) {
        let telegram = &mut lock(&self.state).telegram;
        telegram.restarted = true;
        telegram.update = 0;
        telegram.waiting.clear();
    }
    /// The next read finds that another program is reading this bot's updates.
    pub fn telegram_conflicts(&self) {
        lock(&self.state).telegram.conflict = true;
    }
    /// How many reads were answered.
    pub fn telegram_reads(&self) -> usize {
        lock(&self.state).telegram.reads
    }
}

impl Inner {
    pub(super) fn telegram(
        &mut self,
        path: &str,
        query: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Option<Response> {
        let token = String::from_utf8_lossy(&self.credential).into_owned();
        assert!(
            headers.get("authorization").is_none(),
            "Telegram's token goes in the path alone"
        );
        if let Some(file) = path.strip_prefix(&format!("/file/bot{token}/files/")) {
            return Some(match self.media.get(file) {
                Some(bytes) => bytes.clone().into_response(),
                None => refused(404, "Not Found", Value::Null),
            });
        }
        let Some(method) = path.strip_prefix(&format!("/bot{token}/")) else {
            return Some(refused(401, "Unauthorized", Value::Null));
        };
        let query: BTreeMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        match method {
            "getUpdates" => return Some(self.telegram.read(&query)),
            "getFile" => {
                let id = &query["file_id"];
                return Some(if self.media.contains_key(id) {
                    done(json!({"file_id": id, "file_path": format!("files/{id}")}))
                } else {
                    refused(400, "Bad Request: invalid file_id", Value::Null)
                });
            }
            "answerCallbackQuery" => {
                let body: Value = serde_json::from_slice(body).expect("a JSON answer");
                let text = body["text"].as_str().unwrap_or("");
                assert!(text.chars().count() <= 200, "Telegram shows 200 characters");
                self.telegram.answered.insert(
                    body["callback_query_id"].as_str().expect("an ID").into(),
                    text.into(),
                );
                return Some(done(json!(true)));
            }
            _ => {}
        }
        match self.faults.pop_front() {
            Some(Fault::RateLimited) => {
                return Some(refused(
                    429,
                    "Too Many Requests: retry after 1",
                    json!({"retry_after": 1}),
                ));
            }
            Some(Fault::Refused) => {
                return Some(refused(
                    403,
                    "Forbidden: bot was kicked from the supergroup chat",
                    Value::Null,
                ));
            }
            Some(Fault::LostAnswer) => {
                let _ = self.telegram_write(method, headers, body);
                return None;
            }
            None => {}
        }
        Some(self.telegram_write(method, headers, body))
    }

    fn telegram_write(&mut self, method: &str, headers: &HeaderMap, body: &[u8]) -> Response {
        let mut content = None;
        let (chat, text, files) = match method {
            "sendMessage" | "deleteMessage" => {
                let json: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
                let chat = json["chat_id"].as_str().and_then(|chat| chat.parse().ok());
                if method == "deleteMessage" {
                    let id = format!(
                        "{}/{}",
                        json["chat_id"].as_str().unwrap_or(""),
                        json["message_id"]
                    );
                    return match self
                        .posts
                        .iter_mut()
                        .find(|post| post.id == id && !post.deleted)
                    {
                        Some(post) => {
                            post.deleted = true;
                            done(json!(true))
                        }
                        None => {
                            refused(400, "Bad Request: message to delete not found", Value::Null)
                        }
                    };
                }
                (chat, json["text"].as_str().unwrap_or("").to_owned(), 0)
            }
            "sendDocument" => {
                let form = form(headers, body);
                let chat = form
                    .iter()
                    .find(|(name, _, _)| name == "chat_id")
                    .and_then(|(_, _, value)| String::from_utf8_lossy(value).parse().ok());
                let file = form.iter().find(|(name, _, _)| name == "document");
                let shown = file.and_then(|(_, shown, _)| shown.clone());
                content = file.map(|(_, _, bytes)| bytes.clone());
                (chat, shown.unwrap_or_default(), usize::from(file.is_some()))
            }
            _ => return refused(404, "Not Found", Value::Null),
        };
        let Some(chat) = chat else {
            return refused(400, "Bad Request: chat not found", Value::Null);
        };
        if let Some(now) = self.telegram.moved.get(&chat) {
            return refused(
                400,
                "Bad Request: group chat was upgraded to a supergroup chat",
                json!({"migrate_to_chat_id": now}),
            );
        }
        if chat > 0 && !self.telegram.opened.contains(&chat) {
            return refused(
                403,
                "Forbidden: bot can't initiate conversation with a user",
                Value::Null,
            );
        }
        if text.is_empty() || text.encode_utf16().count() > 4096 {
            return refused(
                400,
                "Bad Request: message text is empty or too long",
                Value::Null,
            );
        }
        if let Some(content) = content {
            self.files_received.push((text.clone(), content));
        }
        let number = self.telegram.number(chat);
        self.posts.push(Posted {
            id: format!("{chat}/{number}"),
            to: chat.to_string(),
            text,
            files,
            deleted: false,
            thread: None,
        });
        done(json!({
            "message_id": number, "date": seconds(), "chat": {"id": chat},
            "from": {"id": 1, "is_bot": true},
        }))
    }
}

impl Telegram {
    fn read(&mut self, query: &BTreeMap<String, String>) -> Response {
        if std::mem::take(&mut self.conflict) {
            return refused(
                409,
                "Conflict: terminated by other getUpdates request; make sure that only one bot instance is running",
                Value::Null,
            );
        }
        self.reads += 1;
        let kinds: Vec<String> =
            serde_json::from_str(&query["allowed_updates"]).expect("a list of kinds");
        if let Some(offset) = query
            .get("offset")
            .and_then(|offset| offset.parse::<u64>().ok())
        {
            // An offset beyond everything there is confirms nothing.
            if self.waiting.iter().any(|(id, _)| *id + 1 >= offset) {
                self.waiting.retain(|(id, _)| *id >= offset);
            }
        }
        let limit: usize = query["limit"].parse().expect("a number");
        let again = self.again.take();
        let updates: Vec<&Value> = again
            .iter()
            .chain(self.waiting.iter().map(|(_, update)| update))
            .filter(|update| kinds.iter().any(|kind| update.get(kind).is_some()))
            .take(limit)
            .collect();
        done(json!(updates))
    }
}

/// The fields of a multipart form: name, file name and bytes.
fn form(headers: &HeaderMap, body: &[u8]) -> Vec<(String, Option<String>, Vec<u8>)> {
    let boundary = headers["content-type"]
        .to_str()
        .expect("a content type")
        .split_once("boundary=")
        .expect("a boundary")
        .1
        .to_owned();
    let text: String = body.iter().map(|byte| char::from(*byte)).collect();
    text.split(&format!("--{boundary}"))
        .filter_map(|part| {
            let (head, value) = part.split_once("\r\n\r\n")?;
            let quoted = |name: &str| {
                let start = head.find(&format!("; {name}=\""))? + name.len() + 4;
                Some(head[start..].split('"').next()?.to_owned())
            };
            let value = value.strip_suffix("\r\n").unwrap_or(value);
            Some((
                quoted("name")?,
                quoted("filename"),
                value.chars().map(|c| c as u8).collect(),
            ))
        })
        .collect()
}
