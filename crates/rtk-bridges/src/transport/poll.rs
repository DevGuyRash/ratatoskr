//! The two platforms a bridge asks again and again (PRD §17.6, §25 E3 second wave): Matrix's sync
//! and Telegram's `getUpdates`. Both are authenticated by the connection the custodian opened with
//! the bridge's credential. What they return is rebuilt here from the fields a bridge reads, so
//! nothing else a stranger can put beside them is ever taken for something this bridge added.
use super::*;
use crate::ingest::{VerifiedEvent, connection_event};
use rtk_types::Timestamp;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Commit every event's SDK receipt before persisting `next_cursor` and polling again.
pub struct PollBatch {
    pub events: Vec<VerifiedEvent>,
    /// Where the next read starts; `None` when the platform no longer knows the position it was
    /// asked for, so that the next one starts anew.
    pub next_cursor: Option<String>,
    /// Typed per-event refusals; they do not hold the batch cursor back.
    pub skipped: Vec<Outcome>,
}

/// What a bridge keeps between reads besides its position.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Known {
    /// Telegram groups that go on under another number: the number each attachment names, by the
    /// one it has now.
    moved: BTreeMap<String, String>,
    /// When this bridge first took a position in Matrix's stream.
    listening: Option<Timestamp>,
}

/// Pages of a room's earlier events one read goes back through. A room that said more than that
/// while nobody listened has the oldest of it left out, and the read says so.
const GAP_PAGES: usize = 40;

impl<A: BoundUseAuthorizer, G: Gate> CustodianPlatform<A, G> {
    /// Read on from `cursor`. What this read learns that later ones need is added to `known`.
    #[allow(clippy::too_many_arguments)]
    pub async fn poll(
        &self,
        handle: SecretHandleId,
        source: &str,
        namespace: &str,
        targets: &BTreeSet<String>,
        cursor: Option<String>,
        known: &mut Known,
        now: Timestamp,
    ) -> Result<PollBatch> {
        let platform = match self.profile.platform.as_str() {
            "matrix" => Platform::Matrix,
            "telegram" => Platform::Telegram,
            _ => return Err(Outcome::CapabilityAbsent.into()),
        };
        platform.require(Some(handle))?;
        let request = Request::Poll {
            cursor: cursor.clone(),
        };
        let (status, bytes) = self.use_bound(handle, request, None).await?;
        if status == 400 && platform == Platform::Matrix && cursor.is_some() {
            // A homeserver restored from a backup does not know the tokens it gave out since.
            tracing::warn!("the homeserver no longer knows this sync position; starting anew");
            return Ok(PollBatch {
                events: vec![],
                next_cursor: None,
                skipped: vec![Outcome::OutcomeUnknown { reason: None }],
            });
        }
        if status != 200 {
            return Err(Outcome::TargetUnavailable.into());
        }
        let reply: Value = serde_json::from_slice(&bytes).map_err(crate::error::malformed)?;
        let mut batch = PollBatch {
            events: vec![],
            next_cursor: None,
            skipped: vec![],
        };
        if platform == Platform::Matrix {
            if cursor.is_none() {
                known.listening = Some(now);
            }
            let from = known
                .listening
                .unwrap_or(now)
                .as_millis()
                .saturating_sub(rtk_types::defaults::SIGNATURE_FRESHNESS.as_millis());
            self.matrix(
                handle,
                namespace,
                cursor,
                from,
                &reply,
                &mut batch,
                |event| connection_event(platform, source, event, None, now),
            )
            .await?;
        } else {
            self.telegram(
                namespace,
                targets,
                cursor,
                &mut known.moved,
                &reply,
                &mut batch,
                |event| connection_event(platform, source, event, None, now),
            )?;
        }
        Ok(batch)
    }

    #[allow(clippy::too_many_arguments)]
    async fn matrix(
        &self,
        handle: SecretHandleId,
        namespace: &str,
        since: Option<String>,
        listening: u64,
        sync: &Value,
        batch: &mut PollBatch,
        accept: impl Fn(Value) -> Result<VerifiedEvent>,
    ) -> Result<()> {
        let next = sync
            .get("next_batch")
            .and_then(Value::as_str)
            .ok_or(crate::Error(Outcome::Malformed))?;
        batch.next_cursor = Some(next.to_owned());
        // The first sync is only for its position.
        let Some(since) = since else {
            return Ok(());
        };
        let rooms = sync.pointer("/rooms/join").and_then(Value::as_object);
        for (room, state) in rooms.into_iter().flatten() {
            let timeline = state.get("timeline").unwrap_or(&Value::Null);
            let mut events: Vec<Value> = Vec::new();
            // A busy room, or one just joined, has said more than its last events.
            let limited = timeline.get("limited") == Some(&Value::Bool(true));
            if limited && let Some(before) = timeline.get("prev_batch").and_then(Value::as_str) {
                events = self.matrix_gap(handle, room, before, &since, batch).await?;
            }
            events.extend(
                timeline
                    .get("events")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .cloned(),
            );
            // A room just joined is told of from its past, which was not said to this bridge. The
            // homeserver's clock may be a little behind this one.
            if limited {
                events.retain(|event| {
                    event
                        .get("origin_server_ts")
                        .and_then(Value::as_u64)
                        .is_none_or(|at| at >= listening)
                });
            }
            let owner = sync
                .get("bridge_direct")
                .and_then(|direct| direct.get(room))
                .and_then(Value::as_str);
            for event in &events {
                match self.matrix_event(namespace, room, owner, event) {
                    Ok(None) => {}
                    Ok(Some(event)) => match accept(event) {
                        Ok(event) => batch.events.push(event),
                        Err(error) => batch.skipped.push(error.0),
                    },
                    Err(error) => batch.skipped.push(error.0),
                }
            }
        }
        Ok(())
    }

    /// What `room` said after `since` and before `before`, in the order it was said.
    async fn matrix_gap(
        &self,
        handle: SecretHandleId,
        room: &str,
        before: &str,
        since: &str,
        batch: &mut PollBatch,
    ) -> Result<Vec<Value>> {
        let mut events = Vec::new();
        let mut from = before.to_owned();
        for _ in 0..GAP_PAGES {
            let request = Request::Messages {
                room: room.to_owned(),
                from: from.clone(),
                to: since.to_owned(),
            };
            let (status, bytes) = self.use_bound(handle, request, None).await?;
            match status {
                200 => {}
                // The account is no longer in the room: there is nothing more it may read.
                403 | 404 => {
                    batch.skipped.push(Outcome::NotVisible);
                    break;
                }
                _ => return Err(Outcome::TargetUnavailable.into()),
            }
            let page: Value = serde_json::from_slice(&bytes).map_err(crate::error::malformed)?;
            events.extend(
                page.get("chunk")
                    .and_then(Value::as_array)
                    .ok_or(crate::Error(Outcome::Malformed))?
                    .iter()
                    .cloned(),
            );
            // An empty page does not end it; a page that names no end does.
            match page.get("end").and_then(Value::as_str) {
                Some(end) if end != from && end != since => from = end.to_owned(),
                _ => {
                    events.reverse();
                    return Ok(events);
                }
            }
        }
        tracing::warn!("a Matrix room said more than is read back; its oldest events are left out");
        batch.skipped.push(Outcome::Overloaded);
        events.reverse();
        Ok(events)
    }

    /// One event as a bridge takes it in, or `None` for one that says nothing new: this bridge's
    /// own, another bot's notice, an edit, or one whose words were taken back.
    fn matrix_event(
        &self,
        namespace: &str,
        room: &str,
        owner: Option<&str>,
        event: &Value,
    ) -> Result<Option<Value>> {
        let text = |pointer: &str| event.pointer(pointer).and_then(Value::as_str);
        match text("/type") {
            // An encrypted room is one this bridge cannot read; the encrypted bridge is not built.
            Some("m.room.encrypted") => return Err(Outcome::CapabilityAbsent.into()),
            Some("m.room.message") => {}
            _ => return Ok(None),
        }
        let sender = text("/sender");
        let kind = text("/content/msgtype");
        if sender == Some(self.profile.account.as_str())
            || event.pointer("/content/org.ratatoskr.bridge") == Some(&Value::Bool(true))
            || kind == Some("m.notice")
            || text("/content/m.relates_to/rel_type") == Some("m.replace")
            || event
                .get("content")
                .and_then(Value::as_object)
                .is_none_or(serde_json::Map::is_empty)
        {
            return Ok(None);
        }
        let body = text("/content/body").unwrap_or("");
        let mut taken = json!({
            "type": "m.room.message", "event_id": event.get("event_id"), "sender": sender,
            "origin_server_ts": event.get("origin_server_ts"), "room_id": room,
            "bridge_workspace": namespace,
            "bridge_direct": owner.is_some() && owner == sender,
        });
        if let Some(uri) = text("/content/url") {
            let (server, id) = uri
                .strip_prefix("mxc://")
                .and_then(|uri| uri.split_once('/'))
                .filter(|(server, id)| {
                    let plain = |s: &str, more: &[u8]| {
                        !s.is_empty()
                            && s.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || more.contains(&b))
                    };
                    plain(server, b".:-") && plain(id, b"-_")
                })
                .ok_or(crate::Error(Outcome::Malformed))?;
            // `body` is a caption only beside a file name of its own.
            let name = text("/content/filename").unwrap_or(body);
            taken["content"] = json!({"body": if name == body { "" } else { body }});
            taken["attachments"] = json!([{
                "url": format!("{}/_matrix/client/v1/media/download/{server}/{id}", self.origin.as_str()),
                "name": name, "content_type": text("/content/info/mimetype"),
            }]);
        } else {
            taken["content"] = json!({"body": body});
        }
        if let Some(relation) = event.pointer("/content/m.relates_to") {
            taken["content"]["m.relates_to"] = relation.clone();
        }
        Ok(Some(taken))
    }

    #[allow(clippy::too_many_arguments)]
    fn telegram(
        &self,
        namespace: &str,
        targets: &BTreeSet<String>,
        offset: Option<String>,
        moved: &mut BTreeMap<String, String>,
        reply: &Value,
        batch: &mut PollBatch,
        accept: impl Fn(Value) -> Result<VerifiedEvent>,
    ) -> Result<()> {
        if reply.get("ok") != Some(&Value::Bool(true)) {
            return Err(Outcome::TargetUnavailable.into());
        }
        let updates = reply
            .get("result")
            .and_then(Value::as_array)
            .ok_or(crate::Error(Outcome::Malformed))?;
        // From this reply alone: after a quiet week Telegram counts on from anywhere, also from below
        // the last offset.
        let mut next = None;
        for update in updates {
            let id = update
                .get("update_id")
                .and_then(Value::as_u64)
                .ok_or(crate::Error(Outcome::Malformed))?;
            next = next.max(Some(
                id.checked_add(1).ok_or(crate::Error(Outcome::Malformed))?,
            ));
            let pressed = update.get("callback_query");
            let Some(message) = update
                .get("message")
                .or_else(|| pressed.and_then(|pressed| pressed.get("message")))
            else {
                continue;
            };
            let chat = message.pointer("/chat/id").and_then(Value::as_i64);
            // A group that became a supergroup goes on under another number: Telegram says so once
            // in each of the two, and the attachment goes on naming the first.
            let number = |pointer: &str| message.pointer(pointer).and_then(Value::as_i64);
            let renumbered = match (
                number("/migrate_to_chat_id"),
                number("/migrate_from_chat_id"),
            ) {
                (Some(now), _) => chat.map(|was| (now, was)),
                (_, Some(was)) => chat.map(|now| (now, was)),
                _ => None,
            };
            if let Some((now, was)) = renumbered {
                let was = was.to_string();
                let first = moved.get(&was).cloned().unwrap_or(was);
                if moved.len() < 1024 {
                    moved.insert(now.to_string(), first);
                }
                continue;
            }
            let from = pressed.unwrap_or(message).get("from");
            if from.and_then(|from| from.get("is_bot")) == Some(&Value::Bool(true)) {
                continue;
            }
            let Some(chat) = chat.map(|chat| chat.to_string()) else {
                batch.skipped.push(Outcome::Malformed);
                continue;
            };
            let mut taken = json!({
                "update_id": id, "bridge_workspace": namespace, "bridge_account": self.profile.account,
                "message": {
                    "reply_id": message.pointer("/reply_to_message/message_id"),
                    "thread_id": message.get("message_thread_id"),
                    "message_id": message.get("message_id"), "date": message.get("date"),
                    "chat": {
                        // An attachment names a group by the number it had then: the first, or this.
                        "id": moved
                            .get(&chat)
                            .filter(|_| !targets.contains(&chat))
                            .unwrap_or(&chat),
                        // Its number now, under which its messages are counted from one again.
                        "here": chat,
                        "type": message.pointer("/chat/type"),
                    },
                    "from": {"id": from.and_then(|from| from.get("id"))},
                    "text": message.get("text").or_else(|| message.get("caption")),
                },
            });
            if let Some(pressed) = pressed {
                taken["pressed"] = json!({"data": pressed.get("data")});
                // The message is the one the button is under, not what its presser said.
                taken["message"]["text"] = Value::Null;
            } else if let Some(file) = telegram_file(message) {
                match file {
                    Ok(file) => taken["attachments"] = json!([file]),
                    Err(error) => {
                        batch.skipped.push(error.0);
                        continue;
                    }
                }
            }
            // Somebody joined, a title changed, or a kind of message that has no words and no file.
            if taken["message"]["text"].is_null()
                && taken.get("attachments").is_none()
                && pressed.is_none()
            {
                continue;
            }
            match accept(taken) {
                Ok(event) => batch.events.push(event),
                Err(error) => batch.skipped.push(error.0),
            }
        }
        batch.next_cursor = next.map(|next| next.to_string()).or(offset);
        Ok(())
    }
}

/// The one file a Telegram message carries, of whichever kind.
fn telegram_file(message: &Value) -> Option<Result<Value>> {
    // Telegram adds `document` beside an `animation`, and lists a photo's sizes, smallest first.
    let named = [
        ("document", "attachment", "application/octet-stream"),
        ("video", "video.mp4", "video/mp4"),
        ("audio", "audio", "audio/mpeg"),
        ("voice", "voice.ogg", "audio/ogg"),
        ("video_note", "video.mp4", "video/mp4"),
        ("animation", "animation.mp4", "video/mp4"),
    ];
    let (file, name, media_type) = named
        .into_iter()
        .find_map(|(kind, name, media_type)| Some((message.get(kind)?, name, media_type)))
        .or_else(|| {
            let largest = message.get("photo")?.as_array()?.last()?;
            Some((largest, "photo.jpg", "image/jpeg"))
        })?;
    let text = |field: &str| file.get(field).and_then(Value::as_str);
    let Some(id) = text("file_id") else {
        return Some(Err(Outcome::Malformed.into()));
    };
    Some(Ok(json!({
        "url": format!(
            "https://telegram.invalid/file/{}",
            url::form_urlencoded::byte_serialize(id.as_bytes()).collect::<String>()
        ),
        "name": text("file_name").unwrap_or(name),
        "content_type": text("mime_type").unwrap_or(media_type),
    })))
}
