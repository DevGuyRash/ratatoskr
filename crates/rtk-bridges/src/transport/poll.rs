//! The two platforms a bridge asks again and again (PRD §17.6, §25 E3 second wave): Matrix's sync
//! and Telegram's `getUpdates`. Both are authenticated by the connection the custodian opened with
//! the bridge's credential. What they return is rebuilt here from the fields a bridge reads, so
//! nothing else a stranger can put beside them is ever taken for something this bridge added.
use super::*;
use crate::ingest::{VerifiedEvent, connection_event};
use rtk_env::log::{Step, note};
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
    // A room stays here until it catches up to the sync position. No message bodies
    // are buffered. The queue rotates after each page, even when a server is silent.
    rooms: Vec<Room>,
    // Earliest position at which invite discovery exceeded the sync bound.
    missed: Option<String>,
    relay_from: Option<String>,
    late: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    waiting_since: BTreeMap<String, (Timestamp, String)>,
    // First unadmitted room and the fixed upper token of a multi-pass sync.
    scan: Option<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Room {
    id: String,
    from: String,
    invited: bool,
}

const ROOM_BUDGET: usize = 16;
const MAX_ROOMS: usize = 4096;

impl Known {
    /// Rotate retries, keeping the original age of each event. When full,
    /// make room by evicting the oldest event of the most represented sender.
    fn missing_keys(&mut self, reply: &Value, now: Timestamp) -> Result<()> {
        let ids: Vec<String> =
            serde_json::from_value(reply["late"].clone()).map_err(crate::error::malformed)?;
        let mut waiting = BTreeMap::new();
        self.late.clear();
        for id in ids {
            if waiting.contains_key(&id) {
                continue;
            }
            let entry = self
                .waiting_since
                .remove(&id)
                .unwrap_or_else(|| (now, reply["senders"][&id].as_str().unwrap_or("").to_owned()));
            if now >= entry.0.saturating_add(rtk_types::defaults::DEDUP_RETENTION) {
                continue;
            }
            waiting.insert(id.clone(), entry);
            self.late.push(id);
        }
        while waiting.len() > 128 {
            let mut counts = BTreeMap::new();
            for (_, sender) in waiting.values() {
                *counts.entry(sender).or_insert(0usize) += 1;
            }
            let Some(oldest) = self
                .late
                .iter()
                .filter_map(|id| {
                    let (at, sender) = waiting.get(id)?;
                    Some((std::cmp::Reverse(*counts.get(sender)?), *at, id))
                })
                .min_by_key(|(count, at, _)| (*count, *at))
                .map(|(_, _, id)| id.clone())
            else {
                break;
            };
            waiting.remove(&oldest);
            self.late.retain(|id| id != &oldest);
            note!(
                Warn,
                Step::Bridge,
                "Matrix retry queue full, oldest event of busiest sender dropped",
                limit = 128usize
            );
        }
        self.waiting_since = waiting;
        Ok(())
    }

    // While scanning the same interval, a server can return a newer next_batch.
    // Keep the original upper bound so rooms already drained do not miss later events.
    fn admit_active(
        &mut self,
        sync: &Value,
        since: Option<&str>,
        capacity: usize,
    ) -> Result<String> {
        let current = sync["next_batch"]
            .as_str()
            .ok_or(crate::Error(Outcome::Malformed))?;
        let Some(since) = since else {
            return Ok(current.to_owned());
        };
        let (resume, end) = self
            .scan
            .take()
            .unwrap_or_else(|| (String::new(), current.to_owned()));
        let mut queued: BTreeSet<_> = self.rooms.iter().map(|r| r.id.clone()).collect();
        let active = sync["active"]
            .as_array()
            .ok_or(crate::Error(Outcome::Malformed))?
            .iter()
            .map(|id| id.as_str().ok_or(crate::Error(Outcome::Malformed)))
            .collect::<Result<BTreeSet<_>>>()?;
        for id in active {
            if id < resume.as_str() || !queued.insert(id.to_owned()) {
                continue;
            }
            if queued.len() > capacity {
                self.scan = Some((id.to_owned(), end.clone()));
                break;
            }
            self.rooms.push(Room {
                id: id.to_owned(),
                from: since.to_owned(),
                invited: false,
            });
        }
        Ok(end)
    }
}

impl<A: BoundUseAuthorizer, G: Gate> CustodianPlatform<A, G> {
    /// The SDK processes to-device messages inside custody. Only ciphertext event
    /// IDs need retrying after the room has moved past a missing key.
    pub(super) async fn relay_poll(
        &self,
        handle: SecretHandleId,
        config: &crate::registration::Config,
        source: &str,
        since: Option<String>,
        known: &mut Known,
        now: Timestamp,
    ) -> Result<PollBatch> {
        let request = Request::MatrixRelay {
            registration: config.id,
            room: config.target.clone(),
            action: Relay::Read {
                since,
                from: known.relay_from.clone(),
                late: known.late.clone(),
            },
        };
        let (status, bytes) = self.use_bound(handle, request, None).await?;
        if status != 200 {
            return Err(Outcome::TargetUnavailable.into());
        }
        let reply: Value = serde_json::from_slice(&bytes).map_err(crate::error::malformed)?;
        known.missing_keys(&reply, now)?;
        known.relay_from = reply["from"].as_str().map(str::to_owned);
        let mut batch = PollBatch {
            events: vec![],
            next_cursor: Some(
                reply["next"]
                    .as_str()
                    .ok_or(crate::Error(Outcome::Malformed))?
                    .into(),
            ),
            skipped: vec![],
        };
        if reply["undecryptable"].as_u64().unwrap_or(0) > 0 {
            note!(
                Warn,
                Step::Bridge,
                "Matrix messages could not be decrypted and are skipped",
                outcome = Outcome::DecryptFailed
            );
            batch.skipped.push(Outcome::DecryptFailed);
        }
        for event in reply["chunk"]
            .as_array()
            .ok_or(crate::Error(Outcome::Malformed))?
        {
            let result = (|| {
                let mut value = self
                    .matrix_event(&config.namespace, &config.target, None, event)?
                    .ok_or(crate::Error(Outcome::PolicyDenied))?;
                value["pinned_key"] = event["pinned"].clone();
                if event["content"]["encrypted_file"] == true {
                    let id = event["event_id"]
                        .as_str()
                        .ok_or(crate::Error(Outcome::Malformed))?;
                    let token = serde_json::to_string(&(config.id, &config.target, id))
                        .map_err(crate::error::malformed)?;
                    let path: String =
                        url::form_urlencoded::byte_serialize(token.as_bytes()).collect();
                    value["attachments"] = json!([{
                        "url":format!("{SEALED_FILE}{path}"),
                        "name":event["content"]["filename"],"content_type":event["content"]["info"]["mimetype"]
                    }]);
                }
                // The homeserver ID still locates files and replies. Only the
                // custodian can supply an authenticated receipt position.
                connection_event(
                    Platform::Matrix,
                    source,
                    value,
                    event["receipt"].as_str(),
                    now,
                )
            })();
            match result {
                Ok(event) => batch.events.push(event),
                Err(error) => batch.skipped.push(error.0),
            }
        }
        Ok(batch)
    }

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
        if status == 400
            && platform == Platform::Matrix
            && cursor.is_some()
            && serde_json::from_slice::<Value>(&bytes).is_ok_and(|v| v["errcode"] == "M_UNKNOWN")
        {
            *known = Known::default();
            // A homeserver restored from a backup does not know the tokens it gave out since.
            note!(
                Warn,
                Step::Bridge,
                "the homeserver no longer knows this sync position; starting anew, messages since then may be missed",
                status
            );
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
            self.matrix(
                handle,
                namespace,
                cursor,
                known,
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
        known: &mut Known,
        sync: &Value,
        batch: &mut PollBatch,
        accept: impl Fn(Value) -> Result<VerifiedEvent>,
    ) -> Result<()> {
        let end = known.admit_active(sync, since.as_deref(), MAX_ROOMS)?;
        let next = end.as_str();
        batch.next_cursor = if known.scan.is_some() {
            since.clone()
        } else {
            Some(end.clone())
        };
        let mut queued: BTreeSet<_> = known.rooms.iter().map(|r| r.id.clone()).collect();
        let mut remaining = std::collections::VecDeque::from(std::mem::take(&mut known.rooms));
        let mut deferred = Vec::new();
        let mut enqueue = |reply: &Value, from: &str| -> Result<bool> {
            for id in reply["invited"]
                .as_array()
                .ok_or(crate::Error(Outcome::Malformed))?
            {
                let id = id.as_str().ok_or(crate::Error(Outcome::Malformed))?;
                if !queued.insert(id.to_owned()) {
                    continue;
                }
                // Reserve space for ordinary rooms even during an invitation flood.
                if queued.len() > MAX_ROOMS / 2 {
                    return Ok(false);
                }
                // Persist before joining. A join consumes the invitation even if
                // the process exits before seeing the reply.
                deferred.push(Room {
                    id: id.to_owned(),
                    from: from.to_owned(),
                    invited: true,
                });
            }
            Ok(true)
        };
        let start = since.as_deref().unwrap_or(next);
        if let Some(from) = &known.missed
            && sync["restricted"] == false
            && let Ok((200, bytes)) = self
                .use_bound(handle, Request::Poll { cursor: None }, None)
                .await
        {
            // Initial sync repeats outstanding invites omitted from incremental sync.
            let outstanding: Value =
                serde_json::from_slice(&bytes).map_err(crate::error::malformed)?;
            if enqueue(&outstanding, from)? && outstanding["restricted"] == false {
                known.missed = None;
            }
        }
        if !enqueue(sync, start)? || sync["restricted"] == true {
            known.missed.get_or_insert_with(|| start.to_owned());
            note!(
                Warn,
                Step::Bridge,
                "more Matrix rooms wait than one batch takes; the rest is read later",
                restricted = sync["restricted"] == true
            );
            batch.skipped.push(Outcome::Overloaded);
        }
        let mut budget = ROOM_BUDGET;
        let mut bytes_left = 4 * 1024 * 1024usize;
        while budget > 0 && bytes_left > 0 {
            let Some(mut room) = remaining.pop_front() else {
                break;
            };
            budget -= 1;
            let request = Request::Messages {
                room: room.id.clone(),
                from: room.from.clone(),
                to: next.to_owned(),
                invited: room.invited,
            };
            let bytes = match self.use_bound(handle, request, None).await {
                Ok((200, bytes)) => bytes,
                Ok((403 | 404, _)) => {
                    batch.skipped.push(Outcome::NotVisible);
                    continue;
                }
                result => {
                    note!(
                        Warn,
                        Step::Bridge,
                        "Matrix room read again next pass",
                        outcome = result.err().map_or(Outcome::TargetUnavailable, |e| e.0)
                    );
                    deferred.push(room);
                    continue;
                }
            };
            bytes_left = bytes_left.saturating_sub(bytes.len());
            let page: Value = serde_json::from_slice(&bytes).map_err(crate::error::malformed)?;
            let owner = page["bridge_direct"].as_str();
            for event in page["chunk"]
                .as_array()
                .ok_or(crate::Error(Outcome::Malformed))?
            {
                match self.matrix_event(namespace, &room.id, owner, event) {
                    Ok(None) => {}
                    Ok(Some(event)) => match accept(event) {
                        Ok(event) => batch.events.push(event),
                        Err(error) => batch.skipped.push(error.0),
                    },
                    Err(error) => batch.skipped.push(error.0),
                }
            }
            if let Some(end) = page["end"].as_str().filter(|end| *end != next) {
                room.invited = false;
                if end == room.from {
                    deferred.push(room);
                } else {
                    room.from = end.to_owned();
                    remaining.push_back(room);
                }
            }
        }
        known.rooms = remaining.into();
        known.rooms.extend(deferred);
        Ok(())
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
            // Only the independently reviewed relay may interpret encrypted events.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_sender_cannot_permanently_fill_the_missing_key_queue() {
        let mut known = Known::default();
        let mut ids: Vec<_> = (0..128).map(|n| n.to_string()).collect();
        let now = Timestamp::from_millis(1000);
        known.missing_keys(&json!({"late":ids}), now).unwrap();
        ids.push("new".into());
        let reply = json!({"late":ids, "senders":{"new":"other"}});
        known.missing_keys(&reply, now).unwrap();
        assert_eq!(known.late.len(), 128);
        assert!(known.late.iter().any(|id| id == "new"));
        let held = json!({"late":known.late});
        known
            .missing_keys(
                &held,
                now.saturating_add(rtk_types::defaults::DEDUP_RETENTION),
            )
            .unwrap();
        assert!(known.late.is_empty());
    }

    #[test]
    fn a_full_room_queue_drains_across_repeated_and_advancing_syncs() {
        let mut known = Known::default();
        let first = json!({"next_batch":"s2","active":["c","b","a"]});
        let later = json!({"next_batch":"s3","active":["a","c","b","d"]});
        assert_eq!(known.admit_active(&first, Some("s1"), 2).unwrap(), "s2");
        assert_eq!(known.rooms.len(), 2);
        // A full queue still returns work with its original end token.
        assert_eq!(known.admit_active(&first, Some("s1"), 2).unwrap(), "s2");
        assert_eq!(known.rooms.remove(0).id, "a");
        let mut known: Known = rtk_codec::from_slice(&rtk_codec::to_vec(&known).unwrap()).unwrap();
        assert_eq!(known.admit_active(&later, Some("s1"), 2).unwrap(), "s2");
        assert_eq!(known.rooms.remove(0).id, "b");
        assert_eq!(known.rooms.remove(0).id, "c");
        assert_eq!(known.admit_active(&later, Some("s1"), 2).unwrap(), "s2");
        assert_eq!(known.rooms.remove(0).id, "d");
        assert!(known.scan.is_none());
        let newer = json!({"next_batch":"s3","active":["a","d"]});
        assert_eq!(known.admit_active(&newer, Some("s2"), 2).unwrap(), "s3");
        assert!(known.rooms.iter().all(|r| r.from == "s2"));
    }

    proptest::proptest! {
        /// §22.8: a homeserver's sync is untrusted. The queue never grows past its bound, holds
        /// each room once, and keeps the end token a scan began with.
        #[test]
        fn a_hostile_sync_never_panics_or_overfills_the_queue(
            pages in proptest::collection::vec(
                (
                    "[a-z]{0,4}",
                    proptest::collection::vec("[a-f]{0,2}", 0..12),
                    proptest::prelude::any::<bool>(),
                ),
                1..6,
            ),
            capacity in 0_usize..6,
        ) {
            let mut known = Known::default();
            for (next, active, odd) in pages {
                let scan = known.scan.clone();
                let mut active: Vec<_> = active.into_iter().map(Value::from).collect();
                if odd {
                    active.push(json!(7));
                }
                let sync = json!({"next_batch": next, "active": active});
                let admitted = known.admit_active(&sync, Some("start"), capacity);
                proptest::prop_assert_eq!(admitted.is_err(), odd);
                if let (Ok(end), Some((_, kept))) = (&admitted, &scan) {
                    proptest::prop_assert_eq!(end, kept);
                }
                let rooms: BTreeSet<_> = known.rooms.iter().map(|room| &room.id).collect();
                proptest::prop_assert_eq!(rooms.len(), known.rooms.len());
                proptest::prop_assert!(known.rooms.len() <= capacity);
            }
        }
    }
}
