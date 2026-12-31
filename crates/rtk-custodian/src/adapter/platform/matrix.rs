//! Matrix over its client-server API (§17.6, §25 E3): what a sync leaves out and how one person is
//! reached. A room is the only address Matrix has, so a person is reached in a room the bridge's
//! own `m.direct` account data names as theirs alone: one they invited the bridge's account to, or
//! one it opened for them.
use super::transfer::{effect_id, field, json_bytes, object, segment, whole};
use super::*;
use rtk_types::HasOutcome;
use serde_json::{Map, Value, json};

/// Events asked for at once, and what is asked for when that many are more than a reply may hold.
const PAGES: [usize; 3] = [50, 8, 1];
/// A slow room must release the reader so other rooms can advance.
const ROOM_WAIT: std::time::Duration = std::time::Duration::from_secs(2);
/// The largest sync that is read. No page size makes an invitation smaller, and another server
/// writes most of one, so an ordinary limit would let a single invitation end all reading.
pub(super) const MAX_SYNC: usize = 64 * 1024 * 1024;
/// Rooms looked at for one that still has the person in it.
const ROOMS: usize = 8;

/// Only what someone said, and what this bridge cannot read; nothing else of a room leaves it.
fn timeline(limit: usize) -> Value {
    json!({"limit": limit, "types": ["m.room.message", "m.room.encrypted"]})
}
fn percent(value: &Value) -> String {
    segment(&value.to_string())
}

fn discovery() -> Value {
    let none = json!({"types":[]});
    json!({
        "event_fields":["type","state_key","content.is_direct"],
        "presence":none,"account_data":none,
        "room":{"ephemeral":none,"account_data":none,"state":none,"timeline":timeline(1)}
    })
}

fn invitations<'a>(sync: &'a Value, account: &'a str) -> impl Iterator<Item = &'a String> {
    sync.pointer("/rooms/invite")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(move |(_, state)| {
            state
                .pointer("/invite_state/events")
                .and_then(Value::as_array)
                .is_some_and(|events| {
                    events.iter().any(|event| {
                        event["type"] == "m.room.member"
                            && event["state_key"] == account
                            && event["content"]["is_direct"] == true
                    })
                })
        })
        .map(|(room, _)| room)
}

impl Custodian {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn matrix(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        self.platform_http(
            plan,
            dest,
            value,
            received,
            method,
            path,
            "application/json",
            body.map(json_bytes).transpose()?.unwrap_or_default(),
        )
        .await
    }

    /// Ask for fewer events until the reply fits.
    async fn matrix_page(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        path: impl Fn(usize) -> String,
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        let mut too_large = Error::from(Outcome::Overloaded);
        for limit in PAGES {
            match self
                .matrix(plan, dest, value, received, "GET", &path(limit), None)
                .await
            {
                Err(error) if error.outcome() == Outcome::Overloaded => too_large = error,
                other => return other,
            }
        }
        Err(too_large)
    }

    /// Use sync only to discover active rooms. Keep messages on the homeserver until
    /// each room's own forward cursor reaches them, including while a join is pending.
    pub(super) async fn matrix_sync(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        since: Option<&str>,
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        let mut filter = discovery();
        let mut restricted = false;
        loop {
            let path = format!(
                "/_matrix/client/v3/sync?set_presence=offline&timeout={}&filter={}{}",
                if since.is_some() { 5000 } else { 0 },
                percent(&filter),
                since
                    .map(|since| format!("&since={}", segment(since)))
                    .unwrap_or_default()
            );
            let (status, body) = match self
                .matrix(plan, dest, value, received, "GET", &path, None)
                .await
            {
                Err(error) if !restricted && error.outcome() == Outcome::Overloaded => {
                    // Servers may return more fields than requested. Keep reading joined
                    // rooms while the account's invitations exceed the transport bound.
                    let (status, body) = self
                        .matrix(
                            plan,
                            dest,
                            value,
                            received,
                            "GET",
                            "/_matrix/client/v3/joined_rooms",
                            None,
                        )
                        .await?;
                    let joined = object(status, &body)?;
                    let rooms = joined["joined_rooms"].as_array().ok_or_else(fixed_error)?;
                    filter["room"]["rooms"] = json!(rooms);
                    restricted = true;
                    continue;
                }
                result => result?,
            };
            let Ok(sync) = serde_json::from_slice::<Value>(&body) else {
                return Ok((status, body));
            };
            if status != 200 {
                return Ok((status, body));
            }
            let active: Vec<_> = sync
                .pointer("/rooms/join")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
                .filter(|(_, state)| state.get("timeline").is_some())
                .map(|(room, _)| room)
                .collect();
            // Keep even an unusually large set of invitations within the IPC budget.
            // Outstanding invitations are rediscovered from an initial sync.
            let mut invitations = invitations(&sync, &plan.account);
            let invited: Vec<_> = invitations.by_ref().take(1024).collect();
            restricted |= invitations.next().is_some();
            let reply = json!({"next_batch":sync["next_batch"],"active":active,"invited":invited,"restricted":restricted});
            let bytes = json_bytes(&reply)?;
            if bytes.len() > MAX_DOCUMENT {
                return Err(Outcome::Overloaded.into());
            }
            return Ok((status, Zeroizing::new(bytes)));
        }
    }

    /// Whose room `room` is, and whether they have joined it: the one person in it or invited to it
    /// besides the bridge. `None` where there is no such person, where someone else made the room
    /// and could have prepared it before leaving, and where others can come in or read it.
    async fn matrix_owner(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        room: &str,
    ) -> Result<Option<(String, bool)>> {
        let path = format!("/_matrix/client/v3/rooms/{}/state", segment(room));
        let state = match self
            .matrix(plan, dest, value, received, "GET", &path, None)
            .await
        {
            Ok((200, body)) => object(200, &body)?,
            Ok((429 | 500..=599, _)) => {
                return Err(Error::new(Outcome::TargetUnavailable, crate::net::NOT_SENT));
            }
            Ok(_) => return Ok(None),
            Err(error) => return Err(error),
        };
        let (mut maker, mut invited_only, mut readable, mut here) = (None, false, false, false);
        let mut others = Vec::new();
        for event in state.as_array().into_iter().flatten() {
            let says = |pointer: &str| event.pointer(pointer).and_then(Value::as_str);
            match says("/type") {
                Some("m.room.create") => maker = says("/sender"),
                Some("m.room.join_rules") => {
                    invited_only = says("/content/join_rule") == Some("invite");
                }
                Some("m.room.history_visibility") => {
                    readable = says("/content/history_visibility") == Some("world_readable");
                }
                Some("m.room.member") => {
                    let joined = match says("/content/membership") {
                        Some("join") => true,
                        Some("invite") => false,
                        _ => continue,
                    };
                    match says("/state_key") {
                        Some(user) if user == plan.account => here = joined,
                        Some(user) => others.push((user, joined)),
                        None => return Ok(None),
                    }
                }
                _ => {}
            }
        }
        let [(user, joined)] = others[..] else {
            return Ok(None);
        };
        let theirs = maker.is_some_and(|maker| maker == user || maker == plan.account);
        Ok((here && invited_only && !readable && theirs).then(|| (user.to_owned(), joined)))
    }

    /// Recheck privacy for every page. Failed state reads leave this room pending.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn matrix_messages(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        room: &str,
        from: &str,
        to: &str,
        invited: bool,
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        let read = async {
            let mut joined_here = false;
            if invited {
                // Recheck the invitation on the homeserver before joining. A caller's
                // room ID alone never authorizes a join.
                let mut filter = discovery();
                filter["room"]["rooms"] = json!([room]);
                let path = format!(
                    "/_matrix/client/v3/sync?timeout=0&set_presence=offline&filter={}",
                    percent(&filter)
                );
                let (status, body) = self
                    .matrix(plan, dest, value, received, "GET", &path, None)
                    .await?;
                let sync = object(status, &body)?;
                if invitations(&sync, &plan.account).any(|id| id == room) {
                    let path = format!("/_matrix/client/v3/rooms/{}/join", segment(room));
                    let (status, body) = self
                        .matrix(plan, dest, value, received, "POST", &path, Some(&json!({})))
                        .await?;
                    if status != 200 {
                        return Ok((status, body));
                    }
                    joined_here = true;
                } else if sync
                    .pointer("/rooms/join")
                    .and_then(Value::as_object)
                    .is_none_or(|rooms| !rooms.contains_key(room))
                {
                    return Ok((403, Zeroizing::new(Vec::new())));
                }
            }
            let direct = self.matrix_direct(plan, dest, value, received).await?;
            let mut listed = direct.iter().filter(|(_, rooms)| {
                rooms
                    .as_array()
                    .is_some_and(|rooms| rooms.iter().any(|id| id == room))
            });
            let owner = match (listed.next(), listed.next()) {
                (None, _) if invited => {
                    let Some((user, true)) =
                        self.matrix_owner(plan, dest, value, received, room).await?
                    else {
                        if joined_here {
                            let path = format!("/_matrix/client/v3/rooms/{}/leave", segment(room));
                            self.matrix(
                                plan,
                                dest,
                                value,
                                received,
                                "POST",
                                &path,
                                Some(&json!({})),
                            )
                            .await?;
                        }
                        return Ok((403, Zeroizing::new(Vec::new())));
                    };
                    self.matrix_remember(plan, dest, value, received, &user, room)
                        .await?;
                    Some(user)
                }
                (Some((user, _)), None) => self
                    .matrix_owner(plan, dest, value, received, room)
                    .await?
                    .filter(|(owner, joined)| *joined && owner == user)
                    .map(|(owner, _)| owner),
                _ => None,
            };
            let filter = percent(&json!({"types": ["m.room.message", "m.room.encrypted"]}));
            let (status, body) = self.matrix_page(plan, dest, value, received, |limit| {
                format!(
                    "/_matrix/client/v3/rooms/{}/messages?dir=f&limit={limit}&from={}&to={}&filter={filter}",
                    segment(room), segment(from), segment(to)
                )
            }).await?;
            if status != 200 {
                return Ok((status, body));
            }
            let page = object(status, &body)?;
            if !page["chunk"].is_array() || !(page["end"].is_null() || page["end"].is_string()) {
                return Err(fixed_error());
            }
            let reply = json!({"chunk":page["chunk"],"end":page["end"],"bridge_direct":owner});
            Ok((status, Zeroizing::new(json_bytes(&reply)?)))
        };
        tokio::time::timeout(ROOM_WAIT, read)
            .await
            .unwrap_or_else(|_| Ok((503, Zeroizing::new(Vec::new()))))
    }

    pub(super) async fn matrix_upload(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        file: &File,
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        self.platform_http(
            plan,
            dest,
            value,
            received,
            "POST",
            &format!("/_matrix/media/v3/upload?filename={}", segment(&file.name)),
            &file.media_type,
            file.bytes.clone(),
        )
        .await
    }

    pub(super) async fn matrix_require_plaintext(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        room: &str,
    ) -> Result<()> {
        // A room may have switched on encryption after the attachment was
        // approved. Never upload a file or send plaintext to it.
        let state = format!(
            "/_matrix/client/v3/rooms/{}/state/m.room.encryption/",
            segment(room)
        );
        let (status, body) = self
            .matrix(plan, dest, value, received, "GET", &state, None)
            .await?;
        if status == 200 {
            return Err(Error::new(
                Outcome::CapabilityAbsent,
                if matrix_reviewed() {
                    "Encrypted room requires a dedicated relay attachment"
                } else {
                    MATRIX_REVIEW_REQUIRED
                },
            ));
        }
        if status != 404
            || !serde_json::from_slice::<Value>(&body).is_ok_and(|v| v["errcode"] == "M_NOT_FOUND")
        {
            return Err(Outcome::TargetUnavailable.into());
        }
        Ok(())
    }

    /// The files are uploaded, which shows nobody anything, then the text is said, then each file
    /// under it. Every event has a transaction ID of the effect's own: one the homeserver took and
    /// whose answer was lost is the same event when it is sent again.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn matrix_post(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        room: &str,
        text: &str,
        files: &[File],
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        self.matrix_require_plaintext(plan, dest, value, received, room)
            .await?;
        let effect = effect_id(plan)?;
        // `m.mentions` names nobody, so no client takes a name in the text for a mention.
        let mut events = Vec::with_capacity(files.len() + 1);
        if !text.trim().is_empty() || files.is_empty() {
            let words = json!({
                "org.ratatoskr.bridge": true, "msgtype": "m.text", "body": text, "m.mentions": {},
            });
            events.push((effect.clone(), words));
        }
        for (index, file) in files.iter().enumerate() {
            let (status, body) = self
                .matrix_upload(plan, dest, value, received, file)
                .await?;
            if status != 200 {
                return Ok((status, body));
            }
            let event = json!({
                "org.ratatoskr.bridge": true, "msgtype": "m.file", "body": file.name,
                "filename": file.name, "url": field(&object(status, &body)?, "/content_uri")?,
                "info": {"mimetype": file.media_type, "size": file.bytes.len()}, "m.mentions": {},
            });
            events.push((format!("{effect}-file-{index}"), event));
        }
        let mut first = None;
        // A later redaction addresses the original room, even for a user with a new DM.
        let mut parts = vec![room.to_owned()];
        for (transaction, event) in events {
            let path = format!(
                "/_matrix/client/v3/rooms/{}/send/m.room.message/{transaction}",
                segment(room)
            );
            let sent = self
                .matrix(plan, dest, value, received, "PUT", &path, Some(&event))
                .await;
            // Once something is up, a later part that failed leaves the whole half made.
            match sent {
                Ok((200, body)) => {
                    let id = object(200, &body).and_then(|reply| field(&reply, "/event_id"));
                    parts.push(id.map_err(|_| Error::unknown("the event has no ID"))?);
                    first.get_or_insert(body);
                }
                _ if first.is_some() => {
                    return Err(Error::unknown("platform transfer incomplete"));
                }
                sent => return sent,
            }
        }
        Ok((200, whole(&first.ok_or_else(outside)?, &parts)?))
    }

    /// Take back one event of a post.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn matrix_redact(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        room: &str,
        event: &str,
        index: usize,
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        let path = format!(
            "/_matrix/client/v3/rooms/{}/redact/{}/{}-{index}",
            segment(room),
            segment(event),
            effect_id(plan)?
        );
        self.matrix(plan, dest, value, received, "PUT", &path, Some(&json!({})))
            .await
    }

    fn matrix_direct_path(plan: &PlatformPlan) -> String {
        format!(
            "/_matrix/client/v3/user/{}/account_data/m.direct",
            segment(&plan.account)
        )
    }

    /// The bridge account's `m.direct`: the rooms it keeps with each person alone.
    async fn matrix_direct(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
    ) -> Result<Map<String, Value>> {
        let path = Self::matrix_direct_path(plan);
        let (status, body) = self
            .matrix(plan, dest, value, received, "GET", &path, None)
            .await?;
        match status {
            404 => Ok(Map::new()),
            200 => match serde_json::from_slice(&body) {
                Ok(Value::Object(direct)) => Ok(direct),
                _ => Err(fixed_error()),
            },
            _ => Err(Error::new(Outcome::TargetUnavailable, crate::net::NOT_SENT)),
        }
    }

    async fn matrix_remember(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        user: &str,
        room: &str,
    ) -> Result<()> {
        let mut direct = self.matrix_direct(plan, dest, value, received).await?;
        let theirs = direct.entry(user).or_insert_with(|| json!([]));
        let Some(rooms) = theirs.as_array_mut() else {
            return Err(fixed_error());
        };
        if rooms.iter().any(|known| known == room) {
            return Ok(());
        }
        rooms.push(room.into());
        let path = Self::matrix_direct_path(plan);
        let (status, _) = self
            .matrix(
                plan,
                dest,
                value,
                received,
                "PUT",
                &path,
                Some(&Value::Object(direct)),
            )
            .await?;
        if status == 200 {
            Ok(())
        } else {
            Err(Error::new(Outcome::TargetUnavailable, crate::net::NOT_SENT))
        }
    }

    /// The room `user` is reached in alone: the last one that has them and nobody else, or
    /// a new one. `Err` in the inner result is the homeserver's own refusal to open one.
    #[allow(clippy::type_complexity)]
    pub(super) async fn matrix_room(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        user: &str,
    ) -> Result<core::result::Result<String, (u16, Zeroizing<Vec<u8>>)>> {
        let direct = self.matrix_direct(plan, dest, value, received).await?;
        let rooms = direct
            .get(user)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .rev()
            .filter_map(Value::as_str);
        for room in rooms.take(ROOMS) {
            if self
                .matrix_owner(plan, dest, value, received, room)
                .await?
                .is_some_and(|(owner, _)| owner == user)
            {
                return Ok(Ok(room.to_owned()));
            }
        }
        let (status, body) = self
            .matrix(
                plan,
                dest,
                value,
                received,
                "POST",
                "/_matrix/client/v3/createRoom",
                Some(&json!({"preset": "private_chat", "is_direct": true, "invite": [user]})),
            )
            .await?;
        if status != 200 {
            return Ok(Err((status, body)));
        }
        let room = field(&object(status, &body)?, "/room_id")?;
        self.matrix_remember(plan, dest, value, received, user, &room)
            .await?;
        Ok(Ok(room))
    }
}
