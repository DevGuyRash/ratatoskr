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
/// Invitations to a direct conversation taken up in one read.
const INVITATIONS: usize = 4;
/// Rooms looked at for one that still has the person in it.
const ROOMS: usize = 8;

/// Only what someone said, and what this bridge cannot read; nothing else of a room leaves it.
fn timeline(limit: usize) -> Value {
    json!({"limit": limit, "types": ["m.room.message", "m.room.encrypted"]})
}
fn percent(value: &Value) -> String {
    segment(&value.to_string())
}

impl Custodian {
    #[allow(clippy::too_many_arguments)]
    async fn matrix(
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

    /// One sync from `since`. The first one, which has nowhere to start from, is only for its
    /// position: what a room said before the bridge listened is not the bridge's to repeat.
    pub(super) async fn matrix_sync(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        since: Option<&str>,
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        let (status, body) = self
            .matrix_page(plan, dest, value, received, |limit| {
                let limit = if since.is_some() { limit } else { 1 };
                let none = json!({"types": []});
                let filter = json!({
                    "presence": none, "account_data": none,
                    "room": {
                        "ephemeral": none, "account_data": none, "state": none,
                        "timeline": timeline(limit),
                    },
                });
                format!(
                    "/_matrix/client/v3/sync?set_presence=offline&timeout={}&filter={}{}",
                    if since.is_some() { 5000 } else { 0 },
                    percent(&filter),
                    since
                        .map(|since| format!("&since={}", segment(since)))
                        .unwrap_or_default()
                )
            })
            .await?;
        // Whatever is not the documented reply is released as it came, for the caller to refuse.
        let Ok(mut sync) = serde_json::from_slice::<Value>(&body) else {
            return Ok((status, body));
        };
        if status != 200 {
            return Ok((status, body));
        }
        self.matrix_invitations(plan, dest, value, received, &sync)
            .await?;
        let spoken = sync
            .pointer("/rooms/join")
            .and_then(Value::as_object)
            .is_some_and(|rooms| {
                rooms.values().any(|room| {
                    room.pointer("/timeline/events")
                        .and_then(Value::as_array)
                        .is_some_and(|events| !events.is_empty())
                })
            });
        if !spoken {
            return Ok((status, body));
        }
        // Whose room each direct one is, so that what is said there is known to be said to the
        // bridge alone. The homeserver keeps this for the bridge's account; nobody else writes it.
        let direct = self.matrix_direct(plan, dest, value, received).await?;
        let mut rooms: BTreeMap<&str, Option<&str>> = BTreeMap::new();
        for (user, theirs) in &direct {
            for room in theirs.as_array().into_iter().flatten() {
                if let Some(room) = room.as_str() {
                    rooms
                        .entry(room)
                        .and_modify(|owner| *owner = None)
                        .or_insert(Some(user));
                }
            }
        }
        rooms.retain(|_, owner| owner.is_some());
        let Some(reply) = sync.as_object_mut() else {
            return Ok((status, body));
        };
        reply.insert("bridge_direct".into(), json!(rooms));
        Ok((status, Zeroizing::new(json_bytes(&sync)?)))
    }

    /// What a room said between two positions, newest first, a page at a time.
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
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        self.matrix_page(plan, dest, value, received, |limit| {
            format!(
                "/_matrix/client/v3/rooms/{}/messages?dir=b&limit={limit}&from={}&to={}&filter={}",
                segment(room),
                segment(from),
                segment(to),
                percent(&json!({"types": ["m.room.message", "m.room.encrypted"]})),
            )
        })
        .await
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
        let mut parts = Vec::with_capacity(events.len());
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

    /// Join the conversations someone opened with the bridge's account alone, and remember whose
    /// each is. An invitation to any other room is its operator's to take up.
    async fn matrix_invitations(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        sync: &Value,
    ) -> Result<()> {
        let Some(invited) = sync.pointer("/rooms/invite").and_then(Value::as_object) else {
            return Ok(());
        };
        let direct = invited.iter().filter_map(|(room, state)| {
            let from = state
                .pointer("/invite_state/events")?
                .as_array()?
                .iter()
                .find(|event| {
                    event["type"] == "m.room.member"
                        && event["state_key"] == plan.account.as_str()
                        && event.pointer("/content/is_direct") == Some(&Value::Bool(true))
                })?
                .get("sender")?
                .as_str()?;
            Some((room, from))
        });
        for (room, from) in direct.take(INVITATIONS) {
            let (status, _) = self
                .matrix(
                    plan,
                    dest,
                    value,
                    received,
                    "POST",
                    &format!("/_matrix/client/v3/rooms/{}/join", segment(room)),
                    Some(&json!({})),
                )
                .await?;
            // Withdrawn, or refused by the room: it stops being offered, or is tried again.
            if status == 200 {
                self.matrix_remember(plan, dest, value, received, from, room)
                    .await?;
            }
        }
        Ok(())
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

    /// The room `user` is reached in alone: the last one that still has them in it or invited, or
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
            let (status, body) = self
                .matrix(
                    plan,
                    dest,
                    value,
                    received,
                    "GET",
                    &format!(
                        "/_matrix/client/v3/rooms/{}/state/m.room.member/{}",
                        segment(room),
                        segment(user)
                    ),
                    None,
                )
                .await?;
            if status == 200
                && object(status, &body)?
                    .get("membership")
                    .and_then(Value::as_str)
                    .is_some_and(|held| matches!(held, "join" | "invite"))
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
