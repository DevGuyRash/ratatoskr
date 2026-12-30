//! Matrix over its client-server API (§17.6, §25 E3): what a sync leaves out and how one person is
//! reached. A room is the only address Matrix has, so a person is reached in a room the bridge's
//! own `m.direct` account data names as theirs alone: one they invited the bridge's account to, or
//! one it opened for them.
use super::transfer::{effect_id, field, json_bytes, object, segment, whole};
use super::*;
use rtk_types::{DurationMs, HasOutcome};
use serde_json::{Map, Value, json};

/// Events asked for at once, and what is asked for when that many are more than a reply may hold.
const PAGES: [usize; 3] = [50, 8, 1];
/// Invitations to a direct conversation taken up in one read, side by side.
const INVITATIONS: usize = 16;
/// Invitations that wait for a later read. A stranger can send any number.
const WAITING: usize = 1_000;
/// How long one waits for a server that never answers. Nobody waits longer for a conversation.
const WAITING_FOR: DurationMs = DurationMs::from_days(1);
/// Where the bridge's account keeps those: a sync tells of each invitation once.
const WAITING_DATA: &str = "org.ratatoskr.invitations";
/// How long taking them up may last after the sync began, within the time one use of the credential
/// has. Where none is new it is less, so that one that is never answered holds up little.
const INVITING: std::time::Duration = std::time::Duration::from_secs(6);
const INVITING_AGAIN: std::time::Duration = std::time::Duration::from_secs(1);
/// How long the look at a room may last that decides whether it is somebody's alone.
const LOOKING: std::time::Duration = std::time::Duration::from_secs(2);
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
        let mut invitations = true;
        let began = tokio::time::Instant::now();
        for limit in PAGES {
            let limit = if since.is_some() { limit } else { 1 };
            let none = json!({"types": []});
            let filter = json!({
                "presence": none, "account_data": none,
                "room": {
                    "ephemeral": none, "account_data": none, "state": none,
                    "timeline": timeline(limit),
                },
            });
            let path = format!(
                "/_matrix/client/v3/sync?set_presence=offline&timeout={}&filter={}{}",
                if since.is_some() { 5000 } else { 0 },
                percent(&filter),
                since
                    .map(|since| format!("&since={}", segment(since)))
                    .unwrap_or_default()
            );
            let (status, body) = self
                .matrix(plan, dest, value, received, "GET", &path, None)
                .await?;
            // Whatever is not the documented reply is released as it came, for the caller to refuse.
            let sync = serde_json::from_slice::<Value>(&body)
                .ok()
                .filter(|_| status == 200);
            let released = match sync {
                Some(mut sync) => {
                    if std::mem::take(&mut invitations) {
                        self.matrix_invitations(plan, dest, value, received, &sync, began)
                            .await?;
                    }
                    if let Some(rooms) = sync.get_mut("rooms").and_then(Value::as_object_mut) {
                        rooms.remove("invite");
                    }
                    self.matrix_owners(plan, dest, value, received, &mut sync)
                        .await?;
                    Zeroizing::new(json_bytes(&sync)?)
                }
                None => body,
            };
            if released.len() <= MAX_DOCUMENT {
                return Ok((status, released));
            }
        }
        Err(Outcome::Overloaded.into())
    }

    /// Say in `sync` whose room each direct one is in which something was said, so that it is known
    /// to be said to the bridge alone. The homeserver keeps the rooms for the bridge's account, and
    /// who is in one is asked every time: a third who came since would read the answer.
    async fn matrix_owners(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        sync: &mut Value,
    ) -> Result<()> {
        let spoken: Vec<String> = sync
            .pointer("/rooms/join")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .filter(|(_, room)| {
                room.pointer("/timeline/events")
                    .and_then(Value::as_array)
                    .is_some_and(|events| !events.is_empty())
            })
            .map(|(room, _)| room.clone())
            .collect();
        if spoken.is_empty() {
            return Ok(());
        }
        let direct = self
            .matrix_data(plan, dest, value, received, "m.direct")
            .await?;
        let looks = spoken.into_iter().filter_map(|room| {
            let mut kept = direct.iter().filter(|(_, rooms)| {
                rooms
                    .as_array()
                    .is_some_and(|rooms| rooms.iter().any(|held| *held == room))
            });
            let (Some((user, _)), None) = (kept.next(), kept.next()) else {
                return None;
            };
            Some(async move {
                let look = self.matrix_owner(plan, dest, value, received, &room);
                // Whoever fills their own room with more state than can be read in this time has
                // no private conversation there, and holds up nobody else's.
                let Ok(owner) = tokio::time::timeout(LOOKING, look).await else {
                    tracing::warn!("a Matrix room was too large to look at and was passed over");
                    return Ok(None);
                };
                let theirs = owner?.is_some_and(|(owner, _)| owner == *user);
                Ok::<_, Error>(theirs.then(|| (room, json!(user))))
            })
        });
        let owners: Map<String, Value> = futures::future::try_join_all(looks)
            .await?
            .into_iter()
            .flatten()
            .collect();
        if let Some(sync) = sync.as_object_mut() {
            sync.insert("bridge_direct".into(), Value::Object(owners));
        }
        Ok(())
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
            // More than a private conversation has.
            Err(error) if error.outcome() == Outcome::Overloaded => return Ok(None),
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
    /// each is. An invitation to any other room is its operator's to take up. What an invitation
    /// says of a room is another server's word, which that server can make up: whose room it is
    /// shows only in who is in it once the bridge is, and one that is not somebody's alone is left.
    ///
    /// Another server has a part in each and can answer as late as it likes, so none may last longer
    /// than [`INVITING`] after the sync `began`. One that was not settled in that time, or found no
    /// place among [`INVITATIONS`], is kept with the bridge's account for a later read, behind the
    /// others and for [`WAITING_FOR`].
    #[allow(clippy::too_many_arguments)]
    async fn matrix_invitations(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        sync: &Value,
        began: tokio::time::Instant,
    ) -> Result<()> {
        let now = self.inner.clock.now();
        let kept = self
            .matrix_data(plan, dest, value, received, WAITING_DATA)
            .await?;
        let kept: Vec<(String, u64)> = kept
            .get("rooms")
            .and_then(|rooms| serde_json::from_value(rooms.clone()).ok())
            .unwrap_or_default();
        let invited = sync.pointer("/rooms/invite").and_then(Value::as_object);
        let invited = invited.into_iter().flatten().filter(|(_, state)| {
            state
                .pointer("/invite_state/events")
                .and_then(Value::as_array)
                .is_some_and(|events| {
                    events.iter().any(|event| {
                        event["type"] == "m.room.member"
                            && event["state_key"] == plan.account.as_str()
                            && event.pointer("/content/is_direct") == Some(&Value::Bool(true))
                    })
                })
        });
        let mut waiting = kept.clone();
        waiting.retain(|(_, until)| *until > now.as_millis());
        let until = now.saturating_add(WAITING_FOR).as_millis();
        let mut limit = INVITING_AGAIN;
        for (room, _) in invited {
            limit = limit.max(INVITING.saturating_sub(began.elapsed()));
            if waiting.iter().any(|(known, _)| known == room) {
                continue;
            }
            if waiting.len() >= WAITING {
                tracing::warn!("too many Matrix invitations wait and one was passed over");
                break;
            }
            waiting.push((room.clone(), until));
        }
        let later = waiting.split_off(waiting.len().min(INVITATIONS));
        let taken = waiting.into_iter().map(async |(room, until)| {
            let taking = self.matrix_accept(plan, dest, value, received, &room);
            let taken = tokio::time::timeout(limit, taking).await;
            let taken = taken.unwrap_or_else(|_| Err(Outcome::TimedOut.into()));
            (room, until, taken)
        });
        let mut theirs = Vec::new();
        let mut unsettled = Vec::new();
        for (room, until, taken) in futures::future::join_all(taken).await {
            match taken {
                Ok(Some(user)) => theirs.push((user, room)),
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(outcome = %error.outcome(), "a Matrix invitation waits for a later read");
                    unsettled.push((room, until));
                }
            }
        }
        // Until both are kept the caller stays where it was, and is told of the same ones again.
        self.matrix_remember(plan, dest, value, received, theirs)
            .await?;
        let rest = [later, unsettled].concat();
        if rest == kept {
            return Ok(());
        }
        let rest = Map::from_iter([("rooms".to_owned(), json!(rest))]);
        self.matrix_keep(plan, dest, value, received, WAITING_DATA, rest)
            .await
    }

    /// Join `room`, and say whose it is. `None` settles it too: it was withdrawn, or is nobody's
    /// alone and was left again.
    async fn matrix_accept(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        room: &str,
    ) -> Result<Option<String>> {
        let path = |action: &str| format!("/_matrix/client/v3/rooms/{}/{action}", segment(room));
        let empty = json!({});
        let (status, _) = self
            .matrix(
                plan,
                dest,
                value,
                received,
                "POST",
                &path("join"),
                Some(&empty),
            )
            .await?;
        match status {
            200 => {}
            // Not now.
            429 | 500..=599 => {
                return Err(Error::new(Outcome::TargetUnavailable, crate::net::NOT_SENT));
            }
            // Withdrawn, or refused by the room.
            _ => return Ok(None),
        }
        match self.matrix_owner(plan, dest, value, received, room).await? {
            Some((user, true)) => Ok(Some(user)),
            _ => self
                .matrix(
                    plan,
                    dest,
                    value,
                    received,
                    "POST",
                    &path("leave"),
                    Some(&empty),
                )
                .await
                .map(|_| None),
        }
    }

    fn matrix_data_path(plan: &PlatformPlan, kind: &str) -> String {
        format!(
            "/_matrix/client/v3/user/{}/account_data/{kind}",
            segment(&plan.account)
        )
    }

    /// What the homeserver keeps as `kind` for the bridge's account. In `m.direct` that is the rooms
    /// it has with each person alone.
    async fn matrix_data(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        kind: &str,
    ) -> Result<Map<String, Value>> {
        let path = Self::matrix_data_path(plan, kind);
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

    /// Keep each room with the person it is of.
    async fn matrix_remember(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        theirs: Vec<(String, String)>,
    ) -> Result<()> {
        if theirs.is_empty() {
            return Ok(());
        }
        let mut direct = self
            .matrix_data(plan, dest, value, received, "m.direct")
            .await?;
        let mut news = false;
        for (user, room) in theirs {
            let rooms = direct.entry(user).or_insert_with(|| json!([]));
            let Some(rooms) = rooms.as_array_mut() else {
                return Err(fixed_error());
            };
            if !rooms.iter().any(|known| *known == room) {
                rooms.push(room.into());
                news = true;
            }
        }
        if !news {
            return Ok(());
        }
        self.matrix_keep(plan, dest, value, received, "m.direct", direct)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn matrix_keep(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        kind: &str,
        data: Map<String, Value>,
    ) -> Result<()> {
        let path = Self::matrix_data_path(plan, kind);
        let data = Value::Object(data);
        let (status, _) = self
            .matrix(plan, dest, value, received, "PUT", &path, Some(&data))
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
        let direct = self
            .matrix_data(plan, dest, value, received, "m.direct")
            .await?;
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
        let theirs = vec![(user.to_owned(), room.clone())];
        self.matrix_remember(plan, dest, value, received, theirs)
            .await?;
        Ok(Ok(room))
    }
}
