//! Telegram's Bot API (§17.6, §25 E3). The bot's token is part of every path, so only the request
//! builder in `transfer` ever sees a whole URL. A post to a group that has since become a
//! supergroup is refused with the group's new number, and is made there.
use super::transfer::{json_bytes, multipart, object, segment, whole};
use super::*;
use rtk_env::log::{Step, note};
use rtk_types::HasOutcome;
use serde_json::{Value, json};

/// Updates asked for at once, and what is asked for when that many are more than a reply may hold.
const PAGES: [usize; 3] = [16, 4, 1];
/// What a person who pressed a button is told, in the 200 characters Telegram shows.
const PROPOSED: &str = "If this chat is bridged to a Ratatoskr space, this is now a proposal there. Nothing has run. It runs only if a member confirms it on a device of their own; otherwise it lapses.";

/// Telegram makes a link of any `@name` it finds, and tells whoever has that name. Mirrored text
/// mentions nobody.
pub fn telegram_text(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut before = ' ';
    let mut rest = text.chars().peekable();
    while let Some(c) = rest.next() {
        out.push(c);
        if c == '@'
            && !before.is_alphanumeric()
            && rest.peek().is_some_and(char::is_ascii_alphanumeric)
        {
            out.push('\u{200b}');
        }
        before = c;
    }
    (out.chars().count() <= 4096).then_some(out)
}
/// Where the group a request named is now, when that is why Telegram refused it.
fn moved(status: u16, body: &[u8]) -> Option<String> {
    if status != 400 {
        return None;
    }
    serde_json::from_slice::<Value>(body)
        .ok()?
        .pointer("/parameters/migrate_to_chat_id")?
        .as_i64()
        .map(|chat| chat.to_string())
}

impl Custodian {
    #[allow(clippy::too_many_arguments)]
    async fn telegram(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        method: &str,
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        self.platform_http(
            plan,
            dest,
            value,
            received,
            "POST",
            method,
            content_type,
            body,
        )
        .await
    }

    /// The next updates from `offset`, which confirms every one before it.
    pub(super) async fn telegram_updates(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        offset: Option<&str>,
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        let mut reply = Err(Error::from(Outcome::Overloaded));
        for limit in PAGES {
            // Named every time: an earlier use of the bot may have left another choice in force.
            let path = format!(
                "/getUpdates?timeout=5&limit={limit}&allowed_updates={}{}",
                segment(r#"["message","callback_query"]"#),
                offset
                    .map(|offset| format!("&offset={}", segment(offset)))
                    .unwrap_or_default()
            );
            reply = self
                .platform_http(
                    plan,
                    dest,
                    value,
                    received,
                    "GET",
                    &path,
                    "application/json",
                    vec![],
                )
                .await;
            if !matches!(&reply, Err(error) if error.outcome() == Outcome::Overloaded) {
                break;
            }
        }
        let (status, body) = reply?;
        let pressed: Vec<String> = serde_json::from_slice::<Value>(&body)
            .ok()
            .as_ref()
            .and_then(|reply| reply.get("result"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|update| update.pointer("/callback_query/id")?.as_str())
            .map(str::to_owned)
            .collect();
        // Whoever pressed a button sees it as still working until it is answered. An answer that
        // fails costs them only that.
        for id in pressed {
            let answer = json!({"callback_query_id": id, "text": PROPOSED, "show_alert": true});
            if let Err(error) = self
                .telegram(
                    plan,
                    dest,
                    value,
                    received,
                    "/answerCallbackQuery",
                    "application/json",
                    json_bytes(&answer)?,
                )
                .await
            {
                note!(
                    Debug,
                    Step::Bridge,
                    "a Telegram button was not answered; it goes on showing as working",
                    outcome = error.outcome()
                );
            }
        }
        Ok((status, body))
    }

    /// The text first, so that its files follow the words about them. Telegram gives each its own
    /// message; the reply returned is the first one's, and names them all.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn telegram_post(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        target: &str,
        text: &str,
        files: &[File],
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        let text = telegram_text(text).ok_or_else(outside)?;
        let mut chat = target.to_owned();
        let mut first = None;
        let mut parts = Vec::with_capacity(files.len() + 1);
        let words = (!text.trim().is_empty() || files.is_empty()).then_some(None);
        for part in words.into_iter().chain(files.iter().map(Some)) {
            let sent = self
                .telegram_part(plan, dest, value, received, &mut chat, &text, part)
                .await;
            // Once something is up, a later part that failed leaves the whole half made.
            let (status, body) = match sent {
                Err(_) if first.is_some() => {
                    return Err(Error::unknown("platform transfer incomplete"));
                }
                sent => sent?,
            };
            let taken = object(status, &body)
                .ok()
                .filter(|reply| reply.get("ok") == Some(&Value::Bool(true)));
            let Some(taken) = taken else {
                if first.is_some() {
                    return Err(Error::unknown("platform transfer incomplete"));
                }
                return Ok((status, body));
            };
            let number = |pointer: &str| taken.pointer(pointer).and_then(Value::as_i64);
            let (Some(chat), Some(message)) =
                (number("/result/chat/id"), number("/result/message_id"))
            else {
                return Err(Error::unknown("the message has no number"));
            };
            // Telegram numbers messages within a chat, so each is named by both.
            parts.push(format!("{chat}/{message}"));
            first.get_or_insert(body);
        }
        Ok((200, whole(&first.ok_or_else(outside)?, &parts)?))
    }

    #[allow(clippy::too_many_arguments)]
    async fn telegram_part(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        chat: &mut String,
        text: &str,
        part: Option<&File>,
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        let mut followed = false;
        loop {
            let (method, content_type, body) = match part {
                None => (
                    "/sendMessage",
                    "application/json".to_owned(),
                    json_bytes(&json!({
                        "chat_id": chat, "text": text,
                        "link_preview_options": {"is_disabled": true},
                    }))?,
                ),
                Some(file) => {
                    let (content_type, body) = multipart(
                        &[("chat_id", chat.as_str())],
                        std::slice::from_ref(file),
                        "document",
                    )?;
                    ("/sendDocument", content_type, body)
                }
            };
            let (status, body) = self
                .telegram(plan, dest, value, received, method, &content_type, body)
                .await?;
            match moved(status, &body) {
                Some(now) if !followed => {
                    followed = true;
                    *chat = now;
                }
                _ => return Ok((status, body)),
            }
        }
    }

    /// Delete one message of a post, which its chat and its number name.
    pub(super) async fn telegram_delete(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        post: &str,
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        let (chat, message) = post.split_once('/').ok_or_else(outside)?;
        let message: u64 = message.parse().map_err(|_| outside())?;
        let (status, body) = self
            .telegram(
                plan,
                dest,
                value,
                received,
                "/deleteMessage",
                "application/json",
                json_bytes(&json!({"chat_id": chat, "message_id": message}))?,
            )
            .await?;
        // Telegram answers 400 for one that is gone and for one it will not delete.
        let gone = status == 400
            && serde_json::from_slice::<Value>(&body).is_ok_and(|reply| {
                reply["description"]
                    .as_str()
                    .is_some_and(|told| told.contains("message to delete not found"))
            });
        Ok((if gone { 404 } else { status }, body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// §22.8: Telegram's refusal is untrusted. Only a number names the group's new place.
        #[test]
        fn only_a_number_moves_a_group(
            chat in any::<i64>(),
            text in ".{0,32}",
            raw in prop::collection::vec(any::<u8>(), 0..256),
            status in 100_u16..600,
        ) {
            let answer = |chat: Value| {
                json!({"ok": false, "parameters": {"migrate_to_chat_id": chat}}).to_string()
            };
            prop_assert_eq!(moved(400, answer(json!(chat)).as_bytes()), Some(chat.to_string()));
            prop_assert_eq!(moved(400, answer(json!(text)).as_bytes()), None);
            if status != 400 {
                prop_assert_eq!(moved(status, answer(json!(chat)).as_bytes()), None);
            }
            let _ = moved(400, &raw);
        }
    }
}
