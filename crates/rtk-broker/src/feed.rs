//! Atom and JSON Feed renderings of a Listed transparent space (§17.5).
//!
//! The URL surface serves feeds of Listed transparent spaces only: a transparent space is
//! broker-readable by declaration, so its posts are in the clear at the broker, and a sealed
//! space has nothing the broker could render. Every other space gets the uniform not-found.
//! A feed is a plain `GET` with no headers (an R0 reader, §17.4).

use rtk_types::SpaceId;
use serde_json::json;

use crate::posts::Feed;

/// `ms` since the Unix epoch as an RFC 3339 UTC timestamp.
pub(crate) fn rfc3339(ms: u64) -> String {
    let secs = ms / 1_000;
    let millis = ms % 1_000;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to a proleptic Gregorian date (Hinnant's `civil_from_days`).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

/// Text made safe for XML 1.0 character data: markup escaped, and characters XML cannot carry
/// (controls other than tab, newline and carriage return) dropped.
fn xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(c),
            c if (c as u32) < 0x20 || c == '\u{fffe}' || c == '\u{ffff}' => {}
            c => out.push(c),
        }
    }
    out
}

/// A post's title: its first line, at most 80 characters.
fn title(text: &str) -> String {
    text.lines().next().unwrap_or("").chars().take(80).collect()
}

fn space_urn(space: SpaceId) -> String {
    format!(
        "urn:ratatoskr:space:{}",
        data_encoding::HEXLOWER.encode(space.as_bytes())
    )
}

fn names(feed: &Feed) -> (String, String) {
    feed.card.as_ref().map_or_else(
        || (String::from("Ratatoskr space"), String::new()),
        |card| {
            (
                card.statement.name.clone(),
                card.statement.description.clone(),
            )
        },
    )
}

/// The Atom (RFC 4287) rendering.
pub(crate) fn atom(space: SpaceId, feed: &Feed) -> String {
    let (name, description) = names(feed);
    let urn = space_urn(space);
    let updated = feed.posts.first().map_or(0, |post| post.at.as_millis());
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<feed xmlns=\"http://www.w3.org/2005/Atom\">\n<title>{}</title>\n<subtitle>{}</subtitle>\n<id>{urn}</id>\n<updated>{}</updated>\n",
        xml(&name),
        xml(&description),
        rfc3339(updated)
    );
    for post in &feed.posts {
        out.push_str(&format!(
            "<entry>\n<title>{}</title>\n<id>{urn}:{}</id>\n<updated>{}</updated>\n<author><name>{}</name></author>\n<content type=\"text\">{}</content>\n</entry>\n",
            xml(&title(&post.text)),
            post.seq.0,
            rfc3339(post.at.as_millis()),
            xml(&post.header.statement.sender_device.to_string()),
            xml(&post.text)
        ));
    }
    out.push_str("</feed>\n");
    out
}

/// The JSON Feed 1.1 rendering.
pub(crate) fn json_feed(space: SpaceId, feed: &Feed) -> Vec<u8> {
    let (name, description) = names(feed);
    let urn = space_urn(space);
    let items: Vec<_> = feed
        .posts
        .iter()
        .map(|post| {
            json!({
                "id": format!("{urn}:{}", post.seq.0),
                "title": title(&post.text),
                "content_text": post.text,
                "date_published": rfc3339(post.at.as_millis()),
                "authors": [{ "name": post.header.statement.sender_device.to_string() }],
                "_ratatoskr": { "reactions": post.reactions },
            })
        })
        .collect();
    let document = json!({
        "version": "https://jsonfeed.org/version/1.1",
        "title": name,
        "description": description,
        "items": items,
    });
    serde_json::to_vec(&document).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_covers_epoch_leap_days_and_centuries() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(rfc3339(4_107_542_399_999), "2100-02-28T23:59:59.999Z");
        assert_eq!(rfc3339(4_107_542_400_000), "2100-03-01T00:00:00.000Z");
        assert_eq!(rfc3339(1_791_454_001_123), "2026-10-08T10:06:41.123Z");
    }

    #[test]
    fn xml_escapes_markup_and_drops_what_xml_cannot_carry() {
        assert_eq!(
            xml("<a href=\"x\">'&'</a>\u{1}\t\n"),
            "&lt;a href=&quot;x&quot;&gt;&apos;&amp;&apos;&lt;/a&gt;\t\n"
        );
        assert_eq!(title("first line\nsecond"), "first line");
    }
}
