use super::*;
use crate::usepath::Received;
use rtk_net::{Connection, Limits, Protocol, SendProgress};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) struct Session {
    connection: Connection,
    mailbox: String,
    validity: u32,
    /// The server said it has IDLE (RFC 2177).
    idles: bool,
}
pub(super) fn address(value: &str) -> Result<()> {
    atom(value, 254)?;
    if !value.contains('@') || !value.is_ascii() || value.bytes().any(|b| b"<> \\\"".contains(&b)) {
        return Err(outside());
    }
    Ok(())
}
fn limits() -> Limits {
    Limits {
        request_bytes: MAX_DOCUMENT,
        response_bytes: MAX_DOCUMENT,
        ..Default::default()
    }
}
async fn line(c: &mut Connection, received: &Received) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    read_line(c, &mut bytes, received).await?;
    Ok(bytes)
}
/// What a line read holds is kept as it arrived when the read ends, fails, or is abandoned
/// midway by a timeout that cancels it (§7.11 Tier L).
struct Kept<'a> {
    bytes: &'a mut Vec<u8>,
    received: &'a Received,
}
impl Drop for Kept<'_> {
    fn drop(&mut self) {
        self.received.keep(self.bytes);
    }
}
/// Read one line onto `bytes`, which may already hold the start of a line a timed-out read left
/// there. The line is kept as it arrived, before anything judges it (§7.11 Tier L): once it
/// ends or fails, or, if a timeout cancels the read, as far as it got; a later read that
/// completes it keeps it whole.
async fn read_line(c: &mut Connection, bytes: &mut Vec<u8>, received: &Received) -> Result<()> {
    let mut ended = false;
    let line = Kept {
        bytes: &mut *bytes,
        received,
    };
    for _ in line.bytes.len()..8192 {
        let Ok(b) = c.read_u8().await else {
            break;
        };
        line.bytes.push(b);
        if b == b'\n' {
            ended = true;
            break;
        }
    }
    drop(line);
    if !ended || !bytes.ends_with(b"\r\n") {
        return Err(fixed_error());
    }
    bytes.truncate(bytes.len() - 2);
    Ok(())
}
async fn write(c: &mut Connection, bytes: &[u8]) -> Result<()> {
    c.write_all(bytes).await.map_err(|_| fixed_error())
}
async fn smtp_reply(c: &mut Connection, code: &[u8], received: &Received) -> Result<Vec<Vec<u8>>> {
    let mut lines = Vec::new();
    for _ in 0..64 {
        let bytes = line(c, received).await?;
        if bytes.get(..3) != Some(code) {
            return Err(fixed_error());
        }
        let last = match bytes.get(3) {
            Some(b' ') => true,
            Some(b'-') => false,
            _ => return Err(fixed_error()),
        };
        lines.push(bytes);
        if last {
            return Ok(lines);
        }
    }
    Err(fixed_error())
}
fn sasl(account: &str, value: &SecretValue) -> Result<Zeroizing<String>> {
    if value.expose().len() > 4096 || value.expose().contains(&0) || account.contains('\0') {
        return Err(outside());
    }
    let mut bytes = Zeroizing::new(vec![0]);
    bytes.extend(account.as_bytes());
    bytes.push(0);
    bytes.extend(value.expose());
    Ok(Zeroizing::new(data_encoding::BASE64.encode(&bytes)))
}
impl Custodian {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn platform_mail(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        from: &str,
        to: &str,
        mime: &[u8],
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        let Destination::Origin {
            origin,
            identity_pin,
        } = dest
        else {
            return Err(outside());
        };
        let network = self
            .network(Some(*identity_pin))
            .ok_or(Error::from(Outcome::CapabilityAbsent))?;
        let mut c = network
            .connect_smtp(
                rtk_net::Destination::parse(origin)?,
                limits(),
                SendProgress::default(),
            )
            .await
            .map_err(|e| Error::new(rtk_types::HasOutcome::outcome(&e), crate::net::NOT_SENT))?;
        smtp_reply(&mut c, b"220", received).await?;
        write(&mut c, b"EHLO localhost\r\n").await?;
        let capabilities = smtp_reply(&mut c, b"250", received).await?;
        if !capabilities.iter().any(|l| {
            l.get(4..).is_some_and(|b| {
                b.starts_with(b"AUTH ") && b.split(|c| *c == b' ').any(|m| m == b"PLAIN")
            })
        }) {
            return Err(outside());
        }
        let auth = Zeroizing::new(format!("AUTH PLAIN {}\r\n", *sasl(&plan.account, value)?));
        write(&mut c, auth.as_bytes()).await?;
        smtp_reply(&mut c, b"235", received).await?;
        write(&mut c, format!("MAIL FROM:<{from}>\r\n").as_bytes()).await?;
        smtp_reply(&mut c, b"250", received).await?;
        write(&mut c, format!("RCPT TO:<{to}>\r\n").as_bytes()).await?;
        smtp_reply(&mut c, b"250", received).await?;
        write(&mut c, b"DATA\r\n").await?;
        smtp_reply(&mut c, b"354", received).await?;
        let mut wire = Zeroizing::new(Vec::new());
        let has_id = mime
            .split(|b| *b == b'\n')
            .take_while(|line| !line.is_empty() && *line != b"\r")
            .any(|line| {
                line.split(|b| *b == b':')
                    .next()
                    .is_some_and(|name| name.eq_ignore_ascii_case(b"Message-ID"))
            });
        if !has_id {
            let effect = plan
                .effect
                .ok_or(Error::from(Outcome::JournalUnavailable))?;
            let id = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&effect.0));
            wire.extend(format!("Message-ID: <{id}@ratatoskr.invalid>\r\n").as_bytes());
        }
        for part in mime.split(|b| *b == b'\n') {
            let part = part.strip_suffix(b"\r").unwrap_or(part);
            if part.starts_with(b".") {
                wire.push(b'.');
            }
            wire.extend(part);
            wire.extend(b"\r\n");
        }
        wire.extend(b".\r\n");
        // Once DATA bytes can leave, every failure is ambiguous; never retry mail silently.
        write(&mut c, &wire)
            .await
            .map_err(|_| Error::unknown("mail delivery ambiguous"))?;
        smtp_reply(&mut c, b"250", received)
            .await
            .map_err(|_| Error::unknown("mail delivery ambiguous"))?;
        Ok((250, Zeroizing::new(Vec::new())))
    }
    pub(super) async fn platform_mailbox(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        session: Option<super::Session>,
        received: &crate::usepath::Received,
    ) -> Result<(super::Session, Vec<u8>)> {
        let Request::Mailbox {
            mailbox,
            after_uid,
            uid_validity,
            idle,
        } = &plan.request
        else {
            return Err(outside());
        };
        if mailbox.contains(['"', '\\']) {
            return Err(outside());
        }
        let mut session = match session {
            Some(super::Session::Mailbox(s)) if s.mailbox == *mailbox => s,
            _ => {
                self.mailbox_open(plan, dest, value, received, mailbox)
                    .await?
            }
        };
        if uid_validity.is_some_and(|v| v != session.validity) {
            // The answer names the new number, and no mail: `after_uid` belongs to the old one.
            let body = serde_json::to_vec(
                &serde_json::json!({"uid_validity":session.validity,"uid":after_uid,"mail":null}),
            )
            .map_err(|_| fixed_error())?;
            return Ok((super::Session::Mailbox(session), body));
        }
        let c = &mut session.connection;
        c.begin_operation(limits(), SendProgress::default())?;
        let after = after_uid.checked_add(1).ok_or_else(outside)?;
        let mut uid = search(c, after, received).await?;
        if uid.is_none() && *idle && session.idles {
            write(c, b"idle IDLE\r\n").await?;
            if !line(c, received).await?.starts_with(b"+") {
                return Err(fixed_error());
            }
            c.begin_operation(limits(), SendProgress::default())?;
            // Bound the long poll below the authenticated IPC deadline. Complete IDLE before
            // returning the reusable session; a partial IDLE is never reused.
            let mut pending = Vec::new();
            match tokio::time::timeout(
                std::time::Duration::from_secs(5),
                read_line(c, &mut pending, received),
            )
            .await
            {
                Ok(bytes) => {
                    bytes?;
                    write(c, b"DONE\r\n").await?;
                    tagged(c, b"idle", received).await?;
                    uid = search(c, after, received).await?;
                }
                Err(_) => {
                    write(c, b"DONE\r\n").await?;
                    // Retain partial notification bytes across the wait timeout. Never
                    // mistake the tail of a split server line for the tagged IDLE result.
                    tokio::time::timeout(std::time::Duration::from_secs(1), async {
                        if !pending.is_empty() {
                            read_line(c, &mut pending, received).await?;
                        }
                        tagged(c, b"idle", received).await
                    })
                    .await
                    .map_err(|_| fixed_error())??;
                    let body = serde_json::to_vec(
                        &serde_json::json!({"uid_validity":session.validity,"uid":after_uid,"mail":null}),
                    )
                    .map_err(|_| fixed_error())?;
                    return Ok((super::Session::Mailbox(session), body));
                }
            }
        }
        let Some(uid) = uid else {
            let body = serde_json::to_vec(
                &serde_json::json!({"uid_validity":session.validity,"uid":after_uid,"mail":null}),
            )
            .map_err(|_| fixed_error())?;
            return Ok((super::Session::Mailbox(session), body));
        };
        write(
            c,
            format!("fetch UID FETCH {uid} (UID BODY.PEEK[])\r\n").as_bytes(),
        )
        .await?;
        let mut mail: Option<Vec<u8>> = None;
        for _ in 0..64 {
            let bytes = line(c, received).await?;
            if bytes.starts_with(b"fetch OK ") {
                let bytes = mail.ok_or_else(fixed_error)?;
                let body = serde_json::to_vec(&serde_json::json!({"uid_validity":session.validity,"uid":uid,"mail":data_encoding::BASE64.encode(&bytes)})).map_err(|_| fixed_error())?;
                return Ok((super::Session::Mailbox(session), body));
            }
            if bytes.starts_with(b"fetch ") {
                return Err(fixed_error());
            }
            if bytes.ends_with(b"}") {
                let text = std::str::from_utf8(&bytes).map_err(|_| fixed_error())?;
                let (_, suffix) = text.rsplit_once('{').ok_or_else(fixed_error)?;
                let n: usize = suffix
                    .trim_end_matches('}')
                    .parse()
                    .map_err(|_| fixed_error())?;
                if n > MAX_FILE || mail.is_some() {
                    return Err(fixed_error());
                }
                let mut data = Zeroizing::new(vec![0; n]);
                let read = c.read_exact(&mut data).await;
                received.keep(&data);
                read.map_err(|_| fixed_error())?;
                mail = Some(received.scrub(
                    &crate::scrub::Scrubber::new(value.expose()),
                    &data,
                    b"[redacted]",
                ));
            }
        }
        Err(fixed_error())
    }
    async fn mailbox_open(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        mailbox: &str,
    ) -> Result<Session> {
        let Destination::Origin {
            origin,
            identity_pin,
        } = dest
        else {
            return Err(outside());
        };
        let destination = rtk_net::Destination::parse(origin)?;
        let implicit = destination.protocol() == Protocol::Imaps;
        let network = self
            .network(Some(*identity_pin))
            .ok_or(Error::from(Outcome::CapabilityAbsent))?;
        let mut c = network
            .connect_imap(destination, limits(), SendProgress::default())
            .await?;
        if implicit && !line(&mut c, received).await?.starts_with(b"* OK ") {
            return Err(fixed_error());
        }
        write(&mut c, b"cap CAPABILITY\r\n").await?;
        let caps = tagged(&mut c, b"cap", received).await?;
        if !caps
            .iter()
            .any(|l| l.split(|b| *b == b' ').any(|m| m == b"AUTH=PLAIN"))
        {
            return Err(outside());
        }
        write(&mut c, b"auth AUTHENTICATE PLAIN\r\n").await?;
        if !line(&mut c, received).await?.starts_with(b"+") {
            return Err(fixed_error());
        }
        let auth = Zeroizing::new(format!("{}\r\n", *sasl(&plan.account, value)?));
        write(&mut c, auth.as_bytes()).await?;
        let signed_in = tagged(&mut c, b"auth", received).await?;
        // Some servers say it only to an account they know.
        let idles = caps.iter().chain(&signed_in).any(|line| {
            line.split(|b| b" []".contains(b))
                .any(|word| word.eq_ignore_ascii_case(b"IDLE"))
        });
        write(
            &mut c,
            format!("select SELECT \"{mailbox}\"\r\n").as_bytes(),
        )
        .await?;
        let lines = tagged(&mut c, b"select", received).await?;
        let validity = lines
            .iter()
            .find_map(|l| {
                let text = std::str::from_utf8(l).ok()?;
                let (_, tail) = text.split_once("[UIDVALIDITY ")?;
                tail.split(']').next()?.parse::<u32>().ok()
            })
            .filter(|v| *v > 0)
            .ok_or_else(fixed_error)?;
        Ok(Session {
            connection: c,
            mailbox: mailbox.into(),
            validity,
            idles,
        })
    }
}
async fn tagged(c: &mut Connection, tag: &[u8], received: &Received) -> Result<Vec<Vec<u8>>> {
    let mut lines = Vec::new();
    for _ in 0..64 {
        let l = line(c, received).await?;
        let mut words = l.split(|b| *b == b' ');
        if words.next() == Some(tag) {
            if words.next() != Some(b"OK") {
                return Err(fixed_error());
            }
            lines.push(l);
            return Ok(lines);
        }
        lines.push(l);
    }
    Err(fixed_error())
}
async fn search(c: &mut Connection, after: u32, received: &Received) -> Result<Option<u32>> {
    write(c, format!("search UID SEARCH UID {after}:*\r\n").as_bytes()).await?;
    let lines = tagged(c, b"search", received).await?;
    let mut found = None;
    for l in lines {
        if let Some(ids) = l.strip_prefix(b"* SEARCH") {
            for id in ids.split(|b| *b == b' ').filter(|b| !b.is_empty()) {
                let id: u32 = std::str::from_utf8(id)
                    .map_err(|_| fixed_error())?
                    .parse()
                    .map_err(|_| fixed_error())?;
                if id >= after {
                    found = Some(found.map_or(id, |old: u32| old.min(id)));
                }
            }
        }
    }
    Ok(found)
}
