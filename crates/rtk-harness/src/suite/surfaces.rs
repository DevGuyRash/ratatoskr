//! Local HTTP authorization and recipient-selected notice projections (PRD §17.5, §17.6, §21.2).
use super::*;
use rtk_bridges::notice::{Event, LocalAliases, Locator, Notice, OptIns};
use rtk_ipc::{IpcError, LoopbackHttpGuard, TokenRegistry};

pub(super) fn run(results: &mut Results, rng: &mut SeededRng) -> Result<(), Error> {
    let tokens = TokenRegistry::new();
    let authorization = tokens.mint(rng)?.authorization_header();
    let host = "127.0.0.1:8111";
    let app = "https://local.invalid";
    let guard = LoopbackHttpGuard::new(host, [app], tokens)?;
    let request = |host, origin| guard.check(Some(authorization.as_str()), Some(host), origin);
    results.insert(
        "H-RCH-2",
        vec![
            check(
                "configured client reaches the authenticated loopback surface",
                request(host, Some(app)).is_ok(),
            ),
            check(
                "rebound DNS name cannot stand in for the numeric authority",
                matches!(
                    request("rebound.invalid:8111", Some("https://rebound.invalid")),
                    Err(IpcError::HostRejected)
                ),
            ),
            check(
                "wrong Host port with an allowed origin is refused",
                matches!(
                    request("127.0.0.1:8112", Some(app)),
                    Err(IpcError::HostRejected)
                ),
            ),
            check(
                "correct Host cannot override the browser origin",
                matches!(
                    request(host, Some("https://rebound.invalid")),
                    Err(IpcError::OriginRejected)
                ),
            ),
        ],
    );

    let mut aliases = LocalAliases::default();
    aliases.set_space(space(), "my room".into())?;
    aliases.set_contact(p(1), "my contact".into())?;
    let opt = OptIns {
        sender_alias: true,
        mention: true,
        reply: true,
    };
    let locator = Locator::parse(rtk_links::locator::native(&rtk_proto::Locator {
        key_id: rtk_proto::LocatorKeyId([1; 16]),
        sealed: vec![2; 48],
    }))?;
    let checks = results.entry("H-LNK-9").or_default();
    // Sender and space display names never enter Notice::build. Check the entire wire
    // object, including derived notices, so adding a peer-controlled field fails.
    for (kind, name) in [
        (Event::NewMessage, "new-message"),
        (Event::NewMember, "new-member"),
        (Event::Request, "request"),
        (Event::DecisionPending, "decision-pending"),
        (Event::Digest, "digest"),
        (Event::Mention, "mention"),
        (Event::Reply, "reply"),
    ] {
        let notice = Notice::build(&aliases, space(), kind, 3, locator.clone(), Some(p(1)), opt)?;
        let wire: serde_json::Value =
            serde_json::from_slice(&notice.bytes()?).map_err(|_| Error::Malformed)?;
        checks.push(check(
            &format!("{name} uses only local aliases and closed fields"),
            wire == serde_json::json!({"event":name,"space_alias":"my room","count":"2–5",
                "locator":locator.as_str(),"sender_alias":"my contact"}),
        ));
    }
    let mut oversized = aliases.clone();
    oversized.set_space(space(), "界".repeat(32))?;
    oversized.set_contact(p(1), "界".repeat(32))?;
    let long = Locator::parse(rtk_links::locator::native(&rtk_proto::Locator {
        key_id: rtk_proto::LocatorKeyId([1; 16]),
        sealed: vec![2; 250],
    }))?;
    checks.push(check(
        "notice over 512 bytes is refused even with legal alias lengths",
        refused(
            Notice::build(&oversized, space(), Event::Digest, 3, long, Some(p(1)), opt),
            Outcome::Malformed,
        ),
    ));
    relay_sealed_mail(results, rng)
}

// PRD §17.6, H-LNK-10. Observe the production MIME boundary for an initial send
// and its reply. The fixture contains only the public recipient certificate.
fn relay_sealed_mail(results: &mut Results, rng: &mut SeededRng) -> Result<(), Error> {
    use rtk_bridges::email::protect;
    let (key, now) = mail_recipient()?;
    let mut send = |at, parent: Option<&rtk_bridges::email::MailThread>| {
        protect(
            "bridge@example.test",
            "reader@example.test",
            "Tue, 17 Jun 2025 00:00:00 +0000",
            "Autumn reading list",
            "Unpublished chapter",
            &[rtk_bridges::outbound::File {
                name: "reading-list.pdf".into(),
                media_type: "application/pdf".into(),
                bytes: b"first draft of the reading list".to_vec(),
            }],
            &key,
            at,
            rng,
            parent,
        )
    };
    let first = send(now, None)?;
    let reply = send(now, Some(first.thread()))?;
    let expired = send(
        now.saturating_add(DurationMs::from_hours(1)),
        Some(reply.thread()),
    );
    let checks = results.entry("H-LNK-10").or_default();
    checks.push(check(
        crate::coverage::MAIL_EXPIRY,
        refused(expired, Outcome::PolicyInputStale),
    ));
    checks.push(check(
        "reply uses a distinct random Message-ID",
        first.thread().id() != reply.thread().id(),
    ));
    for (kind, mail, parent) in [
        ("initial", &first, None),
        ("reply", &reply, Some(first.thread().id())),
    ] {
        let wire = std::str::from_utf8(mail.bytes()).map_err(|_| Error::Malformed)?;
        let (headers, body) = wire.split_once("\r\n\r\n").ok_or(Error::Malformed)?;
        let mut fields = BTreeMap::new();
        for line in headers.lines() {
            let (name, value) = line.split_once(": ").ok_or(Error::Malformed)?;
            if fields.insert(name, value).is_some() {
                return Err(Error::Malformed);
            }
        }
        let mime = fields.remove("Content-Type").ok_or(Error::Malformed)?;
        let boundary = mime
            .strip_prefix(
                "multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"",
            )
            .and_then(|s| s.strip_suffix('"'))
            .ok_or(Error::Malformed)?;
        let id = format!("<{}@ratatoskr.invalid>", mail.thread().id());
        let mut expected = BTreeMap::from([
            ("From", "bridge@example.test"),
            ("To", "reader@example.test"),
            ("Date", "Tue, 17 Jun 2025 00:00:00 +0000"),
            ("Subject", "Encrypted message"),
            ("Message-ID", id.as_str()),
            ("MIME-Version", "1.0"),
        ]);
        let reference;
        if let Some(parent) = parent {
            reference = format!("<{parent}@ratatoskr.invalid>");
            expected.insert("In-Reply-To", &reference);
            expected.insert("References", &reference);
        }
        checks.push(check(
            &format!("{kind} exposes only permitted headers and placeholder subject"),
            fields == expected
                && [mail.thread().id(), boundary]
                    .iter()
                    .all(|s| s.len() == 32 && s.bytes().all(|c| c.is_ascii_hexdigit())),
        ));
        let start = format!(
            "--{boundary}\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n"
        );
        let end = format!("\r\n--{boundary}--\r\n");
        let armor = body
            .strip_prefix(&start)
            .and_then(|b| b.strip_suffix(&end))
            .ok_or(Error::Malformed)?;
        checks.push(check(
            &format!("{kind} has one encrypted payload and no visible attachment metadata"),
            armor.starts_with("-----BEGIN PGP MESSAGE-----")
                && armor.trim_end().ends_with("-----END PGP MESSAGE-----")
                && armor.matches("-----BEGIN PGP MESSAGE-----").count() == 1
                && !armor.contains(boundary)
                && [
                    "Autumn reading list",
                    "Unpublished chapter",
                    "reading-list.pdf",
                    "application/pdf",
                    "first draft of the reading list",
                ]
                .iter()
                .all(|s| {
                    !wire.contains(s) && !wire.contains(&data_encoding::BASE64.encode(s.as_bytes()))
                }),
        ));
    }
    Ok(())
}

pub(super) fn mail_recipient() -> Result<(rtk_bridges::email::BoundEncryptionKey, Timestamp), Error>
{
    use rtk_bridges::email::BoundEncryptionKey;
    let cert = include_str!("../../../rtk-crypto/tests/fixtures/openpgp-cert.asc");
    let fingerprints = include_str!("../../../rtk-crypto/tests/fixtures/openpgp-fingerprints.txt");
    let fingerprint = data_encoding::HEXUPPER
        .decode(
            fingerprints
                .lines()
                .nth(2)
                .ok_or(Error::Malformed)?
                .as_bytes(),
        )
        .map_err(|_| Error::Malformed)?;
    let now = Timestamp::from_millis(1_750_000_000_000);
    let key = BoundEncryptionKey::parse(
        cert,
        &fingerprint,
        p(2),
        now.saturating_add(DurationMs::from_hours(1)),
    )?;
    Ok((key, now))
}
