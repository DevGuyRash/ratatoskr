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
    let locator = Locator::parse("ratatoskr:loc/key.sealed".into())?;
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
                "locator":"ratatoskr:loc/key.sealed","sender_alias":"my contact"}),
        ));
    }
    let mut oversized = aliases.clone();
    oversized.set_space(space(), "界".repeat(32))?;
    oversized.set_contact(p(1), "界".repeat(32))?;
    let long = Locator::parse(format!("ratatoskr:loc/key.{}", "a".repeat(340)))?;
    checks.push(check(
        "notice over 512 bytes is refused even with legal alias lengths",
        refused(
            Notice::build(&oversized, space(), Event::Digest, 3, long, Some(p(1)), opt),
            Outcome::Malformed,
        ),
    ));
    Ok(())
}
