//! The native-client side of enrollment by ticket (§4.2).
//!
//! `rtk enroll --issue-ticket` asks the daemon for a ticket whose bearer token is sealed to a
//! key this process generated, opens it here and prints the ticket to hand over out of band.
//! `rtk enroll --ticket` presents a handed-over ticket to the enrolling daemon, which never sees
//! the token, and seals the token to the issuer's claim key, bound to the presentation, in the
//! claim it prints to carry back. The token crosses the local API only sealed.

use rtk_api::dto::{Rce, TicketPrincipal};
use rtk_crypto::X25519Secret;
use rtk_identity::{TicketGrant, TicketPresentation};
use rtk_sdk::{TicketBearer, TicketHandoff};
use rtk_types::{HasOutcome, Outcome};
use serde_json::Value;
use zeroize::Zeroizing;

/// The client-side half of a ticket step, finished once the daemon has answered.
pub enum Pending {
    /// The key the requested ticket's bearer token is sealed to.
    Issue(X25519Secret),
    /// The handed-over ticket's bearer token, to seal into the claim.
    Present(TicketBearer),
}

/// The `issue-ticket` link step for a new key this process holds until the answer arrives.
pub fn issue(principal: &TicketPrincipal, lifetime: Option<Value>) -> (Value, Pending) {
    let key = X25519Secret::generate(&mut rand_core::OsRng);
    let mut link = serde_json::json!({
        "step": "issue-ticket",
        "recipient": data_encoding::HEXLOWER.encode(&key.public_key().to_bytes()),
        "principal": principal,
    });
    if let Some(lifetime) = lifetime {
        link["lifetime"] = lifetime;
    }
    (link, Pending::Issue(key))
}

/// A handed-over ticket, or the one in the file `@FILE` names.
fn read(handoff: &str) -> Result<TicketHandoff, Outcome> {
    let text = match handoff.strip_prefix('@') {
        Some(path) => {
            Zeroizing::new(std::fs::read_to_string(path).map_err(|_| Outcome::Malformed)?)
        }
        None => Zeroizing::new(handoff.to_owned()),
    };
    TicketHandoff::parse(&text).map_err(|_| Outcome::Malformed)
}

/// The public part of a handed-over ticket.
pub fn public(handoff: &str) -> Result<Value, Outcome> {
    let ticket = Rce::new(&read(handoff)?.ticket).map_err(|_| Outcome::Malformed)?;
    serde_json::to_value(&ticket).map_err(|_| Outcome::Malformed)
}

/// The `present-ticket` link step for a handed-over ticket (`@FILE` reads it from a file).
pub fn present(handoff: &str) -> Result<(Value, Pending), Outcome> {
    let handoff = read(handoff)?;
    let ticket = Rce::new(&handoff.ticket).map_err(|_| Outcome::Malformed)?;
    let link = serde_json::json!({
        "step": "present-ticket",
        "ticket": serde_json::to_value(&ticket).map_err(|_| Outcome::Malformed)?,
    });
    Ok((link, Pending::Present(handoff.bearer)))
}

/// Finish a ticket step on the daemon's completed answer: print the opened ticket to hand
/// over, or the claim to carry back.
pub fn finish(pending: Pending, value: &mut Value) -> Result<(), Outcome> {
    let result = &mut value["reply"]["result"];
    match pending {
        Pending::Issue(key) => {
            let grant: Rce<TicketGrant> =
                serde_json::from_value(result["ticket"].clone()).map_err(|_| Outcome::Malformed)?;
            let grant = grant.decode().map_err(|_| Outcome::Malformed)?;
            let handoff = TicketHandoff::open(grant, &key).map_err(|error| error.outcome())?;
            let text = handoff.to_text().map_err(|error| error.outcome())?;
            result["handoff"] = Value::String(text.to_string());
        }
        Pending::Present(bearer) => {
            let presentation: Rce<TicketPresentation> =
                serde_json::from_value(result["presentation"].clone())
                    .map_err(|_| Outcome::Malformed)?;
            let presentation = presentation.decode().map_err(|_| Outcome::Malformed)?;
            let claim = bearer.claim(presentation).map_err(|_| Outcome::Failed)?;
            result["claim"] =
                serde_json::to_value(Rce::new(&claim).map_err(|_| Outcome::Malformed)?)
                    .map_err(|_| Outcome::Malformed)?;
        }
    }
    Ok(())
}
