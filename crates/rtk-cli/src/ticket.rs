//! The native-client side of enrollment by ticket (§4.2).
//!
//! `rtk enroll --issue-ticket` asks the daemon for a ticket whose bearer token is sealed to a
//! key this process generated, opens it here and prints the ticket to hand over out of band.
//! `rtk enroll --ticket` presents a handed-over ticket to the enrolling daemon, which never sees
//! the token, and seals the token to the issuer's claim key, bound to the presentation, in the
//! claim it prints to carry back. The token crosses the local API only sealed.

use rtk_api::dto::Rce;
use rtk_crypto::{X25519Public, X25519Secret};
use rtk_identity::{EnrollmentTicket, TicketClaim, TicketGrant, TicketPresentation};
use rtk_types::Outcome;
use serde_json::Value;
use zeroize::Zeroizing;

/// A handed-over ticket is its public part, then `#`, then its bearer token.
const SEPARATOR: char = '#';

/// The client-side half of a ticket step, finished once the daemon has answered.
pub enum Pending {
    /// The key the requested ticket's bearer token is sealed to.
    Issue(X25519Secret),
    /// The handed-over ticket's claim key and bearer token, to seal into the claim.
    Present {
        claim_key: X25519Public,
        token: Zeroizing<Vec<u8>>,
    },
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok())
        .collect()
}

/// The `issue-ticket` link step for a new key this process holds until the answer arrives.
pub fn issue(human: bool, lifetime: Option<Value>) -> (Value, Pending) {
    let key = X25519Secret::generate(&mut rand_core::OsRng);
    let mut link = serde_json::json!({
        "step": "issue-ticket",
        "recipient": hex(&key.public_key().to_bytes()),
        "principal": if human { "human" } else { "agent" },
    });
    if let Some(lifetime) = lifetime {
        link["lifetime"] = lifetime;
    }
    (link, Pending::Issue(key))
}

/// The `present-ticket` link step for a handed-over ticket (`@FILE` reads it from a file).
pub fn present(handoff: &str) -> Result<(Value, Pending), Outcome> {
    let text = match handoff.strip_prefix('@') {
        Some(path) => {
            Zeroizing::new(std::fs::read_to_string(path).map_err(|_| Outcome::Malformed)?)
        }
        None => Zeroizing::new(handoff.to_owned()),
    };
    let (public, token) = text
        .trim()
        .split_once(SEPARATOR)
        .ok_or(Outcome::Malformed)?;
    let public = unhex(public).ok_or(Outcome::Malformed)?;
    let token = Zeroizing::new(unhex(token).ok_or(Outcome::Malformed)?);
    let (ticket, claim_key): (EnrollmentTicket, X25519Public) =
        rtk_codec::from_slice(&public).map_err(|_| Outcome::Malformed)?;
    let ticket = Rce::new(&ticket).map_err(|_| Outcome::Malformed)?;
    let link = serde_json::json!({
        "step": "present-ticket",
        "ticket": serde_json::to_value(&ticket).map_err(|_| Outcome::Malformed)?,
    });
    Ok((link, Pending::Present { claim_key, token }))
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
            let token = rtk_crypto::hpke_open(
                &key,
                rtk_identity::TICKET_GRANT_CONTEXT,
                &grant.ticket.id.0,
                &grant.sealed_token,
            )
            .map_err(|_| Outcome::DecryptFailed)?;
            let public = rtk_codec::to_vec(&(&grant.ticket, grant.claim_key))
                .map_err(|_| Outcome::Malformed)?;
            result["handoff"] =
                Value::String(format!("{}{SEPARATOR}{}", hex(&public), hex(&token)));
        }
        Pending::Present { claim_key, token } => {
            let presentation: Rce<TicketPresentation> =
                serde_json::from_value(result["presentation"].clone())
                    .map_err(|_| Outcome::Malformed)?;
            let presentation = presentation.decode().map_err(|_| Outcome::Malformed)?;
            let bound = presentation.digest().map_err(|_| Outcome::Malformed)?;
            let claim = TicketClaim {
                sealed_token: rtk_crypto::hpke_seal(
                    &claim_key,
                    rtk_identity::TICKET_CLAIM_CONTEXT,
                    &bound,
                    &token,
                )
                .map_err(|_| Outcome::Failed)?,
                presentation,
            };
            result["claim"] =
                serde_json::to_value(Rce::new(&claim).map_err(|_| Outcome::Malformed)?)
                    .map_err(|_| Outcome::Malformed)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips_and_refuses_odd_or_non_hex_text() {
        let bytes = [0u8, 1, 0x7f, 0xff];
        assert_eq!(hex(&bytes), "00017fff");
        assert_eq!(unhex("00017fff").unwrap(), bytes);
        assert!(unhex("0").is_none());
        assert!(unhex("zz").is_none());
        assert!(unhex("é0").is_none());
        assert!(unhex("+f").is_none());
    }
}
