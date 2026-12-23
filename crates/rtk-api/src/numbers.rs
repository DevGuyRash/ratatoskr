//! JSON numbers are taken exactly or refused (PRD §6.9, §10.3): the arguments of an operation are
//! what an approval and an attempt commit to, so a surface never rounds one on the way in.
use crate::{ApiError, ErrorKind};
use rtk_proto::Decimal;

/// Refuse JSON that holds a number `serde_json` would round. Every surface that decodes request
/// JSON checks the bytes it received, before it builds a value from them. This does not check that
/// the bytes are JSON; the decoder does.
pub fn exact_numbers(json: &[u8]) -> Result<(), ApiError> {
    let mut rest = json;
    while let Some((&byte, after)) = rest.split_first() {
        rest = match byte {
            b'"' => after_string(after),
            b'-' | b'0'..=b'9' => {
                let length = rest
                    .iter()
                    .position(|byte| {
                        !matches!(byte, b'0'..=b'9' | b'+' | b'-' | b'.' | b'e' | b'E')
                    })
                    .unwrap_or(rest.len());
                let (token, after) = rest.split_at(length);
                if !held_exactly(token) {
                    return Err(ApiError::new(ErrorKind::InvalidInput));
                }
                after
            }
            _ => after,
        };
    }
    Ok(())
}

/// What follows the closing quote of the string whose content starts here.
fn after_string(mut rest: &[u8]) -> &[u8] {
    while let Some((&byte, after)) = rest.split_first() {
        rest = match byte {
            b'"' => return after,
            b'\\' => after.get(1..).unwrap_or_default(),
            _ => after,
        };
    }
    rest
}

fn held_exactly(token: &[u8]) -> bool {
    // An integer this short always fits.
    if token.len() <= 18 && token.iter().all(u8::is_ascii_digit) {
        return true;
    }
    let Ok(token) = std::str::from_utf8(token) else {
        return false;
    };
    token
        .parse::<serde_json::Number>()
        .is_ok_and(|held| match Decimal::parse(token) {
            Some(exact) => Decimal::parse(&held.to_string()) == Some(exact),
            None => false,
        })
}
