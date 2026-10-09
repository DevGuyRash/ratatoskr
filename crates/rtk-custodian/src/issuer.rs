//! Bounded OAuth token replies borrowed directly from the zeroizing HTTP body.
//! RFC 6750 bearer strings have no JSON escapes. Refusing escaped replies before
//! JSON parsing prevents serde_json's ordinary scratch buffer from copying secrets.
use crate::{Error, Result};
use serde::Deserialize;
use serde_json::value::RawValue;

pub(crate) struct Token<'a> {
    pub value: &'a str,
    pub token_type: Option<&'a str>,
    pub expires_in: Option<u64>,
    #[cfg_attr(not(feature = "adapter-cloud"), allow(dead_code))]
    pub ext_expires_in: Option<u64>,
    pub scope: Option<&'a str>,
    pub subject: Option<&'a str>,
}
#[derive(Deserialize)]
struct Reply<'a> {
    #[serde(borrow)]
    access_token: &'a RawValue,
    #[serde(borrow)]
    token_type: Option<&'a RawValue>,
    #[serde(borrow)]
    expires_in: Option<&'a RawValue>,
    #[serde(borrow)]
    ext_expires_in: Option<&'a RawValue>,
    #[serde(borrow)]
    scope: Option<&'a RawValue>,
    #[serde(borrow, rename = "sub")]
    subject: Option<&'a RawValue>,
}
fn failed() -> Error {
    Error::failed("invalid issuer token response")
}
fn string(raw: &RawValue) -> Result<&str> {
    raw.get()
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(failed)
}
fn integer(raw: &RawValue) -> Result<u64> {
    let text = raw.get();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(failed());
    }
    text.parse().map_err(|_| failed())
}
pub(crate) fn decode(bytes: &[u8]) -> Result<Token<'_>> {
    if bytes.len() > 65536 || bytes.contains(&b'\\') {
        return Err(failed());
    }
    // Unknown fields, including refresh tokens, are skipped without materializing
    // their strings. RawValue keeps all validation failures value-free as well.
    let reply: Reply<'_> = serde_json::from_slice(bytes).map_err(|_| failed())?;
    let token = Token {
        value: string(reply.access_token)?,
        token_type: reply.token_type.map(string).transpose()?,
        expires_in: reply.expires_in.map(integer).transpose()?,
        ext_expires_in: reply.ext_expires_in.map(integer).transpose()?,
        scope: reply.scope.map(string).transpose()?,
        subject: reply.subject.map(string).transpose()?,
    };
    if token.value.is_empty() || token.value.len() > 16384 {
        return Err(failed());
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    proptest! {
        #[test]
        fn hostile_replies_never_panic_or_create_an_owned_token(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
            if let Ok(token) = super::decode(&bytes) {
                let start = bytes.as_ptr() as usize;
                let end = start + bytes.len();
                let token_start = token.value.as_ptr() as usize;
                prop_assert!(token_start >= start && token_start + token.value.len() <= end);
            }
        }
    }
}
