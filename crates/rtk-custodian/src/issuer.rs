//! Bounded OAuth replies. RawValue skips credential strings without allocating
//! serde_json's ordinary string scratch buffer. Known strings decode only into
//! preallocated zeroizing storage, including escaped JSON and error paths.
use crate::{Error, Result};
use serde::Deserialize;
use serde_json::value::RawValue;
use zeroize::Zeroizing;

pub(crate) struct Token {
    pub value: Zeroizing<String>,
    #[cfg_attr(not(feature = "adapter-cloud"), allow(dead_code))]
    pub token_type: Option<Zeroizing<String>>,
    pub expires_in: Option<u64>,
    #[cfg_attr(not(feature = "adapter-cloud"), allow(dead_code))]
    pub ext_expires_in: Option<u64>,
    pub scope: Option<Zeroizing<String>>,
    pub subject: Option<Zeroizing<String>>,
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
fn hex4(chars: &mut std::str::Chars<'_>) -> Result<u32> {
    let mut n = 0;
    for _ in 0..4 {
        n = n * 16
            + chars
                .next()
                .and_then(|c| c.to_digit(16))
                .ok_or_else(failed)?;
    }
    Ok(n)
}
fn string(raw: &str) -> Result<Zeroizing<String>> {
    let body = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(failed)?;
    // Unescaping cannot exceed the original byte length: this buffer never grows.
    let mut out = Zeroizing::new(String::with_capacity(body.len()));
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        let c = if c == '\\' {
            match chars.next().ok_or_else(failed)? {
                '"' => '"',
                '\\' => '\\',
                '/' => '/',
                'b' => '\u{8}',
                'f' => '\u{c}',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'u' => {
                    let first = hex4(&mut chars)?;
                    let scalar = if (0xd800..=0xdbff).contains(&first) {
                        if chars.next() != Some('\\') || chars.next() != Some('u') {
                            return Err(failed());
                        }
                        let second = hex4(&mut chars)?;
                        if !(0xdc00..=0xdfff).contains(&second) {
                            return Err(failed());
                        }
                        0x10000 + ((first - 0xd800) << 10) + second - 0xdc00
                    } else {
                        first
                    };
                    char::from_u32(scalar).ok_or_else(failed)?
                }
                _ => return Err(failed()),
            }
        } else {
            if c == '"' || c < ' ' {
                return Err(failed());
            }
            c
        };
        out.push(c);
    }
    Ok(out)
}
fn integer(raw: &RawValue) -> Option<u64> {
    let text = raw.get();
    if text.starts_with('"') {
        return string(text).ok()?.parse().ok();
    }
    if let Ok(n) = text.parse() {
        return Some(n);
    }
    let n: f64 = text.parse().ok()?;
    (n.is_finite() && n >= 0.0 && n < u64::MAX as f64 && n.fract() == 0.0).then_some(n as u64)
}

/// Canonicalize only top-level member names, so even an escaped or credential-
/// bearing unknown name cannot enter serde_json's ordinary key scratch buffer.
/// Values remain raw. Unknown names become the empty ignored name; all replacements
/// are no longer than their original spelling. Nested objects are skipped by RawValue.
fn object_keys(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(failed());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| failed())?;
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let (mut i, mut depth) = (0, 0usize);
    let mut key_expected = true;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                i += if bytes[i] == b'\\' { 2 } else { 1 };
            }
            if i >= bytes.len() {
                return Err(failed());
            }
            i += 1;
            if depth == 1 && key_expected {
                let key = string(&text[start..i])?;
                let known = [
                    "access_token",
                    "token_type",
                    "expires_in",
                    "ext_expires_in",
                    "scope",
                    "sub",
                ]
                .into_iter()
                .find(|name| *name == key.as_str())
                .unwrap_or("");
                out.push(b'"');
                key_expected = false;
                out.extend_from_slice(known.as_bytes());
                out.push(b'"');
            } else {
                out.extend_from_slice(&bytes[start..i]);
            }
        } else {
            match bytes[i] {
                b',' if depth == 1 => key_expected = true,
                b':' if depth == 1 => key_expected = false,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > 128 {
                        return Err(failed());
                    }
                }
                b'}' | b']' => depth = depth.checked_sub(1).ok_or_else(failed)?,
                _ => {}
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

pub(crate) fn decode(bytes: &[u8]) -> Result<Token> {
    if bytes.len() > 65536 {
        return Err(failed());
    }
    let normalized = object_keys(bytes)?;
    let reply: Reply<'_> = serde_json::from_slice(&normalized).map_err(|_| failed())?;
    let decode = |raw: &RawValue| string(raw.get());
    let token = Token {
        value: decode(reply.access_token)?,
        token_type: reply.token_type.and_then(|raw| decode(raw).ok()),
        expires_in: reply.expires_in.and_then(integer),
        ext_expires_in: reply.ext_expires_in.and_then(integer),
        scope: reply.scope.and_then(|raw| decode(raw).ok()),
        subject: reply.subject.and_then(|raw| decode(raw).ok()),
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
        fn hostile_replies_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
            let _ = super::decode(&bytes);
        }
        #[test]
        fn decoded_strings_match_the_json_reference(value in any::<String>()) {
            let encoded = serde_json::to_string(&value).unwrap();
            let decoded = super::string(&encoded).unwrap();
            prop_assert_eq!(decoded.as_str(), value.as_str());
            use std::fmt::Write;
            let mut escaped = String::from("\"");
            for unit in value.encode_utf16() {
                write!(&mut escaped, "\\u{unit:04x}").unwrap();
            }
            escaped.push('"');
            let decoded = super::string(&escaped).unwrap();
            prop_assert_eq!(decoded.as_str(), value.as_str());
        }
    }
}
