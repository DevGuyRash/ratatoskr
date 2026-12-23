//! AWS Signature Version 4 for S3-compatible requests: the custodian's AWS adapter (§7.11,
//! §25 E1) and the broker's object-store journal (§19, §25 C3) sign through this one function.
//! It signs every header it is given and performs no I/O and no clock read.

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, header};
use rtk_types::Timestamp;
use std::collections::BTreeMap;
use std::fmt::Write;
use zeroize::{Zeroize, Zeroizing};

use crate::{Destination, Error, ErrorKind, error::Result};

fn invalid() -> Error {
    Error::new(ErrorKind::InvalidRequest)
}

/// One credential, borrowed from its owner's zeroizing storage: never copied, never `Debug`.
pub struct Credentials<'a> {
    pub access_key_id: &'a str,
    pub secret_access_key: &'a [u8],
    pub session_token: Option<&'a str>,
}

impl<'a> Credentials<'a> {
    /// Parse three newline-separated fields: access-key ID, secret-access key and an optional
    /// session token.
    pub fn parse(value: &'a [u8]) -> Result<Self> {
        let mut fields = value.split(|b| *b == b'\n');
        let access_key_id = fields
            .next()
            .and_then(|b| std::str::from_utf8(b).ok())
            .ok_or_else(invalid)?;
        let secret_access_key = fields.next().ok_or_else(invalid)?;
        let session_token = fields
            .next()
            .map(std::str::from_utf8)
            .transpose()
            .map_err(|_| invalid())?;
        if fields.next().is_some()
            || !(16..=128).contains(&access_key_id.len())
            || !(16..=256).contains(&secret_access_key.len())
            || !access_key_id.bytes().all(|b| b.is_ascii_alphanumeric())
            || session_token
                .is_some_and(|s| s.len() > 16384 || !s.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err(invalid());
        }
        Ok(Self {
            access_key_id,
            secret_access_key,
            session_token,
        })
    }
}

/// What a signature is scoped to.
pub struct Scope<'a> {
    pub region: &'a str,
    pub service: &'a str,
    pub at: Timestamp,
}

/// Percent-encode one URL component: only unreserved characters pass unencoded.
fn encode(value: &[u8]) -> String {
    let mut out = String::with_capacity(value.len());
    for &b in value {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            // Writing to a String cannot fail.
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn decode(text: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut input = text.bytes();
    let digit = |b: Option<u8>| {
        b.and_then(|b| char::from(b).to_digit(16))
            .ok_or_else(invalid)
    };
    while let Some(b) = input.next() {
        if b == b'%' {
            let high = digit(input.next())?;
            let low = digit(input.next())?;
            bytes.push((high * 16 + low) as u8);
        } else {
            bytes.push(b);
        }
    }
    Ok(bytes)
}

fn canonical_query(query: &str) -> Result<String> {
    let mut pairs = query
        .split('&')
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let (key, value) = entry.split_once('=').unwrap_or((entry, ""));
            Ok((encode(&decode(key)?), encode(&decode(value)?)))
        })
        .collect::<Result<Vec<_>>>()?;
    pairs.sort();
    Ok(pairs
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&"))
}

/// The headers that authenticate one request: its date, content digest, any session token and
/// the `Authorization` value. `headers` are the request's other headers, all of them signed;
/// `Host` is taken from `destination`.
pub fn sign<'h>(
    credentials: &Credentials<'_>,
    scope: &Scope<'_>,
    method: &Method,
    destination: &Destination,
    headers: impl IntoIterator<Item = (&'h HeaderName, &'h HeaderValue)>,
    body: &[u8],
) -> Result<Vec<(HeaderName, HeaderValue)>> {
    let seconds = i64::try_from(scope.at.as_millis() / 1000).map_err(|_| invalid())?;
    let at = time::OffsetDateTime::from_unix_timestamp(seconds).map_err(|_| invalid())?;
    let date = format!("{:04}{:02}{:02}", at.year(), u8::from(at.month()), at.day());
    let timestamp = format!(
        "{date}T{:02}{:02}{:02}Z",
        at.hour(),
        at.minute(),
        at.second()
    );
    let hash = hex(&rtk_crypto::sha256(body));
    let mut added = vec![
        (
            HeaderName::from_static("x-amz-date"),
            HeaderValue::from_str(&timestamp).map_err(|_| invalid())?,
        ),
        (
            HeaderName::from_static("x-amz-content-sha256"),
            HeaderValue::from_str(&hash).map_err(|_| invalid())?,
        ),
    ];
    if let Some(token) = credentials.session_token {
        let mut value = HeaderValue::from_maybe_shared(Bytes::from_owner(Zeroizing::new(
            token.as_bytes().to_vec(),
        )))
        .map_err(|_| invalid())?;
        value.set_sensitive(true);
        added.push((HeaderName::from_static("x-amz-security-token"), value));
    }

    let mut canonical = BTreeMap::new();
    canonical.insert(
        "host".to_owned(),
        Zeroizing::new(destination.authority().to_owned()),
    );
    let mut include = |name: &HeaderName, value: &HeaderValue| -> Result<()> {
        let value = value
            .to_str()
            .map_err(|_| invalid())?
            .split_ascii_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        canonical.insert(name.to_string(), Zeroizing::new(value));
        Ok(())
    };
    for (name, value) in headers {
        include(name, value)?;
    }
    for (name, value) in &added {
        include(name, value)?;
    }
    let signed_headers = canonical.keys().cloned().collect::<Vec<_>>().join(";");
    // This string may contain a session token and must be erased on every return path.
    let mut header_block = Zeroizing::new(String::new());
    for (name, value) in &canonical {
        // Writing to a String cannot fail.
        let _ = writeln!(&mut *header_block, "{name}:{}", value.as_str());
    }
    for value in canonical.values_mut() {
        value.zeroize();
    }
    let path = destination
        .url
        .path()
        .split('/')
        .map(|segment| Ok(encode(&decode(segment)?)))
        .collect::<Result<Vec<_>>>()?
        .join("/");
    let query = canonical_query(destination.url.query().unwrap_or(""))?;
    let request = Zeroizing::new(format!(
        "{method}\n{path}\n{query}\n{}\n{signed_headers}\n{hash}",
        *header_block
    ));

    let scoped = format!("{date}/{}/{}/aws4_request", scope.region, scope.service);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{timestamp}\n{scoped}\n{}",
        hex(&rtk_crypto::sha256(request.as_bytes()))
    );
    let mut prefixed = Zeroizing::new(b"AWS4".to_vec());
    prefixed.extend_from_slice(credentials.secret_access_key);
    let mut key = Zeroizing::new(rtk_crypto::hmac_sha256(&prefixed, date.as_bytes()));
    for part in [scope.region, scope.service, "aws4_request"] {
        key = Zeroizing::new(rtk_crypto::hmac_sha256(&*key, part.as_bytes()));
    }
    let signature = hex(&rtk_crypto::hmac_sha256(&*key, to_sign.as_bytes()));
    let mut authorization = HeaderValue::from_str(&format!(
        "AWS4-HMAC-SHA256 Credential={}/{scoped}, SignedHeaders={signed_headers}, \
         Signature={signature}",
        credentials.access_key_id
    ))
    .map_err(|_| invalid())?;
    authorization.set_sensitive(true);
    added.push((header::AUTHORIZATION, authorization));
    Ok(added)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
