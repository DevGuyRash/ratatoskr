//! Advisory scrubbing (§7.11): output returned toward an agent is scanned for the value and its
//! common encodings (raw, hexadecimal, base64 and base64url at all three alignments, URL
//! encoding); every match is replaced by the handle and recorded as `secret-echo-detected`.
//! Scrubbing catches accidents. It does not catch a transformed value, and it is never
//! presented as protection against an agent that tries.
use crate::custodian::Custodian;
use crate::error::{Error, Result};
use crate::protocol::MAX_TOOL_OUTPUT;
use crate::state::{LedgerEvent, UseLedgerEntry};
use rtk_proto::Signed;
use rtk_types::{Outcome, SecretHandleId};
use zeroize::Zeroizing;

/// The words every handle and `rtk explain secret` use for scrubbing.
pub const SCRUBBING_IS_ADVISORY: &str = "scrubbing is advisory: it replaces the value and its common encodings (raw, base64, hex, URL encoding) where they appear, and it does not catch a transformed value or an agent that tries";

/// Short credentials still need accident scrubbing. False positives are preferable to
/// returning an exact echoed password; this remains advisory for transformations.
const MIN_PATTERN: usize = 1;

pub(crate) struct Scrubber {
    patterns: Vec<Zeroizing<Vec<u8>>>,
}

fn base64_windows(
    value: &[u8],
    engine: &data_encoding::Encoding,
    out: &mut Vec<Zeroizing<Vec<u8>>>,
) {
    for offset in 0..3usize {
        let mut prefixed = Zeroizing::new(vec![0u8; offset]);
        prefixed.extend_from_slice(value);
        let encoded = Zeroizing::new(engine.encode(&prefixed).into_bytes());
        // Characters fully determined by value bits: 6i ≥ 8·offset and 6i + 6 ≤ 8·(offset+len).
        let start = (8 * offset).div_ceil(6);
        let end = (8 * (offset + value.len())) / 6;
        if end > start && end - start >= MIN_PATTERN {
            out.push(Zeroizing::new(encoded[start..end].to_vec()));
        }
    }
}

fn percent_encode(value: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(value.len() * 3));
    for &b in value {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b);
        } else {
            const HEX: &[u8] = b"0123456789ABCDEF";
            out.extend_from_slice(&[b'%', HEX[(b >> 4) as usize], HEX[(b & 15) as usize]]);
        }
    }
    out
}

impl Scrubber {
    /// Add a component of a structured credential (for example an AWS session token).
    pub(crate) fn extend(&mut self, value: &[u8]) {
        self.patterns.extend(Self::new(value).patterns);
        self.patterns.sort_by_key(|p| std::cmp::Reverse(p.len()));
        self.patterns.dedup_by(|a, b| a.as_slice() == b.as_slice());
    }
    pub(crate) fn for_kind(value: &[u8], kind: rtk_types::SecretKind) -> Self {
        let mut scrubber = Self::new(value);
        if kind == rtk_types::SecretKind::Login
            && let Some(at) = value.iter().position(|b| *b == b':')
        {
            scrubber.extend(&value[at + 1..]);
        }
        scrubber
    }
    pub(crate) fn new(value: &[u8]) -> Self {
        let mut patterns = vec![Zeroizing::new(value.to_vec())];
        patterns.push(Zeroizing::new(
            data_encoding::HEXLOWER.encode(value).into_bytes(),
        ));
        patterns.push(Zeroizing::new(
            data_encoding::HEXUPPER.encode(value).into_bytes(),
        ));
        base64_windows(value, &data_encoding::BASE64, &mut patterns);
        base64_windows(value, &data_encoding::BASE64URL, &mut patterns);
        let url = percent_encode(value);
        if url.as_slice() != value {
            let mut lowercase = url.clone();
            let mut i = 0;
            while i + 2 < lowercase.len() {
                if lowercase[i] == b'%' {
                    lowercase[i + 1].make_ascii_lowercase();
                    lowercase[i + 2].make_ascii_lowercase();
                    i += 3;
                } else {
                    i += 1;
                }
            }
            patterns.push(url);
            patterns.push(lowercase);
        }
        patterns.retain(|p| p.len() >= MIN_PATTERN);
        patterns.sort_by_key(|p| std::cmp::Reverse(p.len()));
        patterns.dedup_by(|a, b| a.as_slice() == b.as_slice());
        Self { patterns }
    }

    /// Replace every match with `replacement`; `true` when anything matched.
    pub(crate) fn scrub(&self, data: &[u8], replacement: &[u8]) -> (Vec<u8>, bool) {
        let mut out = Vec::with_capacity(data.len());
        let mut found = false;
        let mut i = 0;
        'scan: while i < data.len() {
            for pattern in &self.patterns {
                if data[i..].starts_with(pattern) {
                    out.extend_from_slice(replacement);
                    i += pattern.len();
                    found = true;
                    continue 'scan;
                }
            }
            out.push(data[i]);
            i += 1;
        }
        (out, found)
    }
}

/// Whether `haystack` holds `value` in any scrubbed encoding.
pub(crate) fn contains_encoded(haystack: &[u8], value: &[u8]) -> bool {
    Scrubber::new(value).scrub(haystack, b"").1
}

impl Custodian {
    /// Scrub a confined tool's stdout and stderr for the secret it was routed with (§7.11): the
    /// value and its common encodings are replaced by the handle. A match is
    /// `secret-echo-detected`: it is recorded in the use ledger and the secret is to be rotated
    /// at its source. The value is opened only inside the scrubbing job.
    pub async fn scrub_output(
        &self,
        handle: SecretHandleId,
        use_name: String,
        output: Vec<u8>,
    ) -> Result<(Vec<u8>, Option<Signed<UseLedgerEntry>>)> {
        if output.len() > MAX_TOOL_OUTPUT {
            return Err(Error::new(Outcome::Overloaded, "tool output bounds"));
        }
        let record = self
            .read(|state, _| {
                state
                    .handles
                    .get(&handle)
                    .cloned()
                    .ok_or_else(|| Error::new(Outcome::NotFound, "unknown handle"))
            })
            .await?;
        let sealed = record
            .envelope
            .ok_or_else(|| Error::denied("secret burned here"))?;
        let policy = record.bundle.policy;
        let keys = self.inner.keys.clone();
        let replacement = handle.to_string();
        let (output, echo) = self
            .compute(move || {
                let value = crate::envelope::open(&keys, &sealed, &policy)?;
                Ok::<_, Error>(
                    Scrubber::for_kind(value.expose(), policy.evidence.kind)
                        .scrub(&output, replacement.as_bytes()),
                )
            })
            .await??;
        if output.len() > 2 * MAX_TOOL_OUTPUT {
            return Err(Error::new(Outcome::Overloaded, "scrubbed output bounds"));
        }
        if !echo {
            return Ok((output, None));
        }
        let now = self.now();
        let keys = &self.inner.keys;
        let ledger = self
            .transact(|txn, _| {
                if let Some(record) = txn.handle_mut(&handle) {
                    record.state.record_echo();
                    record.echoes += 1;
                }
                txn.record(
                    keys,
                    UseLedgerEntry {
                        seq: 0,
                        use_class: None,
                        handle,
                        event: LedgerEvent::Echo,
                        use_name: use_name.clone(),
                        destination: "tool output".to_owned(),
                        stamp: None,
                        at: now,
                        outcome: None,
                        reveal_equivalent: false,
                        echo_detected: true,
                        attempt: None,
                    },
                )
            })
            .await?;
        Ok((output, Some(ledger)))
    }
}
