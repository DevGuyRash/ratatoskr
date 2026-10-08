//! Advisory scrubbing (§7.11): output returned toward an agent is scanned for the value and its
//! common encodings (raw, hexadecimal, base64 and base64url at all three alignments, URL
//! encoding); every match is replaced by the handle and recorded as `secret-echo-detected`.
//! Scrubbing catches accidents. It does not catch a transformed value, and it is never
//! presented as protection against an agent that tries.
use zeroize::Zeroizing;

/// The words every handle and `rtk explain secret` use for scrubbing.
pub const SCRUBBING_IS_ADVISORY: &str = "scrubbing is advisory: it replaces the value and its common encodings (raw, base64, hex, URL encoding) where they appear, and it does not catch a transformed value or an agent that tries";

/// Encodings shorter than this are not scanned: they would match ordinary output by chance.
const MIN_PATTERN: usize = 8;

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

fn percent_encode(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() * 3);
    for &b in value {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b);
        } else {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        }
    }
    out
}

impl Scrubber {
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
        if url != value {
            patterns.push(Zeroizing::new(url.clone()));
            patterns.push(Zeroizing::new(
                String::from_utf8_lossy(&url).to_lowercase().into_bytes(),
            ));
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
