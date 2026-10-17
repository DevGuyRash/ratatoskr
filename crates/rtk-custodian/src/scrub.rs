//! Advisory scrubbing (§7.11): output returned toward an agent is scanned for the value and its
//! common encodings (raw, hexadecimal in either case, base64 and base64url at all three
//! alignments, and URL encoding, where any byte may be escaped in either case); every match is
//! replaced by the handle and recorded as `secret-echo-detected`. Raw and base64 matching stay
//! exact. Scrubbing catches accidents. It does not catch a transformed value, and it is never
//! presented as protection against an agent that tries.
use zeroize::Zeroizing;

/// The words every handle and `rtk explain secret` use for scrubbing.
pub const SCRUBBING_IS_ADVISORY: &str = "scrubbing is advisory: it replaces the value and its common encodings (raw, base64, hex, URL encoding) where they appear, and it does not catch a transformed value or an agent that tries";

/// Short credentials still need accident scrubbing. False positives are preferable to
/// returning an exact echoed password; this remains advisory for transformations.
const MIN_PATTERN: usize = 1;

/// One encoding of a whole value.
struct Pattern {
    bytes: Zeroizing<Vec<u8>>,
    /// Hexadecimal, matched in either letter case.
    hex: bool,
}

impl Pattern {
    /// Where a match starting at `start` ends: the encoding as written, or URL-encoded, where
    /// any byte may be a `%XX` escape in either case and `+` may stand for a space. Each check
    /// reads at most three bytes per byte of the pattern.
    fn matches_at(&self, data: &[u8], start: usize) -> Option<usize> {
        let end = start.checked_add(self.bytes.len())?;
        if data.get(start..end).is_some_and(|window| {
            window
                .iter()
                .zip(self.bytes.iter())
                .all(|(got, want)| self.same(*got, *want))
        }) {
            return Some(end);
        }
        let mut at = start;
        let mut escaped = false;
        for &want in self.bytes.iter() {
            let byte = *data.get(at)?;
            if byte == b'%'
                && let Some(decoded) = data.get(at + 1..at + 3).and_then(hex_byte)
            {
                if !self.same(decoded, want) {
                    return None;
                }
                at += 3;
                escaped = true;
            } else if byte == b'+' && want == b' ' {
                at += 1;
                escaped = true;
            } else if self.same(byte, want) {
                at += 1;
            } else {
                return None;
            }
        }
        escaped.then_some(at)
    }

    fn same(&self, got: u8, want: u8) -> bool {
        if self.hex {
            got.to_ascii_lowercase() == want
        } else {
            got == want
        }
    }
}

/// Two hexadecimal digits, in either case.
fn hex_byte(digits: &[u8]) -> Option<u8> {
    let digit = |b: u8| (b as char).to_digit(16);
    Some((digit(*digits.first()?)? * 16 + digit(*digits.get(1)?)?) as u8)
}

pub(crate) struct Scrubber {
    patterns: Vec<Pattern>,
}

fn base64_windows(value: &[u8], engine: &data_encoding::Encoding, out: &mut Vec<Pattern>) {
    for offset in 0..3usize {
        let mut prefixed = Zeroizing::new(vec![0u8; offset]);
        prefixed.extend_from_slice(value);
        let encoded = Zeroizing::new(engine.encode(&prefixed).into_bytes());
        // Characters fully determined by value bits: 6i ≥ 8·offset and 6i + 6 ≤ 8·(offset+len).
        let start = (8 * offset).div_ceil(6);
        let end = (8 * (offset + value.len())) / 6;
        if end > start && end - start >= MIN_PATTERN {
            out.push(Pattern {
                bytes: Zeroizing::new(encoded[start..end].to_vec()),
                hex: false,
            });
        }
    }
}

impl Scrubber {
    /// Add a component of a structured credential (for example an AWS session token).
    pub(crate) fn extend(&mut self, value: &[u8]) {
        self.patterns.extend(Self::new(value).patterns);
        self.sort();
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
        let mut patterns = vec![
            Pattern {
                bytes: Zeroizing::new(value.to_vec()),
                hex: false,
            },
            Pattern {
                bytes: Zeroizing::new(data_encoding::HEXLOWER.encode(value).into_bytes()),
                hex: true,
            },
        ];
        base64_windows(value, &data_encoding::BASE64, &mut patterns);
        base64_windows(value, &data_encoding::BASE64URL, &mut patterns);
        patterns.retain(|p| p.bytes.len() >= MIN_PATTERN);
        let mut scrubber = Self { patterns };
        scrubber.sort();
        scrubber
    }

    /// Longest first, so a match replaces as much of the encoded value as it can.
    fn sort(&mut self) {
        self.patterns
            .sort_by_key(|p| std::cmp::Reverse(p.bytes.len()));
        self.patterns
            .dedup_by(|a, b| a.hex == b.hex && a.bytes.as_slice() == b.bytes.as_slice());
    }

    /// Whether `data` holds the value outside the exact occurrences of `opaque`, a session's
    /// placeholder: random and public, it is never part of a match.
    #[cfg(feature = "egress-proxy")]
    pub(crate) fn found_outside(&self, data: &[u8], opaque: &[u8]) -> bool {
        outside(data, opaque).any(|part| self.found(part))
    }

    /// [`Self::scrub`] outside the exact occurrences of `opaque`, which stay as they are.
    #[cfg(feature = "egress-proxy")]
    pub(crate) fn scrub_outside(
        &self,
        data: &[u8],
        replacement: &[u8],
        opaque: &[u8],
    ) -> (Vec<u8>, bool) {
        let mut out = Vec::with_capacity(data.len());
        let mut found = false;
        for (i, part) in outside(data, opaque).enumerate() {
            if i > 0 {
                out.extend_from_slice(opaque);
            }
            let (clean, matched) = self.scrub(part, replacement);
            out.extend_from_slice(&clean);
            found |= matched;
        }
        (out, found)
    }

    /// Whether `data` holds the value, or a component, in any encoding.
    pub(crate) fn found(&self, data: &[u8]) -> bool {
        (0..data.len()).any(|i| {
            self.patterns
                .iter()
                .any(|pattern| pattern.matches_at(data, i).is_some())
        })
    }

    /// Replace every match with `replacement`; `true` when anything matched.
    pub(crate) fn scrub(&self, data: &[u8], replacement: &[u8]) -> (Vec<u8>, bool) {
        let mut out = Vec::with_capacity(data.len());
        let mut found = false;
        let mut i = 0;
        while i < data.len() {
            match self
                .patterns
                .iter()
                .find_map(|pattern| pattern.matches_at(data, i))
            {
                Some(end) => {
                    out.extend_from_slice(replacement);
                    i = end;
                    found = true;
                }
                None => {
                    out.push(data[i]);
                    i += 1;
                }
            }
        }
        (out, found)
    }
}

/// The parts of `data` between the exact, non-overlapping occurrences of `opaque`; all of
/// `data` when `opaque` is empty.
#[cfg(feature = "egress-proxy")]
fn outside<'a>(data: &'a [u8], opaque: &'a [u8]) -> impl Iterator<Item = &'a [u8]> + 'a {
    let mut rest = Some(data);
    std::iter::from_fn(move || {
        let current = rest?;
        let at = (!opaque.is_empty())
            .then(|| current.windows(opaque.len()).position(|w| w == opaque))
            .flatten();
        match at {
            Some(at) => {
                rest = Some(&current[at + opaque.len()..]);
                Some(&current[..at])
            }
            None => {
                rest = None;
                Some(current)
            }
        }
    })
}

/// Whether `haystack` holds `value` in any scrubbed encoding.
pub(crate) fn contains_encoded(haystack: &[u8], value: &[u8]) -> bool {
    Scrubber::new(value).found(haystack)
}
