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
    /// Where matches starting at `start` end: the encoding as written, then URL-encoded, where
    /// any byte may be a `%XX` escape in either case and `+` may stand for a space. Each check
    /// reads at most three bytes per byte of the pattern.
    fn ends_at(&self, data: &[u8], start: usize) -> impl Iterator<Item = usize> {
        self.literal_at(data, start)
            .into_iter()
            .chain(self.encoded_at(data, start))
    }

    fn literal_at(&self, data: &[u8], start: usize) -> Option<usize> {
        let end = start.checked_add(self.bytes.len())?;
        data.get(start..end)?
            .iter()
            .zip(self.bytes.iter())
            .all(|(got, want)| self.same(*got, *want))
            .then_some(end)
    }

    /// A URL-encoded match holds at least one escape; without one it is the literal match.
    fn encoded_at(&self, data: &[u8], start: usize) -> Option<usize> {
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

/// The exact occurrences of a session's placeholder in some bytes. Random and public, it is
/// never part of the value: a match lying wholly inside one occurrence is no match, and one
/// crossing an occurrence's edge is a match like any other.
struct Opaque {
    starts: Vec<usize>,
    len: usize,
}

impl Opaque {
    fn new(data: &[u8], opaque: &[u8]) -> Self {
        let starts = if opaque.is_empty() {
            Vec::new()
        } else {
            data.windows(opaque.len())
                .enumerate()
                .filter(|(_, window)| *window == opaque)
                .map(|(at, _)| at)
                .collect()
        };
        Self {
            starts,
            len: opaque.len(),
        }
    }

    /// Whether `start..end` lies wholly inside one occurrence. Occurrences share one length,
    /// so the last one starting at or before `start` reaches furthest.
    fn holds(&self, start: usize, end: usize) -> bool {
        self.starts
            .partition_point(|at| *at <= start)
            .checked_sub(1)
            .and_then(|last| self.starts.get(last))
            .is_some_and(|at| end <= at + self.len)
    }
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
    /// Add a login's password on its own: what follows its first `:`.
    pub(crate) fn extend_password(&mut self, login: &[u8]) {
        if let Some(at) = login.iter().position(|b| *b == b':') {
            self.extend(&login[at + 1..]);
        }
    }
    pub(crate) fn for_kind(value: &[u8], kind: rtk_types::SecretKind) -> Self {
        let mut scrubber = Self::new(value);
        if kind == rtk_types::SecretKind::Login {
            scrubber.extend_password(value);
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

    /// Longest first, so a match replaces as much of the encoded value as it can. Equal
    /// encodings stay: how many patterns there are, and how long, depends on the value's length
    /// and structure, never on its content (§7.11 Tier L).
    fn sort(&mut self) {
        self.patterns
            .sort_by_key(|p| std::cmp::Reverse(p.bytes.len()));
    }

    /// Whether `data` holds the value, or a component, in any encoding.
    pub(crate) fn found(&self, data: &[u8]) -> bool {
        self.found_outside(data, &[])
    }

    /// Whether `data` holds the value outside the exact occurrences of `opaque`, a session's
    /// placeholder: only a match lying wholly inside one occurrence is not a match.
    pub(crate) fn found_outside(&self, data: &[u8], opaque: &[u8]) -> bool {
        let opaque = Opaque::new(data, opaque);
        (0..data.len()).any(|start| {
            self.patterns.iter().any(|pattern| {
                pattern
                    .ends_at(data, start)
                    .any(|end| !opaque.holds(start, end))
            })
        })
    }

    /// [`Self::found_outside`] for any of `parts`, as one Tier L comparison (§7.11 Tier L): with
    /// the same work for the given parts whatever the value is and wherever, or whether, it
    /// matches. Every pattern is compared in full at every position of every part, as written
    /// and URL-encoded, and the results are combined without branching on them and read only
    /// after the whole scan.
    pub(crate) fn found_whole(&self, parts: &[&[u8]], opaque: &[u8]) -> bool {
        self.scan(parts, opaque).0
    }

    /// [`Self::found_whole`], and how many byte comparisons it made. Each pattern advances every
    /// start position together, one of its bytes at a time. What is read where depends on the
    /// bytes alone: their lowercase, for hexadecimal patterns, and their URL-encoded reading,
    /// which bytes holding no `%` and no `+` do not have.
    fn scan(&self, parts: &[&[u8]], opaque: &[u8]) -> (bool, u64) {
        let mut found = false;
        let mut work = 0;
        for data in parts {
            let n = data.len();
            let opaque = Opaque::new(data, opaque);
            let lower = data.to_ascii_lowercase();
            // Each URL-encoded byte: its value, whether it is a `+`, and how many bytes it takes.
            let encoded: Option<Vec<(u8, bool, usize)>> =
                data.iter().any(|b| matches!(b, b'%' | b'+')).then(|| {
                    data.iter()
                        .enumerate()
                        .map(
                            |(at, &byte)| match data.get(at + 1..at + 3).and_then(hex_byte) {
                                Some(decoded) if byte == b'%' => (decoded, false, 3),
                                _ => (byte, byte == b'+', 1),
                            },
                        )
                        .collect()
                });
            for pattern in &self.patterns {
                let source = if pattern.hex { &lower[..] } else { data };
                let mut literal = vec![true; n];
                for (offset, &want) in pattern.bytes.iter().enumerate() {
                    let reach = n.saturating_sub(offset);
                    let read = source.get(offset..).unwrap_or_default();
                    for (matched, got) in literal[..reach].iter_mut().zip(read) {
                        *matched &= *got == want;
                        work += 1;
                    }
                    for matched in &mut literal[reach..] {
                        *matched = false;
                        work += 1;
                    }
                }
                let mut url = vec![encoded.is_some(); n];
                let mut ends: Vec<usize> = (0..n).collect();
                if let Some(encoded) = &encoded {
                    for &want in pattern.bytes.iter() {
                        let space = want == b' ';
                        for (matched, at) in url.iter_mut().zip(ends.iter_mut()) {
                            match encoded.get(*at) {
                                Some(&(byte, plus, len)) => {
                                    *matched &= pattern.same(byte, want) | plus & space;
                                    *at += len;
                                }
                                None => *matched = false,
                            }
                            work += 1;
                        }
                    }
                }
                let len = pattern.bytes.len();
                for (start, (literal, (url, end))) in
                    literal.iter().zip(url.iter().zip(&ends)).enumerate()
                {
                    found |= *literal & !opaque.holds(start, start + len);
                    found |= *url & !opaque.holds(start, *end);
                }
            }
        }
        (found, work)
    }

    /// Replace every match with `replacement`; `true` when anything matched.
    pub(crate) fn scrub(&self, data: &[u8], replacement: &[u8]) -> (Vec<u8>, bool) {
        self.scrub_outside(data, replacement, &[])
    }

    /// [`Self::scrub`] outside the exact occurrences of `opaque`: a match lying wholly inside
    /// one stays as it is.
    pub(crate) fn scrub_outside(
        &self,
        data: &[u8],
        replacement: &[u8],
        opaque: &[u8],
    ) -> (Vec<u8>, bool) {
        let opaque = Opaque::new(data, opaque);
        let mut out = Vec::with_capacity(data.len());
        let mut found = false;
        let mut start = 0;
        while let Some(&byte) = data.get(start) {
            let end = self.patterns.iter().find_map(|pattern| {
                pattern
                    .ends_at(data, start)
                    .find(|end| !opaque.holds(start, *end))
            });
            match end {
                Some(end) => {
                    out.extend_from_slice(replacement);
                    start = end;
                    found = true;
                }
                None => {
                    out.push(byte);
                    start += 1;
                }
            }
        }
        (out, found)
    }
}

/// Whether `haystack` holds `value` in any scrubbed encoding.
pub(crate) fn contains_encoded(haystack: &[u8], value: &[u8]) -> bool {
    Scrubber::new(value).found(haystack)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A forty-character placeholder spelled as a session's is (lowercase letters and digits):
    /// `head`, zeros, then `tail`.
    fn placeholder(head: &str, tail: &str) -> Vec<u8> {
        let fill = "0".repeat(40 - head.len() - tail.len());
        [head, fill.as_str(), tail].concat().into_bytes()
    }

    /// B1 (§7.11 scrubbing: every match is replaced and recorded). The encodings of `zq`
    /// worked out by hand: raw `zq`, hexadecimal `7a71`, URL-encoded `%7aq` and `z%71`. A match
    /// lying wholly inside the placeholder is exempt. One crossing either of its edges, raw or
    /// encoded, is found, by the ordinary and by the Tier L check, and replaced from where it
    /// starts to where it ends.
    #[test]
    fn only_a_match_wholly_inside_the_placeholder_is_exempt() {
        let scrubber = Scrubber::new(b"zq");
        for opaque in [placeholder("zq", ""), placeholder("", "7a71")] {
            let data = [b"--".as_slice(), &opaque, b"--"].concat();
            assert!(!scrubber.found_outside(&data, &opaque));
            assert!(!scrubber.found_whole(&[&data], &opaque));
            assert_eq!(scrubber.scrub_outside(&data, b"H", &opaque), (data, false));
            assert!(
                scrubber.found(&opaque),
                "only the placeholder's own occurrence is exempt"
            );
        }
        let starts_q = placeholder("q", "");
        let starts_1 = placeholder("1", "");
        let ends_z = placeholder("", "z");
        let ends_7 = placeholder("", "7");
        // Before the placeholder, the placeholder, after it; what scrubbing leaves.
        let cases: [(&str, &[u8], &str, Vec<u8>); 7] = [
            (
                "z",
                &starts_q,
                "",
                [b"H".as_slice(), &starts_q[1..]].concat(),
            ),
            ("", &ends_z, "q", [&ends_z[..39], b"H".as_slice()].concat()),
            (
                "7a7",
                &starts_1,
                "",
                [b"H".as_slice(), &starts_1[1..]].concat(),
            ),
            (
                "",
                &ends_7,
                "a71",
                [&ends_7[..39], b"H".as_slice()].concat(),
            ),
            (
                "%7a",
                &starts_q,
                "",
                [b"H".as_slice(), &starts_q[1..]].concat(),
            ),
            (
                "%7A",
                &starts_q,
                "",
                [b"H".as_slice(), &starts_q[1..]].concat(),
            ),
            (
                "",
                &ends_z,
                "%71",
                [&ends_z[..39], b"H".as_slice()].concat(),
            ),
        ];
        for (before, opaque, after, scrubbed) in cases {
            let data = [before.as_bytes(), opaque, after.as_bytes()].concat();
            let shown = String::from_utf8_lossy(&data).into_owned();
            assert!(scrubber.found_outside(&data, opaque), "{shown}");
            assert!(scrubber.found_whole(&[&data], opaque), "{shown}");
            assert_eq!(
                scrubber.scrub_outside(&data, b"H", opaque),
                (scrubbed, true),
                "{shown}"
            );
        }
    }

    /// B4 (§7.11 Tier L: recovery within N_try · 2^−H; the transcript shows only whether a
    /// check matched). One public candidate list, padded with escapes so that its URL-encoded
    /// reading is compared too, checked under each value of the same length: the Tier L check
    /// compares exactly as many bytes whichever candidate is the value, or when none is, so how
    /// long it takes tells nothing of where it matched. `~~~~` encodes with `+` in base64 and
    /// `-` in base64url, where the digits' two encodings coincide.
    #[test]
    fn a_tier_l_check_compares_as_much_wherever_a_candidate_matches() {
        let candidates = [
            "4271", "8352", "1609", "5938", "2746", "9183", "3825", "7460", "~~~~",
        ];
        let mut data = Vec::new();
        for candidate in candidates {
            data.extend_from_slice(candidate.as_bytes());
            data.extend_from_slice("!%21".repeat(16).as_bytes());
        }
        let mut work = std::collections::BTreeSet::new();
        for value in candidates.iter().chain(&["0000"]) {
            let (found, compared) = Scrubber::new(value.as_bytes()).scan(&[&data], b"");
            assert_eq!(found, *value != "0000", "{value}");
            work.insert(compared);
        }
        assert_eq!(work.len(), 1, "{work:?}");
    }
}
