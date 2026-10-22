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
    /// The value and each component of it the patterns were built from, an absent one included,
    /// for Tier L checks: how many there are follows from the value's kind and its adapter,
    /// never from the value itself.
    slots: Vec<Option<Zeroizing<Vec<u8>>>>,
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
        self.slots.push(Some(Zeroizing::new(value.to_vec())));
    }
    /// Hold the place of a component this value does not have (an AWS credential without a
    /// session token), so a Tier L check works through as many as any value of its kind.
    pub(crate) fn extend_missing(&mut self) {
        self.slots.push(None);
    }
    /// Add a login's password on its own: what follows its first `:`.
    pub(crate) fn extend_password(&mut self, login: &[u8]) {
        match login.iter().position(|b| *b == b':') {
            Some(at) => self.extend(&login[at + 1..]),
            None => self.extend_missing(),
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
        let mut scrubber = Self {
            patterns,
            slots: vec![Some(Zeroizing::new(value.to_vec()))],
        };
        scrubber.sort();
        scrubber
    }

    /// Whether a Tier L check can compare the value: neither it nor any component is longer
    /// than [`WHOLE_VALUE_BOUND`].
    pub(crate) fn comparable(&self) -> bool {
        self.slots
            .iter()
            .flatten()
            .all(|component| component.len() <= WHOLE_VALUE_BOUND)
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
    /// the same work for the given parts whatever the value is, however long it and its
    /// components are, and wherever, or whether, it matches. Each slot's every encoding is
    /// matched at every position of every part, as written and URL-encoded, over the extent a
    /// component of [`WHOLE_VALUE_BOUND`] bytes would have; the results are combined without
    /// branching on them and read only after the whole scan. A value that is not
    /// [`Self::comparable`] is never compared: it counts as found, so nothing is released.
    pub(crate) fn found_whole(&self, parts: &[&[u8]], opaque: &[u8]) -> bool {
        !self.comparable() || self.scan(parts, opaque).0
    }

    /// [`Self::found_whole`], and how many mask words it combined. What is read where depends
    /// on the public bytes alone: their URL-encoded reading is skipped where they hold no `%`
    /// and no `+`, since it is then the literal one.
    fn scan(&self, parts: &[&[u8]], opaque: &[u8]) -> (bool, u64) {
        let slots: Vec<Vec<Padded>> = self
            .slots
            .iter()
            .map(|component| padded(component.as_ref().map(|c| c.as_slice())))
            .collect();
        let mut found = false;
        let mut work = 0;
        for data in parts {
            let latest = latest_occurrences(data, opaque);
            let tokens = url_tokens(data);
            for pattern in slots.iter().flatten() {
                found |= pattern.literal(data, &latest, opaque.len(), &mut work);
                if let Some(tokens) = &tokens {
                    found |= pattern.encoded(tokens, &mut work);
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

/// The longest value, or component of one, a Tier L check compares (§7.11 Tier L). Every
/// Tier L check does the work of this length for each component, whatever the value's own
/// length, so its work shows nothing of the value but this public bound. A Tier L value or
/// component longer than this is never compared, and a use whose release would compare it is
/// refused.
pub const WHOLE_VALUE_BOUND: usize = 256;

/// What every Tier L handle says of [`WHOLE_VALUE_BOUND`]. A use that would compare a longer
/// value or component is refused, so whether one is longer is public, and H must be
/// conditional on it (§7.11: H is a lower bound "conditional on everything public about" the
/// value). The custodian's estimate (`entropy::estimate`) is a function of the value's exact
/// length and so already is; a declared H must be too.
pub(crate) fn comparison_bound_label() -> String {
    format!(
        "whole-value comparisons cover a value and each of its components up to \
         {WHOLE_VALUE_BOUND} bytes, with the same work whatever their length; whether one is \
         longer is public and H is conditional on it: a longer one is never compared, and a \
         use that would compare it is refused"
    )
}

/// The refusal of a use whose release would compare a Tier L value longer than
/// [`WHOLE_VALUE_BOUND`]: no check can compare it with work that shows nothing of its length.
pub(crate) fn incomparable() -> crate::Error {
    crate::Error::new(
        rtk_types::Outcome::CapabilityAbsent,
        "a Tier L value longer than the comparison bound is never compared",
    )
}

/// Mask words for the longest encoding of a component of [`WHOLE_VALUE_BOUND`] bytes: its
/// hexadecimal spelling.
const MAX_WORDS: usize = (2 * WHOLE_VALUE_BOUND).div_ceil(64);

/// No placeholder occurrence starts at or before a position.
const NONE: usize = usize::MAX;

/// One encoding of one component, spread over the extent a component of
/// [`WHOLE_VALUE_BOUND`] bytes would give it: for each byte value, the positions of the pattern
/// holding it, one bit each, so a scan does the same work at every position whatever the
/// pattern's own length (shift-and matching).
struct Padded {
    /// `256 × words` masks, byte value major. Hexadecimal patterns take either letter case.
    /// The row holding each position's bit spells the component out, so they are as secret as
    /// the value and zeroized with it (§22.8).
    masks: Zeroizing<Vec<u64>>,
    /// Mask words: the encoding's public extent.
    words: usize,
    /// The encoding's own length; zero for an absent component or one that encodes to nothing.
    len: usize,
}

impl Padded {
    /// `encoding` (exactly `extent` bytes, the pattern below `len` and padding above it).
    fn new(encoding: &[u8], len: usize, extent: usize, hex: bool) -> Self {
        let words = extent.div_ceil(64);
        let mut masks = Zeroizing::new(vec![0u64; 256 * words]);
        for (at, &byte) in encoding.iter().enumerate().take(extent) {
            let bit = u64::from(at < len) << (at % 64);
            masks[usize::from(byte) * words + at / 64] |= bit;
            if hex {
                masks[usize::from(byte.to_ascii_uppercase()) * words + at / 64] |= bit;
            }
        }
        Self { masks, words, len }
    }

    fn mask(&self, byte: u8) -> &[u64] {
        &self.masks[usize::from(byte) * self.words..][..self.words]
    }

    /// Whether the pattern's last position is set in `state`: a whole match ends here.
    fn complete(&self, state: &[u64; MAX_WORDS]) -> bool {
        let last = self.len.saturating_sub(1);
        (state[last / 64] >> (last % 64)) & u64::from(self.len > 0) == 1
    }

    /// Whether the pattern occurs as written in `data`, outside every occurrence (`latest`,
    /// `opaque_len`) of the placeholder; one step of every mask word at every position.
    fn literal(&self, data: &[u8], latest: &[usize], opaque_len: usize, work: &mut u64) -> bool {
        let mut state = [0u64; MAX_WORDS];
        let mut found = false;
        for (at, &byte) in data.iter().enumerate() {
            let previous = state;
            step(&mut state, &previous, 1, self.mask(byte), self.words, work);
            let end = at + 1;
            let start = latest[end.saturating_sub(self.len)];
            let inside = (start != NONE) & (end <= start.saturating_add(opaque_len));
            found |= self.complete(&state) & !inside;
        }
        found
    }

    /// Whether the pattern occurs URL-encoded in `tokens`, with at least one escape or `+`:
    /// such a match never lies inside a placeholder, which is spelled from letters and digits.
    /// Each position is reached from the byte before it, unless that byte began an escape, and
    /// from an escape three bytes before; a plain and an escaped state are carried for each.
    fn encoded(&self, tokens: &[Token], work: &mut u64) -> bool {
        let words = self.words;
        let mut plain = [[0u64; MAX_WORDS]; 4];
        let mut escaped = [[0u64; MAX_WORDS]; 4];
        let mut found = false;
        for (at, token) in tokens.iter().enumerate() {
            let (mut plain_in, mut escaped_in) = ([0u64; MAX_WORDS], [0u64; MAX_WORDS]);
            for (before, reaches) in [(1, false), (3, true)] {
                if at >= before && tokens[at - before].escape == reaches {
                    for word in 0..words {
                        plain_in[word] |= plain[(at - before) % 4][word];
                        escaped_in[word] |= escaped[(at - before) % 4][word];
                        *work += 1;
                    }
                }
            }
            let (mut plain_out, mut escaped_out) = ([0u64; MAX_WORDS], [0u64; MAX_WORDS]);
            if token.escape {
                let mut either = plain_in;
                for word in 0..words {
                    either[word] |= escaped_in[word];
                }
                step(
                    &mut escaped_out,
                    &either,
                    1,
                    self.mask(token.byte),
                    words,
                    work,
                );
            } else {
                step(
                    &mut plain_out,
                    &plain_in,
                    1,
                    self.mask(token.byte),
                    words,
                    work,
                );
                step(
                    &mut escaped_out,
                    &escaped_in,
                    0,
                    self.mask(token.byte),
                    words,
                    work,
                );
                if token.plus {
                    // A `+` may stand for a space, which makes the match an encoded one.
                    let mut space = [0u64; MAX_WORDS];
                    step(&mut space, &plain_in, 1, self.mask(b' '), words, work);
                    let mut spaced = [0u64; MAX_WORDS];
                    step(&mut spaced, &escaped_in, 0, self.mask(b' '), words, work);
                    for word in 0..words {
                        escaped_out[word] |= space[word] | spaced[word];
                    }
                }
            }
            found |= self.complete(&escaped_out);
            plain[at % 4] = plain_out;
            escaped[at % 4] = escaped_out;
        }
        found
    }
}

/// One shift-and step over `words` mask words: `into = ((from << 1) | start) & mask`.
fn step(
    into: &mut [u64; MAX_WORDS],
    from: &[u64; MAX_WORDS],
    start: u64,
    mask: &[u64],
    words: usize,
    work: &mut u64,
) {
    let mut carry = start;
    for word in 0..words {
        into[word] = ((from[word] << 1) | carry) & mask[word];
        carry = from[word] >> 63;
        *work += 1;
    }
}

/// One byte of URL-encoded reading: a `%XX` escape's value, or the byte itself.
struct Token {
    byte: u8,
    escape: bool,
    plus: bool,
}

/// The URL-encoded reading of `data`, when it holds any `%` or `+` to read.
fn url_tokens(data: &[u8]) -> Option<Vec<Token>> {
    data.iter().any(|b| matches!(b, b'%' | b'+')).then(|| {
        data.iter()
            .enumerate()
            .map(
                |(at, &byte)| match data.get(at + 1..at + 3).and_then(hex_byte) {
                    Some(decoded) if byte == b'%' => Token {
                        byte: decoded,
                        escape: true,
                        plus: false,
                    },
                    _ => Token {
                        byte,
                        escape: false,
                        plus: byte == b'+',
                    },
                },
            )
            .collect()
    })
}

/// For each position of `data`, where the last occurrence of `opaque` starting at or before
/// it starts, or [`NONE`]. Occurrences share one length, so that one reaches furthest.
fn latest_occurrences(data: &[u8], opaque: &[u8]) -> Vec<usize> {
    let mut latest = Vec::with_capacity(data.len() + 1);
    let mut current = NONE;
    for at in 0..=data.len() {
        if !opaque.is_empty() && data.get(at..at + opaque.len()) == Some(opaque) {
            current = at;
        }
        latest.push(current);
    }
    latest
}

/// A component's eight encodings for a Tier L check, each spread over its public extent: as
/// written, in hexadecimal, and in base64 and base64url at all three alignments. Built from the
/// component padded with zeros to [`WHOLE_VALUE_BOUND`] bytes, so building them is the same
/// work whatever its length; only `len` differs.
fn padded(component: Option<&[u8]>) -> Vec<Padded> {
    let len = component.map_or(0, <[u8]>::len);
    let mut raw = Zeroizing::new(vec![0u8; WHOLE_VALUE_BOUND]);
    for (at, byte) in raw.iter_mut().enumerate() {
        *byte = component.and_then(|c| c.get(at)).copied().unwrap_or(0);
    }
    let hex = Zeroizing::new(data_encoding::HEXLOWER.encode(&raw).into_bytes());
    let mut encodings = vec![
        Padded::new(&raw, len, WHOLE_VALUE_BOUND, false),
        Padded::new(&hex, 2 * len, 2 * WHOLE_VALUE_BOUND, true),
    ];
    for engine in [&data_encoding::BASE64, &data_encoding::BASE64URL] {
        for offset in 0..3usize {
            let mut prefixed = Zeroizing::new(vec![0u8; offset]);
            prefixed.extend_from_slice(&raw);
            let encoded = Zeroizing::new(engine.encode(&prefixed).into_bytes());
            // Characters fully determined by value bits, as in `base64_windows`.
            let start = (8 * offset).div_ceil(6);
            let extent = (8 * (offset + WHOLE_VALUE_BOUND)) / 6 - start;
            let window = ((8 * (offset + len)) / 6).saturating_sub(start);
            encodings.push(Padded::new(
                &encoded[start..start + extent],
                window,
                extent,
                false,
            ));
        }
    }
    encodings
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

    /// R7-B2 (§7.11 Tier L; H is conditional on everything public about the value, and its
    /// length is not): one public input checked against values and components of different
    /// lengths, whatever their content, finds nothing in each and does exactly the same work for
    /// every value of one kind. A plain value is one component, a login two (its password slot
    /// held even without a `:`), an AWS credential four (its session token's slot held even
    /// without one).
    #[test]
    fn a_tier_l_check_does_as_much_work_whatever_the_value_s_length() {
        let data = b"public reply %21 with+escapes and nothing secret in it".repeat(4);
        let work = |scrubber: Scrubber| {
            let (found, work) = scrubber.scan(&[&data], b"");
            assert!(!found);
            work
        };
        let plain: std::collections::BTreeSet<_> = [1, 4, 37, 128, WHOLE_VALUE_BOUND]
            .into_iter()
            .map(|len| work(Scrubber::new(&vec![b'Q'; len])))
            .collect();
        assert_eq!(plain.len(), 1, "{plain:?}");
        let login: std::collections::BTreeSet<_> = [
            b"QQ:QQQQQ".as_slice(),
            b"QQQQQQQ:QQQQQQQQQQQQQQ",
            b"QQQQQQQ",
        ]
        .into_iter()
        .map(|value| work(Scrubber::for_kind(value, rtk_types::SecretKind::Login)))
        .collect();
        assert_eq!(login.len(), 1, "{login:?}");
        let aws = |id: &[u8], key: &[u8], token: Option<&[u8]>| {
            let mut scrubber = Scrubber::new(&[id, b"\n", key].concat());
            scrubber.extend(id);
            scrubber.extend(key);
            match token {
                Some(token) => scrubber.extend(token),
                None => scrubber.extend_missing(),
            }
            work(scrubber)
        };
        let structured: std::collections::BTreeSet<_> = [
            aws(b"QKID", b"QQQQ", None),
            aws(&[b'Q'; 20], &[b'Q'; 40], Some(&[b'Q'; 200])),
        ]
        .into_iter()
        .collect();
        assert_eq!(structured.len(), 1, "{structured:?}");
        assert!(
            plain.first() < login.first() && login.first() < structured.first(),
            "the work follows the public number of components"
        );
    }

    /// The Tier L check finds exactly what the ordinary check finds, as written, in hexadecimal
    /// of either case, in base64 and base64url, and URL-encoded with escapes or `+` for a space.
    /// A value longer than [`WHOLE_VALUE_BOUND`] is never compared: it counts as found.
    #[test]
    fn the_tier_l_check_agrees_with_the_ordinary_one() {
        let values: [&[u8]; 4] = [b"zq", b"pin 4271", b"~~~~", b"Correct-Horse"];
        let data: Vec<Vec<u8>> = vec![
            b"--zq--".to_vec(),
            b"7A71 and 7a71".to_vec(),
            b"pin+4271".to_vec(),
            b"pin%204271".to_vec(),
            b"%7aq".to_vec(),
            data_encoding::BASE64.encode(b"..~~~~..").into_bytes(),
            data_encoding::BASE64URL.encode(b".~~~~").into_bytes(),
            data_encoding::HEXUPPER
                .encode(b"Correct-Horse")
                .into_bytes(),
            b"Correct%2DHorse".to_vec(),
            b"nothing here at all".to_vec(),
        ];
        for value in values {
            let scrubber = Scrubber::new(value);
            for data in &data {
                assert_eq!(
                    scrubber.found_whole(&[data], b""),
                    scrubber.found(data),
                    "{} in {}",
                    String::from_utf8_lossy(value),
                    String::from_utf8_lossy(data)
                );
            }
        }
        let long = Scrubber::new(&[b'Q'; WHOLE_VALUE_BOUND + 1]);
        assert!(!long.comparable());
        assert!(long.found_whole(&[b"nothing"], b""));
    }
}
