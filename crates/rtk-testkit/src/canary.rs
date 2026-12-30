//! CANON-21.3-NOLEAK: plant a canary, then scan every captured sink, including stored bytes.
//!
//! This detects exact values, their base64, hex and URL encodings, and the list of
//! numbers that the codec makes of bytes nothing marks as such. It does not claim to
//! detect arbitrary transformations, encryption, compression or partial-value exfiltration.
//! Flush captures before scanning; callers own the list of sinks and the crash/restore run.

use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
};

use data_encoding::{BASE64, BASE64_NOPAD, BASE64URL, BASE64URL_NOPAD, HEXLOWER};
use rand_core::CryptoRngCore;
use rtk_types::{HasOutcome, Outcome};
use zeroize::Zeroizing;

/// A planted value. Deliberately has no Debug, Display or serialization implementation.
pub struct Canary(Zeroizing<Vec<u8>>);

impl Canary {
    /// Generate 256 bits as 64 ASCII hex characters suitable for headers and secret inputs.
    /// Seeded RNGs make rehearsals reproducible. A value that happens to hold six characters in
    /// sequence, as `abcdef` or `543210`, is drawn again: a custodian takes it for one that a person
    /// chose, so about one value in 24,000 would be refused where a policy asks for entropy.
    pub fn generate(rng: &mut impl CryptoRngCore) -> Self {
        let mut bytes = Zeroizing::new(vec![0; 32]);
        loop {
            rng.fill_bytes(&mut bytes);
            let value = Zeroizing::new(HEXLOWER.encode(&bytes).into_bytes());
            if !counts(&value) {
                return Self(value);
            }
        }
    }

    /// Track an existing planted value. Empty values would make every sink a match.
    /// Short values are allowed for encoding probes; use `generate` for high-entropy canaries.
    pub fn new(value: impl Into<Vec<u8>>) -> Result<Self, ScanError> {
        let value = Zeroizing::new(value.into());
        if value.is_empty() {
            return Err(ScanError::Empty);
        }
        Ok(Self(value))
    }

    /// Borrow the value only to plant it in the test's secret-ingest path.
    pub fn value(&self) -> &[u8] {
        &self.0
    }
}

/// Whether six characters of `value` follow each other upwards or downwards.
fn counts(value: &[u8]) -> bool {
    value.windows(6).any(|run| {
        let pairs = || run.windows(2);
        pairs().all(|pair| pair[0].wrapping_add(1) == pair[1])
            || pairs().all(|pair| pair[1].wrapping_add(1) == pair[0])
    })
}

/// Index into the caller's ordered canary list; never the canary's value or digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanaryId(pub usize);

/// Representation found in a sink.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Encoding {
    Raw,
    Base64,
    Hex,
    Url,
    /// A CBOR array of integers, which is how a plain `Vec<u8>` is stored.
    Numbers,
}

/// Safe to include in a failing assertion: contains no captured bytes or secret material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leak {
    pub canary: CanaryId,
    pub encoding: Encoding,
    pub offset: u64,
}

/// A scan never silently succeeds on an unreadable sink or an empty canary set.
#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("empty canary or canary set")]
    Empty,
    #[error("could not read canary scan input")]
    Read,
}

impl HasOutcome for ScanError {
    fn outcome(&self) -> Outcome {
        match self {
            Self::Empty => Outcome::Malformed,
            Self::Read => Outcome::TargetUnavailable,
        }
    }
}

struct Pattern {
    canary: CanaryId,
    encoding: Encoding,
    bytes: Zeroizing<Vec<u8>>,
}

impl Pattern {
    fn matches(&self, candidate: &[u8]) -> bool {
        match self.encoding {
            Encoding::Hex => self.bytes.eq_ignore_ascii_case(candidate),
            _ => self.bytes.as_slice() == candidate,
        }
    }
}

/// Reusable scanner. Patterns are zeroized when dropped and cannot be formatted.
pub struct CanaryScanner {
    patterns: Vec<Pattern>,
    longest: usize,
}

impl CanaryScanner {
    pub fn new(canaries: impl IntoIterator<Item = Canary>) -> Result<Self, ScanError> {
        let mut patterns = Vec::<Pattern>::new();
        for (index, canary) in canaries.into_iter().enumerate() {
            let mut add = |encoding, bytes: Vec<u8>| {
                let bytes = Zeroizing::new(bytes);
                if !patterns.iter().any(|p| {
                    p.canary == CanaryId(index) && p.bytes == bytes && p.encoding == encoding
                }) {
                    patterns.push(Pattern {
                        canary: CanaryId(index),
                        encoding,
                        bytes,
                    });
                }
            };
            add(Encoding::Raw, canary.value().to_vec());
            for encoder in [BASE64, BASE64_NOPAD, BASE64URL, BASE64URL_NOPAD] {
                add(
                    Encoding::Base64,
                    encoder.encode(canary.value()).into_bytes(),
                );
            }
            // A base64 value embedded in a larger byte string can start at any of the
            // three byte alignments. Keep only complete interior characters: the first
            // and last characters can depend on the unknown neighboring bytes.
            for lead in 0..=2_usize {
                let mut shifted = Zeroizing::new(vec![0_u8; lead]);
                shifted.extend_from_slice(canary.value());
                let first = (lead * 8).div_ceil(6);
                let last = shifted.len() * 8 / 6;
                if last >= first + 8 {
                    for encoder in [BASE64_NOPAD, BASE64URL_NOPAD] {
                        let encoded = Zeroizing::new(encoder.encode(&shifted).into_bytes());
                        add(Encoding::Base64, encoded[first..last].to_vec());
                    }
                }
            }
            add(Encoding::Hex, HEXLOWER.encode(canary.value()).into_bytes());
            let mut numbers = Vec::with_capacity(canary.value().len() * 2);
            for byte in canary.value() {
                if *byte >= 24 {
                    numbers.push(0x18);
                }
                numbers.push(*byte);
            }
            add(Encoding::Numbers, numbers);
            // Match percent escapes while scanning instead of enumerating just a few
            // spellings: URL encoders may escape any subset of otherwise literal bytes.
            add(Encoding::Url, canary.value().to_vec());
        }
        let longest = patterns
            .iter()
            .map(|p| {
                if p.encoding == Encoding::Url {
                    p.bytes.len().saturating_mul(3)
                } else {
                    p.bytes.len()
                }
            })
            .max()
            .ok_or(ScanError::Empty)?;
        Ok(Self { patterns, longest })
    }

    /// Scan binary or text captures. All occurrences, including overlapping ones, are returned.
    pub fn scan(&self, bytes: &[u8]) -> Vec<Leak> {
        let mut leaks = Vec::new();
        self.scan_window(bytes, 0, 0, &mut leaks);
        leaks.sort_by_key(|leak| (leak.offset, leak.canary.0, leak.encoding));
        leaks.dedup();
        leaks
    }

    /// Scan a stream without loading the whole sink. Matches may straddle reads.
    pub fn scan_reader(&self, mut reader: impl Read) -> Result<Vec<Leak>, ScanError> {
        let mut chunk = Zeroizing::new(vec![0; 64 * 1024]);
        let mut window = Zeroizing::new(Vec::new());
        let mut read_through = 0_u64;
        let mut leaks = Vec::new();
        loop {
            let count = match reader.read(&mut chunk) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                result => result.map_err(|_| ScanError::Read)?,
            };
            if count == 0 {
                break;
            }
            let start = read_through - window.len() as u64;
            window.extend_from_slice(&chunk[..count]);
            self.scan_window(&window, start, read_through, &mut leaks);
            read_through += count as u64;
            let keep = window.len().min(self.longest - 1);
            let tail = Zeroizing::new(window[window.len() - keep..].to_vec());
            window = tail;
        }
        leaks.sort_by_key(|leak| (leak.offset, leak.canary.0, leak.encoding));
        leaks.dedup();
        Ok(leaks)
    }

    /// Scan a flushed log, database, journal, bundle or other on-disk capture as raw bytes.
    pub fn scan_file(&self, path: impl AsRef<Path>) -> Result<Vec<Leak>, ScanError> {
        self.scan_reader(File::open(path).map_err(|_| ScanError::Read)?)
    }

    /// Recursively scan a quiescent capture directory, including database WAL files.
    /// Returns each match with its file path and file-relative offset. Unreadable entries,
    /// symlinks and special files fail the whole scan instead of being silently skipped.
    pub fn scan_dir(&self, path: impl AsRef<Path>) -> Result<Vec<(PathBuf, Leak)>, ScanError> {
        let path = path.as_ref();
        if !fs::symlink_metadata(path)
            .map_err(|_| ScanError::Read)?
            .is_dir()
        {
            return Err(ScanError::Read);
        }
        let mut pending = vec![path.to_path_buf()];
        let mut leaks = Vec::new();
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(dir).map_err(|_| ScanError::Read)? {
                let entry = entry.map_err(|_| ScanError::Read)?;
                let kind = entry.file_type().map_err(|_| ScanError::Read)?;
                if kind.is_dir() {
                    pending.push(entry.path());
                } else if kind.is_file() {
                    let path = entry.path();
                    leaks.extend(
                        self.scan_file(&path)?
                            .into_iter()
                            .map(|leak| (path.clone(), leak)),
                    );
                } else {
                    return Err(ScanError::Read);
                }
            }
        }
        leaks.sort_by(|(a, x), (b, y)| {
            (a, x.offset, x.canary.0, x.encoding).cmp(&(b, y.offset, y.canary.0, y.encoding))
        });
        leaks.dedup();
        Ok(leaks)
    }

    fn scan_window(&self, bytes: &[u8], start: u64, reported_through: u64, leaks: &mut Vec<Leak>) {
        for pattern in &self.patterns {
            let first = pattern.bytes[0]; // Empty canaries are rejected on construction.
            let (second, third) = match pattern.encoding {
                Encoding::Hex => (first.to_ascii_lowercase(), first.to_ascii_uppercase()),
                Encoding::Url => (b'%', if first == b' ' { b'+' } else { b'%' }),
                _ => (first, first),
            };
            for index in memchr::memchr3_iter(first, second, third, bytes) {
                let candidate = &bytes[index..];
                let length = if pattern.encoding == Encoding::Url {
                    url_match(&pattern.bytes, candidate, false)
                        .or_else(|| url_match(&pattern.bytes, candidate, true))
                } else {
                    candidate
                        .get(..pattern.bytes.len())
                        .filter(|candidate| pattern.matches(candidate))
                        .map(<[u8]>::len)
                };
                if let Some(length) = length {
                    let offset = start + index as u64;
                    if offset + length as u64 > reported_through {
                        leaks.push(Leak {
                            canary: pattern.canary,
                            encoding: pattern.encoding,
                            offset,
                        });
                    }
                }
            }
        }
    }
}

// Report byte offsets in the original capture. Only escaped matches are returned here;
// the raw pattern already covers the unescaped spelling. Malformed escapes cannot panic.
fn url_match(value: &[u8], input: &[u8], form: bool) -> Option<usize> {
    let mut at = 0;
    let mut escaped = false;
    for &expected in value {
        let &byte = input.get(at)?;
        let actual = if byte == b'%' {
            let hi = char::from(*input.get(at + 1)?).to_digit(16)?;
            let lo = char::from(*input.get(at + 2)?).to_digit(16)?;
            at += 3;
            escaped = true;
            (hi * 16 + lo) as u8
        } else {
            at += 1;
            if form && byte == b'+' {
                escaped = true;
                b' '
            } else {
                byte
            }
        };
        if actual != expected {
            return None;
        }
    }
    escaped.then_some(at)
}
