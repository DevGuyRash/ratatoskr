//! CANON-21.3-NOLEAK: plant a canary, then scan every captured sink, including stored bytes.
//!
//! This detects exact values and their base64, hex and URL encodings. It does not claim to
//! detect arbitrary transformations, encryption, compression or partial-value exfiltration.
//! Flush captures before scanning; callers own the list of sinks and the crash/restore run.

use std::{fs::File, io::Read, path::Path};

use data_encoding::{BASE64, BASE64_NOPAD, BASE64URL, BASE64URL_NOPAD, HEXLOWER, HEXUPPER};
use rand_core::CryptoRngCore;
use rtk_types::{HasOutcome, Outcome};
use zeroize::Zeroizing;

/// A planted value. Deliberately has no Debug, Display or serialization implementation.
pub struct Canary(Zeroizing<Vec<u8>>);

impl Canary {
    /// Generate 256 bits from the caller's RNG; seeded RNGs make rehearsals reproducible.
    pub fn generate(rng: &mut impl CryptoRngCore) -> Self {
        let mut value = Zeroizing::new(vec![0; 32]);
        rng.fill_bytes(&mut value);
        Self(value)
    }

    /// Track an existing planted value. Empty values would make every sink a match.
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

/// Index into the caller's ordered canary list; never the canary's value or digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanaryId(pub usize);

/// Representation found in a sink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Raw,
    Base64,
    Hex,
    Url,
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
            Encoding::Url => {
                let mut escaped = 0;
                self.bytes
                    .iter()
                    .zip(candidate)
                    .all(|(&expected, &actual)| {
                        if escaped > 0 {
                            escaped -= 1;
                            expected.eq_ignore_ascii_case(&actual)
                        } else {
                            if expected == b'%' {
                                escaped = 2;
                            }
                            expected == actual
                        }
                    })
            }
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
                if !patterns
                    .iter()
                    .any(|p| p.canary == CanaryId(index) && p.bytes == bytes)
                {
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
            add(Encoding::Hex, HEXLOWER.encode(canary.value()).into_bytes());
            // Percent-escaped bytes, RFC 3986 components, and HTML form values.
            for form in [false, true] {
                add(Encoding::Url, url_encode(canary.value(), form, false));
            }
            add(Encoding::Url, url_encode(canary.value(), false, true));
        }
        let longest = patterns
            .iter()
            .map(|p| p.bytes.len())
            .max()
            .ok_or(ScanError::Empty)?;
        Ok(Self { patterns, longest })
    }

    /// Scan binary or text captures. All occurrences, including overlapping ones, are returned.
    pub fn scan(&self, bytes: &[u8]) -> Vec<Leak> {
        let mut leaks = Vec::new();
        self.scan_window(bytes, 0, 0, &mut leaks);
        leaks.sort_by_key(|leak| (leak.offset, leak.canary.0));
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
        leaks.sort_by_key(|leak| (leak.offset, leak.canary.0));
        Ok(leaks)
    }

    /// Scan a flushed log, database, journal, bundle or other on-disk capture as raw bytes.
    pub fn scan_file(&self, path: impl AsRef<Path>) -> Result<Vec<Leak>, ScanError> {
        self.scan_reader(File::open(path).map_err(|_| ScanError::Read)?)
    }

    fn scan_window(&self, bytes: &[u8], start: u64, reported_through: u64, leaks: &mut Vec<Leak>) {
        for pattern in &self.patterns {
            for (index, candidate) in bytes.windows(pattern.bytes.len()).enumerate() {
                let offset = start + index as u64;
                if offset + candidate.len() as u64 > reported_through && pattern.matches(candidate)
                {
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

fn url_encode(value: &[u8], form: bool, all: bool) -> Vec<u8> {
    let mut output = Vec::new();
    for &byte in value {
        if !all && (byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)) {
            output.push(byte);
        } else if form && byte == b' ' {
            output.push(b'+');
        } else {
            output.push(b'%');
            output.extend_from_slice(HEXUPPER.encode(&[byte]).as_bytes());
        }
    }
    output
}
