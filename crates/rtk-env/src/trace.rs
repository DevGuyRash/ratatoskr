//! Decision traces for trace checking (§15.4, §21.2): real drivers record each machine's
//! input and decision; `rtk-harness` replays the inputs into the same machine and checks the
//! decisions match.
//!
//! The JSON-lines file format holds one record per line: `machine`, `at` (ms since the
//! epoch), and lowercase hex `input_digest` (SHA-256 of `input`), `input`, and `decision`.

use rtk_types::{HasOutcome, Outcome, Timestamp};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::sync::Mutex;

/// One recorded decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceRecord {
    /// The machine that decided, such as `delivery.effect`.
    pub machine: String,
    /// SHA-256 of `input`.
    #[serde(with = "hex_bytes")]
    pub input_digest: [u8; 32],
    /// The machine's input, RCE-encoded.
    #[serde(with = "hex_bytes")]
    pub input: Vec<u8>,
    /// The machine's decision, RCE-encoded.
    #[serde(with = "hex_bytes")]
    pub decision: Vec<u8>,
    /// When the decision was made, from the driver's clock.
    pub at: Timestamp,
}

impl TraceRecord {
    /// A record whose digest is computed from `input`.
    pub fn new(
        machine: impl Into<String>,
        input: Vec<u8>,
        decision: Vec<u8>,
        at: Timestamp,
    ) -> Self {
        Self {
            machine: machine.into(),
            input_digest: Sha256::digest(&input).into(),
            input,
            decision,
            at,
        }
    }

    /// Whether `input_digest` is the SHA-256 of `input`.
    pub fn digest_matches(&self) -> bool {
        <[u8; 32]>::from(Sha256::digest(&self.input)) == self.input_digest
    }
}

/// Where drivers send trace records.
pub trait TraceSink: Send + Sync {
    /// Records one decision. Recording never fails the decision it describes.
    fn record(&self, rec: TraceRecord);
}

/// Keeps records in memory, for tests and the harness.
#[derive(Debug, Default)]
pub struct MemorySink {
    records: Mutex<Vec<TraceRecord>>,
}

impl MemorySink {
    /// An empty sink.
    pub fn new() -> Self {
        Self::default()
    }

    /// A copy of every record so far, in recording order.
    pub fn records(&self) -> Vec<TraceRecord> {
        self.lock().clone()
    }

    /// Removes and returns every record so far.
    pub fn take(&self) -> Vec<TraceRecord> {
        std::mem::take(&mut *self.lock())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<TraceRecord>> {
        self.records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl TraceSink for MemorySink {
    fn record(&self, rec: TraceRecord) {
        self.lock().push(rec);
    }
}

/// Appends records to a JSON-lines file. Each record is written with one `write_all` and no
/// buffering, so every record recorded before a crash is on disk whole.
#[derive(Debug)]
pub struct JsonLinesSink {
    state: Mutex<FileState>,
}

#[derive(Debug)]
struct FileState {
    file: File,
    first_error: Option<(io::ErrorKind, String)>,
}

impl JsonLinesSink {
    /// Opens `path` for appending, creating it if needed.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            state: Mutex::new(FileState {
                file,
                first_error: None,
            }),
        })
    }

    /// The first write error since opening, if any. Records after a failed write are still
    /// attempted.
    pub fn check(&self) -> io::Result<()> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match &state.first_error {
            Some((kind, message)) => Err(io::Error::new(*kind, message.clone())),
            None => Ok(()),
        }
    }
}

impl TraceSink for JsonLinesSink {
    fn record(&self, rec: TraceRecord) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let result = serde_json::to_vec(&rec)
            .map_err(io::Error::other)
            .and_then(|mut line| {
                line.push(b'\n');
                state.file.write_all(&line)
            });
        if let Err(err) = result {
            state
                .first_error
                .get_or_insert((err.kind(), err.to_string()));
        }
    }
}

/// A trace file that could not be read back.
#[derive(Debug, thiserror::Error)]
pub enum TraceReadError {
    /// The file could not be read.
    #[error("reading trace file: {0}")]
    Io(#[from] io::Error),
    /// A line is not a trace record.
    #[error("trace line {line} is not a valid record")]
    Malformed {
        /// One-based line number.
        line: usize,
    },
    /// A record's digest does not match its input.
    #[error("trace line {line} has an input digest that does not match its input")]
    DigestMismatch {
        /// One-based line number.
        line: usize,
    },
}

impl HasOutcome for TraceReadError {
    fn outcome(&self) -> Outcome {
        match self {
            TraceReadError::Io(_) => Outcome::Failed,
            TraceReadError::Malformed { .. } | TraceReadError::DigestMismatch { .. } => {
                Outcome::Malformed
            }
        }
    }
}

/// Parses one JSON-lines record and verifies its digest. `line` is reported in errors.
pub fn parse_line(text: &str, line: usize) -> Result<TraceRecord, TraceReadError> {
    let rec: TraceRecord =
        serde_json::from_str(text).map_err(|_| TraceReadError::Malformed { line })?;
    if rec.digest_matches() {
        Ok(rec)
    } else {
        Err(TraceReadError::DigestMismatch { line })
    }
}

/// Reads every record from a JSON-lines trace file, skipping blank lines.
pub fn read_json_lines(path: impl AsRef<Path>) -> Result<Vec<TraceRecord>, TraceReadError> {
    let reader = BufReader::new(File::open(path)?);
    let mut records = Vec::new();
    for (index, line) in reader.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        records.push(parse_line(&line, index + 1)?);
    }
    Ok(records)
}

mod hex_bytes {
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        bytes: impl AsRef<[u8]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&data_encoding::HEXLOWER.encode(bytes.as_ref()))
    }

    pub(super) fn deserialize<'de, D, T>(deserializer: D) -> Result<T, D::Error>
    where
        D: Deserializer<'de>,
        T: TryFrom<Vec<u8>>,
    {
        let text = String::deserialize(deserializer)?;
        let bytes = data_encoding::HEXLOWER
            .decode(text.as_bytes())
            .map_err(|_| D::Error::custom("invalid lowercase hex"))?;
        T::try_from(bytes).map_err(|_| D::Error::custom("wrong byte length"))
    }
}
