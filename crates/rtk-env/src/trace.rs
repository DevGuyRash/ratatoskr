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
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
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

/// Appends records to a JSON-lines file.
///
/// Each record is one unbuffered `write_all`, so a record whose write returned before the
/// process died is in the file whole. The file is not synced: an operating-system crash can
/// lose records. A record cut off by process death or a failed write is left as an
/// unterminated last line; the next [`open`](Self::open) ends that line first, so the
/// cut-off record reads back as malformed and never merges with the next one. After a
/// failed write the sink stops appending and [`check`](Self::check) reports the failure.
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
    /// Opens `path` for appending, creating it if needed, and ends a cut-off last line.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, TraceError> {
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)?;
        if ends_mid_line(&mut file)? {
            file.write_all(b"\n")?;
        }
        Ok(Self::from_file(file))
    }

    /// Each traced restart gets a separate stream. The caller creates each file
    /// exclusively with the platform's private-file permissions.
    pub fn create_run(path: &Path, create: impl Fn(&Path) -> io::Result<File>) -> io::Result<Self> {
        let mut candidate = path.to_owned();
        let mut index = 0u64;
        loop {
            match create(&candidate) {
                Ok(file) => return Ok(Self::from_file(file)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    index = index.checked_add(1).ok_or(error)?;
                    candidate = path.with_extension(format!("{index}.jsonl"));
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// A new private file or a file already positioned for append.
    pub fn from_file(file: File) -> Self {
        Self {
            state: Mutex::new(FileState {
                file,
                first_error: None,
            }),
        }
    }

    /// The daemon and its local broker opt in separately at startup (§15.4).
    pub const DECISION_TRACE: &'static str = "RTK_DECISION_TRACE";

    pub fn requested() -> bool {
        std::env::var_os(Self::DECISION_TRACE).is_some_and(|value| value == "1")
    }

    /// The write error that stopped the sink, if any. No record is written after it, since
    /// the failed write may have left part of a record behind.
    pub fn check(&self) -> Result<(), TraceError> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match &state.first_error {
            Some((kind, message)) => Err(io::Error::new(*kind, message.clone()).into()),
            None => Ok(()),
        }
    }
}

/// Whether a non-empty file's last byte is not a newline.
fn ends_mid_line(file: &mut File) -> io::Result<bool> {
    if file.metadata()?.len() == 0 {
        return Ok(false);
    }
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)?;
    Ok(last[0] != b'\n')
}

impl TraceSink for JsonLinesSink {
    fn record(&self, rec: TraceRecord) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.first_error.is_some() {
            return;
        }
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

/// A trace file that could not be opened, written, or read back.
#[derive(Debug, thiserror::Error)]
pub enum TraceError {
    /// The file could not be opened, written, or read.
    #[error("trace file: {0}")]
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

impl HasOutcome for TraceError {
    fn outcome(&self) -> Outcome {
        match self {
            TraceError::Io(_) => Outcome::Failed,
            TraceError::Malformed { .. } | TraceError::DigestMismatch { .. } => Outcome::Malformed,
        }
    }
}

/// Parses one JSON-lines record and verifies its digest. `line` is reported in errors.
pub fn parse_line(text: &str, line: usize) -> Result<TraceRecord, TraceError> {
    let rec: TraceRecord =
        serde_json::from_str(text).map_err(|_| TraceError::Malformed { line })?;
    if rec.digest_matches() {
        Ok(rec)
    } else {
        Err(TraceError::DigestMismatch { line })
    }
}

/// Reads every record from a JSON-lines trace file, skipping blank lines. The first line
/// that is not a whole, intact record (such as one cut off by a crash) is reported with its
/// line number.
pub fn read_json_lines(path: impl AsRef<Path>) -> Result<Vec<TraceRecord>, TraceError> {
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
