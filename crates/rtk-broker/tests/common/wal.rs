//! Count durable SQLite primary commit batches through the documented WAL frame format.
//! A reader pins the WAL so checkpoints cannot reset it during the measurement.
use super::Env;

pub struct Commits {
    path: std::path::PathBuf,
    _reader: rusqlite::Connection,
}
impl Commits {
    pub fn new(env: &Env) -> Self {
        let reader = rusqlite::Connection::open(env.path("primary.db")).unwrap();
        reader
            .execute_batch("BEGIN; SELECT count(*) FROM sqlite_schema;")
            .unwrap();
        Self {
            path: env.path("primary.db-wal"),
            _reader: reader,
        }
    }
    pub fn count(&self) -> usize {
        let bytes = std::fs::read(&self.path).unwrap();
        let word = |offset| u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap());
        let page = word(8) as usize;
        bytes[32..]
            .chunks_exact(page + 24)
            .filter(|frame| frame[8..16] == bytes[16..24] && frame[4..8] != [0; 4])
            .count()
    }
}
