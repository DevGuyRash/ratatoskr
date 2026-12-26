//! Sealed partner copies of the authority and execution-evidence journals (§19, AT-JNL-9).
//! The partner verifies the owner's signed chain links against witnessed heads. Only the
//! originating deployment can open the entries and recompute their plaintext hashes.
use crate::{
    BrokerError, BrokerKeys, BrokerResult, WitnessedHeads,
    wire::{decode, encode},
};
use rtk_crypto::{AeadNonce, KeyClass, OsRng, StatementClass, VerifyingKey};
use rtk_proto::{BrokerId, EntryHash, JournalEntry, JournalHead, Scope, Signed, Statement};
use rtk_types::{Outcome, Timestamp};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Sealed {
    evidence: bool,
    head: JournalHead,
    previous: EntryHash,
    nonce: [u8; 12],
    #[serde(with = "serde_bytes")]
    ciphertext: Vec<u8>,
}
impl Statement for Sealed {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.broker.journal-mirror/1", KeyClass::Broker)
    }
}
fn invalid() -> BrokerError {
    BrokerError::refused(Outcome::JournalUnavailable)
}
fn storage(e: rusqlite::Error) -> BrokerError {
    tracing::warn!(%e,"partner journal storage unavailable");
    BrokerError::Failed("partner journal storage or quota")
}
pub(crate) fn seal(
    keys: &BrokerKeys,
    evidence: bool,
    entry: &JournalEntry,
) -> BrokerResult<Vec<u8>> {
    let head = entry.head();
    let previous = entry.prev_hash();
    let nonce = AeadNonce::random(&mut OsRng);
    let plain = Zeroizing::new(encode(entry)?);
    let ciphertext = keys
        .mirror
        .seal(&nonce, &encode(&(evidence, head, previous))?, &plain)?;
    encode(&Signed::sign(
        Sealed {
            evidence,
            head,
            previous,
            nonce: nonce.0,
            ciphertext,
        },
        keys.signing(),
    )?)
}

pub(crate) fn streams(heads: &WitnessedHeads) -> impl Iterator<Item = (bool, JournalHead)> + '_ {
    [(false, &heads.authority), (true, &heads.evidence)]
        .into_iter()
        .flat_map(|(kind, list)| list.iter().map(move |w| (kind, w.journal_head)))
}
fn follows(
    key: &VerifyingKey,
    evidence: bool,
    before: JournalHead,
    end: JournalHead,
    bytes: &[u8],
) -> BrokerResult<Sealed> {
    let signed: Signed<Sealed> = decode(bytes)?;
    let item = signed.verify(key)?;
    let next = item.head;
    if item.evidence != evidence
        || next.scope != end.scope
        || before.scope != next.scope
        || next.position != before.position.checked_add(1).ok_or_else(invalid)?
        || next.generation < before.generation
        || next.generation > end.generation
        || item.previous != before.hash
        || next.position > end.position
        || (next.position == end.position && next.hash != end.hash)
    {
        return Err(invalid());
    }
    Ok(signed.statement)
}

fn path(directory: &Path, id: BrokerId) -> PathBuf {
    directory.join(format!(
        "{}.rce",
        data_encoding::HEXLOWER.encode(id.as_bytes())
    ))
}

fn read_heads(file: &Path) -> BrokerResult<WitnessedHeads> {
    decode(&std::fs::read(file).map_err(|_| invalid())?)
}

// Each pinned peer has its own SQLite allocation ceiling (1 GiB with 4096-byte pages).
// Rollback journaling bounds temporary storage too. No existing prefix is evicted to fit.
fn database(file: &Path) -> BrokerResult<Connection> {
    let db = Connection::open(file.with_extension("sqlite")).map_err(storage)?;
    db.execute_batch(
        "PRAGMA page_size=4096; PRAGMA max_page_count=262144;
        PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS entries(stream BLOB NOT NULL, pos INTEGER NOT NULL,
        sealed BLOB NOT NULL, PRIMARY KEY(stream,pos)) WITHOUT ROWID;",
    )
    .map_err(storage)?;
    Ok(db)
}
fn lookup(db: &Connection, evidence: bool, scope: Scope, position: u64) -> BrokerResult<Vec<u8>> {
    db.query_row(
        "SELECT sealed FROM entries WHERE stream=? AND pos=?",
        params![encode(&(evidence, scope))?, position],
        |r| r.get(0),
    )
    .optional()
    .map_err(storage)?
    .ok_or_else(invalid)
}

/// Verify every retained signature and link up to both advertised heads. Counts are
/// authority then evidence. Missing records never count as a completed mirror.
pub fn inspect(state: &Path, key: &VerifyingKey) -> BrokerResult<[u64; 2]> {
    use rtk_env::Clock;
    let file = path(&state.join("peer-heads"), BrokerId::from_key(key));
    let heads = read_heads(&file)?;
    heads.check_extension(None, rtk_env::SystemClock.now())?;
    let db = Connection::open_with_flags(
        file.with_extension("sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(storage)?;
    let mut counts = [0u64; 2];
    for (evidence, end) in streams(&heads) {
        let mut before = JournalHead::genesis(end.scope);
        for pos in 1..=end.position {
            before = follows(
                key,
                evidence,
                before,
                end,
                &lookup(&db, evidence, end.scope, pos)?,
            )?
            .head;
        }
        if before.hash != end.hash {
            return Err(invalid());
        }
        let count = &mut counts[usize::from(evidence)];
        *count = count.checked_add(end.position).ok_or_else(invalid)?;
    }
    Ok(counts)
}

pub(crate) struct Replica {
    file: PathBuf,
    key: VerifyingKey,
    // Each scope occurs once per kind in a verified checkpoint.
    pending: VecDeque<(bool, JournalHead, JournalHead)>,
}
impl Replica {
    pub(crate) fn new(directory: &Path, key: VerifyingKey) -> Self {
        Self {
            file: path(directory, BrokerId::from_key(&key)),
            key,
            pending: VecDeque::new(),
        }
    }
    pub(crate) fn begin(&mut self, heads: &WitnessedHeads, now: Timestamp) -> BrokerResult<()> {
        let prior = if self.file.try_exists().map_err(|_| invalid())? {
            Some(read_heads(&self.file)?)
        } else {
            None
        };
        heads.check_extension(prior.as_ref(), now)?;
        crate::witnessing::persist(&self.file, &encode(heads)?)?;
        let db = database(&self.file)?;
        let mut pending = VecDeque::new();
        for (kind, end) in streams(heads) {
            let stream = encode(&(kind, end.scope))?;
            let last: Option<Vec<u8>> = db
                .query_row(
                    "SELECT sealed FROM entries WHERE stream=? ORDER BY pos DESC LIMIT 1",
                    [stream],
                    |r| r.get(0),
                )
                .optional()
                .map_err(storage)?;
            let before = if let Some(bytes) = last {
                let item: Signed<Sealed> = decode(&bytes)?;
                let item = item.verify(&self.key)?;
                if item.evidence != kind
                    || item.head.scope != end.scope
                    || item.head.position > end.position
                    || item.head.generation > end.generation
                {
                    return Err(invalid());
                }
                item.head
            } else {
                JournalHead::genesis(end.scope)
            };
            if before.position < end.position {
                pending.push_back((kind, before, end));
            } else if before.hash != end.hash {
                return Err(invalid());
            }
        }
        self.pending = pending;
        Ok(())
    }
    pub(crate) fn want(&self) -> Option<(bool, JournalHead)> {
        self.pending.front().map(|(kind, head, _)| (*kind, *head))
    }
    pub(crate) fn keep(&mut self, bytes: &[u8]) -> BrokerResult<()> {
        let Some(&(kind, before, end)) = self.pending.front() else {
            return Ok(());
        };
        let next = follows(&self.key, kind, before, end, bytes)?.head;
        let db = database(&self.file)?;
        db.execute(
            "INSERT INTO entries VALUES(?,?,?)",
            params![encode(&(kind, next.scope))?, next.position, bytes],
        )
        .map_err(storage)?;
        self.pending.pop_front();
        if next.position < end.position {
            self.pending.push_back((kind, next, end));
        }
        Ok(())
    }
}

pub(crate) const PART: usize = 128 * 1024;
pub(crate) const MAX_SEALED: usize = 32 * 1024 * 1024;

pub(crate) fn fragments(bytes: &[u8]) -> impl Iterator<Item = crate::federation::PeerMessage> + '_ {
    bytes
        .chunks(PART)
        .enumerate()
        .map(|(i, part)| crate::federation::PeerMessage::JournalPart {
            first: i == 0,
            last: (i + 1) * PART >= bytes.len(),
            bytes: part.to_vec(),
        })
}

#[derive(Default)]
pub(crate) struct Parts(Option<Vec<u8>>);
impl Parts {
    pub(crate) fn add(
        &mut self,
        first: bool,
        last: bool,
        bytes: Vec<u8>,
    ) -> BrokerResult<Option<Vec<u8>>> {
        if first {
            self.0 = Some(Vec::new());
        }
        let buffer = self.0.as_mut().ok_or_else(invalid)?;
        if bytes.is_empty()
            || bytes.len() > PART
            || (!last && bytes.len() != PART)
            || buffer.len() + bytes.len() > MAX_SEALED
        {
            return Err(invalid());
        }
        buffer.extend(bytes);
        Ok(if last { self.0.take() } else { None })
    }
}
