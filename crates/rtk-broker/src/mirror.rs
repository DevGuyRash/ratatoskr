//! Sealed partner copies of the authority and execution-evidence journals (§19, AT-JNL-9).
//! The partner verifies the owner's signed chain links against witnessed heads. Only the
//! originating deployment can open the entries and recompute their plaintext hashes.
use crate::{
    BrokerError, BrokerKeys, BrokerResult, WitnessedHeads,
    partner_keys::Known,
    wire::{decode, encode},
};
use rtk_crypto::{AeadNonce, KeyClass, OsRng, StatementClass, VerifyingKey};
use rtk_env::log::{Step, note};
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
/// One record as it is sent and kept: the signed entry, and what lies beside it at its owner. The
/// signature leaves that out, so that the partner can drop it when the owner does (§8.6). The entry
/// holds its digest.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    entry: Signed<Sealed>,
    proof: Option<SealedProof>,
    /// The earlier entries of this stream beside which nothing lies any more.
    forget: Vec<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedProof {
    nonce: [u8; 12],
    #[serde(with = "serde_bytes")]
    ciphertext: Vec<u8>,
}
/// A record as it was sent. One with nothing beside it is the signed entry alone.
fn kept(bytes: &[u8]) -> BrokerResult<Kept> {
    if let Ok(entry) = decode::<Signed<Sealed>>(bytes) {
        return Ok(Kept {
            entry,
            proof: None,
            forget: Vec::new(),
        });
    }
    decode(bytes)
}
fn proof_context(head: JournalHead) -> BrokerResult<Vec<u8>> {
    encode(&("ratatoskr.broker.mirrored-proof/1", head))
}
fn invalid() -> BrokerError {
    BrokerError::refused(Outcome::JournalUnavailable)
}
fn storage(e: rusqlite::Error) -> BrokerError {
    note!(
        Warn,
        Step::Storage,
        "partner journal storage unavailable",
        sqlite = e.sqlite_error().map(|error| error.extended_code.get()),
        development_detail = rtk_env::log::causes(&e)
    );
    BrokerError::Failed("partner journal storage or quota")
}
pub(crate) fn seal(
    keys: &BrokerKeys,
    evidence: bool,
    entry: &JournalEntry,
    proof: Option<Vec<u8>>,
) -> BrokerResult<Vec<u8>> {
    let head = entry.head();
    let previous = entry.prev_hash();
    let nonce = AeadNonce::random(&mut OsRng);
    let plain = Zeroizing::new(encode(entry)?);
    let ciphertext = keys
        .mirror
        .seal(&nonce, &encode(&(evidence, head, previous))?, &plain)?;
    let proof = proof
        .map(|proof| -> BrokerResult<_> {
            let nonce = AeadNonce::random(&mut OsRng);
            Ok(SealedProof {
                nonce: nonce.0,
                ciphertext: keys.mirror.seal(
                    &nonce,
                    &proof_context(head)?,
                    &Zeroizing::new(proof),
                )?,
            })
        })
        .transpose()?;
    let forget = match evidence {
        true => Vec::new(),
        false => crate::compact::reduced_by(entry),
    };
    let sealed = Sealed {
        evidence,
        head,
        previous,
        nonce: nonce.0,
        ciphertext,
    };
    let entry = Signed::sign(sealed, keys.signing())?;
    if proof.is_none() && forget.is_empty() {
        return encode(&entry);
    }
    encode(&Kept {
        entry,
        proof,
        forget,
    })
}

pub(crate) fn streams(heads: &WitnessedHeads) -> impl Iterator<Item = (bool, JournalHead)> + '_ {
    [(false, &heads.authority), (true, &heads.evidence)]
        .into_iter()
        .flat_map(|(kind, list)| list.iter().map(move |w| (kind, w.journal_head)))
}
fn signed_by<'a, T: Statement>(
    keys: &[VerifyingKey],
    signed: &'a Signed<T>,
) -> BrokerResult<&'a T> {
    keys.iter()
        .find_map(|key| signed.verify(key).ok())
        .ok_or_else(|| BrokerError::refused(Outcome::SignatureInvalid))
}
/// The entry `bytes` holds, if it goes on from `before` toward `end`. The owner signed it with one
/// of `keys`: the chain ends in a witnessed head, so that says when it was made, not the signature.
fn follows(
    keys: &[VerifyingKey],
    evidence: bool,
    before: JournalHead,
    end: JournalHead,
    bytes: &[u8],
) -> BrokerResult<Sealed> {
    let signed = kept(bytes)?.entry;
    let item = signed_by(keys, &signed)?;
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

/// Below the state directory: the copies kept for partners, and the changes of their keys.
pub(crate) const DIRECTORY: &str = "peer-heads";
pub(crate) fn path(directory: &Path, id: BrokerId) -> PathBuf {
    directory.join(format!(
        "{}.rce",
        data_encoding::HEXLOWER.encode(id.as_bytes())
    ))
}

pub(crate) fn read_heads(file: &Path) -> BrokerResult<WitnessedHeads> {
    decode(&std::fs::read(file).map_err(|_| invalid())?)
}

// Each pinned peer has its own SQLite allocation ceiling (1 GiB with 4096-byte pages).
// Rollback journaling bounds temporary storage too. No existing prefix is evicted to fit.
// Use .db so a live server backup takes a consistent SQLite snapshot.
fn database(file: &Path) -> BrokerResult<Connection> {
    let db = Connection::open(file.with_extension("db")).map_err(storage)?;
    db.execute_batch(
        "PRAGMA page_size=4096; PRAGMA max_page_count=262144;
        PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA fullfsync=ON; PRAGMA secure_delete=ON;
        CREATE TABLE IF NOT EXISTS entries(stream BLOB NOT NULL, pos INTEGER NOT NULL,
        sealed BLOB NOT NULL, PRIMARY KEY(stream,pos)) WITHOUT ROWID;",
    )
    .map_err(storage)?;
    Ok(db)
}
// SQLite integers are signed: a position beyond their range is refused, never cut off.
fn column(position: u64) -> BrokerResult<i64> {
    i64::try_from(position).map_err(|_| invalid())
}
fn lookup(db: &Connection, evidence: bool, scope: Scope, position: u64) -> BrokerResult<Vec<u8>> {
    db.query_row(
        "SELECT sealed FROM entries WHERE stream=? AND pos=?",
        params![encode(&(evidence, scope))?, column(position)?],
        |r| r.get(0),
    )
    .optional()
    .map_err(storage)?
    .ok_or_else(invalid)
}

/// Verify every retained signature and link up to both advertised heads. Counts are
/// authority then evidence. Missing records never count as a completed mirror.
pub fn inspect(state: &Path, key: &VerifyingKey) -> BrokerResult<[u64; 2]> {
    walk(state, key, |_| Ok(())).map(|report| report.verified)
}

/// Check a configured owner's retained copy or write a portable sealed stream. No
/// SQLite file from a partner is ever opened by the recovering operator.
pub fn export(config: &crate::BrokerConfig, name: &str, target: &Path) -> BrokerResult<Report> {
    use std::io::Write;
    let key = pinned(config, name)?;
    let mut out = rtk_crypto::private_fs::create(target)
        .map_err(|_| BrokerError::Failed("create new mirror file"))?;
    let counts = walk(&config.state.dir, &key, |bytes| {
        let len = u32::try_from(bytes.len()).map_err(|_| invalid())?;
        out.write_all(&len.to_be_bytes())
            .and_then(|()| out.write_all(bytes))
            .map_err(|_| invalid())
    })?;
    out.sync_all().map_err(|_| invalid())?;
    Ok(counts)
}

/// The signature and chain check for the operator of the holding broker.
pub fn status(config: &crate::BrokerConfig, name: &str) -> BrokerResult<Report> {
    let key = pinned(config, name)?;
    let directory = config.state.dir.join(DIRECTORY);
    let file = path(&directory, Known::read(&directory)?.name(&key));
    if !file
        .with_extension("complete")
        .try_exists()
        .map_err(|_| invalid())?
    {
        use rtk_env::Clock;
        let latest = read_heads(&file)?;
        latest.check_extension(None, rtk_env::SystemClock.now())?;
        return Ok(Report {
            verified: [0; 2],
            latest: totals(&latest)?,
            caught_up: false,
            has_copy: false,
        });
    }
    walk(&config.state.dir, &key, |_| Ok(()))
}

/// A single view of both checkpoints, also used by the export writer.
#[derive(Debug, PartialEq, Eq)]
pub struct Report {
    pub verified: [u64; 2],
    pub latest: [u64; 2],
    pub caught_up: bool,
    pub has_copy: bool,
}

impl std::fmt::Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if !self.has_copy {
            return write!(
                f,
                "no complete copy yet. Latest heads authority={} evidence={}.",
                self.latest[0], self.latest[1]
            );
        }
        let state = if self.caught_up {
            "caught up"
        } else {
            "behind, preserve the newer evidence"
        };
        write!(
            f,
            "{state}. Verified prefix authority={} evidence={}. Latest heads authority={} evidence={}.",
            self.verified[0], self.verified[1], self.latest[0], self.latest[1]
        )
    }
}

fn same_positions(heads: &WitnessedHeads, latest: &WitnessedHeads) -> bool {
    heads.origin == latest.origin && streams(heads).eq(streams(latest))
}

fn pinned(config: &crate::BrokerConfig, name: &str) -> BrokerResult<VerifyingKey> {
    let mut pins = config
        .federation
        .iter()
        .flat_map(|f| &f.peers)
        .filter(|p| p.name == name);
    let (Some(pin), None) = (pins.next(), pins.next()) else {
        return Err(BrokerError::not_found());
    };
    crate::launch::peer_key(&pin.key)
}

fn walk(
    state: &Path,
    key: &VerifyingKey,
    mut visit: impl FnMut(&[u8]) -> BrokerResult<()>,
) -> BrokerResult<Report> {
    use rtk_env::Clock;
    let directory = state.join(DIRECTORY);
    let known = Known::read(&directory)?;
    let keys = known.line(*key);
    let file = path(&directory, known.name(key));
    let heads = read_heads(&file.with_extension("complete"))?;
    heads.check_extension(None, rtk_env::SystemClock.now())?;
    let latest = read_heads(&file)?;
    if !known.log_leads(&heads.log_key, &latest.log_key) || heads.policy != latest.policy {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    latest.check_positions(Some(&heads), rtk_env::SystemClock.now())?;
    visit(&encode(&latest)?)?;
    visit(&encode(&heads)?)?;
    let reader = Reader::open(&file)?;
    let mut counts = [0u64; 2];
    for (evidence, end) in streams(&heads) {
        let mut before = JournalHead::genesis(end.scope);
        for pos in 1..=end.position {
            let bytes = reader.read(evidence, end.scope, pos)?;
            before = follows(&keys, evidence, before, end, &bytes)?.head;
            visit(&bytes)?;
        }
        if before.hash != end.hash {
            return Err(invalid());
        }
        let count = &mut counts[usize::from(evidence)];
        *count = count.checked_add(end.position).ok_or_else(invalid)?;
    }
    Ok(Report {
        verified: counts,
        latest: totals(&latest)?,
        has_copy: true,
        caught_up: same_positions(&heads, &latest),
    })
}

/// Why a partner stopped advancing the copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Problem {
    Checkpoint,
    Storage,
    MissingEntry,
    Entry,
    Limit,
}

/// Last partner report. The peer can misreport progress, so recovery separately
/// verifies the entire copy against independently retained positions.
pub fn progress(config: &crate::BrokerConfig) -> BrokerResult<Vec<String>> {
    let mut lines = Vec::new();
    let directory = config.state.dir.join(DIRECTORY);
    let known = Known::read(&directory)?;
    for peer in config.federation.iter().flat_map(|f| &f.peers) {
        let id = known.name(&crate::launch::peer_key(&peer.key)?);
        let file = path(&directory, id).with_extension("progress");
        let state = std::fs::read_to_string(file).unwrap_or_else(|_| "no report yet".into());
        lines.push(format!(
            "Journal mirror {} (last report): {state}",
            peer.name
        ));
    }
    Ok(lines)
}

pub(crate) fn report(
    directory: &Path,
    peer: BrokerId,
    stored: u64,
    target: u64,
    problem: Option<Problem>,
    now: Timestamp,
) -> BrokerResult<()> {
    let state = match problem {
        Some(Problem::Checkpoint) => "stopped, incompatible checkpoint",
        Some(Problem::Storage) => "stopped, storage or quota",
        Some(Problem::Entry) => "entry not retained, check the entry and journal chain",
        Some(Problem::MissingEntry) => "waiting for an entry",
        Some(Problem::Limit) => "stopped, size limit",
        None if stored == target => "caught up",
        None => "catching up",
    };
    let counts = if matches!(problem, Some(Problem::Limit | Problem::Checkpoint)) {
        String::new()
    } else {
        format!("{stored}/{target} entries, ")
    };
    crate::witnessing::persist(
        &path(directory, peer).with_extension("progress"),
        format!("{counts}{state}, Unix time {}", now.as_millis() / 1000).as_bytes(),
    )
}

/// Check that `heads` go on from `old`, also where the owner replaced its log's key in between
/// (`known`) or gave its journals a new origin after a restore (`steps`). Every set of positions
/// verifies under its own origin, key and witnesses.
fn check_onward(
    known: &Known,
    keys: &[VerifyingKey],
    old: &WitnessedHeads,
    heads: &WitnessedHeads,
    steps: &[Signed<Succession>],
    now: Timestamp,
) -> BrokerResult<()> {
    check_origin(known, keys, old, heads, steps)?;
    if old.policy != heads.policy || !known.log_leads(&old.log_key, &heads.log_key) {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    heads.check_positions(Some(old), now)
}

fn check_origin(
    known: &Known,
    keys: &[VerifyingKey],
    old: &WitnessedHeads,
    heads: &WitnessedHeads,
    steps: &[Signed<Succession>],
) -> BrokerResult<()> {
    if old.origin == heads.origin {
        return Ok(());
    }
    let mut origin = &old.origin;
    for signed in steps {
        let step = signed_by(keys, signed)?;
        if !known.log_leads(&step.log_key, &heads.log_key) {
            return Err(invalid());
        }
        if step.from == *origin {
            origin = &step.to;
        }
    }
    if origin != &heads.origin {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    Ok(())
}

pub(crate) struct Replica {
    digest: [u8; 32],
    stored: u64,
    target: u64,
    file: PathBuf,
    /// Every key the owner was known by.
    keys: Vec<VerifyingKey>,
    known: Known,
    // Each scope occurs once per kind in a verified checkpoint.
    pending: VecDeque<(bool, JournalHead, JournalHead)>,
}
impl Replica {
    pub(crate) fn new(directory: &Path, key: VerifyingKey, known: Known) -> Self {
        Self {
            digest: [0; 32],
            stored: 0,
            target: 0,
            file: path(directory, known.name(&key)),
            keys: known.line(key),
            known,
            pending: VecDeque::new(),
        }
    }
    // A blocking disk job can outlive the connection and even a broker restart.
    // Serialize commits on a stable inode, never on the file replaced by persist().
    fn writer(&self) -> BrokerResult<std::fs::File> {
        let unavailable = |_| BrokerError::Failed("partner journal lock");
        std::fs::create_dir_all(self.file.parent().ok_or_else(invalid)?).map_err(unavailable)?;
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.file.with_extension("lock"))
            .map_err(unavailable)?;
        lock.lock().map_err(unavailable)?;
        Ok(lock)
    }
    fn prior(&self) -> BrokerResult<Option<WitnessedHeads>> {
        self.file
            .try_exists()
            .map_err(|_| invalid())?
            .then(|| read_heads(&self.file))
            .transpose()
    }
    pub(crate) fn begin(
        &mut self,
        heads: &WitnessedHeads,
        steps: &[Signed<Succession>],
        now: Timestamp,
    ) -> BrokerResult<()> {
        let prior = self.prior()?;
        match &prior {
            Some(old) => check_onward(&self.known, &self.keys, old, heads, steps, now)?,
            None => heads.check_extension(None, now)?,
        }
        let id = self.id()?;
        rtk_env::failpoint!(&format!("mirror.verified.{id}")).map_err(|_| invalid())?;
        let _writer = self.writer()?;
        if self.prior()? != prior {
            rtk_env::failpoint!(&format!("mirror.superseded.{id}")).map_err(|_| invalid())?;
            return Err(BrokerError::Failed("concurrent partner checkpoint; retry"));
        }
        if prior.as_ref() != Some(heads) {
            crate::witnessing::persist(&self.file, &encode(heads)?)?;
        }
        let db = database(&self.file)?;
        let mut pending = VecDeque::new();
        let (mut stored, mut target) = (0u64, 0u64);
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
                let item = kept(&bytes)?.entry;
                let item = signed_by(&self.keys, &item)?;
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
            stored = stored.checked_add(before.position).ok_or_else(invalid)?;
            target = target.checked_add(end.position).ok_or_else(invalid)?;
            if before.position < end.position {
                pending.push_back((kind, before, end));
            } else if before.hash != end.hash {
                return Err(invalid());
            }
        }
        // A newer offer may reorder the streams. Keep the outstanding cursor
        // at the front when it is still part of the requested prefix.
        if let Some(cursor) = self.want()
            && let Some(index) = pending
                .iter()
                .position(|&(kind, head, _)| (kind, head) == cursor)
        {
            pending.rotate_left(index);
        }
        self.pending = pending;
        self.stored = stored;
        self.target = target;
        self.digest = rtk_crypto::sha256(&encode(heads)?);
        self.complete()
    }
    /// The owner's name here, for the failpoints of its copy.
    fn id(&self) -> BrokerResult<String> {
        let name = self
            .keys
            .first()
            .map(BrokerId::from_key)
            .ok_or_else(invalid)?;
        Ok(data_encoding::HEXLOWER.encode(name.as_bytes()))
    }
    fn complete(&self) -> BrokerResult<()> {
        if self.pending.is_empty() {
            let bytes = std::fs::read(&self.file).map_err(|_| invalid())?;
            if rtk_crypto::sha256(&bytes) != self.digest {
                return Err(invalid());
            }
            crate::witnessing::persist(&self.file.with_extension("complete"), &bytes)?;
        }
        Ok(())
    }
    pub(crate) fn progress(&self, problem: Option<Problem>) -> crate::federation::PeerMessage {
        crate::federation::PeerMessage::MirrorStatus {
            stored: self.stored,
            target: self.target,
            problem,
        }
    }
    pub(crate) fn pending_count(&self) -> usize {
        self.pending.len()
    }
    pub(crate) fn rotate(&mut self) {
        if let Some(item) = self.pending.pop_front() {
            self.pending.push_back(item);
        }
    }
    pub(crate) fn want(&self) -> Option<(bool, JournalHead)> {
        self.pending.front().map(|(kind, head, _)| (*kind, *head))
    }
    pub(crate) fn keep(&mut self, bytes: &[u8]) -> BrokerResult<()> {
        let Some(&(kind, before, end)) = self.pending.front() else {
            return Ok(());
        };
        let _writer = self.writer()?;
        let mut db = database(&self.file)?;
        let tx = db.transaction().map_err(storage)?;
        let mut next = before;
        let mut input = bytes;
        let mut count = 0;
        while !input.is_empty() {
            if count == BATCH {
                return Err(invalid());
            }
            let bytes = rtk_codec::read_bytes(&mut input)?;
            let prior = next;
            next = follows(&self.keys, kind, prior, end, bytes)?.head;
            if tx
                .execute(
                    "INSERT INTO entries VALUES(?,?,?) ON CONFLICT(stream,pos) DO NOTHING",
                    params![encode(&(kind, next.scope))?, column(next.position)?, bytes],
                )
                .map_err(storage)?
                == 0
            {
                let existing = lookup(&tx, kind, next.scope, next.position)?;
                if follows(&self.keys, kind, prior, end, &existing)?.head != next {
                    return Err(invalid());
                }
            }
            // The owner's members need these proofs no more, so nobody keeps them (§8.6).
            for position in kept(bytes)?.forget {
                let mut old = kept(&lookup(&tx, kind, next.scope, position)?)?;
                if old.proof.take().is_some() {
                    tx.execute(
                        "UPDATE entries SET sealed=? WHERE stream=? AND pos=?",
                        params![
                            encode(&old)?,
                            encode(&(kind, next.scope))?,
                            column(position)?
                        ],
                    )
                    .map_err(storage)?;
                }
            }
            count += 1;
        }
        if count == 0 {
            return Err(invalid());
        }
        tx.commit().map_err(storage)?;
        self.stored += count;
        self.pending.pop_front();
        if next.position < end.position {
            self.pending.push_back((kind, next, end));
        }
        self.complete()
    }
}

pub(crate) const BATCH: u64 = 64;
pub(crate) const PART: usize = 128 * 1024;
pub(crate) const MAX_SEALED: usize = 32 * 1024 * 1024;

pub(crate) fn fragments(
    bytes: &[u8],
    checkpoint: bool,
) -> impl Iterator<Item = crate::federation::PeerMessage> + '_ {
    bytes.chunks(PART).enumerate().map(move |(i, part)| {
        crate::federation::PeerMessage::JournalPart {
            checkpoint,
            first: i == 0,
            last: (i + 1) * PART >= bytes.len(),
            bytes: part.to_vec(),
        }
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
        checkpoint: bool,
    ) -> BrokerResult<Option<Vec<u8>>> {
        if first {
            self.0 = Some(Vec::new());
        }
        let buffer = self.0.as_mut().ok_or_else(invalid)?;
        if bytes.is_empty()
            || bytes.len() > PART
            || (!last && bytes.len() != PART)
            || buffer.len() + bytes.len() > if checkpoint { MAX_HEADS } else { MAX_SEALED }
        {
            return Err(invalid());
        }
        buffer.extend(bytes);
        Ok(if last { self.0.take() } else { None })
    }
}

pub(crate) struct Reader(Connection);
impl Reader {
    pub(crate) fn open(file: &Path) -> BrokerResult<Self> {
        Connection::open_with_flags(
            file.with_extension("db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .map(Self)
        .map_err(storage)
    }
    pub(crate) fn read(&self, kind: bool, scope: Scope, position: u64) -> BrokerResult<Vec<u8>> {
        lookup(&self.0, kind, scope, position)
    }
}
fn totals(latest: &WitnessedHeads) -> BrokerResult<[u64; 2]> {
    let mut target = [0u64; 2];
    for (kind, h) in streams(latest) {
        let n = &mut target[usize::from(kind)];
        *n = n.checked_add(h.position).ok_or_else(invalid)?;
    }
    Ok(target)
}

// This is a progress claim only. Recovery still verifies every entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub complete: Option<[u64; 2]>,
    pub caught_up: bool,
}
impl std::fmt::Display for Coverage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.complete {
            None => write!(f, "no complete copy yet"),
            Some([a, e]) => write!(
                f,
                "complete copy authority={a} evidence={e} ({})",
                if self.caught_up {
                    "caught up"
                } else {
                    "behind"
                }
            ),
        }
    }
}

pub(crate) fn offer(file: &Path) -> BrokerResult<(WitnessedHeads, Coverage)> {
    let complete = file.with_extension("complete");
    let last = complete
        .try_exists()
        .map_err(|_| invalid())?
        .then(|| read_heads(&complete))
        .transpose()?;
    let latest = read_heads(file)?;
    let coverage = Coverage {
        complete: last.as_ref().map(totals).transpose()?,
        caught_up: last
            .as_ref()
            .is_some_and(|old| same_positions(old, &latest)),
    };
    Ok((latest, coverage))
}

fn opened(
    keys: &BrokerKeys,
    kind: bool,
    before: JournalHead,
    end: JournalHead,
    bytes: &[u8],
) -> BrokerResult<(JournalEntry, Option<Vec<u8>>)> {
    let item = follows(&keys.own_line(), kind, before, end, bytes)?;
    let plain = keys.mirror.open(
        &AeadNonce(item.nonce),
        &encode(&(kind, item.head, item.previous))?,
        &item.ciphertext,
    )?;
    // JournalEntry's decoder recomputes the hash including the body and dedup key.
    let entry: JournalEntry = decode(&plain)?;
    if entry.head() != item.head || entry.prev_hash() != item.previous {
        return Err(invalid());
    }
    let proof = kept(bytes)?
        .proof
        .map(|proof| -> BrokerResult<_> {
            let context = proof_context(entry.head())?;
            let nonce = AeadNonce(proof.nonce);
            let plain = keys.mirror.open(&nonce, &context, &proof.ciphertext)?;
            Ok(plain.to_vec())
        })
        .transpose()?;
    Ok((entry, proof))
}

/// Where a stopped copy obtains its sealed journals.
#[derive(Clone, Copy)]
pub enum Source<'a> {
    /// DNS name of a pinned live federation peer.
    Partner(&'a str),
    /// File returned out of band, including when live peer trust has expired.
    File(&'a Path),
}

enum Transfer {
    Link(Box<crate::federation::Fetch>),
    File(std::fs::File),
}
fn record(input: &mut std::fs::File, bound: usize) -> BrokerResult<Vec<u8>> {
    use std::io::Read;
    let mut length = [0; 4];
    input.read_exact(&mut length).map_err(|_| invalid())?;
    let n = u32::from_be_bytes(length) as usize;
    if n == 0 || n > bound {
        return Err(invalid());
    }
    let mut data = vec![0; n];
    input.read_exact(&mut data).map_err(|_| invalid())?;
    Ok(data)
}

pub(crate) const PENDING: &str = "partner-recovery.rce";
pub const RETURN_REPORT: &str = "partner-return.txt";
pub const GAP_REPORT: &str = "partner-gaps.txt";

pub(crate) fn boundary(step: &str) -> BrokerResult<()> {
    rtk_env::failpoint!(&format!("mirror.{step}"))
        .map_err(|_| BrokerError::Failed("interrupted partner restore"))
}

/// Recover the two journals into the configured stores without starting the broker or
/// claiming its state. The normal restore path still decides whether it can serve (§19).
/// A partial or incorrect peer response never modifies either destination.
pub async fn recover(config: &crate::BrokerConfig, source: Source<'_>) -> BrokerResult<[u64; 2]> {
    use crate::config::{JournalTarget, JournalTargets};
    use rtk_env::{Clock, SystemClock};
    use std::{sync::Arc, time::Duration};
    let _held = crate::launch::hold(&config.state.dir).await?;
    config.check_journals()?;
    config.check_primary_layout().await?;
    if matches!(
        crate::place::standing(&config.state.dir).map_err(|_| invalid())?,
        crate::place::Standing::Moved(_) | crate::place::Standing::Here
    ) {
        return Err(BrokerError::Config(
            "recover only into a stopped backup copy".into(),
        ));
    }
    let file = config.journal.witnessing.as_ref().ok_or_else(|| {
        BrokerError::Config(
            "restore requires independently retained journal heads and witness policy".into(),
        )
    })?;
    let pins = crate::launch::witnessing(&config.state_path(file))?;
    let expected = read_heads(&pins.retained_heads)?;
    let keys = own_keys(&config.state.dir)?;
    if pins.policy != expected.policy
        || pins.origin != expected.origin
        || !keys.is_own_log(&expected.log_key)
        || streams(&expected).next().is_none()
    {
        return Err(invalid());
    }
    expected.check_extension(None, SystemClock.now())?;
    let check_log = |source: &str, heads: &WitnessedHeads| {
        if heads.origin != expected.origin {
            return Err(BrokerError::Config(format!(
                "{source} offers a different journal log from this backup. Stay offline and use a backup and independent heads for that log, or find a compatible copy covering all verified positions"
            )));
        }
        Ok(())
    };
    let (mut peer, heads) = match source {
        Source::Partner(name) => {
            let (link, heads, coverage) = tokio::time::timeout(
                Duration::from_secs(60),
                crate::federation::Fetch::connect(config, name, &keys),
            )
            .await
            .map_err(|_| invalid())??;
            check_log(name, &heads)?;
            if !coverage.caught_up || coverage.complete != Some(totals(&heads)?) {
                let [a, e] = totals(&heads)?;
                return Err(BrokerError::Config(format!(
                    "{name} reports {coverage}. Latest heads authority={a} evidence={e}. Stay offline and preserve both checkpoints"
                )));
            }
            (Transfer::Link(Box::new(link)), heads)
        }
        Source::File(path) => {
            let mut input = std::fs::File::open(path).map_err(|_| invalid())?;
            let latest: WitnessedHeads = decode(&record(&mut input, MAX_HEADS)?)?;
            let heads: WitnessedHeads = decode(&record(&mut input, MAX_HEADS)?)?;
            check_log("The exported file", &latest)?;
            keys.check_own_heads(&latest, &heads, SystemClock.now())?;
            if !same_positions(&heads, &latest) {
                return Err(BrokerError::Config("the exported prefix is behind the partner's latest witnessed positions. Preserve this file and obtain the remaining entries".into()));
            }
            (Transfer::File(input), heads)
        }
    };
    let positions: std::collections::BTreeMap<_, _> = streams(&heads)
        .map(|(kind, h)| ((kind, h.scope), h))
        .collect();
    for (kind, end) in streams(&expected) {
        let claimed = positions.get(&(kind, end.scope)).map_or(0, |h| h.position);
        if claimed < end.position {
            return Err(BrokerError::MirrorGap {
                kind: if kind { "evidence" } else { "authority" },
                scope: end.scope,
                position: claimed + 1,
                end: end.position,
            });
        }
    }
    keys.check_own_heads(&heads, &expected, SystemClock.now())?;
    // A larger position alone proves no extension. Check each old anchor
    // against the decrypted entry at exactly that position in the returned chain.
    let mut anchors = std::collections::BTreeMap::new();
    let mut include = |snapshot: &WitnessedHeads, partner: Option<&str>| -> BrokerResult<()> {
        for (kind, head) in streams(snapshot) {
            // There may have been several grants at one position. Even the
            // earliest must cover its entry, and the next entry must cover all.
            let (hash, first, last, _) =
                anchors.entry((kind, head.scope, head.position)).or_insert((
                    head.hash,
                    head.generation,
                    head.generation,
                    partner.map(str::to_owned),
                ));
            if *hash != head.hash {
                return Err(invalid());
            }
            *first = (*first).min(head.generation);
            *last = (*last).max(head.generation);
        }
        Ok(())
    };
    include(&expected, None)?;
    let pending = config.state.dir.join(PENDING);
    if pending.try_exists().map_err(|_| invalid())? {
        let interrupted = read_heads(&pending)?;
        interrupted.check_extension(None, SystemClock.now())?;
        keys.check_own_heads(&heads, &interrupted, SystemClock.now())?;
        include(&interrupted, None)?;
    }
    let dir = tempfile::tempdir_in(&config.state.dir).map_err(|_| invalid())?;
    let staging = database(&dir.path().join("download"))?;
    staging.execute_batch("BEGIN").map_err(storage)?;
    // Never leave an open copy stream idle while another partner answers.
    // Stage privately, then check every anchored position before opening the destinations.
    let heads = Arc::new(heads);
    let compare = async {
        // Offline recovery has no running broker pool. Compare one partner
        // at a time while the download keeps draining the selected stream.
        let one = std::num::NonZeroUsize::MIN;
        let compute = rtk_crypto::ComputePool::new(one, one)?;
        let mut unchecked = Vec::new();
        for pin in config.federation.iter().flat_map(|f| &f.peers) {
            if matches!(source, Source::Partner(name) if name==pin.name) {
                continue;
            }
            let Ok(Ok((_, mut other, coverage))) = tokio::time::timeout(
                Duration::from_secs(15),
                crate::federation::Fetch::connect(config, &pin.name, &keys),
            )
            .await
            else {
                unchecked.push(pin.name.clone());
                continue;
            };
            // The signed journal positions remain evidence across log renames, even
            // when this backup predates the succession. Verify each independently
            // against our pins, off the task that drains the selected copy.
            let selected = heads.clone();
            let (other, partial) = compute
                .submit(move || {
                    let now = SystemClock.now();
                    let mut partial = false;
                    for (kind, list) in [
                        (rtk_kt::JournalKind::Authority, &mut other.authority),
                        (rtk_kt::JournalKind::Evidence, &mut other.evidence),
                    ] {
                        list.retain(|head| {
                            let valid = rtk_kt::check_journal_mirror(
                                kind,
                                head,
                                &head.journal_head,
                                &selected.policy,
                                &head.checkpoint.head().origin,
                                &selected.log_key,
                                now,
                            )
                            .is_ok();
                            partial |= !valid;
                            valid
                        });
                    }
                    if streams(&other).next().is_some() {
                        boundary("comparing")?;
                    }
                    Ok::<_, BrokerError>((other, partial))
                })?
                .await??;
            if partial || streams(&other).next().is_none() {
                unchecked.push(pin.name.clone());
            }
            if let Some((kind, h)) = streams(&other).find(|(kind, h)| {
                positions.get(&(*kind, h.scope)).is_none_or(|end| {
                    end.position < h.position
                        || (end.position == h.position
                            && end.hash == h.hash
                            && end.generation < h.generation)
                })
            }) {
                return Err(BrokerError::Config(format!(
                    "{} is ahead at {} {:?} position {} generation {}. It reports {coverage}. Preserve all copies and stay offline until one covers every verified position and generation",
                    pin.name,
                    if kind { "evidence" } else { "authority" },
                    h.scope,
                    h.position,
                    h.generation.0
                )));
            }
            let contradicts = |_| {
                BrokerError::Config(format!(
                    "{} has verified heads that contradict the selected copy. Preserve both copies and stay offline",
                    pin.name
                ))
            };
            if streams(&other).any(|(kind, h)| {
                positions
                    .get(&(kind, h.scope))
                    .is_some_and(|end| end.generation < h.generation)
            }) {
                return Err(contradicts(invalid()));
            }
            include(&other, Some(&pin.name)).map_err(contradicts)?;
        }
        Ok::<_, BrokerError>(unchecked)
    };
    let download = async {
        if let Transfer::Link(link) = &mut peer {
            link.ready().await?;
        }

        let mut counts = [0u64; 2];
        for (kind, end) in streams(&heads) {
            let mut before = JournalHead::genesis(end.scope);
            let stream = encode(&(kind, end.scope))?;
            for position in 1..=end.position {
                let gap = || BrokerError::MirrorGap {
                    kind: if kind { "evidence" } else { "authority" },
                    scope: end.scope,
                    position,
                    end: end.position,
                };
                let bytes = match &mut peer {
                    Transfer::Link(link) => {
                        let missing = || {
                            BrokerError::Config(format!(
                                "partner transfer stopped at position {position} of {} in {:?}. The entry may be missing or the connection interrupted",
                                end.position, end.scope
                            ))
                        };
                        tokio::time::timeout(Duration::from_secs(60), link.parts(false))
                            .await
                            .map_err(|_| missing())?
                            .map_err(|_| missing())?
                    }
                    Transfer::File(input) => record(input, MAX_SEALED).map_err(|_| gap())?,
                };
                before = opened(&keys, kind, before, end, &bytes)
                    .map_err(|_| gap())?
                    .0
                    .head();
                staging
                    .execute(
                        "INSERT INTO entries VALUES(?,?,?)",
                        params![stream, column(position)?, bytes],
                    )
                    .map_err(storage)?;
                counts[usize::from(kind)] += 1;
            }
            if before.hash != end.hash {
                return Err(invalid());
            }
        }
        if let Transfer::File(input) = &mut peer {
            use std::io::Read;
            if input.read(&mut [0]).map_err(|_| invalid())? != 0 {
                return Err(invalid());
            }
        }
        Ok::<_, BrokerError>(counts)
    };
    let (compared, downloaded) = tokio::join!(compare, download);
    let unchecked = compared?;
    let counts = downloaded?;
    for ((kind, scope, position), (hash, first, last, partner)) in anchors {
        let at = |position| -> BrokerResult<JournalHead> {
            if position == 0 {
                return Ok(JournalHead::genesis(scope));
            }
            let item = kept(&lookup(&staging, kind, scope, position)?)?.entry;
            Ok(item.verify(&keys.own_signer(&item)?)?.head)
        };
        let actual = at(position)?;
        let end = positions.get(&(kind, scope)).ok_or_else(invalid)?;
        if actual.hash != hash
            || actual.generation > first
            || position < end.position && at(position + 1)?.generation < last
        {
            if let Some(name) = partner {
                return Err(BrokerError::Config(format!(
                    "{name} contradicts the returned chain at {scope:?} position {position}. Preserve both copies and stay offline"
                )));
            }
            return Err(invalid());
        }
    }
    staging.execute_batch("COMMIT").map_err(storage)?;
    drop(peer);
    if crate::place::standing(&config.state.dir).map_err(|_| invalid())?
        == crate::place::Standing::Unclaimed
    {
        crate::place::declare_copy(&config.state.dir).map_err(|_| invalid())?;
    }
    let now = SystemClock.now().as_millis() / 1000;
    let signed = expected
        .authority
        .iter()
        .chain(&expected.evidence)
        .filter_map(|item| {
            let note = &item.checkpoint;
            note.signatures()
                .iter()
                .filter_map(|line| rtk_kt::Cosignature::from_note_signature(line).ok())
                .filter(|sig| {
                    expected
                        .policy
                        .witnesses
                        .iter()
                        .any(|w| sig.verify(note.text(), &w.public_key))
                })
                .map(|sig| sig.timestamp)
                .min()
        })
        .min()
        .ok_or_else(invalid)?;
    let additional = streams(&expected).fold(counts.iter().sum::<u64>(), |n, (_, head)| {
        n.saturating_sub(head.position)
    });
    let mut report = format!(
        "Independent heads were {} seconds old at recovery (oldest witness time). The partner supplied {additional} additional entries. Nobody can vouch for activity after the returned heads. Never start a newer database on an older journal image. After journal loss make a new verified copy into empty stores.",
        now.saturating_sub(signed)
    );
    if !unchecked.is_empty() {
        report.push_str(&format!(
            " {} could not be compared. Preserve any later evidence.",
            unchecked.join(", ")
        ));
    }
    crate::witnessing::persist(&config.state.dir.join(RETURN_REPORT), report.as_bytes())?;
    boundary("prepared")?;
    let source = Reader(staging);
    match config.journal.targets()? {
        JournalTargets::ObjectStore(store) => {
            let [a, e] =
                crate::object_store::journals(config, store, true, Arc::new(SystemClock)).await?;
            restore(&keys, &heads, source, [a?, e?], &pending).await?;
        }
        JournalTargets::Separate {
            authority: JournalTarget::Sqlite { path: a },
            evidence: JournalTarget::Sqlite { path: e },
        } => {
            let [a, e] = crate::launch::sqlite_journals(config, a, e, None, &mut None).await?;
            restore(&keys, &heads, source, [a?, e?], &pending).await?;
        }
        #[cfg(feature = "postgres")]
        JournalTargets::Separate {
            authority: a @ JournalTarget::Postgres { .. },
            evidence: e @ JournalTarget::Postgres { .. },
        } => {
            let crate::config::StoreConfig::Postgres {
                conninfo,
                ca,
                client,
                ..
            } = &config.store
            else {
                return Err(invalid());
            };
            let pool =
                crate::pg::open(&config.state.dir, conninfo, ca, client.as_ref(), 16).await?;
            let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pool).await?;
            let [a, e] = crate::launch::pg_journals(config, [a, e], &primary).await?;
            restore(&keys, &heads, source, [a?, e?], &pending).await?;
        }
        _ => return Err(BrokerError::refused(Outcome::CapabilityAbsent)),
    }
    boundary("filled")?;
    Ok(counts)
}

async fn restore<J: rtk_store::JournalStore>(
    keys: &BrokerKeys,
    heads: &WitnessedHeads,
    mut source: Reader,
    journals: [J; 2],
    note: &Path,
) -> BrokerResult<()> {
    use rtk_store::{Recovery, RecoveryId, StoreError};
    let evidence = &journals[1];
    let target = crate::partner_return::target(heads)?;
    let existing = evidence.recovery().await?;
    if let Some(record) = &existing
        && record.target != target
    {
        return Err(BrokerError::Config("these stores already have a return. Retry with the same target or make a new verified copy into empty stores. If already filled, retry plain resume".into()));
    }
    let holder = keys.broker_id();
    let advanced = || {
        BrokerError::Config("the store has advanced. If an earlier resume filled the journals, retry plain resume without --from-peer or --from-mirror. After journal loss make a new verified copy into empty stores, never use an older image with a newer database".into())
    };
    // Validate *all* destinations before publishing a copying record. A fence may
    // be ahead of its last entry, but cannot change the next signed generation.
    for (kind, db) in journals.iter().enumerate() {
        let kind = kind == 1;
        let ends: std::collections::BTreeMap<_, _> = streams(heads)
            .filter(|(k, _)| *k == kind)
            .map(|(_, h)| (h.scope, h))
            .collect();
        for scope in db.scopes().await? {
            if !ends.contains_key(&scope) {
                return Err(advanced());
            }
        }
        for end in ends.values() {
            let current = db.head(end.scope).await?;
            if current.position > end.position || current.generation > end.generation {
                return Err(advanced());
            }
            if current.position > 0 {
                let item = kept(&source.read(kind, end.scope, current.position)?)?.entry;
                let expected = item.verify(&keys.own_signer(&item)?)?.head;
                if current.hash != expected.hash || current.generation < expected.generation {
                    return Err(advanced());
                }
            }
            if !rtk_store::inspect_journal(db, end.scope, 0, Some(current))
                .await
                .complete()
            {
                return Err(invalid());
            }
            if current.position < end.position {
                let next = kept(&source.read(kind, end.scope, current.position + 1)?)?.entry;
                let generation = next.verify(&keys.own_signer(&next)?)?.head.generation;
                if current.generation > generation {
                    return Err(advanced());
                }
                if current.generation == generation
                    && db.holder(end.scope).await?.is_some_and(|id| id != holder)
                {
                    return Err(holder_conflict());
                }
            }
        }
    }
    let mut record = if let Some(record) = existing {
        record
    } else {
        let mut id = [0; 16];
        rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, &mut id);
        let proposed = Recovery {
            id: RecoveryId(id),
            target,
            whole: false,
        };
        match evidence.save_recovery(&proposed).await {
            Ok(()) => proposed,
            Err(StoreError::Fenced) => evidence
                .recovery()
                .await?
                .filter(|r| r.target == proposed.target)
                .ok_or_else(crate::partner_return::unfinished)?,
            Err(error) => return Err(error.into()),
        }
    };
    crate::witnessing::persist(note, &encode(heads)?)?;
    if !record.whole {
        boundary("fenced")?;
        // Copy evidence first. Even a genuine earlier note cannot release the
        // broker while an authority removal is still outstanding.
        for kind in [true, false] {
            for stream in streams(heads).filter(|(k, _)| *k == kind) {
                fill(
                    &mut source,
                    &journals[usize::from(kind)],
                    stream,
                    (keys, holder),
                )
                .await?;
            }
        }
        boundary("fill_fence")?;
    }
    for (kind, end) in streams(heads) {
        let health =
            rtk_store::inspect_journal(&journals[usize::from(kind)], end.scope, 0, Some(end)).await;
        if !health.complete() || health.head() != Some(end) {
            return Err(invalid());
        }
    }
    if !record.whole {
        record.whole = true;
        match evidence.save_recovery(&record).await {
            Ok(()) => {}
            Err(StoreError::Fenced) if evidence.recovery().await?.as_ref() == Some(&record) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn holder_conflict() -> BrokerError {
    BrokerError::Config("another machine holds the generation needed by the next entry. Resume on the machine that began the import or make a new verified copy into empty stores".into())
}

/// Extend one scope of `db` as `holder` with the verified entries of `source` through `end`. The
/// destination never substitutes a new generation for a signed one.
async fn fill<J: rtk_store::JournalStore>(
    source: &mut Reader,
    db: &J,
    (kind, end): (bool, JournalHead),
    (keys, holder): (&BrokerKeys, rtk_proto::BrokerId),
) -> BrokerResult<()> {
    let mut current = db.head(end.scope).await?;
    while current.position < end.position {
        let next = current.position + 1;
        let (entry, proof) = opened(
            keys,
            kind,
            current,
            end,
            &source.read(kind, end.scope, next)?,
        )?;
        let lease = rtk_store::SequencerLease::new(entry.generation(), holder);
        if current.generation != lease.generation || current.position == 0 {
            db.advance_generation(end.scope, lease.generation, holder)
                .await?;
            boundary("generation")?;
        }
        if let Some(proof) = proof
            && let Some(name) = crate::compact::name_of(&entry)
        {
            if name.digest != rtk_crypto::sha256(&proof) {
                return Err(invalid());
            }
            db.put_beside(end.scope, name, proof).await?;
        }
        let result = db
            .append_cas(
                end.scope,
                next,
                lease,
                current.hash,
                entry.dedup_key(),
                entry.body().to_vec(),
            )
            .await?;
        current = match result {
            rtk_store::AppendOutcome::Committed(head) => head,
            rtk_store::AppendOutcome::Deduplicated(prior) => prior.head(),
        };
        boundary(if kind { "evidence" } else { "authority" })?;
        if current != entry.head() {
            return Err(invalid());
        }
    }
    if current.generation < end.generation
        || end.position == 0 && db.holder(end.scope).await?.is_none()
    {
        db.advance_generation(end.scope, end.generation, holder)
            .await?;
    }
    if db.head(end.scope).await? != end {
        return Err(invalid());
    }
    Ok(())
}

/// One authenticated log change after a verified restore (§19). Journal chains do not reset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Succession {
    pub from: String,
    pub to: String,
    pub log_key: rtk_kt::TransparencyPublicKey,
}
impl Statement for Succession {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.broker.journal-succession/1", KeyClass::Broker)
    }
}
const STEPS: &str = "journal-successions.rce";
pub(crate) const MAX_HEADS: usize = 32 * 1024 * 1024;
pub(crate) fn steps(state: &Path) -> BrokerResult<Vec<Signed<Succession>>> {
    let path = state.join(STEPS);
    if !path.try_exists().map_err(|_| invalid())? {
        return Ok(Vec::new());
    }
    decode(&crate::launch::read(&path)?)
}
/// Record a standalone broker's change of journal origin after a successful restore.
pub async fn continue_log(config: &crate::BrokerConfig, to: &str) -> BrokerResult<()> {
    let state = &config.state.dir;
    let _held = crate::launch::hold(state).await?;
    config.check_journals()?;
    if crate::place::standing(state).map_err(|_| invalid())? != crate::place::Standing::Here {
        return Err(BrokerError::Config(
            "restore successfully first, then stop the broker".into(),
        ));
    }
    let file = config.journal.witnessing.as_ref().ok_or_else(invalid)?;
    let old = crate::launch::witnessing(&config.state_path(file))?;
    rtk_kt::LogHead::empty(to)?;
    if old.origin == to {
        return Err(invalid());
    }
    record_succession(state, &old.origin, to)
}

/// Called under the stopped server's restore lock only after the ordinary restore
/// checks succeed. Persist before switching origins, so a retry after a crash is safe.
pub fn record_succession(state: &Path, from: &str, to: &str) -> BrokerResult<()> {
    let keys = own_keys(state)?;
    let mut history = steps(state)?;
    let step = Signed::sign(
        Succession {
            from: from.to_owned(),
            to: to.to_owned(),
            log_key: keys.transparency_key(),
        },
        keys.signing(),
    )?;
    if history.last() == Some(&step) {
        return Ok(());
    }
    if history
        .last()
        .is_some_and(|prior| prior.statement.to != from)
    {
        return Err(invalid());
    }
    history.push(step);
    crate::witnessing::persist(&state.join(STEPS), &encode(&history)?)
}

/// One change of the witnesses, or of the log they sign, as this server's operator made it (§7.6,
/// §19). It is kept beside the heads and outside every backup, so that a backup from before it can
/// follow to the heads that are signed today.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WitnessChange {
    /// The log before. None before the first witnesses.
    pub from: Option<String>,
    pub to: crate::witnessing::JournalWitnessing,
    /// The connection file from then on, which names the same witnesses to members.
    pub connection: String,
}
impl Statement for WitnessChange {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.broker.witness-change/1", KeyClass::Broker)
    }
}
/// The file of these changes, beside the heads.
pub const CHANGES: &str = "witness-changes.rce";

pub(crate) fn own_keys(state: &Path) -> BrokerResult<BrokerKeys> {
    BrokerKeys::load(state, crate::KT_KEY_NAME).map_err(|_| invalid())
}

fn changes(beside: &Path) -> BrokerResult<Vec<Signed<WitnessChange>>> {
    let path = beside.join(CHANGES);
    if !path.try_exists().map_err(|_| invalid())? {
        return Ok(Vec::new());
    }
    decode(&crate::launch::read(&path)?)
}

/// Sign `change` with the key of the server in `state` and keep it in `beside`. Call it before the
/// change takes effect: one that never did leads nowhere, because no heads were signed for it.
pub fn record_change(state: &Path, beside: &Path, change: WitnessChange) -> BrokerResult<()> {
    let mut history = changes(beside)?;
    if let Some(last) = history.last()
        && encode(&last.statement)? == encode(&change)?
    {
        return Ok(());
    }
    history.push(Signed::sign(change, own_keys(state)?.signing())?);
    crate::witnessing::persist(&beside.join(CHANGES), &encode(&history)?)
}

/// The last change that leads from the log `origin` to one whose heads lie in `beside`. Each was
/// signed by the server in `state` itself, so whoever keeps the heads cannot name other witnesses.
pub fn followed(
    state: &Path,
    beside: &Path,
    origin: Option<&str>,
) -> BrokerResult<Option<WitnessChange>> {
    let history = changes(beside)?;
    if history.is_empty() {
        return Ok(None);
    }
    let key = own_keys(state)?.verifying_key();
    let mut at = origin.map(str::to_owned);
    let mut found = None;
    let mut rest = history.as_slice();
    // The last one of several from the same log: the others were given up before they began.
    while let Some(next) = rest.iter().rposition(|step| step.statement.from == at) {
        let change = rest[next].verify(&key)?;
        let heads = change.to.retained_heads.file_name().unwrap_or_default();
        if beside.join(heads).try_exists().map_err(|_| invalid())? {
            found = Some(change.clone());
        }
        at = Some(change.to.origin.clone());
        rest = &rest[next + 1..];
    }
    note!(
        Info,
        Step::Broker,
        "followed the signed changes of the witnesses",
        changes = history.len(),
        followed = found.is_some()
    );
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::federation::PeerMessage;

    /// §8.6. The proof of a deletion lies at the partner until the owner's members agreed.
    #[test]
    fn a_partner_drops_the_proofs_that_the_owner_reduced() {
        use rtk_proto::{AuthorityEvent, CompactTombstone, Compaction};
        let owner = BrokerKeys::from_seed(&[23; 32], crate::KT_KEY_NAME).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let space = rtk_types::SpaceId::from_bytes([5; 16]);
        let scope = Scope::Space(space);
        let start = JournalHead::genesis(scope);
        let after = |before: &JournalHead, key: u8, body: Vec<u8>| {
            let key = rtk_proto::DedupKey([key; 32]);
            JournalEntry::after(before, rtk_types::Generation(1), key, body).unwrap()
        };
        let burn = after(&start, 1, b"a burn, as the journal keeps it".to_vec());
        let compaction = Compaction {
            space,
            through: rtk_types::Seq(9),
            chain_heads: Vec::new(),
            records: vec![CompactTombstone {
                seq: rtk_types::Seq(3),
                link: rtk_proto::ChainLink([4; 32]),
            }],
        };
        let event = AuthorityEvent::TombstonesCompacted {
            compaction: Box::new(compaction),
            signers: Vec::new(),
        };
        let data = crate::journal::AuthorityData {
            reduced: Some(vec![burn.position()]),
            ..Default::default()
        };
        let agreed = after(
            &burn.head(),
            2,
            crate::journal::authority_body(&event, data).unwrap(),
        );
        // One more is still to come, so the copy is not complete and needs no signed heads.
        let end = after(&agreed.head(), 3, Vec::new()).head();
        let mut replica = Replica::new(directory.path(), owner.verifying_key(), Known::default());
        replica.pending.push_back((false, start, end));

        let proof = b"who asked for the deletion, and the header".to_vec();
        let sealed = seal(&owner, false, &burn, Some(proof.clone())).unwrap();
        assert!(!sealed.windows(proof.len()).any(|at| at == proof));
        let framed = |bytes: &[u8]| {
            let mut framed = Vec::new();
            rtk_codec::write_bytes(&mut framed, bytes);
            framed
        };
        let held = |replica: &Replica| {
            let db = database(&replica.file).unwrap();
            let bytes = lookup(&db, false, scope, burn.position()).unwrap();
            opened(&owner, false, start, end, &bytes).unwrap()
        };
        replica.keep(&framed(&sealed)).unwrap();
        assert_eq!(held(&replica), (burn.clone(), Some(proof)));

        let sealed = seal(&owner, false, &agreed, None).unwrap();
        replica.keep(&framed(&sealed)).unwrap();
        assert_eq!(held(&replica), (burn.clone(), None));
    }

    /// The copy goes on in the same file, and what the owner sealed before its change stays valid.
    #[test]
    fn a_copy_goes_on_after_its_owner_changed_its_keys() {
        let (home, directory) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let load = || BrokerKeys::load_or_create(home.path(), crate::KT_KEY_NAME).unwrap();
        let before = load();
        let start = JournalHead::genesis(Scope::Deployment);
        let after = |head: &JournalHead, key: u8| {
            let key = rtk_proto::DedupKey([key; 32]);
            JournalEntry::after(head, rtk_types::Generation(1), key, vec![key.0[0]]).unwrap()
        };
        let one = after(&start, 1);
        let two = after(&one.head(), 2);
        // One more is still to come, so the copy is not complete and needs no signed heads.
        let end = after(&two.head(), 3).head();
        let framed = |keys: &BrokerKeys, entry: &JournalEntry| {
            let mut framed = Vec::new();
            rtk_codec::write_bytes(&mut framed, &seal(keys, true, entry, None).unwrap());
            framed
        };
        let pinned = before.verifying_key();
        let mut replica = Replica::new(directory.path(), pinned, Known::default());
        replica.pending.push_back((true, start, end));
        replica.keep(&framed(&before, &one)).unwrap();

        let cut = crate::cut::Cut::new(pinned, Vec::new());
        let at = Timestamp::from_millis(1000);
        let step = before.rotate(home.path(), None, None, &cut, at).unwrap();
        let changed = load();
        let file = home.path().join("server-keys.rce");
        std::fs::write(&file, encode(&step).unwrap()).unwrap();
        crate::partner_keys::install(directory.path(), [file]).unwrap();
        let known = Known::read(directory.path()).unwrap();
        // Also where the operator wrote the new key into the entry meanwhile.
        for key in [pinned, changed.verifying_key()] {
            let next = Replica::new(directory.path(), key, known.clone());
            assert_eq!(next.file, replica.file);
        }
        let mut next = Replica::new(directory.path(), pinned, known.clone());
        next.pending.push_back((true, one.head(), end));
        next.keep(&framed(&changed, &two)).unwrap();
        let db = database(&next.file).unwrap();
        for (head, entry) in [(start, &one), (one.head(), &two)] {
            let kept = lookup(&db, true, Scope::Deployment, entry.position()).unwrap();
            assert_eq!(opened(&changed, true, head, end, &kept).unwrap().0, *entry);
        }
        assert!(known.log_leads(&before.transparency_key(), &changed.transparency_key()));
        assert!(!known.log_leads(&changed.transparency_key(), &before.transparency_key()));
    }

    #[test]
    fn sealed_entry_exposes_only_the_link_and_opens_only_for_the_origin() {
        let owner = BrokerKeys::from_seed(&[21; 32], crate::KT_KEY_NAME).unwrap();
        let partner = BrokerKeys::from_seed(&[22; 32], crate::KT_KEY_NAME).unwrap();
        let start = JournalHead::genesis(Scope::Deployment);
        let body = b"private execution record kept by the originating organization";
        let entry = JournalEntry::after(
            &start,
            rtk_types::Generation(2),
            rtk_proto::DedupKey([78; 32]),
            body.to_vec(),
        )
        .unwrap();
        let bytes = seal(&owner, true, &entry, None).unwrap();
        assert!(!bytes.windows(body.len()).any(|w| w == body));
        let link = follows(&[owner.verifying_key()], true, start, entry.head(), &bytes).unwrap();
        let aad = encode(&(true, link.head, link.previous)).unwrap();
        assert!(
            partner
                .mirror
                .open(&AeadNonce(link.nonce), &aad, &link.ciphertext)
                .is_err()
        );
        assert!(follows(&[owner.verifying_key()], false, start, entry.head(), &bytes).is_err());
        assert_eq!(
            opened(&owner, true, start, entry.head(), &bytes).unwrap(),
            (entry, None)
        );
    }

    #[test]
    fn many_scope_checkpoint_crosses_the_link_in_bounded_parts() {
        let heads: Vec<_> = (0u128..200_000)
            .map(|n| {
                JournalHead::genesis(Scope::Space(rtk_types::SpaceId::from_bytes(
                    n.to_le_bytes(),
                )))
            })
            .collect();
        let bytes = encode(&heads).unwrap();
        assert!(bytes.len() > 8 << 20);
        let mut receiver = Parts::default();
        let mut complete = None;
        for frame in fragments(&bytes, true) {
            let encoded = frame.encode().unwrap();
            assert!(encoded.len() < PART + 64);
            let PeerMessage::JournalPart {
                checkpoint: true,
                first,
                last,
                bytes,
            } = PeerMessage::decode(&encoded).unwrap()
            else {
                panic!("checkpoint fragment")
            };
            assert!(complete.is_none());
            complete = receiver.add(first, last, bytes, true).unwrap();
        }
        assert_eq!(
            decode::<Vec<JournalHead>>(&complete.unwrap()).unwrap(),
            heads
        );
    }
}
