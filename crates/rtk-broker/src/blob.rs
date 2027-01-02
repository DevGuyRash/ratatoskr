//! Ciphertext storage and sealed use enforcement (§§6.3, 7.9, 8.3, 19).
//! The immutable instance is the space and ciphertext digest. A first
//! write fixes its purpose. Acceptance replaces draft authority and only
//! a message-scoped read can fetch an accepted file. A burn takes its
//! ciphertext and therefore its authority in the journal apply transaction.
//! The sweep drops spent associations and retires before unlinking.

mod inventory;
pub mod succession;

use rtk_env::log::{Step, note};
use rtk_types::HasOutcome;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

use crate::wire::{decode, encode, state_key};
use rtk_proto::FrameBody;
use rtk_retention::policy::AttachmentFloors;
use rtk_store::{ApplyTxn, PrimaryStore, SequencedTxn, StateTable};
use rtk_types::{DeviceId, Outcome, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::{BrokerError, BrokerResult};
use crate::wire::ops;

/// Signed operator disclosure and endpoint limits for this build (§3.8).
pub const FILE_DISCLOSURE: &str = "The space sequencer sees ordered file uses and deadlines even on rejected sends. Relays and couriers see file presence. Storage and transfer operators see ciphertext references, sizes and timing. The server keeps no separate transfer log. Drafts last up to 14 days and member cards up to the airlock window (at least 14 days) plus 16 days from first byte. Instructions travel up to 7 days from sealing. Keys rotate every 21 days, expire 28 days from the start of their slot and retire 7 days later. Live associations can last indefinitely without a ceiling. An hourly sweep forgets ended associations and removes released chunks within 24 hours while storage and authority are available. Outages can delay removal. The server warns on overdue removal. Successors and recovery operators with readable backups can recover associations.";

/// A blob's name: the SHA-256 of its ciphertext chunks, in order.
pub type BlobName = [u8; 32];

/// A snapshot can serve a new admission only while the whole exchange
/// and its Welcome delivery window fit, even for a long airlock (§4.3).
pub fn card_window(airlock: rtk_types::DurationMs) -> rtk_types::DurationMs {
    airlock
        .max(rtk_types::defaults::AIRLOCK_WINDOW)
        .saturating_add(crate::wire::WELCOME_KEPT)
}

/// Fixed at the first byte, including on incomplete packages (§7.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardPackage {
    pub devices: std::collections::BTreeSet<DeviceId>,
    pub until: Timestamp,
}

/// Store one ciphertext chunk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobPut {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cards: Option<CardPackage>,
    /// The space.
    pub space: SpaceId,
    /// The blob.
    pub blob: BlobName,
    /// The chunk's index.
    pub index: u32,
    /// The ciphertext chunk.
    #[serde(with = "serde_bytes")]
    pub chunk: Vec<u8>,
}

/// Seal a blob: every chunk `0..chunks` is stored and they hash to the blob's name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobSeal {
    /// The space.
    pub space: SpaceId,
    /// The blob.
    pub blob: BlobName,
    /// How many chunks it has.
    pub chunks: u32,
}

/// Read one chunk of a sealed blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobGet {
    /// The space.
    pub space: SpaceId,
    /// The blob.
    pub blob: BlobName,
    /// The chunk's index.
    pub index: u32,
}

/// One chunk of a sealed blob.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobChunk {
    /// The blob.
    pub blob: BlobName,
    /// The chunk's index.
    pub index: u32,
    /// How many chunks the blob has.
    pub chunks: u32,
    /// The ciphertext chunk.
    #[serde(with = "serde_bytes")]
    pub chunk: Vec<u8>,
}

/// Delete a blob (its owner, or a member holding `burn`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobDelete {
    /// The space.
    pub space: SpaceId,
    /// The blob.
    pub blob: BlobName,
}

macro_rules! frame_body {
    ($ty:ty, $op:expr) => {
        impl FrameBody for $ty {
            const CAP: &'static str = rtk_proto::caps::SIGNATURE_BINDING;
            const OP: &'static str = $op;
        }
    };
}

frame_body!(BlobPut, ops::BLOB_PUT);
frame_body!(BlobSeal, ops::BLOB_SEAL);
frame_body!(BlobGet, ops::BLOB_GET);
frame_body!(BlobChunk, ops::BLOB_CHUNK);
frame_body!(BlobDelete, ops::BLOB_DELETE);

/// Chunk files under a directory.
pub(crate) struct BlobStore {
    pub(crate) dir: PathBuf,
    key: Arc<rtk_crypto::AeadKey>,
    broker: rtk_proto::BrokerId,
    deadlines: Mutex<HashMap<SpaceId, Weak<tokio::sync::Mutex<()>>>>,
    /// Until when each space keeps what a restore withheld, as last reported.
    withheld: Mutex<HashMap<SpaceId, Timestamp>>,
}

const CARDS: &str = "cards";
const UPLOADED: &str = "uploaded";
const DRAFT: rtk_types::DurationMs = rtk_types::DurationMs::from_days(14);
const OWNER: &str = "owner";
const SEALED: &str = "sealed";
const UNTIL: &str = "until";

// Older uploads have only the device ID. New ones also identify the
// particular creation, even for a same-device retry in the same clock tick.
fn owner_id(bytes: &[u8]) -> Option<DeviceId> {
    match bytes.len() {
        16 | 32 => Some(DeviceId::from_bytes(bytes[..16].try_into().ok()?)),
        _ => None,
    }
}

fn hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

fn io(error: std::io::Error) -> BrokerError {
    note!(
        Error,
        Step::Storage,
        "a file operation in the blob storage failed",
        os_error = error.raw_os_error().unwrap_or_default(),
        development_detail = rtk_env::log::causes(&error)
    );
    BrokerError::Failed("blob storage")
}

/// Write `bytes` to `path` through a temporary file and a rename.
async fn write_atomic(path: &Path, bytes: &[u8]) -> BrokerResult<()> {
    let temporary = path.with_extension("partial");
    crate::publish_bytes(&temporary, path, bytes)
        .await
        .map_err(io)
}

async fn read_optional(path: &Path) -> BrokerResult<Option<Vec<u8>>> {
    match tokio::fs::read(path).await {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io(error)),
    }
}

/// The encrypted primary register is the only recoverable use map.
#[derive(Default, Serialize, Deserialize)]
pub struct Binding {
    uses: Vec<Use>,
    recovery: Option<(Timestamp, Timestamp)>,
    retired: Option<Timestamp>,
}

#[derive(Serialize, Deserialize)]
struct Use {
    message: Option<rtk_types::MessageRef>,
    accepted: Timestamp,
    class: rtk_types::RetentionClass,
    end: Option<Timestamp>,
}

impl Use {
    fn lifetime(&self, changes: &AttachmentFloors) -> (Timestamp, Timestamp) {
        changes.file_lifetime(self.accepted, self.class, self.end)
    }
}

impl Binding {
    /// Record an already admitted use of this immutable upload (§7.9).
    pub fn bind(
        &mut self,
        message: rtk_types::MessageRef,
        accepted: Timestamp,
        class: rtk_types::RetentionClass,
        end: Option<Timestamp>,
    ) {
        self.uses.push(Use {
            message: Some(message),
            accepted,
            class,
            end,
        });
    }

    /// Per-chunk use gate after authority, message visibility and view admission.
    pub fn readable(
        &self,
        message: rtk_types::MessageRef,
        changes: &AttachmentFloors,
        now: Timestamp,
    ) -> bool {
        self.uses
            .iter()
            .find(|u| u.message == Some(message))
            .is_some_and(|usage| {
                usage.end.is_none_or(|end| end > now) && usage.lifetime(changes).0 > now
            })
    }

    /// After settling the primary backup against replayed burns, preserve
    /// surviving bytes without inventing uses from the missing interval (§19).
    pub fn preserve(
        &mut self,
        changes: &AttachmentFloors,
        start: Timestamp,
        until: Timestamp,
    ) -> Timestamp {
        self.recovery = Some((start, until));
        self.lifetime(changes).1.max(until)
    }

    fn lifetime(&self, changes: &AttachmentFloors) -> (Timestamp, Timestamp) {
        let recovery = self
            .recovery
            .map_or_else(Timestamp::default, |(start, until)| {
                changes.recovery_end(start, until)
            });
        self.uses
            .iter()
            .map(|u| u.lifetime(changes))
            .fold((recovery, recovery), |(end, floor), (next, duty)| {
                (end.max(next), floor.max(duty))
            })
    }
}

impl BlobStore {
    fn protect(
        &self,
        space: SpaceId,
        blob: rtk_proto::DedupKey,
        binding: &Binding,
    ) -> BrokerResult<Vec<u8>> {
        let nonce = rtk_crypto::AeadNonce::random(&mut rtk_crypto::OsRng);
        let bytes = zeroize::Zeroizing::new(encode(binding)?);
        let sealed = self.key.seal(&nonce, &encode(&(space, blob))?, &bytes)?;
        encode(&(nonce.0, sealed))
    }

    fn binding(
        &self,
        space: SpaceId,
        blob: rtk_proto::DedupKey,
        bytes: &[u8],
    ) -> BrokerResult<Binding> {
        let (nonce, sealed): ([u8; 12], Vec<u8>) = decode(bytes)?;
        let bytes = self.key.open(
            &rtk_crypto::AeadNonce(nonce),
            &encode(&(space, blob))?,
            &sealed,
        )?;
        decode(&bytes)
    }
}

fn binding_key(blob: &BlobName) -> rtk_proto::DedupKey {
    state_key("blob-uses", blob)
}
// Inventory tracks expected directories, never the messages using them.
// A reader who knows a reference can recognize its hash. Combining both sets
// catches an absent directory and an unknown surviving upload alike.
// A replacement needs the register itself. An absent directory alone never
// shows that a file ended rightfully (§18.4).
pub(crate) type Inventory = std::collections::BTreeSet<[u8; 32]>;
pub(crate) fn inventory_key() -> rtk_proto::DedupKey {
    state_key("file-inventory", b"")
}
async fn listed(tx: &mut impl ApplyTxn, blob: &BlobName) -> BrokerResult<bool> {
    let id = binding_key(blob).0;
    Ok(inventory::applied(tx, Some(id)).await?.files.contains(&id))
}

impl BlobStore {
    async fn surviving(
        &self,
        space: SpaceId,
        expected: &Inventory,
    ) -> BrokerResult<std::collections::BTreeMap<[u8; 32], Option<BlobName>>> {
        let mut files = std::collections::BTreeMap::new();
        for &id in expected {
            files.insert(id, None);
        }
        let dir = self.dir.join(hex(space.as_bytes()));
        let mut listing = match tokio::fs::read_dir(dir).await {
            Ok(listing) => listing,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(files),
            Err(error) => return Err(io(error)),
        };
        while let Some(entry) = listing.next_entry().await.map_err(io)? {
            if entry.file_type().await.map_err(io)?.is_dir()
                && let Some(blob) = directory_id::<32>(&entry.path())
            {
                files.insert(binding_key(&blob).0, Some(blob));
                inventory::check_size(files.len())?;
            }
        }
        Ok(files)
    }
}

pub(crate) fn floors_key() -> rtk_proto::DedupKey {
    state_key("timed-blob-floors", b"")
}

/// When it ends ahead of the time every draft has, and whether it is a card package, whose end was
/// fixed at its first byte. A deletion that has begun wrote zero, which ends either kind for good.
async fn deadline(dir: &Path) -> BrokerResult<(Option<Timestamp>, bool)> {
    let until = read_optional(&dir.join(UNTIL))
        .await?
        .map(|bytes| {
            <[u8; 8]>::try_from(bytes)
                .map(|value| Timestamp::from_millis(u64::from_be_bytes(value)))
                .map_err(|_| BrokerError::Failed("invalid blob deadline"))
        })
        .transpose()?;
    Ok(match read_optional(&dir.join(CARDS)).await? {
        Some(cards) => {
            let fixed = decode::<CardPackage>(&cards)?.until;
            (Some(until.map_or(fixed, |at| at.min(fixed))), true)
        }
        None => (until, false),
    })
}

/// Whether a deletion of this directory has begun and may not have finished.
async fn deleting(dir: &Path) -> BrokerResult<bool> {
    Ok(deadline(dir).await?.0 == Some(Timestamp::UNIX_EPOCH))
}

// Until acceptance (including after rollback past the send), the upload
// time replaces the send time. Pass the timer through policy history so
// a later hold cannot revive an already ended draft (§8.3).
fn upload_lifetime(
    uploaded: Timestamp,
    changes: &AttachmentFloors,
    original: Option<Timestamp>,
    introduction: bool,
) -> BrokerResult<(Timestamp, Timestamp)> {
    Ok(if introduction {
        changes.introduction_lifetime(uploaded, original.ok_or_else(BrokerError::not_found)?)
    } else {
        let end = uploaded.saturating_add(DRAFT);
        changes.file_lifetime(
            uploaded,
            Default::default(),
            Some(original.unwrap_or(end).min(end)),
        )
    })
}

/// What the volume says about an upload. Its time never changes and its end only moves closer, so
/// this is read before taking any lock: a slow volume holds up nobody who uploads or sends.
pub(crate) struct Upload {
    start: Timestamp,
    end: Option<Timestamp>,
    introduction: bool,
}

async fn uploaded(dir: &Path) -> BrokerResult<Timestamp> {
    Ok(read_optional(&dir.join(UPLOADED))
        .await?
        .as_deref()
        .map(decode)
        .transpose()?
        .unwrap_or_default())
}

fn directory_id<const N: usize>(path: &Path) -> Option<[u8; N]> {
    data_encoding::HEXLOWER
        .decode(path.file_name()?.to_str()?.as_bytes())
        .ok()?
        .try_into()
        .ok()
}

/// The directories in `dir`, none if there is no `dir` yet.
async fn entries(dir: &Path) -> BrokerResult<Vec<PathBuf>> {
    let mut listing = match tokio::fs::read_dir(dir).await {
        Ok(listing) => listing,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(io(error)),
    };
    let mut entries = Vec::new();
    while let Some(entry) = listing.next_entry().await.map_err(io)? {
        if entry.file_type().await.map_err(io)?.is_dir() {
            entries.push(entry.path());
        }
    }
    Ok(entries)
}

/// How often blobs that have ended are looked for. None is served meanwhile.
const SWEEP: std::time::Duration = std::time::Duration::from_secs(3600);

/// Delete the blobs that ended while the broker was away, and then those that end.
pub(crate) async fn run<P, J>(shared: std::sync::Arc<crate::context::Shared<P, J>>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
    J: rtk_store::JournalStore + Clone + 'static,
{
    let mut interval = tokio::time::interval(SWEEP);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            () = shared.cancel.cancelled() => return,
            _ = interval.tick() => {}
        }
        let dir = shared.blobs.dir.clone();
        let broker = shared.broker_id();
        let now = shared.now();
        if let Err(error) = crate::space::run_compute(&shared, move || {
            crate::sequencer_key::rotate(&dir, broker, now).map(drop)
        })
        .await
        {
            note!(
                Warn,
                Step::Storage,
                "sequencer key rotation failed; tried again at the next sweep",
                outcome = error.outcome(),
                sweep = SWEEP
            );
        }
        if let Err(error) = shared.blobs.sweep(&shared, shared.now()).await {
            note!(
                Error,
                Step::Storage,
                "the sweep of ended files left some undeleted; tried again at the next one",
                outcome = error.outcome(),
                sweep = SWEEP
            );
        }
    }
}

/// The sweep goes on after a fault in one space or file and returns only the last one.
#[track_caller]
fn left_for_next(space: SpaceId, error: BrokerError) -> BrokerError {
    note!(
        Warn,
        Step::Storage,
        "a space's ended files wait for the next sweep",
        space,
        outcome = error.outcome()
    );
    error
}

impl BlobStore {
    pub(crate) fn new(dir: PathBuf, keys: &crate::BrokerKeys) -> Self {
        Self {
            dir,
            key: keys.file_state.clone(),
            broker: keys.broker_id(),
            deadlines: Mutex::default(),
            withheld: Mutex::default(),
        }
    }

    /// Sequence a hold against binding, shortening and deleting files in
    /// its space. Only holders and waiters own the lock. The table itself
    /// is never held across an await or any work on disk.
    pub(crate) fn deadlines(&self, space: SpaceId) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.deadlines.lock().unwrap_or_else(|e| e.into_inner());
        if locks.len() == locks.capacity() {
            locks.retain(|_, gate| gate.strong_count() != 0);
        }
        let slot = locks.entry(space).or_default();
        slot.upgrade().unwrap_or_else(|| {
            let gate = Arc::default();
            *slot = Arc::downgrade(&gate);
            gate
        })
    }

    fn path(&self, space: SpaceId, blob: &BlobName) -> PathBuf {
        self.dir.join(hex(space.as_bytes())).join(hex(blob))
    }

    pub(crate) async fn upload(&self, space: SpaceId, blob: &BlobName) -> BrokerResult<Upload> {
        let dir = self.path(space, blob);
        let (end, introduction) = deadline(&dir).await?;
        Ok(Upload {
            start: uploaded(&dir).await?,
            end,
            introduction,
        })
    }

    async fn owner(&self, space: SpaceId, blob: &BlobName) -> BrokerResult<Option<DeviceId>> {
        Ok(read_optional(&self.path(space, blob).join(OWNER))
            .await?
            .as_deref()
            .and_then(owner_id))
    }

    async fn sealed(&self, space: SpaceId, blob: &BlobName) -> BrokerResult<Option<u32>> {
        Ok(read_optional(&self.path(space, blob).join(SEALED))
            .await?
            .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
            .map(u32::from_be_bytes))
    }

    /// Store chunk `index` for `device`. A chunk is written once: the same bytes again are an
    /// idempotent retry, other bytes are refused, as is any write to a sealed blob or to a blob
    /// another device owns.
    pub(crate) async fn put<P, J>(
        &self,
        journals: &crate::journal::Journals<P, J>,
        device: DeviceId,
        put: &BlobPut,
        now: Timestamp,
        limits: &crate::config::Limits,
    ) -> BrokerResult<()>
    where
        P: PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
        J: rtk_store::JournalStore + Clone + 'static,
    {
        if put.index >= limits.max_blob_chunks {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        let _guard = self.deadlines(put.space).lock_owned().await;
        let mut tx = file_tx(journals, self.broker, put.space).await?;
        let dir = self.path(put.space, &put.blob);
        if tx
            .get_sequenced(StateTable::Registers, binding_key(&put.blob))
            .await?
            .is_some()
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        if let Some(cards) = &put.cards
            && (cards.devices.is_empty()
                || cards.until <= now
                || cards.until
                    > now.saturating_add(
                        card_window(rtk_types::DurationMs::from_millis(limits.airlock_window_ms))
                            .saturating_add(rtk_types::DurationMs::from_days(2)),
                    ))
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        tokio::fs::create_dir_all(&dir).await.map_err(io)?;
        match self.owner(put.space, &put.blob).await? {
            None => {
                if !inventory::change(&mut tx, binding_key(&put.blob).0, true).await? {
                    return Err(BrokerError::refused(Outcome::PolicyDenied));
                }
                if let Some(cards) = &put.cards {
                    write_atomic(&dir.join(CARDS), &encode(cards)?).await?;
                }
                write_atomic(&dir.join(UPLOADED), &encode(&now)?).await?;
                let mut owner = [0; 32];
                owner[..16].copy_from_slice(device.as_bytes());
                rtk_crypto::rand_core::RngCore::fill_bytes(
                    &mut rtk_crypto::OsRng,
                    &mut owner[16..],
                );
                write_atomic(&dir.join(OWNER), &owner).await?;
            }
            Some(owner) if owner == device => {
                let cards = read_optional(&dir.join(CARDS))
                    .await?
                    .as_deref()
                    .map(decode::<CardPackage>)
                    .transpose()?;
                if !listed(&mut tx, &put.blob).await?
                    || cards != put.cards
                    || !upload_open(&dir, now).await?
                {
                    return Err(BrokerError::refused(Outcome::PolicyDenied));
                }
            }
            Some(_) => return Err(BrokerError::refused(Outcome::PolicyDenied)),
        }
        let chunk = dir.join(put.index.to_string());
        match read_optional(&chunk).await? {
            Some(existing) if existing == put.chunk => Ok(()),
            Some(_) => Err(BrokerError::refused(Outcome::CasConflict)),
            None if self.sealed(put.space, &put.blob).await?.is_some() => {
                Err(BrokerError::refused(Outcome::CasConflict))
            }
            None => write_atomic(&chunk, &put.chunk).await,
        }?;
        tx.commit().await?;
        Ok(())
    }

    /// Seal a blob its owner finished: every chunk is present and they hash to its name.
    pub(crate) async fn seal<P, J>(
        &self,
        journals: &crate::journal::Journals<P, J>,
        now: Timestamp,
        device: DeviceId,
        seal: &BlobSeal,
        max_chunks: u32,
    ) -> BrokerResult<()>
    where
        P: PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
        J: rtk_store::JournalStore + Clone + 'static,
    {
        let dir = self.path(seal.space, &seal.blob);
        if !upload_open(&dir, now).await?
            || journals
                .primary
                .read_register(seal.space, binding_key(&seal.blob))
                .await?
                .is_some()
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        let owner = read_optional(&dir.join(OWNER)).await?;
        if owner.as_deref().and_then(owner_id) != Some(device) {
            return Err(BrokerError::not_found());
        }
        if seal.chunks == 0 || seal.chunks > max_chunks {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
        for index in 0..seal.chunks {
            let Some(chunk) = read_optional(&dir.join(index.to_string())).await? else {
                return Err(BrokerError::refused(Outcome::Malformed));
            };
            sha2::Digest::update(&mut hasher, &chunk);
        }
        let digest: [u8; 32] = sha2::Digest::finalize(hasher).into();
        if digest != seal.blob {
            return Err(BrokerError::refused(Outcome::HeaderMismatch));
        }
        // Chunks are write-once within an upload. Deletion and replacement
        // during hashing invalidate the result, even for the same owner.
        let _guard = self.deadlines(seal.space).lock_owned().await;
        let mut tx = file_tx(journals, self.broker, seal.space).await?;
        if tx
            .get_sequenced(StateTable::Registers, binding_key(&seal.blob))
            .await?
            .is_some()
            || !listed(&mut tx, &seal.blob).await?
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        if read_optional(&dir.join(OWNER)).await? != owner {
            return Err(BrokerError::not_found());
        }
        if let Some(chunks) = self.sealed(seal.space, &seal.blob).await? {
            return if chunks == seal.chunks {
                Ok(())
            } else {
                Err(BrokerError::refused(Outcome::CasConflict))
            };
        }
        write_atomic(&dir.join(SEALED), &seal.chunks.to_be_bytes()).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Bind uploads only in the transaction accepting their message (§7.9,
    /// §8.3). A same-space copy may name another sender's ordinary file.
    pub(crate) async fn bind(
        &self,
        tx: &mut impl SequencedTxn,
        message: &rtk_proto::SendMessage,
        sent: Timestamp,
        accepted: (rtk_types::Seq, crate::wire::Recipient),
        class: rtk_types::RetentionClass,
        uses: &[rtk_proto::files::FileUse],
    ) -> BrokerResult<()> {
        self.require_authority(tx).await?;
        let header = &message.header.statement;
        let space = header.space;
        let changes: AttachmentFloors = tx
            .get(StateTable::Registers, floors_key())
            .await?
            .as_deref()
            .map(decode)
            .transpose()?
            .unwrap_or_default();
        let (seq, reader) = accepted;
        let mut message_end = None;
        for &trigger in header.burn_class.triggers.triggers() {
            let at = rtk_retention::policy::trigger_deadline(trigger, sent)
                .map_err(|e| BrokerError::from_outcome(&e))?;
            message_end = message_end.into_iter().chain(at).min();
        }
        let reference = rtk_types::MessageRef {
            space,
            seq,
            header_digest: message.header.digest()?,
        };
        let denied = || BrokerError::refused(Outcome::PolicyDenied);
        for file in uses {
            let blob = &file.ciphertext_hash;
            let end = file.end.deadline(sent).into_iter().chain(message_end).min();
            if end.is_some_and(|at| at <= sent) || self.sealed(space, blob).await?.is_none() {
                return Err(denied());
            }
            rtk_retention::policy::check_attachment_floor(
                class,
                sent,
                end,
                header.burn_class.hide_until_floor,
            )
            .map_err(|e| BrokerError::from_outcome(&e))?;
            let dir = self.path(space, blob);
            let (original, introduction) = deadline(&dir).await?;
            if introduction {
                return Err(denied());
            }
            let key = binding_key(blob);
            let mut binding = match tx.get(StateTable::Registers, key).await? {
                Some(bytes) => {
                    // What a former server retired stays under its key.
                    let existing = self.binding(space, key, &bytes).map_err(|_| denied())?;
                    let mut allowed = false;
                    for prior in &existing.uses {
                        let Some(source) = prior.message else {
                            continue;
                        };
                        if prior.end.is_some_and(|e| e <= sent)
                            || prior.lifetime(&changes).0 <= sent
                        {
                            continue;
                        }
                        let Some(item) = tx.ciphertext(source.seq).await? else {
                            continue;
                        };
                        let record = crate::wire::LogRecord::decode(&item)?;
                        if matches!(
                            crate::wire::classify(&record, source.seq, reader),
                            crate::wire::ViewClass::Message(_) | crate::wire::ViewClass::Joined(_)
                        ) && let crate::wire::LogRecord::Message(m) = record
                            && m.header.digest()? == source.header_digest
                            && !m.header.statement.burn_class.is_per_principal()
                        {
                            allowed = true;
                            break;
                        }
                    }
                    if !allowed {
                        return Err(denied());
                    }
                    existing
                }
                None => {
                    if !inventory::read(tx, Some(key.0))
                        .await?
                        .files
                        .contains(&key.0)
                        || self.owner(space, blob).await? != Some(header.sender_device)
                        || !upload_open(&dir, sent).await?
                        || upload_lifetime(uploaded(&dir).await?, &changes, original, false)?.0
                            <= sent
                    {
                        return Err(denied());
                    }
                    Binding::default()
                }
            };
            binding.bind(reference, sent, class, end);
            tx.put(
                StateTable::Registers,
                key,
                self.protect(space, key, &binding)?,
            )
            .await?;
        }
        Ok(())
    }

    pub(crate) async fn require_authority(&self, tx: &mut impl SequencedTxn) -> BrokerResult<()> {
        succession::check(
            tx.get(StateTable::Registers, succession::fence_key())
                .await?,
            self.broker,
        )
    }

    /// Draft and card reads share the authority and retirement fence with
    /// acceptance. A bound file can only be read through a named use.
    pub(crate) async fn get(
        &self,
        tx: &mut impl ApplyTxn,
        get: &BlobGet,
        device: DeviceId,
        now: Timestamp,
        visibility: &crate::session::Visibility,
    ) -> BrokerResult<BlobChunk> {
        let dir = self.path(get.space, &get.blob);
        if tx
            .get_sequenced(StateTable::Registers, binding_key(&get.blob))
            .await?
            .is_some()
            || !listed(tx, &get.blob).await?
            || !upload_open(&dir, now).await?
        {
            return Err(BrokerError::not_found());
        }
        if self.owner(get.space, &get.blob).await? != Some(device) {
            let Some(cards) = read_optional(&dir.join(CARDS)).await? else {
                return Err(BrokerError::not_found());
            };
            if !decode::<CardPackage>(&cards)?.devices.contains(&device) {
                return Err(BrokerError::not_found());
            }
        }
        let changes: AttachmentFloors = tx
            .get_sequenced(StateTable::Registers, floors_key())
            .await?
            .as_deref()
            .map(decode)
            .transpose()?
            .unwrap_or_default();
        let (original, introduction) = deadline(&dir).await?;
        if upload_lifetime(uploaded(&dir).await?, &changes, original, introduction)?.0 <= now {
            return Err(BrokerError::not_found());
        }
        self.chunk(get, visibility).await
    }

    pub(crate) async fn read_use(
        &self,
        tx: &mut impl SequencedTxn,
        get: &BlobGet,
        message: rtk_types::MessageRef,
        now: Timestamp,
        visibility: &crate::session::Visibility,
    ) -> BrokerResult<BlobChunk> {
        self.require_authority(tx).await?;
        let bytes = tx
            .get(StateTable::Registers, binding_key(&get.blob))
            .await?
            .ok_or_else(BrokerError::not_found)?;
        // A register that did not move with its space stays sealed under the
        // former server's key. To a reader that file is gone (§18.4).
        let binding = self
            .binding(get.space, binding_key(&get.blob), &bytes)
            .map_err(|_| BrokerError::not_found())?;
        let changes: AttachmentFloors = tx
            .get(StateTable::Registers, floors_key())
            .await?
            .as_deref()
            .map(decode)
            .transpose()?
            .unwrap_or_default();
        if !binding.readable(message, &changes, now) {
            return Err(BrokerError::not_found());
        }
        self.chunk(get, visibility).await
    }

    async fn chunk(
        &self,
        get: &BlobGet,
        visibility: &crate::session::Visibility,
    ) -> BrokerResult<BlobChunk> {
        let Some(chunks) = self.sealed(get.space, &get.blob).await? else {
            return Err(BrokerError::not_found());
        };
        if get.index >= chunks {
            return Err(BrokerError::not_found());
        }
        visibility.established().await;
        let chunk = read_optional(&self.path(get.space, &get.blob).join(get.index.to_string()))
            .await?
            .ok_or_else(BrokerError::not_found)?;
        Ok(BlobChunk {
            blob: get.blob,
            index: get.index,
            chunks,
            chunk,
        })
    }

    /// Delete the blobs that have ended, in every space this broker serves. A
    /// replacement keeps out of the other spaces on the surviving volume. One
    /// damaged directory never holds up the rest.
    async fn sweep<P, J>(
        &self,
        shared: &Arc<crate::context::Shared<P, J>>,
        now: Timestamp,
    ) -> BrokerResult<()>
    where
        P: PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
        J: rtk_store::JournalStore + Clone + 'static,
    {
        let journals = &shared.journals;
        if journals.mode() != crate::ServingMode::Serving {
            return Ok(());
        }
        let mut failure = None;
        for space in entries(&self.dir).await? {
            let Some(id) = directory_id(&space).map(SpaceId::from_bytes) else {
                continue;
            };
            if shared.elsewhere(id) {
                continue;
            }
            if let Err(error) = self.report_withheld(journals, id, now).await {
                failure = Some(left_for_next(id, error));
            }
            let deadlines = self.deadlines(id);
            let blobs = match entries(&space).await {
                Ok(blobs) => blobs,
                Err(error) => {
                    failure = Some(left_for_next(id, error));
                    continue;
                }
            };
            for blob in blobs {
                let Some(hash) = directory_id(&blob) else {
                    continue;
                };
                // Don't queue every later space behind a stalled journal.
                // Reads enforce expiry even if physical cleanup must wait
                // for the next sweep in this space.
                let scope = rtk_proto::Scope::Space(id);
                if journals.needs_repair(scope) {
                    if deadlines.try_lock().is_err() {
                        continue;
                    }
                    let retry = rtk_types::DurationMs::from_millis(shared.limits.retry_after_ms);
                    if let Err(error) =
                        crate::session::ask(retry, crate::space::handle(shared, id), |reply| {
                            crate::space::Command::SettleFiles { reply }
                        })
                        .await
                    {
                        failure = Some(left_for_next(id, error));
                        continue;
                    }
                }
                let upload = match self.upload(id, &hash).await {
                    Ok(upload) => upload,
                    Err(error) => {
                        failure = Some(left_for_next(id, error));
                        continue;
                    }
                };
                let Ok(_guard) = deadlines.try_lock() else {
                    continue;
                };
                if journals.needs_repair(scope) {
                    continue;
                }
                if journals.mode() != crate::ServingMode::Serving {
                    return Ok(());
                }
                let request = BlobDelete {
                    space: id,
                    blob: hash,
                };
                if let Err(error) = self.remove(journals, &request, upload, None, now).await {
                    failure = Some(left_for_next(id, error));
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }

    /// Tell the operator until when withheld files are kept: after every start, and
    /// again once a hold moved the date or its end released them (§19).
    async fn report_withheld<P, J>(
        &self,
        journals: &crate::journal::Journals<P, J>,
        space: SpaceId,
        now: Timestamp,
    ) -> BrokerResult<()>
    where
        P: PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
        J: rtk_store::JournalStore + Clone + 'static,
    {
        let Some(bytes) = journals
            .primary
            .read_register(space, recovery_key())
            .await?
        else {
            return Ok(());
        };
        let (start, until): (Timestamp, Timestamp) = decode(&bytes)?;
        let changes: AttachmentFloors = journals
            .primary
            .read_register(space, floors_key())
            .await?
            .as_deref()
            .map(decode)
            .transpose()?
            .unwrap_or_default();
        let due = changes.recovery_end(start, until);
        let mut withheld = self.withheld.lock().unwrap_or_else(|e| e.into_inner());
        let told = withheld.get(&space).copied();
        if due > now {
            if told != Some(due) {
                withheld.insert(space, due);
                note!(
                    Warn,
                    Step::Storage,
                    "cleanup of withheld files deferred",
                    space,
                    until = due
                );
            }
        } else if told.is_some() {
            withheld.remove(&space);
            note!(Info, Step::Storage, "withheld files released", space);
        }
        Ok(())
    }

    /// The primary's space fence serializes both journal-first changes
    /// and message acceptance across brokers. Check the shared authority
    /// head under that fence, including when this process knows of no gap.
    pub(crate) async fn remove<P, J>(
        &self,
        journals: &crate::journal::Journals<P, J>,
        request: &BlobDelete,
        upload: Upload,
        caller: Option<(DeviceId, bool)>,
        now: Timestamp,
    ) -> BrokerResult<()>
    where
        P: PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
        J: rtk_store::JournalStore + Clone + 'static,
    {
        let space = request.space;
        let blob = &request.blob;
        if let Some((device, burn)) = caller {
            let owner = self
                .owner(space, blob)
                .await?
                .ok_or_else(BrokerError::not_found)?;
            if owner != device && !burn {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
        }
        let begin = file_tx(journals, self.broker, space);
        let mut tx = if caller.is_none() {
            let Ok(result) =
                tokio::time::timeout(std::time::Duration::from_millis(250), begin).await
            else {
                return Ok(());
            };
            result?
        } else {
            begin.await?
        };
        let changes: AttachmentFloors = tx
            .get_sequenced(StateTable::Registers, floors_key())
            .await?
            .as_deref()
            .map(decode)
            .transpose()?
            .unwrap_or_default();
        let key = binding_key(blob);
        let binding = tx.get_sequenced(StateTable::Registers, key).await?;
        let (end, floor) = if let Some(bytes) = binding {
            let mut bound = self.binding(space, key, &bytes)?;
            let changed = bound.settle(&mut tx, &changes, now).await?;
            let (end, floor) = bound.lifetime(&changes);
            if end > now {
                if caller.is_some() {
                    return Err(BrokerError::refused(if floor > now {
                        Outcome::BurnConflictsRetentionFloor
                    } else {
                        Outcome::PolicyDenied
                    }));
                }
                if changed {
                    tx.put_sequenced(
                        StateTable::Registers,
                        key,
                        self.protect(space, key, &bound)?,
                    )
                    .await?;
                    tx.commit().await?;
                }
                return Ok(());
            }
            (bound.retired.unwrap_or(end), floor)
        } else if !listed(&mut tx, blob).await? {
            let (start, until): (Timestamp, Timestamp) = tx
                .get_sequenced(StateTable::Registers, recovery_key())
                .await?
                .as_deref()
                .map(decode)
                .transpose()?
                .unwrap_or_default();
            let due = changes.recovery_end(start, until);
            (due, due)
        } else {
            upload_lifetime(upload.start, &changes, upload.end, upload.introduction)?
        };
        if caller.is_none() && end > now {
            return Ok(());
        }
        if floor > now {
            return Err(BrokerError::refused(Outcome::BurnConflictsRetentionFloor));
        }
        journals.require_serving()?;
        // First make the end durable, so that no timer outlives a deletion
        // which stops half way. Then retire the reference and take it out of
        // the inventory in this one transaction: another one on the same space
        // would wait for its row. A crash before unlink leaves the directory
        // for the next sweep, here or at a successor.
        write_atomic(&self.path(space, blob).join(UNTIL), &0_u64.to_be_bytes()).await?;
        inventory::change(&mut tx, key.0, false).await?;
        let retired = Binding {
            retired: Some(end.min(now)),
            ..Default::default()
        };
        tx.put_sequenced(
            StateTable::Registers,
            key,
            self.protect(space, key, &retired)?,
        )
        .await?;
        tx.commit().await?;
        if now > end.saturating_add(rtk_types::DurationMs::from_days(1)) {
            note!(
                Warn,
                Step::Storage,
                "file removal exceeded 24 hours",
                space,
                ended = end,
                now
            );
        }
        rtk_env::failpoint!("blob.after_inventory_delete")
            .map_err(|_| BrokerError::Failed("blob directory removal interrupted"))?;
        match tokio::fs::remove_dir_all(self.path(space, blob)).await {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(io(error)),
        }
        Ok(())
    }
}

/// What a restore or a succession can disclose without naming a file or
/// reconstructing a lost association (§§18.4, 19).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRecovery {
    /// Files that no message opens any more.
    pub withheld: u64,
    /// Files whose bytes are absent or damaged.
    pub missing: u64,
    /// Until when the withheld bytes are kept.
    pub deferred_until: Option<Timestamp>,
}

fn recovery_key() -> rtk_proto::DedupKey {
    state_key("file-recovery", b"")
}

/// A replayed burn is already an immediate denial because the transaction
/// erases its ciphertext. Keep the time, never a list, for floor replay.
pub(crate) fn burned_at(seq: rtk_types::Seq) -> rtk_proto::DedupKey {
    state_key("file-burned-at", &seq.0.to_be_bytes())
}

/// When the messages at some positions burned.
type Burned = std::collections::BTreeMap<rtk_types::Seq, Timestamp>;

impl Binding {
    fn withhold(&mut self, now: Timestamp) {
        for usage in &mut self.uses {
            usage.message = None;
            usage.end = Some(usage.end.map_or(now, |at| at.min(now)));
        }
    }

    /// Forget the message as soon as only a preservation duty remains.
    /// A later policy change must apply to outstanding duties only.
    async fn settle(
        &mut self,
        tx: &mut impl ApplyTxn,
        changes: &AttachmentFloors,
        now: Timestamp,
    ) -> BrokerResult<bool> {
        let mut burned = Burned::new();
        for seq in self.positions() {
            if let Some(bytes) = tx
                .get_sequenced(StateTable::Registers, burned_at(seq))
                .await?
            {
                burned.insert(seq, decode(&bytes)?);
            }
        }
        Ok(self.end(&burned, changes, now))
    }

    fn positions(&self) -> Vec<rtk_types::Seq> {
        self.uses
            .iter()
            .filter_map(|usage| usage.message.map(|message| message.seq))
            .collect()
    }

    /// Apply burns and time limits independently for each message (§§7.9, 8).
    pub fn end(&mut self, burned: &Burned, changes: &AttachmentFloors, now: Timestamp) -> bool {
        let mut changed = false;
        for usage in &mut self.uses {
            if let Some(message) = usage.message {
                if let Some(&at) = burned.get(&message.seq) {
                    usage.end = Some(usage.end.map_or(at, |prior| prior.min(at)));
                }
                if usage.end.is_some_and(|at| at <= now) || usage.lifetime(changes).0 <= now {
                    usage.message = None;
                    changed = true;
                }
            }
        }
        let before = self.uses.len();
        let due = self.lifetime(changes).0;
        self.uses.retain(|usage| usage.lifetime(changes).0 > now);
        if before > 0 && self.uses.is_empty() && due <= now {
            self.retired = Some(due);
        }
        changed || self.uses.len() != before
    }
}

impl BlobStore {
    async fn complete(&self, space: SpaceId, blob: &BlobName) -> BrokerResult<bool> {
        self.check_chunks(space, blob, true).await
    }

    async fn check_chunks(
        &self,
        space: SpaceId,
        blob: &BlobName,
        seal_required: bool,
    ) -> BrokerResult<bool> {
        let Some(count) = self.sealed(space, blob).await? else {
            // An unfinished upload has no final count or digest to check yet.
            return Ok(!seal_required);
        };
        let mut hash = rtk_crypto::Sha256Stream::new();
        for index in 0..count {
            let Some(bytes) =
                read_optional(&self.path(space, blob).join(index.to_string())).await?
            else {
                return Ok(false);
            };
            hash.update(&bytes);
        }
        Ok(hash.finish() == *blob)
    }

    /// Invoked after replay, before starting a listener or sweeper. Even an
    /// apparently unused draft might have been accepted after the snapshot.
    pub(crate) async fn reconcile<P: rtk_store::JournalApplier>(
        &self,
        primary: &P,
        mut backups: std::collections::BTreeMap<SpaceId, usize>,
        start: Timestamp,
        now: Timestamp,
    ) -> BrokerResult<FileRecovery> {
        let mut report = FileRecovery::default();
        for path in entries(&self.dir).await? {
            if let Some(id) = directory_id(&path) {
                backups.entry(SpaceId::from_bytes(id)).or_default();
            }
        }
        for (space, checkpoint) in backups {
            let scope = rtk_proto::Scope::Space(space);
            let mut tx = primary
                .begin_apply(rtk_store::JournalKind::Authority, scope, None)
                .await?;
            succession::check(
                tx.get_sequenced(StateTable::Registers, succession::fence_key())
                    .await?,
                self.broker,
            )?;
            let changes: AttachmentFloors = tx
                .get_sequenced(StateTable::Registers, floors_key())
                .await?
                .as_deref()
                .map(decode)
                .transpose()?
                .unwrap_or_default();
            let until = start.saturating_add(changes.peak_since(checkpoint));
            let prior: (Timestamp, Timestamp) = tx
                .get_sequenced(StateTable::Registers, recovery_key())
                .await?
                .as_deref()
                .map(decode)
                .transpose()?
                .unwrap_or_default();
            let until = changes.recovery_end(prior.0, prior.1).max(until);
            tx.put_sequenced(
                StateTable::Registers,
                recovery_key(),
                encode(&(start, until))?,
            )
            .await?;
            let key = crate::read_claim::restore_key();
            let epoch: u64 = tx
                .get_sequenced(StateTable::Registers, key)
                .await?
                .as_deref()
                .map(decode)
                .transpose()?
                .unwrap_or_default();
            let epoch = epoch
                .checked_add(1)
                .ok_or(BrokerError::Failed("restore epoch overflow"))?;
            tx.put_sequenced(StateTable::Registers, key, encode(&epoch)?)
                .await?;
            let expected = inventory::applied(&mut tx, None).await?;
            let surviving = self.surviving(space, &expected.files).await?;
            for page in expected.pages {
                tx.delete_sequenced(StateTable::Registers, page).await?;
            }
            for (key, bytes) in inventory::rebuild(surviving.keys().copied().collect())? {
                tx.put_sequenced(StateTable::Registers, key, bytes).await?;
            }
            for (id, blob) in surviving {
                let key = rtk_proto::DedupKey(id);
                let mut binding =
                    if let Some(bytes) = tx.get_sequenced(StateTable::Registers, key).await? {
                        self.binding(space, key, &bytes)?
                    } else {
                        Binding::default()
                    };
                // Even a draft in the backup could have been accepted before the
                // loss. Check its sealed bytes even if replay ends the last use.
                let missing = match blob {
                    None => true,
                    Some(blob) => {
                        !self
                            .check_chunks(space, &blob, !binding.uses.is_empty())
                            .await?
                    }
                };
                binding.settle(&mut tx, &changes, now).await?;
                if missing {
                    report.missing += 1;
                    binding.withhold(now);
                }
                if !binding.uses.iter().any(|usage| usage.message.is_some()) {
                    report.withheld += 1;
                }
                let due = binding.preserve(&changes, start, until);
                report.deferred_until = Some(report.deferred_until.map_or(due, |old| old.max(due)));
                tx.put_sequenced(
                    StateTable::Registers,
                    key,
                    self.protect(space, key, &binding)?,
                )
                .await?;
            }
            tx.commit().await?;
        }
        if report.missing > 0 {
            rtk_env::note!(
                Warn,
                rtk_env::log::Step::Storage,
                "restore withheld files with absent or damaged bytes, including sealed drafts",
                missing = report.missing,
                withheld = report.withheld
            );
        }
        Ok(report)
    }
}

async fn upload_open(dir: &Path, now: Timestamp) -> BrokerResult<bool> {
    let Some(bytes) = read_optional(&dir.join(UPLOADED)).await? else {
        return Ok(false);
    };
    let start: Timestamp = decode(&bytes)?;
    let (until, cards) = deadline(dir).await?;
    Ok((cards || now < start.saturating_add(DRAFT)) && until.is_none_or(|end| now < end))
}

pub(crate) async fn file_tx<P, J>(
    journals: &crate::journal::Journals<P, J>,
    broker: rtk_proto::BrokerId,
    space: SpaceId,
) -> BrokerResult<P::ApplyTxn>
where
    P: PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
    J: rtk_store::JournalStore + Clone + 'static,
{
    journals.require_serving()?;
    let scope = rtk_proto::Scope::Space(space);
    let mut tx = journals
        .primary
        .begin_apply(rtk_store::JournalKind::Authority, scope, None)
        .await?;
    tx.release_writer().await?;
    let head = journals.authority.head(scope).await?;
    let applied = tx.head();
    if applied.position != head.position
        || applied.hash != head.hash
        || applied.generation > head.generation
    {
        return Err(BrokerError::refused(Outcome::JournalUnavailable));
    }
    tx.reacquire_writer().await?;
    succession::check(
        tx.get_sequenced(StateTable::Registers, succession::fence_key())
            .await?,
        broker,
    )?;
    journals.require_serving()?;
    Ok(tx)
}
