//! Attachment ciphertext (§7.9, §5): the broker stores only encrypted chunks, per space.
//!
//! An attachment is sealed by its sender under its own key with a STREAM AEAD (chunk index and
//! final flag authenticated); the sealed body carries the key and the SHA-256 of the ciphertext
//! chunks. The broker keeps the chunks under that hash, scoped to one space (no cross-space
//! deduplication, T-7.9-04), and never sees a key. The first device to write a blob owns it;
//! the owner seals it once every chunk is stored, and the broker serves a blob only after it
//! checked that the chunks hash to its name, so a partial or substituted upload is never
//! served. The owner, or a member holding `burn`, deletes it (a burn deletes the chunks at the
//! broker, E-7.9-3). An owner that may be gone by then says beforehand when a blob ends. Only members of the space read or write its blobs; anyone else gets the
//! uniform not-found.
//!
//! Chunks live in files under the broker's state directory: one directory per space and blob,
//! written to a temporary file and renamed, so a crash never leaves a torn chunk.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

use crate::wire::{decode, encode, state_key};
use rtk_proto::FrameBody;
use rtk_retention::policy::AttachmentFloors;
use rtk_store::{PrimaryStore, SequencedTxn, StateTable};
use rtk_types::{DeviceId, Outcome, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::{BrokerError, BrokerResult};
use crate::wire::ops;

/// A blob's name: the SHA-256 of its ciphertext chunks, in order.
pub type BlobName = [u8; 32];

/// Store one ciphertext chunk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobPut {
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

/// Delete a blob of this device at `until`, whatever becomes of the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobExpire {
    /// The space.
    pub space: SpaceId,
    /// The blob.
    pub blob: BlobName,
    /// When nobody needs it any more.
    pub until: Timestamp,
}

/// One accepted use of an ordinary upload (§8.3). No message identifier,
/// order, list of siblings or timed-file deadline crosses this interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobUse {
    pub space: SpaceId,
    pub blob: BlobName,
    /// Sequencer acceptance time, independent of notice arrival or retry.
    pub sent: Timestamp,
    pub class: rtk_types::RetentionClass,
}

#[derive(Default, Serialize, Deserialize)]
struct Uses {
    uploaded: Timestamp,
    owner_used: bool,
    accepted: Vec<(Timestamp, rtk_types::RetentionClass)>,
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
frame_body!(BlobUse, ops::BLOB_USE);
frame_body!(BlobExpire, ops::BLOB_EXPIRE);

/// Chunk files under a directory.
pub(crate) struct BlobStore {
    dir: PathBuf,
    deadlines: Mutex<HashMap<SpaceId, Weak<tokio::sync::Mutex<()>>>>,
}

const USES: &str = "uses";
const OWNER: &str = "owner";
const SEALED: &str = "sealed";
const UNTIL: &str = "until";

fn hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

fn io(_: std::io::Error) -> BrokerError {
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

/// Written in the same fenced transaction as the accepted message. There
/// is no key, filename or reference to untimed uploads in this index.
#[derive(Serialize, Deserialize)]
struct Binding {
    message: rtk_types::MessageRef,
    sent: Timestamp,
    class: rtk_types::RetentionClass,
}
fn binding_key(blob: &BlobName) -> rtk_proto::DedupKey {
    state_key("timed-blob", blob)
}
pub(crate) fn floors_key() -> rtk_proto::DedupKey {
    state_key("timed-blob-floors", b"")
}

async fn deadline(dir: &Path) -> BrokerResult<Option<Timestamp>> {
    read_optional(&dir.join(UNTIL))
        .await?
        .map(|bytes| {
            let value = bytes
                .try_into()
                .map_err(|_| BrokerError::Failed("invalid blob deadline"))?;
            Ok(Timestamp::from_millis(u64::from_be_bytes(value)))
        })
        .transpose()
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
        if let Err(error) = shared
            .blobs
            .sweep(&shared.journals.primary, shared.now())
            .await
        {
            tracing::warn!(outcome = %rtk_types::HasOutcome::outcome(&error), "ended blobs not deleted");
        }
    }
}

impl BlobStore {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            deadlines: Mutex::default(),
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

    async fn owner(&self, space: SpaceId, blob: &BlobName) -> BrokerResult<Option<DeviceId>> {
        Ok(read_optional(&self.path(space, blob).join(OWNER))
            .await?
            .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
            .map(DeviceId::from_bytes))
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
    pub(crate) async fn put(
        &self,
        device: DeviceId,
        put: &BlobPut,
        now: Timestamp,
        max_chunks: u32,
    ) -> BrokerResult<()> {
        if put.index >= max_chunks {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        let _guard = self.deadlines(put.space).lock_owned().await;
        let dir = self.path(put.space, &put.blob);
        tokio::fs::create_dir_all(&dir).await.map_err(io)?;
        match self.owner(put.space, &put.blob).await? {
            None => {
                let uses = Uses {
                    uploaded: now,
                    owner_used: false,
                    accepted: Vec::new(),
                };
                write_atomic(&dir.join(USES), &encode(&uses)?).await?;
                write_atomic(&dir.join(OWNER), device.as_bytes()).await?;
            }
            Some(owner) if owner == device => {}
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
        }
    }

    /// Seal a blob its owner finished: every chunk is present and they hash to its name.
    pub(crate) async fn seal(
        &self,
        device: DeviceId,
        seal: &BlobSeal,
        max_chunks: u32,
    ) -> BrokerResult<()> {
        let _guard = self.deadlines(seal.space).lock_owned().await;
        if self.owner(seal.space, &seal.blob).await? != Some(device) {
            return Err(BrokerError::not_found());
        }
        if seal.chunks == 0 || seal.chunks > max_chunks {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        if let Some(chunks) = self.sealed(seal.space, &seal.blob).await? {
            return if chunks == seal.chunks {
                Ok(())
            } else {
                Err(BrokerError::refused(Outcome::CasConflict))
            };
        }
        let dir = self.path(seal.space, &seal.blob);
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
        write_atomic(&dir.join(SEALED), &seal.chunks.to_be_bytes()).await
    }

    /// Validate every declared upload against the authenticated sender and
    /// bind it once. The first deadline is also in the signed public header.
    pub(crate) async fn bind(
        &self,
        tx: &mut impl SequencedTxn,
        message: rtk_types::MessageRef,
        header: &rtk_proto::PublicHeader,
        blobs: &[BlobName],
        sent: Timestamp,
    ) -> BrokerResult<()> {
        let mut first = None;
        let mut unique = std::collections::BTreeSet::new();
        for blob in blobs {
            if !unique.insert(blob)
                || self.owner(message.space, blob).await? != Some(header.sender_device)
                || self.sealed(message.space, blob).await?.is_none()
            {
                return Err(BrokerError::not_found());
            }
            // A later timed send cannot replace an ordinary use's protections.
            if !Self::uses(&self.path(message.space, blob))
                .await?
                .accepted
                .is_empty()
            {
                return Err(BrokerError::refused(Outcome::CasConflict));
            }
            let until = deadline(&self.path(message.space, blob))
                .await?
                .ok_or_else(BrokerError::not_found)?;
            if until <= sent {
                return Err(BrokerError::refused(Outcome::TargetBurned));
            }
            first = Some(first.map_or(until, |at: Timestamp| at.min(until)));
            let key = binding_key(blob);
            if tx.get(StateTable::Registers, key).await?.is_some() {
                return Err(BrokerError::refused(Outcome::CasConflict));
            }
            let binding = Binding {
                message,
                sent,
                class: header.retention_class,
            };
            tx.put(StateTable::Registers, key, encode(&binding)?)
                .await?;
        }
        if first != header.retention_class.attachment_deadline() {
            return Err(BrokerError::refused(Outcome::HeaderMismatch));
        }
        Ok(())
    }

    async fn uses(dir: &Path) -> BrokerResult<Uses> {
        read_optional(&dir.join(USES))
            .await?
            .as_deref()
            .map(decode)
            .transpose()
            .map(Option::unwrap_or_default)
    }

    /// Acknowledge only after replacing the durable record. A delayed retry
    /// cannot displace a later use of the same class.
    pub(crate) async fn note_use(
        &self,
        primary: &impl PrimaryStore,
        device: DeviceId,
        notice: BlobUse,
        now: Timestamp,
    ) -> BrokerResult<()> {
        let BlobUse {
            space,
            blob,
            sent,
            class,
        } = notice;
        let _guard = self.deadlines(space).lock_owned().await;
        let owner = self
            .owner(space, &blob)
            .await?
            .ok_or_else(BrokerError::not_found)?;
        if self.sealed(space, &blob).await?.is_none() {
            return Err(BrokerError::not_found());
        }
        let dir = self.path(space, &blob);
        if primary
            .read_register(space, binding_key(&blob))
            .await?
            .is_some()
        {
            return Err(BrokerError::refused(Outcome::CasConflict));
        }
        let mut uses = Self::uses(&dir).await?;
        if sent < uses.uploaded || class.attachment_deadline().is_some() {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        if sent > now {
            // A clock setback cannot invalidate the sequencer's own stamp.
            let state = primary
                .read_register(space, crate::journal::space_state_key())
                .await?
                .ok_or_else(BrokerError::not_found)?;
            let state: crate::journal::SpaceState = decode(&state)?;
            if sent > state.time(now) {
                return Err(BrokerError::refused(Outcome::Malformed));
            }
        }
        // A late notice is judged at acceptance. A use that began
        // after the last one ended cannot resurrect unswept bytes.
        if self.ended(primary, space, &blob, sent).await? {
            return Err(BrokerError::refused(Outcome::TargetBurned));
        }
        let first_owner = device == owner && !uses.owner_used;
        uses.owner_used |= first_owner;
        if let Some((last, _)) = uses.accepted.iter_mut().find(|(_, old)| *old == class) {
            if *last >= sent && !first_owner {
                return Ok(());
            }
            *last = sent.max(*last);
        } else {
            uses.accepted.push((sent, class));
        }
        write_atomic(&dir.join(USES), &encode(&uses)?).await
    }

    /// Effective read/sweep end and earliest permitted explicit deletion.
    async fn lifetime(
        &self,
        primary: &impl PrimaryStore,
        space: SpaceId,
        blob: &BlobName,
    ) -> BrokerResult<(Option<Timestamp>, Timestamp)> {
        let dir = self.path(space, blob);
        let original = deadline(&dir).await?;
        let uses = Self::uses(&dir).await?;
        let changes: AttachmentFloors = primary
            .read_register(space, floors_key())
            .await?
            .as_deref()
            .map(decode)
            .transpose()?
            .unwrap_or_default();
        if let Some(until) = original
            && let Some(bytes) = primary.read_register(space, binding_key(blob)).await?
        {
            let binding: Binding = decode(&bytes)?;
            let (end, floor) = changes.file_lifetime(binding.sent, binding.class, Some(until));
            return Ok((Some(end), floor));
        }
        // A sharer cannot give an unrelated upload a ceiling or
        // shorten the protection it has while awaiting its owner.
        let mut end = Timestamp::UNIX_EPOCH;
        let mut floor = Timestamp::UNIX_EPOCH;
        if !uses.owner_used {
            floor = changes
                .file_lifetime(uses.uploaded, Default::default(), None)
                .1;
            if uses.accepted.is_empty() {
                return Ok((original, floor));
            }
            end = original.unwrap_or(Timestamp::from_millis(u64::MAX));
        }
        for (sent, class) in uses.accepted {
            let (until, earliest) = changes.file_lifetime(sent, class, original);
            end = end.max(until);
            floor = floor.max(earliest);
        }
        Ok((Some(end), floor))
    }

    async fn ended(
        &self,
        primary: &impl PrimaryStore,
        space: SpaceId,
        blob: &BlobName,
        now: Timestamp,
    ) -> BrokerResult<bool> {
        Ok(self
            .lifetime(primary, space, blob)
            .await?
            .0
            .is_some_and(|end| end <= now))
    }

    /// Chunk `index` of a sealed blob that has not ended, with the blob's chunk count.
    pub(crate) async fn get(
        &self,
        primary: &impl PrimaryStore,
        get: &BlobGet,
        now: Timestamp,
    ) -> BrokerResult<BlobChunk> {
        if self.ended(primary, get.space, &get.blob, now).await? {
            return Err(BrokerError::not_found());
        }
        let Some(chunks) = self.sealed(get.space, &get.blob).await? else {
            return Err(BrokerError::not_found());
        };
        if get.index >= chunks {
            return Err(BrokerError::not_found());
        }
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

    /// Note when the blob of `device` ends.
    pub(crate) async fn expire(
        &self,
        primary: &impl PrimaryStore,
        device: DeviceId,
        expire: &BlobExpire,
        now: Timestamp,
    ) -> BrokerResult<()> {
        // Concurrent retries may shorten a deadline, never extend one already acknowledged.
        let _guard = self.deadlines(expire.space).lock_owned().await;
        if self.owner(expire.space, &expire.blob).await? != Some(device) {
            return Err(BrokerError::not_found());
        }
        let until = expire.until.as_millis().to_be_bytes();
        let blob = self.path(expire.space, &expire.blob);
        if deadline(&blob)
            .await?
            .is_some_and(|until| until <= expire.until)
        {
            return Ok(());
        }
        // Once sequenced, the original end is immutable. A second request
        // must not shorten it underneath the space's legal hold.
        if primary
            .read_register(expire.space, binding_key(&expire.blob))
            .await?
            .is_some()
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        if expire.until.max(now) < self.lifetime(primary, expire.space, &expire.blob).await?.1 {
            return Err(BrokerError::refused(Outcome::BurnConflictsRetentionFloor));
        }
        write_atomic(&blob.join(UNTIL), &until).await
    }

    /// Delete the blobs that have ended, in every space.
    pub(crate) async fn sweep(
        &self,
        primary: &impl PrimaryStore,
        now: Timestamp,
    ) -> BrokerResult<()> {
        let mut failure = None;
        for space in entries(&self.dir).await? {
            let Some(id) = directory_id(&space).map(SpaceId::from_bytes) else {
                continue;
            };
            let deadlines = self.deadlines(id);
            for blob in entries(&space).await? {
                let Some(hash) = directory_id(&blob) else {
                    continue;
                };
                // Don't queue every later space behind a stalled journal.
                // Reads enforce expiry even if physical cleanup must wait
                // for the next sweep in this space.
                let Ok(_guard) = deadlines.try_lock() else {
                    break;
                };
                match self.ended(primary, id, &hash, now).await {
                    Ok(true) => {
                        if let Err(error) = tokio::fs::remove_dir_all(blob).await {
                            failure = Some(io(error));
                        }
                    }
                    Ok(false) => {}
                    // An unreadable policy defers this deletion alone.
                    Err(error) => failure = Some(error),
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }

    /// Delete a blob's chunks.
    pub(crate) async fn delete(
        &self,
        primary: &impl PrimaryStore,
        space: SpaceId,
        blob: &BlobName,
        device: DeviceId,
        burn: bool,
        now: Timestamp,
    ) -> BrokerResult<()> {
        let _guard = self.deadlines(space).lock_owned().await;
        let owner = self
            .owner(space, blob)
            .await?
            .ok_or_else(BrokerError::not_found)?;
        if owner != device && !burn {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        if self.lifetime(primary, space, blob).await?.1 > now {
            return Err(BrokerError::refused(Outcome::BurnConflictsRetentionFloor));
        }
        match tokio::fs::remove_dir_all(self.path(space, blob)).await {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Err(BrokerError::not_found())
            }
            Err(error) => Err(io(error)),
        }
    }
}
