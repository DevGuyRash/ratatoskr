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

use std::path::{Path, PathBuf};

use crate::journal::Journals;
use rtk_proto::FrameBody;
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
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
frame_body!(BlobExpire, ops::BLOB_EXPIRE);

/// Chunk files under a directory.
pub(crate) struct BlobStore {
    dir: PathBuf,
    deadlines: tokio::sync::Mutex<()>,
}

const SOURCE: &str = "source";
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

/// Whether the blob in `dir` was given an end that has come.
async fn ended(dir: &Path, now: Timestamp) -> BrokerResult<bool> {
    Ok(read_optional(&dir.join(UNTIL))
        .await?
        .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
        .is_some_and(|until| Timestamp::from_millis(u64::from_be_bytes(until)) <= now))
}

/// A space hold or a delayed send moves the deadline. Follow the actual
/// sequencer decision, independently of an earlier explicit file deadline.
async fn retired<P, J>(dir: &Path, now: Timestamp, journals: &Journals<P, J>) -> BrokerResult<bool>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if ended(dir, now).await? {
        return Ok(true);
    }
    let Some(bytes) = read_optional(&dir.join(SOURCE)).await? else {
        return Ok(false);
    };
    let message: rtk_types::MessageRef = crate::wire::decode(&bytes)?;
    let Some(bytes) = journals
        .authority_state(
            rtk_proto::Scope::Space(message.space),
            crate::journal::burn_key(message.seq),
        )
        .await?
    else {
        return Ok(false);
    };
    let notice: rtk_proto::BurnNotice = crate::wire::decode(&bytes)?;
    Ok(notice.header_digest == message.header_digest
        && notice.trigger_class != rtk_proto::BurnTriggerClass::PerPrincipal)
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
        if let Err(error) = shared.blobs.sweep(shared.now(), &shared.journals).await {
            tracing::warn!(outcome = %rtk_types::HasOutcome::outcome(&error), "ended blobs not deleted");
        }
    }
}

impl BlobStore {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            deadlines: tokio::sync::Mutex::new(()),
        }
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
        max_chunks: u32,
    ) -> BrokerResult<()> {
        if put.index >= max_chunks {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        let dir = self.path(put.space, &put.blob);
        tokio::fs::create_dir_all(&dir).await.map_err(io)?;
        match self.owner(put.space, &put.blob).await? {
            None => write_atomic(&dir.join(OWNER), device.as_bytes()).await?,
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

    /// A sender can schedule deletion only for its own uploads (§7.9).
    pub(crate) async fn bind(
        &self,
        device: DeviceId,
        source: rtk_types::MessageRef,
        blobs: &[BlobName],
    ) -> BrokerResult<()> {
        if blobs.is_empty() {
            return Ok(());
        }
        if blobs.len() > rtk_proto::SendMessage::MAX_ATTACHMENTS {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        let _guard = self.deadlines.lock().await;
        let bytes = crate::wire::encode(&source)?;
        for blob in blobs {
            if self.owner(source.space, blob).await? == Some(device) {
                write_atomic(&self.path(source.space, blob).join(SOURCE), &bytes).await?;
            }
        }
        Ok(())
    }

    /// Chunk `index` of a sealed blob that has not ended, with the blob's chunk count.
    pub(crate) async fn get<P, J>(
        &self,
        get: &BlobGet,
        now: Timestamp,
        journals: &Journals<P, J>,
    ) -> BrokerResult<BlobChunk>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        if retired(&self.path(get.space, &get.blob), now, journals).await? {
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

    /// The device that owns a blob, if it exists.
    pub(crate) async fn owner_of(
        &self,
        space: SpaceId,
        blob: &BlobName,
    ) -> BrokerResult<Option<DeviceId>> {
        self.owner(space, blob).await
    }

    /// Note when the blob of `device` ends.
    pub(crate) async fn expire(&self, device: DeviceId, expire: &BlobExpire) -> BrokerResult<()> {
        // Concurrent retries may shorten a deadline, never extend one already acknowledged.
        let _guard = self.deadlines.lock().await;
        if self.owner(expire.space, &expire.blob).await? != Some(device) {
            return Err(BrokerError::not_found());
        }
        let until = expire.until.as_millis().to_be_bytes();
        let blob = self.path(expire.space, &expire.blob);
        if ended(&blob, expire.until).await? {
            return Ok(());
        }
        write_atomic(&blob.join(UNTIL), &until).await
    }

    /// Delete the blobs that have ended, in every space.
    pub(crate) async fn sweep<P, J>(
        &self,
        now: Timestamp,
        journals: &Journals<P, J>,
    ) -> BrokerResult<()>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        for space in entries(&self.dir).await? {
            for blob in entries(&space).await? {
                if retired(&blob, now, journals).await? {
                    tokio::fs::remove_dir_all(blob).await.map_err(io)?;
                }
            }
        }
        Ok(())
    }

    /// Delete a blob's chunks.
    pub(crate) async fn delete(&self, space: SpaceId, blob: &BlobName) -> BrokerResult<()> {
        match tokio::fs::remove_dir_all(self.path(space, blob)).await {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Err(BrokerError::not_found())
            }
            Err(error) => Err(io(error)),
        }
    }
}
