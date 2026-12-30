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

use rtk_proto::FrameBody;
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
    mutations: [tokio::sync::Mutex<()>; 64],
}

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
            .sweep(
                &shared.journals.primary,
                shared.now(),
                shared.appointed,
                shared.archive.map(|a| a.space),
            )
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
            mutations: std::array::from_fn(|_| tokio::sync::Mutex::new(())),
        }
    }

    // Serialize an owner's check, inventory update and file changes with the
    // sweeper, without holding a database transaction over chunk I/O.
    pub(crate) async fn mutation(&self, blob: &BlobName) -> tokio::sync::MutexGuard<'_, ()> {
        self.mutations[usize::from(blob[0]) % self.mutations.len()]
            .lock()
            .await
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
        self.check_chunks(seal).await?;
        let dir = self.path(seal.space, &seal.blob);
        write_atomic(&dir.join(SEALED), &seal.chunks.to_be_bytes()).await
    }

    async fn check_chunks(&self, seal: &BlobSeal) -> BrokerResult<()> {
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
        Ok(())
    }

    pub(crate) async fn check_space(
        &self,
        space: SpaceId,
        inventory: &Inventory,
    ) -> BrokerResult<()> {
        for (&blob, &chunks) in inventory {
            if self.sealed(space, &blob).await? != Some(chunks)
                || self.owner(space, &blob).await?.is_none()
            {
                return Err(BrokerError::not_found());
            }
            self.check_chunks(&BlobSeal {
                space,
                blob,
                chunks,
            })
            .await?;
        }
        Ok(())
    }

    /// Chunk `index` of a sealed blob that has not ended, with the blob's chunk count.
    pub(crate) async fn get(
        &self,
        get: &BlobGet,
        now: Timestamp,
        visibility: &crate::session::Visibility,
    ) -> BrokerResult<BlobChunk> {
        if ended(&self.path(get.space, &get.blob), now).await? {
            return Err(BrokerError::not_found());
        }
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
        // The caller holds the same mutation guard as seal, deletion and the sweep.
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

    async fn sweep<P: rtk_store::JournalApplier>(
        &self,
        primary: &P,
        now: Timestamp,
        appointed: Option<SpaceId>,
        archive: Option<SpaceId>,
    ) -> BrokerResult<()> {
        fn name<const N: usize>(path: &Path) -> Option<[u8; N]> {
            data_encoding::HEXLOWER
                .decode(path.file_name()?.to_str()?.as_bytes())
                .ok()?
                .try_into()
                .ok()
        }
        // One damaged folder must not keep other expired files in the
        // succession inventory. Report the failure after visiting the rest.
        let mut result = Ok(());
        for dir in entries(&self.dir).await? {
            let Some(space) = name(&dir).map(SpaceId::from_bytes) else {
                continue;
            };
            if appointed.is_some_and(|id| id != space) && archive != Some(space) {
                continue;
            }
            let paths = match entries(&dir).await {
                Ok(paths) => paths,
                Err(error) => {
                    result = Err(error);
                    continue;
                }
            };
            for path in paths {
                let Some(blob) = name(&path) else { continue };
                let _guard = self.mutation(&blob).await;
                let removal = match ended(&path, now).await {
                    Ok(true) => self.delete(primary, space, &blob).await,
                    Ok(false) => continue,
                    Err(error) => Err(error),
                };
                if removal.is_err() {
                    result = removal;
                }
            }
        }
        result
    }

    /// Only after owner/burn authorization or an elapsed expiry. First make
    /// the end durable and visible to readers. A crash leaves the sweep a
    /// retryable job even if we already retired the inventory entry.
    pub(crate) async fn delete<P: rtk_store::JournalApplier>(
        &self,
        primary: &P,
        space: SpaceId,
        blob: &BlobName,
    ) -> BrokerResult<()> {
        write_atomic(&self.path(space, blob).join(UNTIL), &0u64.to_be_bytes()).await?;
        record(primary, space, *blob, None).await?;
        rtk_env::failpoint!("blob.after_inventory_delete")
            .map_err(|_| BrokerError::Failed("blob directory removal interrupted"))?;
        match tokio::fs::remove_dir_all(self.path(space, blob)).await {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Err(BrokerError::not_found())
            }
            Err(error) => Err(io(error)),
        }
    }
}

pub(crate) type Inventory = std::collections::BTreeMap<BlobName, u32>;
pub(crate) fn inventory_key() -> rtk_proto::DedupKey {
    crate::wire::state_key("sealed-blobs", &[])
}

/// Keep an independent list of the ciphertexts that a replacement must find.
/// An absent directory on its own is never evidence of a rightful end.
pub(crate) async fn record<P: rtk_store::JournalApplier>(
    primary: &P,
    space: SpaceId,
    blob: BlobName,
    chunks: Option<u32>,
) -> BrokerResult<()> {
    use rtk_store::{ApplyTxn, JournalKind, StateTable};
    let mut tx = primary
        .begin_apply(JournalKind::Authority, rtk_proto::Scope::Space(space), None)
        .await?;
    if tx
        .get_sequenced(StateTable::Registers, rtk_store::pending_transfer())
        .await?
        .is_some()
    {
        return Err(BrokerError::refused(Outcome::Fenced));
    }
    let key = inventory_key();
    let Some(bytes) = tx.get_sequenced(StateTable::Registers, key).await? else {
        // Other space kinds and pre-inventory spaces have no such contract.
        return Ok(());
    };
    let mut index: Inventory = crate::wire::decode(&bytes)?;
    if let Some(chunks) = chunks {
        index.insert(blob, chunks);
    } else {
        index.remove(&blob);
    }
    tx.put_sequenced(StateTable::Registers, key, crate::wire::encode(&index)?)
        .await?;
    tx.commit().await?;
    Ok(())
}
