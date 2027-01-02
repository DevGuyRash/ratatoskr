//! STREAM attachments and bounded ciphertext transfer (§7.9). Blob adapters authenticate the
//! endpoint to the broker; they never receive an attachment key or plaintext.
use crate::endpoint::{Ctx, Endpoint};
use crate::store::Tx;
use crate::{OutboxId, Result, SdkError};
use rtk_crypto::{AttachmentOpener, AttachmentSealer, CHUNK_SIZE, SEALED_CHUNK_SIZE};
use rtk_proto::{Attachment, Signed, files::SequencerKey};
use rtk_types::{HasOutcome, MessageRef, Outcome, SpaceId, Timestamp};
use std::future::Future;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// Authenticated broker blob I/O, supplied by the transport assembler. Each successful put
/// acknowledges durable ciphertext storage. Partial uploads contain no key and are reclaimable
/// by the broker, which also removes a file by itself once its last use has ended.
pub trait BlobTransport: Send + Sync {
    /// The authority's publication, checked by the endpoint, even through a relay.
    fn publication(
        &self,
        _space: SpaceId,
    ) -> impl Future<Output = Result<Signed<SequencerKey>>> + Send {
        async { Err(Outcome::CapabilityAbsent.into()) }
    }
    fn put_cards(
        &self,
        _put: rtk_broker::blob::BlobPut,
    ) -> impl Future<Output = Result<()>> + Send {
        async { Err(Outcome::CapabilityAbsent.into()) }
    }
    fn put(
        &self,
        space: SpaceId,
        hash: [u8; 32],
        index: u32,
        ciphertext: Vec<u8>,
    ) -> impl Future<Output = Result<()>> + Send;
    fn seal(
        &self,
        space: SpaceId,
        hash: [u8; 32],
        chunks: u32,
    ) -> impl Future<Output = Result<()>> + Send;
    /// Fetch through this message's own live use. Adapters without a
    /// protected submission channel cannot serve accepted files.
    fn get_for(
        &self,
        _message: MessageRef,
        _hash: [u8; 32],
        _index: u32,
    ) -> impl Future<Output = Result<Vec<u8>>> + Send {
        async { Err(Outcome::CapabilityAbsent.into()) }
    }
    fn get(
        &self,
        space: SpaceId,
        hash: [u8; 32],
        index: u32,
    ) -> impl Future<Output = Result<Vec<u8>>> + Send;
}
/// Uploaded attachment ready for exactly one space. Its key cannot be logged or serialized;
/// moving it into `Compose.attachments` puts the key only in the sealed message body.
pub struct PreparedAttachment {
    pub(crate) source: Option<MessageRef>,
    pub(crate) space: SpaceId,
    pub(crate) attachment: Attachment,
    /// The ciphertext, while the server could not be reached for its upload (§5.1).
    pub(crate) unsent: Option<Arc<Unsent>>,
}

/// The ciphertext of a file that is not uploaded yet.
pub(crate) struct Unsent {
    file: Mutex<std::fs::File>,
    chunks: u32,
}

/// The number of chunks of each file a queued message still has to upload, by message and file.
const UNSENT: &str = "file-unsent";
/// Their ciphertext, by message, file and number. The key is only in the message.
const UNSENT_CHUNK: &str = "file-unsent-chunk";

fn unsent_key(id: OutboxId, hash: &[u8; 32]) -> Vec<u8> {
    [id.0.as_slice(), hash].concat()
}

/// Keep `unsent` with the queued message `id`, which waits for its upload.
pub(crate) fn keep_unsent(
    tx: &Tx<'_>,
    space: SpaceId,
    id: OutboxId,
    hash: &[u8; 32],
    unsent: &Unsent,
) -> Result<()> {
    let key = unsent_key(id, hash);
    let mut file = unsent
        .file
        .lock()
        .map_err(|_| SdkError::Invalid("attachment file"))?;
    file.seek(SeekFrom::Start(0)).map_err(io_error)?;
    let mut bytes = vec![0; SEALED_CHUNK_SIZE];
    for index in 0..unsent.chunks {
        let count = fill(&mut *file, &mut bytes)?;
        tx.put(
            UNSENT_CHUNK,
            &[key.as_slice(), &index.to_be_bytes()].concat(),
            serde_bytes::Bytes::new(&bytes[..count]),
        )?;
    }
    tx.put(UNSENT, &key, &unsent.chunks)?;
    tx.put(
        crate::derivation::HELD_FILES,
        &crate::derivation::held_files_key(space, id),
        &id,
    )
}

/// Whether the queued message `id` still has files to upload.
pub(crate) fn has_unsent(tx: &Tx<'_>, id: OutboxId) -> Result<bool> {
    Ok(!tx.scan::<u32>(UNSENT, &id.0)?.is_empty())
}

/// Drop what the message `id` still had to upload. It was uploaded, or the message ended.
pub(crate) fn forget_unsent(tx: &Tx<'_>, space: SpaceId, id: OutboxId) -> Result<()> {
    if !has_unsent(tx, id)? {
        return Ok(());
    }
    tx.delete_prefix(UNSENT, &id.0)?;
    tx.delete_prefix(UNSENT_CHUNK, &id.0)?;
    tx.delete(crate::derivation::COPY_RETRY, &id.0)?;
    tx.delete(
        crate::derivation::HELD_FILES,
        &crate::derivation::held_files_key(space, id),
    )
}

/// Whether `error` says that the server was not reached, and nothing about the file.
pub(crate) fn unreachable(error: &SdkError) -> bool {
    matches!(
        error.outcome(),
        Outcome::TargetUnavailable | Outcome::TimedOut | Outcome::OutcomeUnknown { .. }
    )
}

/// A stored copy inherits its source's end (§7.9). It cannot replace that
/// end with another, even when both would separately satisfy the floor.
pub(crate) fn require_unset_end(attachment: &Attachment) -> Result<()> {
    if attachment.expires_at.is_some() || attachment.expires_after.is_some() {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Delivery,
            "cannot replace a file end",
            outcome = Outcome::PolicyDenied
        );
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

impl PreparedAttachment {
    /// The attachment of `source` as it is, for a copy inside the same space (§7.3).
    pub(crate) fn shared(source: MessageRef, attachment: &Attachment) -> Self {
        copy_prepared(&Self {
            source: Some(source),
            space: source.space,
            attachment: Attachment {
                expires_after: attachment.expires_after,
                expires_at: attachment.expires_at,
                name: attachment.name.clone(),
                media_type: attachment.media_type.clone(),
                size: attachment.size,
                sealed: rtk_crypto::SealedAttachment {
                    key: rtk_crypto::AttachmentKey::from_bytes(
                        *attachment.sealed.key.expose_secret(),
                    ),
                    ciphertext_hash: attachment.sealed.ciphertext_hash,
                },
            },
            unsent: None,
        })
    }
    /// The deadline goes only to members and the sequencer at submission.
    pub fn expire_at(mut self, at: Timestamp) -> Result<Self> {
        require_unset_end(&self.attachment)?;
        self.attachment.expires_at = Some(at);
        Ok(self)
    }

    /// Measure the file's own end from message acceptance.
    pub fn expire_after(mut self, duration: rtk_types::DurationMs) -> Result<Self> {
        require_unset_end(&self.attachment)?;
        if duration == rtk_types::DurationMs::ZERO {
            return Err(Outcome::PolicyDenied.into());
        }
        self.attachment.expires_after = Some(duration);
        Ok(self)
    }

    /// Non-secret metadata for presentation.
    pub fn info(&self) -> AttachmentInfo {
        AttachmentInfo::of(&self.attachment)
    }
}
pub use rtk_delivery::AttachmentInfo;

/// Check a proposed attachment without preparing a ciphertext upload.
pub fn validate_metadata(name: &str, media_type: &str) -> Result<()> {
    if name.len() > 255
        || media_type.len() > 255
        || name.chars().any(char::is_control)
        || media_type.chars().any(char::is_control)
    {
        return Err(Outcome::Malformed.into());
    }
    Ok(())
}

fn io_error(_: std::io::Error) -> SdkError {
    Outcome::TargetUnavailable.into()
}
fn fill(reader: &mut impl Read, buffer: &mut [u8]) -> Result<usize> {
    let mut used = 0;
    while used < buffer.len() {
        let count = reader.read(&mut buffer[used..]).map_err(io_error)?;
        if count == 0 {
            break;
        }
        used += count;
    }
    Ok(used)
}

/// The length the last chunk of an attachment is padded to, with zeros (§5): `tail` bytes of it
/// end the `size` bytes of content. Buckets divide the chunk, so padding never adds a chunk.
fn padded_tail(size: u64, tail: usize, buckets: &[u32]) -> Result<usize> {
    let size = usize::try_from(size).map_err(|_| SdkError::Outcome(Outcome::Overloaded))?;
    let padded = rtk_proto::SizeBucket::choose(size, buckets)
        .and_then(|bucket| usize::try_from(bucket.0).ok())
        .ok_or(SdkError::Outcome(Outcome::Overloaded))?;
    Ok(tail + (padded - size))
}

/// How many bytes of content the last chunk of an attachment of `size` bytes holds.
fn tail(size: u64) -> usize {
    match size {
        0 => 0,
        size => ((size - 1) % CHUNK_SIZE as u64) as usize + 1,
    }
}

/// Whether the last sealed chunk can hold its content: that many bytes, and padding.
fn last_chunk_fits(size: u64, sealed: usize) -> bool {
    (tail(size) + 16..=SEALED_CHUNK_SIZE).contains(&sealed)
}

/// Take the padding off the opened last chunk.
fn unpad(mut plain: Zeroizing<Vec<u8>>, size: u64) -> Result<Zeroizing<Vec<u8>>> {
    if plain
        .get(tail(size)..)
        .is_none_or(|rest| rest.iter().any(|byte| *byte != 0))
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    plain.truncate(tail(size));
    Ok(plain)
}

const KEY: &str = "file-sequencer-key";
const REFRESH: &str = "refresh-file-key";

pub(crate) fn stale(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    tx.put(REFRESH, space.as_bytes(), &true)
}

pub(crate) fn sealing_key(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<SequencerKey>> {
    if ctx.tx.exists(REFRESH, space.as_bytes())? {
        return Ok(None);
    }
    let key: Option<SequencerKey> = ctx.tx.get(KEY, space.as_bytes())?;
    let current = crate::facts::sequencer_generation(ctx.tx, space)?;
    let broker = rtk_proto::BrokerId::from_key(&crate::succession::retention_key(ctx, space)?);
    Ok(key.filter(|k| {
        k.space == space
            && k.broker == broker
            && current.is_none_or(|high| high <= k.generation)
            && k.starts <= ctx.clock
            && ctx.clock < k.expires
    }))
}

const CACHE: &str = "attachment-ciphertext-cache";
const VERIFIED: &str = "attachment-ciphertext-verified";
const RANGE: &str = "attachment-range-progress";

fn cache_key(message: MessageRef, attachment: usize) -> Result<Vec<u8>> {
    let mut key = crate::store::seq_key(message.space, message.seq);
    key.extend_from_slice(message.header_digest.as_bytes());
    key.extend_from_slice(
        &u32::try_from(attachment)
            .map_err(|_| SdkError::Outcome(Outcome::Malformed))?
            .to_be_bytes(),
    );
    Ok(key)
}

pub(crate) fn check_deadline(
    record: &crate::space::SpaceRecord,
    retention: rtk_types::RetentionClass,
    at: Timestamp,
    sent: Timestamp,
    hide_until_floor: bool,
) -> Result<()> {
    let class = rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::AtTime { at }]),
        hide_until_floor,
    };
    crate::space_management::check_send(record, &class)?;
    rtk_retention::policy::check_attachment_floor(retention, sent, Some(at), hide_until_floor)?;
    Ok(())
}

const EXPIRY: &str = "attachment-expiry";
// A file end removes cached ciphertext and resumable transfer state.
// Keep the exact authenticated body for §9.4 until the message burns.
pub(crate) fn expire(tx: &Tx<'_>, now: Timestamp) -> Result<()> {
    while let Some((key, (at, cache))) = tx
        .scan_after::<(Timestamp, Vec<u8>)>(EXPIRY, &[], None, 1)?
        .pop()
    {
        if at > now {
            break;
        }
        tx.delete(EXPIRY, &key)?;
        tx.delete_prefix(CACHE, &cache)?;
        tx.delete(VERIFIED, &cache)?;
        tx.delete(RANGE, &cache)?;
    }
    Ok(())
}

fn read_gate(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    deadline: Option<Timestamp>,
) -> Result<std::result::Result<(), Outcome>> {
    crate::succession::retention_route(ctx.tx, message)?;
    if deadline.is_some_and(|at| at <= ctx.clock) {
        return Ok(Err(Outcome::TargetBurned));
    }
    let space = crate::space::load(ctx.tx, message.space)?;
    if !space.policy.holds_at(ctx.principal()?, "read", ctx.now) {
        return Ok(Err(Outcome::NotVisible));
    }
    // A bundle showed the text before this device had the burns that might end the file (§5.1).
    let stale = crate::InboxState::Held(Outcome::OfflineStale);
    if crate::dispatch::inbox_entry(ctx.tx, message)?.is_some_and(|entry| entry.state == stale) {
        return Ok(Err(Outcome::OfflineStale));
    }
    crate::dispatch::retention_gate(ctx, message)
}

pub(crate) fn copy_source(
    ctx: &mut Ctx<'_>,
    source: MessageRef,
    index: usize,
    destination: SpaceId,
    max_bytes: u64,
) -> Result<std::result::Result<Attachment, Outcome>> {
    if source.space != destination {
        return Err(Outcome::PolicyDenied.into());
    }
    let (original, once) = match attachment(ctx, source, index)? {
        Ok(original) => original,
        Err(outcome) => return Ok(Err(outcome)),
    };
    if once {
        return Ok(Err(Outcome::PolicyDenied));
    }
    if original.size > max_bytes {
        return Ok(Err(Outcome::Overloaded));
    }
    // An in-space copy is a quote of the attachment: the author's quote policy and
    // any published narrowing apply (§6.7, §12.9).
    let held = crate::receive::held(ctx.tx, source)?;
    let body = crate::receive::held_body(ctx.tx, &held)?;
    crate::derivation::quote_consent(ctx, source, held.sender, &body)?;
    Ok(Ok(original))
}

fn attachment(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    index: usize,
) -> Result<std::result::Result<(Attachment, bool), Outcome>> {
    if let Err(outcome) = read_gate(ctx, message, None)? {
        return Ok(Err(outcome));
    }
    let held = crate::receive::message(ctx.tx, message.space, message.seq)?
        .filter(|held| held.reference() == message && held.has_content())
        .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
    let mut body = crate::receive::held_body(ctx.tx, &held)?;
    if index >= body.attachments.len() {
        return Err(Outcome::NotFound.into());
    }
    let mut selected = body.attachments.swap_remove(index);
    selected.expires_at = selected.deadline(held.annotation.statement.delivered_at);
    selected.expires_after = None;
    if selected.expires_at.is_some_and(|at| at <= ctx.clock) {
        return Ok(Err(Outcome::TargetBurned));
    }
    Ok(Ok((
        selected,
        held.header.statement.burn_class.is_per_principal(),
    )))
}

pub(crate) fn clear_cache(tx: &crate::store::Tx<'_>, message: MessageRef) -> Result<()> {
    let prefix = crate::store::seq_key(message.space, message.seq);
    tx.delete_prefix(CACHE, &prefix)?;
    tx.delete_prefix(VERIFIED, &prefix)?;
    tx.delete_prefix(RANGE, &prefix)
}
impl Endpoint {
    /// Verify the complete ciphertext once, retain only ciphertext, and decrypt the STREAM
    /// chunks covering this bounded range. The cache is erased with the controlled copy.
    pub async fn read_attachment_range<B: BlobTransport>(
        &self,
        message: MessageRef,
        index: usize,
        offset: u64,
        length: u32,
        blobs: &B,
    ) -> Result<(Zeroizing<Vec<u8>>, u64)> {
        if length > 4 * 1024 * 1024 {
            return Err(Outcome::Malformed.into());
        }
        let end = offset
            .checked_add(u64::from(length))
            .ok_or(SdkError::Outcome(Outcome::Malformed))?;
        let key = cache_key(message, index)?;
        let range_key = key.clone();
        let (selected, once) = self
            .run_changed(move |ctx| {
                let (attachment, once) = match attachment(ctx, message, index)? {
                    Ok(attachment) => attachment,
                    Err(outcome) => return Ok(Err(outcome)),
                };
                if end > attachment.size {
                    return Err(Outcome::NotFound.into());
                }
                Ok(Ok((attachment, once)))
            })
            .await?
            .map_err(SdkError::Outcome)?;
        let deadline = selected.expires_at;
        let total = selected.size;
        if length == 0 {
            return Ok((Zeroizing::new(Vec::new()), total));
        }
        let marker = key.clone();
        let cached = !once
            && self
                .run(move |ctx| ctx.tx.get::<[u8; 32]>(VERIFIED, &marker))
                .await?
                == Some(selected.sealed.ciphertext_hash);
        let count = selected.size.max(1).div_ceil(CHUNK_SIZE as u64);
        if !cached {
            let mut hash = rtk_crypto::Sha256Stream::new();
            for chunk in 0..count {
                let index =
                    u32::try_from(chunk).map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
                let bytes = blobs
                    .get_for(message, selected.sealed.ciphertext_hash, index)
                    .await?;
                let fits = if chunk + 1 == count {
                    last_chunk_fits(selected.size, bytes.len())
                } else {
                    bytes.len() == SEALED_CHUNK_SIZE
                };
                if !fits {
                    return Err(Outcome::HeaderMismatch.into());
                }
                hash.update(&bytes);
                let mut chunk_key = key.clone();
                chunk_key.extend_from_slice(&index.to_be_bytes());
                self.run_changed(move |ctx| {
                    if let Err(outcome) = read_gate(ctx, message, deadline)? {
                        return Ok(Err(outcome));
                    }
                    ctx.tx.put(CACHE, &chunk_key, &bytes)?;
                    Ok(Ok(()))
                })
                .await?
                .map_err(SdkError::Outcome)?;
            }
            if hash.finish() != selected.sealed.ciphertext_hash {
                let prefix = key.clone();
                self.run(move |ctx| {
                    ctx.tx.delete_prefix(CACHE, &prefix)?;
                    ctx.tx.delete(VERIFIED, &prefix)
                })
                .await?;
                return Err(Outcome::DecryptFailed.into());
            }
            let marker = key.clone();
            let digest = selected.sealed.ciphertext_hash;
            self.run_changed(move |ctx| {
                if let Err(outcome) = read_gate(ctx, message, deadline)? {
                    return Ok(Err(outcome));
                }
                ctx.tx.put(VERIFIED, &marker, &digest)?;
                Ok(Ok(()))
            })
            .await?
            .map_err(SdkError::Outcome)?;
        }
        let first = offset / CHUNK_SIZE as u64;
        let last = (end - 1) / CHUNK_SIZE as u64;
        let mut plain = Zeroizing::new(Vec::with_capacity(length as usize));
        for chunk in first..=last {
            let index = u32::try_from(chunk).map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
            let mut chunk_key = key.clone();
            chunk_key.extend_from_slice(&index.to_be_bytes());
            // The whole ciphertext was verified and cached, and the cache is cleared with its
            // marker: a chunk that is missing is a fault of this endpoint's storage.
            let bytes: Vec<u8> = self
                .run(move |ctx| {
                    if let Some(at) = deadline
                        && at <= ctx.clock
                    {
                        return Ok(Err(Outcome::TargetBurned));
                    }
                    Ok(Ok(ctx.tx.require(CACHE, &chunk_key, "attachment chunk")?))
                })
                .await?
                .map_err(SdkError::Outcome)?;
            let secret =
                rtk_crypto::AttachmentKey::from_bytes(*selected.sealed.key.expose_secret());
            let opened = self
                .pool
                .submit(move || {
                    rtk_crypto::open_attachment_chunk(&secret, index, chunk + 1 == count, &bytes)
                        .map(Zeroizing::new)
                })?
                .await??;
            let start = offset.saturating_sub(chunk * CHUNK_SIZE as u64) as usize;
            let stop = usize::try_from((end - chunk * CHUNK_SIZE as u64).min(opened.len() as u64))
                .map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
            plain.extend_from_slice(
                opened
                    .get(start..stop)
                    .ok_or(SdkError::Outcome(Outcome::HeaderMismatch))?,
            );
        }
        self.run_changed(move |ctx| {
            if let Err(outcome) = read_gate(ctx, message, deadline)? {
                return Ok(Err(outcome));
            }
            if once {
                let (next, ordinal) = ctx
                    .tx
                    .get::<(u64, u32)>(RANGE, &range_key)?
                    .unwrap_or((0, 0));
                if next != offset {
                    return Ok(Err(Outcome::PolicyDenied));
                }
                let base = u64::try_from(index)
                    .map_err(|_| SdkError::Outcome(Outcome::Malformed))?
                    .checked_add(1)
                    .ok_or(SdkError::Outcome(Outcome::Malformed))?;
                let part = if ordinal == 0 {
                    base
                } else {
                    (base << 32) | u64::from(ordinal)
                };
                if let Err(outcome) = crate::dispatch::component(ctx, message, part)? {
                    return Ok(Err(outcome));
                }
                ctx.tx.put(
                    RANGE,
                    &range_key,
                    &(
                        end,
                        ordinal
                            .checked_add(1)
                            .ok_or(SdkError::Outcome(Outcome::Malformed))?,
                    ),
                )?;
            }
            Ok(Ok(()))
        })
        .await?
        .map_err(SdkError::Outcome)?;
        Ok((plain, total))
    }
    /// Encrypt a reader using a fresh per-attachment STREAM key. Only two plaintext chunks
    /// are resident; an owned anonymous temporary file holds ciphertext during hashing/upload.
    /// `max_bytes` is the caller's upload quota, checked before each additional chunk.
    pub async fn prepare_attachment<R: Read + Send + 'static, B: BlobTransport>(
        &self,
        space: SpaceId,
        reader: R,
        name: String,
        media_type: String,
        max_bytes: u64,
        blobs: &B,
    ) -> Result<PreparedAttachment> {
        self.prepare_upload(space, reader, name, media_type, max_bytes, blobs, None)
            .await
    }

    /// The same, but a server that cannot be reached holds nothing up: the ciphertext then stays
    /// on this device with the message it is sent in, and that message goes out after
    /// [`upload_unsent_files`](crate::BrokerClient::upload_unsent_files) (§5.1). `blobs` is `None`
    /// where no server is connected.
    pub async fn prepare_or_queue_attachment<R: Read + Send + 'static, B: BlobTransport>(
        &self,
        space: SpaceId,
        reader: R,
        name: String,
        media_type: String,
        max_bytes: u64,
        blobs: Option<&B>,
    ) -> Result<PreparedAttachment> {
        let (file, attachment, chunks) = self
            .seal_file(space, reader, name, media_type, max_bytes)
            .await?;
        let mut unsent = None;
        let uploaded = match blobs {
            Some(blobs) => {
                let sent = file.try_clone().map_err(io_error)?;
                let hash = attachment.sealed.ciphertext_hash;
                self.upload(space, hash, sent, chunks, blobs, None).await
            }
            None => Err(Outcome::TargetUnavailable.into()),
        };
        match uploaded {
            Err(error) if unreachable(&error) => {
                unsent = Some(Arc::new(Unsent {
                    file: Mutex::new(file),
                    chunks,
                }));
            }
            uploaded => uploaded?,
        }
        Ok(PreparedAttachment {
            space,
            attachment,
            source: None,
            unsent,
        })
    }

    /// Upload the files the queued message `id` still waits with, and let it go.
    pub(crate) async fn upload_unsent<B: BlobTransport>(
        &self,
        space: SpaceId,
        id: OutboxId,
        blobs: &B,
    ) -> Result<()> {
        let files = self
            .run(move |ctx| ctx.tx.scan::<u32>(UNSENT, &id.0))
            .await?;
        for (key, chunks) in files {
            let hash: [u8; 32] = crate::store::exact(&key[id.0.len()..], "unsent file")?;
            for index in 0..chunks {
                let place = [key.as_slice(), &index.to_be_bytes()].concat();
                let chunk = self
                    .run(move |ctx| ctx.tx.get::<serde_bytes::ByteBuf>(UNSENT_CHUNK, &place))
                    .await?;
                // The message ended meanwhile, and its files with it.
                let Some(chunk) = chunk else {
                    return Ok(());
                };
                blobs.put(space, hash, index, chunk.into_vec()).await?;
            }
            blobs.seal(space, hash, chunks).await?;
        }
        self.refresh_file_key(space, blobs).await?;
        self.run_changed(move |ctx| {
            crate::outbox::uploaded(ctx, space, id)?;
            forget_unsent(ctx.tx, space, id)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn prepare_upload<R: Read + Send + 'static, B: BlobTransport>(
        &self,
        space: SpaceId,
        reader: R,
        name: String,
        media_type: String,
        max_bytes: u64,
        blobs: &B,
        cards: Option<rtk_broker::blob::CardPackage>,
    ) -> Result<PreparedAttachment> {
        let (file, attachment, chunks) = self
            .seal_file(space, reader, name, media_type, max_bytes)
            .await?;
        self.upload(
            space,
            attachment.sealed.ciphertext_hash,
            file,
            chunks,
            blobs,
            cards,
        )
        .await?;
        Ok(PreparedAttachment {
            space,
            attachment,
            source: None,
            unsent: None,
        })
    }

    /// Encrypt a file under a key of its own. Its ciphertext stands at its start.
    async fn seal_file<R: Read + Send + 'static>(
        &self,
        space: SpaceId,
        mut reader: R,
        name: String,
        media_type: String,
        max_bytes: u64,
    ) -> Result<(std::fs::File, Attachment, u32)> {
        validate_metadata(&name, &media_type)?;
        let (sealer, buckets) = self
            .run(move |ctx| {
                let record = crate::space::load(ctx.tx, space)?;
                crate::space::require_sendable(&record)?;
                Ok((
                    AttachmentSealer::new(&mut *ctx.rng),
                    record.policy.padding().to_vec(),
                ))
            })
            .await?;
        self.pool
            .submit(move || -> Result<_> {
                let mut sealer = sealer;
                let mut file = tempfile::tempfile().map_err(io_error)?;
                let mut current = Zeroizing::new(vec![0; CHUNK_SIZE]);
                let mut next = Zeroizing::new(vec![0; CHUNK_SIZE]);
                let mut count = fill(&mut reader, &mut current)?;
                let mut size = count as u64;
                let mut chunks = 1u32;
                loop {
                    if size > max_bytes {
                        return Err(Outcome::Overloaded.into());
                    }
                    let following = fill(&mut reader, &mut next)?;
                    if following == 0 {
                        let count = padded_tail(size, count, &buckets)?;
                        let (bytes, sealed) = sealer.seal_final(&current[..count])?;
                        file.write_all(&bytes).map_err(io_error)?;
                        file.seek(SeekFrom::Start(0)).map_err(io_error)?;
                        return Ok((
                            file,
                            Attachment {
                                expires_after: None,
                                expires_at: None,
                                sealed,
                                size,
                                name,
                                media_type,
                            },
                            chunks,
                        ));
                    }
                    size = size
                        .checked_add(following as u64)
                        .ok_or(SdkError::Outcome(Outcome::Overloaded))?;
                    if size > max_bytes {
                        return Err(Outcome::Overloaded.into());
                    }
                    file.write_all(&sealer.seal_chunk(&current[..count])?)
                        .map_err(io_error)?;
                    std::mem::swap(&mut current, &mut next);
                    // What is left of the chunk before is not what the last one is padded with.
                    current[following..].fill(0);
                    count = following;
                    chunks = chunks
                        .checked_add(1)
                        .ok_or(SdkError::Outcome(Outcome::Overloaded))?;
                }
            })?
            .await?
    }

    /// Refresh the key used for live submissions and outgoing bundles.
    pub async fn refresh_file_key<B: BlobTransport>(
        &self,
        space: SpaceId,
        blobs: &B,
    ) -> Result<()> {
        let signed = blobs.publication(space).await?;
        self.install_file_key(space, signed).await
    }

    pub(crate) async fn install_file_key(
        &self,
        space: SpaceId,
        signed: Signed<SequencerKey>,
    ) -> Result<()> {
        self.run(move |ctx| {
            let last: Option<SequencerKey> = ctx.tx.get(KEY, space.as_bytes())?;
            let generation = signed.statement.generation;
            if crate::facts::sequencer_generation(ctx.tx, space)?
                .is_some_and(|high| high > generation)
            {
                return Err(Outcome::PolicyInputStale.into());
            }
            let key = SequencerKey::verify_for_sealing(
                &signed,
                // Files of a retired log stay with whoever keeps that log (§18.4).
                &crate::succession::retention_key(ctx, space)?,
                space,
                generation,
                last.as_ref(),
                ctx.clock,
            )?;
            ctx.tx.delete(REFRESH, space.as_bytes())?;
            ctx.tx.put(KEY, space.as_bytes(), &key)
        })
        .await
    }

    async fn upload<B: BlobTransport>(
        &self,
        space: SpaceId,
        hash: [u8; 32],
        mut file: std::fs::File,
        chunks: u32,
        blobs: &B,
        cards: Option<rtk_broker::blob::CardPackage>,
    ) -> Result<()> {
        for index in 0..chunks {
            let (returned, bytes) = self
                .pool
                .submit(move || -> Result<_> {
                    let mut bytes = vec![0; SEALED_CHUNK_SIZE];
                    let count = fill(&mut file, &mut bytes)?;
                    bytes.truncate(count);
                    Ok((file, bytes))
                })?
                .await??;
            file = returned;
            if let Some(cards) = &cards {
                blobs
                    .put_cards(rtk_broker::blob::BlobPut {
                        space,
                        blob: hash,
                        index,
                        chunk: bytes,
                        cards: Some(cards.clone()),
                    })
                    .await?;
            } else {
                blobs.put(space, hash, index, bytes).await?;
            }
        }
        blobs.seal(space, hash, chunks).await?;
        if cards.is_none() {
            self.refresh_file_key(space, blobs).await?;
        }
        Ok(())
    }

    /// Copy a stored attachment into a new message of the same space (§7.9): the original's
    /// complete STREAM is authenticated chunk by chunk while it is resealed under a fresh key, so
    /// the copy shares no key or ciphertext with its source and burns independently of it. Only
    /// one plaintext chunk is resident. The prepared copy carries its source into the new
    /// message's lineage, inheriting burn and retention classes (§6.6, §8.8). Copying into another
    /// space is a managed derivative and goes through a cross-post, never this path.
    #[allow(clippy::too_many_arguments)]
    pub async fn copy_stored_attachment<B: BlobTransport>(
        &self,
        source: MessageRef,
        index: usize,
        destination: SpaceId,
        name: String,
        media_type: String,
        max_bytes: u64,
        blobs: &B,
    ) -> Result<PreparedAttachment> {
        validate_metadata(&name, &media_type)?;
        let (original, sealer, buckets) = self
            .run_changed(move |ctx| {
                let original = match copy_source(ctx, source, index, destination, max_bytes)? {
                    Ok(original) => original,
                    Err(outcome) => return Ok(Err(outcome)),
                };
                let record = crate::space::load(ctx.tx, destination)?;
                crate::space::require_sendable(&record)?;
                Ok(Ok((
                    original,
                    AttachmentSealer::new(&mut *ctx.rng),
                    record.policy.padding().to_vec(),
                )))
            })
            .await?
            .map_err(SdkError::Outcome)?;
        let hash = original.sealed.ciphertext_hash;
        let size = original.size;
        let chunks = u32::try_from(size.max(1).div_ceil(CHUNK_SIZE as u64))
            .map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
        let mut opener = AttachmentOpener::new(&original.sealed.key, hash);
        let mut sealer = sealer;
        let mut file = self
            .pool
            .submit(|| tempfile::tempfile().map_err(io_error))?
            .await??;
        let mut sealed = None;
        for chunk in 0..chunks {
            let ciphertext = blobs.get_for(source, hash, chunk).await?;
            let last = chunk + 1 == chunks;
            let fits = if last {
                last_chunk_fits(size, ciphertext.len())
            } else {
                ciphertext.len() == SEALED_CHUNK_SIZE
            };
            if !fits {
                return Err(Outcome::HeaderMismatch.into());
            }
            if last {
                let (returned, value) = self
                    .pool
                    .submit(move || -> Result<_> {
                        let mut plain =
                            unpad(Zeroizing::new(opener.open_final(&ciphertext)?), size)?;
                        let padded = padded_tail(size, plain.len(), &buckets)?;
                        plain.resize(padded, 0);
                        let (bytes, value) = sealer.seal_final(&plain)?;
                        file.write_all(&bytes).map_err(io_error)?;
                        file.seek(SeekFrom::Start(0)).map_err(io_error)?;
                        Ok((file, value))
                    })?
                    .await??;
                file = returned;
                sealed = Some(value);
                break;
            }
            let (returned, next_opener, next_sealer) = self
                .pool
                .submit(move || -> Result<_> {
                    let plain = Zeroizing::new(opener.open_chunk(&ciphertext)?);
                    file.write_all(&sealer.seal_chunk(&plain)?)
                        .map_err(io_error)?;
                    Ok((file, opener, sealer))
                })?
                .await??;
            file = returned;
            opener = next_opener;
            sealer = next_sealer;
        }
        let sealed = sealed.ok_or(SdkError::Outcome(Outcome::HeaderMismatch))?;
        // The source authenticated completely; it must still be readable before the copy is
        // uploaded where other members can fetch it.
        let deadline = original.expires_at;
        self.run_changed(move |ctx| read_gate(ctx, source, deadline))
            .await?
            .map_err(SdkError::Outcome)?;
        self.upload(
            destination,
            sealed.ciphertext_hash,
            file,
            chunks,
            blobs,
            None,
        )
        .await?;
        Ok(PreparedAttachment {
            source: Some(source),
            space: destination,
            unsent: None,
            attachment: Attachment {
                expires_after: None,
                expires_at: deadline,
                sealed,
                size,
                name,
                media_type,
            },
        })
    }

    /// Retrieve and authenticate an attachment. No plaintext is returned until the final
    /// STREAM flag, index sequence and complete ciphertext hash have all verified. A
    /// per-principal message needs a recorded broker claim before transfer. Mark the
    /// part presented only after authentication so interrupted transfers can resume.
    pub async fn read_attachment<B: BlobTransport>(
        &self,
        message: MessageRef,
        index: usize,
        max_bytes: u64,
        blobs: &B,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let (attachment, once) = self
            .run_changed(move |ctx| {
                let (attachment, once) = match attachment(ctx, message, index)? {
                    Ok(attachment) => attachment,
                    Err(outcome) => return Ok(Err(outcome)),
                };
                if attachment.size > max_bytes {
                    return Ok(Err(Outcome::Overloaded));
                }
                Ok(Ok((attachment, once)))
            })
            .await?
            .map_err(SdkError::Outcome)?;
        let plaintext = self
            .fetch_sealed(
                message.space,
                Some(message),
                &attachment.sealed,
                attachment.size,
                blobs,
            )
            .await?;
        let visible = self
            .run_changed(move |ctx| read_gate(ctx, message, attachment.expires_at))
            .await?;
        visible.map_err(SdkError::Outcome)?;
        if once {
            self.dispatch_part(message, (index as u64).saturating_add(1))
                .await?;
        }
        Ok(plaintext)
    }

    /// Fetch what was sealed as one blob of `space`, with its complete STREAM authenticated.
    pub(crate) async fn fetch_sealed<B: BlobTransport>(
        &self,
        space: SpaceId,
        message: Option<MessageRef>,
        sealed: &rtk_crypto::SealedAttachment,
        size: u64,
        blobs: &B,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let count = size.max(1).div_ceil(CHUNK_SIZE as u64);
        let mut opener = AttachmentOpener::new(&sealed.key, sealed.ciphertext_hash);
        let mut plaintext = Zeroizing::new(Vec::new());
        for index in 0..count {
            let chunk = u32::try_from(index).map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
            let bytes = match message {
                Some(message) => {
                    blobs
                        .get_for(message, sealed.ciphertext_hash, chunk)
                        .await?
                }
                None => blobs.get(space, sealed.ciphertext_hash, chunk).await?,
            };
            if bytes.len() > SEALED_CHUNK_SIZE {
                return Err(Outcome::Malformed.into());
            }
            if index + 1 == count {
                let last = self
                    .pool
                    .submit(move || opener.open_final(&bytes).map(Zeroizing::new))?
                    .await??;
                plaintext.extend_from_slice(&unpad(last, size)?);
                break;
            }
            let (returned, bytes) = self
                .pool
                .submit(move || -> Result<_> {
                    let plain = opener.open_chunk(&bytes)?;
                    Ok((opener, Zeroizing::new(plain)))
                })?
                .await??;
            opener = returned;
            plaintext.extend_from_slice(&bytes);
        }
        if plaintext.len() as u64 != size {
            return Err(Outcome::HeaderMismatch.into());
        }
        Ok(plaintext)
    }
}

pub(crate) fn deletion_due(ctx: &Ctx<'_>, key: &[u8]) -> Result<bool> {
    Ok(ctx
        .tx
        .get::<(Timestamp, u64)>(DELETE_RETRY, key)?
        .is_none_or(|(until, _)| until <= ctx.now))
}

pub(crate) fn defer_deletion(ctx: &Ctx<'_>, key: &[u8]) -> Result<()> {
    let seconds = ctx
        .tx
        .get::<(Timestamp, u64)>(DELETE_RETRY, key)?
        .map_or(4, |(_, previous)| previous.saturating_mul(2).min(3600));
    let until = ctx
        .now
        .saturating_add(rtk_types::DurationMs::from_secs(seconds));
    ctx.tx.put(DELETE_RETRY, key, &(until, seconds))
}

pub(crate) fn clear_deletion_retry(ctx: &Ctx<'_>, key: &[u8]) -> Result<()> {
    ctx.tx.delete(DELETE_RETRY, key)
}

const DELETE_RETRY: &str = "attachment-delete-retry";
pub(crate) fn record(
    ctx: &Ctx<'_>,
    message: MessageRef,
    body: &rtk_proto::SealedBody,
) -> Result<()> {
    let tx = ctx.tx;
    if body.attachments.is_empty() {
        return Ok(());
    }
    let accepted = crate::receive::held(tx, message)?
        .annotation
        .statement
        .delivered_at;
    for (index, file) in body.attachments.iter().enumerate() {
        if let Some(at) = file.deadline(accepted) {
            let cache = cache_key(message, index)?;
            let mut key = at.as_millis().to_be_bytes().to_vec();
            key.extend_from_slice(&cache);
            tx.put(EXPIRY, &key, &(at, cache))?;
        }
    }
    expire(tx, ctx.clock)?;
    Ok(())
}

pub(crate) fn copy_prepared(value: &PreparedAttachment) -> PreparedAttachment {
    let a = &value.attachment;
    PreparedAttachment {
        source: value.source,
        space: value.space,
        attachment: Attachment {
            expires_after: a.expires_after,
            expires_at: a.expires_at,
            name: a.name.clone(),
            media_type: a.media_type.clone(),
            size: a.size,
            sealed: rtk_crypto::SealedAttachment {
                key: rtk_crypto::AttachmentKey::from_bytes(*a.sealed.key.expose_secret()),
                ciphertext_hash: a.sealed.ciphertext_hash,
            },
        },
        unsent: value.unsent.clone(),
    }
}

impl crate::BrokerClient {
    /// Upload the files that queued messages kept on this device while the server could not be
    /// reached, and send those messages (§5.1).
    pub async fn upload_unsent_files(&self) -> Result<()> {
        let scope = self.successor_space;
        let spaces = self
            .endpoint
            .run(move |ctx| {
                let route = crate::succession::Route::load(ctx, scope)?.0;
                let mut spaces = std::collections::BTreeSet::new();
                for (key, id) in ctx
                    .tx
                    .scan::<OutboxId>(crate::derivation::HELD_FILES, &[])?
                {
                    let space = &key[..key.len().saturating_sub(id.0.len())];
                    let space = SpaceId::from_bytes(crate::store::exact(space, "held files")?);
                    if route.serves(space) && has_unsent(ctx.tx, id)? {
                        spaces.insert(space);
                    }
                }
                Ok(spaces)
            })
            .await?;
        let mut failure = None;
        for space in spaces {
            let done = self
                .endpoint
                .complete_held_files(space, rtk_proto::MAX_BUNDLE_LEN as u64, self)
                .await;
            self.flush();
            failure = failure.or(done.err());
        }
        failure.map_or(Ok(()), Err)
    }

    async fn ask_chunk(
        &self,
        message: MessageRef,
        hash: [u8; 32],
        index: u32,
    ) -> Result<rtk_broker::blob::BlobChunk> {
        let space = message.space;
        let request = self
            .endpoint
            .run(move |ctx| {
                let key = sealing_key(ctx, space)?.ok_or(Outcome::PolicyInputStale)?;
                rtk_broker::sequencer_key::FileRead::seal(
                    key,
                    ctx.inner.device,
                    message,
                    rtk_broker::blob::BlobGet {
                        space,
                        blob: hash,
                        index,
                    },
                )
                .map_err(|e| SdkError::Outcome(e.outcome()))
            })
            .await?;
        self.request(&request, std::time::Duration::from_secs(10))
            .await
    }
}

impl BlobTransport for crate::BrokerClient {
    async fn publication(&self, space: SpaceId) -> Result<Signed<SequencerKey>> {
        let reply: rtk_broker::wire::Accepted = self
            .request(
                &rtk_broker::sequencer_key::KeyRequest { space },
                std::time::Duration::from_secs(10),
            )
            .await?;
        Ok(rtk_codec::from_slice(
            &reply.data.ok_or(Outcome::PolicyInputStale)?,
        )?)
    }
    async fn seal(
        &self,
        space: rtk_types::SpaceId,
        hash: [u8; 32],
        chunks: u32,
    ) -> crate::Result<()> {
        self.request(
            &rtk_broker::blob::BlobSeal {
                space,
                blob: hash,
                chunks,
            },
            std::time::Duration::from_secs(10),
        )
        .await
        .map(|_: rtk_broker::wire::Accepted| ())
    }
    async fn put_cards(&self, put: rtk_broker::blob::BlobPut) -> Result<()> {
        self.request(&put, std::time::Duration::from_secs(10))
            .await
            .map(|_: rtk_broker::wire::Accepted| ())
    }
    async fn put(
        &self,
        space: rtk_types::SpaceId,
        hash: [u8; 32],
        index: u32,
        ciphertext: Vec<u8>,
    ) -> crate::Result<()> {
        self.request(
            &rtk_broker::blob::BlobPut {
                cards: None,
                space,
                blob: hash,
                index,
                chunk: ciphertext,
            },
            std::time::Duration::from_secs(10),
        )
        .await
        .map(|_: rtk_broker::wire::Accepted| ())
    }

    async fn get_for(&self, message: MessageRef, hash: [u8; 32], index: u32) -> Result<Vec<u8>> {
        let space = message.space;
        // Text and files are one view, and opening a file first starts it too (§8.4).
        // A range starts by authenticating the whole ciphertext. Recheck the
        // existing attempt then, so an overtaken reader can start over later.
        if index == 0 || self.endpoint.needs_file_claim(message).await? {
            self.claim_view(message).await?;
        }
        let held = self
            .endpoint
            .run(move |ctx| sealing_key(ctx, space))
            .await?;
        if held.is_none() {
            self.endpoint.refresh_file_key(space, self).await?;
        }
        let mut answer = self.ask_chunk(message, hash, index).await;
        // The server answers a request under a key from before its restart like one for a file it
        // does not have. One under its current key decides.
        if held.is_some()
            && matches!(&answer, Err(error) if error.outcome() == Outcome::NotFound)
            && self.endpoint.refresh_file_key(space, self).await.is_ok()
            && self
                .endpoint
                .run(move |ctx| sealing_key(ctx, space))
                .await?
                != held
        {
            answer = self.ask_chunk(message, hash, index).await;
        }
        let chunk = match answer {
            Err(error)
                if error.outcome() == Outcome::NotFound
                    && self.endpoint.lost_files(space).await?.is_some() =>
            {
                return Err(SdkError::RecoveryStep {
                    outcome: Outcome::NotFound,
                    reason: "This conversation moved to a new server, and not all of its files came along. This one may be lost. Ask whoever shared it to share it again.",
                });
            }
            answer => answer?,
        };
        if chunk.blob != hash || chunk.index != index {
            return Err(Outcome::HeaderMismatch.into());
        }
        Ok(chunk.chunk)
    }

    async fn get(
        &self,
        space: rtk_types::SpaceId,
        hash: [u8; 32],
        index: u32,
    ) -> crate::Result<Vec<u8>> {
        self.request(
            &rtk_broker::blob::BlobGet {
                space,
                blob: hash,
                index,
            },
            std::time::Duration::from_secs(10),
        )
        .await
        .map(|chunk: rtk_broker::blob::BlobChunk| chunk.chunk)
    }
}
