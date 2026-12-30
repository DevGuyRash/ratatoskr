use super::*;
use rtk_api::dto::{
    BlobRequest, BlobStatus, BlobWriteRequest, BundleExportRequest, BundleImportRequest,
    CompletedTransfer, Empty, TransferId,
};
use rtk_env::Clock;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const MAX_STAGED: u64 = 256 * 1024 * 1024;
const MAX_TRANSFERS: usize = 256;
const MAX_NAMESPACE_BYTES: u64 = MAX_STAGED;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TransferMeta {
    size: u64,
    complete: bool,
    created_at: rtk_types::Timestamp,
}

fn created_at() -> rtk_types::Timestamp {
    rtk_env::SystemClock.now()
}

fn hex(id: TransferId) -> String {
    id.0.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn namespace(context: &DispatchContext) -> Result<PathBuf> {
    let digest = crate::api::TRANSFER_SCOPE
        .try_with(|scope| *scope)
        .map_err(|_| Error::refused(Outcome::TargetUnavailable, "authenticated transfer caller"))?;
    let owner: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(context.state_dir.join("transfers").join(owner))
}

fn paths(context: &DispatchContext, id: TransferId) -> Result<(PathBuf, PathBuf)> {
    let dir = namespace(context)?.join(hex(id));
    Ok((dir.join("data"), dir.join("meta")))
}

async fn load_meta(context: &DispatchContext, id: TransferId) -> Result<Option<TransferMeta>> {
    let (_, meta) = paths(context, id)?;
    match tokio::fs::read(meta).await {
        Ok(bytes) => {
            let value: TransferMeta = serde_json::from_slice(&bytes)
                .map_err(|_| Error::malformed("transfer metadata"))?;
            if value.size > MAX_STAGED {
                return Err(Error::malformed("transfer metadata size"));
            }
            if value
                .created_at
                .saturating_add(rtk_types::DurationMs::from_days(1))
                <= created_at()
            {
                // A preview may read this metadata. Leave reclamation to sweep().
                return Ok(None);
            }
            Ok(Some(value))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

async fn write_meta(context: &DispatchContext, id: TransferId, value: &TransferMeta) -> Result<()> {
    let (data, meta) = paths(context, id)?;
    let dir = data
        .parent()
        .ok_or_else(|| Error::malformed("transfer path"))?;
    tokio::fs::create_dir_all(dir).await?;
    let bytes = serde_json::to_vec(value).map_err(|_| Error::malformed("transfer metadata"))?;
    let temporary = meta.with_extension("partial");
    tokio::fs::write(&temporary, bytes).await?;
    tokio::fs::rename(temporary, meta).await?;
    Ok(())
}

fn transfer_bound() -> Error {
    Error::refused(
        Outcome::BoundViolated {
            parameter: rtk_types::Param::BundleMaxSize,
        },
        "staged transfer quota",
    )
}

async fn sweep(root: &Path, now: rtk_types::Timestamp) -> Result<()> {
    let mut owners = tokio::fs::read_dir(root).await?;
    while let Some(owner) = owners.next_entry().await? {
        if !owner.file_type().await?.is_dir() {
            continue;
        }
        let mut uploads = tokio::fs::read_dir(owner.path()).await?;
        while let Some(upload) = uploads.next_entry().await? {
            if !upload.file_type().await?.is_dir() {
                continue;
            }
            let at = match tokio::fs::read(upload.path().join("meta")).await {
                Ok(bytes) => {
                    serde_json::from_slice::<TransferMeta>(&bytes)
                        .map_err(|_| Error::malformed("transfer metadata"))?
                        .created_at
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    // An interrupted first write may leave a directory without metadata.
                    let modified = upload.metadata().await?.modified()?;
                    let millis = modified
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_err(|_| Error::malformed("transfer timestamp"))?
                        .as_millis();
                    rtk_types::Timestamp::from_millis(
                        u64::try_from(millis)
                            .map_err(|_| Error::malformed("transfer timestamp"))?,
                    )
                }
                Err(error) => return Err(error.into()),
            };
            if at.saturating_add(rtk_types::DurationMs::from_days(1)) <= now {
                tokio::fs::remove_dir_all(upload.path()).await?;
            }
        }
    }
    Ok(())
}

async fn quota(context: &DispatchContext, added_count: usize, added_bytes: u64) -> Result<()> {
    let mut uploads = tokio::fs::read_dir(namespace(context)?).await?;
    let mut count = added_count;
    let mut bytes = added_bytes;
    while let Some(upload) = uploads.next_entry().await? {
        if !upload.file_type().await?.is_dir() {
            continue;
        }
        count = count.saturating_add(1);
        match tokio::fs::metadata(upload.path().join("data")).await {
            Ok(data) => bytes = bytes.saturating_add(data.len()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    if count > MAX_TRANSFERS {
        return Err(Error::refused(
            Outcome::Overloaded,
            "staged transfer count quota",
        ));
    }
    if bytes > MAX_NAMESPACE_BYTES {
        return Err(Error::refused(
            Outcome::Overloaded,
            "staged transfer byte quota",
        ));
    }
    Ok(())
}

async fn read_range(path: &Path, offset: u64, length: u32) -> Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let mut file = tokio::fs::File::open(path).await.map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            Error::refused(Outcome::NotFound, "transfer")
        } else {
            Error::from(error)
        }
    })?;
    let end = offset
        .checked_add(length as u64)
        .ok_or_else(|| Error::malformed("transfer range"))?;
    if end > file.metadata().await?.len() {
        return Err(Error::refused(Outcome::NotFound, "transfer range"));
    }
    file.seek(std::io::SeekFrom::Start(offset)).await?;
    let mut bytes = vec![0; length as usize];
    file.read_exact(&mut bytes).await?;
    Ok(bytes)
}

// A transfer's data, metadata and namespace quota change together across API connections.
static TRANSFERS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn prepare_namespace(context: &DispatchContext) -> Result<()> {
    let owner = namespace(context)?;
    let directory = context.state_dir.join("transfers");
    rtk_ipc::ensure_secure_socket_dir(&directory)?;
    sweep(&directory, created_at()).await?;
    rtk_ipc::ensure_secure_socket_dir(&owner)?;
    Ok(())
}

/// Stream new content to the SDK. Existing messages must go through managed copying.
pub(super) async fn reader(
    context: &DispatchContext,
    source: rtk_api::dto::AttachmentSource,
    max: u64,
) -> Result<Box<dyn std::io::Read + Send>> {
    use rtk_api::dto::AttachmentSource;
    match source {
        AttachmentSource::Inline { data } => {
            if data.len() as u64 > max {
                return Err(Error::refused(Outcome::Overloaded, "attachment size bound"));
            }
            Ok(Box::new(std::io::Cursor::new(zeroize::Zeroizing::new(
                data,
            ))))
        }
        AttachmentSource::Staged { upload } => {
            let (file, size) = open_completed(context, upload, max).await?;
            Ok(Box::new(std::io::Read::take(file.into_std().await, size)))
        }
        AttachmentSource::Stored { .. } => Err(Error::refused(
            Outcome::PolicyDenied,
            "stored attachment requires managed copying",
        )),
    }
}

/// Open a caller-owned upload only after its last chunk has committed.
async fn open_completed(
    context: &DispatchContext,
    id: TransferId,
    max: u64,
) -> Result<(tokio::fs::File, u64)> {
    let _operation = TRANSFERS.lock().await;
    let meta = load_meta(context, id)
        .await?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "transfer"))?;
    if !meta.complete {
        return Err(Error::refused(Outcome::PolicyDenied, "incomplete transfer"));
    }
    if meta.size > max {
        return Err(Error::refused(Outcome::Overloaded, "transfer size bound"));
    }
    let (data, _) = paths(context, id)?;
    let file = tokio::fs::File::open(data).await?;
    if file.metadata().await?.len() != meta.size {
        return Err(Error::malformed("transfer size"));
    }
    Ok((file, meta.size))
}

/// Load small, private link factors directly into a zeroizing buffer.
pub(super) async fn read_completed(
    context: &DispatchContext,
    id: TransferId,
    max: u64,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    use tokio::io::AsyncReadExt;
    let (mut file, size) = open_completed(context, id, max).await?;
    let mut bytes = zeroize::Zeroizing::new(vec![0; size as usize]);
    file.read_exact(&mut bytes).await?;
    Ok(bytes)
}

pub(super) async fn stage_bytes(context: &DispatchContext, bytes: &[u8]) -> Result<TransferId> {
    let _operation = TRANSFERS.lock().await;
    prepare_namespace(context).await?;
    quota(context, 1, bytes.len() as u64).await?;
    stage(context, bytes).await
}

// Claim a fresh directory so rollback can never remove a caller's earlier transfer.
async fn stage(context: &DispatchContext, bytes: &[u8]) -> Result<TransferId> {
    let mut id = [0_u8; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut id);
    let id = TransferId(id);
    let (data, _) = paths(context, id)?;
    let size = bytes.len() as u64;
    let dir = data
        .parent()
        .ok_or_else(|| Error::malformed("transfer path"))?;
    tokio::fs::create_dir(dir).await?;
    let result = async {
        let temp = data.with_extension("partial");
        tokio::fs::write(&temp, bytes).await?;
        tokio::fs::rename(temp, &data).await?;
        write_meta(
            context,
            id,
            &TransferMeta {
                size,
                complete: true,
                created_at: created_at(),
            },
        )
        .await
    }
    .await;
    if let Err(error) = result {
        let _ = tokio::fs::remove_dir_all(dir).await;
        return Err(error);
    }
    Ok(id)
}

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let _operation = TRANSFERS.lock().await;
    prepare_namespace(&context).await?;
    match (operation, request) {
        (OperationId::BlobWrite, Request::BlobWrite(input)) => {
            write(operation, input, &context).await
        }
        (OperationId::BlobRead, Request::BlobRead(input)) => read(operation, input, &context).await,
        (OperationId::BlobRemove, Request::BlobRemove(input)) => {
            remove(operation, input, &context).await
        }
        (OperationId::BundleExport, Request::BundleExport(input)) => {
            export(operation, input, &context).await
        }
        (OperationId::BundleImport, Request::BundleImport(input)) => {
            import(operation, input, &context).await
        }
        _ => Err(Error::malformed("transfer operation mismatch")),
    }
}

async fn write(
    operation: OperationId,
    input: BlobWriteRequest,
    context: &DispatchContext,
) -> Result<Value> {
    if input.data.is_empty() && !input.complete {
        return Err(Error::malformed("empty transfer chunk"));
    }
    let (data, _) = paths(context, input.upload)?;
    let current = load_meta(context, input.upload).await?;
    if current.is_none() && input.offset != 0 {
        return Err(Error::refused(Outcome::NotFound, "transfer"));
    }
    let new_transfer = current.is_none();
    let mut meta = current.unwrap_or(TransferMeta {
        size: 0,
        complete: false,
        created_at: created_at(),
    });
    if meta.complete {
        let end = input.offset.checked_add(input.data.len() as u64);
        if end.is_some_and(|end| end <= meta.size)
            && read_range(
                &data,
                input.offset,
                u32::try_from(input.data.len()).map_err(|_| Error::malformed("transfer chunk"))?,
            )
            .await?
                == input.data
        {
            return crate::api::completed(
                operation,
                BlobStatus {
                    upload: input.upload,
                    size: meta.size,
                    complete: true,
                },
            );
        }
        return Err(Error::refused(Outcome::CasConflict, "completed transfer"));
    }
    if input.offset != meta.size {
        if input.offset < meta.size {
            let length =
                u32::try_from(input.data.len()).map_err(|_| Error::malformed("transfer chunk"))?;
            let existing = read_range(&data, input.offset, length).await?;
            if existing == input.data {
                return crate::api::completed(
                    operation,
                    BlobStatus {
                        upload: input.upload,
                        size: meta.size,
                        complete: false,
                    },
                );
            }
        }
        return Err(Error::refused(
            Outcome::CasConflict,
            "non-contiguous transfer offset",
        ));
    }
    let new_size = meta
        .size
        .checked_add(input.data.len() as u64)
        .ok_or_else(transfer_bound)?;
    if new_size > MAX_STAGED {
        return Err(transfer_bound());
    }
    quota(context, usize::from(new_transfer), input.data.len() as u64).await?;
    let dir = data
        .parent()
        .ok_or_else(|| Error::malformed("transfer path"))?;
    tokio::fs::create_dir_all(dir).await?;
    use tokio::io::AsyncWriteExt;
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&data)
        .await?;
    // A crash after the data fsync and before metadata replacement may leave an uncommitted
    // suffix. The last committed metadata is authoritative when the caller resumes.
    file.set_len(meta.size).await?;
    use tokio::io::AsyncSeekExt;
    file.seek(std::io::SeekFrom::Start(meta.size)).await?;
    file.write_all(&input.data).await?;
    file.sync_all().await?;
    meta.size = new_size;
    meta.complete = input.complete;
    write_meta(context, input.upload, &meta).await?;
    crate::api::completed(
        operation,
        BlobStatus {
            upload: input.upload,
            size: meta.size,
            complete: meta.complete,
        },
    )
}

async fn read(
    operation: OperationId,
    input: rtk_api::dto::BlobReadRequest,
    context: &DispatchContext,
) -> Result<Value> {
    let Some(meta) = load_meta(context, input.upload).await? else {
        return Err(Error::refused(Outcome::NotFound, "transfer"));
    };
    if !meta.complete {
        return Err(Error::refused(Outcome::PolicyDenied, "incomplete transfer"));
    }
    let (data, _) = paths(context, input.upload)?;
    let bytes = read_range(&data, input.offset, input.length).await?;
    crate::api::completed(
        operation,
        rtk_api::dto::AttachmentChunk {
            offset: input.offset,
            complete: input.offset + bytes.len() as u64 == meta.size,
            data: bytes,
        },
    )
}

async fn remove(
    operation: OperationId,
    input: BlobRequest,
    context: &DispatchContext,
) -> Result<Value> {
    let (data, _) = paths(context, input.upload)?;
    let Some(parent) = data.parent() else {
        return Err(Error::malformed("transfer path"));
    };
    match tokio::fs::remove_dir_all(parent).await {
        Ok(()) => crate::api::completed(operation, Empty {}),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Err(Error::refused(Outcome::NotFound, "transfer"))
        }
        Err(error) => Err(error.into()),
    }
}

async fn export(
    operation: OperationId,
    input: BundleExportRequest,
    context: &DispatchContext,
) -> Result<Value> {
    if input.spaces.is_empty() {
        return Err(Error::malformed("bundle spaces"));
    }
    let endpoint = context.endpoint()?;
    let after = input.after.unwrap_or(rtk_types::Seq(0));
    let export_error = |error: rtk_sdk::SdkError| {
        if input.qr && error.outcome() == Outcome::BundleStale {
            Error::Explained {
                outcome: Outcome::BundleStale,
                reason: BundleExportRequest::RESTART_QR.into(),
            }
        } else {
            domain(error)
        }
    };
    let mut receipts = Vec::new();
    let (files, next_cursor) = if input.qr {
        let (parts, next, receipt) = endpoint
            .endpoint()
            .stage_qr_page(input.spaces, after, input.include_outbox, input.cursor)
            .await
            .map_err(export_error)?;
        check_export_quota(context, &parts).await?;
        receipts.push(receipt);
        (parts, next)
    } else {
        if input.cursor.is_some() {
            return Err(Error::malformed("cursor without QR export"));
        }
        let mut files = Vec::new();
        for space in input.spaces {
            let (bundles, receipt) = endpoint
                .endpoint()
                .stage_bundle_files(
                    space,
                    after,
                    rtk_proto::MAX_BUNDLE_LEN,
                    rtk_proto::MAX_BUNDLE_ITEMS,
                    input.include_outbox,
                )
                .await
                .map_err(domain)?;
            receipts.push(receipt);
            files.extend(bundles);
            check_export_quota(context, &files).await?;
        }
        (files, None)
    };
    let mut page = rtk_api::dto::Page {
        items: Vec::new(),
        next_cursor,
    };
    let result = async {
        for bytes in files {
            page.items.push(CompletedTransfer {
                upload: stage(context, &bytes).await?,
                size: bytes.len() as u64,
                complete: true,
            });
        }
        let response = crate::api::completed(operation, &page)?;
        // The handles are still private. A failed handoff rolls back the
        // entire page, including a send withdrawn while the files were written.
        endpoint
            .endpoint()
            .publish_bundles(receipts)
            .await
            .map_err(export_error)?;
        Ok(response)
    }
    .await;
    if result.is_err() {
        for part in page.items {
            let _ = remove(
                OperationId::BlobRemove,
                BlobRequest {
                    upload: part.upload,
                },
                context,
            )
            .await;
        }
    }
    result
}

// Dispatch holds TRANSFERS through preflight, publication and any rollback.
async fn check_export_quota(context: &DispatchContext, files: &[Vec<u8>]) -> Result<()> {
    quota(
        context,
        files.len(),
        files.iter().map(|file| file.len() as u64).sum(),
    )
    .await
}

async fn import(
    operation: OperationId,
    input: BundleImportRequest,
    context: &DispatchContext,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    let settings = endpoint
        .endpoint()
        .operational_defaults()
        .await
        .map_err(domain)?;
    let mut qr = None;
    let mut qr_failed = false;
    let mut qr_started = std::collections::BTreeMap::new();
    let timeout = settings
        .bundle_reassembly_timeout
        .min(rtk_types::defaults::BUNDLE_REASSEMBLY_TIMEOUT);
    let mut expired_uploads = Vec::new();
    let mut result = rtk_api::dto::BundleResult {
        waiting: Vec::new(),
        accepted: 0,
        history: 0,
        rejected: 0,
        outcomes: Vec::new(),
    };
    let mut staged = Vec::new();
    for upload in input.uploads {
        let meta = load_meta(context, upload).await?;
        // Scan order can differ from part order. Establish every deadline
        // before a complete sequence can reach the importer. An ordinary
        // bundle in the same request contributes no QR receipt.
        let small = if let Some(meta) = &meta
            && meta.complete
            && meta.size <= rtk_proto::MAX_QR_PART_LEN as u64
        {
            let (data, _) = paths(context, upload)?;
            let bytes = tokio::fs::read(data).await?;
            let decoded = rtk_proto::QrPart::decode(&bytes);
            if let Ok(part) = &decoded {
                let start = qr_started.entry(part.sequence()).or_insert(meta.created_at);
                *start = (*start).min(meta.created_at);
            }
            Some((bytes, decoded))
        } else {
            None
        };
        staged.push((upload, meta, small));
    }
    let now = created_at();
    for (upload, meta, small) in staged {
        let Some(meta) = meta else {
            result.rejected += 1;
            result.outcomes.push(Outcome::NotFound);
            continue;
        };
        if !meta.complete {
            result.rejected += 1;
            result.outcomes.push(Outcome::PolicyDenied);
            continue;
        }
        let (bytes, decoded) = match small {
            Some(pair) => pair,
            None => {
                let (data, _) = paths(context, upload)?;
                let bytes = tokio::fs::read(data).await?;
                // Above MAX_QR_PART_LEN this returns the size error without parsing.
                let decoded = rtk_proto::QrPart::decode(&bytes);
                (bytes, decoded)
            }
        };
        match import_bytes(&endpoint, bytes).await {
            Ok(report) => merge_import(&mut result, report),
            Err(error) if error.outcome() == Outcome::Malformed => {
                let part = match decoded {
                    Ok(part) => part,
                    Err(error) => {
                        result.rejected += 1;
                        result.outcomes.push(rtk_types::HasOutcome::outcome(&error));
                        continue;
                    }
                };
                let started = *qr_started
                    .get(&part.sequence())
                    .ok_or_else(|| Error::malformed("QR staging receipt"))?;
                let expired = now.saturating_since(started) > timeout;
                if expired {
                    expired_uploads.push(upload);
                }
                if qr_failed {
                    continue;
                }
                let violation = if u64::from(part.total()) > settings.bundle_max_qr_parts {
                    Some(rtk_types::Param::BundleMaxQrParts)
                } else if expired {
                    Some(rtk_types::Param::BundleReassemblyTimeout)
                } else {
                    None
                };
                if let Some(parameter) = violation {
                    qr = None;
                    qr_failed = true;
                    result.rejected += 1;
                    result.outcomes.push(Outcome::BoundViolated { parameter });
                    continue;
                }
                let assembly =
                    qr.get_or_insert_with(|| rtk_proto::QrReassembly::start(&part, started));
                match assembly.add(&part, now) {
                    Ok(Some(bundle)) => {
                        qr = None;
                        match import_bytes(&endpoint, bundle).await {
                            Ok(report) => merge_import(&mut result, report),
                            Err(error) => {
                                result.rejected += 1;
                                result.outcomes.push(error.outcome());
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        qr = None;
                        qr_failed = true;
                        result.rejected += 1;
                        result.outcomes.push(rtk_types::HasOutcome::outcome(&error));
                    }
                }
            }
            Err(error) => {
                result.rejected += 1;
                result.outcomes.push(error.outcome());
            }
        }
    }
    if qr.is_some() {
        result.rejected += 1;
        result.outcomes.push(Outcome::Malformed);
    }
    for upload in expired_uploads {
        let (data, _) = paths(context, upload)?;
        if let Some(directory) = data.parent() {
            match tokio::fs::remove_dir_all(directory).await {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    crate::api::completed(operation, result)
}

async fn import_bytes(
    endpoint: &crate::endpoint::EndpointRuntime,
    bytes: Vec<u8>,
) -> std::result::Result<rtk_sdk::BundleImport, rtk_sdk::SdkError> {
    match endpoint.sequencer().await {
        Ok(client) => client.import_bundle(bytes).await,
        Err(_) => endpoint.endpoint().import_bundle(bytes).await,
    }
}

fn merge_import(result: &mut rtk_api::dto::BundleResult, report: rtk_sdk::BundleImport) {
    if let Some(warning) = report.freshness {
        result.outcomes.push(warning);
    }
    for item in report.items {
        if let Some((space, position)) = item.waiting_for {
            if let Some(last) = result.waiting.last_mut()
                && last.space == space
                && last.position == position
            {
                last.count += 1;
            } else {
                result.waiting.push(rtk_api::dto::BundleWait {
                    space,
                    position,
                    count: 1,
                });
            }
            continue;
        }
        match item.outcome {
            None if item.history => result.history += 1,
            None => result.accepted += 1,
            Some(outcome) => {
                result.rejected += 1;
                result.outcomes.push(outcome);
            }
        }
    }
}
