use super::*;
use rtk_api::dto::{
    BlobRequest, BlobStatus, BlobWriteRequest, BundleExportRequest, BundleImportRequest,
    CompletedTransfer, Empty, TransferId,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const MAX_STAGED: u64 = 256 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TransferMeta {
    size: u64,
    complete: bool,
}

fn hex(id: TransferId) -> String {
    id.0.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn paths(context: &DispatchContext, id: TransferId) -> (PathBuf, PathBuf) {
    let dir = context.state_dir.join("transfers").join(hex(id));
    (dir.join("data"), dir.join("meta"))
}

async fn load_meta(context: &DispatchContext, id: TransferId) -> Result<Option<TransferMeta>> {
    let (_, meta) = paths(context, id);
    match tokio::fs::read(meta).await {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| Error::malformed("transfer metadata")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

async fn write_meta(context: &DispatchContext, id: TransferId, value: &TransferMeta) -> Result<()> {
    let (data, meta) = paths(context, id);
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

async fn read_range(path: &Path, offset: u64, length: u32) -> Result<Vec<u8>> {
    let bytes = tokio::fs::read(path).await.map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            Error::refused(Outcome::NotFound, "transfer")
        } else {
            Error::from(error)
        }
    })?;
    let end = offset
        .checked_add(length as u64)
        .ok_or_else(|| Error::malformed("transfer range"))?;
    if end > bytes.len() as u64 {
        return Err(Error::refused(Outcome::NotFound, "transfer range"));
    }
    Ok(bytes[offset as usize..end as usize].to_vec())
}

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("transfer operation mismatch"));
    }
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
    let (data, _) = paths(context, input.upload);
    let current = load_meta(context, input.upload).await?;
    let mut meta = current.unwrap_or(TransferMeta {
        size: 0,
        complete: false,
    });
    if meta.complete {
        if input.offset == meta.size && input.data.is_empty() && input.complete {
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
        .ok_or_else(|| Error::refused(Outcome::Overloaded, "transfer size"))?;
    if new_size > MAX_STAGED {
        return Err(Error::refused(Outcome::Overloaded, "transfer size"));
    }
    let dir = data
        .parent()
        .ok_or_else(|| Error::malformed("transfer path"))?;
    tokio::fs::create_dir_all(dir).await?;
    use tokio::io::AsyncWriteExt;
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&data)
        .await?;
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
    let (data, _) = paths(context, input.upload);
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
    let (data, _) = paths(context, input.upload);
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
    let mut completed = Vec::new();
    for (space_index, space) in input.spaces.into_iter().enumerate() {
        let files: Vec<Vec<u8>> = if input.qr {
            endpoint
                .endpoint()
                .export_qr_with_options(
                    space,
                    input.after.unwrap_or(rtk_types::Seq(0)),
                    input.include_outbox,
                )
                .await
                .map_err(domain)?
                .into_iter()
                .flatten()
                .collect()
        } else {
            endpoint
                .endpoint()
                .export_bundle_with_options(
                    space,
                    input.after.unwrap_or(rtk_types::Seq(0)),
                    rtk_proto::MAX_BUNDLE_LEN,
                    rtk_proto::MAX_BUNDLE_ITEMS,
                    input.include_outbox,
                )
                .await
                .map_err(domain)?
        };
        for (file_index, bytes) in files.into_iter().enumerate() {
            let digest = rtk_crypto::sha256(
                &[
                    b"rtkd.transfer".as_slice(),
                    space.as_bytes(),
                    &(space_index as u64).to_be_bytes(),
                    &(file_index as u64).to_be_bytes(),
                    &bytes,
                ]
                .concat(),
            );
            let id = TransferId(
                digest[..16]
                    .try_into()
                    .map_err(|_| Error::malformed("transfer id"))?,
            );
            let (data, _) = paths(context, id);
            let dir = data
                .parent()
                .ok_or_else(|| Error::malformed("transfer path"))?;
            tokio::fs::create_dir_all(dir).await?;
            tokio::fs::write(&data, &bytes).await?;
            write_meta(
                context,
                id,
                &TransferMeta {
                    size: bytes.len() as u64,
                    complete: true,
                },
            )
            .await?;
            completed.push(CompletedTransfer {
                upload: id,
                size: bytes.len() as u64,
                complete: true,
            });
        }
    }
    crate::api::completed(operation, completed)
}

async fn import(
    operation: OperationId,
    input: BundleImportRequest,
    context: &DispatchContext,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    let mut qr = rtk_sdk::QrReceiver::new(endpoint.endpoint().clone());
    let mut result = rtk_api::dto::BundleResult {
        accepted: 0,
        history: 0,
        rejected: 0,
        outcomes: Vec::new(),
    };
    for upload in input.uploads {
        let Some(meta) = load_meta(context, upload).await? else {
            result.rejected += 1;
            result.outcomes.push(Outcome::NotFound);
            continue;
        };
        if !meta.complete {
            result.rejected += 1;
            result.outcomes.push(Outcome::PolicyDenied);
            continue;
        }
        let (data, _) = paths(context, upload);
        let bytes = tokio::fs::read(data).await?;
        match endpoint.endpoint().import_bundle(bytes.clone()).await {
            Ok(report) => {
                result.accepted += report
                    .items
                    .iter()
                    .filter(|item| item.outcome.is_none())
                    .count() as u64;
                result.rejected += report
                    .items
                    .iter()
                    .filter(|item| item.outcome.is_some())
                    .count() as u64;
                result.history += report
                    .items
                    .iter()
                    .filter(|item| {
                        matches!(
                            item.outcome,
                            Some(Outcome::BundleStale | Outcome::OfflineStale)
                        )
                    })
                    .count() as u64;
                result
                    .outcomes
                    .extend(report.items.into_iter().filter_map(|item| item.outcome));
            }
            Err(error) if error.outcome() == Outcome::Malformed => {
                match qr.scan(&bytes).await.map_err(domain)? {
                    Some(report) => {
                        result.accepted += report
                            .items
                            .iter()
                            .filter(|item| item.outcome.is_none())
                            .count() as u64;
                        result.rejected += report
                            .items
                            .iter()
                            .filter(|item| item.outcome.is_some())
                            .count() as u64;
                        result.history += report
                            .items
                            .iter()
                            .filter(|item| {
                                matches!(
                                    item.outcome,
                                    Some(Outcome::BundleStale | Outcome::OfflineStale)
                                )
                            })
                            .count() as u64;
                        result
                            .outcomes
                            .extend(report.items.into_iter().filter_map(|item| item.outcome));
                    }
                    None => {}
                }
            }
            Err(error) => {
                result.rejected += 1;
                result.outcomes.push(error.outcome());
            }
        }
    }
    crate::api::completed(operation, result)
}
