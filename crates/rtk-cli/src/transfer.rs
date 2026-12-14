//! Caller-owned transfers for offline bundles, links and pastes (PRD §5.1, §13.4, §13.10).
use crate::SurfaceClient;
use rtk_api::{
    OperationId,
    dto::{
        AttachmentChunk, BlobReadRequest, BlobRequest, BlobWriteRequest, CompletedTransfer,
        TransferId,
    },
};
use rtk_types::{HasOutcome, Outcome};
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

const CHUNK: usize = 256 * 1024;

/// A transfer no other client can name: 128 random bits.
pub fn transfer_id() -> TransferId {
    let mut bytes = [0_u8; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes);
    TransferId(bytes)
}

/// A private upload the invocation stages before its operation runs.
pub struct Upload {
    pub id: TransferId,
    pub source: Source,
}

pub enum Source {
    Bytes(Zeroizing<Vec<u8>>),
    File(PathBuf),
}

fn completed(body: &[u8]) -> Result<Value, Outcome> {
    let value: Value =
        serde_json::from_slice(body).map_err(|_| Outcome::OutcomeUnknown { reason: None })?;
    if value["reply"]["status"] == "completed" {
        return Ok(value["reply"]["result"].clone());
    }
    let outcome = value["reply"]["outcome"]
        .as_str()
        .and_then(|text| text.parse::<Outcome>().ok())
        .ok_or(Outcome::OutcomeUnknown { reason: None })?;
    Err(outcome)
}

pub async fn upload(
    client: &SurfaceClient,
    upload: &Upload,
    timeout: Duration,
) -> Result<(), Outcome> {
    match &upload.source {
        Source::Bytes(bytes) => {
            write(
                client,
                upload.id,
                bytes.as_slice(),
                bytes.len() as u64,
                timeout,
            )
            .await
        }
        Source::File(path) => {
            let input = tokio::fs::File::open(path)
                .await
                .map_err(|_| Outcome::NotFound)?;
            let meta = input
                .metadata()
                .await
                .map_err(|_| Outcome::TargetUnavailable)?;
            if !meta.is_file() || meta.len() == 0 {
                return Err(Outcome::Malformed);
            }
            if meta.len() > rtk_proto::MAX_BUNDLE_LEN as u64 {
                return Err(Outcome::BoundViolated {
                    parameter: rtk_types::Param::BundleMaxSize,
                });
            }
            write(client, upload.id, input, meta.len(), timeout).await
        }
    }
}

async fn write(
    client: &SurfaceClient,
    upload: TransferId,
    mut source: impl AsyncRead + Unpin,
    size: u64,
    timeout: Duration,
) -> Result<(), Outcome> {
    let mut offset = 0;
    loop {
        let length = (size - offset).min(CHUNK as u64) as usize;
        let mut request = BlobWriteRequest {
            upload,
            offset,
            data: vec![0; length],
            complete: offset + length as u64 == size,
        };
        source
            .read_exact(&mut request.data)
            .await
            .map_err(|_| Outcome::Malformed)?;
        let body = serde_json::to_vec(&request);
        request.data.zeroize();
        let body = Zeroizing::new(body.map_err(|_| Outcome::Malformed)?);
        completed(
            &client
                .call(OperationId::BlobWrite.spec(), &body, timeout)
                .await
                .map_err(|error| error.outcome())?,
        )?;
        offset += length as u64;
        if offset == size {
            return Ok(());
        }
    }
}

pub async fn download(
    client: &SurfaceClient,
    upload: TransferId,
    size: u64,
    timeout: Duration,
    output: &mut (impl AsyncWrite + Unpin),
) -> Result<(), Outcome> {
    if size == 0 || size > rtk_proto::MAX_BUNDLE_LEN as u64 {
        return Err(Outcome::Malformed);
    }
    let mut offset = 0;
    while offset < size {
        let length = (size - offset).min(CHUNK as u64) as u32;
        let request = BlobReadRequest {
            upload,
            offset,
            length,
        };
        let body = serde_json::to_vec(&request).map_err(|_| Outcome::Malformed)?;
        let chunk: AttachmentChunk = serde_json::from_value(completed(
            &client
                .call(OperationId::BlobRead.spec(), &body, timeout)
                .await
                .map_err(|error| error.outcome())?,
        )?)
        .map_err(|_| Outcome::OutcomeUnknown { reason: None })?;
        let bytes = Zeroizing::new(chunk.data);
        if chunk.offset != offset
            || bytes.len() != length as usize
            || chunk.complete != (offset + length as u64 == size)
        {
            return Err(Outcome::OutcomeUnknown { reason: None });
        }
        output
            .write_all(&bytes)
            .await
            .map_err(|_| Outcome::TargetUnavailable)?;
        offset += length as u64;
    }
    output.flush().await.map_err(|_| Outcome::TargetUnavailable)
}

/// Remove a transfer; a transfer that is already gone is not a failure.
pub async fn discard(client: &SurfaceClient, id: TransferId, timeout: Duration) {
    if let Ok(body) = serde_json::to_vec(&BlobRequest { upload: id }) {
        let _ = client
            .call(OperationId::BlobRemove.spec(), &body, timeout)
            .await;
    }
}

/// Write only into a new directory. A failed part never leaves a truncated file behind.
pub async fn export(
    client: &SurfaceClient,
    directory: &Path,
    result: &Value,
    timeout: Duration,
) -> Result<(), Outcome> {
    let transfers: Vec<CompletedTransfer> =
        serde_json::from_value(result.clone()).map_err(|_| Outcome::Malformed)?;
    let mut written = Vec::new();
    let mut created = false;
    let saved = async {
        #[cfg(unix)]
        tokio::fs::DirBuilder::new()
            .mode(0o700)
            .create(directory)
            .await
            .map_err(|_| Outcome::TargetUnavailable)?;
        #[cfg(windows)]
        tokio::fs::create_dir(directory)
            .await
            .map_err(|_| Outcome::TargetUnavailable)?;
        created = true;
        #[cfg(windows)]
        rtk_crypto::private_fs::restrict_empty_directory(directory)
            .map_err(|_| Outcome::TargetUnavailable)?;
        for (index, transfer) in transfers.iter().enumerate() {
            let path = directory.join(format!("{:06}.rtk", index + 1));
            let mut options = tokio::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            options.mode(0o600);
            let mut file = options
                .open(&path)
                .await
                .map_err(|_| Outcome::TargetUnavailable)?;
            written.push(path);
            download(client, transfer.upload, transfer.size, timeout, &mut file).await?;
            file.sync_all()
                .await
                .map_err(|_| Outcome::TargetUnavailable)?;
        }
        Ok(())
    }
    .await;
    if saved.is_err() && created {
        for path in written {
            let _ = tokio::fs::remove_file(path).await;
        }
        let _ = tokio::fs::remove_dir(directory).await;
    }
    for transfer in transfers {
        discard(client, transfer.upload, timeout).await;
    }
    saved
}
