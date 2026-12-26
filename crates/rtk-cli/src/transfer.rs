//! Caller-owned transfers for offline bundles, links and pastes (PRD §5.1, §13.4, §13.10).
use crate::SurfaceClient;
use qrcodegen::{QrCode, QrCodeEcc};
use rtk_api::{
    OperationId,
    dto::{
        AttachmentChunk, BlobReadRequest, BlobRequest, BlobWriteRequest, BundleExportRequest,
        CompletedTransfer, TransferId,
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
    Bundle(PathBuf),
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
        Source::File(path) | Source::Bundle(path) => {
            let mut input = tokio::fs::File::open(path)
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
            // A scanner writes one text payload per file, optionally newline terminated.
            if matches!(&upload.source, Source::Bundle(_)) && meta.len() <= MAX_SCAN as u64 {
                let mut bytes = vec![0; meta.len() as usize];
                input
                    .read_exact(&mut bytes)
                    .await
                    .map_err(|_| Outcome::Malformed)?;
                if let Some(scan) = bytes.strip_prefix(QR_PREFIX.as_bytes()) {
                    bytes = data_encoding::BASE64URL_NOPAD
                        .decode(scan.trim_ascii_end())
                        .map_err(|_| Outcome::Malformed)?;
                    rtk_proto::QrPart::decode(&bytes).map_err(|err| err.outcome())?;
                }
                return write(
                    client,
                    upload.id,
                    bytes.as_slice(),
                    bytes.len() as u64,
                    timeout,
                )
                .await;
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

const QR_PREFIX: &str = "RTK1:";
const MAX_SCAN: usize = QR_PREFIX.len() + (rtk_proto::MAX_QR_PART_LEN * 4).div_ceil(3) + 2;

const BORDER: i32 = 4;

fn svg(code: &QrCode) -> String {
    let side = code.size() + BORDER * 2;
    let pixels = side * 8;
    let mut image = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{pixels}" height="{pixels}" viewBox="0 0 {side} {side}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="white"/><path fill="black" d=""#
    );
    for y in 0..code.size() {
        for x in 0..code.size() {
            if code.get_module(x, y) {
                image.push_str(&format!("M{} {}h1v1h-1z", x + BORDER, y + BORDER));
            }
        }
    }
    image.push_str("\"/></svg>\n");
    image
}

// Two square modules per terminal cell. Set both colors for light and dark themes.
// get_module returns white outside the matrix, including the four-module quiet zone.
fn terminal(code: &QrCode) -> String {
    let range = -BORDER..code.size() + BORDER;
    let mut output = String::new();
    for y in range.clone().step_by(2) {
        output.push_str("\x1b[30;107m");
        for x in range.clone() {
            output.push(match (code.get_module(x, y), code.get_module(x, y + 1)) {
                (false, false) => ' ',
                (true, false) => '▀',
                (false, true) => '▄',
                (true, true) => '█',
            });
        }
        output.push_str("\x1b[0m\n");
    }
    output
}

struct PrintablePart {
    name: String,
    bytes: Vec<u8>,
    code: QrCode,
}

async fn qr_part(
    client: &SurfaceClient,
    transfer: &CompletedTransfer,
    timeout: Duration,
    sequence: u64,
) -> Result<PrintablePart, Outcome> {
    if transfer.size > rtk_proto::MAX_QR_PART_LEN as u64 {
        return Err(Outcome::Malformed);
    }
    let mut part = Vec::new();
    download(client, transfer.upload, transfer.size, timeout, &mut part).await?;
    let decoded = rtk_proto::QrPart::decode(&part).map_err(|err| err.outcome())?;
    let name = format!(
        "sequence-{:06}-part-{:03}-of-{:03}",
        sequence,
        decoded.index() + 1,
        decoded.total()
    );
    let text = format!(
        "{QR_PREFIX}{}",
        data_encoding::BASE64URL_NOPAD.encode(&part)
    );
    let code = QrCode::encode_binary(text.as_bytes(), QrCodeEcc::Medium)
        .map_err(|_| Outcome::Malformed)?;
    Ok(PrintablePart {
        name,
        bytes: part,
        code,
    })
}

/// Write only into a new directory. A failed part never leaves a truncated file behind.
pub async fn export(
    client: &SurfaceClient,
    directory: Option<&Path>,
    result: &Value,
    timeout: Duration,
    mut qr: Option<BundleExportRequest>,
) -> Result<Value, Outcome> {
    let mut transfers: Vec<CompletedTransfer> =
        serde_json::from_value(result.clone()).map_err(|_| Outcome::Malformed)?;
    let mut written = Vec::new();
    let mut created = false;
    let mut saved = Vec::new();
    let result = async {
        if let Some(directory) = directory {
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
        }
        let mut stdout = tokio::io::stdout();
        while !transfers.is_empty() {
            for (index, transfer) in transfers.iter().enumerate() {
                let part = if let Some(request) = &qr {
                    Some(
                        qr_part(
                            client,
                            transfer,
                            timeout,
                            u64::from(request.qr_sequence) + 1,
                        )
                        .await?,
                    )
                } else {
                    None
                };
                let Some(directory) = directory else {
                    let part = part.ok_or(Outcome::Malformed)?;
                    let page = format!("{}\n{}", part.name, terminal(&part.code));
                    stdout
                        .write_all(page.as_bytes())
                        .await
                        .map_err(|_| Outcome::TargetUnavailable)?;
                    continue;
                };
                let name = part
                    .as_ref()
                    .map_or_else(|| format!("{:06}", index + 1), |part| part.name.clone());
                let path = directory.join(format!("{name}.rtk"));
                let mut options = tokio::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                options.mode(0o600);
                let mut file = options
                    .open(&path)
                    .await
                    .map_err(|_| Outcome::TargetUnavailable)?;
                written.push(path.clone());
                if let Some(part) = part {
                    file.write_all(&part.bytes)
                        .await
                        .map_err(|_| Outcome::TargetUnavailable)?;
                    let vector = path.with_extension("svg");
                    let mut image = options
                        .open(&vector)
                        .await
                        .map_err(|_| Outcome::TargetUnavailable)?;
                    written.push(vector);
                    image
                        .write_all(svg(&part.code).as_bytes())
                        .await
                        .map_err(|_| Outcome::TargetUnavailable)?;
                    image
                        .sync_all()
                        .await
                        .map_err(|_| Outcome::TargetUnavailable)?;
                } else {
                    download(client, transfer.upload, transfer.size, timeout, &mut file).await?;
                }
                file.sync_all()
                    .await
                    .map_err(|_| Outcome::TargetUnavailable)?;
            }
            // Keep the receipt for JSON output, but release every slot before
            // asking the daemon for the next sequence (which can need all 256).
            for transfer in transfers.drain(..) {
                discard(client, transfer.upload, timeout).await;
                saved.push(transfer);
            }
            let Some(request) = &mut qr else { break };
            request.qr_sequence = request
                .qr_sequence
                .checked_add(1)
                .ok_or(Outcome::Malformed)?;
            let body = serde_json::to_vec(request).map_err(|_| Outcome::Malformed)?;
            let reply = client
                .call(OperationId::BundleExport.spec(), &body, timeout)
                .await
                .map_err(|err| err.outcome())?;
            transfers =
                serde_json::from_value(completed(&reply)?).map_err(|_| Outcome::Malformed)?;
        }
        if directory.is_none() {
            stdout
                .flush()
                .await
                .map_err(|_| Outcome::TargetUnavailable)?;
        }
        serde_json::to_value(saved).map_err(|_| Outcome::Malformed)
    }
    .await;
    if result.is_err()
        && created
        && let Some(directory) = directory
    {
        for path in written {
            let _ = tokio::fs::remove_file(path).await;
        }
        let _ = tokio::fs::remove_dir(directory).await;
    }
    for transfer in transfers {
        discard(client, transfer.upload, timeout).await;
    }
    result
}
