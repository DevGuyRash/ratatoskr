//! The native-client side of links and pastes (PRD §13.4, §13.10).
//!
//! The daemon never puts a link's key in a reply. It stages the creator's shareable URL (whose
//! fragment holds the key) in the caller's own transfer namespace, and this module reads it
//! back over the authenticated local API, removes it and prints it. `rtk paste` and L2 links
//! go the other way for what must not appear in a process argument or a JSON request: the
//! pasted content and the passphrase are staged as transfers and named by ID.

use crate::{SurfaceClient, SurfaceError};
use rtk_api::{
    OperationId,
    dto::{AttachmentChunk, BlobReadRequest, BlobRequest, BlobWriteRequest, TransferId},
};
use rtk_types::{DurationMs, HasOutcome, Outcome};
use serde_json::Value;
use std::time::Duration;
use zeroize::Zeroizing;

/// Bytes sent per `blob.write`; the daemon's staging bound is far larger.
const CHUNK: usize = 256 * 1024;
/// The most a private URL handoff may be: a few hundred bytes in practice.
const MAX_HANDOFF: u32 = 8192;

/// A transfer no other client can name: 128 random bits.
pub fn transfer_id() -> TransferId {
    let mut bytes = [0_u8; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes);
    TransferId(bytes)
}

/// A private upload the invocation stages before its operation runs.
pub struct Upload {
    pub id: TransferId,
    pub bytes: Zeroizing<Vec<u8>>,
}

/// A lifetime like `30m`, `2h`, `1d` or `7d`.
pub fn parse_expiry(text: &str) -> Option<DurationMs> {
    let split = text.find(|c: char| !c.is_ascii_digit())?;
    let (count, unit) = text.split_at(split);
    let count: u64 = count.parse().ok().filter(|count| *count > 0)?;
    let seconds = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => return None,
    };
    count
        .checked_mul(seconds)?
        .checked_mul(1000)
        .map(DurationMs::from_millis)
}

/// A generated passphrase of 96 bits (§3.9), shown to its owner once.
pub fn generate_passphrase() -> Result<rtk_crypto::Passphrase, SurfaceError> {
    rtk_crypto::Passphrase::generate(&mut rand_core::OsRng, 96).map_err(|_| SurfaceError::Malformed)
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

/// Stage `bytes` as the completed transfer `id`.
pub async fn upload(
    client: &SurfaceClient,
    upload: &Upload,
    timeout: Duration,
) -> Result<(), Outcome> {
    let mut offset = 0_usize;
    loop {
        let end = (offset + CHUNK).min(upload.bytes.len());
        let request = BlobWriteRequest {
            upload: upload.id,
            offset: offset as u64,
            data: upload.bytes[offset..end].to_vec(),
            complete: end == upload.bytes.len(),
        };
        let body = Zeroizing::new(serde_json::to_vec(&request).map_err(|_| Outcome::Malformed)?);
        completed(
            &client
                .call(OperationId::BlobWrite.spec(), &body, timeout)
                .await
                .map_err(|error| error.outcome())?,
        )?;
        if end == upload.bytes.len() {
            return Ok(());
        }
        offset = end;
    }
}

/// Read a completed transfer of exactly `size` bytes and remove it.
pub async fn take(
    client: &SurfaceClient,
    id: TransferId,
    size: u32,
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>, Outcome> {
    if size == 0 || size > MAX_HANDOFF {
        return Err(Outcome::Malformed);
    }
    let request = BlobReadRequest {
        upload: id,
        offset: 0,
        length: size,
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
    discard(client, id, timeout).await;
    if !chunk.complete || bytes.len() != size as usize {
        return Err(Outcome::OutcomeUnknown { reason: None });
    }
    Ok(bytes)
}

/// Remove a transfer; a transfer that is already gone is not a failure.
pub async fn discard(client: &SurfaceClient, id: TransferId, timeout: Duration) {
    if let Ok(body) = serde_json::to_vec(&BlobRequest { upload: id }) {
        let _ = client
            .call(OperationId::BlobRemove.spec(), &body, timeout)
            .await;
    }
}

/// Replace the private handoff in a completed link or paste reply with the shareable URL.
pub async fn deliver(
    client: &SurfaceClient,
    value: &mut Value,
    timeout: Duration,
) -> Result<Option<Zeroizing<String>>, Outcome> {
    if value["reply"]["status"] != "completed" {
        return Ok(None);
    }
    let Some(result) = value["reply"]["result"].as_object_mut() else {
        return Ok(None);
    };
    let Some(transfer) = result.remove("credential_transfer") else {
        return Ok(None);
    };
    let id: TransferId = serde_json::from_value(transfer).map_err(|_| Outcome::Malformed)?;
    let size = result
        .remove("credential_size")
        .and_then(|size| size.as_u64())
        .and_then(|size| u32::try_from(size).ok())
        .ok_or(Outcome::Malformed)?;
    let bytes = take(client, id, size, timeout).await?;
    let credential = rtk_sdk::links::LinkCredential::parse(&bytes).map_err(|e| e.outcome())?;
    let url = credential.share_url().map_err(|e| e.outcome())?;
    result.insert("share_url".into(), Value::String(url.to_string()));
    Ok(Some(url))
}
