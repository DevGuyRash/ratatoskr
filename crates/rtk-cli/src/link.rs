//! The native-client side of links and pastes (PRD §13.4, §13.10).
//!
//! The daemon never puts a link's key in a reply. It stages the creator's shareable URL (whose
//! fragment holds the key) in the caller's own transfer namespace, and this module reads it
//! back over the authenticated local API, removes it and prints it. `rtk paste` and L2 links
//! go the other way for what must not appear in a process argument or a JSON request: the
//! pasted content and the passphrase are staged as transfers and named by ID.

use crate::{SurfaceClient, SurfaceError};
use rtk_api::dto::TransferId;
use rtk_types::{DurationMs, HasOutcome, Outcome};
use serde_json::Value;
use std::time::Duration;
use zeroize::Zeroizing;

const MAX_HANDOFF: u32 = 8192;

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
    if size == 0 || size > MAX_HANDOFF {
        return Err(Outcome::Malformed);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    let read = crate::transfer::download(client, id, u64::from(size), timeout, &mut *bytes).await;
    crate::transfer::discard(client, id, timeout).await;
    read?;
    let credential = rtk_sdk::links::LinkCredential::parse(&bytes).map_err(|e| e.outcome())?;
    let url = credential.share_url().map_err(|e| e.outcome())?;
    result.insert("share_url".into(), Value::String(url.to_string()));
    Ok(Some(url))
}
