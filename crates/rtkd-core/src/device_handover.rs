//! The final out-of-band text for a linked or recovered deciding device (§4.3, §4.6, §12.9).
//! A short approval is unchanged. Longer ones use full base64 pages separated by dots, all
//! belonging to one canonical record. No page is installed or verified on its own.
use crate::{Error, Result, ops::domain};
use data_encoding::BASE64;
use rtk_types::{DeviceId, Outcome, PrincipalId};
use serde::{Serialize, de::DeserializeOwned};

pub(crate) const PAGE: usize = 512 * 1024;
const RAW_PAGE: usize = PAGE / 4 * 3;
pub(crate) const MAX_REPLY: usize = rtk_api::dto::MAX_JSON_BYTES;

fn too_large() -> Error {
    Error::refused(
        Outcome::CapabilityAbsent,
        "the identity history is too large for this version to hand over to a deciding device",
    )
}

/// Include the sequencer's signed ranges, including declarations previously left out of
/// the notice list. Measure the same wire form before granting admission.
pub(crate) async fn journal(
    runtime: &crate::endpoint::EndpointRuntime,
    principal: PrincipalId,
) -> Result<Vec<rtk_broker::wire::IdentityLog>> {
    let client = runtime.sequencer().await?;
    let endpoint = runtime.endpoint();
    let access = if principal == runtime.principal() {
        None
    } else {
        let authority = crate::identity::org_authority(runtime).await?;
        Some(crate::identity::authority_access(endpoint, &authority, principal).await?)
    };
    endpoint
        .identity_handover(&client, principal, access)
        .await
        .map_err(domain)
}

/// Before a new admission reserve space within the API reply for the steps that follow:
/// the certificate, standing, controller changes, rotation, receipts and accompanying text.
/// A recovery reply also carries a separate copy of the approval. A retry can use the reserve.
pub(crate) async fn check_room(
    runtime: &crate::endpoint::EndpointRuntime,
    principal: PrincipalId,
    device: DeviceId,
    recovery: bool,
) -> Result<()> {
    let facts = runtime
        .endpoint()
        .identity_facts(principal)
        .await
        .map_err(domain)?;
    if facts
        .chain
        .iter()
        .any(|held| held.certificate.statement.device == device)
    {
        return Ok(());
    }
    let pages = journal(runtime, principal).await?;
    let journal = rtk_codec::to_vec(&pages).map_err(domain)?.len();
    let approval = rtk_codec::to_vec(&(&facts, &facts.credential, &facts.authority))
        .map_err(domain)?
        .len();
    check_sizes(journal, approval, recovery)
}

fn check_sizes(journal: usize, approval: usize, recovery: bool) -> Result<()> {
    const RESERVED_PAGES: usize = 4;
    let copies = if recovery { 2 } else { 1 };
    let total = journal.saturating_add(approval.saturating_mul(copies));
    if total > (MAX_REPLY / PAGE - RESERVED_PAGES) * RAW_PAGE
        || approval > rtk_api::dto::MAX_BINARY_BYTES - RAW_PAGE
    {
        return Err(too_large());
    }
    Ok(())
}

pub(crate) fn encode<T: Serialize>(value: &T) -> Result<String> {
    let bytes = rtk_codec::to_vec(value).map_err(domain)?;
    let mut text = String::new();
    for page in bytes.chunks(RAW_PAGE) {
        if !text.is_empty() {
            text.push('.');
        }
        BASE64.encode_append(page, &mut text);
        if text.len() > MAX_REPLY {
            return Err(too_large());
        }
    }
    Ok(text)
}

pub(crate) fn decode<T: DeserializeOwned + Serialize>(text: &str, what: &'static str) -> Result<T> {
    if text.len() > MAX_REPLY {
        return Err(Error::malformed(what));
    }
    let mut pages = text.split('.').peekable();
    let mut bytes = Vec::new();
    while let Some(page) = pages.next() {
        if page.is_empty() || page.len() > PAGE {
            return Err(Error::malformed(what));
        }
        let decoded = BASE64
            .decode(page.as_bytes())
            .map_err(|_| Error::malformed(what))?;
        if pages.peek().is_some() && decoded.len() != RAW_PAGE {
            return Err(Error::malformed(what));
        }
        bytes.extend_from_slice(&decoded);
    }
    rtk_codec::from_slice(&bytes).map_err(|_| Error::malformed(what))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn budget_includes_the_separate_recovery_approval() {
        const MIB: usize = 1024 * 1024;
        // Six MiB of encoded text fit before the two MiB reserve.
        assert!(check_sizes(3 * MIB, MIB, false).is_ok());
        assert!(check_sizes(3 * MIB, MIB, true).is_err());
        assert!(check_sizes(2 * MIB, MIB, true).is_ok());
        assert!(check_sizes(5 * MIB, 0, false).is_err());
        assert!(check_sizes(0, 4 * MIB, false).is_err());
    }

    proptest! {
        #[test]
        fn only_canonical_pages_decode(value in ".{0,200}", suffix in "[a-zA-Z0-9+/.=]{0,20}") {
            let text = encode(&value).unwrap();
            prop_assert_eq!(decode::<String>(&text, "approval").unwrap(), value);
            if !suffix.is_empty() {
                prop_assert!(decode::<String>(&(text + &suffix), "approval").is_err());
            }
        }
    }

    #[test]
    fn a_missing_or_short_middle_page_is_refused() {
        let value = "a".repeat(2 * RAW_PAGE);
        let text = encode(&value).unwrap();
        let pages: Vec<_> = text.split('.').collect();
        assert_eq!(pages.len(), 3);
        assert_eq!(decode::<String>(&text, "approval").unwrap(), value);
        for damaged in [
            pages[..2].join("."),
            format!("{}.{}", pages[0], pages[2]),
            format!("{}.AAAA.{}", pages[0], pages[2]),
            text.replace('.', ""),
        ] {
            assert!(decode::<String>(&damaged, "approval").is_err());
        }
    }
}
