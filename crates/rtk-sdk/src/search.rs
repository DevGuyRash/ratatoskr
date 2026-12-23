//! Endpoint-only search (§5.1, §6.10). The inverted index contains term digests and references,
//! never additional plaintext; a burn removes its postings in the content transaction.
use crate::endpoint::Endpoint;
use crate::store::{Tx, seq_key};
use crate::{Result, SdkError};
use rtk_proto::{Payload, SealedBody};
use rtk_types::{MessageRef, Outcome, SpaceId};
use std::collections::BTreeSet;
const POSTING: &str = "search-posting";
const REVERSE: &str = "search-terms";
fn terms(text: &str) -> BTreeSet<[u8; 32]> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(|s| rtk_crypto::sha256(s.to_lowercase().as_bytes()))
        .collect()
}
fn key(term: &[u8; 32], message: MessageRef) -> Vec<u8> {
    let mut key = term.to_vec();
    key.extend_from_slice(&seq_key(message.space, message.seq));
    key
}
pub(crate) fn index(tx: &Tx<'_>, message: MessageRef, body: &SealedBody) -> Result<()> {
    if let Some((original, _)) = crate::reshare::open(tx, body)? {
        return index(tx, message, &original);
    }
    let derived = match &body.payload {
        Payload::External(value) if value.source.starts_with("ratatoskr:space/") => {
            // Unrenderable nested prose has no text index; it must not stall acceptance
            // of an otherwise authenticated copy or later independent deliveries.
            rtk_codec::from_slice::<crate::DerivedContent>(&value.content)?
                .text()
                .ok()
                .flatten()
        }
        _ => None,
    };
    let summary = match &body.payload {
        Payload::Control(rtk_proto::ControlPayload::Domain { name, body })
            if name == crate::SUMMARY_CONTROL =>
        {
            Some(rtk_codec::from_slice::<crate::SummaryContent>(body)?)
        }
        _ => None,
    };
    let text = match &body.payload {
        Payload::Text(text) => Some(text.text.as_str()),
        Payload::External(data) if data.source.starts_with("ratatoskr:space/") => {
            derived.as_deref()
        }
        Payload::External(data) => std::str::from_utf8(&data.content).ok(),
        _ => summary.as_ref().map(|summary| summary.text.as_str()),
    };
    if let Some(text) = text {
        let terms = terms(text);
        for term in &terms {
            tx.put(POSTING, &key(term, message), &message)?;
        }
        tx.put(REVERSE, &seq_key(message.space, message.seq), &terms)?;
    }
    Ok(())
}
pub(crate) fn remove(tx: &Tx<'_>, message: MessageRef) -> Result<()> {
    let at = seq_key(message.space, message.seq);
    if let Some(terms) = tx.get::<BTreeSet<[u8; 32]>>(REVERSE, &at)? {
        for term in terms {
            tx.delete(POSTING, &key(&term, message))?;
        }
    }
    tx.delete(REVERSE, &at)
}
impl Endpoint {
    /// Case-insensitive whole-word intersection in local text/external-message history.
    /// Quoted excerpts, secret envelopes, keys and request arguments are not indexed.
    pub async fn search(
        &self,
        space: SpaceId,
        query: String,
        limit: usize,
    ) -> Result<Vec<MessageRef>> {
        self.search_after(space, query, None, limit).await
    }

    /// Continue an authorized local search strictly after a sequenced message. Burn and read
    /// gates run again on every page; the cursor conveys no access to content.
    pub async fn search_after(
        &self,
        space: SpaceId,
        query: String,
        after: Option<rtk_types::Seq>,
        limit: usize,
    ) -> Result<Vec<MessageRef>> {
        if query.len() > 1024 {
            return Err(Outcome::Malformed.into());
        }
        let terms = terms(&query);
        if terms.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        if terms.len() > 32 {
            return Err(Outcome::Malformed.into());
        }
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
                return Err(SdkError::Outcome(Outcome::NotVisible));
            }
            let mut prefix = terms
                .first()
                .ok_or(SdkError::Outcome(Outcome::Malformed))?
                .to_vec();
            prefix.extend_from_slice(space.as_bytes());
            let mut after = after.map(|seq| {
                let mut cursor = prefix.clone();
                cursor.extend_from_slice(&seq.0.to_be_bytes());
                cursor
            });
            let mut found = Vec::new();
            loop {
                let page =
                    ctx.tx
                        .scan_after::<MessageRef>(POSTING, &prefix, after.as_deref(), 64)?;
                if page.is_empty() {
                    break;
                }
                for (at, message) in page {
                    after = Some(at);
                    let mut matches = true;
                    for term in &terms {
                        if !ctx.tx.exists(POSTING, &key(term, message))? {
                            matches = false;
                            break;
                        }
                    }
                    if matches && crate::dispatch::retention_gate(ctx, message)?.is_ok() {
                        found.push(message);
                    }
                    if found.len() >= limit.min(256) {
                        return Ok(found);
                    }
                }
            }
            Ok(found)
        })
        .await
    }
}
