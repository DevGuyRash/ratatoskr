//! Copies of a space's messages in another space: what a cross-post, projection or fork carries
//! (§6.6, §7.9), and a summary with the lineage of its sources. The endpoint makes and checks
//! them; the broker reads their text where the space is transparent (§6.2).
use std::collections::BTreeSet;

use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Attachment, ControlPayload, HeaderBurnClass, Payload, Signed, Statement};
use rtk_types::{
    Generation, MessageRef, Outcome, PrincipalId, RetentionClass, SpaceId, ThreadId, Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::{DeliveryError, Result, TaintLineage};

/// The control a summary travels under.
pub const SUMMARY_CONTROL: &str = "rtk-sdk.summary";

/// A summary and where it came from.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SummaryContent {
    pub text: String,
    pub lineage: TaintLineage,
}

/// Attachment metadata, without its key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentInfo {
    pub name: String,
    pub media_type: String,
    pub size: u64,
    pub ciphertext_hash: [u8; 32],
}
impl AttachmentInfo {
    /// What `value` is, without the key that opens it.
    pub fn of(value: &Attachment) -> Self {
        Self {
            name: value.name.clone(),
            media_type: value.media_type.clone(),
            size: value.size,
            ciphertext_hash: value.sealed.ciphertext_hash,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportSelection {
    /// All sources belong to one source space; each is authenticated and currently readable.
    pub sources: Vec<MessageRef>,
    pub destination: SpaceId,
    pub thread: ThreadId,
    /// The explicit selection is authoritative. This explanatory rule executes no code.
    pub selection_rule: String,
    pub audience: BTreeSet<PrincipalId>,
    pub projection: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionManifest {
    pub selection: ExportSelection,
    pub projector: rtk_types::DeviceId,
    pub source_policy: Generation,
    pub destination_policy: Generation,
    pub retention: RetentionClass,
    pub burn: HeaderBurnClass,
    pub at: Timestamp,
    pub content_digest: [u8; 32],
    pub attachments: Vec<AttachmentInfo>,
    pub declassified: bool,
    pub host_operated: bool,
    /// A projector is a declassification authority; recipients cannot detect omitted leaks.
    pub limitation: String,
}
impl Statement for ProjectionManifest {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.projection-manifest", KeyClass::Device)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedContent {
    pub manifest: Signed<ProjectionManifest>,
    pub payloads: Vec<Payload>,
}

impl DerivedContent {
    /// Read the content of an external payload that names a space as its source.
    pub fn decode(content: &[u8]) -> Result<Self> {
        rtk_codec::from_slice(content).map_err(|_| DeliveryError::Invalid("derived content"))
    }

    /// Render copied prose for message reads and indexing without treating copied requests
    /// as executable operations (§6.6). Nested copies are traversed with explicit bounds.
    pub fn text(&self) -> Result<Option<String>> {
        let mut pending: Vec<_> = self
            .payloads
            .iter()
            .rev()
            .cloned()
            .map(|p| (0, p))
            .collect();
        let mut text = Vec::new();
        let mut bytes = 0usize;
        let mut visited = 0usize;
        while let Some((depth, payload)) = pending.pop() {
            visited += 1;
            if depth > 64 || visited > 4096 {
                return Err(Outcome::Overloaded.into());
            }
            let value = match payload {
                Payload::Text(value) => Some(value.text),
                Payload::Notice(value) => Some(value.text),
                Payload::Progress(value) => Some(value.note),
                Payload::External(value) if value.source.starts_with("ratatoskr:space/") => {
                    let derived = Self::decode(&value.content)?;
                    if derived.payloads.len().saturating_add(pending.len()) > 4096 {
                        return Err(Outcome::Overloaded.into());
                    }
                    pending.extend(derived.payloads.into_iter().rev().map(|p| (depth + 1, p)));
                    None
                }
                Payload::External(value) => String::from_utf8(value.content).ok(),
                Payload::Control(ControlPayload::Domain { name, body })
                    if name == SUMMARY_CONTROL =>
                {
                    Some(
                        rtk_codec::from_slice::<SummaryContent>(&body)
                            .map_err(|_| DeliveryError::Invalid("summary"))?
                            .text,
                    )
                }
                _ => None,
            };
            if let Some(value) = value {
                bytes = bytes
                    .checked_add(value.len())
                    .ok_or(DeliveryError::from(Outcome::Overloaded))?;
                if bytes > 4 * 1024 * 1024 {
                    return Err(Outcome::Overloaded.into());
                }
                text.push(value);
            }
        }
        Ok((!text.is_empty()).then(|| text.join("\n")))
    }
}

/// The prose of a message: what a search of its space finds and a feed shows. Quoted excerpts,
/// secrets, keys and request arguments are none of it. Copied content that cannot be rendered
/// has no prose; content that is not what its source claims is an error.
pub fn readable_text(payload: &Payload) -> Result<Option<String>> {
    Ok(match payload {
        Payload::Text(text) => Some(text.text.clone()),
        Payload::External(value) if value.source.starts_with("ratatoskr:space/") => {
            DerivedContent::decode(&value.content)?
                .text()
                .ok()
                .flatten()
        }
        Payload::External(value) => std::str::from_utf8(&value.content).ok().map(str::to_owned),
        Payload::Control(ControlPayload::Domain { name, body }) if name == SUMMARY_CONTROL => {
            let summary: SummaryContent =
                rtk_codec::from_slice(body).map_err(|_| DeliveryError::Invalid("summary"))?;
            Some(summary.text)
        }
        _ => None,
    })
}

/// The words a search compares: maximal runs of letters and digits, in lower case.
pub fn words(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
}
