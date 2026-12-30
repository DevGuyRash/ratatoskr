//! Copies of a space's messages in another space: what a cross-post, projection or fork carries
//! (§6.6, §7.9), and a summary with the lineage of its sources. The endpoint makes and checks
//! them; the broker reads their text where the space is transparent (§6.2).
use std::collections::BTreeSet;

use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{
    Attachment, ControlPayload, ExternalPayload, HeaderBurnClass, Payload, SealedBody, Signed,
    SignedAnnotation, SignedHeader, Statement,
};
use rtk_types::{
    Generation, MessageRef, Outcome, PrincipalId, RetentionClass, SpaceId, ThreadId, Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::{DeliveryError, Result, TaintLineage};

/// The source a copy in a transparent space names: that it is a copy, and no more. Which space and
/// messages it came from, and who was in the space it is in, the members are told in a control,
/// which stays sealed ([`ProjectionManifest::without_source`]).
pub const UNNAMED_SOURCE: &str = "ratatoskr:space/";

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<rtk_types::Timestamp>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub erased: bool,
    pub name: String,
    pub media_type: String,
    pub size: u64,
    pub ciphertext_hash: [u8; 32],
}
impl AttachmentInfo {
    /// What `value` is, without the key that opens it.
    pub fn of(value: &Attachment) -> Self {
        Self {
            expires_at: value.expires_at,
            erased: value.erased(),
            name: value.name.clone(),
            media_type: value.media_type.clone(),
            size: value.size,
            ciphertext_hash: value.sealed.ciphertext_hash,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportSelection {
    /// Explicit §8.8 retention exception bound into the cross-post approval. Never a projection.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub separate_export: bool,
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
    /// Omitted from the clear statement in a transparent space.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<rtk_proto::ProjectionBinding>,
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
impl ProjectionManifest {
    /// What a copy says of itself where everyone can read it: nothing of the space it came from,
    /// and nobody's name.
    pub fn without_source(&self) -> Self {
        Self {
            selection: ExportSelection {
                sources: Vec::new(),
                selection_rule: String::new(),
                audience: BTreeSet::new(),
                ..self.selection.clone()
            },
            binding: None,
            source_policy: Generation(0),
            ..self.clone()
        }
    }

    /// Whether this is the statement without its source.
    pub fn is_without_source(&self) -> bool {
        self.selection.sources.is_empty()
    }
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
        self.text_with(|outside| outside.content.clone())
    }

    /// [`text`](Self::text), with the words of a message from outside as `read` finds them in what
    /// its carrier wrapped around them.
    pub fn text_with(&self, read: impl Fn(&ExternalPayload) -> Vec<u8>) -> Result<Option<String>> {
        copied_text_with(&self.payloads, read)
    }

    /// The first message from outside its space among what was copied, however deep: a copy of
    /// one is nobody's word either.
    pub fn outside(&self) -> Option<ExternalPayload> {
        let mut pending: Vec<_> = self.payloads.iter().cloned().map(|p| (0, p)).collect();
        let mut visited = 0usize;
        while let Some((depth, payload)) = pending.pop() {
            visited += 1;
            if depth > 64 || visited > 4096 {
                return None;
            }
            let Payload::External(value) = payload else {
                continue;
            };
            if value.source.starts_with("ratatoskr:space/") {
                let derived = Self::decode(&value.content).ok()?;
                pending.extend(derived.payloads.into_iter().map(|p| (depth + 1, p)));
            } else if value.source == RESHARE_SOURCE {
                let original = Reshared::decode(&value).and_then(|r| r.committed()).ok()?;
                pending.push((depth + 1, original.payload));
            } else {
                return Some(value);
            }
        }
        None
    }
}

/// The `source` of a message that a member shared again inside its own space (§7.3).
pub const RESHARE_SOURCE: &str = "ratatoskr:re-share";

/// What such a copy carries: one message as its author sent it.
#[derive(Clone, Serialize, Deserialize)]
pub struct Reshared {
    pub author: PrincipalId,
    pub header: SignedHeader,
    pub annotation: SignedAnnotation,
    /// The canonical body encoding the header's commitment covers.
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
}

impl Reshared {
    /// Read the content of an external payload whose source is [`RESHARE_SOURCE`].
    pub fn decode(value: &ExternalPayload) -> Result<Self> {
        rtk_codec::from_slice(&value.content).map_err(|_| DeliveryError::Invalid("shared message"))
    }

    /// The body the header commits to, or a refusal.
    pub fn committed(&self) -> Result<SealedBody> {
        let mut framed = Vec::with_capacity(self.body.len() + 10);
        rtk_codec::write_bytes(&mut framed, &self.body);
        let malformed = |_| DeliveryError::Invalid("shared body");
        let body = SealedBody::from_plaintext(&framed).map_err(malformed)?;
        let header = &self.header.statement;
        let input = header.commitment_input().map_err(malformed)?;
        if rtk_crypto::commit(&body.franking_key, &input, &self.body) != header.content_commitment
            || body.payload.kind() != header.kind
        {
            return Err(Outcome::HeaderMismatch.into());
        }
        Ok(body)
    }
}

/// The prose of `payloads`, which are copied, in their order.
pub fn copied_text(payloads: &[Payload]) -> Result<Option<String>> {
    copied_text_with(payloads, |outside| outside.content.clone())
}

fn copied_text_with(
    payloads: &[Payload],
    read: impl Fn(&ExternalPayload) -> Vec<u8>,
) -> Result<Option<String>> {
    let mut pending: Vec<_> = payloads.iter().rev().cloned().map(|p| (0, p)).collect();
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
                let derived = DerivedContent::decode(&value.content)?;
                if derived.payloads.len().saturating_add(pending.len()) > 4096 {
                    return Err(Outcome::Overloaded.into());
                }
                pending.extend(derived.payloads.into_iter().rev().map(|p| (depth + 1, p)));
                None
            }
            Payload::External(value) if value.source == RESHARE_SOURCE => {
                // Its text is the author's or nothing: never the bytes that carry it.
                if let Ok(original) = Reshared::decode(&value).and_then(|r| r.committed()) {
                    pending.push((depth + 1, original.payload));
                }
                None
            }
            Payload::External(value) => String::from_utf8(read(&value)).ok(),
            Payload::Control(ControlPayload::Domain { name, body }) if name == SUMMARY_CONTROL => {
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
        Payload::External(value) if value.source == RESHARE_SOURCE => {
            // A copy is never made of another one.
            match Reshared::decode(value)?.committed()?.payload {
                Payload::External(inner) if inner.source == RESHARE_SOURCE => None,
                original => readable_text(&original)?,
            }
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
