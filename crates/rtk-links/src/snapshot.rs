//! The content of a `view` snapshot box (PRD §13.5, §8.8, §13.8).
//!
//! A snapshot is an immutable set fixed at creation and a managed derivative. Its box holds
//! `MAGIC` followed by the canonical RCE of a [`Snapshot`]: the messages that were included,
//! each with the metadata a reader needs and the bytes of its attachments, and the references
//! of the messages that were skipped because their authors restricted derivatives (the
//! snapshot "says it skipped them"). A paste's box instead holds the pasted bytes unchanged, so
//! an R2 reader with `age` gets exactly what was pasted; a reader tells the two apart by the
//! magic line.
use crate::{Error, Result};
use rtk_types::{MessageRef, Outcome, PrincipalId, ThreadId, Timestamp};
use serde::{Deserialize, Serialize};

/// The first line of a snapshot box's content.
pub const MAGIC: &[u8] = b"rtk-snapshot/1\n";
/// The most encoded snapshot content a link carries: the endpoint↔broker frame bound, with the
/// box overhead left over (`rtk-links` boxes themselves allow 16 MiB).
pub const MAX_CONTENT: usize = 700 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotAttachment {
    pub name: String,
    pub media_type: String,
    pub size: u64,
    #[serde(with = "serde_bytes")]
    pub content: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SnapshotMessage {
    pub message: MessageRef,
    pub author: PrincipalId,
    /// The author's delegate that wrote it, as the link's creator says (§12.5). Omitted where the
    /// creator knows of none, which keeps the encoding snapshots had before they named one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_behalf_of: Option<PrincipalId>,
    pub thread: ThreadId,
    pub at: Timestamp,
    pub payload: rtk_proto::Payload,
    pub reply_to: Option<MessageRef>,
    pub refs: Vec<rtk_proto::Locator>,
    pub attachments: Vec<SnapshotAttachment>,
}

impl<'de> Deserialize<'de> for SnapshotMessage {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            message: MessageRef,
            author: PrincipalId,
            #[serde(default)]
            on_behalf_of: rtk_proto::compat::Newer<Option<PrincipalId>>,
            thread: ThreadId,
            at: Timestamp,
            payload: rtk_proto::Payload,
            reply_to: Option<MessageRef>,
            refs: Vec<rtk_proto::Locator>,
            attachments: Vec<SnapshotAttachment>,
        }
        let fields: Fields = rtk_proto::compat::fields(deserializer)?;
        Ok(Self {
            message: fields.message,
            author: fields.author,
            on_behalf_of: fields.on_behalf_of.0,
            thread: fields.thread,
            at: fields.at,
            payload: fields.payload,
            reply_to: fields.reply_to,
            refs: fields.refs,
            attachments: fields.attachments,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub messages: Vec<SnapshotMessage>,
    pub skipped: Vec<MessageRef>,
}

impl Snapshot {
    /// `MAGIC` followed by the canonical encoding; refused above [`MAX_CONTENT`].
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&rtk_codec::to_vec(self)?);
        if bytes.len() > MAX_CONTENT {
            return Err(Error::new(Outcome::Overloaded, "snapshot size"));
        }
        Ok(bytes)
    }

    /// Whether `content` is snapshot content rather than raw pasted bytes.
    pub fn is_snapshot(content: &[u8]) -> bool {
        content.starts_with(MAGIC)
    }

    /// Decode bounded snapshot content; anything else is malformed.
    pub fn decode(content: &[u8]) -> Result<Self> {
        let body = content
            .strip_prefix(MAGIC)
            .ok_or_else(|| Error::new(Outcome::Malformed, "snapshot content"))?;
        if content.len() > MAX_CONTENT {
            return Err(Error::new(Outcome::Malformed, "snapshot size"));
        }
        Ok(rtk_codec::from_slice_with_limits(
            body,
            rtk_codec::Limits {
                max_size: MAX_CONTENT,
                max_depth: 48,
                max_seq_len: 100_000,
            },
        )?)
    }
}
