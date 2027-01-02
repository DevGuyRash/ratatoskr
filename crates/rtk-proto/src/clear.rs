//! What a member's message looks like in a transparent space (§6.2): the same signed header and the
//! same body as in a sealed space, with the body in the clear, where the broker can read it.
//!
//! MLS framing gives a sealed message its sender, its group, its epoch, and protection against
//! being changed, moved or sent twice. A clear message has no MLS framing, so its device signs a
//! [`ClearFrame`] that names the same things. The header's franking commitment binds the body to
//! it, and the header's `prev_link` keeps the sender's order (§8.6). A reader who knows the device's
//! key can therefore check who wrote a message, where and in what order, although the broker reads
//! it too.
//!
//! The space's keys and state never travel this way: [`travels_clear`] names what does.

use rtk_crypto::{SigningKey, StatementClass, VerifyingKey};
use rtk_types::{HeaderDigest, Kind, SpaceId};
use serde::{Deserialize, Serialize};

use crate::ProtoError;
use crate::body::SealedBody;
use crate::header::SignedHeader;
use crate::sign::{Signed, Statement, classes};

/// Whether a message of `kind` travels in the clear in a transparent space. `control` and
/// `checkpoint` carry the space's state and keys, the locator key among them, and `secret` carries
/// an envelope with its policy. Register names and values (`state`, §6.13) also stay sealed.
/// The public kind lets the sender, broker and members decide this alike.
pub fn travels_clear(kind: &Kind) -> bool {
    !matches!(
        kind,
        Kind::Control | Kind::Checkpoint | Kind::Secret | Kind::State
    )
}

/// What the sending device signs over a clear message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearFrame {
    /// The space.
    pub space: SpaceId,
    /// The MLS epoch the message was written in: the roster it was written for and by.
    pub epoch: u64,
    /// The header, which commits to the body.
    pub header: HeaderDigest,
}

impl Statement for ClearFrame {
    fn statement_class(&self) -> StatementClass {
        classes::CLEAR_FRAME
    }
}

/// A clear message's content. It travels where a sealed message carries its MLS message
/// ([`crate::SendMessage::mls`], [`crate::Deliver::mls`]), behind a prefix no MLS message has, so
/// that neither is ever read as the other. The prefix does not say which form a message should
/// have: a reader knows that from the space and the header's kind, and refuses the other form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearMessage {
    frame: Signed<ClearFrame>,
    #[serde(with = "serde_bytes")]
    plaintext: Vec<u8>,
}

/// An MLS message starts with its protocol version, `0x0001` (RFC 9420 §6).
const PREFIX: &[u8] = b"ratatoskr.clear/1\0";

impl ClearMessage {
    /// Frame `plaintext`, the padded body `header` commits to, in `epoch`.
    pub fn sign(
        header: &SignedHeader,
        epoch: u64,
        plaintext: Vec<u8>,
        key: &SigningKey,
    ) -> Result<Self, ProtoError> {
        Ok(ClearMessage {
            frame: Signed::sign(
                ClearFrame {
                    space: header.statement.space,
                    epoch,
                    header: header.digest()?,
                },
                key,
            )?,
            plaintext,
        })
    }

    /// The bytes that travel.
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = PREFIX.to_vec();
        out.extend_from_slice(&rtk_codec::to_vec(self)?);
        Ok(out)
    }

    /// Read a clear message; anything else is refused.
    pub fn decode(content: &[u8]) -> Result<Self, ProtoError> {
        let body = content
            .strip_prefix(PREFIX)
            .ok_or(ProtoError::Invalid("not a clear message"))?;
        Ok(rtk_codec::from_slice_with_limits(
            body,
            rtk_codec::Limits {
                max_size: body.len(),
                ..rtk_codec::Limits::DEFAULT
            },
        )?)
    }

    /// The epoch the frame names. Read it only after [`Self::open`] succeeded.
    pub fn epoch(&self) -> u64 {
        self.frame.statement.epoch
    }

    /// The padded body.
    pub fn plaintext(&self) -> &[u8] {
        &self.plaintext
    }

    /// The body, once everything that binds it is checked under the sending device's `key`: the
    /// header's signature, the frame's signature over this very header, and the header's
    /// commitment to the body.
    pub fn open(
        &self,
        header: &SignedHeader,
        key: &VerifyingKey,
    ) -> Result<SealedBody, ProtoError> {
        header.verify(key)?;
        self.frame.verify(key)?;
        self.body(header)
    }

    /// The body `header` commits to, with every check but who signed the two: what a reader has
    /// that holds no key it could check them with. It is nobody's word but the one it got this
    /// from.
    pub fn body(&self, header: &SignedHeader) -> Result<SealedBody, ProtoError> {
        let statement = &header.statement;
        let frame = &self.frame.statement;
        if frame.space != statement.space || frame.header != header.digest()? {
            return Err(ProtoError::Invalid("a clear frame of another message"));
        }
        let body = SealedBody::from_plaintext(&self.plaintext)?;
        rtk_crypto::verify_opening(
            &statement.content_commitment,
            &body.franking_key,
            &statement.commitment_input()?,
            &body.encode()?,
        )
        .map_err(|_| ProtoError::HeaderMismatch("content commitment"))?;
        // Clear frames are themselves durable plaintext copies at the broker (§7.9).
        if body.has_timed_attachments() {
            return Err(ProtoError::HeaderMismatch(
                "timed attachment in clear frame",
            ));
        }
        if body.payload.kind() != statement.kind {
            return Err(ProtoError::HeaderMismatch("kind"));
        }
        if !travels_clear(&statement.kind) {
            return Err(ProtoError::HeaderMismatch(
                "a kind that never travels clear",
            ));
        }
        if usize::try_from(statement.size_bucket.0) != Ok(self.plaintext.len()) {
            return Err(ProtoError::HeaderMismatch("size bucket"));
        }
        Ok(body)
    }
}
