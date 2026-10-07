//! Broker delivery annotations (§6.3): signed by the broker and kept apart from the sender's
//! header. The broker never writes into the header and the sender never writes the annotation,
//! so the requested wake (`wake_requested`, sender-signed) and the granted wake
//! (`wake_granted`, broker-signed) have separate authenticated representations (§11.2).

use rtk_crypto::{FrankingTag, StatementClass};
use rtk_types::{Generation, HeaderDigest, MessageRef, Seq, SpaceId, Timestamp, WakeLevel};
use serde::{Deserialize, Serialize};

use crate::sign::{Signed, Statement, classes};

/// A delivery annotation with the sequencer's signature.
pub type SignedAnnotation = Signed<DeliveryAnnotation>;

/// What the sequencer attaches to a message it accepted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryAnnotation {
    /// The space the message was sequenced in.
    pub space: SpaceId,
    /// Its sequence number.
    pub seq: Seq,
    /// The sequencer generation that sequenced it; every sequenced item carries `(g, seq)`
    /// (§18.2).
    pub generation: Generation,
    /// Delivery (sequencing) time by the sequencer's clock; time-based burns and ceilings are
    /// checked against it (§8.3, §8.4).
    pub delivered_at: Timestamp,
    /// The wake level the broker granted; never higher than requested is the endpoint's rule.
    pub wake_granted: WakeLevel,
    /// The header this annotation belongs to, so it cannot be moved to another message.
    pub header_digest: HeaderDigest,
    /// The MLS epoch of the message, part of the franking context (§9.4).
    pub epoch: u64,
    /// The broker's franking tag `t` over the content commitment (§9.4).
    pub franking_tag: FrankingTag,
}

impl DeliveryAnnotation {
    /// The `{space, seq, header_digest}` reference to the annotated message (§6.7).
    pub fn message_ref(&self) -> MessageRef {
        MessageRef {
            space: self.space,
            seq: self.seq,
            header_digest: self.header_digest,
        }
    }
}

impl Statement for DeliveryAnnotation {
    fn statement_class(&self) -> StatementClass {
        classes::DELIVERY_ANNOTATION
    }
}
