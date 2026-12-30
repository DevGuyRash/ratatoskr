//! Broker delivery annotations (§6.3): signed by the broker and kept apart from the sender's
//! header. The broker never writes into the header and the sender never writes the annotation,
//! so the requested wake (`wake_requested`, sender-signed) and the granted wake
//! (`wake_granted`, broker-signed) have separate authenticated representations (§11.2).

use rtk_crypto::{FrankingTag, StatementClass};
use rtk_types::{
    DurationMs, Generation, HeaderDigest, MessageRef, Seq, SpaceId, Timestamp, WakeLevel,
};
use serde::{Deserialize, Serialize};

use crate::sign::{Signed, Statement, classes};

/// A delivery annotation with the sequencer's signature.
pub type SignedAnnotation = Signed<DeliveryAnnotation>;

/// By default, how long after a granted wake further ones for the same recipient join it (§11.5). A broker
/// grants those no wake of their own.
pub const WAKE_WINDOW: DurationMs = DurationMs::from_secs(2);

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
    /// The sender budget interval charged for this grant (§11.3). Required for a nonzero grant. A join carries its own proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_window: Option<(Timestamp, DurationMs)>,
    /// The header this annotation belongs to, so it cannot be moved to another message.
    pub header_digest: HeaderDigest,
    /// This signed decline exhausted the coordinator's eligible pool (§6.6).
    /// Readers need not have learned the same revocations as the sequencer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub claim_exhausted: bool,
    /// Effective space and server ceiling at sequencing for a request (§6.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_hop_limit: Option<u32>,
    /// Ancestry verified by this sequencer against a foreign receipt (§6.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proven_parent: Option<(crate::AncestryDigest, u32)>,
    /// The MLS epoch of the message, part of the franking context (§9.4).
    pub epoch: u64,
    /// The device whose leaf this commit replaced on its request (§4.6 step 4).
    /// A member comparing checkpoints can verify the return independently of the signer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readmitted: Option<rtk_types::DeviceId>,
    /// The broker's franking tag `t` over the content commitment (§9.4).
    pub franking_tag: FrankingTag,
}

impl DeliveryAnnotation {
    /// A foreign receipt never establishes an edge to a namesake in this space (§6.4).
    pub fn local_parent(&self, header: &crate::PublicHeader) -> Option<rtk_types::RequestId> {
        header
            .parent_request
            .filter(|_| self.proven_parent.is_none())
    }

    /// The `{space, seq, header_digest}` reference to the annotated message (§6.7).
    pub fn message_ref(&self) -> MessageRef {
        MessageRef {
            space: self.space,
            seq: self.seq,
            header_digest: self.header_digest,
        }
    }

    /// Whether both say the same of one position. Members judge an item by the time and in the
    /// epoch it was sequenced in, so a sequencer that signs another one of either tells another
    /// history, of the same header too (§7.7, §18.5). The rest may differ between two deliveries of
    /// one item: the wake level is each recipient's own, and nothing is judged by which generation
    /// or franking key signed it.
    pub fn same_item(&self, other: &Self) -> bool {
        self.message_ref() == other.message_ref()
            && self.delivered_at == other.delivered_at
            && self.epoch == other.epoch
            && self.readmitted == other.readmitted
            && self.claim_exhausted == other.claim_exhausted
            && self.request_hop_limit == other.request_hop_limit
            && self.proven_parent == other.proven_parent
    }
}

impl Statement for DeliveryAnnotation {
    fn statement_class(&self) -> StatementClass {
        classes::DELIVERY_ANNOTATION
    }
}

/// Broker evidence that this message joined a recipient's existing wake (§11.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeJoin {
    /// A budgeted join reserves room for a late briefing (§11.5).
    pub wake_window: Option<(Timestamp, DurationMs)>,
    /// The exact delivery this decision concerns.
    pub message: MessageRef,
    /// The principal whose briefing covers it.
    pub recipient: rtk_types::PrincipalId,
    /// Dispatch ceiling after the broker applied the recipient's and sender's limits.
    pub level: WakeLevel,
}

impl Statement for WakeJoin {
    fn statement_class(&self) -> StatementClass {
        classes::WAKE_JOIN
    }
}

impl Signed<WakeJoin> {
    /// Whether this broker authorized a joined wake on this delivery to this recipient.
    pub fn covers(
        &self,
        broker: &rtk_crypto::VerifyingKey,
        recipient: rtk_types::PrincipalId,
        header: &crate::PublicHeader,
        annotation: &DeliveryAnnotation,
    ) -> bool {
        annotation.wake_granted == WakeLevel::None
            && self.statement.message == annotation.message_ref()
            && self.statement.recipient == recipient
            && header.wake_targets.contains(&recipient)
            && self.verify(broker).is_ok()
    }
}
