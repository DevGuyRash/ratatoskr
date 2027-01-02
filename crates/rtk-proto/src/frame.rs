//! Frames (§4.3) and the core frame bodies, plus the transport seam.
//!
//! `Frame { cap, op, corr, body }`: `body` is the RCE encoding of a type the capability's owning
//! crate defines, so the broker routes by `(cap, op)` and no single enum is edited by every
//! crate. The core frames (session, send, deliver, receipts, attempts, cursor) are defined here
//! under the mandatory-security capabilities every peer supports: session and message frames
//! under `core.signature-binding`, typed refusals and backpressure under `core.typed-outcomes`,
//! attempt-journal frames under `journal.evidence`.

use std::future::Future;

use futures::StreamExt;
use futures::channel::mpsc;
use rtk_codec::Limits;
use rtk_types::{
    AttemptId, CapabilityId, DurationMs, HasOutcome, MessageRef, Outcome, Seq, SpaceId,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::ProtoError;
use crate::annotation::SignedAnnotation;
use crate::effect::EvidenceEvent;
use crate::header::SignedHeader;
use crate::message::UnvalidatedMessage;
use crate::receipt::Receipt;
use crate::sign::Signed;

/// The default bound on an encoded frame (and a frame batch): 16 MiB.
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

/// One frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame {
    /// The capability that defines `op`.
    pub cap: CapabilityId,
    /// The operation.
    pub op: String,
    /// Correlates a response with its request.
    pub corr: u64,
    /// The RCE encoding of the operation's body type.
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
}

impl Frame {
    /// A frame carrying `body` under its type's capability and operation.
    pub fn wrap<B: FrameBody>(corr: u64, body: &B) -> Result<Frame, ProtoError> {
        let cap = B::CAP
            .parse()
            .map_err(|_| ProtoError::Invalid("frame capability"))?;
        Ok(Frame {
            cap,
            op: B::OP.to_owned(),
            corr,
            body: rtk_codec::to_vec(body)?,
        })
    }

    /// Whether the frame carries `B`.
    pub fn is<B: FrameBody>(&self) -> bool {
        self.cap.as_str() == B::CAP && self.op == B::OP
    }

    /// Decode the body as `B`; refused when the frame carries another operation.
    pub fn open<B: FrameBody>(&self) -> Result<B, ProtoError> {
        if !self.is::<B>() {
            return Err(ProtoError::UnexpectedOperation);
        }
        let limits = Limits {
            max_size: self.body.len(),
            ..Limits::DEFAULT
        };
        Ok(rtk_codec::from_slice_with_limits(&self.body, limits)?)
    }

    /// The frame's canonical encoding.
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        Ok(rtk_codec::to_vec(self)?)
    }

    /// Decode one frame of at most `max_len` bytes; larger input is refused unread.
    pub fn decode(bytes: &[u8], max_len: usize) -> Result<Frame, ProtoError> {
        if bytes.len() > max_len {
            return Err(ProtoError::FrameTooLarge {
                len: bytes.len(),
                limit: max_len,
            });
        }
        let limits = Limits {
            max_size: max_len,
            ..Limits::DEFAULT
        };
        Ok(rtk_codec::from_slice_with_limits(bytes, limits)?)
    }
}

/// A frame body type: the capability and operation it travels under.
pub trait FrameBody: Serialize + DeserializeOwned {
    /// The capability identifier.
    const CAP: &'static str;
    /// The operation.
    const OP: &'static str;
}

/// The capabilities the core frames travel under (all mandatory-security, §23.4).
pub mod caps {
    /// Session, send, deliver, receipt, denial and cursor frames.
    pub const SIGNATURE_BINDING: &str = "core.signature-binding";
    /// Typed refusals and backpressure.
    pub const TYPED_OUTCOMES: &str = "core.typed-outcomes";
    /// Attempt-journal append and acknowledgment.
    pub const EVIDENCE_JOURNAL: &str = "journal.evidence";
}

/// The core operations.
pub mod ops {
    /// [`ClientHello`](crate::ClientHello).
    pub const SESSION_HELLO: &str = "session.hello";
    /// The signed [`BrokerChallenge`](crate::BrokerChallenge).
    pub const SESSION_CHALLENGE: &str = "session.challenge";
    /// [`SessionProve`](crate::SessionProve).
    pub const SESSION_PROVE: &str = "session.prove";
    /// [`SessionReady`](crate::SessionReady).
    pub const SESSION_READY: &str = "session.ready";
    /// [`SessionResume`](crate::SessionResume).
    pub const SESSION_RESUME: &str = "session.resume";
    /// [`SessionClose`](crate::SessionClose).
    pub const SESSION_CLOSE: &str = "session.close";
    /// [`SendMessage`](crate::SendMessage).
    pub const SEND: &str = "send";
    /// [`SendAccepted`](crate::SendAccepted).
    pub const SEND_ACCEPTED: &str = "send.accepted";
    /// [`Deliver`](crate::Deliver).
    pub const DELIVER: &str = "deliver";
    /// A signed broker notice in the member delivery stream (§17.3).
    pub const NOTICE: &str = "space.notice";
    /// An HPKE-protected Welcome in the member delivery stream (§17.3).
    pub const WELCOME: &str = "space.welcome";
    /// [`Receipts`](crate::Receipts).
    pub const RECEIPTS: &str = "receipts";
    /// [`Denial`](crate::Denial).
    pub const DENIAL: &str = "denial";
    /// [`CursorRead`](crate::CursorRead).
    pub const CURSOR_READ: &str = "cursor.read";
    /// [`CursorEnd`](crate::CursorEnd).
    pub const CURSOR_END: &str = "cursor.end";
    /// [`AttemptAppend`](crate::AttemptAppend).
    pub const ATTEMPT_APPEND: &str = "attempt.append";
    /// [`AttemptAck`](crate::AttemptAck).
    pub const ATTEMPT_ACK: &str = "attempt.ack";
    /// [`Refused`](crate::Refused).
    pub const REFUSED: &str = "refused";
    /// [`Overloaded`](crate::Overloaded).
    pub const OVERLOADED: &str = "overloaded";
}

/// Maximum total attachments on one message, checked before upload (§7.9).
pub const MAX_ATTACHMENTS: usize = 64;

/// Metadata reported with the authenticated send (§9.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SendAudit {
    GrantIssued,
    Declassified,
}

/// A sequenced parent request's proof, from the broker that sequenced it: its broker-signed
/// annotation and its sender-signed header (§6.4: ancestry across brokers is checked against a
/// signed receipt).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParentProof {
    /// The parent's delivery annotation, signed by its sequencer.
    pub annotation: SignedAnnotation,
    /// The parent's header.
    pub header: SignedHeader,
    /// If a key that the sequencer replaced since signed the annotation: the paths that show that
    /// the key had vouched for this position before it was retired. The brokers define the form.
    #[serde(default, with = "serde_bytes", skip_serializing_if = "Vec::is_empty")]
    pub vouched: Vec<u8>,
}

/// Submit a message (§5): the sender-signed header and the MLS message. The device's monotonic
/// state generation rides along, signed with the frame batch (§4.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendMessage {
    /// Submission only. Never copied into delivery or deduplication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_instruction: Option<crate::Signed<crate::files::FileInstruction>>,
    /// The sender's account of the sealed decision, effective on acceptance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<SendAudit>,
    /// The signed header; its `idempotency_key` deduplicates retries of this send.
    pub header: SignedHeader,
    /// The MLS message, its AAD the signed header. In a transparent space, for a kind that travels
    /// in the clear, an encoded [`ClearMessage`](crate::ClearMessage).
    #[serde(with = "serde_bytes")]
    pub mls: Vec<u8>,
    /// The device's monotonic state generation.
    pub device_generation: u64,
    /// The receipt for a parent on another sequencer (§6.4). In a bundle
    /// the device signs this together with the child, including its presence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_proof: Option<Box<ParentProof>>,
}

/// The broker accepted a send: the `accepted-by-broker` receipt, the annotation with the
/// sequence number and `wake_granted`, and the wake outcome when the grant is below the request
/// (`wake-downgraded: rate-limit`, `wake-denied: no-right`). A retry with the same idempotency key
/// returns the earlier result, marked deduplicated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendAccepted {
    /// `accepted-by-broker`.
    pub receipt: Signed<Receipt>,
    /// The delivery annotation.
    pub annotation: SignedAnnotation,
    /// The wake outcome, when the request was not granted as asked.
    pub wake: Option<Outcome>,
    /// Whether this is the earlier result of a duplicate send.
    pub deduplicated: bool,
}

/// Deliver a sequenced message to a recipient (§5): ciphertext with the broker's annotation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deliver {
    /// The broker's annotation.
    pub annotation: SignedAnnotation,
    /// The sender-signed header.
    pub header: SignedHeader,
    /// The MLS message, or an encoded [`ClearMessage`](crate::ClearMessage), as it was sent.
    #[serde(with = "serde_bytes")]
    pub mls: Vec<u8>,
}

/// A negotiated §11.5 delivery. Peers without wake.join receive an ordinary Deliver.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinedDelivery {
    /// The usual delivery, with no independent wake grant.
    pub delivery: Deliver,
    /// Evidence of the broker decision, separate from the sender's header.
    pub join: crate::Signed<crate::WakeJoin>,
}

impl From<Deliver> for UnvalidatedMessage {
    fn from(deliver: Deliver) -> Self {
        UnvalidatedMessage::new(deliver.annotation, deliver.header, deliver.mls)
    }
}

/// Receipts an endpoint reports (`delivered-to-endpoint`, `validated`, the
/// `injected-into-context` claim, …).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipts {
    /// The signed receipts.
    pub receipts: Vec<Signed<Receipt>>,
}

/// A recipient's typed denial of a message it rejected in validation; the broker forwards it to
/// the sender (§6.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Denial {
    /// The rejected message.
    pub message: MessageRef,
    /// Why.
    pub outcome: Outcome,
    /// Only for a rule marked for disclosure. The broker cannot read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_rule: Option<rtk_crypto::HpkeEnvelope>,
}

/// Read a space from a cursor (§5); allowed even when the broker is fail-closed (§19).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CursorRead {
    /// The space.
    pub space: SpaceId,
    /// Everything after this sequence number.
    pub after: Seq,
    /// At most this many items. Zero requests the authorized end position and live E1 status without deliveries.
    pub max: u32,
}

/// The end of a cursor read or catch-up for a space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CursorEnd {
    /// Only a zero-item preview read reports live session E1 availability (§19, §21.5).
    /// An older peer or an unavailable observation supplies no evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e1_available: Option<bool>,
    /// The space.
    pub space: SpaceId,
    /// The last sequence number sent.
    pub through: Seq,
}

/// Append to the execution-evidence journal (§10.3): an attempt (with its disclosure intent, as
/// one append), an outcome, a reconciliation, or an approval consumption.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptAppend {
    /// Last applied space sequence at approval recheck. Outside the event so a
    /// retry may refresh its standing without changing the attempt's identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approvals_through: Option<Seq>,
    /// The space whose journal scope it goes to.
    pub space: SpaceId,
    /// The event.
    pub event: EvidenceEvent,
}

/// The broker's acknowledgment that an evidence append is durable: the commit point after which
/// an executor may make the external call. Refusals (`fenced`, `journal-unavailable`) come as
/// [`Refused`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct AttemptAck {
    /// The attempt acknowledged.
    pub attempt_id: AttemptId,
    /// The journal position it committed at.
    pub position: u64,
    /// Whether the append had already landed (a retry with the same dedup key).
    pub deduplicated: bool,
    /// For an attempt, the broker's signature on its AttemptCommit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<rtk_crypto::Signature>,
    /// For a reconciliation, the broker's signature on its ReconciliationCommit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconciliation: Option<rtk_crypto::Signature>,
}

impl<'de> Deserialize<'de> for AttemptAck {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            attempt_id: AttemptId,
            position: u64,
            deduplicated: bool,
            #[serde(default)]
            commit: crate::compat::Newer<Option<rtk_crypto::Signature>>,
            #[serde(default)]
            reconciliation: crate::compat::Newer<Option<rtk_crypto::Signature>>,
        }
        let fields: Fields = crate::compat::fields(deserializer)?;
        Ok(Self {
            attempt_id: fields.attempt_id,
            position: fields.position,
            deduplicated: fields.deduplicated,
            commit: fields.commit.0,
            reconciliation: fields.reconciliation.0,
        })
    }
}

/// A typed refusal of the request with the same `corr`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refused {
    /// The outcome.
    pub outcome: Outcome,
}

/// Backpressure (§15.2): retry the request with the same `corr` after the delay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Overloaded {
    /// When to retry.
    pub retry_after: DurationMs,
}

macro_rules! frame_body {
    ($ty:ty, $cap:expr, $op:expr) => {
        impl FrameBody for $ty {
            const CAP: &'static str = $cap;
            const OP: &'static str = $op;
        }
    };
}

frame_body!(SendMessage, caps::SIGNATURE_BINDING, ops::SEND);
frame_body!(SendAccepted, caps::SIGNATURE_BINDING, ops::SEND_ACCEPTED);
frame_body!(
    JoinedDelivery,
    rtk_types::capabilities::WAKE_JOIN,
    "deliver.joined"
);
frame_body!(Deliver, caps::SIGNATURE_BINDING, ops::DELIVER);
frame_body!(Receipts, caps::SIGNATURE_BINDING, ops::RECEIPTS);
frame_body!(Denial, caps::SIGNATURE_BINDING, ops::DENIAL);
frame_body!(CursorRead, caps::SIGNATURE_BINDING, ops::CURSOR_READ);
frame_body!(CursorEnd, caps::SIGNATURE_BINDING, ops::CURSOR_END);
frame_body!(AttemptAppend, caps::EVIDENCE_JOURNAL, ops::ATTEMPT_APPEND);
frame_body!(AttemptAck, caps::EVIDENCE_JOURNAL, ops::ATTEMPT_ACK);
frame_body!(Refused, caps::TYPED_OUTCOMES, ops::REFUSED);
frame_body!(Overloaded, caps::TYPED_OUTCOMES, ops::OVERLOADED);

/// Why a transport could not carry a frame.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TransportError {
    /// The peer is gone.
    #[error("transport closed")]
    Closed,
    /// A frame was oversized or did not decode.
    #[error(transparent)]
    Frame(#[from] ProtoError),
}

impl HasOutcome for TransportError {
    /// `target-unavailable` for a closed transport; the frame error's outcome otherwise.
    fn outcome(&self) -> Outcome {
        match self {
            TransportError::Closed => Outcome::TargetUnavailable,
            TransportError::Frame(error) => error.outcome(),
        }
    }
}

/// One binding's frame transport (WSS, HTTPS fallback, local IPC, in-memory).
///
/// Implementations are bounded: they refuse frames larger than [`Self::max_frame_len`] in both
/// directions without reading them whole, and their send buffering is bounded, so `send` waits
/// (backpressure) when the peer is behind instead of queueing without limit. Both futures are
/// cancellation-safe: a `send` dropped before it completes has not sent the frame, and a `recv`
/// dropped before it completes has not consumed one.
pub trait FrameTransport: Send {
    /// The largest encoded frame sent or accepted.
    fn max_frame_len(&self) -> usize;

    /// Send one frame, waiting while the bounded buffer is full.
    fn send(&mut self, frame: Frame) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Receive the next frame.
    fn recv(&mut self) -> impl Future<Output = Result<Frame, TransportError>> + Send;
}

/// An in-process transport pair over bounded channels, carrying encoded frames exactly as a
/// network binding would. For in-process brokers, the harness, and tests.
pub struct MemoryTransport {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    max_frame_len: usize,
}

impl MemoryTransport {
    /// Two connected ends, each buffering at most `capacity` frames in flight toward the other.
    pub fn pair(capacity: usize, max_frame_len: usize) -> (MemoryTransport, MemoryTransport) {
        let (a_tx, b_rx) = mpsc::channel(capacity);
        let (b_tx, a_rx) = mpsc::channel(capacity);
        (
            MemoryTransport {
                tx: a_tx,
                rx: a_rx,
                max_frame_len,
            },
            MemoryTransport {
                tx: b_tx,
                rx: b_rx,
                max_frame_len,
            },
        )
    }
}

impl FrameTransport for MemoryTransport {
    fn max_frame_len(&self) -> usize {
        self.max_frame_len
    }

    async fn send(&mut self, frame: Frame) -> Result<(), TransportError> {
        let bytes = frame.encode()?;
        if bytes.len() > self.max_frame_len {
            return Err(ProtoError::FrameTooLarge {
                len: bytes.len(),
                limit: self.max_frame_len,
            }
            .into());
        }
        // Wait for capacity, then enqueue: dropping this future while it waits sends nothing,
        // and once it returns the frame is queued. (`SinkExt::send` would also wait for a flush
        // after enqueueing, so a dropped send could have delivered.)
        futures::future::poll_fn(|cx| self.tx.poll_ready(cx))
            .await
            .map_err(|_| TransportError::Closed)?;
        self.tx
            .start_send(bytes)
            .map_err(|_| TransportError::Closed)
    }

    async fn recv(&mut self) -> Result<Frame, TransportError> {
        let bytes = self.rx.next().await.ok_or(TransportError::Closed)?;
        Ok(Frame::decode(&bytes, self.max_frame_len)?)
    }
}

use crate::Statement;
use rtk_crypto::{KeyClass, StatementClass};
use rtk_types::DeviceId;

/// A peer's independently authenticated observation of this device's registered generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerGeneration {
    /// Common space in which the observation was made.
    pub space: SpaceId,
    /// Observing member device.
    pub observer: DeviceId,
    /// Device whose generation was observed.
    pub device: DeviceId,
    /// Highest signed generation the observer holds.
    pub generation: u64,
}
impl Statement for PeerGeneration {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.peer-generation", KeyClass::Device)
    }
}

/// A device publishes its own confirmed generation for one other reader of a space (§4.6).
/// An observation carries the original signature too, so no reader can invent a higher count.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationExchange {
    /// The other device.
    pub recipient: DeviceId,
    /// The sender's own generation (observer and device are the sender).
    pub current: Signed<PeerGeneration>,
    /// Recipient's signed count and sender's signed observation of it.
    pub witnessed: Option<(Signed<PeerGeneration>, Signed<PeerGeneration>)>,
}

impl Statement for GenerationExchange {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.generation-exchange", KeyClass::Device)
    }
}
