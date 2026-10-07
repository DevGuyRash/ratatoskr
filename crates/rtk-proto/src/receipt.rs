//! Issuer-labeled receipts (§9.2). Every receipt states what its issuer observed, and no
//! receipt implies another. A receipt can only be built for an issuer of its issuer role, and is
//! signed with a broker key when a broker issues it and a device key otherwise.

use rtk_crypto::StatementClass;
use rtk_types::{AttemptId, DeviceId, EffectId, LinkId, MessageRef, SecretHandleId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::ProtoError;
use crate::ids::BrokerId;
use crate::sign::{Statement, classes};

/// The fifteen receipt kinds of §9.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReceiptKind {
    /// The broker accepted the message.
    AcceptedByBroker,
    /// The recipient's endpoint received it (pipeline step 1).
    DeliveredToEndpoint,
    /// It passed the validation pipeline (step 5).
    Validated,
    /// The endpoint attempted dispatch (step 7).
    DispatchAttempted,
    /// It was injected into the agent's context (a claim).
    InjectedIntoContext,
    /// It was written to the agent's PTY; not injection.
    WrittenToPty,
    /// The agent acknowledged it.
    AcknowledgedByAgent,
    /// The agent says it acted on it (a claim).
    ActedUpon,
    /// The effect's outcome cannot be determined.
    OutcomeUnknown,
    /// The issuer deleted its copy (a claim).
    Burned,
    /// The sink returned a 2xx response.
    WebhookDelivered,
    /// The platform accepted the post.
    BridgePosted,
    /// The platform accepted a notify notice.
    NoticeSent,
    /// The custodian performed a use of the stated kind at the stated destination (a claim).
    SecretUsed,
    /// The broker saw a redemption request for the link.
    LinkRedeemed,
}

/// Who may issue a receipt kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReceiptIssuer {
    /// Only a broker.
    Broker,
    /// Only a device (an endpoint, agent sidecar, Tier C wrapper, bridge, or custodian).
    Device,
    /// A broker or a device (`burned`, `webhook-delivered`).
    Either,
}

impl ReceiptKind {
    /// Every kind, in §9.2's order.
    pub const ALL: [ReceiptKind; 15] = [
        ReceiptKind::AcceptedByBroker,
        ReceiptKind::DeliveredToEndpoint,
        ReceiptKind::Validated,
        ReceiptKind::DispatchAttempted,
        ReceiptKind::InjectedIntoContext,
        ReceiptKind::WrittenToPty,
        ReceiptKind::AcknowledgedByAgent,
        ReceiptKind::ActedUpon,
        ReceiptKind::OutcomeUnknown,
        ReceiptKind::Burned,
        ReceiptKind::WebhookDelivered,
        ReceiptKind::BridgePosted,
        ReceiptKind::NoticeSent,
        ReceiptKind::SecretUsed,
        ReceiptKind::LinkRedeemed,
    ];

    /// Who may issue it.
    pub const fn issuer(self) -> ReceiptIssuer {
        match self {
            ReceiptKind::AcceptedByBroker | ReceiptKind::LinkRedeemed => ReceiptIssuer::Broker,
            ReceiptKind::Burned | ReceiptKind::WebhookDelivered => ReceiptIssuer::Either,
            ReceiptKind::DeliveredToEndpoint
            | ReceiptKind::Validated
            | ReceiptKind::DispatchAttempted
            | ReceiptKind::InjectedIntoContext
            | ReceiptKind::WrittenToPty
            | ReceiptKind::AcknowledgedByAgent
            | ReceiptKind::ActedUpon
            | ReceiptKind::OutcomeUnknown
            | ReceiptKind::BridgePosted
            | ReceiptKind::NoticeSent
            | ReceiptKind::SecretUsed => ReceiptIssuer::Device,
        }
    }

    /// Whether §9.2 marks the receipt "(a claim)".
    pub const fn is_claim(self) -> bool {
        matches!(
            self,
            ReceiptKind::InjectedIntoContext
                | ReceiptKind::ActedUpon
                | ReceiptKind::Burned
                | ReceiptKind::SecretUsed
        )
    }
}

/// The issuer named on a receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Issuer {
    /// A broker, named by its key.
    Broker(BrokerId),
    /// A device.
    Device(DeviceId),
}

/// What a receipt is about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReceiptSubject {
    /// A sequenced message.
    Message(MessageRef),
    /// An effect attempt.
    Effect {
        /// The logical effect.
        effect_id: EffectId,
        /// The attempt.
        attempt_id: AttemptId,
    },
    /// A secret use: the use kind and destination, never the value.
    SecretUse {
        /// The handle used.
        handle: SecretHandleId,
        /// The use as the policy names it.
        use_name: String,
        /// The destination it was used at.
        destination: String,
    },
    /// A link redemption, from a stated IP class.
    Link {
        /// The link.
        link: LinkId,
        /// The redeemer's IP class.
        ip_class: String,
    },
}

/// A receipt. Build it with [`Receipt::new`], which enforces the issuer role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawReceipt")]
pub struct Receipt {
    kind: ReceiptKind,
    subject: ReceiptSubject,
    issuer: Issuer,
    observed_at: Timestamp,
}

impl Receipt {
    /// A receipt of `kind` from `issuer`; refused with [`ProtoError::WrongIssuer`] when the
    /// issuer is outside the kind's issuer role.
    pub fn new(
        kind: ReceiptKind,
        subject: ReceiptSubject,
        issuer: Issuer,
        observed_at: Timestamp,
    ) -> Result<Self, ProtoError> {
        let allowed = matches!(
            (kind.issuer(), issuer),
            (
                ReceiptIssuer::Broker | ReceiptIssuer::Either,
                Issuer::Broker(_)
            ) | (
                ReceiptIssuer::Device | ReceiptIssuer::Either,
                Issuer::Device(_)
            )
        );
        if !allowed {
            return Err(ProtoError::WrongIssuer);
        }
        Ok(Receipt {
            kind,
            subject,
            issuer,
            observed_at,
        })
    }

    /// The kind.
    pub fn kind(&self) -> ReceiptKind {
        self.kind
    }

    /// What it is about.
    pub fn subject(&self) -> &ReceiptSubject {
        &self.subject
    }

    /// Who issued it.
    pub fn issuer(&self) -> Issuer {
        self.issuer
    }

    /// When the issuer observed it.
    pub fn observed_at(&self) -> Timestamp {
        self.observed_at
    }
}

impl Statement for Receipt {
    fn statement_class(&self) -> StatementClass {
        match self.issuer {
            Issuer::Broker(_) => classes::RECEIPT_BROKER,
            Issuer::Device(_) => classes::RECEIPT_DEVICE,
        }
    }
}

#[derive(Deserialize)]
struct RawReceipt {
    kind: ReceiptKind,
    subject: ReceiptSubject,
    issuer: Issuer,
    observed_at: Timestamp,
}

impl TryFrom<RawReceipt> for Receipt {
    type Error = ProtoError;

    fn try_from(raw: RawReceipt) -> Result<Self, Self::Error> {
        Receipt::new(raw.kind, raw.subject, raw.issuer, raw.observed_at)
    }
}
