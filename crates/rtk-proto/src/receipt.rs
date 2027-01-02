//! Issuer-labeled receipts (§9.2). Every receipt states what its issuer observed, and no
//! receipt implies another. A receipt can only be built for an issuer of its issuer role, and is
//! signed with a broker key when a broker issues it and a device key otherwise.

use rtk_crypto::StatementClass;
use rtk_types::{
    AttemptId, DeviceId, EffectId, LinkId, MessageRef, Outcome, PrincipalId, SecretHandleId,
    Timestamp, WakeLevel, WakeTier,
};
use serde::{Deserialize, Serialize};

use crate::ProtoError;
use crate::ids::BrokerId;
use crate::sign::{Statement, classes};

/// The §9.2 receipts and §8.4's non-agent endpoint acknowledgment.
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
    /// The issuer reports a burn action on its copy (a claim).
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
    /// A non-agent recipient acknowledged the message (§8.4).
    AcknowledgedByEndpoint,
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
    /// Every kind, with the §8.4 acknowledgment appended.
    pub const ALL: [ReceiptKind; 16] = [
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
        ReceiptKind::AcknowledgedByEndpoint,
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
            | ReceiptKind::AcknowledgedByEndpoint
            | ReceiptKind::AcknowledgedByAgent
            | ReceiptKind::ActedUpon
            | ReceiptKind::OutcomeUnknown
            | ReceiptKind::BridgePosted
            | ReceiptKind::NoticeSent
            | ReceiptKind::SecretUsed => ReceiptIssuer::Device,
        }
    }

    /// Both recipient acknowledgments settle delivery and read obligations (§8.4).
    pub fn acknowledges(self) -> bool {
        matches!(
            self,
            Self::AcknowledgedByAgent | Self::AcknowledgedByEndpoint
        )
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
    /// A broker activity ping, identified by the same webhook-id used across retries.
    Ping {
        /// The registration that owns the sink.
        registration: rtk_types::RegistrationId,
        /// Earlier attempts that may also have arrived (§10.2).
        /// Absent on historical receipts which did not attest a count.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        possible_duplicates: Option<u64>,
        /// The opaque CloudEvents identifier.
        event: String,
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Receipt {
    kind: ReceiptKind,
    subject: ReceiptSubject,
    issuer: Issuer,
    observed_at: Timestamp,
    /// Omitted where no tier is named, which keeps the encoding receipts had before they could
    /// name one: a signed or sealed receipt of that time is read and verified as it was written.
    #[serde(skip_serializing_if = "Option::is_none")]
    tier: Option<WakeTier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wake_decision: Option<(PrincipalId, WakeLevel, WakeLevel)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    view: Option<u32>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    files_remain: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    hidden_until: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    queue_device: Option<DeviceId>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    expiry: Vec<(PrincipalId, Outcome)>,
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
            tier: None,
            wake_decision: None,
            view: None,
            files_remain: false,
            hidden_until: None,
            queue_device: None,
            expiry: Vec::new(),
        })
    }

    /// Close exactly this principal-wide view ordinal, even if another
    /// attempt on the same device has overtaken the acknowledgment (§8.4).
    pub fn acknowledging_view(mut self, ordinal: u32) -> Result<Self, ProtoError> {
        if !self.kind.acknowledges() || ordinal == 0 {
            return Err(ProtoError::Invalid("view acknowledgment"));
        }
        self.view = Some(ordinal);
        Ok(self)
    }

    pub fn view(&self) -> Option<u32> {
        self.view
    }

    /// The message is hidden and retained under the floor, not deleted (§8.1).
    pub fn hidden_until(&self) -> Option<Timestamp> {
        self.hidden_until
    }

    pub fn with_hidden_until(mut self, floor: Timestamp) -> Result<Self, ProtoError> {
        if self.kind != ReceiptKind::Burned
            || !matches!(self.subject, ReceiptSubject::Message(_))
            || self.files_remain
            || self.queue_device.is_some()
            || !self.expiry.is_empty()
            || floor <= self.observed_at
        {
            return Err(ProtoError::Invalid("hidden copy"));
        }
        self.hidden_until = Some(floor);
        Ok(self)
    }

    /// Hidden copies cannot discharge a deletion obligation (§9.2).
    pub fn claims_deletion(&self) -> bool {
        self.kind == ReceiptKind::Burned && self.hidden_until.is_none()
    }

    /// Except the message's files from a broker's deletion claim (§8.1). Access to them through this
    /// message has ended, but their bytes may still be kept by a duty or wait for removal.
    pub fn with_files_remaining(mut self) -> Result<Self, ProtoError> {
        if !self.claims_deletion()
            || !matches!(self.issuer, Issuer::Broker(_))
            || !matches!(self.subject, ReceiptSubject::Message(_))
        {
            return Err(ProtoError::WrongIssuer);
        }
        self.files_remain = true;
        Ok(self)
    }

    /// Whether this deletion claim leaves out the bytes of the message's files.
    pub fn files_remain(&self) -> bool {
        self.files_remain
    }

    /// Scope a broker burn to one recipient queue, never the shared ciphertext (§8.2).
    pub fn for_queue(mut self, device: DeviceId) -> Result<Self, ProtoError> {
        if !self.claims_deletion()
            || !matches!(self.issuer, Issuer::Broker(_))
            || !matches!(self.subject, ReceiptSubject::Message(_))
            || !self.expiry.is_empty()
        {
            return Err(ProtoError::WrongIssuer);
        }
        self.queue_device = Some(device);
        Ok(self)
    }

    /// The single device whose queue entry was cleared, if this is a queue claim.
    pub fn queue_device(&self) -> Option<DeviceId> {
        self.queue_device
    }

    /// Bind the sender's per-recipient ceiling outcomes (§8.3) to a broker deletion claim.
    pub fn with_expiry(mut self, expiry: Vec<(PrincipalId, Outcome)>) -> Result<Self, ProtoError> {
        if !self.claims_deletion()
            || !matches!(self.issuer, Issuer::Broker(_))
            || !matches!(self.subject, ReceiptSubject::Message(_))
            || self.queue_device.is_some()
            || !expiry.windows(2).all(|pair| pair[0].0 < pair[1].0)
            || !expiry.iter().all(|(_, outcome)| {
                matches!(
                    outcome,
                    Outcome::ExpiredUndelivered | Outcome::ExpiredUnacknowledged
                )
            })
        {
            return Err(ProtoError::WrongIssuer);
        }
        self.expiry = expiry;
        Ok(self)
    }

    /// Unmet delivery or acknowledgment at the ceiling, by recipient principal.
    pub fn expiry(&self) -> &[(PrincipalId, Outcome)] {
        &self.expiry
    }

    /// The target device's admission decision, independent of reading or injection
    /// (§11.2, §12.9). Only the grant and resulting level are disclosed.
    pub fn with_wake_decision(
        mut self,
        target: PrincipalId,
        granted: WakeLevel,
        admitted: WakeLevel,
    ) -> Result<Self, ProtoError> {
        if self.kind != ReceiptKind::Validated
            || !matches!(self.subject, ReceiptSubject::Message(_))
            || granted == WakeLevel::None
            || admitted > granted
        {
            return Err(ProtoError::WrongIssuer);
        }
        self.wake_decision = Some((target, granted, admitted));
        Ok(self)
    }

    /// The recipient, the grant (including a joined wake) and the level admitted.
    pub fn wake_decision(&self) -> Option<(PrincipalId, WakeLevel, WakeLevel)> {
        self.wake_decision
    }

    /// The lower level observed by this device, without the private rule.
    pub fn reduced_wake(&self) -> Option<WakeLevel> {
        let (_, granted, admitted) = self.wake_decision?;
        (admitted < granted).then_some(admitted)
    }

    /// Name the wake tier that delivered the message (§17.1: "Receipts report which tier
    /// delivered"). Only a receipt about a dispatch has one, and the tier C wrapper reports
    /// `written-to-pty`, never `injected-into-context`: anything else is
    /// [`ProtoError::WrongIssuer`].
    pub fn delivered_by(mut self, tier: WakeTier) -> Result<Self, ProtoError> {
        let allowed = match self.kind {
            ReceiptKind::DispatchAttempted => true,
            ReceiptKind::InjectedIntoContext => tier != WakeTier::C,
            ReceiptKind::WrittenToPty => tier == WakeTier::C,
            _ => false,
        };
        if !allowed {
            return Err(ProtoError::WrongIssuer);
        }
        self.tier = Some(tier);
        Ok(self)
    }

    /// The wake tier that delivered the message, where the issuer named one.
    pub fn tier(&self) -> Option<WakeTier> {
        self.tier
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

impl<'de> Deserialize<'de> for Receipt {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            kind: ReceiptKind,
            subject: ReceiptSubject,
            issuer: Issuer,
            observed_at: Timestamp,
            #[serde(default)]
            tier: crate::compat::Newer<Option<WakeTier>>,
            #[serde(default)]
            wake_decision: crate::compat::Newer<Option<(PrincipalId, WakeLevel, WakeLevel)>>,
            #[serde(default)]
            view: crate::compat::Newer<Option<u32>>,
            #[serde(default)]
            files_remain: crate::compat::Newer<bool>,
            #[serde(default)]
            hidden_until: crate::compat::Newer<Option<Timestamp>>,
            #[serde(default)]
            queue_device: crate::compat::Newer<Option<DeviceId>>,
            #[serde(default)]
            expiry: crate::compat::Newer<Vec<(PrincipalId, Outcome)>>,
        }
        let fields: Fields = crate::compat::fields(deserializer)?;
        Receipt::new(
            fields.kind,
            fields.subject,
            fields.issuer,
            fields.observed_at,
        )
        .and_then(|receipt| match fields.wake_decision.0 {
            Some((target, granted, admitted)) => {
                receipt.with_wake_decision(target, granted, admitted)
            }
            None => Ok(receipt),
        })
        .and_then(|receipt| match fields.view.0 {
            Some(view) => receipt.acknowledging_view(view),
            None => Ok(receipt),
        })
        .and_then(|receipt| match fields.queue_device.0 {
            Some(device) => receipt.for_queue(device),
            None => Ok(receipt),
        })
        .and_then(|receipt| match fields.tier.0 {
            Some(tier) => receipt.delivered_by(tier),
            None => Ok(receipt),
        })
        .and_then(|receipt| match fields.files_remain.0 {
            true => receipt.with_files_remaining(),
            false => Ok(receipt),
        })
        .and_then(|receipt| match fields.hidden_until.0 {
            Some(floor) => receipt.with_hidden_until(floor),
            None => Ok(receipt),
        })
        .and_then(|receipt| {
            if fields.expiry.0.is_empty() {
                Ok(receipt)
            } else {
                receipt.with_expiry(fields.expiry.0)
            }
        })
        .map_err(serde::de::Error::custom)
    }
}
