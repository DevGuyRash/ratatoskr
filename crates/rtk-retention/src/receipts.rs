//! §9.2 role checks extend the core broker/device check without duplicating wire records.
use crate::Error;
use rtk_crypto::{SigningKey, VerifyingKey};
use rtk_proto::{Issuer, Receipt, ReceiptKind, ReceiptSubject, Signed};
use rtk_types::{Outcome, Timestamp};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssuerRole {
    Broker,
    Endpoint,
    TierCWrapper,
    Agent,
    Executor,
    Reconciler,
    BridgeEndpoint,
    Custodian,
}
impl IssuerRole {
    pub fn may_issue(self, kind: ReceiptKind) -> bool {
        use IssuerRole::*;
        match kind {
            ReceiptKind::AcceptedByBroker | ReceiptKind::LinkRedeemed => self == Broker,
            ReceiptKind::DeliveredToEndpoint
            | ReceiptKind::Validated
            | ReceiptKind::DispatchAttempted
            | ReceiptKind::InjectedIntoContext
            | ReceiptKind::AcknowledgedByEndpoint
            | ReceiptKind::NoticeSent => self == Endpoint,
            ReceiptKind::WrittenToPty => self == TierCWrapper,
            ReceiptKind::AcknowledgedByAgent | ReceiptKind::ActedUpon => self == Agent,
            ReceiptKind::OutcomeUnknown => matches!(self, Executor | Reconciler),
            ReceiptKind::Burned => true,
            ReceiptKind::WebhookDelivered => matches!(self, Broker | Endpoint),
            ReceiptKind::BridgePosted => self == BridgeEndpoint,
            ReceiptKind::SecretUsed => self == Custodian,
        }
    }
}

/// The message report channel authenticates a member endpoint and its credential.
/// An agent's own endpoint runs the tier C wrapper that reports what it wrote (§17.1). Effect and
/// custody observations require their own evidence elsewhere.
pub fn member_report(kind: ReceiptKind, principal: Option<rtk_proto::PrincipalKind>) -> bool {
    match kind {
        ReceiptKind::AcknowledgedByAgent | ReceiptKind::ActedUpon | ReceiptKind::WrittenToPty => {
            principal == Some(rtk_proto::PrincipalKind::Agent)
        }
        ReceiptKind::AcknowledgedByEndpoint => {
            principal.is_some_and(|p| p != rtk_proto::PrincipalKind::Agent)
        }
        ReceiptKind::NoticeSent | ReceiptKind::WebhookDelivered => false,
        _ => IssuerRole::Endpoint.may_issue(kind),
    }
}

pub fn issue(
    role: IssuerRole,
    kind: ReceiptKind,
    subject: ReceiptSubject,
    issuer: Issuer,
    now: Timestamp,
    key: &SigningKey,
    devices: &crate::integrity::DeviceRoster,
) -> Result<Signed<Receipt>, Error> {
    check_role(role, kind, issuer)?;
    check_device_key(issuer, &key.verifying_key(), devices)?;
    if let Issuer::Broker(id) = issuer
        && id != rtk_proto::BrokerId::from_key(&key.verifying_key())
    {
        return Err(Error::Refused(Outcome::PolicyDenied));
    }
    Ok(Signed::sign(
        Receipt::new(kind, subject, issuer, now)?,
        key,
    )?)
}
pub fn verify(
    receipt: &Signed<Receipt>,
    role: IssuerRole,
    expected_issuer: Issuer,
    key: &VerifyingKey,
    devices: &crate::integrity::DeviceRoster,
) -> Result<(), Error> {
    check_device_key(expected_issuer, key, devices)?;
    let receipt = receipt.verify(key)?;
    if let Issuer::Broker(id) = expected_issuer
        && id != rtk_proto::BrokerId::from_key(key)
    {
        return Err(Error::Refused(Outcome::PolicyDenied));
    }
    if receipt.issuer() != expected_issuer {
        return Err(Error::Refused(Outcome::PolicyDenied));
    }
    check_role(role, receipt.kind(), receipt.issuer())
}
fn check_device_key(
    issuer: Issuer,
    key: &VerifyingKey,
    devices: &crate::integrity::DeviceRoster,
) -> Result<(), Error> {
    if let Issuer::Device(device) = issuer {
        let authority = crate::integrity::holder(devices, device, |known| known == key)
            .ok_or(Error::Unverifiable("receipt signer unavailable"))?;
        if authority.key != *key {
            return Err(Error::Refused(Outcome::SignatureInvalid));
        }
    }
    Ok(())
}
fn check_role(role: IssuerRole, kind: ReceiptKind, issuer: Issuer) -> Result<(), Error> {
    if !role.may_issue(kind) || (role == IssuerRole::Broker) != matches!(issuer, Issuer::Broker(_))
    {
        return Err(Error::Refused(Outcome::PolicyDenied));
    }
    Ok(())
}

/// Labels describe only the particular observation; callers must not synthesize later receipts.
pub fn meaning(kind: ReceiptKind) -> &'static str {
    match kind {
        ReceiptKind::AcceptedByBroker => "The broker accepted the message.",
        ReceiptKind::DeliveredToEndpoint => "The recipient's endpoint received it.",
        ReceiptKind::Validated => "It passed the validation pipeline.",
        ReceiptKind::DispatchAttempted => "The endpoint attempted dispatch.",
        ReceiptKind::InjectedIntoContext => {
            "The endpoint claims it was injected into the agent's context."
        }
        ReceiptKind::WrittenToPty => "It was written to the agent's PTY. This is not injection.",
        ReceiptKind::AcknowledgedByEndpoint => "The recipient endpoint acknowledged it.",
        ReceiptKind::AcknowledgedByAgent => "The agent acknowledged it.",
        ReceiptKind::ActedUpon => "The agent claims it acted on it.",
        ReceiptKind::OutcomeUnknown => "The effect's outcome cannot be determined.",
        ReceiptKind::Burned => {
            "The issuer reports a burn action. A hidden copy remains under its floor. A deletion claim covers only the indicated copy or queue entry."
        }
        ReceiptKind::WebhookDelivered => {
            "The sink returned 2xx; nothing follows about what it did with the request."
        }
        ReceiptKind::BridgePosted => {
            "The platform accepted the post; nothing follows about who read it or retention."
        }
        ReceiptKind::NoticeSent => {
            "The platform accepted a notify notice; nothing follows about who saw it."
        }
        ReceiptKind::SecretUsed => {
            "The custodian claims a use at the stated destination; nothing follows about what the destination did with the value."
        }
        ReceiptKind::LinkRedeemed => {
            "The broker saw a redemption request from the stated IP class and time; this does not claim decryption."
        }
    }
}
