//! Link-domain RCE bodies for authenticated endpoint↔broker frames (§4.3).
//! No frame contains an effect key, fragment, bearer value or L3 plaintext.
use crate::{Error, Result, machine::*};
use rtk_crypto::{KeyClass, SigningKey, StatementClass};
use rtk_proto::{AttemptEvent, DeviceCertificate, Signed, Statement};
use rtk_types::{DeviceId, LinkId, LinkLevel, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRequest {
    pub record: LinkRecord,
    pub sealed_declaration: Vec<u8>,
    pub attempt: AttemptEvent,
}
impl Statement for CreateRequest {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.link.create/1", KeyClass::Device)
    }
}
impl NewLink {
    /// Run on ComputePool after activation; the signature binds the exact artifact to the
    /// journaled attempt without revealing the endpoint's keyed argument commitment key.
    pub fn into_request(
        self,
        sealed_declaration: Vec<u8>,
        attempt: AttemptEvent,
        signer: &SigningKey,
    ) -> Result<Signed<CreateRequest>> {
        Ok(Signed::sign(
            CreateRequest {
                record: self.0,
                sealed_declaration,
                attempt,
            },
            signer,
        )?)
    }
}
impl CreateRequest {
    /// The certificate and ledger are the broker's authenticated, current projections.
    /// Receiving the event from the client alone never constitutes a durable acknowledgment.
    pub fn verify(
        signed: Signed<Self>,
        certificate: &DeviceCertificate,
        ledger: &rtk_labels::DisclosureLedger,
        now: Timestamp,
    ) -> Result<(NewLink, Vec<u8>)> {
        let (link, sealed) = Self::verify_created(signed, certificate, ledger, now)?;
        let d = link.declaration();
        crate::machine::check_ledger(ledger, d, rtk_proto::DisclosurePath::Link(d.level), now)?;
        Ok((link, sealed))
    }

    /// The same for a link the broker has, whose creator may have recorded that it was made: what
    /// the gateway that serves it checks before it takes the link over.
    pub fn verify_created(
        signed: Signed<Self>,
        certificate: &DeviceCertificate,
        ledger: &rtk_labels::DisclosureLedger,
        now: Timestamp,
    ) -> Result<(NewLink, Vec<u8>)> {
        let request = signed.verify(&certificate.device_key)?;
        let d = &request.record.declaration;
        if certificate.principal != d.creator
            || certificate.device != d.device
            || d.created_at > now.saturating_add(MAX_CLOCK_SKEW)
            || d.expiry <= now
            || request.sealed_declaration.is_empty()
            || request.sealed_declaration.len() > 1024 * 1024
        {
            return Err(Error::denied());
        }
        crate::machine::check_disclosed(ledger, d, rtk_proto::DisclosurePath::Link(d.level), now)?;
        let entry = ledger.entry(d.ledger).ok_or_else(Error::denied)?;
        let attempt = request.attempt.record().verify(&certificate.device_key)?;
        let intent = request
            .attempt
            .disclosure()
            .ok_or_else(Error::denied)?
            .verify(&certificate.device_key)?;
        if attempt != entry.attempt() || intent != entry.intent() {
            return Err(Error::denied());
        }
        let factor = matches!(
            d.verb,
            crate::LinkVerb::JoinGuest | crate::LinkVerb::Enroll | crate::LinkVerb::Post
        ) && matches!(d.level, LinkLevel::L1 | LinkLevel::L2);
        if factor && request.record.credential_hash.is_none() {
            return Err(Error::denied());
        }
        let mut expected = NewLink::construct(
            LedgeredLink(d.clone()),
            request.record.ciphertext.clone(),
            if factor {
                None
            } else {
                request.record.credential_hash
            },
        )?;
        if let Some(kind) = request.record.view_kind {
            expected.set_view_kind(kind)?;
        }
        if factor {
            expected.0.credential_hash = request.record.credential_hash;
        }
        if expected.0 != request.record {
            return Err(Error::denied());
        }
        Ok((expected, signed.statement.sealed_declaration))
    }
}

/// Create an L0 handle (§13.5): signed by the creating device, with no attempt to journal
/// because a handle discloses nothing and its operation is the broker's own E1 transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateHandle {
    pub record: LinkRecord,
    pub sealed_declaration: Vec<u8>,
}
impl Statement for CreateHandle {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.link.create-handle/1", KeyClass::Device)
    }
}
impl NewLink {
    pub fn into_handle_request(
        self,
        sealed_declaration: Vec<u8>,
        signer: &SigningKey,
    ) -> Result<Signed<CreateHandle>> {
        Ok(Signed::sign(
            CreateHandle {
                record: self.0,
                sealed_declaration,
            },
            signer,
        )?)
    }
}
impl CreateHandle {
    /// The certificate is the broker's authenticated, current projection of the signing device.
    pub fn verify(
        signed: Signed<Self>,
        certificate: &DeviceCertificate,
        now: Timestamp,
    ) -> Result<(NewLink, Vec<u8>)> {
        let request = signed.verify(&certificate.device_key)?;
        let d = &request.record.declaration;
        if certificate.principal != d.creator
            || certificate.device != d.device
            || d.created_at > now.saturating_add(MAX_CLOCK_SKEW)
            || d.expiry <= now
            || request.sealed_declaration.is_empty()
            || request.sealed_declaration.len() > 1024 * 1024
            || d.level != LinkLevel::L0
            || d.verb != crate::LinkVerb::View
            || d.admission_key.is_none()
            || d.ledger != handle_ledger(d.link)
        {
            return Err(Error::denied());
        }
        let expected = NewLink::construct(LedgeredLink(d.clone()), None, None)?;
        if expected.0 != request.record {
            return Err(Error::denied());
        }
        Ok((expected, signed.statement.sealed_declaration))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsumeTicket {
    pub device: DeviceId,
    pub space: SpaceId,
    pub redemption: crate::ticket::Redemption,
    pub expiry: Timestamp,
    pub declaration_digest: [u8; 32],
    /// Which reservation of the redemption is meant. A join's redemption is reserved once. An
    /// enrolling device may reserve the same one again when the earlier reservation is over, and a
    /// late copy of this request must not take that.
    #[serde(default, skip_serializing_if = "rtk_proto::compat::is_zero")]
    pub turn: u64,
}
impl Statement for ConsumeTicket {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.link.consume-ticket/1", KeyClass::Device)
    }
}
impl crate::ticket::TicketGrant {
    pub fn consumption_request(
        &self,
        device: DeviceId,
        turn: u64,
        signer: &SigningKey,
    ) -> Result<Signed<ConsumeTicket>> {
        Ok(Signed::sign(
            ConsumeTicket {
                device,
                space: self.source_space,
                redemption: self.redemption.clone(),
                expiry: self.expiry,
                declaration_digest: self.declaration_digest,
                turn,
            },
            signer,
        )?)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvalidationCause {
    Burn,
    AuthorTightening,
    CreatorAuthorityLost,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvalidateLink {
    pub link: LinkId,
    pub space: SpaceId,
    pub device: DeviceId,
    pub cause: InvalidationCause,
}
impl Statement for InvalidateLink {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.link.invalidate/1", KeyClass::Device)
    }
}
