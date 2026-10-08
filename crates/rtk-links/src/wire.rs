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
        crate::machine::check_ledger(ledger, d, rtk_proto::DisclosurePath::Link(d.level), now)?;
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
        if factor {
            expected.0.credential_hash = request.record.credential_hash;
        }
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
        signer: &SigningKey,
    ) -> Result<Signed<ConsumeTicket>> {
        Ok(Signed::sign(
            ConsumeTicket {
                device,
                space: self.source_space,
                redemption: self.redemption.clone(),
                expiry: self.expiry,
                declaration_digest: self.declaration_digest,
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
pub(crate) const INVALIDATION_PREFIX: &[u8] = b"ratatoskr.link.serving-revoked/1\n";
