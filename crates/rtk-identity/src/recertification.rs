//! PRD §18.6, §4.6 and §12.9. Bind a replacement signature to a decision
//! already sequenced in a principal's authenticated journal.

use crate::{
    IdentityAuthorityKeyCertificate, IdentityError, IdentityEvent, IdentityRecord,
    JournaledIdentity, RecoveryEventKind,
};
use rtk_crypto::{SigningKey, VerifyingKey};
use rtk_proto::Signed;
use rtk_types::{PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

/// Where and when the principal's sequencer journaled an identity event. The objection window
/// of a statement starts at `sequenced_at`, never at a signer's timestamp (§4.11, §12.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySequenced {
    /// The principal whose journal holds the event.
    pub principal: PrincipalId,
    /// The event's position in that journal.
    pub position: u64,
    /// The event's journal deduplication digest
    /// ([`AuthorityEvent::dedup_key`](rtk_proto::AuthorityEvent::dedup_key)).
    pub event: [u8; 32],
    /// The sequencer's time for the position.
    pub sequenced_at: Timestamp,
}

impl rtk_proto::Statement for IdentitySequenced {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.broker.identity-sequenced",
            rtk_crypto::KeyClass::Broker,
        )
    }
}

/// A replacement signature over the original decision. It is usable only
/// alongside the matching verified notice at its original journal point (§4.6, §12.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarriedDecision {
    /// Original sequencer receipt, without its signature.
    pub at: IdentitySequenced,
    /// Original statement with the new signature and certificate.
    pub record: IdentityRecord,
}

impl CarriedDecision {
    fn certificate(&self) -> Option<&IdentityAuthorityKeyCertificate> {
        match &self.record {
            IdentityRecord::AuthorityVeto { authority, .. }
            | IdentityRecord::Recovery {
                authority: Some(authority),
                ..
            } => Some(authority),
            _ => None,
        }
    }

    /// Verify the exact statement and its scope before signing it again or adopting it.
    pub fn verify(
        &self,
        key: &VerifyingKey,
    ) -> Result<&IdentityAuthorityKeyCertificate, IdentityError> {
        if self.at.principal != self.record.principal() || self.at.position == 0 {
            return Err(IdentityError::PolicyDenied);
        }
        let certificate = match &self.record {
            IdentityRecord::AuthorityVeto { veto, authority } => {
                veto.verify(key)
                    .map_err(|_| IdentityError::SignatureInvalid)?;
                authority
            }
            IdentityRecord::Recovery {
                announcement,
                authority: Some(authority),
                certificate: None,
                controllers: None,
                code: None,
            } if matches!(
                announcement.statement.kind,
                RecoveryEventKind::IdentityReissued | RecoveryEventKind::ControllerSetReestablished
            ) && announcement.statement.signer == crate::AnnouncementSigner::Authority
                && announcement.statement.org == Some(authority.org) =>
            {
                announcement
                    .verify(key)
                    .map_err(|_| IdentityError::SignatureInvalid)?;
                authority
            }
            _ => return Err(IdentityError::PolicyDenied),
        };
        if certificate.key != *key {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(certificate)
    }

    /// After a compromise keep protective objections, but require an explicit
    /// choice for each suspect transfer of identity or controller authority.
    pub fn retain_under(
        &self,
        old: &crate::OrgRoot,
        keep: &[(rtk_types::PrincipalId, u64)],
    ) -> bool {
        matches!(self.record, IdentityRecord::AuthorityVeto { .. })
            || !old.statement_is_suspect(self.at.sequenced_at)
            || keep.contains(&(self.at.principal, self.at.position))
    }

    /// Give the same statement the new authority's signature. Never move its window.
    pub fn reissue(
        mut self,
        key: &SigningKey,
        certificate: &IdentityAuthorityKeyCertificate,
    ) -> Result<Self, IdentityError> {
        match &mut self.record {
            IdentityRecord::AuthorityVeto { veto, authority } => {
                *veto = Signed::sign(veto.statement.clone(), key)
                    .map_err(|_| IdentityError::SignatureInvalid)?;
                *authority = certificate.clone();
            }
            IdentityRecord::Recovery {
                announcement,
                authority,
                ..
            } => {
                *announcement = Signed::sign(announcement.statement.clone(), key)
                    .map_err(|_| IdentityError::SignatureInvalid)?;
                *authority = Some(certificate.clone());
            }
            _ => return Err(IdentityError::PolicyDenied),
        }
        self.verify(&certificate.key)?;
        Ok(self)
    }
}

/// Whether re-signing left the decision intact.
pub fn same_statement(old: &IdentityRecord, new: &IdentityRecord) -> bool {
    match (old, new) {
        (
            IdentityRecord::AuthorityVeto { veto: a, .. },
            IdentityRecord::AuthorityVeto { veto: b, .. },
        ) => a.statement == b.statement,
        (
            IdentityRecord::Recovery {
                announcement: a,
                certificate: None,
                controllers: None,
                code: None,
                ..
            },
            IdentityRecord::Recovery {
                announcement: b, ..
            },
        ) => a.statement == b.statement,
        _ => false,
    }
}

/// Use re-certified decisions only beside their original entries. The caller
/// supplies its authority trust for this principal. Never change the position
/// or time, or the bytes forwarded with the receipt. Entries are in journal order.
pub fn recertified(
    entries: &[JournaledIdentity],
    principal: PrincipalId,
    accepts: impl Fn(&IdentityAuthorityKeyCertificate, Timestamp) -> bool,
) -> Cow<'_, [JournaledIdentity]> {
    let mut result = Cow::Borrowed(entries);
    for entry in entries {
        let IdentityEvent::Record(IdentityRecord::Recertified {
            principal: owner,
            decision,
        }) = &entry.event
        else {
            continue;
        };
        if *owner != principal {
            continue;
        }
        let Ok(new) = rtk_codec::from_slice::<CarriedDecision>(decision) else {
            continue;
        };
        let at = &new.at;
        if at.principal != principal || at.position >= entry.position {
            continue;
        }
        let Ok(index) = entries.binary_search_by_key(&at.position, |e| e.position) else {
            continue;
        };
        let original = &entries[index];
        let IdentityEvent::Record(old) = &original.event else {
            continue;
        };
        if original.sequenced_at != at.sequenced_at || !same_statement(old, &new.record) {
            continue;
        }
        let Some(certificate) = new.certificate() else {
            continue;
        };
        if !accepts(certificate, at.sequenced_at) || new.verify(&certificate.key).is_err() {
            continue;
        }
        let Ok(event) = original.event.to_authority() else {
            continue;
        };
        if event.dedup_key().is_ok_and(|digest| digest.0 == at.event) {
            result.to_mut()[index].event = IdentityEvent::Record(new.record);
        }
    }
    result
}
