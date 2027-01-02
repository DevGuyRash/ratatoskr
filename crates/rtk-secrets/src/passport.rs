//! Caller-bound, single-use passports reuse `rtk-proto::Signed<UseRequest>` verbatim.
use crate::{Error, Result};
use rtk_crypto::VerifyingKey;
use rtk_proto::{Signed, UseRequest};
use rtk_types::{Outcome, PrincipalId, RequestId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Attestation result from the trusted verifier; exact key, caller and attestation digest.
pub struct CellAttestation {
    pub caller: PrincipalId,
    pub key: VerifyingKey,
    pub attestation_digest: [u8; 32],
    pub valid_until: Timestamp,
    pub verified: bool,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PassportBook {
    used: BTreeSet<([u8; 32], [u8; 32])>,
}
pub struct VerifiedPassport<'a> {
    pub(crate) request: &'a UseRequest,
    pub(crate) caller: PrincipalId,
}
impl VerifiedPassport<'_> {
    pub fn request(&self) -> &UseRequest {
        self.request
    }
    pub fn caller(&self) -> PrincipalId {
        self.caller
    }
}
impl PassportBook {
    /// Retained replay records. A new attestation can name the same key and nonce.
    pub fn retained_nonces(&self) -> usize {
        self.used.len()
    }

    /// Whether this passport was redeemed here before.
    pub fn holds(&self, request: &UseRequest) -> bool {
        self.used
            .contains(&(request.cell_key.to_bytes(), request.nonce))
    }

    /// This book is the authoritative nonce tombstone store, including rejected uses.
    /// Persist it even when admission fails; restore it only from the anchored custodian
    /// snapshot. UseState also prevents reuse of a borrowed VerifiedPassport in memory.
    /// Recompute all admission decisions after this check. Persist nonce consumption with the
    /// use's reservation before execution. A rejected use may consume a nonce, never a use.
    pub fn redeem<'a>(
        &mut self,
        passport: &'a Signed<UseRequest>,
        attestation: &CellAttestation,
        caller: PrincipalId,
        request_id: RequestId,
        now: Timestamp,
    ) -> Result<VerifiedPassport<'a>> {
        if !attestation.verified || attestation.caller != caller || now >= attestation.valid_until {
            return Err(Error::denied("attestation missing, stale or wrong caller"));
        }
        let request = passport
            .verify(&attestation.key)
            .map_err(|_| Error::from(Outcome::SignatureInvalid))?;
        if request.cell_key != attestation.key
            || request.request_id != request_id
            || rtk_crypto::sha256(&request.attestation) != attestation.attestation_digest
            || request.clause != request.use_name
        {
            return Err(Error::denied(
                "passport request, clause or attestation mismatch",
            ));
        }
        if !self
            .used
            .insert((attestation.key.to_bytes(), request.nonce))
        {
            return Err(Error::denied("passport replay"));
        }
        Ok(VerifiedPassport { request, caller })
    }
}
