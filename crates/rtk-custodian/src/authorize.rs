//! Who may present a held secret's policy (PRD §7.11 "Using a secret", §4.10, §4.7): one check of
//! the capability token behind every use, grant, reveal and relay.
//!
//! The creator's own endpoint mints its tokens under the secret's policy issuer. A recipient
//! mints them under its own, which its custodian fixed when it accepted the secret and checked
//! the creator's signature over the policy: a use then needs neither the creator nor its consent
//! again, only the policy, its expiry and the revocation feed.
use crate::error::{Error, Result};
use crate::state::HandleRecord;
use rtk_secrets::CustodianId;
use rtk_secrets::policy::{PolicyCredential, TokenRoot};
use rtk_types::PrincipalId;
use std::collections::BTreeMap;

impl HandleRecord {
    /// The statement keys of the custodians its policies name, by the name they use.
    pub(crate) fn signers(&self) -> BTreeMap<CustodianId, rtk_crypto::VerifyingKey> {
        self.relay_signers
            .iter()
            .map(|(key, signer)| (CustodianId::from(*key), *signer))
            .collect()
    }

    /// The policy held here with the token a call presents for it, and the root that token must
    /// verify under. Refused once the creator, its creating device, a relayer or the caller is
    /// `revoked`: what each of them handed on stops with it (§4.7).
    pub(crate) fn credential(
        &self,
        token: Vec<u8>,
        caller: PrincipalId,
        revoked: &[Vec<u8>],
    ) -> Result<(PolicyCredential, TokenRoot)> {
        let is_revoked = |id: &[u8]| revoked.iter().any(|revoked| revoked.as_slice() == id);
        let policy = &self.bundle.policy;
        let device = self
            .authority
            .as_ref()
            .map(|authority| authority.statement.device);
        let relayed = self.bundle.relays.iter().any(|relay| {
            let parents = self.bundle.root.iter().chain(
                self.bundle
                    .relays
                    .iter()
                    .map(|relay| &relay.statement.child),
            );
            parents.flat_map(|parent| &parent.recipients).any(|r| {
                r.custodian == relay.statement.source
                    && (is_revoked(r.principal.as_bytes())
                        || r.device.is_some_and(|id| is_revoked(id.as_bytes())))
            })
        });
        if is_revoked(policy.creator.as_bytes())
            || device.is_some_and(|device| is_revoked(device.as_bytes()))
            || is_revoked(caller.as_bytes())
            || relayed
        {
            return Err(Error::denied(
                "the creator, a relayer or the caller is revoked",
            ));
        }
        let token = rtk_policy::CapabilityToken::from_bytes(token)?;
        let credential = match &self.bundle.root {
            Some(root) => {
                PolicyCredential::from_relay(root.clone(), self.bundle.relays.clone(), token)?
            }
            None => PolicyCredential::from_parts(policy.clone(), token),
        };
        let root = match self.recipient_root {
            Some(root) => TokenRoot::Recipient(root),
            None => TokenRoot::Creator(self.creator_root),
        };
        Ok((credential, root))
    }
}
