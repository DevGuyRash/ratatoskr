//! §25 F2. The creating organization's designations, installed with its custodian.
//! An endpoint can ask about a proposed policy but cannot supply the designations.

use crate::{Error, Result};
use rtk_secrets::{
    custody::CapabilityEvidence,
    policy::{Destination, UseClause, UsePolicy},
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Designations {
    minting: BTreeSet<String>,
    production: BTreeSet<String>,
    minting_scopes: BTreeMap<String, BTreeSet<String>>,
    /// The PKCS#11 modules a held PIN may go to.
    devices: BTreeSet<std::path::PathBuf>,
}

impl Designations {
    /// Read the optional operator file at startup. An unreadable or invalid file stops startup.
    pub fn load(directory: &std::path::Path) -> Result<Self> {
        let bytes = match std::fs::read(directory.join("custody-policy.json")) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(_) => return Err(Error::failed("cannot read custody-policy.json")),
        };
        let policy: Self =
            serde_json::from_slice(&bytes).map_err(|_| Error::malformed("custody-policy.json"))?;
        for origin in policy
            .minting
            .iter()
            .chain(&policy.production)
            .chain(policy.minting_scopes.keys())
        {
            if !origin.starts_with("https://") || rtk_net::Origin::parse(origin)?.as_str() != origin
            {
                return Err(Error::malformed(
                    "exact HTTPS origin in custody-policy.json",
                ));
            }
        }
        if policy
            .minting_scopes
            .values()
            .flatten()
            .any(|s| s.is_empty() || s.contains(char::is_whitespace))
        {
            return Err(Error::malformed("individual scope in custody-policy.json"));
        }
        Ok(policy)
    }

    /// The installed module a policy names by its SHA-256. Which code a device's program loads is
    /// this custodian's operator's to say and no policy's.
    #[cfg(all(feature = "adapter-pkcs11", target_os = "linux"))]
    pub(crate) fn device(&self, digest: &[u8; 32]) -> Result<&std::path::Path> {
        for module in &self.devices {
            crate::device::check_module(module)?;
            if std::fs::read(module).is_ok_and(|code| rtk_crypto::sha256(&code) == *digest) {
                return Ok(module);
            }
        }
        Err(Error::new(
            rtk_types::Outcome::CapabilityAbsent,
            "this custodian's operator installed no such device module",
        ))
    }

    pub(crate) fn classify(&self, uses: &[UseClause], evidence: &mut CapabilityEvidence) {
        for clause in uses {
            if let Destination::Origin { origin, .. } = &clause.destination {
                let normalized = rtk_net::Origin::parse(origin).ok();
                let origin = normalized
                    .as_ref()
                    .map_or(origin.as_str(), rtk_net::Origin::as_str);
                evidence.destination_mints |= self.minting.contains(origin);
                evidence.production |= self.production.contains(origin);
            }
        }
    }

    /// Carry the floor in the authenticated policy even when a relay drops the decisive clause.
    pub(crate) fn require_signed(&self, policy: &UsePolicy) -> Result<()> {
        let mut evidence = policy.evidence.clone();
        self.classify(&policy.uses, &mut evidence);
        if evidence != policy.evidence {
            return Err(Error::policy(
                "signed policy omits an organization custody floor",
            ));
        }
        Ok(())
    }

    pub(crate) fn unsigned_minting_scope(
        &self,
        origin: &rtk_net::Origin,
        scope: &str,
        evidence: &CapabilityEvidence,
    ) -> bool {
        !evidence.hard_floor() && self.scope_mints(origin.as_str(), scope.split_ascii_whitespace())
    }

    fn scope_mints<'a>(&self, origin: &str, mut scopes: impl Iterator<Item = &'a str>) -> bool {
        self.minting_scopes
            .get(origin)
            .is_some_and(|names| scopes.any(|name| names.contains(name)))
    }

    pub(crate) fn held_scope_mints(
        &self,
        state: &crate::state::State,
        version: rtk_secrets::VersionId,
    ) -> bool {
        state.issuer_scopes.get(&version).is_some_and(|scope| {
            self.scope_mints(&scope.issuer, scope.scopes.iter().map(String::as_str))
        })
    }

    /// A recipient may know only the signed policy, never the issuer's original response.
    pub(crate) fn require_signed_version(
        &self,
        state: &crate::state::State,
        policy: &UsePolicy,
    ) -> Result<()> {
        self.require_signed(policy)?;
        if !policy.evidence.hard_floor()
            && self.held_scope_mints(
                state,
                crate::ingest::version_id(policy.handle, policy.generation),
            )
        {
            return Err(Error::policy("signed policy omits a minting scope"));
        }
        Ok(())
    }
}
