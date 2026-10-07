use crate::Error;
use openmls::prelude::Ciphersuite;
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_proto::{Signed, Statement};
use rtk_types::{Generation, Outcome};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Named policy, never a strongest-available algorithm negotiation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    #[default]
    Standard,
    LongTermConfidential,
}
impl Profile {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::LongTermConfidential => "long-term-confidential",
        }
    }
    pub fn ciphersuite(self) -> Result<Ciphersuite, Error> {
        match self {
            Self::Standard => Ok(Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519),
            Self::LongTermConfidential => Err(Error::UnsupportedProfile(self)),
        }
    }
}

/// Release-channel attestation of all three §7.2 approval predicates. The pinned release
/// signers, not the crypto library's supported-suite list, are the authority for these records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteApproval {
    pub suite: u16,
    pub published_specification: String,
    pub independent_interop: String,
    pub review_record: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRegistry {
    pub generation: Generation,
    pub suites: Vec<SuiteApproval>,
}
impl Statement for ProfileRegistry {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.mls.approved-profiles", KeyClass::ReleaseSigner)
    }
}
/// A registry authenticated by a threshold of distinct pinned release keys. Obtaining those
/// pins, log freshness and persisted rollback protection belong to the release-channel driver.
/// Pass the previously accepted registry on refresh to enforce its generation high-water mark.
pub struct ApprovedProfiles {
    registry: ProfileRegistry,
}
impl ApprovedProfiles {
    pub fn verify(
        records: &[Signed<ProfileRegistry>],
        pins: &[VerifyingKey],
        threshold: usize,
        previous: Option<&Self>,
    ) -> Result<Self, Error> {
        let record = records.first().ok_or(Error::Credential)?;
        if threshold == 0 || threshold > pins.len() || record.statement.suites.len() > 64 {
            return Err(Error::Credential);
        }
        let mut signers = BTreeSet::new();
        for signed in records {
            if signed.statement != record.statement {
                return Err(Error::Credential);
            }
            for pin in pins {
                if signed.verify(pin).is_ok() {
                    signers.insert(pin.to_bytes());
                }
            }
        }
        if signers.len() < threshold {
            return Err(Error::Credential);
        }
        let mut suites = BTreeSet::new();
        for approval in &record.statement.suites {
            if !suites.insert(approval.suite)
                || approval.published_specification.trim().is_empty()
                || approval.independent_interop.trim().is_empty()
                || approval.review_record.trim().is_empty()
            {
                return Err(Error::Credential);
            }
        }
        if let Some(previous) = previous {
            if record.statement.generation < previous.registry.generation {
                return Err(Error::Refused(Outcome::PolicyInputStale));
            }
            if record.statement.generation == previous.registry.generation
                && record.statement != previous.registry
            {
                return Err(Error::Credential);
            }
        }
        Ok(Self {
            registry: record.statement.clone(),
        })
    }
    pub fn generation(&self) -> Generation {
        self.registry.generation
    }
    pub fn require(&self, profile: Profile) -> Result<Ciphersuite, Error> {
        let cs = profile.ciphersuite()?;
        if !self
            .registry
            .suites
            .iter()
            .any(|s| s.suite == u16::from(cs))
        {
            return Err(Error::UnsupportedProfile(profile));
        }
        Ok(cs)
    }
}
