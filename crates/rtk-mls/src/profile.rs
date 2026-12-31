use crate::Error;
use openmls::prelude::Ciphersuite;
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_proto::{Signed, Statement};
use rtk_types::{Generation, Outcome};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub use rtk_types::CryptoProfile as Profile;

/// The one suite of a profile, whether or not it is approved. A profile this build has no suite
/// for is refused, never replaced by another.
pub fn suite_of(profile: Profile) -> Result<Ciphersuite, Error> {
    match profile {
        Profile::Standard => Ok(Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519),
        Profile::LongTermConfidential => Err(Error::UnsupportedProfile(profile)),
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
    /// What this build can say of its own suites, until a release brings a signed registry. The
    /// `standard` profile is fixed by §7.2 itself: a suite of RFC 9420. Nobody has recorded a run
    /// against an independent implementation or a review of ours, so those two stay empty and
    /// [`Self::missing`] names them. Fill one in only with the record it refers to.
    pub fn of_this_build() -> Self {
        Self {
            registry: ProfileRegistry {
                generation: Generation(1),
                suites: vec![SuiteApproval {
                    suite: u16::from(Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519),
                    published_specification: "RFC 9420".into(),
                    independent_interop: String::new(),
                    review_record: String::new(),
                }],
            },
        }
    }
    /// The records §7.2 asks for that the profile's suite does not have.
    pub fn missing(&self, profile: Profile) -> Vec<&'static str> {
        let Some(approval) = suite_of(profile)
            .ok()
            .and_then(|suite| self.approval(u16::from(suite)))
        else {
            return vec!["approved suite"];
        };
        [
            (&approval.published_specification, "published specification"),
            (
                &approval.independent_interop,
                "test against an independent implementation",
            ),
            (&approval.review_record, "independent review"),
        ]
        .into_iter()
        .filter(|(record, _)| record.trim().is_empty())
        .map(|(_, name)| name)
        .collect()
    }
    fn approval(&self, suite: u16) -> Option<&SuiteApproval> {
        self.registry.suites.iter().find(|s| s.suite == suite)
    }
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
        let cs = suite_of(profile)?;
        if self.approval(u16::from(cs)).is_none()
            || profile != Profile::Standard && !self.missing(profile).is_empty()
        {
            return Err(Error::UnsupportedProfile(profile));
        }
        Ok(cs)
    }
}
