use crate::{Error, HistoryPolicy, Profile};
use openmls::prelude::*;
use rtk_proto::DeviceCertificate;
use rtk_types::{CapabilityId, KeyCustody, PrincipalId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// RFC 9420 private-use extension, authenticated in GroupContext and advertised by every leaf.
pub const REQUIREMENTS_EXTENSION: u16 = 0xF0A1;
pub(crate) const EXTENSION_TYPE: ExtensionType = ExtensionType::Unknown(REQUIREMENTS_EXTENSION);

/// The immutable parties of a locked space. A platform identity has no MLS leaf; only the
/// explicitly linked principal can occupy its party's leaves in a bridged conversation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MembershipLock {
    #[default]
    Unlocked,
    Pair(PrincipalId, PrincipalId),
    Solo(PrincipalId),
    BridgedPair {
        bridge: PrincipalId,
        platform: String,
        platform_user: String,
        linked_principal: Option<PrincipalId>,
        counterpart: PrincipalId,
    },
}
impl MembershipLock {
    pub fn check(&self, cert: &DeviceCertificate) -> Result<(), Error> {
        let principal_held = cert.key_custody == KeyCustody::PrincipalHeld;
        let allowed = match self {
            Self::Unlocked => true,
            Self::Pair(p, q) => {
                p != q && (cert.principal == *p || cert.principal == *q) && principal_held
            }
            Self::Solo(p) => cert.principal == *p && principal_held,
            Self::BridgedPair {
                bridge,
                linked_principal,
                counterpart,
                ..
            } => {
                cert.principal == *bridge
                    || cert.principal == *counterpart
                    || Some(cert.principal) == *linked_principal
            }
        };
        if allowed {
            Ok(())
        } else {
            Err(Error::MembershipLock)
        }
    }
}

/// RCE payload of the authenticated GroupContext extension. Profile, membership and whether the
/// space is transparent cannot change in-place. Other requirements can grow but cannot silently
/// disappear. History changes
/// are visible staged policy changes that the caller must authorize before merging.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPolicy {
    /// §4.6 step 4. Replace an existing leaf only with the same verified device.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub external_rejoin: bool,
    pub profile: Profile,
    pub required: BTreeSet<CapabilityId>,
    /// §23.2: every member must prove these capabilities for its running build.
    /// A signed leaf only declares support. Omit the empty set to preserve old groups.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_proven: BTreeSet<CapabilityId>,
    pub membership: MembershipLock,
    pub history: HistoryPolicy,
    /// Release/org-pinned witness keys are carried unchanged; KT verifies their operators,
    /// independence and quorum. Empty means no witness guarantee, never host-confidential.
    pub witness_keys: Vec<rtk_crypto::VerifyingKey>,
}
impl Default for GroupPolicy {
    fn default() -> Self {
        Self {
            external_rejoin: false,
            profile: Profile::Standard,
            required: BTreeSet::new(),
            required_proven: BTreeSet::new(),
            membership: MembershipLock::Unlocked,
            history: HistoryPolicy::None,
            witness_keys: Vec::new(),
        }
    }
}
impl GroupPolicy {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        Ok(rtk_codec::to_vec(self)?)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        Ok(rtk_codec::from_slice_with_limits(
            bytes,
            rtk_codec::Limits {
                max_size: 64 * 1024,
                max_depth: 16,
                max_seq_len: 256,
            },
        )?)
    }
    pub(crate) fn check(&self, supported: &BTreeSet<CapabilityId>) -> Result<(), Error> {
        crate::suite_of(self.profile)?;
        check_mandatory(supported)?;
        if self.required.len() > 256 || self.witness_keys.len() > 256 {
            return Err(Error::Malformed);
        }
        rtk_proto::check_requirements(supported, &self.required)?;
        rtk_proto::check_unattested(&self.required_proven)?;
        self.history.validate()?;
        match &self.membership {
            MembershipLock::BridgedPair { .. }
                if !self
                    .required
                    .iter()
                    .any(|id| id.as_str() == rtk_types::capabilities::SPACE_BRIDGED_PAIR) =>
            {
                return Err(Error::MembershipLock);
            }
            MembershipLock::Pair(p, q) if p == q => return Err(Error::MembershipLock),
            // A locked space is a sealed space (§6.11).
            lock if self.is_transparent() && *lock != MembershipLock::Unlocked => {
                return Err(Error::MembershipLock);
            }
            MembershipLock::BridgedPair {
                bridge,
                platform,
                platform_user,
                linked_principal,
                counterpart,
            } if bridge == counterpart
                || linked_principal.is_some_and(|p| p == *bridge || p == *counterpart)
                || platform.is_empty()
                || platform_user.is_empty()
                || platform.len() > 256
                || platform_user.len() > 1024 =>
            {
                return Err(Error::MembershipLock);
            }
            _ => {}
        }
        Ok(())
    }
    pub(crate) fn extensions(&self) -> Result<Extensions<GroupContext>, Error> {
        Extensions::from_vec(vec![
            Extension::Unknown(REQUIREMENTS_EXTENSION, UnknownExtension(self.encode()?)),
            Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                &[EXTENSION_TYPE],
                &[],
                &[CredentialType::Basic],
            )),
        ])
        .map_err(|_| Error::Malformed)
    }
    pub(crate) fn from_extensions(exts: &Extensions<GroupContext>) -> Result<Self, Error> {
        let required = exts.required_capabilities().ok_or(Error::PolicyChanged)?;
        if !required.extension_types().contains(&EXTENSION_TYPE)
            || !required.credential_types().contains(&CredentialType::Basic)
            || exts.iter().any(|e| {
                !matches!(
                    e,
                    Extension::RequiredCapabilities(_)
                        | Extension::Unknown(REQUIREMENTS_EXTENSION, _)
                )
            })
        {
            return Err(Error::PolicyChanged);
        }
        let ext = exts
            .unknown(REQUIREMENTS_EXTENSION)
            .ok_or(Error::PolicyChanged)?;
        Self::decode(&ext.0)
    }
    /// Whether members' messages travel in the clear (§6.2). Every member agrees on the answer,
    /// because it is part of the GroupContext, and no commit changes it ([`Self::transition`]).
    pub fn is_transparent(&self) -> bool {
        self.required
            .iter()
            .any(|id| id.as_str() == rtk_types::capabilities::SPACE_TRANSPARENT)
    }
    pub(crate) fn transition(&self, next: &Self) -> Result<(), Error> {
        if self.external_rejoin != next.external_rejoin
            || self.profile != next.profile
            || self.membership != next.membership
            || self.is_transparent() != next.is_transparent()
            || !self.required.is_subset(&next.required)
            || !self.required_proven.is_subset(&next.required_proven)
        {
            Err(Error::PolicyChanged)
        } else {
            Ok(())
        }
    }
}

pub(crate) fn capabilities() -> Capabilities {
    Capabilities::builder()
        .ciphersuites(vec![
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        ])
        .extensions(vec![EXTENSION_TYPE])
        .credentials(vec![CredentialType::Basic])
        .build()
}
pub(crate) fn leaf_extensions(
    supported: &BTreeSet<CapabilityId>,
) -> Result<Extensions<LeafNode>, Error> {
    check_mandatory(supported)?;
    rtk_proto::check_requirements(supported, supported)?;
    Extensions::from_vec(vec![Extension::Unknown(
        REQUIREMENTS_EXTENSION,
        UnknownExtension(rtk_codec::to_vec(supported)?),
    )])
    .map_err(|_| Error::Malformed)
}
pub(crate) fn check_leaf(leaf: &LeafNode, required: &BTreeSet<CapabilityId>) -> Result<(), Error> {
    if !leaf.capabilities().extensions().contains(&EXTENSION_TYPE) {
        return Err(Error::PolicyChanged);
    }
    let supported = leaf_supports(leaf)?;
    check_mandatory(&supported)?;
    rtk_proto::check_requirements(&supported, required)?;
    Ok(())
}
/// What the device of `leaf` says its build supports.
pub(crate) fn leaf_supports(leaf: &LeafNode) -> Result<BTreeSet<CapabilityId>, Error> {
    let ext = leaf
        .extensions()
        .unknown(REQUIREMENTS_EXTENSION)
        .ok_or(Error::PolicyChanged)?;
    Ok(rtk_codec::from_slice_with_limits(
        &ext.0,
        rtk_codec::Limits {
            max_size: 64 * 1024,
            max_depth: 8,
            max_seq_len: 256,
        },
    )?)
}

fn check_mandatory(supported: &BTreeSet<CapabilityId>) -> Result<(), Error> {
    let mandatory: Vec<_> = rtk_proto::mandatory()
        .map(|def| def.capability_id())
        .collect();
    rtk_proto::check_requirements(supported, &mandatory)?;
    Ok(())
}
