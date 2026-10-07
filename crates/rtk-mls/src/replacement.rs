//! Visible new-group fallback for OpenMLS 0.9's missing ReInit API (§7.2).
use crate::{
    DeviceSigner, Error, Group, GroupPolicy, GroupSnapshot, MlsKv, Profile, Provider, Validation,
};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Signed, SignedHeader, Statement};
use rtk_types::{Kind, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Signed sealed control message linking the old space to a separately keyed replacement.
/// It is not an MLS resumption-PSK binding. History ranges keep their original profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplacementLink {
    pub old_space: SpaceId,
    pub old_epoch: u64,
    pub new_space: SpaceId,
    pub roster_digest: [u8; 32],
}
impl Statement for ReplacementLink {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.mls.replacement", KeyClass::Device)
    }
}
pub struct ReplacementMessage {
    pub link: Signed<ReplacementLink>,
    pub ciphertext: Vec<u8>,
}

impl Group {
    /// Create a fresh group, leaving the old one live until the link is sequenced. Add all
    /// existing devices to it through fresh VerifiedJoinConsent/KeyPackages and normal Welcomes.
    pub fn start_replacement<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        new_space: SpaceId,
        signer: &DeviceSigner,
        policy: GroupPolicy,
        v: &Validation<'_>,
    ) -> Result<Group, Error> {
        v.profiles.require(policy.profile)?;
        let old = self.info(p, v)?;
        if !old.active || new_space == self.space() {
            return Err(Error::PolicyChanged);
        }
        check_policy(&old.policy, &policy)?;
        let public_key = signer.verifying_key()?;
        let cert = old
            .members
            .iter()
            .find(|m| m.device_key == public_key)
            .ok_or(Error::Credential)?;
        Group::create(p, new_space, signer, cert, policy, v)
    }
    /// After normal Welcome admissions, create the visible signed link in the old group.
    /// No member may be omitted or substituted. The SDK sequences this control message before
    /// calling retire_replaced, and retains the original profile with each group's history.
    pub fn link_replacement<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        replacement: Group,
        signer: &DeviceSigner,
        header: &SignedHeader,
        v: &Validation<'_>,
    ) -> Result<ReplacementMessage, Error> {
        let old = self.info(p, v)?;
        let new = replacement.info(p, v)?;
        check_rosters(&old, &new)?;
        if header.statement.kind != Kind::Control {
            return Err(Error::AadMismatch);
        }
        let link = signer.sign_statement(ReplacementLink {
            old_space: self.space(),
            old_epoch: old.epoch,
            new_space: replacement.space(),
            roster_digest: roster_digest(&new)?,
        })?;
        let plaintext = zeroize::Zeroizing::new(rtk_codec::to_vec(&link)?);
        let ciphertext = self.encrypt(p, signer, header, &plaintext, v)?;
        Ok(ReplacementMessage { link, ciphertext })
    }
    /// Validate a received link against the independently joined replacement. The SDK calls
    /// this only after verifying the old group's delivery sequence and then retires that group.
    pub fn retire_replaced<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        link: &Signed<ReplacementLink>,
        header: &SignedHeader,
        v: &Validation<'_>,
    ) -> Result<(), Error> {
        let old = self.info(p, v)?;
        let statement = &link.statement;
        if statement.old_space != self.space() || statement.old_epoch != old.epoch {
            return Err(Error::PolicyChanged);
        }
        let cert = old
            .members
            .iter()
            .find(|m| m.device == header.statement.sender_device)
            .ok_or(Error::Credential)?;
        header.statement.validate()?;
        header.verify(&cert.device_key)?;
        if header.statement.space != self.space() || header.statement.kind != Kind::Control {
            return Err(Error::AadMismatch);
        }
        link.verify(&cert.device_key)?;
        let replacement = Group::from_space(statement.new_space);
        let new = replacement.info(p, v)?;
        check_rosters(&old, &new)?;
        if statement.roster_digest != roster_digest(&new)? {
            return Err(Error::PolicyChanged);
        }
        self.retire(p)
    }
}
fn check_rosters(old: &GroupSnapshot, new: &GroupSnapshot) -> Result<(), Error> {
    if !old.active || !new.active || old.space == new.space {
        return Err(Error::PolicyChanged);
    }
    check_policy(&old.policy, &new.policy)?;
    let roster = |info: &GroupSnapshot| {
        info.members
            .iter()
            .map(|m| (m.device, m.clone()))
            .collect::<BTreeMap<_, _>>()
    };
    if roster(old) != roster(new) {
        return Err(Error::PolicyChanged);
    }
    Ok(())
}

fn roster_digest(info: &GroupSnapshot) -> Result<[u8; 32], Error> {
    let roster: BTreeMap<_, _> = info
        .members
        .iter()
        .map(|member| (member.device, member))
        .collect();
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.mls.replacement-roster",
        &roster,
    )?)
}
fn check_policy(old: &GroupPolicy, new: &GroupPolicy) -> Result<(), Error> {
    if old.membership != new.membership
        || !old.required.is_subset(&new.required)
        || (old.profile == Profile::LongTermConfidential && new.profile == Profile::Standard)
    {
        return Err(Error::PolicyChanged);
    }
    Ok(())
}
