use crate::{
    DeviceSigner, Error, GroupPolicy, MlsKv, Provider, Validation, VerifiedJoinConsent, identity,
    policy,
};
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::*;
use openmls_traits::storage::StorageProvider as _;
use rtk_proto::{DeviceCertificate, KeyPackageRef, SignedHeader};
use rtk_types::{CapabilityId, DeviceId, DurationMs, Outcome, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

/// A non-secret handle. Every operation loads fresh MLS state from the caller's transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Group {
    space: SpaceId,
}
#[derive(Clone, Debug)]
pub struct AddedMember {
    pub certificate: DeviceCertificate,
    pub key_package_ref: KeyPackageRef,
}
/// Public authenticated facts for the SDK's rights, KT, consent, label and policy checks.
#[derive(Clone, Debug)]
pub struct CommitSummary {
    pub space: SpaceId,
    pub from_epoch: u64,
    pub to_epoch: u64,
    pub committer: DeviceCertificate,
    pub adds: Vec<AddedMember>,
    pub removes: Vec<DeviceCertificate>,
    pub updates: Vec<DeviceCertificate>,
    pub previous_policy: GroupPolicy,
    pub policy: GroupPolicy,
    pub self_removed: bool,
}
impl CommitSummary {
    /// Check (f) at each receiving endpoint against the independently authenticated Add facts.
    /// The SDK must also check the other admission conditions in the merge callback.
    pub fn verify_join_consents(
        &self,
        proofs: &[rtk_proto::Signed<rtk_proto::JoinConsent>],
        now: rtk_types::Timestamp,
    ) -> Result<(), Error> {
        for added in &self.adds {
            let proof = proofs
                .iter()
                .find(|p| p.statement.key_package_ref == added.key_package_ref)
                .ok_or(Error::JoinConsent)?;
            proof
                .verify(&added.certificate.device_key)
                .map_err(|_| Error::JoinConsent)?;
            if proof.statement.space != self.space
                || proof.statement.inviter_principal != self.committer.principal
                || proof.statement.expiry <= now
            {
                return Err(Error::JoinConsent);
            }
        }
        Ok(())
    }
}

pub use rtk_proto::RejoinPoint;

/// Cannot be serialized, cloned or moved beyond the provider borrow. Only merge consumes it.
pub struct StagedCommit<'tx> {
    inner: openmls::prelude::StagedCommit,
    summary: CommitSummary,
    base_authenticator: Vec<u8>,
    // Derived secrets belong to this local leaf, even when another endpoint has
    // the same group ID and epoch authenticator. A lifetime is not a receiver identity.
    receiver: LeafNodeIndex,
    _transaction: std::marker::PhantomData<&'tx ()>,
}
impl StagedCommit<'_> {
    pub fn summary(&self) -> &CommitSummary {
        &self.summary
    }
}
/// Decrypted bytes are zeroizing and not printable/serializable. AAD is exactly SignedHeader::aad.
pub struct ApplicationMessage {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub aad: Vec<u8>,
    pub sender: DeviceCertificate,
    pub epoch: u64,
}
pub enum Processed<'tx> {
    Application(Box<ApplicationMessage>),
    Commit(Box<StagedCommit<'tx>>),
}
/// Publish only after the transaction commits and the broker accepts/sequences the commit.
/// A Welcome is independent of the optional local rejoin checkpoint.
pub struct AddMessages {
    /// Deliver to current members as member-encrypted admission data so they can reverify it.
    pub consent: rtk_proto::Signed<rtk_proto::JoinConsent>,
    pub commit: Vec<u8>,
    pub welcome: Vec<u8>,
}
#[derive(Clone, Debug)]
pub struct GroupSnapshot {
    pub space: SpaceId,
    pub epoch: u64,
    pub policy: GroupPolicy,
    pub members: Vec<DeviceCertificate>,
    pub active: bool,
}
/// Exported key material: zeroizing, with no Debug, Display, Clone or serialization.
///
/// ```compile_fail
/// fn log_key(key: &rtk_mls::ExporterSecret) { println!("{key:?}"); }
/// ```
/// ```compile_fail
/// fn serialize_key(key: &rtk_mls::ExporterSecret) { let _ = rtk_codec::to_vec(key); }
/// ```
pub struct ExporterSecret(Zeroizing<Vec<u8>>);
impl ExporterSecret {
    /// Borrow only for the named consumer's key construction (locator AEAD or SFrame).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Fixed application purposes; callers cannot accidentally reuse another protocol's label.
#[derive(Clone, Copy, Debug)]
pub enum ExporterPurpose {
    Locator,
    SFrame,
    /// The sealed space state a committer hands a newcomer in its Welcome.
    StateHandoff,
    /// Transport of broker-readable messages between members (§5.1).
    Bundle,
}
impl ExporterPurpose {
    fn label(self) -> &'static str {
        match self {
            Self::Locator => "ratatoskr.locator.v1",
            Self::SFrame => "ratatoskr.sframe.v1",
            Self::Bundle => "ratatoskr.bundle.v1",
            Self::StateHandoff => "ratatoskr.state-handoff.v1",
        }
    }
}
#[derive(Serialize, Deserialize)]
struct LocalState {
    blocked: bool,
    retired: Option<(u64, GroupPolicy)>,
}

impl Group {
    pub fn from_space(space: SpaceId) -> Self {
        Self { space }
    }
    pub fn space(&self) -> SpaceId {
        self.space
    }
    fn id(&self) -> GroupId {
        GroupId::from_slice(self.space.as_bytes())
    }
    fn load<K: MlsKv>(&self, p: &Provider<'_, K>) -> Result<MlsGroup, Error> {
        // In particular, no failed process_message or rolled-back merge retains MlsGroup.
        if let Some(group) = MlsGroup::load(p.storage(), &self.id())? {
            return Ok(group);
        }
        let state: Option<LocalState> = p.storage().read("local-state", &self.space)?;
        if state.is_some_and(|state| state.retired.is_some()) {
            Err(Error::Inactive)
        } else {
            Err(Error::GroupNotFound)
        }
    }
    fn operational<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        v: &Validation<'_>,
    ) -> Result<MlsGroup, Error> {
        let group = self.load(p)?;
        self.check_operational(p, group, v)
    }
    fn check_operational<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        group: MlsGroup,
        v: &Validation<'_>,
    ) -> Result<MlsGroup, Error> {
        let state: Option<LocalState> = p.storage().read("local-state", &self.space)?;
        if !group.is_active() || state.is_some_and(|s| s.blocked || s.retired.is_some()) {
            return Err(Error::Inactive);
        }
        self.validate_policy(&group, v)?;
        Ok(group)
    }
    fn validate_policy(&self, group: &MlsGroup, v: &Validation<'_>) -> Result<GroupPolicy, Error> {
        let policy = GroupPolicy::from_extensions(group.extensions())?;
        policy.check(v.supported)?;
        if group.ciphersuite() != v.profiles.require(policy.profile)? {
            return Err(Error::PolicyChanged);
        }
        Ok(policy)
    }
    /// Validate the proposed group and creator before creating any MLS state (§6.15).
    pub fn check_creation(
        cert: &DeviceCertificate,
        policy: &GroupPolicy,
        v: &Validation<'_>,
    ) -> Result<Ciphersuite, Error> {
        let cs = v.profiles.require(policy.profile)?;
        policy.check(v.supported)?;
        policy.membership.check(cert)?;
        (v.verify_certificate)(cert)?;
        Ok(cs)
    }

    pub fn create<K: MlsKv>(
        p: &Provider<'_, K>,
        space: SpaceId,
        signer: &DeviceSigner,
        cert: &DeviceCertificate,
        policy: GroupPolicy,
        v: &Validation<'_>,
    ) -> Result<Self, Error> {
        let cs = Self::check_creation(cert, &policy, v)?;
        let handle = Self { space };
        if MlsGroup::load(p.storage(), &handle.id())?.is_some()
            || p.storage()
                .read::<LocalState>("local-state", &space)?
                .is_some()
        {
            return Err(Error::GroupExists);
        }
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(cs)
            .capabilities(policy::capabilities())
            .with_group_context_extensions(policy.extensions()?)
            .with_leaf_node_extensions(policy::leaf_extensions(v.supported)?)
            .map_err(|_| Error::Malformed)?
            .lifetime(identity::lifetime(v.now, DurationMs::from_days(28))?)
            .max_past_epochs(0)
            .number_of_resumption_psks(0)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(0, 1000))
            .use_ratchet_tree_extension(true)
            .build();
        let group =
            MlsGroup::new_with_group_id(p, signer, &config, handle.id(), signer.credential(cert)?)
                .map_err(|_| Error::Protocol("create group"))?;
        handle.validate_policy(&group, v)?;
        p.storage().write(
            "local-state",
            &space,
            &LocalState {
                blocked: false,
                retired: None,
            },
        )?;
        Ok(handle)
    }
    /// Routing hint for a single Add (§4.3). Reads only the public KeyPackage reference.
    /// The caller must still authenticate the consent and Welcome through [Self::join].
    pub fn welcome_recipient(bytes: &[u8]) -> Result<KeyPackageRef, Error> {
        let MlsMessageBodyIn::Welcome(welcome) = decode_message(bytes)?.extract() else {
            return Err(Error::Malformed);
        };
        let [recipient] = welcome.secrets() else {
            return Err(Error::Malformed);
        };
        Ok(KeyPackageRef(
            recipient
                .new_member()
                .as_slice()
                .try_into()
                .map_err(|_| Error::Malformed)?,
        ))
    }

    /// Run the invitee's fresh manifest decision before parsing/decrypting the Welcome or
    /// consuming its KeyPackage. A refusal means discard the Welcome and request a Remove.
    pub fn join<K: MlsKv>(
        p: &Provider<'_, K>,
        welcome: &[u8],
        consent: &VerifiedJoinConsent,
        expected: &GroupPolicy,
        v: &Validation<'_>,
        recheck: impl FnOnce(&rtk_proto::JoinConsent) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        if consent.statement().expiry <= v.now {
            return Err(Error::JoinConsent);
        }
        recheck(consent.statement())?;
        expected.check(v.supported)?;
        let cs = v.profiles.require(expected.profile)?;
        let handle = Self {
            space: consent.statement().space,
        };
        if MlsGroup::load(p.storage(), &handle.id())?.is_some() {
            return Err(Error::GroupExists);
        }
        let MlsMessageBodyIn::Welcome(welcome) = decode_message(welcome)?.extract() else {
            return Err(Error::Malformed);
        };
        if welcome.ciphersuite() != cs {
            return Err(Error::PolicyChanged);
        }
        if !welcome
            .secrets()
            .iter()
            .any(|s| s.new_member().as_slice() == consent.statement().key_package_ref.0)
        {
            return Err(Error::JoinConsent);
        }
        let config = MlsGroupJoinConfig::builder()
            .max_past_epochs(0)
            .number_of_resumption_psks(0)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(0, 1000))
            .use_ratchet_tree_extension(true)
            .build();
        // A member that has not committed since it joined still has the leaf of its KeyPackage,
        // whose lifetime bounds when it could be added, not how long it stays (RFC 9420 §7.3
        // leaves this check to the application). Each member's certificate is checked below.
        let staged = StagedWelcome::build_from_welcome(p, &config, welcome)
            .map_err(Error::from)?
            .skip_lifetime_validation()
            .build()
            .map_err(Error::from)?;
        if staged.group_context().group_id() != &handle.id() {
            return Err(Error::JoinConsent);
        }
        let policy = GroupPolicy::from_extensions(staged.group_context().extensions())?;
        if &policy != expected {
            return Err(Error::PolicyChanged);
        }
        for member in staged.members() {
            let cert = v.credential(&member.credential, &member.signature_key)?;
            policy.membership.check(&cert)?;
        }
        let sender = staged.welcome_sender().map_err(|_| Error::Authentication)?;
        let sender = v.credential(sender.credential(), sender.signature_key().as_slice())?;
        if sender.principal != consent.statement().inviter_principal {
            return Err(Error::JoinConsent);
        }
        let own = staged.own_leaf_node().ok_or(Error::Credential)?;
        let own = v.credential(own.credential(), own.signature_key().as_slice())?;
        if own != consent.invitee {
            return Err(Error::JoinConsent);
        }
        let group = staged
            .into_group(p)
            .map_err(|_| Error::Protocol("join group"))?;
        handle.validate_policy(&group, v)?;
        let mut devices = BTreeSet::new();
        for leaf in group.export_ratchet_tree().leaves() {
            policy::check_leaf(leaf, &policy.required)?;
            let cert = v.recorded_credential(leaf.credential(), leaf.signature_key().as_slice())?;
            if !devices.insert((cert.principal, cert.device)) {
                return Err(Error::Credential);
            }
        }
        p.storage().write(
            "local-state",
            &handle.space,
            &LocalState {
                blocked: false,
                retired: None,
            },
        )?;
        Ok(handle)
    }
    /// Reload and expose only public policy/roster state, including after rollback or eviction.
    pub fn info<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        v: &Validation<'_>,
    ) -> Result<GroupSnapshot, Error> {
        let state: Option<LocalState> = p.storage().read("local-state", &self.space)?;
        if let Some((epoch, policy)) = state.as_ref().and_then(|s| s.retired.as_ref()) {
            return Ok(GroupSnapshot {
                space: self.space,
                epoch: *epoch,
                policy: policy.clone(),
                members: Vec::new(),
                active: false,
            });
        }
        let group = self.load(p)?;
        let policy = self.validate_policy(&group, v)?;
        let members = group
            .members()
            .map(|m| v.recorded_credential(&m.credential, &m.signature_key))
            .collect::<Result<_, _>>()?;
        Ok(GroupSnapshot {
            space: self.space,
            epoch: group.epoch().as_u64(),
            policy,
            members,
            active: group.is_active() && !state.is_some_and(|s| s.blocked || s.retired.is_some()),
        })
    }
    /// The members' devices whose build does not say that it supports `capability`.
    pub fn devices_without<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        v: &Validation<'_>,
        capability: &CapabilityId,
    ) -> Result<Vec<DeviceCertificate>, Error> {
        let group = self.load(p)?;
        let mut without = Vec::new();
        for leaf in group.export_ratchet_tree().leaves() {
            if !policy::leaf_supports(leaf)?.contains(capability) {
                let key = leaf.signature_key().as_slice();
                without.push(v.recorded_credential(leaf.credential(), key)?);
            }
        }
        Ok(without)
    }
    fn own(
        &self,
        group: &MlsGroup,
        signer: &DeviceSigner,
        v: &Validation<'_>,
    ) -> Result<DeviceCertificate, Error> {
        let leaf = group.own_leaf_node().ok_or(Error::Inactive)?;
        let cert = v.recorded_credential(leaf.credential(), leaf.signature_key().as_slice())?;
        if cert.device_key != signer.verifying_key()? {
            return Err(Error::Credential);
        }
        Ok(cert)
    }
    fn header(&self, header: &SignedHeader, cert: &DeviceCertificate) -> Result<Vec<u8>, Error> {
        header.statement.validate()?;
        if header.statement.space != self.space || header.statement.sender_device != cert.device {
            return Err(Error::AadMismatch);
        }
        header.verify(&cert.device_key)?;
        Ok(header.aad()?)
    }
    /// Checks the certificate, lock, supported requirements, consent, and the caller's admission
    /// decision before invoking OpenMLS, which creates Welcome secrets immediately.
    pub fn add_member<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        signer: &DeviceSigner,
        header: &SignedHeader,
        consent: &VerifiedJoinConsent,
        v: &Validation<'_>,
        admit: impl FnOnce(&DeviceCertificate) -> Result<(), Error>,
    ) -> Result<AddMessages, Error> {
        self.admit(p, signer, header, consent, v, false, admit)
    }
    /// Replace the leaf of a member device with the fresh one it consented to, in one commit
    /// (PRD §4.6 step 4), with the checks of [`add_member`](Self::add_member). `not-found` for a
    /// device without a leaf.
    pub fn replace_member<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        signer: &DeviceSigner,
        header: &SignedHeader,
        consent: &VerifiedJoinConsent,
        v: &Validation<'_>,
        admit: impl FnOnce(&DeviceCertificate) -> Result<(), Error>,
    ) -> Result<AddMessages, Error> {
        self.admit(p, signer, header, consent, v, true, admit)
    }
    /// The commit of a member that does not keep to the protocol: it adds whoever `package` is of,
    /// whatever the group's membership lock says. No Welcome comes of it.
    #[cfg(feature = "test-support")]
    pub fn add_against_the_lock<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        signer: &DeviceSigner,
        header: &SignedHeader,
        package: &crate::KeyPackage,
        v: &Validation<'_>,
    ) -> Result<Vec<u8>, Error> {
        let mut group = self.operational(p, v)?;
        let own = self.own(&group, signer, v)?;
        group.set_aad(self.header(header, &own)?);
        let (commit, _, _) = group
            .add_members(p, signer, std::slice::from_ref(&package.inner))
            .map_err(|_| Error::Protocol("add member"))?;
        commit.to_bytes().map_err(|_| Error::Malformed)
    }
    #[allow(clippy::too_many_arguments)]
    fn admit<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        signer: &DeviceSigner,
        header: &SignedHeader,
        consent: &VerifiedJoinConsent,
        v: &Validation<'_>,
        replace: bool,
        admit: impl FnOnce(&DeviceCertificate) -> Result<(), Error>,
    ) -> Result<AddMessages, Error> {
        let mut group = self.operational(p, v)?;
        let policy = self.validate_policy(&group, v)?;
        let own = self.own(&group, signer, v)?;
        let kp = &consent.key_package;
        consent.check(self.space, own.principal, kp.reference(), v.now)?;
        let cert = v.leaf(kp.inner.leaf_node(), &policy.required)?;
        if cert != consent.invitee {
            return Err(Error::JoinConsent);
        }
        policy.membership.check(&cert)?;
        let mut old = None;
        for member in group.members() {
            let existing = v.recorded_credential(&member.credential, &member.signature_key)?;
            if replace && existing.device == cert.device && existing.principal == cert.principal {
                old = Some(member.index);
            } else if (existing.device == cert.device && existing.principal == cert.principal)
                || existing.device_key == cert.device_key
            {
                return Err(Error::Credential);
            }
        }
        if replace
            && (old.is_none() || (cert.device == own.device && cert.principal == own.principal))
        {
            return Err(Error::Refused(Outcome::NotFound));
        }
        admit(&cert)?;
        group.set_aad(self.header(header, &own)?);
        let package = std::slice::from_ref(&kp.inner);
        let (commit, welcome) = match old {
            Some(old) => {
                let messages = group
                    .swap_members(p, signer, &[old], package)
                    .map_err(|_| Error::Protocol("replace member"))?;
                (messages.commit, messages.welcome)
            }
            None => {
                let (commit, welcome, _group_info) = group
                    .add_members(p, signer, package)
                    .map_err(|_| Error::Protocol("add member"))?;
                (commit, welcome)
            }
        };
        Ok(AddMessages {
            consent: consent.signed.clone(),
            commit: commit.to_bytes().map_err(|_| Error::Malformed)?,
            welcome: welcome.to_bytes().map_err(|_| Error::Malformed)?,
        })
    }
    pub fn remove_member<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        signer: &DeviceSigner,
        header: &SignedHeader,
        device: DeviceId,
        v: &Validation<'_>,
    ) -> Result<Vec<u8>, Error> {
        self.remove_leaf(p, signer, header, (None, device), v)
    }

    /// A device number is scoped to its principal across homes (§18.1).
    pub fn remove_leaf<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        signer: &DeviceSigner,
        header: &SignedHeader,
        (principal, device): (Option<rtk_types::PrincipalId>, DeviceId),
        v: &Validation<'_>,
    ) -> Result<Vec<u8>, Error> {
        let mut group = self.operational(p, v)?;
        let own = self.own(&group, signer, v)?;
        let mut target = None;
        for member in group.members() {
            let cert = v.recorded_credential(&member.credential, &member.signature_key)?;
            if principal.is_none_or(|id| id == cert.principal)
                && cert.device == device
                && target.replace(member.index).is_some()
            {
                return Err(Error::Refused(Outcome::PolicyDenied));
            }
        }
        let target = target.ok_or(Error::Refused(Outcome::NotFound))?;
        group.set_aad(self.header(header, &own)?);
        let (commit, _welcome, _group_info) = group
            .remove_members(p, signer, &[target])
            .map_err(|_| Error::Protocol("remove member"))?;
        commit.to_bytes().map_err(|_| Error::Malformed)
    }
    /// Called by the SDK's scheduled PCS update driver; this crate starts no timer or thread.
    pub fn self_update<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        signer: &DeviceSigner,
        header: &SignedHeader,
        v: &Validation<'_>,
    ) -> Result<Vec<u8>, Error> {
        let mut group = self.operational(p, v)?;
        let own = self.own(&group, signer, v)?;
        group.set_aad(self.header(header, &own)?);
        let params = LeafNodeParameters::builder()
            .with_capabilities(policy::capabilities())
            .with_extensions(policy::leaf_extensions(v.supported)?)
            .build();
        group
            .self_update(p, signer, params)
            .map_err(|_| Error::Protocol("self update"))?
            .into_commit()
            .to_bytes()
            .map_err(|_| Error::Malformed)
    }
    /// Rotate this device's own leaf to its new key (§4.5): a self-update whose update path
    /// installs `certificate` (this device's certificate naming the new key, admitted by the
    /// device itself) with the signer `next`, in a commit signed with the current key `signer`
    /// (members verify a commit against the committer's leaf before it). The header is signed
    /// with the current key too.
    pub fn rotate_signer<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        signer: &DeviceSigner,
        next: &DeviceSigner,
        certificate: &DeviceCertificate,
        header: &SignedHeader,
        v: &Validation<'_>,
    ) -> Result<Vec<u8>, Error> {
        let mut group = self.operational(p, v)?;
        let own = self.own(&group, signer, v)?;
        if certificate.device_key == own.device_key
            || *certificate
                != (DeviceCertificate {
                    device_key: certificate.device_key,
                    admitted_by: rtk_proto::Admitter::Device(own.device),
                    ..own.clone()
                })
        {
            return Err(Error::Credential);
        }
        group.set_aad(self.header(header, &own)?);
        let params = LeafNodeParameters::builder()
            .with_capabilities(policy::capabilities())
            .with_extensions(policy::leaf_extensions(v.supported)?)
            .build();
        group
            .self_update_with_new_signer(
                p,
                signer,
                NewSignerBundle {
                    signer: next,
                    credential_with_key: next.credential(certificate)?,
                },
                params,
            )
            .map_err(|_| Error::Protocol("rotate signer"))?
            .into_commit()
            .to_bytes()
            .map_err(|_| Error::Malformed)
    }
    pub fn update_policy<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        signer: &DeviceSigner,
        header: &SignedHeader,
        next: &GroupPolicy,
        v: &Validation<'_>,
    ) -> Result<Vec<u8>, Error> {
        let mut group = self.operational(p, v)?;
        let current = self.validate_policy(&group, v)?;
        current.transition(next)?;
        next.check(v.supported)?;
        for leaf in group.export_ratchet_tree().leaves() {
            policy::check_leaf(leaf, &next.required)?;
        }
        let own = self.own(&group, signer, v)?;
        group.set_aad(self.header(header, &own)?);
        let (commit, _welcome, _group_info) = group
            .update_group_context_extensions(p, next.extensions()?, signer)
            .map_err(|_| Error::Protocol("update policy"))?;
        commit.to_bytes().map_err(|_| Error::Malformed)
    }
    pub fn encrypt<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        signer: &DeviceSigner,
        header: &SignedHeader,
        plaintext: &[u8],
        v: &Validation<'_>,
    ) -> Result<Vec<u8>, Error> {
        if plaintext.len() > rtk_proto::MAX_FRAME_LEN {
            return Err(Error::Malformed);
        }
        let mut group = self.operational(p, v)?;
        let own = self.own(&group, signer, v)?;
        group.set_aad(self.header(header, &own)?);
        group
            .create_message(p, signer, plaintext)
            .map_err(|_| Error::Protocol("encrypt"))?
            .to_bytes()
            .map_err(|_| Error::Malformed)
    }
    /// Save only public state while the group is current. Never load the old secrets on restore.
    pub fn rejoin_point<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        signer: &DeviceSigner,
        v: &Validation<'_>,
    ) -> Result<rtk_proto::Signed<RejoinPoint>, Error> {
        let group = self.operational(p, v)?;
        if !self.validate_policy(&group, v)?.external_rejoin {
            return Err(Error::ExternalCommit);
        }
        let certificate = self.own(&group, signer, v)?;
        let info = group
            .export_group_info(p.crypto(), signer, true)
            .map_err(|_| Error::Protocol("export group info"))?
            .to_bytes()
            .map_err(|_| Error::Malformed)?;
        signer.sign_statement(RejoinPoint {
            space: self.space,
            certificate,
            epoch: group.epoch().as_u64(),
            members: self.info(p, v)?.members,
            info,
        })
    }

    /// Create a new leaf from a previously authenticated public snapshot. OpenMLS finalizes
    /// this commit immediately. The endpoint must keep the resulting group offline until sequenced.
    pub fn external_rejoin<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        signer: &DeviceSigner,
        point: &rtk_proto::Signed<RejoinPoint>,
        header: &SignedHeader,
        expected: &GroupPolicy,
        v: &Validation<'_>,
    ) -> Result<Vec<u8>, Error> {
        let local = point
            .verify(&signer.verifying_key()?)
            .map_err(|_| Error::Credential)?;
        self.external_rejoin_from(p, signer, &local.certificate, point, header, expected, v)
    }

    /// The caller supplies a known member from its own authenticated roster.
    /// The device signing this replacement must also appear in the signed roster.
    #[allow(clippy::too_many_arguments)]
    pub fn external_rejoin_from<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        signer: &DeviceSigner,
        witness: &DeviceCertificate,
        current: &rtk_proto::Signed<RejoinPoint>,
        header: &SignedHeader,
        expected: &GroupPolicy,
        v: &Validation<'_>,
    ) -> Result<Vec<u8>, Error> {
        let own = signer.verifying_key()?;
        if witness != &current.statement.certificate {
            return Err(Error::Credential);
        }
        let point = current
            .verify(&witness.device_key)
            .map_err(|_| Error::Credential)?;
        let cert = point
            .members
            .iter()
            .find(|m| m.device == header.statement.sender_device && m.device_key == own)
            .ok_or(Error::Credential)?;
        if !point.members.contains(witness) {
            return Err(Error::ExternalCommit);
        }
        for member in &point.members {
            Self::check_creation(member, expected, v)?;
        }
        if !expected.external_rejoin
            || point.space != self.space
            || MlsGroup::load(p.storage(), &self.id())?.is_some()
        {
            return Err(Error::ExternalCommit);
        }
        let MlsMessageBodyIn::GroupInfo(info) = decode_message(&point.info)?.extract() else {
            return Err(Error::Malformed);
        };
        let params = LeafNodeParameters::builder()
            .with_capabilities(policy::capabilities())
            .with_extensions(policy::leaf_extensions(v.supported)?)
            .build();
        let config = MlsGroupJoinConfig::builder()
            .max_past_epochs(0)
            .number_of_resumption_psks(0)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(0, 1000))
            .use_ratchet_tree_extension(true)
            .build();
        let (group, bundle) = MlsGroup::external_commit_builder()
            .with_config(config)
            .with_aad(self.header(header, cert)?)
            .skip_lifetime_validation()
            .build_group(p, info, signer.credential(cert)?)
            .map_err(|_| Error::ExternalCommit)?
            .leaf_node_parameters(params)
            .load_psks(p.storage())
            .map_err(|_| Error::ExternalCommit)?
            .build(p.rand(), p.crypto(), signer, |_| true)
            .map_err(|_| Error::ExternalCommit)?
            .finalize(p)
            .map_err(|_| Error::ExternalCommit)?;
        let mut members = group
            .members()
            .map(|m| v.recorded_credential(&m.credential, &m.signature_key))
            .collect::<Result<Vec<_>, _>>()?;
        members.sort_by_key(|m| (m.device, m.principal));
        let mut claimed = point.members.clone();
        claimed.sort_by_key(|m| (m.device, m.principal));
        if members != claimed
            || members.windows(2).any(|pair| {
                pair[0].device == pair[1].device && pair[0].principal == pair[1].principal
            })
            || group.group_id() != &self.id()
            || point.epoch.checked_add(1) != Some(group.epoch().as_u64())
            || self.validate_policy(&group, v)? != *expected
            || self.own(&group, signer, v)? != *cert
        {
            return Err(Error::ExternalCommit);
        }
        p.storage().write(
            "local-state",
            &self.space,
            &LocalState {
                blocked: false,
                retired: None,
            },
        )?;
        bundle
            .into_commit()
            .to_bytes()
            .map_err(|_| Error::Malformed)
    }

    pub fn process<'tx, K: MlsKv>(
        &self,
        p: &'tx Provider<'_, K>,
        message: &[u8],
        header: &SignedHeader,
        v: &Validation<'_>,
    ) -> Result<Processed<'tx>, Error> {
        let protocol = decode_message(message)?
            .try_into_protocol_message()
            .map_err(|_| Error::Malformed)?;
        let external = protocol.is_external();
        if protocol.group_id() != &self.id() {
            return Err(Error::AadMismatch);
        }
        let state: Option<LocalState> = p.storage().read("local-state", &self.space)?;
        if state.as_ref().is_some_and(|s| s.retired.is_some()) {
            return Err(Error::Inactive);
        }
        let loaded = self.load(p)?;
        if external && !self.validate_policy(&loaded, v)?.external_rejoin {
            return Err(Error::ExternalCommit);
        }
        if protocol.epoch() < loaded.epoch() {
            return Err(Error::EpochStale);
        }
        if protocol.epoch() > loaded.epoch() {
            return Err(Error::CatchUpRequired);
        }
        let mut group = self.check_operational(p, loaded, v)?;
        let base_authenticator = group.epoch_authenticator().as_slice().to_vec();
        let processed = group.process_message(p, protocol).map_err(Error::from)?;
        let cert = match processed.sender() {
            Sender::Member(index) if !external => {
                let member = group.member_at(*index).ok_or(Error::Credential)?;
                v.recorded_credential(processed.credential(), &member.signature_key)?
            }
            Sender::NewMemberCommit if external => {
                let member = group
                    .members()
                    .find(|m| &m.credential == processed.credential())
                    .ok_or(Error::ExternalCommit)?;
                v.credential(processed.credential(), &member.signature_key)?
            }
            _ => return Err(Error::ExternalCommit),
        };
        let expected = self.header(header, &cert)?;
        if processed.aad() != expected {
            return Err(Error::AadMismatch);
        }
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(message) if !external => {
                Ok(Processed::Application(Box::new(ApplicationMessage {
                    plaintext: Zeroizing::new(message.into_bytes()),
                    aad: expected,
                    sender: cert,
                    epoch: group.epoch().as_u64(),
                })))
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                if external
                    != staged
                        .queued_proposals()
                        .any(|q| matches!(q.proposal(), Proposal::ExternalInit(_)))
                {
                    return Err(Error::ExternalCommit);
                }
                let summary = self.summarize(p, &group, &staged, cert, v)?;
                Ok(Processed::Commit(Box::new(StagedCommit {
                    inner: *staged,
                    summary,
                    base_authenticator,
                    receiver: group.own_leaf_index(),
                    _transaction: std::marker::PhantomData,
                })))
            }
            _ => Err(Error::Refused(Outcome::PolicyDenied)), // Only atomic inline commits; no ambient proposal queue.
        }
    }
    fn summarize<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        group: &MlsGroup,
        staged: &openmls::prelude::StagedCommit,
        committer: DeviceCertificate,
        v: &Validation<'_>,
    ) -> Result<CommitSummary, Error> {
        let old = GroupPolicy::from_extensions(group.extensions())?;
        let next = GroupPolicy::from_extensions(staged.group_context().extensions())?;
        old.transition(&next)?;
        next.check(v.supported)?;
        if staged.group_context().ciphersuite() != v.profiles.require(next.profile)? {
            return Err(Error::PolicyChanged);
        }
        let mut adds = Vec::new();
        let mut removes = Vec::new();
        let mut updates = Vec::new();
        // This is the exact set OpenMLS asks applications to authenticate. Bind every one to
        // its leaf key, including the commit's update-path leaf, not only Add credentials.
        let mut changed_leaves = Vec::new();
        let mut external = false;
        for proposal in staged.queued_proposals() {
            match proposal.proposal() {
                Proposal::Add(add) => changed_leaves.push(add.key_package().leaf_node()),
                Proposal::Update(update) => changed_leaves.push(update.leaf_node()),
                Proposal::Remove(_) | Proposal::GroupContextExtensions(_) => {}
                Proposal::ExternalInit(_) if old.external_rejoin && !external => external = true,
                _ => return Err(Error::PolicyChanged),
            }
        }
        if let Some(leaf) = staged.update_path_leaf_node() {
            changed_leaves.push(leaf);
        }
        // The group already authenticated this commit and its author. The fixed
        // lock needs no directory lookup. Check every changed leaf before a missing
        // admission proof for any of them can defer or obscure a lock violation.
        for leaf in &changed_leaves {
            let cert = v.recorded_credential(leaf.credential(), leaf.signature_key().as_slice())?;
            old.membership.check(&cert)?;
        }
        let verify_update = |leaf: &LeafNode| -> Result<DeviceCertificate, Error> {
            policy::check_leaf(leaf, &next.required)?;
            let cert = v.recorded_credential(leaf.credential(), leaf.signature_key().as_slice())?;
            // An unchanged authenticated identity needs no new admission input. A member
            // changing its certificate must still authenticate the new identity evidence.
            if !group.members().any(|member| {
                member.credential == *leaf.credential()
                    && member.signature_key == leaf.signature_key().as_slice()
            }) {
                v.credential(leaf.credential(), leaf.signature_key().as_slice())?;
            }
            Ok(cert)
        };
        for credential in staged.credentials_to_verify() {
            let mut found = false;
            for leaf in &changed_leaves {
                if leaf.credential() == credential {
                    verify_update(leaf)?;
                    found = true;
                }
            }
            if !found {
                return Err(Error::Credential);
            }
        }
        for proposal in staged.add_proposals() {
            let kp = proposal.add_proposal().key_package();
            let certificate = v.leaf(kp.leaf_node(), &next.required)?;
            let reference = kp.hash_ref(p.crypto()).map_err(|_| Error::Malformed)?;
            adds.push(AddedMember {
                certificate,
                key_package_ref: KeyPackageRef(
                    reference
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::Malformed)?,
                ),
            });
        }
        for proposal in staged.remove_proposals() {
            let member = group
                .member_at(proposal.remove_proposal().removed())
                .ok_or(Error::Credential)?;
            removes.push(v.recorded_credential(&member.credential, &member.signature_key)?);
        }
        for proposal in staged.update_proposals() {
            updates.push(verify_update(proposal.update_proposal().leaf_node())?);
        }
        if let Some(leaf) = staged.update_path_leaf_node() {
            updates.push(verify_update(leaf)?);
        }
        if let Some(tree) = staged
            .export_ratchet_tree(p.crypto(), group.export_ratchet_tree())
            .map_err(|_| Error::Credential)?
        {
            let mut devices = BTreeSet::new();
            for leaf in tree.leaves() {
                policy::check_leaf(leaf, &next.required)?;
                let cert =
                    v.recorded_credential(leaf.credential(), leaf.signature_key().as_slice())?;
                next.membership.check(&cert)?;
                if !devices.insert((cert.principal, cert.device)) {
                    return Err(Error::Credential);
                }
            }
        }
        if external {
            // The only authorized change is a fresh HPKE leaf for the exact member removed.
            let leaf = staged
                .update_path_leaf_node()
                .ok_or(Error::ExternalCommit)?;
            if old != next
                || staged.queued_proposals().count() != 2
                || !adds.is_empty()
                || removes.as_slice() != std::slice::from_ref(&committer)
                || updates.as_slice() != std::slice::from_ref(&committer)
                || v.credential(leaf.credential(), leaf.signature_key().as_slice())? != committer
            {
                return Err(Error::ExternalCommit);
            }
            // This is a self update to the application. The replaced instance is still evicted.
            removes.clear();
        }
        Ok(CommitSummary {
            space: self.space,
            from_epoch: group.epoch().as_u64(),
            to_epoch: staged.epoch().as_u64(),
            committer,
            adds,
            removes,
            updates,
            previous_policy: old,
            policy: next,
            self_removed: staged.self_removed(),
        })
    }
    /// Verify every Add's signed consent, then require the SDK's identity/KT/rights/label and
    /// policy checks. Roll back on error; only authenticated hostile evidence warrants contradiction.
    pub fn merge<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        staged: StagedCommit<'_>,
        consents: &[rtk_proto::Signed<rtk_proto::JoinConsent>],
        v: &Validation<'_>,
        checks: impl FnOnce(&CommitSummary) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut group = self.operational(p, v)?;
        if staged.summary.space != self.space
            || staged.receiver != group.own_leaf_index()
            || staged.base_authenticator != group.epoch_authenticator().as_slice()
        {
            return Err(Error::StaleCommit);
        }
        // Re-run certificate/policy checks with the caller's current inputs at the merge point.
        let summary = self.summarize(p, &group, &staged.inner, staged.summary.committer, v)?;
        summary.verify_join_consents(consents, v.now)?;
        let self_removed = summary.self_removed;
        checks(&summary)?;
        group
            .merge_staged_commit(p, staged.inner)
            .map_err(Error::from)?;
        if self_removed {
            self.retire(p)?;
        }
        Ok(())
    }
    /// Merge our sequenced commit, with the same Ratatoskr validation hook as a received one.
    pub fn merge_pending<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        signer: &DeviceSigner,
        consents: &[rtk_proto::Signed<rtk_proto::JoinConsent>],
        v: &Validation<'_>,
        checks: impl FnOnce(&CommitSummary) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut group = self.operational(p, v)?;
        let staged = group.pending_commit().ok_or(Error::StaleCommit)?;
        let own = self.own(&group, signer, v)?;
        let summary = self.summarize(p, &group, staged, own, v)?;
        summary.verify_join_consents(consents, v.now)?;
        let self_removed = summary.self_removed;
        checks(&summary)?;
        group.merge_pending_commit(p).map_err(Error::from)?;
        if self_removed {
            self.retire(p)?;
        }
        Ok(())
    }
    pub fn discard_pending<K: MlsKv>(&self, p: &Provider<'_, K>) -> Result<(), Error> {
        self.load(p)?
            .clear_pending_commit(p.storage())
            .map_err(|_| Error::Protocol("discard pending commit"))
    }
    pub fn mark_contradicted<K: MlsKv>(&self, p: &Provider<'_, K>) -> Result<(), Error> {
        self.load(p)?;
        p.storage().write(
            "local-state",
            &self.space,
            &LocalState {
                blocked: true,
                retired: None,
            },
        )?;
        Ok(())
    }
    /// Retire after a visible replacement-group link is sequenced. Removes persisted MLS
    /// secrets; history remains the SDK's responsibility and keeps its original profile.
    pub fn retire<K: MlsKv>(&self, p: &Provider<'_, K>) -> Result<(), Error> {
        let mut group = self.load(p)?;
        // OpenMLS advances only public state on self-removal. Its delete() addresses
        // the new epoch, while the removed endpoint still has the preceding HPKE keys.
        if !group.is_active()
            && let Some(previous) = group.epoch().as_u64().checked_sub(1)
        {
            p.storage().delete_encryption_epoch_key_pairs(
                &self.id(),
                &GroupEpoch::from(previous),
                group.own_leaf_index().u32(),
            )?;
        }
        let retired = Some((
            group.epoch().as_u64(),
            GroupPolicy::from_extensions(group.extensions())?,
        ));
        group.delete(p.storage())?;
        p.storage().write(
            "local-state",
            &self.space,
            &LocalState {
                blocked: false,
                retired,
            },
        )?;
        Ok(())
    }
    pub fn export_secret<K: MlsKv>(
        &self,
        p: &Provider<'_, K>,
        purpose: ExporterPurpose,
        context: &[u8],
        v: &Validation<'_>,
    ) -> Result<ExporterSecret, Error> {
        if context.len() > 64 * 1024 {
            return Err(Error::Malformed);
        }
        let group = self.operational(p, v)?;
        let context = rtk_codec::to_vec(&(self.space, group.epoch().as_u64(), context))?;
        group
            .export_secret(p.crypto(), purpose.label(), &context, 32)
            .map(|bytes| ExporterSecret(Zeroizing::new(bytes)))
            .map_err(|_| Error::Protocol("export secret"))
    }
    pub fn epoch_authenticator<K: MlsKv>(&self, p: &Provider<'_, K>) -> Result<Vec<u8>, Error> {
        Ok(self.load(p)?.epoch_authenticator().as_slice().to_vec())
    }
}

/// Bounded, exact TLS decoding, shared by all untrusted MLS entry points.
pub(crate) fn decode_message(bytes: &[u8]) -> Result<MlsMessageIn, Error> {
    if bytes.len() > rtk_proto::MAX_FRAME_LEN {
        return Err(Error::Malformed);
    }
    MlsMessageIn::tls_deserialize_exact(bytes).map_err(|_| Error::Malformed)
}
/// The broker's read-only envelope view; these fields are not authenticated until process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub space: SpaceId,
    pub epoch: u64,
    pub aad: Vec<u8>,
    pub external: bool,
}
impl Envelope {
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let protocol = decode_message(bytes)?
            .try_into_protocol_message()
            .map_err(|_| Error::Malformed)?;
        let space = SpaceId::from_bytes(
            protocol
                .group_id()
                .as_slice()
                .try_into()
                .map_err(|_| Error::Malformed)?,
        );
        let epoch = protocol.epoch().as_u64();
        let external = protocol.is_external();
        let aad = match protocol {
            ProtocolMessage::PrivateMessage(m) => m.aad().to_vec(),
            ProtocolMessage::PublicMessage(_) => Vec::new(),
        };
        Ok(Self {
            space,
            epoch,
            aad,
            external,
        })
    }
}
