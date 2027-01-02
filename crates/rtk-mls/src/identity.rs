use crate::{ApprovedProfiles, Error, MlsKv, Profile, Provider, policy};
use ed25519_dalek::Signer as _;
use openmls::prelude::*;
use openmls_traits::{
    OpenMlsProvider,
    signatures::{Signer, SignerError},
    types::SignatureScheme,
};
use rtk_crypto::{Rng, VerifyingKey};
use rtk_proto::{DeviceCertificate, JoinConsent, KeyPackageRef, Signed, Statement};
use rtk_types::{CapabilityId, DurationMs, PrincipalId, SpaceId, Timestamp};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

/// Device Ed25519 signer for RFC 9420's own signature domain. Its seed is zeroizing and
/// never serializable or printable. The endpoint key store must wrap any persisted seed.
pub struct DeviceSigner(ed25519_dalek::SigningKey);
impl DeviceSigner {
    pub fn from_seed(seed: Zeroizing<[u8; 32]>) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(&seed))
    }
    pub fn generate(rng: &mut dyn Rng) -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0; 32]);
        rng.try_fill_bytes(seed.as_mut())
            .map_err(|_| Error::Protocol("RNG unavailable"))?;
        Ok(Self::from_seed(seed))
    }
    pub fn verifying_key(&self) -> Result<VerifyingKey, Error> {
        VerifyingKey::from_bytes(&self.0.verifying_key().to_bytes()).map_err(|_| Error::Credential)
    }
    /// The same device key signs Ratatoskr statements using the tier-0 domain encoding.
    pub fn sign_statement<T: Statement>(&self, statement: T) -> Result<Signed<T>, Error> {
        if statement.statement_class().signer() != rtk_crypto::KeyClass::Device {
            return Err(Error::Credential);
        }
        let bytes = rtk_crypto::signed_bytes(statement.statement_class(), &statement)
            .map_err(|_| Error::Malformed)?;
        let signature = rtk_crypto::Signature::from_bytes(&self.0.sign(&bytes).to_bytes());
        Ok(Signed {
            statement,
            signature,
        })
    }
    pub(crate) fn credential(&self, cert: &DeviceCertificate) -> Result<CredentialWithKey, Error> {
        if cert.device_key != self.verifying_key()? {
            return Err(Error::Credential);
        }
        Ok(CredentialWithKey {
            credential: BasicCredential::new(rtk_codec::to_vec(cert)?).into(),
            signature_key: cert.device_key.to_bytes().to_vec().into(),
        })
    }
}
impl Signer for DeviceSigner {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        use openmls::prelude::tls_codec::vlen::read_length;
        let mut input = payload;
        let (length, _) = read_length(&mut input).map_err(|_| SignerError::SigningError)?;
        let (label, rest) = input
            .split_at_checked(length)
            .ok_or(SignerError::SigningError)?;
        input = rest;
        if !matches!(
            label,
            b"MLS 1.0 LeafNodeTBS"
                | b"MLS 1.0 KeyPackageTBS"
                | b"MLS 1.0 FramedContentTBS"
                | b"MLS 1.0 GroupInfoTBS"
        ) {
            return Err(SignerError::SigningError);
        }
        let (length, _) = read_length(&mut input).map_err(|_| SignerError::SigningError)?;
        if input.len() != length {
            return Err(SignerError::SigningError);
        }
        Ok(self.0.sign(payload).to_bytes().to_vec())
    }
    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// Inputs to admission and policy decisions. The verifier must authenticate the full
/// certificate chain (including who admitted it), revocations, and any required freshness.
/// The wrapper independently enforces certificate-key == MLS leaf signature key.
/// The SDK supplies rtk-identity/rtk-kt/rtk-policy checks before Add and in merge's hook.
/// Unchanged standing identities are not re-admitted during messaging or removal.
/// Return Refused(PolicyInputStale) for unavailable freshness inputs, not Credential.
pub struct Validation<'a> {
    pub now: Timestamp,
    pub supported: &'a BTreeSet<CapabilityId>,
    pub profiles: &'a ApprovedProfiles,
    pub verify_certificate: &'a dyn Fn(&DeviceCertificate) -> Result<(), Error>,
}
impl Validation<'_> {
    /// OpenMLS checks the lifetime of a KeyPackage at `now` too, and not by the system's clock: a
    /// member that was away judges an Add by the time it was sequenced (§4.3).
    pub(crate) fn lifetimes(&self) -> openmls::prelude::LeafNodeLifetimePolicy {
        openmls::prelude::LeafNodeLifetimePolicy::VerifyAt(self.now.as_millis() / 1000)
    }
    pub(crate) fn recorded_credential(
        &self,
        credential: &Credential,
        key: &[u8],
    ) -> Result<DeviceCertificate, Error> {
        let basic = BasicCredential::try_from(credential.clone()).map_err(|_| Error::Credential)?;
        let cert: DeviceCertificate = rtk_codec::from_slice_with_limits(
            basic.identity(),
            rtk_codec::Limits {
                max_size: 16 * 1024,
                max_depth: 16,
                max_seq_len: 256,
            },
        )
        .map_err(|_| Error::Credential)?;
        if cert.device_key.to_bytes().as_slice() != key {
            return Err(Error::Credential);
        }
        Ok(cert)
    }
    pub(crate) fn credential(
        &self,
        credential: &Credential,
        key: &[u8],
    ) -> Result<DeviceCertificate, Error> {
        let cert = self.recorded_credential(credential, key)?;
        (self.verify_certificate)(&cert)?;
        Ok(cert)
    }
    pub(crate) fn leaf(
        &self,
        leaf: &LeafNode,
        required: &BTreeSet<CapabilityId>,
    ) -> Result<DeviceCertificate, Error> {
        policy::check_leaf(leaf, required)?;
        if let openmls::treesync::LeafNodeSource::KeyPackage(lifetime) = leaf.leaf_node_source() {
            let seconds = self.now.as_millis() / 1000;
            if seconds < lifetime.not_before() || seconds >= lifetime.not_after() {
                return Err(Error::KeyPackageLifetime);
            }
        }
        self.credential(leaf.credential(), leaf.signature_key().as_slice())
    }
}

/// How long a KeyPackage is valid: the most OpenMLS accepts. The join-consent bound to it decides
/// whether its owner may be added, and that for an hour only (§4.3). Members check both at the time
/// the commit was sequenced, however late they read it.
pub const KEY_PACKAGE_LIFETIME: DurationMs = DurationMs::from_days(84);

pub(crate) fn lifetime(now: Timestamp, ttl: DurationMs) -> Result<Lifetime, Error> {
    let end = now.checked_add(ttl).ok_or(Error::Malformed)?.as_millis() / 1000;
    let start = now.as_millis() / 1000;
    if end <= start {
        return Err(Error::Malformed);
    }
    // Small skew allowance, decided from the injected timestamp, never Lifetime::default().
    let lifetime = Lifetime::init(start.saturating_sub(60), end);
    if !lifetime.has_acceptable_range() {
        return Err(Error::Malformed);
    }
    Ok(lifetime)
}

/// Validated public KeyPackage. Private material stays in the provider's transaction.
/// It is never a join authorization.
#[derive(Clone)]
pub struct KeyPackage {
    pub(crate) inner: openmls::prelude::KeyPackage,
    reference: KeyPackageRef,
}
impl KeyPackage {
    pub fn generate<K: MlsKv>(
        p: &Provider<'_, K>,
        signer: &DeviceSigner,
        certificate: &DeviceCertificate,
        ttl: DurationMs,
        validation: &Validation<'_>,
    ) -> Result<Self, Error> {
        (validation.verify_certificate)(certificate)?;
        let cs = validation.profiles.require(Profile::Standard)?;
        let bundle = openmls::prelude::KeyPackage::builder()
            .key_package_lifetime(lifetime(validation.now, ttl)?)
            .leaf_node_capabilities(policy::capabilities())
            .leaf_node_extensions(policy::leaf_extensions(validation.supported)?)
            .build(cs, p, signer, signer.credential(certificate)?)
            .map_err(|_| Error::Protocol("create KeyPackage"))?;
        Self::checked(bundle.key_package().clone(), p, validation)
    }
    pub fn decode<K: MlsKv>(
        bytes: &[u8],
        p: &Provider<'_, K>,
        validation: &Validation<'_>,
    ) -> Result<Self, Error> {
        let input = crate::group::decode_message(bytes)?;
        let MlsMessageBodyIn::KeyPackage(kp) = input.extract() else {
            return Err(Error::Malformed);
        };
        let kp = kp
            .validate_with_lifetime_policy(
                p.crypto(),
                ProtocolVersion::Mls10,
                validation.lifetimes(),
            )
            .map_err(|_| Error::Authentication)?;
        Self::checked(kp, p, validation)
    }
    /// Erase the private half of the KeyPackage `reference` names, once no Welcome sealed to it can
    /// arrive any more. One that was used to join is gone already, and that is no error.
    pub fn erase<K: MlsKv>(p: &Provider<'_, K>, reference: KeyPackageRef) -> Result<(), Error> {
        use openmls::prelude::tls_codec::DeserializeBytes as _;
        use openmls_traits::storage::StorageProvider as _;
        let mut named = vec![32];
        named.extend_from_slice(&reference.0);
        let named = openmls::prelude::KeyPackageRef::tls_deserialize_exact_bytes(&named)
            .map_err(|_| Error::Malformed)?;
        Ok(p.storage().delete_key_package(&named)?)
    }
    fn checked<K: MlsKv>(
        kp: openmls::prelude::KeyPackage,
        p: &Provider<'_, K>,
        validation: &Validation<'_>,
    ) -> Result<Self, Error> {
        if kp.ciphersuite() != validation.profiles.require(Profile::Standard)? {
            return Err(Error::PolicyChanged);
        }
        validation.leaf(kp.leaf_node(), &BTreeSet::new())?;
        let reference = kp
            .hash_ref(p.crypto())
            .map_err(|_| Error::Protocol("KeyPackage reference"))?;
        let reference = KeyPackageRef(
            reference
                .as_slice()
                .try_into()
                .map_err(|_| Error::Malformed)?,
        );
        Ok(Self {
            inner: kp,
            reference,
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        MlsMessageOut::from(self.inner.clone())
            .to_bytes()
            .map_err(|_| Error::Malformed)
    }
    pub fn reference(&self) -> KeyPackageRef {
        self.reference
    }
}

/// Signature-verified join consent, bound to one invitee and KeyPackage. Construct only after
/// the invitee's consent manifest has authorized signing the underlying tier-0 JoinConsent.
/// No serde, public fields or unchecked constructor; add_member is the only Welcome producer.
pub struct VerifiedJoinConsent {
    pub(crate) key_package: KeyPackage,
    pub(crate) signed: Signed<JoinConsent>,
    pub(crate) invitee: DeviceCertificate,
}
impl VerifiedJoinConsent {
    pub fn verify(
        signed: Signed<JoinConsent>,
        key_package: &KeyPackage,
        space: SpaceId,
        inviter: PrincipalId,
        validation: &Validation<'_>,
    ) -> Result<Self, Error> {
        let cert = validation.leaf(key_package.inner.leaf_node(), &BTreeSet::new())?;
        signed
            .verify(&cert.device_key)
            .map_err(|_| Error::JoinConsent)?;
        if signed.statement.space != space
            || signed.statement.inviter_principal != inviter
            || signed.statement.key_package_ref != key_package.reference
            || signed.statement.expiry <= validation.now
        {
            return Err(Error::JoinConsent);
        }
        Ok(Self {
            signed,
            key_package: key_package.clone(),
            invitee: cert,
        })
    }
    pub fn statement(&self) -> &JoinConsent {
        &self.signed.statement
    }
    pub(crate) fn check(
        &self,
        space: SpaceId,
        inviter: PrincipalId,
        reference: KeyPackageRef,
        now: Timestamp,
    ) -> Result<(), Error> {
        let c = self.statement();
        if c.space != space
            || c.inviter_principal != inviter
            || c.key_package_ref != reference
            || c.expiry <= now
        {
            Err(Error::JoinConsent)
        } else {
            Ok(())
        }
    }
}
